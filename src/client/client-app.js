// OAuth client (the "relying party") — a server-side web app using Authorization Code + PKCE.
//
//   GET  /           status page
//   GET  /login      start the flow: state + code_verifier -> redirect to /authorize
//   GET  /callback   validate state/iss, exchange code for tokens
//   POST /call-api   call the protected resource, refreshing transparently when needed
//   POST /refresh    force a refresh-token rotation
//   POST /logout     revoke tokens at the server, then drop the local session
//
// Tokens never reach the browser: they live in a server-side session keyed by
// an HttpOnly cookie.

import http from 'node:http';
import { generateCodeVerifier, computeS256Challenge, randomToken } from '../lib/pkce.js';
import { send, sendHtml, redirect, parseCookies, serializeCookie, escapeHtml, encodeBasicAuth, readBody } from '../lib/http.js';

export class OAuthClientError extends Error {
  constructor(code, description, status) {
    super(`${code}${description ? `: ${description}` : ''}`);
    this.code = code;
    this.status = status;
  }
}

const AUTH_TX_TTL_MS = 10 * 60_000;
const REFRESH_SKEW_MS = 30_000; // refresh slightly before expiry to absorb clock skew and latency

/**
 * @param {object} config  read at request time, so tests may fill in URLs after listen()
 * @param {string} config.issuer        authorization server base URL
 * @param {string} config.clientId
 * @param {string} [config.clientSecret] set only for a confidential client
 * @param {string} config.redirectUri
 * @param {string} config.scope
 * @param {string} config.resourceUrl   protected API to call
 */
export function createClientApp(config) {
  const sessions = new Map();
  let metadataPromise = null;

  // RFC 8414 discovery — endpoints are learned, not hard-coded.
  function getMetadata() {
    metadataPromise ??= (async () => {
      const r = await fetch(`${config.issuer}/.well-known/oauth-authorization-server`);
      if (!r.ok) throw new Error(`Discovery failed: HTTP ${r.status}`);
      const md = await r.json();
      // §3.3: the issuer in the document must equal the one we asked.
      if (md.issuer !== config.issuer) throw new Error('Discovery issuer mismatch');
      if (!md.code_challenge_methods_supported?.includes('S256')) throw new Error('Server does not support PKCE S256');
      return md;
    })().catch((err) => {
      metadataPromise = null;
      throw err;
    });
    return metadataPromise;
  }

  // ───────────── sessions ─────────────

  function newSession(res) {
    const id = randomToken();
    const session = { id };
    sessions.set(id, session);
    res.setHeader('Set-Cookie', serializeCookie('sid', id, {}));
    return session;
  }

  function getSession(req, res) {
    const sid = parseCookies(req.headers.cookie).sid;
    return (sid && sessions.get(sid)) || newSession(res);
  }

  function destroySession(session, res) {
    sessions.delete(session.id);
    res.setHeader('Set-Cookie', serializeCookie('sid', '', { maxAge: 0 }));
  }

  // ───────────── token endpoint calls ─────────────

  async function postForm(endpoint, params) {
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' };
    const body = new URLSearchParams(params);
    if (config.clientSecret) headers.Authorization = encodeBasicAuth(config.clientId, config.clientSecret);
    else body.set('client_id', config.clientId);

    const r = await fetch(endpoint, { method: 'POST', headers, body });
    const text = await r.text();
    let json = {};
    try {
      json = text ? JSON.parse(text) : {};
    } catch {
      /* non-JSON error body */
    }
    if (!r.ok) throw new OAuthClientError(json.error ?? 'http_error', json.error_description ?? `HTTP ${r.status}`, r.status);
    return json;
  }

  async function tokenRequest(params) {
    const md = await getMetadata();
    const json = await postForm(md.token_endpoint, params);
    if (typeof json.access_token !== 'string' || json.token_type?.toLowerCase() !== 'bearer') {
      throw new OAuthClientError('invalid_token_response', 'Missing access_token or unsupported token_type');
    }
    return json;
  }

  function storeTokens(session, json) {
    session.tokens = {
      accessToken: json.access_token,
      // RFC 6749 §6: the server MAY omit a new refresh token; then keep the old one.
      refreshToken: json.refresh_token ?? session.tokens?.refreshToken,
      expiresAt: Date.now() + (Number(json.expires_in) || 3600) * 1000,
      scope: json.scope,
    };
  }

  /**
   * Refresh with single-flight: concurrent requests share one refresh call.
   * Without this, two parallel requests would both present the same refresh
   * token, and the server's reuse detection would revoke the whole grant.
   */
  function refresh(session) {
    session.refreshing ??= (async () => {
      if (!session.tokens?.refreshToken) throw new OAuthClientError('login_required', 'No refresh token');
      try {
        storeTokens(session, await tokenRequest({ grant_type: 'refresh_token', refresh_token: session.tokens.refreshToken }));
      } catch (err) {
        if (err.code === 'invalid_grant') delete session.tokens; // grant is dead; user must sign in again
        throw err;
      }
    })().finally(() => {
      session.refreshing = null;
    });
    return session.refreshing;
  }

  async function validAccessToken(session) {
    if (!session.tokens) throw new OAuthClientError('login_required', 'Not signed in');
    if (session.tokens.expiresAt - REFRESH_SKEW_MS <= Date.now()) await refresh(session);
    return session.tokens.accessToken;
  }

  async function callApi(session) {
    const doCall = async () => fetch(config.resourceUrl, { headers: { Authorization: `Bearer ${await validAccessToken(session)}` } });
    let r = await doCall();
    // The token may have been revoked/expired early server-side: refresh once and retry.
    if (r.status === 401 && /invalid_token/.test(r.headers.get('www-authenticate') ?? '')) {
      await refresh(session);
      r = await doCall();
    }
    return { status: r.status, body: await r.json().catch(() => null) };
  }

  async function revokeAll(session) {
    const md = await getMetadata();
    const { refreshToken, accessToken } = session.tokens ?? {};
    const errors = [];
    // Revoke the refresh token first: that kills the whole grant on servers that
    // support it. Then the access token, in case the server does not cascade.
    for (const [token, hint] of [[refreshToken, 'refresh_token'], [accessToken, 'access_token']]) {
      if (!token || !md.revocation_endpoint) continue;
      try {
        await postForm(md.revocation_endpoint, { token, token_type_hint: hint });
      } catch (err) {
        errors.push(`${hint}: ${err.message}`);
      }
    }
    return errors;
  }

  // ───────────── routes ─────────────

  const server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      if (res.headersSent) return res.destroy();
      if (!(err instanceof OAuthClientError)) console.error(err);
      sendHtml(res, err instanceof OAuthClientError ? 400 : 500, layout(`<p class="err">Error: ${escapeHtml(err.message)}</p><p><a href="/">Home</a></p>`));
    });
  });

  async function handle(req, res) {
    const url = new URL(req.url, 'http://internal');
    if (req.method === 'POST') await readBody(req); // drain; our forms carry no fields
    const session = getSession(req, res);

    switch (`${req.method} ${url.pathname}`) {
      case 'GET /':
        return sendHtml(res, 200, homePage(session));

      case 'GET /login': {
        const md = await getMetadata();
        const verifier = generateCodeVerifier();
        // state: CSRF protection for the callback, tied to this browser session.
        session.authTx = { state: randomToken(), verifier, createdAt: Date.now() };
        const authUrl = new URL(md.authorization_endpoint);
        authUrl.search = new URLSearchParams({
          response_type: 'code',
          client_id: config.clientId,
          redirect_uri: config.redirectUri,
          scope: config.scope,
          state: session.authTx.state,
          code_challenge: computeS256Challenge(verifier),
          code_challenge_method: 'S256',
        }).toString();
        return redirect(res, authUrl.toString());
      }

      case 'GET /callback': {
        const p = url.searchParams;
        const tx = session.authTx;
        delete session.authTx; // single use, success or failure

        if (!tx || !p.get('state') || p.get('state') !== tx.state) throw new OAuthClientError('invalid_state', 'State mismatch — possible CSRF; start the login again.');
        if (Date.now() - tx.createdAt > AUTH_TX_TTL_MS) throw new OAuthClientError('expired', 'Login took too long; start again.');

        const md = await getMetadata();
        // RFC 9207: confirm the response came from the server we sent the user to.
        if (md.authorization_response_iss_parameter_supported ? p.get('iss') !== md.issuer : p.has('iss') && p.get('iss') !== md.issuer) {
          throw new OAuthClientError('invalid_issuer', 'Authorization response issuer mismatch (mix-up attack?)');
        }
        if (p.get('error')) throw new OAuthClientError(p.get('error'), p.get('error_description') ?? '');
        if (!p.get('code')) throw new OAuthClientError('invalid_response', 'Missing code');

        const json = await tokenRequest({ grant_type: 'authorization_code', code: p.get('code'), redirect_uri: config.redirectUri, code_verifier: tx.verifier });

        // New session id after login prevents session fixation.
        sessions.delete(session.id);
        storeTokens(newSession(res), json);
        return redirect(res, '/');
      }

      case 'POST /call-api': {
        session.lastApi = await callApi(session);
        return redirect(res, '/');
      }

      case 'POST /refresh':
        await refresh(session);
        return redirect(res, '/');

      case 'POST /logout': {
        const errors = await revokeAll(session);
        destroySession(session, res);
        if (errors.length) console.warn('Revocation problems:', errors);
        return redirect(res, '/');
      }

      default:
        return send(res, 404, 'Not Found');
    }
  }

  return Object.assign(server, { sessions, refresh, callApi });
}

// ───────────── HTML ─────────────

function layout(body) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Demo client</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:640px;margin:48px auto;padding:0 16px;color:#222}
form{display:inline}button{padding:6px 14px;margin-right:6px}pre{background:#f5f5f5;padding:12px;overflow:auto}.err{color:#b00020}</style>
</head><body><h1>Demo client</h1>${body}</body></html>`;
}

const mask = (t) => (t ? `${t.slice(0, 6)}…${t.slice(-4)}` : '—');

function homePage(session) {
  if (!session.tokens) return layout('<p>You are signed out.</p><p><a href="/login">Sign in with the authorization server</a></p>');
  const t = session.tokens;
  const secs = Math.round((t.expiresAt - Date.now()) / 1000);
  return layout(`<p>Signed in. Scope: <code>${escapeHtml(t.scope ?? '')}</code></p>
<pre>access_token  ${escapeHtml(mask(t.accessToken))}  (expires in ${secs}s)
refresh_token ${escapeHtml(mask(t.refreshToken))}</pre>
<form method="post" action="/call-api"><button>Call /api/me</button></form>
<form method="post" action="/refresh"><button>Refresh tokens</button></form>
<form method="post" action="/logout"><button>Sign out (revoke)</button></form>
${session.lastApi ? `<h3>Last API response (${session.lastApi.status})</h3><pre>${escapeHtml(JSON.stringify(session.lastApi.body, null, 2))}</pre>` : ''}`);
}
