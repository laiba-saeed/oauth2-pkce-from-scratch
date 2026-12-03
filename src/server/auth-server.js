// OAuth 2.0 Authorization Server + a tiny protected resource, built on node:http only.
//
// Endpoints
//   GET  /.well-known/oauth-authorization-server   RFC 8414 metadata
//   GET  /authorize                                 RFC 6749 §4.1.1 + RFC 7636 §4.3 (validates, shows login/consent)
//   POST /authorize                                 user decision -> redirect with code (+ iss, RFC 9207)
//   POST /token                                     authorization_code & refresh_token grants
//   POST /revoke                                    RFC 7009 token revocation
//   GET  /api/me                                    protected resource, RFC 6750 bearer tokens
//
// Storage is in-memory. Tokens are opaque random strings; only their SHA-256
// hashes are stored, so a leaked store does not leak usable tokens.

import http from 'node:http';
import { createHash, randomUUID, scryptSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { randomToken, verifyCodeChallenge, isValidS256Challenge } from '../lib/pkce.js';
import {
  readBody, parseParams, send, sendJson, sendHtml, redirect, parseBasicAuth, escapeHtml, HttpError,
} from '../lib/http.js';

const sha256 = (s) => createHash('sha256').update(s).digest('hex');

const safeEqual = (a, b) => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

export function hashPassword(password, salt = randomBytes(16)) {
  return { salt, hash: scryptSync(password, salt, 32) };
}

function verifyPassword(password, { salt, hash }) {
  return timingSafeEqual(scryptSync(password, salt, 32), hash);
}

/** An error that should be rendered in OAuth's JSON error format (RFC 6749 §5.2). */
class OAuthError extends Error {
  constructor(code, description, status = 400, headers = {}) {
    super(description ?? code);
    this.code = code;
    this.description = description;
    this.status = status;
    this.headers = headers;
  }
}

const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };

const parseScope = (s) => [...new Set((s ?? '').split(' ').filter(Boolean))];

/**
 * @param {object} opts
 * @param {string} [opts.issuer]  Base URL. If omitted, derived from the listening port (handy for tests).
 * @param {Record<string, {name?:string, redirectUris:string[], scopes:string[], secret?:string}>} opts.clients
 * @param {Record<string, {password:string, name:string}>} opts.users
 * @param {{code?:number, access?:number, refresh?:number, pending?:number}} [opts.ttl]  seconds
 * @param {() => number} [opts.now]  clock in ms, injectable for tests
 */
export function createAuthServer(opts) {
  const now = opts.now ?? (() => Date.now());
  const TTL = { code: 60, access: 600, refresh: 14 * 86400, pending: 600, ...opts.ttl };

  // Hash client secrets and user passwords once at startup; plaintext is never kept.
  const clients = new Map(
    Object.entries(opts.clients).map(([id, c]) => [
      id,
      { id, name: c.name ?? id, redirectUris: c.redirectUris, scopes: c.scopes, secretHash: c.secret ? sha256(c.secret) : null },
    ]),
  );
  const users = new Map(
    Object.entries(opts.users).map(([username, u]) => [username, { id: username, name: u.name, credential: hashPassword(u.password) }]),
  );
  // Used to spend roughly the same time on unknown usernames, so login timing doesn't reveal which usernames exist.
  const dummyCredential = hashPassword('dummy');

  const store = {
    pending: new Map(), // requestId -> validated authorization request awaiting user decision
    codes: new Map(), // sha256(code) -> code record
    access: new Map(), // sha256(access_token) -> token record
    refresh: new Map(), // sha256(refresh_token) -> token record
    families: new Map(), // grant id -> { tokens:Set<hash>, revoked, expiresAt, ... }
  };

  const server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      if (res.headersSent) return res.destroy();
      if (err instanceof OAuthError) {
        sendJson(res, err.status, { error: err.code, ...(err.description && { error_description: err.description }) }, { ...NO_STORE, ...err.headers });
      } else if (err instanceof HttpError) {
        send(res, err.status, err.message);
      } else {
        console.error(err);
        send(res, 500, 'Internal Server Error');
      }
    });
  });

  const issuer = () => opts.issuer ?? `http://127.0.0.1:${server.address().port}`;

  function metadata() {
    const iss = issuer();
    const authMethods = ['none', 'client_secret_basic', 'client_secret_post'];
    return {
      issuer: iss,
      authorization_endpoint: `${iss}/authorize`,
      token_endpoint: `${iss}/token`,
      revocation_endpoint: `${iss}/revoke`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: authMethods,
      revocation_endpoint_auth_methods_supported: authMethods,
      scopes_supported: [...new Set([...clients.values()].flatMap((c) => c.scopes))],
      authorization_response_iss_parameter_supported: true,
    };
  }

  async function handle(req, res) {
    const url = new URL(req.url, 'http://internal');
    const route = `${req.method} ${url.pathname}`;
    switch (route) {
      case 'GET /.well-known/oauth-authorization-server':
        return sendJson(res, 200, metadata());
      case 'GET /authorize':
        return authorizeGet(url, res);
      case 'POST /authorize':
        return authorizePost(req, res);
      case 'POST /token':
        return token(req, res);
      case 'POST /revoke':
        return revoke(req, res);
      case 'GET /api/me':
        return apiMe(req, res);
      default:
        return send(res, 404, 'Not Found');
    }
  }

  // ───────────────────────────── /authorize ─────────────────────────────

  function errorPage(res, status, message) {
    sendHtml(res, status, page('Authorization error', `<p class="err">${escapeHtml(message)}</p>`));
  }

  function redirectWithParams(res, redirectUri, params) {
    const target = new URL(redirectUri);
    for (const [k, v] of Object.entries(params)) if (v !== undefined) target.searchParams.set(k, v);
    target.searchParams.set('iss', issuer()); // RFC 9207: defends against mix-up attacks
    redirect(res, target.toString());
  }

  function authorizeGet(url, res) {
    const { params, duplicates } = parseParams(url.search);

    // Step 1: establish a trustworthy redirect target. Until client_id and
    // redirect_uri are verified we MUST NOT redirect (open-redirect risk,
    // RFC 6749 §4.1.2.1) — show an error to the user instead.
    if (duplicates.includes('client_id') || duplicates.includes('redirect_uri')) {
      return errorPage(res, 400, 'Duplicate client_id or redirect_uri parameter.');
    }
    const client = params.client_id && clients.get(params.client_id);
    if (!client) return errorPage(res, 400, 'Unknown client_id.');

    let redirectUri = params.redirect_uri;
    if (!redirectUri) {
      if (client.redirectUris.length !== 1) return errorPage(res, 400, 'redirect_uri is required for this client.');
      redirectUri = client.redirectUris[0];
    } else if (!client.redirectUris.includes(redirectUri)) {
      // Exact string match — no prefix or wildcard matching.
      return errorPage(res, 400, 'redirect_uri is not registered for this client.');
    }

    // Step 2: everything else is reported back to the client via redirect.
    const fail = (error, description) => redirectWithParams(res, redirectUri, { error, error_description: description, state: params.state });

    if (duplicates.length) return fail('invalid_request', `Duplicate parameter(s): ${duplicates.join(', ')}`);
    if (params.response_type !== 'code') return fail('unsupported_response_type', 'Only response_type=code is supported.');
    if (!params.code_challenge) return fail('invalid_request', 'PKCE is required: code_challenge is missing.');
    if ((params.code_challenge_method ?? 'plain') !== 'S256') return fail('invalid_request', 'code_challenge_method must be S256.');
    if (!isValidS256Challenge(params.code_challenge)) return fail('invalid_request', 'Malformed code_challenge.');

    const requested = params.scope ? parseScope(params.scope) : client.scopes;
    if (!requested.length || requested.some((s) => !client.scopes.includes(s))) return fail('invalid_scope', 'Requested scope is not allowed.');

    // Store the *validated* request server-side. The consent form only carries
    // an unguessable, single-use id, so the POST can't be forged with other params.
    const requestId = randomToken();
    store.pending.set(requestId, {
      clientId: client.id,
      redirectUri,
      redirectUriSent: Boolean(params.redirect_uri),
      scope: requested.join(' '),
      state: params.state,
      codeChallenge: params.code_challenge,
      expiresAt: now() + TTL.pending * 1000,
      attempts: 0,
    });
    sendHtml(res, 200, consentPage(requestId, client, requested));
  }

  async function authorizePost(req, res) {
    const { params } = parseParams(await readBody(req));
    const pending = params.request_id && store.pending.get(params.request_id);
    if (!pending || pending.expiresAt <= now()) {
      store.pending.delete(params.request_id);
      return errorPage(res, 400, 'This authorization request has expired. Please start again from the application.');
    }
    const client = clients.get(pending.clientId);

    if (params.decision !== 'approve') {
      store.pending.delete(params.request_id);
      return redirectWithParams(res, pending.redirectUri, { error: 'access_denied', error_description: 'The user denied the request.', state: pending.state });
    }

    const user = users.get(params.username ?? '');
    const ok = verifyPassword(params.password ?? '', user ? user.credential : dummyCredential) && Boolean(user);
    if (!ok) {
      if (++pending.attempts >= 5) {
        store.pending.delete(params.request_id);
        return redirectWithParams(res, pending.redirectUri, { error: 'access_denied', error_description: 'Too many failed login attempts.', state: pending.state });
      }
      return sendHtml(res, 401, consentPage(params.request_id, client, pending.scope.split(' '), 'Invalid username or password.'));
    }

    store.pending.delete(params.request_id); // single use

    const code = randomToken();
    store.codes.set(sha256(code), {
      clientId: pending.clientId,
      userId: user.id,
      redirectUri: pending.redirectUri,
      redirectUriSent: pending.redirectUriSent,
      scope: pending.scope,
      codeChallenge: pending.codeChallenge,
      expiresAt: now() + TTL.code * 1000,
      used: false,
      familyId: null,
    });
    redirectWithParams(res, pending.redirectUri, { code, state: pending.state });
  }

  // ───────────────────────────── client authentication ─────────────────────────────

  function readFormRequest(req, body) {
    const type = (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/x-www-form-urlencoded') {
      throw new OAuthError('invalid_request', 'Content-Type must be application/x-www-form-urlencoded.');
    }
    const { params, duplicates } = parseParams(body);
    if (duplicates.length) throw new OAuthError('invalid_request', `Duplicate parameter(s): ${duplicates.join(', ')}`);
    return params;
  }

  /** RFC 6749 §2.3 — public clients send only client_id; confidential clients must prove their secret. */
  function authenticateClient(req, params) {
    const invalidClient = (msg) => new OAuthError('invalid_client', msg, 401, { 'WWW-Authenticate': 'Basic realm="oauth"' });
    const authz = req.headers.authorization;
    let clientId;
    let secret;
    if (authz) {
      const basic = parseBasicAuth(authz);
      if (!basic) throw invalidClient('Malformed Authorization header.');
      if (params.client_secret) throw new OAuthError('invalid_request', 'Use only one client authentication method.');
      if (params.client_id && params.client_id !== basic.id) throw new OAuthError('invalid_request', 'client_id mismatch.');
      ({ id: clientId, secret } = basic);
    } else {
      clientId = params.client_id;
      secret = params.client_secret;
    }

    const client = clientId && clients.get(clientId);
    if (!client) throw invalidClient('Unknown client.');
    if (client.secretHash) {
      if (!secret || !safeEqual(sha256(secret), client.secretHash)) throw invalidClient('Client authentication failed.');
    } else if (secret) {
      throw invalidClient('Public clients must not send a client secret.');
    }
    return client;
  }

  // ───────────────────────────── tokens ─────────────────────────────

  // A "family" is everything issued from one authorization grant: the access
  // and refresh tokens from the code exchange plus every rotated successor.
  // Revoking the family revokes the whole grant in one go.
  function newFamily(clientId, userId, scope) {
    const family = { id: randomUUID(), clientId, userId, scope, revoked: false, expiresAt: now() + TTL.refresh * 1000, tokens: new Set() };
    store.families.set(family.id, family);
    return family;
  }

  function revokeFamily(familyId) {
    const family = store.families.get(familyId);
    if (!family) return;
    family.revoked = true;
    for (const h of family.tokens) {
      store.access.delete(h);
      store.refresh.delete(h);
    }
  }

  function issueTokens(family, scope) {
    const accessToken = randomToken();
    const refreshToken = randomToken();
    const ah = sha256(accessToken);
    const rh = sha256(refreshToken);
    const base = { familyId: family.id, clientId: family.clientId, userId: family.userId, scope };
    store.access.set(ah, { ...base, expiresAt: now() + TTL.access * 1000 });
    // Refresh tokens share the family's absolute expiry, so rotation can't extend a session forever.
    store.refresh.set(rh, { ...base, expiresAt: family.expiresAt, rotated: false });
    family.tokens.add(ah).add(rh);
    return { access_token: accessToken, token_type: 'Bearer', expires_in: TTL.access, refresh_token: refreshToken, scope };
  }

  async function token(req, res) {
    const params = readFormRequest(req, await readBody(req));
    const client = authenticateClient(req, params);

    let result;
    switch (params.grant_type) {
      case 'authorization_code':
        result = exchangeCode(client, params);
        break;
      case 'refresh_token':
        result = refreshGrant(client, params);
        break;
      case undefined:
        throw new OAuthError('invalid_request', 'grant_type is required.');
      default:
        throw new OAuthError('unsupported_grant_type', `Unsupported grant_type: ${params.grant_type}`);
    }
    sendJson(res, 200, result, NO_STORE);
  }

  function exchangeCode(client, { code, redirect_uri, code_verifier }) {
    if (!code) throw new OAuthError('invalid_request', 'code is required.');
    if (!code_verifier) throw new OAuthError('invalid_request', 'code_verifier is required (PKCE).');

    const record = store.codes.get(sha256(code));
    if (!record) throw new OAuthError('invalid_grant', 'Invalid authorization code.');

    // RFC 6749 §4.1.2: a code used twice means it leaked — revoke what it already produced.
    if (record.used) {
      if (record.familyId) revokeFamily(record.familyId);
      throw new OAuthError('invalid_grant', 'Authorization code has already been used.');
    }
    record.used = true; // one presentation only, whether or not the checks below pass

    if (record.expiresAt <= now()) throw new OAuthError('invalid_grant', 'Authorization code has expired.');
    if (record.clientId !== client.id) throw new OAuthError('invalid_grant', 'Authorization code was issued to another client.');
    // §4.1.3: if redirect_uri was in the authorization request it must be present and identical here.
    const redirectOk = record.redirectUriSent ? redirect_uri === record.redirectUri : !redirect_uri || redirect_uri === record.redirectUri;
    if (!redirectOk) throw new OAuthError('invalid_grant', 'redirect_uri does not match the authorization request.');
    if (!verifyCodeChallenge(code_verifier, record.codeChallenge, 'S256')) throw new OAuthError('invalid_grant', 'PKCE verification failed.');

    const family = newFamily(client.id, record.userId, record.scope);
    record.familyId = family.id;
    return issueTokens(family, record.scope);
  }

  function refreshGrant(client, params) {
    if (!params.refresh_token) throw new OAuthError('invalid_request', 'refresh_token is required.');
    const record = store.refresh.get(sha256(params.refresh_token));
    if (!record) throw new OAuthError('invalid_grant', 'Invalid refresh token.');
    if (record.clientId !== client.id) throw new OAuthError('invalid_grant', 'Refresh token was issued to another client.');

    const family = store.families.get(record.familyId);
    if (!family || family.revoked) throw new OAuthError('invalid_grant', 'Refresh token has been revoked.');

    // Rotation with reuse detection: a rotated token coming back means two
    // parties hold it (the client and an attacker). We can't tell which is
    // legitimate, so the whole grant is revoked.
    if (record.rotated) {
      revokeFamily(record.familyId);
      throw new OAuthError('invalid_grant', 'Refresh token reuse detected; grant revoked.');
    }
    if (record.expiresAt <= now()) throw new OAuthError('invalid_grant', 'Refresh token has expired.');

    // §6: the requested scope may narrow but never widen the original grant.
    let scope = record.scope;
    if (params.scope) {
      const requested = parseScope(params.scope);
      const granted = family.scope.split(' ');
      if (requested.some((s) => !granted.includes(s))) throw new OAuthError('invalid_scope', 'Requested scope exceeds the original grant.');
      scope = requested.join(' ');
    }

    record.rotated = true;
    return issueTokens(family, scope);
  }

  // ───────────────────────────── /revoke (RFC 7009) ─────────────────────────────

  async function revoke(req, res) {
    const params = readFormRequest(req, await readBody(req));
    const client = authenticateClient(req, params);
    if (!params.token) throw new OAuthError('invalid_request', 'token is required.');

    const h = sha256(params.token);
    // token_type_hint only decides lookup order (§2.1); we still search both stores.
    const order = params.token_type_hint === 'access_token' ? ['access', 'refresh'] : ['refresh', 'access'];
    for (const kind of order) {
      const record = store[kind].get(h);
      if (!record) continue;
      // Tokens of another client are left alone. We answer 200 regardless so
      // the endpoint can't be used to probe whether a token exists.
      if (record.clientId !== client.id) break;
      if (kind === 'refresh') {
        revokeFamily(record.familyId); // §2.1: revoking a refresh token also revokes access tokens from the same grant
      } else {
        store.access.delete(h);
        store.families.get(record.familyId)?.tokens.delete(h);
      }
      break;
    }
    // §2.2: 200 for revoked *and* for unknown/invalid tokens — the client's goal (token unusable) is met either way.
    send(res, 200, '', NO_STORE);
  }

  // ───────────────────────────── protected resource (RFC 6750) ─────────────────────────────

  function apiMe(req, res) {
    const challenge = (attrs) => ({ 'WWW-Authenticate': `Bearer realm="api"${attrs ? ', ' + attrs : ''}` });
    const m = /^Bearer\s+([A-Za-z0-9\-._~+/]+=*)$/i.exec(req.headers.authorization ?? '');
    if (!m) return sendJson(res, 401, { error: 'invalid_request' }, challenge()); // §3.1: no error code when credentials are simply absent

    const record = store.access.get(sha256(m[1]));
    const family = record && store.families.get(record.familyId);
    if (!record || !family || family.revoked || record.expiresAt <= now()) {
      return sendJson(res, 401, { error: 'invalid_token' }, challenge('error="invalid_token", error_description="The access token is invalid, expired, or revoked"'));
    }
    if (!record.scope.split(' ').includes('profile')) {
      return sendJson(res, 403, { error: 'insufficient_scope' }, challenge('error="insufficient_scope", scope="profile"'));
    }
    const user = users.get(record.userId);
    sendJson(res, 200, { sub: user.id, name: user.name, scope: record.scope, client_id: record.clientId }, NO_STORE);
  }

  // ───────────────────────────── housekeeping ─────────────────────────────

  /** Drop expired records. Used codes are kept a little past expiry so replay is still detected. */
  function sweep() {
    const t = now();
    for (const [k, v] of store.pending) if (v.expiresAt <= t) store.pending.delete(k);
    for (const [k, v] of store.codes) if (v.expiresAt + 10 * 60_000 <= t) store.codes.delete(k);
    for (const [k, v] of store.access) if (v.expiresAt <= t) store.access.delete(k);
    for (const [k, f] of store.families) {
      if (f.expiresAt <= t) {
        revokeFamily(k);
        store.families.delete(k);
      }
    }
  }
  const sweeper = setInterval(sweep, 60_000).unref();
  server.on('close', () => clearInterval(sweeper));

  return Object.assign(server, { sweep, store, metadata });
}

// ───────────────────────────── HTML ─────────────────────────────

function page(title, body) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:420px;margin:48px auto;padding:0 16px;color:#222}
input{display:block;width:100%;padding:8px;margin:4px 0 12px;box-sizing:border-box}
button{padding:8px 16px;margin-right:8px}.err{color:#b00020}code{background:#f3f3f3;padding:1px 4px}</style>
</head><body>${body}</body></html>`;
}

function consentPage(requestId, client, scopes, error) {
  return page(
    'Sign in',
    `<h1>Sign in</h1>
<p><strong>${escapeHtml(client.name)}</strong> wants access to: ${scopes.map((s) => `<code>${escapeHtml(s)}</code>`).join(' ')}</p>
${error ? `<p class="err">${escapeHtml(error)}</p>` : ''}
<form method="post" action="/authorize">
  <input type="hidden" name="request_id" value="${escapeHtml(requestId)}">
  <label>Username <input name="username" autocomplete="username"></label>
  <label>Password <input name="password" type="password" autocomplete="current-password"></label>
  <button name="decision" value="approve">Sign in &amp; allow</button>
  <button name="decision" value="deny">Deny</button>
</form>`,
  );
}
