import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createAuthServer } from '../src/server/auth-server.js';
import { createClientApp } from '../src/client/client-app.js';
import { generateCodeVerifier, computeS256Challenge } from '../src/lib/pkce.js';
import { encodeBasicAuth } from '../src/lib/http.js';

const REDIRECT = 'http://localhost:3000/callback';

// ───────────── helpers ─────────────

async function startAuth(t, extra = {}) {
  const clock = { t: Date.now() };
  const server = createAuthServer({
    clients: {
      'demo-client': { redirectUris: [REDIRECT], scopes: ['profile', 'read'] },
      'other-client': { redirectUris: ['http://localhost:4000/cb'], scopes: ['profile'] },
      'conf-client': { redirectUris: ['http://localhost:5000/cb'], scopes: ['profile'], secret: 's3cret' },
    },
    users: { alice: { password: 'wonderland', name: 'Alice' } },
    now: () => clock.t,
    ...extra,
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => server.close(r)));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { server, base, clock };
}

function authorizeUrl(base, overrides = {}) {
  const verifier = overrides.verifier ?? generateCodeVerifier();
  const params = {
    response_type: 'code',
    client_id: 'demo-client',
    redirect_uri: REDIRECT,
    scope: 'profile read',
    state: 'st4te',
    code_challenge: computeS256Challenge(verifier),
    code_challenge_method: 'S256',
    ...overrides.params,
  };
  for (const k of Object.keys(params)) if (params[k] === null) delete params[k];
  return { url: `${base}/authorize?${new URLSearchParams(params)}`, verifier };
}

/** Drive /authorize as a user would, returning the redirect back to the client. */
async function getCode(base, overrides = {}) {
  const { url, verifier } = authorizeUrl(base, overrides);
  const page = await fetch(url, { redirect: 'manual' });
  assert.equal(page.status, 200, 'consent page');
  const requestId = /name="request_id" value="([^"]+)"/.exec(await page.text())[1];
  const r = await fetch(`${base}/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request_id: requestId, username: 'alice', password: 'wonderland', decision: 'approve', ...overrides.form }),
    redirect: 'manual',
  });
  const location = r.headers.get('location') && new URL(r.headers.get('location'));
  return { status: r.status, location, code: location?.searchParams.get('code'), verifier };
}

async function post(base, path, params, headers = {}) {
  const r = await fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
    body: new URLSearchParams(params),
  });
  const text = await r.text();
  return { status: r.status, headers: r.headers, body: text ? JSON.parse(text) : null };
}

const exchange = (base, code, verifier, extra = {}) =>
  post(base, '/token', { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier, client_id: 'demo-client', ...extra });

const refreshWith = (base, refresh_token, extra = {}) => post(base, '/token', { grant_type: 'refresh_token', refresh_token, client_id: 'demo-client', ...extra });

const revoke = (base, token, hint, client_id = 'demo-client') => post(base, '/revoke', { token, client_id, ...(hint && { token_type_hint: hint }) });

const me = (base, token) => fetch(`${base}/api/me`, { headers: { Authorization: `Bearer ${token}` } });

async function login(base) {
  const { code, verifier } = await getCode(base);
  const res = await exchange(base, code, verifier);
  assert.equal(res.status, 200);
  return res.body;
}

// ───────────── authorization endpoint ─────────────

test('metadata advertises PKCE S256 and the endpoints', async (t) => {
  const { base } = await startAuth(t);
  const md = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();
  assert.equal(md.issuer, base);
  assert.deepEqual(md.code_challenge_methods_supported, ['S256']);
  assert.equal(md.revocation_endpoint, `${base}/revoke`);
});

test('happy path: code -> tokens -> protected resource', async (t) => {
  const { base } = await startAuth(t);
  const { location, code, verifier } = await getCode(base);
  assert.equal(location.origin + location.pathname, REDIRECT);
  assert.equal(location.searchParams.get('state'), 'st4te');
  assert.equal(location.searchParams.get('iss'), base);

  const res = await exchange(base, code, verifier);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.body.token_type, 'Bearer');
  assert.equal(res.body.scope, 'profile read');
  assert.ok(res.body.access_token && res.body.refresh_token);

  const r = await me(base, res.body.access_token);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).sub, 'alice');
});

test('unregistered redirect_uri or client_id is NOT redirected to', async (t) => {
  const { base } = await startAuth(t);
  for (const params of [{ redirect_uri: 'https://evil.example/cb' }, { redirect_uri: REDIRECT + '/x' }, { client_id: 'nope' }]) {
    const r = await fetch(authorizeUrl(base, { params }).url, { redirect: 'manual' });
    assert.equal(r.status, 400);
    assert.equal(r.headers.get('location'), null);
  }
});

test('PKCE is mandatory and only S256 is accepted', async (t) => {
  const { base } = await startAuth(t);
  for (const params of [{ code_challenge: null }, { code_challenge_method: 'plain' }, { code_challenge_method: null }, { code_challenge: 'too-short' }]) {
    const r = await fetch(authorizeUrl(base, { params }).url, { redirect: 'manual' });
    assert.equal(r.status, 302);
    const loc = new URL(r.headers.get('location'));
    assert.equal(loc.searchParams.get('error'), 'invalid_request');
    assert.equal(loc.searchParams.get('state'), 'st4te');
  }
});

test('other authorization request errors are redirected back', async (t) => {
  const { base } = await startAuth(t);
  const cases = [
    [{ response_type: 'token' }, 'unsupported_response_type'],
    [{ scope: 'profile admin' }, 'invalid_scope'],
  ];
  for (const [params, error] of cases) {
    const r = await fetch(authorizeUrl(base, { params }).url, { redirect: 'manual' });
    assert.equal(new URL(r.headers.get('location')).searchParams.get('error'), error);
  }
  const dup = await fetch(authorizeUrl(base).url + '&state=again', { redirect: 'manual' });
  assert.equal(new URL(dup.headers.get('location')).searchParams.get('error'), 'invalid_request');
});

test('user denial and bad password', async (t) => {
  const { base } = await startAuth(t);
  const denied = await getCode(base, { form: { decision: 'deny' } });
  assert.equal(denied.location.searchParams.get('error'), 'access_denied');

  const bad = await getCode(base, { form: { password: 'wrong' } });
  assert.equal(bad.status, 401);
  assert.equal(bad.code, undefined);
});

test('consent request ids are single-use', async (t) => {
  const { base } = await startAuth(t);
  const page = await fetch(authorizeUrl(base).url);
  const requestId = /name="request_id" value="([^"]+)"/.exec(await page.text())[1];
  const submit = () =>
    fetch(`${base}/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ request_id: requestId, username: 'alice', password: 'wonderland', decision: 'approve' }),
      redirect: 'manual',
    });
  assert.equal((await submit()).status, 302);
  assert.equal((await submit()).status, 400);
});

// ───────────── token endpoint: code exchange ─────────────

test('wrong code_verifier fails, and the code is then burned', async (t) => {
  const { base } = await startAuth(t);
  const { code, verifier } = await getCode(base);
  const bad = await exchange(base, code, generateCodeVerifier());
  assert.equal(bad.status, 400);
  assert.equal(bad.body.error, 'invalid_grant');
  assert.equal((await exchange(base, code, verifier)).body.error, 'invalid_grant');
});

test('missing code_verifier is invalid_request', async (t) => {
  const { base } = await startAuth(t);
  const { code } = await getCode(base);
  const r = await post(base, '/token', { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, client_id: 'demo-client' });
  assert.equal(r.body.error, 'invalid_request');
});

test('code replay revokes tokens issued from the first exchange', async (t) => {
  const { base } = await startAuth(t);
  const { code, verifier } = await getCode(base);
  const first = await exchange(base, code, verifier);
  assert.equal(first.status, 200);
  const replay = await exchange(base, code, verifier);
  assert.equal(replay.body.error, 'invalid_grant');
  assert.equal((await me(base, first.body.access_token)).status, 401);
  assert.equal((await refreshWith(base, first.body.refresh_token)).body.error, 'invalid_grant');
});

test('expired code is rejected', async (t) => {
  const { base, clock } = await startAuth(t);
  const { code, verifier } = await getCode(base);
  clock.t += 61_000;
  assert.equal((await exchange(base, code, verifier)).body.error, 'invalid_grant');
});

test('code is bound to client and redirect_uri', async (t) => {
  const { base } = await startAuth(t);
  let g = await getCode(base);
  assert.equal((await exchange(base, g.code, g.verifier, { client_id: 'other-client' })).body.error, 'invalid_grant');
  g = await getCode(base);
  assert.equal((await exchange(base, g.code, g.verifier, { redirect_uri: 'http://localhost:3000/other' })).body.error, 'invalid_grant');
});

test('token endpoint request validation', async (t) => {
  const { base } = await startAuth(t);
  assert.equal((await post(base, '/token', { client_id: 'demo-client' })).body.error, 'invalid_request');
  assert.equal((await post(base, '/token', { grant_type: 'password', client_id: 'demo-client' })).body.error, 'unsupported_grant_type');
  const unknown = await post(base, '/token', { grant_type: 'authorization_code', client_id: 'ghost' });
  assert.equal(unknown.status, 401);
  assert.equal(unknown.body.error, 'invalid_client');
  const json = await fetch(`${base}/token`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal((await json.json()).error, 'invalid_request');
});

test('confidential client must authenticate (basic or post)', async (t) => {
  const { base } = await startAuth(t);
  const flow = (form) => getCode(base, { params: { client_id: 'conf-client', redirect_uri: 'http://localhost:5000/cb', scope: 'profile' }, form });
  const tokenReq = (code, verifier, extra, headers) =>
    post(base, '/token', { grant_type: 'authorization_code', code, redirect_uri: 'http://localhost:5000/cb', code_verifier: verifier, ...extra }, headers);

  let g = await flow();
  assert.equal((await tokenReq(g.code, g.verifier, { client_id: 'conf-client' })).status, 401, 'no secret');
  g = await flow();
  assert.equal((await tokenReq(g.code, g.verifier, {}, { Authorization: encodeBasicAuth('conf-client', 'wrong') })).status, 401, 'bad secret');
  g = await flow();
  assert.equal((await tokenReq(g.code, g.verifier, {}, { Authorization: encodeBasicAuth('conf-client', 's3cret') })).status, 200, 'basic');
  g = await flow();
  assert.equal((await tokenReq(g.code, g.verifier, { client_id: 'conf-client', client_secret: 's3cret' })).status, 200, 'post');
});

// ───────────── refresh ─────────────

test('refresh rotates both tokens', async (t) => {
  const { base } = await startAuth(t);
  const tokens = await login(base);
  const r = await refreshWith(base, tokens.refresh_token);
  assert.equal(r.status, 200);
  assert.notEqual(r.body.refresh_token, tokens.refresh_token);
  assert.notEqual(r.body.access_token, tokens.access_token);
  assert.equal((await me(base, r.body.access_token)).status, 200);
});

test('reusing a rotated refresh token revokes the whole grant', async (t) => {
  const { base } = await startAuth(t);
  const tokens = await login(base);
  const rotated = (await refreshWith(base, tokens.refresh_token)).body;

  const reuse = await refreshWith(base, tokens.refresh_token);
  assert.equal(reuse.body.error, 'invalid_grant');
  // The legitimate holder of the *new* tokens is cut off too.
  assert.equal((await refreshWith(base, rotated.refresh_token)).body.error, 'invalid_grant');
  assert.equal((await me(base, rotated.access_token)).status, 401);
  assert.equal((await me(base, tokens.access_token)).status, 401);
});

test('refresh can narrow but not widen scope', async (t) => {
  const { base } = await startAuth(t);
  let tokens = await login(base);
  const narrowed = await refreshWith(base, tokens.refresh_token, { scope: 'read' });
  assert.equal(narrowed.body.scope, 'read');
  assert.equal((await me(base, narrowed.body.access_token)).status, 403, 'read-only token lacks profile scope');
  // Narrowing is per-token; the grant still allows going back to the original scope.
  const back = await refreshWith(base, narrowed.body.refresh_token, { scope: 'profile read' });
  assert.equal(back.status, 200);

  tokens = await login(base);
  assert.equal((await refreshWith(base, tokens.refresh_token, { scope: 'profile admin' })).body.error, 'invalid_scope');
});

test('refresh token is bound to its client', async (t) => {
  const { base } = await startAuth(t);
  const tokens = await login(base);
  assert.equal((await refreshWith(base, tokens.refresh_token, { client_id: 'other-client' })).body.error, 'invalid_grant');
});

test('access token expiry and absolute refresh lifetime', async (t) => {
  const { base, clock } = await startAuth(t, { ttl: { access: 60, refresh: 3600 } });
  const tokens = await login(base);
  clock.t += 61_000;
  const r = await me(base, tokens.access_token);
  assert.equal(r.status, 401);
  assert.match(r.headers.get('www-authenticate'), /error="invalid_token"/);

  const fresh = (await refreshWith(base, tokens.refresh_token)).body;
  clock.t += 3600_000; // past the grant's absolute lifetime, even though fresh was just rotated
  assert.equal((await refreshWith(base, fresh.refresh_token)).body.error, 'invalid_grant');
});

// ───────────── revocation ─────────────

test('revoking the refresh token kills the whole grant', async (t) => {
  const { base } = await startAuth(t);
  const tokens = await login(base);
  const r = await revoke(base, tokens.refresh_token, 'refresh_token');
  assert.equal(r.status, 200);
  assert.equal((await me(base, tokens.access_token)).status, 401);
  assert.equal((await refreshWith(base, tokens.refresh_token)).body.error, 'invalid_grant');
});

test('revoking an access token leaves the refresh token usable', async (t) => {
  const { base } = await startAuth(t);
  const tokens = await login(base);
  assert.equal((await revoke(base, tokens.access_token, 'access_token')).status, 200);
  assert.equal((await me(base, tokens.access_token)).status, 401);
  assert.equal((await refreshWith(base, tokens.refresh_token)).status, 200);
});

test('wrong token_type_hint still works; unknown tokens return 200', async (t) => {
  const { base } = await startAuth(t);
  const tokens = await login(base);
  assert.equal((await revoke(base, tokens.refresh_token, 'access_token')).status, 200);
  assert.equal((await refreshWith(base, tokens.refresh_token)).body.error, 'invalid_grant');
  assert.equal((await revoke(base, 'not-a-real-token')).status, 200);
});

test("a client cannot revoke another client's token", async (t) => {
  const { base } = await startAuth(t);
  const tokens = await login(base);
  assert.equal((await revoke(base, tokens.refresh_token, undefined, 'other-client')).status, 200);
  assert.equal((await refreshWith(base, tokens.refresh_token)).status, 200, 'still valid');
});

test('revocation requires client authentication and a token', async (t) => {
  const { base } = await startAuth(t);
  assert.equal((await post(base, '/revoke', { token: 'x' })).status, 401);
  assert.equal((await post(base, '/revoke', { client_id: 'demo-client' })).body.error, 'invalid_request');
});

test('resource server: missing bearer token gets a challenge', async (t) => {
  const { base } = await startAuth(t);
  const r = await fetch(`${base}/api/me`);
  assert.equal(r.status, 401);
  assert.match(r.headers.get('www-authenticate'), /^Bearer realm="api"$/);
});

// ───────────── end-to-end through the client app ─────────────

/** Minimal browser: follows redirects manually and keeps one cookie jar. */
function browser() {
  const jar = new Map();
  return async function go(url, { method = 'GET' } = {}) {
    for (let hops = 0; hops < 10; hops++) {
      const r = await fetch(url, { method, redirect: 'manual', headers: { Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; ') } });
      for (const c of r.headers.getSetCookie()) {
        const [pair] = c.split(';');
        const [k, v] = pair.split('=');
        if (/Max-Age=0/.test(c)) jar.delete(k);
        else jar.set(k, v);
      }
      if (r.status !== 302) return { status: r.status, url, html: await r.text() };
      url = new URL(r.headers.get('location'), url).toString();
      method = 'GET';
    }
    throw new Error('too many redirects');
  };
}

test('end-to-end: client app login, API call, refresh, logout with revocation', async (t) => {
  const config = { clientId: 'demo-client', scope: 'profile read' };
  const client = createClientApp(config);
  await new Promise((r) => client.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => client.close(r)));
  const clientBase = `http://127.0.0.1:${client.address().port}`;

  const { base, server } = await startAuth(t, {
    clients: { 'demo-client': { redirectUris: [`${clientBase}/callback`], scopes: ['profile', 'read'] } },
  });
  Object.assign(config, { issuer: base, redirectUri: `${clientBase}/callback`, resourceUrl: `${base}/api/me` });

  const go = browser();
  const consent = await go(`${clientBase}/login`);
  assert.equal(consent.status, 200);
  const requestId = /name="request_id" value="([^"]+)"/.exec(consent.html)[1];

  // Submit the consent form (POST with a body, so done by hand), then follow the redirect to the client.
  const submitted = await fetch(`${base}/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request_id: requestId, username: 'alice', password: 'wonderland', decision: 'approve' }),
    redirect: 'manual',
  });
  const home = await go(submitted.headers.get('location'));
  assert.match(home.html, /Signed in/);

  let page = await go(`${clientBase}/call-api`, { method: 'POST' });
  assert.match(page.html, /&quot;sub&quot;: &quot;alice&quot;/);

  const [session] = client.sessions.values();
  const before = session.tokens.refreshToken;
  page = await go(`${clientBase}/refresh`, { method: 'POST' });
  assert.notEqual(session.tokens.refreshToken, before);

  // Concurrent refreshes must share one request — otherwise reuse detection would revoke the grant.
  await Promise.all([client.refresh(session), client.refresh(session), client.refresh(session)]);
  assert.equal((await client.callApi(session)).status, 200);

  const { refreshToken } = session.tokens;
  page = await go(`${clientBase}/logout`, { method: 'POST' });
  assert.match(page.html, /signed out/);
  assert.equal(server.store.refresh.size, 0, 'grant revoked server-side');
  assert.equal((await refreshWith(base, refreshToken)).body.error, 'invalid_grant');
});

test('client rejects a callback with a forged state', async (t) => {
  const config = { clientId: 'demo-client', scope: 'profile read' };
  const client = createClientApp(config);
  await new Promise((r) => client.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => client.close(r)));
  const clientBase = `http://127.0.0.1:${client.address().port}`;
  const { base } = await startAuth(t);
  Object.assign(config, { issuer: base, redirectUri: `${clientBase}/callback`, resourceUrl: `${base}/api/me` });

  const go = browser();
  await go(`${clientBase}/`);
  const r = await go(`${clientBase}/callback?code=abc&state=attacker&iss=${encodeURIComponent(base)}`);
  assert.equal(r.status, 400);
  assert.match(r.html, /State mismatch/);
});
