# OAuth 2.0 + PKCE from scratch

A complete Authorization Code + PKCE flow built with **only Node.js built-ins** (`node:http`, `node:crypto`, `fetch`, `node:test`). It uses no OAuth, JWT, web-framework or cookie libraries, and has zero dependencies.

It has three parts:

| Part | File | What it does |
|---|---|---|
| Authorization server | [src/server/auth-server.js](src/server/auth-server.js) | Discovery, `/authorize` (login + consent), `/token` (code exchange and refresh), `/revoke` |
| Resource server | same file, `GET /api/me` | Checks bearer tokens (RFC 6750) |
| Client | [src/client/client-app.js](src/client/client-app.js) | Server-side web app: PKCE, state, callback, auto-refresh, logout with revocation |
| Primitives | [src/lib/](src/lib/) | base64url, PKCE, form and cookie parsing, Basic auth |

## Run it

```bash
npm start      # auth server on http://127.0.0.1:9000, client on http://localhost:3000
npm test       # 33 tests: unit tests plus full HTTP flows
```

Open http://localhost:3000 and sign in as **alice / wonderland**. Access tokens last 60 seconds in the demo, so you can watch refresh happen. If a port is taken, use `AUTH_PORT=9100 CLIENT_PORT=3100 npm start`.

## The flow

```
Browser            Client (3000)                       Auth server (9000)
  │ GET /login ───▶ verifier = random(32B)
  │                 challenge = b64url(sha256(verifier))
  │                 state = random; stored in session
  │ ◀── 302 /authorize?code_challenge=…&state=…
  │ ─────────────────────────────────────────────────▶ validate client + exact redirect_uri
  │                                                    login + consent
  │ ◀──────────────────── 302 /callback?code&state&iss
  │ GET /callback ─▶ check state and iss
  │                 POST /token (code, verifier) ─────▶ sha256(verifier) == challenge?
  │                 ◀──────────── access + refresh token (new grant "family")
  │                 rotate session id
  │                 … access token expires …
  │                 POST /token (refresh_token) ──────▶ rotate: old refresh token marked used
  │                 POST /revoke (refresh_token) ─────▶ revoke the whole family
```

## Security decisions worth knowing

**Authorization endpoint**
- `redirect_uri` must match a registered URI exactly. Until `client_id` and `redirect_uri` are verified, errors are shown to the user and never redirected (this prevents open redirects).
- PKCE is required, and only `S256` is accepted (`plain` is rejected, as in OAuth 2.1).
- The validated request is stored on the server. The consent form only carries a random, single-use `request_id`, so the POST can't be tampered with.
- The response includes `iss` (RFC 9207), and the client checks it to prevent mix-up attacks.
- The consent page sends `frame-ancestors 'none'` and `X-Frame-Options: DENY` to block clickjacking.
- After 5 failed logins the request is aborted. Unknown usernames still run scrypt, so timing doesn't reveal which accounts exist.

**Token endpoint**
- Codes are single-use, expire after 60 seconds, and are bound to the client, the `redirect_uri` and the challenge. A code used twice revokes every token it already produced (RFC 6749 §4.1.2).
- Refresh tokens rotate on every use. If an already-rotated token comes back, the whole grant is revoked (reuse detection).
- Grants have an absolute lifetime, so rotation can't keep a session alive forever.
- A refresh can narrow the scope but never widen it.
- Supports public clients (`none`) and confidential clients (`client_secret_basic` or `client_secret_post`). A public client that sends a secret is rejected.
- Duplicate parameters are rejected. Responses carry `Cache-Control: no-store`.
- Only SHA-256 hashes of tokens, codes and client secrets are stored.

**Revocation (RFC 7009)**
- Revoking a refresh token revokes its whole grant, including access tokens. Revoking an access token revokes only that token.
- The server always returns 200, including for unknown tokens and for tokens that belong to another client. That client's token is not revoked, and the endpoint can't be used to check whether a token exists.

**Client**
- Tokens stay on the server. The browser only gets an HttpOnly, SameSite=Lax session cookie.
- `state` is tied to the session, used once and checked for expiry. The session id is rotated after login to prevent session fixation.
- Refresh is single-flight. Without that, concurrent requests could present the same refresh token twice, and reuse detection would revoke the grant.
- If the API returns `401 invalid_token`, the client refreshes once and retries.
- Logout revokes the refresh token, then the access token, then drops the session.

## Known limits (deliberate, for scope)
- In-memory storage. Restarting the server logs everyone out.
- Opaque tokens checked in-process; there is no JWT access-token or introspection endpoint yet. See the stretch goals.
- Runs over plain HTTP on loopback. In production everything is HTTPS and cookies are `Secure`.
- No OpenID Connect (`id_token`, `nonce`).

## 6-week plan (1.5 months)

| Week | Focus | Deliverable | Spec reading |
|---|---|---|---|
| 1 | Foundations | base64url, PKCE helpers, RFC 7636 test vector, form parsing | RFC 6749 §1–4.1, RFC 7636 |
| 2 | Authorization endpoint | Client registry, redirect_uri validation, consent/login, code issuance, `iss` | RFC 6749 §4.1.1–4.1.2, §10.6, §10.12, RFC 9207 |
| 3 | Token endpoint | Client authentication, code exchange with PKCE, error format, code replay handling | RFC 6749 §2.3, §4.1.3–5.2 |
| 4 | Refresh | Rotation, reuse detection, grant families, scope narrowing, absolute lifetime | RFC 6749 §6, OAuth 2.0 Security BCP (RFC 9700) §4.14 |
| 5 | Revocation + resource server | `/revoke`, cascading revocation, bearer validation and `WWW-Authenticate` | RFC 7009, RFC 6750 |
| 6 | Client app + hardening | Client: discovery, state, session rotation, single-flight refresh, logout. Threat-model review; tests for every attack case | RFC 8414, RFC 9700 |

**Stretch goals:** a token introspection endpoint (RFC 7662), JWT access tokens signed with `crypto.sign` and a JWKS endpoint (RFC 7519/7517), DPoP sender-constrained tokens (RFC 9449), persistent storage (SQLite), and OIDC `id_token` + `nonce`.
