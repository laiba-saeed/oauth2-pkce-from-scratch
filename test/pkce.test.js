import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { base64urlEncode, base64urlDecode } from '../src/lib/base64url.js';
import { computeS256Challenge, generateCodeVerifier, verifyCodeChallenge, isValidCodeVerifier } from '../src/lib/pkce.js';
import { parseBasicAuth, encodeBasicAuth, parseParams } from '../src/lib/http.js';

test('RFC 7636 Appendix B test vector', () => {
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  assert.equal(computeS256Challenge(verifier), 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
});

test('base64url matches Node built-in and round-trips', () => {
  for (let n = 0; n < 50; n++) {
    const buf = randomBytes(n);
    const enc = base64urlEncode(buf);
    assert.equal(enc, buf.toString('base64url'));
    assert.deepEqual(base64urlDecode(enc), buf);
  }
});

test('generated verifiers are valid and unique', () => {
  const a = generateCodeVerifier();
  assert.ok(isValidCodeVerifier(a));
  assert.equal(a.length, 43);
  assert.notEqual(a, generateCodeVerifier());
});

test('verifyCodeChallenge', () => {
  const v = generateCodeVerifier();
  const c = computeS256Challenge(v);
  assert.ok(verifyCodeChallenge(v, c));
  assert.ok(!verifyCodeChallenge(generateCodeVerifier(), c), 'wrong verifier');
  assert.ok(!verifyCodeChallenge(v, c, 'plain'), 'plain rejected');
  assert.ok(!verifyCodeChallenge('short', computeS256Challenge('short')), 'too-short verifier rejected');
  assert.ok(!verifyCodeChallenge('a'.repeat(129), computeS256Challenge('a'.repeat(129))), 'too-long verifier rejected');
});

test('client_secret_basic encoding round-trips special characters', () => {
  const parsed = parseBasicAuth(encodeBasicAuth('my client:1', 'p@ss:w+rd %'));
  assert.deepEqual(parsed, { id: 'my client:1', secret: 'p@ss:w+rd %' });
  assert.equal(parseBasicAuth('Bearer abc'), null);
});

test('parseParams drops empty values and reports duplicates', () => {
  const { params, duplicates } = parseParams('a=1&b=&a=2&c=3');
  assert.equal(params.a, '1');
  assert.ok(!('b' in params));
  assert.deepEqual(duplicates, ['a']);
});
