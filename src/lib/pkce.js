// PKCE primitives (RFC 7636).
import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import { base64urlEncode } from './base64url.js';

// code-verifier = 43*128unreserved, unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"  (§4.1)
const VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
// An S256 challenge is base64url(SHA-256) = exactly 43 chars from the base64url alphabet.
const S256_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

/** Cryptographically random, URL-safe string. 32 bytes -> 43 chars (256 bits of entropy). */
export function randomToken(bytes = 32) {
  return base64urlEncode(randomBytes(bytes));
}

export function generateCodeVerifier() {
  return randomToken(32); // 43 chars, satisfies the 43..128 length rule
}

export function isValidCodeVerifier(verifier) {
  return typeof verifier === 'string' && VERIFIER_RE.test(verifier);
}

export function isValidS256Challenge(challenge) {
  return typeof challenge === 'string' && S256_CHALLENGE_RE.test(challenge);
}

/** code_challenge = BASE64URL(SHA256(ASCII(code_verifier)))  (§4.2) */
export function computeS256Challenge(verifier) {
  return base64urlEncode(createHash('sha256').update(verifier, 'ascii').digest());
}

/**
 * Server-side check (§4.6). Only S256 is accepted: "plain" offers no protection
 * if the authorization request is observed, and OAuth 2.1 drops it.
 */
export function verifyCodeChallenge(verifier, challenge, method = 'S256') {
  if (method !== 'S256') return false;
  if (!isValidCodeVerifier(verifier) || !isValidS256Challenge(challenge)) return false;
  const expected = Buffer.from(computeS256Challenge(verifier), 'ascii');
  const actual = Buffer.from(challenge, 'ascii');
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}
