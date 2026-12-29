// Detached JWS key proof, RFC 9635 section 7.3.3. The header carries htm, the exact target URI,
// created, and ath (base64url(SHA-256 of the access token)) when a token is presented. The payload
// is base64url(SHA-256 of the raw body), or empty when there is no body. The signature is over
// headerB64 + "." + that payload, not over a second encoding of it. ECDSA is raw R||S.
//
// `signDetachedJws` is what every request this library sends uses: the JWS is made by the provider
// src/jose/algorithms.ts names for the key's algorithm (panva's `jose` for the classic algorithms
// and ML-DSA, this library's own code for the rest). `detachedJws` is the same proof made
// synchronously, for the public, synchronous `GnapClient.authorizationHeaders()`: `jose` signs only
// asynchronously, so that one path keeps this library's own serialization for every algorithm. The
// two produce the same header and payload, and the same signature for the deterministic algorithms
// (test/jose-providers.test.ts).

import { createHash } from 'node:crypto';
import { jwsProvider } from './jose/algorithms.ts';
import { iyaJose } from './jose/iya.ts';
import { standardJose } from './jose/standard.ts';
import type { ClientKey } from './keys.ts';
import { signRaw } from './keys.ts';

/** `ath`: base64url(SHA-256 of the token value itself, not of the Authorization header). */
export function athOf(token: string): string {
  return createHash('sha256').update(Buffer.from(token, 'ascii')).digest('base64url');
}

interface ProofRequest {
  method: string;
  url: string;
  body?: string;
  token?: string;
  created?: number;
}

function proofParts(key: ClientKey, request: ProofRequest): { header: Record<string, unknown> & { alg: string }; payload: Buffer } {
  const header: Record<string, unknown> & { alg: string } = {
    typ: 'gnap-binding-jwsd',
    alg: key.alg,
    kid: key.kid,
    htm: request.method.toUpperCase(),
    uri: new URL(request.url).href,
    created: request.created ?? Math.floor(Date.now() / 1000),
  };
  if (request.token) header.ath = athOf(request.token);
  const payload = request.body !== undefined && request.body.length > 0
    ? createHash('sha256').update(Buffer.from(request.body, 'utf8')).digest()
    : Buffer.alloc(0);
  return { header, payload };
}

/**
 * A compact detached JWS for the `Detached-JWS` header, made synchronously by this library's own
 * code. `url` is the exact target URI. `token` is the GNAP access token value, when one is presented.
 */
export function detachedJws(key: ClientKey, request: ProofRequest): string {
  const { header, payload } = proofParts(key, request);
  const encodedHeader = Buffer.from(JSON.stringify(header)).toString('base64url');
  const encodedPayload = payload.toString('base64url');
  const signature = signRaw(key, Buffer.from(`${encodedHeader}.${encodedPayload}`, 'ascii'));
  return `${encodedHeader}.${encodedPayload}.${signature.toString('base64url')}`;
}

/** {@link detachedJws}, made by the provider the key's algorithm row names. */
export async function signDetachedJws(key: ClientKey, request: ProofRequest): Promise<string> {
  const { header, payload } = proofParts(key, request);
  const provider = jwsProvider(key.alg, key.jwk?.crv) === 'standard' ? standardJose : iyaJose;
  return provider.sign(key.signer, header, payload);
}
