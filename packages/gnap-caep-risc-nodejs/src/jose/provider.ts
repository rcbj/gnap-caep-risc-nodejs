// The JOSE provider interface. src/jose/standard.ts implements it on panva's `jose`; src/jose/iya.ts
// implements it with this library's own node:crypto code for the algorithms no released `jose`
// supports. src/jose/algorithms.ts chooses between them, and src/ssf/jws.ts and src/jwsd.ts are the
// only callers: they apply this library's policy first (which key, which algorithm, what is refused)
// and hand a provider only a token whose algorithm and key they have already accepted.
//
// This library decrypts nothing (docs/algorithms.md, Encryption algorithms), so there is no decrypt.

import type { JwsSigningKey } from '../signing-key.ts';
import type { Jwk } from '../ssf/jws.ts';

export interface JwsProvider {
  /**
   * Verifies a compact JWS with one public JWK under `alg`. Resolves false when the signature does
   * not verify; rejects when the key cannot be used for `alg` (it could not be imported, or it is the
   * wrong size). The caller has checked the token's shape, its header and that the key fits `alg`.
   */
  verify(alg: string, jwk: Jwk, token: string): Promise<boolean>;
  /**
   * A compact JWS of `payload` (the octets, which the JWS base64url-encodes) under `header`, which
   * already carries `alg`, signed with `key`.
   */
  sign(key: JwsSigningKey, header: Record<string, unknown> & { alg: string }, payload: Buffer): Promise<string>;
}
