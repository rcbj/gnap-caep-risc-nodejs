// The standard JOSE provider: panva's `jose` (^6.3.1), for every row of src/jose/algorithms.ts whose
// provider is `standard`. `jose` parses the token again, checks the header's `alg` against the one
// algorithm it is allowed (`algorithms: [alg]`), refuses an unknown `crit`, imports the JWK and checks
// the signature. The caller's own checks (src/ssf/jws.ts) stay in front of it.

import { CompactSign, compactVerify, errors, importJWK, type JWK } from 'jose';
import type { Jwk } from '../ssf/jws.ts';
import type { JwsProvider } from './provider.ts';

/** The public members of a JWK, which is all `jose` is given: never `use`, `key_ops`, `ext` or `kid`. */
function publicMembers(jwk: Jwk, alg: string): JWK {
  const out: Record<string, unknown> = { kty: jwk.kty };
  for (const member of ['crv', 'x', 'y', 'n', 'e', 'pub'] as const) {
    if (typeof jwk[member] === 'string') out[member] = jwk[member];
  }
  // An AKP key names its algorithm (RFC 9964); the caller has checked it is `alg`.
  if (jwk.kty === 'AKP') out.alg = alg;
  return out as JWK;
}

export const standardJose: JwsProvider = {
  async verify(alg, jwk, token) {
    const key = await importJWK(publicMembers(jwk, alg), alg);
    try {
      await compactVerify(token, key, { algorithms: [alg] });
      return true;
    } catch (err) {
      if (err instanceof errors.JWSSignatureVerificationFailed) return false;
      throw err;
    }
  },

  async sign(key, header, payload) {
    return new CompactSign(payload).setProtectedHeader(header).sign(key.keyObject);
  },
};
