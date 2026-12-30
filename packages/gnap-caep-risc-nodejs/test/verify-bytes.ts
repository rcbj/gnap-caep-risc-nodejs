// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// A raw signature over arbitrary octets with one public JWK, for checking this library's own HTTP
// message signatures (RFC 9421, which is not JOSE) and the signing input of its detached JWS. The
// `iya` rows of src/jose/algorithms.ts go through the iya provider's own verifier; the rest through
// node:crypto here, since `jose` verifies only a whole JWS. False when the key does not fit or the
// signature does not verify.

import { createPublicKey, verify } from 'node:crypto';
import { jwsProvider } from '../src/jose/algorithms.ts';
import { verifyBytes } from '../src/jose/iya.ts';
import type { Jwk } from '../src/ssf/jws.ts';

const RSA: Record<string, { hash: string; pss: boolean }> = {
  RS256: { hash: 'sha256', pss: false }, RS384: { hash: 'sha384', pss: false }, RS512: { hash: 'sha512', pss: false },
  PS256: { hash: 'sha256', pss: true }, PS384: { hash: 'sha384', pss: true }, PS512: { hash: 'sha512', pss: true },
};
const EC: Record<string, { hash: string; crv: string; size: number }> = {
  ES256: { hash: 'sha256', crv: 'P-256', size: 32 },
  ES384: { hash: 'sha384', crv: 'P-384', size: 48 },
  ES512: { hash: 'sha512', crv: 'P-521', size: 66 },
};

export function verifySignatureBytes(alg: string, jwk: Jwk, data: Buffer, sig: Buffer): boolean {
  if (jwk.alg && jwk.alg !== alg) return false;
  try {
    if (jwsProvider(alg, jwk.crv) === 'iya') return verifyBytes(alg, jwk, data, sig);
    const { kid: _kid, alg: _alg, use: _use, ...members } = jwk;
    const key = createPublicKey({ key: (jwk.kty === 'AKP' ? { ...members, alg } : members) as never, format: 'jwk' });
    if (RSA[alg]) return verify(RSA[alg]!.hash, data, RSA[alg]!.pss ? { key, padding: 6, saltLength: -1 } : key, sig);
    if (EC[alg]) return jwk.crv === EC[alg]!.crv && sig.length === 2 * EC[alg]!.size && verify(EC[alg]!.hash, data, { key, dsaEncoding: 'ieee-p1363' }, sig);
    // EdDSA on Ed25519, Ed25519, ML-DSA-44/65/87: pure, empty context.
    if (alg === 'EdDSA' || alg === 'Ed25519') return key.asymmetricKeyType === 'ed25519' && verify(null, data, key, sig);
    if (/^ML-DSA-(44|65|87)$/.test(alg)) return key.asymmetricKeyType === alg.toLowerCase() && verify(null, data, key, sig);
    return false;
  } catch {
    return false;
  }
}
