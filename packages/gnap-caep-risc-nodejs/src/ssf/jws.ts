// Verifying a Security Event Token (RFC 8417, a JWT) or an ID token against published keys. This
// file is the policy, the same for every algorithm: the token's shape and strict base64url, the
// algorithm on SUPPORTED_JWS_ALGS (`none` and the HMAC algorithms are not: a signer uses its private
// key), no `crit`, the key chosen by `kid` from the JWKS and never from the token, the key's type
// fitting the algorithm (an EC key on another curve, an OKP key whose crv the algorithm does not use,
// or an AKP key bound to another algorithm is not a candidate), and an RSA key of 2048 bits or more.
//
// The cryptography is a provider's, chosen by src/jose/algorithms.ts: panva's `jose` for RSA PKCS#1
// v1.5 and PSS, ECDSA on P-256/P-384/P-521 and EdDSA on Ed25519; this library's own code
// (src/jose/iya.ts) for ES256K, EdDSA on Ed448, ML-DSA (whose `jose` path rests on Node.js's
// experimental WebCrypto ML-DSA), SLH-DSA and the composite ML-DSA algorithms of
// draft-ietf-jose-pq-composite-sigs, which no released `jose` supports. `jose` has no
// plugin interface, so the choice is made here, on the protected header's `alg`, before either runs.

import { createPublicKey } from 'node:crypto';
import { GnapError } from '../errors.ts';
import { jwsProvider } from '../jose/algorithms.ts';
import { compositeMessageOf, iyaJose } from '../jose/iya.ts';
import type { JwsProvider } from '../jose/provider.ts';
import { standardJose } from '../jose/standard.ts';

export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  [member: string]: unknown;
}

const fail = (message: string, cause?: unknown): GnapError => new GnapError('signature', message, cause === undefined ? undefined : { cause });

/** The key an algorithm takes: its `kty` and, for EC and OKP, the curves it may be on. */
type KeyShape = { kty: 'RSA' } | { kty: 'EC'; crv: string } | { kty: 'OKP'; curves: readonly string[] } | { kty: 'AKP' };

const RSA: KeyShape = { kty: 'RSA' };
const AKP: KeyShape = { kty: 'AKP' };

const ALGS: Record<string, KeyShape> = {
  RS256: RSA, RS384: RSA, RS512: RSA, PS256: RSA, PS384: RSA, PS512: RSA,
  ES256: { kty: 'EC', crv: 'P-256' },
  ES384: { kty: 'EC', crv: 'P-384' },
  ES512: { kty: 'EC', crv: 'P-521' },
  ES256K: { kty: 'EC', crv: 'secp256k1' },
  EdDSA: { kty: 'OKP', curves: ['Ed25519', 'Ed448'] },
  Ed25519: { kty: 'OKP', curves: ['Ed25519'] },
  'ML-DSA-44': AKP, 'ML-DSA-65': AKP, 'ML-DSA-87': AKP,
  'SLH-DSA-SHA2-128s': AKP, 'SLH-DSA-SHAKE-128s': AKP,
  'ML-DSA-44-ES256': AKP, 'ML-DSA-65-ES256': AKP, 'ML-DSA-65-ES384': AKP, 'ML-DSA-87-ES384': AKP,
  'ML-DSA-44-Ed25519': AKP, 'ML-DSA-65-Ed25519': AKP, 'ML-DSA-87-Ed448': AKP,
};

const PROVIDERS: Record<'standard' | 'iya', JwsProvider> = { standard: standardJose, iya: iyaJose };

/**
 * Strict base64url (RFC 7515 section 2), applied to every segment and key member before either
 * provider runs: nothing outside the URL-safe alphabet, no padding, no impossible length, and the
 * octets must encode back to exactly the text (so no stray trailing bits).
 */
const b64url = (value: string, what: string): Buffer => {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw fail(`the JWS ${what} is not base64url`);
  const bytes = Buffer.from(value, 'base64url');
  if (value.length % 4 === 1 || bytes.toString('base64url') !== value) throw fail(`the JWS ${what} is not canonical base64url`);
  return bytes;
};

/** {@link b64url} as a test, for a key member. */
const strictOctets = (value: string): boolean =>
  /^[A-Za-z0-9_-]*$/.test(value) && value.length % 4 !== 1 && Buffer.from(value, 'base64url').toString('base64url') === value;

/** Whether the key could be one for this algorithm, before any cryptography. */
function fits(jwk: Jwk, alg: string, shape: KeyShape): boolean {
  if (jwk.kty !== shape.kty) return false;
  if (jwk.use && jwk.use !== 'sig') return false;
  if (jwk.alg && jwk.alg !== alg) return false;
  switch (shape.kty) {
    case 'EC': return jwk.crv === shape.crv;
    case 'OKP': return typeof jwk.crv === 'string' && shape.curves.includes(jwk.crv);
    // An AKP key is bound to one algorithm (RFC 9964 section 3): alg is required.
    case 'AKP': return jwk.alg === alg && typeof jwk.pub === 'string';
    default: return true;
  }
}

/** The provider that verifies `alg` with this key. Throws when no row names it (it cannot happen for a key that fits). */
function providerFor(alg: string, jwk: Jwk): JwsProvider {
  const provider = jwsProvider(alg, jwk.crv);
  if (!provider) throw new Error(`no provider verifies ${alg} with a ${String(jwk.crv ?? jwk.kty)} key`);
  return PROVIDERS[provider];
}

/** The JWK members that are base64url octets, for every key type this verifier takes. */
const KEY_OCTETS = ['n', 'e', 'x', 'y', 'pub'] as const;

/**
 * This library's checks on a key before either provider sees it: every base64url member decoded
 * strictly (RFC 7515 section 2, as the token's own segments are), and RSA of 2048 bits or more.
 */
function checkKey(jwk: Jwk, shape: KeyShape): void {
  for (const member of KEY_OCTETS) {
    // A plain Error: the key is unusable, and the next candidate is still tried.
    if (jwk[member] !== undefined && !strictOctets(String(jwk[member]))) throw new Error(`its ${member} is not canonical base64url`);
  }
  if (shape.kty === 'RSA') {
    const bits = createPublicKey({ key: jwk as never, format: 'jwk' }).asymmetricKeyDetails?.modulusLength ?? 0;
    if (bits < 2048) throw new Error(`the RSA key is ${bits} bits; at least 2048 are required`);
  }
}

/** M' = Prefix || Label || len(ctx) = 0x00 || PH(M) (draft-ietf-jose-pq-composite-sigs, RFC 10073). */
export function compositeMessage(alg: string, message: Buffer): Buffer {
  const out = compositeMessageOf(alg, message);
  if (!out) throw fail(`${alg} is not a composite algorithm`);
  return out;
}

/** The JWS algorithms this module verifies. HMAC and `none` are not among them. */
export const SUPPORTED_JWS_ALGS: readonly string[] = Object.freeze(Object.keys(ALGS));

export interface VerifiedJws {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
}

/**
 * Verifies a compact JWS against the keys of a JWKS and returns its header and payload. Every key that
 * fits is tried in turn, by the provider its algorithm's row names; the first that verifies wins.
 */
export async function verifyCompactJws(token: string, keys: readonly Jwk[]): Promise<VerifiedJws> {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw fail('the token is not a compact JWS');
  const h = parts[0];
  const p = parts[1];
  const s = parts[2];
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(b64url(h, 'header').toString('utf8')) as Record<string, unknown>;
    payload = JSON.parse(b64url(p, 'payload').toString('utf8')) as Record<string, unknown>;
  } catch (err) {
    if (err instanceof GnapError) throw err;
    throw fail('the token\'s header or payload is not JSON', err);
  }
  if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') {
    throw fail('the token\'s header or payload is not a JSON object');
  }
  const alg = String(header.alg ?? '');
  const shape = Object.hasOwn(ALGS, alg) ? ALGS[alg] : undefined;
  if (!shape) throw fail(`the token is signed with ${alg || '(no alg)'}, which this client does not verify (${SUPPORTED_JWS_ALGS.join(', ')})`);
  if (header.crit !== undefined) throw fail('the token\'s header has a crit member this client does not understand');
  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  const candidates = keys.filter((k) => (kid ? k.kid === kid : true) && fits(k, alg, shape));
  if (!candidates.length) throw fail(`no ${shape.kty} signing key${kid ? ` with kid ${kid}` : ''} for ${alg} was published`);
  b64url(s, 'signature');
  let unusable: unknown;
  for (const jwk of candidates) {
    try {
      checkKey(jwk, shape);
      if (await providerFor(alg, jwk).verify(alg, jwk, token)) return { header, payload };
    } catch (err) {
      if (err instanceof GnapError) throw err;
      unusable = err;
    }
  }
  if (unusable && candidates.length === 1) {
    throw fail(`the key ${candidates[0]!.kid ?? ''} cannot be used for ${alg}: ${(unusable as Error).message}; the token's signature does not verify`, unusable);
  }
  throw fail('the token\'s signature does not verify against the published keys');
}
