// The one place a JOSE provider is chosen. Every JWS algorithm this library verifies (a Security
// Event Token, an `id_token` assertion) or signs (a GNAP detached-JWS key proof) has one row here:
// `standard` is panva's `jose` (src/jose/standard.ts), `iya` is this library's own code
// (src/jose/iya.ts), kept for what no released `jose` supports. Moving an algorithm to `jose` once a
// release supports it is a change to its row's `provider` and nothing else; `awaiting` says what that
// row waits for, and test/jose-providers.test.ts lists every `iya` row so the switch is a checklist.
//
// EdDSA is two rows: RFC 8037 lets the key's `crv` choose the curve, and `jose` 6 verifies Ed25519
// only. The policy that sits above both providers (key by `kid` from the JWKS, RSA of 2048 bits or
// more, `none` / HMAC / `crit` refused) is in src/ssf/jws.ts and does not depend on these rows.

export type JoseProvider = 'standard' | 'iya';

export interface JwsRow {
  /** The JWS `alg`. */
  readonly alg: string;
  /** For `EdDSA` only: the key's curve, which picks the row. */
  readonly crv?: string;
  readonly provider: JoseProvider;
  /** For an `iya` row: the `jose` release (or what must happen first) that would let the row move. */
  readonly awaiting?: string;
  /**
   * For an `iya` row that the pinned `jose` already verifies, but only through a runtime feature that
   * is still experimental (ML-DSA on Node.js's WebCrypto). Such a row stays `iya` until the runtime
   * drops the flag.
   */
  readonly joseVerifies?: true;
}

/** The `jose` release this table was checked against (package.json pins `^6.3.1`). */
export const JOSE_RELEASE = '6.3.1';

const NO_JOSE_SECP256K1 = 'not planned: jose removed secp256k1 in v5, and WebCrypto has no secp256k1 curve';
const NO_JOSE_ED448 = 'not planned: jose 6 verifies and signs EdDSA on Ed25519 only (it dropped Ed448)';
const NO_JOSE_SLH = 'a jose release after WebCrypto defines SLH-DSA (none announced; jose 6.3.1 has ML-DSA only)';
// jose 6.3.1 has ML-DSA, but in Node.js it runs on WebCrypto's ML-DSA, which Node.js still marks
// experimental (it emits an ExperimentalWarning). The rows move when Node.js drops the flag.
const NODE_EXPERIMENTAL_ML_DSA = 'the Node.js release that takes WebCrypto ML-DSA out of experimental status (jose 6.3.1 already verifies it)';
const NO_JOSE_COMPOSITE = 'a jose release after draft-ietf-jose-pq-composite-sigs is published as an RFC (none announced)';

export const JWS_ROWS: readonly JwsRow[] = Object.freeze([
  { alg: 'RS256', provider: 'standard' },
  { alg: 'RS384', provider: 'standard' },
  { alg: 'RS512', provider: 'standard' },
  { alg: 'PS256', provider: 'standard' },
  { alg: 'PS384', provider: 'standard' },
  { alg: 'PS512', provider: 'standard' },
  { alg: 'ES256', provider: 'standard' },
  { alg: 'ES384', provider: 'standard' },
  { alg: 'ES512', provider: 'standard' },
  { alg: 'ES256K', provider: 'iya', awaiting: NO_JOSE_SECP256K1 },
  { alg: 'EdDSA', crv: 'Ed25519', provider: 'standard' },
  { alg: 'EdDSA', crv: 'Ed448', provider: 'iya', awaiting: NO_JOSE_ED448 },
  { alg: 'Ed25519', provider: 'standard' },
  { alg: 'ML-DSA-44', provider: 'iya', awaiting: NODE_EXPERIMENTAL_ML_DSA, joseVerifies: true },
  { alg: 'ML-DSA-65', provider: 'iya', awaiting: NODE_EXPERIMENTAL_ML_DSA, joseVerifies: true },
  { alg: 'ML-DSA-87', provider: 'iya', awaiting: NODE_EXPERIMENTAL_ML_DSA, joseVerifies: true },
  { alg: 'SLH-DSA-SHA2-128s', provider: 'iya', awaiting: NO_JOSE_SLH },
  { alg: 'SLH-DSA-SHAKE-128s', provider: 'iya', awaiting: NO_JOSE_SLH },
  { alg: 'ML-DSA-44-ES256', provider: 'iya', awaiting: NO_JOSE_COMPOSITE },
  { alg: 'ML-DSA-65-ES256', provider: 'iya', awaiting: NO_JOSE_COMPOSITE },
  { alg: 'ML-DSA-65-ES384', provider: 'iya', awaiting: NO_JOSE_COMPOSITE },
  { alg: 'ML-DSA-87-ES384', provider: 'iya', awaiting: NO_JOSE_COMPOSITE },
  { alg: 'ML-DSA-44-Ed25519', provider: 'iya', awaiting: NO_JOSE_COMPOSITE },
  { alg: 'ML-DSA-65-Ed25519', provider: 'iya', awaiting: NO_JOSE_COMPOSITE },
  { alg: 'ML-DSA-87-Ed448', provider: 'iya', awaiting: NO_JOSE_COMPOSITE },
].map((row) => Object.freeze(row as JwsRow)));

/**
 * The provider for `alg` (and, for `EdDSA`, the key's `crv`), or undefined when no row names it. A
 * caller has already refused an algorithm that is not on its own list; undefined here is a refusal too.
 */
export function jwsProvider(alg: string, crv?: unknown): JoseProvider | undefined {
  const row = JWS_ROWS.find((r) => r.alg === alg && (r.crv === undefined || r.crv === crv));
  return row?.provider;
}
