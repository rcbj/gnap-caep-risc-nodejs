---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

Every signature this library verifies (a Security Event Token from the transmitter, and an `id_token` assertion in the grant's subject) goes through one verifier, `verifyCompactJws` in `src/ssf/jws.ts`. `SUPPORTED_JWS_ALGS` is the list.

**Provider** says which code does the cryptography, as `src/jose/algorithms.ts` names it: **jose** is [panva's `jose`](https://github.com/panva/jose) (`^6.3.1`, the library's one runtime dependency), and **iya** is the library's own node:crypto code (`src/jose/iya.ts`), kept for the algorithms no released `jose` supports. `jose` has no plugin interface, so the verifier chooses on the protected header's `alg` (and for `EdDSA` on the key's `crv`) before either runs. Everything else in this section (which key, which algorithm, what is refused) is the library's own policy, the same for both providers.

| Algorithm | Kind | Verified on | Provider | Notes |
|---|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | SETs, `id_token` assertions | jose | RSA key of 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | SETs, `id_token` assertions | jose | RSA key of 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | SETs, `id_token` assertions | jose | RSA key of 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | SETs, `id_token` assertions | jose | salt = hash length; RSA key of 2048 bits or more |
| `PS384` | RSASSA-PSS, SHA-384 | SETs, `id_token` assertions | jose | salt = hash length; RSA key of 2048 bits or more |
| `PS512` | RSASSA-PSS, SHA-512 | SETs, `id_token` assertions | jose | salt = hash length; RSA key of 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | SETs, `id_token` assertions | jose | `crv` must be `P-256`; the signature is raw `r` then `s` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, `id_token` assertions | jose | `crv` must be `P-384` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, `id_token` assertions | jose | `crv` must be `P-521` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, `id_token` assertions | iya | `crv` must be `secp256k1` |
| `EdDSA` | EdDSA (RFC 8037) on Ed25519 and Ed448 | SETs, `id_token` assertions | jose (Ed25519), iya (Ed448) | the key's `crv` decides the curve |
| `Ed25519` | EdDSA on Ed25519 (RFC 9864) | SETs, `id_token` assertions | jose | an Ed25519 key only |
| `ML-DSA-44` | ML-DSA (FIPS 204) | SETs, `id_token` assertions | iya | `AKP` key (RFC 9964) with the same `alg`; pure, empty context |
| `ML-DSA-65` | ML-DSA (FIPS 204) | SETs, `id_token` assertions | iya | as `ML-DSA-44` |
| `ML-DSA-87` | ML-DSA (FIPS 204) | SETs, `id_token` assertions | iya | as `ML-DSA-44` |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | SETs, `id_token` assertions | iya | `AKP` key with the same `alg`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | SETs, `id_token` assertions | iya | as `SLH-DSA-SHA2-128s` |
| `ML-DSA-44-ES256` | composite ML-DSA-44 + ECDSA P-256 | SETs, `id_token` assertions | iya | draft name |
| `ML-DSA-65-ES256` | composite ML-DSA-65 + ECDSA P-256 | SETs, `id_token` assertions | iya | draft name |
| `ML-DSA-65-ES384` | composite ML-DSA-65 + ECDSA P-384 | SETs, `id_token` assertions | iya | draft name |
| `ML-DSA-87-ES384` | composite ML-DSA-87 + ECDSA P-384 | SETs, `id_token` assertions | iya | draft name |
| `ML-DSA-44-Ed25519` | composite ML-DSA-44 + Ed25519 | SETs, `id_token` assertions | iya | draft name |
| `ML-DSA-65-Ed25519` | composite ML-DSA-65 + Ed25519 | SETs, `id_token` assertions | iya | draft name (-03) |
| `ML-DSA-87-Ed448` | composite ML-DSA-87 + Ed448 | SETs, `id_token` assertions | iya | draft name (-03) |

- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 and the -03 encodings are both accepted (ECDSA public key `0x04 || x || y` with a DER signature, or `x || y` with `r || s`), and both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964); the composite names are still draft names.
- **Keys** are chosen by `kid` from the published JWKS, never from the token, and must fit the algorithm: an EC key on the algorithm's curve, an `OKP` key whose `crv` the algorithm uses, an `AKP` key whose `alg` is the algorithm. An RSA key under 2048 bits is refused.
- **Refused:** `none`, and `HS256`, `HS384`, `HS512` (a transmitter or an issuer signs with its private key). A header with `crit` is refused. These refusals, the key selection and the RSA size are checked before either provider runs, and so is the encoding: every base64url segment of the token and every base64url member of a key (`n`, `e`, `x`, `y`, `pub`) is decoded strictly (the URL-safe alphabet only, no padding, no impossible length, and the octets must encode back to exactly the text).
- **Moving a row to `jose`:** when a `jose` release supports an `iya` algorithm, its row in `src/jose/algorithms.ts` changes to `standard` and nothing else does. `test/jose-providers.test.ts` lists every `iya` row with what it waits for (ML-DSA: `jose` 6.3.1 verifies it, but in Node.js through WebCrypto's ML-DSA, which Node.js still marks experimental, so the rows stay **iya** until Node.js drops that flag; ES256K and Ed448: not planned by `jose`; SLH-DSA: a `jose` release with SLH-DSA; the composites: a `jose` release after the composite-signatures draft is an RFC), and fails when the pinned `jose` starts verifying one of them, so the move is a checklist item.
- **Runtime:** `jose` for the **jose** rows (in Node.js it runs on Node.js's WebCrypto, so on OpenSSL 3.5 as well), node:crypto with the OpenSSL 3.5 Node.js bundles for the **iya** rows. Node.js 24.22.1 or later (`engines: >=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497); Node.js 24.8.0 is the oldest Node.js 24 that verifies ML-DSA with a context string and reads SLH-DSA keys. CI runs the suite on 24.22.1 as well as on the Node 26.13.1 image.
- **Interop:** `test/sig-interop.test.ts` runs every algorithm against vectors produced by iya-sts's own signer (`packages/gnap-caep-risc-nodejs/test/fixtures/sig-interop`), through `verifyCompactJws` and through the receiver's poll, and fails if an algorithm on `SUPPORTED_JWS_ALGS` has no passing vector. `test/jose-providers.test.ts` also runs every **jose** row's valid vectors on `jose` directly, and verifies and signs with both providers at once from one barrier.

### Signed by the library

The library signs with one key, the GNAP client instance key (`privateKey`, read by `loadClientKey` in `src/keys.ts`, signed by `JwsSigningKey` in `src/signing-key.ts`, node:crypto). A detached JWS (`jwsd`) on a request the library sends itself is made by the provider its algorithm's row names, the same table as for verification: `jose`'s `CompactSign` for the RSA, P-curve ECDSA and Ed25519 keys, `JwsSigningKey` for the rest. The public synchronous `authorizationHeaders()` makes the same proof with `JwsSigningKey` for every algorithm, because `jose` signs only asynchronously; the two give the same header and payload, and the same octets for RSASSA-PKCS1-v1_5 and Ed25519. An `httpsig` proof is an RFC 9421 signature, not a JWS, and is always `JwsSigningKey`'s. The algorithm follows from that key, and the registered JWK carries it as `alg`; for an RSA key, `keyAlg` picks among the six RSA algorithms. `privateKey` is a PEM (PKCS#8, SEC1 or PKCS#1) or a private JWK (AKP with `priv` for ML-DSA, SLH-DSA and the composites).

| Key in `privateKey` | JWS `alg` | Signature |
|---|---|---|
| EC P-256 | `ES256` | ECDSA, SHA-256, raw `r` then `s` |
| EC P-384 | `ES384` | ECDSA, SHA-384, raw `r` then `s` |
| EC P-521 | `ES512` | ECDSA, SHA-512, raw `r` then `s` |
| EC secp256k1 | `ES256K` | ECDSA, SHA-256, raw `r` then `s` |
| RSA, 2048 bits or more | `RS256` (default), `RS384`, `RS512`, `PS256`, `PS384`, `PS512` by `keyAlg` | RSASSA-PKCS1-v1_5, or RSASSA-PSS with MGF1 of the same hash and the salt the hash length |
| Ed25519 or Ed448 (`OKP`) | `EdDSA` | PureEdDSA, the curve of the key |
| ML-DSA-44/65/87 (AKP) | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | pure ML-DSA, empty context (FIPS 204) |
| SLH-DSA (AKP) | `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | pure SLH-DSA, empty context (FIPS 205) |
| composite (AKP) | `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | draft-ietf-jose-pq-composite-sigs: -07 encoding (DER ECDSA half) for -07 keys, -03 for a key in the -03 layout |

Refused when the configuration is read: an RSA key under 2048 bits, an EC key on any other curve (the curve is read from the key's OID, never from its size: brainpool keys are refused), X25519 and X448 keys (key agreement, not signing), other SLH-DSA parameter sets, and a `keyAlg` the key does not fit.

**Post-quantum GNAP proofs are pending [rcbj/iya-sts#2709](https://github.com/rcbj/iya-sts/issues/2709)**: iya-sts refuses every post-quantum key in a GNAP key proof (`httpsig`, `jwsd`, `jws`) until that is fixed. The library signs them correctly (they verify with its own verifier, and iya-sts's FAPI verifier accepts the same signatures), but use `ES256` (the `generate-key` default), `ES384`, `EdDSA` (Ed25519) or `PS512` with iya-sts today. `GNAP_PENDING_ALGS` lists the affected algorithms.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| GNAP key proof `httpsig`: an HTTP message signature (RFC 9421, as RFC 9635 section 7.3.1 profiles it) on every request to the authorization server and the Shared Signals transmitter (`signRequest` in `src/httpsig.ts`) | the key's JWS algorithm from the table above (RFC 9421 section 3.3.7 lets a JWS name serve; `ES512`, `ES256K`, `PS256`, `PS384`, `RS384`, `RS512` and the post-quantum names have no registered RFC 9421 name and are used that way). No `alg` parameter is sent (iya-sts forbids it): the verifier takes the algorithm from the registered JWK's `alg` | used when `keyProof` is omitted and there is no `certificate`; `ES256` from `generate-key` | as the table above | `keyProof: "httpsig"`, `privateKey`, `keyAlg`. Covered components: `@method`, `@target-uri`, `content-digest` (RFC 9530 `sha-256`) when there is a body, `authorization` when a token is presented. Parameters: `created`, `nonce` (16 random bytes), `keyid` (the JWK thumbprint), `tag="gnap"`; label `sig1` |
| GNAP key proof `jwsd`: a detached JWS (RFC 9635 section 7.3.3) in the `Detached-JWS` header (`signDetachedJws` and `detachedJws` in `src/jwsd.ts`) | every algorithm in the table above (the key's) | — | as the table above | `keyProof: "jwsd"`. Header `typ: gnap-binding-jwsd`, `alg`, `kid`, `htm`, `uri`, `created`, and `ath` (SHA-256 of the access token) when a token is presented; the payload is the base64url SHA-256 of the body, attached |
| GNAP key proof `mtls`: the TLS client certificate | the TLS handshake's `CertificateVerify` is signed by Node.js's TLS stack (OpenSSL), with the scheme TLS negotiates; the library itself signs nothing for this proof. A composite key cannot be used | used when `keyProof` is omitted and `certificate` is set | the certificate's key (EC P-256 from `generate-key` or the realm's TLS client CA) | `keyProof: "mtls"`, `certificate` |
| The self-signed certificate made by `createSelfSignedKeyPair` and `npx gnap-caep-risc-nodejs generate-key` (`src/x509.ts`) | `ecdsa-with-SHA256` (1.2.840.10045.4.3.2), DER signature | the only one | a new EC P-256 key; keyUsage `digitalSignature` | none |

The JWK thumbprint (`kid`, `keyid`) is RFC 7638 over `crv`/`kty`/`x`/`y`, `e`/`kty`/`n`, `crv`/`kty`/`x`, or for AKP keys `alg`/`kty`/`pub`. `test/outbound.test.ts` signs an `httpsig` and a `jwsd` grant request with every algorithm and verifies both with the library's own verifier, and `test/client.test.ts` runs a grant with each against the stub authorization server; with `OUTBOUND_ARTIFACTS_DIR` set the proofs are written for iya-sts's own GNAP verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accepts every classical one and refuses the post-quantum ones as rcbj/iya-sts#2709 describes.

The embedded PEP's RFC 7523 assertion and its DPoP proofs are signed by the optional `iya-pep` package with `pep.assertionKey`, not by this library.

## Encryption algorithms

This library performs no encryption or decryption. GNAP access tokens are opaque to it, and it never decrypts a JWE: a Security Event Token or `id_token` that is not a three-part compact JWS is refused (`verifyCompactJws`). iya-sts encrypts nothing to a GNAP client. TLS is Node.js's (`node:tls`), not the library's.

**Other cryptography:** the interaction finish hash, `sha-256` only (RFC 9635 section 4.2.3, `interactionHash` in `src/hash.ts`), compared in constant time; the client's interaction nonce (24 bytes) and the HTTP signature nonce (16 bytes) from `node:crypto` `randomBytes`; `Content-Digest` `sha-256` (RFC 9530); `ath`, SHA-256; the JWK thumbprint (RFC 7638, SHA-256), which is the key's `kid` and `keyid`; a certificate's identity, `x5t#S256` (SHA-256 of the DER).
