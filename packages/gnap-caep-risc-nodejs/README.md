# gnap-caep-risc-nodejs

A server-side [GNAP](https://www.rfc-editor.org/rfc/rfc9635) client for a traditional Node.js web application, and a CAEP and RISC Shared Signals receiver. TypeScript, usable from JavaScript. No runtime dependency. The embedded PEP, [iya-pep](https://github.com/rcbj/iya-pep-nodejs), is an optional peer dependency pinned to one commit (`npm install github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2` enables it), loaded only when a `pep` section is present; a `pep` section without it is refused.

The overlapping configuration names match [gnap-caep-js](https://github.com/rcbj/gnap-caep-js). That library runs in a browser and sends a `class_id`. This one holds the private key, registers it, and proves it with mutual TLS, an HTTP message signature, or a detached JWS.

```ts
import { GnapClient } from 'gnap-caep-risc-nodejs';

const gnap = GnapClient.fromFile('gnap.json');
const started = await gnap.requestGrant();
const done = await gnap.finishRedirect(query, { allowedIds });
```

The walkthrough is [the server-side guide](docs/guide.md). Events are [Handling CAEP and RISC events](docs/signals.md). The license is the [MIT License](LICENSE).

## Configuration

| Field | |
|---|---|
| `grantEndpoint` | Required. `https://idp.example/gnap`. `http` only with `allowInsecure`. |
| `application` | Required. The registered application's identifier. Not sent as `class_id`. Also accepted as an ID token audience. |
| `privateKey` | Required. A PEM private key (PKCS#8, SEC1 or PKCS#1) or a private JWK as JSON (AKP for ML-DSA, SLH-DSA, composites), inline, `file:path`, `env:NAME`, or a path. See [Signed by the library](#signed-by-the-library). |
| `keyAlg` | The key proof algorithm. Default: the key's. For an RSA key: `RS256` (default), `RS384`, `RS512`, `PS256`, `PS384`, `PS512`. Post-quantum algorithms are pending rcbj/iya-sts#2709. |
| `transmitterIssuer` | gnap-caep-js's name for the Shared Signals issuer. `ssf.transmitter` wins when both are set. Ignored when `signals` is false. |
| `idTokenIssuer` | Issuer of subject ID tokens. Defaults to the grant endpoint's origin. |
| `classId` | Optional. Sent as `client.class_id` only when set. The demo does not set it. |
| `display` | `{ name, uri }`, sent with the key on the first grant. |
| `access` | Rights. Default `ssf.read` and `ssf.manage`. `signals: false` removes those two. |
| `signals` | CAEP and RISC. Default on (omitted or `true`). `false` turns them off. |
| `subIdFormats` | Default `iss_sub`, `account`, `opaque`. Filtered to what the grant server advertises. |
| `assertionFormats` | Default `id_token`. |
| `keyProof` | `mtls`, `httpsig`, or `jwsd`. Default `mtls` when `certificate` is set, otherwise `httpsig`. |
| `certificate` | PEM. Required for mutual TLS. A chain is leaf first: the key is the leaf, and the handshake sends the whole chain. |
| `finishUri` | Redirect or push target. Loopback `http` is allowed. |
| `finishMethod` | `redirect` (default) or `push`. |
| `interactionStart` | Default `["redirect"]`. |
| `hashMethod` | Only `sha-256`. Omitted from the request, which is the default method. |
| `requireBoundTokens` | Default true. A `bearer` flag is then an error. |
| `useInstanceId` | Default true. After the first response, `client` is the instance id string. |
| `tlsCa` | CA trust chain for the authorization server's TLS listener. PEM, `file:path`, `env:NAME`, or a path, trusted in addition to node's own store. A missing file is ignored. |
| `allowInsecure` | Allow an `http` grant endpoint and a non-loopback `http` finish URI. Default false. |
| `clockToleranceSec` | ID token skew. Default 30. |
| `maxWaitSec` | The longest one continuation may be delayed by `continue.wait` or `too_fast`. Default 30. |
| `transactionTtlSec` | How long a pending interaction is kept. Default 600. |
| `ssf.transmitter` | The transmitter's issuer. Not used when `signals` is false. |
| `ssf.pollIntervalMs` | Pause between polls when nothing else is waiting. The receiver's own default is 5000. |
| `ssf.addSubjects` | Add Subject at sign-in and Remove Subject when the last sign-in for that subject ends. Default `true`. A non-boolean is refused when a transmitter is configured. Not sent when signals are off. |
| `pep` | Embedded remote PEP. Absent means off. `mode` omitted is `local`. The PDP URL is the grant endpoint's realm. See [the remote PEP guide](../../docs/remote-pep.md). |

`signals` defaults to on. Omitted is the same as `true`, and the resolved configuration leaves the flag out. `signals: false` turns CAEP and RISC off. It drops the rights `ssf.read` and `ssf.manage` (a string is trimmed first; an object is dropped only when `type` is exactly one of those two) and does not fill `ssf`, so the client does not require transmitter metadata and does not fetch `/.well-known/ssf-configuration`. The grant's subject request is unchanged. If those two were the only rights, set `access` to a right the authorization server grants. The resolved configuration includes `signals: false` only in that case. Callers test `config.signals !== false`.

`GnapClient.fromFile(path)` reads the file and the key. It does not discover. `GnapClient.resolve(object, baseDir)` and `GnapClient.create(resolved)` build one from an object. Relative paths start at `baseDir`, which for a file is the file's directory.

## Grant

`requestGrant({ access, user, expectedSub, context, subject, interact })` returns `{ redirectUrl, pending }` or `{ grant }` when the server issues the token immediately. Keep `pending.id` with the browser. The continuation token stays here. `{ interact: false, subject: false }` asks for a client-only grant (RFC 9635 section 1.6.2): the application acting as itself, which is what a Shared Signals receiver should poll with.

`finishRedirect(query, { allowedIds })` completes a redirect. The result names the `pendingId` it consumed, so a caller can drop only that id from its cookie and leave another tab's sign-in pending. `allowedIds` is required. An id that is not in it does not consume the pending. The hash is single use and compared in constant time. A front-channel token (`access_token`, `id_token`, `token`, `value`, `continue`, `refresh_token`) is refused. Duplicate query parameters are refused.

`finishPush(body)` completes `{ hash, interact_ref }` posted by the authorization server. The hash is the authenticator; there is no `allowedIds`.

`authorizationHeaders(grant, { method, url, body })` returns `Authorization: GNAP` and the proof headers. Pass the exact body that will be sent. `call` sends that request. `rotate` posts to the manage URI; concurrent calls for one grant share one request, and a later call with the grant already rotated returns the new grant without spending the old management token again. `revoke` deletes the continuation URI. `ensureFresh` rotates when `expiresAt` is within 60 seconds or already past.

`tls()` is `ca`, and for mutual TLS the certificate and the PKCS#8 key. `security` describes the posture. `instanceId` is set from the first response that carries one.

A `continue` or `manage` URI on another origin, or one with user information (`user:password@`), throws before the request is sent. `too_fast` adopts the continuation in the error body, waits, and retries inside `maxWaitSec`. A zero wait is retried at most twice.

## Subject

An `id_token` assertion is verified against the issuer's JWKS: `iss` equals `idTokenIssuer`, `sub` and `exp` are present, the times sit inside the skew, and `aud` intersects the instance id and the application identifier when either is known. `iss_sub.sub` must equal the token's `sub`. HMAC and `none` are refused. Without an `id_token`, `sub` falls back to an opaque id and then an account URI, and `assertionVerified` is false.

## Errors

`GnapError` has `code` (`config`, `discovery`, `protocol`, `validation`, `signature`, `ssf`) and, when the authorization server named one, `gnapError` (`user_denied`, `too_fast`, …). `continuation` is the handle from a `too_fast` body. `context` is whatever `requestGrant` was given, on a finish that fails after the pending was found.

## Shared Signals

With `signals` left on, `SignalsReceiver` polls one stream. `signals: false` does not start it and does not contact a transmitter. `SignalsReceiver` stays exported for a caller that builds one itself. `headers` receives `{ method, url, body }` so the proof covers the body. `track` / `untrack` maintain the session index. `on(type, handler)` and `on('*')` see each verified event. `endOn` defaults to session-revoked, account-disabled, account-purged, credential-compromise, and sessions-revoked. `verify(state)` asks for a verification event.

`EVENT`, `CAEP_EVENTS`, `RISC_EVENTS`, `DEFAULT_EVENTS_REQUESTED`, and `DEFAULT_ENDING_EVENTS` are the event URIs. `MemorySessionIndex` is the default index. `trackedFromPerson` builds a row from a GNAP subject.

## Signature algorithms

### Verified

Every signature this library verifies (a Security Event Token from the transmitter, and an `id_token` assertion in the grant's subject) goes through one verifier, `verifyCompactJws` in `src/ssf/jws.ts`. `SUPPORTED_JWS_ALGS` is the list:

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | SETs, `id_token` assertions | RSA key of 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | SETs, `id_token` assertions | RSA key of 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | SETs, `id_token` assertions | RSA key of 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | SETs, `id_token` assertions | salt = hash length; RSA key of 2048 bits or more |
| `PS384` | RSASSA-PSS, SHA-384 | SETs, `id_token` assertions | salt = hash length; RSA key of 2048 bits or more |
| `PS512` | RSASSA-PSS, SHA-512 | SETs, `id_token` assertions | salt = hash length; RSA key of 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | SETs, `id_token` assertions | `crv` must be `P-256`; the signature is raw `r` then `s` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, `id_token` assertions | `crv` must be `P-384` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, `id_token` assertions | `crv` must be `P-521` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, `id_token` assertions | `crv` must be `secp256k1` |
| `EdDSA` | EdDSA (RFC 8037) on Ed25519 and Ed448 | SETs, `id_token` assertions | the key's `crv` decides the curve |
| `Ed25519` | EdDSA on Ed25519 (RFC 9864) | SETs, `id_token` assertions | an Ed25519 key only |
| `ML-DSA-44` | ML-DSA (FIPS 204) | SETs, `id_token` assertions | `AKP` key (RFC 9964) with the same `alg`; pure, empty context |
| `ML-DSA-65` | ML-DSA (FIPS 204) | SETs, `id_token` assertions | as `ML-DSA-44` |
| `ML-DSA-87` | ML-DSA (FIPS 204) | SETs, `id_token` assertions | as `ML-DSA-44` |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | SETs, `id_token` assertions | `AKP` key with the same `alg`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | SETs, `id_token` assertions | as `SLH-DSA-SHA2-128s` |
| `ML-DSA-44-ES256` | composite ML-DSA-44 + ECDSA P-256 | SETs, `id_token` assertions | draft name |
| `ML-DSA-65-ES256` | composite ML-DSA-65 + ECDSA P-256 | SETs, `id_token` assertions | draft name |
| `ML-DSA-65-ES384` | composite ML-DSA-65 + ECDSA P-384 | SETs, `id_token` assertions | draft name |
| `ML-DSA-87-ES384` | composite ML-DSA-87 + ECDSA P-384 | SETs, `id_token` assertions | draft name |
| `ML-DSA-44-Ed25519` | composite ML-DSA-44 + Ed25519 | SETs, `id_token` assertions | draft name |
| `ML-DSA-65-Ed25519` | composite ML-DSA-65 + Ed25519 | SETs, `id_token` assertions | draft name (-03) |
| `ML-DSA-87-Ed448` | composite ML-DSA-87 + Ed448 | SETs, `id_token` assertions | draft name (-03) |

- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 and the -03 encodings are both accepted (ECDSA public key `0x04 || x || y` with a DER signature, or `x || y` with `r || s`), and both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964); the composite names are still draft names.
- **Keys** are chosen by `kid` from the published JWKS, never from the token, and must fit the algorithm: an EC key on the algorithm's curve, an `OKP` key whose `crv` the algorithm uses, an `AKP` key whose `alg` is the algorithm. An RSA key under 2048 bits is refused.
- **Refused:** `none`, and `HS256`, `HS384`, `HS512` (a transmitter or an issuer signs with its private key). A header with `crit` is refused.
- **Runtime:** node:crypto alone, with the OpenSSL 3.5 Node.js bundles; the library has no cryptographic dependency. Node.js 24.22.1 or later (`engines: >=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497); Node.js 24.8.0 is the oldest Node.js 24 that verifies ML-DSA with a context string and reads SLH-DSA keys. CI runs the suite on 24.22.1 as well as on the Node 26.13.1 image.
- **Interop:** `test/sig-interop.test.ts` runs every algorithm against vectors produced by iya-sts's own signer (`test/fixtures/sig-interop`), through `verifyCompactJws` and through the receiver's poll, and fails if an algorithm on `SUPPORTED_JWS_ALGS` has no passing vector.

### Signed by the library

The library signs with one key, the GNAP client instance key (`privateKey`, read by `loadClientKey` in `src/keys.ts`, signed by `JwsSigningKey` in `src/signing-key.ts`, node:crypto alone). The algorithm follows from that key, and the registered JWK carries it as `alg`; for an RSA key, `keyAlg` picks among the six RSA algorithms. `privateKey` is a PEM (PKCS#8, SEC1 or PKCS#1) or a private JWK (AKP with `priv` for ML-DSA, SLH-DSA and the composites).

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
| GNAP key proof `jwsd`: a detached JWS (RFC 9635 section 7.3.3) in the `Detached-JWS` header (`detachedJws` in `src/jwsd.ts`) | every algorithm in the table above (the key's) | — | as the table above | `keyProof: "jwsd"`. Header `typ: gnap-binding-jwsd`, `alg`, `kid`, `htm`, `uri`, `created`, and `ath` (SHA-256 of the access token) when a token is presented; the payload is the base64url SHA-256 of the body, attached |
| GNAP key proof `mtls`: the TLS client certificate | the TLS handshake's `CertificateVerify` is signed by Node.js's TLS stack (OpenSSL), with the scheme TLS negotiates; the library itself signs nothing for this proof. A composite key cannot be used | used when `keyProof` is omitted and `certificate` is set | the certificate's key (EC P-256 from `generate-key` or the realm's TLS client CA) | `keyProof: "mtls"`, `certificate` |
| The self-signed certificate made by `createSelfSignedKeyPair` and `npx gnap-caep-risc-nodejs generate-key` (`src/x509.ts`) | `ecdsa-with-SHA256` (1.2.840.10045.4.3.2), DER signature | the only one | a new EC P-256 key; keyUsage `digitalSignature` | none |

The JWK thumbprint (`kid`, `keyid`) is RFC 7638 over `crv`/`kty`/`x`/`y`, `e`/`kty`/`n`, `crv`/`kty`/`x`, or for AKP keys `alg`/`kty`/`pub`. `test/outbound.test.ts` signs an `httpsig` and a `jwsd` grant request with every algorithm and verifies both with the library's own verifier, and `test/client.test.ts` runs a grant with each against the stub authorization server; with `OUTBOUND_ARTIFACTS_DIR` set the proofs are written for iya-sts's own GNAP verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accepts every classical one and refuses the post-quantum ones as rcbj/iya-sts#2709 describes.

The embedded PEP's RFC 7523 assertion and its DPoP proofs are signed by the optional `iya-pep` package with `pep.assertionKey`, not by this library.

## Encryption algorithms

This library performs no encryption or decryption. GNAP access tokens are opaque to it, and it never decrypts a JWE: a Security Event Token or `id_token` that is not a three-part compact JWS is refused (`verifyCompactJws`). iya-sts encrypts nothing to a GNAP client. TLS is Node.js's (`node:tls`), not the library's.

**Other cryptography:** the interaction finish hash, `sha-256` only (RFC 9635 section 4.2.3, `interactionHash` in `src/hash.ts`), compared in constant time; the client's interaction nonce (24 bytes) and the HTTP signature nonce (16 bytes) from `node:crypto` `randomBytes`; `Content-Digest` `sha-256` (RFC 9530); `ath`, SHA-256; the JWK thumbprint (RFC 7638, SHA-256), which is the key's `kid` and `keyid`; a certificate's identity, `x5t#S256` (SHA-256 of the DER).

## Several users at once

Node runs one request at a time on one thread, but every `await` lets another request in, so the races are between awaits. The contract:

- **One `GnapClient` per application, shared by every request.** Its pending grants, used finish hashes, issuer keys, revoked continuations and rotations are this process's, and each is safe to use from concurrent requests. A finish hash is consumed before the first await, so of any number of callbacks carrying one hash exactly one continues the grant. The ID token JWKS is fetched once for concurrent first sign-ins. `rotate` and `ensureFresh` are single-flight per management handle.
- **A `Grant` belongs to one person's session**, never to process-wide "latest" or "current" state. Keep it in that person's session. After `ensureFresh`, store the result only if the session still holds the grant you passed, so an older answer never replaces a newer one.
- **Rotation coordination is per process.** Two processes that hold one grant (a shared session store behind a load balancer) can each rotate it; coordinate that in the store, or keep each grant in one process.
- **One `SignalsReceiver` per application, shared.** `track` and `untrack` may be called from concurrent requests: Add Subject and Remove Subject for one subject are queued, and each looks at who is still tracked when it runs, so a sign-in and a sign-out racing for one person leave the subject on the stream exactly when somebody is still signed in. A failed Add Subject is retried before the next poll. Sessions tracked before `start()` finishes get their Add Subject during it. Concurrent `start()` calls share one start; `stop()` ends the poll loop even with a poll in flight, a later `start()` begins one new loop, and a `stop()` during a start makes that start reject. `pollOnce()` joins a poll already in flight.
- **Poll the stream with the application's own grant**, a client-only one, never a person's. A person's grant ends when they sign out or are revoked.
- **`MemorySessionIndex` is one process's memory.** An application with several processes gives each the same `SessionIndex` implementation over a shared store; that store must make `add`, `remove` and the lookups safe under concurrent use.
- An ending event ends only the sessions whose provider session, person or email the event names.

`test/concurrency.test.ts` and the repository's `scripts/demo-concurrency.test.ts` hold this contract.

## Key generation

```sh
npx gnap-caep-risc-nodejs generate-key --config gnap.json [--cn name] [--days 1095] [--force]
```

P-256, PKCS#8, and a self-signed certificate. Existing files are kept unless `--force` is set.
