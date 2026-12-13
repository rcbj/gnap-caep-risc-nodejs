# gnap-caep-risc-nodejs

A **server-side GNAP client** for traditional Node.js web applications, written in TypeScript and usable from JavaScript, and a traditional web demo built on it. The key is registered and proved by mutual TLS, an HTTP message signature, or a detached JWS. Tokens are key-bound. The library also receives CAEP and RISC events on one Shared Signals poll stream. It has no runtime dependency. The embedded PEP, [iya-pep](https://github.com/rcbj/iya-pep-nodejs), is an optional peer dependency pinned to one commit: install it to enable a `pep` section ([docs/remote-pep.md](docs/remote-pep.md#build)). It is loaded only when a configuration has a `pep` section, and a `pep` section without it is refused.

The configuration uses the same names as [`gnap-caep-js`](https://github.com/rcbj/gnap-caep-js) where they overlap. That project is a browser application and identifies itself with a `class_id`. This one is a server, and the key is the credential.

It is built and tested against [iya-sts](https://rcbj.github.io/iya-sts/). How that service registers a GNAP application is [its GNAP page](https://rcbj.github.io/iya-sts/gnap.html) and [Configure a GNAP application](https://rcbj.github.io/iya-sts/configure-gnap.html).

**Documentation:** <https://rcbj.github.io/gnap-caep-risc-nodejs/>

| Path | |
|---|---|
| [`packages/gnap-caep-risc-nodejs`](packages/gnap-caep-risc-nodejs) | The library, published to npm as [`gnap-caep-risc-nodejs`](https://www.npmjs.com/package/gnap-caep-risc-nodejs). |
| [`demo`](demo) | A traditional server-rendered web application, run in one container. |
| [`scripts/configure-iya-sts.ts`](scripts/configure-iya-sts.ts) | Registers the GNAP client on a running iya-sts and creates a test user. |

## Credentials

Every credential the library, its demo and its embedded PEP hold, who makes each one, and what it proves. No value of any of them is in this repository, in the demo image, or in a log line. The demo keeps its key material in `demo/generated/`, which `.gitignore` and `.dockerignore` keep out (only the public `tlsCa` chain enters the image).

### The application's own credentials

| Credential | Type | Made or issued by | Where it lives | Used for | How iya-sts knows it | Rotation |
|---|---|---|---|---|---|---|
| **Client instance key** and its certificate | EC P-256 (ES256) in the demo; the library also loads RSA keys | Development: `npm run generate-key` (a self-signed certificate). Product: the realm's TLS client Issuing CA, through `POST /admin-api/applications/issue-tls-client-certificate`, which `scripts/configure-iya-sts.ts` calls when `keyProof` is `mtls` and the realm's `gnap.mtlsTrust` is `pki` (or `auto` in product mode) | `privateKey` and `certificate` (`file:`, `env:` or inline PEM): the demo's are `file:generated/client.key` and `file:generated/client.crt`. An issued key is written 0600 and never printed | Proves every GNAP request: `keyProof` `mtls`, `httpsig` or `jwsd`. Every access token is bound to it; a bearer token is refused | The application entry's `gnapKey`: the certificate under `mtls`, the public JWK otherwise | Re-registering an existing application leaves `gnapKey` as it is. Under PKI trust, remove the certificate file and run the install script: it has a new one issued and sets `gnapKey`. It also replaces a self-signed certificate |
| **GNAP access token** | Key-bound token | iya-sts, at the end of a grant | In process memory only | The grant's access rights, sent with the key proof | It issued it | `ensureFresh` rotates it when 60 s or less are left |
| **Management access token** | Key-bound token | iya-sts, with the grant | Memory only | Rotating the access token | It issued it | Comes back with each rotation |
| **Continuation access token** | Key-bound token | iya-sts, with the pending and the finished grant | Memory only | `finishRedirect`, and `revoke` (a DELETE of the continuation URI) | It issued it | Per grant |
| **The token for Shared Signals calls** | The GNAP access token above | — | Memory only | Stream discovery, creation, polls and verification | The `ssf.read` / `ssf.manage` rights, which the install script grants (`SSF_READ`, `SSF_MANAGE`) | Follows the access token |
| **The test user's password** (demo only) | Password | iya-sts generates it, or you give `GNAP_DEMO_USER_PASSWORD` | `demo/generated/<user>.password`, created 0600, only when iya-sts generated it; only the path is printed | Signing in as `gnap-caep-risc-nodejs-demo-user` | The directory | Set `GNAP_DEMO_USER_PASSWORD` and run the install script again |

### The embedded PEP's credentials

The PEP is a principal of its own: the service account `pep-gnap-caep-risc-nodejs-demo` (`--pep-name`), created with no password (`credential: none`) as a service account and put in the `remote-peps` group.

| Credential | Type | Made or issued by | Where it lives | Used for | How iya-sts knows it | Rotation |
|---|---|---|---|---|---|---|
| **PEP key** | EC P-256 (RSA of 2048 bits or more is accepted) | `openssl` in the install script, only when the file is missing; only the certificate request is sent | `pep.assertionKey`, relative to the configuration's directory. The demo's is `generated/pep-key.pem`, created 0600, never printed, never in the image | Signs an RFC 7523 assertion (`iss` and `sub` the PEP's name) as client `sts-remote-pep`, and the DPoP proof of every call | `POST /admin-api/xacml/issue-pep-credential` certifies the request and binds the PEP to the application. `set-pep-application` rebinds a kept key | Delete `generated/pep-key.pem` and run the install script with `--pep` |
| **The PEP's access tokens** | DPoP-bound | The realm's token endpoint | Memory only; never logged | Registration, heartbeat, catalogue, policies, the PIP, decision records, and `central` evaluation | It issued them | Automatic |

The library refuses a PEP key whose JWK thumbprint is the client instance key's: `pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own`. The certificate's `x5t#S256` is not that thumbprint. [docs/remote-pep.md](docs/remote-pep.md) is the guide.

### Install-time only

| Credential | Where | Used for |
|---|---|---|
| `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) | The environment of `scripts/configure-iya-sts.ts` only; never stored or printed. The live script passes it as `-e NAME` | HTTP Basic for `sts-api-client` at `/oauth2/token` (`client_credentials`, scope `admin:read admin:write`). Defining the custom attribute `attr1` mints a second token with `admin:read admin:security` |
| `GNAP_DEMO_USER_PASSWORD` | Environment, optional | The test user's password |

The running demo needs neither.

### Trust material

- **`tlsCa`** (demo: `generated/idp-ca.pem`) is the iya-sts listener CA trust chain, public material. The install script writes it on every run and the demo image carries it. The library and, unless `pep.tlsCa` names another, the embedded PEP verify iya-sts with it. The host name is always checked.
- **What iya-sts verifies:** the client instance key's proof against `gnapKey` (and, under PKI, the certificate's chain and its binding to the application); the PEP's assertion and proofs against the key `issue-pep-credential` registered.
- **What the library verifies:** the ID token against `idTokenIssuer`'s JWKS, and each Security Event Token against the transmitter's JWKS, with node:crypto: every algorithm in [Signature algorithms](#signature-algorithms).

### Development and product iya-sts

- **GNAP mTLS trust**, `gnap.mtlsTrust`: `auto` is `pinned` in development and `pki` in product.
  - **`pinned`**: iya-sts accepts the exact certificate in `gnapKey`, so a self-signed client certificate works.
  - **`pki`**: a self-signed certificate is refused (`STS-GNAP-0287`). The certificate must chain to the realm's client truststore and be bound to the application.
  - **The install script** asks the realm which model it uses. With `keyProof` `mtls` under `pki` (or `auto` while `GET /mode` is `product`), it calls `issue-tls-client-certificate` (`ec-p256`, subject `urn:sts:application:<id>`), decrypts the one-time key with `openssl pkey -passin env:GNAP_CLIENT_KEY_PASSWORD` into `privateKey` (0600), writes the certificate and chain, and registers `gnapKey`. The password is never printed. A certificate the realm already issued is kept.
  - **`httpsig` and `jwsd`** register a public JWK. `gnap.mtlsTrust` does not apply to them.
- **The listener CA** of a development iya-sts is new when that process restarts. Run the install script again and rebuild the demo image, or leave `TLS_CA_REFRESH` on. In product the chain is stable.
- **The PEP key** is certified by `issue-pep-credential` in both modes.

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
- **Interop:** `test/sig-interop.test.ts` runs every algorithm against vectors produced by iya-sts's own signer (`packages/gnap-caep-risc-nodejs/test/fixtures/sig-interop`), through `verifyCompactJws` and through the receiver's poll, and fails if an algorithm on `SUPPORTED_JWS_ALGS` has no passing vector.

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

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).

## Install

```sh
npm install gnap-caep-risc-nodejs
```

See the [package README](packages/gnap-caep-risc-nodejs/README.md) for the reference and the [server-side guide](packages/gnap-caep-risc-nodejs/docs/guide.md) for a walkthrough.

## Run the demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

With [iya-sts](https://rcbj.github.io/iya-sts/) on `https://localhost:8081`:

```sh
npm install
npm run generate-key -- --config demo/gnap.json --cn localhost
ADMIN_API_CLIENT_SECRET=… npm run configure-iya-sts
docker compose up --build
```

Open <http://localhost:3000>. The setup script's test user is `gnap-caep-risc-nodejs-demo-user`. Unless `GNAP_DEMO_USER_PASSWORD` sets its password, iya-sts generates one, and the install script writes it to `demo/generated/gnap-caep-risc-nodejs-demo-user.password` (created mode 0600) and prints only that path, never the password.

`GET /live-status` is JSON for the sign-in in this browser and the Shared Signals events the demo has accepted: `signedIn`, `subject`, `receiver`, and events of `type` and `jti`. It does not include tokens.

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/gnap.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library trusts every certificate in it, in addition to Node's own store.

`scripts/configure-iya-sts.ts`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`; the client key, its certificate and the test user's password stay out of the image. A build with no chain file yet (a fresh clone, CI's `--target test`) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing path and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both.

The container entrypoint also refreshes the file from the provider at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. The refresh verifies the provider against the chain the file already holds; only when that chain cannot verify it (no file yet, or a new CA) does it take the provider's chain on first use, still checking that it names the host and is signed link by link, and it prints the root's SHA-256 to compare with iya-sts's PKI page. `TLS_CA_REFRESH=0` turns the refresh off. `node scripts/trust-chain.mjs --config demo/gnap.json` refreshes it by hand. Compose still mounts `demo/generated` (for the client key and certificate), which hides the image's copy behind the host's file.

## Tests

```sh
docker build --target test .
```

That target runs the unit suite in the Node image. It uses a stub authorization server and a stub transmitter. `npm test` runs the same suite on the host. The concurrency tests are `packages/gnap-caep-risc-nodejs/test/concurrency.test.ts` (many callers released at once against one client and one receiver: sign-ins, one finish hash, rotation, the subject list, start and stop) and `scripts/demo-concurrency.test.ts`, which runs `demo/server.ts` against the stub with a dozen cookie jars signing in at once, two tabs of one browser finishing together (both kept when the browser already has an account; one kept and nothing left of the other when it has none, through a redirect finish or a grant with no interaction), account lists that never join across browsers, per-account protected pages, and a session-revoked event for one person while another stays signed in. The library's thread-safety contract is in its README, *Several users at once*.

`python3 scripts/live_iya_sts.py` is the live half. It starts a fresh iya-sts from its `main` branch in memory mode when `IYA_STS_URL` is unset (`IYA_STS_IMAGE` names an iya-sts image to start instead of building one). It copies this checkout to a scratch build context, generates the demo's key and runs the install script `scripts/configure-iya-sts.ts` in this repository's `tools` image, which writes the `tlsCa` chain. Then it builds the demo image, checks the image carries the chain and nothing else from `demo/generated`, starts it with only the client key and certificate mounted and `TLS_CA_REFRESH=0`, signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. `LIVE_STS_PORT` (default 18547) and `LIVE_DEMO_PORT` (default 18647) choose the ports. It never binds port 3000, 8081, or 18481 to 18495, and it runs no Node on the host. `--pep` (or `LIVE_PEP=1`) also checks central against local on `/orders/42` and `/attribute-protected`, including a policy change delivered by `pep-policies-changed`; those runs, `--ui`, and `--authzen` default to ports 18558 and 18658. `--ui` drives `scripts/live_ui_browser.py`. `--authzen` runs `scripts/authzen-live.ts` in the tools image. The nightly workflow runs the unit suite and this script at 06:00 UTC.
