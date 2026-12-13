// The one client key. A registered GNAP client presents it by value on the first grant request and
// proves it on every request: mutual TLS (the connection's certificate), an HTTP message signature,
// or a detached JWS. The private key stays in this process.
//
// A JWK's `kid` is its RFC 7638 thumbprint, and that is the signature's `keyid`, so the two cannot
// disagree. The signing itself is signing-key.ts (node:crypto): RSA (2048 bits or more; RS256 by
// default, RS384/RS512/PS256/PS384/PS512 by `keyAlg`), EC by the curve's OID (P-256 ES256, P-384
// ES384, P-521 ES512, secp256k1 ES256K), Ed25519 and Ed448 (EdDSA), ML-DSA, SLH-DSA and the composite
// ML-DSA algorithms (AKP keys). X25519/X448 and other curves are refused when the key is loaded.
// iya-sts refuses post-quantum GNAP key proofs until rcbj/iya-sts#2709. A certificate's identity is the SHA-256 of its DER (x5t#S256). iya-sts reads a `cert`
// member as PEM, with or without the header.

import { createHash, createPublicKey, X509Certificate, type KeyObject } from 'node:crypto';
import { GnapError } from './errors.ts';
import { JwsSigningKey, PQ_SIGNING_ALGS, jwkThumbprint as thumbprintOf } from './signing-key.ts';

export type KeyProof = 'mtls' | 'httpsig' | 'jwsd';

export interface PublicJwk {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
  /** The AKP public key (ML-DSA, SLH-DSA, composite). */
  pub?: string;
  alg: string;
  kid: string;
}

/** The key this process signs and, for mutual TLS, presents. */
export interface ClientKey {
  proof: KeyProof;
  /** The private key, which mutual TLS presents. A composite key's is its ML-DSA half (no TLS use). */
  privateKey: KeyObject;
  /** What signs: the key with its algorithm fixed. */
  signer: JwsSigningKey;
  /** Set for `httpsig` and `jwsd`. */
  jwk?: PublicJwk;
  /** The leaf, PEM. This is the `cert` member of a mutual-TLS key. */
  certificatePem?: string;
  /**
   * What mutual TLS presents: the leaf, then any intermediates that were in the same file.
   * A grant request names only the leaf. The handshake needs the intermediates or the
   * authorization server cannot build a path to its trust anchor.
   */
  tlsChainPem?: string;
  /** RFC 7638 thumbprint of the JWK, or x5t#S256 of the certificate. */
  thumbprint: string;
  /** JWS `alg` (`ES256`, `RS256`, `EdDSA`, ...). HTTP signatures do not send it. */
  alg: string;
  /** The JWK `kid`. Equal to `thumbprint` for a JWK. */
  kid: string;
}

/** RFC 7638 thumbprint, SHA-256, base64url. AKP keys (RFC 9964): alg, kty, pub. */
export function jwkThumbprint(jwk: { kty: string; crv?: string; x?: string; y?: string; n?: string; e?: string; alg?: string; pub?: string }): string {
  if (!['EC', 'RSA', 'OKP', 'AKP'].includes(jwk.kty)) throw new GnapError('config', `a ${jwk.kty} key is not a GNAP client key this library loads`);
  return thumbprintOf(jwk as never);
}

/** The algorithms whose GNAP key proofs iya-sts refuses until rcbj/iya-sts#2709. */
export const GNAP_PENDING_ALGS: readonly string[] = PQ_SIGNING_ALGS;

/**
 * The public key object RFC 9635 section 7.1 puts in `client.key`, and that iya-sts stores as
 * `gnapKey`. Mutual TLS sends the certificate as PEM. The others send a JWK whose `kid` is the thumbprint.
 */
export function publicKeyObject(key: ClientKey): Record<string, unknown> {
  if (key.proof === 'mtls') {
    if (!key.certificatePem) throw new GnapError('config', 'mutual TLS needs the client certificate');
    return { proof: 'mtls', cert: key.certificatePem.trim() };
  }
  if (!key.jwk) throw new GnapError('config', `${key.proof} needs a JWK`);
  const jwk: Record<string, string> = { kty: key.jwk.kty };
  if (key.jwk.crv) jwk.crv = key.jwk.crv;
  if (key.jwk.x) jwk.x = key.jwk.x;
  if (key.jwk.y) jwk.y = key.jwk.y;
  if (key.jwk.n) jwk.n = key.jwk.n;
  if (key.jwk.e) jwk.e = key.jwk.e;
  if (key.jwk.pub) jwk.pub = key.jwk.pub;
  jwk.alg = key.alg;
  jwk.kid = key.kid;
  return { proof: key.proof, jwk };
}

/** Signs `data` with the key's algorithm: ECDSA raw R||S, RSA-PSS salt = digest length, PQ pure (empty context), composites as draft-ietf-jose-pq-composite-sigs. */
export function signRaw(key: ClientKey, data: Buffer): Buffer {
  return key.signer.signBytes(data, key.alg);
}

function publicFrom(signer: JwsSigningKey): PublicJwk {
  const exported = signer.publicJwk as { kty: string; crv?: string; x?: string; y?: string; n?: string; e?: string; pub?: string };
  const kid = jwkThumbprint({ ...exported, alg: signer.alg });
  return {
    kty: exported.kty, alg: signer.alg, kid,
    ...(exported.crv ? { crv: exported.crv } : {}),
    ...(exported.x ? { x: exported.x } : {}),
    ...(exported.y ? { y: exported.y } : {}),
    ...(exported.n ? { n: exported.n } : {}),
    ...(exported.e ? { e: exported.e } : {}),
    ...(exported.pub ? { pub: exported.pub } : {}),
  };
}

const PEM_BEGIN = '-----BEGIN CERTIFICATE-----';
const PEM_END = '-----END CERTIFICATE-----';

/**
 * PEM certificates in the order they appear. A chain file is leaf first. A scan with indexOf rather
 * than a lazy regular expression, which is quadratic on many BEGIN lines with no END.
 */
export function certificateBlocks(pem: string): string[] {
  const blocks: string[] = [];
  let from = 0;
  for (;;) {
    const begin = pem.indexOf(PEM_BEGIN, from);
    if (begin < 0) break;
    const end = pem.indexOf(PEM_END, begin + PEM_BEGIN.length);
    if (end < 0) break;
    blocks.push(pem.slice(begin, end + PEM_END.length));
    from = end + PEM_END.length;
  }
  return blocks;
}

/**
 * Loads the private key and, when mutual TLS is the proof or a certificate was given, checks that the
 * certificate is that key's. `proof` defaults to mutual TLS when a certificate is present.
 * A file with several certificates is a chain: the key is the first, and the handshake sends all of them.
 */
export function loadClientKey(privateKeyPem: string, certificatePem: string | undefined, proof: KeyProof | undefined, alg?: string): ClientKey {
  let signer: JwsSigningKey;
  try {
    signer = JwsSigningKey.fromText(privateKeyPem, alg ? { alg } : {});
  } catch (err) {
    throw new GnapError('config', `the private key could not be used: ${(err as Error).message}`, { cause: err });
  }
  const privateKey = signer.keyObject;
  const jwk = publicFrom(signer);
  let certificate: X509Certificate | undefined;
  if (certificatePem) {
    try {
      certificate = new X509Certificate(certificatePem);
    } catch (err) {
      throw new GnapError('config', `the certificate could not be read: ${(err as Error).message}`, { cause: err });
    }
    const fromKey = createPublicKey(privateKey).export({ type: 'spki', format: 'der' }) as Buffer;
    const fromCert = certificate.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    if (!fromKey.equals(fromCert)) throw new GnapError('config', 'the certificate is not the public half of the private key');
  }
  const chosen: KeyProof = proof ?? (certificate ? 'mtls' : 'httpsig');
  if (chosen === 'mtls' && !certificate) throw new GnapError('config', 'keyProof "mtls" needs certificate');
  if (chosen === 'mtls') {
    const blocks = certificateBlocks(certificatePem!);
    const leafPem = `${(blocks[0] ?? certificatePem!).trim()}\n`;
    const tlsChainPem = `${(blocks.length ? blocks : [certificatePem!]).map((block) => block.trim()).join('\n')}\n`;
    const thumbprint = createHash('sha256').update(certificate!.raw).digest('base64url');
    if (jwk.kty === 'AKP' && jwk.alg.includes('-E')) throw new GnapError('config', 'mutual TLS cannot present a composite key');
    return {
      proof: 'mtls', privateKey, signer, jwk, certificatePem: leafPem, tlsChainPem,
      thumbprint, alg: jwk.alg, kid: jwk.kid,
    };
  }
  return { proof: chosen, privateKey, signer, jwk, ...(certificatePem ? { certificatePem } : {}), thumbprint: jwk.kid, alg: jwk.alg, kid: jwk.kid };
}
