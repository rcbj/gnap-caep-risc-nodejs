// What this client signs, with every algorithm iya-sts accepts (sig-interop-vectors/OUTBOUND_SPEC.md):
// the GNAP key proofs (RFC 9421 HTTP message signatures and RFC 9635 detached JWS). Each algorithm signs
// a grant request both ways and a verifier of its own (test/verify-bytes.ts) accepts it; the key loader
// takes the algorithm from the key and refuses keys that cannot sign. iya-sts refuses post-quantum
// GNAP key proofs until rcbj/iya-sts#2709: those are expected to fail there, linked to that issue.
//
// With OUTBOUND_ARTIFACTS_DIR set, every proof is also written in the input format of
// sig-interop-vectors/outbound/tools/sts-verify.mjs, so iya-sts's own GNAP verifier can be run over
// them (outside CI: the iya-sts image is not public).

import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { GNAP_PENDING_ALGS, JwsSigningKey, SIGNING_ALGS, loadClientKey, publicKeyObject } from '../src/index.ts';
import { signRequest } from '../src/httpsig.ts';
import { detachedJws, signDetachedJws } from '../src/jwsd.ts';
import type { Jwk } from '../src/ssf/jws.ts';
import { verifySignatureBytes } from './verify-bytes.ts';

/** A 1024-bit RSA key, committed as a fixture: the library must refuse it (and nothing here makes one). */
const WEAK_RSA_PEM = readFileSync(new URL('./fixtures/weak-rsa-1024.pem', import.meta.url), 'utf8');

const IYA_STS_ASYMMETRIC = [
  'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'ES256K', 'EdDSA',
  'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s',
  'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448',
];
const D2 = 'rcbj/iya-sts#2709: iya-sts refuses post-quantum GNAP key proofs (httpsig, jwsd, jws)';

const artifacts = process.env.OUTBOUND_ARTIFACTS_DIR;
if (artifacts) mkdirSync(artifacts, { recursive: true });
function artifact(name: string, body: Record<string, unknown>): void {
  if (!artifacts) return;
  if (GNAP_PENDING_ALGS.includes(String(body.alg))) body.known_defect = D2;
  if (body.alg === 'ES256K') {
    delete body.expect;
    body.expect_by_mode = { development: 'accepted', product: 'refused' };
  }
  writeFileSync(join(artifacts, `${name}.json`), JSON.stringify(body, null, 2));
}

const TARGET = 'https://as.example.test/gnap';

describe('GNAP key proofs', () => {
  it('offers every asymmetric algorithm iya-sts accepts, and marks the post-quantum ones pending iya-sts#2709', () => {
    assert.deepEqual([...SIGNING_ALGS].sort(), [...IYA_STS_ASYMMETRIC].sort());
    assert.deepEqual([...GNAP_PENDING_ALGS].sort(), IYA_STS_ASYMMETRIC.filter((a) => /^(ML|SLH)-/.test(a)).sort());
  });

  for (const alg of IYA_STS_ASYMMETRIC) {
    it(`signs an httpsig and a jwsd grant request with ${alg}`, async () => {
      const { privateJwk } = JwsSigningKey.generate(alg);
      const rsa = /^(RS|PS)/.test(alg);
      for (const proof of ['httpsig', 'jwsd'] as const) {
        const key = loadClientKey(JSON.stringify(privateJwk), undefined, proof, rsa ? alg : undefined);
        assert.equal(key.alg, alg);
        const clientKey = publicKeyObject(key);
        const jwk = clientKey.jwk as Jwk;
        assert.equal(jwk.alg, alg);
        assert.equal(jwk.kid, key.kid);
        const body = JSON.stringify({ access_token: { access: ['read'] }, client: { key: clientKey } });
        const headers: Record<string, string> = { 'content-type': 'application/json' };
        if (proof === 'httpsig') {
          const signed = signRequest(key, { method: 'POST', url: TARGET, headers, body });
          assert.doesNotMatch(signed['signature-input'], /;alg=/);
          const params = signed['signature-input'].replace(/^sig1=/, '');
          const base = `"@method": POST\n"@target-uri": ${TARGET}\n"content-digest": ${signed['content-digest']}\n"@signature-params": ${params}`;
          const sig = Buffer.from(/^sig1=:(.*):$/.exec(signed.signature)![1]!, 'base64');
          assert.equal(verifySignatureBytes(alg, jwk, Buffer.from(base, 'utf8'), sig), true);
          sig[5] ^= 1;
          assert.equal(verifySignatureBytes(alg, jwk, Buffer.from(base, 'utf8'), sig), false);
          artifact(`gnap--httpsig--${alg}`, {
            kind: 'gnap', alg, proof, method: 'POST', target_uri: TARGET,
            headers: { ...headers, host: 'as.example.test', ...signed }, body, client_key: clientKey, signature_base: base, expect: 'accepted',
          });
        } else {
          const jws = detachedJws(key, { method: 'POST', url: TARGET, body });
          const [h, p, s] = jws.split('.');
          // The payload is b64u(SHA-256(body)) (RFC 9635 section 7.3.3), attached.
          assert.equal(p, createHash('sha256').update(body).digest('base64url'));
          const header = JSON.parse(Buffer.from(h!, 'base64url').toString()) as Record<string, unknown>;
          assert.equal(header.alg, alg);
          assert.equal(header.typ, 'gnap-binding-jwsd');
          assert.equal(verifySignatureBytes(alg, jwk, Buffer.from(`${h}.${p}`, 'ascii'), Buffer.from(s!, 'base64url')), true);
          // The same proof from the JOSE provider the algorithm's row names (jose, or this library's).
          const fromProvider = await signDetachedJws(key, { method: 'POST', url: TARGET, body, created: header.created as number });
          const [h2, p2, s2] = fromProvider.split('.');
          assert.equal(h2, h);
          assert.equal(p2, p);
          assert.equal(verifySignatureBytes(alg, jwk, Buffer.from(`${h2}.${p2}`, 'ascii'), Buffer.from(s2!, 'base64url')), true);
          artifact(`gnap--jwsd--${alg}`, {
            kind: 'gnap', alg, proof, method: 'POST', target_uri: TARGET,
            headers: { ...headers, host: 'as.example.test', 'detached-jws': jws }, body, client_key: clientKey, expect: 'accepted',
          });
        }
      }
    });
  }

  it('takes the algorithm from the key: secp256k1 ES256K, Ed448 EdDSA; RSA chooses by keyAlg', () => {
    const pem = (type: string, options: object = {}) =>
      generateKeyPairSync(type as 'ec', options as never).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    assert.equal(loadClientKey(pem('ec', { namedCurve: 'secp256k1' }), undefined, 'httpsig').alg, 'ES256K');
    assert.equal(loadClientKey(pem('ed448'), undefined, 'httpsig').alg, 'EdDSA');
    const rsa = pem('rsa', { modulusLength: 2048 });
    assert.equal(loadClientKey(rsa, undefined, 'httpsig').alg, 'RS256');
    for (const alg of ['RS384', 'RS512', 'PS256', 'PS384', 'PS512']) assert.equal(loadClientKey(rsa, undefined, 'httpsig', alg).alg, alg);
  });

  it('refuses an RSA key under 2048 bits, an X25519 or X448 key, a brainpool key, and an alg the key does not fit', () => {
    const pem = (type: string, options: object = {}) =>
      generateKeyPairSync(type as 'ec', options as never).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    assert.throws(() => loadClientKey(WEAK_RSA_PEM, undefined, 'httpsig'), /2048/);
    assert.throws(() => loadClientKey(pem('x25519'), undefined, 'httpsig'), /key agreement/);
    assert.throws(() => loadClientKey(pem('x448'), undefined, 'httpsig'), /key agreement/);
    assert.throws(() => loadClientKey(pem('ec', { namedCurve: 'brainpoolP256r1' }), undefined, 'httpsig'), /brainpoolP256r1/);
    assert.throws(() => loadClientKey(pem('ec', { namedCurve: 'P-256' }), undefined, 'httpsig', 'ES384'), /not ES384/);
  });
});
