// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The JOSE provider table (src/jose/algorithms.ts). Every algorithm the library verifies or signs has
// one row; every `standard` row is proven on `jose` itself against iya-sts's interop vectors; every
// `iya` row is listed below with what it waits for, and is still refused by the pinned `jose` — so
// when a `jose` release adds one, this test fails and says which row to move. Then a barrier-started
// run verifies and signs with `standard` and `iya` algorithms at once.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { describe, it } from 'node:test';
import { compactVerify, importJWK } from 'jose';
import { JWS_ROWS, JOSE_RELEASE, jwsProvider } from '../src/jose/algorithms.ts';
import { GnapError, JwsSigningKey, SIGNING_ALGS, loadClientKey } from '../src/index.ts';
import { detachedJws, signDetachedJws } from '../src/jwsd.ts';
import { SUPPORTED_JWS_ALGS, verifyCompactJws, type Jwk } from '../src/ssf/jws.ts';
import { verifySignatureBytes } from './verify-bytes.ts';

interface Vector { file: string; alg: string; token: string; jwks: { keys: Jwk[] }; payload: Record<string, unknown>; expect: 'valid' | 'invalid' }

const dir = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', dir), 'utf8')) as { vectors: { file: string; kind: string }[] };
const vectors: Vector[] = index.vectors
  .filter((entry) => entry.kind === 'jws')
  .map((entry) => ({ ...JSON.parse(readFileSync(new URL(entry.file, dir), 'utf8')), file: entry.file }) as Vector)
  .filter((v) => !/^HS/.test(v.alg));
const valid = vectors.filter((v) => v.expect === 'valid');

/** The `iya` rows, and the `jose` release (or event) each waits for. Moving one is a checklist item. */
const IYA_ROWS: Record<string, string> = {
  'ML-DSA-44': 'Node.js WebCrypto ML-DSA out of experimental status',
  'ML-DSA-65': 'Node.js WebCrypto ML-DSA out of experimental status',
  'ML-DSA-87': 'Node.js WebCrypto ML-DSA out of experimental status',
  ES256K: 'not planned by jose',
  'EdDSA/Ed448': 'not planned by jose',
  'SLH-DSA-SHA2-128s': 'a jose release with SLH-DSA',
  'SLH-DSA-SHAKE-128s': 'a jose release with SLH-DSA',
  'ML-DSA-44-ES256': 'a jose release with the composite signatures RFC',
  'ML-DSA-65-ES256': 'a jose release with the composite signatures RFC',
  'ML-DSA-65-ES384': 'a jose release with the composite signatures RFC',
  'ML-DSA-87-ES384': 'a jose release with the composite signatures RFC',
  'ML-DSA-44-Ed25519': 'a jose release with the composite signatures RFC',
  'ML-DSA-65-Ed25519': 'a jose release with the composite signatures RFC',
  'ML-DSA-87-Ed448': 'a jose release with the composite signatures RFC',
};

/** An `iya` row the pinned jose verifies, held back by an experimental runtime feature (ML-DSA). */
const joseVerifies = (v: { alg: string }) => JWS_ROWS.some((r) => r.alg === v.alg && r.joseVerifies);
const rowName = (row: { alg: string; crv?: string }) => (row.crv ? `${row.alg}/${row.crv}` : row.alg);
const vectorCrv = (v: Vector) => v.jwks.keys[0]?.crv;
const minimal = (jwk: Jwk, alg: string) => {
  const { kid: _kid, use: _use, ...rest } = jwk;
  return { ...rest, ...(jwk.kty === 'AKP' ? { alg } : {}) };
};

describe('the JOSE provider table', () => {
  it('pins the jose release it was checked against', () => {
    const require = createRequire(import.meta.url);
    const installed = (require('jose/package.json') as { version: string }).version;
    assert.equal(installed.split('.')[0], JOSE_RELEASE.split('.')[0]);
  });

  it('has one row per algorithm, and EdDSA one per curve', () => {
    const names = JWS_ROWS.map(rowName);
    assert.equal(new Set(names).size, names.length);
    for (const alg of SUPPORTED_JWS_ALGS) {
      if (alg === 'EdDSA') {
        assert.ok(jwsProvider(alg, 'Ed25519') && jwsProvider(alg, 'Ed448'));
      } else assert.ok(jwsProvider(alg), alg);
    }
    for (const alg of SIGNING_ALGS) assert.ok(alg === 'EdDSA' || jwsProvider(alg), alg);
    assert.equal(jwsProvider('EdDSA', 'X25519'), undefined);
    assert.equal(jwsProvider('HS256'), undefined);
    assert.equal(jwsProvider('none'), undefined);
  });

  it('lists every iya row with what it waits for', () => {
    const iya = JWS_ROWS.filter((r) => r.provider === 'iya');
    assert.deepEqual(iya.map(rowName).sort(), Object.keys(IYA_ROWS).sort());
    for (const row of iya) assert.ok(row.awaiting && row.awaiting.length > 10, `${rowName(row)} says what it waits for`);
    for (const row of JWS_ROWS.filter((r) => r.provider === 'standard')) assert.equal(row.awaiting, undefined);
  });

  it(`verifies every standard row on jose ${JOSE_RELEASE} itself, against iya-sts's vectors`, async () => {
    const proven = new Set<string>();
    for (const v of valid.filter((x) => jwsProvider(x.alg, vectorCrv(x)) === 'standard')) {
      const jwk = v.jwks.keys[0]!;
      const { payload } = await compactVerify(v.token, await importJWK(minimal(jwk, v.alg), v.alg), { algorithms: [v.alg] });
      assert.deepEqual(JSON.parse(Buffer.from(payload).toString('utf8')), v.payload, v.file);
      proven.add(v.alg === 'EdDSA' ? `EdDSA/${String(jwk.crv)}` : v.alg);
    }
    // Ed25519 (RFC 9864) has no iya-sts vector: test/sig-interop.test.ts signs one locally.
    const missing = JWS_ROWS.filter((r) => r.provider === 'standard' && r.alg !== 'Ed25519' && !proven.has(rowName(r))).map(rowName);
    assert.deepEqual(missing, []);
  });

  it('holds back ML-DSA only for the runtime: the pinned jose verifies its vectors', async () => {
    const held = valid.filter(joseVerifies);
    assert.deepEqual([...new Set(held.map((v) => v.alg))].sort(), ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
    for (const v of held) {
      const { payload } = await compactVerify(v.token, await importJWK(minimal(v.jwks.keys[0]!, v.alg), v.alg), { algorithms: [v.alg] });
      assert.deepEqual(JSON.parse(Buffer.from(payload).toString('utf8')), v.payload, v.file);
    }
  });

  it(`finds every iya row still unsupported by jose ${JOSE_RELEASE}: a failure here means a row can move`, async () => {
    for (const v of valid.filter((x) => jwsProvider(x.alg, vectorCrv(x)) === 'iya' && !joseVerifies(x))) {
      const jwk = v.jwks.keys[0]!;
      await assert.rejects(
        (async () => compactVerify(v.token, await importJWK(minimal(jwk, v.alg), v.alg), { algorithms: [v.alg] }))(),
        `${v.file}: jose verifies it now; move its row in src/jose/algorithms.ts to standard`,
      );
    }
  });

  it('signs a detached JWS through each provider, the same proof the synchronous path makes', async () => {
    for (const alg of SIGNING_ALGS) {
      const { privateJwk } = JwsSigningKey.generate(alg);
      const key = loadClientKey(JSON.stringify(privateJwk), undefined, 'jwsd', /^(RS|PS)/.test(alg) ? alg : undefined);
      const request = { method: 'POST', url: 'https://as.example.test/gnap', body: '{"a":1}', token: 'tok', created: 1767000000 };
      const sync = detachedJws(key, request);
      const viaProvider = await signDetachedJws(key, request);
      const [h, p, s] = viaProvider.split('.');
      assert.equal(`${h}.${p}`, sync.split('.').slice(0, 2).join('.'), alg);
      assert.ok(verifySignatureBytes(alg, key.jwk as never, Buffer.from(`${h}.${p}`, 'ascii'), Buffer.from(s!, 'base64url')), alg);
      // RSASSA-PKCS1-v1_5 and EdDSA are deterministic: jose and this library sign the same octets.
      if (/^RS/.test(alg) || (alg === 'EdDSA' && key.jwk?.crv === 'Ed25519')) assert.equal(viaProvider, sync, alg);
    }
  });
});

describe('the JOSE providers under concurrency', () => {
  it('verifies and signs with standard and iya algorithms at once, released by one barrier', async () => {
    const mixed = [
      ...['ES256', 'RS256', 'PS384', 'ES512', 'EdDSA-ed25519'].map((n) => valid.find((v) => v.file.endsWith(`/${n}.json`))!),
      ...['ES256K', 'EdDSA-ed448', 'ML-DSA-44', 'SLH-DSA-SHA2-128s', 'ML-DSA-65-ES256-draft07', 'ML-DSA-87-Ed448-draft03'].map((n) => valid.find((v) => v.file.endsWith(`/${n}.json`))!),
    ];
    const bad = vectors.filter((v) => v.expect === 'invalid' && /\/(ES256|ES256K|ML-DSA-44|SLH-DSA-SHAKE-128s|ML-DSA-44-ES256-draft07)--/.test(v.file));
    assert.equal(mixed.filter(Boolean).length, 10);
    assert.ok(bad.length >= 10);
    const signers = ['ES256', 'ES256K', 'EdDSA', 'ML-DSA-65', 'ML-DSA-44-Ed25519'].map((alg) => {
      const { privateJwk } = JwsSigningKey.generate(alg);
      return loadClientKey(JSON.stringify(privateJwk), undefined, 'jwsd');
    });

    let release!: () => void;
    const barrier = new Promise<void>((resolve) => { release = resolve; });
    const rounds = 8;
    const tasks: Promise<string>[] = [];
    for (let round = 0; round < rounds; round += 1) {
      for (const v of mixed) {
        tasks.push(barrier.then(async () => {
          assert.deepEqual((await verifyCompactJws(v.token, v.jwks.keys)).payload, v.payload);
          return `ok ${v.file}`;
        }));
      }
      for (const v of bad) {
        tasks.push(barrier.then(async () => {
          await assert.rejects(verifyCompactJws(v.token, v.jwks.keys), (err: unknown) => err instanceof GnapError && err.code === 'signature');
          return `refused ${v.file}`;
        }));
      }
      for (const key of signers) {
        tasks.push(barrier.then(async () => {
          const body = `{"round":${round}}`;
          const jws = await signDetachedJws(key, { method: 'POST', url: 'https://as.example.test/gnap', body });
          const [h, p, s] = jws.split('.');
          assert.ok(verifySignatureBytes(key.alg, key.jwk as never, Buffer.from(`${h}.${p}`, 'ascii'), Buffer.from(s!, 'base64url')), key.alg);
          return `signed ${key.alg}`;
        }));
      }
    }
    release();
    const results = await Promise.allSettled(tasks);
    const failures = results.filter((r) => r.status === 'rejected').map((r) => String((r as PromiseRejectedResult).reason));
    assert.deepEqual(failures, []);
    assert.equal(results.length, rounds * (mixed.length + bad.length + signers.length));
  });
});
