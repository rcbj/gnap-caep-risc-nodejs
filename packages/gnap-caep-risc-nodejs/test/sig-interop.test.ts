// Every signature algorithm iya-sts can put on a Security Event Token, from the interop vectors in
// test/fixtures/sig-interop (made by iya-sts's signer; see the README there). Each valid vector must
// verify and each invalid one must be refused, both through verifyCompactJws and through the
// receiver's own poll against a stub transmitter that serves the vector's keys. Every algorithm on
// SUPPORTED_JWS_ALGS must have a passing vector.

import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { GnapError, SignalsReceiver } from '../src/index.ts';
import { compositeMessage, SUPPORTED_JWS_ALGS, verifyCompactJws, type Jwk } from '../src/ssf/jws.ts';

interface Vector {
  file: string;
  alg: string;
  variant: string | null;
  token: string;
  jwks: { keys: Jwk[] };
  payload: Record<string, unknown>;
  expect: 'valid' | 'invalid';
  composite?: { message_representative_hex: string };
}

const dir = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', dir), 'utf8')) as { vectors: { file: string; kind: string }[] };
const vectors: Vector[] = index.vectors
  .filter((entry) => entry.kind === 'jws')
  .map((entry) => ({ ...JSON.parse(readFileSync(new URL(entry.file, dir), 'utf8')), file: entry.file }) as Vector);
const HMAC = /^HS(256|384|512)$/;
const signed = vectors.filter((v) => !HMAC.test(v.alg));

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

/** A token under one of the RFC 9864 names iya-sts never emits in JOSE: signed here, for `Ed25519`. */
function localEd25519(): { token: string; keys: Jwk[] } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const input = `${b64({ alg: 'Ed25519', kid: 'local-ed25519', typ: 'secevent+jwt' })}.${b64({ a: 1 })}`;
  return {
    token: `${input}.${sign(null, Buffer.from(input), privateKey).toString('base64url')}`,
    keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'local-ed25519', use: 'sig' } as Jwk],
  };
}

describe('iya-sts signature interop vectors (JWS)', () => {
  it('has vectors for both forms of every ECDSA composite and both EdDSA curves', () => {
    assert.ok(vectors.length >= 140, `${vectors.length} JWS vectors`);
    for (const name of ['EdDSA-ed25519.json', 'EdDSA-ed448.json', 'ML-DSA-65-ES384-draft03.json', 'ML-DSA-65-ES384-draft07.json']) {
      assert.ok(vectors.some((v) => v.file.endsWith(`/${name}`)), name);
    }
  });

  for (const v of signed) {
    it(`${v.file}: ${v.expect}`, async () => {
      if (v.expect === 'valid') {
        assert.deepEqual((await verifyCompactJws(v.token, v.jwks.keys)).payload, v.payload);
      } else {
        await assert.rejects(verifyCompactJws(v.token, v.jwks.keys), (err: unknown) => err instanceof GnapError && err.code === 'signature');
      }
    });
  }

  it('builds the composite message representative M\' iya-sts signed', () => {
    const composites = vectors.filter((v) => v.expect === 'valid' && v.composite);
    assert.equal(composites.length, 11);
    for (const v of composites) {
      const [h, p] = v.token.split('.');
      assert.equal(compositeMessage(v.alg, Buffer.from(`${h}.${p}`, 'ascii')).toString('hex'), v.composite!.message_representative_hex.toLowerCase(), v.file);
    }
  });

  it('refuses the HMAC algorithms: a transmitter signs with its private key', async () => {
    for (const v of vectors.filter((x) => HMAC.test(x.alg))) {
      await assert.rejects(verifyCompactJws(v.token, v.jwks.keys), /does not verify/);
    }
  });

  it('runs the curve the key names for EdDSA, and only that curve', async () => {
    const ed448 = vectors.find((v) => v.file.endsWith('/EdDSA-ed448.json'))!;
    const ed25519 = vectors.find((v) => v.file.endsWith('/EdDSA-ed25519.json'))!;
    // The Ed448 token against an Ed25519 key under its kid, and the other way round.
    const kid448 = ed448.jwks.keys[0]!.kid;
    const kid25519 = ed25519.jwks.keys[0]!.kid;
    await assert.rejects(verifyCompactJws(ed448.token, [{ ...ed25519.jwks.keys[0]!, kid: kid448 }]), /does not verify/);
    await assert.rejects(verifyCompactJws(ed25519.token, [{ ...ed448.jwks.keys[0]!, kid: kid25519 }]), /does not verify/);
    // A key whose crv is not an EdDSA curve is not a candidate.
    await assert.rejects(verifyCompactJws(ed25519.token, [{ ...ed25519.jwks.keys[0]!, crv: 'X25519' }]), /no OKP signing key/);
    // `Ed25519` (RFC 9864) names one curve: an Ed448 key is not used for it.
    const local = localEd25519();
    assert.deepEqual((await verifyCompactJws(local.token, local.keys)).payload, { a: 1 });
    const [h, p, s] = local.token.split('.');
    const header = b64({ alg: 'Ed25519', kid: kid448, typ: 'secevent+jwt' });
    await assert.rejects(verifyCompactJws(`${header}.${p}.${s}`, ed448.jwks.keys), /no OKP signing key/);
    assert.ok(h);
  });

  it('refuses an AKP key bound to another algorithm, and an EC key on another curve', async () => {
    const ml = vectors.find((v) => v.file.endsWith('/ML-DSA-44.json'))!;
    await assert.rejects(verifyCompactJws(ml.token, ml.jwks.keys.map((k) => ({ ...k, alg: 'ML-DSA-65' }))), /no AKP signing key/);
    const { alg: _alg, ...unbound } = ml.jwks.keys[0]!;
    await assert.rejects(verifyCompactJws(ml.token, [unbound as Jwk]), /no AKP signing key/);
    const k1 = vectors.find((v) => v.file.endsWith('/ES256K.json'))!;
    await assert.rejects(verifyCompactJws(k1.token, k1.jwks.keys.map((k) => ({ ...k, crv: 'P-256' }))), /no EC signing key/);
  });

  it('refuses non-canonical base64url in the signature', async () => {
    const v = vectors.find((x) => x.file.endsWith('/EdDSA-ed25519.json'))!;
    // 64 octets end in 2 unused bits: a different last character with the same decoded octets.
    const [h, p, s] = v.token.split('.') as [string, string, string];
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = alphabet.indexOf(s.at(-1)!);
    const twisted = `${s.slice(0, -1)}${alphabet[last ^ 1]}`;
    await assert.rejects(verifyCompactJws(`${h}.${p}.${twisted}`, v.jwks.keys), /not canonical base64url/);
    await assert.rejects(verifyCompactJws(`${h}.${p}.${s}=`, v.jwks.keys), /not base64url/);
  });

  it('decodes base64url segments and key members strictly, for jose and iya algorithms', async () => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    // The same octets, a different last character: only possible when there are unused bits.
    const twisted = new Set<string>();
    const withMember = new Set<string>();
    const twist = (text: string) => `${text.slice(0, -1)}${alphabet[alphabet.indexOf(text.at(-1)!) ^ 1]}`;
    // jose rows: ES256, RS256, EdDSA on Ed25519; iya rows: ML-DSA-44, ES256K, Ed448, SLH-DSA, a composite.
    for (const name of ['ES256', 'RS256', 'ML-DSA-44', 'EdDSA-ed25519', 'ES256K', 'EdDSA-ed448', 'SLH-DSA-SHA2-128s', 'ML-DSA-44-ES256-draft07']) {
      const v = vectors.find((x) => x.file.endsWith(`/${name}.json`))!;
      const [h, p, s] = v.token.split('.') as [string, string, string];
      // A signature whose length is a multiple of four has no unused bits (an RSA-3072 one, say).
      if (s.length % 4) {
        twisted.add(name);
        await assert.rejects(verifyCompactJws(`${h}.${p}.${twist(s)}`, v.jwks.keys), /not canonical base64url/, name);
      }
      await assert.rejects(verifyCompactJws(`${h}.${p}.${s}=`, v.jwks.keys), /not base64url/, name);
      let odd = s;
      while (odd.length % 4 !== 1) odd += 'A';
      await assert.rejects(verifyCompactJws(`${h}.${p}.${odd}`, v.jwks.keys), /not canonical base64url/, `${name}: impossible length`);
      // A published key member with stray bits is not used.
      const key = v.jwks.keys[0]!;
      for (const member of ['n', 'x', 'y', 'pub']) {
        const value = key[member];
        if (typeof value !== 'string' || value.length % 4 === 0) continue;
        withMember.add(name);
        await assert.rejects(verifyCompactJws(v.token, [{ ...key, [member]: twist(value) }]), /not canonical base64url/, `${name} ${member}`);
      }
    }
    // jose rows and iya rows both, for the signature and for a key member.
    for (const set of [twisted, withMember]) {
      assert.ok(['ES256', 'EdDSA-ed25519'].every((n) => set.has(n)), [...set].join(', '));
      assert.ok(['ES256K', 'ML-DSA-44', 'SLH-DSA-SHA2-128s'].every((n) => set.has(n)), [...set].join(', '));
    }
    // Header and payload: signed over the altered text, so only the decoder can refuse them.
    const pair = [['ES256', generateKeyPairSync('ec', { namedCurve: 'P-256' })], ['EdDSA', generateKeyPairSync('ed448')]] as const;
    for (const [alg, { privateKey, publicKey }] of pair) {
      let header = '';
      let payload = '';
      for (let i = 0; header.length % 4 === 0; i += 1) header = b64({ alg, kid: `k${'x'.repeat(i)}` });
      for (let i = 0; payload.length % 4 === 0; i += 1) payload = b64({ a: 'y'.repeat(i) });
      const kid = (JSON.parse(Buffer.from(header, 'base64url').toString('utf8')) as { kid: string }).kid;
      const keys = [{ ...publicKey.export({ format: 'jwk' }), kid } as Jwk];
      const signedAs = (hh: string, pp: string) => `${hh}.${pp}.${sign(alg === 'ES256' ? 'sha256' : null, Buffer.from(`${hh}.${pp}`), alg === 'ES256' ? { key: privateKey, dsaEncoding: 'ieee-p1363' } : privateKey).toString('base64url')}`;
      await verifyCompactJws(signedAs(header, payload), keys);
      await assert.rejects(verifyCompactJws(signedAs(twist(header), payload), keys), /header is not canonical base64url/, alg);
      await assert.rejects(verifyCompactJws(signedAs(header, twist(payload)), keys), /payload is not canonical base64url/, alg);
    }
  });

  it('lists no algorithm the vectors do not prove', async () => {
    const proven = new Set<string>();
    for (const v of signed.filter((x) => x.expect === 'valid')) {
      try {
        await verifyCompactJws(v.token, v.jwks.keys);
        proven.add(v.alg);
      } catch { /* reported by the per-vector test */ }
    }
    const local = localEd25519();
    if (await verifyCompactJws(local.token, local.keys)) proven.add('Ed25519');
    assert.deepEqual(SUPPORTED_JWS_ALGS.filter((alg) => !proven.has(alg)), []);
    // And every asymmetric algorithm iya-sts signs a SET with is on the list (the engines floor, Node.js 24.22.1, has them all).
    assert.deepEqual([...new Set(signed.map((v) => v.alg))].filter((alg) => !SUPPORTED_JWS_ALGS.includes(alg)), []);
  });
});

describe('iya-sts signature interop vectors through the SET receiver', { concurrency: 1 }, () => {
  const issuer = 'https://sts.example.test/realms/interop';
  const audience = 'https://receiver.example.test/ssf';
  let keys: Jwk[] = [];
  let pending: Record<string, string> = {};
  const acked: string[] = [];
  const errs: Record<string, { err: string; description: string }> = {};
  let server: http.Server;
  let base = '';

  before(async () => {
    server = http.createServer((req, res) => {
      let text = '';
      req.on('data', (chunk) => { text += chunk; });
      req.on('end', () => {
        const out = (status: number, body?: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(body === undefined ? '' : JSON.stringify(body));
        };
        const path = new URL(req.url ?? '/', base).pathname;
        if (path === '/.well-known/ssf-configuration') {
          return out(200, { issuer, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/stream`, delivery_methods_supported: ['urn:ietf:rfc:8936'] });
        }
        if (path === '/jwks') return out(200, { keys });
        if (path === '/stream' && req.method === 'GET') return out(200, []);
        if (path === '/stream') {
          const body = JSON.parse(text) as { events_requested: string[] };
          return out(201, { stream_id: 's1', iss: issuer, aud: audience, delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${base}/poll` }, events_requested: body.events_requested, events_delivered: body.events_requested });
        }
        if (path === '/poll') {
          const body = JSON.parse(text || '{}') as { ack?: string[]; setErrs?: typeof errs };
          acked.push(...(body.ack ?? []));
          Object.assign(errs, body.setErrs ?? {});
          const sets = pending;
          pending = {};
          return out(200, { sets, moreAvailable: false });
        }
        return out(404, {});
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  after(async () => { await new Promise((resolve) => server.close(resolve)); });

  it('accepts every valid vector and refuses every invalid one with invalid_key', async () => {
    for (const [n, v] of signed.entries()) {
      // A receiver of its own for each vector: one that still held another vector's keys under the
      // same kid would verify a --wrong-key token with them.
      keys = v.jwks.keys;
      const receiver = new SignalsReceiver({
        transmitter: base,
        headers: () => ({ authorization: 'GNAP app-token' }),
        onEndSessions: () => {},
        pollIntervalMs: 60_000,
        log: { info() {}, warn() {}, error() {} },
      });
      await receiver.start();
      receiver.stop();
      const jti = String(v.payload.jti ?? `n${n}`);
      delete errs[jti];
      acked.splice(0);
      pending = { [jti]: v.token };
      await receiver.pollOnce();
      await receiver.pollOnce();
      receiver.stop();
      if (v.expect === 'valid') assert.ok(acked.includes(jti), `${v.file} was not acknowledged: ${errs[jti]?.description}`);
      else assert.equal(errs[jti]?.err, 'invalid_key', `${v.file}: ${JSON.stringify(errs[jti])}`);
    }
  });
});
