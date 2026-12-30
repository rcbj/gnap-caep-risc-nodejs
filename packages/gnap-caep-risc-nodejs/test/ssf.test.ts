// The Shared Signals receiver against a stub transmitter. The stub signs with node:crypto; the
// receiver verifies with its own code. Authentication is a GNAP token, and the headers callback is
// given the method, the URL and the body so a signature can cover the Content-Digest.

import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { CREDENTIAL_ENDING_EVENTS, DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, EVENT, GnapError, HashedSessionIndex, MemorySessionIndex, SessionLookupMiss, RandomCacheKeyProvider, SESSION_INDEX_EVICTED, SignalsReceiver, StaticCacheKeyProvider, subjectOf, type SignalEvent, type SignedRequest } from '../src/index.ts';
import { verifyCompactJws } from '../src/ssf/jws.ts';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };

function jws(payload: object, key = privateKey, header: object = { alg: 'RS256', kid: 'k1', typ: 'secevent+jwt' }): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.${sign('sha256', Buffer.from(`${h}.${p}`), key).toString('base64url')}`;
}

interface Stub {
  url: string;
  queue: Map<string, string>;
  acked: string[];
  errs: Record<string, unknown>;
  created: number;
  authorization: string;
  close(): Promise<void>;
}

async function startTransmitter(): Promise<Stub> {
  const queue = new Map<string, string>();
  const acked: string[] = [];
  const errs: Record<string, unknown> = {};
  const streams: Record<string, unknown>[] = [];
  let created = 0;
  let base = '';
  let authorization = '';
  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', (chunk) => { text += chunk; });
    req.on('end', () => {
      authorization = String(req.headers.authorization ?? '');
      if (authorization !== 'GNAP app-token' && req.url !== '/.well-known/ssf-configuration' && !req.url?.startsWith('/jwks')) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_token' }));
        return;
      }
      const out = (status: number, body?: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(body === undefined ? '' : JSON.stringify(body));
      };
      const url = new URL(req.url ?? '/', base);
      if (url.pathname === '/.well-known/ssf-configuration') {
        return out(200, {
          issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`,
          verification_endpoint: `${base}/ssf/verify`, delivery_methods_supported: ['urn:ietf:rfc:8936'],
        });
      }
      if (url.pathname === '/jwks') return out(200, { keys: [jwk] });
      if (url.pathname === '/ssf/stream' && req.method === 'GET') return out(200, streams);
      if (url.pathname === '/ssf/stream' && req.method === 'POST') {
        const body = JSON.parse(text) as { delivery: { method: string }; events_requested: string[] };
        created += 1;
        const stream = {
          stream_id: `s${created}`, iss: base, aud: 'my-app',
          delivery: { method: body.delivery.method, endpoint_url: `${base}/ssf/poll/s${created}` },
          events_requested: body.events_requested, events_delivered: body.events_requested,
        };
        streams.push(stream);
        return out(201, stream);
      }
      if (url.pathname === '/ssf/verify') return out(204);
      if (url.pathname.startsWith('/ssf/poll/')) {
        const body = JSON.parse(text || '{}') as { ack?: string[]; setErrs?: Record<string, unknown> };
        for (const jti of body.ack ?? []) {
          acked.push(jti);
          queue.delete(jti);
        }
        Object.assign(errs, body.setErrs ?? {});
        for (const jti of Object.keys(body.setErrs ?? {})) queue.delete(jti);
        return out(200, { sets: Object.fromEntries(queue), moreAvailable: false });
      }
      return out(404, { error: 'not_found' });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    url: base, queue, acked, errs,
    get created() { return created; },
    get authorization() { return authorization; },
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

function deliver(stub: Stub, type: string, subId: object, extra: object = {}, opts: { key?: typeof privateKey; aud?: string; iss?: string } = {}): string {
  const jti = randomUUID();
  stub.queue.set(jti, jws({
    iss: opts.iss ?? stub.url, aud: opts.aud ?? 'my-app', jti, iat: Math.floor(Date.now() / 1000),
    sub_id: subId, events: { [type]: { event_timestamp: 1, ...extra } },
  }, opts.key));
  return jti;
}

const session = (localId: string, person: string, sid: string) => ({
  localId, person: `urn:uuid:${person}`, email: `${person}@example.com`, emailVerified: true, idpSession: sid,
});

describe('the Shared Signals receiver', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startTransmitter(); });
  after(async () => { await stub.close(); });

  it('verifies a SET against the JWKS and refuses another key', async () => {
    assert.deepEqual((await verifyCompactJws(jws({ a: 1 }), [jwk])).payload, { a: 1 });
    await assert.rejects(verifyCompactJws(jws({ a: 1 }, other.privateKey), [jwk]), /does not verify/);
    await assert.rejects(verifyCompactJws(jws({ a: 1 }, privateKey, { alg: 'RS256', kid: 'nope' }), [jwk]), /kid nope/);
    await assert.rejects(verifyCompactJws(jws({ a: 1 }, privateKey, { alg: 'none' }), [jwk]), /does not verify/);
  });

  it('reads the same subject forms the browser client does', () => {
    assert.equal(EVENT.sessionRevoked, 'https://schemas.openid.net/secevent/caep/event-type/session-revoked');
    assert.equal(EVENT.credentialCompromise, 'https://schemas.openid.net/secevent/risc/event-type/credential-compromise');
    assert.deepEqual(subjectOf({
      format: 'complex',
      user: { format: 'iss_sub', iss: 'https://i', sub: 'urn:uuid:a' },
      session: { format: 'opaque', id: 'S1' },
    }, 'https://i'), { person: 'urn:uuid:a', idpSession: 'S1' });
    assert.deepEqual(subjectOf({ format: 'iss_sub', iss: 'https://other', sub: 'urn:uuid:a' }, 'https://i'), {});
    assert.deepEqual(subjectOf({ format: 'email', email: 'A@x.com' }, 'https://i'), { email: 'A@x.com' });
    assert.deepEqual(subjectOf({ format: 'opaque', id: 'urn:uuid:a' }, 'https://i'), { person: 'urn:uuid:a' }, 'a bare opaque subject is the person, never a provider session');
  });

  it('polls with the GNAP token, ends only the named session, and acknowledges', async () => {
    const ended: string[][] = [];
    const seen: SignalEvent[] = [];
    const signed: SignedRequest[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: (request) => {
        signed.push(request);
        return { authorization: 'GNAP app-token' };
      },
      onEndSessions: (ids) => { ended.push(ids); },
      pollIntervalMs: 60_000,
      log: { info() {}, warn() {}, error() {} },
    });
    receiver.on('*', (event) => { seen.push(event); });
    await receiver.start();
    receiver.stop();
    assert.equal(stub.created, 1);
    assert.equal(stub.authorization, 'GNAP app-token');
    assert.equal(receiver.stream?.stream_id, 's1');
    const created = signed.find((request) => request.method === 'POST' && request.url.endsWith('/ssf/stream'));
    assert.ok(created?.body?.includes('"delivery"'));

    await receiver.track(session('L-a1', 'alice', 'IDP-A1'));
    await receiver.track(session('L-a2', 'alice', 'IDP-A2'));
    await receiver.track(session('L-b1', 'bob', 'IDP-B1'));

    const revoked = deliver(stub, EVENT.sessionRevoked, {
      format: 'complex',
      user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:alice' },
      session: { format: 'opaque', id: 'IDP-A1' },
    });
    deliver(stub, EVENT.credentialChange, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:bob' }, { credential_type: 'password' });
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-a1']]);
    assert.equal(seen.length, 2);
    assert.equal(seen[0]?.ended, true);
    assert.equal(seen[1]?.type, EVENT.credentialChange);
    assert.equal(seen[1]?.ended, false);
    const poll = signed.find((request) => request.url.includes('/ssf/poll/'));
    assert.equal(poll?.method, 'POST');
    assert.match(poll?.body ?? '', /maxEvents/);

    await receiver.pollOnce();
    assert.deepEqual(stub.acked, [revoked, ...stub.acked.filter((id) => id !== revoked)]);
    const bad = deliver(stub, EVENT.accountDisabled, { format: 'email', email: 'alice@example.com' }, {}, { key: other.privateKey });
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.equal(stub.errs[bad] && (stub.errs[bad] as { err: string }).err, 'invalid_key');
    await receiver.verify('abc');
    receiver.stop();
  });

  it('reports a 401 to the application, which requests a new grant, and the next poll succeeds', async () => {
    // The application's cached grant, as the demo keeps it: dropped on a 401, requested again on demand.
    let cached: string | undefined = 'app-token';
    let requested = 0;
    const refusals: GnapError[] = [];
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => {
        if (!cached) {
          requested += 1;
          cached = 'app-token';
        }
        return { authorization: `GNAP ${cached}` };
      },
      onUnauthorized: (err) => {
        refusals.push(err);
        cached = undefined;
      },
      onEndSessions: (ids) => { ended.push(ids); },
      pollIntervalMs: 60_000,
      log: { info() {}, warn() {}, error() {} },
    });
    // No Add Subject calls, so the poll is the only call that presents the revoked token.
    receiver.setAddSubjects(false);
    await receiver.start();
    receiver.stop();
    await receiver.track(session('L-c1', 'carol', 'IDP-C1'));
    // The poll start() began is joined, so the next one is this test's own.
    await receiver.pollOnce();
    // The grant's token is revoked at the authorization server: the transmitter answers 401.
    cached = 'revoked-token';
    await assert.rejects(receiver.pollOnce(), (err: unknown) => err instanceof GnapError && err.status === 401);
    assert.equal(refusals.length, 1);
    assert.equal(refusals[0]?.status, 401);
    assert.equal(refusals[0]?.code, 'ssf');
    assert.equal(requested, 0, 'nothing is requested until the next call');
    deliver(stub, EVENT.sessionRevoked, {
      format: 'complex',
      user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:carol' },
      session: { format: 'opaque', id: 'IDP-C1' },
    });
    await receiver.pollOnce();
    assert.equal(requested, 1, 'one new grant');
    assert.equal(stub.authorization, 'GNAP app-token');
    assert.deepEqual(ended, [['L-c1']]);
    assert.equal(refusals.length, 1);
    receiver.stop();
  });
});

describe('the receiver ends exactly the sessions an event names, through a shared index', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startTransmitter(); });
  after(async () => { await stub.close(); });
  const quiet = { info() {}, warn() {}, error() {} };

  function pair(index: MemorySessionIndex, forgotten: Array<[unknown, unknown]> = [], endOn?: readonly string[]) {
    const ended: string[][] = [];
    // No key given: the shared index's own key serves both receivers.
    const make = () => new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'GNAP app-token' }),
      onEndSessions: (ids) => { ended.push([...ids].sort()); },
      sessionIndex: index,
      client: { forget: (subject, type) => { forgotten.push([subject, type]); } },
      ...(endOn ? { endOn } : {}),
      pollIntervalMs: 60_000,
      log: quiet,
    });
    return { tracking: make(), polling: make(), ended };
  }

  const alice = { format: 'iss_sub', iss: '', sub: 'urn:uuid:alice' };
  const wider = [...DEFAULT_ENDING_EVENTS, ...CREDENTIAL_ENDING_EVENTS];
  // [name, type, subject, sessions ended, endOn (absent: the default)]
  const cases: Array<[string, string, (url: string) => object, string[], (readonly string[])?]> = [
    ['session-revoked naming a provider session', EVENT.sessionRevoked, (url) => ({
      format: 'complex', user: { ...alice, iss: url }, session: { format: 'opaque', id: 'IDP-A1' },
    }), ['L-a1']],
    ['session-revoked naming only the person', EVENT.sessionRevoked, (url) => ({ ...alice, iss: url }), ['L-a1', 'L-a2']],
    ['account-disabled whose complex subject also names a session', EVENT.accountDisabled, (url) => ({
      format: 'complex', user: { ...alice, iss: url }, session: { format: 'opaque', id: 'IDP-A1' },
    }), ['L-a1', 'L-a2']],
    ['credential-compromise whose complex subject also names a session', EVENT.credentialCompromise, (url) => ({
      format: 'complex', user: { ...alice, iss: url }, session: { format: 'opaque', id: 'IDP-A1' },
    }), ['L-a1', 'L-a2']],
    ['RISC sessions-revoked whose complex subject also names a session', EVENT.sessionsRevoked, (url) => ({
      format: 'complex', user: { ...alice, iss: url }, session: { format: 'opaque', id: 'IDP-A1' },
    }), ['L-a1', 'L-a2']],
    ['credential-change, opted in', EVENT.credentialChange, (url) => ({ ...alice, iss: url }), ['L-a1', 'L-a2'], wider],
    ['token-claims-change, opted in', EVENT.tokenClaimsChange, (url) => ({ ...alice, iss: url }), ['L-a1', 'L-a2'], wider],
    ['RISC sessions-revoked', EVENT.sessionsRevoked, (url) => ({ ...alice, iss: url }), ['L-a1', 'L-a2']],
    ['account-disabled', EVENT.accountDisabled, () => ({ format: 'email', email: 'ALICE@example.com' }), ['L-a1', 'L-a2']],
    ['account-purged', EVENT.accountPurged, (url) => ({ ...alice, iss: url }), ['L-a1', 'L-a2']],
    ['credential-compromise', EVENT.credentialCompromise, (url) => ({ ...alice, iss: url }), ['L-a1', 'L-a2']],
    ['identifier-changed, opted in', EVENT.identifierChanged, (url) => ({ ...alice, iss: url }), ['L-a1', 'L-a2'], wider],
    ['credential-change by default', EVENT.credentialChange, (url) => ({ ...alice, iss: url }), []],
    ['token-claims-change by default', EVENT.tokenClaimsChange, (url) => ({ ...alice, iss: url }), []],
    ['identifier-changed by default', EVENT.identifierChanged, (url) => ({ ...alice, iss: url }), []],
  ];

  for (const [name, type, subject, expected, endOn] of cases) {
    it(`${name} ends ${expected.join(' and ') || 'nothing'}, and nothing else`, async () => {
      const index = new MemorySessionIndex();
      const forgotten: Array<[unknown, unknown]> = [];
      const { tracking, polling, ended } = pair(index, forgotten, endOn);
      await tracking.track(session('L-a1', 'alice', 'IDP-A1'));
      await tracking.track(session('L-a2', 'alice', 'IDP-A2'));
      await tracking.track(session('L-b1', 'bob', 'IDP-B1'));
      await polling.start();
      deliver(stub, type, subject(stub.url));
      await polling.pollOnce();
      await polling.pollOnce();
      polling.stop();
      tracking.stop();
      assert.deepEqual(ended, expected.length ? [expected] : []);
      assert.deepEqual(index.byPerson('urn:uuid:bob'), ['L-b1'], 'bob\'s session is untouched');
      assert.equal(index.size, 3 - expected.length, 'exactly the ended sessions left the shared index');
      assert.equal(forgotten.length, expected.length ? 1 : 0, 'the client is told to forget the subject of an ending event only');
      if (forgotten.length) {
        const [told, toldType] = forgotten[0]!;
        assert.equal(toldType, type);
        if (type !== EVENT.sessionRevoked) assert.equal((told as { idpSession?: string }).idpSession, undefined, 'only a session-revoked is narrowed to a session');
      }
    });
  }

  it('leaves a SET it could not apply unacknowledged: the process without the key does not ack, the one with it does', async () => {
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const indexKey = randomBytes(32);
    const indexA = new MemorySessionIndex({ cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', indexKey) });
    const indexB = new MemorySessionIndex({ sharedWith: indexA, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', indexKey) });
    const endedA: string[][] = [];
    const endedB: string[][] = [];
    const make = (index: MemorySessionIndex, ended: string[][]) => new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: index,
      onEndSessions: (ids) => { ended.push([...ids]); }, pollIntervalMs: 60_000, log: quiet,
    });
    const a = make(indexA, endedA);
    const b = make(indexB, endedB);
    await a.track(session('L-k2', 'alice', 'IDP-K2'));
    await b.track(session('L-k1', 'alice', 'IDP-K1'));
    await b.start();
    const jti = deliver(stub, EVENT.accountDisabled, { ...alice, iss: stub.url });
    await b.pollOnce();
    await b.pollOnce();
    b.stop();
    assert.deepEqual(endedB, [['L-k1']], 'the row that opens is still ended');
    assert.ok(!stub.acked.includes(jti), 'not acknowledged by the process that could not read the row');
    assert.ok(!(jti in stub.errs), 'and not refused either, which would drop it');
    assert.ok(stub.queue.has(jti), 'so it is delivered again');
    assert.equal(indexA.size, 1, 'and the row is kept');
    await a.start();
    await a.pollOnce();
    await a.pollOnce();
    a.stop();
    assert.deepEqual(endedA, [['L-k2']]);
    assert.ok(stub.acked.includes(jti));
    assert.equal(indexA.size, 0);
  });

  it('leaves a failed SET for redelivery within the retry window, then refuses it and retries its events at every poll', async () => {
    let clock = 1_000_000;
    let failing = true;
    let removals = 0;
    const removed: string[] = [];
    const rows = new MemorySessionIndex();
    const flaky = {
      add: (one: Parameters<MemorySessionIndex['add']>[0]) => rows.add(one),
      remove: (id: string) => {
        if (failing) throw new Error('store down');
        removals += 1;
        removed.push(id);
        rows.remove(id);
      },
      byPerson: (p: string) => rows.byPerson(p),
      byEmail: (e: string) => rows.byEmail(e),
      byIdpSession: (i: string) => rows.byIdpSession(i),
    };
    const lines: string[] = [];
    const log = { info() {}, warn: (line: string) => { lines.push(line); }, error: (line: string) => { lines.push(line); } };
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: flaky,
      cacheKeyProvider: new RandomCacheKeyProvider(), onEndSessions: () => undefined, pollIntervalMs: 60_000, log,
      retryWindowMs: 60_000, retryListSize: 2, now: () => clock,
    });
    await receiver.track(session('L-r1', 'rita', 'IDP-R1'));
    await receiver.start();
    const jti = deliver(stub, EVENT.accountPurged, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:rita' });
    for (let poll = 0; poll < 8; poll += 1) {
      clock += 5_000;
      await receiver.pollOnce();
    }
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs) && stub.queue.has(jti), 'within the window: not acknowledged and not refused, however often it comes');
    clock += 60_000;
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.ok(jti in stub.errs, 'after the window it is refused');
    assert.ok(!stub.acked.includes(jti));
    assert.equal(stub.queue.has(jti), false);
    assert.equal(removals, 0);
    // Two more SETs refused the same way fill the list of two: the oldest is dropped, and logged.
    await receiver.track(session('L-r2', 'rose', 'IDP-R2'));
    await receiver.track(session('L-r3', 'ruth', 'IDP-R3'));
    deliver(stub, EVENT.accountPurged, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:rose' });
    deliver(stub, EVENT.accountPurged, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ruth' });
    await receiver.pollOnce();
    clock += 120_000;
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.equal(lines.filter((line) => /could not be applied/.test(line)).length, 3, 'one line per SET');
    assert.equal(lines.filter((line) => /is full/.test(line)).length, 1);
    assert.ok(lines.every((line) => !line.includes(jti) && !line.includes('rita') && !line.includes('L-r')), 'the lines name nothing');
    failing = false;
    await receiver.pollOnce();
    assert.equal(removals, 2, 'the two events still on the list were applied again at the start of the poll');
    assert.deepEqual(removed.sort(), ['L-r2', 'L-r3'], 'the dropped one was not');
    await receiver.pollOnce();
    receiver.stop();
    assert.equal(removals, 2, 'and they left the list');
  });

  it('an event applied again from the retry list ends only the sessions from at or before its iat', async () => {
    let clock = 5_000_000_000_000;
    let failing = true;
    const removed: string[] = [];
    const rows = new MemorySessionIndex({ now: () => clock });
    const flaky = {
      add: (one: Parameters<MemorySessionIndex['add']>[0]) => rows.add(one),
      remove: (id: string) => {
        if (failing) throw new Error('store down');
        removed.push(id);
        rows.remove(id);
      },
      byPerson: (p: string, notAfter?: number) => rows.byPerson(p, notAfter),
      byEmail: (e: string, notAfter?: number) => rows.byEmail(e, notAfter),
      byIdpSession: (i: string, notAfter?: number) => rows.byIdpSession(i, notAfter),
    };
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: flaky,
      onEndSessions: () => undefined, pollIntervalMs: 60_000, log: quiet, retryWindowMs: 60_000, now: () => clock,
    });
    await receiver.track(session('L-old', 'uma', 'IDP-U1'));
    await receiver.start();
    const jti = randomUUID();
    stub.queue.set(jti, jws({
      iss: stub.url, aud: 'my-app', jti, iat: (clock + 1000) / 1000,
      sub_id: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:uma' }, events: { [EVENT.accountDisabled]: { event_timestamp: 1 } },
    }));
    clock += 2000;
    await receiver.pollOnce();
    clock += 120_000;
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.ok(jti in stub.errs, 'refused, and kept on the retry list');
    clock += 10_000;
    await receiver.track(session('L-new', 'uma', 'IDP-U2'));
    failing = false;
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(removed, ['L-old']);
    assert.deepEqual(rows.byPerson('urn:uuid:uma'), ['L-new'], 'the sign-in after the event survives');
  });

  // L-same is tracked in the iat's own second, 999 ms after it: at the iat, once rounded to whole seconds.
  for (const [skew, expected] of [[undefined, ['L-30s', 'L-old', 'L-same']], [0, ['L-old', 'L-same']]] as const) {
    it(`a retried event ends sessions tracked up to retryClockSkewMs after its iat (${skew ?? 'default 60000'})`, async () => {
      let clock = 6_000_000_000_000;
      let failing = true;
      const removed: string[] = [];
      const rows = new MemorySessionIndex({ now: () => clock });
      const flaky = {
        add: (one: Parameters<MemorySessionIndex['add']>[0]) => rows.add(one),
        remove: (id: string) => {
          if (failing) throw new Error('store down');
          removed.push(id);
          rows.remove(id);
        },
        byPerson: (p: string, notAfter?: number) => rows.byPerson(p, notAfter),
        byEmail: (e: string, notAfter?: number) => rows.byEmail(e, notAfter),
        byIdpSession: (i: string, notAfter?: number) => rows.byIdpSession(i, notAfter),
      };
      const forgotten: Array<number | undefined> = [];
      const receiver = new SignalsReceiver({
        transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: flaky,
        client: { forget: (_subject, _type, notAfter) => { forgotten.push(notAfter); } },
        onEndSessions: () => undefined, pollIntervalMs: 60_000, log: quiet, retryWindowMs: 1_000, now: () => clock,
        ...(skew !== undefined ? { retryClockSkewMs: skew } : {}),
      });
      const iat = clock / 1000;
      await receiver.track(session('L-old', 'vera', 'IDP-V0'));
      await receiver.start();
      const jti = randomUUID();
      stub.queue.set(jti, jws({
        iss: stub.url, aud: 'my-app', jti, iat,
        sub_id: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:vera' }, events: { [EVENT.accountDisabled]: { event_timestamp: 1 } },
      }));
      await receiver.pollOnce();
      clock += 2_000;
      await receiver.pollOnce();
      await receiver.pollOnce();
      assert.ok(jti in stub.errs, 'refused, and kept on the retry list');
      clock = iat * 1000 + 30_000;
      await receiver.track(session('L-30s', 'vera', 'IDP-V1'));
      clock = iat * 1000 + 999;
      await receiver.track(session('L-same', 'vera', 'IDP-V3'));
      clock = iat * 1000 + 90_000;
      await receiver.track(session('L-90s', 'vera', 'IDP-V2'));
      failing = false;
      await receiver.pollOnce();
      receiver.stop();
      assert.deepEqual(removed.sort(), [...expected]);
      assert.ok(rows.byPerson('urn:uuid:vera').includes('L-90s'), 'a sign-in 90 s after the event survives');
      assert.equal(forgotten.at(-1), iat * 1000 + (skew ?? 60_000), 'the client is given the same bound');
    });
  }

  /** An index over `rows` whose remove() fails for the ids `failing` names. */
  function failingFor(rows: MemorySessionIndex, failing: Set<string>, removed: string[] = []) {
    return {
      add: (one: Parameters<MemorySessionIndex['add']>[0]) => rows.add(one),
      remove: (id: string) => {
        if (failing.has(id)) throw new Error('store down');
        removed.push(id);
        rows.remove(id);
      },
      byPerson: (p: string, notAfter?: number) => rows.byPerson(p, notAfter),
      byEmail: (e: string, notAfter?: number) => rows.byEmail(e, notAfter),
      byIdpSession: (i: string, notAfter?: number) => rows.byIdpSession(i, notAfter),
    };
  }

  it('when one of two removals fails, onEndSessions is told exactly the session removed, and the redelivery only the other', async () => {
    const rows = new MemorySessionIndex();
    const failing = new Set(['L-w2']);
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: failingFor(rows, failing),
      onEndSessions: (ids) => { ended.push([...ids]); }, pollIntervalMs: 60_000, log: quiet,
    });
    await receiver.track(session('L-w1', 'wendy', 'IDP-W1'));
    await receiver.track(session('L-w2', 'wendy', 'IDP-W2'));
    await receiver.start();
    const jti = deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:wendy' });
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-w1']], 'told the one that left the index, not the one still in it');
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'and the SET is left for redelivery');
    failing.clear();
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(ended, [['L-w1'], ['L-w2']], 'the redelivery reports only the other');
    assert.ok(stub.acked.includes(jti));
  });

  it('a removal pass goes past a row it cannot read: the readable one is removed in the same pass, and it raises once', async () => {
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const indexKey = randomBytes(32);
    const indexA = new MemorySessionIndex({ cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', indexKey) });
    const indexB = new MemorySessionIndex({ sharedWith: indexA, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', indexKey) });
    indexA.add(session('L-x-unreadable', 'xena', 'IDP-X1'));
    const lines: string[] = [];
    const ended: string[][] = [];
    const b = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: indexB, pollIntervalMs: 60_000,
      onEndSessions: (ids) => { ended.push([...ids]); }, log: { info() {}, warn: (line: string) => { lines.push(line); }, error: (line: string) => { lines.push(line); } },
    });
    await b.track(session('L-x-readable', 'xena', 'IDP-X2'));
    await b.start();
    const jti = deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:xena' });
    await b.pollOnce();
    b.stop();
    assert.deepEqual(ended, [['L-x-readable']]);
    assert.equal(indexA.size, 1, 'only the row it could not read is left');
    assert.equal(lines.length, 1, 'raised once');
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs));
  });

  it('a retry ends nothing newer than the SET\'s first failure, even when its iat is later', async () => {
    let clock = Date.now();
    const rows = new MemorySessionIndex({ now: () => clock });
    const failing = new Set(['L-y-before']);
    const removed: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: failingFor(rows, failing, removed),
      onEndSessions: () => undefined, pollIntervalMs: 60_000, log: quiet, retryWindowMs: 1_000, now: () => clock,
    });
    await receiver.track(session('L-y-before', 'yara', 'IDP-Y1'));
    await receiver.start();
    const failedAt = clock + 1_000;
    const jti = randomUUID();
    stub.queue.set(jti, jws({
      iss: stub.url, aud: 'my-app', jti, iat: Math.floor(failedAt / 1000) + 300,
      sub_id: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:yara' }, events: { [EVENT.accountDisabled]: { event_timestamp: 1 } },
    }));
    clock = failedAt;
    await receiver.pollOnce();
    clock += 5_000;
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.ok(jti in stub.errs, 'refused, and kept on the retry list');
    clock = failedAt + 120_000;
    await receiver.track(session('L-y-between', 'yara', 'IDP-Y2'));
    failing.clear();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(removed, ['L-y-before']);
    assert.deepEqual(rows.byPerson('urn:uuid:yara'), ['L-y-between'], 'a session after the failure and before the iat survives');
  });

  it('a SET pushed out of the first-failure list is past its window when it fails again, not given a new one', async () => {
    const clock = Date.now();
    const rows = new MemorySessionIndex();
    const failing = new Set(['L-ea', 'L-eb']);
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: failingFor(rows, failing),
      onEndSessions: () => undefined, pollIntervalMs: 60_000, log: quiet, retryWindowMs: 60_000, failureTrackSize: 1, now: () => clock,
    });
    await receiver.track(session('L-ea', 'erin', 'IDP-EA'));
    await receiver.track(session('L-eb', 'emma', 'IDP-EB'));
    await receiver.start();
    const a = deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:erin' });
    await receiver.pollOnce();
    const b = deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:emma' });
    await receiver.pollOnce();
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.ok(a in stub.errs, 'A, pushed out by B, is refused when it fails again, with no time passing');
    assert.ok(!(b in stub.errs) && !stub.acked.includes(b), 'B is still in its window');
    failing.clear();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(rows.byPerson('urn:uuid:erin'), [], 'and A was applied again from the retry list');
  });

  it('the retry list is applied within a budget of 100 entries per poll, going on from the first not tried, logged once', async () => {
    let clock = 0;
    const rows = new MemorySessionIndex();
    const ids = Array.from({ length: 150 }, (_, i) => `L-bud-${i}`);
    const failing = new Set(ids);
    const attempts: string[] = [];
    const index = failingFor(rows, failing);
    const counting = { ...index, remove: (id: string) => { attempts.push(id); return index.remove(id); } };
    const lines: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: counting, onEndSessions: () => undefined,
      pollIntervalMs: 60_000, retryWindowMs: 0, log: { info() {}, warn: (line: string) => { lines.push(line); }, error: (line: string) => { lines.push(line); } },
      now: () => clock,
    });
    for (const [i, id] of ids.entries()) await receiver.track(session(id, `bud-${i}`, `IDP-BUD-${i}`));
    await receiver.start();
    const jtis = ids.map((_, i) => deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: `urn:uuid:bud-${i}` }));
    // A second ahead of every SET's iat, so each is older than the window of 0 and its first failure refuses it.
    clock = Date.now() + 1000;
    await receiver.pollOnce();
    assert.ok(jtis.every((jti) => stub.queue.has(jti) && !(jti in stub.errs)), 'refused at this poll, sent with the next');
    attempts.length = 0;
    await receiver.pollOnce();
    assert.deepEqual(attempts, ids.slice(0, 100), 'one poll tries exactly the budget');
    attempts.length = 0;
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(attempts, [...ids.slice(100), ...ids.slice(0, 50)], 'the next goes on after them');
    assert.equal(lines.filter((line) => /budget/.test(line)).length, 1);
  });

  it('a SET delivered again after it failed ends nothing tracked after that failure', async () => {
    let clock = Date.now();
    const rows = new MemorySessionIndex({ now: () => clock });
    const failing = new Set(['L-s1']);
    const removed: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: failingFor(rows, failing, removed),
      onEndSessions: () => undefined, pollIntervalMs: 60_000, log: quiet, now: () => clock,
    });
    await receiver.track(session('L-s1', 'sara', 'IDP-S1'));
    await receiver.start();
    const jti = deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:sara' });
    await receiver.pollOnce();
    clock += 5 * 60_000;
    await receiver.track(session('L-s2', 'sara', 'IDP-S2'));
    failing.clear();
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.ok(stub.acked.includes(jti));
    assert.deepEqual(removed, ['L-s1']);
    assert.deepEqual(rows.byPerson('urn:uuid:sara'), ['L-s2']);
  });

  it('a session tracked again keeps the time it was first tracked, so a late event still ends it', async () => {
    let clock = Date.now();
    const rows = new MemorySessionIndex({ now: () => clock });
    const failing = new Set(['L-q1']);
    const removed: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: failingFor(rows, failing, removed),
      onEndSessions: () => undefined, pollIntervalMs: 60_000, log: quiet, retryWindowMs: 0, now: () => clock,
    });
    await receiver.track(session('L-q1', 'quinn', 'IDP-Q1'));
    await receiver.start();
    const jti = deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:quinn' });
    clock += 10 * 60_000;
    await receiver.track(session('L-q1', 'quinn', 'IDP-Q1'));
    await receiver.pollOnce();
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.ok(jti in stub.errs, 'refused, and kept on the retry list');
    failing.clear();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(removed, ['L-q1'], 'tracked before the SET, refreshed after it: still ended by the retry');
  });

  it('a SET issued longer ago than the window is refused at its first failure and applied later from the retry list', async () => {
    const start = Date.now();
    let clock = start;
    const rows = new MemorySessionIndex({ now: () => clock });
    const failing = new Set(['L-o1']);
    const removed: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: failingFor(rows, failing, removed),
      onEndSessions: () => undefined, pollIntervalMs: 60_000, log: quiet, now: () => clock,
    });
    await receiver.track(session('L-o1', 'otto', 'IDP-O1'));
    await receiver.start();
    clock = start + 30 * 60_000;
    const jti = randomUUID();
    stub.queue.set(jti, jws({
      iss: stub.url, aud: 'my-app', jti, iat: Math.floor(start / 1000),
      sub_id: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:otto' }, events: { [EVENT.accountDisabled]: { event_timestamp: 1 } },
    }));
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.ok(jti in stub.errs, 'refused with no window of its own, though this receiver never saw it before');
    assert.deepEqual(removed, []);
    failing.clear();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(removed, ['L-o1'], 'applied from the retry list');
  });

  it('an account-wide event naming only a provider session ends every session of the person holding it; session-revoked ends only it', async () => {
    const own = new MemorySessionIndex();
    // An application's index with no owner lookup: the receiver finds the owners among its own sessions.
    const plain = {
      add: (one: Parameters<MemorySessionIndex['add']>[0]) => own.add(one), remove: (id: string) => own.remove(id),
      byPerson: (p: string, n?: number) => own.byPerson(p, n), byEmail: (e: string, n?: number) => own.byEmail(e, n),
      byIdpSession: (i: string, n?: number) => own.byIdpSession(i, n),
    };
    for (const [name, index] of [['the default index', undefined], ['an index with no owner lookup', plain]] as const) {
      const ended: string[][] = [];
      const forgotten: string[] = [];
      const client = { forget: (one: { person?: string; idpSession?: string }, type?: string) => { forgotten.push(`${type?.split('/').pop()} ${one.person ?? one.idpSession}`); } };
      const receiver = new SignalsReceiver({
        transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), pollIntervalMs: 60_000, log: quiet, client,
        onEndSessions: (ids) => { ended.push([...ids].sort()); }, ...(index ? { sessionIndex: index, cacheKeyProvider: new RandomCacheKeyProvider() } : {}),
      });
      await receiver.track(session('L-ps', 'pat', 'IDP-PS'));
      await receiver.track(session('L-pt', 'pat', 'IDP-PT'));
      await receiver.track(session('L-pu', 'pat', 'IDP-PU'));
      await receiver.track(session('L-ov', 'olive', 'IDP-OV'));
      await receiver.track({ localId: 'L-n1', idpSession: 'IDP-N1' });
      await receiver.track({ localId: 'L-n2', idpSession: 'IDP-N2' });
      await receiver.start();
      deliver(stub, EVENT.sessionRevoked, { format: 'complex', session: { format: 'opaque', id: 'IDP-PU' } });
      await receiver.pollOnce();
      deliver(stub, EVENT.accountDisabled, { format: 'complex', session: { format: 'opaque', id: 'IDP-PS' } });
      await receiver.pollOnce();
      deliver(stub, EVENT.accountDisabled, { format: 'complex', session: { format: 'opaque', id: 'IDP-N1' } });
      await receiver.pollOnce();
      await receiver.pollOnce();
      receiver.stop();
      assert.deepEqual(ended, [['L-pu'], ['L-ps', 'L-pt'], ['L-n1']], `${name}: session-revoked ends only its session, an account event every session of its holder, and a session nobody holds only itself`);
      assert.deepEqual(forgotten, ['session-revoked IDP-PU', 'account-disabled IDP-PS', 'account-disabled urn:uuid:pat', 'account-disabled IDP-N1'], `${name}: and the person holding it is forgotten too`);
    }
  });

  it('an account-wide event whose subject is a bare opaque value matches the person\'s sub only, never a provider session', async () => {
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), pollIntervalMs: 60_000, log: quiet,
      onEndSessions: (ids) => { ended.push([...ids].sort()); },
    });
    await receiver.track(session('L-op1', 'opal', 'IDP-OP1'));
    await receiver.track(session('L-op2', 'opal', 'IDP-OP2'));
    await receiver.start();
    deliver(stub, EVENT.accountDisabled, { format: 'opaque', id: 'IDP-OP1' });
    await receiver.pollOnce();
    assert.deepEqual(ended, [], 'a provider session id as a bare opaque subject ends nothing');
    deliver(stub, EVENT.accountDisabled, { format: 'opaque', id: 'urn:uuid:opal' });
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(ended, [['L-op1', 'L-op2']], 'the person\'s sub ends that person\'s sessions');
  });

  /** A receiver's index under k1, and a writer sharing its rows under `writer` (another key, or other bytes for k1). */
  function unreadablePair(writer: 'k2' | 'foreign') {
    const k1 = randomBytes(32);
    const indexKey = randomBytes(32);
    const own = new MemorySessionIndex({ cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', indexKey) });
    const other = writer === 'k2'
      ? new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', indexKey)
      : new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', indexKey);
    return { own, writer: new MemorySessionIndex({ sharedWith: own, cacheKeyProvider: other }) };
  }

  it('within the bound a row it cannot open is kept: the readable one is ended, the SET is not acknowledged', async () => {
    const { own, writer } = unreadablePair('foreign');
    writer.add(session('L-ua2', 'uma', 'IDP-UA2'));
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: own, pollIntervalMs: 60_000, log: quiet,
      onEndSessions: (ids) => { ended.push([...ids]); },
    });
    await receiver.track(session('L-ua1', 'uma', 'IDP-UA1'));
    await receiver.start();
    const jti = deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:uma' });
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(ended[0], ['L-ua1'], 'the session it could read is reported');
    assert.equal(own.size, 1, 'the row under a key it cannot authenticate is kept');
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'and the SET is delivered again');
  });

  it('past the bound the retry removes the row captured at the first failure while its sign-in marker is unchanged, after a re-seal too', async () => {
    const { own, writer } = unreadablePair('k2');
    writer.add(session('L-ub1', 'ula', 'IDP-UB1'));
    let clock = 0;
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: own, pollIntervalMs: 60_000, log: quiet,
      onEndSessions: () => undefined, retryWindowMs: 0, now: () => clock,
    });
    await receiver.start();
    const jti = deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ula' });
    clock = Date.now() + 1000;
    await receiver.pollOnce();
    assert.equal(own.size, 1, 'not removed at the first failure');
    writer.add(session('L-ub1', 'ula', 'IDP-UB1'));
    await receiver.pollOnce();
    receiver.stop();
    assert.ok(jti in stub.errs, 'refused, and retried by the receiver');
    assert.equal(own.size, 0, 'the captured row, re-sealed under the same sign-in, is removed by the retry');
  });

  it('past the bound the retry keeps a row a new sign-in made since, in the same slot or a new one', async () => {
    const { own, writer } = unreadablePair('k2');
    writer.add(session('L-uc1', 'una', 'IDP-UC1'));
    let clock = 0;
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: own, pollIntervalMs: 60_000, log: quiet,
      onEndSessions: () => undefined, retryWindowMs: 0, now: () => clock,
    });
    await receiver.start();
    deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:una' });
    clock = Date.now() + 1000;
    await receiver.pollOnce();
    writer.remove('L-uc1');
    writer.add(session('L-uc1', 'una', 'IDP-UC1'));
    writer.add(session('L-uc2', 'una', 'IDP-UC2'));
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(writer.byPerson('urn:uuid:una').sort(), ['L-uc1', 'L-uc2'], 'both kept');
  });

  /** `index` with its person lookups counted, and failing while `broken.on`; dropUnreadable passed through. */
  function countedIndex(index: MemorySessionIndex, broken = { on: false }) {
    const calls = { byPerson: 0 };
    return {
      calls, broken,
      index: {
        add: (one: Parameters<MemorySessionIndex['add']>[0]) => index.add(one), remove: (id: string) => index.remove(id),
        byPerson: (p: string, n?: number) => {
          calls.byPerson += 1;
          if (broken.on) throw new Error('store down');
          return index.byPerson(p, n);
        },
        byEmail: (e: string, n?: number) => index.byEmail(e, n), byIdpSession: (i: string, n?: number) => index.byIdpSession(i, n),
        dropUnreadable: (row: Parameters<MemorySessionIndex['dropUnreadable']>[0]) => index.dropUnreadable(row),
      },
    };
  }

  it('past the bound, with the person listed at the first failure, a row it cannot open that was not captured is kept and the retry settles', async () => {
    const { own, writer } = unreadablePair('k2');
    writer.add(session('L-ue1', 'ute', 'IDP-UE1'));
    const counted = countedIndex(own);
    let clock = 0;
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: counted.index, pollIntervalMs: 60_000, log: quiet,
      onEndSessions: () => undefined, retryWindowMs: 0, now: () => clock,
    });
    await receiver.start();
    deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ute' });
    clock = Date.now() + 1000;
    await receiver.pollOnce();
    writer.add(session('L-ue2', 'ute', 'IDP-UE2'));
    await receiver.pollOnce();
    const settled = counted.calls.byPerson;
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(writer.byPerson('urn:uuid:ute'), ['L-ue2'], 'the captured row is removed, the newer one kept');
    assert.equal(counted.calls.byPerson, settled, 'and the retry settled: no lookup after it');
  });

  it('past the bound, with the person not listed at the first failure, the retry waits for a listing, captures it, then removes by marker', async () => {
    const { own, writer } = unreadablePair('k2');
    writer.add(session('L-uf1', 'uvo', 'IDP-UF1'));
    const counted = countedIndex(own, { on: true });
    let clock = 0;
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: counted.index, pollIntervalMs: 60_000, log: quiet,
      onEndSessions: () => undefined, retryWindowMs: 0, now: () => clock,
    });
    await receiver.start();
    const jti = deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:uvo' });
    clock = Date.now() + 1000;
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.ok(jti in stub.errs, 'refused, and kept for the retry');
    const before = counted.calls.byPerson;
    await receiver.pollOnce();
    assert.equal(counted.calls.byPerson, before + 1, 'still pending while the person cannot be listed');
    counted.broken.on = false;
    await receiver.pollOnce();
    assert.equal(own.size, 1, 'the first listing is the capture; nothing is removed by it');
    writer.add(session('L-uf2', 'uvo', 'IDP-UF2'));
    await receiver.pollOnce();
    const settled = counted.calls.byPerson;
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(writer.byPerson('urn:uuid:uvo'), ['L-uf2'], 'the captured row is removed by marker, the one made after the listing kept');
    assert.equal(counted.calls.byPerson, settled, 'and the retry settled');
  });

  it('a retry-list event past its deadline is dropped unapplied with one line per pass; one just inside it is applied', async () => {
    const rows = new MemorySessionIndex();
    const failing = new Set(['L-dl1']);
    const removed: string[] = [];
    const index = failingFor(rows, failing, removed);
    let attempts = 0;
    const counting = { ...index, remove: (id: string) => { attempts += 1; return index.remove(id); } };
    const lines: string[] = [];
    let clock = 0;
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: counting, pollIntervalMs: 60_000,
      onEndSessions: () => undefined, retryWindowMs: 0, now: () => clock,
      client: { forget() {}, absoluteLifetime: 10_000 },
      log: { info() {}, warn: (line: string) => { lines.push(line); }, error: (line: string) => { lines.push(line); } },
    });
    await receiver.track(session('L-dl1', 'dale', 'IDP-DL1'));
    await receiver.start();
    deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:dale' });
    clock = Date.now() + 1000;
    const failedAt = clock;
    await receiver.pollOnce();
    // The deadline: the first failure, plus the window (0), the cache's lifetime and 60 seconds.
    clock = failedAt + 10_000 + 60_000;
    const before = attempts;
    await receiver.pollOnce();
    assert.equal(attempts, before + 1, 'just inside its deadline: applied again');
    clock += 1;
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.equal(attempts, before + 1, 'past it: dropped, not applied');
    assert.equal(lines.filter((line) => /past their deadline/.test(line)).length, 1, 'one line');
    assert.ok(lines.every((line) => !line.includes('dale') && !line.includes('L-dl')));
  });

  it('the hashed wrapper forwards dropUnreadable to the index it wraps', async () => {
    const calls: unknown[] = [];
    const inner = {
      add() {}, remove() {}, byPerson: () => [], byEmail: () => [], byIdpSession: () => [],
      dropUnreadable: (row: unknown) => { calls.push(row); return true; },
    };
    const hashed = new HashedSessionIndex(inner, new RandomCacheKeyProvider());
    const row = { slot: 'slot-1', marker: 'marker-1' };
    assert.equal(await hashed.dropUnreadable(row), true);
    assert.deepEqual(calls, [row]);
    const without = new HashedSessionIndex({ add() {}, remove() {}, byPerson: () => [], byEmail: () => [], byIdpSession: () => [] }, new RandomCacheKeyProvider());
    assert.equal(await without.dropUnreadable(row), undefined, 'cannot: not handled');
  });

  it('past the bound a captured row an index cannot remove keeps the event pending until its deadline drops it', async () => {
    const app = {
      calls: 0, add() {}, remove() {}, byEmail: () => [], byIdpSession: () => [],
      byPerson(): string[] {
        app.calls += 1;
        throw new SessionLookupMiss([], [{ slot: 'app-slot', marker: 'app-marker' }]);
      },
    };
    const lines: string[] = [];
    let clock = 0;
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: app, cacheKeyProvider: new RandomCacheKeyProvider(),
      pollIntervalMs: 60_000, onEndSessions: () => undefined, retryWindowMs: 0, now: () => clock,
      client: { forget() {}, absoluteLifetime: 10_000 },
      log: { info() {}, warn: (line: string) => { lines.push(line); }, error: (line: string) => { lines.push(line); } },
    });
    await receiver.start();
    deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:noel' });
    clock = Date.now() + 1000;
    const failedAt = clock;
    await receiver.pollOnce();
    await receiver.pollOnce();
    const pending = app.calls;
    await receiver.pollOnce();
    assert.equal(app.calls, pending + 1, 'not settled while the captured row is there');
    clock = failedAt + 10_000 + 60_000 + 1;
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.equal(app.calls, pending + 1, 'past its deadline: dropped, not applied');
    assert.equal(lines.filter((line) => /past their deadline/.test(line)).length, 1);
  });

  it('dropUnreadable removes a row only while it still carries the marker that was read', () => {
    const { own, writer } = unreadablePair('k2');
    writer.add(session('L-ud1', 'uda', 'IDP-UD1'));
    const missOf = (): SessionLookupMiss => {
      try {
        own.byPerson('urn:uuid:uda');
      } catch (err) {
        return err as SessionLookupMiss;
      }
      throw new Error('no miss');
    };
    const read = missOf().unreadable[0]!;
    writer.remove('L-ud1');
    writer.add(session('L-ud1', 'uda', 'IDP-UD1'));
    assert.equal(own.dropUnreadable(read), false, 'the row changed since it was read: not removed');
    assert.equal(own.size, 1);
    assert.equal(own.dropUnreadable(missOf().unreadable[0]!), true);
    assert.equal(own.size, 0);
  });

  it('an email is matched only when verified: an email event ends only a session whose email_verified was true', async () => {
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), pollIntervalMs: 60_000, log: quiet,
      onEndSessions: (ids) => { ended.push([...ids].sort()); },
    });
    await receiver.track({ localId: 'L-vm1', person: 'urn:uuid:vim', email: 'vim@example.com', idpSession: 'IDP-VM1' });
    await receiver.track({ localId: 'L-vf1', person: 'urn:uuid:vif', email: 'vif@example.com', emailVerified: false, idpSession: 'IDP-VF1' });
    await receiver.track({ localId: 'L-vt1', person: 'urn:uuid:vit', email: 'vit@example.com', emailVerified: true, idpSession: 'IDP-VT1' });
    await receiver.start();
    deliver(stub, EVENT.accountDisabled, { format: 'email', email: 'vim@example.com' });
    deliver(stub, EVENT.accountDisabled, { format: 'email', email: 'vif@example.com' });
    await receiver.pollOnce();
    assert.deepEqual(ended, [], 'a missing or false email_verified: not ended by its email');
    deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:vim' });
    deliver(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:vif' });
    deliver(stub, EVENT.accountDisabled, { format: 'email', email: 'VIT@example.com' });
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(ended.flat().sort(), ['L-vf1', 'L-vm1', 'L-vt1'], 'each ended by its sub, and the verified one by its email');
  });

  it('an application index with no cacheKeyProvider is given an email only when verified, and an unverified session is not ended by email', async () => {
    const added: Array<{ localId: string; email?: string | undefined }> = [];
    const app = {
      add: (one: { localId: string; email?: string | undefined }) => { added.push({ localId: one.localId, ...('email' in one ? { email: one.email } : {}) }); },
      remove() {}, byPerson: () => [], byIdpSession: () => [],
      // An answer that still names the unverified session, as an index with older rows might.
      byEmail: () => ['L-wu1', 'L-wv1'],
    };
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: app, pollIntervalMs: 60_000, log: quiet,
      onEndSessions: (ids) => { ended.push([...ids].sort()); },
    });
    await receiver.track({ localId: 'L-wu1', person: 'urn:uuid:wu', email: 'shared@example.com', idpSession: 'IDP-WU1' });
    await receiver.track({ localId: 'L-wv1', person: 'urn:uuid:wv', email: 'shared@example.com', emailVerified: true, idpSession: 'IDP-WV1' });
    assert.deepEqual(added, [{ localId: 'L-wu1' }, { localId: 'L-wv1', email: 'shared@example.com' }], 'the unverified session is not added under its email');
    await receiver.start();
    deliver(stub, EVENT.accountDisabled, { format: 'email', email: 'shared@example.com' });
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(ended, [['L-wv1']], 'only the verified session is ended by the email');
  });

  it('a SET delivered again after one of its events failed does not run the events already applied', async () => {
    let failing = true;
    const rows = new MemorySessionIndex();
    const flaky = {
      add: (one: Parameters<MemorySessionIndex['add']>[0]) => rows.add(one),
      remove: (id: string) => {
        if (failing) throw new Error('store down');
        rows.remove(id);
      },
      byPerson: (p: string) => rows.byPerson(p),
      byEmail: (e: string) => rows.byEmail(e),
      byIdpSession: (i: string) => rows.byIdpSession(i),
    };
    const seen: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: flaky,
      cacheKeyProvider: new RandomCacheKeyProvider(), onEndSessions: () => undefined, pollIntervalMs: 60_000, log: quiet,
    });
    receiver.on('*', (event) => { seen.push(event.type); });
    await receiver.track(session('L-t', 'tess', 'IDP-T'));
    await receiver.start();
    const jti = randomUUID();
    const subject = { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:tess' };
    stub.queue.set(jti, jws({
      iss: stub.url, aud: 'my-app', jti, iat: Math.floor(Date.now() / 1000), sub_id: subject,
      events: { [EVENT.assuranceLevelChange]: { event_timestamp: 1 }, [EVENT.accountDisabled]: { event_timestamp: 1 } },
    }));
    await receiver.pollOnce();
    await receiver.pollOnce();
    failing = false;
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.deepEqual(seen, [EVENT.assuranceLevelChange, EVENT.accountDisabled], 'each event\'s handlers ran once');
    assert.ok(stub.acked.includes(jti));
  });

  it('leaves a SET unacknowledged when a store call fails, and acknowledges a redelivery of a handled one without acting twice', async () => {
    let failing = true;
    const rows = new MemorySessionIndex();
    const flaky = {
      add: (one: Parameters<MemorySessionIndex['add']>[0]) => rows.add(one),
      remove: (id: string) => {
        if (failing) throw new Error('store down');
        rows.remove(id);
      },
      byPerson: (p: string) => rows.byPerson(p),
      byEmail: (e: string) => rows.byEmail(e),
      byIdpSession: (i: string) => rows.byIdpSession(i),
    };
    const ended: string[][] = [];
    const seen: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), sessionIndex: flaky,
      cacheKeyProvider: new RandomCacheKeyProvider(),
      onEndSessions: (ids) => { ended.push([...ids]); }, pollIntervalMs: 60_000, log: quiet,
    });
    receiver.on('*', (event) => { seen.push(event.jti); });
    await receiver.track(session('L-s', 'sam', 'IDP-S'));
    await receiver.start();
    const jti = deliver(stub, EVENT.accountPurged, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:sam' });
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs) && stub.queue.has(jti), 'a failed removal is not acknowledged');
    failing = false;
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.ok(stub.acked.includes(jti));
    const token = jws({
      iss: stub.url, aud: 'my-app', jti, iat: Math.floor(Date.now() / 1000),
      sub_id: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:sam' }, events: { [EVENT.accountPurged]: { event_timestamp: 1 } },
    });
    const handledOnce = seen.filter((one) => one === jti).length;
    stub.queue.set(jti, token);
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.equal(seen.filter((one) => one === jti).length, handledOnce, 'a redelivered SET is not handled again');
    assert.equal(stub.acked.filter((one) => one === jti).length, 2, 'and is acknowledged again');
    assert.equal(stub.queue.has(jti), false);
  });

  it('ends a session whose live row the index had to drop at its size bound', async () => {
    const index = new MemorySessionIndex({ max: 2 });
    const ended: Array<{ ids: string[]; type: string }> = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url, sessionIndex: index, log: quiet,
      onEndSessions: (ids, event) => { ended.push({ ids: [...ids], type: event.type }); },
    });
    await receiver.track(session('L1', 'one', 'IDP-1'));
    await receiver.track(session('L2', 'two', 'IDP-2'));
    assert.deepEqual(ended, []);
    await receiver.track(session('L3', 'three', 'IDP-3'));
    assert.deepEqual(ended, [{ ids: ['L1'], type: SESSION_INDEX_EVICTED }]);
    assert.equal(index.size, 2);
  });

  it('names no response body in an error, only the status and the error code', async () => {
    const receiver = new SignalsReceiver({
      transmitter: stub.url, headers: () => ({ authorization: 'GNAP wrong' }), onEndSessions: () => undefined, log: quiet,
    });
    const err = await receiver.start().then(() => undefined, (caught: unknown) => caught as GnapError);
    receiver.stop();
    assert.ok(err instanceof GnapError);
    assert.equal(err.status, 401);
    assert.match(err.message, /401: invalid_token$/);
    assert.ok(!err.message.includes('{'), err.message);
  });

  it('keeps the ending and requested events of earlier releases by default', () => {
    assert.deepEqual([...DEFAULT_ENDING_EVENTS], [
      EVENT.sessionRevoked, EVENT.accountDisabled, EVENT.accountPurged, EVENT.credentialCompromise, EVENT.sessionsRevoked,
    ]);
    assert.deepEqual([...DEFAULT_EVENTS_REQUESTED], [
      EVENT.sessionRevoked, EVENT.credentialChange, EVENT.assuranceLevelChange, EVENT.tokenClaimsChange,
      EVENT.accountDisabled, EVENT.accountEnabled, EVENT.accountPurged, EVENT.credentialCompromise,
      EVENT.sessionsRevoked, EVENT.accountCredentialChangeRequired,
    ]);
    assert.deepEqual([...CREDENTIAL_ENDING_EVENTS], [EVENT.credentialChange, EVENT.tokenClaimsChange, EVENT.identifierChanged]);
  });

  it('an event that does not end sessions leaves every one, and tells the client nothing', async () => {
    const index = new MemorySessionIndex();
    const forgotten: Array<[unknown, unknown]> = [];
    const { tracking, polling, ended } = pair(index, forgotten);
    await tracking.track(session('L-a1', 'alice', 'IDP-A1'));
    await polling.start();
    deliver(stub, EVENT.assuranceLevelChange, { ...alice, iss: stub.url });
    await polling.pollOnce();
    await polling.pollOnce();
    polling.stop();
    assert.deepEqual(ended, []);
    assert.equal(index.size, 1);
    assert.deepEqual(forgotten, []);
  });

  it('works with the default index and no options, and warns once for an application index with no key', async () => {
    const warned: string[] = [];
    const log = { info() {}, warn: (line: string) => { warned.push(line); }, error() {} };
    const ended: string[][] = [];
    const plain = new SignalsReceiver({ transmitter: stub.url, headers: () => ({ authorization: 'GNAP app-token' }), onEndSessions: (ids) => { ended.push(ids); }, pollIntervalMs: 60_000, log });
    await plain.track(session('L-x', 'xavier', 'IDP-X'));
    await plain.start();
    deliver(stub, EVENT.sessionRevoked, { format: 'complex', session: { format: 'opaque', id: 'IDP-X' } });
    await plain.pollOnce();
    await plain.pollOnce();
    plain.stop();
    assert.deepEqual(ended, [['L-x']]);
    assert.deepEqual(warned, []);
    new SignalsReceiver({ transmitter: stub.url, onEndSessions: () => undefined, sessionIndex: new MemorySessionIndex(), log });
    assert.deepEqual(warned, [], 'a MemorySessionIndex protects its own rows');
    const own = { add() {}, remove() {}, byPerson: () => [], byEmail: () => [], byIdpSession: () => [] };
    new SignalsReceiver({ transmitter: stub.url, onEndSessions: () => undefined, sessionIndex: own, log });
    assert.equal(warned.length, 1);
    assert.match(warned[0]!, /cacheKeyProvider/);
    const seen: string[] = [];
    const hashing = new SignalsReceiver({
      transmitter: stub.url, onEndSessions: () => undefined, log, cacheKeyProvider: new RandomCacheKeyProvider(),
      sessionIndex: { ...own, add: (one: { person?: string }) => { seen.push(String(one.person)); } },
    });
    await hashing.track(session('L-h', 'hannah', 'IDP-H'));
    assert.equal(warned.length, 1);
    assert.ok(seen.length === 1 && !seen[0]!.includes('hannah'), 'an application index with a key is handed HMAC slots');
  });
});
