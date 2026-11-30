// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Concurrency: many callers released at once against one GnapClient and one SignalsReceiver, over
// many rounds. Node runs JavaScript on one thread, so the races here are between awaits: two calls
// that both read state, both wait on the network, and both write. Each test releases its callers
// together (together()) and checks the end state, not just that nothing threw.

import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { GnapClient, MemorySessionIndex, SignalsReceiver, type Grant, type TrackedSession } from '../src/index.ts';
import { startStub, stubConfig, together, type Stub } from './concurrency-stub.ts';

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const quiet = { info() {}, warn() {}, error() {} };

async function until(what: string, check: () => boolean, ms = 3000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(5);
  }
}

function clientOf(stub: Stub, extra: Record<string, unknown> = {}): GnapClient {
  return GnapClient.create(GnapClient.resolve(stubConfig(stub, extra), process.cwd()));
}

function receiverOf(stub: Stub, extra: Partial<ConstructorParameters<typeof SignalsReceiver>[0]> = {}): SignalsReceiver {
  return new SignalsReceiver({
    transmitter: stub.base,
    headers: () => ({ authorization: 'GNAP client-1' }),
    onEndSessions: () => undefined,
    pollIntervalMs: 60_000,
    log: quiet,
    ...extra,
  });
}

const person = (stub: Stub, sub: string) => JSON.stringify({ format: 'iss_sub', iss: stub.base, sub });

describe('concurrency: the GNAP client', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startStub({ rotateMs: 30, jwksMs: 30, idTokenAudience: 'concurrency-app' }); });
  after(async () => { await stub.close(); });

  it('signs in 16 people at once, each with their own grant and subject', async () => {
    const gnap = clientOf(stub);
    const people = Array.from({ length: 16 }, (_, i) => `person-${i}`);
    const started = await together(people.length, async () => {
      const result = await gnap.requestGrant();
      assert.ok('pending' in result);
      return result;
    });
    const finished = await together(people.length, async (i) => {
      const one = started[i]!;
      assert.equal(one.status, 'fulfilled');
      const { redirectUrl, pending } = (one as PromiseFulfilledResult<{ redirectUrl: string; pending: { id: string } }>).value;
      return gnap.finishRedirect(stub.finishFor(redirectUrl, people[i]!), { allowedIds: [pending.id] });
    });
    const subs = finished.map((one) => (one as PromiseFulfilledResult<{ grant: Grant }>).value.grant.subject?.sub);
    assert.deepEqual(subs, people);
    const tokens = finished.map((one) => (one as PromiseFulfilledResult<{ grant: Grant }>).value.grant.accessToken);
    assert.equal(new Set(tokens).size, people.length);
    for (const [i, one] of finished.entries()) assert.ok(tokens[i]!.startsWith(`user-${people[i]}-`), String(one.status));
    const ids = finished.map((one) => (one as PromiseFulfilledResult<{ pendingId: string }>).value.pendingId);
    assert.equal(new Set(ids).size, people.length, 'each finish names the pending grant it consumed');
  });

  it('fetches the ID token keys once for many first sign-ins at once', async () => {
    const gnap = clientOf(stub);
    const before = stub.counts.jwks;
    const started = await Promise.all(Array.from({ length: 12 }, () => gnap.requestGrant()));
    const done = await together(started.length, (i) => {
      const one = started[i] as { redirectUrl: string; pending: { id: string } };
      return gnap.finishRedirect(stub.finishFor(one.redirectUrl, `k${i}`), { allowedIds: [one.pending.id] });
    });
    assert.ok(done.every((one) => one.status === 'fulfilled'));
    assert.equal(stub.counts.jwks - before, 1, 'one JWKS fetch, shared');
  });

  it('accepts one interaction finish exactly once when 16 callbacks race, over 25 rounds', async () => {
    const gnap = clientOf(stub);
    for (let round = 0; round < 25; round += 1) {
      const started = await gnap.requestGrant();
      assert.ok('pending' in started);
      const query = stub.finishFor(started.redirectUrl, `once-${round}`);
      const before = stub.counts.continue;
      const results = await together(16, () => gnap.finishRedirect(query, { allowedIds: [started.pending.id] }));
      assert.equal(results.filter((one) => one.status === 'fulfilled').length, 1, `round ${round}`);
      assert.equal(stub.counts.continue - before, 1, 'one continuation request');
    }
  });

  it('rotates a grant once when 20 callers ask at once, and a caller with the old grant gets the new one', async () => {
    const gnap = clientOf(stub);
    for (let round = 0; round < 5; round += 1) {
      const started = await gnap.requestGrant();
      assert.ok('pending' in started);
      const { grant } = await gnap.finishRedirect(stub.finishFor(started.redirectUrl, `rot-${round}`), { allowedIds: [started.pending.id] });
      const expiring: Grant = { ...grant, expiresAt: Date.now() + 1000 };
      const before = stub.counts.rotate;
      const results = await together(20, () => gnap.ensureFresh(expiring));
      assert.ok(results.every((one) => one.status === 'fulfilled'));
      const tokens = new Set(results.map((one) => (one as PromiseFulfilledResult<Grant>).value.accessToken));
      assert.equal(stub.counts.rotate - before, 1, `round ${round}: one rotation request`);
      assert.equal(tokens.size, 1, 'every caller holds the same new token');
      const late = await gnap.ensureFresh(expiring);
      assert.equal(late.accessToken, [...tokens][0]);
      assert.equal(stub.counts.rotate - before, 1, 'the old management token is not spent again');
    }
  });

  it('issues a client-only grant with no interaction and no subject', async () => {
    const gnap = clientOf(stub);
    const result = await gnap.requestGrant({ interact: false, subject: false, access: ['ssf.read'] });
    assert.ok('grant' in result);
    assert.match(result.grant.accessToken, /^client-/);
    assert.equal(result.grant.subject, undefined);
  });
});

describe('concurrency: the session index', () => {
  it('keeps every entry through concurrent add, remove, find and iterate', async () => {
    const index = new MemorySessionIndex();
    const n = 2000;
    await together(n, async (i) => {
      index.add({ localId: `l${i}`, person: `p${i % 50}`, email: `P${i % 50}@x.test`, idpSession: `s${i}` });
      await sleep(i % 3);
      index.byPerson(`p${i % 50}`);
      if (i % 2) index.remove(`l${i}`);
      await sleep(i % 2);
      index.byEmail(`p${i % 50}@x.test`);
    });
    let found = 0;
    for (let p = 0; p < 50; p += 1) found += index.byPerson(`p${p}`).length;
    assert.equal(found, n / 2);
    for (let i = 0; i < n; i += 2) assert.deepEqual(index.byIdpSession(`s${i}`), [`l${i}`]);
  });
});

describe('concurrency: the Shared Signals receiver', { concurrency: 1 }, () => {
  it('keeps the subject list right when a sign-in and a sign-out of one person race, over 20 rounds', async () => {
    const stub = await startStub({ addMs: 20, removeMs: 5 });
    try {
      const receiver = receiverOf(stub);
      await receiver.start();
      for (let round = 0; round < 20; round += 1) {
        const sub = `racer-${round}`;
        const one: TrackedSession = { localId: `a-${round}`, person: sub };
        // Signed in, then out, before the Add Subject answers: nobody is left.
        await Promise.all([receiver.track(one), receiver.untrack(one.localId)]);
        assert.equal(stub.subjects.has(person(stub, sub)), false, `round ${round}: in, out`);
        // In, out, in again: somebody is left.
        await Promise.all([receiver.track(one), receiver.untrack(one.localId), receiver.track({ ...one, localId: `b-${round}` })]);
        assert.equal(stub.subjects.has(person(stub, sub)), true, `round ${round}: in, out, in`);
        await receiver.untrack(`b-${round}`);
        assert.equal(stub.subjects.has(person(stub, sub)), false, `round ${round}: all out`);
      }
      receiver.stop();
    } finally {
      await stub.close();
    }
  });

  it('keeps one person subscribed while any of 8 concurrent sessions remains', async () => {
    const stub = await startStub({ addMs: 10, removeMs: 10 });
    try {
      const receiver = receiverOf(stub);
      await receiver.start();
      await together(8, (i) => receiver.track({ localId: `m${i}`, person: 'many' }));
      assert.ok(stub.subjects.has(person(stub, 'many')));
      await together(7, (i) => receiver.untrack(`m${i}`));
      assert.ok(stub.subjects.has(person(stub, 'many')), 'one session is still signed in');
      await receiver.untrack('m7');
      assert.equal(stub.subjects.has(person(stub, 'many')), false);
      receiver.stop();
    } finally {
      await stub.close();
    }
  });

  it('retries a failed Add Subject before the next poll', async () => {
    const stub = await startStub({ addFailures: 1 });
    try {
      const receiver = receiverOf(stub, { pollIntervalMs: 20 });
      await receiver.track({ localId: 'r1', person: 'retry-me' });
      await receiver.start();
      await until('the Add Subject retry', () => stub.subjects.has(person(stub, 'retry-me')));
      assert.equal(stub.counts.add, 2);
      receiver.stop();
    } finally {
      await stub.close();
    }
  });

  it('adds the subjects of sessions tracked before start', async () => {
    const stub = await startStub();
    try {
      const receiver = receiverOf(stub);
      await together(8, (i) => receiver.track({ localId: `early${i}`, person: `early-${i}` }));
      assert.equal(stub.subjects.size, 0);
      await receiver.start();
      for (let i = 0; i < 8; i += 1) assert.ok(stub.subjects.has(person(stub, `early-${i}`)));
      receiver.stop();
    } finally {
      await stub.close();
    }
  });

  it('ends only the revoked person\'s sessions when two people are signed in', async () => {
    const stub = await startStub();
    try {
      const ended: string[] = [];
      const receiver = receiverOf(stub, { pollIntervalMs: 20, onEndSessions: (ids) => { ended.push(...ids); } });
      await receiver.start();
      await together(8, (i) => receiver.track({ localId: `${i % 2 ? 'b' : 'a'}${i}`, person: i % 2 ? 'bob' : 'alice' }));
      stub.signal('alice');
      await until('the event', () => ended.length > 0 && stub.drained());
      assert.deepEqual(ended.sort(), ['a0', 'a2', 'a4', 'a6']);
      assert.ok(stub.subjects.has(person(stub, 'bob')));
      assert.equal(stub.subjects.has(person(stub, 'alice')), false);
      receiver.stop();
    } finally {
      await stub.close();
    }
  });

  it('starts once when start() is called 8 times at once', async () => {
    const stub = await startStub({ configMs: () => 20 });
    try {
      const receiver = receiverOf(stub);
      const results = await together(8, () => receiver.start());
      assert.ok(results.every((one) => one.status === 'fulfilled'));
      assert.equal(stub.counts.config, 1, 'one discovery');
      assert.equal(stub.counts.created, 1, 'one stream');
      receiver.stop();
    } finally {
      await stub.close();
    }
  });

  it('keeps one poll timer after stop() and start() while a poll is in flight', async () => {
    // The receiver unrefs its timer, so it is not in process.getActiveResourcesInfo(). Count the
    // timers it arms (the poll interval is a value nothing else uses) that are still pending.
    const INTERVAL = 137;
    const pending = new Set<unknown>();
    const realSet = globalThis.setTimeout;
    const realClear = globalThis.clearTimeout;
    globalThis.setTimeout = ((fn: (...args: unknown[]) => void, ms?: number, ...rest: unknown[]) => {
      if (ms !== INTERVAL) return realSet(fn, ms, ...rest);
      const timer = realSet(() => {
        pending.delete(timer);
        fn(...rest);
      }, ms);
      pending.add(timer);
      return timer;
    }) as typeof setTimeout;
    globalThis.clearTimeout = ((timer: Parameters<typeof clearTimeout>[0]) => {
      pending.delete(timer);
      realClear(timer);
    }) as typeof clearTimeout;
    const stub = await startStub({ pollMs: (n) => (n === 1 ? 80 : 0) });
    try {
      const receiver = receiverOf(stub, { pollIntervalMs: INTERVAL });
      await receiver.start();
      await until('the first poll', () => stub.counts.poll === 1);
      receiver.stop();
      await receiver.start();
      await sleep(INTERVAL * 3);
      assert.equal(pending.size, 1, 'one poll loop');
      receiver.stop();
      assert.equal(pending.size, 0, 'none after stop');
      const polls = stub.counts.poll;
      await sleep(INTERVAL * 2);
      assert.equal(stub.counts.poll, polls, 'no poll after stop');
    } finally {
      globalThis.setTimeout = realSet;
      globalThis.clearTimeout = realClear;
      await stub.close();
    }
  });

  it('makes a start that a stop interrupts fail and leaves nothing polling', async () => {
    const stub = await startStub({ configMs: () => 60 });
    try {
      const receiver = receiverOf(stub, { pollIntervalMs: 20 });
      const starting = receiver.start();
      await sleep(10);
      receiver.stop();
      await assert.rejects(starting, /stopped while it was starting/);
      await sleep(100);
      assert.equal(stub.counts.poll, 0);
    } finally {
      await stub.close();
    }
  });
});
