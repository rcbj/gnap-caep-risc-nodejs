// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// What the library keeps between calls: sealed entries, HMAC slots, lifetimes at read, versions and
// compare-and-set, rotation that never keeps a grant that ended while it ran, and redaction. The
// default path needs nothing configured; every option is also shown off.

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { inspect } from 'node:util';
import { after, before, describe, it } from 'node:test';
import {
  cacheAad, EVENT, GnapClient, GnapError, PUSH_FINISH_PARAM, SessionLookupMiss, SignalsReceiver, HashedSessionIndex, MemorySessionIndex, openEntry, RandomCacheKeyProvider,
  sealEntry, slotKey, StaticCacheKeyProvider, type CacheKeyProvider, type Grant, type SessionIndex, type TrackedSession,
} from '../src/index.ts';
import { SealedMemoryCache, type StoredEntry } from '../src/cache.ts';
import { startStub, stubConfig, together, type Stub } from './concurrency-stub.ts';

/** Waits until the clock is in the next whole second, so two times compare as different seconds. */
async function nextSecond(): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 1001 - (Date.now() % 1000)));
}

function clientOf(stub: Stub, cache?: Parameters<typeof GnapClient.create>[1]): GnapClient {
  return GnapClient.create(GnapClient.resolve(stubConfig(stub), process.cwd()), cache);
}

async function signIn(stub: Stub, gnap: GnapClient, sub: string): Promise<Grant> {
  const started = await gnap.requestGrant();
  assert.ok('pending' in started);
  return (await gnap.finishRedirect(stub.finishFor(started.redirectUrl, sub), { allowedIds: [started.pending.id] })).grant;
}

/** A provider that fails on one method (or answers a promise) while `fail` names it. */
function switchable(): { provider: CacheKeyProvider; fail: 'byId' | 'indexKey' | 'current' | 'promise' | 'all' | undefined } {
  const real = new RandomCacheKeyProvider();
  const state: { provider: CacheKeyProvider; fail: 'byId' | 'indexKey' | 'current' | 'promise' | 'all' | undefined } = {
    fail: undefined,
    provider: {
      current: () => {
        if (state.fail === 'current' || state.fail === 'all') throw new Error('KMS outage, region x, key arn:secret');
        return real.current();
      },
      byId: (kid: string) => {
        if (state.fail === 'byId' || state.fail === 'all') throw new Error('KMS outage, region x, key arn:secret');
        if (state.fail === 'promise') return Promise.reject(new Error('KMS outage')) as never;
        return real.byId(kid);
      },
      indexKey: () => {
        if (state.fail === 'indexKey' || state.fail === 'all') throw new Error('KMS outage, region x, key arn:secret');
        return real.indexKey();
      },
    },
  };
  return state;
}

function noSecretIn(text: string, secrets: string[]): void {
  for (const secret of secrets) assert.ok(!text.includes(secret), `${JSON.stringify(text.slice(0, 200))} carries a secret`);
}

describe('token cache: the envelope', () => {
  it('seals with AES-256-GCM under the current key and opens by the entry\'s kid', () => {
    const provider = new RandomCacheKeyProvider();
    const env = sealEntry(provider, 'ns', 'slot', Buffer.from('secret-value'));
    assert.equal(env.v, 1);
    assert.equal(Buffer.from(env.nonce, 'base64url').length, 12);
    assert.equal(Buffer.from(env.ct, 'base64url').length, 'secret-value'.length + 16);
    assert.equal(openEntry(provider, 'ns', 'slot', env)?.toString(), 'secret-value');
    const again = sealEntry(provider, 'ns', 'slot', Buffer.from('secret-value'));
    assert.notEqual(again.nonce, env.nonce, 'a fresh nonce per write');
  });

  it('binds the namespace, the slot and the kid: moved or altered, an entry does not open', () => {
    const provider = new RandomCacheKeyProvider();
    const env = sealEntry(provider, 'ns', 'slot', Buffer.from('v'));
    assert.equal(openEntry(provider, 'other', 'slot', env), undefined);
    assert.equal(openEntry(provider, 'ns', 'slot-2', env), undefined);
    assert.equal(openEntry(provider, 'ns', 'slot', { ...env, kid: 'nope' }), undefined);
    const ct = Buffer.from(env.ct, 'base64url');
    ct[0] = ct[0]! ^ 1;
    assert.equal(openEntry(provider, 'ns', 'slot', { ...env, ct: ct.toString('base64url') }), undefined);
    assert.equal(openEntry(provider, 'ns', 'slot', 'legacy plaintext'), undefined);
    assert.equal(openEntry(new RandomCacheKeyProvider(), 'ns', 'slot', env), undefined, 'another process\'s key');
  });

  it('builds the AAD from length-prefixed parts', () => {
    const aad = cacheAad('ns', 'sl', 'k');
    const expected = Buffer.concat(['iya-token-cache/v1', 'ns', 'sl', 'k'].map((part) => {
      const length = Buffer.alloc(4);
      length.writeUInt32BE(Buffer.byteLength(part));
      return Buffer.concat([length, Buffer.from(part)]);
    }));
    assert.deepEqual(aad, expected);
  });

  it('a static provider rotates: writes with the current key, reads older entries by kid', () => {
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const index = randomBytes(32);
    const old = new StaticCacheKeyProvider({ k1 }, 'k1', index);
    const env = sealEntry(old, 'ns', 's', Buffer.from('x'));
    const rotated = new StaticCacheKeyProvider({ k1, k2: k2.toString('base64url') }, 'k2', index);
    assert.equal(openEntry(rotated, 'ns', 's', env)?.toString(), 'x');
    assert.equal(sealEntry(rotated, 'ns', 's', Buffer.from('y')).kid, 'k2');
    assert.equal(slotKey(old, 'id'), slotKey(rotated, 'id'), 'the index key names the same slots');
    assert.throws(() => new StaticCacheKeyProvider({ k1: randomBytes(16) }, 'k1', index), /32 bytes/);
    assert.throws(() => new StaticCacheKeyProvider({ k1 }, 'k9', index), /no cache key/);
  });

  it('names slots by HMAC-SHA-256 with a provider and SHA-256 without one, never by the id', () => {
    const provider = new RandomCacheKeyProvider();
    const slot = slotKey(provider, 'session-1');
    assert.match(slot, /^[A-Za-z0-9_-]{43}$/);
    assert.notEqual(slot, slotKey(new RandomCacheKeyProvider(), 'session-1'));
    assert.equal(slotKey(undefined, 'abc'), 'ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0');
  });

  it('never prints a key provider\'s keys', () => {
    const key = randomBytes(32);
    const provider = new StaticCacheKeyProvider({ k1: key }, 'k1', key);
    const random = new RandomCacheKeyProvider();
    for (const one of [provider, random]) {
      const shown = [inspect(one, { showHidden: true, depth: 9 }), String(one), JSON.stringify(one), `${one}`];
      for (const text of shown) {
        assert.match(text, /redacted/);
        noSecretIn(text, [key.toString('hex'), key.toString('base64'), key.toString('base64url')]);
      }
    }
    random.destroy();
    assert.equal(openEntry(random, 'ns', 's', sealEntry(new RandomCacheKeyProvider(), 'ns', 's', Buffer.from('x'))), undefined);
  });
});

describe('token cache: the sealed memory store', () => {
  it('holds only envelopes and slots: no id and no value in the backing map', () => {
    const backing = new Map<string, StoredEntry>();
    const cache = new SealedMemoryCache<{ token: string }>({ namespace: 't', max: 10, backing });
    cache.set('session-raw-id', { token: 'tok-SECRET' });
    const dump = inspect(backing, { depth: 9 }) + JSON.stringify([...backing]);
    noSecretIn(dump, ['session-raw-id', 'tok-SECRET']);
    assert.equal(cache.get('session-raw-id')?.value.token, 'tok-SECRET');
  });

  it('binds an entry\'s grantedAt and tags into its seal: a store writer who changes either leaves an entry that does not open', () => {
    const backing = new Map<string, StoredEntry>();
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10, idleTimeout: 0, absoluteLifetime: 0, backing });
    cache.set('granted', 'G', undefined, ['person-tag'], 1_000_000);
    cache.set('tagged', 'T', undefined, ['person-tag', 'other-tag'], 1_000_000);
    cache.set('untouched', 'U', undefined, ['person-tag'], 1_000_000);
    const slots = [...backing.keys()];
    assert.equal(slots.length, 3);
    const [granted, tagged] = slots as [string, string, string];
    backing.set(granted, { ...backing.get(granted)!, grantedAt: 9_000_000 });
    backing.set(tagged, { ...backing.get(tagged)!, tags: ['other-tag'] });
    assert.equal(cache.get('granted'), undefined, 'a changed grantedAt: does not open');
    assert.equal(cache.get('tagged'), undefined, 'changed tags: does not open');
    assert.equal(cache.get('untouched')?.value, 'U');
  });

  it('keeps its own copy of an entry\'s tags: a caller that changes its array afterwards changes neither the entry nor its seal', () => {
    const backing = new Map<string, StoredEntry>();
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10, idleTimeout: 0, absoluteLifetime: 0, backing });
    const tags = ['person-tag'];
    cache.set('kept', 'K', undefined, tags, 1_000_000);
    tags.push('added-later');
    tags[0] = 'changed';
    assert.equal(cache.get('kept')?.value, 'K', 'still opens');
    assert.deepEqual([...backing.values()][0]!.tags, ['person-tag']);
    assert.equal(cache.deleteTagged('person-tag'), 1);
  });

  it('checks the idle timeout and the absolute lifetime at read, and 0 turns either off', () => {
    let now = 1_000_000;
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10, idleTimeout: 100_000, absoluteLifetime: 1_000_000, now: () => now });
    cache.set('a', 'A');
    now += 70_000;
    assert.equal(cache.get('a')?.value, 'A', 'read, and lastUsedAt written back');
    now += 80_000;
    assert.equal(cache.get('a')?.value, 'A', '150 s after the write, 80 s after the last use');
    now += 101_000;
    assert.equal(cache.get('a'), undefined, 'idle');
    assert.equal(cache.size, 0, 'deleted at the read');
    const lasting = new SealedMemoryCache<string>({ namespace: 't', max: 10, idleTimeout: 0, absoluteLifetime: 100_000, now: () => now });
    lasting.set('b', 'B');
    now += 99_000;
    assert.equal(lasting.get('b')?.value, 'B', 'idle off');
    now += 1_000;
    assert.equal(lasting.get('b'), undefined, 'absolute');
    const forever = new SealedMemoryCache<string>({ namespace: 't', max: 10, idleTimeout: 0, absoluteLifetime: 0, now: () => now });
    forever.set('c', 'C');
    now += 10 ** 10;
    assert.equal(forever.get('c')?.value, 'C', 'both off');
  });

  it('writes lastUsedAt back at most once a minute', () => {
    let now = 0;
    const backing = new Map<string, StoredEntry>();
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10, backing, now: () => now });
    cache.set('a', 'A');
    const slot = cache.slot('a');
    now = 30_000;
    cache.get('a');
    assert.equal(backing.get(slot)!.lastUsedAt, 0);
    now = 61_000;
    cache.get('a');
    assert.equal(backing.get(slot)!.lastUsedAt, 61_000);
    assert.equal(backing.get(slot)!.version, 1, 'a touch is not a new version');
  });

  it('two stores over one map with no provider share the map\'s key, and read each other\'s entries', () => {
    const backing = new Map<string, StoredEntry>();
    const writer = new SealedMemoryCache<string>({ namespace: 't', max: 10, backing });
    writer.set('a', 'A');
    const reader = new SealedMemoryCache<string>({ namespace: 't', max: 10, backing });
    assert.equal(reader.get('a')?.value, 'A');
    const elsewhere = new SealedMemoryCache<string>({ namespace: 't', max: 10 });
    assert.equal(elsewhere.get('a'), undefined, 'another map has its own key');
  });

  it('deletes an entry only when it does not authenticate or is not an envelope', () => {
    const backing = new Map<string, StoredEntry>();
    const writer = new SealedMemoryCache<string>({ namespace: 't', max: 10, backing });
    writer.set('a', 'A');
    const slot = writer.slot('a');
    const good = backing.get(slot)!;
    const ct = Buffer.from(good.envelope.ct, 'base64url');
    ct[0] = ct[0]! ^ 1;
    backing.set(slot, { ...good, envelope: { ...good.envelope, ct: ct.toString('base64url') } });
    assert.equal(writer.get('a'), undefined);
    assert.equal(backing.size, 0, 'a tag failure deletes');
    writer.set('b', 'B');
    const slotB = writer.slot('b');
    backing.set(slotB, { ...backing.get(slotB)!, envelope: { v: 1, kid: 'x', nonce: '', ct: '' } });
    assert.equal(writer.get('b'), undefined);
    assert.equal(backing.size, 0, 'a malformed envelope deletes');
  });

  it('a failing key provider throws cache_key_unavailable, deletes nothing, and the entry is found after recovery', () => {
    const toggle = switchable();
    const backing = new Map<string, StoredEntry>();
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10, backing, cacheKeyProvider: toggle.provider });
    cache.set('a', 'A');
    for (const failing of ['byId', 'indexKey', 'current', 'promise'] as const) {
      toggle.fail = failing;
      const err = (() => {
        try {
          if (failing === 'current') cache.set('b', 'B');
          else cache.get('a');
        } catch (caught) {
          return caught;
        }
        return undefined;
      })();
      assert.ok(err instanceof GnapError, failing);
      assert.equal(err.code, 'cache_key_unavailable');
      assert.equal(err.message, 'the cache key provider is unavailable', 'no provider detail');
      assert.ok(!String(err.stack).includes('KMS'), 'no provider detail in the stack text');
      assert.equal(backing.size, 1, `${failing}: nothing deleted, nothing written`);
      toggle.fail = undefined;
      assert.equal(cache.get('a')?.value, 'A', `${failing}: found again after recovery`);
    }
  });

  it('the session index throws cache_key_unavailable on a failing provider and keeps its rows', () => {
    const toggle = switchable();
    const index = new MemorySessionIndex({ cacheKeyProvider: toggle.provider });
    index.add({ localId: 'L1', person: 'p1' });
    for (const failing of ['byId', 'indexKey', 'current'] as const) {
      toggle.fail = failing;
      assert.throws(() => (failing === 'current' ? index.add({ localId: 'L2', person: 'p2' }) : index.byPerson('p1')),
        (err: unknown) => err instanceof GnapError && err.code === 'cache_key_unavailable');
      toggle.fail = undefined;
      assert.deepEqual(index.byPerson('p1'), ['L1']);
      assert.equal(index.size, 1);
    }
  });

  it('keeps an entry under a key id this store does not know: another process may know it', () => {
    const index = randomBytes(32);
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const backing = new Map<string, StoredEntry>();
    const a = new SealedMemoryCache<string>({ namespace: 't', max: 10, backing, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', index) });
    const b = new SealedMemoryCache<string>({ namespace: 't', max: 10, backing, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', index) });
    a.set('s', 'written with k2');
    assert.equal(b.get('s'), undefined, 'B misses');
    assert.equal(backing.size, 1, 'the entry survives');
    assert.equal(a.get('s')?.value, 'written with k2', 'A still reads it');
  });

  it('a version read before a delete does not match the entry created after it', () => {
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10 });
    cache.set('s', 'old tokens');
    const read = cache.get('s')!;
    cache.delete('s');
    cache.set('s', 'new sign-in');
    assert.equal(cache.compareAndSet('s', read.version, 'restored old tokens'), false);
    assert.equal(cache.get('s')?.value, 'new sign-in', 'the new entry is untouched');
    const backing = new Map<string, StoredEntry>();
    const one = new SealedMemoryCache<string>({ namespace: 't', max: 10, backing });
    one.set('x', 'v');
    const generation = backing.get(one.slot('x'))!.generation;
    one.delete('x');
    one.set('x', 'v');
    assert.notEqual(backing.get(one.slot('x'))!.generation, generation);
    assert.equal(backing.get(one.slot('x'))!.version, 1);
  });

  it('evicts by the size bound without opening any entry', () => {
    const real = new RandomCacheKeyProvider();
    let opened = 0;
    const counting = { current: () => real.current(), indexKey: () => real.indexKey(), byId: (kid: string) => { opened += 1; return real.byId(kid); } };
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 100, cacheKeyProvider: counting });
    for (let i = 0; i < 1000; i += 1) cache.set(`id-${i}`, `v${i}`, i % 2 ? Date.now() - 1 : undefined);
    assert.equal(cache.size, 100);
    assert.equal(cache.deleteCreatedBefore(Date.now() + 1), 100);
    assert.equal(opened, 0);
    const index = new MemorySessionIndex({ max: 50, cacheKeyProvider: counting });
    for (let i = 0; i < 500; i += 1) index.add({ localId: `L${i}`, person: `p${i}`, expiresAt: new Date(Date.now() + 60_000) });
    assert.equal(index.size, 50);
    assert.equal(opened, 0);
    assert.deepEqual(index.byPerson('p499'), ['L499']);
    assert.deepEqual(index.byPerson('p0'), [], 'the oldest went first');
  });

  it('compare-and-set writes over the version read only, and never over a deleted slot', () => {
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10 });
    assert.equal(cache.compareAndSet('a', undefined, 'v1'), true);
    assert.equal(cache.compareAndSet('a', undefined, 'again'), false);
    const read = cache.get('a')!;
    assert.equal(cache.compareAndSet('a', read.version, 'v2'), true);
    assert.equal(cache.compareAndSet('a', read.version, 'stale'), false);
    assert.equal(cache.get('a')?.value, 'v2');
    const now = cache.get('a')!;
    cache.delete('a');
    assert.equal(cache.compareAndSet('a', now.version, 'resurrected'), false);
    assert.equal(cache.get('a'), undefined);
  });

  it('two stores over one backing map: 32 writers per round race by compare-and-set, one wins each round', async () => {
    const provider = new RandomCacheKeyProvider();
    const backing = new Map<string, StoredEntry>();
    const one = new SealedMemoryCache<number>({ namespace: 't', max: 100, backing, cacheKeyProvider: provider });
    const two = new SealedMemoryCache<number>({ namespace: 't', max: 100, backing, cacheKeyProvider: provider });
    one.set('k', 0);
    for (let round = 0; round < 50; round += 1) {
      const results = await together(32, async (i) => {
        const store = i % 2 ? one : two;
        const read = store.get('k')!;
        await new Promise((resolve) => setImmediate(resolve));
        return store.compareAndSet('k', read.version, read.value + 1);
      });
      assert.equal(results.filter((r) => r.status === 'fulfilled' && r.value).length, 1, `round ${round}`);
    }
    assert.equal(two.get('k')?.value, 50);
  });

  it('keeps its bound at the insert: what has ended first, even when it is not the oldest, then the oldest', () => {
    let now = 0;
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 3, idleTimeout: 0, absoluteLifetime: 0, now: () => now });
    cache.set('b', 'B');
    cache.set('a', 'A', 5);
    cache.set('c', 'C');
    now = 10;
    cache.set('d', 'D');
    assert.equal(cache.size, 3);
    assert.equal(cache.get('b')?.value, 'B', 'the oldest is live, and stays');
    assert.equal(cache.get('a'), undefined, 'the expired one went');
    cache.set('e', 'E');
    assert.equal(cache.get('b'), undefined, 'then the oldest');
    assert.equal(cache.get('e')?.value, 'E');
    // The idle timeout is metadata too: an entry left unread ends before an older one that was read.
    let clock = 0;
    const idle = new SealedMemoryCache<string>({ namespace: 't', max: 2, idleTimeout: 200_000, absoluteLifetime: 0, now: () => clock });
    idle.set('old', 'O');
    clock = 100_000;
    idle.set('unread', 'U');
    clock = 150_000;
    assert.equal(idle.get('old')?.value, 'O');
    clock = 310_000;
    idle.set('new', 'N');
    assert.equal(idle.size, 2);
    assert.equal(idle.get('old')?.value, 'O', 'read since, so still live');
    assert.equal(idle.get('new')?.value, 'N');
  });

  it('opens only a canonical base64url envelope: padding, other alphabets and whitespace are malformed', () => {
    const provider = new RandomCacheKeyProvider();
    const env = sealEntry(provider, 'ns', 'slot', Buffer.from('value'));
    assert.equal(openEntry(provider, 'ns', 'slot', env)?.toString(), 'value');
    const respelled = [
      { ...env, ct: `${env.ct}=` },
      { ...env, ct: `${env.ct}==` },
      { ...env, nonce: `${env.nonce}=` },
      { ...env, ct: `${env.ct.slice(0, 4)} ${env.ct.slice(4)}` },
      { ...env, ct: `${env.ct.slice(0, 4)}\n${env.ct.slice(4)}` },
      { ...env, ct: Buffer.from(env.ct, 'base64url').toString('base64') + '=' },
      { ...env, ct: `${env.ct}!` },
    ];
    for (const bad of respelled) {
      assert.notEqual(bad.ct + bad.nonce, env.ct + env.nonce);
      assert.equal(openEntry(provider, 'ns', 'slot', bad), undefined, JSON.stringify(bad));
    }
    // A stored entry spelled any other way is malformed, and deleted at the read.
    const backing = new Map<string, StoredEntry>();
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10, backing, cacheKeyProvider: provider });
    cache.set('x', 'v');
    const slot = cache.slot('x');
    const good = backing.get(slot)!;
    backing.set(slot, { ...good, envelope: { ...good.envelope, ct: `${good.envelope.ct}=` } });
    assert.equal(cache.get('x'), undefined);
    assert.equal(backing.has(slot), false);
  });
});

describe('token cache: the session index', () => {
  const s = (localId: string, person: string, sid?: string): TrackedSession => ({
    localId, person, email: `${person.toUpperCase()}@Example.com`, emailVerified: true, ...(sid ? { idpSession: sid } : {}),
  });

  it('keys no row by what it names, and finds by subject, email and provider session', () => {
    const index = new MemorySessionIndex();
    index.add(s('local-AAA', 'alice', 'idp-1'));
    index.add(s('local-BBB', 'alice', 'idp-2'));
    index.add(s('local-CCC', 'bob'));
    assert.deepEqual(index.byPerson('alice').sort(), ['local-AAA', 'local-BBB']);
    assert.deepEqual(index.byEmail('alice@example.com').sort(), ['local-AAA', 'local-BBB']);
    assert.deepEqual(index.byIdpSession('idp-2'), ['local-BBB']);
    assert.deepEqual(index.byPerson('bob'), ['local-CCC']);
    index.remove('local-AAA');
    assert.deepEqual(index.byPerson('alice'), ['local-BBB']);
    assert.deepEqual(index.byIdpSession('idp-1'), []);
    noSecretIn(inspect(index, { showHidden: true, depth: 9 }), ['local-', 'alice', 'idp-']);
  });

  it('re-adding a session replaces its old subject links', () => {
    const index = new MemorySessionIndex(10);
    index.add(s('L', 'alice', 'idp-1'));
    index.add(s('L', 'bob', 'idp-9'));
    assert.deepEqual(index.byPerson('alice'), []);
    assert.deepEqual(index.byIdpSession('idp-1'), []);
    assert.deepEqual(index.byPerson('bob'), ['L']);
    assert.equal(index.size, 1);
  });

  it('forgets an expired session at the lookup, and bounds the rows', () => {
    const index = new MemorySessionIndex({ max: 2 });
    index.add({ ...s('old', 'alice'), expiresAt: new Date(Date.now() - 1) });
    index.add(s('a', 'bob'));
    index.add(s('b', 'carol'));
    assert.equal(index.size, 2);
    assert.deepEqual(index.byPerson('alice'), []);
    assert.deepEqual(index.byPerson('bob'), ['a']);
  });

  it('at its bound drops a row past its expiry before a live one, even when the expired row is not the oldest', () => {
    const index = new MemorySessionIndex({ max: 2 });
    index.add(s('live-oldest', 'alice'));
    index.add({ ...s('expired', 'bob'), expiresAt: new Date(Date.now() - 1) });
    index.add(s('newest', 'carol'));
    assert.equal(index.size, 2);
    assert.deepEqual(index.byPerson('alice'), ['live-oldest'], 'the live row is kept');
    assert.deepEqual(index.byPerson('carol'), ['newest']);
  });

  it('names a live row it had to drop at its bound to its eviction listeners, and only then opens it', () => {
    const index = new MemorySessionIndex({ max: 2 });
    const evicted: Array<string | undefined> = [];
    const stop = index.onEvict((id) => { evicted.push(id); });
    index.add(s('L1', 'alice'));
    index.add(s('L2', 'bob'));
    index.add(s('L3', 'carol'));
    assert.deepEqual(evicted, ['L1']);
    stop();
    index.add(s('L4', 'dan'));
    assert.deepEqual(evicted, ['L1']);
  });

  it('seals a row before it drops the old one or evicts anything, so a failing key provider changes nothing', () => {
    const toggle = switchable();
    const index = new MemorySessionIndex({ max: 1, cacheKeyProvider: toggle.provider });
    index.add(s('L', 'alice'));
    toggle.fail = 'current';
    assert.throws(() => index.add(s('L', 'bob')), (err: unknown) => err instanceof GnapError && err.code === 'cache_key_unavailable');
    assert.throws(() => index.add(s('M', 'carol')), (err: unknown) => err instanceof GnapError && err.code === 'cache_key_unavailable');
    toggle.fail = undefined;
    assert.equal(index.size, 1);
    assert.deepEqual(index.byPerson('alice'), ['L'], 'the old row of L is still there, and nothing was evicted');
  });

  it('reports a row it cannot read rather than answering fewer sessions; the process with the key finds it', () => {
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const indexKey = randomBytes(32);
    const a = new MemorySessionIndex({ cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', indexKey) });
    const b = new MemorySessionIndex({ sharedWith: a, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', indexKey) });
    b.add(s('under-k1', 'alice'));
    a.add(s('under-k2', 'alice', 'idp-2'));
    assert.throws(() => b.byPerson('alice'), (err: unknown) => err instanceof SessionLookupMiss && err.code === 'cache_key_unavailable' && err.found.join() === 'under-k1', 'the rows that open are still handed back');
    for (const lookup of [() => b.byEmail('alice@example.com'), () => b.byIdpSession('idp-2')]) {
      assert.throws(lookup, (err: unknown) => err instanceof GnapError && err.code === 'cache_key_unavailable');
    }
    assert.equal(a.size, 2, 'nothing was dropped');
    assert.deepEqual(a.byPerson('alice').sort(), ['under-k1', 'under-k2']);
    assert.deepEqual(b.byPerson('bob'), [], 'a lookup with no rows is no rows');
  });

  it('hands an application index HMAC slots, not subjects, emails or provider sessions', async () => {
    const seen: TrackedSession[] = [];
    const inner = new MemorySessionIndex();
    const spy: SessionIndex = {
      add: (one) => { seen.push(one); return inner.add(one); },
      remove: (id) => inner.remove(id),
      byPerson: (p) => inner.byPerson(p),
      byEmail: (e) => inner.byEmail(e),
      byIdpSession: (i) => inner.byIdpSession(i),
    };
    const hashed = new HashedSessionIndex(spy, new RandomCacheKeyProvider());
    await hashed.add(s('L1', 'alice', 'idp-1'));
    noSecretIn(JSON.stringify(seen), ['alice', 'idp-1', 'example']);
    assert.equal(seen[0]!.localId, 'L1', 'the local id is handed back to end the session');
    assert.deepEqual(await hashed.byPerson('alice'), ['L1']);
    assert.deepEqual(await hashed.byEmail('ALICE@example.COM'), ['L1']);
    assert.deepEqual(await hashed.byIdpSession('idp-1'), ['L1']);
  });
});

describe('token cache: the client', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startStub({ rotateMs: 40, idTokenAudience: 'concurrency-app' }); });
  after(async () => { await stub.close(); });

  it('works with nothing configured, and with a static key provider and lifetimes', async () => {
    const plain = clientOf(stub);
    assert.match((await signIn(stub, plain, 'default-path')).accessToken, /^user-default-path-/);
    const key = randomBytes(32);
    const configured = clientOf(stub, {
      cacheKeyProvider: new StaticCacheKeyProvider({ k: key }, 'k', key), idleTimeout: 60_000, absoluteLifetime: 120_000,
    });
    const grant = await signIn(stub, configured, 'configured');
    const rotated = await configured.ensureFresh({ ...grant, expiresAt: Date.now() + 1000 });
    assert.notEqual(rotated.accessToken, grant.accessToken);
  });

  it('never prints a token: grants, their handles, and errors with a continuation', async () => {
    const gnap = clientOf(stub);
    const grant = await signIn(stub, gnap, 'redact-me');
    const secrets = [grant.accessToken, grant.manage!.accessToken, grant.continue!.accessToken];
    for (const text of [inspect(grant, { depth: 9 }), String(grant), `${grant}`, inspect({ grant }, { depth: 9 }),
      inspect(grant.manage), String(grant.continue)]) {
      noSecretIn(text, secrets);
    }
    assert.equal(JSON.parse(JSON.stringify(grant)).accessToken, grant.accessToken, 'JSON keeps tokens for the application\'s own store');
    const started = await gnap.requestGrant();
    assert.ok('pending' in started);
    noSecretIn(inspect(started, { depth: 9 }), [started.pending.continue.accessToken]);
    const err = new GnapError('protocol', 'too fast', { gnapError: 'too_fast', continuation: { uri: 'https://x/c', accessToken: 'cont-SECRET' } });
    noSecretIn(inspect(err, { depth: 9 }) + String(err) + JSON.stringify(err) + err.stack, ['cont-SECRET']);
    assert.equal(err.continuation?.accessToken, 'cont-SECRET', 'still readable by code');
    noSecretIn(inspect(gnap, { depth: 9, showHidden: true }), secrets);
  });

  it('names a pending grant by a random value of its own, and hands the interaction nonce to nobody', async () => {
    const gnap = clientOf(stub);
    for (let round = 0; round < 20; round += 1) {
      const started = await gnap.requestGrant({ context: { round } });
      assert.ok('pending' in started);
      const nonce = stub.nonceFor(started.redirectUrl)!;
      assert.ok(nonce, 'the stub saw the nonce');
      const { pending } = started;
      assert.notEqual(pending.id, nonce);
      assert.equal(Buffer.from(pending.id, 'base64url').length, 32);
      assert.equal(pending.clientNonce, undefined);
      assert.ok(!Object.values(pending).some((value) => value === nonce), 'no public field');
      const shown = [
        JSON.stringify(pending), JSON.stringify(started), String(pending), `${pending}`,
        inspect(pending, { depth: 9, showHidden: true }), inspect(started, { depth: 9, showHidden: true }),
        inspect(gnap, { depth: 9, showHidden: true }), String(gnap), JSON.stringify(Object.keys(gnap)),
      ];
      for (const text of shown) noSecretIn(text, [nonce]);
      const done = await gnap.finishRedirect(stub.finishFor(started.redirectUrl, `id-${round}`), { allowedIds: [pending.id] });
      assert.equal(done.pendingId, pending.id);
      for (const text of [JSON.stringify(done), inspect(done, { depth: 9, showHidden: true }), String(done.grant)]) noSecretIn(text, [nonce]);
      await assert.rejects(gnap.finishRedirect(stub.finishFor(started.redirectUrl, `id-${round}`), { allowedIds: [nonce] }), /this browser|already used/);
    }
  });

  it('fails closed on a failing key provider: a finish is refused, and after recovery a replay is still refused', async () => {
    const toggle = switchable();
    const gnap = clientOf(stub, { cacheKeyProvider: toggle.provider });
    const started = await gnap.requestGrant();
    assert.ok('pending' in started);
    const query = stub.finishFor(started.redirectUrl, 'closed');
    const done = await gnap.finishRedirect(query, { allowedIds: [started.pending.id] });
    const second = await gnap.requestGrant();
    assert.ok('pending' in second);
    toggle.fail = 'all';
    await assert.rejects(gnap.finishRedirect(query, { allowedIds: [started.pending.id] }), (err: unknown) => err instanceof GnapError && err.code === 'cache_key_unavailable');
    await assert.rejects(gnap.finishRedirect(stub.finishFor(second.redirectUrl, 'held'), { allowedIds: [second.pending.id] }), (err: unknown) => err instanceof GnapError && err.code === 'cache_key_unavailable');
    const decision = await gnap.decideGrant(done.grant, { action: 'read', resourceType: 'r', resourceId: '1' });
    assert.equal(decision.isPermit(), false);
    assert.equal(decision.why, 'the cache key provider is unavailable', 'the revoked list is not skipped');
    await assert.rejects(gnap.rotate({ ...done.grant, expiresAt: Date.now() + 1000 }), (err: unknown) => err instanceof GnapError && err.code === 'cache_key_unavailable');
    toggle.fail = undefined;
    await assert.rejects(gnap.finishRedirect(query, { allowedIds: [started.pending.id] }), /already used/);
    const late = await gnap.finishRedirect(stub.finishFor(second.redirectUrl, 'held'), { allowedIds: [second.pending.id] });
    assert.match(late.grant.accessToken, /^user-held-/, 'the pending grant was kept through the outage');
  });

  it('a revocation while a rotation is in flight: the rotation is not kept and not handed back', async () => {
    for (let round = 0; round < 10; round += 1) {
      const gnap = clientOf(stub);
      const grant = await signIn(stub, gnap, `revoke-race-${round}`);
      const expiring = { ...grant, expiresAt: Date.now() + 1000 };
      const results = await together(8, async (i) => {
        if (i === 0) {
          await new Promise((resolve) => setTimeout(resolve, 5));
          gnap.rememberRevoked(grant.continue!.uri);
          return undefined;
        }
        return gnap.ensureFresh(expiring);
      });
      for (const one of results.slice(1)) {
        assert.equal(one.status, 'rejected', `round ${round}`);
        assert.match(String((one as PromiseRejectedResult).reason?.message), /ended while|revoked/);
      }
      await assert.rejects(gnap.ensureFresh(expiring), /revoked/, 'and not afterwards either');
    }
  });

  it('the receiver forgets a person\'s grants before it calls onEndSessions, so a callback that throws leaves none live', async () => {
    const gnap = clientOf(stub);
    const grant = await signIn(stub, gnap, 'callback-throws');
    const expiring = { ...grant, expiresAt: Date.now() + 1000 };
    const kept = await gnap.ensureFresh(expiring);
    assert.equal((await gnap.ensureFresh(expiring)).accessToken, kept.accessToken, 'the rotation is kept');
    let during: string | undefined;
    let rowsDuring: string[] | undefined;
    const errors: string[] = [];
    const index = new MemorySessionIndex();
    const receiver = new SignalsReceiver({
      transmitter: stub.base, headers: () => ({ authorization: 'GNAP client-1' }), client: gnap, pollIntervalMs: 60_000,
      sessionIndex: index,
      log: { info() {}, warn() {}, error: (line: string) => { errors.push(line); } },
      onEndSessions: async () => {
        // By the time the application is told, the library's own removals are done: the kept rotation and the index row.
        rowsDuring = index.byPerson('callback-throws');
        during = (await gnap.ensureFresh(expiring)).accessToken;
        throw new Error('the session store is down');
      },
    });
    await receiver.track({ localId: 'L-callback', person: 'callback-throws' });
    await receiver.start();
    const jti = stub.signal('callback-throws', EVENT.accountDisabled);
    await receiver.pollOnce();
    await receiver.pollOnce();
    receiver.stop();
    assert.ok(during, 'onEndSessions was called');
    assert.notEqual(during, kept.accessToken, 'the kept rotation was forgotten before onEndSessions ran');
    assert.deepEqual(rowsDuring, [], 'the index row was removed before onEndSessions ran');
    assert.equal(errors.length, 1, 'one log line');
    assert.match(errors[0]!, /onEndSessions threw.*still acknowledged/);
    assert.ok(!errors[0]!.includes('callback-throws') && !errors[0]!.includes(jti) && !errors[0]!.includes('store is down'), 'naming nothing');
    assert.ok(stub.acked.includes(jti) && !stub.refused.includes(jti), 'the SET is acknowledged, as before');
  });

  it('a session whose index row could not be written is not tracked, so its subject is not added to the stream', async () => {
    const receiver = new SignalsReceiver({
      transmitter: stub.base, headers: () => ({ authorization: 'GNAP client-1' }), pollIntervalMs: 60_000,
      cacheKeyProvider: new RandomCacheKeyProvider(), onEndSessions: () => undefined,
      log: { info() {}, warn() {}, error() {} },
      sessionIndex: {
        add: () => { throw new Error('store down'); }, remove() {}, byPerson: () => [], byEmail: () => [], byIdpSession: () => [],
      },
    });
    await assert.rejects(receiver.track({ localId: 'L-untracked', person: 'not-tracked' }), /store down/);
    await receiver.start();
    receiver.stop();
    assert.ok(![...stub.subjects].some((one) => one.includes('not-tracked')), 'no Add Subject for a session that was never tracked');
  });

  it('deleteTagged with a bound rounds an entry\'s time down to whole seconds, as an iat is', () => {
    let now = 7_000_000_000_500;
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10, idleTimeout: 0, absoluteLifetime: 0, now: () => now });
    cache.set('same-second', 'S', undefined, ['tag']);
    now = 7_000_000_001_000;
    cache.set('next-second', 'N', undefined, ['tag']);
    assert.equal(cache.deleteTagged('tag', 7_000_000_000_000), 1);
    assert.equal(cache.get('same-second'), undefined, 'created 500 ms into the bound\'s second: at it');
    assert.equal(cache.get('next-second')?.value, 'N');
  });

  it('deleteTagged with a bound compares the time the writer named, not when the entry was written', () => {
    let now = 7_000_000_000_000;
    const cache = new SealedMemoryCache<string>({ namespace: 't', max: 10, idleTimeout: 0, absoluteLifetime: 0, now: () => now });
    cache.set('signed-in-before', 'first', undefined, ['person'], now);
    now += 10_000;
    assert.ok(cache.compareAndSet('signed-in-before', cache.get('signed-in-before')?.version, 'rotated', undefined, ['person'], 7_000_000_000_000));
    cache.set('signed-in-after', 'A', undefined, ['person'], now);
    assert.equal(cache.deleteTagged('person', 7_000_000_005_000), 1);
    assert.equal(cache.get('signed-in-before'), undefined, 'rewritten after the bound, granted before it: removed');
    assert.equal(cache.get('signed-in-after')?.value, 'A');
  });

  it('forget() with a bound drops the kept rotation of a grant signed in before it, however late it was rotated, and keeps a later sign-in\'s', async () => {
    const gnap = clientOf(stub);
    const first = await signIn(stub, gnap, 'bound-rot');
    const notAfter = Date.now();
    await nextSecond();
    const rotated = await gnap.ensureFresh({ ...first, expiresAt: Date.now() + 1000 });
    const later = await signIn(stub, gnap, 'bound-rot');
    const laterRotated = await gnap.ensureFresh({ ...later, expiresAt: Date.now() + 1000 });
    gnap.forget({ person: 'bound-rot' }, EVENT.accountDisabled, notAfter);
    const again = await gnap.ensureFresh({ ...first, expiresAt: Date.now() + 1000 }).catch((err: Error) => err);
    assert.notEqual((again as Grant).accessToken, rotated.accessToken, 'the rotation kept for the earlier grant is not handed back');
    const rotations = stub.counts.rotate;
    const laterAgain = await gnap.ensureFresh({ ...later, expiresAt: Date.now() + 1000 });
    assert.equal(laterAgain.accessToken, laterRotated.accessToken, 'the later sign-in keeps its rotation');
    assert.equal(stub.counts.rotate, rotations);
  });

  it('forget() with a bound stops a rotation in flight of a grant signed in before it, and not one signed in after it', async () => {
    const gnap = clientOf(stub);
    const first = await signIn(stub, gnap, 'bound-flight');
    const notAfter = Date.now();
    const racing = gnap.ensureFresh({ ...first, expiresAt: Date.now() + 1000 });
    await new Promise((resolve) => setTimeout(resolve, 5));
    gnap.forget({ person: 'bound-flight' }, EVENT.accountDisabled, notAfter);
    await assert.rejects(racing, /ended while/);
    await nextSecond();
    const later = await signIn(stub, gnap, 'bound-flight');
    const laterRacing = gnap.ensureFresh({ ...later, expiresAt: Date.now() + 1000 });
    await new Promise((resolve) => setTimeout(resolve, 5));
    gnap.forget({ person: 'bound-flight' }, EVENT.accountDisabled, notAfter);
    assert.ok((await laterRacing).accessToken);
  });

  it('a bounded forget after an earlier forget still lets a later sign-in\'s rotation in flight finish, and stops an earlier grant\'s', async () => {
    const gnap = clientOf(stub);
    const earlier = await signIn(stub, gnap, 'bound-twice');
    gnap.forget({ person: 'bound-twice' }, EVENT.accountDisabled);
    const notAfter = Date.now();
    await nextSecond();
    const later = await signIn(stub, gnap, 'bound-twice');
    const earlierRacing = gnap.ensureFresh({ ...earlier, expiresAt: Date.now() + 1000 });
    const laterRacing = gnap.ensureFresh({ ...later, expiresAt: Date.now() + 1000 });
    await new Promise((resolve) => setTimeout(resolve, 5));
    gnap.forget({ person: 'bound-twice' }, EVENT.accountDisabled, notAfter);
    await assert.rejects(earlierRacing, /ended while/);
    assert.ok((await laterRacing).accessToken, 'signed in after the bound: its rotation is kept');
  });

  it('forget() keeps a bounded list of forgets per person, folding the oldest so a rotation is stopped rather than kept', async () => {
    const gnap = clientOf(stub);
    const first = await signIn(stub, gnap, 'bound-many');
    const notAfter = Date.now();
    const racing = gnap.ensureFresh({ ...first, expiresAt: Date.now() + 1000 });
    await new Promise((resolve) => setTimeout(resolve, 5));
    gnap.forget({ person: 'bound-many' }, EVENT.accountDisabled, notAfter);
    for (let i = 0; i < 20; i += 1) gnap.forget({ person: 'bound-many' }, EVENT.accountDisabled, 0);
    await assert.rejects(racing, /ended while/, 'the bound that stops it survives every fold');
  });

  it('an email is matched only when verified: forget() by an unverified email leaves the grant, by its sub ends it', async () => {
    const gnap = clientOf(stub);
    const grant = await signIn(stub, gnap, 'unverified-mail');
    assert.equal(grant.subject?.email, 'unverified-mail@example.test');
    assert.notEqual(grant.subject?.emailVerified, true);
    const racing = gnap.ensureFresh({ ...grant, expiresAt: Date.now() + 1000 });
    await new Promise((resolve) => setTimeout(resolve, 5));
    gnap.forget({ email: 'unverified-mail@example.test' }, EVENT.accountDisabled);
    assert.ok((await racing).accessToken, 'its rotation is kept');
    const second = await signIn(stub, gnap, 'unverified-mail');
    const again = gnap.ensureFresh({ ...second, expiresAt: Date.now() + 1000 });
    await new Promise((resolve) => setTimeout(resolve, 5));
    gnap.forget({ person: 'unverified-mail' }, EVENT.accountDisabled);
    await assert.rejects(again, /ended while/);
  });

  it('forget() narrows to a provider session for a session-revoked only; any other event names the person', async () => {
    for (let round = 0; round < 5; round += 1) {
      const gnap = clientOf(stub);
      const alice = await signIn(stub, gnap, `narrow-${round}`);
      const account = gnap.ensureFresh({ ...alice, expiresAt: Date.now() + 1000 });
      await new Promise((resolve) => setTimeout(resolve, 5));
      gnap.forget({ person: `narrow-${round}`, idpSession: 'another-session' }, EVENT.accountDisabled);
      await assert.rejects(account, /ended while/, 'an account event with a session in its subject still names the person');
      const later = await signIn(stub, gnap, `narrow-${round}`);
      const session = gnap.ensureFresh({ ...later, expiresAt: Date.now() + 1000 });
      await new Promise((resolve) => setTimeout(resolve, 5));
      gnap.forget({ person: `narrow-${round}`, idpSession: 'another-session' }, EVENT.sessionRevoked);
      assert.ok((await session).accessToken, 'a session-revoked of another provider session leaves this one');
    }
  });

  it('with pushFinishToken a push finish opens only the pending grant its URI names; without it the finish URI is as configured', async () => {
    const real = new RandomCacheKeyProvider();
    let opened = 0;
    const counting = { current: () => real.current(), indexKey: () => real.indexKey(), byId: (kid: string) => { opened += 1; return real.byId(kid); } };
    const push = GnapClient.create(GnapClient.resolve(stubConfig(stub, { finishMethod: 'push' }), process.cwd()), { cacheKeyProvider: counting, pushFinishToken: true });
    const started = [];
    for (let i = 0; i < 8; i += 1) {
      const one = await push.requestGrant();
      assert.ok('pending' in one);
      started.push(one);
    }
    const target = started[5]!;
    const uri = stub.finishUriFor(target.redirectUrl)!;
    const sent = new URL(uri);
    assert.equal(`${sent.origin}${sent.pathname}`, 'http://127.0.0.1:9/callback');
    const token = sent.searchParams.get(PUSH_FINISH_PARAM)!;
    assert.equal(Buffer.from(token, 'base64url').length, 32);
    assert.notEqual(new URL(stub.finishUriFor(started[4]!.redirectUrl)!).searchParams.get(PUSH_FINISH_PARAM), token);
    const body = Object.fromEntries(new URLSearchParams(stub.finishFor(target.redirectUrl, 'pushed')));
    // Another grant's token with this grant's hash finishes nothing.
    const otherUrl = `${sent.pathname}?${PUSH_FINISH_PARAM}=${new URL(stub.finishUriFor(started[2]!.redirectUrl)!).searchParams.get(PUSH_FINISH_PARAM)}`;
    await assert.rejects(push.finishPush(body, { url: otherUrl }), /matches no grant/);
    await assert.rejects(push.finishPush(body, { url: `${sent.pathname}?${PUSH_FINISH_PARAM}=nope` }), /matches no grant/);
    opened = 0;
    const done = await push.finishPush(body, { url: `${sent.pathname}${sent.search}` });
    assert.equal(done.pendingId, target.pending.id);
    assert.ok(opened <= 2, `a finish opened ${opened} entries`);
    // A finish that carries no token is refused, with or without a URL: it would have to open every pending grant.
    const tokenless = Object.fromEntries(new URLSearchParams(stub.finishFor(started[1]!.redirectUrl, 'scanned')));
    await assert.rejects(push.finishPush(tokenless), /needs the request URL/);
    await assert.rejects(push.finishPush(tokenless, { url: sent.pathname }), /needs the request URL/);
    const own = new URL(stub.finishUriFor(started[1]!.redirectUrl)!);
    assert.equal((await push.finishPush(tokenless, { url: `${own.pathname}${own.search}` })).pendingId, started[1]!.pending.id);
    // Off, a push finish checks the hash against every pending grant, and needs no URL.
    const scanning = GnapClient.create(GnapClient.resolve(stubConfig(stub, { finishMethod: 'push' }), process.cwd()));
    const scanned = await scanning.requestGrant();
    assert.ok('pending' in scanned);
    const scannedBody = Object.fromEntries(new URLSearchParams(stub.finishFor(scanned.redirectUrl, 'scan')));
    assert.equal((await scanning.finishPush(scannedBody)).pendingId, scanned.pending.id);
    // Off by default: the configured URI goes out as it is.
    const plain = GnapClient.create(GnapClient.resolve(stubConfig(stub, { finishMethod: 'push' }), process.cwd()));
    const one = await plain.requestGrant();
    assert.ok('pending' in one);
    assert.equal(stub.finishUriFor(one.redirectUrl), 'http://127.0.0.1:9/callback');
  });

  it('forget() drops a person\'s kept rotations, and one in flight is not kept; another person is untouched', async () => {
    for (let round = 0; round < 10; round += 1) {
      const gnap = clientOf(stub);
      const alice = await signIn(stub, gnap, `alice-${round}`);
      const bob = await signIn(stub, gnap, `bob-${round}`);
      const bobNext = await gnap.ensureFresh({ ...bob, expiresAt: Date.now() + 1000 });
      const expiring = { ...alice, expiresAt: Date.now() + 1000 };
      const racing = gnap.ensureFresh(expiring);
      await new Promise((resolve) => setTimeout(resolve, 5));
      gnap.forget({ person: `alice-${round}` });
      await assert.rejects(racing, /ended while/);
      const before = stub.counts.rotate;
      const again = await gnap.ensureFresh({ ...bob, expiresAt: Date.now() + 1000 });
      assert.equal(again.accessToken, bobNext.accessToken, 'bob\'s kept rotation is still handed back');
      assert.equal(stub.counts.rotate, before);
      // A later sign-in of the same person rotates normally.
      const later = await signIn(stub, gnap, `alice-${round}`);
      assert.ok((await gnap.ensureFresh({ ...later, expiresAt: Date.now() + 1000 })).accessToken);
    }
  });
});
