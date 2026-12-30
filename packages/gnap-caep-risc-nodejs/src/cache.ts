// What this library keeps between calls, and how it keeps it: the pending grants and their
// continuation tokens, the rotations it has done (access and management tokens), the interaction
// hashes already used, the continuation URIs it revoked, and the Shared Signals session index.
//
// Every entry is sealed: AES-256-GCM (node:crypto), a fresh 12-byte nonce per write, the 16-byte tag
// appended to the ciphertext, and additional authenticated data that binds the entry to its store
// namespace, its slot and its key id. Every slot is an HMAC-SHA-256 of what names it, so no session
// id, subject, email, provider session id or token is ever a map key. The default key is 32 random
// bytes made when the store is built and held only in this process's memory; nothing has to be
// configured for it. An entry that does not authenticate, or is not an envelope, is deleted and
// reported as absent. One under a key id this process does not hold is kept and reported as a miss,
// and a key provider that fails raises a cache_key_unavailable GnapError; neither deletes anything.
//
// JavaScript cannot reliably wipe memory: strings are immutable and the collector copies. A key
// Buffer this module owns is zero-filled by destroy() as a best effort, and that is all it claims.

import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import { GnapError } from './errors.ts';

const AAD_LABEL = 'iya-token-cache/v1';
/** The label of an entry sealed with metadata bound into it (envelope `v: 2`). */
const AAD_LABEL_BOUND = 'iya-token-cache/v2';
const REDACTED = '[redacted]';
const INSPECT = Symbol.for('nodejs.util.inspect.custom');

/**
 * A sealed entry. Every member is base64url, except the version: `1` binds the namespace, slot and
 * key id; `2` binds the metadata the writer named as well.
 */
export interface CacheEnvelope {
  v: 1 | 2;
  kid: string;
  nonce: string;
  ct: string;
}

/** The key entries are sealed with now, and the id they carry. */
export interface CacheKey {
  kid: string;
  key: Uint8Array;
}

/**
 * Where cache keys come from. Writes use `current()`; a read opens an entry with `byId(entry.kid)`,
 * so after a rotation older entries stay readable until they expire. `indexKey()` is the HMAC key
 * for slot names and must stay the same for as long as the entries it names are wanted.
 */
export interface CacheKeyProvider {
  current(): CacheKey;
  byId(kid: string): Uint8Array | undefined;
  indexKey(): Uint8Array;
}

function redactOn(target: object, name: string): void {
  const text = `${name} ${REDACTED}`;
  Object.defineProperty(target, 'toString', { value: () => text, enumerable: false, configurable: true });
  Object.defineProperty(target, 'toJSON', { value: () => text, enumerable: false, configurable: true });
  Object.defineProperty(target, INSPECT, { value: () => text, enumerable: false, configurable: true });
}

/**
 * The default: one random 32-byte key and one random 32-byte index key, made when it is built and
 * never exported, logged or serialised. Every process (and every store built without a provider) has
 * its own, so nothing it sealed outlives the process.
 */
export class RandomCacheKeyProvider implements CacheKeyProvider {
  readonly #kid = `r-${randomBytes(6).toString('base64url')}`;
  readonly #key = randomBytes(32);
  readonly #index = randomBytes(32);

  constructor() {
    redactOn(this, 'RandomCacheKeyProvider');
  }

  current(): CacheKey {
    return { kid: this.#kid, key: this.#key };
  }

  byId(kid: string): Uint8Array | undefined {
    return kid === this.#kid ? this.#key : undefined;
  }

  indexKey(): Uint8Array {
    return this.#index;
  }

  /** Zero-fills both keys (best effort). Nothing sealed under them opens afterwards. */
  destroy(): void {
    this.#key.fill(0);
    this.#index.fill(0);
  }
}

function keyBytes(value: Uint8Array | string, what: string): Buffer {
  const bytes = typeof value === 'string' ? Buffer.from(value, 'base64url') : Buffer.from(value);
  if (bytes.length !== 32) throw new TypeError(`${what} must be 32 bytes`);
  return bytes;
}

/**
 * Keys an application supplies: from its configuration, or unwrapped once at start by a KMS. `keys`
 * maps a key id to 32 bytes (a Uint8Array or base64url); `currentKid` names the one that writes.
 */
export class StaticCacheKeyProvider implements CacheKeyProvider {
  readonly #keys = new Map<string, Buffer>();
  readonly #current: string;
  readonly #index: Buffer;

  constructor(keys: Record<string, Uint8Array | string>, currentKid: string, indexKey: Uint8Array | string) {
    for (const [kid, key] of Object.entries(keys)) this.#keys.set(kid, keyBytes(key, `cache key ${kid}`));
    if (!this.#keys.has(currentKid)) throw new TypeError(`no cache key has the id ${currentKid}`);
    this.#current = currentKid;
    this.#index = keyBytes(indexKey, 'the index key');
    redactOn(this, 'StaticCacheKeyProvider');
  }

  current(): CacheKey {
    return { kid: this.#current, key: this.#keys.get(this.#current)! };
  }

  byId(kid: string): Uint8Array | undefined {
    return this.#keys.get(kid);
  }

  indexKey(): Uint8Array {
    return this.#index;
  }

  /** Zero-fills the copies this provider holds (best effort). */
  destroy(): void {
    for (const key of this.#keys.values()) key.fill(0);
    this.#index.fill(0);
  }
}

/**
 * Calls the key provider. A provider that throws, or answers a promise (these stores are synchronous),
 * is reported as a `cache_key_unavailable` {@link GnapError} whose message says nothing about the
 * provider. The caller deletes nothing and accepts nothing on it.
 */
function fromProvider<T>(call: () => T): T {
  let answer: T;
  try {
    answer = call();
  } catch {
    throw new GnapError('cache_key_unavailable', 'the cache key provider is unavailable');
  }
  if (answer && typeof (answer as { then?: unknown }).then === 'function') {
    // A rejected promise must not go unhandled.
    void Promise.resolve(answer).catch(() => undefined);
    throw new GnapError('cache_key_unavailable', 'the cache key provider is unavailable');
  }
  return answer;
}

/**
 * The slot that names `id`: base64url(HMAC-SHA-256(indexKey, id)), or base64url(SHA-256(id)) when
 * there is no provider.
 */
export function slotKey(provider: CacheKeyProvider | undefined, id: string): string {
  if (!provider) return createHash('sha256').update(id, 'utf8').digest('base64url');
  return createHmac('sha256', fromProvider(() => provider.indexKey())).update(id, 'utf8').digest('base64url');
}

function lengthPrefixed(parts: string[]): Buffer {
  const chunks: Buffer[] = [];
  for (const part of parts) {
    const bytes = Buffer.from(part, 'utf8');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    chunks.push(length, bytes);
  }
  return Buffer.concat(chunks);
}

/**
 * The additional authenticated data of an entry: the label, the namespace, the hashed slot, the key
 * id, and with `meta` (envelope `v: 2`) each of its strings, all length-prefixed.
 */
export function cacheAad(namespace: string, slot: string, kid: string, meta?: readonly string[]): Buffer {
  return meta
    ? lengthPrefixed([AAD_LABEL_BOUND, namespace, slot, kid, String(meta.length), ...meta])
    : lengthPrefixed([AAD_LABEL, namespace, slot, kid]);
}

/**
 * Seals `plaintext` for one slot of one namespace. `meta` is clear metadata kept beside the entry
 * that it is bound to: changed, the entry no longer opens.
 */
export function sealEntry(provider: CacheKeyProvider, namespace: string, slot: string, plaintext: Uint8Array, meta?: readonly string[]): CacheEnvelope {
  const { kid, key } = fromProvider(() => provider.current());
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(cacheAad(namespace, slot, kid, meta));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { v: meta ? 2 : 1, kid, nonce: nonce.toString('base64url'), ct: ct.toString('base64url') };
}

/**
 * What opening an entry came to. Only `invalid` (not an envelope, or the tag does not authenticate)
 * means the entry is bad and may be deleted. `unknown-kid` (another process may already hold that key,
 * during a rolling rotation) is a miss for this read only, and the entry is kept. A key provider that
 * throws is not a result: a `cache_key_unavailable` {@link GnapError} is thrown, and nothing is deleted.
 */
export type OpenResult =
  | { kind: 'ok'; plain: Buffer }
  | { kind: 'invalid' }
  | { kind: 'unknown-kid' };

/**
 * Decodes base64url only when it is exactly what an encoder writes: the URL-safe alphabet, no padding,
 * and re-encoding gives the same text. Node's decoder skips anything else, so two spellings of one
 * envelope would otherwise both open; anything that is not canonical is a malformed envelope.
 */
export function strictBase64url(text: string): Buffer | undefined {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) return undefined;
  const bytes = Buffer.from(text, 'base64url');
  return bytes.toString('base64url') === text ? bytes : undefined;
}

/**
 * Opens an entry and says why when it does not open. With `meta` only an entry sealed with that same
 * metadata opens (`v: 2`); without it, only one sealed without (`v: 1`).
 */
export function openEntryResult(provider: CacheKeyProvider, namespace: string, slot: string, envelope: unknown, meta?: readonly string[]): OpenResult {
  if (!envelope || typeof envelope !== 'object') return { kind: 'invalid' };
  const env = envelope as Partial<CacheEnvelope>;
  if (env.v !== (meta ? 2 : 1) || typeof env.kid !== 'string' || typeof env.nonce !== 'string' || typeof env.ct !== 'string') return { kind: 'invalid' };
  const nonce = strictBase64url(env.nonce);
  const ct = strictBase64url(env.ct);
  if (!nonce || !ct || nonce.length !== 12 || ct.length < 16) return { kind: 'invalid' };
  const key = fromProvider(() => provider.byId(env.kid!));
  if (!key) return { kind: 'unknown-kid' };
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(cacheAad(namespace, slot, env.kid, meta));
    decipher.setAuthTag(ct.subarray(ct.length - 16));
    return { kind: 'ok', plain: Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]) };
  } catch {
    return { kind: 'invalid' };
  }
}

/** Opens an entry, or answers undefined when it is not one, names an unknown key, or does not authenticate. */
export function openEntry(provider: CacheKeyProvider, namespace: string, slot: string, envelope: unknown, meta?: readonly string[]): Buffer | undefined {
  const result = openEntryResult(provider, namespace, slot, envelope, meta);
  return result.kind === 'ok' ? result.plain : undefined;
}

/** The clear metadata of a cache entry bound into its seal: its `grantedAt`, then its tags. */
function boundMeta(grantedAt: number | undefined, tags: readonly string[] | undefined): string[] {
  return [grantedAt === undefined ? '' : String(grantedAt), ...(tags ?? [])];
}

/** Lifetimes, in milliseconds. `0` turns that one off. */
export interface CacheLifetimes {
  /** How long an entry may go unread. Default 24 hours. */
  idleTimeout?: number;
  /** How long an entry may live at all. Default 30 days. */
  absoluteLifetime?: number;
}

/** What {@link GnapClient.create} and {@link GnapClient.fromFile} accept about the client's own caches. */
export interface TokenCacheOptions extends CacheLifetimes {
  /** The key the caches seal entries with. Default: a random key made for this client, held in memory only. */
  cacheKeyProvider?: CacheKeyProvider;
  /**
   * Off by default. With `finishMethod: 'push'`, each grant's finish URI carries a random token in a
   * `gnap_finish` query parameter, and {@link GnapClient.finishPush} given the request's URL opens only
   * the pending grant it names. The finish URI then differs per grant, so an authorization server that
   * matches a registered finish URI exactly (iya-sts in product mode does) refuses it: turn it on only
   * where the server accepts the query parameter.
   */
  pushFinishToken?: boolean;
}

export const DEFAULT_IDLE_TIMEOUT = 24 * 60 * 60 * 1000;
export const DEFAULT_ABSOLUTE_LIFETIME = 30 * 24 * 60 * 60 * 1000;
/** `lastUsedAt` is written back at most this often, so reads stay cheap. */
const TOUCH_EVERY = 60_000;

/**
 * A min-heap of (time, slot), for finding what has ended without opening or scanning anything. It is
 * lazy: an entry whose slot was rewritten, touched or deleted stays until it reaches the top, and the
 * caller checks it against the live metadata then. It is rebuilt once it holds more than twice the
 * live entries, so it stays bounded.
 */
export class EndHeap {
  #items: Array<{ at: number; slot: string }> = [];

  get length(): number {
    return this.#items.length;
  }

  push(at: number, slot: string): void {
    const items = this.#items;
    items.push({ at, slot });
    let i = items.length - 1;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (items[parent]!.at <= items[i]!.at) break;
      [items[parent], items[i]] = [items[i]!, items[parent]!];
      i = parent;
    }
  }

  peek(): { at: number; slot: string } | undefined {
    return this.#items[0];
  }

  pop(): { at: number; slot: string } | undefined {
    const items = this.#items;
    const top = items[0];
    const last = items.pop();
    if (!top || !last || !items.length) return top;
    items[0] = last;
    let i = 0;
    for (;;) {
      const left = 2 * i + 1;
      const right = left + 1;
      let least = i;
      if (left < items.length && items[left]!.at < items[least]!.at) least = left;
      if (right < items.length && items[right]!.at < items[least]!.at) least = right;
      if (least === i) break;
      [items[least], items[i]] = [items[i]!, items[least]!];
      i = least;
    }
    return top;
  }

  /** Starts again from `live`, when the stale entries outnumber the live ones. */
  rebuild(live: Iterable<{ at: number; slot: string }>): void {
    this.#items = [];
    for (const one of live) if (Number.isFinite(one.at)) this.push(one.at, one.slot);
  }
}

/** The random key of each backing map that was given no provider: the key is the store's. */
const BACKING_KEYS = new WeakMap<Map<string, StoredEntry>, RandomCacheKeyProvider>();
/** The end-time heap of each backing map, shared like the map. */
const BACKING_HEAPS = new WeakMap<Map<string, StoredEntry>, EndHeap>();

/** A version as {@link SealedMemoryCache.get} hands it out: the generation and the count within it. */
export type CacheVersion = string;

const versionOf = (entry: StoredEntry): CacheVersion => `${entry.generation}.${entry.version}`;

/** One stored entry: sealed value, version, and its times. Nothing here names a person or a token. */
export interface StoredEntry {
  envelope: CacheEnvelope;
  /**
   * Random (64 bits) when the slot is created, so a version read before a delete never matches the
   * entry written after it, even though `version` starts again at 1.
   */
  generation: string;
  /** Increases by one on every write within a generation. */
  version: number;
  /** HMAC slots of what may end the entry (a person, a revoked URI), for deletion without opening it. */
  tags?: string[];
  createdAt: number;
  /**
   * The time {@link SealedMemoryCache.deleteTagged}'s bound compares, epoch milliseconds, when the
   * writer named one (a kept rotation: when its person signed in); otherwise `createdAt` is compared.
   */
  grantedAt?: number;
  lastUsedAt: number;
  /** When the value itself ends (a token's expiry), epoch milliseconds. */
  expiresAt?: number;
}

export interface SealedCacheOptions extends TokenCacheOptions {
  /** Names the store in every entry's additional authenticated data. */
  namespace: string;
  /** At most this many entries; the insert makes room, expired first and then the oldest. */
  max: number;
  /**
   * The backing map. Caches over one map see each other's writes: without a `cacheKeyProvider` they
   * share the map's own random key, which belongs to the map, not to any one cache over it.
   */
  backing?: Map<string, StoredEntry>;
  /** The clock. Tests move it. */
  now?: () => number;
}

/**
 * An in-memory map whose values are sealed and whose keys are slots. Reads check the lifetimes and
 * delete what has ended or does not open. Writes are versioned; {@link SealedMemoryCache.compareAndSet}
 * writes only over the version that was read.
 */
export class SealedMemoryCache<T> {
  readonly #map: Map<string, StoredEntry>;
  readonly #provider: CacheKeyProvider;
  readonly #namespace: string;
  readonly #max: number;
  readonly #idle: number;
  readonly #absolute: number;
  readonly #now: () => number;
  readonly #heap: EndHeap;

  constructor(options: SealedCacheOptions) {
    this.#map = options.backing ?? new Map();
    let heap = BACKING_HEAPS.get(this.#map);
    if (!heap) {
      heap = new EndHeap();
      BACKING_HEAPS.set(this.#map, heap);
    }
    this.#heap = heap;
    let provider = options.cacheKeyProvider;
    if (!provider) {
      provider = BACKING_KEYS.get(this.#map);
      if (!provider) {
        const made = new RandomCacheKeyProvider();
        BACKING_KEYS.set(this.#map, made);
        provider = made;
      }
    }
    this.#provider = provider;
    this.#namespace = options.namespace;
    this.#max = options.max;
    this.#idle = options.idleTimeout ?? DEFAULT_IDLE_TIMEOUT;
    this.#absolute = options.absoluteLifetime ?? DEFAULT_ABSOLUTE_LIFETIME;
    this.#now = options.now ?? Date.now;
    redactOn(this, `SealedMemoryCache(${options.namespace})`);
  }

  /** The slot `id` is kept under. */
  slot(id: string): string {
    return slotKey(this.#provider, `${this.#namespace}\u0000${id}`);
  }

  get size(): number {
    return this.#map.size;
  }

  #ended(entry: StoredEntry, now: number): boolean {
    return this.#endsAt(entry) <= now;
  }

  /** When the entry ends, from its metadata alone: its own expiry, the absolute lifetime, the idle timeout. */
  #endsAt(entry: StoredEntry): number {
    let at = entry.expiresAt ?? Infinity;
    if (this.#absolute > 0) at = Math.min(at, entry.createdAt + this.#absolute);
    if (this.#idle > 0) at = Math.min(at, entry.lastUsedAt + this.#idle);
    return at;
  }

  /** The value, or why there is none: `bad` may be deleted, `miss` (unknown key id) is kept. A provider error throws. */
  #open(slot: string, entry: StoredEntry): { value: T } | 'bad' | 'miss' {
    const opened = openEntryResult(this.#provider, this.#namespace, slot, entry.envelope, boundMeta(entry.grantedAt, entry.tags));
    if (opened.kind === 'invalid') return 'bad';
    if (opened.kind !== 'ok') return 'miss';
    try {
      return { value: JSON.parse(opened.plain.toString('utf8')) as T };
    } catch {
      return 'bad';
    } finally {
      opened.plain.fill(0);
    }
  }

  #readSlot(slot: string): { value: T; version: CacheVersion; entry: StoredEntry } | undefined {
    const entry = this.#map.get(slot);
    if (!entry) return undefined;
    const now = this.#now();
    if (this.#ended(entry, now)) {
      this.#map.delete(slot);
      return undefined;
    }
    const opened = this.#open(slot, entry);
    if (opened === 'bad') {
      this.#map.delete(slot);
      return undefined;
    }
    if (opened === 'miss') return undefined;
    const value = opened.value;
    if (now - entry.lastUsedAt >= TOUCH_EVERY) {
      // Compare-and-set on the version read: a write in between keeps its own times.
      const still = this.#map.get(slot);
      if (still && versionOf(still) === versionOf(entry)) this.#map.set(slot, { ...still, lastUsedAt: now });
    }
    return { value, version: versionOf(entry), entry };
  }

  /** The value for `id` and its version, or undefined. */
  get(id: string): { value: T; version: CacheVersion } | undefined {
    const read = this.#readSlot(this.slot(id));
    return read && { value: read.value, version: read.version };
  }

  has(id: string): boolean {
    return this.get(id) !== undefined;
  }

  #write(slot: string, value: T, before: StoredEntry | undefined, expiresAt: number | undefined, tags: string[] | undefined, grantedAt: number | undefined): CacheVersion {
    const plain = Buffer.from(JSON.stringify(value), 'utf8');
    // The tags and grantedAt deleteTagged reads without opening are bound into the seal: a store
    // writer who changes either leaves an entry that no longer opens.
    // A copy: a caller that changes its array afterwards changes neither the entry nor what was sealed.
    const stored = tags?.length ? [...tags] : undefined;
    const envelope = sealEntry(this.#provider, this.#namespace, slot, plain, boundMeta(grantedAt, stored));
    plain.fill(0);
    const now = this.#now();
    const live = before && !this.#ended(before, now) ? before : undefined;
    // An ended entry is replaced by a new one at the end of the map, so map order stays creation order.
    if (before && !live) this.#map.delete(slot);
    if (!this.#map.has(slot)) this.#makeRoom();
    const entry: StoredEntry = {
      envelope,
      generation: live?.generation ?? randomBytes(8).toString('base64url'),
      version: (live?.version ?? 0) + 1,
      createdAt: live?.createdAt ?? now,
      ...(grantedAt !== undefined ? { grantedAt } : {}),
      lastUsedAt: now,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      ...(stored ? { tags: stored } : {}),
    };
    this.#map.set(slot, entry);
    const endsAt = this.#endsAt(entry);
    if (Number.isFinite(endsAt)) this.#heap.push(endsAt, slot);
    if (this.#heap.length > 2 * this.#map.size + 64) {
      this.#heap.rebuild([...this.#map].map(([one, stored]) => ({ at: this.#endsAt(stored), slot: one })));
    }
    return versionOf(entry);
  }

  /**
   * The size bound, at the insert. What has already ended goes first, found by the end-time heap from
   * the metadata; only then the oldest live entries, by the map's insertion order. Nothing is opened.
   */
  #makeRoom(): void {
    const now = this.#now();
    while (this.#map.size >= this.#max) {
      const top = this.#heap.peek();
      if (!top || top.at > now) break;
      this.#heap.pop();
      const entry = this.#map.get(top.slot);
      if (!entry) continue;
      const endsAt = this.#endsAt(entry);
      if (endsAt <= now) this.#map.delete(top.slot);
      // Touched or rewritten since: its heap entry moves to the time it ends now.
      else if (endsAt !== top.at) this.#heap.push(endsAt, top.slot);
    }
    while (this.#map.size >= this.#max) {
      const oldest = this.#map.keys().next().value;
      if (oldest === undefined) break;
      this.#map.delete(oldest);
    }
  }

  /**
   * Writes `value` for `id` whatever is there. Answers the new version. `tags` are HMAC slots that
   * {@link SealedMemoryCache.deleteTagged} can end the entry by without opening it; `grantedAt` is
   * the time its bound compares (default: when the entry was created).
   */
  set(id: string, value: T, expiresAt?: number, tags?: string[], grantedAt?: number): CacheVersion {
    const slot = this.slot(id);
    return this.#write(slot, value, this.#map.get(slot), expiresAt, tags, grantedAt);
  }

  /**
   * Writes `value` only when the slot is still at `expectedVersion` (`undefined`: only when it is
   * empty). Answers whether it wrote. A slot deleted in between is not written again, and a version
   * read before a delete does not match an entry created after it (its generation differs).
   */
  compareAndSet(id: string, expectedVersion: CacheVersion | undefined, value: T, expiresAt?: number, tags?: string[], grantedAt?: number): boolean {
    const slot = this.slot(id);
    const before = this.#map.get(slot);
    if (expectedVersion === undefined ? before !== undefined : !before || versionOf(before) !== expectedVersion) return false;
    this.#write(slot, value, before, expiresAt, tags, grantedAt);
    return true;
  }

  /**
   * Deletes every entry carrying `tag` (and, with `notAfter`, only those whose `grantedAt`, or
   * creation when it has none, is at or before it in whole seconds), from the metadata alone.
   */
  deleteTagged(tag: string, notAfter?: number): number {
    let count = 0;
    for (const [slot, entry] of this.#map) {
      if (entry.tags?.includes(tag) && (notAfter === undefined || wholeSecond(entry.grantedAt ?? entry.createdAt) <= notAfter)) {
        this.#map.delete(slot);
        count += 1;
      }
    }
    return count;
  }

  /**
   * Deletes entries created before `cutoff`, oldest first, stopping at the first newer one: the map's
   * order is creation order, so this is one step per deleted entry. Nothing is opened.
   */
  deleteCreatedBefore(cutoff: number): number {
    let count = 0;
    for (const [slot, entry] of this.#map) {
      if (entry.createdAt >= cutoff) break;
      this.#map.delete(slot);
      count += 1;
    }
    return count;
  }

  delete(id: string): void {
    this.#map.delete(this.slot(id));
  }

  /** Every live value, opened; what has ended or does not open is deleted on the way. */
  *values(): IterableIterator<{ value: T; createdAt: number }> {
    for (const slot of [...this.#map.keys()]) {
      const read = this.#readSlot(slot);
      if (read) yield { value: read.value, createdAt: read.entry.createdAt };
    }
  }
}

/**
 * A time rounded down to whole seconds, in milliseconds. A SET's `iat` is in whole seconds, so a time
 * compared with a bound made from it is rounded first: an entry from the iat's own second is at it.
 */
export function wholeSecond(ms: number): number {
  return Math.floor(ms / 1000) * 1000;
}

/** Gives a token-carrying object a redacted `toString` and `util.inspect`. JSON is left as it is. */
export function redactTokens<T extends object>(target: T, name: string): T {
  const text = `${name} ${REDACTED}`;
  Object.defineProperty(target, 'toString', { value: () => text, enumerable: false, configurable: true });
  Object.defineProperty(target, INSPECT, { value: () => text, enumerable: false, configurable: true });
  return target;
}
