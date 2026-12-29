// What this library keeps between calls, and how it keeps it: the pending grants and their
// continuation tokens, the rotations it has done (access and management tokens), the interaction
// hashes already used, the continuation URIs it revoked, and the Shared Signals session index.
//
// Every entry is sealed: AES-256-GCM (node:crypto), a fresh 12-byte nonce per write, the 16-byte tag
// appended to the ciphertext, and additional authenticated data that binds the entry to its store
// namespace, its slot and its key id. Every slot is an HMAC-SHA-256 of what names it, so no session
// id, subject, email, provider session id or token is ever a map key. The default key is 32 random
// bytes made when the store is built and held only in this process's memory; nothing has to be
// configured for it. An entry that does not open is deleted and reported as absent, never thrown.
//
// JavaScript cannot reliably wipe memory: strings are immutable and the collector copies. A key
// Buffer this module owns is zero-filled by destroy() as a best effort, and that is all it claims.

import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'node:crypto';

const AAD_LABEL = 'iya-token-cache/v1';
const REDACTED = '[redacted]';
const INSPECT = Symbol.for('nodejs.util.inspect.custom');

/** A sealed entry. Every member is base64url, except the version. */
export interface CacheEnvelope {
  v: 1;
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
 * The slot that names `id`: base64url(HMAC-SHA-256(indexKey, id)), or base64url(SHA-256(id)) when
 * there is no provider.
 */
export function slotKey(provider: CacheKeyProvider | undefined, id: string): string {
  if (!provider) return createHash('sha256').update(id, 'utf8').digest('base64url');
  return createHmac('sha256', provider.indexKey()).update(id, 'utf8').digest('base64url');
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

/** The additional authenticated data of an entry: the label, the namespace, the hashed slot, the key id. */
export function cacheAad(namespace: string, slot: string, kid: string): Buffer {
  return lengthPrefixed([AAD_LABEL, namespace, slot, kid]);
}

/** Seals `plaintext` for one slot of one namespace. */
export function sealEntry(provider: CacheKeyProvider, namespace: string, slot: string, plaintext: Uint8Array): CacheEnvelope {
  const { kid, key } = provider.current();
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(cacheAad(namespace, slot, kid));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { v: 1, kid, nonce: nonce.toString('base64url'), ct: ct.toString('base64url') };
}

/** Opens an entry, or answers undefined when it is not one, names an unknown key, or does not authenticate. */
export function openEntry(provider: CacheKeyProvider, namespace: string, slot: string, envelope: unknown): Buffer | undefined {
  if (!envelope || typeof envelope !== 'object') return undefined;
  const env = envelope as Partial<CacheEnvelope>;
  if (env.v !== 1 || typeof env.kid !== 'string' || typeof env.nonce !== 'string' || typeof env.ct !== 'string') return undefined;
  const key = provider.byId(env.kid);
  if (!key) return undefined;
  const nonce = Buffer.from(env.nonce, 'base64url');
  const ct = Buffer.from(env.ct, 'base64url');
  if (nonce.length !== 12 || ct.length < 16) return undefined;
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(cacheAad(namespace, slot, env.kid));
    decipher.setAuthTag(ct.subarray(ct.length - 16));
    return Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
  } catch {
    return undefined;
  }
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
}

export const DEFAULT_IDLE_TIMEOUT = 24 * 60 * 60 * 1000;
export const DEFAULT_ABSOLUTE_LIFETIME = 30 * 24 * 60 * 60 * 1000;
/** `lastUsedAt` is written back at most this often, so reads stay cheap. */
const TOUCH_EVERY = 60_000;

/** One stored entry: sealed value, version, and its times. */
export interface StoredEntry {
  envelope: CacheEnvelope;
  /** Increases by one on every write of the slot. */
  version: number;
  createdAt: number;
  lastUsedAt: number;
  /** When the value itself ends (a token's expiry), epoch milliseconds. */
  expiresAt?: number;
}

export interface SealedCacheOptions extends TokenCacheOptions {
  /** Names the store in every entry's additional authenticated data. */
  namespace: string;
  /** At most this many entries; the insert makes room, expired first and then the oldest. */
  max: number;
  /** The backing map. Two caches given one map and one provider see each other's writes. */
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

  constructor(options: SealedCacheOptions) {
    this.#map = options.backing ?? new Map();
    this.#provider = options.cacheKeyProvider ?? new RandomCacheKeyProvider();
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
    if (entry.expiresAt !== undefined && entry.expiresAt <= now) return true;
    if (this.#absolute > 0 && now - entry.createdAt >= this.#absolute) return true;
    if (this.#idle > 0 && now - entry.lastUsedAt >= this.#idle) return true;
    return false;
  }

  #open(slot: string, entry: StoredEntry): T | undefined {
    const plain = openEntry(this.#provider, this.#namespace, slot, entry.envelope);
    if (!plain) return undefined;
    try {
      return JSON.parse(plain.toString('utf8')) as T;
    } catch {
      return undefined;
    } finally {
      plain.fill(0);
    }
  }

  #readSlot(slot: string): { value: T; version: number; entry: StoredEntry } | undefined {
    const entry = this.#map.get(slot);
    if (!entry) return undefined;
    const now = this.#now();
    if (this.#ended(entry, now)) {
      this.#map.delete(slot);
      return undefined;
    }
    const value = this.#open(slot, entry);
    if (value === undefined) {
      this.#map.delete(slot);
      return undefined;
    }
    if (now - entry.lastUsedAt >= TOUCH_EVERY) {
      // Compare-and-set on the version read: a write in between keeps its own times.
      const still = this.#map.get(slot);
      if (still && still.version === entry.version) this.#map.set(slot, { ...still, lastUsedAt: now });
    }
    return { value, version: entry.version, entry };
  }

  /** The value for `id` and its version, or undefined. */
  get(id: string): { value: T; version: number } | undefined {
    const read = this.#readSlot(this.slot(id));
    return read && { value: read.value, version: read.version };
  }

  /** The value for `id`, removed in the same step. */
  take(id: string): T | undefined {
    const slot = this.slot(id);
    const read = this.#readSlot(slot);
    this.#map.delete(slot);
    return read?.value;
  }

  has(id: string): boolean {
    return this.get(id) !== undefined;
  }

  #write(slot: string, value: T, version: number, createdAt: number, expiresAt: number | undefined): void {
    const plain = Buffer.from(JSON.stringify(value), 'utf8');
    const envelope = sealEntry(this.#provider, this.#namespace, slot, plain);
    plain.fill(0);
    const now = this.#now();
    if (!this.#map.has(slot)) this.#makeRoom(now);
    this.#map.set(slot, { envelope, version, createdAt, lastUsedAt: now, ...(expiresAt !== undefined ? { expiresAt } : {}) });
  }

  #makeRoom(now: number): void {
    if (this.#map.size < this.#max) return;
    for (const [slot, entry] of this.#map) if (this.#ended(entry, now)) this.#map.delete(slot);
    while (this.#map.size >= this.#max) {
      const oldest = this.#map.keys().next().value;
      if (oldest === undefined) break;
      this.#map.delete(oldest);
    }
  }

  /** Writes `value` for `id` whatever is there. Answers the new version. */
  set(id: string, value: T, expiresAt?: number): number {
    const slot = this.slot(id);
    const before = this.#map.get(slot);
    const version = (before?.version ?? 0) + 1;
    this.#write(slot, value, version, before && !this.#ended(before, this.#now()) ? before.createdAt : this.#now(), expiresAt);
    return version;
  }

  /**
   * Writes `value` only when the slot is still at `expectedVersion` (`undefined`: only when it is
   * empty). Answers whether it wrote. A slot deleted in between is not written again.
   */
  compareAndSet(id: string, expectedVersion: number | undefined, value: T, expiresAt?: number): boolean {
    const slot = this.slot(id);
    const before = this.#map.get(slot);
    if (expectedVersion === undefined ? before !== undefined : before?.version !== expectedVersion) return false;
    this.#write(slot, value, (before?.version ?? 0) + 1, before?.createdAt ?? this.#now(), expiresAt);
    return true;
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

  /** Deletes every entry `drop` picks. */
  deleteWhere(drop: (value: T, createdAt: number) => boolean): number {
    let count = 0;
    for (const slot of [...this.#map.keys()]) {
      const read = this.#readSlot(slot);
      if (read && drop(read.value, read.entry.createdAt)) {
        this.#map.delete(slot);
        count += 1;
      }
    }
    return count;
  }
}

/** Gives a token-carrying object a redacted `toString` and `util.inspect`. JSON is left as it is. */
export function redactTokens<T extends object>(target: T, name: string): T {
  const text = `${name} ${REDACTED}`;
  Object.defineProperty(target, 'toString', { value: () => text, enumerable: false, configurable: true });
  Object.defineProperty(target, INSPECT, { value: () => text, enumerable: false, configurable: true });
  return target;
}
