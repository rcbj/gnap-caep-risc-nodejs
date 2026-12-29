// Which of the application's own sessions belong to which person, and to which provider session.
// A Shared Signals event names the provider's view — a person by their subject, a session by the
// provider's session id (the ID token `sid`) — and this index turns that into local sessions to end.

import { openEntryResult, RandomCacheKeyProvider, sealEntry, slotKey, type CacheEnvelope, type CacheKeyProvider } from '../cache.ts';

/** What one of the application's sessions is known by. */
export interface TrackedSession {
  /** The application's own session id. */
  localId: string;
  /** The person's subject (`sub`). */
  person?: string | undefined;
  /** The person's email, for an event whose subject is an `email`. Compared without case. */
  email?: string | undefined;
  /** The provider's session id: the ID token `sid`. */
  idpSession?: string | undefined;
  /** When the application's session ends anyway; the index forgets it then. */
  expiresAt?: Date | undefined;
}

/**
 * Where the receiver looks up sessions. The default is one process's memory; an application that runs
 * several processes gives every one of them the same index, so an event one process receives ends a
 * session another process created.
 */
export interface SessionIndex {
  add(session: TrackedSession): void | Promise<void>;
  remove(localId: string): void | Promise<void>;
  byPerson(person: string): string[] | Promise<string[]>;
  byEmail(email: string): string[] | Promise<string[]>;
  byIdpSession(idpSession: string): string[] | Promise<string[]>;
}

export interface MemorySessionIndexOptions {
  /** At most this many sessions. Default 100000. */
  max?: number;
  /** The key the index seals and names its rows with. Default: a random key in this process's memory. */
  cacheKeyProvider?: CacheKeyProvider;
}

interface Row {
  envelope: CacheEnvelope;
  expiresAt?: number;
  person?: string;
  email?: string;
  idpSession?: string;
}

const NAMESPACE = 'ssf-session-index';

/**
 * One process's memory, bounded: the oldest sessions go first. No row is keyed by what
 * it names: the local session id, the subject, the email and the provider session are each an
 * HMAC-SHA-256 slot, and the local session id a row hands back is sealed (AES-256-GCM) under the
 * index's key. A lookup reads only the rows its slot names.
 */
export class MemorySessionIndex implements SessionIndex {
  readonly #rows = new Map<string, Row>();
  readonly #byPerson = new Map<string, Set<string>>();
  readonly #byEmail = new Map<string, Set<string>>();
  readonly #byIdpSession = new Map<string, Set<string>>();
  readonly #max: number;
  readonly #key: CacheKeyProvider;

  /** The key is this index's: every receiver given this one index reads every row, whichever wrote it. */
  constructor(options: number | MemorySessionIndexOptions = {}) {
    const resolved = typeof options === 'number' ? { max: options } : options;
    this.#max = resolved.max ?? 100_000;
    this.#key = resolved.cacheKeyProvider ?? new RandomCacheKeyProvider();
    const text = 'MemorySessionIndex [redacted]';
    Object.defineProperty(this, 'toString', { value: () => text, enumerable: false });
    Object.defineProperty(this, 'toJSON', { value: () => text, enumerable: false });
    Object.defineProperty(this, Symbol.for('nodejs.util.inspect.custom'), { value: () => text, enumerable: false });
  }

  /** How many sessions are held. */
  get size(): number {
    return this.#rows.size;
  }

  #slot(kind: string, value: string): string {
    return slotKey(this.#key, `${NAMESPACE}\u0000${kind}\u0000${value}`);
  }

  #link(map: Map<string, Set<string>>, key: string | undefined, slot: string): void {
    if (!key) return;
    let set = map.get(key);
    if (!set) map.set(key, (set = new Set()));
    set.add(slot);
  }

  #unlink(map: Map<string, Set<string>>, key: string | undefined, slot: string): void {
    if (!key) return;
    const set = map.get(key);
    if (!set) return;
    set.delete(slot);
    if (!set.size) map.delete(key);
  }

  #drop(slot: string): void {
    const row = this.#rows.get(slot);
    if (!row) return;
    this.#rows.delete(slot);
    this.#unlink(this.#byPerson, row.person, slot);
    this.#unlink(this.#byEmail, row.email, slot);
    this.#unlink(this.#byIdpSession, row.idpSession, slot);
  }

  add(session: TrackedSession): void {
    const slot = this.#slot('local', session.localId);
    this.#drop(slot);
    // The bound, at the insert: the oldest rows go, by insertion order, one step each. Nothing is
    // opened or scanned; an expired row is dropped when a lookup reaches it.
    while (this.#rows.size >= this.#max) {
      const oldest = this.#rows.keys().next().value;
      if (oldest === undefined) break;
      this.#drop(oldest);
    }
    const email = session.email?.toLowerCase();
    const row: Row = {
      envelope: sealEntry(this.#key, NAMESPACE, slot, Buffer.from(session.localId, 'utf8')),
      ...(session.expiresAt ? { expiresAt: session.expiresAt.getTime() } : {}),
      ...(session.person ? { person: this.#slot('person', session.person) } : {}),
      ...(email ? { email: this.#slot('email', email) } : {}),
      ...(session.idpSession ? { idpSession: this.#slot('sid', session.idpSession) } : {}),
    };
    this.#rows.set(slot, row);
    this.#link(this.#byPerson, row.person, slot);
    this.#link(this.#byEmail, row.email, slot);
    this.#link(this.#byIdpSession, row.idpSession, slot);
  }

  remove(localId: string): void {
    this.#drop(this.#slot('local', localId));
  }

  #find(map: Map<string, Set<string>>, key: string): string[] {
    const now = Date.now();
    const out: string[] = [];
    for (const slot of [...(map.get(key) ?? [])]) {
      const row = this.#rows.get(slot);
      if (!row || (row.expiresAt !== undefined && row.expiresAt <= now)) {
        this.#drop(slot);
        continue;
      }
      const opened = openEntryResult(this.#key, NAMESPACE, slot, row.envelope);
      // Only a row that does not authenticate is dropped; an unknown key id is a miss for this
      // lookup, and the row stays. A provider error throws (cache_key_unavailable) and drops nothing.
      if (opened.kind === 'invalid') this.#drop(slot);
      if (opened.kind !== 'ok') continue;
      out.push(opened.plain.toString('utf8'));
    }
    return out;
  }

  byPerson(person: string): string[] {
    return this.#find(this.#byPerson, this.#slot('person', person));
  }

  byEmail(email: string): string[] {
    return this.#find(this.#byEmail, this.#slot('email', email.toLowerCase()));
  }

  byIdpSession(idpSession: string): string[] {
    return this.#find(this.#byIdpSession, this.#slot('sid', idpSession));
  }
}

/**
 * Hands an application's own index HMAC-SHA-256 slots instead of the subject, the email and the
 * provider session. The local session id stays as it is: the index hands it back to end the session.
 * {@link SignalsReceiver} wraps an application's index in this when it is given a `cacheKeyProvider`.
 */
export class HashedSessionIndex implements SessionIndex {
  readonly #inner: SessionIndex;
  readonly #key: CacheKeyProvider;

  constructor(inner: SessionIndex, cacheKeyProvider: CacheKeyProvider) {
    this.#inner = inner;
    this.#key = cacheKeyProvider;
  }

  #slot(kind: string, value: string): string {
    return slotKey(this.#key, `${NAMESPACE}\u0000${kind}\u0000${value}`);
  }

  add(session: TrackedSession): void | Promise<void> {
    const email = session.email?.toLowerCase();
    return this.#inner.add({
      localId: session.localId,
      ...(session.person ? { person: this.#slot('person', session.person) } : {}),
      ...(email ? { email: this.#slot('email', email) } : {}),
      ...(session.idpSession ? { idpSession: this.#slot('sid', session.idpSession) } : {}),
      ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
    });
  }

  remove(localId: string): void | Promise<void> {
    return this.#inner.remove(localId);
  }

  byPerson(person: string): string[] | Promise<string[]> {
    return this.#inner.byPerson(this.#slot('person', person));
  }

  byEmail(email: string): string[] | Promise<string[]> {
    return this.#inner.byEmail(this.#slot('email', email.toLowerCase()));
  }

  byIdpSession(idpSession: string): string[] | Promise<string[]> {
    return this.#inner.byIdpSession(this.#slot('sid', idpSession));
  }
}

/** What a GNAP subject says about the session, for the index. */
export function trackedFromPerson(localId: string, person: { sub: string; email?: string | undefined; sid?: string | undefined }, expiresAt?: Date): TrackedSession {
  return {
    localId,
    person: person.sub,
    ...(person.email ? { email: person.email } : {}),
    ...(person.sid ? { idpSession: person.sid } : {}),
    ...(expiresAt ? { expiresAt } : {}),
  };
}
