// Which of the application's own sessions belong to which person, and to which provider session.
// A Shared Signals event names the provider's view — a person by their subject, a session by the
// provider's session id (the ID token `sid`) — and this index turns that into local sessions to end.

import { EndHeap, wholeSecond, openEntryResult, RandomCacheKeyProvider, sealEntry, slotKey, type CacheEnvelope, type CacheKeyProvider } from '../cache.ts';
import { randomBytes } from 'node:crypto';
import { GnapError } from '../errors.ts';

/** What one of the application's sessions is known by. */
export interface TrackedSession {
  /** The application's own session id. */
  localId: string;
  /** The person's subject (`sub`). */
  person?: string | undefined;
  /**
   * The person's email, for an event whose subject is an `email`. Compared without case, and indexed
   * and matched only with `emailVerified`.
   */
  email?: string | undefined;
  /** True only when the provider said `email_verified: true`. An email is matched only when verified. */
  emailVerified?: boolean | undefined;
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
  /**
   * The sessions of a person. `notAfter` (epoch milliseconds), when given, asks for only the sessions
   * tracked at or before it: an event applied again later must not end a sign-in that came after it.
   * An index that cannot tell may ignore it; the receiver also filters what it tracked itself.
   */
  byPerson(person: string, notAfter?: number): string[] | Promise<string[]>;
  byEmail(email: string, notAfter?: number): string[] | Promise<string[]>;
  byIdpSession(idpSession: string, notAfter?: number): string[] | Promise<string[]>;
  /**
   * Optional: every session of each person (or, for a row with no person, each email) that holds a
   * session under this provider session, and that provider session's own sessions. The receiver uses
   * it for an account-wide event that names only a provider session. Without it, or when it answers
   * `undefined`, the receiver finds the owners among the sessions it tracked itself.
   */
  byOwnersOfIdpSession?(idpSession: string, notAfter?: number): string[] | Promise<string[]> | undefined;
  /**
   * Optional: removes a row a lookup reported it could not open ({@link SessionLookupMiss.unreadable}),
   * only while it still carries that sign-in marker. Answers whether it removed it, or `undefined`
   * when it cannot remove such rows at all; the receiver then keeps the event on its retry list.
   */
  dropUnreadable?(row: UnreadableRow): boolean | undefined | Promise<boolean | undefined>;
}

export interface MemorySessionIndexOptions {
  /** At most this many sessions. Default 100000. */
  max?: number;
  /** The key the index seals and names its rows with. Default: a random key in this process's memory. */
  cacheKeyProvider?: CacheKeyProvider;
  /**
   * Another index whose rows this one reads and writes, each with its own key provider: several
   * receivers in one process, or a test of two processes during a key rotation. Every provider must
   * have the same `indexKey`.
   */
  sharedWith?: MemorySessionIndex;
  /** The clock. Tests move it. */
  now?: () => number;
}

/**
 * Told the local session id of a row the size bound had to drop while it was live, so the session can
 * be ended too: an index row is how an event finds a session, and a live session it no longer names
 * could not be ended by any event. `undefined` when the row could not be opened here.
 */
export type SessionEvictedListener = (localId: string | undefined) => void;

interface Row {
  envelope: CacheEnvelope;
  /** When the session was tracked, epoch milliseconds. */
  createdAt: number;
  /**
   * The sign-in this row was made for: random, written once when a sign-in creates the row, and kept
   * when the same session is added again (a re-seal). Read without opening the row.
   */
  marker: string;
  expiresAt?: number;
  person?: string;
  email?: string;
  idpSession?: string;
}

/** What several indexes over the same rows share. */
interface Store {
  rows: Map<string, Row>;
  byPerson: Map<string, Set<string>>;
  byEmail: Map<string, Set<string>>;
  byIdpSession: Map<string, Set<string>>;
  /** Rows with an expiry, by when they end: the bound drops these first. */
  ends: EndHeap;
  listeners: Set<SessionEvictedListener>;
}

const NAMESPACE = 'ssf-session-index';

/**
 * A lookup that reached a row this process cannot open (a key id it does not hold). `found` are the
 * sessions of the rows that did open, so they can still be ended; the rest are left for another try.
 */
/** A row a lookup could not open: its slot and its sign-in marker, both from the row's clear metadata. */
export interface UnreadableRow {
  slot: string;
  marker: string;
}

export class SessionLookupMiss extends GnapError {
  readonly found: string[];
  /** The rows it could not open, kept as they were. */
  readonly unreadable: UnreadableRow[];

  constructor(found: string[], unreadable: UnreadableRow[] = []) {
    super('cache_key_unavailable', 'a session index row is sealed under a key this process does not hold');
    this.found = found;
    this.unreadable = unreadable;
  }
}

/**
 * One process's memory, bounded: rows that have ended go first, then the oldest. No row is keyed by
 * what it names: the local session id, the subject, the email and the provider session are each an
 * HMAC-SHA-256 slot, and the local session id a row hands back is sealed (AES-256-GCM) under the
 * index's key. A lookup reads only the rows its slot names.
 *
 * A lookup that reaches a row it cannot open — sealed under a key id this process does not hold, or a
 * key provider that fails — throws a `cache_key_unavailable` {@link GnapError} rather than answering
 * fewer sessions: the receiver then leaves the event unacknowledged, and it is delivered again.
 */
export class MemorySessionIndex implements SessionIndex {
  readonly #store: Store;
  readonly #max: number;
  readonly #key: CacheKeyProvider;
  readonly #now: () => number;

  /** The key is this index's: every receiver given this one index reads every row, whichever wrote it. */
  constructor(options: number | MemorySessionIndexOptions = {}) {
    const resolved = typeof options === 'number' ? { max: options } : options;
    const shared = resolved.sharedWith;
    this.#max = resolved.max ?? (shared ? shared.#max : 100_000);
    this.#key = resolved.cacheKeyProvider ?? (shared ? shared.#key : new RandomCacheKeyProvider());
    this.#now = resolved.now ?? Date.now;
    this.#store = shared ? shared.#store : {
      rows: new Map(), byPerson: new Map(), byEmail: new Map(), byIdpSession: new Map(),
      ends: new EndHeap(), listeners: new Set(),
    };
    const text = 'MemorySessionIndex [redacted]';
    Object.defineProperty(this, 'toString', { value: () => text, enumerable: false });
    Object.defineProperty(this, 'toJSON', { value: () => text, enumerable: false });
    Object.defineProperty(this, Symbol.for('nodejs.util.inspect.custom'), { value: () => text, enumerable: false });
  }

  /** How many sessions are held. */
  get size(): number {
    return this.#store.rows.size;
  }

  /**
   * Calls `listener` with the local session id of every live row the size bound drops. Answers a
   * function that stops it. {@link SignalsReceiver} ends that session through `onEndSessions`.
   */
  onEvict(listener: SessionEvictedListener): () => void {
    this.#store.listeners.add(listener);
    return () => {
      this.#store.listeners.delete(listener);
    };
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
    const store = this.#store;
    const row = store.rows.get(slot);
    if (!row) return;
    store.rows.delete(slot);
    this.#unlink(store.byPerson, row.person, slot);
    this.#unlink(store.byEmail, row.email, slot);
    this.#unlink(store.byIdpSession, row.idpSession, slot);
  }

  /**
   * The bound, at the insert. Rows past their expiry go first, found by the end-time heap from the
   * plaintext expiry alone; nothing is opened to choose. Only when no row has ended does the oldest
   * live row go, and then its session is named to the eviction listeners so it is ended too.
   */
  #makeRoom(): void {
    const store = this.#store;
    const now = this.#now();
    while (store.rows.size >= this.#max) {
      const top = store.ends.peek();
      if (!top || top.at > now) break;
      store.ends.pop();
      const row = store.rows.get(top.slot);
      if (row && row.expiresAt !== undefined && row.expiresAt <= now) this.#drop(top.slot);
    }
    while (store.rows.size >= this.#max) {
      const oldest = store.rows.keys().next().value;
      if (oldest === undefined) break;
      const row = store.rows.get(oldest)!;
      let localId: string | undefined;
      // Opened only to name the session to a listener, after it was chosen: never to choose.
      if (store.listeners.size) {
        try {
          const opened = openEntryResult(this.#key, NAMESPACE, oldest, row.envelope);
          if (opened.kind === 'ok') localId = opened.plain.toString('utf8');
        } catch {
          localId = undefined;
        }
      }
      this.#drop(oldest);
      for (const listener of [...store.listeners]) {
        try {
          listener(localId);
        } catch {
          // A listener's failure is its own; the bound still holds.
        }
      }
    }
  }

  add(session: TrackedSession): void {
    const store = this.#store;
    const slot = this.#slot('local', session.localId);
    // Sealed first: a key provider that fails then leaves every row, the old one of this session too, as it was.
    const envelope = sealEntry(this.#key, NAMESPACE, slot, Buffer.from(session.localId, 'utf8'));
    // An email is matched only when verified.
    const email = session.emailVerified === true ? session.email?.toLowerCase() : undefined;
    const person = session.person ? this.#slot('person', session.person) : undefined;
    const mail = email ? this.#slot('email', email) : undefined;
    const sid = session.idpSession ? this.#slot('sid', session.idpSession) : undefined;
    // Added again for the same session: the row keeps the time it was first added, and its sign-in.
    const before = store.rows.get(slot);
    const createdAt = before?.createdAt ?? this.#now();
    const marker = before?.marker ?? randomBytes(12).toString('base64url');
    this.#drop(slot);
    this.#makeRoom();
    const row: Row = {
      envelope,
      createdAt,
      marker,
      ...(session.expiresAt ? { expiresAt: session.expiresAt.getTime() } : {}),
      ...(person ? { person } : {}),
      ...(mail ? { email: mail } : {}),
      ...(sid ? { idpSession: sid } : {}),
    };
    store.rows.set(slot, row);
    this.#link(store.byPerson, row.person, slot);
    this.#link(store.byEmail, row.email, slot);
    this.#link(store.byIdpSession, row.idpSession, slot);
    if (row.expiresAt !== undefined) store.ends.push(row.expiresAt, slot);
    if (store.ends.length > 2 * store.rows.size + 64) {
      store.ends.rebuild([...store.rows].map(([one, kept]) => ({ at: kept.expiresAt ?? Infinity, slot: one })));
    }
  }

  remove(localId: string): void {
    this.#drop(this.#slot('local', localId));
  }

  #find(map: Map<string, Set<string>>, key: string, notAfter?: number): string[] {
    const now = this.#now();
    const out: string[] = [];
    const unreadable: UnreadableRow[] = [];
    for (const slot of [...(map.get(key) ?? [])]) {
      const row = this.#store.rows.get(slot);
      if (!row || (row.expiresAt !== undefined && row.expiresAt <= now)) {
        this.#drop(slot);
        continue;
      }
      if (notAfter !== undefined && wholeSecond(row.createdAt) > notAfter) continue;
      // A provider error throws (cache_key_unavailable) and drops nothing.
      const opened = openEntryResult(this.#key, NAMESPACE, slot, row.envelope);
      // A row it cannot open (an unknown key id, or one that does not authenticate under the key of
      // that id here) is kept: another process may hold the key. The lookup reports it, with its
      // slot and sign-in marker, so the event is delivered again; past the redelivery bound the
      // receiver removes it by that marker (dropUnreadable).
      if (opened.kind !== 'ok') {
        unreadable.push({ slot, marker: row.marker });
        continue;
      }
      out.push(opened.plain.toString('utf8'));
    }
    if (unreadable.length) throw new SessionLookupMiss(out, unreadable);
    return out;
  }

  byPerson(person: string, notAfter?: number): string[] {
    return this.#find(this.#store.byPerson, this.#slot('person', person), notAfter);
  }

  byEmail(email: string, notAfter?: number): string[] {
    return this.#find(this.#store.byEmail, this.#slot('email', email.toLowerCase()), notAfter);
  }

  byIdpSession(idpSession: string, notAfter?: number): string[] {
    return this.#find(this.#store.byIdpSession, this.#slot('sid', idpSession), notAfter);
  }

  byOwnersOfIdpSession(idpSession: string, notAfter?: number): string[] {
    const now = this.#now();
    const sid = this.#slot('sid', idpSession);
    const owners: Array<[Map<string, Set<string>>, string]> = [[this.#store.byIdpSession, sid]];
    // The owners come from each row's metadata: nothing is opened to find them.
    for (const slot of this.#store.byIdpSession.get(sid) ?? []) {
      const row = this.#store.rows.get(slot);
      if (!row || (row.expiresAt !== undefined && row.expiresAt <= now)) continue;
      if (notAfter !== undefined && wholeSecond(row.createdAt) > notAfter) continue;
      if (row.person) owners.push([this.#store.byPerson, row.person]);
      else if (row.email) owners.push([this.#store.byEmail, row.email]);
    }
    const out = new Set<string>();
    const unreadable = new Map<string, UnreadableRow>();
    for (const [map, key] of owners) {
      try {
        for (const id of this.#find(map, key, notAfter)) out.add(id);
      } catch (err) {
        if (!(err instanceof SessionLookupMiss)) throw err;
        for (const id of err.found) out.add(id);
        for (const one of err.unreadable) unreadable.set(one.slot, one);
      }
    }
    if (unreadable.size) throw new SessionLookupMiss([...out], [...unreadable.values()]);
    return [...out];
  }

  /**
   * Removes a row this process cannot open, only while it still carries `marker`: a row made since
   * by a new sign-in (a new marker, even in the same slot) is kept. Answers whether it removed it.
   */
  dropUnreadable(row: UnreadableRow): boolean {
    const current = this.#store.rows.get(row.slot);
    if (!current || current.marker !== row.marker) return false;
    this.#drop(row.slot);
    return true;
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
    // An email is matched only when verified.
    const email = session.emailVerified === true ? session.email?.toLowerCase() : undefined;
    return this.#inner.add({
      localId: session.localId,
      ...(session.person ? { person: this.#slot('person', session.person) } : {}),
      ...(email ? { email: this.#slot('email', email), emailVerified: true } : {}),
      ...(session.idpSession ? { idpSession: this.#slot('sid', session.idpSession) } : {}),
      ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
    });
  }

  remove(localId: string): void | Promise<void> {
    return this.#inner.remove(localId);
  }

  byPerson(person: string, notAfter?: number): string[] | Promise<string[]> {
    return this.#inner.byPerson(this.#slot('person', person), notAfter);
  }

  byEmail(email: string, notAfter?: number): string[] | Promise<string[]> {
    return this.#inner.byEmail(this.#slot('email', email.toLowerCase()), notAfter);
  }

  byIdpSession(idpSession: string, notAfter?: number): string[] | Promise<string[]> {
    return this.#inner.byIdpSession(this.#slot('sid', idpSession), notAfter);
  }

  /** The inner index's; `undefined` (cannot) when it has none. The row's slot is the inner index's own. */
  dropUnreadable(row: UnreadableRow): boolean | undefined | Promise<boolean | undefined> {
    return this.#inner.dropUnreadable ? this.#inner.dropUnreadable(row) : undefined;
  }

  /** The inner index's, when it has one; otherwise `undefined`, and the receiver finds the owners itself. */
  byOwnersOfIdpSession(idpSession: string, notAfter?: number): string[] | Promise<string[]> | undefined {
    return this.#inner.byOwnersOfIdpSession?.(this.#slot('sid', idpSession), notAfter);
  }
}

/** What a GNAP subject says about the session, for the index. */
export function trackedFromPerson(localId: string, person: { sub: string; email?: string | undefined; emailVerified?: boolean | undefined; sid?: string | undefined }, expiresAt?: Date): TrackedSession {
  return {
    localId,
    person: person.sub,
    ...(person.email ? { email: person.email } : {}),
    ...(person.email && person.emailVerified === true ? { emailVerified: true } : {}),
    ...(person.sid ? { idpSession: person.sid } : {}),
    ...(expiresAt ? { expiresAt } : {}),
  };
}
