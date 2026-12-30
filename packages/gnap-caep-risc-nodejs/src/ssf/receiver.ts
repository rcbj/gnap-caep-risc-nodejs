// A Shared Signals receiver for a server-side GNAP client (OpenID SSF 1.0, RFC 8936 poll delivery):
// the application's one stream carries CAEP and RISC events about every person who approved a grant
// to it, and each event is turned into the application's own sessions to end.
//
//   start()       finds the transmitter, finds this application's poll stream or creates it, and polls;
//   track()       after a sign-in: this local session belongs to this person and this provider session;
//   untrack()     after a sign-out;
//   onEndSessions the application's callback: these local sessions must end now;
//   on(type)      the application's handler for an event type.
//
// Authentication is the caller's headers for each request. A GNAP client passes `Authorization: GNAP`
// and the key proof, and the headers function is given the method, the URL and the body so a signature
// can cover the Content-Digest. Mutual TLS is the `tls` certificate on the same connection. Every SET
// is verified — signature against the transmitter's JWKS, iss, aud, typ — before anything acts on it,
// and acknowledged only once handled.

import { wellKnownUrls } from '../discovery.ts';
import { GnapError } from '../errors.ts';
import { send, type TlsOptions } from '../http.ts';
import { applicationOf, eventStreamValue, POLICIES_CHANGED_EVENT, wantsEvents, type EmbeddedPep } from '../pep.ts';
import { trimTrailingSlashes } from '../text.ts';
import { DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, EVENT, subjectOf, type SubjectRef } from './events.ts';
import { verifyCompactJws, type Jwk } from './jws.ts';
import { HashedSessionIndex, MemorySessionIndex, SessionLookupMiss, type SessionIndex, type TrackedSession, type UnreadableRow } from './session-index.ts';
import { wholeSecond, type CacheKeyProvider } from '../cache.ts';

const POLL_METHOD = 'urn:ietf:rfc:8936';

/**
 * The type of the {@link SignalEvent} `onEndSessions` is given when the session index had to drop a
 * live row at its size bound: the session it named ends too, since no event could find it any more.
 * Not a Shared Signals event: nothing was received, and its `jti` is empty.
 */
export const SESSION_INDEX_EVICTED = 'urn:iya:gnap-caep-risc:session-index-evicted';

/** How many handled SET `jti`s are remembered, so a redelivery of one is acknowledged without acting twice. */
const APPLIED_REMEMBERED = 10_000;

/** How long a SET that could not be applied is left for redelivery before it is refused and retried here. */
const RETRY_WINDOW_MS = 15 * 60_000;
/** How far after a SET's `iat` a session may have been tracked and still be ended by its retry. */
const RETRY_CLOCK_SKEW_MS = 60_000;
/** How many events that could not be applied are kept to be retried at each poll. */
const RETRY_LIST_SIZE = 10_000;
/** How many SETs that are waiting for redelivery are remembered, with when they first failed. */
const FAILURE_TRACK_SIZE = 10_000;
/** At most this many retry-list entries are tried at one poll... */
const RETRY_BUDGET_ENTRIES = 100;
/** ...or for this long, whichever comes first; the next poll goes on from the first one not tried. */
const RETRY_BUDGET_MS = 2_000;
/** The retry deadline's stand-in for the token cache's absolute lifetime when it is off. */
const RETRY_LIFETIME_WHEN_OFF_MS = 30 * 24 * 60 * 60_000;
/** Added to every retry deadline. */
const RETRY_DEADLINE_SLACK_MS = 60_000;

/** One event of a SET, as it is applied: on its delivery, and again from the retry list. */
interface PendingEvent {
  jti: string;
  type: string;
  body: Record<string, unknown>;
  subject: SubjectRef;
  iat?: number | undefined;
  txn?: string | undefined;
  /**
   * On the retry list only: the index rows this event's lookup could not open when it was first
   * listed (an empty list when it opened them all). The retry removes those, and only while each still
   * carries the same sign-in marker. `missing` when no lookup has listed the person yet: the first one
   * that does becomes the capture.
   */
  captured?: UnreadableRow[] | 'missing';
  /**
   * On the retry list only: when it is dropped unapplied, epoch milliseconds. The SET's first failure
   * plus `retryWindowMs`, the token cache's absolute lifetime (30 days when that is off) and 60 seconds.
   */
  deadline?: number;
}

/** A SET waiting for redelivery: when it first failed, the event types applied, and the rows each event could not open then. */
interface Failing {
  at: number;
  done: Set<string>;
  captured: Map<string, UnreadableRow[]>;
}

/**
 * A SET that could not be applied because a store or a key could not be read or written. For up to
 * `retryWindowMs` after its first failure it is neither acknowledged nor reported as an error, so the
 * transmitter delivers it again (RFC 8936 section 2.4). `pending` are its events not yet applied.
 */
class Redeliver extends Error {
  pending: PendingEvent[] = [];
  /** The event types of the SET that were applied before this one failed. */
  done = new Set<string>();
  /** The index rows the failing event's lookup could not open; `undefined` when the lookup listed nothing. */
  captured: UnreadableRow[] | undefined;
}

/**
 * The `error` code of an error answer, for a message: never the body itself, which may carry SETs or
 * anything else the transmitter put there. Only a short token of safe characters is shown.
 */
function errorCodeOf(json: unknown): string {
  const code = json && typeof json === 'object' ? (json as { error?: unknown }).error : undefined;
  return typeof code === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(code) ? `: ${code}` : '';
}

/** What the headers function is signing or otherwise authenticating. */
export interface SignedRequest {
  method: string;
  url: string;
  /** The exact body that will be sent, when there is one. */
  body?: string;
}

/** One verified event, as handed to the application. */
export interface SignalEvent {
  /** The event type URI. */
  type: string;
  /** The event's own members (`initiating_entity`, `reason_admin`, `credential_type`, ...). */
  payload: Record<string, unknown>;
  /** Who and what it is about. */
  subject: SubjectRef;
  /** The SET's `jti`. */
  jti: string;
  iat?: number | undefined;
  txn?: string | undefined;
  /** The local sessions it names, whether or not they were ended. */
  sessions: string[];
  /** Whether the receiver ended them (the type is in `endOn`). */
  ended: boolean;
}

export interface SignalsReceiverOptions {
  /** The transmitter's issuer. Its configuration is read from `/.well-known/ssf-configuration`. */
  transmitter: string;
  /** TLS for every call: `ca` to trust, and `cert` + `key` to present (mutual TLS). */
  tls?: TlsOptions;
  /**
   * Headers for every call. A GNAP access token is `Authorization: GNAP <token>` plus the key proof.
   * The argument is the request about to be sent, so the proof can cover its body.
   */
  headers?: (request: SignedRequest) => Record<string, string> | Promise<Record<string, string>>;
  /** The event types to ask for. Default: the CAEP session and credential events and the RISC account events. */
  eventsRequested?: readonly string[];
  /** The event types that end the matching local sessions. */
  endOn?: readonly string[];
  /** Called with the local sessions an event ends. End them in the application's session store. */
  onEndSessions: (localIds: string[], event: SignalEvent) => void | Promise<void>;
  /** The session index. The default is this process's memory, keyed by HMAC slots and sealed. */
  sessionIndex?: SessionIndex;
  /**
   * The key session-index slots are made with. With the default index: the key it seals and names
   * rows with (default random, in memory). With an application's `sessionIndex`: the receiver hands
   * that index HMAC-SHA-256 slots in place of the subject, the email and the provider session. Without
   * it an application's index gets them as they are, and the receiver warns once.
   */
  cacheKeyProvider?: CacheKeyProvider;
  /**
   * The GNAP client whose cached token rotations an ending event should drop, so a grant of the
   * person (or provider session) it names is not handed a new token afterwards. Pass the client
   * whose grants the tracked sessions hold.
   */
  client?: {
    forget(subject: SubjectRef, eventType?: string, notAfter?: number): void;
    /** The token cache's absolute lifetime, in milliseconds (`0`: off); bounds how long a signal is retried. */
    readonly absoluteLifetime?: number;
  };
  /** A description of the stream, shown at the transmitter. */
  description?: string;
  /** How long to wait between polls when nothing was waiting, in milliseconds. Default 5000. */
  pollIntervalMs?: number;
  /** At most this many SETs per poll. Default 50. */
  maxEvents?: number;
  /**
   * How long a SET whose sessions could not be looked up or removed (a store or key error) is left
   * unacknowledged, for the transmitter to deliver again, in milliseconds. After that it is refused
   * with `setErrs` and its events are kept here and applied again at the start of every poll until
   * they succeed. Default 900000 (15 minutes).
   */
  retryWindowMs?: number;
  /** At most this many events are kept to be applied again; when it is full the oldest is dropped, and logged. Default 10000. */
  retryListSize?: number;
  /**
   * How far after a SET's `iat` a session may have been tracked (or a rotation kept) and still be
   * ended when the event is applied again from the retry list, in milliseconds. The transmitter's
   * clock and this one can differ, and ending a sign-in once more is the safer error than missing a
   * revocation. Default 60000; `0` turns the tolerance off.
   */
  retryClockSkewMs?: number;
  /**
   * How many SETs waiting for redelivery are remembered with when they first failed. A SET pushed
   * out of that list is treated as past its window: if it fails again it is refused and its events
   * go on the retry list at once. Default 10000.
   */
  failureTrackSize?: number;
  /** The clock, for the retry window. Tests move it. */
  now?: () => number;
  /** Where the receiver logs. Default console. */
  log?: Pick<Console, 'info' | 'warn' | 'error'>;
  /**
   * Called when the transmitter answers 401 to any call (a poll, or a stream call), with a
   * {@link GnapError} whose `status` is 401. The access token `headers` presents is no longer
   * accepted: revoked, expired, or its grant finalized. Drop it here, so the next call's `headers`
   * presents a new one. The failed poll is retried after `pollIntervalMs`, not after the back-off.
   * Without this callback a 401 is only logged, and every poll fails the same way.
   */
  onUnauthorized?: (err: GnapError) => void | Promise<void>;
}

interface Configuration {
  issuer: string;
  jwks_uri: string;
  configuration_endpoint: string;
  verification_endpoint?: string;
  add_subject_endpoint?: string;
  remove_subject_endpoint?: string;
  delivery_methods_supported?: string[];
}

interface StreamConfig {
  stream_id: string;
  aud?: string | string[];
  delivery?: { method?: string; endpoint_url?: string };
  events_delivered?: string[];
  events_requested?: string[];
}

export class SignalsReceiver {
  readonly #options: SignalsReceiverOptions & {
    eventsRequested: readonly string[];
    endOn: readonly string[];
    pollIntervalMs: number;
    maxEvents: number;
    log: Pick<Console, 'info' | 'warn' | 'error'>;
    transmitter: string;
  };
  readonly #index: SessionIndex;
  #config: Configuration | undefined;
  #stream: StreamConfig | undefined;
  #keys: Jwk[] = [];
  #keysAt = 0;
  #timer: NodeJS.Timeout | undefined;
  #running = false;
  #ack: string[] = [];
  #errs: Record<string, { err: string; description: string }> = {};
  #inflight: Promise<boolean> | undefined;
  readonly #handlers = new Map<string, Array<(event: SignalEvent) => void | Promise<void>>>();
  readonly #tracked = new Map<string, TrackedSession>();
  /** When each tracked session was tracked, so an event applied again later ends only older ones. */
  readonly #trackedAt = new Map<string, number>();
  /** SET `jti`s already handled, oldest first, so a redelivery is acknowledged and not applied again. */
  readonly #applied = new Set<string>();
  /** SETs left for redelivery: when each first failed, and the event types of it already applied. Oldest first. */
  readonly #failing = new Map<string, Failing>();
  /** SETs pushed out of {@link #failing} by its bound: past their window, whenever they come again. Oldest first. */
  readonly #overdue = new Map<string, Failing>();
  /** Whether the retry budget's log line has been written since the list last fitted in one budget. */
  #budgetLogged = false;
  /** Events of refused SETs, applied again at the start of every poll until they succeed. Oldest first. */
  readonly #retryList: PendingEvent[] = [];
  /** Subjects the transmitter has been told to add, by their JSON. */
  readonly #added = new Set<string>();
  /** Subjects whose Add Subject failed, retried before the next poll. */
  readonly #retry = new Map<string, { subject: Record<string, string>; what: string }>();
  /** Subjects kept on the stream whoever is signed in: the application its PEP hears about. */
  readonly #pinned = new Set<string>();
  /** The last Add or Remove Subject queued for each subject; the next one waits for it. */
  readonly #subjectQueue = new Map<string, Promise<void>>();
  #starting: Promise<void> | undefined;
  /** Bumped by every start and stop: a poll loop or a start from an earlier generation stops itself. */
  #generation = 0;
  #eventsRequested: string[];
  #addSubjects = true;
  #pep: EmbeddedPep | undefined;
  /** The stream state a good poll restores. A failed poll reports `down` without replacing this. */
  #pepStream: 'requested' | 'excluded' | undefined;

  constructor(options: SignalsReceiverOptions) {
    if (!options || typeof options.onEndSessions !== 'function') throw new GnapError('config', 'onEndSessions is required');
    if (!/^https?:\/\//.test(options.transmitter ?? '')) throw new GnapError('config', 'transmitter must be an http(s) URL');
    this.#options = {
      eventsRequested: DEFAULT_EVENTS_REQUESTED,
      endOn: DEFAULT_ENDING_EVENTS,
      pollIntervalMs: 5000,
      maxEvents: 50,
      log: console,
      ...options,
      transmitter: trimTrailingSlashes(options.transmitter),
    };
    if (!options.sessionIndex) {
      this.#index = new MemorySessionIndex(options.cacheKeyProvider ? { cacheKeyProvider: options.cacheKeyProvider } : {});
    } else if (options.sessionIndex instanceof MemorySessionIndex) {
      // It seals and names its own rows with its own key; several receivers may share it.
      this.#index = options.sessionIndex;
    } else if (options.cacheKeyProvider) {
      this.#index = new HashedSessionIndex(options.sessionIndex, options.cacheKeyProvider);
    } else {
      this.#index = options.sessionIndex;
      this.#options.log.warn('ssf: the application\'s sessionIndex is given subjects, emails and provider session ids as they are; set cacheKeyProvider to give it HMAC slots instead');
    }
    this.#eventsRequested = [...(options.eventsRequested ?? DEFAULT_EVENTS_REQUESTED)];
    if (this.#index instanceof MemorySessionIndex) this.#index.onEvict((localId) => this.#evicted(localId));
  }

  /** A live row the index's size bound dropped: the session it named is ended, since no event can find it now. */
  #evicted(localId: string | undefined): void {
    if (localId === undefined) {
      this.#options.log.error('ssf: the session index dropped a live row it could not read at its size bound; raise its max');
      return;
    }
    // The receiver that tracked the session ends it; another receiver sharing the index leaves it.
    const gone = this.#tracked.get(localId);
    if (!gone) return;
    this.#tracked.delete(localId);
    this.#trackedAt.delete(localId);
    const event: SignalEvent = { type: SESSION_INDEX_EVICTED, payload: {}, subject: {}, jti: '', sessions: [localId], ended: true };
    void (async () => {
      try {
        await this.#options.onEndSessions([localId], event);
      } catch (err) {
        this.#options.log.error(`ssf: onEndSessions threw for a session the index had to drop: ${(err as Error).message}`);
      }
      await this.#syncSessions([gone]);
    })();
  }

  /** The stream the receiver is polling, once started. */
  get stream(): Readonly<StreamConfig> | undefined {
    return this.#stream;
  }

  /** Add Subject and Remove Subject. Default true. Set before {@link SignalsReceiver.start}. */
  setAddSubjects(addSubjects: boolean): void {
    this.#addSubjects = addSubjects;
  }

  /**
   * The embedded PEP whose policy events ride this stream. Call before
   * {@link SignalsReceiver.start}. A PEP that does not want events (not
   * local, and no Permit cache) is ignored. The application's opaque subject
   * is added when the stream starts and is never removed.
   */
  usePep(pep: EmbeddedPep | undefined): void {
    if (!pep || !wantsEvents(pep)) {
      this.#pep = undefined;
      return;
    }
    this.#pep = pep;
    if (!this.#eventsRequested.includes(POLICIES_CHANGED_EVENT)) this.#eventsRequested.push(POLICIES_CHANGED_EVENT);
    this.on(POLICIES_CHANGED_EVENT, (event) => {
      try {
        pep.onPolicyEvent?.(event.payload);
      } catch (err) {
        this.#options.log.error(`ssf: the PEP refused a policy event (SET ${event.jti} is still acknowledged): ${(err as Error).message}`);
      }
    });
  }

  /** Remembers a local session after a sign-in, and asks the transmitter to add that subject. */
  async track(session: TrackedSession): Promise<void> {
    const replaced = this.#tracked.get(session.localId);
    const replacedAt = this.#trackedAt.get(session.localId);
    // Tracked before the index write, so an untrack racing this one sees it; taken back if the write fails.
    this.#tracked.set(session.localId, session);
    // Tracked again (a refresh of the same sign-in): it keeps the time it was first tracked.
    this.#trackedAt.set(session.localId, replacedAt ?? (this.#options.now ?? Date.now)());
    try {
      // An email is matched only when verified: an index is given one only then.
      const { email: _email, ...unmailed } = session;
      await this.#index.add(session.emailVerified === true ? session : unmailed);
    } catch (err) {
      if (this.#tracked.get(session.localId) === session) {
        if (replaced) {
          this.#tracked.set(session.localId, replaced);
          if (replacedAt !== undefined) this.#trackedAt.set(session.localId, replacedAt);
        } else {
          this.#tracked.delete(session.localId);
          this.#trackedAt.delete(session.localId);
        }
      }
      throw err;
    }
    await this.#syncSessions(replaced ? [replaced, session] : [session]);
  }

  /** Forgets a local session, after a sign-out, and removes its subject when no sign-in still maps to it. */
  async untrack(localId: string): Promise<void> {
    const gone = this.#tracked.get(localId);
    this.#tracked.delete(localId);
    this.#trackedAt.delete(localId);
    await this.#index.remove(localId);
    if (gone) await this.#syncSessions([gone]);
  }

  /** Adds a handler for one event type (`EVENT.*`), or `*` for every event. */
  on(type: string, handler: (event: SignalEvent) => void | Promise<void>): this {
    const list = this.#handlers.get(type) ?? [];
    list.push(handler);
    this.#handlers.set(type, list);
    return this;
  }

  async #call(method: string, url: string, body?: unknown): Promise<{ status: number; json: unknown }> {
    const text = body === undefined ? undefined : JSON.stringify(body);
    const extra = await this.#options.headers?.({ method, url, ...(text !== undefined ? { body: text } : {}) }) ?? {};
    const headers: Record<string, string> = { accept: 'application/json', ...extra };
    if (text !== undefined && !headers['content-type'] && !headers['Content-Type']) headers['content-type'] = 'application/json';
    const answer = await send(url, { method, headers, ...(text !== undefined ? { body: text } : {}) }, this.#options.tls ?? {}, 'ssf');
    let json: unknown;
    if (answer.body) {
      try {
        json = JSON.parse(answer.body);
      } catch {
        json = answer.body;
      }
    }
    if (answer.status === 401) await this.#unauthorized(method, url, json);
    return { status: answer.status, json };
  }

  /** Tells the application that the transmitter refused the access token (see `onUnauthorized`). */
  async #unauthorized(method: string, url: string, json: unknown): Promise<void> {
    const handler = this.#options.onUnauthorized;
    if (!handler) return;
    const err = new GnapError('ssf', `${method} ${url} answered 401: ${clip(json)}`, { status: 401 });
    try {
      await handler(err);
    } catch (thrown) {
      this.#options.log.error(`ssf: onUnauthorized threw: ${(thrown as Error).message}`);
    }
  }

  async #discover(): Promise<Configuration> {
    const urls = wellKnownUrls(this.#options.transmitter, 'ssf-configuration');
    let last = new GnapError('ssf', `no transmitter configuration at ${urls.join(' or ')}`);
    for (const url of urls) {
      const answer = await this.#call('GET', url);
      const doc = answer.json as Configuration;
      if (answer.status === 404 && url !== urls[urls.length - 1]) continue;
      if (answer.status !== 200 || !doc || typeof doc !== 'object' || !doc.configuration_endpoint || !doc.jwks_uri) {
        last = new GnapError('ssf', `${url} answered ${answer.status} without a usable transmitter configuration`);
        continue;
      }
      if (doc.delivery_methods_supported && !doc.delivery_methods_supported.includes(POLL_METHOD)) {
        throw new GnapError('ssf', 'the transmitter does not offer poll delivery (RFC 8936)');
      }
      return doc;
    }
    throw last;
  }

  async #jwks(force = false): Promise<Jwk[]> {
    if (!force && this.#keys.length && Date.now() - this.#keysAt < 3_600_000) return this.#keys;
    const answer = await this.#call('GET', this.#config!.jwks_uri);
    const keys = (answer.json as { keys?: Jwk[] })?.keys;
    if (answer.status !== 200 || !Array.isArray(keys)) throw new GnapError('ssf', `the transmitter's JWKS answered ${answer.status}`);
    this.#keys = keys;
    this.#keysAt = Date.now();
    return keys;
  }

  /** Finds this receiver's poll stream, or creates it. */
  async #ensureStream(): Promise<StreamConfig> {
    const endpoint = this.#config!.configuration_endpoint;
    const listed = await this.#call('GET', endpoint);
    if (listed.status === 200) {
      const all = Array.isArray(listed.json) ? listed.json as StreamConfig[] : listed.json ? [listed.json as StreamConfig] : [];
      const mine = all.find((stream) => stream?.delivery?.method === POLL_METHOD && stream.stream_id);
      if (mine) return this.#withRequestedEvents(mine, endpoint);
    } else if (listed.status !== 404) {
      throw new GnapError('ssf', `listing the streams at ${endpoint} answered ${listed.status}${errorCodeOf(listed.json)}`, { status: listed.status });
    }
    const created = await this.#call('POST', endpoint, {
      delivery: { method: POLL_METHOD },
      events_requested: this.#eventsRequested,
      ...(this.#options.description ? { description: this.#options.description } : {}),
    });
    const stream = created.json as StreamConfig;
    if ((created.status !== 200 && created.status !== 201) || !stream?.stream_id) {
      throw new GnapError('ssf', `creating a stream at ${endpoint} answered ${created.status}${errorCodeOf(created.json)}`, { status: created.status });
    }
    return stream;
  }

  /**
   * Finds the transmitter and the stream, then polls until {@link SignalsReceiver.stop}. Calls while
   * a start is in progress share it; a call once polling does nothing. A {@link SignalsReceiver.stop}
   * during the start makes it reject, and leaves nothing polling.
   */
  start(): Promise<void> {
    if (this.#running) return Promise.resolve();
    if (!this.#starting) {
      const starting = this.#startNow(++this.#generation);
      const clear = () => {
        if (this.#starting === starting) this.#starting = undefined;
      };
      starting.then(clear, clear);
      this.#starting = starting;
    }
    return this.#starting;
  }

  #stoppedWhileStarting(generation: number): void {
    if (generation !== this.#generation) throw new GnapError('ssf', 'the receiver was stopped while it was starting');
  }

  async #startNow(generation: number): Promise<void> {
    this.#config = await this.#discover();
    await this.#jwks(true);
    this.#stream = await this.#ensureStream();
    if (!this.#stream.delivery?.endpoint_url) throw new GnapError('ssf', 'the stream has no poll endpoint_url');
    if (this.#pep) {
      const carried = this.#carries(this.#stream, 'events_delivered') ?? this.#carries(this.#stream, 'events_requested') ?? true;
      this.#pepStream = carried ? 'requested' : 'excluded';
      this.#notePep(this.#pepStream);
    }
    if (this.#addSubjects && this.#pep) {
      const application = applicationOf(this.#pep);
      if (application) {
        const subject = { format: 'opaque', id: application };
        this.#pinned.add(JSON.stringify(subject));
        await this.#sync(subject, 'the application its PEP hears about');
      }
    }
    // Sessions tracked before the stream was known: their subjects are added now.
    await this.#syncSessions([...this.#tracked.values()]);
    this.#stoppedWhileStarting(generation);
    this.#running = true;
    this.#options.log.info(`ssf: polling stream ${this.#stream.stream_id} at ${this.#stream.delivery.endpoint_url}, delivering ${(this.#stream.events_delivered ?? []).length} event type(s)`);
    void this.#loop(generation);
  }

  /**
   * Stops polling. A poll in flight finishes, and its loop then ends instead of scheduling another.
   * Acknowledgements not yet sent go out on the next start's first poll.
   */
  stop(): void {
    this.#running = false;
    this.#generation += 1;
    this.#starting = undefined;
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = undefined;
    this.#notePep('down');
  }

  async #loop(generation: number): Promise<void> {
    if (!this.#running || generation !== this.#generation) return;
    let delay = this.#options.pollIntervalMs;
    await this.#retrySubjects();
    try {
      const more = await this.pollOnce();
      if (more) delay = 0;
    } catch (err) {
      this.#options.log.warn(`ssf: poll failed: ${(err as Error).message}`);
      // A 401 the application was told about is retried at the usual pace, with the token it replaced.
      const renewed = err instanceof GnapError && err.status === 401 && !!this.#options.onUnauthorized;
      delay = renewed ? this.#options.pollIntervalMs : Math.min(this.#options.pollIntervalMs * 4, 60_000);
    }
    if (this.#running && generation === this.#generation) {
      if (this.#timer) clearTimeout(this.#timer);
      this.#timer = setTimeout(() => void this.#loop(generation), delay);
      this.#timer.unref();
    }
  }

  /**
   * One poll. A call while a poll is in flight joins it: two overlapping polls would each be handed
   * every SET not yet acknowledged, and would handle each twice.
   */
  pollOnce(): Promise<boolean> {
    this.#inflight ??= this.#pollOwned().finally(() => {
      this.#inflight = undefined;
    });
    return this.#inflight;
  }

  async #pollOwned(): Promise<boolean> {
    try {
      const more = await this.#pollNow();
      this.#notePep(this.#pepStream);
      return more;
    } catch (err) {
      this.#notePep('down');
      throw err;
    }
  }

  async #pollNow(): Promise<boolean> {
    await this.#retryEvents();
    const url = this.#stream!.delivery!.endpoint_url!;
    const ack = this.#ack.splice(0);
    const setErrs = this.#errs;
    this.#errs = {};
    const answer = await this.#call('POST', url, {
      maxEvents: this.#options.maxEvents,
      returnImmediately: true,
      ...(ack.length ? { ack } : {}),
      ...(Object.keys(setErrs).length ? { setErrs } : {}),
    });
    if (answer.status !== 200) {
      this.#ack.unshift(...ack);
      Object.assign(this.#errs, setErrs);
      throw new GnapError('ssf', `the poll answered ${answer.status}${errorCodeOf(answer.json)}`, { status: answer.status });
    }
    const body = (answer.json ?? {}) as { sets?: Record<string, string>; moreAvailable?: boolean };
    for (const [jti, token] of Object.entries(body.sets ?? {})) {
      if (this.#applied.has(jti)) {
        // Delivered again after it was handled (its acknowledgement was lost): acknowledged, not applied twice.
        this.#ack.push(jti);
        continue;
      }
      try {
        await this.#handle(jti, token);
        this.#failing.delete(jti);
        this.#overdue.delete(jti);
        this.#applied.add(jti);
        if (this.#applied.size > APPLIED_REMEMBERED) this.#applied.delete(this.#applied.values().next().value!);
        this.#ack.push(jti);
      } catch (err) {
        if (err instanceof Redeliver) {
          this.#deferred(jti, err);
          continue;
        }
        const description = (err as Error).message;
        this.#options.log.warn(`ssf: SET ${jti} refused: ${description}`);
        this.#errs[jti] = { err: err instanceof GnapError && err.code === 'signature' ? 'invalid_key' : 'invalid_request', description };
      }
    }
    return !!body.moreAvailable;
  }

  /**
   * A SET that could not be applied. Within the retry window it is left unacknowledged and is not
   * refused, so it is delivered again. After the window it is refused with `setErrs`, and the events
   * of it not yet applied go on the retry list. One log line per SET, naming nothing.
   */
  #deferred(jti: string, err: Redeliver): void {
    const now = (this.#options.now ?? Date.now)();
    const overdue = this.#overdue.get(jti);
    const window = this.#options.retryWindowMs ?? RETRY_WINDOW_MS;
    // A SET issued longer ago than the window is past it whether or not this receiver saw it fail before.
    const iat = err.pending.find((one) => one.iat !== undefined)?.iat;
    const stale = iat !== undefined && now - iat * 1000 > window;
    const first = (): Failing => ({
      at: now, done: err.done,
      captured: new Map(err.captured === undefined ? [] : [[err.pending[0]?.type ?? '', err.captured]]),
    });
    const failing = this.#failing.get(jti) ?? overdue ?? (stale ? first() : undefined);
    if (stale && !this.#failing.has(jti) && !overdue) {
      this.#options.log.warn('ssf: a signal could not be applied to the session index; it is refused and retried by the receiver');
    }
    if (!failing) {
      this.#options.log.warn('ssf: a signal could not be applied to the session index; it is left for redelivery and retried');
      this.#failing.set(jti, first());
      const max = this.#options.failureTrackSize ?? FAILURE_TRACK_SIZE;
      while (this.#failing.size > max) {
        // Pushed out, but not forgotten: a later failure of it is past its window, not given a new one.
        const [oldest, entry] = this.#failing.entries().next().value!;
        this.#failing.delete(oldest);
        this.#overdue.set(oldest, entry);
      }
      while (this.#overdue.size > max) this.#overdue.delete(this.#overdue.keys().next().value!);
      return;
    }
    failing.done = err.done;
    // What a later event of the SET could not open is captured at its own first failure.
    const type = err.pending[0]?.type;
    // The first delivery that manages to list the person makes the capture.
    if (type !== undefined && !failing.captured.has(type) && err.captured !== undefined) failing.captured.set(type, err.captured);
    if (!overdue && !stale && now - failing.at < window) return;
    this.#failing.delete(jti);
    this.#overdue.delete(jti);
    this.#errs[jti] = { err: 'invalid_request', description: 'the signal could not be applied; it is retried by the receiver' };
    // A retry ends nothing newer than the SET's first failure, whatever its iat says (or when it has none).
    const failedAt = Math.floor(failing.at / 1000);
    // Past the token cache's absolute lifetime nothing the event could end is still held.
    const lifetime = this.#options.client?.absoluteLifetime || RETRY_LIFETIME_WHEN_OFF_MS;
    const deadline = failing.at + window + lifetime + RETRY_DEADLINE_SLACK_MS;
    for (const event of err.pending) {
      this.#remember({
        ...event, iat: Math.min(event.iat ?? failedAt, failedAt), captured: failing.captured.get(event.type) ?? 'missing', deadline,
      });
    }
  }

  #remember(event: PendingEvent): void {
    this.#retryList.push(event);
    const max = this.#options.retryListSize ?? RETRY_LIST_SIZE;
    if (this.#retryList.length > max) {
      this.#retryList.splice(0, this.#retryList.length - max);
      this.#options.log.error('ssf: the retry list of signals not yet applied is full; the oldest was dropped');
    }
  }

  /** Applies again every event of a refused SET, in order; one that succeeds leaves the list. */
  /**
   * Applies the retry list again, within a budget: at most {@link RETRY_BUDGET_ENTRIES} entries or
   * {@link RETRY_BUDGET_MS}, whichever comes first. Each entry tried and still failing moves to the
   * back, so the next poll goes on from the first one not tried. The budget running out is logged once,
   * until the list again fits in one.
   */
  async #retryEvents(): Promise<void> {
    const now = this.#options.now ?? Date.now;
    const started = now();
    // Past its deadline an event is dropped, not applied: one line per pass that drops any.
    const live = this.#retryList.filter((one) => one.deadline === undefined || one.deadline >= started);
    if (live.length !== this.#retryList.length) {
      this.#retryList.splice(0, this.#retryList.length, ...live);
      this.#options.log.error('ssf: signals on the retry list past their deadline were dropped unapplied');
    }
    const count = this.#retryList.length;
    for (let tried = 0; tried < count; tried += 1) {
      if (tried >= RETRY_BUDGET_ENTRIES || now() - started >= RETRY_BUDGET_MS) {
        if (!this.#budgetLogged) {
          this.#options.log.warn('ssf: the retry list is longer than one poll\'s budget; the rest is tried at the next poll');
          this.#budgetLogged = true;
        }
        return;
      }
      const event = this.#retryList.shift()!;
      try {
        await this.#apply(event, event.iat);
      } catch (err) {
        this.#retryList.push(event);
        if (err instanceof Redeliver) continue;
        throw err;
      }
    }
    this.#budgetLogged = false;
  }

  async #handle(jti: string, token: string): Promise<void> {
    let verified;
    try {
      verified = await verifyCompactJws(token, await this.#jwks());
    } catch (err) {
      if (!(err instanceof GnapError) || !/publishes no|signing key|does not verify/.test(err.message)) throw err;
      verified = await verifyCompactJws(token, await this.#jwks(true));
    }
    const { header, payload } = verified;
    if (header.typ !== undefined && String(header.typ).toLowerCase() !== 'secevent+jwt') {
      throw new GnapError('validation', `the SET's typ is ${String(header.typ)}`);
    }
    if (payload.iss !== this.#config!.issuer) throw new GnapError('validation', `the SET was issued by ${String(payload.iss)}, not ${this.#config!.issuer}`);
    const want = ([] as string[]).concat(this.#stream!.aud ?? []);
    const aud = ([] as unknown[]).concat(payload.aud ?? []).map(String);
    if (want.length && !aud.some((one) => want.includes(one))) throw new GnapError('validation', `the SET is for ${aud.join(', ')}, not this stream`);
    if (payload.jti !== undefined && payload.jti !== jti) throw new GnapError('validation', 'the SET\'s jti is not the one it was delivered under');
    const events = payload.events as Record<string, Record<string, unknown>> | undefined;
    if (!events || typeof events !== 'object' || !Object.keys(events).length) throw new GnapError('validation', 'the SET carries no events');

    const items: PendingEvent[] = Object.entries(events).map(([type, body]) => ({
      jti, type, body: body ?? {},
      subject: subjectOf(payload.sub_id ?? body?.subject, this.#config!.issuer),
      iat: typeof payload.iat === 'number' ? payload.iat : undefined,
      txn: typeof payload.txn === 'string' ? payload.txn : undefined,
    }));
    // A SET delivered again after one of its events failed: the events already applied are not run again.
    const failing = this.#failing.get(jti) ?? this.#overdue.get(jti);
    const done = failing?.done ?? new Set<string>();
    // Delivered again after it failed: it ends nothing newer than that first failure, as a retry does.
    const failedAt = failing ? Math.floor(failing.at / 1000) : undefined;
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i]!;
      if (done.has(item.type)) continue;
      try {
        await this.#apply(item, failedAt === undefined ? undefined : Math.min(item.iat ?? failedAt, failedAt));
      } catch (err) {
        if (err instanceof Redeliver) {
          err.pending = items.slice(i).filter((one) => !done.has(one.type));
          err.done = done;
        }
        throw err;
      }
      done.add(item.type);
    }
  }

  /**
   * Applies one event. The library's own removals come first: the client forgets the subject, and the
   * sessions leave the index. Then the application is told (`onEndSessions`); a callback that throws is
   * logged and the SET is still acknowledged. A failure of the library's own removals raises
   * {@link Redeliver} once the application has been told. A lookup that could open only some rows
   * still ends those, and then raises {@link Redeliver} for the rest. With `cutoff` (epoch seconds: an
   * event from the retry list, or a SET delivered again after it failed) it ends only the sessions
   * and kept rotations from at or before it, plus `retryClockSkewMs`.
   */
  async #apply(item: PendingEvent, cutoff?: number): Promise<void> {
    const state: { listed?: UnreadableRow[] } = {};
    try {
      await this.#applyListed(item, cutoff, state);
    } catch (err) {
      // A failure after the lookup listed the person carries what it could not open (or nothing).
      if (err instanceof Redeliver && err.captured === undefined) err.captured = state.listed;
      throw err;
    }
  }

  async #applyListed(item: PendingEvent, cutoff: number | undefined, state: { listed?: UnreadableRow[] }): Promise<void> {
    const { jti, type, body, subject } = item;
    // One bound for every comparison: the index lookups, the client's kept rotations and this receiver's own sessions.
    const notAfter = cutoff !== undefined
      ? cutoff * 1000 + (this.#options.retryClockSkewMs ?? RETRY_CLOCK_SKEW_MS)
      : undefined;
    let missed: Redeliver | undefined;
    let sessions: string[];
    try {
      sessions = await this.#store(`looking up the sessions of ${type}`, () => this.#sessionsFor(type, subject, notAfter));
      state.listed = [];
      // A retry whose capture was missing: this first listing is it, and it held every row.
      if (item.captured === 'missing') item.captured = [];
    } catch (err) {
      const miss = err instanceof Redeliver && err.cause instanceof SessionLookupMiss ? err.cause : undefined;
      if (!miss) throw err;
      sessions = miss.found;
      state.listed = miss.unreadable;
      const index = this.#index;
      const drop = index.dropUnreadable ? (row: UnreadableRow) => index.dropUnreadable!(row) : undefined;
      if (item.captured === 'missing') {
        // A retry whose capture was missing: this first listing becomes the capture, and the rows it
        // could not open are removed by marker at a later retry, not now.
        item.captured = miss.unreadable;
        missed = err as Redeliver;
        missed.captured = miss.unreadable;
      } else if (item.captured !== undefined) {
        // Past the redelivery bound: the rows captured at the first failure go, each only while it
        // still carries the sign-in marker it had then. Any other row it cannot open (a sign-in since,
        // or a row it did not capture) is kept, and does not hold the event back. A captured row the
        // index cannot remove at all (no dropUnreadable, or one that answers undefined) keeps the
        // event on the retry list until it is removed or the event's deadline drops it.
        const captured = new Set(item.captured.map((one) => `${one.slot}\u0000${one.marker}`));
        let unhandled = false;
        for (const one of miss.unreadable) {
          if (!captured.has(`${one.slot}\u0000${one.marker}`)) continue;
          if ((drop ? await drop(one) : undefined) === undefined) unhandled = true;
        }
        if (unhandled) missed = err as Redeliver;
      } else {
        missed = err as Redeliver;
        missed.captured = miss.unreadable;
      }
    }
    if (notAfter !== undefined) sessions = sessions.filter((id) => wholeSecond(this.#trackedAt.get(id) ?? -Infinity) <= notAfter);
    const ending = this.#options.endOn.includes(type);
    if (ending && this.#options.client) {
      // Before the application ends its sessions: a rotation of theirs in flight is not kept. Only a
      // session-revoked is narrowed to its provider session; every other event names the person.
      const client = this.#options.client;
      // A subject naming only a provider session: the people found to hold it are forgotten too.
      const sidOnly = type !== EVENT.sessionRevoked && !subject.person && !subject.email && !!subject.idpSession;
      const named = type === EVENT.sessionRevoked
        ? [subject]
        : [this.#personOf(subject), ...(sidOnly ? this.#ownersTracked(sessions) : [])];
      for (const one of named) await this.#store(`forgetting the subject of ${type}`, () => client.forget(one, type, notAfter));
    }
    const ends = ending && sessions.length > 0;
    const event: SignalEvent = { type, payload: body, subject, jti, sessions, ended: ends, iat: item.iat, txn: item.txn };
    if (ends) {
      // Every session that can be removed is, past any that cannot; the failure is raised once, at the end.
      const gone: TrackedSession[] = [];
      const removed: string[] = [];
      for (const id of sessions) {
        try {
          await this.#store(`removing a session ended by ${type}`, () => this.#index.remove(id));
        } catch (err) {
          missed ??= err as Redeliver;
          continue;
        }
        removed.push(id);
        const one = this.#tracked.get(id);
        if (one) gone.push(one);
        this.#tracked.delete(id);
        this.#trackedAt.delete(id);
      }
      // When something failed, the application is told exactly the sessions that left the index: a
      // redelivery finds only the others, so these would never be reported again.
      const told = missed ? removed : sessions;
      if (missed) event.sessions = removed;
      try {
        if (told.length) await this.#options.onEndSessions(told, event);
      } catch {
        this.#options.log.error('ssf: onEndSessions threw; the library ended the sessions in its own index and the signal is still acknowledged');
        event.ended = false;
      }
      await this.#syncSessions(gone);
    }
    if (missed) throw missed;
    for (const handler of [...(this.#handlers.get(type) ?? []), ...(this.#handlers.get('*') ?? [])]) {
      try {
        await handler(event);
      } catch (err) {
        this.#options.log.error(`ssf: a handler for ${type} threw (SET ${jti} is still acknowledged): ${(err as Error).message}`);
      }
    }
  }

  /**
   * Runs a session index or client call for an event. Any failure there — a store error, a key
   * provider that is unavailable, a row under a key this process does not hold — leaves the SET
   * unacknowledged so it is delivered again, rather than acknowledging an event that was not applied.
   */
  async #store<T>(what: string, call: () => T | Promise<T>): Promise<T> {
    try {
      return await call();
    } catch (err) {
      const code = err instanceof GnapError ? ` (${err.code})` : '';
      throw new Redeliver(`${what} failed${code}`, { cause: err });
    }
  }

  /** The person a subject names, without its provider session; the session alone when it names nobody else. */
  #personOf(subject: SubjectRef): SubjectRef {
    if (!subject.person && !subject.email) return subject;
    return { ...(subject.person ? { person: subject.person } : {}), ...(subject.email ? { email: subject.email } : {}) };
  }

  /**
   * The local sessions an event names. Only a CAEP session-revoked with a provider session is narrowed
   * to the local sessions started from it. Every other event — an account, a credential, a RISC
   * sessions-revoked — names every local session of the person (by subject, then email), even when its
   * complex subject also carries a session. A subject that names only a provider session ends every
   * session of each person who holds a session under it, together with that provider session's own;
   * when nobody holds one, that provider session's own only.
   */
  async #sessionsFor(type: string, subject: SubjectRef, notAfter?: number): Promise<string[]> {
    if (type === EVENT.verification || type === EVENT.streamUpdated) return [];
    if (type === EVENT.sessionRevoked && subject.idpSession) return this.#index.byIdpSession(subject.idpSession, notAfter);
    if (subject.person) return this.#index.byPerson(subject.person, notAfter);
    if (subject.email) return this.#byEmail(subject.email, notAfter);
    if (subject.idpSession) return this.#ownersOf(subject.idpSession, notAfter);
    return [];
  }

  /**
   * The index's answer by email, without any session this receiver tracked whose email was not
   * verified: an email is matched only when verified. A session another process tracked is kept, as
   * the index answers it.
   */
  async #byEmail(email: string, notAfter?: number): Promise<string[]> {
    const verifiedOnly = (ids: string[]): string[] => ids.filter((id) => {
      const one = this.#tracked.get(id);
      return !one || one.emailVerified === true;
    });
    try {
      return verifiedOnly(await this.#index.byEmail(email, notAfter));
    } catch (err) {
      if (err instanceof SessionLookupMiss) throw new SessionLookupMiss(verifiedOnly(err.found), err.unreadable);
      throw err;
    }
  }

  /**
   * An account-wide event that names only a provider session: every session of each person who holds
   * a session under it, and its own sessions. With no owner found, only its own sessions.
   */
  async #ownersOf(idpSession: string, notAfter?: number): Promise<string[]> {
    const index = this.#index;
    const viaIndex = await index.byOwnersOfIdpSession?.(idpSession, notAfter);
    if (viaIndex !== undefined) return viaIndex;
    const out = new Set<string>();
    const unreadable = new Map<string, UnreadableRow>();
    let miss: SessionLookupMiss | undefined;
    const collect = async (lookup: () => string[] | Promise<string[]>): Promise<void> => {
      try {
        for (const id of await lookup()) out.add(id);
      } catch (err) {
        if (!(err instanceof SessionLookupMiss)) throw err;
        for (const id of err.found) out.add(id);
        for (const one of err.unreadable) unreadable.set(one.slot, one);
        miss = err;
      }
    };
    await collect(() => index.byIdpSession(idpSession, notAfter));
    for (const owner of this.#ownersTracked([...out])) {
      if (owner.person) await collect(() => index.byPerson(owner.person!, notAfter));
      else if (owner.email) await collect(() => this.#byEmail(owner.email!, notAfter));
    }
    if (miss) throw new SessionLookupMiss([...out], [...unreadable.values()]);
    return [...out];
  }

  /** The people (or, with no person, the emails) of the sessions among `ids` this receiver tracked. */
  #ownersTracked(ids: string[]): SubjectRef[] {
    const seen = new Set<string>();
    const out: SubjectRef[] = [];
    for (const id of ids) {
      const one = this.#tracked.get(id);
      const owner: SubjectRef | undefined = one?.person ? { person: one.person } : one?.email && one.emailVerified === true ? { email: one.email } : undefined;
      if (!owner) continue;
      const key = JSON.stringify(owner);
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(owner);
    }
    return out;
  }

  /** Asks the transmitter for a verification event (SSF 1.0 section 8.1.4.2). */
  async verify(state?: string): Promise<void> {
    const endpoint = this.#config?.verification_endpoint;
    if (typeof endpoint !== 'string') throw new GnapError('ssf', 'the transmitter publishes no verification_endpoint');
    const answer = await this.#call('POST', endpoint, { stream_id: this.#stream!.stream_id, ...(state ? { state } : {}) });
    if (answer.status !== 200 && answer.status !== 204) throw new GnapError('ssf', `verification answered ${answer.status}`);
  }

  #notePep(state: 'requested' | 'excluded' | 'down' | undefined): void {
    if (!this.#pep || !state) return;
    try {
      this.#pep.setEventStream?.(eventStreamValue(state));
    } catch (err) {
      this.#options.log.warn(`ssf: the PEP was not told the stream is ${state}: ${(err as Error).message}`);
    }
  }

  /** True or false when `name` is an array; undefined when it is absent or not an array. */
  #carries(stream: StreamConfig, name: 'events_delivered' | 'events_requested'): boolean | undefined {
    const list = stream[name];
    if (!Array.isArray(list)) return undefined;
    return list.includes(POLICIES_CHANGED_EVENT);
  }

  #subjectRef(session: TrackedSession): Record<string, string> | undefined {
    if (session.person) {
      const iss = this.#config?.issuer;
      if (!iss) return undefined;
      return { format: 'iss_sub', iss, sub: session.person };
    }
    if (session.email && session.emailVerified === true) return { format: 'email', email: session.email.toLowerCase() };
    return undefined;
  }

  #subjectEndpoint(name: 'add_subject_endpoint' | 'remove_subject_endpoint'): { url: string; streamId: string } | undefined {
    const url = this.#config?.[name];
    const streamId = this.#stream?.stream_id;
    if (!url || !streamId) return undefined;
    return { url, streamId };
  }

  /** Brings the transmitter's subject list in line for each of these sessions' subjects. */
  async #syncSessions(sessions: TrackedSession[]): Promise<void> {
    if (!this.#addSubjects) return;
    const seen = new Set<string>();
    const work: Promise<void>[] = [];
    for (const session of sessions) {
      const subject = this.#subjectRef(session);
      if (!subject) continue;
      const key = JSON.stringify(subject);
      if (seen.has(key)) continue;
      seen.add(key);
      work.push(this.#sync(subject, 'a signed-in person'));
    }
    await Promise.all(work);
  }

  /**
   * Queues one reconciliation of `subject` behind any already queued for it. Add Subject and Remove
   * Subject for one subject therefore never overlap, and each looks at who is tracked when it runs:
   * a sign-in and a sign-out racing for one person end with the subject on the stream exactly when
   * somebody is still signed in. Never rejects.
   */
  #sync(subject: Record<string, string>, what: string): Promise<void> {
    const key = JSON.stringify(subject);
    const before = this.#subjectQueue.get(key) ?? Promise.resolve();
    const next = before.then(() => this.#reconcile(key, subject, what));
    this.#subjectQueue.set(key, next);
    void next.then(() => {
      if (this.#subjectQueue.get(key) === next) this.#subjectQueue.delete(key);
    });
    return next;
  }

  /** Whether any tracked session, or the PEP, still needs `key` on the stream. */
  #wanted(key: string): boolean {
    if (this.#pinned.has(key)) return true;
    for (const session of this.#tracked.values()) {
      const theirs = this.#subjectRef(session);
      if (theirs && JSON.stringify(theirs) === key) return true;
    }
    return false;
  }

  async #reconcile(key: string, subject: Record<string, string>, what: string): Promise<void> {
    if (!this.#addSubjects) return;
    const wanted = this.#wanted(key);
    if (wanted && !this.#added.has(key)) {
      const where = this.#subjectEndpoint('add_subject_endpoint');
      if (!where) return;
      const body = { stream_id: where.streamId, subject, verified: true };
      try {
        const answer = await this.#call('POST', where.url, body);
        if (answer.status === 200 || answer.status === 201 || answer.status === 204) {
          this.#added.add(key);
          this.#retry.delete(key);
          return;
        }
        this.#retry.set(key, { subject, what });
        this.#report(`ssf: Add Subject (${subject.format}) for ${what} on stream ${where.streamId} answered ${answer.status}: ${clip(answer.json)}; retried before the next poll`);
      } catch (err) {
        this.#retry.set(key, { subject, what });
        this.#report(`ssf: Add Subject (${subject.format}) for ${what} on stream ${where.streamId} failed: ${(err as Error).message}; retried before the next poll`);
      }
      return;
    }
    if (!wanted) this.#retry.delete(key);
    if (wanted || !this.#added.has(key)) return;
    // Best effort, as before: a subject left on the stream only means events nobody acts on.
    this.#added.delete(key);
    const where = this.#subjectEndpoint('remove_subject_endpoint');
    if (!where) return;
    const body = { stream_id: where.streamId, subject };
    try {
      const answer = await this.#call('POST', where.url, body);
      if (answer.status === 200 || answer.status === 204) return;
      this.#report(`ssf: Remove Subject (${subject.format}) for a signed-out person on stream ${where.streamId} answered ${answer.status}: ${clip(answer.json)}`);
    } catch (err) {
      this.#report(`ssf: Remove Subject (${subject.format}) for a signed-out person on stream ${where.streamId} failed: ${(err as Error).message}`);
    }
  }

  /** Tries again every Add Subject that failed. */
  async #retrySubjects(): Promise<void> {
    if (!this.#retry.size) return;
    await Promise.all([...this.#retry.values()].map(({ subject, what }) => this.#sync(subject, what)));
  }

  /**
   * A reused stream can predate an event type this receiver asks for now.
   * PATCH merges the missing types. A refusal is reported and the stream
   * is kept; the receiver still starts.
   */
  async #withRequestedEvents(stream: StreamConfig, endpoint: string): Promise<StreamConfig> {
    const requested = Array.isArray(stream.events_requested) ? stream.events_requested
      : Array.isArray(stream.events_delivered) ? stream.events_delivered
        : undefined;
    if (!requested) return stream;
    const missing = this.#eventsRequested.filter((event) => !requested.includes(event));
    if (!missing.length) return stream;
    const merged = [...requested, ...missing];
    try {
      const answer = await this.#call('PATCH', endpoint, { stream_id: stream.stream_id, events_requested: merged });
      const updated = answer.json as StreamConfig;
      if (answer.status === 200 && updated?.stream_id === stream.stream_id) {
        if (!updated.delivery && stream.delivery) updated.delivery = stream.delivery;
        return updated;
      }
      this.#report(`ssf: adding ${missing.join(', ')} to stream ${stream.stream_id} answered ${answer.status}: ${clip(answer.json)}`);
    } catch (err) {
      this.#report(`ssf: adding ${missing.join(', ')} to stream ${stream.stream_id} failed: ${(err as Error).message}`);
    }
    return stream;
  }

  #report(line: string): void {
    this.#options.log.warn(line);
  }
}

/** What a log line or an error says about an answer's body: its `error` code, never the body. */
function clip(body: unknown): string {
  return errorCodeOf(body).slice(2) || 'no error code';
}
