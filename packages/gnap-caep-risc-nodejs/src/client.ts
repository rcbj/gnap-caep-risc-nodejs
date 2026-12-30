// A server-side GNAP client (RFC 9635). The private key stays here. The browser is sent to
// `interact.redirect` and comes back with a hash and an `interact_ref`; the continuation token, the
// access token and the management token are never in that redirect.
//
// The key is registered, not a per-browser `class_id`. It is proved by mutual TLS, an HTTP message
// signature, or a detached JWS — whichever `keyProof` names. Tokens are key-bound: a `bearer` flag is
// refused. A `continue` or `manage` URI on another origin is refused before anything is sent there.

import { randomBytes } from 'node:crypto';
import {
  DEFAULT_ABSOLUTE_LIFETIME, RandomCacheKeyProvider, redactTokens, SealedMemoryCache, slotKey, wholeSecond,
  type CacheKeyProvider, type TokenCacheOptions,
} from './cache.ts';
import { discoverGrantServer, discoverOpenId, type GrantServerMetadata } from './discovery.ts';
import { GnapError, type ErrorContinuation } from './errors.ts';
import { hashEqual, interactionHash } from './hash.ts';
import { send, type HttpAnswer, type TlsOptions } from './http.ts';
import { signRequest } from './httpsig.ts';
import { detachedJws, signDetachedJws } from './jwsd.ts';
import { publicKeyObject, type ClientKey } from './keys.ts';
import { readConfigFile, resolveConfig, isLoopback, type ResolvedConfig } from './config.ts';
import {
  decisionOf, deny, engineAccess, engineSubject, failureText, loadIyaPep, pepLiveStatus, unavailable,
  type AccessRequest, type Decision, type EmbeddedPep,
} from './pep.ts';
import { personFrom, type Person } from './subject.ts';
import type { Jwk } from './ssf/jws.ts';
import { EVENT, type SubjectRef } from './ssf/events.ts';

const FRONT_CHANNEL = ['access_token', 'id_token', 'token', 'value', 'continue', 'refresh_token'];
/** How many revoked continuation URIs {@link GnapClient.decideGrant} remembers. */
const REVOKED_REMEMBERED = 10_000;
/** How many people or provider sessions {@link GnapClient.forget} remembers, for rotations in flight. */
const FORGOTTEN_REMEMBERED = 10_000;
/**
 * How many forgets of one person or provider session are kept apart, each with its own bound. When a
 * ninth comes, the two oldest are folded into one with the later sequence number and the wider bound,
 * which can stop a rotation it need not, and never keeps one it should stop.
 */
const FORGETS_PER_SUBJECT = 8;
/** GNAP errors that say the management or continuation token just sent is no longer good. */
const SPENT_HANDLE = ['invalid_rotation', 'invalid_continuation'];
/** The query parameter of a push finish URI that names its pending grant (`pushFinishToken`). */
export const PUSH_FINISH_PARAM = 'gnap_finish';

/** A person's email when it was verified; an email is matched only when verified. */
function verifiedEmail(person: Person): string | undefined {
  return person.emailVerified === true ? person.email : undefined;
}

/** `uri` with one more query parameter. */
function withQuery(uri: string, name: string, value: string): string {
  const url = new URL(uri);
  url.searchParams.append(name, value);
  return url.toString();
}

/** A grant whose `toString` and `util.inspect` show no token. JSON keeps them, for the application's own store. */
function redactedGrant(grant: Grant): Grant {
  if (grant.manage) redactTokens(grant.manage, 'Continuation');
  if (grant.continue) redactTokens(grant.continue, 'Continuation');
  return redactTokens(grant, 'Grant');
}

/** A pending grant as this client keeps it, sealed: with the interaction nonce. */
type StoredPending = PendingGrant & { clientNonce: string };

/** A continuation or management handle. The token is presented as `Authorization: GNAP`. */
export interface Continuation {
  uri: string;
  accessToken: string;
  /** Seconds the authorization server asked the client to wait before calling `uri`. */
  wait?: number;
}

/** One issued access token and the grant it belongs to. */
export interface Grant {
  accessToken: string;
  /** When the token expires, epoch milliseconds. Absent when the server named no `expires_in`. */
  expiresAt?: number;
  expiresIn?: number;
  /** True only when the server set the `bearer` flag. This client refuses that while bound tokens are required. */
  bearer: boolean;
  access: unknown;
  manage?: Continuation;
  continue?: Continuation;
  instanceId?: string;
  subject?: Person;
  /** The last path segment of the continuation URI, when there is one. */
  grantId?: string;
  /**
   * When the person signed in for this grant, epoch milliseconds; a rotation keeps it. A signal
   * applied late ends a grant only when this is at or before the signal's bound, and treats a grant
   * without it as signed in before.
   */
  grantedAt?: number;
}

/** An interaction the browser has been sent to finish. Kept in this process, named by `id`. */
export interface PendingGrant {
  /** A random value of its own (32 bytes, base64url), for a cookie or a URL. */
  id: string;
  /**
   * @deprecated Not filled. The client's interaction nonce stays sealed in this process; it is an
   * input of the finish hash and is not handed to the application.
   */
  clientNonce?: string;
  serverNonce: string;
  hashMethod: 'sha-256';
  continue: Continuation;
  /** Epoch milliseconds before which the continuation is not called. */
  continueNotBefore: number;
  grantEndpoint: string;
  createdAt: number;
  context?: unknown;
  instanceId?: string;
  expectedSub?: string;
}

export interface GrantRequestOptions {
  /** Access rights. Default: the configuration's `access`. */
  access?: unknown[];
  /** A hint of who the user is, sent as `user` (RFC 9635 section 2.4). */
  user?: unknown;
  /** Refuse the grant when the subject is somebody else. */
  expectedSub?: string;
  /** Handed back by {@link GnapClient.finishRedirect}. Must be JSON-serialisable. */
  context?: unknown;
  /** `false` asks for no subject information. */
  subject?: boolean;
  /**
   * `false` offers no interaction: a client-only grant (RFC 9635 section 1.6.2), for the client
   * acting as itself, such as a Shared Signals receiver. Combine with `subject: false`.
   */
  interact?: boolean;
}

export interface FinishedGrant {
  grant: Grant;
  context?: unknown;
  /** The {@link PendingGrant.id} this finish consumed, so a caller can forget only that one. */
  pendingId: string;
}

/** What this client refuses to do without, so a caller can show it. */
export interface SecurityPosture {
  keyProof: ClientKey['proof'];
  boundTokens: boolean;
  finishMethod: 'redirect' | 'push';
  interactionHash: true;
  registeredKey: true;
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function grantIdOf(uri: string | undefined): string | undefined {
  if (!uri) return undefined;
  try {
    const last = new URL(uri).pathname.split('/').filter(Boolean).pop();
    return last ? decodeURIComponent(last) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The GNAP client. {@link GnapClient.fromFile} loads the key and does not contact the authorization
 * server; discovery happens on the first grant.
 */
export class GnapClient {
  readonly config: ResolvedConfig;
  #metadata: GrantServerMetadata | undefined;
  #instanceId: string | undefined;
  #subIdFormats: string[];
  #assertionFormats: string[];
  #jwks: Jwk[] | undefined;
  /** The key every cache of this client seals with; random and in memory unless the application gave one. */
  readonly #cacheKey: CacheKeyProvider;
  /** Pending grants, by id. Sealed: they carry continuation tokens. */
  readonly #pending: SealedMemoryCache<StoredPending>;
  /** Interaction hashes already used, by their slot. */
  readonly #used = new Set<string>();
  /** Continuation URIs this client revoked, by their slot, oldest first. */
  readonly #revoked: string[] = [];
  /** How many times each slot is in {@link GnapClient.#revoked}, which keeps repeats as it always did. */
  readonly #revokedSet = new Map<string, number>();
  /**
   * People and provider sessions {@link GnapClient.forget} was told about, by slot: each forget's
   * sequence number and the latest sign-in it ends (`Infinity` when it had no bound), oldest first.
   */
  readonly #forgotten = new Map<string, Array<{ seq: number; notAfter: number }>>();
  #forgetSeq = 0;
  #pepReady: Promise<void> | undefined;
  #pepStartError: string | undefined;
  /** Rotations in flight, by management URI and token: concurrent callers share one. */
  readonly #rotating = new Map<string, Promise<Grant>>();
  /** The rotation each recent management handle produced, so a caller holding the old grant gets the new one. Sealed. */
  readonly #rotated: SealedMemoryCache<Grant>;
  /** With `pushFinishToken`: the pending grant id each push finish URI's token names. Sealed. */
  readonly #pushTokens: SealedMemoryCache<string> | undefined;
  #jwksLoading: Promise<Jwk[]> | undefined;

  /** The absolute lifetime of this client's cache entries, in milliseconds (`0`: off). */
  readonly absoluteLifetime: number;

  private constructor(config: ResolvedConfig, cache: TokenCacheOptions = {}) {
    this.config = config;
    this.absoluteLifetime = cache.absoluteLifetime ?? DEFAULT_ABSOLUTE_LIFETIME;
    this.#cacheKey = cache.cacheKeyProvider ?? new RandomCacheKeyProvider();
    const lifetimes = {
      cacheKeyProvider: this.#cacheKey,
      ...(cache.idleTimeout !== undefined ? { idleTimeout: cache.idleTimeout } : {}),
      ...(cache.absoluteLifetime !== undefined ? { absoluteLifetime: cache.absoluteLifetime } : {}),
    };
    this.#pending = new SealedMemoryCache<StoredPending>({ namespace: 'gnap-pending', max: 1001, ...lifetimes });
    this.#rotated = new SealedMemoryCache<Grant>({ namespace: 'gnap-rotated', max: 1000, ...lifetimes });
    this.#pushTokens = cache.pushFinishToken
      ? new SealedMemoryCache<string>({ namespace: 'gnap-push-finish', max: 1001, ...lifetimes })
      : undefined;
    this.#subIdFormats = [...config.subIdFormats];
    this.#assertionFormats = [...config.assertionFormats];
    this.#startPep();
  }

  /**
   * Loads `path` and the key it names. Does not discover. `cache` is optional: with none, the
   * client's caches are sealed under a random key held in this process's memory.
   */
  static fromFile(path: string, cache?: TokenCacheOptions): GnapClient {
    return new GnapClient(readConfigFile(path), cache);
  }

  /** A client for an already-resolved configuration. `cache` as for {@link GnapClient.fromFile}. */
  static create(config: ResolvedConfig, cache?: TokenCacheOptions): GnapClient {
    return new GnapClient(config, cache);
  }

  /** Resolves a configuration object. Relative paths start at `baseDir`. */
  static resolve(raw: unknown, baseDir: string): ResolvedConfig {
    return resolveConfig(raw, baseDir);
  }

  /** The loaded key. The private half is on it; do not send that anywhere. */
  get key(): ClientKey {
    return this.config.key;
  }

  /** How this client proves itself. */
  get security(): SecurityPosture {
    return {
      keyProof: this.config.key.proof,
      boundTokens: this.config.requireBoundTokens,
      finishMethod: this.config.finishMethod,
      interactionHash: true,
      registeredKey: true,
    };
  }

  /** The instance identifier from the first response, once the server has issued one. */
  get instanceId(): string | undefined {
    return this.#instanceId;
  }

  /** The embedded PEP, when the configuration has a `pep` section. */
  get pep(): EmbeddedPep | undefined {
    return this.config.pep;
  }

  /** TLS for every call to the authorization server and, for mutual TLS, the client certificate. */
  tls(): TlsOptions {
    return {
      ...(this.config.tlsCa ? { ca: this.config.tlsCa } : {}),
      ...(this.config.key.proof === 'mtls' && (this.config.key.tlsChainPem || this.config.key.certificatePem)
        ? {
            cert: this.config.key.tlsChainPem ?? this.config.key.certificatePem,
            key: this.config.key.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
          }
        : {}),
    };
  }

  /** OPTIONS on the grant endpoint. Repeated calls reuse the first answer. */
  async discover(): Promise<GrantServerMetadata> {
    if (this.#metadata) return this.#metadata;
    const metadata = await discoverGrantServer(this.config.grantEndpoint, this.tls());
    const proofs = metadata.key_proofs_supported;
    if (proofs && !proofs.includes(this.config.key.proof)) {
      throw new GnapError('discovery', `the grant server does not accept the ${this.config.key.proof} key proof`);
    }
    const finishes = metadata.interaction_finish_methods_supported;
    if (finishes && this.config.finishUri && !finishes.includes(this.config.finishMethod)) {
      throw new GnapError('discovery', `the grant server does not accept a ${this.config.finishMethod} interaction finish`);
    }
    if (metadata.sub_id_formats_supported) {
      this.#subIdFormats = this.#subIdFormats.filter((format) => metadata.sub_id_formats_supported!.includes(format));
    }
    if (metadata.assertion_formats_supported) {
      this.#assertionFormats = this.#assertionFormats.filter((format) => metadata.assertion_formats_supported!.includes(format));
    }
    this.#metadata = metadata;
    return metadata;
  }

  /**
   * Starts a grant. When the server needs the person, the result has `redirectUrl` and `pending`:
   * send the browser to the URL, and keep `pending.id` (not the continuation token) until
   * {@link GnapClient.finishRedirect}. When the server issues the token at once, the result has `grant`.
   */
  async requestGrant(options: GrantRequestOptions = {}): Promise<{ redirectUrl: string; pending: PendingGrant } | { grant: Grant }> {
    await this.discover();
    const access = options.access ?? this.config.access;
    if (!Array.isArray(access) || !access.length) throw new GnapError('config', 'access is required');
    const clientNonce = randomBytes(24).toString('base64url');
    // A push finish names its own pending grant, so finishing it opens that one entry and no other.
    const pushToken = this.#pushTokens && this.config.finishMethod === 'push' ? randomBytes(32).toString('base64url') : undefined;
    const body: Record<string, unknown> = {
      access_token: { access },
      client: this.#clientMember(),
    };
    if (this.config.finishUri && options.interact !== false) {
      body.interact = {
        start: this.config.interactionStart,
        finish: {
          method: this.config.finishMethod,
          uri: pushToken ? withQuery(this.config.finishUri, PUSH_FINISH_PARAM, pushToken) : this.config.finishUri,
          nonce: clientNonce,
        },
      };
    }
    if (options.subject !== false && (this.#subIdFormats.length || this.#assertionFormats.length)) {
      body.subject = {
        ...(this.#subIdFormats.length ? { sub_id_formats: this.#subIdFormats } : {}),
        ...(this.#assertionFormats.length ? { assertion_formats: this.#assertionFormats } : {}),
      };
    }
    if (options.user !== undefined) body.user = options.user;
    const answer = await this.#signedJson('POST', this.config.grantEndpoint, { body });
    this.#rememberInstance(answer);
    if (answer && typeof answer === 'object' && 'interact' in answer && answer.interact) {
      return { redirectUrl: this.#redirect(answer), pending: this.#rememberPending(answer, clientNonce, options, pushToken) };
    }
    if (this.#hasToken(answer)) {
      const grant = await this.#grantFrom(answer, {});
      this.#expect(grant, options.expectedSub);
      return { grant };
    }
    throw new GnapError('protocol', 'the grant response has neither an interaction nor an access token');
  }

  /**
   * Completes a redirect finish. `allowedIds` are the pending grants this browser started: a redirect
   * URL stolen from one browser does not finish in another. The hash is single use.
   */
  async finishRedirect(query: URLSearchParams | string | Record<string, string>, options: { allowedIds: readonly string[] }): Promise<FinishedGrant> {
    const params = toParams(query);
    const injected = FRONT_CHANNEL.filter((name) => params.has(name));
    if (injected.length) throw new GnapError('validation', `the finish redirect carries ${injected.join(', ')}; GNAP does not send tokens through the browser`);
    for (const name of new Set(params.keys())) {
      if (params.getAll(name).length > 1) throw new GnapError('validation', `the finish redirect repeats "${name}"`);
    }
    const hash = params.get('hash');
    const interactRef = params.get('interact_ref');
    if (!hash || !interactRef) {
      if (params.get('error')) {
        throw new GnapError('protocol', params.get('error_description') || params.get('error') || 'the interaction failed', { gnapError: params.get('error') ?? undefined });
      }
      throw new GnapError('validation', 'the finish redirect has no hash or interact_ref');
    }
    // #match and the start of #finish run with no await between them, so the pending grant is
    // removed and the hash recorded as used before any other callback can look: one finish wins.
    const pending = this.#match(hash, interactRef, options.allowedIds);
    return this.#finish(pending, interactRef, hash);
  }

  /**
   * Completes a push finish. The authorization server posts `{ hash, interact_ref }` to `finishUri`;
   * there is no browser cookie, and the hash is what authenticates the call. With `pushFinishToken`,
   * pass the request's `url` (a path and query is enough): its token names the one pending grant to
   * check, and a finish without a token is refused. Without `pushFinishToken` every pending grant is
   * checked against the hash.
   */
  async finishPush(body: unknown, options: { url?: string | URL } = {}): Promise<FinishedGrant> {
    if (!body || typeof body !== 'object') throw new GnapError('validation', 'a push finish is a JSON object');
    const doc = body as { hash?: unknown; interact_ref?: unknown; error?: unknown };
    if (typeof doc.hash !== 'string' || typeof doc.interact_ref !== 'string') {
      if (typeof doc.error === 'string') throw new GnapError('protocol', doc.error, { gnapError: doc.error });
      throw new GnapError('validation', 'a push finish needs hash and interact_ref');
    }
    if (this.#pushTokens) {
      const token = options.url === undefined
        ? null
        : new URL(String(options.url), 'http://finish.invalid').searchParams.get(PUSH_FINISH_PARAM);
      if (token === null) throw new GnapError('validation', `with pushFinishToken a push finish needs the request URL and its ${PUSH_FINISH_PARAM} token`);
      const id = this.#pushTokens.get(token)?.value;
      const pending = this.#match(doc.hash, doc.interact_ref, id ? [id] : [], 'the interaction hash matches no grant in progress');
      this.#pushTokens.delete(token);
      return this.#finish(pending, doc.interact_ref, doc.hash);
    }
    const pending = this.#match(doc.hash, doc.interact_ref);
    return this.#finish(pending, doc.interact_ref, doc.hash);
  }

  /**
   * Headers for one request that presents `grant`'s access token: `Authorization: GNAP`, and the key
   * proof. Pass the exact body that will be sent. Mutual TLS adds no signature header; the certificate
   * is on the connection from {@link GnapClient.tls}.
   */
  authorizationHeaders(grant: Grant, request: { method: string; url: string; body?: string; headers?: Record<string, string> }): Record<string, string> {
    return this.#proofHeaders(request.method, request.url, request.body, grant.accessToken, request.headers);
  }

  /** Sends `url` with the access token and the key proof. */
  async call(grant: Grant, url: string, init: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<HttpAnswer> {
    const method = init.method ?? 'GET';
    const headers = await this.#proofHeadersAsync(method, url, init.body, grant.accessToken, init.headers);
    return send(url, { method, headers: { ...(init.headers ?? {}), ...headers }, ...(init.body !== undefined ? { body: init.body } : {}) }, this.tls(), 'protocol');
  }

  /**
   * Rotates the access token (RFC 9635 section 6.1). The continuation and the subject carry over.
   * Single-flight per management handle: concurrent calls for one grant share one request, and a
   * later call with the grant that was already rotated gets the rotation's result rather than
   * spending the old management token a second time.
   */
  rotate(grant: Grant): Promise<Grant> {
    // Still a promise when a cache cannot be read (cache_key_unavailable): it rejects, never throws.
    try {
      return this.#rotate(grant);
    } catch (err) {
      return Promise.reject(err);
    }
  }

  #rotate(grant: Grant): Promise<Grant> {
    if (!grant.manage) return Promise.reject(new GnapError('protocol', 'this access token has no manage URI'));
    // The handle is a token: it names the slot only through the HMAC, never as a key itself.
    const key = `${grant.manage.uri} ${grant.manage.accessToken}`;
    const slot = slotKey(this.#cacheKey, `rotating\u0000${key}`);
    if (this.#ended(grant)) return Promise.reject(new GnapError('validation', 'the grant was revoked'));
    const done = this.#fresh(key);
    if (done) return Promise.resolve(done);
    let running = this.#rotating.get(slot);
    if (!running) {
      const startedAt = this.#forgetSeq;
      running = this.#rotateNow(grant).then((next) => {
        // Revoked or ended while the request ran: its result is not kept, and not handed back.
        if (this.#ended(grant, startedAt)) throw new GnapError('validation', 'the grant ended while its token was rotated');
        // A grant from before this library kept a sign-in time is ended with its person's grants.
        this.#rotated.compareAndSet(key, this.#rotated.get(key)?.version, next, next.expiresAt, this.#tagsOf(next), next.grantedAt ?? 0);
        return next;
      }, (err: unknown) => {
        // The handle was already spent: another call may have rotated it a moment ago. Read once more.
        if (err instanceof GnapError && err.gnapError && SPENT_HANDLE.includes(err.gnapError)) {
          const other = this.#fresh(key);
          if (other && !this.#ended(grant, startedAt)) return other;
        }
        throw err;
      }).finally(() => {
        this.#rotating.delete(slot);
      });
      this.#rotating.set(slot, running);
    }
    return running;
  }

  /** The rotation already done for this handle, while it still has more than a minute. */
  #fresh(key: string): Grant | undefined {
    const done = this.#rotated.get(key)?.value;
    if (!done || (done.expiresAt !== undefined && done.expiresAt - Date.now() <= 60_000)) return undefined;
    return redactedGrant(done);
  }

  /**
   * Whether `grant` was revoked, or (with `since`, a forget sequence number) its person or provider
   * session was forgotten after it. A forget before a rotation started does not stop it: the person
   * may have signed in again.
   */
  #ended(grant: Grant, since?: number): boolean {
    if (grant.continue && this.#revokedSet.has(slotKey(this.#cacheKey, `revoked\u0000${grant.continue.uri}`))) return true;
    const subject = grant.subject;
    if (since === undefined || !subject) return false;
    for (const ref of this.#refsOf({ person: subject.sub, email: verifiedEmail(subject), idpSession: subject.sid })) {
      const signedIn = wholeSecond(grant.grantedAt ?? 0);
      for (const at of this.#forgotten.get(ref) ?? []) {
        if (at.seq > since && signedIn <= at.notAfter) return true;
      }
    }
    return false;
  }

  #refsOf(subject: { person?: string | undefined; email?: string | undefined; idpSession?: string | undefined }): string[] {
    const out: string[] = [];
    if (subject.person) out.push(slotKey(this.#cacheKey, `person\u0000${subject.person}`));
    if (subject.email) out.push(slotKey(this.#cacheKey, `email\u0000${subject.email.toLowerCase()}`));
    if (subject.idpSession) out.push(slotKey(this.#cacheKey, `sid\u0000${subject.idpSession}`));
    return out;
  }

  /**
   * Forgets what this client holds for a person or a provider session: the rotations it kept, so an
   * old grant of theirs is not handed a new token, and any rotation still in flight for them is not
   * kept either. {@link SignalsReceiver} calls this on every ending event when it is given the client.
   * Only a CAEP session-revoked (`eventType`) is narrowed to the provider session it names; any other
   * event, or no `eventType`, matches the person by subject and email, and a provider session only
   * when the subject names nobody else (the receiver then also forgets each person it found holding a
   * session under that provider session). With `notAfter` (epoch milliseconds: an event applied again
   * later) only the grants signed in at or before it, rounded down to whole seconds, are ended: their
   * kept rotations are dropped and a rotation of theirs in flight is not kept, however recently they
   * were rotated, while a sign-in after the event keeps its grant.
   */
  forget(subject: SubjectRef, eventType?: string, notAfter?: number): void {
    const narrowed = !!subject.idpSession && (eventType === EVENT.sessionRevoked || (!subject.person && !subject.email));
    const refs = narrowed
      ? this.#refsOf({ idpSession: subject.idpSession })
      : this.#refsOf({ person: subject.person, email: subject.email });
    const seq = ++this.#forgetSeq;
    const bound = notAfter ?? Infinity;
    for (const ref of refs) {
      // Each forget keeps its own bound, so a sign-in after a bounded one keeps its rotation in flight.
      const list = this.#forgotten.get(ref) ?? [];
      this.#forgotten.delete(ref);
      list.push({ seq, notAfter: bound });
      if (list.length > FORGETS_PER_SUBJECT) {
        const [a, b] = list.splice(0, 2) as [{ seq: number; notAfter: number }, { seq: number; notAfter: number }];
        list.unshift({ seq: Math.max(a.seq, b.seq), notAfter: Math.max(a.notAfter, b.notAfter) });
      }
      this.#forgotten.set(ref, list);
    }
    while (this.#forgotten.size > FORGOTTEN_REMEMBERED) this.#forgotten.delete(this.#forgotten.keys().next().value!);
    // By the tags kept beside each entry: nothing is opened.
    for (const ref of refs) this.#rotated.deleteTagged(ref, notAfter);
  }

  /** The HMAC slots a kept rotation can be ended by: its person, email, provider session, continuation URI. */
  #tagsOf(grant: Grant): string[] {
    const subject = grant.subject;
    return [
      ...(subject ? this.#refsOf({ person: subject.sub, email: verifiedEmail(subject), idpSession: subject.sid }) : []),
      ...(grant.continue ? [slotKey(this.#cacheKey, `revoked\u0000${grant.continue.uri}`)] : []),
    ];
  }

  async #rotateNow(grant: Grant): Promise<Grant> {
    if (!grant.manage) throw new GnapError('protocol', 'this access token has no manage URI');
    this.#checkSameOrigin(grant.manage.uri, 'manage.uri');
    const answer = await this.#signedJson('POST', grant.manage.uri, { token: grant.manage.accessToken });
    if (!this.#hasToken(answer)) throw new GnapError('protocol', 'the rotation returned no access token');
    const next = await this.#grantFrom(answer, { previous: grant });
    if (!grant.bearer && next.bearer) throw new GnapError('validation', 'rotating a key-bound token returned a bearer token');
    return next;
  }

  /** Revokes the whole grant (RFC 9635 section 5.4). A 204 is success. {@link GnapClient.decideGrant} then denies it. */
  async revoke(grant: Grant): Promise<void> {
    if (!grant.continue) throw new GnapError('protocol', 'this grant has no continuation, so it cannot be revoked');
    this.#checkSameOrigin(grant.continue.uri, 'continue.uri');
    await this.#signedJson('DELETE', grant.continue.uri, { token: grant.continue.accessToken });
    this.rememberRevoked(grant.continue.uri);
  }

  /**
   * Decides one access for the person a grant named. With no `pep` section
   * the answer is unavailable: nothing here permits by default. This does
   * not throw. `httpStatus()` is 200 only for a Permit.
   */
  async decide(person: Person | undefined, access: AccessRequest): Promise<Decision> {
    if (!person) return deny('the grant names no subject');
    if (!this.config.pep) return unavailable('no pep section is configured');
    if (this.#pepReady) await this.#pepReady;
    if (this.#pepStartError) return unavailable(this.#pepStartError);
    const pkg = loadIyaPep();
    if (!pkg) return unavailable('the PEP could not decide');
    try {
      return decisionOf(pkg, await this.config.pep.decide(engineSubject(pkg, person), engineAccess(pkg, access)));
    } catch (err) {
      return unavailable(failureText(err));
    }
  }

  /**
   * {@link GnapClient.decide} for a grant's subject. A grant that has ended
   * is denied without asking: no subject, one this client revoked, or one
   * whose access token has expired. This does not throw.
   */
  async decideGrant(grant: Grant | undefined, access: AccessRequest): Promise<Decision> {
    if (!grant?.subject) return deny('the grant names no subject');
    if (grant.continue) {
      // Fail closed: when the revoked list cannot be read, the grant is not taken as unrevoked.
      let revoked: boolean;
      try {
        revoked = this.#revokedSet.has(slotKey(this.#cacheKey, `revoked\u0000${grant.continue.uri}`));
      } catch (err) {
        if (err instanceof GnapError && err.code === 'cache_key_unavailable') return deny('the cache key provider is unavailable');
        throw err;
      }
      if (revoked) return deny('the grant was revoked');
    }
    if (grant.expiresAt !== undefined && grant.expiresAt <= Date.now()) return deny("the grant's access token has expired");
    return this.decide(grant.subject, access);
  }

  /** What `GET /live-status` puts under `pep`, when a section is configured. */
  pepStatus(): Record<string, unknown> | undefined {
    return pepLiveStatus(this.config.pep);
  }

  /** Records a continuation URI {@link GnapClient.decideGrant} treats as revoked. Tests call this without HTTP. */
  rememberRevoked(uri: string | undefined): void {
    if (!uri) return;
    const slot = slotKey(this.#cacheKey, `revoked\u0000${uri}`);
    if (this.#revoked.length >= REVOKED_REMEMBERED) {
      const oldest = this.#revoked.shift()!;
      const left = (this.#revokedSet.get(oldest) ?? 1) - 1;
      if (left > 0) this.#revokedSet.set(oldest, left);
      else this.#revokedSet.delete(oldest);
    }
    this.#revoked.push(slot);
    this.#revokedSet.set(slot, (this.#revokedSet.get(slot) ?? 0) + 1);
    // A rotation kept for this grant is dropped with it.
    this.#rotated.deleteTagged(slot);
  }

  #startPep(): void {
    const pep = this.config.pep;
    if (!pep) return;
    try {
      const started = pep.start();
      if (started && typeof (started as Promise<void>).then === 'function') {
        this.#pepReady = Promise.resolve(started).then(() => undefined, (err: unknown) => {
          this.#pepStartError = failureText(err);
        });
      }
    } catch (err) {
      const detail = failureText(err);
      throw new GnapError('config', detail === 'the PEP could not decide' ? 'the PEP did not start' : detail, { cause: err });
    }
  }

  /** Rotates the access token when it expires within 60 seconds, or already has. */
  async ensureFresh(grant: Grant, now = Date.now()): Promise<Grant> {
    if (grant.expiresAt === undefined || grant.expiresAt - now > 60_000) return grant;
    return this.rotate(grant);
  }

  #clientMember(): unknown {
    if (this.config.useInstanceId && this.#instanceId) return this.#instanceId;
    return {
      key: publicKeyObject(this.config.key),
      ...(this.config.display ? { display: this.config.display } : {}),
      ...(this.config.classId ? { class_id: this.config.classId } : {}),
    };
  }

  #rememberInstance(answer: unknown): void {
    if (!this.config.useInstanceId || !answer || typeof answer !== 'object') return;
    const id = (answer as { instance_id?: unknown }).instance_id;
    if (typeof id === 'string' && id) this.#instanceId = id;
  }

  #redirect(answer: object): string {
    const interact = (answer as { interact?: { redirect?: unknown } }).interact;
    const redirect = interact?.redirect;
    if (typeof redirect !== 'string') throw new GnapError('protocol', 'the interaction is not a redirect');
    let url: URL;
    try {
      url = new URL(redirect);
    } catch {
      throw new GnapError('protocol', `interact.redirect is not a URL: ${redirect}`);
    }
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && (this.config.allowInsecure || isLoopback(url)))) {
      throw new GnapError('validation', `interact.redirect must use https: ${redirect}`);
    }
    return redirect;
  }

  #rememberPending(answer: object, clientNonce: string, options: GrantRequestOptions, pushToken?: string): PendingGrant {
    const interact = (answer as { interact?: { finish?: unknown } }).interact;
    if (typeof interact?.finish !== 'string' || !interact.finish) {
      throw new GnapError('protocol', 'the grant response has no interaction finish nonce');
    }
    const cont = this.#continuation((answer as { continue?: unknown }).continue, 'continue');
    const waitMs = (cont.wait ?? 0) * 1000;
    const pending: StoredPending = {
      // The id is a random value of its own, never the nonce the finish hash is made from.
      id: randomBytes(32).toString('base64url'),
      clientNonce,
      serverNonce: interact.finish,
      hashMethod: 'sha-256',
      continue: cont,
      continueNotBefore: Date.now() + waitMs,
      grantEndpoint: this.config.grantEndpoint,
      createdAt: Date.now(),
      ...(options.context !== undefined ? { context: options.context } : {}),
      ...(this.#instanceId ? { instanceId: this.#instanceId } : {}),
      ...(options.expectedSub ? { expectedSub: options.expectedSub } : {}),
    };
    this.#sweep();
    this.#pending.set(pending.id, pending);
    if (pushToken) this.#pushTokens?.set(pushToken, pending.id, pending.createdAt + this.config.transactionTtlSec * 1000);
    const { clientNonce: _kept, ...shown } = pending;
    redactTokens(shown.continue, 'Continuation');
    return redactTokens(shown, 'PendingGrant');
  }

  #match(hash: string, interactRef: string, allowedIds?: readonly string[], refused?: string): StoredPending {
    if (this.#used.has(this.#usedSlot(hash))) throw new GnapError('validation', 'this interaction finish was already used');
    // With allowedIds only those slots are opened; a push finish has no browser, so every one is.
    const candidates = allowedIds
      ? allowedIds.map((id) => this.#pending.get(id)?.value).filter((one): one is StoredPending => !!one && allowedIds.includes(one.id))
      : [...this.#pending.values()].map((one) => one.value);
    for (const pending of candidates) {
      const expected = interactionHash(pending.clientNonce, pending.serverNonce, interactRef, pending.grantEndpoint);
      if (!hashEqual(hash, expected)) continue;
      if (Date.now() - pending.createdAt > this.config.transactionTtlSec * 1000) {
        this.#pending.delete(pending.id);
        throw new GnapError('validation', 'the approval took too long; start again', { context: pending.context });
      }
      return pending;
    }
    throw new GnapError('validation', refused ?? (allowedIds
      ? 'this finish is not a sign-in this browser started'
      : 'the interaction hash matches no grant in progress'));
  }

  #usedSlot(hash: string): string {
    return slotKey(this.#cacheKey, `used\u0000${hash}`);
  }

  async #finish(pending: StoredPending, interactRef: string, hash: string): Promise<FinishedGrant> {
    this.#pending.delete(pending.id);
    this.#used.add(this.#usedSlot(hash));
    if (this.#used.size > 1000) this.#used.delete(this.#used.values().next().value!);
    const due = pending.continueNotBefore - Date.now();
    if (due > 0) await sleep(Math.min(due, this.config.maxWaitSec * 1000));
    let answer: unknown;
    try {
      answer = await this.#continue(pending.continue, { interact_ref: interactRef });
    } catch (err) {
      if (err instanceof GnapError) err.context = pending.context;
      throw err;
    }
    if (!this.#hasToken(answer)) {
      const error = new GnapError('protocol', 'the resource owner did not approve the grant', { gnapError: 'user_denied', context: pending.context });
      throw error;
    }
    try {
      const grant = await this.#grantFrom(answer, { previousContinue: pending.continue });
      this.#expect(grant, pending.expectedSub);
      return { grant, pendingId: pending.id, ...(pending.context !== undefined ? { context: pending.context } : {}) };
    } catch (err) {
      if (err instanceof GnapError) err.context = pending.context;
      throw err;
    }
  }

  async #continue(cont: Continuation, body: unknown): Promise<unknown> {
    let current = cont;
    let waited = 0;
    let immediate = 0;
    for (;;) {
      try {
        return await this.#signedJson('POST', current.uri, { body, token: current.accessToken });
      } catch (err) {
        if (!(err instanceof GnapError) || err.gnapError !== 'too_fast') throw err;
        if (err.continuation) {
          this.#checkSameOrigin(err.continuation.uri, 'continue.uri');
          current = { uri: err.continuation.uri, accessToken: err.continuation.accessToken, ...(err.continuation.wait !== undefined ? { wait: err.continuation.wait } : {}) };
        }
        const wait = Math.max(0, Number(current.wait ?? 0));
        if (wait === 0) {
          immediate += 1;
          if (immediate > 2) throw err;
          continue;
        }
        if (waited + wait > this.config.maxWaitSec) throw err;
        await sleep(wait * 1000);
        waited += wait;
      }
    }
  }

  async #signedJson(method: string, url: string, options: { body?: unknown; token?: string }): Promise<unknown> {
    this.#checkSameOrigin(url, 'the request URL');
    const text = options.body === undefined ? undefined : JSON.stringify(options.body);
    const headers = await this.#proofHeadersAsync(method, url, text, options.token, text !== undefined ? { 'content-type': 'application/json' } : undefined);
    headers.accept = 'application/json';
    const answer = await send(url, { method, headers, ...(text !== undefined ? { body: text } : {}) }, this.tls(), 'protocol');
    return this.#read(answer);
  }

  #proofHeaders(method: string, url: string, body: string | undefined, token: string | undefined, extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = { ...(extra ?? {}) };
    if (token) headers.authorization = `GNAP ${token}`;
    if (this.config.key.proof === 'httpsig') {
      const signed = signRequest(this.config.key, { method, url, headers, ...(body !== undefined ? { body } : {}) });
      Object.assign(headers, signed);
    } else if (this.config.key.proof === 'jwsd') {
      headers['detached-jws'] = detachedJws(this.config.key, { method, url, ...(body !== undefined ? { body } : {}), ...(token ? { token } : {}) });
    }
    return headers;
  }

  /**
   * {@link GnapClient.authorizationHeaders}'s headers for a request this library sends itself: the
   * same, except that a detached JWS is made by the JOSE provider its algorithm's row names
   * (src/jose/algorithms.ts), which for `jose` is asynchronous.
   */
  async #proofHeadersAsync(method: string, url: string, body: string | undefined, token: string | undefined, extra?: Record<string, string>): Promise<Record<string, string>> {
    if (this.config.key.proof !== 'jwsd') return this.#proofHeaders(method, url, body, token, extra);
    const headers: Record<string, string> = { ...(extra ?? {}) };
    if (token) headers.authorization = `GNAP ${token}`;
    headers['detached-jws'] = await signDetachedJws(this.config.key, { method, url, ...(body !== undefined ? { body } : {}), ...(token ? { token } : {}) });
    return headers;
  }

  #read(answer: HttpAnswer): unknown {
    if (answer.status === 204 || !answer.body) {
      if (answer.status >= 400) throw new GnapError('protocol', `the authorization server answered ${answer.status}`);
      return undefined;
    }
    let json: unknown;
    try {
      json = JSON.parse(answer.body);
    } catch (err) {
      throw new GnapError('protocol', `the authorization server answered ${answer.status} with a body that is not JSON`, { cause: err });
    }
    if (answer.status >= 200 && answer.status < 300) return json;
    const doc = json && typeof json === 'object' ? json as { error?: unknown; error_description?: unknown; continue?: unknown } : {};
    const code = typeof doc.error === 'string' ? doc.error : undefined;
    let continuation: ErrorContinuation | undefined;
    if (doc.continue && typeof doc.continue === 'object') {
      const cont = doc.continue as { uri?: unknown; wait?: unknown; access_token?: { value?: unknown } };
      if (typeof cont.uri === 'string' && typeof cont.access_token?.value === 'string') {
        continuation = {
          uri: cont.uri,
          accessToken: cont.access_token.value,
          ...(typeof cont.wait === 'number' ? { wait: cont.wait } : {}),
        };
      }
    }
    throw new GnapError('protocol', (typeof doc.error_description === 'string' && doc.error_description) || code || `the authorization server answered ${answer.status}`, {
      ...(code ? { gnapError: code } : {}),
      ...(continuation ? { continuation } : {}),
    });
  }

  #hasToken(answer: unknown): boolean {
    return !!answer && typeof answer === 'object' && 'access_token' in answer && !!(answer as { access_token?: unknown }).access_token;
  }

  async #grantFrom(answer: unknown, previous: { previous?: Grant; previousContinue?: Continuation }): Promise<Grant> {
    const doc = answer as { access_token?: unknown; continue?: unknown; instance_id?: unknown; subject?: unknown };
    const token = Array.isArray(doc.access_token) ? doc.access_token[0] : doc.access_token;
    if (!token || typeof token !== 'object') throw new GnapError('protocol', 'the access token is not an object');
    const at = token as { value?: unknown; flags?: unknown; access?: unknown; expires_in?: unknown; manage?: unknown };
    if (typeof at.value !== 'string' || !at.value) throw new GnapError('protocol', 'the access token has no value');
    const flags = Array.isArray(at.flags) ? at.flags.map(String) : [];
    const bearer = flags.includes('bearer');
    if (bearer && this.config.requireBoundTokens) throw new GnapError('validation', 'the authorization server issued a bearer token, and this client requires a key-bound one');
    this.#rememberInstance(answer);
    let manage: Continuation | undefined;
    if (at.manage && typeof at.manage === 'object') {
      const raw = at.manage as { uri?: unknown; access_token?: { value?: unknown } };
      if (typeof raw.uri !== 'string' || typeof raw.access_token?.value !== 'string') {
        throw new GnapError('protocol', 'the access token manage object is not usable');
      }
      this.#checkSameOrigin(raw.uri, 'manage.uri');
      manage = { uri: raw.uri, accessToken: raw.access_token.value };
    } else if (previous.previous?.manage) manage = previous.previous.manage;
    let cont: Continuation | undefined;
    if (doc.continue) cont = this.#continuation(doc.continue, 'continue');
    else if (previous.previousContinue) cont = previous.previousContinue;
    else if (previous.previous?.continue) cont = previous.previous.continue;
    const audiences = [this.#instanceId, this.config.application].filter((one): one is string => !!one);
    const subject = doc.subject
      ? await personFrom(doc.subject, {
        idTokenIssuer: this.config.idTokenIssuer,
        audiences,
        clockToleranceSec: this.config.clockToleranceSec,
        keys: () => this.#idTokenKeys(),
      })
      : previous.previous?.subject;
    const expiresIn = typeof at.expires_in === 'number' ? at.expires_in : undefined;
    // A rotation keeps the time its person signed in; anything else is a sign-in now.
    const grantedAt = previous.previous ? previous.previous.grantedAt : Date.now();
    return redactedGrant({
      accessToken: at.value,
      bearer,
      access: at.access,
      ...(expiresIn !== undefined ? { expiresIn, expiresAt: Date.now() + expiresIn * 1000 } : {}),
      ...(manage ? { manage } : {}),
      ...(cont ? { continue: cont } : {}),
      ...(this.#instanceId ? { instanceId: this.#instanceId } : {}),
      ...(subject ? { subject } : {}),
      ...(grantIdOf(cont?.uri) ? { grantId: grantIdOf(cont?.uri) } : {}),
      ...(grantedAt !== undefined ? { grantedAt } : {}),
    });
  }

  #expect(grant: Grant, expectedSub: string | undefined): void {
    if (expectedSub && grant.subject && grant.subject.sub !== expectedSub) {
      throw new GnapError('validation', 'the grant was approved by somebody other than the account that was asked for');
    }
  }

  #continuation(raw: unknown, what: string): Continuation {
    if (!raw || typeof raw !== 'object') throw new GnapError('protocol', `the response has no ${what} object`);
    const cont = raw as { uri?: unknown; wait?: unknown; access_token?: { value?: unknown } };
    if (typeof cont.uri !== 'string' || typeof cont.access_token?.value !== 'string') {
      throw new GnapError('protocol', `the response has no usable ${what} object`);
    }
    this.#checkSameOrigin(cont.uri, `${what}.uri`);
    if (cont.wait !== undefined && !(typeof cont.wait === 'number' && cont.wait >= 0)) {
      throw new GnapError('protocol', `${what}.wait is not a number of seconds`);
    }
    return { uri: cont.uri, accessToken: cont.access_token.value, ...(typeof cont.wait === 'number' ? { wait: cont.wait } : {}) };
  }

  #checkSameOrigin(uri: string, what: string): void {
    let url: URL;
    try {
      url = new URL(uri);
    } catch {
      throw new GnapError('validation', `${what} is not a URL: ${uri}`);
    }
    if (url.protocol !== 'https:' && !this.config.allowInsecure) throw new GnapError('validation', `${what} must use https: ${uri}`);
    // The origin ignores user information, and node would send it as Basic credentials.
    if (url.username || url.password) throw new GnapError('validation', `${what} must not carry user information`);
    if (url.origin !== new URL(this.config.grantEndpoint).origin) {
      throw new GnapError('validation', `${what} ${uri} is not on the grant endpoint's origin`);
    }
  }

  /** The issuer's keys, fetched once. Concurrent first callers share one fetch. */
  #idTokenKeys(): Promise<Jwk[]> {
    if (this.#jwks) return Promise.resolve(this.#jwks);
    this.#jwksLoading ??= this.#fetchIdTokenKeys().finally(() => {
      this.#jwksLoading = undefined;
    });
    return this.#jwksLoading;
  }

  async #fetchIdTokenKeys(): Promise<Jwk[]> {
    const metadata = await discoverOpenId(this.config.idTokenIssuer, this.tls());
    const answer = await send(metadata.jwks_uri, { headers: { accept: 'application/json' } }, this.tls(), 'discovery');
    let json: { keys?: Jwk[] };
    try {
      json = JSON.parse(answer.body) as { keys?: Jwk[] };
    } catch (err) {
      throw new GnapError('discovery', 'the issuer JWKS is not JSON', { cause: err });
    }
    if (answer.status !== 200 || !Array.isArray(json.keys)) throw new GnapError('discovery', `the issuer JWKS answered ${answer.status}`);
    this.#jwks = json.keys;
    return json.keys;
  }

  #sweep(): void {
    // The size bound is the cache's own, at the insert: expired entries go first, then the oldest.
    const cutoff = Date.now() - this.config.transactionTtlSec * 1000;
    this.#pending.deleteCreatedBefore(cutoff);
  }
}

function toParams(input: URLSearchParams | string | Record<string, string>): URLSearchParams {
  if (input instanceof URLSearchParams) return input;
  if (typeof input === 'string') {
    if (/^[a-z][a-z0-9+.-]*:/i.test(input) || input.startsWith('/')) {
      const url = new URL(input, 'http://localhost');
      return url.searchParams;
    }
    return new URLSearchParams(input.replace(/^[?#]/, ''));
  }
  return new URLSearchParams(Object.entries(input).filter((entry): entry is [string, string] => typeof entry[1] === 'string'));
}
