// The embedded iya-sts PEP (iya-sts #1206, this repository's #52). The PEP
// itself is the shared `iya-pep` package. This file only wires it in:
//
// - A `pep` section is off unless present. `pdpUrl` defaults to the realm
//   the grant endpoint belongs to, and `application` to this client's
//   registered identifier. `signals` follows the Shared Signals receiver
//   and `tlsCa` the library's trust anchors, unless the section says
//   otherwise. A relative `assertionKey` is read from the configuration's
//   directory, like `privateKey`.
// - The PEP's key is compared with the GNAP client instance key only, by
//   JWK thumbprint. The certificate's x5t#S256 is not that thumbprint.
// - A grant's person becomes the PEP's subject. No request header is read.
// - A receiver given this PEP asks for `pep-policies-changed` in local mode,
//   or in central mode with a Permit cache.
// - `iya-pep` is an optional peer dependency pinned to one commit, as the
//   Rust library's `pep` feature is optional and pinned. It is loaded only
//   when a `pep` section is present; a `pep` section without it is refused.
//   Only types are imported statically, and they are erased at runtime.
// - A decision is the package's own `Decision` instance, as every Rust
//   library re-exports `iya_pep::Decision`. Its TYPE is declared here, member
//   for member, instead of re-exported: a published declaration that imports
//   an optional peer fails a caller's type check when the peer is not
//   installed. `PackageShapes` below makes the build fail if the package's
//   `Decision`, `Obligation` or exports stop fitting these declarations.

import { createPublicKey } from 'node:crypto';
import { createRequire } from 'node:module';
import { isAbsolute, resolve } from 'node:path';
import { GnapError } from './errors.ts';
import type { ClientKey } from './keys.ts';
import type { Person } from './subject.ts';
import type * as IyaPep from 'iya-pep';

/** An obligation or advice the application must act on: iya-pep's `Obligation`. */
export interface Obligation {
  id: string;
  /** The Obligations Profile type, or `custom`; for an XACML advice, its id. */
  kind: string;
  properties: { [key: string]: unknown };
}

/**
 * The decision: iya-pep's `Decision`, which `decide` returns. `kind` is
 * `Permit`, `Deny` or `Unavailable`. `httpStatus()` is 200 only for a
 * Permit and 403 for a Deny and for Unavailable.
 */
export interface Decision {
  readonly kind: 'Permit' | 'Deny' | 'Unavailable';
  readonly obligations: Obligation[];
  readonly advice: Obligation[];
  readonly why: string;
  isPermit(): boolean;
  httpStatus(): number;
}

/** The Shared Signals event that says this application's policies changed. */
export const POLICIES_CHANGED_EVENT = 'urn:iya:sts:secevent:event-type:pep-policies-changed';

/** The `iya-pep` this library is built and tested against: `peerDependencies` names the same commit. */
export const IYA_PEP_SPEC = 'github:rcbj/iya-pep-nodejs#817bb22245d48e54718dde4bf91ff1cc85d92ac3';
/** A `pep` section without the package. */
export const MISSING_PACKAGE = `pep is configured, and the iya-pep package is not installed; install it to enable the embedded PEP: npm install ${IYA_PEP_SPEC}`;
const SAME_KEY = 'pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own';

/**
 * The decision's earlier name in this library. It is the package's
 * `Decision`: `kind` is `Permit`, `Deny` or `Unavailable`, and
 * `httpStatus()` is 200 only for a Permit.
 */
export type DecisionView = Decision;

/** What the subject wants to do, to what. The demo passes this; the library builds the engine's access. */
export interface AccessRequest {
  action: string;
  resourceType: string;
  resourceId: string;
  actionProperties?: Record<string, unknown>;
  resourceProperties?: Record<string, unknown>;
  context?: Record<string, unknown>;
}

/** The settings this library reads back. iya-pep keeps them on a field; a stand-in may use a function. */
interface PepSettings {
  mode?: unknown;
  permitCacheMs?: number;
  permit_cache_ms?: number;
  application?: string;
}

/** The engine, as this library calls it. Loaded only when a `pep` section is present. */
export interface EmbeddedPep {
  config: PepSettings | (() => PepSettings);
  keyThumbprint(): string;
  start(): void | Promise<void>;
  stop(): void | Promise<void>;
  decide(subject: unknown, access: unknown): unknown;
  onPolicyEvent?(payload: unknown): unknown;
  setEventStream?(state: unknown): void;
  status(): Record<string, unknown>;
}

/** JSON, as iya-pep types it. */
type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonMap = { [key: string]: Json };

/** The slice of iya-pep's exports this library calls. */
interface IyaPepModule {
  fromJson: (section: Json, defaultPdpUrl: string, defaultApplication: string) => unknown;
  create: (config: never) => unknown;
  user: (id: string, properties: JsonMap) => unknown;
  access: (action: string, resourceType: string, resourceId: string) => {
    actionProperties: JsonMap; resourceProperties: JsonMap; context: JsonMap;
  };
  jwkThumbprint: (jwk: JsonMap) => string | undefined;
  Decision: Function & {
    prototype: Decision;
    deny(why: string): Decision;
    unavailable(why: string): Decision;
  };
}

/**
 * Fails the build when the package no longer fits the declarations above
 * (iya-pep is a development dependency, so the build always has it). Not
 * exported, so no published declaration names iya-pep.
 */
type Fits<A, B> = [A] extends [B] ? true : false;
type PackageShapes = [
  Fits<IyaPep.Decision, Decision>,
  Fits<IyaPep.Obligation, Obligation>,
  Fits<typeof IyaPep, IyaPepModule>,
];
const packageShapes: PackageShapes = [true, true, true];
void packageShapes;

/** `config` is a field on iya-pep's Pep and a function on a stand-in. */
function readSettings(pep: EmbeddedPep): PepSettings {
  const value: unknown = pep.config;
  if (typeof value === 'function') {
    const read = value.call(pep) as PepSettings | undefined;
    return read ?? {};
  }
  if (value && typeof value === 'object') return value;
  return {};
}

/**
 * A decision made without the PEP, in the shape of the package's `Decision`,
 * for when the package is not installed (no `pep` section is configured).
 */
function standIn(kind: 'Deny' | 'Unavailable', why: string): Decision {
  return Object.freeze({
    kind,
    obligations: [],
    advice: [],
    why,
    isPermit: () => false,
    httpStatus: () => 403,
  }) as unknown as Decision;
}

/** A Deny that did not ask the PDP: the package's `Decision.deny`. */
export function deny(why: string): Decision {
  const pkg = loadIyaPep();
  return pkg ? pkg.Decision.deny(why) : standIn('Deny', why);
}

/** No PEP is configured, or a decision could not be asked: the package's `Decision.unavailable`. */
export function unavailable(why: string): Decision {
  const pkg = loadIyaPep();
  return pkg ? pkg.Decision.unavailable(why) : standIn('Unavailable', why);
}

/**
 * The iya-sts base a GNAP grant endpoint belongs to, realm prefix kept.
 * `https://sts/realm/acme/gnap` and a named server's
 * `https://sts/realm/acme/as/gnap` both give `https://sts/realm/acme`.
 * `https://sts/gnap` gives `https://sts`. An unparseable URL, a non-http(s)
 * URL, or one with no host gives `""`. `idTokenIssuer` is not used: it is
 * the origin and drops the realm.
 */
export function defaultPdpUrl(grantEndpoint: string): string {
  let url: URL;
  try {
    url = new URL(grantEndpoint);
  } catch {
    return '';
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || !url.hostname) return '';
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts[0] === 'realm' && parts[1]) return `${url.origin}/realm/${parts[1]}`;
  return url.origin;
}

/**
 * The id iya-sts's PIP resolves: `uid` from the `account` identifier, else
 * the assertion's `username` claim, else `preferred_username`, else `sub`.
 * Empty values are skipped until `sub`, which is kept even when empty.
 */
export function subjectId(person: Person): string {
  if (person.uid) return person.uid;
  const username = person.claims?.username;
  if (typeof username === 'string' && username) return username;
  if (person.preferredUsername) return person.preferredUsername;
  return person.sub ?? '';
}

/** The claims the PEP may send, plus `acr` and `amr` from the person when the claims lack them. */
export function subjectProperties(person: Person): Record<string, unknown> {
  const properties: Record<string, unknown> = { ...(person.claims ?? {}) };
  if (person.acr && properties.acr === undefined) properties.acr = person.acr;
  if (person.amr?.length && properties.amr === undefined) properties.amr = [...person.amr];
  return properties;
}

export function failureText(err: unknown): string {
  if (err && typeof err === 'object') {
    const detail = (err as { detail?: unknown }).detail;
    if (typeof detail === 'function') {
      const text = detail.call(err);
      if (typeof text === 'string' && text.trim()) return text;
    }
    if (typeof detail === 'string' && detail.trim()) return detail;
  }
  const message = err instanceof Error ? err.message : '';
  return message.trim() || 'the PEP could not decide';
}

/** The package, or undefined when it is not installed. `specifier` is for the tests. */
export function loadIyaPep(specifier = 'iya-pep'): IyaPepModule | undefined {
  try {
    // A non-literal require: nothing loads the package unless it is asked for.
    return createRequire(import.meta.url)(specifier) as IyaPepModule;
  } catch (err) {
    const code = (err as { code?: string }).code;
    if (code === 'MODULE_NOT_FOUND' || code === 'ERR_MODULE_NOT_FOUND') return undefined;
    throw err;
  }
}

function modeNameOf(mode: unknown): string {
  if (mode && typeof mode === 'object' && typeof (mode as { asString?: unknown }).asString === 'function') {
    return String((mode as { asString: () => string }).asString()).toLowerCase();
  }
  return typeof mode === 'string' ? mode.toLowerCase() : '';
}

/** `local`, or `central` with a Permit cache: the receiver asks for policy-change events. */
export function wantsEvents(pep: EmbeddedPep): boolean {
  const config = readSettings(pep);
  const cache = Number(config.permitCacheMs ?? config.permit_cache_ms ?? 0);
  return modeNameOf(config.mode) === 'local' || cache > 0;
}

export function applicationOf(pep: EmbeddedPep): string {
  return String(readSettings(pep).application ?? '');
}

/** `requested`, `excluded`, `down`, or `none`, from the engine's stream value. */
export function streamName(value: unknown): string {
  if (value && typeof value === 'object' && typeof (value as { asString?: unknown }).asString === 'function') {
    return String((value as { asString: () => string }).asString()).toLowerCase();
  }
  return typeof value === 'string' ? value.toLowerCase() : '';
}

function clientPublicJwk(key: ClientKey): Record<string, unknown> | undefined {
  if (key.jwk) return { ...key.jwk };
  try {
    return createPublicKey(key.privateKey).export({ format: 'jwk' }) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function thumbprintOf(pkg: IyaPepModule, jwk: Record<string, unknown>): string | undefined {
  try {
    return pkg.jwkThumbprint(jwk as JsonMap);
  } catch {
    return undefined;
  }
}

/**
 * Builds the PEP from the configuration's `pep` section. Checks that its
 * key is not the client instance key. Sends nothing; {@link GnapClient.create}
 * starts it.
 */
export function buildEmbeddedPep(
  section: Record<string, unknown>,
  grantEndpoint: string,
  application: string,
  signals: boolean,
  tlsCa: string | undefined,
  baseDir: string,
  clientKey: ClientKey,
): EmbeddedPep {
  const pkg = loadIyaPep();
  if (!pkg || typeof pkg.fromJson !== 'function' || typeof pkg.create !== 'function') {
    throw new GnapError('config', MISSING_PACKAGE);
  }
  const map: Record<string, unknown> = { ...section };
  if (!Object.hasOwn(map, 'signals')) map.signals = signals;
  if (!Object.hasOwn(map, 'tlsCa') && tlsCa?.includes('-----BEGIN')) map.tlsCa = tlsCa;
  if (typeof map.assertionKey === 'string' && map.assertionKey && !isAbsolute(map.assertionKey)) {
    map.assertionKey = resolve(baseDir || '.', map.assertionKey);
  }
  let config: unknown;
  try {
    config = pkg.fromJson(map as JsonMap, defaultPdpUrl(grantEndpoint), application);
  } catch (err) {
    throw new GnapError('config', failureText(err), { cause: err });
  }
  let pep: EmbeddedPep;
  try {
    pep = pkg.create(config as never) as EmbeddedPep;
  } catch (err) {
    throw new GnapError('config', failureText(err), { cause: err });
  }
  const jwk = clientPublicJwk(clientKey);
  const clientThumb = jwk ? thumbprintOf(pkg, jwk) : undefined;
  let pepThumb = '';
  try {
    pepThumb = pep.keyThumbprint() ?? '';
  } catch {
    pepThumb = '';
  }
  if (clientThumb && pepThumb && clientThumb === pepThumb) throw new GnapError('config', SAME_KEY);
  return holdUntilStarted(pep);
}

/**
 * iya-pep's `stop()` returns without setting its flag when `start()` has not
 * yet finished the first register and pull, and that `start()` then leaves a
 * loop running. A caller that stops as soon as the client is built, which the
 * configuration test does, has to be remembered and applied once `start()` settles.
 */
function holdUntilStarted(raw: EmbeddedPep): EmbeddedPep {
  let stopping = false;
  let begun: Promise<unknown> | undefined;
  const stopNow = () => raw.stop();
  return {
    get config() {
      return raw.config;
    },
    keyThumbprint() {
      return raw.keyThumbprint();
    },
    start() {
      if (!begun) {
        begun = Promise.resolve().then(() => raw.start());
        void begun.then(() => {
          if (stopping) return stopNow();
          return undefined;
        }, () => {
          if (stopping) return stopNow();
          return undefined;
        });
      }
      return begun as Promise<void>;
    },
    stop() {
      stopping = true;
      if (!begun) return stopNow();
      return begun.then(() => stopNow(), () => stopNow());
    },
    decide(subject, access) {
      return raw.decide(subject, access);
    },
    onPolicyEvent(payload) {
      return raw.onPolicyEvent?.(payload);
    },
    setEventStream(state) {
      raw.setEventStream?.(state);
    },
    status() {
      return raw.status();
    },
  };
}

/** The engine's access, from the plain request the caller passed. */
export function engineAccess(pkg: IyaPepModule, access: AccessRequest): unknown {
  const made = pkg.access(access.action, access.resourceType, access.resourceId);
  if (access.actionProperties) made.actionProperties = { ...access.actionProperties } as JsonMap;
  if (access.resourceProperties) made.resourceProperties = { ...access.resourceProperties } as JsonMap;
  if (access.context) made.context = { ...access.context } as JsonMap;
  return made;
}

/** The engine's subject for a person. */
export function engineSubject(pkg: IyaPepModule, person: Person): unknown {
  return pkg.user(subjectId(person), subjectProperties(person) as JsonMap);
}

/**
 * The PEP's answer, as the package's `Decision`. Anything that is not one (a
 * stand-in that answered badly) is Unavailable: a non-permit is HTTP 403.
 */
export function decisionOf(pkg: IyaPepModule, decision: unknown): Decision {
  if (decision instanceof pkg.Decision) return decision as Decision;
  return pkg.Decision.unavailable('the PEP could not decide');
}

/** What `GET /live-status` reports. Counts and policy versions, no credential. */
export function pepLiveStatus(pep: EmbeddedPep | undefined): Record<string, unknown> | undefined {
  if (!pep) return undefined;
  let status: Record<string, unknown> = {};
  try {
    status = pep.status() ?? {};
  } catch (err) {
    return { registered: false, holdsPolicy: false, mode: modeNameOf(readSettings(pep).mode) || 'local', lastError: failureText(err) };
  }
  const pick = (...names: string[]) => {
    for (const name of names) if (status[name] !== undefined && status[name] !== null) return status[name];
    return undefined;
  };
  const mode = modeNameOf(pick('mode')) || modeNameOf(readSettings(pep).mode) || 'local';
  return {
    name: String(pick('name') ?? ''),
    mode,
    application: String(pick('application') ?? applicationOf(pep)),
    registered: Boolean(pick('registered')),
    running: Boolean(pick('running')),
    holdsPolicy: Boolean(pick('holdsPolicy', 'holds_policy')),
    policyCount: Number(pick('policyCount', 'policy_count') ?? 0),
    syncToken: String(pick('syncToken', 'sync_token') ?? ''),
    eventsReceived: Number(pick('eventsReceived', 'events_received') ?? 0),
    eventStream: streamName(pick('eventStream', 'event_stream')),
    lastError: String(pick('lastError', 'last_error') ?? ''),
  };
}

/** The value `setEventStream` is given: the package's `EventStream` is the name. */
export function eventStreamValue(state: 'requested' | 'excluded' | 'down'): string {
  return state;
}
