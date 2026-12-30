/**
 * gnap-caep-risc-nodejs: a server-side GNAP client for a traditional web application.
 *
 * ```ts
 * import { GnapClient } from 'gnap-caep-risc-nodejs';
 *
 * const gnap = GnapClient.fromFile('gnap.json');   // loads the key; does not discover
 * const started = await gnap.requestGrant();       // send the browser to started.redirectUrl
 * const done = await gnap.finishRedirect(query, { allowedIds });
 * ```
 *
 * The private key stays in this process. Tokens are key-bound. The browser carries only the
 * interaction hash.
 *
 * @packageDocumentation
 */

export { GnapClient, PUSH_FINISH_PARAM } from './client.ts';
export type { Continuation, FinishedGrant, Grant, GrantRequestOptions, PendingGrant, SecurityPosture } from './client.ts';
export { defaultPdpUrl, IYA_PEP_SPEC, subjectId, subjectProperties, POLICIES_CHANGED_EVENT, wantsEvents } from './pep.ts';
export type { AccessRequest, Decision, DecisionView, EmbeddedPep, Obligation } from './pep.ts';
export { readConfigFile, resolveConfig } from './config.ts';
export type { GnapConfigFile, ResolvedConfig } from './config.ts';
export { discoverGrantServer, discoverOpenId, validateGrantServer, wellKnownUrls } from './discovery.ts';
export type { GrantServerMetadata, OpenIdMetadata } from './discovery.ts';
export { GnapError } from './errors.ts';
export type { GnapErrorCode } from './errors.ts';
export { interactionHash } from './hash.ts';
export { GNAP_PENDING_ALGS, jwkThumbprint, loadClientKey, publicKeyObject } from './keys.ts';
export { JwsSigningKey, PQ_SIGNING_ALGS, SIGNING_ALGS } from './signing-key.ts';
export type { ClientKey, KeyProof, PublicJwk } from './keys.ts';
export { personFrom } from './subject.ts';
export type { Person } from './subject.ts';
export { createSelfSignedKeyPair } from './x509.ts';
export { SESSION_INDEX_EVICTED, SignalsReceiver } from './ssf/receiver.ts';
export type { SignalEvent, SignalsReceiverOptions, SignedRequest } from './ssf/receiver.ts';
export { HashedSessionIndex, MemorySessionIndex, SessionLookupMiss, trackedFromPerson } from './ssf/session-index.ts';
export type { MemorySessionIndexOptions, SessionEvictedListener, SessionIndex, TrackedSession, UnreadableRow } from './ssf/session-index.ts';
export {
  RandomCacheKeyProvider, StaticCacheKeyProvider, slotKey, sealEntry, openEntry, cacheAad,
  DEFAULT_IDLE_TIMEOUT, DEFAULT_ABSOLUTE_LIFETIME,
} from './cache.ts';
export type { CacheEnvelope, CacheKey, CacheKeyProvider, CacheLifetimes, TokenCacheOptions } from './cache.ts';
export { EVENT, CAEP_EVENTS, RISC_EVENTS, DEFAULT_EVENTS_REQUESTED, DEFAULT_ENDING_EVENTS, CREDENTIAL_ENDING_EVENTS, subjectOf } from './ssf/events.ts';
export type { SubjectRef } from './ssf/events.ts';
