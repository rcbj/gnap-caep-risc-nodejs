# What the library keeps, and how

The library holds a little state between calls, all of it in this process's memory. It does not keep the application's sessions or the grants it returns: those are the application's, wherever it stores them.

| What | Holds a token | Where |
|---|---|---|
| Pending grants, from `requestGrant()` until the finish (the pending id is a random value of its own) | the continuation token | `GnapClient`, sealed |
| The rotations it has done, so a caller with the old grant gets the new one | the access token and the management token | `GnapClient`, sealed |
| Interaction hashes already used | no | `GnapClient`, by HMAC slot |
| Continuation URIs this client revoked | no | `GnapClient`, by HMAC slot |
| The Shared Signals session index | no (local session ids, subjects, emails, provider session ids) | `MemorySessionIndex`, sealed, by HMAC slot |

## Defaults

Nothing needs to be configured. With no option at all:

| Feature | Default |
|---|---|
| Encryption of every entry above | **on**: AES-256-GCM under a random 32-byte key made when the client (or index) is built, held in memory only, never exported or logged |
| Slot names | **on**: HMAC-SHA-256 under a second random key. No session id, subject, email, provider session id, hash or token is a map key |
| `idleTimeout` | **24 hours** (`0` turns it off) |
| `absoluteLifetime` | **30 days** (`0` turns it off) |
| Single-flight rotation and compare-and-set | **on** |
| Redaction of tokens and keys | **on** |
| Ending sessions on Shared Signals events | **on when the application runs a `SignalsReceiver`**, for the same events as before (`DEFAULT_ENDING_EVENTS`); nothing changes without one |
| Ending sessions on credential-change, token-claims-change, identifier-changed | **off**: opt in with `endOn` and `CREDENTIAL_ENDING_EVENTS` |
| Dropping the client's kept rotations on an ending event | **off** unless the receiver is given `client` |
| `cacheKeyProvider` | **off**: the random in-memory key |
| `pushFinishToken` | **off**: a push finish checks the hash against every pending grant. On, each grant's finish URI carries a random `gnap_finish` token, a finish opens only the grant it names, and a finish without a token is refused; the finish URI then differs per grant, so turn it on only where the authorization server accepts that (one that matches a registered finish URI exactly refuses it) |
| A Shared Signals event the receiver could not apply (a store or key error, a row under a key this process does not hold) | **left unacknowledged for `retryWindowMs` (15 minutes)**, so it is delivered again; then refused and its events retried at the start of every poll, on a list of at most `retryListSize` (10000), each ending only sessions tracked up to `retryClockSkewMs` (60 seconds) after its SET's `iat`. A redelivery of an event already applied is acknowledged without acting twice |
| GNAP key binding | unchanged: every token is bound to the client's key, a `bearer` token is refused |

## Encrypted entries

Every entry is an envelope `{ v, kid, nonce, ct }` (`v: 1` in the session index; `v: 2` in the token cache, which also binds each entry's `grantedAt` and tags): a fresh 12-byte nonce per write, and the ciphertext with its 16-byte tag appended (node:crypto `aes-256-gcm`). The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) concatenation of `iya-token-cache/v1`, the store's namespace, the entry's slot and the key id, so an entry moved to another slot or store does not open. Every base64url member must be exactly what an encoder writes (the URL-safe alphabet, no padding, and re-encoding gives the same text); anything else is not an envelope. An entry that does not authenticate, or is not an envelope, is deleted and treated as absent: a pending grant is then not found (the person starts again), and a kept rotation is simply not used. An entry under a key id this store does not know (another process may already have it, during a rolling rotation) is a miss for that read only and is **kept**. When the key provider throws (a KMS outage) or answers a promise, the read or write throws a `GnapError` with code `cache_key_unavailable`, whose message names no provider detail, and nothing is deleted. Where a miss would accept something, the client fails closed: a finish is refused while the used-hash set cannot be read, and `decideGrant` denies while the revoked list cannot be read.

## Key providers

```ts
interface CacheKeyProvider {
  current(): { kid: string; key: Uint8Array };   // writes
  byId(kid: string): Uint8Array | undefined;     // reads, by the entry's kid
  indexKey(): Uint8Array;                        // HMAC key for slot names
}
```

- `RandomCacheKeyProvider` is the default. Its keys die with the process. `destroy()` zero-fills them. The key belongs to the store: every client, receiver or cache over one `MemorySessionIndex` (or one backing map) reads every entry in it. Each `GnapClient` has its own caches, and its own key for them.
- `StaticCacheKeyProvider(keys, currentKid, indexKey)` takes 32-byte keys (a `Uint8Array` or base64url), for an application that wants its own. To rotate, add the new key and make it current: older entries stay readable by their `kid` until they expire. Keep `indexKey` the same.
- A KMS: unwrap the keys once at start and pass a `StaticCacheKeyProvider`, or implement the interface. The library's stores are synchronous, so `current()` and `byId()` are too. No KMS SDK is a dependency of this library.

Pass it to the client, the index or the receiver:

```ts
const gnap = GnapClient.fromFile('gnap.json', { cacheKeyProvider, idleTimeout: 8 * 3600_000 });
const receiver = new SignalsReceiver({ ..., sessionIndex: sharedIndex, cacheKeyProvider, client: gnap });
```

## Hashed slot keys

A slot is `base64url(HMAC-SHA-256(indexKey, id))`, or `base64url(SHA-256(id))` with no provider (`slotKey()`). The session index keeps a row per local session under its slot and a set of slots per subject, per lowercased email and per provider session, each under its own slot; the local session id a lookup hands back is sealed in the row.

An **application's own `SessionIndex`** (shared by several processes) is given values as they are unless the receiver has a `cacheKeyProvider`: then the receiver wraps it in `HashedSessionIndex` and the index sees HMAC slots in place of the subject, the email and the provider session (the local session id is unchanged, since it is handed back to end the session). Every process must use the same `indexKey`. With an application index and no provider, the receiver logs one warning naming `cacheKeyProvider`. An email is matched only when verified. Rows written by an earlier version may still name an email, in an application's own index, and are found by it until they end.

**Upgrading changes slot keys.** Entries an application index wrote before it was given a `cacheKeyProvider` are not found under their new slots: track the sessions again (or let them sign in once more).

## Revocation on Shared Signals

When the application runs a `SignalsReceiver`, an event in `endOn` ends the matching local sessions through the index (so an event received by one process ends a session another process created, when they share an index) and calls `onEndSessions`. The default `endOn`, `DEFAULT_ENDING_EVENTS`, is unchanged: CAEP `session-revoked`, and RISC `account-disabled`, `account-purged`, `credential-compromise` and `sessions-revoked`. **Opt in** to CAEP `credential-change` and `token-claims-change` and RISC `identifier-changed` with `endOn: [...DEFAULT_ENDING_EVENTS, ...CREDENTIAL_ENDING_EVENTS]` (and add `identifier-changed` to `eventsRequested`). Only a CAEP `session-revoked` naming a provider session ends just the sessions from it; every other event ends every session of the person, even when its complex subject also names a session. After a `token-claims-change` the person signs in again and gets the new claims.

The library's own removals come first: the client forgets the subject and the sessions leave the index, and only then is `onEndSessions` called. A callback that throws is logged once, naming nothing, and the SET is still acknowledged: the library has already done what it can.

Give the receiver `client: gnap` and an ending event also calls `gnap.forget(subject, type)`: the rotations the client kept for that person are dropped (for a `session-revoked` naming a provider session, only that session's; for any other event naming only a provider session, also each person found to hold it), and a rotation of theirs in flight is not kept or handed back.

A SET is acknowledged only once it was applied. When a lookup, a removal or `forget` fails — a store error, a key provider that is unavailable, an index row under a key this process does not hold — the SET is neither acknowledged nor reported as an error (which would make the transmitter drop it), so it is delivered again, to this process or to one that holds the key. A lookup that opens some rows and not others still ends the sessions it could read, and keeps every row it could not open (under a key id it does not know, or one that does not authenticate under its key of that id). Each session index row carries a sign-in marker in its clear metadata: random, written once when a sign-in creates the row, and kept when the same session is added again. The rows a lookup could not open are recorded, with their markers, when the SET first fails (an empty record when it opened them all; when the lookup failed before it listed the person, the first later delivery or retry that lists them makes the record, and until then the retry stays pending); once the SET is past its window, the retry removes exactly those rows, each only while it still carries the same marker (`MemorySessionIndex.dropUnreadable`). A row a new sign-in has made since, in the same slot or another, is kept and does not hold the retry back. A captured row the index cannot remove at all (an application's index without `dropUnreadable`, or one that answers `undefined`) keeps the event on the retry list until it is removed or the event's deadline drops it. The kept rotations of the client are different: `forget` ends them by their tags and sign-in time, from clear metadata alone, without opening them, so an entry it cannot open is removed like any other. Those tags and that time are bound into the entry's seal (envelope `v: 2`, whose additional authenticated data also carries the entry's `grantedAt` and each tag): a store writer who changes either leaves an entry that no longer opens, and a read deletes it and reports it absent. That lasts `retryWindowMs` (default 15 minutes) from the first failure, however often the SET is delivered. After it, the SET is refused with `setErrs`, and its events not yet applied go on a retry list of at most `retryListSize` (default 10000; when it is full the oldest is dropped and logged), each with a deadline: the SET's first failure plus `retryWindowMs`, the token cache's absolute lifetime (the `absoluteLifetime` of the receiver's `client`, 30 days by default, and 30 days when it is off or no client is given) and 60 seconds; an event past its deadline is dropped unapplied at the start of the next retry pass, which logs one line, applied again at the start of every poll until each succeeds, at most 100 of them or for 2 seconds per poll, whichever comes first: an entry tried and still failing moves to the back, the next poll goes on from the first one not tried, and the budget running out is logged once until the list again fits in one. A SET whose `iat` is longer ago than `retryWindowMs` is past its window at its first failure. The receiver remembers the first failure of at most `failureTrackSize` (default 10000) SETs; one pushed out of that list is past its window, so if it fails again it is refused and its events go on the retry list at once. An event applied again from that list, or a SET delivered again after it failed, carries the earlier of its SET's `iat` and the time the SET first failed (the failure time when it has no `iat`), and ends only the sessions tracked, and drops only the rotations kept, at or before it plus `retryClockSkewMs` (default 60000; `0` turns the tolerance off). An `iat` is in whole seconds, so each time compared with it is rounded down to whole seconds first: a session tracked in the `iat`'s own second is at it. The tolerance is there because the transmitter's clock and this one can differ, and signing out once more a person who signed in again is the safer error than missing a revocation. A sign-in later than that is never ended by the event. A session tracked again under the same local id keeps the time it was first tracked, in the receiver and in `MemorySessionIndex`. For the client's grants the time compared is when the person signed in (`Grant.grantedAt`, kept across rotations): a grant signed in at or before the bound has its kept rotations dropped and a rotation in flight not kept, however recently it was rotated, and one signed in after the bound keeps its grant. A grant with no `grantedAt` (stored by an earlier version) is ended with its person's grants. **An application's own `SessionIndex` must honour the optional `notAfter` argument of `byPerson`, `byEmail` and `byIdpSession`** (answering only sessions whose tracking time, rounded down to whole seconds, is at or before it): the receiver filters the sessions it tracked itself, but not one another process tracked, so an index that ignores it may let a re-applied event end a session another process tracked after the event. `MemorySessionIndex` and `HashedSessionIndex` honour it. Each such SET is logged once, naming nothing. The events of a SET already applied are not run again when it is delivered again, and a SET delivered again after it was applied is acknowledged without acting twice (the receiver remembers the last 10000 `jti`s it handled).

## Lifetimes

Each entry carries `createdAt`, `lastUsedAt`, and a version: a random 64-bit generation made when the slot is created and a count within it, so a version read before a sign-out never matches the entry a later sign-in writes. A read deletes an entry older than `absoluteLifetime` or unused for `idleTimeout`, or past its own expiry (a pending grant's `transactionTtlSec`, a token's `expires_in`), and reports it absent. `lastUsedAt` is written back at most once a minute, by compare-and-set on the version read. There are no timers; each store's size bound is kept at the insert, without opening or scanning anything: first the entries that have already ended, found by a heap of the times each ends (from its plaintext metadata: its expiry, `createdAt` and `lastUsedAt`), then the oldest live entries in insertion order. Ending a person's kept rotations (`forget`, `revoke`) goes by HMAC tags kept beside each entry, also without opening it.

The session index has no idle timeout: nothing tells it when a session is used, and forgetting a live session would stop events from ending it. Its rows end at the `expiresAt` the application gives `track()`. At its size bound it drops a row past that expiry first; only when none has ended does it drop the oldest live row, and then the receiver that tracked that session ends it through `onEndSessions`, with an event of type `SESSION_INDEX_EVICTED`, since no event could find it any more. A lookup that reaches a row it cannot open here (a key id this process does not hold, or a failing provider) throws `cache_key_unavailable` instead of answering fewer sessions, and the row is kept.

## Push finish

A push finish (`finishMethod: 'push'`) arrives with no browser and no pending id: only the `hash` and `interact_ref` the authorization server posts. By default `finishPush(body)` checks the hash against every pending grant, opening each one. The pending grants are bounded at the insert to **1001 entries** (`max: 1001`, the bound earlier releases kept: they trimmed to 1000 and then added the new one), and those older than `transactionTtlSec` are dropped before each insert, so one push finish opens at most 1001 entries, and usually only the grants started within `transactionTtlSec`.

`pushFinishToken: true` makes a push finish open one entry: each grant's finish URI gets a random 32-byte `gnap_finish` query parameter, and `finishPush(body, { url })` looks the pending grant up by the token's HMAC slot. An unknown token finishes nothing, and a finish without a token (no `url`, or a URL without the parameter) is refused rather than checked against every pending grant.

**It stays off by default because the finish URI then differs for every grant.** An authorization server that matches the finish URI against the client's registered finish URIs exactly — iya-sts does, and refuses an unregistered one in product mode — refuses every push finish URI that carries the token, so turning it on by default would stop push finishes working there. Turn it on only with an authorization server that accepts the extra query parameter on a registered finish URI.

## Rotation

`rotate()` and `ensureFresh()` are single-flight per management handle: concurrent callers share one request, and a later caller with the old grant gets the kept result. The result is written by compare-and-set. When the server answers `invalid_rotation` or `invalid_continuation` for the handle just sent, the client reads its kept rotations once more and uses one another call made a moment earlier; otherwise the error is the caller's (sign in again). A grant revoked with `revoke()` or `rememberRevoked()`, or whose person was forgotten, while its rotation ran is not kept and the call fails. The kept rotations are this process's own: several processes do not share them.

## Redaction

A `Grant`, its `continue` and `manage` handles, a `PendingGrant`, a key provider and the index print `[redacted]` from `String()` and `util.inspect`. A `Grant` keeps its tokens in `JSON.stringify`, because an application stores grants in its own session store; seal what it stores. A `GnapError`'s `continuation` is not enumerable and is redacted. An error's message names a status and at most an `error` code, never a response body. The library logs no token.

## Wiping

JavaScript cannot reliably wipe memory: strings are immutable and the collector moves and copies. The library zero-fills the plaintext buffers it seals and opens, and `destroy()` zero-fills a key provider's keys, as a best effort. It does not harden the process (core dumps, `mlock`); an application that wants that does it at the operating system.
