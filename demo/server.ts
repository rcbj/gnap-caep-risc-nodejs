// The demo: a traditional server-rendered web application that signs people in with GNAP through
// gnap-caep-risc-nodejs. node:http and nothing else; Node runs this TypeScript file as it is.
//
// SEVERAL PEOPLE IN ONE BROWSER. The browser holds one cookie, `gnap_caep_risc_nodejs_sid`, naming an ACCOUNT SET: the people
// signed in to it, each a session of their own (their own grant, events and live channel). Which one a
// tab shows is in its URL, `/u/<account>/`, an id stable for as long as that person stays signed in.
//
//   GET  /                to the first account's page, or the sign-in page when nobody is signed in
//   GET  /login           starts a grant and redirects the browser; ?add=1 adds another person;
//                         ?account=<a> asks for that person again (a user hint and expectedSub)
//   GET  /callback        the redirect finish: checks the hash, continues the grant, 303 to the account
//   POST /gnap/push       a push finish, for a deployment that registers one. This demo uses redirect.
//   GET  /u/<a>/          that account's page; ?tab=events shows its CAEP and RISC events, ?tab=pep policy enforcement
//   GET  /u/<a>/events    Server-Sent Events for that account
//   GET  /u/<a>/api/signals  the same events as JSON (?after=<id>)
//   POST /u/<a>/signals/verify  asks the transmitter for a verification event
//   POST /u/<a>/signals/clear   empties that account's event log
//   POST /u/<a>/logout    signs that account out of this application; the others stay
//   POST /logout          signs every account in this browser out of this application
//   GET  /healthz         for the container's health check
//   GET  /live-status     JSON for scripts/live_iya_sts.py: signedIn and subject for this browser, the
//                         receiver state, the type and jti of every event received, and `pep` when a
//                         pep section is configured. No tokens.
//   GET  /u/<a>/attribute-protected   the PEP decides read on attribute-protected/attr1 for that account
//   GET  /u/<a>/orders/<id>     read on that order for that account; any other method is write
//   GET  /attribute-protected, /orders/<id>   the same for the browser's one account: 401 with nobody
//                         signed in, and 300 (choose an account) with several, so a tab never gets a
//                         decision about somebody it is not showing
//   GET  /pep-status      the PEP's status for a signed-in browser. 401 without a session.
//
// SHARED SIGNALS starts after the first successful sign-in, not when the process starts, so the home
// page does not contact the authorization server. One poll stream, authenticated by the application's
// OWN client-only grant (RFC 9635 section 1.6.2: no interaction, no subject) and the same key proof
// (mutual TLS in this demo), never by a person's grant. iya-sts issues it because configure-iya-sts
// marks the application gnapSkipInteraction. An ending event ends the matching local sessions only.
// `signals: false` does not start the receiver and does not contact a transmitter.
//
// SEVERAL USERS AT ONCE. Every request is handled concurrently by node:http. Per-person state lives in
// that person's session; the process-wide state is the receiver, its client-only grant, and the event
// lists every signed-in user sees (deliberately shared; capped).
//
// ACCOUNT SETS AND SIGN-IN. /login gives the browser's live account set a fresh id before it sends the
// browser away, so an `gnap_caep_risc_nodejs_sid` cookie planted earlier no longer reaches the set the person signs in to,
// and records that id in the sealed pending cookie. A callback merges into the browser's set only when
// the `gnap_caep_risc_nodejs_sid` it carries is live and is the one its pending cookie recorded; it never renames the set,
// so two tabs of one browser finishing at once both land in it. It clears only the pending grant it
// used. A callback that finds a live `gnap_caep_risc_nodejs_sid` other than the one it started from is refused rather than
// merged into it or replacing it. No set id ever leads to another one.
//
// A browser with no set yet that finishes two sign-ins at the same moment keeps one of them. The first
// callback to place its person creates the set and claims the browser's other outstanding pending
// grants; a callback whose pending cookie names a claimed grant is from that same browser, found no set
// because the first response has not reached it yet, and creates no session: its grant is dropped,
// nothing is tracked, and the tab is told to sign in again. The claim is by pending-grant id, which only
// that browser's sealed cookie carries, so it can never place or drop a sign-in in another browser.
//
// DIRECT GRANTS. When the authorization server grants a person with no interaction, /login holds the
// grant under a pending id of its own, puts that id in `gnap_caep_risc_nodejs_pending` like any other, and sends the browser
// to /callback?held=<id>. The callback places it by the same rules as a redirect finish, so two direct
// grants finishing at once in a browser with no set keep one person: the browser holds one `gnap_caep_risc_nodejs_pending`,
// the other callback is refused, and its grant is never placed or tracked.
//
// Two cookies. `gnap_caep_risc_nodejs_pending` names the outstanding grants (their ids only; the continuation stays in this
// process) and the account set they were started from, HMAC-signed, SameSite=Lax, path /: /login reads
// it to keep earlier tabs' grants outstanding. It is not Secure on an http finish URI, including
// localhost. `gnap_caep_risc_nodejs_sid` is the account set. Tokens never reach the browser.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  EVENT, GnapClient, GnapError, SignalsReceiver, trackedFromPerson, type Decision,
  type Grant, type Person, type SignalEvent,
} from 'gnap-caep-risc-nodejs';
import { onPort } from '../scripts/redirects.mjs';
import { chosenTab, policyPanel, tabs, type Tab } from './sections.ts';
import { personWithAccessTokenUid } from './uid-claim.ts';

const here = dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const CONFIG = resolve(process.env.GNAP_CONFIG || resolve(here, 'gnap.json'));
const SECRET = process.env.SESSION_SECRET ? Buffer.from(process.env.SESSION_SECRET) : randomBytes(32);
const SESSION_MS = 8 * 3600_000;
const MAX_SESSIONS = 10_000;
const STYLES = readFileSync(resolve(here, 'public/styles.css'));
const APP_JS = readFileSync(resolve(here, 'public/app.js'));
const loaded = (() => {
  try {
    const raw = JSON.parse(readFileSync(CONFIG, 'utf8')) as {
      signals?: unknown;
      ssf?: { transmitter?: string; pollIntervalMs?: number };
    };
    if (raw.signals === false) return { signalsOff: true, ssf: undefined };
    return { signalsOff: false, ssf: raw.ssf?.transmitter ? raw.ssf : undefined };
  } catch {
    return { signalsOff: false, ssf: undefined };
  }
})();
const SSF = loaded.ssf;

// Loaded on first use. The key is read and nothing is discovered, so the home page can render
// before the authorization server is reachable. A loopback finish URI follows the port this process
// listens on, which is the URI configure-iya-sts registers. Any other host is left as written.
let gnapClient: GnapClient | undefined;
let gnapError: string | undefined;

function readConfig(): { finishUri?: unknown; display?: { uri?: unknown } } {
  const raw = JSON.parse(readFileSync(CONFIG, 'utf8')) as { finishUri?: unknown; display?: { uri?: unknown } };
  if (typeof raw.finishUri === 'string' && raw.finishUri) raw.finishUri = onPort(raw.finishUri, PORT);
  if (raw.display && typeof raw.display.uri === 'string' && raw.display.uri) raw.display.uri = onPort(raw.display.uri, PORT);
  return raw;
}

function client(): GnapClient {
  if (!gnapClient) {
    try {
      gnapClient = GnapClient.create(GnapClient.resolve(readConfig(), dirname(CONFIG)));
      gnapError = undefined;
    } catch (err) {
      gnapError = err instanceof GnapError ? `${err.code}: ${err.message}` : (err as Error).message;
      throw err;
    }
  }
  return gnapClient;
}

function tryClient(): GnapClient | undefined {
  try {
    return client();
  } catch {
    return undefined;
  }
}

/** One received event, as the events tab draws it and the browser receives it. */
interface LoggedEvent {
  id: number;
  at: string;
  type: string;
  family: 'CAEP' | 'RISC' | 'SSF';
  ended: boolean;
  about: 'session' | 'stream';
  subject: string;
  members: Record<string, unknown>;
  jti: string;
}

interface Session {
  person: Person;
  grant: Grant;
  expires: number;
  setId: string;
  account: string;
  signals: LoggedEvent[];
}
const sessions = new Map<string, Session>();
const accountSets = new Map<string, string[]>();

function endSession(sid: string): void {
  const s = sessions.get(sid);
  sessions.delete(sid);
  if (!s) return;
  const set = accountSets.get(s.setId);
  if (set) {
    const left = set.filter((x) => x !== sid);
    if (left.length) accountSets.set(s.setId, left);
    else accountSets.delete(s.setId);
  }
}
const listeners = new Map<string, Set<ServerResponse>>();

function tell(sid: string, event: string, data: unknown, id?: number): void {
  for (const res of listeners.get(sid) ?? []) {
    res.write(`${id !== undefined ? `id: ${id}\n` : ''}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    if (event === 'signed-out') res.end();
  }
  if (event === 'signed-out') listeners.delete(sid);
}

const shortType = (uri: string) => uri.replace(/^.*\/event-type\//, '');
const familyOf = (uri: string): LoggedEvent['family'] => (/\/caep\//.test(uri) ? 'CAEP' : /\/risc\//.test(uri) ? 'RISC' : 'SSF');
// The heading and the account list prefer the access token's `uid` claim. Without that
// claim they use the user part of the account subject identifier. Shared Signals match
// the protocol subject, not either of those names.
const claimUsername = (person: Person) => typeof person.claims.username === 'string' ? person.claims.username : '';
const who = (person: Person) => person.uid || claimUsername(person) || person.preferredUsername || person.email || person.name || person.sub;

const LOG_SIZE = 25;
let sequence = 0;
const verificationsAsked = new Map<string, string>();
let streamStatus: { status: string; reason?: unknown; at: string } | undefined;

function logFor(sid: string, entry: LoggedEvent): void {
  const s = sessions.get(sid);
  if (!s) return;
  s.signals.unshift(entry);
  s.signals.length = Math.min(s.signals.length, LOG_SIZE);
  tell(sid, 'signal', entry, entry.id);
}

// Every event the receiver accepted, type and jti only, for GET /live-status. Capped like the logs.
const liveEvents: Array<{ type: string; jti: string }> = [];

let receiver: SignalsReceiver | undefined;
/** The application's own grant for the stream. Never a person's. */
let ssfGrant: Grant | undefined;
/** The one request for or rotation of {@link ssfGrant} in flight; concurrent polls share it. */
let ssfGrantLoading: Promise<Grant> | undefined;
let receiverState = loaded.signalsOff
  ? 'signals are off'
  : SSF
    ? 'waiting for the first sign-in'
    : 'not configured (no ssf block in the configuration file)';

function proofPhrase(gnap: GnapClient | undefined): string {
  const proof = gnap?.security.keyProof;
  const how = proof === 'mtls' ? 'mutual TLS'
    : proof === 'httpsig' ? 'HTTP message signatures'
      : proof === 'jwsd' ? 'detached JWS'
        : 'its key';
  return `GNAP access token, key-bound, proved by ${how}`;
}

async function watch(sid: string, person: Person, expires: number): Promise<void> {
  if (receiver) await receiver.track(trackedFromPerson(sid, person, new Date(expires)));
}

/** The Shared Signals rights in the configuration's access list. */
function ssfAccess(gnap: GnapClient): unknown[] {
  return (gnap.config.access ?? []).filter((right) =>
    typeof right === 'string' ? right === 'ssf.read' || right === 'ssf.manage' : (right as { type?: unknown })?.type === 'ssf');
}

const freshEnough = (grant: Grant | undefined) => !!grant && (grant.expiresAt === undefined || grant.expiresAt - Date.now() > 60_000);

/**
 * The application's own grant for the stream: a client-only grant, rotated when it is about to
 * expire, and requested again when it cannot be rotated. One request at a time, so concurrent polls
 * and verifications share it and an older grant never replaces a newer one.
 */
function streamGrant(gnap: GnapClient): Promise<Grant> {
  if (freshEnough(ssfGrant)) return Promise.resolve(ssfGrant!);
  ssfGrantLoading ??= (async () => {
    const from = ssfGrant;
    let next: Grant | undefined;
    if (from?.manage) {
      try {
        next = await gnap.ensureFresh(from);
      } catch (err) {
        console.warn(`ssf: the stream's grant did not rotate, so a new one is requested: ${explain(err)}`);
      }
    }
    if (!freshEnough(next)) {
      const started = await gnap.requestGrant({ access: ssfAccess(gnap), subject: false, interact: false });
      if (!('grant' in started)) throw new GnapError('protocol', 'the authorization server wanted an interaction for the application\'s own grant');
      next = started.grant;
    }
    ssfGrant = next;
    return next!;
  })().finally(() => {
    ssfGrantLoading = undefined;
  });
  return ssfGrantLoading;
}

function startReceiver(): void {
  if (!SSF || receiver) return;
  const gnap = tryClient();
  if (!gnap) return;
  const r = new SignalsReceiver({
    transmitter: SSF.transmitter!,
    tls: gnap.tls(),
    headers: async (request) => gnap.authorizationHeaders(await streamGrant(gnap), request),
    description: `gnap-caep-risc-nodejs demo (${gnap.config.application})`,
    // An ending event also drops the client's cached token rotations for that person.
    client: gnap,
    ...(SSF.pollIntervalMs ? { pollIntervalMs: SSF.pollIntervalMs } : {}),
    // The transmitter refused the stream grant's token (revoked, expired, or the grant finalized).
    // Drop it; the next call's headers() requests a new client-only grant.
    onUnauthorized: (err: GnapError) => {
      if (!ssfGrant) return;
      ssfGrant = undefined;
      console.warn(`ssf: the transmitter refused the stream's grant (${err.message.slice(0, 200)}); a new one is requested for the next poll`);
    },
    onEndSessions: (ids: string[], event: SignalEvent) => {
      for (const sid of ids) {
        endSession(sid);
        tell(sid, 'signed-out', { type: shortType(event.type), reason: event.payload.reason_user ?? event.payload.reason_admin ?? event.payload.reason ?? null });
      }
      console.log(`ssf: ${shortType(event.type)} ended ${ids.length} local session(s)`);
    },
  });
  r.setAddSubjects(gnap.config.addSubjects);
  r.usePep(gnap.pep);
  r.on('*', (event: SignalEvent) => {
    liveEvents.push({ type: event.type, jti: event.jti });
    if (liveEvents.length > 100) liveEvents.shift();
    const entry: LoggedEvent = {
      id: ++sequence,
      at: new Date().toISOString(),
      type: event.type,
      family: familyOf(event.type),
      ended: event.ended,
      about: 'session',
      subject: [event.subject.person, event.subject.email, event.subject.idpSession && `IdP session ${event.subject.idpSession}`]
        .filter(Boolean).join(', '),
      members: event.payload,
      jti: event.jti,
    };
    if (event.type === EVENT.verification) {
      const asker = verificationsAsked.get(String(event.payload.state ?? ''));
      verificationsAsked.delete(String(event.payload.state ?? ''));
      if (asker) logFor(asker, { ...entry, about: 'stream' });
      console.log(`ssf: verification received${asker ? '' : ' (asked by no session here)'}`);
      return;
    }
    if (event.type === EVENT.streamUpdated) {
      streamStatus = { status: String(event.payload.status ?? ''), reason: event.payload.reason, at: entry.at };
      for (const sid of listeners.keys()) tell(sid, 'stream', streamStatus);
      return;
    }
    if (!event.ended) for (const sid of event.sessions) logFor(sid, entry);
  });
  receiver = r;
  receiverState = 'starting';
  // Sessions placed before this point were tracked already; start() adds their subjects.
  for (const [sid, session] of sessions) void r.track(trackedFromPerson(sid, session.person, new Date(session.expires)));
  r.start().then(() => {
    receiverState = `polling stream ${r.stream?.stream_id} at ${SSF.transmitter}`;
  }, (err: Error) => {
    receiverState = `not running: ${err.message}`;
    receiver = undefined;
    console.warn(`ssf: the receiver did not start: ${err.message}`);
  });
}


const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const mac = (value: string) => createHmac('sha256', SECRET).update(value).digest('base64url');

function sealed(value: unknown): string {
  const body = Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${body}.${mac(body)}`;
}

function unseal<T>(token: string | undefined): T | undefined {
  if (!token) return undefined;
  const [body, tag] = token.split('.');
  if (!body || !tag) return undefined;
  const want = Buffer.from(mac(body));
  const got = Buffer.from(tag);
  if (want.length !== got.length || !timingSafeEqual(want, got)) return undefined;
  try {
    return JSON.parse(Buffer.from(body, 'base64url').toString()) as T;
  } catch {
    return undefined;
  }
}

// Browsers do not separate cookies by port, so two demos on one host must not share a cookie name:
// each is named after this repository.
/** The account set's cookie. */
export const SESSION_COOKIE = 'gnap_caep_risc_nodejs_sid';
/** The outstanding grants' cookie. */
export const PENDING_COOKIE = 'gnap_caep_risc_nodejs_pending';

function cookies(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) out[part.slice(0, eq).trim()] = decodeURIComponent(part.slice(eq + 1).trim());
  }
  return out;
}

// Secure only when the finish URI itself is https. An http finish, including localhost, is not.
let secureCookies = false;

function cookie(name: string, value: string, opts: { path?: string; maxAge?: number }): string {
  return [`${name}=${encodeURIComponent(value)}`, `Path=${opts.path ?? '/'}`, 'HttpOnly', 'SameSite=Lax',
    ...(secureCookies ? ['Secure'] : []), ...(opts.maxAge !== undefined ? [`Max-Age=${opts.maxAge}`] : [])].join('; ');
}

function accountsOf(req: IncomingMessage): Array<{ sid: string; session: Session }> {
  return accountsOfSet(cookies(req)[SESSION_COOKIE]);
}

function accountsOfSet(setId: string | undefined): Array<{ sid: string; session: Session }> {
  const out: Array<{ sid: string; session: Session }> = [];
  for (const sid of (setId && accountSets.get(setId)) || []) {
    const session = sessions.get(sid);
    if (!session) continue;
    if (session.expires <= Date.now()) {
      endSession(sid);
      void receiver?.untrack(sid);
      continue;
    }
    out.push({ sid, session });
  }
  return out;
}

function accountOf(req: IncomingMessage, account: string): { sid: string; session: Session } | undefined {
  return accountsOf(req).find((x) => x.session.account === account);
}

const samePerson = (a: Person, b: Person) => a.sub === b.sub && (a.iss ?? '') === (b.iss ?? '');

function send(res: ServerResponse, status: number, body: string | Buffer, headers: Record<string, string | string[]> = {}): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ...headers,
  });
  res.end(body);
}

function siteNav(account?: string): string {
  const base = account ? `/u/${esc(account)}` : '';
  return `<nav class="site-nav" aria-label="Demo pages"><a href="${base || '/'}${base ? '/' : ''}">Demo home</a><a href="${base}/attribute-protected">Attribute-protected</a><a href="${base}/orders/42">Order 42</a></nav>`;
}

function accountMenu(person: Person): string {
  const name = esc(who(person));
  return `<details class="acct-menu"><summary aria-label="Account menu"><span class="menu-name" title="${name}">${name}</span></summary><form method="post" action="/logout"><button type="submit">Sign out</button></form></details>`;
}

function signedInChrome(session: Session): string {
  return `<div class="topbar">${siteNav(session.account)}${accountMenu(session.person)}</div>`;
}

function page(title: string, body: string, chrome = ''): string {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title><link rel="stylesheet" href="/styles.css"></head>
<body><header><a href="/">gnap-caep-risc-nodejs demo</a></header>${chrome}<main>
${body}
</main><footer>A traditional web application signing in with GNAP through <a href="https://www.npmjs.com/package/gnap-caep-risc-nodejs">gnap-caep-risc-nodejs</a>.</footer></body>
</html>
`;
}

function member(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') {
    const values = Object.values(value as Record<string, unknown>);
    if (values.length && values.every((v) => typeof v === 'string')) return values.join(' / ');
    return JSON.stringify(value);
  }
  return String(value);
}

function logItem(e: LoggedEvent): string {
  const members = Object.entries(e.members)
    .filter(([k]) => k !== 'subject')
    .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(member(v))}</td></tr>`).join('');
  const outcome = e.about === 'stream' ? 'about the stream: the verification this session asked for' : e.ended ? 'ended this session' : 'recorded; this session continues';
  return `<li class="log-item" data-id="${e.id}">
  <div class="log-top"><span class="badge ${e.family.toLowerCase()}">${e.family}</span> <strong>${esc(shortType(e.type))}</strong> <time>${esc(e.at)}</time></div>
  <p class="log-outcome${e.ended ? ' ended' : ''}">${esc(outcome)}</p>
  ${e.subject ? `<p><small>Subject: ${esc(e.subject)}</small></p>` : ''}
  ${members ? `<table class="facts members">${members}</table>` : ''}
  <p><small>jti ${esc(e.jti)}</small></p>
</li>`;
}

function eventsPanel(base: string, session: Session, notice?: string): string {
  const stream = receiver?.stream;
  const delivered = (stream?.events_delivered ?? []) as string[];
  const lastId = session.signals[0]?.id ?? 0;
  const gnap = tryClient();
  return `<section class="card">
<h2>Shared Signals stream</h2>
${notice ? `<p class="notice">${esc(notice)}</p>` : ''}
<table class="facts">
<tr><th>Receiver</th><td>${esc(receiverState)}</td></tr>
<tr><th>Stream status</th><td id="stream-status">${esc(streamStatus ? `${streamStatus.status} (${streamStatus.at})` : 'enabled')}</td></tr>
${stream ? `<tr><th>Stream</th><td>${esc(stream.stream_id)}<br><small>poll delivery (RFC 8936) at ${esc(stream.delivery?.endpoint_url)}</small></td></tr>
<tr><th>Authentication</th><td>${esc(proofPhrase(gnap))}</td></tr>
<tr><th>Delivers</th><td>${delivered.map((t) => `<span class="badge ${familyOf(t).toLowerCase()}">${familyOf(t)}</span> ${esc(shortType(t))}`).join('<br>') || '(nothing yet)'}</td></tr>` : ''}
<tr><th>Ends this session on</th><td>session-revoked, credential-change, token-claims-change, account-disabled, account-purged, credential-compromise, sessions-revoked, identifier-changed</td></tr>
</table>
${stream ? `<form method="post" action="${base}/signals/verify" class="inline" id="verify-form"><button type="submit">Request verification event</button></form>` : ''}
</section>
<section class="card">
<h2>Event log</h2>
<p><small>The CAEP and RISC events about this session or its person, newest first, and the verification events this session asked for. Each appears here within moments of the receiver getting it: <span id="live-state">connecting…</span></small></p>
<ol class="log" id="log" data-last-id="${lastId}">${session.signals.map((e) => logItem(e)).join('')}</ol>
<p class="empty" id="log-empty"${session.signals.length ? ' hidden' : ''}>No CAEP or RISC event about this session yet. At the identity provider, change this person's password (credential-change), sign them out (session-revoked), or disable them (account-disabled), and watch this tab.</p>
<form method="post" action="${base}/signals/clear" class="inline"><button type="submit" class="secondary">Clear this session's log</button></form>
</section>`;
}

function accountBar(accounts: Array<{ session: Session }>, current: Session): string {
  const items = accounts.map(({ session: a }) => a === current
    ? `<li aria-current="true"><strong>${esc(who(a.person))}</strong></li>`
    : `<li><a href="/u/${esc(a.account)}/">${esc(who(a.person))}</a></li>`).join('');
  return `<nav class="accounts" aria-label="Accounts in this browser">
<span class="accounts-label">Signed in here:</span> <ul>${items}</ul>
<a class="button small" href="/login?add=1">Add another account</a>
${accounts.length > 1 ? '<form method="post" action="/logout" class="inline"><button type="submit" class="secondary small">Sign out of all accounts</button></form>' : ''}
</nav>`;
}

function claimRows(session: Session, gnap: GnapClient | undefined): string {
  const person = session.person;
  const username = person.uid || person.preferredUsername;
  const rows: Array<[string, string]> = [];
  if (username) rows.push(['Username', username]);
  rows.push(['Subject', person.sub]);
  if (person.iss) rows.push(['Issuer', person.iss]);
  if (person.email) rows.push(['Email', person.email]);
  if (person.name) rows.push(['Name', person.name]);
  if (person.preferredUsername && person.preferredUsername !== username) {
    rows.push(['Preferred username', person.preferredUsername]);
  }
  if (person.sid) rows.push(['Provider session', person.sid]);
  if (gnap) rows.push(['Key proof', gnap.security.keyProof]);
  rows.push(['Bound token', session.grant.bearer ? 'no' : 'yes']);
  if (session.grant.grantId) rows.push(['Grant', session.grant.grantId]);
  if (person.acr) rows.push(['acr', person.acr]);
  if (person.amr?.length) rows.push(['amr', person.amr.join(', ')]);
  rows.push(['ID token checked', person.assertionVerified ? 'yes' : 'no']);
  return rows.map(([name, value]) => `<tr><th>${esc(name)}</th><td>${esc(value)}</td></tr>`).join('');
}

/**
 * What GET /live-status puts under pep, plus the decision counters from pep.status()
 * when that report leaves them out. Nothing when no PEP is configured.
 */
function pepForPage(gnap: GnapClient | undefined): unknown {
  if (!gnap) return undefined;
  let live: Record<string, unknown> | undefined;
  try {
    live = gnap.pepStatus();
  } catch (err) {
    console.warn(`pep status: ${(err as Error).message}`);
    return { error: 'status could not be read' };
  }
  if (!live) return undefined;
  let raw: Record<string, unknown> | undefined;
  try {
    raw = gnap.config.pep?.status();
  } catch {
    raw = undefined;
  }
  if (!raw) return live;
  const out: Record<string, unknown> = { ...live };
  for (const key of ['decisions', 'allowed', 'refused', 'denied', 'unavailable']) {
    if (out[key] === undefined && raw[key] !== undefined) out[key] = raw[key];
  }
  return out;
}

function home(session: Session | undefined, gnap: GnapClient | undefined, problem?: string, tab: Tab = 'identity', notice?: string,
  accounts: Array<{ session: Session }> = [], gone?: string): string {
  if (session) {
    const base = `/u/${session.account}`;
    const identity = `<table class="facts">${claimRows(session, gnap)}</table>
<p><small>The access token, the continuation and the management token stay in this process. This page does not show them.</small></p>`;
    const count = session.signals.length;
    const panel = tab === 'events' ? eventsPanel(base, session, notice) : tab === 'pep' ? policyPanel(pepForPage(gnap)) : identity;
    return page('Signed in', `<h1>Signed in as ${esc(who(session.person))}</h1>
${accountBar(accounts, session)}
${gone ? `<p class="notice">${esc(gone)}</p>` : ''}
${tabs(base, tab, count)}
<p id="signal-banner" class="problem" hidden></p>
<p id="signal-toast" class="notice" hidden></p>
<div role="tabpanel" id="panel" data-base="${base}" data-tab="${tab}" data-last-id="${session.signals[0]?.id ?? 0}">${panel}</div>
<form method="post" action="${base}/logout" class="inline"><button type="submit">Sign out of this account</button></form>
<script src="/app.js"></script>`, signedInChrome(session));
  }
  return page('Sign in', `<h1>Sign in with GNAP</h1>
${problem ? `<p class="problem">${esc(problem)}</p>` : ''}
<p>This application is a GNAP client with a registered key${gnap ? ` (${esc(gnap.config.application)}, proved by ${esc(gnap.security.keyProof)})` : ''}.
The private key stays on the server. The browser is sent to the authorization server and comes back with an interaction hash;
the continuation token and the access token never pass through it. Tokens are key-bound.
iya-sts asks the client to wait before the continuation (<code>gnap.continueWaitS</code>, five seconds unless the realm changes it); this application waits at the callback.</p>
${gnap ? '<p class="buttons"><a class="button primary" href="/login">Sign in with GNAP</a></p>' : ''}`);
}

const SIGNED_IN_CSP = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

interface PendingCookie {
  ids: string[];
  set?: string;
}

function explain(err: unknown): string {
  if (err instanceof GnapError) {
    const detail = err.gnapError ? `${err.gnapError}: ${err.message}` : `${err.code}: ${err.message}`;
    return detail;
  }
  return (err as Error).message;
}

/**
 * Pending-grant ids of a browser whose first account set a callback created, each with that set: the
 * creating callback's own id and every other id its pending cookie named. A callback with no live set
 * whose pending cookie names one of these while that set is still live is a second sign-in from the
 * same browser that finished at the same moment, and is not placed. Nothing here is ever used to reach
 * a set. Each id is random and carried only by that browser's sealed cookie. Capped by count.
 */
const claimedPending = new Map<string, string>();

function claim(ids: readonly string[], setId: string): void {
  for (const id of ids) {
    claimedPending.delete(id);
    claimedPending.set(id, setId);
  }
  while (claimedPending.size > MAX_SESSIONS) claimedPending.delete(claimedPending.keys().next().value!);
}

/** Whether another sign-in from this browser already created its first account set, still live. */
function siblingPlaced(ids: readonly string[]): boolean {
  return ids.some((id) => {
    const setId = claimedPending.get(id);
    return setId !== undefined && accountSets.has(setId);
  });
}

/** Moves a live account set to a fresh id; the old id stops working at once. */
function renewSet(held: string): string {
  const setId = randomBytes(32).toString('base64url');
  const members = accountSets.get(held) ?? [];
  accountSets.set(setId, members);
  accountSets.delete(held);
  for (const x of members) {
    const s = sessions.get(x);
    if (s) s.setId = setId;
  }
  return setId;
}

/** Ends sessions past their expiry when the store is full; throws when it is still full. */
function roomForSession(): void {
  if (sessions.size >= MAX_SESSIONS) {
    for (const [k, s] of sessions) {
      if (s.expires > Date.now()) continue;
      endSession(k);
      void receiver?.untrack(k);
    }
  }
  if (sessions.size >= MAX_SESSIONS) throw new Error('too many sessions');
}

/** Grants issued with no interaction, by the pending id /login gave them, until their callback. */
const heldGrants = new Map<string, { grant: Grant; until: number }>();

function holdGrant(grant: Grant): string {
  const now = Date.now();
  for (const [k, v] of heldGrants) {
    if (v.until > now && heldGrants.size < MAX_SESSIONS) break;
    heldGrants.delete(k);
  }
  const id = `held-${randomBytes(18).toString('base64url')}`;
  // As long as the pending cookie that names it.
  heldGrants.set(id, { grant, until: now + 600_000 });
  return id;
}

/** The held grant, when this browser's pending cookie names it; it is taken once. */
function takeHeld(id: string, ids: readonly string[]): { grant: Grant; pendingId: string } {
  if (!ids.includes(id)) throw new GnapError('validation', 'this callback is not a sign-in this browser started');
  const held = heldGrants.get(id);
  heldGrants.delete(id);
  if (!held || held.until <= Date.now()) throw new GnapError('validation', 'this sign-in was already completed or has expired');
  return { grant: held.grant, pendingId: id };
}

/** A new, empty account set. */
function newSet(): string {
  const setId = randomBytes(32).toString('base64url');
  accountSets.set(setId, []);
  return setId;
}

/**
 * Adds a signed-in person to an account set the caller chose (a live one, or one newSet() just made)
 * with no await since its last look at the sets. Nothing here awaits before the set is written, so
 * concurrent callbacks cannot interleave inside the choice.
 */
async function placeSession(into: string, person: Person, grant: Grant): Promise<{ account: string; setId: string; setCookie: string }> {
  const sid = randomBytes(32).toString('base64url');
  const until = Date.now() + SESSION_MS;
  const shown = personWithAccessTokenUid(person, grant.accessToken);
  const existing = accountsOfSet(into).find((a) => samePerson(a.session.person, shown));
  const account = existing?.session.account ?? randomBytes(9).toString('base64url');
  sessions.set(sid, { person: shown, grant, expires: until, signals: [], setId: into, account });
  if (existing) endSession(existing.sid);
  const order = [...(accountSets.get(into) ?? [])];
  const at = existing ? order.indexOf(existing.sid) : -1;
  if (at >= 0) order[at] = sid;
  else order.push(sid);
  accountSets.set(into, order);
  if (existing) {
    tell(existing.sid, 'replaced', {});
    await receiver?.untrack(existing.sid);
  }
  startReceiver();
  await watch(sid, shown, until);
  console.log(`signed in ${who(shown)} (${shown.sub}); ${order.length} account(s) in this browser`);
  const longest = Math.max(...(accountSets.get(into) ?? [sid]).map((x) => sessions.get(x)?.expires ?? 0));
  return { account, setId: into, setCookie: cookie(SESSION_COOKIE, into, { maxAge: Math.floor((longest - Date.now()) / 1000) }) };
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolveBody, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 1_000_000) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/** Unavailable, in the shape of iya-pep's Decision, for when the client did not load. A non-permit is 403. */
function noClient(why: string): Decision {
  return { kind: 'Unavailable', obligations: [], advice: [], why, isPermit: () => false, httpStatus: () => 403 } as unknown as Decision;
}

/**
 * Decides for one account. `account` is the account the URL names (`/u/<a>/...`). Without one, the
 * browser's only account is used; with several, the browser is asked to choose (300), because which
 * person a page decides for must be the one the tab shows.
 */
async function protect(
  req: IncomingMessage,
  res: ServerResponse,
  account: { sid: string; session: Session } | undefined,
  path: string,
  action: string,
  resourceType: string,
  resourceId: string,
  draw: (decision: Decision) => { title: string; body: string },
): Promise<void> {
  let chosen = account;
  if (!chosen) {
    const all = accountsOf(req);
    if (!all.length) {
      return send(res, 401, page('Sign in', `<h1>Sign in first</h1>
<p>Sign in first.</p>
<p class="buttons"><a class="button primary" href="/login">Sign in with GNAP</a></p>`));
    }
    if (all.length > 1) {
      const links = all.map(({ session }) => `<li><a href="/u/${esc(session.account)}${esc(path)}">${esc(who(session.person))}</a></li>`).join('');
      return send(res, 300, page('Choose an account', `<h1>Choose an account</h1>
<p>Several people are signed in here. Open this page as:</p><ul>${links}</ul>`));
    }
    chosen = all[0];
  }
  const gnap = tryClient();
  const decision = gnap
    ? await gnap.decideGrant(chosen!.session.grant, { action, resourceType, resourceId })
    : noClient(gnapError || 'the client did not load');
  const drawn = draw(decision);
  return send(res, decision.httpStatus(), page(drawn.title, drawn.body, signedInChrome(chosen!.session)));
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://demo.invalid');
  const method = req.method ?? 'GET';

  if (url.pathname === '/healthz') return send(res, 200, 'ok', { 'content-type': 'text/plain' });
  if (url.pathname === '/styles.css') return send(res, 200, STYLES, { 'content-type': 'text/css; charset=utf-8', 'cache-control': 'max-age=300' });
  if (url.pathname === '/live-status' && method === 'GET') {
    const first = accountsOf(req)[0];
    const pep = tryClient()?.pepStatus();
    return send(res, 200, JSON.stringify({
      signedIn: Boolean(first),
      subject: first ? who(first.session.person) : null,
      receiver: receiverState,
      events: liveEvents,
      ...(pep ? { pep } : {}),
    }), { 'content-type': 'application/json' });
  }
  if (url.pathname === '/pep-status' && method === 'GET') {
    if (!accountsOf(req)[0]) return send(res, 401, 'sign in first', { 'content-type': 'text/plain' });
    const live = tryClient()?.pepStatus();
    const body = live
      ? { enabled: true, registered: live.registered, mode: live.mode, policy: { held: live.holdsPolicy, count: live.policyCount, syncToken: live.syncToken }, eventsReceived: live.eventsReceived }
      : { enabled: false, registered: false, mode: null, policy: { held: false, count: 0 }, why: 'no pep section is configured' };
    return send(res, 200, JSON.stringify(body), { 'content-type': 'application/json' });
  }
  if (url.pathname === '/app.js') return send(res, 200, APP_JS, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'max-age=300' });

  const scoped = /^\/u\/([A-Za-z0-9_-]{6,32})(\/.*)?$/.exec(url.pathname);
  const hereAccount = scoped ? accountOf(req, scoped[1] ?? '') : undefined;
  const sub = scoped ? (scoped[2] ?? '/') : undefined;

  // The protected pages: /u/<a>/... decides for that account, the bare path for the only one.
  const protectedPath = scoped ? (hereAccount ? sub : undefined) : url.pathname;
  if (protectedPath === '/attribute-protected') {
    return protect(req, res, hereAccount, protectedPath, 'read', 'attribute-protected', 'attr1', (decision) => {
      const what = `<p><small>The demo application's policy permits <code>read</code> on <code>attribute-protected</code> when your directory attribute <code>attr1</code> is <code>abc123</code>. The PEP asked iya-sts's PIP for it: it is not in your grant or its ID token assertion.</small></p>`;
      if (decision.isPermit()) {
        return { title: 'Attribute-protected', body: `<h1>Allowed</h1><p class="notice">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>${what}` };
      }
      if (decision.kind === 'Deny') {
        return { title: 'Forbidden', body: `<h1>Not allowed</h1><p class="problem">The PEP denied it: ${esc(decision.why)}</p>${what}` };
      }
      return { title: 'No decision', body: `<h1>No decision</h1><p class="problem">The PEP could not decide: ${esc(decision.why)}</p>${what}` };
    });
  }
  const order = protectedPath ? /^\/orders\/([^/]+)$/.exec(protectedPath) : null;
  if (order?.[1]) {
    const id = order[1];
    const action = method === 'GET' || method === 'HEAD' ? 'read' : 'write';
    return protect(req, res, hereAccount, protectedPath!, action, 'order', id, (decision) => {
      if (decision.isPermit()) {
        return { title: 'Order', body: `<h1>Order ${esc(id)}</h1><p>The PEP permitted <code>${esc(action)}</code>.</p>` };
      }
      if (decision.kind === 'Deny') {
        return { title: 'Forbidden', body: `<h1>Not allowed</h1><p>The PEP denied <code>${esc(action)}</code> on order ${esc(id)}: ${esc(decision.why)}</p>` };
      }
      return { title: 'No decision', body: `<h1>No decision</h1><p>The PEP could not decide: ${esc(decision.why)}</p>` };
    });
  }

  if (scoped && !hereAccount) {
    if (sub === '/api/signals') return send(res, 401, JSON.stringify({ signedIn: false }), { 'content-type': 'application/json', 'cache-control': 'no-store' });
    if (sub === '/events') return send(res, 204, '');
    res.writeHead(303, { location: '/?gone=1', 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (hereAccount && sub === '/events' && method === 'GET') {
    const sid = hereAccount.sid;
    res.writeHead(200, {
      'content-type': 'text/event-stream', 'cache-control': 'no-store', 'x-accel-buffering': 'no', 'referrer-policy': 'no-referrer',
    });
    const after = Number(req.headers['last-event-id'] ?? url.searchParams.get('after') ?? 0) || 0;
    res.write('retry: 2000\n\n');
    for (const e of [...hereAccount.session.signals].reverse()) if (e.id > after) res.write(`id: ${e.id}\nevent: signal\ndata: ${JSON.stringify(e)}\n\n`);
    if (streamStatus) res.write(`event: stream\ndata: ${JSON.stringify(streamStatus)}\n\n`);
    const set = listeners.get(sid) ?? new Set<ServerResponse>();
    set.add(res);
    listeners.set(sid, set);
    const keepAlive = setInterval(() => res.write(': keep-alive\n\n'), 20_000);
    req.on('close', () => {
      clearInterval(keepAlive);
      set.delete(res);
      if (!set.size) listeners.delete(sid);
    });
    return;
  }

  if (hereAccount && sub === '/api/signals' && method === 'GET') {
    const session = hereAccount.session;
    const after = Number(url.searchParams.get('after') ?? 0) || 0;
    const events = [...session.signals].reverse().filter((e) => e.id > after);
    return send(res, 200, JSON.stringify({ signedIn: true, events, lastId: session.signals[0]?.id ?? after, streamStatus: streamStatus ?? null }), { 'content-type': 'application/json', 'cache-control': 'no-store' });
  }

  if (url.pathname === '/' && method === 'GET') {
    const first = accountsOf(req)[0];
    if (first) {
      const carried = url.searchParams.get('gone') ? '?gone=1' : url.searchParams.get('again') ? '?again=1' : '';
      res.writeHead(303, { location: `/u/${first.session.account}/${carried}`, 'cache-control': 'no-store' });
      res.end();
      return;
    }
  }

  if ((url.pathname === '/' || (hereAccount && sub === '/')) && method === 'GET') {
    const session = hereAccount?.session;
    const gnap = tryClient();
    const problem = gnap ? undefined : `The GNAP client is not configured yet: ${gnapError ?? 'the key could not be read'}. Run npm run generate-key, then npm run configure-iya-sts.`;
    const tab = chosenTab(url.searchParams.get('tab'));
    const notice = url.searchParams.get('verify') === 'sent'
      ? 'Asked for a verification event; it shows in the log within a few seconds.'
      : url.searchParams.get('verify') === 'failed' ? 'The transmitter refused the verification request; see the demo\'s log.' : undefined;
    const gone = url.searchParams.get('gone') ? 'The account you opened is no longer signed in here.'
      : url.searchParams.get('again') ? 'Another sign-in in this browser finished at the same moment, and this one was not kept. Sign in again to add that person.' : undefined;
    return send(res, 200, home(session, gnap, gone && !session ? gone : problem, tab, notice, accountsOf(req), gone), session ? {
      'content-security-policy': SIGNED_IN_CSP,
    } : {});
  }

  if (url.pathname === '/login' && method === 'GET') {
    try {
      const gnap = client();
      const again = url.searchParams.get('account') ? accountOf(req, url.searchParams.get('account')!) : undefined;
      const person = again?.session.person;
      const started = await gnap.requestGrant({
        ...(person?.sub ? { expectedSub: person.sub } : {}),
        ...(person?.sub && person.iss ? { user: { sub_ids: [{ format: 'iss_sub', iss: person.iss, sub: person.sub }] } } : {}),
      });
      const setNow = cookies(req)[SESSION_COOKIE];
      // The browser's live set gets a fresh id before anyone signs in to it (see ACCOUNT SETS above).
      const set = setNow && accountSets.has(setNow) ? renewSet(setNow) : undefined;
      // A grant issued with no interaction is held, not placed, until the browser comes back to the
      // callback with the pending cookie that names it (see DIRECT GRANTS above).
      const id = 'grant' in started ? holdGrant(started.grant) : started.pending.id;
      const earlier = unseal<PendingCookie>(cookies(req)[PENDING_COOKIE]);
      const ids = [id, ...(earlier?.ids ?? [])].slice(0, 3);
      const pending = cookie(PENDING_COOKIE, sealed({ ids, ...(set ? { set } : {}) }), { maxAge: 600 });
      const setCookies = [pending];
      if (set) {
        const longest = Math.max(...(accountSets.get(set) ?? []).map((x) => sessions.get(x)?.expires ?? 0));
        setCookies.push(cookie(SESSION_COOKIE, set, { maxAge: Math.max(0, Math.floor((longest - Date.now()) / 1000)) }));
      }
      const location = 'grant' in started ? `/callback?held=${encodeURIComponent(id)}` : started.redirectUrl;
      res.writeHead('grant' in started ? 303 : 302, { location, 'set-cookie': setCookies, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
      res.end();
    } catch (err) {
      const what = explain(err);
      console.warn(`sign-in did not start: ${what}`);
      send(res, 400, page('Sign-in failed', `<h1>Sign-in failed</h1><p class="problem">${esc(what)}</p><p><a href="/">Start again</a></p>`));
    }
    return;
  }

  if (url.pathname === '/callback' && method === 'GET') {
    const gnap = client();
    const pending = unseal<PendingCookie>(cookies(req)[PENDING_COOKIE]);
    const clearPending = cookie(PENDING_COOKIE, '', { maxAge: 0 });
    try {
      const held = url.searchParams.get('held');
      const done = held !== null
        ? takeHeld(held, pending?.ids ?? [])
        : await gnap.finishRedirect(url.searchParams, { allowedIds: pending?.ids ?? [] });
      if (!done.grant.subject) throw new GnapError('validation', 'the grant has no subject');
      // From here to placeSession's write of the set there is no await, so no other callback changes
      // the sets between this look and that write.
      const ids = pending?.ids ?? [];
      // Only the grant this callback used leaves the cookie: another tab's sign-in can still finish.
      const left = ids.filter((id) => id !== done.pendingId);
      const pendingWith = (set: string | undefined) => left.length
        ? cookie(PENDING_COOKIE, sealed({ ids: left, ...(set ? { set } : {}) }), { maxAge: 600 })
        : clearPending;
      const setNow = cookies(req)[SESSION_COOKIE];
      // The browser's set, only when its cookie is the set this sign-in started from (or a callback of
      // this browser created since): a set id planted in between is not merged into.
      const live = pending?.set && setNow === pending.set && accountSets.has(pending.set) ? pending.set : undefined;
      if (!live && siblingPlaced(ids)) {
        // Another sign-in from this browser created its first set a moment ago and this callback did
        // not see it yet. The browser keeps that one; this person is not signed in here.
        claimedPending.delete(done.pendingId);
        console.log(`sign-in of ${who(done.grant.subject)} not kept: another sign-in in the same browser finished at the same moment`);
        res.writeHead(303, { location: '/?again=1', 'set-cookie': pendingWith(pending?.set), 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
        res.end();
        return;
      }
      if (!live && setNow && accountSets.has(setNow)) {
        // The browser holds a set this sign-in did not start from: planted, or changed by a sign-in
        // started at the same moment. It is neither joined nor replaced.
        throw new GnapError('validation', 'this browser\'s accounts changed while the sign-in was under way; start it again');
      }
      roomForSession();
      const into = live ?? newSet();
      // The browser's first set: its other outstanding grants are claimed, so a callback of theirs
      // that finishes before this response reaches the browser is not placed in a second set.
      if (!live) claim(ids, into);
      const placed = await placeSession(into, done.grant.subject, done.grant);
      res.writeHead(303, {
        location: `/u/${placed.account}/`,
        'set-cookie': [pendingWith(placed.setId), placed.setCookie],
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
      });
      res.end();
    } catch (err) {
      const what = explain(err);
      console.warn(`sign-in refused: ${what}`);
      send(res, 400, page('Sign-in failed', `<h1>Sign-in failed</h1><p class="problem">${esc(what)}</p><p><a href="/">Start again</a></p>`), { 'set-cookie': clearPending });
    }
    return;
  }

  if (url.pathname === '/gnap/push' && method === 'POST') {
    try {
      const gnap = client();
      const text = await readBody(req);
      await gnap.finishPush(text ? JSON.parse(text) as unknown : undefined);
      startReceiver();
      res.writeHead(204, { 'cache-control': 'no-store' });
      res.end();
    } catch (err) {
      const what = explain(err);
      console.warn(`push finish refused: ${what}`);
      send(res, 400, JSON.stringify({ error: what }), { 'content-type': 'application/json' });
    }
    return;
  }

  if (hereAccount && sub === '/signals/verify' && method === 'POST') {
    let outcome = 'failed';
    const sid = hereAccount.sid;
    if (receiver?.stream) {
      try {
        const state = randomBytes(12).toString('base64url');
        verificationsAsked.set(state, sid);
        if (verificationsAsked.size > 1000) verificationsAsked.delete(verificationsAsked.keys().next().value!);
        await receiver.verify(state);
        outcome = 'sent';
      } catch (err) {
        console.warn(`ssf: verification request refused: ${(err as Error).message}`);
      }
    }
    if (String(req.headers.accept ?? '').includes('application/json')) {
      return send(res, outcome === 'sent' ? 202 : 502, JSON.stringify({ outcome }), { 'content-type': 'application/json', 'cache-control': 'no-store' });
    }
    res.writeHead(303, { location: `/u/${hereAccount.session.account}/?tab=events&verify=${outcome}`, 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (hereAccount && sub === '/signals/clear' && method === 'POST') {
    hereAccount.session.signals = [];
    res.writeHead(303, { location: `/u/${hereAccount.session.account}/?tab=events`, 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (hereAccount && sub === '/logout' && method === 'POST') {
    endSession(hereAccount.sid);
    await receiver?.untrack(hereAccount.sid);
    tell(hereAccount.sid, 'signed-out', {});
    res.writeHead(303, { location: '/', 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (url.pathname === '/logout' && method === 'POST') {
    for (const { sid } of accountsOf(req)) {
      endSession(sid);
      await receiver?.untrack(sid);
      tell(sid, 'signed-out', {});
    }
    res.writeHead(303, { location: '/', 'set-cookie': cookie(SESSION_COOKIE, '', { maxAge: 0 }), 'cache-control': 'no-store' });
    res.end();
    return;
  }

  send(res, 404, page('Not found', '<h1>Not found</h1>'));
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err: Error) => {
    console.error(err);
    if (!res.headersSent) send(res, 500, page('Error', `<h1>Something went wrong</h1><p class="problem">${esc(err.message)}</p><p><a href="/">Home</a></p>`));
    else res.end();
  });
});

try {
  const finishUri = readConfig().finishUri;
  secureCookies = new URL(typeof finishUri === 'string' && finishUri ? finishUri : 'http://localhost/callback').protocol === 'https:';
} catch (err) {
  console.warn(`cannot read ${CONFIG}: ${(err as Error).message}`);
}

server.listen(PORT, () => console.log(`gnap-caep-risc-nodejs demo on port ${PORT}, configuration ${CONFIG}`));
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    receiver?.stop();
    server.close(() => process.exit(0));
  });
}
