// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Concurrency through the demo: the real demo/server.ts in a child process against the stub GNAP
// authorization server and transmitter. Each simulated browser is its own cookie jar; the people
// sign in at the same moment and each must end with their own session and only their own.

import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, it } from 'node:test';
import { startStub, stubConfig, together, type Stub } from '../packages/gnap-caep-risc-nodejs/test/concurrency-stub.ts';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const sleep = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));

async function freePort(): Promise<number> {
  for (;;) {
    const port = await new Promise<number>((done, fail) => {
      const probe = createServer();
      probe.once('error', fail);
      probe.listen(0, '127.0.0.1', () => {
        const { port: got } = probe.address() as { port: number };
        probe.close(() => done(got));
      });
    });
    // Never a port another local service owns.
    if (port !== 3000 && port !== 8081 && (port < 18481 || port > 18495)) return port;
  }
}

/** A cookie jar that sends a cookie only under its Path, as a browser does. */
class Browser {
  jar = new Map<string, { value: string; path: string }>();
  readonly demo: string;
  constructor(demo: string) {
    this.demo = demo;
  }
  header(path = '/'): string {
    const at = path.split('?')[0]!;
    return [...this.jar]
      .filter(([, c]) => c.path === '/' || at === c.path || at.startsWith(`${c.path}/`))
      .map(([k, c]) => `${k}=${c.value}`).join('; ');
  }
  set(name: string, value: string): void {
    this.jar.set(name, { value, path: '/' });
  }
  value(name: string): string | undefined {
    return this.jar.get(name)?.value;
  }
  take(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(';');
      const eq = pair!.indexOf('=');
      const k = pair!.slice(0, eq).trim();
      const v = pair!.slice(eq + 1).trim();
      const path = attributes.map((a) => a.trim()).find((a) => /^path=/i.test(a))?.slice(5) || '/';
      if (/Max-Age=0/i.test(line) || v === '') this.jar.delete(k);
      else this.jar.set(k, { value: v, path });
    }
  }
  copy(): Browser {
    const b = new Browser(this.demo);
    b.jar = new Map(this.jar);
    return b;
  }
  async get(path: string, method = 'GET', keep = true): Promise<Response> {
    const res = await fetch(this.demo + path, { method, redirect: 'manual', headers: { cookie: this.header(path) } });
    if (keep) this.take(res);
    return res;
  }
}

const accountIn = (res: Response) => (res.headers.get('location') ?? '').split('/')[2] ?? '';

describe('concurrency: the demo with several users', { concurrency: 1 }, () => {
  let stub: Stub;
  let demo: ChildProcess;
  let base = '';
  let dir = '';
  let log = '';

  async function signIn(b: Browser, sub: string, add = false): Promise<{ status: number; account: string }> {
    const login = await b.get(add ? '/login?add=1' : '/login');
    assert.equal(login.status, 302, `login: ${await login.text()}`);
    const cb = await b.get(`/callback?${stub.finishFor(login.headers.get('location')!, sub)}`);
    return { status: cb.status, account: accountIn(cb) };
  }

  /** Finishes each started sign-in as its person, all at once, with the cookies the browser holds now. */
  function finishTogether(b: Browser, started: Array<[Response, string]>): Promise<Response[]> {
    const cookie = b.header('/callback');
    return Promise.all(started.map(([login, sub]) =>
      fetch(`${base}/callback?${stub.finishFor(login.headers.get('location')!, sub)}`, { redirect: 'manual', headers: { cookie } })));
  }

  const tracked = (sub: string) => stub.subjects.has(JSON.stringify({ format: 'iss_sub', iss: stub.base, sub }));

  async function untilTracked(sub: string): Promise<void> {
    const deadline = Date.now() + 5000;
    while (!tracked(sub)) {
      if (Date.now() > deadline) throw new Error(`${sub} was never added to the stream:\n${log}`);
      await sleep(20);
    }
  }

  const subjectOf = async (b: Browser) => ((await (await b.get('/live-status')).json()) as { subject: string | null }).subject;
  const canOpen = async (b: Browser, account: string) => (await b.get(`/u/${account}/`, 'GET', false)).status === 200;

  function assertHomeTabs(page: string, account: string, active: 'identity' | 'events' | 'pep'): void {
    const base = `/u/${account}`;
    assert.ok(page.includes('<nav class="page-tabs" role="tablist" aria-label="Sections">'), 'tablist');
    for (const id of ['identity', 'events', 'pep'] as const) {
      const selected = id === active ? 'true' : 'false';
      assert.ok(page.includes(`href="${base}/?tab=${id}" aria-selected="${selected}"`), `${id} ${selected}`);
    }
    assert.ok(page.includes('>Identity</a>'));
    assert.ok(page.includes('CAEP &amp; RISC events <span class="count" id="signal-count">'));
    assert.ok(page.includes('>Policy enforcement</a>'));
    assert.ok(page.includes(`<div role="tabpanel" id="panel" data-base="${base}" data-tab="${active}"`), 'panel');
  }

  before(async () => {
    stub = await startStub();
    const port = await freePort();
    base = `http://127.0.0.1:${port}`;
    dir = mkdtempSync(join(tmpdir(), 'gnap-demo-conc-'));
    const config = join(dir, 'gnap.json');
    writeFileSync(config, JSON.stringify(stubConfig(stub, {
      finishUri: `${base}/callback`,
      ssf: { transmitter: stub.base, pollIntervalMs: 50 },
    })));
    demo = spawn(process.execPath, ['--import', join(here, 'library-from-source.mjs'), join(root, 'demo/server.ts')], {
      env: { ...process.env, PORT: String(port), GNAP_CONFIG: config },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    demo.stdout!.on('data', (chunk) => { log += chunk; });
    demo.stderr!.on('data', (chunk) => { log += chunk; });
    for (let i = 0; ; i += 1) {
      try {
        if ((await fetch(`${base}/healthz`)).ok) break;
      } catch {
        // not listening yet
      }
      if (i > 200 || demo.exitCode !== null) throw new Error(`the demo did not start:\n${log}`);
      await sleep(50);
    }
  });

  after(async () => {
    demo?.kill();
    await stub?.close();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  it('the signed-in home has Identity, events, and policy tabs', async () => {
    const b = new Browser(base);
    const signed = await signIn(b, 'tab-ada');
    assert.equal(signed.status, 303, log);
    const home = await (await b.get(`/u/${signed.account}/`, 'GET', false)).text();
    assertHomeTabs(home, signed.account, 'identity');
    const events = await (await b.get(`/u/${signed.account}/?tab=events`, 'GET', false)).text();
    assertHomeTabs(events, signed.account, 'events');
    assert.match(events, /<h2>Event log<\/h2>/);
    assert.doesNotMatch(events, /verification event requested/i);
    const policy = await (await b.get(`/u/${signed.account}/?tab=pep`, 'GET', false)).text();
    assertHomeTabs(policy, signed.account, 'pep');
    assert.match(policy, /<h2>Policy enforcement<\/h2>/);
    assert.match(policy, /No policy enforcement point is configured\./);
  });

  it('signs in 12 people in 12 browsers at once, each seeing only themselves', async () => {
    const people = Array.from({ length: 12 }, (_, i) => ({ b: new Browser(base), sub: `user${i}` }));
    const results = await together(people.length, (i) => signIn(people[i]!.b, people[i]!.sub));
    const done = results.map((one) => {
      assert.equal(one.status, 'fulfilled', log);
      return (one as PromiseFulfilledResult<{ status: number; account: string }>).value;
    });
    for (const [i, p] of people.entries()) {
      assert.equal(done[i]!.status, 303, log);
      assert.equal(await subjectOf(p.b), p.sub);
      assert.equal(await canOpen(p.b, done[i]!.account), true);
      assert.equal(await canOpen(people[(i + 1) % people.length]!.b, done[i]!.account), false, 'a neighbour cannot open it');
    }
    await people[0]!.b.get('/logout', 'POST');
    assert.equal(await subjectOf(people[0]!.b), null);
    for (const p of people.slice(1)) assert.equal(await subjectOf(p.b), p.sub, 'the others stay signed in');
  });

  it('keeps every account when two tabs of one browser finish their sign-ins at once', async () => {
    for (let round = 0; round < 4; round += 1) {
      const b = new Browser(base);
      const alice = await signIn(b, `alice${round}`);
      const l1 = await b.get('/login?add=1');
      const l2 = await b.get('/login?add=1');
      const [r1, r2] = await finishTogether(b, [[l1, `bob${round}`], [l2, `carol${round}`]]);
      assert.equal(r1!.status, 303, log);
      assert.equal(r2!.status, 303, log);
      const accounts = [alice.account, accountIn(r1!), accountIn(r2!)];
      for (const last of [[r1!, r2!], [r2!, r1!]]) {
        const view = b.copy();
        view.take(last[0]!);
        view.take(last[1]!);
        for (const account of accounts) assert.equal(await canOpen(view, account), true, `round ${round}: ${account} kept whichever response came last`);
      }
    }
  });

  it('keeps one account when two tabs of a new browser finish their first sign-ins at once, and nothing of the other', async () => {
    for (let round = 0; round < 4; round += 1) {
      const b = new Browser(base);
      const l1 = await b.get('/login');
      const l2 = await b.get('/login');
      const subs = [`dora${round}`, `ed${round}`];
      const responses = await finishTogether(b, [[l1, subs[0]!], [l2, subs[1]!]]);
      for (const r of responses) assert.equal(r.status, 303, log);
      const placed = responses.map((r) => r.headers.get('location') ?? '');
      const keptAt = placed.findIndex((l) => l.startsWith('/u/'));
      assert.ok(keptAt >= 0, `round ${round}: one sign-in is placed: ${placed.join(', ')}`);
      assert.equal(placed[1 - keptAt], '/?again=1', `round ${round}: the other is told to sign in again`);
      const kept = accountIn(responses[keptAt]!);
      for (const order of [[0, 1], [1, 0]]) {
        const view = b.copy();
        for (const i of order) view.take(responses[i]!);
        assert.equal(await canOpen(view, kept), true, `round ${round}: the kept account, whichever response came last`);
        assert.equal(await subjectOf(view), subs[keptAt], `round ${round}: only the kept person is signed in here`);
        const page = await (await view.get(`/u/${kept}/`, 'GET', false)).text();
        assertHomeTabs(page, kept, 'identity');
        assert.match(page, new RegExp(`>${subs[keptAt]}<`));
        assert.doesNotMatch(page, new RegExp(`>${subs[1 - keptAt]}<`), `round ${round}: the other person is not in the account list`);
      }
      await untilTracked(subs[keptAt]!);
      assert.equal(tracked(subs[1 - keptAt]!), false, `round ${round}: the other person was never tracked by the receiver`);
      assert.match(log, new RegExp(`sign-in of ${subs[1 - keptAt]} not kept`), `round ${round}: and no session was made for them`);
    }
  });

  it('never joins or drops a sign-in across browsers', async () => {
    // Two new browsers finishing at the same moment are each placed, in a set of their own.
    const a = new Browser(base);
    const z = new Browser(base);
    const la = await a.get('/login');
    const lz = await z.get('/login');
    const [ra, rz] = await Promise.all([finishTogether(a, [[la, 'oscar']]), finishTogether(z, [[lz, 'peggy']])]);
    a.take(ra![0]!);
    z.take(rz![0]!);
    assert.equal(await subjectOf(a), 'oscar', log);
    assert.equal(await subjectOf(z), 'peggy', log);
    assert.equal(await canOpen(a, accountIn(rz![0]!)), false);
    assert.equal(await canOpen(z, accountIn(ra![0]!)), false);

    // A set id planted before the sign-in: /login gives the set a fresh id, and the planted id reaches
    // nothing, not even through a later sign-in callback of the browser that planted it.
    const mallory = new Browser(base);
    await signIn(mallory, 'mallory');
    const planted = mallory.value('gnap_caep_risc_nodejs_sid')!;
    const victim = new Browser(base);
    victim.set('gnap_caep_risc_nodejs_sid', planted);
    const signedIn = await signIn(victim, 'trent');
    assert.equal(signedIn.status, 303, log);
    assert.notEqual(victim.value('gnap_caep_risc_nodejs_sid'), planted, 'the set has a new id');
    assert.equal(await canOpen(victim, signedIn.account), true);
    assert.equal(await canOpen(mallory, signedIn.account), false, 'the planted id does not reach the person who signed in');
    const again = await signIn(mallory, 'mallory');
    assert.equal(again.status, 303, log);
    assert.equal(await canOpen(mallory, signedIn.account), false, 'nor does a sign-in callback carrying it');
    assert.equal(await canOpen(victim, again.account), false, 'and the planter is not added to the victim\'s set');

    // A set id planted between /login and the callback: the callback is refused, not merged into it.
    const other = new Browser(base);
    const started = await other.get('/login');
    other.set('gnap_caep_risc_nodejs_sid', mallory.value('gnap_caep_risc_nodejs_sid')!);
    const [refused] = await finishTogether(other, [[started, 'victor']]);
    assert.equal(refused!.status, 400, log);
    assert.equal(await subjectOf(mallory), 'mallory', 'the planted set is unchanged');
    const page = await (await mallory.get(`/u/${again.account}/`, 'GET', false)).text();
    assert.match(page, />mallory</);
    assert.doesNotMatch(page, />victor</);
    assert.equal(tracked('victor'), false, 'and the refused person has no session to track');
  });

  it('keeps one account when two direct grants finish at once in a new browser, and nothing of the other', async () => {
    for (let round = 0; round < 4; round += 1) {
      const subs = [`uma${round}`, `vic${round}`];
      stub.directGrants.push(...subs);
      const b = new Browser(base);
      // Both start with the same (empty) cookies, as two tabs of one new browser opened together.
      const cookie = b.header('/login');
      const logins = await Promise.all(subs.map(() => fetch(`${base}/login`, { redirect: 'manual', headers: { cookie } })));
      assert.equal(stub.directGrants.length, 0, 'both were granted with no interaction');
      for (const l of logins) assert.equal(l.status, 303, log);
      // The browser applies the two responses in either order, then follows both redirects at once.
      for (const i of round % 2 ? [1, 0] : [0, 1]) b.take(logins[i]!);
      const next = b.header('/callback');
      const followed = await Promise.all(logins.map((l) =>
        fetch(base + l.headers.get('location')!, { redirect: 'manual', headers: { cookie: next } })));
      for (const r of followed) b.take(r);
      const kept = await subjectOf(b);
      const keptAt = subs.indexOf(kept ?? '');
      assert.ok(keptAt >= 0, `round ${round}: one of them is signed in here: ${kept}`);
      const account = (await b.get('/', 'GET', false)).headers.get('location') ?? '';
      const shown = await (await b.get(account, 'GET', false)).text();
      assert.match(shown, new RegExp(`>${kept}<`));
      assert.doesNotMatch(shown, new RegExp(`>${subs[1 - keptAt]}<`), `round ${round}: the other person is not in the account list`);
      await untilTracked(subs[keptAt]!);
      assert.equal(tracked(subs[1 - keptAt]!), false, `round ${round}: the other person is not tracked`);
      assert.doesNotMatch(log, new RegExp(`signed in ${subs[1 - keptAt]} \\(`), `round ${round}: and no session or set was made for them`);
    }
  });

  it('finishes a second tab\'s sign-in after the first has finished', async () => {
    const b = new Browser(base);
    await signIn(b, 'dave');
    const m1 = await b.get('/login?add=1');
    const m2 = await b.get('/login?add=1');
    const f1 = await b.get(`/callback?${stub.finishFor(m1.headers.get('location')!, 'erin')}`);
    const f2 = await b.get(`/callback?${stub.finishFor(m2.headers.get('location')!, 'frank')}`);
    assert.equal(f1.status, 303);
    assert.equal(f2.status, 303, log);
  });

  it('decides a protected page for the account the tab names', async () => {
    const b = new Browser(base);
    const grace = await signIn(b, 'grace');
    const heidi = await signIn(b, 'heidi', true);
    for (const [who, account] of [['grace', grace.account], ['heidi', heidi.account]] as const) {
      for (const path of ['/orders/42', '/attribute-protected']) {
        const page = await (await b.get(`/u/${account}${path}`, 'GET', false)).text();
        assert.match(page, new RegExp(`title="${who}"`), `${path} for ${who}`);
      }
    }
    const bare = await b.get('/orders/42', 'GET', false);
    assert.equal(bare.status, 300, 'two accounts: the browser chooses');
    const solo = new Browser(base);
    await signIn(solo, 'ivan');
    assert.match(await (await solo.get('/orders/42', 'GET', false)).text(), /title="ivan"/);
    assert.equal((await new Browser(base).get('/orders/42', 'GET', false)).status, 401);
  });

  it('ends only the revoked person\'s sessions, and polls with the application\'s own grant', async () => {
    const a = new Browser(base);
    const bob = new Browser(base);
    await Promise.all([signIn(a, 'judy'), signIn(bob, 'ken')]);
    const deadline = Date.now() + 5000;
    while (!stub.subjects.has(JSON.stringify({ format: 'iss_sub', iss: stub.base, sub: 'judy' }))) {
      if (Date.now() > deadline) throw new Error(`judy was never added to the stream:\n${log}`);
      await sleep(20);
    }
    stub.signal('judy');
    while (await subjectOf(a) !== null) {
      if (Date.now() > deadline) throw new Error(`judy's session did not end:\n${log}`);
      await sleep(20);
    }
    assert.equal(await subjectOf(bob), 'ken', 'ken is still signed in');
    assert.ok(stub.ssfAuthorization.length > 0);
    for (const header of stub.ssfAuthorization) assert.match(header, /^GNAP client-\d+$/, 'never a person\'s token');
  });
});
