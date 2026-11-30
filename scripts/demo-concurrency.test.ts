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

class Browser {
  jar = new Map<string, string>();
  readonly demo: string;
  constructor(demo: string) {
    this.demo = demo;
  }
  header(): string {
    return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  take(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(';');
      const eq = pair!.indexOf('=');
      const k = pair!.slice(0, eq).trim();
      const v = pair!.slice(eq + 1).trim();
      if (/Max-Age=0/i.test(line) || v === '') this.jar.delete(k);
      else this.jar.set(k, v);
    }
  }
  copy(): Browser {
    const b = new Browser(this.demo);
    b.jar = new Map(this.jar);
    return b;
  }
  async get(path: string, method = 'GET', keep = true): Promise<Response> {
    const res = await fetch(this.demo + path, { method, redirect: 'manual', headers: { cookie: this.header() } });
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

  const subjectOf = async (b: Browser) => ((await (await b.get('/live-status')).json()) as { subject: string | null }).subject;
  const canOpen = async (b: Browser, account: string) => (await b.get(`/u/${account}/`, 'GET', false)).status === 200;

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
      const cookie = b.header();
      const [r1, r2] = await Promise.all([[l1, `bob${round}`], [l2, `carol${round}`]].map(([login, sub]) =>
        fetch(`${base}/callback?${stub.finishFor((login as Response).headers.get('location')!, sub as string)}`, { redirect: 'manual', headers: { cookie } })));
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

  it('keeps every account when two fresh tabs finish their first sign-ins at once', async () => {
    const b = new Browser(base);
    const l1 = await b.get('/login');
    const l2 = await b.get('/login');
    const cookie = b.header();
    const [r1, r2] = await Promise.all([[l1, 'dora'], [l2, 'ed']].map(([login, sub]) =>
      fetch(`${base}/callback?${stub.finishFor((login as Response).headers.get('location')!, sub as string)}`, { redirect: 'manual', headers: { cookie } })));
    for (const order of [[r1!, r2!], [r2!, r1!]]) {
      const view = b.copy();
      view.take(order[0]!);
      view.take(order[1]!);
      assert.equal(await canOpen(view, accountIn(r1!)), true);
      assert.equal(await canOpen(view, accountIn(r2!)), true);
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
