// The embedded PEP's wiring, without a live iya-sts. `iya-pep` is a dependency
// and must load: a run where it does not fails here rather than skipping.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { GnapClient, type Grant } from '../src/client.ts';
import { resolveConfig } from '../src/config.ts';
import { GnapError } from '../src/errors.ts';
import { Decision } from 'iya-pep';
import { decisionOf, defaultPdpUrl, IYA_PEP_SPEC, loadIyaPep, MISSING_PACKAGE, POLICIES_CHANGED_EVENT, subjectId, subjectProperties, wantsEvents } from '../src/pep.ts';
import { SignalsReceiver } from '../src/ssf/receiver.ts';
import type { Person } from '../src/subject.ts';

const SAME_KEY = 'pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own';
const privateKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
const access = { action: 'read', resourceType: 'order', resourceId: '42' };

function person(over: Partial<Person> = {}): Person {
  return {
    sub: 'pairwise',
    claims: {},
    assertionVerified: true,
    ...over,
  };
}

function grant(over: Partial<Grant> = {}): Grant {
  return {
    accessToken: 'token',
    bearer: false,
    access: ['ssf.read'],
    subject: person({ uid: 'ada', claims: { acr: '1' } }),
    expiresAt: Date.now() + 120_000,
    ...over,
  };
}

function baseConfig(extra: Record<string, unknown> = {}) {
  return {
    grantEndpoint: 'https://idp.example/gnap',
    application: 'app',
    privateKey,
    keyProof: 'httpsig',
    ...extra,
  };
}

describe('the PDP URL is the grant endpoint\'s realm', () => {
  it('keeps /realm/<id> and drops a named authorization server', () => {
    assert.equal(defaultPdpUrl('https://sts.example/realm/acme/gnap'), 'https://sts.example/realm/acme');
    assert.equal(defaultPdpUrl('https://sts.example/realm/acme/as/gnap'), 'https://sts.example/realm/acme');
    assert.equal(defaultPdpUrl('https://sts.example/gnap'), 'https://sts.example');
    assert.equal(defaultPdpUrl('https://sts.example:8443/realm/acme/gnap/'), 'https://sts.example:8443/realm/acme');
    assert.equal(defaultPdpUrl('http://127.0.0.1:9/realm/r/gnap'), 'http://127.0.0.1:9/realm/r');
    assert.equal(defaultPdpUrl('not a url'), '');
    assert.equal(defaultPdpUrl('ftp://sts.example/gnap'), '');
    assert.notEqual(defaultPdpUrl('https://idp.example/realm/acme/gnap'), 'https://idp.example');
  });
});

describe('the subject id', () => {
  it('prefers the account uid, then username, then preferred_username, then sub', () => {
    assert.equal(subjectId(person({ sub: 'pairwise', uid: 'ada', preferredUsername: 'Ada', claims: { username: 'from-token' } })), 'ada');
    assert.equal(subjectId(person({ sub: 'pairwise', preferredUsername: 'Ada', claims: { username: 'from-token' } })), 'from-token');
    assert.equal(subjectId(person({ sub: 'pairwise', uid: '', preferredUsername: 'Ada', claims: { username: '' } })), 'Ada');
    assert.equal(subjectId(person({ sub: 'pairwise', preferredUsername: 'Ada' })), 'Ada');
    assert.equal(subjectId(person({ sub: 'pairwise', preferredUsername: '' })), 'pairwise');
    assert.equal(subjectId(person({ sub: '' })), '');
    const withAcr = person({ sub: 'sub', uid: 'ada', claims: { acr: 'urn:example:loa2', username: 'from-token' } });
    assert.equal(subjectId(withAcr), 'ada');
    assert.equal(subjectProperties(withAcr).acr, 'urn:example:loa2');
    const filled = person({ sub: 'sub', uid: 'ada', acr: 'urn:example:loa2', amr: ['pwd'], claims: { username: 'from-token' } });
    assert.equal(subjectProperties(filled).acr, 'urn:example:loa2');
    assert.deepEqual(subjectProperties(filled).amr, ['pwd']);
    const kept = person({ sub: 'sub', acr: 'from-person', amr: ['otp'], claims: { acr: 'from-token', amr: ['pwd'] } });
    assert.equal(subjectProperties(kept).acr, 'from-token');
    assert.deepEqual(subjectProperties(kept).amr, ['pwd']);
  });
});

describe('a decision is the package\'s Decision', () => {
  it('is 200 only for a permit', () => {
    assert.equal(Decision.permit([], []).httpStatus(), 200);
    assert.equal(Decision.deny('no').httpStatus(), 403);
    assert.equal(Decision.unavailable('down').httpStatus(), 403);
  });

  it('passes the PEP\'s own Decision through, and anything else is Unavailable', () => {
    const pkg = loadIyaPep();
    assert.ok(pkg);
    const permit = Decision.permit([{ id: 'o', kind: 'custom', properties: {} }], []);
    assert.equal(decisionOf(pkg, permit), permit);
    for (const odd of [undefined, null, {}, { kind: 'Permit', isPermit: () => true, httpStatus: () => 200 }, 'Permit']) {
      const got = decisionOf(pkg, odd);
      assert.ok(got instanceof Decision);
      assert.equal(got.kind, 'Unavailable');
      assert.equal(got.httpStatus(), 403);
    }
  });

  it('the pinned spec is the one package.json names', async () => {
    const { readFileSync } = await import('node:fs');
    const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
      peerDependencies: Record<string, string>; peerDependenciesMeta: Record<string, { optional?: boolean }>;
      devDependencies: Record<string, string>; dependencies?: Record<string, string>;
    };
    assert.equal(manifest.peerDependencies['iya-pep'], IYA_PEP_SPEC);
    assert.equal(manifest.devDependencies['iya-pep'], IYA_PEP_SPEC);
    assert.equal(manifest.peerDependenciesMeta['iya-pep']?.optional, true);
    assert.equal(manifest.dependencies?.['iya-pep'], undefined, 'iya-pep is not a hard dependency');
    assert.match(IYA_PEP_SPEC, /^github:rcbj\/iya-pep-nodejs#[0-9a-f]{40}$/, 'pinned to a commit, never a branch');
    const lock = JSON.parse(readFileSync(new URL('../../../package-lock.json', import.meta.url), 'utf8')) as {
      packages: Record<string, { resolved?: string }>;
    };
    const demo = JSON.parse(readFileSync(new URL('../../../demo/package.json', import.meta.url), 'utf8')) as { dependencies: Record<string, string> };
    assert.equal(demo.dependencies['iya-pep'], IYA_PEP_SPEC, 'the demo image installs the same commit');
    assert.ok(lock.packages['node_modules/iya-pep']?.resolved?.endsWith(`#${IYA_PEP_SPEC.split('#')[1]}`), 'the lockfile resolves the same commit');
  });
});

describe('decideGrant without a PDP', () => {
  it('denies an ended grant and does not permit when no pep section is configured', async () => {
    const client = GnapClient.create(resolveConfig(baseConfig(), process.cwd()));
    assert.equal(client.pep, undefined);
    const none = await client.decideGrant(grant(), access);
    assert.equal(none.httpStatus(), 403);
    assert.equal(none.isPermit(), false);
    assert.equal(none.kind, 'Unavailable');
    assert.ok(none instanceof Decision, 'the package\'s Decision, when it is installed');
    assert.equal(none.why, 'no pep section is configured');
    const nameless = await client.decideGrant(grant({ subject: undefined }), access);
    assert.equal(nameless.why, 'the grant names no subject');
    assert.equal(nameless.kind, 'Deny');
    assert.ok(nameless instanceof Decision);
    assert.equal(nameless.httpStatus(), 403);
    assert.equal((await client.decide(undefined, access)).why, 'the grant names no subject');
    const expired = await client.decideGrant(grant({ expiresAt: 1 }), access);
    assert.equal(expired.why, "the grant's access token has expired");
    const revoked = grant({ continue: { uri: 'https://idp.example/continue/1', accessToken: 'token' } });
    client.rememberRevoked(revoked.continue?.uri);
    assert.equal((await client.decideGrant(revoked, access)).why, 'the grant was revoked');
    for (let i = 0; i < 10_000; i += 1) client.rememberRevoked(`https://idp.example/continue/${i}`);
    client.rememberRevoked('https://idp.example/continue/last');
    const oldest = grant({ continue: { uri: 'https://idp.example/continue/0', accessToken: 'token' } });
    assert.equal((await client.decideGrant(oldest, access)).why, 'no pep section is configured');
    const newest = grant({ continue: { uri: 'https://idp.example/continue/last', accessToken: 'token' } });
    assert.equal((await client.decideGrant(newest, access)).why, 'the grant was revoked');
  });

  it('refuses ssf.addSubjects that is not true or false, and keeps it off the ssf object', () => {
    assert.throws(() => resolveConfig(baseConfig({
      transmitterIssuer: 'https://idp.example/issuer',
      ssf: { transmitter: 'https://idp.example/issuer', addSubjects: 'yes' },
    }), process.cwd()), (err: unknown) => {
      assert.ok(err instanceof GnapError);
      assert.equal(err.code, 'config');
      assert.equal(err.message, 'ssf.addSubjects must be true or false');
      return true;
    });
    const resolved = resolveConfig(baseConfig({
      transmitterIssuer: 'https://idp.example/issuer',
      ssf: { transmitter: 'https://idp.example/issuer', addSubjects: false },
    }), process.cwd());
    assert.equal(resolved.addSubjects, false);
    assert.deepEqual(resolved.ssf, { transmitter: 'https://idp.example/issuer' });
    assert.equal(resolveConfig(baseConfig(), process.cwd()).addSubjects, true);
  });
});

describe('a pep section', () => {
  const pkg = loadIyaPep();

  it('loads the iya-pep package', () => {
    // Not a skip: without the package the PEP tests below would test nothing.
    assert.ok(pkg, 'iya-pep could not be loaded; run npm ci (it is a dependency of this library)');
    assert.equal(typeof pkg.create, 'function');
    assert.equal(typeof pkg.fromJson, 'function');
  });

  it('a package that is not installed is undefined, not an error', () => {
    assert.equal(loadIyaPep('iya-pep-not-installed-anywhere'), undefined);
    assert.throws(() => resolveConfig(baseConfig({ pep: 'no' }), process.cwd()), /pep must be an object/);
  });

  it('without the package the library works, and a pep section is refused saying how to enable it', () => {
    // A child process whose resolver cannot find iya-pep, for require and import alike.
    const hide = `
      import { registerHooks } from 'node:module';
      registerHooks({
        resolve(specifier, context, next) {
          if (specifier === 'iya-pep' || specifier.startsWith('iya-pep/')) {
            throw Object.assign(new Error("Cannot find package 'iya-pep'"), { code: 'ERR_MODULE_NOT_FOUND' });
          }
          return next(specifier, context);
        },
      });`;
    const program = `
      const { GnapClient } = await import(${JSON.stringify(new URL('../src/client.ts', import.meta.url).href)});
      const { resolveConfig } = await import(${JSON.stringify(new URL('../src/config.ts', import.meta.url).href)});
      const { loadIyaPep } = await import(${JSON.stringify(new URL('../src/pep.ts', import.meta.url).href)});
      const base = ${JSON.stringify(baseConfig())};
      const out = { loaded: loadIyaPep() !== undefined };
      const client = GnapClient.create(resolveConfig(base, process.cwd()));
      const decision = await client.decideGrant(${JSON.stringify({ subject: { sub: 's', uid: 'ada', claims: {}, assertionVerified: true }, expiresAt: Date.now() + 600_000 })}, { action: 'read', resourceType: 'order', resourceId: '42' });
      const nameless = await client.decideGrant(undefined, { action: 'read', resourceType: 'order', resourceId: '42' });
      out.decision = [decision.kind, decision.why, decision.httpStatus(), decision.isPermit()];
      out.nameless = [nameless.kind, nameless.httpStatus()];
      try {
        resolveConfig({ ...base, pep: { name: 'pep-test', assertionKey: '/nonexistent.pem', pdpUrl: 'https://sts.example' } }, process.cwd());
        out.refused = 'accepted';
      } catch (err) {
        out.refused = [err.code, err.message];
      }
      process.stdout.write(JSON.stringify(out));`;
    const run = spawnSync(process.execPath, ['--import', `data:text/javascript,${encodeURIComponent(hide)}`, '--input-type=module', '-e', program], { encoding: 'utf8', timeout: 30_000 });
    assert.equal(run.status, 0, run.stderr);
    const out = JSON.parse(run.stdout) as { loaded: boolean; decision: unknown[]; nameless: unknown[]; refused: unknown };
    assert.equal(out.loaded, false, 'the hook hides the package');
    assert.deepEqual(out.decision, ['Unavailable', 'no pep section is configured', 403, false]);
    assert.deepEqual(out.nameless, ['Deny', 403]);
    assert.deepEqual(out.refused, ['config', MISSING_PACKAGE]);
    assert.ok(MISSING_PACKAGE.includes(`npm install ${IYA_PEP_SPEC}`));
  });

  it('refuses a PEP key that is the client instance key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gnap-pep-'));
    const other = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const same = join(dir, 'same.pem');
    const different = join(dir, 'pep.pem');
    writeFileSync(same, privateKey);
    writeFileSync(different, other);
    const section = (assertionKey: string, mode?: string, permitCacheMs?: number) => baseConfig({
      grantEndpoint: 'https://sts.example/realm/acme/gnap',
      pep: {
        name: 'pep-test',
        ...(mode ? { mode } : {}),
        assertionKey,
        pdpUrl: 'https://sts.example',
        ...(permitCacheMs ? { permitCacheMs } : {}),
      },
    });
    assert.throws(() => resolveConfig(section(same, 'central'), dir), (err: unknown) => {
      assert.ok(err instanceof GnapError);
      assert.equal(err.code, 'config');
      assert.equal(err.message, SAME_KEY);
      return true;
    });
    const central = GnapClient.create(resolveConfig(section(different, 'central'), dir));
    assert.ok(central.pep);
    assert.equal(wantsEvents(central.pep), false);
    central.pep.stop();
    const cached = GnapClient.create(resolveConfig(section(different, 'central', 1000), dir));
    assert.equal(wantsEvents(cached.pep!), true);
    cached.pep!.stop();
    const local = GnapClient.create(resolveConfig(section(different), dir));
    assert.equal(wantsEvents(local.pep!), true);
    local.pep!.stop();
  });
});

describe('the receiver tells the PEP about subjects and the stream', () => {
  it('adds the application opaque subject, patches a reused stream, and reports stream state', async () => {
    const added: unknown[] = [];
    const removed: unknown[] = [];
    const patched: unknown[] = [];
    const states: unknown[] = [];
    const streams = [{
      stream_id: 's1',
      aud: 'app',
      delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: '' },
      events_requested: ['https://schemas.openid.net/secevent/caep/event-type/session-revoked'],
      events_delivered: ['https://schemas.openid.net/secevent/caep/event-type/session-revoked'],
    }];
    let base = '';
    const server = http.createServer((req, res) => {
      let text = '';
      req.on('data', (chunk) => { text += chunk; });
      req.on('end', () => {
        const url = new URL(req.url ?? '/', base);
        const out = (status: number, body?: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(body === undefined ? '' : JSON.stringify(body));
        };
        if (url.pathname === '/.well-known/ssf-configuration') {
          return out(200, {
            issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`,
            add_subject_endpoint: `${base}/ssf/add`, remove_subject_endpoint: `${base}/ssf/remove`,
            delivery_methods_supported: ['urn:ietf:rfc:8936'],
          });
        }
        if (url.pathname === '/jwks') return out(200, { keys: [] });
        if (url.pathname === '/ssf/stream' && req.method === 'GET') return out(200, streams);
        if (url.pathname === '/ssf/stream' && req.method === 'PATCH') {
          const body = JSON.parse(text) as { events_requested: string[] };
          patched.push(body);
          streams[0] = { ...streams[0]!, events_requested: body.events_requested, events_delivered: body.events_requested };
          return out(200, streams[0]);
        }
        if (url.pathname === '/ssf/add' && req.method === 'POST') {
          added.push(JSON.parse(text));
          return out(204);
        }
        if (url.pathname === '/ssf/remove' && req.method === 'POST') {
          removed.push(JSON.parse(text));
          return out(204);
        }
        if (url.pathname.startsWith('/ssf/poll')) return out(200, { sets: {} });
        return out(404, {});
      });
    });
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', () => done()));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    streams[0]!.delivery.endpoint_url = `${base}/ssf/poll/s1`;
    const pep = {
      config: () => ({ mode: 'local', application: 'demo-app', permitCacheMs: 0 }),
      keyThumbprint: () => 'k',
      start() { return undefined; },
      stop() { return undefined; },
      decide() { return {}; },
      status: () => ({}),
      onPolicyEvent() { return undefined; },
      setEventStream(state: unknown) { states.push(state); },
    };
    const receiver = new SignalsReceiver({
      transmitter: base,
      headers: () => ({ authorization: 'GNAP app-token' }),
      onEndSessions: () => undefined,
    });
    receiver.usePep(pep);
    await receiver.track({ localId: 'local-1', person: 'ada' });
    await receiver.track({ localId: 'local-2', person: 'ada' });
    await receiver.start();
    assert.equal(patched.length, 1);
    assert.ok((patched[0] as { events_requested: string[] }).events_requested.includes(POLICIES_CHANGED_EVENT));
    assert.deepEqual(added[0], { stream_id: 's1', subject: { format: 'opaque', id: 'demo-app' }, verified: true });
    assert.deepEqual(added[1], { stream_id: 's1', subject: { format: 'iss_sub', iss: base, sub: 'ada' }, verified: true });
    assert.equal(added.length, 2);
    assert.deepEqual(states[0], 'requested');
    await receiver.untrack('local-1');
    assert.equal(removed.length, 0);
    await receiver.untrack('local-2');
    assert.deepEqual(removed[0], { stream_id: 's1', subject: { format: 'iss_sub', iss: base, sub: 'ada' } });
    assert.equal(added.filter((body) => JSON.stringify(body).includes('demo-app')).length, 1);
    receiver.stop();
    assert.ok(states.includes('down'));
    await new Promise<void>((done, fail) => server.close((err) => err ? fail(err) : done()));
  });
});
