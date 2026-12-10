// The setup script's plan, offline: a registered GNAP key, no class_id, no secret rotation, the full chain.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import https from 'node:https';
import { chmodSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import type { ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  ACR_ATTRIBUTE, ATTRIBUTE_PROTECTED, MULTIPLE_ACCOUNTS, PEP_EVENT, PEP_GROUP, PEP_KEY, SSF_ROLES, TEST_ATTRIBUTE,
  TEST_ATTRIBUTE_VALUE, adminTls, filesOf, idpFromGrant, makePepKey, ordersPolicy, parseArgs, pepPlan, planFor,
  realmOf, userAttributes, writePepSection,
} from './configure-iya-sts.ts';
import { demoPort, onPort, redirectsFor } from './redirects.mjs';
import { fetchTrustChain, saveTrustChain, trustPath } from './trust-chain.mjs';

describe('configure-iya-sts', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gnap-setup-'));
  const config = join(dir, 'gnap.json');
  writeFileSync(config, JSON.stringify({
    grantEndpoint: 'https://localhost:8081/gnap',
    application: 'gnap-caep-risc-nodejs-demo',
    display: { name: 'GNAP CAEP RISC demo', uri: 'http://localhost:3000/' },
    access: ['ssf.read', 'ssf.manage'],
    keyProof: 'mtls',
    privateKey: 'file:generated/client.key',
    certificate: 'file:generated/client.crt',
    finishUri: 'http://localhost:3000/callback',
    interactionStart: ['redirect'],
    tlsCa: 'generated/idp-ca.pem',
    ssf: { transmitter: 'https://localhost:8081' },
  }));

  it('reads the file, and prefers its finish URI over --public-url', () => {
    const files = filesOf(config, 'http://other.example:9');
    assert.equal(files.application, 'gnap-caep-risc-nodejs-demo');
    assert.equal(files.finishUri, 'http://localhost:3000/callback');
    assert.equal(files.displayUri, 'http://localhost:3000/');
    assert.equal(files.name, 'GNAP CAEP RISC demo');
    assert.equal(files.tlsCa, join(dir, 'generated/idp-ca.pem'));
    assert.equal(trustPath('file:generated/idp-ca.pem', dir), join(dir, 'generated/idp-ca.pem'));
    assert.equal(trustPath('env:STS_LISTENER_CA', dir), undefined);
    assert.equal(trustPath('-----BEGIN CERTIFICATE-----\nY\n-----END CERTIFICATE-----', dir), undefined);
    assert.deepEqual(files.scopes, ['ssf.read', 'ssf.manage']);
    assert.equal(files.keyProof, 'mtls');
    assert.equal(idpFromGrant(files.grantEndpoint), 'https://localhost:8081');
  });

  it('registers a GNAP client and does not send the key again when the application exists', () => {
    const files = filesOf(config, 'http://localhost:3000');
    const keyJson = JSON.stringify({ proof: 'mtls', cert: 'PEM' });
    const plan = planFor(files, 'https://localhost:8081', 'gnap-caep-risc-nodejs-demo-user', keyJson);
    const create = plan.find((call) => call.when === 'create');
    assert.ok(create);
    assert.match(create.path, /\/admin-api\/applications\/create$/);
    const body = create.body as {
      identifier: string; name: string; kind: string; protocols: string[]; fields: Record<string, unknown>;
    };
    assert.equal(body.identifier, 'gnap-caep-risc-nodejs-demo');
    assert.equal(body.name, 'GNAP CAEP RISC demo');
    assert.equal(body.kind, 'gnap-client');
    assert.deepEqual(body.protocols, ['gnap']);
    assert.equal(body.fields.gnapKey, keyJson);
    assert.deepEqual(body.fields.gnapFinishUri, ['http://localhost:3000/callback']);
    assert.deepEqual(body.fields.gnapInteractionStartModes, ['redirect']);
    assert.equal(body.fields.gnapBearerTokens, 'FALSE');
    assert.equal(body.fields.gnapSkipInteraction, 'TRUE');
    assert.equal(body.fields.gnapDisplayUri, 'http://localhost:3000/');
    assert.deepEqual(body.fields.oauthAllowedScope, files.scopes);
    const text = JSON.stringify(body);
    assert.equal(text.includes('class_id'), false);
    assert.equal(text.includes('gnapClassId'), false);
    assert.equal(text.includes('appCorsOrigin'), false);
    const again = plan.filter((call) => call.when === 'exists').map((call) => JSON.stringify(call.body));
    assert.ok(again.length > 0);
    assert.ok(again.every((line) => !line.includes('gnapKey') && !line.includes('class_id')));
    assert.ok(again.some((line) => line.includes('gnapBearerTokens') && line.includes('FALSE')));
    const bearer = plan.find((call) => call.when === 'exists' && JSON.stringify(call.body).includes('gnapBearerTokens'));
    assert.match(bearer?.path ?? '', /\/applications\/set$/);
    const finish = plan.find((call) => call.when === 'exists' && JSON.stringify(call.body).includes('gnapFinishUri'));
    assert.match(finish?.path ?? '', /\/applications\/add$/);
    assert.deepEqual(plan.find((call) => call.path.endsWith('/config/set'))?.body, MULTIPLE_ACCOUNTS);
    const roles = plan.filter((call) => call.path.endsWith('/roles/add-member')).map((call) => (call.body as { role: string }).role);
    assert.deepEqual(roles, SSF_ROLES.map((role) => role.role));
    const user = plan.find((call) => call.path.endsWith('/users/create'));
    assert.deepEqual((user?.body as { username: string }).username, 'gnap-caep-risc-nodejs-demo-user');
    assert.deepEqual((user?.body as { attributes: Record<string, string> }).attributes, userAttributes('gnap-caep-risc-nodejs-demo-user'));
    const groups = plan.filter((call) => call.path.endsWith('/groups/add-member')).map((call) => (call.body as { group: string }).group);
    assert.deepEqual(groups, ['ssf-read', 'ssf-manage']);
    const uid = plan.find((call) => call.path.endsWith('/applications/set-custom-claim'));
    assert.equal(uid?.when, 'always');
    assert.deepEqual(uid?.body, {
      application: 'gnap-caep-risc-nodejs-demo',
      set: 'gnap_access_token',
      name: 'uid',
      value: '${username}',
    });
    assert.equal(planFor(files, 'https://localhost:8081', '', keyJson).some((call) => call.path.endsWith('/users/create')), false);
    assert.equal(adminTls().rejectUnauthorized, false);
  });

  it('does not register SSF roles when signals is false', () => {
    const off = join(dir, 'signals-off.json');
    writeFileSync(off, JSON.stringify({
      grantEndpoint: 'https://localhost:8081/gnap',
      application: 'plain-client',
      access: ['openid', 'ssf.read', ' ssf.manage '],
      signals: false,
      finishUri: 'http://localhost:3000/callback',
      ssf: { transmitter: 'https://localhost:8081' },
    }));
    const files = filesOf(off, 'http://localhost:3000');
    assert.deepEqual(files.scopes, ['openid']);
    assert.equal(files.transmitter, undefined);
    const plan = planFor(files, 'https://localhost:8081', 'gnap-caep-risc-nodejs-demo-user', '{}');
    const roles = plan.filter((call) => call.path.endsWith('/roles/add-member'));
    assert.deepEqual(roles, []);
    const groups = plan.filter((call) => call.path.endsWith('/groups/add-member'));
    assert.deepEqual(groups, []);
    const omitted = join(dir, 'signals-off-default-access.json');
    writeFileSync(omitted, JSON.stringify({
      grantEndpoint: 'https://localhost:8081/gnap',
      application: 'plain-client',
      signals: false,
      finishUri: 'http://localhost:3000/callback',
    }));
    const bare = filesOf(omitted, 'http://localhost:3000');
    assert.deepEqual(bare.scopes, []);
    assert.equal(planFor(bare, 'https://localhost:8081', 'gnap-caep-risc-nodejs-demo-user', '{}')
      .some((call) => call.path.endsWith('/roles/add-member') || call.path.endsWith('/groups/add-member')), false);
  });

  it('keeps a realm base and refuses any other path', () => {
    assert.deepEqual(realmOf('https://idp.test/realm/acme'), { origin: 'https://idp.test', base: 'https://idp.test/realm/acme' });
    assert.equal(idpFromGrant('https://idp.test/realm/acme/gnap'), 'https://idp.test/realm/acme');
    assert.throws(() => realmOf('https://idp.test/oauth2'), /realm/);
    assert.throws(() => realmOf('http://idp.test'), /https/);
  });

  it('takes its options', () => {
    const args = parseArgs(['--idp', 'https://idp.test/', '--public-url', 'http://app.test/', '--no-test-user', '--dry-run'], {});
    assert.equal(args.idp, 'https://idp.test');
    assert.equal(args.publicUrl, 'http://app.test');
    assert.equal(args.publicUrlGiven, true);
    assert.equal(parseArgs([], {}).publicUrlGiven, false);
    assert.equal(parseArgs([], { PUBLIC_URL: 'http://demo.test' }).publicUrlGiven, true);
    assert.equal(args.testUser, '');
    assert.equal(args.dryRun, true);
    assert.equal(args.pep, '');
    assert.equal(args.config.endsWith('/demo/gnap.json'), true);
    assert.equal(parseArgs(['--pep'], {}).pep, 'local');
    assert.equal(parseArgs(['--pep', 'central'], {}).pep, 'central');
    assert.equal(parseArgs(['--pep', 'local', '--pep-name', 'pep.demo'], {}).pepName, 'pep.demo');
    assert.throws(() => parseArgs(['--pep', 'remote'], {}), /central or local/);
    assert.throws(() => parseArgs(['--pep-name', 'has space'], {}), /pep-name/);
    assert.throws(() => parseArgs(['--idp', 'http://idp.test'], {}), /https/);
    assert.throws(() => parseArgs(['--bogus'], {}), /Unknown argument/);
  });

  it('describes the orders policy and the pep plan', () => {
    const alfa = ordersPolicy();
    assert.match(alfa, /namespace gnapdemo \{/);
    assert.match(alfa, /id = "urn:example:gnapdemo-orders"/);
    assert.match(alfa, /permit/);
    assert.match(alfa, /integerGreaterThan\(stringBagSize\(acr\), 0\)/);
    assert.match(alfa, new RegExp(`id = "${ACR_ATTRIBUTE}"`));
    assert.match(alfa, new RegExp(`rtype == "${ATTRIBUTE_PROTECTED}"`));
    assert.match(alfa, new RegExp(`${TEST_ATTRIBUTE} == "${TEST_ATTRIBUTE_VALUE}"`));
    assert.match(alfa, /rule otherwise \{\s*deny/s);
    const locked = ordersPolicy('gnapdemolocked', 'deny');
    assert.match(locked, /id = "urn:example:gnapdemolocked-orders"/);
    assert.equal(locked.includes('integerGreaterThan'), false);
    assert.match(locked, /rule readOrder \{\s*deny/s);
    const files = filesOf(config, 'http://localhost:3000');
    const plan = pepPlan(files, 'https://idp.test/realm/acme', 'pep-gnap-caep-risc-nodejs-demo', 'local');
    assert.ok(plan.some((line) => line.includes('/users/create') && line.includes('pep-gnap-caep-risc-nodejs-demo')));
    assert.ok(plan.some((line) => line.includes(PEP_GROUP)));
    assert.ok(plan.some((line) => line.includes(PEP_KEY) && line.includes('0600')));
    assert.ok(plan.some((line) => line.includes('issue-pep-credential')));
    assert.ok(plan.some((line) => line.includes('set-attribute') && line.includes(ACR_ATTRIBUTE)));
    assert.ok(plan.some((line) => line.includes('import-alfa')));
    assert.ok(plan.some((line) => line.includes('fga-enable')));
    assert.ok(plan.some((line) => line.includes(PEP_EVENT)));
    assert.ok(plan.some((line) => line.includes('"mode": "local"') && line.includes('"assertionKey"')));
    const central = pepPlan(files, 'https://idp.test', 'other', 'central').join('\n');
    assert.match(central, /"mode": "central"/);
    assert.match(central, /bound to gnap-caep-risc-nodejs-demo/);
  });

  it('keeps other pep members and makes a P-256 key only when asked', () => {
    const path = join(dir, 'with-pep.json');
    writeFileSync(path, `${JSON.stringify({ application: 'demo', pep: { signals: false, pollIntervalMs: 2000 } }, null, 2)}\n`);
    writePepSection(path, 'pep-gnap-caep-risc-nodejs-demo', 'central');
    const written = JSON.parse(readFileSync(path, 'utf8')) as { pep: Record<string, unknown> };
    assert.deepEqual(written.pep, {
      signals: false, pollIntervalMs: 2000, name: 'pep-gnap-caep-risc-nodejs-demo', mode: 'central', assertionKey: PEP_KEY,
    });
    let openssl = true;
    try {
      execFileSync('openssl', ['version'], { stdio: 'ignore' });
    } catch {
      openssl = false;
    }
    if (!openssl) return;
    const key = join(dir, 'pep-key.pem');
    makePepKey(key);
    assert.equal(statSync(key).mode & 0o777, 0o600);
    const pub = execFileSync('openssl', ['pkey', '-in', key, '-pubout'], { encoding: 'utf8' });
    assert.match(pub, /BEGIN PUBLIC KEY/);
    chmodSync(key, 0o600);
  });

  it('registers a loopback finish URI on the port the demo listens on', () => {
    const moved = redirectsFor('http://localhost:3000/callback', 'http://localhost:3000/', { publicUrlGiven: false, port: 3001 });
    assert.equal(moved.finishUri, 'http://localhost:3001/callback');
    assert.equal(moved.displayUri, 'http://localhost:3001/');
    assert.equal(onPort('http://127.0.0.1:3000/callback', 3001), 'http://127.0.0.1:3001/callback');
    assert.equal(onPort('http://[::1]:3000/callback', 3001), 'http://[::1]:3001/callback');
    assert.equal(onPort('not a url', 3001), 'not a url');
    const published = redirectsFor('https://app.example/callback', 'https://app.example/', { publicUrlGiven: false, port: 3001 });
    assert.equal(published.finishUri, 'https://app.example/callback');
    const explicit = redirectsFor('http://localhost:3000/callback', 'http://localhost:3000/', {
      publicUrl: 'http://app.test:9', publicUrlGiven: true, port: 3001,
    });
    assert.equal(explicit.finishUri, 'http://app.test:9/callback');
    assert.equal(explicit.displayUri, 'http://app.test:9/');
    assert.equal(demoPort('3000', '3001'), 3001);
    assert.equal(demoPort('3001', ''), 3001);
    assert.equal(demoPort('', undefined), undefined);
    assert.equal(demoPort('nope', undefined), undefined);
    const files = filesOf(config, 'http://localhost:3000');
    const redirects = redirectsFor(files.finishUri, files.displayUri, { publicUrlGiven: false, port: 3001 });
    files.finishUri = redirects.finishUri;
    files.displayUri = redirects.displayUri;
    const plan = planFor(files, 'https://localhost:8081', '', JSON.stringify({ proof: 'mtls' }));
    const body = plan.find((call) => call.when === 'create')?.body as { fields: { gnapFinishUri: string[]; gnapDisplayUri: string } };
    assert.deepEqual(body.fields.gnapFinishUri, ['http://localhost:3001/callback']);
    assert.equal(body.fields.gnapDisplayUri, 'http://localhost:3001/');
    const again = plan.filter((call) => call.when === 'exists').map((call) => JSON.stringify(call.body));
    assert.ok(again.some((line) => line.includes('"gnapFinishUri"') && line.includes('http://localhost:3001/callback')));
    assert.ok(again.some((line) => line.includes('"gnapDisplayUri"') && line.includes('"http://localhost:3001/"')));
  });

  it('saves the published listener CA trust chain, and the handshake when that document is absent', async () => {
    const work = mkdtempSync(join(tmpdir(), 'gnap-chain-'));
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', join(work, 'key.pem'), '-out', join(work, 'cert.pem'), '-days', '1', '-nodes', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'], { stdio: 'ignore' });
    const certificatePem = readFileSync(join(work, 'cert.pem'), 'utf8');
    const key = readFileSync(join(work, 'key.pem'));
    const leaf = new X509Certificate(certificatePem);
    const listen = (handler: (url: string | undefined, res: ServerResponse) => void) => new Promise<https.Server>((resolve) => {
      const server = https.createServer({ key, cert: certificatePem }, (req, res) => handler(req.url, res));
      server.listen(0, '127.0.0.1', () => resolve(server));
    });
    const close = (server: https.Server) => new Promise<void>((resolve) => server.close(() => resolve()));

    const published = await listen((_url, res) => {
      res.setHeader('content-type', 'text/plain');
      res.end(`${certificatePem}${certificatePem}`);
    });
    try {
      const origin = `https://127.0.0.1:${(published.address() as AddressInfo).port}`;
      const chain = await fetchTrustChain(origin);
      assert.equal(chain.count, 2);
      assert.equal(chain.anchor.fingerprint256, leaf.fingerprint256);
      const dest = join(work, 'idp-ca.pem');
      writeFileSync(dest, 'stale\n');
      const saved = await saveTrustChain(origin, dest);
      assert.equal(saved.count, 2);
      assert.match(readFileSync(dest, 'utf8'), /BEGIN CERTIFICATE/);
      assert.doesNotMatch(readFileSync(dest, 'utf8'), /stale/);
    } finally {
      await close(published);
    }

    const handshakeOnly = await listen((_url, res) => {
      res.statusCode = 404;
      res.end('no');
    });
    try {
      const origin = `https://127.0.0.1:${(handshakeOnly.address() as AddressInfo).port}`;
      const chain = await fetchTrustChain(origin);
      assert.equal(chain.count, 1);
      assert.equal(chain.anchor.fingerprint256, leaf.fingerprint256);
    } finally {
      await close(handshakeOnly);
    }
  });
});
