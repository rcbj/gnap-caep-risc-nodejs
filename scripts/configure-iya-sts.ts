#!/usr/bin/env node
/**
 * Registers the demo as a GNAP client on a running iya-sts.
 *
 *   1. the listener's CA trust chain, written to the configuration's tlsCa file on every run. The
 *      bundle is GET /tls/server-certificate (leaf, intermediates, and the root). The handshake's
 *      chain is used when that document is not served. An inline PEM or `env:` value is left alone.
 *      The management calls below do not use that file: they skip verification;
 *   2. the application, in the realm the grant endpoint names: kind gnap-client, protocol gnap, the
 *      public key from the configuration (mutual TLS sends the certificate as PEM), the finish URI,
 *      redirect as the only start mode, gnapBearerTokens FALSE, gnapSkipInteraction TRUE (the stream is
 *      polled with the application's own client-only grant), and oauthAllowedScope from `access`.
 *      A re-run does not send the key again. No class_id and no browser origin;
 *   3. membership of SSF_READ and SSF_MANAGE for whichever of ssf.read and ssf.manage `access` names,
 *      and authn.multipleAccounts so one browser can hold several people. `signals: false` ignores
 *      those two rights even when they are still listed, and does not need a transmitter;
 *   4. a test user, gnap-caep-risc-nodejs-demo-user, in the groups ssf-read and ssf-manage when those rights remain.
 *      A password iya-sts generates for it is written to demo/generated/<user>.password (mode 0600),
 *      never printed; only that path is. The user is given the directory attribute attr1=abc123;
 *   5. with --pep, the embedded PEP (steps 2 to 6 of docs/remote-pep.md): a service account in
 *      remote-peps, its own P-256 key at generated/pep-key.pem (mode 0600, never printed), the
 *      catalogue row subject.acr, the application's own orders policy, and a pep section in the
 *      configuration. Under PKI mutual TLS the realm issues the GNAP client's certificate.
 *
 * The key is written by `npm run generate-key`, not by this script.
 *
 *   ADMIN_API_CLIENT_SECRET=… node scripts/configure-iya-sts.ts
 *   node scripts/configure-iya-sts.ts --config demo/gnap.json --dry-run
 *
 * The management API token is minted as iya-sts's seeded client sts-api-client (client_credentials,
 * HTTP Basic), audienced to <base>/admin-api, scope admin:read admin:write. The secret is
 * ADMIN_API_CLIENT_SECRET or STS_ADMIN_API_CLIENT_SECRET.
 *
 * An operation the management API marks (roles/add-member, users/set-password) is sent with a fresh
 * Iya-Transaction-ID, which product mode's transactions.enforce=on requires: the index
 * (GET /admin-api) is read once, and POST /admin-api/transactions creates one identifier per call
 * with the token that makes it. Without an index or an identifier the call goes without the header,
 * and a transaction_required refusal stops the script with what to do. Identifiers are never logged.
 */

import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, closeSync, existsSync, fchmodSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { GnapClient, publicKeyObject } from '../packages/gnap-caep-risc-nodejs/src/index.ts';
import { send } from '../packages/gnap-caep-risc-nodejs/src/http.ts';
import { demoPort, redirectsFor } from './redirects.mjs';
import { saveTrustChain, trustNote, trustPath } from './trust-chain.mjs';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export const SSF_ROLES = [
  { scope: 'ssf.read', role: 'SSF_READ', group: 'ssf-read' },
  { scope: 'ssf.manage', role: 'SSF_MANAGE', group: 'ssf-manage' },
] as const;

/** `--pep`: the demo's embedded PEP. A bare `--pep` is local. */
export const PEP_MODES = ['central', 'local'] as const;
export const PEP_NAME = 'pep-gnap-caep-risc-nodejs-demo';
/** Beside the configuration. `.dockerignore` keeps it out of the image. */
export const PEP_KEY = 'generated/pep-key.pem';
export const PEP_GROUP = 'remote-peps';
export const PEP_EVENT = 'urn:iya:sts:secevent:event-type:pep-policies-changed';
export const ACR_ATTRIBUTE = 'urn:example:acr';
export const TEST_ATTRIBUTE = 'attr1';
export const TEST_ATTRIBUTE_VALUE = 'abc123';
export const TEST_ATTRIBUTE_ID = `urn:sts:xacml:attribute:${TEST_ATTRIBUTE}`;
export const ATTRIBUTE_PROTECTED = 'attribute-protected';
/** PolicyIds this script writes. Any other PolicyId is left alone. */
export const OWN_POLICY_IDS = ['urn:example:gnapdemo-orders'] as const;

/** The realm setting that lets one browser hold several signed-in people. */
export const MULTIPLE_ACCOUNTS = { key: 'authn.multipleAccounts', value: true } as const;

/** Management calls do not verify the development certificate. The demo trusts the saved chain. */
export function adminTls(): { rejectUnauthorized: false } {
  return { rejectUnauthorized: false };
}

export function usage(): string {
  return `Usage: node scripts/configure-iya-sts.ts [--config path] [--idp url] [--public-url url]
                                        [--test-user name | --no-test-user] [--dry-run]
                                        [--pep [central|local]] [--pep-name name]

  --config        The demo's GNAP configuration (default: demo/gnap.json)
  --idp           iya-sts's base URL; the realm's, e.g. https://host/realm/acme, for a trust realm
                  (default: the grant endpoint's origin, with a trailing /gnap removed, or $IYA_STS_URL)
  --public-url    Replace the origin of the file's finish URI and display URI with this URL, and
                  keep their paths (default: unset; $PUBLIC_URL). Without it, a loopback finish
                  URI follows the running demo's PORT, then $PORT. A non-loopback finish URI is
                  left as written.
  --test-user     The test user to create (default: gnap-caep-risc-nodejs-demo-user). Its password is
                  $GNAP_DEMO_USER_PASSWORD, or one is generated and written to
                  demo/generated/<user>.password (mode 0600); only that path is printed. With that
                  variable set, an existing user's password is replaced.
  --no-test-user  Do not create a test user.
  --dry-run       Print what would be done, and send nothing.
  --pep           Also set up the embedded PEP (steps 2 to 6 of docs/remote-pep.md).
                  central asks iya-sts each time; local (the default when the mode is
                  left out) decides in process. Writes a pep section into the configuration.
  --pep-name      The PEP's service account (default: ${PEP_NAME}).

The management API secret is ADMIN_API_CLIENT_SECRET or STS_ADMIN_API_CLIENT_SECRET.
Run npm run generate-key before a real run, so the public key exists.`;
}

export interface Args {
  config: string;
  idp: string;
  publicUrl: string;
  /** Set when --public-url or PUBLIC_URL was given. The default does not count. */
  publicUrlGiven: boolean;
  testUser: string;
  dryRun: boolean;
  help: boolean;
  /** Set when --idp was given, so the file's grant endpoint does not replace it. */
  idpGiven: boolean;
  /** Empty unless `--pep` was given. A bare `--pep` is `local`. */
  pep: '' | 'central' | 'local';
  pepName: string;
}

export function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Args {
  const out: Args = {
    config: resolve(repoRoot, 'demo/gnap.json'),
    idp: (env.IYA_STS_URL || '').replace(/\/+$/, ''),
    publicUrl: (env.PUBLIC_URL || 'http://localhost:3000').replace(/\/+$/, ''),
    publicUrlGiven: Boolean(env.PUBLIC_URL),
    testUser: 'gnap-caep-risc-nodejs-demo-user',
    dryRun: false,
    help: false,
    idpGiven: Boolean(env.IYA_STS_URL),
    pep: '',
    pepName: PEP_NAME,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    const value = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${arg} needs a value\n${usage()}`);
      return v;
    };
    if (arg === '--help' || arg === '-h') out.help = true;
    else if (arg === '--config') out.config = resolve(value());
    else if (arg === '--idp') {
      out.idp = value().replace(/\/+$/, '');
      out.idpGiven = true;
    } else if (arg === '--public-url') {
      out.publicUrl = value().replace(/\/+$/, '');
      out.publicUrlGiven = true;
    } else if (arg === '--test-user') out.testUser = value().trim();
    else if (arg === '--no-test-user') out.testUser = '';
    else if (arg === '--dry-run') out.dryRun = true;
    else if (arg === '--pep') {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) out.pep = value() as Args['pep'];
      else out.pep = 'local';
      if (out.pep !== 'central' && out.pep !== 'local') throw new Error(`--pep is central or local, not ${out.pep}\n${usage()}`);
    } else if (arg === '--pep-name') {
      out.pepName = value().trim();
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(out.pepName)) throw new Error('--pep-name is letters, digits, dot, dash or underscore');
    } else throw new Error(`Unknown argument ${arg}\n${usage()}`);
  }
  if (out.idp) {
    const u = new URL(out.idp);
    if (u.protocol !== 'https:') throw new Error(`--idp must be https, not ${out.idp}`);
  }
  if (!out.publicUrl) throw new Error('--public-url is empty');
  return out;
}

export interface DemoFiles {
  application: string;
  name: string;
  finishUri: string;
  displayUri?: string;
  scopes: string[];
  interactionStart: string[];
  keyProof: string;
  grantEndpoint: string;
  tlsCa?: string;
  transmitter?: string;
}

/** The client the configuration names. Registration then applies {@link redirectsFor}. */
export function filesOf(configPath: string, publicUrl: string): DemoFiles {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as {
    application?: string;
    display?: { name?: string; uri?: string };
    access?: unknown[];
    keyProof?: string;
    certificate?: string;
    grantEndpoint?: string;
    finishUri?: string;
    interactionStart?: string[];
    tlsCa?: string;
    transmitterIssuer?: string;
    ssf?: { transmitter?: string };
    signals?: unknown;
  };
  const base = dirname(configPath);
  const application = String(raw.application ?? '').trim();
  const grantEndpoint = String(raw.grantEndpoint ?? '').trim();
  if (!application) throw new Error(`${configPath} has no application`);
  if (!grantEndpoint) throw new Error(`${configPath} has no grantEndpoint`);
  const origin = publicUrl.endsWith('/') ? publicUrl : `${publicUrl}/`;
  const finishUri = String(raw.finishUri ?? '').trim() || new URL('callback', origin).href;
  const signalsOff = raw.signals === false;
  const access = Array.isArray(raw.access) ? raw.access : ['ssf.read', 'ssf.manage'];
  const scopes = access
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .filter((item) => !signalsOff || (item.trim() !== 'ssf.read' && item.trim() !== 'ssf.manage'));
  const keyProof = String(raw.keyProof ?? (raw.certificate ? 'mtls' : 'httpsig'));
  const transmitter = signalsOff ? undefined : (raw.ssf?.transmitter ?? raw.transmitterIssuer)?.replace(/\/+$/, '');
  const tlsCa = trustPath(raw.tlsCa, base);
  return {
    application,
    name: raw.display?.name?.trim() || `${application} demo`,
    finishUri,
    ...(raw.display?.uri ? { displayUri: raw.display.uri } : {}),
    scopes,
    interactionStart: raw.interactionStart?.length ? raw.interactionStart : ['redirect'],
    keyProof,
    grantEndpoint,
    ...(tlsCa ? { tlsCa } : {}),
    ...(transmitter ? { transmitter } : {}),
  };
}

/** The provider base implied by a grant endpoint: a trailing `/gnap` is the protocol, not the realm. */
export function idpFromGrant(grantEndpoint: string): string {
  const u = new URL(grantEndpoint);
  u.pathname = u.pathname.replace(/\/gnap\/?$/, '');
  u.search = '';
  u.hash = '';
  return u.href.replace(/\/$/, '');
}

/** The realm's base and the origin a token is minted at. */
export function realmOf(idp: string): { origin: string; base: string } {
  const u = new URL(idp);
  if (u.protocol !== 'https:') throw new Error(`the provider must be https, not ${idp}`);
  const path = u.pathname.replace(/\/+$/, '');
  if (path && !/^\/realm\/[^/]+$/.test(path)) throw new Error(`--idp must be iya-sts's base URL or a realm's (/realm/<id>), not ${idp}`);
  return { origin: u.origin, base: `${u.origin}${path}` };
}

export interface Call {
  method: string;
  path: string;
  body?: unknown;
  why: string;
  /** create: only when the application is new. exists: only when it already is. always: either way. */
  when: 'create' | 'exists' | 'always';
}

/**
 * The fields registered on create. `gnapKey` is the public key object as one JSON string. It is not
 * repeated when the application already exists, so a re-run does not replace the key.
 */
export function applicationFields(files: DemoFiles, keyJson: string, includeKey: boolean): Record<string, unknown> {
  return {
    ...(includeKey ? { gnapKey: keyJson } : {}),
    gnapFinishUri: [files.finishUri],
    gnapInteractionStartModes: files.interactionStart,
    gnapBearerTokens: 'FALSE',
    // The Shared Signals stream is polled with the application's own client-only grant, never a
    // person's: iya-sts issues one without interaction only to an application marked this way.
    gnapSkipInteraction: 'TRUE',
    ...(files.displayUri ? { gnapDisplayUri: files.displayUri } : {}),
    oauthAllowedScope: files.scopes,
  };
}

/** What a product-mode realm's attribute policy requires of every person. */
export function userAttributes(username: string): Record<string, string> {
  return {
    cn: `GNAP Demo ${username}`,
    givenName: 'GNAP',
    sn: 'Demo',
    displayName: `GNAP Demo ${username}`,
    mail: `${username}@gnap-demo.test`,
  };
}

/**
 * The management API calls. The create call carries the public key. The calls marked `exists` add the
 * same values except the key.
 */
export function planFor(files: DemoFiles, base: string, testUser: string, keyJson: string): Call[] {
  const calls: Call[] = [
    {
      method: 'POST', path: `${base}/admin-api/applications/create`, when: 'create',
      why: `register ${files.application}`,
      body: {
        identifier: files.application,
        name: files.name,
        kind: 'gnap-client',
        protocols: ['gnap'],
        fields: applicationFields(files, keyJson, true),
      },
    },
  ];
  calls.push({
    method: 'POST', path: `${base}/admin-api/applications/add`, when: 'exists',
    why: 'declare protocol gnap',
    body: { application: files.application, attribute: 'appAllowedProtocol', value: 'gnap' },
  });
  const again = applicationFields(files, keyJson, false);
  for (const [attribute, raw] of Object.entries(again)) {
    const values = Array.isArray(raw) ? raw.map(String) : [String(raw)];
    // A single-valued attribute is refused by applications/add. applications/set
    // replaces it. The lists (finish URI, interaction start, scope) stay add.
    if (!Array.isArray(raw)) {
      calls.push({
        method: 'POST', path: `${base}/admin-api/applications/set`, when: 'exists',
        why: `set ${attribute}`,
        body: { application: files.application, attribute, value: values[0] },
      });
      continue;
    }
    for (const value of values) {
      calls.push({
        method: 'POST', path: `${base}/admin-api/applications/add`, when: 'exists',
        why: `add ${attribute}`,
        body: { application: files.application, attribute, value },
      });
    }
  }
  calls.push({
    method: 'POST', path: `${base}/admin-api/config/set`, when: 'always',
    why: 'let one browser hold several accounts',
    body: MULTIPLE_ACCOUNTS,
  });
  for (const { scope, role } of SSF_ROLES) {
    if (!files.scopes.includes(scope)) continue;
    calls.push({
      method: 'POST', path: `${base}/admin-api/roles/add-member`, when: 'always',
      why: `hold ${role}, which authorizes ${scope}`,
      body: { role, kind: 'application', member: files.application },
    });
  }
  calls.push({
    method: 'POST', path: `${base}/admin-api/applications/set-custom-claim`, when: 'always',
    why: 'put the directory username on the access-token JWT as uid',
    body: {
      application: files.application,
      set: 'gnap_access_token',
      name: 'uid',
      value: '${username}',
    },
  });
  if (testUser) {
    calls.push({
      method: 'POST', path: `${base}/admin-api/users/create`, when: 'always',
      why: `create the test user ${testUser}`,
      body: { username: testUser, invent: false, credential: 'generate', attributes: userAttributes(testUser) },
    });
    for (const { scope, group } of SSF_ROLES) {
      if (!files.scopes.includes(scope)) continue;
      calls.push({
        method: 'POST', path: `${base}/admin-api/groups/add-member`, when: 'always',
        why: `put ${testUser} in ${group}`,
        body: { group, member: testUser },
      });
    }
  }
  return calls;
}

async function json(url: string, init: { method?: string; headers?: Record<string, string>; body?: string }, tolerate: readonly number[] = []) {
  const answer = await send(url, init, adminTls(), 'config');
  let body: Record<string, unknown> = {};
  try {
    body = answer.body ? JSON.parse(answer.body) as Record<string, unknown> : {};
  } catch {
    throw new Error(`${init.method ?? 'GET'} ${url} answered ${answer.status} with non-JSON: ${answer.body.slice(0, 300)}`);
  }
  if ((answer.status === 401 || answer.status === 403) && !tolerate.includes(answer.status)) {
    throw new Error(`${init.method ?? 'GET'} ${url} answered ${answer.status}: ${JSON.stringify(body).slice(0, 300)}`);
  }
  return { status: answer.status, body };
}

const errorsOf = (body: Record<string, unknown>) => ([] as unknown[]).concat(body.errors ?? []).map(String);

async function mintAdminToken(base: string, secret: string, scope = 'admin:read admin:write'): Promise<string> {
  const form = new URLSearchParams({ grant_type: 'client_credentials', scope, resource: `${base}/admin-api` });
  const reply = await json(`${base}/oauth2/token`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: `Basic ${Buffer.from(`sts-api-client:${secret}`).toString('base64')}`,
    },
    body: form.toString(),
  });
  if (reply.status !== 200 || typeof reply.body.access_token !== 'string') {
    throw new Error(`the token endpoint answered ${reply.status} ${JSON.stringify(reply.body).slice(0, 300)}`);
  }
  return reply.body.access_token;
}

function keyJsonOf(configPath: string): string {
  return JSON.stringify(publicKeyObject(GnapClient.fromFile(configPath).key));
}

/**
 * The file a generated test-user password is written to: <directory>/<username>.password. It is
 * computed apart from the password, so the path the script prints is not derived from one.
 */
export function generatedFile(directory: string, username: string): string {
  if (!username || /[/\\]/.test(username) || username === '.' || username === '..') {
    throw new Error(`${JSON.stringify(username)} cannot name a file`);
  }
  return resolve(directory, `${username}.password`);
}

/**
 * Writes text to path, readable and writable by its owner only. The file is CREATED 0600, so it is
 * never readable by anyone else, not even for a moment; an existing file is narrowed to 0600 before
 * it is rewritten. A generated password goes here and is never printed: a password does not belong
 * in a log. demo/generated never enters an image except tlsCa's chain (.dockerignore).
 */
export function writePrivate(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  const fd = openSync(path, 'w', 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeSync(fd, text);
  } finally {
    closeSync(fd);
  }
}

/**
 * ALFA for the demo application's own policy:
 * `read` on an `order` is `readEffect` (`permit` also needs the subject's acr);
 * `read` on `attribute-protected` is permitted when attr1 is abc123;
 * anything else is denied.
 */
export function ordersPolicy(namespace = 'gnapdemo', readEffect = 'permit'): string {
  const condition = readEffect === 'permit' ? '            condition integerGreaterThan(stringBagSize(acr), 0)\n' : '';
  return (
    `namespace ${namespace} {\n`
    + '    attribute act { category = actionCat\n'
    + '        id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }\n'
    + '    attribute rtype { category = resourceCat\n'
    + '        id = "urn:sts:xacml:authzen:resource-type" type = string }\n'
    + `    attribute acr { category = subjectCat id = "${ACR_ATTRIBUTE}" type = string }\n`
    + `    attribute ${TEST_ATTRIBUTE} { category = subjectCat id = "${TEST_ATTRIBUTE_ID}" type = string }\n`
    + `    policy ${namespace}Orders {\n`
    + `        id = "urn:example:${namespace}-orders"\n`
    + '        apply firstApplicable\n'
    + '        rule readOrder {\n'
    + `            ${readEffect}\n`
    + '            target clause act == "read"\n'
    + '            target clause rtype == "order"\n'
    + condition
    + '        }\n'
    + '        rule readAttributeProtected {\n'
    + '            permit\n'
    + '            target clause act == "read"\n'
    + `            target clause rtype == "${ATTRIBUTE_PROTECTED}"\n`
    + `            target clause ${TEST_ATTRIBUTE} == "${TEST_ATTRIBUTE_VALUE}"\n`
    + '        }\n'
    + '        rule otherwise {\n'
    + '            deny\n'
    + '        }\n'
    + '    }\n'
    + '}\n'
  );
}

/** What --pep does, for --dry-run. No key is made and nothing is sent. */
export function pepPlan(files: { application: string }, base: string, name: string, mode: string): string[] {
  const app = files.application;
  return [
    `GET  ${base}/admin-api/users?user=${name}  # create the service account unless it exists`,
    `POST ${base}/admin-api/users/create  # ${name}: a service account, owned by admin-write, no credential`,
    `POST ${base}/admin-api/groups/add-member  # ${name} in ${PEP_GROUP}`,
    `# make a P-256 key in ${PEP_KEY} beside the configuration (0600) unless one is there`,
    `POST ${base}/admin-api/xacml/issue-pep-credential  # its certificate request, bound to ${app} (a new key or account)`,
    `POST ${base}/admin-api/xacml/set-pep-application  # or, with both kept, the binding to ${app} again`,
    `POST ${base}/admin-api/xacml/authzen/set-attribute  # subject.acr -> ${ACR_ATTRIBUTE}`,
    `POST ${base}/admin-api/applications/fga-create-policy  # ${app}'s own policy, unless it has one`,
    `POST ${base}/admin-api/xacml/import-alfa  # the demo policy into it (when ${app} enforces none yet, or this script's own)`,
    `POST ${base}/admin-api/applications/fga-enable  # ${app} enforces its own policy; the realm root is untouched`,
    `POST ${base}/admin-api/applications/add  # ${PEP_EVENT} in ssfAllowedEvents, only if ${app} restricts them`,
    `# write "pep": {"name": "${name}", "mode": "${mode}", "assertionKey": "${PEP_KEY}"} into the configuration`,
  ];
}

export interface AdminReply {
  status: number;
  body: Record<string, unknown>;
}

/** path, body, method, and whether the call needs the admin:security token. */
export type AdminApi = (path: string, body?: unknown, method?: string, security?: boolean) => Promise<AdminReply>;

/**
 * One /admin-api request, as the transaction layer sends it. `path` is under `<base>/admin-api`
 * ('' for the index, '/roles/add-member', or one with a query). `headers` are added to the
 * request's own. It answers any status; it may throw on a transport failure or a status the
 * caller treats as fatal.
 */
export type AdminSend = (method: string, path: string, token: string, body: unknown, headers: Record<string, string>) => Promise<AdminReply>;

export const TRANSACTION_HEADER = 'Iya-Transaction-ID';

/**
 * iya-sts's transaction identifiers. In product mode `transactions.enforce` is `on`, and an operation
 * the management API marks (its index row's `transaction` is `{"type":"api"}`: roles/add-member,
 * users/set-password and others) is refused with 400 `transaction_required` unless the call carries
 * an `Iya-Transaction-ID`. A program creates one per call with `POST /admin-api/transactions`
 * (`{"operation":<operationId>,"type":"api"}`), using THE SAME access token that makes the call:
 * the identifier is bound to that token's jti, and it is good for one use.
 *
 * The index (`GET /admin-api`) is read once, with the first token that asks. When it cannot be read,
 * or the create is refused (an iya-sts without rcbj/iya-sts#2761 answers 403
 * `transaction_forbidden`), the call goes without the header: under `warn` or `off` it runs, and
 * under `on` {@link adminCall} turns the refusal into a message that says what to do.
 *
 * The identifier and the status handle are secrets. Neither is logged, printed or kept.
 */
export class AdminTransactions {
  readonly #send: AdminSend;
  readonly #log: (line: string) => void;
  /** METHOD + ' ' + /admin-api path → operationId, for the marked operations only. */
  #marked: Promise<Map<string, string> | null> | undefined;

  constructor(send: AdminSend, log: (line: string) => void = (line) => console.log(line)) {
    this.#send = send;
    this.#log = log;
  }

  /** The marked operations from the index, read once; null when the index is unavailable. */
  #index(token: string): Promise<Map<string, string> | null> {
    this.#marked ??= (async () => {
      let answer: AdminReply;
      try {
        answer = await this.#send('GET', '', token, undefined, {});
      } catch (err) {
        this.#log(`  The /admin-api index could not be read (${(err as Error).message.slice(0, 200)}); calls go without a transaction identifier.`);
        return null;
      }
      const operations = answer.body.operations;
      if (answer.status !== 200 || !Array.isArray(operations)) {
        this.#log(`  The /admin-api index answered ${answer.status} without operations; calls go without a transaction identifier.`);
        return null;
      }
      const marked = new Map<string, string>();
      for (const row of operations as Array<Record<string, unknown>>) {
        const transaction = row?.transaction as { type?: unknown } | null | undefined;
        if (!transaction || transaction.type !== 'api') continue;
        if (typeof row.method !== 'string' || typeof row.path !== 'string' || typeof row.operationId !== 'string') continue;
        marked.set(`${row.method.toUpperCase()} ${row.path}`, row.operationId);
      }
      return marked;
    })();
    return this.#marked;
  }

  /** The operationId of a call when the index marks it, else undefined. */
  async operationOf(method: string, path: string, token: string): Promise<string | undefined> {
    const marked = await this.#index(token);
    return marked?.get(`${method.toUpperCase()} /admin-api${path.split('?')[0]}`);
  }

  /**
   * The headers one call needs: a fresh `Iya-Transaction-ID` for a marked operation, created with
   * `token`, the token that will make the call. {} for any other call, and when none can be created.
   */
  async headersFor(method: string, path: string, token: string): Promise<Record<string, string>> {
    const operation = await this.operationOf(method, path, token);
    if (!operation) return {};
    let answer: AdminReply;
    try {
      answer = await this.#send('POST', '/transactions', token, { operation, type: 'api' }, {});
    } catch (err) {
      this.#log(`  No transaction identifier for ${operation} (${(err as Error).message.slice(0, 200)}); calling without one.`);
      return {};
    }
    const id = answer.body.transactionId;
    if (answer.status !== 200 || typeof id !== 'string' || !id) {
      const why = typeof answer.body.error === 'string' ? answer.body.error : `status ${answer.status}`;
      this.#log(`  iya-sts did not create a transaction identifier for ${operation} (${why}); calling without one.`);
      return {};
    }
    return { [TRANSACTION_HEADER]: id };
  }
}

/** Whether iya-sts refused a call for want of a transaction identifier. */
export function transactionRequired(answer: AdminReply): boolean {
  return answer.status === 400 && answer.body.error === 'transaction_required';
}

/** What to do when a marked call was refused anyway. */
export function transactionRequiredMessage(method: string, path: string): string {
  return `${method.toUpperCase()} /admin-api${path.split('?')[0]} was refused with transaction_required: this iya-sts enforces `
    + 'transaction identifiers (transactions.enforce is on) and did not create one for this script\'s client-credentials '
    + 'token. Run an iya-sts that includes rcbj/iya-sts#2761, or set the realm\'s transactions.enforce to warn '
    + '(POST /admin-api/config/set {"key":"transactions.enforce","value":"warn"}), then run this script again.';
}

/** One /admin-api call with the transaction identifier it needs, if any; a transaction_required refusal throws. */
export async function adminCall(transactions: AdminTransactions, send: AdminSend, method: string, path: string, token: string, body?: unknown): Promise<AdminReply> {
  const headers = await transactions.headersFor(method, path, token);
  const answer = await send(method, path, token, body, headers);
  if (transactionRequired(answer)) throw new Error(transactionRequiredMessage(method, path));
  return answer;
}

const asRecord = (value: unknown): Record<string, unknown> => (
  value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
);

/**
 * The realm's custom attribute attr1, and the test user's value of it. Defining it needs
 * admin:security. A Security Administrator refusal is not fatal; the value is tried either way.
 * Answers whether the test user now holds the value.
 */
export async function setTestAttribute(api: AdminApi, user: string): Promise<boolean> {
  let defined: AdminReply;
  try {
    defined = await api('/policies/define-person-attribute', {
      name: TEST_ATTRIBUTE,
      label: 'Attribute 1',
      syntax: 'string',
      multiValued: false,
      description: "The demo's attribute-protected resource is permitted when this is abc123.",
    }, 'POST', true);
  } catch (err) {
    const text = (err as Error).message ?? String(err);
    if (!text.includes('403') || !text.toLowerCase().includes('security administrator')) throw err;
    defined = { status: 403, body: { errors: ['Only a Security Administrator may make this change'] } };
  }
  const words = errorsOf(defined.body).join(' ').toLowerCase();
  const notAllowed = defined.status === 403 && words.includes('security administrator');
  if (!notAllowed && !(defined.status === 200 && defined.body.ok !== false)) {
    if (!words.includes('already') && !words.includes('exists')) {
      throw new Error(`defining the custom attribute ${TEST_ATTRIBUTE}: refused (${defined.status}): ${JSON.stringify(defined.body).slice(0, 400)}`);
    }
  }
  let answered: AdminReply;
  try {
    answered = await api('/users/set-attribute', { user, attribute: TEST_ATTRIBUTE, value: TEST_ATTRIBUTE_VALUE });
  } catch (err) {
    answered = { status: 0, body: { errors: [(err as Error).message ?? String(err)] } };
  }
  if (answered.status === 200 && answered.body.ok !== false) {
    console.log(`${user} has ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE} (a custom attribute of the realm).`);
    return true;
  }
  if (notAllowed) {
    console.log(`The custom attribute ${TEST_ATTRIBUTE} is not defined, and this credential cannot define it:`);
    console.log('sts-api-client no longer holds SECURITY_ADMIN here (iya-sts seeds it there; an operator took it');
    console.log('out). Put it back on Roles, or sign in to the console as a Security Administrator');
    console.log('(the bootstrap administrator is), open Directory > Policies > Attribute policy > Custom');
    console.log(`attributes, and add ${TEST_ATTRIBUTE} (label "Attribute 1", syntax string, one value). Then run`);
    console.log(`this script again to give ${user} ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}.`);
  } else {
    console.log(`${user} does not have ${TEST_ATTRIBUTE} yet: ${errorsOf(answered.body).join(' ').slice(0, 300)}`);
  }
  return false;
}

/** A P-256 key made with openssl, created 0600. It is never printed. */
export function makePepKey(keyFile: string): void {
  mkdirSync(dirname(keyFile), { recursive: true });
  const previous = process.umask(0o077);
  try {
    execFileSync('openssl', ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', keyFile], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    throw new Error('openssl could not make the PEP\'s key (is openssl installed?)');
  } finally {
    process.umask(previous);
  }
  chmodSync(keyFile, 0o600);
}

/** The key's certificate request, the only thing about it that is sent. */
export function pepCsr(keyFile: string, name: string): string {
  const work = mkdtempSync(join(tmpdir(), 'gnap-pep-csr-'));
  try {
    const csr = join(work, 'pep.csr');
    try {
      execFileSync('openssl', ['req', '-new', '-key', keyFile, '-subj', `/CN=${name}`, '-out', csr], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch {
      throw new Error('openssl could not make the PEP\'s certificate request from its key');
    }
    return readFileSync(csr, 'utf8');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

/** An /admin-api act that worked, or one refused only because it is already so. Answers whether it changed something. */
function accepted(answer: AdminReply, what: string, allow = ''): boolean {
  const body = answer.body;
  if (answer.status === 200 && body.ok !== false) return true;
  const words = `${errorsOf(body).join(' ')} ${String(body.why ?? '')}`.toLowerCase();
  if (allow && words.includes(allow)) return false;
  throw new Error(`${what}: refused (${answer.status}): ${JSON.stringify(body).slice(0, 400)}`);
}

/** The configuration's pep section. Any other member already there is kept. */
export function writePepSection(configPath: string, name: string, mode: string): void {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as Record<string, unknown>;
  const section = asRecord(raw.pep);
  section.name = name;
  section.mode = mode;
  section.assertionKey = PEP_KEY;
  raw.pep = section;
  writeFileSync(configPath, `${JSON.stringify(raw, null, 2)}\n`);
}

async function fgaOf(api: AdminApi, app: string): Promise<{ page: Record<string, unknown>; fga: Record<string, unknown> }> {
  const answer = await api(`/applications?application=${encodeURIComponent(app)}`, undefined, 'GET');
  const page = asRecord(answer.body.page);
  return { page, fga: asRecord(page.fga) };
}

/** docs/remote-pep.md steps 2 to 6. An account, a key, and a policy already there are kept. */
export async function setupPep(api: AdminApi, files: { application: string }, configPath: string, name: string, mode: string): Promise<void> {
  const app = files.application;
  const found = await api(`/users?user=${encodeURIComponent(name)}`, undefined, 'GET');
  const madeAccount = found.body.known !== true;
  if (madeAccount) {
    accepted(await api('/users/create', {
      username: name,
      invent: false,
      credential: 'none',
      serviceAccount: true,
      owners: ['admin-write'],
      attributes: { cn: name, displayName: name },
    }), `creating the service account ${name}`);
    console.log(`Created the PEP's service account ${name}.`);
  } else {
    console.log(`The PEP's service account ${name} already exists.`);
  }
  accepted(await api('/groups/add-member', { group: PEP_GROUP, member: name }), `adding ${name} to ${PEP_GROUP}`);
  const keyFile = resolve(dirname(resolve(configPath)), PEP_KEY);
  const madeKey = !existsSync(keyFile);
  if (madeKey) {
    makePepKey(keyFile);
    console.log(`Generated the PEP's P-256 key in ${keyFile} (readable by you only).`);
  }
  if (madeKey || madeAccount) {
    accepted(await api('/xacml/issue-pep-credential', {
      name, csr: pepCsr(keyFile, name), application: app,
    }), 'certifying the PEP\'s key');
    console.log(`Certified the PEP's ${madeKey ? 'new' : 'existing'} key and bound ${name} to ${app}.`);
  } else {
    accepted(await api('/xacml/set-pep-application', { name, application: app }), `binding ${name} to ${app}`);
    console.log(`Kept the PEP's key; ${name} is bound to ${app}.`);
  }
  accepted(await api('/xacml/authzen/set-attribute', {
    object: 'subject', property: 'acr', attributeId: ACR_ATTRIBUTE,
  }), 'the catalogue row subject.acr');
  let { page, fga } = await fgaOf(api, app);
  const policyOf = asRecord(fga.policy);
  const currentId = String(policyOf.policyId ?? '');
  const own = (OWN_POLICY_IDS as readonly string[]).includes(currentId);
  if (fga.enforced === true && !own) {
    console.log(`${app} already enforces a policy of its own (${currentId || 'unnamed'}); it is left as it is.`);
  } else if (fga.enforced === true) {
    const policy = String(policyOf.name || fga.reference || '');
    accepted(await api('/xacml/import-alfa', { name: policy, alfa: ordersPolicy() }), `writing ${policy}`);
    console.log(`${app} enforces this script's policy ${policy}; it now holds the current version.`);
  } else {
    accepted(await api('/applications/fga-create-policy', { application: app }), `${app}'s own policy`, 'already');
    ({ page, fga } = await fgaOf(api, app));
    const created = asRecord(fga.policy);
    const policy = String(created.name || fga.reference || '');
    if (!policy) throw new Error(`${app}'s page names no policy of its own: ${JSON.stringify(fga).slice(0, 300)}`);
    accepted(await api('/xacml/import-alfa', { name: policy, alfa: ordersPolicy() }), `writing ${policy}`);
    accepted(await api('/applications/fga-enable', { application: app }), `enforcing ${app}'s own policy`);
    console.log(`${app} now enforces its own policy ${policy}: read on an order needs an acr; read on ${ATTRIBUTE_PROTECTED} needs ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}; anything else is denied.`);
  }
  const attributes = asRecord(page.attributes);
  const rawAllowed = attributes.ssfAllowedEvents;
  const allowed = typeof rawAllowed === 'string' ? [rawAllowed] : Array.isArray(rawAllowed) ? rawAllowed.map(String) : [];
  if (allowed.length > 0 && !allowed.includes(PEP_EVENT)) {
    accepted(await api('/applications/add', {
      application: app, attribute: 'ssfAllowedEvents', value: PEP_EVENT,
    }), 'letting pep-policies-changed through ssfAllowedEvents', 'already');
    console.log(`Added ${PEP_EVENT} to ${app}'s ssfAllowedEvents.`);
  }
  writePepSection(configPath, name, mode);
  console.log(`Wrote a ${mode} pep section into ${configPath}.`);
}

/** Whether this realm checks a GNAP client's TLS certificate by PKI (`gnap.mtlsTrust` pki, or auto in product mode). */
export async function mtlsTrustIsPki(api: AdminApi): Promise<boolean> {
  const gnap = (await api('/gnap', undefined, 'GET')).body;
  let value = 'auto';
  const groups = asRecord(gnap.settings).groups;
  for (const group of Array.isArray(groups) ? groups : []) {
    const settings = asRecord(group).settings;
    for (const setting of Array.isArray(settings) ? settings : []) {
      if (asRecord(setting).key === 'gnap.mtlsTrust') value = String(asRecord(setting).value || 'auto');
    }
  }
  if (value === 'pki') return true;
  if (value !== 'auto') return false;
  return String((await api('/mode', undefined, 'GET')).body.mode ?? '') === 'product';
}

/** Whether the first certificate in the file names itself as its issuer. */
function selfSigned(certPath: string): boolean {
  let out = '';
  try {
    out = execFileSync('openssl', ['x509', '-in', certPath, '-noout', '-subject', '-issuer', '-nameopt', 'RFC2253'], {
      encoding: 'utf8',
    });
  } catch {
    return false;
  }
  const lines: Record<string, string> = {};
  for (const line of out.split('\n')) {
    const at = line.indexOf('=');
    if (at > 0) lines[line.slice(0, at)] = (line.slice(at + 1) ?? '').trim();
  }
  const subject = lines.subject ?? '';
  const issuer = lines.issuer ?? '';
  return subject !== '' && subject === issuer;
}

/**
 * Under the PKI trust model, has the realm issue the GNAP client its TLS client certificate, writes
 * the key (0600) and certificate where the configuration names them, and registers that key as
 * gnapKey. The one-time password that opens the issued key is never printed. A certificate the realm
 * already issued is kept. Answers whether a new one was issued.
 */
export async function issueClientCertificate(api: AdminApi, files: { application: string }, configPath: string): Promise<boolean> {
  const configDir = dirname(resolve(configPath));
  const pathOf = (value: unknown) => {
    const text = String(value ?? '');
    const relative = text.startsWith('file:') ? text.slice(5) : text;
    return resolve(configDir, relative);
  };
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as { privateKey?: string; certificate?: string };
  const keyPath = pathOf(raw.privateKey);
  const certPath = pathOf(raw.certificate);
  if (existsSync(certPath) && !selfSigned(certPath)) {
    console.log('The GNAP client certificate is one the realm issued; kept.');
    return false;
  }
  const password = randomBytes(24).toString('base64url');
  const answered = await api('/applications/issue-tls-client-certificate', {
    application: files.application,
    password,
    keyAlg: 'ec-p256',
    label: 'gnap demo client',
  });
  const body = answered.body;
  if (!body.ok) {
    const rest = { ...body };
    delete rest.files;
    throw new Error(`issuing ${files.application} a TLS client certificate was refused: ${JSON.stringify(rest).slice(0, 400)}`);
  }
  const encrypted = String(asRecord(asRecord(body.files).key).text ?? '');
  const issued = asRecord(body.certificate ?? body.issued);
  const leaf = String(issued.certificatePem ?? '');
  const chainRaw = issued.chainPem;
  const chain = Array.isArray(chainRaw) ? chainRaw.map(String) : chainRaw ? [String(chainRaw)] : [];
  if (!encrypted || !leaf) throw new Error('the issued certificate\'s answer carried no key or certificate');
  mkdirSync(dirname(keyPath), { recursive: true });
  mkdirSync(dirname(certPath), { recursive: true });
  const previous = process.umask(0o077);
  try {
    execFileSync('openssl', ['pkey', '-passin', 'env:GNAP_CLIENT_KEY_PASSWORD', '-out', keyPath], {
      input: encrypted,
      env: { ...process.env, GNAP_CLIENT_KEY_PASSWORD: password },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch {
    throw new Error('the issued key could not be opened');
  } finally {
    process.umask(previous);
  }
  chmodSync(keyPath, 0o600);
  const pems = [leaf, ...chain.filter((pem) => pem.trim() !== '' && pem.trim() !== leaf.trim())];
  writeFileSync(certPath, pems.map((pem) => (pem.endsWith('\n') ? pem : `${pem}\n`)).join(''));
  const setKey = await api('/applications/set', {
    application: files.application,
    attribute: 'gnapKey',
    value: keyJsonOf(configPath),
  });
  if (!setKey.body.ok) {
    throw new Error(`registering the issued key as gnapKey was refused: ${JSON.stringify(setKey.body).slice(0, 300)}`);
  }
  console.log(`Issued ${files.application} a TLS client certificate from the realm's CA (this realm checks GNAP mTLS by PKI);`);
  console.log(`  wrote ${keyPath} (0600) and ${certPath}, and registered the key as gnapKey.`);
  return true;
}

/** PORT from the running gnap-demo container, when compose has one. Docker being absent is not an error. */
export function containerPort(cwd = repoRoot): string | undefined {
  try {
    const id = execFileSync('docker', ['compose', 'ps', '-q', 'gnap-demo'], {
      cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim().split('\n')[0];
    if (!id) return undefined;
    const env = execFileSync('docker', ['inspect', '-f', '{{range .Config.Env}}{{println .}}{{end}}', id], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    });
    return env.split('\n').find((line) => line.startsWith('PORT='))?.slice('PORT='.length);
  } catch {
    return undefined;
  }
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  const args = parseArgs(argv);
  if (args.help) {
    console.log(usage());
    return;
  }
  const files = filesOf(args.config, args.publicUrl);
  const port = demoPort(process.env.PORT, containerPort());
  const uris = redirectsFor(files.finishUri, files.displayUri, {
    publicUrl: args.publicUrl, publicUrlGiven: args.publicUrlGiven, port,
  });
  files.finishUri = uris.finishUri;
  if (uris.displayUri) files.displayUri = uris.displayUri;
  const idp = args.idp || idpFromGrant(files.grantEndpoint);
  const { origin, base } = realmOf(idp);

  let keyJson = '';
  try {
    keyJson = keyJsonOf(args.config);
  } catch (err) {
    if (!args.dryRun) {
      throw new Error(`the client key could not be read (${(err as Error).message}). Run npm run generate-key -- --config ${args.config} first.`);
    }
    keyJson = '<the public key>';
  }

  if (args.dryRun) {
    if (files.tlsCa) console.log(`# would save ${origin}'s listener CA trust chain to ${files.tlsCa}`);
    console.log(`# key proof ${files.keyProof}; management calls set rejectUnauthorized false`);
    for (const call of planFor(files, base, args.testUser, keyJson)) {
      console.log(`${call.method} ${call.path}  # ${call.when}: ${call.why}\n${JSON.stringify(call.body ?? {}, null, 2)}`);
    }
    if (args.pep) {
      for (const line of pepPlan(files, base, args.pepName, args.pep)) console.log(line);
    }
    return;
  }

  if (files.tlsCa) {
    const chain = await saveTrustChain(origin, files.tlsCa);
    console.log(`Saved ${origin}'s listener CA trust chain (${chain.count} certificate(s)) to ${files.tlsCa}`);
    console.log(`  ${trustNote(chain)}`);
    console.log(`  trust anchor ${chain.anchor.subject.replace(/\n/g, ', ')}`);
    console.log(`  sha256 ${chain.anchor.fingerprint256}`);
    console.log('  Compare the anchor with the Root CA on iya-sts\'s Server configuration, PKI page.');
    console.log('  The demo image build copies that trust chain in. Rebuild it after running this against another iya-sts.');
  }

  const adminSecret = process.env.ADMIN_API_CLIENT_SECRET || process.env.STS_ADMIN_API_CLIENT_SECRET || '';
  if (!adminSecret) throw new Error('neither ADMIN_API_CLIENT_SECRET nor STS_ADMIN_API_CLIENT_SECRET is set, so no /admin-api token can be minted.');
  const token = await mintAdminToken(base, adminSecret);
  let securityToken = '';
  // Every /admin-api call goes through adminCall(): a marked operation gets a fresh
  // Iya-Transaction-ID, created with the token that makes the call.
  const adminSend: AdminSend = (method, path, bearer, body, extra) => json(`${base}/admin-api${path}`, {
    method,
    headers: {
      accept: 'application/json',
      authorization: `Bearer ${bearer}`,
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      ...extra,
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const transactions = new AdminTransactions(adminSend);
  const api: AdminApi = async (path, body, method = 'POST', security = false) => {
    let bearer = token;
    if (security) {
      if (!securityToken) securityToken = await mintAdminToken(base, adminSecret, 'admin:read admin:security');
      bearer = securityToken;
    }
    return adminCall(transactions, adminSend, method, path, bearer, body);
  };

  const plan = planFor(files, base, args.testUser, keyJson);
  const create = plan.find((call) => call.when === 'create');
  const created = await api('/applications/create', create?.body);
  let fresh = false;
  if (created.body.ok) {
    fresh = true;
    console.log(`Registered ${files.application}. The key is the one in the configuration; it was not written here.`);
  } else if (errorsOf(created.body).some((e) => /already in this registry/i.test(e))) {
    console.log(`${files.application} is already registered; adding the demo's values. The registered key is unchanged.`);
    for (const call of plan.filter((one) => one.when === 'exists')) {
      const added = await api(call.path.slice(`${base}/admin-api`.length), call.body);
      const errors = errorsOf(added.body).join(' ');
      if (!added.body.ok && !/already/i.test(errors)) throw new Error(`${call.why}: refused: ${JSON.stringify(added.body).slice(0, 400)}`);
    }
  } else {
    throw new Error(`iya-sts refused to create ${files.application}: ${JSON.stringify(created.body).slice(0, 500)}`);
  }
  if (files.keyProof === 'mtls' && await mtlsTrustIsPki(api)) {
    await issueClientCertificate(api, files, args.config);
  }

  for (const call of plan.filter((one) => one.when === 'always' && (one.path.endsWith('/config/set') || one.path.endsWith('/roles/add-member') || one.path.endsWith('/applications/set-custom-claim')))) {
    const answered = await api(call.path.slice(`${base}/admin-api`.length), call.body);
    const errors = errorsOf(answered.body).join(' ');
    // An iya-sts older than the gnap_access_token claim set refuses it as "not one of" the sets it
    // knows. The uid claim only names the person on the demo's page, so sign-in works without it.
    if (call.path.endsWith('/applications/set-custom-claim') && !answered.body.ok && /not one of/.test(errors)) {
      console.log(`  ${call.why}: this iya-sts has no ${(call.body as { set?: string }).set} claim set; continuing.`);
      continue;
    }
    if (!answered.body.ok && !/already/i.test(errors)) throw new Error(`${call.why}: refused: ${JSON.stringify(answered.body).slice(0, 400)}`);
    if (!answered.body.ok) console.log(`  ${call.why}: already so`);
    else if (call.path.endsWith('/applications/set-custom-claim')) console.log(`Access-token JWT claim uid is set on ${files.application}.`);
  }
  if (fresh) console.log('authn.multipleAccounts is on, and the Shared Signals roles were granted for the access rights in the file.');

  if (args.testUser) {
    const found = await api(`/users?user=${encodeURIComponent(args.testUser)}`, undefined, 'GET');
    const password = process.env.GNAP_DEMO_USER_PASSWORD || '';
    if (found.body.known === true && password) {
      const set = await api('/users/set-password', { user: args.testUser, password, passwordConfirm: password });
      if (!set.body.ok) throw new Error(`setting ${args.testUser}'s password was refused: ${JSON.stringify(set.body).slice(0, 300)}`);
      console.log(`User ${args.testUser} already exists; its password is now GNAP_DEMO_USER_PASSWORD.`);
    } else if (found.body.known === true) {
      console.log(`User ${args.testUser} already exists; its password is unchanged (set GNAP_DEMO_USER_PASSWORD to replace it).`);
    } else {
      const body = password
        ? { username: args.testUser, invent: false, credential: 'password', password, passwordConfirm: password, attributes: userAttributes(args.testUser) }
        : { username: args.testUser, invent: false, credential: 'generate', attributes: userAttributes(args.testUser) };
      const made = await api('/users/create', body);
      if (!made.body.ok) throw new Error(`creating ${args.testUser} was refused: ${JSON.stringify(made.body).slice(0, 300)}`);
      console.log(`Created user ${args.testUser}.`);
      if (made.body.password) {
        // rcbj: a generated password is never printed. It goes to a file only its owner can read,
        // and only the path, which does not depend on the password, is printed.
        const saved = generatedFile(resolve(dirname(resolve(args.config)), 'generated'), args.testUser);
        writePrivate(saved, `${String(made.body.password)}\n`);
        console.log(`Generated a password for ${args.testUser}; it is in ${saved} (readable by you only).`);
      }
    }
    for (const call of plan.filter((one) => one.path.endsWith('/groups/add-member'))) {
      const added = await api('/groups/add-member', call.body);
      if (!added.body.ok) throw new Error(`adding ${args.testUser} to a group was refused: ${JSON.stringify(added.body).slice(0, 300)}`);
      const group = (call.body as { group?: string }).group;
      console.log(`${args.testUser} ${added.body.changed === false ? 'was already' : 'is now'} in ${group}.`);
    }
    await setTestAttribute(api, args.testUser);
  }
  if (args.pep) await setupPep(api, files, args.config, args.pepName, args.pep);
  console.log(`application: ${files.application}`);
  console.log(`grant:       ${files.grantEndpoint}`);
  console.log(`finish:      ${files.finishUri}`);
  console.log(`proof:       ${files.keyProof}`);
  console.log('Done. Start the demo with: docker compose up --build');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err: Error) => {
    console.error(err.message);
    process.exit(1);
  });
}
