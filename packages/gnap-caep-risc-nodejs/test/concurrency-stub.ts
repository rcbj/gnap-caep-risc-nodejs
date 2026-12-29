// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// One plain-HTTP stub that is both a GNAP authorization server and a Shared Signals transmitter, for
// the concurrency tests (the library's and the demo's). It verifies no key proof: the other suites
// do that. What it does is count, delay and remember, so a test can see how many requests a burst of
// concurrent callers made and what state the stream's subject list ended in.
//
//   POST /gnap with interact      -> an interaction; the finish hash is computed by finishFor()
//   POST /gnap without interact   -> a client-only grant (`client-<n>`), no subject
//   POST /continue/<n>            -> `user-<sub>-<n>`, the subject named by the interact_ref
//   POST /manage/<id>             -> a rotation, counted, optionally slow
//   /.well-known/ssf-configuration, /ssf/stream, /ssf/subjects/{add,remove}, /ssf/poll/<id>

import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { EVENT } from '../src/index.ts';

const setKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const setJwk = { ...setKeys.publicKey.export({ format: 'jwk' }), kid: 'set1', alg: 'RS256', use: 'sig' };
const idKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const idJwk = { ...idKeys.publicKey.export({ format: 'jwk' }), kid: 'id1', alg: 'RS256', use: 'sig' };

/** A P-256 private key in PEM, for a client configuration. */
export const clientKeyPem = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  .privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function compact(payload: object, key = setKeys.privateKey, header: object = { alg: 'RS256', kid: 'set1', typ: 'secevent+jwt' }): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.${sign('sha256', Buffer.from(`${h}.${p}`), key).toString('base64url')}`;
}

export interface StubOptions {
  /** Milliseconds a rotation takes. */
  rotateMs?: number;
  /** Milliseconds the ID token JWKS takes. */
  jwksMs?: number;
  /** Milliseconds an Add Subject takes. */
  addMs?: number;
  /** Milliseconds a Remove Subject takes. */
  removeMs?: number;
  /** How many Add Subject calls answer 500 before they succeed. */
  addFailures?: number;
  /** Milliseconds the poll with this 1-based number takes. */
  pollMs?: (n: number) => number;
  /** Milliseconds the SSF configuration with this 1-based number takes. */
  configMs?: (n: number) => number;
  /** Put an `id_token` assertion in each continuation answer, audienced to this application. */
  idTokenAudience?: string;
  /** The `acr` claim on that id_token. Absent, the token has no acr, as before. */
  acr?: string;
}

export interface Stub {
  base: string;
  options: StubOptions;
  counts: { grant: number; clientOnly: number; continue: number; rotate: number; jwks: number; add: number; remove: number; poll: number; created: number; config: number };
  /** The stream's subjects now, as the subject JSON. */
  subjects: Set<string>;
  /** People the next grant requests with interaction are granted to at once, with no interaction, in order. */
  directGrants: string[];
  /** The Authorization header of every call to the transmitter. */
  ssfAuthorization: string[];
  /** The redirect query that finishes the interaction `redirectUrl` started, as `sub`. */
  finishFor(redirectUrl: string, sub: string): string;
  /** The interaction nonce the client sent for the interaction `redirectUrl` started. */
  nonceFor(redirectUrl: string): string | undefined;
  /** The finish URI the client sent for this interaction. */
  finishUriFor(redirectUrl: string): string | undefined;
  /** Queues a SET about `sub`. */
  signal(sub: string, type?: string): string;
  /** Whether every queued SET has been acknowledged. */
  drained(): boolean;
  /** Every SET jti a poll acknowledged, and every one it refused with setErrs. */
  acked: string[];
  refused: string[];
  close(): Promise<void>;
}

export async function startStub(options: StubOptions = {}): Promise<Stub> {
  let base = '';
  const counts = { grant: 0, clientOnly: 0, continue: 0, rotate: 0, jwks: 0, add: 0, remove: 0, poll: 0, created: 0, config: 0 };
  const nonces = new Map<string, string>();
  const finishUris = new Map<string, string>();
  const subjects = new Set<string>();
  const directGrants: string[] = [];
  const ssfAuthorization: string[] = [];
  const queue = new Map<string, string>();
  const acked: string[] = [];
  const refused: string[] = [];
  const streams: Record<string, unknown>[] = [];
  let addFailures = options.addFailures ?? 0;

  function idToken(sub: string): string {
    const now = Math.floor(Date.now() / 1000);
    return compact({
      iss: base, aud: options.idTokenAudience, sub, iat: now, exp: now + 600, email: `${sub}@example.test`,
      ...(options.acr ? { acr: options.acr } : {}),
    }, idKeys.privateKey, { alg: 'RS256', kid: 'id1', typ: 'JWT' });
  }

  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', (chunk) => { text += chunk; });
    req.on('end', () => {
      void (async () => {
        const out = (status: number, body?: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(body === undefined ? '' : JSON.stringify(body));
        };
        const url = new URL(req.url ?? '/', base);
        const path = url.pathname;
        const body = (text ? JSON.parse(text) : {}) as Record<string, any>;
        if (path === '/gnap' && req.method === 'OPTIONS') {
          return out(200, {
            grant_request_endpoint: `${base}/gnap`, key_proofs_supported: ['httpsig', 'jwsd', 'mtls'],
            interaction_start_modes_supported: ['redirect'], interaction_finish_methods_supported: ['redirect', 'push'],
          });
        }
        if (path === '/gnap' && req.method === 'POST') {
          if (!body.interact) {
            const n = ++counts.clientOnly;
            return out(200, {
              access_token: {
                value: `client-${n}`, access: body.access_token?.access ?? [], expires_in: 3600,
                manage: { uri: `${base}/manage/c${n}`, access_token: { value: `m-c${n}` } },
              },
            });
          }
          const direct = directGrants.shift();
          if (direct !== undefined) {
            const d = ++counts.grant;
            return out(200, {
              access_token: {
                value: `user-${direct}-${d}`, access: ['ssf.read'], expires_in: 3600,
                manage: { uri: `${base}/manage/u${d}`, access_token: { value: `m-u${d}` } },
              },
              continue: { uri: `${base}/grant/${d}`, access_token: { value: `cont-next-${d}` } },
              subject: { sub_ids: [{ format: 'iss_sub', iss: base, sub: direct }] },
            });
          }
          const n = String(++counts.grant);
          nonces.set(n, String(body.interact.finish.nonce));
          finishUris.set(n, String(body.interact.finish.uri));
          return out(200, {
            interact: { redirect: `${base}/interact/${n}`, finish: 'server-nonce' },
            continue: { uri: `${base}/continue/${n}`, wait: 0, access_token: { value: `cont-${n}` } },
          });
        }
        const cont = /^\/continue\/(\d+)$/.exec(path);
        if (cont && req.method === 'POST') {
          counts.continue += 1;
          const ref = String(body.interact_ref ?? '');
          const sub = ref.split('-').slice(2).join('-');
          const n = cont[1]!;
          return out(200, {
            access_token: {
              value: `user-${sub}-${n}`, access: ['ssf.read'], expires_in: 3600,
              manage: { uri: `${base}/manage/u${n}`, access_token: { value: `m-u${n}` } },
            },
            continue: { uri: `${base}/grant/${n}`, access_token: { value: `cont-next-${n}` } },
            subject: {
              sub_ids: [{ format: 'iss_sub', iss: base, sub }],
              ...(options.idTokenAudience ? { assertions: [{ format: 'id_token', value: idToken(sub) }] } : {}),
            },
          });
        }
        const manage = /^\/manage\/([a-z0-9]+)$/.exec(path);
        if (manage && req.method === 'POST') {
          const r = ++counts.rotate;
          if (options.rotateMs) await sleep(options.rotateMs);
          const old = String(req.headers.authorization ?? '').replace(/^GNAP /, '');
          return out(200, {
            access_token: {
              value: `${manage[1]}-r${r}`, expires_in: 3600,
              manage: { uri: `${base}/manage/${manage[1]}`, access_token: { value: `${old}-r${r}` } },
            },
          });
        }
        if (path === '/.well-known/openid-configuration') return out(200, { issuer: base, jwks_uri: `${base}/jwks` });
        if (path === '/jwks') {
          counts.jwks += 1;
          if (options.jwksMs) await sleep(options.jwksMs);
          return out(200, { keys: [idJwk] });
        }
        if (path === '/.well-known/ssf-configuration') {
          const n = ++counts.config;
          const wait = options.configMs?.(n) ?? 0;
          if (wait) await sleep(wait);
          return out(200, {
            issuer: base, jwks_uri: `${base}/ssf-jwks`, configuration_endpoint: `${base}/ssf/stream`,
            add_subject_endpoint: `${base}/ssf/subjects/add`, remove_subject_endpoint: `${base}/ssf/subjects/remove`,
            verification_endpoint: `${base}/ssf/verify`, delivery_methods_supported: ['urn:ietf:rfc:8936'],
          });
        }
        if (path === '/ssf-jwks') return out(200, { keys: [setJwk] });
        if (path.startsWith('/ssf/')) ssfAuthorization.push(String(req.headers.authorization ?? ''));
        if (path === '/ssf/stream' && req.method === 'GET') return out(200, streams);
        if (path === '/ssf/stream' && req.method === 'POST') {
          const n = ++counts.created;
          const stream = {
            stream_id: `s${n}`, iss: base,
            delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${base}/ssf/poll/s${n}` },
            events_requested: body.events_requested, events_delivered: body.events_requested,
          };
          streams.push(stream);
          return out(201, stream);
        }
        if (path === '/ssf/subjects/add') {
          counts.add += 1;
          if (options.addMs) await sleep(options.addMs);
          if (addFailures > 0) {
            addFailures -= 1;
            return out(500, { error: 'temporarily_unavailable' });
          }
          subjects.add(JSON.stringify(body.subject));
          return out(204);
        }
        if (path === '/ssf/subjects/remove') {
          counts.remove += 1;
          if (options.removeMs) await sleep(options.removeMs);
          subjects.delete(JSON.stringify(body.subject));
          return out(204);
        }
        if (path === '/ssf/verify') return out(204);
        if (path.startsWith('/ssf/poll/')) {
          const n = ++counts.poll;
          for (const jti of body.ack ?? []) {
            acked.push(jti);
            queue.delete(jti);
          }
          for (const jti of Object.keys(body.setErrs ?? {})) {
            refused.push(jti);
            queue.delete(jti);
          }
          const wait = options.pollMs?.(n) ?? 0;
          if (wait) await sleep(wait);
          return out(200, { sets: Object.fromEntries(queue), moreAvailable: false });
        }
        return out(404, { error: 'not_found' });
      })().catch((err: Error) => {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'stub', error_description: err.message }));
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    get base() { return base; },
    options,
    counts,
    subjects,
    directGrants,
    ssfAuthorization,
    finishFor(redirectUrl: string, sub: string): string {
      const n = new URL(redirectUrl).pathname.split('/').pop()!;
      const ref = `ref-${n}-${sub}`;
      const hash = createHash('sha256').update(`${nonces.get(n)}\nserver-nonce\n${ref}\n${base}/gnap`).digest('base64url');
      return new URLSearchParams({ hash, interact_ref: ref }).toString();
    },
    nonceFor(redirectUrl: string): string | undefined {
      return nonces.get(new URL(redirectUrl).pathname.split('/').pop()!);
    },
    finishUriFor(redirectUrl: string): string | undefined {
      return finishUris.get(new URL(redirectUrl).pathname.split('/').pop()!);
    },
    signal(sub: string, type = EVENT.sessionRevoked): string {
      const jti = randomUUID();
      queue.set(jti, compact({
        iss: base, jti, iat: Math.floor(Date.now() / 1000),
        sub_id: { format: 'iss_sub', iss: base, sub }, events: { [type]: { event_timestamp: 1 } },
      }));
      return jti;
    },
    drained: () => queue.size === 0,
    acked,
    refused,
    close: () => new Promise<void>((resolve) => {
      server.closeAllConnections();
      server.close(() => resolve());
    }),
  };
}

/** A client of the stub. */
export function stubConfig(stub: Stub, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    grantEndpoint: `${stub.base}/gnap`,
    idTokenIssuer: stub.base,
    application: 'concurrency-app',
    access: ['ssf.read', 'ssf.manage'],
    subIdFormats: ['iss_sub'],
    assertionFormats: stub.options.idTokenAudience ? ['id_token'] : [],
    keyProof: 'httpsig',
    privateKey: clientKeyPem,
    finishUri: 'http://127.0.0.1:9/callback',
    finishMethod: 'redirect',
    interactionStart: ['redirect'],
    allowInsecure: true,
    ...extra,
  };
}

/** Starts every task at once, after all of them exist, and settles them all. */
export async function together<T>(n: number, task: (i: number) => Promise<T>): Promise<PromiseSettledResult<T>[]> {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const all = Array.from({ length: n }, (_, i) => gate.then(() => task(i)));
  release();
  return Promise.allSettled(all);
}
