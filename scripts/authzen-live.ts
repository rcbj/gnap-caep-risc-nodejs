#!/usr/bin/env node
/**
 * Central against local for every case in the AuthZEN table.
 *
 * scripts/live_iya_sts.py --authzen provisions iya-sts and sets
 * GNAP_AUTHZEN_LIVE to a file naming the registered client's configuration
 * and each PEP's name and assertionKey. GNAP_AUTHZEN_REPORT, when set,
 * receives the summary. With GNAP_AUTHZEN_LIVE unset this exits 0 and
 * contacts nothing, so it is not part of npm test.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { GnapClient, type Continuation, type Grant } from '../packages/gnap-caep-risc-nodejs/src/client.ts';
import { type DecisionView } from '../packages/gnap-caep-risc-nodejs/src/pep.ts';
import type { AccessRequest } from '../packages/gnap-caep-risc-nodejs/src/pep.ts';
import type { Person } from '../packages/gnap-caep-risc-nodejs/src/subject.ts';

const TABLE = fileURLToPath(new URL('../packages/gnap-caep-risc-nodejs/test/authzen_cases.json', import.meta.url));

interface CaseRow {
  id: string;
  pep?: string;
  person: string;
  grant?: string;
  claims?: Record<string, unknown>;
  dropClaims?: string[];
  access: {
    action: string;
    resource: { type: string; id: string; properties?: Record<string, unknown> };
    actionProperties?: Record<string, unknown>;
    context?: Record<string, unknown>;
  };
  expect: unknown;
}

interface Table {
  supportedObligations: string[];
  peps: Record<string, { application: string }>;
  people: Record<string, { uid?: string; preferred_username?: string; sub: string; claims?: Record<string, unknown> }>;
  cases: CaseRow[];
}

interface LiveSpec {
  config: string;
  peps: Record<string, Record<string, { name: string; assertionKey: string }>>;
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b || a === null || b === null || typeof a !== 'object') return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((item, index) => same(item, b[index]));
  }
  const left = Object.keys(a as object).sort();
  const right = Object.keys(b as object).sort();
  if (left.length !== right.length || left.some((key, index) => key !== right[index])) return false;
  return left.every((key) => same((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key]));
}

function field(item: unknown, name: string): unknown {
  if (!item || typeof item !== 'object') return undefined;
  const value = (item as Record<string, unknown>)[name];
  return typeof value === 'function' ? (value as () => unknown).call(item) : value;
}

/** The host's view of a decision, as the table writes an answer. */
function answerOf(decision: DecisionView): Record<string, unknown> {
  if (decision.kind === 'permit') {
    const out: Record<string, unknown> = { decision: 'Permit' };
    const obligations = decision.obligations.map((item) => ({
      type: String(field(item, 'kind') ?? field(item, 'type') ?? ''),
      properties: field(item, 'properties') ?? {},
    }));
    if (obligations.length) out.obligations = obligations;
    const advice = decision.advice.map((item) => String(field(item, 'id') ?? ''));
    if (advice.length) out.advice = advice;
    return out;
  }
  if (decision.kind === 'deny') return { decision: 'Deny' };
  return { decision: 'Unavailable' };
}

function personOf(table: Table, row: CaseRow): Person {
  const who = table.people[row.person];
  if (!who) throw new Error(`${row.id} names no person ${row.person}`);
  const claims: Record<string, unknown> = { ...(who.claims ?? {}) };
  if (row.claims) Object.assign(claims, row.claims);
  for (const name of row.dropClaims ?? []) delete claims[name];
  const amr = claims.amr;
  return {
    sub: who.sub,
    ...(who.uid ? { uid: who.uid } : {}),
    ...(who.preferred_username ? { preferredUsername: who.preferred_username } : {}),
    iss: 'https://sts.example',
    ...(typeof claims.acr === 'string' ? { acr: claims.acr } : {}),
    ...(Array.isArray(amr) ? { amr: amr.map(String) } : {}),
    claims,
    assertionVerified: true,
  };
}

function accessOf(row: CaseRow): AccessRequest {
  return {
    action: row.access.action,
    resourceType: row.access.resource.type,
    resourceId: row.access.resource.id,
    ...(row.access.actionProperties ? { actionProperties: row.access.actionProperties } : {}),
    ...(row.access.resource.properties ? { resourceProperties: row.access.resource.properties } : {}),
    ...(row.access.context ? { context: row.access.context } : {}),
  };
}

async function revocable(client: GnapClient): Promise<Continuation> {
  const started = await client.requestGrant();
  if (!('pending' in started)) throw new Error('the grant request did not wait for interaction');
  return started.pending.continue;
}

async function ask(client: GnapClient, table: Table, row: CaseRow): Promise<{ answer: unknown; why: string }> {
  const person = personOf(table, row);
  const access = accessOf(row);
  if (!row.grant) {
    const decision = await client.decide(person, access);
    return { answer: answerOf(decision), why: decision.kind === 'permit' ? '' : decision.why };
  }
  const grant: Grant = {
    accessToken: 'unused',
    bearer: false,
    access: null,
    expiresIn: 600,
    expiresAt: Date.now() + 600_000,
    subject: person,
    grantId: row.id,
  };
  if (row.grant === 'no-subject') grant.subject = undefined;
  else if (row.grant === 'expired') grant.expiresAt = Date.now() - 1000;
  else if (row.grant === 'revoked') {
    grant.continue = await revocable(client);
    await client.revoke(grant);
  } else if (row.grant !== 'live') {
    throw new Error(`the table names an unknown grant kind ${row.grant}`);
  }
  const decision = await client.decideGrant(grant, access);
  return { answer: answerOf(decision), why: decision.kind === 'permit' ? '' : decision.why };
}

async function waitReady(client: GnapClient, what: string): Promise<void> {
  const deadline = Date.now() + 90_000;
  let last = '';
  for (;;) {
    const status = client.pepStatus() ?? {};
    const mode = String(status.mode ?? '');
    const registered = Boolean(status.registered);
    const holds = Boolean(status.holdsPolicy);
    const lastError = String(status.lastError ?? '');
    if (registered && (mode === 'central' || holds) && !lastError.includes('pull')) return;
    last = JSON.stringify({ registered, holdsPolicy: holds, mode, lastError });
    if (Date.now() >= deadline) throw new Error(`${what}: the PEP did not get ready: ${last}`);
    await sleep(200);
  }
}

async function main(): Promise<number> {
  const specFile = process.env.GNAP_AUTHZEN_LIVE;
  if (!specFile) {
    console.error('GNAP_AUTHZEN_LIVE is not set: the live differential run is scripts/live_iya_sts.py --authzen');
    return 0;
  }
  const table = JSON.parse(readFileSync(TABLE, 'utf8')) as Table;
  const spec = JSON.parse(readFileSync(specFile, 'utf8')) as LiveSpec;
  const base = JSON.parse(readFileSync(spec.config, 'utf8')) as Record<string, unknown>;
  const dir = dirname(spec.config);
  const clients = new Map<string, GnapClient>();
  try {
    for (const [name, group] of Object.entries(table.peps)) {
      for (const mode of ['central', 'local'] as const) {
        const given = spec.peps?.[name]?.[mode];
        if (!given?.name || !given.assertionKey) throw new Error(`${name} ${mode}: the live file names no PEP`);
        const doc = {
          ...base,
          pep: {
            mode,
            application: group.application,
            supportedObligations: table.supportedObligations,
            signals: false,
            pollIntervalMs: 2000,
            heartbeatIntervalMs: 60000,
            name: given.name,
            assertionKey: given.assertionKey,
          },
        };
        clients.set(`${name}\0${mode}`, GnapClient.create(GnapClient.resolve(doc, dir)));
      }
    }
    for (const [key, client] of clients) await waitReady(client, key.replace('\0', ' '));
    let equal = 0;
    let expected = 0;
    const mismatches: unknown[] = [];
    for (const row of table.cases) {
      const group = row.pep ?? 'main';
      const run = async (mode: string) => {
        const client = clients.get(`${group}\0${mode}`);
        if (!client) return { answer: { error: `no ${mode} PEP for ${group}` }, why: '' };
        try {
          return await ask(client, table, row);
        } catch (err) {
          return { answer: { error: (err as Error).message }, why: '' };
        }
      };
      const central = await run('central');
      const local = await run('local');
      if (same(central.answer, local.answer)) equal += 1;
      if (same(central.answer, row.expect) && same(local.answer, row.expect)) expected += 1;
      else {
        mismatches.push({
          case: row.id,
          central: central.answer,
          local: local.answer,
          expected: row.expect,
          centralWhy: central.why,
          localWhy: local.why,
        });
      }
    }
    const report = {
      cases: table.cases.length,
      centralEqualsLocal: equal,
      bothEqualExpected: expected,
      mismatches,
    };
    const text = `${JSON.stringify(report, null, 2)}\n`;
    process.stdout.write(text);
    if (process.env.GNAP_AUTHZEN_REPORT) writeFileSync(process.env.GNAP_AUTHZEN_REPORT, text);
    return mismatches.length === 0 ? 0 : 1;
  } finally {
    for (const client of clients.values()) {
      try {
        client.config.pep?.stop();
      } catch {
        // Stopping a PEP that did not start is not a second failure.
      }
    }
  }
}

main().then((code) => {
  process.exitCode = code;
}, (err: Error) => {
  console.error(err.message);
  process.exitCode = 1;
});
