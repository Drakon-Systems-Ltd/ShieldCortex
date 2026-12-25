/**
 * Shared set-up for the quarantine sync suites: the real store, scan, routes and
 * retry queue on a real database file, with a stand-in `fetch` that records
 * every request.
 */
import { expect, jest } from '@jest/globals';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import type { CloudSyncControls } from '../config.js';
import type { MemoryInput } from '../../memory/types.js';
import type { DefenceSource } from '../../defence/types.js';

const actualGate = await import('../../license/gate.js');
jest.unstable_mockModule('../../license/gate.js', () => ({
  ...actualGate,
  isFeatureEnabled: () => true,
}));

// The store loads its cloud modules through createRequire, which Jest cannot do
// for ES modules. Hand it the same real modules, imported below.
const cloudModules = new Map<string, unknown>();
const actualModule = await import('node:module');
jest.unstable_mockModule('node:module', () => ({
  ...actualModule,
  createRequire: (from: string | URL) => {
    const real = actualModule.createRequire(from);
    return Object.assign((id: string) => cloudModules.get(id) ?? real(id), { resolve: real.resolve });
  },
}));

export const init = await import('../../database/init.js');
export const config = await import('../config.js');
export const queue = await import('../sync-queue.js');
cloudModules.set('../cloud/memory-sync.js', await import('../memory-sync.js'));
cloudModules.set('../cloud/graph-sync.js', await import('../graph-sync.js'));
export const gate = await import('../quarantine-sync.js');
export const store = await import('../../memory/store.js');
export const lifecycle = await import('../../memory/lifecycle.js');
export const pipeline = await import('../../defence/pipeline.js');

export const QUARANTINE_PATH = '/v1/quarantine/ingest';
export const AUDIT_PATH = '/v1/audit/ingest';

/** A text is held by the scan when it matches this pattern; the name is in the reason. */
export const HOLD_PATTERN = 'quayside[\\s\\S]*lanternlight|gangplank';

export interface SentRequest {
  path: string;
  body: string;
}

export type CloudAnswer = 200 | 503 | 'reject';

export const sent: SentRequest[] = [];
let answer: CloudAnswer = 200;
let dir = '';
const realFetch = globalThis.fetch;
const realConfigDir = process.env.SHIELDCORTEX_CONFIG_DIR;

export function setAnswer(next: CloudAnswer): void {
  answer = next;
}

export function recordRequests(): void {
  globalThis.fetch = (async (url: unknown, request?: { body?: unknown }) => {
    sent.push({ path: new URL(String(url)).pathname, body: String(request?.body ?? '') });
    if (answer === 'reject') throw new Error('no connection');
    return { ok: answer === 200, status: answer, json: async () => ({}), text: async () => '' };
  }) as unknown as typeof fetch;
}

export function databasePath(): string {
  return join(dir, 'memories.db');
}

export function openCloudDatabase(controls: Partial<CloudSyncControls> = {}): void {
  dir = mkdtempSync(join(tmpdir(), 'sc-quarantine-cloud-'));
  process.env.SHIELDCORTEX_CONFIG_DIR = dir;
  jest.spyOn(console, 'error').mockImplementation(() => {});
  jest.spyOn(console, 'warn').mockImplementation(() => {});
  init.closeDatabase();
  init.initDatabase(databasePath());
  config.clearCloudConfigCache();
  config.setCloudConfig({
    cloudEnabled: true,
    cloudApiKey: 'sc_test_key_not_real',
    cloudBaseUrl: 'https://cloud.example.invalid',
  });
  setControls({ projectMode: 'exclude', projects: ['hidden'], contentMode: 'full', excludeSensitive: true, ...controls });
  init.getDatabase().prepare(
    "INSERT INTO custom_patterns (name, category, severity, regex, description) VALUES ('test hold', 'custom', 'medium', ?, '')",
  ).run(HOLD_PATTERN);
  sent.length = 0;
  answer = 200;
  recordRequests();
}

export function closeCloudDatabase(): void {
  init.closeDatabase();
  globalThis.fetch = realFetch;
  if (realConfigDir === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
  else process.env.SHIELDCORTEX_CONFIG_DIR = realConfigDir;
  config.clearCloudConfigCache();
  rmSync(dir, { recursive: true, force: true });
  jest.restoreAllMocks();
}

export function setControls(controls: Partial<CloudSyncControls>): void {
  config.setCloudSyncControls(controls);
}

/** Let the fire-and-forget requests, and what they queue, finish. */
export async function settle(): Promise<void> {
  for (let i = 0; i < 12; i++) await new Promise((resolve) => setImmediate(resolve));
}

/** Forget what was sent and queued so far. */
export async function startRecording(): Promise<void> {
  await settle();
  init.getDatabase().prepare('DELETE FROM sync_queue').run();
  sent.length = 0;
}

export function requests(path: string): SentRequest[] {
  return sent.filter((request) => request.path === path);
}

export function quarantineBodies(): Array<Record<string, unknown>> {
  return requests(QUARANTINE_PATH).map((request) => JSON.parse(request.body) as Record<string, unknown>);
}

export function queuedPayloads(): string[] {
  return (init.getDatabase().prepare('SELECT payload FROM sync_queue ORDER BY id').all() as Array<{ payload: string }>)
    .map((row) => row.payload);
}

export function queuedKinds(): string[] {
  return queuedPayloads().map((payload) => String((JSON.parse(payload) as { kind?: unknown }).kind ?? 'audit'));
}

/** Make every waiting row due, and run the real retry. */
export async function retryQueue(): Promise<Awaited<ReturnType<typeof queue.processRetryQueue>>> {
  init.getDatabase().prepare("UPDATE sync_queue SET next_retry_at = '2020-01-01T00:00:00.000Z' WHERE status = 'pending'").run();
  const result = await queue.processRetryQueue({ maxRows: 50 });
  await settle();
  return result;
}

/** No request and no queued row holds one of the words, in any letter case. */
export function expectNoWord(words: string[], texts: string[] = [...sent.map((request) => request.body), ...queuedPayloads()]): void {
  const everything = texts.join('\n').toLowerCase();
  expect(words.filter((word) => everything.includes(word.toLowerCase()))).toEqual([]);
}

export function rowsOf(table: 'memories' | 'quarantine'): Array<Record<string, unknown>> {
  return init.getDatabase().prepare(`SELECT * FROM ${table} ORDER BY id`).all() as Array<Record<string, unknown>>;
}

let sources = 0;
/** A trusted source of its own, so that no write meets the write-rate limit. */
export function freshSource(): DefenceSource {
  return { type: 'user', identifier: `suite-${++sources}` };
}

export function add(input: Partial<MemoryInput> & { title: string; content: string }, source: DefenceSource = freshSource()): number {
  return store.addMemory(
    { project: 'open', category: 'note', type: 'long_term', ...input },
    undefined,
    source,
    { sourceAttested: true },
  ).id;
}

/** Add a memory that must be refused by the scan or held for approval. */
export function addHeld(input: Partial<MemoryInput> & { title: string; content: string }, source: DefenceSource = freshSource()): void {
  expect(() => add(input, source)).toThrow(store.MemoryBlockedError);
}
