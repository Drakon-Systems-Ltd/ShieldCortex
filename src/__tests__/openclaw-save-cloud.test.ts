/**
 * A memory saved from OpenClaw follows the Cloud settings. A local server stands
 * in for Cloud and records every request. The first send, the retry queue and a
 * later full sync are looked at one after the other, and nothing is cleared in
 * between.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  HOLD_WORD, ROOT, holdPattern, homes, startReceiver, type Caller, type Receiver, type SaveHome, type Step,
} from './support/openclaw-save-harness.js';

const LICENCE = path.join(ROOT, 'src', '__tests__', 'support', 'openclaw-save-cloud-licence.mjs');
const REQUESTS = path.join(ROOT, 'src', '__tests__', 'support', 'openclaw-save-requests.mjs');
const TOKEN = 'zanzibar7731';
const ORDINARY = `We decided to keep the ${TOKEN} teapot on the top shelf because the lower one shakes when the door shuts.`;
const CONFIDENTIAL = `We decided to keep the ${TOKEN} prescription in the top drawer because the lower one sticks in summer.`;
const HELD = `We decided to keep the ${TOKEN} ${HOLD_WORD} in the hall because the porch is too damp for it.`;
const MEMORIES = '/v1/sync/memories';
const QUARANTINE = '/v1/quarantine/ingest';

const { make, removeAll } = homes();
let cloud: Receiver;
beforeEach(async () => { cloud = await startReceiver(); });
afterEach(async () => { await cloud.close(); removeAll(); });

function cloudHome(settings: Record<string, unknown> = {}): SaveHome {
  return make({
    cloudEnabled: true, cloudApiKey: 'sc_test_key_not_real', cloudBaseUrl: cloud.url,
    cloudSyncContentMode: 'full', ...settings,
  });
}

const save = (home: SaveHome, caller: Caller, text: string): Step[] => [
  { init: true }, holdPattern, { stub: { serverImport: LICENCE, requestsDone: true } }, home.step(caller, text),
];

/** Run code of the built package in the test home, with its database open. */
async function inPackage(home: SaveHome, code: string): Promise<void> {
  const url = (rel: string): string => JSON.stringify(pathToFileURL(path.join(ROOT, 'dist', rel)).href);
  await home.node(['--import', pathToFileURL(LICENCE).href, '--input-type=module', '-e', `
    const { initDatabase, getDatabase, closeDatabase } = await import(${url('database/init.js')});
    initDatabase(${JSON.stringify(home.file('.shieldcortex', 'memories.db'))});
    const queue = await import(${url('cloud/sync-queue.js')});
    const memories = await import(${url('cloud/memory-sync.js')});
    const quarantine = await import(${url('cloud/quarantine-sync.js')});
    const store = await import(${url('memory/store.js')});
    ${code}
    const { requestsDone } = await import(${JSON.stringify(pathToFileURL(REQUESTS).href)});
    await requestsDone(process.env.HOME);
    closeDatabase();
    process.exit(0);
  `]);
}

const retry = (home: SaveHome): Promise<void> => inPackage(home, `
  getDatabase().prepare("UPDATE sync_queue SET next_retry_at = '2020-01-01T00:00:00.000Z' WHERE status = 'pending'").run();
  await queue.processRetryQueue({ maxRows: 50 });
`);
const laterSync = (home: SaveHome): Promise<void> => inPackage(home, 'await memories.syncAllMemoriesToCloud();');

const withToken = (requests: Receiver['requests']): string[] => requests.filter((r) => r.body.includes(TOKEN)).map((r) => r.path);
const queued = (home: SaveHome): string[] => home.rows('sync_queue').map((r) => String(r.payload)).filter((p) => p.includes(TOKEN));

/** No request and no queued row has the text: at the first send, after a retry and after a full sync. */
async function expectNeverSent(home: SaveHome): Promise<void> {
  expect(withToken(cloud.requests)).toEqual([]);
  expect(queued(home)).toEqual([]);
  await retry(home);
  expect(withToken(cloud.requests)).toEqual([]);
  await laterSync(home);
  expect(withToken(cloud.requests)).toEqual([]);
  expect(queued(home)).toEqual([]);
}

(process.platform === 'win32' ? describe.skip : describe).each(['session end', 'plugin'] as const)('Cloud and a memory saved by the %s', (caller) => {
  it('an ordinary memory is sent at once, and by a later sync', async () => {
    const home = cloudHome();
    await home.run(save(home, caller, ORDINARY));
    expect(withToken(cloud.requests)).toEqual([MEMORIES]);
    const sent = JSON.parse(cloud.requests.find((r) => r.path === MEMORIES)!.body).memories;
    expect(sent).toEqual([expect.objectContaining({ project: 'openclaw', content: expect.stringContaining(TOKEN) })]);
    await laterSync(home);
    expect(withToken(cloud.requests)).toEqual([MEMORIES, MEMORIES]);
  }, 240_000);

  it('an ordinary memory waits in the queue when Cloud does not take it, and the retry sends it', async () => {
    const home = cloudHome();
    cloud.status = 503;
    await home.run(save(home, caller, ORDINARY));
    expect(withToken(cloud.requests)).toEqual([MEMORIES]);
    expect(queued(home)).toHaveLength(1);
    expect(home.rows('sync_queue').filter((r) => r.status === 'pending' && String(r.payload).includes(TOKEN))).toHaveLength(1);
    cloud.status = 200;
    await retry(home);
    expect(withToken(cloud.requests)).toEqual([MEMORIES, MEMORIES]);
  }, 240_000);

  it('nothing of a project that is filtered out', async () => {
    const home = cloudHome({ cloudSyncProjectMode: 'exclude', cloudSyncProjects: ['openclaw'] });
    await home.run(save(home, caller, ORDINARY));
    expect(home.rows('memories')).toHaveLength(1);
    await expectNeverSent(home);
  }, 240_000);

  it('nothing of a text that the scan rates as confidential', async () => {
    const home = cloudHome();
    await home.run(save(home, caller, CONFIDENTIAL));
    expect(home.rows('memories')).toEqual([expect.objectContaining({ sensitivity_level: 'CONFIDENTIAL' })]);
    await expectNeverSent(home);
  }, 240_000);

  it('no request at all when Cloud is off', async () => {
    const home = cloudHome({ cloudEnabled: false });
    await home.run(save(home, caller, ORDINARY));
    expect(home.rows('memories')).toHaveLength(1);
    expect(home.rows('sync_queue')).toEqual([]);
    await retry(home);
    expect(home.rows('sync_queue')).toEqual([]);
    await laterSync(home);
    expect(cloud.requests).toEqual([]);
  }, 240_000);

  it('new text for a stored memory that is excluded from Cloud stays here', async () => {
    const home = cloudHome({ cloudSyncProjectMode: 'exclude', cloudSyncProjects: ['openclaw'] });
    await home.run(save(home, caller, ORDINARY.replaceAll(TOKEN, 'plain')));
    // The filter only kept the first text from being sent. From here on the
    // memory itself is what is excluded.
    await inPackage(home, `
      getDatabase().prepare('UPDATE memories SET cloud_excluded = 1, project = ?').run('open');
      const { id } = getDatabase().prepare('SELECT id FROM memories').get();
      store.updateMemory(id, { content: ${JSON.stringify(ORDINARY)} }, { memoryAdmission: 'agent' });
    `);
    expect(home.rows('memories')).toEqual([expect.objectContaining({ cloud_excluded: 1, content: expect.stringContaining(TOKEN) })]);
    await expectNeverSent(home);
  }, 240_000);

  it('a held memory is sent as a quarantine item, never as a memory', async () => {
    const home = cloudHome();
    await home.run(save(home, caller, HELD));
    expect(home.rows('quarantine')).toHaveLength(1);
    expect(new Set(withToken(cloud.requests))).toEqual(new Set([QUARANTINE]));
    await laterSync(home);
    expect(withToken(cloud.requests)).not.toContain(MEMORIES);
  }, 240_000);

  it('nothing of a held memory whose project is filtered out', async () => {
    const home = cloudHome({ cloudSyncProjectMode: 'exclude', cloudSyncProjects: ['openclaw'] });
    await home.run(save(home, caller, HELD));
    expect(home.rows('quarantine')).toHaveLength(1);
    await expectNeverSent(home);
  }, 240_000);
});
