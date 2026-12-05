import { createHmac } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, symlinkSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import * as crossPlane from '../defence/iron-dome/session-lease-cross-plane.js';

/**
 * #854 relay, fold r2 (Sol B1): the relay exception's install root is
 * captured ONCE (captureOpenClawInstallRoot, called at plugin registration)
 * and never re-resolved per proof, so a later change to the gateway's entry
 * symlink cannot move it away from the tree the gateway loaded. This file
 * owns a fresh module instance: the capture is process-lifetime state, and
 * these tests run in order (never captured → captured → rotated).
 *
 * Real files and symlinks: Linux only.
 */
const itLinux = process.platform === 'linux' ? it : it.skip;
const fns = crossPlane as unknown as Record<string, unknown>;
const prove = crossPlane.proveCrossPlaneHolder as (input: unknown) => Promise<unknown>;
const capture = (...a: unknown[]) => (fns.captureOpenClawInstallRoot as (...x: unknown[]) => unknown)(...a);
const resolve = (...a: unknown[]) => (fns.resolveOpenClawInstallRoot as (...x: unknown[]) => unknown)(...a);

const GATEWAY = 1000;
const UID = 1000;
const START = 777;
const NS = 'pid:[4026531836]';
const TNS = 'time:[4026531834]';
const A = '197aad1c-fc24-4a75-90dc-2c57712a7090';
const SK = 'agent:main:cron:a:run:1';
const SID = '52bc8d3b-2aa5-42ff-a47b-83a5ee4e528c';
const SALT = 'ab'.repeat(32);
const NODE = '/usr/bin/node';
const keyFor = (id: string) => `sc-${createHmac('sha256', SALT).update(`action-guard-session:${id}`).digest('hex').slice(0, 16)}`;
const claude = ['node', '/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js', '-p', '--session-id', A];
const ANCHOR_REL = ['dist', 'process', 'supervisor', 'service-child-group-anchor.js'];

let dir: string;
let treeA: string;
let treeB: string;
let entry: string;

function tree(name: string): string {
  const root = join(dir, name);
  mkdirSync(join(root, 'dist', 'process', 'supervisor'), { recursive: true });
  mkdirSync(join(root, 'dist', 'process', 'spawn-broker'), { recursive: true });
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'openclaw', version: '2026.12.2' }));
  writeFileSync(join(root, 'openclaw.mjs'), '');
  writeFileSync(join(root, ...ANCHOR_REL), '');
  writeFileSync(join(root, 'dist', 'process', 'spawn-broker', 'worker.js'), '');
  return root;
}

beforeAll(() => {
  if (process.platform !== 'linux') return;
  dir = realpathSync(mkdtempSync(join(tmpdir(), 'sc-oc-capture-')));
  treeA = tree('openclaw-a');
  treeB = tree('openclaw-b');
  mkdirSync(join(dir, 'bin'));
  entry = join(dir, 'bin', 'openclaw');
  symlinkSync(join(treeA, 'openclaw.mjs'), entry);
});

afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

/** gateway -> anchor (running `root`'s anchor script) -> claude; real realpaths, injected executables. */
function proveVia(root: string) {
  const table: Record<number, { ppid: number; argv: string[] }> = {
    1002: { ppid: 1001, argv: claude },
    1001: { ppid: GATEWAY, argv: [NODE, join(root, ...ANCHOR_REL)] },
  };
  return prove({
    held: { holder: keyFor(A), pid: 1002, pidNs: NS, timeNs: TNS, pidStart: START },
    host: { sessionId: SID, sessionKey: SK, agentId: 'main' },
    store: {
      getSessionEntryAsync: async () => ({ sessionId: SID, cliSessionBindings: { 'claude-cli': { sessionId: A } } }),
      listSessionEntriesAsync: async () => [{ sessionKey: SK, entry: { sessionId: SID, cliSessionBindings: { 'claude-cli': { sessionId: A } } } }],
    },
    keyFor,
    gatewayPid: GATEWAY,
    readProcess: (pid: number) => (table[pid] ? { uids: [UID, UID, UID, UID], start: START, ...table[pid] } : null),
    procView: () => ({ pidNs: NS, timeNs: TNS, procfsOwn: true }),
    platform: 'linux',
    uid: UID,
    // No openclawRoot: the proof reads only the captured root. The script
    // realpaths are the real files'; only the executables are injected.
    exeIdentity: (pid: number) => (pid === GATEWAY || pid === 1001 ? { path: NODE, dev: 1, ino: 1 } : null),
    statFile: (p: string) => (p === NODE ? { dev: 1, ino: 1 } : null),
    realpath: (p: string) => (p === NODE ? NODE : realpathSync(p)),
  });
}

describe('#854 relay — the install root is captured once', () => {
  itLinux('never captured: the exact relay is not recognised (other)', async () => {
    await expect(proveVia(treeA)).resolves.toEqual({ verdict: 'other' });
  });

  itLinux('captured, then the entry symlink rotates: the loaded tree still proves, the new tree is refused', async () => {
    expect(capture(entry)).toBe(treeA);
    await expect(proveVia(treeA)).resolves.toEqual({ verdict: 'same', holder: keyFor(A) });

    unlinkSync(entry);
    symlinkSync(join(treeB, 'openclaw.mjs'), entry);
    // A fresh resolution would now name the new tree; the captured root does not move.
    expect(resolve(entry)).toBe(treeB);
    expect(capture()).toBe(treeA);
    expect(capture(entry)).toBe(treeA);

    await expect(proveVia(treeA)).resolves.toEqual({ verdict: 'same', holder: keyFor(A) });
    await expect(proveVia(treeB)).resolves.toEqual({ verdict: 'other' });
  });
});
