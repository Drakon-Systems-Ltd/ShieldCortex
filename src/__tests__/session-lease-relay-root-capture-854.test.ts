import { createHmac } from 'node:crypto';
import { existsSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, symlinkSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from '@jest/globals';
import * as crossPlane from '../defence/iron-dome/session-lease-cross-plane.js';

/**
 * #854 relay, fold r2 (Sol B1): the relay exception's install root is
 * captured ONCE (captureOpenClawInstallRoot, called at plugin registration)
 * and never re-resolved per proof, so a later change to the gateway's entry
 * symlink cannot move it away from the tree the gateway loaded. fold r3 (Sol
 * r2 B1): the entry's root counts only when a register() caller frame is a
 * file under that root's dist/ (resolveLoadedOpenClawInstallRoot), so an
 * entry that changed BEFORE the capture, frames from another tree, no
 * OpenClaw frame, or a sibling directory sharing the root's name as a prefix
 * all give null. This file owns a fresh module instance: the capture is
 * process-lifetime state, and the memo tests run in order (never captured ->
 * captured -> rotated).
 *
 * Real files and symlinks: Linux only.
 */
const itLinux = process.platform === 'linux' ? it : it.skip;
const fns = crossPlane as unknown as Record<string, unknown>;
const prove = crossPlane.proveCrossPlaneHolder as (input: unknown) => Promise<unknown>;
const capture = (...a: unknown[]) => (fns.captureOpenClawInstallRootFrom as (...x: unknown[]) => unknown)(...a);
const captureBarrel = (...a: unknown[]) => (fns.captureOpenClawInstallRoot as (...x: unknown[]) => unknown)(...a);
const resolveLoaded = (...a: unknown[]) => (fns.resolveLoadedOpenClawInstallRoot as (...x: unknown[]) => unknown)(...a);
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
  writeFileSync(join(root, 'dist', 'setup-registry.mjs'), '');
  return root;
}
/** A register() caller frame: OpenClaw's loader file in `root`'s dist/. */
const loaderIn = (root: string) => join(root, 'dist', 'setup-registry.mjs');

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

describe('#854 relay — the root counts only with a caller frame loaded from that tree (fold r3)', () => {
  let alias: string;
  let shieldcortexFile: string;
  beforeAll(() => {
    if (process.platform !== 'linux') return;
    alias = join(dir, 'bin', 'openclaw-alias');
    shieldcortexFile = join(dir, 'shieldcortex', 'plugins', 'openclaw', 'dist', 'index.js');
    mkdirSync(dirname(shieldcortexFile), { recursive: true });
    writeFileSync(shieldcortexFile, '');
  });
  afterEach(() => {
    if (alias && existsSync(alias)) unlinkSync(alias);
  });

  itLinux('control: the entry names tree A and a frame is under A/dist/: tree A', () => {
    symlinkSync(join(treeA, 'openclaw.mjs'), alias);
    expect(resolveLoaded([loaderIn(treeA)], alias)).toBe(treeA);
  });

  itLinux('the entry alias rotated to tree B BEFORE the capture, frames from tree A: null', () => {
    symlinkSync(join(treeA, 'openclaw.mjs'), alias);
    unlinkSync(alias);
    symlinkSync(join(treeB, 'openclaw.mjs'), alias);
    expect(resolve(alias)).toBe(treeB);
    expect(resolveLoaded([loaderIn(treeA)], alias)).toBeNull();
  });

  itLinux('frames from tree B while the entry still names tree A: null', () => {
    symlinkSync(join(treeA, 'openclaw.mjs'), alias);
    expect(resolveLoaded([loaderIn(treeB)], alias)).toBeNull();
  });

  itLinux('no OpenClaw frame — only ShieldCortex files, none at all, or no list: null', () => {
    symlinkSync(join(treeA, 'openclaw.mjs'), alias);
    expect(resolveLoaded([shieldcortexFile], alias)).toBeNull();
    expect(resolveLoaded([], alias)).toBeNull();
    expect(resolveLoaded(undefined, alias)).toBeNull();
    expect(resolveLoaded('not-a-list', alias)).toBeNull();
  });

  itLinux("a sibling directory whose name has the root as a prefix (or dist/ as a prefix): null", () => {
    symlinkSync(join(treeA, 'openclaw.mjs'), alias);
    const sibling = `${treeA}-old`;
    mkdirSync(join(sibling, 'dist'), { recursive: true });
    writeFileSync(join(sibling, 'dist', 'setup-registry.mjs'), '');
    mkdirSync(join(treeA, 'distx'), { recursive: true });
    writeFileSync(join(treeA, 'distx', 'setup-registry.mjs'), '');
    expect(resolveLoaded([join(sibling, 'dist', 'setup-registry.mjs')], alias)).toBeNull();
    expect(resolveLoaded([join(treeA, 'distx', 'setup-registry.mjs')], alias)).toBeNull();
    expect(resolveLoaded([`${treeA}/dist`], alias)).toBeNull();
  });

  itLinux('a frame path under A/dist/ that is not canonical (a symlink, or not normalised) does not count: null', () => {
    symlinkSync(join(treeA, 'openclaw.mjs'), alias);
    const link = join(treeA, 'dist', 'linked.mjs');
    symlinkSync(join(dir, 'shieldcortex', 'plugins', 'openclaw', 'dist', 'index.js'), link);
    expect(resolveLoaded([link], alias)).toBeNull();
    expect(resolveLoaded([`${treeA}/dist/../dist/setup-registry.mjs`], alias)).toBeNull();
    expect(resolveLoaded([join(treeA, 'dist', 'missing.mjs')], alias)).toBeNull();
    unlinkSync(link);
  });
});

describe('#854 relay — the install root is captured once', () => {
  itLinux('never captured: the exact relay is not recognised (other)', async () => {
    await expect(proveVia(treeA)).resolves.toEqual({ verdict: 'other' });
  });

  itLinux('captured, then the entry symlink rotates: the loaded tree still proves, the new tree is refused', async () => {
    expect(capture([loaderIn(treeA)], entry)).toBe(treeA);
    await expect(proveVia(treeA)).resolves.toEqual({ verdict: 'same', holder: keyFor(A) });

    unlinkSync(entry);
    symlinkSync(join(treeB, 'openclaw.mjs'), entry);
    // A fresh resolution would now name the new tree; the captured root does not move.
    expect(resolve(entry)).toBe(treeB);
    expect(captureBarrel([loaderIn(treeB)])).toBe(treeA);
    expect(capture([loaderIn(treeB)], entry)).toBe(treeA);

    await expect(proveVia(treeA)).resolves.toEqual({ verdict: 'same', holder: keyFor(A) });
    await expect(proveVia(treeB)).resolves.toEqual({ verdict: 'other' });
  });
});
