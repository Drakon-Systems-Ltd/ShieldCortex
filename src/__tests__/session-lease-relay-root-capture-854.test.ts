import { spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { existsSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, symlinkSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve as resolvePath } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, afterEach, beforeAll, describe, expect, it } from '@jest/globals';
import * as crossPlane from '../defence/iron-dome/session-lease-cross-plane.js';

/**
 * #854 relay, fold r2 (Sol B1): the relay exception's install root is
 * captured ONCE (captureOpenClawInstallRoot, called at plugin registration)
 * and never re-resolved per proof, so a later change to the gateway's entry
 * symlink cannot move it away from the captured tree. fold r3 (Sol
 * r2 B1): the entry's root counts only when a register() caller frame is a
 * file under that root's dist/ (resolveLoadedOpenClawInstallRoot), so an
 * entry that changed BEFORE the capture, frames from another tree, no
 * OpenClaw frame, or a sibling directory sharing the root's name as a prefix
 * all give null. fold r4 (Sol r3 B1, Opus r3 NIT-1): only the IMMEDIATE
 * host caller (`frames[0]`) counts, and it must be canonical, directly in
 * `<root>/dist/` (not a subdirectory) and its own nearest manifest must be
 * `<root>`'s — so a package nested under dist/ (with a genuine on-disk ESM
 * frame, run in a child), a deeper matching frame behind a foreign caller,
 * a caller in dist/sub/, or a `<root>/dist/package.json` all give null.
 * This file owns a fresh module instance: the capture is process-lifetime
 * state, and the memo tests run in order (never captured -> captured ->
 * rotated).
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

describe('#854 relay — the root counts only with a caller frame in that tree\'s dist/ (fold r3)', () => {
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

const REPO = resolvePath(dirname(fileURLToPath(import.meta.url)), '..', '..');
const PLUGIN_DIST_URL = pathToFileURL(join(REPO, 'plugins', 'openclaw', 'dist', 'index.js')).href;
const CROSS_PLANE_DIST_URL = pathToFileURL(join(REPO, 'dist', 'defence', 'iron-dome', 'session-lease-cross-plane.js')).href;

describe('#854 relay — only the immediate caller, directly in <root>/dist/ of that package, counts (fold r4)', () => {
  let alias: string;
  beforeAll(() => {
    if (process.platform !== 'linux') return;
    alias = join(dir, 'bin', 'openclaw-alias-r4');
  });
  afterEach(() => {
    if (alias && existsSync(alias)) unlinkSync(alias);
  });

  itLinux('control: the immediate caller is in A/dist/ and later frames are ignored: tree A', () => {
    symlinkSync(join(treeA, 'openclaw.mjs'), alias);
    expect(resolveLoaded([loaderIn(treeA), loaderIn(treeB)], alias)).toBe(treeA);
  });

  itLinux('the immediate caller is in another tree while a deeper frame matches the root: null', () => {
    symlinkSync(join(treeA, 'openclaw.mjs'), alias);
    expect(resolveLoaded([loaderIn(treeB), loaderIn(treeA)], alias)).toBeNull();
  });

  itLinux('the immediate caller is in <root>/dist/sub/: null', () => {
    symlinkSync(join(treeA, 'openclaw.mjs'), alias);
    mkdirSync(join(treeA, 'dist', 'sub'), { recursive: true });
    writeFileSync(join(treeA, 'dist', 'sub', 'caller.mjs'), '');
    expect(resolveLoaded([join(treeA, 'dist', 'sub', 'caller.mjs')], alias)).toBeNull();
  });

  itLinux("a <root>/dist/package.json (the caller's nearest manifest is not the root's): null", () => {
    for (const [name, pkg] of [['openclaw-c', { name: 'openclaw' }], ['openclaw-d', { name: 'not-openclaw' }]] as const) {
      const root = tree(name);
      writeFileSync(join(root, 'dist', 'package.json'), JSON.stringify(pkg));
      const entryLink = join(dir, 'bin', `${name}-entry`);
      symlinkSync(join(root, 'openclaw.mjs'), entryLink);
      expect(resolve(entryLink)).toBe(root);
      expect(resolveLoaded([loaderIn(root)], entryLink)).toBeNull();
      unlinkSync(entryLink);
    }
  });

  itLinux('an OpenClaw package nested under the entry root\'s dist/, frames from the nested package only: null', () => {
    const outer = tree('openclaw-outer');
    const nested = join(outer, 'dist', 'vendor', 'oc');
    mkdirSync(join(nested, 'dist'), { recursive: true });
    writeFileSync(join(nested, 'package.json'), JSON.stringify({ name: 'openclaw' }));
    writeFileSync(join(nested, 'dist', 'loader.mjs'), '');
    expect(resolveLoaded([join(nested, 'dist', 'loader.mjs')], join(outer, 'openclaw.mjs'))).toBeNull();
    // The nested package is a root of its own when it is the entry's.
    writeFileSync(join(nested, 'openclaw.mjs'), '');
    expect(resolveLoaded([join(nested, 'dist', 'loader.mjs')], join(nested, 'openclaw.mjs'))).toBe(nested);
  });

  /**
   * A genuine on-disk ESM module calls the BUILT plugin's register() in a
   * child; the built defence capture receives the plugin's own frame
   * collection (real V8 file names). `rotateTo`, when set, re-points the
   * launch alias before register() runs (the entry changed before capture).
   */
  function runRegistration(started: string, rotateTo?: string) {
    const launch = join(dirname(dirname(started)), `launch-${Math.random().toString(36).slice(2)}.mjs`);
    writeFileSync(started, `
import fs from 'node:fs';
const plugin = await import(${JSON.stringify(PLUGIN_DIST_URL)});
const cross = await import(${JSON.stringify(CROSS_PLANE_DIST_URL)});
const seen = [];
plugin.__setDefenceModuleForTest({ captureOpenClawInstallRoot: (frames) => { seen.push(frames); return cross.captureOpenClawInstallRoot(frames); } });
const rotateTo = ${JSON.stringify(rotateTo ?? null)};
if (rotateTo) { fs.symlinkSync(rotateTo, process.argv[1] + '.next'); fs.renameSync(process.argv[1] + '.next', process.argv[1]); }
const api = { id: 'shieldcortex-realtime', name: 'x', logger: { info() {}, warn() {}, error() {}, debug() {} }, on() {}, registerCommand() {}, runtime: { config: { current: () => ({}) } } };
function runPluginRegistration() { plugin.default.register(api); }
runPluginRegistration();
process.stdout.write(JSON.stringify({ frames: seen[0] ?? null, captured: cross.captureOpenClawInstallRoot([]) }));
process.exit(0);
`);
    symlinkSync(started, launch);
    const home = mkdtempSync(join(dir, 'home-'));
    const child = spawnSync(process.execPath, [launch], {
      encoding: 'utf8', timeout: 30000, killSignal: 'SIGKILL', env: { ...process.env, HOME: home, NODE_OPTIONS: '' },
    });
    expect(child.signal).toBeNull();
    expect(child.status).toBe(0);
    return JSON.parse(child.stdout) as { frames: string[] | null; captured: string | null };
  }

  itLinux('genuine loaded frame, control: register() called from a module directly in <root>/dist/: that root is captured', () => {
    const root = tree('openclaw-genuine');
    const started = join(root, 'dist', 'registration.mjs');
    const r = runRegistration(started);
    expect(r.captured).toBe(root);
    expect(r.frames).toEqual([started]);
  });

  itLinux('genuine loaded frame from a package nested under the entry root\'s dist/, entry rotated to the outer root before capture: null', () => {
    const outer = tree('openclaw-nest-outer');
    const nested = join(outer, 'dist', 'nested-package');
    mkdirSync(join(nested, 'dist'), { recursive: true });
    writeFileSync(join(nested, 'package.json'), JSON.stringify({ name: 'openclaw' }));
    const started = join(nested, 'dist', 'registration.mjs');
    const r = runRegistration(started, join(outer, 'openclaw.mjs'));
    expect(r.captured).toBeNull();
    expect(resolve(started)).toBe(nested);
    expect(r.frames).toEqual([started]);
  });
});

describe('#854 relay — the install root is captured once', () => {
  itLinux('never captured: the exact relay is not recognised (other)', async () => {
    await expect(proveVia(treeA)).resolves.toEqual({ verdict: 'other' });
  });

  itLinux('captured, then the entry symlink rotates: the captured tree still proves, the new tree is refused', async () => {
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
