import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';

/**
 * #854 relay, fold r4 (Sol r3 B2, Opus r3 SF-1): reading register()'s
 * caller frame must never break registration. Each case runs the BUILT
 * plugin in its own node child, because a frozen Error or non-writable stack
 * property cannot be undone in-process. In every case register() returns
 * normally and attaches its hooks; when the stack properties cannot be set
 * and restored safely, the capture gets no frames (the relay alone stays
 * unrecognised).
 */
const PLUGIN_DIST = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js');

let dir: string;
let driver: string;

beforeAll(() => {
  // V8 reports the main module's real path (Node realpaths it), so the
  // fixture root is canonical from the start: on macOS os.tmpdir() is under
  // /var, a symlink to /private/var.
  dir = realpathSync(mkdtempSync(join(tmpdir(), 'sc-oc-frozen-')));
  mkdirSync(join(dir, 'home'));
  driver = join(dir, 'driver.mjs');
  writeFileSync(driver, `
const mode = process.argv[2];
const mod = await import(${JSON.stringify(pathToFileURL(PLUGIN_DIST).href)});
const seen = [];
mod.__setDefenceModuleForTest({ captureOpenClawInstallRoot: (frames) => { seen.push(frames); return null; } });
let hooks = 0;
const api = {
  id: 'shieldcortex-realtime', name: 'x',
  logger: { info() {}, warn() {}, error() {}, debug() {} },
  on() { hooks += 1; }, registerCommand() {},
  runtime: { config: { current: () => ({}) } },
};
if (mode === 'freeze') Object.freeze(Error);
if (mode === 'accessor') {
  Object.defineProperty(Error, 'prepareStackTrace', {
    configurable: true,
    // Two entries: if its output were taken, the second would pass as a caller.
    get() { return () => ['/srv/elsewhere/own.mjs', '/opt/oc/lib/node_modules/openclaw/dist/ambient.mjs']; },
    set() {},
  });
}
if (mode === 'readonly-limit') Object.defineProperty(Error, 'stackTraceLimit', { writable: false });
let threw = null;
function callRegister() { mod.default.register(api); }
try { callRegister(); } catch (err) { threw = String(err && err.message || err); }
process.stdout.write(JSON.stringify({ threw, hooks, captures: seen.length, frames: seen[0] ?? null }));
process.exit(0);
`);
});

afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function run(mode: string, nodeFlags: string[] = []) {
  const child = spawnSync(process.execPath, [...nodeFlags, driver, mode], {
    encoding: 'utf8', timeout: 30000, killSignal: 'SIGKILL',
    // USERPROFILE too: os.homedir() reads it on Windows instead of HOME.
    env: { ...process.env, HOME: join(dir, 'home'), USERPROFILE: join(dir, 'home'), NODE_OPTIONS: '' },
  });
  expect(child.signal).toBeNull();
  expect(child.status).toBe(0);
  return JSON.parse(child.stdout) as { threw: string | null; hooks: number; captures: number; frames: string[] | null };
}

describe('#854 relay — frame collection never breaks registration (child processes)', () => {
  it('control: register() captures the driver as its immediate caller', () => {
    const r = run('control');
    expect(r.threw).toBeNull();
    expect(r.hooks).toBeGreaterThan(0);
    expect(r.captures).toBe(1);
    expect(r.frames).toEqual([driver]);
  });

  it('Object.freeze(Error): register() does not throw, the plugin registers, the capture gets no frames', () => {
    const r = run('freeze');
    expect(r.threw).toBeNull();
    expect(r.hooks).toBeGreaterThan(0);
    expect(r.captures).toBe(1);
    expect(r.frames).toEqual([]);
  });

  it('node --frozen-intrinsics: register() does not throw, the plugin registers, the capture gets no frames', () => {
    const r = run('control', ['--frozen-intrinsics', '--no-warnings']);
    expect(r.threw).toBeNull();
    expect(r.hooks).toBeGreaterThan(0);
    expect(r.captures).toBe(1);
    expect(r.frames).toEqual([]);
  });

  it('a prepareStackTrace accessor that ignores assignment and returns a formatter of its own: no frames, register() continues', () => {
    const r = run('accessor');
    expect(r.threw).toBeNull();
    expect(r.hooks).toBeGreaterThan(0);
    expect(r.frames).toEqual([]);
  });

  it('a read-only stackTraceLimit: no frames, register() continues', () => {
    const r = run('readonly-limit');
    expect(r.threw).toBeNull();
    expect(r.hooks).toBeGreaterThan(0);
    expect(r.frames).toEqual([]);
  });
});
