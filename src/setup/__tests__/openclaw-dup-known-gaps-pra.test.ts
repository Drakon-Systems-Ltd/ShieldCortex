/**
 * PR A r3 (Sol S4): known gaps in the duplicate-install path, pinned as they
 * are today and tracked in #1075 (the rolling Review debt issue). PR A does
 * not change this path (src/cli/doctor.ts `checkOpenClawDuplicateInstalls`
 * and the sticky repair in src/setup/openclaw.ts `repairOpenClawPlugin`);
 * each test documents current behaviour and passes today. When #1075 fixes
 * one, its test here flips and is rewritten as a regression test.
 *
 * Isolation: HOME, OPENCLAW_HOME and os.homedir() are a temp dir (asserted);
 * `child_process` is the shared tripwire. The sticky-repair pin gives the
 * tripwire's `execSync` / `spawnSync` a recording behaviour for exactly the
 * calls that path makes (`which openclaw`, `plugins uninstall`, `plugins
 * install`) and asserts that list — nothing real is launched. The npm
 * publication check is answered through its seam.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { SpawnSyncReturns } from 'child_process';
import Database from 'better-sqlite3';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { expectNoLaunch, installLaunchTripwire, isolateHostEnv } from '../../__tests__/support/openclaw-host-isolation.js';
import { nativeIndex } from '../../__tests__/support/openclaw-index-fixture.js';

const tripwire = installLaunchTripwire();

const { repairOpenClawPlugin, __setRealtimePublishCheckForTest } = await import('../openclaw.js');
const { checkOpenClawDuplicateInstalls } = await import('../../cli/doctor.js');

const ID = 'shieldcortex-realtime';
const PKG = '@drakon-systems/shieldcortex-realtime';
const SELF = (): string => JSON.parse(
  fs.readFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), '..', '..', '..', 'package.json'), 'utf-8'),
).version;
const root = typeof process.getuid === 'function' && process.getuid() === 0;

let home: string;
let restoreEnv: () => void;
let prevExit: typeof process.exitCode;
let out: string[];

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-pra-dup-'));
  restoreEnv = isolateHostEnv(home);
  process.env.OPENCLAW_HOME = home;
  jest.spyOn(os, 'homedir').mockReturnValue(home);
  expect(os.homedir()).toBe(home);
  tripwire.reset();
  prevExit = process.exitCode;
  process.exitCode = undefined;
  out = [];
  const capture = (...a: unknown[]): void => { out.push(a.map(String).join(' ')); };
  jest.spyOn(console, 'log').mockImplementation(capture);
  jest.spyOn(console, 'warn').mockImplementation(capture);
  jest.spyOn(console, 'error').mockImplementation(capture);
  jest.spyOn(process, 'exit').mockImplementation(((code?: number) => { throw new Error(`process.exit(${code})`); }) as never);
});

afterEach(() => {
  __setRealtimePublishCheckForTest(null);
  for (const fn of Object.values(tripwire.launchers)) fn.mockReset();
  jest.restoreAllMocks();
  process.exitCode = prevExit;
  restoreEnv();
  fs.rmSync(home, { recursive: true, force: true });
});

const oc = (...rel: string[]): string => path.join(home, '.openclaw', ...rel);
const put = (file: string, text: string): void => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};
/** A discoverable copy (a duplicate candidate) under extensions/ or hooks/. */
const candidate = (subdir: 'extensions' | 'hooks'): string => {
  const dir = oc(subdir, ID);
  put(path.join(dir, 'index.js'), '');
  put(path.join(dir, 'openclaw.plugin.json'), JSON.stringify({ id: ID, version: SELF(), configSchema: {} }));
  return dir;
};
/** The canonical npm install doctor's row looks for. */
const canonical = (): void => {
  put(oc('npm', 'node_modules', '@drakon-systems', ID, 'package.json'), JSON.stringify({ name: PKG, version: SELF(), openclaw: { extensions: ['./dist/index.js'] } }));
};
/** An npm project install OpenClaw records (installs.json), pins consistent. */
const recordedNpmInstall = (): string => {
  const projectRoot = oc('npm', 'projects', 'drakon-systems-shieldcortex-realtime-abc');
  const dir = path.join(projectRoot, 'node_modules', '@drakon-systems', ID);
  put(path.join(dir, 'package.json'), JSON.stringify({ name: PKG, version: SELF(), openclaw: { extensions: ['./dist/index.js'] } }));
  // PR A r22 (Sol r20 B1): a realistic copy carries its plugin manifest, whose id names this plugin.
  put(path.join(dir, 'openclaw.plugin.json'), JSON.stringify({ id: ID, version: SELF(), configSchema: {} }));
  put(path.join(projectRoot, 'package.json'), JSON.stringify({ name: 'project', dependencies: { [PKG]: SELF() } }));
  put(oc('plugins', 'installs.json'), JSON.stringify({ installRecords: { [ID]: { source: 'npm', installPath: dir } } }));
  return dir;
};
const said = (): string => out.join('\n');
/**
 * PR A r6: OpenClaw's install index records the npm project copy too. The
 * managed-pin step (which runs before the duplicate repair) certifies only an
 * index-selected copy (envelope d); with this row it is clean and quiet, as it
 * was before r6 on the installs.json-only host, so the pins below still
 * measure only the duplicate repair.
 */
const indexRecords = (dir: string): void => {
  const dbPath = oc('state', 'openclaw.sqlite');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new Database(dbPath);
  try {
    db.prepare('CREATE TABLE config_machine_state (state_key TEXT PRIMARY KEY, value_json TEXT, updated_at_ms INTEGER)').run();
    db.prepare('INSERT INTO config_machine_state VALUES (?, ?, 1)').run('plugins.installedIndex', JSON.stringify({
      revision: 1,
      index: nativeIndex({ generatedAtMs: 1, installRecords: { [ID]: { source: 'npm', version: SELF(), installPath: dir } }, plugins: [{ pluginId: ID, enabled: true, rootDir: dir }] }),
    }));
  } finally {
    db.close();
  }
};

describe('known gaps (#1075): the duplicate-install row and the sticky repair, pinned as they are', () => {
  if (!root) {
    it('known gap: #1075 — an extensions/ dir that cannot be read is scanned as "clean"', async () => {
      canonical();
      const ext = path.dirname(candidate('extensions'));
      fs.chmodSync(ext, 0o000);
      try {
        const row = await checkOpenClawDuplicateInstalls(oc());

        // Today: a readdir error is `continue`, so an unread dir certifies clean.
        expect(row).toEqual({
          label: 'OpenClaw dup installs',
          status: 'pass',
          message: 'clean (no duplicate shieldcortex-realtime installs in extensions/ or hooks/)',
        });
      } finally {
        fs.chmodSync(ext, 0o755);
      }
      expectNoLaunch(tripwire);
    });
  }

  it('known gap: #1075 — with an openclaw.json the repair cannot read, the dup row still offers the repair, which then refuses', async () => {
    canonical();
    recordedNpmInstall();
    const ext = candidate('extensions');
    put(oc('openclaw.json'), '{ json5: true, }');
    __setRealtimePublishCheckForTest(() => ({ ok: true }));

    const row = await checkOpenClawDuplicateInstalls(oc());
    await repairOpenClawPlugin();

    // Today: the row offers `shieldcortex openclaw repair` without the
    // repair's authoritative checks…
    expect(row.status).toBe('warn');
    expect(row.fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    // …and the repair refuses on the same host, nothing deleted.
    expect(said()).toMatch(/Not repairing: could not tell whether the plugin is a linked install/);
    expect(fs.existsSync(ext)).toBe(true);
    expect(process.exitCode).toBe(1);
    expectNoLaunch(tripwire);
  });

  it('known gap: #1075 — the sticky repair warns that the config restore failed, then prints "Repair complete"', async () => {
    indexRecords(recordedNpmInstall());
    candidate('hooks');
    put(oc('openclaw.json'), JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled: true } } } }));
    __setRealtimePublishCheckForTest(() => ({ ok: true }));
    const bin = path.join(home, 'fake-bin', 'openclaw');
    put(bin, '');
    const ran: string[][] = [];
    const ok = (): SpawnSyncReturns<string> => ({ pid: 0, output: [], stdout: '', stderr: '', status: 0, signal: null });
    tripwire.launchers.execSync.mockImplementation(((cmd: string) => {
      ran.push([cmd]);
      if (cmd === 'which openclaw') return `${bin}\n`;
      throw new Error(`unexpected execSync(${cmd})`);
    }) as never);
    tripwire.launchers.spawnSync.mockImplementation(((file: string, args: string[]) => {
      ran.push([file, ...args]);
      if (file !== bin) throw new Error(`unexpected spawnSync(${file})`);
      // The reinstall leaves openclaw.json unparseable, so the restore fails.
      if (args[0] === 'plugins' && args[1] === 'install') put(oc('openclaw.json'), '{ broken');
      return ok();
    }) as never);

    await repairOpenClawPlugin();

    expect(ran.map((r) => r.slice(0, 3))).toEqual([
      ['which openclaw'],
      [bin, 'plugins', 'uninstall'],
      [bin, 'plugins', 'install'],
    ]);
    // Today: the warning, and then the success line anyway.
    expect(said()).toMatch(/Warning: could not restore config — /);
    expect(said()).toMatch(/Repair complete\. Restart the OpenClaw gateway to load the fresh plugin install\./);
    expect(process.exitCode).toBeUndefined();
  });
});
