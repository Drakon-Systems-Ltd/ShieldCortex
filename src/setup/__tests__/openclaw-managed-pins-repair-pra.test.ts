/**
 * PR A (Sol F3, F5, F6): doctor's managed-pin advice and the repair it offers.
 *
 *  - F3: doctor offers `shieldcortex openclaw repair` exactly where the
 *    repair gets past its own preflight (replacement check, then target
 *    check) for the same host state — row by row.
 *  - F5: the repair keeps the `openclaw plugins enable` result and re-reads
 *    the config afterwards; a failed enable, or a config that still disables
 *    the plugin, is never "re-enabled the plugin" / `healed`.
 *  - F6: a post-install manifest that is missing or cannot be read is "not
 *    verified", never "no residual drift" / `healed`.
 *  - Known gaps (#TBD-pra): sibling defects seen on main in code this PR does
 *    not change, pinned as they are.
 *
 * Isolation as in openclaw-managed-pins-target-260: the repair's `openclaw`
 * lookup and runner are an injected fake, `child_process` is a tripwire
 * asserted unused, HOME and os.homedir() are a temp dir (asserted).
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import semver from 'semver';
import Database from 'better-sqlite3';
import type { SpawnSyncReturns } from 'child_process';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { expectNoLaunch, installLaunchTripwire, isolateHostEnv } from '../../__tests__/support/openclaw-host-isolation.js';

const tripwire = installLaunchTripwire();

const { repairOpenClawManagedPins } = await import('../openclaw.js');
const { realtimePluginInstallArgs } = await import('../openclaw-plugin-spec.js');
const { checkOpenClawManagedPinDrift, checkOpenClawPluginVersion } = await import('../../cli/doctor.js');

const ID = 'shieldcortex-realtime';
const PKG = '@drakon-systems/shieldcortex-realtime';
const SELF = (): string => JSON.parse(
  fs.readFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), '..', '..', '..', 'package.json'), 'utf-8'),
).version;

const ok = (): SpawnSyncReturns<string> => ({ pid: 0, output: [], stdout: '', stderr: '', status: 0, signal: null });
const exit = (status: number): SpawnSyncReturns<string> => ({ ...ok(), status });

/** The recording fake every repair here gets: `bin` null = no openclaw; `onRun` decides each run's result. */
const fake = {
  bin: null as string | null,
  lookups: 0,
  runs: [] as string[][],
  onRun: (_args: string[]): SpawnSyncReturns<string> => ok(),
  deps: {
    resolveOpenClawBin: (): string | null => {
      fake.lookups += 1;
      return fake.bin;
    },
    runOpenClaw: (_bin: string, args: string[]): SpawnSyncReturns<string> => {
      fake.runs.push(args);
      return fake.onRun(args);
    },
  },
};

let home: string;
let restoreEnv: () => void;

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-pra-repair-'));
  restoreEnv = isolateHostEnv(home);
  jest.spyOn(os, 'homedir').mockReturnValue(home);
  expect(os.homedir()).toBe(home);
  tripwire.reset();
  fake.bin = null;
  fake.lookups = 0;
  fake.runs = [];
  fake.onRun = () => ok();
  jest.spyOn(console, 'log').mockImplementation(() => {});
});

afterEach(() => {
  try {
    expectNoLaunch(tripwire);
  } finally {
    jest.restoreAllMocks();
    restoreEnv();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

const put = (file: string, text: string): void => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};
const projects = (): string => path.join(home, '.openclaw', 'npm', 'projects');
const DRIFT = { dependencies: { peer: '1.0.0' }, overrides: { peer: '2.0.0' } };
const CONSISTENT = { dependencies: { peer: '2.0.0' }, overrides: { peer: '2.0.0' } };

function project(name: string, version: string, manifest: unknown = DRIFT): { root: string; dir: string } {
  const root = path.join(projects(), name);
  const dir = path.join(root, 'node_modules', '@drakon-systems', 'shieldcortex-realtime');
  put(path.join(dir, 'package.json'), JSON.stringify({ name: PKG, version, main: './dist/index.js' }));
  put(path.join(dir, 'openclaw.plugin.json'), JSON.stringify({ id: ID, version }));
  put(path.join(dir, 'dist', 'index.js'), '');
  put(path.join(root, 'package.json'), typeof manifest === 'string' ? manifest : JSON.stringify(manifest));
  return { root, dir };
}

function writeIndex(selected: string, version: string, recordVersion = version): void {
  const dbPath = path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new Database(dbPath);
  try {
    db.prepare('CREATE TABLE config_machine_state (state_key TEXT PRIMARY KEY, value_json TEXT, updated_at_ms INTEGER)').run();
    db.prepare('INSERT INTO config_machine_state VALUES (?, ?, 1)').run('plugins.installedIndex', JSON.stringify({
      revision: 1,
      index: {
        generatedAtMs: 1,
        installRecords: { [ID]: { source: 'npm', version: recordVersion, installPath: selected } },
        plugins: [{ pluginId: ID, enabled: true, rootDir: selected }],
      },
    }));
  } finally {
    db.close();
  }
}

function openclawJson(enabled: boolean, extra: Record<string, unknown> = {}): void {
  put(path.join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled } }, ...extra } }));
}

function baseConfig(installsPath?: string, enabled = true): void {
  openclawJson(enabled);
  if (installsPath !== undefined) {
    put(path.join(home, '.openclaw', 'plugins', 'installs.json'), JSON.stringify({ installRecords: { [ID]: { version: SELF(), installPath: installsPath } } }));
  }
}

/** One project, selected by the index and named by installs.json: the repair may write it. */
function matching(manifest: unknown = DRIFT, enabled = true): { root: string; dir: string } {
  const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), manifest);
  writeIndex(p.dir, SELF());
  baseConfig(p.dir, enabled);
  return p;
}

const PROCEEDED = /Manifest reconciled, but `openclaw` is not on PATH/;

describe('PR A F3: doctor offers the repair exactly where the repair gets past its preflight — row by row', () => {
  const rows: Array<[string, () => void, boolean]> = [
    ['matching: the index and installs.json name the drifting project', () => { matching(); }, true],
    ['matching, plugin disabled with consistent pins: the repair re-enables it', () => { matching(CONSISTENT, false); }, true],
    ['the selected copy is NEWER than this CLI (the replacement preflight refuses a downgrade)', () => {
      const v = semver.inc(SELF(), 'minor')!;
      const p = project('drakon-systems-shieldcortex-realtime-aaa', v);
      writeIndex(p.dir, v);
      baseConfig(p.dir);
    }, false],
    ['which copy OpenClaw selected is unknown (its record says another version than the copy)', () => {
      const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF());
      writeIndex(p.dir, SELF(), '0.0.1');
      baseConfig(p.dir);
    }, false],
    ['folders disagree: empty installs.json path, the resolver picks a newer leftover', () => {
      const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF());
      project('drakon-systems-shieldcortex-realtime-bbb', semver.inc(SELF(), 'minor')!);
      writeIndex(selected.dir, SELF());
      baseConfig('');
    }, false],
    ['the selected project\'s package.json is a link into another project', () => {
      const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF());
      const other = project('other-managed-project', SELF());
      fs.unlinkSync(path.join(selected.root, 'package.json'));
      fs.symlinkSync(path.join(other.root, 'package.json'), path.join(selected.root, 'package.json'));
      writeIndex(selected.dir, SELF());
      baseConfig(selected.dir);
    }, false],
    ['no install record names any copy (owner decision: refuse)', () => {
      project('drakon-systems-shieldcortex-realtime-aaa', SELF());
      baseConfig();
    }, false],
    ['a dangling record names the project (its build is gone, the manifest is left)', () => {
      const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF());
      fs.rmSync(path.join(p.root, 'node_modules'), { recursive: true, force: true });
      writeIndex(p.dir, SELF());
      baseConfig();
    }, true],
  ];

  it.each(rows)('%s', async (_name, setup, expected) => {
    setup();

    const row = await checkOpenClawManagedPinDrift(home);
    const offered = /`shieldcortex openclaw repair`/.test(row.fix ?? '');
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    const proceeded = PROCEEDED.test(result.message);

    expect({ offered, proceeded }).toEqual({ offered: expected, proceeded: expected });
    // Where doctor does not offer the repair, the row is a fault with advice, not silence.
    expect(['warn', 'fail']).toContain(row.status);
    if (!offered) expect(row.needsOpenClawCli === undefined || /No install record/.test(row.fix ?? '')).toBe(true);
  });

  it('the refusal names the preflight\'s reason on its own quoted line, and no command but status', async () => {
    const v = semver.inc(SELF(), 'minor')!;
    const p = project('drakon-systems-shieldcortex-realtime-aaa', v);
    writeIndex(p.dir, v);
    baseConfig(p.dir);

    const row = await checkOpenClawManagedPinDrift(home);

    expect(row.status).toBe('warn');
    expect(row.fix).toBe(
      'Check it: `shieldcortex openclaw status`. Repair will not rewrite the managed pins here: a copy on disk is newer than this CLI.\n' +
      `Repair's safety check said: "the plugin is on v${v}, newer than this CLI (v${SELF()})"`,
    );
    expect(row.fixNoteWithCommands).toBe(true);
    expect(row.needsOpenClawCli).toBeUndefined();
  });
});

describe('PR A F5: a failed enable, or a config that still disables the plugin, is never "re-enabled" / healed', () => {
  const enableArgs = ['plugins', 'enable', ID];

  it('`openclaw plugins enable` exits 1 — failed, not healed', async () => {
    matching(DRIFT, false);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => (args.join(' ') === enableArgs.join(' ') ? exit(1) : ok());

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(fake.runs).toEqual([enableArgs, realtimePluginInstallArgs(SELF())]);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(`\`openclaw plugins enable ${ID}\` failed (exit 1)`);
    expect(result.message).not.toMatch(/re-enabled/);
  });

  it('enable exits 0 but openclaw.json still disables the plugin — failed, not healed', async () => {
    matching(DRIFT, false);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/not confirmed enabled: OpenClaw config still disables the plugin/);
    expect(result.message).not.toMatch(/re-enabled/);
  });

  it('the reinstall leaves the plugin disabled although it started enabled — failed, not healed', async () => {
    matching(DRIFT, true);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => {
      if (args[1] === 'install') openclawJson(false);
      return ok();
    };

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/still disables the plugin/);
  });

  it('control: enable exits 0 and the config is enabled afterwards — healed, "re-enabled the plugin"', async () => {
    matching(DRIFT, false);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => {
      if (args.join(' ') === enableArgs.join(' ')) openclawJson(true);
      return ok();
    };

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('healed');
    expect(result.message).toMatch(/re-enabled the plugin/);
  });
});

describe('PR A F6: a post-install manifest that is missing or unreadable is "not verified", never healed', () => {
  const afterInstall = (root: string, effect: (manifest: string) => void): void => {
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => {
      if (args[1] === 'install') effect(path.join(root, 'package.json'));
      return ok();
    };
  };

  it.each([
    ['not strict JSON', (m: string) => fs.writeFileSync(m, '{ "dependencies": '), /is not strict JSON/],
    ['a JSON array', (m: string) => fs.writeFileSync(m, '[]'), /is not a JSON object/],
    ['removed', (m: string) => fs.unlinkSync(m), /could not be found/],
  ] as const)('the selected project\'s package.json is %s after the reinstall — failed', async (_name, effect, why) => {
    const p = matching();
    afterInstall(p.root, effect);

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/the managed pins could not be verified afterwards/);
    expect(result.message).toMatch(why);
    expect(result.message).not.toContain(home);
  });

  it('control: a readable, consistent post-install manifest — healed', async () => {
    const p = matching();
    afterInstall(p.root, () => {});

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('healed');
  });
});

describe('known gaps (#TBD-pra): sibling defects on main in code this PR does not change, pinned as they are', () => {
  it('known gap: #TBD-pra — the repair\'s own pre-read reports an unparseable managed manifest as "not installed"', async () => {
    matching('{ "dependencies": ', false);

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    // Doctor now says the pins could not be checked (and offers no repair).
    expect(result).toEqual({ status: 'not-installed', message: 'Realtime plugin not installed; no managed pins to reconcile.' });
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('fail');
  });

  it('known gap: #TBD-pra — the repair calls a host "clean … the plugin is enabled" when openclaw.json is not strict JSON', async () => {
    matching(CONSISTENT);
    put(path.join(home, '.openclaw', 'openclaw.json'), '{ plugins: {} }');

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('clean');
    expect(result.message).toMatch(/the plugin is enabled/);
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('warn');
  });

  it('known gap: #TBD-pra — the repair analyses the disk resolver\'s (newest) project, so a drifting selected project behind a clean leftover reads "clean"', async () => {
    const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    project('drakon-systems-shieldcortex-realtime-bbb', semver.inc(SELF(), 'minor')!, CONSISTENT);
    writeIndex(selected.dir, SELF());
    baseConfig('');

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('clean');
    // Doctor reports the selected project's drift and does not offer this repair.
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).toBe('warn');
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
  });

  it('known gap: #TBD-pra — "OpenClaw plugin version" reads the newest copy on disk, not the copy OpenClaw selected', async () => {
    const selected = project('drakon-systems-shieldcortex-realtime-aaa', '5.0.0', CONSISTENT);
    project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    writeIndex(selected.dir, '5.0.0');
    baseConfig('');

    const row = await checkOpenClawPluginVersion(home, SELF());

    expect(row.status).toBe('pass');
    expect(row.message).toBe(`realtime plugin v${SELF()} (current)`);
  });
});
