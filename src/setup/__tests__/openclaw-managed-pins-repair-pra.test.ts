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
 *  - r2: the repair judges the same evidence doctor's row judges (the
 *    selected copy's managed manifest and the enabled flag, read tri-state,
 *    through the same helpers), so the two agree state by state.
 *  - Known gaps (#1075, the rolling Review debt issue): sibling defects in
 *    code this PR does not change, pinned as they are.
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

/** Every file under ~/.openclaw (path → identity + bytes, or the link target), to prove "nothing changed". */
function snapshot(): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (dir: string): void => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) out.set(p, `-> ${fs.readlinkSync(p)}`);
      else if (e.isDirectory()) walk(p);
      else {
        const st = fs.statSync(p);
        let bytes: string;
        try {
          bytes = fs.readFileSync(p).toString('base64');
        } catch {
          bytes = '(unreadable)';
        }
        out.set(p, `${st.ino}:${st.size}:${st.mtimeMs}:${st.mode}:${bytes}`);
      }
    }
  };
  walk(path.join(home, '.openclaw'));
  return out;
}

const SELECTED_SOURCE = 'the managed project of the copy OpenClaw selected';
const root = typeof process.getuid === 'function' && process.getuid() === 0;

describe('PR A r2 (gap 1): the repair\'s own pre-read is tri-state — unknown is never "not installed"', () => {
  const cases: Array<[string, (manifest: string) => void, string]> = [
    ['not strict JSON', (m) => fs.writeFileSync(m, '{ "dependencies": '), 'is not strict JSON'],
    ['a JSON array', (m) => fs.writeFileSync(m, JSON.stringify([DRIFT])), 'is not a JSON object'],
    ['JSON null', (m) => fs.writeFileSync(m, 'null'), 'is not a JSON object'],
    ['a JSON primitive', (m) => fs.writeFileSync(m, '42'), 'is not a JSON object'],
  ];
  if (!root) cases.push(['unreadable (mode 000)', (m) => fs.chmodSync(m, 0o000), 'cannot be read']);

  it.each(cases)('the selected project\'s package.json is %s — failed, "could not be checked", nothing changed', async (_name, spoil, reason) => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    spoil(manifest);
    const before = snapshot();
    try {
      // A throw is a verdict too (the pre-r2 repair threw on a JSON primitive
      // after writing its backup): record it, so the assertions below judge it.
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps)
        .catch((err: unknown) => ({ status: 'threw', message: String(err) }));

      expect(result.status).toBe('failed');
      expect(result.message).toBe(
        `The managed pins could not be checked: the package.json of ${SELECTED_SOURCE} ${reason}, so nothing was changed. ` +
        'Check it: `shieldcortex openclaw status`, then `shieldcortex doctor`.',
      );
      expect(snapshot()).toEqual(before);
      expect(fake.lookups).toBe(0);
    } finally {
      fs.chmodSync(manifest, 0o644);
    }
  });

  it('control: confirmed absence (nothing installed) is still "not installed"', async () => {
    baseConfig();

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result).toEqual({ status: 'not-installed', message: 'Realtime plugin not installed; no managed pins to reconcile.' });
  });
});

describe('PR A r2 (gap 2): an openclaw.json that cannot be read is never "clean … the plugin is enabled"', () => {
  it.each([
    ['not strict JSON (JSON5)', '{ plugins: { entries: {} } }', 'is not strict JSON (JSON5 configs are not read here)'],
    ['not a JSON object', '[]', 'is not a JSON object'],
  ])('openclaw.json is %s, pins consistent — failed, nothing changed', async (_name, text, reason) => {
    matching(CONSISTENT);
    put(path.join(home, '.openclaw', 'openclaw.json'), text);
    const before = snapshot();

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toBe(`Could not tell whether the plugin is enabled: ~/.openclaw/openclaw.json ${reason}, so nothing was changed. Check it: \`shieldcortex openclaw status\`.`);
    expect(result.message).not.toMatch(/the plugin is enabled\./);
    expect(snapshot()).toEqual(before);
  });

  it('the same with drifting pins — failed, nothing changed; doctor warns about the drift and does not offer the repair', async () => {
    matching(DRIFT);
    put(path.join(home, '.openclaw', 'openclaw.json'), '{ plugins: {} }');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.fix).toBe('Check it: `shieldcortex openclaw status`. Repair will not change anything while ~/.openclaw/openclaw.json is not strict JSON (JSON5 configs are not read here).');
    expect(result.status).toBe('failed');
    expect(snapshot()).toEqual(before);
  });

  if (!root) {
    it('openclaw.json unreadable (mode 000) — failed, nothing changed', async () => {
      matching(CONSISTENT);
      const cfg = path.join(home, '.openclaw', 'openclaw.json');
      fs.chmodSync(cfg, 0o000);
      try {
        const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
        expect(result.status).toBe('failed');
        expect(result.message).toMatch(/^Could not tell whether the plugin is enabled: ~\/\.openclaw\/openclaw\.json cannot be read, so nothing was changed/);
      } finally {
        fs.chmodSync(cfg, 0o644);
      }
    });
  }
});

describe('PR A r2 (gap 3): the repair analyses the selected copy\'s project — other copies convict only when the selection is unknown, never acquit', () => {
  it('a drifting selected project behind a clean newer leftover — not "clean": refused, nothing written in either project', async () => {
    const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    const leftover = project('drakon-systems-shieldcortex-realtime-bbb', semver.inc(SELF(), 'minor')!, CONSISTENT);
    writeIndex(selected.dir, SELF());
    baseConfig('');
    const before = snapshot();

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    // The write target is still bound to the selected copy: the disk resolver's leftover disagrees.
    expect(result.message).toMatch(/plugin folders disagree/);
    expect(result.message).toMatch(/nothing was changed/);
    expect(snapshot()).toEqual(before);
    expect([selected.root, leftover.root].flatMap((r) => fs.readdirSync(r).filter((f) => f.includes('.repair-backup-')))).toEqual([]);
  });

  it('which copy is selected is unknown and the project on disk is clean — failed "could not be checked", not clean (a clean leftover never acquits)', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), CONSISTENT);
    writeIndex(p.dir, SELF(), '0.0.1');
    baseConfig(p.dir);
    const before = snapshot();

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^The managed pins could not be checked: could not tell which copy OpenClaw selected, so nothing was changed/);
    expect(snapshot()).toEqual(before);
  });

  it('which copy is selected is unknown and the project on disk drifts — convicted, then refused by the replacement preflight, nothing changed', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    writeIndex(p.dir, SELF(), '0.0.1');
    baseConfig(p.dir);
    const before = snapshot();

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Realtime plugin left alone — could not tell which copy OpenClaw selected/);
    expect(snapshot()).toEqual(before);
  });
});

describe('PR A r2: doctor and the repair it recommends agree, state by state', () => {
  const states: Array<[string, () => void]> = [
    ['selected project drifts behind a clean newer leftover', () => {
      const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
      project('drakon-systems-shieldcortex-realtime-bbb', semver.inc(SELF(), 'minor')!, CONSISTENT);
      writeIndex(selected.dir, SELF());
      baseConfig('');
    }],
    ['unreadable selected manifest (not strict JSON)', () => { matching('{ "dependencies": '); }],
    ['non-object selected manifest (array)', () => { matching(JSON.stringify([DRIFT])); }],
    ['openclaw.json not strict JSON', () => {
      matching(CONSISTENT);
      put(path.join(home, '.openclaw', 'openclaw.json'), '{ plugins: {} }');
    }],
    ['disabled, pins consistent', () => { matching(CONSISTENT, false); }],
    ['all clean', () => { matching({ dependencies: {}, overrides: { peer: '2.0.0' } }); }],
  ];

  it.each(states)('%s', async (_name, setup) => {
    setup();
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const offered = /`shieldcortex openclaw repair`/.test(row.fix ?? '');
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    const proceeded = PROCEEDED.test(result.message);
    const unchanged = (() => {
      const after = snapshot();
      return after.size === before.size && [...before].every(([k, v]) => after.get(k) === v);
    })();

    // doctor pass <=> repair clean
    expect(row.status === 'pass').toBe(result.status === 'clean');
    // doctor offers the repair <=> the repair proceeds
    expect(offered).toBe(proceeded);
    // doctor warns without offering the repair <=> the repair fails having changed nothing
    expect(row.status === 'warn' && !offered).toBe(result.status === 'failed' && unchanged);
  });
});

describe('known gaps (#1075, the rolling Review debt issue): sibling defects in code this PR does not change, pinned as they are', () => {
  it('known gap: #1075 — "OpenClaw plugin version" reads the newest copy on disk, not the copy OpenClaw selected', async () => {
    const selected = project('drakon-systems-shieldcortex-realtime-aaa', '5.0.0', CONSISTENT);
    project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    writeIndex(selected.dir, '5.0.0');
    baseConfig('');

    const row = await checkOpenClawPluginVersion(home, SELF());

    expect(row.status).toBe('pass');
    expect(row.message).toBe(`realtime plugin v${SELF()} (current)`);
  });

  it('known gap: #1075 — a stale `shieldcortex` lib pin alone: doctor passes the pin row, the repair still rewrites and reinstalls', async () => {
    matching({ dependencies: { shieldcortex: '0.0.1' }, overrides: {} });

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('pass');
    expect(result.message).toMatch(PROCEEDED);
  });
});
