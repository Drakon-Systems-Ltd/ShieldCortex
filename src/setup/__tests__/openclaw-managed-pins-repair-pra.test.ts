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
    // r3: names what is missing (was "could not be found").
    ['removed', (m: string) => fs.unlinkSync(m), /the managed project holding the copy OpenClaw selected has no package\.json/],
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
    // r4 (Sol SHOULD-FIX 1): no advice to rewrite it. r5 (Sol SF3): a parse
    // failure is "could not parse" (JSON5 OR a syntax error, never claimed to
    // be valid JSON5), and what was not verified is the plugin POLICY.
    ['not strict JSON (JSON5)', '{ plugins: { entries: {} } }', '~/.openclaw/openclaw.json could not be parsed as strict JSON (it may use JSON5 syntax, which OpenClaw also reads, or it may have a syntax error), so the plugin policy was not verified'],
    ['not strict JSON (a syntax error)', '{"plugins": {', '~/.openclaw/openclaw.json could not be parsed as strict JSON (it may use JSON5 syntax, which OpenClaw also reads, or it may have a syntax error), so the plugin policy was not verified'],
    ['not a JSON object', '[]', '~/.openclaw/openclaw.json is not a JSON object, so the plugin policy was not verified'],
  ])('openclaw.json is %s, pins consistent — failed, nothing changed', async (_name, text, reason) => {
    matching(CONSISTENT);
    put(path.join(home, '.openclaw', 'openclaw.json'), text);
    const before = snapshot();

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toBe(`Could not tell whether the plugin is enabled, so nothing was changed: ${reason}. Check it: \`shieldcortex openclaw status\`.`);
    expect(result.message).not.toMatch(/the plugin is enabled\.|rewrit|flatten/i);
    expect(snapshot()).toEqual(before);
  });

  it('the same with drifting pins — failed, nothing changed; doctor warns about the drift and does not offer the repair', async () => {
    matching(DRIFT);
    put(path.join(home, '.openclaw', 'openclaw.json'), '{ plugins: {} }');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.fix).toBe('Check it: `shieldcortex openclaw status`. Repair\'s managed-pin step will not change anything while the plugin policy is not read: ~/.openclaw/openclaw.json could not be parsed as strict JSON (it may use JSON5 syntax, which OpenClaw also reads, or it may have a syntax error), so the plugin policy was not verified.');
    expect(`${row.message}\n${row.fix}`).not.toMatch(/rewrit|flatten/i);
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
        expect(result.message).toMatch(/^Could not tell whether the plugin is enabled, so nothing was changed: ~\/\.openclaw\/openclaw\.json cannot be read, so the plugin policy was not verified\./);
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

describe('PR A r2/r3: doctor and the repair it recommends agree, state by state — each against its own expected verdict', () => {
  /**
   * r3 (Sol S1): each row states the verdict it expects from BOTH production
   * paths (doctor's status and whether it offers the repair; the repair's
   * status, `proceeded` when it got past every preflight, and whether the
   * host is unchanged). Two results that are wrong together no longer agree
   * their way to a pass.
   */
  type Verdict = { doctor: string; offered: boolean; repair: string; unchanged: boolean };
  const states: Array<[string, () => void, Verdict]> = [
    ['selected project drifts behind a clean newer leftover', () => {
      const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
      project('drakon-systems-shieldcortex-realtime-bbb', semver.inc(SELF(), 'minor')!, CONSISTENT);
      writeIndex(selected.dir, SELF());
      baseConfig('');
    }, { doctor: 'warn', offered: false, repair: 'failed', unchanged: true }],
    ['unreadable selected manifest (not strict JSON)', () => { matching('{ "dependencies": '); },
      { doctor: 'warn', offered: false, repair: 'failed', unchanged: true }],
    ['non-object selected manifest (array)', () => { matching(JSON.stringify([DRIFT])); },
      { doctor: 'warn', offered: false, repair: 'failed', unchanged: true }],
    ['openclaw.json not strict JSON', () => {
      matching(CONSISTENT);
      put(path.join(home, '.openclaw', 'openclaw.json'), '{ plugins: {} }');
    }, { doctor: 'warn', offered: false, repair: 'failed', unchanged: true }],
    // The repair proceeds to its re-enable (and stops at "openclaw is not on
    // PATH" here, after reconciling the manifest).
    ['disabled, pins consistent', () => { matching(CONSISTENT, false); },
      { doctor: 'fail', offered: true, repair: 'proceeded', unchanged: false }],
    ['all clean', () => { matching({ dependencies: {}, overrides: { peer: '2.0.0' } }); },
      { doctor: 'pass', offered: false, repair: 'clean', unchanged: true }],
    // r3 (Opus NIT-2): "fail without an offer" ⇔ the repair fails, nothing changed.
    ['disabled, selected manifest unreadable', () => { matching('{ "dependencies": ', false); },
      { doctor: 'fail', offered: false, repair: 'failed', unchanged: true }],
    // r3 (Opus SHOULD-FIX-1): confirmed nothing installed is the info skip, whatever the config says.
    ['disabled in config, nothing installed (confirmed absent)', () => { openclawJson(false); },
      { doctor: 'info', offered: false, repair: 'not-installed', unchanged: true }],
  ];

  it.each(states)('%s', async (_name, setup, expected) => {
    setup();
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    const after = snapshot();
    const actual: Verdict = {
      doctor: row.status,
      offered: /`shieldcortex openclaw repair`/.test(row.fix ?? ''),
      repair: PROCEEDED.test(result.message) ? 'proceeded' : result.status,
      unchanged: after.size === before.size && [...before].every(([k, v]) => after.get(k) === v),
    };

    expect(actual).toEqual(expected);
  });
});

describe('PR A r3 (Sol B1): "re-enabled" / healed needs POSITIVE evidence after the reinstall; a policy disable is never overridden', () => {
  const install = (effect: () => void): void => {
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => {
      if (args[1] === 'enable') openclawJson(true);
      if (args[1] === 'install') effect();
      return ok();
    };
  };
  const cfg = (): string => path.join(home, '.openclaw', 'openclaw.json');

  it.each([
    ['openclaw.json removed', () => fs.unlinkSync(cfg()), /~\/\.openclaw\/openclaw\.json is missing, so nothing registers the plugin/],
    ['openclaw.json replaced by {}', () => put(cfg(), '{}'), /OpenClaw config has no entry for the plugin/],
    ['the plugin\'s entry removed', () => put(cfg(), JSON.stringify({ plugins: { entries: {} } })), /OpenClaw config has no entry for the plugin/],
    ['an entry with no flag, not allow-listed', () => put(cfg(), JSON.stringify({ plugins: { entries: { [ID]: {} } } })), /neither enables nor allow-lists the plugin/],
    ['plugins.enabled: false', () => openclawJson(true, { enabled: false }), /OpenClaw's plugin policy excludes it \(plugins\.enabled is false, so no plugin loads\), which repair does not override/],
    ['plugins.deny names it', () => openclawJson(true, { deny: [ID] }), /OpenClaw's plugin policy excludes it \(plugins\.deny names it\), which repair does not override/],
    // r4 (Opus NIT-1): OpenClaw matches policy ids trimmed and lowercased.
    ['plugins.deny names it in upper case', () => openclawJson(true, { deny: [` ${ID.toUpperCase()} `] }), /OpenClaw's plugin policy excludes it \(plugins\.deny names it\)/],
    ['plugins.allow does not name it', () => openclawJson(true, { allow: ['other-plugin'] }), /OpenClaw's plugin policy excludes it \(plugins\.allow does not name it\)/],
  ] as const)('post-install: %s — failed, never "re-enabled"', async (_name, effect, why) => {
    matching(DRIFT, false);
    install(effect);

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/but it is not confirmed enabled: /);
    expect(result.message).toMatch(why);
    expect(result.message).not.toMatch(/re-enabled/);
  });

  // r4: `$include` under plugins makes the SELECTION unknown too (Sol
  // BLOCKER 3), so the post-install check stops at the version (was: the
  // enablement reason).
  it('post-install: $include indirection — failed, never "re-enabled" (which copy is selected is unknown)', async () => {
    matching(DRIFT, false);
    install(() => put(cfg(), JSON.stringify({ plugins: { $include: './plugins.json' } })));

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but could not tell which copy OpenClaw selected — ~\/\.openclaw\/openclaw\.json uses `\$include` where this plugin's policy or load paths are set, and this check does not resolve includes, so the plugin policy was not verified/);
    expect(result.message).not.toMatch(/re-enabled/);
  });

  it('post-install, a plugin that started enabled: openclaw.json removed by the reinstall — failed, not healed', async () => {
    matching(DRIFT, true);
    install(() => fs.unlinkSync(cfg()));

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/is missing, so nothing registers the plugin/);
  });

  // r4 (Opus SHOULD-FIX-1): was `fail`; a policy exclusion is the operator's
  // deliberate choice, so `warn` (exit 0), still with no repair offer.
  // r4 (Opus BLOCKER-1, Sol BLOCKER 2): an allow list without the plugin is
  // the same exclusion, and ids are matched as OpenClaw does.
  it.each([
    ['plugins.enabled: false', { enabled: false }, 'plugins.enabled is false, so no plugin loads'],
    ['plugins.deny names it', { deny: [ID] }, 'plugins.deny names it'],
    ['plugins.deny names it, upper case and padded', { deny: [`  ${ID.toUpperCase()} `] }, 'plugins.deny names it'],
    ['plugins.allow does not name it', { allow: ['other-plugin'] }, 'plugins.allow does not name it'],
  ] as const)('pre-repair policy exclusion (%s), pins drift: doctor warns without offering the repair; the repair refuses before any write or launch', async (_name, extra, text) => {
    matching(DRIFT, true);
    openclawJson(true, extra);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toContain(`realtime plugin is excluded by OpenClaw's plugin policy (${text})`);
    expect(row.fix).toBe('Check it: `shieldcortex openclaw status`. Repair does not override OpenClaw\'s plugin policy; change ~/.openclaw/openclaw.json if the plugin should load.');
    expect(row.needsOpenClawCli).toBeUndefined();
    expect(result.status).toBe('failed');
    expect(result.message).toBe(`OpenClaw's plugin policy excludes the plugin (${text}); repair does not override that, so nothing was changed. Change ~/.openclaw/openclaw.json if the plugin should load, then run \`shieldcortex doctor\`.`);
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
  });

  // PR A r5 (Sol B1 = Opus BLOCKER-1): the same exclusions with the entry's
  // own `enabled: false` (an EOVERRIDE auto-disable on an allow-list host, or
  // an operator using both levers). Exclusion dominates the entry flag: no
  // offer, no write, no launch — the entry flag never routes the host into
  // the re-enable path, whose install would rewrite the allow list.
  it.each([
    ['plugins.allow does not name it', { allow: ['other-plugin'] }, 'plugins.allow does not name it'],
    ['plugins.allow does not name it (padded ids)', { allow: [' Other-Plugin '] }, 'plugins.allow does not name it'],
    ['plugins.deny names it', { deny: [ID] }, 'plugins.deny names it'],
    ['plugins.enabled: false', { enabled: false }, 'plugins.enabled is false, so no plugin loads'],
  ] as const)('pre-repair policy exclusion (%s) AND the entry enabled:false, pins drift: no offer, failed, nothing launched or written', async (_name, extra, text) => {
    matching(DRIFT, false);
    openclawJson(false, extra);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toContain(`realtime plugin is excluded by OpenClaw's plugin policy (${text})`);
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(row.needsOpenClawCli).toBeUndefined();
    expect(result).toEqual({
      status: 'failed',
      message: `OpenClaw's plugin policy excludes the plugin (${text}); repair does not override that, so nothing was changed. Change ~/.openclaw/openclaw.json if the plugin should load, then run \`shieldcortex doctor\`.`,
    });
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
  });

  // PR A r5: Opus r3's probe shape. The fake runner applies OpenClaw
  // 2026.12.2's two config edits: `plugins install` adds the id to a
  // non-empty allow list and removes it from deny before it looks at the
  // entry flag (management-install-*.mjs, plugins-allowlist-*.mjs), and
  // `plugins enable` refuses while the allow list blocks the plugin and
  // otherwise sets the entry true (enable-*.mjs). The repair is run twice,
  // as an operator following its advice would: neither run launches either
  // child, rewrites anything, or says `healed`.
  it.each([
    ['drift', DRIFT],
    ['consistent', CONSISTENT],
  ] as const)('Opus probe: allow ["other-plugin"] + entry enabled:false, pins %s, a runner applying the dist\'s edits — never healed, never `plugins enable` or install', async (_name, manifest) => {
    matching(manifest, false);
    put(cfg(), JSON.stringify({ plugins: { allow: ['other-plugin'], entries: { [ID]: { enabled: false } } } }));
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => {
      const c = JSON.parse(fs.readFileSync(cfg(), 'utf-8')) as { plugins: { allow?: string[]; deny?: string[]; entries: Record<string, { enabled?: boolean }> } };
      const allow = c.plugins.allow ?? [];
      if (args[0] === 'plugins' && args[1] === 'install') {
        if (allow.length > 0 && !allow.includes(ID)) allow.push(ID);
        c.plugins.allow = allow;
        c.plugins.deny = (c.plugins.deny ?? []).filter((x) => x !== ID);
        put(cfg(), JSON.stringify(c));
        return ok();
      }
      if (args[0] === 'plugins' && args[1] === 'enable') {
        if (allow.length > 0 && !allow.includes(ID)) return exit(1);
        c.plugins.entries[ID] = { ...c.plugins.entries[ID], enabled: true };
        put(cfg(), JSON.stringify(c));
        return ok();
      }
      return ok();
    };
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const first = await repairOpenClawManagedPins(home, undefined, fake.deps);
    const second = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect([first.status, second.status]).toEqual(['failed', 'failed']);
    expect(first.message).toMatch(/^OpenClaw's plugin policy excludes the plugin \(plugins\.allow does not name it\)/);
    expect(fake.runs).toEqual([]);
    expect(snapshot()).toEqual(before);
    expect(JSON.parse(fs.readFileSync(cfg(), 'utf-8')).plugins.allow).toEqual(['other-plugin']);
  });

  it('an allow list without the plugin, pins consistent: doctor warns (not pass), the repair is not clean', async () => {
    matching(CONSISTENT, true);
    openclawJson(true, { allow: ['other-plugin'] });

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).not.toMatch(/does not disable/);
    expect(result.status).toBe('failed');
  });

  it('an installer that would add the plugin to the operator\'s allow list (as OpenClaw\'s install does) never runs: refused pre-write', async () => {
    matching(DRIFT, true);
    openclawJson(true, { allow: ['other-plugin'] });
    install(() => openclawJson(true, { allow: ['other-plugin', ID] }));
    const before = snapshot();

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^OpenClaw's plugin policy excludes the plugin \(plugins\.allow does not name it\)/);
    expect(fake.runs).toEqual([]);
    expect(snapshot()).toEqual(before);
  });

  it.each([
    ['allow names it, no entry (allow-only activation)', { plugins: { allow: [ID] } }],
    ['allow names it in upper case, padded, no entry', { plugins: { allow: [` ${ID.toUpperCase()}`] } }],
    ['entry key in upper case, enabled', { plugins: { entries: { [ID.toUpperCase()]: { enabled: true } } } }],
  ])('positive registration: %s — pass "plugin enabled in OpenClaw config" / clean', async (_name, config) => {
    matching(CONSISTENT);
    put(cfg(), JSON.stringify(config));

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row).toEqual({ label: 'OpenClaw plugin pins', status: 'pass', message: `no managed-pin drift in ${SELECTED_SOURCE}; plugin enabled in OpenClaw config` });
    expect(result).toEqual({ status: 'clean', message: 'Realtime plugin pins are consistent and the plugin is enabled in OpenClaw config. Nothing to reconcile.' });
  });

  it('a suffix match is not OpenClaw\'s id match: deny ["npm/shieldcortex-realtime"] does not exclude the plugin', async () => {
    matching(CONSISTENT);
    openclawJson(true, { deny: [`npm/${ID}`] });

    const row = await checkOpenClawManagedPinDrift(home);

    expect(row.status).toBe('pass');
  });

  it('pins consistent, config has no entry for the plugin: clean, but not "the plugin is enabled"', async () => {
    matching(CONSISTENT);
    put(cfg(), JSON.stringify({ plugins: {} }));

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row).toEqual({ label: 'OpenClaw plugin pins', status: 'pass', message: `no managed-pin drift in ${SELECTED_SOURCE}; OpenClaw config does not disable the plugin` });
    expect(result).toEqual({ status: 'clean', message: 'Realtime plugin pins are consistent and OpenClaw config does not disable the plugin. Nothing to reconcile.' });
  });

  it('control: pins consistent and the entry enabled — "plugin enabled" / "the plugin is enabled"', async () => {
    matching(CONSISTENT);

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    // r4: "in OpenClaw config" — positive registration, not proof the gateway loaded it.
    expect(row.message).toBe(`no managed-pin drift in ${SELECTED_SOURCE}; plugin enabled in OpenClaw config`);
    expect(result.message).toBe('Realtime plugin pins are consistent and the plugin is enabled in OpenClaw config. Nothing to reconcile.');
  });
});

describe('PR A r3 (Sol B2): folder identity is never substituted by version or by an unrelated project on disk', () => {
  it('pre-index host: a same-version plugins.load.paths copy in another project — selection unknown: doctor warns without the repair, the repair changes nothing', async () => {
    const recorded = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), CONSISTENT);
    const linked = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), DRIFT);
    baseConfig(recorded.dir);
    openclawJson(true, { load: { paths: [linked.dir] } });
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/nothing was changed/);
    expect(snapshot()).toEqual(before);
  });

  it('two dangling index paths in DIFFERENT projects plus a clean leftover — not pass / clean (the leftover never acquits)', async () => {
    const a = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    const b = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), DRIFT);
    project('drakon-systems-shieldcortex-realtime-ccc', SELF(), CONSISTENT);
    fs.rmSync(path.join(a.root, 'node_modules'), { recursive: true, force: true });
    fs.rmSync(path.join(b.root, 'node_modules'), { recursive: true, force: true });
    baseConfig();
    writeIndex(a.dir, SELF());
    const db = new Database(path.join(home, '.openclaw', 'state', 'openclaw.sqlite'));
    try {
      const r = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
      const record = JSON.parse(r.value_json);
      record.index.installRecords[ID].installPath = b.dir;
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(record));
    } finally {
      db.close();
    }
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toMatch(/not in one managed project/);
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^The managed pins could not be checked: OpenClaw's install records name copies that are gone, and not in one managed project/);
    expect(snapshot()).toEqual(before);
  });

  // r4 (Sol BLOCKER 3): with an index too — a saved index does not prove a
  // configured load path cannot supersede it.
  it('indexed host: a clean indexed project A and a drifting configured plugins.load.paths project B (same version) — not pass / clean', async () => {
    const a = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), CONSISTENT);
    const b = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), DRIFT);
    writeIndex(a.dir, SELF());
    baseConfig(a.dir);
    openclawJson(true, { load: { paths: [b.dir] } });
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(snapshot()).toEqual(before);
  });

  it('indexed host: plugins.load uses $include — which copy is selected is unknown: warn / failed, nothing changed', async () => {
    const a = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), CONSISTENT);
    writeIndex(a.dir, SELF());
    baseConfig(a.dir);
    openclawJson(true, { load: { $include: './paths.json' } });
    // r5 (Sol NIT): a real include target, naming the same indexed copy.
    put(path.join(home, '.openclaw', 'paths.json'), JSON.stringify({ paths: [a.dir] }));
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toMatch(/uses `\$include` where this plugin's policy or load paths are set, and this check does not resolve includes, so the plugin policy was not verified\. Nothing is wrong with the config because of this/);
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/nothing was changed/);
    expect(snapshot()).toEqual(before);
  });

  it('$include is the only selection evidence (no index, no record; the copy lives where the include points) — warn / failed, never info / not-installed', async () => {
    const outside = project('outside-project', SELF(), DRIFT);
    put(path.join(home, '.openclaw', 'paths.json'), JSON.stringify({ load: { paths: [outside.dir] } }));
    put(path.join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ plugins: { $include: './paths.json', entries: { [ID]: { enabled: true } } } }));
    fs.rmSync(projects(), { recursive: true, force: true });
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/nothing was changed/);
    expect(snapshot()).toEqual(before);
  });

  it('nothing installed and openclaw.json is JSON5 — warn / failed (the config may name a copy), never info / not-installed', async () => {
    put(path.join(home, '.openclaw', 'openclaw.json'), '{ plugins: { load: { paths: ["/somewhere"] } } }');

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toBe('managed pins could not be checked: could not tell which copy OpenClaw selected (~/.openclaw/openclaw.json could not be parsed as strict JSON (it may use JSON5 syntax, which OpenClaw also reads, or it may have a syntax error), so the plugin policy was not verified)');
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^The managed pins could not be checked: could not tell which copy OpenClaw selected \(~\/\.openclaw\/openclaw\.json could not be parsed as strict JSON .*\), so nothing was changed/);
  });

  it('control: dangling records with no realtime project left on disk — not installed', async () => {
    const a = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    writeIndex(a.dir, SELF());
    baseConfig();
    fs.rmSync(a.root, { recursive: true, force: true });

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('info');
    expect(result.status).toBe('not-installed');
  });
});

describe('PR A r3 (Sol B3): clean / pass / healed need the selected project\'s OWN regular package.json', () => {
  const link = (from: string, to: string): void => {
    const file = path.join(from, 'package.json');
    fs.unlinkSync(file);
    fs.symlinkSync(path.join(to, 'package.json'), file);
  };

  it('the selected manifest is a link to another project\'s CLEAN manifest — doctor warns (not pass), the repair fails (not clean), nothing changed', async () => {
    const selected = matching();
    const other = project('other-managed-project', SELF(), CONSISTENT);
    link(selected.root, other.root);
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toMatch(/is not a plain file in that project folder/);
    expect(row.fix).toBe('Check it: `shieldcortex openclaw status`. Repair will not rewrite the managed pins here: the managed project\'s package.json is not a plain file in the folder holding the copy OpenClaw selected.');
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^The managed project's package\.json is not a plain file in the folder holding the copy OpenClaw selected/);
    expect(snapshot()).toEqual(before);
  });

  it('the reinstall leaves the selected manifest a link to another project\'s clean manifest — failed, not healed', async () => {
    const selected = matching();
    const other = project('other-managed-project', SELF(), CONSISTENT);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => {
      if (args[1] === 'install') link(selected.root, other.root);
      return ok();
    };

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/the managed pins could not be verified afterwards: the package\.json of the managed project holding the copy OpenClaw selected is not a plain file/);
  });

  it('Opus NIT-3: the reinstall leaves the selected copy outside every managed project — failed, and says so (not "could not be found")', async () => {
    const p = matching();
    const outside = path.join(home, 'outside-copy');
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        fs.renameSync(p.dir, outside);
        fs.rmSync(path.join(home, '.openclaw', 'state'), { recursive: true, force: true });
        writeIndex(outside, SELF());
      }
      return ok();
    };

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/could not be verified afterwards: the copy OpenClaw selected is not in a managed npm project\./);
  });

  it('control: the reinstall leaves which copy is selected unknown — failed, "could not tell which copy"', async () => {
    const p = matching();
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        fs.rmSync(path.join(home, '.openclaw', 'state'), { recursive: true, force: true });
        writeIndex(p.dir, SELF(), '0.0.1');
      }
      return ok();
    };

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/could not tell which copy OpenClaw selected/);
  });
});

describe('PR A r3 (Sol S3 / Opus NIT-1): malformed pin maps and a config gap behind "no managed pins"', () => {
  it.each([
    ['dependencies: false', { dependencies: false, overrides: { peer: '2.0.0' } }, /a `dependencies` field that is not an object/],
    ['dependencies a string, overrides an array', { dependencies: 'peer@1.0.0', overrides: ['x'] }, /a `dependencies` field that is not an object/],
    ['a non-string dependency version', { dependencies: { peer: 1 }, overrides: { peer: '2.0.0' } }, /a `dependencies` version that is not a string/],
    ['overrides an array', { dependencies: { peer: '2.0.0' }, overrides: ['x'] }, /an `overrides` field that is not an object/],
  ] as const)('%s — doctor warns (not pass), the repair fails (not clean), nothing changed', async (_name, manifest, why) => {
    matching(manifest);
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toMatch(why);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(why);
    expect(snapshot()).toEqual(before);
  });

  it('control: absent pin maps and supported nested npm overrides stay valid evidence', async () => {
    matching({ name: 'project', overrides: { peer: { '.': '2.0.0', child: '1.0.0' } } });

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('pass');
    expect(result.status).toBe('clean');
  });

  const outsideCopy = (): void => {
    const p = project('outside', SELF(), CONSISTENT);
    const outside = path.join(home, 'outside');
    fs.renameSync(p.dir, outside);
    fs.rmSync(p.root, { recursive: true, force: true });
    writeIndex(outside, SELF());
  };

  it('an indexed copy outside managed npm and an openclaw.json that is not an object — the config gap is surfaced, not "not installed"', async () => {
    outsideCopy();
    put(path.join(home, '.openclaw', 'openclaw.json'), '[]');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toBe('the copy OpenClaw selected is not in a managed npm project, so it has no managed pins, but whether the plugin is enabled could not be checked: ~/.openclaw/openclaw.json is not a JSON object, so the plugin policy was not verified');
    expect(result.status).toBe('failed');
    expect(result.message).toBe('The copy OpenClaw selected is not in a managed npm project, so it has no managed pins, but could not tell whether the plugin is enabled, so nothing was changed: ~/.openclaw/openclaw.json is not a JSON object, so the plugin policy was not verified. Check it: `shieldcortex openclaw status`.');
    expect(snapshot()).toEqual(before);
  });

  it('control: the same copy with a readable config — "no managed pins", distinct from "not installed"', async () => {
    outsideCopy();
    openclawJson(true);

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row).toEqual({ label: 'OpenClaw plugin pins', status: 'info', message: 'skipped (the copy OpenClaw selected is not in a managed npm project, so it has no managed pins)' });
    expect(result).toEqual({ status: 'no-managed-pins', message: 'The copy OpenClaw selected is not in a managed npm project, so it has no managed pins; nothing to reconcile.' });
  });

  it('Opus SHOULD-FIX-1: disabled, and the selected copy is in no managed project — fail with an accurate fix (enable it), not the repair', async () => {
    outsideCopy();
    openclawJson(false);

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('fail');
    expect(row.fix).toBe(`Repair has no managed pins to reconcile here. To turn the plugin back on: \`openclaw plugins enable ${ID}\`, then \`openclaw gateway restart\`, then \`shieldcortex doctor\` to confirm.`);
    expect(row.needsOpenClawCli).toEqual({ subcommand: 'plugins' });
    expect(result.status).toBe('no-managed-pins');
  });
});

describe('PR A r5 (Sol B2): the managed-pin check reads the config OpenClaw uses, or says unknown', () => {
  const cfg = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const alt = (): string => path.join(home, 'alt', 'oc.json');
  const OVERRIDE_LABEL = 'the OpenClaw config OPENCLAW_CONFIG_PATH names';

  it('OPENCLAW_CONFIG_PATH names a config that denies the plugin (the default one enables it), pins drift: excluded — no offer, nothing changed', async () => {
    matching(DRIFT, true);
    put(alt(), JSON.stringify({ plugins: { deny: [ID], entries: { [ID]: { enabled: true } } } }));
    process.env.OPENCLAW_CONFIG_PATH = '~/alt/oc.json';
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toContain('realtime plugin is excluded by OpenClaw\'s plugin policy (plugins.deny names it)');
    expect(row.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair does not override OpenClaw's plugin policy; change ${OVERRIDE_LABEL} if the plugin should load.`);
    expect(result).toEqual({
      status: 'failed',
      message: `OpenClaw's plugin policy excludes the plugin (plugins.deny names it); repair does not override that, so nothing was changed. Change ${OVERRIDE_LABEL} if the plugin should load, then run \`shieldcortex doctor\`.`,
    });
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
  });

  it('OPENCLAW_CONFIG_PATH names a config that enables the plugin (the default one denies it), pins consistent: pass / clean from THAT config', async () => {
    matching(CONSISTENT, true);
    openclawJson(true, { deny: [ID] });
    put(alt(), JSON.stringify({ plugins: { entries: { [ID]: { enabled: true } } } }));
    process.env.OPENCLAW_CONFIG_PATH = alt();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row).toEqual({ label: 'OpenClaw plugin pins', status: 'pass', message: `no managed-pin drift in ${SELECTED_SOURCE}; plugin enabled in OpenClaw config` });
    expect(result).toEqual({ status: 'clean', message: 'Realtime plugin pins are consistent and the plugin is enabled in OpenClaw config. Nothing to reconcile.' });
  });

  it('the children get the config the pre-check read: OPENCLAW_CONFIG_PATH disables the entry (the default enables it) — enable + install run with that env, healed from THAT config', async () => {
    matching(DRIFT, true);
    put(alt(), JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled: false } } } }));
    process.env.OPENCLAW_CONFIG_PATH = '~/alt/oc.json';
    const defaultBefore = fs.readFileSync(cfg(), 'utf-8');
    const envs: Array<string | undefined> = [];
    const runs: string[][] = [];
    const deps = {
      resolveOpenClawBin: (): string => path.join(home, 'fake-bin', 'openclaw'),
      runOpenClaw: (_bin: string, args: string[], options: { env: NodeJS.ProcessEnv }): SpawnSyncReturns<string> => {
        runs.push(args);
        envs.push(options.env.OPENCLAW_CONFIG_PATH);
        // The child's OpenClaw edits the config ITS env selects.
        if (args[1] === 'enable') put(alt(), JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled: true } } } }));
        return ok();
      },
    };

    const result = await repairOpenClawManagedPins(home, undefined, deps);

    expect(runs).toEqual([['plugins', 'enable', ID], realtimePluginInstallArgs(SELF())]);
    expect(envs).toEqual(['~/alt/oc.json', '~/alt/oc.json']);
    expect(result.status).toBe('healed');
    expect(result.message).toMatch(/re-enabled the plugin/);
    expect(fs.readFileSync(cfg(), 'utf-8')).toBe(defaultBefore);
  });

  it.each([
    ['OPENCLAW_STATE_DIR outside ~/.openclaw', { OPENCLAW_STATE_DIR: '/var/lib/openclaw-elsewhere' }, /OPENCLAW_STATE_DIR moves OpenClaw's state outside ~\/\.openclaw, which this check does not follow, so the plugin policy was not verified/],
    ['a relative OPENCLAW_STATE_DIR', { OPENCLAW_STATE_DIR: 'state' }, /OPENCLAW_STATE_DIR is a relative path/],
    ['a named OPENCLAW_PROFILE', { OPENCLAW_PROFILE: 'work' }, /OPENCLAW_PROFILE selects a profile whose state is outside ~\/\.openclaw/],
    ['a relative OPENCLAW_CONFIG_PATH', { OPENCLAW_CONFIG_PATH: 'alt/oc.json' }, /OPENCLAW_CONFIG_PATH is a relative path/],
  ] as const)('%s, pins drift: warn without the repair / failed, nothing launched or written', async (_name, env, text) => {
    matching(DRIFT, true);
    Object.assign(process.env, env);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(`${row.message}\n${row.fix}`).toMatch(text);
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(text);
    expect(result.message).toMatch(/nothing was changed/);
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
  });

  it.each([
    ['plugins.deny holds a ${…} substitution', { deny: ['${BLOCKED_PLUGIN}'] }],
    ['plugins.allow holds a ${…} substitution', { allow: [ID, '${EXTRA}'] }],
    ['a plugins.load.paths entry holds a ${…} substitution', { load: { paths: ['${HOME}/dev/plugin'] } }],
  ] as const)('%s, pins consistent: not pass / clean — the substituted value is not literal evidence', async (_name, extra) => {
    matching(CONSISTENT, true);
    openclawJson(true, extra);
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toMatch(/uses a `\$\{…\}` substitution in this plugin's policy or load paths, and this check does not resolve substitutions, so the plugin policy was not verified/);
    expect(result.status).toBe('failed');
    expect(snapshot()).toEqual(before);
  });

  it('control: a ${…} in the realtime entry\'s own config (a secret) is not policy — pass / clean', async () => {
    matching(CONSISTENT, true);
    put(cfg(), JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled: true, config: { apiKey: '${SC_API_KEY}' } } } } }));

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('pass');
    expect(result.status).toBe('clean');
  });
});

describe('PR A r5 (Sol B3): configured load paths this check cannot resolve as OpenClaw does are unknown — an unsearched folder is never proof of absence', () => {
  /** A realtime copy with its own drifting manifest, in a child folder of a configured collection. */
  const collection = (): string => {
    const dir = path.join(home, 'plugin-collection');
    const child = path.join(dir, ID);
    put(path.join(child, 'package.json'), JSON.stringify({ name: PKG, version: SELF(), main: './dist/index.js', ...DRIFT }));
    put(path.join(child, 'openclaw.plugin.json'), JSON.stringify({ id: ID, version: SELF() }));
    put(path.join(child, 'dist', 'index.js'), '');
    return dir;
  };

  it('a configured collection folder holding the realtime plugin (drifting pins) in a child folder + a clean indexed project: warn / failed, never pass / clean', async () => {
    matching(CONSISTENT, true);
    openclawJson(true, { load: { paths: [collection()] } });
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toBe('managed pins could not be checked: could not tell which copy OpenClaw selected: a plugins.load.paths entry names a folder that is not this plugin\'s own; OpenClaw also loads plugins found inside such a folder, and this check does not search it');
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^The managed pins could not be checked: could not tell which copy OpenClaw selected: a plugins\.load\.paths entry names a folder that is not this plugin's own.*, so nothing was changed/);
    expect(snapshot()).toEqual(before);
  });

  it('a relative plugins.load.paths entry (OpenClaw resolves it against its own working directory) + a clean indexed project: warn / failed', async () => {
    matching(CONSISTENT, true);
    openclawJson(true, { load: { paths: ['dev-plugins'] } });

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toMatch(/could not tell which copy OpenClaw selected: a plugins\.load\.paths entry is a relative path, which OpenClaw resolves against its own working directory/);
    expect(result.status).toBe('failed');
  });

  it('a plugins.load.paths FILE named for the plugin outside its folder: warn / failed', async () => {
    matching(CONSISTENT, true);
    const file = path.join(home, 'scripts', `${ID}.js`);
    put(file, '');
    openclawJson(true, { load: { paths: [file] } });

    const row = await checkOpenClawManagedPinDrift(home);

    expect(row.status).toBe('warn');
    expect(row.message).toMatch(/a plugins\.load\.paths file is named for this plugin/);
  });

  it.each([
    ['the indexed copy itself (a `~` path)', (dir: string) => `~${dir.slice(home.length)}`],
    ['a path that is not there', () => path.join(home, 'gone')],
    ['a single OTHER plugin (its manifest names another id, one openclaw.extensions entry)', () => {
      const other = path.join(home, 'other-plugin');
      put(path.join(other, 'openclaw.plugin.json'), JSON.stringify({ id: 'other-plugin' }));
      put(path.join(other, 'package.json'), JSON.stringify({ name: 'other-plugin', version: '1.0.0', openclaw: { extensions: ['./index.js'] } }));
      put(path.join(other, 'index.js'), '');
      return other;
    }],
  ] as const)('control: a load path naming %s — pass / clean', async (_name, entry) => {
    const { dir } = matching(CONSISTENT, true);
    openclawJson(true, { load: { paths: [entry(dir)] } });

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('pass');
    expect(result.status).toBe('clean');
  });

  it('control: a configured copy of the plugin in a DIFFERENT folder (same version) from the indexed one: warn / failed (the configured one outranks it)', async () => {
    matching(CONSISTENT, true);
    const other = project('outside-project', SELF(), DRIFT);
    openclawJson(true, { load: { paths: [other.dir] } });
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(result.status).toBe('failed');
    expect(snapshot()).toEqual(before);
  });
});

describe('PR A r5 (Sol SF1, Opus NIT-2; Sol SF2, Opus NIT-1): the retired sidecar and unrelated includes do not make a healthy indexed install unknown', () => {
  const staleSidecar = (): void => put(path.join(home, '.openclaw', 'plugins', 'installs.json'), `{"installRecords":{"${ID}":{"source":"npm","version":"4.0.0","installPath":`);

  it('a stale, unreadable plugins/installs.json beside a healthy SQLite-selected install, pins consistent: pass / clean', async () => {
    matching(CONSISTENT, true);
    staleSidecar();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row).toEqual({ label: 'OpenClaw plugin pins', status: 'pass', message: `no managed-pin drift in ${SELECTED_SOURCE}; plugin enabled in OpenClaw config` });
    expect(result.status).toBe('clean');
  });

  it('the same with drifting pins: doctor offers the repair and the repair gets past its preflight (the sidecar is not install evidence once an index exists)', async () => {
    matching(DRIFT, true);
    staleSidecar();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(PROCEEDED);
  });

  it.each([
    ['another plugin\'s own config', { entries: { [ID]: { enabled: true }, other: { config: { $include: './other.json' } } } }],
    ['another plugin\'s whole entry', { entries: { [ID]: { enabled: true }, other: { $include: './other.json' } } }],
  ] as const)('`$include` inside %s, pins consistent: pass / clean (it cannot change this plugin\'s policy or selection)', async (_name, extra) => {
    matching(CONSISTENT, true);
    put(path.join(home, '.openclaw', 'other.json'), JSON.stringify({ mode: 'x' }));
    openclawJson(true, extra);

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('pass');
    expect(result.status).toBe('clean');
  });

  it.each([
    ['the realtime entry', { entries: { [ID]: { enabled: true, $include: './rt.json' } } }],
    ['plugins.allow', { allow: [ID, { $include: './allow.json' }] }],
  ] as const)('control: `$include` in %s, pins consistent: warn / failed', async (_name, extra) => {
    matching(CONSISTENT, true);
    openclawJson(true, extra);

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(result.status).toBe('failed');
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
