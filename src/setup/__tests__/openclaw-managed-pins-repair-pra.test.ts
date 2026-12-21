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
import { LEGACY_INDEX_EXTRA_COLUMNS, LEGACY_INDEX_EXTRA_VALUES, bundledKnowledgeRow, nativeIndex, npmInstallRecord, rosterRow } from '../../__tests__/support/openclaw-index-fixture.js';
import { EMBEDDED_PLUGIN_VERSION, pluginManifestText, pluginPackageText } from '../../__tests__/support/openclaw-plugin-metadata-fixture.js';
import { EMBEDDED_OPENCLAW_PLUGIN_MANIFEST, EMBEDDED_OPENCLAW_PLUGIN_PACKAGE } from '../../integrations/openclaw-plugin-metadata.generated.js';

const tripwire = installLaunchTripwire();

const { repairOpenClawManagedPins } = await import('../openclaw.js');
const { bareFallbackArgs, realtimePluginInstallArgs } = await import('../openclaw-plugin-spec.js');
const { checkOpenClawManagedPinDrift, checkOpenClawPluginLoadState, checkOpenClawPluginVersion } = await import('../../cli/doctor.js');
const { __setManagedPinHomeProbeForTest, resolveManagedPinScope } = await import('../../integrations/openclaw-plugin-state.js');
const indexModule = await import('../../integrations/openclaw-plugin-index.js');
const { readInstallIndexLayouts } = indexModule;
/** r12 seam around the live rollback-mode read (absent before r12, so optional here). */
const setLiveReadHook = (hook: ((when: 'before' | 'after') => void) | null): void =>
  (indexModule as { __setManagedPinLiveReadHookForTest?: (h: typeof hook) => void }).__setManagedPinLiveReadHookForTest?.(hook);

// PR A r8 (Opus NIT-4): the managed-pin home decision reads an agreeing probe
// (the OS and invoking-user homes are this suite's home), so the healable
// fixtures do not depend on the host — run as root, the real lookup scans
// /home. Tests that exercise the real lookup restore it (null).
const agreeingHomeProbe = {
  osHome: (): string => os.homedir(),
  invokingHome: (): string => os.homedir(),
  hasOpenClaw: (h: string): boolean | 'unknown' => {
    try {
      fs.statSync(path.join(h, '.openclaw'));
      return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      return code === 'ENOENT' || code === 'ENOTDIR' ? false : 'unknown';
    }
  },
};
beforeEach(() => __setManagedPinHomeProbeForTest(agreeingHomeProbe));
afterEach(() => __setManagedPinHomeProbeForTest(null));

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
  put(path.join(dir, 'package.json'), pluginPackageText(version));
  put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(version));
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
      index: nativeIndex({
        generatedAtMs: 1,
        installRecords: { [ID]: { source: 'npm', version: recordVersion, installPath: selected } },
        // r15: the realtime row as OpenClaw writes it (nativeIndex derives it
        // from the real plugins/openclaw files) beside one of OpenClaw's own
        // bundled rows, whose `packageBuild` carries `workerEntries` /
        // `staticAssets` (Opus r13 BLOCKER-1).
        plugins: [{ pluginId: ID, enabled: true, rootDir: selected }, bundledKnowledgeRow(path.join(home, 'openclaw-package'))],
      }),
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
    // r25 (Sol r23 B2): the managed project comes from the admitted selection,
    // not main's disk resolver, so a newer leftover no longer makes the
    // folders "disagree": the selected copy's own project is offered and
    // repaired (the leftover is untouched; see the r2 gap-3 test).
    ['a newer leftover beside the selected project (empty installs.json path) — the selected project is the target', () => {
      const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF());
      project('drakon-systems-shieldcortex-realtime-bbb', semver.inc(SELF(), 'minor')!);
      writeIndex(selected.dir, SELF());
      baseConfig('');
    }, true],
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
    // PR A r6: a "could not be checked" row's read-only native hint carries the
    // CLI gate WITH a fallback fix (the same advice without those commands).
    if (!offered) expect(row.needsOpenClawCli === undefined || /No install record/.test(row.fix ?? '') || row.needsOpenClawCli.fallbackFix !== undefined).toBe(true);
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
      // r11 (Opus r9 NIT-1): the fixture's entry is disabled (`matching(DRIFT, false)`),
      // and the refusal now keeps that fact (was: no mention of the disable).
      expect(result.message).toBe(
        `The managed pins could not be checked: the package.json of ${SELECTED_SOURCE} ${reason}, so nothing was changed. ` +
        'OpenClaw config also disables the plugin. ' +
        `Check it: \`shieldcortex openclaw status\`, then \`shieldcortex doctor\`. ${INSPECT}`,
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
    // PR A r6 (envelope b): a config this check cannot judge also leaves the
    // selection uncertified (its load paths were not read).
    expect(result.message).toBe(`The managed pins could not be checked: could not tell which copy OpenClaw selected: the OpenClaw config was not read (${reason}), so nothing was changed. Check it: \`shieldcortex openclaw status\`, then \`shieldcortex doctor\`. Inspect it read-only with \`openclaw plugins list\` and \`openclaw config get plugins\`.`);
    expect(result.message).not.toMatch(/the plugin is enabled\.|rewrit|flatten/i);
    expect(snapshot()).toEqual(before);
  });

  it('the same with drifting pins — failed, nothing changed; doctor warns (could not be checked, with the config reason) and does not offer the repair', async () => {
    matching(DRIFT);
    put(path.join(home, '.openclaw', 'openclaw.json'), '{ plugins: {} }');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    // r25 (Sol r23 B2): with the selection unknown nothing is re-read (main's
    // resolver no longer finds a stand-in manifest to convict), so the row
    // says what could not be checked, with the config's reason.
    expect(row.message).toBe('managed pins could not be checked: could not tell which copy OpenClaw selected: the OpenClaw config was not read (~/.openclaw/openclaw.json could not be parsed as strict JSON (it may use JSON5 syntax, which OpenClaw also reads, or it may have a syntax error), so the plugin policy was not verified)');
    expect(row.fix).toBe('Check it: `shieldcortex openclaw status`. Repair\'s managed-pin step will not change anything while which copy OpenClaw selected is unknown. Inspect it read-only with `openclaw plugins list` and `openclaw config get plugins`.');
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
        expect(result.message).toMatch(/^The managed pins could not be checked: could not tell which copy OpenClaw selected: the OpenClaw config was not read \(~\/\.openclaw\/openclaw\.json cannot be read, so the plugin policy was not verified\), so nothing was changed\./);
      } finally {
        fs.chmodSync(cfg, 0o644);
      }
    });
  }
});

describe('PR A r2 (gap 3): the repair analyses the selected copy\'s project — other copies convict only when the selection is unknown, never acquit', () => {
  it('a drifting selected project behind a clean newer leftover — not "clean": the selected project is repaired, the leftover is never written', async () => {
    const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    const leftover = project('drakon-systems-shieldcortex-realtime-bbb', semver.inc(SELF(), 'minor')!, CONSISTENT);
    writeIndex(selected.dir, SELF());
    baseConfig('');
    const leftoverBefore = fs.readFileSync(path.join(leftover.root, 'package.json'));

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    // r25 (Sol r23 B2): the write target is the selected copy's own project,
    // from the admitted selection; main's disk resolver (which preferred the
    // newer leftover, so the folders "disagreed") is not consulted.
    expect(result.message).toMatch(PROCEEDED);
    expect(fs.readdirSync(selected.root).filter((f) => f.includes('.repair-backup-'))).toHaveLength(1);
    expect(fs.readdirSync(leftover.root).filter((f) => f.includes('.repair-backup-'))).toEqual([]);
    expect(fs.readFileSync(path.join(leftover.root, 'package.json')).equals(leftoverBefore)).toBe(true);
  });

  it('which copy is selected is unknown and the project on disk is clean — failed "could not be checked", not clean (a clean leftover never acquits)', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), CONSISTENT);
    writeIndex(p.dir, SELF(), '0.0.1');
    baseConfig(p.dir);
    const before = snapshot();

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    // PR A r7 (Sol SF2): the reason is stated (fixed text, no path).
    expect(result.message).toMatch(/^The managed pins could not be checked: could not tell which copy OpenClaw selected: OpenClaw's install record names a different version from the copy it points to, so nothing was changed/);
    expect(snapshot()).toEqual(before);
  });

  it('which copy is selected is unknown and the project on disk drifts — could not be checked (nothing re-read to convict), nothing changed', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    writeIndex(p.dir, SELF(), '0.0.1');
    baseConfig(p.dir);
    const before = snapshot();

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    // r25 (Sol r23 B2): an unknown selection is reported as unknown; main's
    // resolver is no longer asked for a drifting stand-in manifest.
    expect(result.message).toMatch(/^The managed pins could not be checked: could not tell which copy OpenClaw selected: OpenClaw's install record names a different version from the copy it points to, so nothing was changed/);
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
    // r25 (Sol r23 B2): the selected copy's own project is the target (main's
    // resolver, which preferred the leftover, no longer refuses it).
    ['selected project drifts behind a clean newer leftover', () => {
      const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
      project('drakon-systems-shieldcortex-realtime-bbb', semver.inc(SELF(), 'minor')!, CONSISTENT);
      writeIndex(selected.dir, SELF());
      baseConfig('');
    }, { doctor: 'warn', offered: true, repair: 'proceeded', unchanged: false }],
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

  // PR A r7 (Sol B2): with no config file the post-install SELECTION is
  // uncertified too (was: "openclaw.json is missing, so nothing registers the
  // plugin", the enablement reason) — still failed, never "re-enabled".
  it('post-install: openclaw.json removed — failed, never "re-enabled" (the selection is uncertified without a config)', async () => {
    matching(DRIFT, false);
    install(() => fs.unlinkSync(cfg()));

    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but could not tell which copy OpenClaw selected — ~\/\.openclaw\/openclaw\.json does not exist, so the plugin's policy and load paths cannot be certified/);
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
    // PR A r7 (Sol B2): was "is missing, so nothing registers the plugin".
    expect(result.message).toMatch(/^Reinstall exited 0, but could not tell which copy OpenClaw selected — ~\/\.openclaw\/openclaw\.json does not exist, so the plugin's policy and load paths cannot be certified/);
    expect(result.message).not.toMatch(/healed|re-enabled/);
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
    // PR A r7 (Sol B3): the roster and the record name different folders —
    // unknown before anything is read from them (was, r6: the gone copies
    // beside the leftover's copy).
    expect(row.message).toMatch(/OpenClaw's install index names two different folders for this plugin \(its loaded list and its install record disagree\)/);
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^The managed pins could not be checked: could not tell which copy OpenClaw selected: OpenClaw's install index names two different folders for this plugin/);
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
    expect(row.message).toBe('managed pins could not be checked: could not tell which copy OpenClaw selected: the OpenClaw config was not read (~/.openclaw/openclaw.json could not be parsed as strict JSON (it may use JSON5 syntax, which OpenClaw also reads, or it may have a syntax error), so the plugin policy was not verified)');
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^The managed pins could not be checked: could not tell which copy OpenClaw selected: the OpenClaw config was not read \(~\/\.openclaw\/openclaw\.json could not be parsed as strict JSON .*\), so nothing was changed/);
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
    expect(row.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair will not rewrite the managed pins here: the managed project's package.json is not a plain file in the folder holding the copy OpenClaw selected. ${INSPECT}`);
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
    // PR A r6 (envelope b): the config gap now also leaves the selection
    // uncertified, so the row says which copy could not be told, and why.
    expect(row.message).toBe('managed pins could not be checked: could not tell which copy OpenClaw selected: the OpenClaw config was not read (~/.openclaw/openclaw.json is not a JSON object, so the plugin policy was not verified)');
    expect(result.status).toBe('failed');
    expect(result.message).toBe('The managed pins could not be checked: could not tell which copy OpenClaw selected: the OpenClaw config was not read (~/.openclaw/openclaw.json is not a JSON object, so the plugin policy was not verified), so nothing was changed. Check it: `shieldcortex openclaw status`, then `shieldcortex doctor`. Inspect it read-only with `openclaw plugins list` and `openclaw config get plugins`.');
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

/**
 * PR A r6 (TARS: certify a narrow envelope). The managed-pin check certifies,
 * and the managed-pin repair writes or launches, ONLY on a default-scope host
 * whose default config is strict JSON with no relevant `$include` / `${…}`,
 * no `plugins.load.paths`, and an install-index row for the plugin. Anything
 * else is "could not be checked": doctor warns with the reason and a
 * read-only native inspection hint, never offers the repair; the repair
 * returns `failed` with nothing written and nothing launched.
 */
const INSPECT = 'Inspect it read-only with `openclaw plugins list` and `openclaw config get plugins`.';
const SCOPE_TAIL = '; this check reads only OpenClaw\'s default home, ~/.openclaw and ~/.openclaw/openclaw.json, so the plugin pins and policy were not checked';

describe('PR A r6 (envelope a, Sol B2): a moved home, state folder, profile or config — doctor and repair agree on "could not be checked", nothing written or launched', () => {
  /** A drifting, index-selected host the default scope WOULD heal; a runner that succeeds at everything. */
  const healable = (): void => {
    matching(DRIFT, true);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
  };
  /** Nothing under ~/.openclaw changed — and a missing ~/.openclaw is still missing. */
  const state = (): Map<string, string> | 'no ~/.openclaw' => (fs.existsSync(path.join(home, '.openclaw')) ? snapshot() : 'no ~/.openclaw');
  const agreeUnknown = async (why: string): Promise<void> => {
    const before = state();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row).toEqual({
      label: 'OpenClaw plugin pins',
      status: 'warn',
      message: `managed pins could not be checked: ${why}${SCOPE_TAIL}`,
      fix: `Repair's managed-pin step will not change anything here. ${INSPECT}`,
      needsOpenClawCli: { subcommand: 'plugins', fallbackFix: 'Repair\'s managed-pin step will not change anything here.' },
    });
    expect(result).toEqual({ status: 'failed', message: `The managed pins could not be checked, so nothing was changed: ${why}${SCOPE_TAIL}. ${INSPECT}` });
    expect(state()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
  };

  it.each([
    ['OPENCLAW_CONFIG_PATH names a config in another directory', { OPENCLAW_CONFIG_PATH: '~/alt/oc.json' }, 'OPENCLAW_CONFIG_PATH names a config other than ~/.openclaw/openclaw.json'],
    ['OPENCLAW_CONFIG_PATH is relative', { OPENCLAW_CONFIG_PATH: 'alt/oc.json' }, 'OPENCLAW_CONFIG_PATH is a relative path, which OpenClaw resolves against its own working directory'],
    ['OPENCLAW_STATE_DIR outside ~/.openclaw', { OPENCLAW_STATE_DIR: '/var/lib/openclaw-elsewhere' }, 'OPENCLAW_STATE_DIR moves OpenClaw\'s state outside ~/.openclaw'],
    ['OPENCLAW_STATE_DIR is relative', { OPENCLAW_STATE_DIR: 'state' }, 'OPENCLAW_STATE_DIR is a relative path, which OpenClaw resolves against its own working directory'],
    ['a named OPENCLAW_PROFILE', { OPENCLAW_PROFILE: 'work' }, 'OPENCLAW_PROFILE selects a profile whose state is outside ~/.openclaw'],
    ['OPENCLAW_HOME differs from the OS home', { OPENCLAW_HOME: '/srv/openclaw-home' }, 'OPENCLAW_HOME points OpenClaw at a home other than the one it uses by default'],
    ['a relative OPENCLAW_HOME', { OPENCLAW_HOME: 'oc-home' }, 'OPENCLAW_HOME is a relative path, which OpenClaw resolves against its own working directory'],
  ] as const)('%s, ~/.openclaw present with drifting pins — warn / failed, nothing written or launched', async (_name, env, why) => {
    healable();
    put(path.join(home, 'alt', 'oc.json'), JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled: true } } } }));
    Object.assign(process.env, env);
    await agreeUnknown(why);
  });

  it('the repair\'s own home (OPENCLAW_HOME, or a sudo user\'s) is not the OS home: the same resolver says unknown for doctor\'s home and for the repair\'s', async () => {
    healable();
    const alt = path.join(home, 'alt-home');
    fs.mkdirSync(path.join(alt, '.openclaw'), { recursive: true });
    process.env.OPENCLAW_HOME = alt;
    const why = 'OPENCLAW_HOME points OpenClaw at a home other than the one it uses by default';
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(alt, undefined, fake.deps);
    expect(row.message).toBe(`managed pins could not be checked: ${why}${SCOPE_TAIL}`);
    expect(result.message).toBe(`The managed pins could not be checked, so nothing was changed: ${why}${SCOPE_TAIL}. ${INSPECT}`);
    // Without OPENCLAW_HOME, a repair home other than HOME (the sudo case) is
    // unknown too (r7: the one home decision; both homes hold .openclaw).
    delete process.env.OPENCLAW_HOME;
    const sudo = await repairOpenClawManagedPins(alt, undefined, fake.deps);
    expect(sudo.message).toMatch(/^The managed pins could not be checked, so nothing was changed: this command and OpenClaw may use different homes \(HOME, the OS home and the invoking user's home are not all the same folder, as under sudo\)/);
    expect(fake.runs).toEqual([]);
  });

  it.each([
    ['OPENCLAW_STATE_DIR outside ~/.openclaw', { OPENCLAW_STATE_DIR: '/var/lib/openclaw-elsewhere' }, 'OPENCLAW_STATE_DIR moves OpenClaw\'s state outside ~/.openclaw'],
    ['OPENCLAW_CONFIG_PATH in another directory', { OPENCLAW_CONFIG_PATH: '~/alt/oc.json' }, 'OPENCLAW_CONFIG_PATH names a config other than ~/.openclaw/openclaw.json'],
  ] as const)('%s and NO ~/.openclaw — "could not be checked" (warn / failed), not "OpenClaw not detected"', async (_name, env, why) => {
    Object.assign(process.env, env);
    expect(fs.existsSync(path.join(home, '.openclaw'))).toBe(false);
    await agreeUnknown(why);
  });

  it('`shieldcortex openclaw repair` with an override and no ~/.openclaw: the managed-pin step reports "could not be checked" and the command exits 1; the rest of the early exit is as before', async () => {
    const { repairOpenClawPlugin } = await import('../openclaw.js');
    process.env.OPENCLAW_STATE_DIR = '/var/lib/openclaw-elsewhere';
    const out: string[] = [];
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => { out.push(a.map(String).join(' ')); });
    const prev = process.exitCode;
    process.exitCode = undefined;
    try {
      await repairOpenClawPlugin();
      expect(out).toEqual([
        `  ✗ The managed pins could not be checked, so nothing was changed: OPENCLAW_STATE_DIR moves OpenClaw's state outside ~/.openclaw${SCOPE_TAIL}. ${INSPECT}`,
        '',
        'OpenClaw not detected (~/.openclaw missing). Nothing to repair.',
      ]);
      expect(process.exitCode).toBe(1);
      // Without an override, the early exit is main's: one line, no exit code.
      delete process.env.OPENCLAW_STATE_DIR;
      out.length = 0;
      process.exitCode = undefined;
      await repairOpenClawPlugin();
      expect(out).toEqual(['OpenClaw not detected (~/.openclaw missing). Nothing to repair.']);
      expect(process.exitCode).toBeUndefined();
    } finally {
      process.exitCode = prev;
    }
  });

  it.each([
    ['OPENCLAW_CONFIG_PATH names the default config', { OPENCLAW_CONFIG_PATH: '~/.openclaw/openclaw.json' }],
    ['OPENCLAW_STATE_DIR is ~/.openclaw', { OPENCLAW_STATE_DIR: '~/.openclaw' }],
    ['OPENCLAW_HOME is the OS home', { OPENCLAW_HOME: '~' }],
    ['OPENCLAW_PROFILE is default', { OPENCLAW_PROFILE: 'default' }],
  ] as const)('control: %s — the default scope; the children get that same env, healed', async (_name, env) => {
    matching(DRIFT, false);
    Object.assign(process.env, env);
    const seen: Array<Record<string, string | undefined>> = [];
    const runs: string[][] = [];
    const deps = {
      resolveOpenClawBin: (): string => path.join(home, 'fake-bin', 'openclaw'),
      runOpenClaw: (_bin: string, args: string[], options: { env: NodeJS.ProcessEnv }): SpawnSyncReturns<string> => {
        runs.push(args);
        seen.push(Object.fromEntries(['HOME', 'OPENCLAW_HOME', 'OPENCLAW_STATE_DIR', 'OPENCLAW_CONFIG_PATH', 'OPENCLAW_PROFILE'].map((k) => [k, options.env[k]])));
        if (args[1] === 'enable') openclawJson(true);
        return ok();
      },
    };

    const result = await repairOpenClawManagedPins(home, undefined, deps);

    expect(runs).toEqual([['plugins', 'enable', ID], realtimePluginInstallArgs(SELF())]);
    // PR A r8 (Sol B1): every child gets the four selectors SET to the
    // certified default values, whatever spelling of the default was given.
    const want = {
      HOME: home,
      OPENCLAW_HOME: home,
      OPENCLAW_STATE_DIR: path.join(home, '.openclaw'),
      OPENCLAW_CONFIG_PATH: path.join(home, '.openclaw', 'openclaw.json'),
      OPENCLAW_PROFILE: 'default',
    };
    expect(seen).toEqual([want, want]);
    expect(result.status).toBe('healed');
  });
});

describe('PR A r6 (envelope c, Sol B3 + SHOULD-FIX): ANY configured plugins.load.paths entry is "could not be checked" — the disclosed false-warning cases included', () => {
  const LOAD = 'could not tell which copy OpenClaw selected: ~/.openclaw/openclaw.json sets plugins.load.paths; OpenClaw loads plugins from configured paths ahead of installed copies, and this check does not follow them';
  /** Writes a sibling plugin folder; returns its path. */
  const plugin = (dir: string, id: string, pkgName: string, extensions: string[] | null): string => {
    put(path.join(dir, 'openclaw.plugin.json'), JSON.stringify({ id }));
    put(path.join(dir, 'package.json'), JSON.stringify({ name: pkgName, ...(extensions ? { openclaw: { extensions } } : {}) }));
    put(path.join(dir, 'index.js'), '');
    return dir;
  };

  const shapes: Array<[string, () => unknown[]]> = [
    ['a collection folder holding the realtime plugin (drifting pins) in a child folder', () => {
      const coll = path.join(home, 'collection');
      fs.mkdirSync(coll, { recursive: true });
      project('ignored', SELF(), DRIFT);
      fs.renameSync(path.join(projects(), 'ignored'), path.join(coll, 'rt'));
      return [coll];
    }],
    ['a relative entry', () => ['plugins/rt']],
    ['a `~` entry naming the indexed copy itself', () => [`~${path.join(projects(), 'drakon-systems-shieldcortex-realtime-aaa', 'node_modules', '@drakon-systems', 'shieldcortex-realtime').slice(home.length)}`]],
    ['a configured index.js whose adjacent manifest id is the realtime id padded with spaces (Sol B3)', () => {
      const dir = plugin(path.join(home, 'padded'), `  ${ID}  `, 'padded-plugin', null);
      return [path.join(dir, 'index.js')];
    }],
    ['the indexed folder itself with no declared extensions and a discoverable child plugin (Sol B3)', () => {
      const dir = path.join(home, 'parent');
      put(path.join(dir, 'package.json'), JSON.stringify({ name: PKG, openclaw: { extensions: ['./dist/index.js'] } }));
      plugin(path.join(dir, 'child'), ID, PKG, ['./index.js']);
      return [dir];
    }],
    ['a file named for the plugin whose adjacent manifest names ANOTHER plugin (Sol SHOULD-FIX, a false warning)', () => {
      const dir = plugin(path.join(home, 'other-plugin'), 'other', 'other-plugin', ['./index.js']);
      put(path.join(dir, `${ID}.js`), '');
      return [path.join(dir, `${ID}.js`)];
    }],
    ['a single OTHER plugin folder (a false warning)', () => [plugin(path.join(home, 'other-one'), 'other', 'other-one', ['./index.js'])]],
    ['a path that is not there (a false warning)', () => [path.join(home, 'nowhere')]],
    ['a non-string entry (a false warning)', () => [42]],
  ];

  it.each(shapes)('%s, beside a clean index-selected project — warn / failed, never pass / clean; nothing written or launched', async (_name, paths) => {
    matching(CONSISTENT, true);
    openclawJson(true, { load: { paths: paths() } });
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toBe(`managed pins could not be checked: ${LOAD}`);
    expect(row.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair's managed-pin step will not change anything while which copy OpenClaw selected is unknown. ${INSPECT}`);
    expect(result).toEqual({ status: 'failed', message: `The managed pins could not be checked: ${LOAD}, so nothing was changed. Check it: \`shieldcortex openclaw status\`, then \`shieldcortex doctor\`. ${INSPECT}` });
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
  });

  it.each([
    ['an empty list', { load: { paths: [] } }],
    ['no paths key', { load: {} }],
  ] as const)('control: plugins.load with %s, pins consistent — pass / clean', async (_name, extra) => {
    matching(CONSISTENT, true);
    openclawJson(true, extra);

    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
  });
});

describe('PR A r6 (envelope d, Sol B1): only the install index realtime row selects; the retired sidecar never selects or links', () => {
  /** A readable index row for ANOTHER plugin only. */
  const indexWithoutRealtime = (): void => {
    const dbPath = path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    const db = new Database(dbPath);
    try {
      db.prepare('CREATE TABLE config_machine_state (state_key TEXT PRIMARY KEY, value_json TEXT, updated_at_ms INTEGER)').run();
      db.prepare('INSERT INTO config_machine_state VALUES (?, ?, 1)').run('plugins.installedIndex', JSON.stringify({
        revision: 1,
        index: nativeIndex({ generatedAtMs: 1, installRecords: { other: { source: 'npm', version: '1.0.0', installPath: path.join(home, 'other') } }, plugins: [{ pluginId: 'other', enabled: true, rootDir: path.join(home, 'other') }] }),
      }));
    } finally {
      db.close();
    }
  };
  const B1_REASON = 'OpenClaw\'s install index has no entry for this plugin, but a copy of it is in a managed npm project';

  it.each([
    ['the fake runner finds no openclaw', false],
    ['a no-op success stub runs every child', true],
  ] as const)('Sol B1: an index without a realtime row + a sidecar `source: path` record naming a drifting managed project, no load paths (%s) — no offer, failed, zero writes, never launched, never healed', async (_name, stub) => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    indexWithoutRealtime();
    put(path.join(home, '.openclaw', 'plugins', 'installs.json'), JSON.stringify({ installRecords: { [ID]: { source: 'path', sourcePath: p.dir, installPath: p.dir } } }));
    openclawJson(true);
    if (stub) fake.bin = path.join(home, 'fake-bin', 'openclaw');
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    // The reason the selection was not certified. r25 (Sol r23 B2): nothing
    // is re-read to convict once the selection is unknown.
    expect(row.message).toContain(`could not tell which copy OpenClaw selected: ${B1_REASON}`);
    expect(row.fix).toContain(INSPECT);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(`The managed pins could not be checked: could not tell which copy OpenClaw selected: ${B1_REASON}, so nothing was changed.`);
    expect(result.message).not.toMatch(PROCEEDED);
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
  });

  it('Opus P3a: an index listing only another plugin + an extension copy + a truncated sidecar — warn WITH the reason, failed', async () => {
    indexWithoutRealtime();
    const ext = path.join(home, '.openclaw', 'extensions', ID);
    put(path.join(ext, 'index.js'), '');
    put(path.join(ext, 'openclaw.plugin.json'), pluginManifestText(SELF()));
    put(path.join(home, '.openclaw', 'plugins', 'installs.json'), `{"installRecords":{"${ID}":{"source":"path","installPath":`);
    openclawJson(true);
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    const reason = 'could not tell which copy OpenClaw selected: OpenClaw\'s install index has no entry for this plugin, but a copy of it is in the extensions folder';
    expect(row.status).toBe('warn');
    expect(row.message).toBe(`managed pins could not be checked: ${reason}`);
    expect(row.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair's managed-pin step will not change anything while which copy OpenClaw selected is unknown. ${INSPECT}`);
    expect(result).toEqual({ status: 'failed', message: `The managed pins could not be checked: ${reason}, so nothing was changed. Check it: \`shieldcortex openclaw status\`, then \`shieldcortex doctor\`. ${INSPECT}` });
    expect(snapshot()).toEqual(before);
  });

  it('a readable index without a realtime row and nothing under the default roots — not installed (info / not-installed)', async () => {
    indexWithoutRealtime();
    openclawJson(true);
    put(path.join(home, '.openclaw', 'plugins', 'installs.json'), JSON.stringify({ installRecords: { [ID]: { source: 'path', installPath: path.join(home, 'gone') } } }));

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row).toEqual({ label: 'OpenClaw plugin pins', status: 'info', message: 'skipped (realtime plugin not installed)' });
    expect(result.status).toBe('not-installed');
  });

  it('an index row whose copy is gone (dangling) beside an EXTENSION copy — could not be checked (OpenClaw may load that one)', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    fs.rmSync(path.join(p.root, 'node_modules'), { recursive: true, force: true });
    writeIndex(p.dir, SELF());
    openclawJson(true);
    const ext = path.join(home, '.openclaw', 'extensions', ID);
    put(path.join(ext, 'index.js'), '');
    put(path.join(ext, 'openclaw.plugin.json'), pluginManifestText(SELF()));
    const before = snapshot();

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('warn');
    expect(row.message).toContain('OpenClaw\'s install index names a copy of this plugin that is gone, and another copy is in the extensions folder, which OpenClaw may load instead');
    expect(row.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(snapshot()).toEqual(before);
  });

  it('a sidecar `source: path` record does not make an index-selected npm install "linked" (the link verdict is the index row\'s)', async () => {
    const p = matching(DRIFT, true);
    put(path.join(home, '.openclaw', 'plugins', 'installs.json'), JSON.stringify({ installRecords: { [ID]: { source: 'path', sourcePath: p.dir, installPath: p.dir } } }));

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    expect(result.message).toMatch(PROCEEDED);
  });
});

describe('PR A r6 (envelope b): a `${…}` substitution in this plugin\'s policy or load paths is never literal evidence (kept from r5)', () => {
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
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
  });

  it('control: a ${…} in the realtime entry\'s own config (a secret) is not policy — pass / clean', async () => {
    matching(CONSISTENT, true);
    put(path.join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled: true, config: { apiKey: '${SC_API_KEY}' } } } } }));

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);

    expect(row.status).toBe('pass');
    expect(result.status).toBe('clean');
  });
});

/**
 * PR A r7 (seat r5): the r6 envelope, enforced more strictly — no new
 * discovery. Each case below fails on e2dc38e2 by assertion.
 */
describe('PR A r7: the envelope is enforced strictly — an alias config, no config, null load fields, two folders in one index, an unreadable index, a legacy record, the home decision, and the wording', () => {
  const ROW = 'OpenClaw plugin pins';
  /** Doctor makes no offer, the step fails, nothing is written, nothing is looked up or launched. */
  const refusedBoth = async (): Promise<{ row: Awaited<ReturnType<typeof checkOpenClawManagedPinDrift>>; result: Awaited<ReturnType<typeof repairOpenClawManagedPins>> }> => {
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row.label).toBe(ROW);
    expect(row.status).toBe('warn');
    expect(row.fix ?? '').not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).not.toMatch(/healed|re-enabled|Manifest reconciled/);
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
    return { row, result };
  };
  /** A drifting, index-selected host the default scope would heal; a runner that succeeds at everything. */
  const healable = (manifest: unknown = DRIFT): void => {
    matching(manifest, true);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
  };

  // ── item 1 (Sol B1) ──
  it('Sol B1: OPENCLAW_CONFIG_PATH is an alias in another folder that links to the default file — could not be checked, no offer, nothing written or launched', async () => {
    healable();
    const alias = path.join(home, 'config-alias', 'openclaw.json');
    fs.mkdirSync(path.dirname(alias));
    fs.symlinkSync(path.join(home, '.openclaw', 'openclaw.json'), alias);
    process.env.OPENCLAW_CONFIG_PATH = alias;
    const { row, result } = await refusedBoth();
    const why = 'OPENCLAW_CONFIG_PATH names ~/.openclaw/openclaw.json through another path, and OpenClaw takes its plugin folders from the folder that path is in';
    expect(row.message).toBe(`managed pins could not be checked: ${why}${SCOPE_TAIL}`);
    expect(result.message).toBe(`The managed pins could not be checked, so nothing was changed: ${why}${SCOPE_TAIL}. ${INSPECT}`);
  });

  // ── item 2 (Sol B2) ──
  it.each([['consistent', CONSISTENT], ['drifting', DRIFT]] as const)('Sol B2: no openclaw.json, an index row and %s pins — could not be checked, no backup or rewrite, nothing launched', async (_name, manifest) => {
    healable(manifest);
    fs.unlinkSync(path.join(home, '.openclaw', 'openclaw.json'));
    const { row, result } = await refusedBoth();
    const reason = '~/.openclaw/openclaw.json does not exist, so the plugin\'s policy and load paths cannot be certified, and OpenClaw\'s install index has an entry for this plugin';
    expect(row.message).toMatch(/^managed pins could not be checked: could not tell which copy OpenClaw selected: /);
    expect(row.message).toContain(reason);
    expect(result.message).toMatch(/could not tell which copy OpenClaw selected[:( ]/);
    expect(row.fix).toContain(INSPECT);
    expect(result.message).toContain(reason);
    expect(result.message).toMatch(new RegExp(`${INSPECT.replace(/[.*+?^${}()|[\]\\`]/g, '\\$&')}$`));
  });

  it.each([
    ['plugins.load.paths: null', { load: { paths: null } }, 'plugins.load.paths'],
    ['plugins.load: null', { load: null }, 'plugins.load'],
  ] as const)('Sol B2: %s is not "no load paths" — could not be checked', async (_name, extra, field) => {
    healable(CONSISTENT);
    openclawJson(true, extra);
    const { row, result } = await refusedBoth();
    const reason = `could not tell which copy OpenClaw selected: ~/.openclaw/openclaw.json has a \`${field}\` field this check cannot read`;
    expect(row.message).toBe(`managed pins could not be checked: ${reason}`);
    expect(result.message).toContain(reason);
  });

  it('control (Sol B2): no openclaw.json and nothing to inspect (no index, no copy, no record) — still the "not installed" skip', async () => {
    fs.mkdirSync(path.join(home, '.openclaw'), { recursive: true });
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row).toEqual({ label: ROW, status: 'info', message: 'skipped (realtime plugin not installed)' });
    expect(result.status).toBe('not-installed');
  });

  // ── item 3 (Sol B3) ──
  it('Sol B3: the index roster names a clean project and the install record a drifting one, same version — could not be checked', async () => {
    const roster = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), CONSISTENT);
    const record = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), DRIFT);
    openclawJson(true);
    writeIndex(roster.dir, SELF());
    const db = new Database(path.join(home, '.openclaw', 'state', 'openclaw.sqlite'));
    try {
      const { value_json } = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
      const data = JSON.parse(value_json);
      data.index.installRecords[ID].installPath = record.dir;
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(data));
    } finally {
      db.close();
    }
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    const { row, result } = await refusedBoth();
    const reason = 'OpenClaw\'s install index names two different folders for this plugin (its loaded list and its install record disagree)';
    expect(row.message).toContain(reason);
    expect(result.message).toContain(reason);
  });

  it('Sol B3: the post-install sample uses the same rule — a reinstall that leaves two folders in the index is failed, not healed', async () => {
    const p = matching(DRIFT, true);
    const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        const db = new Database(path.join(home, '.openclaw', 'state', 'openclaw.sqlite'));
        try {
          const { value_json } = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
          const data = JSON.parse(value_json);
          data.index.plugins[0].rootDir = other.dir;
          data.index.installRecords[ID].installPath = p.dir;
          db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(data));
        } finally {
          db.close();
        }
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but could not tell which copy OpenClaw selected — OpenClaw's install index names two different folders for this plugin/);
  });

  // ── item 4 (Sol B4) ──
  it('Sol B4: an index that exists but cannot be read — warn / failed, and `shieldcortex openclaw repair` exits 1; never info / not-installed', async () => {
    openclawJson(true);
    put(path.join(home, '.openclaw', 'state', 'openclaw.sqlite'), 'incomplete database');
    const { row, result } = await refusedBoth();
    const reason = 'OpenClaw\'s install index could not be read, so whether the plugin is installed, and which copy, is unknown';
    // r13 (Sol r11 SF2): the fixed state-read reason now follows in parentheses.
    expect(row.message).toBe(`managed pins could not be checked: could not tell which copy OpenClaw selected: ${reason} (the OpenClaw state database's header could not be read as a SQLite database in a journal mode this check reads)`);
    expect(result.message).toContain(reason);

    const { repairOpenClawPlugin } = await import('../openclaw.js');
    const out: string[] = [];
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => { out.push(a.map(String).join(' ')); });
    const prev = process.exitCode;
    process.exitCode = undefined;
    try {
      await repairOpenClawPlugin();
      expect(out.filter((l) => l.includes(reason))).toEqual([expect.stringMatching(/^ {2}✗ The managed pins could not be checked: /)]);
      expect(process.exitCode).toBe(1);
    } finally {
      process.exitCode = prev;
    }
  });

  it('Sol B4: no index, and the retired installs.json names a copy that exists OUTSIDE the default roots — could not be checked (the record vetoes "not installed", and selects nothing)', async () => {
    const checkout = path.join(home, 'dev', 'realtime');
    put(path.join(checkout, 'package.json'), pluginPackageText(SELF()));
    put(path.join(checkout, 'openclaw.plugin.json'), JSON.stringify({ id: ID, configSchema: {} }));
    baseConfig(checkout);
    const { row, result } = await refusedBoth();
    const reason = 'there is no OpenClaw install index, but the retired plugins/installs.json names a copy of it that exists';
    expect(row.message).toBe(`managed pins could not be checked: could not tell which copy OpenClaw selected: ${reason}`);
    expect(result.message).toContain(reason);
    expect(`${row.message}\n${row.fix}\n${result.message}`).not.toContain(checkout);
  });

  it('control (Sol B4): a readable index without a realtime row and a retired record naming a copy that is gone — still the skip', async () => {
    openclawJson(true);
    writeIndex(path.join(home, 'other-plugin'), '1.0.0');
    const db = new Database(path.join(home, '.openclaw', 'state', 'openclaw.sqlite'));
    try {
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify({
        revision: 1,
        index: nativeIndex({ generatedAtMs: 1, installRecords: { other: { source: 'npm', version: '1.0.0', installPath: path.join(home, 'other-plugin') } }, plugins: [{ pluginId: 'other', enabled: true, rootDir: path.join(home, 'other-plugin') }] }),
      }));
    } finally {
      db.close();
    }
    put(path.join(home, '.openclaw', 'plugins', 'installs.json'), JSON.stringify({ installRecords: { [ID]: { version: SELF(), installPath: path.join(home, 'gone') } } }));
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row).toEqual({ label: ROW, status: 'info', message: 'skipped (realtime plugin not installed)' });
    expect(result.status).toBe('not-installed');
  });

  // ── item 5 (Sol SF1, Opus SHOULD-FIX-1 / P1) ──
  /** Run `fn` as `sudo` from user alice, whose home is `userHome` (the getent lookup is the only launch). */
  const asSudoFrom = async <T,>(userHome: string, fn: () => Promise<T>): Promise<T> => {
    const launcher = tripwire.launchers.execFileSync;
    const original = launcher.getMockImplementation()!;
    __setManagedPinHomeProbeForTest(null); // the real invoking-user lookup (getent is the only launch)
    process.env.SUDO_USER = 'alice';
    launcher.mockImplementation(((cmd: string, args: string[]) => {
      if (cmd === 'getent' && args[0] === 'passwd' && args[1] === 'alice') return `alice:x:1000:1000::${userHome}:/bin/sh\n`;
      throw new Error(`tripwire: child_process.execFileSync(${JSON.stringify(cmd)}) must not run in this suite`);
    }) as never);
    try {
      return await fn();
    } finally {
      launcher.mockImplementation(original);
      expect(launcher.mock.calls.map((c) => c[0]).filter((c) => c !== 'getent')).toEqual([]);
      tripwire.reset();
      delete process.env.SUDO_USER;
    }
  };

  it('Opus P1: `sudo shieldcortex openclaw repair` (HOME is root\'s) with no OpenClaw under any home — main\'s "OpenClaw not detected", no exit code; doctor skips', async () => {
    const alice = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-r7-alice-'));
    try {
      const { repairOpenClawPlugin } = await import('../openclaw.js');
      const out: string[] = [];
      (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => { out.push(a.map(String).join(' ')); });
      const prev = process.exitCode;
      process.exitCode = undefined;
      try {
        await asSudoFrom(alice, async () => {
          await repairOpenClawPlugin();
          expect(out).toEqual(['OpenClaw not detected (~/.openclaw missing). Nothing to repair.']);
          expect(process.exitCode).toBeUndefined();
          expect(await checkOpenClawManagedPinDrift(home)).toEqual({ label: ROW, status: 'info', message: 'skipped (OpenClaw not detected)' });
        });
      } finally {
        process.exitCode = prev;
      }
    } finally {
      fs.rmSync(alice, { recursive: true, force: true });
    }
  });

  it('sudo with OpenClaw under the invoking user only — doctor (root\'s home) and the managed-pin step (the user\'s) both say could not be checked; nothing written or launched', async () => {
    const alice = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-r7-alice-'));
    try {
      // A drifting, index-selected host under alice's home.
      const aliceProject = path.join(alice, '.openclaw', 'npm', 'projects', 'drakon-systems-shieldcortex-realtime-aaa');
      const dir = path.join(aliceProject, 'node_modules', '@drakon-systems', 'shieldcortex-realtime');
      put(path.join(dir, 'package.json'), pluginPackageText(SELF()));
      put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(SELF()));
      put(path.join(aliceProject, 'package.json'), JSON.stringify(DRIFT));
      put(path.join(alice, '.openclaw', 'openclaw.json'), JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled: true } } } }));
      const before = fs.readFileSync(path.join(aliceProject, 'package.json'));
      fake.bin = path.join(alice, 'fake-bin', 'openclaw');
      const why = 'this command and OpenClaw may use different homes (HOME, the OS home and the invoking user\'s home are not all the same folder, as under sudo)';
      await asSudoFrom(alice, async () => {
        const row = await checkOpenClawManagedPinDrift(home);
        const result = await repairOpenClawManagedPins(alice, undefined, fake.deps);
        expect(row.status).toBe('warn');
        expect(row.message).toBe(`managed pins could not be checked: ${why}${SCOPE_TAIL}`);
        expect(result).toEqual({ status: 'failed', message: `The managed pins could not be checked, so nothing was changed: ${why}${SCOPE_TAIL}. ${INSPECT}` });
      });
      expect(fs.readFileSync(path.join(aliceProject, 'package.json'))).toEqual(before);
      expect(fake.lookups).toBe(0);
      expect(fake.runs).toEqual([]);
    } finally {
      fs.rmSync(alice, { recursive: true, force: true });
    }
  });

  // ── item 6 (Sol SF2, Opus NIT-3) ──
  it('Sol SF2: a version mismatch with clean pins says WHY the selection is unknown (fixed text, no path)', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), CONSISTENT);
    writeIndex(p.dir, SELF(), '0.0.1');
    baseConfig(p.dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).toBe('warn');
    expect(row.message).toBe('managed pins could not be checked: could not tell which copy OpenClaw selected: OpenClaw\'s install record names a different version from the copy it points to');
    expect(row.fix).toContain(INSPECT);
  });

  it('Sol SF2: drift on disk where the selection is unknown is not re-read (r25), never "will EOVERRIDE"; the refusal gives the read-only inspection and NO forced-install command', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    writeIndex(p.dir, SELF(), '0.0.1');
    baseConfig(p.dir);
    fake.bin = path.join(home, 'fake-bin', 'openclaw');
    const { row, result } = await refusedBoth();
    // r25 (Sol r23 B2): the unknown selection is the answer; main's resolver
    // no longer supplies a drifting stand-in manifest.
    expect(row.message).toBe('managed pins could not be checked: could not tell which copy OpenClaw selected: OpenClaw\'s install record names a different version from the copy it points to');
    expect(row.message).not.toMatch(/will EOVERRIDE/);
    expect(row.fix).toContain(INSPECT);
    expect(result.message).toBe(`The managed pins could not be checked: could not tell which copy OpenClaw selected: OpenClaw's install record names a different version from the copy it points to, so nothing was changed. Check it: \`shieldcortex openclaw status\`, then \`shieldcortex doctor\`. ${INSPECT}`);
    expect(result.message).not.toMatch(/openclaw plugins install/);
  });

  it('Opus NIT-3: a realtime-named managed project with no plugin build and no index row says "a managed npm project for it exists", not "a copy"', async () => {
    openclawJson(true);
    put(path.join(projects(), 'drakon-systems-shieldcortex-realtime-aaa', 'package.json'), JSON.stringify(CONSISTENT));
    const { row } = await refusedBoth();
    expect(row.message).toBe('managed pins could not be checked: could not tell which copy OpenClaw selected: there is no OpenClaw install index, but a managed npm project for it exists');
    expect(row.message).not.toMatch(/a copy of it/);
  });

  it('Sol SF2: a policy exclusion where the selection is ALSO unknown keeps the exclusion verdict, with the uncertainty reason and the inspection hint', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    writeIndex(p.dir, SELF(), '0.0.1');
    openclawJson(true, { deny: [ID] });
    const { row } = await refusedBoth();
    expect(row.message).toMatch(/^realtime plugin is excluded by OpenClaw's plugin policy \(plugins\.deny names it\)/);
    // r25 (Sol r23 B2): not measured (nothing re-read to convict).
    expect(row.message).toContain('; its managed pins were not checked: could not tell which copy OpenClaw selected: OpenClaw\'s install record names a different version from the copy it points to');
    expect(row.fix).toContain(INSPECT);
  });
});

/**
 * PR A r8 (seat r6): the WRITE path is pinned and checked — the children's
 * scope, one index answer, a contained projects folder, absence vs "could not
 * inspect", and refusal wording. Each regression fails on 69da800e by
 * assertion; the controls pass on both.
 */
describe('PR A r8: the write path is pinned and checked — child scope, one index answer, a contained projects folder, could-not-inspect, refusal wording', () => {
  const ROW = 'OpenClaw plugin pins';
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  /** Doctor makes no offer, the step fails, nothing is written, nothing is looked up or launched. */
  const refusedBoth = async (): Promise<{ row: Awaited<ReturnType<typeof checkOpenClawManagedPinDrift>>; result: Awaited<ReturnType<typeof repairOpenClawManagedPins>> }> => {
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row.label).toBe(ROW);
    expect(row.status).toBe('warn');
    expect(row.fix ?? '').not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).not.toMatch(/healed|re-enabled|Manifest reconciled/);
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
    return { row, result };
  };
  const notRoot = !(typeof process.getuid === 'function' && process.getuid() === 0);

  // ── item 1 (Sol B1) ──
  it('Sol B1: ~/.openclaw/.env points OpenClaw\'s state elsewhere — could not be checked: no offer, no write, no launch, not healed', async () => {
    matching(DRIFT);
    fake.bin = runner();
    const moved = path.join(home, 'other-state');
    put(path.join(home, '.openclaw', '.env'), `OPENCLAW_STATE_DIR=${moved}\n`);
    put(path.join(moved, 'openclaw.json'), JSON.stringify({ plugins: { enabled: false } }));
    expect(process.env.OPENCLAW_STATE_DIR).toBeUndefined();
    const { row, result } = await refusedBoth();
    const why = `~/.openclaw/.env, which OpenClaw's CLI loads at startup, sets OPENCLAW_STATE_DIR to a value other than the default${SCOPE_TAIL}`;
    expect(row.message).toBe(`managed pins could not be checked: ${why}`);
    expect(result.message).toBe(`The managed pins could not be checked, so nothing was changed: ${why}. ${INSPECT}`);
    expect(`${row.message}${result.message}`).not.toContain(moved);
  });

  it.each([
    ['~/.config/openclaw/gateway.env names a profile', ['.config', 'openclaw', 'gateway.env'], 'OPENCLAW_PROFILE=work\n', 'sets OPENCLAW_PROFILE to a value other than the default'],
    ['~/.openclaw/.env names another config (lower-case key, `export`, quoted)', ['.openclaw', '.env'], 'export openclaw_config_path="/srv/oc/openclaw.json"\n', 'sets OPENCLAW_CONFIG_PATH to a value other than the default'],
    ['~/.openclaw/.env sets a selector in a multi-line value', ['.openclaw', '.env'], 'NOTE="first\nOPENCLAW_STATE_DIR=/elsewhere"\n', 'names OpenClaw\'s home, state, config or profile setting in a form this check does not read'],
    ['~/.openclaw/.env sets a selector with `KEY: value`', ['.openclaw', '.env'], 'OPENCLAW_HOME: /srv\n', 'names OpenClaw\'s home, state, config or profile setting in a form this check does not read'],
  ] as const)('Sol B1: %s — could not be checked (cause override), doctor and repair agree', async (_name, file, text, tail) => {
    matching(DRIFT);
    fake.bin = runner();
    put(path.join(home, ...file), text);
    const label = file[0] === '.config' ? '~/.config/openclaw/gateway.env' : '~/.openclaw/.env';
    const scope = resolveManagedPinScope(home);
    expect(scope).toEqual({ state: 'unknown', cause: 'override', text: `${label}, which OpenClaw's CLI loads at startup, ${tail}${SCOPE_TAIL}` });
    await refusedBoth();
  });

  it('control (Sol B1): a dotenv that sets only the DEFAULT selectors, other keys and a commented-out override — still healed', async () => {
    matching(DRIFT);
    put(path.join(home, '.openclaw', '.env'), [
      '# OPENCLAW_STATE_DIR=/somewhere/else',
      'OPENCLAW_STATE_DIR=~/.openclaw',
      `export OPENCLAW_CONFIG_PATH='${path.join(home, '.openclaw', 'openclaw.json')}'`,
      'OPENCLAW_PROFILE=Default # same as unset',
      'OTHER_KEY="anything, $OPENCLAW_HOME is just text here"',
      '',
    ].join('\n'));
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') openclawJson(true);
      return ok();
    };
    expect(resolveManagedPinScope(home).state).toBe('ok');
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
  });

  it('Sol B1 (positive control): with no selector set anywhere, every OpenClaw child gets the four selectors SET to the certified values', async () => {
    matching(DRIFT, false);
    for (const k of ['OPENCLAW_STATE_DIR', 'OPENCLAW_CONFIG_PATH', 'OPENCLAW_PROFILE']) expect(process.env[k]).toBeUndefined();
    const seen: Array<Record<string, string | undefined>> = [];
    const result = await repairOpenClawManagedPins(home, undefined, {
      resolveOpenClawBin: runner,
      runOpenClaw: (_bin, args, options) => {
        seen.push(Object.fromEntries(['HOME', 'OPENCLAW_HOME', 'OPENCLAW_STATE_DIR', 'OPENCLAW_CONFIG_PATH', 'OPENCLAW_PROFILE'].map((k) => [k, options.env[k]])));
        if (args[1] === 'enable') openclawJson(true);
        return ok();
      },
    });
    const want = {
      HOME: home,
      OPENCLAW_HOME: home,
      OPENCLAW_STATE_DIR: path.join(home, '.openclaw'),
      OPENCLAW_CONFIG_PATH: path.join(home, '.openclaw', 'openclaw.json'),
      OPENCLAW_PROFILE: 'default',
    };
    expect(seen).toEqual([want, want]);
    expect(result.status).toBe('healed');
  });

  // ── item 2 (Sol B2) ──
  const editIndex = (edit: (index: { plugins: Array<Record<string, unknown>>; installRecords: Record<string, Record<string, unknown>> }) => void): void => {
    const db = new Database(path.join(home, '.openclaw', 'state', 'openclaw.sqlite'));
    try {
      const { value_json } = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
      const data = JSON.parse(value_json);
      edit(data.index);
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(data));
    } finally {
      db.close();
    }
  };

  it.each([['clean', CONSISTENT], ['drifting', DRIFT]] as const)('Sol B2: a second roster entry for the plugin names a different project (%s pins in the first) — could not be checked, nothing written', async (_name, pins) => {
    matching(pins);
    const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), DRIFT);
    editIndex((index) => index.plugins.push(rosterRow({ pluginId: ID, enabled: true, rootDir: other.dir })));
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    const reason = 'OpenClaw\'s install index lists this plugin more than once';
    expect(row.message).toContain(reason);
    expect(result.message).toContain(reason);
  });

  it('Sol B2: a newer retired index table disagrees with the current machine-state row — could not be checked (never chosen by timestamp)', async () => {
    const active = matching(DRIFT);
    const old = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    const db = new Database(path.join(home, '.openclaw', 'state', 'openclaw.sqlite'));
    try {
      db.prepare('CREATE TABLE installed_plugin_index (index_key TEXT PRIMARY KEY, install_records_json TEXT, plugins_json TEXT, warning TEXT, generated_at_ms INTEGER)').run();
      db.prepare('INSERT INTO installed_plugin_index VALUES (?, ?, ?, NULL, 2)').run('installed-plugin-index',
        JSON.stringify({ [ID]: { source: 'npm', installPath: old.dir, version: SELF() } }),
        JSON.stringify([{ pluginId: ID, rootDir: old.dir, enabled: true }]));
    } finally {
      db.close();
    }
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    const reason = 'a retired copy of OpenClaw\'s install index is also stored and names a different folder for this plugin, so which copy OpenClaw uses is unknown';
    expect(row.message).toContain(reason);
    expect(result.message).toContain(reason);
    expect(fs.readFileSync(path.join(active.root, 'package.json'), 'utf8')).toBe(JSON.stringify(DRIFT));
  });

  it('Sol B2: the post-install sample uses the same rule — a reinstall that leaves a second roster entry is failed, not healed', async () => {
    matching(DRIFT);
    const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') editIndex((index) => index.plugins.push(rosterRow({ pluginId: ID, enabled: true, rootDir: other.dir })));
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but could not tell which copy OpenClaw selected — OpenClaw's install index lists this plugin more than once/);
  });

  // ── item 3 (Sol B3) ──
  it('Sol B3: npm/projects moved outside the default npm root and linked back — could not be checked: no offer, no write, no launch', async () => {
    const p = matching(DRIFT);
    const moved = path.join(home, 'other', 'projects');
    fs.mkdirSync(path.dirname(moved), { recursive: true });
    fs.renameSync(projects(), moved);
    fs.symlinkSync(moved, projects());
    fake.bin = runner();
    const before = fs.readFileSync(path.join(p.root, 'package.json'), 'utf8');
    const { row, result } = await refusedBoth();
    const reason = 'OpenClaw\'s managed npm projects folder is not physically inside its managed npm folder (it is linked elsewhere)';
    expect(row.message).toContain(reason);
    expect(result.message).toContain(reason);
    expect(fs.readFileSync(path.join(p.root, 'package.json'), 'utf8')).toBe(before);
  });

  it('control (Sol B3): a symlinked HOME (both sides real-pathed) still heals', async () => {
    const real = home;
    const link = `${real}-link`;
    fs.symlinkSync(real, link);
    try {
      home = link;
      process.env.HOME = link;
      (os.homedir as unknown as jest.Mock).mockReturnValue(link);
      matching(DRIFT);
      fake.bin = runner();
      fake.onRun = (args) => {
        if (args[1] === 'install') openclawJson(true);
        return ok();
      };
      expect((await checkOpenClawManagedPinDrift(link)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
      const result = await repairOpenClawManagedPins(link, undefined, fake.deps);
      expect(result.status).toBe('healed');
    } finally {
      home = real;
      fs.unlinkSync(link);
    }
  });

  // ── item 4 (Sol B4, Opus NIT-1) ──
  (notRoot ? it : it.skip)('Sol B4: the default home cannot be inspected (mode-000 parent of a real config) — doctor warns (not info), the repair fails', async () => {
    const blocked = path.join(home, 'blocked');
    put(path.join(blocked, '.openclaw', 'openclaw.json'), '{}');
    fs.chmodSync(blocked, 0o000);
    (os.homedir as unknown as jest.Mock).mockReturnValue(blocked);
    process.env.HOME = blocked;
    try {
      const row = await checkOpenClawManagedPinDrift(blocked);
      const result = await repairOpenClawManagedPins(blocked, undefined, fake.deps);
      // The first probe to meet the access error answers (the startup dotenv
      // under ~/.openclaw here; doctor's own ~/.openclaw probe otherwise) —
      // either way "could not be checked", never the "not detected" skip.
      expect(row.status).toBe('warn');
      expect(row.message).toMatch(/^managed pins could not be checked: ~\/\.openclaw(\/\.env, which OpenClaw's CLI loads at startup,)? could not be (read|inspected)/);
      expect(row.message).not.toMatch(/skipped|not detected/);
      expect(row.fix).toContain(INSPECT);
      expect(result.status).toBe('failed');
      expect(fake.runs).toEqual([]);
    } finally {
      fs.chmodSync(blocked, 0o700);
    }
  });

  (notRoot ? it : it.skip)('Sol B4 / Opus NIT-1: homes that disagree where one home\'s ~/.openclaw cannot be inspected — unknown, never "not detected"', () => {
    __setManagedPinHomeProbeForTest(null); // the real probes
    const other = path.join(home, 'blocked-home');
    fs.mkdirSync(path.join(other, '.openclaw'), { recursive: true });
    fs.chmodSync(other, 0o000);
    try {
      expect(resolveManagedPinScope(other)).toEqual({
        state: 'unknown',
        cause: 'home',
        text: `this command and OpenClaw may use different homes (HOME, the OS home and the invoking user's home are not all the same folder, as under sudo), and whether OpenClaw is under one of them could not be checked${SCOPE_TAIL}`,
      });
    } finally {
      fs.chmodSync(other, 0o700);
    }
  });

  (notRoot ? it : it.skip)('Sol B4: under sudo, the invoking user\'s home cannot be inspected — doctor says could not be checked, no offer', async () => {
    matching(DRIFT);
    const parent = path.join(home, 'locked');
    fs.mkdirSync(path.join(parent, 'alice'), { recursive: true });
    fs.chmodSync(parent, 0o000);
    const launcher = tripwire.launchers.execFileSync;
    const original = launcher.getMockImplementation()!;
    __setManagedPinHomeProbeForTest(null);
    process.env.SUDO_USER = 'alice';
    launcher.mockImplementation(((cmd: string, args: string[]) => {
      if (cmd === 'getent' && args[0] === 'passwd' && args[1] === 'alice') return `alice:x:1000:1000::${path.join(parent, 'alice')}:/bin/sh\n`;
      throw new Error(`tripwire: child_process.execFileSync(${JSON.stringify(cmd)}) must not run in this suite`);
    }) as never);
    try {
      const row = await checkOpenClawManagedPinDrift(home);
      expect(row.status).toBe('warn');
      expect(row.message).toBe(`managed pins could not be checked: the invoking user's home could not be determined (a folder it depends on could not be inspected)${SCOPE_TAIL}`);
      expect(row.fix ?? '').not.toMatch(/shieldcortex openclaw repair/);
    } finally {
      launcher.mockImplementation(original);
      expect(launcher.mock.calls.map((c) => c[0]).filter((c) => c !== 'getent')).toEqual([]);
      tripwire.reset();
      delete process.env.SUDO_USER;
      fs.chmodSync(parent, 0o700);
    }
  });

  it('Sol B4: a dangling index row and a retired record naming a live copy OUTSIDE the default roots — could not be checked, not "not installed"', async () => {
    const copy = path.join(home, 'old-plugins', 'realtime');
    put(path.join(copy, 'package.json'), pluginPackageText(SELF()));
    put(path.join(copy, 'openclaw.plugin.json'), JSON.stringify({ id: ID, configSchema: {} }));
    writeIndex(path.join(home, 'gone'), SELF());
    baseConfig(copy);
    const { row, result } = await refusedBoth();
    const reason = 'could not tell which copy OpenClaw selected: OpenClaw\'s install index names a copy of this plugin that is gone, but the retired plugins/installs.json names a copy of it that exists';
    expect(row.message).toBe(`managed pins could not be checked: ${reason}`);
    expect(result.message).toContain(reason);
    expect(`${row.message}\n${row.fix}\n${result.message}`).not.toContain(copy);
  });

  // ── item 5 (Sol SHOULD-FIX) ──
  /** Which copy is selected is unknown (the record's version differs), and a drifting project convicts. */
  const unknownSelectionWithDrift = (): { root: string; dir: string } => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    writeIndex(p.dir, SELF(), '0.0.1');
    return p;
  };
  const SELECTION = 'could not tell which copy OpenClaw selected: OpenClaw\'s install record names a different version from the copy it points to';

  it('Sol SF: a policy exclusion with a convicting manifest and an unknown selection — the step keeps the exclusion, says what could not be checked, ends with the inspection, suggests no config change', async () => {
    unknownSelectionWithDrift();
    openclawJson(true, { deny: [ID] });
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    expect(result.message).toBe(`OpenClaw's plugin policy excludes the plugin (plugins.deny names it); repair does not override that, so nothing was changed. Also, ${SELECTION}. ${INSPECT}`);
    expect(row.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair does not override OpenClaw's plugin policy. ${INSPECT}`);
    expect(`${row.fix}\n${result.message}`).not.toMatch(/Change ~\/\.openclaw\/openclaw\.json|change ~\/\.openclaw\/openclaw\.json/);
  });

  it('Sol SF: this CLI\'s version cannot be read and the selection is unknown — no (unpinned) install suggestion; what could not be checked, then the inspection', async () => {
    unknownSelectionWithDrift();
    openclawJson(true);
    fake.bin = runner();
    const selfPkg = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..', '..', 'package.json');
    const realRead = fs.readFileSync;
    jest.spyOn(fs, 'readFileSync').mockImplementation(((file: fs.PathOrFileDescriptor, ...rest: unknown[]) =>
      typeof file === 'string' && path.resolve(file) === selfPkg ? '{"version":"not-a-version"}' : (realRead as (...a: unknown[]) => unknown)(file, ...rest)) as never);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    // r25 (Sol r23 B2): with the selection unknown no stand-in manifest is
    // read, so the step stops at "could not be checked" before the version.
    expect(result).toEqual({ status: 'failed', message: `The managed pins could not be checked: ${SELECTION}, so nothing was changed. Check it: \`shieldcortex openclaw status\`, then \`shieldcortex doctor\`. ${INSPECT}` });
    expect(result.message).not.toMatch(/openclaw plugins install/);
    expect(fake.runs).toEqual([]);
  });

  it('Sol SF: the not-plain manifest refusal advertises no install; it ends with the inspection', async () => {
    const p = matching(DRIFT);
    const other = project('other-managed-project', SELF(), CONSISTENT);
    fs.unlinkSync(path.join(p.root, 'package.json'));
    fs.symlinkSync(path.join(other.root, 'package.json'), path.join(p.root, 'package.json'));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toBe(`The managed project's package.json is not a plain file in the folder holding the copy OpenClaw selected (it is a link, or not a regular file), so nothing was changed. ${INSPECT}`);
    expect(fake.runs).toEqual([]);
  });

  it('Sol SF: a target the step cannot bind (the project folder\'s real path cannot be read) — no install suggestion in the step, the inspection in both', async () => {
    // r25 (Sol r23 B2): main's disk resolver no longer binds (a newer leftover
    // used to make the folders "disagree"); the target is unbound when the
    // project folder's real path cannot be read (EIO) at the bind.
    const selected = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    writeIndex(selected.dir, SELF());
    baseConfig('');
    const real = fs.realpathSync;
    const root = real(selected.root);
    jest.spyOn(fs, 'realpathSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      if (String(q) === root) throw Object.assign(new Error('EIO'), { code: 'EIO' });
      return (real as (...a: unknown[]) => unknown)(q, ...rest);
    }) as typeof fs.realpathSync);
    fake.bin = runner();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).not.toMatch(/openclaw plugins install/);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(row.fix ?? '').not.toMatch(/`shieldcortex openclaw repair`/);
    expect(row.fix).toMatch(new RegExp(`${INSPECT.replace(/[.*+?^${}()|[\]\\`]/g, '\\$&')}$`));
    expect(fake.runs).toEqual([]);
  });

  it('Sol residual: a reinstall that leaves the index naming a gone copy — the post-install summary prints no host path for that copy', async () => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') fs.rmSync(p.dir, { recursive: true, force: true });
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    // r12 (Sol r10 SF1): the managed project is checked before any version advice, so the gone copy
    // now ends on the doubt path (was: "Reinstall exited 0, but the copy OpenClaw's install index roster
    // and install index record name is not on disk — expected v…").
    expect(result.message).toMatch(/^Reinstall exited 0, but the managed pins could not be verified afterwards: /);
    expect(result.message).toContain(INSPECT);
    expect(result.message).not.toMatch(/openclaw plugins install/);
    expect(result.message).not.toContain(p.dir);
  });
});

describe('PR A r9: the write path, continued — a private database copy, no container routing, exactly one roster entry, unread dotenv characters', () => {
  const ROW = 'OpenClaw plugin pins';
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const stateDir = (): string => path.join(home, '.openclaw', 'state');
  const dbFile = (): string => path.join(stateDir(), 'openclaw.sqlite');
  /** Doctor makes no offer, the step fails, nothing is written, nothing is looked up or launched. */
  const refusedBoth = async (): Promise<{ row: Awaited<ReturnType<typeof checkOpenClawManagedPinDrift>>; result: Awaited<ReturnType<typeof repairOpenClawManagedPins>> }> => {
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row.label).toBe(ROW);
    expect(row.status).toBe('warn');
    expect(row.fix ?? '').not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).not.toMatch(/healed|re-enabled|Manifest reconciled/);
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
    return { row, result };
  };
  const editIndex = (edit: (index: { plugins: Array<Record<string, unknown>>; installRecords: Record<string, Record<string, unknown>> }) => void): void => {
    const db = new Database(dbFile());
    try {
      const { value_json } = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
      const data = JSON.parse(value_json);
      edit(data.index);
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(data));
    } finally {
      db.close();
    }
  };
  /** Switch the fixture database to WAL mode; closing the last connection leaves no -wal/-shm beside it. */
  const toWal = (): void => {
    const db = new Database(dbFile());
    try {
      expect(db.pragma('journal_mode = WAL', { simple: true })).toBe('wal');
    } finally {
      db.close();
    }
    expect(fs.readdirSync(stateDir())).toEqual(['openclaw.sqlite']);
  };
  /** The state folder's listing and the database's mtime, before and after each phase. */
  const untouched = (listing: string[], mtimeMs: number, before: Map<string, string>): void => {
    expect(fs.readdirSync(stateDir()).sort()).toEqual(listing);
    expect(fs.statSync(dbFile()).mtimeMs).toBe(mtimeMs);
    expect(snapshot()).toEqual(before);
  };

  // ── item 1 (Sol B1) ──
  it.each([
    ['the index row cannot be read', (): void => {
      const db = new Database(dbFile());
      try {
        db.prepare('UPDATE config_machine_state SET value_json = ?').run('not json');
      } finally {
        db.close();
      }
    }, 'OpenClaw\'s install index could not be read'],
    ['the index lists the plugin twice', (): void => {
      const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
      editIndex((index) => index.plugins.push(rosterRow({ pluginId: ID, enabled: true, rootDir: other.dir })));
    }, 'OpenClaw\'s install index lists this plugin more than once'],
  ] as const)('Sol B1: a WAL-mode database with no -wal/-shm beside it, %s — doctor and the refused step create no file beside it and leave its mtime alone', async (_name, arrange, reason) => {
    matching(DRIFT);
    arrange();
    toWal();
    fake.bin = runner();
    const listing = fs.readdirSync(stateDir()).sort();
    const mtimeMs = fs.statSync(dbFile()).mtimeMs;
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    untouched(listing, mtimeMs, before);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    untouched(listing, mtimeMs, before);
    expect(row.status).toBe('warn');
    expect(row.message).toContain(reason);
    expect(row.fix ?? '').not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(reason);
    expect(fake.runs).toEqual([]);
  });

  it('Sol B1: a healthy WAL-mode database — doctor still reads the index (it offers the repair) and creates no file beside it', async () => {
    matching(DRIFT);
    toWal();
    const listing = fs.readdirSync(stateDir()).sort();
    const mtimeMs = fs.statSync(dbFile()).mtimeMs;
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    untouched(listing, mtimeMs, before);
    expect(row.status).toBe('warn');
    expect(row.fix).toMatch(/^Run `shieldcortex openclaw repair`/);
  });

  it('Sol B1: a write still in the live -wal (not yet checkpointed) is read from the private copy, and the live -wal/-shm are left as they were', async () => {
    matching(DRIFT);
    const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    const writer = new Database(dbFile());
    try {
      expect(writer.pragma('journal_mode = WAL', { simple: true })).toBe('wal');
      writer.pragma('wal_autocheckpoint = 0');
      const { value_json } = writer.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
      const data = JSON.parse(value_json);
      data.index.plugins.push(rosterRow({ pluginId: ID, enabled: true, rootDir: other.dir }));
      writer.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(data));
      expect(fs.readdirSync(stateDir()).sort()).toEqual(['openclaw.sqlite', 'openclaw.sqlite-shm', 'openclaw.sqlite-wal']);
      fake.bin = runner();
      const { row, result } = await refusedBoth();
      const reason = 'OpenClaw\'s install index lists this plugin more than once';
      expect(row.message).toContain(reason);
      expect(result.message).toContain(reason);
    } finally {
      writer.close();
    }
  });

  // ── item 2 (Sol B2) ──
  const CONTAINER = 'which makes OpenClaw\'s CLI run its commands inside a container instead of on this host';

  it('Sol B2: OPENCLAW_CONTAINER set in this environment — could not be checked: no offer, no write, no launch, not healed', async () => {
    matching(DRIFT);
    fake.bin = runner();
    process.env.OPENCLAW_CONTAINER = 'x';
    const { row, result } = await refusedBoth();
    const why = `OPENCLAW_CONTAINER is set, ${CONTAINER}${SCOPE_TAIL}`;
    expect(resolveManagedPinScope(home)).toEqual({ state: 'unknown', cause: 'override', text: why });
    expect(row.message).toBe(`managed pins could not be checked: ${why}`);
    expect(result.message).toBe(`The managed pins could not be checked, so nothing was changed: ${why}. ${INSPECT}`);
  });

  it('Sol B2: OPENCLAW_CONTAINER set in ~/.openclaw/.env — could not be checked: no offer, no write, no launch, not healed', async () => {
    matching(DRIFT);
    fake.bin = runner();
    put(path.join(home, '.openclaw', '.env'), 'OPENCLAW_CONTAINER=x\n');
    expect(process.env.OPENCLAW_CONTAINER).toBeUndefined();
    const { row, result } = await refusedBoth();
    const why = `~/.openclaw/.env, which OpenClaw's CLI loads at startup, sets OPENCLAW_CONTAINER, ${CONTAINER}${SCOPE_TAIL}`;
    expect(row.message).toBe(`managed pins could not be checked: ${why}`);
    expect(result.message).toBe(`The managed pins could not be checked, so nothing was changed: ${why}. ${INSPECT}`);
  });

  it('Sol B2 (positive control): OPENCLAW_CONTAINER present but empty (OpenClaw reads it as unset) — healed, and no OpenClaw child gets the key at all', async () => {
    matching(DRIFT, false);
    process.env.OPENCLAW_CONTAINER = '';
    const seen: boolean[] = [];
    const result = await repairOpenClawManagedPins(home, undefined, {
      resolveOpenClawBin: runner,
      runOpenClaw: (_bin, args, options) => {
        seen.push('OPENCLAW_CONTAINER' in options.env);
        if (args[1] === 'enable') openclawJson(true);
        return ok();
      },
    });
    expect(seen).toEqual([false, false]);
    expect(result.status).toBe('healed');
  });

  // ── item 3 (Sol B3) ──
  const NO_ROSTER = 'OpenClaw\'s install index has an install record for this plugin but does not list it among its plugins';

  it('Sol B3: an install record with no roster entry — could not be checked: no offer, no write, no launch', async () => {
    const p = matching(DRIFT);
    editIndex((index) => {
      index.plugins.length = 0;
    });
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    expect(row.message).toContain(NO_ROSTER);
    expect(result.message).toContain(NO_ROSTER);
    expect(fs.readFileSync(path.join(p.root, 'package.json'), 'utf8')).toBe(JSON.stringify(DRIFT));
  });

  it('Sol B3: the post-install sample uses the same rule — a reinstall that leaves only the install record is failed, not healed', async () => {
    matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        editIndex((index) => {
          index.plugins.length = 0;
        });
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(new RegExp(`^Reinstall exited 0, but could not tell which copy OpenClaw selected — ${NO_ROSTER.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  });

  // ── item 4 (Opus BLOCKER-1) ──
  it.each([
    ['comment_LS: a U+2028 inside a comment line starts an OPENCLAW_STATE_DIR assignment for OpenClaw', '# note\u2028OPENCLAW_STATE_DIR=/tmp/elsewhere\n'],
    ['comment_PS: a U+2029 inside a comment line starts an OPENCLAW_PROFILE assignment for OpenClaw', '# note\u2029OPENCLAW_PROFILE=work\n'],
    ['a NUL in a file that names no OpenClaw setting', 'OTHER_KEY=a\u0000b\n'],
  ] as const)('Opus BLOCKER-1: ~/.openclaw/.env holds %s — could not be checked: no offer, no write, no launch, not healed', async (_name, text) => {
    matching(DRIFT);
    fake.bin = runner();
    put(path.join(home, '.openclaw', '.env'), text);
    const why = `~/.openclaw/.env, which OpenClaw's CLI loads at startup, contains a line separator or control character this check does not read, so whether it moves OpenClaw's home, state, config or profile, or where its commands run, is unknown${SCOPE_TAIL}`;
    expect(resolveManagedPinScope(home)).toEqual({ state: 'unknown', cause: 'override', text: why });
    const { row, result } = await refusedBoth();
    expect(row.message).toBe(`managed pins could not be checked: ${why}`);
    expect(result.message).toBe(`The managed pins could not be checked, so nothing was changed: ${why}. ${INSPECT}`);
  });

  // ── item 5 (Opus NIT-1) ──
  it.each([['ShieldCortex-Realtime'], [' shieldcortex-realtime']] as const)('Opus NIT-1: the only index entry for the plugin is written %j (no record) and its copy is outside the default roots — could not be checked, not "not installed"', async (pluginId) => {
    const copy = path.join(home, 'elsewhere', 'realtime');
    put(path.join(copy, 'package.json'), pluginPackageText(SELF()));
    put(path.join(copy, 'openclaw.plugin.json'), pluginManifestText(SELF()));
    writeIndex(copy, SELF());
    editIndex((index) => {
      index.installRecords = {};
      index.plugins[0].pluginId = pluginId;
    });
    openclawJson(true);
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    const reason = 'OpenClaw\'s install index lists this plugin under a differently written id';
    expect(row.message).toContain(reason);
    expect(result.message).toContain(reason);
    expect(`${row.message}\n${result.message}`).not.toContain(copy);
  });
});

describe('PR A r10: a committed index only, the authoritative store, the canonical legacy key, the scope after the install, exclusion with unknown evidence', () => {
  const ROW = 'OpenClaw plugin pins';
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const dbFile = (): string => path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  /** Doctor makes no offer and never passes, the step fails, nothing is written, looked up or launched. */
  const refusedBoth = async (): Promise<{ row: Awaited<ReturnType<typeof checkOpenClawManagedPinDrift>>; result: Awaited<ReturnType<typeof repairOpenClawManagedPins>> }> => {
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row.label).toBe(ROW);
    expect(row.status).toBe('warn');
    expect(row.fix ?? '').not.toMatch(/shieldcortex openclaw repair/);
    expect(result.status).toBe('failed');
    expect(result.message).not.toMatch(/healed|re-enabled|Manifest reconciled|Nothing to reconcile/);
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
    return { row, result };
  };

  // ── item 1 (Opus BLOCKER-1 = Sol BLOCKER 1) ──
  /** Leave the state DB as a writer that died mid-transaction would: the index moved to `uncommitted`, a hot -journal beside it (Opus r8 probe). */
  const hotJournal = (uncommitted: string): void => {
    const w = new Database(dbFile());
    let dbBytes: Buffer;
    let jBytes: Buffer;
    try {
      expect(w.pragma('journal_mode', { simple: true })).toBe('delete');
      w.exec('CREATE TABLE pad (x BLOB)');
      w.pragma('cache_size = 1');
      w.exec('BEGIN');
      const { value_json } = w.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
      const data = JSON.parse(value_json);
      data.index.plugins[0].rootDir = uncommitted;
      data.index.installRecords[ID].installPath = uncommitted;
      w.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(data));
      const ins = w.prepare('INSERT INTO pad VALUES (randomblob(4000))');
      for (let i = 0; i < 400; i += 1) ins.run();
      dbBytes = fs.readFileSync(dbFile());
      jBytes = fs.readFileSync(`${dbFile()}-journal`);
      w.exec('ROLLBACK');
    } finally {
      w.close();
    }
    fs.writeFileSync(dbFile(), dbBytes!);
    fs.writeFileSync(`${dbFile()}-journal`, jBytes!);
    // What OpenClaw reads (a read-write open rolls the hot journal back), on a throwaway copy.
    const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-r10-native-'));
    try {
      fs.copyFileSync(dbFile(), path.join(scratch, 'o.sqlite'));
      fs.copyFileSync(`${dbFile()}-journal`, path.join(scratch, 'o.sqlite-journal'));
      const n = new Database(path.join(scratch, 'o.sqlite'));
      try {
        const seen = JSON.parse((n.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string }).value_json).index.installRecords[ID].installPath;
        expect(seen).not.toBe(uncommitted);
      } finally {
        n.close();
      }
    } finally {
      fs.rmSync(scratch, { recursive: true, force: true });
    }
  };
  const JOURNAL = 'a rollback journal is beside the OpenClaw state database (a write to it is in progress or was interrupted), so what it has committed could not be read';
  /** The fixed reason both callers give for an index read that did not succeed. */
  const UNREAD = 'OpenClaw\'s install index could not be read, so whether the plugin is installed, and which copy, is unknown';

  it('Opus BLOCKER-1: a hot rollback journal (committed index → `aaa`, drifting; uncommitted → `bbb`, consistent) — could not be checked: never pass or clean, no write, no launch', async () => {
    const a = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    const b = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    writeIndex(a.dir, SELF());
    openclawJson(true);
    hotJournal(b.dir);
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    expect(row.message).toContain(UNREAD);
    expect(result.message).toContain(UNREAD);
    expect(readInstallIndexLayouts(home)).toEqual({ state: 'unreadable', why: JOURNAL });
    expect(fs.existsSync(`${dbFile()}-journal`)).toBe(true);
  });

  it('Opus BLOCKER-1: any rollback journal beside the database, even one that is not hot — could not be checked', async () => {
    matching(CONSISTENT);
    fs.writeFileSync(`${dbFile()}-journal`, '');
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    expect(row.message).toContain(UNREAD);
    expect(result.message).toContain(UNREAD);
    expect(readInstallIndexLayouts(home)).toEqual({ state: 'unreadable', why: JOURNAL });
  });

  it('Opus BLOCKER-1 (hardening): a rollback-mode database with a stray -wal beside it — the journal mode disagrees with the files, could not be checked', async () => {
    matching(CONSISTENT);
    fs.writeFileSync(`${dbFile()}-wal`, '');
    fake.bin = runner();
    const reason = 'the OpenClaw state database\'s journal mode does not match the files beside it, so what it has committed could not be read';
    const { row, result } = await refusedBoth();
    expect(row.message).toContain(UNREAD);
    expect(result.message).toContain(UNREAD);
    expect(readInstallIndexLayouts(home)).toEqual({ state: 'unreadable', why: reason });
  });

  // ── item 2 (Sol BLOCKER 2a) ──
  // r11 (Opus r9 NIT-2): the text names the rule's real breadth (was "sets OpenClaw's shared-state database (…) to something other than the SQLite default, or in a form this check does not read").
  const BACKEND = 'sets database.engine or database.families.state.engine to something other than sqlite (either one, even when the other says sqlite), or writes the database section in a form this check does not read, so the install index this check reads may not be the one OpenClaw uses';

  it.each([
    ['database.engine: "postgres"', { engine: 'postgres' }],
    ['database.families.state.engine: "postgres"', { families: { state: { engine: 'postgres' } } }],
  ] as const)('Sol BLOCKER 2a: %s with a healthy, consistent SQLite index — could not be checked: never pass or clean, no write', async (_name, database) => {
    matching(CONSISTENT);
    openclawJson(true, {});
    const cfg = JSON.parse(fs.readFileSync(path.join(home, '.openclaw', 'openclaw.json'), 'utf8'));
    put(path.join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ ...cfg, database }));
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    expect(row.message).toContain(BACKEND);
    expect(result.message).toContain(BACKEND);
  });

  it('Sol BLOCKER 2a: a PostgreSQL state store and NO SQLite file — could not be checked, not "not installed"', async () => {
    put(path.join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled: true } } }, database: { engine: 'postgres' } }));
    expect(fs.existsSync(dbFile())).toBe(false);
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    expect(row.message).toContain(BACKEND);
    expect(result.status).not.toBe('not-installed');
    expect(result.message).toContain(BACKEND);
  });

  it('control (Sol BLOCKER 2a): an explicit `database.engine: "sqlite"` and `families.state.engine: "sqlite"` — still healed', async () => {
    matching(DRIFT);
    const cfg = JSON.parse(fs.readFileSync(path.join(home, '.openclaw', 'openclaw.json'), 'utf8'));
    put(path.join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ ...cfg, database: { engine: 'sqlite', families: { state: { engine: 'sqlite' } } } }));
    fake.bin = runner();
    fake.onRun = (args) => {
      // r14: at the root, as before the install (it was written under `plugins`, which OpenClaw's schema rejects).
      if (args[1] === 'install') put(path.join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ ...cfg, database: { engine: 'sqlite', families: { state: { engine: 'sqlite' } } } }));
      return ok();
    };
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
  });

  // ── item 3 (Sol BLOCKER 2b) ──
  it('Sol BLOCKER 2b: a keyless retired index table (no index_key column) as the only index — could not be checked, no write', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    fs.mkdirSync(path.dirname(dbFile()), { recursive: true });
    const db = new Database(dbFile());
    try {
      db.prepare('CREATE TABLE installed_plugin_index (install_records_json TEXT, plugins_json TEXT, warning TEXT, generated_at_ms INTEGER)').run();
      db.prepare('INSERT INTO installed_plugin_index VALUES (?, ?, NULL, 1)').run(
        JSON.stringify({ [ID]: { source: 'npm', installPath: p.dir, version: SELF() } }),
        JSON.stringify([{ pluginId: ID, rootDir: p.dir, enabled: true }]),
      );
    } finally {
      db.close();
    }
    openclawJson(true);
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    const reason = 'the retired install index table holds an index under a key OpenClaw does not read';
    expect(row.message).toContain(reason);
    expect(result.message).toContain(reason);
    expect(fs.readFileSync(path.join(p.root, 'package.json'), 'utf8')).toBe(JSON.stringify(DRIFT));
  });

  // ── item 4 (Sol BLOCKER 3) ──
  it('Sol BLOCKER 3: a startup file that changes during the install (the child writes ~/.openclaw/.env) — failed, not healed; files changed, the backup is kept', async () => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') put(path.join(home, '.openclaw', '.env'), `OPENCLAW_STATE_DIR=${path.join(home, 'elsewhere')}\n`);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but the managed pins could not be checked afterwards: ~\/\.openclaw\/\.env, which OpenClaw's CLI loads at startup, sets OPENCLAW_STATE_DIR to a value other than the default/);
    expect(result.message).toContain('Files were changed by this run; the manifest backup was written to');
    expect(result.message).not.toMatch(/nothing was changed|healed/);
    expect(result.message).toContain(INSPECT);
    const backups = fs.readdirSync(p.root).filter((f) => f.startsWith('package.json.repair-backup-'));
    expect(backups).toHaveLength(1);
    expect(JSON.parse(fs.readFileSync(path.join(p.root, backups[0]), 'utf8'))).toEqual(DRIFT);
  });

  // ── item 5 (Sol SHOULD-FIX) ──
  const unreadableExcluded = (): void => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), '{ not json');
    writeIndex(p.dir, SELF());
    openclawJson(true, { deny: [ID] });
  };

  it('Sol SHOULD-FIX (doctor): an excluded plugin whose selected manifest cannot be read — both facts, the read-only inspection, no config change, no offer', async () => {
    unreadableExcluded();
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).toBe('warn');
    expect(row.message).toMatch(/^realtime plugin is excluded by OpenClaw's plugin policy \(plugins\.deny names it\); its managed pins were not checked: the package\.json of the managed project of the copy OpenClaw selected /);
    expect(row.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair does not override OpenClaw's plugin policy. ${INSPECT}`);
    expect(row.fix ?? '').not.toMatch(/change ~\/\.openclaw\/openclaw\.json|shieldcortex openclaw repair/);
  });

  it('Sol SHOULD-FIX (repair): an excluded plugin whose selected manifest cannot be read — keeps the exclusion AND what could not be checked, ends with the inspection, changes nothing', async () => {
    unreadableExcluded();
    fake.bin = runner();
    const before = snapshot();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^OpenClaw's plugin policy excludes the plugin \(plugins\.deny names it\); repair does not override that, so nothing was changed\. Also, the package\.json of the managed project of the copy OpenClaw selected /);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(result.message).not.toMatch(/Change ~\/\.openclaw\/openclaw\.json|openclaw plugins install/);
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
  });
});

describe('PR A r11: a snapshot proved by content, a TEXT legacy key, no forced reinstall on post-install doubt, the disabled-entry fact kept', () => {
  const ROW = 'OpenClaw plugin pins';
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const dbFile = (): string => path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  const UNREAD = 'OpenClaw\'s install index could not be read, so whether the plugin is installed, and which copy, is unknown';
  const COPY_FAILED = 'the OpenClaw state database could not be copied for a read-only look (it changed while it was copied, or could not be read)';
  const JOURNAL = 'a rollback journal is beside the OpenClaw state database (a write to it is in progress or was interrupted), so what it has committed could not be read';
  const LOCKED = 'the OpenClaw state database was locked by a write in progress, so what it has committed could not be read';
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  /** The home tree minus OpenClaw's state folder, which the tests' own writer changes. */
  const ours = (): Map<string, string> => new Map([...snapshot()].filter(([f]) => !f.startsWith(path.join(home, '.openclaw', 'state') + path.sep)));
  /** Doctor: warn, could not be checked, no offer. Repair: failed, nothing written (outside the writer's own state folder), looked up or launched. */
  const refusedBoth = async (): Promise<{ row: Awaited<ReturnType<typeof checkOpenClawManagedPinDrift>>; result: Awaited<ReturnType<typeof repairOpenClawManagedPins>> }> => {
    const before = ours();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ label: row.label, status: row.status, offered: /shieldcortex openclaw repair/.test(row.fix ?? ''), repair: result.status })
      .toEqual({ label: ROW, status: 'warn', offered: false, repair: 'failed' });
    expect(result.message).not.toMatch(/healed|re-enabled|Manifest reconciled|Nothing to reconcile/);
    expect(ours()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
    return { row, result };
  };
  /**
   * Run `body` with `fs.copyFileSync` wrapped: `hook(phase)` fires around each
   * copy of the live database file, where phase is `first` when the private
   * snapshot folder is still empty (the first copy of a read) and `later`
   * otherwise, and `when` is `before` or `after` the bytes are copied. The
   * live file's mtime is frozen in `fs.lstatSync`, as on a filesystem with
   * coarse timestamps. r12: a rollback-mode database is read live, not copied;
   * there `hook('first', …)` fires just before and just after that live read.
   */
  const withCopyHook = async <T>(hook: (phase: 'first' | 'later', when: 'before' | 'after') => void, body: () => Promise<T>): Promise<T> => {
    const file = dbFile();
    const actualStat = fs.lstatSync;
    const actualCopy = fs.copyFileSync;
    const frozen = actualStat(file).mtimeMs;
    const stat = jest.spyOn(fs, 'lstatSync').mockImplementation(((p: fs.PathLike, o?: unknown) => {
      const seen = (actualStat as (p: fs.PathLike, o?: unknown) => fs.Stats)(p, o);
      if (p === file && seen) seen.mtimeMs = frozen;
      return seen;
    }) as typeof fs.lstatSync);
    const copy = jest.spyOn(fs, 'copyFileSync').mockImplementation((from, to, mode) => {
      if (from !== file) return actualCopy(from, to, mode);
      const phase = fs.readdirSync(path.dirname(String(to))).length === 0 ? 'first' : 'later';
      hook(phase, 'before');
      actualCopy(from, to, mode);
      hook(phase, 'after');
    });
    setLiveReadHook((when) => hook('first', when));
    try {
      return await body();
    } finally {
      setLiveReadHook(null);
      copy.mockRestore();
      stat.mockRestore();
    }
  };
  /** r12: switch the fixture database to WAL mode (the copy-based read); closing leaves no -wal/-shm. */
  const walMode = (): void => {
    const db = new Database(dbFile());
    try {
      expect(db.pragma('journal_mode = WAL', { simple: true })).toBe('wal');
    } finally {
      db.close();
    }
  };
  /** A rollback-mode writer on the live file, with a page-sized pad table so an update spills pages before commit. */
  const writer = (): InstanceType<typeof Database> => {
    const w = new Database(dbFile());
    expect(w.pragma('journal_mode', { simple: true })).toBe('delete');
    w.exec('CREATE TABLE pad (x BLOB)');
    w.exec('WITH RECURSIVE p(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM p WHERE i<60) INSERT INTO pad SELECT zeroblob(4000) FROM p');
    w.pragma('cache_size = 1');
    return w;
  };

  // ── item 1 (Sol r9 BLOCKER 1, Opus NIT-3/NIT-4) ──
  it('Sol r9 BLOCKER 1: an uncommitted spill (index → `bbb`, consistent) that is rolled back inside the first copy (r12: in rollback mode, around the live read), same size and mtime — could not be checked: never pass or clean, no write', async () => {
    const a = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    const b = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    writeIndex(a.dir, SELF());
    openclawJson(true);
    const w = writer();
    try {
      const size = fs.statSync(dbFile()).size;
      let spills = 0;
      const { row, result, direct } = await withCopyHook((phase, when) => {
        if (phase !== 'first') return;
        if (when === 'before') {
          expect(fs.existsSync(`${dbFile()}-journal`)).toBe(false);
          w.exec('BEGIN');
          const { value_json } = w.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
          w.prepare('UPDATE config_machine_state SET value_json = ?').run(value_json.replaceAll(a.dir, b.dir));
          w.prepare('UPDATE pad SET x = randomblob(4000)').run();
          expect(fs.existsSync(`${dbFile()}-journal`)).toBe(true);
          expect(fs.statSync(dbFile()).size).toBe(size);
          spills += 1;
        } else {
          w.exec('ROLLBACK');
          expect(fs.existsSync(`${dbFile()}-journal`)).toBe(false);
        }
      }, async () => {
        fake.bin = runner();
        const r = await refusedBoth();
        return { ...r, direct: readInstallIndexLayouts(home) };
      });
      expect(row.message).toContain(UNREAD);
      expect(result.message).toContain(UNREAD);
      // r12: rollback mode is read live; the spilling writer's lock refuses it (was: the two copies differed, COPY_FAILED).
      expect(direct).toEqual({ state: 'unreadable', why: LOCKED });
      expect(spills).toBeGreaterThanOrEqual(3);
      const rec = w.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
      expect(JSON.parse(rec.value_json).index.installRecords[ID].installPath).toBe(a.dir);
    } finally {
      w.close();
    }
  });

  // r12: the double copy is the WAL-mode read only, so this test runs in WAL mode (was: rollback mode, commit after the first copy).
  it('Opus NIT-4: a write that commits between the copies (WAL mode; database file unchanged, the index itself unchanged) — the copies differ, could not be checked', async () => {
    matching(CONSISTENT);
    const w = new Database(dbFile());
    expect(w.pragma('journal_mode = WAL', { simple: true })).toBe('wal');
    w.pragma('wal_autocheckpoint = 0');
    w.exec('CREATE TABLE pad (x BLOB)');
    w.exec('WITH RECURSIVE p(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM p WHERE i<60) INSERT INTO pad SELECT zeroblob(4000) FROM p');
    try {
      const size = fs.statSync(dbFile()).size;
      const { row, result, direct } = await withCopyHook((phase, when) => {
        if (phase === 'later' && when === 'before') {
          w.prepare('UPDATE pad SET x = randomblob(4000)').run();
          expect(fs.existsSync(`${dbFile()}-journal`)).toBe(false);
          expect(fs.statSync(dbFile()).size).toBe(size);
        }
      }, async () => {
        fake.bin = runner();
        const r = await refusedBoth();
        return { ...r, direct: readInstallIndexLayouts(home) };
      });
      expect(row.message).toContain(UNREAD);
      expect(result.message).toContain(UNREAD);
      expect(direct).toEqual({ state: 'unreadable', why: COPY_FAILED });
    } finally {
      w.close();
    }
  });

  // r12: copies are the WAL-mode read only, so this runs in WAL mode (was: rollback mode).
  it('a rollback journal that appears after the first copy and is gone before the second (WAL mode; only the middle look sees it) — could not be checked', async () => {
    matching(CONSISTENT);
    walMode();
    const journal = `${dbFile()}-journal`;
    const { row, result, direct } = await withCopyHook((phase, when) => {
      if (phase === 'first' && when === 'after') fs.writeFileSync(journal, '');
      if (phase === 'later' && when === 'before') fs.rmSync(journal, { force: true });
    }, async () => {
      fake.bin = runner();
      const r = await refusedBoth();
      return { ...r, direct: readInstallIndexLayouts(home) };
    });
    expect(row.message).toContain(UNREAD);
    expect(result.message).toContain(UNREAD);
    expect(direct).toEqual({ state: 'unreadable', why: JOURNAL });
  });

  // r12: copies are the WAL-mode read only, so this runs in WAL mode (was: rollback mode).
  it('Opus NIT-3: a rollback journal created while the second copy is taken (WAL mode; only the last look sees it) — could not be checked', async () => {
    matching(CONSISTENT);
    walMode();
    const journal = `${dbFile()}-journal`;
    const { row, result, direct } = await withCopyHook((phase, when) => {
      if (phase === 'later' && when === 'after') fs.writeFileSync(journal, '');
    }, async () => {
      fake.bin = runner();
      const r = await refusedBoth();
      fs.rmSync(journal, { force: true });
      return { ...r, direct: readInstallIndexLayouts(home) };
    });
    expect(row.message).toContain(UNREAD);
    expect(result.message).toContain(UNREAD);
    expect(direct).toEqual({ state: 'unreadable', why: JOURNAL });
  });

  it('control (item 1): no writer — the two copies agree; pass / clean, and no private copy is left in the temp folder', async () => {
    matching(CONSISTENT);
    const left = (): string[] => fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith('shieldcortex-openclaw-index-'));
    const before = left();
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
    expect(readInstallIndexLayouts(home).state).toBe('ok');
    expect(left()).toEqual(before);
  });

  // ── item 2 (Sol r9 BLOCKER 2) ──
  const legacyTable = (rows: Array<[unknown, string]>): { root: string; dir: string } => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), rows[0][1] === 'drift' ? DRIFT : CONSISTENT);
    fs.mkdirSync(path.dirname(dbFile()), { recursive: true });
    const db = new Database(dbFile());
    try {
      // r14: every column OpenClaw's migration reads, and a schema-valid roster row.
      // r15: the record and the row as OpenClaw writes them.
      db.prepare(`CREATE TABLE installed_plugin_index (index_key TEXT PRIMARY KEY, install_records_json TEXT, plugins_json TEXT, warning TEXT, generated_at_ms INTEGER, ${LEGACY_INDEX_EXTRA_COLUMNS})`).run();
      for (const [key] of rows) {
        db.prepare('INSERT INTO installed_plugin_index VALUES (?, ?, ?, NULL, 1, ?, ?, ?, ?, ?, ?, ?)').run(
          key,
          JSON.stringify({ [ID]: npmInstallRecord({ source: 'npm', installPath: p.dir, version: SELF() }) }),
          JSON.stringify([rosterRow({ pluginId: ID, rootDir: p.dir, enabled: true })]),
          ...LEGACY_INDEX_EXTRA_VALUES,
        );
      }
    } finally {
      db.close();
    }
    openclawJson(true);
    return p;
  };
  const OTHER_KEY = 'the retired install index table holds an index under a key OpenClaw does not read';

  it.each([['drift'], ['consistent']] as const)('Sol r9 BLOCKER 2: the only retired index row is keyed by a BLOB spelling `installed-plugin-index` (%s pins) — not OpenClaw\'s key: could not be checked, no backup, no installer call', async (pins) => {
    const p = legacyTable([[Buffer.from('installed-plugin-index'), pins]]);
    const db = new Database(dbFile(), { readonly: true });
    try {
      expect(db.prepare('SELECT typeof(index_key) AS t FROM installed_plugin_index').get()).toEqual({ t: 'blob' });
      expect(db.prepare("SELECT * FROM installed_plugin_index WHERE index_key = 'installed-plugin-index'").get()).toBeUndefined();
    } finally {
      db.close();
    }
    fake.bin = runner();
    fake.onRun = () => exit(1);
    const { row, result } = await refusedBoth();
    expect(row.message).toContain(OTHER_KEY);
    expect(result.message).toContain(OTHER_KEY);
    expect(backups(p.root)).toEqual([]);
  });

  it('Sol r9 BLOCKER 2: a TEXT `installed-plugin-index` row with a BLOB twin spelling the same key — could not be checked', async () => {
    legacyTable([['installed-plugin-index', 'drift'], [Buffer.from('installed-plugin-index'), 'drift']]);
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    expect(row.message).toContain('the retired install index table holds more than one index');
    expect(result.message).toContain('the retired install index table holds more than one index');
  });

  it('control (item 2): the only retired row keyed by TEXT `installed-plugin-index` — still read: doctor offers the repair, the repair proceeds', async () => {
    legacyTable([['installed-plugin-index', 'drift']]);
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row.fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    expect(result.message).toMatch(PROCEEDED);
  });

  // ── item 3 (Sol r9 SHOULD-FIX 1) ──
  it('Sol r9 SHOULD-FIX 1: the install leaves a PostgreSQL state selection and `plugins.deny` — files changed, backup kept, the exclusion kept, only the read-only inspection; no forced reinstall', async () => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') put(path.join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ database: { engine: 'postgres' }, plugins: { deny: [ID] } }));
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but could not tell which copy OpenClaw selected — ~\/\.openclaw\/openclaw\.json sets database\.engine or database\.families\.state\.engine to something other than sqlite/);
    expect(result.message).toContain('Also, OpenClaw\'s plugin policy excludes it (plugins.deny names it), which repair does not override.');
    expect(result.message).toContain('Files were changed by this run (the managed manifest was rewritten and the reinstall ran); the manifest backup was written to');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(result.message).not.toMatch(/openclaw plugins install|--force|Change ~\/\.openclaw\/openclaw\.json|plugins enable|nothing was changed/);
    expect(fake.runs).toHaveLength(1);
    expect(backups(p.root)).toHaveLength(1);
  });

  it('Sol r9 SHOULD-FIX 1: a known selection that is not the pinned build, with the plugin now denied — no forced reinstall, the exclusion kept, the inspection only', async () => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        const db = new Database(dbFile());
        try {
          const { value_json } = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
          db.prepare('UPDATE config_machine_state SET value_json = ?').run(value_json.replace('"source":"npm"', '"source":"clawhub"'));
        } finally {
          db.close();
        }
        openclawJson(true, { deny: [ID] });
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but the copy OpenClaw selected \(v[^)]+\) was installed from clawhub, not npm — expected v/);
    expect(result.message).toContain('Also, OpenClaw\'s plugin policy excludes it (plugins.deny names it), which repair does not override.');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(result.message).not.toMatch(/openclaw plugins install|--force|Change ~\/\.openclaw\/openclaw\.json/);
    expect(backups(p.root)).toHaveLength(1);
  });

  it('control (item 3): the same non-npm selection with the policy still enabling the plugin — the reinstall advice stays', async () => {
    matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        const db = new Database(dbFile());
        try {
          const { value_json } = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
          db.prepare('UPDATE config_machine_state SET value_json = ?').run(value_json.replace('"source":"npm"', '"source":"clawhub"'));
        } finally {
          db.close();
        }
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/was installed from clawhub, not npm — expected v\S+\. Run `openclaw plugins install /);
  });

  // ── item 4 (Opus r9 NIT-1) ──
  it('Opus r9 NIT-1: a disabled entry whose selected manifest cannot be read — the repair keeps the disabled fact beside "could not be checked", changes nothing', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), '{ not json');
    writeIndex(p.dir, SELF());
    openclawJson(false);
    fake.bin = runner();
    const before = snapshot();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^The managed pins could not be checked: .*, so nothing was changed\. OpenClaw config also disables the plugin\. Check it: /);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
  });

  it('Opus r9 NIT-2: `database.engine: "postgres"` with `families.state.engine: "sqlite"` still warns, and the text says so', async () => {
    matching(CONSISTENT);
    const cfg = JSON.parse(fs.readFileSync(path.join(home, '.openclaw', 'openclaw.json'), 'utf8'));
    put(path.join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ ...cfg, database: { engine: 'postgres', families: { state: { engine: 'sqlite' } } } }));
    fake.bin = runner();
    const { row, result } = await refusedBoth();
    const text = 'sets database.engine or database.families.state.engine to something other than sqlite (either one, even when the other says sqlite)';
    expect(row.message).toContain(text);
    expect(result.message).toContain(text);
  });

  describe('PR A r12: the committed view by journal mode, OpenClaw\'s record schema, postflight doubt, the disabled fact, orphaned state', () => {
    const stateDir = (): string => path.join(home, '.openclaw', 'state');
    const editRecords = (edit: (records: Record<string, Record<string, unknown>>) => void): void => {
      const db = new Database(dbFile());
      try {
        const { value_json } = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
        const value = JSON.parse(value_json);
        edit(value.index.installRecords);
        db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(value));
      } finally {
        db.close();
      }
    };

    // ── item 1 (Sol r10 B1) ──
    it('Sol r10 B1: two separate uncommitted transactions with the same pending change (→ `bbb`, consistent), each rolled back — never pass or clean, no write; the committed row is what stays', async () => {
      const a = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
      const b = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
      writeIndex(a.dir, SELF());
      openclawJson(true);
      const w = writer();
      try {
        const size = fs.statSync(dbFile()).size;
        const { value_json: committed } = w.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
        const pending = committed.replaceAll(a.dir, b.dir);
        const journal = `${dbFile()}-journal`;
        let windows = 0;
        const { row, result, direct } = await withCopyHook((_phase, when) => {
          if (when === 'before') {
            expect(fs.existsSync(journal)).toBe(false);
            w.exec('BEGIN');
            w.prepare('UPDATE config_machine_state SET value_json = ?').run(pending);
            w.prepare('UPDATE pad SET x = ?').run(Buffer.alloc(4000, 1));
            expect(fs.existsSync(journal)).toBe(true);
            expect(fs.statSync(dbFile()).size).toBe(size);
            windows += 1;
          } else {
            w.exec('ROLLBACK');
            expect(fs.existsSync(journal)).toBe(false);
            expect(w.prepare('SELECT value_json FROM config_machine_state').get()).toEqual({ value_json: committed });
          }
        }, async () => {
          fake.bin = runner();
          const r = await refusedBoth();
          return { ...r, direct: readInstallIndexLayouts(home) };
        });
        expect(windows).toBeGreaterThanOrEqual(3);
        expect(row.message).toContain(UNREAD);
        expect(result.message).toContain(UNREAD);
        expect(direct).toEqual({ state: 'unreadable', why: LOCKED });
      } finally {
        w.close();
      }
    });

    it('a healthy rollback-mode database is read live: pass / clean, no private copy is made, and no file is created or changed beside it', async () => {
      matching(CONSISTENT);
      const listing = fs.readdirSync(stateDir()).sort();
      const bytes = fs.readFileSync(dbFile());
      const mtimeMs = fs.statSync(dbFile()).mtimeMs;
      const actualMkdtemp = fs.mkdtempSync;
      const made: string[] = [];
      const spy = jest.spyOn(fs, 'mkdtempSync').mockImplementation(((prefix: string, o?: unknown) => {
        made.push(String(prefix));
        return (actualMkdtemp as (p: string, o?: unknown) => string)(prefix, o);
      }) as typeof fs.mkdtempSync);
      try {
        expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
        expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
        expect(readInstallIndexLayouts(home).state).toBe('ok');
      } finally {
        spy.mockRestore();
      }
      expect(made.filter((p) => p.includes('shieldcortex-openclaw-index-'))).toEqual([]);
      expect(fs.readdirSync(stateDir()).sort()).toEqual(listing);
      expect(fs.readFileSync(dbFile()).equals(bytes)).toBe(true);
      expect(fs.statSync(dbFile()).mtimeMs).toBe(mtimeMs);
    });

    it('a rollback-mode database with a -shm beside it — the files do not match its journal mode: could not be checked', async () => {
      matching(CONSISTENT);
      fs.writeFileSync(`${dbFile()}-shm`, '');
      fake.bin = runner();
      const { row, result } = await refusedBoth();
      expect(row.message).toContain(UNREAD);
      expect(result.message).toContain(UNREAD);
      expect(readInstallIndexLayouts(home)).toEqual({ state: 'unreadable', why: 'the OpenClaw state database\'s journal mode does not match the files beside it, so what it has committed could not be read' });
    });

    it('a zero-length openclaw.sqlite (shorter than a SQLite header), nothing installed — could not be checked, never "not installed"', async () => {
      openclawJson(true);
      put(dbFile(), '');
      fake.bin = runner();
      const { row, result } = await refusedBoth();
      expect(row.message).toContain(UNREAD);
      expect(result.status).not.toBe('not-installed');
      expect(readInstallIndexLayouts(home)).toEqual({ state: 'unreadable', why: 'the OpenClaw state database\'s header could not be read as a SQLite database in a journal mode this check reads' });
    });

    it('pin (existing refusal, new guard): a -wal that appears around the live read — could not be checked', async () => {
      matching(CONSISTENT);
      const wal = `${dbFile()}-wal`;
      const { row, result } = await withCopyHook((phase, when) => {
        if (phase === 'first' && when === 'after' && !fs.existsSync(wal)) fs.writeFileSync(wal, '');
      }, async () => {
        fake.bin = runner();
        return refusedBoth();
      });
      expect(row.message).toContain(UNREAD);
      expect(result.message).toContain(UNREAD);
    });

    // r14/r15: the text names a missing required field (the record shape; unknown fields are kept, as by OpenClaw).
    // r14: the text now also names a missing or unknown field (strict record shape).
    const REJECTED = 'OpenClaw\'s install index holds an install record that OpenClaw 2026.12.2 does not accept (a `source` or other value it does not know, a missing required field, or a field of the wrong type), and OpenClaw does not load an index like that';

    it.each([
      ['a `source` outside OpenClaw\'s enum, pins consistent', CONSISTENT, (r: Record<string, Record<string, unknown>>): void => { r[ID].source = 'unrecognized-fixture-source'; }],
      ['a `source` outside OpenClaw\'s enum, pins drifting', DRIFT, (r: Record<string, Record<string, unknown>>): void => { r[ID].source = 'unrecognized-fixture-source'; }],
      ['no `source` at all, pins drifting', DRIFT, (r: Record<string, Record<string, unknown>>): void => { delete r[ID].source; }],
      ['`installedAt` that is not a string, pins consistent', CONSISTENT, (r: Record<string, Record<string, unknown>>): void => { r[ID].installedAt = 5; }],
      ['another plugin\'s record with an invalid `source` (OpenClaw rejects the whole map), pins drifting', DRIFT, (r: Record<string, Record<string, unknown>>): void => { r.other = { source: 'ftp', installPath: '/elsewhere' }; }],
    ] as const)('Sol r10 B2: %s — could not be checked: no pass or clean, no backup, no installer call', async (_name, manifest, edit) => {
      const p = matching(manifest);
      editRecords(edit);
      fake.bin = runner();
      fake.onRun = () => exit(1);
      const { row, result } = await refusedBoth();
      expect(row.message).toContain(REJECTED);
      expect(result.message).toContain(REJECTED);
      expect(backups(p.root)).toEqual([]);
    });

    // r14: the `extra: 'passthrough'` field is gone — an unknown record field is now unknown (strict shape; its own r14 test).
    it('control (item 2): the sources OpenClaw accepts are read (`npm` for the realtime record, with clawhub-typed optional fields; `marketplace` for another record): pins drifting, doctor offers the repair', async () => {
      matching(DRIFT);
      editRecords((r) => {
        Object.assign(r[ID], { clawhubChannel: 'official', clawhubTrustPending: false, clawpackSize: 12, acceptedSurface: { channels: [], providers: [], tools: [], contracts: [], hooks: [], mcpServers: [], cliCommands: [], cliBackends: [], skills: [], dangerousConfigFlags: [] } });
        r.other = { source: 'marketplace', marketplaceName: 'm' };
      });
      expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    });

    // ── item 3 (Sol r10 SF1) ──
    it('Sol r10 SF1: exact npm copy, consistent pins, but `plugins.deny` unreadable after the install — files changed, backup kept, inspection only; no enable advice', async () => {
      const p = matching(DRIFT);
      fake.bin = runner();
      fake.onRun = (args) => {
        if (args[1] === 'install') openclawJson(true, { deny: {} });
        return ok();
      };
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      expect(result.status).toBe('failed');
      expect(result.message).toMatch(/^Reinstall exited 0, but the plugin's policy could not be checked afterwards: OpenClaw config could not be checked \(/);
      expect(result.message).toContain('Files were changed by this run');
      expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
      expect(result.message).not.toMatch(/plugins enable|gateway restart|openclaw plugins install|Change ~\/\.openclaw/);
      expect(fake.runs).toHaveLength(1);
      expect(backups(p.root)).toHaveLength(1);
    });

    it('Sol r10 SF1: the selected manifest unreadable after the install, the plugin now denied — the exclusion kept, inspection only', async () => {
      const p = matching(DRIFT);
      fake.bin = runner();
      fake.onRun = (args) => {
        if (args[1] === 'install') {
          fs.writeFileSync(path.join(p.root, 'package.json'), '{ not json');
          openclawJson(true, { deny: [ID] });
        }
        return ok();
      };
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      expect(result.status).toBe('failed');
      expect(result.message).toMatch(/the managed pins could not be verified afterwards: the package\.json of the managed project holding the copy OpenClaw selected is not strict JSON\./);
      expect(result.message).toContain('Also, OpenClaw\'s plugin policy excludes it (plugins.deny names it), which repair does not override.');
      expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
      expect(result.message).not.toContain(home);
    });

    it('Sol r10 SF1: a wrong build AND an unreadable manifest after the install — the project check comes first: no reinstall advice', async () => {
      const p = matching(DRIFT);
      fake.bin = runner();
      fake.onRun = (args) => {
        if (args[1] === 'install') {
          editRecords((r) => { r[ID].source = 'clawhub'; });
          fs.writeFileSync(path.join(p.root, 'package.json'), '{ not json');
        }
        return ok();
      };
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      expect(result.status).toBe('failed');
      expect(result.message).toMatch(/^Reinstall exited 0, but the managed pins could not be verified afterwards: /);
      expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
      expect(result.message).not.toMatch(/openclaw plugins install|--force/);
    });

    it('Sol r10 SF1: a failed enable where the fresh config shows a known exclusion — the exclusion is reported, no enable advice', async () => {
      matching(DRIFT, false);
      fake.bin = runner();
      fake.onRun = (args) => {
        if (args[1] === 'enable') return exit(1);
        if (args[1] === 'install') openclawJson(true, { deny: [ID] });
        return ok();
      };
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      expect(result.status).toBe('failed');
      expect(result.message).toContain('it is not confirmed enabled: OpenClaw\'s plugin policy excludes it (plugins.deny names it), which repair does not override; `openclaw plugins enable shieldcortex-realtime` also failed (exit 1).');
      expect(result.message).toContain('Change ~/.openclaw/openclaw.json if the plugin should load');
      expect(result.message).not.toMatch(/Run `openclaw plugins enable/);
    });

    // ── item 4 (Sol r10 SF2) ──
    it('Sol r10 SF2: a disabled entry, a configured load path and a drifting managed project — the refusal keeps the disabled fact, changes nothing', async () => {
      matching(DRIFT, false);
      openclawJson(false, { load: { paths: ['/fixture'] } });
      fake.bin = runner();
      const before = snapshot();
      const row = await checkOpenClawManagedPinDrift(home);
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      expect(row.message).toContain('DISABLED');
      expect(result.status).toBe('failed');
      expect(result.message).toContain('could not tell which copy OpenClaw selected');
      expect(result.message).toContain('OpenClaw config also disables the plugin.');
      expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
      expect(snapshot()).toEqual(before);
      expect(fake.runs).toEqual([]);
    });

    // ── item 5 (Sol r10 SF3) ──
    it.each([['-journal'], ['-wal'], ['-shm']] as const)('Sol r10 SF3: no openclaw.sqlite but its %s is there, nothing installed — could not be checked, never info / not installed', async (side) => {
      openclawJson(true);
      put(`${dbFile()}${side}`, 'orphaned fixture');
      fake.bin = runner();
      const { row, result } = await refusedBoth();
      expect(row.message).toContain(UNREAD);
      expect(result.status).not.toBe('not-installed');
      expect(readInstallIndexLayouts(home)).toEqual({ state: 'unreadable', why: 'the OpenClaw state database is missing but files SQLite keeps beside it are there (or could not be inspected), so whether OpenClaw has state could not be checked' });
    });

    it('control (item 5): no openclaw.sqlite and none of its side files, nothing installed — still info / not installed', async () => {
      openclawJson(true);
      expect((await checkOpenClawManagedPinDrift(home)).status).toBe('info');
      expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('not-installed');
    });
  });

  describe('PR A r13: an empty -wal is empty, malformed policy members are unknown, ENOTDIR is not absence, side files named, late facts kept', () => {
    const wal = (): string => `${dbFile()}-wal`;
    const shm = (): string => `${dbFile()}-shm`;
    const SIDE = 'files appeared beside the OpenClaw state database while it was read (a write, or a journal-mode change), so what it has committed could not be read';
    const WAL_UNREAD = 'the OpenClaw state database\'s write-ahead log has a header this check could not read (too short, or its salts differ between two copies), so what it has committed could not be read';
    const OFFER = /^Run `shieldcortex openclaw repair`/;
    /** A bare read-only connection on the live WAL file, opened and closed: it cannot remove the side files it created. */
    const bareReadOnlyOpen = (): void => {
      const ro = new Database(dbFile(), { readonly: true });
      try {
        ro.prepare('SELECT count(*) AS n FROM config_machine_state').get();
      } finally {
        ro.close();
      }
    };

    // ── item 1 (Opus r11 BLOCKER-1) ──
    it('Opus r11 BLOCKER-1 (P1): a WAL database after one bare read-only open (a 0-byte -wal and a -shm left behind) — pass / clean', async () => {
      matching(CONSISTENT);
      walMode();
      bareReadOnlyOpen();
      expect(fs.statSync(wal()).size).toBe(0);
      expect(fs.existsSync(shm())).toBe(true);
      expect(readInstallIndexLayouts(home).state).toBe('ok');
      expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
      expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
    });

    it('Opus r11 BLOCKER-1 (P3): Doctor\'s own "OpenClaw plugin loaded" row first (it leaves a 0-byte -wal), then the pins row — pass', async () => {
      matching(CONSISTENT);
      walMode();
      expect(fs.existsSync(wal())).toBe(false);
      await checkOpenClawPluginLoadState(home, SELF());
      expect(fs.statSync(wal()).size).toBe(0);
      expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    });

    it('Opus r11 BLOCKER-1: the same with drifting pins — Doctor offers the repair and the repair heals', async () => {
      const p = matching(DRIFT);
      walMode();
      await checkOpenClawPluginLoadState(home, SELF());
      expect(fs.statSync(wal()).size).toBe(0);
      const row = await checkOpenClawManagedPinDrift(home);
      expect(row.status).toBe('warn');
      expect(row.fix).toMatch(OFFER);
      fake.bin = runner();
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      expect(result.status).toBe('healed');
      expect(fake.runs).toEqual([realtimePluginInstallArgs(SELF())]);
      expect(backups(p.root)).toHaveLength(1);
      expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    });

    it('Opus r11 BLOCKER-1: a connection held open after a write and `wal_checkpoint(TRUNCATE)` (0-byte -wal) — pass / clean; with drift, the offer', async () => {
      matching(CONSISTENT);
      walMode();
      const held = new Database(dbFile());
      try {
        held.prepare('UPDATE config_machine_state SET updated_at_ms = 2').run();
        expect(fs.statSync(wal()).size).toBeGreaterThan(0);
        held.pragma('wal_checkpoint(TRUNCATE)');
        expect(fs.statSync(wal()).size).toBe(0);
        expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
        expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
        project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
        expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(OFFER);
      } finally {
        held.close();
      }
    });

    it('control (item 1): a -wal of 1-31 bytes is still unknown, with its own reason — could not be checked', async () => {
      matching(CONSISTENT);
      walMode();
      fs.writeFileSync(wal(), Buffer.alloc(10, 7));
      fake.bin = runner();
      const { row, result } = await refusedBoth();
      expect(row.message).toContain(UNREAD);
      expect(result.message).toContain(UNREAD);
      expect(readInstallIndexLayouts(home)).toEqual({ state: 'unreadable', why: WAL_UNREAD });
    });

    // ── item 2 (Sol r11 BLOCKER) ──
    const MALFORMED: Array<[string, Record<string, unknown>, string]> = [
      ['a non-string `plugins.allow` member', { allow: [42] }, '`plugins.allow` member'],
      ['a non-string `plugins.deny` member', { deny: [null] }, '`plugins.deny` member'],
      ['another plugin\'s entry that is not an object', { entries: { [ID]: { enabled: true }, other: 5 } }, '`plugins.entries` member'],
      ['another plugin\'s entry with a non-boolean `enabled`', { entries: { [ID]: { enabled: true }, other: { enabled: 'no' } } }, '`plugins.entries` member\'s `enabled` value'],
    ];
    it.each(MALFORMED)('Sol r11 BLOCKER: %s, pins consistent — the policy is unknown: warn / failed, never pass or clean', async (_name, extra, what) => {
      matching(CONSISTENT);
      openclawJson(true, extra);
      fake.bin = runner();
      const { row, result } = await refusedBoth();
      const text = `~/.openclaw/openclaw.json has a ${what} this check cannot interpret, so the plugin policy was not verified`;
      expect(row.message).toContain(text);
      expect(result.message).toContain(text);
    });

    it.each(MALFORMED)('Sol r11 BLOCKER: %s, pins drifting — no offer, no backup, no lookup, no installer', async (_name, extra) => {
      const p = matching(DRIFT);
      openclawJson(true, extra);
      fake.bin = runner();
      await refusedBoth();
      expect(backups(p.root)).toEqual([]);
    });

    it('Sol r11 BLOCKER: the install leaves a non-string `plugins.allow` member — postflight doubt: files changed, backup kept, inspection only, no enable advice', async () => {
      const p = matching(DRIFT);
      fake.bin = runner();
      fake.onRun = (args) => {
        if (args[1] === 'install') openclawJson(true, { allow: [ID, 7] });
        return ok();
      };
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      expect(result.status).toBe('failed');
      expect(result.message).toMatch(/^Reinstall exited 0, but the plugin's policy could not be checked afterwards: OpenClaw config could not be checked \(~\/\.openclaw\/openclaw\.json has a `plugins\.allow` member this check cannot interpret/);
      expect(result.message).toContain('Files were changed by this run');
      expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
      expect(result.message).not.toMatch(/healed|plugins enable|gateway restart|openclaw plugins install/);
      expect(fake.runs).toEqual([realtimePluginInstallArgs(SELF())]);
      expect(backups(p.root)).toHaveLength(1);
    });

    // ── item 3 (Sol r11 SF1) ──
    it('Sol r11 SF1: the state folder is a file (ENOTDIR under it), nothing installed — could not be checked, never info / not installed', async () => {
      openclawJson(true);
      put(path.dirname(dbFile()), 'not a directory');
      expect(() => fs.lstatSync(dbFile())).toThrow(expect.objectContaining({ code: 'ENOTDIR' }));
      fake.bin = runner();
      const { row, result } = await refusedBoth();
      expect(row.status).not.toBe('info');
      expect(result.status).not.toBe('not-installed');
      expect(readInstallIndexLayouts(home).state).toBe('unreadable');
    });

    // ── item 4 (Sol r11 SF2) ──
    it('Sol r11 SF2 (real mode change): a `journal_mode=WAL` switch inside the pre-open window — repair names the side files, does not say "nothing was changed", writes and launches nothing', async () => {
      const p = matching(DRIFT);
      const manifest = fs.readFileSync(path.join(p.root, 'package.json'));
      let switched = 0;
      setLiveReadHook((when) => {
        if (when !== 'before' || switched > 0) return;
        switched += 1;
        expect(fs.existsSync(wal()) || fs.existsSync(shm())).toBe(false);
        walMode();
      });
      fake.bin = runner();
      let result: Awaited<ReturnType<typeof repairOpenClawManagedPins>>;
      try {
        result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      } finally {
        setLiveReadHook(null);
      }
      expect(switched).toBe(1);
      // What SQLite really does: the read-only open of the now-WAL file leaves both side files.
      expect(fs.existsSync(wal())).toBe(true);
      expect(fs.existsSync(shm())).toBe(true);
      expect(result.status).toBe('failed');
      expect(result.message).toContain(`${UNREAD} (${SIDE})`);
      expect(result.message).toContain('the managed manifest and the installer were not touched (OpenClaw\'s state database may have gained side files while it was read)');
      expect(result.message).not.toContain('nothing was changed');
      expect(fs.readFileSync(path.join(p.root, 'package.json')).equals(manifest)).toBe(true);
      expect(backups(p.root)).toEqual([]);
      expect(fake.lookups).toBe(0);
      expect(fake.runs).toEqual([]);
    });

    it('Sol r11 SF2: Doctor\'s row names the same fixed reason for the same switch', async () => {
      matching(CONSISTENT);
      let switched = 0;
      setLiveReadHook((when) => {
        if (when !== 'before' || switched > 0) return;
        switched += 1;
        walMode();
      });
      let row: Awaited<ReturnType<typeof checkOpenClawManagedPinDrift>>;
      try {
        row = await checkOpenClawManagedPinDrift(home);
      } finally {
        setLiveReadHook(null);
      }
      expect(switched).toBe(1);
      expect(row.status).toBe('warn');
      expect(row.message).toContain(`${UNREAD} (${SIDE})`);
    });

    // ── item 5 (Sol r11 NIT, Opus r11 NIT-3) ──
    it('Sol r11 NIT: the manifest changes after the checks, before the backup, with the entry disabled — the late refusal keeps the disabled fact and the native hint', async () => {
      const p = matching(DRIFT, false);
      const manifest = path.join(p.root, 'package.json');
      let raced = false;
      (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => {
        if (!raced && String(a[0]).startsWith('  - the plugin\'s entry is disabled in config')) {
          raced = true;
          fs.writeFileSync(manifest, JSON.stringify({ ...DRIFT, description: 'edited during the repair' }));
        }
      });
      fake.bin = runner();
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      expect(raced).toBe(true);
      expect(result.status).toBe('failed');
      expect(result.message).toContain('The managed project\'s package.json changed while this repair was running; nothing was changed.');
      expect(result.message).toContain('OpenClaw config also disables the plugin.');
      expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
      expect(backups(p.root)).toEqual([]);
      expect(fake.runs).toEqual([]);
    });

    it('Sol r11 NIT: residual drift after the reinstall AND a known exclusion in the fresh config — both are reported', async () => {
      const p = matching(DRIFT);
      fake.bin = runner();
      fake.onRun = (args) => {
        if (args[1] === 'install') {
          fs.writeFileSync(path.join(p.root, 'package.json'), JSON.stringify(DRIFT));
          openclawJson(true, { deny: [ID] });
        }
        return ok();
      };
      const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
      expect(result.status).toBe('failed');
      expect(result.message).toMatch(/^Reinstall succeeded but pins still drift: peer\./);
      expect(result.message).toContain('Also, OpenClaw\'s plugin policy excludes it (plugins.deny names it), which repair does not override.');
    });

    it('Opus r11 NIT-3: the live-read seam is inert outside Jest — a hook set without JEST_WORKER_ID is ignored', () => {
      matching(CONSISTENT);
      const saved = process.env.JEST_WORKER_ID;
      let calls = 0;
      delete process.env.JEST_WORKER_ID;
      try {
        setLiveReadHook(() => { calls += 1; });
      } finally {
        process.env.JEST_WORKER_ID = saved;
      }
      try {
        expect(readInstallIndexLayouts(home).state).toBe('ok');
      } finally {
        setLiveReadHook(null);
      }
      expect(calls).toBe(0);
    });
  });

  describe('PR A r13: end to end on a default WAL host — Doctor\'s OpenClaw rows in order, then `shieldcortex openclaw repair` in full', () => {
    type Row = { label: string; status: string; message: string; fix?: string };
    /**
     * runDoctor's OpenClaw rows, in its order (doctor.ts `checks`). Left out:
     * the Hermes rows between them, and `checkOpenClawResidue`, which is not
     * exported and reads no SQLite state. Every real launcher a row tries is
     * the tripwire's (it throws); the calls are cleared after this phase.
     */
    const doctorOpenClawRows = async (): Promise<Row[]> => {
      const d = await import('../../cli/doctor.js');
      const steps: Array<() => Promise<Row | Row[]>> = [
        () => d.checkOpenClawConfigValid(home),
        () => d.checkOpenClawHookFreshness(),
        () => d.checkOpenClawPluginVersion(home, SELF()),
        () => d.checkOpenClawSkillVersion(home, SELF()),
        () => d.checkOpenClawPluginLoadState(home, SELF()),
        () => d.checkOpenClawConversationScanning(home),
        () => d.checkOpenClawRunningPluginVersion(home),
        () => d.checkPluginStartupIntent(home),
        () => d.checkOpenClawPluginPackage(),
        () => d.checkOpenClawDuplicateInstalls(),
        () => d.checkOpenClawManagedPinDrift(home),
        () => d.checkOpenClawApprovalButtons(),
      ];
      const rows: Row[] = [];
      for (const step of steps) {
        const r = await step();
        rows.push(...(Array.isArray(r) ? r : [r]));
      }
      for (const fn of Object.values(tripwire.launchers)) {
        for (const result of fn.mock.results) expect(result.type).toBe('throw');
      }
      tripwire.reset();
      return rows;
    };
    /**
     * The whole `openclaw repair` (metadata reconcile, then the managed-pin
     * step, then the duplicate scan). Its default launcher is `child_process`,
     * so for this phase only the tripwire answers `which openclaw` with a fake
     * file and records `spawnSync` of that file; every other launch still
     * throws. Both are put back and the calls cleared afterwards.
     */
    const fullRepair = async (): Promise<{ out: string[]; runs: string[][]; exitCode: typeof process.exitCode }> => {
      const { repairOpenClawPlugin } = await import('../openclaw.js');
      const bin = runner();
      put(bin, '');
      const runs: string[][] = [];
      const out: string[] = [];
      (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => { out.push(a.map(String).join(' ')); });
      const err = jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { out.push(a.map(String).join(' ')); });
      const { execSync, spawnSync } = tripwire.launchers;
      const prevExec = execSync.getMockImplementation()!;
      const prevSpawn = spawnSync.getMockImplementation()!;
      execSync.mockImplementation((...a: unknown[]) => (a[0] === 'which openclaw' ? `${bin}\n` : prevExec(...a)));
      spawnSync.mockImplementation((...a: unknown[]) => {
        if (a[0] !== bin) return prevSpawn(...a);
        runs.push([...(a[1] as string[])]);
        return ok();
      });
      const prevExit = process.exitCode;
      process.exitCode = undefined;
      try {
        await repairOpenClawPlugin();
        return { out, runs, exitCode: process.exitCode };
      } finally {
        process.exitCode = prevExit;
        execSync.mockImplementation(prevExec);
        spawnSync.mockImplementation(prevSpawn);
        err.mockRestore();
        (console.log as unknown as jest.Mock).mockImplementation(() => {});
        for (const name of Object.keys(tripwire.launchers) as Array<keyof typeof tripwire.launchers>) {
          if (name === 'execSync' || name === 'spawnSync') continue;
          for (const result of tripwire.launchers[name].mock.results) expect(result.type).toBe('throw');
        }
        tripwire.reset();
      }
    };
    const pinsRow = (rows: Row[]): Row => {
      const found = rows.filter((r) => r.label === ROW);
      expect(found).toHaveLength(1);
      return found[0];
    };
    /** A default host: index, config and project; the state database in WAL mode with no side files. */
    const walHost = (manifest: unknown): { root: string; dir: string } => {
      const p = matching(manifest);
      walMode();
      expect(fs.readdirSync(path.dirname(dbFile()))).toEqual(['openclaw.sqlite']);
      return p;
    };

    it('consistent pins: the pins row passes after every earlier row ran; the full repair leaves the pins alone; the row still passes', async () => {
      const p = walHost(CONSISTENT);
      const manifest = fs.readFileSync(path.join(p.root, 'package.json'));
      const rows = await doctorOpenClawRows();
      const labels = rows.map((r) => r.label);
      expect(labels.indexOf('OpenClaw plugin loaded')).toBeGreaterThanOrEqual(0);
      expect(labels.indexOf('OpenClaw plugin loaded')).toBeLessThan(labels.indexOf(ROW));
      // The earlier rows left SQLite's side files beside the WAL database.
      expect(fs.statSync(`${dbFile()}-wal`).size).toBe(0);
      expect(pinsRow(rows).status).toBe('pass');

      const { out, runs, exitCode } = await fullRepair();
      expect(out.filter((l) => /✗|errored|could not be checked/.test(l))).toEqual([]);
      expect(out[out.length - 1]).toBe('No duplicate shieldcortex-realtime installs detected. Nothing to repair.');
      expect(runs.filter((a) => a[1] === 'install')).toEqual([]);
      expect(exitCode).toBeUndefined();
      expect(fs.readFileSync(path.join(p.root, 'package.json')).equals(manifest)).toBe(true);
      expect(pinsRow(await doctorOpenClawRows()).status).toBe('pass');
    });

    it('drifting pins: the pins row offers the repair after every earlier row ran; the full repair heals them (after its own reconcile step); the row then passes', async () => {
      const p = walHost(DRIFT);
      const rows = await doctorOpenClawRows();
      expect(fs.statSync(`${dbFile()}-wal`).size).toBe(0);
      const before = pinsRow(rows);
      expect(before.status).toBe('warn');
      expect(before.fix).toMatch(/^Run `shieldcortex openclaw repair`/);

      const { out, runs, exitCode } = await fullRepair();
      expect(out).toContain(`  ✓ Reconciled 1 override-shadowed pin(s), plugin at v${SELF()}. Restart to load it: openclaw gateway restart`);
      expect(out.filter((l) => /✗|errored|could not be checked/.test(l))).toEqual([]);
      expect(runs).toEqual([realtimePluginInstallArgs(SELF())]);
      expect(exitCode).toBeUndefined();
      expect(backups(p.root)).toHaveLength(1);
      expect(pinsRow(await doctorOpenClawRows()).status).toBe('pass');
    });
  });
});

describe('PR A r6: the healthy default host still works (control)', () => {
  it('index row, strict JSON, no load paths, no overrides, drifting pins: doctor offers the repair; the repair heals', async () => {
    matching(DRIFT, true);
    const deps = {
      resolveOpenClawBin: (): string => path.join(home, 'fake-bin', 'openclaw'),
      runOpenClaw: (_bin: string, args: string[]): SpawnSyncReturns<string> => {
        fake.runs.push(args);
        return ok();
      },
    };

    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, deps);

    expect(row.status).toBe('warn');
    expect(row.fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    expect(fake.runs).toEqual([realtimePluginInstallArgs(SELF())]);
    expect(result.status).toBe('healed');
  });

  it('Opus NIT-3: an `$include` inside the realtime entry\'s own `config` does not count — pass / clean', async () => {
    matching(CONSISTENT, true);
    put(path.join(home, '.openclaw', 'rt.json'), JSON.stringify({ apiKey: 'x' }));
    openclawJson(true, { entries: { [ID]: { enabled: true, config: { $include: './rt.json' } } } });

    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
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

describe('PR A r14: every object the managed-pin check consumes has the shape OpenClaw 2026.12.2 accepts, or the pins could not be checked', () => {
  const dbFile = (): string => path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const RECORDS = 'OpenClaw\'s install index holds an install record that OpenClaw 2026.12.2 does not accept (a `source` or other value it does not know, a missing required field, or a field of the wrong type), and OpenClaw does not load an index like that';
  const INDEX = 'OpenClaw\'s install index does not have the shape OpenClaw 2026.12.2 loads (a missing field, or a wrong type or value, in the index or in its list of plugins), and OpenClaw does not load an index like that';
  const LOAD_FIELD = '~/.openclaw/openclaw.json has a `plugins.load` field this check cannot read';
  const BACKEND = 'sets database.engine or database.families.state.engine to something other than sqlite';
  const policyText = (what: string): string => `~/.openclaw/openclaw.json has a ${what} this check cannot interpret, so the plugin policy was not verified`;
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  /** Edit the stored `{ revision, index }` value of the machine-state row. */
  const editValue = (edit: (value: Json) => void): void => {
    const db = new Database(dbFile());
    try {
      const { value_json } = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
      const value = JSON.parse(value_json);
      edit(value);
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(value));
    } finally {
      db.close();
    }
  };
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  /** Doctor: warn, no offer, the reason. Repair: failed, the reason; nothing written, looked up or launched. */
  const refused = async (why: string): Promise<void> => {
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ status: row.status, offered: /shieldcortex openclaw repair/.test(row.fix ?? ''), repair: result.status })
      .toEqual({ status: 'warn', offered: false, repair: 'failed' });
    expect(row.message).toContain(why);
    expect(result.message).toContain(why);
    expect(result.message).not.toMatch(/healed|Manifest reconciled|Nothing to reconcile/);
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
  };
  /** Postflight: the install leaves the object malformed — files changed, the backup kept, inspection only, never healed. */
  const postflightDoubt = async (p: { root: string }, effect: () => void, lead: RegExp, why: string): Promise<void> => {
    fake.onRun = (args) => {
      if (args[1] === 'install') effect();
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(lead);
    expect(result.message).toContain(why);
    expect(result.message).toContain('Files were changed by this run');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(result.message).not.toMatch(/healed|plugins enable|gateway restart|openclaw plugins install/);
    expect(fake.runs).toEqual([realtimePluginInstallArgs(SELF())]);
    expect(backups(p.root)).toHaveLength(1);
  };
  const SELECTION_AFTER = /^Reinstall (landed v\S+|exited 0), but could not tell which copy OpenClaw selected — /;
  const POLICY_AFTER = /^Reinstall exited 0, but the plugin's policy could not be checked afterwards: OpenClaw config could not be checked \(/;

  // ── the baseline: a schema-valid default host certifies ──
  it('baseline: a schema-valid index, roster, record and config — consistent pins pass / clean; drifting pins are offered the repair and heal', async () => {
    matching(CONSISTENT);
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    fake.bin = runner();
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── 1. the install index envelope (InstalledPluginIndexSchema) ──
  // r15: native's envelope and stored value are mode `strip` (zod `object()`,
  // installed-plugin-index-store-7b12q3Yq.mjs:5:2399; parseCachedInstalledPluginIndex
  // reads only `revision` / `index`): their unknown-key rows moved to the r15
  // "accepted and ignored" table.
  const INDEX_ROWS: Array<[string, (v: Json) => void]> = [
    ['missing required: no `hostContractVersion`', (v) => { delete v.index.hostContractVersion; }],
    ['missing required: no `diagnostics`', (v) => { delete v.index.diagnostics; }],
    ['wrong type: `generatedAtMs` as a string', (v) => { v.index.generatedAtMs = '1'; }],
    ['bad literal: `version: 2`', (v) => { v.index.version = 2; }],
    ['bad enum: a diagnostic with `level: "info"`', (v) => { v.index.diagnostics = [{ level: 'info', message: 'x' }]; }],
  ];
  // ── 2. the roster row (InstalledPluginIndexRecordSchema) ──
  // r15: the roster row is mode `strip` (:5:695): its unknown-key row moved to the r15 table.
  const ROSTER_ROWS: Array<[string, (v: Json) => void]> = [
    ['missing required: no `manifestPath` on the realtime roster row', (v) => { delete v.index.plugins[0].manifestPath; }],
    ['missing required: no `startup` on the realtime roster row', (v) => { delete v.index.plugins[0].startup; }],
    ['wrong type: `startup.sidecar` as a string', (v) => { v.index.plugins[0].startup.sidecar = 'no'; }],
    ['bad literal: `installOwnerAmbiguous: false`', (v) => { v.index.plugins[0].installOwnerAmbiguous = false; }],
    ['a sparse roster row for ANOTHER plugin (OpenClaw rejects the whole index)', (v) => { v.index.plugins.push({ pluginId: 'other', enabled: true, rootDir: '/fixture-other' }); }],
    ['Sol r12 SHOULD-FIX: a roster-only selection (no install record) whose row is sparse', (v) => { delete v.index.installRecords[ID]; v.index.plugins[0] = { pluginId: ID, enabled: true, rootDir: v.index.plugins[0].rootDir }; }],
  ];
  // ── 3. the install record (StrictPluginInstallRecordSchema) ──
  // r15: a record is mode `passthrough` (plugin-install-record-map-BULaY3LO.mjs:3:65): its
  // unknown-key row moved to the r15 table. Its `acceptedSurface` and each
  // `sourceSnapshotDigests` entry are mode `strict` (zod-schema.installs-CV8ByVfb.mjs:3):
  // an unknown key there is still refused.
  const RECORD_ROWS: Array<[string, (v: Json) => void]> = [
    ['unknown key in the strict `acceptedSurface`', (v) => { v.index.installRecords[ID].acceptedSurface = { ...Object.fromEntries(['channels', 'providers', 'tools', 'contracts', 'hooks', 'mcpServers', 'cliCommands', 'cliBackends', 'skills', 'dangerousConfigFlags'].map((k) => [k, []])), futureField: [] }; }],
    ['unknown key in a strict `sourceSnapshotDigests` entry', (v) => { v.index.installRecords[ID].sourceSnapshotDigests = { snap: { contentDigest: 'a'.repeat(64), dependencyClosureDigest: 'b'.repeat(64), futureField: 'c' } }; }],
    ['missing required: no `source`', (v) => { delete v.index.installRecords[ID].source; }],
    ['wrong type: `clawhubTrustPending` as a string', (v) => { v.index.installRecords[ID].clawhubTrustPending = 'yes'; }],
    ['bad enum: `source: "ftp"`', (v) => { v.index.installRecords[ID].source = 'ftp'; }],
  ];
  const TABLES: Array<[string, Array<[string, (v: Json) => void]>, string]> = [
    ['index envelope', INDEX_ROWS, INDEX],
    ['roster row', ROSTER_ROWS, INDEX],
    ['install record', RECORD_ROWS, RECORDS],
  ];
  for (const [object, rows, why] of TABLES) {
    describe(`the ${object}`, () => {
      it.each(rows)('%s, pins consistent — could not be checked: no pass or clean', async (_name, edit) => {
        matching(CONSISTENT);
        editValue(edit);
        fake.bin = runner();
        await refused(why);
      });
      it.each(rows)('%s, pins drifting — no offer, no backup, no lookup, no installer', async (_name, edit) => {
        const p = matching(DRIFT);
        editValue(edit);
        fake.bin = runner();
        await refused(why);
        expect(backups(p.root)).toEqual([]);
      });
      it.each(rows)('%s, left by the install — postflight doubt: files changed, backup kept, inspection only', async (_name, edit) => {
        const p = matching(DRIFT);
        fake.bin = runner();
        await postflightDoubt(p, () => editValue(edit), SELECTION_AFTER, why);
      });
    });
  }

  // ── 4. a legacy row: the index OpenClaw's migration would build from it ──
  const legacyOnly = (columns: string, values: unknown[], plugins: unknown[]): { root: string; dir: string } => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    fs.mkdirSync(path.dirname(dbFile()), { recursive: true });
    const db = new Database(dbFile());
    try {
      db.prepare(`CREATE TABLE installed_plugin_index (index_key TEXT PRIMARY KEY, install_records_json TEXT, plugins_json TEXT, warning TEXT, generated_at_ms INTEGER${columns ? `, ${columns}` : ''})`).run();
      db.prepare(`INSERT INTO installed_plugin_index VALUES (?, ?, ?, NULL, 1${values.map(() => ', ?').join('')})`).run(
        'installed-plugin-index',
        JSON.stringify({ [ID]: npmInstallRecord({ source: 'npm', installPath: p.dir, version: SELF() }) }),
        JSON.stringify(plugins.length ? plugins : [rosterRow({ pluginId: ID, rootDir: p.dir, enabled: true })]),
        ...values,
      );
    } finally {
      db.close();
    }
    openclawJson(true);
    return p;
  };
  it('control (legacy): a retired row with every column OpenClaw\'s migration reads — still read: the offer', async () => {
    legacyOnly(LEGACY_INDEX_EXTRA_COLUMNS, [...LEGACY_INDEX_EXTRA_VALUES], []);
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
  });
  it.each([
    ['missing required: no `policy_hash` column', LEGACY_INDEX_EXTRA_COLUMNS.replace(', policy_hash TEXT', ''), LEGACY_INDEX_EXTRA_VALUES.filter((_v, i) => i !== 4)],
    ['bad literal: `version` 2', LEGACY_INDEX_EXTRA_COLUMNS, [2, ...LEGACY_INDEX_EXTRA_VALUES.slice(1)]],
    ['wrong type: `diagnostics_json` holding an object, not a list', LEGACY_INDEX_EXTRA_COLUMNS, [...LEGACY_INDEX_EXTRA_VALUES.slice(0, 5), '{}', 1]],
    ['only the columns this check used to read (no migration columns at all)', '', []],
  ] as const)('legacy: %s — could not be checked, no offer, no write', async (_name, columns, values) => {
    const p = legacyOnly(columns, [...values], []);
    fake.bin = runner();
    await refused(INDEX);
    expect(backups(p.root)).toEqual([]);
  });

  // ── 5. openclaw.json `plugins` (strictObject) and this plugin's entry (PluginEntrySchema) ──
  const CONFIG_ROWS: Array<[string, (cfg: Json) => void, string]> = [
    ['unknown key under `plugins` (a typo)', (c) => { c.plugins.allowList = [ID]; }, policyText('`plugins` key')],
    ['unknown key under `plugins`: the retired `installs`, which OpenClaw merges over its index', (c) => { c.plugins.installs = { [ID]: { source: 'npm', installPath: '/elsewhere' } }; }, policyText('`plugins` key')],
    ['unknown key in `plugins.slots`', (c) => { c.plugins.slots = { future: 'x' }; }, policyText('`plugins.slots` value')],
    ['wrong type in `plugins.slots`', (c) => { c.plugins.slots = { memory: 5 }; }, policyText('`plugins.slots` value')],
    ['unknown key in another plugin\'s entry', (c) => { c.plugins.entries.other = { futureField: 1 }; }, policyText('`plugins.entries` member')],
    ['wrong type in another plugin\'s entry (`hooks.timeoutMs` as a string)', (c) => { c.plugins.entries.other = { hooks: { timeoutMs: '5' } }; }, policyText('`plugins.entries` member')],
    ['unknown key in this plugin\'s entry', (c) => { c.plugins.entries[ID].futureField = 1; }, policyText(`\`plugins.entries.${ID}\` value`)],
    ['wrong type in this plugin\'s entry (`hooks.allowConversationAccess` as a string)', (c) => { c.plugins.entries[ID].hooks = { allowConversationAccess: 'yes' }; }, policyText(`\`plugins.entries.${ID}\` value`)],
    ['bad value in this plugin\'s entry (`hooks.timeoutMs` 0, not a positive integer)', (c) => { c.plugins.entries[ID].hooks = { timeoutMs: 0 }; }, policyText(`\`plugins.entries.${ID}\` value`)],
    ['Sol r12 B2: `plugins.load: { path: [...] }` (a typo for `paths`)', (c) => { c.plugins.load = { path: ['/fixture'] }; }, LOAD_FIELD],
    ['`database`: an unknown key', (c) => { c.database = { engine: 'sqlite', futureField: 1 }; }, BACKEND],
    ['`database`: missing required `engine` in a family', (c) => { c.database = { families: { state: {} } }; }, BACKEND],
    ['`database`: bad enum in another family\'s engine', (c) => { c.database = { families: { agent: { engine: 'mysql' } } }; }, BACKEND],
  ];
  it('control (config): another plugin\'s schema-valid entry, `slots` and an explicit sqlite `database` — still pass / clean', async () => {
    matching(CONSISTENT);
    editConfig((c) => {
      c.plugins.entries.other = { enabled: false, hooks: { timeoutMs: 5000 }, config: { anything: [1, { nested: true }] } };
      c.plugins.entries[ID].hooks = { allowConversationAccess: true };
      c.plugins.slots = { memory: 'shieldcortex' };
      c.database = { engine: 'sqlite', families: { state: { engine: 'sqlite' } } };
    });
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
  });
  it.each(CONFIG_ROWS)('config: %s, pins consistent — could not be checked: no pass or clean', async (_name, edit, why) => {
    matching(CONSISTENT);
    editConfig(edit);
    fake.bin = runner();
    await refused(why);
  });
  it.each(CONFIG_ROWS)('config: %s, pins drifting — no offer, no backup, no lookup, no installer', async (_name, edit, why) => {
    const p = matching(DRIFT);
    editConfig(edit);
    fake.bin = runner();
    await refused(why);
    expect(backups(p.root)).toEqual([]);
  });
  it.each(CONFIG_ROWS.filter(([, , why]) => why.endsWith('so the plugin policy was not verified')))('config: %s, left by the install — postflight doubt', async (_name, edit, why) => {
    const p = matching(DRIFT);
    fake.bin = runner();
    await postflightDoubt(p, () => editConfig(edit), POLICY_AFTER, why);
  });
  it.each(CONFIG_ROWS.filter(([, , why]) => !why.endsWith('so the plugin policy was not verified')))('config: %s, left by the install — postflight doubt (the selection)', async (_name, edit, why) => {
    const p = matching(DRIFT);
    fake.bin = runner();
    await postflightDoubt(p, () => editConfig(edit), SELECTION_AFTER, why);
  });

  // ── 6. Sol r12 B1: the record's effective path is `installPath ?? sourcePath` ──
  it('Sol r12 B1: a record with only `sourcePath`, naming a different live copy than the roster — could not be checked, no write', async () => {
    const p = matching(DRIFT);
    const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    editValue((v) => { delete v.index.installRecords[ID].installPath; v.index.installRecords[ID].sourcePath = other.dir; });
    fake.bin = runner();
    await refused('OpenClaw\'s install index names two different folders for this plugin');
    expect(backups(p.root)).toEqual([]);
  });
  it('Sol r12 B1: `installPath` agreeing with the roster but a `sourcePath` naming another live copy — could not be checked, no write', async () => {
    const p = matching(DRIFT);
    const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
    editValue((v) => { v.index.installRecords[ID].sourcePath = other.dir; });
    fake.bin = runner();
    await refused('OpenClaw\'s install record for this plugin names two different folders (its installPath and its sourcePath disagree)');
    expect(backups(p.root)).toEqual([]);
  });
  it('Sol r12 B1: a dangling roster and a `sourcePath` naming a live copy outside the default roots — could not be checked, never "not installed"', async () => {
    const outside = path.join(home, 'outside-copy');
    put(path.join(outside, 'package.json'), pluginPackageText(SELF()));
    put(path.join(outside, 'openclaw.plugin.json'), pluginManifestText(SELF()));
    put(path.join(outside, 'dist', 'index.js'), '');
    const gone = path.join(projects(), 'drakon-systems-shieldcortex-realtime-aaa', 'node_modules', '@drakon-systems', 'shieldcortex-realtime');
    writeIndex(gone, SELF());
    openclawJson(true);
    editValue((v) => { delete v.index.installRecords[ID].installPath; v.index.installRecords[ID].sourcePath = outside; });
    fake.bin = runner();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row.status).toBe('warn');
    expect(result.status).toBe('failed');
    expect(result.status).not.toBe('not-installed');
    expect(fake.runs).toEqual([]);
  });
  it('control (B1): a `sourcePath` that is the same folder as `installPath` and the roster — still the offer, and the repair heals', async () => {
    const p = matching(DRIFT);
    editValue((v) => { v.index.installRecords[ID].sourcePath = v.index.installRecords[ID].installPath; });
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    fake.bin = runner();
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
  });
  it('control (B1): a record with only `sourcePath`, the same folder as the roster — still the offer', async () => {
    matching(DRIFT);
    editValue((v) => { v.index.installRecords[ID].sourcePath = v.index.installRecords[ID].installPath; delete v.index.installRecords[ID].installPath; });
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
  });

  // ── 7. Sol r12 NIT: ENOTDIR in the managed artifact probes is unknown ──
  it.each([['npm'], ['extensions']] as const)('Sol r12 NIT: ~/.openclaw/%s is a regular file, no index, nothing installed — could not be checked, never info / not installed', async (name) => {
    openclawJson(true);
    put(path.join(home, '.openclaw', name), 'not a directory');
    fake.bin = runner();
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row.status).toBe('warn');
    expect(result.status).toBe('failed');
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r12 NIT (the dangling path): the index names a copy under something that is not a folder, nothing else installed — could not be checked, never "not installed"', async () => {
    const blocker = path.join(home, 'blocker');
    put(blocker, 'a regular file where a folder is expected');
    writeIndex(path.join(blocker, 'node_modules', '@drakon-systems', 'shieldcortex-realtime'), SELF());
    openclawJson(true);
    fake.bin = runner();
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ row: row.status, repair: result.status }).toEqual({ row: 'warn', repair: 'failed' });
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r12 NIT (the dangling path): a dangling index and ~/.openclaw/npm/projects is a regular file — could not be checked, never "not installed"', async () => {
    const gone = path.join(projects(), 'drakon-systems-shieldcortex-realtime-aaa', 'node_modules', '@drakon-systems', 'shieldcortex-realtime');
    put(projects(), 'not a directory');
    writeIndex(gone, SELF());
    openclawJson(true);
    fake.bin = runner();
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ row: row.status, repair: result.status }).toEqual({ row: 'warn', repair: 'failed' });
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
  });
  it('control (NIT, the dangling path): the index names a copy that is truly gone, nothing else installed — still info / not installed', async () => {
    writeIndex(path.join(home, 'gone', 'node_modules', '@drakon-systems', 'shieldcortex-realtime'), SELF());
    openclawJson(true);
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('info');
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('not-installed');
  });
  it('control (NIT): a stray file in the managed npm projects folder, nothing installed — still info / not installed (read from the entry, not folded from ENOTDIR)', async () => {
    openclawJson(true);
    put(path.join(projects(), '.DS_Store'), 'x');
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('info');
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('not-installed');
  });
});

describe('PR A r15: the shapes mirror what OpenClaw 2026.12.2 ACCEPTS — strip and passthrough objects take unknown keys, which are never read', () => {
  const dbFile = (): string => path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const INDEX = 'OpenClaw\'s install index does not have the shape OpenClaw 2026.12.2 loads (a missing field, or a wrong type or value, in the index or in its list of plugins), and OpenClaw does not load an index like that';
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const readValue = (): Json => {
    const db = new Database(dbFile());
    try {
      return JSON.parse((db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string }).value_json);
    } finally {
      db.close();
    }
  };
  const writeRaw = (valueJson: string): void => {
    const db = new Database(dbFile());
    try {
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(valueJson);
    } finally {
      db.close();
    }
  };
  const editValue = (edit: (value: Json) => void): void => {
    const value = readValue();
    edit(value);
    writeRaw(JSON.stringify(value));
  };
  const realPluginPackage = (): Json => JSON.parse(fs.readFileSync(path.join(process.cwd(), 'plugins', 'openclaw', 'package.json'), 'utf-8'));
  /** Consistent pins: pass / clean. Drifting pins: the offer, and the repair heals the selected project. */
  const certifies = async (setup: () => void): Promise<void> => {
    matching(CONSISTENT);
    setup();
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
  };
  const heals = async (setup: () => void): Promise<{ root: string }> => {
    const p = matching(DRIFT);
    setup();
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    fake.bin = runner();
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
    return p;
  };

  // ── Opus r13 BLOCKER-1 ──
  it('Opus r13 BLOCKER-1 reproducer: the realtime row carries the `packageBuild` OpenClaw copies from plugins/openclaw/package.json — consistent pins pass, drifting pins heal', async () => {
    const build = { openclawVersion: '2026.9.6', pluginSdkVersion: '2026.9.6' };
    await certifies(() => editValue((v) => { v.index.plugins[0].packageBuild = build; }));
  });
  it('Opus r13 BLOCKER-1 reproducer (drift): the same `packageBuild` — the offer, and the repair heals', async () => {
    await heals(() => editValue((v) => { v.index.plugins[0].packageBuild = { openclawVersion: '2026.9.6', pluginSdkVersion: '2026.9.6' }; }));
  });
  it('the default-host fixture (the r13 end-to-end test\'s index) is the index OpenClaw writes: this plugin\'s row derived from plugins/openclaw, an npm install record, and a bundled row with `workerEntries` / `staticAssets`', async () => {
    const p = matching(DRIFT);
    const v = readValue();
    const pkg = realPluginPackage();
    const [mine, bundled] = v.index.plugins;
    expect(mine.packageBuild).toEqual(pkg.openclaw.build);
    expect(mine).toEqual(expect.objectContaining({
      pluginId: ID, rootDir: p.dir, origin: 'global', packageName: pkg.name, installOwner: ID,
      manifestPath: path.join(p.dir, 'openclaw.plugin.json'), source: path.join(p.dir, 'dist', 'index.js'),
      packageJson: expect.objectContaining({ path: 'package.json' }), manifestFile: expect.objectContaining({ size: expect.any(Number) }),
      startup: expect.objectContaining({ sidecar: true }), contributions: expect.objectContaining({ commandAliases: [] }), // r16 (Sol r14 NIT): native reads only an array; the shipped object form gives none
      installRecordHash: expect.stringMatching(/^[a-f0-9]{64}$/),
    }));
    expect(bundled).toEqual(expect.objectContaining({ pluginId: 'knowledge', origin: 'bundled' }));
    expect(Object.keys(bundled.packageBuild).sort()).toEqual(['bundledDist', 'staticAssets', 'workerEntries']);
    expect(v.index.installRecords[ID]).toEqual(expect.objectContaining({
      source: 'npm', installPath: p.dir, version: SELF(), resolvedName: PKG, resolvedVersion: SELF(), spec: expect.any(String), integrity: expect.any(String), shasum: expect.any(String), resolvedAt: expect.any(String),
    }));
    expect(v.index.warning).toMatch(/^DO NOT EDIT\./);
  });

  // ── strip / passthrough objects: an unknown key is accepted and ignored ──
  // Each row names native's mode for the object it edits.
  const ACCEPTED: Array<[string, (v: Json) => void]> = [
    ['stored value (`strip`, parseCachedInstalledPluginIndex reads only revision / index): an unknown key beside them', (v) => { v.futureField = 1; }],
    ['index envelope (`strip`, InstalledPluginIndexSchema :5:2399): an unknown key', (v) => { v.index.futureField = 1; }],
    ['diagnostic (`strip`, PluginDiagnosticSchema :5:2107): an unknown key', (v) => { v.index.diagnostics = [{ level: 'warn', message: 'x', futureField: 1 }]; }],
    ['roster row (`strip`, :5:695): an unknown key on this plugin\'s row', (v) => { v.index.plugins[0].futureField = true; }],
    ['roster row (`strip`): an unknown key on the bundled row', (v) => { v.index.plugins[1].futureField = true; }],
    ['roster `startup` (`strip`, :5:47): an unknown key', (v) => { v.index.plugins[0].startup.futureField = true; }],
    ['roster `contributions` (`strip`, :5:206): an unknown key', (v) => { v.index.plugins[0].contributions.futureField = []; }],
    ['roster `manifestFile` (`strip`, :5:585): an unknown key', (v) => { v.index.plugins[0].manifestFile.futureField = 1; }],
    ['roster `packageJson` (`strip`): an unknown key', (v) => { v.index.plugins[0].packageJson.futureField = 1; }],
    ['roster `packageBuild` (`strip`, :5:1217): an unknown key beside `bundledDist`', (v) => { v.index.plugins[0].packageBuild = { bundledDist: false, futureField: 1 }; }],
    ['roster `packageInstall` / `packageChannel` / `sourceSnapshot` (`passthrough`, unknown()): any value', (v) => { Object.assign(v.index.plugins[0], { packageInstall: { anything: [1] }, packageChannel: 'x', sourceSnapshot: null }); }],
    ['roster `sourceAdmissions` (`catch`): a malformed value', (v) => { v.index.plugins[0].sourceAdmissions = 'not a record'; }],
    ['install record (`passthrough`, plugin-install-record-map-BULaY3LO.mjs:3:65): an unknown key on this plugin\'s record', (v) => { v.index.installRecords[ID].futureField = 'x'; }],
    ['install record (`passthrough`): another plugin\'s record with an unknown key', (v) => { v.index.installRecords.other = { source: 'npm', futureField: 'x' }; }],
    ['install record: the strict `acceptedSurface` and a strict `sourceSnapshotDigests` entry, both valid', (v) => {
      Object.assign(v.index.installRecords[ID], {
        acceptedSurface: Object.fromEntries(['channels', 'providers', 'tools', 'contracts', 'hooks', 'mcpServers', 'cliCommands', 'cliBackends', 'skills', 'dangerousConfigFlags'].map((k) => [k, []])),
        sourceSnapshotDigests: { snap: { contentDigest: 'a'.repeat(64), dependencyClosureDigest: 'b'.repeat(64) } },
      });
    }],
  ];
  it.each(ACCEPTED)('accepted and ignored — %s: consistent pins pass / clean', async (_name, edit) => {
    await certifies(() => editValue(edit));
  });
  it.each(ACCEPTED)('accepted and ignored — %s: drifting pins are offered the repair and heal', async (_name, edit) => {
    await heals(() => editValue(edit));
  });

  // ── an ignored key never steers the selected path or the verdict ──
  // A live copy outside the default roots is the lure: were it read, the
  // selection would move to a copy in no managed project and the verdict change.
  const lure = (): string => {
    const dir = path.join(home, 'lure-copy');
    put(path.join(dir, 'package.json'), pluginPackageText('0.0.1'));
    put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText('0.0.1'));
    put(path.join(dir, 'dist', 'index.js'), '');
    return dir;
  };
  const STEER: Array<[string, (v: Json, dir: string) => void]> = [
    ['an `installPath2` on this plugin\'s record', (v, dir) => { v.index.installRecords[ID].installPath2 = dir; }],
    ['an `installPathOverride` and a `sourcePath2` on this plugin\'s record', (v, dir) => { Object.assign(v.index.installRecords[ID], { installPathOverride: dir, sourcePath2: dir }); }],
    ['a `rootDirOverride` on this plugin\'s roster row', (v, dir) => { v.index.plugins[0].rootDirOverride = dir; }],
    ['a `rootDir` inside this plugin\'s `packageBuild`', (v, dir) => { v.index.plugins[0].packageBuild = { ...v.index.plugins[0].packageBuild, rootDir: dir }; }],
    ['a `pluginsOverride` / `installRecordsOverride` beside the envelope\'s own', (v, dir) => {
      v.index.pluginsOverride = [{ ...v.index.plugins[0], rootDir: dir }];
      v.index.installRecordsOverride = { [ID]: { source: 'npm', installPath: dir, version: '0.0.1' } };
    }],
    ['an `index2` beside the stored value\'s `index`', (v, dir) => {
      v.index2 = { ...v.index, plugins: [{ ...v.index.plugins[0], rootDir: dir }], installRecords: { [ID]: { source: 'npm', installPath: dir, version: '0.0.1' } } };
    }],
  ];
  it.each(STEER)('an ignored key naming another live copy — %s: consistent pins still pass / clean (the selection is unchanged)', async (_name, edit) => {
    await certifies(() => { const dir = lure(); editValue((v) => edit(v, dir)); });
  });
  it.each(STEER)('an ignored key naming another live copy — %s: drifting pins are still offered the repair, which heals the selected project only', async (_name, edit) => {
    const dir = path.join(home, 'lure-copy');
    await heals(() => { lure(); editValue((v) => edit(v, dir)); });
    expect(fs.readdirSync(dir).some((f) => f.includes('repair-backup'))).toBe(false);
  });

  // ── Opus r13 NIT-1: a revision OpenClaw would not accept ──
  it('Opus r13 NIT-1: a stored `revision` of 1e999 (Infinity once parsed) — could not be checked, no offer, no write', async () => {
    const p = matching(DRIFT);
    writeRaw(JSON.stringify(readValue()).replace(/^\{"revision":1,/, '{"revision":1e999,'));
    expect(readValue().revision).toBe(Infinity);
    fake.bin = runner();
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ row: row.status, offered: /shieldcortex openclaw repair/.test(row.fix ?? ''), repair: result.status }).toEqual({ row: 'warn', offered: false, repair: 'failed' });
    expect(result.message).toContain(INDEX);
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
    expect(backups(p.root)).toEqual([]);
  });
  const legacyOnly = (columns: string, values: unknown[]): { root: string } => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    fs.mkdirSync(path.dirname(dbFile()), { recursive: true });
    const db = new Database(dbFile());
    try {
      db.prepare(`CREATE TABLE installed_plugin_index (index_key TEXT PRIMARY KEY, install_records_json TEXT, plugins_json TEXT, warning TEXT, generated_at_ms INTEGER, ${columns})`).run();
      db.prepare(`INSERT INTO installed_plugin_index VALUES (?, ?, ?, NULL, 1${values.map(() => ', ?').join('')})`).run(
        'installed-plugin-index',
        JSON.stringify({ [ID]: npmInstallRecord({ source: 'npm', installPath: p.dir, version: SELF() }) }),
        JSON.stringify([rosterRow({ pluginId: ID, rootDir: p.dir, enabled: true })]),
        ...values,
      );
    } finally {
      db.close();
    }
    openclawJson(true);
    return p;
  };
  it.each([
    ['`updated_at_ms` holding text that is not a number (the migrated revision is NaN)', LEGACY_INDEX_EXTRA_COLUMNS.replace('updated_at_ms INTEGER', 'updated_at_ms TEXT'), [...LEGACY_INDEX_EXTRA_VALUES.slice(0, 6), 'not-a-time']],
    ['no `updated_at_ms` column at all (the migrated revision is NaN)', LEGACY_INDEX_EXTRA_COLUMNS.replace(', updated_at_ms INTEGER', ''), LEGACY_INDEX_EXTRA_VALUES.slice(0, 6)],
  ] as const)('Opus r13 NIT-1 (legacy): %s — could not be checked, no offer, no write', async (_name, columns, values) => {
    const p = legacyOnly(columns, [...values]);
    fake.bin = runner();
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ row: row.status, offered: /shieldcortex openclaw repair/.test(row.fix ?? ''), repair: result.status }).toEqual({ row: 'warn', offered: false, repair: 'failed' });
    expect(result.message).toContain(INDEX);
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
    expect(backups(p.root)).toEqual([]);
  });
  it('control (NIT-1, legacy): a numeric `updated_at_ms` — still read: the offer', async () => {
    legacyOnly(LEGACY_INDEX_EXTRA_COLUMNS, [...LEGACY_INDEX_EXTRA_VALUES]);
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
  });
});

describe('PR A r16: records read as OpenClaw normalises them, over-cap legacy columns, the enable phase boundary, a plain-file projects root', () => {
  const dbFile = (): string => path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const enableArgs = ['plugins', 'enable', ID];
  const DIFFERENT = 'OpenClaw\'s install record names a different version from the copy it points to';
  const UNREADABLE_VERSION = 'OpenClaw\'s install record names a version this check cannot read';
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const editRecord = (edit: (rec: Json) => void): void => {
    const db = new Database(dbFile());
    try {
      const value = JSON.parse((db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string }).value_json);
      edit(value.index.installRecords[ID]);
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(value));
    } finally {
      db.close();
    }
  };
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  const refused = async (why: string): Promise<void> => {
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ status: row.status, offered: /shieldcortex openclaw repair/.test(row.fix ?? ''), repair: result.status })
      .toEqual({ status: 'warn', offered: false, repair: 'failed' });
    expect(row.message).toContain(why);
    expect(result.message).toContain(why);
    expect(snapshot()).toEqual(before);
    expect(fake.lookups).toBe(0);
    expect(fake.runs).toEqual([]);
  };

  // ── 1. Sol r14 B1: a record's strings as OpenClaw's parsePluginInstallRecord leaves them ──
  const MASKING: Array<[string, (rec: Json) => void, string]> = [
    ['a blank `resolvedVersion` beside a `version` that disagrees with the copy', (rec) => { rec.resolvedVersion = ''; rec.version = '0.0.1'; }, DIFFERENT],
    ['a whitespace-only `resolvedVersion` beside a disagreeing `version`', (rec) => { rec.resolvedVersion = '   '; rec.version = '0.0.1'; }, DIFFERENT],
    ['a `resolvedVersion` that is not a version (`latest`)', (rec) => { rec.resolvedVersion = 'latest'; }, UNREADABLE_VERSION],
    ['no `resolvedVersion` and a `version` that is not a version (`^5`)', (rec) => { delete rec.resolvedVersion; rec.version = '^5'; }, UNREADABLE_VERSION],
  ];
  it.each(MASKING)('Sol r14 B1: %s, pins consistent — could not be checked: no pass or clean', async (_name, edit, why) => {
    matching(CONSISTENT);
    editRecord(edit);
    fake.bin = runner();
    await refused(why);
  });
  it.each(MASKING)('Sol r14 B1: %s, pins drifting — no offer, no backup, no installer', async (_name, edit, why) => {
    const p = matching(DRIFT);
    editRecord(edit);
    fake.bin = runner();
    await refused(why);
    expect(backups(p.root)).toEqual([]);
  });
  it.each(MASKING)('Sol r14 B1: %s, left by the install — postflight doubt: files changed, backup kept, inspection only', async (_name, edit, why) => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') editRecord(edit);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall (landed v\S+|exited 0), but could not tell which copy OpenClaw selected — /);
    expect(result.message).toContain(why);
    expect(result.message).toContain('Files were changed by this run');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(fake.runs).toEqual([realtimePluginInstallArgs(SELF())]);
    expect(backups(p.root)).toHaveLength(1);
  });
  // Padded fields: the verdict OpenClaw's trimmed value gives.
  const PADDED: Array<[string, (rec: Json, dir: string) => void]> = [
    ['`installPath` padded with spaces (OpenClaw trims it)', (rec, dir) => { rec.installPath = `  ${dir} `; }],
    ['a blank `installPath` beside a `sourcePath` naming the copy (OpenClaw drops the blank one and uses `sourcePath`)', (rec, dir) => { rec.installPath = ''; rec.sourcePath = dir; }],
    ['`sourcePath` padded beside the same `installPath`', (rec, dir) => { rec.sourcePath = `\t${dir}\n`; }],
    ['`resolvedVersion` and `version` padded', (rec) => { rec.resolvedVersion = ` ${SELF()} `; rec.version = `${SELF()}  `; }],
  ];
  it.each(PADDED)('Sol r14 B1: %s, pins consistent — pass / clean, as for the trimmed value', async (_name, edit) => {
    const p = matching(CONSISTENT);
    editRecord((rec) => edit(rec, p.dir));
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
  });
  it.each(PADDED)('Sol r14 B1: %s, pins drifting — the offer, and the repair heals, as for the trimmed value', async (_name, edit) => {
    const p = matching(DRIFT);
    editRecord((rec) => edit(rec, p.dir));
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    fake.bin = runner();
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
  });
  it('Sol r14 B1: a padded `version` that disagrees once trimmed — could not be checked', async () => {
    matching(DRIFT);
    editRecord((rec) => { delete rec.resolvedVersion; rec.version = ' 0.0.1 '; });
    fake.bin = runner();
    await refused(DIFFERENT);
  });

  // ── 2. Sol r14 B2: an over-cap legacy column is not SQL NULL ──
  const legacyRow = (updatedAtSql: string): { root: string } => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    fs.mkdirSync(path.dirname(dbFile()), { recursive: true });
    const db = new Database(dbFile());
    try {
      const cols = LEGACY_INDEX_EXTRA_COLUMNS.replace('updated_at_ms INTEGER', 'updated_at_ms');
      db.prepare(`CREATE TABLE installed_plugin_index (index_key TEXT PRIMARY KEY, install_records_json TEXT, plugins_json TEXT, warning TEXT, generated_at_ms INTEGER, ${cols})`).run();
      db.prepare(`INSERT INTO installed_plugin_index VALUES (?, ?, ?, NULL, 1, ?, ?, ?, ?, ?, ?, ${updatedAtSql})`).run(
        'installed-plugin-index',
        JSON.stringify({ [ID]: npmInstallRecord({ source: 'npm', installPath: p.dir, version: SELF() }) }),
        JSON.stringify([rosterRow({ pluginId: ID, rootDir: p.dir, enabled: true })]),
        ...LEGACY_INDEX_EXTRA_VALUES.slice(0, 6),
      );
    } finally {
      db.close();
    }
    openclawJson(true);
    return p;
  };
  it('Sol r14 B2: an `updated_at_ms` holding text over the size cap (OpenClaw would read NaN) — could not be checked, never revision 0: no offer, no write', async () => {
    // 2 × 8 MiB + 2 hex digits, all `x`: over the 16 MiB cap, and not a number.
    const p = legacyRow(`replace(hex(zeroblob(${8 * 1024 * 1024 + 1})), '0', 'x')`);
    fake.bin = runner();
    await refused('OpenClaw\'s install index could not be read, so whether the plugin is installed, and which copy, is unknown');
    expect(backups(p.root)).toEqual([]);
  });
  it('control (B2): a genuine SQL NULL `updated_at_ms` follows OpenClaw\'s migration (`Number(null)` = 0, a valid revision) — the offer', async () => {
    legacyRow('NULL');
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
  });

  // ── 3. Sol r14 SF1: the evidence is judged again between `plugins enable` and the forced install ──
  const ENABLE_EDITS: Array<[string, () => void, string]> = [
    ['adds the plugin to `plugins.deny`', () => editConfig((c) => { c.plugins.entries[ID].enabled = true; c.plugins.deny = [ID]; }), 'OpenClaw\'s plugin policy now excludes the plugin'],
    ['adds a configured load path', () => editConfig((c) => { c.plugins.entries[ID].enabled = true; c.plugins.load = { paths: ['/elsewhere'] }; }), 'could not tell which copy OpenClaw selects'],
    ['makes the config unreadable', () => put(cfgFile(), '{ not json'), 'OpenClaw config could not be checked'],
    ['points the install record at another copy', () => {
      const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF(), CONSISTENT);
      editConfig((c) => { c.plugins.entries[ID].enabled = true; });
      editRecord((rec) => { rec.installPath = other.dir; });
    }, 'could not tell which copy OpenClaw selects'],
  ];
  it.each(ENABLE_EDITS)('Sol r14 SF1: the `plugins enable` child %s — the installer is not called, the backup is kept, the message says the enable ran, inspection only', async (_name, effect, why) => {
    const p = matching(DRIFT, false);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args.join(' ') === enableArgs.join(' ')) effect();
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([enableArgs]);
    // PR A r22 (Sol r20 SF1): "no longer holds" only for an observed difference (the deny); a doubt is "could not re-verify".
    const checked = why.startsWith('OpenClaw\'s plugin policy now excludes') ? 'what this repair checked before it no longer holds' : 'this repair could not re-verify what it checked before';
    expect(result.message).toMatch(new RegExp(`^\`openclaw plugins enable ${ID}\` ran, but ${checked}, so the reinstall did not run: `));
    expect(result.message).toContain(why);
    expect(result.message).toContain('Files were changed by this run (the managed manifest was rewritten and the enable ran)');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(result.message).not.toMatch(/healed|re-enabled|openclaw plugins install/);
    expect(backups(p.root)).toHaveLength(1);
  });
  it('control (SF1): the enable child only enables the entry — the install runs and the repair heals', async () => {
    const p = matching(DRIFT, false);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args.join(' ') === enableArgs.join(' ')) openclawJson(true);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(fake.runs).toEqual([enableArgs, realtimePluginInstallArgs(SELF())]);
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── 4. Sol r14 SF2: a plain file where the managed projects folder should be ──
  it('Sol r14 SF2: ~/.openclaw/npm/projects is a plain file and the index selects a live copy outside it — could not be checked, never not-managed / no managed pins', async () => {
    const outside = path.join(home, 'outside-copy');
    put(path.join(outside, 'package.json'), pluginPackageText(SELF()));
    put(path.join(outside, 'openclaw.plugin.json'), pluginManifestText(SELF()));
    put(path.join(outside, 'dist', 'index.js'), '');
    put(projects(), 'a plain file, not a folder');
    writeIndex(outside, SELF());
    openclawJson(true);
    fake.bin = runner();
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ row: row.status, repair: result.status }).toEqual({ row: 'warn', repair: 'failed' });
    expect(result.message).not.toMatch(/nothing to reconcile|not installed/i);
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
  });
  it('control (SF2): the same live copy outside the managed projects folder, with a real projects folder — still "no managed pins" (unchanged)', async () => {
    const outside = path.join(home, 'outside-copy');
    put(path.join(outside, 'package.json'), pluginPackageText(SELF()));
    put(path.join(outside, 'openclaw.plugin.json'), pluginManifestText(SELF()));
    put(path.join(outside, 'dist', 'index.js'), '');
    fs.mkdirSync(projects(), { recursive: true });
    writeIndex(outside, SELF());
    openclawJson(true);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('no-managed-pins');
  });
});

describe('PR A r17: one launch gate before every OpenClaw child; an unreadable version on a bound dangling record', () => {
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const dbFile = (): string => path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const enableArgs = ['plugins', 'enable', ID];
  const UNREADABLE_VERSION = 'OpenClaw\'s install record names a version this check cannot read';
  const BYTES_CHANGED = 'the managed project\'s package.json is no longer exactly what this repair wrote';
  const DENIED = 'OpenClaw\'s plugin policy now excludes the plugin';
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const editRecord = (edit: (rec: Json) => void): void => {
    const db = new Database(dbFile());
    try {
      const value = JSON.parse((db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string }).value_json);
      edit(value.index.installRecords[ID]);
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(value));
    } finally {
      db.close();
    }
  };
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  const installArgs = (): string[] => realtimePluginInstallArgs(SELF());
  /** The anchored `npm:` refusal an OpenClaw older than the prefix prints (openclaw-plugin-spec.ts ALLOWED_REFUSAL_LINES). */
  const legacyRefusal = (): SpawnSyncReturns<string> => ({ ...exit(1), stderr: 'Error: unsupported npm spec: protocol specs are not allowed\n' });
  /** A managed project whose plugin build is gone while the index still names it (the bound dangling case). */
  const boundDangling = (edit?: (rec: Json) => void): { root: string; dir: string } => {
    const p = matching(DRIFT);
    fs.rmSync(path.join(p.root, 'node_modules'), { recursive: true, force: true });
    if (edit) editRecord(edit);
    return p;
  };
  const rebuild = (dir: string): void => {
    put(path.join(dir, 'package.json'), pluginPackageText(SELF()));
    put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(SELF()));
    put(path.join(dir, 'dist', 'index.js'), '');
  };
  const gateMessage = (message: string, lead: RegExp, done: string, why: string): void => {
    expect(message).toMatch(lead);
    expect(message).toContain(why);
    expect(message).toContain(`Files were changed by this run (${done})`);
    expect(message).toMatch(/the manifest backup was written to .*package\.json\.repair-backup-\S+ \(this step did not remove it\)/);
    expect(message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(message).not.toMatch(/healed|re-enabled|openclaw plugins install/);
    // r18 (Sol r16 SHOULD-FIX): with no install child run, the transcript
    // never printed the install command or "reinstalling".
    if (!fake.runs.some((r) => r[1] === 'install')) {
      const printed = (console.log as unknown as jest.Mock).mock.calls.map((c) => c.map(String).join(' ')).join('\n');
      expect(printed).not.toMatch(/reinstalling|plugins install/);
    }
  };

  // ── 1. Sol r15 B1: the claimed version is read before the dangling return ──
  it.each([
    ['`resolvedVersion: \'latest\'` (Sol r15)', (rec: Json) => { rec.resolvedVersion = 'latest'; }],
    ['no `resolvedVersion` and `version: \'^5\'`', (rec: Json) => { delete rec.resolvedVersion; rec.version = '^5'; }],
  ] as const)('Sol r15 B1: a bound dangling record with %s — could not be checked in Doctor and repair: no offer, no backup, no installer', async (_name, edit) => {
    boundDangling(edit);
    fake.bin = runner();
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ row: row.status, offered: /shieldcortex openclaw repair/.test(row.fix ?? ''), repair: result.status })
      .toEqual({ row: 'warn', offered: false, repair: 'failed' });
    expect(row.message).toContain(UNREADABLE_VERSION);
    expect(result.message).toContain(UNREADABLE_VERSION);
    expect(snapshot()).toEqual(before);
    expect(fake.runs).toEqual([]);
  });
  it('control (B1): a bound dangling record with a valid version — the offer, and the repair heals', async () => {
    const p = boundDangling();
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') rebuild(p.dir);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(fake.runs).toEqual([installArgs()]);
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── 2. Sol r15 B2: the manifest bytes are bound at every launch ──
  it.each([
    ['truncates the manifest to incomplete JSON (Sol r15)', (m: string) => put(m, '{ incomplete')],
    ['rewrites the manifest as valid JSON with different pins', (m: string) => put(m, JSON.stringify({ dependencies: { peer: '1.0.0' }, overrides: { peer: '3.0.0' } }, null, 2) + '\n')],
  ] as const)('Sol r15 B2: the `plugins enable` child %s — the installer is not called, the backup is kept, the message says the manifest was rewritten and the enable ran', async (_name, effect) => {
    const p = matching(DRIFT, false);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args.join(' ') === enableArgs.join(' ')) {
        openclawJson(true);
        effect(path.join(p.root, 'package.json'));
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([enableArgs]);
    gateMessage(result.message, new RegExp(`^\`openclaw plugins enable ${ID}\` ran, but what this repair checked before it no longer holds, so the reinstall did not run: `), 'the managed manifest was rewritten and the enable ran', BYTES_CHANGED);
    expect(backups(p.root)).toHaveLength(1);
  });
  it('r17 gate (no enable): the manifest changes after the write and before the first install — the installer is not called, the backup is kept', async () => {
    const p = matching(DRIFT, true);
    // The binary lookup runs after the manifest write and before the first launch.
    const deps = { ...fake.deps, resolveOpenClawBin: (): string | null => { put(path.join(p.root, 'package.json'), JSON.stringify(DRIFT)); return runner(); } };
    const result = await repairOpenClawManagedPins(home, undefined, deps);
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([]);
    gateMessage(result.message, /^What this repair checked before it no longer holds, so the reinstall did not run: /, 'the managed manifest was rewritten', BYTES_CHANGED);
    expect(backups(p.root)).toHaveLength(1);
  });
  it('r17 gate (before enable): the policy changes after the write and before `plugins enable` — no child runs at all, the backup is kept', async () => {
    const p = matching(DRIFT, false);
    const deps = { ...fake.deps, resolveOpenClawBin: (): string | null => { editConfig((c) => { c.plugins.deny = [ID]; }); return runner(); } };
    const result = await repairOpenClawManagedPins(home, undefined, deps);
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([]);
    gateMessage(result.message, new RegExp(`^What this repair checked before it no longer holds, so \`openclaw plugins enable ${ID}\` and the reinstall did not run: `), 'the managed manifest was rewritten', DENIED);
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── 3. Sol r15 SHOULD-FIX: the bare-spec retry goes through the gate too (public path: a stub child prints the legacy refusal) ──
  it('Sol r15 SHOULD-FIX: the first install takes the legacy-refusal branch and adds a deny while it runs — the retry is not launched, the message says the first install was attempted', async () => {
    const p = matching(DRIFT, true);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args.join(' ') === installArgs().join(' ')) {
        editConfig((c) => { c.plugins.deny = [ID]; });
        return legacyRefusal();
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([installArgs()]);
    gateMessage(result.message, /^The first install attempt ran \(OpenClaw refused its `npm:` source\), but what this repair checked before it no longer holds, so the retry with the bare package name did not run: /, 'the managed manifest was rewritten and the first install attempt ran', DENIED);
    expect(backups(p.root)).toHaveLength(1);
  });
  it('control (SHOULD-FIX): the legacy refusal with nothing changed — the one bare-spec retry runs through the gate and the repair heals', async () => {
    const p = matching(DRIFT, true);
    fake.bin = runner();
    fake.onRun = (args) => (args.join(' ') === installArgs().join(' ') ? legacyRefusal() : ok());
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(fake.runs).toEqual([installArgs(), bareFallbackArgs(installArgs())]);
    expect(backups(p.root)).toHaveLength(1);
  });
});

describe('PR A r18: one gate for every side effect — the byte chain from the first read, phase-specific refusals, a command-free transcript before each launch', () => {
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const DENIED = 'OpenClaw\'s plugin policy now excludes the plugin';
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  const installArgs = (): string[] => realtimePluginInstallArgs(SELF());
  /**
   * The whole transcript this process writes while the repair runs: every
   * console.log / console.warn / console.error call and every raw write to
   * stdout / stderr, in order.
   */
  const captureTranscript = (onLine?: (line: string) => void): string[] => {
    const lines: string[] = [];
    const record = (text: string): void => {
      lines.push(text);
      onLine?.(text);
    };
    const fmt = (args: unknown[]): string => args.map((a) => String(a)).join(' ');
    (console.log as unknown as jest.Mock).mockImplementation((...args: unknown[]) => record(fmt(args)));
    jest.spyOn(console, 'warn').mockImplementation((...args: unknown[]) => record(fmt(args)));
    jest.spyOn(console, 'error').mockImplementation((...args: unknown[]) => record(fmt(args)));
    jest.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown) => { record(String(chunk)); return true; }) as typeof process.stdout.write);
    jest.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => { record(String(chunk)); return true; }) as typeof process.stderr.write);
    return lines;
  };
  /** Run `effect` once, when the repair prints the line starting with `cue`. */
  const onCue = (cue: string, effect: () => void): { fired: () => boolean; lines: string[] } => {
    let fired = false;
    const lines = captureTranscript((line) => {
      if (!fired && line.startsWith(cue)) {
        fired = true;
        effect();
      }
    });
    return { fired: () => fired, lines };
  };
  const PRE_BACKUP_CUE = 'Reconciling OpenClaw managed plugin pins';
  const PRE_RENAME_CUE = '  - safety backup: ';

  // ── 1. Sol r16 B1: before the backup, the bytes and identity of the FIRST read ──
  it('Sol r16 B1: a formatting-only manifest edit after the pin read, before the backup — no backup, the edited bytes untouched, no child, nothing was changed', async () => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    const edited = JSON.stringify(DRIFT, null, 4) + '\n\n';
    const cue = onCue(PRE_BACKUP_CUE, () => put(manifest, edited));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect({ status: result.status, bytes: fs.readFileSync(manifest, 'utf8'), backups: backups(p.root).length, runs: fake.runs })
      .toEqual({ status: 'failed', bytes: edited, backups: 0, runs: [] });
    expect(result.message).toMatch(/^The managed project's package\.json changed while this repair was running; nothing was changed\. /);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r16 B1: a deny added after the pin read, before the backup — no backup, no rewrite, no child, and the message says nothing was changed', async () => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    const before = fs.readFileSync(manifest);
    const cue = onCue(PRE_BACKUP_CUE, () => editConfig((cfg) => { cfg.plugins.deny = [ID]; }));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect({ status: result.status, unchangedBytes: fs.readFileSync(manifest).equals(before), backups: backups(p.root).length, runs: fake.runs })
      .toEqual({ status: 'failed', unchangedBytes: true, backups: 0, runs: [] });
    expect(result.message).toMatch(new RegExp(`^What this repair checked before it no longer holds, so nothing was changed: ${DENIED.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(result.message).not.toMatch(/backup|rewritten|openclaw plugins install/);
  });

  // ── 2. between the backup and the rename ──
  it('r18 gate (before the rename): a formatting-only edit after the backup — the backup is kept, the manifest is not rewritten, no child', async () => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const edited = JSON.stringify(DRIFT, null, 4) + '\n';
    const cue = onCue(PRE_RENAME_CUE, () => put(manifest, edited));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest, 'utf8')).toBe(edited);
    expect(backups(p.root)).toHaveLength(1);
    expect(fs.readFileSync(path.join(p.root, backups(p.root)[0])).equals(original)).toBe(true);
    expect(fake.runs).toEqual([]);
    expect(fs.readdirSync(p.root).filter((f) => f.endsWith('.tmp'))).toEqual([]);
    expect(result.message).toMatch(/^The managed project's package\.json changed while this repair was running; the manifest was not rewritten\. A safety backup of the contents read earlier was written to .*package\.json\.repair-backup-/);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('r18 gate (before the rename): a deny added after the backup — the backup is kept, the manifest is not rewritten, no child', async () => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const cue = onCue(PRE_RENAME_CUE, () => editConfig((cfg) => { cfg.plugins.deny = [ID]; }));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toHaveLength(1);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^What this repair checked before it no longer holds, so the manifest was not rewritten: /);
    expect(result.message).toContain(DENIED);
    expect(result.message).toMatch(/ A safety backup of the contents read earlier was written to .*package\.json\.repair-backup-/);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });

  // ── 3. the backup is the original bytes ──
  it('r18: the backup holds exactly the bytes of the first read (tabs, key order and trailing whitespace kept), not a reserialisation', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = Buffer.from('{\t"overrides": { "peer": "2.0.0" },\n\t"dependencies": {"peer":"1.0.0"}   }\n\n', 'utf-8');
    fs.writeFileSync(manifest, original);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
    expect(fs.readFileSync(path.join(p.root, backups(p.root)[0])).equals(original)).toBe(true);
  });

  // ── 4. Sol r16 SHOULD-FIX: no command line before the gate for that launch passes ──
  it('Sol r16 SHOULD-FIX: no enable; the policy gains an exclusion just before the first install — the whole transcript has no install command line and no "reinstalling"', async () => {
    const p = matching(DRIFT, true);
    const lines = captureTranscript();
    // The binary lookup runs after the rename and before the first install's gate.
    const deps = { ...fake.deps, resolveOpenClawBin: (): string | null => { editConfig((c) => { c.plugins.deny = [ID]; }); return runner(); } };
    const result = await repairOpenClawManagedPins(home, undefined, deps);
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^What this repair checked before it no longer holds, so the reinstall did not run: /);
    expect(result.message).toContain(DENIED);
    const transcript = lines.join('\n');
    expect(transcript).not.toMatch(/plugins install|reinstalling|npm:@drakon-systems/);
    expect(lines).toHaveLength(4);
    expect(lines.slice(0, 3)).toEqual([
      'Reconciling OpenClaw managed plugin pins (EOVERRIDE guard):',
      '  - version-drifted now: peer (1.0.0→2.0.0)',
      '  - stripping override-shadowed peer pin(s): peer (re-derived at the current override on reinstall)',
    ]);
    // r19 (Opus r17 NIT-2): `~/…` also under a symlinked TMPDIR (the shared home-relative display).
    expect(lines[3]).toMatch(/^ {2}- safety backup: ~\/\.openclaw\/npm\/projects\/drakon-systems-shieldcortex-realtime-aaa\/package\.json\.repair-backup-\S+$/);
    expect(backups(p.root)).toHaveLength(1);
  });
  it('control (SHOULD-FIX): the gate passes — the transcript prints the install command once, after the backup, and the repair heals', async () => {
    matching(DRIFT, true);
    const lines = captureTranscript();
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(fake.runs).toEqual([installArgs()]);
    expect(lines.filter((l) => /reinstalling/.test(l))).toEqual([`  - reinstalling: openclaw ${installArgs().join(' ')}`]);
    expect(lines.findIndex((l) => /reinstalling/.test(l))).toBeGreaterThan(lines.findIndex((l) => l.startsWith(PRE_RENAME_CUE)));
  });

  // ── 4b. Opus r15 NIT-3: `warning` / `generated_at_ms` capped in SQL (pins: the verdict was already fail-closed) ──
  const legacyWith = (warningSql: string, generatedSql: string): { root: string } => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    const dbPath = path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    const db = new Database(dbPath);
    try {
      db.prepare(`CREATE TABLE installed_plugin_index (index_key TEXT PRIMARY KEY, install_records_json TEXT, plugins_json TEXT, warning TEXT, generated_at_ms, ${LEGACY_INDEX_EXTRA_COLUMNS})`).run();
      db.prepare(`INSERT INTO installed_plugin_index VALUES (?, ?, ?, ${warningSql}, ${generatedSql}, ?, ?, ?, ?, ?, ?, ?)`).run(
        'installed-plugin-index',
        JSON.stringify({ [ID]: npmInstallRecord({ source: 'npm', installPath: p.dir, version: SELF() }) }),
        JSON.stringify([rosterRow({ pluginId: ID, rootDir: p.dir, enabled: true })]),
        ...LEGACY_INDEX_EXTRA_VALUES,
      );
    } finally {
      db.close();
    }
    openclawJson(true);
    return p;
  };
  const OVER_CAP = `replace(hex(zeroblob(${8 * 1024 * 1024 + 1})), '0', 'x')`;
  it.each([
    ['`warning`', OVER_CAP, '1'],
    ['`generated_at_ms`', 'NULL', OVER_CAP],
  ] as const)('Opus r15 NIT-3 (pin): a retired row whose %s is over the size cap — could not be checked, no offer, no write', async (_name, warningSql, generatedSql) => {
    const p = legacyWith(warningSql, generatedSql);
    fake.bin = runner();
    const before = snapshot();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ row: row.status, offered: /shieldcortex openclaw repair/.test(row.fix ?? ''), repair: result.status }).toEqual({ row: 'warn', offered: false, repair: 'failed' });
    expect(result.message).toContain('OpenClaw\'s install index could not be read, so whether the plugin is installed, and which copy, is unknown');
    expect(snapshot()).toEqual(before);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('control (NIT-3): the same retired row with an ordinary `warning` and `generated_at_ms` — still read: the offer', async () => {
    legacyWith("'a warning'", '1');
    expect((await checkOpenClawManagedPinDrift(home)).fix).toMatch(/^Run `shieldcortex openclaw repair`/);
  });

  // ── 5. Opus r16 NITs ──
  it('Opus r16 NIT-2: the enable fails and the install gate then refuses — the message keeps the enable\'s failure', async () => {
    matching(DRIFT, false);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args.join(' ') === ['plugins', 'enable', ID].join(' ')) {
        editConfig((c) => { c.plugins.deny = [ID]; });
        return exit(1);
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([['plugins', 'enable', ID]]);
    expect(result.message).toContain('Files were changed by this run (the managed manifest was rewritten and the enable ran and failed (exit 1))');
  });
  it('Opus r16 NIT-4: an UNBOUND dangling record (no project left) whose claimed version is not a version — could not be checked, never "not installed"', async () => {
    const a = project('drakon-systems-shieldcortex-realtime-aaa', SELF(), DRIFT);
    writeIndex(a.dir, SELF(), 'latest');
    baseConfig();
    fs.rmSync(a.root, { recursive: true, force: true });
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect({ row: row.status, repair: result.status }).toEqual({ row: 'warn', repair: 'failed' });
    expect(row.message).toContain('OpenClaw\'s install record names a version this check cannot read');
    expect(fake.runs).toEqual([]);
  });
});

describe('PR A r19: the staging write is gated and bound, side files kept in every phase refusal, no install advice without the binary, a symlink-safe backup line', () => {
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const stateDb = (): string => path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const stagedFiles = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('.package.json.repair-'));
  const DENIED = 'OpenClaw\'s plugin policy now excludes the plugin';
  const SIDE_FILES = 'OpenClaw\'s state database may have gained side files while it was read';
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  /** Every console line and raw stdout/stderr write while the repair runs. */
  const captureTranscript = (onLine?: (line: string) => void): string[] => {
    const lines: string[] = [];
    const record = (text: string): void => {
      lines.push(text);
      onLine?.(text);
    };
    const fmt = (args: unknown[]): string => args.map((a) => String(a)).join(' ');
    (console.log as unknown as jest.Mock).mockImplementation((...args: unknown[]) => record(fmt(args)));
    jest.spyOn(console, 'warn').mockImplementation((...args: unknown[]) => record(fmt(args)));
    jest.spyOn(console, 'error').mockImplementation((...args: unknown[]) => record(fmt(args)));
    jest.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown) => { record(String(chunk)); return true; }) as typeof process.stdout.write);
    jest.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => { record(String(chunk)); return true; }) as typeof process.stderr.write);
    return lines;
  };
  /** Exclusive creates (`wx`) of a staging file, as the create helper opens them. */
  const watchStagingCreates = (onStaged?: (tmp: string) => void): string[] => {
    const open = fs.openSync;
    const fsync = fs.fsyncSync;
    const creates: string[] = [];
    let stagedFd: number | null = null;
    let fired = false;
    jest.spyOn(fs, 'openSync').mockImplementation(((p: fs.PathLike, ...rest: unknown[]) => {
      const fd = (open as (...a: unknown[]) => number)(p, ...rest);
      if (rest[0] === 'wx' && path.basename(String(p)).startsWith('.package.json.repair-')) {
        creates.push(String(p));
        if (stagedFd === null) stagedFd = fd;
      }
      return fd;
    }) as typeof fs.openSync);
    // r21: the staged file's descriptor is now held until after the rename,
    // so the hook fires once it is fully written (fsync returned), before
    // the rename.
    jest.spyOn(fs, 'fsyncSync').mockImplementation(((fd: number) => {
      fsync(fd);
      if (onStaged && !fired && fd === stagedFd) {
        fired = true;
        onStaged(creates[0]);
      }
    }) as typeof fs.fsyncSync);
    return creates;
  };

  // ── 1. Sol r17 B1: the staging write ──
  it('Sol r17 B1: a deny present after the backup and before staging — no exclusive create of the staged file, no rename, no child', async () => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const creates = watchStagingCreates();
    let fired = false;
    captureTranscript((line) => {
      if (!fired && line.startsWith('  - safety backup: ')) {
        fired = true;
        editConfig((cfg) => { cfg.plugins.deny = [ID]; });
      }
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fired).toBe(true);
    expect(creates).toEqual([]);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toHaveLength(1);
    expect(stagedFiles(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^What this repair checked before it no longer holds, so the manifest was not rewritten: /);
    expect(result.message).toContain(DENIED);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r17 B1: the staged file is changed in place after it was written, before the rename — no rename, the manifest untouched, this run\'s own staged file removed', async () => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const creates = watchStagingCreates((tmp) => fs.writeFileSync(tmp, JSON.stringify({ dependencies: { peer: '9.9.9' } }, null, 2) + '\n'));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(creates).toHaveLength(1);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toHaveLength(1);
    expect(stagedFiles(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^The staged replacement of the managed project's package\.json is not the file this repair wrote \(it was replaced or changed\), so the manifest was not rewritten\. A safety backup of the contents read earlier was written to /);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r17 B1: the staged file is swapped for another file (a new inode, the very bytes written) before the rename — no rename, the manifest untouched, the other file left alone', async () => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    let foreign = '';
    const creates = watchStagingCreates((tmp) => {
      const bytes = fs.readFileSync(tmp);
      const side = `${tmp}.fixture`;
      fs.writeFileSync(side, bytes);
      fs.renameSync(side, tmp);
      foreign = tmp;
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(creates).toHaveLength(1);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toHaveLength(1);
    expect(fake.runs).toEqual([]);
    // Not this run's file (another inode): never removed by it.
    expect(fs.existsSync(foreign)).toBe(true);
    expect(result.message).toMatch(/^The staged replacement of the managed project's package\.json is not the file this repair wrote/);
  });

  // ── 2. Sol r17 SF1 / Opus r17 SHOULD-FIX: a gate's own state read left side files ──
  const walSwitchAt = (attempt: number): { attempts: () => number } => {
    let attempts = 0;
    setLiveReadHook((when) => {
      if (when !== 'before' || ++attempts !== attempt) return;
      const db = new Database(stateDb());
      try {
        expect(db.pragma('journal_mode = WAL', { simple: true })).toBe('wal');
      } finally {
        db.close();
      }
    });
    return { attempts: () => attempts };
  };
  it('Sol r17 SF1: a rollback-to-WAL switch during the before-backup gate\'s read — not "nothing was changed"; the manifest and installer untouched, the side-file sentence', async () => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const hook = walSwitchAt(2);
    fake.bin = runner();
    let result: Awaited<ReturnType<typeof repairOpenClawManagedPins>>;
    try {
      result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    } finally {
      setLiveReadHook(null);
    }
    expect(hook.attempts()).toBe(2);
    expect(fs.existsSync(`${stateDb()}-wal`)).toBe(true);
    expect(result.status).toBe('failed');
    expect(backups(p.root)).toEqual([]);
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(fake.runs).toEqual([]);
    expect(result.message).not.toContain('nothing was changed');
    expect(result.message).toContain('the managed manifest and the installer were not touched');
    expect(result.message).toContain(SIDE_FILES);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r17 SF1 (later phase): the switch during the before-stage gate\'s read — the phase facts (backup kept, manifest not rewritten) plus the side-file sentence', async () => {
    const p = matching(DRIFT, false);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const hook = walSwitchAt(3);
    fake.bin = runner();
    let result: Awaited<ReturnType<typeof repairOpenClawManagedPins>>;
    try {
      result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    } finally {
      setLiveReadHook(null);
    }
    expect(hook.attempts()).toBe(3);
    expect(result.status).toBe('failed');
    expect(backups(p.root)).toHaveLength(1);
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/so the manifest was not rewritten/);
    expect(result.message).toMatch(/A safety backup of the contents read earlier was written to .*package\.json\.repair-backup-/);
    expect(result.message).toContain(SIDE_FILES);
    expect(result.message).not.toContain('nothing was changed');
  });

  // ── 3. Sol r17 SF2 / Opus r17 NIT-1: no binary after the rewrite ──
  it('Sol r17 SF2: the lookup finds no `openclaw` and a fresh exclusion is on disk — inspection only: no install or restart command anywhere in the transcript', async () => {
    const p = matching(DRIFT, true);
    const lines = captureTranscript();
    const deps = { ...fake.deps, resolveOpenClawBin: (): string | null => { editConfig((c) => { c.plugins.deny = [ID]; }); return null; } };
    const result = await repairOpenClawManagedPins(home, undefined, deps);
    expect(result.status).toBe('failed');
    expect(backups(p.root)).toHaveLength(1);
    expect(fake.runs).toEqual([]);
    const all = [...lines, result.message].join('\n');
    expect(all).not.toMatch(/plugins install|gateway restart|reinstalling|npm:@drakon-systems/);
    expect(result.message).toMatch(/^Manifest reconciled, but `openclaw` is not on PATH to reinstall, so the reinstall did not run and nothing was checked again\. Files were changed by this run \(the managed manifest was rewritten\); the manifest backup was written to .*package\.json\.repair-backup-\S+ \(this step did not remove it\)\. Once `openclaw` is on PATH: /);
    expect(result.message.endsWith(INSPECT)).toBe(true);
  });

  // ── 4. Opus r17 NIT-2: the backup line through the shared home-relative display ──
  it('Opus r17 NIT-2: the home reached through a symlink — the backup progress line is still `~/…`', async () => {
    matching(DRIFT, true);
    const aliasHome = path.join(os.tmpdir(), `${path.basename(home)}-alias`);
    fs.symlinkSync(home, aliasHome);
    const lines = captureTranscript();
    try {
      await repairOpenClawManagedPins(aliasHome, undefined, fake.deps);
    } finally {
      fs.unlinkSync(aliasHome);
    }
    const line = lines.find((l) => l.startsWith('  - safety backup: '));
    expect(line).toMatch(/^ {2}- safety backup: ~\/\.openclaw\/npm\/projects\/drakon-systems-shieldcortex-realtime-aaa\/package\.json\.repair-backup-\S+$/);
  });
});

describe('PR A r20: identity-checked cleanup at create, operational messages state only guaranteed facts, gate refusals from current evidence', () => {
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const stagedFiles = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('.package.json.repair-'));
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  const isBackup = (p: string): boolean => path.basename(p).startsWith('package.json.repair-backup-');
  const isStaged = (p: string): boolean => path.basename(p).startsWith('.package.json.repair-');
  /**
   * The descriptor of the first exclusive (`wx`) create whose name `which`
   * matches, and a hook on one fd-level call made on it (after the open, the
   * create helper's chown / chmod / write / fsync), plus a close hook.
   */
  const onCreate = (
    which: (p: string) => boolean,
    hooks: { fchmod?: (file: string) => void; fsync?: (file: string) => void; fsynced?: (file: string) => void; closed?: (file: string) => void },
  ): { file: () => string } => {
    const open = fs.openSync;
    const fchmod = fs.fchmodSync;
    const fsync = fs.fsyncSync;
    const close = fs.closeSync;
    let fd: number | null = null;
    let file = '';
    jest.spyOn(fs, 'openSync').mockImplementation(((p: fs.PathLike, ...rest: unknown[]) => {
      const got = (open as (...a: unknown[]) => number)(p, ...rest);
      if (fd === null && rest[0] === 'wx' && which(String(p))) {
        fd = got;
        file = String(p);
      }
      return got;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'fchmodSync').mockImplementation(((f: number, m: fs.Mode) => {
      if (f === fd && hooks.fchmod) hooks.fchmod(file);
      return fchmod(f, m);
    }) as typeof fs.fchmodSync);
    jest.spyOn(fs, 'fsyncSync').mockImplementation(((f: number) => {
      if (f === fd && hooks.fsync) hooks.fsync(file);
      fsync(f);
      // r21: fully written, the descriptor still held.
      if (f === fd && hooks.fsynced) hooks.fsynced(file);
    }) as typeof fs.fsyncSync);
    jest.spyOn(fs, 'closeSync').mockImplementation(((f: number) => {
      close(f);
      if (f === fd) {
        fd = null;
        hooks.closed?.(file);
      }
    }) as typeof fs.closeSync);
    return { file: () => file };
  };
  /** Put another file (a new inode) at `file`'s name, as another process could. */
  const swapIn = (file: string, text: string): void => {
    const side = `${file}.fixture`;
    fs.writeFileSync(side, text);
    fs.renameSync(side, file);
  };
  const eio = (call: string): Error => Object.assign(new Error(`EIO: i/o error, ${call}`), { code: 'EIO' });
  const FOREIGN = '{"not":"this run\'s file"}\n';

  // ── 1. Sol r18 B1: identity at create ──
  it('Sol r18 B1 (staged): fsync fails after the staged name was swapped for another file — the other file survives, the message says the staged file was left in place unverified', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const seen = onCreate(isStaged, { fsync: (file) => { swapIn(file, FOREIGN); throw eio('fsync'); } });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(seen.file()).not.toBe('');
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(fake.runs).toEqual([]);
    // Not this run's file: never removed by it.
    expect(fs.existsSync(seen.file())).toBe(true);
    expect(fs.readFileSync(seen.file(), 'utf-8')).toBe(FOREIGN);
    expect(result.message).toMatch(/^Could not write the project manifest \(EIO: i\/o error, fsync\); the manifest was not rewritten and no child ran\. A safety backup of the contents read earlier was written to /);
    expect(result.message).toContain(` The staged file this repair created at ${seen.file()} could not be verified or removed; it may remain.`);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r18 B1 (staged, control): fsync fails with no swap — this run\'s own staged file is removed, nothing is said to be left', async () => {
    const p = matching(DRIFT, true);
    const seen = onCreate(isStaged, { fsync: () => { throw eio('fsync'); } });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(seen.file()).not.toBe('');
    expect(result.status).toBe('failed');
    expect(fs.existsSync(seen.file())).toBe(false);
    expect(stagedFiles(p.root)).toEqual([]);
    expect(backups(p.root)).toHaveLength(1);
    expect(fake.runs).toEqual([]);
    expect(result.message).not.toContain('left in place');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r18 B1 (backup): chmod fails after the backup name was swapped for another file — the other file survives, the message says the backup file was left in place unverified', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const seen = onCreate(isBackup, { fchmod: (file) => { swapIn(file, FOREIGN); throw eio('fchmod'); } });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(seen.file()).not.toBe('');
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(stagedFiles(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(fs.existsSync(seen.file())).toBe(true);
    expect(fs.readFileSync(seen.file(), 'utf-8')).toBe(FOREIGN);
    expect(result.message).toMatch(/^Could not write a safety backup of the project manifest \(EIO: i\/o error, fchmod\); no managed rewrite and no child ran\./);
    expect(result.message).toContain(` The backup file this repair created at ${seen.file()} could not be verified or removed; it may remain (it may be a partial backup).`);
    expect(result.message).not.toContain('nothing was changed');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r18 B1 (backup, control): fsync fails with no swap — this run\'s own backup file is removed, nothing is said to be left', async () => {
    const p = matching(DRIFT, true);
    const seen = onCreate(isBackup, { fsync: () => { throw eio('fsync'); } });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(seen.file()).not.toBe('');
    expect(result.status).toBe('failed');
    expect(fs.existsSync(seen.file())).toBe(false);
    expect(backups(p.root)).toEqual([]);
    expect(stagedFiles(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^Could not write a safety backup of the project manifest \(EIO: i\/o error, fsync\); no managed rewrite and no child ran\./);
    expect(result.message).not.toContain('left in place');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });

  // ── 2. Sol r18 SF1: operational messages ──
  it('Sol r18 SF1 (read-back): the backup does not read back as the original bytes — "could not be verified", its path only as where it was written, no child, inspection', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const seen = onCreate(isBackup, { fsynced: (file) => fs.appendFileSync(file, ' ') });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(new RegExp(`^The safety backup written to ${seen.file().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} could not be verified \\(it did not read back as the bytes read earlier\\), so the manifest was not rewritten and no child ran; this step did not remove it\\.`));
    expect(result.message).not.toContain('the file written is at');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r18 SF1 (staged check): the staged file cannot be inspected before the rename — "could not be verified", not "replaced or changed"; own staged file removed', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const lstat = fs.lstatSync;
    let armed = '';
    let failed = 0;
    const seen = onCreate(isStaged, { fsynced: (file) => { armed = file; } });
    jest.spyOn(fs, 'lstatSync').mockImplementation(((p2: fs.PathLike, ...rest: unknown[]) => {
      if (armed !== '' && String(p2) === armed && failed === 0) {
        failed++;
        throw eio('lstat');
      }
      return (lstat as (...a: unknown[]) => fs.Stats)(p2, ...rest);
    }) as typeof fs.lstatSync);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(failed).toBe(1);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(fs.existsSync(seen.file())).toBe(false);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^The staged replacement of the managed project's package\.json could not be verified as the file this repair wrote, so the manifest was not rewritten\. A safety backup of the contents read earlier was written to /);
    expect(result.message).not.toContain('replaced or changed');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r18 SF1 (write error): the rename fails — the write-error message ends with the inspection hint; own staged file removed', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const rename = fs.renameSync;
    jest.spyOn(fs, 'renameSync').mockImplementation(((from: fs.PathLike, to: fs.PathLike) => {
      // The repair renames onto the real path (a symlinked TMPDIR differs).
      if (isStaged(String(from)) && String(to) === fs.realpathSync(manifest)) throw Object.assign(new Error('EXDEV: cross-device link not permitted, rename'), { code: 'EXDEV' });
      return rename(from, to);
    }) as typeof fs.renameSync);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(stagedFiles(p.root)).toEqual([]);
    expect(backups(p.root)).toHaveLength(1);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^Could not write the project manifest \(EXDEV: cross-device link not permitted, rename\); the manifest was not rewritten and no child ran\. A safety backup of the contents read earlier was written to /);
    expect(result.message).not.toContain('left in place');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });

  // ── 3. Sol r18 SF2: gate refusals from current evidence ──
  const atHeader = (act: () => void): { fired: () => boolean } => {
    let fired = false;
    (console.log as unknown as jest.Mock).mockImplementation((...args: unknown[]) => {
      if (!fired && String(args[0]).startsWith('Reconciling OpenClaw managed plugin pins')) {
        fired = true;
        act();
      }
    });
    return { fired: () => fired };
  };
  it('Sol r18 SF2 (disabled fact): the entry is enabled by another process, then the index changes — the refusal does not say config still disables it', async () => {
    const p = matching(DRIFT, false);
    const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF());
    const cue = atHeader(() => {
      editConfig((cfg) => { cfg.plugins.entries[ID].enabled = true; });
      fs.rmSync(path.join(home, '.openclaw', 'state'), { recursive: true, force: true });
      writeIndex(other.dir, SELF());
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(result.message).toContain('OpenClaw\'s install index no longer selects the copy checked before');
    expect(result.message).not.toContain('OpenClaw config also disables the plugin');
    expect(result.message).toContain('OpenClaw config disabled the plugin when this repair started.');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r18 SF2 (disabled fact, control): the entry stays disabled and the index changes — the fresh sample still disables it, so it says so', async () => {
    matching(DRIFT, false);
    const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF());
    atHeader(() => {
      fs.rmSync(path.join(home, '.openclaw', 'state'), { recursive: true, force: true });
      writeIndex(other.dir, SELF());
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain('OpenClaw config also disables the plugin.');
    expect(result.message).not.toContain('when this repair started');
  });
  it('Sol r18 SF2 (target): the selected copy is now in a different managed project — the refusal says the project could not be rebound, not that its folder moved', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const other = project('drakon-systems-shieldcortex-realtime-bbb', SELF());
    // r25 (Sol r23 B2): the gate's project is the selected copy's own (main's
    // resolver, which an installs.json edit used to redirect, is not asked):
    // after the header, the selected folder's real path is in another project.
    const real = fs.realpathSync;
    const otherReal = real(other.dir);
    let moved = false;
    jest.spyOn(fs, 'realpathSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) =>
      moved && String(q) === p.dir ? otherReal : (real as (...a: unknown[]) => unknown)(q, ...rest)) as typeof fs.realpathSync);
    const cue = atHeader(() => {
      moved = true;
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^This repair could not rebind the managed project \(the copy OpenClaw selects is now in a different managed project\), so /);
    expect(result.message).not.toContain('folder moved');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
});

describe('PR A r21: live references for every removal, three-state re-checks and cleanup, observed facts only', () => {
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  const isBackup = (p: string): boolean => path.basename(p).startsWith('package.json.repair-backup-');
  const isStaged = (p: string): boolean => path.basename(p).startsWith('.package.json.repair-');
  const errno = (code: string, call: string): Error => Object.assign(new Error(`${code}: injected, ${call}`), { code });
  const NOT_REMOVED = 'could not be verified or removed; it may remain';
  type Ev = { op: 'open' | 'close' | 'close-failed' | 'unlink' | 'rename'; file: string };
  /**
   * The fs calls on the first exclusive (`wx`) create whose name `which`
   * matches: its open, every close of its descriptor (and whether it threw),
   * every unlink and rename of its name — in order — plus narrow hooks.
   */
  const traceCreate = (
    which: (p: string) => boolean,
    hooks: {
      fsynced?: (file: string) => void;
      closeThrows?: boolean;
      rename?: (from: string, to: string) => void;
    } = {},
  ): { events: Ev[]; file: () => string; failFstat: () => void; failLstat: (code: string) => void; clearFailures: () => void } => {
    const open = fs.openSync;
    const fsync = fs.fsyncSync;
    const close = fs.closeSync;
    const unlink = fs.unlinkSync;
    const rename = fs.renameSync;
    const fstat = fs.fstatSync;
    const lstat = fs.lstatSync;
    const events: Ev[] = [];
    let fd: number | null = null;
    let file = '';
    let fstatFails = false;
    let lstatFails: string | null = null;
    jest.spyOn(fs, 'openSync').mockImplementation(((p: fs.PathLike, ...rest: unknown[]) => {
      const got = (open as (...a: unknown[]) => number)(p, ...rest);
      if (file === '' && rest[0] === 'wx' && which(String(p))) {
        fd = got;
        file = String(p);
        events.push({ op: 'open', file });
      }
      return got;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'fsyncSync').mockImplementation(((f: number) => {
      fsync(f);
      if (f === fd && hooks.fsynced) hooks.fsynced(file);
    }) as typeof fs.fsyncSync);
    jest.spyOn(fs, 'closeSync').mockImplementation(((f: number) => {
      if (f !== fd) return close(f);
      fd = null;
      // The descriptor is released either way (as on Linux), then the error.
      close(f);
      if (hooks.closeThrows) {
        events.push({ op: 'close-failed', file });
        throw errno('EIO', 'close');
      }
      events.push({ op: 'close', file });
    }) as typeof fs.closeSync);
    jest.spyOn(fs, 'unlinkSync').mockImplementation(((p: fs.PathLike) => {
      if (file !== '' && String(p) === file) events.push({ op: 'unlink', file });
      return unlink(p);
    }) as typeof fs.unlinkSync);
    jest.spyOn(fs, 'renameSync').mockImplementation(((from: fs.PathLike, to: fs.PathLike) => {
      if (file !== '' && String(from) === file) {
        events.push({ op: 'rename', file });
        hooks.rename?.(String(from), String(to));
      }
      return rename(from, to);
    }) as typeof fs.renameSync);
    jest.spyOn(fs, 'fstatSync').mockImplementation(((f: number, ...rest: unknown[]) => {
      if (fstatFails && f === fd) throw errno('EBADF', 'fstat');
      return (fstat as (...a: unknown[]) => fs.Stats)(f, ...rest);
    }) as typeof fs.fstatSync);
    jest.spyOn(fs, 'lstatSync').mockImplementation(((p: fs.PathLike, ...rest: unknown[]) => {
      if (lstatFails !== null && String(p) === file) throw errno(lstatFails, 'lstat');
      return (lstat as (...a: unknown[]) => fs.Stats)(p, ...rest);
    }) as typeof fs.lstatSync);
    return {
      events,
      file: () => file,
      failFstat: () => { fstatFails = true; },
      failLstat: (code) => { lstatFails = code; },
      clearFailures: () => { fstatFails = false; lstatFails = null; },
    };
  };
  /** No unlink of the name after its creating descriptor was closed (or a close of it failed). */
  const noUnlinkAfterClose = (events: Ev[]): void => {
    const closed = events.findIndex((e) => e.op === 'close' || e.op === 'close-failed');
    if (closed === -1) return;
    expect(events.slice(closed).filter((e) => e.op === 'unlink')).toEqual([]);
  };

  // ── 1. TARS A / Sol r19 B1: a live reference for every removal ──
  it('Sol r19 B1: close fails on the staged file\'s descriptor — the name is never unlinked after it (no unlink at all)', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const t = traceCreate(isStaged, { closeThrows: true });
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(t.file()).not.toBe('');
    expect(t.events.map((e) => e.op)).toContain('close-failed');
    expect(t.events.filter((e) => e.op === 'unlink')).toEqual([]);
    noUnlinkAfterClose(t.events);
    // Renamed while the descriptor was held, before the close: the decision did not rest on the close.
    expect(t.events.map((e) => e.op)).toEqual(['open', 'rename', 'close-failed']);
    expect(fs.readFileSync(manifest).equals(original)).toBe(false);
    expect(result.message).toMatch(PROCEEDED);
  });
  it('Sol r19 B1: the staged descriptor is not known to be live at the cleanup (fstat fails) — never unlinked; "could not be verified or removed; it may remain"', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const t = traceCreate(isStaged, {
      rename: (_from, to) => {
        if (to !== fs.realpathSync(manifest)) return;
        t.failFstat();
        throw errno('EXDEV', 'rename');
      },
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    t.clearFailures();
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(fake.runs).toEqual([]);
    expect(t.events.filter((e) => e.op === 'unlink')).toEqual([]);
    expect(fs.existsSync(t.file())).toBe(true);
    expect(result.message).toContain(` The staged file this repair created at ${t.file()} ${NOT_REMOVED}.`);
    expect(result.message).not.toContain('left in place');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r19 B1: the staged name is replaced, after the write, by another file with the same contents — the descriptor is held through the check, the other file is never removed', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    let same: Buffer | null = null;
    const t = traceCreate(isStaged, {
      fsynced: (file) => {
        same = fs.readFileSync(file);
        fs.writeFileSync(`${file}.fixture`, same);
        fs.renameSync(`${file}.fixture`, file);
      },
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(fake.runs).toEqual([]);
    // Held through the check: no close of the creating descriptor before the decision.
    expect(t.events[0].op).toBe('open');
    expect(t.events.filter((e) => e.op === 'unlink')).toEqual([]);
    noUnlinkAfterClose(t.events);
    expect(fs.existsSync(t.file())).toBe(true);
    expect(fs.readFileSync(t.file()).equals(same!)).toBe(true);
    expect(result.message).toMatch(/^The staged replacement of the managed project's package\.json is not the file this repair wrote \(it was replaced or changed\)/);
    expect(result.message).toContain(` The staged file this repair created at ${t.file()} ${NOT_REMOVED}.`);
  });
  it('Sol r19 B1 (control): a gate refusal after staging removes this run\'s staged file while its descriptor is still held — unlink before close', async () => {
    const p = matching(DRIFT, true);
    const t = traceCreate(isStaged, { fsynced: () => editConfig((cfg) => { cfg.plugins.deny = [ID]; }) });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([]);
    expect(fs.existsSync(t.file())).toBe(false);
    expect(t.events.map((e) => e.op)).toEqual(['open', 'unlink', 'close']);
    expect(backups(p.root)).toHaveLength(1);
    expect(result.message).toContain(' The staged file this repair created was removed.');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r19 B1 (backup): close fails on the completed backup\'s descriptor — the backup is not unlinked; refused, "this step did not remove it"', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const t = traceCreate(isBackup, { closeThrows: true });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(fake.runs).toEqual([]);
    expect(t.events.filter((e) => e.op === 'unlink')).toEqual([]);
    expect(fs.existsSync(t.file())).toBe(true);
    expect(fs.readFileSync(t.file()).equals(original)).toBe(true);
    expect(result.message).toBe(`The safety backup could not be finished (closing it failed), so the manifest was not rewritten and no child ran. It was written to ${t.file()} (this step did not remove it). ${INSPECT}`);
  });
  it.each([
    ['the staged write fails (fsync EIO)', 'fsync'],
    ['the rename fails (EXDEV)', 'rename'],
    ['a deny is added after staging', 'deny'],
    ['the manifest changes after the backup', 'drift'],
  ] as const)('Sol r19 B1 (backup pin): %s — the completed, verified backup is never unlinked', async (_name, how) => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    // The real calls, taken before the trace wraps them.
    const fsync = fs.fsyncSync;
    const rename = fs.renameSync;
    const backup = traceCreate(isBackup);
    if (how === 'fsync') {
      jest.spyOn(fs, 'fsyncSync').mockImplementation(((f: number) => {
        if (fs.readdirSync(p.root).some(isStaged)) throw errno('EIO', 'fsync');
        return fsync(f);
      }) as typeof fs.fsyncSync);
    }
    if (how === 'rename') {
      jest.spyOn(fs, 'renameSync').mockImplementation(((from: fs.PathLike, to: fs.PathLike) => {
        if (isStaged(String(from))) throw errno('EXDEV', 'rename');
        return rename(from, to);
      }) as typeof fs.renameSync);
    }
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => {
      if (!String(a[0]).startsWith('  - safety backup: ')) return;
      if (how === 'deny') editConfig((cfg) => { cfg.plugins.deny = [ID]; });
      if (how === 'drift') fs.writeFileSync(manifest, JSON.stringify({ ...DRIFT, description: 'edited' }));
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(backup.events.filter((e) => e.op === 'unlink')).toEqual([]);
    expect(fs.existsSync(backup.file())).toBe(true);
    expect(result.message).toContain(`was written to ${backup.file()} (this step did not remove it)`);
  });

  // ── 2. TARS B / Sol r19 SF1: cleanup outcome and the backup reference ──
  it('Sol r19 SF1: lstat of the staged name fails with EACCES at the cleanup — "could not be verified or removed; it may remain", never "left in place"', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const t = traceCreate(isStaged, {
      rename: (_from, to) => {
        if (to !== fs.realpathSync(manifest)) return;
        t.failLstat('EACCES');
        throw errno('EXDEV', 'rename');
      },
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    t.clearFailures();
    expect(result.status).toBe('failed');
    expect(t.events.filter((e) => e.op === 'unlink')).toEqual([]);
    expect(fs.existsSync(t.file())).toBe(true);
    expect(result.message).toContain(` The staged file this repair created at ${t.file()} ${NOT_REMOVED}.`);
    expect(result.message).not.toContain('left in place');
  });
  it('Sol r19 SF1: the manifest drifts after the backup — the refusal names where the backup was written and that this step did not remove it, not that it "is at" it', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    let backupLine = '';
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => {
      if (backupLine !== '' || !String(a[0]).startsWith('  - safety backup: ')) return;
      backupLine = String(a[0]);
      fs.writeFileSync(manifest, JSON.stringify({ ...DRIFT, description: 'edited after the backup' }));
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(backupLine).not.toBe('');
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([]);
    const [backup] = backups(p.root);
    expect(result.message).toContain(`A safety backup of the contents read earlier was written to ${path.join(fs.realpathSync(p.root), backup)} (this step did not remove it).`);
    expect(result.message).not.toMatch(/ is at | is kept at |Backup left at/);
  });

  // ── 3. TARS B / Sol r19 SF2: a read error is never an observed move or edit ──
  const atHeader = (act: () => void): void => {
    let fired = false;
    (console.log as unknown as jest.Mock).mockImplementation((...args: unknown[]) => {
      if (!fired && String(args[0]).startsWith('Reconciling OpenClaw managed plugin pins')) {
        fired = true;
        act();
      }
    });
  };
  it('Sol r19 SF2 (target check): an unchanged plain package.json whose lstat fails with EIO — "could not be re-verified", not moved or replaced; nothing written, no child', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const real = fs.realpathSync(manifest);
    const original = fs.readFileSync(manifest);
    const lstat = fs.lstatSync;
    let armed = false;
    let hits = 0;
    jest.spyOn(fs, 'lstatSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      if (armed && (String(q) === real || String(q) === manifest)) {
        hits++;
        throw errno('EIO', 'lstat');
      }
      return (lstat as (...a: unknown[]) => fs.Stats)(q, ...rest);
    }) as typeof fs.lstatSync);
    atHeader(() => { armed = true; });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    armed = false;
    expect(hits).toBeGreaterThan(0);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^The managed project could not be re-verified while this repair was running \(its package\.json could not be inspected again\), so nothing was changed\. /);
    expect(result.message).not.toMatch(/moved|removed|replaced|changed while/);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r19 SF2 (bytes check): an unchanged plain package.json whose bound read fails with EIO — "could not be re-verified", not changed; nothing written, no child', async () => {
    const p = matching(DRIFT, true);
    const manifest = path.join(p.root, 'package.json');
    const real = fs.realpathSync(manifest);
    const original = fs.readFileSync(manifest);
    const open = fs.openSync;
    let armed = false;
    let hits = 0;
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      if (armed && rest[0] !== 'wx' && (String(q) === real || String(q) === manifest)) {
        hits++;
        throw errno('EIO', 'open');
      }
      return (open as (...a: unknown[]) => number)(q, ...rest);
    }) as typeof fs.openSync);
    atHeader(() => { armed = true; });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    armed = false;
    expect(hits).toBeGreaterThan(0);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^The managed project's package\.json could not be re-verified while this repair was running \(it could not be read again\); nothing was changed\. /);
    expect(result.message).not.toMatch(/changed while|no longer exactly/);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });

  // ── 4. Sol r19 N2: observed facts in the transcript and the late refusals ──
  it('Sol r19 N2: the transcript states the disabled entry as observed, not as caused by a failed update', async () => {
    matching(DRIFT, false);
    const lines: string[] = [];
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); });
    await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(lines).toContain('  - the plugin\'s entry is disabled in config (`enabled: false`)');
    expect(lines.join('\n')).not.toMatch(/failed update|auto-disabled/);
  });
  it('Sol r19 N2: the missing-binary return keeps the disabled fact as of the latest policy read', async () => {
    matching(DRIFT, false);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.message).toMatch(PROCEEDED);
    expect(result.message).toContain(' OpenClaw config also disables the plugin. Once `openclaw` is on PATH: ');
    expect(result.message.endsWith(INSPECT)).toBe(true);
  });
  it('Sol r19 N2: an after-rename gate refusal keeps the disabled fact as of the latest policy read', async () => {
    matching(DRIFT, false);
    fake.onRun = (args) => {
      if (args[1] === 'enable') editConfig((cfg) => { cfg.plugins.entries[ID].enabled = true; cfg.plugins.deny = [ID]; });
      return ok();
    };
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['enable']);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(new RegExp(`^\`openclaw plugins enable ${ID}\` ran, but what this repair checked before it no longer holds, so the reinstall did not run: `));
    expect(result.message).toContain(' OpenClaw config disabled the plugin when this repair started.');
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
  });
  it('Sol r19 N2: an enable child that could not start is "attempted (it could not start)", never "the enable ran"', async () => {
    matching(DRIFT, false);
    fake.onRun = (args) => {
      if (args[1] === 'enable') {
        editConfig((cfg) => { cfg.plugins.deny = [ID]; });
        return { ...ok(), status: null, error: Object.assign(new Error('spawn openclaw ENOENT'), { code: 'ENOENT' }) } as unknown as SpawnSyncReturns<string>;
      }
      return ok();
    };
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['enable']);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(new RegExp(`^\`openclaw plugins enable ${ID}\` was attempted \\(it could not start\\), but what this repair checked before it no longer holds, so the reinstall did not run: `));
    expect(result.message).toContain('Files were changed by this run (the managed manifest was rewritten and the enable was attempted (it could not start))');
    expect(result.message).not.toMatch(/the enable ran|` ran, but/);
  });
});

// PR A r22: the module's own exports, read loosely so this file also loads against older builds.
const openclawModule = (await import('../openclaw.js')) as unknown as Record<string, unknown>;

describe('PR A r22: the selected copy is this plugin, exact file identity, three-state binds and leads, observed outcomes', () => {
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  const errno = (code: string, call: string): Error => Object.assign(new Error(`${code}: injected, ${call}`), { code });
  const isBackup = (p: string): boolean => path.basename(p).startsWith('package.json.repair-backup-');
  const isStaged = (p: string): boolean => path.basename(p).startsWith('.package.json.repair-');
  const realManifest = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'plugins', 'openclaw', 'openclaw.plugin.json'), 'utf-8')) as Json;
  /** The indexed copy now holds ANOTHER plugin at the same version (Sol r20 B1). */
  const foreign = (dir: string): void => {
    put(path.join(dir, 'openclaw.plugin.json'), JSON.stringify({ ...realManifest, id: 'fixture-other', version: SELF() }));
    put(path.join(dir, 'package.json'), JSON.stringify({ name: '@fixture/other', version: SELF(), openclaw: { extensions: ['./dist/index.js'] } }));
  };
  const atLine = (prefix: string, act: () => void): { fired: () => boolean } => {
    let fired = false;
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => {
      if (!fired && String(a[0]).startsWith(prefix)) {
        fired = true;
        act();
      }
    });
    return { fired: () => fired };
  };
  const HEADER = 'Reconciling OpenClaw managed plugin pins';
  const DIFFERENT = 'the copy OpenClaw\'s install index names is a different plugin';

  // ── 1. Sol r20 B1: the indexed copy must be this plugin ──
  it.each([['consistent', CONSISTENT], ['drifting', DRIFT]] as const)('Sol r20 B1: %s pins, the indexed folder holds a different plugin id at the same version — Doctor not pass and no repair offer; repair writes nothing, launches nothing, never clean or healed', async (_label, pins) => {
    const p = matching(pins);
    foreign(p.dir);
    fake.bin = runner();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row.status).not.toBe('pass');
    expect(row.fix ?? '').not.toMatch(/`shieldcortex openclaw repair`/);
    expect(row.message).toContain(DIFFERENT);
    expect(`${row.fix ?? ''}`).toContain(INSPECT);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(DIFFERENT);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(fake.runs).toEqual([]);
    expect(backups(p.root)).toEqual([]);
  });
  it('Sol r20 B1: the indexed copy has no plugin manifest — could not be identified (not accepted); nothing written', async () => {
    const p = matching(DRIFT);
    fs.rmSync(path.join(p.dir, 'openclaw.plugin.json'));
    fake.bin = runner();
    const row = await checkOpenClawManagedPinDrift(home);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(row.status).not.toBe('pass');
    expect(row.message).toContain('could not be identified as this plugin');
    expect(result.status).toBe('failed');
    expect(result.message).toContain('could not be identified as this plugin');
    expect(fake.runs).toEqual([]);
    expect(backups(p.root)).toEqual([]);
  });
  it('Sol r20 B1: the foreign id appears only after the preflight, before the backup — the gate refuses: no backup, no child', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const cue = atLine(HEADER, () => foreign(p.dir));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    // r23 (Opus r21 NIT-2): an observed contradiction, so the observed lead.
    expect(result.message).toMatch(/^What this repair checked before it no longer holds, so nothing was changed: the copy OpenClaw selects is no longer this plugin as it ships \(the copy OpenClaw's install index names is a different plugin/);
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r20 B1: the install leaves a different plugin at the selected folder — the postflight never reports healed', async () => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') foreign(p.dir);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['install']);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but could not tell which copy OpenClaw selected — the copy OpenClaw's install index names is a different plugin/);
  });
  it('Sol r20 B1 (control): a realistic plugin manifest naming this plugin — the repair proceeds as before', async () => {
    const p = matching(DRIFT);
    put(path.join(p.dir, 'openclaw.plugin.json'), JSON.stringify({ ...realManifest, version: SELF() }));
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(realManifest.id).toBe(ID);
    expect(result.message).toMatch(PROCEEDED);
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── 2. Sol r20 B2: exact identity ──
  it('Sol r20 B2: the identity comparator is exact — two 64-bit inodes that collide as Numbers compare unequal', () => {
    expect(typeof openclawModule.sameFileId).toBe('function');
    const same = openclawModule.sameFileId as (a: { dev: bigint; ino: bigint }, b: { dev: bigint; ino: bigint }) => boolean;
    const a = { dev: 64769n, ino: 2n ** 53n };
    const b = { dev: 64769n, ino: 2n ** 53n + 1n };
    expect(Number(a.ino)).toBe(Number(b.ino));
    expect(same(a, b)).toBe(false);
    expect(same(a, { dev: 64769n, ino: 2n ** 53n })).toBe(true);
    // Numbers are never taken as an identity.
    expect(same({ dev: 1, ino: 2 } as unknown as { dev: bigint; ino: bigint }, { dev: 1, ino: 2 } as unknown as { dev: bigint; ino: bigint })).toBe(false);
  });
  it('Sol r20 B2: every identity stat of the staged file, the backup and their bound reads asks for `bigint: true`', async () => {
    matching(DRIFT);
    const open = fs.openSync;
    const fstat = fs.fstatSync;
    const lstat = fs.lstatSync;
    const fds = new Set<number>();
    const fstatCalls: unknown[][] = [];
    const lstatCalls: unknown[][] = [];
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      const fd = (open as (...a: unknown[]) => number)(q, ...rest);
      if (isStaged(String(q)) || isBackup(String(q))) fds.add(fd);
      return fd;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'closeSync');
    jest.spyOn(fs, 'fstatSync').mockImplementation(((f: number, ...rest: unknown[]) => {
      if (fds.has(f)) fstatCalls.push(rest);
      return (fstat as (...a: unknown[]) => unknown)(f, ...rest);
    }) as typeof fs.fstatSync);
    jest.spyOn(fs, 'lstatSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      if (isStaged(String(q)) || isBackup(String(q))) lstatCalls.push(rest);
      return (lstat as (...a: unknown[]) => unknown)(q, ...rest);
    }) as typeof fs.lstatSync);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.message).toMatch(PROCEEDED);
    expect(fstatCalls.length).toBeGreaterThan(0);
    expect(lstatCalls.length).toBeGreaterThan(0);
    for (const rest of [...fstatCalls, ...lstatCalls]) expect(rest[0]).toEqual({ bigint: true });
  });

  // ── 3. Sol r20 SF1: three-state binds and leads ──
  /** EIO from the lstat the shared `managedManifestTarget` makes of the manifest (its own frame only). */
  const eioInSharedTargetCheck = (file: string): { hits: () => number } => {
    const lstat = fs.lstatSync;
    // r25: the bind lstats the project's REAL path (managedPinProjectDir), so
    // match either spelling (a symlinked TMPDIR makes them differ).
    const names = new Set([file, path.join(fs.realpathSync(path.dirname(file)), path.basename(file))]);
    let hits = 0;
    jest.spyOn(fs, 'lstatSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      if (names.has(String(q)) && /\n\s*at managedManifestTarget \(/.test(new Error().stack ?? '')) {
        hits++;
        throw errno('EIO', 'lstat');
      }
      return (lstat as (...a: unknown[]) => unknown)(q, ...rest);
    }) as typeof fs.lstatSync);
    return { hits: () => hits };
  };
  const UNINSPECTABLE = 'could not be verified as a plain file (it could not be inspected)';
  it('Sol r20 SF1 (repair, first bind): EIO at the target check\'s lstat of an unchanged regular manifest — "could not be verified", never "not a plain file"; nothing written, no child', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const seam = eioInSharedTargetCheck(path.join(p.root, 'package.json'));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(seam.hits()).toBeGreaterThan(0);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(UNINSPECTABLE);
    expect(result.message).not.toMatch(/is not a plain file|was replaced/);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r20 SF1 (Doctor offer): the same EIO — the row says "could not be verified", never "not a plain file", and offers no repair', async () => {
    const p = matching(DRIFT);
    const seam = eioInSharedTargetCheck(path.join(p.root, 'package.json'));
    const row = await checkOpenClawManagedPinDrift(home);
    expect(seam.hits()).toBeGreaterThan(0);
    expect(row.fix ?? '').toContain(UNINSPECTABLE);
    expect(row.fix ?? '').not.toMatch(/is not a plain file/);
    expect(row.fix ?? '').not.toMatch(/`shieldcortex openclaw repair`/);
  });
  it('Sol r20 SF1 (no project): the selected copy\'s real path cannot be read at the gate (EIO) — "could not rebind (it could not re-verify the managed project …)", never "confirms no managed project"', async () => {
    const p = matching(DRIFT);
    // r25 (Sol r23 B2): the gate's project is the selected copy's own (main's
    // resolver is not asked). r26 (Sol r24 SHOULD-FIX 1): after the header
    // that copy's real path cannot be read (EIO) — a doubt, not an
    // observation that no project holds it.
    const real = fs.realpathSync;
    let broken = false;
    jest.spyOn(fs, 'realpathSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      if (broken && String(q) === p.dir) throw Object.assign(new Error('EIO'), { code: 'EIO' });
      return (real as (...a: unknown[]) => unknown)(q, ...rest);
    }) as typeof fs.realpathSync);
    const cue = atLine(HEADER, () => {
      broken = true;
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^This repair could not rebind the managed project \(it could not re-verify the managed project of the copy OpenClaw selects: the real path of the copy OpenClaw selected could not be read\), so nothing was changed\. /);
    expect(result.message).not.toMatch(/confirms no managed project|no longer holds|names none/);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r24 SF1 (observed none): at the gate the selected copy\'s real path is outside the managed projects folder — "could not rebind (… now confirms no managed project)"; no backup, no child', async () => {
    const p = matching(DRIFT);
    const outside = path.join(home, 'outside-copy');
    fs.mkdirSync(outside, { recursive: true });
    const outsideReal = fs.realpathSync(outside);
    const real = fs.realpathSync;
    let moved = false;
    jest.spyOn(fs, 'realpathSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) =>
      moved && String(q) === p.dir ? outsideReal : (real as (...a: unknown[]) => unknown)(q, ...rest)) as typeof fs.realpathSync);
    const cue = atLine(HEADER, () => {
      moved = true;
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^This repair could not rebind the managed project \(the copy OpenClaw selects now confirms no managed project\), so nothing was changed\. /);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r20 SF1 (gate lead): the config becomes unreadable after the preflight — "could not re-verify what it checked before", never "no longer holds"', async () => {
    const p = matching(DRIFT);
    atLine(HEADER, () => put(cfgFile(), '{ not json'));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^This repair could not re-verify what it checked before, so nothing was changed: OpenClaw config could not be checked/);
    expect(result.message).not.toContain('no longer holds');
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });

  // ── 4. Sol r20 SF2 / Opus r20 NIT-2: read-back and close, as observed ──
  /** A hook once the backup / staged create is fully written (fsync returned), its descriptor held. */
  const afterFsync = (which: (p: string) => boolean, act: (file: string) => void): { file: () => string } => {
    const open = fs.openSync;
    const fsync = fs.fsyncSync;
    let fd: number | null = null;
    let file = '';
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      const got = (open as (...a: unknown[]) => number)(q, ...rest);
      if (fd === null && rest[0] === 'wx' && which(String(q))) {
        fd = got;
        file = String(q);
      }
      return got;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'fsyncSync').mockImplementation(((f: number) => {
      fsync(f);
      if (f === fd) act(file);
    }) as typeof fs.fsyncSync);
    return { file: () => file };
  };
  it('Sol r20 SF2: the backup name is replaced by another file with the very same bytes — "read back as a different file", not "did not read back as the bytes"', async () => {
    const p = matching(DRIFT);
    const seen = afterFsync(isBackup, (file) => {
      fs.writeFileSync(`${file}.fixture`, fs.readFileSync(file));
      fs.renameSync(`${file}.fixture`, file);
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(seen.file()).not.toBe('');
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([]);
    expect(result.message).toContain(`The safety backup written to ${seen.file()} could not be verified (it read back as a different file from the one this repair created), so the manifest was not rewritten and no child ran; this step did not remove it.`);
    expect(result.message).not.toContain('did not read back as the bytes');
    expect(backups(p.root)).toHaveLength(1);
  });
  it('Sol r20 SF2: closing the staged file fails after the rename completed — reported, no removal attempted, the repair continues', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const open = fs.openSync;
    const close = fs.closeSync;
    const unlink = fs.unlinkSync;
    let fd: number | null = null;
    let file = '';
    const unlinks: string[] = [];
    const lines: string[] = [];
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      const got = (open as (...a: unknown[]) => number)(q, ...rest);
      if (fd === null && rest[0] === 'wx' && isStaged(String(q))) {
        fd = got;
        file = String(q);
      }
      return got;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'closeSync').mockImplementation(((f: number) => {
      close(f);
      if (f === fd) {
        fd = null;
        throw errno('EIO', 'close');
      }
    }) as typeof fs.closeSync);
    jest.spyOn(fs, 'unlinkSync').mockImplementation(((q: fs.PathLike) => {
      unlinks.push(String(q));
      return unlink(q);
    }) as typeof fs.unlinkSync);
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); });
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(file).not.toBe('');
    expect(lines).toContain('  - the rename completed; closing the staged file failed (no removal attempted)');
    expect(unlinks.filter((u) => u === file)).toEqual([]);
    expect(fs.readFileSync(manifest).equals(original)).toBe(false);
    expect(result.message).toMatch(PROCEEDED);
  });

  // ── 5. Sol r20 SF3 / Opus r20 SHOULD-FIX-1: the enable outcome, a fresh disabled fact ──
  it('Sol r20 SF3: the enable starts and times out (a pid, ETIMEDOUT, SIGTERM) and a deny appears — "started and timed out; it may have made changes", never "could not start"', async () => {
    matching(DRIFT, false);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'enable') {
        editConfig((cfg) => { cfg.plugins.deny = [ID]; });
        return { ...ok(), pid: 12345, status: null, signal: 'SIGTERM', error: Object.assign(new Error('spawnSync openclaw ETIMEDOUT'), { code: 'ETIMEDOUT' }) } as unknown as SpawnSyncReturns<string>;
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['enable']);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(new RegExp(`^\`openclaw plugins enable ${ID}\` started and timed out \\(it may have made changes\\), but what this repair checked before it no longer holds, so the reinstall did not run: `));
    expect(result.message).toContain('Files were changed by this run (the managed manifest was rewritten and the enable started and timed out (it may have made changes))');
    expect(result.message).not.toContain('could not start');
  });
  it('Sol r20 SF3: the entry was enabled when the repair started and is disabled afterwards — the missing-binary return states the fresh fact', async () => {
    const p = matching(DRIFT, true);
    atLine('  - safety backup: ', () => editConfig((cfg) => { cfg.plugins.entries[ID].enabled = false; }));
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.message).toMatch(PROCEEDED);
    expect(result.message).toContain(' OpenClaw config now disables the plugin (it was enabled when this repair started). Once `openclaw` is on PATH: ');
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── 6. Sol r20 N1 / Opus r20 NIT-1: historical backup wording on every late return ──
  it('Sol r20 N1: a failed reinstall names the backup as written, not with a bare "Manifest backup:" label', async () => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => (args[1] === 'install' ? { ...exit(1), stderr: 'install failed for a fixture reason' } : ok());
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    const [backup] = backups(p.root);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall failed after reconciling the manifest:/);
    expect(result.message).toContain(`The manifest backup was written to ${path.join(fs.realpathSync(p.root), backup)} (this step did not remove it).`);
    expect(result.message).not.toMatch(/Manifest backup:|Backup:/);
  });
  it('Sol r20 N1: residual drift after the reinstall names the backup as written, not with a bare "Backup:" label', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') fs.writeFileSync(manifest, JSON.stringify(DRIFT));
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    const [backup] = backups(p.root);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall succeeded but pins still drift: peer\./);
    expect(result.message).toContain(`The manifest backup was written to ${path.join(fs.realpathSync(p.root), backup)} (this step did not remove it).`);
    expect(result.message).not.toMatch(/Manifest backup:|Backup:/);
  });
});

describe('PR A r23: only the single-entry layout this plugin ships, observed contradictions, folder doubt, launch evidence, the start state', () => {
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  const errno = (code: string, call: string): Error => Object.assign(new Error(`${code}: injected, ${call}`), { code });
  const atLine = (prefix: string, act: () => void): { fired: () => boolean } => {
    let fired = false;
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => {
      if (!fired && String(a[0]).startsWith(prefix)) {
        fired = true;
        act();
      }
    });
    return { fired: () => fired };
  };
  const HEADER = 'Reconciling OpenClaw managed plugin pins';
  const realManifest = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'plugins', 'openclaw', 'openclaw.plugin.json'), 'utf-8')) as Json;
  const realPackage = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'plugins', 'openclaw', 'package.json'), 'utf-8')) as Json;
  const manifestText = (extra: Json = {}): string => JSON.stringify({ ...realManifest, version: SELF(), ...extra });
  const packageText = (extra: Json = {}): string => JSON.stringify({ name: PKG, version: SELF(), main: './dist/index.js', openclaw: { extensions: ['./dist/index.js'] }, ...extra });
  /** Replace `file` with a symlink to `target`, holding `text`. */
  const linkTo = (file: string, target: string, text: string): void => {
    put(target, text);
    fs.rmSync(file, { force: true });
    fs.symlinkSync(target, file);
  };
  const NOT_SINGLE = 'the copy OpenClaw\'s install index names is not the single-entry layout this plugin ships';
  const UNIDENTIFIED = 'could not identify the selected copy';

  // ── 1. Sol r21 BLOCKER / Opus r21 SF-1: only the exact layout this plugin ships ──
  const LAYOUTS: Array<[string, (dir: string) => void, string]> = [
    ['two extensions with manifest id shieldcortex-realtime', (dir) => {
      put(path.join(dir, 'dist', 'other.js'), '');
      put(path.join(dir, 'package.json'), packageText({ openclaw: { extensions: ['./dist/index.js', './dist/other.js'] } }));
      put(path.join(dir, 'openclaw.plugin.json'), manifestText());
    }, NOT_SINGLE],
    ['a manifest symlinked to the same JSON outside the copy', (dir) => {
      linkTo(path.join(dir, 'openclaw.plugin.json'), path.join(home, 'outside', 'openclaw.plugin.json'), manifestText());
    }, UNIDENTIFIED],
    ['a manifest symlinked to the same JSON inside the copy', (dir) => {
      linkTo(path.join(dir, 'openclaw.plugin.json'), path.join(dir, 'manifest-target.json'), manifestText());
    }, UNIDENTIFIED],
    ['a package.json symlinked to the same JSON inside the copy', (dir) => {
      put(path.join(dir, 'openclaw.plugin.json'), manifestText());
      linkTo(path.join(dir, 'package.json'), path.join(dir, 'package-target.json'), packageText());
    }, UNIDENTIFIED],
    ['a manifest without configSchema', (dir) => {
      const { configSchema: _drop, ...rest } = realManifest; // eslint-disable-line @typescript-eslint/no-unused-vars
      put(path.join(dir, 'openclaw.plugin.json'), JSON.stringify({ ...rest, version: SELF() }));
    }, UNIDENTIFIED],
    ['a manifest whose configSchema is not an object', (dir) => {
      put(path.join(dir, 'openclaw.plugin.json'), manifestText({ configSchema: [] }));
    }, UNIDENTIFIED],
  ];
  it.each(LAYOUTS)('Sol r21 BLOCKER (Doctor, consistent pins): %s — not pass, no repair offer', async (_label, mutate, text) => {
    const p = matching(CONSISTENT);
    mutate(p.dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(row.message).toContain(text);
    expect(row.fix ?? '').not.toMatch(/`shieldcortex openclaw repair`/);
    expect(`${row.fix ?? ''}`).toContain(INSPECT);
  });
  it.each(LAYOUTS)('Sol r21 BLOCKER (repair, drifting pins): %s — refused before the backup; nothing written, no child, never clean or healed', async (_label, mutate, text) => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    mutate(p.dir);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(text);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it.each(LAYOUTS)('Sol r21 BLOCKER (postflight): the install leaves %s at the selected folder — never healed', async (_label, mutate, text) => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') mutate(p.dir);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['install']);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but could not tell which copy OpenClaw selected — /);
    expect(result.message).toContain(text);
  });
  it('Opus r21 NIT-2: a multi-entry layout appears after the preflight — the gate refuses with the OBSERVED lead; no backup, no child', async () => {
    const p = matching(DRIFT);
    const cue = atLine(HEADER, () => LAYOUTS[0][1](p.dir));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^What this repair checked before it no longer holds, so nothing was changed: the copy OpenClaw selects is no longer this plugin as it ships \(the copy OpenClaw's install index names is not the single-entry layout this plugin ships/);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('Opus r21 NIT-2 (control): a symlinked manifest appears after the preflight — unreadable identity stays a doubt', async () => {
    const p = matching(DRIFT);
    atLine(HEADER, () => LAYOUTS[1][1](p.dir));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^This repair could not re-verify what it checked before, so nothing was changed: could not tell which copy OpenClaw selects \(could not identify the selected copy/);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('pin: the published plugin package (plugins/openclaw package.json + openclaw.plugin.json) is the admitted layout — at the selected folder the repair proceeds as before', async () => {
    // The admitted conditions, read from the real files.
    expect(realManifest.id).toBe(ID);
    expect(realManifest.configSchema !== null && typeof realManifest.configSchema === 'object' && !Array.isArray(realManifest.configSchema)).toBe(true);
    expect(realPackage.name).toBe(PKG);
    expect(Array.isArray(realPackage.openclaw?.extensions)).toBe(true);
    expect(realPackage.openclaw.extensions).toEqual(['./dist/index.js']);
    expect(realPackage.openclaw.plugin).toBeUndefined();
    expect(realPackage.openclaw.channel).toBeUndefined();
    const p = matching(DRIFT);
    put(path.join(p.dir, 'package.json'), JSON.stringify({ ...realPackage, version: SELF() }));
    put(path.join(p.dir, 'openclaw.plugin.json'), JSON.stringify({ ...realManifest, version: SELF() }));
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.fix ?? '').toMatch(/`shieldcortex openclaw repair`/);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.message).toMatch(PROCEEDED);
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── 2. Sol r21 SF1: first-bind folder doubt is not "disagree" ──
  /** EIO from every realpath of the managed project folder inside the first-bind target check. */
  const eioAtProjectRealpath = (projectDir: string): { hits: () => number } => {
    const realpath = fs.realpathSync;
    const names = new Set([projectDir, realpath(projectDir)]);
    let hits = 0;
    jest.spyOn(fs, 'realpathSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      if (names.has(String(q)) && /\n\s*at managedManifestTarget(Bound)? \(/.test(new Error().stack ?? '')) {
        hits++;
        throw errno('EIO', 'realpath');
      }
      return (realpath as (...a: unknown[]) => unknown)(q, ...rest);
    }) as typeof fs.realpathSync);
    return { hits: () => hits };
  };
  const FOLDER_DOUBT = 'could not verify the plugin folder';
  it('Sol r21 SF1 (repair, first bind): EIO at realpath of the unchanged project folder — "could not verify the plugin folder", never "disagree"; nothing written, no child', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const seam = eioAtProjectRealpath(p.root);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(seam.hits()).toBeGreaterThan(0);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(FOLDER_DOUBT);
    expect(result.message).not.toMatch(/disagree|is not the one holding/);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r21 SF1 (Doctor offer): the same EIO — the row says "could not verify the plugin folder", never that the folders differ, and offers no repair', async () => {
    const p = matching(DRIFT);
    const seam = eioAtProjectRealpath(p.root);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(seam.hits()).toBeGreaterThan(0);
    expect(row.fix ?? '').toContain(FOLDER_DOUBT);
    expect(row.fix ?? '').not.toMatch(/disagree|is not the one holding/);
    expect(row.fix ?? '').not.toMatch(/`shieldcortex openclaw repair`/);
  });

  // ── 3. Sol r21 SF2 / Opus r21 SF-2: launch evidence is a pid ──
  it('Sol r21 SF2: the enable starts (a pid) and is stopped for ENOBUFS, and a deny appears — "started and was stopped (output limit); it may have made changes", never "could not start"', async () => {
    matching(DRIFT, false);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'enable') {
        editConfig((cfg) => { cfg.plugins.deny = [ID]; });
        return { ...ok(), pid: 12345, status: null, signal: 'SIGTERM', error: Object.assign(new Error('spawnSync openclaw ENOBUFS'), { code: 'ENOBUFS' }) } as unknown as SpawnSyncReturns<string>;
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['enable']);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(new RegExp(`^\`openclaw plugins enable ${ID}\` started and was stopped \\(output limit\\); it may have made changes, but what this repair checked before it no longer holds, so the reinstall did not run: `));
    expect(result.message).toContain('the enable started and was stopped (output limit); it may have made changes');
    expect(result.message).not.toContain('could not start');
  });
  it('Sol r21 SF2 (control): no pid (spawn ENOENT) is still "could not start"', async () => {
    matching(DRIFT, false);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'enable') {
        editConfig((cfg) => { cfg.plugins.deny = [ID]; });
        return { ...ok(), pid: 0, status: null, error: Object.assign(new Error('spawnSync openclaw ENOENT'), { code: 'ENOENT' }) } as unknown as SpawnSyncReturns<string>;
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(new RegExp(`^\`openclaw plugins enable ${ID}\` was attempted \\(it could not start\\), but `));
    expect(result.message).not.toContain('may have made changes');
  });

  // ── 4. Sol r21 SF3: the start state is claimed only when observed ──
  it('Sol r21 SF3: from `{}` (not registered) an entry disabled after the backup — the fresh disable only, never "it was enabled when this repair started"', async () => {
    const p = matching(DRIFT);
    put(cfgFile(), '{}');
    atLine('  - safety backup: ', () => put(cfgFile(), JSON.stringify({ plugins: { entries: { [ID]: { enabled: false } } } })));
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.message).toMatch(PROCEEDED);
    expect(result.message).toContain(' OpenClaw config now disables the plugin. Once `openclaw` is on PATH: ');
    expect(result.message).not.toContain('it was enabled when this repair started');
    expect(backups(p.root)).toHaveLength(1);
  });
});

describe('PR A r23b: a hard-linked identity file is not admitted (OpenClaw rejects hard-linked plugin files for a managed npm copy)', () => {
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const atLine = (prefix: string, act: () => void): { fired: () => boolean } => {
    let fired = false;
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => {
      if (!fired && String(a[0]).startsWith(prefix)) {
        fired = true;
        act();
      }
    });
    return { fired: () => fired };
  };
  /** A second hard link to the copy's `name`, outside the copy (same filesystem). */
  const hardLink = (dir: string, name: string): void => {
    fs.linkSync(path.join(dir, name), path.join(home, `second-link-${name}`));
    expect(fs.statSync(path.join(dir, name)).nlink).toBe(2);
  };
  const FILES = [['openclaw.plugin.json'], ['package.json']] as const;
  // PR A r24 (Sol r22 NIT): for package.json OpenClaw rejects the package file (it may still consider the plugin manifest).
  const HARDLINKED = (name: string): string => `the selected copy's ${name} is hard-linked; ${name === 'package.json' ? 'OpenClaw rejects this package file' : 'OpenClaw does not load it'}`;
  it.each(FILES)('r23b: a hard-linked %s, consistent pins — Doctor not pass, no repair offer', async (name) => {
    const p = matching(CONSISTENT);
    hardLink(p.dir, name);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(row.message).toContain(HARDLINKED(name));
    expect(row.fix ?? '').not.toMatch(/`shieldcortex openclaw repair`/);
    expect(`${row.fix ?? ''}`).toContain(INSPECT);
  });
  it.each(FILES)('r23b: a hard-linked %s, drifting pins — the repair refuses before the backup: nothing written, no child', async (name) => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    hardLink(p.dir, name);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(HARDLINKED(name));
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it.each(FILES)('r23b: the install leaves a hard-linked %s at the selected folder — the postflight never reports healed', async (name) => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') hardLink(p.dir, name);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['install']);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^Reinstall exited 0, but could not tell which copy OpenClaw selected — /);
    expect(result.message).toContain(HARDLINKED(name));
  });
  it('r23b: a hard link to openclaw.plugin.json created after the preflight, before the backup — the gate refuses (observed): no backup, no child', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const original = fs.readFileSync(manifest);
    const cue = atLine('Reconciling OpenClaw managed plugin pins', () => hardLink(p.dir, 'openclaw.plugin.json'));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(/^What this repair checked before it no longer holds, so nothing was changed: the copy OpenClaw selects is no longer this plugin as it ships \(the selected copy's openclaw\.plugin\.json is hard-linked; OpenClaw does not load it\)/);
    expect(fs.readFileSync(manifest).equals(original)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
});

describe('PR A r24: certify only by exact equality with this CLI\'s plugin; replacement by the identity rule from one bounded admission', () => {
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const cfgFile = (): string => path.join(home, '.openclaw', 'openclaw.json');
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const editConfig = (edit: (cfg: Json) => void): void => {
    const cfg = JSON.parse(fs.readFileSync(cfgFile(), 'utf-8'));
    edit(cfg);
    put(cfgFile(), JSON.stringify(cfg));
  };
  const OURS = EMBEDDED_PLUGIN_VERSION;
  /** A manifest that names this plugin, with a field OpenClaw's loadPluginManifest rejects (`memoryBackends` must be a boolean). */
  const malformed = (dir: string): void => put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(OURS, { memoryBackends: 'yes' }));
  const ours = (dir: string): void => {
    put(path.join(dir, 'package.json'), pluginPackageText(OURS));
    put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(OURS));
  };
  const NOT_EXACT = `the selected copy's plugin metadata is not exactly this ShieldCortex's plugin ${OURS} (its openclaw.plugin.json differs)`;

  // ── 1. Sol r22 B1: certification by exact equality ──
  it('Sol r22 B1: a matching-id manifest with a malformed `memoryBackends`, consistent pins — Doctor not pass, repair not clean (could not be checked)', async () => {
    const p = matching(CONSISTENT);
    malformed(p.dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(row.message).toBe(`managed pins could not be checked: ${NOT_EXACT}`);
    expect(row.fix ?? '').not.toMatch(/`shieldcortex openclaw repair`/);
    expect(`${row.fix ?? ''}`).toContain(INSPECT);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).not.toBe('clean');
    expect(result.status).toBe('failed');
    expect(result.message).toContain(`The managed pins could not be checked: ${NOT_EXACT}`);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r22 B1 (replacement): drifting pins and the same malformed manifest — the identity rule lets the repair replace it; an installer that leaves a malformed copy is never healed', async () => {
    const p = matching(DRIFT);
    malformed(p.dir);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') malformed(p.dir);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['install']);
    expect(backups(p.root)).toHaveLength(1);
    expect(result.status).toBe('failed');
    expect(result.message).toMatch(new RegExp(`^Reinstall landed v${OURS.replace(/\./g, '\\.')}, but the copy OpenClaw selects could not be certified: `));
    expect(result.message).toContain(NOT_EXACT);
  });
  it('Sol r22 B1 (replacement, control): the same, with an installer that writes this CLI\'s exact plugin metadata — healed', async () => {
    const p = matching(DRIFT);
    malformed(p.dir);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') ours(p.dir);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['install']);
    expect(result.status).toBe('healed');
  });
  it('an old-version copy (its own metadata, older version), consistent pins — Doctor could not be checked with the version reason; repair not clean', async () => {
    const old = '5.0.0';
    expect(semver.lt(old, OURS)).toBe(true);
    const p = project('drakon-systems-shieldcortex-realtime-aaa', old, CONSISTENT);
    writeIndex(p.dir, old);
    baseConfig(p.dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).toBe('warn');
    expect(row.message).toBe(`managed pins could not be checked: the selected copy is version ${old}; this ShieldCortex can only verify its own plugin ${OURS} exactly`);
    expect(`${row.fix ?? ''}`).toContain(INSPECT);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(`the selected copy is version ${old}; this ShieldCortex can only verify its own plugin ${OURS} exactly`);
  });

  // ── 2. Sol r22 B2: one version per copy ──
  it('Sol r22 B2: the plugin manifest names a different version from the package — Doctor not pass; the preflight refuses (observed): no backup, no child', async () => {
    const p = matching(DRIFT);
    const other = semver.inc(OURS, 'patch') as string;
    put(path.join(p.dir, 'openclaw.plugin.json'), pluginManifestText(other));
    const TWO = `the copy OpenClaw's install index names has two versions (its plugin manifest says ${other}, its package.json says ${OURS})`;
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(row.message).toContain(TWO);
    expect(row.fix ?? '').not.toMatch(/`shieldcortex openclaw repair`/);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(TWO);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r22 B2 (observed at a gate): the manifest version changes after the preflight — the observed lead', async () => {
    const p = matching(DRIFT);
    const other = semver.inc(OURS, 'patch') as string;
    let fired = false;
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => {
      if (!fired && String(a[0]).startsWith('Reconciling OpenClaw managed plugin pins')) {
        fired = true;
        put(path.join(p.dir, 'openclaw.plugin.json'), pluginManifestText(other));
      }
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fired).toBe(true);
    expect(result.message).toMatch(/^What this repair checked before it no longer holds, so nothing was changed: the copy OpenClaw selects is no longer this plugin as it ships \(the copy OpenClaw's install index names has two versions/);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });

  // ── 3. Sol r22 SHOULD-FIX: one bounded admission, nothing read before it ──
  /** Every access to the copy's two identity files, in order: a plain path read, or the admission's open. */
  const traceIdentityReads = (dir: string): { events: Array<{ file: string; how: 'read-path' | 'open' | 'read-fd' }> } => {
    const files = new Set([path.join(dir, 'package.json'), path.join(dir, 'openclaw.plugin.json')]);
    const events: Array<{ file: string; how: 'read-path' | 'open' | 'read-fd' }> = [];
    const fds = new Map<number, string>();
    const read = fs.readFileSync;
    const open = fs.openSync;
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      const fd = (open as (...a: unknown[]) => number)(q, ...rest);
      if (files.has(String(q))) {
        events.push({ file: String(q), how: 'open' });
        fds.set(fd, String(q));
      }
      return fd;
    }) as typeof fs.openSync);
    const close = fs.closeSync;
    jest.spyOn(fs, 'closeSync').mockImplementation(((f: number) => {
      fds.delete(f);
      return close(f);
    }) as typeof fs.closeSync);
    jest.spyOn(fs, 'readFileSync').mockImplementation(((q: fs.PathOrFileDescriptor, ...rest: unknown[]) => {
      if (typeof q === 'number' && fds.has(q)) events.push({ file: fds.get(q) as string, how: 'read-fd' });
      else if (typeof q !== 'number' && files.has(String(q))) events.push({ file: String(q), how: 'read-path' });
      return (read as (...a: unknown[]) => unknown)(q, ...rest);
    }) as typeof fs.readFileSync);
    return { events };
  };
  it('Sol r22 SHOULD-FIX: Doctor and the repair read neither identity file of the selected copy with a plain read before the bounded admission', async () => {
    const p = matching(DRIFT);
    const trace = traceIdentityReads(p.dir);
    await checkOpenClawManagedPinDrift(home);
    await repairOpenClawManagedPins(home, undefined, fake.deps);
    for (const name of ['package.json', 'openclaw.plugin.json']) {
      const mine = trace.events.filter((e) => e.file === path.join(p.dir, name));
      expect(mine.length).toBeGreaterThan(0);
      expect(mine[0].how).toBe('open');
    }
  });
  it('Sol r22 SHOULD-FIX: an oversized plugin manifest is refused without a full read — Doctor not pass, repair makes no backup', async () => {
    const p = matching(DRIFT);
    put(path.join(p.dir, 'openclaw.plugin.json'), pluginManifestText(OURS, { description: 'x'.repeat(300 * 1024) }));
    const trace = traceIdentityReads(p.dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(row.fix ?? '').not.toMatch(/`shieldcortex openclaw repair`/);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    const manifestEvents = trace.events.filter((e) => e.file === path.join(p.dir, 'openclaw.plugin.json'));
    expect(manifestEvents.some((e) => e.how === 'open')).toBe(true);
    expect(manifestEvents.filter((e) => e.how !== 'open')).toEqual([]);
  });

  // ── 4. NITs ──
  it('Sol r22 NIT: a package name hint naming another plugin beside a manifest id that is this plugin — an observed hint conflict, not "a different plugin"', async () => {
    const p = matching(DRIFT);
    put(path.join(p.dir, 'package.json'), pluginPackageText(OURS, { name: '@fixture/other-plugin' }));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain('the copy OpenClaw\'s install index names has a conflicting id hint: the package\'s `name` names "@fixture/other-plugin", not this plugin');
    expect(result.message).not.toContain('is a different plugin');
    expect(backups(p.root)).toEqual([]);
  });
  it('Opus r22 NIT-2: the enable started and was stopped (ENOBUFS) and the plugin stays disabled — the postflight keeps "it may have made changes"', async () => {
    matching(DRIFT, false);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'enable') {
        return { ...ok(), pid: 12345, status: null, signal: 'SIGTERM', error: Object.assign(new Error('spawnSync openclaw ENOBUFS'), { code: 'ENOBUFS' }) } as unknown as SpawnSyncReturns<string>;
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fake.runs.map((r) => r[1])).toEqual(['enable', 'install']);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(`\`openclaw plugins enable ${ID}\` failed (it started and was stopped (output limit); it may have made changes)`);
  });
  it('pin: the healed control fixtures are this CLI\'s exact plugin metadata', async () => {
    const p = matching(DRIFT);
    editConfig(() => { /* unchanged */ });
    expect(JSON.parse(fs.readFileSync(path.join(p.dir, 'openclaw.plugin.json'), 'utf-8'))).toEqual(EMBEDDED_OPENCLAW_PLUGIN_MANIFEST);
    const pkg = JSON.parse(fs.readFileSync(path.join(p.dir, 'package.json'), 'utf-8')) as Json;
    expect({ name: pkg.name, version: pkg.version, openclaw: pkg.openclaw }).toEqual(EMBEDDED_OPENCLAW_PLUGIN_PACKAGE);
  });
});

describe('PR A r25: exact version text, no plain read of the selected copy on the managed path, one capped admission', () => {
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const OURS = EMBEDDED_PLUGIN_VERSION;
  const LOCAL = `${OURS}+local.1`;
  const ours = (dir: string): void => {
    put(path.join(dir, 'package.json'), pluginPackageText(OURS));
    put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(OURS));
  };
  const offered = (row: { fix?: string }): boolean => /`shieldcortex openclaw repair`/.test(row.fix ?? '');
  /** Doctor (consistent pins) is not a pass; Doctor (drifting pins) offers no repair; the repair makes no backup and runs no child. */
  const refusedEverywhere = async (setup: (pins: unknown) => { root: string; dir: string }, expectText: string): Promise<void> => {
    setup(CONSISTENT);
    const healthy = await checkOpenClawManagedPinDrift(home);
    expect(healthy.status).not.toBe('pass');
    fs.rmSync(path.join(home, '.openclaw'), { recursive: true, force: true });
    const p = setup(DRIFT);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(offered(row)).toBe(false);
    expect(`${row.message}\n${row.fix ?? ''}`).toContain(expectText);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(expectText);
    expect(result.message.endsWith(` ${INSPECT}`)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  };

  // ── 1. Sol r23 B1: exact version text ──
  it('Sol r23 B1 (package vs manifest): package.json says the version, the plugin manifest says it with `+local.1` — two versions (observed); no backup, Doctor not pass', async () => {
    await refusedEverywhere((pins) => {
      const p = matching(pins);
      put(path.join(p.dir, 'openclaw.plugin.json'), pluginManifestText(LOCAL));
      return p;
    }, `the copy OpenClaw's install index names has two versions (its plugin manifest says ${LOCAL}, its package.json says ${OURS})`);
  });
  it('Sol r23 B1 (package vs record): OpenClaw\'s install record names the version with `+local.1` — the record contradicts the copy; no backup, Doctor not pass', async () => {
    await refusedEverywhere((pins) => {
      const p = project('drakon-systems-shieldcortex-realtime-aaa', OURS, pins);
      writeIndex(p.dir, OURS, LOCAL);
      baseConfig(p.dir);
      return p;
    }, 'OpenClaw\'s install record names a different version from the copy it points to');
  });
  it('Sol r23 B1 (package vs pin): a consistent copy written `+local.1` (package, manifest and record) against this CLI\'s pin — the same version only by semver, refused; no backup, Doctor not pass', async () => {
    await refusedEverywhere((pins) => {
      const p = project('drakon-systems-shieldcortex-realtime-aaa', LOCAL, pins);
      writeIndex(p.dir, LOCAL);
      baseConfig(p.dir);
      return p;
    }, `the selected copy's version is written ${LOCAL}, not exactly this CLI's ${OURS} (they are the same version only once semver drops build metadata or formatting)`);
  });
  it('Sol r23 B1 (no package version): package.json has no `version`, the plugin manifest has one — doubt, never filled from the manifest; no backup, Doctor not pass', async () => {
    await refusedEverywhere((pins) => {
      const p = matching(pins);
      const pkg = JSON.parse(pluginPackageText(OURS)) as Record<string, unknown>;
      delete pkg.version;
      put(path.join(p.dir, 'package.json'), JSON.stringify(pkg));
      return p;
    }, 'could not identify the selected copy: the copy OpenClaw\'s install index names has no package.json version, so its version could not be verified (its plugin manifest\'s version is not used in its place)');
  });
  it('Sol r23 B1 (record, at a gate): the install record gains `+local.1` after the preflight — the OBSERVED record lead; no backup, no child', async () => {
    const p = matching(DRIFT);
    let fired = false;
    (console.log as unknown as jest.Mock).mockImplementation((...a: unknown[]) => {
      if (!fired && String(a[0]).startsWith('Reconciling OpenClaw managed plugin pins')) {
        fired = true;
        const db = new Database(path.join(home, '.openclaw', 'state', 'openclaw.sqlite'));
        try {
          const row = db.prepare('SELECT value_json FROM config_machine_state WHERE state_key = ?').get('plugins.installedIndex') as { value_json: string };
          const value = JSON.parse(row.value_json) as { index: { installRecords: Record<string, { version: string; resolvedVersion: string }> } };
          // The record's claim is `resolvedVersion ?? version`: both, as OpenClaw writes them.
          value.index.installRecords[ID].version = LOCAL;
          value.index.installRecords[ID].resolvedVersion = LOCAL;
          db.prepare('UPDATE config_machine_state SET value_json = ? WHERE state_key = ?').run(JSON.stringify(value), 'plugins.installedIndex');
        } finally {
          db.close();
        }
      }
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(fired).toBe(true);
    expect(result.message).toMatch(/^What this repair checked before it no longer holds, so nothing was changed: OpenClaw's install record now contradicts the copy it selects \(OpenClaw's install record names a different version from the copy it points to\)/);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('control (B1): the same version text everywhere — the offer, and the repair heals', async () => {
    const p = matching(DRIFT);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(true);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') ours(p.dir);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
  });

  // ── 2/3. Sol r23 B2 + SF1: the fs trace ──
  type Ev = { file: string; how: 'read-path' | 'open-plain' | 'open-admission' | 'read-fd' };
  /**
   * Every access to the selected copy's two identity files: a plain path read
   * (`readFileSync(path)`), a plain open (no `O_NOFOLLOW`), the bounded
   * admission's open, and its first descriptor read (`readSync` or
   * `readFileSync` on that descriptor; one event per descriptor).
   */
  const trace = (dir: string): { events: Ev[]; mine: (name: string) => Ev[] } => {
    const named = (name: string): string[] => {
      const lexical = path.join(dir, name);
      const out = [lexical];
      try { out.push(path.join(fs.realpathSync(dir), name)); } catch { /* the lexical name only */ }
      return out;
    };
    const files = new Map<string, string>();
    for (const name of ['package.json', 'openclaw.plugin.json']) for (const f of named(name)) files.set(f, path.join(dir, name));
    const events: Ev[] = [];
    const fds = new Map<number, string>();
    const readFds = new Set<number>();
    const read = fs.readFileSync;
    const open = fs.openSync;
    const close = fs.closeSync;
    const readSync = fs.readSync;
    const key = (q: unknown): string | undefined => (typeof q === 'number' ? undefined : files.get(path.resolve(String(q))));
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, flags?: unknown, ...rest: unknown[]) => {
      const fd = (open as (...a: unknown[]) => number)(q, flags, ...rest);
      const f = key(q);
      if (f) {
        const nofollow = typeof flags === 'number' && (flags & fs.constants.O_NOFOLLOW) !== 0;
        events.push({ file: f, how: nofollow ? 'open-admission' : 'open-plain' });
        fds.set(fd, f);
      }
      return fd;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'closeSync').mockImplementation(((fd: number) => {
      fds.delete(fd);
      readFds.delete(fd);
      return close(fd);
    }) as typeof fs.closeSync);
    const onFd = (fd: number): void => {
      const f = fds.get(fd);
      if (f && !readFds.has(fd)) {
        readFds.add(fd);
        events.push({ file: f, how: 'read-fd' });
      }
    };
    jest.spyOn(fs, 'readSync').mockImplementation(((fd: number, ...rest: unknown[]) => {
      onFd(fd);
      return (readSync as (...a: unknown[]) => number)(fd, ...rest);
    }) as typeof fs.readSync);
    jest.spyOn(fs, 'readFileSync').mockImplementation(((q: fs.PathOrFileDescriptor, ...rest: unknown[]) => {
      if (typeof q === 'number') onFd(q);
      else {
        const f = key(q);
        if (f) events.push({ file: f, how: 'read-path' });
      }
      return (read as (...a: unknown[]) => unknown)(q, ...rest);
    }) as typeof fs.readFileSync);
    return { events, mine: (name) => events.filter((e) => e.file === path.join(dir, name)) };
  };
  const noPlainAccess = (t: ReturnType<typeof trace>): void => {
    for (const name of ['package.json', 'openclaw.plugin.json']) {
      expect(t.mine(name).filter((e) => e.how === 'read-path' || e.how === 'open-plain')).toEqual([]);
    }
  };

  it('Sol r23 B2 (accepted, healthy): Doctor and the full repair (clean) — zero plain path reads or opens of either identity file', async () => {
    const p = matching(CONSISTENT);
    const t = trace(p.dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).toBe('pass');
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('clean');
    noPlainAccess(t);
    expect(t.mine('package.json').some((e) => e.how === 'open-admission')).toBe(true);
  });
  it('Sol r23 B2 (accepted, drift then heal): Doctor and the full repair (healed) — zero plain path reads or opens of either identity file', async () => {
    const p = matching(DRIFT);
    const t = trace(p.dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(true);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') ours(p.dir);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    noPlainAccess(t);
  });
  it.each([
    ['a foreign plugin id', (dir: string): void => put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(OURS, { id: 'other-plugin' }))],
    ['an oversized package.json', (dir: string): void => put(path.join(dir, 'package.json'), pluginPackageText(OURS, { description: 'x'.repeat(300 * 1024) }))],
    ['a symlinked package.json', (dir: string): void => {
      const elsewhere = path.join(home, 'elsewhere', 'package.json');
      put(elsewhere, pluginPackageText(OURS));
      fs.rmSync(path.join(dir, 'package.json'));
      fs.symlinkSync(elsewhere, path.join(dir, 'package.json'));
    }],
  ] as const)('Sol r23 B2 (refused: %s): Doctor not pass, no backup — and zero plain path reads or opens of either identity file', async (_name, spoil) => {
    const p = matching(DRIFT);
    spoil(p.dir);
    const t = trace(p.dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(offered(row)).toBe(false);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    noPlainAccess(t);
  });
  it('Sol r23 SF1: a healthy Doctor run admits each identity file exactly once (one open, one descriptor read), though the roster and the record both name the folder', async () => {
    const p = matching(CONSISTENT);
    const t = trace(p.dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).toBe('pass');
    for (const name of ['package.json', 'openclaw.plugin.json']) {
      expect(t.mine(name).map((e) => e.how)).toEqual(['open-admission', 'read-fd']);
    }
  });
  it('Sol r23 SF1: package.json grows past the cap between the fstat and the read — refused (could not be read); Doctor not pass, no backup', async () => {
    const p = matching(DRIFT);
    const file = path.join(p.dir, 'package.json');
    const real = fs.realpathSync(file);
    const original = fs.readFileSync(file);
    const open = fs.openSync;
    const fstat = fs.fstatSync;
    const close = fs.closeSync;
    const fds = new Set<number>();
    const grown = new Set<number>();
    const statSizes: bigint[] = [];
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      const fd = (open as (...a: unknown[]) => number)(q, ...rest);
      if (typeof q === 'string' && (q === file || q === real)) fds.add(fd);
      return fd;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'fstatSync').mockImplementation(((fd: number, ...rest: unknown[]) => {
      const st = (fstat as (...a: unknown[]) => fs.BigIntStats)(fd, ...rest);
      if (fds.has(fd) && !grown.has(fd)) {
        // The seam: the stat the admission judges is taken (under the cap);
        // then the file grows past the cap (still valid JSON: trailing
        // whitespace) before the read.
        statSizes.push(BigInt(st.size));
        grown.add(fd);
        fs.appendFileSync(file, ' '.repeat(300 * 1024));
      }
      return st;
    }) as typeof fs.fstatSync);
    jest.spyOn(fs, 'closeSync').mockImplementation(((fd: number) => {
      const out = close(fd);
      if (grown.delete(fd)) {
        fds.delete(fd);
        // ...and shrinks back after the admission closed it, so every later
        // admission again sees a file under the cap at its fstat: only a cap
        // on the read itself refuses it.
        fs.writeFileSync(file, original);
      }
      return out;
    }) as typeof fs.closeSync);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(statSizes.length).toBeGreaterThan(0);
    expect(statSizes.every((n) => n < 262144n)).toBe(true);
    expect(row.status).not.toBe('pass');
    expect(offered(row)).toBe(false);
    expect(row.message).toContain('the copy OpenClaw\'s install index names could not be read');
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(fs.readFileSync(file).equals(original)).toBe(true);
  });
});

describe('PR A r26: the project binds only in OpenClaw\'s exact managed layout, and its manifest is a distinct, capped, single-link file', () => {
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const OURS = EMBEDDED_PLUGIN_VERSION;
  const offered = (row: { fix?: string }): boolean => /`shieldcortex openclaw repair`/.test(row.fix ?? '');
  const ours = (dir: string): void => {
    put(path.join(dir, 'package.json'), pluginPackageText(OURS));
    put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(OURS));
  };
  /** A plugin copy at `dir` (this CLI's exact metadata; `extraPkg` adds package.json fields such as pins). */
  const copyAt = (dir: string, extraPkg: Record<string, unknown> = {}): void => {
    put(path.join(dir, 'package.json'), pluginPackageText(OURS, extraPkg));
    put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(OURS));
    put(path.join(dir, 'dist', 'index.js'), '');
  };
  const selectAt = (dir: string): void => {
    writeIndex(dir, OURS);
    baseConfig(dir);
  };
  /** Doctor not pass and no offer; the repair fails with no backup in `root`, no child, `file` byte-identical. */
  const refused = async (root: string, file: string, expectText: string): Promise<void> => {
    const before = fs.readFileSync(file);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(offered(row)).toBe(false);
    expect(`${row.message}\n${row.fix ?? ''}`).toContain(expectText);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(expectText);
    expect(backups(root)).toEqual([]);
    expect(fs.readFileSync(file).equals(before)).toBe(true);
    expect(fake.runs).toEqual([]);
  };
  const LAYOUT = 'the copy OpenClaw selected is inside the managed npm projects folder but not at <project>/node_modules/@drakon-systems/shieldcortex-realtime, the layout OpenClaw gives a managed npm install, so its managed project could not be identified';

  // ── 1. Sol r24 BLOCKER 1: the copy is a direct child of npm/projects ──
  it('Sol r24 BLOCKER 1: the selected copy IS a direct child of npm/projects, its package.json carrying drifting pins — could not be checked; no backup, no rename of the plugin\'s own package.json, no installer; Doctor not pass', async () => {
    const dir = path.join(projects(), 'drakon-systems-shieldcortex-realtime-direct');
    copyAt(dir, DRIFT);
    selectAt(dir);
    await refused(dir, path.join(dir, 'package.json'), LAYOUT);
  });
  it('Sol r24 BLOCKER 1 (consistent): the same direct child with consistent pins — never pass, never clean', async () => {
    const dir = path.join(projects(), 'drakon-systems-shieldcortex-realtime-direct');
    copyAt(dir, CONSISTENT);
    selectAt(dir);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(row.message).toContain(LAYOUT);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).not.toBe('clean');
    expect(result.status).toBe('failed');
    expect(backups(dir)).toEqual([]);
  });
  it.each([
    ['nested one level deeper', ['node_modules', 'other', 'node_modules', '@drakon-systems', 'shieldcortex-realtime']],
    ['under another package path', ['vendor', '@drakon-systems', 'shieldcortex-realtime']],
    ['under an unscoped package path', ['node_modules', 'shieldcortex-realtime']],
  ] as const)('Sol r24 BLOCKER 1 (nonstandard layout: %s) — could not be checked; no backup, no child; Doctor not pass', async (_name, tail) => {
    const root = path.join(projects(), 'drakon-systems-shieldcortex-realtime-aaa');
    put(path.join(root, 'package.json'), JSON.stringify(DRIFT));
    const dir = path.join(root, ...tail);
    copyAt(dir);
    selectAt(dir);
    await refused(root, path.join(root, 'package.json'), LAYOUT);
  });
  it('Sol r24 BLOCKER 1: an oversized project package.json (drifting pins plus 300 KiB) — refused unread; no backup, no child; Doctor not pass', async () => {
    const p = matching({ ...DRIFT, description: 'x'.repeat(300 * 1024) });
    await refused(p.root, path.join(p.root, 'package.json'), 'is larger than 256 KiB, so it was not read');
  });
  it('Sol r24 BLOCKER 1: the project package.json has a second hard link (to another file) — refused; no backup, no child; Doctor not pass', async () => {
    const p = matching(DRIFT);
    fs.linkSync(path.join(p.root, 'package.json'), path.join(home, 'elsewhere-package.json'));
    await refused(p.root, path.join(p.root, 'package.json'), 'has a second hard link, so it is not this project\'s own file');
  });
  it('Sol r24 BLOCKER 1: the project package.json IS the copy\'s package.json (same dev and inode, through a seam) — refused; no backup, no child; Doctor not pass', async () => {
    const p = matching(DRIFT);
    const copyPkg = fs.statSync(path.join(p.dir, 'package.json'), { bigint: true });
    const projectFile = path.join(p.root, 'package.json');
    const projectReal = fs.realpathSync(projectFile);
    const open = fs.openSync;
    const close = fs.closeSync;
    const fstat = fs.fstatSync;
    const fds = new Set<number>();
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      const fd = (open as (...a: unknown[]) => number)(q, ...rest);
      if (String(q) === projectFile || String(q) === projectReal) fds.add(fd);
      return fd;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'closeSync').mockImplementation(((fd: number) => {
      fds.delete(fd);
      return close(fd);
    }) as typeof fs.closeSync);
    jest.spyOn(fs, 'fstatSync').mockImplementation(((fd: number, opts?: { bigint?: boolean }) => {
      const st = (fstat as (...a: unknown[]) => fs.BigIntStats | fs.Stats)(fd, opts);
      if (fds.has(fd) && opts?.bigint) return Object.assign(Object.create(Object.getPrototypeOf(st)), st, { dev: copyPkg.dev, ino: copyPkg.ino });
      return st;
    }) as typeof fs.fstatSync);
    await refused(p.root, projectFile, 'is the plugin copy\'s own package.json (the same file), not a separate managed project manifest');
  });
  it('pin (r23b + r26): the project package.json hard-linked to the copy\'s package.json — refused (the copy\'s identity admission sees the second link first); no backup, no child', async () => {
    const p = matching(DRIFT);
    fs.rmSync(path.join(p.root, 'package.json'));
    fs.linkSync(path.join(p.dir, 'package.json'), path.join(p.root, 'package.json'));
    await refused(p.root, path.join(p.dir, 'package.json'), 'the selected copy\'s package.json is hard-linked; OpenClaw rejects this package file');
  });
  it('control (r26): the normal nested layout — the offer, the repair rewrites the project manifest (not the plugin\'s package.json) and heals', async () => {
    const p = matching(DRIFT);
    const pluginPkgBefore = fs.readFileSync(path.join(p.dir, 'package.json'));
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(true);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        expect(fs.readFileSync(path.join(p.dir, 'package.json')).equals(pluginPkgBefore)).toBe(true);
        ours(p.dir);
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── fs trace: the project package.json ──
  type Ev = 'read-path' | 'open-plain' | 'open-admission' | 'read-fd';
  const traceFile = (file: string): Ev[] => {
    const names = new Set([file, path.join(fs.realpathSync(path.dirname(file)), path.basename(file))]);
    const events: Ev[] = [];
    const fds = new Map<number, boolean>();
    const read = fs.readFileSync;
    const open = fs.openSync;
    const close = fs.closeSync;
    const readSync = fs.readSync;
    const mine = (q: unknown): boolean => typeof q !== 'number' && names.has(path.resolve(String(q)));
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, flags?: unknown, ...rest: unknown[]) => {
      const fd = (open as (...a: unknown[]) => number)(q, flags, ...rest);
      if (mine(q)) {
        events.push(typeof flags === 'number' && (flags & fs.constants.O_NOFOLLOW) !== 0 ? 'open-admission' : 'open-plain');
        fds.set(fd, false);
      }
      return fd;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'closeSync').mockImplementation(((fd: number) => {
      fds.delete(fd);
      return close(fd);
    }) as typeof fs.closeSync);
    const onFd = (fd: number): void => {
      if (fds.get(fd) === false) {
        fds.set(fd, true);
        events.push('read-fd');
      }
    };
    jest.spyOn(fs, 'readSync').mockImplementation(((fd: number, ...rest: unknown[]) => {
      onFd(fd);
      return (readSync as (...a: unknown[]) => number)(fd, ...rest);
    }) as typeof fs.readSync);
    jest.spyOn(fs, 'readFileSync').mockImplementation(((q: fs.PathOrFileDescriptor, ...rest: unknown[]) => {
      if (typeof q === 'number') onFd(q);
      else if (mine(q)) events.push('read-path');
      return (read as (...a: unknown[]) => unknown)(q, ...rest);
    }) as typeof fs.readFileSync);
    return events;
  };
  it('fs trace (r26): a healthy Doctor run admits the project package.json exactly once; Doctor + the full repair never plain-read or plain-open it', async () => {
    const p = matching(CONSISTENT);
    const events = traceFile(path.join(p.root, 'package.json'));
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).toBe('pass');
    expect([...events]).toEqual(['open-admission', 'read-fd']);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('clean');
    expect(events.filter((e) => e === 'read-path' || e === 'open-plain')).toEqual([]);
  });
  it('fs trace (r26): drift then heal — Doctor + the full repair never plain-read or plain-open the project package.json (every open is the no-follow admission or the no-follow re-check)', async () => {
    const p = matching(DRIFT);
    const events = traceFile(path.join(p.root, 'package.json'));
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') ours(p.dir);
      return ok();
    };
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(true);
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(events.filter((e) => e === 'read-path' || e === 'open-plain')).toEqual([]);
    expect(events.filter((e) => e === 'open-admission').length).toBeGreaterThan(1);
  });
});

describe('PR A r27: one admission predicate at every gate; the dangling record proves the same layout; the postflight names an unverified project', () => {
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const OURS = EMBEDDED_PLUGIN_VERSION;
  const offered = (row: { fix?: string }): boolean => /`shieldcortex openclaw repair`/.test(row.fix ?? '');
  const ours = (dir: string): void => {
    put(path.join(dir, 'package.json'), pluginPackageText(OURS));
    put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(OURS));
    put(path.join(dir, 'dist', 'index.js'), '');
  };
  /** Run `effect` once, when the repair prints a line starting with `cue`. */
  const atLine = (cue: string, effect: () => void): { fired: () => boolean } => {
    let fired = false;
    (console.log as unknown as jest.Mock).mockImplementation((...args: unknown[]) => {
      if (!fired && args.map(String).join(' ').startsWith(cue)) {
        fired = true;
        effect();
      }
    });
    return { fired: () => fired };
  };
  const PRE_BACKUP = 'Reconciling OpenClaw managed plugin pins';
  const PRE_RENAME = '  - safety backup: ';
  const SECOND_LINK = 'it now has a second hard link, so it is not this project\'s own file';
  const SAME_AS_COPY = 'it is now the plugin copy\'s own package.json (the same file), not a separate managed project manifest';
  const LAYOUT = 'the copy OpenClaw selected is inside the managed npm projects folder but not at <project>/node_modules/@drakon-systems/shieldcortex-realtime, the layout OpenClaw gives a managed npm install, so its managed project could not be identified';
  const DANGLING = 'the copy OpenClaw\'s install record names is gone, and its path is inside the managed npm projects folder but not at <project>/node_modules/@drakon-systems/shieldcortex-realtime under a project that still exists, so its managed project could not be identified';
  const reindex = (dir: string): void => {
    const db = path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
    for (const f of [db, `${db}-wal`, `${db}-shm`]) fs.rmSync(f, { force: true });
    writeIndex(dir, OURS);
  };

  // ── 1. Sol r25 BLOCKER 1: the gates admit the project manifest as the preflight does ──
  it('Sol r25 BLOCKER 1: a second hard link to the project manifest made after the preflight, before the before-backup gate — no backup, no child, the manifest untouched', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const before = fs.readFileSync(manifest);
    const cue = atLine(PRE_BACKUP, () => fs.linkSync(manifest, path.join(home, 'second-link.json')));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect({ status: result.status, backups: backups(p.root).length, runs: fake.runs, same: fs.readFileSync(manifest).equals(before) })
      .toEqual({ status: 'failed', backups: 0, runs: [], same: true });
    expect(result.message).toMatch(/^The managed project's package\.json changed while this repair was running \(it now has a second hard link, so it is not this project's own file\); nothing was changed\. /);
  });
  it('Sol r25 BLOCKER 1: the same second hard link made after the backup, before the rename — no rename (the manifest keeps the bytes read), the backup kept, no child', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const before = fs.readFileSync(manifest);
    const cue = atLine(PRE_RENAME, () => fs.linkSync(manifest, path.join(home, 'second-link.json')));
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(fs.readFileSync(manifest).equals(before)).toBe(true);
    expect(backups(p.root)).toHaveLength(1);
    expect(fs.readFileSync(path.join(p.root, backups(p.root)[0])).equals(before)).toBe(true);
    expect(fake.runs).toEqual([]);
    expect(fs.readdirSync(p.root).filter((f) => f.endsWith('.tmp'))).toEqual([]);
    expect(result.message).toContain(`changed while this repair was running (${SECOND_LINK}); the manifest was not rewritten.`);
  });
  it.each([
    ['enabled (the first install is next)', true, /^What this repair checked before it no longer holds, so the reinstall did not run: /],
    ['disabled (`plugins enable` is next)', false, /^What this repair checked before it no longer holds, so `openclaw plugins enable shieldcortex-realtime` and the reinstall did not run: /],
  ] as const)('Sol r25 BLOCKER 1: a second hard link to the WRITTEN manifest after the rename, before any child — %s: no child launched, the backup kept', async (_label, enabled, lead) => {
    const p = matching(DRIFT, enabled);
    const manifest = path.join(p.root, 'package.json');
    let written: Buffer | null = null;
    const deps = {
      ...fake.deps,
      resolveOpenClawBin: (): string | null => {
        written = fs.readFileSync(manifest);
        fs.linkSync(manifest, path.join(home, 'second-link.json'));
        return runner();
      },
    };
    const result = await repairOpenClawManagedPins(home, undefined, deps);
    expect(written).not.toBeNull();
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([]);
    expect(backups(p.root)).toHaveLength(1);
    expect(result.message).toMatch(lead);
    expect(result.message).toContain(`the managed project's package.json was not admitted again (${SECOND_LINK})`);
    expect(result.message).toContain('Files were changed by this run (the managed manifest was rewritten)');
  });
  it('Sol r25 BLOCKER 1: after the rename the project manifest IS the copy\'s package.json (same dev and inode, through a seam) — no child launched, the backup kept', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const copyPkg = fs.statSync(path.join(p.dir, 'package.json'), { bigint: true });
    const names = new Set([manifest, path.join(fs.realpathSync(p.root), 'package.json')]);
    let armed = false;
    const open = fs.openSync;
    const close = fs.closeSync;
    const fstat = fs.fstatSync;
    const fds = new Set<number>();
    jest.spyOn(fs, 'openSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      const fd = (open as (...a: unknown[]) => number)(q, ...rest);
      if (armed && names.has(String(q))) fds.add(fd);
      return fd;
    }) as typeof fs.openSync);
    jest.spyOn(fs, 'closeSync').mockImplementation(((fd: number) => {
      fds.delete(fd);
      return close(fd);
    }) as typeof fs.closeSync);
    jest.spyOn(fs, 'fstatSync').mockImplementation(((fd: number, opts?: { bigint?: boolean }) => {
      const st = (fstat as (...a: unknown[]) => fs.BigIntStats | fs.Stats)(fd, opts);
      if (fds.has(fd) && opts?.bigint) return Object.assign(Object.create(Object.getPrototypeOf(st)), st, { dev: copyPkg.dev, ino: copyPkg.ino });
      return st;
    }) as typeof fs.fstatSync);
    const deps = { ...fake.deps, resolveOpenClawBin: (): string | null => { armed = true; return runner(); } };
    const result = await repairOpenClawManagedPins(home, undefined, deps);
    expect(armed).toBe(true);
    expect(result.status).toBe('failed');
    expect(fake.runs).toEqual([]);
    expect(backups(p.root)).toHaveLength(1);
    expect(result.message).toContain(`the managed project's package.json was not admitted again (${SAME_AS_COPY})`);
  });
  it('pin (r27): the project manifest replaced by a hard link to the copy\'s package.json before the before-backup gate — refused (the gate\'s fresh copy admission sees the second link first): no backup, no child', async () => {
    const p = matching(DRIFT);
    const manifest = path.join(p.root, 'package.json');
    const cue = atLine(PRE_BACKUP, () => {
      fs.rmSync(manifest);
      fs.linkSync(path.join(p.dir, 'package.json'), manifest);
    });
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(cue.fired()).toBe(true);
    expect(result.status).toBe('failed');
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^What this repair checked before it no longer holds, so nothing was changed: the copy OpenClaw selects is no longer this plugin as it ships \(the selected copy's package\.json is hard-linked; OpenClaw rejects this package file\)/);
  });

  // ── 2. Sol r25 BLOCKER 2: the dangling record binds only through the same layout ──
  /** Doctor not pass and no offer; the repair fails with no backup, no child, `file` byte-identical. */
  const refused = async (root: string, file: string, expectText: string): Promise<void> => {
    const before = fs.readFileSync(file);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(offered(row)).toBe(false);
    expect(`${row.message}\n${row.fix ?? ''}`).toContain(expectText);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(expectText);
    expect(backups(root)).toEqual([]);
    expect(fs.readFileSync(file).equals(before)).toBe(true);
    expect(fake.runs).toEqual([]);
  };
  const DANGLING_ROWS: Array<[string, string[], boolean]> = [
    ['Sol r25 B2 counterexample: a nonstandard missing suffix (vendor/…) under a surviving projects child', ['vendor', '@drakon-systems', 'shieldcortex-realtime'], false],
    ['the expected suffix plus an extra segment', ['node_modules', '@drakon-systems', 'shieldcortex-realtime', 'extra'], false],
    ['an unscoped missing suffix', ['node_modules', 'shieldcortex-realtime'], false],
    ['a surviving node_modules (the deepest existing ancestor is deeper than the project)', ['node_modules', '@drakon-systems', 'shieldcortex-realtime'], true],
  ];
  it.each(DANGLING_ROWS)('Sol r25 BLOCKER 2: %s — drifting pins, no candidate build anywhere: could not be checked; no backup, no installer; Doctor not pass', async (_label, tail, keepNodeModules) => {
    const root = path.join(projects(), 'drakon-systems-shieldcortex-realtime-aaa');
    put(path.join(root, 'package.json'), JSON.stringify(DRIFT));
    if (keepNodeModules) fs.mkdirSync(path.join(root, 'node_modules'), { recursive: true });
    const gone = path.join(root, ...tail);
    expect(fs.existsSync(gone)).toBe(false);
    writeIndex(gone, OURS);
    baseConfig();
    await refused(root, path.join(root, 'package.json'), DANGLING);
  });
  it('control (r27): the valid dangling record (node_modules removed under the normal layout) is still offered, repaired and healed', async () => {
    const p = project('drakon-systems-shieldcortex-realtime-aaa', OURS);
    fs.rmSync(path.join(p.root, 'node_modules'), { recursive: true, force: true });
    writeIndex(p.dir, OURS);
    baseConfig();
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(true);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') ours(p.dir);
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
    expect(fake.runs.map((r) => r[1])).toEqual(['install']);
  });
  it('pin (r27): the whole project is gone too (the projects folder is the deepest existing ancestor, the rest the exact layout) — not the layout doubt; nothing is written', async () => {
    fs.mkdirSync(projects(), { recursive: true });
    const gone = path.join(projects(), 'drakon-systems-shieldcortex-realtime-aaa', 'node_modules', '@drakon-systems', 'shieldcortex-realtime');
    writeIndex(gone, OURS);
    baseConfig();
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(false);
    expect(`${row.message}\n${row.fix ?? ''}`).not.toContain(DANGLING);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.message).not.toContain(DANGLING);
    expect(fake.runs).toEqual([]);
  });

  // ── 3. Sol r25 SHOULD-FIX: the postflight keeps the project reason ──
  it('Sol r25 SHOULD-FIX: after the reinstall OpenClaw selects a known copy outside its managed layout — the postflight says the selection is known and its managed project could not be verified (never healed)', async () => {
    const p = matching(DRIFT);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        const direct = path.join(projects(), 'drakon-systems-shieldcortex-realtime-direct');
        ours(direct);
        reindex(direct);
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(`but the managed pins could not be verified afterwards: OpenClaw's selected copy is known, but its managed project could not be verified: ${LAYOUT}.`);
    expect(result.message).not.toContain('could not tell which copy OpenClaw selected');
    expect(result.message).toContain(INSPECT);
    expect(backups(p.root)).toHaveLength(1);
  });
});

describe('PR A r28: the dangling walk counts only lstat-ENOENT components as missing; the replacement is checked against the cap before the backup', () => {
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const OURS = EMBEDDED_PLUGIN_VERSION;
  const offered = (row: { fix?: string }): boolean => /`shieldcortex openclaw repair`/.test(row.fix ?? '');
  // PR A r29 (Sol r27 B1, disclosed changed expectation): the named copy's
  // own existence test now uses the observed-absence rule, so each case
  // below is refused one step earlier — the selection is "could not be
  // read" — before the dangling walk (still the backstop) runs. Still no
  // backup, no installer, Doctor not pass.
  const COPY_UNREAD = 'could not tell which copy OpenClaw selected: the copy OpenClaw\'s install index names could not be read';
  /** Doctor not pass and no offer; the repair fails with no backup, no child, `file` byte-identical. */
  const refused = async (root: string, file: string, expectText: string): Promise<void> => {
    const before = fs.readFileSync(file);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.status).not.toBe('pass');
    expect(offered(row)).toBe(false);
    expect(`${row.message}\n${row.fix ?? ''}`).toContain(expectText);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(expectText);
    expect(backups(root)).toEqual([]);
    expect(fs.readFileSync(file).equals(before)).toBe(true);
    expect(fake.runs).toEqual([]);
  };
  /** A surviving project with drifting pins, its record naming the normal (missing) copy path. */
  const surviving = (): { root: string; gone: string } => {
    const root = path.join(projects(), 'drakon-systems-shieldcortex-realtime-aaa');
    put(path.join(root, 'package.json'), JSON.stringify(DRIFT));
    const gone = path.join(root, 'node_modules', '@drakon-systems', 'shieldcortex-realtime');
    writeIndex(gone, OURS);
    baseConfig();
    return { root, gone };
  };

  // ── 1. Sol r26 BLOCKER ──
  it('Sol r26 BLOCKER: node_modules is a DANGLING symlink (its target is gone), drifting pins — could not be checked; no backup, no installer; Doctor not pass', async () => {
    const p = surviving();
    fs.symlinkSync(path.join(home, 'no-such-target'), path.join(p.root, 'node_modules'));
    expect(fs.existsSync(p.gone)).toBe(false);
    await refused(p.root, path.join(p.root, 'package.json'), COPY_UNREAD);
  });
  it('Sol r26 BLOCKER: node_modules is a symlink to a real directory that lacks the package — could not be checked; no backup, no installer', async () => {
    const p = surviving();
    const target = path.join(home, 'elsewhere-node-modules');
    fs.mkdirSync(target, { recursive: true });
    fs.symlinkSync(target, path.join(p.root, 'node_modules'));
    expect(fs.existsSync(p.gone)).toBe(false);
    await refused(p.root, path.join(p.root, 'package.json'), COPY_UNREAD);
  });
  it('Sol r26 BLOCKER: @drakon-systems is a dangling symlink inside a real node_modules — could not be checked (an entry exists), not the layout doubt', async () => {
    const p = surviving();
    fs.mkdirSync(path.join(p.root, 'node_modules'), { recursive: true });
    fs.symlinkSync(path.join(home, 'no-such-scope'), path.join(p.root, 'node_modules', '@drakon-systems'));
    await refused(p.root, path.join(p.root, 'package.json'), COPY_UNREAD);
  });
  it('pin (r28): node_modules is a regular file — could not be checked (the copy read itself gets ENOTDIR, which is not absence, so the selection is unknown before any dangling binding); no backup, no installer', async () => {
    const p = surviving();
    put(path.join(p.root, 'node_modules'), 'not a folder');
    await refused(p.root, path.join(p.root, 'package.json'), 'could not tell which copy OpenClaw selected: the copy OpenClaw\'s install index names could not be read');
  });
  it('Sol r26 BLOCKER: an lstat EACCES on a suffix component (node_modules, through a seam) — could not be checked; no backup, no installer', async () => {
    const p = surviving();
    const blocked = path.join(p.root, 'node_modules');
    const lstat = fs.lstatSync;
    jest.spyOn(fs, 'lstatSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      if (String(q) === blocked) throw Object.assign(new Error(`EACCES: permission denied, lstat '${blocked}'`), { code: 'EACCES' });
      return (lstat as (...a: unknown[]) => fs.Stats)(q, ...rest);
    }) as typeof fs.lstatSync);
    await refused(p.root, path.join(p.root, 'package.json'), COPY_UNREAD);
  });
  it('control (r28): no node_modules at all (every suffix component lstat ENOENT) — still offered, repaired and healed', async () => {
    const p = surviving();
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(true);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        put(path.join(p.gone, 'package.json'), pluginPackageText(OURS));
        put(path.join(p.gone, 'openclaw.plugin.json'), pluginManifestText(OURS));
        put(path.join(p.gone, 'dist', 'index.js'), '');
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── 2. Sol r26 NIT: the replacement's size before the backup ──
  it('Sol r26 NIT: a compact original whose formatted replacement exceeds 256 KiB — refused before the backup: no backup, no rename, no child', async () => {
    const big = { ...DRIFT, filler: new Array(60000).fill(1) };
    const compact = JSON.stringify(big);
    expect(Buffer.byteLength(compact)).toBeLessThan(256 * 1024);
    expect(Buffer.byteLength(JSON.stringify(big, null, 2))).toBeGreaterThan(256 * 1024);
    const p = matching(compact);
    const manifest = path.join(p.root, 'package.json');
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(backups(p.root)).toEqual([]);
    expect(fs.readFileSync(manifest, 'utf-8')).toBe(compact);
    expect(fs.readdirSync(p.root).filter((f) => f.endsWith('.tmp'))).toEqual([]);
    expect(fake.runs).toEqual([]);
    expect(result.message).toMatch(/^The managed project's package\.json would be larger than 256 KiB once rewritten \(the most this repair reads back and verifies\), so nothing was changed\. /);
    expect(result.message.endsWith(INSPECT)).toBe(true);
  });
});

describe('PR A r29: absence on the managed path is only an observed lstat ENOENT; Doctor and the repair share one replacement preparation', () => {
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const OURS = EMBEDDED_PLUGIN_VERSION;
  const offered = (row: { fix?: string }): boolean => /`shieldcortex openclaw repair`/.test(row.fix ?? '');
  const NOT_INSTALLED = 'skipped (realtime plugin not installed)';
  /** The normal managed copy path, gone, named by the index row; strict default config; no sidecar. */
  const recordNormalPath = (): string => {
    const gone = path.join(projects(), 'drakon-systems-shieldcortex-realtime-aaa', 'node_modules', '@drakon-systems', 'shieldcortex-realtime');
    writeIndex(gone, OURS);
    baseConfig();
    return gone;
  };
  /** Doctor says could not be checked (never the not-installed skip) with the read-only hint; the repair fails (never not-installed), runs no child. */
  const notAbsence = async (): Promise<void> => {
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.message).not.toBe(NOT_INSTALLED);
    expect(row.status).not.toBe('info');
    expect(row.message).toMatch(/could not be checked/);
    expect(row.fix ?? '').toContain(INSPECT);
    expect(offered(row)).toBe(false);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).not.toBe('not-installed');
    expect(result.status).toBe('failed');
    expect(result.message).toContain(INSPECT);
    expect(fake.runs).toEqual([]);
  };
  const isAbsence = async (): Promise<void> => {
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row).toEqual({ label: 'OpenClaw plugin pins', status: 'info', message: NOT_INSTALLED });
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('not-installed');
    expect(fake.runs).toEqual([]);
  };

  // ── 1. Sol r27 B1: unresolved managed roots are not absence ──
  it('Sol r27 B1: npm/projects is a DANGLING symlink (the index names the normal copy path) — could not be checked, never "not installed"; no child', async () => {
    recordNormalPath();
    fs.mkdirSync(path.join(home, '.openclaw', 'npm'), { recursive: true });
    fs.symlinkSync(path.join(home, 'no-such-projects'), projects());
    expect(fs.lstatSync(projects()).isSymbolicLink()).toBe(true);
    await notAbsence();
  });
  it('Sol r27 B1: npm is a DANGLING symlink — could not be checked, never "not installed"; no child', async () => {
    recordNormalPath();
    fs.symlinkSync(path.join(home, 'no-such-npm'), path.join(home, '.openclaw', 'npm'));
    await notAbsence();
  });
  it('pin (r29): npm/projects is a regular file — could not be checked (the default-root scan already refused its ENOTDIR before r29)', async () => {
    recordNormalPath();
    put(projects(), 'not a folder');
    await notAbsence();
  });
  it('pin (r29): readdir EACCES on npm/projects (seam) — could not be checked (both scans already refused a non-ENOENT readdir before r29)', async () => {
    recordNormalPath();
    fs.mkdirSync(projects(), { recursive: true });
    const readdir = fs.readdirSync;
    const blocked = projects();
    jest.spyOn(fs, 'readdirSync').mockImplementation(((q: fs.PathLike, ...rest: unknown[]) => {
      if (String(q) === blocked) throw Object.assign(new Error(`EACCES: permission denied, scandir '${blocked}'`), { code: 'EACCES' });
      return (readdir as (...a: unknown[]) => unknown)(q, ...rest);
    }) as typeof fs.readdirSync);
    await notAbsence();
  });
  it('Sol r27 B1 (state): ~/.openclaw/state is a DANGLING symlink and no index can be read — could not be checked, never "not installed"', async () => {
    openclawJson(true);
    fs.symlinkSync(path.join(home, 'no-such-state'), path.join(home, '.openclaw', 'state'));
    await notAbsence();
  });
  it('Sol r27 B1 (config): ~/.openclaw/openclaw.json is a DANGLING symlink, no index — could not be checked, never "not installed"', async () => {
    fs.mkdirSync(path.join(home, '.openclaw'), { recursive: true });
    fs.symlinkSync(path.join(home, 'no-such-config.json'), path.join(home, '.openclaw', 'openclaw.json'));
    await notAbsence();
  });
  it('control (r29): a genuinely absent npm folder (config, no index) — still "not installed"', async () => {
    openclawJson(true);
    await isAbsence();
  });
  it('control (r29): a genuinely absent projects folder under a real npm folder — still "not installed"', async () => {
    openclawJson(true);
    fs.mkdirSync(path.join(home, '.openclaw', 'npm'), { recursive: true });
    await isAbsence();
  });
  it('control (r29): the normal layout is offered, repaired and healed', async () => {
    const p = matching(DRIFT);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(true);
    fake.bin = runner();
    fake.onRun = (args) => {
      if (args[1] === 'install') {
        put(path.join(p.dir, 'package.json'), pluginPackageText(OURS));
        put(path.join(p.dir, 'openclaw.plugin.json'), pluginManifestText(OURS));
      }
      return ok();
    };
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
  });

  // ── 2. Sol r27 SF1: one replacement preparation ──
  const TOO_LARGE = 'the managed project\'s package.json would be larger than 256 KiB once rewritten (the most this repair reads back and verifies)';
  const UNPREPARED = 'the managed project\'s package.json could not be prepared for rewriting (its JSON could not be written out again, for example because a value is nested too deeply)';
  it('Sol r27 SF1: the compact over-cap fixture — Doctor does not offer the repair and names the same reason; the repair refuses with no backup and no child', async () => {
    const big = { ...DRIFT, filler: new Array(60000).fill(1) };
    const compact = JSON.stringify(big);
    expect(Buffer.byteLength(compact)).toBeLessThan(256 * 1024);
    const p = matching(compact);
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(false);
    expect(row.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair will not rewrite the managed pins here: ${TOO_LARGE}. ${INSPECT}`);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message.startsWith(`${TOO_LARGE[0].toUpperCase()}${TOO_LARGE.slice(1)}, so nothing was changed.`)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fake.runs).toEqual([]);
  });
  it('Sol r27 SF1: a deeply nested unrelated field (JSON.stringify would throw RangeError) — no throw; a structured refusal with the hint; no backup, no child; Doctor does not offer the repair', async () => {
    const depth = 100000;
    const nested = `${'['.repeat(depth)}${']'.repeat(depth)}`;
    const text = `{"dependencies":{"peer":"1.0.0"},"overrides":{"peer":"2.0.0"},"deep":${nested}}`;
    expect(Buffer.byteLength(text)).toBeLessThan(256 * 1024);
    expect(() => JSON.stringify(JSON.parse(text), null, 2)).toThrow(RangeError);
    const p = matching(text);
    const manifest = path.join(p.root, 'package.json');
    const row = await checkOpenClawManagedPinDrift(home);
    expect(offered(row)).toBe(false);
    expect(row.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair will not rewrite the managed pins here: ${UNPREPARED}. ${INSPECT}`);
    fake.bin = runner();
    let result: Awaited<ReturnType<typeof repairOpenClawManagedPins>> | null = null;
    let thrown: unknown = null;
    try {
      result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeNull();
    expect(result?.status).toBe('failed');
    expect(result?.message.startsWith(`${UNPREPARED[0].toUpperCase()}${UNPREPARED.slice(1)}, so nothing was changed.`)).toBe(true);
    expect(result?.message.endsWith(INSPECT)).toBe(true);
    expect(backups(p.root)).toEqual([]);
    expect(fs.readFileSync(manifest, 'utf-8')).toBe(text);
    expect(fake.runs).toEqual([]);
  });
});

describe('PR A r30: an indexed non-folder is an observed unknown; absence is proved only for the exact plain absolute spelling looked up', () => {
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const OURS = EMBEDDED_PLUGIN_VERSION;
  const offered = (row: { fix?: string }): boolean => /`shieldcortex openclaw repair`/.test(row.fix ?? '');
  const NOT_INSTALLED = 'skipped (realtime plugin not installed)';
  const NOT_FOLDER = 'the path the OpenClaw index names for the plugin is not a folder';
  // r31 (changed expectation, disclosed): the stored roster path is now judged
  // before the copy lookup, so the refusal is the stored-path reason (r30: the
  // copy read's 'the indexed path is not in plain absolute form').
  const NOT_PLAIN = 'a path the OpenClaw index stores for the plugin is not in plain absolute form';
  /** Doctor could not be checked (never the not-installed skip) naming `reason`; the repair fails (never not-installed), runs no child, writes nothing in `dir`. */
  const notAbsence = async (reason: string, dir: string): Promise<void> => {
    const before = fs.readdirSync(dir).sort();
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.message).not.toBe(NOT_INSTALLED);
    expect(row.status).not.toBe('info');
    expect(row.message).toMatch(/could not be checked/);
    expect(row.message).toContain(reason);
    expect(row.fix ?? '').toContain(INSPECT);
    expect(offered(row)).toBe(false);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).not.toBe('not-installed');
    expect(result.status).toBe('failed');
    expect(result.message).toContain(reason);
    expect(fake.runs).toEqual([]);
    expect(fs.readdirSync(dir).sort()).toEqual(before);
  };
  const elsewhere = (): string => {
    const dir = path.join(home, 'elsewhere');
    fs.mkdirSync(dir, { recursive: true });
    return dir;
  };

  // ── 1. Sol r28 B1(a): an indexed non-folder ──
  it('Sol r28 B1(a): a regular file at the indexed copy path (outside the default roots) — could not be checked, never "not installed"; no write, no child', async () => {
    const x = elsewhere();
    const file = path.join(x, 'shieldcortex-realtime');
    put(file, 'not a plugin folder');
    writeIndex(file, OURS);
    baseConfig();
    await notAbsence(NOT_FOLDER, x);
  });

  // ── 2. Sol r28 B1(b): the exact spelling ──
  it('Sol r28 B1(b): an indexed path <x>/dangling-link/../missing, with <x>/missing genuinely absent — could not be checked, never "not installed"', async () => {
    const x = elsewhere();
    fs.symlinkSync(path.join(home, 'no-such-target'), path.join(x, 'dangling-link'));
    const spelled = `${x}${path.sep}dangling-link${path.sep}..${path.sep}missing`;
    expect(fs.existsSync(path.join(x, 'missing'))).toBe(false);
    writeIndex(spelled, OURS);
    baseConfig();
    await notAbsence(NOT_PLAIN, x);
  });
  it.each([
    ['a doubled separator', (x: string): string => `${x}${path.sep}${path.sep}missing`],
    ['a trailing separator', (x: string): string => `${x}${path.sep}missing${path.sep}`],
  ])('Sol r28 B1(b): a non-normalized indexed path (%s), genuinely absent — could not be checked, never "not installed"', async (_label, spell) => {
    const x = elsewhere();
    writeIndex(spell(x), OURS);
    baseConfig();
    await notAbsence(NOT_PLAIN, x);
  });
  it('control (r30): the genuinely absent indexed folder in plain absolute form — still "not installed"', async () => {
    const x = elsewhere();
    writeIndex(path.join(x, 'missing'), OURS);
    baseConfig();
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row).toEqual({ label: 'OpenClaw plugin pins', status: 'info', message: NOT_INSTALLED });
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('not-installed');
    expect(fake.runs).toEqual([]);
  });
});

describe('PR A r31: every path the OpenClaw index stores for the plugin is judged as stored — the roster rootDir, installPath and sourcePath — before any lookup, comparison or precedence choice', () => {
  const runner = (): string => path.join(home, 'fake-bin', 'openclaw');
  const OURS = EMBEDDED_PLUGIN_VERSION;
  const offered = (row: { fix?: string }): boolean => /`shieldcortex openclaw repair`/.test(row.fix ?? '');
  const backups = (root: string): string[] => fs.readdirSync(root).filter((f) => f.startsWith('package.json.repair-backup-'));
  const NOT_INSTALLED = 'skipped (realtime plugin not installed)';
  const STORED_NOT_PLAIN = 'a path the OpenClaw index stores for the plugin is not in plain absolute form';
  type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const dbFile = (): string => path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  /** Edit the stored `{ revision, index }` value of the machine-state row. */
  const editValue = (edit: (value: Json) => void): void => {
    const db = new Database(dbFile());
    try {
      const { value_json } = db.prepare('SELECT value_json FROM config_machine_state').get() as { value_json: string };
      const value = JSON.parse(value_json);
      edit(value);
      db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify(value));
    } finally {
      db.close();
    }
  };
  const realtimeRow = (v: Json): Json => (v.index.plugins as Json[]).find((p) => p.pluginId === ID) as Json;
  /** Doctor: could not be checked naming the stored-path reason, no offer; repair: failed (never not-installed / clean / healed), no child, no backup, manifest bytes unchanged. */
  const refusedAsStored = async (root: string | null, watch: string): Promise<void> => {
    const manifest = root === null ? null : path.join(root, 'package.json');
    const text = manifest === null ? null : fs.readFileSync(manifest, 'utf-8');
    const before = fs.readdirSync(watch).sort();
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row.message).not.toBe(NOT_INSTALLED);
    expect(row.status).toBe('warn');
    expect(row.message).toMatch(/could not be checked/);
    expect(row.message).toContain(STORED_NOT_PLAIN);
    expect(row.fix ?? '').toContain(INSPECT);
    expect(offered(row)).toBe(false);
    fake.bin = runner();
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('failed');
    expect(result.message).toContain(STORED_NOT_PLAIN);
    expect(fake.runs).toEqual([]);
    expect(fs.readdirSync(watch).sort()).toEqual(before);
    if (root !== null) {
      expect(backups(root)).toEqual([]);
      expect(fs.readFileSync(manifest as string, 'utf-8')).toBe(text);
    }
  };
  const elsewhere = (): string => {
    const dir = path.join(home, 'elsewhere');
    fs.mkdirSync(dir, { recursive: true });
    return dir;
  };

  // ── Sol r29 BLOCKER: the unusual spelling ONLY in the secondary field ──
  it('Sol r29: plain roster and installPath naming a missing folder outside the default roots, sourcePath = <dangling>/../<same> — could not be checked, never "not installed"', async () => {
    const x = elsewhere();
    fs.symlinkSync(path.join(home, 'no-such-target'), path.join(x, 'dangling-link'));
    const plain = path.join(x, 'missing');
    expect(fs.existsSync(plain)).toBe(false);
    writeIndex(plain, OURS);
    editValue((v) => { v.index.installRecords[ID].sourcePath = `${x}${path.sep}dangling-link${path.sep}..${path.sep}missing`; });
    baseConfig();
    await refusedAsStored(null, x);
  });
  it('Sol r29: plain fields naming a real managed copy, sourcePath with a trailing separator, consistent pins — not pass / clean', async () => {
    const p = matching(CONSISTENT);
    editValue((v) => { v.index.installRecords[ID].sourcePath = `${p.dir}${path.sep}`; });
    await refusedAsStored(p.root, p.root);
  });
  it('Sol r29: the same with drifting pins — no Doctor offer, no backup, no manifest change, no installer, not healed', async () => {
    const p = matching(DRIFT);
    editValue((v) => { v.index.installRecords[ID].sourcePath = `${p.dir}${path.sep}`; });
    await refusedAsStored(p.root, p.root);
  });
  it('Sol r29: the roster rootDir with a trailing separator while the record is plain — could not be checked (the stored-path reason)', async () => {
    const p = matching(DRIFT);
    editValue((v) => { realtimeRow(v).rootDir = `${p.dir}${path.sep}`; });
    await refusedAsStored(p.root, p.root);
  });

  // ── controls ──
  it('control (r31): all three fields plain and agreeing (sourcePath = installPath = rootDir), consistent pins — pass / clean', async () => {
    const p = matching(CONSISTENT);
    editValue((v) => { v.index.installRecords[ID].sourcePath = p.dir; });
    expect((await checkOpenClawManagedPinDrift(home)).status).toBe('pass');
    fake.bin = runner();
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('clean');
    expect(fake.runs).toEqual([]);
  });
  it('control (r31): all three fields plain and agreeing, drifting pins — the offer, and the repair heals', async () => {
    const p = matching(DRIFT);
    editValue((v) => { v.index.installRecords[ID].sourcePath = p.dir; });
    expect(offered(await checkOpenClawManagedPinDrift(home))).toBe(true);
    fake.bin = runner();
    expect((await repairOpenClawManagedPins(home, undefined, fake.deps)).status).toBe('healed');
    expect(backups(p.root)).toHaveLength(1);
  });
  it('control (r31): a genuinely absent plain folder named by all three plain fields — still "not installed"', async () => {
    const x = elsewhere();
    const plain = path.join(x, 'missing');
    writeIndex(plain, OURS);
    editValue((v) => { v.index.installRecords[ID].sourcePath = plain; });
    baseConfig();
    const row = await checkOpenClawManagedPinDrift(home);
    expect(row).toEqual({ label: 'OpenClaw plugin pins', status: 'info', message: NOT_INSTALLED });
    const result = await repairOpenClawManagedPins(home, undefined, fake.deps);
    expect(result.status).toBe('not-installed');
    expect(fake.runs).toEqual([]);
  });
});
