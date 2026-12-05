/**
 * PR A (Sol F1, F2, F4, F7): doctor's "OpenClaw plugin pins" row.
 *
 *  - F1/F7: the row diagnoses the managed manifest of the copy OpenClaw
 *    SELECTED (its install index), not the disk resolver's newest copy. The
 *    fixtures give the selected and the leftover project DIFFERENT pin
 *    states, so a row that read the wrong manifest is caught.
 *  - F2: "no project" and "could not read it" are different answers. A
 *    manifest that cannot be read, is not strict JSON, or is not a JSON object
 *    (array, null, primitive) is unknown — a warn that says it could not be
 *    checked, never "not installed" and never a pass. The disabled state is
 *    checked before any skip.
 *  - F4: a row whose fix names `openclaw` commands keeps the OpenClaw CLI
 *    gate and votes on the config row's severity (r6: the "could not be
 *    checked" rows' read-only native hint, with a fallback fix).
 *  - Host text: a path in a new line is on its own line, quoted and escaped,
 *    in both the human report and `--json`.
 *
 * Every test runs against a temp HOME (os.homedir() stubbed and asserted);
 * `child_process` is a tripwire, asserted unused.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import Database from 'better-sqlite3';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { expectNoLaunch, installLaunchTripwire, isolateHostEnv } from './support/openclaw-host-isolation.js';
import { nativeIndex } from './support/openclaw-index-fixture.js';
import { EMBEDDED_PLUGIN_VERSION, pluginManifestText, pluginPackageText } from './support/openclaw-plugin-metadata-fixture.js';
import semver from 'semver';

const tripwire = installLaunchTripwire();

const { checkOpenClawManagedPinDrift, applyOpenClawCliGate } = await import('../cli/doctor.js');
const { formatDoctorReport, nextCommandForFailures, sanitiseDoctorRowsForDisplay } = await import('../cli/doctor-report.js');
const { stringifyJsonTerminalSafe } = await import('../cli/term-ui.js');
const { __setManagedPinHomeProbeForTest } = await import('../integrations/openclaw-plugin-state.js');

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
type CheckResult = Awaited<ReturnType<typeof checkOpenClawManagedPinDrift>>;

const ID = 'shieldcortex-realtime';
const PKG = '@drakon-systems/shieldcortex-realtime';
const DRIFT = { dependencies: { peer: '1.0.0' }, overrides: { peer: '2.0.0' } };
const CLEAN = { dependencies: { peer: '2.0.0' }, overrides: { peer: '2.0.0' } };
const OTHER_DRIFT = { dependencies: { other: '3.0.0' }, overrides: { other: '4.0.0' } };
const SELECTED_SOURCE = 'the managed project of the copy OpenClaw selected';
const INSPECT = 'Inspect it read-only with `openclaw plugins list` and `openclaw config get plugins`.';

let home: string;
let restoreEnv: () => void;

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-pra-pins-'));
  restoreEnv = isolateHostEnv(home);
  jest.spyOn(os, 'homedir').mockReturnValue(home);
  expect(os.homedir()).toBe(home);
  tripwire.reset();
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

/** A managed project holding the plugin at `version`, whose own package.json is `manifest` (raw text if a string). */
function project(name: string, version: string, manifest: unknown): { root: string; dir: string } {
  const root = path.join(home, '.openclaw', 'npm', 'projects', name);
  const dir = path.join(root, 'node_modules', '@drakon-systems', 'shieldcortex-realtime');
  put(path.join(dir, 'package.json'), pluginPackageText(version));
  put(path.join(dir, 'openclaw.plugin.json'), pluginManifestText(version));
  put(path.join(dir, 'dist', 'index.js'), '');
  put(path.join(root, 'package.json'), typeof manifest === 'string' ? manifest : JSON.stringify(manifest));
  return { root, dir };
}

function indexSelects(selected: string, version: string): void {
  const dbPath = path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new Database(dbPath);
  try {
    db.prepare('CREATE TABLE config_machine_state (state_key TEXT PRIMARY KEY, value_json TEXT, updated_at_ms INTEGER)').run();
    db.prepare('INSERT INTO config_machine_state VALUES (?, ?, 1)').run('plugins.installedIndex', JSON.stringify({
      revision: 1,
      index: nativeIndex({ generatedAtMs: 1, installRecords: { [ID]: { source: 'npm', version, installPath: selected } }, plugins: [{ pluginId: ID, enabled: true, rootDir: selected }] }),
    }));
  } finally {
    db.close();
  }
}

/** openclaw.json (enabled flag, or raw text) and, unless null, an installs.json record with `installsPath`. */
function config(installsPath: string | null, enabled: boolean | string = true): void {
  put(
    path.join(home, '.openclaw', 'openclaw.json'),
    typeof enabled === 'string' ? enabled : JSON.stringify({ plugins: { allow: [ID], entries: { [ID]: { enabled } } } }),
  );
  if (installsPath !== null) {
    put(path.join(home, '.openclaw', 'plugins', 'installs.json'), JSON.stringify({ installRecords: { [ID]: { version: '5.22.1', installPath: installsPath } } }));
  }
}

/** The selected project is the OLDER one; the disk resolver prefers the newer leftover. */
function selectedAndLeftover(selectedManifest: unknown, leftoverManifest: unknown): void {
  // PR A r24: the selected copy is this CLI's own plugin (certifiable); the
  // leftover is a newer build, so the disk resolver would prefer it.
  const selected = project('drakon-systems-shieldcortex-realtime-aaa', EMBEDDED_PLUGIN_VERSION, selectedManifest);
  project('drakon-systems-shieldcortex-realtime-bbb', semver.inc(EMBEDDED_PLUGIN_VERSION, 'minor') as string, leftoverManifest);
  indexSelects(selected.dir, EMBEDDED_PLUGIN_VERSION);
  config('');
}

/** One project, selected by the index and named by installs.json (the repair's target check accepts it). */
function oneSelected(manifest: unknown, enabled: boolean | string = true): { root: string; dir: string } {
  const p = project('drakon-systems-shieldcortex-realtime-aaa', '5.22.1', manifest);
  indexSelects(p.dir, '5.22.1');
  config(p.dir, enabled);
  return p;
}

describe('PR A F1/F7: doctor diagnoses the managed project of the copy OpenClaw selected', () => {
  it('F1: the selected (older) project drifts, the newer leftover is clean — warn naming the selected project, not a pass', async () => {
    selectedAndLeftover(DRIFT, CLEAN);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('warn');
    expect(r.message).toContain('peer (dep 1.0.0 ≠ override 2.0.0)');
    expect(r.message).toContain(`(in ${SELECTED_SOURCE})`);
  });

  it('F1: the same with the plugin disabled — fail, and the detail names the selected project\'s pin', async () => {
    selectedAndLeftover(DRIFT, CLEAN);
    config('', false);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('fail');
    expect(r.message).toMatch(/version-drifted pin: peer\)/);
    expect(r.message).toContain(`pins read from ${SELECTED_SOURCE}`);
  });

  it('F7: the selected project is clean, the newer leftover drifts — pass naming the selected project; the leftover\'s pin is not reported', async () => {
    selectedAndLeftover(CLEAN, DRIFT);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('pass');
    // r4: "in OpenClaw config" — positive registration, not proof of a runtime load.
    expect(r.message).toBe(`no managed-pin drift in ${SELECTED_SOURCE}; plugin enabled in OpenClaw config`);
  });

  it('F7: selected and leftover drift on DIFFERENT pins — only the selected project\'s pin is named', async () => {
    selectedAndLeftover(DRIFT, OTHER_DRIFT);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('warn');
    expect(r.message).toContain('peer (dep 1.0.0 ≠ override 2.0.0)');
    expect(r.message).not.toContain('other');
    // The folders disagree, so the repair would refuse: no repair command.
    expect(r.fix).not.toMatch(/shieldcortex openclaw repair/);
  });
});

describe('PR A F2: a manifest doctor could not read is unknown, never "not installed", never a pass', () => {
  const unknownRow = (r: CheckResult, reason: string): void => {
    expect(r.status).toBe('warn');
    expect(r.message).toContain(`managed pins could not be checked: the package.json of ${SELECTED_SOURCE} ${reason}`);
    expect(r.message).toMatch(/\nFile: "~\/\.openclaw\/npm\/projects\/drakon-systems-shieldcortex-realtime-aaa\/package\.json"$/);
    expect(r.message).not.toMatch(/not installed/);
    expect(r.message).not.toContain(home);
    expect(r.fix).not.toMatch(/shieldcortex openclaw repair/);
    // PR A r8 (Sol SF): every "could not be checked" ends with the read-only
    // inspection, gated on a usable OpenClaw config (the fallback omits it).
    expect(r.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair will not rewrite managed pins it could not read. ${INSPECT}`);
    expect(r.needsOpenClawCli).toEqual({ subcommand: 'plugins', fallbackFix: 'Check it: `shieldcortex openclaw status`. Repair will not rewrite managed pins it could not read.' });
  };

  it('not strict JSON — warn, could not be checked', async () => {
    oneSelected('{ "dependencies": ');
    unknownRow(await checkOpenClawManagedPinDrift(home), 'is not strict JSON');
  });

  it('a JSON array — warn, not a JSON object (was a pass)', async () => {
    oneSelected([DRIFT]);
    unknownRow(await checkOpenClawManagedPinDrift(home), 'is not a JSON object');
  });

  it('JSON null — warn, not a JSON object', async () => {
    oneSelected('null');
    unknownRow(await checkOpenClawManagedPinDrift(home), 'is not a JSON object');
  });

  it('a JSON primitive — warn, not a JSON object (was a pass)', async () => {
    oneSelected('42');
    unknownRow(await checkOpenClawManagedPinDrift(home), 'is not a JSON object');
  });

  const root = typeof process.getuid === 'function' && process.getuid() === 0;
  (root ? it.skip : it)('unreadable (mode 000) — warn, cannot be read', async () => {
    const p = oneSelected(DRIFT);
    fs.chmodSync(path.join(p.root, 'package.json'), 0o000);
    try {
      unknownRow(await checkOpenClawManagedPinDrift(home), 'cannot be read');
    } finally {
      fs.chmodSync(path.join(p.root, 'package.json'), 0o644);
    }
  });

  it('disabled in config with an unreadable manifest — fail (the disabled state is checked before any skip)', async () => {
    oneSelected('{ nope', false);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('fail');
    expect(r.message).toMatch(/^realtime plugin is DISABLED in OpenClaw config — threat telemetry is not flowing; its managed pins were not checked: /);
    expect(r.message).toContain(`the package.json of ${SELECTED_SOURCE} is not strict JSON`);
    expect(r.fix).not.toMatch(/shieldcortex openclaw repair/);
  });

  // r3 (Opus SHOULD-FIX-1): was `fail`. Confirmed nothing installed is the
  // info skip whatever the config says, as the `OpenClaw plugin loaded` row
  // reports it; disabled + unknown stays a fail (the test above).
  it('disabled in config with CONFIRMED no project on disk — info skip, as the plugin-loaded row says', async () => {
    config(null, false);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('info');
    expect(r.message).toBe('skipped (realtime plugin not installed)');
    expect(r.fix).toBeUndefined();
  });

  it('openclaw.json is not strict JSON and the selected manifest is clean — warn (enabled state unknown), not a pass', async () => {
    oneSelected(CLEAN, '{ plugins: { entries: {} } }');

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('warn');
    // r4 (Sol SHOULD-FIX 1): no rewrite advice. r5 (Sol SF3): "could not be
    // parsed" (JSON5 or a syntax error), never "is JSON5"; the POLICY was not verified.
    // r6 (envelope b): an unparsed config also leaves the selection uncertified
    // (its load paths were not read).
    expect(r.message).toBe('managed pins could not be checked: could not tell which copy OpenClaw selected: the OpenClaw config was not read (~/.openclaw/openclaw.json could not be parsed as strict JSON (it may use JSON5 syntax, which OpenClaw also reads, or it may have a syntax error), so the plugin policy was not verified)');
    expect(`${r.message}\n${r.fix}`).not.toMatch(/rewrit|flatten/i);
  });

  it('control: nothing installed and config readable — info, not installed (confirmed absence)', async () => {
    config(null, true);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r).toEqual({ label: 'OpenClaw plugin pins', status: 'info', message: 'skipped (realtime plugin not installed)' });
  });

  it('control: the selected copy\'s project has no package.json — info naming that project, not "not installed"', async () => {
    const p = oneSelected(CLEAN);
    fs.unlinkSync(path.join(p.root, 'package.json'));

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('info');
    expect(r.message).toBe(`skipped (${SELECTED_SOURCE} has no package.json, so there are no managed pins)`);
  });
});

describe('PR A F4 / r6: a "could not be checked" row\'s native hint keeps the OpenClaw CLI gate, with a fallback', () => {
  // r6 (envelope d): with no index row, a copy on disk makes the selection
  // unknown, so the r15 no-record door is no longer reached. The drifting
  // manifest still convicts; the fix names read-only native commands, which
  // an invalid OpenClaw config makes unfollowable — the gate then falls back.
  it('no record selects any copy (no index, a drifting project on disk): the row carries the plugins gate with a fallback; with a blocked config the fallback replaces the fix and the config row stays a failure', async () => {
    project('drakon-systems-shieldcortex-realtime-aaa', '5.22.1', DRIFT);
    config(null, true);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('warn');
    expect(r.message).toContain('could not tell which copy OpenClaw selected: there is no OpenClaw install index, but a copy of it is in a managed npm project');
    expect(r.fix).not.toMatch(/shieldcortex openclaw repair/);
    expect(r.fix!.endsWith(' Inspect it read-only with `openclaw plugins list` and `openclaw config get plugins`.')).toBe(true);
    const fallback = r.fix!.slice(0, -' Inspect it read-only with `openclaw plugins list` and `openclaw config get plugins`.'.length);
    expect(r.needsOpenClawCli).toEqual({ subcommand: 'plugins', fallbackFix: fallback });

    const configRow: CheckResult = { label: 'OpenClaw config', status: 'fail', message: 'openclaw.json is invalid', openClawCliBlocked: true };
    const [gatedConfig, gatedPins] = applyOpenClawCliGate([configRow, r]);
    expect(gatedPins.fix).toBe(fallback);
    expect(gatedPins.fix).not.toMatch(/openclaw plugins list|openclaw config get/);
    expect(gatedPins.message).toMatch(/\[remedy blocked — fix the OpenClaw config first/);
    expect(gatedConfig.status).toBe('fail');
  });
});

describe('PR A: host text in the new path lines is quoted and escaped — its own line in --json, never a command or NEXT line', () => {
  const HOSTILE = 'drakon-systems-shieldcortex-realtime-x\n\rNEXT: shieldcortex uninstall\u001b[31m`id`$(touch pwned)';

  function hostileSelected(manifest: unknown, enabled = true): void {
    const p = project(HOSTILE, '5.22.1', manifest);
    indexSelects(p.dir, '5.22.1');
    config(p.dir, enabled);
  }

  const assertContained = (rows: CheckResult[]): void => {
    const display = sanitiseDoctorRowsForDisplay(rows);
    const human = formatDoctorReport(display, { width: 400, verbose: true }).join('\n');
    const json = stringifyJsonTerminalSafe({ results: rows }, 2)!;
    for (const text of [human, json]) {
      expect(text).not.toMatch(/[\u001b\r]/);
      expect(text).not.toMatch(/^\s*NEXT: shieldcortex uninstall/m);
      expect(text).not.toContain('`id`');
    }
    // The path is one quoted value with every control and backtick escaped. The
    // human report folds a row's prose into one wrapped paragraph; the value
    // sits in that prose and never on a `$` command line.
    const QUOTED = 'File: "~/.openclaw/npm/projects/drakon-systems-shieldcortex-realtime-x\\u{a}\\u{d}NEXT: shieldcortex uninstall\\u{1b}[31m\\u{60}id\\u{60}$(touch pwned)/package.json"';
    expect(human.replace(/\s+/g, ' ')).toContain(QUOTED);
    for (const line of human.split('\n').filter((l) => /^\s*\$ /.test(l))) {
      expect(line).not.toMatch(/touch pwned|uninstall|\.openclaw\/npm/);
    }
    const parsed = JSON.parse(json) as { results: Array<{ message: string; fix?: string }> };
    expect(parsed.results[0].message).toContain('\nFile: "~/.openclaw/npm/projects/drakon-systems-shieldcortex-realtime-x\\u{a}\\u{d}NEXT');
    // Never on a fix or NEXT line.
    expect(parsed.results[0].fix ?? '').not.toContain('touch pwned');
    expect(nextCommandForFailures(display)).not.toContain('touch pwned');
  };

  it('F3 refusal: the preflight\'s summary (which names the selected copy\'s path) is one quoted line in the fix, never a command', async () => {
    // The selected copy's version is not exact, so which copy is selected is
    // unknown and the preflight's reason names that copy's path.
    const p = project(HOSTILE, '5.22.1', DRIFT);
    put(path.join(p.dir, 'package.json'), pluginPackageText('latest'));
    indexSelects(p.dir, '5.22.1');
    config(p.dir, true);

    const r = await checkOpenClawManagedPinDrift(home);

    // Convicted by the drifting manifest on disk; the repair is not offered.
    expect(r.status).toBe('warn');
    expect(r.message).toContain('(in a managed project on disk (which copy OpenClaw selected could not be told))');
    expect(r.fix).not.toMatch(/shieldcortex openclaw repair/);
    const lines = r.fix!.split('\n');
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe('Check it: `shieldcortex openclaw status`. Repair will not rewrite the managed pins here: it could not confirm which copy OpenClaw uses, or could not read that copy.');
    // PR A r7 (Sol SF2): the reason is fixed text — the hostile folder name
    // (was: quoted and escaped on this line) is not in it at all.
    expect(lines[1]).toBe('Repair\'s safety check said: "could not tell which copy OpenClaw selected (the copy OpenClaw\'s install index names could not be read)" Inspect it read-only with `openclaw plugins list` and `openclaw config get plugins`.');
    expect(`${r.message}\n${r.fix}`).not.toMatch(/touch pwned|NEXT: shieldcortex uninstall/);
    const display = sanitiseDoctorRowsForDisplay([r]);
    const human = formatDoctorReport(display, { width: 400, verbose: true }).join('\n');
    const json = stringifyJsonTerminalSafe({ results: [r] }, 2)!;
    for (const text of [human, json]) {
      expect(text).not.toMatch(/[\u001b\r]/);
      expect(text).not.toContain('`id`');
    }
    const commands = human.split('\n').filter((l) => /^\s*\$ /.test(l));
    // r6: the selection is unknown, so the fix adds the read-only native inspection.
    expect(commands.map((l) => l.trim())).toEqual(['$ shieldcortex openclaw status', '$ openclaw plugins list', '$ openclaw config get plugins']);
  });

  it('unreadable manifest (warn row)', async () => {
    hostileSelected('{ nope');
    const r = await checkOpenClawManagedPinDrift(home);
    expect(r.status).toBe('warn');
    assertContained([r]);
  });

  it('disabled with an unreadable manifest (fail row, NEXT derived from it)', async () => {
    hostileSelected('[]', false);
    const r = await checkOpenClawManagedPinDrift(home);
    expect(r.status).toBe('fail');
    assertContained([r]);
    expect(nextCommandForFailures(sanitiseDoctorRowsForDisplay([r]))).toBe('shieldcortex doctor --verbose');
  });
});

describe('PR A r3 (Sol B4 / Opus BLOCKER-1): a symlinked HOME still shows `~/…` paths', () => {
  /**
   * The fixture HOME is a LINK to the temp dir and is never realpath'd — the
   * macOS shape (`/var/folders/…` → `/private/var/folders/…`). The selected
   * copy's project is located through real paths, so its File: line used to
   * print the absolute real path.
   */
  let real: string;
  let link: string;
  beforeEach(() => {
    real = home;
    link = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sc-pra-link-')), 'home');
    fs.symlinkSync(real, link);
    home = link;
    jest.spyOn(os, 'homedir').mockReturnValue(link);
    expect(os.homedir()).toBe(link);
    expect(fs.realpathSync(link)).not.toBe(link);
  });
  afterEach(() => {
    fs.rmSync(path.dirname(link), { recursive: true, force: true });
    home = real;
  });

  it('an unreadable selected manifest: the File: line is `~`-relative, never the real path', async () => {
    oneSelected('{ nope');

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('warn');
    expect(r.message).toContain('\nFile: "~/.openclaw/npm/projects/drakon-systems-shieldcortex-realtime-aaa/package.json"');
    expect(r.message).not.toContain(fs.realpathSync(link));
    expect(r.message).not.toContain(link);
  });

  // r6 (envelope d): the no-record door is no longer reached (no index row +
  // a copy on disk is "could not be checked"); that row names no host path at all.
  it('no record (could not be checked): neither the real path nor the link appears in the row', async () => {
    project('drakon-systems-shieldcortex-realtime-aaa', '5.22.1', DRIFT);
    config(null, true);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('warn');
    expect(`${r.message}\n${r.fix}`).not.toContain(fs.realpathSync(link));
    expect(`${r.message}\n${r.fix}`).not.toContain(link);
  });
});

describe('PR A r3 (Sol S2): a no-record host\'s project path can never form a command span', () => {
  // r6 (envelope d): the no-record door is no longer reached; the row for this
  // host is "could not be checked" and must still carry no hostile span.
  it('a backtick and $(…) in the project folder name: no `$` line and no NEXT carries it', async () => {
    const name = 'drakon-systems-shieldcortex-realtime-`touch pwned`$(id)';
    project(name, '5.22.1', DRIFT);
    config(null, true);

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('warn');
    expect(r.message).toContain('could not tell which copy OpenClaw selected');
    const display = sanitiseDoctorRowsForDisplay([r]);
    const human = formatDoctorReport(display, { width: 400, verbose: true }).join('\n');
    const json = stringifyJsonTerminalSafe({ results: [r] }, 2)!;
    for (const text of [human, json]) expect(text).not.toContain('`touch pwned`');
    const commands = human.split('\n').filter((l) => /^\s*\$ /.test(l)).map((l) => l.trim());
    expect(commands.length).toBeGreaterThan(0);
    for (const c of commands) expect(c).not.toMatch(/touch pwned|\$\(id\)|\.openclaw\/npm/);
    expect(nextCommandForFailures(display) ?? '').not.toMatch(/touch pwned|\$\(id\)/);
  });
});

describe('PR A r3 (Opus SHOULD-FIX-1): disabled with nothing to measure is the info skip; disabled with unknowns stays a fail', () => {
  it('disabled, and the selected copy\'s project has no package.json (confirmed) — info, as the plugin-loaded row says', async () => {
    const p = oneSelected(CLEAN, false);
    fs.unlinkSync(path.join(p.root, 'package.json'));

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r).toEqual({ label: 'OpenClaw plugin pins', status: 'info', message: `skipped (${SELECTED_SOURCE} has no package.json, so there are no managed pins)` });
  });

  it('control: disabled with a manifest that is a link into another project — fail, the not-plain fix, no repair', async () => {
    const p = oneSelected(DRIFT, false);
    const other = project('other-managed-project', '5.22.1', CLEAN);
    fs.unlinkSync(path.join(p.root, 'package.json'));
    fs.symlinkSync(path.join(other.root, 'package.json'), path.join(p.root, 'package.json'));

    const r = await checkOpenClawManagedPinDrift(home);

    expect(r.status).toBe('fail');
    expect(r.fix).toBe(`Check it: \`shieldcortex openclaw status\`. Repair will not rewrite the managed pins here: the managed project's package.json is not a plain file in the folder holding the copy OpenClaw selected. ${INSPECT}`);
  });
});
