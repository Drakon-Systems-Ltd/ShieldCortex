/**
 * PR A r5, item 0 (TARS's binding decision; Opus BLOCKER-2): the strict
 * selection rules of PR A belong to the managed-pin check ONLY. Round 4 put
 * them into the SHARED selection reader, which regressed `update`, setup
 * install, the metadata reconcile and the duplicate repair on healthy hosts.
 *
 * These tests drive those four callers end to end on four host shapes and pin
 * main's (4614e4cb) results: they pass on 4614e4cb and on this branch, and
 * fail on 41adc47b (round 4).
 *  - `plugins: { "$include": … }` (healthy, the include target exists);
 *  - a root `$include`;
 *  - `plugins.entries.<another plugin>.config.$include`;
 *  - a stale, unreadable `plugins/installs.json` beside a healthy SQLite index.
 *
 * Nothing real is launched: `child_process` is the shared tripwire (asserted
 * unused), every OpenClaw child is an injected recording fake, HOME,
 * OPENCLAW_HOME and os.homedir() are a temp dir (asserted).
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import Database from 'better-sqlite3';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { expectNoLaunch, installLaunchTripwire, isolateHostEnv } from '../../__tests__/support/openclaw-host-isolation.js';

const tripwire = installLaunchTripwire();

const {
  installOpenClawHook,
  repairOpenClawPlugin,
  __setRealtimePublishCheckForTest,
  __setNativePluginInstallForTest,
  __setNativeSpawnForTest,
  __clearLastNativePluginInstallRefusalForTest,
} = await import('../openclaw.js');
const { stepOpenClawPlugin } = await import('../../cli/update.js');
const { reconcileOpenClawPluginState } = await import('../openclaw-reconcile.js');

const ID = 'shieldcortex-realtime';
const PKG = '@drakon-systems/shieldcortex-realtime';
const SELF = (): string => JSON.parse(
  fs.readFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), '..', '..', '..', 'package.json'), 'utf-8'),
).version;
const OLD = '5.0.0';
const ENABLED = { allow: [ID], entries: { [ID]: { enabled: true } } };

type Shape =
  | 'plugins-include' | 'root-include' | 'other-entry-include' | 'stale-installs-json'
  | 'load-paths' | 'override-env' | 'sidecar-path-no-index-row';
const SHAPES: Shape[] = [
  'plugins-include', 'root-include', 'other-entry-include', 'stale-installs-json',
  // PR A r6: the managed-pin envelope's refusals (any load path, a moved
  // scope, no index row) must not reach these callers either.
  'load-paths', 'override-env', 'sidecar-path-no-index-row',
];

let home: string;
let pluginSource: string;
let restoreEnv: () => void;
let prevExit: typeof process.exitCode;
let out: string[];

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-pra-shared-'));
  pluginSource = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-pra-shared-src-'));
  restoreEnv = isolateHostEnv(home);
  process.env.OPENCLAW_HOME = home;
  process.env.DOCKER = 'false';
  process.env.SHIELDCORTEX_PLUGIN_SOURCE = pluginSource;
  for (const file of ['index.js', 'interceptor.js', 'intercept-ingest.js', 'openclaw.plugin.json']) {
    fs.writeFileSync(path.join(pluginSource, file), file.endsWith('.json')
      ? JSON.stringify({ id: ID, name: ID, version: '0.0.0-test' }) : `// test stub ${file}\n`);
  }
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
  __clearLastNativePluginInstallRefusalForTest();
  __setNativePluginInstallForTest(null);
});

afterEach(() => {
  try {
    expectNoLaunch(tripwire);
  } finally {
    __setRealtimePublishCheckForTest(null);
    __setNativePluginInstallForTest(null);
    __setNativeSpawnForTest(null);
    __clearLastNativePluginInstallRefusalForTest();
    jest.restoreAllMocks();
    process.exitCode = prevExit;
    restoreEnv();
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(pluginSource, { recursive: true, force: true });
  }
});

const oc = (...rel: string[]): string => path.join(home, '.openclaw', ...rel);
const put = (file: string, text: string): void => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};
const projectDir = (): string => oc('npm', 'projects', 'drakon-systems-shieldcortex-realtime-aaa', 'node_modules', '@drakon-systems', ID);

/** OpenClaw's SQLite install index naming the managed project's copy at `version`. */
function writeIndex(version: string): void {
  const db = new Database(oc('state', 'openclaw.sqlite'));
  try {
    db.prepare('CREATE TABLE IF NOT EXISTS config_machine_state (state_key TEXT PRIMARY KEY, value_json TEXT, updated_at_ms INTEGER)').run();
    db.prepare('INSERT OR REPLACE INTO config_machine_state VALUES (?, ?, 1)').run('plugins.installedIndex', JSON.stringify({
      revision: 1,
      index: {
        generatedAtMs: 1,
        installRecords: { [ID]: { source: 'npm', version, installPath: projectDir() } },
        plugins: [{ pluginId: ID, enabled: true, rootDir: projectDir() }],
      },
    }));
  } finally {
    db.close();
  }
}

/** The managed npm copy at `version`, and the index naming it — what an install leaves. */
function land(version: string): void {
  const dir = projectDir();
  put(path.join(dir, 'package.json'), JSON.stringify({ name: PKG, version, main: './dist/index.js' }));
  put(path.join(dir, 'openclaw.plugin.json'), JSON.stringify({ id: ID, version }));
  put(path.join(dir, 'dist', 'index.js'), '');
  put(path.join(path.dirname(path.dirname(path.dirname(dir))), 'package.json'), JSON.stringify({ name: 'project', dependencies: { [PKG]: version } }));
  fs.mkdirSync(oc('state'), { recursive: true });
  writeIndex(version);
}

/** A host of `shape` with the copy at `version` (a fresh `.openclaw` each time). */
function host(shape: Shape, version: string): void {
  fs.rmSync(oc(), { recursive: true, force: true });
  land(version);
  switch (shape) {
    case 'plugins-include':
      put(oc('plugins.json'), JSON.stringify(ENABLED));
      put(oc('openclaw.json'), JSON.stringify({ plugins: { $include: './plugins.json' } }));
      break;
    case 'root-include':
      put(oc('base.json'), JSON.stringify({ agents: {} }));
      put(oc('openclaw.json'), JSON.stringify({ $include: './base.json', plugins: ENABLED }));
      break;
    case 'other-entry-include':
      put(oc('other.json'), JSON.stringify({ mode: 'x' }));
      put(oc('openclaw.json'), JSON.stringify({ plugins: { ...ENABLED, entries: { ...ENABLED.entries, other: { config: { $include: './other.json' } } } } }));
      break;
    case 'stale-installs-json':
      put(oc('openclaw.json'), JSON.stringify({ plugins: ENABLED }));
      // A stale, truncated sidecar from before the SQLite index.
      put(oc('plugins', 'installs.json'), `{"installRecords":{"${ID}":{"source":"npm","version":"4.0.0","installPath":`);
      break;
    case 'load-paths': {
      // A configured load path holding ANOTHER plugin.
      const other = path.join(home, 'plugins', 'other');
      put(path.join(other, 'openclaw.plugin.json'), JSON.stringify({ id: 'other' }));
      put(path.join(other, 'package.json'), JSON.stringify({ name: 'other-plugin', openclaw: { extensions: ['./index.js'] } }));
      put(path.join(other, 'index.js'), '');
      put(oc('openclaw.json'), JSON.stringify({ plugins: { ...ENABLED, load: { paths: [other] } } }));
      break;
    }
    case 'override-env':
      put(oc('openclaw.json'), JSON.stringify({ plugins: ENABLED }));
      process.env.OPENCLAW_PROFILE = 'work';
      break;
    case 'sidecar-path-no-index-row': {
      put(oc('openclaw.json'), JSON.stringify({ plugins: ENABLED }));
      // A readable index without a realtime row; the retired sidecar holds a
      // `source: path` record naming the managed project's copy.
      const db = new Database(oc('state', 'openclaw.sqlite'));
      try {
        db.prepare('UPDATE config_machine_state SET value_json = ?').run(JSON.stringify({
          revision: 1,
          index: { generatedAtMs: 1, installRecords: { other: { source: 'npm', version: '1.0.0', installPath: path.join(home, 'other') } }, plugins: [{ pluginId: 'other', enabled: true, rootDir: path.join(home, 'other') }] },
        }));
      } finally {
        db.close();
      }
      put(oc('plugins', 'installs.json'), JSON.stringify({ installRecords: { [ID]: { source: 'path', sourcePath: projectDir(), installPath: projectDir() } } }));
      break;
    }
  }
}

const installArgs = (): string[] => ['plugins', 'install', '--force', `npm:${PKG}@${SELF()}`];
/** main's refusal on a host whose retired sidecar cannot be read (linked state unknown). */
// main's shared reader reads the retired sidecar when the index has no row
// for the plugin, so a `source: path` record there makes every shared caller
// treat the plugin as a linked install. The managed-pin check never does.
const LINKED_AT = (version: string): string =>
  `the plugin is a linked install (v${version}) at ${projectDir()}`;
const LINK_UNKNOWN = /^left alone — could not tell whether the plugin is a linked install \(\S*\/\.openclaw\/plugins\/installs\.json is not strict JSON\)$/;
const healthy = (shape: Shape): boolean => shape !== 'stale-installs-json' && shape !== 'sidecar-path-no-index-row';

describe.each(SHAPES)('PR A r5 item 0 — %s: main\'s results for every caller outside the managed-pin check', (shape) => {
  it('update: the plugin step installs the pin and reports the transition (stale sidecar: main\'s linked-unknown refusal)', async () => {
    host(shape, OLD);
    const calls: string[][] = [];
    const result = await stepOpenClawPlugin(home, {
      run: (async (cmd: string, args: string[]) => {
        calls.push([cmd, ...args]);
        if (args[0] === 'plugins' && args[1] === 'install') land(SELF());
        return { stdout: '', stderr: '' };
      }) as never,
      rm: (() => { throw new Error('nothing is deleted on these hosts'); }) as never,
      readCliVersion: () => SELF(),
      confirmPublished: async () => ({ published: true }) as never,
      bootEnvSystemctl: null,
    });

    if (healthy(shape)) {
      expect(result).toMatchObject({ status: 'ok', summary: `${OLD} → ${SELF()}` });
      expect(calls).toEqual([['openclaw', ...installArgs()]]);
    } else if (shape === 'sidecar-path-no-index-row') {
      expect(result).toMatchObject({ status: 'warn', unfinished: true, summary: `left alone — ${LINKED_AT(OLD)}` });
      expect(calls).toEqual([]);
    } else {
      expect(result).toMatchObject({ status: 'warn', unfinished: true });
      expect((result as { summary: string }).summary).toMatch(LINK_UNKNOWN);
      expect(calls).toEqual([]);
    }
  });

  it('setup install: the native package install runs and is verified (stale sidecar: main\'s linked-unknown refusal)', async () => {
    host(shape, OLD);
    const calls: string[][] = [];
    __setNativeSpawnForTest((_cmd, args) => {
      calls.push([...args]);
      if (args[0] === 'plugins' && args[1] === 'install') land(SELF());
      return { status: 0, stdout: '', stderr: '' };
    });

    await installOpenClawHook({ noHooks: true, restartGateway: false });

    const said = out.filter((l) => /real-time plugin/i.test(l));
    if (healthy(shape)) {
      expect(calls.filter((a) => a[1] === 'install')).toEqual([installArgs()]);
      expect(said).toContain(`Installed real-time plugin v${SELF()} via OpenClaw package install.`);
    } else if (shape === 'sidecar-path-no-index-row') {
      expect(calls.filter((a) => a[1] === 'install')).toEqual([]);
      expect(said.map((l) => l.trim())).toEqual([`Real-time plugin not installed: ${LINKED_AT(OLD)}.`]);
      expect(process.exitCode).toBe(1);
    } else {
      expect(calls.filter((a) => a[1] === 'install')).toEqual([]);
      expect(said.map((l) => l.trim())).toEqual([
        expect.stringMatching(/^Real-time plugin not installed: could not tell whether the plugin is a linked install \(\S*\/\.openclaw\/plugins\/installs\.json is not strict JSON\)\.$/),
      ]);
      expect(process.exitCode).toBe(1);
    }
    // The only real launches tried are `isOpenClawInstalled`'s lookups, which
    // the tripwire refused (the injected spawn ran the install).
    const tried = Object.values(tripwire.launchers).flatMap((fn) => fn.mock.calls.map((c) => String(c[0])));
    expect(tried.filter((c) => c !== 'which openclaw' && c !== 'npm config get prefix')).toEqual([]);
    tripwire.reset();
  });

  it('metadata reconcile: the pinned reinstall runs and lands (stale sidecar: main\'s linked-unknown refusal)', async () => {
    host(shape, OLD);
    const calls: string[][] = [];
    const res = await reconcileOpenClawPluginState({
      home,
      expectedVersion: SELF(),
      apply: true,
      runCommand: (argv: string[]) => {
        calls.push(argv);
        if (argv[0] === 'plugins' && argv[1] === 'install') land(SELF());
        return { status: 0, output: '' };
      },
      reloadGateway: async () => ({ restarted: true }),
      waitForGateway: async () => ({ ready: true, waitedMs: 1 }),
      selfCheck: async () => ({
        ok: true, rosterProof: true, rosterState: 'loaded', canaryProof: true, versionProof: true, reasons: ['ok'],
        index: null, liveRoster: [ID], canary: { ran: true, denied: true, auditEntryFound: true },
      }) as never,
    } as never);
    const steps = (res as unknown as { stepResults: Array<{ kind: string; ok: boolean; detail: string }> }).stepResults;

    if (shape === 'plugins-include') {
      // main's reconcile reads the literal config, finds no entry, and
      // restores the registration; it never reaches the selection reader.
      expect(res.verdict.state).toBe('installed-not-enabled');
      expect(calls).toEqual([]);
      expect(steps[0]).toMatchObject({ kind: 'restore-registration', ok: true });
    } else if (healthy(shape)) {
      expect(res.verdict.state).toBe('version-regressed');
      expect(calls).toEqual([installArgs()]);
      expect(steps[0]).toEqual({ kind: 'openclaw-install-pinned', ok: true, detail: '' });
    } else if (shape === 'sidecar-path-no-index-row') {
      // main refuses the pinned reinstall (twice: before and after its
      // gateway reload) and never launches it.
      expect(res.verdict.state).toBe('load-unproven');
      expect(calls).toEqual([]);
      const refusal = { kind: 'openclaw-install-pinned', ok: false, detail: `left alone — ${LINKED_AT(OLD)}; to replace it with v${SELF()}: \`openclaw ${installArgs().join(' ')}\`` };
      expect(steps.map((st) => st.kind)).toEqual(['openclaw-install-pinned', 'gateway-reload', 'self-check', 'openclaw-install-pinned', 'gateway-reload', 'self-check']);
      expect(steps[0]).toEqual(refusal);
      expect(steps[3]).toEqual(refusal);
    } else {
      expect(res.verdict.state).toBe('version-regressed');
      expect(calls).toEqual([]);
      expect(steps[0]).toMatchObject({ kind: 'openclaw-install-pinned', ok: false });
      expect(steps[0].detail).toMatch(/^left alone — could not tell whether the plugin is a linked install \(\S*\/\.openclaw\/plugins\/installs\.json is not strict JSON\); to replace it with v/);
    }
  });

  it('duplicate repair: the extensions/ leftover is removed and the repair completes (stale sidecar: main\'s refusal, nothing removed)', async () => {
    host(shape, SELF());
    const dup = oc('extensions', `${ID}-old`);
    put(path.join(dup, 'openclaw.plugin.json'), JSON.stringify({ id: ID, version: OLD }));
    put(path.join(dup, 'package.json'), JSON.stringify({ name: PKG, version: OLD }));
    __setRealtimePublishCheckForTest(() => ({ ok: true }));

    await repairOpenClawPlugin();

    // The duplicate section only: the managed-pin phase before it is the
    // strict check this PR changes (its own suites pin it).
    const from = out.findIndex((l) => /^Found \d+ duplicate install/.test(l));
    const section = out.slice(from);
    if (healthy(shape)) {
      expect(section).toEqual([
        'Found 1 duplicate install(s):',
        `  - ~/.openclaw/extensions/${ID}-old`,
        '',
        `All duplicates are in ~/.openclaw/extensions/ (no sticky state); OpenClaw uses ~/.openclaw/npm/projects/drakon-systems-shieldcortex-realtime-aaa/node_modules/@drakon-systems/${ID} (v${SELF()}). Removing:`,
        `  ✓ removed ~/.openclaw/extensions/${ID}-old`,
        '',
        'Repair complete. Restart the OpenClaw gateway to apply.',
      ]);
      expect(fs.existsSync(dup)).toBe(false);
    } else if (shape === 'sidecar-path-no-index-row') {
      expect(section.slice(0, 3)).toEqual(['Found 1 duplicate install(s):', `  - ~/.openclaw/extensions/${ID}-old`, '']);
      expect(section[3]).toBe(`Not repairing: ${LINKED_AT(SELF())}. Nothing was changed.`);
      expect(fs.existsSync(dup)).toBe(true);
    } else {
      expect(section.slice(0, 3)).toEqual(['Found 1 duplicate install(s):', `  - ~/.openclaw/extensions/${ID}-old`, '']);
      expect(section[3]).toMatch(/^Not repairing: could not tell whether the plugin is a linked install \(\S*\/\.openclaw\/plugins\/installs\.json is not strict JSON\)\. Nothing was changed\.$/);
      expect(fs.existsSync(dup)).toBe(true);
    }
  });
});
