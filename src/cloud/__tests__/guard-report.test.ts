/**
 * The guard report on the Cloud check-in: what each agent's guard is said to
 * be, and that nothing else is ever in the request.
 *
 * Read through doctor's real readers over a temp home: a signed config.json,
 * Claude Code settings, OpenClaw and Hermes files, and self-reports laid out as
 * the runtimes write them. Only fetch, the home and the process table are fake.
 * Nothing outside the temp directory is written, and nothing is sent. The
 * check-in tests start the built report process: run `npm run build:ts` first.
 */
import * as childProcess from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { pathToFileURL } from 'url';
import { afterEach, beforeAll, beforeEach, describe, expect, it, jest } from '@jest/globals';
import type { GuardReport, GuardReportOptions } from '../guard-report.js';

type Obj = Record<string, unknown>;

const VERSION = '9.8.7';
const ENFORCE = { enabled: true, enforce: true };
const PACKAGED_HERMES = path.resolve('plugins', 'hermes', 'shieldcortex');
/** Planted in every file the readers open. None of it may reach a request. */
const SECRET = 'PLANTED-do-not-send';

/** Real child_process, with every start counted. */
const started: string[] = [];
const readers: string[] = [];
/**
 * Whether a folder can hold both `Work` and `work`. Mac and Windows disks usually
 * cannot: there the two names are one profile, and it does not share its name.
 */
const namesDifferByCase = (() => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-case-'));
  try {
    fs.writeFileSync(path.join(dir, 'a'), '');
    return !fs.existsSync(path.join(dir, 'A'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
})();

/** Runs in place of the report process when set. */
let standIn: string | null = null;
const { execFileSync, spawn, spawnSync } = childProcess;
const counted = {
  ...childProcess,
  execFileSync: ((...a: Parameters<typeof execFileSync>) => { started.push(String(a[0])); return execFileSync(...a); }) as typeof execFileSync,
  execSync: ((...a: Parameters<typeof childProcess.execSync>) => { started.push(a[0]); return childProcess.execSync(...a); }) as typeof childProcess.execSync,
  spawn: ((...a: Parameters<typeof spawn>) => {
    readers.push(path.basename(a[1][0]));
    return spawn(a[0], standIn ? [standIn] : a[1], a[2]);
  }) as typeof spawn,
  spawnSync: ((...a: Parameters<typeof spawnSync>) => { started.push(String(a[0])); return spawnSync(...a); }) as typeof spawnSync,
};
jest.unstable_mockModule('child_process', () => ({ ...counted, default: counted }));
jest.unstable_mockModule('node:child_process', () => ({ ...counted, default: counted }));
// Loaded after the mocks: it brings in the readers.
const { H, INSTANCE, LIVE, NOW, hermesHome, iso, otherInstance, processTable, reportBody, writeRaw, writeReport, PID, START } = await import('../../posture/__tests__/self-report-fixture.js');

let openclawBinaryOnDisk: typeof import('../../setup/host-table.js').openclawBinaryOnDisk;
let hookCommandResolves: typeof import('../../setup/hook-command-resolution.js').hookCommandResolves;
let guard: typeof import('../guard-report.js');
let config: typeof import('../config.js');
let sync: typeof import('../sync.js');
let PROTECTED_ROOT_ENV: string;

let tmp: string;
let home: string;
let configDir: string;
let saved: Record<string, string | undefined>;
const realFetch = globalThis.fetch;

beforeAll(async () => {
  ({ PROTECTED_ROOT_ENV } = await import('../../defence/iron-dome/protected-root.js'));
  ({ openclawBinaryOnDisk } = await import('../../setup/host-table.js'));
  ({ hookCommandResolves } = await import('../../setup/hook-command-resolution.js'));
  config = await import('../config.js');
  sync = await import('../sync.js');
  guard = await import('../guard-report.js');
});

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-guard-report-'));
  home = path.join(tmp, 'home');
  configDir = path.join(home, '.shieldcortex');
  fs.mkdirSync(configDir, { recursive: true });
  for (const d of [tmp, home, configDir]) fs.chmodSync(d, 0o700);
  fs.mkdirSync(path.join(tmp, 'root'));
  const env: Record<string, string | undefined> = {
    SHIELDCORTEX_CONFIG_DIR: configDir,
    [PROTECTED_ROOT_ENV]: path.join(tmp, 'root'),
    OPENCLAW_HOME: home,
    HERMES_HOME: undefined,
  };
  saved = Object.fromEntries(Object.keys(env).map((k) => [k, process.env[k]]));
  for (const [k, v] of Object.entries(env)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  jest.spyOn(os, 'homedir').mockReturnValue(home);
  globalThis.fetch = (() => { throw new Error('a test tried to reach the network'); }) as unknown as typeof fetch;
  config.clearCloudConfigCache();
});

afterEach(() => {
  jest.restoreAllMocks();
  globalThis.fetch = realFetch;
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  config.clearCloudConfigCache();
  fs.rmSync(tmp, { recursive: true, force: true });
});

// ── Fixtures ────────────────────────────────────────────────────────────────

const write = (file: string, body: unknown, mode = 0o600) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, typeof body === 'string' ? body : JSON.stringify(body), { mode });
};

/** A signed config.json, written by the real setter over the given guard block. */
function signedConfig(actionGuard: Obj, cloud: Obj = { cloudEnabled: true, cloudApiKey: 'sc_test_guard_report', cloudBaseUrl: 'https://example.invalid' }): void {
  write(path.join(configDir, 'config.json'), { actionGuard, note: SECRET });
  fs.rmSync(path.join(configDir, '.config-sig'), { force: true });
  config.clearCloudConfigCache();
  config.setCloudConfig(cloud);
  config.clearCloudConfigCache();
}

function claudeSettings(over: Obj = {}, hook: Obj = {}): void {
  const bin = path.join(home, 'bin', 'shieldcortex');
  write(bin, '#!/bin/sh\n', 0o700);
  write(path.join(home, '.claude', 'settings.json'), {
    env: { TOKEN: SECRET },
    hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: `${bin} hook pre-tool`, timeout: 30, ...hook }] }] },
    ...over,
  });
}

const perCall = (key = 'c0000', nowMs = NOW, over: Obj = {}) => reportBody({
  runtime: 'claude_code',
  instance: { key, pid: null, process_start: null, started_at: iso(nowMs - 3_600_000), liveness: 'per-call' },
  plugin: { id: 'shieldcortex-pre-tool-hook', version: VERSION, hash: H('b') },
  heartbeat_at: iso(nowMs - 60_000),
  ...over,
});

function claudeOn(): void {
  signedConfig(ENFORCE);
  claudeSettings();
  writeReport(configDir, perCall());
}

function openclawConfig(entry: Obj | null, extra: Obj = {}): void {
  write(path.join(home, '.local', 'bin', 'openclaw'), '#!/bin/sh\n', 0o700);
  write(path.join(home, '.openclaw', 'openclaw.json'), {
    channels: { telegram: { botToken: SECRET } },
    plugins: { allow: ['shieldcortex-realtime'], entries: entry ? { 'shieldcortex-realtime': entry } : {} },
    ...extra,
  });
}

function openclawPlugin(version = VERSION): void {
  const dir = path.join(home, '.openclaw', 'extensions', 'shieldcortex-realtime');
  write(path.join(dir, 'index.js'), '');
  write(path.join(dir, 'openclaw.plugin.json'), { id: 'shieldcortex-realtime', version });
}

const openclawReport = (over: Obj = {}) => reportBody({
  runtime: 'openclaw',
  plugin: { id: 'shieldcortex-realtime', version: VERSION, hash: H('b') },
  ...over,
});

function openclawOn(): void {
  signedConfig(ENFORCE);
  openclawConfig({ enabled: true, config: {} });
  openclawPlugin();
  writeReport(configDir, openclawReport());
}

function hermesPlugin(): void {
  hermesHome(home);
  const dest = path.join(home, '.hermes', 'plugins', 'shieldcortex');
  fs.cpSync(PACKAGED_HERMES, dest, { recursive: true, filter: (src) => !/tests|__pycache__|\.pytest_cache/.test(path.relative(PACKAGED_HERMES, src)) });
}

const hermesReport = (over: Obj = {}) => reportBody({
  plugin: { id: 'shieldcortex', version: '0.1.0', hash: guard.packagedHermesPluginHash() },
  ...over,
});

function hermesOn(): void {
  signedConfig(ENFORCE);
  hermesPlugin();
  writeReport(configDir, hermesReport());
}

function build(over: GuardReportOptions = {}): GuardReport | null {
  return guard.buildGuardReport({ packageVersion: VERSION, collect: { nowMs: NOW, deps: LIVE }, ...over });
}

const states = (r: GuardReport | null = build()) => Object.fromEntries((r?.agents ?? []).map((a) => [a.kind, a.guard]));

// ── Claude Code ─────────────────────────────────────────────────────────────

describe('Claude Code', () => {
  it('is on when the hook is connected, the signed posture is enforce and a current call says so', () => {
    claudeOn();
    expect(build()).toEqual({ guard_version: VERSION, agents: [{ kind: 'claude_code', guard: 'on' }] });
  });

  it.each<[string, Obj, string]>([
    ['off in the config', { enabled: false }, 'off'],
    ['watch-only', { enabled: true, enforce: false }, 'unknown'],
    // The hook reports "enforce" while the readiness gate still holds it in shadow.
    ['enforce-when-ready, whatever the hook reports', { ...ENFORCE, readinessGate: true }, 'unknown'],
  ])('%s', (_label, block, want) => {
    claudeOn();
    signedConfig(block);
    if (want === 'off') writeReport(configDir, perCall('c0000', NOW, { configured_posture: 'intentionally-off' }));
    expect(states()).toEqual({ claude_code: want });
  });

  it.each<[string, () => void, string]>([
    ['the hook was removed', () => claudeSettings({ hooks: {} }), 'off'],
    ['there is no settings file', () => fs.rmSync(path.join(home, '.claude', 'settings.json')), 'off'],
    ['hooks are switched off', () => claudeSettings({ disableAllHooks: true }), 'off'],
    ['the hooks switch holds a value Claude Code refuses', () => claudeSettings({ disableAllHooks: 'yes' }), 'unknown'],
    ['the hook would not run as the guard', () => claudeSettings({}, { async: true }), 'unknown'],
    ['the hook command does not resolve', () => fs.rmSync(path.join(home, 'bin', 'shieldcortex')), 'unknown'],
    ['the hook command is a bare name', () => claudeSettings({}, { command: 'shieldcortex hook pre-tool' }), 'unknown'],
    ['the settings are not JSON', () => write(path.join(home, '.claude', 'settings.json'), '{ nope'), 'unknown'],
    ['the settings leave the home', () => {
      write(path.join(tmp, 'elsewhere.json'), {});
      fs.rmSync(path.join(home, '.claude', 'settings.json'));
      fs.symlinkSync(path.join(tmp, 'elsewhere.json'), path.join(home, '.claude', 'settings.json'));
    }, 'unknown'],
  ])('when %s', (_label, change, want) => {
    claudeOn();
    change();
    if (want === 'off') fs.rmSync(path.join(configDir, 'posture'), { recursive: true });
    expect(states()).toEqual({ claude_code: want });
  });

  const SETTINGS_OFF: Array<[string, () => void]> = [
    ['the config turns the guard off', () => signedConfig({ enabled: false })],
    ['the hook was removed', () => claudeSettings({ hooks: {} })],
    ['there is no settings file', () => fs.rmSync(path.join(home, '.claude', 'settings.json'))],
    ['hooks are switched off', () => claudeSettings({ disableAllHooks: true })],
  ];

  it.each(SETTINGS_OFF)('is unknown, not off, when %s and a current call says it enforces', (_label, change) => {
    claudeOn();
    change();
    expect(states()).toEqual({ claude_code: 'unknown' });
  });

  it.each(SETTINGS_OFF)('is off when %s and the last call was over a day ago', (_label, change) => {
    claudeOn();
    change();
    writeReport(configDir, perCall('c0000', NOW - 25 * 3_600_000));
    expect(states()).toEqual({ claude_code: 'off' });
  });

  it('is unknown, not off, when the hook was removed and a report cannot be read', () => {
    claudeOn();
    claudeSettings({ hooks: {} });
    writeRaw(configDir, 'claude_code', 'default', 'c0000', 'not json');
    expect(states()).toEqual({ claude_code: 'unknown' });
  });

  it.each<[string, () => void]>([
    ['no current report', () => fs.rmSync(path.join(configDir, 'posture'), { recursive: true })],
    ['a report older than a day', () => writeReport(configDir, perCall('c0000', NOW - 25 * 3_600_000))],
    ['a degraded scanner', () => writeReport(configDir, perCall('c0000', NOW, { scanner: 'degraded' }))],
    ['another current session that only watched', () => writeReport(configDir, perCall('c1111', NOW - 5000, { configured_posture: 'advisory' }))],
    ['a report that cannot be read', () => writeRaw(configDir, 'claude_code', 'default', 'c0000', 'not json')],
    ['a hook older than the package', () => writeReport(configDir, perCall('c0000', NOW, { plugin: { id: 'x', version: '9.8.6', hash: H('b') } }))],
    ['a hook that does not give its version', () => writeReport(configDir, perCall('c0000', NOW, { plugin: { id: 'x', version: null, hash: H('b') } }))],
  ])('is unknown with %s', (_label, change) => {
    claudeOn();
    change();
    expect(states()).toEqual({ claude_code: 'unknown' });
  });

  it('is unknown, not off, when the hook runs through a wrapper doctor does not recognise', () => {
    claudeOn();
    claudeSettings({}, { command: `bash -lc "${path.join(home, 'bin', 'shieldcortex')} hook pre-tool"` });
    expect(states()).toEqual({ claude_code: 'unknown' });
  });

  it('is unknown with an old npx entry beside a good hook, and starts no process to look it up', () => {
    claudeOn();
    const good = `${path.join(home, 'bin', 'shieldcortex')} hook pre-tool`;
    const entry = (command: string) => ({ matcher: '*', hooks: [{ type: 'command', command, timeout: 30 }] });
    claudeSettings({ hooks: { PreToolUse: [entry(good), entry('npx shieldcortex hook pre-tool')] } });
    started.length = 0;
    expect(states()).toEqual({ claude_code: 'unknown' });
    expect(started).toEqual([]);
    // The counter does see the lookup when it is made.
    hookCommandResolves('npx shieldcortex hook pre-tool');
    expect(started).toEqual(['sh']);
  });

  it('judges the version by the newest call: an older ended session does not count', () => {
    claudeOn();
    writeReport(configDir, perCall('c1111', NOW - 3_600_000, { plugin: { id: 'x', version: '9.8.6', hash: H('b') } }));
    expect(states()).toEqual({ claude_code: 'on' });
  });

  it.each<[string, () => void]>([
    ['tampered', () => {
      const f = path.join(configDir, 'config.json');
      write(f, { ...(JSON.parse(fs.readFileSync(f, 'utf8')) as Obj), actionGuard: { ...ENFORCE, autoApprove: ['x'] } });
    }],
    ['tampered to off', () => {
      const f = path.join(configDir, 'config.json');
      write(f, { ...(JSON.parse(fs.readFileSync(f, 'utf8')) as Obj), actionGuard: { enabled: false } });
    }],
    ['unsigned', () => {
      write(path.join(configDir, 'config.json'), { actionGuard: ENFORCE });
      fs.rmSync(path.join(configDir, '.config-sig'), { force: true });
    }],
    ['not JSON', () => write(path.join(configDir, 'config.json'), '{ nope')],
    ['a directory', () => { fs.rmSync(path.join(configDir, 'config.json')); fs.mkdirSync(path.join(configDir, 'config.json')); }],
  ])('is unknown when config.json is %s', (_label, change) => {
    claudeOn();
    change();
    config.clearCloudConfigCache();
    expect(states()).toEqual({ claude_code: 'unknown' });
  });
});

// ── OpenClaw ────────────────────────────────────────────────────────────────

describe('OpenClaw', () => {
  it('is on when the plugin is enabled, enforcing, running and current', () => {
    openclawOn();
    expect(states()).toEqual({ openclaw: 'on' });
  });

  it('is unknown when its entry makes it watch-only', () => {
    openclawOn();
    openclawConfig({ enabled: true, config: { actionGuard: { enforce: false } } });
    expect(states()).toEqual({ openclaw: 'unknown' });
  });

  const OPENCLAW_OFF: Array<[string, () => void]> = [
    ['the plugin is disabled', () => openclawConfig({ enabled: false, config: {} })],
    ['its entry turns the guard off', () => openclawConfig({ enabled: true, config: { actionGuard: { enabled: false } } })],
    ['the signed config turns the guard off', () => signedConfig({ enabled: false })],
    ['there is no plugin entry', () => openclawConfig(null)],
  ];
  describe.each(OPENCLAW_OFF)('when %s', (_label, change) => {
    beforeEach(() => { openclawOn(); change(); });

    it('is unknown, not off, while the running gateway still reports enforcing', () => {
      expect(states()).toEqual({ openclaw: 'unknown' });
    });

    it('is unknown, not off, while a gateway of another profile reports enforcing', () => {
      writeReport(configDir, openclawReport({ profile: 'work', instance: otherInstance(5555, '200') }));
      expect(states(build({ collect: { nowMs: NOW, deps: processTable({ 5555: '200' }) } }))).toEqual({ openclaw: 'unknown' });
    });

    it('is off when the running gateway says so too', () => {
      writeReport(configDir, openclawReport({ configured_posture: 'intentionally-off' }));
      expect(states()).toEqual({ openclaw: 'off' });
    });

    it('is off when no gateway is running', () => {
      expect(states(build({ collect: { nowMs: NOW, deps: processTable({}) } }))).toEqual({ openclaw: 'off' });
    });
  });

  it('is off when OpenClaw is here and no plugin is connected', () => {
    signedConfig(ENFORCE);
    openclawConfig(null);
    expect(states()).toEqual({ openclaw: 'off' });
  });

  it('is unknown, not off, when that gateway cannot be checked from here', () => {
    openclawOn();
    openclawConfig(null);
    expect(states(build({ collect: { nowMs: NOW, deps: { ...LIVE, processStart: () => undefined } } }))).toEqual({ openclaw: 'unknown' });
  });

  it.each<[string, () => void, string]>([
    ['the running process says the gate is not loaded and the settings say enforce', () => writeReport(configDir, openclawReport({ loaded: false })), 'unknown'],
    ['the running process says the guard is off and the settings say enforce', () => writeReport(configDir, openclawReport({ configured_posture: 'intentionally-off' })), 'unknown'],
    ['the running process only watches', () => writeReport(configDir, openclawReport({ configured_posture: 'advisory' })), 'unknown'],
    ['the gateway still runs the plugin before the one on disk', () => writeReport(configDir, openclawReport({ plugin: { id: 'x', version: '9.8.6', hash: H('b') } })), 'unknown'],
    ['running and on-disk plugins are both behind the package', () => {
      openclawPlugin('9.8.6');
      writeReport(configDir, openclawReport({ plugin: { id: 'x', version: '9.8.6', hash: H('b') } }));
    }, 'unknown'],
    ['no gateway reports', () => fs.rmSync(path.join(configDir, 'posture'), { recursive: true }), 'unknown'],
    ['the config is not JSON', () => write(path.join(home, '.openclaw', 'openclaw.json'), '{ nope'), 'unknown'],
    ['the config is spread over other files', () => openclawConfig({ enabled: true, config: {} }, { $include: './more.json' }), 'unknown'],
    ['another running gateway only watches', () => writeReport(configDir, openclawReport({ instance: otherInstance(5555, '200'), configured_posture: 'advisory' })), 'unknown'],
  ])('when %s', (_label, change, want) => {
    openclawOn();
    change();
    expect(states(build({ collect: { nowMs: NOW, deps: processTable({ [PID]: START, 5555: '200' }) } }))).toEqual({ openclaw: want });
  });

  it('is unknown when the gateway that reported has ended', () => {
    openclawOn();
    expect(states(build({ collect: { nowMs: NOW, deps: processTable({}) } }))).toEqual({ openclaw: 'unknown' });
  });

  it('is unknown when signed config is tampered with, but a disabled plugin is still off', () => {
    openclawOn();
    const f = path.join(configDir, 'config.json');
    write(f, { ...(JSON.parse(fs.readFileSync(f, 'utf8')) as Obj), actionGuard: { ...ENFORCE, autoApprove: ['x'] } });
    config.clearCloudConfigCache();
    expect(states()).toEqual({ openclaw: 'unknown' });
    openclawConfig({ enabled: false, config: {} });
    expect(states(build({ collect: { nowMs: NOW, deps: processTable({}) } }))).toEqual({ openclaw: 'off' });
  });

  describe('with a second profile on disk', () => {
    const profile = (name = 'work') => write(path.join(home, `.openclaw-${name}`, 'openclaw.json'), {});
    const two = { collect: { nowMs: NOW, deps: processTable({ [PID]: START, 5555: '200' }) } };
    const report = (name = 'work', over: Obj = {}) => writeReport(configDir, openclawReport({ profile: name, instance: otherInstance(5555, '200'), ...over }));

    it('is unknown when that profile has no guard and no report', () => {
      openclawOn();
      profile();
      expect(states(build(two))).toEqual({ openclaw: 'unknown' });
    });

    it('is unknown when only another profile reports, and not the one whose settings were read', () => {
      openclawOn();
      fs.rmSync(path.join(configDir, 'posture'), { recursive: true });
      report();
      expect(states(build(two))).toEqual({ openclaw: 'unknown' });
      profile();
      expect(states(build(two))).toEqual({ openclaw: 'unknown' });
    });

    it('is on when both report an enforcing, current guard', () => {
      openclawOn();
      profile();
      report();
      expect(states(build(two))).toEqual({ openclaw: 'on' });
    });

    it.each<[string, () => void]>([
      ['only watches', () => report('work', { configured_posture: 'advisory' })],
      ['says its guard is off', () => report('work', { configured_posture: 'intentionally-off' })],
      ['runs an older plugin', () => report('work', { plugin: { id: 'x', version: '9.8.6', hash: H('b') } })],
      ...(namesDifferByCase ? [['shares its report name with another', () => { report(); profile('Work'); profile('wOrk'); }] satisfies [string, () => void]] : []),
      ['takes the main profile’s name', () => { report(); profile('default'); }],
      ['has a name no report can carry', () => { report(); profile('my profile'); }],
    ])('is unknown when that profile %s', (_label, change) => {
      openclawOn();
      profile();
      change();
      expect(states(build(two))).toEqual({ openclaw: 'unknown' });
    });

    it('is unknown when that profile’s gateway has ended', () => {
      openclawOn();
      profile();
      report();
      expect(states()).toEqual({ openclaw: 'unknown' });
    });

    describe.each(OPENCLAW_OFF)('when %s', (_label, change) => {
      const gone = { collect: { nowMs: NOW, deps: processTable({ 5555: '200' }) } };
      beforeEach(() => { openclawOn(); change(); });

      it('is unknown, not off, while that profile has no report', () => {
        expect(states(build(gone))).toEqual({ openclaw: 'off' });
        profile();
        expect(states(build(gone))).toEqual({ openclaw: 'unknown' });
      });

      it('is off when that profile reports its guard off, and unknown once its gateway has ended', () => {
        profile();
        report('work', { configured_posture: 'intentionally-off' });
        expect(states(build(gone))).toEqual({ openclaw: 'off' });
        const ended = { collect: { nowMs: NOW, deps: processTable({}) } };
        expect(states(build(ended))).toEqual({ openclaw: 'unknown' });
        report('work');
        expect(states(build(ended))).toEqual({ openclaw: 'unknown' });
      });

      it('is unknown when that profile takes the main profile’s name', () => {
        profile('default');
        writeReport(configDir, openclawReport({ configured_posture: 'intentionally-off' }));
        expect(states()).toEqual({ openclaw: 'unknown' });
      });

      it('is off beside a directory without an openclaw.json', () => {
        write(path.join(home, '.openclaw-backup', 'notes.txt'), '');
        expect(states(build(gone))).toEqual({ openclaw: 'off' });
      });
    });

    it('does not count a directory without an openclaw.json', () => {
      openclawOn();
      write(path.join(home, '.openclaw-backup', 'notes.txt'), '');
      write(path.join(home, '.openclaw-file'), '');
      expect(states()).toEqual({ openclaw: 'on' });
    });

    it('is unknown when that directory cannot be listed', () => {
      openclawOn();
      profile();
      report();
      const real = fs.readdirSync;
      jest.spyOn(fs, 'readdirSync').mockImplementation(((p: fs.PathLike, o: never) => {
        if (p === path.join(home, '.openclaw-work')) throw Object.assign(new Error('denied'), { code: 'EACCES' });
        return real(p, o);
      }) as unknown as typeof fs.readdirSync);
      expect(states(build(two))).toEqual({ openclaw: 'unknown' });
    });
  });
});

// ── Hermes ──────────────────────────────────────────────────────────────────

describe('Hermes', () => {
  it('is on when the running plugin enforces and is byte for byte the packaged one', () => {
    hermesOn();
    expect(states()).toEqual({ hermes: 'on' });
  });

  it.each<[string, () => void, string]>([
    ['it only watches', () => writeReport(configDir, hermesReport({ configured_posture: 'advisory' })), 'unknown'],
    ['it is switched off', () => writeReport(configDir, hermesReport({ configured_posture: 'intentionally-off' })), 'off'],
    ['it runs other plugin code', () => writeReport(configDir, hermesReport({ plugin: { id: 'shieldcortex', version: '0.1.0', hash: H('c') } })), 'unknown'],
    ['the copy on disk is behind the package', () => fs.appendFileSync(path.join(home, '.hermes', 'plugins', 'shieldcortex', 'policy.py'), '# old\n'), 'unknown'],
    ['a second copy sits beside it', () => fs.cpSync(path.join(home, '.hermes', 'plugins', 'shieldcortex'), path.join(home, '.hermes', 'plugins', 'shieldcortex.bak'), { recursive: true }), 'unknown'],
    ['no process reports', () => fs.rmSync(path.join(configDir, 'posture'), { recursive: true }), 'unknown'],
    ['the plugin and its reports are gone', () => {
      fs.rmSync(path.join(configDir, 'posture'), { recursive: true });
      fs.rmSync(path.join(home, '.hermes', 'plugins'), { recursive: true });
    }, 'off'],
  ])('when %s', (_label, change, want) => {
    hermesOn();
    change();
    expect(states()).toEqual({ hermes: want });
  });

  it('two profiles are one entry: on when both are, off when both are, else unknown', () => {
    hermesOn();
    const two = { collect: { nowMs: NOW, deps: processTable({ [PID]: START, 5555: '200' }) } };
    const second = (over: Obj) => writeReport(configDir, hermesReport({ profile: 'work', instance: otherInstance(5555, '200'), ...over }));
    second({});
    expect(states(build(two))).toEqual({ hermes: 'on' });
    second({ configured_posture: 'advisory' });
    expect(build(two)?.agents).toEqual([{ kind: 'hermes', guard: 'unknown' }]);
    second({ configured_posture: 'intentionally-off' });
    expect(build(two)?.agents).toEqual([{ kind: 'hermes', guard: 'unknown' }]);
    writeReport(configDir, hermesReport({ configured_posture: 'intentionally-off' }));
    expect(build(two)?.agents).toEqual([{ kind: 'hermes', guard: 'off' }]);
  });

  it('is unknown, not off, when nothing runs and the plugin sits under another directory name', () => {
    hermesOn();
    fs.rmSync(path.join(configDir, 'posture'), { recursive: true });
    fs.renameSync(path.join(home, '.hermes', 'plugins', 'shieldcortex'), path.join(home, '.hermes', 'plugins', 'guard'));
    expect(states()).toEqual({ hermes: 'unknown' });
  });

  describe('with a second profile on disk', () => {
    const work = (name = 'work') => path.join(home, '.hermes', 'profiles', name);
    const profile = (name = 'work') => write(path.join(work(name), 'config.yaml'), 'model: x\n');
    const two = { collect: { nowMs: NOW, deps: processTable({ [PID]: START, 5555: '200' }) } };
    const report = (name = 'work', over: Obj = {}) => writeReport(configDir, hermesReport({ profile: name, instance: otherInstance(5555, '200'), ...over }));
    const OFF = { configured_posture: 'intentionally-off' };

    it('is unknown, not off, when the main one says off and that profile has no report', () => {
      hermesOn();
      writeReport(configDir, hermesReport(OFF));
      expect(states(build(two))).toEqual({ hermes: 'off' });
      profile();
      expect(states(build(two))).toEqual({ hermes: 'unknown' });
      report('work', OFF);
      expect(states(build(two))).toEqual({ hermes: 'off' });
      // That profile's process has ended: only the main one still says off.
      expect(states()).toEqual({ hermes: 'unknown' });
    });

    it('is unknown, not off, when that profile says off and the main one has no report', () => {
      hermesOn();
      profile();
      fs.rmSync(path.join(configDir, 'posture'), { recursive: true });
      report('work', OFF);
      expect(states(build(two))).toEqual({ hermes: 'unknown' });
    });

    it('is off when no profile has the plugin, and unknown when the profiles cannot be listed', () => {
      hermesOn();
      profile();
      write(path.join(home, '.hermes', 'profiles', 'file.txt'), '');
      fs.rmSync(path.join(configDir, 'posture'), { recursive: true });
      fs.rmSync(path.join(home, '.hermes', 'plugins'), { recursive: true });
      expect(states()).toEqual({ hermes: 'off' });
      const real = fs.readdirSync;
      jest.spyOn(fs, 'readdirSync').mockImplementation(((p: fs.PathLike, o: never) => {
        if (p === path.join(home, '.hermes', 'profiles')) throw Object.assign(new Error('denied'), { code: 'EACCES' });
        return real(p, o);
      }) as unknown as typeof fs.readdirSync);
      expect(states()).toEqual({ hermes: 'unknown' });
    });

    it('is unknown when that profile has no plugin and no report', () => {
      hermesOn();
      profile();
      expect(states(build(two))).toEqual({ hermes: 'unknown' });
    });

    it('is on when that profile also reports an enforcing, current guard', () => {
      hermesOn();
      profile();
      report();
      expect(states(build(two))).toEqual({ hermes: 'on' });
    });

    it('is unknown when only that profile reports and the main one does not', () => {
      hermesOn();
      profile();
      fs.rmSync(path.join(configDir, 'posture'), { recursive: true });
      report();
      expect(states(build(two))).toEqual({ hermes: 'unknown' });
    });

    it('is unknown when the last report of that profile is from a process that ended', () => {
      hermesOn();
      profile();
      report();
      expect(states()).toEqual({ hermes: 'unknown' });
    });

    it('does not count a directory that is not a Hermes home', () => {
      hermesOn();
      write(path.join(work('notes'), 'readme.txt'), '');
      write(path.join(home, '.hermes', 'profiles', 'file.txt'), '');
      expect(states()).toEqual({ hermes: 'on' });
    });

    it.each<[string, () => void]>([
      ['has a name no report can carry', () => profile('my profile')],
      ...(namesDifferByCase ? [['shares its report name with another', () => { profile('Work'); profile('work'); report(); }] satisfies [string, () => void]] : []),
    ])('is unknown when that profile %s', (_label, change) => {
      hermesOn();
      change();
      expect(states(build(two))).toEqual({ hermes: 'unknown' });
    });

    it.each<[string, () => string]>([
      ['the profiles directory', () => path.join(home, '.hermes', 'profiles')],
      ['one profile', () => work()],
    ])('is unknown when %s cannot be listed', (_label, dir) => {
      hermesOn();
      profile();
      report();
      const real = fs.readdirSync;
      jest.spyOn(fs, 'readdirSync').mockImplementation(((p: fs.PathLike, o: never) => {
        if (p === dir()) throw Object.assign(new Error('denied'), { code: 'EACCES' });
        return real(p, o);
      }) as unknown as typeof fs.readdirSync);
      expect(states(build(two))).toEqual({ hermes: 'unknown' });
    });

    it('is unknown when HERMES_HOME points somewhere else', () => {
      hermesOn();
      process.env.HERMES_HOME = path.join(tmp, 'elsewhere');
      expect(states()).toEqual({ hermes: 'unknown' });
    });
  });

  const python = spawnSync('python3', ['--version']).status === 0 ? it : it.skip;
  python('works out the packaged hash the way the plugin does', () => {
    const got = execFileSync('python3', ['-B', '-c', 'import sys, importlib.util as u; s=u.spec_from_file_location("p", sys.argv[1]); m=u.module_from_spec(s); s.loader.exec_module(m); print(m._plugin_hash())', path.join(PACKAGED_HERMES, 'posture.py')], { encoding: 'utf8' }).trim();
    expect(guard.packagedHermesPluginHash()).toBe(got);
  });
});

// ── Which agents are listed ─────────────────────────────────────────────────

describe('the list', () => {
  it('is empty on a computer with none of them, and leaves memory-only tools out', () => {
    signedConfig(ENFORCE);
    fs.mkdirSync(path.join(home, '.codex'));
    fs.mkdirSync(path.join(home, '.cursor'));
    expect(build()).toEqual({ guard_version: VERSION, agents: [] });
  });

  it('leaves out an agent that is gone and only has old reports', () => {
    signedConfig(ENFORCE);
    writeReport(configDir, openclawReport());
    writeReport(configDir, hermesReport({ heartbeat_at: iso(NOW - 8 * 86_400_000) }));
    expect(states(build({ collect: { nowMs: NOW, deps: processTable({}) } }))).toEqual({});
  });

  it('leaves out OpenClaw when its files stayed behind and the program is gone', () => {
    openclawOn();
    fs.rmSync(path.join(configDir, 'posture'), { recursive: true });
    expect(states(build({ collect: { nowMs: NOW, deps: LIVE, hostDeps: { openclawBinaryPresent: () => false } } }))).toEqual({});
  });

  it('finds an OpenClaw program that is only on PATH, and not a file that cannot run', () => {
    openclawOn();
    fs.rmSync(path.join(configDir, 'posture'), { recursive: true });
    const bin = path.join(tmp, 'somewhere');
    const PATH = process.env.PATH;
    fs.rmSync(path.join(home, '.local'), { recursive: true });
    try {
      process.env.PATH = bin;
      write(path.join(bin, 'openclaw'), '#!/bin/sh\n', 0o600);
      expect(openclawBinaryOnDisk(home)).toBe(['/usr/local/bin/openclaw', '/opt/homebrew/bin/openclaw'].some((f) => fs.existsSync(f)));
      fs.chmodSync(path.join(bin, 'openclaw'), 0o700);
      expect(openclawBinaryOnDisk(home)).toBe(true);
      expect(states()).toEqual({ openclaw: 'unknown' });
    } finally {
      process.env.PATH = PATH;
    }
  });

  it('has each agent once, each with its own state', () => {
    openclawOn();
    openclawConfig({ enabled: false, config: {} });
    writeReport(configDir, openclawReport({ configured_posture: 'intentionally-off' }));
    claudeSettings();
    writeReport(configDir, perCall());
    hermesPlugin();
    expect(build()?.agents).toEqual([
      { kind: 'claude_code', guard: 'on' },
      { kind: 'openclaw', guard: 'off' },
      { kind: 'hermes', guard: 'unknown' },
    ]);
  });

  it('says unknown for one agent whose reading fails, and still answers for the others', () => {
    claudeOn();
    hermesPlugin();
    writeReport(configDir, hermesReport());
    const report = build({ readHermesHash: () => { throw new Error(SECRET); } });
    expect(states(report)).toEqual({ claude_code: 'on', hermes: 'unknown' });
  });

  it.each(['5.33', 'latest', '1.2.3+build', '1.2.3\n', '', `1.2.3-${'a'.repeat(33)}`])('gives no report for a version Cloud refuses: %j', (packageVersion) => {
    claudeOn();
    expect(build({ packageVersion })).toBeNull();
  });
});

// ── The check-in itself ─────────────────────────────────────────────────────

describe('sendHeartbeat', () => {
  let sent: Array<{ url: string; body: string }>;

  beforeAll(() => {
    if (!fs.existsSync(path.resolve('dist', 'cloud', 'guard-report-child.js'))) {
      throw new Error('dist/cloud/guard-report-child.js is missing: run npm run build:ts first');
    }
  });

  beforeEach(() => {
    sent = [];
    readers.length = 0;
    globalThis.fetch = (async (url: unknown, init: { body: string }) => {
      sent.push({ url: String(url), body: init.body });
      return new Response('{"ok":true}');
    }) as unknown as typeof fetch;
  });

  const beat = async () => {
    sync.sendHeartbeat();
    await sync.flushPendingCloudSync();
  };
  const DEVICE = ['device_id', 'device_name', 'platform'];
  const pkgVersion = (JSON.parse(fs.readFileSync('package.json', 'utf8')) as { version: string }).version;
  const current = { plugin: { id: 'x', version: pkgVersion, hash: H('b') } };

  it('sends the whole report with every check-in, and only the allowed keys', async () => {
    signedConfig(ENFORCE);
    claudeSettings();
    writeReport(configDir, perCall('c0000', Date.now(), current));
    openclawConfig({ enabled: false, config: {} });
    hermesPlugin();
    await beat();
    await beat();
    expect(sent).toHaveLength(2);
    expect(sent[1].body).toBe(sent[0].body);
    expect(sent[0].url).toBe('https://example.invalid/v1/devices/heartbeat');
    const body = JSON.parse(sent[0].body) as Obj;
    expect(Object.keys(body)).toEqual([...DEVICE, 'guard_version', 'agents']);
    expect(body.guard_version).toBe(pkgVersion);
    expect(body.agents).toEqual([
      { kind: 'claude_code', guard: 'on' },
      { kind: 'openclaw', guard: 'off' },
      { kind: 'hermes', guard: 'unknown' },
    ]);
    for (const private_ of [SECRET, home, tmp, 'shieldcortex-realtime', 'settings.json', 'c0000', INSTANCE, 'pre-tool']) {
      expect(sent[0].body).not.toContain(private_);
    }
  });

  it.each<[string, Obj]>([
    ['Cloud is off', { cloudEnabled: false, cloudApiKey: 'sc_test_guard_report' }],
    ['there is no key', { cloudEnabled: true, cloudApiKey: null }],
  ])('sends nothing and reads no agent file when %s', async (_label, cloud) => {
    signedConfig(ENFORCE, cloud);
    claudeSettings();
    const looks = [jest.spyOn(fs, 'readFileSync'), jest.spyOn(fs, 'existsSync'), jest.spyOn(fs, 'lstatSync')];
    sync.sendHeartbeat();
    expect(sync.pendingCloudSyncCount()).toBe(0);
    await new Promise((r) => setTimeout(r, 50));
    const seen = looks.flatMap((l) => l.mock.calls.map((c) => String(c[0]))).filter((p) => p.startsWith(home) && !p.startsWith(path.join(configDir, 'config')));
    expect(seen).toEqual([]);
    expect(readers).toEqual([]);
    expect(sent).toEqual([]);
  });

  describe('what the report process says is checked before it is sent', () => {
    const says = async (message: unknown) => {
      signedConfig(ENFORCE);
      standIn = path.join(home, 'stand-in.mjs');
      fs.writeFileSync(standIn, `process.send(${JSON.stringify(message)}, () => process.disconnect());`);
      await beat();
      expect(sent).toHaveLength(1);
      return JSON.parse(sent[0].body) as Obj;
    };
    afterEach(() => { standIn = null; });
    const agent = { kind: 'openclaw', guard: 'on' };

    it('sends only the fields of a report', async () => {
      const body = await says({ guard_version: '5.33.3', path: '/x', agents: [{ ...agent, profile: 'work' }] });
      expect(Object.keys(body).sort()).toEqual([...DEVICE, 'agents', 'guard_version'].sort());
      expect(body.agents).toEqual([agent]);
    });

    it.each([
      ['no report', null],
      ['text', 'on'],
      ['no version', { agents: [agent] }],
      ['a version that is not one', { guard_version: '/home/x', agents: [agent] }],
      ['a word for a version', { guard_version: 'latest', agents: [agent] }],
      ['a version with a line after it', { guard_version: '5.33.3\n', agents: [agent] }],
      ['no list', { guard_version: '5.33.3', agents: agent }],
      ['an unknown agent', { guard_version: '5.33.3', agents: [agent, { kind: 'other', guard: 'on' }] }],
      ['an unknown word', { guard_version: '5.33.3', agents: [{ kind: 'openclaw', guard: 'yes' }] }],
      ['an empty entry', { guard_version: '5.33.3', agents: [null] }],
      ['one agent twice', { guard_version: '5.33.3', agents: [agent, { ...agent, guard: 'off' }] }],
    ])('sends the old check-in for %s', async (_name, message) => {
      expect(Object.keys(await says(message))).toEqual(DEVICE);
    });
  });

  // A named pipe nobody writes to: the read of it never returns, like a file on
  // a network drive that has gone away.
  const posix = process.platform === 'win32' ? it.skip : it;
  posix('a read that hangs holds up neither this process nor the old check-in', async () => {
    signedConfig(ENFORCE);
    openclawConfig(null);
    const settings = path.join(home, '.openclaw', 'openclaw.json');
    fs.rmSync(settings);
    execFileSync('mkfifo', [settings]);
    let last = performance.now();
    let longestStall = 0;
    const ticks = setInterval(() => {
      longestStall = Math.max(longestStall, performance.now() - last);
      last = performance.now();
    }, 20);
    await beat();
    clearInterval(ticks);
    expect(longestStall).toBeLessThan(1500);
    expect(sent.map((x) => Object.keys(JSON.parse(x.body) as Obj))).toEqual([DEVICE]);
    expect(readers).toEqual(['guard-report-child.js']);

    // The file answers again: the report is back, though the old read never ended.
    fs.rmSync(settings);
    openclawConfig(null);
    for (let i = 0; i < 100 && !sent.some((x) => x.body.includes('guard_version')); i++) {
      await beat();
      await new Promise((r) => setTimeout(r, 20));
    }
    expect((JSON.parse(sent[sent.length - 1].body) as Obj).agents).toEqual([{ kind: 'openclaw', guard: 'off' }]);
  }, 20_000);

  // A process of its own asks for a check-in, and is stopped while the read is
  // still blocked. Nothing here ever releases the read.
  describe('stopping while the read hangs', () => {
    const alive = (pid: number) => {
      try { process.kill(pid, 0); return true; } catch { return false; }
    };
    const until = async (done: () => boolean, ms: number) => {
      const end = performance.now() + ms;
      while (!done() && performance.now() < end) await new Promise((r) => setTimeout(r, 20));
      return done();
    };
    const HANDLER = "process.on('SIGTERM', () => process.exit(0));";
    const KEEP = 'setInterval(() => {}, 1000);';

    posix.each<[string, string, NodeJS.Signals | null, number]>([
      ['on SIGTERM, with a handler that calls process.exit as the service does', HANDLER + KEEP, 'SIGTERM', 2000],
      ['on SIGTERM without a handler', KEEP, 'SIGTERM', 2000],
      ['on process.exit', KEEP + "process.on('SIGUSR2', () => process.exit(0));", 'SIGUSR2', 2000],
      ['when it is killed outright', KEEP, 'SIGKILL', 2000],
      ['by itself, once the time limit has passed', '', null, 7000],
    ])('ends in time and leaves no process behind: %s', async (_label, code, signal, limit) => {
      signedConfig(ENFORCE);
      openclawConfig(null);
      const settings = path.join(home, '.openclaw', 'openclaw.json');
      fs.rmSync(settings);
      execFileSync('mkfifo', [settings]);
      const script = path.join(tmp, 'service.mjs');
      write(script, [
        "import cp from 'node:child_process';",
        "import { syncBuiltinESMExports } from 'node:module';",
        'const { spawn } = cp;',
        "cp.spawn = (...a) => { const c = spawn(...a); console.log('reader ' + c.pid); return c; };",
        'syncBuiltinESMExports();',
        "globalThis.fetch = async () => new Response('{}');",
        code,
        'const sync = await import(' + JSON.stringify(pathToFileURL(path.resolve('dist', 'cloud', 'sync.js')).href) + ');',
        'sync.sendHeartbeat();',
      ].join('\n'));
      const { NODE_OPTIONS: _none, ...env } = process.env;
      const service = spawn(process.execPath, [script], { env: { ...env, HOME: home, USERPROFILE: home }, stdio: ['ignore', 'pipe', 'ignore'] });
      let out = '';
      let ended = false;
      service.stdout.on('data', (d) => { out += String(d); });
      service.once('exit', () => { ended = true; });
      let reader = 0;
      try {
        expect(await until(() => /reader \d+/.test(out), 5000)).toBe(true);
        reader = Number(/reader (\d+)/.exec(out)?.[1]);
        // A report takes well under a second. Still there: the read is blocked.
        await new Promise((r) => setTimeout(r, 2000));
        expect([ended, alive(reader)]).toEqual([false, true]);
        if (signal) service.kill(signal);
        expect(await until(() => ended, limit)).toBe(true);
        expect(await until(() => !alive(reader), 2000)).toBe(true);
      } finally {
        if (!ended) service.kill('SIGKILL');
        if (reader && alive(reader)) process.kill(reader, 'SIGKILL');
      }
    }, 20_000);
  });

  it('the report process can only make the report: it loads no entry point, and does nothing when run by hand', () => {
    const dist = path.resolve('dist');
    const seen = new Set<string>();
    const visit = (file: string): void => {
      if (seen.has(file)) return;
      seen.add(file);
      for (const [, name] of fs.readFileSync(file, 'utf8').matchAll(/(?:from|import)\s*\(?\s*['"](\.[^'"]+)['"]/g)) {
        const next = path.resolve(path.dirname(file), name);
        if (next.endsWith('.js') && fs.existsSync(next)) visit(next);
      }
    };
    const entry = path.join(dist, 'cloud', 'guard-report-child.js');
    visit(entry);
    const loaded = [...seen].map((f) => path.relative(dist, f).split(path.sep).join('/'));
    expect(loaded).toContain('cloud/guard-report.js');
    expect(loaded.filter((f) => ['index.js', 'server.js', 'cloud/sync.js'].includes(f) || /^(?:api|worker|service)\//.test(f))).toEqual([]);
    const run = spawnSync(process.execPath, [entry, home], { encoding: 'utf8', timeout: 5000 });
    expect([run.status, run.stdout, run.stderr]).toEqual([0, '', '']);
  });

  it('sends exactly the old check-in when the report cannot be built', async () => {
    signedConfig(ENFORCE);
    jest.spyOn(os, 'homedir').mockImplementation(() => { throw new Error(SECRET); });
    await beat();
    expect(sent).toHaveLength(1);
    expect(Object.keys(JSON.parse(sent[0].body) as Obj)).toEqual(DEVICE);
  });

  it('does not throw, is tracked until it is sent, and never overlaps itself', async () => {
    signedConfig(ENFORCE);
    let release = (): void => undefined;
    let calls = 0;
    globalThis.fetch = (() => {
      calls++;
      return new Promise((_res, rej) => { release = () => rej(new Error('offline')); });
    }) as unknown as typeof fetch;
    expect(sync.sendHeartbeat()).toBeUndefined();
    sync.sendHeartbeat();
    expect(sync.pendingCloudSyncCount()).toBe(1);
    while (calls === 0) await new Promise((r) => setTimeout(r, 5));
    sync.sendHeartbeat();
    expect(calls).toBe(1);
    release();
    await sync.flushPendingCloudSync();
    expect(sync.pendingCloudSyncCount()).toBe(0);
    globalThis.fetch = (async () => { calls++; return new Response('{}'); }) as unknown as typeof fetch;
    await beat();
    expect(calls).toBe(2);
  });
});
