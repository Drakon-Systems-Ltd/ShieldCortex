/**
 * The guard report on the Cloud check-in: what each agent's guard is said to
 * be, and that nothing else is ever in the request.
 *
 * Read through doctor's real readers over a temp home: a signed config.json,
 * Claude Code settings, OpenClaw and Hermes files, and self-reports laid out as
 * the runtimes write them. Only fetch, the home and the process table are fake.
 * Nothing outside the temp directory is read or written, and nothing is sent.
 */
import * as childProcess from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeAll, beforeEach, describe, expect, it, jest } from '@jest/globals';
import type { GuardReport, GuardReportOptions } from '../guard-report.js';

type Obj = Record<string, unknown>;

const VERSION = '9.8.7';
const ENFORCE = { enabled: true, enforce: true };
const PACKAGED_HERMES = path.resolve('plugins', 'hermes', 'shieldcortex');
/** Planted in every file the readers open. None of it may reach a request. */
const SECRET = 'PLANTED-do-not-send';

/** Real child_process, with every synchronous start counted. */
const started: string[] = [];
const { execFileSync, spawnSync } = childProcess;
const counted = {
  ...childProcess,
  execFileSync: ((...a: Parameters<typeof execFileSync>) => { started.push(String(a[0])); return execFileSync(...a); }) as typeof execFileSync,
  execSync: ((...a: Parameters<typeof childProcess.execSync>) => { started.push(a[0]); return childProcess.execSync(...a); }) as typeof childProcess.execSync,
  spawnSync: ((...a: Parameters<typeof spawnSync>) => { started.push(String(a[0])); return spawnSync(...a); }) as typeof spawnSync,
};
jest.unstable_mockModule('child_process', () => ({ ...counted, default: counted }));
jest.unstable_mockModule('node:child_process', () => ({ ...counted, default: counted }));
// Loaded after the mock: it brings in the readers.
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
    expect(states()).toEqual({ claude_code: want });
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

  it.each<[string, Obj | null, string]>([
    ['the plugin is disabled', { enabled: false, config: {} }, 'off'],
    ['its entry turns the guard off', { enabled: true, config: { actionGuard: { enabled: false } } }, 'off'],
    ['its entry makes it watch-only', { enabled: true, config: { actionGuard: { enforce: false } } }, 'unknown'],
  ])('when %s', (_label, entry, want) => {
    openclawOn();
    openclawConfig(entry);
    expect(states()).toEqual({ openclaw: want });
  });

  it('is off when OpenClaw is here and no plugin is connected', () => {
    signedConfig(ENFORCE);
    openclawConfig(null);
    expect(states()).toEqual({ openclaw: 'off' });
  });

  it('is unknown, not off, when a running gateway still reports a plugin the config no longer names', () => {
    openclawOn();
    openclawConfig(null);
    expect(states()).toEqual({ openclaw: 'unknown' });
  });

  it('is unknown, not off, when that gateway cannot be checked from here', () => {
    openclawOn();
    openclawConfig(null);
    expect(states(build({ collect: { nowMs: NOW, deps: { ...LIVE, processStart: () => undefined } } }))).toEqual({ openclaw: 'unknown' });
  });

  it('is off when no plugin is connected and the gateway that reported one has ended', () => {
    openclawOn();
    openclawConfig(null);
    expect(states(build({ collect: { nowMs: NOW, deps: processTable({}) } }))).toEqual({ openclaw: 'off' });
  });

  it.each<[string, () => void, string]>([
    ['the running process says the gate is not loaded', () => writeReport(configDir, openclawReport({ loaded: false })), 'off'],
    ['the running process says the guard is off', () => writeReport(configDir, openclawReport({ configured_posture: 'intentionally-off' })), 'off'],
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
    expect(states()).toEqual({ openclaw: 'off' });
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

  it('two profiles are one entry with the weakest state', () => {
    hermesOn();
    const two = { collect: { nowMs: NOW, deps: processTable({ [PID]: START, 5555: '200' }) } };
    const second = (over: Obj) => writeReport(configDir, hermesReport({ profile: 'work', instance: otherInstance(5555, '200'), ...over }));
    second({});
    expect(states(build(two))).toEqual({ hermes: 'on' });
    second({ configured_posture: 'advisory' });
    expect(build(two)?.agents).toEqual([{ kind: 'hermes', guard: 'unknown' }]);
    second({ configured_posture: 'intentionally-off' });
    expect(build(two)?.agents).toEqual([{ kind: 'hermes', guard: 'off' }]);
  });

  describe('with a second profile on disk', () => {
    const work = (name = 'work') => path.join(home, '.hermes', 'profiles', name);
    const profile = (name = 'work') => write(path.join(work(name), 'config.yaml'), 'model: x\n');
    const two = { collect: { nowMs: NOW, deps: processTable({ [PID]: START, 5555: '200' }) } };
    const report = (name = 'work') => writeReport(configDir, hermesReport({ profile: name, instance: otherInstance(5555, '200') }));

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
      ['shares its report name with another', () => { profile('Work'); profile('work'); report(); }],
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

  beforeEach(() => {
    sent = [];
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
    expect(sent).toEqual([]);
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
