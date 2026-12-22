import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';

/**
 * Doctor's "Hook timeouts" check (introduced in v4.14.0 alongside the #43
 * recall-timeout bump) tells users to "Re-run `shieldcortex install` to
 * restore canonical timeouts" when an existing settings.json has a too-low
 * timeout (e.g. pre-#43 hand-edited UserPromptSubmit at 2 s). Without
 * timeout reconciliation in setupHooks, that suggested fix was a lie —
 * install only added missing hooks. v4.14.2 fixes it: setupHooks now
 * bumps timeouts on existing shieldcortex hook entries to canonical.
 */
describe('setupHooks reconciles existing hook timeouts to canonical', () => {
  let tmpHome: string;
  let tmpScDir: string;
  let originalEnv: NodeJS.ProcessEnv;

  beforeEach(() => {
    tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-timeout-home-'));
    tmpScDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-timeout-scdir-'));
    originalEnv = { ...process.env };
    process.env.HOME = tmpHome;
    process.env.USERPROFILE = tmpHome;
    process.env.SHIELDCORTEX_CONFIG_DIR = tmpScDir;
    jest.resetModules();
    jest.spyOn(console, 'log').mockImplementation(() => {});
  });

  afterEach(() => {
    process.env = originalEnv;
    try { fs.rmSync(tmpHome, { recursive: true, force: true }); } catch { /* ignore */ }
    try { fs.rmSync(tmpScDir, { recursive: true, force: true }); } catch { /* ignore */ }
    jest.restoreAllMocks();
  });

  function settingsPath() {
    return path.join(tmpHome, '.claude', 'settings.json');
  }

  function readSettings(): Record<string, unknown> {
    return JSON.parse(fs.readFileSync(settingsPath(), 'utf-8'));
  }

  function writeSettings(s: Record<string, unknown>) {
    fs.mkdirSync(path.dirname(settingsPath()), { recursive: true });
    fs.writeFileSync(settingsPath(), JSON.stringify(s, null, 2), 'utf-8');
  }

  function userPromptSubmitTimeout(): number | undefined {
    const settings = readSettings() as {
      hooks?: { UserPromptSubmit?: Array<{ hooks?: Array<{ command?: string; timeout?: number }> }> };
    };
    const entry = settings.hooks?.UserPromptSubmit?.[0];
    return entry?.hooks?.[0]?.timeout;
  }

  it('bumps UserPromptSubmit timeout 2 → 5 when an existing shieldcortex entry has the legacy value', async () => {
    writeSettings({
      hooks: {
        UserPromptSubmit: [{
          hooks: [{ type: 'command', command: 'shieldcortex hook prompt-recall', timeout: 2 }],
        }],
        PreCompact: [{
          hooks: [{ type: 'command', command: 'shieldcortex hook pre-compact', timeout: 10 }],
        }],
        SessionStart: [{
          hooks: [{ type: 'command', command: 'shieldcortex hook session-start', timeout: 5 }],
        }],
      },
    });

    jest.spyOn(os, 'homedir').mockReturnValue(tmpHome);
    // HOME isolation: the settings target is built from the stubbed home, asserted here.
    expect(os.homedir()).toBe(tmpHome);
    const { setupHooks: setupHooksAt, claudeSettingsTarget } = await import('../settings-hooks.js');
    const setupHooks = (o?: Parameters<typeof setupHooksAt>[1]) => setupHooksAt(claudeSettingsTarget(os.homedir(), { ownState: true }), o);
    setupHooks();

    expect(userPromptSubmitTimeout()).toBe(5);
  });

  it('leaves canonical timeouts untouched (idempotent)', async () => {
    writeSettings({
      hooks: {
        UserPromptSubmit: [{
          hooks: [{ type: 'command', command: 'shieldcortex hook prompt-recall', timeout: 5 }],
        }],
        PreCompact: [{
          hooks: [{ type: 'command', command: 'shieldcortex hook pre-compact', timeout: 10 }],
        }],
        SessionStart: [{
          hooks: [{ type: 'command', command: 'shieldcortex hook session-start', timeout: 5 }],
        }],
      },
    });

    jest.spyOn(os, 'homedir').mockReturnValue(tmpHome);
    // HOME isolation: the settings target is built from the stubbed home, asserted here.
    expect(os.homedir()).toBe(tmpHome);
    const { setupHooks: setupHooksAt, claudeSettingsTarget } = await import('../settings-hooks.js');
    const setupHooks = (o?: Parameters<typeof setupHooksAt>[1]) => setupHooksAt(claudeSettingsTarget(os.homedir(), { ownState: true }), o);
    setupHooks();

    expect(userPromptSubmitTimeout()).toBe(5);
  });

  it('does not touch non-shieldcortex hook entries even when their timeout is below ours', async () => {
    writeSettings({
      hooks: {
        UserPromptSubmit: [
          { hooks: [{ type: 'command', command: 'some-other-tool foo', timeout: 1 }] },
        ],
      },
    });

    jest.spyOn(os, 'homedir').mockReturnValue(tmpHome);
    // HOME isolation: the settings target is built from the stubbed home, asserted here.
    expect(os.homedir()).toBe(tmpHome);
    const { setupHooks: setupHooksAt, claudeSettingsTarget } = await import('../settings-hooks.js');
    const setupHooks = (o?: Parameters<typeof setupHooksAt>[1]) => setupHooksAt(claudeSettingsTarget(os.homedir(), { ownState: true }), o);
    setupHooks();

    const settings = readSettings() as {
      hooks?: { UserPromptSubmit?: Array<{ hooks?: Array<{ command?: string; timeout?: number }> }> };
    };
    const otherEntry = settings.hooks?.UserPromptSubmit?.find((e) =>
      e.hooks?.some((h) => h.command === 'some-other-tool foo'),
    );
    expect(otherEntry?.hooks?.[0]?.timeout).toBe(1);
  });

  it('preserves a higher-than-canonical user override (only bumps below canonical)', async () => {
    writeSettings({
      hooks: {
        UserPromptSubmit: [{
          hooks: [{ type: 'command', command: 'shieldcortex hook prompt-recall', timeout: 30 }],
        }],
      },
    });

    jest.spyOn(os, 'homedir').mockReturnValue(tmpHome);
    // HOME isolation: the settings target is built from the stubbed home, asserted here.
    expect(os.homedir()).toBe(tmpHome);
    const { setupHooks: setupHooksAt, claudeSettingsTarget } = await import('../settings-hooks.js');
    const setupHooks = (o?: Parameters<typeof setupHooksAt>[1]) => setupHooksAt(claudeSettingsTarget(os.homedir(), { ownState: true }), o);
    setupHooks();

    expect(userPromptSubmitTimeout()).toBe(30);
  });
});

/**
 * #853 hold-time ruling (issuecomment-7941794757): setup writes
 * `holdSeconds + 15` only where a call can be held, and main's 30 s
 * everywhere else. Setup and doctor use the same expected value.
 */
describe('#853: the PreToolUse timeout is raised only on an install that can hold a call', () => {
  const realPlatform = process.platform;
  const ROUTE = { enabled: true, openclaw: true };
  const ON = { enabled: true, enforce: true };
  let home: string;
  let scDir: string;
  let savedEnv: NodeJS.ProcessEnv;

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-hold-home-'));
    scDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-hold-scdir-'));
    savedEnv = { ...process.env };
    const bin = path.join(home, 'fake-openclaw');
    fs.writeFileSync(bin, '');
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    process.env.SHIELDCORTEX_CONFIG_DIR = scDir;
    process.env.SHIELDCORTEX_OPENCLAW_BIN = bin;
    delete process.env.CLAUDE_PROJECT_DIR;
    setPlatform('linux');
    jest.resetModules();
    jest.spyOn(console, 'log').mockImplementation(() => {});
    jest.spyOn(os, 'homedir').mockReturnValue(home);
  });

  afterEach(() => {
    setPlatform(realPlatform);
    process.env = savedEnv;
    jest.restoreAllMocks();
    for (const d of [home, scDir]) fs.rmSync(d, { recursive: true, force: true });
  });

  function setPlatform(value: NodeJS.Platform): void {
    Object.defineProperty(process, 'platform', { value, configurable: true });
  }

  function writeGuard(actionGuard: Record<string, unknown>): void {
    fs.writeFileSync(path.join(scDir, 'config.json'), JSON.stringify({ actionGuard }));
  }

  function writePreTool(timeout: number): void {
    fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
    fs.writeFileSync(path.join(home, '.claude', 'settings.json'), JSON.stringify({
      hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout }] }] },
    }));
  }

  async function runSetup(ownState = true): Promise<Array<{ timeout?: number; onFailure?: string }>> {
    const { setupHooks, claudeSettingsTarget } = await import('../settings-hooks.js');
    setupHooks(claudeSettingsTarget(home, { ownState }));
    const settings = JSON.parse(fs.readFileSync(path.join(home, '.claude', 'settings.json'), 'utf-8')) as {
      hooks: { PreToolUse: Array<{ hooks: Array<{ timeout?: number; onFailure?: string }> }> };
    };
    return settings.hooks.PreToolUse.flatMap((e) => e.hooks);
  }

  async function doctorRow() {
    const { checkHookTimeouts } = await import('../../cli/doctor.js');
    return checkHookTimeouts();
  }

  /** Fresh install and an old 10 s entry end at the same value, blocking on failure, and doctor agrees. */
  async function expectBoth(seconds: number, ownState = true): Promise<void> {
    expect(await runSetup(ownState)).toEqual([expect.objectContaining({ timeout: seconds, onFailure: 'block' })]);
    if (ownState) expect(await doctorRow()).toMatchObject({ status: 'pass', message: 'all canonical' });
    writePreTool(10);
    if (ownState) {
      const before = await doctorRow();
      expect(before.status).toBe('warn');
      expect(before.message).toContain(`PreToolUse=10s (canonical ${seconds}s)`);
    }
    expect(await runSetup(ownState)).toEqual([expect.objectContaining({ timeout: seconds, onFailure: 'block' })]);
  }

  it.each([
    ['the default hold', undefined, 135],
    ['a custom holdSeconds', 200, 215],
    ['a holdSeconds over the 600 s cap', 5000, 615],
    ['a holdSeconds under the 30 s floor', 5, 45],
  ])('eligible, %s', async (_label, holdSeconds, seconds) => {
    writeGuard({ ...ON, notify: ROUTE, ...(holdSeconds === undefined ? {} : { holdSeconds }) });
    await expectBoth(seconds);
  });

  it.each<[string, Record<string, unknown>]>([
    ['Guard off', { enabled: false, enforce: true, notify: ROUTE }],
    ['Watch-only', { enabled: true, enforce: false, notify: ROUTE }],
    ['enforce when ready', { ...ON, readinessGate: true, notify: ROUTE }],
    ['no route', ON],
    ['notify switched off', { ...ON, notify: { enabled: false, openclaw: true } }],
    ['a notify-only route (webhook)', { ...ON, notify: { enabled: true, webhookUrl: 'https://example.invalid/h' } }],
  ])('stays 30: %s, whatever holdSeconds says', async (_label, guard) => {
    writeGuard({ ...guard, holdSeconds: 300 });
    await expectBoth(30);
  });

  it('stays 30: no config, and a config that does not parse', async () => {
    await expectBoth(30);
    fs.writeFileSync(path.join(scDir, 'config.json'), '{not json');
    await expectBoth(30);
  });

  it('stays 30: the route is on but no openclaw binary is installed', async () => {
    delete process.env.SHIELDCORTEX_OPENCLAW_BIN;
    const { holdEligibility, expectedPreToolTimeoutSeconds } = await import('../../defence/iron-dome/hold-eligibility.js');
    const openclawBin = () => null;
    writeGuard({ ...ON, notify: ROUTE });
    expect(holdEligibility({ ...ON, notify: ROUTE }, { openclawBin })).toEqual({ eligible: false, reason: 'openclaw-missing' });
    expect(expectedPreToolTimeoutSeconds(30, { openclawBin })).toBe(30);
  });

  it('stays 30: a platform where the hook can never hold', async () => {
    setPlatform('darwin');
    writeGuard({ ...ON, notify: ROUTE });
    await expectBoth(30);
  });

  it('stays 30: another home\'s settings, which this config says nothing about', async () => {
    writeGuard({ ...ON, notify: ROUTE });
    await expectBoth(30, false);
  });

  it('becoming eligible later changes no file: doctor asks for setup, and setup then raises it', async () => {
    writeGuard(ON);
    await runSetup();
    writeGuard({ ...ON, notify: ROUTE });
    const file = path.join(home, '.claude', 'settings.json');
    const before = fs.readFileSync(file, 'utf-8');
    const { checkApprovalRoute } = await import('../../cli/doctor.js');
    const route = await checkApprovalRoute();
    expect(route.status).toBe('warn');
    expect(route.message).toMatch(/holding is not available until setup is re-run/);
    expect(route.fix).toMatch(/setup claude.*135s/);
    expect((await doctorRow()).status).toBe('warn');
    expect(fs.readFileSync(file, 'utf-8')).toBe(before);
    expect((await runSetup())[0]!.timeout).toBe(135);
    expect((await checkApprovalRoute()).status).toBe('pass');
  });

  it('never lowers a longer timeout; doctor mentions it without a warning', async () => {
    writeGuard({ enabled: false });
    writePreTool(135);
    expect((await runSetup())[0]!.timeout).toBe(135);
    const row = await doctorRow();
    expect(row.status).toBe('pass');
    expect(row.message).toMatch(/PreToolUse=135s is longer than the 30s this install needs; left as it is/);
    writeGuard({ ...ON, notify: ROUTE });
    writePreTool(300);
    expect((await runSetup())[0]!.timeout).toBe(300);
  });
});
