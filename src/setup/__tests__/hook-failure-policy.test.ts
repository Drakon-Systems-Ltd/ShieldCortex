import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';

/**
 * The PreToolUse hook fails closed on Claude Code.
 *
 * `shieldcortex setup` writes the PreToolUse entry with `onFailure: "block"`:
 * fail closed when the pre-tool hook fails or times out. Without the field
 * Claude Code applies its own default, "continue". This suite holds:
 *
 *   1. a fresh install writes `onFailure: "block"` and the canonical timeout
 *      on PreToolUse, and on no other hook;
 *   2. an install written before the field existed (no onFailure, old
 *      timeout) is repaired by the existing reconcile step in setupHooks, the
 *      path `setup claude`, `update`, `repair` and `doctor --repair` run; an
 *      explicit operator value and other tools' hooks are left alone; a run
 *      that only rewrites a command path persists it;
 *   3. only a PreToolUse hook Claude Code runs as the guard counts (our
 *      command in shell form, `type: "command"`, synchronous, every tool call,
 *      every time; the command-hook schema's async, asyncRewake, once, if and
 *      args fields each disqualify it): setup leaves any other entry exactly
 *      as written and adds the canonical one after it, and doctor warns,
 *      never attests;
 *   4. doctor never attests fail-closed on settings alone: "block" passes only
 *      on a Claude Code known to apply it (2.1.295 and later, per its
 *      changelog), and the pass names the one file it read; below that it
 *      warns with the upgrade command, and an unknown version is unverified;
 *      the Hooks check says the same for an unresolvable PreToolUse command,
 *      scoped to that entry;
 *   5. ownership: only a command ShieldCortex wrote is migrated, reconciled or
 *      marks a home as wired; a foreign command that merely contains the
 *      product name is never changed;
 *   6. the settings target is explicit: setup, update and repair read and
 *      write only the home they are given, and a linked `.claude` or
 *      settings.json that leaves that home is refused.
 *
 * Every test runs against a temporary HOME (os.homedir() is stubbed and
 * asserted); no real settings file is read or written.
 */
describe('PreToolUse onFailure: install, repair and doctor', () => {
  let tmpHome: string;
  let tmpScDir: string;
  let originalEnv: NodeJS.ProcessEnv;

  beforeEach(() => {
    tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-onfailure-home-'));
    tmpScDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-onfailure-scdir-'));
    originalEnv = { ...process.env };
    process.env.HOME = tmpHome;
    process.env.USERPROFILE = tmpHome;
    process.env.SHIELDCORTEX_CONFIG_DIR = tmpScDir;
    jest.resetModules();
    jest.spyOn(console, 'log').mockImplementation(() => {});
    // jest virtualises process.env, so a HOME swap is invisible to the native
    // os.homedir(); this spy is what keeps setupHooks off the real file.
    jest.spyOn(os, 'homedir').mockReturnValue(tmpHome);
    expect(os.homedir()).toBe(tmpHome);
  });

  afterEach(() => {
    process.env = originalEnv;
    try { fs.rmSync(tmpHome, { recursive: true, force: true }); } catch { /* ignore */ }
    try { fs.rmSync(tmpScDir, { recursive: true, force: true }); } catch { /* ignore */ }
    jest.restoreAllMocks();
  });

  type Hook = { type?: string; command?: string; timeout?: number; onFailure?: string; [k: string]: unknown };
  type Settings = { hooks?: Record<string, Array<{ matcher?: string; hooks?: Hook[] }>> };

  const settingsPath = () => path.join(tmpHome, '.claude', 'settings.json');
  const readSettings = (): Settings => JSON.parse(fs.readFileSync(settingsPath(), 'utf-8'));
  function writeSettings(s: Settings): void {
    fs.mkdirSync(path.dirname(settingsPath()), { recursive: true });
    fs.writeFileSync(settingsPath(), JSON.stringify(s, null, 2), 'utf-8');
  }
  const cortex = (s: Settings, event: string): Hook[] =>
    (s.hooks?.[event] ?? []).flatMap((e) => e.hooks ?? []).filter((h) => h.command?.includes('shieldcortex'));
  const cli = (version: string | null) => ({
    version, rawVersion: version ? `${version} (Claude Code)` : 'garbled', binPath: '/opt/test/claude', realPath: null,
    channel: 'native' as const,
  });
  const AT_FLOOR = cli('2.1.295');
  /** setupHooks / reconcile bound to the stubbed home, through the public target. */
  async function hooksApi() {
    const mod = await import('../settings-hooks.js');
    expect(os.homedir()).toBe(tmpHome);
    const target = mod.claudeSettingsTarget(os.homedir());
    return {
      ...mod,
      target,
      setupHooks: (o?: Parameters<typeof mod.setupHooks>[1]) => mod.setupHooks(target, o),
      reconcileWiredClaudeHooks: () => mod.reconcileWiredClaudeHooks(target),
    };
  }

  it('a fresh install writes onFailure "block" and timeout 30 on PreToolUse only', async () => {
    const { setupHooks, CANONICAL_HOOK_ON_FAILURE, CANONICAL_HOOK_TIMEOUTS } = await hooksApi();
    setupHooks();

    const s = readSettings();
    const [pre] = cortex(s, 'PreToolUse');
    expect(pre).toMatchObject({ type: 'command', timeout: 30, onFailure: 'block' });
    expect(CANONICAL_HOOK_ON_FAILURE).toEqual({ PreToolUse: 'block' });
    expect(CANONICAL_HOOK_TIMEOUTS.PreToolUse).toBe(30);
    for (const event of ['PreCompact', 'SessionStart', 'UserPromptSubmit']) {
      for (const h of cortex(s, event)) expect(h.onFailure).toBeUndefined();
    }
  });

  it('repairs an older PreToolUse entry (no onFailure, timeout 10) through the reconcile step', async () => {
    writeSettings({
      hooks: {
        PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10 }] }],
      },
    });
    const { setupHooks } = await hooksApi();
    setupHooks();

    const pre = cortex(readSettings(), 'PreToolUse');
    expect(pre).toHaveLength(1);
    expect(pre[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
    // Idempotent: a second run changes nothing.
    const before = fs.readFileSync(settingsPath(), 'utf-8');
    setupHooks();
    expect(fs.readFileSync(settingsPath(), 'utf-8')).toBe(before);
  });

  it('leaves an explicit operator onFailure and other tools\' hooks alone', async () => {
    writeSettings({
      hooks: {
        PreToolUse: [
          { matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'continue' }] },
          { matcher: 'Bash', hooks: [{ type: 'command', command: 'some-other-tool check', timeout: 5 }] },
        ],
      },
    });
    const { setupHooks } = await hooksApi();
    setupHooks();

    const s = readSettings();
    expect(cortex(s, 'PreToolUse')[0]?.onFailure).toBe('continue');
    const other = s.hooks!.PreToolUse!.flatMap((e) => e.hooks ?? []).find((h) => h.command === 'some-other-tool check');
    expect(other).toEqual({ type: 'command', command: 'some-other-tool check', timeout: 5 });
  });

  it('doctor: missing onFailure is drift, setup repairs it, and the row then names the cost', async () => {
    writeSettings({
      hooks: {
        PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10 }] }],
      },
    });
    const { setupHooks, CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
    const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');

    const drift = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
    expect(drift.status).toBe('warn');
    expect(drift.message).toMatch(/PreToolUse has no onFailure/);
    expect(drift.fix).toMatch(/shieldcortex setup claude/);
    expect(drift.fix).toMatch(/2\.1\.295/);

    setupHooks();
    const healed = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
    expect(healed.status).toBe('pass');
    expect(healed.message).toMatch(/fails closed/);
    expect(healed.message).toMatch(/blocks EVERY tool call/);
    expect(healed.message).toMatch(/actionGuard\.enabled:false/);
    expect(healed.message).toMatch(/This row reads that one file/);
    expect(healed.message).toMatch(/onFailure to "continue"/);
  });

  it('doctor: an explicit "continue" is reported, and a missing settings file is skipped', async () => {
    writeSettings({
      hooks: {
        PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'continue' }] }],
      },
    });
    const { CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
    const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');

    const handSet = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
    expect(handSet.status).toBe('warn');
    expect(handSet.message).toMatch(/onFailure: "continue"/);

    const none = runHookFailurePolicyCheck(path.join(tmpHome, 'absent.json'), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
    expect(none.status).toBe('info');
  });

  it('doctor Hooks check: an unresolvable fail-closed PreToolUse, qualified by the Claude Code build', async () => {
    const dead = path.join(tmpHome, 'no-such-dir', 'shieldcortex');
    const entry = (event: string, onFailure?: string) => [{
      matcher: '*',
      hooks: [{ type: 'command', command: `${dead} hook ${event}`, timeout: 30, ...(onFailure ? { onFailure } : {}) }],
    }];
    const { runHooksCheck } = await import('../../cli/doctor.js');
    const env = { hasClaude: true, hasOpenClaw: false, hasVSCode: false, hasCodex: false, isHeadless: false };

    writeSettings({ hooks: { PreToolUse: entry('pre-tool', 'block') } });
    const blocked = runHooksCheck(settingsPath(), env, AT_FLOOR);
    expect(blocked.status).toBe('fail');
    expect(blocked.message).toMatch(/blocks EVERY tool call/);
    const old = runHooksCheck(settingsPath(), env, cli('2.1.294'));
    expect(old.status).toBe('fail');
    expect(old.message).toMatch(/2\.1\.294 predates 2\.1\.295.*not enforcing/);
    expect(old.message).not.toMatch(/blocks EVERY/);
    for (const unknown of [null, cli(null), undefined]) {
      const r = runHooksCheck(settingsPath(), env, unknown);
      expect(r.status).toBe('fail');
      expect(r.message).toMatch(/could not confirm/);
    }

    writeSettings({ hooks: { PreToolUse: entry('pre-tool') } });
    const open = runHooksCheck(settingsPath(), env, AT_FLOOR);
    expect(open.status).toBe('fail');
    expect(open.message).toMatch(/never run/);
  });

  it('doctor Hooks check: the fail-closed note is scoped to the unresolved entry', async () => {
    const dead = path.join(tmpHome, 'no-such-dir', 'shieldcortex');
    const { runHooksCheck } = await import('../../cli/doctor.js');
    const env = { hasClaude: true, hasOpenClaw: false, hasVSCode: false, hasCodex: false, isHeadless: false };
    // The dead command has no onFailure; a different, resolving-or-not entry
    // with "block" must not turn the note into "blocks every tool call".
    writeSettings({
      hooks: {
        PreToolUse: [
          { matcher: '*', hooks: [{ type: 'command', command: `${dead} hook pre-tool`, timeout: 30 }] },
          { matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', async: true } as Hook] },
        ],
      },
    });
    // Pinned: the bare entry resolves, only the dead path does not (no global install assumed).
    const r = runHooksCheck(settingsPath(), env, AT_FLOOR, (c) => !c.startsWith(dead));
    expect(r.status).toBe('fail');
    expect(r.message).toMatch(/never run/);
    expect(r.message).not.toMatch(/blocks EVERY/);
  });

  it('doctor: "block" passes only on a Claude Code that applies it', async () => {
    writeSettings({
      hooks: {
        PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block' }] }],
      },
    });
    const { CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
    const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');
    const check = (c: ReturnType<typeof cli> | null, lockActive = false) =>
      runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: c, lockActive });

    const atFloor = check(AT_FLOOR);
    expect(atFloor.status).toBe('pass');
    expect(atFloor.message).toMatch(/fails closed.*2\.1\.295 per its changelog/);
    expect(atFloor.message).toMatch(/project, local and managed Claude Code settings.*are not inspected/);

    const below = check(cli('2.1.294'));
    expect(below.status).toBe('warn');
    expect(below.message).toMatch(/2\.1\.294 predates 2\.1\.295, the first build that applies it .*: fail-closed is not supported on this build/);
    expect(below.message).not.toMatch(/fails closed/);
    expect(below.fix).toMatch(/claude update/);

    const unreadable = check(cli(null));
    expect(unreadable.status).toBe('warn');
    expect(unreadable.message).toMatch(/unverified/);
    const absent = check(null);
    expect(absent.status).toBe('info');
    expect(absent.message).toMatch(/unverified/);

    expect(atFloor.message).toMatch(/actionGuard\.enabled:false turns the guard off while the hook can still start/);
    const locked = check(AT_FLOOR, true);
    expect(locked.status).toBe('pass');
    expect(locked.message).toMatch(/policy lock pins the guard on/);
    expect(locked.message).not.toMatch(/turns the guard off while/);
  });

  it('doctor: an onFailure value Claude Code does not accept is a warning', async () => {
    writeSettings({
      hooks: {
        PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'Block' }] }],
      },
    });
    const { CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
    const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');
    const r = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
    expect(r.status).toBe('warn');
    expect(r.message).toMatch(/"Block", which is not a value Claude Code accepts/);
  });

  it.each([
    ['no type', { command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block' }, '*', /type is null/],
    ['async', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', async: true }, '*', /async/],
    ['scoped to one tool', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block' }, 'Bash', /matcher "Bash"/],
    ['another ShieldCortex subcommand', { type: 'command', command: 'shieldcortex hook session-start', timeout: 30, onFailure: 'block' }, '*', /not `shieldcortex hook pre-tool`/],
    // The installed Claude Code command-hook schema (2.1.336), one field at a time.
    ['asyncRewake', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', asyncRewake: true }, '*', /asyncRewake \(which implies async\)/],
    ['once', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', once: true }, '*', /sets once/],
    ['command-level filter', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', if: 'Bash(git *)' }, '*', /command-level filter/],
    ['exec form', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', args: [] }, '*', /exec form \(args\)/],
    // No policy and a bare command: setup must still not touch it.
    ['asyncRewake, no policy', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10, asyncRewake: true }, '*', /asyncRewake/],
    ['once, no policy', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10, once: true }, '*', /sets once/],
    ['filter, no policy', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10, if: 'Read' }, '*', /command-level filter/],
    ['exec form, no policy', { type: 'command', command: 'npx shieldcortex hook pre-tool', timeout: 10, args: ['x'] }, '*', /exec form/],
    ['async, no policy', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10, async: true }, '*', /async/],
    // A value the schema does not accept (null in an optional field included):
    // Claude Code does not load the hook at all.
    ['async null', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', async: null }, '*', /async is null, which Claude Code does not accept/],
    ['async as a string', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', async: 'false' }, '*', /async is "false", which Claude Code does not accept/],
    ['once null, no policy', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10, once: null }, '*', /once is null/],
    ['if null', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', if: null }, '*', /if is null/],
    ['args null', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', args: null }, '*', /args is null/],
    ['unknown shell', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', shell: 'zsh' }, '*', /shell is "zsh"/],
    ['statusMessage not a string', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', statusMessage: 5 }, '*', /statusMessage is 5/],
    ['empty rewakeMessage', { type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block', rewakeMessage: '' }, '*', /rewakeMessage is ""/],
  ])('an entry that would not run as the guard (%s) is warned about, left as written, and setup adds the canonical one after it', async (_label, hook, matcher, why) => {
    writeSettings({ hooks: { PreToolUse: [{ matcher, hooks: [hook as Hook] }] } });
    const { CANONICAL_HOOK_ON_FAILURE, setupHooks } = await hooksApi();
    const { runHookFailurePolicyCheck, runHooksCheck } = await import('../../cli/doctor.js');
    const env = { hasClaude: true, hasOpenClaw: false, hasVSCode: false, hasCodex: false, isHeadless: false };

    const r = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
    expect(r.status).toBe('warn');
    expect(r.message).toMatch(/would not run as the guard/);
    expect(r.message).toMatch(why);
    const hooksRow = runHooksCheck(settingsPath(), env, AT_FLOOR, () => true);
    expect(hooksRow.status).not.toBe('pass');
    expect(hooksRow.message).toMatch(/PreToolUse/);

    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const summary = setupHooks();
    const pre = readSettings().hooks!.PreToolUse!;
    expect(pre).toHaveLength(2);
    // Byte for byte as written: no onFailure, timeout, migration or path rewrite.
    expect(pre[0]).toEqual({ matcher, hooks: [hook] });
    expect(pre[1]).toMatchObject({ matcher: '*', hooks: [{ type: 'command', timeout: 30, onFailure: 'block' }] });
    expect(summary.ineffectiveLeft).toBe(1);
    expect(warn.mock.calls.map((c) => String(c[0])).join('\n')).toMatch(/left unchanged, and the canonical entry is added after it/);
    // With the canonical entry after it, doctor still does not go green.
    const after = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
    expect(after.status).toBe('warn');
    expect(after.message).toMatch(why);
  });

  it('repair paths: `repair` (and `doctor --repair`) heal policy drift on a wired host through the same reconcile', async () => {
    writeSettings({
      hooks: {
        PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10 }] }],
      },
    });
    jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
    const { runClaudeHookReconcilePass } = await import('../../cli/repair.js');
    expect(os.homedir()).toBe(tmpHome);
    await runClaudeHookReconcilePass(os.homedir());
    expect(cortex(readSettings(), 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
  });

  it('repair paths: a host with no ShieldCortex hook is not wired by repair', async () => {
    writeSettings({ hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'some-other-tool check' }] }] } });
    const before = fs.readFileSync(settingsPath(), 'utf-8');
    const { reconcileWiredClaudeHooks } = await hooksApi();
    expect(reconcileWiredClaudeHooks()).toBeNull();
    expect(fs.readFileSync(settingsPath(), 'utf-8')).toBe(before);
  });

  it('a run that only rewrites a bare command to an absolute path persists it', async () => {
    const { setupHooks } = await hooksApi();
    setupHooks();
    const s = readSettings();
    const canonicalCommand = cortex(s, 'PreToolUse')[0]!.command!;
    if (canonicalCommand === 'shieldcortex hook pre-tool') return; // no binary resolvable here: nothing to repair
    // Everything canonical except that every command is bare.
    for (const entries of Object.values(s.hooks ?? {})) {
      for (const e of entries) for (const h of e.hooks ?? []) {
        if (h.command?.includes('shieldcortex')) h.command = h.command.replace(/^.*shieldcortex['"]? /, 'shieldcortex ');
      }
    }
    writeSettings(s);
    expect(cortex(readSettings(), 'PreToolUse')[0]!.command).toBe('shieldcortex hook pre-tool');
    const summary = setupHooks();
    expect(cortex(readSettings(), 'PreToolUse')[0]!.command).toBe(canonicalCommand);
    // update's summary names that write; it does not say "all canonical".
    const { describeClaudeHookRun } = await import('../../cli/update.js');
    expect(summary.written).toBe(true);
    expect(describeClaudeHookRun(summary)).toMatch(/command path fix/);
  });

  describe('ownership: one rule for what ShieldCortex may change', () => {
    const lookalikes = {
      PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: '/opt/acme/bin/shieldcortex-audit.sh --check' }] }],
      SessionStart: [{ hooks: [{ type: 'command', command: 'acme-shieldcortex-report session-start', timeout: 2 }] }],
    };

    it('a foreign command that contains the product name, with no policy, stays byte-identical', async () => {
      writeSettings({ hooks: JSON.parse(JSON.stringify(lookalikes)) });
      jest.spyOn(console, 'warn').mockImplementation(() => {});
      const { setupHooks, isOwnedHookCommand } = await hooksApi();
      expect(isOwnedHookCommand('/opt/acme/bin/shieldcortex-audit.sh --check')).toBe(false);
      expect(isOwnedHookCommand('acme-shieldcortex-report session-start')).toBe(false);
      expect(isOwnedHookCommand('/usr/bin/shieldcortex hook pre-tool', 'pre-tool')).toBe(true);
      expect(isOwnedHookCommand('npx shieldcortex hook session-start')).toBe(true);
      setupHooks();
      const s = readSettings();
      expect(s.hooks!.PreToolUse![0]).toEqual(lookalikes.PreToolUse[0]);
      expect(s.hooks!.SessionStart![0]).toEqual(lookalikes.SessionStart[0]);
      // Setup wired the real hooks beside them (an explicit `setup claude`).
      expect(cortex(s, 'PreToolUse').some((h) => /hook pre-tool$/.test(h.command ?? ''))).toBe(true);
    });

    it('repair does not wire a home on a lookalike entry alone', async () => {
      writeSettings({ hooks: JSON.parse(JSON.stringify(lookalikes)) });
      const before = fs.readFileSync(settingsPath(), 'utf-8');
      const out: string[] = [];
      jest.spyOn(process.stdout, 'write').mockImplementation((c: string | Uint8Array) => { out.push(String(c)); return true; });
      const { reconcileWiredClaudeHooks } = await hooksApi();
      expect(reconcileWiredClaudeHooks()).toBeNull();
      const { runClaudeHookReconcilePass } = await import('../../cli/repair.js');
      expect(os.homedir()).toBe(tmpHome);
      await runClaudeHookReconcilePass(os.homedir());
      expect(out.join('')).toMatch(/not wired here/);
      expect(fs.readFileSync(settingsPath(), 'utf-8')).toBe(before);
      expect(fs.existsSync(`${settingsPath()}.bak-shieldcortex`)).toBe(false);
    });
  });

  describe('the settings target: only the requested home', () => {
    const OLD = { hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10 }] }] } };
    let roots: string[] = [];
    const root = (name: string): string => {
      const r = fs.mkdtempSync(path.join(os.tmpdir(), `sc-target-${name}-`));
      roots.push(r);
      return r;
    };
    /** A home with an old wired settings file and a sentinel beside it. */
    const seed = (home: string, sentinel: string): void => {
      fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
      fs.writeFileSync(path.join(home, '.claude', 'settings.json'), JSON.stringify(OLD, null, 2));
      fs.writeFileSync(path.join(home, '.claude', 'sentinel.txt'), sentinel);
    };
    const snapshot = (home: string): Record<string, string> => {
      const dir = path.join(home, '.claude');
      const out: Record<string, string> = {};
      for (const f of fs.readdirSync(dir).sort()) out[f] = fs.readFileSync(path.join(dir, f), 'utf-8');
      return out;
    };
    afterEach(() => {
      for (const r of roots) fs.rmSync(r, { recursive: true, force: true });
      roots = [];
      process.exitCode = undefined;
    });

    it('setup and repair change only the target home, never another root or the stubbed home', async () => {
      const a = root('a');
      const b = root('b');
      seed(a, 'sentinel-a');
      seed(b, 'sentinel-b');
      seed(tmpHome, 'sentinel-home');
      const bBefore = snapshot(b);
      const homeBefore = snapshot(tmpHome);
      jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
      const mod = await import('../settings-hooks.js');
      mod.setupHooks(mod.claudeSettingsTarget(a));
      const { runClaudeHookReconcilePass } = await import('../../cli/repair.js');
      await runClaudeHookReconcilePass(a);
      const aSettings = JSON.parse(fs.readFileSync(path.join(a, '.claude', 'settings.json'), 'utf-8')) as Settings;
      expect(cortex(aSettings, 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
      expect(fs.readFileSync(path.join(a, '.claude', 'sentinel.txt'), 'utf-8')).toBe('sentinel-a');
      expect(snapshot(b)).toEqual(bBefore);
      expect(snapshot(tmpHome)).toEqual(homeBefore);
    });

    it('standalone repair on a freshly seeded target changes only that target', async () => {
      const c = root('c');
      const b = root('b');
      seed(c, 'sentinel-c');
      seed(b, 'sentinel-b');
      seed(tmpHome, 'sentinel-home');
      const bBefore = snapshot(b);
      const homeBefore = snapshot(tmpHome);
      jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
      const { runClaudeHookReconcilePass } = await import('../../cli/repair.js');
      await runClaudeHookReconcilePass(c);
      const cSettings = JSON.parse(fs.readFileSync(path.join(c, '.claude', 'settings.json'), 'utf-8')) as Settings;
      expect(cortex(cSettings, 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
      expect(fs.readFileSync(path.join(c, '.claude', 'sentinel.txt'), 'utf-8')).toBe('sentinel-c');
      expect(snapshot(b)).toEqual(bBefore);
      expect(snapshot(tmpHome)).toEqual(homeBefore);
    });

    it('link policy: a linked .claude or settings.json that leaves the home is refused, and nothing is written', async () => {
      const a = root('a');
      const b = root('b');
      seed(b, 'sentinel-b');
      const bBefore = snapshot(b);
      const mod = await import('../settings-hooks.js');
      const out: string[] = [];
      jest.spyOn(process.stdout, 'write').mockImplementation((c: string | Uint8Array) => { out.push(String(c)); return true; });
      const { runClaudeHookReconcilePass } = await import('../../cli/repair.js');

      // A linked parent directory pointing at another home.
      fs.symlinkSync(path.join(b, '.claude'), path.join(a, '.claude'));
      expect(() => mod.claudeSettingsTarget(a)).toThrow(mod.ClaudeSettingsTargetError);
      expect(() => mod.claudeSettingsTarget(a)).toThrow(/outside/);
      await runClaudeHookReconcilePass(a);
      expect(out.join('')).toMatch(/could not reconcile — Claude settings target/);
      expect(process.exitCode).toBe(1);
      expect(snapshot(b)).toEqual(bBefore);

      // A linked settings file pointing at another home.
      fs.unlinkSync(path.join(a, '.claude'));
      fs.mkdirSync(path.join(a, '.claude'));
      fs.symlinkSync(path.join(b, '.claude', 'settings.json'), path.join(a, '.claude', 'settings.json'));
      expect(() => mod.claudeSettingsTarget(a)).toThrow(/outside/);

      // A link that does not resolve.
      fs.unlinkSync(path.join(a, '.claude', 'settings.json'));
      fs.symlinkSync(path.join(a, 'nowhere.json'), path.join(a, '.claude', 'settings.json'));
      expect(() => mod.claudeSettingsTarget(a)).toThrow(/does not resolve/);

      // Not an absolute home.
      expect(() => mod.claudeSettingsTarget('relative/home')).toThrow(/absolute path/);
      expect(snapshot(b)).toEqual(bBefore);
    });

    it('link policy: a linked .claude that stays inside the home is used', async () => {
      const a = root('a');
      const inner = path.join(a, 'dotfiles', 'claude');
      fs.mkdirSync(inner, { recursive: true });
      fs.writeFileSync(path.join(inner, 'settings.json'), JSON.stringify(OLD, null, 2));
      fs.symlinkSync(inner, path.join(a, '.claude'));
      const mod = await import('../settings-hooks.js');
      mod.setupHooks(mod.claudeSettingsTarget(a));
      const healed = JSON.parse(fs.readFileSync(path.join(inner, 'settings.json'), 'utf-8')) as Settings;
      expect(cortex(healed, 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
      expect(fs.lstatSync(path.join(a, '.claude')).isSymbolicLink()).toBe(true);
    });
  });

  describe('contained writes: backup and staging never write through an existing name', () => {
    const OLD = { hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 10 }] }] } };
    let roots: string[] = [];
    const root = (name: string): string => {
      const r = fs.mkdtempSync(path.join(os.tmpdir(), `sc-contain-${name}-`));
      roots.push(r);
      return r;
    };
    afterEach(() => {
      for (const r of roots) fs.rmSync(r, { recursive: true, force: true });
      roots = [];
    });
    /** A home with an old wired settings file, and a sentinel file in another root. */
    const fixture = () => {
      const home = root('home');
      const outside = root('outside');
      fs.mkdirSync(path.join(home, '.claude'));
      fs.writeFileSync(path.join(home, '.claude', 'settings.json'), JSON.stringify(OLD, null, 2));
      const sentinel = path.join(outside, 'sentinel.txt');
      fs.writeFileSync(sentinel, 'outside-sentinel');
      return { home, sentinel, dir: path.join(home, '.claude') };
    };

    it('a backup name that is a link out of the home is replaced by a regular file; the outside file is untouched', async () => {
      const { home, sentinel, dir } = fixture();
      const before = fs.readFileSync(path.join(dir, 'settings.json'), 'utf-8');
      fs.symlinkSync(sentinel, path.join(dir, 'settings.json.bak-shieldcortex'));
      const mod = await import('../settings-hooks.js');
      mod.setupHooks(mod.claudeSettingsTarget(home));
      expect(fs.readFileSync(sentinel, 'utf-8')).toBe('outside-sentinel');
      const backup = path.join(dir, 'settings.json.bak-shieldcortex');
      expect(fs.lstatSync(backup).isFile()).toBe(true);
      expect(fs.readFileSync(backup, 'utf-8')).toBe(before);
      expect(cortex(JSON.parse(fs.readFileSync(path.join(dir, 'settings.json'), 'utf-8')), 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
    });

    it('the old fixed staging name, linked out of the home, is never opened; no staging file is left behind', async () => {
      const { home, sentinel, dir } = fixture();
      fs.symlinkSync(sentinel, path.join(dir, 'settings.json.tmp-shieldcortex'));
      const mod = await import('../settings-hooks.js');
      mod.setupHooks(mod.claudeSettingsTarget(home));
      expect(fs.readFileSync(sentinel, 'utf-8')).toBe('outside-sentinel');
      expect(fs.lstatSync(path.join(dir, 'settings.json.tmp-shieldcortex')).isSymbolicLink()).toBe(true);
      expect(fs.lstatSync(path.join(dir, 'settings.json')).isFile()).toBe(true);
      expect(fs.readdirSync(dir).sort()).toEqual(['settings.json', 'settings.json.bak-shieldcortex', 'settings.json.tmp-shieldcortex']);
    });

    it('a pre-created staging name is refused (created exclusively), and nothing is written', async () => {
      const { sentinel, dir } = fixture();
      const before = fs.readFileSync(path.join(dir, 'settings.json'), 'utf-8');
      fs.symlinkSync(sentinel, path.join(dir, 'pre-created-staging'));
      const { writeJsonFileContained } = await import('../json-config.js');
      expect(() => writeJsonFileContained(
        { file: path.join(dir, 'settings.json'), backup: path.join(dir, 'settings.json.bak-shieldcortex'), stagingName: 'pre-created-staging' },
        { replaced: true },
      )).toThrow(/EEXIST/);
      expect(fs.readFileSync(sentinel, 'utf-8')).toBe('outside-sentinel');
      expect(fs.readFileSync(path.join(dir, 'settings.json'), 'utf-8')).toBe(before);
      expect(fs.lstatSync(path.join(dir, 'pre-created-staging')).isSymbolicLink()).toBe(true);
    });

    it('a settings.json link inside the home is kept: the file it points at is written', async () => {
      const { home, dir } = fixture();
      const real = path.join(home, 'dotfiles', 'claude-settings.json');
      fs.mkdirSync(path.dirname(real));
      fs.renameSync(path.join(dir, 'settings.json'), real);
      const before = fs.readFileSync(real, 'utf-8');
      fs.symlinkSync(real, path.join(dir, 'settings.json'));
      const mod = await import('../settings-hooks.js');
      mod.setupHooks(mod.claudeSettingsTarget(home));
      expect(fs.lstatSync(path.join(dir, 'settings.json')).isSymbolicLink()).toBe(true);
      expect(fs.realpathSync(path.join(dir, 'settings.json'))).toBe(fs.realpathSync(real));
      expect(cortex(JSON.parse(fs.readFileSync(real, 'utf-8')), 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
      expect(fs.readFileSync(path.join(dir, 'settings.json.bak-shieldcortex'), 'utf-8')).toBe(before);
      expect(fs.readdirSync(path.dirname(real))).toEqual(['claude-settings.json']);
    });

    it('the home is pinned: a home replaced after the target was built is refused, and nothing is written', async () => {
      const base = root('pin');
      const home = path.join(base, 'home');
      fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
      fs.writeFileSync(path.join(home, '.claude', 'settings.json'), JSON.stringify(OLD, null, 2));
      const mod = await import('../settings-hooks.js');
      const target = mod.claudeSettingsTarget(home);
      fs.renameSync(home, path.join(base, 'home-before'));
      fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
      fs.writeFileSync(path.join(home, '.claude', 'settings.json'), JSON.stringify(OLD, null, 2));
      const replaced = fs.readFileSync(path.join(home, '.claude', 'settings.json'), 'utf-8');
      expect(() => mod.setupHooks(target)).toThrow(/changed since this run began/);
      expect(fs.readFileSync(path.join(home, '.claude', 'settings.json'), 'utf-8')).toBe(replaced);
      expect(fs.readdirSync(path.join(home, '.claude'))).toEqual(['settings.json']);
    });

    it('the home is pinned for reads too: a home replaced after the target was built is not opened', async () => {
      const base = root('pin-read');
      const home = path.join(base, 'home');
      fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
      const mod = await import('../settings-hooks.js');
      const target = mod.claudeSettingsTarget(home);
      fs.renameSync(home, path.join(base, 'home-before'));
      fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
      // The replacement is wired: reading it would answer 'wired'.
      const replacement = path.join(home, '.claude', 'settings.json');
      fs.writeFileSync(replacement, JSON.stringify(OLD, null, 2));
      const reads = jest.spyOn(fs, 'readFileSync');
      expect(() => mod.checkedSettingsFile(target)).toThrow(/changed since this run began; nothing was read or written/);
      expect(mod.claudeHooksWiredState(target)).toBe('unreadable');
      expect(() => mod.setupHooks(target)).toThrow(/changed since this run began/);
      const opened = reads.mock.calls.map((c) => String(c[0]));
      expect(opened.filter((p) => p.startsWith(base))).toEqual([]);
    });

    it('a backup name that is the settings file itself is refused before either is touched; the old contents survive', async () => {
      const { home, dir } = fixture();
      const settings = path.join(dir, 'settings.json');
      const backup = path.join(dir, 'settings.json.bak-shieldcortex');
      // An in-home settings.json link (allowed) whose file is the backup name.
      fs.renameSync(settings, backup);
      fs.symlinkSync(backup, settings);
      const before = fs.readFileSync(backup, 'utf-8');
      const mod = await import('../settings-hooks.js');
      const target = mod.claudeSettingsTarget(home);
      expect(() => mod.setupHooks(target)).toThrow(/is the same file, so no backup could be kept; nothing was written/);
      expect(fs.readFileSync(backup, 'utf-8')).toBe(before);
      expect(fs.lstatSync(settings).isSymbolicLink()).toBe(true);
      expect(fs.readdirSync(dir).sort()).toEqual(['settings.json', 'settings.json.bak-shieldcortex']);
    });

    it('a directory at the backup name does not stop a fresh install, which writes no backup', async () => {
      const home = root('fresh');
      const dir = path.join(home, '.claude');
      fs.mkdirSync(path.join(dir, 'settings.json.bak-shieldcortex'), { recursive: true });
      const mod = await import('../settings-hooks.js');
      mod.setupHooks(mod.claudeSettingsTarget(home));
      expect(cortex(JSON.parse(fs.readFileSync(path.join(dir, 'settings.json'), 'utf-8')), 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
      expect(fs.lstatSync(path.join(dir, 'settings.json.bak-shieldcortex')).isDirectory()).toBe(true);
    });

    it('a directory at the backup name is refused with a plain message, and nothing is written', async () => {
      const { home, dir } = fixture();
      const before = fs.readFileSync(path.join(dir, 'settings.json'), 'utf-8');
      fs.mkdirSync(path.join(dir, 'settings.json.bak-shieldcortex'));
      const mod = await import('../settings-hooks.js');
      expect(() => mod.setupHooks(mod.claudeSettingsTarget(home))).toThrow(/is a directory, so no backup can be kept there/);
      expect(fs.readFileSync(path.join(dir, 'settings.json'), 'utf-8')).toBe(before);
      expect(fs.readdirSync(dir).sort()).toEqual(['settings.json', 'settings.json.bak-shieldcortex']);
    });
  });

  describe('disableAllHooks in the inspected file', () => {
    it('a canonical file that sets disableAllHooks: true is configured but disabled: doctor does not pass, setup and repair leave it as it is', async () => {
      const { setupHooks, CANONICAL_HOOK_ON_FAILURE, reconcileWiredClaudeHooks } = await hooksApi();
      setupHooks();
      const s = readSettings() as Settings & { disableAllHooks?: unknown };
      s.disableAllHooks = true;
      writeSettings(s);
      const before = fs.readFileSync(settingsPath(), 'utf-8');
      const { runHookFailurePolicyCheck, runHooksCheck } = await import('../../cli/doctor.js');
      const env = { hasClaude: true, hasOpenClaw: false, hasVSCode: false, hasCodex: false, isHeadless: false };

      const row = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
      expect(row.status).toBe('fail');
      expect(row.message).toMatch(/configured but disabled: .* sets disableAllHooks: true/);
      // The switch comes first, whether or not the commands resolve on this
      // host (the resolver is injected: no global install is assumed).
      const resolving = runHooksCheck(settingsPath(), env, AT_FLOOR, () => true);
      expect(resolving.status).toBe('warn');
      expect(resolving.message).toMatch(/switched off/);
      expect(resolving.message).not.toMatch(/do not resolve|DO NOT RESOLVE|blocks EVERY/);
      const unresolved = runHooksCheck(settingsPath(), env, AT_FLOOR, () => false);
      expect(unresolved.status).toBe('warn');
      expect(unresolved.message).toMatch(/switched off: .* runs none of them; \d+ of them also do not resolve \(.*PreToolUse.*\), which matters only once hooks are back on/);
      expect(unresolved.message).not.toMatch(/blocks EVERY|DO NOT RESOLVE/);
      expect(unresolved.fix).toMatch(/Before that, run `shieldcortex setup claude`/);

      const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
      const summary = setupHooks();
      expect(summary.written).toBe(false);
      expect(summary.hooksSwitchedOff).toBe(true);
      expect(warn.mock.calls.map((c) => String(c[0])).join('\n')).toMatch(/disableAllHooks: true, so Claude Code runs no hook from it; ShieldCortex leaves that setting as it is/);
      expect(reconcileWiredClaudeHooks()!.written).toBe(false);
      expect(fs.readFileSync(settingsPath(), 'utf-8')).toBe(before);
    });

    it('setup on a file with only disableAllHooks: true keeps it, and doctor still does not pass', async () => {
      writeSettings({ disableAllHooks: true } as Settings);
      jest.spyOn(console, 'warn').mockImplementation(() => {});
      const { setupHooks, CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
      setupHooks();
      expect((readSettings() as { disableAllHooks?: unknown }).disableAllHooks).toBe(true);
      const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');
      expect(runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR }).status).toBe('fail');
    });

    it('a malformed disableAllHooks is reported, never attested', async () => {
      const { setupHooks, CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
      setupHooks();
      const s = readSettings() as Settings & { disableAllHooks?: unknown };
      s.disableAllHooks = 'yes';
      writeSettings(s);
      const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');
      const row = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
      expect(row.status).toBe('fail');
      expect(row.message).toMatch(/disableAllHooks to "yes", which Claude Code does not accept/);

      // The Hooks row reports the value as it is and makes no claim about
      // whether or when the hooks run, whichever way the commands resolve
      // (the resolver is injected: no global install is assumed).
      const { runHooksCheck } = await import('../../cli/doctor.js');
      const env = { hasClaude: true, hasOpenClaw: false, hasVSCode: false, hasCodex: false, isHeadless: false };
      const resolving = runHooksCheck(settingsPath(), env, AT_FLOOR, () => true);
      expect(resolving.status).toBe('warn');
      expect(resolving.message).toMatch(/sets disableAllHooks to "yes", which Claude Code does not accept \(true or false\), so doctor cannot tell whether they run$/);
      expect(resolving.message).not.toMatch(/resolve|back on|switched off|runs none|blocks EVERY/);
      expect(resolving.fix).toMatch(/Set disableAllHooks in .* to true or false, or remove it, by hand/);
      expect(resolving.fix).not.toMatch(/back on|setup claude/);
      const unresolved = runHooksCheck(settingsPath(), env, AT_FLOOR, () => false);
      expect(unresolved.status).toBe('warn');
      expect(unresolved.message).toMatch(/sets disableAllHooks to "yes", which Claude Code does not accept \(true or false\); \d+ of them do not resolve \(.*PreToolUse.*\)$/);
      expect(unresolved.message).not.toMatch(/back on|cannot tell|switched off|runs none|never run|blocks EVERY|DO NOT RESOLVE/);
      expect(unresolved.fix).toMatch(/Set disableAllHooks in .* to true or false, or remove it, by hand; .*\. Separately, run `shieldcortex setup claude`/);
      expect(unresolved.fix).not.toMatch(/back on|Before that/);
    });
  });

  describe('field values and duplicates', () => {
    it.each([['a string', '30'], ['zero', 0], ['null', null]])('a timeout that is %s is not attested, and setup restores it', async (_label, timeout) => {
      writeSettings({ hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: timeout as number, onFailure: 'block' }] }] } });
      const { setupHooks, CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
      const { runHookFailurePolicyCheck, checkHookTimeouts } = await import('../../cli/doctor.js');
      const row = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
      expect(row.status).toBe('warn');
      expect(row.message).toMatch(/its timeout is .*, which Claude Code does not accept/);
      const timeouts = await checkHookTimeouts();
      expect(timeouts.status).toBe('warn');
      expect(timeouts.message).toMatch(/not a value Claude Code accepts/);
      setupHooks();
      expect(cortex(readSettings(), 'PreToolUse')).toHaveLength(1);
      expect(cortex(readSettings(), 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
      expect(runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR }).status).toBe('pass');
    });

    it('a later same-command entry that would not run as the guard replaces it: doctor fails, and setup adds the canonical entry after it', async () => {
      const { setupHooks, CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
      setupHooks();
      const s = readSettings();
      const guard = cortex(s, 'PreToolUse')[0]!;
      const duplicate = { ...guard, async: true };
      s.hooks!.PreToolUse!.push({ matcher: '*', hooks: [duplicate] });
      writeSettings(s);
      const { runHookFailurePolicyCheck, runHooksCheck } = await import('../../cli/doctor.js');
      const env = { hasClaude: true, hasOpenClaw: false, hasVSCode: false, hasCodex: false, isHeadless: false };
      const row = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
      expect(row.status).toBe('fail');
      expect(row.message).toMatch(/is replaced: a later entry with the same command replaces it.*async/);
      expect(runHooksCheck(settingsPath(), env, AT_FLOOR, () => true).status).not.toBe('pass');

      jest.spyOn(console, 'warn').mockImplementation(() => {});
      setupHooks();
      const pre = readSettings().hooks!.PreToolUse!;
      expect(pre).toHaveLength(3);
      expect(pre[1]).toEqual({ matcher: '*', hooks: [duplicate] });
      expect(pre[2]).toMatchObject({ matcher: '*', hooks: [{ command: guard.command, timeout: 30, onFailure: 'block' }] });
      const after = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
      expect(after.status).toBe('warn');
      expect(after.message).toMatch(/the guard entry runs, but another .* it does not replace the guard entry/);
    });

    it('an earlier same-command duplicate does not replace the guard: doctor warns, setup changes nothing', async () => {
      const { setupHooks, CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
      setupHooks();
      const s = readSettings();
      const guard = cortex(s, 'PreToolUse')[0]!;
      s.hooks!.PreToolUse!.unshift({ matcher: '*', hooks: [{ ...guard, once: true }] });
      writeSettings(s);
      const before = fs.readFileSync(settingsPath(), 'utf-8');
      const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');
      const row = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
      expect(row.status).toBe('warn');
      expect(row.message).toMatch(/does not replace the guard entry/);
      expect(setupHooks().written).toBe(false);
      expect(fs.readFileSync(settingsPath(), 'utf-8')).toBe(before);
    });

    it.each([
      ['statusMessage: 5', { statusMessage: 5 }],
      ['async: "false"', { async: 'false' }],
      ['shell: "zsh"', { shell: 'zsh' }],
      ['timeout: 0', { timeout: 0 }],
    ])('a later same-command entry Claude Code does not load (%s) does not replace the guard: doctor warns, setup adds nothing', async (_label, extra) => {
      const { setupHooks, CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
      setupHooks();
      const s = readSettings();
      const guard = cortex(s, 'PreToolUse')[0]!;
      s.hooks!.PreToolUse!.push({ matcher: '*', hooks: [{ ...guard, ...extra }] });
      writeSettings(s);
      const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');
      const row = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
      expect(row.status).not.toBe('fail');
      expect(row.message).not.toMatch(/is replaced/);
      jest.spyOn(console, 'warn').mockImplementation(() => {});
      setupHooks();
      expect(readSettings().hooks!.PreToolUse!.length).toBe(2);
    });

    it('a settings file that does not parse is not attested: the fail-closed row warns', async () => {
      fs.mkdirSync(path.dirname(settingsPath()), { recursive: true });
      fs.writeFileSync(settingsPath(), '{ "hooks": ');
      const { CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
      const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');
      const row = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
      expect(row.status).toBe('warn');
      expect(row.message).toMatch(/not attested: .* could not be read as JSON/);
    });

    it('the pass names the case where Claude Code skips this file due to a settings error', async () => {
      const { setupHooks, CANONICAL_HOOK_ON_FAILURE } = await hooksApi();
      setupHooks();
      const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');
      const row = runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR });
      expect(row.status).toBe('pass');
      expect(row.message).toMatch(/If Claude Code skips this file due to a settings error, the guard does not run/);
    });

    it('a lookalike beside the canonical entry is neither reported nor attested against: doctor passes', async () => {
      writeSettings({ hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: '/opt/shieldcortex-tools/audit.sh' }] }] } });
      const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
      const { setupHooks, CANONICAL_HOOK_ON_FAILURE, inspectPreToolUseHooks } = await hooksApi();
      expect(inspectPreToolUseHooks(readSettings())).toEqual([]);
      setupHooks();
      expect(warn.mock.calls.map((c) => String(c[0])).join('\n')).not.toMatch(/Remove the old one by hand/);
      const { runHookFailurePolicyCheck } = await import('../../cli/doctor.js');
      expect(runHookFailurePolicyCheck(settingsPath(), CANONICAL_HOOK_ON_FAILURE, { cli: AT_FLOOR }).status).toBe('pass');
    });
  });

  describe('the "already wired" decision for update and doctor --repair', () => {
    const sessionStartOnly = (): Settings => ({ hooks: { SessionStart: [{ hooks: [{ type: 'command', command: 'shieldcortex hook session-start', timeout: 5 }] }] } });
    const lookalikeOnly = (): Settings => ({ hooks: { SessionStart: [{ hooks: [{ type: 'command', command: 'acme-shieldcortex-report session-start' }] }] } });
    const quietStdout = () => jest.spyOn(process.stdout, 'write').mockImplementation(() => true);

    it('a file with only an owned SessionStart entry: the display detector says unwired, update heals it', async () => {
      writeSettings(sessionStartOnly());
      quietStdout();
      const { scanHostTable } = await import('../host-table.js');
      expect(scanHostTable(tmpHome).rows.find((r) => r.id === 'claude')?.wired).toBe(false);
      const { stepClaudeHooks } = await import('../../cli/update.js');
      const result = await stepClaudeHooks(os.homedir());
      expect(result.status).toBe('ok');
      expect(cortex(readSettings(), 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
    });

    it('a file with only an owned SessionStart entry: doctor --repair heals it', async () => {
      writeSettings(sessionStartOnly());
      const { doctorReconcileClaudeHooks } = await import('../../cli/doctor.js');
      expect(os.homedir()).toBe(tmpHome);
      const r = doctorReconcileClaudeHooks(os.homedir());
      expect(r.ran).toBe(true);
      expect(r.line).toMatch(/reconciled in/);
      expect(cortex(readSettings(), 'PreToolUse')[0]).toMatchObject({ timeout: 30, onFailure: 'block' });
    });

    it.each([['a lookalike only', lookalikeOnly], ['no hooks at all', (): Settings => ({})]])('%s: update and doctor --repair leave it to the consent flow', async (_label, fixture) => {
      writeSettings(fixture());
      const before = fs.readFileSync(settingsPath(), 'utf-8');
      quietStdout();
      const { stepClaudeHooks } = await import('../../cli/update.js');
      expect((await stepClaudeHooks(os.homedir())).status).toBe('skip');
      const { doctorReconcileClaudeHooks } = await import('../../cli/doctor.js');
      expect(doctorReconcileClaudeHooks(os.homedir())).toEqual({ ran: false, line: null });
      expect(fs.readFileSync(settingsPath(), 'utf-8')).toBe(before);
      expect(fs.existsSync(`${settingsPath()}.bak-shieldcortex`)).toBe(false);
    });
  });

  describe('doctor settings rows: every other lookup first, then the check, then the open', () => {
    /** Records the order of the row's lookups and of its read of the settings file. */
    function recorder() {
      const order: string[] = [];
      const realRead = fs.readFileSync;
      jest.spyOn(fs, 'readFileSync').mockImplementation(((p: fs.PathOrFileDescriptor, o?: unknown) => {
        if (String(p) === settingsPath() && order[order.length - 1] !== 'open') order.push('open');
        return (realRead as (p: fs.PathOrFileDescriptor, o?: unknown) => string | Buffer)(p, o);
      }) as typeof fs.readFileSync);
      const readOrder = () => order;
      const settingsPathLookup = (label: string) => {
        order.push('check');
        expect(label).toMatch(/Hook/);
        return { path: settingsPath() };
      };
      return { order, readOrder, settingsPathLookup };
    }

    it('the Hooks row resolves the environment and the Claude Code version before it checks the path', async () => {
      const { setupHooks } = await hooksApi();
      setupHooks();
      const { checkHooks } = await import('../../cli/doctor.js');
      const r = recorder();
      const row = await checkHooks({
        environment: () => { r.order.push('environment'); return { hasClaude: true, hasOpenClaw: false, hasVSCode: false, hasCodex: false, isHeadless: false }; },
        claudeCode: () => { r.order.push('version'); return AT_FLOOR; },
        settingsPath: r.settingsPathLookup,
      });
      expect(row.label).toBe('Hooks');
      expect(r.readOrder()).toEqual(['environment', 'version', 'check', 'open']);
    });

    it('the fail-closed row loads its module and resolves the version before it checks the path', async () => {
      const { setupHooks } = await hooksApi();
      setupHooks();
      const { checkHookFailurePolicy } = await import('../../cli/doctor.js');
      const r = recorder();
      const row = await checkHookFailurePolicy({
        settingsHooks: async () => { r.order.push('import'); return import('../settings-hooks.js'); },
        claudeCode: () => { r.order.push('version'); return AT_FLOOR; },
        settingsPath: r.settingsPathLookup,
      });
      expect(row.status).toBe('pass');
      expect(r.readOrder()).toEqual(['import', 'version', 'check', 'open']);
    });

    it('the timeout row checks the path after its awaited import', async () => {
      const { setupHooks } = await hooksApi();
      setupHooks();
      const { checkHookTimeouts } = await import('../../cli/doctor.js');
      const r = recorder();
      const row = await checkHookTimeouts({
        settingsHooks: async () => { r.order.push('import'); return import('../settings-hooks.js'); },
        settingsPath: r.settingsPathLookup,
      });
      expect(row.status).toBe('pass');
      expect(r.readOrder()).toEqual(['import', 'check', 'open']);
    });
  });

  describe('readers and companion state follow the target', () => {
    it('doctor\'s timeout and auto-memory readers refuse a .claude link out of the home instead of reading through it', async () => {
      const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-readers-outside-'));
      try {
        fs.mkdirSync(path.join(outside, '.claude'));
        fs.writeFileSync(path.join(outside, '.claude', 'settings.json'), JSON.stringify({
          hooks: { Stop: [{ hooks: [{ type: 'command', command: 'shieldcortex hook stop', timeout: 1 }] }] },
        }));
        fs.symlinkSync(path.join(outside, '.claude'), path.join(tmpHome, '.claude'));
        const { checkHookTimeouts, checkAutoMemoryHooks } = await import('../../cli/doctor.js');
        const timeouts = await checkHookTimeouts();
        expect(timeouts.status).toBe('warn');
        expect(timeouts.message).toMatch(/outside/);
        const rows = await checkAutoMemoryHooks();
        expect(rows.map((r) => r.message).join('\n')).not.toMatch(/wired/);
      } finally {
        fs.rmSync(outside, { recursive: true, force: true });
      }
    });

    it('a target that is not this process\'s own home keeps an opted-in SessionEnd entry and does not touch ShieldCortex\'s own config', async () => {
      const other = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-companion-'));
      try {
        fs.mkdirSync(path.join(other, '.claude'));
        const sessionEnd = { hooks: [{ type: 'command', command: 'shieldcortex hook session-end', timeout: 10 }] };
        fs.writeFileSync(path.join(other, '.claude', 'settings.json'), JSON.stringify({ hooks: { SessionEnd: [sessionEnd] } }));
        // This process's own config says SessionEnd is off.
        fs.writeFileSync(path.join(tmpScDir, 'config.json'), JSON.stringify({ autoMemory: { enableSessionEnd: false } }));
        const configBefore = fs.readFileSync(path.join(tmpScDir, 'config.json'), 'utf-8');
        const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
        const mod = await import('../settings-hooks.js');
        mod.setupHooks(mod.claudeSettingsTarget(other), { stopHook: true });
        const written = JSON.parse(fs.readFileSync(path.join(other, '.claude', 'settings.json'), 'utf-8')) as Settings;
        expect(written.hooks!.SessionEnd).toEqual([sessionEnd]);
        expect(fs.readFileSync(path.join(tmpScDir, 'config.json'), 'utf-8')).toBe(configBefore);
        expect(warn.mock.calls.map((c) => String(c[0])).join('\n')).toMatch(/autoMemory gates live in ShieldCortex's own config/);
        // Asking for ownState on a home that is not os.homedir() is ignored.
        const asked = mod.claudeSettingsTarget(other, { ownState: true });
        expect(asked.ownState).toBe(false);
        mod.setupHooks(asked);
        expect((JSON.parse(fs.readFileSync(path.join(other, '.claude', 'settings.json'), 'utf-8')) as Settings).hooks!.SessionEnd).toEqual([sessionEnd]);
        expect(fs.readFileSync(path.join(tmpScDir, 'config.json'), 'utf-8')).toBe(configBefore);
        // The same file as this process's own home: the preference applies.
        jest.spyOn(os, 'homedir').mockReturnValue(other);
        expect(os.homedir()).toBe(other);
        const own = mod.claudeSettingsTarget(other, { ownState: true });
        expect(own.ownState).toBe(true);
        mod.setupHooks(own);
        expect((JSON.parse(fs.readFileSync(path.join(other, '.claude', 'settings.json'), 'utf-8')) as Settings).hooks!.SessionEnd).toBeUndefined();
      } finally {
        fs.rmSync(other, { recursive: true, force: true });
      }
    });
  });

  describe('update summary', () => {
    const none = { added: 0, migrated: 0, removed: 0, timeoutsUpdated: 0, failurePoliciesUpdated: 0, repairedExisting: 0, ineffectiveLeft: 0, written: false, hooksSwitchedOff: false };
    it('names a path-only write instead of "all canonical"', async () => {
      const { describeClaudeHookRun } = await import('../../cli/update.js');
      expect(describeClaudeHookRun(none)).toBe('all canonical');
      expect(describeClaudeHookRun({ ...none, repairedExisting: 1, written: true })).toBe('1 command path fix');
      expect(describeClaudeHookRun({ ...none, written: true })).toBe('settings rewritten');
      expect(describeClaudeHookRun({ ...none, ineffectiveLeft: 1 })).toMatch(/ineffective PreToolUse entry left unchanged/);
      expect(describeClaudeHookRun({ ...none, hooksSwitchedOff: true })).toBe('all canonical; the file sets disableAllHooks, so no hook from it runs (left as it is)');
    });
  });
});
