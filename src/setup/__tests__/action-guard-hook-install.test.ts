import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * PreToolUse action-guard wiring (P1/WS1 carry-over to Claude Code).
 *
 * Locks two contracts:
 *  1. `setupHooks()` installs a PreToolUse entry with a wildcard matcher and
 *     the `shieldcortex hook pre-tool` command — so `shieldcortex install` /
 *     `update` wire the guard by default (enforce-by-default carry-over).
 *  2. The `shieldcortex hook pre-tool` CLI path dispatches to the script —
 *     drift between BUILT_IN_HOOKS and settings-hooks is the #23 failure class.
 */

describe('action-guard hook install (PreToolUse)', () => {
  let tmpHome: string;
  let tmpScDir: string;
  let originalEnv: NodeJS.ProcessEnv;

  beforeEach(() => {
    tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-ag-home-'));
    tmpScDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-ag-scdir-'));
    originalEnv = { ...process.env };
    process.env.HOME = tmpHome;
    process.env.USERPROFILE = tmpHome;
    process.env.SHIELDCORTEX_CONFIG_DIR = tmpScDir;
    const guardOn = JSON.stringify({ actionGuard: { enabled: true, enforce: true } });
    fs.mkdirSync(path.join(tmpHome, '.shieldcortex'), { recursive: true });
    fs.writeFileSync(path.join(tmpHome, '.shieldcortex', 'config.json'), guardOn);
    // #501: the PreToolUse hook honours SHIELDCORTEX_CONFIG_DIR now, like every
    // other reader, so the fixture has to put the config where the product
    // actually looks. Writing only the HOME copy left this suite passing on the
    // AMBIENT ~/.shieldcortex of whatever machine ran it — green on a developer
    // box with the guard on, and green for the wrong reason.
    fs.writeFileSync(path.join(tmpScDir, 'config.json'), guardOn);
    jest.resetModules();
    jest.spyOn(console, 'log').mockImplementation(() => {});
  });

  afterEach(() => {
    process.env = originalEnv;
    try { fs.rmSync(tmpHome, { recursive: true, force: true }); } catch { /* ignore */ }
    try { fs.rmSync(tmpScDir, { recursive: true, force: true }); } catch { /* ignore */ }
    jest.restoreAllMocks();
  });

  function readSettings(): Record<string, any> {
    return JSON.parse(fs.readFileSync(path.join(tmpHome, '.claude', 'settings.json'), 'utf-8'));
  }

  it('setupHooks installs PreToolUse with a wildcard matcher and the pre-tool command', async () => {
    // jest virtualizes process.env, so a HOME swap is invisible to the native
    // os.homedir() — the spy is the repo's established redirection seam (see
    // hook-timeout-reconcile.test.ts). Without it this test writes to the REAL
    // ~/.claude/settings.json.
    jest.spyOn(os, 'homedir').mockReturnValue(tmpHome);
    // HOME isolation: the settings target is built from the stubbed home, asserted here.
    expect(os.homedir()).toBe(tmpHome);
    const { setupHooks: setupHooksAt, claudeSettingsTarget } = await import('../settings-hooks.js');
    const setupHooks = (o?: Parameters<typeof setupHooksAt>[1]) => setupHooksAt(claudeSettingsTarget(os.homedir(), { ownState: true }), o);
    setupHooks();

    const settings = readSettings();
    const entries = settings.hooks?.PreToolUse;
    expect(Array.isArray(entries)).toBe(true);
    const entry = entries[0];
    expect(entry.matcher).toBe('*');
    // #146: the command must target pre-tool AND be runnable. It used to be
    // asserted as the bare name — which is precisely the bug that left three of
    // four fleet boxes with a configured-but-dead Action Guard. Where a binary
    // resolves we now require an absolute path; where none does, degrading to
    // the bare name is the accepted fallback.
    const command: string = entry.hooks?.[0]?.command;
    expect(command.endsWith('hook pre-tool')).toBe(true);
    const { resolveHookBinary, hookCommandResolves } = await import('../hook-command-resolution.js');
    if (resolveHookBinary()) {
      expect(command.startsWith('/')).toBe(true);
      expect(hookCommandResolves(command)).toBe(true);
    } else {
      expect(command).toBe('shieldcortex hook pre-tool');
    }
    // #959-REFRESH-QUESTION: #853 expected 135 (requiredPreToolTimeoutSeconds()); main's 30 is kept, see settings-hooks.ts.
    // Fail closed on hook failure or timeout; 30 s covers a cold start under load.
    expect(entry.hooks?.[0]?.timeout).toBe(30);
    expect(entry.hooks?.[0]?.onFailure).toBe('block');
  });

  it('setupHooks does not duplicate an existing PreToolUse entry', async () => {
    jest.spyOn(os, 'homedir').mockReturnValue(tmpHome);
    // HOME isolation: the settings target is built from the stubbed home, asserted here.
    expect(os.homedir()).toBe(tmpHome);
    const { setupHooks: setupHooksAt, claudeSettingsTarget } = await import('../settings-hooks.js');
    const setupHooks = (o?: Parameters<typeof setupHooksAt>[1]) => setupHooksAt(claudeSettingsTarget(os.homedir(), { ownState: true }), o);
    setupHooks();
    setupHooks();

    const entries = readSettings().hooks?.PreToolUse;
    const cortexEntries = entries.filter((e: any) =>
      e.hooks?.some((h: any) => typeof h.command === 'string' && h.command.includes('shieldcortex')),
    );
    expect(cortexEntries.length).toBe(1);
  });

  it('the hook CLI dispatches pre-tool to the guard script', async () => {
    const cliPath = path.resolve(__dirname, '..', '..', '..', 'dist', 'index.js');
    // dist is built before tests in CI; guard the local invariant explicitly so
    // a missing build fails loudly instead of green-skipping the dispatch check.
    expect(fs.existsSync(cliPath)).toBe(true);

    const result = await new Promise<{ stdout: string; code: number }>((resolve, reject) => {
      const child = spawn(process.execPath, [cliPath, 'hook', 'pre-tool'], {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: { ...process.env },
      });
      let stdout = '';
      child.stdout.on('data', (c) => { stdout += c.toString(); });
      child.on('error', reject);
      child.on('close', (code) => resolve({ stdout, code: code ?? 0 }));
      child.stdin.write(JSON.stringify({
        session_id: 't', cwd: '/tmp', hook_event_name: 'PreToolUse',
        tool_name: 'Bash', tool_input: { command: 'rm -rf /' },
      }));
      child.stdin.end();
    });

    expect(result.code).toBe(0);
    const parsed = JSON.parse(result.stdout);
    expect(parsed.hookSpecificOutput?.permissionDecision).toBe('deny');
  });
});
