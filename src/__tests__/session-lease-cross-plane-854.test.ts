import { spawn, spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, readdirSync, realpathSync, existsSync, statSync, renameSync, symlinkSync } from 'node:fs';
import * as fs from 'node:fs';
import * as crypto from 'node:crypto';
import * as path from 'node:path';
import { runInNewContext } from 'node:vm';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { createInterceptor, DEFAULT_CONFIG } from '../../plugins/openclaw/interceptor.js';
import { actionLeaseAdapters } from '../../plugins/openclaw/index.js';
import * as defence from '../defence/index.js';
import { leaseIdentityFor } from '../defence/iron-dome/session-lease-identity.js';
import { releaseToolCallLease } from '../defence/iron-dome/session-lease-store.js';
import { proveCrossPlaneHolder, resolveOpenClawInstallRoot, type ProcessInfo } from '../defence/iron-dome/session-lease-cross-plane.js';

/**
 * #854 — one session, two enforcement planes, ONE lease identity.
 *
 * The Claude Code PreToolUse hook leased as `sc-` + HMAC(session_id); the
 * OpenClaw interceptor leased as the raw sessionId. A raw id never equals an
 * `sc-…` holder, so the second plane of the SAME session was refused with
 * "<scope> is held by another session (sc-…, pid N)".
 *
 * The hook plane here is the REAL hook, spawned as a process against a
 * sandbox home (the holder it writes is the formula the hook actually runs).
 * The OpenClaw plane is the REAL adapter wiring from plugins/openclaw/index.ts
 * over the real defence module, driven through the real interceptor.
 */

const HOOK_PATH = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts', 'pre-tool-hook.mjs');
const STOP_HOOK_PATH = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts', 'stop-hook.mjs');
const DIST_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'dist');
const SALT = 'ab'.repeat(32);
const COMMAND = 'npm publish';

type HookRun = { stdout: string; stderr: string; code: number };

let home: string;
let stateDir: string;
const savedEnv: Record<string, string | undefined> = {};
const ENV_KEYS = ['SHIELDCORTEX_CONFIG_DIR', 'SHIELDCORTEX_SESSION_SALT'] as const;

beforeEach(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), 'sc-lease-854-')));
  stateDir = join(home, '.shieldcortex');
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(join(stateDir, 'config.json'), JSON.stringify({ actionGuard: { enabled: true, enforce: true } }));
  // The in-process (OpenClaw) plane resolves its state dir and salt the way
  // production does: from SHIELDCORTEX_CONFIG_DIR and SHIELDCORTEX_SESSION_SALT.
  // Both are pinned to the sandbox. (Setting HOME here would NOT isolate it:
  // os.homedir() reads the worker's real environment, not jest's copy — so
  // in-process code is never left to fall back to a home directory.)
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  process.env.SHIELDCORTEX_CONFIG_DIR = stateDir;
  process.env.SHIELDCORTEX_SESSION_SALT = SALT;
});

afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  rmSync(home, { recursive: true, force: true });
});

/** The Claude Code plane: the hook sees the bridged tool as `mcp__openclaw__exec`. */
function runHook(sessionId: string, opts: { envSalt?: boolean } = {}): Promise<HookRun> {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    SHIELDCORTEX_CONFIG_DIR: stateDir,
    SHIELDCORTEX_DIST_ROOT: DIST_ROOT,
  };
  if (opts.envSalt === false) delete env.SHIELDCORTEX_SESSION_SALT;
  else env.SHIELDCORTEX_SESSION_SALT = SALT;
  return new Promise((res, reject) => {
    const child = spawn(process.execPath, [HOOK_PATH], { stdio: ['pipe', 'pipe', 'pipe'], env });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c.toString(); });
    child.stderr.on('data', (c) => { stderr += c.toString(); });
    child.on('error', reject);
    child.on('close', (code) => res({ stdout, stderr, code: code ?? 0 }));
    child.stdin.end(JSON.stringify({
      session_id: sessionId, cwd: '/tmp', permission_mode: 'default',
      tool_name: 'mcp__openclaw__exec', tool_input: { command: COMMAND },
    }));
  });
}

function hookLeaseRefused(run: HookRun): boolean {
  return run.stderr.includes('SESSION-LEASE refused');
}

function hookDecision(run: HookRun): { permissionDecision?: string; permissionDecisionReason?: string } {
  for (const line of run.stdout.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed?.hookSpecificOutput?.hookEventName === 'PreToolUse') return parsed.hookSpecificOutput;
    } catch { /* not the decision line */ }
  }
  return {};
}

const allowAll = () => ({
  decision: 'allow', severity: 'benign', family: 'exec', action: 'exec', reason: 'allowed', signals: [] as string[],
});
const okPipeline = () => ({
  allowed: true,
  firewall: { result: 'ALLOW' as const, reason: '', threatIndicators: [] as string[], anomalyScore: 0, blockedPatterns: [] as string[] },
  trust: { score: 0.5 }, sensitivity: { level: 'INTERNAL' }, fragmentation: null, auditId: 1,
});

/** The OpenClaw plane: production adapters over the real defence module. */
function openclawPlane() {
  const adapters = actionLeaseAdapters(defence as never);
  const interceptor = createInterceptor(
    { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce: true, autoApprove: [] } } as never,
    okPipeline as never,
    { evaluateToolCall: allowAll as never, ...adapters },
  );
  return {
    adapters,
    call: (sessionId: string | undefined) =>
      interceptor.handleToolCall({ toolName: 'exec', arguments: { command: COMMAND }, sessionId }),
  };
}

function leaseRecord(): { holder: string; pid: number } | undefined {
  const file = join(stateDir, 'leases', 'leases.json');
  if (!existsSync(file)) return undefined;
  return JSON.parse(readFileSync(file, 'utf-8')).leases['npm-publish'];
}

/** The formula, written out independently of both implementations. */
function expectedKey(salt: string, id: string): string {
  return `sc-${createHmac('sha256', salt).update(`action-guard-session:${id}`).digest('hex').slice(0, 16)}`;
}

/** Execute the hook's actual helpers without its main(), to observe no-key
 * results directly. Blank ids still use a separate process-holder fallback;
 * a nonblank id whose key cannot be derived is refused at the lease call site. */
function hookIdentity(id: string, hookPath: string = HOOK_PATH): { salt: string | undefined; key: string | undefined } {
  const source = readFileSync(hookPath, 'utf8');
  const helpersEnd = hookPath === STOP_HOOK_PATH ? 'const SAFE_SUMMARY_SIGNALS' : 'function hookSessionExtras(';
  const helpers = source.slice(source.indexOf('function readExistingSessionSalt('), source.indexOf(helpersEnd));
  expect(helpers).toContain('function sessionKeyFor(');
  const directoryCheck = source.slice(source.indexOf('function ensureDirectoryNoSymlink('), source.indexOf('function testOnlyPauseAppendOpen('));
  const recoveryLimit = source.match(/^const MAX_SESSION_SALT_RECOVERY_ATTEMPTS = \d+;/m)?.[0];
  expect(recoveryLimit).toBeDefined();
  return runInNewContext(`${recoveryLimit}\n${helpers}\n${directoryCheck}\n({ salt: sessionKeySalt(), key: sessionKeyFor(id) })`, {
    ...fs, ...crypto, ...path, id,
    homedir: () => home,
    mkdirSecure: (dir: string) => mkdirSync(dir, { recursive: true, mode: 0o700 }),
    process: { env: { ...process.env }, pid: process.pid },
  });
}

describe('#857 — canonical lease identity across both planes', () => {
  it('old-dist compatibility retains raw holders when neither identity export exists', () => {
    const gate = { scope: 'npm-publish', decision: { verdict: 'allow', reason: 'legacy fixture' }, acquired: true };
    const evaluate = jest.fn((_tool: string, _args: Record<string, unknown>, _opts: { self: string }) => gate);
    const release = jest.fn();
    const adapters = actionLeaseAdapters({ evaluateToolCallLease: evaluate, releaseToolCallLease: release } as never);
    for (const id of ['session-a', ' session-a ', '', '   ', undefined]) {
      const self = id ?? '';
      expect(adapters.checkActionLease!('exec', { command: COMMAND }, id)).toBe(gate);
      expect(evaluate).toHaveBeenLastCalledWith('exec', { command: COMMAND }, { self });
      adapters.releaseActionLease!('exec', { command: COMMAND }, 'different-id', gate);
      expect(release).toHaveBeenLastCalledWith('exec', { command: COMMAND }, { self });
      adapters.releaseActionLease!('exec', { command: COMMAND }, id);
      expect(release).toHaveBeenLastCalledWith('exec', { command: COMMAND }, { self });
    }
  });

  it('trims padded ids inside both formulas and re-enters the same real hook hold', async () => {
    const expected = expectedKey(SALT, 'session-a');
    for (const id of [' session-a ', 'session-a']) {
      expect(defence.sessionKeyFor(id, { home })).toBe(expected);
      expect(hookIdentity(id).key).toBe(expected);
      await runHook(id);
      expect(leaseRecord()?.holder).toBe(expected);
      await expect(openclawPlane().call(id)).resolves.toBeUndefined();
    }
    for (const id of ['', ' \t\n ']) {
      expect(hookIdentity(id).key).toBeUndefined();
      expect(defence.sessionKeyFor(id, { home })).toBeNull();
    }
  });

  it('rejects lone surrogates instead of aliasing the valid replacement character', async () => {
    const invalid = 'x\uD800';
    const valid = 'x\uFFFD';
    expect(hookIdentity(invalid).key).toBeUndefined();
    expect(defence.sessionKeyFor(invalid, { home })).toBeNull();
    const expected = expectedKey(SALT, valid);
    expect(hookIdentity(valid).key).toBe(expected);
    expect(defence.sessionKeyFor(valid, { home })).toBe(expected);
    await runHook(valid);
    expect(leaseRecord()?.holder).toBe(expected);
    await expect(openclawPlane().call(invalid)).rejects.toThrow(/identity could not be derived/);
    const invalidHook = await runHook(invalid);
    expect(hookLeaseRefused(invalidHook)).toBe(true);
    expect(leaseRecord()?.holder).toBe(expected);
  });

  it('refuses a malformed named id on a free scope instead of leasing as the process holder', async () => {
    const invalid = 'x\uD800';
    await expect(openclawPlane().call(invalid)).rejects.toThrow(/identity could not be derived/);
    const invalidHook = await runHook(invalid);
    expect(hookLeaseRefused(invalidHook)).toBe(true);
    expect(leaseRecord()).toBeUndefined();
  });

  it('preserves well-formed non-ASCII and supplementary ids without merging distinct sessions', async () => {
    const ids = ['sessión-ü', 'session-😀'];
    const keys: string[] = [];
    for (const id of ids) {
      const expected = expectedKey(SALT, id);
      expect(hookIdentity(id).key).toBe(expected);
      expect(defence.sessionKeyFor(id, { home })).toBe(expected);
      await runHook(id);
      expect(leaseRecord()?.holder).toBe(expected);
      await expect(openclawPlane().call(id)).resolves.toBeUndefined();
      openclawPlane().adapters.releaseActionLease!('exec', { command: COMMAND }, id);
      expect(leaseRecord()).toBeUndefined();
      keys.push(expected);
    }
    expect(new Set(keys).size).toBe(ids.length);
  });

  it('the stop hook keys a session exactly as the pre-tool hook and the TS plane do', () => {
    for (const id of ['session-a', ' session-a ', '\tsession-a\n', 'sessión-ü', 'session-😀', 'x\uFFFD']) {
      const expected = expectedKey(SALT, id.trim());
      expect(hookIdentity(id, STOP_HOOK_PATH).key).toBe(expected);
      expect(hookIdentity(id).key).toBe(expected);
      expect(defence.sessionKeyFor(id, { home })).toBe(expected);
    }
    for (const id of ['', ' \t\n ', 'x\uD800']) {
      expect(hookIdentity(id, STOP_HOOK_PATH).key).toBeNull();
      expect(hookIdentity(id).key).toBeUndefined();
      expect(defence.sessionKeyFor(id, { home })).toBeNull();
    }
  });

  it('refuses a symlinked salt parent on both planes; a real directory is the positive control', async () => {
    delete process.env.SHIELDCORTEX_SESSION_SALT;
    writeFileSync(join(stateDir, 'action-guard-session-salt'), `${SALT}\n`);
    expect(hookIdentity('session-a')).toEqual({ salt: SALT, key: expectedKey(SALT, 'session-a') });
    expect(defence.sessionKeySalt(home)).toBe(SALT);
    expect(defence.sessionKeyFor('session-a', { home })).toBe(hookIdentity('session-a').key);
    await runHook('session-a', { envSalt: false });
    expect(leaseRecord()?.holder).toBe(expectedKey(SALT, 'session-a'));
    releaseToolCallLease('exec', { command: COMMAND }, { self: expectedKey(SALT, 'session-a') });

    const realState = join(home, 'real-state');
    renameSync(stateDir, realState);
    symlinkSync(realState, stateDir, 'dir');
    expect(hookIdentity('session-a')).toEqual({ salt: undefined, key: undefined });
    expect(defence.sessionKeySalt(home)).toBeNull();
    expect(defence.sessionKeyFor('session-a', { home })).toBeNull();
    const unresolved = await runHook('session-a', { envSalt: false });
    expect(hookLeaseRefused(unresolved)).toBe(true);
    expect(leaseRecord()).toBeUndefined();
  });
});

describe('#854 — the issue: one session is never refused by its own lease', () => {
  it('hook plane holds npm-publish → the OpenClaw plane of the SAME session is allowed', async () => {
    const hook = await runHook('session-854');
    expect(hookLeaseRefused(hook)).toBe(false);
    const held = leaseRecord();
    expect(held?.holder).toBe(expectedKey(SALT, 'session-854'));
    expect(held?.pid).toBe(process.pid); // the harness (here: jest) pid, as for the session's `claude`

    await expect(openclawPlane().call('session-854')).resolves.toBeUndefined();
    expect(leaseRecord()?.holder).toBe(expectedKey(SALT, 'session-854'));
  });

  it('reverse order: OpenClaw plane holds → the hook plane of the SAME session is allowed', async () => {
    await expect(openclawPlane().call('session-854')).resolves.toBeUndefined();
    expect(leaseRecord()?.holder).toBe(expectedKey(SALT, 'session-854'));

    const hook = await runHook('session-854');
    expect(hookLeaseRefused(hook)).toBe(false);
    expect(hookDecision(hook).permissionDecisionReason ?? '').not.toContain('held by another session');
  });
});

describe('#854 — a genuinely different session is still refused', () => {
  it('hook holds for session-a → OpenClaw session-b is held', async () => {
    await runHook('session-a');
    const refused = expect(openclawPlane().call('session-b')).rejects;
    if (process.platform === 'linux') {
      await refused.toThrow(/held by another session \(sc-[a-f0-9]{16}/);
    } else {
      // Off Linux the cross-plane proof cannot read the holder losslessly
      // (#854 round 3: Linux only), so it never reaches "another session" —
      // the call is still REFUSED, with the platform reason.
      await refused.toThrow(
        /ShieldCortex: tool call blocked — npm-publish is held \(sc-[a-f0-9]{16}.*the holder process cannot be read reliably on this platform \(Linux only\)\. Refusing rather than guessing/,
      );
    }
  });

  it('OpenClaw holds for session-b → hook session-a is denied', async () => {
    await expect(openclawPlane().call('session-b')).resolves.toBeUndefined();
    const hook = await runHook('session-a');
    expect(hookLeaseRefused(hook)).toBe(true);
    expect(hookDecision(hook).permissionDecision).toBe('deny');
  });
});

describe('#854 — a blank identity never re-enters a blank-derived holder', () => {
  it('blank and whitespace ids derive no shared session key', () => {
    expect(leaseIdentityFor('', { salt: SALT })).toBe('');
    expect(leaseIdentityFor('   ', { salt: SALT })).toBe('');
    expect(leaseIdentityFor(undefined, { salt: SALT })).toBe('');
    expect(leaseIdentityFor(null, { salt: SALT })).toBe('');
  });

  it.each(['', '   '])('hook holds with session_id %j → OpenClaw blank/whitespace is held', async (blank) => {
    await runHook(blank);
    expect(leaseRecord()?.holder).toMatch(/^ppid:\d+$/);
    await expect(openclawPlane().call(blank)).rejects.toThrow(/held by another session/);
    await expect(openclawPlane().call(undefined)).rejects.toThrow(/held by another session/);
  });

  it.each(['', '   '])('OpenClaw holds with sessionId %j → hook blank/whitespace is denied', async (blank) => {
    await expect(openclawPlane().call(blank)).resolves.toBeUndefined();
    expect(leaseRecord()?.holder).toMatch(/^anon-pid-\d+$/);
    const hook = await runHook(blank);
    expect(hookLeaseRefused(hook)).toBe(true);
  });
});

describe('#854 — a freeze still outranks the shared identity', () => {
  it('a frozen scope refuses both planes of one session', async () => {
    writeFileSync(join(stateDir, 'DECISIONS.md'), '| FROZEN | nobody publishes to npm until the review completes |\n');
    const hook = await runHook('session-854');
    expect(hookDecision(hook).permissionDecision).toBe('deny');
    expect(hookDecision(hook).permissionDecisionReason ?? '').toContain('FROZEN');
    await expect(openclawPlane().call('session-854')).rejects.toThrow(/FROZEN/);
    expect(leaseRecord()).toBeUndefined();
  });
});

describe('#854 — release from the other plane of the same session frees the slot', () => {
  it('hook acquires; the OpenClaw release for the same session frees it', async () => {
    await runHook('session-854');
    expect(leaseRecord()).toBeDefined();
    openclawPlane().adapters.releaseActionLease!('exec', { command: COMMAND }, 'session-854');
    expect(leaseRecord()).toBeUndefined();
    await expect(openclawPlane().call('session-other')).resolves.toBeUndefined();
  });

  it('a different session\'s OpenClaw release does NOT free the hook\'s hold', async () => {
    await runHook('session-854');
    openclawPlane().adapters.releaseActionLease!('exec', { command: COMMAND }, 'session-other');
    expect(leaseRecord()?.holder).toBe(expectedKey(SALT, 'session-854'));
  });

  it('OpenClaw acquires; a release as the hook identity for the same session frees it', async () => {
    await expect(openclawPlane().call('session-854')).resolves.toBeUndefined();
    // The hook releases as its leaseSelf, which the parity tests pin to this.
    releaseToolCallLease('mcp__openclaw__exec', { command: COMMAND }, { self: expectedKey(SALT, 'session-854') });
    expect(leaseRecord()).toBeUndefined();
  });
});

describe('#854 — the hook .mjs formula and the TS helper agree byte for byte', () => {
  it('env salt: same key', async () => {
    await runHook('parity-env');
    expect(leaseRecord()?.holder).toBe(leaseIdentityFor('parity-env', { salt: SALT }));
  });

  it('salt FILE minted by the hook: the TS helper reads the same salt', async () => {
    // Env salt wins over any file; unset it so both sides read the sandbox file.
    // In-process calls below always pin `home`, so nothing falls back to a real one.
    delete process.env.SHIELDCORTEX_SESSION_SALT;
    await runHook('parity-file', { envSalt: false });
    const salt = readFileSync(join(stateDir, 'action-guard-session-salt'), 'utf-8').trim();
    expect(leaseRecord()?.holder).toBe(expectedKey(salt, 'parity-file'));
    expect(leaseIdentityFor('parity-file', { home })).toBe(leaseRecord()?.holder);
  });

  it('corrupt primary salt: both planes fall through to the same .recovered salt', async () => {
    delete process.env.SHIELDCORTEX_SESSION_SALT;
    const recovered = 'cd'.repeat(32);
    writeFileSync(join(stateDir, 'action-guard-session-salt'), 'not-a-salt\n');
    writeFileSync(join(stateDir, 'action-guard-session-salt.recovered'), `${recovered}\n`);
    await runHook('parity-recovered', { envSalt: false });
    expect(leaseRecord()?.holder).toBe(expectedKey(recovered, 'parity-recovered'));
    expect(leaseIdentityFor('parity-recovered', { home })).toBe(leaseRecord()?.holder);
  });
});

/**
 * #854 round 2 — a nonblank session whose identity cannot be derived (no usable
 * salt) is refused for scoped calls. It never becomes '', a raw id or the
 * process's `anon-pid-<pid>` holder, which would merge every named session of
 * one OpenClaw process into one holder.
 *
 * Every in-process salt lookup here is pinned to the sandbox home through a
 * test-owned wrapper around the real `leaseIdentityFor`; lease state lives in
 * a SEPARATE writable dir, so the salt dir listing is exactly the salt files.
 */
describe('#854 r2 — a failed identity derivation refuses; it never merges sessions', () => {
  let leaseDir: string;
  const SALT_FILE = 'action-guard-session-salt';

  beforeEach(() => {
    delete process.env.SHIELDCORTEX_SESSION_SALT;
    leaseDir = join(home, 'lease-state');
    mkdirSync(leaseDir, { recursive: true });
    process.env.SHIELDCORTEX_CONFIG_DIR = leaseDir;
  });

  /** The real adapters over the real defence module, salt lookup pinned to `saltHome`. */
  function pinnedPlane(saltHome: string, evaluateToolCall: (...a: unknown[]) => unknown = allowAll) {
    const mod = {
      ...defence,
      leaseIdentityFor: (id: string | null | undefined) => leaseIdentityFor(id, { home: saltHome }),
    };
    const adapters = actionLeaseAdapters(mod as never);
    const interceptor = createInterceptor(
      { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce: true, autoApprove: [] } } as never,
      okPipeline as never,
      { evaluateToolCall: evaluateToolCall as never, ...adapters },
    );
    return {
      adapters,
      call: (sessionId: string | undefined, command = COMMAND) =>
        interceptor.handleToolCall({ toolName: 'exec', arguments: { command }, sessionId }),
    };
  }

  function heldRecord(): { holder: string; pid: number } | undefined {
    const file = join(leaseDir, 'leases', 'leases.json');
    if (!existsSync(file)) return undefined;
    return JSON.parse(readFileSync(file, 'utf-8')).leases['npm-publish'];
  }

  function saltDirSnapshot(dir: string): Array<[string, string]> {
    return readdirSync(dir).sort().map((name) => [name, readFileSync(join(dir, name)).toString('hex')]);
  }

  function corruptPrimary(): void {
    writeFileSync(join(stateDir, SALT_FILE), 'not-a-salt\n');
  }

  it('two different named sessions in one process are each refused; neither takes or re-enters a hold', async () => {
    corruptPrimary();
    const plane = pinnedPlane(home);
    for (const id of ['session-a', 'session-b', 'session-a']) {
      await expect(plane.call(id)).rejects.toThrow(/identity could not be derived/);
      expect(heldRecord()).toBeUndefined();
    }
    // Unscoped calls are not lease calls, so a missing salt does not refuse them.
    await expect(plane.call('session-a', 'ls -la')).resolves.toBeUndefined();
  });

  it('a named session with no derivable identity never re-enters, or releases, this process\'s anonymous hold', async () => {
    corruptPrimary();
    const plane = pinnedPlane(home);
    await expect(plane.call(undefined)).resolves.toBeUndefined();
    expect(heldRecord()?.holder).toBe(`anon-pid-${process.pid}`);

    await expect(plane.call('session-a')).rejects.toThrow(/identity could not be derived/);
    await expect(plane.call('session-b')).rejects.toThrow(/identity could not be derived/);
    plane.adapters.releaseActionLease!('exec', { command: COMMAND }, 'session-b');
    expect(heldRecord()?.holder).toBe(`anon-pid-${process.pid}`);
  });

  it('the refusal is an explicit non-allow decision, not a throw, and names no salt, path or key', async () => {
    corruptPrimary();
    const gate = await pinnedPlane(home).adapters.checkActionLease!('exec', { command: COMMAND }, 'session-a');
    expect(gate?.scope).toBe('npm-publish');
    expect(gate?.decision.verdict).toBe('unknown');
    expect(gate?.acquired).toBeUndefined();
    expect(gate?.decision.reason).not.toMatch(/salt|sc-[a-f0-9]|\/|anon-pid/);
  });

  it('a failed derivation writes nothing into the salt directory (no .recovered* slot is created)', async () => {
    corruptPrimary();
    const before = saltDirSnapshot(stateDir);
    expect(leaseIdentityFor('session-a', { home })).toBeNull();
    expect(defence.sessionKeySalt(home)).toBeNull();
    await expect(pinnedPlane(home).call('session-a')).rejects.toThrow(/identity could not be derived/);
    expect(saltDirSnapshot(stateDir)).toEqual(before);
  });

  it('absent primary (fresh home): mints the primary exactly once, as before #854, and reuses it', () => {
    const fresh = realpathSync(mkdtempSync(join(tmpdir(), 'sc-lease-854-fresh-')));
    try {
      const first = leaseIdentityFor('session-fresh', { home: fresh });
      const saltDir = join(fresh, '.shieldcortex');
      expect(readdirSync(saltDir)).toEqual([SALT_FILE]);
      const salt = readFileSync(join(saltDir, SALT_FILE), 'utf-8').trim();
      expect(salt).toMatch(/^[a-f0-9]{64}$/);
      expect(statSync(join(saltDir, SALT_FILE)).mode & 0o777).toBe(0o600);
      expect(first).toBe(expectedKey(salt, 'session-fresh'));
      expect(leaseIdentityFor('session-fresh', { home: fresh })).toBe(first);
      expect(readdirSync(saltDir)).toEqual([SALT_FILE]);
    } finally {
      rmSync(fresh, { recursive: true, force: true });
    }
  });

  it('absent primary with a valid .recovered: reads it, like the hook, and mints nothing', () => {
    const recovered = 'cd'.repeat(32);
    writeFileSync(join(stateDir, `${SALT_FILE}.recovered`), `${recovered}\n`);
    const before = saltDirSnapshot(stateDir);
    expect(leaseIdentityFor('session-r', { home })).toBe(expectedKey(recovered, 'session-r'));
    expect(saltDirSnapshot(stateDir)).toEqual(before);
  });

  it('salt lost between acquire and release (guard blocks): release frees exactly the hold acquire took', async () => {
    writeFileSync(join(stateDir, SALT_FILE), `${'ef'.repeat(32)}\n`);
    const blockAfterSaltLoss = () => {
      // Runs between the lease check (acquired) and the interceptor's release.
      expect(heldRecord()?.holder).toBe(expectedKey('ef'.repeat(32), 'session-a'));
      corruptPrimary();
      return { decision: 'block', severity: 'critical', family: 'exec', action: 'exec', reason: 'blocked', signals: [] as string[] };
    };
    await expect(pinnedPlane(home, blockAfterSaltLoss).call('session-a')).rejects.toThrow(/blocked/);
    expect(heldRecord()).toBeUndefined();
  });

  it('release with the acquiring gate reuses its identity; without it, a failed derivation releases nothing', async () => {
    writeFileSync(join(stateDir, SALT_FILE), `${'ef'.repeat(32)}\n`);
    const { adapters } = pinnedPlane(home);
    const gate = await adapters.checkActionLease!('exec', { command: COMMAND }, 'session-a');
    expect(gate?.acquired).toBe(true);
    corruptPrimary();

    adapters.releaseActionLease!('exec', { command: COMMAND }, 'session-a');
    expect(heldRecord()?.holder).toBe(expectedKey('ef'.repeat(32), 'session-a'));

    adapters.releaseActionLease!('exec', { command: COMMAND }, 'session-b', gate!);
    // The gate, not the passed id, decides who releases: the hold acquire took.
    expect(heldRecord()).toBeUndefined();
  });
});

/**
 * #854 r2 — proveCrossPlaneHolder against an INJECTED process table and host
 * store: the launch-chain rule (F1), the pid-namespace gate (F2), the
 * mid-fork binding (F3) and the staged, budgeted store reads (F5). The real
 * processes behind these shapes are in session-lease-own-session-854-v2.
 */
describe('#854 r2 — proveCrossPlaneHolder: launch chain, namespace, store reads', () => {
  const itLinux = process.platform === 'linux' ? it : it.skip;
  const GATEWAY = 1000;
  const NS = 'pid:[4026531836]';
  const A = '197aad1c-fc24-4a75-90dc-2c57712a7090';
  const B = '7a7a7a7a-1111-4111-8111-111111111111';
  const SK = 'agent:main:cron:a:run:1';
  const SID = '52bc8d3b-2aa5-42ff-a47b-83a5ee4e528c';
  const keyFor = (id: string) => expectedKey(SALT, id);
  const claude = (...flags: string[]) => ['node', '/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js', '-p', ...flags];

  const TNS = 'time:[4026531834]';
  const UID = 1000;
  const START = 777;
  /** A process-table row; uids and start time default to the gateway's user and the hold's recorded start. */
  type Hop = { ppid: number; argv: string[]; uids?: number[]; start?: number };
  type Table = Record<number, Hop | null>;
  const VIEW = { pidNs: NS, timeNs: TNS, procfsOwn: true };
  const bound = (id: string | undefined, extra: Record<string, unknown> = {}) => ({
    sessionId: SID,
    ...(id ? { cliSessionBindings: { 'claude-cli': { sessionId: id, ...extra } } } : {}),
  });

  function storeOf(entry: unknown, rows: unknown[] = [{ sessionKey: SK, entry }]) {
    const list = jest.fn(async (_p: { agentId: string }) => rows);
    return { list, store: { getSessionEntryAsync: async () => entry, listSessionEntriesAsync: list } };
  }

  function prove(table: Table, opts: {
    holder?: string; pid?: number; pidNs?: string | null; store?: unknown; ms?: number;
    view?: { pidNs?: string | null; timeNs?: string | null; procfsOwn?: boolean };
    timeNs?: string | null; pidStart?: number | null; platform?: NodeJS.Platform; now?: () => number;
  } = {}) {
    const read = jest.fn((pid: number): ProcessInfo | null => {
      const hop = table[pid];
      return hop ? { uids: [UID, UID, UID, UID], start: START, ...hop } : null;
    });
    const result = proveCrossPlaneHolder({
      held: {
        holder: opts.holder ?? keyFor(A), pid: opts.pid ?? 1002,
        ...(opts.pidNs === null ? {} : { pidNs: opts.pidNs ?? NS }),
        ...(opts.timeNs === null ? {} : { timeNs: opts.timeNs ?? TNS }),
        ...(opts.pidStart === null ? {} : { pidStart: opts.pidStart ?? START }),
      },
      host: { sessionId: SID, sessionKey: SK, agentId: 'main' },
      store: (opts.store ?? storeOf(bound(A)).store) as never,
      keyFor,
      gatewayPid: GATEWAY,
      readProcess: read,
      procView: () => ({ ...VIEW, ...opts.view }),
      platform: opts.platform ?? 'linux',
      uid: UID,
      storeTimeoutMs: opts.ms,
      ...(opts.now ? { now: opts.now } : {}),
    });
    return { read, result };
  }

  const direct: Table = { 1002: { ppid: GATEWAY, argv: claude('--session-id', A) } };
  const shim = (argv: string[]): Table => ({
    1002: { ppid: 1001, argv: claude('--session-id', A) },
    1001: { ppid: GATEWAY, argv },
  });

  describe('launch chain (F1)', () => {
    it('direct CLI child of the gateway, bound in the store: same', async () => {
      await expect(prove(direct).result).resolves.toEqual({ verdict: 'same', holder: keyFor(A) });
    });

    it('--resume naming the id is one session', async () => {
      const t: Table = { 1002: { ppid: GATEWAY, argv: claude('--resume', A) } };
      await expect(prove(t).result).resolves.toMatchObject({ verdict: 'same' });
    });

    // r5 (Sol B-1): exactly ONE session option per hop — the backend never
    // generates two, even naming the same id (this case was `same` before r5).
    it('two session options, even naming the one id, are not the backend\'s argv: other', async () => {
      const t: Table = { 1002: { ppid: GATEWAY, argv: claude('--resume', A, `--session-id=${A}`) } };
      await expect(prove(t).result).resolves.toEqual({ verdict: 'other' });
    });

    it('shim (gateway -> shim -> claude), both naming the id: same', async () => {
      await expect(prove(shim(['node', '/usr/bin/claude', '-p', '--session-id', A])).result).resolves.toMatchObject({ verdict: 'same' });
    });

    it('nested under ANOTHER session\'s claude (middle hop names B): other', async () => {
      await expect(prove(shim(claude('--session-id', B))).result).resolves.toEqual({ verdict: 'other' });
    });

    it('middle hop with no flag of its own (sh -c "... --session-id A"): other', async () => {
      const sh = ['/bin/sh', '-c', `node cli.js -p --session-id ${A}`];
      await expect(prove(shim(sh)).result).resolves.toEqual({ verdict: 'other' });
    });

    it('a hop naming a second id besides the holder\'s: other', async () => {
      await expect(prove(shim(claude('--session-id', A, '--resume', B))).result).resolves.toEqual({ verdict: 'other' });
      const t: Table = { 1002: { ppid: GATEWAY, argv: claude('--session-id', A, '-r', B) } };
      await expect(prove(t).result).resolves.toEqual({ verdict: 'other' });
    });

    it('too deep: three hops all naming the id: other, and the third ancestor is never read', async () => {
      const t: Table = {
        1003: { ppid: 1002, argv: claude('--session-id', A) },
        1002: { ppid: 1001, argv: claude('--session-id', A) },
        1001: { ppid: GATEWAY, argv: claude('--session-id', A) },
      };
      const { read, result } = prove(t, { pid: 1003 });
      await expect(result).resolves.toEqual({ verdict: 'other' });
      expect(read.mock.calls.map(([p]) => p)).toEqual([1003, 1002]);
    });

    it('the path reaches init before the gateway: other', async () => {
      const t: Table = { 1002: { ppid: 1, argv: claude('--session-id', A) } };
      await expect(prove(t).result).resolves.toEqual({ verdict: 'other' });
    });

    it('the holder IS the gateway: other', async () => {
      const t: Table = { [GATEWAY]: { ppid: 1, argv: claude('--session-id', A) } };
      await expect(prove(t, { pid: GATEWAY }).result).resolves.toEqual({ verdict: 'other' });
    });

    it('an unreadable hop on the path: unproven', async () => {
      const t: Table = { 1002: { ppid: 1001, argv: claude('--session-id', A) }, 1001: null };
      await expect(prove(t).result).resolves.toEqual({ verdict: 'unproven', why: 'the holder process could not be read' });
    });

    it('a --fork-session anywhere on the path: unproven (fork)', async () => {
      const r = await prove(shim(claude('--session-id', A, '--fork-session'))).result;
      expect(r).toMatchObject({ verdict: 'unproven', why: expect.stringMatching(/forked CLI session/) });
    });

    it('the launched id does not key to the holder (forged record): other', async () => {
      await expect(prove(direct, { holder: keyFor(B) }).result).resolves.toEqual({ verdict: 'other' });
    });
  });

  describe('pid namespace (F2)', () => {
    itLinux('a hold that records no namespace is unproven, and no process is read', async () => {
      const { read, result } = prove(direct, { pidNs: null });
      await expect(result).resolves.toEqual({
        verdict: 'unproven', why: 'the hold does not record which pid namespace its pid belongs to',
      });
      expect(read).not.toHaveBeenCalled();
    });

    itLinux('a hold from a different namespace is unproven, and no process is read', async () => {
      const { read, result } = prove(direct, { pidNs: 'pid:[1]' });
      await expect(result).resolves.toEqual({ verdict: 'unproven', why: 'the holder runs in a different pid namespace' });
      expect(read).not.toHaveBeenCalled();
    });

    itLinux("this gateway's own namespace unreadable: unproven", async () => {
      await expect(prove(direct, { view: { pidNs: null } }).result).resolves.toMatchObject({ verdict: 'unproven' });
    });
  });

  describe('host store reads (F3, F5)', () => {
    it('entry binds the id: the rows are listed exactly once and prove', async () => {
      const { list, store } = storeOf(bound(A));
      await expect(prove(direct, { store }).result).resolves.toMatchObject({ verdict: 'same' });
      expect(list).toHaveBeenCalledTimes(1);
    });

    it('entry binds a DIFFERENT id: other, without listing', async () => {
      const { list, store } = storeOf(bound(B));
      await expect(prove(direct, { store }).result).resolves.toEqual({ verdict: 'other' });
      expect(list).not.toHaveBeenCalled();
    });

    it('entry binds nothing yet (first run): unproven, without listing', async () => {
      const { list, store } = storeOf(bound(undefined));
      const r = await prove(direct, { store }).result;
      expect(r).toMatchObject({ verdict: 'unproven', why: expect.stringMatching(/first run finishes/) });
      expect(list).not.toHaveBeenCalled();
    });

    it('entry is a different incarnation (reset): unproven, without listing', async () => {
      const { list, store } = storeOf({ ...bound(A), sessionId: 'older' });
      await expect(prove(direct, { store }).result).resolves.toMatchObject({ verdict: 'unproven' });
      expect(list).not.toHaveBeenCalled();
    });

    it('entry binding is mid-fork (forkNextResume): unproven, without listing', async () => {
      const { list, store } = storeOf(bound(A, { forkNextResume: true }));
      const r = await prove(direct, { store }).result;
      expect(r).toMatchObject({ verdict: 'unproven', why: expect.stringMatching(/stale or pending/) });
      expect(list).not.toHaveBeenCalled();
    });

    it('another session in the agent store names the id too (fork in progress): unproven', async () => {
      const entry = bound(A);
      const { store } = storeOf(entry, [{ sessionKey: SK, entry }, { sessionKey: 'agent:main:other', entry: bound(A) }]);
      await expect(prove(direct, { store }).result).resolves.toMatchObject({ verdict: 'unproven', why: expect.stringMatching(/more than one/) });
    });

    it('the entry read times out: a distinct "did not answer in time" reason', async () => {
      const store = { getSessionEntryAsync: () => new Promise(() => {}), listSessionEntriesAsync: jest.fn() };
      await expect(prove(direct, { store, ms: 30 }).result)
        .resolves.toEqual({ verdict: 'unproven', why: 'the host session store did not answer in time' });
      expect(store.listSessionEntriesAsync).not.toHaveBeenCalled();
    });

    it('the listing times out: the same distinct reason', async () => {
      const store = { getSessionEntryAsync: async () => bound(A), listSessionEntriesAsync: () => new Promise(() => {}) };
      await expect(prove(direct, { store, ms: 30 }).result)
        .resolves.toEqual({ verdict: 'unproven', why: 'the host session store did not answer in time' });
    });

    it('the budget is ONE budget across both reads, not one per read', async () => {
      // An injected clock, not wall-clock timers: each read "takes" 60 ms of
      // a 100 ms budget, so either alone fits and the two together do not.
      let clock = 5_000;
      const takes60 = <T>(v: T) => async () => { clock += 60; return v; };
      const store = {
        getSessionEntryAsync: takes60(bound(A)),
        listSessionEntriesAsync: takes60([{ sessionKey: SK, entry: bound(A) }]),
      };
      await expect(prove(direct, { store, ms: 100, now: () => clock }).result)
        .resolves.toEqual({ verdict: 'unproven', why: 'the host session store did not answer in time' });
      // Control: the same reads inside a 130 ms budget prove.
      clock = 5_000;
      await expect(prove(direct, { store, ms: 130, now: () => clock }).result).resolves.toMatchObject({ verdict: 'same' });
    });

    it('a store that throws is "could not be read", not a timeout', async () => {
      const store = { getSessionEntryAsync: async () => { throw new Error('boom'); } };
      await expect(prove(direct, { store }).result)
        .resolves.toEqual({ verdict: 'unproven', why: 'the host session store could not be read' });
    });
  });
});

/**
 * #854 relay (owner decision, 5 Dec): OpenClaw 2026.12.2 starts an agent
 * turn's Claude CLI through its own process relay — on Linux `node
 * <install>/dist/process/supervisor/service-child-group-anchor.js`, often
 * itself started by the spawn broker `node <install>/dist/process/
 * spawn-broker/worker.js` — and neither hop names a session. That path is
 * recognised EXACTLY (exact argv, the gateway's own executable and user,
 * exact parents); every other shape keeps the result the 2 Dec launch-chain
 * rule gives. A fake process table, executable reader, realpath and install
 * root stand in for the host.
 */
describe('#854 relay — OpenClaw relay hops are recognised exactly', () => {
  const GATEWAY = 1000;
  const NS = 'pid:[4026531836]';
  const TNS = 'time:[4026531834]';
  const UID = 1000;
  const START = 777;
  const A = '197aad1c-fc24-4a75-90dc-2c57712a7090';
  const B = '7a7a7a7a-1111-4111-8111-111111111111';
  const SK = 'agent:main:cron:a:run:1';
  const SID = '52bc8d3b-2aa5-42ff-a47b-83a5ee4e528c';
  const keyFor = (id: string) => expectedKey(SALT, id);
  const claude = (...flags: string[]) => ['node', '/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js', '-p', ...flags];

  const ROOT = '/opt/oc/lib/node_modules/openclaw';
  const NODE = '/usr/bin/node';
  const ANCHOR = `${ROOT}/dist/process/supervisor/service-child-group-anchor.js`;
  const BROKER = `${ROOT}/dist/process/spawn-broker/worker.js`;
  const anchorArgv = [NODE, ANCHOR];
  const brokerArgv = [NODE, BROKER];

  /** A process-table row; uids/start default to the gateway's user and the hold's start, exe to the gateway's node. */
  type Row = { ppid: number; argv: string[]; uids?: number[]; start?: number; exe?: string | null; exeIno?: number };
  type Table = Record<number, Row | null>;

  const OTHER_VERDICT = { verdict: 'other' };
  const SAME = { verdict: 'same', holder: keyFor(A) };
  const PATH_CHANGED = { verdict: 'unproven', why: "the holder's launch path changed while it was being checked" };
  const FOREIGN = { verdict: 'unproven', why: "a process on the holder's launch path runs as another user" };
  const LINUX_ONLY = { verdict: 'unproven', why: 'the holder process cannot be read reliably on this platform (Linux only)' };

  const bound = (id: string) => ({ sessionId: SID, cliSessionBindings: { 'claude-cli': { sessionId: id } } });

  /** The host's mutable evidence besides the process table: the gateway's executable, realpaths, file identities. */
  type Host = {
    gatewayExe: string | null; gatewayIno: number;
    realpath: Record<string, string | null>; stat: Record<string, { dev: number; ino: number } | null>;
  };

  function prove(table: Table, opts: {
    pid?: number; platform?: NodeJS.Platform; root?: () => string | null; omitRelayEvidence?: boolean;
    realpath?: Record<string, string | null>; gatewayExe?: string | null; gatewayIno?: number;
    stat?: Record<string, { dev: number; ino: number } | null>;
    /** Runs during the store read — between the walk and the re-read. */
    duringStore?: (host: Host) => void;
  } = {}) {
    const host: Host = {
      gatewayExe: opts.gatewayExe === undefined ? NODE : opts.gatewayExe,
      gatewayIno: opts.gatewayIno ?? 1,
      realpath: { ...opts.realpath },
      stat: { [NODE]: { dev: 1, ino: 1 }, ...opts.stat },
    };
    const read = jest.fn((pid: number): ProcessInfo | null => {
      const row = table[pid];
      if (!row) return null;
      const { exe: _exe, exeIno: _ino, ...info } = row;
      return { uids: [UID, UID, UID, UID], start: START, ...info };
    });
    // `/proc/<pid>/exe`: link text plus the running file's identity (dev 1; inode 1 = the gateway's node).
    const exeIdentity = jest.fn((pid: number): { path: string; dev: number; ino: number } | null => {
      if (pid === GATEWAY) return host.gatewayExe === null ? null : { path: host.gatewayExe, dev: 1, ino: host.gatewayIno };
      const row = table[pid];
      if (!row) return null;
      const exe = row.exe === undefined ? NODE : row.exe;
      return exe === null ? null : { path: exe, dev: 1, ino: row.exeIno ?? 1 };
    });
    const statFile = jest.fn((p: string) => (p in host.stat ? host.stat[p] : null));
    const realpath = jest.fn((p: string): string | null => (p in host.realpath ? host.realpath[p] : p));
    const root = jest.fn(opts.root ?? (() => ROOT));
    const store = {
      getSessionEntryAsync: async () => { opts.duringStore?.(host); return bound(A); },
      listSessionEntriesAsync: async () => [{ sessionKey: SK, entry: bound(A) }],
    };
    // An untyped input: the relay fields are new, and this suite must load
    // (and fail by assertion) against sources without them.
    const input: Record<string, unknown> = {
      held: { holder: keyFor(A), pid: opts.pid ?? 1002, pidNs: NS, timeNs: TNS, pidStart: START },
      host: { sessionId: SID, sessionKey: SK, agentId: 'main' },
      store,
      keyFor,
      gatewayPid: GATEWAY,
      readProcess: read,
      procView: () => ({ pidNs: NS, timeNs: TNS, procfsOwn: true }),
      platform: opts.platform ?? 'linux',
      uid: UID,
      ...(opts.omitRelayEvidence ? {} : { openclawRoot: root, exeIdentity, statFile, realpath }),
    };
    return { read, exeIdentity, statFile, realpath, root, result: proveCrossPlaneHolder(input as never) };
  }

  /** gateway -> anchor -> claude */
  const viaAnchor = (anchor: Partial<Row> = {}, holder: Partial<Row> = {}): Table => ({
    1002: { ppid: 1001, argv: claude('--session-id', A), ...holder },
    1001: { ppid: GATEWAY, argv: anchorArgv, ...anchor },
  });
  /** gateway -> broker -> anchor -> claude */
  const viaBroker = (broker: Partial<Row> = {}, anchor: Partial<Row> = {}): Table => ({
    1002: { ppid: 1001, argv: claude('--session-id', A) },
    1001: { ppid: 1500, argv: anchorArgv, ...anchor },
    1500: { ppid: GATEWAY, argv: brokerArgv, ...broker },
  });

  describe('accepted: the two relay topologies', () => {
    it('gateway -> anchor -> claude, bound in the store: same', async () => {
      await expect(prove(viaAnchor()).result).resolves.toEqual(SAME);
    });

    it('gateway -> spawn broker -> anchor -> claude, bound in the store: same', async () => {
      await expect(prove(viaBroker()).result).resolves.toEqual(SAME);
    });

    it('--resume on the holder is the one session too: same', async () => {
      await expect(prove(viaAnchor({}, { argv: claude('--resume', A) })).result).resolves.toEqual(SAME);
    });

    it('every relay qualifier is re-read (rows, executables, script realpaths, the gateway) after the store reads', async () => {
      const { read, exeIdentity, realpath, statFile, result } = prove(viaBroker());
      await expect(result).resolves.toEqual(SAME);
      // Walk: holder and anchor (direct rule), broker (relay); then the re-read of all three.
      expect(read.mock.calls.map(([p]) => p)).toEqual([1002, 1001, 1500, 1002, 1001, 1500]);
      // Walk: gateway once, anchor, broker; re-read (fresh): anchor, broker, then the gateway.
      expect(exeIdentity.mock.calls.map(([p]) => p)).toEqual([GATEWAY, 1001, 1500, 1001, 1500, GATEWAY]);
      // Both relay scripts' realpaths, then the gateway's path, are re-established after the store reads.
      const reread = realpath.mock.calls.map(([p]) => p).slice(-3);
      expect(reread).toEqual([ANCHOR, BROKER, NODE]);
      // ...and the file at the gateway's path is stat'ed again, last.
      // (walk: once per gatewayExecutable call — anchor, broker, chain; re-read: once more)
      expect(statFile.mock.calls.map(([p]) => p)).toEqual([NODE, NODE, NODE, NODE]);
    });
  });

  describe('refused: the anchor hop is not exactly the anchor', () => {
    it('the anchor script under a different root: other', async () => {
      const t = viaAnchor({ argv: [NODE, '/opt/other/lib/node_modules/openclaw/dist/process/supervisor/service-child-group-anchor.js'] });
      await expect(prove(t).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('the same basename in another directory of the install: other', async () => {
      await expect(prove(viaAnchor({ argv: [NODE, `${ROOT}/dist/service-child-group-anchor.js`] })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('a relative script path: other', async () => {
      const t = viaAnchor({ argv: [NODE, 'dist/process/supervisor/service-child-group-anchor.js'] });
      await expect(prove(t).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('a script path that is a symlink whose realpath differs: other', async () => {
      const { result } = prove(viaAnchor(), { realpath: { [ANCHOR]: '/tmp/elsewhere/service-child-group-anchor.js' } });
      await expect(result).resolves.toEqual(OTHER_VERDICT);
    });

    it('a script path that does not resolve: other', async () => {
      await expect(prove(viaAnchor(), { realpath: { [ANCHOR]: null } }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('argv with one extra token, before or after the script: other', async () => {
      await expect(prove(viaAnchor({ argv: [NODE, ANCHOR, '--inspect'] })).result).resolves.toEqual(OTHER_VERDICT);
      await expect(prove(viaAnchor({ argv: [NODE, '--no-install', ANCHOR] })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('argv missing the script: other', async () => {
      await expect(prove(viaAnchor({ argv: [NODE] })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the anchor's executable is not the gateway's: other", async () => {
      await expect(prove(viaAnchor({ exe: '/usr/local/bin/node' })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the anchor's executable cannot be read: other", async () => {
      await expect(prove(viaAnchor({ exe: null })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the anchor's argv[0] is not the gateway's executable path: other", async () => {
      await expect(prove(viaAnchor({ argv: ['node', ANCHOR] })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the gateway's own executable cannot be read: other", async () => {
      await expect(prove(viaAnchor(), { gatewayExe: null }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the anchor runs as another user: today's foreign-owner result (unproven)", async () => {
      await expect(prove(viaAnchor({ uids: [UID, 0, UID, UID] })).result).resolves.toEqual(FOREIGN);
    });

    it('the anchor\'s parent is neither the gateway nor the broker: other', async () => {
      const t: Table = { ...viaAnchor({ ppid: 1500 }), 1500: { ppid: GATEWAY, argv: [NODE, `${ROOT}/dist/index.js`] } };
      await expect(prove(t).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('an anchor under an anchor: other', async () => {
      const t: Table = { ...viaAnchor({ ppid: 1500 }), 1500: { ppid: GATEWAY, argv: anchorArgv } };
      await expect(prove(t).result).resolves.toEqual(OTHER_VERDICT);
    });
  });

  describe('refused: the broker hop is not exactly the broker', () => {
    it('the broker runs as another user: other', async () => {
      await expect(prove(viaBroker({ uids: [UID, UID, 0, UID] })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the broker's parent is not the gateway: other", async () => {
      await expect(prove(viaBroker({ ppid: 1600 })).result).resolves.toEqual(OTHER_VERDICT);
      await expect(prove(viaBroker({ ppid: 1 })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('two brokers: other', async () => {
      const t: Table = { ...viaBroker({ ppid: 1600 }), 1600: { ppid: GATEWAY, argv: brokerArgv } };
      await expect(prove(t).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the broker's executable is not the gateway's: other", async () => {
      await expect(prove(viaBroker({ exe: '/usr/local/bin/node' })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('the broker script under a different root: other', async () => {
      const t = viaBroker({ argv: [NODE, '/opt/other/lib/node_modules/openclaw/dist/process/spawn-broker/worker.js'] });
      await expect(prove(t).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('broker -> claude without an anchor: other', async () => {
      const t: Table = {
        1002: { ppid: 1500, argv: claude('--session-id', A) },
        1500: { ppid: GATEWAY, argv: brokerArgv },
      };
      await expect(prove(t).result).resolves.toEqual(OTHER_VERDICT);
    });
  });

  describe('refused: what sits between the anchor and the holder, and the holder itself', () => {
    it('anchor -> shim -> claude (a launcher below the anchor): other', async () => {
      const t: Table = {
        1002: { ppid: 1001, argv: claude('--session-id', A) },
        1001: { ppid: 1500, argv: ['node', '/usr/bin/claude', '-p', '--session-id', A] },
        1500: { ppid: GATEWAY, argv: anchorArgv },
      };
      await expect(prove(t).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('anchor -> sh -c -> claude: other', async () => {
      const t: Table = {
        1002: { ppid: 1001, argv: claude('--session-id', A) },
        1001: { ppid: 1500, argv: ['/bin/sh', '-c', `exec node cli.js -p --session-id ${A}`] },
        1500: { ppid: GATEWAY, argv: anchorArgv },
      };
      await expect(prove(t).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('anchor -> claude without a session flag: other', async () => {
      await expect(prove(viaAnchor({}, { argv: claude('--model', 'opus') })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('anchor -> claude naming a different session than the hold: other', async () => {
      await expect(prove(viaAnchor({}, { argv: claude('--session-id', B) })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('anchor -> claude with two session options: other', async () => {
      await expect(prove(viaAnchor({}, { argv: claude('--session-id', A, '--resume', A) })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('anchor -> claude with an option outside the grammar: other', async () => {
      await expect(prove(viaAnchor({}, { argv: claude('--session-id', A, '--dangerously-skip-permissions') })).result)
        .resolves.toEqual(OTHER_VERDICT);
    });

    it("anchor -> claude with --fork-session: today's fork result (unproven)", async () => {
      await expect(prove(viaAnchor({}, { argv: claude('--session-id', A, '--fork-session') })).result).resolves.toEqual({
        verdict: 'unproven', why: 'it is a forked CLI session, whose new id the host has not recorded yet',
      });
    });

    it('the holder pid now names another process instance: today\'s reused result (unproven)', async () => {
      await expect(prove(viaAnchor({}, { start: START + 1 })).result).resolves.toEqual({
        verdict: 'unproven', why: 'the holder pid no longer names the process that took the hold',
      });
    });
  });

  describe('refused: the install root', () => {
    it('the install root cannot be determined: other (the relay is not recognised)', async () => {
      await expect(prove(viaAnchor(), { root: () => null }).result).resolves.toEqual(OTHER_VERDICT);
      await expect(prove(viaBroker(), { root: () => null }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('a root that is relative or not normalised: other', async () => {
      await expect(prove(viaAnchor(), { root: () => 'opt/oc/lib/node_modules/openclaw' }).result).resolves.toEqual(OTHER_VERDICT);
      await expect(prove(viaAnchor(), { root: () => `${ROOT}/` }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('a root reader that throws: other', async () => {
      await expect(prove(viaAnchor(), { root: () => { throw new Error('boom'); } }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it('without injected evidence, this (non-OpenClaw) process yields no root: other', async () => {
      await expect(prove(viaAnchor(), { omitRelayEvidence: true }).result).resolves.toEqual(OTHER_VERDICT);
    });
  });

  describe('refused: the relay path changes under the proof', () => {
    it("the anchor's argv changes between the walk and the re-read: unproven (path changed)", async () => {
      const t = viaAnchor();
      await expect(prove(t, { duringStore: () => { t[1001] = { ppid: GATEWAY, argv: [NODE, ANCHOR, 'x'] }; } }).result)
        .resolves.toEqual(PATH_CHANGED);
    });

    it("the anchor's executable changes between the walk and the re-read: unproven (path changed)", async () => {
      const t = viaAnchor();
      await expect(prove(t, { duringStore: () => { t[1001] = { ppid: GATEWAY, argv: anchorArgv, exe: '/tmp/node' }; } }).result)
        .resolves.toEqual(PATH_CHANGED);
    });

    it("the broker's parent changes between the walk and the re-read: unproven (path changed)", async () => {
      const t = viaBroker();
      await expect(prove(t, { duringStore: () => { t[1500] = { ppid: 1, argv: brokerArgv }; } }).result)
        .resolves.toEqual(PATH_CHANGED);
    });

    it('the anchor vanishes before the re-read: unproven (path changed)', async () => {
      const t = viaAnchor();
      await expect(prove(t, { duringStore: () => { t[1001] = null; } }).result).resolves.toEqual(PATH_CHANGED);
    });

    it('the broker vanishes before the re-read: unproven (path changed)', async () => {
      const t = viaBroker();
      await expect(prove(t, { duringStore: () => { t[1500] = null; } }).result).resolves.toEqual(PATH_CHANGED);
    });
  });

  // fold r2 (Sol B2): the executable is identified by the running file, not by path text.
  describe('refused: the executable is not positively the gateway\'s own', () => {
    it("the gateway's executable reads as deleted: other", async () => {
      const deleted = `${NODE} (deleted)`;
      const t = viaAnchor({ argv: [deleted, ANCHOR], exe: deleted });
      await expect(prove(t, { gatewayExe: deleted, stat: { [deleted]: { dev: 1, ino: 1 } } }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the anchor's executable reads as deleted: other", async () => {
      await expect(prove(viaAnchor({ exe: `${NODE} (deleted)` })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the broker's executable reads as deleted: other", async () => {
      await expect(prove(viaBroker({ exe: `${NODE} (deleted)` })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the anchor's executable has the gateway's path text but is a different file: other", async () => {
      await expect(prove(viaAnchor({ exeIno: 2 })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the broker's executable has the gateway's path text but is a different file: other", async () => {
      await expect(prove(viaBroker({ exeIno: 2 })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("argv[0] equals the gateway's path but the anchor runs another file: other", async () => {
      await expect(prove(viaAnchor({ argv: [NODE, ANCHOR], exe: NODE, exeIno: 9 })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the broker's executable cannot be read: other", async () => {
      await expect(prove(viaBroker({ exe: null })).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the gateway's executable path is not canonical (realpath differs): other", async () => {
      await expect(prove(viaAnchor(), { realpath: { [NODE]: '/usr/lib/node/bin/node' } }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the file at the gateway's executable path is not the file the gateway runs: other", async () => {
      await expect(prove(viaAnchor(), { stat: { [NODE]: { dev: 1, ino: 7 } } }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the file at the gateway's executable path cannot be read: other", async () => {
      await expect(prove(viaAnchor(), { stat: { [NODE]: null } }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("a relative executable path, even on every hop: other", async () => {
      const t = viaAnchor({ argv: ['node', ANCHOR], exe: 'node' });
      await expect(prove(t, { gatewayExe: 'node', stat: { node: { dev: 1, ino: 1 } } }).result).resolves.toEqual(OTHER_VERDICT);
    });
  });

  // fold r2 (Sol S1): every mutable qualifier is re-established after the store reads.
  describe('refused: a relay qualifier changes before the re-read', () => {
    it("the anchor script's realpath changes before the re-read: unproven (path changed)", async () => {
      await expect(prove(viaAnchor(), { duringStore: (h) => { h.realpath[ANCHOR] = '/tmp/elsewhere/anchor.js'; } }).result)
        .resolves.toEqual(PATH_CHANGED);
    });

    it("the broker script stops resolving before the re-read: unproven (path changed)", async () => {
      await expect(prove(viaBroker(), { duringStore: (h) => { h.realpath[BROKER] = null; } }).result)
        .resolves.toEqual(PATH_CHANGED);
    });

    it("the gateway's executable identity changes before the re-read: unproven (path changed)", async () => {
      await expect(prove(viaAnchor(), { duringStore: (h) => { h.gatewayIno = 5; } }).result).resolves.toEqual(PATH_CHANGED);
    });

    it("the gateway's executable cannot be read at the re-read: unproven (path changed)", async () => {
      await expect(prove(viaBroker(), { duringStore: (h) => { h.gatewayExe = null; } }).result).resolves.toEqual(PATH_CHANGED);
    });

    // fold r3 (Sol r2 B2): the named-path half of gatewayExecutable runs again too.
    it("the file at the gateway's executable path changes (new inode) while /proc is unchanged: unproven (path changed)", async () => {
      const { statFile, result } = prove(viaAnchor(), { duringStore: (h) => { h.stat[NODE] = { dev: 1, ino: 4 }; } });
      await expect(result).resolves.toEqual(PATH_CHANGED);
      expect(statFile.mock.calls.map(([p]) => p).slice(-1)).toEqual([NODE]);
    });

    it("the gateway's executable path stops resolving and its file cannot be read, /proc unchanged: unproven (path changed)", async () => {
      await expect(prove(viaBroker(), { duringStore: (h) => { h.realpath[NODE] = null; h.stat[NODE] = null; } }).result)
        .resolves.toEqual(PATH_CHANGED);
    });

    it("the gateway's executable reads as deleted at the re-read: unproven (path changed)", async () => {
      await expect(prove(viaAnchor(), { duringStore: (h) => { h.gatewayExe = `${NODE} (deleted)`; } }).result)
        .resolves.toEqual(PATH_CHANGED);
    });

    it("the anchor's executable identity changes before the re-read: unproven (path changed)", async () => {
      const t = viaAnchor();
      await expect(prove(t, { duringStore: () => { t[1001] = { ppid: GATEWAY, argv: anchorArgv, exeIno: 3 }; } }).result)
        .resolves.toEqual(PATH_CHANGED);
    });

    it("the broker's executable identity changes before the re-read: unproven (path changed)", async () => {
      const t = viaBroker();
      await expect(prove(t, { duringStore: () => { t[1500] = { ppid: GATEWAY, argv: brokerArgv, exeIno: 3 }; } }).result)
        .resolves.toEqual(PATH_CHANGED);
    });

    it("the broker's process entry cannot be read at the walk: other (as before)", async () => {
      await expect(prove({ ...viaBroker(), 1500: null }).result).resolves.toEqual(OTHER_VERDICT);
    });

    it("the anchor's process entry cannot be read: the direct rule's unreadable result (unproven), unchanged", async () => {
      await expect(prove({ ...viaAnchor(), 1001: null }).result)
        .resolves.toEqual({ verdict: 'unproven', why: 'the holder process could not be read' });
    });

    it('control: a direct (non-relay) chain does not read any executable', async () => {
      const t: Table = { 1002: { ppid: GATEWAY, argv: claude('--session-id', A) } };
      const { exeIdentity, statFile, result } = prove(t);
      await expect(result).resolves.toEqual(SAME);
      expect(exeIdentity).not.toHaveBeenCalled();
      expect(statFile).not.toHaveBeenCalled();
    });
  });

  describe('off Linux: refused with today\'s platform wording', () => {
    it('darwin: the relay path is unproven, Linux only, and nothing is read', async () => {
      const { read, exeIdentity, root, result } = prove(viaAnchor(), { platform: 'darwin' });
      await expect(result).resolves.toEqual(LINUX_ONLY);
      expect(read).not.toHaveBeenCalled();
      expect(exeIdentity).not.toHaveBeenCalled();
      expect(root).not.toHaveBeenCalled();
    });

    it('win32: the relay path is unproven, Linux only', async () => {
      await expect(prove(viaBroker(), { platform: 'win32' }).result).resolves.toEqual(LINUX_ONLY);
    });
  });
});

/**
 * #854 relay: the install root comes from the gateway's own entry script
 * (realpath, walked up to the NEAREST package.json, which must be OpenClaw's).
 */
describe('#854 relay — resolveOpenClawInstallRoot', () => {
  const enoent = () => Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
  /** A fake filesystem: files by path; realpath through `links`. */
  function io(files: Record<string, string | Error>, links: Record<string, string> = {}) {
    return {
      realpath: (p: string) => links[p] ?? p,
      readFile: (p: string) => {
        const f = files[p];
        if (f === undefined) throw enoent();
        if (f instanceof Error) throw f;
        return f;
      },
    };
  }
  const ROOT = '/opt/oc/lib/node_modules/openclaw';
  const OC = JSON.stringify({ name: 'openclaw', version: '2026.12.2' });

  it('entry at the package root (openclaw.mjs): the root', () => {
    expect(resolveOpenClawInstallRoot(`${ROOT}/openclaw.mjs`, io({ [`${ROOT}/package.json`]: OC }))).toBe(ROOT);
  });

  it('entry under dist/ (no package.json there): walks up to the root', () => {
    expect(resolveOpenClawInstallRoot(`${ROOT}/dist/entry.js`, io({ [`${ROOT}/package.json`]: OC }))).toBe(ROOT);
  });

  it('a symlinked entry (a bin shim): the realpath\'s root, not the link\'s', () => {
    const disk = io({ [`${ROOT}/package.json`]: OC }, { '/usr/local/bin/openclaw': `${ROOT}/openclaw.mjs` });
    expect(resolveOpenClawInstallRoot('/usr/local/bin/openclaw', disk)).toBe(ROOT);
  });

  it('the nearest package.json is not OpenClaw\'s: null, even with OpenClaw further up', () => {
    const disk = io({ [`${ROOT}/dist/package.json`]: JSON.stringify({ type: 'module' }), [`${ROOT}/package.json`]: OC });
    expect(resolveOpenClawInstallRoot(`${ROOT}/dist/entry.js`, disk)).toBeNull();
  });

  it('a package.json that cannot be read (not absent): null', () => {
    const eacces = Object.assign(new Error('EACCES'), { code: 'EACCES' });
    expect(resolveOpenClawInstallRoot(`${ROOT}/dist/entry.js`, io({ [`${ROOT}/dist/package.json`]: eacces, [`${ROOT}/package.json`]: OC }))).toBeNull();
  });

  it('malformed or non-object package.json: null', () => {
    expect(resolveOpenClawInstallRoot(`${ROOT}/openclaw.mjs`, io({ [`${ROOT}/package.json`]: '{nope' }))).toBeNull();
    expect(resolveOpenClawInstallRoot(`${ROOT}/openclaw.mjs`, io({ [`${ROOT}/package.json`]: '["openclaw"]' }))).toBeNull();
    expect(resolveOpenClawInstallRoot(`${ROOT}/openclaw.mjs`, io({ [`${ROOT}/package.json`]: '{"name":"openclaw2"}' }))).toBeNull();
  });

  it('no package.json anywhere up to /: null', () => {
    expect(resolveOpenClawInstallRoot(`${ROOT}/openclaw.mjs`, io({}))).toBeNull();
  });

  it('no entry, a relative entry, or an entry that does not resolve: null', () => {
    const disk = io({ [`${ROOT}/package.json`]: OC });
    expect(resolveOpenClawInstallRoot(undefined, disk)).toBeNull();
    expect(resolveOpenClawInstallRoot('', disk)).toBeNull();
    expect(resolveOpenClawInstallRoot('openclaw.mjs', disk)).toBeNull();
    expect(resolveOpenClawInstallRoot(`${ROOT}/openclaw.mjs`, { ...disk, realpath: () => null })).toBeNull();
  });

  it('the root directory itself does not realpath to itself: null', () => {
    const disk = io({ [`${ROOT}/package.json`]: OC }, { [ROOT]: '/elsewhere/openclaw' });
    expect(resolveOpenClawInstallRoot(`${ROOT}/openclaw.mjs`, disk)).toBeNull();
  });

  // fold r2 (Sol B1): manifests are read without following links, and an
  // existing but unusable candidate stops the walk. Real files: Linux only
  // (O_NOFOLLOW and POSIX symlinks; the resolver is Linux-only anyway).
  describe('on disk (Linux): manifest candidates are not followed or walked past', () => {
    const itLinux = process.platform === 'linux' ? it : it.skip;
    let dir: string;
    beforeEach(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'sc-oc-root-'))); });
    afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

    /** <dir>/<name>/{openclaw.mjs, dist/entry.js}, optionally with a regular package.json. */
    function tree(name: string, pkg?: unknown): string {
      const root = join(dir, name);
      mkdirSync(join(root, 'dist'), { recursive: true });
      writeFileSync(join(root, 'openclaw.mjs'), '');
      writeFileSync(join(root, 'dist', 'entry.js'), '');
      if (pkg !== undefined) writeFileSync(join(root, 'package.json'), JSON.stringify(pkg));
      return root;
    }

    itLinux('control: a regular package.json named openclaw gives the root', () => {
      const root = tree('oc', { name: 'openclaw' });
      expect(resolveOpenClawInstallRoot(join(root, 'dist', 'entry.js'))).toBe(root);
    });

    itLinux('a symlinked package.json pointing at an openclaw manifest elsewhere: null', () => {
      const elsewhere = tree('elsewhere', { name: 'openclaw' });
      const root = tree('oc');
      symlinkSync(join(elsewhere, 'package.json'), join(root, 'package.json'));
      expect(resolveOpenClawInstallRoot(join(root, 'dist', 'entry.js'))).toBeNull();
    });

    itLinux('a dangling package.json symlink: null (the walk does not continue past it)', () => {
      const outer = tree('outer', { name: 'openclaw' });
      const inner = join(outer, 'nested');
      mkdirSync(join(inner, 'dist'), { recursive: true });
      writeFileSync(join(inner, 'dist', 'entry.js'), '');
      symlinkSync(join(dir, 'missing.json'), join(inner, 'package.json'));
      expect(resolveOpenClawInstallRoot(join(inner, 'dist', 'entry.js'))).toBeNull();
    });

    itLinux('a directory named package.json: null', () => {
      const outer = tree('outer', { name: 'openclaw' });
      const inner = join(outer, 'nested');
      mkdirSync(join(inner, 'dist'), { recursive: true });
      mkdirSync(join(inner, 'package.json'));
      writeFileSync(join(inner, 'dist', 'entry.js'), '');
      expect(resolveOpenClawInstallRoot(join(inner, 'dist', 'entry.js'))).toBeNull();
    });

    // fold r3 (Sol r2 SF): the open must not block. A blocking open would
    // hang this process, so the resolver runs from the built module in a
    // child with a short timeout: a hang fails by assertion, not by stalling.
    itLinux('a FIFO named package.json (no writer): null, promptly, and the walk does not continue past it', () => {
      const outer = tree('outer', { name: 'openclaw' });
      const inner = join(outer, 'nested');
      mkdirSync(join(inner, 'dist'), { recursive: true });
      writeFileSync(join(inner, 'dist', 'entry.js'), '');
      const fifo = spawnSync('mkfifo', [join(inner, 'package.json')], { timeout: 5000, killSignal: 'SIGKILL' });
      expect(fifo.signal).toBeNull();
      expect(fifo.status).toBe(0);
      const mod = pathToFileURL(join(DIST_ROOT, 'defence', 'iron-dome', 'session-lease-cross-plane.js')).href;
      const source = `import { resolveOpenClawInstallRoot } from ${JSON.stringify(mod)};\n`
        + 'process.stdout.write(JSON.stringify(resolveOpenClawInstallRoot(process.argv[1])));\n';
      const child = spawnSync(process.execPath, ['--input-type=module', '-e', source, join(inner, 'dist', 'entry.js')], {
        encoding: 'utf8', timeout: 5000, killSignal: 'SIGKILL',
      });
      expect(child.signal).toBeNull();
      expect(child.status).toBe(0);
      expect(child.stdout).toBe('null');
    });
  });
});
