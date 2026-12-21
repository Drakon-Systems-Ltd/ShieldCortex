import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';

/**
 * Fail closed when the guard cannot read the complete fallback surface.
 *
 * With the guard enabled, the Claude Code PreToolUse hook must not end with a
 * successful exit and no verdict when something inside it fails:
 *
 *   1. an unexpected error in the hook (here: a helper module that throws)
 *      denies;
 *   2. a degraded scan that errors (the scanner throws when called, or cannot
 *      load at all) denies; a scanner that cannot load does not touch a call
 *      the guard itself evaluates, nor the `enabled:false` path;
 *   3. a degraded scan (guard missing, or the evaluator throwing) whose
 *      fallback surface is longer than it reads denies in every posture,
 *      advisory included; a well-formed request whose complete fallback
 *      surface was scanned and matched nothing keeps the degraded policy (no
 *      decision, a stderr note); an input that is not a well-formed
 *      PreToolUse request denies in every posture;
 *   4. with `enabled:false` the hook answers before any guard module is
 *      imported, and none of the above applies.
 *
 * Each case runs a temporary copy of the hook (some helper modules replaced by
 * stubs) against a temporary HOME and config directory, with benign inputs.
 * Nothing here runs a command: the inputs are classifier data only.
 */

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, '..', '..');
const CAP = 4096;

let tempHome: string;
let configDir: string;
let install: string;
let dist: string;

beforeEach(() => {
  tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-hook-failclosed-'));
  configDir = path.join(tempHome, '.shieldcortex');
  fs.mkdirSync(configDir, { recursive: true });
  install = path.join(tempHome, 'install');
  fs.mkdirSync(path.join(install, 'scripts', 'lib'), { recursive: true });
  fs.copyFileSync(path.join(REPO, 'scripts', 'pre-tool-hook.mjs'), path.join(install, 'scripts', 'pre-tool-hook.mjs'));
  for (const dep of ['state-perms.mjs', 'harness-pid.mjs', 'fallback-row-scan.mjs']) {
    fs.copyFileSync(path.join(REPO, 'scripts', 'lib', dep), path.join(install, 'scripts', 'lib', dep));
  }
  dist = path.join(tempHome, 'dist');
  fs.mkdirSync(dist, { recursive: true });
});

afterEach(() => {
  fs.rmSync(tempHome, { recursive: true, force: true });
});

function setGuard(actionGuard: Record<string, unknown>): void {
  fs.writeFileSync(path.join(configDir, 'config.json'), JSON.stringify({ actionGuard }));
}

/** Replace one helper module of the temporary install. */
function stubLib(name: string, source: string): void {
  fs.writeFileSync(path.join(install, 'scripts', 'lib', name), source);
}

/** A dist root holding only the given iron-dome modules (ESM). */
function stubDist(modules: Record<string, string>): void {
  fs.writeFileSync(path.join(dist, 'package.json'), JSON.stringify({ type: 'module' }));
  fs.mkdirSync(path.join(dist, 'defence', 'iron-dome'), { recursive: true });
  for (const [file, source] of Object.entries(modules)) {
    fs.writeFileSync(path.join(dist, 'defence', 'iron-dome', file), source);
  }
}

interface HookRun { stdout: string; stderr: string; code: number }

function runHook(command: string, env: Record<string, string> = {}): Promise<HookRun> {
  return runRaw(JSON.stringify({ permission_mode: 'default', tool_name: 'Bash', tool_input: { command } }), env);
}

function runRaw(stdin: string, env: Record<string, string> = {}): Promise<HookRun> {
  return new Promise((res, rej) => {
    const child = spawn(process.execPath, [path.join(install, 'scripts', 'pre-tool-hook.mjs')], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        PATH: '/usr/bin:/bin',
        HOME: tempHome,
        SHIELDCORTEX_DIST_ROOT: dist,
        SHIELDCORTEX_CONFIG_DIR: configDir,
        ...env,
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c.toString(); });
    child.stderr.on('data', (c) => { stderr += c.toString(); });
    child.on('error', rej);
    child.on('close', (code) => res({ stdout, stderr, code: code ?? 0 }));
    child.stdin.end(stdin);
  });
}

const decision = (r: HookRun): string | null => {
  if (r.stdout.trim() === '') return null;
  return JSON.parse(r.stdout.trim().split('\n').pop()!).hookSpecificOutput?.permissionDecision ?? null;
};

/** A benign request of exactly n characters. */
const benign = (n: number): string => ('ls -la . ').repeat(Math.ceil(n / 9)).slice(0, n);

describe('enabled guard: an internal error denies', () => {
  it('an unexpected error inside the hook denies a benign request', async () => {
    stubLib('harness-pid.mjs', "export function resolveHarnessHolder() { throw new Error('injected internal error'); }\n");
    setGuard({ enabled: true, enforce: true });
    const r = await runHook('ls -la');
    expect({ code: r.code, decision: decision(r) }).toEqual({ code: 0, decision: 'deny' });
    expect(r.stderr).toMatch(/injected internal error/);
  });

  it('a scanner that throws when called denies a benign request (degraded path)', async () => {
    stubLib('fallback-row-scan.mjs', "export function fallbackRowTest() { throw new Error('injected scanner error'); }\n");
    setGuard({ enabled: true, enforce: true });
    const r = await runHook('ls -la');
    expect({ code: r.code, decision: decision(r) }).toEqual({ code: 0, decision: 'deny' });
  });

  it('a scanner that cannot load denies a benign request on the degraded path', async () => {
    stubLib('fallback-row-scan.mjs', "throw new Error('injected scanner load error');\n");
    for (const cfg of [{ enabled: true, enforce: true }, { enabled: true, enforce: false }]) {
      setGuard(cfg);
      const r = await runHook('ls -la');
      expect({ code: r.code, decision: decision(r) }).toEqual({ code: 0, decision: 'deny' });
      expect(r.stderr).toMatch(/fallback scanner could not load: injected scanner load error/);
    }
  });

  it('a scanner that cannot load does not touch a call the guard itself evaluates', async () => {
    stubLib('fallback-row-scan.mjs', "throw new Error('injected scanner load error');\n");
    setGuard({ enabled: true, enforce: true });
    const r = await runHook('ls -la', { SHIELDCORTEX_DIST_ROOT: path.join(REPO, 'dist') });
    expect(r.code).toBe(0);
    expect(decision(r)).not.toBe('deny');
  });

  it('a scanner that cannot load leaves enabled:false unchanged', async () => {
    stubLib('fallback-row-scan.mjs', "throw new Error('injected scanner load error');\n");
    setGuard({ enabled: false });
    const r = await runHook('ls -la');
    expect({ code: r.code, stdout: r.stdout, stderr: r.stderr }).toEqual({ code: 0, stdout: '', stderr: '' });
  });
});

describe('degraded scan: the complete fallback surface or a denial', () => {
  it.each([
    ['enforcing', { enabled: true, enforce: true }],
    ['advisory', { enabled: true, enforce: false }],
  ])('guard missing, %s: a fallback surface longer than the scan reads is denied; a complete one keeps the degraded policy', async (_label, cfg) => {
    setGuard(cfg);
    const atCap = await runHook(benign(CAP));
    expect({ code: atCap.code, decision: decision(atCap) }).toEqual({ code: 0, decision: null });
    expect(atCap.stderr).toMatch(/fallback matched nothing/);
    const over = await runHook(benign(CAP + 1));
    expect({ code: over.code, decision: decision(over) }).toEqual({ code: 0, decision: 'deny' });
  });

  it('evaluator exception: the same rule (a complete fallback surface keeps the degraded policy, longer is denied)', async () => {
    stubDist({ 'tool-action-guard.js': "export function evaluateToolCall() { throw new Error('injected evaluator error'); }\n" });
    setGuard({ enabled: true, enforce: false });
    const short = await runHook('ls -la');
    expect({ code: short.code, decision: decision(short) }).toEqual({ code: 0, decision: null });
    expect(short.stderr).toMatch(/evaluation error\) — allowing Bash \(fallback matched nothing; fail-open\)/);
    const over = await runHook(benign(CAP + 1));
    expect({ code: over.code, decision: decision(over) }).toEqual({ code: 0, decision: 'deny' });
  });
});

describe('enabled guard: a request that is not well formed denies, in both postures', () => {
  const malformed: Array<[string, string]> = [
    ['not JSON', 'ls -la'],
    ['truncated JSON', '{"tool_name":"Bash","tool_input":{"command":"ls"'],
    ['tool_input not an object', JSON.stringify({ tool_name: 'Bash', tool_input: 'ls' })],
    ['tool_input missing', JSON.stringify({ tool_name: 'Bash' })],
    ['tool_name missing', JSON.stringify({ tool_input: { command: 'ls' } })],
    ['an array', JSON.stringify([{ tool_name: 'Bash', tool_input: { command: 'ls' } }])],
  ];
  it.each(malformed)('%s', async (_label, stdin) => {
    for (const cfg of [{ enabled: true, enforce: true }, { enabled: true, enforce: false }]) {
      setGuard(cfg);
      const r = await runRaw(stdin, { SHIELDCORTEX_DIST_ROOT: path.join(REPO, 'dist') });
      expect({ enforce: cfg.enforce, code: r.code, decision: decision(r) }).toEqual({ enforce: cfg.enforce, code: 0, decision: 'deny' });
      expect(r.stdout).toMatch(/could not parse this PreToolUse request/);
    }
  });

  it('a well-formed benign request is not affected', async () => {
    setGuard({ enabled: true, enforce: true });
    const r = await runHook('ls -la', { SHIELDCORTEX_DIST_ROOT: path.join(REPO, 'dist') });
    expect(decision(r)).not.toBe('deny');
  });

  it('enabled:false: a malformed request is answered as before (no decision)', async () => {
    setGuard({ enabled: false });
    const r = await runRaw('ls -la');
    expect({ code: r.code, stdout: r.stdout }).toEqual({ code: 0, stdout: '' });
  });
});

describe('enabled:false: unchanged, and no guard module is imported', () => {
  it('answers with no decision before any guard module loads; the same stubs load once enabled', async () => {
    const marker = path.join(tempHome, 'guard-imported');
    const recordImport = `import { appendFileSync } from 'node:fs';\nappendFileSync(${JSON.stringify(marker)}, 'x');\n`;
    stubDist({
      'tool-action-guard.js': `${recordImport}export function evaluateToolCall() { return { decision: 'allow', severity: 'benign', signals: [] }; }\n`,
      'enforcement-binding.js': `${recordImport}export function attachEnforcementBinding(e) { return e; }\n`,
    });
    stubLib('harness-pid.mjs', "export function resolveHarnessHolder() { throw new Error('injected internal error'); }\n");

    setGuard({ enabled: false });
    const off = await runHook(benign(CAP + 1));
    expect({ code: off.code, stdout: off.stdout, imported: fs.existsSync(marker) }).toEqual({ code: 0, stdout: '', imported: false });

    setGuard({ enabled: true, enforce: true });
    const on = await runHook('ls -la');
    expect(fs.existsSync(marker)).toBe(true);
    expect(decision(on)).toBe('deny');
  });
});
