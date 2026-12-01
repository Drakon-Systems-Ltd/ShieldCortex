import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createHmac } from 'node:crypto';
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { createInterceptor, DEFAULT_CONFIG } from '../../plugins/openclaw/interceptor.js';
import { actionLeaseAdapters } from '../../plugins/openclaw/index.js';
import * as defence from '../defence/index.js';
import { evaluateToolCallLease } from '../defence/iron-dome/session-lease-store.js';

/**
 * #854 (v2) — the guard must not refuse its own session's lease.
 *
 * Shape (a), cross-plane with DIFFERENT ids: a Claude Code CLI launched by an
 * OpenClaw gateway reports Claude's session id to the PreToolUse hook, while
 * the gateway's plugin sees OpenClaw's own session id. The hook takes the
 * lease (holder sc-HMAC(claude id), pid = the claude child); the plugin plane
 * of the SAME OpenClaw session then sees "held by another session (sc-…, pid
 * <its own claude child>)". The fix proves the holder is this session's own
 * CLI child from HOST state only: the gateway's session store binds this
 * OpenClaw session to the Claude id, AND the holder pid is a live process this
 * gateway launched whose command line names that Claude id. Ancestry alone is
 * never identity.
 *
 * Shape (b), sandbox: (1) in a sandbox whose salt cannot be persisted, the
 * in-process plane minted a NEW salt on every call, so one session got a new
 * identity per call and its own earlier hold — pid = its own process — read
 * as a peer's; (2) the holder pid is only meaningful in its writer's pid
 * namespace, and a fresh container reuses small pids, so a dead holder's pid
 * can name a live process (often the refused worker itself).
 *
 * Every process below is REAL: the hook is the real script, the "claude"
 * child is a real process with a real command line, and the "gateway" is this
 * jest worker (the plugin runs in-process in the gateway).
 */

const HOOK_PATH = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts', 'pre-tool-hook.mjs');
const DIST_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'dist');
const SALT = 'cd'.repeat(32);
const COMMAND = 'npm publish';
const AGENT = 'main';
const LINUX = process.platform === 'linux';
const itLinux = LINUX ? it : it.skip;

const OC_SESSION = '52bc8d3b-2aa5-42ff-a47b-83a5ee4e528c';
const OC_KEY = 'agent:main:cron:c1d068ed:run:1';
const CLAUDE_ID = '197aad1c-fc24-4a75-90dc-2c57712a7090';
const OTHER_OC_SESSION = '6f1d2c3b-0000-4000-8000-000000000002';
const OTHER_OC_KEY = 'agent:main:cron:other:run:1';
const OTHER_CLAUDE_ID = '7a7a7a7a-1111-4111-8111-111111111111';

let home: string;
let stateDir: string;
let scratch: string;
const children: ChildProcess[] = [];
const detachedPids: number[] = [];
const savedEnv: Record<string, string | undefined> = {};
const ENV_KEYS = ['SHIELDCORTEX_CONFIG_DIR', 'SHIELDCORTEX_SESSION_SALT'] as const;

beforeEach(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), 'sc-lease-854v2-')));
  stateDir = join(home, '.shieldcortex');
  scratch = join(home, 'scratch');
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(scratch, { recursive: true });
  writeFileSync(join(stateDir, 'config.json'), JSON.stringify({ actionGuard: { enabled: true, enforce: true } }));
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  process.env.SHIELDCORTEX_CONFIG_DIR = stateDir;
  process.env.SHIELDCORTEX_SESSION_SALT = SALT;
});

afterEach(() => {
  for (const c of children.splice(0)) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  for (const pid of detachedPids.splice(0)) { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  try { chmodSync(join(home, 'ro-home', '.shieldcortex'), 0o700); } catch { /* not used */ }
  rmSync(home, { recursive: true, force: true });
});

function keyFor(id: string, salt = SALT): string {
  return `sc-${createHmac('sha256', salt).update(`action-guard-session:${id}`).digest('hex').slice(0, 16)}`;
}

/**
 * A stand-in `claude` child: a real long-lived process whose command line
 * carries the session flag exactly as the gateway passes it, and which runs
 * the REAL hook as its own child (so the hook resolves THIS process as its
 * harness and records its pid). Prints the hook's result as one JSON line and
 * stays alive, like a claude child mid-turn.
 */
const FAKE_CLAUDE = `
import { spawn } from 'node:child_process';
const child = spawn(process.execPath, [process.env.FAKE_HOOK_PATH], { stdio: ['pipe', 'pipe', 'pipe'], env: process.env });
let out = '', err = '';
child.stdout.on('data', (c) => { out += c; });
child.stderr.on('data', (c) => { err += c; });
child.on('close', (code) => { process.stdout.write(JSON.stringify({ out, err, code }) + '\\n'); });
child.stdin.end(process.env.FAKE_HOOK_INPUT);
setInterval(() => {}, 1 << 30);
`;

function hookEnv(claudeId: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    SHIELDCORTEX_CONFIG_DIR: stateDir,
    SHIELDCORTEX_DIST_ROOT: DIST_ROOT,
    SHIELDCORTEX_SESSION_SALT: SALT,
    FAKE_HOOK_PATH: HOOK_PATH,
    FAKE_HOOK_INPUT: JSON.stringify({
      session_id: claudeId, cwd: '/tmp', permission_mode: 'default',
      tool_name: 'mcp__openclaw__exec', tool_input: { command: COMMAND },
    }),
  };
}

type HookResult = { out: string; err: string; code: number };

/** The gateway launches a claude child (a direct descendant of this process). */
function launchClaudeChild(claudeId: string, sessionArgs: string[] = ['--session-id', claudeId]): Promise<{ pid: number; hook: HookResult }> {
  const script = join(scratch, 'fake-claude.mjs');
  writeFileSync(script, FAKE_CLAUDE);
  const child = spawn(process.execPath, [script, '-p', '--output-format', 'stream-json', ...sessionArgs], {
    stdio: ['ignore', 'pipe', 'pipe'], env: hookEnv(claudeId),
  });
  children.push(child);
  return new Promise((res, reject) => {
    let buf = '';
    child.stdout!.on('data', (c) => {
      buf += c.toString();
      const nl = buf.indexOf('\n');
      if (nl >= 0) res({ pid: child.pid!, hook: JSON.parse(buf.slice(0, nl)) });
    });
    child.on('error', reject);
    child.on('exit', (code) => reject(new Error(`fake claude exited early (${code})`)));
  });
}

/** A claude for the same id that this gateway did NOT launch (reparented away). */
async function launchForeignClaude(claudeId: string): Promise<{ pid: number; hook: HookResult }> {
  const script = join(scratch, 'fake-claude.mjs');
  writeFileSync(script, FAKE_CLAUDE);
  const outFile = join(scratch, `foreign-${Date.now()}.out`);
  const sh = spawnSync('/bin/sh', ['-c', `"${process.execPath}" "${script}" -p --session-id ${claudeId} > "${outFile}" 2>&1 < /dev/null & echo $!`], {
    env: hookEnv(claudeId), encoding: 'utf8',
  });
  const pid = Number(sh.stdout.trim());
  detachedPids.push(pid);
  for (let i = 0; i < 200; i++) {
    const text = existsSync(outFile) ? readFileSync(outFile, 'utf8') : '';
    const nl = text.indexOf('\n');
    if (nl >= 0) return { pid, hook: JSON.parse(text.slice(0, nl)) };
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('foreign claude produced no hook result');
}

type Row = { sessionKey: string; entry: Record<string, unknown> };

/** OpenClaw's plugin session runtime (`api.runtime.agent.session`), host-owned rows. */
function hostStore(rows: Row[]) {
  return {
    getSessionEntryAsync: async ({ sessionKey }: { sessionKey: string; agentId?: string }) =>
      rows.find((r) => r.sessionKey === sessionKey)?.entry,
    listSessionEntriesAsync: async (_p: { agentId: string }) => rows.map((r) => ({ ...r })),
  };
}

function boundRow(sessionKey: string, sessionId: string, claudeId?: string, extra: Record<string, unknown> = {}): Row {
  return {
    sessionKey,
    entry: {
      sessionId,
      ...(claudeId ? { cliSessionIds: { 'claude-cli': claudeId }, cliSessionBindings: { 'claude-cli': { sessionId: claudeId, ...extra } } } : {}),
    },
  };
}

const allowAll = () => ({
  decision: 'allow', severity: 'benign', family: 'exec', action: 'exec', reason: 'allowed', signals: [] as string[],
});
const okPipeline = () => ({
  allowed: true,
  firewall: { result: 'ALLOW' as const, reason: '', threatIndicators: [] as string[], anomalyScore: 0, blockedPatterns: [] as string[] },
  trust: { score: 0.5 }, sensitivity: { level: 'INTERNAL' }, fragmentation: null, auditId: 1,
});

/** The OpenClaw plane: the production adapters with the host's session runtime. */
function gatewayPlane(rows: Row[]) {
  const adapters = actionLeaseAdapters(defence as never, { sessionStore: () => hostStore(rows) });
  const interceptor = createInterceptor(
    { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce: true, autoApprove: [] } } as never,
    okPipeline as never,
    { evaluateToolCall: allowAll as never, ...adapters },
  );
  return (sessionId: string, sessionKey: string, args: Record<string, unknown> = { command: COMMAND }) =>
    interceptor.handleToolCall({ toolName: 'exec', arguments: args, sessionId, sessionKey, agentId: AGENT } as never);
}

function leaseFile(): { leases: Record<string, Record<string, unknown>> } {
  return JSON.parse(readFileSync(join(stateDir, 'leases', 'leases.json'), 'utf-8'));
}

function record(scope = 'npm-publish'): Record<string, unknown> | undefined {
  const file = join(stateDir, 'leases', 'leases.json');
  return existsSync(file) ? leaseFile().leases[scope] : undefined;
}

// ── (a) cross-plane, bridged different ids ──────────────────────────────────

describe('#854 v2 (a) — the parent CLI holds; the gateway plane of the SAME session is allowed', () => {
  itLinux('fresh-minted --session-id: the hook holds as the claude child; the bound OpenClaw session re-enters', async () => {
    const claude = await launchClaudeChild(CLAUDE_ID);
    expect(claude.hook.err).not.toContain('SESSION-LEASE refused');
    const held = record();
    expect(held?.holder).toBe(keyFor(CLAUDE_ID));
    expect(held?.pid).toBe(claude.pid);

    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, OTHER_CLAUDE_ID)]);
    await expect(call(OC_SESSION, OC_KEY)).resolves.toBeUndefined();
    // Re-entry, never takeover: the hold is still the CLI child's.
    expect(record()?.holder).toBe(keyFor(CLAUDE_ID));
    expect(record()?.pid).toBe(claude.pid);
  });

  itLinux('resumed turn (--resume <id>) is proven the same way', async () => {
    const claude = await launchClaudeChild(CLAUDE_ID, ['--resume', CLAUDE_ID]);
    expect(record()?.pid).toBe(claude.pid);
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).resolves.toBeUndefined();
  });

  itLinux('a freeze still outranks a proven same-session pairing', async () => {
    await launchClaudeChild(CLAUDE_ID);
    writeFileSync(join(stateDir, 'DECISIONS.md'), '| FROZEN | nobody publishes to npm until the review completes |\n');
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/FROZEN/);
  });
});

describe('#854 v2 (a) — a genuinely different session is still refused', () => {
  itLinux('the hold is another OpenClaw session\'s CLI child → "held by another session"', async () => {
    await launchClaudeChild(OTHER_CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, OTHER_CLAUDE_ID)]);
    await expect(call(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session \(sc-[a-f0-9]{16}/);
    expect(record()?.holder).toBe(keyFor(OTHER_CLAUDE_ID));
  });

  itLinux('a session with no CLI binding cannot ride a bound session\'s hold', async () => {
    await launchClaudeChild(OTHER_CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, OTHER_CLAUDE_ID)]);
    await expect(call(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session/);
  });
});

describe('#854 v2 (a) — identity that cannot be established fails closed, and says so', () => {
  itLinux('first run of a new CLI session (binding not committed yet): refused as UNPROVEN, not as "another session"', async () => {
    const claude = await launchClaudeChild(CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION)]);
    const err = await call(OC_SESSION, OC_KEY).then(() => null, (e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    expect(err!.message).not.toMatch(/held by another session/);
    expect(err!.message).toMatch(/cannot prove/);
    expect(err!.message).toContain(`pid ${claude.pid}`);
    expect(err!.message).not.toContain(CLAUDE_ID); // the raw Claude id is never echoed
    expect(record()?.holder).toBe(keyFor(CLAUDE_ID));
  });

  itLinux('a fork (two sessions naming one Claude id) is not proof', async () => {
    await launchClaudeChild(CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, CLAUDE_ID)]);
    await expect(call(OC_SESSION, OC_KEY)).rejects.toThrow(/cannot prove/);
  });

  itLinux('a --fork-session child is not proof even when the parent id is bound', async () => {
    await launchClaudeChild(CLAUDE_ID, ['--resume', CLAUDE_ID, '--fork-session']);
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/ShieldCortex: tool call blocked/);
  });

  it('no host session runtime (older host): the plane keeps today\'s refusal', async () => {
    writeLease({ holder: keyFor(CLAUDE_ID), pid: process.pid });
    const adapters = actionLeaseAdapters(defence as never);
    const gate = await adapters.checkActionLease!('exec', { command: COMMAND }, OC_SESSION, { sessionKey: OC_KEY, agentId: AGENT } as never);
    expect(gate?.decision.verdict).not.toBe('allow');
  });
});

describe('#854 v2 (a) — forged or claimed identity without host proof is refused', () => {
  itLinux('store binds the id, but the holder is a claude this gateway did NOT launch', async () => {
    const foreign = await launchForeignClaude(CLAUDE_ID);
    expect(record()?.pid).toBe(foreign.pid);
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session/);
  });

  itLinux('a forged lease record names the bound id but points at a gateway child running a DIFFERENT session', async () => {
    const other = await launchClaudeChild(OTHER_CLAUDE_ID);
    writeLease({ holder: keyFor(CLAUDE_ID), pid: other.pid });
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/ShieldCortex: tool call blocked/);
    expect(record()?.holder).toBe(keyFor(CLAUDE_ID));
  });

  itLinux('the Claude id claimed in the tool call\'s own arguments is ignored', async () => {
    await launchClaudeChild(CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION)]);
    await expect(call(OC_SESSION, OC_KEY, { command: COMMAND, session_id: CLAUDE_ID, cliSessionId: CLAUDE_ID }))
      .rejects.toThrow(/ShieldCortex: tool call blocked/);
  });

  itLinux('a row whose sessionId is not the calling session (reset since binding) is not proof', async () => {
    await launchClaudeChild(CLAUDE_ID);
    await expect(gatewayPlane([boundRow(OC_KEY, 'an-older-session-id', CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/ShieldCortex: tool call blocked/);
  });
});

// ── (b) the sandbox shape ───────────────────────────────────────────────────

function writeLease(rec: Record<string, unknown>, scope = 'npm-publish'): void {
  const now = Date.now();
  mkdirSync(join(stateDir, 'leases'), { recursive: true });
  writeFileSync(join(stateDir, 'leases', 'leases.json'), JSON.stringify({
    leases: { [scope]: { acquiredAtMs: now - 4000, expiresAtMs: now + 600_000, token: 't', ...rec } },
  }));
}

function ownPidNs(): string {
  return readlinkSync('/proc/self/ns/pid');
}

function startTimeOf(pid: number): number {
  const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
  return Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]);
}

function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
  return Number(r.stdout);
}

describe('#854 v2 (b) — sandbox whose salt cannot be persisted', () => {
  const canDropWrite = LINUX && typeof process.getuid === 'function' && process.getuid() !== 0;
  const itRo = canDropWrite ? it : it.skip;

  function sandboxPlane() {
    delete process.env.SHIELDCORTEX_SESSION_SALT;
    const roHome = join(home, 'ro-home');
    mkdirSync(join(roHome, '.shieldcortex'), { recursive: true });
    chmodSync(join(roHome, '.shieldcortex'), 0o500); // read-only, no salt file
    const mod = {
      ...defence,
      leaseIdentityFor: (id: string | null | undefined) => defence.leaseIdentityFor(id, { home: roHome }),
      sessionKeyFor: (id: string) => defence.sessionKeyFor(id, { home: roHome }),
    };
    const adapters = actionLeaseAdapters(mod as never);
    const interceptor = createInterceptor(
      { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce: true, autoApprove: [] } } as never,
      okPipeline as never,
      { evaluateToolCall: allowAll as never, ...adapters },
    );
    return (sessionId: string) => interceptor.handleToolCall({ toolName: 'exec', arguments: { command: COMMAND }, sessionId });
  }

  itRo('the same session is not refused by its own earlier hold (holder pid = its own process)', async () => {
    const call = sandboxPlane();
    await expect(call('sandbox-session')).resolves.toBeUndefined();
    expect(record()?.pid).toBe(process.pid);
    await expect(call('sandbox-session')).resolves.toBeUndefined();
    await expect(call('sandbox-session')).resolves.toBeUndefined();
  });

  itRo('a different session in the same sandbox is still refused', async () => {
    const call = sandboxPlane();
    await expect(call('sandbox-session')).resolves.toBeUndefined();
    await expect(call('another-sandbox-session')).rejects.toThrow(/held by another session/);
  });
});

describe('#854 v2 (b) — holder liveness is pid-namespace and start-time aware', () => {
  const opts = (self: string) => ({ self, dir: stateDir });

  itLinux('acquire records the holder\'s pid namespace and start time', () => {
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { ...opts(keyFor('a')), holderPid: process.pid });
    expect(gate?.acquired).toBe(true);
    expect(record()?.pidNs).toBe(ownPidNs());
    expect(record()?.pidStart).toBe(startTimeOf(process.pid));
  });

  itLinux('a stale hold whose pid was REUSED (same namespace, different start time) is reaped, even when the pid is the caller\'s own', () => {
    writeLease({ holder: keyFor('dead-sandbox-run'), pid: process.pid, pidNs: ownPidNs(), pidStart: startTimeOf(process.pid) - 1 });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('new-sandbox-run')));
    expect(gate?.decision.verdict).toBe('allow');
    expect(record()?.holder).toBe(keyFor('new-sandbox-run'));
  });

  itLinux('a live holder (same namespace, same start time) still binds a different session', () => {
    writeLease({ holder: keyFor('live-peer'), pid: process.pid, pidNs: ownPidNs(), pidStart: startTimeOf(process.pid) });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('someone-else')));
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/held by another session/);
  });

  itLinux('a holder from ANOTHER pid namespace is never reaped by a local "no such pid"', () => {
    writeLease({ holder: keyFor('container-peer'), pid: deadPid(), pidNs: 'pid:[1]', pidStart: 1 });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('host-session')));
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/different pid namespace/);
  });

  itLinux('a foreign-namespace pid that happens to be live here is not taken as proof of life either — the reason says so', () => {
    writeLease({ holder: keyFor('container-peer'), pid: process.pid, pidNs: 'pid:[1]', pidStart: 1 });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('host-session')));
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/different pid namespace/);
  });

  itLinux('the same session re-enters regardless of pid bookkeeping', () => {
    writeLease({ holder: keyFor('me'), pid: process.pid, pidNs: 'pid:[1]', pidStart: 1 });
    expect(evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('me')))?.decision.verdict).toBe('allow');
  });

  it('legacy records without namespace/start fields keep the #438 behaviour', () => {
    writeLease({ holder: keyFor('legacy-live'), pid: process.pid });
    expect(evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('x')))?.decision.verdict).toBe('held');
    writeLease({ holder: keyFor('legacy-dead'), pid: deadPid() });
    expect(evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('x')))?.decision.verdict).toBe('allow');
  });
});
