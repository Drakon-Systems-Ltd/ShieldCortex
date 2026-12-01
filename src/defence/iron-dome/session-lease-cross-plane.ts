/**
 * #854 — is the session holding this lease, on the OTHER enforcement plane,
 * this very session? Answered from host-owned evidence only.
 *
 * A Claude Code CLI launched by an OpenClaw gateway (the `claude-cli`
 * backend) sends every tool call through two planes under two DIFFERENT ids:
 * the PreToolUse hook sees Claude's session id and leases as
 * sc-HMAC(claude id) with the claude child's pid; the gateway plugin sees
 * OpenClaw's own session id. Same session, two keys — so the plugin plane was
 * refused "held by another session (sc-…, pid <its own claude child>)".
 *
 * Neither plane's context carries the other's id (OpenClaw 2026.11.13's
 * PluginHookToolContext still has no harness session id). The pairing is
 * proven instead from two things the HOST owns, and both must agree:
 *
 *   1. The holder pid is a live process THIS gateway launched (a descendant of
 *      the gateway process), and its command line — written by the gateway —
 *      names a Claude session (`--session-id X` / `--resume X`, never with
 *      `--fork-session`) whose salted key is exactly the lease holder. This
 *      binds the lease record to a process and the process to an id, for the
 *      CURRENT run, and it defeats pid reuse and forged records.
 *   2. The gateway's own session store (api.runtime.agent.session) binds THIS
 *      OpenClaw session — its live incarnation (`entry.sessionId` equals the
 *      calling session) — to X, and no other session in the agent's store
 *      names X (a fork copies its parent's id until its own run settles).
 *
 * Ancestry is never identity on its own: every session on a gateway descends
 * from it. Nothing a tool call supplies (arguments, model output) is read.
 *
 * Outcomes:
 *   - `same`: proven — the caller may re-enter (never take over) the hold;
 *   - `other`: the evidence says the holder is NOT this session (another
 *     session's CLI child, or not a CLI child of this gateway at all) — the
 *     ordinary "held by another session" refusal is the truth;
 *   - `unproven`: the holder IS a CLI child of this gateway but the binding
 *     cannot be shown (the commonest case: the FIRST run of a new CLI
 *     session, whose binding the host records only when the run finishes).
 *     The caller must still refuse, but must not blame "another session".
 */
import { execFileSync } from 'child_process';
import fs from 'fs';

import { SESSION_KEY_RE } from './session-lease.js';

export interface ProcessInfo {
  ppid: number;
  argv: string[];
}

export type ReadProcess = (pid: number) => ProcessInfo | null;

/** The slice of OpenClaw's plugin session runtime this module reads. */
export interface HostSessionStoreLike {
  getSessionEntryAsync?: (p: { sessionKey: string; agentId?: string; readConsistency?: 'latest' }) => Promise<unknown>;
  getSessionEntry?: (p: { sessionKey: string; agentId?: string }) => unknown;
  listSessionEntriesAsync?: (p: { agentId: string; readConsistency?: 'latest' }) => Promise<unknown>;
  listSessionEntries?: (p?: { agentId?: string; readOnly?: boolean }) => unknown;
}

export interface CrossPlaneProofInput {
  /** The hold that refused the call (LeaseGateResult.held). */
  held: { holder: string; pid?: number | null } | null | undefined;
  /** The calling session, as the HOST handed it to the plugin hook. */
  host: { sessionId?: string; sessionKey?: string; agentId?: string };
  store: HostSessionStoreLike | null | undefined;
  /** session-guard's sessionKeyFor — the hook plane's formula and salt. */
  keyFor: (claudeSessionId: string) => string | null | undefined;
  /** The gateway process; defaults to this process (the plugin runs in it). */
  gatewayPid?: number;
  readProcess?: ReadProcess;
  /** Upper bound on each host-store read. */
  storeTimeoutMs?: number;
}

export type CrossPlaneProof =
  | { verdict: 'same'; holder: string }
  | { verdict: 'other' }
  | { verdict: 'unproven'; why: string };

const OTHER: CrossPlaneProof = { verdict: 'other' };
const CLAUDE_CLI_BACKEND = 'claude-cli';
const SESSION_FLAGS = ['--session-id', '--resume', '-r'];
const MAX_HOPS = 16;

const validPid = (pid: unknown): pid is number => typeof pid === 'number' && Number.isInteger(pid) && pid > 1;

function nonBlank(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

function unproven(why: string): CrossPlaneProof {
  return { verdict: 'unproven', why };
}

/** Parent pid + argv from the process table. Null when it cannot be read. */
export function readProcessInfo(pid: number): ProcessInfo | null {
  try {
    if (process.platform === 'linux') {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
      const rparen = stat.lastIndexOf(')');
      if (rparen < 0) return null;
      const ppid = Number(stat.slice(rparen + 2).split(' ')[1]);
      const argv = fs.readFileSync(`/proc/${pid}/cmdline`).toString('utf8').split('\0').filter(Boolean);
      return Number.isInteger(ppid) && ppid >= 0 && argv.length > 0 ? { ppid, argv } : null;
    }
    if (process.platform === 'darwin' || process.platform === 'freebsd' || process.platform === 'openbsd') {
      const line = execFileSync('ps', ['-ww', '-o', 'ppid=,args=', '-p', String(pid)], {
        encoding: 'utf8', timeout: 1000, stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      const match = line.match(/^(\d+)\s+(.+)$/);
      return match ? { ppid: Number(match[1]), argv: match[2].split(/\s+/) } : null;
    }
    return null;
  } catch {
    return null;
  }
}

/** Does `pid` descend from `ancestor`? 'unreadable' when the chain cannot be followed. */
function descendsFrom(pid: number, ancestor: number, read: ReadProcess): 'yes' | 'no' | 'unreadable' {
  if (!validPid(ancestor) || pid === ancestor) return 'no';
  let current = pid;
  for (let hop = 0; hop < MAX_HOPS; hop++) {
    const info = read(current);
    if (!info) return 'unreadable';
    if (info.ppid === ancestor) return 'yes';
    if (info.ppid <= 1) return 'no';
    current = info.ppid;
  }
  return 'no';
}

/** Claude session ids named on a command line, and whether it forks. */
function claudeSessionArgs(argv: string[]): { ids: string[]; fork: boolean } {
  const ids: string[] = [];
  let fork = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--fork-session') fork = true;
    for (const flag of SESSION_FLAGS) {
      if (arg === flag && i + 1 < argv.length) ids.push(argv[i + 1]);
      else if (arg.startsWith(`${flag}=`)) ids.push(arg.slice(flag.length + 1));
    }
  }
  return { ids: ids.map((id) => id.trim()).filter(Boolean), fork };
}

/** Every native CLI session id an OpenClaw session entry names, any backend. */
function nativeSessionIds(entry: unknown): string[] {
  if (!entry || typeof entry !== 'object') return [];
  const e = entry as Record<string, unknown>;
  const out: string[] = [];
  if (e.cliSessionBindings && typeof e.cliSessionBindings === 'object') {
    for (const b of Object.values(e.cliSessionBindings as Record<string, unknown>)) {
      const id = nonBlank((b as Record<string, unknown> | null)?.sessionId);
      if (id) out.push(id);
    }
  }
  if (e.cliSessionIds && typeof e.cliSessionIds === 'object') {
    for (const v of Object.values(e.cliSessionIds as Record<string, unknown>)) {
      const id = nonBlank(v);
      if (id) out.push(id);
    }
  }
  const legacy = nonBlank(e.claudeCliSessionId);
  if (legacy) out.push(legacy);
  return out;
}

/** This entry's own `claude-cli` binding. */
function claudeBinding(entry: Record<string, unknown>): { id?: string; forking: boolean } {
  const bindings = entry.cliSessionBindings as Record<string, unknown> | undefined;
  const binding = bindings && typeof bindings === 'object'
    ? (bindings[CLAUDE_CLI_BACKEND] as Record<string, unknown> | undefined)
    : undefined;
  const ids = entry.cliSessionIds as Record<string, unknown> | undefined;
  const id = nonBlank(binding?.sessionId) ?? (ids && typeof ids === 'object' ? nonBlank(ids[CLAUDE_CLI_BACKEND]) : undefined);
  return { id, forking: binding?.forkNextResume === true };
}

const UNREADABLE = Symbol('unreadable');

async function bounded<T>(work: () => Promise<T> | T, ms: number): Promise<T | typeof UNREADABLE> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      Promise.resolve().then(work),
      new Promise<typeof UNREADABLE>((res) => { timer = setTimeout(() => res(UNREADABLE), ms); }),
    ]);
  } catch {
    return UNREADABLE;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function readEntry(store: HostSessionStoreLike, sessionKey: string, agentId: string, ms: number) {
  if (typeof store.getSessionEntryAsync === 'function') {
    return bounded(() => store.getSessionEntryAsync!({ sessionKey, agentId, readConsistency: 'latest' }), ms);
  }
  if (typeof store.getSessionEntry === 'function') return bounded(() => store.getSessionEntry!({ sessionKey, agentId }), ms);
  return UNREADABLE;
}

async function readRows(store: HostSessionStoreLike, agentId: string, ms: number) {
  if (typeof store.listSessionEntriesAsync === 'function') {
    return bounded(() => store.listSessionEntriesAsync!({ agentId, readConsistency: 'latest' }), ms);
  }
  if (typeof store.listSessionEntries === 'function') return bounded(() => store.listSessionEntries!({ agentId, readOnly: true }), ms);
  return UNREADABLE;
}

export async function proveCrossPlaneHolder(input: CrossPlaneProofInput): Promise<CrossPlaneProof> {
  try {
    const { held, host } = input;
    if (!held || typeof held.holder !== 'string' || !SESSION_KEY_RE.test(held.holder) || !validPid(held.pid)) return OTHER;
    const pid = held.pid;
    const read = input.readProcess ?? readProcessInfo;

    // 1. The holder is a process this gateway launched, running as the holder.
    const lineage = descendsFrom(pid, input.gatewayPid ?? process.pid, read);
    if (lineage === 'no') return OTHER;
    if (lineage === 'unreadable') return unproven('the holder process could not be read');
    const info = read(pid);
    if (!info) return unproven('the holder process could not be read');
    const { ids, fork } = claudeSessionArgs(info.argv);
    if (fork) return unproven('it is a forked CLI session, whose new id the host has not recorded yet');
    const launchedAs = ids.find((id) => {
      try { return input.keyFor(id) === held.holder; } catch { return false; }
    });
    if (!launchedAs) return unproven('its command line does not name the session holding the lease');

    // 2. The host's session store binds THIS session, and only it, to that id.
    const sessionKey = nonBlank(host.sessionKey);
    const sessionId = nonBlank(host.sessionId);
    const agentId = nonBlank(host.agentId);
    if (!sessionKey || !sessionId || !agentId) return unproven('the host did not identify the calling session');
    const store = input.store;
    if (!store || typeof store !== 'object') return unproven('this host exposes no session store to plugins');
    const ms = input.storeTimeoutMs ?? 2000;
    const [entry, rows] = await Promise.all([readEntry(store, sessionKey, agentId, ms), readRows(store, agentId, ms)]);
    if (entry === UNREADABLE || rows === UNREADABLE || !Array.isArray(rows)) {
      return unproven('the host session store could not be read');
    }
    const owners = new Set<string>();
    for (const row of rows) {
      const r = row as { sessionKey?: unknown; entry?: unknown } | null;
      if (!r || typeof r !== 'object' || typeof r.sessionKey !== 'string') return unproven('the host session store could not be read');
      if (nativeSessionIds(r.entry).includes(launchedAs)) owners.add(r.sessionKey);
    }
    const live = entry && typeof entry === 'object' && nonBlank((entry as Record<string, unknown>).sessionId) === sessionId
      ? claudeBinding(entry as Record<string, unknown>)
      : undefined;
    if (live?.id === launchedAs && !live.forking && owners.size === 1 && owners.has(sessionKey)) {
      return { verdict: 'same', holder: held.holder };
    }
    if (owners.size > 0 && !owners.has(sessionKey)) return OTHER;
    if (owners.size > 1) return unproven('more than one session names that CLI session (a fork in progress)');
    if (owners.has(sessionKey)) {
      return unproven("this session's record of that CLI session is stale or pending (a reset or fork since it was written)");
    }
    return unproven(
      'the host has not bound that CLI session to this session (a new CLI session is recorded only when its first run finishes)',
    );
  } catch {
    return unproven('the host evidence could not be evaluated');
  }
}
