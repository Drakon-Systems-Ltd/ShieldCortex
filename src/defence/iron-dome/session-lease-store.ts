/**
 * Iron Dome — Session Action Lease, fs layer (#227 completion).
 *
 * Turns the pure lease arithmetic in session-lease.ts into an actual control:
 * a real ledger location, a real per-scope lease store with acquire/refresh/
 * release and crash recovery, and ONE entry point — `evaluateToolCallLease` —
 * that both enforcement planes call (the Claude Code PreToolUse hook lazy-
 * loads this from dist; the OpenClaw interceptor receives it injected via the
 * defence module, the same route `evaluateToolCall` travels).
 *
 * STORAGE IS FLAT JSON, NOT SQLITE — deliberately. The Claude Code hook has no
 * DB on its hot path (the native binding breaking is a documented fleet
 * failure mode, and the guard must outlive it). A lease store one plane cannot
 * read is a plane that silently does not bind — the exact capability
 * dishonesty this PR was blocked over. Pattern follows action-approvals.ts:
 * atomic tmp+rename writes (0o600), TTL discipline, corrupt store read as
 * empty.
 *
 * CONCURRENCY, honestly (do not overclaim — a security module must not): the
 * lease file gives BEST-EFFORT coordination between HONEST sessions, not true
 * mutual exclusion. Acquire is read → atomic-rename → re-read-verify, but two
 * processes that both read the scope free can each rename and each then see
 * their own token, so a tight race CAN double-hold (last-writer-wins on the
 * file; both may believe they won). This is acceptable because the LEASE is
 * the soft half: it produces the "another session is doing X, wait" nicety.
 * The FREEZE — the hard control, the thing 10 Aug actually needed — lives in
 * DECISIONS.md, is checked before any lease logic, and is unaffected by this
 * race. True mutual exclusion would need SQLite BEGIN IMMEDIATE, which cannot
 * serve the Claude Code hook plane (no DB on its hot path); binding both
 * planes best-effort beats binding one plane perfectly. Stated so it is a
 * decision, not a surprise.
 *
 * FREEZE > LEASE, everywhere: the ledger check runs before any lease logic
 * and a refused action acquires nothing.
 *
 * TAMPER EVIDENCE, not proof: the ledger hash below detects an out-of-band
 * ledger edit — but it lives in the same owner-writable tree, so the same
 * out-of-band actor can update the hash to match and erase the evidence. It
 * catches accident and casual tampering, not a determined same-uid attacker;
 * a separate append-only/owner-only sink would be stronger and is future work.
 */

import { createHash, randomBytes } from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

import {
  checkSessionLease,
  scopeForToolCall,
  SCOPE_KEYWORDS,
  SESSION_KEY_RE,
  DEFAULT_LEASE_TTL_MS,
  type LeaseDecision,
  type LeaseRecord,
  type LeaseScope,
} from './session-lease.js';

export { scopeForToolCall };

// ── Paths ───────────────────────────────────────────────────────────────────

/** Honours SHIELDCORTEX_CONFIG_DIR like cloud/config.ts's getConfigDir. */
export function resolveStateDir(env: NodeJS.ProcessEnv = process.env): string {
  return env.SHIELDCORTEX_CONFIG_DIR || path.join(os.homedir(), '.shieldcortex');
}

export function decisionsLedgerPath(dir: string = resolveStateDir()): string {
  return path.join(dir, 'DECISIONS.md');
}

function leasesDir(dir: string): string {
  return path.join(dir, 'leases');
}

function leasesPath(dir: string): string {
  return path.join(leasesDir(dir), 'leases.json');
}

// ── Ledger ──────────────────────────────────────────────────────────────────

/**
 * Read the decisions ledger. THREE-STATE by design:
 *   - '' (empty)  — the file does not exist: nothing was ever frozen. Allow-shaped.
 *   - text        — readable ledger content.
 *   - null        — the file EXISTS but cannot be read (EACCES/EIO/...): refuse-shaped.
 * "Cannot know" and "nothing is frozen" must never collapse into each other.
 */
export function readDecisionsLedger(dir: string = resolveStateDir()): string | null {
  try {
    return fs.readFileSync(decisionsLedgerPath(dir), 'utf-8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return '';
    return null;
  }
}

// ── Lease store ─────────────────────────────────────────────────────────────

interface StoredLease extends LeaseRecord {
  token?: string;
}

interface LeaseFile {
  leases: Partial<Record<string, StoredLease>>;
  /** sha256 of the ledger at last evaluation — tamper evidence, not proof. */
  ledgerHash?: string;
}

function readLeaseFile(dir: string): LeaseFile {
  // Corrupt or absent store reads as empty. For MUTUAL EXCLUSION that is the
  // open direction — accepted: the lease is best-effort coordination between
  // honest sessions. The FREEZE (the hard control) never lives here.
  return readLeaseFileStrict(dir) ?? { leases: {} };
}

/**
 * #854: the lease file, or null when it is absent, unreadable or corrupt.
 * The legacy reader above collapses all of those into "empty"; a caller that
 * must not read "cannot know" as "free" (the cross-plane re-entry) uses this.
 */
function readLeaseFileStrict(dir: string): LeaseFile | null {
  try {
    const parsed = JSON.parse(fs.readFileSync(leasesPath(dir), 'utf-8')) as LeaseFile;
    if (parsed && typeof parsed === 'object' && parsed.leases && typeof parsed.leases === 'object') {
      return parsed;
    }
  } catch {
    /* null below */
  }
  return null;
}

function writeLeaseFile(dir: string, file: LeaseFile): void {
  const target = leasesPath(dir);
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  const tmp = `${target}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(file, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, target);
}

function liveRecord(rec: StoredLease | undefined, nowMs: number): StoredLease | null {
  if (!rec || typeof rec.holder !== 'string') return null;
  const expiry =
    rec.expiresAtMs ?? (rec.acquiredAtMs != null ? rec.acquiredAtMs + DEFAULT_LEASE_TTL_MS : null);
  if (expiry == null || nowMs > expiry) return null;
  // #438: a crashed holder must not wedge the scope for the rest of the TTL.
  // Only reap when the recorded PID is present and confirmed dead. Blank /
  // non-positive / unconfirmed PIDs stay live — fail closed.
  // #854: and a pid from another namespace, or one since reused, is judged
  // by holderLiveness rather than by whatever process now has that number.
  if (holderLiveness(rec).alive === false) return null;
  return rec;
}

/**
 * Same-host liveness of a recorded holder PID.
 *   - false: confirmed dead (ESRCH, or Linux zombie /proc state Z/X)
 *   - true: process table has a live (or permission-denied) entry
 *   - undefined: no PID we can trust — caller must fail closed
 *
 * After kill(pid,0) succeeds, missing /proc/<pid>/stat is NOT death
 * (#438 GPT-6): an empty /proc dir, a PID-namespace mismatch, or macOS
 * can all ENOENT a living process. Only a positively observed Z/X
 * state reaps a still-signallable pid.
 */
export type ProcStatRead = (pid: number) => string | null;

function defaultProcStat(pid: number): string | null {
  try {
    return fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
  } catch {
    return null;
  }
}

export function isHolderPidAlive(
  pid: number | null | undefined,
  readProcStat: ProcStatRead = defaultProcStat,
): boolean | undefined {
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) return undefined;
  try {
    process.kill(pid, 0);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ESRCH') return false;
    // EPERM: the pid exists but we cannot signal it. That is "alive", not dead.
    return true;
  }
  const stat = readProcStat(pid);
  if (stat == null) return true;
  const rparen = stat.lastIndexOf(')');
  const state = rparen >= 0 ? stat.slice(rparen + 2, rparen + 3) : '';
  if (state === 'Z' || state === 'X') return false;
  return true;
}

/**
 * #854: what a NEW Linux writer records in `pidNs` / `timeNs` when it cannot
 * read its own namespace. Never equal to a real link (`pid:[N]`, `time:[N]`),
 * so every reader treats it as a foreign namespace. Distinct from an ABSENT
 * field, which only a writer from before #854 (or off Linux) produces.
 */
export const NS_UNKNOWN = 'unknown';
/**
 * #854 (SF-1): the namespace marker a writer stamps when it could NOT
 * identify its long-lived holder process through an authenticated procfs
 * (the installed hook: its /proc view is not its own pid namespace's, or the
 * ancestor walk did not reach a persistent harness). Such a record carries NO
 * pid (`pid: null`) and no start time — nothing any reader could signal or
 * reap: this reader binds it until its TTL (holderLiveness), the cross-plane
 * proof is unproven, and a pre-#854 reader, which ignores the marker, finds
 * no pid and binds it too (its #438 rule: an absent pid stays held).
 */
export const PID_UNVERIFIED = 'unverified';

/**
 * #854: what a Linux writer records in `timeNs` when its kernel has no time
 * namespaces at all (`/proc/self/ns/time` is ENOENT while `/proc/self/ns/pid`
 * reads). Start times cannot be offset there, so two `none` records compare.
 */
export const TIME_NS_NONE = 'none';

function readNsLink(kind: 'pid' | 'time'): string | null | 'ENOENT' {
  try {
    const ns = fs.readlinkSync(`/proc/self/ns/${kind}`);
    return typeof ns === 'string' && ns ? ns : null;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'ENOENT' ? 'ENOENT' : null;
  }
}

/**
 * #854: this process's pid namespace (`/proc/self/ns/pid`, e.g.
 * `pid:[4026531836]`), or null where there is none to read (non-Linux).
 */
export function ownPidNamespace(): string | null {
  const ns = readNsLink('pid');
  return ns === 'ENOENT' ? null : ns;
}

/**
 * #854: this process's time namespace (`/proc/self/ns/time`), or null. The
 * start time in `/proc/<pid>/stat` is shifted by the READER's time-namespace
 * boottime offset, so two start times compare only within one time namespace.
 */
export function ownTimeNamespace(): string | null {
  const ns = readNsLink('time');
  if (ns !== 'ENOENT') return ns;
  // No time-namespace link while the pid one reads: a kernel without time
  // namespaces (before 5.6, or CONFIG_TIME_NS off) — nothing can offset.
  return ownPidNamespace() !== null ? TIME_NS_NONE : null;
}

/**
 * #854: does the mounted `/proc` index pids in THIS process's pid namespace?
 * Authenticated by namespace identity, not by a pid number (a number can
 * coincide across nested namespaces): `/proc/self/status` `NSpid:` lists this
 * process's pid in every pid namespace from the one that procfs belongs to
 * down to its own. Exactly ONE entry means the procfs belongs to this
 * process's own pid namespace; that entry must then be `process.pid`.
 * Anything else (several entries, a different number, no NSpid line, an
 * unreadable file) is an unauthenticated view, and no pid-indexed procfs
 * observation may be trusted through it.
 */
export function procfsIndexesOwnPidNs(): boolean {
  try {
    const status = fs.readFileSync('/proc/self/status', 'utf8');
    const line = /^NSpid:[ \t]*(.*)$/m.exec(status);
    if (!line) return false;
    const pids = line[1].trim().split(/\s+/).filter(Boolean);
    return pids.length === 1 && /^\d+$/.test(pids[0]) && Number(pids[0]) === process.pid;
  } catch {
    return false;
  }
}

/** #854: what this process can trust about its own view of other processes. */
export interface ProcView {
  pidNs: string | null;
  timeNs: string | null;
  /** procfsIndexesOwnPidNs() */
  procfsOwn: boolean;
}

export function readProcView(): ProcView {
  return { pidNs: ownPidNamespace(), timeNs: ownTimeNamespace(), procfsOwn: procfsIndexesOwnPidNs() };
}

/**
 * #854: may a recorded `pidStart` be compared with what `/proc` shows here?
 * Only when ALL hold: the record's pid namespace is ours, its time namespace
 * is ours (start times are offset per time namespace), and our procfs indexes
 * our own pid namespace. An unknown marker on either field never matches.
 */
export function startTimeComparable(
  rec: { pidNs?: unknown; timeNs?: unknown; pidStart?: unknown },
  view: ProcView,
): boolean {
  return (
    typeof rec.pidNs === 'string' && rec.pidNs !== NS_UNKNOWN && view.pidNs !== null && rec.pidNs === view.pidNs
    && typeof rec.timeNs === 'string' && rec.timeNs !== NS_UNKNOWN && view.timeNs !== null && rec.timeNs === view.timeNs
    && view.procfsOwn
    && typeof rec.pidStart === 'number' && Number.isSafeInteger(rec.pidStart)
  );
}

/** #854: start time of `pid` in clock ticks since boot (`/proc/<pid>/stat` field 22), or null. */
export function pidStartTime(pid: number, readProcStat: ProcStatRead = defaultProcStat): number | null {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  const stat = readProcStat(pid);
  if (stat == null) return null;
  const rparen = stat.lastIndexOf(')');
  if (rparen < 0) return null;
  const start = Number(stat.slice(rparen + 2).split(' ')[19]);
  return Number.isSafeInteger(start) && start >= 0 ? start : null;
}

export interface HolderLiveness {
  /** As isHolderPidAlive: false = confirmed dead; true / undefined = binds. */
  alive: boolean | undefined;
  /** The record's pid cannot be judged from this pid namespace (binds until TTL). */
  foreignNs?: true;
  /** Why: a confirmed different pid namespace, or one side's namespace unknown. */
  nsWhy?: 'different' | 'writer-unknown' | 'reader-unknown' | 'pid-unverified';
}

/**
 * #854: liveness of a recorded holder, judged in the holder's OWN terms.
 *
 * A pid is only meaningful inside the pid namespace that issued it, and a
 * fresh container numbers its processes from 1 — so in a sandbox the pid of
 * a dead holder routinely names a live process (often the very worker being
 * refused), and a live holder in another namespace routinely reads as "no
 * such pid" here. Both were wrong: the first wedged a scope behind a dead
 * session for the whole TTL ("held by another session (sc-…, pid <my own
 * pid>)"), the second freed a live holder.
 *
 *   - record names another pid namespace, the unknown marker, or ours cannot
 *     be read: undefined — liveness cannot be observed from here, so the
 *     hold binds until its TTL (fail closed) and the caller says why;
 *   - same pid namespace, but our procfs is NOT authenticated as indexing it
 *     (procfsIndexesOwnPidNs): the signal result only (ESRCH → dead,
 *     anything else → alive) — no Z/X state, no start time, nothing read
 *     through a /proc that may describe some other task;
 *   - authenticated: isHolderPidAlive (signal + Z/X), and when the start
 *     time is comparable (startTimeComparable: same time namespace too) a
 *     live pid with a different start time was reused → false;
 *   - records with no namespace fields (written before #854, or off Linux):
 *     exactly isHolderPidAlive — the pre-#854 answer.
 */
export function holderLiveness(
  rec: { pid?: number | null; pidNs?: unknown; timeNs?: unknown; pidStart?: unknown },
  readProcStat: ProcStatRead = defaultProcStat,
  view: () => ProcView = readProcView,
): HolderLiveness {
  // Legacy record (no namespace fields; also every non-Linux writer): the
  // pre-#854 answer, exactly.
  if (!(typeof rec.pidNs === 'string' && rec.pidNs)) return { alive: isHolderPidAlive(rec.pid, readProcStat) };
  const seen = view();
  if (rec.pidNs === NS_UNKNOWN) return { alive: undefined, foreignNs: true, nsWhy: 'writer-unknown' };
  if (rec.pidNs === PID_UNVERIFIED) return { alive: undefined, foreignNs: true, nsWhy: 'pid-unverified' };
  if (seen.pidNs === null) return { alive: undefined, foreignNs: true, nsWhy: 'reader-unknown' };
  if (seen.pidNs !== rec.pidNs) return { alive: undefined, foreignNs: true, nsWhy: 'different' };
  // Same pid namespace, but our /proc is not authenticated as indexing it:
  // NO pid-indexed procfs observation (no Z/X state, no start time). The
  // signal result alone — the pid is addressable here, so ESRCH is death.
  if (!seen.procfsOwn) return { alive: signalAlive(rec.pid) };
  const alive = isHolderPidAlive(rec.pid, readProcStat);
  if (alive === true && startTimeComparable(rec, seen)) {
    const now = pidStartTime(rec.pid as number, readProcStat);
    if (now !== null && now !== rec.pidStart) return { alive: false };
  }
  return { alive };
}

/** #854: `kill(pid, 0)` only — ESRCH is dead, anything else alive; no procfs read. */
function signalAlive(pid: number | null | undefined): boolean | undefined {
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) return undefined;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ESRCH' ? false : true;
  }
}

/**
 * #854: the namespace/start-time fields a NEW writer stamps on its record
 * (a verified holder; an unverified one gets UNVERIFIED_PINS and no pid).
 *
 * On Linux both namespaces are always recorded: a link that cannot be read
 * is recorded as NS_UNKNOWN, never omitted, so a reader can tell "this writer
 * could not see its namespace" (treated as foreign — binds until TTL) from a
 * pre-#854 record (legacy behaviour). The start time is recorded only when
 * this writer's procfs indexes its own pid namespace; otherwise it would
 * describe some other task. Off Linux there are no namespaces and nothing is
 * recorded (legacy #438 behaviour).
 */
const UNVERIFIED_PINS = { pidNs: PID_UNVERIFIED, timeNs: PID_UNVERIFIED } as const;
function pinHolder(pid: number, platform: NodeJS.Platform = process.platform): Pick<LeaseRecord, 'pidNs' | 'timeNs' | 'pidStart'> {
  if (platform !== 'linux') return {};
  const view = readProcView();
  const pidStart = view.procfsOwn ? pidStartTime(pid) : null;
  return {
    pidNs: view.pidNs ?? NS_UNKNOWN,
    timeNs: view.timeNs ?? NS_UNKNOWN,
    ...(pidStart !== null ? { pidStart } : {}),
  };
}

/** Use an explicit session PID only when it can identify a reapable process. */
export function resolveHolderPid(holderPid?: number): number {
  return typeof holderPid === 'number' && Number.isInteger(holderPid) && holderPid > 1
    ? holderPid
    : process.pid;
}

export interface AcquireInput {
  dir?: string;
  scope: LeaseScope;
  self: string;
  nowMs?: number;
  ttlMs?: number;
  reason?: string;
  holderPid?: number;
  /**
   * The caller could not identify its holder pid soundly (PID_UNVERIFIED):
   * on Linux the record carries the marker and NO pid (holderPid ignored).
   */
  holderPidUnverified?: boolean;
}

export interface AcquireResult {
  acquired: boolean;
  /** The live record after the attempt — ours on success, the winner's on loss. */
  record: StoredLease | null;
}

/**
 * Acquire a free/expired lease, or refresh one this identity already holds.
 * Write-then-verify: after the atomic rename the file is re-read, and only an
 * exact holder+token match counts as ownership — a lost race reads as a loss.
 */
export function acquireOrRefreshLease(input: AcquireInput): AcquireResult {
  const dir = input.dir ?? resolveStateDir();
  const nowMs = input.nowMs ?? Date.now();
  const ttlMs = input.ttlMs ?? DEFAULT_LEASE_TTL_MS;

  try {
    const file = readLeaseFile(dir);
    const current = liveRecord(file.leases[input.scope], nowMs);
    if (current && current.holder !== input.self) {
      return { acquired: false, record: current };
    }

    const token = `${nowMs.toString(36)}-${randomBytes(6).toString('hex')}`;
    // #854: pin the pid to its namespaces and start time, so a reader in
    // another namespace, or after the pid is reused, does not misjudge it. A
    // holder the caller could not identify is recorded with NO pid at all.
    const unverified = input.holderPidUnverified === true && process.platform === 'linux';
    const pid = unverified ? null : resolveHolderPid(input.holderPid);
    const pinned = pid === null ? UNVERIFIED_PINS : pinHolder(pid);
    const record: StoredLease = {
      holder: input.self,
      pid,
      ...pinned,
      reason: input.reason,
      acquiredAtMs: current?.holder === input.self ? (current.acquiredAtMs ?? nowMs) : nowMs,
      expiresAtMs: nowMs + ttlMs,
      token,
    };
    file.leases[input.scope] = record;
    writeLeaseFile(dir, file);

    // Verify: the rename is atomic, so whatever is on disk now is some
    // process's complete write. Ownership is ours only if it is OUR write.
    const after = readLeaseFile(dir).leases[input.scope];
    if (after && after.holder === input.self && after.token === token) {
      return { acquired: true, record: after };
    }
    return { acquired: false, record: liveRecord(after, nowMs) };
  } catch {
    // A store that cannot be written coordinates nothing — report not-acquired
    // with no record so the caller's decision logic sees a free-but-unprovable
    // slot. The freeze path is unaffected (it reads the ledger, not this file).
    return { acquired: false, record: null };
  }
}

export interface ReleaseInput {
  dir?: string;
  scope: LeaseScope;
  self: string;
}

/** Release a lease held by this identity. Another identity's lease is not
 *  releasable — a session must not be able to free its rival's slot. */
export function releaseLease(input: ReleaseInput): boolean {
  const dir = input.dir ?? resolveStateDir();
  try {
    const file = readLeaseFile(dir);
    const rec = file.leases[input.scope];
    if (!rec || rec.holder !== input.self) return false;
    delete file.leases[input.scope];
    writeLeaseFile(dir, file);
    return true;
  } catch {
    return false;
  }
}

/** List current lease records (expired ones included — display decides). */
export function listLeases(dir: string = resolveStateDir()): Partial<Record<string, StoredLease>> {
  return readLeaseFile(dir).leases;
}

// ── The single gate entry point ─────────────────────────────────────────────

export interface LeaseGateResult {
  scope: LeaseScope;
  decision: LeaseDecision;
  /** True when THIS call minted/refreshed the lease (verdict was allow). The
   *  caller releases it if a later stage — the guard's own block verdict —
   *  means the action will not actually run, so a refused action does not
   *  leave a 10-minute hold blocking honest sessions on that scope. */
  acquired?: boolean;
  /** Set when the ledger's content hash changed since the last evaluation —
   *  tamper EVIDENCE for the audit trail, not tamper proof. */
  ledgerChanged?: { fromHash: string; toHash: string };
  /**
   * #854: on a `held` verdict, the hold that refused this call — the salted
   * holder key, its pid and the pid namespace that pid belongs to (when the
   * writer recorded one), nothing else — so a caller holding HOST evidence
   * can try to prove the holder is this same session on the other plane.
   */
  held?: HeldLease;
  /**
   * #854: set only by a `crossPlaneHold` re-entry that positively verified
   * the proven hold is still exactly the one on disk. A caller must not
   * honour an `allow` from such a retry without it.
   */
  crossPlaneReentered?: true;
}

/**
 * #854: the hold that refused a call — enough to identify THAT generation of
 * the record (holder, pid instance, namespaces, write token) and nothing
 * else. Never echoed in a message.
 */
export interface HeldLease {
  holder: string;
  pid: number | null;
  pidNs?: string;
  timeNs?: string;
  pidStart?: number;
  token?: string;
  acquiredAtMs?: number;
}

export interface LeaseGateOptions {
  self: string;
  dir?: string;
  nowMs?: number;
  ttlMs?: number;
  holderPid?: number;
  /**
   * #854 (SF-1): the caller could not identify its long-lived holder through
   * an authenticated procfs — record the hold with NO pid and the
   * PID_UNVERIFIED marker (binds until TTL; `holderPid` ignored). Ignored off
   * Linux.
   */
  holderPidUnverified?: boolean;
  /**
   * #854: the hold a caller PROVED, from host state (proveCrossPlaneHolder),
   * to be this session's own on the OTHER enforcement plane — exactly the
   * `held` an earlier call of this function returned. Re-entry is honoured
   * only when the record on disk is still that very generation (holder, pid,
   * namespaces, start time, write token, acquisition time) and its pid is
   * still that live process instance; then the hold is re-entered and NEVER
   * taken over (nothing is written or acquired). Anything else — a changed
   * or replaced record, an unreadable or corrupt lease file, an expired or
   * dead holder — returns a non-allow result without `crossPlaneReentered`,
   * never "free". A FREEZE (or an unreadable ledger) still wins first.
   */
  crossPlaneHold?: HeldLease;
}

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf-8').digest('hex');
}

/**
 * The one function both enforcement planes call, AFTER the guard verdict and
 * BEFORE any approval affordance (a freeze that can be one-click-approved
 * around is not a freeze).
 *
 * Returns null for the overwhelmingly common case — a tool call exercising no
 * lease scope — without touching disk. For scoped calls: freeze first, then
 * mutual exclusion, then acquire-on-allow so the next session sees the hold.
 * Never throws.
 */
export function evaluateToolCallLease(
  toolName: string,
  args: Record<string, unknown> | null | undefined,
  opts: LeaseGateOptions,
): LeaseGateResult | null {
  try {
    const scope = scopeForToolCall(toolName, args ?? {});
    if (scope == null) return null;

    const dir = opts.dir ?? resolveStateDir();
    const nowMs = opts.nowMs ?? Date.now();
    // A blank identity never participates as itself: it gets a stable-ish
    // per-process fallback so records are attributable, and the pure core
    // separately refuses blank-on-blank re-entrancy.
    const self = (opts.self ?? '').trim() || `anon-pid-${process.pid}`;

    const ledger = readDecisionsLedger(dir);

    // #854: a cross-plane re-entry is READ-ONLY. It branches before the
    // ledger-hash prelude below, which reads leniently and writes the whole
    // lease file back: on the retry that could replace a file that became
    // corrupt with an empty map, or publish a stale map over a concurrent
    // write, while the call itself is refused anyway.
    if (opts.crossPlaneHold !== undefined) {
      return reenterProvenHold({ scope, ledger, dir, nowMs, self, hold: opts.crossPlaneHold });
    }

    // Tamper evidence: note a ledger content change since the last scoped
    // evaluation. Detection, not prevention — same-uid writes cannot be
    // prevented from userspace, and pretending otherwise would be the
    // "reports protection it does not have" failure this PR was blocked over.
    let ledgerChanged: LeaseGateResult['ledgerChanged'];
    try {
      const file = readLeaseFile(dir);
      const toHash = ledger == null ? 'unreadable' : sha256(ledger);
      if (file.ledgerHash && file.ledgerHash !== toHash) {
        ledgerChanged = { fromHash: file.ledgerHash, toHash };
      }
      if (file.ledgerHash !== toHash) {
        file.ledgerHash = toHash;
        writeLeaseFile(dir, file);
      }
    } catch {
      // Evidence recording must never affect the decision.
    }

    const held = liveRecord(readLeaseFile(dir).leases[scope] as StoredLease | undefined, nowMs);
    const liveness = held ? holderLiveness(held) : undefined;
    const decision = checkSessionLease({ scope, ledger, held: shownHold(held), self, nowMs, holderAlive: liveness?.alive });

    if (decision.verdict === 'allow') {
      const acquired = acquireOrRefreshLease({
        dir, scope, self, nowMs, ttlMs: opts.ttlMs, holderPid: opts.holderPid, holderPidUnverified: opts.holderPidUnverified,
      });
      if (!acquired.acquired && acquired.record && acquired.record.holder !== self) {
        // Lost a race between check and acquire — re-decide with the winner.
        const winner = holderLiveness(acquired.record);
        const raced = checkSessionLease({
          scope, ledger, held: shownHold(acquired.record), self, nowMs, holderAlive: winner.alive,
        });
        return { scope, ...heldOutcome(raced, acquired.record, winner), acquired: false, ledgerChanged };
      }
      return { scope, decision, acquired: acquired.acquired, ledgerChanged };
    }

    return { scope, ...heldOutcome(decision, held, liveness), ledgerChanged };
  } catch {
    return null;
  }
}

/**
 * #854 r7: the hold as a decision may SHOW it. A PID_UNVERIFIED record's pid
 * is not evidence of anything — records this version writes carry none, but
 * an interim (r5) writer stamped the marker beside a numeric pid — so it is
 * never printed in a refusal nor handed on as the hold's pid. Liveness is
 * unaffected: holderLiveness binds such a record on its marker, and the pure
 * core never reaps a hold without a pid.
 */
function shownHold(rec: StoredLease | null): StoredLease | null {
  return rec && rec.pidNs === PID_UNVERIFIED && rec.pid != null ? { ...rec, pid: null } : rec;
}

/**
 * #854: a `held` decision names the hold it refused on (so a caller with host
 * evidence can try to prove it is its own), and says honestly when the
 * holder's pid lives in a namespace whose liveness cannot be seen from here.
 */
function heldOutcome(
  decision: LeaseDecision,
  held: StoredLease | null,
  liveness: HolderLiveness | undefined,
): { decision: LeaseDecision; held?: LeaseGateResult['held'] } {
  if (decision.verdict !== 'held' || !held) return { decision };
  const why = !liveness?.foreignNs ? null
    : liveness.nsWhy === 'writer-unknown' ? 'The process that took it could not read its own pid namespace'
    : liveness.nsWhy === 'reader-unknown' ? 'This process cannot read its own pid namespace'
    : liveness.nsWhy === 'pid-unverified' ? 'The process that took it could not identify its long-lived holder process'
    : 'Its pid belongs to a different pid namespace (another container or sandbox)';
  const reason = why
    ? `${decision.reason} ${why}, so ShieldCortex cannot check from here whether that session is still running; ` +
      `the hold binds until it expires.`
    : decision.reason;
  return {
    decision: { ...decision, reason },
    held: {
      holder: held.holder,
      pid: typeof held.pid === 'number' && held.pidNs !== PID_UNVERIFIED ? held.pid : null,
      ...(typeof held.pidNs === 'string' && held.pidNs ? { pidNs: held.pidNs } : {}),
      ...(typeof held.timeNs === 'string' && held.timeNs ? { timeNs: held.timeNs } : {}),
      ...(typeof held.pidStart === 'number' && Number.isSafeInteger(held.pidStart) ? { pidStart: held.pidStart } : {}),
      ...(typeof held.token === 'string' && held.token ? { token: held.token } : {}),
      ...(typeof held.acquiredAtMs === 'number' ? { acquiredAtMs: held.acquiredAtMs } : {}),
    },
  };
}

/**
 * #854: is `rec` exactly the generation of the hold `hold` describes? Every
 * identifying field must be present on the proof and equal on disk: a hook
 * refresh (new token), a replacement under the same key (new pid, start time
 * or namespace), or a re-acquisition (new acquiredAtMs) is a different hold.
 */
function sameGeneration(rec: StoredLease, hold: HeldLease): boolean {
  return (
    typeof hold.holder === 'string' && SESSION_KEY_RE.test(hold.holder) && rec.holder === hold.holder
    && typeof hold.pid === 'number' && Number.isInteger(hold.pid) && hold.pid > 1 && rec.pid === hold.pid
    && typeof hold.pidNs === 'string' && hold.pidNs !== NS_UNKNOWN && hold.pidNs !== PID_UNVERIFIED && rec.pidNs === hold.pidNs
    && typeof hold.timeNs === 'string' && hold.timeNs !== NS_UNKNOWN && hold.timeNs !== PID_UNVERIFIED && rec.timeNs === hold.timeNs
    && typeof hold.pidStart === 'number' && Number.isSafeInteger(hold.pidStart) && rec.pidStart === hold.pidStart
    && typeof hold.token === 'string' && hold.token !== '' && rec.token === hold.token
    && typeof hold.acquiredAtMs === 'number' && rec.acquiredAtMs === hold.acquiredAtMs
  );
}

/**
 * #854: the second gate of a cross-plane re-entry — READ-ONLY: it never
 * writes the lease file (not even the ledger hash). One STRICT read (an
 * unreadable or corrupt file is "cannot know", never "free") supplies both
 * the tamper evidence (the stored ledger hash against the ledger now, without
 * writing it back, so the next ordinary evaluation still records it) and the
 * record. FREEZE first (as every path); then the record must be exactly the
 * proven generation, still live by the ordinary rules, and its pid still that
 * live process instance (start time compared where that comparison is
 * sound). Only then is the hold re-entered; otherwise the result is a refusal
 * the caller discards in favour of its ORIGINAL one.
 */
function reenterProvenHold(p: {
  scope: LeaseScope; ledger: string | null; dir: string; nowMs: number; self: string; hold: HeldLease;
}): LeaseGateResult {
  const { scope, ledger, dir, nowMs, self, hold } = p;
  const file = readLeaseFileStrict(dir);
  let ledgerChanged: LeaseGateResult['ledgerChanged'];
  const toHash = ledger == null ? 'unreadable' : sha256(ledger);
  if (file && typeof file.ledgerHash === 'string' && file.ledgerHash && file.ledgerHash !== toHash) {
    ledgerChanged = { fromHash: file.ledgerHash, toHash };
  }
  const first = checkSessionLease({ scope, ledger, held: null, self, nowMs });
  if (first.verdict !== 'allow') return { scope, decision: first, ledgerChanged };
  const changed: LeaseGateResult = {
    scope,
    decision: { verdict: 'held', reason: `${scope}: the proven hold could not be confirmed unchanged; not re-entered` },
    ledgerChanged,
  };
  if (!hold || typeof hold !== 'object') return changed;
  const rec = file?.leases[scope] as StoredLease | undefined;
  if (!rec || typeof rec !== 'object' || !sameGeneration(rec, hold)) return changed;
  if (liveRecord(rec, nowMs) === null) return changed;
  const view = readProcView();
  if (!startTimeComparable(rec, view)) return changed;
  if (isHolderPidAlive(rec.pid) !== true || pidStartTime(rec.pid as number) !== rec.pidStart) return changed;
  const decision = checkSessionLease({ scope, ledger, held: rec, self, nowMs, holderAlive: true, crossPlaneSelf: hold.holder });
  if (decision.verdict !== 'allow' || rec.holder === self) return changed;
  return { scope, decision, acquired: false, crossPlaneReentered: true, ledgerChanged };
}

/**
 * Release a lease this session acquired via evaluateToolCallLease, when a later
 * stage refuses the action anyway (the guard's own block verdict). Best-effort
 * and never throws — worst case the hold self-heals at its TTL.
 *
 * #1235 (review F8): callers pass the `scope` evaluateToolCallLease returned,
 * and the release is by that recorded scope. Recomputing it from the call
 * could disagree with the acquire when an input of the mapper (the operator's
 * non-publishing tag remotes in config.json, #1228) changed in between: the
 * hold acquire took would leak until its TTL. Recomputation remains only for
 * a caller that passes no valid scope (an older hook or plugin).
 */
export function releaseToolCallLease(
  toolName: string,
  args: Record<string, unknown> | null | undefined,
  opts: LeaseGateOptions & { scope?: string | null },
): void {
  try {
    const recorded = typeof opts.scope === 'string'
      && Object.prototype.hasOwnProperty.call(SCOPE_KEYWORDS, opts.scope)
      ? (opts.scope as LeaseScope)
      : null;
    const scope = recorded ?? scopeForToolCall(toolName, args ?? {});
    if (scope == null) return;
    const self = (opts.self ?? '').trim() || `anon-pid-${process.pid}`;
    releaseLease({ dir: opts.dir ?? resolveStateDir(), scope, self });
  } catch {
    /* best-effort */
  }
}
