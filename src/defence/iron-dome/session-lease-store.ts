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
  try {
    const parsed = JSON.parse(fs.readFileSync(leasesPath(dir), 'utf-8')) as LeaseFile;
    if (parsed && typeof parsed === 'object' && parsed.leases && typeof parsed.leases === 'object') {
      return parsed;
    }
  } catch {
    // Corrupt or absent store reads as empty. For MUTUAL EXCLUSION that is the
    // open direction — accepted: the lease is best-effort coordination between
    // honest sessions. The FREEZE (the hard control) never lives here.
  }
  return { leases: {} };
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
 * #854: this process's pid namespace (`/proc/self/ns/pid`, e.g.
 * `pid:[4026531836]`), or null where there is none to read (non-Linux).
 */
export function ownPidNamespace(): string | null {
  try {
    const ns = fs.readlinkSync('/proc/self/ns/pid');
    return typeof ns === 'string' && ns ? ns : null;
  } catch {
    return null;
  }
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
  /** The record's pid belongs to a pid namespace this process cannot see into. */
  foreignNs?: true;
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
 *   - record names another namespace (or ours cannot be read): undefined —
 *     liveness cannot be observed from here, so the hold binds (fail closed)
 *     and the caller says why;
 *   - same namespace, pid alive but its start time differs from the recorded
 *     one: the pid was reused, the holder is dead → false;
 *   - otherwise exactly isHolderPidAlive (records written before #854 carry
 *     neither field and behave as before).
 */
export function holderLiveness(
  rec: { pid?: number | null; pidNs?: unknown; pidStart?: unknown },
  readProcStat: ProcStatRead = defaultProcStat,
  ownNs: () => string | null = ownPidNamespace,
): HolderLiveness {
  if (typeof rec.pidNs === 'string' && rec.pidNs) {
    const mine = ownNs();
    if (mine === null || mine !== rec.pidNs) return { alive: undefined, foreignNs: true };
  }
  const alive = isHolderPidAlive(rec.pid, readProcStat);
  if (alive === true && typeof rec.pidStart === 'number' && Number.isSafeInteger(rec.pidStart)) {
    const now = pidStartTime(rec.pid as number, readProcStat);
    if (now !== null && now !== rec.pidStart) return { alive: false };
  }
  return { alive };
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
    const pid = resolveHolderPid(input.holderPid);
    // #854: pin the pid to its namespace and start time, so a reader in
    // another namespace, or after the pid is reused, does not misjudge it.
    const pidNs = ownPidNamespace();
    const pidStart = pidStartTime(pid);
    const record: StoredLease = {
      holder: input.self,
      pid,
      ...(pidNs ? { pidNs } : {}),
      ...(pidStart !== null ? { pidStart } : {}),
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
  held?: { holder: string; pid: number | null; pidNs?: string };
}

export interface LeaseGateOptions {
  self: string;
  dir?: string;
  nowMs?: number;
  ttlMs?: number;
  holderPid?: number;
  /**
   * #854: this session's identity on the OTHER enforcement plane, proven by
   * the caller from host state (proveCrossPlaneHolder). A hold by exactly
   * this key is re-entered as this session's own and NEVER taken over: the
   * record is not rewritten and nothing is acquired. Only an `sc-` key is
   * honoured.
   */
  crossPlaneSelf?: string;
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

    const crossPlaneSelf =
      typeof opts.crossPlaneSelf === 'string' && SESSION_KEY_RE.test(opts.crossPlaneSelf) ? opts.crossPlaneSelf : undefined;
    const held = liveRecord(readLeaseFile(dir).leases[scope] as StoredLease | undefined, nowMs);
    const liveness = held ? holderLiveness(held) : undefined;
    const decision = checkSessionLease({ scope, ledger, held, self, nowMs, holderAlive: liveness?.alive, crossPlaneSelf });

    if (decision.verdict === 'allow') {
      if (held && crossPlaneSelf && held.holder === crossPlaneSelf && held.holder !== self) {
        // #854: this session's own hold on the other plane. Re-enter; the
        // record stays exactly as that plane wrote it.
        return { scope, decision, acquired: false, ledgerChanged };
      }
      const acquired = acquireOrRefreshLease({ dir, scope, self, nowMs, ttlMs: opts.ttlMs, holderPid: opts.holderPid });
      if (!acquired.acquired && acquired.record && acquired.record.holder !== self) {
        // Lost a race between check and acquire — re-decide with the winner.
        const winner = holderLiveness(acquired.record);
        const raced = checkSessionLease({
          scope, ledger, held: acquired.record, self, nowMs, holderAlive: winner.alive, crossPlaneSelf,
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
  const reason = liveness?.foreignNs
    ? `${decision.reason} Its pid belongs to a different pid namespace (another container or sandbox), so ` +
      `ShieldCortex cannot check from here whether that session is still running; the hold binds until it expires.`
    : decision.reason;
  return {
    decision: { ...decision, reason },
    held: {
      holder: held.holder,
      pid: typeof held.pid === 'number' ? held.pid : null,
      ...(typeof held.pidNs === 'string' && held.pidNs ? { pidNs: held.pidNs } : {}),
    },
  };
}

/**
 * Release a lease this session acquired via evaluateToolCallLease, when a later
 * stage refuses the action anyway (the guard's own block verdict). Best-effort
 * and never throws — worst case the hold self-heals at its TTL.
 */
export function releaseToolCallLease(
  toolName: string,
  args: Record<string, unknown> | null | undefined,
  opts: LeaseGateOptions,
): void {
  try {
    const scope = scopeForToolCall(toolName, args ?? {});
    if (scope == null) return;
    const self = (opts.self ?? '').trim() || `anon-pid-${process.pid}`;
    releaseLease({ dir: opts.dir ?? resolveStateDir(), scope, self });
  } catch {
    /* best-effort */
  }
}
