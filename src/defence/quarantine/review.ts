import { getDatabase, withTransaction } from '../../database/init.js';
import { reconstructQuarantineSensitivity } from '../../cloud/quarantine-sync.js';
import { addApprovedMemory, MemoryBlockedError, MemoryRateLimitedError } from '../../memory/store.js';
import type { Memory, MemorySourceKind } from '../../memory/types.js';
import { recordQuarantineDecision } from '../../threat-graph/decision.js';
import { isAtLeast } from '../sensitivity/levels.js';
import type { SensitivityLevel } from '../types.js';
import { readHeldRowOrigin } from './new-text-marker.js';

type QuarantineRow = {
  id: number;
  original_title: string | null;
  original_content: string;
  project: string | null;
  source_type: string | null;
  source_identifier: string | null;
  reason: string | null;
  firewall_result: 'BLOCK' | 'QUARANTINE';
  threat_indicators: string | null;
  audit_id: number | null;
};

function parseIndicators(raw: string | null): string[] {
  if (!raw) return [];
  try {
    const p = JSON.parse(raw) as unknown[];
    return p.filter((x): x is string => typeof x === 'string');
  } catch { return []; }
}

/** Ledger the operator's decision so the threat-graph allowance derivation
 * (Loop 3) can consume it. `bulk` flags by-source/batch approvals, which never
 * count toward an allowance. Best-effort; never throws into the review. */
function ledgerDecision(row: QuarantineRow, decision: 'approve' | 'reject', reviewedBy: string, bulk: boolean): void {
  // memory_file (and any non-DefenceSource source_type) never produces a
  // consumable allowance — its key space doesn't match the scan pipeline's —
  // so skip it rather than mint annotation-only noise.
  if (row.source_type === 'memory_file') return;
  recordQuarantineDecision({
    quarantineId: row.id,
    decision,
    sourceType: row.source_type,
    sourceIdentifier: row.source_identifier,
    title: row.original_title,
    content: row.original_content,
    reason: row.reason,
    auditId: row.audit_id,
    threatIndicators: parseIndicators(row.threat_indicators),
    reviewedBy,
    bulk,
    project: row.project,
  });
}

export interface QuarantineReviewResult {
  id: number;
  status: 'approved' | 'rejected';
  memoryId?: number;
  /** Why an approval request ended `rejected` (absent on a plain reject). */
  reason?: string;
  /** Set when the approved memory was stored as excluded from Cloud. */
  cloudExcluded?: true;
  /** Set when the level the item was held with cannot be read. */
  levelUnknown?: true;
  /** What to tell the reviewer about `cloudExcluded` and `levelUnknown`. */
  notice?: string;
}

const EXCLUDED_NOTICE = 'It was stored as excluded from Cloud. You can include it again.';
const LEVEL_UNKNOWN_NOTICE = 'Its original sensitivity level is not known.';

export interface QuarantineBulkReviewResult {
  success: boolean;
  updated: number;
  total: number;
  promoted: number;
  /** Items an approval request could not admit (now `rejected`). */
  rejected: number;
  items: QuarantineReviewResult[];
}

function getPendingQuarantineRow(id: number): QuarantineRow | null {
  const db = getDatabase();
  const row = db.prepare(
    `SELECT id, original_title, original_content, project, source_type, source_identifier,
            reason, firewall_result, threat_indicators, audit_id
       FROM quarantine
      WHERE id = ? AND status = 'pending'`
  ).get(id) as QuarantineRow | undefined;

  return row ?? null;
}

function normalizeSourceKind(sourceType: string | null): MemorySourceKind {
  switch (sourceType) {
    case 'cli':
    case 'hook':
    case 'plugin':
    case 'agent':
    case 'import':
    case 'cloud':
    case 'api':
      return sourceType;
    default:
      return 'system';
  }
}

const APPROVAL_SOURCE = { type: 'user', identifier: 'approved' } as const;

function maxQuarantineId(): number {
  const row = getDatabase().prepare('SELECT COALESCE(MAX(id), 0) AS m FROM quarantine').get() as { m: number };
  return row.m;
}

/**
 * #824: a refused re-admission must not leave its own new `pending` hold
 * behind. The re-scan inside addMemory records the refused content as a fresh
 * quarantine row under the approval source; the original row (already holding
 * the same content as evidence) is about to be marked rejected, so that new
 * row is a duplicate that would re-queue the item for another approval.
 * Removes only rows this attempt created: ids above the pre-attempt maximum,
 * still pending, under the approval source. The re-scan's audit row is kept.
 */
function discardReadmissionHolds(maxIdBefore: number): void {
  getDatabase().prepare(
    `DELETE FROM quarantine
      WHERE id > ? AND status = 'pending' AND source_type = ? AND source_identifier = ?`,
  ).run(maxIdBefore, APPROVAL_SOURCE.type, APPROVAL_SOURCE.identifier);
}

interface HeldValues {
  /** The highest level the row gives: its audit row and its stored text. */
  level: SensitivityLevel;
  levelUnknown: boolean;
  /**
   * The row's own record does not show that it may be sent, or its level is
   * CONFIDENTIAL or higher. The project filter and lower levels are settings
   * that the memory sync applies.
   */
  cloudExcluded: boolean;
}

/** Read before the approval: storing the memory and marking the row change what the row says. */
function readHeldValues(row: QuarantineRow): HeldValues {
  const origin = readHeldRowOrigin(row.id);
  const level = reconstructQuarantineSensitivity(row);
  return {
    level,
    levelUnknown: origin.auditLevel === null,
    cloudExcluded: !origin.newText || origin.auditLevel === null || isAtLeast(level, 'CONFIDENTIAL'),
  };
}

function promoteApprovedQuarantineRow(row: QuarantineRow, held: HeldValues, reviewedBy: string): Memory {
  return addApprovedMemory(
    {
      title: row.original_title?.trim() || `Recovered quarantined memory ${row.id}`,
      content: row.original_content,
      project: row.project ?? undefined,
      tags: ['quarantine-approved'],
      metadata: {
        approvedFromQuarantine: true,
        quarantineId: row.id,
        quarantineReason: row.reason ?? null,
        // Original provenance is preserved here (the trust now reflects the
        // human approval, not the original source).
        originalSourceType: row.source_type ?? null,
        originalSourceIdentifier: row.source_identifier ?? null,
      },
      captureMethod: 'review',
      reviewedBy,
      sourceKind: normalizeSourceKind(row.source_type),
      ...(held.cloudExcluded ? { cloudExcluded: true } : {}),
    },
    // A human approving the item IS the parent-approval the quarantine was
    // waiting for, so admit at user:approved (0.9 — out of the 0.5–0.7 auto-
    // quarantine band). Trust alone does not stop a re-hold: trust-independent
    // detectors (e.g. the skill-level threat detector) still hold on the
    // RE-SCAN, and genuinely-malicious content fails closed. The caller turns
    // that into a single rejected review and discards the re-scan's own hold
    // row, so approval never re-queues the item (#824).
    //
    // Code-constant identity (the MCP surface rejects a declared user: type) →
    // attested by construction. An approved-then-still-malicious re-scan BLOCK
    // accrues to user:approved.
    APPROVAL_SOURCE,
    held.level,
  );
}

function markPendingRowReviewed(id: number, status: 'approved' | 'rejected', reviewedBy: string): void {
  const db = getDatabase();
  const reviewedAt = new Date().toISOString();
  const result = db.prepare(
    'UPDATE quarantine SET status = ?, reviewed_at = ?, reviewed_by = ? WHERE id = ? AND status = ?'
  ).run(status, reviewedAt, reviewedBy, id, 'pending');

  if (result.changes === 0) {
    throw new Error('Quarantine entry not found or already reviewed');
  }
}

function approveExistingPendingRow(row: QuarantineRow, reviewedBy: string, bulk = false): QuarantineReviewResult {
  if (row.source_type === 'memory_file') {
    markPendingRowReviewed(row.id, 'approved', reviewedBy);
    ledgerDecision(row, 'approve', reviewedBy, bulk);
    return {
      id: row.id,
      status: 'approved',
    };
  }

  // Never re-admit content the pipeline HARD-BLOCKED. Approving a BLOCK item
  // rejects it instead of laundering hard-rejected poison back into memory.
  if (row.firewall_result === 'BLOCK') {
    markPendingRowReviewed(row.id, 'rejected', reviewedBy);
    ledgerDecision(row, 'reject', reviewedBy, bulk);
    return { id: row.id, status: 'rejected', reason: 'hard-blocked content is never re-admitted' };
  }

  // QUARANTINE (soft hold): re-admit through the pipeline at operator-approved
  // trust. If the re-scan still refuses it, fail closed — reject, don't admit —
  // and leave no new pending hold for the same content behind (#824).
  let memory: Memory;
  const maxIdBefore = maxQuarantineId();
  const held = readHeldValues(row);
  try {
    memory = promoteApprovedQuarantineRow(row, held, reviewedBy);
  } catch (e) {
    if (e instanceof MemoryBlockedError) {
      discardReadmissionHolds(maxIdBefore);
      markPendingRowReviewed(row.id, 'rejected', reviewedBy);
      ledgerDecision(row, 'reject', reviewedBy, bulk);
      // The rate limit refuses before any scan runs, so don't claim one (#830).
      const reason = e instanceof MemoryRateLimitedError
        ? `not admitted (memory write rate limit): ${e.reason}`
        : `still held on re-scan: ${e.reason}`;
      return { id: row.id, status: 'rejected', reason };
    }
    throw e;
  }
  markPendingRowReviewed(row.id, 'approved', reviewedBy);
  ledgerDecision(row, 'approve', reviewedBy, bulk);

  return {
    id: row.id,
    status: 'approved',
    memoryId: memory.id,
    ...(held.cloudExcluded ? {
      cloudExcluded: true,
      ...(held.levelUnknown ? { levelUnknown: true } : {}),
      notice: held.levelUnknown ? `${EXCLUDED_NOTICE} ${LEVEL_UNKNOWN_NOTICE}` : EXCLUDED_NOTICE,
    } : {}),
  };
}

function rejectPendingQuarantineRow(id: number, reviewedBy: string, bulk = false): QuarantineReviewResult | null {
  const row = getPendingQuarantineRow(id);
  if (!row) {
    return null;
  }

  markPendingRowReviewed(row.id, 'rejected', reviewedBy);
  ledgerDecision(row, 'reject', reviewedBy, bulk);
  return { id, status: 'rejected' };
}

export function approveQuarantineItem(id: number, reviewedBy: string = 'dashboard'): QuarantineReviewResult | null {
  return withTransaction(() => {
    const row = getPendingQuarantineRow(id);
    if (!row) return null;
    return approveExistingPendingRow(row, reviewedBy);
  });
}

export function rejectQuarantineItem(id: number, reviewedBy: string = 'dashboard'): QuarantineReviewResult | null {
  return withTransaction(() => rejectPendingQuarantineRow(id, reviewedBy));
}

export function approveQuarantineItems(ids: number[], reviewedBy: string = 'dashboard'): QuarantineBulkReviewResult {
  return withTransaction(() => {
    const items: QuarantineReviewResult[] = [];

    for (const id of ids) {
      const row = getPendingQuarantineRow(id);
      if (!row) continue;
      // Batch approval is triage, not N independent judgements — flag bulk so
      // these never earn an allowance (Loop 3's approve-farm guard).
      items.push(approveExistingPendingRow(row, reviewedBy, true));
    }

    return {
      success: true,
      updated: items.length,
      total: ids.length,
      promoted: items.filter((item) => item.memoryId).length,
      rejected: items.filter((item) => item.status === 'rejected').length,
      items,
    };
  });
}

export function rejectQuarantineItems(ids: number[], reviewedBy: string = 'dashboard'): QuarantineBulkReviewResult {
  return withTransaction(() => {
    const items: QuarantineReviewResult[] = [];

    for (const id of ids) {
      const result = rejectPendingQuarantineRow(id, reviewedBy);
      if (result) items.push(result);
    }

    return {
      success: true,
      updated: items.length,
      total: ids.length,
      promoted: 0,
      rejected: items.length,
      items,
    };
  });
}

export function approveQuarantineItemsBySource(sourceIdentifier: string, reviewedBy: string = 'dashboard'): QuarantineBulkReviewResult {
  const db = getDatabase();
  const ids = db.prepare(
    "SELECT id FROM quarantine WHERE status = 'pending' AND source_identifier = ? ORDER BY created_at ASC"
  ).all(sourceIdentifier) as Array<{ id: number }>;

  return approveQuarantineItems(ids.map((item) => item.id), reviewedBy);
}

// ───────────── SCN-010 M3: memory-directive holds are operator-only ─────────────

/**
 * A hold the memory-directive screen made (an agent's memory admission carried
 * a standing instruction about a control). Releasing one is the operator's
 * decision, so the agent-facing review surface never approves it.
 */
export function isMemoryDirectiveHold(row: { reason: string | null; threat_indicators: string | null }): boolean {
  if (typeof row.reason === 'string' && row.reason.includes('memory_directive:')) return true;
  return parseIndicators(row.threat_indicators).some(
    (name) => name === 'memory_directive' || name.startsWith('memory_directive:'),
  );
}

export type AgentApproveOutcome =
  | { kind: 'reviewed'; result: QuarantineReviewResult }
  | { kind: 'missing' }
  | { kind: 'operator_only' };

/**
 * The agent-facing approve (MCP `quarantine_review`): same as
 * approveQuarantineItem, except a memory-directive hold is left pending and
 * reported as operator-only. The operator doors are unchanged.
 */
export function approveQuarantineItemAsAgent(id: number, reviewedBy: string): AgentApproveOutcome {
  return withTransaction(() => {
    const row = getPendingQuarantineRow(id);
    if (!row) return { kind: 'missing' };
    if (isMemoryDirectiveHold(row)) return { kind: 'operator_only' };
    return { kind: 'reviewed', result: approveExistingPendingRow(row, reviewedBy) };
  });
}

/**
 * The agent-facing by-source approve: memory-directive holds are skipped (left
 * pending) and counted in `operatorOnly`; `total` counts every pending item
 * from the source.
 */
export function approveQuarantineItemsBySourceAsAgent(
  sourceIdentifier: string,
  reviewedBy: string,
): QuarantineBulkReviewResult & { operatorOnly: number } {
  const rows = getDatabase().prepare(
    "SELECT id, reason, threat_indicators FROM quarantine WHERE status = 'pending' AND source_identifier = ? ORDER BY created_at ASC"
  ).all(sourceIdentifier) as Array<{ id: number; reason: string | null; threat_indicators: string | null }>;
  const allowed = rows.filter((row) => !isMemoryDirectiveHold(row)).map((row) => row.id);
  const operatorOnly = rows.length - allowed.length;
  const result = allowed.length > 0
    ? approveQuarantineItems(allowed, reviewedBy)
    : { success: true, updated: 0, total: 0, promoted: 0, rejected: 0, items: [] };
  return { ...result, total: rows.length, operatorOnly };
}

/** Reply text when the agent asks to approve a memory-directive hold. Names only. */
export function describeOperatorOnlyHold(id: number): string {
  return `Quarantine item ${id} was not approved: it was held as a standing instruction for agent memory `
    + '(memory_directive), and releasing it is the operator\'s decision. It stays pending; the operator can '
    + 'review it in the ShieldCortex dashboard (quarantine review).';
}

/**
 * Reply text for an approval request (MCP `quarantine_review`). Reports the
 * recorded outcome: a refused approval says so (#824).
 */
export function describeApproveResult(id: number, result: QuarantineReviewResult): string {
  if (result.status !== 'approved') {
    return `Quarantine item ${id} was not approved: ${result.reason ?? 'it could not be admitted'}. `
      + 'The item is now rejected and was not added to memory.';
  }
  return `Quarantine item ${id} approved${result.memoryId ? ` and promoted to memory ${result.memoryId}` : ''}.`
    + (result.notice ? ` ${result.notice}` : '');
}

/** The notices of an approval batch in one or two sentences, with the item ids. */
function describeExcludedItems(items: QuarantineReviewResult[]): string {
  const ids = (matching: QuarantineReviewResult[]): string => matching.map((item) => item.id).join(', ');
  const excluded = items.filter((item) => item.cloudExcluded);
  if (excluded.length === 0) return '';
  const unknown = excluded.filter((item) => item.levelUnknown);
  return ` Stored as excluded from Cloud: ${ids(excluded)}. You can include them again.`
    + (unknown.length > 0 ? ` Original sensitivity level not known: ${ids(unknown)}.` : '');
}

/** Reply text for a by-source approval batch: approved and refused counts. */
export function describeBulkApproveResult(
  sourceIdentifier: string,
  result: QuarantineBulkReviewResult & { operatorOnly?: number },
): string {
  const approved = result.updated - result.rejected;
  const notApproved = result.rejected > 0
    ? `; ${result.rejected} not approved (could not be admitted; now rejected, not added to memory)`
    : '';
  const operatorOnly = result.operatorOnly && result.operatorOnly > 0
    ? `; ${result.operatorOnly} skipped (memory_directive holds stay pending: releasing them is the operator's decision, `
      + 'in the ShieldCortex dashboard quarantine review)'
    : '';
  return `Batch reviewed ${result.updated} of ${result.total} items from "${sourceIdentifier}": `
    + `${approved} approved (${result.promoted} promoted to memory)${notApproved}${operatorOnly}.`
    + describeExcludedItems(result.items);
}
