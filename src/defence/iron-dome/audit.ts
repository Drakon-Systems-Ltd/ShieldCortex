/**
 * Iron Dome — Audit Logging
 *
 * Uses the existing ShieldCortex audit system to log Iron Dome events.
 */

import type { AuditEntry, DefenceSource } from '../types.js';
import { attestedFlag, logAudit } from '../audit/logger.js';
import type { SendConsentFlag } from './send-consent.js';

// Literal kept here so this writer stays a type-only importer of send-consent.
const SEND_UNATTESTED_FLAG: SendConsentFlag = 'send-unattested';

export interface IronDomeAuditEvent {
  action: string;
  channel?: string;
  actionType?: string;
  allowed: boolean;
  reason: string;
  source?: DefenceSource;
  /**
   * Attestation for the row. Omit for the default cli:iron-dome identity — a
   * code constant, attested by construction. If you supply your OWN `source`
   * (e.g. a resolved caller), you MUST state attestation too: an unstated
   * source falls to NULL (fail-safe), never silently attested.
   */
  attested?: boolean;
  /**
   * Audit-only send-consent flag (ADR-002 v3 §3.4, refs #556 #1005). Recorded
   * in the row's `threat_indicators` JSON array and nothing else: it never
   * changes `allowed` / `firewall_result`, and gates nothing.
   */
  sendConsentFlag?: SendConsentFlag;
}

/**
 * Log an Iron Dome event to the defence audit table.
 * Fire-and-forget safe: errors are caught and logged, never thrown.
 */
export function logIronDomeAudit(event: IronDomeAuditEvent): void {
  recordIronDomeAudit(event);
}

/**
 * The defence_audit row an Iron Dome event becomes. No DB I/O (reads the
 * clock for `timestamp`).
 */
export function buildIronDomeAuditEntry(event: IronDomeAuditEvent): Omit<AuditEntry, 'id'> {
  // No source ⇒ the code-constant cli:iron-dome identity ⇒ attested by
  // construction. A supplied source with no stated attestation fails safe to
  // NULL (a resolved caller identity is only attested if the resolver said so).
  const attested = event.attested ?? (event.source ? undefined : true);
  return {
    memory_id: null,
    project: null,
    timestamp: new Date().toISOString(),
    source_type: event.source?.type ?? 'cli',
    source_identifier: event.source?.identifier ?? 'iron-dome',
    trust_score: 0,
    sensitivity_level: 'PUBLIC',
    firewall_result: event.allowed ? 'ALLOW' : 'BLOCK',
    operation: null, // iron-dome kill-switch / defence event, not a memory read/write/delete
    anomaly_score: 0,
    // Additive only: the send-consent flag is an indicator, never a verdict.
    // Closed set: only the exact known flag is ever written.
    threat_indicators: JSON.stringify(event.sendConsentFlag === SEND_UNATTESTED_FLAG ? [SEND_UNATTESTED_FLAG] : []),
    blocked_patterns: '[]',
    reason: `[iron-dome:${event.action}] ${event.reason}`,
    fragmentation_score: null,
    pipeline_duration_ms: null,
    source_attested: attestedFlag(attested),
  };
}

/**
 * {@link logIronDomeAudit}, but the caller learns whether the row landed.
 *
 * Returns the inserted row id, or -1 when nothing was written — the database is
 * not initialised in this process, or the insert failed. Never throws. For the
 * few callers that must not claim a record they did not make (#647: the
 * deliberate `config --resign` recovery); ordinary Guard decisions keep the
 * fire-and-forget wrapper above.
 */
export function recordIronDomeAudit(event: IronDomeAuditEvent): number {
  try {
    return logAudit(buildIronDomeAuditEntry(event));
  } catch (err) {
    console.error('[iron-dome] Failed to log audit event:', err);
    return -1;
  }
}
