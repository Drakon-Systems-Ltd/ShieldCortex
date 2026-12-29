/**
 * Audit logger — records all memory operations for forensic analysis
 */

import { createHash } from 'crypto';
import { getDatabase, isDatabaseInitialized } from '../../database/init.js';
import { redactForPersistence } from '../sensitivity/pii.js';
import type { AuditEntry } from '../types.js';
import { insertChainedAuditRow, noteAuditWriteFailure } from '../ledger/chain.js';

/**
 * Map an attestation intent to the `source_attested` ledger value.
 *
 * The one place the boolean→column mapping lives, so every writer that plumbs
 * attestation agrees on it: `true`→1, `false`→0, and `undefined`→NULL — the
 * last meaning "this writer does not derive attestation", which the risk model
 * reads conservatively as un-attested. A writer must never pass a literal
 * `false` as a placeholder for "not plumbed yet": an explicit 0 under a real
 * identity is what mutes that source's trust modifier (risk.ts latest-non-null).
 */
export function attestedFlag(attested: boolean | undefined): number | null {
  return attested === undefined ? null : attested ? 1 : 0;
}

/**
 * Log an audit entry to the defence_audit table.
 * Fire-and-forget safe: errors are caught and logged, never thrown.
 *
 * #617: the row is appended to the chained ledger inside one DB transaction
 * (see src/defence/ledger/chain.ts). Every caller decides its verdict BEFORE
 * calling this, and a failed write never throws back into it: a DENY stays a
 * DENY and an ALLOW is not blocked when the disk is full or the ledger write
 * throws. The failure is counted and recorded as a chained lost-coverage marker
 * by the next successful write that owns its transaction, or by
 * flushPendingAuditLoss(). The lost rows are not reconstructed.
 */
export function logAudit(entry: Omit<AuditEntry, 'id'>): number {
  if (!isDatabaseInitialized()) return -1;

  try {
    const db = getDatabase();
    return insertChainedAuditRow(db, {
      memory_id: entry.memory_id ?? null,
      project: entry.project ?? null,
      timestamp: entry.timestamp ?? new Date().toISOString(),
      source_type: entry.source_type,
      source_identifier: entry.source_identifier,
      trust_score: entry.trust_score,
      sensitivity_level: entry.sensitivity_level,
      firewall_result: entry.firewall_result,
      operation: entry.operation ?? null,
      content_hash: entry.content_hash ?? null,
      anomaly_score: entry.anomaly_score ?? 0,
      threat_indicators: entry.threat_indicators ?? '[]',
      blocked_patterns: entry.blocked_patterns ?? '[]',
      reason: entry.reason ?? null,
      fragmentation_score: entry.fragmentation_score ?? null,
      pipeline_duration_ms: entry.pipeline_duration_ms ?? null,
      source_attested: entry.source_attested ?? null,
      risk_modifier: entry.risk_modifier ?? null,
    });
  } catch (err) {
    noteAuditWriteFailure(err);
    console.error('[audit] Failed to log audit entry:', err);
    return -1;
  }
}

/**
 * Create a SHA-256 hash of content for integrity verification.
 */
export function createContentHash(content: string): string {
  return createHash('sha256').update(content, 'utf-8').digest('hex');
}

/**
 * #510: the content hash an audit row may hold. An unsalted SHA-256 of a
 * low-entropy identifier ("salary 55000") is a guessing oracle, so a record
 * that names a PII identifier hashes its REDACTED content — the same text the
 * memory row stores and hashes. Anything else hashes byte-identically to
 * {@link createContentHash}, so existing audit correlation is unchanged.
 */
export function createAuditContentHash(
  content: string,
  title?: string,
  siblings?: { tags?: string[] | string | null; metadata?: unknown },
): string {
  // Tags and metadata are redacted together with title/content on the row, so
  // an identifier that lives only there still takes the contact details here.
  const redaction = redactForPersistence({ title: title ?? '', content, tags: siblings?.tags, metadata: siblings?.metadata });
  return createContentHash(redaction.redacted ? redaction.fields.content : content);
}
