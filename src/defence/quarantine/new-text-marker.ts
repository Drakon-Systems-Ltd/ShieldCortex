/**
 * The marker on a held row that holds new text which its writer knows is not
 * excluded from Cloud. Only a pending row whose audit row was written carries
 * it. The bulk sync does not send a row without the marker, because the table
 * has no field for the exclusion or the stored level of a memory; rows of the
 * memory-file scanner have their own proof (`isScannedMemoryFileRow`).
 *
 * It is kept in `reviewed_by` while the row is pending. A pending row has no
 * reviewer, and every review and the auto-expiry replace the value.
 */
import { getDatabase, isDatabaseInitialized } from '../../database/init.js';
import { knownLevel } from '../sensitivity/levels.js';
import type { SensitivityLevel } from '../types.js';

export const NEW_TEXT_MARKER = 'shieldcortex:new-text';

/** The audit row id to store with a held row: null when the audit row was not written. */
export function heldAuditId(auditId: unknown): number | null {
  return typeof auditId === 'number' && Number.isInteger(auditId) && auditId > 0 ? auditId : null;
}

/** The marker for a row that holds new text, or null. It needs an audit row, which holds the level. */
export function newTextMarker(auditId: unknown, cloudExcluded: unknown): string | null {
  return heldAuditId(auditId) !== null && !cloudExcluded ? NEW_TEXT_MARKER : null;
}

export interface HeldRowOrigin {
  /** The pending row is marked as new text and its audit row still exists. */
  newText: boolean;
  /** The level in its audit row, or null when there is no such row or the value is not a level. */
  auditLevel: SensitivityLevel | null;
}

/** The one reader of the marker. It reads the row as it is now; anything unreadable is not marked. */
export function readHeldRowOrigin(quarantineId: unknown): HeldRowOrigin {
  const unknown: HeldRowOrigin = { newText: false, auditLevel: null };
  if (typeof quarantineId !== 'number' || !isDatabaseInitialized()) return unknown;
  try {
    const row = getDatabase().prepare(`
      SELECT q.status, q.reviewed_by, a.sensitivity_level
      FROM quarantine q
      JOIN defence_audit a ON a.id = q.audit_id
      WHERE q.id = ?
    `).get(quarantineId) as { status: unknown; reviewed_by: unknown; sensitivity_level: unknown } | undefined;
    if (!row) return unknown;
    return {
      newText: row.status === 'pending' && row.reviewed_by === NEW_TEXT_MARKER,
      auditLevel: knownLevel(row.sensitivity_level),
    };
  } catch {
    return unknown;
  }
}

/** The reviewer to show for a row: the marker is not one. */
export function shownReviewer(reviewedBy: unknown): unknown {
  return reviewedBy === NEW_TEXT_MARKER ? null : reviewedBy ?? null;
}
