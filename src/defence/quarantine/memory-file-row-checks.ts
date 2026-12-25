/**
 * The local record kept beside a `memory_file` quarantine row.
 *
 * Memory-file text is cleaned before it is shortened, and the scanner records
 * from the FULL text whether the checks finished without finding a recognised
 * credential.
 * The stored text is an excerpt, so that answer is never worked out from the
 * row itself.
 *
 * It lives in its own table because several routes `SELECT *` from quarantine.
 * `content_digest` ties a record to the exact text it was made for: a record
 * that does not match the row's current text counts as missing. Storing a
 * row's text, also the same text again, clears its record (database triggers),
 * so a record always belongs to the last write.
 * `window_digest` is for telling an unchanged file from an edited one after a
 * review. It is a digest of the cleaned start of the file, plus the characters
 * the sanitiser may change. It stays on this device.
 */

import { createHash } from 'crypto';
import { getDatabase, isDatabaseInitialized } from '../../database/init.js';

export interface MemoryFileRowCheck {
  /** The row is still waiting for review. Anything but exactly `pending` is not. */
  pending: boolean;
  /**
   * `none`: the checks finished without finding a recognised credential.
   * `found`: they found one or could not finish. `missing`: no record, a
   * digest mismatch, or a record that cannot be read.
   */
  credential: 'found' | 'none' | 'missing';
}

/** What a scan of the full text says about the row it is queued as. */
export interface MemoryFileRowFacts {
  /** False only when the checks finished without finding a recognised credential. */
  credentialFound: boolean;
  windowDigest: string;
}

interface StoredRecord {
  credential_found: unknown;
  content_digest: unknown;
}

export function textDigest(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

/** The record's answer when it is a valid record for exactly this text. */
function answerFor(text: string, record: StoredRecord): 'found' | 'none' | 'missing' {
  if (record.content_digest !== textDigest(text)) return 'missing';
  if (record.credential_found === 0) return 'none';
  return record.credential_found === 1 ? 'found' : 'missing';
}

/**
 * Write (or replace) the record for a row that was just stored. Call it inside
 * the transaction that stored the row. The digest is taken from the text read
 * back, so it always describes what a later reader will see. A row stored
 * without a full-text scan has no `facts`, and loses any record it had.
 */
export function recordMemoryFileRowCheck(quarantineId: number, facts: MemoryFileRowFacts | undefined): void {
  const db = getDatabase();
  if (!facts) {
    db.prepare('DELETE FROM memory_file_row_checks WHERE quarantine_id = ?').run(quarantineId);
    return;
  }
  const stored = db.prepare('SELECT original_content FROM quarantine WHERE id = ?')
    .get(quarantineId) as { original_content: string };
  db.prepare(`
    INSERT INTO memory_file_row_checks (quarantine_id, credential_found, content_digest, window_digest)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(quarantine_id) DO UPDATE SET
      credential_found = excluded.credential_found,
      content_digest = excluded.content_digest,
      window_digest = excluded.window_digest
  `).run(quarantineId, facts.credentialFound ? 1 : 0, textDigest(stored.original_content), facts.windowDigest);
}

/**
 * The reviewed row that already covers this file, if there is one. A row with
 * a matching record covers it only when both the stored text and the window
 * are the same. A row without one covers it only when its text is the form an
 * earlier version makes for the same file: the new form can show less of it.
 */
export function findReviewedMemoryFileRow(
  path: string,
  content: string,
  earlierContent: string,
  windowDigest: string | undefined,
): { id: number } | undefined {
  const rows = getDatabase().prepare(`
    SELECT q.id, q.original_content, q.original_content = ? AS is_new_form, q.original_content = ? AS is_earlier_form,
           c.credential_found, c.content_digest, c.window_digest
    FROM quarantine q
    LEFT JOIN memory_file_row_checks c ON c.quarantine_id = q.id
    WHERE q.source_type = 'memory_file'
      AND q.source_identifier = ?
      AND q.original_content IN (?, ?)
      AND q.status IN ('approved', 'rejected', 'expired')
    ORDER BY q.created_at DESC
  `).all(content, earlierContent, path, content, earlierContent) as Array<StoredRecord & {
    id: number; original_content: string; is_new_form: number; is_earlier_form: number; window_digest: unknown;
  }
  >;
  return rows.find((row) => (answerFor(row.original_content, row) === 'missing'
    ? row.is_earlier_form === 1
    : row.is_new_form === 1 && row.window_digest === windowDigest));
}

/**
 * Whether the memory-file scanner made this row. The type alone does not
 * decide. The scanner leaves one of two traces that no other writer does: a
 * record for exactly this text, or a link to the audit row of its own scan of
 * this file.
 */
export function isScannedMemoryFileRow(row: Record<string, unknown>): boolean {
  if (row.source_type !== 'memory_file') return false;
  if (readMemoryFileRowCheck(row).credential !== 'missing') return true;
  try {
    return getDatabase().prepare(`
      SELECT 1 FROM quarantine q
      JOIN defence_audit a ON a.id = q.audit_id
      WHERE q.id = ? AND q.source_type = 'memory_file'
        AND a.source_type = 'cli' AND a.source_identifier = 'memory-file:' || q.source_identifier
    `).get(row.id) !== undefined;
  } catch {
    return false;
  }
}

/**
 * Read the record for a `memory_file` row, together with the row as it is now.
 * A caller's copy that is no longer the stored row is neither pending nor
 * recorded. Never throws: anything unreadable is `missing`.
 */
export function readMemoryFileRowCheck(row: Record<string, unknown>): MemoryFileRowCheck {
  const pending = row.status === 'pending';
  try {
    if (!isDatabaseInitialized()) return { pending, credential: 'missing' };
    const live = getDatabase().prepare(`
      SELECT q.status, q.source_type, q.original_content,
             c.credential_found, c.content_digest
      FROM quarantine q
      LEFT JOIN memory_file_row_checks c ON c.quarantine_id = q.id
      WHERE q.id = ?
    `).get(row.id) as (StoredRecord & { status: unknown; source_type: unknown; original_content: unknown }) | undefined;
    if (
      !live
      || live.source_type !== 'memory_file'
      || typeof live.original_content !== 'string'
      || live.original_content !== row.original_content
    ) {
      return { pending: false, credential: 'missing' };
    }
    return {
      // The row in hand may be older than a review that has happened since.
      pending: pending && live.status === 'pending',
      credential: answerFor(live.original_content, live),
    };
  } catch {
    return { pending, credential: 'missing' };
  }
}
