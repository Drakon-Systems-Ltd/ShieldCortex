/**
 * The content-free record that tells Cloud a memory was deleted.
 *
 * Imports neither memory-sync nor sync-queue at run time, so that both can use
 * this module without an import cycle.
 */
import { getDatabase } from '../database/init.js';
import type { SyncedMemoryRecord } from './memory-sync.js';

/** Title and text of every delete notice that is sent. */
export const DELETED_MEMORY_TEXT = '[Deleted memory]';

/**
 * Whether a memory with this uuid is in the local table at the time of the check.
 * A notice about such a memory (for example, one restored together with its uuid)
 * must not be sent. Callers skip the send if it is present or if the check throws.
 */
export function isMemoryStoredLocally(uuid: string): boolean {
  return getDatabase().prepare('SELECT 1 FROM memories WHERE uuid = ?').get(uuid) !== undefined;
}

/** The only fields a delete notice takes over from the memory. */
export type DeleteNoticeFields = Pick<
  SyncedMemoryRecord,
  'external_id' | 'local_id' | 'type' | 'category' | 'project' | 'scope' | 'created_at' | 'updated_at'
> & { deleted_at: string };

/**
 * Build a delete notice: ids, type, category, project, scope and timestamps.
 * Fields are named one by one, so anything else on the input is left behind.
 */
export function buildDeleteNotice(fields: DeleteNoticeFields): SyncedMemoryRecord {
  return {
    external_id: fields.external_id,
    local_id: fields.local_id,
    type: fields.type,
    category: fields.category,
    title: DELETED_MEMORY_TEXT,
    content: DELETED_MEMORY_TEXT,
    project: fields.project ?? null,
    tags: [],
    salience: 0,
    scope: fields.scope,
    transferable: false,
    trust_score: null,
    // Policy is applied locally when the notice is created; what is sent carries no
    // sensitivity, source or metadata.
    sensitivity_level: null,
    source: null,
    metadata: {},
    cloud_excluded: false,
    created_at: fields.created_at,
    updated_at: fields.updated_at,
    deleted_at: fields.deleted_at,
  };
}

/**
 * The record that goes to Cloud. A record whose `deleted_at` is a non-empty string
 * becomes a delete notice, whatever else is stored with it; any other record is
 * unchanged.
 */
export function recordToSend<T extends object>(record: T): T | SyncedMemoryRecord {
  const deletedAt = (record as { deleted_at?: unknown } | null | undefined)?.deleted_at;
  if (typeof deletedAt !== 'string' || deletedAt === '') return record;
  return buildDeleteNotice(record as unknown as DeleteNoticeFields);
}
