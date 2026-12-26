/**
 * Forget Tool
 *
 * Delete memories - either individually or in bulk.
 */

import { z } from 'zod';
import { strictObject } from '../lib/zod-strict.js';
import { checkDeleteAccess, deleteMemory, searchMemoriesReadOnly } from '../memory/store.js';
import { getDatabase } from '../database/init.js';
import {
  MemoryNotFoundError,
  BulkDeleteSafetyError,
  formatErrorForMcp,
} from '../errors.js';
import { resolveProject } from '../context/project-context.js';
import { isRevokeBySourceEnabled } from '../cloud/config.js';
import { flushPendingAuditLoss, noteAuditWriteFailure } from '../defence/ledger/chain.js';
import type { DefenceSource } from '../defence/types.js';
import { guardReadRows } from '../defence/trust/read-guard.js';

/**
 * Upper bound on rows a single revoke-by-source call may delete. Caps the blast
 * radius of the mass-delete primitive — a larger match must be narrowed (by
 * project/category/etc.) or paged.
 */
const MAX_REVOKE_ROWS = 500;

/** Stands in an answer for a title that is not shown. */
const TITLE_NOT_SHOWN = '(title not shown)';

/** The columns that `forCaller` needs, read in one statement with the match itself. */
const MATCH_COLUMNS = 'id, title, source, sensitivity_level, trust_score';
type MatchedRow = {
  id: number;
  title: string;
  source: string | null;
  sensitivity_level: string | null;
  trust_score: number | null;
};

interface Match {
  /** What an answer says about the memory. */
  shown: { id: number; title: string };
  mayDelete: boolean;
  mayRead: boolean;
}

/** The view that this call has of a matched memory. */
function forCaller(row: MatchedRow, source: DefenceSource | undefined, mode: 'delete' | 'revoke'): Match {
  const { id, title } = row;
  if (!source) return { shown: { id, title }, mayDelete: true, mayRead: true };
  const mayRead = guardReadRows([row], source).length > 0;
  return {
    shown: { id, title: mayRead ? title : TITLE_NOT_SHOWN },
    mayDelete: checkDeleteAccess(row, source, mode).canDelete,
    mayRead,
  };
}

// Input schema for the forget tool
export const forgetSchema = strictObject({
  id: z.number().optional().describe('Specific memory ID to delete'),
  query: z.string().optional().describe('Delete memories matching this query'),
  category: z.enum([
    'architecture', 'pattern', 'preference', 'error',
    'context', 'learning', 'todo', 'note', 'relationship', 'custom'
  ]).optional().describe('Delete all memories in this category'),
  project: z.string().optional().describe('Delete all memories for this project'),
  olderThan: z.number().optional().describe('Delete memories older than N days'),
  belowSalience: z.number().min(0).max(1).optional()
    .describe('Delete memories with salience below this threshold'),
  dryRun: z.boolean().optional().default(false)
    .describe('Preview what would be deleted without actually deleting'),
  confirm: z.boolean().optional().default(false)
    .describe('Confirm bulk deletion (required for operations affecting multiple memories)'),
  source: strictObject({
    type: z.enum(['user', 'cli', 'hook', 'email', 'web', 'agent', 'file', 'api', 'tool_response']),
    identifier: z.string(),
  }).optional().describe('Caller identity for access control'),
  fromSource: z.string().optional()
    .describe('Revoke-by-source: delete all memories written by this source. Exact "type:identifier", or a "type:*" / "type:" prefix to revoke a whole source type. Requires the trust-hierarchy revoke ACL (you must own the source or outrank it). Distinct from `source` (the caller).'),
});

export type ForgetInput = z.infer<typeof forgetSchema>;

interface ForgetResult {
  success: boolean;
  deleted?: number;
  denied?: number;
  wouldDelete?: number;
  memories?: { id: number; title: string }[];
  error?: string;
}

/** The answer of a bulk run that got to its end. */
function finished(memories: { id: number; title: string }[], denied: number): ForgetResult {
  return { success: true, deleted: memories.length, ...(denied > 0 ? { denied } : {}), memories };
}

/** Another connection kept the write lock for the whole waiting time. */
function isLockedOut(error: unknown): boolean {
  return String((error as { code?: unknown } | null)?.code).startsWith('SQLITE_BUSY');
}

/**
 * Execute the forget tool
 */
export async function executeForget(input: ForgetInput & { sourceAttested?: boolean }): Promise<ForgetResult> {
  try {
    const db = getDatabase();

    // Revoke-by-source gate: a destructive mass-delete primitive that a hijacked
    // agent must not be able to invoke. OFF by default; only an out-of-band human
    // action (`shieldcortex config --allow-revoke-by-source`) enables it.
    if (input.fromSource !== undefined && !isRevokeBySourceEnabled()) {
      return {
        success: false,
        error: 'revoke-by-source is disabled. Enable it deliberately with `shieldcortex config --allow-revoke-by-source` (an out-of-band action), then re-run.',
      };
    }

    // Resolve project (auto-detect if not provided)
    const resolvedProject = resolveProject(input.project);

    const source = input.source as DefenceSource | undefined;

    // Single ID deletion
    if (input.id !== undefined) {
      const notFound = { success: false, error: new MemoryNotFoundError(input.id).toUserMessage() };
      const row = db.prepare(`SELECT ${MATCH_COLUMNS} FROM memories WHERE id = ?`).get(input.id) as MatchedRow | undefined;
      if (!row) return notFound;

      const match = forCaller(row, source, 'delete');
      // The answer when this call does not delete the memory.
      const refused = match.mayDelete || match.mayRead
        ? { success: false, error: `Access denied: insufficient permissions to delete memory ${input.id}` }
        : notFound;

      if (input.dryRun) {
        return match.mayDelete ? { success: true, wouldDelete: 1, memories: [match.shown] } : refused;
      }

      // Called in every case: deleteMemory makes the final check and writes the audit row.
      const deleted = deleteMemory(input.id, source, undefined, input.sourceAttested);
      if (!deleted && source) return refused;
      return {
        success: true,
        deleted: 1,
        memories: [match.shown],
      };
    }

    // Build bulk delete query
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (input.query) {
      // Get IDs from the search. It only reads, so a dry run and a call that
      // still needs `confirm` change nothing.
      const results = await searchMemoriesReadOnly({
        query: input.query,
        limit: 100,
        includeDecayed: true,
      });
      if (results.length === 0) {
        return { success: true, deleted: 0, memories: [] };
      }
      const ids = results.map(r => r.memory.id);
      conditions.push(`id IN (${ids.map(() => '?').join(',')})`);
      params.push(...ids);
    }

    if (input.category) {
      conditions.push('category = ?');
      params.push(input.category);
    }

    if (resolvedProject) {
      conditions.push('project = ?');
      params.push(resolvedProject);
    }

    if (input.olderThan !== undefined) {
      conditions.push("created_at < datetime('now', ? || ' days')");
      params.push(-input.olderThan);
    }

    if (input.belowSalience !== undefined) {
      // The limit is compared with the stored value; the search does not change it.
      conditions.push('salience < ?');
      params.push(input.belowSalience);
    }

    // Revoke-by-source: target every memory written by a given source. Exact
    // "type:identifier", or a "type:*" / "type:" prefix for a whole source type.
    // Per-row authorisation is the trust-hierarchy revoke ACL (in deleteMemory
    // via mode:'revoke') — this clause only SELECTS the candidates. Project scope
    // still applies; pass project:"*" to revoke a source across all projects.
    if (input.fromSource !== undefined) {
      const fs = input.fromSource.trim();
      if (!fs || fs === '*' || fs === ':' || fs === ':*') {
        return {
          success: false,
          error: 'fromSource must name a source (e.g. "agent:agent-spawned" or "agent:*"), not a blanket wildcard.',
        };
      }
      if (fs.endsWith(':*') || fs.endsWith(':')) {
        conditions.push('source LIKE ?');
        params.push(`${fs.replace(/:\*?$/, '')}:%`);
      } else {
        conditions.push('source = ?');
        params.push(fs);
      }
    }

    if (conditions.length === 0) {
      return {
        success: false,
        error: 'No deletion criteria specified. Provide id, query, category, project, olderThan, or belowSalience.',
      };
    }

    const whereClause = conditions.join(' AND ');

    // The same check for the preview and for the real run.
    const deleteMode = input.fromSource !== undefined ? 'revoke' : 'delete';

    // Only reads: the matches for `remove`, or the answer of a call that stops here.
    const decide = (): Match[] | ForgetResult => {
      // Get affected memories
      const affected = (db.prepare(
        `SELECT ${MATCH_COLUMNS} FROM memories WHERE ${whereClause}`
      ).all(...params) as MatchedRow[]).map((row) => forCaller(row, source, deleteMode));

      // Lists, counts, the cap and `confirm` are about these only.
      const deletable = affected.filter((match) => match.mayDelete).map((match) => match.shown);

      if (affected.length === 0 || (input.dryRun && deletable.length === 0)) {
        return { success: true, deleted: 0, memories: [] };
      }

      // Blast-radius cap on revoke-by-source: refuse a single call that would
      // delete more than MAX_REVOKE_ROWS — narrow it (by project/category/etc.).
      if (input.fromSource !== undefined && deletable.length > MAX_REVOKE_ROWS) {
        return {
          success: false,
          wouldDelete: deletable.length,
          error: `revoke-by-source matched ${deletable.length} memories (cap ${MAX_REVOKE_ROWS}). Narrow the scope (project/category/query) and re-run.`,
        };
      }

      // Dry run - just show what would be deleted
      if (input.dryRun) {
        return {
          success: true,
          wouldDelete: deletable.length,
          memories: deletable.slice(0, 20), // Limit preview
        };
      }

      // Require confirmation for bulk deletes
      if (deletable.length > 1 && !input.confirm) {
        const error = new BulkDeleteSafetyError(deletable.length);
        return {
          success: false,
          wouldDelete: deletable.length,
          memories: deletable.slice(0, 10),
          error: error.toUserMessage(),
        };
      }

      return affected;
    };

    const remove = (affected: Match[]): ForgetResult => {
      // Every matched id goes through deleteMemory, not through one DELETE, so each gets
      // everything that a single delete does. better-sqlite3 is synchronous, so the
      // loop stays inside the transaction.
      const deletedMemories: { id: number; title: string }[] = [];
      // The number that the result gives as `denied`.
      let denied = 0;
      for (const { shown, mayRead } of affected) {
        if (deleteMemory(shown.id, source, { mode: deleteMode }, input.sourceAttested)) {
          deletedMemories.push(shown);
        } else if (mayRead) {
          denied++;
        }
      }

      return finished(deletedMemories, denied);
    };

    // A call that stops here does not wait for another connection that writes.
    const first = decide();
    if (!Array.isArray(first)) return first;

    // Read again under the write lock: what is matched and counted here is what gets
    // deleted. The text search of a `query` ran before that and is not repeated.
    let ran = false;
    const run = db.transaction((): ForgetResult => {
      const matches = decide();
      if (!Array.isArray(matches)) return matches;
      ran = true;
      return remove(matches);
    });
    let result: ForgetResult;
    try {
      result = run.immediate();
    } catch (error) {
      if (!isLockedOut(error) || first.some((match) => match.mayDelete)) throw error;
      // Nothing to delete: only the audit rows needed the lock. As in logAudit, a row
      // that cannot be written is counted as lost and does not change the answer.
      for (let i = 0; i < first.length; i++) noteAuditWriteFailure(error);
      console.error('[audit] Failed to log the refusals of a forget:', error);
      return finished([], first.filter((match) => match.mayRead).length);
    }
    if (ran) flushPendingAuditLoss(db);
    return result;
  } catch (error) {
    return {
      success: false,
      error: formatErrorForMcp(error),
    };
  }
}

/**
 * Format the forget result for MCP response
 */
export function formatForgetResult(result: Awaited<ReturnType<typeof executeForget>>): string {
  if (!result.success) {
    if (result.wouldDelete !== undefined) {
      const preview = result.memories?.map(m => `  - [${m.id}] ${m.title}`).join('\n') || '';
      return [
        `⚠️  ${result.error}`,
        '',
        'Preview of memories to delete:',
        preview,
        result.memories && result.memories.length < (result.wouldDelete || 0)
          ? `  ... and ${(result.wouldDelete || 0) - result.memories.length} more`
          : '',
      ].join('\n');
    }
    return `Failed to forget: ${result.error}`;
  }

  if (result.wouldDelete !== undefined) {
    // Dry run result
    const preview = result.memories?.map(m => `  - [${m.id}] ${m.title}`).join('\n') || '';
    return [
      `🔍 Dry run: Would delete ${result.wouldDelete} ${result.wouldDelete === 1 ? 'memory' : 'memories'}:`,
      preview,
      result.memories && result.memories.length < result.wouldDelete
        ? `  ... and ${result.wouldDelete - result.memories.length} more`
        : '',
    ].join('\n');
  }

  if (result.deleted === 0) {
    return 'No memories matched the deletion criteria.';
  }

  const deleted = result.memories?.map(m => `  - [${m.id}] ${m.title}`).join('\n') || '';
  return [
    `✓ Deleted ${result.deleted} ${result.deleted === 1 ? 'memory' : 'memories'}:`,
    deleted,
  ].join('\n');
}
