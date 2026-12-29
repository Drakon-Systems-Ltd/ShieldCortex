/**
 * The rules of `POST /v1/sync/memories` for one request body, for tests that
 * stand in for the server. Imports nothing but zod, so it can be run on its own.
 */
import { z } from 'zod';

/** UTC ISO datetime ending in Z (no offset form); seconds are optional. */
const utcDatetime = z.union([z.iso.datetime(), z.iso.datetime({ precision: -1 })]);

const memoryRecord = z.object({
  external_id: z.string().min(1).max(255),
  local_id: z.number().int().positive().optional(),
  type: z.string().min(1).max(32),
  category: z.string().min(1).max(64),
  title: z.string().min(1).max(500),
  content: z.string().min(1).max(100_000),
  project: z.string().max(255).nullish(),
  tags: z.array(z.string().max(100)).optional(),
  salience: z.number().min(0).max(1).optional(),
  scope: z.enum(['project', 'global']).optional(),
  transferable: z.boolean().optional(),
  trust_score: z.number().min(0).max(1).nullish(),
  sensitivity_level: z.string().max(32).nullish(),
  source: z.string().max(255).nullish(),
  metadata: z.record(z.string(), z.unknown()).optional(),
  created_at: utcDatetime,
  updated_at: utcDatetime,
  deleted_at: utcDatetime.nullish(),
});

const memoryEnvelope = z.object({
  device: z.object({
    device_id: z.guid(),
    device_name: z.string().max(255).optional(),
    platform: z.string().max(100).optional(),
  }),
  memories: z.array(memoryRecord).min(1).max(200),
});

/** `ok` when the body is accepted; otherwise `paths` names the refused fields. */
export function acceptsMemoryEnvelope(body: unknown): { ok: boolean; paths: string[] } {
  const parsed = memoryEnvelope.safeParse(body);
  if (parsed.success) return { ok: true, paths: [] };
  return { ok: false, paths: parsed.error.issues.map((issue) => issue.path.join('.')) };
}
