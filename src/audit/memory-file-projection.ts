/**
 * Browser-safe projection of memory-file scan records (#1246).
 *
 * The dashboard is a browser surface. The response wrapper
 * (redact-response.ts) only knows memory rows (`sensitivityLevel` +
 * `content`), so a scan record's excerpt and derived text would reach the
 * DOM as read from disk. This projection is what the memory-files route sends
 * instead:
 *
 *   - OpenClaw workspace memory and Hermes memory (native agent memory, newly
 *     scanned in #1246) never send an excerpt: `contentExcerpt` is null and
 *     `contentExcerptNote` says how to see it locally.
 *   - Every other source keeps its excerpt (the existing design), scrubbed.
 *   - Every derived string (scan reason, indicators, evidence, finding title,
 *     description, matched text, indicators) is scrubbed the same way.
 *
 * The same projection is what a memory-file scan PERSISTS in its quarantine
 * rows (queueMemoryFileScanFindings): the review queue is read by the same
 * browser, and by cloud sync. The local CLI report is not projected.
 *
 * "Scrubbed" reuses the existing redactors, no new pattern list: the
 * persistence redactor the scanner uses for its quarantine rows
 * (redactForPersistence, PII), then the credential detector the defence
 * pipeline runs (redactCredentials). That is the same pairing the cloud
 * quarantine sync applies before anything leaves the device.
 */

import type { AuditFinding } from './types.js';
import type { MemoryFileEvidence, MemoryFileScanRecord } from './memory-scanner.js';
import { HERMES_MEMORY_LABEL, OPENCLAW_WORKSPACE_MEMORY_LABEL } from './memory-source-labels.js';
import { redactCredentials } from '../defence/credential-leak/index.js';
import { redactForPersistence } from '../defence/sensitivity/pii.js';

/** Shown instead of a native agent memory file's excerpt. */
export const NATIVE_EXCERPT_WITHHELD_NOTE =
  'Excerpt withheld for native agent memory; run `shieldcortex audit` locally to see it.';

export interface BrowserMemoryFileScanRecord extends Omit<MemoryFileScanRecord, 'contentExcerpt'> {
  /** Null when withheld (native agent memory); see contentExcerptNote. */
  contentExcerpt: string | null;
  /** Present only when the excerpt is withheld. */
  contentExcerptNote?: string;
}

/** OpenClaw workspace memory or Hermes memory: the agents' own memory. */
export function isNativeAgentMemorySource(source: string): boolean {
  return source === HERMES_MEMORY_LABEL
    || source === OPENCLAW_WORKSPACE_MEMORY_LABEL
    || source.startsWith(`${OPENCLAW_WORKSPACE_MEMORY_LABEL} (`);
}

/** PII, then credentials: the existing redactors, in the existing order. */
export function scrubForBrowser(text: string): string {
  if (!text) return text;
  const pii = redactForPersistence({ content: text }).fields.content ?? '';
  return redactCredentials(pii);
}

function scrubFinding(finding: AuditFinding): AuditFinding {
  return {
    ...finding,
    title: scrubForBrowser(finding.title),
    description: scrubForBrowser(finding.description),
    ...(finding.matchedText !== undefined ? { matchedText: scrubForBrowser(finding.matchedText) } : {}),
    ...(finding.indicators ? { indicators: finding.indicators.map(scrubForBrowser) } : {}),
  };
}

function scrubEvidence(entry: MemoryFileEvidence): MemoryFileEvidence {
  return { snippet: scrubForBrowser(entry.snippet), reason: scrubForBrowser(entry.reason) };
}

/** The record as the browser may see it. Never mutates the input. */
export function projectMemoryFileRecordForBrowser(record: MemoryFileScanRecord): BrowserMemoryFileScanRecord {
  const native = isNativeAgentMemorySource(record.source);
  return {
    ...record,
    contentExcerpt: native ? null : scrubForBrowser(record.contentExcerpt),
    ...(native ? { contentExcerptNote: NATIVE_EXCERPT_WITHHELD_NOTE } : {}),
    reason: scrubForBrowser(record.reason),
    threatIndicators: record.threatIndicators.map(scrubForBrowser),
    evidence: record.evidence.map(scrubEvidence),
    findings: record.findings.map(scrubFinding),
  };
}

function scrubJsonish(value: unknown): unknown {
  if (typeof value === 'string') return scrubForBrowser(value);
  if (Array.isArray(value)) return value.map(scrubJsonish);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, scrubJsonish(entry)]));
  }
  return value;
}

/**
 * Defence in depth for a `memory_file` quarantine row read back for the
 * browser (rows written before the projection above existed): the stored
 * title, content, reason and indicators go through the same scrub. Other
 * source types are returned unchanged.
 */
export function scrubMemoryFileQuarantineRow<T extends Record<string, unknown>>(row: T): T {
  if (row.source_type !== 'memory_file') return row;
  const out: Record<string, unknown> = { ...row };
  for (const key of ['original_title', 'original_content', 'reason', 'threat_indicators']) {
    if (typeof out[key] === 'string') out[key] = scrubForBrowser(out[key] as string);
  }
  return out as T;
}

/**
 * The same scrub for a Review Copilot annotation of a `memory_file` row: its
 * evidence snippets quote the row and its summary and reasoning paraphrase
 * it. Every string in the annotation is scrubbed; numbers, booleans and null
 * pass through.
 */
export function scrubMemoryFileAnnotation(annotation: unknown): unknown {
  return annotation === null || annotation === undefined ? annotation : scrubJsonish(annotation);
}
