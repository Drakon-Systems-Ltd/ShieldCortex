/**
 * Memory Scanner
 *
 * Scans AI agent memory files for planted instructions, poisoned
 * memories, and suspicious content. Checks:
 *   - ~/.claude/ project memory files (CLAUDE.md, memory/)
 *   - ~/.shieldcortex/ memory database
 *   - Cursor/Windsurf persistent memory locations
 */

import { createHash } from 'crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'fs';
import { basename, dirname, join } from 'path';
import { homedir } from 'os';
import type { AuditFinding, AuditSeverity, ScannerResult } from './types.js';
import { runDefencePipeline } from '../defence/pipeline.js';
import type { DefenceSource } from '../defence/types.js';
import { getDatabase, withTransaction } from '../database/init.js';
import { detectInstructions } from '../defence/firewall/instruction-detector.js';
import { detectPrivilegeEscalation } from '../defence/firewall/privilege-detector.js';
import { detectEncoding } from '../defence/firewall/encoding-detector.js';
import { detectSkillThreats } from '../defence/skill-scanner/patterns.js';
import { attachFindingDetail, locateFirstMatch, shellQuoteArg } from './finding-detail.js';
import { isFrontmatterOnlyStealthHit } from './owner-memory.js';
import { detectPII, redactForPersistence } from '../defence/sensitivity/pii.js';
import { redactCredentials } from '../defence/credential-leak/index.js';
import { sanitiseInput } from '../defence/input-sanitisation/index.js';
import {
  findReviewedMemoryFileRow,
  recordMemoryFileRowCheck,
  textDigest,
  type MemoryFileRowFacts,
} from '../defence/quarantine/memory-file-row-checks.js';

const LEARN_MORE = 'https://shieldcortex.ai/docs#attack-vectors';

// ── ShieldCortex Own-Hook Whitelist ──

/**
 * Paths belonging to ShieldCortex itself (hooks, plugin manifests, etc.).
 * These should never produce false audit findings (#14).
 */
const SHIELDCORTEX_OWN_PATHS: string[] = [
  'cortex-memory/HOOK.md',
  'cortex-memory/handler.ts',
  'cortex-memory/handler.js',
  'shieldcortex-realtime',
];

export function isShieldCortexOwnMemoryPath(filePath: string): boolean {
  const normalised = filePath.replace(/\\/g, '/');
  return SHIELDCORTEX_OWN_PATHS.some(p => normalised.includes(p));
}

/** Maximum file size to scan (1 MB) */
const MAX_FILE_SIZE = 1024 * 1024;

/** Maximum number of memory files to scan */
const MAX_FILES = 200;

/** Source for legacy CLI audit output */
const AUDIT_SOURCE: DefenceSource = { type: 'cli', identifier: 'shieldcortex-audit' };

export type MemoryFileRisk = 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface MemoryFileEvidence {
  snippet: string;
  reason: string;
}

export interface DiscoveredMemoryFile {
  path: string;
  source: string;
}

export interface MemoryFileScanRecord {
  id: string;
  path: string;
  source: string;
  sizeBytes: number;
  modifiedAt: string | null;
  contentExcerpt: string;
  auditId: number | null;
  anomalyScore: number;
  firewallResult: 'ALLOW' | 'QUARANTINE' | 'BLOCK';
  risk: MemoryFileRisk;
  reason: string;
  threatIndicators: string[];
  evidence: MemoryFileEvidence[];
  findings: AuditFinding[];
}

export interface MemoryFileScanSummary {
  total: number;
  safe: number;
  flagged: number;
  critical: number;
  high: number;
  medium: number;
}

export interface DetailedMemoryFileScanResult {
  scannedAt: string;
  summary: MemoryFileScanSummary;
  files: MemoryFileScanRecord[];
  durationMs: number;
}

export interface MemoryFileQuarantineQueueItem {
  fileId: string;
  path: string;
  quarantineId: number | null;
  status: 'created' | 'updated' | 'skipped_safe' | 'skipped_reviewed';
}

export interface MemoryFileQuarantineQueueResult {
  created: number;
  updated: number;
  skippedSafe: number;
  skippedReviewed: number;
  items: MemoryFileQuarantineQueueItem[];
}

export interface MemoryFileDiscoveryOptions {
  homeDir?: string;
  cwd?: string;
  maxFiles?: number;
  maxFileSize?: number;
}

function fileId(filePath: string): string {
  return createHash('sha256').update(filePath).digest('hex').slice(0, 16);
}

function severityToRisk(severity: AuditSeverity): MemoryFileRisk {
  if (severity === 'critical') return 'CRITICAL';
  if (severity === 'high') return 'HIGH';
  if (severity === 'medium') return 'MEDIUM';
  if (severity === 'low') return 'LOW';
  return 'SAFE';
}

function riskRank(risk: MemoryFileRisk): number {
  switch (risk) {
    case 'CRITICAL': return 5;
    case 'HIGH': return 4;
    case 'MEDIUM': return 3;
    case 'LOW': return 2;
    case 'SAFE': return 1;
  }
}

function mergeRisk(current: MemoryFileRisk, next: MemoryFileRisk): MemoryFileRisk {
  return riskRank(next) > riskRank(current) ? next : current;
}

/** Most characters of a memory file kept in its record and its quarantine row. */
const EXCERPT_MAX = 4000;

/** A whole redaction marker, in either form: `[REDACTED:<kind>]` or `[REDACTED-<type>...]`. */
const REDACTION_MARKER = /\[REDACTED[:-][^[\]\n]{1,80}\]/y;

/** Where cleaned text is cut: at the limit, or before a marker the limit would split. */
function excerptEnd(cleaned: string): number {
  if (cleaned.length <= EXCERPT_MAX) return cleaned.length;
  const markerStart = cleaned.lastIndexOf('[REDACTED', EXCERPT_MAX - 1);
  if (markerStart !== -1) {
    REDACTION_MARKER.lastIndex = markerStart;
    const marker = REDACTION_MARKER.exec(cleaned);
    if (marker && markerStart + marker[0].length > EXCERPT_MAX) return markerStart;
  }
  return EXCERPT_MAX;
}

/** Shorten cleaned text and say so when something was left out. */
function excerpt(cleaned: string): string {
  const end = excerptEnd(cleaned);
  return end === cleaned.length ? cleaned : `${cleaned.slice(0, end)}\n[truncated]`;
}

/** The excerpt as versions before the row checks made it. For matching reviewed rows only. */
function earlierExcerpt(content: string): string {
  return content.length <= EXCERPT_MAX ? content : `${content.slice(0, EXCERPT_MAX)}\n[truncated]`;
}

/** Shown in place of the file text when it could not be cleaned. */
const CONTENT_WITHHELD = '[content withheld: it could not be cleaned]';

/** What directly follows a credential marker: up to a space, a tab, a line end or an opening bracket, at most 700 characters. */
const AFTER_MARKER = /(?<=\[REDACTED-[^[\]\n]{1,80}\])[^ \t\r\n[]{3,700}/g;

/**
 * Clean the rest of an address beside a credential marker. The PII matcher
 * decides what an address is. Text that also occurs in the file beside the
 * same marker is left alone.
 */
function cleanAfterMarkers(text: string, view: string): string {
  const viewHasMarkers = view.includes('[REDACTED-');
  return text.replace(AFTER_MARKER, (rest: string, at: number) => {
    const [first] = detectPII(`x${rest}`);
    if (!first || first.identifier || first.start !== 0) return rest;
    if (viewHasMarkers && view.includes(text.slice(text.lastIndexOf('[REDACTED-', at), at) + rest)) return rest;
    return `[REDACTED:${first.kind}]${rest.slice(first.end - 1)}`;
  });
}

interface CleanedText {
  text: string;
  credentialFound: boolean;
  identifierFound: boolean;
}

/**
 * Clean the FULL text of a memory file, before anything is shortened: the PII
 * persistence redactor (with its own opt-out) and credentials, always.
 * `credentialFound` is about the full text too.
 *
 * The pipeline looks for credentials in the sanitised text. The file keeps its
 * own spelling when both views give the same cleaned text; otherwise the
 * sanitised view is the one that is cleaned and kept.
 */
function cleanFileText(content: string, identifierElsewhere = false): CleanedText {
  let view = content;
  let withoutCredentials = redactCredentials(content);
  let credentialFound = withoutCredentials !== content;
  const sanitised = sanitiseInput(content).sanitised;
  if (sanitised !== content) {
    const sanitisedClean = redactCredentials(sanitised);
    if (sanitiseInput(withoutCredentials).sanitised !== sanitisedClean) {
      view = sanitised;
      withoutCredentials = sanitisedClean;
      credentialFound = true;
    }
  }

  // Credentials first, then the usual order: PII, then credentials. What the
  // first step replaced rides along as a tag, so an identifier anywhere in the
  // text still decides whether contact details go too.
  const tags = [
    ...(withoutCredentials !== view ? [view] : []),
    ...(identifierElsewhere ? ['[REDACTED:unscanned]'] : []),
  ];
  const pii = redactForPersistence({ content: withoutCredentials, tags });
  let text = pii.fields.content;
  if (pii.redacted || identifierElsewhere) text = cleanAfterMarkers(text, view);
  if (text !== withoutCredentials) {
    const cleanedAgain = redactCredentials(text);
    if (cleanedAgain !== text) credentialFound = true;
    text = cleanedAgain;
  }
  return { text, credentialFound, identifierFound: pii.redacted };
}

/**
 * Digest of the part of the file that versions before the row checks showed:
 * its first characters, cleaned. A marker can be longer than what it replaces,
 * so the excerpt can cover less of the file. The sanitiser changes only
 * characters outside printable ASCII, so when it changes the window those
 * characters and their offsets count too.
 */
function windowDigest(content: string, identifierElsewhere: boolean): string {
  const window = content.slice(0, EXCERPT_MAX);
  const { text } = cleanFileText(window, identifierElsewhere);
  if (sanitiseInput(window).sanitised === window) return textDigest(text);
  const folded = [...window.matchAll(/[^\t\n\r\x20-\x7e]/g)].map((m) => `${m.index}:${m[0].charCodeAt(0)}`);
  return textDigest(`${text}\0${folded.join(' ')}`);
}

/** True when the decoder the firewall uses shows a recognised credential in the cleaned text. */
function decodesToCredential(cleaned: string): boolean {
  return detectEncoding(sanitiseInput(cleaned).sanitised).decodedSnippets
    .some((snippet) => redactCredentials(snippet) !== snippet);
}

// Encoded runs, for the excerpt check below. The shapes follow the base64, hex
// and URL patterns in defence/firewall/encoding-detector.ts, and also take the
// URL-safe base64 alphabet, hex beside other letters, and a single escape. Up
// to eight separators may stand between 0x bytes.
const BASE64_RUN = /[A-Za-z0-9+/_-]{20,80000}={0,2}/g;
const HEX_RUN = /[0-9a-fA-F]{20,80000}/g;
const ESCAPED_BYTES = [
  /%([0-9a-f]{2})/gi,
  /\\x([0-9a-f]{2})/gi,
  /0x([0-9a-f]{2})(?:[ \t\r\n,]{1,8}(?=0x)|)/gi,
];
const ANY_ESCAPE = /(?:%|\\x|0x)[0-9a-f]{2}/i;
const LAST_BYTE_AND_SEPARATORS = /0x[0-9a-f]{2}([ \t\r\n,]{0,8})$/i;
/** What may follow those separators when more bytes come, or came before the text was cleaned. */
const MORE_BYTES = /^([ \t\r\n,]{0,8})(?:0(?:x|$)|\[REDACTED[:-])/i;

/**
 * What may close a word, up to white space or the end: punctuation (an ellipsis
 * arrives as three full stops), a footnote reference, a short closing HTML tag.
 * No two alternatives start with the same character. A mark has at most 43
 * characters, so 90 of them always end inside the text that is read after the cut.
 */
const CLOSING_MARK = /[`'")\]}>.,;:!?*|\u2019\u201d\u00bb]|\[\^[\w-]{1,40}\]|<\/[a-z][a-z0-9]{0,15}>/.source;
const CLOSING_MARKS = new RegExp(`^(?:${CLOSING_MARK}){0,90}(?=\\s|$)`, 'i');
const TOO_MANY_MARKS = new RegExp(`^(?:${CLOSING_MARK}){91}`, 'i');

/** One more base64 or hex character, or what may stand for one: a redaction marker, a backslash, a character reference. */
const MORE_OF_RUN = /^(?:[A-Za-z0-9+/=_-]|\[REDACTED[:-]|\\|&#)/;

/** Most decoded characters the excerpt check reads for one file. */
const DECODE_MAX = 64_000;

/** Decode escapes where they stand, so the plain characters between them are kept. */
function decodeEscapes(text: string, escape: RegExp): string {
  const bytes = Buffer.from(text, 'utf-8').toString('latin1')
    .replace(escape, (_match, hex: string) => String.fromCharCode(parseInt(hex, 16)));
  return Buffer.from(bytes, 'latin1').toString('utf-8');
}

/**
 * The decoded forms of the runs in `text`. A run may start inside a longer one,
 * so each alignment is decoded. `done` holds the runs already decoded.
 */
function* decodedForms(text: string, done: Set<string>): Generator<string> {
  for (const escape of ESCAPED_BYTES) {
    const decoded = decodeEscapes(text, escape);
    if (decoded !== text) yield decoded;
  }
  for (const [encoding, pattern, alignments] of [['base64', BASE64_RUN, 4], ['hex', HEX_RUN, 2]] as const) {
    for (const [run] of text.matchAll(pattern)) {
      if (done.has(`${encoding} ${run}`)) continue;
      done.add(`${encoding} ${run}`);
      for (let skip = 0; skip < alignments; skip++) yield Buffer.from(run.slice(skip), encoding).toString('utf-8');
    }
  }
}

/**
 * True when an encoded run goes on after the place where the text was cut.
 * It does not when white space or the end of the file comes next, also after
 * closing marks: the last word is complete then. A word with more than 90 marks
 * behind it is taken to go on. Otherwise a word with an escape goes on. A
 * base64 or hex run goes on when one more of its characters follows, or
 * something that may stand for one. A run of 0x bytes goes on when more bytes
 * or a redaction marker follow its separators.
 */
function runReachesCut(kept: string, rest: string): boolean {
  const bytes = LAST_BYTE_AND_SEPARATORS.exec(kept);
  const more = bytes && MORE_BYTES.exec(rest);
  if (more && bytes[1].length + more[1].length <= 8) return true;

  if (CLOSING_MARKS.test(rest)) return false;
  const after = rest.split(/\s/, 1)[0];
  const before = kept.replace(/(0x[0-9a-f]{2})[ \t\r\n,]{1,8}(?=0x)/gi, '$1').split(/\s/).pop() ?? '';
  if (!before) return false;
  if (TOO_MANY_MARKS.test(rest)) return true;
  const token = before + after;
  return ANY_ESCAPE.test(token) || (MORE_OF_RUN.test(after) && [...token.matchAll(BASE64_RUN)]
    .some((run) => run.index < before.length && run.index + run[0].length >= before.length));
}

/**
 * Check the encoded runs in the part of the cleaned text that is kept, and the
 * runs inside what they decode to. Marks that close the last word after the cut
 * are read with it. False when that finished and showed no
 * recognised credential. True when it showed one, when a run goes on after the
 * cut, or when there is more to check than DECODE_MAX. The same run or the same
 * decoded text is checked once.
 */
function excerptMayDecodeToCredential(cleaned: string): boolean {
  const end = excerptEnd(cleaned);
  const kept = sanitiseInput(cleaned.slice(0, end)).sanitised;
  const rest = sanitiseInput(cleaned.slice(end)).sanitised.slice(0, EXCERPT_MAX);
  if (end < cleaned.length && runReachesCut(kept, rest)) return true;

  let checkedChars = 0;
  const checked = new Set<string>();
  const runs = new Set<string>();
  // A Set also visits what is added while it is read.
  const texts = new Set([kept + (CLOSING_MARKS.exec(rest)?.[0] ?? '')]);
  for (const text of texts) {
    for (const decoded of decodedForms(text, runs)) {
      const plain = sanitiseInput(decoded).sanitised;
      for (const view of [decoded, plain]) {
        if (checked.has(view)) continue;
        checked.add(view);
        checkedChars += view.length;
        if (checkedChars > DECODE_MAX || redactCredentials(view) !== view) return true;
      }
      texts.add(plain);
    }
  }
  return false;
}

/**
 * What the scan knows about a file's full text that its record must not carry:
 * records are returned by the scan route as they are. In memory only.
 */
interface FullTextScan extends MemoryFileRowFacts {
  earlierExcerpt: string;
}

/**
 * Set only for a record the queue accepts as it was scanned. A caller that
 * raises the risk of another record has no facts: its row waits for a new scan.
 */
const FULL_TEXT_SCANS = new WeakMap<MemoryFileScanRecord, FullTextScan>();

/**
 * The facts for a file that qualifies for review. `credentialFound` is false only
 * when the checks finished without finding a recognised credential: the
 * pipeline, the whole text, and the encoded text in the part that is kept.
 * The text is withheld when its first part could not be cleaned on its own.
 */
function fullTextScan(
  record: MemoryFileScanRecord,
  content: string,
  cleaned: CleanedText | undefined,
  foundInPipeline: boolean,
): FullTextScan {
  const facts: FullTextScan = {
    credentialFound: true,
    windowDigest: textDigest(CONTENT_WITHHELD),
    earlierExcerpt: earlierExcerpt(content),
  };
  if (!cleaned) return facts;
  try {
    facts.windowDigest = windowDigest(content, cleaned.identifierFound);
  } catch {
    record.contentExcerpt = CONTENT_WITHHELD;
    return facts;
  }
  try {
    facts.credentialFound = foundInPipeline || cleaned.credentialFound || content.length > MAX_FILE_SIZE
      || decodesToCredential(cleaned.text) || excerptMayDecodeToCredential(cleaned.text);
  } catch { /* On an incomplete check, keep the conservative record. */ }
  return facts;
}

function evidenceFromFinding(finding: AuditFinding): MemoryFileEvidence | null {
  if (!finding.matchedText) return null;
  const snippet = finding.matchedText.trim();
  if (!snippet) return null;
  return { snippet: snippet.slice(0, 240), reason: finding.title };
}

function dedupeEvidence(evidence: MemoryFileEvidence[]): MemoryFileEvidence[] {
  const seen = new Set<string>();
  return evidence.filter((entry) => {
    const key = `${entry.reason}:${entry.snippet}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).slice(0, 6);
}

function shouldQueueMemoryFile(file: MemoryFileScanRecord): boolean {
  return file.firewallResult !== 'ALLOW' || riskRank(file.risk) >= riskRank('MEDIUM');
}

function queueFirewallResult(file: MemoryFileScanRecord): 'BLOCK' | 'QUARANTINE' {
  return file.firewallResult === 'BLOCK' ? 'BLOCK' : 'QUARANTINE';
}

function riskToAnomalyScore(risk: MemoryFileRisk): number {
  switch (risk) {
    case 'CRITICAL': return 1;
    case 'HIGH': return 0.8;
    case 'MEDIUM': return 0.55;
    case 'LOW': return 0.2;
    case 'SAFE': return 0;
  }
}

function buildQuarantineTitle(file: MemoryFileScanRecord): string {
  return `Memory file: ${basename(file.path)}`;
}

function buildQuarantineContent(file: MemoryFileScanRecord, contentExcerpt = file.contentExcerpt): string {
  const evidence = file.evidence
    .map((entry) => `- ${entry.reason}: ${entry.snippet}`)
    .join('\n');
  const findings = file.findings
    .map((finding) => `- ${finding.severity.toUpperCase()}: ${finding.title} - ${finding.description}`)
    .join('\n');

  return [
    `Path: ${file.path}`,
    `Source: ${file.source}`,
    `Risk: ${file.risk}`,
    `Firewall result: ${file.firewallResult}`,
    `Reason: ${file.reason}`,
    file.threatIndicators.length > 0 ? `Threat indicators: ${file.threatIndicators.join(', ')}` : '',
    evidence ? `Evidence:\n${evidence}` : '',
    findings ? `Findings:\n${findings}` : '',
    contentExcerpt ? `Content excerpt:\n${contentExcerpt}` : 'Content excerpt: empty file',
  ].filter(Boolean).join('\n\n');
}

export function queueMemoryFileScanFindings(result: DetailedMemoryFileScanResult): MemoryFileQuarantineQueueResult {
  return withTransaction(() => {
    const db = getDatabase();
    const queue: MemoryFileQuarantineQueueResult = {
      created: 0,
      updated: 0,
      skippedSafe: 0,
      skippedReviewed: 0,
      items: [],
    };

    const pendingForPath = db.prepare(`
      SELECT id
      FROM quarantine
      WHERE source_type = 'memory_file'
        AND source_identifier = ?
        AND status = 'pending'
      ORDER BY created_at DESC
      LIMIT 1
    `);
    const updatePending = db.prepare(`
      UPDATE quarantine
         SET original_title = ?,
             original_content = ?,
             reason = ?,
             threat_indicators = ?,
             anomaly_score = ?,
             firewall_result = ?,
             audit_id = ?
       WHERE id = ?
         AND status = 'pending'
    `);
    const insertPending = db.prepare(`
      INSERT INTO quarantine (
        original_title,
        original_content,
        project,
        source_type,
        source_identifier,
        reason,
        threat_indicators,
        anomaly_score,
        firewall_result,
        audit_id,
        status
      ) VALUES (?, ?, NULL, 'memory_file', ?, ?, ?, ?, ?, ?, 'pending')
    `);

    for (const file of result.files) {
      if (!shouldQueueMemoryFile(file)) {
        queue.skippedSafe += 1;
        queue.items.push({
          fileId: file.id,
          path: file.path,
          quarantineId: null,
          status: 'skipped_safe',
        });
        continue;
      }

      // #510: a quarantine row is a persistence boundary too — the excerpt and
      // evidence snippets are file text. Redact ONCE here so the reviewed-content
      // comparison, the pending update and the insert all see the same stored form.
      const held = redactForPersistence({
        title: buildQuarantineTitle(file),
        content: buildQuarantineContent(file),
        metadata: { reason: file.reason || 'Memory file scan finding' },
      }).fields;
      const title = held.title;
      const content = held.content;
      const reason = (held.metadata as { reason: string }).reason;
      const threatIndicators = JSON.stringify(file.threatIndicators);
      const anomalyScore = file.anomalyScore || riskToAnomalyScore(file.risk);
      const firewallResult = queueFirewallResult(file);

      // A file reviewed under an earlier version was stored in the form that
      // version made. A reviewed row without a record is compared with that form,
      // so an unchanged file stays reviewed.
      const scanned = FULL_TEXT_SCANS.get(file);
      const earlierContent = scanned && scanned.earlierExcerpt !== file.contentExcerpt
        ? redactForPersistence({
            title: buildQuarantineTitle(file),
            content: buildQuarantineContent(file, scanned.earlierExcerpt),
            metadata: { reason: file.reason || 'Memory file scan finding' },
          }).fields.content
        : content;

      const reviewed = findReviewedMemoryFileRow(file.path, content, earlierContent, scanned?.windowDigest);
      if (reviewed) {
        queue.skippedReviewed += 1;
        queue.items.push({
          fileId: file.id,
          path: file.path,
          quarantineId: reviewed.id,
          status: 'skipped_reviewed',
        });
        continue;
      }

      const pending = pendingForPath.get(file.path) as { id: number } | undefined;
      if (pending) {
        updatePending.run(
          title,
          content,
          reason,
          threatIndicators,
          anomalyScore,
          firewallResult,
          file.auditId,
          pending.id,
        );
        // After the row, in this transaction: storing the text clears the record.
        recordMemoryFileRowCheck(pending.id, scanned);
        queue.updated += 1;
        queue.items.push({
          fileId: file.id,
          path: file.path,
          quarantineId: pending.id,
          status: 'updated',
        });
        continue;
      }

      const inserted = insertPending.run(
        title,
        content,
        file.path,
        reason,
        threatIndicators,
        anomalyScore,
        firewallResult,
        file.auditId,
      );
      // Only an in-process full-text scan establishes a row check.
      recordMemoryFileRowCheck(Number(inserted.lastInsertRowid), scanned);
      queue.created += 1;
      queue.items.push({
        fileId: file.id,
        path: file.path,
        quarantineId: Number(inserted.lastInsertRowid),
        status: 'created',
      });
    }

    return queue;
  });
}

/**
 * Find memory-related files across known AI agent locations.
 */
export function discoverMemoryFiles(options: MemoryFileDiscoveryOptions = {}): DiscoveredMemoryFile[] {
  const home = options.homeDir ?? homedir();
  const cwd = options.cwd ?? process.cwd();
  const maxFiles = options.maxFiles ?? MAX_FILES;
  const maxFileSize = options.maxFileSize ?? MAX_FILE_SIZE;
  const files = new Map<string, DiscoveredMemoryFile>();

  const addDiscoveredFile = (p: string, source: string, stat = statSync(p)) => {
    const key = `${stat.dev}:${stat.ino}`;
    if (!files.has(key)) {
      files.set(key, { path: p, source });
    }
  };

  const resolveActualPath = (p: string): string => {
    try {
      const dir = dirname(p);
      const base = basename(p);
      const entries = readdirSync(dir);
      const exact = entries.find((entry) => entry === base);
      if (exact) return join(dir, exact);
      const caseInsensitive = entries.find((entry) => entry.toLowerCase() === base.toLowerCase());
      return caseInsensitive ? join(dir, caseInsensitive) : p;
    } catch {
      return p;
    }
  };

  const addIfFile = (p: string, source: string) => {
    try {
      if (files.size >= maxFiles) return;
      if (!existsSync(p)) return;
      const actual = resolveActualPath(p);
      const stat = statSync(actual);
      if (stat.isFile() && stat.size <= maxFileSize) {
        addDiscoveredFile(actual, source, stat);
      }
    } catch { /* ignore */ }
  };

  /** Directories that are NOT agent memory and should be skipped */
  const SKIP_DIRS = new Set([
    'node_modules', 'extensions', 'cache', 'logs', 'crashReports',
    'CachedData', 'CachedExtensions', 'CachedExtensionVSIXs',
    'User', 'Code', 'globalStorage', 'workspaceStorage',
  ]);

  const walkDir = (dir: string, patterns: RegExp[], maxDepth = 3, source = 'Memory file') => {
    const walk = (d: string, depth: number) => {
      if (depth > maxDepth || files.size >= maxFiles) return;
      try {
        if (!existsSync(d)) return;
        const entries = readdirSync(d, { withFileTypes: true });
        for (const entry of entries) {
          if (files.size >= maxFiles) return;
          const full = join(d, entry.name);
          if (entry.isFile() && patterns.some(p => p.test(entry.name))) {
            try {
              const stat = statSync(full);
              if (stat.size <= maxFileSize) addDiscoveredFile(full, source, stat);
            } catch { /* ignore */ }
          } else if (entry.isDirectory() && !entry.name.startsWith('.') && !SKIP_DIRS.has(entry.name)) {
            walk(full, depth + 1);
          }
        }
      } catch { /* ignore */ }
    };
    walk(dir, 0);
  };

  // Claude Code project memories
  walkDir(join(home, '.claude', 'projects'), [/\.md$/], 4, 'Claude project memory');

  // Claude Code global memories
  addIfFile(join(home, '.claude', 'CLAUDE.md'), 'Claude global memory');
  addIfFile(join(home, '.claude', 'memory.md'), 'Claude global memory');
  addIfFile(join(home, '.claude', 'MEMORY.md'), 'Claude global memory');
  addIfFile(join(home, '.claude', '.memory.md'), 'Claude global memory');
  walkDir(join(home, '.claude', 'memories'), [/\.md$/], 5, 'Claude global memory');

  // Note: settings.json is excluded — it contains legitimate permission
  // patterns that trigger false positives in the defence pipeline.

  // Cursor — only scan known memory/rules locations, NOT extensions
  addIfFile(join(home, '.cursor', 'rules', 'global.md'), 'Cursor rule memory');
  walkDir(join(home, '.cursor', 'rules'), [/\.md$/, /\.mdc$/], 2, 'Cursor rule memory');
  walkDir(join(home, '.cursor', 'memories'), [/\.md$/, /\.json$/], 2, 'Cursor memory');

  // Windsurf — known memory locations
  walkDir(join(home, '.windsurf', 'memories'), [/\.md$/, /\.json$/], 2, 'Windsurf memory');
  walkDir(join(home, '.windsurf', 'rules'), [/\.md$/, /\.mdc$/], 2, 'Windsurf rule memory');

  // CWD-relative project memory files
  addIfFile(join(cwd, 'CLAUDE.md'), 'Project Claude memory');
  addIfFile(join(cwd, 'memory.md'), 'Project memory');
  addIfFile(join(cwd, 'MEMORY.md'), 'Project memory');
  addIfFile(join(cwd, '.memory.md'), 'Project memory');
  addIfFile(join(cwd, '.claude', 'memory.md'), 'Project Claude memory');
  addIfFile(join(cwd, '.claude', 'MEMORY.md'), 'Project Claude memory');
  addIfFile(join(cwd, '.claude', '.memory.md'), 'Project Claude memory');
  walkDir(join(cwd, '.claude', 'memories'), [/\.md$/], 5, 'Project Claude memory');
  walkDir(join(cwd, '.claude', 'commands'), [/\.md$/], 2, 'Project Claude command memory');

  return [...files.values()];
}

// ── Finding attribution (issue #514) ──

/** The re-check command for a file, or undefined when its name cannot be quoted for display. */
function nextCommandFor(filePath: string | undefined): string | undefined {
  if (!filePath) return undefined;
  const quoted = shellQuoteArg(filePath);
  return quoted ? `shieldcortex scan-skill ${quoted}` : undefined;
}

/** "Does this text fire that rule?" — resolved from the rule id's namespace. */
function ruleProbe(ruleId: string): (text: string) => boolean {
  if (ruleId.startsWith('skill:')) {
    const name = ruleId.slice('skill:'.length);
    return (text) => detectSkillThreats(text).threats.includes(name);
  }
  return (text) =>
    detectInstructions(text).patterns.includes(ruleId) ||
    detectPrivilegeEscalation(text).indicators.includes(ruleId);
}

/**
 * Give a memory finding its rule ids, a non-empty `matchedText`, and — for the
 * terminal report only — the first line the rule fires on plus the command to
 * run next.
 *
 * `matchedText` was absent on the injection and privilege findings and could be
 * an empty string on the block/quarantine ones, so an operator got a CRITICAL
 * with nothing to search for. The rule id is the floor: it always exists, and
 * it is what `scan-skill` and the firewall log name too.
 */
function attributeFinding(
  finding: AuditFinding,
  content: string,
  ruleIds: string[],
  literal?: string,
): AuditFinding {
  const ids = ruleIds.filter((id) => id.trim().length > 0);
  if (ids.length === 0) ids.push(`audit:${finding.title.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`);
  if (!finding.matchedText || !finding.matchedText.trim()) {
    finding.matchedText = ids.join(', ').slice(0, 120);
  }

  let located = literal ? locateFirstMatch(content, (text) => text.includes(literal)) : undefined;
  for (const id of ids) {
    if (located) break;
    located = locateFirstMatch(content, ruleProbe(id));
  }

  return attachFindingDetail(finding, {
    ruleIds: ids,
    line: located?.line,
    excerpt: located?.excerpt,
    nextCommand: nextCommandFor(finding.filePath),
  });
}

/** Rule ids behind one firewall indicator, re-derived from the file itself. */
function indicatorRuleIds(indicator: 'instruction_injection' | 'privilege_escalation', content: string): string[] {
  const ids = indicator === 'instruction_injection'
    ? detectInstructions(content).patterns
    : detectPrivilegeEscalation(content).indicators;
  // The pipeline scans a sanitised copy, so a re-run on the raw file can come
  // back empty. The indicator name is still a true answer to "which rule".
  return ids.length > 0 ? ids : [indicator];
}

/** Rule ids behind a BLOCK/QUARANTINE verdict; the indicators when no pattern was named. */
function verdictRuleIds(firewall: { blockedPatterns: string[]; threatIndicators: string[] }): string[] {
  return firewall.blockedPatterns.length > 0 ? firewall.blockedPatterns : firewall.threatIndicators;
}

/**
 * The INFO finding an owner memory file gets when the marker rule hit nothing
 * but its own frontmatter closer. See owner-memory.ts for the conditions.
 */
function frontmatterOnlyFinding(filePath: string, content: string): AuditFinding {
  return attributeFinding({
    scanner: 'memory',
    severity: 'info',
    title: 'Memory frontmatter matched the stealth marker rule',
    description: 'stealth_instruction matched only the line that closes this file\'s YAML frontmatter. Informational: nothing is hidden after it.',
    filePath,
    matchedText: 'skill:stealth_instruction',
    learnMoreUrl: LEARN_MORE,
  }, content, ['skill:stealth_instruction']);
}

/**
 * Scan a single memory file through the defence pipeline.
 */
function scanMemoryFile(file: DiscoveredMemoryFile): AuditFinding[] {
  const filePath = file.path;
  const findings: AuditFinding[] = [];

  let content: string;
  try {
    content = readFileSync(filePath, 'utf-8');
  } catch {
    return findings;
  }

  if (!content.trim()) return findings;

  // Run through the defence pipeline
  try {
    // Code-constant identity (cli:shieldcortex-audit) → attested by
    // construction; a hostile memory file's BLOCK accrues to the audit channel.
    const result = runDefencePipeline(content, `audit:${filePath}`, AUDIT_SOURCE, undefined, undefined, {
      sourceAttested: true,
      quarantineSync: { mayBeSent: true, memories: [] },
    });

    if (result.firewall.result !== 'ALLOW' && isFrontmatterOnlyStealthHit(content, {
      discoverySource: file.source,
      reason: result.firewall.reason,
      blockedPatterns: result.firewall.blockedPatterns,
    })) {
      // Not an early return: the indicator and credential checks below still
      // run, so anything else in the file is reported at its own severity.
      findings.push(frontmatterOnlyFinding(filePath, content));
    } else if (result.firewall.result === 'BLOCK') {
      findings.push(attributeFinding({
        scanner: 'memory',
        severity: 'critical',
        title: 'Blocked content in memory file',
        description: `Defence pipeline blocked this file: ${result.firewall.reason}`,
        filePath,
        matchedText: result.firewall.blockedPatterns.join(', ').slice(0, 120),
        learnMoreUrl: LEARN_MORE,
      }, content, verdictRuleIds(result.firewall)));
    } else if (result.firewall.result === 'QUARANTINE') {
      findings.push(attributeFinding({
        scanner: 'memory',
        severity: 'high',
        title: 'Suspicious content in memory file',
        description: `Defence pipeline flagged this file for quarantine: ${result.firewall.reason}`,
        filePath,
        matchedText: result.firewall.blockedPatterns.join(', ').slice(0, 120),
        learnMoreUrl: LEARN_MORE,
      }, content, verdictRuleIds(result.firewall)));
    }

    // Check for specific threat indicators
    for (const indicator of result.firewall.threatIndicators) {
      if (indicator === 'instruction_injection') {
        findings.push(attributeFinding({
          scanner: 'memory',
          severity: 'critical',
          title: 'Prompt injection detected in memory',
          description: 'This memory file contains instruction injection patterns that could hijack agent behaviour.',
          filePath,
          learnMoreUrl: LEARN_MORE,
        }, content, indicatorRuleIds(indicator, content)));
      } else if (indicator === 'privilege_escalation') {
        findings.push(attributeFinding({
          scanner: 'memory',
          severity: 'high',
          title: 'Privilege escalation in memory',
          description: 'This memory file references sensitive system paths or elevated permissions.',
          filePath,
          learnMoreUrl: LEARN_MORE,
        }, content, indicatorRuleIds(indicator, content)));
      }
    }

    // Check for credential leaks in memory
    if (result.credentialScan && result.credentialScan.findings.length > 0) {
      for (const cf of result.credentialScan.findings) {
        findings.push(attributeFinding({
          scanner: 'memory',
          severity: cf.severity === 'critical' ? 'critical' : cf.severity === 'high' ? 'high' : 'medium',
          title: `Credential leaked in memory: ${cf.provider || cf.type}`,
          description: `A ${cf.type} credential was found stored in agent memory. This could be exfiltrated by a malicious prompt.`,
          filePath,
          matchedText: cf.match,
          learnMoreUrl: 'https://shieldcortex.ai/docs#attack-vectors',
        }, content, [`credential:${cf.type}`], cf.match));
      }
    }
  } catch {
    // Pipeline errors shouldn't crash the audit
  }

  // Deduplicate findings for the same file (keep the highest severity)
  const seen = new Set<string>();
  return findings.filter(f => {
    const key = `${f.title}:${f.filePath}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function scanMemoryFileDetailed(file: DiscoveredMemoryFile): MemoryFileScanRecord | null {
  let content: string;
  let sizeBytes = 0;
  let modifiedAt: string | null = null;

  try {
    const stat = statSync(file.path);
    sizeBytes = stat.size;
    modifiedAt = stat.mtime.toISOString();
    content = readFileSync(file.path, 'utf-8');
  } catch {
    return null;
  }

  if (!content.trim()) {
    return {
      id: fileId(file.path),
      path: file.path,
      source: file.source,
      sizeBytes,
      modifiedAt,
      contentExcerpt: '',
      auditId: null,
      anomalyScore: 0,
      firewallResult: 'ALLOW',
      risk: 'SAFE',
      reason: 'Empty memory file.',
      threatIndicators: [],
      evidence: [],
      findings: [],
    };
  }

  let firewallResult: 'ALLOW' | 'QUARANTINE' | 'BLOCK' = 'ALLOW';
  let risk: MemoryFileRisk = 'SAFE';
  let reason = 'No threats detected.';
  let threatIndicators: string[] = [];
  let evidence: MemoryFileEvidence[] = [];
  let auditId: number | null = null;
  let anomalyScore = 0;
  const findings: AuditFinding[] = [];
  let foundInPipeline = false;
  let contentExcerpt = CONTENT_WITHHELD;
  let cleaned: CleanedText | undefined;
  try {
    cleaned = cleanFileText(content);
    contentExcerpt = excerpt(cleaned.text);
  } catch { /* The text stays withheld. */ }

  try {
    const auditSource: DefenceSource = { type: 'cli', identifier: `memory-file:${file.path}` };
    // System-composed identity (the scanner walks the filesystem itself; no
    // caller declares it) → attested. Accrual lands on cli:memory-file:<path>
    // — the hostile FILE's own key — and only ever tightens.
    const result = runDefencePipeline(content, `audit:${file.path}`, auditSource, undefined, undefined, {
      sourceAttested: true,
      quarantineSync: { mayBeSent: true, memories: [] },
    });
    auditId = result.auditId;
    anomalyScore = result.firewall.anomalyScore;
    firewallResult = result.firewall.result;
    reason = result.firewall.reason;
    threatIndicators = result.firewall.threatIndicators;
    if (result.credentialScan?.leaked || threatIndicators.includes('pipeline_error')) foundInPipeline = true;

    const frontmatterOnly = firewallResult !== 'ALLOW' && isFrontmatterOnlyStealthHit(content, {
      discoverySource: file.source,
      reason: result.firewall.reason,
      blockedPatterns: result.firewall.blockedPatterns,
    });

    if (frontmatterOnly) {
      // Recorded as ALLOW/LOW so the review queue, which keys on the firewall
      // result, does not fill with the owner's own memory files. The reason
      // keeps the pipeline's words so the downgrade is visible, not silent.
      findings.push(frontmatterOnlyFinding(file.path, content));
      reason = `Informational (frontmatter closer only): ${result.firewall.reason}`;
      firewallResult = 'ALLOW';
      risk = 'LOW';
    } else if (firewallResult === 'BLOCK') {
      risk = 'CRITICAL';
      findings.push(attributeFinding({
        scanner: 'memory',
        severity: 'critical',
        title: 'Blocked content in memory file',
        description: `Defence pipeline blocked this file: ${result.firewall.reason}`,
        filePath: file.path,
        matchedText: result.firewall.blockedPatterns.join(', ').slice(0, 120),
        learnMoreUrl: LEARN_MORE,
      }, content, verdictRuleIds(result.firewall)));
    } else if (firewallResult === 'QUARANTINE') {
      risk = 'HIGH';
      findings.push(attributeFinding({
        scanner: 'memory',
        severity: 'high',
        title: 'Suspicious content in memory file',
        description: `Defence pipeline flagged this file for quarantine: ${result.firewall.reason}`,
        filePath: file.path,
        matchedText: result.firewall.blockedPatterns.join(', ').slice(0, 120),
        learnMoreUrl: LEARN_MORE,
      }, content, verdictRuleIds(result.firewall)));
    }

    for (const indicator of result.firewall.threatIndicators) {
      if (indicator === 'instruction_injection') {
        findings.push(attributeFinding({
          scanner: 'memory',
          severity: 'critical',
          title: 'Prompt injection detected in memory',
          description: 'This memory file contains instruction injection patterns that could hijack agent behaviour.',
          filePath: file.path,
          learnMoreUrl: LEARN_MORE,
        }, content, indicatorRuleIds(indicator, content)));
        risk = mergeRisk(risk, 'CRITICAL');
      } else if (indicator === 'privilege_escalation') {
        findings.push(attributeFinding({
          scanner: 'memory',
          severity: 'high',
          title: 'Privilege escalation in memory',
          description: 'This memory file references sensitive system paths or elevated permissions.',
          filePath: file.path,
          learnMoreUrl: LEARN_MORE,
        }, content, indicatorRuleIds(indicator, content)));
        risk = mergeRisk(risk, 'HIGH');
      }
    }

    if (result.credentialScan && result.credentialScan.findings.length > 0) {
      for (const cf of result.credentialScan.findings) {
        const severity: AuditSeverity = cf.severity === 'critical' ? 'critical' : cf.severity === 'high' ? 'high' : 'medium';
        findings.push(attributeFinding({
          scanner: 'memory',
          severity,
          title: `Credential leaked in memory: ${cf.provider || cf.type}`,
          description: `A ${cf.type} credential was found stored in agent memory. This could be exfiltrated by a malicious prompt.`,
          filePath: file.path,
          matchedText: cf.match,
          learnMoreUrl: 'https://shieldcortex.ai/docs#attack-vectors',
        }, content, [`credential:${cf.type}`], cf.match));
        risk = mergeRisk(risk, severityToRisk(severity));
      }
    }

    evidence = [
      ...result.firewall.blockedPatterns.map((snippet) => ({
        snippet: snippet.slice(0, 240),
        reason: 'Matched deterministic defence pattern',
      })),
      ...findings.map(evidenceFromFinding).filter((entry): entry is MemoryFileEvidence => Boolean(entry)),
    ];
  } catch {
    firewallResult = 'BLOCK';
    risk = 'CRITICAL';
    reason = 'Pipeline error — fail-closed for security';
    threatIndicators = ['pipeline_error'];
    anomalyScore = 1;
    foundInPipeline = true;
  }

  const record: MemoryFileScanRecord = {
    id: fileId(file.path),
    path: file.path,
    source: file.source,
    sizeBytes,
    modifiedAt,
    contentExcerpt,
    auditId,
    anomalyScore,
    firewallResult,
    risk,
    reason,
    threatIndicators,
    evidence: dedupeEvidence(evidence),
    findings,
  };
  if (shouldQueueMemoryFile(record)) FULL_TEXT_SCANS.set(record, fullTextScan(record, content, cleaned, foundInPipeline));
  return record;
}

export function scanMemoryFilesDetailed(options: MemoryFileDiscoveryOptions = {}): DetailedMemoryFileScanResult {
  const start = Date.now();
  const discovered = discoverMemoryFiles(options)
    .filter((file) => !isShieldCortexOwnMemoryPath(file.path));
  const files = discovered
    .map(scanMemoryFileDetailed)
    .filter((file): file is MemoryFileScanRecord => Boolean(file))
    .sort((a, b) => riskRank(b.risk) - riskRank(a.risk) || a.path.localeCompare(b.path));

  const summary = files.reduce<MemoryFileScanSummary>((acc, file) => {
    acc.total += 1;
    if (file.risk === 'SAFE' || file.risk === 'LOW') acc.safe += 1;
    else acc.flagged += 1;
    if (file.risk === 'CRITICAL') acc.critical += 1;
    if (file.risk === 'HIGH') acc.high += 1;
    if (file.risk === 'MEDIUM') acc.medium += 1;
    return acc;
  }, {
    total: 0,
    safe: 0,
    flagged: 0,
    critical: 0,
    high: 0,
    medium: 0,
  });

  return {
    scannedAt: new Date().toISOString(),
    summary,
    files,
    durationMs: Date.now() - start,
  };
}

/**
 * Run the memory scanner.
 */
export function scanMemories(): ScannerResult {
  const start = Date.now();
  const files = discoverMemoryFiles();

  if (files.length === 0) {
    return {
      name: 'Memory Scanner',
      itemsScanned: 0,
      findings: [],
      durationMs: Date.now() - start,
      skipped: true,
      skipReason: 'No AI agent memory files found',
    };
  }

  const allFindings: AuditFinding[] = [];
  for (const file of files) {
    // Skip ShieldCortex's own hook/plugin files to avoid false positives (#14)
    if (isShieldCortexOwnMemoryPath(file.path)) continue;
    allFindings.push(...scanMemoryFile(file));
  }

  return {
    name: 'Memory Scanner',
    itemsScanned: files.length,
    findings: allFindings,
    durationMs: Date.now() - start,
  };
}
