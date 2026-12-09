/**
 * Memory Scanner
 *
 * Scans AI agent memory files for planted instructions, poisoned
 * memories, and suspicious content. Checks:
 *   - OpenClaw workspace memory (MEMORY.md, USER.md, memory/**) for every
 *     workspace the OpenClaw config resolves, plus the stock workspaces
 *   - Hermes memory (<HERMES_HOME or ~/.hermes>/memories/*.md and
 *     profiles/<name>/memories/*.md)
 *   - ~/.claude/ project memory files (CLAUDE.md, memory/)
 *   - ~/.shieldcortex/ memory database
 *   - Cursor/Windsurf persistent memory locations
 *   - memory files in the current working directory
 */

import { createHash } from 'crypto';
import { readdirSync, readFileSync, statSync } from 'fs';
import { basename, dirname, isAbsolute, join, resolve } from 'path';
import { homedir } from 'os';
import type { AuditFinding, AuditSeverity, ScannerResult } from './types.js';
import { MEMORY_DISCOVERY_GAP_ID } from './types.js';
import { runDefencePipeline, runDefencePipelinePreviewInternal } from '../defence/pipeline.js';
import type { DefencePipelineResult } from '../defence/types.js';
import type { DefenceSource } from '../defence/types.js';
import { getDatabase, withTransaction } from '../database/init.js';
import { detectInstructions } from '../defence/firewall/instruction-detector.js';
import { detectPrivilegeEscalation } from '../defence/firewall/privilege-detector.js';
import { detectSkillThreats } from '../defence/skill-scanner/patterns.js';
import { attachFindingDetail, locateFirstMatch, shellQuoteArg } from './finding-detail.js';
import { isFrontmatterOnlyStealthHit } from './owner-memory.js';
import { HERMES_MEMORY_LABEL, OPENCLAW_WORKSPACE_MEMORY_LABEL } from './memory-source-labels.js';
import {
  NATIVE_EXCERPT_WITHHELD_NOTE,
  isNativeAgentMemorySource,
  projectMemoryFileRecordForBrowser,
  scrubForBrowser,
  type BrowserMemoryFileScanRecord,
} from './memory-file-projection.js';
import { redactForPersistence } from '../defence/sensitivity/pii.js';
import { openClawConfigUsesInclude, type ProbeRead } from '../memory/host-contract.js';
import { openClawEffectiveHome } from '../setup/openclaw-effective-home.js';
import {
  openClawBoundConfigCandidate,
  openClawConfigPathOverride,
  openClawStateRoot,
  openClawWorkspacePaths,
} from '../setup/openclaw-workspaces.js';
import { stripJsonc } from './agent-config-watch.js';
import { expandHermesHomeValue } from '../setup/hermes-home-expand.js';

export { HERMES_MEMORY_LABEL, OPENCLAW_WORKSPACE_MEMORY_LABEL };

const LEARN_MORE = 'https://shieldcortex.ai/docs#attack-vectors';

// ── ShieldCortex Own-Hook Whitelist ──

/**
 * Files ShieldCortex itself installs, which should never produce false audit
 * findings (#14):
 *   - the OpenClaw `cortex-memory` hook: HOOK.md, handler.ts or handler.js
 *     directly inside a folder named exactly `cortex-memory`;
 *   - the OpenClaw plugin, installed as a folder named exactly
 *     `shieldcortex-realtime` directly under `extensions/`, `hooks/` or the
 *     `@drakon-systems/` npm scope.
 * Matched by exact path segments, never as a substring of the path (#1246):
 * a note merely NAMED like ShieldCortex (`memory/shieldcortex-realtime.md`)
 * is scanned like any other.
 */
const OWN_HOOK_DIR = 'cortex-memory';
const OWN_HOOK_FILES: ReadonlySet<string> = new Set(['HOOK.md', 'handler.ts', 'handler.js']);
const OWN_PLUGIN_DIR = 'shieldcortex-realtime';
const OWN_PLUGIN_PARENTS: ReadonlySet<string> = new Set(['extensions', 'hooks', '@drakon-systems']);

export function isShieldCortexOwnMemoryPath(filePath: string): boolean {
  const segments = filePath.replace(/\\/g, '/').split('/').filter(Boolean);
  const last = segments.length - 1;
  if (last >= 1 && segments[last - 1] === OWN_HOOK_DIR && OWN_HOOK_FILES.has(segments[last])) return true;
  for (let i = 1; i < last; i += 1) {
    if (segments[i] === OWN_PLUGIN_DIR && OWN_PLUGIN_PARENTS.has(segments[i - 1])) return true;
  }
  return false;
}

/**
 * Run one memory file through the defence pipeline (#1246).
 *
 * OpenClaw and Hermes memory, newly scanned in this release, runs with the
 * pipeline's preview side effects: every decision layer runs and the verdict
 * is the same as a recorded run on the same database, but nothing is written
 * to the defence audit log or event store and nothing is synced to the cloud
 * (neither the audit metadata nor, on a Team plan, the quarantined file
 * content). Every other source keeps the recorded scan it always had.
 */
function runMemoryFilePipeline(
  file: DiscoveredMemoryFile,
  content: string,
  source: DefenceSource,
): DefencePipelineResult {
  const run = isNativeAgentMemorySource(file.source) ? runDefencePipelinePreviewInternal : runDefencePipeline;
  return run(content, `audit:${file.path}`, source, undefined, undefined, { sourceAttested: true });
}

/**
 * Coverage reason when files in OpenClaw or Hermes memory were skipped as
 * ShieldCortex's own (#1246): a count, never a path.
 */
function ownFilesSkippedReason(count: number): string {
  return `${count} memory file${count === 1 ? ' was' : 's were'} skipped as ShieldCortex's own notes (its OpenClaw hook or plugin files), so ${count === 1 ? 'it was' : 'they were'} not scanned.`;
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
  /** Whether discovery was cut short. Additive; absent on results built elsewhere. */
  discovery?: MemoryFileDiscoveryIncompleteness;
}

export interface MemoryFileDiscoveryIncompleteness {
  /** True when a candidate memory file was skipped because of the file cap. */
  truncated: boolean;
  /** Plain-language reasons some memory could not be enumerated. Never a host path. */
  incomplete: string[];
}

export interface MemoryFileDiscoveryStatus extends MemoryFileDiscoveryIncompleteness {
  files: DiscoveredMemoryFile[];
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

function excerpt(content: string, max = 4000): string {
  return content.length <= max ? content : `${content.slice(0, max)}\n[truncated]`;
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
  return scrubForBrowser(`Memory file: ${basename(file.path)}`);
}

/**
 * The stored row is built from the browser-safe projection (#1246): native
 * agent memory (OpenClaw, Hermes) keeps no excerpt, and every string is
 * scrubbed of recognised credentials. Deterministic, so the reviewed-content
 * dedupe below still matches a re-scan of an unchanged file.
 */
function buildQuarantineContent(file: BrowserMemoryFileScanRecord): string {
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
    file.contentExcerpt === null
      ? `Content excerpt: ${file.contentExcerptNote ?? NATIVE_EXCERPT_WITHHELD_NOTE}`
      : file.contentExcerpt ? `Content excerpt:\n${file.contentExcerpt}` : 'Content excerpt: empty file',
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

    const reviewedSameContent = db.prepare(`
      SELECT id, status
      FROM quarantine
      WHERE source_type = 'memory_file'
        AND source_identifier = ?
        AND original_content = ?
        AND status IN ('approved', 'rejected', 'expired')
      ORDER BY created_at DESC
      LIMIT 1
    `);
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
      const safe = projectMemoryFileRecordForBrowser(file);
      const held = redactForPersistence({
        title: buildQuarantineTitle(file),
        content: buildQuarantineContent(safe),
        metadata: { reason: safe.reason || 'Memory file scan finding' },
      }).fields;
      const title = held.title;
      const content = held.content;
      const reason = (held.metadata as { reason: string }).reason;
      const threatIndicators = JSON.stringify(safe.threatIndicators);
      const anomalyScore = file.anomalyScore || riskToAnomalyScore(file.risk);
      const firewallResult = queueFirewallResult(file);

      const reviewed = reviewedSameContent.get(file.path, content) as { id: number; status: string } | undefined;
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

/** Workspaces the memory audit scans; doctor keeps its own, smaller bound. */
const OPENCLAW_SCAN_WORKSPACE_CAP = 64;

/** openclaw.json read limit for discovery — fixed, not the caller's file budget. */
const OPENCLAW_CONFIG_MAX_BYTES = MAX_FILE_SIZE;

/** OpenClaw memory/** and Hermes candidates collected (x maxFiles, per source): a hard bound on the walk. */
const MEMORY_CANDIDATE_FACTOR = 5;

/**
 * Read openclaw.json for workspace discovery only. Lenient on purpose: real
 * configs are often JSONC (comments, trailing commas), and a config this
 * cannot read still leaves the stock workspaces to scan — the audit fails
 * toward scanning more, and says so (`problem`). Doctor keeps its own strict
 * reader. Full JSON5 (unquoted keys, single quotes) is not supported.
 */
function readOpenClawConfigLenient(target: string): { config: ProbeRead<Record<string, unknown>>; problem?: string } {
  const stockOnly = 'only the stock OpenClaw workspaces were scanned';
  let raw: string;
  try {
    const stat = statSync(target);
    if (!stat.isFile()) {
      return { config: { kind: 'unreadable', detail: 'not a file' }, problem: `The OpenClaw config is not a regular file; ${stockOnly}.` };
    }
    if (stat.size > OPENCLAW_CONFIG_MAX_BYTES) {
      return {
        config: { kind: 'unreadable', detail: 'too large' },
        problem: `The OpenClaw config is larger than the 1 MB read limit and was not read; ${stockOnly}.`,
      };
    }
    raw = readFileSync(target, 'utf-8');
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return { config: { kind: 'absent' } };
    return { config: { kind: 'unreadable', detail: 'unreadable' }, problem: `The OpenClaw config could not be read; ${stockOnly}.` };
  }
  try {
    const parsed = JSON.parse(stripJsonc(raw)) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { config: { kind: 'unreadable', detail: 'not a JSON object' }, problem: `The OpenClaw config is not a JSON object; ${stockOnly}.` };
    }
    return { config: { kind: 'present', value: parsed as Record<string, unknown> } };
  } catch {
    return {
      config: { kind: 'unreadable', detail: 'unparseable' },
      problem: `The OpenClaw config could not be parsed (JSON with comments and trailing commas is read; full JSON5 is not); ${stockOnly}.`,
    };
  }
}

/**
 * OpenClaw workspace directories to scan, resolved with doctor's resolver
 * (src/setup/openclaw-workspaces.ts), plus plain reasons for anything it could
 * not enumerate. Ordinary failures never throw: an unresolvable home, state
 * root, config path or workspace value still yields the stock workspaces.
 *
 * The OpenClaw env overrides (OPENCLAW_STATE_DIR, OPENCLAW_CONFIG_PATH,
 * OPENCLAW_PROFILE) apply even when the caller passes an explicit homeDir;
 * OPENCLAW_HOME is the one replaced by homeDir.
 */
function openClawMemoryWorkspaces(homeOverride: string | undefined): { paths: string[]; incomplete: string[] } {
  const incomplete: string[] = [];
  let ocHome = homeOverride;
  try {
    if (ocHome === undefined) {
      const effective = openClawEffectiveHome();
      if ('home' in effective) {
        ocHome = effective.home;
      } else {
        incomplete.push('The OpenClaw home (OPENCLAW_HOME) could not be resolved; the user home directory was used instead.');
        ocHome = homedir();
      }
    }
    const state = openClawStateRoot(ocHome);
    if (state.root === null) {
      incomplete.push('The OpenClaw state directory (OPENCLAW_STATE_DIR, or a legacy state directory) could not be resolved; ~/.openclaw was scanned instead.');
    }
    const stateRoot = state.root ?? join(ocHome, '.openclaw');

    let config: ProbeRead<Record<string, unknown>>;
    const override = openClawConfigPathOverride(ocHome);
    if (override !== null && !('path' in override)) {
      incomplete.push('The OpenClaw config path override (OPENCLAW_CONFIG_PATH) could not be resolved; only the stock OpenClaw workspaces were scanned.');
      config = { kind: 'unreadable', detail: 'override unresolvable' };
    } else {
      const read = readOpenClawConfigLenient(override !== null ? override.path : join(stateRoot, 'openclaw.json'));
      config = read.config;
      if (read.problem) incomplete.push(read.problem);
      if (override !== null && config.kind === 'absent') {
        // The operator chose this file; it not being there is not the same as
        // an absent default. Say so, without the path.
        incomplete.push('The configured OpenClaw config file (OPENCLAW_CONFIG_PATH or CLAWDBOT_CONFIG_PATH) was not found; only the stock OpenClaw workspaces were scanned.');
      }
      if (override === null && config.kind === 'absent') {
        // Doctor's legacy candidate list: OpenClaw may be bound to a legacy
        // config this audit does not read. Report it; do not read it.
        const stateOverride = Boolean(process.env.OPENCLAW_STATE_DIR?.trim() || process.env.CLAWDBOT_STATE_DIR?.trim());
        if (openClawBoundConfigCandidate(ocHome, stateRoot, stateOverride).kind === 'ungraded') {
          incomplete.push('OpenClaw is using a legacy config file (clawdbot.json, moldbot.json or moltbot.json, or one in a legacy state directory). The memory audit reports it but does not read it, so only the stock OpenClaw workspaces were scanned.');
        }
      }
    }

    // One uncapped pass: tells an over-cap list apart from other
    // incompleteness, and the scan takes the first 64 of it.
    const full = openClawWorkspacePaths(ocHome, stateRoot, config, Number.MAX_SAFE_INTEGER);
    if (config.kind === 'present' && openClawConfigUsesInclude(config.value)) {
      incomplete.push('The OpenClaw config uses $include. Included files are not loaded by the memory audit, so workspaces named only there were not scanned.');
    } else if (config.kind === 'present' && !full.complete) {
      incomplete.push('A configured OpenClaw workspace path could not be resolved (a relative or ~user path), so it was not scanned.');
    }
    if (full.paths.length > OPENCLAW_SCAN_WORKSPACE_CAP) {
      incomplete.push(`More than ${OPENCLAW_SCAN_WORKSPACE_CAP} OpenClaw workspaces are configured; only the first ${OPENCLAW_SCAN_WORKSPACE_CAP} were scanned.`);
    }
    return { paths: full.paths.slice(0, OPENCLAW_SCAN_WORKSPACE_CAP), incomplete };
  } catch {
    incomplete.push('OpenClaw workspace resolution failed; only the stock OpenClaw workspace was scanned.');
    if (ocHome === undefined) {
      try { ocHome = homedir(); } catch { return { paths: [], incomplete }; }
    }
    return { paths: [join(ocHome, '.openclaw', 'workspace')], incomplete };
  }
}

/**
 * Hermes homes to scan — more, not fewer: `$HERMES_HOME` expanded the way
 * Hermes expands it (`expanduser(expandvars(...))`, shared with the Hermes
 * plugin probe in setup/hermes-home-expand.ts), the root above it when it
 * names a profile (`<root>/profiles/<name>`), and `<home>/.hermes`. Overlap
 * is harmless (inode dedup). A HERMES_HOME that is still not absolute after
 * expansion is not guessed at: it is reported in `incomplete`. HERMES_HOME
 * applies even when the caller passes an explicit homeDir; `$HOME` and `~`
 * in it expand to that homeDir.
 */
function hermesHomes(home: string | undefined, incomplete: string[]): string[] {
  const homes: string[] = [];
  const push = (p: string) => {
    if (!homes.includes(p)) homes.push(p);
  };
  const fromEnv = process.env.HERMES_HOME?.trim();
  if (fromEnv) {
    const expanded = home !== undefined ? expandHermesHomeValue(fromEnv, home) : fromEnv;
    if (isAbsolute(expanded)) {
      const hh = resolve(expanded);
      push(hh);
      if (basename(dirname(hh)) === 'profiles') push(dirname(dirname(hh)));
    } else {
      incomplete.push('HERMES_HOME is not an absolute path after expanding ~ and $VARIABLES, so the Hermes home it names was not scanned (~/.hermes was).');
    }
  }
  if (home !== undefined) push(join(home, '.hermes'));
  return homes;
}

interface MemoryCandidate {
  path: string;
  source: string;
  key: string;
  mtimeMs: number;
}

/**
 * Find memory-related files across known AI agent locations, and say whether
 * the list is complete.
 *
 * Budget (maxFiles, default 200):
 *  - Phase A: OpenClaw workspace top-level files (MEMORY.md, memory.md,
 *    USER.md), Hermes memory files, then OpenClaw memory/** files, newest
 *    first among the files collected — at most floor(maxFiles / 2) files.
 *  - Phase B: every other source in its original order (Claude project and
 *    global memory, Cursor, Windsurf, the working directory), up to maxFiles.
 *  - Phase C: if room remains, the rest of phase A's candidates.
 * `truncated` is set when a candidate was skipped because of a cap.
 *
 * Walks are bounded by depth, by maxFiles, and (OpenClaw memory/**, Hermes)
 * by a candidate cap of 5 x maxFiles each; the directory entries a walk looks
 * at are not separately bounded. The walker skips dot-directories, a short
 * list of cache/log/editor directory names, and symlinked entries INSIDE a
 * walked folder (a symlinked workspace root or memory/ folder is followed and
 * its target read; a symlinked file inside memory/ is not scanned). Files over
 * the size limit and folders below the depth limit are skipped without a
 * report. For the OpenClaw and Hermes roots, a folder or file that exists but
 * cannot be read is reported in `incomplete`; elsewhere unreadable entries are
 * skipped as before. Ordinary filesystem failures never throw.
 */
export function discoverMemoryFilesWithStatus(options: MemoryFileDiscoveryOptions = {}): MemoryFileDiscoveryStatus {
  const maxFiles = options.maxFiles ?? MAX_FILES;
  const maxFileSize = options.maxFileSize ?? MAX_FILE_SIZE;
  const files = new Map<string, DiscoveredMemoryFile>();
  const incomplete: string[] = [];
  let truncated = false;
  let limit = maxFiles;

  let home: string | undefined;
  let cwd: string | undefined;
  try {
    home = options.homeDir ?? homedir();
  } catch {
    incomplete.push('The home directory could not be determined, so home memory locations were not scanned.');
  }
  try {
    cwd = options.cwd ?? process.cwd();
  } catch {
    incomplete.push('The working directory could not be determined, so project memory files were not scanned.');
  }

  const keyOf = (stat: { dev: number; ino: number }) => `${stat.dev}:${stat.ino}`;

  /** Add one file; at the cap, a new (non-duplicate) file marks the list truncated. */
  const addDiscoveredFile = (p: string, source: string, stat: { dev: number; ino: number }) => {
    const key = keyOf(stat);
    if (files.has(key)) return;
    if (files.size >= limit) {
      truncated = true;
      return;
    }
    files.set(key, { path: p, source });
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

  /**
   * A named file (case-insensitive name match), as a candidate; null when
   * absent, unreadable or too large. `onError` sees every failure, absence
   * included (see `reportUnreadable`).
   */
  const fileCandidate = (p: string, source: string, onError?: (err: unknown) => void): MemoryCandidate | null => {
    try {
      const actual = resolveActualPath(p);
      const stat = statSync(actual);
      if (!stat.isFile() || stat.size > maxFileSize) return null;
      return { path: actual, source, key: keyOf(stat), mtimeMs: stat.mtimeMs };
    } catch (err) {
      onError?.(err);
      return null;
    }
  };

  /**
   * For the roots this audit newly covers (OpenClaw workspaces and their
   * memory/ folders, Hermes homes, memories/ and profiles/): a path that is
   * not there (ENOENT, ENOTDIR) is simply absent; anything else — permission
   * denied, a symlink loop, an I/O error — means memory may exist that was not
   * read, and the scan says so instead of reporting a clean result.
   */
  const reportUnreadable = (err: unknown) => {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return;
    incomplete.push('A memory folder could not be read (permission denied or another filesystem error), so memory files in it were not scanned.');
  };

  const addIfFile = (p: string, source: string) => {
    const c = fileCandidate(p, source);
    if (c) addDiscoveredFile(c.path, c.source, statSync(c.path));
  };

  /** Directories that are NOT agent memory and should be skipped */
  const SKIP_DIRS = new Set([
    'node_modules', 'extensions', 'cache', 'logs', 'crashReports',
    'CachedData', 'CachedExtensions', 'CachedExtensionVSIXs',
    'User', 'Code', 'globalStorage', 'workspaceStorage',
  ]);

  /**
   * Bounded walk. `visit` returns false to stop. Symlinked entries inside the
   * walked folder are neither files nor directories to Dirent, so they are
   * skipped; the starting folder itself may be a symlink.
   */
  const walk = (
    dir: string,
    patterns: RegExp[],
    maxDepth: number,
    visit: (full: string) => boolean,
    atCap: () => boolean,
    onError?: (err: unknown) => void,
  ) => {
    const step = (d: string, depth: number): boolean => {
      if (depth > maxDepth) return true;
      let entries;
      try {
        entries = readdirSync(d, { withFileTypes: true });
      } catch (err) {
        onError?.(err);
        return true;
      }
      for (const entry of entries) {
        const isMatch = entry.isFile() && patterns.some((p) => p.test(entry.name));
        const isDir = entry.isDirectory() && !entry.name.startsWith('.') && !SKIP_DIRS.has(entry.name) && depth < maxDepth;
        if (!isMatch && !isDir) continue;
        if (atCap()) {
          // Something more was there to look at; the cap stopped it.
          truncated = true;
          return false;
        }
        const full = join(d, entry.name);
        if (isMatch) {
          if (!visit(full)) return false;
        } else if (!step(full, depth + 1)) {
          return false;
        }
      }
      return true;
    };
    step(dir, 0);
  };

  const walkDir = (dir: string, patterns: RegExp[], maxDepth = 3, source = 'Memory file') => {
    walk(dir, patterns, maxDepth, (full) => {
      try {
        const stat = statSync(full);
        if (stat.size <= maxFileSize) addDiscoveredFile(full, source, stat);
      } catch { /* ignore */ }
      return true;
    }, () => files.size >= limit);
  };

  /** Collect candidates from a NEW root (see reportUnreadable), up to `cap`. */
  const collectWalk = (dir: string, patterns: RegExp[], maxDepth: number, source: string, out: MemoryCandidate[], cap: number) => {
    walk(dir, patterns, maxDepth, (full) => {
      try {
        const stat = statSync(full);
        if (stat.size <= maxFileSize) out.push({ path: full, source, key: keyOf(stat), mtimeMs: stat.mtimeMs });
      } catch (err) {
        reportUnreadable(err);
      }
      return true;
    }, () => out.length >= cap, reportUnreadable);
  };

  try {
    // ── Phase A candidates: OpenClaw workspaces and Hermes ──
    const queue: MemoryCandidate[] = [];
    const openClaw = openClawMemoryWorkspaces(options.homeDir);
    incomplete.push(...openClaw.incomplete);
    const openClawLabel = (ws: string) => `${OPENCLAW_WORKSPACE_MEMORY_LABEL} (${basename(ws)})`;
    for (const ws of openClaw.paths) {
      for (const name of ['MEMORY.md', 'memory.md', 'USER.md']) {
        const c = fileCandidate(join(ws, name), openClawLabel(ws), reportUnreadable);
        if (c) queue.push(c);
      }
    }

    // Hermes: <hh>/MEMORY.md, <hh>/USER.md, <hh>/memories/*.md and
    // <hh>/profiles/<name>/memories/*.md. Only .md — the store keeps .lock
    // siblings next to them. Bounded like the OpenClaw notes: at most
    // MEMORY_CANDIDATE_FACTOR x maxFiles candidates, then `truncated`.
    const candidateCap = Math.max(1, MEMORY_CANDIDATE_FACTOR * maxFiles);
    const hermes: MemoryCandidate[] = [];
    const hermesFull = () => {
      if (hermes.length < candidateCap) return false;
      truncated = true;
      return true;
    };
    hermesLoop: for (const hh of hermesHomes(home, incomplete)) {
      for (const name of ['MEMORY.md', 'USER.md']) {
        const c = fileCandidate(join(hh, name), HERMES_MEMORY_LABEL, reportUnreadable);
        if (!c) continue;
        if (hermesFull()) break hermesLoop;
        hermes.push(c);
      }
      collectWalk(join(hh, 'memories'), [/\.md$/], 0, HERMES_MEMORY_LABEL, hermes, candidateCap);
      let profiles;
      try {
        profiles = readdirSync(join(hh, 'profiles'), { withFileTypes: true });
      } catch (err) {
        reportUnreadable(err);
        continue;
      }
      for (const entry of profiles) {
        if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
        if (hermesFull()) break hermesLoop;
        collectWalk(join(hh, 'profiles', entry.name, 'memories'), [/\.md$/], 0, HERMES_MEMORY_LABEL, hermes, candidateCap);
      }
    }
    queue.push(...hermes);

    // OpenClaw memory/** (daily notes): collect under a hard candidate cap,
    // then newest first AMONG THE FILES COLLECTED, so a long history cannot
    // crowd out recent notes. Past the cap the walk stops (in directory
    // order) and `truncated` is set.
    const daily: MemoryCandidate[] = [];
    for (const ws of openClaw.paths) {
      collectWalk(join(ws, 'memory'), [/\.md$/], 4, openClawLabel(ws), daily, candidateCap);
    }
    daily.sort((a, b) => b.mtimeMs - a.mtimeMs || a.path.localeCompare(b.path));
    queue.push(...daily);

    let next = 0;
    const drain = (cap: number) => {
      while (next < queue.length && files.size < cap) {
        const c = queue[next];
        next += 1;
        if (!files.has(c.key)) files.set(c.key, { path: c.path, source: c.source });
      }
    };
    drain(Math.floor(maxFiles / 2));

    // ── Phase B: every pre-existing source, in its original order ──
    limit = maxFiles;
    if (home !== undefined) {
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
    }

    if (cwd !== undefined) {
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
    }

    // ── Phase C: the rest of phase A's candidates, newest first ──
    drain(maxFiles);
    for (; next < queue.length; next += 1) {
      if (!files.has(queue[next].key)) {
        truncated = true;
        break;
      }
    }
  } catch {
    incomplete.push('Memory discovery stopped on an unexpected error; the files found up to that point were scanned.');
  }

  return { files: [...files.values()], truncated, incomplete: [...new Set(incomplete)] };
}

/**
 * Find memory-related files across known AI agent locations. See
 * discoverMemoryFilesWithStatus for the budget and what is skipped.
 */
export function discoverMemoryFiles(options: MemoryFileDiscoveryOptions = {}): DiscoveredMemoryFile[] {
  return discoverMemoryFilesWithStatus(options).files;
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
 * The coverage reason both scan entry points add when a discovered memory
 * file could not be read. Plain text, no path.
 */
export const MEMORY_FILE_UNREADABLE_REASON =
  'A memory file could not be read (permission denied or another filesystem error), so it was not scanned.';

/**
 * Read a discovered memory file. A file that is gone by now (ENOENT,
 * ENOTDIR) is `missing` and silent, like an absent root; any other failure
 * (EACCES, EPERM, EISDIR, an I/O error) is `unreadable`: memory exists that
 * was not scanned, and the coverage result says so.
 */
function readMemoryFile(path: string): { content: string } | { failure: 'missing' | 'unreadable' } {
  try {
    return { content: readFileSync(path, 'utf-8') };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    return { failure: code === 'ENOENT' || code === 'ENOTDIR' ? 'missing' : 'unreadable' };
  }
}

/** One file's audit result: its findings, and whether it was actually read. */
interface MemoryFileScanOutcome {
  findings: AuditFinding[];
  read: 'ok' | 'missing' | 'unreadable';
}

/**
 * Scan a single memory file through the defence pipeline.
 */
function scanMemoryFile(file: DiscoveredMemoryFile): MemoryFileScanOutcome {
  const filePath = file.path;
  const findings: AuditFinding[] = [];

  const read = readMemoryFile(filePath);
  if ('failure' in read) return { findings, read: read.failure };
  const content = read.content;

  if (!content.trim()) return { findings, read: 'ok' };

  // Run through the defence pipeline
  try {
    // Code-constant identity (cli:shieldcortex-audit) → attested by
    // construction; a hostile memory file's BLOCK accrues to the audit channel.
    const result = runMemoryFilePipeline(file, content, AUDIT_SOURCE);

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
  return {
    read: 'ok',
    findings: findings.filter(f => {
      const key = `${f.title}:${f.filePath}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    }),
  };
}

function scanMemoryFileDetailed(file: DiscoveredMemoryFile): MemoryFileScanRecord | 'missing' | 'unreadable' {
  let sizeBytes = 0;
  let modifiedAt: string | null = null;

  try {
    const stat = statSync(file.path);
    sizeBytes = stat.size;
    modifiedAt = stat.mtime.toISOString();
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    return code === 'ENOENT' || code === 'ENOTDIR' ? 'missing' : 'unreadable';
  }
  const read = readMemoryFile(file.path);
  if ('failure' in read) return read.failure;
  const content = read.content;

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

  try {
    const auditSource: DefenceSource = { type: 'cli', identifier: `memory-file:${file.path}` };
    // System-composed identity (the scanner walks the filesystem itself; no
    // caller declares it) → attested. Accrual lands on cli:memory-file:<path>
    // — the hostile FILE's own key — and only ever tightens.
    const result = runMemoryFilePipeline(file, content, auditSource);
    // A preview run (native memory) logs no audit row and reports -1.
    auditId = result.auditId > 0 ? result.auditId : null;
    anomalyScore = result.firewall.anomalyScore;
    firewallResult = result.firewall.result;
    reason = result.firewall.reason;
    threatIndicators = result.firewall.threatIndicators;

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
  }

  return {
    id: fileId(file.path),
    path: file.path,
    source: file.source,
    sizeBytes,
    modifiedAt,
    contentExcerpt: excerpt(content),
    auditId,
    anomalyScore,
    firewallResult,
    risk,
    reason,
    threatIndicators,
    evidence: dedupeEvidence(evidence),
    findings,
  };
}

export function scanMemoryFilesDetailed(options: MemoryFileDiscoveryOptions = {}): DetailedMemoryFileScanResult {
  const start = Date.now();
  const discovery = discoverMemoryFilesWithStatus(options);
  const discovered = discovery.files
    .filter((file) => !isShieldCortexOwnMemoryPath(file.path));
  const ownNativeSkipped = discovery.files
    .filter((file) => isShieldCortexOwnMemoryPath(file.path) && isNativeAgentMemorySource(file.source)).length;
  let unreadable = false;
  const files = discovered
    .map(scanMemoryFileDetailed)
    .filter((file): file is MemoryFileScanRecord => {
      if (file === 'unreadable') unreadable = true;
      return typeof file === 'object';
    })
    .sort((a, b) => riskRank(b.risk) - riskRank(a.risk) || a.path.localeCompare(b.path));
  const incomplete = [
    ...discovery.incomplete,
    ...(unreadable ? [MEMORY_FILE_UNREADABLE_REASON] : []),
    ...(ownNativeSkipped > 0 ? [ownFilesSkippedReason(ownNativeSkipped)] : []),
  ];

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
    discovery: { truncated: discovery.truncated, incomplete },
  };
}

/**
 * The one INFO finding the CLI audit adds when discovery was cut short. Plain
 * reasons only: no file path, so no command or NEXT line is generated for it.
 */
function discoveryIncompleteFinding(status: MemoryFileDiscoveryIncompleteness, maxFiles: number): AuditFinding {
  const reasons = [...status.incomplete];
  if (status.truncated) {
    reasons.push(`More memory files were found than the ${maxFiles}-file limit, or than the audit collects from one source; the rest were not scanned (OpenClaw daily notes are taken newest first among the notes collected).`);
  }
  return {
    scanner: 'memory',
    severity: 'info',
    title: 'Memory scan did not cover every memory file',
    description: `Some agent memory was not scanned. ${reasons.join(' ')}`,
    matchedText: MEMORY_DISCOVERY_GAP_ID,
    learnMoreUrl: LEARN_MORE,
  };
}

/**
 * Run the memory scanner. `options` is for tests (the audit passes none):
 * the same discovery options as discoverMemoryFilesWithStatus.
 */
export function scanMemories(options: MemoryFileDiscoveryOptions = {}): ScannerResult {
  const start = Date.now();
  const status = discoverMemoryFilesWithStatus(options);
  const files = status.files;

  if (files.length === 0 && !status.truncated && status.incomplete.length === 0) {
    return {
      name: 'Memory Scanner',
      itemsScanned: 0,
      findings: [],
      durationMs: Date.now() - start,
      skipped: true,
      skipReason: 'No AI agent memory files found',
    };
  }

  // Count files actually read, not candidates: an unreadable file is a
  // coverage gap, never a clean scan.
  const fileFindings: AuditFinding[] = [];
  let scanned = 0;
  let unreadable = false;
  let ownNativeSkipped = 0;
  for (const file of files) {
    // Skip ShieldCortex's own hook/plugin files to avoid false positives (#14).
    // In OpenClaw or Hermes memory that skip is reported (#1246).
    if (isShieldCortexOwnMemoryPath(file.path)) {
      if (isNativeAgentMemorySource(file.source)) ownNativeSkipped += 1;
      continue;
    }
    const outcome = scanMemoryFile(file);
    if (outcome.read === 'ok') scanned += 1;
    else if (outcome.read === 'unreadable') unreadable = true;
    fileFindings.push(...outcome.findings);
  }

  const incomplete = [
    ...status.incomplete,
    ...(unreadable ? [MEMORY_FILE_UNREADABLE_REASON] : []),
    ...(ownNativeSkipped > 0 ? [ownFilesSkippedReason(ownNativeSkipped)] : []),
  ];
  const gap = status.truncated || incomplete.length > 0
    ? [discoveryIncompleteFinding({ truncated: status.truncated, incomplete }, options.maxFiles ?? MAX_FILES)]
    : [];

  return {
    name: 'Memory Scanner',
    itemsScanned: scanned,
    findings: [...gap, ...fileFindings],
    durationMs: Date.now() - start,
  };
}
