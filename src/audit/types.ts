/**
 * Audit Types
 *
 * Shared types for the `shieldcortex audit` command — a comprehensive
 * security scanner for AI agent environments.
 */

// ── Severity ──

export type AuditSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

// ── Finding ──

export interface AuditFinding {
  /** Scanner that produced this finding */
  scanner: string;
  /** Severity of the finding */
  severity: AuditSeverity;
  /** Short human-readable title */
  title: string;
  /** Detailed description of the finding */
  description: string;
  /** File path where the finding was located (if applicable) */
  filePath?: string;
  /** Matched text snippet (truncated) */
  matchedText?: string;
  /** URL to learn more about this finding category */
  learnMoreUrl?: string;
  /** Structured location for tool-description findings (never parse `title`). */
  toolName?: string;
  /** Structured field name, e.g. "description" or "inputSchema.<prop>.description". */
  field?: string;
  /** Detector indicators, e.g. "instruction:...", "skill:...", "encoding:...". */
  indicators?: string[];
  /**
   * Why a memory file whose only signal was the stealth marker rule was NOT
   * downgraded to the visible-divider INFO grade: a reason id such as
   * `hides:html-comment`, `secret:handling` or `indicator:external_url`.
   * An id only, never an excerpt or a path (#1246).
   */
  downgradeRefused?: string;
}

/**
 * `matchedText` of the one path-free INFO finding the memory scanner adds when
 * discovery did not cover every memory location (cap reached, a config or
 * folder unreadable). The human report formatters show it even though they
 * hide other INFO findings: an incomplete scan must not read as a clean one.
 */
export const MEMORY_DISCOVERY_GAP_ID = 'audit:memory_discovery_incomplete';

/** True for that coverage finding (and only it): the id and no file path. */
export function isMemoryDiscoveryGapFinding(finding: AuditFinding): boolean {
  return finding.matchedText === MEMORY_DISCOVERY_GAP_ID && !finding.filePath;
}

// ── Scanner Result ──

export interface ScannerResult {
  /** Scanner name for display */
  name: string;
  /** Number of items scanned */
  itemsScanned: number;
  /** Findings from this scanner */
  findings: AuditFinding[];
  /** Duration in milliseconds */
  durationMs: number;
  /** Whether the scanner was skipped (e.g., no files found) */
  skipped?: boolean;
  /** Reason for skipping */
  skipReason?: string;
}

// ── Full Audit Report ──

export type AuditGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface AuditReport {
  /** Security grade (A-F) */
  grade: AuditGrade;
  /** Total number of findings */
  totalFindings: number;
  /** Findings by severity */
  bySeverity: Record<AuditSeverity, number>;
  /** Results from each scanner */
  scanners: ScannerResult[];
  /** All findings sorted by severity */
  findings: AuditFinding[];
  /** Duration of the full audit in milliseconds */
  durationMs: number;
  /** Timestamp of the audit */
  timestamp: string;
  /** ShieldCortex version */
  version: string;
}

/**
 * Calculate grade from findings.
 *
 * A = no findings above info
 * B = only low/info findings
 * C = medium findings present
 * D = high findings present
 * F = critical findings present
 */
export function calculateGrade(bySeverity: Record<AuditSeverity, number>): AuditGrade {
  if (bySeverity.critical > 0) return 'F';
  if (bySeverity.high > 0) return 'D';
  if (bySeverity.medium > 0) return 'C';
  if (bySeverity.low > 0) return 'B';
  return 'A';
}
