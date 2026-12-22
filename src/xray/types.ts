/**
 * X-Ray Types
 *
 * Core type definitions for the ShieldCortex X-Ray scanner —
 * package, file, and directory risk inspection.
 */

// ── Categories ──────────────────────────────────────────────

export type XRayCategory =
  | 'prompt-injection'
  | 'eval-exec'
  | 'shell-execution'
  | 'network-beacon'
  | 'obfuscation'
  | 'steganography'
  | 'unicode-trick'
  | 'metadata-exploit'
  | 'persistence-hook'
  | 'covert-channel'
  | 'dependency-risk'
  | 'ai-directive'
  | 'incomplete-scan';

// ── Target ──────────────────────────────────────────────────

export interface XRayTarget {
  type: 'npm' | 'dir' | 'file';
  path: string;
}

// ── Finding ─────────────────────────────────────────────────

export interface XRayFinding {
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: XRayCategory;
  title: string;
  description: string;
  file?: string;
  line?: number;
  evidence?: string;
}

// ── Coverage ────────────────────────────────────────────────

/** Why something under the target was not scanned, or could not be judged by its text ('not-text'). */
export type XRaySkipReason =
  | 'skipped-by-name'
  | 'file-limit'
  | 'depth-limit'
  | 'too-large'
  | 'unreadable'
  | 'not-text'
  | 'symlink-outside'
  | 'excluded-path';

export interface XRayCoverage {
  /** True when nothing under the target was left out. */
  complete: boolean;
  /** Everything left out; a folder counts once, whatever it holds. */
  skippedCount: number;
  /** How many of those are folders. */
  skippedFolders: number;
  /** How many of them were scanned as text but could not be judged ('not-text'). Absent when none. */
  notTextCount?: number;
  /**
   * Code, JSON and image files with a read error, by error code, or whose
   * check failed. `xray --ci` fails for them. Absent when none.
   */
  readErrors?: Record<string, number>;
  /** The first entries only; paths are relative to the target and safe to print. */
  skipped: Array<{ path: string; reason: XRaySkipReason }>;
}

// ── Result ──────────────────────────────────────────────────

export interface XRayResult {
  target: string;
  trustScore: number;
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'SAFE';
  findings: XRayFinding[];
  filesScanned: number;
  scannedAt: Date;
  deepScan: boolean;
  /** What was not scanned. Absent when there was no file scan to describe. */
  coverage?: XRayCoverage;
}

// ── Actionable Findings ──────────────────────────────────────

export type FindingStatus = 'new' | 'reviewed' | 'ignored' | 'resolved' | 'quarantined';

export interface ActionableXRayFinding extends XRayFinding {
  /** Unique ID for this finding instance */
  id: string;
  /** Which scan/watch session produced this finding */
  sourceId: string;
  /** Source type: manual scan or watch detection */
  sourceKind: 'scan' | 'watch';
  /** Full path to the target that was scanned */
  target: string;
  /** Current lifecycle status */
  status: FindingStatus;
  /** When the finding was first detected */
  detectedAt: string;
  /** When status was last changed */
  updatedAt: string;
  /** Optional note from user when resolving/ignoring */
  resolutionNote?: string;
}
