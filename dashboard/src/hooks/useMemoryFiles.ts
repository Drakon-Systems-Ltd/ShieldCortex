'use client';

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { gatedFetch, readApiError } from '@/lib/auth';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001';

export type MemoryFileRisk = 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type MemoryFileFirewallResult = 'ALLOW' | 'QUARANTINE' | 'BLOCK';

export interface MemoryFileEvidence {
  snippet: string;
  reason: string;
}

export interface MemoryFileAuditFinding {
  scanner: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  title: string;
  description: string;
  filePath?: string;
  matchedText?: string;
  learnMoreUrl?: string;
}

export interface MemoryFileScanRecord {
  id: string;
  path: string;
  source: string;
  sizeBytes: number;
  modifiedAt: string | null;
  /**
   * Null when the server withheld it: native agent memory (OpenClaw, Hermes)
   * never sends an excerpt to the browser (#1246). See contentExcerptNote.
   */
  contentExcerpt: string | null;
  /** Present only when contentExcerpt is withheld. */
  contentExcerptNote?: string;
  auditId: number | null;
  anomalyScore: number;
  firewallResult: MemoryFileFirewallResult;
  risk: MemoryFileRisk;
  reason: string;
  threatIndicators: string[];
  evidence: MemoryFileEvidence[];
  findings: MemoryFileAuditFinding[];
}

/** Shown when an excerpt was withheld and the server sent no note of its own. */
export const EXCERPT_WITHHELD_NOTE =
  'Excerpt withheld for native agent memory; run `shieldcortex audit` locally to see it.';

export interface MemoryFileScanSummary {
  total: number;
  safe: number;
  flagged: number;
  critical: number;
  high: number;
  medium: number;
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

/**
 * Whether the scan covered every memory location (#1246). Plain reasons, no
 * host paths. Absent from older servers.
 */
export interface MemoryFileDiscoveryStatus {
  /** A limit was reached and some memory files were not scanned. */
  truncated: boolean;
  /** Why some memory could not be scanned (unreadable config, folder or file, ...). */
  incomplete: string[];
}

export interface MemoryFileScanResponse {
  success: boolean;
  scannedAt: string;
  summary: MemoryFileScanSummary;
  quarantine: MemoryFileQuarantineQueueResult;
  files: MemoryFileScanRecord[];
  discovery?: MemoryFileDiscoveryStatus;
}

/** True when the scan did not cover every memory file, whatever it flagged. */
export function isIncompleteMemoryFileScan(result: Pick<MemoryFileScanResponse, 'discovery'>): boolean {
  return Boolean(result.discovery && (result.discovery.truncated || result.discovery.incomplete.length > 0));
}

/** The reasons to show for an incomplete scan, the limit first. */
export function memoryFileCoverageReasons(discovery: MemoryFileDiscoveryStatus | undefined): string[] {
  if (!discovery) return [];
  return [
    ...(discovery.truncated ? ['More memory files were found than the scan collects; the rest were not scanned.'] : []),
    ...discovery.incomplete,
  ];
}

async function scanMemoryFiles(): Promise<MemoryFileScanResponse> {
  const response = await gatedFetch(`${API_BASE}/api/v1/memory-files/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  if (!response.ok) throw new Error(await readApiError(response, 'Failed to scan memory files'));
  return response.json();
}

export function useMemoryFileScan() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: scanMemoryFiles,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['quarantine'] });
      queryClient.invalidateQueries({ queryKey: ['audit-stats'] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}
