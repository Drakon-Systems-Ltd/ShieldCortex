/**
 * X-Ray scan coverage
 *
 * Records what a scan left out, turns that into the finding and the report
 * line, and builds the result every scan path returns.
 */

import path from 'path';

import type { XRayCoverage, XRayFinding, XRayResult, XRaySkipReason } from './types.js';
import { calculateTrustScore } from './trust-score.js';
import { sanitiseDisplayField, truncateMiddle } from '../cli/term-ui.js';

/** Entries kept in the result; the count is always complete. */
const MAX_LISTED = 50;
/** Paths named in the finding and in the report line. */
const MAX_NAMED = 5;
const MAX_PATH_CHARS = 200;

const plural = (n: number, one: string): string => `${n} ${one}${n === 1 ? '' : 's'}`;

function nameList(paths: string[], total: number): string {
  const named = paths.slice(0, MAX_NAMED);
  const rest = total - named.length;
  return named.join(', ') + (rest > 0 ? ` and ${rest} more` : '');
}

interface Tally {
  count: number;
  folders: number;
  listed: XRayCoverage['skipped'];
  reasons: Map<XRaySkipReason, number>;
}

const newTally = (): Tally => ({ count: 0, folders: 0, listed: [], reasons: new Map() });

export class CoverageRecorder {
  /** Left out inside a skill or plugin folder. */
  private readonly skill = newTally();
  /** Left out anywhere else. */
  private readonly other = newTally();
  /** Manifest of the first skill or plugin with something left out. */
  private manifest: string | undefined;
  private readonly readErrors = new Map<string, number>();

  /**
   * @param base  Folder the listed paths are relative to.
   * @param options.relativeManifest  Show the manifest relative to it as well.
   */
  constructor(
    private readonly base: string,
    private readonly options: { relativeManifest?: boolean } = {},
  ) {}

  /** @param manifest  Set when the item is inside a skill or plugin folder. */
  add(item: string, reason: XRaySkipReason, opts: { folder?: boolean; manifest?: string | null } = {}): void {
    const tally = opts.manifest ? this.skill : this.other;
    tally.count++;
    if (opts.folder) tally.folders++;
    tally.reasons.set(reason, (tally.reasons.get(reason) ?? 0) + 1);
    if (tally.listed.length < MAX_LISTED) tally.listed.push({ path: this.display(item), reason });
    if (opts.manifest) this.manifest ??= opts.manifest;
  }

  /** Count a code, JSON or image file that ended in an error. */
  addError(error: unknown): void {
    const kind = (error as NodeJS.ErrnoException).code ?? 'check-failed';
    this.readErrors.set(kind, (this.readErrors.get(kind) ?? 0) + 1);
  }

  /** Relative to the base and safe to print: file names are untrusted text. */
  private display(item: string): string {
    const rel = path.relative(this.base, item).split(path.sep).join('/') || '.';
    return truncateMiddle(sanitiseDisplayField(rel), MAX_PATH_CHARS) || '(unprintable name)';
  }

  coverage(): XRayCoverage {
    const skippedCount = this.skill.count + this.other.count;
    const notTextCount = (this.skill.reasons.get('not-text') ?? 0) + (this.other.reasons.get('not-text') ?? 0);
    return {
      complete: skippedCount === 0,
      skippedCount,
      skippedFolders: this.skill.folders + this.other.folders,
      ...(notTextCount > 0 && { notTextCount }),
      ...(this.readErrors.size > 0 && { readErrors: Object.fromEntries(this.readErrors) }),
      skipped: [...this.skill.listed, ...this.other.listed].slice(0, MAX_LISTED),
    };
  }

  /**
   * The finding for an incomplete scan: something inside a skill or plugin was
   * left out, or nothing at all was scanned although there was something there.
   */
  finding(filesScanned: number): XRayFinding | null {
    const inSkill = this.skill.count > 0;
    const tally = inSkill ? this.skill : this.other;
    if (tally.count === 0 || (!inSkill && filesScanned > 0)) return null;

    const names = nameList(tally.listed.map((s) => s.path), tally.count);
    const reasons = [...tally.reasons].map(([reason, n]) => `${reason} ${n}`).join(', ');
    const items = plural(tally.count, 'item');
    const fully = tally.reasons.has('not-text') ? 'fully ' : '';
    return {
      severity: 'medium',
      category: 'incomplete-scan',
      title: 'Scan is incomplete',
      description: inSkill
        ? `${items} of a skill or plugin not ${fully}scanned: ${names} (${reasons}). This result does not ${fully}cover them.`
        : `No files were scanned. ${items} left out: ${names} (${reasons}).`,
      // The true path, as in every other finding. Reports for people clean it for display.
      file: this.manifest && (this.options.relativeManifest ? path.relative(this.base, this.manifest) : this.manifest),
    };
  }
}

/** Build a scan result: adds the incomplete-scan finding when it applies. */
export function buildScanResult(input: {
  target: string;
  deep: boolean;
  findings: XRayFinding[];
  filesScanned: number;
  /** Left out when the request did not include a file scan. */
  recorder?: CoverageRecorder;
}): XRayResult {
  const finding = input.recorder?.finding(input.filesScanned);
  const findings = finding ? [...input.findings, finding] : input.findings;
  const { score, riskLevel } = calculateTrustScore(findings);
  return {
    target: input.target,
    trustScore: score,
    riskLevel,
    findings,
    filesScanned: input.filesScanned,
    scannedAt: new Date(),
    deepScan: input.deep,
    coverage: input.recorder?.coverage(),
  };
}

/** Markdown code span that the text cannot close: its fence is longer than any run inside. */
export function markdownCode(text: string): string {
  const longest = (text.match(/`+/g) ?? []).reduce((max, run) => Math.max(max, run.length), 0);
  if (longest === 0) return `\`${text}\``;
  const fence = '`'.repeat(longest + 1);
  return `${fence} ${text} ${fence}`;
}

/** Names Markdown shows as they are, and does not turn into a link; anything else goes in a code span. */
const PLAIN_IN_MARKDOWN = /^(?!.*(?:www\.|@[^/]{0,255}\.))[a-z0-9./@+-]+(?:_[a-z0-9./@+-]+)*$/i;
export const nameInMarkdown = (name: string): string => (PLAIN_IN_MARKDOWN.test(name) ? name : markdownCode(name));

/**
 * The description of an incomplete-scan finding for Markdown: the same text with
 * its file names in code spans. The names are the first ones in `coverage`.
 */
export function incompleteInMarkdown(description: string, coverage: XRayCoverage | undefined): string {
  const start = description.indexOf(': ') + 2;
  for (let n = MAX_NAMED; n > 0; n--) {
    const names = (coverage?.skipped ?? []).slice(0, n).map((s) => s.path);
    const end = start + names.join(', ').length;
    if (names.length > 0 && description.slice(start, end) === names.join(', ') && /^ (?:and \d+ more )?\([a-z-]+ \d/.test(description.slice(end))) {
      return description.slice(0, start) + names.map(nameInMarkdown).join(', ') + description.slice(end);
    }
  }
  return markdownCode(description);
}

/** `Not scanned: node_modules, dist (2 folders)`, or null when nothing was left out. "Not fully" when text was read. */
export function coverageLine(coverage: XRayCoverage | undefined, markdown = false): string | null {
  if (!coverage || coverage.complete) return null;
  const { skippedCount, skippedFolders } = coverage;
  const paths = coverage.skipped.map((s) => (markdown ? nameInMarkdown(s.path) : s.path));
  const kinds = [
    skippedFolders > 0 ? plural(skippedFolders, 'folder') : '',
    skippedCount > skippedFolders ? plural(skippedCount - skippedFolders, 'file') : '',
  ].filter(Boolean).join(', ');
  return `Not ${coverage.notTextCount ? 'fully ' : ''}scanned: ${nameList(paths, skippedCount)} (${kinds})`;
}

/** Why `--ci` fails whatever the risk level is, or null. */
export function readErrorLine(coverage: XRayCoverage | undefined): string | null {
  const kinds = Object.entries(coverage?.readErrors ?? {});
  if (kinds.length === 0) return null;
  const total = kinds.reduce((sum, [, n]) => sum + n, 0);
  const names = kinds.map(([kind, n]) => (kinds.length > 1 ? `${kind} ${n}` : kind)).join(', ');
  return `--ci fails: ${plural(total, 'code, JSON or image file')} could not be read or checked (${names}). The risk level does not cover this.`;
}

/** One-line outcome for the activity log. */
export function scanSummary(result: XRayResult): string {
  const { findings, filesScanned, coverage } = result;
  if (findings.length > 0) return `${findings.length} findings across ${filesScanned} files`;
  if (!coverage || coverage.complete) return 'No findings detected';
  return `No findings in the ${plural(filesScanned, 'file')} scanned; ${plural(coverage.skippedCount, 'item')} not scanned`;
}
