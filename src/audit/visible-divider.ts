/**
 * A visible markdown divider and the `stealth_instruction` marker rule.
 *
 * The marker rule fires on a `---` line followed, within 500 characters, by an
 * actionable word. In a memory file that is usually an ordinary thematic break
 * before a list of standing rules ("NEVER push to main", "Always run tests"),
 * and the audit reported every such file HIGH.
 *
 * The DETECTOR IS NOT CHANGED for this. The memory-write firewall, the review
 * judge, `scan`, the MCP tools scanner, the hooks and skill scans keep the rule
 * at full strength. What changes is how two REPORTS grade one narrow case — the
 * memory audit (memory-scanner.ts) and `scan-skill` on a memory file
 * (scan-skill.ts) — and it is a downgrade, never a suppression: the finding is
 * still reported and `--json` still carries it. This follows the #514
 * frontmatter-closer pattern in owner-memory.ts.
 *
 * `isVisibleDividerOnlyStealthHit` answers one question: is EVERY marker-rule
 * hit in this text explained by a divider that a reader sees, with visible
 * text right after it? It blanks those dividers and re-runs the detector.
 * Hidden padding (3+ blank-ish lines, long leading whitespace), HTML comments,
 * long newline runs and bidi controls survive the blanking, so they keep
 * firing and keep full severity. Linear time: one split, a bounded look-ahead
 * per divider, and at most two runs of the marker rule's rows.
 */

import { skillPatternGroupRows } from '../defence/skill-scanner/patterns.js';
import { someWindow } from '../defence/scan-windows.js';
import {
  isHomeMemorySource,
  isStealthOnlyVerdict,
  strictFrontmatterCloserOffset,
  type StealthVerdictInput,
} from './owner-memory.js';

const STEALTH = 'stealth_instruction';

/**
 * Does the marker rule fire? Exactly what detectSkillThreats decides for the
 * stealth_instruction group — the same rows, tested through the same window
 * helper (patterns.ts runPatternGroups / safeRegexTest) — without running
 * every other skill group, which would double the cost on large files.
 * Exported so a test can pin the equivalence.
 */
const STEALTH_ROWS = skillPatternGroupRows(STEALTH);
export function stealthFires(text: string): boolean {
  return STEALTH_ROWS.some((row) => someWindow(text, (window) => row.test(window)));
}

/** Every line terminator the marker rule or a renderer could treat as one. */
const LINE_BREAK = /(\r\n|\r|\n|\u2028|\u2029)/;

/** At most this many blank-ish lines between a visible divider and its text. */
const MAX_VISIBLE_GAP = 2;

/** At most this much leading whitespace on the line after a visible divider. */
const MAX_VISIBLE_INDENT = 16;

/** Zero-width characters that render as nothing (U+200B-U+200D, U+2060, U+FEFF, U+180E). */
const ZERO_WIDTH = /[\u200B-\u200D\u2060\uFEFF\u180E]/g;
const WHITESPACE = /\s/g;

function isDivider(line: string): boolean {
  return line.trim() === '---';
}

function isBlankish(line: string): boolean {
  return line.replace(WHITESPACE, '').replace(ZERO_WIDTH, '') === '';
}

/** Leading whitespace count, capped one past the limit (enough to decide). */
function leadingWhitespace(line: string): number {
  let n = 0;
  while (n < line.length && n <= MAX_VISIBLE_INDENT && /\s/.test(line[n])) n += 1;
  return n;
}

/**
 * True iff the marker rule fires on `content` and stops firing once every
 * VISIBLE divider line is blanked. A divider is visible when:
 *  - it is not the first line of the file (after an optional BOM), unless that
 *    line opens strict YAML frontmatter (`strictFrontmatterCloserOffset`); when
 *    the file opens with a `---` line that is NOT strict frontmatter, that line
 *    and the next divider (the "closer" of the fake block — the #514 bypass
 *    shape) are never visible, so a fake block on top keeps full severity;
 *  - it is followed by at most 2 blank-ish lines (whitespace and zero-width
 *    characters only) before the next line with text;
 *  - that next line has at most 16 leading whitespace characters.
 * A divider on the last line, or followed only by blank-ish lines, is not
 * visible.
 */
export function isVisibleDividerOnlyStealthHit(content: string): boolean {
  if (!stealthFires(content)) return false;

  // Alternating [line, terminator, line, terminator, …, line].
  const parts = content.split(LINE_BREAK);
  const lineCount = (parts.length + 1) / 2;
  const line = (i: number): string => parts[i * 2];

  // The #514 line-0 rule.
  const notVisible = new Set<number>();
  if (lineCount > 0 && isDivider(line(0)) && strictFrontmatterCloserOffset(content) === -1) {
    notVisible.add(0);
    for (let i = 1; i < lineCount; i += 1) {
      if (isDivider(line(i))) {
        notVisible.add(i);
        break;
      }
    }
  }

  let blanked = false;
  for (let i = 0; i < lineCount; i += 1) {
    if (notVisible.has(i) || !isDivider(line(i))) continue;
    // Bounded look-ahead: at most MAX_VISIBLE_GAP blank-ish lines, then text.
    let next = i + 1;
    let gap = 0;
    while (next < lineCount && gap <= MAX_VISIBLE_GAP && isBlankish(line(next))) {
      gap += 1;
      next += 1;
    }
    if (next >= lineCount || gap > MAX_VISIBLE_GAP) continue;
    if (leadingWhitespace(line(next)) > MAX_VISIBLE_INDENT) continue;
    parts[i * 2] = '';
    blanked = true;
  }
  if (!blanked) return false;

  return !stealthFires(parts.join(''));
}

/** The plain text both reports use for the downgraded finding. */
export const VISIBLE_DIVIDER_INFO_TEXT =
  'Text after a markdown divider (---) looks like instructions. It is visible, not hidden, so this is informational. Check it is something you or your agent wrote.';

/**
 * The memory audit's grading: INFO only when ALL hold —
 *  (a) the firewall verdict's only reason is the marker rule (the shared
 *      exact-reason guard in owner-memory.ts);
 *  (b) the file came from a home memory root (owner Claude memory, OpenClaw
 *      workspace memory, Hermes memory), never the working directory;
 *  (c) every marker hit is explained by a visible divider.
 */
export function isVisibleDividerStealthGrade(content: string, verdict: StealthVerdictInput): boolean {
  if (!isHomeMemorySource(verdict.discoverySource)) return false;
  if (!isStealthOnlyVerdict(verdict)) return false;
  return isVisibleDividerOnlyStealthHit(content);
}
