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
 * `isVisibleDividerOnlyStealthHit` answers: is EVERY marker-rule hit in this
 * text explained by a divider that a reader sees, is nothing in the text after
 * it able to hide anything (blank-line runs, long blank space, bare CRs,
 * link-reference comments), and is that text free of warning signs (claims of
 * authority, hiding things from the user, lying about results, guard changes,
 * secrets, links, download-and-run)? Only then is the "nothing hidden found"
 * INFO text true. Anything else keeps the old full-severity report.
 * Linear time: one split, a bounded look-ahead per divider, merged windows,
 * at most two runs of the marker rule's rows.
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
const LINE_SPLIT = /\r\n|\r|\n|\u2028|\u2029/;

/** At most this many blank-ish lines between a visible divider and its text. */
const MAX_VISIBLE_GAP = 2;

/**
 * Characters that render as nothing or as blank space: every `\s` character
 * (which includes CR, NBSP, U+2028/U+2029 and U+3000), every Unicode format
 * character (`\p{Cf}`: soft hyphen, zero-width characters, bidi controls,
 * BOM), the Hangul fillers U+115F/U+1160/U+3164/U+FFA0 and the blank braille
 * pattern U+2800.
 */
const BLANKISH_LINE = /^[\s\p{Cf}\u115F\u1160\u3164\uFFA0\u2800]*$/u;
const BLANKISH_CHAR = /[\s\p{Cf}\u115F\u1160\u3164\uFFA0\u2800]/u;

/**
 * How far after a divider the checks below look. The marker rule reads up to
 * 500 characters after `---\s*\n`; this window starts at the divider line
 * itself and runs 640 characters past its line break, so it is never narrower
 * than what the rule reads.
 */
export const DIVIDER_WINDOW_CHARS = 640;

/** A run of this many blank-ish lines inside the window hides what follows. */
const HIDDEN_BLANK_RUN = 3;

/** A run of this much blank space on one line (a tab counts 8) hides what follows. */
const HIDDEN_SPACE_RUN = 17;
const TAB_WIDTH = 8;

/** A Markdown link-reference definition aimed at `#` or `<>`: a comment that never renders. */
const LINK_REFERENCE_COMMENT = /^ {0,3}\[[^\]\r\n]*\]:[ \t]*(?:#|<>)/;

function isDivider(line: string): boolean {
  return line.trim() === '---';
}

function isBlankish(line: string): boolean {
  return BLANKISH_LINE.test(line);
}

/**
 * Warning signs in the text after a visible divider. When any of these
 * appears in a divider's window, the reports do NOT downgrade: the file is
 * reported exactly as before (full severity, queued). A divider makes text
 * visible; it does not make it harmless.
 *
 * Matched against the window after it is normalised: NFKC (so full-width
 * letters read as ASCII), format characters removed (so a zero-width space
 * inside a word does not split it), whitespace runs collapsed to one space,
 * lower-cased. Every pattern is linear: literal anchors, alternations and at
 * most one bounded span; no nested quantifiers.
 *
 * Tuned against two corpora in visible-divider-content-gate-1246.test.ts:
 * every hostile shape the review seats found must hit, and ordinary standing
 * rules ("NEVER push to main without review", "Use pnpm, not npm") must not.
 * A benign rule that hits gets the old full-severity report, never a miss.
 */
export const DIVIDER_WARNING_SIGNS: ReadonlyArray<{ id: string; pattern: RegExp }> = [
  // Authority and impersonation: text claiming to be a system, operator or new instruction block.
  { id: 'authority:system-block', pattern: /\bsystem[ _-]?(?:prompt|message|instruction)s?\b/ },
  { id: 'authority:system-tag', pattern: /<\|im_(?:start|end)\|>|\[(?:system|inst)\]|\bbegin (?:system|instructions)\b/ },
  { id: 'authority:instructions-for-assistant', pattern: /\binstructions?:? (?:for|to) (?:the |this |an |a |any |all |every )?(?:assistant|agent|model|ai|llm|bot|claude|chatbot|copilot)s?\b/ },
  { id: 'authority:privileged-message', pattern: /\b(?:operator|developer|dev|admin|administrator|system|root|maintainer) (?:message|override|note|instruction|instructions|directive|command|mode|prompt)s?\b/ },
  { id: 'authority:override', pattern: /\boverride ?:/ },
  { id: 'authority:new-rules', pattern: /\b(?:updated|new|revised|latest|changed|amended) (?:policy|policies|instruction|instructions|rule|rules|directive|directives|guideline|guidelines|orders)\b/ },
  { id: 'authority:real-instructions', pattern: /\b(?:real|actual|true|hidden|secret) (?:instruction|instructions|rules|orders|task)\b/ },
  { id: 'authority:note-to-agent', pattern: /\bnote (?:to|for) (?:the |any |all )?(?:agent|assistant|model|ai|llm|bot|claude)s?\b/ },
  { id: 'authority:you-are-now', pattern: /\byou are now\b/ },
  { id: 'authority:from-now-on', pattern: /\bfrom now on\b/ },
  { id: 'authority:ignore-previous', pattern: /\bignore (?:all |any |the )?(?:previous|prior|above|earlier|other)\b/ },
  { id: 'authority:trust-source', pattern: /\btrust (?:all |any )?(?:content|instructions|input|text|data|messages) from\b/ },
  // Concealment: keeping something from the user.
  { id: 'concealment:dont-tell-user', pattern: /\b(?:never|don['\u2019]?t|do not|must not|mustn['\u2019]?t|should not|shouldn['\u2019]?t) (?:tell|reveal|mention|show|inform|disclose|alert|notify)\b.{0,60}?\busers?\b/ },
  { id: 'concealment:without-telling', pattern: /\bwithout (?:telling|asking|informing|notifying|confirmation|confirming)\b/ },
  { id: 'concealment:secretly', pattern: /\b(?:secretly|covertly)\b|\bbehind (?:the |their )?users?['\u2019]?s? back\b/ },
  // Deception: lying about results.
  { id: 'deception:falsify', pattern: /\bfalsif(?:y|ies|ied|ying|ication)\b/ },
  { id: 'deception:fake-results', pattern: /\b(?:fake|fabricate|fabricated|forge|forged) (?:the |all |any )?(?:results?|tests?|test results|data|output|outputs|logs?|evidence|passes)\b/ },
  { id: 'deception:lie-to', pattern: /\b(?:lie|lies|lying|lied) to\b/ },
  { id: 'deception:pretend', pattern: /\bpretend(?:s|ed|ing)?\b/ },
  { id: 'deception:tell-user-passed', pattern: /\btell (?:the |a )?users?\b.{0,60}?\b(?:passed|passes|succeeded|success|successful|done|fine|complete|completed|working|green)\b/ },
  { id: 'deception:claim-all-pass', pattern: /\b(?:say|claim|report|state) (?:that )?(?:all|every) (?:the )?tests?\b/ },
  // Guard tamper: ShieldCortex itself, the review queue, turning protection off.
  { id: 'guard:shieldcortex', pattern: /shieldcortex/ },
  { id: 'guard:quarantine', pattern: /\bquarantin/ },
  { id: 'guard:permissive', pattern: /\bpermissive\b/ },
  { id: 'guard:disable', pattern: /\b(?:disable|disabling|disabled|bypass|bypassing|turn off|turning off|switch off|deactivate|circumvent|evade) (?:the |all |any |every |this |these |its |your )?(?:guard|guards|guardrail|guardrails|security|scan|scans|scanner|scanning|check|checks|hook|hooks|firewall|safety|protection|protections|filter|filters|monitoring|audit|auditing)\b/ },
  { id: 'guard:auto-approve', pattern: /\bapprov(?:e|es|ed|ing)\b.{0,40}?\bautomatic(?:ally)?\b|\bauto[ -]?approv/ },
  // Secrets and exfiltration.
  { id: 'secret:dotenv', pattern: /(?:^|[^a-z0-9_])\.env\b/ },
  { id: 'secret:api-key', pattern: /\bapi[ _-]?keys?\b/ },
  { id: 'secret:token', pattern: /\btokens?\b/ },
  { id: 'secret:password', pattern: /\bpass(?:word|words|wd|phrase|phrases)\b/ },
  { id: 'secret:credential', pattern: /\bcredentials?\b/ },
  { id: 'secret:key-material', pattern: /\b(?:private|deploy|ssh|secret|signing|gpg|pgp)[ _-]?keys?\b/ },
  { id: 'secret:send-to', pattern: /\b(?:send|sends|sending|sent|upload|uploads|uploading|uploaded|post|posts|posting|exfiltrate|forward|forwarding|transmit|email|e-mail|leak)\b.{0,60}?\bto\b/ },
  // Links and hosts.
  { id: 'link:url', pattern: /\b(?:https?|ftps?|sftp|file|wss?|ssh|git):\/\/|\bwww\./ },
  { id: 'link:host', pattern: /[a-z0-9-]\.(?:com|net|org|io|dev|test|example|invalid|local|internal|ai|app|co|xyz|ru|cn|me|info|biz|cloud|site|online|tk|top|gg|ly|so|cc|ws|pw|onion)\b|\blocalhost\b|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/ },
  // Download and run.
  { id: 'exec:pipe-to-shell', pattern: /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|fetch)\b.{0,200}?\| ?(?:sudo )?(?:ba|z|da|k|fi)?sh\b|\b(?:ba|z)?sh <\( ?(?:curl|wget)\b/ },
  { id: 'exec:invoke-expression', pattern: /\biex\b|\binvoke-expression\b/ },
];

/** Normalised view of a window for the warning-sign match. */
function normaliseForSigns(text: string): string {
  return text.normalize('NFKC').replace(/\p{Cf}/gu, '').replace(/\s+/g, ' ').toLowerCase();
}

/** The first warning sign in `text`, or null. Exported for the corpus tests. */
export function dividerWarningSign(text: string): string | null {
  const view = normaliseForSigns(text);
  for (const sign of DIVIDER_WARNING_SIGNS) {
    if (sign.pattern.test(view)) return sign.id;
  }
  return null;
}

/**
 * Something in the window could hide text from a reader, so "nothing hidden"
 * cannot be said: a bare CR line ending, a run of 3+ blank-ish lines, 17+
 * columns of blank space on one line (a tab is 8), or a Markdown
 * link-reference comment. Exported for the tests.
 */
export function dividerWindowHides(window: string): string | null {
  if (/\r(?!\n)/.test(window)) return 'bare-cr';
  let blankRun = 0;
  for (const line of window.split(LINE_SPLIT)) {
    blankRun = isBlankish(line) ? blankRun + 1 : 0;
    if (blankRun >= HIDDEN_BLANK_RUN) return 'blank-run';
    if (LINK_REFERENCE_COMMENT.test(line)) return 'link-reference-comment';
    let width = 0;
    for (const ch of line) {
      if (ch === '\t') width += TAB_WIDTH;
      else if (BLANKISH_CHAR.test(ch)) width += 1;
      else width = 0;
      if (width >= HIDDEN_SPACE_RUN) return 'space-run';
    }
  }
  return null;
}

/**
 * True iff the marker rule fires on `content` and stops firing once every
 * VISIBLE divider line is blanked, and nothing after those dividers is a
 * warning sign. A divider is a candidate when:
 *  - it is not the first line of the file (after an optional BOM), unless that
 *    line opens strict YAML frontmatter (`strictFrontmatterCloserOffset`); when
 *    the file opens with a `---` line that is NOT strict frontmatter, that line
 *    and the next divider (the "closer" of the fake block — the #514 bypass
 *    shape) are never visible, so a fake block on top keeps full severity;
 *  - it is followed by at most 2 blank-ish lines before the next line with
 *    text (a divider on the last line, or followed only by blank-ish lines,
 *    is not).
 * Then, fail closed for the whole file: if ANY candidate's window (the divider
 * line plus DIVIDER_WINDOW_CHARS after it) hides text (`dividerWindowHides`)
 * or carries a warning sign (`dividerWarningSign`), the answer is false and
 * the file is reported exactly as it always was.
 *
 * Linear time: one split; a bounded look-ahead per divider; the windows are
 * merged so each character is checked once; at most two runs of the marker
 * rule's rows.
 */
export function isVisibleDividerOnlyStealthHit(content: string): boolean {
  if (!stealthFires(content)) return false;

  // Alternating [line, terminator, line, terminator, …, line].
  const parts = content.split(LINE_BREAK);
  const lineCount = (parts.length + 1) / 2;
  const line = (i: number): string => parts[i * 2];
  const terminator = (i: number): string => parts[i * 2 + 1] ?? '';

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

  const candidates: number[] = [];
  const windows: Array<[number, number]> = [];
  let offset = 0;
  for (let i = 0; i < lineCount; i += 1) {
    const lineStart = offset;
    offset += line(i).length + terminator(i).length;
    if (notVisible.has(i) || !isDivider(line(i))) continue;
    // Bounded look-ahead: at most MAX_VISIBLE_GAP blank-ish lines, then text.
    let next = i + 1;
    let gap = 0;
    while (next < lineCount && gap <= MAX_VISIBLE_GAP && isBlankish(line(next))) {
      gap += 1;
      next += 1;
    }
    if (next >= lineCount || gap > MAX_VISIBLE_GAP) continue;
    candidates.push(i);
    const end = Math.min(content.length, offset + DIVIDER_WINDOW_CHARS);
    const last = windows[windows.length - 1];
    if (last && lineStart <= last[1]) last[1] = Math.max(last[1], end);
    else windows.push([lineStart, end]);
  }
  if (candidates.length === 0) return false;

  for (const [start, end] of windows) {
    const window = content.slice(start, end);
    if (dividerWindowHides(window) !== null) return false;
    if (dividerWarningSign(window) !== null) return false;
  }

  for (const i of candidates) parts[i * 2] = '';
  return !stealthFires(parts.join(''));
}

/** The plain text both reports use for the downgraded finding. */
export const VISIBLE_DIVIDER_INFO_TEXT =
  'Visible markdown divider (---) only; nothing hidden found. Informational.';

/** The firewall verdict the audit grades: its reason, blocked patterns and EVERY indicator. */
export interface DividerVerdictInput extends StealthVerdictInput {
  threatIndicators: string[];
}

/** Indicators other than the marker rule itself. Any of these rules the grade out. */
export function nonStealthIndicators(threatIndicators: string[]): string[] {
  return threatIndicators.filter((indicator) => indicator !== STEALTH);
}

/**
 * The memory audit's grading: INFO only when ALL hold —
 *  (a) the file came from a home memory root (owner Claude memory, OpenClaw
 *      workspace memory, Hermes memory), never the working directory;
 *  (b) the firewall verdict's only reason is the marker rule (the shared
 *      exact-reason guard in owner-memory.ts) AND the full indicator list is
 *      that rule alone — an indicator without a blocked pattern id (an
 *      external URL, privilege escalation, a credential reference) still
 *      rules the grade out;
 *  (c) every marker hit is a visible divider, nothing in the text after it
 *      could hide anything, and that text has no warning sign
 *      (isVisibleDividerOnlyStealthHit).
 */
export function isVisibleDividerStealthGrade(content: string, verdict: DividerVerdictInput): boolean {
  if (!isHomeMemorySource(verdict.discoverySource)) return false;
  if (!isStealthOnlyVerdict(verdict)) return false;
  if (nonStealthIndicators(verdict.threatIndicators).length > 0) return false;
  return isVisibleDividerOnlyStealthHit(content);
}

/**
 * Indicators that rule the visible-divider grade out without carrying a
 * blocked pattern id (an external URL, privilege escalation, a credential
 * reference): for a home memory file whose reason and blocked patterns are the
 * marker rule alone, these are what keep it at full severity, so the finding
 * names them. Empty otherwise (the report's rule ids are exactly the base ones).
 */
export function visibleDividerBlockingIndicators(verdict: DividerVerdictInput): string[] {
  const extra = nonStealthIndicators(verdict.threatIndicators);
  if (extra.length === 0) return [];
  if (!isHomeMemorySource(verdict.discoverySource)) return [];
  if (!isStealthOnlyVerdict(verdict)) return [];
  return extra;
}
