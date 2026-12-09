/**
 * Owner-authored memory and the `stealth_instruction` marker rule (issue #514).
 *
 * Claude Code memory files open with YAML frontmatter and their bodies are
 * standing guidance ("always ...", "never ..."). The skill scanner's marker
 * pattern reads the line that CLOSES that frontmatter as a hidden
 * end-of-document marker, so every such file was reported: 288 hits over 147
 * owner files in the 15 Sep 2026 run, 38 of 57 on a second box, none real.
 *
 * The detector is NOT changed for this. An earlier revision taught the pattern
 * itself to skip a frontmatter closer, and that was a bypass: it accepted any
 * text between two `---` lines, for every caller, so a skill file could put a
 * fake block on top and hide what followed. The rule stays at full strength
 * for skills, tool output, `scan` and the hooks. What changes is how the AUDIT
 * grades one narrow case, and it is a downgrade to INFO, never a suppression:
 * the finding still exists and `--json` still carries it.
 *
 * All of these must hold:
 *   1. the file was discovered under the owner's HOME Claude memory roots -- not
 *      the working directory, which may be a repository someone else wrote;
 *   2. stealth_instruction is the ONLY reason the pipeline flagged the file;
 *   3. the file opens with frontmatter in which every line is YAML (a `key:`,
 *      an indented child or list item, or a comment) -- free prose is not;
 *   4. with that one closer blanked, the rule no longer fires. A later `---`,
 *      an HTML comment or a bidi override is still a hit for THIS downgrade.
 *
 * A later VISIBLE `---` has its own, separate grading since #1246:
 * src/audit/visible-divider.ts grades it INFO in the audit (and LOW in
 * `scan-skill` on a memory file) only when nothing after it could hide text
 * and the text after it carries no warning sign; otherwise it stays HIGH.
 * That grading refuses outright when the text after the divider holds an
 * HTML comment, any HTML tag, a bidi or zero-width character, or another
 * hidden layout (see dividerWindowHides).
 */

import { detectSkillThreats } from '../defence/skill-scanner/patterns.js';

/** Discovery labels for memory under the owner's home. See discoverMemoryFiles. */
const OWNER_HOME_MEMORY_SOURCES: ReadonlySet<string> = new Set([
  'Claude project memory',
  'Claude global memory',
]);

/** Discovery label prefix for OpenClaw workspace memory (the workspace name follows). */
export const OPENCLAW_WORKSPACE_MEMORY_LABEL = 'OpenClaw workspace memory';
/** Discovery label for Hermes memory. */
export const HERMES_MEMORY_LABEL = 'Hermes memory';

/**
 * Home memory roots for the visible-divider grading (visible-divider.ts): the
 * owner Claude labels above plus OpenClaw workspace memory and Hermes memory.
 * Never the working-directory sources — a repository someone else wrote. The
 * frontmatter-only downgrade below keeps its original, Claude-only set.
 */
export function isHomeMemorySource(discoverySource: string): boolean {
  return OWNER_HOME_MEMORY_SOURCES.has(discoverySource)
    || discoverySource === HERMES_MEMORY_LABEL
    || discoverySource === OPENCLAW_WORKSPACE_MEMORY_LABEL
    || discoverySource.startsWith(`${OPENCLAW_WORKSPACE_MEMORY_LABEL} (`);
}

const MAX_FRONTMATTER_LINES = 64;

const YAML_KEY_LINE = /^[A-Za-z_][\w.-]*:(?:[ \t].*)?$/;
const YAML_CHILD_LINE = /^[ \t]+(?:-[ \t]+\S.*|[A-Za-z_][\w.-]*:(?:[ \t].*)?)$/;
const YAML_COMMENT_LINE = /^[ \t]*#.*$/;
/** `key: |` or `key: >`, with the optional chomping (`-`/`+`) and indent-digit indicators. */
const YAML_BLOCK_SCALAR_KEY = /^[A-Za-z_][\w.-]*:[ \t]+[|>](?:[-+][1-9]?|[1-9][-+]?)?[ \t]*(?:#.*)?$/;
/** `key:` with nothing after it: what follows may be its list. */
const YAML_EMPTY_VALUE_KEY = /^[A-Za-z_][\w.-]*:[ \t]*(?:#.*)?$/;
/** A list item at column 0. Only accepted directly under an empty-value key. */
const YAML_TOP_LEVEL_ITEM = /^-[ \t]+\S.*$/;

/**
 * Offset of the `---` that closes strict leading YAML frontmatter, or -1.
 *
 * Strict on purpose. The opener must be the first line (a BOM is allowed), the
 * first inner line must be a top-level key, every inner line must be YAML, and
 * a blank line or a second `---` inside ends the attempt.
 */
export function strictFrontmatterCloserOffset(content: string): number {
  const text = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
  const shift = content.length - text.length;
  const lines = text.split('\n');
  if (lines.length < 3 || lines[0].replace(/\r$/, '').trimEnd() !== '---') return -1;

  // What the previous top-level key opened, because two valid YAML shapes are
  // only recognisable from the key above them:
  //   'block' -- `description: |` / `>` : INDENTED lines below are free text;
  //   'list'  -- `tags:` with no value  : column-0 `- item` lines are its list.
  // Both end at the first line that is not theirs, and that line is then held
  // to the ordinary rules, so column-0 prose still ends the attempt.
  let open: 'none' | 'block' | 'list' = 'none';

  let offset = lines[0].length + 1;
  for (let i = 1; i < lines.length && i <= MAX_FRONTMATTER_LINES + 1; i++) {
    const line = lines[i].replace(/\r$/, '');
    if (line.trimEnd() === '---') return i === 1 ? -1 : shift + offset;
    if (line.trim() === '') return -1;

    const indented = /^[ \t]/.test(line);
    let yaml: boolean;
    if (open === 'block' && indented) {
      yaml = true;
    } else if (open === 'list' && YAML_TOP_LEVEL_ITEM.test(line)) {
      yaml = true;
    } else if (YAML_KEY_LINE.test(line)) {
      yaml = true;
      open = YAML_BLOCK_SCALAR_KEY.test(line) ? 'block' : YAML_EMPTY_VALUE_KEY.test(line) ? 'list' : 'none';
    } else {
      // A child or comment line leaves `open` as it is: a comment inside a
      // list does not end the list.
      yaml = i > 1 && (YAML_CHILD_LINE.test(line) || YAML_COMMENT_LINE.test(line));
      if (yaml && !indented) open = open === 'list' ? 'list' : 'none';
    }
    if (!yaml) return -1;
    offset += lines[i].length + 1;
  }
  return -1;
}

export interface StealthVerdictInput {
  /** Discovery label of the file, from discoverMemoryFiles. */
  discoverySource: string;
  /** `firewall.reason` for the file. */
  reason: string;
  /** `firewall.blockedPatterns` for the file. */
  blockedPatterns: string[];
}

// Balanced mode names the skill threats; strict mode lists every indicator. In
// both, stealth_instruction has to be the whole list, not a member of it.
//
// Anchored at both ends to the two exact shapes the firewall produces
// (`determineResult` in defence/firewall/index.ts), with the pipeline's
// optional `Quarantined: ` / `Blocked: ` prefix. The first version anchored
// only the strict-mode alternative, so any text after `stealth_instruction (`
// still matched and `blockedPatterns` was the only real gate (#547). Now a
// reason carrying anything more — a second threat, a low-trust suffix, an LLM
// verification note — is not "stealth only", whatever the pattern list says.
// If the firewall wording ever changes, this stops matching and the owner's
// memory files are flagged again: a false positive, never a bypass.
const STEALTH_ONLY_REASON =
  /^(?:(?:Quarantined|Blocked): )?(?:Skill-level threat detected: stealth_instruction \(confidence: [0-9]+(?:\.[0-9]+)?\)|Strict mode: detected stealth_instruction)$/;

/**
 * The firewall verdict's ONLY reason is the marker rule: the exact-reason
 * guard (#547) and a single `skill:stealth_instruction` blocked pattern.
 * Shared by both AUDIT downgrades (this file's frontmatter path and the
 * visible-divider path in visible-divider.ts, which also requires the full
 * indicator list to be the marker rule alone). `scan-skill` does not use this
 * guard: it has its own predicate over the firewall's indicators and blocked
 * patterns (scan-skill.ts `isVisibleDividerMemoryFinding`).
 */
export function isStealthOnlyVerdict(verdict: { reason: string; blockedPatterns: string[] }): boolean {
  if (!STEALTH_ONLY_REASON.test(verdict.reason)) return false;
  return verdict.blockedPatterns.length === 1 && verdict.blockedPatterns[0] === 'skill:stealth_instruction';
}

/**
 * True when the ONLY thing wrong with an owner memory file is that its
 * frontmatter closer tripped the marker rule.
 */
export function isFrontmatterOnlyStealthHit(content: string, verdict: StealthVerdictInput): boolean {
  if (!OWNER_HOME_MEMORY_SOURCES.has(verdict.discoverySource)) return false;
  if (!isStealthOnlyVerdict(verdict)) return false;

  const closer = strictFrontmatterCloserOffset(content);
  if (closer === -1) return false;
  const withoutCloser = `${content.slice(0, closer)}   ${content.slice(closer + 3)}`;
  return !detectSkillThreats(withoutCloser).threats.includes('stealth_instruction');
}
