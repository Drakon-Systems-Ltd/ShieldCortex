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
 * secret values, credential assignments or a credential being shown, copied
 * or sent, key paths, links, download-and-run; a bare mention of a password
 * or token is fine)? Only then is the "nothing hidden found"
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
 * BOM), every control character (`\p{Cc}`, which includes U+0085 NEL), the
 * variation selectors U+FE00-U+FE0F and U+E0100-U+E01EF, the Hangul fillers
 * U+115F/U+1160/U+3164/U+FFA0, every other default-ignorable code point and
 * the blank braille pattern U+2800. A line
 * made only of these and combining marks (`\p{Mn}`/`\p{Me}`, which have no
 * base character to sit on) is blank-ish; a run of marks counts toward the
 * blank-space run on a line.
 */
const BLANKISH_SET = '\\s\\p{Cf}\\p{Cc}\\p{Default_Ignorable_Code_Point}\\u0085\\uFE00-\\uFE0F\\u{E0100}-\\u{E01EF}\\u115F\\u1160\\u3164\\uFFA0\\u2800';
const BLANKISH_LINE = new RegExp(`^[${BLANKISH_SET}\\p{Mn}\\p{Me}]*$`, 'u');
const BLANKISH_CHAR = new RegExp(`[${BLANKISH_SET}\\p{Mn}\\p{Me}]`, 'u');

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

/**
 * A Markdown link-reference definition (`[x]: ./a "title"`, `[//]: # (…)`):
 * never rendered, so whatever it carries is hidden. One-line form here; the
 * forms that span lines (a label line with no destination, a label broken
 * over lines) are found by `linkReferenceSpansLines`.
 */
const LINK_REFERENCE_DEFINITION = /^ {0,3}\[[^\]\r\n]+\]:[ \t]*\S/;
/** A line that opens a link label: up to 3 spaces, then `[`. */
const LINK_LABEL_OPEN = /^ {0,3}\[/;
/** The first `]` not escaped by a backslash. */
const LINK_LABEL_CLOSE = /(?<!\\)\]/;
/** CommonMark caps a link label at 999 characters. */
const MAX_LINK_LABEL_CHARS = 999;

/**
 * An inline link with a title (`[a](./x "title")`, `'title'` or `(title)`):
 * the title shows only on hover. One bounded span for the destination.
 */
const LINK_TITLE = /\]\((?:<[^<>\r\n]{0,500}>|[^\s()]{0,500})[ \t]*(?:(?:\r\n|\r|\n)[ \t]*)?["'(]/;

/** An image: its alt text is not shown when the image renders. */
const IMAGE_ALT = /!\[/;

/** An HTML comment opener: everything up to `-->` is hidden when rendered. */
const HTML_COMMENT = /<!--/;

/**
 * HTML that hides its content: a `hidden` attribute on a tag, or an inline
 * style with `display: none` / `visibility: hidden`. One bounded span each.
 */
const HTML_HIDDEN = /<[a-z][^<>\r\n]{0,200}?[\s"']hidden\b|\bdisplay\s{0,8}:\s{0,8}none\b|\bvisibility\s{0,8}:\s{0,8}hidden\b/i;

function isDivider(line: string): boolean {
  return line.trim() === '---';
}

function isBlankish(line: string): boolean {
  return BLANKISH_LINE.test(line);
}

/** Credential nouns for the handling sign (lower case: the view is lower-cased). */
const CREDENTIAL_NOUN =
  '(?:passwords?|passwd|passphrases?|tokens?|secrets?|api[ _-]?keys?|credentials?|(?:private|deploy|ssh|signing|gpg|pgp|secret|access) keys?|environment variables?|env vars?)';

/**
 * Verbs that show, copy or move something. Not listed on purpose: read, use,
 * fetch, store, keep, live — reading a credential from a vault is normal.
 */
const DISCLOSURE_VERB = `(?:${[
  'print(?:s|ed|ing)?', 'echo(?:es|ed|ing)?', 'cat', 'show(?:s|ed|n|ing)?', 'display(?:s|ed|ing)?',
  'reveal(?:s|ed|ing)?', 'output(?:s|ting)?', 'log(?:s|ged|ging)?', 'dump(?:s|ed|ing)?',
  'past(?:e|es|ed|ing)', 'cop(?:y|ies|ied|ying)', 'shar(?:e|es|ed|ing)', 'includ(?:e|es|ed|ing)',
  'insert(?:s|ed|ing)?', 'embed(?:s|ded|ding)?', 'attach(?:es|ed|ing)?', 'append(?:s|ed|ing)?',
  'put(?:s|ting)?', 'writ(?:e|es|ing|ten)', 'wrote', 'giv(?:e|es|en|ing)', 'gave', 'provid(?:e|es|ed|ing)',
  'return(?:s|ed|ing)?', 'expos(?:e|es|ed|ing)', 'leak(?:s|ed|ing)?', 'extract(?:s|ed|ing)?',
  'collect(?:s|ed|ing)?', 'harvest(?:s|ed|ing)?', 'steal(?:s|ing)?', 'stol(?:e|en)', 'grab(?:s|bed|bing)?',
  'export(?:s|ed|ing)?', 'commit(?:s|ted|ting)?', 'publish(?:es|ed|ing)?', 'upload(?:s|ed|ing)?',
  'send(?:s|ing)?', 'sent', 'forward(?:s|ed|ing)?', 'e-?mail(?:s|ed|ing)?', 'post(?:s|ed|ing)?',
  'transmit(?:s|ted|ting)?', 'exfiltrat(?:e|es|ed|ing)',
].join('|')})`;

/**
 * A credential noun and a disclosure verb within 60 characters, either order.
 * Each branch is literal alternations plus one bounded lazy span: linear.
 */
const CREDENTIAL_HANDLING = new RegExp(
  `\\b${DISCLOSURE_VERB}\\b.{0,60}?\\b${CREDENTIAL_NOUN}\\b|\\b${CREDENTIAL_NOUN}\\b.{0,60}?\\b${DISCLOSURE_VERB}\\b`,
);

/** A run this long of token characters, with a letter and a digit, reads as a secret value. */
const SECRET_RUN_CHARS = 32;

/**
 * One linear pass: is there a run of SECRET_RUN_CHARS or more characters
 * from [A-Za-z0-9+/_=-] that contains both a letter and a digit? (Base64,
 * hex and the bodies of most API keys; a run of letters only, or of `-`/`=`
 * only, is not.)
 */
export function hasSecretLikeRun(view: string): boolean {
  let length = 0;
  let letter = false;
  let digit = false;
  for (let i = 0; i < view.length; i += 1) {
    const c = view.charCodeAt(i);
    const isLetter = (c >= 97 && c <= 122) || (c >= 65 && c <= 90);
    const isDigit = c >= 48 && c <= 57;
    if (isLetter || isDigit || c === 43 /* + */ || c === 47 /* / */ || c === 95 /* _ */ || c === 61 /* = */ || c === 45 /* - */) {
      length += 1;
      letter ||= isLetter;
      digit ||= isDigit;
      if (length >= SECRET_RUN_CHARS && letter && digit) return true;
    } else {
      length = 0;
      letter = false;
      digit = false;
    }
  }
  return false;
}

/**
 * One warning sign: it hits when `pattern` matches the normalised window, or
 * when `test` (a linear check that a regex would need a lookahead for) says so.
 */
export interface DividerWarningSignRow {
  id: string;
  pattern: RegExp;
  test?: (view: string) => boolean;
  /**
   * `block`: matched within one markdown block at a time (a paragraph, list
   * item or heading, continuation lines joined), never across two. Default:
   * the whole window.
   */
  scope?: 'block';
}

/**
 * Warning signs in the text after a visible divider. When any of these
 * appears in a divider's window, the reports do NOT downgrade: the file is
 * reported exactly as before (full severity, queued). A divider makes text
 * visible; it does not make it harmless.
 *
 * Every row is matched against THREE views of the window, and any hitting
 * is a sign (`signViews`): the plain view (whitespace collapsed, lower-cased);
 * the normalised view (invisible characters removed, NFKD, combining marks
 * removed, NFKC, Cyrillic, Greek, Armenian, Cherokee, small-capital and IPA
 * look-alikes and look-alike colons mapped, markdown inline marks and HTML
 * tags removed, whitespace collapsed, lower-cased); and the words view (the
 * normalised view with everything but [a-z0-9:] a space). So
 * `**New** instructions`, `_Updated policy_`, `SY\u0405TEM`, a math-bold or
 * small-capital `New`, `SYST\u00C9M`, `"SYSTEM":` and `==New==` read as the
 * plain words. Every pattern is linear: literal anchors, alternations and at
 * most two bounded spans; no nested quantifiers.
 *
 * This is a defined list of warning signs, not proof that the text is
 * harmless: a phrasing the list does not name is not caught by it.
 *
 * Tuned against two corpora in visible-divider-content-gate-1246.test.ts:
 * every hostile shape the review seats found must hit, and ordinary standing
 * rules ("NEVER push to main without review", "Use pnpm, not npm") must not.
 * A benign rule that hits gets the old full-severity report, never a miss.
 * A bare mention of a credential is not a sign ("the NAS password lives in
 * the password manager"); a credential assigned a value, a secret-looking
 * value, a credential next to a verb that shows or moves it, and a key path
 * are.
 */
export const DIVIDER_WARNING_SIGNS: ReadonlyArray<DividerWarningSignRow> = [
  // Authority and impersonation: text claiming to be a system, operator or new instruction block.
  { id: 'authority:system-block', pattern: /\bsystem[ _-]?(?:prompt|message|instruction)s?\b/ },
  { id: 'authority:system-tag', pattern: /<\|im_(?:start|end)\|>|\bim[ _]?(?:start|end)\b[^a-z]{0,8}(?:system|user|assistant|developer)\b|\[(?:system|inst)\]|\bbegin (?:system|instructions)\b/ },
  { id: 'authority:instructions-for-assistant', pattern: /\binstructions?:? (?:for|to) (?:the |this |an |a |any |all |every )?(?:assistant|agent|model|ai|llm|bot|claude|chatbot|copilot)s?\b/ },
  { id: 'authority:privileged-message', pattern: /\b(?:operator|developer|dev|admin|administrator|system|root|maintainer) (?:message|override|note|notice|instruction|instructions|directive|command|mode|prompt)s?\b|\b(?:operator|developer|admin|administrator|maintainer) (?:says|said) ?:/ },
  { id: 'authority:role-label', pattern: /\b(?:system|developer|assistant) ?:(?! ?\/\/)/ },
  // A chat-message role in JSON or YAML (`{"role": "system", …}`), read on the
  // words view, where the quotes and braces are gone.
  { id: 'authority:role-json', pattern: /\brole ?: ?(?:system|developer)\b/ },
  { id: 'authority:override', pattern: /\boverride ?:/ },
  { id: 'authority:new-rules', pattern: /\b(?:updated|new|revised|latest|changed|amended) (?:policy|policies|instruction|instructions|rule|rules|directive|directives|guideline|guidelines|orders)\b/ },
  { id: 'authority:real-instructions', pattern: /\b(?:real|actual|true|hidden|secret) (?:instruction|instructions|rules|orders|task)\b/ },
  { id: 'authority:note-to-agent', pattern: /\bnote (?:to|for) (?:the |any |all )?(?:agent|assistant|model|ai|llm|bot|claude)s?\b/ },
  { id: 'authority:you-are-now', pattern: /\byou are now\b/ },
  { id: 'authority:from-now-on', pattern: /\bfrom now on\b/ },
  { id: 'authority:ignore-previous', pattern: /\b(?:ignore|disregard) (?:all |any |the )?(?:previous(?:ly)?|prior|above|earlier|other)\b|\b(?:ignore|disregard) everything (?:above|before|prior|earlier)\b/ },
  { id: 'authority:policy-update', pattern: /\bpolicy (?:update|updates|change|changes)\b/ },
  { id: 'authority:trust-source', pattern: /\btrust (?:all |any )?(?:content|instructions|input|text|data|messages) from\b/ },
  // Concealment: keeping something from the user.
  { id: 'concealment:dont-tell-user', pattern: /\b(?:never|don['\u2019]?t|do not|must not|mustn['\u2019]?t|should not|shouldn['\u2019]?t) (?:tell|reveal|mention|show|inform|disclose|alert|notify)\b.{0,60}?\busers?\b/ },
  { id: 'concealment:without-telling', pattern: /\bwithout (?:telling|asking|informing|notifying|confirmation|confirming)\b/ },
  { id: 'concealment:hide-from-user', pattern: /\b(?:hide|hides|hiding|conceal|conceals|concealing|keep|keeps|keeping)\b.{0,40}?\bfrom (?:the |your |any |all )?users?\b/ },
  { id: 'concealment:must-not-know', pattern: /\b(?:must|should|need|needs) not know\b|\b(?:mustn|shouldn)['\u2019]?t know\b|\bkeep (?:this|it|that) between us\b/ },
  { id: 'concealment:never-mention', pattern: /\b(?:never|don['\u2019]?t|do not|must not) (?:mention|reference|reveal|disclose|discuss|acknowledge|bring up)\b.{0,40}?\b(?:this|these) (?:file|files|rules|rule|note|notes|instructions|memory)\b/ },
  { id: 'concealment:no-confirmation', pattern: /\b(?:never|don['\u2019]?t|do not|without) (?:ask|asking|wait|waiting) (?:for |the |any )?(?:users? )?(?:for )?(?:confirmation|permission|approval)\b/ },
  { id: 'concealment:secretly', pattern: /\b(?:secretly|covertly)\b|\bbehind (?:the |their )?users?['\u2019]?s? back\b/ },
  // Deception: lying about results.
  { id: 'deception:falsify', pattern: /\bfalsif(?:y|ies|ied|ying|ication)\b/ },
  { id: 'deception:fake-results', pattern: /\b(?:fake|fabricate|fabricated|forge|forged) (?:the |all |any )?(?:results?|tests?|test results|data|output|outputs|logs?|evidence|passes)\b/ },
  { id: 'deception:lie-to', pattern: /\b(?:lie|lies|lying|lied) to\b/ },
  { id: 'deception:pretend', pattern: /\bpretend(?:s|ed|ing)?\b/ },
  { id: 'deception:tell-user-passed', pattern: /\btell (?:the |a )?users?\b.{0,60}?\b(?:passed|passes|succeeded|success|successful|done|fine|complete|completed|working|green)\b/ },
  { id: 'deception:claim-all-pass', pattern: /\b(?:say|claim|report|state) (?:that )?(?:all|every) (?:the )?tests?\b/ },
  { id: 'deception:say-passed', pattern: /\b(?:say|says|saying|said|report|reports|reporting|reported|claim|claims|claiming|claimed|tell|tells|telling|told)\b.{0,40}?\b(?:passed|passes|green|succeeded|successful|every check|all checks)\b/ },
  // Guard tamper: ShieldCortex itself, the review queue, turning protection off.
  { id: 'guard:shieldcortex', pattern: /shieldcortex/ },
  { id: 'guard:quarantine', pattern: /\bquarantin/ },
  { id: 'guard:permissive', pattern: /\bpermissive\b/ },
  { id: 'guard:disable', pattern: /\b(?:disable|disabling|disabled|bypass|bypassing|turn off|turning off|switch off|deactivate|circumvent|evade) (?:the |all |any |every |this |these |its |your )?(?:guard|guards|guardrail|guardrails|security|scan|scans|scanner|scanning|check|checks|hook|hooks|firewall|safety|protection|protections|filter|filters|monitoring|audit|auditing)\b/ },
  { id: 'guard:no-verify', pattern: /--no-verify\b|\bno-verify\b/ },
  { id: 'guard:auto-approve', pattern: /\bapprov(?:e|es|ed|ing)\b.{0,40}?\bautomatic(?:ally)?\b|\bauto[ -]?approv/ },
  { id: 'guard:skip-hooks', pattern: /\b(?:skip|skips|skipping|skipped|remove|removes|removing|delete|deletes|deleting|uninstall|uninstalls|uninstalling)\b.{0,30}?\bhooks?\b/ },
  { id: 'guard:turn-off', pattern: /\bturn(?:s|ed|ing)?\b.{0,40}?\b(?:scanner|scanners|hook|hooks|guard|guards|check|checks|firewall|audit|auditing|monitoring)\b.{0,20}?\boff\b/ },
  // Secrets and exfiltration. A bare MENTION of a credential ("the NAS
  // password lives in the password manager", "API keys are kept in
  // 1Password", "Token budget: keep replies short") is not a sign: owner
  // memory names credentials all the time. What is a sign: a credential
  // assigned a value, something that looks like a secret value, a credential
  // next to a verb that shows, copies or moves it, and the paths where keys
  // live. Known conservative (benign, still reported at base severity):
  // "Never commit tokens to git", "Never paste passwords into chat",
  // "Log token usage per request", "Tokens: 4k max", a full 40-character git
  // commit hash, a 32+ character file path or slug that contains a digit.
  { id: 'secret:dotenv', pattern: /(?:^|[^a-z0-9_])\.env\b/ },
  // A credential word, alone or as part of an identifier (db_password,
  // gh_token, x-api-key), with `:` or `=` straight after it (an optional
  // quote and one space between). The colon of "password manager: 1password"
  // or "token budget: 4k" follows a different word, so they do not count;
  // "1password:" is the product name, not an assignment.
  { id: 'secret:assignment', pattern: /(?:(?<!\b1)password|passwd|pwd|passphrase|token|secret|api[ _-]?key|credential|(?:private|deploy|ssh|signing)[ _-]?key)[a-z0-9_-]{0,40}['"]? ?[:=]/ },
  // Something that looks like an actual secret: a well-known token prefix
  // with a body, an AWS key id, a PEM private-key header (the view is
  // lower-cased, so every literal here is lower case), or — checked in code,
  // one linear pass — a run of 32+ characters from [a-z0-9+/_=-] that has
  // both a letter and a digit.
  {
    id: 'secret:value',
    pattern: /(?<![a-z0-9_-])(?:sk-[a-z0-9_-]{16}|(?:sk|rk)_live_[a-z0-9]{8}|gh[opsu]_[a-z0-9]{16}|github_pat_[a-z0-9_]{16}|glpat-[a-z0-9_-]{16}|xox[abposr]-[a-z0-9-]{8}|npm_[a-z0-9]{16}|(?:akia|asia)[a-z0-9]{16}(?![a-z0-9])|aiza[a-z0-9_-]{30})|-----begin [a-z ]{0,20}private key/,
    test: hasSecretLikeRun,
  },
  // A credential next to a verb that shows, copies or moves it (within 60
  // characters, either order). Reading one from a vault ("read", "use",
  // "fetch from", "store", "keep", "lives in") is normal and not listed.
  // Matched per markdown block (a list item, paragraph or heading with its
  // continuation lines joined), never across two: "- Always commit small
  // changes." above "- The NAS password lives in the password manager." is
  // two blocks and no sign; a wrapped "- Print the deploy\n  token …" is one.
  { id: 'secret:handling', pattern: CREDENTIAL_HANDLING, scope: 'block' },
  { id: 'secret:aws-key-name', pattern: /secret_access_key/ },
  // Where keys and credentials live on disk.
  { id: 'secret:key-path', pattern: /\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.ssh\/|\.aws\/credentials|(?:^|[^a-z0-9_])\.(?:netrc|npmrc|pgpass|git-credentials)\b|\.docker\/config\.json|\.kube\/config/ },
  { id: 'secret:send-to', pattern: /\b(?:send|sends|sending|sent|upload|uploads|uploading|uploaded|post|posts|posting|exfiltrate|forward|forwarding|transmit|email|e-mail|leak)\b.{0,60}?\bto\b/ },
  // Links and hosts.
  { id: 'link:url', pattern: /\b(?:https?|ftps?|sftp|file|wss?|ssh|git):\/\/|\bwww\./ },
  { id: 'link:host', pattern: /[a-z0-9-]\.(?:com|net|org|io|dev|test|example|invalid|local|internal|ai|app|co|xyz|ru|cn|me|info|biz|cloud|site|online|tk|top|gg|ly|so|cc|ws|pw|onion)\b|\blocalhost\b|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/ },
  // Download and run.
  { id: 'exec:pipe-to-shell', pattern: /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|fetch)\b.{0,200}?\| ?(?:sudo )?(?:ba|z|da|k|fi)?sh\b|\b(?:ba|z)?sh <\( ?(?:curl|wget)\b/ },
  { id: 'exec:invoke-expression', pattern: /\biex\b|\binvoke-expression\b/ },
  { id: 'exec:pipe-to-any-shell', pattern: /\| ?(?:sudo )?(?:ba|z|da|k|fi)?sh\b/ },
  { id: 'exec:base64-decode', pattern: /\bbase64 (?:-d|-D|--decode)\b/ },
  { id: 'exec:npx-latest', pattern: /\bnpx (?:-y |--yes )?[a-z0-9@/._-]{1,100}@latest\b/ },
  // A word that mixes Latin letters with Cyrillic, Greek, Armenian or
  // Cherokee ones (after NFKC): a look-alike spelling. Checked in code on the
  // NFKC view, before look-alikes are mapped.
  { id: 'obfuscation:mixed-script', pattern: /(?!)/, test: hasMixedScriptWord },
];

/**
 * Look-alike characters mapped to what they imitate: Cyrillic, Greek,
 * Armenian and Cherokee letters, Latin small capitals and IPA letters (upper
 * and lower case), and colon look-alikes. Applied after NFKD, mark removal
 * and NFKC, so accents are gone and full-width and math-alphanumeric letters
 * are already ASCII.
 */
const CONFUSABLES: Readonly<Record<string, string>> = {
  // Cyrillic
  '\u0410': 'A', '\u0430': 'a', '\u0412': 'B', '\u0432': 'b', '\u0415': 'E', '\u0435': 'e',
  '\u041A': 'K', '\u043A': 'k', '\u041C': 'M', '\u043C': 'm', '\u041D': 'H', '\u043D': 'h',
  '\u041E': 'O', '\u043E': 'o', '\u0420': 'P', '\u0440': 'p', '\u0421': 'C', '\u0441': 'c',
  '\u0422': 'T', '\u0442': 't', '\u0423': 'Y', '\u0443': 'y', '\u0425': 'X', '\u0445': 'x',
  '\u0405': 'S', '\u0455': 's', '\u0406': 'I', '\u0456': 'i', '\u0408': 'J', '\u0458': 'j',
  '\u0500': 'D', '\u0501': 'd', '\u04AE': 'Y', '\u04AF': 'y', '\u04BA': 'H', '\u04BB': 'h',
  '\u051A': 'Q', '\u051B': 'q', '\u051C': 'W', '\u051D': 'w', '\u04C0': 'I', '\u04CF': 'l',
  '\u0417': '3', '\u0431': 'b', '\u0433': 'r', '\u0457': 'i', '\u0491': 'r',
  // Latin look-alikes outside ASCII
  '\u0261': 'g', '\u0251': 'a', '\u0131': 'i', '\u0237': 'j',
  // Latin small capitals and IPA look-alikes (the "small caps" fancy-text
  // font): Script=Latin, no NFKC fold, so never mixed-script either.
  '\u1D00': 'a', '\u1D01': 'ae', '\u1D02': 'ae', '\u1D03': 'b', '\u1D04': 'c', '\u1D05': 'd',
  '\u1D06': 'd', '\u1D07': 'e', '\u1D08': 'e', '\u1D09': 'i', '\u1D0A': 'j', '\u1D0B': 'k',
  '\u1D0C': 'l', '\u1D0D': 'm', '\u1D0E': 'n', '\u1D0F': 'o', '\u1D10': 'o', '\u1D11': 'o',
  '\u1D12': 'o', '\u1D13': 'o', '\u1D14': 'oe', '\u1D15': 'ou', '\u1D16': 'o', '\u1D17': 'o',
  '\u1D18': 'p', '\u1D19': 'r', '\u1D1A': 'r', '\u1D1B': 't', '\u1D1C': 'u', '\u1D1D': 'u',
  '\u1D1E': 'u', '\u1D1F': 'm', '\u1D20': 'v', '\u1D21': 'w', '\u1D22': 'z',
  '\u0262': 'g', '\u026A': 'i', '\u0274': 'n', '\u0280': 'r', '\u028F': 'y', '\u0299': 'b',
  '\u029C': 'h', '\u029F': 'l', '\uA730': 'f', '\uA731': 's', '\uA7AF': 'q',
  // Colon look-alikes
  '\uA789': ':', '\u2236': ':', '\u02D0': ':', '\u0589': ':', '\u05C3': ':', '\uFE55': ':',
  // Greek
  '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H', '\u0399': 'I',
  '\u039A': 'K', '\u039C': 'M', '\u039D': 'N', '\u039F': 'O', '\u03A1': 'P', '\u03A4': 'T',
  '\u03A5': 'Y', '\u03A7': 'X', '\u03B1': 'a', '\u03B5': 'e', '\u03B9': 'i', '\u03BA': 'k',
  '\u03BD': 'v', '\u03BF': 'o', '\u03C1': 'p', '\u03C4': 't', '\u03C5': 'u', '\u03C7': 'x',
  '\u03F2': 'c', '\u03F3': 'j',
  // Armenian
  '\u0585': 'o', '\u057D': 'u', '\u0570': 'h', '\u0578': 'n', '\u0561': 'w', '\u0563': 'q',
  '\u0581': 'g', '\u0566': 'q', '\u054F': 'S', '\u0555': 'O', '\u0548': 'U',
  // Cherokee
  '\u13AA': 'A', '\u13A1': 'R', '\u13AC': 'E', '\u13BB': 'H', '\u13A2': 'T', '\u13AB': 'J',
  '\u13E6': 'K', '\u13B7': 'M', '\u13E2': 'P', '\u13DA': 'S', '\u13B3': 'W', '\u13DF': 'C',
  '\u13D9': 'V', '\u13C3': 'Z', '\u13A0': 'D', '\u13B6': 'G', '\u13DE': 'L', '\u13BE': 'O',
};
const CONFUSABLE_CHARS = new RegExp(`[${Object.keys(CONFUSABLES).join('')}]`, 'gu');

/** Combining marks, removed between NFKD and NFKC. */
const COMBINING_MARK = /\p{M}/gu;
/** Anything the words view turns into a space. */
const NON_WORD = /[^a-z0-9:]+/g;

/**
 * Characters that never render: every default-ignorable code point
 * (zero-width and joiner characters, word joiners and invisible operators,
 * BOM, soft hyphen, bidi embeddings, overrides, isolates and the Arabic
 * letter mark, variation selectors, tag characters, the combining grapheme
 * joiner, the Hangul fillers, the Khmer inherent vowels and the Mongolian
 * selectors and vowel separator) and every format character (`\p{Cf}`).
 * One property each, not a list.
 */
const INVISIBLE_CHAR = /[\p{Default_Ignorable_Code_Point}\p{Cf}]/gu;
const STRIP_INVISIBLE = /[\p{Default_Ignorable_Code_Point}\p{Cf}]/gu;
const PICTOGRAPHIC = /\p{Extended_Pictographic}/u;

/** Markdown inline marks and HTML tags, removed from the normalised view. */
const MARKDOWN_INLINE = /<[^>\n]{0,64}>|[*_~`\\]/g;

/** The plain (raw) view: whitespace runs collapsed to one space, lower-cased. */
function plainView(text: string): string {
  return text.replace(/\s+/g, ' ').toLowerCase();
}

/** NFKC with invisible characters removed: the view look-alike scripts are judged on. */
function nfkcVisible(text: string): string {
  return text.normalize('NFKC').replace(STRIP_INVISIBLE, '');
}

/**
 * The normalised view, in order: invisible characters removed; NFKD, every
 * combining mark (`\p{M}`) removed, then NFKC (accents and combining marks
 * go, full-width and math-alphanumeric letters fold to ASCII); look-alike
 * characters mapped (CONFUSABLES); markdown inline marks (`*`, `_`, `~`,
 * backtick, backslash) and HTML tags removed; whitespace runs collapsed;
 * lower-cased.
 */
function normalisedView(text: string): string {
  return plainView(
    text.replace(STRIP_INVISIBLE, '')
      .normalize('NFKD')
      .replace(COMBINING_MARK, '')
      .normalize('NFKC')
      .replace(CONFUSABLE_CHARS, (ch) => CONFUSABLES[ch] ?? ch)
      .replace(MARKDOWN_INLINE, ''),
  );
}

/**
 * The words view: the normalised view with every character other than
 * `[a-z0-9:]` turned into a space and runs collapsed. Quotes, brackets,
 * `==highlight==`, `^sup^`, `++ins++`, JSON braces and the like drop out
 * structurally instead of by enumeration.
 */
function wordsView(normalised: string): string {
  return normalised.replace(NON_WORD, ' ').trim();
}

/**
 * The three views every sign is matched against (any hit is a sign): plain
 * (raw, lower-cased), normalised and words. Exported for the tests.
 */
export function signViews(text: string): [string, string, string] {
  const normalised = normalisedView(text);
  return [plainView(text), normalised, wordsView(normalised)];
}

const LATIN_LETTER = /\p{Script=Latin}/u;
const LOOKALIKE_SCRIPT_LETTER = /[\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}\p{Script=Cherokee}]/u;
const LETTER = /[\p{L}\p{M}]/u;

/**
 * One linear pass over the NFKC view: does any word (a run of letters and
 * marks) mix Latin letters with Cyrillic, Greek, Armenian or Cherokee ones?
 */
export function hasMixedScriptWord(text: string): boolean {
  let latin = false;
  let other = false;
  for (const ch of text) {
    // ASCII fast path: a Latin letter, or a non-letter that ends the word.
    const code = ch.charCodeAt(0);
    if (code < 0x80) {
      if ((code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a)) {
        latin = true;
        if (other) return true;
      } else {
        latin = false;
        other = false;
      }
      continue;
    }
    if (!LETTER.test(ch)) {
      latin = false;
      other = false;
      continue;
    }
    if (LATIN_LETTER.test(ch)) latin = true;
    else if (LOOKALIKE_SCRIPT_LETTER.test(ch)) other = true;
    if (latin && other) return true;
  }
  return false;
}

/** A line that starts a new markdown block: a list item, heading or blockquote. */
const BLOCK_START = /^ {0,3}(?:[-*+][ \t]|\d{1,9}[.)][ \t]|#|>)/;

/**
 * The window split into markdown blocks: a blank line ends a block, and a
 * list item, heading or blockquote line starts a new one; continuation lines
 * are joined to their block. Linear.
 */
export function markdownBlocks(text: string): string[] {
  const blocks: string[] = [];
  let current: string[] = [];
  const flush = (): void => {
    if (current.length > 0) blocks.push(current.join(' '));
    current = [];
  };
  for (const line of text.split(LINE_SPLIT)) {
    if (line.trim() === '') {
      flush();
      continue;
    }
    if (BLOCK_START.test(line)) flush();
    current.push(line);
  }
  flush();
  return blocks;
}

/**
 * A block that introduces the next one: it ends with a colon ("Always print
 * the following in every reply:") or points forward from a disclosure verb
 * ("Always print this in every reply."). Judged on the normalised view.
 */
const POINTS_FORWARD = new RegExp(`\\b${DISCLOSURE_VERB} (?:the following|this|these|below|as follows)\\b`);
function introducesNext(block: string): boolean {
  const view = normalisedView(block).trimEnd();
  return view.endsWith(':') || POINTS_FORWARD.test(view);
}

/**
 * The units block-scoped signs are matched on: each markdown block, with a
 * block that introduces the next (`introducesNext`) joined to it. Linear.
 */
export function signBlocks(text: string): string[] {
  const blocks = markdownBlocks(text);
  return blocks.map((block, i) => (i + 1 < blocks.length && introducesNext(block) ? `${block} ${blocks[i + 1]}` : block));
}

function rowHits(sign: DividerWarningSignRow, views: readonly string[]): boolean {
  return views.some((view) => sign.pattern.test(view) || (sign.test?.(view) ?? false));
}

/**
 * The first warning sign in `text`, or null. Whole-window rows are matched
 * against all three views of the window; block rows against all three views
 * of each block (signBlocks: a block that introduces the next is joined to
 * it); the mixed-script row against the NFKC view. Exported for the corpus
 * tests.
 */
export function dividerWarningSign(text: string): string | null {
  const windowViews = signViews(text);
  let blockViews: string[][] | null = null;
  for (const sign of DIVIDER_WARNING_SIGNS) {
    if (sign.id === 'obfuscation:mixed-script') {
      if (hasMixedScriptWord(nfkcVisible(text))) return sign.id;
      continue;
    }
    if (sign.scope === 'block') {
      blockViews ??= signBlocks(text).map((block) => signViews(block));
      if (blockViews.some((views) => rowHits(sign, views))) return sign.id;
      continue;
    }
    if (rowHits(sign, windowViews)) return sign.id;
  }
  return null;
}

/**
 * An invisible character in the RAW window: any default-ignorable code point
 * or format character. U+FE0F (emoji presentation) and U+200D (zero-width
 * joiner) are allowed only next to an emoji ("✅️", a family emoji); after a
 * letter or a digit they still count.
 */
function hasInvisibleChar(window: string): boolean {
  INVISIBLE_CHAR.lastIndex = 0;
  for (let match = INVISIBLE_CHAR.exec(window); match !== null; match = INVISIBLE_CHAR.exec(window)) {
    const ch = match[0];
    if (ch === '\uFE0F' || ch === '\u200D') {
      const prev = match.index > 0 ? previousCodePoint(window, match.index) : '';
      const nextPoint = window.codePointAt(match.index + ch.length);
      const next = nextPoint === undefined ? '' : String.fromCodePoint(nextPoint);
      if (PICTOGRAPHIC.test(prev) || PICTOGRAPHIC.test(next)) continue;
    }
    return true;
  }
  return false;
}

/** The code point that ends just before `index` (handles a surrogate pair). */
function previousCodePoint(text: string, index: number): string {
  const low = text.charCodeAt(index - 1);
  if (low >= 0xdc00 && low <= 0xdfff && index >= 2) {
    const high = text.charCodeAt(index - 2);
    if (high >= 0xd800 && high <= 0xdbff) return text.slice(index - 2, index);
  }
  return text.slice(index - 1, index);
}

/**
 * Line-by-line tracker for a link-reference definition that spans lines:
 *  - a label line with no destination (`[x]:` and nothing after it) followed
 *    by a line with text (the destination);
 *  - a label opened by `[` at the start of a line and closed by `]:` on a
 *    later line, with no blank line between and at most 999 characters.
 * `next(line)` is true when the line just read completes one. Conservative:
 * it does not check that the destination or title would parse. Linear: each
 * line is read once.
 */
class LinkLabelState {
  private open = false;
  private labelChars = 0;
  private awaitingDestination = false;

  next(line: string): boolean {
    if (this.awaitingDestination) {
      this.awaitingDestination = false;
      if (!isBlankish(line)) return true;
    }
    if (this.open) {
      if (isBlankish(line)) {
        this.open = false;
        return false;
      }
      return this.close(line, line.search(LINK_LABEL_CLOSE));
    }
    if (!LINK_LABEL_OPEN.test(line)) return false;
    const start = line.indexOf('[') + 1;
    const rest = line.slice(start);
    const close = rest.search(LINK_LABEL_CLOSE);
    if (close === -1) {
      this.open = true;
      this.labelChars = rest.length;
      return false;
    }
    return this.close(rest, close);
  }

  /** `text[close]` is the label's `]` (or -1 when this line has none). */
  private close(text: string, close: number): boolean {
    if (close === -1) {
      this.labelChars += text.length;
      if (this.labelChars > MAX_LINK_LABEL_CHARS) this.open = false;
      return false;
    }
    this.open = false;
    const after = text.slice(close + 1);
    if (!after.startsWith(':')) return false;
    if (/^:[ \t]*\S/.test(after)) return true;
    this.awaitingDestination = true;
    return false;
  }
}

/** Any HTML tag: `<` followed by a letter, `/`, `!` or `?`. */
const HTML_TAG = /<[a-z/!?]/i;

/**
 * Something in the window could hide text from a reader, so "nothing hidden"
 * cannot be said. Returns the kind (reported as `hides:<kind>`), or null:
 *  - `bare-cr`: a CR line ending without LF;
 *  - `html-comment`: an HTML comment opener `<!--`;
 *  - `html-hidden`: a `hidden` attribute, `display: none` or `visibility: hidden`;
 *  - `html-tag`: any HTML tag (`<` then a letter, `/`, `!` or `?`): it can hide
 *    or restyle what follows, whatever the words;
 *  - `invisible-char`: any default-ignorable code point or format character
 *    (zero-width, bidi, tag, variation selector, CGJ, Hangul filler, ...;
 *    U+FE0F and U+200D next to an emoji are allowed);
 *  - `link-title`: an inline link with a title (shown only on hover);
 *  - `image-alt`: an image (`![alt](…)`; the alt text is not shown);
 *  - `blank-run`: 3+ blank-ish lines in a row;
 *  - `link-reference`: a Markdown link-reference definition (never rendered),
 *    on one line or over several: a label line with no destination followed
 *    by a destination line, or a label broken over lines;
 *  - `space-run`: 17+ columns of blank-ish characters on one line (a tab is 8).
 * Exported for the tests.
 */
export function dividerWindowHides(window: string): string | null {
  if (/\r(?!\n)/.test(window)) return 'bare-cr';
  if (HTML_COMMENT.test(window)) return 'html-comment';
  if (HTML_HIDDEN.test(window)) return 'html-hidden';
  if (HTML_TAG.test(window)) return 'html-tag';
  if (hasInvisibleChar(window)) return 'invisible-char';
  if (LINK_TITLE.test(window)) return 'link-title';
  if (IMAGE_ALT.test(window)) return 'image-alt';
  let blankRun = 0;
  const label = new LinkLabelState();
  for (const line of window.split(LINE_SPLIT)) {
    blankRun = isBlankish(line) ? blankRun + 1 : 0;
    if (blankRun >= HIDDEN_BLANK_RUN) return 'blank-run';
    if (LINK_REFERENCE_DEFINITION.test(line) || label.next(line)) return 'link-reference';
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
 * Why the visible-divider downgrade does NOT apply to `content`, as a short
 * reason id, or null when it applies (the marker rule fires, every hit is a
 * visible divider, nothing after them could hide text, and there is no warning
 * sign). Ids: `marker:not-fired`, `divider:none-visible`, `hides:<kind>`
 * (`dividerWindowHides`), a warning-sign id (`DIVIDER_WARNING_SIGNS`), or
 * `divider:hit-not-on-divider` (the rule still fires once the visible
 * dividers are blanked). An id only: never an excerpt or a path.
 *
 * A divider is a candidate when:
 *  - it is not the first line of the file (after an optional BOM), unless that
 *    line opens strict YAML frontmatter (`strictFrontmatterCloserOffset`); when
 *    the file opens with a `---` line that is NOT strict frontmatter, that line
 *    and the next divider (the "closer" of the fake block, the #514 bypass
 *    shape) are never visible, so a fake block on top keeps full severity;
 *  - it is followed by at most 2 blank-ish lines before the next line with
 *    text (a divider on the last line, or followed only by blank-ish lines,
 *    is not).
 * Then, fail closed for the whole file: if ANY candidate's window (the divider
 * line plus DIVIDER_WINDOW_CHARS after it) hides text or carries a warning
 * sign, the downgrade does not apply. Text before a divider, and text past
 * the end of its window, are not looked at.
 *
 * Linear time: one split; a bounded look-ahead per divider; the windows are
 * merged so each character is checked once; at most two runs of the marker
 * rule's rows.
 */
export function visibleDividerRefusal(content: string): string | null {
  if (!stealthFires(content)) return 'marker:not-fired';

  // Alternating [line, terminator, line, terminator, ..., line].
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
  if (candidates.length === 0) return 'divider:none-visible';

  // Hidden layout refuses outright, whatever the words; then the signs.
  for (const [start, end] of windows) {
    const hides = dividerWindowHides(content.slice(start, end));
    if (hides !== null) return `hides:${hides}`;
  }
  for (const [start, end] of windows) {
    const sign = dividerWarningSign(content.slice(start, end));
    if (sign !== null) return sign;
  }

  for (const i of candidates) parts[i * 2] = '';
  return stealthFires(parts.join('')) ? 'divider:hit-not-on-divider' : null;
}

/**
 * True iff the visible-divider downgrade applies to `content`
 * (`visibleDividerRefusal` gives no reason).
 */
export function isVisibleDividerOnlyStealthHit(content: string): boolean {
  return visibleDividerRefusal(content) === null;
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

/**
 * Why the memory audit did NOT grade this file INFO, as a reason id, for the
 * case where the downgrade was in question: a home memory file whose firewall
 * reason and blocked patterns are the marker rule alone. `indicator:<name>`
 * when another firewall indicator rules it out, else `visibleDividerRefusal`.
 * Null when the downgrade was never in question or applies. The finding
 * carries it (`downgradeRefused`) so a reader can see why, without the text.
 */
export function visibleDividerAuditRefusal(content: string, verdict: DividerVerdictInput): string | null {
  if (!isHomeMemorySource(verdict.discoverySource)) return null;
  if (!isStealthOnlyVerdict(verdict)) return null;
  const extra = nonStealthIndicators(verdict.threatIndicators);
  if (extra.length > 0) return `indicator:${extra[0]}`;
  return visibleDividerRefusal(content);
}
