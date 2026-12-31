/**
 * ShieldCortex — the approval card as it is read on a phone (#648, #875).
 *
 *   title         The agent's CLAIM, attributed and quoted. Never a finding.
 *   description   What ShieldCortex found, the worst case, what to press.
 *
 * Two rules shape this file. The claim is hostile input: it is checked for
 * credentials, made inert and clipped, and it is only ever in the title, so it
 * cannot take room from a finding or stand in for one. And a request over the
 * host's length limit is rejected, so the card never arrives: a card that is
 * too long loses whole lines in one fixed order, never part of a sentence.
 *
 * Pure text: approval-card.ts derives the facts and hands them over, so this
 * file imports nothing from it.
 */

export const PHONE_TITLE_MAX = 80;
/** The description limit of a host that says nothing about itself. */
export const PHONE_DESCRIPTION_MAX = 256;
/** The description limit of a current OpenClaw host. */
export const PHONE_DESCRIPTION_MAX_LONG = 512;

export interface PhoneCard {
  /** The claim, or that there was none. At most `PHONE_TITLE_MAX`. */
  title: string;
  /** Every finding, the one to keep longest first. */
  findings: string[];
  /** One or two worst cases, the most serious first. */
  worst: string[];
  /** Box and session, for a last line when there is room. */
  /** How many findings, from the first, belong together: the last to be given up. */
  keep?: number;
  place: string;
  /** The description's lines for a 512-character host, and for any other. */
  long: string[];
  short: string[];
}

// ── The claim ───────────────────────────────────────────────────────────────

/** Anything that reads as a double quote: it could close the claim's quotes. */
const DOUBLE_QUOTES = /["\u00ab\u00bb\u02ba\u02dd\u02ee\u05f4\u030b\u030e\u201c-\u201f\u2033\u2034\u2036\u2037\u2057\u275d\u275e\u2760\u2e42\u3003\u300c-\u300f\u301d-\u301f\uff02\u{1f676}-\u{1f678}]/gu;
const SINGLE_QUOTE_RUN = /['`\u00b4\u02b9\u02bb\u02bc\u2018-\u201b\u2032\u2035]{2,}/gu;
/** Emoji and bullets: the card's own headings are made of these. */
const CARD_MARKS = /[\p{Extended_Pictographic}\u{1f3fb}-\u{1f3ff}\u{1f1e6}-\u{1f1ff}\u20e3\ufe0e\ufe0f\u2022\u2023\u2043\u2219\u25a0-\u25ff\u00b7]\u200d?/gu;

/** What the claim reads as with every mark out, so one cannot split a key. */
const bare = (text: string) => text.replace(/[^\p{L}\p{N}\s_.:=/+-]/gu, '');

/**
 * The claim with nothing left in it that a chat app would act on: Markdown,
 * HTML, links, mentions, bot commands, quotes, headings and bullets. `flatten`
 * is the card's own (line breaks to spaces, hidden characters shown by number).
 * A mark that names and paths are made of is swapped for its inert twin, not
 * taken out: `~/build` and `*.log` must not turn into something else.
 */
export function inertClaim(raw: string, flatten: (text: unknown) => string): string {
  return flatten(raw.replace(DOUBLE_QUOTES, "'").normalize('NFKC').replace(DOUBLE_QUOTES, "'").replace(CARD_MARKS, ' '))
    .replace(/</g, '‹').replace(/>/g, '›')
    .replace(/\[/g, '(').replace(/\]/g, ')')
    .replace(/&/g, '+').replace(/@/g, '(at)')
    .replace(/\*/g, '\u2217').replace(/~/g, '\u223c').replace(/[`\\|]/g, ' ')
    // Inside a word an underscore is part of a name; at its edge it is Markdown.
    .replace(/(?<![\p{L}\p{N}])_+|_+(?![\p{L}\p{N}])/gu, ' ')
    .replace(/[#$](?=\p{L})/gu, '')
    .replace(/:\/+/g, ': ')
    // `name.tld` is a link and `/word` a command in several chat apps.
    .replace(/\.(?=\p{L})/gu, '\u2024')
    .replace(/(^|[^\p{L}\p{N}])\/+(?=[\p{L}\p{N}])/gu, '$1\u2215')
    .replace(/(\p{M}{2})\p{M}+/gu, '$1')
    .replace(SINGLE_QUOTE_RUN, "'")
    .replace(/\s+/g, ' ').trim();
}

/** `text` in `max` characters, cut at a word where one is near. Never splits a
 *  character made of two code units. */
function clipClaim(text: string, max: number): string {
  if (text.length <= max) return text;
  let cut = '';
  for (const c of text) {
    if (cut.length + c.length > max - 1) break;
    cut += c;
  }
  const word = cut.lastIndexOf(' ');
  return `${(word > max / 2 ? cut.slice(0, word) : cut).trimEnd()}…`;
}

const MAX_NAME = 24;
/** Words of the card itself, with the spaces and marks out. */
const CARD_WORDS = /sh[i1l]e[l1i]dcortex|act[i1l][o0]nguard|worstcase|expectingthis|allow(?:it|once)|denyit/;

/**
 * A name for the title from the operator's own config, or null for one that is
 * not usable: empty, secret-shaped, or reading like ShieldCortex or a part of
 * the card. It is made inert like the claim, then held to what names are made of.
 */
export function safeAgentName(raw: unknown, flatten: ClaimInput['flatten'], gate: ClaimInput['gate']): string | null {
  if (typeof raw !== 'string' || !raw.trim() || gate(raw) !== raw) return null;
  const name = inertClaim(raw, flatten).replace(/[^\p{L}\p{M}\p{N} .'_\u2024-]/gu, ' ').replace(/\s+/g, ' ').trim();
  if (!/\p{L}/u.test(name) || gate(name) !== name || gate(bare(name)) !== bare(name)) return null;
  // Latin letters mixed with their Greek or Cyrillic twins spell a word that is not there.
  if (/\p{Script=Latin}/u.test(name) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(name)) return null;
  // Read as the eye does: hidden characters out, digits standing in for letters.
  const word = raw.normalize('NFKD').toLowerCase().replace(/0/g, 'o').replace(/3/g, 'e').replace(/5/g, 's').replace(/[^\p{L}\p{N}]/gu, '');
  return CARD_WORDS.test(word) ? null : clipClaim(name, MAX_NAME);
}

export interface ClaimInput {
  /** From the host, never from the tool input. */
  agent: string;
  /** What the call is, in fixed words: "run a command". */
  wants: string;
  /** Whether this kind of call has a place for a description at all. */
  describable: boolean;
  /** The agent's own words, as received. */
  claim: unknown;
  flatten: (text: unknown) => string;
  /** The whole-line credential gate: the text back, or why it is withheld. */
  gate: (text: string) => string;
}

/** The title line. The claim meets the gate as received and again as it will
 *  read, because taking marks out can join a split key. Both before the clip. */
export function phoneTitle(c: ClaimInput): string {
  const wants = `${c.agent} wants to ${c.wants}`;
  if (!c.describable) return wants;
  const none = `${wants}. It gave no description`;
  if (typeof c.claim !== 'string' || !c.claim.trim()) return none;
  const withheld = (why: string) => `${c.agent}'s description is withheld: ${/too long/.test(why) ? 'too long to check' : 'looks like a secret'}`;
  const received = c.gate(c.claim);
  if (received !== c.claim) return withheld(received);
  const shown = inertClaim(c.claim, c.flatten);
  if (!/[\p{L}\p{N}]/u.test(shown)) return none;
  for (const text of [shown, bare(shown)]) {
    const again = c.gate(text);
    if (again !== text) return withheld(again);
  }
  const lead = `${c.agent} says: "`;
  return `${lead}${clipClaim(shown, PHONE_TITLE_MAX - lead.length - 1)}"`;
}

// ── The worst case ──────────────────────────────────────────────────────────

/** One plain phrase per family of signals, the most serious first. The order
 *  also ranks the findings, so the most serious one is the last to go. */
const WORST_CASES: ReadonlyArray<readonly [string, readonly string[]]> = [
  ['ShieldCortex gets switched off', ['disable-action-guard', 'touch-guard-config']],
  ['Something gets approved without you', ['touch-approval-store', 'touch-decisions-ledger']],
  ['Someone else controls this computer', ['reverse-shell']],
  ['Your passwords or keys are exposed', ['secret-egress', 'secret-egress-fold', 'env-credential-egress', 'credential-access', 'touch-sensitive-path']],
  ['A whole disk is erased', ['format-filesystem', 'raw-disk-write', 'redirect-to-block-device', 'disk-partition-tool', 'shred-device', 'dd-overwrite']],
  ['This computer stops working', ['delete-root-or-home', 'delete-critical-path', 'recursive-perms-on-root', 'recursive-perms-system-dir', 'fork-bomb']],
  ['A database or cloud service is lost', ['destroy-data-or-infra']],
  ['Hidden or unknown code runs here', ['known-malicious-package', 'pipe-download-to-shell', 'pipe-download-stdin-exec', 'pipe-download-module-exec', 'decode-pipe-to-shell', 'shell-injection', 'write-content-catastrophic']],
  ['Files are deleted for good', ['recursive-force-delete', 'recursive-find-delete', 'file-delete', 'filesystem-destructive', 'destructive-filesystem', 'truncate-to-zero']],
  ['Private data leaves this computer', ['external-egress', 'network-egress', 'data-exfiltration']],
  ['Work saved in git is lost', ['git-force-push', 'force-push', 'force-push-invocation', 'git-delete-branch']],
  ['Code nobody checked runs here', ['registry-code-exec', 'opaque-script-invocation', 'opaque-script', 'untrusted-script', 'opaque-command-substitution',
    'write-content-dangerous', 'package-vetting', 'package-advisory', 'package-new-version', 'package-install-hook', 'package-source-only',
    'package-check-unavailable', 'install-package-global', 'install-package', 'local-package-install', 'write-content-scanned']],
  ['It changes the whole computer', ['privilege-escalation']],
  ["This computer's network opens up", ['modify-network-firewall']],
  ['The agent keeps following a bad rule', ['memory-directive']],
  ['Something keeps running on its own', ['modify-shell-startup', 'modify-scheduler', 'persistence-risk']],
  ['The wrong people can open files', ['change-permissions']],
  ['Something you rely on stops', ['stop-process-or-service', 'service-restart', 'openclaw-process-mutate']],
  ['Files are changed or lost', ['move-or-copy', 'wipe-history-or-logs']],
  ['Work in git is changed', ['git-mutate']],
  ["It clashes with another agent's work", ['session-lease', 'held', 'frozen', 'unknown']],
];
export const WORST_CASE_FALLBACK = 'It does something you did not want';
const FAMILY: ReadonlyMap<string, number> = new Map(WORST_CASES.flatMap(([, ids], i) => ids.map((id) => [id, i] as const)));

/** How serious a signal's family is: 0 is the most. */
export const signalSeverity = (id: string): number => FAMILY.get(id) ?? WORST_CASES.length;

/** Rights are a means: what they are used for says more, whenever it is known. */
const GENERIC_FAMILY = signalSeverity('privilege-escalation');

/** At most two worst cases, the most serious first and the generic one last. */
export function worstCases(signals: readonly string[]): string[] {
  const families = [...new Set(signals.map(signalSeverity))].sort((a, b) => Number(a === GENERIC_FAMILY) - Number(b === GENERIC_FAMILY) || a - b).filter((i) => i < WORST_CASES.length);
  return families.length > 0 ? families.slice(0, 2).map((i) => WORST_CASES[i][0]) : [WORST_CASE_FALLBACK];
}

// ── The description ─────────────────────────────────────────────────────────

export const PHONE_FOUND = '🔎 ShieldCortex found';
export const PHONE_WORST = '⚠️ Worst case';
export const PHONE_ASK: readonly string[] = ['👉 Were you expecting this?', '• Yes: allow it once', '• No, or not sure: deny it'];
export const PHONE_ASK_SHORT: readonly string[] = ['👉 Expected? Allow once. Not sure? Deny'];
/** A finding that is about where, so it reads best first when it is shown. */
export const CONNECTS = 'It connects to another computer';
const MAX_FINDINGS = 4;
/** How many of them a host that takes 256 characters is shown. */
const MAX_FINDINGS_SHORT = 3;

/** What is given up for room, one step at a time and always in this order:
 *  box and session, the second worst case, the fourth and third findings, the blank lines,
 *  the long question, the second finding. The first finding, the count of the
 *  others, the first worst case and what to press are on every card. The count
 *  says "findings" where that costs no line. */
const STEPS: ReadonlyArray<{ findings: number; worst: number; place?: true; blank?: true; ask?: true }> = [
  { findings: MAX_FINDINGS, worst: 2, place: true, blank: true, ask: true },
  { findings: MAX_FINDINGS, worst: 2, blank: true, ask: true },
  { findings: MAX_FINDINGS, worst: 1, blank: true, ask: true },
  { findings: 3, worst: 1, blank: true, ask: true },
  { findings: 2, worst: 1, blank: true, ask: true },
  { findings: 2, worst: 1, ask: true },
  { findings: 2, worst: 1 },
  { findings: 1, worst: 1 },
];

/** The description's lines in at most `max` characters, joined by a line break.
 *  `last` is a line that is never given up (the terminal's short code). */
export function layoutPhoneCard(card: Pick<PhoneCard, 'findings' | 'worst' | 'place' | 'keep'>, max: number, last?: string): string[] {
  let lines: string[] = [];
  const keep = card.keep ?? 0;
  // Findings that only make sense together outlast the blank lines and the long question.
  const steps: typeof STEPS = keep < 3 ? STEPS
    : [...STEPS.filter((s) => s.findings >= keep), { findings: keep, worst: 1, ask: true }, { findings: keep, worst: 1 }, ...STEPS.filter((s) => s.findings < keep)];
  for (const s of steps) {
    const chosen = card.findings.slice(0, max > PHONE_DESCRIPTION_MAX ? s.findings : Math.min(s.findings, MAX_FINDINGS_SHORT));
    const shown = chosen.includes(CONNECTS) ? [CONNECTS, ...chosen.filter((f) => f !== CONNECTS)] : chosen;
    const more = card.findings.length - shown.length;
    const gap = s.blank ? [''] : [];
    const tail = [...(s.place && card.place ? [card.place] : []), ...(last ? [last] : [])];
    const build = (counted: string): string[] => [
      PHONE_FOUND, ...shown.map((f) => `• ${f}`), ...(more > 0 ? [`• and ${more} more${counted}`] : []), ...gap,
      PHONE_WORST, ...card.worst.slice(0, s.worst).map((w) => `• ${w}`), ...gap,
      ...(s.ask ? PHONE_ASK : PHONE_ASK_SHORT), ...(tail.length > 0 ? [...gap, ...tail] : []),
    ];
    lines = build(more === 1 ? ' finding' : ' findings');
    if (lines.join('\n').length > max) lines = build('');
    if (lines.join('\n').length <= max) return lines;
  }
  // Not reached by any card the builder makes (pinned by test): findings and worst cases are bounded.
  return [`${lines.join('\n').slice(0, max - 1)}…`];
}

export function phoneCard(title: string, findings: string[], worst: string[], place: string, keep?: number): PhoneCard {
  const parts = { findings, worst, place, ...(keep ? { keep } : {}) };
  return { title, ...parts, long: layoutPhoneCard(parts, PHONE_DESCRIPTION_MAX_LONG), short: layoutPhoneCard(parts, PHONE_DESCRIPTION_MAX) };
}
