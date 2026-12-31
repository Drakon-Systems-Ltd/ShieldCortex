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
/** The description limit of a current OpenClaw host. Any other keeps the one-line card. */
export const PHONE_DESCRIPTION_MAX = 512;

/** Format characters and unpaired surrogates, which the host spells out before it measures a card. */
export const HOST_SPELLS = /[\p{Cf}\p{Cs}]/u;

/**
 * One thing the card can say.
 *   effect   something the call does. It keeps a line, or at least its name.
 *   detail   more about an effect that has a line: an extra target.
 *   general  a repeat, or what could not be told.
 */
export interface Finding {
  text: string;
  kind: 'effect' | 'detail' | 'general';
  /** Its name on the "Also" line. Without one it can only be counted. */
  short?: string;
  /** What the one-line card says for the same fact, in its own words. */
  states?: readonly string[];
  /** The call's own action: never shortened to a name. */
  pinned?: boolean;
}

/** Something the one-line card says. With a `key` its words are not enough: a
 *  finding must state that key. */
export type Fact = string | { text: string; key: string };

export interface PhoneCard {
  /** The claim, or that there was none. At most `PHONE_TITLE_MAX`. */
  title: string;
  /** Every finding, in the order the card shows them. */
  findings: string[];
  /** One or two worst cases, the most serious first. */
  worst: string[];
  /** Box and session, for a last line when there is room. */
  place: string;
  /** The description's lines, in at most `PHONE_DESCRIPTION_MAX`. */
  long: string[];
  /** What the one-line card says that `long` does not, in that card's words.
   *  A channel that would show any of it sends the one-line card instead. */
  unstated: string[];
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
  // The host writes such a character out in up to nine, which could take the title over its limit.
  if (HOST_SPELLS.test(shown)) return wants;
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
/** Where it goes: reads best first, unless more than one serious thing was found. */
export const CONNECTS = 'It connects to another computer';

/** Effects, then details, then what is general. Within a kind the order given stays. */
const byKind = (findings: readonly Finding[]): Finding[] => (['effect', 'detail', 'general'] as const).flatMap((kind) => findings.filter((f) => f.kind === kind));

/**
 * The description, filled by characters and not by a count of findings. What is
 * given up for room, one thing at a time and always in this order: box and
 * session, the second worst case, general and repeated lines, details, then the
 * least serious effect. An effect that loses its line is still named, on one
 * line; only when the names do not fit either is it counted.
 */
export function layoutPhoneCard(card: { findings: readonly Finding[]; worst: readonly string[]; place: string }): { lines: string[]; stated: string[] } {
  const inOrder = byKind(card.findings);
  const goes = [...inOrder].reverse().filter((f) => !f.pinned);
  const fit = (gone: number, unnamed: number, worst: number, place: boolean) => {
    const out = new Set(goes.slice(0, gone));
    const shown = inOrder.filter((f) => !out.has(f));
    const named = inOrder.filter((f) => out.has(f) && f.short);
    const kept = named.slice(0, named.length - unnamed);
    const more = out.size - kept.length;
    const lines = [
      PHONE_FOUND, ...shown.map((f) => `• ${f.text}`), ...(kept.length > 0 ? [`• Also: ${kept.map((f) => f.short).join(', ')}`] : []),
      ...(more > 0 ? [`• and ${more} more finding${more === 1 ? '' : 's'}`] : []), '',
      PHONE_WORST, ...card.worst.slice(0, worst).map((w) => `• ${w}`), '',
      ...PHONE_ASK, ...(place && card.place ? ['', card.place] : []),
    ];
    return { lines, stated: [...shown, ...kept].flatMap((f) => f.states ?? []), fits: lines.join('\n').length <= PHONE_DESCRIPTION_MAX, left: kept.length };
  };
  let card512 = fit(0, 0, 2, true);
  if (!card512.fits) card512 = fit(0, 0, 2, false);
  for (let gone = 0; gone <= goes.length && !card512.fits; gone += 1) card512 = fit(gone, 0, 1, false);
  // What is left then is the call's own action, which is bounded, and names.
  for (let unnamed = 1; !card512.fits && card512.left > 0; unnamed += 1) card512 = fit(goes.length, unnamed, 1, false);
  return { lines: card512.lines, stated: card512.stated };
}

/** `required` is what the one-line card says, in that card's own words. A line
 *  states it when it is made to, or has the same words. */
export function phoneCard(title: string, findings: readonly Finding[], worst: string[], place: string, required: readonly Fact[] = []): PhoneCard {
  const { lines, stated } = layoutPhoneCard({ findings, worst, place });
  const said = new Set(stated);
  const text = lines.join('\n').toLowerCase();
  return { title, findings: byKind(findings).map((f) => f.text), worst, place, long: lines, unstated: required.filter((r) => (typeof r === 'string' ? !said.has(r) && !text.includes(r.toLowerCase()) : !said.has(r.key))).map((r) => (typeof r === 'string' ? r : r.text)) };
}
