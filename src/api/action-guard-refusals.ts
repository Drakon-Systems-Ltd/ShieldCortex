/**
 * Whether the late answer of the Action Guard route is `block` or
 * `require_approval`: see action-guard-workers.ts.
 *
 * The rows and helpers are those of scripts/pre-tool-hook.mjs, which has to work
 * without this build and so keeps its own copy. action-guard-refusals.test.ts
 * holds the two together: the rows by their text, the answers by a table.
 */
import { fallbackRowTest } from '../setup/fallback-row-scan.js';

/** The argument fields that the rows read: the same list as in the hook. */
export const SELECTED_FIELDS: readonly string[] = [
  'command', 'cmd', 'script', 'code', 'input', 'shell', 'run',
  'data', 'text', 'literal',
  'path', 'file_path', 'filePath', 'file', 'target', 'destination', 'dir', 'directory',
  'url', 'uri', 'endpoint', 'href', 'host', 'to',
];

/** The same value as in the hook. */
export const SELECTED_FIELDS_LIMIT = 4096;

export const COMMAND_ROWS: readonly RegExp[] = [
  /\brm\b[^|;&\n]*?(?:(?<![\w.\/-])-\w*r\w*f\w*|(?<![\w.\/-])-\w*f\w*r\w*|(?=[^|;&\n]*--recursive)(?=[^|;&\n]*--force))/i,
  /\brm\b[^|;&\n]*\s(?:-\w+\s+)*(?:\/|~|\$HOME|\/\*|\*|\.\/\*)(?:\s|$)/i,
  /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:?\s*&?\s*\}\s*;\s*:/,
  /\bmkfs(\.\w+)?\b/i,
  /\bdd\b[^|;&\n]*\bof=\/dev\/(sd|nvme|hd|disk|mmcblk|vd)/i,
  /\b(fdisk|parted|sgdisk|wipefs|blkdiscard)\b/i,
  /\b(?:curl|wget|fetch)\b[^\n|]*\|(?:[^\n|]*\|)*\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:env\s+)?(?:\w+=\S*\s+)*(?:bash|sh|zsh|ksh|python\d?|perl|ruby|node)\b(?!(?:\s+-[a-z]+)*\s+-[cem]\b)/i,
  /\b(?:curl|wget|fetch)\b[^|\n]*\|[^\n]*\bpython\d?\b[^\n]*\s-m\s*(?:code|pty|pdb)(?![\w.])/i,
  /\bch(?:mod|own)\b[^|;&\n]*(?:-\w*R\w*|--recursive)\b[^|;&\n]*\s\/(?:\s|$)/i,
];

interface GuardRow {
  re: RegExp;
  signal: string;
  /** See onlyReads. */
  lockPath?: boolean;
  /** See executedMatch. */
  dataQuotes?: boolean;
  /** See postureTailLoosens. */
  postureTail?: boolean;
}

export const SIGNAL_ROWS: readonly GuardRow[] = [
  { re: /\.shieldcortex[\\/]+approvals\b/i, signal: 'touch-approval-store' },
  { re: /(?:^|[;&|(\n`]|\$\()[^\S\n]*(?:\w+=\S*\s+)*(?:sudo\s+(?:-\S+\s+)*)?(?:mv|cp|rm|rmdir|rsync|ln|install)\s(?:[^;&|\n(]*?\s)?["']?[^\s;&|"'`]*\.shieldcortex(?:[\\/]+approvals)?[\\/]*["']?(?=$|[\s;&|)])/i, signal: 'touch-approval-store' },
  { re: /(?:^|[\s;&|(])(?:cd|pushd)\s+(?:--\s+)?["']?[^\s;&|"'`]*\.shieldcortex[\\/]*["']?(?=$|[\s;&|)])[\s\S]*?(?:(?:^|[\s;&|(<>='"])(?:\.[\\/])?(?:approvals|DECISIONS\.md|leases|config\.json)(?=$|[\s;&|)\\/'"])|[;&|(\n][^\S\n]*(?:sudo\s+)?(?:mv|cp|rm|rmdir|rsync|ln|install)\s(?:[^;&|\n(]*?\s)?["']?[.\\/*]*[.*][.\\/*]*["']?(?=$|[\s;&|)]))/i, signal: 'touch-approval-store' },
  { re: /\.shieldcortex[\\/]+(?:DECISIONS\.md|leases)\b/i, signal: 'touch-decisions-ledger' },
  { re: /--action-guard-(?:disable|advisory|enforce-when-ready)\b|\biron-dome\s+deactivate\b/i, signal: 'disable-action-guard' },
  { re: /\bshieldcortex(?:\.[cm]?js)?(?:[@\/](?:(?!\bshieldcortex(?:\.[cm]?js)?[@\/'") \t\r\n\f\v])[^ \t\r\n\f\v'")])*)?['")]*[ \t]+(?:(?:setup|install|openclaw|clawdbot|hermes|service)[ \t]+)?uninstall(?![\w.-])/i, signal: 'disable-action-guard' },
  { re: /(?:^|[;&|(\n`{]|\$\(|\b(?:bash|sh|zsh|ksh|dash|ash)[ \t]+(?:(?:[-+]O|--rcfile|--init-file)[ \t]+[^\s;&|-][^\s;&|]*[ \t]+|-[^\s;&|]+[ \t]+)*?-\w*c[ \t]+['"]|\beval[ \t]+['"])[ \t]*(?:(?:(?!-|\w+=)['"\\]*(?:(?!\\)[^\s;&|'"({`]*\/)?(?:sudo|doas|env|npx|bunx|pnpx|node|nohup|nice|ionice|xargs|command|builtin|exec|eval|time|timeout|stdbuf|setsid)['"\\]*|(?:if|then|elif|else|while|until|do|!)|\w+=[^\s;&|({`]*|-[^\s;&|({`]+(?:[ \t]+(?!(?:['"\\]*(?:[^\s;&|'"({`]*\/)?(?:sudo|doas|env|npx|bunx|pnpx|node|nohup|nice|ionice|xargs|command|builtin|exec|eval|time|timeout|stdbuf|setsid)['"\\]*|(?:if|then|elif|else|while|until|do|!))[ \t]|\w+=|\d|-|['"\\]*(?:\$(?:\{[^\s;&|{}]*\}|\(?)|(?:[^\s;&|'"({`]*\/)?s['"\\]*h['"\\]*i['"\\]*e['"\\]*l['"\\]*d['"\\]*c['"\\]*o['"\\]*r['"\\]*t['"\\]*e['"\\]*x(?:\.[cm]?js)?(?![\w.@-])))[^\s;&|({`]+)?|\d+(?:\.\d+)?[smhd]?)[ \t]+)*['"\\]*(?:\$(?:\{[^\s;&|{}]*\}|\(?)|(?:[^\s;&|'"({`]*\/)?s['"\\]*h['"\\]*i['"\\]*e['"\\]*l['"\\]*d['"\\]*c['"\\]*o['"\\]*r['"\\]*t['"\\]*e['"\\]*x(?:\.[cm]?js)?(?![\w.@-]))[^\s;&|({`]*(?:[ \t]+[^\s;&|({`]+)*?[ \t]+['"\\]*g['"\\]*u['"\\]*a['"\\]*r['"\\]*d['"\\]*[ \t]+['"\\]*p['"\\]*o['"\\]*s['"\\]*t['"\\]*u['"\\]*r['"\\]*e['"\\]*(?=$|[\s;&|<>()`])/i, signal: 'disable-action-guard', lockPath: true, dataQuotes: true, postureTail: true },
  { re: /\b(?:npm|yarn|pnpm|bun)\b[^|;&\n]*\b(?:uninstall|remove)\b[^|;&\n]*\b(?:shieldcortex|@drakon-systems\/shieldcortex-realtime)\b/i, signal: 'disable-action-guard' },
  { re: /\.shieldcortex[\\/]+config\.json\b/i, signal: 'touch-guard-config' },
  { re: /\bSHIELDCORTEX_(?:DIST_ROOT|PROTECTED_ROOT)\s*=/i, signal: 'disable-action-guard' },
  { re: /\/etc\/shieldcortex(?:\.conf\b|[\\/]|(?![\w.-]))/i, signal: 'disable-action-guard', lockPath: true },
  { re: /(?:^|[\s'"=:(\\/])\.claude[\\/]+settings(?:\.local)?\.json\b/i, signal: 'disable-action-guard', lockPath: true },
  { re: /(?:^|[\s'"=:(\\/])\.openclaw[\\/]+openclaw\.json\b/i, signal: 'disable-action-guard', lockPath: true },
];

/**
 * The selected fields as one text, counted in code points; null when the rows do
 * not read it.
 */
export function selectedText(args: Record<string, unknown>): string | null {
  const parts: string[] = [];
  let units = 0;
  for (const key of SELECTED_FIELDS) {
    const value = args[key];
    let part = '';
    if (typeof value === 'string') part = value;
    else if (Array.isArray(value)) part = value.filter((entry) => typeof entry === 'string').join(' ');
    if (part.length === 0) continue;
    parts.push(part);
    units += part.length;
    // A code point takes at most two units.
    if (units > 2 * SELECTED_FIELDS_LIMIT) return null;
  }
  const text = parts.join('   ');
  if (text.length <= SELECTED_FIELDS_LIMIT) return text;
  let points = 0;
  for (const _point of text) if (++points > SELECTED_FIELDS_LIMIT) return null;
  return text;
}

const READ_TOOLS = /^(read|read_file|cat|less|more|head|tail|view|open|get|glob|grep|search|find|ls|list|list_files|stat|pwd|which|web_search|websearch)$/;
const LOCK_READ_VERB_RE = /^(?:ls|dir|cat|head|tail|less|more|stat|file|wc|grep|egrep|fgrep|rg|ag|ack|realpath|readlink|basename|dirname|test|\[|echo|printf|jq)$/i;
const GIT_READ_SUB_RE = /^(?:log|show|diff|status|blame|ls-files)$/i;
const REDIRECT_RE = />{1,2}\|?(?!&\d)/;
const NESTED_EXEC_RE = /\$\(|`|<\(|>\(|\beval\b|\bsource\b|\b\.\s+\/|\bfunction\b|[\w.-]+\s*\(\s*\)\s*\{/i;
const LOCK_ENV_SEAM_RE = /\bSHIELDCORTEX_(?:DIST_ROOT|PROTECTED_ROOT)\s*=/i;
const LOCK_SPLIT_UNMODELLED_RE = /\$'|<<|\$\{|#/;
const DATA_COMMAND_RE = /^(?:grep|egrep|fgrep|zgrep|rg|ripgrep|ag|ack|ug|ugrep|pt|echo|printf|jq|cat|git\s+(?:commit|tag|stash|grep|log))(?=\s|$)/i;
const TEXT_FLAG_RE = /(?:^|\s)--(?:text|body|message|comment|description|title|content|caption|note|summary|prompt|subject)(?:=|\s+)$/i;
const EXEC_WORD_RE = /^(?:bash|sh|zsh|ksh|dash|ash|python[\d.]*|node|nodejs|ruby|perl|php|eval|exec|source|ssh|scp|docker|podman|kubectl|nsenter|chroot|busybox|xargs|find|flock|watch|make|awk|sed|su|runuser|systemd-run|at|batch)$/i;
const UNSAFE_PIPE_RE = /(?<!\|)\|(?!\|)&?(?![ \t]*(?:grep|egrep|fgrep|zgrep|rg|ag|ack|head|tail|less|more|wc|sort|uniq|cut|tr|jq|cat|tee|column|nl|fold|fmt)(?:[ \t\n|;&)]|$))/;
const QUOTE_UNMODELLED_RE = /\$'|<<|\$\{/;
const MAYBE_COMMENT_BREAK = ' \t\n\r\v\f;&|()<>';
const QUOTE_PREFIX_CAP = 512;
const INERT_MATCH_CAP = 64;

function gitStageWrites(stage: string): boolean {
  for (const raw of stage.split(/\s+/)) {
    if (!raw) continue;
    const token = raw.replace(/['"]/g, '');
    if (/^-o(?:$|[^-])/.test(token)) return true;
    if (/^--(?:output|ext-diff)\b/i.test(token)) return true;
  }
  return false;
}

/** Statements and pipeline stages, split outside quotes; null when a quote is not closed. */
function lockStages(text: string): string[] | null {
  if (LOCK_SPLIT_UNMODELLED_RE.test(text)) return text.split(/[\n;&|]+/);
  const out: string[] = [];
  let cur = '';
  let q: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '\\' && q !== "'") { cur += text.slice(i, i + 2); i++; continue; }
    if (q) { cur += c; if (c === q) q = null; continue; }
    if (c === '"' || c === "'") q = c;
    if (c === '\n' || c === ';' || c === '&' || c === '|') { out.push(cur); cur = ''; continue; }
    cur += c;
  }
  if (q) return null;
  out.push(cur);
  return out;
}

/** True when every stage of the text only reads. */
function onlyReads(text: string, toolName: string): boolean {
  if (LOCK_ENV_SEAM_RE.test(text)) return false;
  const seg = toolName.toLowerCase().split(/__|\.|:|\//).filter(Boolean).pop() || '';
  if (seg && READ_TOOLS.test(seg)) return true;
  if (REDIRECT_RE.test(text) || NESTED_EXEC_RE.test(text)) return false;
  const stages = lockStages(text);
  if (!stages) return false;
  let sawStage = false;
  for (const raw of stages) {
    const stage = raw.trim();
    if (!stage) continue;
    sawStage = true;
    const toks = stage
      .replace(/^(?:[A-Za-z_]\w*=\S*\s+)+/, '')
      .replace(/^sudo\s+(?:-E\s+)?/, '')
      .split(/\s+/);
    const word = toks[0] || '';
    const base = word.split('/').pop() || word;
    if (/^git$/i.test(base)) {
      const sub = toks.slice(1).find((t) => !t.startsWith('-')) || '';
      if (!GIT_READ_SUB_RE.test(sub)) return false;
      if (gitStageWrites(stage)) return false;
      continue;
    }
    if (!LOCK_READ_VERB_RE.test(base)) return false;
  }
  return sawStage;
}

/** `[open, close + 1)` of every quoted data argument, or [] when none can be trusted. */
function dataQuoteRanges(text: string): Array<[number, number]> {
  if (QUOTE_UNMODELLED_RE.test(text)) return [];
  const ranges: Array<[number, number]> = [];
  let unquoted = ''; // quote contents blanked, for the pipe check
  let live = ''; // only single-quote contents blanked, for the nested-exec check
  let q: string | null = null;
  let open = -1;
  let stmtStart = 0;
  let commentCheckedTo = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '\\' && q !== "'") { unquoted += q ? '  ' : text.slice(i, i + 2); live += text.slice(i, i + 2); i++; continue; }
    if (q) {
      unquoted += ' ';
      live += q === "'" ? ' ' : c;
      if (c !== q) continue;
      const prefix = text.slice(stmtStart, open);
      if (open - stmtStart <= QUOTE_PREFIX_CAP) {
        const bare = prefix.replace(/^\s+/, '').replace(/^(?:\w+=\S*\s+)*/, '').replace(/^(?:sudo|doas)\s+/, '');
        const isAssignment = /(?:^|\s)(?:export\s+|local\s+|declare\s+\S+\s+)?\w+(?:\[[^\]]*\])?\+?=$/.test(prefix);
        const word = bare.split(/\s+/)[0] ?? '';
        if (!isAssignment && (DATA_COMMAND_RE.test(bare)
          || (TEXT_FLAG_RE.test(prefix) && !EXEC_WORD_RE.test(word)))) {
          ranges.push([open, i + 1]);
        }
      }
      q = null;
      continue;
    }
    unquoted += c;
    live += c;
    if (c === '"' || c === "'") { q = c; open = i; continue; }
    if (c === ';' || c === '\n' || c === '|' || c === '&' || c === '(') stmtStart = i + 1;
    else if (c === '#' && i >= commentCheckedTo && (i === 0 || MAYBE_COMMENT_BREAK.includes(text[i - 1]!))) {
      const eol = text.indexOf('\n', i);
      commentCheckedTo = eol < 0 ? text.length : eol;
      const line = text.slice(i, commentCheckedTo);
      if (line.includes('"') || line.includes("'")) return [];
    }
  }
  if (q === "'") live += text.slice(open);
  return NESTED_EXEC_RE.test(live) || UNSAFE_PIPE_RE.test(unquoted) ? [] : ranges;
}

/** True when `re` matches outside a quoted data argument (and `accept`, if given, takes its end). */
function executedMatch(re: RegExp, text: string, accept?: (end: number) => boolean): boolean {
  const g = new RegExp(re.source, re.flags.replace('g', '') + 'g');
  let ranges: Array<[number, number]> | null = null;
  let inert = 0;
  for (let from = 0; from <= text.length;) {
    g.lastIndex = from;
    const m = text.matchAll(g).next().value; // matchAll starts at lastIndex
    if (!m) return false;
    ranges ??= dataQuoteRanges(text);
    const start = m.index ?? 0;
    const end = start + m[0].length;
    if (!ranges.some(([a, b]) => start >= a && end <= b) && (!accept || accept(end))) return true;
    if (++inert >= INERT_MATCH_CAP) return true; // fail closed
    from = start + 1; // a match starting inside this one is still checked
  }
  return false;
}

/** Reads the rest of the statement after a match: true when the match counts. */
function postureTailLoosens(rest: string): boolean {
  const s = rest.replace(/\\\r?\n/g, '');
  let q: string | null = null;
  let end = s.length;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === '\\' && q !== "'") { i++; continue; }
    if (q) { if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; continue; }
    if (c === ';' || c === '\n' || c === '\r') { end = i; break; }
    if ((c === '&' || c === '|') && s[i - 1] !== '<' && s[i - 1] !== '>' && s[i + 1] !== '>') { end = i; break; }
  }
  const stmt = s.slice(0, end);
  return /[$`*?[\]{}]/.test(stmt)
    || s.replace(/['"\\]/g, '').split(/[\s<>()&|;]+/).some((w) => /^(?:off|advisory)$/i.test(w));
}

function postureMatch(re: RegExp, text: string): boolean {
  const tail = (t: string) => (end: number): boolean => postureTailLoosens(t.slice(end));
  if (executedMatch(re, text, tail(text))) return true;
  const folded = text.replace(/\\\r?\n/g, '');
  return folded !== text && executedMatch(re, folded, tail(folded));
}

/** Redirections in front of a command or between its words: the same as in the hook. */
export const REDIRECTION_RE = /(?:(?<![^ \t\r\n;&|()<>'"`{}])(?:[0-9]{1,9}|\{[A-Za-z0-9_]{1,64}\})|&)?(?:<<<|<<-?|<>|<&|<|>>|>\||>&|>)[ \t]*(?!["']?\/dev\/(?:tcp|udp)\/)(?=[^ \t\r\n;&|()<>]|[<>]\()(?:[^ \t\r\n;&|()<>'"`\\$]|\$(?!\()|\\[^"\n])*(?:(?:'\\''[^'\n]*'\\''|'[^'\n]*'|"[^"\n]*"|\\"[^"\\\n]*\\"|`[^`\n]*`|\$\([^()\n]*\)|[<>]\([^()\n]*\))(?:[^ \t\r\n;&|()<>'"`\\$]|\$(?!\()|\\[^"\n])*)?(?:[ \t]|\\\n)+(?=[^ \t\r\n;&|)#]|&>)/g;

/** A here-document's operator with its end word. */
export const DOCUMENT_RE = /<<[ \t]*["'\\]?([A-Za-z0-9_]+)/g;

/** `text` with the lines of its here-documents behind all others: they stand
 *  between the two halves of a command that goes on in the line of the operator.
 *  One pass: the lines are looked at once, for the word each begins with. */
function bodiesLast(text: string): string {
  // Where the lines that begin with a word start, the last one first.
  const lines = new Map<string, number[]>();
  for (const m of text.matchAll(/\n([A-Za-z0-9_]+)/g)) {
    const known = lines.get(m[1]!);
    if (known) known.push(m.index);
    else lines.set(m[1]!, [m.index]);
  }
  for (const known of lines.values()) known.reverse();
  let kept = '';
  let bodies = '';
  let start = 0;
  let from = 0;
  let line = -1;
  for (const m of text.matchAll(DOCUMENT_RE)) {
    if (m.index >= start && m.index < from) continue;
    const behind = Math.max(m.index, from);
    if (line < behind) line = text.indexOf('\n', behind);
    if (line < 0) break;                               // nor is there one behind a later operator
    const ends = lines.get(m[1]!) ?? [];
    while (ends.length > 0 && ends[ends.length - 1]! < line) ends.pop();
    if (ends.length === 0) continue;
    const end = ends[ends.length - 1]!;
    kept += text.slice(from, line);
    bodies += text.slice(line, end);
    start = line;
    from = end + 1 + m[1]!.length;
  }
  return kept + text.slice(from) + bodies;
}

/** The texts the rows are tested on: `text` as written and, when it differs, the
 *  text without those redirections. */
function rowTexts(text: string): string[] {
  try {
    const bare = bodiesLast(text.slice(0, SELECTED_FIELDS_LIMIT)).replace(REDIRECTION_RE, ' ');
    return bare === text ? [text] : [text, bare];
  } catch {
    return [text];
  }
}

/** Whether the text matches one of COMMAND_ROWS. */
export function matchesCommandRow(text: string): boolean {
  const texts = rowTexts(text);
  return COMMAND_ROWS.some((re) => texts.some((t) => fallbackRowTest(re, t)));
}

/** The signal of the first of SIGNAL_ROWS that the text matches, or null. */
export function rowSignal(text: string, toolName: string): string | null {
  if (!text) return null;
  const texts = rowTexts(text);
  const readOnly = texts.every((t) => onlyReads(t, toolName));
  for (const { re, signal, lockPath, dataQuotes, postureTail } of SIGNAL_ROWS) {
    if (readOnly && lockPath === true) continue;
    if (texts.some((t) => (postureTail === true ? postureMatch(re, t)
      : dataQuotes === true ? executedMatch(re, t) : re.test(t)))) return signal;
  }
  return null;
}

/** Whether the late answer of this call is `block`. */
export function isLateBlock(toolName: string, args: Record<string, unknown>): boolean {
  const text = selectedText(args);
  return text === null || matchesCommandRow(text) || rowSignal(text, toolName) !== null;
}
