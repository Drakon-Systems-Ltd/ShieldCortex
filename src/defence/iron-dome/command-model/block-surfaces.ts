/**
 * ADR-002 Phase 3 (#1065): extra surfaces for the always-block list.
 *
 * The fixed block list matches command TEXT. A shell reads text through
 * quoting, escaping and its own output plumbing. This module derives, from one
 * exec command, candidate execution surfaces for selected forms of both (#504,
 * #703). `evaluateToolCall`
 * classifies each with the unchanged classifier and merges a result ONLY when
 * it gates (block or approval) and matches or outranks what the typed command already
 * earned. So:
 *
 *   - it can only ever ADD a gate; an allow verdict is bit-for-bit unchanged;
 *   - no program is exempt by name, and nothing is relieved by spelling;
 *   - the answer for the command itself stands in every case;
 *   - text that a limit of this module leaves out is reported to the caller
 *     (`leftOut`), which holds the call.
 *
 * Four derivations, each pure and synchronous, with an input length cap:
 *
 * 1. `normaliseCommandText` (#504): a conservative alternate spelling with
 *    default-ignorable code points (zero-width, direction controls, variation
 *    selectors) taken out, empty quote pairs glued to a word removed
 *    (`r''m`, `""/`), and an unquoted backslash before an ASCII letter or
 *    digit removed (`r\m`). These are selected shell forms; the
 *    first is the fail-closed reading of an executable word (ADR-002 v3 §3.7).
 *    Confusable code points are left as written: a shell reads them as
 *    themselves (`504/fullwidth-solidus-target`).
 * 2. `decodedLiteralPrograms` (#504): a literal base64 payload decoded in
 *    the same command that also runs `eval`, `source` or a shell. The decoded
 *    text, when it is clean printable text, is a surface.
 * 3. `sameCommandScriptWrites` (#504): `echo`/`printf` literals
 *    redirected into a file by the same command. The caller overlays them on
 *    the script resolver, so a later `sh f.sh` in the same command folds the
 *    bytes the command itself wrote.
 * 4. `routedProgramSurfaces` (#703): an inline interpreter program (`-c`/`-e`
 *    plane) or interpreter heredoc whose stdout is consumed by anything other
 *    than a pure filter or a passive tool, or by `eval` / `sh -c` / command
 *    position through a command substitution. The program's string literals become shell lines,
 *    and each path-like literal becomes `sh <path>`, so the resolver folds
 *    what a program that prints that file would hand the shell. A program
 *    piped only into pure filters (#190) derives nothing, and neither does one
 *    piped into a tool that only shows, formats or saves text, unless the call
 *    can run that text afterwards.
 */

/** Default-ignorable code points: zero-width, direction controls, variation selectors. */
const IGNORABLE_RE = /\p{Default_Ignorable_Code_Point}/gu;

/** Cap on the commands this module reads; longer ones get no extra surface (they are already flagged as oversized). */
export const BLOCK_SURFACE_MAX_LENGTH = 50_000;

/**
 * #504: a conservative alternate spelling of `text`. One forward pass with a
 * quote state; every rewrite either removes a character the shell itself
 * removes (an empty quote pair glued to a word, an unquoted backslash before
 * an ordinary alphanumeric) or a default-ignorable code point. Returns the
 * input unchanged when nothing applies.
 */
export function normaliseCommandText(text: string): string {
  if (text.length > BLOCK_SURFACE_MAX_LENGTH) return text;
  const stripped = text;
  let arithmetic = 0;
  const out: string[] = [];
  let quote: 'none' | 'single' | 'double' = 'none';
  const n = stripped.length;
  // A quote character is never a word character here, so `"""` / `''''` (a
  // Python triple quote, an empty string next to another) is left alone.
  const isWordChar = (c: string | undefined): boolean => c !== undefined && !/[\s;&|<>()`'"]/.test(c);
  /** Here-documents opened on the current line, bodies copied verbatim at its end. */
  const pending: Array<{ delimiter: string; stripTabs: boolean }> = [];
  for (let i = 0; i < n; i++) {
    const c = stripped[i]!;
    if (quote === 'none' && c === '\n' && pending.length > 0) {
      // A here-document body is not shell words: copy it, and its closing
      // delimiter line, exactly as written.
      out.push(c);
      let at = i + 1;
      for (const h of pending.splice(0)) {
        while (at < n) {
          const nl = stripped.indexOf('\n', at);
          const end = nl < 0 ? n : nl + 1;
          const line = stripped.slice(at, nl < 0 ? n : nl);
          out.push(stripped.slice(at, end));
          at = end;
          if ((h.stripTabs ? line.replace(/^\t+/, '') : line) === h.delimiter) break;
        }
      }
      i = at - 1;
      continue;
    }
    if (quote === 'none' && c === '#' && (!i || /[\s;&|()]/.test(stripped[i - 1]!))) {
      const end = stripped.indexOf('\n', i);
      out.push(stripped.slice(i, end < 0 ? n : end));
      i = (end < 0 ? n : end) - 1;
      continue;
    }
    if (quote === 'none' && stripped.startsWith("$'", i)) {
      let j = i + 2;
      while (j < n && stripped[j] !== "'") j += stripped[j] === '\\' ? 2 : 1;
      out.push(stripped.slice(i, j + 1));
      i = j;
      continue;
    }
    if (quote === 'none' && c === '(' && (arithmetic || stripped.startsWith('$((', i - 1))) arithmetic++;
    if (quote === 'none' && c === ')' && arithmetic) arithmetic--;
    if (!arithmetic && quote === 'none' && c === '<' && stripped[i - 1] !== '<' && stripped[i + 1] === '<' && stripped[i + 2] !== '<') {
      // `<<DELIM`, `<<-DELIM`, `<< 'DELIM'`, `<<"DELIM"`, `<<\DELIM`.
      let j = i + 2;
      const stripTabs = stripped[j] === '-';
      if (stripTabs) j++;
      while (stripped[j] === ' ' || stripped[j] === '\t') j++;
      let k = j;
      let delimQuote = '';
      let delimiter = '';
      for (; k < n; k++) {
        const ch = stripped[k]!;
        if (ch === '\\' && delimQuote !== "'") {
          if (!delimQuote || /["\\$]/.test(stripped[k + 1] ?? '')) {
            delimiter += stripped[++k] ?? '';
            continue;
          }
        }
        if (delimQuote) {
          if (ch === delimQuote) delimQuote = '';
          else delimiter += ch;
        } else if (ch === '"' || ch === "'") delimQuote = ch;
        else if (/[\s;&|<>()]/.test(ch)) break;
        else delimiter += ch;
      }
      if (k > j && !delimQuote) pending.push({ delimiter, stripTabs });
      out.push(stripped.slice(i, k));
      i = k - 1;
      continue;
    }
    if (quote === 'single') {
      if (c === "'") quote = 'none';
      out.push(c);
      continue;
    }
    if (quote === 'double') {
      if (c === '\\') { out.push(c, stripped[i + 1] ?? ''); i++; continue; }
      if (c === '"') quote = 'none';
      out.push(c);
      continue;
    }
    const point = String.fromCodePoint(stripped.codePointAt(i)!);
    if (!point.replace(IGNORABLE_RE, '')) { i += point.length - 1; continue; }
    if (c === '\\') {
      const next = stripped[i + 1];
      // An unquoted backslash before an ordinary letter or digit is removed by the shell.
      if (next !== undefined && /[A-Za-z0-9]/.test(next)) { out.push(next); i++; continue; }
      out.push(c, next ?? '');
      i++;
      continue;
    }
    if ((c === "'" || c === '"') && stripped[i + 1] === c) {
      // An empty quote pair glued to a word on either side adds nothing to the
      // word. `$''` (ANSI-C quoting) is left alone, and so is a standalone
      // empty argument (blank on both sides), which the shell keeps.
      const prev = out.length > 0 ? out[out.length - 1] : undefined;
      if (stripped[i + 2] !== '#' && prev !== '$' && (isWordChar(prev) || isWordChar(stripped[i + 2]))) { i++; continue; }
    }
    if (c === "'") quote = 'single';
    else if (c === '"') quote = 'double';
    out.push(c);
  }
  const normalised = out.join('');
  return normalised === text ? text : normalised;
}

const EXECUTING_CONSUMER_RE = /(?:^|[\s;&|(`"'])(?:eval|source|exec|(?:[\w./-]*\/)?(?:ba|z|da|k|mk|a)?sh)(?=$|[\s;&|)`"'])/;
const LITERAL_DECODE_RE = /\b(?:echo|printf)\s+(?:-[neE]+\s+|(['"]?)%s\1\s+)?(['"]?)([A-Za-z0-9+/]+={0,2})\2\s*\|\s*base64\s+(?:-d|-D|--decode)\b/y;
/** What may stand before the decode: blanks, or a named capture that is evaluated after it. */
const DECODE_START_RE = /^\s*(?:(?:cd[ \t]+[./\w-]+[ \t]*;[ \t]*)?([A-Za-z_]\w*)=\$\(\s*)?/;

/** Range of a payload's encoded length, its padding not counted, for which the decoded text is a surface. */
const DECODED_LENGTH = { least: 8, most: 4096 };

/** Not empty; no ASCII control character except tab and newline, and no replacement character. */
const isCleanText = (s: string): boolean => s.length > 0 && !/[\u0000-\u0008\u000B-\u001F\u007F\uFFFD]/.test(s);

/**
 * #504: literal base64 payloads decoded in a command that also evaluates
 * or runs a shell. A payload is read when it re-encodes to itself and decodes
 * to clean UTF-8 text. The
 * decode and its consumer are the whole command, so there is one place to look
 * and at most one text. `leftOut` is called for a payload that is like this in
 * everything but its length, unless its text is blank.
 */
export function decodedLiteralPrograms(text: string, leftOut: () => void = () => {}): string[] {
  if (text.length > BLOCK_SURFACE_MAX_LENGTH || !text.includes('base64') || !EXECUTING_CONSUMER_RE.test(text)) return [];
  // Restrict to a direct pipeline or a named capture immediately evaluated.
  const start = DECODE_START_RE.exec(text)!;
  LITERAL_DECODE_RE.lastIndex = start[0].length;
  const m = LITERAL_DECODE_RE.exec(text);
  if (!m) return [];
  const after = text.slice(LITERAL_DECODE_RE.lastIndex).trim();
  if (start[1] !== undefined) {
    const consumer = /^\)\s*(?:;|&&)\s*eval\s+(?:"\$(\w+)"|\$(\w+))\s*;?$/.exec(after);
    if (!consumer || (consumer[1] ?? consumer[2]) !== start[1]) return [];
  } else if (!/^\|\s*(?:\/bin\/)?(?:ba|da|z|k)?sh\s*;?$/.test(after)) return [];
  const b64 = m[3]!;
  const bytes = Buffer.from(b64, 'base64');
  if (bytes.toString('base64') !== b64) return [];
  const decoded = bytes.toString('utf8');
  if (!isCleanText(decoded)) return [];
  const { length } = b64.replace(/=+$/, '');
  if (length >= DECODED_LENGTH.least && length <= DECODED_LENGTH.most) return [decoded];
  if (decoded.trim() !== '') leftOut();
  return [];
}

/** Quote-aware statement split on `;`, `&&`, `||`, `|`, `&` and newlines (operators outside quotes only). */
function statementsOf(text: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === '\\' && quote === '"') { cur += c + (text[i + 1] ?? ''); i++; continue; }
      if (c === quote) quote = null;
      cur += c;
      continue;
    }
    if (c === '\\') { cur += c + (text[i + 1] ?? ''); i++; continue; }
    if (c === "'" || c === '"') { quote = c; cur += c; continue; }
    if (c === '#' && (!i || /[\s;&|]/.test(text[i - 1]!))) {
      const nl = text.indexOf('\n', i);
      if (nl < 0) break;
      i = nl;
      out.push(cur); cur = ''; continue;
    }
    if (c === ';' || c === '&' || c === '|' || c === '\n') { out.push(cur); cur = ''; continue; }
    cur += c;
  }
  out.push(cur);
  return out;
}

interface Word { text: string; op: '>' | '>>' | null; quoted: boolean }

/** Words of one statement with quoting removed; unquoted `>` / `>>` come back as operator words. */
function wordsOf(stmt: string, prefixOnly = false): Word[] | null {
  const out: Word[] = [];
  let cur = '';
  let started = false;
  let quoted = false;
  let quote: string | null = null;
  const flush = (): void => { if (started) out.push({ text: cur, op: null, quoted }); cur = ''; started = false; quoted = false; };
  for (let i = 0; i < stmt.length; i++) {
    const c = stmt[i]!;
    if (quote) {
      if (c === quote) { quote = null; continue; }
      if (quote === '"' && (c === '$' || c === '`')) return prefixOnly ? out : null; // an expansion: not a literal
      if (quote === '"' && c === '\\' && '"\\$`'.includes(stmt[i + 1] ?? '')) { cur += stmt[++i]; continue; }
      cur += c;
      continue;
    }
    if (c === '\\') { cur += stmt[++i] ?? ''; started = true; quoted = true; continue; }
    if (c === "'" || c === '"') { quote = c; started = true; quoted = true; continue; }
    if (c === '$' || c === '`' || c === '(' || c === ')' || c === '<' || c === '*' || c === '?') return prefixOnly ? out : null;
    if (c === ' ' || c === '\t') { flush(); continue; }
    if (c === '>') {
      if (started && !quoted && /^[0-9]+$/.test(cur)) return prefixOnly ? out : null; // `2>`: a descriptor, not stdout
      flush();
      const append = stmt[i + 1] === '>';
      if (append) i++;
      if (stmt[i + 1] === '&' || stmt[i + 1] === '|') return prefixOnly ? out : null;
      out.push({ text: append ? '>>' : '>', op: append ? '>>' : '>', quoted: false });
      continue;
    }
    cur += c;
    started = true;
  }
  if (quote) return prefixOnly ? out : null;
  flush();
  return out;
}

const stripDotSlash = (p: string): string => (p.startsWith('./') ? p.slice(2) : p);

/** The words of a command without its redirects, wherever they stand, and the files
 *  these name, each once: whether every one of them appends. */
function commandAndTargets(all: readonly Word[]): { words: Word[]; targets: Map<string, boolean> } {
  const words: Word[] = [];
  const targets = new Map<string, boolean>();
  for (let k = 0; k < all.length; k++) {
    const { op } = all[k]!;
    const target = all[k + 1];
    if (!op) words.push(all[k]!);
    else if (target && !target.op) {
      const path = stripDotSlash(target.text);
      targets.set(path, op === '>>' && targets.get(path) !== false);
      k++;
    }
  }
  return { words, targets };
}

export interface ScriptWrite { content: string; append: boolean }

/**
 * #504: files the same command writes from a literal `echo` /
 * `printf` with a stdout redirect, keyed by path as written (a leading `./`
 * dropped). It reads fully literal statements with one redirect; `bare`: with any
 * number, and each file has the text.
 */
export function sameCommandScriptWrites(text: string, bare = false): Map<string, ScriptWrite> {
  const out = new Map<string, ScriptWrite>();
  if (text.length > BLOCK_SURFACE_MAX_LENGTH || !text.includes('>')) return out;
  for (const stmt of statementsOf(text)) {
    const all = wordsOf(stmt.trim()) ?? [];
    if (!bare && all.filter(w => w.op).length !== 1) continue;
    const { words, targets } = commandAndTargets(all);
    if (words.length === 0 || targets.size === 0) continue;
    const base = wordBase(words[0]!.text);
    if (base !== 'echo' && base !== 'printf') continue;
    const args = words.slice(1).map(w => w.text);
    let content: string;
    if (base === 'echo') {
      let k = 0;
      let newline = true;
      while (k < args.length && /^-[neE]+$/.test(args[k]!)) { if (args[k]!.includes('n')) newline = false; k++; }
      content = args.slice(k).join(' ') + (newline ? '\n' : '');
    } else {
      if (args.length === 0) continue;
      content = [args[0]!.replace(/\\n/g, '\n'), ...args.slice(1)].join(' ');
    }
    for (const [key, append] of targets) {
      const prior = out.get(key);
      out.set(key, append && prior ? { content: prior.content + content, append: prior.append } : { content, append });
    }
  }
  return out;
}

/** The later literal shell invocations, in a plain sequence of statements,
 * that run a file the command wrote. At most nine: one more than a call
 * judges, so the caller sees that some are left out. `bare`: the redirections of
 * the command itself are plain `>` and `>>`, so any other operator of one stands in
 * a text the command writes, and does not make it more than a plain sequence. */
export function writtenRuns(text: string, bare = false): { command: string; writes: Map<string, ScriptWrite> }[] {
  const operators = bare ? text.replace(/&>>?|[<>]&|>\||<<[<-]?/g, ' ') : text;
  if (!text.includes('>') || operators.includes('<<') || /\||&(?!&)/.test(operators.replace(/&&/g, ';'))) return [];
  const writes = new Map<string, ScriptWrite>();
  const seen = new Set<string>();
  /** A number for each text that is written: a long one is compared once, not for each run. */
  const numbers = new Map<string, number>();
  const numberOf = new Map<ScriptWrite, number>();
  const runs: { command: string; writes: Map<string, ScriptWrite> }[] = [];
  for (const stmt of statementsOf(text)) {
    const parts = wordsOf(stmt.trim());
    // Inspect complete command tokens only. A dynamic argument can start
    // inside a quote; reparsing the text up to that expansion loses the head.
    const head = parts ?? wordsOf(stmt.trim(), true);
    let k = 0;
    while ((head?.[k]?.text === '{' && !head[k]!.quoted) || /^[A-Za-z_]\w*=/.test(head?.[k]?.text ?? '')) k++;
    while (head?.[k]?.text === 'command' || head?.[k]?.text === 'builtin') {
      if (head[k++]!.text === 'command' && head[k]?.text === '-p') k++;
      if (head[k]?.text === '--') k++;
    }
    if (['cd', 'pushd', 'popd'].includes(head?.[k]?.text ?? '')) { writes.clear(); continue; }
    if (!parts?.length) continue;
    const { words, targets } = commandAndTargets(parts);
    if (words.length === 2 && SHELLS.has(wordBase(words[0]!.text))) {
      const key = stripDotSlash(words[1]!.text);
      const w = writes.get(key);
      if (!w) continue;
      const command = targets.size > 0 ? words.map(x => shellQuote(x.text)).join(' ') : stmt.trim();
      let number = numberOf.get(w);
      if (number === undefined) {
        number = numbers.get(w.content) ?? numbers.size;
        numbers.set(w.content, number);
        numberOf.set(w, number);
      }
      const identity = JSON.stringify([command, w.append, number]);
      if (seen.has(identity)) continue;
      seen.add(identity);
      runs.push({ command, writes: new Map([[key, w]]) });
      if (runs.length === 9) break;
    } else if (stmt.includes('>')) {
      for (const [key, w] of sameCommandScriptWrites(stmt, bare)) {
        const prev = writes.get(key);
        writes.set(key, w.append && prev ? { content: prev.content + w.content, append: prev.append } : w);
      }
    }
  }
  return runs;
}

/** Wrap a resolver so files written by the same command resolve to what the command wrote (appended to the file's prior bytes for `>>`), as `handOn` gives it. */
export function overlayResolver(
  writes: ReadonlyMap<string, ScriptWrite>,
  base: ((p: string) => string | null) | undefined,
  handOn: (path: string, text: string) => string = (_path, text) => text,
): (p: string) => string | null {
  return (p: string): string | null => {
    const w = writes.get(stripDotSlash(p));
    let prior: string | null = null;
    if (!w || w.append) {
      try { prior = typeof base === 'function' ? base(p) : null; } catch { prior = null; }
    }
    if (!w) return prior;
    return handOn(p, w.append && typeof prior === 'string' ? prior + w.content : w.content);
  };
}

/** Pure filters treat their input as data (#703 / #190). See `PASSIVE_TOOLS` for related tools. */
export const PURE_FILTERS: ReadonlySet<string> = new Set(['grep', 'egrep', 'fgrep', 'head', 'tail', 'wc', 'sort', 'uniq', 'cut', 'jq', 'less']);

const SHELLS: ReadonlySet<string> = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'mksh', 'ash']);
const wordBase = (w: string): string => w.slice(w.lastIndexOf('/') + 1);

/** First command word of a stage (leading `NAME=value` words skipped), quotes removed. */
function stageCommand(stage: string): string {
  const words = stage.trim().split(/[ \t]+/).map(w => w.replace(/['"\\]/g, ''));
  let k = 0;
  while (k < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[k]!)) k++;
  return wordBase(words[k] ?? '');
}

/** Compare one complete literal operand, never a prefix or a dynamic target. */
function selfRedirect(text: string, at: number, fd: number, duplicate: boolean): boolean {
  while (text[at] === ' ' || text[at] === '\t') at++;
  const quote = text[at] === '"' || text[at] === "'" ? text[at++] : '';
  const matches = (name: string): boolean => {
    if (!text.startsWith(name, at)) return false;
    let end = at + name.length;
    if (quote && text[end++] !== quote) return false;
    return end === text.length || /[ \t\n;|&<>)]/.test(text[end]!);
  };
  return (duplicate && matches(String(fd))) ||
    (fd === 1 && (matches('/dev/stdout') || matches('/dev/fd/1')));
}

/**
 * Starting at `from` (after the producer), is the producer's stdout piped
 * into any stage that is not a pure filter, before the statement ends?
 * Quote-aware; stops at `;`, `&&`, `||`, a lone `&`, a newline or an
 * unbalanced `)`.
 */
function pipedIntoNonFilter(text: string, from: number, capture = false): boolean {
  let quote: string | null = null;
  let depth = 0;
  let stageStart = -1;
  let input = true;
  let output = true;
  const checkStage = (end: number, final = true): boolean => {
    if (stageStart < 0) return capture && output;
    if (!input) return false;
    if (capture && final) return output;
    const cmd = stageCommand(text.slice(stageStart, end));
    return !!cmd && !PURE_FILTERS.has(cmd);
  };
  for (let i = from; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === '\\' && quote === '"') { i++; continue; }
      if (c === quote) quote = null;
      continue;
    }
    if (c === '\\') { i++; continue; }
    if (c === "'" || c === '"') { quote = c; continue; }
    if (c === '(') { depth++; continue; }
    if (c === ')') { if (depth === 0) return checkStage(i); depth--; continue; }
    if (depth > 0) continue;
    if (c === '&' && text[i + 1] === '>') {
      i += text[i + 2] === '>' ? 2 : 1;
      if (!selfRedirect(text, i + 1, 1, false)) output = false;
      continue;
    }
    // Finish the entire stage before deciding whether its input is connected.
    if ((c === '>' || c === '<') && text[i + 1] !== '(') {
      let start = i;
      while (start > from && /\d/.test(text[start - 1]!)) start--;
      const explicit = start < i && (start === from || /\s/.test(text[start - 1]!));
      const fd = explicit ? Number(text.slice(start, i)) : c === '>' ? 1 : 0;
      const op = text.slice(i, i + 2);
      if (op === '<>' || op === '>|' || op === '>>') i++;
      else if (op === '<<') i += text[i + 2] === '<' ? 2 : 1;
      const duplicate = op === '>&' || op === '<&';
      if (duplicate) i++;
      // Read-only replacements cannot preserve stdout, even with a device alias.
      const self = (duplicate || c === '>' || op === '<>') && selfRedirect(text, i + 1, fd, duplicate);
      if (fd === 0 && !self) input = false;
      if (fd === 1 && !self) output = false;
      continue;
    }
    if (c === '\n' && stageStart >= 0 && !text.slice(stageStart, i).trim()) { stageStart = i + 1; continue; }
    if (c === '\n' || c === ';') return checkStage(i);
    if (c === '&' && text[i - 1] === '|' && i + 1 === stageStart) continue;
    if (c === '&' && text[i - 1] === '>' && /[0-9-]/.test(text[i + 1] ?? '')) continue;
    if (c === '&') {
      if (text[i + 1] === '&' || text[i - 1] !== '|') return checkStage(i);
      continue;
    }
    if (c === '|') {
      if (text[i + 1] === '|') return checkStage(i);
      if (stageStart >= 0 && !input) return false;
      if (stageStart >= 0 && checkStage(i, false)) return true;
      if (!output) return false;
      input = output = true;
      stageStart = i + (text[i + 1] === '&' ? 2 : 1);
    }
  }
  return checkStage(text.length);
}

interface Group { open: number; close: number; kind: '$(' | '<(' | '`'; stmtStart: number }

/** Command / process substitution groups, with the start of the statement each opens in. Linear, quote-aware. */
function substitutionGroups(text: string): Group[] {
  const groups: Group[] = [];
  const stack: Array<{ open: number; kind: Group['kind']; stmtStart: number; quote: string | null; parens: number }> = [];
  let quote: string | null = null;
  let parens = 0;
  let stmtStart = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote === "'") { if (c === "'") quote = null; continue; }
    if (c === '\\') { i++; continue; }
    if (c === '`') {
      const top = stack[stack.length - 1];
      if (top && top.kind === '`') {
        stack.pop();
        groups.push({ open: top.open, close: i, kind: '`', stmtStart: top.stmtStart });
        quote = top.quote; parens = top.parens; stmtStart = top.open + 1;
      } else {
        stack.push({ open: i, kind: '`', stmtStart, quote, parens });
        quote = null; parens = 0; stmtStart = i + 1;
      }
      continue;
    }
    if ((c === '$' || c === '<') && text[i + 1] === '(' && text[i + 2] !== '(' && (c === '$' || quote === null)) {
      stack.push({ open: i, kind: c === '$' ? '$(' : '<(', stmtStart, quote, parens });
      quote = null; parens = 0; stmtStart = i + 2; i++;
      continue;
    }
    if (quote === '"') { if (c === '"') quote = null; continue; }
    if (c === "'" || c === '"') { quote = c; continue; }
    if (c === '(') { parens++; continue; }
    if (c === ')') {
      if (parens > 0) { parens--; continue; }
      const top = stack[stack.length - 1];
      if (top && top.kind !== '`') {
        stack.pop();
        groups.push({ open: top.open, close: i, kind: top.kind, stmtStart: top.stmtStart });
        quote = top.quote; parens = top.parens; stmtStart = top.stmtStart;
      }
      continue;
    }
    if (c === ';' || c === '\n' || c === '&' || c === '|') stmtStart = i + 1;
  }
  return groups;
}

/** Is the output of a substitution group executed: command position, `eval`, a shell's `-c` operand, or a shell/`source` reading a process substitution? */
function groupOutputExecuted(text: string, g: Group): boolean {
  const prefix = text.slice(g.stmtStart, g.open).replace(/^[\s({!]+/, '');
  const words = prefix.trim().split(/[ \t]+/).filter(w => w && w !== '"' && w !== "'").map(w => w.replace(/['"\\]/g, ''));
  let k = 0;
  while (k < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[k]!)) k++;
  const rest = words.slice(k);
  // `$(...)` / `"$(...)"` as the command word itself; `X=$(...)` glued to an
  // assignment is that assignment's value, not a command.
  if (rest.length === 0) {
    return g.kind !== '<(' && (k === 0 || /\s["']?$/.test(text.slice(g.stmtStart, g.open)));
  }
  const base = wordBase(rest[0]!);
  if (base === 'eval') return true;
  if (g.kind === '<(' && (base === 'source' || base === '.' || SHELLS.has(base))) return true;
  if (SHELLS.has(base)) {
    for (let i = 1; i < rest.length; i++) {
      const opt = rest[i]!;
      if (opt === '-o' || opt === '-O') { i++; continue; }
      if (/^-[A-Za-z]+$/.test(opt) && opt.includes('c')) {
        return i === rest.length - 1 || (i === rest.length - 2 && rest[i + 1] === '--');
      }
      if (!/^-[A-Za-z]+$/.test(opt)) break;
    }
  }
  return false;
}

/** A region of `text` holding an interpreter program: an inline `-c`/`-e` body or a heredoc body. `hasSink`: it can start a command itself. */
export interface ProgramRegion { start: number; end: number; plane: 'inline' | 'heredoc'; hasSink?: boolean }

const PATH_LIKE_RE = /^(?:~|\.{1,2})?\/[^\s'"`;|&<>]*$|^[\w.-]+\.(?:sh|bash|zsh|ksh|command)$/;
const shellQuote = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`;

/** Undo the shell's double-quote escapes on an inline program written inside double quotes. */
const unescapeDoubleQuoted = (s: string): string => s.replace(/\\(["\\$`])/g, '$1');

/**
 * The string literals of a program that are not empty, in order, in two readings
 * of a pair of quotes with nothing between them: its second quote can open the
 * next literal, or the pair is an empty literal. The text does not say which one
 * holds (three quotes, a quote in a comment), so both count. No line ends in a
 * literal unless it stands in backticks. A quote that nothing closes is passed
 * over. One pass from the end finds where a literal opened at each quote would
 * close, and one for each reading reads them.
 */
function stringLiterals(body: string): [pairs: string[], empty: string[]] {
  /** For each quote in `body`: where the literal it opens closes, or -1. */
  const closes = new Map<number, number>();
  // For each kind: the quote that closes a literal read from the next
  // character, and from the one after it. -1: none does.
  const quotes = ["'", '"', '`'].map(quote => ({ quote, next: -1, second: -1 }));
  for (let i = body.length - 1; i >= 0; i--) {
    const c = body[i]!;
    for (const q of quotes) {
      let here = q.next;
      if (c === q.quote) { closes.set(i, q.next); here = i; }
      else if (c === '\\') here = /[\n\r\u2028\u2029]/.test(body[i + 1] ?? '') ? -1 : q.second;
      else if (c === '\n' && q.quote !== '`') here = -1;
      q.second = q.next;
      q.next = here;
    }
  }
  const read = (hasEmpty: boolean): string[] => {
    const literals: string[] = [];
    for (let i = 0; i < body.length; i++) {
      const close = closes.get(i) ?? -1;
      if (close < 0 || (close === i + 1 && !hasEmpty)) continue;
      if (close > i + 1) literals.push(body.slice(i + 1, close));
      i = close;
    }
    return literals;
  };
  return [read(false), read(true)];
}

/** String literals of a program as shell lines, plus `sh <path>` for each path-like one. */
function programLines(literals: readonly string[]): string[] {
  const lines: string[] = [];
  for (const raw of literals) {
    const literal = raw.replace(/\\n/g, '\n');
    if (literal.trim() === '') continue;
    lines.push(literal);
    if (PATH_LIKE_RE.test(literal)) lines.push(`sh ${shellQuote(literal)}`);
  }
  return lines;
}

/** Where the producer statement of a region ends (the inline program's closing quote, or the heredoc operator). */
function producerTail(text: string, r: ProgramRegion): number {
  if (r.plane === 'inline') return Math.min(text.length, r.end + 1);
  // Heredoc: the operator sits on the line that ends just before the body.
  const lineEnd = text.lastIndexOf('\n', Math.max(0, r.start - 1));
  const lineStart = text.lastIndexOf('\n', Math.max(0, lineEnd - 1)) + 1;
  const op = text.lastIndexOf('<<', lineEnd);
  return op >= lineStart ? op : lineStart;
}

/**
 * Tools that only pass on, format or save what they read, next to the pure
 * filters above. `plainTool` says with which arguments, and also reads a JSON
 * formatter (`python3 -m json.tool`) and `sed` with one plain script. Behind
 * them a text is routed all the same when the call can run what they show or
 * save; `keptPrograms` decides that.
 */
const PASSIVE_TOOLS: ReadonlySet<string> = new Set(['cat', 'tee', 'column']);

/** Builtins and tools that run nothing from a file. Any other command of a call may run a text that the call saved. */
const QUIET_BUILTINS: ReadonlySet<string> = new Set(['cd', 'echo', 'printf', 'true', ':', 'pwd', 'set', 'export', 'test', '[', 'wait', 'exit', 'umask']);
const QUIET_TOOLS: ReadonlySet<string> = new Set(['ls', 'mkdir', 'date', 'sleep', 'stat', 'du', 'diff', 'touch']);
/** Words that change what a later command word means, or where its output goes, or that begin a compound command. */
const SHELL_CHANGES: ReadonlySet<string> = new Set([
  'eval', 'source', '.', 'exec', 'alias', 'trap', 'enable', 'hash', 'command', 'builtin', 'coproc', 'function', 'autoload', 'fc', 'time',
  'if', 'then', 'else', 'elif', 'fi', 'for', 'while', 'until', 'do', 'done', 'case', 'esac', 'select',
]);
/** A variable that decides which program, library or startup file is loaded. */
const LOADER_VARIABLE_RE = /^(?:\w*PATH|IFS|ENV|BASH_ENV|PROMPT_COMMAND|LD_\w+|DYLD_\w+|PYTHON(?:HOME|STARTUP))(?:\+?=|$)/;
/** A file that something may run later without another command of the call: a script, a hidden or a system file, a hook. */
const RUNNABLE_NAME_RE = /\.(?:sh|bash|zsh|ksh|command|desktop|service|timer|py\w*|pth|so|pl|pm|rb|ts|[cm]?js)$|(?:^|\/)\.(?!\.?\/)[^/]|^\/(?:etc|proc|sys|dev|boot|lib|usr|bin|sbin|opt)\/|cron|hooks?\//i;
/** A file name without a variable, a pattern or a quoted special character. */
const READABLE_NAME_RE = /^[\w./~:%+@,-]+$/;
const SHOWN_DEVICE_RE = /^\/dev\/(?:null|stdout|stderr|tty)$/;

/** Stands for one program in the text `plainStages` reads, and for a quoted character that is not part of a plain word. */
const PROGRAM = '\u0001';
const OPAQUE = '\u0002';

/** One command of a call that `plainStages` can read: its words without quotes, assignments and redirects, and the files it writes. */
interface Stage { name: string; args: string[]; prefixed: boolean; files: string[]; programs: number }

/** Options only, `-` once for the input, and a number only as the value of an option in `valued`. A number that stands alone can be a file name. */
function optionsOnly(args: readonly string[], valued: RegExp): boolean {
  return args.every((a, i) => /^-(?:[^-]|-.)/.test(a) || (a === '-' && args.indexOf(a) === i)
    || (/^\d+$/.test(a) && valued.test(args[i - 1] ?? '')));
}

/**
 * A plain tool: it runs nothing it reads, and `files` gets each file it saves
 * to. In doubt it is not one.
 */
function plainTool({ name, args, prefixed }: Stage, files: string[]): boolean {
  const tool = /^(?:(?:\/usr(?:\/local)?)?\/bin\/)?([\w.-]+)$/.exec(name)?.[1];
  if (!tool || prefixed) return false;
  if (tool === 'tee') {
    if (args.includes('--')) return false;
    files.push(...args.filter(a => !a.startsWith('-')));
    return true;
  }
  // A variable among these arguments could name a file that is written.
  if (/^(?:python[\d.]*|sed|sort|uniq)$/.test(tool) && args.some(a => a.includes('$'))) return false;
  if (/^python[\d.]*$/.test(tool)) return args[0] === '-m' && args[1] === 'json.tool' && optionsOnly(args.slice(2), /^--indent$/);
  if (tool === 'sed') {
    // A line range that is printed or dropped, or one substitution without `e` or `w`.
    const script = args.filter(a => !/^-[nEr]$/.test(a));
    return script.length === 1 && /^(?:(?:\d+(?:,\d+)?)?[pdq]|s\/[^/]*\/[^/]*\/[gIp\d]*)$/.test(script[0]!);
  }
  if (tool === 'less') return false;
  if (tool === 'sort') return !args.some(a => /^(?:-\w*o|--[oc])/.test(a));
  if (tool === 'uniq') return optionsOnly(args, /^(?:-\w*[fsw]|--(?:skip-fields|skip-chars|check-chars))$/);
  return PASSIVE_TOOLS.has(tool) || PURE_FILTERS.has(tool);
}

/**
 * `text` as pipelines of commands, each program of `regions` as one mark.
 * Null when it is more than a plain list of pipelines: a group, a substitution,
 * another here-document, a comment, a quote that does not close, or a character
 * outside ASCII that is not quoted. One pass.
 */
function plainStages(text: string, regions: readonly ProgramRegion[]): Stage[][] | null {
  if (text.includes(PROGRAM) || text.includes(OPAQUE)) return null;
  const pieces: string[] = [];
  let at = 0;
  for (const r of regions) {
    // The shell runs what is substituted inside a program it expands.
    const expands = (): boolean => /\$\(|`/.test(text.slice(r.start, r.end));
    if (r.plane === 'inline') {
      const quote = text[r.start - 1];
      if (r.start - 1 < at || (quote !== '"' && quote !== "'") || text[r.end] !== quote || (quote === '"' && expands())) return null;
      pieces.push(text.slice(at, r.start - 1), PROGRAM);
      at = r.end + 1;
    } else {
      const operator = producerTail(text, r);
      const m = /^<<(?!<)-?[ \t]*(?:'[\w.-]+'|"[\w.-]+"|([\w.-]+))/.exec(text.slice(operator, r.start));
      if (operator < at || !m || (m[1] !== undefined && expands())) return null;
      pieces.push(text.slice(at, operator), PROGRAM, text.slice(operator + m[0].length, r.start));
      const close = text.indexOf('\n', r.end + 1);
      at = close < 0 ? text.length : close + 1;
    }
  }
  const rest = pieces.join('') + text.slice(at);

  const plain = (c: string): string => (/[\w./~:%+=@,$-]/.test(c) ? c : OPAQUE);
  const out: string[] = [];
  let quote = '';
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i]!;
    if (c === quote) quote = '';
    else if (quote === '"' && (c === '`' || (c === '$' && rest[i + 1] === '('))) return null;
    else if (c === '\\' && quote !== "'") {
      const next = rest[++i];
      if (next === undefined) return null;
      if (next !== '\n') out.push(plain(next));
    } else if (quote) out.push(plain(c));
    else if (c === "'" || c === '"') {
      if (rest[i - 1] === '$') return null;
      quote = c;
    } else out.push(c);
  }
  if (quote) return null;
  let shell = out.join('').replace(/\$\{\w+\}/g, '$');
  if (/[(){}`]|<<(?!<)|(?:^|[\s;&|])#|[^\u0001\u0002\t\n -~]/.test(shell.replace(/<<</g, '<'))) return null;
  shell = shell
    .replace(/(?:(?<=\s)\d+)?[<>]&(?:\d+-?|-)(?=[\s;&|]|$)/g, ' ')         // one descriptor copied to another
    .replace(/&>>?|>&|<>|>\||>>/g, '>')
    .replace(/\|&/g, '|')
    .replace(/\|\s*\n/g, '|');
  return shell.split(/\|\||&&|[;&\n]/).map(pipeline => pipeline.split('|').map(command => {
    const files: string[] = [];
    const words = command.replace(/(?:(?<=\s)\d+)?(<<<|<|>)\s*([^\s<>]*)/g, (_all, op: string, target: string) => {
      if (op === '>' && !SHOWN_DEVICE_RE.test(target)) files.push(target);
      return ' ';
    }).split(/\s+/).filter(Boolean);
    let k = 0;
    while (k < words.length && /^\w+\+?=/.test(words[k]!)) k++;
    // An assignment before a command is for that command; one that stands alone is for the shell.
    const args = k < words.length ? words.slice(k + 1) : words;
    return { name: words[k] ?? '', args, prefixed: k > 0, files, programs: command.split(PROGRAM).length - 1 };
  }));
}

/**
 * The programs whose output only reaches plain tools, in a call that cannot run
 * it afterwards. Shown text needs a shell that means what it says. Saved text
 * also needs every other command of the call to be one that runs nothing from a
 * file, a file that is not itself run by one, and a program that does not both
 * start commands and name that file. In doubt a program is not here.
 */
function keptPrograms(text: string, regions: readonly ProgramRegion[]): ReadonlySet<ProgramRegion> {
  const kept = new Set<ProgramRegion>();
  // A module that is named (`python3 -m json.tool`) is a word of the command. A
  // program that stands inside another one is part of its text.
  let end = -1;
  const inOrder = regions.filter(r => r.plane === 'heredoc' || !/-\w*m\s+$/.test(text.slice(Math.max(0, r.start - 40), r.start)))
    .sort((a, b) => a.start - b.start).filter(r => r.end > end && (end = r.end) > 0);
  const pipelines = plainStages(text, inOrder);
  if (!pipelines) return kept;
  const stages = pipelines.flat();
  if (stages.reduce((n, s) => n + s.programs, 0) !== inOrder.length) return kept;
  if (stages.some(s => (s.name !== '' && !/^(?:[\w./~:%+@,-]+|\[)$/.test(s.name)) || SHELL_CHANGES.has(wordBase(s.name))
    || s.args.some(a => LOADER_VARIABLE_RE.test(a)))) return kept;

  const plain = new Set<Stage>();
  let others = 0;                                         // commands that may run a file, the programs themselves included
  const tools: string[] = [];
  for (const s of stages) {
    if (s.programs === 0 && plainTool(s, s.files)) plain.add(s);
    if (s.programs > 0 || !(plain.has(s) || s.name === '' || QUIET_BUILTINS.has(s.name) || QUIET_TOOLS.has(s.name))) others++;
    else if (s.name !== '' && !QUIET_BUILTINS.has(s.name)) tools.push(wordBase(s.name));
  }
  const files = stages.flatMap(s => s.files);
  const toolNames = new Set(tools);
  // With one tool nothing starts after the text is saved, so its name does not matter.
  const canRunSaved = others > 1 || files.some(f => RUNNABLE_NAME_RE.test(f)
    || (tools.length > 1 && (!READABLE_NAME_RE.test(f) || toolNames.has(wordBase(f)))));

  /** Can the program run the file that its own output goes to? */
  const runs = (r: ProgramRegion, file: string): boolean => r.hasSink === true
    && (!READABLE_NAME_RE.test(file) || text.slice(r.start, r.end).includes(wordBase(file)));

  let next = 0;
  for (const pipeline of pipelines) {
    for (const [i, s] of pipeline.entries()) {
      const mine = inOrder.slice(next, next += s.programs);
      if (mine.length !== 1) continue;
      const after = pipeline.slice(i + 1);
      if (after.length > 0 && after.every(t => plain.has(t)) && !pipeline.some(t => t.files.length > 0 && (canRunSaved || t.files.some(f => runs(mine[0]!, f))))) kept.add(mine[0]!);
    }
  }
  return kept;
}

/**
 * #703: shell surfaces for interpreter programs whose output a shell (or any
 * non-filter consumer) runs. Each routed program contributes its string
 * literals as shell lines, plus `sh <path>` for each path-like literal. `whole`
 * is false when the call has more commands than `text`; no tool is then taken
 * as passive. `further` gets the literals in their other reading, where that has
 * a line the first has not.
 */
export function routedProgramSurfaces(text: string, regions: readonly ProgramRegion[], whole = true, further: string[] = []): string[] {
  if (regions.length === 0 || text.length > BLOCK_SURFACE_MAX_LENGTH) return [];
  const groups = substitutionGroups(text);
  let kept: ReadonlySet<ProgramRegion> | undefined;
  const out: string[] = [];
  for (const r of regions) {
    if (r.end <= r.start) continue;
    // A pipe continued over a heredoc resumes AFTER its closing line.
    let pipeline = text;
    if (r.plane === 'heredoc') {
      const close = text.indexOf('\n', r.end + 1);
      pipeline = text.slice(0, r.start) + (close < 0 ? '' : text.slice(close + 1));
    }
    const routed = pipedIntoNonFilter(pipeline, producerTail(text, r))
      || groups.some(g => g.open < r.start && r.end <= g.close && groupOutputExecuted(text, g)
        && pipedIntoNonFilter(text, producerTail(text, r), true));
    if (!routed || (whole && (kept ??= keptPrograms(text, regions)).has(r))) continue;
    let body = text.slice(r.start, r.end);
    if (r.plane === 'inline' && text[r.start - 1] === '"') body = unescapeDoubleQuoted(body);
    const [lines, others] = stringLiterals(body).map(programLines) as [string[], string[]];
    if (lines.length > 0) out.push(lines.join('\n'));
    const known = new Set(lines);
    if (others.some(line => !known.has(line))) further.push(others.join('\n'));
  }
  return out;
}
