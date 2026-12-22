/**
 * ADR-002 Phase 3 (#1065): extra surfaces for the always-block list.
 *
 * The fixed block list matches command TEXT. A shell reads text through
 * quoting, escaping and its own output plumbing, so the same command can be
 * spelled in ways the list never sees (#504), or arrive as the output of a
 * program the guard reads as data (#703). This module derives, from one exec
 * command, candidate execution surfaces. `evaluateToolCall`
 * classifies each with the unchanged classifier and merges a result ONLY when
 * it gates (block or approval) and matches or outranks what the typed command already
 * earned. So:
 *
 *   - it can only ever ADD a gate; an allow verdict is bit-for-bit unchanged;
 *   - no program is exempt by name, and nothing is relieved by spelling;
 *   - when a shape cannot be read (a decode that is not clean text, a write
 *     that is not a literal, a consumer that cannot be placed), no surface is
 *     derived and today's treatment stands.
 *
 * Four derivations, each pure and synchronous, with an input length cap:
 *
 * 1. `normaliseCommandText` (#504): a conservative alternate spelling with
 *    default-ignorable code points (zero-width, direction controls, variation
 *    selectors) taken out, empty quote pairs glued to a word removed
 *    (`r''m`, `""/`), and an unquoted backslash before an ASCII letter or
 *    digit removed (`r\m`). These are selected shell forms; the
 *    first is the fail-closed reading of an executable word (ADR-002 v3 §3.7).
 *    Confusable code points are NOT folded (operand normalisation is an open
 *    owner decision: `504/fullwidth-solidus-target`).
 * 2. `decodedLiteralPrograms` (#504 B16): a literal base64 payload decoded in
 *    the same command that also runs `eval`, `source` or a shell. The decoded
 *    text, when it is clean printable text, is a surface.
 * 3. `sameCommandScriptWrites` (#504 B29/P12): `echo`/`printf` literals
 *    redirected into a file by the same command. The caller overlays them on
 *    the script resolver, so a later `sh f.sh` in the same command folds the
 *    bytes the command itself wrote.
 * 4. `routedProgramSurfaces` (#703): an inline interpreter program (`-c`/`-e`
 *    plane) or interpreter heredoc whose stdout is consumed by anything other
 *    than a pure filter, or by `eval` / `sh -c` / command position through a
 *    command substitution. The program's string literals become shell lines,
 *    and each path-like literal becomes `sh <path>`, so the resolver folds
 *    what a program that prints that file would hand the shell. A program
 *    piped only into pure filters (#190) derives nothing.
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
const LITERAL_DECODE_RE = /\b(?:echo|printf)\s+(?:-[neE]+\s+|(['"]?)%s\1\s+)?(['"]?)([A-Za-z0-9+/]{8,4096}={0,2})\2\s*\|\s*base64\s+(?:-d|-D|--decode)\b/g;

/** Clean text: printable, tab and newline only. */
const isCleanText = (s: string): boolean => s.length > 0 && !/[\u0000-\u0008\u000B-\u001F\u007F\uFFFD]/.test(s);

/**
 * #504 B16: literal base64 payloads decoded in a command that also evaluates
 * or runs a shell. Strict: the payload must re-encode to itself and decode to
 * clean UTF-8 text; anything else derives nothing (today's treatment).
 */
export function decodedLiteralPrograms(text: string): string[] {
  if (text.length > BLOCK_SURFACE_MAX_LENGTH || !text.includes('base64') || !EXECUTING_CONSUMER_RE.test(text)) return [];
  const out: string[] = [];
  LITERAL_DECODE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LITERAL_DECODE_RE.exec(text)) !== null && out.length < 16) {
    // Restrict to a direct pipeline or a named capture immediately evaluated.
    const before = text.slice(0, m.index).trim();
    const after = text.slice(LITERAL_DECODE_RE.lastIndex).trim();
    const capture = /^(?:cd[ \t]+[./\w-]+[ \t]*;[ \t]*)?([A-Za-z_]\w*)=\$\($/.exec(before);
    if (capture) {
      const consumer = /^\)\s*(?:;|&&)\s*eval\s+(?:"\$(\w+)"|\$(\w+))\s*;?$/.exec(after);
      if (!consumer || (consumer[1] ?? consumer[2]) !== capture[1]) continue;
    } else if (before || !/^\|\s*(?:\/bin\/)?(?:ba|da|z|k)?sh\s*;?$/.test(after)) continue;
    const b64 = m[3]!;
    const bytes = Buffer.from(b64, 'base64');
    if (bytes.toString('base64') !== b64) continue;
    const decoded = bytes.toString('utf8');
    if (isCleanText(decoded)) out.push(decoded);
  }
  return out;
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

export interface ScriptWrite { content: string; append: boolean }

/**
 * #504 B29 / P12: files the same command writes from a literal `echo` /
 * `printf` with a stdout redirect, keyed by path as written (a leading `./`
 * dropped). Only fully literal statements are read: an expansion, a
 * substitution or any other redirect makes the statement unread.
 */
export function sameCommandScriptWrites(text: string): Map<string, ScriptWrite> {
  const out = new Map<string, ScriptWrite>();
  if (text.length > BLOCK_SURFACE_MAX_LENGTH || !text.includes('>')) return out;
  for (const stmt of statementsOf(text)) {
    const words = wordsOf(stmt.trim());
    if (!words || words.length < 3) continue;
    const cmd = words[0]!;
    const base = cmd.op ? '' : cmd.text.slice(cmd.text.lastIndexOf('/') + 1);
    if (base !== 'echo' && base !== 'printf') continue;
    const ops = words.filter(w => w.op);
    if (ops.length !== 1) continue;
    const opAt = words.indexOf(ops[0]!);
    const target = words[opAt + 1];
    if (!target || target.op) continue;
    const args = words.filter((w, k) => k > 0 && k !== opAt && k !== opAt + 1).map(w => w.text);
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
    const key = stripDotSlash(target.text);
    const prior = out.get(key);
    const append = ops[0]!.op === '>>';
    out.set(key, append && prior ? { content: prior.content + content, append: prior.append } : { content, append });
  }
  return out;
}

/** Only replay a later literal shell invocation, not the entire command.
 * No replay across pipelines, background jobs, or here documents. */
export function writtenRuns(text: string): { command: string; writes: Map<string, ScriptWrite> }[] {
  if (!text.includes('>') || text.includes('<<') || /\||&(?!&)/.test(text.replace(/&&/g, ';'))) return [];
  const writes = new Map<string, ScriptWrite>();
  const seen = new Set<string>();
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
    if (parts.length === 2 && SHELLS.has(wordBase(parts[0]!.text))) {
      const key = stripDotSlash(parts[1]!.text);
      const w = writes.get(key);
      if (!w) continue;
      const identity = JSON.stringify([stmt.trim(), w.append, w.content]);
      if (seen.has(identity)) continue;
      seen.add(identity);
      runs.push({ command: stmt.trim(), writes: new Map([[key, w]]) });
      if (runs.length === 8) break;
    } else if (stmt.includes('>')) {
      for (const [key, w] of sameCommandScriptWrites(stmt)) {
        const prev = writes.get(key);
        writes.set(key, w.append && prev ? { content: prev.content + w.content, append: prev.append } : w);
      }
    }
  }
  return runs;
}

/** Wrap a resolver so files written by the same command resolve to what the command wrote (appended to the file's prior bytes for `>>`). */
export function overlayResolver(
  writes: ReadonlyMap<string, ScriptWrite>,
  base: ((p: string) => string | null) | undefined,
): (p: string) => string | null {
  return (p: string): string | null => {
    const w = writes.get(stripDotSlash(p));
    let prior: string | null = null;
    if (!w || w.append) {
      try { prior = typeof base === 'function' ? base(p) : null; } catch { prior = null; }
    }
    if (!w) return prior;
    return w.append && typeof prior === 'string' ? prior + w.content : w.content;
  };
}

/** Pure filters: they read their input as data and run nothing from it (#703 / #190). Not sed, awk, xargs, tee or any interpreter. */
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
      if (/^-[A-Za-z]*c[A-Za-z]*$/.test(opt)) {
        return i === rest.length - 1 || (i === rest.length - 2 && rest[i + 1] === '--');
      }
      if (!/^-[A-Za-z]+$/.test(opt)) break;
    }
  }
  return false;
}

/** A region of `text` holding an interpreter program: an inline `-c`/`-e` body or a heredoc body. */
export interface ProgramRegion { start: number; end: number; plane: 'inline' | 'heredoc' }

const STRING_LITERAL_RE = /'((?:[^'\\\n]|\\.){1,4096})'|"((?:[^"\\\n]|\\.){1,4096})"|`((?:[^`\\]|\\.){1,4096})`/g;
const PATH_LIKE_RE = /^(?:~|\.{1,2})?\/[^\s'"`;|&<>]*$|^[\w.-]+\.(?:sh|bash|zsh|ksh|command)$/;
const shellQuote = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`;

/** Undo the shell's double-quote escapes on an inline program written inside double quotes. */
const unescapeDoubleQuoted = (s: string): string => s.replace(/\\(["\\$`])/g, '$1');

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
 * #703: shell surfaces for interpreter programs whose output a shell (or any
 * non-filter consumer) runs. Each routed program contributes its string
 * literals as shell lines, plus `sh <path>` for each path-like literal.
 */
export function routedProgramSurfaces(text: string, regions: readonly ProgramRegion[]): string[] {
  if (regions.length === 0 || text.length > BLOCK_SURFACE_MAX_LENGTH) return [];
  const groups = substitutionGroups(text);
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
    if (!routed) continue;
    let body = text.slice(r.start, r.end);
    if (r.plane === 'inline' && text[r.start - 1] === '"') body = unescapeDoubleQuoted(body);
    const lines: string[] = [];
    STRING_LITERAL_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = STRING_LITERAL_RE.exec(body)) !== null && lines.length < 128) {
      const literal = (m[1] ?? m[2] ?? m[3] ?? '').replace(/\\n/g, '\n');
      if (literal.trim() === '') continue;
      lines.push(literal);
      if (PATH_LIKE_RE.test(literal)) lines.push(`sh ${shellQuote(literal)}`);
    }
    if (lines.length > 0) out.push(lines.join('\n'));
  }
  return out;
}
