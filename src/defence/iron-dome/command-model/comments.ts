/**
 * ADR-002 Phase 2 (#1065; #738, #1113): where a comment starts in shell text.
 *
 * One forward walk over the text. It tracks quotes, escapes, substitutions,
 * groups, arithmetic, brackets and heredocs, and removes a `#` with the rest
 * of its comment where, by these rules, a comment starts:
 *   - shell text: unquoted, at the start of the text or after an unescaped
 *     space, tab or newline (bash breaks words on no other white space). Right
 *     after the quote that opens a `-c` text it ends the reading of its line,
 *     and its text stays;
 *   - an interpreter's heredoc body: by that language's own rules;
 *   - any other heredoc body: data, read a line at a time, except that a line
 *     holding a live substitution stays.
 *
 * A `#` it is not sure about stays as text. A form the walk does not follow is
 * read by the nearest of these rules or ends the walk, and then everything after
 * that point stays.
 * It removes nothing that `stripHashTails` keeps.
 *
 * COST. Every index only moves forward. Look-behind and look-ahead are capped,
 * a search with no cap moves the index to what it finds, is kept for the next
 * one or ends the walk, and heredoc nesting and the heredocs waiting on one line
 * are bounded, so the walk is linear in the text.
 */

/** What reads a heredoc body; `null` when it is data. */
export type HeredocLang = 'sh' | 'python' | 'node' | 'ruby' | 'perl' | 'php' | null;

/** Names a heredoc's reader from its own statement before `<<` and the rest of its line. */
export type HeredocReader = (before: string, after: string) => HeredocLang;

/** Drop every `#` at the start of the text or after white space, to the end of its line. Reads no quotes. */
export function stripHashTails(text: string): string {
  return text.replace(/(^|\s)#[^\n]*/g, '$1 ');
}

/** `text` without its comments, by the rules above. Each becomes one space. */
export function stripShellComments(text: string, reader: HeredocReader): string {
  return text.includes('#') ? readShell(text, reader, false, 0) : text;
}

const MAX_NESTED_BODIES = 4;
/** Heredocs one line may open. */
const MAX_PENDING_HEREDOCS = 16;
/** Characters of a heredoc's line given to the reader on each side. */
const LINE_CONTEXT = 512;
/** Something the outer shell still expands inside an unquoted heredoc body. */
const LIVE_SUBSTITUTION = /`|\$[({]/;
const HEREDOC_OPENER = /<<(-?)[ \t]{0,32}(?:'([^'\n]{1,200})'|"([^"\n\\$`]{1,200})"|(\\?)([\w.+:@%,!-]{1,200}))(?=[\s;&|<>()]|$)/y;
const NOTABLE_WORD = /(?:(case|esac)(?![\w.=-])|alias(?![\w.=-])|(?:expand_aliases|BASH_ALIASES)(?![\w-]))/y;
/** Reserved words after which `((` is still arithmetic. */
const BEFORE_ARITHMETIC = /^(?:(?:if|elif|while|until|then|do|else|time|!|\{)\s+)*(?:for\s*)?$/;
/** What may stand between the start of a statement and its `case` or `esac`. */
const BEFORE_CASE = /^\s*(?:(?:if|elif|while|until|then|do|else|time|!|\{)\s+)*$/;
/** A `case` up to its `in`, with a plain word between them. */
const EMPTY_CASE = /^\s*case\s+[\w$.\/-]+\s+in\s+$/;
/**
 * A backslash the first of two readings takes away, so the second reads other
 * syntax than is written. Backticks and an expanded heredoc body are read twice.
 */
const FIRST_READING_TAKES = /\\(?:[\\`]|\$[({['"]|$)/y;
/** A shell's `-c` right before a quote: the quoted text is itself shell text. */
const INLINE_SHELL = /(?:^|[\s/])(?:ba|z|k|da)?sh(?:[ \t]{1,8}-\w{1,16}){0,4}[ \t]{1,8}-\w{0,16}c[ \t]{1,8}$/;
/** A double-quoted string with nothing the outer shell would change. */
const PLAIN_DOUBLE_QUOTED = /"([^"\\$`]{0,2000})"/y;

interface Frame {
  /** `text`: top level. `group`: `(`, `$(`, `<(`. `glob`: an extended glob. */
  kind: 'text' | 'group' | 'glob' | 'tick' | 'double' | 'param' | 'arith';
  /** Unclosed `[`: a `#` in a subscript is data. */
  brackets: number;
  /** `arith`: unclosed parentheses. */
  parens: number;
  /** `group`: its closing parenthesis continues the word. */
  joins: boolean;
  /** `group`: open `case` commands. -1 in an array, where `case` is a word. */
  cases: number;
  /** `group`: in a `case`, at a pattern whose `)` is still to come. */
  pattern: boolean;
  /** `param`: opened inside double quotes. */
  quoted: boolean;
}

const takenFirst = (text: string, at: number): boolean => {
  FIRST_READING_TAKES.lastIndex = at;
  return FIRST_READING_TAKES.test(text);
};

const lineEnd = (text: string, from: number): number => {
  const at = text.indexOf('\n', from);
  return at < 0 ? text.length : at;
};

/**
 * @param live the outer shell expands this text first (an unquoted heredoc
 *   body), so a comment holding a substitution stays.
 * @param afterQuote a quote comes right before this text, so a `#` at its start
 *   follows no white space.
 */
function readShell(text: string, reader: HeredocReader, live: boolean, depth: number, afterQuote = false): string {
  const n = text.length;
  let out = '';
  let kept = 0;                 // everything before this index is in `out`
  let i = 0;
  let escaped = -1;             // index just past the last escaped character
  let escapedBefore = -1;       // the same for the one before it
  let statement = 0;            // where the current statement starts
  let joinedClose = -1;         // index just past a `)` that continues its word
  let ticks = 0;                // open backtick frames
  let nextTick = -1;
  let nextLine = -1;            // the line end last searched for in backticks
  let alias = false;            // an alias may change how the next line is read
  const pending: Array<{ delimiter: string; tabs: boolean; quoted: boolean; lang: HeredocLang }> = [];
  const frames: Frame[] = [];
  const open = (kind: Frame['kind'], more: Partial<Frame> = {}): void => {
    frames.push({ kind, brackets: 0, parens: 0, joins: false, cases: 0, pattern: false, quoted: false, ...more });
  };
  open('text');
  const replace = (from: number, to: number, by: string): void => {
    out += text.slice(kept, from) + by;
    kept = to;
  };
  const tickFrom = (at: number): number => {
    if (nextTick < at) nextTick = text.indexOf('`', at);
    return nextTick;
  };
  /** The single quote that ends a string, or -1. A backtick ends open backticks first. */
  const quoteEnd = (from: number): number => {
    const close = text.indexOf("'", from);
    return ticks > 0 && tickFrom(from) < close ? -1 : close;
  };
  /** Where a comment at `at` ends, or -1 when that is not certain. */
  const commentEnd = (at: number): number => {
    if (ticks === 0) return lineEnd(text, at);
    if (tickFrom(at) < 0 || text[nextTick - 1] === '\\') return -1;
    if (nextLine < at) nextLine = lineEnd(text, at);
    return Math.min(nextLine, nextTick);
  };
  /** Read the bodies due after the newline before `i`. False: not certain. */
  const readBodies = (): boolean => {
    for (const h of pending) {
      const start = i;
      let line = i;
      let end = -1;
      while (line < n) {
        const eol = lineEnd(text, line);
        let from = line;
        if (h.tabs) while (text[from] === '\t') from++;
        if (eol - from === h.delimiter.length && text.startsWith(h.delimiter, from)) { end = eol; break; }
        line = eol + 1;
      }
      if (end < 0) return false;
      const body = text.slice(start, line);
      const expanded = live || !h.quoted;
      // A continued line takes the next one with it, so this is no end word.
      if (expanded && /(?:^|[^\\])(?:\\\\)*\\\n$/.test(body)) return false;
      if (ticks > 0 && body.includes('`')) return false;
      if (body.includes('#')) replace(start, line, readBody(body, h.lang, reader, expanded, depth + 1));
      i = end;
      if (h !== pending[pending.length - 1]) i++;
    }
    pending.length = 0;
    return true;
  };
  /** Text that is expanded first, or stands in backticks, is an ordinary string here. */
  const inlineShell = (at: number): boolean =>
    !live && ticks === 0 && depth < MAX_NESTED_BODIES && INLINE_SHELL.test(text.slice(Math.max(statement, at - 128), at));

  /**
   * `case` or `esac` in a group: counted when it stands where a command starts,
   * so that the `)` of a pattern does not close the group. False: not certain.
   */
  const countCase = (f: Frame, word: string): boolean => {
    if (word === 'esac' && f.cases === 0) return true;     // a plain word
    const own = i - statement > LINE_CONTEXT ? '?' : text.slice(statement, i);
    // `$(x) case`, `>&case` and `a|esac)` start no command.
    const starts = BEFORE_CASE.test(own) && statement !== joinedClose && !/[<>][&|]$/.test(text.slice(Math.max(0, statement - 2), statement));
    if (f.cases < 0 || !/[\s;&|()]/.test(text[i + 4] ?? ' ')) return false;
    if (word === 'case') {
      if (!starts || f.pattern) return false;
      f.cases++;
      f.pattern = true;
      return true;
    }
    if (!(starts && text[statement - 1] !== '|') && !EMPTY_CASE.test(own)) return false;
    f.cases--;
    f.pattern = false;
    return true;
  };

  walk: while (i < n) {
    const c = text[i]!;
    const f = frames[frames.length - 1]!;
    if (c === '\\') {
      if ((ticks > 0 || live) && takenFirst(text, i)) break;
      if (ticks > 0 && text[i + 1] === '"') break;         // taken too when the backticks are in double quotes
      i += 2;
      escapedBefore = escaped;
      escaped = i;
      continue;
    }
    if (c === '`') {
      if (ticks > 0) {
        if (f.kind !== 'tick') break;
        frames.pop();
        ticks--;
      } else {
        open('tick');
        ticks++;
        statement = i + 1;
      }
      i++;
      continue;
    }
    if (c === '$') {
      const d = text[i + 1];
      const bare = f.kind !== 'double' && !f.quoted;
      if (d === '(' && text[i + 2] === '(') { open('arith', { parens: 2 }); i += 3; continue; }
      if (d === '(') { open('group', { joins: true }); i += 2; statement = i; continue; }
      if (d === '{') {
        if (/[\s|]/.test(text[i + 2] ?? ' ')) break;
        open('param', { quoted: !bare });
        i += 2;
        // `${#x}`, `${x#y}`: a `#` in here is an operator or data.
        continue;
      }
      if (d === '[') break;
      if (d === "'" && bare) {
        const from = i + 2;
        i = from;
        while (i < n && text[i] !== "'") i += text[i] === '\\' ? 2 : 1;
        if (i >= n || (ticks > 0 && tickFrom(from) < i)) break;
        i++;
        continue;
      }
      i++;
      continue;
    }
    if (c === '\n' && f.kind !== 'text' && f.kind !== 'group' && f.kind !== 'tick' && pending.length > 0) break;
    if (f.kind === 'double') {
      if (c === '"') frames.pop();
      i++;
      continue;
    }
    if (f.kind === 'param') {
      if (c === "'") {
        if (f.quoted) break;
        const close = quoteEnd(i + 1);
        if (close < 0) break;
        i = close + 1;
        continue;
      }
      if (c === '"') open('double');
      else if (c === '}') frames.pop();
      i++;
      continue;
    }
    if (f.kind === 'arith') {
      if (c === "'" || c === '"') break;
      // `10#7` and `$#`: part of a number or a variable.
      if (c === '#' && (escaped === i || !/[\d$]/.test(text[i - 1]!))) break;
      if (c === '(') f.parens++;
      else if (c === ')') {
        f.parens--;
        if (f.parens === 1 && text[i + 1] !== ')') break;   // two groups after all
        if (f.parens === 0) { frames.pop(); joinedClose = i + 1; }
      }
      i++;
      continue;
    }

    // Command text: top level, a group, a glob or backticks.
    if (c === '\n') {
      if (alias) break;
      i++;
      if (pending.length > 0 && !readBodies()) break;
      statement = i;
      continue;
    }
    if (c === "'") {
      const close = quoteEnd(i + 1);
      if (close < 0) break;
      if (inlineShell(i)) replace(i + 1, close, readShell(text.slice(i + 1, close), reader, false, depth + 1, true));
      i = close + 1;
      continue;
    }
    if (c === '"') {
      PLAIN_DOUBLE_QUOTED.lastIndex = i;
      const m = inlineShell(i) ? PLAIN_DOUBLE_QUOTED.exec(text) : null;
      if (m) {
        const close = i + m[0].length - 1;
        replace(i + 1, close, readShell(m[1]!, reader, false, depth + 1, true));
        i = close + 1;
        continue;
      }
      open('double');
      i++;
      continue;
    }
    if (c === '#') {
      // The shell takes a line continuation away, so what stands before it counts.
      const continued = escaped === i && text[i - 1] === '\n';
      const at = continued ? i - 2 : i;
      if (continued && escapedBefore === at) break;
      if (escaped === i && !continued) {
        i++;
        continue;
      }
      const prev = at === 0 ? (afterQuote ? ';' : '\n') : text[at - 1]!;
      const afterBlank = prev === ' ' || prev === '\t' || prev === '\n';
      if (afterBlank || ';&|(<>'.includes(prev)) {
        if (f.brackets > 0 || f.kind === 'glob') break;
        const end = commentEnd(i);
        if (end < 0) break;
        if (afterBlank && !(live && LIVE_SUBSTITUTION.test(text.slice(i, end)))) replace(i, end, ' ');
        i = end;
        continue;
      }
      if (prev === ')' && joinedClose !== at) break;
      i++;
      continue;
    }
    if (c === '(') {
      const prev = i > 0 && escaped !== i ? text[i - 1]! : '';
      if (text[i + 1] === '(') {
        if (i - statement > LINE_CONTEXT || !BEFORE_ARITHMETIC.test(text.slice(statement, i).trimStart())) break;
        open('arith', { parens: 2 });
        i += 2;
        continue;
      }
      if (f.kind === 'glob' || (prev !== '' && '?*+@!'.includes(prev))) open('glob');
      else open('group', { joins: prev === '<' || prev === '>', cases: prev === '=' || escaped === i ? -1 : 0 });
      i++;
      statement = i;
      continue;
    }
    if (c === ')') {
      if (f.brackets > 0 && f.kind !== 'text') break;      // in a subscript it closes nothing
      if (f.kind === 'group' && f.cases > 0) {
        if (!f.pattern) break;
        f.pattern = false;
      } else if (f.kind === 'group' || f.kind === 'glob') {
        frames.pop();
        if (f.joins || f.kind === 'glob') joinedClose = i + 1;
      }
      i++;
      statement = i;
      continue;
    }
    if (c === '<' && text[i + 1] === '<') {
      if (text[i + 2] === '<') { i += 3; continue; }
      HEREDOC_OPENER.lastIndex = i;
      const m = pending.length < MAX_PENDING_HEREDOCS ? HEREDOC_OPENER.exec(text) : null;
      if (!m) break;
      const after = i + m[0].length;
      pending.push({
        delimiter: m[2] ?? m[3] ?? m[5]!,
        tabs: m[1] === '-',
        quoted: m[5] === undefined || m[4] === '\\',
        lang: reader(
          text.slice(Math.max(statement, i - LINE_CONTEXT), i),
          text.slice(after, after + LINE_CONTEXT).split('\n', 1)[0]!,
        ),
      });
      i = after;
      continue;
    }
    // A `[` that is a word of its own opens no subscript, except in an array.
    if (c === '[') {
      if (f.brackets > 0 || f.cases < 0 || escaped === i || (i > 0 && /\w/.test(text[i - 1]!))) f.brackets++;
    } else if (c === ']') f.brackets = Math.max(0, f.brackets - 1);
    else if (c === ';' || c === '|' || c === '&') {
      if (c === ';' && f.cases > 0 && /[;&]/.test(text[i + 1] ?? '')) f.pattern = true;
      statement = i + 1;
    }
    else if ((c === 'a' || c === 'c' || c === 'e' || c === 'B') && (i === 0 || !/[\w-]/.test(text[i - 1]!))) {
      NOTABLE_WORD.lastIndex = i;
      const m = NOTABLE_WORD.exec(text);
      if (m) {
        if (m[1] === undefined) alias = true;
        else if (f.kind === 'group' && !countCase(f, m[1])) break walk;
        i += m[0].length;
        continue;
      }
    }
    i++;
  }
  return out + text.slice(kept);
}

function readBody(body: string, lang: HeredocLang, reader: HeredocReader, live: boolean, depth: number): string {
  if (depth > MAX_NESTED_BODIES || lang === 'node') return body;   // no `#` comments in JS
  if (lang === 'sh') return readShell(body, reader, live, depth);
  if (lang !== null) return readProgram(body, lang, live);
  if (!live) return stripHashTails(body);
  return body.replace(/(^|\s)#[^\n]*/g, (tail: string, blank: string) => (LIVE_SUBSTITUTION.test(tail) ? tail : `${blank} `));
}

/**
 * Constructs this reader does not follow. From the first one on, every `#`
 * stays: their contents can hold a quote or a `#` that is not what it looks
 * like. Python's own case, a nested quote in an f-string, is met in the walk.
 */
const UNFOLLOWED: Record<'ruby' | 'perl' | 'php', RegExp> = {
  ruby: /[%/`?]|<<|#\{|^=|__END__/m,
  perl: /[/`]|<<|\b(?:q[qwrx]?|m|s|y|tr|format)\b|\$['"#]|\w'|^=|__(?:END|DATA)__/m,
  php: /`|<<<|\{\$|\$\{/,
};
const PHP_OPEN = /<\?(?:php\b|=)?/g;
const PYTHON_FORMAT_PREFIX = /(?:^|[^\w])(?:[ft]r?|r[ft])$/i;

/** An interpreter's program text, by that language's comment and string rules. */
function readProgram(body: string, lang: 'python' | 'ruby' | 'perl' | 'php', live: boolean): string {
  const n = body.length;
  const stop = lang === 'python' ? -1 : body.search(UNFOLLOWED[lang]);
  const limit = stop < 0 ? n : stop;
  let out = '';
  let kept = 0;
  let i = 0;
  /** PHP runs only what is inside its tags. */
  const toPhp = (from: number): number => {
    PHP_OPEN.lastIndex = from;
    const m = PHP_OPEN.exec(body);
    return m ? m.index + m[0].length : n;
  };
  if (lang === 'php') i = toPhp(0);

  while (i < limit) {
    const c = body[i]!;
    if (live && c === '\\' && takenFirst(body, i)) break;
    if (lang === 'php') {
      if (c === '?' && body[i + 1] === '>') { i = toPhp(i + 2); continue; }
      if (c === '/' && body[i + 1] === '*') {
        const close = body.indexOf('*/', i + 2);
        if (close < 0) break;
        i = close + 2;
        continue;
      }
      if (c === '#' && body[i + 1] === '[') { i += 2; continue; }   // an attribute
    }
    const slashes = lang === 'php' && c === '/' && body[i + 1] === '/';
    if (c === '#' || slashes) {
      let end = i;
      while (end < n && body[end] !== '\n') {
        if (lang === 'php' && body[end] === '?' && body[end + 1] === '>') break;
        if (lang !== 'ruby' && lang !== 'perl' && body[end] === '\r' && body[end + 1] !== '\n') break;
        end++;
      }
      const afterBlank = i === 0 || /\s/.test(body[i - 1]!);
      if (!slashes && afterBlank && !(live && LIVE_SUBSTITUTION.test(body.slice(i, end)))) {
        out += body.slice(kept, i) + ' ';
        kept = end;
      }
      i = end;
      continue;
    }
    if (c === '"' || c === "'") {
      const quote = lang === 'python' && body.startsWith(c + c + c, i) ? c + c + c : c;
      const format = lang === 'python' && PYTHON_FORMAT_PREFIX.test(body.slice(Math.max(0, i - 3), i));
      let fields = 0;
      let j = i + quote.length;
      while (j < n && !body.startsWith(quote, j)) {
        const d = body[j]!;
        if (d === '\\') {
          if (live && takenFirst(body, j)) return out + body.slice(kept);
          j += 2;
          continue;
        }
        if (lang === 'python' && quote.length === 1 && (d === '\n' || d === '\r')) return out + body.slice(kept);
        if (format && fields === 0 && (d === '{' || d === '}') && body[j + 1] === d) { j += 2; continue; }
        if (format && d === '{') fields++;
        else if (format && d === '}') fields = Math.max(0, fields - 1);
        j++;
      }
      // Unclosed, or a quote inside an f-string's own field.
      if (j >= n || fields > 0) break;
      i = j + quote.length;
      continue;
    }
    i += c === '\\' ? 2 : 1;
  }
  return out + body.slice(kept);
}
