/**
 * A shell text with the values of variables in its command words.
 *
 * The shell puts the values of variables into a word before it looks up a program:
 * `a=x; b=y; $a$b z` runs `xy z`. `withNamesFilled` writes a command word that way
 * when each variable in it has a value that is written in the same text, before the
 * word. Arguments and targets stay as they are.
 *
 * A value is known from `a=x`, `a=x b=y`, `a+=x`, `export a=x`, the words of a `for`,
 * and from other known values in it, where the shell gives the word that value.
 *
 * This is not full coverage.
 *
 * A branch or a loop can leave more than one written value. The first is written in the
 * place of the word. For each further one the pipeline is written again on a line of its
 * own, behind the line it ends on.
 *
 * It reads no shell text itself. The guard's shell reading says which words, statements
 * and lists it finds (`NameNotes`). The result is only read by the rules, beside the text
 * as it is written, and never run.
 */

import { addPiece, JoinedWords, JOINS_WORDS_RE, lastUpTo, MAX_TEXTS_DEEP, written, type Edit, type NotedWord, type WordPiece } from './redirection-order.js';
import { ARRAY_PART } from './send-destinations.js';

/** What the shell reading tells of a text, in its order. */
export interface NameNotes {
  /** A word of the statement under way; redirections and the words of `X=(…)` are none. */
  word: (word: NotedWord) => void;
  /** The text of a `<<<`. */
  fed: (word: NotedWord) => void;
  /** The statement under way ends at `at`; `chained`: how it follows the one before. */
  end: (chained: 'and' | 'pipe' | undefined, at: number, arithmetic: boolean) => void;
  /** A `(…)`, a substitution or an `X=(…)` begins at `at`, and ends. */
  open: (at: number) => void;
  close: () => void;
}

export interface NameReader {
  /** Reads `text` for `notes` and gives its here-documents; `asBody`: only the
   *  substitutions in it are commands. */
  read: (text: string, asBody: boolean, notes: NameNotes) => ReadonlyArray<{ text: string; literal: boolean; reader: readonly string[]; start: number; end: number }>;
  /** Where the command stands in the words of a statement, behind its wrappers. */
  commandIndex: (words: string[]) => number;
  /** Where the text for the other host begins in the arguments of an `ssh`. */
  sshTextIndex: (args: readonly string[]) => number;
  /** Whether the program these words start reads another language than the shell's. */
  otherLanguage: (words: readonly string[]) => boolean;
  /** Take steps from the budget of the reading; whether they were left. */
  spend: (steps: number) => boolean;
}

/** Values of one word. */
const MAX_VALUES = 4;
/** Characters of a value, and of a word with its values in it. */
const MAX_LENGTH = 4_096;
/** Steps for each character that is written: the rules read it, too. */
const WRITTEN_STEPS = 4;
/** Steps for each change of a branch when its values join those of the others. */
const BRANCH_STEPS = 16;

/** The written values a variable can have: none when it is not known, `many` when
 *  they are not told apart. */
type Values = readonly string[] | 'many';

/** A part of a word: a variable by its name, or text. */
interface Segment { name?: string; text: string; quoted: boolean; }

/** A word with its variables filled in: as it is written, and the words it gives. */
interface FilledWord { text: string; words: string[]; }

/** Whether `w` is `text` with no part of it in quotes or behind a backslash. */
const isPlain = (w: NotedWord, text: string): boolean => w.word === text && w.pieces.length === 0;

/** A command word that is replaced, with each text it can be. */
interface Fill { start: number; end: number; texts: string[]; }

/** An open `if`, loop, `case` or `{`. */
interface Frame {
  kind: 'if' | 'loop' | 'case' | 'brace';
  /** Its commands may not run at all. */
  maybe: boolean;
  /** It is a stage of a pipeline. */
  piped: boolean;
  /** Where the pipeline it stands in begins, and the fills before it. */
  from: number;
  fills: number;
  /** The changes when it began, and when its first branch did. */
  mark: number;
  base?: number;
  inBranch: boolean;
  /** What the finished branches set, each with the number of branches that did. */
  set: Map<string, { values: Values; branches: number }>;
  branches: number;
  /** One of its branches always runs. */
  complete: boolean;
  /** `case`: the next words are a pattern. */
  pattern: boolean;
}

/** An open list: the text itself, `(…)` or a substitution. */
interface Level {
  words: NotedWord[];
  fed: NotedWord[];
  frames: Frame[];
  mark: number;
  /** A `{` that comes next is the body of a function. */
  defines: boolean;
  /** In a `[[ … ]]` or the `(…)` of a `case` pattern: its words are no command, nor is
   *  what follows a `&&`, a `|` or a `(` there. */
  tests: boolean;
}

const VARIABLE_RE = /\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})/y;
const ASSIGNMENT_RE = /^([A-Za-z_]\w*)(\[[^=]*\])?(\+?)=/;
/** A name, or an element of an array. */
const NAME_RE = /^([A-Za-z_]\w*)(?:\[.*\])?$/s;
/** Text that means the same with and without quotes. */
const PLAIN_RE = /^[\w./:,@%+=~-]*$/;
/** The same with patterns, which the shell expands in a value without quotes. */
const PLAIN_OR_PATTERN_RE = /^[\w./:,@%+=~*?[\]-]*$/;
/** Commands whose arguments are assignments. */
const DECLARES_RE = /^(?:export|readonly|declare|typeset|local)$/;
/** Their options that leave a value as it is written; the `-n` of `export` is one too. */
const PLAIN_OPTION_RE = /^(?:--|[-+][gprx]*)$/;
/** Commands that set or unset the variables they are given by name. */
const SETS_RE = /^(?:read|mapfile|readarray|unset|getopts|let|printf|wait)$/;
/** Only a line continuation. */
const CONTINUED_RE = /^(?:\\\n)+$/;
const EMPTY_LIST_RE = /^\(\s*\)/;

/** A cheap test, one pass: something that sets a variable, and one that is read behind it. */
export function mayFillName(text: string): boolean {
  const first = text.search(/\w[\]+]?\+?=|\b(?:for|select)\b/);
  return first >= 0 && /\$[{\w\\]/.test(text.slice(first));
}

const alike = (p: WordPiece): boolean => p.end - p.start === p.length;
/** Whether the shell expands a `$` that stands in this part of a word. */
const isLive = (p: WordPiece): boolean => alike(p) && (p.quote === '' || p.quote === '"' || p.quote === 'body');
const piecesOf = (w: NotedWord): WordPiece[] =>
  (w.pieces.length > 0 ? w.pieces : [{ at: 0, length: w.word.length, start: w.start, end: w.start + w.word.length, quote: '' }]);

function union(a: Values, b: Values): Values {
  if (a === 'many' || b === 'many') return 'many';
  const all = [...new Set([...a, ...b])];
  return all.length > MAX_VALUES ? 'many' : all;
}

/** The variables of one text while it is read, and the edits that fill its words. */
class NameWalk implements NameNotes {
  /** Texts in this one: words read as one text each, and the words of their statement. */
  readonly inner: Array<{ words: NotedWord[]; statement: readonly string[] }> = [];
  readonly fills: Fill[] = [];
  /** Pipelines that are written again. */
  private readonly again: Array<{ start: number; end: number; fills: Fill[]; line: number }> = [];
  private readonly values: Map<string, Values>;
  /** The values at the end of a line with a `<<`, by where the next line begins. */
  private readonly atLine: Array<{ start: number; values: Map<string, Values> }> = [];
  /** Every change since the outermost open list or frame began, with the value before it. */
  private readonly changes: Array<{ name: string; before: Values | undefined }> = [];
  private readonly levels: Level[] = [this.newLevel()];
  /** The pipeline of the outermost list. One that goes on behind a `}` or a `done` begins
   *  with that block; `own`: the fills up to the end of the block. */
  private unit = { start: 0, fills: 0, own: 0, fresh: true };
  /** Something stands behind the last separator of the outermost list. */
  private some = false;

  constructor(
    private readonly text: string,
    private readonly asBody: boolean,
    /** Where a `$` stands that the shell around this text expands. */
    private readonly taken: ReadonlySet<number>,
    private readonly reader: NameReader,
    /** Every pipeline with a filled word is written again as it stands, too. */
    private readonly keep: boolean,
    /** Given each filled word: as it is written, and as the shell reads it. */
    private readonly put: Set<string>,
    /** What is known where the text begins. */
    known: ReadonlyMap<string, Values> = new Map(),
  ) {
    this.values = new Map(known);
  }

  /** What is known at a here-document that starts at `at`. */
  knownAt(at: number): ReadonlyMap<string, Values> | undefined {
    const { atLine } = this;
    return atLine.length > 0 && atLine[0]!.start <= at ? atLine[lastUpTo(atLine.length, k => atLine[k]!.start, at)]!.values : undefined;
  }

  /** No list is open but the text itself, or in the body of a here-document a substitution. */
  private get outermost(): boolean {
    return this.levels.length === (this.asBody ? 2 : 1);
  }

  private newLevel(tests = false): Level {
    return { words: [], fed: [], frames: [], mark: this.changes?.length ?? 0, defines: false, tests };
  }

  word(word: NotedWord): void {
    this.levels.at(-1)!.words.push(word);
  }

  fed(word: NotedWord): void {
    this.levels.at(-1)!.fed.push(word);
  }

  open(at: number): void {
    if (this.asBody && this.levels.length === 1) {
      this.unit = { start: at + (this.text[at] === '`' ? 1 : 2), fills: this.fills.length, own: this.fills.length, fresh: true };
      this.some = false;
    } else {
      this.some = true;
      if (this.outermost) this.unit.fresh = false;
    }
    const { tests, frames } = this.levels.at(-1)!;
    this.levels.push(this.newLevel(this.text[at] === '(' && (tests || frames.at(-1)?.pattern === true)));
  }

  close(): void {
    const done = this.levels.pop();
    if (done) this.undo(done.mark);
    // `(a)` as the pattern of a `case`.
    const frame = this.levels.at(-1)?.frames.at(-1);
    if (frame?.pattern) this.beginBranch(frame);
  }

  end(chained: 'and' | 'pipe' | undefined, at: number, arithmetic: boolean): void {
    const level = this.levels.at(-1)!;
    const { outermost } = this;
    if (this.asBody && this.levels.length === 1) return;
    const { words, fed } = level;
    level.words = [];
    level.fed = [];
    const c = at < this.text.length ? this.text[at]! : '';
    const next = this.text[at + 1];
    const last = this.text[at - 1];
    const pipe = c === '|' && next !== '|' && last !== '|';
    const apart = pipe || (c === '&' && next !== '&' && last !== '&' && last !== '|' && last !== ';');
    if (!arithmetic) this.statement(level, words, fed, chained, apart, c);
    if (c === '\n' && this.values.size > 0 && this.text.slice(this.text.lastIndexOf('\n', at - 1) + 1, at).includes('<<') && this.reader.spend(this.values.size)) {
      this.atLine.push({ start: at + 1, values: new Map(this.values) });
    }
    if ((c === ';' || c === '&') && last === ';') this.endOfCase(level, c);
    if (c === '(' && words.length > 0 && EMPTY_LIST_RE.test(this.text.slice(at, at + 16))) level.defines = true;
    if (!outermost) return;
    const some = this.some || words.length > 0;
    if (c === '(') { this.some ||= words.length > 0; return; }
    this.some = false;
    if (pipe || (chained === 'pipe' && !some)) return;
    this.endUnit(at, c === '\n' || c === '');
  }

  /** The pipeline of the outermost list ends at `at`, and with `line` the line too. */
  private endUnit(at: number, line: boolean): void {
    const end = Math.min(at, this.text.length);
    if (this.fills.slice(this.unit.own).some(f => this.keep || f.texts.length > 1)) {
      this.again.push({ start: this.unit.start, end, fills: this.fills.slice(this.unit.fills), line: -1 });
    }
    if (line) for (let k = this.again.length - 1; k >= 0 && this.again[k]!.line < 0; k--) this.again[k]!.line = Math.min(end + 1, this.text.length);
    this.unit = { start: end + 1, fills: this.fills.length, own: this.fills.length, fresh: true };
  }

  // ── Statements ──

  private statement(level: Level, words: NotedWord[], fed: NotedWord[], chained: 'and' | 'pipe' | undefined, apart: boolean, c: string): void {
    const open = c !== ';' && !words.some(w => w.word === ']]');
    if (level.tests) { level.tests = open; return; }
    const top = level.frames.at(-1);
    if (top?.pattern) {
      if (words[0] && isPlain(words[0], 'esac')) top.pattern = false;
      else {
        if (words.some(w => isPlain(w, '*'))) top.complete = !top.maybe;
        if (c === ')') this.beginBranch(top);
        return;
      }
    }
    const from = this.keywords(level, words, chained, apart);
    level.tests = open && words[from]?.word === '[[' && words[from]!.pieces.length === 0;
    if (words.length > 0 && this.outermost) this.unit.fresh = false;
    if (level.frames.at(-1)?.pattern && c === ')') this.beginBranch(level.frames.at(-1)!);
    this.textsIn(words, fed);
    let first = from;
    while (first < words.length && ASSIGNMENT_RE.test(words[first]!.word)) first++;
    if (first < words.length) {
      this.command(words.slice(first), chained, apart);
    } else if (chained !== 'pipe' && !apart) {
      for (let k = from; k < first; k++) this.assign(words[k]!, chained === 'and');
    }
  }

  /** Takes the keywords in front of a statement, and gives where its first other word stands. */
  private keywords(level: Level, words: readonly NotedWord[], chained: 'and' | 'pipe' | undefined, apart: boolean): number {
    const { frames } = level;
    let n = 0;
    for (; n < words.length; n++) {
      const w = words[n]!;
      if (w.pieces.length > 0) break;
      const top = frames.at(-1);
      const begin = (kind: Frame['kind'], maybe = false): Frame => {
        const frame: Frame = {
          kind, maybe: maybe || chained === 'and', piped: chained === 'pipe', from: this.unit.start, fills: this.unit.fills,
          mark: this.changes.length, inBranch: false, set: new Map(), branches: 0, complete: false, pattern: false,
        };
        frames.push(frame);
        return frame;
      };
      if (w.word === '{') { this.beginBranch(begin('brace', level.defines)); level.defines = false; }
      else if (w.word === 'if') begin('if');
      else if (w.word === 'while' || w.word === 'until') begin('loop');
      else if (w.word === 'then' && top?.kind === 'if') this.beginBranch(top);
      else if (w.word === 'do' && top?.kind === 'loop') this.beginBranch(top);
      else if ((w.word === 'else' || w.word === 'elif') && top?.kind === 'if') {
        this.endBranch(top);
        if (w.word === 'else') { top.complete = !top.maybe; this.beginBranch(top); }
      } else if (top && w.word === { if: 'fi', loop: 'done', case: 'esac', brace: '}' }[top.kind]) {
        this.endFrame(top, apart);
        frames.pop();
        if (this.outermost && this.unit.fresh) this.unit = { start: top.from, fills: top.fills, own: this.fills.length, fresh: false };
      } else if (w.word === 'function') {
        level.defines = true;
        n++;
      } else if (w.word === 'for' || w.word === 'select') {
        begin('loop');
        this.loopWords(words.slice(n + 1));
        return words.length;
      } else if (w.word === 'case') {
        const frame = begin('case');
        frame.pattern = true;
        if (words[n + 3] && isPlain(words[n + 3]!, '*')) frame.complete = !frame.maybe;
        return words.length;
      } else if (w.word !== '!') {
        break;
      }
    }
    if (n > 0 && this.outermost && this.unit.fresh) this.unit.start = words[Math.min(n, words.length) - 1]!.end;
    return n;
  }

  /** `NAME in WORDS` of a `for`. */
  private loopWords([name, , ...items]: readonly NotedWord[]): void {
    if (!name || !NAME_RE.test(name.word)) return;
    let values: Values = [];
    for (const item of items) {
      if (!this.reader.spend(1)) return;
      const segments = this.segments(item);
      if (segments?.some(s => s.name === undefined && !s.quoted && /[*?[{]/.test(s.text))) continue;
      for (const chosen of this.choices(segments) ?? []) values = union(values, fillWord(segments!, chosen).words);
      if (values === 'many') break;
    }
    this.set(name.word, values);
  }

  /** The words of a command: its command word is filled, and what it sets is noted. */
  private command(words: readonly NotedWord[], chained: 'and' | 'pipe' | undefined, apart: boolean): void {
    const filled = new Map<number, FilledWord[]>();
    let name = '';
    let at = words.length;
    for (let choice = 0, choices = 1; choice < choices; choice++) {
      const { reader } = this;
      const now = words.map(w => w.word);
      const from = words.map((_, k) => k);
      for (;;) {
        if (!reader.spend(now.length)) return;
        const index = reader.commandIndex(now);
        // Words that are empty in a row go together.
        let upTo = index;
        const put: string[] = [];
        while (put.length === 0 && upTo < now.length && from[upTo]! >= 0) {
          const own = from[upTo]!;
          let forms = filled.get(own);
          if (!forms) {
            const segments = now[upTo]!.includes('$') ? this.segments(words[own]!) : undefined;
            const chosen = segments?.some(s => s.name !== undefined) ? this.choices(segments, true) : undefined;
            if (!chosen) break;
            forms = chosen.map(c => fillWord(segments!, c));
            filled.set(own, forms);
            choices = Math.max(choices, forms.length);
          }
          put.push(...forms[choice % forms.length]!.words);
          upTo++;
        }
        if (upTo === index) {
          if (choice === 0) {
            name = now[index] ?? '';
            const own = from[index] ?? words.length;
            if (own >= 0) at = own;                      // else it is in the word filled last
          }
          break;
        }
        // The first word that is not empty can be a wrapper: the command stands behind it.
        const own = from[upTo - 1]!;
        now.splice(index, upTo - index, ...put);
        from.splice(index, upTo - index, ...put.map(() => -1));
        if (choice === 0) at = own;
      }
    }
    for (const [k, forms] of [...filled].sort(([a], [b]) => a - b)) {
      if (!this.reader.spend(WRITTEN_STEPS * forms[0]!.text.length)) return;
      this.fills.push({ start: words[k]!.start, end: words[k]!.end, texts: forms.map(f => f.text) });
      for (const f of forms) for (const w of [f.text, f.words.join(' ')]) if (w.trim() !== '') this.put.add(w);
    }
    if (chained === 'pipe' || apart) return;
    const maybe = chained === 'and';
    const args = words.slice(at + 1);
    if (DECLARES_RE.test(name)) {
      const plain = args.every(w => !/^[-+]/.test(w.word) || PLAIN_OPTION_RE.test(w.word) || (name === 'export' && w.word === '-n'));
      for (const w of args) if (ASSIGNMENT_RE.test(w.word)) this.assign(w, maybe, true, plain);
    } else if (SETS_RE.test(name) && (name !== 'printf' || args[0]?.word.startsWith('-v'))) {
      for (const w of args) {
        const set = NAME_RE.exec(w.word) ?? (name === 'let' ? /^([A-Za-z_]\w*)/.exec(w.word) : null);
        if (set) this.set(set[1]!, [], maybe);
      }
    }
  }

  /** Notes the texts among the words of a statement that may be shell texts. */
  private textsIn(words: readonly NotedWord[], fed: readonly NotedWord[]): void {
    const isText = (w: NotedWord): boolean => w.pieces.length > 0 && mayFillName(w.word);
    let joins = words.findIndex(w => JOINS_WORDS_RE.test(w.word)) + 1;
    if (joins === 0) joins = words.length;
    const statement = words.map(w => w.word);
    if (/ssh$/.test(statement[joins - 1] ?? '')) joins += this.reader.sshTextIndex(statement.slice(joins));
    const texts = [...words.slice(0, joins), ...fed].filter(isText).map(w => [w]);
    const joined = words.slice(joins);
    if (joined.some(w => w.pieces.length > 0)) texts.push(joined);
    for (const t of texts) this.inner.push({ words: t, statement });
  }

  // ── Values ──

  /** `NAME=value`, in front of a statement or as an argument of a command that declares
   *  it; `plain`: that has no option that changes the value. */
  private assign(w: NotedWord, maybe: boolean, declared = false, plain = true): void {
    const [head, name, element, append] = ASSIGNMENT_RE.exec(w.word)!;
    const first = piecesOf(w)[0]!;
    // A quoted name is no assignment, unless a command declares it.
    if (!alike(first) || first.length < head.length || (first.quote !== '' && !declared)) return;
    // Another element of an array can leave the value of the name as it is.
    if (element !== undefined) return this.set(name!, [], true);
    let values: Values = [];
    if (plain) {
      const segments = this.segments(w, head.length);
      const chosen = this.choices(segments);
      if (chosen) values = chosen.map(c => segments!.map((s, k) => (s.name === undefined ? s.text : c[k]!)).join(''));
      if (append) {
        const before = this.values.get(name!) ?? [];
        values = before === 'many' ? 'many' : before.flatMap(b => (values as readonly string[]).map(v => b + v));
      }
      if (values !== 'many') {
        const all = [...new Set(values)];
        values = all.length > MAX_VALUES ? 'many' : all.every(v => v.length <= MAX_LENGTH) ? all : [];
      }
    }
    this.set(name!, values, maybe);
  }

  private set(name: string, values: Values, maybe = false): void {
    const before = this.values.get(name);
    if (this.levels.length > 1 || this.levels[0]!.frames.length > 0) this.changes.push({ name, before });
    else this.changes.length = 0;
    this.values.set(name, maybe && before !== undefined ? union(before, values) : values);
  }

  private undo(mark: number): void {
    this.reader.spend(this.changes.length - mark);
    while (this.changes.length > mark) {
      const { name, before } = this.changes.pop()!;
      if (before === undefined) this.values.delete(name);
      else this.values.set(name, before);
    }
  }

  private beginBranch(frame: Frame): void {
    frame.pattern = false;
    frame.inBranch = true;
    frame.base ??= this.changes.length;
  }

  private endBranch(frame: Frame): void {
    if (!frame.inBranch || frame.base === undefined) return;
    frame.inBranch = false;
    frame.branches++;
    if (!this.reader.spend(BRANCH_STEPS * (this.changes.length - frame.base))) return;
    for (const name of new Set(this.changes.slice(frame.base).map(c => c.name))) {
      const known = frame.set.get(name);
      const values = this.values.get(name) ?? [];
      frame.set.set(name, known ? { values: union(known.values, values), branches: known.branches + 1 } : { values, branches: 1 });
    }
    this.undo(frame.base);
  }

  /** `;;` ends a branch of a `case`. After `;&` the next one goes on with its values. */
  private endOfCase(level: Level, c: string): void {
    const frame = level.frames.at(-1);
    if (frame?.kind !== 'case' || frame.pattern) return;
    if (c === ';') this.endBranch(frame);
    frame.pattern = true;
  }

  private endFrame(frame: Frame, apart: boolean): void {
    if (frame.kind !== 'brace' || frame.maybe) {
      this.endBranch(frame);
      for (const [name, { values, branches }] of frame.set) {
        this.set(name, frame.complete && branches === frame.branches ? values : union(this.values.get(name) ?? [], values));
      }
    }
    if (frame.piped || apart) this.undo(frame.mark);
  }

  /** The parts of a word from `from` on; none when the shell alone knows its text. */
  private segments(w: NotedWord, from = 0): Segment[] | undefined {
    const { word } = w;
    if (word.includes('\0') || word.includes(ARRAY_PART)) return undefined;
    const pieces = piecesOf(w);
    const out: Segment[] = [];
    for (let n = 0; n < pieces.length;) {
      const p = pieces[n++]!;
      const live = p.quote === '' || p.quote === '"';
      // A substitution that names an interpreter.
      if (live && !alike(p) && p.length !== 1) return undefined;
      let end = p.at + p.length;
      if (live && alike(p)) {
        for (let q = pieces[n]; q && q.quote === p.quote && alike(q) && CONTINUED_RE.test(this.text.slice(pieces[n - 1]!.end, q.start)); q = pieces[++n]) end = q.at + q.length;
      }
      let at = Math.max(p.at, from);
      if (at >= end) continue;
      const quoted = p.quote !== '' || !alike(p);
      if (!live || !alike(p)) { out.push({ text: word.slice(at, end), quoted }); continue; }
      const part = word.slice(0, end);
      for (let d = part.indexOf('$', at); d >= 0; d = part.indexOf('$', at)) {
        VARIABLE_RE.lastIndex = d;
        const m = VARIABLE_RE.exec(part);
        if (!m || this.taken.has(sourceOf(pieces, d))) return undefined;
        if (d > at) out.push({ text: part.slice(at, d), quoted });
        out.push({ name: m[1] ?? m[2]!, text: '', quoted });
        at = d + m[0].length;
      }
      if (at < end) out.push({ text: part.slice(at), quoted });
    }
    return this.reader.spend(out.length) ? out : undefined;
  }

  /** The values of the variables among `segments`, each at the index of its segment,
   *  once for each word they can give. `split`: the shell splits them into words. */
  private choices(segments: readonly Segment[] | undefined, split = false): string[][] | undefined {
    if (!segments) return undefined;
    const ownSeparators = split && this.values.has('IFS');
    let all: Array<{ values: string[]; length: number }> = [{ values: [], length: 0 }];
    for (const s of segments) {
      const values = s.name === undefined ? [''] : this.values.get(s.name) ?? [];
      if (values === 'many' || values.length === 0 || all.length * values.length > MAX_VALUES) return undefined;
      if (ownSeparators && s.name !== undefined && !s.quoted && !values.every(v => /^[\w./-]*$/.test(v))) return undefined;
      if (values.length > 1) all = all.flatMap(a => values.map(v => ({ values: [...a.values, v], length: a.length + v.length })));
      else for (const a of all) { a.values.push(values[0]!); a.length += values[0]!.length + s.text.length; }
      if (all.some(a => a.length > MAX_LENGTH)) return undefined;
    }
    return all.map(a => a.values);
  }

  // ── The result ──

  /** The edits of the text, without those of the texts in it. */
  edits(documents: ReadonlyArray<{ start: number; end: number }>): Edit[] {
    const { text } = this;
    const edits: Edit[] = this.fills.map(f => ({ id: 0, start: f.start, end: f.end, put: [f.texts[0]!] }));
    const ends = new Map(documents.map(d => [d.start, d.end]));
    for (const { start, end, fills, line } of this.again) {
      const from = line < 0 ? text.length : line;
      let to = from;
      for (let close = ends.get(to); close !== undefined && close >= to && to < text.length; close = ends.get(to)) {
        const nl = text.indexOf('\n', close);
        to = nl < 0 ? text.length : nl + 1;
      }
      const inOrder = [...fills].sort((a, b) => a.start - b.start);
      const forms = fills.reduce((n, f) => Math.max(n, f.texts.length), 1);
      for (let k = 1; k < forms + Number(this.keep); k++) {
        let copy = '';
        let at = start;
        for (const f of k < forms ? inOrder : []) {
          copy += text.slice(at, f.start) + f.texts[k % f.texts.length]!;
          at = f.end;
        }
        copy += text.slice(at, end);
        const body = copy.includes('<<') && !this.asBody ? text.slice(from, to) : '';
        if (!this.reader.spend(WRITTEN_STEPS * (copy.length + body.length))) return edits;
        // In a substitution, inside its bracket.
        if (this.asBody) { edits.push({ id: 0, start: end, end, put: [`\n${copy}`] }); continue; }
        const lines = `${copy}\n${body}`.replace(/\n$/, '');
        edits.push({ id: 0, start: to, end: to, put: [text[to - 1] === '\n' ? `${lines}\n` : `\n${lines}`] });
      }
    }
    return edits;
  }
}

/** Where the character `at` of a word stands in the text. */
function sourceOf(pieces: readonly WordPiece[], at: number): number {
  const p = pieces[lastUpTo(pieces.length, i => pieces[i]!.at, at)]!;
  return alike(p) ? p.start + at - p.at : p.end - 1;
}

/** The word of `segments` with `values`, one at the index of each variable. A value
 *  without quotes is split at its blanks, and its patterns stay patterns. */
function fillWord(segments: readonly Segment[], values: readonly string[]): FilledWord {
  const words: string[] = [];
  let word: string | null = null;
  let plain = '';
  let text = '';
  for (const [k, s] of segments.entries()) {
    const value = s.name === undefined ? s.text : values[k]!;
    if (s.name === undefined || s.quoted) {
      word = (word ?? '') + value;
      plain += value;
      text += s.quoted ? (value === '' ? '""' : written(value, '')) : value;
      continue;
    }
    for (const [n, field] of value.split(/[ \t\n]+/).entries()) {
      if (n > 0) {
        if (word !== null) words.push(word);
        word = null;
        plain += ' ';
        text += ' ';
      }
      if (field === '') continue;
      word = (word ?? '') + field;
      plain += field;
      text += PLAIN_OR_PATTERN_RE.test(field) ? field : written(field, '');
    }
  }
  if (word !== null) words.push(word);
  return { text: words.length > 0 && words.every(w => w !== '' && PLAIN_RE.test(w)) ? plain : text, words };
}

/** The text of a here-document as one word: with the escapes its shell takes away, and
 *  without the tabs a `<<-` does. */
function documentWord(d: { text: string; literal: boolean; start: number; end: number }, part: string): NotedWord {
  const out: NotedWord = { word: '', pieces: [], start: d.start, end: d.end };
  let at = d.start;
  for (const m of d.text.matchAll(d.literal ? /[^\n]*\n|[^\n]+/g : /\\[\\$`\n]|\\|[^\\\n]*\n|[^\\\n]+/g)) {
    if (m.index === 0 || d.text[m.index - 1] === '\n') while (part[at] === '\t' && d.text[m.index] !== '\t') at++;
    const isEscape = !d.literal && m[0].length === 2 && m[0].startsWith('\\');
    const put = isEscape ? m[0].slice(1).replace('\n', '') : m[0];
    addPiece(out.pieces, out.word.length, put.length, at, at + m[0].length, d.literal ? 'text' : 'body');
    out.word += put;
    at += m[0].length;
  }
  return out;
}

/** Where in the text of `words` a `$` stands that is expanded before that text is read. */
function takenIn(words: readonly NotedWord[], taken: ReadonlySet<number>): Set<number> {
  const out = new Set<number>();
  let from = 0;
  for (const w of words) {
    for (const p of piecesOf(w)) {
      const part = w.word.slice(p.at, p.at + p.length);
      for (let k = part.indexOf('$'); k >= 0; k = part.indexOf('$', k + 1)) {
        if (isLive(p) || taken.has(alike(p) ? p.start + k : p.end - 1)) out.add(from + p.at + k);
      }
    }
    from += w.word.length + 1;
  }
  return out;
}

/**
 * `text` with the written values of variables in its command words, and in those of the
 * texts in it; the same string when there is none. `keep`: every pipeline with such a
 * word stands in it as it is written, too. `put` is given the words that were filled.
 */
export function withNamesFilled(text: string, reader: NameReader, keep = false, put = new Set<string>()): string {
  const editsOf = (part: string, asBody: boolean, depth: number, taken: ReadonlySet<number>, known?: ReadonlyMap<string, Values>): Edit[] => {
    if (depth > MAX_TEXTS_DEEP || !(known || mayFillName(part))) return [];
    const walk = new NameWalk(part, asBody, taken, reader, keep, put, known);
    const documents = reader.read(part, asBody, walk);
    const edits = walk.edits(documents);
    /** The edits of a text in this one, as edits of this one. */
    const within = (words: NotedWord[], body = false, known?: ReadonlyMap<string, Values>): void => {
      const inner = new JoinedWords(words, part);
      if (inner.text.length >= part.length) return;
      for (const e of editsOf(inner.text, body, depth + 1, takenIn(words, taken), known)) {
        // What is written grows with each level of quotes.
        let steps = 1;
        for (const o of inner.outward(e)) {
          edits.push(o);
          for (const p of o.put) steps += typeof p === 'string' ? WRITTEN_STEPS * p.length : 1;
        }
        if (!reader.spend(steps)) return;
      }
    };
    for (const { words, statement } of walk.inner) if (!reader.otherLanguage(statement)) within(words);
    for (const d of documents) {
      // The substitutions in it are commands of the shell around it.
      if (!d.literal && /`|\$\(/.test(d.text)) within([documentWord({ ...d, literal: true }, part)], true, walk.knownAt(d.start));
      if (mayFillName(d.text) && !reader.otherLanguage(d.reader)) within([documentWord(d, part)]);
    }
    // At one place, a line that is written again comes first.
    return edits.sort((a, b) => a.start - b.start || a.end - b.end);
  };
  let out = '';
  let from = 0;
  for (const { start, end, put } of editsOf(text, false, 0, new Set())) {
    if (start < from) continue;
    out += text.slice(from, start);
    for (const p of put) out += typeof p === 'string' ? p : text.slice(p[0], p[1]);
    from = end;
  }
  return from === 0 && out === '' ? text : out + text.slice(from);
}
