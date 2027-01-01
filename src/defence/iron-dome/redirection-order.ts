/**
 * A shell text with its redirections behind the command they belong to.
 *
 * The shell takes a redirection anywhere in a simple command: `>log cmd a`,
 * `cmd >log a` and `cmd a >log` run the same. `withRedirectionsBehind` writes the
 * first two like the last one where the guard's reading finds them: in the statements,
 * and in the texts a command is given (a quoted word, a here-document, a string of
 * another language). One that already stands behind the words comes first, then
 * the moved ones in their order. They stand apart as `cmd a ;>log` where nothing
 * depends on them (`standsApart`); the words and assignments stay where they are.
 *
 * An edit is made in the text it belongs to, and `outward` takes it to the text
 * around that, in the quoting that is open there. Two things are left out: a file for
 * a `cat` whose output becomes text, and, when the operator of a here-document moves
 * in a quoted text, a body with nothing to move. The result is only read by the
 * rules, beside the text as it is written, and never run.
 *
 * It reads no shell text itself. The guard's shell reading notes where the
 * redirections and words stand (`RedirectionNotes`), and draws on its own budget.
 */

/** What is open where a character stands: `'`, `"`, `$` for `$'`, nothing, or `body`
 *  in a here-document, `string` in a program's string and `text` in a text that has
 *  no quoting of its own. */
export type Quote = '' | "'" | '"' | '$' | 'body' | 'string' | 'text';

/** A part of a word and where it stands in the text. */
export interface WordPiece {
  /** Offset in the word as the shell has it, and there its length. */
  at: number;
  length: number;
  start: number;
  end: number;
  quote: Quote;
}

/** One word of a statement. */
export interface NotedWord {
  word: string;
  /** None when the word stands in the text as it is, from `start`. */
  pieces: WordPiece[];
  start: number;
  end: number;
}

/** The words and redirections of the statement under way. */
export interface NotedStatement {
  /** The words that may hold a text of their own: quoted ones, and every word
   *  behind an `eval` or `ssh`, which put those together to one text. */
  texts: NotedWord[];
  /** Where in `texts` the words of the `eval` or `ssh` begin. */
  asOneFrom?: number;
  /** The text of a `<<<`. */
  fed?: NotedWord;
  cuts: Array<{ start: number; end: number }>;
  /** How many of `cuts` have a word behind them, and where the last word ends. */
  leading: number;
  end: number;
  /** The first word that is no keyword and no assignment. */
  command?: string;
  /** All of its words. */
  words: readonly string[];
}

/** A pipeline under way: where its last command ends, so far, and whether a `|`
 *  stands behind it. All of its commands share it. */
export interface NotedPipeline { end: number; open: boolean; }

export interface RedirectionNotes {
  /** Redirections with a word of their command behind them, and where its last word
   *  ends; `after` is the end of the redirections that follow it. */
  moves: Array<{
    cuts: Array<{ start: number; end: number }>;
    to: number;
    after: number;
    /** The program runs its pipe: they are to stand behind the pipeline, or behind
     *  the last word at its end, as a statement of their own. */
    own: boolean;
    pipeline: NotedPipeline;
    /** An interpreter is among the words. */
    runs: boolean;
    /** The command reads a pipe. */
    piped: boolean;
    /** A program that reads nothing from stdin is among the words. */
    filesOnly: boolean;
    /** The command stands in a substitution, so more words can follow. */
    inner: boolean;
    /** `cat` whose output becomes text of the command around it: its redirections to
     *  and from files are left out, as this text is only read beside the one that is written. */
    spliced: boolean;
  }>;
  /** Statements with a quoted word that holds a redirection operator, or with a `<<<`. */
  statements: NotedStatement[];
  /** Every redirection, wherever it stands in its command. */
  all: Array<{ start: number; end: number }>;
  /** What the shell takes away when it joins two lines, a backslash and its line break,
   *  and the `&` of `|&`, which is a pipe. In the order of the text. */
  joins: Array<{ start: number; end: number }>;
  /** The first here-document without its last line: where its text begins. */
  open?: { start: number; literal: boolean; end: string };
}

export const newNotes = (): RedirectionNotes => ({ moves: [], statements: [], all: [], joins: [] });

/** A here-document, as the reading records it. */
interface NotedDocument { text: string; literal: boolean; reader: readonly string[]; start: number; end: number; }

export interface RedirectionReader {
  /** The notes for `text`; `asBody`: only the substitutions in it are commands. */
  read: (text: string, asBody: boolean) => { notes: RedirectionNotes; documents: readonly NotedDocument[] };
  /** Whether the program these words start reads another language than the shell's. */
  otherLanguage: (words: readonly string[]) => boolean;
  /** Whether this file is one of the scripts the call runs. */
  runs: (path: string) => boolean;
  /** Take steps from the budget of the reading; whether they were left. */
  spend: (steps: number) => boolean;
}

/** What a word looks like in a command and not behind an operand of `((…))`. */
const COMMAND_LIKE_RE = /^(?:[\w./"'$~\0]|--|-[A-Za-z])/;
const OPERATOR_RE = /[<>]/;

export const JOINS_WORDS_RE = /(?:^|\/)(?:eval|ssh)$/;

export function newStatement(): NotedStatement {
  return { texts: [], cuts: [], leading: 0, end: 0, words: [] };
}

/** Add a word that ends at `end` to the statement; `leading` says that no command
 *  word came yet, `noted` gives the word with its place. */
export function noteWord(
  said: NotedStatement, word: string, end: number, quoted: boolean, leading: boolean, arithmetic: boolean, noted: (word: string) => NotedWord,
): void {
  if (arithmetic && !COMMAND_LIKE_RE.test(word)) said.cuts.length = said.leading;
  said.leading = said.cuts.length;
  said.end = end;
  if (!leading) said.command ??= quoted ? '' : word;
  if (said.asOneFrom !== undefined || OPERATOR_RE.test(word)) said.texts.push(noted(word));
  if (!leading && said.asOneFrom === undefined && JOINS_WORDS_RE.test(word)) said.asOneFrom = said.texts.length;
}

/** A program that runs what a pipe gives it. */
const PIPE_RUNNER_RE = /^(?:.*\/)?(?:bash|sh|zsh|ksh|dash|ash|python\d?(?:\.\d+)?|perl|ruby|node|php)$/i;

/** Programs that read nothing from stdin. */
const FILES_ONLY_RE = /^(?:.*\/)?(?:ln|cp|mv|install|scp|rsync)$/;
/** A redirection that puts a file on stdin. */
const STDIN_FILE_RE = /^0*<(?![<&>])/;

/** The statement of `words` is complete, a command of `pipeline`; `piped`: it reads
 *  a pipe. In `[[ a > b ]]` nothing is redirected. */
export function noteStatement(
  notes: RedirectionNotes, said: NotedStatement, words: readonly string[], piped: boolean, inner: boolean, pipeline: NotedPipeline,
): void {
  if (said.command !== '[[') for (const cut of said.cuts) notes.all.push(cut);
  // A statement of its own stands behind the redirections that follow the words.
  const after = Math.max(said.end, said.cuts.at(-1)?.end ?? 0);
  pipeline.end = after;
  pipeline.open = false;
  if (said.leading > 0 && said.command !== undefined && said.command !== '[[') {
    const runs = words.some(w => PIPE_RUNNER_RE.test(w));
    if (said.leading < said.cuts.length) said.cuts.length = said.leading;
    notes.moves.push({ cuts: said.cuts, to: said.end, after, own: runs && piped, pipeline, runs, piped, filesOnly: words.some(w => FILES_ONLY_RE.test(w)), inner, spliced: inner && words[0] === 'cat' });
  }
  if (said.fed || said.texts.some(w => OPERATOR_RE.test(w.word))) {
    said.words = words;
    notes.statements.push(said);
  }
}

/** A cheap test, one pass: a redirection operator, and a word anywhere behind it. */
export function mayHoldLeadingRedirection(text: string): boolean {
  const first = text.search(/[<>]|\$'/);
  return first >= 0 && /[ \t\n'][^\s;&|<>)#]/.test(text.slice(first + 1));
}

/** A part of a text, from the first offset up to the second. */
type Range = readonly [from: number, to: number];

/** In one text: `start` up to `end` is replaced by `put`, strings as they are to be
 *  read there and ranges of the same text as they stand. */
export interface Edit {
  /** The redirection it belongs to: its old place and its new one. */
  id: number;
  start: number;
  end: number;
  put: Array<string | Range>;
}

/** What closes and what opens a quote. */
const closing = (q: Quote): string => (q === '$' ? "'" : q === "'" || q === '"' ? q : '');
const opening = (q: Quote): string => (q === '$' ? "$'" : closing(q));

/** Text that means the same with and without quotes. */
const PLAIN_RE = /^[\w./:,=@%+-]*$/;
/** Text that means the same in every quote. */
const LITERAL_RE = /^[^$`\\'"]*$/;

/** `text` as it is written where `quote` is open. */
export function written(text: string, quote: Quote): string {
  switch (quote) {
    case "'": return text.replace(/'/g, `'\\''`);
    case '"': return text.replace(/["\\$`]/g, '\\$&');
    case '$': return text.replace(/['\\]/g, '\\$&');
    case 'body': return text.replace(/[\\$`]/g, '\\$&');
    case 'string': return text.replace(/["'\\`]/g, '\\$&').replace(/\n/g, '\\n');
    case 'text': return text;
    default: return PLAIN_RE.test(text) ? text : `'${written(text, "'")}'`;
  }
}

/** The index of the last of `n` places, in order, that is not behind `k`. */
export function lastUpTo(n: number, at: (i: number) => number, k: number): number {
  let low = 0;
  let high = n - 1;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    if (at(mid) <= k) low = mid;
    else high = mid - 1;
  }
  return low;
}

/** Words of the text `outer` as one text, each a space after the one before. */
export class JoinedWords {
  text = '';
  private readonly pieces: WordPiece[] = [];
  private readonly starts: number[] = [];

  constructor(private readonly words: readonly NotedWord[], private readonly outer: string) {
    for (const w of words) {
      if (this.starts.length > 0) this.text += ' ';
      const at = this.text.length;
      this.starts.push(at);
      if (w.pieces.length === 0) this.pieces.push({ at, length: w.word.length, start: w.start, end: w.start + w.word.length, quote: '' });
      for (const p of w.pieces) this.pieces.push(at === 0 ? p : { ...p, at: p.at + at });
      this.text += w.word;
    }
  }

  /** Where the character at `k` stands in `outer`, and what is open there. */
  private place(k: number): { start: number; end: number; quote: Quote } {
    const { pieces } = this;
    const p = pieces[lastUpTo(pieces.length, i => pieces[i]!.at, k)]!;
    const alike = p.end - p.start === p.length;
    return { start: alike ? p.start + k - p.at : p.start, end: alike ? p.start + k - p.at + 1 : p.end, quote: p.quote };
  }

  /** The parts of a range that stand in one word each. */
  private perWord(from: number, to: number): Array<{ word: NotedWord; first: number; from: number; to: number }> {
    const { words, starts } = this;
    const out: ReturnType<JoinedWords['perWord']> = [];
    for (let n = lastUpTo(starts.length, i => starts[i]!, from); n < words.length && starts[n]! < to; n++) {
      const first = starts[n]!;
      const part = { word: words[n]!, first, from: Math.max(from, first), to: Math.min(to, first + words[n]!.word.length) };
      if (part.from < part.to) out.push(part);
    }
    return out;
  }

  /** `put` where `open` is open, with `after` open behind it. */
  private outwardPut(put: Edit['put'], open: Quote, after: Quote): Edit['put'] {
    const { text, words } = this;
    const out: Edit['put'] = [];
    let now = open;
    let waiting = '';
    const write = (): void => {
      // Between the words of an `eval` a space is a space.
      const space = now === '' && words.length > 1 && waiting.startsWith(' ') ? ' ' : '';
      out.push(space + written(waiting.slice(space.length), now));
      waiting = '';
    };
    for (const p of put) {
      if (typeof p === 'string') { waiting += p; continue; }
      let last = p[0];
      for (const { from, to } of this.perWord(p[0], p[1])) {
        if (from > last) waiting += ' ';
        last = to;
        const [a, b] = [this.place(from), this.place(to - 1)];
        // Text that reads the same in the quotes that are open needs none of its own.
        const alike = now !== '' && (a.quote === "'" || a.quote === '"') && a.quote === b.quote ? LITERAL_RE : PLAIN_RE;
        if (a.quote !== now && alike.test(text.slice(from, to))) { waiting += text.slice(from, to); continue; }
        write();
        if (now !== a.quote) out.push(closing(now) + opening(a.quote));
        out.push([a.start, b.end]);
        now = b.quote;
      }
      if (p[1] > last) waiting += ' ';
    }
    write();
    if (now !== after) out.push(closing(now) + opening(after));
    return out.filter(p => p !== '');
  }

  /** An edit of `text` one level out, as edits of `outer`: read by the shell's own
   *  quoting, the edited `outer` gives the edited `text`. */
  outward({ id, start, end, put }: Edit): Edit[] {
    const { text, starts, outer } = this;
    if (start === end) {
      // Two places in `outer` are this one: behind the character before it, and in
      // front of the next. A quote that is open saves one of its own.
      const before = this.place(start - 1);
      const next = start < text.length && !(starts.length > 1 && starts[lastUpTo(starts.length, i => starts[i]!, start + 1)] === start + 1) ? this.place(start) : undefined;
      let at = before.end;
      let { quote } = before;
      if (quote === '' && (outer[at] === "'" || outer[at] === '"')) quote = outer[at++] as Quote;
      else if (quote === '' && next && next.quote !== '') { at = next.start; quote = next.quote; }
      return [{ id, start: at, end: at, put: this.outwardPut(put, quote, quote) }];
    }
    // The spaces between words stay, as something else can stand there too.
    return this.perWord(start, end).map(({ word, first, from, to }, n) => {
      const fill = n === 0 ? put : [];
      if (to === first + word.word.length) {
        if (from === first) return { id, start: word.start, end: word.end, put: this.outwardPut(fill, '', '') };
        const [a, b] = [this.place(from), this.place(to - 1)];
        return { id, start: a.start, end: b.end, put: this.outwardPut(fill, a.quote, b.quote) };
      }
      const [a, b] = [this.place(from), this.place(to)];
      const whole = from === first && a.quote !== b.quote;
      return { id, start: whole ? word.start : a.start, end: b.start, put: this.outwardPut(fill, whole ? '' : a.quote, b.quote) };
    });
  }
}

/** Whether a text is a program whose strings may be shell texts; `written`: this
 *  call writes the program and does not run it. */
export type OtherLanguage = boolean | 'written';

/** A tag of a markup language, such as `<p>`, `</li>` or `<a href="x">`. */
const TAG_RE = /<[/!]?(?:h[1-6]|[a-z](?:[^<>\n]*[^<>\s\d&])?)>/i;

/** A quoted line of a mail or a Markdown text: one or more `>` at its beginning and
 *  a blank behind them, as in `> text` and `>> text`. `>log` is a redirection. */
const QUOTED_LINE_RE = /\n[ \t]*>(?:[ \t]*>)*[ \t]/;

/** The strings of a program in another language, each as a word. A string with
 *  markup or a quoted line in a program that is only written is left out: its `<` and
 *  `>` are no redirections, and the text is read again, with every string, when it runs. */
function stringsOf(program: string, language: OtherLanguage): NotedWord[] {
  const out: NotedWord[] = [];
  for (let i = 0; i < program.length; i++) {
    const q = program[i]!;
    if (q !== '"' && q !== "'" && q !== '`') continue;
    const long = q !== '`' && program.startsWith(q + q + q, i);
    const mark = long ? q + q + q : q;
    const w: NotedWord = { word: '', pieces: [], start: i, end: i };
    let j = i + mark.length;
    for (; j < program.length && !program.startsWith(mark, j) && (long || q === '`' || program[j] !== '\n');) {
      const escaped = program[j] === '\\' && j + 1 < program.length;
      const c = !escaped ? program[j]! : program[j + 1] === 'n' ? '\n' : program[j + 1] === 't' ? '\t' : program[j + 1]!;
      addPiece(w.pieces, w.word.length, 1, j, j + (escaped ? 2 : 1), 'string');
      w.word += c;
      j += escaped ? 2 : 1;
    }
    i = w.end = Math.min(j + mark.length, program.length);
    i--;
    if (OPERATOR_RE.test(w.word) && !(language === 'written' && (TAG_RE.test(w.word) || QUOTED_LINE_RE.test(w.word)))) out.push(w);
  }
  return out;
}

/** `length` characters at `at` in a word stand at `start` in the text: add them to its pieces. */
export function addPiece(pieces: WordPiece[], at: number, length: number, start: number, end: number, quote: Quote): void {
  const last = pieces[pieces.length - 1];
  if (last && last.quote === quote && last.end === start && last.end - last.start === last.length && end - start === length) {
    last.end = end;
    last.length += length;
  } else if (length > 0) {
    pieces.push({ at, length, start, end, quote });
  }
}

/**
 * Whether the redirections `cuts` stand behind their command as a statement of
 * their own: `cmd a ;>log`. The rules then read the command as if it had none,
 * also a rule that asks for the end of the statement. They stay in the statement
 * when that would change what it reads or where it writes: in front of a pipe,
 * with a here-document or a `<<<`, and with a file in place of a pipe. A file on
 * the stdin of an interpreter stays only if the interpreter runs it, and a network
 * address with an interpreter always. They stay in a substitution too: the rules
 * read the command around it to its end.
 *
 * Not asked for a program that runs what its pipe gives it (`own`). Its
 * redirections always stand apart, and with a pipe behind it they stand behind
 * the whole pipeline: `cat a | sh | cat ;>log`. The rules then read the program
 * with both of its pipes.
 */
function standsApart(
  { runs, piped, filesOnly, inner }: RedirectionNotes['moves'][number], cuts: string[], pipedOn: boolean, reader: RedirectionReader,
): boolean {
  if (pipedOn || (!filesOnly && cuts.some(c => /^\d*<</.test(c)))) return false;
  if (runs && cuts.some(c => /\/dev\/(?:tcp|udp)\//.test(c))) return false;
  const file = cuts.filter(c => STDIN_FILE_RE.test(c)).at(-1);
  if (file === undefined) return !inner || filesOnly;
  return runs ? !reader.runs(file.replace(STDIN_FILE_RE, '').replace(/["'\\]/g, '').trim()) : !piped;
}

/** How many texts deep one stands in another and is still read. The rules find a
 *  here-document in a here-document at any depth, so this is more than the levels of
 *  `sh -c` the guard follows; it keeps the reading from going deeper without an end. */
export const MAX_TEXTS_DEEP = 32;

/** A redirection as it is written behind its command. */
function moved(part: string, cut: { start: number; end: number }, own: boolean, noAmpersand: boolean): Edit['put'] {
  const [head, fd = '', op = ''] = /^(\{\w+\}|\d*)(>\||&>>?|[<>]&)?/.exec(part.slice(cut.start, cut.end))!;
  // The rules end a statement at a `|`, and at a `&` as well: here neither does.
  // `{fd}` is a descriptor beside stdin and stdout, and the rules know numbers.
  const plain = (!own && fd.startsWith('{') ? '2' : fd) + (op === '>|' ? '>' : noAmpersand ? op.replace('&', '') : op);
  return plain === head ? [[cut.start, cut.end]] : [plain, [cut.start + head.length, cut.end]];
}

/** A text that is read, with its edits so far. */
interface Reading { part: string; edits: Edit[]; depth: number; asBody: boolean; }

/**
 * `text` with every redirection that has a word of its command behind it moved
 * behind the last word; the same string when there is none. `otherLanguage`:
 * `text` is a program whose strings may be shell texts.
 */
export function withRedirectionsBehind(text: string, otherLanguage: OtherLanguage, reader: RedirectionReader): string {
  const toHost = /\/dev\/(?:tcp|udp)\//.test(text);
  let id = 0;
  /** The edits of the text `words` of `part`, added to those of `part`. A text that is
   *  all one word is that word again: only a shorter text is another one. A body is
   *  first read for its substitutions, and then as the text it is. */
  const within = ({ part, edits, depth, asBody }: Reading, words: readonly NotedWord[], language: OtherLanguage, isBody = false): void => {
    const inner = new JoinedWords(words, part);
    if (!asBody && inner.text.length >= part.length) return;
    for (const e of editsOf(inner.text, language, asBody ? depth : depth + 1, isBody)) {
      // What is written grows with each level: it draws on the same steps.
      let steps = 0;
      for (const o of inner.outward(e)) {
        edits.push(o);
        for (const p of o.put) steps += typeof p === 'string' ? p.length : 1;
      }
      if (!reader.spend(steps + 1)) return;
    }
  };
  /** The edits of `part`, for itself and for the texts in it. */
  const editsOf = (part: string, other: OtherLanguage, depth: number, asBody = false): Edit[] => {
    if (depth > MAX_TEXTS_DEEP || !mayHoldLeadingRedirection(part)) return [];
    const edits: Edit[] = [];
    const here: Reading = { part, edits, depth, asBody };
    if (other && !asBody) {
      for (const w of stringsOf(part, other)) within(here, [w], false);
      return ordered(edits);
    }
    const { notes, documents } = reader.read(part, asBody);
    const places: Array<{ at: number; own: boolean; id: number; put: Edit['put'] }> = [];
    let movesDocument = false;
    for (const move of notes.moves) {
      const { cuts, to, after, own, inner, pipeline, spliced } = move;
      const pipedOn = pipeline.end > after;
      const apart = own || standsApart(move, cuts.map(c => part.slice(c.start, c.end)), pipedOn, reader);
      let at = !apart ? to : !own ? after : pipedOn ? pipeline.end : to;
      // An open quote runs to the end of the text, and its last line stays a line.
      if (at === part.length && part[at - 1] === '\n') at--;
      for (const cut of cuts) {
        movesDocument ||= /^<<(?!<)/.test(part.slice(cut.start, cut.start + 3));
        let gap = cut.end;
        let lines = 0;
        for (; part[gap] === ' ' || part[gap] === '\t' || (part[gap] === '\\' && part[gap + 1] === '\n'); gap++) if (part[gap] === '\\') { gap++; lines++; }
        if (gap >= at) continue;
        const besideWord = cut.start > 0 && !' \t\r\n;&|('.includes(part[cut.start - 1]!);
        edits.push({ id: ++id, start: cut.start, end: gap, put: besideWord ? [' '] : [] });
        // The rules open a file that becomes text only when nothing stands beside its name.
        // A document stays the text of its command.
        if (!spliced || /^\d*<</.test(part.slice(cut.start, cut.end))) places.push({ at, own: apart, id, put: [...moved(part, cut, apart, inner && !toHost), '\\\n'.repeat(lines)] });
      }
    }
    // At one place, what stays in the statement comes before what stands apart.
    places.sort((a, b) => a.at - b.at || Number(a.own) - Number(b.own) || a.id - b.id);
    for (const [k, p] of places.entries()) {
      const before = places[k - 1];
      edits.push({ id: p.id, start: p.at, end: p.at, put: [p.own && !(before?.own && before.at === p.at) ? ' ;' : ' ', ...p.put] });
    }
    for (const { texts, asOneFrom = texts.length, fed, words } of notes.statements) {
      const inside = asBody ? other : reader.otherLanguage(words);
      const apart = asBody ? texts.length : asOneFrom;
      for (const w of texts.slice(0, apart)) within(here, [w], inside);
      if (apart < texts.length) within(here, texts.slice(apart), inside);
      if (fed) within(here, [fed], inside);
    }
    for (const d of documents) {
      const body: NotedWord = { word: d.text, pieces: [], start: d.start, end: d.end };
      // `<<-` takes the tabs in front of each line away.
      let at = d.start;
      for (let from = 0; from < d.text.length;) {
        const next = d.text.indexOf('\n', from) + 1 || d.text.length;
        while (part[at] === '\t' && d.text[from] !== '\t') at++;
        addPiece(body.pieces, from, next - from, at, at + next - from, 'text');
        at += next - from;
        from = next;
      }
      const before = edits.length;
      if (mayHoldLeadingRedirection(d.text)) within(here, [body], reader.otherLanguage(d.reader), !d.literal && /[$`\\]/.test(d.text));
      // The rules read a quoted text by its lines. When the operator of a document is
      // moved there, a body with nothing to move goes, end line and all, so that the
      // text around the command stays on one line.
      if (!movesDocument || depth === 0 || edits.length > before || part[d.start - 1] !== '\n') continue;
      const close = part.indexOf('\n', d.end);
      edits.push({ id: ++id, start: d.start - 1, end: close < 0 ? part.length : close, put: [] });
    }
    return ordered(edits);
  };
  const edits = editsOf(text, otherLanguage, 0);
  if (edits.length === 0) return text;
  let out = '';
  let from = 0;
  for (const { start, end, put } of edits) {
    out += text.slice(from, start);
    for (const p of put) out += typeof p === 'string' ? p : text.slice(p[0], p[1]);
    from = end;
  }
  return out + text.slice(from);
}

/** A text without its redirections, in the three ways the derived checks read it. */
export interface BareText {
  /** Without any: the commands, their words and the pipes between them. */
  text: string;
  /** With its here-documents, which can hold a program. */
  documents: string;
  /** With each file its commands write to, as a plain `>` or `>>`. */
  writes: string;
  /** The texts of the here-documents that hold commands and redirections, each as `text`. */
  inner: string[];
  /** What `<<<` and the here-documents hand on, as shell text with its variables. */
  fed: string[];
}

/** The parts of a redirection: its descriptor, its operator and its target. */
const REDIRECTION_RE = /^(\{\w+\}|\d*)(<<<|<<-?|<>|<&|>\||>>|>&|&>>?|<|>)(?:\s|\\\n)*([^]*)$/;

/** A target that is one plain word: no expansion, pattern or substitution in it. */
const PLAIN_TARGET_RE = /^(?:[^$`()<>*?'"\\]|\\[^]|'[^']*'|"[^"$`\\]*")+$/;

/** `text` with an end word that also closes the substitution around it on a line of its own.
 *  The result is only read beside the text as written. Each end word is repaired once, and
 *  every reading of the result takes steps from the budget. */
function withEndLines(text: string, { start, end }: NonNullable<RedirectionNotes['open']>): string {
  const body = text.slice(start - 1);
  return text.slice(0, start - 1) + body.replaceAll(`\n${end})`, () => `\n${end}\n)`).replaceAll(`\n${end}\``, () => `\n${end}\n\``);
}

/** `text` with its lines joined as the shell joins them, and each `|&` as `|`. A
 *  here-document is joined too, unless its end word is quoted. Quotes and comments in
 *  it are plain text. */
export function withJoinedLines(text: string, reader: Pick<RedirectionReader, 'read'>): string {
  const { notes, documents } = reader.read(text, false);
  const { open } = notes;
  if (open) {
    const closed = withEndLines(text, open);
    if (closed !== text) return withJoinedLines(closed, reader);
  }
  const cuts = open ? notes.joins.filter(j => j.start < open.start) : notes.joins;
  const bodies = documents.filter(d => !d.literal).map(({ start, end }) => ({ start, end }));
  if (open && !open.literal) bodies.push({ start: open.start, end: text.length });
  for (const { start, end } of bodies) {
    for (const m of text.slice(start, end).matchAll(/\\[^]/g)) if (m[0] === '\\\n') cuts.push({ start: start + m.index, end: start + m.index + 2 });
  }
  cuts.sort((a, b) => a.start - b.start);
  let out = '';
  let from = 0;
  for (const { start, end } of cuts) {
    out += text.slice(from, start);
    from = end;
  }
  return out + text.slice(from);
}

/** `written` without the redirections that the reading finds in it, or null when it has
 *  none. A here-document for a shell, or for a program that hands it on, is a text of
 *  commands and loses its own. One without its last line goes to the end of the text,
 *  or to a line where the end word also closes the substitution around it. */
export function withoutRedirections(text: string, reader: Pick<RedirectionReader, 'read' | 'otherLanguage'>, depth = 0): BareText | null {
  if (!OPERATOR_RE.test(text)) return null;
  const { notes, documents } = reader.read(text, false);
  if (notes.open) {
    const closed = withEndLines(text, notes.open);
    if (closed !== text) return withoutRedirections(closed, reader, depth);
  }
  if (notes.all.length === 0) return null;
  const fed: string[] = [];
  const texts: string[] = [];
  const parts = notes.all.map(({ start, end }): { start: number; end: number; isDocument: boolean; write: string; kept?: string } => {
    const [, fd = '', op = '', target = ''] = REDIRECTION_RE.exec(text.slice(start, end)) ?? [];
    const isDocument = op === '<<' || op === '<<-';
    if (op === '<<<') fed.push(target);
    const isWrite = (/^(?:0*1)?$/.test(fd) && (op === '>' || op === '>>' || op === '>|')) || op.startsWith('&>') || (op === '>&' && !/^(?:\d+-?|-)$/.test(target));
    return { start, end, isDocument, write: isWrite && PLAIN_TARGET_RE.test(target) ? ` ${op.endsWith('>>') ? '>>' : '>'} ${target} ` : ' ' };
  });
  for (const d of documents) {
    if (!d.literal) fed.push(`"${d.text.replace(/"/g, '\\"')}"`);
    const close = text.indexOf('\n', d.end);
    const end = close < 0 ? text.length : close + 1;
    const inner = depth < MAX_TEXTS_DEEP && !reader.otherLanguage(d.reader) ? withoutRedirections(text.slice(d.start, d.end), reader, depth + 1) : null;
    if (inner) texts.push(inner.text, ...inner.inner);
    parts.push({ start: d.start, end, isDocument: true, write: '', ...(inner ? { kept: inner.documents + text.slice(d.end, end) } : {}) });
  }
  if (notes.open) {
    const { start, literal } = notes.open;
    if (!literal) fed.push(`"${text.slice(start).replace(/"/g, '\\"')}"`);
    parts.push({ start, end: text.length, isDocument: true, write: '' });
  }
  // One that stands in another goes with it.
  parts.sort((a, b) => a.start - b.start || b.end - a.end);
  const without = (put: (p: typeof parts[number]) => string | null): string => {
    let out = '';
    let from = 0;
    for (const p of parts) {
      const instead = p.start < from ? null : put(p);
      if (instead === null) continue;
      out += text.slice(from, p.start) + instead;
      from = p.end;
    }
    return out + text.slice(from);
  };
  const nothing = (p: typeof parts[number]): string => (p.write === '' ? '' : ' ');
  return { text: without(nothing), documents: without(p => (p.isDocument ? p.kept ?? null : nothing(p))), writes: without(p => p.write), inner: texts, fed };
}

/** `edits` of one text in their order. What stands in a redirection that is moved
 *  goes with it, so its own edits are made at the new place. */
function ordered(edits: Edit[]): Edit[] {
  if (edits.length > 1) edits.sort((a, b) => a.start - b.start || Number(a.end > a.start) - Number(b.end > b.start) || b.end - a.end);
  return outermost(edits, 0, Infinity);
}

/** The edits from index `k` on that end by `to` and are in no other one. */
function outermost(edits: readonly Edit[], k: number, to: number, except?: number): Edit[] {
  const out: Edit[] = [];
  let from = -1;
  let upTo = -1;
  for (; k < edits.length && edits[k]!.start < to; k++) {
    const e = edits[k]!;
    if (e.id === except || e.end > to || (e.start < upTo && (e.end > e.start || e.start > from))) continue;
    const put: Edit['put'] = [];
    for (const p of e.put) {
      if (typeof p === 'string') put.push(p);
      else put.push(...filled(edits, p, e.id));
    }
    out.push({ id: e.id, start: e.start, end: e.end, put });
    if (e.end > e.start) { from = e.start; upTo = e.end; }
  }
  return out;
}

/** The range of the edit `id` with the edits that stand in it made. */
function filled(edits: readonly Edit[], [from, to]: Range, id: number): Edit['put'] {
  let k = lastUpTo(edits.length, i => edits[i]!.start, from - 1);
  while (k < edits.length && edits[k]!.start < from) k++;
  const out: Edit['put'] = [];
  let at = from;
  for (const e of outermost(edits, k, to, id)) {
    if (e.start === from && e.end === from) continue;
    out.push([at, e.start], ...e.put);
    at = e.end;
  }
  out.push([at, to]);
  return out.filter(p => typeof p === 'string' || p[0] < p[1]);
}
