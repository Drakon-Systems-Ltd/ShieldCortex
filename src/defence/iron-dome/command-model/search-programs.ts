/**
 * What a call to a text search program says: its patterns, its roots and
 * whether it goes into folders. Read by `home-secret-search.ts` (#995).
 *
 * Each program has its own option table. Where a table does not settle a call,
 * the caller keeps the answer it had.
 */

/** One argument, as the shell hands it over. */
export interface Arg {
  text: string;
  /** Can become several words or none: it holds an unquoted expansion. */
  splits: boolean;
}

/**
 * What an option does to its words. `flag` takes none, `value` takes the rest
 * of the word or the next one, `number` takes the next word only when it is a
 * number, and `attached` takes a value only after `=`.
 */
type Arity = 'flag' | 'value' | 'number' | 'attached';
/** What an option means for this question. Most mean nothing. */
type Meaning = 'pattern' | 'unread' | 'invert' | 'recurse' | 'no-recurse' | 'directories';
interface Option { arity: Arity; meaning?: Meaning }

export interface SearchProgram {
  recursive: boolean;
  options: ReadonlyMap<string, Option>;
  /** GNU long options may be shortened to any unique prefix. */
  abbreviates: boolean;
  /** Spelling that negates a long flag; `=`, which no option name holds, when there is none. */
  negation: string;
  /** With no root and a piped standard input, it reads that instead of a folder. */
  readsStdin: boolean;
}

/** Names are separated by blanks; one letter is a short option. */
function options(table: Partial<Record<Arity, string>>, meanings: Partial<Record<Meaning, string>>): Map<string, Option> {
  const map = new Map<string, Option>();
  for (const [arity, names] of Object.entries(table) as Array<[Arity, string]>) {
    for (const name of names.split(' ')) map.set(name, { arity });
  }
  for (const [meaning, names] of Object.entries(meanings) as Array<[Meaning, string]>) {
    for (const name of names.split(' ')) map.set(name, { arity: map.get(name)?.arity ?? 'flag', meaning });
  }
  return map;
}

// `unread`: the table does not settle the call.
const GREP_OPTIONS = options({
  flag: 'E F G P i y w x z s b n H h o q a I l L c T Z U u 0 1 2 3 4 5 6 7 8 9 '
    + 'extended-regexp fixed-strings basic-regexp perl-regexp ignore-case no-ignore-case word-regexp line-regexp '
    + 'null-data no-messages byte-offset line-number line-buffered with-filename no-filename only-matching quiet '
    + 'silent text files-without-match files-with-matches count initial-tab null no-group-separator binary',
  value: 'e f m d D A B C regexp file max-count label binary-files directories devices include exclude exclude-from '
    + 'exclude-dir before-context after-context context group-separator',
  attached: 'color colour',
}, {
  pattern: 'e regexp',
  unread: 'f file V version help',
  invert: 'v invert-match',
  recurse: 'r R recursive dereference-recursive',
  directories: 'd directories',
});

const RG_OPTIONS = options({
  flag: 'z s F i x U P S a w L . u b n N 0 o p q H I c l '
    + 'search-zip case-sensitive crlf fixed-strings ignore-case line-regexp mmap multiline multiline-dotall unicode '
    + 'null-data pcre2 smart-case stop-on-nonmatch text word-regexp auto-hybrid-regex pcre2-unicode binary follow '
    + 'glob-case-insensitive hidden ignore ignore-dot ignore-exclude ignore-files ignore-global ignore-parent '
    + 'ignore-vcs ignore-file-case-insensitive require-git one-file-system unrestricted block-buffered byte-offset '
    + 'column heading include-zero line-buffered line-number max-columns-preview null only-matching passthru pretty '
    + 'quiet trim vimgrep with-filename filename sort-files count count-matches files-with-matches '
    + 'files-without-match json debug ignore-messages messages stats trace config',
  value: 'e f E m j g d t T A B C M r regexp file pre pre-glob dfa-size-limit encoding engine max-count '
    + 'regex-size-limit threads glob iglob ignore-file max-depth max-filesize type type-not type-add type-clear '
    + 'after-context before-context color colors context context-separator field-context-separator '
    + 'field-match-separator hostname-bin hyperlink-format max-columns path-separator replace sort sortr',
}, {
  pattern: 'e regexp',
  unread: 'f file h help V version files type-list generate pcre2-version',
  invert: 'v invert-match',
});

const AG_OPTIONS = options({
  flag: 'c H l L o 0 a D f F i Q s S t u U w z ackmate break color column filename heading group count '
    + 'files-with-matches files-without-matches print-all-files numbers only-matching print-long-lines passthrough '
    + 'passthru silent stats stats-only vimgrep null print0 all-types debug follow fixed-strings hidden ignore-case '
    + 'one-device literal case-sensitive smart-case search-binary all-text unrestricted skip-vcs-ignores '
    + 'word-regexp search-zip',
  value: 'G m p W color-line-number color-match color-path depth file-search-regex ignore ignore-dir max-count '
    + 'path-to-ignore width pager',
  number: 'A B C after before context',
}, {
  unread: 'g filename-pattern h help V version list-file-types',
  invert: 'v invert-match',
  recurse: 'r R recurse',
  'no-recurse': 'n norecurse',
});

const ACK_OPTIONS = options({
  flag: 'i S I w Q l L c o H h s 1 P k files-with-matches files-without-matches count ignore-case smart-case '
    + 'no-ignore-case word-regexp literal passthru with-filename no-filename column print0 nopager heading break '
    + 'group underline color colour flush sort-files show-types follow known-types env ignore-ack-defaults filter',
  value: 'A B m t T range-start range-end match not output max-count after-context before-context pager '
    + 'color-filename color-match color-colno color-lineno ignore-dir ignore-directory noignore-dir '
    + 'noignore-directory ignore-file type type-set type-add type-del ackrc',
  number: 'C p',
  attached: 'context proximate',
}, {
  pattern: 'match',
  unread: 'f g x files-from version help man dump create-ackrc help-types help-colors help-rgb-colors',
  invert: 'v invert-match',
  recurse: 'r R recurse',
  'no-recurse': 'n no-recurse',
});

const GREP: SearchProgram = { recursive: false, options: GREP_OPTIONS, abbreviates: true, negation: '=', readsStdin: false };
const RG: SearchProgram = { recursive: true, options: RG_OPTIONS, abbreviates: false, negation: 'no-', readsStdin: true };
const AG: SearchProgram = { recursive: true, options: AG_OPTIONS, abbreviates: true, negation: 'no', readsStdin: true };
const ACK: SearchProgram = { recursive: true, options: ACK_OPTIONS, abbreviates: false, negation: 'no', readsStdin: true };
export const SEARCH_PROGRAMS: ReadonlyMap<string, SearchProgram> = new Map([
  ['grep', GREP], ['egrep', GREP], ['fgrep', GREP], ['ggrep', GREP], ['ugrep', GREP],
  ['rgrep', { ...GREP, recursive: true }],
  ['rg', RG], ['ripgrep', RG], ['ag', AG], ['ack', ACK], ['ack-grep', ACK],
]);

/** The option a long name selects, or undefined when the table does not settle it. */
function longOption(program: SearchProgram, name: string): (Option & { negated?: boolean }) | undefined {
  if (name.length < 2) return undefined;
  const exact = program.options.get(name);
  if (exact) return exact;
  if (name.startsWith(program.negation)) {
    const base = program.options.get(name.slice(program.negation.length));
    if (base?.arity === 'flag') return { ...base, negated: true };
  }
  if (!program.abbreviates) return undefined;
  const matches = [...program.options.keys()].filter(k => k.startsWith(name));
  return matches.length === 1 ? program.options.get(matches[0]!) : undefined;
}

interface Search {
  patterns: Array<{ text: string }>;
  roots: string[];
  recursive: boolean;
  /** `-v`: it names what to leave out. */
  inverted: boolean;
}

/** The search one statement makes, or null when its words are not all understood. */
export function readSearch(program: SearchProgram, args: Arg[]): Search | null {
  const patterns: Search['patterns'] = [];
  const operands: Arg[] = [];
  let recursive = program.recursive;
  let inverted = false;
  let optionsEnded = false;

  let i = 0;
  /** Returns false when the option makes the statement unreadable. */
  const apply = (option: Option & { negated?: boolean }, value: string): boolean => {
    switch (option.meaning) {
      case 'unread': return false;
      case 'pattern': patterns.push({ text: value }); break;
      case 'invert': inverted = !option.negated; break;
      case 'recurse': recursive = !option.negated; break;
      case 'no-recurse': recursive = false; break;
      case 'directories': recursive = value === 'recurse'; break;
    }
    return true;
  };

  for (; i < args.length; i++) {
    const { text, splits } = args[i]!;
    if (optionsEnded || text === '-' || !text.startsWith('-')) {
      operands.push(args[i]!);
      continue;
    }
    if (splits) return null;
    if (text === '--') { optionsEnded = true; continue; }
    /** The next word as an option's value, or null when there is no fixed one. */
    const takeNext = (): string | null => {
      const next = args[++i];
      return next === undefined || next.splits ? null : next.text;
    };
    const nextIsNumber = (): boolean => /^[0-9]{1,9}$/.test(String(args[i + 1]?.text));

    if (text.startsWith('--')) {
      const eq = text.indexOf('=');
      const option = longOption(program, text.slice(2, eq < 0 ? undefined : eq));
      if (!option || (option.arity === 'flag' && eq >= 0)) return null;
      let value: string | null = text.slice(eq + 1);
      if (eq < 0 && (option.arity === 'value' || (option.arity === 'number' && nextIsNumber()))) value = takeNext();
      if (value === null || !apply(option, value)) return null;
      continue;
    }
    for (let k = 1; k < text.length; k++) {
      const option = program.options.get(text[k]!);
      if (!option) return null;
      if (option.arity === 'flag') {
        if (!apply(option, '')) return null;
        continue;
      }
      const rest = text.slice(k + 1);
      if (option.arity === 'number' && !/^[0-9]/.test(rest)) {
        if (rest === '' && nextIsNumber()) i++;
        continue;
      }
      const value = rest === '' ? takeNext() : rest;
      if (value === null || !apply(option, value)) return null;
      break;
    }
  }
  if (patterns.length === 0) {
    const first = operands.shift();
    if (first === undefined || first.splits) return null;
    patterns.push(first);
  }
  return { patterns, roots: operands.map(o => o.text), recursive, inverted };
}
