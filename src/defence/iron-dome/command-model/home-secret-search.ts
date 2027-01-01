/**
 * #995 (ADR-002 Phase 3, #1065): a recursive content search of a whole home
 * directory, or of a folder above it, for secret material.
 *
 * THREE CONDITIONS, ALL REQUIRED. The search is recursive, at least one of its
 * roots is a whole home directory or an ancestor of one, and its pattern asks
 * for secret material. Any one alone, or any two, is not a finding.
 *
 * HOW. The 1A lexer refuses a tilde, `$NAME` and pathname characters, so
 * `readable` first rewrites the ones this file can describe. The unchanged
 * lexer then gives the statements, and each search program's own option table
 * says which words are options, option values, the pattern and the roots.
 *
 * WHICH FOLDER. A `cd` that this shell runs sets the folder for the statements behind
 * it, as far as it is sure to have run; from there on the folder isn't known. A `cd`
 * that a child shell or another program runs leaves the folder as it is.
 *
 * UNSURE MEANS NO FINDING: the caller keeps the answer it already had. A
 * finding can only add an approval; nothing here can relax a verdict.
 *
 * COST. Linear. Each character is read a fixed number of times: by `readable`,
 * by the lexer, and by the step its word belongs to (option, pattern or path).
 * A folder set by `cd` is read when it is set; a later root copies at most
 * `MAX_FOLDER_DEPTH` segment references from it and reads none of its text.
 * Text given to `sh -c` or `eval` is read again, at most `MAX_NESTING` deep.
 */
import { lex, type OperatorKind, type WordToken } from './lexer.js';
import { SEARCH_PROGRAMS, readSearch, type Arg } from './search-programs.js';

const MAX_NESTING = 3;
/** More launchers than this before one command word, or a deeper folder, is not read. */
const MAX_LAUNCHERS = 8;
const MAX_FOLDER_DEPTH = 256;

/** An expansion whose value is not known here. */
const UNKNOWN = '\u0001';
/** Unquoted pathname characters: `*`, `?` and `[`. */
const STAR = '\u0002';
const ANY = '\u0003';
const CLASS = '\u0004';
/** Stands for the caller's home. Every home has this shape for `isHomeWide`. */
const HOME = '/home/user';

// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u0008\u000b-\u001f\u007f]/;
const VARIABLE_RE = /\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*)|[0-9@*#?!$-])/y;
/** `~` or `~name`. `~-` and `~2` name a folder the shell remembers, not a home. */
const TILDE_RE = /~(?:[A-Za-z_][\w.-]*)?(?=[/\s;&|<>]|$)/y;
/** Joining descriptors (`2>&1`, `>&-`) names no file. */
const JOIN_RE = />&[0-9-]+(?=[\s;&|<>]|$)/y;
const WORD_END_RE = /[\s;&|<>]/;

/**
 * Rewrite the source so the 1A lexer can read it, or null when it holds a
 * control character or an expansion not described here.
 */
function readable(source: string): string | null {
  if (CONTROL_RE.test(source)) return null;
  const out: string[] = [];
  let double = false;
  let wordStart = true;
  let i = 0;
  /** Matches `re` at the cursor and moves past it. */
  const take = (re: RegExp): RegExpExecArray | null => {
    re.lastIndex = i;
    const match = re.exec(source);
    i += match?.[0].length ?? 0;
    return match;
  };
  while (i < source.length) {
    const c = source[i]!;
    const next = source[i + 1];
    const atStart: boolean = wordStart;
    wordStart = false;
    if (c === '\\') {
      // The shell joins a continued line before it reads words.
      if (next === '\n') wordStart = atStart;
      else out.push(source.slice(i, i + 2));
      i += 2;
    } else if (c === '"') {
      double = !double;
      out.push(c);
      i++;
    } else if (c === '$') {
      const variable = take(VARIABLE_RE);
      if (variable) {
        const name = variable[1] ?? variable[2];
        out.push(name === 'HOME' ? HOME : name === 'USER' || name === 'LOGNAME' ? 'user' : UNKNOWN);
      } else if (next === '(' || next === '{' || (!double && (next === "'" || next === '"'))) {
        return null;
      } else {
        out.push('\\$'); // a literal dollar sign, as in the pattern "KEY$"
        i++;
      }
    } else if (double) {
      out.push(c);
      i++;
    } else if (c === "'") {
      const close = source.indexOf("'", i + 1);
      if (close < 0) return null;
      out.push(source.slice(i, close + 1));
      i = close + 1;
    } else if (c === '#' && atStart) {
      const end = source.indexOf('\n', i);
      if (end < 0) break;
      i = end;
    } else if (c === '~') {
      if (atStart && take(TILDE_RE)) {
        out.push(HOME);
      } else {
        out.push('\\~');
        i++;
      }
    } else if (take(JOIN_RE)) {
      out.push('>/dev/null');
    } else {
      const joined = take(/&>|\|&|>\|/y)?.[0];
      out.push(joined ? (joined === '|&' ? '|' : '>') : c === '*' ? STAR : c === '?' ? ANY : c === '[' ? CLASS : c);
      wordStart = WORD_END_RE.test(c);
      if (!joined) i++;
    }
  }
  return out.join('');
}

/** The text a word was written with, for use as a pattern or as a command string. */
const asWritten = (text: string, unknown: string): string => text
  .replaceAll(STAR, '*').replaceAll(ANY, '?').replaceAll(CLASS, '[').replaceAll(UNKNOWN, unknown);

const toArg = (w: WordToken): Arg => ({
  text: w.segments.map(s => s.text).join(''),
  splits: w.segments.some(s => s.kind === 'bare' && s.text.includes(UNKNOWN)),
});

// ── Roots ────────────────────────────────────────────────────────────────────

/** One path segment, in lower case. Its text is read here once, however many roots start from the folder. */
interface Segment {
  name: string;
  /** `*`, `.*`, `.[!.]*`: every entry of the folder before it. */
  every: boolean;
}
/** Segments of an absolute path, or null when the path is not known. */
type Folder = Segment[] | null;

// eslint-disable-next-line no-control-regex
const EVERY_ENTRY_RE = /^[\u0003\u0004.!^\]]*\u0002[\u0002-\u0004.!^\]]*$/;

function resolveFolder(path: string, cwd: Folder): Folder {
  if (path.includes(UNKNOWN)) return null;
  if (!path.startsWith('/') && cwd === null) return null;
  const segments = path.startsWith('/') ? [] : [...cwd!];
  for (const s of path.split('/')) {
    if (s === '' || s === '.') continue;
    if (s === '..') segments.pop();
    else segments.push({ name: s.toLowerCase(), every: EVERY_ENTRY_RE.test(s) });
  }
  return segments.length > MAX_FOLDER_DEPTH ? null : segments;
}

/** A whole home directory, a folder that holds homes, or the filesystem root. */
function isHomeWide(folder: Folder): boolean {
  if (folder === null) return false;
  let depth = folder.length;
  while (depth > 0 && folder[depth - 1]!.every) depth--;
  if (depth === 0) return true;
  const top = folder[0]!.name;
  if (top === 'home' || top === 'users') return depth <= 2;
  if (top === 'root') return depth === 1;
  return top === 'var' && depth === 2 && folder[1]!.name === 'root';
}

// ── Pattern ──────────────────────────────────────────────────────────────────

const SECRET_WORDS: ReadonlySet<string> = new Set([
  'password', 'passwords', 'passwd', 'passw', 'passphrase', 'passphrases', 'secret', 'secrets',
  'credential', 'credentials', 'creds', 'apikey', 'apikeys', 'privatekey', 'privkey', 'secretkey',
  'accesskey', 'authtoken', 'accesstoken', 'akia', 'aiza', 'ghp', 'gho', 'ghs', 'glpat', 'xox', 'xoxb', 'xoxp',
]);
/** Words that make a neighbouring `key` a secret one. */
const KEY_KINDS: ReadonlySet<string> = new Set([
  'api', 'private', 'secret', 'access', 'ssh', 'rsa', 'dsa', 'ec', 'openssh', 'pgp', 'encryption', 'signing', 'aws',
]);
/** Words that make a following `token` a secret one. */
const TOKEN_KINDS: ReadonlySet<string> = new Set([
  'access', 'api', 'app', 'auth', 'bearer', 'bot', 'csrf', 'deploy', 'id', 'jwt', 'login', 'oauth', 'personal', 'refresh',
  'secret', 'service', 'session', 'sso', 'user', 'xsrf',
  'anthropic', 'aws', 'azure', 'cloudflare', 'discord', 'docker', 'gh', 'github', 'gitlab', 'hf', 'npm', 'openai', 'pypi',
  'sentry', 'slack', 'stripe', 'telegram', 'vault', 'vercel',
]);
/** Alone after `credentials`, the values of the fetch option of that name. */
const FETCH_CREDENTIALS: ReadonlySet<string> = new Set(['include', 'omit', 'same origin']);
const KEY_FORMATS: ReadonlySet<string> = new Set(['rsa', 'dsa', 'ec', 'openssh', 'pgp', 'encrypted']);

/** `[Pp]` or `[P]`: one letter, in either case. */
const ONE_LETTER_RE = /\[([a-z])\1?\]/iy;
/** A class, a count, and `(?i)` or `(?:`, which hold no searched text. */
const NO_TEXT_RE = /\[[^\]]{1,64}\]|\{[0-9,]{1,12}\}|\(\?[a-zA-Z-]{0,8}[:)=!]?/y;

/**
 * The words of each alternative of a search pattern. Regex punctuation only
 * separates words, except that `[Pp]` and `[P]` are the letter, and `s?` keeps
 * its letter.
 */
function patternWords(pattern: string): string[][] {
  const branches: string[][] = [[]];
  let word = '';
  let lower = false; // the last letter was lower case or a digit (camelCase boundary)
  let i = 0;
  const endWord = (): void => {
    if (word) branches[branches.length - 1]!.push(word);
    word = '';
    lower = false;
  };
  const letter = (c: string): void => {
    const isUpper = /[A-Z]/.test(c);
    if (isUpper && lower) endWord();
    word += c.toLowerCase();
    lower = !isUpper;
  };
  const take = (re: RegExp): RegExpExecArray | null => {
    re.lastIndex = i;
    const match = re.exec(pattern);
    i += match?.[0].length ?? 0;
    return match;
  };
  while (i < pattern.length) {
    const c = pattern[i]!;
    const oneLetter = take(ONE_LETTER_RE);
    if (oneLetter) {
      letter(oneLetter[1]!.toLowerCase());
    } else if (take(NO_TEXT_RE)) {
      endWord();
    } else if (/[A-Za-z0-9\u0080-\uffff]/.test(c)) {
      letter(c);
      i++;
    } else {
      if (!'?+*'.includes(c)) endWord();
      if (c === '|' || c === '\n' || (c === '\\' && pattern[i + 1] === '|')) branches.push([]);
      i += c === '\\' ? 2 : 1;
    }
  }
  endWord();
  return branches;
}

function branchAsksForSecret(words: string[]): boolean {
  const isFetchOption = (k: number): boolean => words[k] === 'credentials' && FETCH_CREDENTIALS.has(words.slice(k + 1, k + 4).join(' '));
  if (words.some((w, k) => SECRET_WORDS.has(w.replace(/[0-9]{1,4}$/, '')) && !isFetchOption(k))) return true;
  const has = (...any: string[]): boolean => any.some(w => words.includes(w));
  if (words.some((w, k) => (w === 'token' || w === 'tokens') && (words.length === 1 || TOKEN_KINDS.has(words[k - 1]!)))) return true;
  if (has('sk') && has('ant', 'live', 'proj', 'test')) return true;
  if (has('private') && (words.length === 1 || has('begin') || words.some(w => KEY_FORMATS.has(w)))) return true;
  if (has('begin') && !has('public') && words.some(w => w === 'key' || KEY_FORMATS.has(w))) return true;
  return words.some((w, k) => (w === 'key' || w === 'keys') && KEY_KINDS.has(words[k - 1]!));
}

const asksForSecret = (pattern: string): boolean =>
  patternWords(asWritten(pattern, ' ')).some(branchAsksForSecret);

// ── Statements ───────────────────────────────────────────────────────────────

interface Launcher {
  flags: string;
  values: string;
  long?: readonly string[];
  /** Operands before the command word. */
  operands?: number;
}

/** Programs that run the command given in their remaining words. */
const LAUNCHERS: ReadonlyMap<string, Launcher> = new Map<string, Launcher>([
  ['sudo', { flags: 'AbEHknPSis', values: 'CDghpRrtTuU', long: ['preserve-env', 'non-interactive', 'login', 'set-home'] }],
  ['doas', { flags: 'n', values: 'Cu' }],
  ['env', { flags: 'i0v', values: 'u', long: ['ignore-environment'] }],
  ['nohup', { flags: '', values: '' }],
  ['setsid', { flags: 'cfw', values: '' }],
  ['nice', { flags: '0123456789', values: 'n' }],
  ['ionice', { flags: 't', values: 'cn' }],
  ['stdbuf', { flags: '', values: 'ioe' }],
  ['timeout', { flags: 'v', values: 'ks', long: ['foreground', 'preserve-status', 'verbose'], operands: 1 }],
  ['time', { flags: 'pvaq', values: 'fo' }],
  ['command', { flags: 'p', values: '' }],
  ['exec', { flags: 'cl', values: 'a' }],
  ['busybox', { flags: '', values: '' }],
  ['xargs', { flags: '0rtpxo', values: 'adEILnPs', long: ['null', 'no-run-if-empty', 'verbose'] }],
]);
const SHELL_RE = /^(?:ba|z|da|k|a)?sh$/;
const DECLARES: ReadonlySet<string> = new Set(['export', 'declare', 'typeset', 'local', 'readonly', 'read', 'unset']);
const baseName = (path: string): string => path.slice(path.lastIndexOf('/') + 1);

/** The words after a launcher's own, or null when one of its options is not known. */
function launched(launcher: Launcher, args: Arg[]): Arg[] | null {
  let i = 0;
  for (; i < args.length; i++) {
    const { text, splits } = args[i]!;
    if (splits) return null;
    if (text === '--') { i++; break; }
    if (text.startsWith('--')) {
      if (!text.includes('=') && !launcher.long?.includes(text.slice(2))) return null;
      continue;
    }
    if (!text.startsWith('-')) break;
    for (let k = 1; k < text.length; k++) {
      if (launcher.flags.includes(text[k]!)) continue;
      if (!launcher.values.includes(text[k]!)) return null;
      if (k === text.length - 1) i++;
      break;
    }
  }
  while (/^[A-Za-z_][A-Za-z0-9_]{0,99}=/.test(String(args[i]?.text))) i++; // `env NAME=value …`
  return args.slice(i + (launcher.operands ?? 0));
}

/** The command string given to `sh -c`, or null. */
function shellString(args: Arg[]): string | null {
  let runsString = false;
  for (let i = 0; i < args.length; i++) {
    const { text } = args[i]!;
    if (text === '-o' || text === '+o') { i++; continue; }
    if (/^-[A-Za-z]{1,20}$/.test(text)) { runsString ||= text.includes('c'); continue; }
    return runsString ? text : null;
  }
  return null;
}

interface Statement {
  words: Arg[];
  assigned: string[];
  piped: boolean;
  /** Part of a pipeline or in the background: its `cd` stays in a child shell. */
  child: boolean;
  redirectsInput: boolean;
  /** The operator in front of it; none for the first. */
  after?: OperatorKind;
}

function statementsOf(command: string): Statement[] | null {
  const text = readable(command);
  if (text === null) return null;
  const lexed = lex(text);
  if (lexed.kind !== 'tokens') return null;
  const statements: Statement[] = [];
  const fresh = (after?: OperatorKind): Statement => {
    const piped = after === 'pipeline';
    return { words: [], assigned: [], piped, child: piped, redirectsInput: false, after };
  };
  let current = fresh();
  for (const t of lexed.tokens) {
    if (t.kind === 'word') {
      if (t.role === 'assignment') current.assigned.push(t.assignmentName!);
      else if (t.role !== 'redirect-target') current.words.push(toArg(t));
    } else if (t.kind === 'operator') {
      if (t.operator === 'redirect-in') current.redirectsInput = true;
      if (t.operator.startsWith('redirect')) continue;
      // A line that ends in `&&`, `||` or `|` goes on in the next one.
      if (t.operator === 'newline' && /^(?:and|or|pipeline)$/.test(current.after ?? '')
        && current.words.length === 0 && current.assigned.length === 0 && !current.redirectsInput) continue;
      if (t.operator === 'pipeline' || t.operator === 'background') current.child = true;
      statements.push(current);
      current = fresh(t.operator);
    }
  }
  statements.push(current);
  return statements;
}

function searchIn(command: string, startFolder: Folder, nesting: number, bare: boolean): string | null {
  const statements = statementsOf(command);
  if (statements === null) return null;
  let cwd = startFolder;
  /** `cwd` was set behind an `&&`, so it holds only in the rest of that chain. */
  let inChain = false;
  for (const s of statements) {
    if (inChain && s.after !== 'and' && s.after !== 'pipeline') {
      cwd = null;
      inChain = false;
    }
    let words = s.words;
    const setsHome = s.assigned.includes('HOME');
    // `HOME` was read as the caller's home, which no longer holds after this.
    if (setsHome && words.length === 0) return null;
    let rootsAppended = false;
    /** The program the statement runs; empty when that is not known. */
    let name = '';
    /** It stands behind a launcher other than `command`. */
    let elsewhere = false;
    for (let launchers = 0; words.length > 0; launchers++) {
      name = baseName(words[0]!.text);
      const launcher = LAUNCHERS.get(name);
      words = words.slice(1);
      if (!launcher) break;
      rootsAppended ||= name === 'xargs';
      elsewhere ||= name !== 'command';
      const rest = launchers < MAX_LAUNCHERS ? launched(launcher, words) : null;
      name = '';
      words = rest ?? [];
    }

    if (DECLARES.has(name) && words.some(w => /^HOME(?:=|$)/.test(w.text))) return null;
    if (name === 'cd' || name === 'pushd' || name === 'popd') {
      if (s.child || elsewhere) continue;
      const targets = words.filter(w => !/^-[PLe@-]{1,4}$/.test(w.text));
      const target = targets.length === 0 && name === 'cd' ? HOME : targets[0]?.text ?? '-';
      cwd = s.after === 'or' || targets.length > 1 || /^[-+]/.test(target) ? null : resolveFolder(target, cwd);
      inChain ||= s.after === 'and';
      continue;
    }
    const nested = SHELL_RE.test(name) ? shellString(words)
      : name === 'eval' ? words.map(w => w.text).join(' ') : null;
    if (nested !== null) {
      const found = nesting < MAX_NESTING && !setsHome
        ? searchIn(asWritten(nested, '$_'), cwd, nesting + 1, bare) : null;
      if (found) return found;
      continue;
    }
    const program = SEARCH_PROGRAMS.get(name);
    const search = program ? readSearch(program, words) : null;
    // An inverted search names what to leave out, so it asks for nothing.
    if (!search?.recursive || search.inverted || !search.patterns.some(p => asksForSecret(p.text))) continue;
    if (search.roots.length === 0) {
      if (rootsAppended || (program!.readsStdin && (bare || s.piped || s.redirectsInput))) continue;
      search.roots.push('.');
    }
    if (search.roots.some(r => isHomeWide(resolveFolder(r, cwd)))) return name;
  }
  return null;
}

/**
 * The name of the program in `command` that searches a whole home directory,
 * or a folder above it, for secret material; null when there is none or the
 * command is not fully understood. `bare`: the command stands here without its
 * redirections, so a search with no root may read its input.
 */
export function homeWideSecretSearch(command: string, bare = false): string | null {
  return searchIn(command, null, 0, bare);
}
