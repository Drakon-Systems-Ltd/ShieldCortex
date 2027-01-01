/**
 * Which here-documents of a shell text a shell may run.
 *
 * Decided from who reads the document and where that text goes from there: a
 * pipe, a file, a variable, the output of a substitution or of a function. A
 * document is data only when its reader is a command of `DATA_COMMANDS`, a
 * program of another language, or a host tool (see `hostTakes`), and nothing in
 * the same text hands the result to a shell. Everything else counts as "may run",
 * and the guard judges the text.
 *
 * It works on the places and statements the guard's shell reading records
 * (`ShellTrail`); it reads no shell text itself. What grows with the text is on
 * the caller's budget, and once that is spent the answer is "may run".
 */

import type { NameNotes } from './assigned-names.js';
import type { RedirectionNotes } from './redirection-order.js';

/** An open command list: the text itself, `(…)`, `$(…)`, `<(…)`, `>(…)`, or an expanded here-document. */
export interface ShellPlace {
  kind: 'text' | 'group' | 'substitution' | 'input' | 'output' | 'document';
  /** The place it stands in, and there the words of its statement (for a
   *  document those of its reader). */
  parent?: ShellPlace;
  host?: readonly string[];
  items: ShellItem[];
}

/** One statement, a `(…)`, or the redirects that stand after a `(…)`. */
export interface ShellItem {
  words: readonly string[];
  /** It reads the output of the item before it. */
  piped: boolean;
  /** Whether it runs depends on the item before it. */
  chained?: true;
  /** Every file its output goes to. */
  writes: string[];
  stdin?: string;
  fed?: string;
  /** Its input is another descriptor (`<&3`). */
  dup?: true;
  /** It hands text to a `>(…)`. */
  feeds?: true;
  defines?: true;
  group?: ShellPlace;
}

export interface HereDocument {
  text: string;
  /** The end word was quoted: the shell expands nothing in it. */
  literal: boolean;
  /** The words of the statement that reads it, the same array as on its item. */
  reader: readonly string[];
  /** The document it stands in, and where it stands in the text of that, or in
   *  the text itself. */
  within?: HereDocument;
  start: number;
  end: number;
  /** Where the substitutions stand that the shell runs in it before its reader has it. */
  live: TextSpan[];
}

export interface TextSpan { start: number; end: number; }

export interface ShellTrail {
  places: ShellPlace[];
  documents: HereDocument[];
  /** Set when the places of redirections are wanted. */
  redirections?: RedirectionNotes;
  /** Told the words, statements and lists, beside `redirections`. */
  names?: NameNotes;
}

export interface TrailReader {
  /** The command and its arguments, wrappers and assignments aside. */
  argvOf: (words: readonly string[]) => readonly string[];
  /** The interpreter kind of a command name: a shell, another language, or neither. */
  interpreter: (base: string) => 'shell' | 'other' | null;
  /** What stands in a word for text only the shell can know. */
  unknown: string;
  /** The word a `<(…)` leaves. */
  process: string;
  /** Counts work; false once the budget is spent. */
  spend: (steps: number) => boolean;
  /** The text is the whole call as it was typed, and each file it writes is in `writes`.
   *  In a script, something outside it can change a file before. */
  allInView: () => boolean;
}

export interface ReadDocument {
  document: HereDocument;
  mayRun: boolean;
  /** A shell may be given one line of it at a time. */
  byLine: boolean;
  /** A program of another language reads it. */
  otherLanguage: boolean;
  /** The files its reader writes. */
  files: FilePath[];
}

/** A file as a text names it. */
export interface FilePath {
  /** What `parts` start from: `/`, `~`, the folder the text starts in (empty), or
   *  one that is not known here. */
  root: string;
  /** How many folders above `root`. */
  up: number;
  parts: readonly string[];
}

export interface TrailAnswer {
  documents: ReadDocument[];
  /** Programs given to a shell as an argument that hold a here-document themselves. */
  programs: string[];
  /** The script files it names, each with whether a statement runs it. */
  scripts: Map<string, boolean>;
  /** The files that a word names, each from the folder of a statement with it, once. */
  filesNamed: (word: string) => FilePath[];
}

/** Commands that do not hand their input or their arguments to a shell by themselves
 *  (some with the exceptions of `RUNS_ELSEWHERE_RE`). */
const DATA_COMMANDS = new Set((
  // text
  'cat tee head tail sort uniq wc tr cut paste column fold fmt nl rev tac grep egrep fgrep rg diff cmp comm '
  + 'base64 base32 md5sum sha1sum sha256sum sha512sum shasum cksum od xxd hexdump jq yq xmllint sed awk gawk mawk '
  + 'iconv gzip gunzip zcat bzip2 xz zstd split less more envsubst pandoc bc patch '
  // files
  + 'cp mv ln install dd sponge rsync scp mkdir touch chmod chown rm ls stat file realpath basename dirname tar '
  // the shell's own
  + ': true false echo printf test [ [[ read mapfile readarray export declare typeset local readonly unset cd pwd '
  + 'date sleep wait exit return '
  // messages, issues and requests
  + 'git gh glab hub svn hg curl wget http https mail mailx sendmail msmtp mutt logger pbcopy xclip xsel wl-copy '
  // databases and services
  + 'psql mysql mariadb sqlite3 redis-cli mongosh mongo duckdb clickhouse-client cqlsh sqlplus bq '
  + 'terraform aws gcloud az openssl gpg shieldcortex '
  // compilers, programs of other languages, and tools given a prompt
  + 'gcc g++ clang cc tsc tsx ts-node deno bun lua Rscript julia swift osascript '
  + 'claude codex gemini openclaw llm ollama'
).split(' '));
/** `hermes` is one with this command, which takes a prompt. Its others can store or start a program. */
const PROMPT_COMMAND = 'chat';
/** Words that make a data command one that runs a command on another host. */
const RUNS_ELSEWHERE_RE = /^(?:ssh|send-command|run-command|execute-command)$/;
const CLOUD_TOOLS = new Set(['gcloud', 'aws', 'az']);
const SYSTEM_DIRECTORY_RE = /^(?:\/usr(?:\/local)?|\/opt\/homebrew)?\/s?bin\/[^/]+$/;
/** A tool where a package manager installs those of a project. */
const PROJECT_TOOL_RE = /(?:^|\/)node_modules\/\.bin\/[^/]+$/;
/** Commands that change nothing that is there, but for the files their output is sent to. */
const CHANGES_NOTHING = new Set((
  ': true false echo test [ [[ pwd set exit sleep date ls stat realpath basename dirname which '
  + 'cat head tail wc cut tr grep egrep fgrep jq mkdir mktemp for').split(' '));
/** The same for some commands of `git`. */
const GIT_READS_RE = /^(?:status|log|diff|show|rev-parse)$/;
/** Names that say where commands and folders are, or what a shell or `git` starts, and
 *  a command kept as text, which a shell can run where it reads a number or a prompt. */
const STARTS_MORE_RE = /(?:PATH|HOME|PWD)\b|\bENV\b|BASH|GIT_|PAGER|`|\$\(/;
/** Where `node` looks for modules, as a plain folder. */
const NODE_PATH_RE = /^NODE_PATH=([\w./@+-]+)$/;
/** A word with nothing open in it that is no place of tools and no option for output. */
const PLAIN_RE = /^(?!--o|.*(?:node_modules|\.git))[\w./~@+-]+$/i;
/** A file name with an ending: no known tool has one. */
const HAS_ENDING_RE = /^(?!-).*[\w-]\.\w+$/;
/** Tools that run a command elsewhere. */
const HOST_TOOLS = new Set(['ssh', 'docker', 'podman', 'nerdctl', 'docker-compose', 'kubectl', 'oc']);
/** Their own commands that take a description, not a program. */
const HOST_DATA_COMMANDS = new Set('apply create replace delete diff patch build buildx load import config stack secret login cp'.split(' '));
/** The options of `ssh` that take a value. */
const SSH_VALUE_RE = /^-[BbcDEeFIiJLlmOopQRSWw]$/;
/** The options of the others that take none. */
const HOST_FLAG_RE = /^(?:-[itdTPq]+|--(?:interactive|tty|stdin|detach|rm|init|privileged|read-only|no-deps|no-TTY|quiet|build|service-ports|use-aliases|publish-all))$/;
/** Commands that write what they read to their operands, or copy one to another. */
const COPIES = new Set('tee cp mv ln install dd sponge rsync scp split'.split(' '));
const ARCHIVERS = new Set(['tar', 'zip', 'unzip', 'cpio', 'pax']);
/** What a program of another language copies or moves files with. */
const COPIES_IN_PROGRAM_RE = /\b(?:copy\w*|cp(?:Sync)?|move|rename\w*|replace|link\w*|symlink\w*)\b/;
const READS_INTO_NAMES = new Set(['read', 'mapfile', 'readarray']);
const SETS_NAMES = new Set(['export', 'declare', 'typeset', 'local', 'readonly', 'printf']);
/** Commands that print the names they are given, not what the files hold. */
const PRINTS_NAMES = new Set(['echo', 'printf', 'ls', 'find', 'realpath', 'basename', 'dirname']);
const SEARCHES = new Set(['grep', 'egrep', 'fgrep', 'rg']);
/** With one of these a search prints names only. */
const isNamesOnly = (word: string): boolean =>
  /^--files(?:-with(?:out)?-match(?:es)?)?$/.test(word) || (/^-[a-zA-Z]+$/.test(word) && /[lL]/.test(word));
/** Commands that run a file, or a line of it, that they are given by name. */
const RUNS_NAMED = new Set('eval exec trap at batch crontab parallel systemd-run tmux screen su runuser flock'.split(' '));
/** Commands that run the command among their arguments. */
const LAUNCHERS = new Set(['find', 'xargs', 'watch', 'script']);
const LAUNCHER_VALUE_RE: Record<string, RegExp> = {
  xargs: /^(?:-[InPLdEsa]|--(?:max-args|max-procs|max-lines|delimiter|eof|max-chars|arg-file))$/,
  watch: /^(?:-[nq]|--(?:interval|equexit))$/,
  script: /^(?:-[IOBTmoE]|--(?:log-in|log-out|log-io|log-timing|logging-format|output-limit|echo))$/,
};
/** What a launcher puts the name of a file for. */
const LISTED = '{}';
const OPENS_COMPOUND = new Set(['{', 'if', 'while', 'until', 'for', 'case', 'select', 'function']);
const CLOSES_COMPOUND = new Set(['}', 'fi', 'done', 'esac']);
/** Words that a command can stand after. */
export const LEADS: ReadonlySet<string> = new Set(['if', 'while', 'until', 'elif', 'else', 'then', 'do', '!', '{']);
const TAKES_VALUE_RE = /^(?:[-+][A-Za-z]*[oO]|--rcfile|--init-file)$/;
/** `-n`, alone or with flags beside it. */
const ONLY_CHECKS_RE = /^-[aefhkmpuvxBCEHPT]*n[aefhkmpuvxBCEHPT]*$/;
const POSITIONAL_RE = /^\$[\d@*]$/;
const STDIN_RE = /^\/(?:dev\/(?:stdin|fd\/0)|proc\/self\/fd\/0)$/;
/** Commands started by one another are read this deep; below it the answer is "may run". */
const MAX_NESTED = 16;
/** The longest path a system takes. */
const MAX_PATH = 4096;
const STDOUT_RE = /^\/(?:dev\/(?:stdout|fd\/1)|proc\/self\/fd\/1)$/;

/** How a command has the text: as its input, or among its arguments. With `name`
 *  it has only the name of the file that holds the text. */
type Via = 'input' | 'argument' | 'name';
/** What a statement prints: the text, or only the name of its file. */
type Prints = 'text' | 'name';

/** A compound command: where it starts and ends, what it stands in, the function
 *  it is the body of, and the innermost function around its statements. */
interface Block { start: number; end: number; outer?: Block; name?: string; within?: string; }

/** @internal Test seam: told the characters that reading names and commands looks
 *  at, and one for each comparison of two files. */
export const __fileNamesForTest: { looked?: (characters: number) => void } = {};

const keyOf = (file: FilePath): string => {
  const key = `${file.root}\n${file.up}\n${file.parts.join('/')}`;
  __fileNamesForTest.looked?.(key.length);
  return key;
};
const baseName = (path: string): string => path.slice(path.lastIndexOf('/') + 1);

/** `path` without an `@` before it or slashes after it, and `${x}` as `$x`. */
function plainPath(path: string): string {
  let end = path.length;
  while (end > 0 && path[end - 1] === '/') end--;
  __fileNamesForTest.looked?.(2 * path.length - end);
  return path.slice(path[0] === '@' ? 1 : 0, end).replace(/\$\{(\w+)\}/g, '$$$1');
}
/** A file or a variable as statements name it: the last part. */
const nameOf = (path: string): string => baseName(plainPath(path));

/** `word` as a file, for a statement that stands in the folder `from`. */
function filePath(word: string, from: FilePath, isOpen: (part: string) => boolean): FilePath {
  const path = plainPath(word);
  const steps = path.split('/');
  let { root, up } = from;
  let parts = [...from.parts];
  if (word[0] === '/') { root = '/'; up = 0; parts = []; }
  else if (steps[0]![0] === '~') { root = steps[0] === '~' ? '~' : `?${steps[0]}`; up = 0; parts = []; steps.shift(); }
  // What stands before a part that is not known says nothing about the rest.
  let known = steps.length - 1;
  while (known > 0 && !isOpen(steps[known - 1]!)) known--;
  if (known > 0) { root = `?${steps.slice(0, known).join('/')}`; up = 0; parts = []; }
  __fileNamesForTest.looked?.(root.length);
  for (const step of steps.slice(Math.max(known, 0))) {
    if (step === '' || step === '.') continue;
    if (step === '..') { if (parts.length > 0) parts.pop(); else if (root !== '/') up++; continue; }
    parts.push(step);
  }
  return { root, up, parts };
}

/** How many parts at the end of two paths have to be equal for them to be one
 *  file, or 0 when they cannot be: the whole path decides where both start from
 *  the same folder, and else the parts that both name. */
function sharedEnd(a: FilePath, b: FilePath): number {
  const [long, short] = (a.root === b.root ? a.up >= b.up : a.parts.length >= b.parts.length) ? [a, b] : [b, a];
  const skip = a.root === b.root ? long.up - short.up : long.parts.length - short.parts.length;
  return long.parts.length - skip === short.parts.length ? short.parts.length : 0;
}

/** Whether two paths, as they are written, can be one file. */
function mayBeSame(a: FilePath, b: FilePath): boolean {
  __fileNamesForTest.looked?.(1);
  const end = sharedEnd(a, b);
  for (let i = 1; i <= end; i++) if (a.parts.at(-i) !== b.parts.at(-i)) return false;
  return end > 0;
}

/** Steps for reading a whole path. */
const pathSteps = (file: FilePath): number => file.parts.reduce((n, part) => n + 1 + (part.length >> 2), 1 + (file.root.length >> 2));

/** Values, each kept by the file it is about, so that a search reads those whose
 *  path can be that file and no others. All of it is on the budget. */
export class FilesByPath<T> {
  /** Those that start from one folder and have as many parts, and the same by
   *  the end of the path that a search has asked for. */
  private readonly groups = new Map<string, { like: FilePath; all: Array<Kept<T>>; byEnd: Map<number, Map<string, Array<Kept<T>>>> }>();
  /** Those whose file is not known: every search has them. */
  private readonly unclear: Array<Kept<T>> = [];
  private size = 0;

  constructor(private readonly spend: (steps: number) => boolean) {}

  /** False once the budget is spent; then nothing more is kept. */
  add(value: T, file?: FilePath): boolean {
    if (!this.spend(1 + (file ? file.root.length >> 2 : 0))) return false;
    const one: Kept<T> = { at: this.size++, value, parts: file?.parts ?? [] };
    if (!file) { this.unclear.push(one); return true; }
    const key = `${file.parts.length}\n${file.up}\n${file.root}`;
    let group = this.groups.get(key);
    if (!group) this.groups.set(key, group = { like: file, all: [], byEnd: new Map() });
    if (group.byEnd.size > 0 && !this.spend(group.byEnd.size * pathSteps(file))) return false;
    group.all.push(one);
    for (const [end, known] of group.byEnd) FilesByPath.put(known, end, one);
    return true;
  }

  /** The values whose file can be `file`, in the order they were added; nothing
   *  once the budget is spent. */
  find(file: FilePath): T[] | undefined {
    const found: Array<Kept<T>> = [];
    const take = (more: ReadonlyArray<Kept<T>>): boolean => {
      if (!this.spend(more.length)) return false;
      for (const one of more) found.push(one);
      return true;
    };
    if (!take(this.unclear)) return undefined;
    const length = pathSteps(file);
    for (const { like, all, byEnd } of this.groups.values()) {
      const end = sharedEnd(like, file);
      __fileNamesForTest.looked?.(1);
      if (!this.spend(end === 0 ? 1 : length)) return undefined;
      if (end === 0) continue;
      let known = byEnd.get(end);
      if (!known) {
        byEnd.set(end, known = new Map());
        for (const one of all) {
          if (!this.spend(pathSteps({ ...like, parts: one.parts }))) return undefined;
          FilesByPath.put(known, end, one);
        }
      }
      if (!take(known.get(FilesByPath.endOf(file.parts, end)) ?? [])) return undefined;
    }
    return found.sort((a, b) => a.at - b.at).map(one => one.value);
  }

  private static endOf(parts: readonly string[], end: number): string {
    const text = parts.slice(parts.length - end).join('/');
    __fileNamesForTest.looked?.(text.length);
    return text;
  }

  private static put<V>(known: Map<string, Array<Kept<V>>>, end: number, one: Kept<V>): void {
    const key = FilesByPath.endOf(one.parts, end);
    const same = known.get(key);
    if (same) same.push(one); else known.set(key, [one]);
  }
}

interface Kept<T> { at: number; value: T; parts: readonly string[]; }

/** `word` with `*` for each list in braces. */
function withoutBraces(word: string): string {
  if (!word.includes('{') || /[\s"'`$]/.test(word)) return word;
  return word.replace(/\{([^{}]*)\}/g, (all, list: string) => (/,|\.\./.test(list) ? '*' : all));
}

/** Every part of a word that can name something. */
function partsOf(word: string): string[] {
  __fileNamesForTest.looked?.(word.length);
  const parts = withoutBraces(word).split(/[\s;|&()<>"'`=,:]+/).filter(Boolean);
  // One name can hold these too.
  if (word.length <= MAX_PATH && !/[\n;|&()<>"'`]/.test(word)) {
    for (const whole of [word, word.slice(word.indexOf('=') + 1)]) if (/[\s=,:]/.test(whole)) parts.push(whole);
  }
  for (const [, name] of word.matchAll(/\$\{?[!#]?(\w+)/g)) parts.push(`$${name}`);
  return parts;
}

interface Naming { who: ShellItem | HereDocument; part: string; }

export function readTrail(trail: ShellTrail, by: TrailReader): TrailAnswer {
  const isUnknown = (word: string): boolean => word.includes(by.unknown) || word.includes('$');
  const isOpen = (word: string): boolean => isUnknown(word) || /[*?[]/.test(word);
  const itemOf = new Map<readonly string[], { item: ShellItem; place: ShellPlace; at: number }>();
  const groupOf = new Map<ShellPlace, { place: ShellPlace; at: number }>();
  /** The statements, and the documents the shell expands, that name something,
   *  each with the part of a word that does. */
  const naming = new Map<string, Naming[]>();
  /** The statements that name files by a pattern, each with the pattern. */
  const patterns: Array<{ who: ShellItem; part: string }> = [];
  const values = new Map<string, Array<{ value: string; item: ShellItem }>>();
  const redefined = new Set<string>();
  const argvs = new Map<ShellItem, readonly string[]>();
  const programs: string[] = [];
  const scripts = new Map<string, boolean>();
  /** The names of files and folders that are copied or moved elsewhere. */
  const moved = new Set<string>();
  /** The places that stand in a statement. */
  const placesIn = new Map<readonly string[], ShellPlace[]>();
  /** The statements that call a function. */
  const calls = new Map<string, ShellItem[]>();
  /** A statement's command is not known here. */
  let runsUnknown = false;
  /** A shell runs a file whose name is not known here. */
  let runsAnyFile = false;
  /** Something in the text reads lines into a name. */
  let readsLines = false;

  /** `read` for the words of a command, once for each: every file and function
   *  that they name asks for it. Their length is on the budget. */
  const once = <T>(read: (words: readonly string[], base: string) => T): ((words: readonly string[], base?: string) => T) => {
    const known = new Map<readonly string[], { answer: T }>();
    return (words, base = '') => {
      let kept = known.get(words);
      if (!kept) {
        by.spend(words.reduce((n, w) => n + 1 + (w.length >> 2), 0));
        known.set(words, kept = { answer: read(words, base) });
      }
      return kept.answer;
    };
  };

  /** The command and its arguments. */
  const commandOf = once((words): readonly string[] => {
    const argv = by.argvOf(words).map(withoutBraces);
    return /^(?:busybox|toybox)$/.test(baseName(argv[0] ?? '')) && argv[1] !== undefined && !argv[1].startsWith('-') ? argv.slice(1) : argv;
  });
  const argvOf = (item: ShellItem): readonly string[] => {
    let argv = argvs.get(item);
    if (argv) return argv;
    let k = 0;
    while (LEADS.has(item.words[k] ?? '') || item.words[k] === 'function') k += item.words[k] === 'function' ? 2 : 1;
    argvs.set(item, argv = commandOf(item.words.slice(k)));
    return argv;
  };
  let nested = 0;
  /** `read` for a command that another one starts. */
  const inner = (read: () => boolean): boolean => {
    if (nested >= MAX_NESTED) return true;
    nested++;
    try { return read(); } finally { nested--; }
  };
  /** Where the last word stands that holds the name of a shell, or -1. */
  const lastShellWord = once((argv): number => {
    let at = argv.length - 1;
    for (; at >= 0; at--) {
      __fileNamesForTest.looked?.(argv[at]!.length);
      if (argv[at]!.split(/\s+/).some(w => by.interpreter(baseName(w)) === 'shell')) break;
    }
    return at;
  });
  /** Whether an argument is a program of another language. */
  const namesOther = once((argv): boolean => argv.slice(1).some(w => by.interpreter(baseName(w)) === 'other'));
  /** The names that the words set, as `x=…`. */
  const assignedBy = once((words): string[] => words.filter(w => /^\w+=/.test(w)).map(w => w.slice(0, w.indexOf('='))));
  const note = (name: string, who: ShellItem | HereDocument, part: string): void => {
    const known = naming.get(name);
    if (!known) naming.set(name, [{ who, part }]);
    else if (known.at(-1)!.who !== who || known.at(-1)!.part !== part) known.push({ who, part });
  };

  /** What a shell is told to run: a text among its arguments, its input, or a
   *  file. With `checks` it runs nothing. */
  const programOf = once((argv): { inline: boolean; text: string; file?: string; checks: boolean } => {
    let checks = false;
    let runs = false;                                      // `-n` counts for nothing
    const answer = (inline: boolean, text = '', file?: string): ReturnType<typeof programOf> =>
      ({ inline, text, ...(file === undefined ? {} : { file }), checks: checks && !runs });
    for (let j = 1; j < argv.length; j++) {
      const a = argv[j]!;
      if (ONLY_CHECKS_RE.test(a)) checks = true;
      if (/^(?:\+|-[A-Za-z]*i)/.test(a)) runs = true;
      if (/^-[A-Za-z]*c/.test(a)) return answer(true, argv.slice(j + 1).find(w => !w.startsWith('-')));
      if (TAKES_VALUE_RE.test(a)) { j++; continue; }
      if (a === '-' || /^-[A-Za-z]*s/.test(a)) return answer(false);
      if (!/^[-+]/.test(a)) return STDIN_RE.test(a) ? answer(false) : answer(false, '', a);
    }
    return answer(false);
  });
  const printsNames = once((argv, base): boolean => PRINTS_NAMES.has(base) || (SEARCHES.has(base) && argv.some(isNamesOnly)));
  const isSource = (command: string): boolean => command === '.' || command === 'source';

  /** The commands in a text that a shell is given, or one that is not known. */
  const commandsIn = (text: string): string[][] => (__fileNamesForTest.looked?.(text.length), text.includes(by.unknown) || /[`$<>(){}]/.test(text)
    ? [[by.unknown]] : text.split(/[;|&\n]+/).map(c => c.trim().split(/\s+/).filter(Boolean)).filter(c => c.length > 0));

  /** The commands a launcher runs. With `shell` it starts one on its input. */
  const launchedBy = once((argv, base): { commands: string[][]; shell?: true; from?: string } => {
    if (base === 'find') {
      const commands: string[][] = [];
      for (let j = 1; j < argv.length; j++) {
        if (!/^-(?:exec|ok)(?:dir)?$/.test(argv[j]!)) continue;
        let end = j + 1;
        while (end < argv.length && argv[end] !== ';' && argv[end] !== '+') end++;
        commands.push(argv.slice(j + 1, end));
        j = end;
      }
      return { commands };
    }
    const takesValue = LAUNCHER_VALUE_RE[base]!;
    let from: string | undefined;
    let stands: string | undefined;
    let j = 1;
    for (; j < argv.length && argv[j]!.startsWith('-'); j++) {
      const a = argv[j]!;
      if (a === '--') { j++; break; }
      if (base === 'script' && /^(?:-[a-zA-Z]*c|--command)$/.test(a)) return { commands: commandsIn(argv[j + 1] ?? '') };
      if (base === 'script' && a.startsWith('--command=')) return { commands: commandsIn(a.slice('--command='.length)) };
      if (base === 'xargs' && /^(?:-a|--arg-file$)/.test(a)) from = a.length > 2 && !a.startsWith('--') ? a.slice(2) : argv[j + 1];
      else if (a.startsWith('--arg-file=')) from = a.slice('--arg-file='.length);
      if (base === 'xargs' && /^(?:-[Ii]|--replace(?:=|$))/.test(a)) stands = a === '-I' ? argv[j + 1] : a.replace(/^(?:-[Ii]|--replace=?)/, '');
      if (takesValue.test(a)) j++;
    }
    const rest = argv.slice(j).map(w => (stands ? w.split(stands).join(LISTED) : w));
    if (base === 'watch') return { commands: commandsIn(rest.join(' ')) };
    if (base === 'xargs') return { commands: [rest.length > 0 ? rest : ['echo']], ...(from === undefined ? {} : { from }) };
    // `script`: a file, and a command after it.
    const command = argv[j - 1] === '--' ? rest : rest.slice(1);
    const option = command.findIndex(w => /^(?:-[a-zA-Z]*c|--command)$/.test(w));
    if (option >= 0) return { commands: commandsIn(command[option + 1] ?? '') };
    const words = command.filter(w => w !== '--');
    return words.length > 0 ? { commands: [words] } : { commands: [], shell: true };
  });
  /** The same without those that say nothing new: commands that only hand on what
   *  they read have one answer, whatever files they name. */
  const distinctBy = once((argv, launcher): string[][] => {
    const had = new Set<string>();
    return launchedBy(argv, launcher).commands.filter(c => {
      const own = commandOf(c);
      const base = baseName(own[0] ?? '');
      if (!DATA_COMMANDS.has(base) || redefined.has(base) || COPIES.has(base) || SETS_NAMES.has(base) || READS_INTO_NAMES.has(base)
        || base === 'git' || CLOUD_TOOLS.has(base) || by.interpreter(base) !== null) return true;
      const key = `${own[0]}\n${printsNames(own, base)}`;
      return !had.has(key) && !!had.add(key);
    });
  });

  /** The command a host tool runs, or the one of its own that it is given. */
  const receivedBy = once((argv, base): { command?: readonly string[]; own?: string; image?: string } => {
    let j = 1;
    const skipOptions = (): void => {
      while (argv[j]?.startsWith('-') && argv[j] !== '-' && argv[j] !== '--') j += argv[j]!.includes('=') || HOST_FLAG_RE.test(argv[j]!) ? 1 : 2;
    };
    skipOptions();
    let own = base === 'docker-compose' ? 'compose' : argv[j++];
    const isCompose = own === 'compose';
    if (isCompose) { skipOptions(); own = argv[j++]; }
    if (own === 'container') own = argv[j++];
    if (own !== 'exec' && own !== 'run') return { own: isCompose ? 'config' : own ?? '' };
    const mark = argv.indexOf('--', j);
    if (mark >= 0) return { command: argv.slice(mark + 1) };
    skipOptions();
    let image: string | undefined = argv[j++];
    if (base === 'kubectl' || base === 'oc') {
      // Options can stand after the name of a pod.
      skipOptions();
      const at = argv.findIndex(w => /^--image(?:=|$)/.test(w));
      image = at < 0 ? undefined : argv[at]!.split('=')[1] ?? argv[at + 1];
    }
    return { command: argv.slice(j), ...(own === 'run' && image ? { image: baseName(image).split(/[:@]/, 1)[0]! } : {}) };
  });

  /** What `ssh` is told to run: the words that name its commands, by the last
   *  part and those that are not known apart, and whether it runs a file it writes. */
  const remoteOf = once((argv): { commands: Map<string, string[]>; open: string[]; runsWritten: boolean } => {
    let j = 1;
    while (argv[j]?.startsWith('-')) j += SSH_VALUE_RE.test(argv[j]!) ? 2 : 1;
    const text = argv.slice(j + 1).join(' ');
    __fileNamesForTest.looked?.(text.length);
    const commands = new Map<string, string[]>();
    const open: string[] = [];
    for (const word of new Set(text.split(/[;|&\n]+/).map(c => commandOf(c.trim().split(/\s+/))[0] ?? ''))) {
      if (!word) continue;
      const name = nameOf(word);
      if (isOpen(word) || word.includes(LISTED)) open.push(word);
      const same = commands.get(name);
      if (same) same.push(word);
      else commands.set(name, [word]);
    }
    const runsWritten = [...text.matchAll(/(?:>|\btee\s)\s*([^\s;|&<>]+)/g)].some(m => commands.has(nameOf(m[1]!)));
    return { commands, open, runsWritten };
  });

  /** The operands of a command that copies, and where the copies go. */
  const copyOf = once((argv, base): { from: string[]; to: string[] } => {
    const words = argv.slice(base === 'git' ? argv.indexOf('mv') + 1 : 1).map(w => (base === 'dd' ? w.replace(/^[io]f=/, '') : w));
    const at = words.findIndex(w => w === '-t' || w === '--target-directory');
    const folder = at >= 0 ? words[at + 1] : words.find(w => w.startsWith('--target-directory='))?.split('=')[1];
    // On another host a path starts in the home folder.
    const operands = words.filter((w, i) => !w.startsWith('-') && !(at >= 0 && i === at + 1))
      .map(w => (/^[\w.@-]+:/.test(w) ? w.slice(w.indexOf(':') + 1).replace(/^(?!\/|~)/, '~/') : w));
    if (base === 'tee' || base === 'sponge' || base === 'split') return { from: [], to: operands };
    return folder === undefined ? { from: operands.slice(0, -1), to: operands.slice(-1) } : { from: operands, to: [folder] };
  });
  const copiesFiles = (argv: readonly string[], base: string): boolean =>
    COPIES.has(base) || (base === 'git' && argv.includes('mv')) || (HOST_TOOLS.has(base) && base !== 'ssh' && receivedBy(argv, base).own === 'cp');

  const noteScript = (file: string, runs: boolean): void => { scripts.set(file, runs || scripts.get(file) === true); };
  /** Note what a command runs and moves, whichever document it is about. */
  const noteCommand = (argv: readonly string[], item: ShellItem, listed: boolean, depth = 0): void => {
    const command = argv[0];
    const base = baseName(command ?? '');
    if (depth > MAX_NESTED) { runsAnyFile = true; return; }
    if (command !== undefined && isOpen(command) && !/^\[\[?$/.test(command)) runsUnknown = true;
    if (listed && (command === undefined || command.includes(LISTED))) { runsAnyFile = true; return; }
    if (by.interpreter(base) === 'shell') {
      const program = programOf(argv);
      if (program.file !== undefined) noteScript(program.file, !program.checks);
      if (program.checks) return;
      if (program.inline) { if (program.text.includes('<<')) programs.push(program.text); }
      else if (program.file === undefined) runsAnyFile ||= item.dup === true;
      else runsAnyFile ||= isUnknown(nameOf(program.file)) && !program.file.startsWith(by.process);
      if (listed) runsAnyFile = true;
    } else if (isSource(command ?? '')) {
      if (argv[1] !== undefined) noteScript(argv[1], true);
      runsAnyFile ||= argv[1] !== undefined && isUnknown(nameOf(argv[1])) && !argv[1].startsWith(by.process);
    } else if (base === 'eval') {
      const text = argv.slice(1).join(' ');
      if (text.includes('<<')) programs.push(text);
    } else if (READS_INTO_NAMES.has(base)) readsLines = true;
    else if (LAUNCHERS.has(base)) for (const c of launchedBy(argv, base).commands) noteCommand(commandOf(c), item, base === 'find' || base === 'xargs', depth + 1);
    else if (base === 'parallel' || listed) runsAnyFile ||= lastShellWord(argv) >= 0;
    else if (command?.includes('/')) noteScript(command, true);
    // These may put a file anywhere.
    if (ARCHIVERS.has(base) || (by.interpreter(base) === 'other' && argv.some(w => COPIES_IN_PROGRAM_RE.test(w)))) moved.add('*');
    if (copiesFiles(argv, base)) for (const from of listed ? ['*'] : copyOf(argv, base).from) moved.add(nameOf(from));
  };

  for (const place of trail.places) {
    if (place.host) { const known = placesIn.get(place.host); if (known) known.push(place); else placesIn.set(place.host, [place]); }
    place.items.forEach((item, at) => {
      by.spend(1 + item.words.length);
      if (item.group) { groupOf.set(item.group, { place, at }); return; }
      itemOf.set(item.words, { item, place, at });
      if (place.kind === 'document') return;                // text, but for the substitutions in it
      for (const word of [...item.words, item.stdin ?? '', item.fed ?? '']) {
        if (!word || !by.spend(word.length >> 2)) continue;
        for (const part of new Set(partsOf(word))) {
          const name = nameOf(part);
          note(name, item, part);
          if (/[*?[]/.test(name) && !/^\$|^\[+$/.test(name)) patterns.push({ who: item, part });
        }
        const set = /^(\w+)=(.+)$/s.exec(word);
        if (set) values.set(set[1]!, [...(values.get(set[1]!) ?? []).slice(-7), { value: set[2]!, item }]);
      }
      const argv = argvOf(item);
      if (argv[0] === 'find' && !argv.some(w => /^-i?(?:name|path|wholename|regex)$/.test(w))) patterns.push({ who: item, part: '*' });
      if (item.defines && item.words.length > 0) redefined.add(item.words.at(-1)!);
      const named = item.words.indexOf('function');
      if (named >= 0 && item.words[named + 1]) redefined.add(item.words[named + 1]!);
      if (argv[0] !== undefined && !item.defines) { const known = calls.get(argv[0]); if (known) known.push(item); else calls.set(argv[0], [item]); }
      if (argv[0] === 'alias') for (const a of argv) redefined.add(a.split('=', 1)[0]!);
      noteCommand(argv, item, false);
    });
  }
  for (const document of trail.documents) {
    if (!by.spend(document.text.length >> 2)) continue;
    const reader = itemOf.get(document.reader)?.item;
    if (reader && by.interpreter(baseName(argvOf(reader)[0] ?? '')) === 'other' && COPIES_IN_PROGRAM_RE.test(document.text)) moved.add('*');
    if (document.literal) continue;
    for (const [, name] of document.text.matchAll(/\$\{?[!#]?(\w+)/g)) note(`$${name}`, document, `$${name}`);
  }

  /** Whether `argv` starts a command that takes what it is given as data. */
  const isDataCommand = (argv: readonly string[], base: string): boolean =>
    DATA_COMMANDS.has(base) || (base === 'hermes' && argv[1] === PROMPT_COMMAND);
  const isOtherFile = (path: string): boolean => path === '/dev/null' || (PLAIN_RE.test(path) && HAS_ENDING_RE.test(path));
  /** The statements that may change a file, or `undefined` when that is not known. The
   *  others change none, or only files of other names. Read once for the whole call. */
  const readActing = (): Set<readonly string[]> | undefined => {
    const acting = new Set<readonly string[]>();
    for (const { items } of trail.places) {
      for (const item of items) {
        const { words, writes } = item;
        if (!by.spend(1 + words.length + ([...words, ...writes].reduce((sum, w) => sum + w.length, 0) >> 2))) return undefined;
        const [command = '', ...rest] = argvOf(item);
        // `NODE_PATH` may name the folder whose `.bin` holds the command itself.
        const isOwnModules = (w: string): boolean => NODE_PATH_RE.test(w) && command.startsWith(w.replace(NODE_PATH_RE, '$1/.bin/'));
        if (words.some(w => STARTS_MORE_RE.test(w) && !isOwnModules(w)) || !writes.every(isOtherFile)) return undefined;
        if (words.every(w => /^\w+=/.test(w) || LEADS.has(w) || CLOSES_COMPOUND.has(w))) continue;
        const leaves = command === 'cp' ? rest.every(isOtherFile)
          : command === 'cd' || (command === 'git' && GIT_READS_RE.test(rest[0] ?? '')) ? rest.every(w => PLAIN_RE.test(w))
          : CHANGES_NOTHING.has(command);
        if (!leaves) acting.add(words);
      }
    }
    return by.allInView() ? acting : undefined;
  };
  let acting: { of: Set<readonly string[]> | undefined } | undefined;
  /** Whether nothing else in the call can change the tool that the statement `words` runs. */
  const leavesTools = (words: readonly string[]): boolean => {
    const { of } = acting ??= { of: readActing() };
    return of !== undefined && of.size === 1 && of.has(words);
  };
  const isProjectTool = (command: string, item: ShellItem): boolean =>
    PROJECT_TOOL_RE.test(command) && argvOf(item)[0] === command && leavesTools(item.words);

  /** Those that are a pattern. */
  const movedOpen = [...moved].filter(isOpen);
  /** What a function's name stands in, in the arguments of a command: true when
   *  one of those texts also holds a pipe or a redirect. */
  const namedIn = once((argv): Map<string, boolean> => {
    const names = new Map<string, boolean>();
    for (const word of argv.slice(1)) {
      const hands = /[|<>]/.test(word);
      for (const part of partsOf(word)) names.set(part, hands || names.get(part) === true);
    }
    return names;
  });
  /** Whether a launcher or a host tool is given a word that is not known. */
  const isGivenOpen = once((argv, base): boolean =>
    (LAUNCHERS.has(base) ? launchedBy(argv, base).commands.flat() : HOST_TOOLS.has(base) ? argv.slice(1) : []).some(w => isOpen(w) || w.includes(LISTED)));

  // ── Where each statement stands ───────────────────────────────────────────

  interface Layout { inside: Array<Block | undefined>; folders: FilePath[]; endings: number[]; closed: Map<number, Block>; }
  const layouts = new Map<ShellPlace, Layout>();
  /** The function a `(…)` is the body of. */
  const bodies = new Map<ShellPlace, string>();
  /** Functions that change the folder. */
  const movers = new Set<string>();
  let folders = 0;
  const someFolder = (): FilePath => ({ root: `?${folders++}`, up: 0, parts: [] });

  const layoutOf = (place: ShellPlace): Layout => {
    const known = layouts.get(place);
    if (known) return known;
    by.spend(1 + place.items.length);
    const host = place.kind === 'group' ? groupOf.get(place) : itemOf.get(place.host ?? []);
    const outer = host ? layoutOf(host.place) : undefined;
    let folder: FilePath = place.kind === 'text' ? { root: '', up: 0, parts: [] }
      : outer && !bodies.has(place) ? outer.folders[host!.at] ?? someFolder() : someFolder();
    const layout: Layout = { inside: [], folders: [], endings: [], closed: new Map() };
    const open: Array<{ block: Block; before: FilePath; plain: boolean }> = [];
    let defining: string | undefined;
    layouts.set(place, layout);
    place.items.forEach((item, at) => {
      if (item.group) {
        // The first `()` of a function holds nothing.
        if (defining !== undefined && item.group.items.length > 0) { bodies.set(item.group, defining); defining = undefined; }
        layout.inside.push(open.at(-1)?.block);
        layout.folders.push(folder);
        return;
      }
      const { words } = item;
      let k = 0;
      for (; k < words.length; k++) {
        const word = words[k]!;
        if (word === 'function') { defining = words[++k]; continue; }
        if (OPENS_COMPOUND.has(word)) {
          const outside = open.at(-1)?.block;
          const within = defining ?? outside?.within;
          const block: Block = {
            start: at, end: -1, ...(outside ? { outer: outside } : {}),
            ...(defining === undefined ? {} : { name: defining }), ...(within === undefined ? {} : { within }),
          };
          open.push({ block, before: folder, plain: word === '{' && defining === undefined });
          if (defining !== undefined) folder = someFolder();
          defining = undefined;
          if (word === 'for' || word === 'case' || word === 'select') break;
        } else if (CLOSES_COMPOUND.has(word)) {
          if (k === 0) layout.endings.push(at);
          const closed = open.pop();
          if (!closed) continue;
          closed.block.end = at;
          if (!layout.closed.has(at)) layout.closed.set(at, closed.block);
          if (closed.block.name !== undefined) folder = closed.before;
          else if (!closed.plain && folder !== closed.before) folder = someFolder();
        } else if (!LEADS.has(word)) break;
      }
      if (k < words.length) defining = undefined;
      if (item.defines) defining = words.at(-1);
      layout.inside.push(open.at(-1)?.block);
      layout.folders.push(folder);
      const argv = argvOf(item);
      const command = argv[0] ?? '';
      const around = open.at(-1)?.block.within;
      if (/^(?:cd|pushd|popd)$/.test(command) && !item.piped && !place.items[at + 1]?.piped) {
        if (around !== undefined) movers.add(around);
        const to = argv.slice(1).filter(w => !/^-./.test(w));
        folder = !by.spend(1 + folder.parts.length) || item.chained || command === 'popd' || to.length > 1 || to[0] === '-' || isOpen(to[0] ?? '')
          ? someFolder() : filePath(to[0] ?? '~', folder, isOpen);
      } else if (movers.has(command)) {
        if (around !== undefined) movers.add(around);
        folder = someFolder();
      }
    });
    return layout;
  };

  const HERE: FilePath = { root: '', up: 0, parts: [] };
  const folderOf = new Map<ShellItem, FilePath>();
  /** `word` as a file, as `item` names it. */
  const fileOf = (word: string, item: ShellItem): FilePath => {
    let folder = folderOf.get(item);
    if (!folder) {
      const where = itemOf.get(item.words);
      const own = item.words.some(w => /^(?:-C|--chdir(?:=.*)?|-D)$/.test(w) || /\b(?:cd|pushd)\s/.test(w));
      folder = own ? someFolder() : where ? layoutOf(where.place).folders[where.at] ?? HERE : HERE;
      folderOf.set(item, folder);
    }
    if (!by.spend(1 + folder.parts.length + (word.length >> 2))) return HERE;
    return filePath(word, folder, isOpen);
  };

  /** Whether the name of a file is enough for `who` to have it. Another host has
   *  other folders, `find` is given the name alone, and `PATH` finds a command. */
  const goesByName = (who: ShellItem, name: string): boolean => {
    const command = argvOf(who)[0] ?? '';
    const base = baseName(command);
    return base === 'find' || HOST_TOOLS.has(base) || (command === name && (values.has('PATH') || !DATA_COMMANDS.has(name)));
  };
  const namingFiles = new Map<string, FilesByPath<Naming>>();
  /** What names `file`, by its last part `name`. */
  const namingOf = (name: string, file: FilePath): readonly Naming[] | undefined => {
    let files = namingFiles.get(name);
    if (!files) {
      namingFiles.set(name, files = new FilesByPath(by.spend));
      for (const one of naming.get(name) ?? []) {
        files.add(one, 'reader' in one.who || goesByName(one.who, name) ? undefined : fileOf(one.part, one.who));
      }
    }
    return files.find(file);
  };
  let byWord: Map<string, ShellItem[]> | undefined;
  /** The files that a word names, each from the folder of a statement with it, once. */
  const filesNamed = (word: string): FilePath[] => {
    if (!byWord) {
      byWord = new Map();
      for (const known of naming.values()) for (const { who, part } of known) {
        if (!by.spend(1)) return [];
        if ('reader' in who) continue;
        const items = byWord.get(part);
        if (items) items.push(who); else byWord.set(part, [who]);
      }
    }
    const files = new Map<string, FilePath>();
    for (const who of byWord.get(word) ?? []) {
      const file = fileOf(word, who);
      if (!by.spend(pathSteps(file))) return [];
      files.set(keyOf(file), file);
    }
    return [...files.values()];
  };
  const copiedFiles = new Map<readonly string[], FilesByPath<true>>();
  /** Whether a copy that `item` makes may be one of `file`. */
  const copiesIt = (item: ShellItem, argv: readonly string[], base: string, file: FilePath): boolean => {
    let files = copiedFiles.get(argv);
    if (!files) {
      copiedFiles.set(argv, files = new FilesByPath(by.spend));
      for (const w of copyOf(argv, base).from) files.add(true, fileOf(w, item));
    }
    return files.find(file)?.length !== 0;
  };

  /** Follow what `reader` is given. A step already on the way adds nothing. */
  const follow = (reader: readonly string[]): { mayRun: boolean; byLine: boolean } => {
    let byLine = false;
    const seen = new Map<Prints, Set<unknown>>([['text', new Set()], ['name', new Set()]]);
    const isNew = (key: unknown, prints: Prints = 'text'): boolean =>
      !seen.get('text')!.has(key) && !seen.get(prints)!.has(key) && !!seen.get(prints)!.add(key);

    /** Whether the text may run once `item` has it as its input or as an argument. */
    const takes = (item: ShellItem | undefined, via: Via, prints: Prints = 'text'): boolean => {
      if (!item || !by.spend(1 + item.words.length)) return true;
      if (prints === 'text' && readsLines && CLOSES_COMPOUND.has(item.words[0] ?? '')) byLine = true;
      if (prints === 'name') {
        const where = itemOf.get(item.words);
        const opens = OPENS_COMPOUND.has(item.words[0] ?? '');
        if (where && (opens || CLOSES_COMPOUND.has(item.words[0] ?? ''))) {
          const { inside, closed } = layoutOf(where.place);
          return blockTakesNames(where.place, opens ? outermost(inside[where.at], where.at) : closed.get(where.at));
        }
      }
      const argv = argvOf(item);
      if (argv[0] !== undefined) return commandTakes(item, argv, via, prints);
      const set = assignedBy(item.words);
      return via === 'argument' && set.length > 0 && set.length === item.words.length ? set.some(valueMayRun) : true;
    };

    /** The block around the others that start with the statement at `at`. */
    const outermost = (block: Block | undefined, at: number): Block | undefined => {
      let found = block;
      while (found?.outer?.start === at && by.spend(1)) found = found.outer;
      return found?.start === at ? found : undefined;
    };

    /** Whether a compound command that has the names of files may run one. */
    const blockTakesNames = (place: ShellPlace, block: Block | undefined): boolean => {
      if (!block || block.end < 0 || runsUnknown || runsListed(place, block.start, block.end)) return true;
      const end = place.items[block.end]!;
      return end.feeds === true || end.writes.some(w => fileMayRun(w, end)) || goesOn(place, block.end, 'text');
    };

    /** Whether one of these statements may run a file that it has the name of. */
    const runsListed = (place: ShellPlace, start: number, end: number): boolean => {
      for (let i = start; i <= end; i++) {
        const item = place.items[i]!;
        if (!by.spend(1 + item.words.length)) return true;
        if (item.group) { if (runsListed(item.group, 0, item.group.items.length - 1)) return true; continue; }
        const argv = argvOf(item);
        const base = baseName(argv[0] ?? '');
        if (item.feeds || (i < end && item.writes.some(w => !/^\/dev\/\w+$/.test(w)))) return true;
        if (isOpen(base) && !/^\[\[?$/.test(base)) return true;
        if (lastShellWord(argv) >= 0 || isSource(base) || redefined.has(base) || RUNS_NAMED.has(base) || copiesFiles(argv, base)) return true;
        if (isGivenOpen(argv, base)) return true;
        if ((placesIn.get(item.words) ?? []).some(p => runsListed(p, 0, p.items.length - 1))) return true;
      }
      return false;
    };

    const commandTakes = (item: ShellItem, argv: readonly string[], via: Via, prints: Prints): boolean => {
      const command = argv[0];
      if (command === undefined || command.includes(LISTED)) return true;
      const base = baseName(command);
      if (isOpen(command) && command !== '[' && command !== '[[') return true;
      if (redefined.has(base)) return true;
      const kind = by.interpreter(base);
      if (kind === 'other') return handsOn(item, argv, base);
      if (kind === 'shell') {
        const program = programOf(argv);
        if (program.checks) return false;
        return via === 'input' || program.inline || program.file === undefined || isOpen(program.file) || program.file.includes(LISTED);
      }
      if (HOST_TOOLS.has(base)) return hostTakes(item, argv, base, via);
      if (LAUNCHERS.has(base)) {
        if (launchedBy(argv, base).shell) return true;
        const commands = distinctBy(argv, base);
        // `xargs` has the names as its input, and its command has them as arguments.
        const has = base === 'xargs' ? (prints === 'name' ? 'name' : 'argument') : via;
        const mayRun = commands.some(c => !by.spend(1 + c.length) || inner(() => commandTakes(item, commandOf(c), has, prints)));
        if (base === 'xargs') byLine ||= mayRun;
        return mayRun || (commands.length === 0 && handsOn(item, argv, base));
      }
      if (CLOUD_TOOLS.has(base) && argv.some(w => RUNS_ELSEWHERE_RE.test(w))) return true;
      if (isDataCommand(argv, base) && (command === base || SYSTEM_DIRECTORY_RE.test(command) || isProjectTool(command, item))) {
        return handsOn(item, argv, base, prints === 'name' && (via === 'input' || printsNames(argv, base)) ? 'name' : 'text');
      }
      if (base === 'parallel') byLine = true;
      if (lastShellWord(argv) >= 0 || RUNS_NAMED.has(base)) return true;
      // A program of another language that it names reads it.
      if (namesOther(argv)) return handsOn(item, argv, base);
      return via !== 'name' || handsOn(item, argv, base);
    };

    /** The command that a host tool runs elsewhere has it. */
    const hostTakes = (item: ShellItem, argv: readonly string[], base: string, via: Via): boolean => {
      if (lastShellWord(argv) >= 1) return true;
      if (base === 'ssh') return via === 'argument' || remoteOf(argv).runsWritten || handsOn(item, argv, base);
      const { command, own, image } = receivedBy(argv, base);
      if (command === undefined) return !HOST_DATA_COMMANDS.has(own ?? '') || handsOn(item, argv, base);
      const received = commandOf(command);
      // Without a command that is known, the image can name the tool.
      if (image !== undefined && DATA_COMMANDS.has(image) && !DATA_COMMANDS.has(received[0] ?? '')) return handsOn(item, argv, base);
      return inner(() => commandTakes(item, received, via, 'text'));
    };

    /** Whether what `item` prints, writes or sets may run. */
    const handsOn = (item: ShellItem, argv: readonly string[], base: string, prints: Prints = 'text', file?: FilePath): boolean => {
      if (file && copiesFiles(argv, base) && copied(item, argv, base, file)) return true;
      if (!isNew(item, prints)) return false;
      if (item.feeds) return true;
      const operands = argv.slice(1).filter(w => !w.startsWith('-'));
      if (READS_INTO_NAMES.has(base) && [...operands.filter(w => /^\w+$/.test(w)), 'REPLY', 'MAPFILE'].some(valueMayRun)) return byLine = true;
      if (SETS_NAMES.has(base) && operands.some(w => /^\w+(?:=|$)/.test(w) && valueMayRun(w.split('=', 1)[0]!))) return true;
      if (item.writes.some(w => fileMayRun(w, item))) return true;
      if (!file && COPIES.has(base) && operands.some(w => fileMayRun(w.replace(/^of=/, ''), item))) return true;
      const where = itemOf.get(item.words);
      return !where || goesOn(where.place, where.at, prints);
    };

    /** Whether a copy that `item` makes of `file` may run. */
    const copied = (item: ShellItem, argv: readonly string[], base: string, file: FilePath): boolean => {
      const { to } = copyOf(argv, base);
      if (!copiesIt(item, argv, base, file) && item.stdin === undefined) return false;
      return to.some(w => fileMayRun(w, item) || fileMayRun(`${w}/${file.parts.at(-1) ?? ''}`, item));
    };

    /** Whether what the item at `at` of `place` prints may run. */
    const goesOn = (place: ShellPlace, at: number, prints: Prints): boolean => {
      const { items } = place;
      const self = items[at]!;
      const readBy = (next: ShellItem | undefined): boolean => {
        if (!next?.piped) return false;
        const compound = next.group !== undefined || OPENS_COMPOUND.has(next.words[0] ?? '');
        if (!compound || (prints === 'name' && !next.group)) return takes(next, 'input', prints);
        if (prints === 'name' && next.group) {
          const after = items.indexOf(next, at);
          return runsUnknown || runsListed(next.group, 0, next.group.items.length - 1) || goesOn(place, after, 'text');
        }
        byLine ||= readsLines;
        return true;
      };
      let next = at + 1;
      let kept = self.writes.some(w => !STDOUT_RE.test(w));
      // Redirects after a `(…)`.
      while (self.group && items[next] && !items[next]!.group && items[next]!.words.length === 0) {
        if (items[next]!.feeds || items[next]!.writes.some(w => fileMayRun(w, items[next]!))) return true;
        kept ||= items[next]!.writes.some(w => !STDOUT_RE.test(w));
        next++;
      }
      if (readBy(items[next])) return true;
      if (kept) return false;
      const { inside, endings } = layoutOf(place);
      let block = inside[at];
      for (; block; block = block.outer) {
        if (!by.spend(1)) return true;
        if (block.end < 0) {
          // It is not closed: any end after this one can be its own.
          for (let i = endings.length - 1; i >= 0 && endings[i]! > at; i--) {
            if (!by.spend(1) || items[endings[i]!]!.feeds || items[endings[i]!]!.writes.some(w => fileMayRun(w, items[endings[i]!]!)) || readBy(items[endings[i]! + 1])) return true;
          }
        } else {
          const end = items[block.end]!;
          if (end.feeds || end.writes.some(w => fileMayRun(w, end)) || readBy(items[block.end + 1])) return true;
          if (end.writes.some(w => !STDOUT_RE.test(w))) return false;
        }
        if (block.name !== undefined) return callMayRun(block.name, prints);
      }
      if (place.kind === 'text' || place.kind === 'output') return false;
      if (place.kind === 'group') {
        const outer = groupOf.get(place);
        if (outer) layoutOf(outer.place);
        const body = bodies.get(place);
        return (!outer && body === undefined) || (outer !== undefined && isNew(place, prints) && goesOn(outer.place, outer.at, prints))
          || (body !== undefined && callMayRun(body, prints));
      }
      const host = itemOf.get(place.host ?? [])?.item;
      return place.kind === 'document' ? readerTakes(place.host ?? []) : takes(host, 'argument', prints);
    };

    /** Whether what the function `name` prints may run, from each statement that names it. */
    const callMayRun = (name: string, prints: Prints): boolean => {
      if (!isNew(`${name}()`, prints)) return false;
      return (naming.get(name) ?? []).some(({ who, part }) => {
        if (!by.spend(1)) return true;
        if ('reader' in who || part !== name || who.defines) return false;
        if (!by.spend(who.words.length)) return true;
        const argv = argvOf(who);
        const base = baseName(argv[0] ?? '');
        if (argv[0] !== name) {
          const hands = namedIn(argv).get(name);
          if (hands === undefined || (DATA_COMMANDS.has(base) && !redefined.has(base))) return false;
          if (hands) return true;
        }
        if (who.feeds || who.writes.some(w => fileMayRun(w, who))) return true;
        const where = itemOf.get(who.words);
        return !where || goesOn(where.place, where.at, prints);
      });
    };

    const readerTakes = (reader: readonly string[]): boolean => takes(itemOf.get(reader)?.item, 'input');

    const valueMayRun = (name: string): boolean => {
      if (!isNew(`$${name}`)) return false;
      return (naming.get(`$${name}`) ?? []).some(({ who }) => ('reader' in who ? readerTakes(who.reader) : takes(who, 'argument')));
    };

    /** The function whose body `item` stands in. */
    const functionOf = (item: ShellItem): string | undefined => {
      let where: { place: ShellPlace; at: number } | undefined = itemOf.get(item.words);
      while (where && by.spend(1)) {
        for (let block = layoutOf(where.place).inside[where.at]; block; block = block.outer) if (block.name !== undefined) return block.name;
        const { place }: { place: ShellPlace } = where;
        where = place.kind === 'group' ? groupOf.get(place) : itemOf.get(place.host ?? []);
        if (where) layoutOf(where.place);
        if (bodies.has(place)) return bodies.get(place);
      }
      return undefined;
    };

    /** Whether the file that `item` writes as `word` may run. */
    const fileMayRun = (word: string, item: ShellItem): boolean => {
      if (/^\/dev\/(?:null|tty|stderr|stdout)$/.test(word)) return false;
      if (!by.spend(1 + (word.length >> 2))) return true;
      const file = fileOf(word, item);
      if (!by.spend(pathSteps(file))) return true;
      const name = file.parts.at(-1);
      if (name === undefined) return false;
      if (runsAnyFile) return true;
      if (!isNew(keyOf(file))) return false;
      if (POSITIONAL_RE.test(name)) {
        if ((calls.get(functionOf(item) ?? '') ?? []).some(who => !by.spend(1) || argvOf(who).slice(1).some(w => fileMayRun(w, who)))) return true;
      }
      if (/^\$\w+$/.test(name) && (values.get(name.slice(1)) ?? []).some(v => fileMayRun(v.value, v.item))) return true;
      // As part of a folder, or by a name that is not known here, it can be anywhere.
      const anywhere = moved.has('.') || moved.has('..') || file.parts.slice(0, -1).some(part => moved.has(part))
        || movedOpen.some(m => !by.spend(1 + (m.length >> 2)) || fits(m, name));
      const byPattern = patterns.some(({ who, part }) => {
        const stands = (w: string, folder: FilePath): boolean => fits(nameOf(w), name)
          && (baseName(argvOf(who)[0] ?? '') === 'find' || mayBeSame(file, { ...folder, parts: [...folder.parts.slice(0, -1), name] }));
        return !by.spend(4 + (part.length >> 2)) || (stands(part, fileOf(part, who)) && runsFile(who, file, w => stands(w, fileOf(w, who))));
      });
      if (byPattern) return true;
      const known = anywhere ? naming.get(name) ?? [] : namingOf(name, file);
      return !known || known.some(({ who, part }) => {
        if ('reader' in who) return readerTakes(who.reader);
        if (!by.spend(1 + (part.length >> 2))) return true;
        const byName = anywhere || goesByName(who, name);
        return runsFile(who, file, w => (byName ? !by.spend(1 + (w.length >> 2)) || nameOf(w) === name : mayBeSame(file, fileOf(w, who))));
      });
    };

    /** Whether `item`, which names `file`, runs it or hands it to a shell. */
    const runsFile = (item: ShellItem, file: FilePath, isIt: (word: string) => boolean): boolean => {
      if (!by.spend(1 + item.words.length)) return true;
      const argv = argvOf(item);
      if (argv[0] !== undefined) return hasFile(item, argv, file, isIt);
      if (assignedBy(item.words).some(valueMayRun)) return true;
      const where = itemOf.get(item.words);                   // no command: its input is what it prints
      return item.stdin !== undefined && where !== undefined && isNew(item) && goesOn(where.place, where.at, 'text');
    };

    /** The same for the command `argv` in `item`. */
    const hasFile = (item: ShellItem, argv: readonly string[], file: FilePath, isIt: (word: string) => boolean): boolean => {
      const command = argv[0];
      if (command === undefined) return true;
      const base = baseName(command);
      if (isIt(command) || isOpen(command)) return command !== '[' && command !== '[[';
      if (isSource(command)) return argv[1] === undefined || STDIN_RE.test(argv[1]) || isIt(argv[1]);
      if (by.interpreter(base) === 'shell') {
        const program = programOf(argv);
        return !program.checks && (program.inline || program.file === undefined || isIt(program.file));
      }
      if (LAUNCHERS.has(base) && !redefined.has(base)) {
        const { shell, from } = launchedBy(argv, base);
        const isInput = item.stdin !== undefined && isIt(item.stdin);
        if (shell && isInput) return true;
        if (base === 'xargs' && (isInput || (from !== undefined && isIt(from)))) return takes(item, 'input');
        const listed = (w: string): boolean => isIt(w) || w.includes(LISTED);
        return distinctBy(argv, base).some(c => !by.spend(1 + c.length) || inner(() => hasFile(item, commandOf(c), file, listed))) || (base === 'find' && handsOn(item, argv, base, 'name'));
      }
      if (base === 'parallel' && DATA_COMMANDS.has(argv[1] ?? '') && lastShellWord(argv) < 0) return handsOn(item, argv, base, 'text', file);
      if (RUNS_NAMED.has(base) || redefined.has(base)) return true;
      if (!isDataCommand(argv, base) && by.interpreter(base) === null && lastShellWord(argv) >= 1) return true;
      if (base === 'ssh') {
        const { commands, open } = remoteOf(argv);
        if (commands.get(file.parts.at(-1) ?? '')?.some(isIt) || open.some(isIt)) return true;
      }
      if (HOST_TOOLS.has(base) && base !== 'ssh') {
        const received = commandOf(receivedBy(argv, base).command ?? []);
        if (received[0] !== undefined && inner(() => hasFile(item, received, file, isIt))) return true;
      }
      // A file that is only named to another program is not run by a shell.
      return handsOn(item, argv, base, printsNames(argv, base) ? 'name' : 'text', file);
    };

    return { mayRun: readerTakes(reader), byLine };
  };

  /** One answer for all the documents of a statement. */
  const answers = new Map<readonly string[], Omit<ReadDocument, 'document'>>();
  const answerFor = (reader: readonly string[]): Omit<ReadDocument, 'document'> => {
    let answer = answers.get(reader);
    if (answer) return answer;
    const item = itemOf.get(reader)?.item;
    const argv = item ? argvOf(item) : [];
    const files = [...(item?.writes ?? []), ...(COPIES.has(baseName(argv[0] ?? '')) ? argv.slice(1).filter(w => !w.startsWith('-')) : [])];
    answers.set(reader, answer = {
      ...follow(reader), files: item ? files.map(w => fileOf(w.replace(/^of=/, ''), item)) : [],
      otherLanguage: argv.some(w => by.interpreter(baseName(w)) === 'other'),
    });
    return answer;
  };

  return {
    programs,
    scripts,
    filesNamed,
    documents: trail.documents.map(document => ({ document, ...answerFor(document.reader) })),
  };
}

/** Whether a name that holds `*`, `?`, `[` or a variable can stand for `name`. */
function fits(open: string, name: string): boolean {
  const first = open.search(/[$*?[\0]/);
  if (first < 0) return open === name;
  const last = open.lastIndexOf('*');
  return name.startsWith(open.slice(0, first)) && (last < 0 || /[$?[\]\0]/.test(open.slice(last)) || name.endsWith(open.slice(last + 1)));
}

/** The script `path`, as a text names it whose folder is not known here. */
export function scriptFile(path: string): FilePath {
  return filePath(path, { root: '?', up: 0, parts: [] }, part => /[$*?[\0]/.test(part));
}
