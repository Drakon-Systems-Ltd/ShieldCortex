/**
 * Where a call sends data: outside, or to this machine and its private network.
 *
 * Decided for each destination from its parsed host (`destination-host.ts`),
 * never from other text of the call. What counts as a send is the caller's
 * rule; this module only answers "to where?".
 *
 * It is read BESIDE the guard's own test and can only add to it. The statements
 * are followed in order, with the values the call itself gives to variables,
 * functions, arguments and sourced files; nothing outside the call is looked up.
 * All work is on the caller's step budget, and reading stops when it is spent.
 */
import { LONG_WITH_VALUE, SHORT_WITH_VALUE } from './command-model/effects.js';
import { UNKNOWN_PART as UNKNOWN, placeOfUrl, type Place } from './destination-host.js';

/** Between the words of an array, and before a value that is appended (`X+=`). */
export const ARRAY_PART = '\x01';
export const APPEND_PART = '\x02';

/** One statement as the shell runs it. */
export interface SendStatement {
  words: readonly string[];
  /** It follows `&&` or `||`, or it reads a pipe. */
  chained?: 'and' | 'pipe';
  /** It stands in a subshell or a substitution. */
  nested?: true;
  /** `name()`: the block after it is the body of a function. */
  defines?: true;
  /** The program that is given this text as a here-document. */
  reader?: string;
  /** The file its output is written to. */
  writes?: string;
  /** A redirection takes its standard output away from a pipe behind it. */
  elsewhere?: true;
  /** The here-string it reads. */
  fed?: string;
}

export interface SendSurface {
  /** The command itself. */
  command: string;
  /** The shell scripts it runs. */
  scripts: ReadonlyArray<{ path: string; text: string }>;
  /** The programs in other languages that it runs; without a path, the text is in the command. */
  code: ReadonlyArray<{ path?: string; text: string }>;
  /** The environment the call itself gives its command. */
  given?: Readonly<Record<string, unknown>>;
  statements: (text: string) => SendStatement[];
  /** Index of the command word, wrappers and assignments aside. */
  commandAt: (words: readonly string[]) => number;
  /** The guard's credential test, for the text of one statement. */
  holdsSecret: (text: string) => boolean;
  /** Counts work. False once the budget is spent, and the call asks. */
  spend: (steps: number) => boolean;
}

export interface SendAnswer {
  /** Data goes to an address that is outside. */
  outside: boolean;
  /** A request to an outside address carries a credential itself. */
  secretOutside: boolean;
  /** Data goes to an address that cannot be read, and the call names an outside one. */
  unread: boolean;
  /** The same for a credential. */
  secretUnread: boolean;
}

const MAX_DEPTH = 8;
/** Values kept for one name, and readings of one word. */
const MAX_VALUES = 8;
const MAX_VALUE_LENGTH = 4_096;

/** The http(s) address with a public-looking name that the guard's own test takes for an outside one. */
const OUTSIDE_URL_RE = /^\s*https?:\/\/[a-z0-9.-]+\.[a-z]{2,}/i;
const CLIENT_RE = /^(?:curl|wget)(?:\.exe)?$/;
const CLIENT_TEXT_RE = /\b(?:curl|wget)\b/;
const SHELL_RE = /^(?:bash|sh|zsh|ksh|dash|ash)$/;
/** Commands that print or search their arguments, or keep them as a message. */
export const INERT_RE = /^(?:echo|printf|grep|egrep|fgrep|rg|ag|ack|git|gh|cat|which|type|man|test|\[|\[\[|:|true)$/;
/** Commands that hand an argument to a shell, wherever they stand in the statement. */
const RUNS_STRINGS_RE = /^(?:bash|sh|zsh|ksh|dash|ash|ssh|su|runuser|watch|xargs|parallel|find|flock|script|tmux|screen|docker|podman|nerdctl|kubectl|chroot|unshare|nsenter|strace|trap|foreach|pwsh)$/;
const RUNS_NEXT_RE = /^(?:-[a-z]*c|-C|-a|--command|-Command|--run|run|start|shell)$/;
/** Commands that run what they read from a pipe or a here-string. */
const RUNS_STDIN_RE = /^(?:bash|sh|zsh|ksh|dash|ash|ssh|docker|podman|nerdctl|kubectl|at|batch|crontab)$/;
/** Commands after which a file written in the same call may run. */
const RUNS_FILES_RE = /^(?:bash|sh|zsh|ksh|dash|ash|source|\.|chmod|crontab|at|batch|systemd-run|ssh|scp)$/;
const LEADING_WORD_RE = /^(?:if|while|until|then|else|elif|do|done|fi|esac|\{|\}|!)$/;
const DECLARES_RE = /^(?:export|declare|typeset|local|readonly)$/;
const ASSIGNMENT_RE = /^([A-Za-z_]\w*)=([\s\S]*)$/;
/** The innermost variable reference of a word. */
const REFERENCE_RE = /\$\{([!#]?)(\w+(?!\w)|[@*])([^{}$]*)\}|\$(\w+|[@*])/;
/** A word that is one reference: unquoted, or an array, it can be several words. */
const WHOLE_REFERENCE_RE = /^\$(?:\w+|[@*]|\{(?:\w+(?!\w)|[@*])[^{}]*\})$/;
/** More curl options that take a value, beside those of the shared table. */
const MORE_WITH_VALUE_RE = /^--(?:url-query|expand-[\w-]+|keepalive-cnt|vlan-priority|libcurl|proxy1\.0|haproxy-clientip|sigalgs)$/;

const baseName = (word: string): string => word.slice(word.lastIndexOf('/') + 1);

/** Where one destination leads, over everything it may read as. */
function placeOfDestination(readingsOfIt: readonly string[]): Place {
  const places = readingsOfIt.map(r => [r, placeOfUrl(r)] as const);
  if (places.some(([r, p]) => p === 'outside' && OUTSIDE_URL_RE.test(r))) return 'outside';
  // An address that cannot be read is unknown.
  return places.some(([, p]) => p === 'unknown') ? 'unknown' : 'local';
}

/** True when `text` names an http(s) address the guard's own test takes for an outside one, local ones aside. */
export function namesOutsideUrl(text: string): boolean {
  for (const m of text.matchAll(/https?:\/\/[a-z0-9.-]+\.[a-z]{2,}[^\s"'<>`]{0,256}/gi)) {
    if (placeOfUrl(m[0]) !== 'local') return true;
  }
  return false;
}

interface Request {
  /** Each destination, as everything it may read as. */
  destinations: string[][];
  data: boolean;
}

/** The requests of one curl or wget argv, given as the readings of each word. */
function requestsOf(client: 'curl' | 'wget', args: ReadonlyArray<readonly string[]>): Request[] {
  const out: Request[] = [{ destinations: [], data: false }];
  const curl = client === 'curl';
  let positional = false;
  for (let i = 0; i < args.length; i++) {
    const now = out.at(-1)!;
    const word = args[i]![0]!;
    if (positional || !word.startsWith('-') || word === '-') { now.destinations.push([...args[i]!]); continue; }
    if (word === '--') { positional = true; continue; }
    if (curl && (word === '--next' || word === '-:')) { out.push({ destinations: [], data: false }); continue; }
    let name = word;
    let value: string | undefined;
    if (word.startsWith('--')) {
      const eq = word.indexOf('=');
      if (eq > 0) { name = word.slice(0, eq); value = word.slice(eq + 1); }
    } else {
      // A cluster: the first letter that takes a value takes the rest of it.
      let k = 1;
      while (k < word.length && !SHORT_WITH_VALUE[client].includes(word[k]!)) k++;
      if (k >= word.length) continue;
      name = `-${word[k]}`;
      if (k + 1 < word.length) value = word.slice(k + 1);
    }
    const url = curl && name === '--url';
    if (value === undefined && (name.length === 2 || url || LONG_WITH_VALUE[client].has(name) || MORE_WITH_VALUE_RE.test(name))) {
      const next = args[++i];
      if (url && next) { now.destinations.push([...next]); continue; }
      value = next?.[0] ?? '';
    }
    const writes = /^(?:POST|PUT|PATCH|DELETE)$/i.test(value ?? '');
    if (url) now.destinations.push([value ?? '']);
    else if (curl) {
      if (/^(?:-[dFT]|--data(?:-\w+)?|--json|--form(?:-string)?|--upload-file)$/.test(name)) now.data = true;
      if (/^(?:-X|--request)$/.test(name) && writes) now.data = true;
      if (/^(?:-x|--proxy|--preproxy)$/.test(name) && value) now.destinations.push([value]);
    } else if (/^--(?:post|body)-(?:data|file)$/.test(name) || (name === '--method' && writes)) now.data = true;
  }
  return out;
}

/** The values names may hold, and the arguments, functions and aliases in force. */
interface Env {
  values: Map<string, readonly string[]>;
  /** The names a program started here finds in its environment. */
  exported: Set<string>;
  /** Names of the shell that started this one, which it did not pass on. */
  foreign: Set<string>;
  /** The arguments, each as everything it may read as. Undefined: not known. */
  args?: ReadonlyArray<readonly string[]>;
  functions: Map<string, SendStatement[]>;
  aliases: Map<string, string>;
}

/** No more than `MAX_VALUES`; an outside address, or one not read, is never the one left out. */
function bounded(values: readonly string[]): string[] {
  const all = [...new Set(values.map(v => (v.length > MAX_VALUE_LENGTH ? v.slice(0, MAX_VALUE_LENGTH) : v)))];
  if (all.length <= MAX_VALUES) return all;
  const kept = all.slice(0, MAX_VALUES - 2);
  const rest = all.slice(MAX_VALUES - 2);
  const outside = rest.find(v => placeOfDestination([v]) === 'outside');
  const unread = rest.find(v => v.includes(UNKNOWN));
  return [...kept, ...[outside, unread].filter((v): v is string => v !== undefined)];
}

const INTERPRETER_RE = /^(?:python[\d.]*|node|nodejs|ruby|perl|php|tsx|ts-node|deno|bun)$/;
/** An option of an interpreter whose value is a module, not the program. */
const LOADS_RE = /^(?:-r|--require|--import|--loader|--experimental-loader|--env-file|--env-file-if-exists|-W|-X)$/;
/** Stands for every name set after `set -a`. */
const ALL_EXPORTED = '';

/** A statement that starts a program, and what the program finds in its environment. */
interface Start {
  words: readonly string[];
  /** The file it runs, as far as that is clear. */
  file?: string;
  /** The program is in the words or on the input, not in a file. */
  inline: boolean;
  environment: Map<string, readonly string[]>;
}

/** How surely `word` is the file at `path`: 3 the same path, 2 the end of it, 1 the same file name, 0 not. */
function namesFile(word: string, path: string): 0 | 1 | 2 | 3 {
  if (word === path) return 3;
  const short = word.replace(/^(?:\.\/)+/, '');
  if (short === '' || baseName(short) !== baseName(path)) return 0;
  return path.endsWith(`/${short}`) ? 2 : 1;
}
/** A text without what quoting may change. */
const bare = (text: string): string => text.replace(/\W+/g, '');

class SendReader {
  readonly answer: SendAnswer = { outside: false, secretOutside: false, unread: false, secretUnread: false };
  private readonly read = new Set<string>();
  /** The scripts by path, and by file name; the first of each counts. */
  private readonly byName = new Map<string, { path: string; text: string }>();
  private readonly starts: Start[] = [];
  /** The file names of the programs. */
  private readonly codeNames: ReadonlySet<string>;
  /** The environment the call itself gives, as far as it is text. */
  private readonly given: ReadonlyMap<string, readonly string[]>;
  /** The statement being read stands in a subshell; and what only such statements gave or exported. */
  private inSubshell = false;
  private readonly inside = new Map<string, Set<string>>();
  private readonly exportedInside = new Set<string>();

  constructor(private readonly surface: SendSurface) {
    for (const key of [(p: string) => p, (p: string) => `*/${baseName(p)}`]) {
      for (const s of surface.scripts) if (!this.byName.has(key(s.path))) this.byName.set(key(s.path), s);
    }
    this.codeNames = new Set(surface.code.flatMap(c => (c.path ? [baseName(c.path)] : [])));
    this.given = new Map(Object.entries(surface.code.length > 0 ? surface.given ?? {} : {})
      .flatMap(([name, v]) => (typeof v === 'string' ? [[name, [v.slice(0, MAX_VALUE_LENGTH)]] as const] : [])));
  }

  private spend(steps: number): boolean {
    return this.surface.spend(steps);
  }

  /** The same names and values, for a shell of its own. */
  private childOf(env: Env, more: Partial<Env> = {}): Env {
    this.spend(env.values.size + env.exported.size + env.foreign.size + env.functions.size + env.aliases.size);
    return { values: new Map(env.values), exported: new Set(env.exported), foreign: new Set(env.foreign), args: env.args, functions: new Map(env.functions), aliases: new Map(env.aliases), ...more };
  }

  /** The same for a shell that is a program of its own: it is passed what is exported. */
  private separate(env: Env, more: Partial<Env> = {}): Env {
    const child = this.childOf(env, more);
    for (const name of child.values.keys()) if (!child.exported.has(name)) child.foreign.add(name);
    return child;
  }

  run(): SendAnswer {
    const env: Env = { values: new Map(), exported: new Set(this.given.keys()), foreign: new Set(), functions: new Map(), aliases: new Map() };
    this.text(this.surface.command, env, 0);
    // A script the reading above did not come to: its arguments are not known.
    for (const s of this.surface.scripts) if (!this.read.has(s.path)) this.text(s.text, this.childOf(env, { args: undefined }), 1);
    for (const c of this.surface.code) this.code(c.text, env, this.environmentOf(c, env));
    return this.answer;
  }

  private text(text: string, env: Env, depth: number): void {
    if (depth > MAX_DEPTH) { this.answer.unread = true; return; }
    if (this.spend(16)) this.statements(this.surface.statements(text), env, depth);
  }

  private script(name: string): { path: string; text: string } | undefined {
    return name === '' ? undefined : this.byName.get(name) ?? this.byName.get(`*/${baseName(name)}`);
  }

  // ── Values ────────────────────────────────────────────────────────────────

  private lookup(name: string, env: Env): readonly string[] {
    if (/^\d+$/.test(name)) return env.args?.[Number(name) - 1] ?? [];
    if (name === '@' || name === '*') return env.args && !this.spend(env.args.length) ? [UNKNOWN] : env.args && env.args.length > 0 ? [env.args.map(a => a[0]!).join(ARRAY_PART)] : [];
    return env.values.get(name) ?? [];
  }

  /** What a word may read as, with every reference this call gives a value for filled in. */
  private readings(word: string, env: Env): string[] {
    let out = [word.slice(0, MAX_VALUE_LENGTH)];
    if (!word.includes('$')) return this.spend(8) ? out : [UNKNOWN];
    if (!this.spend(out[0]!.length)) return [UNKNOWN];
    for (let round = 0; round < MAX_VALUES && out.some(w => REFERENCE_RE.test(w)); round++) {
      out = bounded(out.flatMap(w => {
        const m = REFERENCE_RE.exec(w);
        if (!m) return [w];
        const operator = m[3] ?? '';
        let known = m[1] ? [UNKNOWN] : this.lookup(m[2] ?? m[4]!, env);
        // One element of an array can be any of them.
        if (/^\[[^@*]/.test(operator)) known = known.flatMap(v => v.split(ARRAY_PART).filter(Boolean));
        const cut = /^##?\*([^*?[\\])$/.exec(operator)?.[1];
        if (cut) known = known.map(v => v.slice(v.indexOf(cut) + 1));
        else if (/^(?:[#/^,]|:\d)/.test(operator)) known = [UNKNOWN];     // changed by a pattern
        const fallback = /^:?[-=]([\s\S]+)$/.exec(operator)?.[1];
        const all = fallback === undefined ? known : [...known.filter(v => v !== ''), fallback];
        return (all.length > 0 ? all : [UNKNOWN])
          .map(v => (w.slice(0, m.index) + v + w.slice(m.index + m[0].length)).slice(0, MAX_VALUE_LENGTH));
      }));
      if (!this.spend(out.reduce((n, w) => n + w.length, 16))) return [UNKNOWN];
    }
    return out.map(w => (REFERENCE_RE.test(w) ? w.replace(/\$[\s\S]*/, UNKNOWN) : w));
  }

  /** The words a list of words becomes: an array, `$@` or an unquoted value can be several. */
  private expand(words: readonly string[], env: Env): string[][] {
    const out: string[][] = [];
    for (const w of words) {
      if (/^\$(?:[@*]|\{[@*]\})$/.test(w) && env.args) {
        if (!this.spend(8 * env.args.length)) break;
        for (const a of env.args) out.push([...a]);
        continue;
      }
      const read = this.readings(w, env);
      if (WHOLE_REFERENCE_RE.test(w) && read.some(r => /[\s\x01]/.test(r))) {
        for (const r of read) for (const part of r.split(/[\s\x01]+/)) if (part) out.push([part]);
      } else out.push(read);
      if (!this.spend(out.length > 0 ? 8 : 1)) break;
    }
    return out;
  }

  /** The assignments a statement makes from word `from` on, and the index after them. */
  private assignments(words: readonly string[], from: number, env: Env): { made: Array<[string, string[]]>; next: number } {
    const made: Array<[string, string[]]> = [];
    let i = from;
    for (; i < words.length; i++) {
      const m = ASSIGNMENT_RE.exec(words[i]!);
      if (!m) break;
      const append = m[2]!.startsWith(APPEND_PART);
      const value = append ? m[2]!.slice(1) : m[2]!;
      let read: string[];
      if (value.startsWith(ARRAY_PART)) {
        read = [ARRAY_PART + this.expand(value.split(ARRAY_PART).filter(Boolean), env).map(r => r[0]!).join(ARRAY_PART)];
      } else read = this.readings(value, env);
      if (append) read = (env.values.get(m[1]!) ?? ['']).flatMap(old => read.map(r => old + r));
      made.push([m[1]!, bounded(read)]);
    }
    return { made, next: i };
  }

  // ── Statements ────────────────────────────────────────────────────────────

  private statements(list: readonly SendStatement[], env: Env, depth: number): void {
    if (depth > MAX_DEPTH) { this.answer.unread = true; return; }
    const { commandAt } = this.surface;
    const commandOf = (s: SendStatement): string => s.words[commandAt(s.words)] ?? '';
    const runsFiles = list.some(s => s.reader === undefined
      && (RUNS_FILES_RE.test(baseName(commandOf(s))) || (commandOf(s).includes('/') && !/\s/.test(commandOf(s)))));
    const blocks: Array<{ kind: string; before: Env['values']; branches: Array<Env['values']>; complete: boolean }> = [];
    const uncalled = new Set<string>();
    /** Values from before a `&&`, `||` or `|`, which may not have run. */
    const unsure = new Map<string, readonly string[]>();
    const join = (name: string, more: readonly string[]): void => {
      env.values.set(name, bounded([...env.values.get(name) ?? [], ...more]));
    };
    /** Where each word is used last. Made when a file is written that may run. */
    let lastUse: Map<string, number> | undefined;
    const usedAfter = (file: string, at: number): boolean => {
      if (!lastUse) {
        lastUse = new Map();
        for (const [k, o] of list.entries()) for (const w of o.words) {
          if (!this.spend(w.length)) return true;
          lastUse.set(w, k);
          for (const part of w.split(/[\s;&|]+/)) lastUse.set(part, k);
        }
      }
      return (lastUse.get(file) ?? -1) > at;
    };
    const joinAll = (other: Env['values']): void => {
      for (const [name, values] of other) if (env.values.get(name) !== values) join(name, values);
    };
    for (let i = 0; i < list.length; i++) {
      const s = list[i]!;
      if (!this.spend(s.words.reduce((n, w) => n + 2 + (w.length >> 3), 16))) return;
      const defined = s.defines ? s.words[0] : s.words[0] === 'function' ? s.words[1] : undefined;
      if (defined !== undefined) {
        const body = functionBody(list, s.defines ? i + 1 : i);
        if (body && !this.spend(body.statements.length * 2)) return;
        if (body) { env.functions.set(defined, body.statements); uncalled.add(defined); i = body.end; continue; }
      }
      if (!s.chained && unsure.size > 0) { for (const [name, values] of unsure) join(name, values); unsure.clear(); }
      let from = 0;
      for (; from < s.words.length; from++) {
        const w = s.words[from]!;
        if (/^(?:if|while|until|for|case|select)$/.test(w)) {
          if (!this.spend(env.values.size)) return;
          blocks.push({ kind: w, before: new Map(env.values), branches: [], complete: false });
        } else if ((w === 'else' || w === 'elif') && blocks.length > 0) {
          const block = blocks.at(-1)!;
          block.branches.push(env.values);
          if (w === 'else') block.complete = true;
          env.values = new Map(block.before);
        } else if (/^(?:fi|done|esac)$/.test(w) && blocks.length > 0) {
          const block = blocks.pop()!;
          if (!this.spend(env.values.size * (block.branches.length + 1))) return;
          for (const b of block.branches) joinAll(b);
          if (!block.complete) joinAll(block.before);
        }
        if (!LEADING_WORD_RE.test(w)) break;
      }
      const inert = s.reader !== undefined && !runsFiles && !RUNS_STDIN_RE.test(s.reader) && !RUNS_STRINGS_RE.test(s.reader);
      if (inert) continue;
      const set = (name: string, values: readonly string[]): void => {
        env.foreign.delete(name);
        if (env.exported.has(ALL_EXPORTED) && (this.inSubshell || !this.exportedInside.has(ALL_EXPORTED))) this.exports(name, env);
        if (!this.inSubshell) this.inside.delete(name);
        else {
          const only = this.inside.get(name) ?? new Set<string>();
          for (const v of values) if (!env.values.get(name)?.includes(v)) only.add(v);
          this.inside.set(name, only);
        }
        if (s.chained && !unsure.has(name) && env.values.has(name)) unsure.set(name, env.values.get(name)!);
        if (s.nested || blocks.some(b => b.kind === 'case')) join(name, values);
        else env.values.set(name, values);
      };
      const next = list[i + 1];
      const pipedTo = next?.chained === 'pipe' ? baseName(commandOf(next)) : '';
      const shown = RUNS_STDIN_RE.test(pipedTo) || (s.writes !== undefined && s.writes !== '/dev/null' && runsFiles && usedAfter(s.writes, i));
      const outer = this.inSubshell;
      this.inSubshell = outer || s.nested === true;
      const called = this.statement(s.words.slice(from), env, set, shown, s.fed, depth);
      this.inSubshell = outer;
      if (called !== undefined) uncalled.delete(called);
    }
    // A function nothing here calls: its arguments are not known.
    for (const name of uncalled) {
      if (!this.spend(env.values.size)) return;
      this.statements(env.functions.get(name)!, this.childOf(env, { args: undefined, functions: new Map() }), depth + 1);
    }
  }

  /** The first reading of each word, as one text. Empty once the budget is spent. */
  private joined(words: readonly string[][], between: string): string {
    return this.spend(words.reduce((n, w) => n + (w[0]!.length >> 2), 0)) ? words.map(w => w[0]!).join(between) : '';
  }

  /** One statement. Returns the name of the function it calls, if any. */
  private statement(
    words: readonly string[], env: Env, set: (name: string, values: readonly string[]) => void,
    shown: boolean, fed: string | undefined, depth: number,
  ): string | undefined {
    const { commandAt } = this.surface;
    if (words.length === 0) return undefined;
    if ((words[0] === 'for' || words[0] === 'select') && words[2] === 'in') {
      set(words[1]!, bounded(this.expand(words.slice(3), env).flat()));
      return undefined;
    }
    for (const w of words) {                                // `: "${X:=value}"` gives X its value
      const m = w.includes('=') ? /\$\{(\w+):?=([^{}]*)\}/.exec(w) : null;
      if (m && !env.values.has(m[1]!)) set(m[1]!, this.readings(m[2]!, env));
    }
    if (DECLARES_RE.test(words[0]!)) {
      if (words[0] === 'export' || words.some(w => /^-\w*x/.test(w))) {
        for (const w of words.slice(1)) {
          const name = /^\w+/.exec(w)?.[0];
          if (name && words[1] === '-n') env.exported.delete(name);
          else if (name) this.exports(name, env);
        }
      }
      for (let i = 1; i < words.length; i++) {
        const { made, next } = this.assignments(words, i, env);
        for (const [name, values] of made) set(name, values);
        i = Math.max(i, next);
      }
      return undefined;
    }
    const { made, next: first } = this.assignments(words, 0, env);
    if (first >= words.length) {
      for (const [name, values] of made) set(name, values);
      return undefined;
    }
    // `X=value command` holds for that command only.
    const at = Math.max(first, commandAt(words));
    const between = words.slice(first, at);                 // `env -u NAME X=value`
    const prefixed = at > first ? this.assignments(between.filter(w => ASSIGNMENT_RE.test(w)), 0, env).made : [];
    between.forEach((w, k) => { if ((w === '-u' || w === '--unset') && between[k + 1]) prefixed.push([between[k + 1]!, []]); });
    let passed = env;
    const withPrefix = (): Env => {
      if (passed !== env || at === 0) return passed;
      if (!this.spend(env.values.size + env.exported.size)) return env;
      const all = [...made, ...prefixed];
      const own = new Set(all.map(([name]) => name));
      if (all.length > 0) passed = { ...env, values: new Map([...env.values, ...all]), exported: new Set([...env.exported, ...own]), foreign: new Set([...env.foreign].filter(name => !own.has(name))) };
      return passed;
    };
    if (at >= words.length) return undefined;

    let argv = words.slice(at);
    const alias = env.aliases.get(argv[0]!);
    if (alias !== undefined && !this.spend(alias.length)) return undefined;
    if (alias !== undefined) argv = [...alias.split(/\s+/).filter(Boolean), ...argv.slice(1)];
    let expanded: string[][] | null = null;
    const all = (): string[][] => (expanded ??= this.expand(argv, env));
    if (argv[0]!.includes('$')) argv = all().map(r => r.find(v => CLIENT_RE.test(baseName(v))) ?? r[0]!);
    const command = argv[0] ?? '';
    const base = baseName(command);
    const inner = (text: string, into: Env): void => { if (CLIENT_TEXT_RE.test(text) || this.surface.code.length > 0 || text.includes('$') || text.includes('=')) this.text(text, into, depth + 1); };

    if (fed !== undefined && RUNS_STDIN_RE.test(base)) for (const r of this.readings(fed, env)) inner(r, this.separate(withPrefix()));
    if (this.builtin(base, argv, env, set, all)) return undefined;
    if (base === 'eval') { inner(this.joined(all().slice(1), ' '), env); return undefined; }
    if (command === 'source' || command === '.') {
      const file = this.script(all()[1]?.[0] ?? '');
      if (file && depth < MAX_DEPTH) { this.read.add(file.path); this.text(file.text, env, depth + 1); }
      return undefined;
    }
    const body = env.functions.get(command);
    if (body) {
      if (depth >= MAX_DEPTH) { this.answer.unread = true; return command; }
      const inside: Env = { ...withPrefix(), args: all().slice(1), functions: env.functions, aliases: env.aliases };
      this.statements(body, inside, depth + 1);
      if (passed === env) env.values = inside.values;       // what it assigns stays
      return command;
    }
    if (INERT_RE.test(base)) {
      if (shown && /^(?:echo|printf)$/.test(base)) inner(this.joined(all().slice(1), base === 'printf' ? '\n' : ' ').replace(/\\n/g, '\n'), this.childOf(env));
      return undefined;
    }
    const scriptAt = SHELL_RE.test(base) ? argv.findIndex((w, k) => k > 0 && !w.startsWith('-')) : command.includes('/') ? 0 : -1;
    const file = scriptAt >= 0 && !(SHELL_RE.test(base) && argv.slice(1, scriptAt).some(w => /^-[a-z]*c/.test(w))) ? this.script(all()[scriptAt]?.[0] ?? '') : undefined;
    if (file) {
      if (depth < MAX_DEPTH) { this.read.add(file.path); this.text(file.text, this.separate(withPrefix(), { args: all().slice(scriptAt + 1) }), depth + 1); }
      return undefined;
    }
    if (!SHELL_RE.test(base)) this.noteStart(argv.some(w => w.includes('$')) ? all().map(r => r[0]!) : argv, fed, withPrefix, new Set([...made, ...prefixed].map(([name]) => name)));
    // A string for a shell: after a program that runs one, or after `-c`.
    const mayStart = this.surface.code.length > 0 && !INTERPRETER_RE.test(base);
    let runner = false;
    for (let k = 0; k < argv.length; k++) {
      const w = argv[k]!;
      if (INERT_RE.test(w) && k > 0) break;                 // `find … -exec grep 'text'`
      if ((RUNS_NEXT_RE.test(argv[k - 1] ?? '') || (runner && !/^\w+=/.test(w))) && (/\s/.test(w) || w.includes('$'))) {
        for (const r of this.readings(w, env)) if (/\s/.test(r) && (CLIENT_TEXT_RE.test(r) || mayStart)) inner(r, this.separate(withPrefix()));
      }
      if (RUNS_STRINGS_RE.test(baseName(w))) runner = true;
    }
    // `node cli.js curl …`: arguments of a program of its own.
    if (/^(?:python[\d.]*|node|ruby|perl|php)$/.test(base)) return undefined;
    // A command only the shell knows may be a client: `$(command -v curl) -d …`.
    const inertAt = argv.findIndex(w => INERT_RE.test(w));
    const clientAt = command.includes(UNKNOWN) ? 0 : command.endsWith(':') ? -1
      : argv.findIndex((w, k) => CLIENT_RE.test(baseName(w)) && (inertAt < 0 || k <= inertAt));
    if (clientAt < 0) return undefined;
    const full = all();
    const start = full.findIndex(r => r.some(v => CLIENT_RE.test(baseName(v)) || v.includes(UNKNOWN)));
    this.requests(baseName(argv[clientAt]!).startsWith('wget') ? 'wget' : 'curl', full.slice(start + 1), argv.slice(clientAt + 1), env);
    return undefined;
  }

  /** Commands of the shell that change values. True when `argv` is one. */
  private builtin(base: string, argv: readonly string[], env: Env, set: (name: string, values: readonly string[]) => void, all: () => string[][]): boolean {
    switch (base) {
      case 'alias':
        for (const w of argv.slice(1)) { const m = /^([\w.-]+)=([\s\S]+)$/.exec(w); if (m) env.aliases.set(m[1]!, m[2]!); }
        return true;
      case 'shift':
        if (!this.spend(env.args?.length ?? 0)) return true;
        env.args = env.args?.slice(Number(all()[1]?.[0] ?? 1) || 1);
        return true;
      case 'read': case 'mapfile': case 'readarray':
        for (const w of argv.slice(1)) if (/^[A-Za-z_]\w*$/.test(w)) set(w, [UNKNOWN]);
        return true;
      case 'getopts':
        set('OPTARG', [UNKNOWN]);
        return true;
      case 'set':
        if (argv.some((w, k) => /^-\w*a/.test(w) || (w === 'allexport' && argv[k - 1] === '-o'))) this.exports(ALL_EXPORTED, env);
        if (argv.some((w, k) => /^\+\w*a/.test(w) || (w === 'allexport' && argv[k - 1] === '+o'))) env.exported.delete(ALL_EXPORTED);
        return false;
      case 'unset':
        for (const w of argv.slice(1)) { set(w, []); if (!this.inSubshell) env.exported.delete(w); }
        return true;
      case 'printf':
        if (argv[1] !== '-v' || !argv[2]) return false;
        set(argv[2], [UNKNOWN]);
        return true;
      default: return false;
    }
  }

  /** The requests of one client call, with its words as read (`args`) and as written. */
  private requests(client: 'curl' | 'wget', args: readonly string[][], written: readonly string[], env: Env): void {
    const text = args.map(a => a.join(' ')).join(' ');
    if (!this.spend(text.length)) return;
    const names = new Set(written.flatMap(w => [...w.matchAll(/\$\{?(\w+)/g)].map(m => m[1]!)));
    const secret = this.surface.holdsSecret(text)
      || [...names].some(n => this.lookup(n, env).some(v => this.spend(v.length) && this.surface.holdsSecret(`${n}=${v}`)));
    for (const r of requestsOf(client, args)) {
      if (!r.data && !secret) continue;
      // A word that is all unknown may be an option; it is an address when no other word is.
      const named = r.destinations.filter(d => !d.every(v => v === UNKNOWN));
      const places = (named.length > 0 ? named : r.destinations).map(placeOfDestination);
      this.record(places.includes('outside') ? 'outside' : places.length === 0 || places.includes('unknown') ? 'unknown' : 'local', r.data, secret);
    }
  }

  private record(place: Place, data: boolean, secret: boolean): void {
    if (place === 'outside') {
      if (data) this.answer.outside = true;
      if (secret) this.answer.secretOutside = true;
    } else if (place === 'unknown') {
      if (data) this.answer.unread = true;
      if (secret) this.answer.secretUnread = true;
    }
  }

  // ── Programs in other languages ───────────────────────────────────────────

  /** A name goes into the environment of what is started from here on. */
  private exports(name: string, env: Env): void {
    if (!this.inSubshell) this.exportedInside.delete(name);
    else if (!env.exported.has(name)) this.exportedInside.add(name);
    env.exported.add(name);
  }

  /** Notes a statement that may start one of the programs, with the environment it gives. */
  private noteStart(argv: readonly string[], fed: string | undefined, envOf: () => Env, own: ReadonlySet<string>): void {
    if (this.surface.code.length === 0 || !this.spend(4 * argv.length)) return;
    const at = argv.findIndex(w => INTERPRETER_RE.test(baseName(w)));   // also `uv run python …`
    const rest = argv.slice(at + 1);
    if (at < 0 && !argv.some(w => this.codeNames.has(baseName(w)))) return;
    const isProgram = (w: string): boolean => this.codeNames.has(baseName(w));
    const fileAt = rest.findIndex((w, k) => !w.startsWith('-') && !LOADS_RE.test(rest[k - 1] ?? '') && (/\.\w+$/.test(w) || isProgram(w)));
    // What stands after the file is for the program itself.
    const byOption = at >= 0 && rest.slice(0, fileAt < 0 ? rest.length : fileAt).some(w => /^(?:-|-[a-z]*[ecp]|--eval|--print)$/.test(w));
    // Without an interpreter only the command itself is run; other words are its input.
    const file = at >= 0 ? rest[fileAt] : isProgram(argv[0]!) ? argv[0] : undefined;
    this.starts.push({
      words: fed === undefined ? argv : [...argv, fed],
      ...(byOption || file === undefined ? {} : { file }),
      inline: byOption || (at >= 0 && rest.every(w => w.startsWith('-'))),
      environment: this.environment(envOf(), own),
    });
  }

  /** What a program started from `env` finds in its environment; `own` are the names set for it alone. */
  private environment(env: Env, own: ReadonlySet<string> = new Set()): Map<string, readonly string[]> {
    const found = new Map<string, readonly string[]>();
    if (!this.spend(8 + 2 * env.exported.size)) return found;
    for (const name of env.exported) {
      if (env.foreign.has(name) || (!own.has(name) && !this.inSubshell && this.exportedInside.has(name))) continue;
      const only = this.inSubshell || own.has(name) ? undefined : this.inside.get(name);
      const values = env.values.get(name) ?? this.given.get(name) ?? [];
      found.set(name, only ? values.filter(v => !only.has(v)) : values);
    }
    return found;
  }

  /** The statements that may start a program, and whether that is sure. */
  private startsOf(program: { path?: string; text: string }): { starts: Start[]; sure: boolean } {
    const { path } = program;
    if (!this.spend(4 * this.starts.length)) return { starts: this.starts, sure: false };
    if (path) {
      const { code } = this.surface;
      // The end of a path is as good as all of it when no other program has it.
      const sureness = (s: Start): number => {
        const n = s.file === undefined || !this.spend(4) ? 0 : namesFile(s.file, path);
        return n === 2 && this.spend(code.length) && code.every(c => !c.path || c.path === path || namesFile(s.file!, c.path) < 2) ? 3 : n;
      };
      const by = this.starts.map(s => [s, sureness(s)] as const);
      const best = by.reduce((n, [, m]) => Math.max(n, m), 0);
      if (best > 0) return { starts: by.filter(([, n]) => n === best).map(([s]) => s), sure: best === 3 };
      const named = this.starts.filter(s => this.spend(s.words.length) && s.words.some(w => namesFile(w, path) > 0));
      return { starts: named.length > 0 ? named : this.starts.filter(s => s.inline), sure: false };
    }
    const text = this.spend(program.text.length) ? bare(program.text) : '';
    const holding = this.starts.filter(s => s.inline && this.spend(s.words.reduce((n, w) => n + w.length, 0)) && s.words.some(w => w.length >= text.length && bare(w).includes(text)));
    if (text !== '' && holding.length > 0) return { starts: holding, sure: true };
    // The text is on the input, or in a file the call writes first.
    const starts = this.starts.filter(s => s.inline || (s.file !== undefined && !this.codeNames.has(baseName(s.file))));
    return { starts, sure: starts.length === 1 };
  }

  /**
   * What a program may find under a name in its environment, from the statements
   * that may start it. When that is not sure, an outside value counts as unknown.
   */
  private environmentOf(program: { path?: string; text: string }, last: Env): (name: string) => readonly string[] {
    const { starts, sure } = this.startsOf(program);
    const found = starts.length > 0 ? starts.map(s => s.environment) : [this.environment(last)];
    return name => {
      if (!this.spend(8 + found.length)) return [UNKNOWN];
      const values = bounded(found.flatMap(e => e.get(name) ?? []));
      return sure ? values : values.map(v => (placeOfDestination([v]) === 'outside' ? UNKNOWN : v));
    };
  }

  /** What the value at `from` may be: its literal, or for a name of the environment its default and what the call sets. */
  private assigned(text: string, from: number, environment: (name: string) => readonly string[]): { values: string[]; end: number } {
    const set: string[] = [];
    let at = from;
    let inCall = false;
    for (let n = 0; n < MAX_VALUES && !inCall; n++) {
      ENV_DEFAULT_RE.lastIndex = at;
      const m = ENV_DEFAULT_RE.exec(text);
      if (!m) break;
      at += m[0].length;
      inCall = m[4] !== undefined;
      set.push(...environment(m[1] ?? m[2] ?? m[3] ?? m[4]!));
    }
    const { words, end } = literalArguments(text, at, true);
    // A default inside a call is the whole value only when nothing follows the call.
    const whole = !inCall || (text[end - 1] === ')' && AFTER_ENV_CALL_RE.test(text.slice(end, end + 64)));
    return { values: bounded([(whole ? words[0] : undefined) ?? UNKNOWN, ...set]), end };
  }

  /**
   * The calls of a program in another language that run a command or carry a
   * credential. An argument is a string, a name assigned once to one (or to the
   * environment with one as its default), or these joined by `+`; anything else
   * counts as an unknown value.
   */
  private code(text: string, outer: Env, environment: (name: string) => readonly string[]): void {
    if (!this.spend(text.length)) return;
    const values = new Map<string, string[]>();
    for (const m of text.matchAll(CODE_ASSIGNMENT_RE)) {
      const from = m.index + m[0].length;
      const read = values.has(m[1]!) ? { values: [UNKNOWN], end: from } : this.assigned(text, from, environment);
      if (!this.spend(32 + 2 * (read.end - from))) return;
      values.set(m[1]!, read.values);
    }
    const secrets = new Map<string, boolean>();
    const holdsSecret = (name: string): boolean => {
      const value = values.get(name)?.[0];
      if (value === undefined) return false;
      if (!secrets.has(name)) secrets.set(name, this.spend(value.length) && this.surface.holdsSecret(`${name}="${value}"`));
      return secrets.get(name)!;
    };
    const env = this.childOf(outer, { args: undefined, values });
    for (const m of text.matchAll(CODE_CALL_RE)) {
      const { words, url, end } = literalArguments(text, m.index + m[0].length);
      if (!this.spend(64 + 2 * (end - m.index))) return;
      if (m[1]) {                                            // it runs a command
        if (/\s/.test(words[0] ?? '')) this.text(words[0]!, this.childOf(env), 2);
        else this.statement(words, env, () => {}, false, undefined, 2);
        continue;
      }
      const args = text.slice(m.index + m[0].length, end);
      if (!this.surface.holdsSecret(args) && !(args.match(/\w+/g) ?? []).some(holdsSecret)) continue;
      const to = url ?? words.find(w => !/^(?:GET|POST|PUT|PATCH|DELETE)$/i.test(w));
      // A path alone goes to where the program itself is served from.
      if (/^\/(?!\/)/.test(to ?? '')) continue;
      this.record(placeOfDestination(this.readings(to ?? UNKNOWN, env)), false, true);
    }
  }
}

/** The statements of the block that starts at `from`, without its braces, and the index of its last one. */
export function functionBody(list: readonly SendStatement[], from: number): { statements: SendStatement[]; end: number } | null {
  const head = list[from]?.words.indexOf('{') ?? -1;
  if (head < 0 || head > 2) return null;
  const statements: SendStatement[] = [];
  let depth = 0;
  for (let i = from; i < list.length; i++) {
    const words = i === from ? list[i]!.words.slice(head) : list[i]!.words;
    let k = 0;
    for (; k < words.length && LEADING_WORD_RE.test(words[k]!); k++) {
      if (words[k] === '{') depth++;
      else if (words[k] === '}' && --depth === 0) return { statements, end: i };
    }
    statements.push({ ...list[i]!, words: i === from ? words.slice(1) : words });
  }
  return { statements, end: list.length - 1 };
}

// ── Reading program text ────────────────────────────────────────────────────

const CODE_ASSIGNMENT_RE = /\b([A-Za-z_]\w{0,63})(?:[ \t]*:[ \t]*\w+)?[ \t]*[-+*/%|&?.]*=(?![=>])[ \t]*/g;
/** A call that runs a command (its name is group 1), or that makes a request. */
const CODE_CALL_RE = /\b(?:(system|popen|exec(?:Sync|File|FileSync)?|spawn(?:Sync)?|run|call|check_call|check_output|getoutput)|fetch|[\w.]{1,64}\.(?:post|put|patch|request)|requests\.get)\s*\(/gi;
/** A name of the environment (groups 1 to 4) up to its default; group 4 when the default is an argument too. */
const ENV_DEFAULT_RE = /(?:process\.env(?:\.(\w{1,64})|\[["'](\w{1,64})["']\])\s{0,64}(?:\|\||\?\?)|(?:os\.)?(?:environ\.get|getenv)\(\s{0,64}["'](?:(\w{1,64})["'][ \t]*\)[ \t]*or\b|(\w{1,64})["'][ \t]*,))\s{0,64}/y;
const AFTER_ENV_CALL_RE = /^(?:\.r?strip\(["']\/["']\))?[ \t]*(?:[;\r\n#]|$)/;
/** A comment, a string with its prefix, a name, or any other character. */
const CODE_TOKEN_RE = /(?:#|\/\/)[^\n]*|\/\*[^]{0,200}?\*\/|[frbu]{0,2}("""|'''|["'`])((?:\\[^]|(?!\1)[^\\])*)\1|(?:(?:self|this)\.)?([A-Za-z_$][\w$]*)|[^]/iy;
/** After a name: it is part of a longer expression. */
const NAME_GOES_ON_RE = /[ \t]*[.([]/y;
const MAX_CALL = 8_192;

/**
 * The arguments that start at `from`, those of a list each on their own, up to
 * the bracket that closes the call; `url` is the one given by that name. With
 * `first`, only the one value there. A name becomes a `$` reference, and so
 * does one that stands in a string in braces.
 */
function literalArguments(text: string, from: number, first = false): { words: string[]; url?: string; end: number } {
  const part = text.slice(from, from + MAX_CALL);
  const words: string[] = [];
  let urlAt = -1;
  let word: string | null = null;
  let joined = true;                                       // the next part belongs to this word
  let literal = false;                                     // the word holds more than references
  let ended = false;                                       // the word ends in an unknown value
  let depth = 0;
  let i = 0;
  const add = (piece: string): void => {
    if (piece !== UNKNOWN && joined) {
      word = (word ?? '') + piece;
      literal ||= !/^(?:\$\{\w+\}|\0)*$/.test(piece);
      ended = false;
    } else if (!ended) {
      word = literal ? `${word!.endsWith(UNKNOWN) ? word!.slice(0, -1) : word!}${UNKNOWN}` : UNKNOWN;
      ended = true;
    }
    joined = false;
  };
  const endWord = (): void => { if (word !== null) words.push(word); word = null; joined = true; literal = false; ended = false; };
  while (i < part.length) {
    CODE_TOKEN_RE.lastIndex = i;
    const [token, quote, body, name] = CODE_TOKEN_RE.exec(part)!;
    i += token.length;
    NAME_GOES_ON_RE.lastIndex = i;
    const alone = name !== undefined && !NAME_GOES_ON_RE.test(part);
    if (token[0] === '#' || /^\/[/*]/.test(token)) continue;
    if (!quote && /["'`]/.test(token)) { add(UNKNOWN); i = part.length; }   // a string without an end
    else if (first && (/[\n;,)]/.test(token) && !quote)) break;
    else if (first && !quote && !alone && token !== '+' && /\S/.test(token)) { add(UNKNOWN); break; }
    else if (token === '(' && words.length === 0 && word === null && depth === 0) continue;   // a tuple, or brackets around a value
    else if (token === '(' || token === '{') { depth++; add(UNKNOWN); }
    else if (token === ')' || token === '}') { if (--depth < 0) { i--; break; } }
    else if (depth > 0) continue;
    else if (quote) {
      add(body!.replace(/\\(\r?\n|[^])/g, (_, c: string) => (c === 'n' ? '\n' : c.endsWith('\n') ? '' : c))
        .replace(/[$#]?\{(?:(?:self|this)\.)?([\w.[\]()]*)\}/g, (_, inner: string) => (/^\w+$/.test(inner) ? `\${${inner}}` : UNKNOWN)));
    } else if (alone && name === 'url' && /^\s*=(?!=)/.test(part.slice(i, i + 16))) {
      endWord();
      urlAt = words.length;
      i = part.indexOf('=', i) + 1;
    } else if (alone) add(`\${${name}}`);
    else if (token === '+') joined = word !== null;
    else if (token === ',' || token === '[' || token === ']') endWord();
    else if (/\S/.test(token)) add(UNKNOWN);
    if (first && word !== null && (word as string).endsWith(UNKNOWN)) break;
  }
  endWord();
  return { words, ...(urlAt < 0 ? {} : { url: words[urlAt] ?? UNKNOWN }), end: from + i };
}

/** What the call sends outside. */
export function readSends(surface: SendSurface): SendAnswer {
  return new SendReader(surface).run();
}
