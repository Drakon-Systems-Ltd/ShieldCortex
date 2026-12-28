/**
 * #1065 Phase 2: docstrings that a small Python program only holds or displays.
 *
 * `blankPythonDocstrings` (tool-action-guard.ts) keeps a docstring on the scan
 * surface as soon as the code can read it back, so a script whose docstring
 * NAMES the guard's config was carded for `help(main)` or for
 * `ArgumentParser(description=__doc__)`. This module relieves those two uses,
 * and only where the whole program and the whole call are understood.
 *
 * WHY DISPLAYING OR HOLDING HAS NO EFFECT OUTSIDE THE PROCESS. A docstring is
 * a string object. Naming a path in it opens nothing. It can change something
 * only when its text reaches a sink: a shell, a file, a socket, or another
 * program's input. Here every place the text can go is known:
 *   - `help(f)`, `f` a plain function of this file, renders the text to stdout;
 *   - `ArgumentParser(description=__doc__)` stores it in a parser on which the
 *     program calls nothing but `add_argument` and `parse_args`; an argument
 *     error prints the usage line, not the description;
 *   - every other docstring is held by a function nothing reads.
 * And stdout goes back to the caller only: the command is the bare script run,
 * with no pipe, redirect, substitution, second command or environment prefix.
 * It is the `Bash` tool, which captures output without a terminal, so `help()`
 * takes pydoc's plain path; on a terminal it would hand the text to `$PAGER`.
 *
 * This is a POSITIVE grammar, not a list of bad spellings (each earlier
 * exemption was a denylist, and each review round found the next spelling).
 * Every logical line must be a docstring, a `def` with no parameters, or one of
 * the statements in `readStatement`; one token outside them, and the call keeps
 * the answer it had. In particular
 * there is no assignment to an attribute, no alias, no decorator, no class, no
 * function body beyond its docstring, `pass` and a constant `return`, and no name is
 * bound twice, so `help`, `argparse` and `subprocess` are what they say.
 *
 * NO CHILD PROCESS RUNS. A child can read any file it likes, so no rule about
 * its words shows that the docstring stays unread. `subprocess.run([...])` of
 * literals is accepted only where it is never reached: after `parse_args()` on
 * a parser with a required positional, when the command passes no argument.
 * argparse then prints the usage error and exits, and nothing here catches it.
 *
 * RESIDUAL, already carried by the #1077 relief: a module beside the script
 * that shadows a stdlib name, or an environment the user set up earlier, can
 * change what an import or `python3` means. Such a file could do its own
 * writing without any docstring.
 *
 * ORDER. The call is judged as before first. Only a verdict that is exactly
 * the config-mention card is judged again, with the docstrings blanked, and
 * only a clean allow replaces it. So a fault, a refusal or lost time here
 * leaves the stricter answer. The second evaluation is bounded by
 * MAX_DISPLAY_SOURCE and reads no file again.
 */

/** Stdlib modules that expose no docstring when imported (#1077 case 1). */
export const PY_DOC_SAFE_IMPORTS = new Set([
  '__future__', 'argparse', 'base64', 'collections', 'configparser', 'copy', 'csv', 'dataclasses',
  'datetime', 'enum', 'errno', 'fnmatch', 'getpass', 'glob', 'gzip', 'hashlib', 'http', 'itertools',
  'json', 'logging', 'math', 'os', 'pathlib', 'platform', 'queue', 'random', 're', 'shlex', 'shutil',
  'signal', 'socket', 'sqlite3', 'stat', 'struct', 'subprocess', 'sys', 'tarfile', 'tempfile',
  'textwrap', 'threading', 'time', 'typing', 'urllib', 'uuid', 'zipfile', 'zlib',
]);

/** A longer program keeps today's answer; this bounds the extra work. */
export const MAX_DISPLAY_SOURCE = 8 * 1024;

/**
 * One token. `text` is what the statement patterns match on: a name or an
 * operator as written, and a fixed mark for each literal (`"` string, `"""`
 * docstring candidate, `f"` f-string, `0` integer), none of which is a name.
 */
interface Token { text: string; value: string; start: number; end: number }
interface Line { indent: number; tokens: Token[]; shape: string }

/** Length of the Python line break at `at`, else 0. */
function breakLength(src: string, at: number): number {
  if (src[at] === '\r') return src[at + 1] === '\n' ? 2 : 1;
  return src[at] === '\n' ? 1 : 0;
}

/** The program as Python's logical lines, or `null` on anything outside the subset. */
function readLines(src: string): Line[] | null {
  const lines: Line[] = [];
  let tokens: Token[] = [];
  let indent = 0;
  let depth = 0;
  let i = 0;
  const endLine = (): void => {
    if (tokens.length > 0) lines.push({ indent, tokens, shape: tokens.map(t => t.text).join(' ') });
    tokens = [];
    indent = 0;
  };
  while (i < src.length) {
    const c = src[i];
    const br = breakLength(src, i);
    if (br) { if (depth === 0) endLine(); i += br; continue; }
    if (c === ' ') { if (tokens.length === 0) indent++; i++; continue; }
    if (c === '\t' || c === '\f') { if (tokens.length === 0) return null; i++; continue; }   // never as indentation
    if (c === '#') {
      const from = i;
      while (i < src.length && !breakLength(src, i)) i++;
      if (/coding/i.test(src.slice(from, i))) return null;                 // a PEP 263 declaration changes the text
      continue;
    }
    if (c === '\\') {
      const join = breakLength(src, i + 1);
      if (!join || tokens.length === 0) return null;
      i += 1 + join;
      continue;
    }
    const rest = src.slice(i, i + 256);
    const word = /^(?:[A-Za-z_]\w*|\d+)/.exec(rest)?.[0] ?? '';
    const quoteAt = i + word.length;
    const quote = src[quoteAt];
    let token: Token;
    if (quote === '"' || quote === "'") {
      if (word !== '' && word !== 'f') return null;                        // no other prefix
      const triple = src.startsWith(quote.repeat(3), quoteAt);
      if (triple && word) return null;
      const delim = triple ? quote.repeat(3) : quote;
      const close = src.indexOf(delim, quoteAt + delim.length);
      if (close < 0) return null;
      const value = src.slice(quoteAt + delim.length, close);
      if (value.includes('\\') || (!triple && /[\r\n]/.test(value))) return null;
      token = { text: triple ? '"""' : `${word}"`, value, start: i, end: close + delim.length };
    } else if (word) {
      if (word.length > 64 || /^\d+[A-Za-z_]/.test(rest)) return null;
      token = { text: /^\d/.test(word) ? '0' : word, value: word, start: i, end: i + word.length };
    } else {
      if (!'()[],.=:'.includes(c)) return null;
      if (c === '(' || c === '[') depth++;
      else if ((c === ')' || c === ']') && --depth < 0) return null;
      token = { text: c, value: c, start: i, end: i + 1 };
    }
    tokens.push(token);
    i = token.end;
  }
  if (depth !== 0) return null;
  endLine();
  return lines;
}

/** What the program has bound so far. A name is bound once, or the program is refused. */
interface Names {
  bound: Set<string>; modules: Set<string>; functions: Set<string>; parsers: Set<string>;
  /** Parsers with a positional that must be given. */
  demanding: Set<string>;
  /** `parse_args()` has ended the program: no later statement runs. */
  ended: boolean;
}

function bind(names: Names, name: string): boolean {
  if (name.startsWith('_') || names.bound.has(name)) return false;
  names.bound.add(name);
  return true;
}

const HELP_CALL = /^help \( (\w+) \)$/;
const DATE_CALL = /^datetime \. (?:datetime|date) \( 0(?: , 0)* \)$/;
const NEW_PARSER = /^(\w+) = argparse \. ArgumentParser \( description = (?:__doc__|") \)$/;
const ADD_ARGUMENT = /^(\w+) \. add_argument \( (?:(?:help|metavar|dest|default) = )?"(?: , (?:(?:help|metavar|dest|default) = )?")* \)$/;
const PARSE_ARGS = /^(?:(\w+) = )?(\w+) \. parse_args \( \)$/;
const RUN_LITERAL = /^subprocess \. run \( \[ "(?: , ")* \] \)$/;

/** `help(f)` on a function of this file: the one display call. */
function isHelpCall(shape: string, names: Names): boolean {
  const m = HELP_CALL.exec(shape);
  return m !== null && names.functions.has(m[1]);
}

/**
 * An f-string whose fields are display calls or literal dates, each with an
 * optional spec of literal text and fields one level deep. The result is
 * bound to a name nothing reads.
 */
function isHarmlessFormat(body: string, names: Names, nested = false): boolean {
  if (/["'\\#\t\r\n]/.test(body)) return false;
  let i = 0;
  while (i < body.length) {
    if (body[i] === '}') return false;
    if (body[i] !== '{') { i++; continue; }
    let depth = 1;
    let j = i + 1;
    while (j < body.length && depth > 0) { if (body[j] === '{') depth++; else if (body[j] === '}') depth--; j++; }
    if (depth !== 0) return false;
    const field = body.slice(i + 1, j - 1);
    const colon = field.indexOf(':');            // neither accepted expression holds one
    const lines = readLines((colon < 0 ? field : field.slice(0, colon)).trimStart());
    if (lines?.length !== 1) return false;
    const { shape } = lines[0];
    if (!isHelpCall(shape, names) && !(names.modules.has('datetime') && DATE_CALL.test(shape))) return false;
    if (colon >= 0) {
      const spec = field.slice(colon + 1);
      if (nested ? /[{}]/.test(spec) : !isHarmlessFormat(spec, names, true)) return false;
    }
    i = j;
  }
  return true;
}

/** One top-level statement that is not a `def` or the module docstring. */
function readStatement(line: Line, names: Names, hasArguments: boolean): boolean {
  const { shape, tokens } = line;
  if (tokens[0].text === 'import') {
    return shape.slice('import '.length).split(' , ').every(part => {
      const name = /^(\w+)(?: \. [A-Za-z]\w*)*$/.exec(part)?.[1];
      if (!name || !PY_DOC_SAFE_IMPORTS.has(name) || !bind(names, name)) return false;
      names.modules.add(name);
      return true;
    });
  }
  if (isHelpCall(shape, names)) return true;
  let m = NEW_PARSER.exec(shape);
  if (m) {
    if (!names.modules.has('argparse') || !bind(names, m[1])) return false;
    names.parsers.add(m[1]);
    return true;
  }
  m = ADD_ARGUMENT.exec(shape);
  if (m) {
    if (!names.parsers.has(m[1])) return false;
    // The one shape read as required: a single name and at most a help text.
    if (/ \( "(?: , help = ")? \)$/.test(shape) && /^[a-z]\w*$/.test(tokens[4].value)) names.demanding.add(m[1]);
    return true;
  }
  m = PARSE_ARGS.exec(shape);
  if (m) {
    if (!names.parsers.has(m[2]) || (m[1] !== undefined && !bind(names, m[1]))) return false;
    if (!hasArguments && names.demanding.has(m[2])) names.ended = true;
    return true;
  }
  if (/^\w+ = f"$/.test(shape)) return isHarmlessFormat(tokens[2].value, names) && bind(names, tokens[0].text);
  return names.ended && names.modules.has('subprocess') && RUN_LITERAL.test(shape);
}

/**
 * `src` with its docstrings blanked (length and line breaks kept), or `null`
 * unless every line of the program is one this module proves harmless.
 */
export function blankDisplayedDocstrings(src: string, hasArguments: boolean): string | null {
  if (src.length > MAX_DISPLAY_SOURCE || !/^[\x20-\x7e\t\f\r\n]*$/.test(src)) return null;
  const lines = readLines(src);
  if (!lines) return null;
  const names: Names = {
    bound: new Set(['help']), modules: new Set(), functions: new Set(), parsers: new Set(), demanding: new Set(), ended: false,
  };
  const docs: Token[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.indent !== 0) return null;
    if (i === 0 && line.shape === '"""') { docs.push(line.tokens[0]); continue; }
    const name = /^def (\w+) \( \) :$/.exec(line.shape)?.[1];
    if (name === undefined) {
      if (!readStatement(line, names, hasArguments)) return null;
      continue;
    }
    const body = lines[++i];
    if (!body || body.indent === 0 || body.shape !== '"""' || !bind(names, name)) return null;
    names.functions.add(name);
    docs.push(body.tokens[0]);
    while (lines[i + 1]?.indent === body.indent && /^(?:pass|return(?: 0)?)$/.test(lines[i + 1].shape)) i++;
  }
  // A URL is egress evidence and is never blanked (#1077), so it is not relieved here.
  if (docs.length === 0 || docs.some(d => d.value.includes('://'))) return null;
  let out = '';
  let at = 0;
  for (const d of docs) {
    out += src.slice(at, d.start) + src.slice(d.start, d.end).replace(/[^\r\n]/g, ' ');
    at = d.end;
  }
  return out + src.slice(at);
}

/**
 * The script of a call that is exactly one `python3 <script> [plain words]`
 * through the Bash tool, else `null`. No option on either side of the script
 * (`-i` keeps the interpreter open, `-h` is the one that prints the
 * description), and no argument key that could give the run a terminal, an
 * environment or a directory.
 */
function bareScriptRun(toolName: string, args: Record<string, unknown>): { script: string; hasArguments: boolean } | null {
  if (toolName !== 'Bash' || args === null || typeof args !== 'object') return null;
  if (Object.keys(args).some(k => k !== 'command' && k !== 'description' && k !== 'timeout')) return null;
  if (typeof args.command !== 'string') return null;
  const m = /^python3 ((?:~\/)?[\w./][\w./-]*)((?: [\w./][\w./:@+-]*)*)$/.exec(args.command);
  return m && { script: m[1], hasArguments: m[2] !== '' };
}

interface Verdict { decision: string; severity: string; signals: string[]; nativeExec?: unknown }
interface Options { resolveScriptSource?: (path: string) => string | null }

/** `options` with some values replaced; everything else is still read from the caller's own object. */
function withOptions<O extends object>(options: O, changed: Record<string, unknown>): O {
  return Object.create(options, Object.fromEntries(Object.entries(changed).map(([k, value]) => [k, { value, enumerable: true }]))) as O;
}

/**
 * `judge` as it stands and, for exactly the config-mention card on a program
 * this module proves only holds or displays its docstrings, `judge` once more
 * with them blanked. The first answer stands unless the second is a clean allow.
 */
export function judgeHeldDocstrings<V extends Verdict, O extends Options>(
  toolName: string,
  args: Record<string, unknown>,
  options: O | undefined,
  judge: (options: O | undefined) => V,
): V {
  const call = bareScriptRun(toolName, args);
  const resolve = options?.resolveScriptSource;
  if (!call || !options || typeof resolve !== 'function') return judge(options);
  const { script, hasArguments } = call;
  const read = new Map<string, unknown>();
  let steady = true;                             // one file, with one text, throughout
  const first = judge(withOptions(options, {
    resolveScriptSource: (path: string) => {
      const src = resolve.call(options, path);
      if (path !== script || (read.has(path) && read.get(path) !== src)) steady = false;
      read.set(path, src);
      return src;
    },
  }));
  if (first.decision !== 'require_approval' || first.severity !== 'dangerous'
    || first.signals.length !== 1 || first.signals[0] !== 'touch-guard-config') return first;
  const src = read.get(script);
  const blanked = steady && typeof src === 'string' ? blankDisplayedDocstrings(src, hasArguments) : null;
  if (blanked === null) return first;
  const again = judge(withOptions(options, {
    isReviewedScript: undefined,                 // the blanked text is not the file anyone reviewed
    nativeArtifactProvenance: undefined,         // asked once, in the first evaluation
    resolveScriptSource: (path: string) => {
      if (path !== script) steady = false;
      return path === script ? blanked : null;
    },
  }));
  if (!steady || again.decision !== 'allow' || again.severity !== 'benign' || again.signals.length > 0) return first;
  return first.nativeExec === undefined ? again : { ...again, nativeExec: first.nativeExec };
}
