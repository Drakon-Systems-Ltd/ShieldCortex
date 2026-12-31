/**
 * Whether a command sends a sensitive file to a host that it names without a
 * URL: a copy to `user@host:path`, or a file given to a raw connection to
 * `host port`, with `<` or through a pipe from a plain reader such as `cat`.
 *
 * It names a send when the parsed words of a statement show all of it: a program
 * that sends, an operand that names an outside host, options that are all in the
 * tables, and a sensitive file that goes out. It returns that host as it is
 * written.
 *
 * It leaves these out when it can tell them: a local copy, a copy from a host, a
 * listener, a port check, a dry run, output that is redirected elsewhere before the
 * pipe, a function that nothing calls, and a shell that only checks the syntax.
 *
 * Where a host leads (local, outside or unknown) is `destination-host.ts`. This
 * module makes no decision about a call.
 */
import { UNKNOWN_PART, hostOfUrl, placeOfHost } from './destination-host.js';
import { BASE64_OPTIONS, CAT_OPTIONS, COMMON_SWITCHES, GZIP_OPTIONS, NC_OPTIONS, RSYNC_OPTIONS, SCP_OPTIONS, inShortGroup, parseOptions, type OptionTable, type ParsedArgs } from './program-options.js';
import { INERT_RE, functionBody, type SendStatement } from './send-destinations.js';

/** What a statement hands to a host: the host as written, and the local files it names. */
export interface HostSend {
  host: string;
  files: string[];
}

interface Program {
  table: OptionTable;
  /** Short options without a value under which the program still sends, or prints. */
  switches: string;
}

interface Sender extends Program {
  /** Options, by name, under which it sends nothing, or not from here. */
  stops: ReadonlySet<string>;
  /** Short options that take a value in one version of the program and none in another. */
  unsure: string;
  raw?: true;
}

const COPY_STOPS: ReadonlySet<string> = new Set(['-n', '--dry-run', '--help', '--version']);
const RAW_STOPS: ReadonlySet<string> = new Set(['--listen', '--keep-open', '--recv-only', '--help', '--version']);
const NC: Sender = { table: NC_OPTIONS, switches: 'nvu46NCtr', stops: RAW_STOPS, unsure: 'dV', raw: true };
const SENDERS: ReadonlyMap<string, Sender> = new Map<string, Sender>([
  // `-D` starts an SFTP server on this machine in place of a connection.
  ['scp', { table: SCP_OPTIONS, switches: '346ABCOpqRrTv', stops: new Set([...COPY_STOPS, '-D']), unsure: '' }],
  ['rsync', { table: RSYNC_OPTIONS, switches: 'vqcarRbulLkKHpEXAogtOJSWxzhPDdsCyiUNmFI0846', stops: COPY_STOPS, unsure: '' }],
  ['nc', NC],
  ['netcat', NC],
  ['ncat', { ...NC, unsure: '' }],
]);

/** Whether the tables of `program` have the option `name`. */
function inTables({ table, switches }: Program, name: string): boolean {
  if (name.startsWith('--')) return table.boolLong?.includes(name.slice(2)) === true || table.valueLong?.includes(name.slice(2)) === true;
  return switches.includes(name.slice(1)) || table.value?.includes(name.slice(1)) === true;
}

/** The words of a call, when every option in it is known and none stops the send. */
function readArgs(sender: Sender, args: readonly string[]): ParsedArgs | null {
  const parsed = parseOptions(args, sender.table);
  const known = ([name]: [string, string]): boolean => !sender.stops.has(name) && !sender.unsure.includes(name.slice(1))
    && ((name.startsWith('--') && COMMON_SWITCHES.has(name.slice(2))) || inTables(sender, name));
  return parsed.options.every(known) ? parsed : null;
}

/** `[user@]host:`, with an address in brackets or a plain name, before any `/`. */
const REMOTE_OPERAND_RE = /^(?:[^@:/\s]{1,256}@)?(\[[^\]/\s]{1,256}\]|[^:/]{1,1024}):/;
/** `.` and `..` name a folder and no host. */
const FOLDER_RE = /^\.{1,2}$/;

/** The host a copy operand names, or null for a path on this machine. */
function remoteHost(program: string, operand: string): string | null {
  if (operand.toLowerCase().startsWith(`${program}://`)) return hostOfUrl(operand);
  const named = REMOTE_OPERAND_RE.exec(operand)?.[1];
  if (named === undefined) return null;
  const host = named.slice(named.lastIndexOf('@') + 1);
  // `C:\keys`: a drive and not a host.
  return /^[A-Za-z]?$/.test(host) ? null : host;
}

/** What `scp` or `rsync` with these arguments copies from this machine to a host. */
export function copyToHost(program: string, args: readonly string[]): HostSend | null {
  const sender = SENDERS.get(program);
  if (!sender || sender.raw) return null;
  const parsed = readArgs(sender, args);
  if (!parsed || parsed.operands.length < 2) return null;
  // `-o HostName=…` connects somewhere else than the operand says.
  if (parsed.options.some(([name, value]) => name === '-o' && /^\s*hostname\b/i.test(value))) return null;
  const host = remoteHost(program, parsed.operands.at(-1)!);
  if (host === null || FOLDER_RE.test(host)) return null;
  const files = parsed.operands.slice(0, -1).filter(o => remoteHost(program, o) === null);
  return files.length > 0 ? { host, files } : null;
}

/** Options that only change how a send goes: not what goes out, nor where, and with
 *  no other effect such as a file that is written or removed. */
const NC_ALONE: ReadonlySet<string> = new Set(['-n', '-v', '-u', '-4', '-6', '-N', '-C', '-w', '-q', '-p', '-s', '--nodns', '--udp', '--send-only', '--no-shutdown', '--wait']);
const SEND_ALONE: ReadonlyMap<string, ReadonlySet<string>> = new Map<string, ReadonlySet<string>>([
  ['scp', new Set(['-4', '-6', '-B', '-C', '-O', '-p', '-q', '-r', '-v', '-P', '-i', '-l', '-c'])],
  ['rsync', new Set([
    ...[...'avzPrtpoglDLkHAXEhucWiS46'].map(letter => `-${letter}`),
    ...`archive verbose quiet compress progress partial recursive human-readable checksum update times perms links copy-links hard-links stats
      itemize-changes inplace sparse numeric-ids owner group mkpath bwlimit timeout port`.split(/\s+/).map(name => `--${name}`),
  ])],
  ['nc', NC_ALONE],
  ['netcat', NC_ALONE],
  ['ncat', NC_ALONE],
]);

/** Whether `program` with these arguments sends and does nothing else: each option is
 *  in `SEND_ALONE`, and a copy takes nothing from another machine. */
export function onlySends(program: string, args: readonly string[]): boolean {
  const sender = SENDERS.get(program);
  const alone = SEND_ALONE.get(program);
  const parsed = sender && alone ? readArgs(sender, args) : null;
  if (!parsed || !parsed.options.every(([name]) => alone!.has(name))) return false;
  return sender!.raw === true || parsed.operands.slice(0, -1).every(o => remoteHost(program, o) === null);
}

/** The host a raw connection with these arguments is opened to. */
function connectsTo(program: string, args: readonly string[]): string | null {
  const parsed = readArgs(SENDERS.get(program)!, args);
  if (!parsed) return null;
  const [host, port, ...more] = parsed.operands;
  if (host === undefined || more.length > 0 || /^\d*$/.test(host) || FOLDER_RE.test(host)) return null;
  // Only ncat has a port of its own when none is given; a range is a port check.
  if (port === undefined ? program !== 'ncat' : !/^(?:\d{1,5}|[a-z][a-z0-9-]*|\$.*)$/i.test(port)) return null;
  return host;
}

/**
 * Programs that print the files they are given, unchanged or re-encoded, with the
 * options of their GNU and BSD versions under which they do. Help, version and
 * gzip's test and list are left out, and so is `base64 -i`: a switch in one
 * version and a file name in the other.
 */
const PLAIN_READERS: ReadonlyMap<string, Program> = new Map<string, Program>([
  ['cat', { table: CAT_OPTIONS, switches: 'AbeEnstTuvl' }],
  ['base64', { table: BASE64_OPTIONS, switches: 'dD' }],
  ['gzip', { table: GZIP_OPTIONS, switches: 'acdfkmMNnqrv123456789' }],
]);

/** The operands of a plain reader that prints with these arguments, or null. */
export function readerOperands(program: string, args: readonly string[]): string[] | null {
  const reader = PLAIN_READERS.get(program);
  if (!reader) return null;
  const { operands, options } = parseOptions(args, reader.table);
  if (!options.every(([name]) => inTables(reader, name))) return null;
  // Given a file, gzip prints only with `-c`; otherwise it compresses in place.
  const prints = program !== 'gzip' || operands.length === 0 || options.some(([name]) => /^(?:-c|--stdout|--to-stdout)$/.test(name));
  return prints ? operands : null;
}

const TEE: Program = { table: { boolLong: ['append', 'ignore-interrupts', 'output-error'] }, switches: 'aip' };

/** Whether `tee` with these arguments passes its input on. With `--help` or
 *  `--version` it prints a text of its own. */
export function teePassesOn(args: readonly string[]): boolean {
  return parseOptions(args, TEE.table).options.every(([name]) => inTables(TEE, name));
}

/** Whether standard output goes elsewhere once it is redirected to `target`, when
 *  `before` says whether it did until then. `toDescriptor`: with `>&`, where a
 *  number is no file name. A descriptor above 2 can be a copy of the first
 *  output: `above2` is the caller's answer for it. */
export function goesElsewhere(target: string, toDescriptor: boolean, before: boolean, above2: boolean): boolean {
  const fd = target === '/dev/stdout' ? '1' : /^\/dev\/fd\/(\d+)$/.exec(target)?.[1] ?? (toDescriptor ? /^(\d+)-?$/.exec(target)?.[1] : undefined);
  if (fd === undefined) return true;
  if (Number(fd) === 1) return before;
  return Number(fd) <= 2 || above2;
}

/** `givenTo`: the words of the statement that is given it as a here-document, the
 *  same list as `words` there. */
type Statement = SendStatement & { stdin?: string; givenTo?: readonly string[] };

export interface HostSendReader {
  statements: (text: string) => readonly Statement[];
  /** Index of the command word, wrappers and assignments aside. */
  commandAt: (words: readonly string[]) => number;
  /** Whether the guard holds a call for naming this path. */
  sensitive: (path: string) => boolean;
  /** Takes steps from the budget of the reading; false once it is spent. The
   *  answer then counts for nothing. */
  spend: (steps: number) => boolean;
}

/** The steps for one look at the words of a statement. */
const stepsOf = (s: Statement): number => s.words.reduce((n, word) => n + 1 + (word.length >> 2), 1);

const SHELL_RE = /^(?:bash|sh|zsh|ksh|dash|ash)$/;
const CONDITION_RE = /^(?:if|while|until)$/;
const MAX_DEPTH = 3;

const baseName = (word: string): string => word.slice(word.lastIndexOf('/') + 1);

/** A wrapper that only answers a question: `command -v`, `sudo -l`, `env --help`. */
function onlyAsks(wrappers: readonly string[]): boolean {
  const sudo = wrappers.some(w => baseName(w) === 'sudo');
  return wrappers.some((w, i) => w === '--help' || w === '--version'
    || (/^-[A-Za-z]*[vV]/.test(w) && wrappers[i - 1] === 'command')
    || (sudo && (w === '-l' || w === '--list')));
}

/** The program a statement runs, wrappers and conditions aside, and its arguments. */
function commandOf(s: Statement, reader: HostSendReader): { program: string; args: readonly string[] } | null {
  let from = 0;
  while (CONDITION_RE.test(s.words[from] ?? '')) from++;
  const words = from > 0 ? s.words.slice(from) : s.words;
  const at = reader.commandAt(words);
  return onlyAsks(words.slice(0, at)) ? null : { program: baseName(words[at] ?? ''), args: words.slice(at + 1) };
}

/** The files whose content the statement at `index` reads from its stdin: the
 *  one after `<`, or those that plain readers print into its pipe. */
function filesGiven(statements: readonly Statement[], index: number, reader: HostSendReader): string[] {
  const files: string[] = [];
  for (let i = index; ; i--) {
    const s = statements[i]!;
    if (s.stdin !== undefined) return [...files, s.stdin];
    const from = statements[i - 1];
    if (s.chained !== 'pipe' || s.fed !== undefined || from === undefined || from.nested !== s.nested || from.reader !== s.reader) return files;
    if (from.elsewhere || (from.writes !== undefined && from.writes !== '/dev/null') || !reader.spend(stepsOf(from))) return files;
    const command = commandOf(from, reader);
    // `tee` prints its own stdin, or a text of its own.
    if (command?.program === 'tee' && !teePassesOn(command.args)) return files;
    const named = command?.program === 'tee' ? [] : command && readerOperands(command.program, command.args);
    if (!named) return files;
    for (const file of named) if (file !== '-') files.push(file);
    if (named.length > 0 && !named.includes('-')) return files;
  }
}

/** Whether a shell with these arguments only checks the syntax (`-n`, `-o noexec`;
 *  `+n` turns it off), the script file it is given, whether it has its text from
 *  `-c` (`given`), and whether from there or, with `-s`, from stdin (`ownText`). */
function shellCall(args: readonly string[]): { checks: boolean; given: boolean; ownText: boolean; file?: string } {
  let checks = false;
  let given = false;
  let ownText = false;
  let i = 0;
  for (; i < args.length && /^[-+]./.test(args[i]!); i++) {
    const word = args[i]!;
    if (word === '--') { i++; break; }
    if (word.startsWith('--')) { if (word === '--rcfile' || word === '--init-file') i++; continue; }
    const on = word[0] === '-';
    const has = (letter: string): boolean => inShortGroup(on ? word : `-${word.slice(1)}`, letter);
    if (has('n')) checks = on;
    if (has('c')) given = true;
    if (given || has('s')) ownText = true;
    if (has('o') && args[i + 1] === 'noexec') checks = on;
    if (has('o') || has('O')) i++;
  }
  return { checks, given, ownText, ...(ownText || args[i] === undefined ? {} : { file: args[i] }) };
}

/** What `text` has a shell only check. `files`: the names of the files it gives to
 *  such a shell that stand nowhere else in it. `documents`: every shell in it only
 *  checks, so none runs a here-document. */
export function onlyCheckedIn(text: string, reader: HostSendReader): { files: ReadonlySet<string>; documents: boolean } {
  const checked = new Set<string>();
  const others = new Set<string>();
  const calls = new Set<boolean>();
  const other = (word: string): void => { for (const part of word.split(/[^\w.+-]+/)) others.add(part); };
  const read = (from: string, depth: number): void => {
    const statements = reader.statements(from);
    const piped = statements.some(s => s.chained === 'pipe');
    for (const s of statements) {
      if (!reader.spend(stepsOf(s))) return;
      const command = commandOf(s, reader);
      // A message that is only printed runs nothing.
      if (command && /^(?:echo|printf)$/.test(command.program) && !piped && !s.nested && s.writes === undefined) continue;
      const call = command && SHELL_RE.test(command.program) ? shellCall(command.args) : undefined;
      if (call) calls.add(call.checks);
      const own = call?.checks ? call.file : undefined;
      const file = call?.checks && !call.ownText ? own ?? s.stdin : undefined;
      const inner = call && !call.checks && depth < MAX_DEPTH ? programText(command!.args) : undefined;
      const at = own !== undefined ? s.words.lastIndexOf(own) : inner !== undefined ? s.words.lastIndexOf(inner) : -1;
      for (const [k, word] of s.words.entries()) if (k !== at) other(word);
      for (const word of [s.stdin === file ? undefined : s.stdin, s.fed, s.writes]) if (word !== undefined) other(word);
      if (file !== undefined && /^[\w.+-]+$/.test(baseName(file))) checked.add(baseName(file));
      if (inner !== undefined) read(inner, depth + 1);
    }
  };
  read(text, 0);
  return { files: new Set([...checked].filter(name => !others.has(name))), documents: calls.has(true) && !calls.has(false) };
}

/** The text a shell with these arguments is given with `-c`. */
function programText(args: readonly string[]): string | undefined {
  const flag = args.findIndex(a => !/^[-+]/.test(a) || inShortGroup(a, 'c'));
  return flag >= 0 && args[flag]!.startsWith('-') ? args[flag + 1] : undefined;
}

/** A word whose value the text does not show. */
const unknownWord = (word: string): boolean => /[$`]/.test(word) || word.includes(UNKNOWN_PART);

/** The names that a statement may call a function by: its command, and the words
 *  of a command that does more with them than print or search, or of an assignment.
 *  `any`: its command is not known, so it may call every one. */
function callsOf(s: Statement, reader: HostSendReader): { names: string[]; any: boolean } {
  const command = s.reader !== undefined && !SHELL_RE.test(s.reader) ? null : commandOf(s, reader);
  if (command === null) return { names: [], any: false };
  const { program, args } = command;
  return {
    names: [program, ...(INERT_RE.test(program) ? [] : (program === '' ? s.words : args).flatMap(a => a.split(/[\s;&|=]+/)))],
    any: unknownWord(program) || (/^(?:eval|trap)$/.test(program) && args.some(unknownWord)),
  };
}

/** The block that starts at the statement `start` of the text, when that one stands
 *  in the same here-document as `s`: the index of its last statement, or null
 *  without a closing brace, and its first statement. */
type BlockAt = (s: Statement, start: number) => { end: number | null; first: Statement | undefined } | null;

/** The blocks of `statements`. Each here-document is a list of its own: a brace in
 *  one is none in another. */
function blocksOf(statements: readonly Statement[], reader: HostSendReader): BlockAt {
  const lists = new Map<string | undefined, { own: Statement[]; at: number[] }>();
  /** The place of each statement in its list. */
  const places: number[] = [];
  statements.forEach((s, i) => {
    let list = lists.get(s.reader);
    if (!list) lists.set(s.reader, list = { own: [], at: [] });
    places.push(list.own.length);
    list.own.push(s);
    list.at.push(i);
  });
  return (s, start) => {
    if (statements[start]?.reader !== s.reader || start >= statements.length) return null;
    const { own, at } = lists.get(s.reader)!;
    const from = places[start]!;
    const body = functionBody(own, from);
    if (body === null) return null;
    reader.spend(body.end - from + 1);
    // The last statement is among those of the body only when no brace ends it.
    // Then the text ends there, if it does so with a brace of another command.
    const closed = body.statements.length === body.end - from;
    const last = statements.length - 1;
    const end = closed ? at[body.end]! : statements[last]!.reader === s.reader && statements[last]!.words.includes('}') ? last : null;
    return { end, first: body.statements[0] };
  };
}

/** The statements, by index, that stand in a function which nothing in the text calls. */
function uncalled(statements: readonly Statement[], reader: HostSendReader): ReadonlySet<number> {
  const idle = new Set<number>();
  if (!statements.some(s => s.defines || s.words[0] === 'function') || !reader.spend(statements.length)) return idle;
  /** What runs: the text itself, and the body of each function once it is called. */
  interface Part { from: number; to: number; depth: number; first?: Statement }
  const parts: Part[] = [{ from: 0, to: statements.length - 1, depth: 0 }];
  /** The bodies that nothing has called so far. */
  const waiting = new Map<string, Part[]>();
  const called = new Set<string>();
  /** A command that is not known was met: every function counts as called. */
  let all = false;
  const run = (bodies: readonly Part[]): void => {
    for (const body of bodies) {
      reader.spend(body.to - body.from + 1);
      for (let k = body.from; k <= body.to; k++) idle.delete(k);
      parts.push(body);
    }
  };
  const call = (s: Statement): void => {
    if (all) return;
    const { names, any } = callsOf(s, reader);
    reader.spend(names.length);
    if (any) {
      all = true;
      for (const bodies of waiting.values()) run(bodies);
      waiting.clear();
      return;
    }
    for (const name of names) {
      called.add(name);
      const bodies = waiting.get(name);
      if (!bodies) continue;
      waiting.delete(name);
      run(bodies);
    }
  };
  const blockAt = blocksOf(statements, reader);
  for (let part = parts.pop(); part !== undefined; part = parts.pop()) {
    if (part.first) call(part.first);
    for (let i = part.from; i <= part.to; i++) {
      const s = statements[i]!;
      if (!reader.spend(stepsOf(s))) return idle;
      const name = s.defines ? s.words[0] : s.words[0] === 'function' ? s.words[1] : undefined;
      // `name()` and `function name` can have the brace on the next line. A
      // definition that stands deeper than this counts as called.
      const start = s.defines || s.words.length === 2 ? i + 1 : i;
      const block = name === undefined || part.depth > MAX_DEPTH ? null : blockAt(s, start);
      if (name === undefined || block === null) { call(s); continue; }
      // Without its closing brace nobody knows where the body ends.
      if (block.end === null) return new Set();
      const to = Math.min(block.end, part.to);
      const own: Part = { from: i + 1, to, depth: part.depth + 1, ...(start === i && block.first ? { first: block.first } : {}) };
      for (let k = i; k <= to; k++) idle.add(k);
      if (all || called.has(name)) run([own]);
      else if (waiting.has(name)) waiting.get(name)!.push(own);
      else waiting.set(name, [own]);
      i = to;
    }
  }
  return idle;
}

/** Whether what each statement is given on its stdin goes to another machine, or to a
 *  shell that has its text from `-c` and so does not run it. */
function givesAway(statements: readonly Statement[], reader: HostSendReader): boolean[] {
  const away = new Array<boolean>(statements.length).fill(false);
  /** The statement behind, in the same here-document. */
  const behind = new Map<string | undefined, number>();
  for (let i = statements.length - 1; i >= 0; i--) {
    const s = statements[i]!;
    if (!reader.spend(stepsOf(s))) return away;
    const next = behind.get(s.reader);
    behind.set(s.reader, i);
    const command = commandOf(s, reader);
    if (command === null) continue;
    const { program, args } = command;
    if (SHELL_RE.test(program)) {
      away[i] = shellCall(args).given;
    } else if (program === 'ssh' || SENDERS.get(program)?.raw) {
      away[i] = true;
    } else if (next !== undefined && away[next] && statements[next]!.chained === 'pipe' && statements[next]!.nested === s.nested && !s.elsewhere) {
      // What `tee` writes to a file stays on this machine as well.
      const named = program !== 'tee' ? readerOperands(program, args) : args.every(a => /^-./.test(a)) ? [] : null;
      away[i] = named !== null && (named.length === 0 || named.includes('-'));
    }
  }
  return away;
}

/** Whether each statement stands in a here-document that goes away (`givesAway`). One
 *  inside such a here-document goes with it. */
function inDocumentAway(statements: readonly Statement[], reader: HostSendReader): boolean[] {
  const own = givesAway(statements, reader);
  /** The words of the statements so far whose here-documents go away. */
  const takers = new Set<readonly string[]>();
  return statements.map((s, i) => {
    const away = s.givenTo !== undefined && takers.has(s.givenTo);
    if (away || own[i]) takers.add(s.words);
    return away;
  });
}

const wordsKey = (s: Statement): string => s.words.join('\0');

/** Adds to `found` the statements, by their words, in the here-documents of `text`
 *  that go away (`givesAway`). */
export function statementsAway(text: string, reader: HostSendReader, found: Set<string>, depth = 0): void {
  const statements = reader.statements(text);
  const away = inDocumentAway(statements, reader);
  for (const [i, s] of statements.entries()) {
    if (!reader.spend(stepsOf(s))) return;
    if (away[i]) { found.add(wordsKey(s)); continue; }
    const command = depth < MAX_DEPTH ? commandOf(s, reader) : null;
    const inner = command && SHELL_RE.test(command.program) ? programText(command.args) : undefined;
    if (inner !== undefined) statementsAway(inner, reader, found, depth + 1);
  }
}

/** The first host outside that a statement of `text` sends a sensitive file to, or
 *  null. `except`: statements that this machine does not run (`statementsAway`). */
export function outsideHostIn(text: string, reader: HostSendReader, except?: ReadonlySet<string>, depth = 0): string | null {
  const statements = reader.statements(text);
  const idle = uncalled(statements, reader);
  const away = statements.some(s => s.reader !== undefined) ? inDocumentAway(statements, reader) : undefined;
  /** The shells met so far, by name, and whether the last one only checks the syntax. */
  const checks = new Map<string, boolean>();
  for (const [index, s] of statements.entries()) {
    if (!reader.spend(stepsOf(s))) return null;
    if (idle.has(index) || away?.[index] || except?.has(wordsKey(s))) continue;
    // The text of a here-document is run by a shell only.
    if (s.reader !== undefined && (!SHELL_RE.test(s.reader) || checks.get(s.reader))) continue;
    const command = commandOf(s, reader);
    if (command === null) continue;
    const { program, args } = command;
    if (SHELL_RE.test(program)) {
      const call = shellCall(args);
      if (s.reader === undefined) checks.set(program, call.checks);
      if (call.checks || depth >= MAX_DEPTH) continue;
      const inner = programText(args);
      const host = inner === undefined ? null : outsideHostIn(inner, reader, except, depth + 1);
      if (host !== null) return host;
      continue;
    }
    const raw = SENDERS.get(program)?.raw;
    const copy = raw ? null : copyToHost(program, args);
    const host = raw ? connectsTo(program, args) : copy?.host ?? null;
    if (host === null || host.includes(UNKNOWN_PART) || placeOfHost(host) !== 'outside') continue;
    if ((copy?.files ?? filesGiven(statements, index, reader)).some(reader.sensitive)) return host;
  }
  return null;
}
