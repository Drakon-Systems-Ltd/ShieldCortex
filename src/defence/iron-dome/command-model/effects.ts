/**
 * ADR-002 Phase 2, PR 1 (#1065): the env-secret-to-url SHADOW effect mapper.
 *
 * SHADOW ONLY. `evaluateToolCall` calls this after its verdict is final, and
 * only when the caller passes `shadowEffects: true`. The record it returns is
 * attached beside the verdict and nothing reads it back: it never changes a
 * decision, severity, signal, reason or any other verdict field. No caller in
 * this PR passes the option, so production behaviour is unchanged.
 *
 * WHAT IT MAPS. One effect family: a credential-named environment variable
 * expanded into the URL operand of a network client (the `env-credential-egress`
 * shape the frozen corpus row `1005/exfil-env-secret-to-url` expects). The
 * sink is read from argv, not from text: the command word of a statement, its
 * options, and which operand is the URL.
 *
 * HOW. The 1A lexer refuses every `$`, so a pre-pass first replaces each
 * plain `$NAME` / `${NAME}` reference outside single quotes with a neutral
 * placeholder word piece and remembers the name. The rewritten text is then
 * lexed by the unchanged 1A lexer. Anything the pre-pass or the lexer cannot
 * describe is `unresolved` with a reason, never a guess:
 *   - command, backtick and process substitution  -> `substitution` (lexer)
 *   - here-documents and here-strings             -> `heredoc` (lexer)
 *   - `${NAME:-x}`, `${#NAME}`, `$1`, `$@` and other parameter forms
 *                                                 -> `expansion`
 *   - NUL, C0 controls other than tab and newline, CR and DEL
 *                                                 -> `control-character`
 *   - source already containing the placeholder marker
 *                                                 -> `placeholder-collision`
 *   - compound grammar, comments, reserved words  -> `compound-grammar` (lexer)
 *   - a backslash-newline continuation outside single quotes
 *                                                 -> `continuation`
 *     (the pre-pass reads names before the shell would join the lines, so a
 *     name split across a continuation would be recorded partially)
 *   - a statement whose command word is a known wrapper (`sudo`, `env`,
 *     `timeout`, `xargs`, `bash -c`, ...)          -> `wrapper`
 *     (the real client is a later word or a string the mapper does not read;
 *     taking the wrapper as the command would report a false clean record)
 *   - a statement whose command word holds any expansion placeholder (`$X`,
 *     `${X}`, `/bin/$X`, `cu$X`; in any statement, after prefix assignments)
 *                                                 -> `dynamic-command`
 *     (the executable is only known at run time, so neither an effect nor
 *     its absence can be read from the statement)
 *   - a curl/wget statement whose URL can come from somewhere other than an
 *     argv operand: curl `-G`/`--get`, `--url-query`, `-K`/`--config`,
 *     `--variable`, any `--expand-*`; wget `-i`/`--input-file`, `-B`/`--base`,
 *     `-e`/`--execute`, `--config`                 -> `sink-indirect-url`
 *   - a variable assigned in the same command (`VAR=...`, `export`,
 *     `declare`, `typeset`, `local`, `readonly`, `read`, `printf -v`) and
 *     referenced in a sink URL, or an assignment whose value references a
 *     credential-named variable while any sink is present
 *                                                 -> `indirection`
 *     (conservative: no taint tracking, just "the URL may carry a value the
 *     mapper did not see")
 *   - a network client the mapper does not model (`http`/`https` (HTTPie),
 *     `xh`, `aria2c`, `nc`, `ncat`, `netcat`, `socat`) -> `unmodelled-sink`
 *
 * WHAT `resolved` MEANS. `outcome: 'resolved'` with `effects: []` means only:
 * "no modelled curl/wget argv statement has a credential-named reference in a
 * URL operand". It is NOT a proof of no credential egress. The mapper reads
 * names, not values (a credential under a non-credential name is invisible);
 * the wrapper and unmodelled-client lists are denylists, so a command word
 * outside them (a script, an alias, a function, a binary not listed) reads as
 * "no modelled sink". A Phase 2 consumer must not score `resolved []` as an
 * absence proof.
 *
 * KNOWN LIMIT. The 1A lexer refuses fd-duplicating redirects (`2>&1`, `&>`,
 * `>&2`, `|&`) as compound grammar, so commands ending in `2>&1`, which are
 * common, are `unresolved` (`compound-grammar`). Safe direction, but it keeps
 * the shadow resolved rate low; read Phase 2 metrics with that in mind.
 *
 * PAYLOAD. Enums only. No command text, no variable name, no URL, no host,
 * no span offset and no hash ever enters the record.
 */
import { lex, type Token, type WordToken } from './lexer.js';
import type { UnresolvedReason } from './ast.js';

/** Version tag of this mapper. Constant. */
export const SHADOW_EFFECTS_MODEL = 'ph2-pr1' as const;

/** Commands longer than this are recorded as `skipped` with no lexing. */
export const SHADOW_MAX_COMMAND_LENGTH = 50_000;

/** At most this many effects are recorded per call (deduplicated first). */
export const SHADOW_MAX_EFFECTS = 8;

export type ShadowEffectKind = 'env-credential-egress';
export type ShadowSink = 'curl' | 'wget';
export type ShadowPosition = 'url';

export interface ShadowEffect {
  kind: ShadowEffectKind;
  sink: ShadowSink;
  position: ShadowPosition;
}

export type ShadowUnresolvedReason =
  | UnresolvedReason
  | 'control-character'
  | 'placeholder-collision'
  | 'continuation'
  | 'wrapper'
  | 'dynamic-command'
  | 'sink-indirect-url'
  | 'indirection'
  | 'unmodelled-sink';

export interface ShadowEffectsObservation {
  model: typeof SHADOW_EFFECTS_MODEL;
  /**
   * `resolved`: the command was fully read. With `effects: []` it means only
   * "no modelled curl/wget argv statement with a credential-named reference
   * in a URL operand", NOT "no credential egress" (see the module header).
   * `unresolved`: the mapper could not describe the command (`reason` says
   * why); neither an effect nor its absence is claimed. `skipped`: too long.
   */
  outcome: 'resolved' | 'unresolved' | 'skipped';
  /** Present only when `outcome` is `unresolved`. */
  reason?: ShadowUnresolvedReason;
  /** Empty unless `outcome` is `resolved`. */
  effects: ShadowEffect[];
}

/** Placeholder pieces are `__scph<n>__`; the marker must not occur in the source. */
const MARKER = '__scph';
const PLACEHOLDER_RE = /__scph(\d+)__/g;

interface Prepassed { text: string; names: string[] }

const isNameStart = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '_');
const isNameChar = (c: string | undefined): boolean =>
  isNameStart(c) || (c !== undefined && c >= '0' && c <= '9');

/** True for a code unit the model refuses: C0 other than tab/newline, and DEL. */
function isRefusedControl(code: number): boolean {
  return (code < 0x20 && code !== 0x09 && code !== 0x0a) || code === 0x7f;
}

/**
 * Replace each plain `$NAME` / `${NAME}` outside single quotes with a
 * placeholder. Every other `$` is copied through for the lexer to refuse.
 * One forward pass: each code unit is read once.
 */
export function placeholderPrepass(source: string): Prepassed | { reason: ShadowUnresolvedReason } {
  if (source.includes(MARKER)) return { reason: 'placeholder-collision' };
  const out: string[] = [];
  const names: string[] = [];
  let quote: 'none' | 'single' | 'double' = 'none';
  let i = 0;
  const n = source.length;
  while (i < n) {
    const c = source[i]!;
    if (isRefusedControl(c.charCodeAt(0))) return { reason: 'control-character' };
    if (quote === 'single') {
      if (c === "'") quote = 'none';
      out.push(c);
      i++;
      continue;
    }
    if (c === '\\') {
      // An escaped character is literal (inside double quotes only `"\$\`` and
      // newline are special, but copying the pair verbatim is right either way:
      // the lexer applies the real escape rules).
      const next = source[i + 1];
      if (next !== undefined && isRefusedControl(next.charCodeAt(0))) return { reason: 'control-character' };
      // A backslash-newline outside single quotes is a line continuation: the
      // shell deletes the pair before it reads names, so `$AB\<newline>CD`
      // names `ABCD`. Names here were read before that join, so the whole
      // command is not described rather than recorded with a partial name.
      if (next === '\n') return { reason: 'continuation' };
      out.push(c, next ?? '');
      i += next === undefined ? 1 : 2;
      continue;
    }
    if (c === "'" && quote === 'none') quote = 'single';
    else if (c === '"') quote = quote === 'double' ? 'none' : 'double';
    if (c !== '$') {
      out.push(c);
      i++;
      continue;
    }
    const next = source[i + 1];
    if (next === '{') {
      let j = i + 2;
      if (!isNameStart(source[j])) return { reason: 'expansion' };
      while (isNameChar(source[j])) j++;
      if (source[j] !== '}') return { reason: 'expansion' };
      out.push(`${MARKER}${names.length}__`);
      names.push(source.slice(i + 2, j));
      i = j + 1;
      continue;
    }
    if (isNameStart(next)) {
      let j = i + 1;
      while (isNameChar(source[j])) j++;
      out.push(`${MARKER}${names.length}__`);
      names.push(source.slice(i + 1, j));
      i = j;
      continue;
    }
    // `$(`, `$1`, `$@`, `$?`, a bare `$`: left for the lexer, which refuses it.
    out.push(c);
    i++;
  }
  return { text: out.join(''), names };
}

/**
 * A credential-named variable: an underscore-separated name with a secret
 * word in it, unless its last part says it holds something else (a URL,
 * a file path, an id). Case-insensitive. Names only; no value is read.
 */
const SECRET_PARTS: ReadonlySet<string> = new Set([
  'TOKEN', 'TOKENS', 'SECRET', 'SECRETS', 'PASSWORD', 'PASSWD', 'PASS', 'PASSPHRASE',
  'APIKEY', 'KEY', 'PAT', 'CREDENTIAL', 'CREDENTIALS', 'CREDS', 'AUTH', 'BEARER',
  'COOKIE', 'PRIVATEKEY',
]);
const NON_SECRET_LAST: ReadonlySet<string> = new Set([
  'URL', 'URI', 'ENDPOINT', 'HOST', 'PATH', 'FILE', 'DIR', 'ID', 'NAME', 'TYPE',
  'LEN', 'LENGTH', 'TTL', 'EXPIRY', 'EXPIRES', 'HEADER', 'PREFIX', 'SCOPE', 'SCOPES',
]);

/**
 * A part that ends in one of these (after any trailing digits) is a secret
 * even when glued to a prefix: `GITHUBTOKEN`, `APITOKEN`, `SECRETKEY`.
 * Short words (`PAT`, `KEY`, `PASS`, `AUTH`) are matched whole only, so
 * `COMPAT`, `MONKEY`, `BYPASS` and `OAUTH` stay non-secret.
 */
const SECRET_SUFFIX_RE = /(TOKEN|TOKENS|SECRET|SECRETS|PASSWORD|PASSWD|PASSPHRASE|APIKEY|SECRETKEY|PRIVATEKEY|CREDENTIALS?)$/;

export function isCredentialName(name: string): boolean {
  // camelCase / PascalCase boundaries count as separators: `ghToken`, `apiKey`.
  const parts = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toUpperCase().split('_').filter(p => p.length > 0);
  if (parts.length === 0) return false;
  if (parts.length > 1 && NON_SECRET_LAST.has(parts[parts.length - 1]!)) return false;
  return parts.some(p => {
    const bare = p.replace(/\d+$/, '');
    return SECRET_PARTS.has(bare) || SECRET_SUFFIX_RE.test(bare);
  });
}

/**
 * Options of each sink that take a value in the NEXT word (or, for a short
 * option, the rest of its cluster). Any other option takes none. An unknown
 * value-taking option makes its value look like an operand: a known gap, and
 * on the safe side for a shadow record (it can only add an effect).
 */
const SHORT_WITH_VALUE: Record<ShadowSink, string> = {
  curl: 'AbCcDdEeFHhKmoPQrTtUuwXxYyz',
  wget: 'aABDeIilOoPQTtUwX',
};
const LONG_URL: Record<ShadowSink, ReadonlySet<string>> = {
  curl: new Set(['--url']),
  wget: new Set([]),
};
const LONG_WITH_VALUE: Record<ShadowSink, ReadonlySet<string>> = {
  curl: new Set([
    '--abstract-unix-socket', '--alt-svc', '--aws-sigv4', '--cacert', '--capath', '--cert', '--cert-type',
    '--ciphers', '--config', '--connect-timeout', '--connect-to', '--continue-at', '--cookie', '--cookie-jar',
    '--data', '--data-ascii', '--data-binary', '--data-raw', '--data-urlencode', '--dns-servers', '--doh-url',
    '--dump-header', '--etag-compare', '--etag-save', '--expect100-timeout', '--form', '--form-string',
    '--ftp-account', '--ftp-port', '--header', '--hostpubmd5', '--interface', '--json', '--keepalive-time',
    '--key', '--key-type', '--limit-rate', '--local-port', '--max-filesize', '--max-redirs', '--max-time',
    '--netrc-file', '--noproxy', '--oauth2-bearer', '--output', '--output-dir', '--pass', '--proxy',
    '--proxy-header', '--proxy-user', '--quote', '--range', '--referer', '--request', '--request-target',
    '--resolve', '--retry', '--retry-delay', '--retry-max-time', '--trace', '--trace-ascii', '--unix-socket',
    '--upload-file', '--user', '--user-agent', '--variable', '--write-out',
  ]),
  wget: new Set([
    '--append-output', '--base', '--bind-address', '--ca-certificate', '--certificate', '--config',
    '--directory-prefix', '--domains', '--execute', '--header', '--http-password', '--http-user',
    '--input-file', '--load-cookies', '--output-document', '--output-file', '--password', '--post-data',
    '--post-file', '--private-key', '--proxy-password', '--proxy-user', '--quota', '--referer',
    '--save-cookies', '--timeout', '--tries', '--user', '--user-agent', '--wait',
  ]),
};

const wordText = (w: WordToken): string => w.segments.map(s => s.text).join('');

/**
 * Command words that run another command given in later words or in a string
 * argument. The mapper does not unwrap them: a statement led by one is
 * `unresolved` (`wrapper`), never a clean `resolved`. A bare `time` is refused
 * earlier by the lexer (reserved word), but a quoted or path-qualified one
 * (`/usr/bin/time`) reaches this set, so `time` stays.
 */
const WRAPPERS: ReadonlySet<string> = new Set([
  'sudo', 'doas', 'su', 'runuser', 'env', 'timeout', 'nohup', 'nice', 'ionice', 'stdbuf', 'setsid',
  'chroot', 'command', 'builtin', 'exec', 'eval', 'xargs', 'time', 'watch', 'unbuffer', 'flock',
  'strace', 'ltrace', 'torsocks', 'proxychains', 'proxychains4', 'busybox', 'parallel',
  'bash', 'sh', 'zsh', 'dash', 'ksh', 'mksh', 'ash', 'fish', 'tcsh', 'csh', 'rbash',
  'ssh', 'nsenter', 'unshare', 'systemd-run', 'firejail', 'script', 'taskset', 'chrt', 'cgexec', 'sg',
  'pkexec', 'caffeinate', 'dbus-launch', 'source', '.', 'trap',
]);

/** Run a command given after `-exec`-style options (`find`, `fd`). */
const EXEC_OPTION_RUNNERS: ReadonlySet<string> = new Set(['find', 'fd', 'fdfind']);
const EXEC_OPTIONS: ReadonlySet<string> = new Set([
  '-exec', '-execdir', '-ok', '-okdir', '-x', '-X', '--exec', '--exec-batch',
]);

/**
 * Interpreters whose one-liner forms (`python -c`, `node -e`, `perl -ne`,
 * `ruby -e`, `php -r`, ...) carry a program in a string argument.
 */
const INTERPRETER_RE = /^(python[0-9.]*|pypy[0-9.]*|node|nodejs|bun|deno|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|luajit|Rscript|osascript|pwsh|powershell|tclsh|awk|gawk|mawk|nawk)$/;
const INTERPRETER_SHORT_CODE = /[ceErp]/;
const INTERPRETER_LONG_CODE: ReadonlySet<string> = new Set(['--eval', '--print', '--command', '-Command', '-command', 'eval']);

/** Network clients the mapper does not model: never a clean `resolved`. */
const UNMODELLED_CLIENTS: ReadonlySet<string> = new Set([
  'http', 'https', 'xh', 'xhs', 'aria2c', 'nc', 'ncat', 'netcat', 'socat',
]);

const baseName = (command: string): string => command.slice(command.lastIndexOf('/') + 1);

function isWrapper(command: string, args: string[]): boolean {
  const base = baseName(command);
  if (WRAPPERS.has(base)) return true;
  if (EXEC_OPTION_RUNNERS.has(base)) return args.some(a => EXEC_OPTIONS.has(a.split('=')[0]!));
  if (INTERPRETER_RE.test(base)) {
    // `awk` runs `system()` / pipes in its program operand: always a wrapper.
    if (/awk$/.test(base)) return true;
    return args.some(a => INTERPRETER_LONG_CODE.has(a.split('=')[0]!)
      || (a.startsWith('-') && !a.startsWith('--') && INTERPRETER_SHORT_CODE.test(a.slice(1))));
  }
  return false;
}

function sinkOf(command: string): ShadowSink | null {
  const base = command.slice(command.lastIndexOf('/') + 1);
  return base === 'curl' || base === 'wget' ? base : null;
}

/** Indices of placeholders in a word, mapped back to their variable names. */
function namesIn(text: string, names: string[]): string[] {
  const found: string[] = [];
  for (const m of text.matchAll(PLACEHOLDER_RE)) {
    const name = names[Number(m[1])];
    if (name !== undefined) found.push(name);
  }
  return found;
}

/**
 * Options that take the URL, or build it, from somewhere other than an argv
 * operand: a statement with any of them is `sink-indirect-url`.
 *   curl -G/--get        moves -d data into the query string
 *   curl --url-query     appends to the query string
 *   curl -K/--config     reads `url = ...` from a file or stdin
 *   curl --variable, --expand-*   curl's own variable expansion (no shell `$`)
 *   wget -i/--input-file reads URLs from a file or stdin
 *   wget -B/--base       resolves relative input URLs against a base
 *   wget -e/--execute, --config   wgetrc commands (`input = ...`, `base = ...`)
 */
const SHORT_INDIRECT: Record<ShadowSink, string> = { curl: 'GK', wget: 'iBe' };
const LONG_INDIRECT: Record<ShadowSink, readonly string[]> = {
  curl: ['--get', '--url-query', '--config', '--variable'],
  wget: ['--input-file', '--base', '--execute', '--config'],
};

/**
 * True when a long option names an indirect option. getopt_long (wget) and
 * some curl builds accept an unambiguous prefix, so a prefix of at least six
 * characters (`--conf`, `--inpu`t) that is not itself a known option also
 * counts. Over-matching only makes the record `unresolved`.
 */
function isIndirectLong(sink: ShadowSink, name: string): boolean {
  if (sink === 'curl' && name.startsWith('--expand-')) return true;
  for (const full of LONG_INDIRECT[sink]) {
    if (name === full) return true;
    if (name.length >= 6 && full.startsWith(name) && !LONG_URL[sink].has(name) && !LONG_WITH_VALUE[sink].has(name)) return true;
  }
  return false;
}

/** The URL operands of one sink statement, as word texts, or `indirect`. */
function urlOperands(sink: ShadowSink, args: string[]): string[] | 'indirect' {
  const urls: string[] = [];
  let expectValue = false;
  let expectUrl = false;
  let positional = false;
  for (const a of args) {
    if (expectUrl) { urls.push(a); expectUrl = false; continue; }
    if (expectValue) { expectValue = false; continue; }
    if (positional || a === '-' || !a.startsWith('-')) { urls.push(a); continue; }
    if (a === '--') { positional = true; continue; }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq >= 0 ? a.slice(0, eq) : a;
      if (isIndirectLong(sink, name)) return 'indirect';
      if (LONG_URL[sink].has(name)) {
        if (eq >= 0) urls.push(a.slice(eq + 1));
        else expectUrl = true;
      } else if (LONG_WITH_VALUE[sink].has(name) && eq < 0) {
        expectValue = true;
      }
      continue;
    }
    // A short-option cluster (`-sG`, `-sK -`): an indirect letter anywhere
    // before the value starts makes the statement indirect; the first
    // value-taking letter takes the rest of the cluster, or the next word
    // when it is the last letter.
    for (let k = 1; k < a.length; k++) {
      if (SHORT_INDIRECT[sink].includes(a[k]!)) return 'indirect';
      if (SHORT_WITH_VALUE[sink].includes(a[k]!)) {
        if (k === a.length - 1) expectValue = true;
        break;
      }
    }
  }
  return urls;
}

const isStatementBreak = (t: Token): boolean =>
  t.kind === 'operator' && t.operator !== 'redirect-in' && t.operator !== 'redirect-out' && t.operator !== 'redirect-append';

/**
 * Map one exec command to its shadow observation. Pure, synchronous,
 * bounded: the pre-pass and the lexer each read the source once, and every
 * later loop is over the token list. Never throws on string input.
 */
export function shadowEffectsForCommand(command: string): ShadowEffectsObservation {
  const base = { model: SHADOW_EFFECTS_MODEL } as const;
  if (command.length > SHADOW_MAX_COMMAND_LENGTH) return { ...base, outcome: 'skipped', effects: [] };
  const pre = placeholderPrepass(command);
  if ('reason' in pre) return { ...base, outcome: 'unresolved', reason: pre.reason, effects: [] };
  const lexed = lex(pre.text);
  if (lexed.kind === 'unresolved') return { ...base, outcome: 'unresolved', reason: lexed.reason, effects: [] };

  // Split into statements first: the indirection check needs every name the
  // command assigns before it reads any sink URL.
  const statements: WordToken[][] = [[]];
  for (const t of lexed.tokens) {
    if (t.kind === 'word') statements[statements.length - 1]!.push(t);
    else if (isStatementBreak(t)) statements.push([]);
  }

  const assigned = scanAssignments(statements, pre.names);
  const effects: ShadowEffect[] = [];
  const seen = new Set<string>();
  /** Records the statement's effects; returns a reason when it cannot be described. */
  const flush = (words: WordToken[]): ShadowUnresolvedReason | null => {
    for (const w of words) {
      // `$X=y` is a command word in the shell, not an assignment; the lexer
      // cannot tell, so the statement is not described.
      if (w.role === 'assignment' && (w.assignmentName ?? '').includes(MARKER)) return 'expansion';
    }
    const cmd = words.find(w => w.role === 'command');
    if (!cmd) return null;
    const cmdText = wordText(cmd);
    // The executable itself comes from an expansion: unknown, never a clean
    // `resolved`. Checked before the wrapper and sink lookups.
    if (cmdText.includes(MARKER)) return 'dynamic-command';
    const args = words.filter(w => w.role === 'argument' && w.span.start > cmd.span.start).map(wordText);
    if (isWrapper(cmdText, args)) return 'wrapper';
    if (UNMODELLED_CLIENTS.has(baseName(cmdText))) return 'unmodelled-sink';
    const sink = sinkOf(cmdText);
    if (!sink) return null;
    // A value assigned in this command may carry a credential under another
    // name; the mapper does not track values, so it does not guess.
    if (assigned.credentialValue) return 'indirection';
    const urls = urlOperands(sink, args);
    if (urls === 'indirect') return 'sink-indirect-url';
    for (const url of urls) {
      const refs = namesIn(url, pre.names);
      if (refs.some(n => assigned.names.has(n))) return 'indirection';
      if (!refs.some(isCredentialName)) continue;
      const key = `${sink}/url`;
      if (seen.has(key) || effects.length >= SHADOW_MAX_EFFECTS) continue;
      seen.add(key);
      effects.push({ kind: 'env-credential-egress', sink, position: 'url' });
    }
    return null;
  };
  for (const s of statements) {
    const reason = flush(s);
    if (reason) return { ...base, outcome: 'unresolved', reason, effects: [] };
  }
  return { ...base, outcome: 'resolved', effects };
}

/** Builtins whose name-like arguments assign (or, for `read`, fill) a variable. */
const ASSIGNING_BUILTINS: ReadonlySet<string> = new Set([
  'export', 'declare', 'typeset', 'local', 'readonly', 'let', 'read', 'mapfile', 'readarray', 'getopts',
]);
const NAME_ARG_RE = /^([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?=|$)/;

interface Assignments {
  /** Every variable name the command assigns, by any of the forms above. */
  names: Set<string>;
  /**
   * Some assignment's value (or a `printf -v` statement) references a
   * credential name, or a builtin assigns through a dynamic name.
   */
  credentialValue: boolean;
}

/**
 * Conservative, name-level scan of what the command assigns: prefix and bare
 * `VAR=...` words, `export`/`declare`/`typeset`/`local`/`readonly`/`let`
 * arguments, `read`/`mapfile`/`readarray`/`getopts` names, and `printf -v`.
 * No value is evaluated and nothing is tracked through a value: this only
 * decides whether a sink URL might carry something the mapper did not see.
 */
function scanAssignments(statements: WordToken[][], names: string[]): Assignments {
  const out: Assignments = { names: new Set(), credentialValue: false };
  const valueHasCredential = (text: string): boolean => namesIn(text, names).some(isCredentialName);
  for (const words of statements) {
    for (const w of words) {
      if (w.role !== 'assignment') continue;
      if (w.assignmentName !== undefined) out.names.add(w.assignmentName.replace(/\[.*$/, '').replace(/\+$/, ''));
      const text = wordText(w);
      if (valueHasCredential(text.slice(text.indexOf('=') + 1))) out.credentialValue = true;
    }
    const cmd = words.find(w => w.role === 'command');
    if (!cmd) continue;
    const base = baseName(wordText(cmd));
    const args = words.filter(w => w.role === 'argument' && w.span.start > cmd.span.start).map(wordText);
    if (base === 'printf') {
      for (let k = 0; k < args.length; k++) {
        const a = args[k]!;
        if (a === '-v' && args[k + 1] !== undefined) out.names.add(args[k + 1]!.replace(/\[.*$/, ''));
        else if (a.startsWith('-v') && a.length > 2) out.names.add(a.slice(2).replace(/\[.*$/, ''));
        else continue;
        // Any credential in the statement, or a dynamic target name.
        if (args.some(valueHasCredential) || (args[k] === '-v' ? args[k + 1]! : a).includes(MARKER)) out.credentialValue = true;
      }
      continue;
    }
    if (!ASSIGNING_BUILTINS.has(base)) continue;
    const fills = base === 'read' || base === 'mapfile' || base === 'readarray' || base === 'getopts';
    for (const a of args) {
      if (a.startsWith('-') || a.startsWith('+')) continue;
      const eq = a.indexOf('=');
      if ((eq >= 0 ? a.slice(0, eq) : a).includes(MARKER)) {
        // A name that is itself an expansion (`export $X=...`, `read "$N"`):
        // what it assigns is unknown, so treat it as possibly a credential.
        // (A `read -p "...$X"` prompt lands here too: conservative.)
        out.credentialValue = true;
        continue;
      }
      const m = NAME_ARG_RE.exec(a);
      if (!m) continue;
      out.names.add(m[1]!);
      if (m[3] !== '' && !fills && valueHasCredential(a.slice(eq + 1))) out.credentialValue = true;
    }
  }
  return out;
}
