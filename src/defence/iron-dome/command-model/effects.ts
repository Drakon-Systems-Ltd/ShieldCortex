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
  | 'dynamic-command';

export interface ShadowEffectsObservation {
  model: typeof SHADOW_EFFECTS_MODEL;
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

export function isCredentialName(name: string): boolean {
  const parts = name.toUpperCase().split('_').filter(p => p.length > 0);
  if (parts.length === 0) return false;
  if (parts.length > 1 && NON_SECRET_LAST.has(parts[parts.length - 1]!)) return false;
  return parts.some(p => SECRET_PARTS.has(p));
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
  'bash', 'sh', 'zsh', 'dash', 'ksh', 'mksh', 'ash', 'fish',
]);

function isWrapper(command: string): boolean {
  return WRAPPERS.has(command.slice(command.lastIndexOf('/') + 1));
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

/** The URL operands of one sink statement, as word texts. */
function urlOperands(sink: ShadowSink, args: string[]): string[] {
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
      if (LONG_URL[sink].has(name)) {
        if (eq >= 0) urls.push(a.slice(eq + 1));
        else expectUrl = true;
      } else if (LONG_WITH_VALUE[sink].has(name) && eq < 0) {
        expectValue = true;
      }
      continue;
    }
    // A short-option cluster: the first value-taking letter takes the rest of
    // the cluster, or the next word when it is the last letter.
    for (let k = 1; k < a.length; k++) {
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

  const effects: ShadowEffect[] = [];
  const seen = new Set<string>();
  let statement: WordToken[] = [];
  /** Records the statement's effects; returns a reason when it cannot be described. */
  const flush = (): ShadowUnresolvedReason | null => {
    const words = statement;
    statement = [];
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
    if (isWrapper(cmdText)) return 'wrapper';
    const sink = sinkOf(cmdText);
    if (!sink) return null;
    const args = words.filter(w => w.role === 'argument' && w.span.start > cmd.span.start).map(wordText);
    for (const url of urlOperands(sink, args)) {
      if (!namesIn(url, pre.names).some(isCredentialName)) continue;
      const key = `${sink}/url`;
      if (seen.has(key) || effects.length >= SHADOW_MAX_EFFECTS) continue;
      seen.add(key);
      effects.push({ kind: 'env-credential-egress', sink, position: 'url' });
    }
    return null;
  };
  for (const t of lexed.tokens) {
    if (t.kind === 'word') statement.push(t);
    else if (isStatementBreak(t)) {
      const reason = flush();
      if (reason) return { ...base, outcome: 'unresolved', reason, effects: [] };
    }
  }
  const reason = flush();
  if (reason) return { ...base, outcome: 'unresolved', reason, effects: [] };
  return { ...base, outcome: 'resolved', effects };
}
