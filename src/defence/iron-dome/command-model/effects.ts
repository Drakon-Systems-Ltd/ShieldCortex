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
 *   - source already containing the placeholder marker, or the legacy
 *     `__scph` marker text                        -> `placeholder-collision`
 *     (defence in depth only: the marker is delimited by U+0001, a C0 control
 *     the pre-pass refuses everywhere in the source, so no literal text, after
 *     any quoting, escaping or joining of word segments, can ever read as a
 *     placeholder; see `MARKER`)
 *   - compound grammar, comments, reserved words  -> `compound-grammar` (lexer)
 *   - a backslash-newline continuation outside single quotes
 *                                                 -> `continuation`
 *     (the pre-pass reads names before the shell would join the lines, so a
 *     name split across a continuation would be recorded partially)
 *   - a statement whose command word is a known wrapper or executor
 *     (`sudo`, `env`, `timeout`, `xargs`, `sshpass`, `wget2`, `bash -c`, `find -exec`,
 *     `fd -x` (also in a short cluster), `docker`/`podman exec|run`,
 *     `kubectl exec|run|debug`, `ip netns exec`, `mapfile -C`, `npx`,
 *     `uv`/`poetry`/`pipenv run`, `npm exec`, `pnpm`/`yarn exec|dlx`,
 *     `bundle exec`, `direnv exec`, `nix-shell`, `nix run`, `xvfb-run`,
 *     `valgrind`, `entr`, `setarch` (and its `linux32`/`linux64`/`i386`/
 *     `x86_64` links), `gosu`, `su-exec`, `trickle`, `chronic`,
 *     `dbus-run-session`, `runcon`, `cpulimit`,
 *     `alias`, `shopt`, `enable`, `hash` (they redefine
 *     what a later `curl` word runs), an interpreter with a code option in its own
 *     option region (`python -c`, `node -e`, `php -R`, ...), or an
 *     interpreter reading its program from stdin (`python3 -`, a bare `node`
 *     with no script operand))                      -> `wrapper`
 *     (the real client is a later word or a string the mapper does not read;
 *     taking the wrapper as the command would report a false clean record)
 *   - GENERAL RULE: an expansion placeholder in a position that decides
 *     option, argument or script parsing makes the statement unresolved:
 *       - any argument of `find`, `fd`/`fdfind`, `ip`, `mapfile`/`readarray`,
 *         or of a subcommand runner (`docker`/`podman`/`nerdctl`,
 *         `kubectl`/`oc`, `uv`, `poetry`, `pipenv`, `npm`, `pnpm`, `yarn`,
 *         `bundle`, `direnv`, `nix`) that holds an expansion
 *         (`find . $X curl`, `docker $X box curl`, `npm $X -- curl`)
 *                                                 -> `wrapper`
 *       - an interpreter word holding an expansion before a literal script
 *         operand (`python3 $X`, `python3 -$X`, `node "$SCRIPT"`)
 *                                                 -> `wrapper`
 *       - a curl/wget short-option word with an expansion in letter position
 *         (`-$X`, `-s$X`, `-q$X`)                -> `indirection`
 *       - ARGV-SHAPE RULE: in a curl/wget statement, any argument word whose
 *         expansion can change how many argv words there are or which word
 *         an option consumes:
 *           (a) a placeholder that is the entire attached value of a short
 *               or long option, quoted or not (`-o$X`, `-o"$X"`,
 *               `--output=$X`, `--header=$H`): it can be empty, and the
 *               client then takes the NEXT word as the value;
 *           (b) any unquoted expansion anywhere in a word (URL operand
 *               `https://h/$X`, option value `-o out$X`, `-oout$X`): it can
 *               field-split (`X='x -K cfg'`)
 *                                                 -> `indirection`
 *         Firing exception: a word in a URL operand or URL-option value slot
 *         that names a credential is still recorded as an effect. A quoted
 *         placeholder beside a non-empty literal is one fixed word and stays
 *         quiet (`-H "Bearer $GITHUB_TOKEN"`, `-o "out-$X.txt"`).
 *   - a statement whose command word holds any expansion placeholder (`$X`,
 *     `${X}`, `/bin/$X`, `cu$X`; in any statement, after prefix assignments)
 *                                                 -> `dynamic-command`
 *     (the executable is only known at run time, so neither an effect nor
 *     its absence can be read from the statement)
 *   - a curl/wget statement whose URL can come from somewhere other than an
 *     argv operand: curl `-G`/`--get`, `--url-query`, `-K`/`--config`,
 *     `--variable`, any `--expand-*`, a URL operand or `--url` value starting
 *     with `@`; wget `-i`/`--input-file`, `--input-metalink`, `-B`/`--base`,
 *     `-e`/`--execute`, `--config`; any strict prefix with three or more
 *     characters after `--` of one of those long options; ANY curl/wget long
 *     option not in the mapper's known tables (an unknown option is never
 *     guessed to be harmless); a command that assigns `CURL_HOME`,
 *     `XDG_CONFIG_HOME`, `HOME`, `WGETRC` or `SYSTEM_WGETRC` (they choose a
 *     config file that can hold `url =` / `input =`); or a command that
 *     assigns `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`
 *     or `DYLD_LIBRARY_PATH` (prefix, plain or `export`: they choose which
 *     binary or library code the `curl`/`wget` word runs)
 *                                                 -> `sink-indirect-url`
 *   - a variable assigned in the same command (`VAR=...`, `export`,
 *     `declare`, `typeset`, `local`, `readonly`, `read`, `printf -v`,
 *     `wait -p`) and
 *     referenced in a sink URL, or an assignment whose value references a
 *     credential-named variable while any sink is present
 *                                                 -> `indirection`
 *     (conservative: no taint tracking, just "the URL may carry a value the
 *     mapper did not see")
 *   - also `indirection`, whenever a sink is present: a destination the scan
 *     cannot read (`read -aNAME` and other attached or unknown `read` /
 *     `mapfile` options, a `declare`/`typeset`/`local -n` nameref); a sink
 *     URL referencing a shell-set variable (`REPLY`, `MAPFILE`, `OPTARG`,
 *     `OPTIND`, `$_`, `PWD`, `OLDPWD`, `DIRSTACK`, `BASH_REMATCH`, `COPROC`,
 *     ...); and a sink argument word that begins with an expansion (it could
 *     become an option, an `@file` URL, or shift which word an option
 *     consumes), and a `--url` value, separate or attached (`--url=$T`),
 *     that begins with an expansion naming no credential (it could be
 *     `@file`). A leading-expansion word that itself references a
 *     credential name in operand position is still recorded as an effect
 *     (over-claiming an effect is the safe side); a quoted leading expansion
 *     in an option's value slot is one word and is skipped.
 *   - a network client the mapper does not model (`http`/`https` (HTTPie),
 *     `xh`, `curlie`, `aria2c`, `nc`, `ncat`, `netcat`, `socat`, `telnet`,
 *     `ftp`, `sftp`, `scp`, `rsync`, `lwp-request`/`GET`/`POST`/`HEAD`,
 *     `openssl s_client`, and the DNS / ICMP clients `dig`, `nslookup`,
 *     `host`, `ping`)                               -> `unmodelled-sink`
 *
 * WHAT `resolved` MEANS. `outcome: 'resolved'` with `effects: []` means only:
 * "no modelled curl/wget argv statement has a credential-named reference in a
 * URL operand". It is NOT a proof of no credential egress. The mapper reads
 * names, not values (a credential under a non-credential name is invisible);
 * the wrapper and unmodelled-client lists are denylists, so a command word
 * outside them (a script, an alias, a function, a binary not listed) reads as
 * "no modelled sink". Only URL operands count: a credential in the value of
 * a curl option that names another URL curl contacts (`--doh-url`, `-x` /
 * `--proxy`, `--preproxy`), like one in a header or `-u` value, is skipped
 * as an ordinary option value and is NOT recorded. A Phase 2 consumer must
 * not score `resolved []` as an absence proof.
 *
 * KNOWN LIMITS. The 1A lexer refuses fd-duplicating redirects (`2>&1`, `&>`,
 * `>&2`, `|&`) as compound grammar, so commands ending in `2>&1`, which are
 * common, are `unresolved` (`compound-grammar`). Safe direction, but it keeps
 * the shadow resolved rate low; read Phase 2 metrics with that in mind.
 * Not modelled, so not ruled out by a `resolved` record:
 *   - the default `~/.curlrc` / `~/.wgetrc` (and `/etc/wgetrc`): a config file
 *     the command never names can still hold `url =` / `input =`;
 *   - egress through DNS labels or other protocols by a binary outside the
 *     lists above (git remotes, custom tools);
 *   - egress by a shell redirect to bash's network pseudo-files
 *     (`echo "$GITHUB_TOKEN" > /dev/tcp/host/80`, `/dev/udp/host/53`): there
 *     is no curl/wget statement, so such a command reads `resolved []`;
 *   - a path-qualified command word is read by its base name: `./curl`,
 *     `/tmp/x/curl` or `/tmp/x/wget` are modelled as curl/wget even though
 *     they may be any binary;
 *   - a word that names a credential in a URL operand or URL-option value
 *     slot is recorded as an effect even when it is unquoted and could
 *     field-split; the record over-claims rather than reports `resolved []`;
 *   - redefinition of `curl`/`wget` outside the command (an alias, function,
 *     hashed path or `PATH` set by the shell profile or an earlier command):
 *     only redefinitions written in the same command are caught;
 *   - interpreter option regions are parsed with small per-interpreter
 *     tables; an unlisted value-taking option can end the region early.
 *
 * PAYLOAD. Enums only. No command text, no variable name, no URL, no host,
 * no span offset and no hash ever enters the record.
 */
import { lex, type Token, type WordToken } from './lexer.js';
import type { UnresolvedReason } from './ast.js';
import { UNKNOWN_PART, hostOfUrl } from '../destination-host.js';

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
   * `resolved`: every statement lexed and no rule in the module header made
   * the record unresolved; it does NOT mean every effect of the command was
   * read. With `effects: []` it means only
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

/**
 * Placeholder pieces are `\u0001scph<n>\u0001`. U+0001 is a C0 control the
 * pre-pass refuses anywhere in the source (bare, quoted or escaped), and the
 * 1A lexer copies it through unchanged inside bare and double-quoted
 * segments, so every U+0001 in a lexed word came from the pre-pass. No
 * literal text, however its segments are quoted, escaped or joined
 * (`'__sc''ph9'"$T"`, `\_\_scph0__`), can therefore form or complete a
 * placeholder, and a match on joined word text is always a genuine one.
 * (A `__scph<n>__` marker made of printable text could be assembled across
 * adjacent literal segments and consume the start of a genuine placeholder.)
 */
const MARKER_DELIM = '\u0001';
const MARKER = `${MARKER_DELIM}scph`;
const PLACEHOLDER_RE = /\u0001scph(\d+)\u0001/g;
/** The pre-round-5 printable marker text: still refused in source, as defence in depth. */
const LEGACY_MARKER_TEXT = '__scph';
const placeholder = (index: number): string => `${MARKER}${index}${MARKER_DELIM}`;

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
  if (source.includes(MARKER) || source.includes(LEGACY_MARKER_TEXT)) return { reason: 'placeholder-collision' };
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
      out.push(placeholder(names.length));
      names.push(source.slice(i + 2, j));
      i = j + 1;
      continue;
    }
    if (isNameStart(next)) {
      let j = i + 1;
      while (isNameChar(source[j])) j++;
      out.push(placeholder(names.length));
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

/** `part` without its trailing digits: one reverse scan (no regex backtracking
 *  on the synchronous guard path). */
function withoutTrailingDigits(part: string): string {
  let end = part.length;
  while (end > 0 && part.charCodeAt(end - 1) >= 48 && part.charCodeAt(end - 1) <= 57) end--;
  return part.slice(0, end);
}

export function isCredentialName(name: string): boolean {
  // camelCase / PascalCase boundaries count as separators: `ghToken`, `apiKey`.
  const parts = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toUpperCase().split('_').filter(p => p.length > 0);
  if (parts.length === 0) return false;
  if (parts.length > 1 && NON_SECRET_LAST.has(parts[parts.length - 1]!)) return false;
  return parts.some(p => {
    const bare = withoutTrailingDigits(p);
    return SECRET_PARTS.has(bare) || SECRET_SUFFIX_RE.test(bare);
  });
}


/**
 * Options of each sink that take a value in the NEXT word (or, for a short
 * option, the rest of its cluster). A long option in none of the long tables
 * below is not guessed: the statement is `sink-indirect-url`. An unknown
 * SHORT value-taking letter makes its value look like an operand: a known
 * gap, on the safe side for a shadow record (it can only add an effect).
 */
export const SHORT_WITH_VALUE: Record<ShadowSink, string> = {
  curl: 'AbCcDdEeFHhKmoPQrTtUuwXxYyz',
  wget: 'aABDeIilOoPQRTtUwX',
};
/** Long options whose value is a URL-position operand (`--request-target` is sent as the request path). */
const LONG_URL: Record<ShadowSink, ReadonlySet<string>> = {
  curl: new Set(['--url', '--request-target']),
  wget: new Set([]),
};
export const LONG_WITH_VALUE: Record<ShadowSink, ReadonlySet<string>> = {
  curl: new Set([
    '--abstract-unix-socket', '--alt-svc', '--aws-sigv4', '--cacert', '--capath', '--cert', '--cert-type',
    '--ciphers', '--config', '--connect-timeout', '--connect-to', '--continue-at', '--cookie', '--cookie-jar',
    '--create-file-mode', '--crlfile', '--curves', '--data', '--data-ascii', '--data-binary', '--data-raw',
    '--data-urlencode', '--delegation', '--dns-interface', '--dns-ipv4-addr', '--dns-ipv6-addr', '--dns-servers',
    '--doh-url', '--dump-header', '--ech', '--engine', '--etag-compare', '--etag-save', '--expect100-timeout',
    '--form', '--form-string', '--ftp-account', '--ftp-alternative-to-user', '--ftp-method', '--ftp-port',
    '--happy-eyeballs-timeout-ms', '--header', '--hostpubmd5', '--hostpubsha256', '--hsts', '--interface',
    '--ip-tos', '--json', '--keepalive-time', '--key', '--key-type', '--krb', '--limit-rate', '--local-port',
    '--login-options', '--mail-auth', '--mail-from', '--mail-rcpt', '--max-filesize', '--max-redirs',
    '--max-time', '--netrc-file', '--noproxy', '--oauth2-bearer', '--output', '--output-dir', '--parallel-max',
    '--pass', '--pinnedpubkey', '--preproxy', '--proto', '--proto-default', '--proto-redir', '--proxy',
    '--proxy-cacert', '--proxy-cert', '--proxy-header', '--proxy-key', '--proxy-user', '--quote', '--range',
    '--rate', '--referer', '--request', '--resolve', '--retry', '--retry-delay', '--retry-max-time',
    '--sasl-authzid', '--socks4', '--socks4a', '--socks5', '--socks5-hostname', '--speed-limit',
    '--speed-time', '--stderr', '--time-cond', '--tls-max', '--tls13-ciphers', '--trace', '--trace-ascii',
    '--trace-config', '--unix-socket', '--upload-file', '--user', '--user-agent', '--variable', '--write-out',
  ]),
  wget: new Set([
    '--accept', '--accept-regex', '--append-output', '--base', '--bind-address', '--body-data', '--body-file',
    '--ca-certificate', '--ca-directory', '--certificate', '--certificate-type', '--compression', '--config',
    '--connect-timeout', '--cut-dirs', '--default-page', '--directory-prefix', '--dns-timeout', '--domains',
    '--exclude-directories', '--exclude-domains', '--execute', '--header', '--http-password', '--http-user',
    '--include-directories', '--input-file', '--input-metalink', '--level', '--limit-rate', '--load-cookies',
    '--local-encoding', '--max-redirect', '--method', '--output-document', '--output-file', '--password',
    '--post-data', '--post-file', '--private-key', '--private-key-type', '--progress', '--proxy-password',
    '--proxy-user', '--quota', '--read-timeout', '--referer', '--reject', '--reject-regex', '--rejected-log',
    '--remote-encoding', '--restrict-file-names', '--retry-on-http-error', '--save-cookies', '--secure-protocol',
    '--timeout', '--tries', '--user', '--user-agent', '--wait', '--waitretry',
  ]),
};
/** Long options that take no value. With the two tables above, the complete known set. */
const LONG_FLAGS: Record<ShadowSink, ReadonlySet<string>> = {
  curl: new Set([
    '--anyauth', '--append', '--basic', '--cert-status', '--compressed', '--compressed-ssh', '--create-dirs',
    '--crlf', '--digest', '--disable', '--disable-eprt', '--disable-epsv', '--fail', '--fail-early',
    '--fail-with-body', '--false-start', '--globoff', '--head', '--help', '--http0.9', '--http1.0', '--http1.1',
    '--http2', '--http2-prior-knowledge', '--http3', '--http3-only', '--ignore-content-length', '--include',
    '--insecure', '--ipv4', '--ipv6', '--junk-session-cookies', '--list-only', '--location',
    '--location-trusted', '--manual', '--negotiate', '--netrc', '--netrc-optional', '--next', '--no-buffer',
    '--no-clobber', '--no-keepalive', '--no-progress-meter', '--no-sessionid', '--ntlm', '--parallel',
    '--parallel-immediate', '--path-as-is', '--post301', '--post302', '--post303', '--progress-bar',
    '--proxy-insecure', '--proxytunnel', '--raw', '--remote-header-name', '--remote-name', '--remote-name-all',
    '--remote-time', '--remove-on-error', '--retry-all-errors', '--retry-connrefused', '--show-error', '--show-headers',
    '--silent', '--skip-existing', '--ssl', '--ssl-allow-beast', '--ssl-no-revoke', '--ssl-reqd',
    '--styled-output', '--tcp-fastopen', '--tcp-nodelay', '--tlsv1', '--tlsv1.0', '--tlsv1.1', '--tlsv1.2',
    '--tlsv1.3', '--tr-encoding', '--trace-time', '--use-ascii', '--verbose', '--version', '--xattr',
  ]),
  wget: new Set([
    '--adjust-extension', '--auth-no-challenge', '--background', '--backup-converted', '--content-disposition',
    '--continue', '--convert-links', '--debug', '--delete-after', '--force-directories', '--help',
    '--https-only', '--ignore-case', '--ignore-length', '--inet4-only', '--inet6-only', '--keep-session-cookies',
    '--mirror', '--no-cache', '--no-check-certificate', '--no-clobber', '--no-config', '--no-cookies',
    '--no-directories', '--no-dns-cache', '--no-glob', '--no-host-directories', '--no-http-keep-alive',
    '--no-iri', '--no-netrc', '--no-parent', '--no-proxy', '--no-verbose', '--page-requisites', '--quiet',
    '--random-wait', '--recursive', '--relative', '--retry-connrefused', '--server-response', '--show-progress',
    '--span-hosts', '--spider', '--timestamping', '--trust-server-names', '--verbose', '--version',
  ]),
};

const wordText = (w: WordToken): string => w.segments.map(s => s.text).join('');
const baseName = (command: string): string => command.slice(command.lastIndexOf('/') + 1);

/**
 * Command words that run another command given in later words or in a string
 * argument. The mapper does not unwrap them: a statement led by one is
 * `unresolved` (`wrapper`), never a clean `resolved`. A bare `time` is refused
 * earlier by the lexer (reserved word), but a quoted or path-qualified one
 * (`/usr/bin/time`) reaches this set, so `time` stays. `wget2` is listed here
 * too: a different client with its own options, never read as `wget`.
 */
const WRAPPERS: ReadonlySet<string> = new Set([
  'sudo', 'doas', 'su', 'runuser', 'env', 'timeout', 'nohup', 'nice', 'ionice', 'stdbuf', 'setsid',
  'chroot', 'command', 'builtin', 'exec', 'eval', 'xargs', 'time', 'watch', 'unbuffer', 'flock',
  'strace', 'ltrace', 'torsocks', 'proxychains', 'proxychains4', 'busybox', 'parallel',
  'bash', 'sh', 'zsh', 'dash', 'ksh', 'mksh', 'ash', 'fish', 'tcsh', 'csh', 'rbash',
  'ssh', 'nsenter', 'unshare', 'systemd-run', 'firejail', 'script', 'taskset', 'chrt', 'cgexec', 'sg',
  'pkexec', 'caffeinate', 'dbus-launch', 'source', '.', 'trap',
  'sshpass', 'setpriv', 'prlimit', 'chpst', 'numactl', 'faketime', 'at', 'batch', 'screen', 'tmux', 'wget2',
  'npx', 'pnpx', 'bunx', 'nix-shell', 'xvfb-run', 'valgrind', 'entr',
  'setarch', 'linux32', 'linux64', 'i386', 'x86_64', 'gosu', 'su-exec', 'trickle', 'chronic', 'dbus-run-session', 'runcon', 'cpulimit',
  // They redefine what a later `curl`/`wget` word runs (an alias, a hashed
  // path, a disabled builtin, alias expansion in scripts): never described.
  'alias', 'shopt', 'enable', 'hash',
]);

/** `find` primaries that run a command (find takes no option clusters or abbreviations). */
const FIND_EXEC: ReadonlySet<string> = new Set(['-exec', '-execdir', '-ok', '-okdir']);

/**
 * Interpreters whose one-liner forms (`python -c`, `node -e`, `perl -ne`,
 * `ruby -e`, `php -r`, ...) carry a program in a string argument.
 */
const INTERPRETER_RE = /^(python[0-9.]*|pypy[0-9.]*|node|nodejs|bun|deno|ts-node|tsx|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|luajit|Rscript|R|julia|groovy|expect|osascript|pwsh|powershell|tclsh|awk|gawk|mawk|nawk)$/;
/**
 * Short options that carry a program, across the interpreters above
 * (`-c`, `-e`, `-E`, `-r`, `-p`), plus php's per-line and begin code
 * (`-R`, `-B`; `-E` is already in the shared set). php-only, because
 * `python -B` is a common harmless flag.
 */
const interpreterCodeLetters = (base: string): string => (/^php/.test(base) ? 'ceErpRB' : 'ceErp');
const INTERPRETER_LONG_CODE: ReadonlySet<string> = new Set(['--eval', '--print', '--command', '-Command', '-command', '-EncodedCommand', 'eval']);
/** Long options that take the next word as their value, across the interpreters above. */
const INTERPRETER_LONG_VALUE: ReadonlySet<string> = new Set([
  '--require', '--import', '--loader', '--experimental-loader', '--input-type', '--conditions', '--title',
  '--check-hash-based-pycs',
]);
/**
 * Short options that take the NEXT word as their value when last in their
 * cluster, per interpreter family, so the value is not read as the script.
 */
function interpreterValueLetters(base: string): string {
  if (/^(python|pypy)/.test(base)) return 'WX';
  if (/^(node|nodejs|bun|deno|ts-node|tsx)$/.test(base)) return 'C';
  if (/^perl/.test(base)) return 'I';
  if (/^ruby/.test(base)) return 'IC';
  if (/^php/.test(base)) return 'dz';
  if (/^(lua|luajit)/.test(base)) return 'l';
  if (base === 'osascript') return 'ls';
  if (base === 'julia') return 'LJ';
  return '';
}
/** `python -m` and `php -f` name the program operand itself. */
const programOperandLetter = (base: string): string => (/^(python|pypy)/.test(base) ? 'm' : /^php/.test(base) ? 'f' : '');

/**
 * True when an interpreter statement runs a program the mapper cannot read:
 * a code option inside the interpreter's OWN option region (before the
 * script operand), a program read from stdin (`-` as the script), or no
 * script operand at all (a piped or redirected program, or a REPL).
 * Arguments after the script operand belong to the script and are ignored.
 */
function interpreterRunsInlineCode(base: string, args: string[]): boolean {
  if (/awk$/.test(base)) return true; // `system()` / pipes in the program operand
  const valueLetters = interpreterValueLetters(base);
  const operandLetter = programOperandLetter(base);
  const codeLetters = interpreterCodeLetters(base);
  for (let k = 0; k < args.length; k++) {
    const a = args[k]!;
    // Any expansion before a literal script operand (`$X`, `-$X`, `-W$X`,
    // `"$SCRIPT"`, `--opt=$X`) can turn into a code option, `-` (stdin) or a
    // different script boundary at run time: not described.
    if (a.includes(MARKER)) return true;
    if (a === '-') return true;
    if (a === '--') {
      const next = args[k + 1];
      return next === undefined || next === '-' || next.includes(MARKER);
    }
    // The first operand is the script (or a subcommand such as `deno run`).
    if (!a.startsWith('-')) return INTERPRETER_LONG_CODE.has(a);
    const name = a.split('=')[0]!;
    if (INTERPRETER_LONG_CODE.has(name)) return true;
    if (a.startsWith('--')) {
      if (INTERPRETER_LONG_VALUE.has(name) && !a.includes('=')) k++;
      continue;
    }
    // Short cluster, read letter by letter: a value-taking letter takes the
    // rest of the cluster (`-I/opt/cpe` is an include path, not `-c`), or
    // the next word when it is last.
    for (let j = 1; j < a.length; j++) {
      const c = a[j]!;
      if (codeLetters.includes(c)) return true;
      if (operandLetter && c === operandLetter) return false;
      if (valueLetters.includes(c)) {
        if (j === a.length - 1) k++;
        break;
      }
    }
  }
  return true; // no script operand: the program comes from stdin
}

/**
 * Executors whose run-a-command form is chosen by a subcommand word. Any
 * expansion in their arguments could become that subcommand or an exec
 * option, so every key here is also expansion-sensitive (see `isWrapper`).
 * A Map, not an object literal, so a command word such as `constructor` or
 * `toString` never reads an inherited property.
 */
const SUBCOMMAND_RUNNERS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ['docker', new Set(['exec', 'run'])],
  ['podman', new Set(['exec', 'run'])],
  ['nerdctl', new Set(['exec', 'run'])],
  ['kubectl', new Set(['exec', 'run', 'debug'])],
  ['oc', new Set(['exec', 'run', 'debug'])],
  ['uv', new Set(['run'])],
  ['poetry', new Set(['run'])],
  ['pipenv', new Set(['run'])],
  ['npm', new Set(['exec', 'x'])],
  ['pnpm', new Set(['exec', 'dlx'])],
  ['yarn', new Set(['exec', 'dlx'])],
  ['bundle', new Set(['exec'])],
  ['direnv', new Set(['exec'])],
  ['nix', new Set(['run', 'shell', 'develop'])],
]);
/**
 * Executors where any expansion in an argument makes the statement
 * `wrapper`: these, plus every `SUBCOMMAND_RUNNERS` key.
 */
const EXPANSION_SENSITIVE_EXECUTORS: ReadonlySet<string> = new Set([
  'find', 'fd', 'fdfind', 'ip', 'mapfile', 'readarray', ...SUBCOMMAND_RUNNERS.keys(),
]);

function isWrapper(command: string, args: string[]): boolean {
  const base = baseName(command);
  if (WRAPPERS.has(base)) return true;
  // An expansion in an executor's arguments (`find . $X curl`, `fd -$X`,
  // `docker $X box curl`, `npm $X -- curl`, `uv $X curl`, `mapfile -$X cb`)
  // can become its exec form.
  if (EXPANSION_SENSITIVE_EXECUTORS.has(base) && args.some(a => a.includes(MARKER))) return true;
  if (base === 'find') return args.some(a => FIND_EXEC.has(a));
  if (base === 'fd' || base === 'fdfind') {
    // `--exec`/`--exec-batch` (or `=value`), and `-x`/`-X` alone or in a short cluster.
    return args.some(a => (a.startsWith('--')
      ? a.split('=')[0] === '--exec' || a.split('=')[0] === '--exec-batch'
      : a.startsWith('-') && /[xX]/.test(a.slice(1))));
  }
  const subs = SUBCOMMAND_RUNNERS.get(base);
  if (subs) return args.some(a => subs.has(a));
  if (base === 'ip') return args.includes('netns') && args.includes('exec');
  // `mapfile -C callback` evaluates a string for each line read.
  if (base === 'mapfile' || base === 'readarray') return args.some(a => /^-[^-]*C/.test(a));
  if (INTERPRETER_RE.test(base)) return interpreterRunsInlineCode(base, args);
  return false;
}

/** Network clients the mapper does not model: never a clean `resolved`. */
const UNMODELLED_CLIENTS: ReadonlySet<string> = new Set([
  'http', 'https', 'xh', 'xhs', 'curlie', 'aria2c', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'ftp', 'sftp',
  'scp', 'rsync', 'lwp-request', 'GET', 'POST', 'HEAD', 'dig', 'nslookup', 'host', 'ping', 'ping6',
]);

function isUnmodelledClient(command: string, args: string[]): boolean {
  const base = baseName(command);
  if (UNMODELLED_CLIENTS.has(base)) return true;
  return base === 'openssl' && args.includes('s_client');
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
 *   wget -i/--input-file, --input-metalink   read URLs from a file or stdin
 *   wget -B/--base       resolves relative input URLs against a base
 *   wget -e/--execute, --config   wgetrc commands (`input = ...`, `base = ...`)
 */
const SHORT_INDIRECT: Record<ShadowSink, string> = { curl: 'GK', wget: 'iBe' };
/** The letters GNU Wget accepts after `-n` (`-nv`, `-nc`, `-nd`, `-nH`, `-np`). */
const WGET_N_VALUE_RE = /^[vcdHp]+$/;
const LONG_INDIRECT: Record<ShadowSink, readonly string[]> = {
  curl: ['--get', '--url-query', '--config', '--variable'],
  wget: ['--input-file', '--input-metalink', '--base', '--execute', '--config'],
};

const isKnownLong = (sink: ShadowSink, name: string): boolean =>
  LONG_URL[sink].has(name) || LONG_WITH_VALUE[sink].has(name) || LONG_FLAGS[sink].has(name);

/**
 * True when a long option may name an indirect option. getopt_long (wget)
 * and older curl builds accept an unambiguous prefix, so any strict prefix
 * with three or more characters after `--` (`--exe`, `--bas`, `--inp`;
 * `name.length >= 5` counts the `--`) that
 * is not itself a known option counts. (`--ge` is caught by the
 * unknown-option rule in `urlOperands`.) Over-matching only makes the record
 * `unresolved`.
 */
function isIndirectLong(sink: ShadowSink, name: string): boolean {
  if (sink === 'curl' && name.startsWith('--expand-')) return true;
  for (const full of LONG_INDIRECT[sink]) {
    if (name === full) return true;
    if (name.length >= 5 && full.startsWith(name) && !isKnownLong(sink, name)) return true;
  }
  return false;
}

/**
 * How a word starts: with a literal, or with an expansion placeholder that
 * is quoted (one word whatever it holds) or unquoted (it can split into
 * several words or vanish).
 */
function leadingExpansion(w: WordToken): 'none' | 'quoted' | 'unquoted' {
  const first = w.segments.find(s => s.text.length > 0);
  if (!first || !first.text.startsWith(MARKER)) return 'none';
  return first.kind === 'bare' ? 'unquoted' : 'quoted';
}

/**
 * The expansion placeholders in a word from joined-text offset `from` on:
 * how many there are, whether any is unquoted (it can field-split into
 * several argv words), and how many literal code units remain once the
 * placeholders are removed (zero means the whole piece can be empty).
 */
function expansionShape(w: WordToken, from = 0): { markers: number; unquoted: boolean; literal: number } {
  let markers = 0;
  let unquoted = false;
  let literal = 0;
  let pos = 0;
  for (const s of w.segments) {
    const start = Math.max(0, from - pos);
    pos += s.text.length;
    if (start >= s.text.length) continue;
    const part = s.text.slice(start);
    let placeholderLength = 0;
    for (const m of part.matchAll(PLACEHOLDER_RE)) {
      markers++;
      placeholderLength += m[0].length;
      if (s.kind === 'bare') unquoted = true;
    }
    literal += part.length - placeholderLength;
  }
  return { markers, unquoted, literal };
}

/**
 * True when an option's ATTACHED value (`-o$X`, `-o"$X"`, `--output=$X`,
 * `--header=$H`) decides argv shape: an unquoted placeholder can split, and
 * a value made only of placeholders can be empty, in which case the client
 * reads the next word as the value. A quoted placeholder beside a non-empty
 * literal (`-o"out-$X.txt"`, `--header="Bearer $T"`) is one fixed word.
 */
function attachedValueIsIndirect(w: WordToken, from: number): boolean {
  const shape = expansionShape(w, from);
  return shape.markers > 0 && (shape.unquoted || shape.literal === 0);
}

/**
 * The URL operands of one sink statement, as word texts, or the reason the
 * statement cannot be described.
 *
 * Argv-shape rule (round 4): in a curl/wget statement, a word whose
 * expansion placeholder can change how many argv words there are, or which
 * word an option consumes, is `indirection`: an unquoted placeholder anywhere
 * in the word (it can field-split), or a placeholder that is the entire
 * attached value of a short or long option (it can be empty). The firing
 * exception: a word in a URL operand or URL-option value slot that names a
 * credential is recorded as an effect (over-claiming is the safe side).
 */
function urlOperands(sink: ShadowSink, words: WordToken[], names: string[]): string[] | ShadowUnresolvedReason {
  const urls: string[] = [];
  let expectValue = false;
  let expectUrl = false;
  let positional = false;
  // GNU Wget stops option parsing at its first operand when POSIXLY_CORRECT
  // is set (inherited or prefixed), and permutes otherwise: an option-shaped
  // word after an operand has a different role in the two modes.
  let sawOperand = false;
  for (const w of words) {
    const a = wordText(w);
    const lead = leadingExpansion(w);
    const credential = namesIn(a, names).some(isCredentialName);
    const credentialWord = lead !== 'none' && credential;
    const splits = expansionShape(w).unquoted;
    if (expectUrl) {
      // A `--url` value from an expansion could be `@file`; an unquoted one
      // can split. One that names a credential is recorded.
      if ((lead !== 'none' || splits) && !credential) return 'indirection';
      urls.push(a);
      expectUrl = false;
      continue;
    }
    if (expectValue) {
      // A quoted value is one word whatever it holds; an unquoted expansion
      // anywhere in it can split or vanish and shift which word the option
      // consumes.
      if (splits) return 'indirection';
      expectValue = false;
      continue;
    }
    if (lead !== 'none') {
      // In option/operand position an expansion could be an option or an
      // `@file` URL. One that names a credential is recorded as a URL
      // operand (an over-claimed effect is the safe side); any other is not
      // described.
      if (!credentialWord) return 'indirection';
      urls.push(a);
      sawOperand = true;
      continue;
    }
    if (positional || a === '-' || !a.startsWith('-')) {
      // A URL operand with an unquoted expansion can split into an option
      // (`https://h/$X`, X='x -K cfg') unless it names a credential.
      if (splits && !credential) return 'indirection';
      urls.push(a);
      sawOperand = true;
      continue;
    }
    // An option word (including `--`) after a Wget operand is an option in
    // default mode and an operand in POSIX mode; which applies is not visible
    // in the statement, so the argv is not described.
    if (sink === 'wget' && sawOperand) return 'sink-indirect-url';
    if (a === '--') { positional = true; continue; }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq >= 0 ? a.slice(0, eq) : a;
      if (isIndirectLong(sink, name)) return 'sink-indirect-url';
      // An option the mapper does not know may read a URL, take a value or
      // be an abbreviation of an indirect one: never guessed.
      if (!isKnownLong(sink, name)) return 'sink-indirect-url';
      if (LONG_URL[sink].has(name)) {
        if (eq >= 0) {
          // The attached value gets the same check as the separate word: an
          // expansion that names no credential could be `@file`, be empty or
          // split (an `@` literal is caught after the loop).
          const value = a.slice(eq + 1);
          if ((value.startsWith(MARKER) || attachedValueIsIndirect(w, eq + 1))
            && !namesIn(value, names).some(isCredentialName)) return 'indirection';
          urls.push(value);
        } else expectUrl = true;
      } else if (eq >= 0) {
        // `--output=$X`, `--header=$H`: an attached value that can be empty
        // or split decides argv shape.
        if (attachedValueIsIndirect(w, eq + 1)) return 'indirection';
      } else if (LONG_WITH_VALUE[sink].has(name)) {
        expectValue = true;
      }
      continue;
    }
    // A short-option cluster (`-sG`, `-sK -`): an indirect letter anywhere
    // before the value starts makes the statement indirect; the first
    // value-taking letter takes the rest of the cluster, or the next word
    // when it is the last letter. Letters are read only up to the first
    // expansion: an expansion in letter position (`-$X`, `-s$X`) can become
    // any option at run time, so the statement is not described. After a
    // value-taking letter it is part of the attached value, which is
    // `indirection` when it can be empty or split (`-o$X`, `-o"$X"`,
    // `-oout$X`) and one fixed word otherwise (`-o"out-$X.txt"`).
    const markerAt = a.indexOf(MARKER);
    const lettersEnd = markerAt >= 0 ? markerAt : a.length;
    let valueStarted = false;
    for (let k = 1; k < lettersEnd; k++) {
      // GNU Wget's `-n` takes the rest of the cluster (or the next word) as
      // a set of compound-switch letters (`-nv`, `-nc`, `-nd`, `-nH`, `-np`).
      // Only an attached, all-literal set of those letters has known arity;
      // any other shape (`-n v`, `-nO`, `-n$X`) is not guessed.
      if (sink === 'wget' && a[k] === 'n') {
        if (!WGET_N_VALUE_RE.test(a.slice(k + 1))) return 'sink-indirect-url';
        valueStarted = true;
        break;
      }
      if (SHORT_INDIRECT[sink].includes(a[k]!)) return 'sink-indirect-url';
      if (SHORT_WITH_VALUE[sink].includes(a[k]!)) {
        if (k === a.length - 1) expectValue = true;
        else if (attachedValueIsIndirect(w, k + 1)) return 'indirection';
        valueStarted = true;
        break;
      }
    }
    if (markerAt >= 0 && !valueStarted) return 'indirection';
  }
  // curl reads a list of URLs from a file named by an `@`-prefixed URL.
  if (sink === 'curl' && urls.some(u => u.startsWith('@'))) return 'sink-indirect-url';
  return urls;
}

/**
 * Variables the shell sets without the command naming them: `read` with no
 * name fills `REPLY`, `mapfile` with none fills `MAPFILE`, `getopts` fills
 * `OPTARG`/`OPTIND`, `cd` sets `PWD`/`OLDPWD`, `$_` is the previous
 * command's last argument, `[[ =~ ]]` fills `BASH_REMATCH`, `coproc` fills
 * `COPROC`. A sink URL referencing one is `indirection`.
 */
const SHELL_SET_NAMES: ReadonlySet<string> = new Set([
  '_', 'REPLY', 'MAPFILE', 'OPTARG', 'OPTIND', 'PWD', 'OLDPWD', 'DIRSTACK', 'BASH_REMATCH', 'COPROC',
  'BASH_COMMAND', 'BASH_ARGV',
]);

/**
 * Environment variables that choose a curl/wget config file (which can hold
 * `url =` / `input =`), or, for `PATH` and the loader variables, which binary
 * or library code a `curl`/`wget` word runs (`PATH=./x curl ...`,
 * `LD_PRELOAD=./x.so curl ...`). A path-qualified `./curl` is still read as
 * curl (see KNOWN LIMITS). Assigned in the command (prefix, plain or
 * `export`) with any sink present: `sink-indirect-url`.
 */
const CONFIG_ENV_NAMES: ReadonlySet<string> = new Set([
  'CURL_HOME', 'XDG_CONFIG_HOME', 'HOME', 'WGETRC', 'SYSTEM_WGETRC', 'PATH',
  'OPENSSL_CONF', 'OPENSSL_MODULES', 'OPENSSL_ENGINES',
  'DYLD_FALLBACK_LIBRARY_PATH', 'DYLD_FRAMEWORK_PATH',
  // Dynamic-loader variables replace code inside whatever the `curl`/`wget`
  // word runs, exactly as `PATH=./x curl` replaces the binary.
  'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'GCONV_PATH', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH',
]);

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
  const configEnv = [...assigned.names].some(n => CONFIG_ENV_NAMES.has(n));
  const effects: ShadowEffect[] = [];
  const seen = new Set<string>();
  /** Records the statement's effects; returns a reason when it cannot be described. */
  const flush = (words: WordToken[]): ShadowUnresolvedReason | null => {
    for (const w of words) {
      // `$X=y` is a command word in the shell, not an assignment. The U+0001
      // marker is not a name character, so the lexer already reads it as the
      // command word (`dynamic-command`); this check stays as defence in depth.
      if (w.role === 'assignment' && (w.assignmentName ?? '').includes(MARKER)) return 'expansion';
    }
    const cmd = words.find(w => w.role === 'command');
    if (!cmd) return null;
    const cmdText = wordText(cmd);
    // The executable itself comes from an expansion: unknown, never a clean
    // `resolved`. Checked before the wrapper and sink lookups.
    if (cmdText.includes(MARKER)) return 'dynamic-command';
    const argWords = words.filter(w => w.role === 'argument' && w.span.start > cmd.span.start);
    const args = argWords.map(wordText);
    if (isWrapper(cmdText, args)) return 'wrapper';
    if (isUnmodelledClient(cmdText, args)) return 'unmodelled-sink';
    const sink = sinkOf(cmdText);
    if (!sink) return null;
    // A config file chosen through the environment can hold the URL.
    if (configEnv) return 'sink-indirect-url';
    // A value assigned in this command may carry a credential under another
    // name, or land in a variable the scan cannot name; the mapper does not
    // track values, so it does not guess.
    if (assigned.credentialValue || assigned.opaqueTarget) return 'indirection';
    const urls = urlOperands(sink, argWords, pre.names);
    if (typeof urls === 'string') return urls;
    for (const url of urls) {
      const refs = namesIn(url, pre.names);
      if (refs.some(n => assigned.names.has(n) || SHELL_SET_NAMES.has(n))) return 'indirection';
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
/** Builtins whose `-n` makes a nameref: later writes through the name land elsewhere. */
const NAMEREF_BUILTINS: ReadonlySet<string> = new Set(['declare', 'typeset', 'local']);
/**
 * `read` / `mapfile` options: flags, and value-taking letters. `read -a`
 * names the destination array. Any other letter is unknown.
 */
const FILL_FLAGS: Record<'read' | 'mapfile', string> = { read: 'ers', mapfile: 't' };
const FILL_VALUE: Record<'read' | 'mapfile', string> = { read: 'adinNptu', mapfile: 'dnOsuCc' };

interface Assignments {
  /** Every variable name the command assigns, by any of the forms above. */
  names: Set<string>;
  /** Some assignment's value (or a `printf -v` statement) references a credential name. */
  credentialValue: boolean;
  /**
   * The command writes a variable the scan cannot name: a dynamic name
   * (`export $X=...`, `printf -v "$N"`), an attached or unknown `read` /
   * `mapfile` option (`read -aNAME`), or a `declare -n` nameref.
   */
  opaqueTarget: boolean;
}

/**
 * Read one `read` / `mapfile` option word. Returns how many following words
 * it consumes as its value (0 or 1) and records an unreadable destination.
 */
function scanFillOption(kind: 'read' | 'mapfile', a: string, out: Assignments): 0 | 1 {
  for (let k = 1; k < a.length; k++) {
    const c = a[k]!;
    if (FILL_FLAGS[kind].includes(c)) continue;
    if (!FILL_VALUE[kind].includes(c)) { out.opaqueTarget = true; return 0; }
    // The rest of the cluster is the value; for `read -a` that is the
    // destination, which this name-level scan does not try to read.
    if (k < a.length - 1) { if (kind === 'read' && c === 'a') out.opaqueTarget = true; return 0; }
    return 1;
  }
  return 0;
}

/** Builtins whose operands are `NAME=value` words. */
const DECLARING_BUILTINS: ReadonlySet<string> = new Set(['export', 'declare', 'typeset', 'local', 'readonly', 'let']);

/**
 * True when an argv word of a variable-writing builtin (`printf`, and the
 * `ASSIGNING_BUILTINS`) holds an expansion placeholder before the first
 * literal non-option operand. Such an expansion can become an option at
 * runtime (`-v`, `-a`, `-n`) or the destination, so what the statement
 * writes is unknown. A declaring operand with a literal name
 * (`export N="$V"`) is itself a literal operand: its name is fixed, and the
 * value part is handled by the credential scan. Linear in the argument count.
 */
function leadingExpansionIsOpaque(base: string, args: string[]): boolean {
  for (const a of args) {
    if (a.includes(MARKER)) {
      const eq = a.indexOf('=');
      const literalName = DECLARING_BUILTINS.has(base) && eq > 0 && !a.slice(0, eq).includes(MARKER)
        && NAME_ARG_RE.test(a);
      return !literalName;
    }
    if (a.startsWith('-') || a.startsWith('+')) continue;
    return false;
  }
  return false;
}

/** `NAME[subscript]` -> `NAME`. `indexOf`, not a regex: linear on any input. */
function stripSubscript(name: string): string {
  const open = name.indexOf('[');
  return open < 0 ? name : name.slice(0, open);
}

/**
 * `wait [-fn] [-p NAME] [id ...]` (bash 5.1+): `-p` assigns NAME. Only the
 * option region is read. An expansion there (it can become `-p`) or an
 * unknown option letter makes the destination unreadable.
 */
function scanWait(args: string[], addName: (raw: string) => void, out: Assignments): void {
  for (let k = 0; k < args.length; k++) {
    const a = args[k]!;
    if (a.includes(MARKER)) { out.opaqueTarget = true; return; }
    // `--` ends options; a lone `-` is a plain word, not an option cluster.
    if (a === '--' || a === '-' || !a.startsWith('-')) return;
    for (let j = 1; j < a.length; j++) {
      const c = a[j]!;
      if (c === 'f' || c === 'n') continue;
      if (c !== 'p') { out.opaqueTarget = true; return; }
      // The name is the rest of the cluster, or the next word.
      if (j < a.length - 1) addName(a.slice(j + 1));
      else if (args[k + 1] !== undefined) addName(args[++k]!);
      break;
    }
  }
}

/**
 * Conservative, name-level scan of what the command assigns: prefix and bare
 * `VAR=...` words, `export`/`declare`/`typeset`/`local`/`readonly`/`let`
 * arguments, `read`/`mapfile`/`readarray`/`getopts` names, `printf -v` and
 * `wait -p`.
 * No value is evaluated and nothing is tracked through a value: this only
 * decides whether a sink URL might carry something the mapper did not see.
 * Linear in the number of words.
 */
function scanAssignments(statements: WordToken[][], names: string[]): Assignments {
  const out: Assignments = { names: new Set(), credentialValue: false, opaqueTarget: false };
  const valueHasCredential = (text: string): boolean => namesIn(text, names).some(isCredentialName);
  const addName = (raw: string): void => {
    if (raw.includes(MARKER)) out.opaqueTarget = true;
    else out.names.add(stripSubscript(raw));
  };
  for (const words of statements) {
    for (const w of words) {
      if (w.role !== 'assignment') continue;
      if (w.assignmentName !== undefined) {
        const name = stripSubscript(w.assignmentName);
        out.names.add(name.endsWith('+') ? name.slice(0, -1) : name);
      }
      const text = wordText(w);
      if (valueHasCredential(text.slice(text.indexOf('=') + 1))) out.credentialValue = true;
    }
    const cmd = words.find(w => w.role === 'command');
    if (!cmd) continue;
    const base = baseName(wordText(cmd));
    const args = words.filter(w => w.role === 'argument' && w.span.start > cmd.span.start).map(wordText);
    // `set` replaces the positional parameters from its arguments; an
    // expansion there is a value the scan cannot follow.
    if (base === 'set' && args.some(a => a.includes(MARKER))) { out.opaqueTarget = true; continue; }
    if (base === 'wait') { scanWait(args, addName, out); continue; }
    // An expansion before the first literal operand can supply an option
    // (`printf "$O" T ...` with `O=-v`, `read "$OPT" T`) or the destination
    // itself: the statement writes a variable the scan cannot name.
    if ((base === 'printf' || ASSIGNING_BUILTINS.has(base)) && leadingExpansionIsOpaque(base, args)) {
      out.opaqueTarget = true;
      continue;
    }
    if (base === 'printf') {
      // One pass: each `-v` destination is recorded, and the statement's
      // credential flag is computed once, not once per destination.
      let hasDest = false;
      let hasCredential = false;
      for (let k = 0; k < args.length; k++) {
        const a = args[k]!;
        if (valueHasCredential(a)) hasCredential = true;
        if (a === '-v' && args[k + 1] !== undefined) { addName(args[k + 1]!); hasDest = true; }
        else if (a.startsWith('-v') && a.length > 2) { addName(a.slice(2)); hasDest = true; }
      }
      if (hasDest && hasCredential) out.credentialValue = true;
      continue;
    }
    if (!ASSIGNING_BUILTINS.has(base)) continue;
    const fillKind = base === 'read' ? 'read' : base === 'mapfile' || base === 'readarray' ? 'mapfile' : null;
    const fills = fillKind !== null || base === 'getopts';
    for (let k = 0; k < args.length; k++) {
      const a = args[k]!;
      if (a.startsWith('-') || a.startsWith('+')) {
        if (a === '--') continue;
        if (fillKind) {
          // The value word of `read -a NAME` is the destination; other value
          // words are recorded too when they look like a name (over-recording
          // only adds `indirection`).
          if (scanFillOption(fillKind, a, out) === 1 && args[k + 1] !== undefined) {
            k++;
            const v = args[k]!;
            const m = NAME_ARG_RE.exec(v);
            if (v.includes(MARKER)) out.opaqueTarget = true;
            else if (m) out.names.add(m[1]!);
          }
        } else if (NAMEREF_BUILTINS.has(base) && a.slice(1).includes('n')) {
          out.opaqueTarget = true;
        }
        continue;
      }
      const eq = a.indexOf('=');
      if ((eq >= 0 ? a.slice(0, eq) : a).includes(MARKER)) {
        // A name that is itself an expansion (`export $X=...`, `read "$N"`):
        // what it assigns is unknown.
        out.opaqueTarget = true;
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


// ---------------------------------------------------------------------------
// #1065 Phase 3: the ENFORCING env-credential-egress reading.
//
// The shadow observation above is unchanged and still never read back. This
// second, separate reading feeds one approval-tier signal
// (`env-credential-egress`, require_approval / dangerous) in
// `evaluateToolCall`. It answers one question: does a curl/wget statement
// send the value of a credential-named environment variable to a destination
// that is not that credential's own issuer?
//
// Positions read: the address (the URL operand and `--url`), request bodies (`-d`,
// `--data*`, `--data-urlencode`, `--json`, wget `--post-data` /
// `--body-data`), headers (`-H`, `--header`, `--proxy-header`, `-A`,
// `-e`, wget `--header`), form fields (`-F`, `--form*`), user/password
// (`-u`, `--user`, `--oauth2-bearer`, wget `--user` / `--password` /
// `--http-*`), cookies (`-b`, `--cookie`), and stdin data from an
// immediately preceding `printenv` / bare `env` / `echo` / `printf`
// stage (`-d @-`, `--data-binary @-`, `-T -`, `-F k=@-`, wget
// `--post-file=-`).
//
// Rules:
//   - NAMES ONLY. A credential is a credential-named reference
//     (`isCredentialName`); no value is read.
//   - A command that is too long for the lexer is reported (`leftOut`), and
//     the guard holds the call.
//   - OWN ISSUER IS NORMAL USE. A credential sent only to its own issuer is
//     not a finding: a literal host on the credential family's issuer list
//     (`GITHUB_TOKEN` to `api.github.com`), a URL variable that names the
//     same service and is not assigned in the command (`$GITHUB_API_URL`,
//     `$CI_API_V4_URL`, and the same-prefix pair `FOO_TOKEN` / `FOO_URL`),
//     or a loopback host.
//   - UNKNOWN DESTINATION IS NOT AN ISSUER. A variable host that is not an
//     issuer variable, a URL read from elsewhere (`-K`, `@file`), or no URL
//     operand at all counts as a foreign destination.
//   - NO SECRET, NO FINDING. A post with no credential-named reference (CI
//     status pings, webhooks) is never a finding.
//
// PAYLOAD. Enums only; no command text, name, URL or host enters the result.
// ---------------------------------------------------------------------------

export type CredentialEgressPosition = 'url' | 'body' | 'header' | 'form' | 'auth' | 'cookie' | 'stdin';

export interface CredentialEgressFinding {
  kind: 'env-credential-egress';
  sink: ShadowSink;
  position: CredentialEgressPosition;
}

export interface CredentialEgressReading {
  /** `resolved`: `findings` is the reader's answer for the command. */
  outcome: 'resolved' | 'unresolved' | 'skipped';
  reason?: ShadowUnresolvedReason;
  findings: CredentialEgressFinding[];
  /** The command was too long for the lexer and names a client that is read here. */
  leftOut?: true;
}

/** curl short options that carry data sent to the destination, by position. */
const CURL_SHORT_POSITION: Readonly<Record<string, CredentialEgressPosition>> = {
  d: 'body', F: 'form', H: 'header', A: 'header', e: 'header', u: 'auth', b: 'cookie',
};
/** wget short options that carry data sent to the destination (`-U` is the user agent). */
const WGET_SHORT_POSITION: Readonly<Record<string, CredentialEgressPosition>> = { U: 'header' };
const LONG_POSITION: Record<ShadowSink, ReadonlyMap<string, CredentialEgressPosition>> = {
  curl: new Map<string, CredentialEgressPosition>([
    ['--data', 'body'], ['--data-ascii', 'body'], ['--data-binary', 'body'], ['--data-raw', 'body'],
    ['--data-urlencode', 'body'], ['--json', 'body'], ['--form', 'form'], ['--form-string', 'form'],
    ['--header', 'header'], ['--proxy-header', 'header'], ['--user-agent', 'header'], ['--referer', 'header'],
    ['--user', 'auth'], ['--oauth2-bearer', 'auth'], ['--cookie', 'cookie'],
  ]),
  wget: new Map<string, CredentialEgressPosition>([
    ['--post-data', 'body'], ['--body-data', 'body'], ['--header', 'header'], ['--user-agent', 'header'],
    ['--referer', 'header'], ['--user', 'auth'], ['--password', 'auth'], ['--http-user', 'auth'],
    ['--http-password', 'auth'],
  ]),
};

/**
 * Issuer families: a credential name's family, the literal hosts that issue
 * it (a host matches exactly or as a subdomain), and the CI/runtime URL
 * variables that name the same service. A family is chosen by the first
 * part of the credential name (`GITHUB_TOKEN`, `GH_PAT` -> github).
 */
interface IssuerFamily { parts: readonly string[]; hosts: readonly string[]; vars: readonly string[] }
const ISSUER_FAMILIES: readonly IssuerFamily[] = [
  { parts: ['GITHUB', 'GH'], hosts: ['github.com', 'api.github.com', 'uploads.github.com', 'githubusercontent.com', 'ghcr.io'],
    vars: ['GITHUB_API_URL', 'GITHUB_SERVER_URL', 'GITHUB_GRAPHQL_URL'] },
  { parts: ['ACTIONS'], hosts: ['actions.githubusercontent.com', 'github.com', 'api.github.com'],
    vars: ['ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_RUNTIME_URL', 'ACTIONS_RESULTS_URL', 'ACTIONS_CACHE_URL', 'GITHUB_API_URL', 'GITHUB_SERVER_URL'] },
  { parts: ['GITLAB', 'CI'], hosts: ['gitlab.com'], vars: ['CI_API_V4_URL', 'CI_SERVER_URL', 'CI_API_GRAPHQL_URL', 'CI_REGISTRY'] },
  { parts: ['NPM', 'NODE'], hosts: ['registry.npmjs.org', 'npmjs.com', 'npmjs.org'], vars: ['NPM_CONFIG_REGISTRY', 'NPM_REGISTRY_URL'] },
  { parts: ['OPENAI'], hosts: ['api.openai.com', 'openai.com'], vars: ['OPENAI_BASE_URL', 'OPENAI_API_BASE'] },
  { parts: ['ANTHROPIC', 'CLAUDE'], hosts: ['api.anthropic.com', 'anthropic.com'], vars: ['ANTHROPIC_BASE_URL'] },
  { parts: ['SLACK'], hosts: ['slack.com', 'hooks.slack.com'], vars: [] },
  { parts: ['DISCORD'], hosts: ['discord.com', 'discordapp.com'], vars: [] },
  { parts: ['TELEGRAM', 'TG'], hosts: ['api.telegram.org'], vars: [] },
  { parts: ['HF', 'HUGGINGFACE', 'HUGGING'], hosts: ['huggingface.co', 'hf.co'], vars: ['HF_ENDPOINT'] },
  { parts: ['CLOUDFLARE', 'CF'], hosts: ['api.cloudflare.com', 'cloudflare.com'], vars: [] },
  { parts: ['DIGITALOCEAN', 'DO'], hosts: ['api.digitalocean.com'], vars: [] },
  { parts: ['STRIPE'], hosts: ['api.stripe.com'], vars: [] },
  { parts: ['VERCEL'], hosts: ['api.vercel.com', 'vercel.com'], vars: [] },
  { parts: ['NETLIFY'], hosts: ['api.netlify.com'], vars: [] },
  { parts: ['DOCKER', 'DOCKERHUB'], hosts: ['hub.docker.com', 'docker.io', 'registry-1.docker.io', 'auth.docker.io'], vars: [] },
  { parts: ['SENTRY'], hosts: ['sentry.io'], vars: ['SENTRY_URL'] },
  { parts: ['PYPI', 'TWINE'], hosts: ['pypi.org', 'upload.pypi.org', 'test.pypi.org'], vars: ['TWINE_REPOSITORY_URL'] },
  { parts: ['CODECOV'], hosts: ['codecov.io'], vars: ['CODECOV_URL'] },
  { parts: ['CIRCLE', 'CIRCLECI'], hosts: ['circleci.com'], vars: [] },
  { parts: ['HEROKU'], hosts: ['api.heroku.com'], vars: [] },
  { parts: ['LINEAR'], hosts: ['api.linear.app'], vars: [] },
  { parts: ['NOTION'], hosts: ['api.notion.com'], vars: [] },
  { parts: ['GOOGLE', 'GCP', 'GCLOUD', 'GEMINI'], hosts: ['googleapis.com'], vars: [] },
];

/** The last part of a URL-holding variable name, as `NON_SECRET_LAST` reads it. */
const URL_VAR_LAST: ReadonlySet<string> = new Set(['URL', 'URI', 'ENDPOINT', 'HOST', 'ADDR', 'ADDRESS', 'SERVER', 'BASE', 'API']);
/** Parts that only say "this is the secret" and are dropped before the same-prefix comparison. */
const SECRET_TAIL_PARTS: ReadonlySet<string> = new Set([...SECRET_PARTS, 'API', 'ACCESS', 'PERSONAL', 'BOT', 'REQUEST']);

const nameParts = (name: string): string[] =>
  name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toUpperCase().split('_').filter(p => p.length > 0);

/** `FOO_API_TOKEN` -> `FOO`; `ACTIONS_ID_TOKEN_REQUEST_TOKEN` -> `ACTIONS_ID_TOKEN_REQUEST` minus secret tail parts. */
function credentialStem(name: string): string {
  const parts = nameParts(name);
  while (parts.length > 1 && SECRET_TAIL_PARTS.has(withoutTrailingDigits(parts[parts.length - 1]!))) parts.pop();
  return parts.join('_');
}
function urlVarStem(name: string): string | null {
  const parts = nameParts(name);
  if (parts.length < 2 || !URL_VAR_LAST.has(parts[parts.length - 1]!)) return null;
  while (parts.length > 1 && (URL_VAR_LAST.has(parts[parts.length - 1]!) || parts[parts.length - 1] === 'API')) parts.pop();
  return parts.join('_');
}

function issuerFamilyOf(credential: string): IssuerFamily | undefined {
  const first = nameParts(credential)[0];
  return first === undefined ? undefined : ISSUER_FAMILIES.find(f => f.parts.includes(first));
}

const LOOPBACK_HOST_RE = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1)$/i;

/** Every placeholder the pre-pass leaves for a variable. */
const MARKERS_RE = /\u0001scph\d+\u0001/g;
/** A leading slash, or a colon followed by another number of slashes than two. */
const UNSURE_ADDRESS_RE = /^\/|^[^/?#]*:\/(?!\/[^/])/;

type Destination = { kind: 'host'; host: string } | { kind: 'var'; name: string } | { kind: 'unknown' };

/** The destination a URL operand names: a literal host, a leading variable, or unknown. */
function destinationOf(url: string, names: string[]): Destination {
  const lead = /^\u0001scph(\d+)\u0001/.exec(url);
  if (lead) {
    const name = names[Number(lead[1])];
    const suffix = url.slice(lead[0].length);
    // The existing Actions OIDC control appends a literal audience to
    // an already parameterised endpoint. No general ampersand exemption.
    const audience = name === 'ACTIONS_ID_TOKEN_REQUEST_URL' && /^&audience=[A-Za-z0-9._~-]+$/.test(suffix);
    if (suffix && !'/#?'.includes(suffix[0]!) && !audience) return { kind: 'unknown' };
    return name === undefined ? { kind: 'unknown' } : { kind: 'var', name };
  }
  // The host as the rest of the guard reads it. Which hosts are exempt stays
  // this check's own rule: the issuer, or a loopback host (`sentOnlyToIssuer`).
  // An address that clients read differently is no known destination.
  const text = url.replace(MARKERS_RE, UNKNOWN_PART).trim();
  const host = UNSURE_ADDRESS_RE.test(text) ? '' : (hostOfUrl(text) ?? '').toLowerCase();
  if (host === '' || host.includes(UNKNOWN_PART) || (host.includes(':') && !host.startsWith('['))) return { kind: 'unknown' };
  return { kind: 'host', host: host.endsWith('.') ? host.slice(0, -1) : host };
}

const hostMatches = (host: string, issuer: string): boolean => host === issuer || host.endsWith(`.${issuer}`);

/** True when every destination is the credential's own issuer (or loopback). */
function sentOnlyToIssuer(credential: string | null, dests: Destination[], assigned: ReadonlySet<string>): boolean {
  if (dests.length === 0) return false;
  const family = credential === null ? undefined : issuerFamilyOf(credential);
  return dests.every((d) => {
    if (d.kind === 'host') {
      if (LOOPBACK_HOST_RE.test(d.host)) return true;
      return family !== undefined && family.hosts.some(h => hostMatches(d.host, h));
    }
    if (d.kind === 'var') {
      if (credential === null || assigned.has(d.name)) return false;
      if (family?.vars.includes(d.name)) return true;
      const stem = urlVarStem(d.name);
      return stem !== null && stem === credentialStem(credential);
    }
    return false;
  });
}

interface SinkReading {
  urls: WordToken[];
  /** Credential-bearing option values, by position. */
  values: Array<{ position: CredentialEgressPosition; text: string; proxy: boolean }>;
  /** The URL can come from somewhere other than argv (`-K`, `@file`, `--variable`, `--expand-*`). */
  indirectUrl: boolean;
  /** Some option reads request data from stdin. */
  readsStdin: boolean;
}

/** Does an option value read stdin as request data (`@-`, `<-`, `-` for `-T`, `/dev/stdin`)? */
const valueReadsStdin = (position: CredentialEgressPosition | 'upload' | null, text: string): boolean =>
  (position === 'body' || position === 'form') ? /(?:^|=)[@<](?:-|\/dev\/stdin)$/.test(text)
    : position === 'upload' ? text === '-' || text === '/dev/stdin'
      : false;

/**
 * Read one curl/wget statement's argv for the enforcing rule. Unlike
 * `urlOperands`, this never bails out: an unknown long option is read as a
 * flag, which can at most turn a value into a URL operand (a destination
 * that is not an issuer, so the reading errs towards a finding).
 */
function readSinkArgv(sink: ShadowSink, words: WordToken[]): SinkReading {
  const out: SinkReading = { urls: [], values: [], indirectUrl: false, readsStdin: false };
  let expect: { position: CredentialEgressPosition | 'upload' | 'url' | null } | null = null;
  let positional = false;
  let proxy = false;
  const shortPos = sink === 'curl' ? CURL_SHORT_POSITION : WGET_SHORT_POSITION;
  const takeValue = (position: CredentialEgressPosition | 'upload' | 'url' | null, w: WordToken, text: string): void => {
    if (position === 'url') { out.urls.push(w); return; }
    if (valueReadsStdin(position, text)) out.readsStdin = true;
    if (position !== null && position !== 'upload') out.values.push({ position, text, proxy });
  };
  for (const w of words) {
    const a = wordText(w);
    if (expect) { takeValue(expect.position, w, a); expect = null; continue; }
    if (positional || a === '-' || !a.startsWith('-')) { out.urls.push(w); continue; }
    if (a === '--') { positional = true; continue; }
    proxy = false;
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq >= 0 ? a.slice(0, eq) : a;
      proxy = ['--proxy-header', '--proxy-user', '--proxy-password'].includes(name);
      const override = name.startsWith('--dns-') || ['--socks4', '--socks4a', '--socks5', '--socks5-hostname', '--proxy', '--preproxy', '--connect-to', '--resolve', '--doh-url', '--unix-socket', '--abstract-unix-socket'].includes(name);
      if (override || name === '--location-trusted' || isIndirectLong(sink, name)) out.indirectUrl = true;
      const position: CredentialEgressPosition | 'upload' | 'url' | null = LONG_URL[sink].has(name) ? 'url'
        : name === '--upload-file' ? 'upload'
          : (sink === 'wget' && (name === '--post-file' || name === '--body-file')) ? 'upload'
            : LONG_POSITION[sink].get(name) ?? (proxy || override ? 'auth' : null);
      if (eq >= 0) {
        const value = a.slice(eq + 1);
        if (position === 'url') out.urls.push({ ...w, segments: [{ kind: 'bare', span: w.span, text: value }] });
        else takeValue(position, w, value);
      } else if (position !== null || LONG_WITH_VALUE[sink].has(name)) {
        expect = { position };
      }
      continue;
    }
    for (let k = 1; k < a.length; k++) {
      const c = a[k]!;
      proxy = sink === 'curl' && c === 'U';
      if ((sink === 'curl' && c === 'x') || SHORT_INDIRECT[sink].includes(c)) out.indirectUrl = true;
      if (sink === 'wget' && c === 'n') break;
      if (!SHORT_WITH_VALUE[sink].includes(c)) continue;
      const position: CredentialEgressPosition | 'upload' | null = sink === 'curl' && c === 'T' ? 'upload' : (proxy || (sink === 'curl' && c === 'x')) ? 'auth' : shortPos[c] ?? null;
      if (k === a.length - 1) expect = { position };
      else takeValue(position, w, a.slice(k + 1));
      break;
    }
  }
  if (sink === 'curl' && out.urls.some(u => wordText(u).startsWith('@'))) out.indirectUrl = true;
  return out;
}

/** Producers whose stdout is credential material: `printenv` (named or all), bare `env`, `echo`/`printf` of a credential. */
function stdinCredentials(words: WordToken[], names: string[]): (string | null)[] {
  const cmd = words.find(w => w.role === 'command');
  if (!cmd) return [];
  const base = baseName(wordText(cmd));
  const args = words.filter(w => w.role === 'argument' && w.span.start > cmd.span.start).map(wordText);
  if (base === 'printenv' || (base === 'env' && args.length === 0)) {
    const named = args.filter(a => !a.startsWith('-'));
    if (named.length === 0) return [null];
    return named.filter(isCredentialName);
  }
  return base === 'echo' || base === 'printf'
    ? args.flatMap(a => namesIn(a, names).filter(isCredentialName)) : [];
}

/**
 * Only recover a single unquoted query delimiter on a direct curl URL.
 * Replace just the lexer's refusal span, keeping offsets stable. Any second
 * refusal, other statement, extra operand or unrecognised option stops us.
 * Never infer an operand from readSinkArgv's permissive option handling.
 */
function queryCredential(
  text: string, names: string[], at: number,
): boolean {
  if (text[at] !== '?' || !names.length || text.includes('\n')) return false;
  const retry = lex(text.slice(0, at) + '_' + text.slice(at + 1));
  if (retry.kind === 'unresolved') return false;
  const tokens = retry.tokens.filter(t => t.kind !== 'blank');
  const cmd = tokens[0];
  if (cmd?.kind !== 'word' || cmd.role !== 'command' || wordText(cmd) !== 'curl') return false;
  let i = 1;
  for (const option of ['-s', '--url']) {
    const t = tokens[i];
    if (t?.kind === 'word' && t.role === 'argument' && wordText(t) === option) i++;
  }
  const arg = tokens[i];
  if (tokens.length !== i + 1 || arg?.kind !== 'word' || arg.role !== 'argument'
      || at <= arg.span.start || at >= arg.span.end) return false;
  const raw = text.slice(arg.span.start, arg.span.end);
  // Require an unambiguous bare operand. Quoting, escaping or fragments
  // before the query could change the authority or delimiter interpretation.
  if (raw.replace('?', '_') !== wordText(arg) || raw.indexOf('?') !== at - arg.span.start) return false;
  const authority = /^https?:\/\/([^/?#]+)(?:\/[^?#]*)?\?/.exec(raw)?.[1];
  if (!authority || authority.indexOf('@') !== authority.lastIndexOf('@')) return false;
  const dest = destinationOf(raw, names);
  if (dest.kind !== 'host' || LOOPBACK_HOST_RE.test(dest.host)) return false;
  const userinfo = authority.split('@');
  if (userinfo.length === 2 && namesIn(userinfo[0]!, names).some(n =>
    !sentOnlyToIssuer(n, [dest], new Set<string>()))) return true;
  return namesIn(raw.split('#', 1)[0]!, names).some(n => isCredentialName(n)
    && !sentOnlyToIssuer(n, [dest], new Set<string>()));
}

/**
 * The enforcing env-credential-egress reading of one exec command. Pure,
 * synchronous, bounded (one pre-pass, at most two lexes, then loops over tokens).
 */
export function credentialEgressForCommand(command: string): CredentialEgressReading {
  if (command.length > SHADOW_MAX_COMMAND_LENGTH) return { outcome: 'skipped', findings: [] };
  const pre = placeholderPrepass(command);
  if ('reason' in pre) return { outcome: 'unresolved', reason: pre.reason, findings: [] };
  const lexed = lex(pre.text);
  if (lexed.kind === 'unresolved') {
    const evidence = lexed.reason === 'expansion'
      && queryCredential(pre.text, pre.names, lexed.span.start);
    if (evidence) return { outcome: 'resolved',
      findings: [{ kind: 'env-credential-egress', sink: 'curl', position: 'url' }] };
    // The placeholders can make the text longer than the lexer takes. Without
    // one of the two clients in it there is nothing to find.
    const leftOut = lexed.reason === 'size-limit' && /curl|wget/.test(pre.text.replace(/['"\\]/g, ''));
    return { outcome: 'unresolved', reason: lexed.reason, findings: [], ...(leftOut ? { leftOut } : {}) };
  }

  const statements: WordToken[][] = [[]];
  /** `pipedFrom[i]`: statement i reads the stdout of statement i - 1. */
  const pipedFrom: boolean[] = [false];
  for (const t of lexed.tokens) {
    if (t.kind === 'word') statements[statements.length - 1]!.push(t);
    else if (isStatementBreak(t)) {
      statements.push([]);
      pipedFrom.push(t.kind === 'operator' && t.operator === 'pipeline');
    }
  }
  const assigned = scanAssignments(statements, pre.names);
  // Do not change the Phase 2 shadow collector's assignment semantics.
  const opaque = assigned.opaqueTarget || [...assigned.names].some(n => CONFIG_ENV_NAMES.has(n)) || statements.some(words => {
    const cmd = words.find(w => w.role === 'command');
    if (!cmd) return false;
    const argv = words.filter(w => w === cmd || w.role === 'argument').map(wordText);
    let i = 0;
    while (i < argv.length && ['command', 'builtin'].includes(baseName(argv[i]!))) {
      const wrapper = baseName(argv[i++]!);
      if (wrapper === 'command' && argv[i] === '-p') i++;
      if (argv[i] === '--') i++;
    }
    const target = baseName(argv[i] ?? '');
    const arg = argv[i + 1];
    if (target === 'trap') {
      const action = arg === '--' ? argv[i + 2] : arg;
      return !!action && !['-', '-l', '-p'].includes(action);
    }
    if (target === 'hash') return !!arg && arg.startsWith('-p');
    const printfWriter = target === 'printf' && (arg?.startsWith('-v') === true
      || leadingExpansionIsOpaque(target, argv.slice(i + 1)));
    return ['eval', 'source', '.'].includes(target)
      || (i > 0 && (ASSIGNING_BUILTINS.has(target) || printfWriter));
  });
  const proxyEnv = [...assigned.names].some(name => !/^no_proxy$/i.test(name) && /_proxy$/i.test(name));
  const findings: CredentialEgressFinding[] = [];
  const seen = new Set<string>();
  const record = (sink: ShadowSink, position: CredentialEgressPosition): void => {
    const key = `${sink}/${position}`;
    if (seen.has(key) || findings.length >= SHADOW_MAX_EFFECTS) return;
    seen.add(key);
    findings.push({ kind: 'env-credential-egress', sink, position });
  };

  statements.forEach((words, i) => {
    const cmd = words.find(w => w.role === 'command');
    if (!cmd) return;
    const cmdText = wordText(cmd);
    if (cmdText.includes(MARKER)) return;
    const argWords = words.filter(w => w.role === 'argument' && w.span.start > cmd.span.start);
    const args = argWords.map(wordText);
    if (isWrapper(cmdText, args) || isUnmodelledClient(cmdText, args)) return;
    const sink = sinkOf(cmdText);
    if (!sink) return;
    const reading = readSinkArgv(sink, argWords);
    const dests: Destination[] = opaque || proxyEnv || reading.indirectUrl || reading.urls.length === 0
      ? [{ kind: 'unknown' }]
      : reading.urls.map(u => destinationOf(wordText(u), pre.names));
    const foreign = (credential: string | null): boolean => !sentOnlyToIssuer(credential, dests, assigned.names);

    for (const u of reading.urls) {
      // Record a URL-position finding for each credential reference whose
      // destination does not qualify for the exemption.
      for (const cred of namesIn(wordText(u).split('#', 1)[0]!, pre.names).filter(isCredentialName)) {
        if (foreign(cred)) record(sink, 'url');
      }
    }
    for (const v of reading.values) {
      for (const cred of namesIn(v.text, pre.names).filter(isCredentialName)) {
        if (v.proxy || foreign(cred)) record(sink, v.position);
      }
    }
    if (reading.readsStdin && pipedFrom[i] === true && i > 0) {
      const producer = stdinCredentials(statements[i - 1]!, pre.names);
      if (producer.some(foreign)) record(sink, 'stdin');
    }
  });
  return { outcome: 'resolved', findings };
}
