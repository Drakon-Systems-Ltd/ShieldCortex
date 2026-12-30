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
 * `>&2`, `|&`) as compound grammar, so in the shadow record commands ending in
 * `2>&1`, which are common, are `unresolved` (`compound-grammar`). Safe direction,
 * but it keeps the shadow resolved rate low; read Phase 2 metrics with that in mind.
 * The enforcing check (`credentialEgressForCommand`) is also given the command
 * with its lines joined, each `|&` as `|`, and without its redirections.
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
import { UNKNOWN_PART, hostOfUrl, isPrivateHost, splitAddress } from '../destination-host.js';
import {
  OWN_KEY_PART, UNSURE_PART_RE, isGeneralAddress, isGeneralCredential, isLeftOut, isSameProduct, isServiceAddress, isUnlistedName, listedNameOf,
  readPath, type CredentialService, type PathSet, type ReadPath,
} from './credential-services.js';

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

/** `$1`, `$@`, `$?` and the like, also in braces. */
const PARAMETER_RE = /^\$(?:([0-9@*#?!$-])|\{([0-9]+|[@*#?!$-])\})/;

/**
 * Replace each plain `$NAME` / `${NAME}` outside single quotes with a
 * placeholder; with `parameters`, positional and special parameters too. Every
 * other `$` is copied through for the lexer to refuse.
 * One forward pass: each code unit is read once.
 */
export function placeholderPrepass(source: string, parameters = false): Prepassed | { reason: ShadowUnresolvedReason } {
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
    const parameter = parameters ? PARAMETER_RE.exec(source.slice(i, i + 16)) : null;
    if (parameter) {
      out.push(placeholder(names.length));
      names.push(parameter[1] ?? parameter[2]!);
      i += parameter[0].length;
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

/**
 * Further settings that decide where a call goes: how the resolver completes or
 * replaces a name, and the gateway of a scheme. Read by the enforcing reading
 * together with `CONFIG_ENV_NAMES`.
 */
const ROUTE_ENV_NAMES: ReadonlySet<string> = new Set([
  'LOCALDOMAIN', 'HOSTALIASES', 'RES_OPTIONS', 'CARES_HOSTS', 'CURL_DNS_SERVER', 'IPFS_GATEWAY', 'IPFS_PATH',
  'USERPROFILE', 'APPDATA', 'OPENSSL_CONF_INCLUDE',
  // `path` is `PATH` in some shells. `IFS` decides where a word ends.
  'path', 'IFS',
]);
const changesRoute = (name: string): boolean => CONFIG_ENV_NAMES.has(name) || ROUTE_ENV_NAMES.has(name) || name.startsWith('RESOLV_');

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

/** `$!`, or a variable that only holds it. */
const isJobNumber = (a: string, names: string[], jobs?: ReadonlySet<string>): boolean => {
  const found = namesIn(a, names);
  return found.length === 1 && (found[0] === '!' || jobs?.has(found[0]!) === true) && a.replace(PLACEHOLDER_RE, '') === '';
};

/** The names that the command sets to `$!` and to nothing else. */
function jobNames(statements: WordToken[][], names: string[], work?: ReadingWork): ReadonlySet<string> {
  const jobs = new Set<string>();
  const isJob = (w: WordToken): boolean => {
    const text = wordText(w);
    return w.role === 'assignment' && /^[A-Za-z_][A-Za-z0-9_]*=/.test(text) && isJobNumber(text.slice(text.indexOf('=') + 1), names);
  };
  const others = statements.map(words => words.filter((w) => {
    if (work) work.steps++;
    if (!isJob(w)) return true;
    jobs.add(wordText(w).split('=', 1)[0]!);
    return false;
  }));
  if (jobs.size > 0) for (const name of scanAssignments(others, names, work).names) jobs.delete(name);
  return jobs;
}

/**
 * `wait [-fn] [-p NAME] [id ...]` (bash 5.1+): `-p` assigns NAME. Only the
 * option region is read. The number of a job is an operand, so it ends that
 * region. Any other expansion there (it can become `-p`) or an unknown option
 * letter makes the destination unreadable.
 */
function scanWait(args: string[], isJob: (a: string) => boolean, addName: (raw: string) => void, out: Assignments): void {
  for (let k = 0; k < args.length; k++) {
    const a = args[k]!;
    if (a.includes(MARKER)) { if (!isJob(a)) out.opaqueTarget = true; return; }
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
function scanAssignments(statements: WordToken[][], names: string[], work?: ReadingWork): Assignments {
  const out: Assignments = { names: new Set(), credentialValue: false, opaqueTarget: false };
  const valueHasCredential = (text: string): boolean => namesIn(text, names).some(isCredentialName);
  let jobs: ReadonlySet<string> | undefined;
  const jobsOf = (): ReadonlySet<string> => jobs ??= jobNames(statements, names, work);
  const addName = (raw: string): void => {
    if (raw.includes(MARKER)) out.opaqueTarget = true;
    else out.names.add(stripSubscript(raw));
  };
  for (const words of statements) {
    if (work) work.steps++;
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
    if (base === 'wait') {
      scanWait(args, a => isJobNumber(a, names, jobsOf()), addName, out);
      continue;
    }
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
// The shadow observation above is a record and never read back. This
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
//   - A command that is too long for the lexer, or takes more comparisons than
//     the caller allows, is reported (`leftOut`), and the guard holds the call.
//   - PRIVATE NETWORK. A literal host that is reserved for a private network, or
//     by default resolves in one (`isPrivateHost`), is no foreign destination,
//     for any credential.
//   - OWN SERVICE IS NORMAL USE. A credential sent only to its own service is
//     not a finding. The listed services are in `credential-services.ts`; the
//     longest listed name decides. For those: a literal host of the service
//     (`GITHUB_TOKEN` to `api.github.com`), also with a variable as its first
//     label, or a variable that holds an address of the same service
//     (`$GITHUB_API_URL`, `$CI_API_V4_URL`, and the same-prefix pair
//     `FOO_TOKEN` / `FOO_URL`; a role word such as in `FOO_CLIENT_TOKEN` does
//     not change the service). A host can be listed with a required path, and a
//     path can be left out.
//   - A SERVICE THAT IS NOT LISTED: the same-prefix pair only. The first part may
//     be the short form of the other one (`ACME` / `ACMECORP`). General words do
//     not count. No literal public host is known to belong to it.
//   - A credential that the command itself sets has no known service.
//   - GENERAL NAMES BELONG TOGETHER. `API_TOKEN` and `$API_BASE_URL`: neither
//     name says which service it is for.
//   - A variable counts only when it is the whole address or the whole host
//     (`$FOO_URL/x`, `https://$FOO_HOST:8080/x`) and neither the command nor
//     the shell sets it. `api.$FOO_SITE` counts for a listed site variable.
//   - ONE WORD. A variable that the command or the shell sets, outside double
//     quotes in any word of the call, makes its destinations unknown, unless a
//     plain assignment or declaration in the command gives it a value without
//     blanks and pattern characters. `$$`, `$?` and `$#` do not. `$@` does so
//     inside quotes too, as does a variable that can be empty and is all that is
//     attached to a short option, and `IFS` or arithmetic in the command for
//     every call. A name behind `unset` is set, a credential only when the
//     command uses it again after that.
//   - Only http, https or no scheme.
//   - UNKNOWN DESTINATION IS NOT AN ISSUER. Any other variable host, a URL
//     read from elsewhere (`-K`, `@file`), or no URL operand at all counts as
//     a foreign destination.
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
  /** The command names a client that is read here, and was too long for the lexer or
   *  reached the limit of comparisons. */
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

/** The last part of the name of a variable that holds an address. */
const URL_VAR_LAST: ReadonlySet<string> = new Set([
  'URL', 'URI', 'ENDPOINT', 'HOST', 'ADDR', 'ADDRESS', 'SERVER', 'BASE', 'API', 'DOMAIN', 'HOSTNAME', 'SITE',
]);
/** Parts that only say "this is the secret" and are dropped before the same-prefix comparison. */
const SECRET_TAIL_PARTS: ReadonlySet<string> = new Set([...SECRET_PARTS, 'API', 'ACCESS', 'PERSONAL', 'BOT', 'REQUEST']);

const nameParts = (name: string): string[] =>
  name.replace(/([a-z][0-9]*)([A-Z])/g, '$1_$2').toUpperCase().split('_').filter(p => p.length > 0);

/** Parts that say who uses the credential or what kind it is, not which service it is for. */
const ROLE_PARTS: ReadonlySet<string> = new Set([
  'CLIENT', 'READ', 'WRITE', 'READONLY', 'ADMIN', 'SERVICE', 'ROOT', 'USER', 'DEPLOY', 'BOT', 'APP', 'OPS', 'CI',
  'MASTER', 'REFRESH', 'STATIC', 'OAUTH',
]);

/** Stems of one name: the whole-part starts of `text` that are `shortest` to `longest` characters long. */
interface Stems { text: string; shortest: number; longest: number }

/**
 * What a credential name can say about its service: the name without its last
 * secret or role parts, with one stem for each part that is left out
 * (`FOO_CLIENT_TOKEN` -> `FOO_CLIENT`, `FOO`). A role word counts only before a
 * secret one. The first `keep` parts are not in the text.
 */
function stemsOf(parts: readonly string[], keep: number): Stems {
  const text = parts.slice(keep).join('_');
  let shortest = text.length;
  let longest = -1;
  for (let n = parts.length; n > keep; n--) {
    const last = withoutTrailingDigits(parts[n - 1]!);
    if (!SECRET_TAIL_PARTS.has(last) && (longest < 0 || !ROLE_PARTS.has(last))) break;
    shortest = Math.max(0, shortest - parts[n - 1]!.length - 1);
    if (longest < 0) longest = shortest;
  }
  return { text, shortest, longest: longest < 0 ? shortest : longest };
}
const isStem = ({ text, shortest, longest }: Stems, rest: string): boolean =>
  rest.length >= shortest && rest.length <= longest && text.startsWith(rest)
  && (rest.length === 0 || rest.length === text.length || text[rest.length] === '_');

function urlVarStem(name: string): string | null {
  const parts = nameParts(name);
  if (parts.length < 2 || !URL_VAR_LAST.has(parts[parts.length - 1]!)) return null;
  while (parts.length > 1 && (URL_VAR_LAST.has(parts[parts.length - 1]!) || parts[parts.length - 1] === 'API')) parts.pop();
  return parts.join('_');
}

/** Every placeholder the pre-pass leaves for a variable. */
const MARKERS_RE = /\u0001scph\d+\u0001/g;
/** A leading slash, or a colon followed by another number of slashes than two. */
const UNSURE_ADDRESS_RE = /^\/|^[^/?#]*:\/(?!\/[^/])/;

/** A scheme other than http and https. */
const OTHER_SCHEME_RE = /^(?!https?:)[^/?#]*:\/\//i;

/**
 * What a URL operand names: a literal host, a variable that holds the whole
 * host or address, a variable label in front of a literal host, or unknown.
 * `refs` are the variables between the scheme and the path, `path` the path as
 * written and `pathRefs` the variables in it. `labels` are the literal labels in
 * front of a variable that holds a site.
 */
type Destination =
  | { kind: 'host'; host: string; path: string; refs: string[]; pathRefs: string[] }
  | { kind: 'label'; name: string; host: string; path: string; refs: string[]; pathRefs: string[] }
  | { kind: 'var'; name: string; reading: AddressReading | null; general: boolean; labels: string; path: string; refs: string[]; pathRefs: string[] }
  | { kind: 'unknown' };

const count = (text: string, piece: string): number => text.split(piece).length - 1;

/**
 * The stem of an address variable: its first part and the other parts, whether
 * the first can name a service that is not listed, and the listed service with
 * what follows its name.
 */
interface AddressReading { first: string; rest: string; named: boolean; service: CredentialService | undefined; serviceRest: string }

/** A variable as a destination, with what its name says about the service. */
function variableOf(name: string, refs: string[], path: string, pathRefs: string[]): Destination {
  const parts = nameParts(name);
  const isSecret = isCredentialName(name);
  const general = !isSecret && URL_VAR_LAST.has(parts[parts.length - 1] ?? '') && isGeneralAddress(parts);
  const stem = urlVarStem(name)?.split('_');
  const variable = { kind: 'var' as const, name, general, labels: '', path, refs, pathRefs };
  if (stem === undefined) return { ...variable, reading: null };
  const listed = listedNameOf(stem);
  return { ...variable, reading: {
    first: stem[0]!, rest: stem.slice(1).join('_'), named: !isSecret && isUnlistedName(stem[0]!, isCredentialName),
    service: listed?.service, serviceRest: stem.slice(listed?.length ?? 0).join('_'),
  } };
}

/** The destination a URL operand names. */
function destinationOf(url: string, names: string[]): Destination {
  const lead = /^\u0001scph(\d+)\u0001/.exec(url);
  if (lead) {
    const name = names[Number(lead[1])];
    const suffix = url.slice(lead[0].length);
    // The Actions OIDC request appends a literal audience to
    // an already parameterised endpoint. No general ampersand exemption.
    const audience = name === 'ACTIONS_ID_TOKEN_REQUEST_URL' && /^&audience=[A-Za-z0-9._~-]+$/.test(suffix);
    if (suffix && !'/#?'.includes(suffix[0]!) && !audience) return { kind: 'unknown' };
    if (name === undefined) return { kind: 'unknown' };
    const path = /^[^?#]*/.exec(suffix)![0].replace(MARKERS_RE, UNKNOWN_PART);
    return variableOf(name, [name], audience ? '' : path, namesIn(url, names).slice(1, 1 + count(path, UNKNOWN_PART)));
  }
  // The host as the rest of the guard reads it. Which hosts are exempt stays
  // this check's own rule (`DestinationJudge`).
  // An address that clients read differently is no known destination.
  const text = url.replace(MARKERS_RE, UNKNOWN_PART).trim();
  const raw = UNSURE_ADDRESS_RE.test(text) || OTHER_SCHEME_RE.test(text) ? '' : hostOfUrl(text) ?? '';
  if (raw === '' || (raw.includes(':') && !raw.startsWith('['))) return { kind: 'unknown' };
  const { authority, path } = splitAddress(text);
  if (authority.includes(';')) return { kind: 'unknown' };   // clients disagree on where the user part ends
  // A scheme holds no variable, so the first names in the URL are those of the authority.
  const all = namesIn(url, names);
  const refs = all.slice(0, count(authority, UNKNOWN_PART));
  const pathRefs = all.slice(refs.length, refs.length + count(path, UNKNOWN_PART));
  const host = raw.toLowerCase().replace(/\.$/, '');
  if (!host.includes(UNKNOWN_PART)) return { kind: 'host', host, path, refs, pathRefs };

  const at = authority.lastIndexOf('@') + 1;
  const name = refs[count(authority.slice(0, at), UNKNOWN_PART)];
  const port = authority.slice(at + raw.length);
  const portIsPlain = /^(?::\d*)?$/.test(port)
    || (port === `:${UNKNOWN_PART}` && nameParts(refs[refs.length - 1]!).pop() === 'PORT');
  if (name === undefined || !portIsPlain || !/^https?:\/\//i.test(text)) return { kind: 'unknown' };
  if (host === UNKNOWN_PART) return variableOf(name, refs, path, pathRefs);
  // `api.$FOO_SITE`: the variable holds the site of a listed service.
  if (/^(?:[a-z0-9-]+\.)+\0$/.test(host) && nameParts(name).pop() === 'SITE') {
    return { kind: 'var', name, reading: null, general: false, labels: host.slice(0, -UNKNOWN_PART.length), path, refs, pathRefs };
  }
  const rest = host.slice(UNKNOWN_PART.length);
  return rest.startsWith('.') && !rest.includes(UNKNOWN_PART) && !isCredentialName(name)
    ? { kind: 'label', name, host: rest.slice(1), path, refs, pathRefs } : { kind: 'unknown' };
}

/**
 * Variables that the shell itself sets while a command runs: positional and
 * special parameters, every name with a prefix of a shell table, and the names
 * below. Their value can come from an earlier statement without an assignment.
 */
const SHELL_NAME_RE = /^(?:[^A-Za-z]|BASH(?:_|PID$|OPTS$|$)|ZSH_|READLINE_|dis_|(?:PIPE|pipe)STATUS|pipestatus)/;
const SHELL_NAMES: ReadonlySet<string> = new Set([
  'OPTARG', 'OPTIND', 'OPTERR', 'REPLY', 'reply', 'MAPFILE', 'COPROC', 'COPROC_PID', 'COPROC_PGRP', 'COMPREPLY', 'PWD', 'OLDPWD', 'DIRSTACK', 'dirstack',
  'RANDOM', 'SRANDOM', 'SECONDS', 'LINENO', 'FUNCNAME', 'GROUPS', 'HISTCMD', 'HOSTNAME', 'SHLVL', 'SHELLOPTS', 'PPID', 'UID', 'EUID',
  'match', 'MATCH', 'mbegin', 'MBEGIN', 'mend', 'MEND', 'argv', 'ARGC', 'status', 'ERRNO', 'TTYIDLE', 'funcstack', 'functrace', 'funcfiletrace',
  'funcsourcetrace', 'EPOCHSECONDS', 'EPOCHREALTIME', 'epochtime', 'COLUMNS', 'LINES', 'TTY',
  'COMP_CWORD', 'COMP_KEY', 'COMP_LINE', 'COMP_POINT', 'COMP_TYPE', 'COMP_WORDBREAKS', 'COMP_WORDS',
  'path', 'cdpath', 'fpath', 'manpath', 'mailpath', 'module_path', 'fignore', 'psvar', 'nameddirs', 'userdirs', 'jobtexts', 'jobdirs', 'jobstates',
  'history', 'historywords', 'aliases', 'galiases', 'saliases', 'functions', 'parameters', 'commands', 'watch', 'options', 'widgets', 'modules', 'mapfile',
]);
const isShellSet = (name: string): boolean => SHELL_NAME_RE.test(name) && !/^_[A-Za-z0-9_]/.test(name) || SHELL_NAMES.has(name);

/** Builtins of other shells that write a variable. */
const OTHER_SHELL_WRITERS: ReadonlySet<string> = new Set(['vared', 'sysread', 'strftime', 'zstat', 'zparseopts', 'setenv', 'zstyle', 'zformat', 'private']);

/** What the command sets. The names in the first two sets are in lower case: some shells tie names that differ only in case. */
interface CommandNames {
  /** The names that get a value or are unset, so not one that `export` or `readonly` only marks. */
  all: ReadonlySet<string>;
  /** The names whose new value could change which host an address names. */
  moving: ReadonlySet<string>;
  /** The names with one plain value, for a path. */
  values: ReadonlyMap<string, string>;
  /** The names with values as written: whether each stays one word outside quotes, and whether one can be empty. */
  texts: ReadonlyMap<string, { isWord: boolean; canBeEmpty: boolean }>;
}
const NO_NAMES: CommandNames = { all: new Set(), moving: new Set(), values: new Map(), texts: new Map() };
const isSet = (name: string, assigned: CommandNames): boolean => assigned.all.has(name.toLowerCase()) || isShellSet(name);
const isMoving = (name: string, assigned: CommandNames): boolean => assigned.moving.has(name.toLowerCase()) || isShellSet(name);

/** `NAME=value` with a value that can only be a user name or a port. */
const PLAIN_ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_-]*$/;

/** `NAME=value` with a value that can be put in a path as it is. */
const PATH_ASSIGNMENT_RE = /^([A-Za-z_][A-Za-z0-9_]*)=((?!.*\.\.)[A-Za-z0-9._/-]{0,100})$/;

const ASSIGNMENT_RE = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s;
/** A value that is one word outside quotes: no blank, variable, backslash, parenthesis, `~` or character of a file name pattern. */
const WORD_RE = /^[^\s\u0000-\u001f*?[\]\\()~]*$/;
/** Shell variables that always hold a number. */
const NUMBER_NAMES: ReadonlySet<string> = new Set(['$', '?', '#']);

const addAll = (to: Set<string>, names: readonly string[]): Set<string> => {
  for (const n of names) to.add(n.toLowerCase());
  return to;
};

/** The builtin of a statement without `command` or `builtin` before it, and its operands. */
function builtinOf(words: WordToken[]): { name: string; args: string[]; isWrapped: boolean } {
  const cmd = words.find(w => w.role === 'command');
  if (!cmd) return { name: '', args: [], isWrapped: false };
  const argv = [cmd, ...words.filter(w => w.role === 'argument')].map(wordText);
  let i = 0;
  while (i < argv.length - 1 && ['command', 'builtin'].includes(baseName(argv[i]!))) {
    i++;
    while (argv[i] === '-p' || argv[i] === '--') i++;
  }
  return { name: baseName(argv[i] ?? ''), args: argv.slice(i + 1), isWrapped: i > 0 };
}

const textOf = (value: string): { isWord: boolean; canBeEmpty: boolean } =>
  ({ isWord: WORD_RE.test(value), canBeEmpty: value.replace(PLACEHOLDER_RE, '') === '' });

function commandNames(statements: WordToken[][], names: string[], work?: ReadingWork): CommandNames {
  const removed: string[] = [];
  /** For each credential (lower case) its last use. In a `foreach` loop every use can come again. */
  const lastUse = new Map<string, number>();
  const isLoop = statements.some(words => builtinOf(words).name === 'foreach');
  statements.forEach((words, i) => {
    for (const w of words) {
      if (work) work.steps++;
      for (const n of namesIn(wordText(w), names)) if (isCredentialName(n)) lastUse.set(n.toLowerCase(), isLoop ? Infinity : i);
    }
  });
  statements.forEach((words, i) => {
    const { name, args } = builtinOf(words);
    for (const a of name === 'unset' ? args : []) {
      if (work) work.steps++;
      if (a.startsWith('-')) continue;
      const n = stripSubscript(a);
      // A credential that is removed after its last use keeps its service.
      if (!isCredentialName(n) || (lastUse.get(n.toLowerCase()) ?? -1) > i) removed.push(n);
    }
  });
  /** For each statement its builtin, and whether that only marks a name or gives it a value as it is written. */
  const builtins = statements.map((words) => {
    const cmd = words.find(w => w.role === 'command');
    const name = cmd === undefined ? '' : wordText(cmd);
    const options = DECLARING_BUILTINS.has(name)
      ? words.filter(w => w.role === 'argument').map(wordText).filter(a => /^[-+]/.test(a)) : [];
    return { name, marks: (name === 'export' || name === 'readonly') && options.every(o => /^-[pn-]$/.test(o)),
      declares: DECLARING_BUILTINS.has(name) && options.every(o => /^-(?:[rxg]+|-)$/.test(o)) };
  });
  /** The names (lower case) that are set, without the assignments that `leaveOut` accepts, by a bare assignment or `export`, or by any declaration. */
  const without = (leaveOut: (text: string) => boolean, anyDeclaration = false): Set<string> => {
    const found = scanAssignments(statements.map((words, i) => {
      const { name, marks, declares } = builtins[i]!;
      return words.filter((w) => {
        const isArgument = w.role === 'argument';
        if (isArgument && marks && /^[A-Za-z_][A-Za-z0-9_]*$/.test(wordText(w))) return false;
        return !((w.role === 'assignment' || (isArgument && (anyDeclaration ? declares : name === 'export'))) && leaveOut(wordText(w)));
      });
    }), names, work).names;
    return new Set([...found].map(n => n.toLowerCase()));
  };
  /** The assignments of `form` to names that the command sets in no other way and in no other case. */
  const only = <T>(form: RegExp, first: (value: string) => T, next: (before: T, value: string) => T | null, anyDeclaration = false): Map<string, T> => {
    const found = new Map<string, { name: string; is: T | null }>();
    const other = without((text) => {
      const m = form.exec(text);
      if (!m) return false;
      const key = m[1]!.toLowerCase();
      const before = found.get(key);
      const is = before === undefined ? first(m[2]!) : before.is === null || before.name !== m[1] ? null : next(before.is, m[2]!);
      found.set(key, { name: m[1]!, is });
      return true;
    }, anyDeclaration);
    addAll(other, removed);
    const out = new Map<string, T>();
    for (const [key, { name, is }] of found) if (is !== null && !other.has(key) && !isShellSet(name)) out.set(name, is);
    return out;
  };
  return {
    all: addAll(without(() => false), removed),
    moving: addAll(without(text => PLAIN_ASSIGNMENT_RE.test(text)), removed),
    values: only<string>(PATH_ASSIGNMENT_RE, value => value, (before, value) => (before === value ? value : null)),
    texts: only(ASSIGNMENT_RE, textOf, (before, value) => ({ isWord: before.isWord && WORD_RE.test(value), canBeEmpty: before.canBeEmpty || textOf(value).canBeEmpty }), true),
  };
}

/** A long option with its value in the same word. */
const LONG_OPTION_VALUE_RE = /^--[a-z\d][a-z\d.-]*=/i;

/**
 * True when a word can become several words, or none: a variable that the
 * command or the shell sets stands outside double quotes, unless its value is
 * known to stay one word. `$@` splits inside them too. An option of
 * `valueLetters` whose attached value can be empty takes the next word. Behind
 * the `=` of a long option an empty value stays part of that word.
 */
function canSplit(w: WordToken, names: string[], assigned: CommandNames, valueLetters = ''): boolean {
  const text = wordText(w);
  const literal = text.replace(PLACEHOLDER_RE, '');
  const isOpenOption = literal.startsWith('-') && text.startsWith(literal)
    && [...literal].findIndex(c => valueLetters.includes(c)) === literal.length - 1;
  let hasNumber = false;
  let isFilled = false;
  let hasEmpty = false;
  let isOpen = false;
  for (const s of w.segments) {
    for (const name of namesIn(s.text, names)) {
      if (name === '@') return true;
      if (NUMBER_NAMES.has(name)) { hasNumber = true; continue; }
      if (!isSet(name, assigned)) continue;
      const known = assigned.texts.get(name);
      if (s.kind === 'bare' && !known?.isWord) return true;
      if (known?.canBeEmpty === false) isFilled = true;
      else if (s.kind === 'bare') hasEmpty = true;
      else isOpen = isOpenOption;
    }
  }
  const isGone = literal === '' && w.segments.every(s => s.kind === 'bare');
  return !hasNumber && (hasEmpty ? isGone || (literal.startsWith('-') && !LONG_OPTION_VALUE_RE.test(text)) : isOpen && !isFilled);
}

/** The command itself sets a user or port to something that can hold another host. */
const isMoved = (d: Destination, assigned: CommandNames): boolean =>
  d.kind !== 'unknown' && d.refs.some(n => isMoving(n, assigned));

/** Counts the steps of a reading. `limit` is checked where the names on standard input are
 *  compared: past it, when no foreign one is found there, the reading is `leftOut`, and each
 *  further set of destinations is compared with one or two of those names, not with all. */
export interface ReadingWork { steps: number; limit?: number }

/** What the name of a credential says about its service. */
interface CredentialReading {
  first: string;
  service: CredentialService | undefined;
  /** What can follow the first part in the name of an address variable. */
  stems: Stems;
  /** What can follow the name of the listed service in it. */
  serviceStems: Stems;
  general: boolean;
  /** The first part can name a service that is not listed. */
  named: boolean;
}

function readCredential(name: string): CredentialReading {
  const parts = nameParts(name);
  const listed = listedNameOf(parts);
  return {
    first: parts[0] ?? '',
    service: listed?.service,
    stems: stemsOf(parts, 1),
    serviceStems: stemsOf(parts, listed?.length ?? 0),
    general: isGeneralCredential(parts),
    named: parts[0] !== undefined && isUnlistedName(parts[0], isCredentialName),
  };
}

/** The path of a destination, with the plain values that the command gives its variables. */
interface KnownPath {
  path: string;
  pathSet: PathSet;
  /** The variables left in the path. */
  open: string[];
  /** The path as written, when a value was put in it. */
  written: { path: string; open: string[] } | null;
}
/** The longest path with values in it that is still read. */
const MAX_VALUED_PATH = 4096;

type HostDestination = Extract<Destination, { kind: 'host' | 'label' }> & KnownPath;
type VariableDestination = Extract<Destination, { kind: 'var' }> & KnownPath;

function knownPath(d: { path: string; pathRefs: string[] }, assigned: CommandNames): KnownPath {
  let pathSet: PathSet = 'no';
  let i = 0;
  const open: string[] = [];
  const isUnsure = UNSURE_PART_RE.test(d.path);
  const path = d.path.replace(/\0/g, () => {
    const name = d.pathRefs[i++] ?? '_';
    const value = assigned.values.get(name);
    if (value !== undefined && !isUnsure) return value;
    if (value !== undefined || isMoving(name, assigned)) pathSet = 'any';
    else if (isSet(name, assigned) && pathSet === 'no') pathSet = 'plain';
    open.push(name);
    return UNKNOWN_PART;
  });
  if (path !== d.path && path.length > MAX_VALUED_PATH) return { path: d.path, pathSet: 'any', open: d.pathRefs, written: null };
  return { path, pathSet, open, written: path === d.path ? null : { path: d.path, open: d.pathRefs } };
}

/** `path` with `OWN_KEY_PART` for each variable that holds a credential of the service. */
function withOwnKeys({ path, open }: { path: string; open: string[] }, service: CredentialService): string {
  if (!service.except.some(e => e.endsWith('+'))) return path;
  let i = 0;
  return path.replace(/\0/g, () => {
    const name = open[i++] ?? '';
    return isCredentialName(name) && listedNameOf(nameParts(name))?.service === service ? OWN_KEY_PART : UNKNOWN_PART;
  });
}

/** What a set of address variables asks of a service that is not listed: every first part, and every text after one. */
interface NamePool { firsts: Map<string, AddressReading>; rests: Set<string>; unreadable: boolean }
function poolOf(variables: readonly VariableDestination[]): NamePool {
  const pool: NamePool = { firsts: new Map(), rests: new Set(), unreadable: false };
  for (const { reading } of variables) {
    if (reading === null) { pool.unreadable = true; continue; }
    pool.firsts.set(`${reading.first} ${reading.named}`, reading);
    pool.rests.add(reading.rest);
  }
  return pool;
}

/** What has to follow the first part, or the name of the service, for one address variable to belong to a credential. */
interface Remainder { rest: string | null; serviceRest: string | null }

/**
 * Tells for each credential whether every destination of one call belongs to its
 * own service or is not outside at all. The destinations are compared once for
 * each listed service, and the distinct first parts of the address variables once
 * for each first part of a credential. What follows is compared up to the first
 * text that is no stem of the credential, so no more often than it has stems.
 */
class DestinationJudge {
  /** Every destination is on a private network: they take any credential. */
  readonly none: boolean;
  /** Some destination belongs to no credential. */
  private foreignToAll = false;
  private readonly hosts: HostDestination[] = [];
  private readonly variables: VariableDestination[] = [];
  private readonly answers = new Map<string, boolean>();
  private readonly hostAnswers = new Map<CredentialService, boolean>();
  private readonly variableAnswers = new Map<CredentialService, boolean>();
  private readonly remainders = new Map<string, Remainder[] | null>();
  private readonly firstAnswers = new Map<string, boolean>();
  private readonly paths = new Map<string, ReadPath>();
  private readonly pool: NamePool;
  /** The variables whose name says something about a service. */
  private readonly particularPool: NamePool;

  constructor(dests: readonly Destination[], private readonly assigned: CommandNames, private readonly work?: ReadingWork,
    /** What the names of the call say, read once. */
    private readonly credentialOf: (name: string) => CredentialReading = readCredential) {
    const seen = new Set<string>();
    for (const d of dests) {
      const isKnown = d.kind !== 'unknown' && !isMoved(d, assigned);
      if (isKnown && d.kind === 'host' && isPrivateHost(d.host)) continue;
      this.step();
      if (!isKnown || (d.kind !== 'host' && isSet(d.name, assigned))) { this.foreignToAll = true; continue; }
      const known = knownPath(d, assigned);
      const key = JSON.stringify(d.kind === 'var' ? [d.name, d.labels, known] : [d.kind, d.host, known]);
      if (seen.has(key)) continue;
      seen.add(key);
      if (d.kind === 'var') this.variables.push({ ...d, ...known });
      else this.hosts.push({ ...d, ...known });
    }
    this.pool = poolOf(this.variables);
    this.particularPool = poolOf(this.variables.filter(d => !d.general));
    // A call without a destination goes to one that is not known.
    this.none = dests.length > 0 && seen.size === 0 && !this.foreignToAll;
    if (dests.length === 0) this.foreignToAll = true;
  }

  /** `null` stands for a credential whose name is not known. */
  isForeign(credential: string | null): boolean {
    if (this.none) return false;
    if (this.foreignToAll || credential === null) return true;
    let answer = this.answers.get(credential);
    if (answer === undefined) this.answers.set(credential, answer = !this.isOwn(credential));
    return answer;
  }

  /** No address variable: what is own depends only on the service of a credential, and on
   *  whether the command sets it. */
  get hostsOnly(): boolean { return this.variables.length === 0; }

  private step(): void { if (this.work) this.work.steps++; }

  private isOwn(credential: string): boolean {
    this.step();
    // The name of a credential says nothing about its service when the command sets it.
    if (isSet(credential, this.assigned)) return false;
    const c = this.credentialOf(credential);
    if (this.hosts.length > 0 && !(c.service && this.hostsAreOf(c.service))) return false;
    if (this.variables.length === 0) return true;
    if (!c.service) return this.isOwnUnlisted(c);
    return this.variablesTakeNoData(c.service) && (this.remaindersFor(c, c.service)?.every((r) => {
      this.step();
      return (r.rest !== null && isStem(c.stems, r.rest)) || (r.serviceRest !== null && isStem(c.serviceStems, r.serviceRest));
    }) ?? false);
  }

  private isOwnUnlisted(c: CredentialReading): boolean {
    const pool = c.general ? this.particularPool : this.pool;
    if (pool.unreadable) return false;
    const key = `${c.first} ${c.general}`;
    let matches = this.firstAnswers.get(key);
    if (matches === undefined) {
      matches = true;
      for (const a of pool.firsts.values()) {
        this.step();
        if (a.first !== c.first && !isSameName(c, a)) { matches = false; break; }
      }
      this.firstAnswers.set(key, matches);
    }
    if (!matches) return false;
    for (const rest of pool.rests) {
      this.step();
      if (!isStem(c.stems, rest)) return false;
    }
    return true;
  }

  /** No address variable is followed by a path, or has labels in front, that the service leaves out. */
  private variablesTakeNoData(service: CredentialService): boolean {
    let answer = this.variableAnswers.get(service);
    if (answer === undefined) {
      answer = service.except.length === 0 || this.variables.every((d) => {
        this.step();
        return !this.isLeftOut(service, d.labels, null, d);
      });
      this.variableAnswers.set(service, answer);
    }
    return answer;
  }

  /** A value of the command may not be there yet, so the path as written counts too. */
  private isLeftOut(service: CredentialService, labels: string, host: string | null, d: KnownPath): boolean {
    if (service.except.length === 0) return false;
    return [d, d.written].some(p => p !== null && isLeftOut(service, labels, host, this.read(withOwnKeys(p, service)), d.pathSet, this.work));
  }

  private read(path: string): ReadPath {
    let read = this.paths.get(path);
    if (read === undefined) this.paths.set(path, read = readPath(path));
    return read;
  }

  private hostsAreOf(service: CredentialService): boolean {
    let answer = this.hostAnswers.get(service);
    if (answer === undefined) {
      answer = this.hosts.every((d) => {
        this.step();
        return isServiceAddress(service, d.host, d.path, d.pathSet) && (d.written === null || isServiceAddress(service, d.host, d.written.path, d.pathSet))
          && !this.isLeftOut(service, d.host, d.host, d);
      });
      this.hostAnswers.set(service, answer);
    }
    return answer;
  }

  /** What the rest of the credential's name has to match, or null when some variable belongs to another service. */
  private remaindersFor(c: CredentialReading, service: CredentialService): Remainder[] | null {
    const key = JSON.stringify([c.first, service.names[0]]);
    let found = this.remainders.get(key);
    if (found === undefined) this.remainders.set(key, found = this.compareNames(c, service));
    return found;
  }

  private compareNames(c: CredentialReading, service: CredentialService): Remainder[] | null {
    const found = new Map<string, Remainder>();
    for (const d of this.variables) {
      this.step();
      if (service.vars.includes(d.name)) continue;
      const a = d.reading;
      if (a === null) return null;
      const r: Remainder = {
        rest: a.first === c.first ? a.rest : null,
        serviceRest: a.service === service ? a.serviceRest : null,
      };
      if (r.rest === null && r.serviceRest === null) return null;
      found.set(JSON.stringify([r.rest, r.serviceRest]), r);
    }
    return [...found.values()];
  }
}

/** Two forms of one name: of one product, or a short and a long form. */
const isSameName = (c: CredentialReading, a: AddressReading): boolean =>
  isSameProduct(c.first, a.first) || (c.named && a.named && (a.first.startsWith(c.first) || c.first.startsWith(a.first)));

interface SinkReading {
  urls: WordToken[];
  /** Credential-bearing option values, by position. */
  values: Array<{ position: CredentialEgressPosition; text: string; proxy: boolean }>;
  /** The URL can come from somewhere other than argv (`-K`, `@file`, `--variable`, `--expand-*`). */
  indirectUrl: boolean;
  /** curl adds the name of an uploaded file to an address that ends in a slash. */
  uploads: boolean;
  /** Some option reads request data from stdin. */
  readsStdin: boolean;
}

const DATA_STDIN_RE = /^@(?:-|\/dev\/stdin)$/;
/** `@file` or `name@file`; behind a `=` the text is sent as it is. */
const ENCODED_STDIN_RE = /^[^=@]*@(?:-|\/dev\/stdin)$/;
/** `name=<file` or `name=@file,file`, each with parameters behind `;`, or a file of headers in
 *  one of those. Any text can follow a quoted name. */
const FORM_STDIN_RE = /^[^=]*=(?:<|@(?:[^]*,)?)\s*(?:"(?:-|\/dev\/stdin)"|(?:-|\/dev\/stdin)\s*(?:[;,]|$))|;\s*headers=[@<]\s*(?:"\/dev\/stdin"|\/dev\/stdin\s*(?:[;,]|$))/i;
/** `.` is standard input too, read without blocking. */
const UPLOAD_STDIN_RE = /^(?:[-.]|\/dev\/stdin)$/;
/** To wget `-` is the name of a file. */
const FILE_STDIN_RE = /^\/dev\/stdin$/;
/**
 * The options whose value is checked for a read of stdin, and the values that
 * count. `--data-raw`, `--form-string`, `--post-data` and `--body-data` send
 * their value as it is.
 */
const STDIN_VALUES: Record<ShadowSink, ReadonlyMap<string, RegExp>> = {
  curl: new Map([
    ['-d', DATA_STDIN_RE], ['--data', DATA_STDIN_RE], ['--data-ascii', DATA_STDIN_RE], ['--data-binary', DATA_STDIN_RE], ['--json', DATA_STDIN_RE],
    ['--data-urlencode', ENCODED_STDIN_RE], ['-F', FORM_STDIN_RE], ['--form', FORM_STDIN_RE], ['-T', UPLOAD_STDIN_RE], ['--upload-file', UPLOAD_STDIN_RE],
  ]),
  wget: new Map([['--post-file', FILE_STDIN_RE], ['--body-file', FILE_STDIN_RE]]),
};

const WEB_SCHEME_RE = /^https?$/i;

/**
 * Read one curl/wget statement's argv for the enforcing rule. Unlike
 * `urlOperands`, this never bails out: an unknown long option is read as a
 * flag, which can at most turn a value into a URL operand (a destination
 * that is not an issuer, so the reading errs towards a finding).
 */
function readSinkArgv(sink: ShadowSink, words: WordToken[]): SinkReading {
  const out: SinkReading = { urls: [], values: [], indirectUrl: false, uploads: false, readsStdin: false };
  let expect: { option: string; position: CredentialEgressPosition | 'upload' | 'url' | null; scheme?: boolean } | null = null;
  let positional = false;
  let proxy = false;
  const shortPos = sink === 'curl' ? CURL_SHORT_POSITION : WGET_SHORT_POSITION;
  /** wget follows links, and to other hosts too. */
  let recurses = false;
  let spansHosts = false;
  const takeValue = (option: string, position: CredentialEgressPosition | 'upload' | 'url' | null, w: WordToken, text: string): void => {
    if (position === 'url') { out.urls.push(w); return; }
    if (STDIN_VALUES[sink].get(option)?.test(text)) out.readsStdin = true;
    if (position === 'upload' && sink === 'curl') out.uploads = true;
    if (position !== null && position !== 'upload') out.values.push({ position, text, proxy });
  };
  for (const w of words) {
    const a = wordText(w);
    if (expect) {
      takeValue(expect.option, expect.position, w, a);
      if (expect.scheme && !WEB_SCHEME_RE.test(a)) out.indirectUrl = true;
      expect = null;
      continue;
    }
    if (positional || a === '-' || !a.startsWith('-')) { out.urls.push(w); continue; }
    if (a === '--') { positional = true; continue; }
    proxy = false;
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq >= 0 ? a.slice(0, eq) : a;
      proxy = ['--proxy-header', '--proxy-user', '--proxy-password'].includes(name);
      const override = name.startsWith('--dns-') || ['--socks4', '--socks4a', '--socks5', '--socks5-hostname', '--proxy', '--proxy1.0', '--preproxy', '--alt-svc', '--connect-to', '--resolve', '--doh-url', '--unix-socket', '--abstract-unix-socket'].includes(name);
      if (sink === 'wget' && name.length >= 4) {
        if (['--recursive', '--mirror', '--page-requisites'].some(o => o.startsWith(name))) recurses = true;
        if ('--span-hosts'.startsWith(name)) spansHosts = true;
      }
      const scheme = sink === 'curl' && name === '--proto-default';
      if (override || name.includes(MARKER_DELIM) || name === '--location-trusted' || isIndirectLong(sink, name)) out.indirectUrl = true;
      const position: CredentialEgressPosition | 'upload' | 'url' | null = LONG_URL[sink].has(name) ? 'url'
        : name === '--upload-file' ? 'upload'
          : (sink === 'wget' && (name === '--post-file' || name === '--body-file')) ? 'upload'
            : LONG_POSITION[sink].get(name) ?? (proxy || override ? 'auth' : null);
      if (eq >= 0) {
        const value = a.slice(eq + 1);
        if (position === 'url') out.urls.push({ ...w, segments: [{ kind: 'bare', span: w.span, text: value }] });
        else takeValue(name, position, w, value);
        if (scheme && !WEB_SCHEME_RE.test(value)) out.indirectUrl = true;
      } else if (position !== null || scheme || LONG_WITH_VALUE[sink].has(name)) {
        expect = { option: name, position, scheme };
      }
      continue;
    }
    for (let k = 1; k < a.length; k++) {
      const c = a[k]!;
      // A variable can hold any option.
      if (c === MARKER_DELIM) { out.indirectUrl = true; break; }
      proxy = sink === 'curl' && c === 'U';
      if ((sink === 'curl' && c === 'x') || SHORT_INDIRECT[sink].includes(c)) out.indirectUrl = true;
      if (sink === 'wget' && c === 'n') break;
      if (sink === 'wget' && 'rmp'.includes(c)) recurses = true;
      if (sink === 'wget' && c === 'H') spansHosts = true;
      if (!SHORT_WITH_VALUE[sink].includes(c)) continue;
      const position: CredentialEgressPosition | 'upload' | null = sink === 'curl' && c === 'T' ? 'upload' : (proxy || (sink === 'curl' && c === 'x')) ? 'auth' : shortPos[c] ?? null;
      if (k === a.length - 1) expect = { option: `-${c}`, position };
      else takeValue(`-${c}`, position, w, a.slice(k + 1));
      break;
    }
  }
  if (sink === 'curl' && out.urls.some(u => wordText(u).startsWith('@'))) out.indirectUrl = true;
  if (recurses && spansHosts) out.indirectUrl = true;
  return out;
}

/** The variables the shell expands in the word or here-document `text`. */
function variablesIn(text: string): string[] {
  // Single quotes quote only outside double quotes.
  const expanded = text.replace(/"(?:\\[^]|[^"\\])*"|'[^']*'|\\[^]/g, m => (m.startsWith('"') ? m : ' '));
  return [...expanded.matchAll(/\\[^]|\$\{?([A-Za-z_]\w*)/g)].flatMap(m => (m[1] === undefined ? [] : [m[1]]));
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
  if (dest.kind !== 'host') return false;
  // The operand is not quoted.
  const judge = new DestinationJudge([namesIn(raw, names).some(n => isShellSet(n) && !NUMBER_NAMES.has(n)) ? { kind: 'unknown' } : dest], NO_NAMES);
  const userinfo = authority.split('@');
  if (userinfo.length === 2 && namesIn(userinfo[0]!, names).some(n =>
    judge.isForeign(n))) return true;
  return namesIn(raw.split('#', 1)[0]!, names).some(n => isCredentialName(n)
    && judge.isForeign(n));
}

/**
 * The enforcing env-credential-egress reading of one exec command. Pure,
 * synchronous, bounded (one pre-pass, at most two lexes, then loops over tokens).
 * `fed` is what every here-document and `<<<` of the call hands on, to any of its
 * commands: a client that reads request data from stdin is taken to send all of it.
 */
export function credentialEgressForCommand(command: string, work?: ReadingWork, fed: readonly string[] = []): CredentialEgressReading {
  if (command.length > SHADOW_MAX_COMMAND_LENGTH) return { outcome: 'skipped', findings: [] };
  const pre = placeholderPrepass(command, true);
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
  const assigned = scanAssignments(statements, pre.names, work);
  const set = commandNames(statements, pre.names, work);
  // Do not change the Phase 2 shadow collector's assignment semantics.
  const opaque = assigned.opaqueTarget || [...assigned.names].some(changesRoute) || statements.some(words => {
    const { name: target, args, isWrapped } = builtinOf(words);
    const arg = args[0];
    if (target === 'trap') {
      const action = arg === '--' ? args[1] : arg;
      return !!action && !['-', '-l', '-p'].includes(action);
    }
    if (target === 'hash') return !!arg && arg.startsWith('-p');
    if (target === 'set' && /^[-+]A/.test(arg ?? '')) return true;
    if (target === 'print' && args.some(a => /^-[a-zA-Z]*v/.test(a))) return true;
    if (OTHER_SHELL_WRITERS.has(target)) return true;
    if (target === 'unset' && args.some(a => a.includes(MARKER) || /^-[a-zA-Z]*m/.test(a))) return true;
    // What arithmetic sets is not followed.
    if (['let', 'integer'].includes(target) || (DECLARING_BUILTINS.has(target) && args.some(a => /^-[a-zA-Z]*i/.test(a)))) return true;
    // Some shells split a value here, and the rest can be more assignments.
    if (DECLARING_BUILTINS.has(target) && words.some(w => w.role === 'argument' && canSplit(w, pre.names, set))) return true;
    const printfWriter = target === 'printf' && (arg?.startsWith('-v') === true
      || leadingExpansionIsOpaque(target, args));
    return ['eval', 'source', '.'].includes(target)
      || (isWrapped && (ASSIGNING_BUILTINS.has(target) || printfWriter));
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

  const credentials = new Map<string, CredentialReading>();
  const credentialOf = (name: string): CredentialReading => {
    let c = credentials.get(name);
    if (c === undefined) credentials.set(name, c = readCredential(name));
    return c;
  };
  const fedCredentials = [...new Set(fed.flatMap(variablesIn))].filter(isCredentialName);
  /** One of them for each service, one without a service and one that the command sets. */
  const fedKinds = new Map(fedCredentials.map(name => [isSet(name, set) ? 'set' : credentialOf(name).service ?? null, name] as const));
  /** Whether some of them is foreign to a set of destinations, each set compared once. */
  const fedAnswers = new Map<string, boolean>();
  let isCut = false;
  const sendsFed = (dests: readonly Destination[], judge: DestinationJudge): boolean => {
    if (judge.none || fedCredentials.length === 0) return false;
    const key = JSON.stringify(dests);
    let answer = fedAnswers.get(key);
    if (answer === undefined) {
      const compare = (names: Iterable<string>): boolean => {
        for (const name of names) {
          if (judge.isForeign(name)) return true;
          if (work && ++work.steps > (work.limit ?? Infinity)) { isCut = true; return false; }
        }
        return false;
      };
      answer = compare(fedKinds.values()) || (!judge.hostsOnly && compare(fedCredentials));
      fedAnswers.set(key, answer);
    }
    return answer;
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
      || argWords.some(w => canSplit(w, pre.names, set, SHORT_WITH_VALUE[sink]))
      ? [{ kind: 'unknown' }]
      : reading.urls.map((u) => {
        const d = destinationOf(wordText(u), pre.names);
        // `_` stands for the file name.
        return reading.uploads && d.kind !== 'unknown' && /^(?:.*\/)?$/s.test(d.path)
          ? { ...d, path: `${d.path || '/'}${UNKNOWN_PART}`, pathRefs: [...d.pathRefs, '_'] } : d;
      });
    const judge = new DestinationJudge(dests, set, work, credentialOf);
    const foreign = (credential: string | null): boolean => judge.isForeign(credential);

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
    if (reading.readsStdin && !seen.has(`${sink}/stdin`) && sendsFed(dests, judge)) record(sink, 'stdin');
  });
  return { outcome: 'resolved', findings, ...(isCut ? { leftOut: true as const } : {}) };
}
