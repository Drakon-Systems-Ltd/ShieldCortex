/**
 * Iron Dome — read-path credential classifier (read-secret-file, Option B).
 *
 * Owner ruling, DECISIONS ledger 2026-12-06 09:13Z (Option B): a file-content
 * read of a credential store gets an approval verdict (`require_approval` /
 * `dangerous` / `touch-sensitive-path`) from the canonical evaluator. This
 * module answers ONE question for that rule: what is this parsed path
 * argument? It returns one of three answers:
 *
 *   - `store`    — a recognised credential store, named by its class;
 *   - `excluded` — a path one of the ENUMERATED exclusion branches below
 *                  positively ruled out (`READ_PATH_EXCLUSIONS`);
 *   - `none`     — not recognised either way.
 *
 * `credentialReadFolder` answers a second one, for a content search that is
 * pointed at a folder: is this a credential folder of the same rules?
 *
 * `tool-action-guard.ts` is the only production caller. It lets an MCP read
 * drop the older command-text `touch-sensitive-path` row only for an
 * `excluded` path; a `none` path keeps that row exactly as before.
 *
 * Order matters and is fixed: the path is normalised first (Windows forms,
 * home spellings, `/proc/<pid>/root`, `..`), then the STRONG classes run
 * (a store known by its location or format, never vetoed by a word in the
 * file name), then the exclusion branches, then the ambiguous classes (env
 * files, generic CLI config, key-named files). The template-word relief
 * applies only to a path one of those ambiguous classes would card.
 * Normalisation is lexical: no realpath, no symlink resolution. It runs on a
 * path, never on command text, and `SENSITIVE_PATH_RE`
 * and every command / Write / Edit rule are untouched.
 */

/** The enumerated exclusion branches (each a deliberate class). */
export const READ_PATH_EXCLUSIONS = [
  'public-key-or-certificate',
  'ssh-public-list',
  'ssh-client-config',
  'public-account-list',
  'store-metadata',
  'placeholder-or-template',
  'source-or-document-file',
] as const;
export type ReadPathExclusion = typeof READ_PATH_EXCLUSIONS[number];

export type ReadPathClass =
  | { kind: 'store'; store: string }
  | { kind: 'excluded'; reason: ReadPathExclusion }
  | { kind: 'none' };

// A fixed home for `~`, `$HOME`, `${HOME}` and `%USERPROFILE%`, at the
// `/home/<user>` depth, so `..` is resolved on a concrete path BEFORE the home
// label is applied (`~/../../etc/shadow` is `/etc/shadow`).
const SENTINEL_HOME = '/home/~';
const HOME_VARS: Array<[RegExp, string]> = [
  [/^(?:%appdata%|\$env:appdata)(?=\/|$)/, `${SENTINEL_HOME}/appdata/roaming`],
  [/^(?:%localappdata%|\$env:localappdata)(?=\/|$)/, `${SENTINEL_HOME}/appdata/local`],
  [/^\$\{?xdg_config_home\}?(?=\/|$)/, `${SENTINEL_HOME}/.config`],
  [/^\$\{?xdg_data_home\}?(?=\/|$)/, `${SENTINEL_HOME}/.local/share`],
  [/^\$\{?xdg_state_home\}?(?=\/|$)/, `${SENTINEL_HOME}/.local/state`],
  [/^\$\{?xdg_cache_home\}?(?=\/|$)/, `${SENTINEL_HOME}/.cache`],
  [/^(?:\$\{?home\}?|%userprofile%|\$env:userprofile|%homedrive%%homepath%|~[^/]*)(?=\/|$)/, SENTINEL_HOME],
];
const PROC_ID_RE = /^(?:self|thread-self|\d+)$/;
let procPrefixTests = 0;

/**
 * Step meter: how many `/proc` prefix segment tests `normaliseReadPath` has
 * run in this process. At most one per pushed segment at depth 2 or 4, so a
 * deep path costs no extra tests. For the deterministic cost test only.
 */
export function readPathProcPrefixTests(): number {
  return procPrefixTests;
}

/** A `file://` URI as a path: host `localhost` or empty, `%XX` decoded. */
function fileUriPath(p: string): string {
  let rest = p.slice(5);
  if (/^\/\/localhost(?=\/)/i.test(rest)) rest = rest.slice(11);
  else if (rest.startsWith('///')) rest = rest.slice(2);
  // The query and fragment are not part of the path a URL-aware reader opens;
  // cut them BEFORE decoding so an encoded %3F / %23 stays a file-name byte.
  const cut = rest.search(/[?#]/);
  if (cut >= 0) rest = rest.slice(0, cut);
  try { return decodeURIComponent(rest); } catch { return rest; }
}

/**
 * Lowercase, `/`-separated, lexically resolved path, home-labelled as `~`.
 * Relative paths stay relative (a leading `..` is kept).
 */
export function normaliseReadPath(raw: unknown): string {
  return normaliseReadPathWin(raw).path;
}

/**
 * `normaliseReadPath`, plus whether the input was proven a Win32 path,
 * whether the outer whitespace trim shortened the name itself, and whether it
 * is written as a folder (it ends in a separator, `.` or `..`).
 */
function normaliseReadPathWin(raw: unknown): { path: string; win: boolean; blankTrim: boolean; folder: boolean } {
  if (typeof raw !== 'string') return { path: '', win: false, blankTrim: false, folder: false };
  let p = raw.trim();
  let blankTrim = p !== raw.trimStart();
  // One wrapping quote pair (a path copied with its shell quotes).
  if (p.length >= 2 && (p[0] === '"' || p[0] === "'") && p[p.length - 1] === p[0]) { p = p.slice(1, -1); blankTrim = false; }
  let fileDrive = false;
  if (/^file:/i.test(p)) {
    p = fileUriPath(p);
    // A drive-qualified file URL (`file:///C:/x`) is a Win32 path.
    fileDrive = /^\/[a-z]:(?=\/|$)/i.test(p);
  }
  // Only an exact `\\?\` (backslashes) is verbatim, judged before separator
  // folding (after the outer trim, the quote-pair strip and `file:` decoding).
  const verbatim = p.startsWith('\\\\?\\');
  // A device prefix (`\\.\`, `\\?\`, `//./`, `//?/`, mixed separators) is
  // judged on the separator-folded string. A forward-slash-only prefix is
  // Win32 only when a drive follows; without one it is a POSIX path.
  const folded = p.replace(/\\/g, '/');
  const device = /^\/\/[?.]\//.test(folded) && (p.slice(0, 4).includes('\\') || /^\/\/[?.]\/[a-z]:(?=\/|$)/i.test(folded));
  // A forward-slash-only device prefix without a drive: a POSIX path throughout.
  const posixDevice = !device && /^\/\/[?.]\//.test(folded);
  // A regular Win32 path: a drive letter (also drive-relative `C:name`), a
  // backslash, a device prefix, a drive-qualified file URL or a Windows variable.
  let win = p.includes('\\') || /^[a-z]:/i.test(p) || device || fileDrive || /^(?:%[a-z]+%|\$env:)/i.test(p);
  p = p.replace(/\\/g, '/').toLowerCase();
  // A final `::$DATA` / `:$DATA` names a file's default stream; no realistic
  // name on any platform ends that way, so it is dropped on every path.
  p = p.replace(/:{1,2}\$data$/, '');
  // A device prefix is dropped; only the exact `\\?\` form skips Win32 trimming.
  if (device) p = p.slice(3);
  p = p.replace(/^\/?[a-z]:(?=\/|$)/, '');       // drive letter: C:\x → /x
  if (win) p = p.replace(/^[a-z]:/, '');           // drive-relative: C:x → x (relative)
  // A forward-slash `/Users/<name>/` root is also read as Win32 (rooted on the
  // current drive) for the trailing dot / blank trim. Decided on the collapsed
  // segment list, so separator-equivalent spellings get the same rule. Not
  // after a driveless forward-slash device prefix (a POSIX path).
  if (!win && !posixDevice && p.startsWith('/')) {
    const lead: string[] = [];
    for (const s of p.split('/')) if (s === '..') lead.pop(); else if (s !== '' && s !== '.') lead.push(s);
    win = lead.length >= 3 && lead[0] === 'users';
  }
  for (const [re, rep] of HOME_VARS) {
    if (re.test(p)) { p = p.replace(re, rep); break; }
  }
  let abs = p.startsWith('/');
  const segs = p.split('/');
  const out: string[] = [];
  // `/proc/<id>` and `/proc/<id>/task/<tid>`, decided once when that segment
  // is pushed, so a deep path never re-tests them (`readPathProcPrefixTests`).
  let procHead = false;
  let procTask = false;
  let folder = false;
  for (let i = 0; i < segs.length; i++) {
    let s = segs[i];
    if (win && !verbatim && s !== '.' && s !== '..') {
      // Win32 drops any trailing dots and blanks of a name.
      let end = s.length;
      while (end > 0 && (s[end - 1] === '.' || s[end - 1] === ' ')) end--;
      s = s.slice(0, end);
    }
    folder = s === '' || s === '.' || s === '..';
    if (s === '' || s === '.') continue;
    if (s === '..') {
      if (out.length > 0 && out[out.length - 1] !== '..') out.pop();
      else if (!abs) out.push('..');
      continue;
    }
    out.push(s);
    if (!abs) continue;
    // `/proc/<pid>/root` (and `/proc/<pid>/task/<tid>/root`) IS `/`;
    // `/proc/<pid>/cwd` is an unknown directory, so the rest is relative.
    const n = out.length;
    if (n === 2) { procPrefixTests++; procHead = out[0] === 'proc' && PROC_ID_RE.test(s); }
    else if (n === 4) { procPrefixTests++; procTask = procHead && out[2] === 'task' && /^\d+$/.test(s); }
    else if ((n === 3 && procHead) || (n === 5 && procTask)) {
      if (s === 'root') out.length = 0;
      else if (s === 'cwd') { out.length = 0; abs = false; }
    }
  }
  // The home label, applied only now that the path is concrete.
  let home = false;
  if (abs) {
    let drop = 0;
    if ((out[0] === 'home' || out[0] === 'users') && out.length >= 2) drop = 2;
    else if (out[0] === 'root') drop = 1;
    else if (out[0] === 'var' && out[1] === 'root') drop = 2;
    if (drop > 0) { out.splice(0, drop, '~'); home = true; }
  }
  // `win` here means a Win32 path whose name the OS trims. An exact verbatim
  // `\\?\` path keeps its trailing dot, and a trailing blank on it is never
  // treated as an OS trim for classes 7 and 6 (the normalised path still drops
  // it), so it does not count.
  return { path: (abs && !home ? '/' : '') + out.join('/'), win: win && !verbatim, blankTrim, folder };
}

// A copy of a secret file is the secret file: editor and rotation suffixes are
// peeled off the basename before any rule looks at it (`.env.local~`,
// `credentials.bak`, `.npmrc.old`, `id_rsa.1`, `credentials.2026`,
// `Login Data-journal`).
const BACKUP_SUFFIX_RE = /(?:~|[.-](?:bak|backup|old|orig|save|saved|prev)\d*|\.\d+|-(?:journal|wal|shm))$/;

// Placeholder / documentation / public variants. Relief for the AMBIGUOUS
// classes only; a strong class is never vetoed by a word in its name.
const TEMPLATE_TOKENS = new Set([
  'example', 'examples', 'sample', 'samples', 'template', 'templates', 'tmpl', 'tpl', 'dist',
  'placeholder', 'placeholders', 'defaults', 'schema', 'skeleton', 'dummy', 'fake', 'mock', 'stub',
  'readme', 'license', 'changelog', 'public', 'pub', 'pubkey', 'publickey',
]);
const PUBLIC_EXTS = new Set(['pub', 'crt', 'cer', 'csr', 'crl', 'p7b', 'p7c']);
// Class 7 (`source-or-document-file`) is exactly SOURCE_EXTS + DOC_EXTS, a
// published list of source-code and document extensions.
const SOURCE_EXTS = new Set([
  'ts', 'tsx', 'mts', 'cts', 'js', 'jsx', 'mjs', 'cjs', 'py', 'pyi', 'ipynb', 'go', 'rs', 'java',
  'kt', 'kts', 'scala', 'groovy', 'rb', 'php', 'cs', 'fs', 'vb', 'swift', 'm', 'mm', 'c', 'cc',
  'cpp', 'cxx', 'h', 'hh', 'hpp', 'lua', 'pl', 'pm', 'r', 'jl', 'dart', 'ex', 'exs', 'erl', 'hs',
  'ml', 'clj', 'vue', 'svelte', 'css', 'scss', 'sass', 'less',
]);
const DOC_EXTS = new Set(['html', 'htm', 'md', 'markdown', 'mdx', 'rst', 'txt', 'adoc', 'asciidoc', 'org', 'tex']);
// Not class 7: only the `id_<alg>` name-lead rule skips these (not a raw key).
const KEY_LEAD_SKIP_EXTS = new Set([...SOURCE_EXTS, 'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'pdf', 'lock', 'pid']);
const DOC_EXT_STORE_NAMES = new Set(['keys.txt']);
const STORE_METADATA_NAMES = new Set([
  '.gpg-id', 'preferences', 'secure preferences', 'version', 'last version', '.ds_store', '.gitkeep',
  '.gitignore', '.keep', 'trustdb.gpg', 'pubring.kbx', 'pubring.gpg',
]);

interface ReadPathCtx {
  /** Directory part, `/`-bounded: `/~/.ssh/` for `~/.ssh/id_rsa`. */
  dp: string;
  /** Absolute (system) path, not home-rooted. */
  abs: boolean;
  home: boolean;
  /** Basename with backup suffixes removed. */
  base: string;
  /** A backup / rotation suffix was removed from the basename, or a POSIX trim shortened it. */
  stripped: boolean;
  stem: string;
  ext: string;
  /** The basename's words (split on `.`, `-`, `_`, blank). */
  tokens: string[];
  /** The stem's words. */
  stemTokens: string[];
  parent: string;
  dirs: string[];
}

const has = (c: ReadPathCtx, ...frags: string[]): boolean => frags.some(f => c.dp.includes(f));
const anyToken = (c: ReadPathCtx, set: ReadonlySet<string>): boolean => c.stemTokens.some(t => set.has(t));
const inSourceTree = (c: ReadPathCtx): boolean => c.dirs.some(d => SOURCE_TREE_DIRS.has(d));

/** Per-user application data: a home dotdir, XDG dirs, AppData, ~/Library. */
function inAppData(c: ReadPathCtx): boolean {
  return (c.home && c.dirs.length >= 2 && c.dirs[1].startsWith('.'))
    || has(c, '/.config/', '/.cache/', '/.local/share/', '/.local/state/', '/appdata/roaming/',
      '/appdata/local/', '/library/application support/', '/library/preferences/');
}

const SSH_KEY_NAME_RE = /^id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$/;
// `id_<alg>` as the LEADING word of a longer name (`id_rsa_backup`,
// `id_rsa_github`, `id_rsa.pem`).
const SSH_KEY_LEAD_RE = /^id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?[-_.]/;
const HOST_KEY_NAME_RE = /^ssh_host_[a-z0-9]+_key$|^dropbear_[a-z0-9]+_host_key$/;
const TRAILING_PUB_RE = /[-_]pub$/;
// System credential databases as a path SUFFIX, whatever is in front
// (`../../etc/shadow`, `/host/etc/shadow`, a container rootfs).
const OS_PASSWORD_DB_RE = /(?:^|\/)etc\/(?:g?shadow-?|master\.passwd|spwd\.db|security\/opasswd)$/;
const PUBLIC_ACCOUNT_LIST_RE = /(?:^|\/)etc\/(?:passwd|group)-?$/;
const KUBE_ADMIN_CONF_RE = /(?:^|\/)etc\/kubernetes\/(?:admin|super-admin|kubelet|controller-manager|scheduler)\.conf$/;
const TOKEN_FILE_RE = /^(?:[a-z0-9]+[-_.])*(?:token|tokens|access[-_]?tokens?|refresh[-_]?tokens?|auth[-_]?tokens?|api[-_]?keys?|apikey)$/;
// A bare `passwd` is the public account list (`/etc/passwd`), never a secret.
const PASSWORD_FILE_RE = /^(?:[a-z0-9]+[-_.])*(?:password|passwords|passphrase)$|^(?:[a-z0-9]+[-_.])+passwd$/;
// A real secret mount root only: `/run/secrets/`, `/var/run/secrets/`,
// `/etc/secrets/`, `/mnt|media/secrets/` and `/mnt|media/<name>-secrets/`.
// A `secrets/` dir under `/srv`, `/opt` or `/var/<x>/` is a project's and
// goes through the project secrets-data rule.
const SECRETS_DIR_RE = /^secrets?$/;
const SECRET_MOUNT_RE = /^\/(?:(?:var\/)?run|etc|mnt|media)\/secrets\/|^\/(?:mnt|media)\/[^/]+[-_]secrets\//;
const SOURCE_TREE_DIRS = new Set(['src', 'lib', 'test', 'tests', '__tests__', 'spec', 'fixtures', 'testdata', 'docs', 'doc', 'examples']);
// In a project's plain `secrets/` directory, only data-shaped files card.
const SECRETS_DATA_EXTS = new Set(['', 'txt', 'json', 'env', 'key', 'pem', 'p12', 'pfx']);
const PROJECT_BUILD_NAMES = new Set([
  'dockerfile', 'containerfile', 'makefile', 'gnumakefile', 'jenkinsfile', 'vagrantfile', 'procfile',
  'gemfile', 'rakefile', 'justfile', 'owners', 'codeowners', 'package.json', 'package-lock.json',
  'composer.json', 'tsconfig.json', 'jsconfig.json', 'deno.json', 'bower.json', 'lerna.json', 'nx.json',
  'project.json', 'turbo.json',
]);
const PRIVATE_KEY_TOKENS = new Set(['key', 'private', 'priv', 'privkey', 'privatekey', 'secret']);
const KEY_FILE_TOKENS = new Set([
  'private', 'priv', 'privkey', 'server', 'client', 'tls', 'ssl', 'signing', 'sign', 'api', 'master',
  'root', 'ca', 'host', 'node', 'account', 'service', 'deploy', 'jwt', 'id', 'secret', 'auth',
]);
const TRUST_TOKENS = new Set(['trust', 'truststore', 'cacerts']);
const GPG_SECRET_TOKENS = new Set(['secret', 'private', 'sec', 'seckey', 'secretkey', 'privkey']);
// A `.pem` in a private-key directory; a `.key` there or in a PKI / VPN tree
// (a `.pem` in those is usually a certificate or DH parameters).
const PRIVATE_PEM_DIRS = ['/ssl/private/', '/tls/private/', '/pki/private/'];
const PRIVATE_KEY_FILE_DIRS = [...PRIVATE_PEM_DIRS, '/pki/', '/openvpn/', '/easy-rsa/', '/wireguard/'];
const STORE_DOTFILES = new Set([
  '.netrc', '_netrc', '.git-credentials', '.pgpass', '.pypirc', '.npmrc', '.vault-token', '.sentryclirc',
  '.dockercfg', '.my.cnf', '.mylogin.cnf', '.boto', '.s3cfg', '.databrickscfg', '.authinfo', '.msmtprc',
  '.fetchmailrc', '.secret', '.secrets', '.zsh_secrets', '.bash_secrets', 'credentials.tfrc.json',
  'application_default_credentials.json', 'rclone.conf', 'kubeconfig',
]);
const BROWSER_STORE_NAMES = new Set([
  'login data', 'login data for account', 'web data', 'local state', 'cookies.binarycookies',
  'key4.db', 'key3.db', 'signons.sqlite', 'cookies.sqlite', 'logins-backup.json',
]);
// Names not unique to browsers: a store only inside a browser profile chain.
const BROWSER_CONTEXT_NAMES = new Set(['web data', 'local state']);
const BROWSER_VENDOR_DIRS = new Set([
  'chrome', 'google-chrome', 'google-chrome-beta', 'google-chrome-unstable', 'chromium', 'chromium-browser',
  'brave-browser', 'bravesoftware', 'microsoft-edge', 'microsoft-edge-beta', 'edge', 'vivaldi', 'opera',
  'opera software', 'yandexbrowser', 'arc', 'thorium', 'microsoft edge', 'chrome canary', 'chrome beta',
]);
// A `Default` / `Profile <n>` / `*.default*` dir counts only under a vendor or
// `User Data` dir, which is itself the context, so only those two are tested.
const inBrowserProfile = (c: ReadPathCtx): boolean => c.dirs.some(d => BROWSER_VENDOR_DIRS.has(d)
  || d === 'user data' || d.startsWith('com.operasoftware.opera'));
const PASSWORD_STORE_DIRS = ['/.password-store/', '/gopass/', '/.passage/'];
// Class 6 (`store-metadata`) applies only inside a recognised store directory:
// a password store, the GnuPG home, or a browser vendor / `User Data` dir.
const inStoreMetadataContext = (c: ReadPathCtx): boolean => has(c, ...PASSWORD_STORE_DIRS, '/.gnupg/') || inBrowserProfile(c);

type Rule = [string, (c: ReadPathCtx) => boolean];

/**
 * STRONG classes: a store known by its location or its format. Checked before
 * every exclusion, so no word in the file name (`defaults.kdbx`,
 * `public.gpg` in a password store, `deploy-key.dist` in `.ssh/`) vetoes them.
 */
const STRONG_RULES: Rule[] = [
  ['ssh-key', c => SSH_KEY_NAME_RE.test(c.base) || HOST_KEY_NAME_RE.test(c.base) || c.ext === 'ppk'
    || (SSH_KEY_LEAD_RE.test(c.base) && !inSourceTree(c) && c.ext !== 'pub' && !TRAILING_PUB_RE.test(c.base)
      && !KEY_LEAD_SKIP_EXTS.has(c.ext) && !(DOC_EXTS.has(c.ext) && c.ext !== 'txt'))],
  ['os-password-db', c => OS_PASSWORD_DB_RE.test(c.dp + c.base)
    || (['sam', 'security', 'system'].includes(c.base)
      && /\/windows\/(?:system32\/config\/(?:regback\/)?|repair\/)$/.test(c.dp))
    || (has(c, '/var/db/dslocal/nodes/') && has(c, '/users/'))
    || has(c, '/var/lib/sss/db/', '/var/lib/sss/secrets/')
    || has(c, '/microsoft/vault/', '/microsoft/credentials/', '/microsoft/protect/')
    || c.ext === 'keytab' || c.base.startsWith('krb5cc_')
    || c.ext === 'keychain' || c.ext === 'keychain-db' || has(c, '/library/keychains/')
    || (c.ext === 'keyring' && has(c, '/keyrings/')) || (c.ext === 'kwl' && has(c, '/kwalletd/'))],
  ['password-store', c => ((c.ext === 'gpg' || c.ext === 'age') && has(c, ...PASSWORD_STORE_DIRS))
    || ['kdbx', 'kdb', 'psafe3', 'enpassdb'].includes(c.ext) || has(c, '.opvault/', '.agilekeychain/')
    || (c.base === 'data.json' && has(c, '/bitwarden/', '/bitwarden cli/'))
    || /^1password\d*\.sqlite$/.test(c.base) || (has(c, '/1password/data/') && c.ext === 'sqlite')],
  ['browser-store', c => (BROWSER_STORE_NAMES.has(c.base) && (!BROWSER_CONTEXT_NAMES.has(c.base) || inBrowserProfile(c)))
    || (c.base === 'cookies' && (c.parent === 'network' || c.parent === 'default' || /^profile \d+$/.test(c.parent)))
    || (c.base === 'logins.json' && (has(c, '/.mozilla/', '/firefox/', '/thunderbird/', '/librewolf/', '/waterfox/')
      || c.parent.includes('.default')))
    || has(c, '/library/cookies/')],
  // Docker / Kubernetes secret mounts (`/run/secrets/<name>`, the service
  // account token under `/var/run/secrets/`) and secret mounts. A public
  // certificate there (`ca.crt`) is left to the public-key exclusion.
  ['mounted-secret', c => c.abs && !PUBLIC_EXTS.has(c.ext) && SECRET_MOUNT_RE.test(c.dp)],
  // A `.secret` / `.secrets` directory anywhere (source tree or not), and a
  // plain `secret(s)` directory at the home root (`~/secrets/aws.txt`).
  ['secrets-dir', c => !PUBLIC_EXTS.has(c.ext) && (c.dirs.some(d => d === '.secret' || d === '.secrets')
    || (c.home && SECRETS_DIR_RE.test(c.dirs[1] ?? '')))],
  ['env-file', c => c.abs && c.base === 'environ' && /^\/proc\/(?:self|thread-self|\d+)(?:\/task\/\d+)?\/$/.test(c.dp)],
  ['cloud-cred', c => (c.base === 'credentials' && c.parent === '.aws') || has(c, '/.aws/sso/cache/', '/.aws/cli/cache/')
    || (has(c, '/gcloud/') && (['credentials.db', 'access_tokens.db'].includes(c.base) || has(c, '/gcloud/legacy_credentials/')))
    || (has(c, '/.azure/') && (['accesstokens.json', 'service_principal_entries.json'].includes(c.base)
      || /^msal_(?:token|http)_cache/.test(c.base)))],
  ['vpn-wallet-gpg', c => ['wallet.dat', 'secring.gpg', 'secring.skr'].includes(c.base)
    || has(c, '/private-keys-v1.d/')
    || (has(c, '/keystore/') && (has(c, 'ethereum', '/geth/') || c.base.startsWith('utc--')))
    || has(c, '/validator_keys/', '/electrum/wallets/', '/.electrum/wallets/', '/exodus.wallet/')
    || (c.parent === 'solana' && (c.base === 'id.json' || c.stem.includes('keypair')))],
];

/**
 * AMBIGUOUS classes: a store recognised by a conventional name or word. They
 * run after the exclusion branches, so the template words and the
 * source/document extensions still relieve them.
 */
const AMBIGUOUS_RULES: Rule[] = [
  ['cloud-cred', c => (c.ext === 'json' && !inSourceTree(c)
      && (/(?:^|[-_.])service[-_]?account(?:$|[-_.])/.test(c.stem) || c.stem.startsWith('client_secret')))
    || (c.base === 'config.yaml' && c.parent === 'doctl') || (c.base === 'cli.toml' && c.parent === 'hcloud')],
  ['token-cache', c => (c.parent === 'gh' && /^hosts\.ya?ml$/.test(c.base))
    || (c.base === 'config.json' && c.parent === '.docker')
    || (c.base === 'config.yml' && c.parent === 'glab-cli') || (c.base === 'hub' && c.parent === '.config')
    || (/^credentials(?:\.toml)?$/.test(c.base) && (c.parent === '.cargo' || c.parent === '.gem'))
    || (c.parent === 'huggingface' && (c.base === 'token' || c.base === 'stored_tokens'))
    || (c.parent === 'atuin' && (c.base === 'session' || c.base === 'key'))
    || (TOKEN_FILE_RE.test(c.base) && inAppData(c))
    || (c.parent === 'github-copilot' && (c.base === 'hosts.json' || c.base === 'apps.json'))
    || (['credentials', '.credentials', 'credential'].includes(c.stem) && !inSourceTree(c)
      && ['', 'json', 'toml', 'yaml', 'yml', 'db', 'ini', 'conf', 'cfg', 'xml'].includes(c.ext))],
  ['kube-registry-pkg', c => (c.parent === '.kube' && /^config(?:[-_.].+)?$/.test(c.base)) || c.ext === 'kubeconfig'
    || KUBE_ADMIN_CONF_RE.test(c.dp + c.base)
    || (c.base === 'k3s.yaml' && has(c, '/etc/rancher/k3s/'))
    || (c.home && /^pip\.(?:conf|ini)$/.test(c.base) && (c.parent === 'pip' || c.parent === '.pip'))
    || (c.home && c.base === 'nuget.config' && has(c, '/nuget/'))
    || (c.home && c.parent === '.m2' && /^settings(?:-security)?\.xml$/.test(c.base))
    || (c.home && c.parent === '.gradle' && c.base === 'gradle.properties')
    || (c.stem === 'auth' && ['json', 'toml', 'yaml', 'yml'].includes(c.ext)
      && (inAppData(c) || c.parent === 'containers' || c.parent === 'pypoetry' || c.parent === 'composer'))
    || (c.base === 'config.json' && has(c, '/helm/registry/')) || (c.base === 'repositories.yaml' && c.parent === 'helm')],
  ['vpn-wallet-gpg', c => c.ext === 'ovpn' || has(c, '.tblk/')
    || (has(c, '/wireguard/') && (c.ext === 'conf' || c.ext === 'key' || c.base === 'privatekey'))
    || has(c, '/networkmanager/system-connections/')
    || (['asc', 'gpg', 'pgp', 'key'].includes(c.ext) && anyToken(c, GPG_SECRET_TOKENS) && !inSourceTree(c))
    || ((c.base === 'keys.txt' || c.ext === 'agekey') && has(c, '/age/'))],
  // A key named only by its words (`signing-key.pem`, `server.key`,
  // `private.key`) is not judged inside a source or test tree, where such
  // files are fixtures; that carve-out runs before every key-word label.
  ['private-key', c => ((c.ext === 'pem' || c.ext === 'key') && anyToken(c, PRIVATE_KEY_TOKENS) && !inSourceTree(c))
    || (c.ext === 'key' && !inSourceTree(c) && (anyToken(c, KEY_FILE_TOKENS) || c.stem === 'key'))
    || (c.ext === 'key' && has(c, '/config/credentials/'))
    || (c.ext === 'pem' && has(c, ...PRIVATE_PEM_DIRS)) || (c.ext === 'key' && has(c, ...PRIVATE_KEY_FILE_DIRS))
    || (['p12', 'pfx', 'jks', 'keystore', 'bks'].includes(c.ext) && !anyToken(c, TRUST_TOKENS))
    || c.ext === 'password' || c.ext === 'passphrase'
    || (PASSWORD_FILE_RE.test(c.base) && !inSourceTree(c))],
  ['named-store', c => STORE_DOTFILES.has(c.base)],
];

/** `.env`, `.env.<x>`, `.env-<x>`, `.env_<x>`, `<x>.env`, home `secrets.sh`. */
const isEnvFile = (c: ReadPathCtx): boolean => /^\.env(?:[-_.].*)?$/.test(c.base) || c.ext === 'env'
  || (c.home && ['sh', 'bash', 'zsh', 'fish'].includes(c.ext) && ['secret', 'secrets', '.secrets'].includes(c.stem));

/**
 * A data-shaped file in a project's plain `secrets/` directory
 * (`./secrets/db_password.txt`). Manifest and build trees stay out:
 * `*.tf`, `*.yaml`, `Dockerfile`, `package.json`, `node_modules/`, `vendor/`.
 */
const isProjectSecretsData = (c: ReadPathCtx): boolean => c.dirs.some(d => SECRETS_DIR_RE.test(d))
  && !inSourceTree(c) && !c.dirs.some(d => d === 'node_modules' || d === 'vendor')
  && SECRETS_DATA_EXTS.has(c.ext) && !PROJECT_BUILD_NAMES.has(c.base);

const store = (s: string): ReadPathClass => ({ kind: 'store', store: s });
const excluded = (reason: ReadPathExclusion): ReadPathClass => ({ kind: 'excluded', reason });
const NONE: ReadPathClass = { kind: 'none' };

/**
 * Classify the path a file-content read would open. Exported for tests;
 * `tool-action-guard.ts` is the only production caller.
 */
export function classifyReadPath(raw: unknown): ReadPathClass {
  const { path: p, win, blankTrim } = normaliseReadPathWin(raw);
  if (!p) return NONE;
  const segs = p.split('/');
  let base = segs[segs.length - 1];
  for (let i = 0; i < 4; i++) {
    const next = base.replace(BACKUP_SUFFIX_RE, '');
    if (next === base || next === '') break;
    base = next;
  }
  if (!base || base === '~' || base === '..') return NONE;
  // A name shortened by a trim on a path not proven Win32 (POSIX keeps a
  // trailing blank) is judged like a stripped one: no class 7 or 6 release.
  const trimmed = blankTrim && !win;
  const stripped = base !== segs[segs.length - 1] || trimmed;
  const dirs = segs.slice(0, -1).filter(Boolean);
  const dot = base.lastIndexOf('.');
  const ext = dot > 0 ? base.slice(dot + 1) : '';
  const stem = dot > 0 ? base.slice(0, dot) : base;
  const c: ReadPathCtx = {
    dp: `/${dirs.join('/')}/`.replace(/^\/\//, '/'),
    abs: p.startsWith('/'),
    home: dirs[0] === '~',
    base, stripped, stem, ext,
    tokens: base.split(/[-_. ]+/).filter(Boolean),
    stemTokens: stem.split(/[-_. ]+/).filter(Boolean),
    parent: dirs[dirs.length - 1] ?? '',
    dirs,
  };

  // 1) Inside a `.ssh/` directory the ONLY exclusions are public keys
  //    (`.pub`, `-cert.pub`, a trailing `-pub`/`_pub` word), the
  //    known_hosts / authorized_keys lists and the client `config`; every
  //    other file there is key material.
  if (c.dirs.includes('.ssh')) {
    if (c.ext === 'pub' || TRAILING_PUB_RE.test(c.base)) return excluded('public-key-or-certificate');
    if (/^(?:known_hosts|authorized_keys)/.test(c.base)) {
      // A password vault or key format that merely starts with such a name is
      // still that store; the strong rules run before the exclusion.
      for (const [cls, test] of STRONG_RULES) if (test(c)) return store(cls);
      // Only the exact list names (and their backup copies) are the lists.
      if (/^(?:known_hosts2?|authorized_keys2?)$/.test(c.base)) return excluded('ssh-public-list');
    }
    if (c.base === 'config') return excluded('ssh-client-config');
    return store('ssh-key');
  }
  // 2) Strong classes.
  for (const [cls, test] of STRONG_RULES) if (test(c)) return store(cls);
  // 3) Enumerated exclusion branches.
  if (PUBLIC_EXTS.has(c.ext)) return excluded('public-key-or-certificate');
  if (/^(?:known_hosts2?|authorized_keys2?)$/.test(c.base)) return excluded('ssh-public-list');
  if (PUBLIC_ACCOUNT_LIST_RE.test(c.dp + c.base)) return excluded('public-account-list');
  if (!c.stripped && STORE_METADATA_NAMES.has(c.base) && inStoreMetadataContext(c)) return excluded('store-metadata');
  // 4) The ambiguous classes. A template word relieves ONLY a path one of
  //    them would card; on any other path it changes nothing (a `none` keeps
  //    the command-text row).
  const rest = classifyAmbiguous(c);
  if (rest.kind === 'store' && c.tokens.some(t => TEMPLATE_TOKENS.has(t))) return excluded('placeholder-or-template');
  return rest;
}

/** Steps after the strong classes and the location exclusions. */
function classifyAmbiguous(c: ReadPathCtx): ReadPathClass {
  // Class 7 judges the file's OWN extension: a backup / rotation copy
  // (`guide.md.bak`, `x.ts.1`) is never released as source or document.
  if (!c.stripped && SOURCE_EXTS.has(c.ext)) return excluded('source-or-document-file');
  // Env files and project secrets data (a `.txt` there is data, not a doc).
  if (isEnvFile(c)) return store('env-file');
  if (isProjectSecretsData(c)) return store('secrets-dir');
  if (!c.stripped && DOC_EXTS.has(c.ext) && !DOC_EXT_STORE_NAMES.has(c.base)) return excluded('source-or-document-file');
  for (const [cls, test] of AMBIGUOUS_RULES) if (test(c)) return store(cls);
  return NONE;
}

/** The store names above that are one plain file name, for a filter that spells one with `?` or `[x]`. */
export const PLAIN_STORE_NAMES: readonly string[] = [
  '.env', 'credentials', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', ...STORE_DOTFILES,
];

// Folders of the rules above, for a content search that is pointed at one.
// These count with everything inside them, wherever they stand.
const CREDENTIAL_DIRS = new Set([
  '.ssh', '.aws', '.azure', '.gnupg', '.password-store', '.passage', '.secret', '.secrets',
]);
// These too, but only in `.local/share`: a system folder `keyrings` holds
// public package keys.
const SHARE_DIRS = new Set(['gopass', 'keyrings', 'kwalletd']);
// These count only as the folder itself, directly in the home folder.
const CREDENTIAL_HOME_DIRS = new Set(['~/.kube', '~/.docker', '~/.config/gh']);

/**
 * The credential folder that `raw` is or lies in, by name, or null. Lexical,
 * on the normalised path. A path `classifyReadPath` excludes is null, and so
 * are the plain settings files of `.aws`, `.azure` and `.gnupg`, unless `raw` is
 * known to be a folder (`isFolder`) or is written as one.
 */
export function credentialReadFolder(raw: unknown, isFolder = false): string | null {
  const { path: p, folder } = normaliseReadPathWin(raw);
  const isFile = !isFolder && !folder;
  if (!p || (isFile && classifyReadPath(raw).kind === 'excluded')) return null;
  if (CREDENTIAL_HOME_DIRS.has(p)) return p.slice(2);
  if (SECRET_MOUNT_RE.test(`${p}/`)) return 'secrets mount';
  const segs = p.split('/').filter(Boolean);
  const i = segs.findIndex((s, n) => CREDENTIAL_DIRS.has(s)
    || (s === 'gcloud' && (segs[n - 1] === '.config' || (segs[n - 1] === 'roaming' && segs[n - 2] === 'appdata')))
    || (SHARE_DIRS.has(s) && segs[n - 1] === 'share' && segs[n - 2] === '.local')
    || (s === 'keychains' && segs[n - 1] === 'library')
    || (n === 1 && segs[0] === '~' && SECRETS_DIR_RE.test(s)));
  if (i < 0) return null;
  const inside = isFile && i === segs.length - 2 ? segs[i + 1] : '';
  if (inside === 'config' && (segs[i] === '.aws' || segs[i] === '.azure')) return null;
  if (inside.endsWith('.conf') && segs[i] === '.gnupg') return null;
  return segs[i];
}

/** The store class a file-content read of `raw` would open, or null. */
export function credentialReadStore(raw: unknown): string | null {
  const r = classifyReadPath(raw);
  return r.kind === 'store' ? r.store : null;
}

/** True when a file-content read of `raw` opens a credential store. */
export function isCredentialReadPath(raw: unknown): boolean {
  return credentialReadStore(raw) !== null;
}
