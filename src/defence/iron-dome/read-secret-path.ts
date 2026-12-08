/**
 * Iron Dome — read-path credential classifier (read-secret-file, Option B).
 *
 * Owner ruling, DECISIONS ledger 2026-12-06 09:13Z (Option B): a file-content
 * read tool (`Read`, `read_file`, `view`, `open`, `cat`, `head`, `tail`,
 * `less`, `more`, and the MCP `read_*file*` shapes) that opens a credential
 * store is a HOLD card (`require_approval` / `dangerous` /
 * `touch-sensitive-path`), never a block. This module answers ONE question for
 * that rule: is this parsed path argument a credential store?
 *
 * It runs on a path, never on command text, and it is used ONLY by the read
 * rule in `tool-action-guard.ts`. `SENSITIVE_PATH_RE` and every command /
 * Write / Edit rule are untouched, so no shell surface moves.
 *
 * Precision before recall: a card on an ordinary read is an uninstall-class
 * cost. Every rule below is a store CLASS taken from a tool's documented
 * default location or a file format that only ever holds secret material; a
 * name that merely contains `secret`, `token`, `key`, `password`, `auth`,
 * `vault` or `wallet` is never enough on its own.
 */

/** Lowercase, `/`-separated, `~`-rooted, lexically resolved path. */
export function normaliseReadPath(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  let p = raw.trim();
  // One wrapping quote pair (a path copied with its shell quotes).
  if (p.length >= 2 && (p[0] === '"' || p[0] === "'") && p[p.length - 1] === p[0]) p = p.slice(1, -1);
  p = p.replace(/\\/g, '/').toLowerCase();
  p = p.replace(/^file:\/\//, '');
  p = p.replace(/^\/\/[?.]\//, '');              // \\?\C:\…  and  \\.\C:\…
  p = p.replace(/^\/?[a-z]:(?=\/|$)/, '');       // drive letter: C:\x → /x
  for (const [re, rep] of HOME_ROOTS) {
    if (re.test(p)) { p = p.replace(re, rep); break; }
  }
  const abs = p.startsWith('/');
  const out: string[] = [];
  for (const s of p.split('/')) {
    if (s === '' || s === '.') continue;
    if (s === '..') {
      if (out.length > 0 && out[out.length - 1] !== '..') out.pop();
      else if (!abs) out.push('..');
      continue;
    }
    out.push(s);
  }
  return (abs && out[0] !== '~' ? '/' : '') + out.join('/');
}

// Home and per-user data roots, matched at the start of the lowercased path.
// `/users/<name>` covers macOS and a Windows profile once the drive is gone.
const HOME_ROOTS: Array<[RegExp, string]> = [
  [/^%appdata%(?=\/|$)|^\$env:appdata(?=\/|$)/, '~/appdata/roaming'],
  [/^%localappdata%(?=\/|$)|^\$env:localappdata(?=\/|$)/, '~/appdata/local'],
  [/^\$\{?xdg_config_home\}?(?=\/|$)/, '~/.config'],
  [/^\$\{?xdg_data_home\}?(?=\/|$)/, '~/.local/share'],
  [/^\$\{?xdg_state_home\}?(?=\/|$)/, '~/.local/state'],
  [/^\$\{?xdg_cache_home\}?(?=\/|$)/, '~/.cache'],
  [/^(?:\$\{?home\}?|%userprofile%|\$env:userprofile|%homedrive%%homepath%|~[^/]*)(?=\/|$)/, '~'],
  [/^\/(?:home|users)\/[^/]+(?=\/|$)|^\/(?:var\/)?root(?=\/|$)/, '~'],
];

// A copy of a secret file is the secret file: editor and rotation suffixes are
// peeled off the basename before any rule looks at it (`.env.local~`,
// `credentials.bak`, `.npmrc.old`, `id_rsa.1`, `Login Data-journal`).
const BACKUP_SUFFIX_RE = /(?:~|[.-](?:bak|backup|old|orig|save|saved|prev)\d*|\.\d{1,3}|-(?:journal|wal|shm))$/;

// Placeholder / documentation / public variants of any store (precision).
const NON_SECRET_TOKENS = new Set([
  'example', 'examples', 'sample', 'samples', 'template', 'templates', 'tmpl', 'tpl', 'dist',
  'placeholder', 'placeholders', 'defaults', 'schema', 'skeleton', 'dummy', 'fake', 'mock', 'stub',
  'readme', 'license', 'changelog', 'public', 'pub', 'pubkey', 'publickey',
]);
// Source, docs, media and metadata extensions are never a store unless the
// whole basename is a named store (`keys.txt`, age's identity file).
const NON_STORE_EXTS = new Set([
  'ts', 'tsx', 'mts', 'cts', 'js', 'jsx', 'mjs', 'cjs', 'py', 'pyi', 'ipynb', 'go', 'rs', 'java',
  'kt', 'kts', 'scala', 'groovy', 'rb', 'php', 'cs', 'fs', 'vb', 'swift', 'm', 'mm', 'c', 'cc',
  'cpp', 'cxx', 'h', 'hh', 'hpp', 'lua', 'pl', 'pm', 'r', 'jl', 'dart', 'ex', 'exs', 'erl', 'hs',
  'ml', 'clj', 'vue', 'svelte', 'html', 'htm', 'css', 'scss', 'sass', 'less', 'md', 'markdown',
  'mdx', 'rst', 'txt', 'adoc', 'asciidoc', 'org', 'tex', 'png', 'jpg', 'jpeg', 'gif', 'webp',
  'svg', 'ico', 'pdf', 'lock', 'pid',
  // Public certificate material.
  'pub', 'crt', 'cer', 'csr', 'crl', 'p7b', 'p7c',
]);
const CODE_EXT_STORE_NAMES = new Set(['keys.txt']);
// A plain-text file inside a directory that exists only to hold secrets (the
// `.secret` / `.secrets` store the shell rule already names, a secret mount)
// is a secret, not a doc: `~/.secrets/api.txt`.
const inSecretsDir = (dirs: string[]): boolean =>
  dirs.some(d => d === '.secret' || d === '.secrets') || /^\/(?:var\/)?run\/secrets(?:\/|$)/.test(dirs.join('/'));
// Public or non-secret files that live inside a store directory.
const NON_SECRET_BASENAMES = new Set([
  'known_hosts', 'known_hosts2', 'authorized_keys', 'authorized_keys2',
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
  stem: string;
  ext: string;
  /** The stem's words (split on `.`, `-`, `_`, blank). */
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
const HOST_KEY_NAME_RE = /^ssh_host_[a-z0-9]+_key$|^dropbear_[a-z0-9]+_host_key$/;
const TOKEN_FILE_RE = /^(?:[a-z0-9]+[-_.])*(?:token|tokens|access[-_]?tokens?|refresh[-_]?tokens?|auth[-_]?tokens?|api[-_]?keys?|apikey)$/;
// A bare `passwd` is the public account list (`/etc/passwd`), never a secret.
const PASSWORD_FILE_RE = /^(?:[a-z0-9]+[-_.])*(?:password|passwords|passphrase)$|^(?:[a-z0-9]+[-_.])+passwd$/;
// A `secrets` directory anywhere; a `<name>-secrets` one only on a system
// mount path (`/mnt/ci-secrets`), since in a repo that shape is usually a
// manifest tree (`k8s/sealed-secrets`, `external-secrets`).
const SECRETS_DIR_RE = /^\.?secrets?$/;
const SECRETS_MOUNT_DIR_RE = /^\/(?:mnt|media|run|var|etc|opt|srv)\/(?:[^/]+\/)*[a-z0-9.]+[-_]secrets?\//;
const SOURCE_TREE_DIRS = new Set(['src', 'lib', 'test', 'tests', '__tests__', 'spec', 'fixtures', 'testdata', 'docs', 'doc', 'examples']);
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
  'application_default_credentials.json', 'wallet.dat', 'secring.gpg', 'secring.skr', 'rclone.conf',
  'login data', 'login data for account', 'web data', 'local state', 'cookies.binarycookies',
  'key4.db', 'key3.db', 'signons.sqlite', 'cookies.sqlite', 'logins-backup.json', 'kubeconfig',
]);
// Inside `~/.ssh`: the client config (host aliases) and the sshd per-user
// files are not key material.
const SSH_DIR_NON_SECRET = new Set(['config', 'config.d', 'environment', 'rc']);

/** Store-class rules, first match wins. Each names its class for the card. */
const RULES: Array<[string, (c: ReadPathCtx) => boolean]> = [
  ['ssh-key', c => SSH_KEY_NAME_RE.test(c.base) || HOST_KEY_NAME_RE.test(c.base) || c.ext === 'ppk'
    || (has(c, '/.ssh/') && !has(c, '/.ssh/config.d/') && !SSH_DIR_NON_SECRET.has(c.base))],
  ['os-password-db', c => (c.abs && /^\/etc\/(?:g?shadow-?|master\.passwd|spwd\.db|security\/opasswd)\/$/.test(c.dp + c.base + '/'))
    || (['sam', 'security', 'system'].includes(c.base)
      && /\/windows\/(?:system32\/config\/(?:regback\/)?|repair\/)$/.test(c.dp))
    || (has(c, '/var/db/dslocal/nodes/') && has(c, '/users/'))
    || has(c, '/var/lib/sss/db/', '/var/lib/sss/secrets/')
    || has(c, '/microsoft/vault/', '/microsoft/credentials/', '/microsoft/protect/')
    || c.ext === 'keytab' || c.base.startsWith('krb5cc_')
    || c.ext === 'keychain' || c.ext === 'keychain-db' || has(c, '/library/keychains/')
    || (c.ext === 'keyring' && has(c, '/keyrings/')) || (c.ext === 'kwl' && has(c, '/kwalletd/'))],
  ['password-store', c => ((c.ext === 'gpg' || c.ext === 'age') && has(c, '/.password-store/', '/gopass/', '/.passage/'))
    || ['kdbx', 'kdb', 'psafe3', 'enpassdb'].includes(c.ext) || has(c, '.opvault/', '.agilekeychain/')
    || (c.base === 'data.json' && has(c, '/bitwarden/', '/bitwarden cli/'))
    || /^1password\d*\.sqlite$/.test(c.base) || (has(c, '/1password/data/') && c.ext === 'sqlite')],
  ['browser-store', c => ['login data', 'login data for account', 'web data', 'local state', 'cookies.binarycookies',
    'key4.db', 'key3.db', 'signons.sqlite', 'cookies.sqlite', 'logins-backup.json'].includes(c.base)
    || (c.base === 'cookies' && (c.parent === 'network' || c.parent === 'default' || /^profile \d+$/.test(c.parent)))
    || (c.base === 'logins.json' && (has(c, '/.mozilla/', '/firefox/', '/thunderbird/', '/librewolf/', '/waterfox/')
      || c.parent.includes('.default')))
    || has(c, '/library/cookies/')],
  ['cloud-cred', c => (c.base === 'credentials' && c.parent === '.aws') || has(c, '/.aws/sso/cache/', '/.aws/cli/cache/')
    || (has(c, '/gcloud/') && (['credentials.db', 'access_tokens.db'].includes(c.base) || has(c, '/gcloud/legacy_credentials/')))
    || (has(c, '/.azure/') && (['accesstokens.json', 'service_principal_entries.json'].includes(c.base)
      || /^msal_(?:token|http)_cache/.test(c.base)))
    || (c.ext === 'json' && !inSourceTree(c)
      && (/(?:^|[-_.])service[-_]?account(?:$|[-_.])/.test(c.stem) || c.stem.startsWith('client_secret')))
    || (c.base === 'config.yaml' && c.parent === 'doctl') || (c.base === 'cli.toml' && c.parent === 'hcloud')],
  ['env-file', c => /^\.env(?:\.[^/]+)?$/.test(c.base) || c.ext === 'env'
    || (c.home && ['sh', 'bash', 'zsh', 'fish'].includes(c.ext) && ['secret', 'secrets', '.secrets'].includes(c.stem))
    || (c.abs && c.base === 'environ' && /^\/proc\/(?:self|\d+)\/$/.test(c.dp))],
  // Docker / Kubernetes secret mounts (`/run/secrets/<name>`, the service
  // account token under `/var/run/secrets/`).
  ['mounted-secret', c => /^\/(?:var\/)?run\/secrets\//.test(c.dp)],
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
    || (c.abs && /^\/etc\/kubernetes\/(?:admin|super-admin|kubelet|controller-manager|scheduler)\.conf$/.test(c.dp + c.base))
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
    || (has(c, '/keystore/') && (has(c, 'ethereum', '/geth/') || c.base.startsWith('utc--')))
    || has(c, '/validator_keys/', '/electrum/wallets/', '/.electrum/wallets/', '/exodus.wallet/')
    || (c.parent === 'solana' && (c.base === 'id.json' || c.stem.includes('keypair')))
    || has(c, '/private-keys-v1.d/')
    || (['asc', 'gpg', 'pgp', 'key'].includes(c.ext) && anyToken(c, GPG_SECRET_TOKENS))
    || ((c.base === 'keys.txt' || c.ext === 'agekey') && has(c, '/age/'))],
  // A key named only by its words (`signing-key.pem`, `server.key`) is not
  // judged inside a source or test tree, where such files are fixtures.
  ['private-key', c => ((c.ext === 'pem' || c.ext === 'key') && anyToken(c, PRIVATE_KEY_TOKENS) && !inSourceTree(c))
    || (c.ext === 'key' && !inSourceTree(c) && (anyToken(c, KEY_FILE_TOKENS) || c.stem === 'key'))
    || (c.ext === 'key' && has(c, '/config/credentials/'))
    || (c.ext === 'pem' && has(c, ...PRIVATE_PEM_DIRS)) || (c.ext === 'key' && has(c, ...PRIVATE_KEY_FILE_DIRS))
    || (['p12', 'pfx', 'jks', 'keystore', 'bks'].includes(c.ext) && !anyToken(c, TRUST_TOKENS))
    || c.ext === 'password' || c.ext === 'passphrase'
    || (PASSWORD_FILE_RE.test(c.base) && !inSourceTree(c))],
  ['named-store', c => STORE_DOTFILES.has(c.base)],
  ['secrets-dir', c => (c.dirs.some(d => SECRETS_DIR_RE.test(d)) && !inSourceTree(c)) || (c.abs && SECRETS_MOUNT_DIR_RE.test(c.dp))],
];

/**
 * The store class a file-content read of `raw` would open, or null. Exported
 * for tests; `tool-action-guard.ts` is the only production caller.
 */
export function credentialReadStore(raw: unknown): string | null {
  const p = normaliseReadPath(raw);
  if (!p) return null;
  const segs = p.split('/');
  let base = segs[segs.length - 1];
  for (let i = 0; i < 4; i++) {
    const next = base.replace(BACKUP_SUFFIX_RE, '');
    if (next === base || next === '') break;
    base = next;
  }
  if (!base || base === '~' || base === '..') return null;
  const dirs = segs.slice(0, -1);
  const dot = base.lastIndexOf('.');
  const ext = dot > 0 ? base.slice(dot + 1) : '';
  const stem = dot > 0 ? base.slice(0, dot) : base;
  const tokens = base.split(/[-_. ]+/).filter(Boolean);
  if (NON_SECRET_BASENAMES.has(base)) return null;
  if (tokens.some(t => NON_SECRET_TOKENS.has(t))) return null;
  if (NON_STORE_EXTS.has(ext) && !CODE_EXT_STORE_NAMES.has(base) && !(ext === 'txt' && inSecretsDir(dirs))) return null;
  const c: ReadPathCtx = {
    dp: `/${dirs.join('/')}/`.replace(/^\/\//, '/'),
    abs: p.startsWith('/'),
    home: dirs[0] === '~',
    base, stem, ext,
    stemTokens: stem.split(/[-_. ]+/).filter(Boolean),
    parent: dirs[dirs.length - 1] ?? '',
    dirs: dirs.filter(Boolean),
  };
  for (const [cls, test] of RULES) if (test(c)) return cls;
  return null;
}

/** True when a file-content read of `raw` opens a credential store. */
export function isCredentialReadPath(raw: unknown): boolean {
  return credentialReadStore(raw) !== null;
}
