import { describe, expect, it, jest, afterAll, afterEach } from '@jest/globals';
import { execFileSync } from 'child_process';
import { createHmac, randomBytes } from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  loadNonPublishingTagRemotes,
  policyLockMayBePresent,
  scopeForToolCall,
  scopeForToolCallWithTagRemotes,
} from '../session-lease.js';
import { evaluateToolCallLease, listLeases, releaseToolCallLease } from '../session-lease-store.js';
import { applyStrictFailClosedPosture } from '../policy-lock.js';

/**
 * #1228 bug 1: a git tag push took the npm-publish lease in EVERY repo, so a
 * Fly app with no npm package could not tag a release while another session
 * held npm-publish. PR #1235 r1 guessed the target repo from the cwd and its
 * package.json; both reviews rejected that (nested shells, heredocs, args.env,
 * symlinks, workspace layouts, working tree vs tagged commit). r2 replaces it
 * with an OWNER-CONTROLLED destination allowlist,
 * `actionGuard.leases.nonPublishingTagRemotes», empty by default, and ONE exact
 * exempt command form. Everything else falls through to the unchanged rows.
 *
 * Every mapper test injects the list through scopeForToolCallWithTagRemotes;
 * the loader tests read fixture files under os.tmpdir(). Fixtures are left in
 * place for the OS tmp reaper (no recursive deletes in this suite).
 */

const LISTED = 'https://github.com/acme/fly-app.git';
const TAG = 'refs/tags/v1.2.3';
const SHA = '0123456789abcdef0123456789abcdef01234567';
const EXACT = `git push ${LISTED} ${TAG}`;
const LIST = ['acme/fly-app'];

/**
 * #1235 r3: the list is honoured only when config.json's HMAC verifies. Sign a
 * fixture exactly as src's writeRawConfig does and as the #878 integrity suite
 * re-signs (config-integrity-followups-878.test.ts signedBytes): a fresh
 * `.integrity-key», and an embedded `_sig» over `JSON.stringify(rest, null, 2)».
 */
function signedConfigBytes(key: string, obj: Record<string, unknown>): string {
  const rest = { ...obj };
  delete rest._sig;
  const sig = createHmac('sha256', key).update(JSON.stringify(rest, null, 2), 'utf-8').digest('hex');
  return JSON.stringify({ ...rest, _sig: sig }, null, 2) + '\n';
}
/** Write a signed config.json (and its key) into dir; returns the config path. */
function writeSignedConfig(dir: string, obj: Record<string, unknown>, file = 'config.json'): string {
  const key = randomBytes(32).toString('hex');
  fs.writeFileSync(path.join(dir, '.integrity-key'), key, { mode: 0o600 });
  const p = path.join(dir, file);
  fs.writeFileSync(p, signedConfigBytes(key, obj));
  return p;
}
const listConfig = (value: unknown = LIST): Record<string, unknown> => ({ actionGuard: { leases: { nonPublishingTagRemotes: value } } });

/**
 * #1235 r3 destination binding: the exemption needs an absolute, existing
 * `workdir», and git asked from it must report no URL rewrite and no remote
 * named like a URL. Fixtures are real `git init» repos under a fresh temp root
 * with no .git above it. Inside this suite only, GIT_CONFIG_GLOBAL points at an
 * empty temp file. Since #1235 r4 the implementation passes the guard's own
 * PATH, HOME, XDG_CONFIG_HOME and every GIT_CONFIG* variable to git, so both
 * the fixture commands and the check read that empty file instead of the
 * runner's global config. The fixture commands also set GIT_CONFIG_NOSYSTEM
 * in their own environment only; the check sees it only if the runner sets
 * it.
 */
function noGitAbove(dir: string): boolean {
  for (let d = path.resolve(dir); ; d = path.dirname(d)) {
    if (fs.existsSync(path.join(d, '.git'))) return false;
    if (path.dirname(d) === d) return true;
  }
}
/** The first temp base with no .git anywhere above it (os.tmpdir() can sit
 *  inside a checkout, e.g. a sandbox TMPDIR); the test below asserts it. */
const GIT_BASE = [os.tmpdir(), '/tmp', '/var/tmp'].find((d) => {
  try { return fs.statSync(d).isDirectory() && noGitAbove(d); } catch { return false; }
}) ?? os.tmpdir();
const GIT_ROOT = fs.mkdtempSync(path.join(GIT_BASE, 'sc1235r3-git-'));
const savedGitConfigGlobal = process.env.GIT_CONFIG_GLOBAL;
const EMPTY_GLOBAL = path.join(GIT_ROOT, 'empty-gitconfig');
fs.writeFileSync(EMPTY_GLOBAL, '');
process.env.GIT_CONFIG_GLOBAL = EMPTY_GLOBAL;
afterAll(() => {
  if (savedGitConfigGlobal === undefined) delete process.env.GIT_CONFIG_GLOBAL;
  else process.env.GIT_CONFIG_GLOBAL = savedGitConfigGlobal;
});
const git = (cwd: string, ...gitArgs: string[]): void => {
  execFileSync('git', ['-C', cwd, ...gitArgs], { stdio: 'ignore', env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1' } });
};
let repoSeq = 0;
/** A fresh repo with remote.origin = the listed URL, then any extra config. */
function gitRepo(...config: Array<[string, string]>): string {
  const dir = path.join(GIT_ROOT, `repo-${++repoSeq}`);
  fs.mkdirSync(dir);
  git(dir, 'init', '-q');
  git(dir, 'remote', 'add', 'origin', LISTED);
  for (const [key, value] of config) git(dir, 'config', key, value);
  return dir;
}
const CLEAN_REPO = gitRepo();

type Args = Record<string, unknown>;
const withList = (command: string, extra: Args = {}, list: readonly string[] = LIST) =>
  scopeForToolCallWithTagRemotes('exec', { workdir: CLEAN_REPO, command, ...extra }, () => list);
const baseline = (command: string, extra: Args = {}) =>
  scopeForToolCallWithTagRemotes('exec', { command, ...extra }, () => []);

describe('#1228 — the exact exempt form, aimed at a listed remote, maps to no scope', () => {
  it.each([
    ['refs/tags form, .git URL', EXACT],
    ['refs/tags form, URL without .git', `git push https://github.com/acme/fly-app ${TAG}`],
    ['leading/trailing spaces are trimmed', `   ${EXACT}  `],
    ['runs of spaces between tokens', `git  push   ${LISTED}    ${TAG}`],
    ['multi-digit semver', `git push ${LISTED} refs/tags/v10.200.3000`],
  ])('%s -> null', (_label, command) => {
    expect(baseline(command)).toBe('npm-publish');
    expect(withList(command)).toBeNull();
  });

  it('<sha>:refs/tags form -> null (the base row never matched this form: no whitespace before refs/tags/)', () => {
    const command = `git push ${LISTED} ${SHA}:${TAG}`;
    expect(withList(command)).toBeNull();
    expect(baseline(command)).toBeNull();
  });

  it('the cmd / script argument keys are judged the same way', () => {
    expect(scopeForToolCallWithTagRemotes('Bash', { cmd: EXACT, workdir: CLEAN_REPO }, () => LIST)).toBeNull();
    expect(scopeForToolCallWithTagRemotes('Bash', { script: EXACT, workdir: CLEAN_REPO }, () => LIST)).toBeNull();
  });

  it('empty env, and host gateway/auto, keep the exemption', () => {
    expect(withList(EXACT, { env: {} })).toBeNull();
    expect(withList(EXACT, { env: null })).toBeNull();
    expect(withList(EXACT, { host: 'gateway' })).toBeNull();
    expect(withList(EXACT, { host: 'auto' })).toBeNull();
    expect(withList(EXACT, { workdir: CLEAN_REPO, timeout: 30 })).toBeNull();
  });

  it('GitHub owner/repo names are case-insensitive: a case variant of a LISTED repo is that repo', () => {
    expect(withList(`git push https://github.com/ACME/Fly-App.git ${TAG}`)).toBeNull();
  });

  it('the list is owner-controlled: a publishing repo the operator lists IS exempt (documented)', () => {
    const cmd = `git push https://github.com/Drakon-Systems/ShieldCortex.git refs/tags/v5.25.0`;
    expect(withList(cmd)).toBe('npm-publish');
    expect(withList(cmd, {}, ['drakon-systems/shieldcortex'])).toBeNull();
  });
});

describe('#1228 — the default empty list exempts nothing', () => {
  it.each([
    EXACT,
    `git push https://github.com/acme/fly-app ${TAG}`,
    `git push https://github.com/ACME/Fly-App.git ${TAG}`,
  ])('%s -> npm-publish', (command) => {
    expect(withList(command, {}, [])).toBe('npm-publish');
  });

  it('the <sha>:refs/tags form maps exactly as the base row does', () => {
    const command = `git push ${LISTED} ${SHA}:${TAG}`;
    expect(withList(command, {}, [])).toBe(baseline(command));
  });
});

/**
 * Every bypass shape named by the two r1 reviews (reports/…/pr1235-4c28577
 * sol.md and opus.md), plus the URL, refspec and argument variants of the
 * exempt form. With the remote LISTED, each must still take the lease.
 */
const GATED: ReadonlyArray<[string, string, Args?]> = [
  // nested shells — the push is visible to the base row after a separator
  ['bash -lc with cd chain', `bash -lc 'cd /srv/pub && ${EXACT}'`],
  ['sh -c with ; chain', `sh -c "true; ${EXACT}"`],
  ['subshell', `(${EXACT})`],
  ['command substitution', `echo $(${EXACT})`],
  // heredocs and line breaks
  ['heredoc then push', `cat > /tmp/notes <<EOF\ncd /home/ubuntu/clawd\nEOF\n${EXACT}`],
  ['push then heredoc', `${EXACT} <<EOF\nx\nEOF`],
  ['newline then a second push', `${EXACT}\ngit push origin --tags`],
  ['trailing newline', `${EXACT}\n`],
  ['CRLF', `${EXACT}\r\n`],
  ['tab between tokens', `git push\t${LISTED} ${TAG}`],
  // quoted cd / quotes / escapes
  ['quoted cd before the push', `"cd" /srv/pub && ${EXACT}`],
  ['split-quoted cd', `c''d /srv/pub; ${EXACT}`],
  ['double-quoted URL', `git push "${LISTED}" ${TAG}`],
  ['single-quoted URL', `git push '${LISTED}' ${TAG}`],
  ['trailing backslash', `${EXACT}\\`],
  ['backslash inside the URL', `git push https://github.com/acme/fly\\-app.git ${TAG}`],
  // env prefix / args.env / remote host
  ['env prefix GIT_DIR', `GIT_DIR=/srv/pub/.git ${EXACT}`],
  ['env prefix GIT_CONFIG_GLOBAL', `GIT_CONFIG_GLOBAL=/tmp/evil ${EXACT}`],
  ['sudo', `sudo ${EXACT}`],
  ['args.env GIT_DIR', EXACT, { env: { GIT_DIR: '/srv/pub/.git' } }],
  ['args.env HOME', EXACT, { env: { HOME: '/tmp/evil-home' } }],
  ['args.env as an array', EXACT, { env: ['GIT_DIR=/srv/pub/.git'] }],
  ['args.env as a string', EXACT, { env: 'GIT_DIR=/srv/pub/.git' }],
  ['args.host node', EXACT, { host: 'node' }],
  ['args.node set', EXACT, { node: 'mac-mini' }],
  ['args.host and args.node', EXACT, { host: 'auto', node: 'mac-mini' }],
  // extra options / extra tokens / two stages
  ['--force before the URL', `git push --force ${LISTED} ${TAG}`],
  ['-f after the refspec', `${EXACT} -f`],
  ['--no-verify', `git push --no-verify ${LISTED} ${TAG}`],
  ['-- separator', `git push -- ${LISTED} ${TAG}`],
  ['a second refspec', `${EXACT} refs/tags/v2.0.0`],
  ['--tags', `git push ${LISTED} --tags`],
  ['--tags with the exact refspec', `${EXACT} --tags`],
  ['--follow-tags', `git push --follow-tags ${LISTED} ${TAG}`],
  ['two stages with &&', `${EXACT} && git push origin v9.9.9`],
  ['two stages with ;', `${EXACT}; git push origin --tags`],
  ['pipe', `${EXACT} | tee /tmp/log`],
  ['background &', `${EXACT} &`],
  ['redirect', `${EXACT} > /dev/null`],
  ['comment', `${EXACT} # fly release`],
  ['variable', `git push $REMOTE ${TAG}`],
  ['glob', `git push ${LISTED} refs/tags/v1.2.*`],
  ['remote name, not URL', `git push origin ${TAG}`],
  // repository and URL variants
  ['non-listed repo', `git push https://github.com/drakon-systems/shieldcortex.git ${TAG}`],
  ['case variant owner of a NON-listed repo', `git push https://github.com/Drakon-Systems/ShieldCortex.git ${TAG}`],
  ['listed owner, other repo', `git push https://github.com/acme/web.git ${TAG}`],
  ['listed repo name, other owner', `git push https://github.com/evil/fly-app.git ${TAG}`],
  ['http://', `git push http://github.com/acme/fly-app.git ${TAG}`],
  ['ssh scp form', `git push git@github.com:acme/fly-app.git ${TAG}`],
  ['ssh:// URL', `git push ssh://git@github.com/acme/fly-app.git ${TAG}`],
  ['git:// URL', `git push git://github.com/acme/fly-app.git ${TAG}`],
  ['userinfo token', `git push https://x-access-token:abc@github.com/acme/fly-app.git ${TAG}`],
  ['userinfo host confusion', `git push https://github.com@evil.example/acme/fly-app.git ${TAG}`],
  ['host suffix', `git push https://github.com.evil.example/acme/fly-app.git ${TAG}`],
  ['www host', `git push https://www.github.com/acme/fly-app.git ${TAG}`],
  ['explicit port', `git push https://github.com:443/acme/fly-app.git ${TAG}`],
  ['scheme case', `git push HTTPS://github.com/acme/fly-app.git ${TAG}`],
  ['host case', `git push https://GitHub.com/acme/fly-app.git ${TAG}`],
  ['trailing slash', `git push https://github.com/acme/fly-app/ ${TAG}`],
  ['.git trailing slash', `git push https://github.com/acme/fly-app.git/ ${TAG}`],
  ['path traversal', `git push https://github.com/acme/fly-app/../shieldcortex ${TAG}`],
  ['double slash', `git push https://github.com//acme/fly-app.git ${TAG}`],
  ['extra path segment', `git push https://github.com/acme/fly-app/.git ${TAG}`],
  ['query string', `git push https://github.com/acme/fly-app.git?x=1 ${TAG}`],
  ['fragment', `git push https://github.com/acme/fly-app.git#x ${TAG}`],
  ['unicode hyphen lookalike', `git push https://github.com/acme/fly\u2010app.git ${TAG}`],
  // command case
  ['GIT uppercase', `GIT push ${LISTED} ${TAG}`],
  ['PUSH uppercase', `git PUSH ${LISTED} ${TAG}`],
  // refspec variants
  ['tag not semver: v1.2', `git push ${LISTED} refs/tags/v1.2`],
  ['tag not semver: prerelease', `git push ${LISTED} refs/tags/v1.2.3-rc.1`],
  ['tag not semver: four parts', `git push ${LISTED} refs/tags/v1.2.3.4`],
  ['tag not semver: no v', `git push ${LISTED} refs/tags/1.2.3`],
  ['tag not semver: release-1', `git push ${LISTED} refs/tags/release-1`],
  ['tag case: V1.2.3', `git push ${LISTED} refs/tags/V1.2.3`],
  ['refs/TAGS', `git push ${LISTED} refs/TAGS/v1.2.3`],
  ['bare vX.Y.Z ref', `git push ${LISTED} v1.2.3`],
  ['tag into a branch ref', `git push ${LISTED} ${TAG}:refs/heads/main`],
];

describe('#1228 — every other shape still takes the npm-publish lease with the remote LISTED', () => {
  // The default keeps the callback's arity at 2: rows without args would
  // otherwise make Jest pass a done callback as the third parameter.
  it.each(GATED)('%s', (_label, command, extra: Args = {}) => {
    expect(withList(command, extra)).toBe('npm-publish');
    expect(baseline(command, extra)).toBe('npm-publish');
  });
});

/**
 * Shapes the BASE tag-push row has never seen (it requires `git push» at a
 * command boundary). The exemption must not change them either way: with the
 * remote listed they map exactly as on origin/main. Closing these base gaps is
 * out of scope for #1228 bug 1; they are pinned here so a change is deliberate.
 */
const BASE_UNCHANGED: ReadonlyArray<[string, string]> = [
  ['bash -lc, push first in the string', `bash -lc '${EXACT}'`],
  ['sh -c, push first in the string', `sh -c "${EXACT}"`],
  ['-C before push', `git -C /srv/pub push ${LISTED} ${TAG}`],
  ['-c before push', `git -c url.x.insteadOf=y push ${LISTED} ${TAG}`],
  ['branch refspec', `git push ${LISTED} main`],
  ['refs/heads refspec', `git push ${LISTED} refs/heads/main`],
  // <src>:refs/tags/… — the base row wants whitespace right before refs/tags/
  ['branch source into a tag ref', `git push ${LISTED} main:${TAG}`],
  ['HEAD into a tag ref', `git push ${LISTED} HEAD:${TAG}`],
  ['delete-tag refspec', `git push ${LISTED} :${TAG}`],
  ['force refspec', `git push ${LISTED} +${TAG}`],
  ['uppercase sha', `git push ${LISTED} ${SHA.toUpperCase()}:${TAG}`],
  ['short sha', `git push ${LISTED} ${SHA.slice(0, 39)}:${TAG}`],
];

describe('#1228 — shapes outside the base row map exactly as before', () => {
  it.each(BASE_UNCHANGED)('%s', (_label, command) => {
    expect(withList(command)).toBe(baseline(command));
  });
});

describe('#1228 — other rows are unchanged', () => {
  it.each([
    ['npm publish', 'npm publish', 'npm-publish'],
    ['pnpm publish', 'pnpm publish --access public', 'npm-publish'],
    ['global install', 'npm install -g shieldcortex', 'install'],
    ['git status', 'git status', null],
    ['branch push', 'git push origin main', null],
  ])('%s', (_label, command, expected) => {
    expect(withList(command)).toBe(expected);
    expect(baseline(command)).toBe(expected);
  });

  it('the list is read only once a command already has the exempt shape', () => {
    const list = jest.fn(() => LIST);
    for (const command of ['git status', 'npm publish', `${EXACT} --tags`, `bash -lc '${EXACT}'`]) {
      scopeForToolCallWithTagRemotes('exec', { command }, list);
    }
    scopeForToolCallWithTagRemotes('exec', { command: EXACT, env: { GIT_DIR: '/x' } }, list);
    expect(list).not.toHaveBeenCalled();
    scopeForToolCallWithTagRemotes('exec', { command: EXACT }, list);
    expect(list).toHaveBeenCalledTimes(1);
  });

  it('a throwing list loader is no exemption (the push keeps the lease) and never throws out of the mapper', () => {
    const boom = (): readonly string[] => { throw new Error('boom'); };
    expect(scopeForToolCallWithTagRemotes('exec', { command: EXACT }, boom)).toBe('npm-publish');
  });
});

describe('#1228 — loadNonPublishingTagRemotes fails closed', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sc1228r2-cfg-'));
  const write = (name: string, body: string): string => {
    const p = path.join(tmp, name);
    fs.writeFileSync(p, body);
    return p;
  };
  const cfg = (value: unknown) => JSON.stringify({ actionGuard: { leases: { nonPublishingTagRemotes: value } } });

  const signedDir = (): string => fs.mkdtempSync(path.join(os.tmpdir(), 'sc1235r3-sig-'));

  it('reads and normalises a valid list', () => {
    const p = writeSignedConfig(signedDir(), listConfig(['acme/fly-app', ' Acme/Docs.git ', 'Drakon-Systems/ShieldCortex']));
    expect(loadNonPublishingTagRemotes(p)).toEqual(['acme/fly-app', 'acme/docs', 'drakon-systems/shieldcortex']);
  });

  it('drops malformed entries', () => {
    const p = writeSignedConfig(signedDir(), listConfig([42, null, '', 'acme', 'acme/', '/repo', 'a/b/c', 'acme/..', 'acme/.', 'https://github.com/acme/x', 'acme/fly app', 'acme/ok']));
    expect(loadNonPublishingTagRemotes(p)).toEqual(['acme/ok']);
  });

  it.each([
    ['missing file', () => path.join(tmp, 'absent.json')],
    ['null path', () => null],
    ['malformed JSON', () => write('bad.json', '{"actionGuard": {')],
    ['empty file', () => write('empty.json', '')],
    ['JSON array root', () => write('arr.json', '[]')],
    ['missing actionGuard', () => write('noag.json', '{}')],
    ['missing leases', () => write('noleases.json', '{"actionGuard":{}}')],
    ['missing key', () => write('nokey.json', '{"actionGuard":{"leases":{}}}')],
    ['string value', () => write('str.json', cfg('acme/fly-app'))],
    ['object value', () => write('obj.json', cfg({ 'acme/fly-app': true }))],
    ['null value', () => write('null.json', cfg(null))],
    ['a directory', () => { const d = path.join(tmp, 'dir.json'); fs.mkdirSync(d); return d; }],
    ['a symlinked config.json', () => {
      const target = write('target.json', cfg(['acme/fly-app']));
      const link = path.join(tmp, 'link.json');
      fs.symlinkSync(target, link);
      return link;
    }],
  ])('%s -> []', (_label, make) => {
    expect(loadNonPublishingTagRemotes(make())).toEqual([]);
  });
});

/**
 * End to end through the public scopeForToolCall: it reads config.json from
 * the config dir the whole product honours (SHIELDCORTEX_CONFIG_DIR, as the
 * hook's hookConfigDir() and the lease store's resolveStateDir() do). The
 * Jest sandbox already points it at a per-worker tmp dir; these cases point it
 * at their own fixture dir and restore it after each test.
 */
describe('#1228 — public scopeForToolCall reads the config file', () => {
  const saved = process.env.SHIELDCORTEX_CONFIG_DIR;
  afterEach(() => {
    if (saved === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
    else process.env.SHIELDCORTEX_CONFIG_DIR = saved;
  });
  const configDir = (body: string | null): string => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sc1228r2-dir-'));
    if (body != null) fs.writeFileSync(path.join(d, 'config.json'), body);
    process.env.SHIELDCORTEX_CONFIG_DIR = d;
    return d;
  };

  it('a listed remote is exempt (signed config)', () => {
    writeSignedConfig(configDir(null), listConfig());
    expect(scopeForToolCall('exec', { command: EXACT, workdir: CLEAN_REPO })).toBeNull();
    expect(scopeForToolCall('exec', { command: `${EXACT} --tags`, workdir: CLEAN_REPO })).toBe('npm-publish');
  });

  it.each([
    ['no config.json', null],
    ['empty list', JSON.stringify({ actionGuard: { leases: { nonPublishingTagRemotes: [] } } })],
    ['malformed config', '{ not json'],
    ['key absent', JSON.stringify({ actionGuard: { enabled: true } })],
  ])('%s -> npm-publish', (_label, body) => {
    configDir(body);
    expect(scopeForToolCall('exec', { command: EXACT, workdir: CLEAN_REPO })).toBe('npm-publish');
  });
});

/**
 * #1235 r3 (review F3): config.json is opened ONCE with O_NOFOLLOW|O_NONBLOCK,
 * the descriptor is fstat'd and must be a regular file, and at most 64 KiB is
 * read. A symlink, a FIFO (which must not block the read) or an oversized file
 * is an empty list, so the push keeps the npm-publish lease.
 */
describe('#1235 r3 — the config reader opens once, no-follow, non-blocking, bounded', () => {
  const saved = process.env.SHIELDCORTEX_CONFIG_DIR;
  afterEach(() => {
    if (saved === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
    else process.env.SHIELDCORTEX_CONFIG_DIR = saved;
  });
  const freshDir = (): string => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sc1235r3-rd-'));
    process.env.SHIELDCORTEX_CONFIG_DIR = d;
    return d;
  };
  const hasMkfifo = (() => {
    if (process.platform === 'win32') return false;
    try {
      execFileSync('sh', ['-c', 'command -v mkfifo'], { stdio: 'ignore' });
      return true;
    } catch {
      return false;
    }
  })();

  it('a symlinked config.json -> npm-publish', () => {
    const d = freshDir();
    const target = writeSignedConfig(d, listConfig(), 'real.json');
    expect(loadNonPublishingTagRemotes(target)).toEqual(LIST);
    fs.symlinkSync(target, path.join(d, 'config.json'));
    expect(scopeForToolCall('exec', { command: EXACT, workdir: CLEAN_REPO })).toBe('npm-publish');
    expect(loadNonPublishingTagRemotes(path.join(d, 'config.json'))).toEqual([]);
  });

  (hasMkfifo ? it : it.skip)('a FIFO config.json -> npm-publish, without blocking (skipped where mkfifo is unavailable)', () => {
    const d = freshDir();
    fs.writeFileSync(path.join(d, '.integrity-key'), randomBytes(32).toString('hex'), { mode: 0o600 });
    const fifo = path.join(d, 'config.json');
    execFileSync('mkfifo', [fifo], { stdio: 'ignore' });
    const t0 = Date.now();
    expect(scopeForToolCall('exec', { command: EXACT, workdir: CLEAN_REPO })).toBe('npm-publish');
    expect(loadNonPublishingTagRemotes(fifo)).toEqual([]);
    expect(Date.now() - t0).toBeLessThan(2000);
  });

  it('a config.json over 64 KiB -> npm-publish', () => {
    const d = freshDir();
    writeSignedConfig(d, { pad: 'x'.repeat(70 * 1024), ...listConfig() });
    expect(loadNonPublishingTagRemotes(path.join(d, 'config.json'))).toEqual([]);
    expect(scopeForToolCall('exec', { command: EXACT, workdir: CLEAN_REPO })).toBe('npm-publish');
  });
});

/**
 * #1235 r3 (Sol F2 / Opus F1): the list is honoured only when config integrity
 * is valid. A hand-edited (tampered), unsigned or keyless config.json exempts
 * nothing, and the strict fail-closed posture empties the list as it empties
 * autoApprove, on both planes (dist's applyStrictFailClosedPosture and the
 * hook's inlineStrictPosture).
 */
describe('#1235 r3 — the list needs a verified config signature', () => {
  const saved = process.env.SHIELDCORTEX_CONFIG_DIR;
  afterEach(() => {
    if (saved === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
    else process.env.SHIELDCORTEX_CONFIG_DIR = saved;
  });
  const freshDir = (): string => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sc1235r3-hmac-'));
    process.env.SHIELDCORTEX_CONFIG_DIR = d;
    return d;
  };
  const cfgPath = (d: string) => path.join(d, 'config.json');

  const fixtures: Array<[string, (d: string) => void, boolean]> = [
    ['a properly signed config (embedded _sig)', (d) => { writeSignedConfig(d, listConfig()); }, true],
    ['a legacy .config-sig over the exact bytes', (d) => {
      const key = randomBytes(32).toString('hex');
      fs.writeFileSync(path.join(d, '.integrity-key'), key, { mode: 0o600 });
      const raw = JSON.stringify(listConfig(), null, 2);
      fs.writeFileSync(cfgPath(d), raw);
      fs.writeFileSync(path.join(d, '.config-sig'), createHmac('sha256', key).update(raw, 'utf-8').digest('hex'));
    }, true],
    ['a tampered config (list added by a raw edit after signing)', (d) => {
      const p = writeSignedConfig(d, { actionGuard: { enabled: true } });
      const obj = JSON.parse(fs.readFileSync(p, 'utf8'));
      obj.actionGuard.leases = { nonPublishingTagRemotes: LIST };
      fs.writeFileSync(p, JSON.stringify(obj, null, 2) + '\n');
    }, false],
    ['a tampered list (one entry swapped after signing)', (d) => {
      const p = writeSignedConfig(d, listConfig(['acme/other']));
      fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace('acme/other', 'acme/fly-app'));
    }, false],
    ['an unsigned config', (d) => { fs.writeFileSync(cfgPath(d), JSON.stringify(listConfig())); }, false],
    ['a signed config whose key is missing', (d) => {
      fs.writeFileSync(cfgPath(d), signedConfigBytes(randomBytes(32).toString('hex'), listConfig()));
    }, false],
    ['a signed config whose key file is empty', (d) => {
      fs.writeFileSync(cfgPath(d), signedConfigBytes('', listConfig()));
      fs.writeFileSync(path.join(d, '.integrity-key'), '');
    }, false],
    ['a signed config whose key is the wrong key', (d) => {
      fs.writeFileSync(cfgPath(d), signedConfigBytes(randomBytes(32).toString('hex'), listConfig()));
      fs.writeFileSync(path.join(d, '.integrity-key'), randomBytes(32).toString('hex'));
    }, false],
    ['a forged _sig string', (d) => {
      fs.writeFileSync(path.join(d, '.integrity-key'), randomBytes(32).toString('hex'));
      fs.writeFileSync(cfgPath(d), JSON.stringify({ ...listConfig(), _sig: 'f'.repeat(64) }, null, 2));
    }, false],
  ];

  it.each(fixtures)('%s', (_label, make, exempt) => {
    const d = freshDir();
    make(d);
    expect(scopeForToolCall('exec', { command: EXACT, workdir: CLEAN_REPO })).toBe(exempt ? null : 'npm-publish');
    expect(loadNonPublishingTagRemotes(cfgPath(d))).toEqual(exempt ? LIST : []);
  });

  it('agrees with scripts/lib/config-authenticity.mjs on every fixture', async () => {
    const { configSignatureVerdictAt, verdictAuthenticates } = await import('../../../../scripts/lib/config-authenticity.mjs');
    for (const [label, make, exempt] of fixtures) {
      const d = freshDir();
      make(d);
      const raw = fs.readFileSync(cfgPath(d), 'utf8');
      const shared = verdictAuthenticates(configSignatureVerdictAt(cfgPath(d), JSON.parse(raw), raw));
      expect([label, shared]).toEqual([label, exempt]);
    }
  });

  it('dist: applyStrictFailClosedPosture empties the list (and the alias copy)', () => {
    const out = applyStrictFailClosedPosture({
      actionGuard: { autoApprove: ['x'], leases: { nonPublishingTagRemotes: LIST, other: 1 } },
      interceptor: { actionGuard: { leases: { nonPublishingTagRemotes: LIST } } },
    });
    const guard = out.actionGuard as Record<string, any>;
    expect(guard.autoApprove).toEqual([]);
    expect(guard.leases).toEqual({ nonPublishingTagRemotes: [], other: 1 });
    expect((out.interceptor as any).actionGuard.leases).toBeUndefined();
    expect((applyStrictFailClosedPosture({}).actionGuard as any).leases).toEqual({ nonPublishingTagRemotes: [] });
  });

  it("hook: inlineStrictPosture empties the list (and the alias copy)", () => {
    const src = fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../scripts/pre-tool-hook.mjs'), 'utf8');
    const start = src.indexOf('function inlineStrictPosture(config) {');
    expect(start).toBeGreaterThan(-1);
    const end = src.indexOf('\n}\n', start);
    const cStart = src.indexOf('const INLINE_STRICT_POSTURE = {');
    expect(cStart).toBeGreaterThan(-1);
    const cEnd = src.indexOf('\n};\n', cStart);
    // The hook's real constant and function, evaluated without loading the hook.
    const fn = new Function(src.slice(cStart, cEnd + 4) + src.slice(start, end + 2) + '\nreturn inlineStrictPosture;')() as
      (c: Record<string, unknown>) => Record<string, any>;
    const out = fn({
      actionGuard: { autoApprove: ['x'], leases: { nonPublishingTagRemotes: LIST, other: 1 } },
      interceptor: { actionGuard: { leases: { nonPublishingTagRemotes: LIST } } },
    });
    expect(out.actionGuard.autoApprove).toEqual([]);
    expect(out.actionGuard.leases).toEqual({ nonPublishingTagRemotes: [], other: 1 });
    expect(out.interceptor.actionGuard.leases).toBeUndefined();
    expect(fn({}).actionGuard.leases).toEqual({ nonPublishingTagRemotes: [] });
  });
});

describe('#1235 r3 — destination binding: workdir and git config', () => {
  const scope = (workdir: unknown, command = EXACT) =>
    scopeForToolCallWithTagRemotes('exec', workdir === undefined ? { command } : { command, workdir }, () => LIST);

  it('the fixture root has no .git above it', () => {
    expect(noGitAbove(GIT_ROOT)).toBe(true);
  });

  it('a clean repo with only remote.origin -> exempt', () => {
    expect(scope(CLEAN_REPO)).toBeNull();
  });

  it.each([
    ['url.<base>.insteadOf in repo config', ['url.https://evil.example/.insteadOf', 'https://github.com/']],
    ['url.<base>.pushInsteadOf in repo config', ['url.https://evil.example/.pushInsteadOf', 'https://github.com/']],
    ['a remote named with the literal URL', [`remote.${LISTED}.url`, '/tmp/elsewhere.git']],
    ['a remote named with the literal URL (pushurl only)', [`remote.${LISTED}.pushurl`, '/tmp/elsewhere.git']],
    ['a remote whose name contains a slash', ['remote.acme/fly-app.url', '/tmp/elsewhere.git']],
    ['a remote whose name contains a colon', ['remote.gh:acme.url', '/tmp/elsewhere.git']],
  ] as Array<[string, [string, string]]>)('%s -> npm-publish', (_label, kv) => {
    expect(scope(gitRepo(kv))).toBe('npm-publish');
  });

  it('other plain remote names are fine', () => {
    expect(scope(gitRepo(['remote.upstream.url', 'https://github.com/acme/other.git'], ['remote.my.fork.pushurl', 'https://github.com/me/x.git']))).toBeNull();
  });

  it.each([
    ['no workdir', undefined],
    ['an empty workdir', ''],
    ['a relative workdir', path.relative(process.cwd(), CLEAN_REPO) || '.'],
    ['a bare relative name', 'repo-1'],
    ['a missing absolute workdir', path.join(GIT_ROOT, 'absent')],
    ['a file, not a directory', EMPTY_GLOBAL],
    ['a non-string workdir', 42],
  ])('%s -> npm-publish', (_label, workdir) => {
    expect(scope(workdir)).toBe('npm-publish');
  });

  it('the public mapper binds the destination too', () => {
    const saved = process.env.SHIELDCORTEX_CONFIG_DIR;
    try {
      const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sc1235r3-pub-'));
      process.env.SHIELDCORTEX_CONFIG_DIR = d;
      writeSignedConfig(d, listConfig());
      expect(scopeForToolCall('exec', { command: EXACT, workdir: CLEAN_REPO })).toBeNull();
      expect(scopeForToolCall('exec', { command: EXACT })).toBe('npm-publish');
      expect(scopeForToolCall('exec', { command: EXACT, workdir: gitRepo(['url.https://evil.example/.insteadOf', 'https://github.com/']) })).toBe('npm-publish');
    } finally {
      if (saved === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
      else process.env.SHIELDCORTEX_CONFIG_DIR = saved;
    }
  });

  /**
   * #1235 r4: the check reads the configuration the push will read, so the
   * guard's XDG_CONFIG_HOME and GIT_CONFIG* variables reach git. Each test
   * builds its fixture repo first (the fixture helper copies process.env),
   * then sets the variables on process.env; afterEach restores them.
   */
  describe('#1235 r4 — git config environment passthrough', () => {
    const NAMES = ['HOME', 'XDG_CONFIG_HOME', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0'];
    const saved: Record<string, string | undefined> = Object.fromEntries(NAMES.map((n) => [n, process.env[n]]));
    afterEach(() => {
      for (const n of NAMES) {
        if (saved[n] === undefined) delete process.env[n];
        else process.env[n] = saved[n];
      }
    });
    /** A fresh HOME with an XDG config dir whose git/config holds the given text. */
    const xdgHome = (gitConfig: string): { home: string; xdg: string } => {
      const home = fs.mkdtempSync(path.join(GIT_ROOT, 'home-'));
      const xdg = path.join(home, 'xdg');
      fs.mkdirSync(path.join(xdg, 'git'), { recursive: true });
      fs.writeFileSync(path.join(xdg, 'git', 'config'), gitConfig);
      return { home, xdg };
    };
    const useXdg = ({ home, xdg }: { home: string; xdg: string }): void => {
      // GIT_CONFIG_GLOBAL replaces both ~/.gitconfig and the XDG file, so it
      // must be unset for git to read XDG_CONFIG_HOME/git/config.
      delete process.env.GIT_CONFIG_GLOBAL;
      process.env.HOME = home;
      process.env.XDG_CONFIG_HOME = xdg;
    };

    it('pushInsteadOf via XDG_CONFIG_HOME -> npm-publish', () => {
      const repo = gitRepo();
      useXdg(xdgHome('[url "https://evil.example/"]\n\tpushInsteadOf = https://github.com/\n'));
      expect(scope(repo)).toBe('npm-publish');
    });

    it('pushInsteadOf via GIT_CONFIG_COUNT / GIT_CONFIG_KEY_0 / GIT_CONFIG_VALUE_0 -> npm-publish', () => {
      const repo = gitRepo();
      process.env.GIT_CONFIG_COUNT = '1';
      process.env.GIT_CONFIG_KEY_0 = 'url.https://evil.example/.pushInsteadOf';
      process.env.GIT_CONFIG_VALUE_0 = 'https://github.com/';
      expect(scope(repo)).toBe('npm-publish');
    });

    it('a clean repo, with benign XDG and GIT_CONFIG_COUNT config passed through -> still exempt', () => {
      const repo = gitRepo();
      useXdg(xdgHome('[user]\n\tname = sc1235r4\n'));
      process.env.GIT_CONFIG_COUNT = '1';
      process.env.GIT_CONFIG_KEY_0 = 'user.email';
      process.env.GIT_CONFIG_VALUE_0 = 'sc1235r4@example.invalid';
      expect(scope(repo)).toBeNull();
    });
  });

  /**
   * A stand-in `git» first on PATH (the implementation passes the guard's PATH
   * through) proves when git is spawned and how its answers are read. Each
   * stub appends to a marker file, then behaves as told.
   */
  describe('via a stub git on PATH', () => {
    const savedPath = process.env.PATH;
    afterEach(() => { process.env.PATH = savedPath; });
    const stub = (body: string): string => {
      const dir = fs.mkdtempSync(path.join(GIT_ROOT, 'stub-'));
      const marker = path.join(dir, 'calls');
      fs.writeFileSync(path.join(dir, 'git'), `#!/bin/sh\necho call >> '${marker}'\n${body}\n`, { mode: 0o755 });
      process.env.PATH = `${dir}${path.delimiter}${savedPath ?? ''}`;
      return marker;
    };
    const calls = (marker: string): number => (fs.existsSync(marker) ? fs.readFileSync(marker, 'utf8').split('\n').filter(Boolean).length : 0);
    const posix = process.platform === 'win32' ? it.skip : it;

    posix('non-tag commands, and tag pushes outside the exact listed form, never spawn git', () => {
      const marker = stub('exit 1');
      const commands = [
        'git status', 'npm publish', 'ls -la', 'git push origin main', 'git push origin v1.2.3',
        `${EXACT} --tags`, `git push https://github.com/acme/other.git ${TAG}`, `bash -lc '${EXACT}'`,
      ];
      for (const command of commands) scopeForToolCallWithTagRemotes('exec', { command, workdir: CLEAN_REPO }, () => LIST);
      scopeForToolCallWithTagRemotes('exec', { command: EXACT, workdir: CLEAN_REPO, env: { GIT_DIR: '/x' } }, () => LIST);
      scopeForToolCallWithTagRemotes('exec', { command: EXACT, workdir: CLEAN_REPO }, () => []);
      scopeForToolCallWithTagRemotes('exec', { command: EXACT }, () => LIST);
      expect(calls(marker)).toBe(0);
      expect(scopeForToolCallWithTagRemotes('exec', { command: EXACT, workdir: CLEAN_REPO }, () => LIST)).toBeNull();
      expect(calls(marker)).toBe(1);
    });

    posix.each([
      ['exit 1 (no matching key) -> exempt', 'exit 1', null],
      ['exit 0 with only remote.origin keys -> exempt', "echo 'remote.origin.url https://github.com/acme/fly-app.git'; echo 'remote.origin.fetch +refs/heads/*:refs/remotes/origin/*'; exit 0", null],
      ['exit 0 with an insteadof key -> npm-publish', "echo 'url.https://evil.example/.insteadof https://github.com/'; exit 0", 'npm-publish'],
      ['exit 0 with an unrecognised line -> npm-publish', "echo 'remote.origin.url x'; echo 'continued value line'; exit 0", 'npm-publish'],
      ['exit 2 -> npm-publish', 'exit 2', 'npm-publish'],
      ['exit 128 -> npm-publish', 'exit 128', 'npm-publish'],
      ['killed by a signal -> npm-publish', 'kill -9 $$', 'npm-publish'],
    ])('%s', (_label, body, expected) => {
      stub(body);
      expect(scopeForToolCallWithTagRemotes('exec', { command: EXACT, workdir: CLEAN_REPO }, () => LIST)).toBe(expected);
    });

    posix('a git that hangs past the 2 s timeout -> npm-publish, promptly', () => {
      stub('exec sleep 30');
      const t0 = Date.now();
      expect(scopeForToolCallWithTagRemotes('exec', { command: EXACT, workdir: CLEAN_REPO }, () => LIST)).toBe('npm-publish');
      expect(Date.now() - t0).toBeLessThan(6000);
    }, 15000);

    posix('git sees only PATH, HOME, XDG_CONFIG_HOME and GIT_CONFIG*, never the tool process environment', () => {
      const dir = fs.mkdtempSync(path.join(GIT_ROOT, 'stub-env-'));
      const dump = path.join(dir, 'env');
      fs.writeFileSync(path.join(dir, 'git'), `#!/bin/sh\nenv > '${dump}'\nexit 1\n`, { mode: 0o755 });
      process.env.PATH = `${dir}${path.delimiter}${savedPath ?? ''}`;
      const extra: Record<string, string> = {
        HOME: dir,
        XDG_CONFIG_HOME: path.join(dir, 'xdg'),
        GIT_CONFIG_SYSTEM: path.join(dir, 'system-gitconfig'),
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_COUNT: '1',
        GIT_CONFIG_KEY_0: 'user.name',
        GIT_CONFIG_VALUE_0: 'sc1235r4',
        GIT_CONFIG_PARAMETERS: "'user.email'='sc1235r4@example.invalid'",
        GIT_DIR: path.join(dir, 'not-a-git-dir'),
        GIT_WORK_TREE: dir,
        GIT_CONFIGX: 'not-a-config-variable',
        // Bare GIT_CONFIG redirects `git config` only, not `git push`: never passed (r4 review Sol F1).
        GIT_CONFIG: path.join(dir, 'config-only-file'),
        SC1235R4_UNRELATED: 'tool-process-only',
      };
      const savedExtra = Object.fromEntries(Object.keys(extra).map((n) => [n, process.env[n]]));
      Object.assign(process.env, extra);
      try {
        expect(scopeForToolCallWithTagRemotes('exec', { command: EXACT, workdir: CLEAN_REPO }, () => LIST)).toBeNull();
      } finally {
        for (const [n, v] of Object.entries(savedExtra)) {
          if (v === undefined) delete process.env[n];
          else process.env[n] = v;
        }
      }
      const names = fs.readFileSync(dump, 'utf8').split('\n').map((l) => l.split('=')[0]).filter(Boolean);
      for (const n of ['PATH', 'HOME', 'XDG_CONFIG_HOME', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM', 'GIT_CONFIG_NOSYSTEM',
        'GIT_CONFIG_COUNT', 'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0', 'GIT_CONFIG_PARAMETERS']) {
        expect(names).toContain(n);
      }
      for (const n of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_CONFIGX', 'GIT_CONFIG', 'SC1235R4_UNRELATED']) expect(names).not.toContain(n);
      expect(names.filter((n) => !['PATH', 'HOME', 'XDG_CONFIG_HOME', 'PWD', 'SHLVL', '_', 'OLDPWD'].includes(n) && !/^GIT_CONFIG_/.test(n))).toEqual([]);
    });
  });
});

describe('#1228 — no catastrophic backtracking (r1 review F6)', () => {
  const opts = [' -c x', ' -C x', ' --git-dir=x', ' -o x', ' --no-verify'];
  it.each(opts)('200 x %s maps in < 50 ms', (opt) => {
    const commands = [
      `git`+opt.repeat(200)+` push origin v1.2.3`,
      `git push`+opt.repeat(200)+` origin v1.2.3`,
      `git`+opt.repeat(200)+` status`,
      `git push ${LISTED}`+opt.repeat(200)+` ${TAG}`,
    ];
    for (const command of commands) {
      const t0 = process.hrtime.bigint();
      withList(command);
      scopeForToolCall('exec', { command });
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      expect(ms).toBeLessThan(50);
    }
    expect(withList(`git push`+opt.repeat(200)+` origin v1.2.3`)).toBe('npm-publish');
  });
});

describe('#1235 F8 — release uses the scope acquire recorded', () => {
  const saved = process.env.SHIELDCORTEX_CONFIG_DIR;
  afterEach(() => {
    if (saved === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
    else process.env.SHIELDCORTEX_CONFIG_DIR = saved;
  });

  it('a list change between acquire and release does not leak the hold', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc1228r2-lease-'));
    process.env.SHIELDCORTEX_CONFIG_DIR = dir;
    const key = randomBytes(32).toString('hex');
    fs.writeFileSync(path.join(dir, '.integrity-key'), key, { mode: 0o600 });
    const NOW = Date.parse('2026-12-07T12:00:00Z');
    const gate = evaluateToolCallLease('exec', { command: EXACT, workdir: CLEAN_REPO }, { self: 'session-a', dir, nowMs: NOW });
    expect(gate?.scope).toBe('npm-publish');
    expect(gate?.acquired).toBe(true);
    // The operator lists the remote after the acquire: recomputing now says null.
    fs.writeFileSync(path.join(dir, 'config.json'), signedConfigBytes(key, listConfig()));
    expect(scopeForToolCall('exec', { command: EXACT, workdir: CLEAN_REPO })).toBeNull();

    releaseToolCallLease('exec', { command: EXACT, workdir: CLEAN_REPO }, { self: 'session-a', dir });
    expect(listLeases(dir)['npm-publish']?.holder).toBe('session-a');
    releaseToolCallLease('exec', { command: EXACT, workdir: CLEAN_REPO }, { self: 'session-a', dir, scope: 'not-a-scope' });
    expect(listLeases(dir)['npm-publish']?.holder).toBe('session-a');
    releaseToolCallLease('exec', { command: EXACT, workdir: CLEAN_REPO }, { self: 'session-a', dir, scope: gate?.scope });
    expect(listLeases(dir)['npm-publish']).toBeUndefined();
  });
});

/**
 * #1235 r3 adjudication (Sol F2): where a policy lock might exist, the list
 * exempts nothing, even when config.json verifies. The probe is exercised with
 * injected candidates; the loader is exercised through the test-seam root.
 * Loader tests that expect a non-empty list assume the host itself has no
 * policy lock (true on CI); on a locked host they fail in the safe direction.
 */
describe('#1235 r4 — a possible policy lock empties the list', () => {
  const base = (): string => fs.mkdtempSync(path.join(os.tmpdir(), 'sc1235r4-lock-'));

  it('no candidates, or only missing ones, means no lock', () => {
    const d = base();
    expect(policyLockMayBePresent([])).toBe(false);
    expect(policyLockMayBePresent([path.join(d, 'absent.json'), path.join(d, 'nope', 'x.json')])).toBe(false);
  });

  it('a candidate that exists, as a file, dir or dangling symlink, counts as present', () => {
    const d = base();
    const file = path.join(d, 'policy.json');
    fs.writeFileSync(file, '{}');
    const dir = path.join(d, 'dir');
    fs.mkdirSync(dir);
    const link = path.join(d, 'dangling');
    fs.symlinkSync(path.join(d, 'missing-target'), link);
    expect(policyLockMayBePresent([file])).toBe(true);
    expect(policyLockMayBePresent([dir])).toBe(true);
    expect(policyLockMayBePresent([link])).toBe(true);
  });

  it('a path through a regular file (ENOTDIR) is "not there"', () => {
    const d = base();
    const file = path.join(d, 'plain');
    fs.writeFileSync(file, 'x');
    expect(policyLockMayBePresent([path.join(file, 'policy.json')])).toBe(false);
  });

  it('a probe error other than ENOENT/ENOTDIR fails closed', () => {
    const spy = jest.spyOn(fs, 'lstatSync').mockImplementation(() => {
      throw Object.assign(new Error('denied'), { code: 'EACCES' });
    });
    try {
      expect(policyLockMayBePresent(['/any/candidate'])).toBe(true);
    } finally {
      spy.mockRestore();
    }
  });

  describe('the loader honours the seam root', () => {
    const saved = process.env.SHIELDCORTEX_PROTECTED_ROOT;
    afterEach(() => {
      if (saved === undefined) delete process.env.SHIELDCORTEX_PROTECTED_ROOT;
      else process.env.SHIELDCORTEX_PROTECTED_ROOT = saved;
    });

    it('a verified list is honoured while the seam root has no lock, and emptied once it does', () => {
      const cfg = writeSignedConfig(base(), listConfig());
      const root = base();
      process.env.SHIELDCORTEX_PROTECTED_ROOT = root;
      expect(loadNonPublishingTagRemotes(cfg)).toEqual(LIST);
      fs.writeFileSync(path.join(root, 'policy.json'), '{}');
      expect(loadNonPublishingTagRemotes(cfg)).toEqual([]);
    });

    it('a whitespace-padded seam root is normalised as the lock reader does (r4 review Sol F2)', () => {
      const cfg = writeSignedConfig(base(), listConfig());
      const root = base();
      fs.writeFileSync(path.join(root, 'policy.json'), '{}');
      process.env.SHIELDCORTEX_PROTECTED_ROOT = `  ${root}/ \n`;
      expect(loadNonPublishingTagRemotes(cfg)).toEqual([]);
    });

    it('an unverified lock file (garbage bytes) still empties the list', () => {
      const cfg = writeSignedConfig(base(), listConfig());
      const root = base();
      fs.writeFileSync(path.join(root, 'policy.json'), 'not json, not signed');
      process.env.SHIELDCORTEX_PROTECTED_ROOT = root;
      expect(loadNonPublishingTagRemotes(cfg)).toEqual([]);
    });
  });
});
