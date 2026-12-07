import { describe, expect, it } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  literalAbsoluteDir,
  repoNpmPublishState,
  scopeForToolCall,
  splitSimpleChain,
} from '../session-lease.js';

/**
 * #1228 bug 1: a git tag push took the npm-publish lease in EVERY repo, so a
 * Fly app with no npm package (DrakonSign v0.23.0–v0.23.2, 6 Dec 2026) could
 * not tag a release while another session held npm-publish. A tag push now
 * takes the lease only when the repo being pushed publishes to npm, and fails
 * closed whenever that repo cannot be determined.
 *
 * Fixtures are mkdtemp dirs under os.tmpdir(); they are deliberately left in
 * place for the OS tmp reaper (no recursive deletes in this suite).
 */

function insideGitRepo(dir: string): boolean {
  let cur = path.resolve(dir);
  for (;;) {
    if (fs.existsSync(path.join(cur, '.git'))) return true;
    const parent = path.dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
}

// The not-a-git-repo fixture needs a tmp base with no .git above it. TMPDIR is
// sometimes pointed inside a git checkout (an agent workspace), so fall back to
// the system tmp dirs; if every candidate is inside a repo, (f) is skipped.
const NON_GIT_TMP = [os.tmpdir(), '/tmp', '/var/tmp'].find((d) => {
  try {
    return fs.statSync(d).isDirectory() && !insideGitRepo(d);
  } catch {
    return false;
  }
});

function fixture(
  label: string,
  opts: { git?: 'dir' | 'file' | false; pkg?: unknown; rawPkg?: string; base?: string } = {},
): string {
  const dir = fs.mkdtempSync(path.join(opts.base ?? os.tmpdir(), `sc1228-${label}-`));
  if (opts.git === 'dir' || opts.git === undefined) fs.mkdirSync(path.join(dir, '.git'));
  if (opts.git === 'file') fs.writeFileSync(path.join(dir, '.git'), 'gitdir: /nonexistent/worktrees/x\n');
  if (opts.rawPkg !== undefined) fs.writeFileSync(path.join(dir, 'package.json'), opts.rawPkg);
  else if (opts.pkg !== undefined) fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(opts.pkg));
  return dir;
}

// A DrakonSign-shaped repo: a git repo with no package.json at its root.
const noPkg = fixture('nopkg');
const noPkgSub = path.join(noPkg, 'deploy', 'fly');
fs.mkdirSync(noPkgSub, { recursive: true });
const worktreeNoPkg = fixture('wt-nopkg', { git: 'file' });
const invalidPkg = fixture('invalid', { rawPkg: '{ not json' });
const privatePkg = fixture('private', { pkg: { name: 'drakonsign-web', private: true } });
const namelessPkg = fixture('nameless', { pkg: { version: '1.0.0' } });
const publishable = fixture('pub', { pkg: { name: '@example/published-thing', version: '1.2.3' } });
const workspacesRoot = fixture('ws', { pkg: { name: 'monorepo', private: true, workspaces: ['packages/*'] } });
fs.mkdirSync(path.join(workspacesRoot, 'packages', 'lib'), { recursive: true });
fs.writeFileSync(path.join(workspacesRoot, 'packages', 'lib', 'package.json'), JSON.stringify({ name: '@example/lib' }));
const workspacesAllPrivate = fixture('ws-private', { pkg: { name: 'monorepo', private: true, workspaces: ['packages/*'] } });
fs.mkdirSync(path.join(workspacesAllPrivate, 'packages', 'app'), { recursive: true });
fs.writeFileSync(path.join(workspacesAllPrivate, 'packages', 'app', 'package.json'), JSON.stringify({ name: 'app', private: true }));
const notGit = NON_GIT_TMP ? fixture('notgit', { git: false, base: NON_GIT_TMP }) : '';
// The ShieldCortex checkout this suite runs in: a published npm package.
const shieldCortexRoot = path.resolve(process.cwd());

const bash = (command: string, extra: Record<string, unknown> = {}) =>
  scopeForToolCall('Bash', { command, ...extra });
const exec = (command: string, workdir: unknown) => scopeForToolCall('exec', { command, workdir });

describe('#1228 (a) a git repo with no package.json is not gated', () => {
  it('cd <dir> && git push <tag>', () => {
    expect(bash(`cd ${noPkg} && git push origin v1.2.3`)).toBeNull();
    expect(bash(`cd ${noPkg}; git push --tags`)).toBeNull();
    expect(bash(`cd "${noPkg}" && git push --follow-tags origin main`)).toBeNull();
  });

  it('git -C <dir> push refs/tags/…', () => {
    expect(bash(`git -C ${noPkg} push origin refs/tags/v1.2.3`)).toBeNull();
    expect(bash(`git -C '${noPkg}' push origin v1.2.3`)).toBeNull();
  });

  it('the tool call workdir / cwd', () => {
    expect(exec('git push origin v1.2.3', noPkg)).toBeNull();
    expect(bash('git push --tags', { cwd: noPkg })).toBeNull();
  });

  it('a subdirectory resolves to its git root, a worktree .git file counts, an invalid or nameless package.json does not publish', () => {
    expect(exec('git push origin v0.23.2', noPkgSub)).toBeNull();
    expect(bash(`cd ${worktreeNoPkg} && git push origin v0.23.2`)).toBeNull();
    expect(bash(`cd ${invalidPkg} && git push origin v0.23.2`)).toBeNull();
    expect(bash(`cd ${namelessPkg} && git push origin v0.23.2`)).toBeNull();
  });
});

describe('#1228 (b) a private package is not gated', () => {
  it('"private": true at the root', () => {
    expect(bash(`cd ${privatePkg} && git push origin v1.2.3`)).toBeNull();
    expect(bash(`git -C ${privatePkg} push --tags`)).toBeNull();
    expect(exec('git push origin v1.2.3', privatePkg)).toBeNull();
  });

  it('a workspaces root whose packages are all private', () => {
    expect(exec('git push --tags', workspacesAllPrivate)).toBeNull();
  });
});

describe('#1228 (c) a publishable package is still gated', () => {
  it('by cd, -C and workdir', () => {
    expect(bash(`cd ${publishable} && git push origin v1.2.3`)).toBe('npm-publish');
    expect(bash(`git -C ${publishable} push origin refs/tags/v1.2.3`)).toBe('npm-publish');
    expect(exec('git push --tags', publishable)).toBe('npm-publish');
  });

  it('a workspaces root with a publishable packages/* member', () => {
    expect(exec('git push origin v1.2.3', workspacesRoot)).toBe('npm-publish');
  });

  it('the ShieldCortex repo itself', () => {
    expect(exec('git push origin v5.25.0', shieldCortexRoot)).toBe('npm-publish');
    expect(bash(`cd ${shieldCortexRoot} && git push --follow-tags`)).toBe('npm-publish');
  });

  it('any one publishing push in a chain gates the whole command', () => {
    expect(bash(`cd ${noPkg} && git push --tags && cd ${publishable} && git push --tags`)).toBe('npm-publish');
  });

  it('resolution order: -C beats cd, cd beats workdir', () => {
    expect(bash(`cd ${noPkg} && git -C ${publishable} push --tags`)).toBe('npm-publish');
    expect(bash(`cd ${publishable} && git -C ${noPkg} push --tags`)).toBeNull();
    expect(exec(`cd ${publishable} && git push --tags`, noPkg)).toBe('npm-publish');
    expect(exec(`cd ${noPkg} && git push --tags`, publishable)).toBeNull();
  });
});

describe('#1228 (d) an unresolvable target fails closed', () => {
  it('no cd, no -C, no workdir', () => {
    expect(bash('git push origin v1.2.3')).toBe('npm-publish');
    expect(bash('git push && git push --tags')).toBe('npm-publish');
  });

  it('variables, relative dirs, cd -, bare cd', () => {
    expect(bash('cd $X && git push --tags')).toBe('npm-publish');
    expect(bash('cd "$X" && git push --tags')).toBe('npm-publish');
    expect(exec('cd deploy && git push --tags', noPkg)).toBe('npm-publish');
    expect(exec('git -C . push --tags', noPkg)).toBe('npm-publish');
    expect(bash(`cd ${noPkg} && cd - && git push --tags`)).toBe('npm-publish');
    expect(bash(`cd ${noPkg} && cd && git push --tags`)).toBe('npm-publish');
    expect(exec('git push --tags', 'relative/dir')).toBe('npm-publish');
    expect(exec('git push --tags', 42)).toBe('npm-publish');
  });

  it('subshells, pipes, substitution, background jobs, ||', () => {
    expect(bash(`(cd ${noPkg} && git push --tags)`)).toBe('npm-publish');
    expect(bash(`cd ${noPkg} | git push --tags`)).toBe('npm-publish');
    expect(bash(`cd ${noPkg} || git push --tags`)).toBe('npm-publish');
    expect(bash(`cd ${noPkg} & git push --tags`)).toBe('npm-publish');
    expect(bash(`cd $(echo ${noPkg}) && git push --tags`)).toBe('npm-publish');
    expect(bash(`pushd ${noPkg} && git push --tags`)).toBe('npm-publish');
    expect(bash('source ./env.sh && git push --tags', { cwd: noPkg })).toBe('npm-publish');
    expect(bash(`if cd ${noPkg}; then true; fi; git push --tags`, { cwd: noPkg })).toBe('npm-publish');
  });

  it('GIT_DIR / --git-dir / two -C options', () => {
    expect(exec(`GIT_DIR=${publishable}/.git git push --tags`, noPkg)).toBe('npm-publish');
    expect(exec(`git --git-dir=${publishable}/.git push --tags`, noPkg)).toBe('npm-publish');
    expect(bash(`git -C ${noPkg} -C ${publishable} push --tags`)).toBe('npm-publish');
  });

  it('a cd target that does not exist', () => {
    expect(bash(`cd ${path.join(noPkg, 'missing')}; git push --tags`)).toBe('npm-publish');
  });

  it('an absolute -C still resolves inside otherwise complex shell', () => {
    expect(bash(`(git -C ${noPkg} push --tags)`)).toBeNull();
    expect(bash(`(git -C ${publishable} push --tags)`)).toBe('npm-publish');
  });
});

describe('#1228 (e) package-manager publish is unconditional', () => {
  it('npm|pnpm|yarn|bun publish', () => {
    expect(bash('npm publish')).toBe('npm-publish');
    expect(bash(`cd ${noPkg} && npm publish`)).toBe('npm-publish');
    expect(exec('pnpm publish --access public', privatePkg)).toBe('npm-publish');
    expect(exec('yarn publish', noPkgSub)).toBe('npm-publish');
    expect(bash(`cd ${noPkg} && git push --tags && bun publish`)).toBe('npm-publish');
  });
});

describe('#1228 (f) a directory outside any git repo fails closed', () => {
  (NON_GIT_TMP ? it : it.skip)('no .git anywhere above', () => {
    expect(bash(`cd ${notGit} && git push origin v1.2.3`)).toBe('npm-publish');
    expect(exec('git push --tags', notGit)).toBe('npm-publish');
    expect(repoNpmPublishState(notGit)).toBe('unknown');
  });
});

describe('#1228 other scopes and non-tag pushes are unchanged', () => {
  it('a non-npm tag push falls through to later rows', () => {
    expect(bash(`cd ${noPkg} && git push origin v1.2.3 && openclaw gateway restart`)).toBe('gateway-restart');
  });

  it('plain branch pushes take no lease', () => {
    expect(bash('git push origin main')).toBeNull();
    expect(exec('git push', publishable)).toBeNull();
  });

  it('git global options before push are now recognised as a tag push', () => {
    expect(bash('git -C /definitely/not/here push --tags')).toBe('npm-publish');
    expect(bash('git -c core.sshCommand=ssh push origin v1.2.3')).toBe('npm-publish');
  });
});

describe('#1228 helpers', () => {
  it('literalAbsoluteDir accepts only literal absolute dirs', () => {
    expect(literalAbsoluteDir('/a/b/../c')).toBe(path.resolve('/a/c'));
    expect(literalAbsoluteDir('"/a b/c"')).toBe('/a b/c');
    expect(literalAbsoluteDir('~/repo')).toBe(path.join(os.homedir(), 'repo'));
    expect(literalAbsoluteDir('"~/repo"')).toBeNull();
    expect(literalAbsoluteDir('~other/repo')).toBeNull();
    expect(literalAbsoluteDir('relative')).toBeNull();
    expect(literalAbsoluteDir('$HOME/x')).toBeNull();
    expect(literalAbsoluteDir('/a/*')).toBeNull();
    expect(literalAbsoluteDir('/a b')).toBeNull();
    expect(literalAbsoluteDir('"/a')).toBeNull();
  });

  it('splitSimpleChain refuses structure that hides the cwd', () => {
    expect(splitSimpleChain('cd /a && git push --tags 2>&1')).toEqual(['cd /a', 'git push --tags 2>&1']);
    expect(splitSimpleChain('git commit -m "a; b" && git push')).toEqual(['git commit -m "a; b"', 'git push']);
    expect(splitSimpleChain('cd /a | b')).toBeNull();
    expect(splitSimpleChain('echo "unterminated')).toBeNull();
    expect(splitSimpleChain('echo "$(pwd)"')).toBeNull();
    expect(splitSimpleChain('cd /a # comment')).toBeNull();
  });

  it('repoNpmPublishState', () => {
    expect(repoNpmPublishState(noPkg)).toBe('does-not-publish');
    expect(repoNpmPublishState(privatePkg)).toBe('does-not-publish');
    expect(repoNpmPublishState(publishable)).toBe('publishes');
    expect(repoNpmPublishState(shieldCortexRoot)).toBe('publishes');
    expect(repoNpmPublishState('relative')).toBe('unknown');
    expect(repoNpmPublishState(path.join(noPkg, 'missing'))).toBe('unknown');
  });
});
