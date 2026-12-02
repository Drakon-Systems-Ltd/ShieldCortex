/**
 * Self-check for scripts/check-docs-contracts.mjs (#847): the guard in front of
 * the CI "Docs contracts (node:test)" step must pass on this directory and fire
 * when a contract file drops out of the `*.node-test.mjs` glob.
 *
 * The negative cases run against throwaway copies of this directory in the OS
 * temp dir; nothing here writes to the repository. Dependency-free (node:test)
 * and NOT part of the Jest suite — run directly:
 *
 *   node --test scripts/docs-contract/docs-contract-manifest-guard.node-test.mjs
 */

import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
// The library, never the entry: importing check-docs-contracts.mjs runs the gate (#1205).
import { MANIFEST_NAME, checkDocsContracts } from '../check-docs-contracts-lib.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const checker = path.join(here, '..', 'check-docs-contracts.mjs');

const scratch = [];
afterEach(() => {
  for (const d of scratch.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

/** A copy of this directory's manifest and contract files in a fresh temp dir. */
function copyOfHere() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc847-contracts-'));
  scratch.push(dir);
  for (const name of fs.readdirSync(here)) fs.copyFileSync(path.join(here, name), path.join(dir, name));
  return dir;
}

function runChecker(dir, launch = [checker]) {
  const r = spawnSync(process.execPath, [...launch, ...(dir === undefined ? [] : [dir])], { encoding: 'utf8' });
  return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}

/** A fresh temp dir holding a symlink to the checker and a symlink to scripts/, and paths through them. */
function linkedLaunchPaths() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sc1205-docs-link-'));
  scratch.push(root);
  const fileLink = path.join(root, 'check-docs-contracts.mjs');
  fs.symlinkSync(checker, fileLink);
  const dirLink = path.join(root, 'scripts');
  fs.symlinkSync(path.join(here, '..'), dirLink, 'dir');
  return {
    root,
    fileLink,
    dirLinkChecker: path.join(dirLink, 'check-docs-contracts.mjs'),
    dirLinkLib: path.join(dirLink, 'check-docs-contracts-lib.mjs'),
  };
}

const hasEntryUrl = process.allowedNodeEnvironmentFlags.has('--entry-url');
const entryUrlSkip = hasEntryUrl ? false : 'this Node has no --entry-url flag';

describe('docs-contract manifest guard (#847)', () => {
  it('passes on this directory, and the manifest lists this self-check', () => {
    const { errors, files } = checkDocsContracts(here);
    assert.deepEqual(errors, []);
    assert.ok(files.includes(path.basename(fileURLToPath(import.meta.url))));
    assert.ok(files.length >= 6);
    const r = runChecker(here);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, new RegExp(`docs contracts: ${files.length} files match ${MANIFEST_NAME}`));
  });

  it('fails when a listed contract is renamed out of the glob', () => {
    const dir = copyOfHere();
    const victim = 'setup-target-wiring-copy.node-test.mjs';
    fs.renameSync(path.join(dir, victim), path.join(dir, 'setup-target-wiring-copy.test.mjs'));
    const { errors } = checkDocsContracts(dir);
    assert.ok(errors.some((e) => e.startsWith('setup-target-wiring-copy.test.mjs: not a docs contract file name')), errors.join('\n'));
    assert.ok(errors.some((e) => e.startsWith(`${victim}: listed in ${MANIFEST_NAME} but not present`)), errors.join('\n'));
    const r = runChecker(dir);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /::error::docs-contract: /);
  });

  it('fails when a contract is deleted, even with no stray file left behind', () => {
    const dir = copyOfHere();
    fs.rmSync(path.join(dir, 'openclaw-hook-event-copy.node-test.mjs'));
    const { errors } = checkDocsContracts(dir);
    assert.deepEqual(errors, [`openclaw-hook-event-copy.node-test.mjs: listed in ${MANIFEST_NAME} but not present; CI would not run it`]);
    assert.equal(runChecker(dir).status, 1);
  });

  it('fails when a new contract is added without a manifest entry', () => {
    const dir = copyOfHere();
    fs.writeFileSync(path.join(dir, 'new-copy.node-test.mjs'), '');
    const { errors } = checkDocsContracts(dir);
    assert.deepEqual(errors, [`new-copy.node-test.mjs: present but not listed in ${MANIFEST_NAME}`]);
  });

  it('fails on a duplicate or malformed manifest line, and on a missing manifest', () => {
    const dir = copyOfHere();
    fs.appendFileSync(path.join(dir, MANIFEST_NAME), 'cloud-cli-watch-only-copy.node-test.mjs\nnot-a-contract.mjs\n');
    const { errors } = checkDocsContracts(dir);
    assert.ok(errors.some((e) => /"cloud-cli-watch-only-copy\.node-test\.mjs" is listed twice/.test(e)), errors.join('\n'));
    assert.ok(errors.some((e) => /"not-a-contract\.mjs" is not a docs contract file name/.test(e)), errors.join('\n'));

    const bare = copyOfHere();
    fs.rmSync(path.join(bare, MANIFEST_NAME));
    assert.ok(checkDocsContracts(bare).errors.some((e) => e.startsWith(`${MANIFEST_NAME}: cannot read`)));
    assert.equal(runChecker(bare).status, 1);
  });
});

/*
 * #1205 — the gate used to decide whether to run by comparing argv[1] with its
 * own path. Through a symlink, or with `node --entry-url file:///…` (argv[1] is
 * then a URL), the comparison was false and the gate exited 0 having checked
 * nothing. The entry now calls main() unconditionally; these cases pin the
 * FAILURE path, because a gate that silently skips also "passes".
 */
describe('docs-contract gate runs however it is launched (#1205)', () => {
  it('fails on a missing contract dir when the checker file is a symlink', () => {
    const { root, fileLink } = linkedLaunchPaths();
    const r = runChecker(path.join(root, 'no-such-contract-dir'), [fileLink]);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /::error::docs-contract: cannot read /);
  });

  it('fails on a missing contract dir when a directory on the path is a symlink', () => {
    const { root, dirLinkChecker } = linkedLaunchPaths();
    const r = runChecker(path.join(root, 'no-such-contract-dir'), [dirLinkChecker]);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /::error::docs-contract: cannot read /);
  });

  it('checks the real contract dir by default through a symlinked checker', () => {
    const { fileLink } = linkedLaunchPaths();
    const { files } = checkDocsContracts(here);
    const r = runChecker(undefined, [fileLink]);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, new RegExp(`docs contracts: ${files.length} files match ${MANIFEST_NAME}`));
  });

  it('fails on a missing contract dir when launched with --entry-url', { skip: entryUrlSkip }, () => {
    const missing = path.join(os.tmpdir(), `sc1205-no-such-dir-${process.pid}-${Date.now()}`);
    const r = runChecker(missing, ['--entry-url', pathToFileURL(checker).href]);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /::error::docs-contract: cannot read /);
  });

  it('fails on a missing contract dir via --entry-url through a symlinked directory', { skip: entryUrlSkip }, () => {
    const { root, dirLinkChecker } = linkedLaunchPaths();
    const r = runChecker(path.join(root, 'no-such-contract-dir'), ['--entry-url', pathToFileURL(dirLinkChecker).href]);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /::error::docs-contract: cannot read /);
  });

  for (const [label, aliasOf] of [
    ['the entry', (p) => p.fileLink],
    ['the library', (p) => p.dirLinkLib],
  ]) {
    it(`importing the library with an alias of ${label} in argv runs no gate`, () => {
      const alias = aliasOf(linkedLaunchPaths());
      const lib = pathToFileURL(path.join(here, '..', 'check-docs-contracts-lib.mjs')).href;
      const r = spawnSync(
        process.execPath,
        ['--input-type=module', '-e', `await import(${JSON.stringify(lib)}); console.log('IMPORTER_DONE');`, alias, '/no/such/dir'],
        { encoding: 'utf8' },
      );
      assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
      assert.match(r.stdout, /IMPORTER_DONE/);
      assert.doesNotMatch(`${r.stdout}${r.stderr}`, /docs-contract|docs contracts:/);
    });
  }
});
