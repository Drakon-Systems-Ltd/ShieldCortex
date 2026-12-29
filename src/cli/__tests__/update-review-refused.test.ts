/**
 * `shieldcortex update` when the operator check refuses the script review: the
 * review is skipped with one line, and the rest of the update is the same as
 * with nothing to review.
 *
 * Runs `runUpdate` from the built CLI in a child process. The child gets its
 * own HOME, a PATH without programs and no inherited environment.
 */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { staleArtefactReason } from '../../__tests__/built-artefact-freshness.js';
import { DEFAULT_PROTECTED_ROOT, PROTECTED_ROOT_POINTER } from '../../defence/iron-dome/protected-root.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const { version } = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')) as { version: string };
const MODULES = ['update', 'allowlist-scan', 'operator-check'];

// Both streams report a terminal; stdin is an empty pipe. `http.get` is the
// dashboard hint's local probe (macOS): it fails here, so no hint is printed.
// `npm view` answers with the current version, every other `npm` call fails.
// Node plays that part, so nothing has to be executable in the temp folder.
const CHILD = `
import childProcess from 'node:child_process';
import http from 'node:http';
import { syncBuiltinESMExports } from 'node:module';
const { spawn } = childProcess;
childProcess.spawn = (command, args, options) => {
  if (command !== 'npm') return spawn(command, args, options);
  const answer = args[0] === 'view' ? ${JSON.stringify(`console.log(${JSON.stringify(version)})`)} : 'process.exitCode = 1';
  return spawn(process.execPath, ['-e', answer], options);
};
syncBuiltinESMExports();
for (const stream of [process.stdin, process.stdout]) Object.defineProperty(stream, 'isTTY', { value: true });
http.get = () => { throw new Error('no network in this test'); };
const { runUpdate } = await import(${JSON.stringify(pathToFileURL(join(repoRoot, 'dist', 'cli', 'update.js')).href)});
await runUpdate({ force: false, verbose: false, allowConversationAccess: false });
`;

const SKIPPED =
  'Script review skipped: the operator check refused. 1 new or changed scheduled script is still unreviewed. ' +
  'Run shieldcortex allowlist scan at the prompt of a terminal you opened yourself (over ssh: plain `ssh host` first).';

interface Run {
  status: number | null;
  /** Printed lines, without colours, spinner frames and blank lines. */
  lines: string[];
  /** The lines after the "done" footer, which carries a duration. */
  closing: string[];
  reviewed: unknown[];
}

// Windows finds the home folder in another way, so this does not run there. As
// root the CLI also looks for host folders under /home, outside the child's
// HOME. A machine-wide policy lock applies to each HOME, so this does not run
// there either.
const machinePolicy = [DEFAULT_PROTECTED_ROOT, PROTECTED_ROOT_POINTER].some((path) => existsSync(path));
const supported = process.platform !== 'win32' && process.getuid?.() !== 0 && !machinePolicy;

(supported ? describe : describe.skip)('update when the operator check refuses the script review', () => {
  let root: string;
  let withScript: Run;
  let withoutScript: Run;

  function update(name: string, jobs: Array<{ script: string }>): Run {
    const home = join(root, name);
    mkdirSync(join(home, '.hermes', 'cron'), { recursive: true });
    mkdirSync(join(home, 'tmp'));
    writeFileSync(join(home, 'job.sh'), 'echo one\n');
    writeFileSync(join(home, '.hermes', 'cron', 'jobs.json'), JSON.stringify({ jobs }));
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', CHILD], {
      cwd: home,
      env: {
        PATH: join(root, 'empty'),
        HOME: home,
        TMPDIR: join(home, 'tmp'),
        CLAUDECODE: '1',
        NO_COLOR: '1',
        NPM_CONFIG_OFFLINE: 'true',
        NPM_CONFIG_UPDATE_NOTIFIER: 'false',
      },
      input: '',
      encoding: 'utf8',
      timeout: 120_000,
    });
    if (child.error || child.status !== 0) {
      throw new Error(`update ended with ${child.error ?? child.signal ?? child.status}: ${child.stderr}`);
    }
    const lines = child.stdout
      .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '')
      .split('\n')
      .map((line) => line.slice(line.lastIndexOf('\r') + 1).trim())
      .filter(Boolean);
    const config = join(home, '.shieldcortex', 'config.json');
    const saved = existsSync(config)
      ? JSON.parse(readFileSync(config, 'utf8')) as { actionGuard?: { reviewedScripts?: unknown[] } }
      : {};
    return {
      status: child.status,
      lines,
      closing: lines.slice(lines.findIndex((line) => /\bdone\b.*\bin \d/.test(line)) + 1),
      reviewed: saved.actionGuard?.reviewedScripts ?? [],
    };
  }

  beforeAll(() => {
    const stale = staleArtefactReason({
      repoRoot,
      sources: MODULES.map((m) => join(repoRoot, 'src', 'cli', `${m}.ts`)),
      artefacts: MODULES.map((m) => join(repoRoot, 'dist', 'cli', `${m}.js`)),
    });
    if (stale) throw new Error(`run npm run build:ts first: ${stale}`);

    root = realpathSync(mkdtempSync(join(tmpdir(), 'sc-update-review-')));
    mkdirSync(join(root, 'empty'));
    withScript = update('with-script', [{ script: '~/job.sh' }]);
    withoutScript = update('without-script', []);
  }, 300_000);

  afterAll(() => {
    if (root) rmSync(root, { recursive: true, force: true });
  });

  it('says once that the review was skipped, then prints the closing screen and exits 0', () => {
    expect(withScript.status).toBe(0);
    expect(withScript.lines.filter((line) => line.includes('Script review skipped'))).toEqual([SKIPPED]);
    expect(withScript.closing[0]).toBe(SKIPPED);
    expect(withScript.closing[1]).toContain('ShieldCortex is up to date');
  });

  it('asks nothing and leaves the reviewed list empty', () => {
    expect(withScript.lines.join('\n')).not.toMatch(/^>|\[Y\/n\]|\[y\/N\]|Why do you trust it/m);
    expect(withScript.reviewed).toEqual([]);
  });

  it('ends the same way as an update with nothing to review', () => {
    expect(withoutScript.closing[0]).toContain('ShieldCortex is up to date');
    expect(withScript.status).toBe(withoutScript.status);
    expect(withScript.closing.slice(1)).toEqual(withoutScript.closing);
  });
});
