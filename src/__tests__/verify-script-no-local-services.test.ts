/**
 * What the verify script and the guide's own-check recipe may touch.
 *
 * - Services: `doctor` always asks localhost ports 3001 and 3030 for a reply, and
 *   a throwaway home folder does not stop it reaching a real running service. So
 *   the script may run only the steps listed here.
 * - Database: the CLI refuses the default database path when it runs from a folder
 *   named `ShieldCortex`, which is what `git clone` creates. So every step needs a
 *   database path of its own.
 * - npm: the CLI runs `npm ls -g`, and a global npmrc can put npm's cache and logs
 *   anywhere. So every step pins both inside the throwaway folder.
 *
 * A stand-in CLI records how it was called.
 */

import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SCRIPT = path.resolve('.claude/skills/verify/verify.sh');
const GUIDE = path.resolve('.claude/skills/verify/SKILL.md');

interface Call {
  args: string[];
  home: string;
  db?: string;
  npmCache?: string;
  npmLogs?: string;
}

describe('verify.sh isolation', () => {
  let dir: string;
  let repo: string;
  let env: Record<string, string>;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'verify-script-'));
    repo = path.join(dir, 'repo');
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(path.join(repo, 'dist'), { recursive: true });
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(repo, 'package.json'), '{"version":"0.0.0"}');
    fs.writeFileSync(
      path.join(repo, 'dist', 'index.js'),
      `const { HOME: home, CLAUDE_MEMORY_DB: db, npm_config_cache: npmCache,
  npm_config_logs_dir: npmLogs } = process.env;
require('fs').appendFileSync(__dirname + '/calls',
  JSON.stringify({ args: process.argv.slice(2), home, db, npmCache, npmLogs }) + '\\n');
`,
    );
    // macOS has no `timeout`, so supply one that just runs the command.
    fs.writeFileSync(path.join(bin, 'timeout'), '#!/bin/sh\nshift\nexec "$@"\n', { mode: 0o755 });
    env = {
      PATH: [bin, path.dirname(process.execPath), process.env.PATH].join(path.delimiter),
      TMPDIR: dir,
    };
    expect(spawnSync('git', ['init', '-q', repo], { env }).status).toBe(0);
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function record(bashArgs: string[]): Call[] {
    spawnSync('/bin/bash', bashArgs, { cwd: repo, env, encoding: 'utf8' });
    const lines = fs.readFileSync(path.join(repo, 'dist', 'calls'), 'utf8').trim().split('\n');
    return lines.map((line) => JSON.parse(line) as Call);
  }

  function expectOwnDatabase({ home, db }: Call, throwaway: string): void {
    expect(db?.startsWith(throwaway + path.sep)).toBe(true);
    // The CLI refuses these two defaults even when they are set explicitly.
    expect(db).not.toBe(path.join(home, '.shieldcortex', 'memories.db'));
    expect(db).not.toBe(path.join(home, '.claude-memory', 'memories.db'));
  }

  function expectOwnNpmFolders({ npmCache, npmLogs }: Call, throwaway: string): void {
    expect(npmCache?.startsWith(throwaway + path.sep)).toBe(true);
    expect(npmLogs?.startsWith(throwaway + path.sep)).toBe(true);
  }

  it('runs only the expected steps', () => {
    const steps = record([SCRIPT]).map(({ args: [command, sub] }) =>
      ['memory', 'ledger', 'iron-dome'].includes(command) ? `${command} ${sub}` : command,
    );

    // Before adding a step here, check that it contacts no service and changes nothing
    // outside the throwaway folder.
    expect(steps).toEqual([
      '--version',
      '--help',
      'scan',
      'scan-skill',
      'scan-skill',
      'remember',
      'memory list',
      'status',
      'ledger verify',
      'iron-dome activate',
      'iron-dome status',
    ]);
  }, 60_000);

  it('gives every step a database that is not the default one', () => {
    // The script's home is a folder inside its throwaway folder.
    record([SCRIPT]).forEach((call) => expectOwnDatabase(call, path.dirname(call.home)));
  }, 60_000);

  it("keeps npm's cache and logs in the throwaway folder in every step", () => {
    record([SCRIPT]).forEach((call) => expectOwnNpmFolders(call, path.dirname(call.home)));
  }, 60_000);

  it('does the same in the recipe the guide gives', () => {
    const blocks = fs.readFileSync(GUIDE, 'utf8').match(/```bash\n[\s\S]*?```/g) ?? [];
    const recipe = blocks.filter((block) => block.includes('<command>'));
    expect(recipe).toHaveLength(1);
    const body = recipe[0].replace(/^```bash\n|```$/g, '').replace('<command>', 'status');

    const calls = record(['-c', body]);
    expect(calls.map(({ args }) => args)).toEqual([['status']]);
    calls.forEach((call) => {
      expectOwnDatabase(call, call.home);
      expectOwnNpmFolders(call, call.home);
    });
  }, 60_000);
});
