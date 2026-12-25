/**
 * `doctor` always asks localhost ports 3001 and 3030 for a reply, and a
 * throwaway home folder does not stop it reaching a real running service.
 * The verify script must therefore not run it. A stand-in CLI records which
 * commands the script really runs.
 */

import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SCRIPT = path.resolve('.claude/skills/verify/verify.sh');

describe('verify.sh and local services', () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'verify-script-'));
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('does not run doctor', () => {
    const repo = path.join(dir, 'repo');
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(path.join(repo, 'dist'), { recursive: true });
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(repo, 'package.json'), '{"version":"0.0.0"}');
    fs.writeFileSync(
      path.join(repo, 'dist', 'index.js'),
      "require('fs').appendFileSync(__dirname + '/calls', process.argv[2] + '\\n');\n",
    );
    // macOS has no `timeout`, so supply one that just runs the command.
    fs.writeFileSync(path.join(bin, 'timeout'), '#!/bin/sh\nshift\nexec "$@"\n', { mode: 0o755 });
    const env = {
      PATH: [bin, path.dirname(process.execPath), process.env.PATH].join(path.delimiter),
      TMPDIR: dir,
    };
    expect(spawnSync('git', ['init', '-q', repo], { env }).status).toBe(0);

    spawnSync('/bin/bash', [SCRIPT], { cwd: repo, env, encoding: 'utf8' });

    const calls = fs.readFileSync(path.join(repo, 'dist', 'calls'), 'utf8').trim().split('\n');
    // The first and last steps ran, so the list is complete.
    expect(calls[0]).toBe('--version');
    expect(calls[calls.length - 1]).toBe('iron-dome');
    expect(calls).not.toContain('doctor');
  }, 60_000);
});
