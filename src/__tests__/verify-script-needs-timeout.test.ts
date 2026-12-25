/**
 * The verify script limits each step with GNU `timeout`, which stock macOS
 * does not ship. Without it the script must stop first and name the tool.
 */

import { describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const SCRIPT = path.resolve('.claude/skills/verify/verify.sh');

describe('verify.sh without a timeout command', () => {
  it('exits 2 and names the missing tool', () => {
    const run = spawnSync('/bin/bash', [SCRIPT], {
      env: { PATH: '/nonexistent-verify-path' },
      encoding: 'utf8',
    });

    expect(run.stdout).toContain('Missing tool: timeout');
    expect(run.stdout).toContain('brew install coreutils');
    expect(run.status).toBe(2);
  });
});
