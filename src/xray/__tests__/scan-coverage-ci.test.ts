import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { MARK, PERMISSIONS_BIND, PLAIN, put, tmp } from './scan-coverage-fixtures.js';

/**
 * `xray --ci` through the built command. A code, JSON or image file that cannot
 * be read fails the check, whatever the risk level is, and one line says so. The
 * report is still printed.
 */

const CLI = fileURLToPath(new URL('../../../dist/index.js', import.meta.url));
const LINE = /could not be read/;

let base: string;
let project: string;
const locked: string[] = [];
const lock = (p: string): string => { fs.chmodSync(p, 0); locked.push(p); return p; };
beforeEach(() => {
  base = tmp('ci');
  project = path.join(base, 'project');
  put(project, 'app.ts', PLAIN);
});
afterEach(() => {
  for (const p of locked.splice(0)) fs.chmodSync(p, 0o755);
  fs.rmSync(base, { recursive: true, force: true });
});

function xray(...args: string[]): { code: number | null; out: string; notes: string[] } {
  const home = path.join(base, 'home');
  fs.mkdirSync(home, { recursive: true });
  const r = spawnSync(process.execPath, [CLI, 'xray', ...args], {
    cwd: base, encoding: 'utf8', timeout: 60_000,
    env: { ...process.env, HOME: home, USERPROFILE: home, SHIELDCORTEX_CONFIG_DIR: path.join(home, '.shieldcortex') },
  });
  return { code: r.status, out: r.stdout, notes: r.stderr.split('\n').filter((l) => LINE.test(l)) };
}

(PERMISSIONS_BIND ? describe : describe.skip)('xray --ci', () => {
  it.each(['run.js', 'data.json', 'logo.png'])('fails when %s cannot be read, in a folder and on its own', (name) => {
    const file = lock(put(project, name, MARK));
    for (const target of [project, file]) {
      const { code, out, notes } = xray(target, '--ci');
      expect(code).toBe(1);
      expect(out).toContain('Trust Score');
      expect(notes).toHaveLength(1);
      expect(notes[0]).toMatch(/1 code, JSON or image file .*\(EACCES\)/);
    }
  }, 120_000);

  it('keeps standard output for the report alone', () => {
    lock(put(project, 'run.js', MARK));
    lock(put(project, 'data.json', '{}'));
    const { code, out, notes } = xray(project, '--ci', '--json');
    expect(code).toBe(1);
    expect(JSON.parse(out)).toMatchObject({ trustScore: 100, filesScanned: 1, coverage: { readErrors: { EACCES: 2 } } });
    expect(notes[0]).toContain('2 code, JSON or image files');
  }, 70_000);

  it('passes over other files and folders it cannot read', () => {
    lock(put(project, 'run.sh', MARK));
    put(project, 'closed/run.js', MARK);
    lock(path.join(project, 'closed'));
    expect(xray(project, '--ci')).toMatchObject({ code: 0, notes: [] });
    expect(xray(path.join(project, 'run.sh'), '--ci')).toMatchObject({ code: 0, notes: [] });
  }, 70_000);

  it('only fails for it with --ci', () => {
    lock(put(project, 'run.js', MARK));
    expect(xray(project)).toMatchObject({ code: 0, notes: [] });
  }, 70_000);
});
