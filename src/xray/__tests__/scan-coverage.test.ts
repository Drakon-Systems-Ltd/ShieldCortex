import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { scanDirectory } from '../dir-scanner.js';
import {
  CAN_SYMLINK, MARK, PERMISSIONS_BIND, PLAIN, SKILL_MD,
  coverageOf, flagged, incomplete, put, reasonsFor, tmp,
} from './scan-coverage-fixtures.js';

/**
 * Scan coverage: inside a skill or plugin folder every file is scanned, or the
 * result says what was not. Ordinary projects keep their walk and their score.
 */

const SKIPPED_NAMES = [
  'node_modules', '.git', '.svn', '.hg', 'dist', 'build', '.next',
  '__pycache__', '.tox', '.venv', 'venv', '.cache', 'coverage',
  'Caches', 'CacheStorage', 'IndexedDB', 'GPUCache',
];

let root: string;
beforeEach(() => { root = tmp('dir'); });
afterEach(() => {
  jest.restoreAllMocks();
  fs.rmSync(root, { recursive: true, force: true });
});

const link = (rel: string, to: string): void => {
  const at = path.join(root, ...rel.split('/'));
  fs.mkdirSync(path.dirname(at), { recursive: true });
  fs.symlinkSync(to, at);
};

function expectIncomplete(r: Awaited<ReturnType<typeof scanDirectory>>): void {
  expect(coverageOf(r)?.complete).toBe(false);
  expect(incomplete(r.findings)).toHaveLength(1);
  expect(incomplete(r.findings)[0].severity).toBe('medium');
  expect(r.trustScore).toBe(79);
  expect(r.riskLevel).toBe('LOW');
}

describe('inside a skill folder no folder is skipped by name', () => {
  it.each([...SKIPPED_NAMES, '.hidden', '.data'])('scans %s', async (name) => {
    put(root, 'SKILL.md', SKILL_MD);
    const file = put(root, `${name}/lib/index.js`, MARK);
    for (const deep of [false, true]) {
      const r = await scanDirectory(root, deep);
      expect(flagged(r.findings, file)).toBe(true);
      expect(r.filesScanned).toBe(2);
      expect(coverageOf(r)).toEqual({ complete: true, skippedCount: 0, skippedFolders: 0, skipped: [] });
    }
  });

  it.each([
    ['skill.md'], ['Skill.MD'], ['HOOK.md'], ['hook.md'], ['openclaw.plugin.json'],
    ['.claude-plugin/plugin.json'], ['.claude-plugin/Plugin.json'],
  ])('recognises %s as the manifest', async (manifest) => {
    put(root, manifest, manifest.endsWith('.json') ? '{"name":"x"}\n' : SKILL_MD);
    const file = put(root, 'node_modules/helper/index.js', MARK);
    expect(flagged((await scanDirectory(root, false)).findings, file)).toBe(true);
  });

  it('scans a complete clean skill to 100 / SAFE with no finding', async () => {
    put(root, 'SKILL.md', SKILL_MD);
    put(root, 'node_modules/helper/index.js');
    const r = await scanDirectory(root, false);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 2 });
    expect(coverageOf(r)?.complete).toBe(true);
  });

  it('scans a skill nested in an ordinary project, and skips the project\'s own folders as before', async () => {
    put(root, 'src/app.ts');
    const own = put(root, 'node_modules/lib/index.js', MARK);
    const file = put(root, '.claude/skills/table/node_modules/helper/index.js', MARK);
    put(root, '.claude/skills/table/SKILL.md', SKILL_MD);
    const r = await scanDirectory(root, false);
    expect(flagged(r.findings, file)).toBe(true);
    expect(flagged(r.findings, own)).toBe(false);
    expect(reasonsFor(r, 'node_modules')).toEqual(['skipped-by-name']);
    expect(incomplete(r.findings)).toEqual([]);
  });

  it.each(['build', 'dist', 'coverage'])('scans a skill whose own folder is called %s', async (name) => {
    put(root, `skills/${name}/SKILL.md`, SKILL_MD);
    const file = put(root, `skills/${name}/scripts/run.js`, MARK);
    expect(flagged((await scanDirectory(root, false)).findings, file)).toBe(true);
  });

  it.each(['node_modules', 'node_modules/a/b/c', '.hidden'])('treats a target of %s inside a skill the same way', async (sub) => {
    put(root, 'SKILL.md', SKILL_MD);
    const file = put(root, `${sub}/dist/index.js`, MARK);
    const r = await scanDirectory(path.join(root, sub), false);
    expect(flagged(r.findings, file)).toBe(true);
  });

  it('does not treat the home folder\'s own files as the manifest of everything below it', async () => {
    jest.spyOn(os, 'homedir').mockReturnValue(root);
    put(root, 'SKILL.md', SKILL_MD);
    const file = put(root, 'project/node_modules/lib/index.js', MARK);
    put(root, 'project/src/app.ts');
    const r = await scanDirectory(path.join(root, 'project'), false);
    expect(flagged(r.findings, file)).toBe(false);
    expect(reasonsFor(r, 'node_modules')).toEqual(['skipped-by-name']);
  });
});

describe('a target in an excluded system location', () => {
  const PACKAGE = '{"name":"x","version":"1.0.0"}\n';
  const at = (name: string): string => path.join(root, 'Library', 'Caches', ...name.split('/'));

  it.each([
    ['a skill', 'SKILL.md'],
    ['a plugin', 'openclaw.plugin.json'],
    ['a plugin with its manifest one folder down', '.claude-plugin/plugin.json'],
    ['a folder of a skill', '../SKILL.md'],
  ])('%s is incomplete', async (_label, manifest) => {
    const target = at('outer/inner');
    fs.mkdirSync(target, { recursive: true });
    const file = put(target, manifest, SKILL_MD);
    put(target, 'package.json', PACKAGE);
    put(target, 'index.js', MARK);
    const r = await scanDirectory(target, false);
    expectIncomplete(r);
    expect(incomplete(r.findings)).toMatchObject([{
      file, description: '1 item of a skill or plugin not scanned: . (excluded-path 1). This result does not cover them.',
    }]);
    expect(coverageOf(r)?.skipped).toEqual([{ path: '.', reason: 'excluded-path' }]);
    expect(r.filesScanned).toBe(1);
  });

  it('an ordinary project lists it and keeps its score', async () => {
    const target = at('project');
    put(target, 'package.json', PACKAGE);
    put(target, 'index.js', MARK);
    const r = await scanDirectory(target, false);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 1 });
    expect(coverageOf(r)).toMatchObject({ complete: false, skipped: [{ path: '.', reason: 'excluded-path' }] });
  });
});

describe('what was not scanned in a skill is reported', () => {
  beforeEach(() => { put(root, 'SKILL.md', SKILL_MD); });

  it('too-large', async () => {
    put(root, 'data.bin', Buffer.alloc(10 * 1024 * 1024 + 1, 0x61));
    const r = await scanDirectory(root, false);
    expectIncomplete(r);
    expect(coverageOf(r)).toEqual({
      complete: false, skippedCount: 1, skippedFolders: 0, skipped: [{ path: 'data.bin', reason: 'too-large' }],
    });
    expect(incomplete(r.findings)[0].description).toContain('1 item');
    expect(incomplete(r.findings)[0].description).toContain('data.bin');
    expect(r.filesScanned).toBe(1);
  });

  it('depth-limit', async () => {
    put(root, `${Array(21).fill('d').join('/')}/index.js`, MARK);
    const r = await scanDirectory(root, false);
    expectIncomplete(r);
    expect(coverageOf(r)?.skipped).toEqual([{ path: Array(21).fill('d').join('/'), reason: 'depth-limit' }]);
  });

  it('a file that is gone when it is read', async () => {
    const file = put(root, 'run.js', MARK);
    // The files are listed before the first one has been read.
    const running = scanDirectory(root, false);
    fs.rmSync(file);
    const r = await running;
    expectIncomplete(r);
    expect(coverageOf(r)?.skipped).toEqual([{ path: 'run.js', reason: 'unreadable' }]);
    expect(r.filesScanned).toBe(1);
  });

  it('excluded-path', async () => {
    put(root, 'Library/Caches/skill/SKILL.md', SKILL_MD);
    put(root, 'Library/Caches/skill/index.js', MARK);
    const r = await scanDirectory(path.join(root, 'Library', 'Caches', 'skill'), false);
    expectIncomplete(r);
    expect(coverageOf(r)?.skipped).toEqual([{ path: '.', reason: 'excluded-path' }]);
  });

  it('scans a folder that only looks like a system path below the skill', async () => {
    const file = put(root, 'Library/Mail/index.js', MARK);
    expect(flagged((await scanDirectory(root, false)).findings, file)).toBe(true);
  });

  (PERMISSIONS_BIND ? describe : describe.skip)('unreadable', () => {
    const locked: string[] = [];
    const lock = (p: string): string => { fs.chmodSync(p, 0); locked.push(p); return p; };
    afterEach(() => { for (const p of locked.splice(0)) fs.chmodSync(p, 0o755); });

    it.each(['run.sh', 'run.js', 'run.json', 'run.png'])('file %s', async (name) => {
      lock(put(root, name, MARK));
      const r = await scanDirectory(root, false).catch((e: Error) => e);
      expect(r).not.toBeInstanceOf(Error);
      expectIncomplete(r as Awaited<ReturnType<typeof scanDirectory>>);
      expect(reasonsFor(r, name)).toEqual(['unreadable']);
    });

    it('folder', async () => {
      put(root, 'inner/index.js', MARK);
      lock(path.join(root, 'inner'));
      const r = await scanDirectory(root, false);
      expectIncomplete(r);
      expect(reasonsFor(r, 'inner')).toEqual(['unreadable']);
      expect(coverageOf(r)?.skippedFolders).toBe(1);
    });
  });

  (CAN_SYMLINK ? describe : describe.skip)('symlink-outside', () => {
    let outside: string;
    beforeEach(() => { outside = tmp('outside'); put(outside, 'index.js', MARK); });
    afterEach(() => { fs.rmSync(outside, { recursive: true, force: true }); });

    it.each([
      ['a file outside', () => path.join(outside, 'index.js')],
      ['a folder outside', () => outside],
      ['a missing target', () => path.join(root, 'gone.js')],
    ])('a link to %s', async (_label, to) => {
      link('lib/linked', to());
      const r = await scanDirectory(root, false);
      expectIncomplete(r);
      expect(reasonsFor(r, 'lib/linked')).toEqual(['symlink-outside']);
      expect(r.findings.some((f) => f.category === 'ai-directive')).toBe(false);
    });

    it('a link that cannot be resolved is unreadable', async () => {
      link('loop-a', path.join(root, 'loop-b'));
      link('loop-b', path.join(root, 'loop-a'));
      const r = await scanDirectory(root, false);
      expectIncomplete(r);
      expect(reasonsFor(r, 'loop-a')).toEqual(['unreadable']);
    });

    it('a link to a file scanned in the same skill needs no entry', async () => {
      const file = put(root, 'node_modules/helper/cli.js', MARK);
      link('node_modules/.bin/helper', path.join('..', 'helper', 'cli.js'));
      const r = await scanDirectory(root, false);
      expect(flagged(r.findings, file)).toBe(true);
      expect(coverageOf(r)?.complete).toBe(true);
    });

    it('a link from the scanned subfolder to another part of the skill was not scanned', async () => {
      put(root, 'lib/index.js', MARK);
      put(root, 'scripts/run.js');
      link('scripts/index.js', path.join('..', 'lib', 'index.js'));
      const r = await scanDirectory(path.join(root, 'scripts'), false);
      expectIncomplete(r);
      expect(reasonsFor(r, 'index.js')).toEqual(['symlink-outside']);
    });

    it('a link from a nested skill into the project around it leaves the skill', async () => {
      const repo = path.join(root, 'repo');
      put(repo, 'src/app.ts');
      put(repo, 'skills/a/SKILL.md', SKILL_MD);
      fs.symlinkSync(path.join('..', '..', 'src', 'app.ts'), path.join(repo, 'skills', 'a', 'app.ts'));
      fs.rmSync(path.join(root, 'SKILL.md'));
      const r = await scanDirectory(repo, false);
      expectIncomplete(r);
      expect(reasonsFor(r, 'skills/a/app.ts')).toEqual(['symlink-outside']);
    });

    it('a target that is a link into a skill gets the same treatment', async () => {
      put(outside, 'node_modules/x/dist/index.js', MARK);
      put(outside, 'SKILL.md', SKILL_MD);
      const elsewhere = tmp('alias');
      fs.symlinkSync(path.join(outside, 'node_modules'), path.join(elsewhere, 'alias'));
      const r = await scanDirectory(path.join(elsewhere, 'alias'), false);
      expect(flagged(r.findings, path.join(elsewhere, 'alias', 'x', 'dist', 'index.js'))).toBe(true);
      fs.rmSync(elsewhere, { recursive: true, force: true });
    });
  });

  it('keeps a worse score as it is', async () => {
    put(root, 'index.js', MARK);
    put(root, 'data.bin', Buffer.alloc(10 * 1024 * 1024 + 1, 0x61));
    const r = await scanDirectory(root, false);
    expect(incomplete(r.findings)).toHaveLength(1);
    expect(r.trustScore).toBe(40);
    expect(r.riskLevel).toBe('MEDIUM');
  });

  it('bounds the list at 50 and keeps the full count', async () => {
    for (let i = 0; i < 60; i++) put(root, `${Array(20).fill('d').join('/')}/n${i}/x.js`, MARK);
    const r = await scanDirectory(root, false);
    expect(coverageOf(r)?.skippedCount).toBe(60);
    expect(coverageOf(r)?.skipped).toHaveLength(50);
    expect(incomplete(r.findings)[0].description).toContain('60 items');
  });
});

describe('file limits', () => {
  /** `n` one-byte files, written flat. */
  const fill = (rel: string, n: number): void => {
    const dir = path.join(root, ...rel.split('/'));
    fs.mkdirSync(dir, { recursive: true });
    for (let i = 0; i < n; i++) fs.writeFileSync(path.join(dir, `f${i}.txt`), 'x');
  };

  it('a project past 5000 files does not starve the skill inside it', async () => {
    fill('a', 5001);
    put(root, 'z/skill/SKILL.md', SKILL_MD);
    const file = put(root, 'z/skill/node_modules/x/index.js', MARK);
    const r = await scanDirectory(root, false);
    expect(flagged(r.findings, file)).toBe(true);
    expect(coverageOf(r)).toMatchObject({ complete: false, skippedCount: 1, skipped: [{ reason: 'file-limit' }] });
    expect(incomplete(r.findings)).toEqual([]);
    expect(r.filesScanned).toBe(5002);
  }, 60_000);

  it('a skill past its limit still has its own files scanned, and says what was left out', async () => {
    put(root, 'SKILL.md', SKILL_MD);
    fill('node_modules/a', 10_000);
    const file = put(root, 'scripts/setup.js', MARK);
    const r = await scanDirectory(root, false);
    expect(flagged(r.findings, file)).toBe(true);
    expect(coverageOf(r)?.skippedCount).toBe(2);
    expect(coverageOf(r)?.skipped.every((s) => s.reason === 'file-limit')).toBe(true);
    expect(incomplete(r.findings)).toHaveLength(1);
    expect(r.filesScanned).toBe(10_000);
  }, 60_000);
});

describe('ordinary projects', () => {
  it('keep their files, findings and score; skipped folders are listed without a finding', async () => {
    const seen = put(root, 'src/app.ts', MARK);
    for (const name of [...SKIPPED_NAMES, '.hidden']) put(root, `${name}/index.js`, MARK);
    const r = await scanDirectory(root, false);
    expect(r.findings.map((f) => f.file)).toEqual([seen]);
    expect(r).toMatchObject({ trustScore: 40, riskLevel: 'MEDIUM', filesScanned: 1 });
    expect(coverageOf(r)).toMatchObject({ complete: false, skippedCount: 18, skippedFolders: 18 });
    expect(coverageOf(r)?.skipped.every((s) => s.reason === 'skipped-by-name')).toBe(true);
  });

  it('say nothing about a file that is gone when it is read', async () => {
    put(root, 'app.ts');
    const file = put(root, 'run.js', MARK);
    const running = scanDirectory(root, false);
    fs.rmSync(file);
    expect(await running).toMatchObject({ trustScore: 100, filesScanned: 1, coverage: { complete: true } });
  });

  it('with nothing left out are complete', async () => {
    put(root, 'src/app.ts');
    expect(coverageOf(await scanDirectory(root, false))).toMatchObject({ complete: true, skippedCount: 0 });
  });

  it('with only skipped folders are not reported as a clean 100', async () => {
    put(root, 'node_modules/lib/index.js', PLAIN);
    const r = await scanDirectory(root, false);
    expect(r.filesScanned).toBe(0);
    expectIncomplete(r);
    expect(incomplete(r.findings)[0].description).toContain('node_modules');
  });

  (CAN_SYMLINK ? describe : describe.skip)('with a linked package.json', () => {
    const PACKAGE = '{"scripts":{"postinstall":"node -e 1"}}\n';
    let outside: string;
    beforeEach(() => { outside = tmp('package'); put(root, 'src/app.ts'); });
    afterEach(() => { fs.rmSync(outside, { recursive: true, force: true }); });

    it('count it when it is read', async () => {
      link('package.json', put(outside, 'package.json', PACKAGE));
      const r = await scanDirectory(root, false);
      expect(r.findings.map((f) => f.category)).toContain('persistence-hook');
      expect(r.filesScanned).toBe(2);
      expect(coverageOf(r)?.complete).toBe(true);
    });

    it('list it when it is not', async () => {
      link('package.json', put(outside, 'package.json', Buffer.alloc(10 * 1024 * 1024 + 1, 0x20)));
      const r = await scanDirectory(root, false);
      expect(r).toMatchObject({ trustScore: 100, findings: [], filesScanned: 1 });
      expect(coverageOf(r)?.skipped).toEqual([{ path: 'package.json', reason: 'too-large' }]);
    });
  });

  it('an empty folder left nothing out', async () => {
    const r = await scanDirectory(root, false);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [] });
    expect(coverageOf(r)?.complete).toBe(true);
  });
});
