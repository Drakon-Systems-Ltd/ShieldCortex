import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import fs from 'fs';
import path from 'path';

import { CoverageRecorder } from '../coverage.js';
import { fairShare, planWalk, type WalkLimits } from '../scan-walk.js';
import { CAN_SYMLINK, put, SKILL_MD, tmp } from './scan-coverage-fixtures.js';

/** The walk itself: its limits, with small numbers, and what it leaves out. The defaults are covered in scan-coverage.test.ts. */

let root: string;
beforeEach(() => { root = tmp('limits'); });
afterEach(() => { fs.rmSync(root, { recursive: true, force: true }); });

function plan(limits: Partial<WalkLimits>) {
  const recorder = new CoverageRecorder(root);
  const files = planWalk(root, {
    skipFolder: (name) => name === 'node_modules', excluded: () => false, limits,
  }, recorder);
  return {
    files: files.map((f) => path.relative(root, f.file).split(path.sep).join('/')),
    coverage: recorder.coverage(),
    finding: recorder.finding(files.length),
  };
}
const fill = (rel: string, n: number): void => { for (let i = 0; i < n; i++) put(root, `${rel}/f${i}.js`); };

describe('fairShare', () => {
  it.each([
    [[1, 2, 3], 10, [1, 2, 3]],
    [[100, 2, 3], 10, [5, 2, 3]],
    [[100, 100, 1], 11, [5, 5, 1]],
    [[5, 5], 0, [0, 0]],
    [[], 5, []],
  ])('%j over %i', (counts, total, expected) => {
    expect(fairShare(counts, total)).toEqual(expected);
  });
});

describe('skill limits', () => {
  it('one skill cannot use up the total of the next, nested folders of skills included', () => {
    put(root, 'a/SKILL.md', SKILL_MD);
    for (let i = 0; i < 4; i++) {
      put(root, `a/sub${i}/SKILL.md`, SKILL_MD);
      fill(`a/sub${i}/lib`, 20);
    }
    put(root, 'b/SKILL.md', SKILL_MD);
    put(root, 'b/scripts/run.js');
    const { files, coverage, finding } = plan({ skillFiles: 15, allSkillFiles: 20 });
    expect(files).toHaveLength(20);
    expect(files).toEqual(expect.arrayContaining(['a/SKILL.md', 'b/SKILL.md', 'b/scripts/run.js']));
    expect(files.filter((f) => f.endsWith('/SKILL.md'))).toHaveLength(6);
    expect(coverage.skippedCount).toBe(87 - 20);
    expect(finding?.description).toContain('67 items');
  });

  it('every skill\'s own files come before any bundled folder', () => {
    for (const s of ['a', 'b']) {
      put(root, `${s}/SKILL.md`, SKILL_MD);
      fill(`${s}/node_modules/x`, 5);
      put(root, `${s}/scripts/run.js`);
    }
    const { files } = plan({ allSkillFiles: 6 });
    expect(files.slice(0, 4)).toEqual(['a/SKILL.md', 'a/scripts/run.js', 'b/SKILL.md', 'b/scripts/run.js']);
    expect(files.slice(4)).toEqual(['a/node_modules/x/f0.js', 'b/node_modules/x/f0.js']);
  });

  it('the manifest is read even when many files sit beside it', () => {
    for (let i = 0; i < 10; i++) put(root, `A${i}.js`);
    put(root, 'SKILL.md', SKILL_MD);
    put(root, 'package.json', '{}');
    expect(plan({ skillFiles: 3 }).files).toEqual(['SKILL.md', 'package.json', 'A0.js']);
  });

  it('a skill deep inside a project has its own depth', () => {
    put(root, 'p/q/skill/SKILL.md', SKILL_MD);
    put(root, 'p/q/skill/x/y/z/run.js');
    const { files, coverage } = plan({ depth: 3 });
    expect(files).toContain('p/q/skill/x/y/z/run.js');
    expect(coverage.complete).toBe(true);
  });

  it('a folder limit inside a skill is reported', () => {
    put(root, 'SKILL.md', SKILL_MD);
    for (let i = 0; i < 5; i++) put(root, `d${i}/run.js`);
    const { coverage, finding } = plan({ skillFolders: 3 });
    expect(coverage).toMatchObject({ complete: false, skippedFolders: 2, skippedCount: 2 });
    expect(coverage.skipped.map((s) => s.path)).toEqual(['d3', 'd4']);
    expect(finding).not.toBeNull();
  });
});

describe('ordinary limits', () => {
  it('past the file limit only folders are opened, and that has a limit too', () => {
    fill('a', 3);
    for (let i = 0; i < 5; i++) put(root, `d${i}/x.js`);
    const { files, coverage, finding } = plan({ files: 3, searchFolders: 2 });
    expect(files).toEqual(['a/f0.js', 'a/f1.js', 'a/f2.js']);
    expect(coverage.skipped).toEqual([
      { path: 'd0/x.js', reason: 'file-limit' }, { path: 'd1/x.js', reason: 'file-limit' },
      { path: 'd2', reason: 'file-limit' }, { path: 'd3', reason: 'file-limit' }, { path: 'd4', reason: 'file-limit' },
    ]);
    expect(finding).toBeNull();
  });

  it.each([
    ['the depth limit', { depth: 2 }, 'a/b/c', 'depth-limit'],
    ['the folder search limit', { files: 1, searchFolders: 0 }, 'z', 'file-limit'],
  ] as const)('a skill just past %s is recorded with its manifest', (_label, limits, dir, reason) => {
    put(root, 'a.js');
    put(root, `${dir}/SKILL.md`, SKILL_MD);
    const { files, coverage, finding } = plan(limits);
    expect(files).toEqual(['a.js']);
    expect(coverage.skipped).toEqual([{ path: dir, reason }]);
    expect(finding?.file).toBe(path.join(root, dir, 'SKILL.md'));
  });

  it('entries from a skill are listed before the project\'s own', () => {
    for (let i = 0; i < 60; i++) put(root, `a${i}/node_modules/x.js`);
    put(root, 'z/SKILL.md', SKILL_MD);
    fill('z/lib', 3);
    const { coverage } = plan({ skillFiles: 3 });
    expect(coverage.skippedCount).toBe(61);
    expect(coverage.skipped).toHaveLength(50);
    expect(coverage.skipped[0]).toEqual({ path: 'z/lib/f2.js', reason: 'file-limit' });
  });
});

describe('a folder that is gone when it is opened', () => {
  const planWithout = (rel: string): ReturnType<typeof plan> => {
    const real = fs.readdirSync;
    const spy = jest.spyOn(fs, 'readdirSync').mockImplementation(((dir: string, ...rest: []) => {
      const list = real(dir, ...rest);
      if (dir === root) fs.rmSync(path.join(root, rel), { recursive: true, force: true });
      return list;
    }) as typeof fs.readdirSync);
    try {
      return plan({});
    } finally {
      spy.mockRestore();
    }
  };

  it('is recorded inside a skill', () => {
    put(root, 'SKILL.md', SKILL_MD);
    put(root, 'lib/run.js');
    const { files, coverage, finding } = planWithout('lib');
    expect(files).toEqual(['SKILL.md']);
    expect(coverage.skipped).toEqual([{ path: 'lib', reason: 'unreadable' }]);
    expect(finding?.file).toBe(path.join(root, 'SKILL.md'));
  });

  it('is not in an ordinary project', () => {
    put(root, 'app.ts');
    put(root, 'lib/run.js');
    expect(planWithout('lib')).toMatchObject({ files: ['app.ts'], coverage: { complete: true }, finding: null });
  });
});

(CAN_SYMLINK ? it : it.skip)('every file of a skill is planned or recorded, whatever its links lead to', () => {
  const NAMES = ['a', 'node_modules', 'dist', '.cache', 'b', '.git', 'build'];
  let seed = 20261222;
  const random = (n: number): number => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return (seed >> 8) % n;
  };
  const missed: string[] = [];
  let links = 0;
  for (let t = 0; t < 100; t++) {
    const tree = path.join(root, `t${t}`);
    const dirs = [''];
    const files = [put(tree, 'SKILL.md', SKILL_MD)];
    for (let i = 0; i < 9; i++) {
      const at = dirs[random(dirs.length)];
      const kind = random(4);
      if (kind === 0) {
        const dir = path.join(at, NAMES[random(NAMES.length)]);
        if (!fs.existsSync(path.join(tree, dir))) {
          fs.mkdirSync(path.join(tree, dir));
          dirs.push(dir);
        }
      } else if (kind < 3) {
        const file = path.join(tree, at, kind === 1 ? `f${i}.txt` : 'SKILL.md');
        if (!files.includes(file)) {
          fs.writeFileSync(file, SKILL_MD);
          files.push(file);
        }
      } else {
        const link = path.join(tree, at, `l${i}`);
        const to = random(2) ? path.join(tree, dirs[random(dirs.length)]) : files[random(files.length)];
        fs.symlinkSync(random(2) ? to : path.relative(path.dirname(link), to) || '.', link);
        links++;
      }
    }
    const recorder = new CoverageRecorder(tree);
    const add = jest.spyOn(recorder, 'add');
    const planned = new Set(planWalk(tree, { skipFolder: (name) => NAMES.slice(1).includes(name), excluded: () => false }, recorder).map((p) => p.file));
    const recorded = add.mock.calls.map(([item]) => item);
    missed.push(...files.filter((f) => !planned.has(f) && !recorded.some((r) => f === r || f.startsWith(r + path.sep))));
  }
  expect(links).toBeGreaterThan(100);
  expect(missed).toEqual([]);
});
