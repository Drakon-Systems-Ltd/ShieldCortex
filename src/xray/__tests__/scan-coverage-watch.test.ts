import { afterAll, beforeAll, describe, expect, it, jest } from '@jest/globals';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { MARK, PLAIN, put, SKILL_MD } from './scan-coverage-fixtures.js';

/**
 * Watch mode uses the same skill-folder rule as a scan: a change in a bundled
 * folder of a watched skill is scanned. The scratch folder sits under /tmp
 * because macOS's os.tmpdir() is outside the paths watch mode reads.
 */

let home: string;
let skill: string;
let project: string;
let shouldIgnore: (p: string) => boolean;
let readActivity: typeof import('../activity.js').readActivity;
const stopWatch: Array<() => void> = [];
const logs: string[] = [];
const errors: string[] = [];

async function waitFor(cond: () => boolean, ms: number): Promise<boolean> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) return false;
    await new Promise((r) => setTimeout(r, 50));
  }
  return true;
}

type Detection = { file: string; trustScore: number; riskLevel: string; findings: Array<{ category: string; file?: string; evidence?: string }> };
const detection = (file: string): Detection | undefined => logs
  .map((l) => { try { return JSON.parse(l) as Detection; } catch { return undefined; } })
  .find((d) => d?.file === file);

/** The files the history says were read for `target`. */
const filesRead = (target: string): number | undefined =>
  readActivity(100).find((a) => a.kind === 'watch' && a.target === target)?.filesScanned;

/** Rewrites the file each second: a just-started watcher can miss one change. */
async function writeUntilReported(rel: string, body: string | Buffer, root = skill): Promise<Detection | undefined> {
  const file = put(root, rel, body);
  const again = setInterval(() => fs.writeFileSync(file, body), 1000);
  try {
    await waitFor(() => detection(file) !== undefined, 6_000);
  } finally {
    clearInterval(again);
  }
  return detection(file);
}

beforeAll(async () => {
  home = fs.realpathSync(fs.mkdtempSync(path.join(process.platform === 'win32' ? os.tmpdir() : '/tmp', 'sc-coverage-watch-')));
  jest.spyOn(os, 'homedir').mockReturnValue(home);
  skill = path.join(home, 'skill');
  put(skill, 'SKILL.md', SKILL_MD);
  put(skill, 'node_modules/helper/readme.txt', 'x');
  put(skill, 'scripts/readme.txt', 'x');
  project = path.join(home, 'project');
  put(project, 'node_modules/pkg/readme.txt', 'x');
  jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { errors.push(a.map(String).join(' ')); });
  jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); });
  const realOn = process.on.bind(process);
  jest.spyOn(process, 'on').mockImplementation(((event: string, fn: () => void) => {
    if (event === 'SIGINT') { stopWatch.push(fn); return process; }
    return realOn(event, fn);
  }) as typeof process.on);
  const watch = await import('../watch.js');
  shouldIgnore = watch.shouldIgnore;
  ({ readActivity } = await import('../activity.js'));
  void watch.watchDirectory(skill, false, { json: true });
  void watch.watchDirectory(project, false, { json: true });
  await waitFor(() => stopWatch.length === 2, 5_000);
});

afterAll(() => {
  for (const stop of stopWatch) stop();
  jest.restoreAllMocks();
  fs.rmSync(home, { recursive: true, force: true });
});

describe('shouldIgnore', () => {
  it.each(['node_modules/a/index.js', 'dist/index.js', '.git/hooks/run', '.turbo/x.js', 'Library/x.js', '.local/x.js'])(
    'keeps %s of a skill in scope', (rel) => {
      expect(shouldIgnore(put(skill, `quiet/${rel}`, 'x'))).toBe(false);
    });

  it('still leaves the same folders of an ordinary project out', () => {
    expect(shouldIgnore(put(home, 'project/node_modules/a/index.js', 'x'))).toBe(true);
    expect(shouldIgnore(put(home, 'project/src/app.ts', 'x'))).toBe(false);
  });
});

describe('watching a skill', () => {
  it('reports a flagged file in a bundled folder', async () => {
    const d = await writeUntilReported('node_modules/helper/index.js', MARK);
    expect(d?.findings.map((f) => f.category)).toEqual(['ai-directive']);
    expect(filesRead(path.join(skill, 'node_modules', 'helper', 'index.js'))).toBe(1);
  }, 20_000);

  it('reports a changed file it could not scan', async () => {
    const d = await writeUntilReported('assets/data.bin', Buffer.alloc(10 * 1024 * 1024 + 1, 0x61));
    expect(d).toMatchObject({ trustScore: 79, riskLevel: 'LOW', findings: [{ category: 'incomplete-scan' }] });
    expect(filesRead(path.join(skill, 'assets', 'data.bin'))).toBe(0);
  }, 20_000);

  it('reports a changed file it could not look up', async () => {
    const file = path.join(skill, 'scripts', 'closed.js');
    const real = fs.statSync;
    const spy = jest.spyOn(fs, 'statSync').mockImplementation(((p: string, ...rest: []) => {
      const error = Object.assign(new Error('EACCES'), { code: 'EACCES' });
      // Node's own watcher looks the file up as well, and has to succeed.
      if (p === file && !error.stack?.includes('node:internal/fs/')) throw error;
      return real(p, ...rest);
    }) as typeof fs.statSync);
    try {
      expect(await writeUntilReported('scripts/closed.js', PLAIN))
        .toMatchObject({ trustScore: 79, findings: [{ category: 'incomplete-scan', evidence: 'unreadable' }] });
    } finally {
      spy.mockRestore();
    }
    expect(filesRead(file)).toBe(0);
  }, 20_000);

  it('keeps the score of a file it could not judge when it finds something new in it', async () => {
    const notText = `${'word '.repeat(40)}\0`;
    const first = await writeUntilReported('scripts/table.dat', notText);
    expect(first).toMatchObject({ trustScore: 79, riskLevel: 'LOW', findings: [{ category: 'incomplete-scan' }] });
    logs.length = 0;
    const second = await writeUntilReported('scripts/table.dat', `${notText}${'\u0301'.repeat(4)}`);
    expect(second?.findings.map((f) => f.category)).toEqual(['unicode-trick']);
    expect(second).toMatchObject({ trustScore: 79, riskLevel: 'LOW' });
    expect(readActivity(1)[0]).toMatchObject({ trustScore: 79, riskLevel: 'LOW', findingCount: 1 });
  }, 20_000);

  it('says when a change could not be handled, and goes on', async () => {
    const name = process.platform === 'win32' ? 'fault.js' : 'fault\x1b[2J\n.js';
    const file = path.join(skill, 'scripts', name);
    const spy = jest.spyOn(crypto, 'createHash').mockImplementation(() => { throw new Error('no hash\nhere'); });
    const again = setInterval(() => fs.writeFileSync(file, MARK), 1000);
    fs.writeFileSync(file, MARK);
    const about = (): string[] => errors.filter((l) => l.includes('fault'));
    try {
      await waitFor(() => about().length > 0, 6_000);
    } finally {
      clearInterval(again);
      spy.mockRestore();
    }
    expect(about()).toContainEqual(expect.stringContaining('could not be checked'));
    expect(about()[0]).toContain('no hash');
    // eslint-disable-next-line no-control-regex
    expect(about()[0].replace(/\x1b\[\d+m/g, '')).not.toMatch(/[\x00-\x1f]/);
    expect((await writeUntilReported(`scripts/${name}`, MARK))?.findings.map((f) => f.category)).toEqual(['ai-directive']);
  }, 20_000);

  it('reads a changed shell script', async () => {
    const d = await writeUntilReported('scripts/run.sh', `#${'\x01'.repeat(1200)}\n${MARK}`);
    expect(d?.findings.map((f) => f.category)).toEqual(['ai-directive']);
  }, 20_000);

  it('reports an archive as not judged by text', async () => {
    const d = await writeUntilReported('assets/a.zip', Buffer.concat([Buffer.from('PK\x03\x04'), Buffer.alloc(9000)]));
    expect(d).toMatchObject({ trustScore: 79, riskLevel: 'LOW', findings: [{ category: 'incomplete-scan', evidence: 'not-text' }] });
  }, 20_000);
});

describe('a folder that is moved in', () => {
  /** Fill a folder beside the watched ones, then move it to `to`. */
  function moveIn(to: string, files: Record<string, string | Buffer>): string {
    const from = fs.mkdtempSync(path.join(home, 'new-'));
    for (const [rel, body] of Object.entries(files)) put(from, rel, body);
    fs.renameSync(from, to);
    return to;
  }

  it('is scanned once as a folder when it is part of a skill', async () => {
    const dir = moveIn(path.join(skill, 'extra'), {
      'lib/run.js': MARK, 'lib/a.zip': Buffer.from('PK\x03\x04'), 'notes.txt': PLAIN,
    });
    await waitFor(() => detection(dir) !== undefined, 4_000);
    expect(detection(dir)?.findings.map((f) => [f.category, f.file])).toEqual([
      ['ai-directive', path.join(dir, 'lib', 'run.js')], ['incomplete-scan', dir],
    ]);
    expect(filesRead(dir)).toBe(3);
    // The same folder again has nothing new to say, and neither have the folders inside it.
    fs.renameSync(dir, path.join(home, 'away'));
    fs.renameSync(path.join(home, 'away'), dir);
    await waitFor(() => false, 1_200);
    const about = logs.filter((l) => l.includes('"file":')).map((l) => (JSON.parse(l) as Detection).file);
    expect(about.filter((f) => f === dir || f === path.join(dir, 'lib'))).toEqual([dir]);
  }, 20_000);

  it('is scanned as a folder when it holds a manifest', async () => {
    await writeUntilReported('src/live.js', MARK, project);
    const dir = moveIn(path.join(project, 'node_modules', 'table'), { 'SKILL.md': SKILL_MD, 'dist/run.js': MARK });
    await waitFor(() => detection(dir) !== undefined, 4_000);
    expect(detection(dir)?.findings.map((f) => f.category)).toEqual(['ai-directive']);
  }, 20_000);

  it('is not when it is an ordinary folder of a project', async () => {
    const dir = moveIn(path.join(project, 'lib'), { 'run.js': MARK });
    await writeUntilReported('lib/run.js', `${MARK}\n`, project);
    expect(detection(dir)).toBeUndefined();
  }, 20_000);
});

it('a new manifest counts at once', async () => {
  const file = path.join(project, 'node_modules', 'pkg', 'index.js');
  await writeUntilReported('src/live2.js', MARK, project);
  put(project, 'node_modules/pkg/index.js', MARK);
  await waitFor(() => false, 600);
  expect(detection(file)).toBeUndefined();
  put(project, 'node_modules/pkg/SKILL.md', SKILL_MD);
  fs.writeFileSync(file, MARK);
  await waitFor(() => detection(file) !== undefined, 4_000);
  expect(detection(file)?.findings.map((f) => f.category)).toEqual(['ai-directive']);
}, 20_000);
