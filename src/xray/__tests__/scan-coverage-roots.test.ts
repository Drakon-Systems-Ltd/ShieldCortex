import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { scanDirectory, scanSingleFile } from '../dir-scanner.js';
import { enclosingSkillRoot } from '../skill-root.js';
import { shouldIgnore } from '../watch.js';
import {
  CAN_SYMLINK, coverageOf, flagged, incomplete, MARK, PERMISSIONS_BIND, put, reasonsFor, SKILL_MD, tmp,
} from './scan-coverage-fixtures.js';

/** Which files make a folder a skill or plugin, and how far above a target they are looked for. */

let root: string;
beforeEach(() => { root = tmp('roots'); });
afterEach(() => {
  jest.restoreAllMocks();
  fs.rmSync(root, { recursive: true, force: true });
});

const MANIFESTS = [
  'hooks/hooks.json', '.claude-plugin/marketplace.json', '.codex-plugin/plugin.json', 'gemini-extension.json',
];

describe('a plugin manifest', () => {
  it.each([
    ...MANIFESTS, 'Hooks/HOOKS.json', '.Claude-Plugin/Marketplace.json', '.CODEX-PLUGIN/plugin.JSON', 'Gemini-Extension.json',
  ])('%s makes its folder a plugin', async (manifest) => {
    put(root, manifest, '{"name":"x"}\n');
    const file = put(root, 'node_modules/helper/index.js', MARK);
    expect(flagged((await scanDirectory(root, false)).findings, file)).toBe(true);
    expect(shouldIgnore(file)).toBe(false);
  });

  it.each([
    'hooks/index.json', 'hooks/plugin.json', 'hooks.json', 'src/hooks/hooks.json', 'plugin.json', 'marketplace.json',
    '.codex-plugin/marketplace.json', '.claude-plugin/hooks.json', 'constructor/hooks.json',
  ])('%s does not', async (name) => {
    put(root, 'app.ts');
    put(root, name, '{"name":"x"}\n');
    const file = put(root, 'node_modules/helper/index.js', MARK);
    const r = await scanDirectory(root, false);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [] });
    expect(shouldIgnore(file)).toBe(true);
  });

  (PERMISSIONS_BIND ? describe : describe.skip)('that cannot be looked up counts as one', () => {
    const locked: string[] = [];
    const lock = (p: string, mode: number): void => { fs.chmodSync(p, mode); locked.push(p); };
    afterEach(() => { for (const p of locked.splice(0)) fs.chmodSync(p, 0o755); });

    it.each(['hooks', '.claude-plugin', '.codex-plugin'])('folder %s that cannot be read', async (name) => {
      put(root, 'app.ts');
      put(root, `${name}/any.json`, '{}\n');
      lock(path.join(root, name), 0);
      const r = await scanDirectory(root, false);
      expect(incomplete(r.findings)).toHaveLength(1);
      expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW' });
    });

    it.each(MANIFESTS)('%s in a folder that cannot be listed', async (manifest) => {
      put(root, 'app.ts');
      put(root, `plugin/${manifest}`, '{}\n');
      lock(path.join(root, 'plugin'), 0o311);
      const r = await scanDirectory(root, false);
      expect(incomplete(r.findings)).toHaveLength(1);
      expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW' });
    });
  });
});

describe('a single file that is itself a manifest', () => {
  beforeEach(() => { jest.spyOn(os, 'homedir').mockReturnValue(root); });

  it.each(['SKILL.md', 'skill.md', 'HOOK.md', 'openclaw.plugin.json', ...MANIFESTS, 'Hooks/HOOKS.json'])(
    'is read as a file of a skill in the home folder too: %s', async (name) => {
      const file = put(root, name, Buffer.from(`\ufeff${MARK}`, 'utf16le'));
      expect(flagged((await scanSingleFile(file, false)).findings, file)).toBe(true);
      const r = await scanSingleFile(put(root, name, Buffer.from('PK\x03\x04')), false);
      expect(incomplete(r.findings)).toMatchObject([{ file }]);
      expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 1 });
    });

  it('does not change how another file there is read', async () => {
    for (const name of ['notes.md', 'hooks.json', 'hooks/index.json']) {
      const r = await scanSingleFile(put(root, name, Buffer.from('PK\x03\x04')), false);
      expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [] });
    }
  });
});

describe('a folder that does not exist', () => {
  it('is not a clean result', async () => {
    const r = await scanDirectory(path.join(root, 'gone'), false);
    expect(coverageOf(r)).toMatchObject({ complete: false, skipped: [{ path: '.', reason: 'unreadable' }] });
    expect(incomplete(r.findings)[0].description).toContain('No files were scanned.');
    expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 0 });
  });
});

(CAN_SYMLINK ? describe : describe.skip)('a link in an ordinary project', () => {
  let outside: string;
  beforeEach(() => { outside = tmp('linked'); put(root, 'app.ts'); });
  afterEach(() => { fs.rmSync(outside, { recursive: true, force: true }); });
  const link = (rel: string, to: string): void => {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.symlinkSync(to, path.join(root, rel));
  };
  const pathsOf = (r: unknown): string[] => (coverageOf(r)?.skipped ?? []).map((s) => s.path);

  it('to a skill in a folder that is left out has that skill scanned in full', async () => {
    put(root, 'node_modules/other/index.js', MARK);
    put(root, 'node_modules/x/SKILL.md', SKILL_MD);
    const file = put(root, 'node_modules/x/node_modules/helper/index.js', MARK);
    link('.claude/skills/x', '../../node_modules/x');
    const r = await scanDirectory(root, false);
    expect(r.findings.map((f) => f.file)).toEqual([file]);
    expect(r.filesScanned).toBe(3);
    expect(coverageOf(r)?.skipped).toEqual([{ path: 'node_modules', reason: 'skipped-by-name' }]);
  });

  it('is scanned once, however many links lead to it or into it', async () => {
    put(root, 'node_modules/x/SKILL.md', SKILL_MD);
    put(root, 'node_modules/x/inner/SKILL.md', SKILL_MD);
    link('.claude/skills/inner', '../../node_modules/x/inner');
    link('.claude/skills/x', '../../node_modules/x');
    link('.codex/skills/x', '../../node_modules/x');
    expect((await scanDirectory(root, false)).filesScanned).toBe(3);
  });

  it('to a skill the scan reads anyway adds nothing', async () => {
    put(root, 'packages/x/SKILL.md', SKILL_MD);
    put(root, 'packages/x/run.js', MARK);
    link('.claude/skills/x', '../../packages/x');
    const r = await scanDirectory(root, false);
    expect(r.filesScanned).toBe(3);
    expect(r.findings).toHaveLength(1);
    expect(coverageOf(r)?.complete).toBe(true);
  });

  it('that leads to a skill outside makes the result incomplete, and is not followed', async () => {
    put(outside, 'x/SKILL.md', SKILL_MD);
    put(outside, 'x/run.js', MARK);
    link('.claude/skills/x', path.join(outside, 'x'));
    const r = await scanDirectory(root, false);
    expect(reasonsFor(r, '.claude/skills/x')).toEqual(['symlink-outside']);
    expect(r.findings.map((f) => [f.category, f.file])).toEqual([['incomplete-scan', path.join(fs.realpathSync(outside), 'x', 'SKILL.md')]]);
    expect(r.findings[0].description).toBe(
      '1 item of a skill or plugin not scanned: .claude/skills/x (symlink-outside 1). This result does not cover them.',
    );
    expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 1 });
  });

  it('to a folder of skills that is left out has each of them scanned in full', async () => {
    put(root, 'node_modules/pack/skills/notes.js', MARK);
    const files = ['x', 'y'].map((name) => {
      put(root, `node_modules/pack/skills/${name}/SKILL.md`, SKILL_MD);
      return put(root, `node_modules/pack/skills/${name}/dist/run.js`, MARK);
    });
    link('.claude/skills', '../node_modules/pack/skills');
    link('.codex/skills', '../node_modules/pack/skills');
    link('.codex/x', '../node_modules/pack/skills/x');
    const r = await scanDirectory(root, false);
    expect(r.findings.map((f) => f.file).sort()).toEqual(files);
    expect(r.filesScanned).toBe(5);
  });

  it('to a folder of skills outside makes the result incomplete', async () => {
    put(outside, 'skills/x/SKILL.md', SKILL_MD);
    put(outside, 'skills/x/run.js', MARK);
    link('.claude/skills', path.join(outside, 'skills'));
    const r = await scanDirectory(root, false);
    expect(reasonsFor(r, '.claude/skills')).toEqual(['symlink-outside']);
    expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 1 });
  });

  (PERMISSIONS_BIND ? it : it.skip)('to a folder that cannot be listed is recorded as unreadable', async () => {
    put(root, 'node_modules/x/SKILL.md', SKILL_MD);
    link('.claude/skills/x', '../../node_modules/x');
    link('work', path.join(outside, 'closed'));
    fs.mkdirSync(path.join(outside, 'closed'));
    const closed = [path.join(root, 'node_modules', 'x'), path.join(outside, 'closed')];
    closed.forEach((dir) => fs.chmodSync(dir, 0));
    const r = await scanDirectory(root, false);
    closed.forEach((dir) => fs.chmodSync(dir, 0o755));
    expect(coverageOf(r)?.skipped).toEqual([
      { path: '.claude/skills/x', reason: 'unreadable' },
      { path: 'node_modules', reason: 'skipped-by-name' },
      { path: 'work', reason: 'unreadable' },
    ]);
    // Nothing says that it is a skill, so the score of the project stays.
    expect(r).toMatchObject({ trustScore: 100, findings: [] });
  });

  it('that leads anywhere else keeps its treatment', async () => {
    put(root, 'node_modules/y/index.js', MARK);
    put(outside, 'run.js', MARK);
    link('lib/y', '../node_modules/y');
    link('lib/y.js', '../node_modules/y/index.js');
    link('lib/out', outside);
    link('lib/out.js', path.join(outside, 'run.js'));
    const r = await scanDirectory(root, false);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 1 });
    expect(pathsOf(r)).toEqual(['lib/out', 'lib/out.js', 'node_modules']);
  });
});

describe('a target far below the skill it belongs to', () => {
  const DEEP = Array(45).fill('d').join('/');

  it('is scanned as part of that skill', async () => {
    put(root, 'SKILL.md', SKILL_MD);
    const file = put(root, `${DEEP}/dist/index.js`, MARK);
    const r = await scanDirectory(path.join(root, ...DEEP.split('/')), false);
    expect(flagged(r.findings, file)).toBe(true);
    expect(coverageOf(r)?.complete).toBe(true);
    expect(shouldIgnore(file)).toBe(false);
  });

  it('is read as a file of that skill', async () => {
    put(root, 'SKILL.md', SKILL_MD);
    const r = await scanSingleFile(put(root, `${DEEP}/a.zip`, Buffer.from('PK\x03\x04')), false);
    expect(incomplete(r.findings)).toHaveLength(1);
  });

  it('is an ordinary folder when only the home folder has a manifest', async () => {
    jest.spyOn(os, 'homedir').mockReturnValue(root);
    put(root, 'SKILL.md', SKILL_MD);
    put(root, `${DEEP}/app.ts`);
    put(root, `${DEEP}/dist/index.js`, MARK);
    const r = await scanDirectory(path.join(root, ...DEEP.split('/')), false);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [] });
  });

  (CAN_SYMLINK ? it : it.skip)('looks each folder above it up once', () => {
    const real = path.join(fs.realpathSync(root), 'real');
    put(real, 'inner/app.ts');
    const alias = path.join(root, 'alias');
    fs.symlinkSync(real, alias);
    const seen: string[] = [];
    expect(enclosingSkillRoot(path.join(alias, 'inner', 'app.ts'), (dir) => { seen.push(dir); return null; })).toBeNull();
    expect(seen).toContain(alias);
    expect(seen).toContain(real);
    expect(new Set(seen).size).toBe(seen.length);
  });
});
