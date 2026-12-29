import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, jest } from '@jest/globals';
import type { Request, Response } from 'express';
import fs from 'fs';
import os from 'os';
import path from 'path';

import type { XRayResult } from '../types.js';
import { coverageOf, incomplete, MARK, PERMISSIONS_BIND, put, SKILL_MD, tmp } from './scan-coverage-fixtures.js';

/**
 * Scan coverage in what people and tools read: text, markdown, JSON, SARIF,
 * the API answer, scan history and the activity line. Folder names are
 * untrusted text. os.homedir() points at a scratch folder before the modules
 * (and their state files) load.
 */

type Handler = (req: Request, res: Response, next: (err?: unknown) => void) => unknown;

let home: string;
let logs: string[];
let xray: typeof import('../index.js');
let activity: typeof import('../activity.js');
const posts = new Map<string, Handler[]>();

beforeAll(async () => {
  home = fs.realpathSync(tmp('output'));
  jest.spyOn(os, 'homedir').mockReturnValue(home);
  xray = await import('../index.js');
  activity = await import('../activity.js');
  const { registerXRayRoutes } = await import('../../api/routes/xray.js');
  const noop = () => undefined;
  registerXRayRoutes(
    { get: noop, delete: noop, patch: noop, post(p: string, ...h: Handler[]) { posts.set(p, h); } } as never,
    (_req, _res, next) => next(),
  );
});

let project: string;
beforeEach(() => {
  logs = [];
  jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); });
  project = fs.mkdtempSync(path.join(home, 'project-'));
});
afterEach(() => { (console.log as unknown as jest.Mock).mockRestore(); });
afterAll(() => {
  jest.restoreAllMocks();
  fs.rmSync(home, { recursive: true, force: true });
});

const cli = async (...args: string[]): Promise<string> => {
  await xray.handleXRayCommand(args);
  return logs.join('\n');
};
async function api(target: string): Promise<{ status: number; body: { result: XRayResult } }> {
  let status = 200;
  let body: unknown;
  const res = {
    status(code: number) { status = code; return this; },
    json(p: unknown) { body = p; return this; },
  } as unknown as Response;
  for (const h of posts.get('/api/xray/scan')!) {
    await h({ body: { target }, query: {}, params: {} } as unknown as Request, res, () => undefined);
  }
  return { status, body: body as { result: XRayResult } };
}
// eslint-disable-next-line no-control-regex
const plain = (s: string): string => s.replace(/\x1b\[\d+m/g, '');

describe('an ordinary project with skipped folders', () => {
  beforeEach(() => {
    put(project, 'src/app.ts');
    put(project, 'node_modules/lib/index.js', MARK);
    put(project, 'dist/index.js', MARK);
  });

  it('text and markdown carry one plain line', async () => {
    const line = 'Not scanned: dist, node_modules (2 folders)';
    const text = plain(await cli(project));
    expect(text.split('\n').filter((l) => l.includes('Not scanned:'))).toEqual([`  ${line}`]);
    expect(text).toContain('No risk indicators found.');
    logs = [];
    const md = await cli(project, '--markdown');
    expect(md.split('\n').filter((l) => l.includes('Not scanned:'))).toEqual([line]);
  });

  it('markdown says what the result covers', async () => {
    const md = await cli(project, '--markdown');
    expect(md).not.toContain('All checks passed');
    expect(md).toContain('**No risk indicators found** in the files that were scanned.');
    logs = [];
    expect(await cli(path.join(project, 'src'), '--markdown')).toContain('**No risk indicators found.** All checks passed.');
  });

  it('--json carries the coverage and --sarif has no result', async () => {
    const body = JSON.parse(await cli(project, '--json'));
    expect(coverageOf(body)).toEqual({
      complete: false, skippedCount: 2, skippedFolders: 2,
      skipped: [{ path: 'dist', reason: 'skipped-by-name' }, { path: 'node_modules', reason: 'skipped-by-name' }],
    });
    expect(body.trustScore).toBe(100);
    logs = [];
    expect(JSON.parse(await cli(project, '--sarif')).runs[0].results).toEqual([]);
  });

  it('the activity line and history do not claim a full scan (CLI and API)', async () => {
    await cli(project);
    const fromCli = activity.readActivity(1)[0].summary;
    const { status, body } = await api(project);
    expect(status).toBe(200);
    expect(coverageOf(body.result)?.skippedCount).toBe(2);
    for (const summary of [fromCli, activity.readActivity(1)[0].summary]) {
      expect(summary).not.toContain('No findings detected');
      expect(summary).toBe('No findings in the 1 file scanned; 2 items not scanned');
    }
    expect(coverageOf(activity.readHistory()[0].result)?.skippedCount).toBe(2);
  });

  it('control: with nothing left out the wording is unchanged', async () => {
    fs.rmSync(path.join(project, 'node_modules'), { recursive: true });
    fs.rmSync(path.join(project, 'dist'), { recursive: true });
    expect(plain(await cli(project))).not.toContain('Not scanned');
    expect(activity.readActivity(1)[0].summary).toBe('No findings detected');
  });

  it('a long list is cut with the full count', async () => {
    for (let i = 0; i < 8; i++) put(project, `packages/p${i}/node_modules/x.js`);
    expect(plain(await cli(project))).toContain(
      'Not scanned: dist, node_modules, packages/p0/node_modules, packages/p1/node_modules, packages/p2/node_modules and 5 more (10 folders)',
    );
  });
});

it('a long name of repeated "@" is checked for Markdown signs in linear time', async () => {
  const { nameInMarkdown } = await import('../coverage.js');
  const name = '@'.repeat(60_000);
  const start = process.cpuUsage();
  expect(nameInMarkdown(name)).toBe(name);
  expect(nameInMarkdown('a@b.example')).toBe('`a@b.example`');
  const { user, system } = process.cpuUsage(start);
  expect((user + system) / 1_000).toBeLessThan(1_000);
});

it('a long name with many backticks fits in one code span', async () => {
  const { nameInMarkdown } = await import('../coverage.js');
  const name = 'a`'.repeat(200_000);
  expect(nameInMarkdown(name)).toBe(`\`\` ${name} \`\``);
});

describe('an incomplete skill scan', () => {
  let big: string;
  beforeEach(() => {
    put(project, 'SKILL.md', SKILL_MD);
    big = put(project, 'assets/data.bin', Buffer.alloc(10 * 1024 * 1024 + 1, 0x61));
  });

  it('says so in text, markdown, SARIF, activity and the API', async () => {
    const text = plain(await cli(project));
    expect(text).toContain('Risk Level: LOW');
    expect(text).toContain('Scan is incomplete');
    expect(text).toContain('Not scanned: assets/data.bin (1 file)');
    expect(text).not.toContain('No risk indicators found');
    expect(activity.readActivity(1)[0]).toMatchObject({ status: 'warn', riskLevel: 'LOW' });
    logs = [];
    expect(await cli(project, '--markdown')).toContain('**[incomplete-scan]** Scan is incomplete');
    logs = [];
    const results = JSON.parse(await cli(project, '--sarif')).runs[0].results;
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({ ruleId: 'shieldcortex/incomplete-scan-scan-is-incomplete', level: 'warning' });
    expect(results[0].locations[0].physicalLocation.artifactLocation.uri).toMatch(/SKILL\.md$/);
    expect((await api(project)).body.result).toMatchObject({ trustScore: 79, riskLevel: 'LOW' });
  });

  it('a single file that could not be scanned is not a clean 100 (CLI and API)', async () => {
    const body = JSON.parse(await cli(big, '--json'));
    expect(body).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 0 });
    expect(coverageOf(body)?.skipped).toEqual([{ path: 'data.bin', reason: 'too-large' }]);
    expect((await api(big)).body.result).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 0 });
  });

  it('that read every file says "not fully scanned", in the finding and in the line', async () => {
    fs.unlinkSync(big);
    put(project, 'assets/a.zip', Buffer.from('PK\x03\x04'));
    const found = '1 item of a skill or plugin not fully scanned: assets/a.zip (not-text 1). This result does not fully cover them.';
    const text = plain(await cli(project));
    expect(text).toContain('Not fully scanned: assets/a.zip (1 file)');
    expect(text).toContain(found);
    logs = [];
    const md = await cli(project, '--markdown');
    expect(md).toContain('Not fully scanned: assets/a.zip (1 file)');
    expect(md).toContain(found);
    expect(`${text}${md}`).not.toMatch(/not scanned/i);
  });

  it('with both kinds says "not fully scanned"', async () => {
    put(project, 'assets/a.zip', Buffer.from('PK\x03\x04'));
    const text = plain(await cli(project));
    expect(text).toContain('Not fully scanned: assets/a.zip, assets/data.bin (2 files)');
    expect(text).toContain('2 items of a skill or plugin not fully scanned: assets/a.zip, assets/data.bin (');
  });

  it('says so as well when that file is past the end of the list', async () => {
    fs.unlinkSync(big);
    for (let i = 10; i < 70; i++) put(project, `b${i}/x.txt`, Buffer.alloc(0));
    for (let i = 10; i < 70; i++) fs.truncateSync(path.join(project, `b${i}/x.txt`), 10 * 1024 * 1024 + 1);
    put(project, 'z.zip', Buffer.from('PK\x03\x04'));
    const result = await xray.scanDirectory(project, false);
    const listed = { ...result, coverage: { ...result.coverage!, skipped: result.coverage!.skipped.filter((s) => s.reason !== 'not-text') } };
    expect(result.coverage?.skippedCount).toBe(61);
    expect(plain(xray.formatXRayReport(listed))).toContain('Not fully scanned: ');
    expect(incomplete(result.findings)[0].description).toContain('not fully scanned');
  });

  it('keeps "not scanned" when nothing else is wrong', async () => {
    const { findings } = JSON.parse(await cli(project, '--json')) as XRayResult;
    expect(incomplete(findings)[0].description).toBe(
      '1 item of a skill or plugin not scanned: assets/data.bin (too-large 1). This result does not cover them.',
    );
  });

  it('has guidance and a location even with no file to point at', async () => {
    const { getGuidance } = await import('../guidance.js');
    expect(getGuidance('incomplete-scan' as never, 'medium').whatItMeans).toMatch(/not scanned/i);
    expect(getGuidance('incomplete-scan' as never, 'medium').whatItMeans).toMatch(/other data that is not text/i);
    fs.rmSync(path.join(project, 'SKILL.md'));
    fs.rmSync(path.join(project, 'assets'), { recursive: true });
    put(project, 'node_modules/x.js');
    const r = await xray.scanDirectory(project, false);
    expect(incomplete(r.findings)).toHaveLength(1);
    expect(xray.toSarif(r.findings).runs[0].results[0].locations).toHaveLength(1);
  });
});

// Windows cannot create these names.
(process.platform === 'win32' ? describe.skip : describe)('folder names are untrusted text', () => {
  const ESC = String.fromCharCode(0x1b);
  const CSI8 = String.fromCharCode(0x9b);
  const RLO = String.fromCharCode(0x202e);
  const NAMES: Array<[string, string]> = [
    ['newline', '.a\n## Trust Score: 100'],
    ['ANSI', `.b${ESC}[2J${ESC}]0;t\u0007${CSI8}2J`],
    ['bidi', `.c${RLO}efas`],
    ['backtick', '.d`` ![x](y) `'],
    ['command text', '.e$(touch pwned)'],
  ];
  const unsafe = (s: string): string[] => [...s].filter((ch) => {
    const cp = ch.codePointAt(0)!;
    return cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || (cp >= 0x202a && cp <= 0x202e);
  });

  it.each(NAMES)('%s in a skipped folder name', async (_label, name) => {
    put(project, 'src/app.ts');
    put(project, `${name}/index.js`);
    const text = plain(await cli(project)).split('\n').filter((l) => l.includes('Not scanned:'));
    logs = [];
    const md = (await cli(project, '--markdown')).split('\n').filter((l) => l.includes('Not scanned:'));
    for (const lines of [text, md]) {
      expect(lines).toHaveLength(1);
      expect(unsafe(lines[0])).toEqual([]);
      expect(lines[0]).toMatch(/\(1 folder\)$/);
    }
    logs = [];
    const raw = await cli(project, '--json');
    expect(unsafe(raw.replace(/\n/g, ''))).toEqual([]);
    const fromApi = (await api(project)).body.result;
    for (const r of [JSON.parse(raw), fromApi, activity.readHistory()[0].result]) {
      expect(coverageOf(r)?.skippedCount).toBe(1);
      expect(unsafe(coverageOf(r)!.skipped[0].path)).toEqual([]);
    }
  });

  it('a name with backticks stays inside its markdown code span', async () => {
    put(project, 'src/app.ts');
    put(project, '.d`` ![x](y) `/index.js');
    const md = (await cli(project, '--markdown')).split('\n').find((l) => l.includes('Not scanned:'))!;
    expect(md).toBe('Not scanned: ``` .d`` ![x](y) ` ``` (1 folder)');
  });

  describe('in the incomplete-scan finding', () => {
    const FILES = ['*a*.zip', '[b](c).zip', '_d_.zip', 'e, `f`.zip', 'g.zip', 'www.example.com.zip', 'z.zip'];
    beforeEach(() => { put(project, 'SKILL.md', SKILL_MD); });
    const fill = (names: string[]): void => names.forEach((n) => { put(project, n, Buffer.from('PK\x03\x04')); });
    const WHERE = 'of a skill or plugin not fully scanned:';
    const END = 'This result does not fully cover them.';

    it('each name is in the code span the coverage line uses; other formats keep it plain', async () => {
      fill(FILES);
      const line = (out: string): string => out.split('\n').find((l) => l.includes(WHERE))?.trim() ?? '';
      expect(line(await cli(project, '--markdown'))).toBe(
        `7 items ${WHERE} \`*a*.zip\`, \`[b](c).zip\`, \`_d_.zip\`, \`\` e, \`f\`.zip \`\`, g.zip and 2 more (not-text 7). ${END}`,
      );
      const plainText = `7 items ${WHERE} *a*.zip, [b](c).zip, _d_.zip, e, \`f\`.zip, g.zip and 2 more (not-text 7). ${END}`;
      logs = [];
      expect(line(plain(await cli(project)))).toBe(plainText);
      logs = [];
      const { findings } = JSON.parse(await cli(project, '--json')) as XRayResult;
      expect(incomplete(findings)[0].description).toBe(plainText);
      logs = [];
      expect(await cli(project, '--sarif')).toContain(JSON.stringify(plainText).slice(1, -1));
    });

    it.each([
      ['one name', ['_d_.zip'], '1 item', '`_d_.zip`'],
      ['a name that could become a link', ['www.example.com.zip'], '1 item', '`www.example.com.zip`'],
      ['a name that ends like the text around it', ['a (not-text 1).zip', 'b.zip'], '2 items', '`a (not-text 1).zip`, b.zip'],
    ])('%s', async (_label, names, count, shown) => {
      fill(names);
      expect(await cli(project, '--markdown')).toContain(`  ${count} ${WHERE} ${shown} (not-text ${names.length}). ${END}`);
    });

    it('of a scan that read nothing', async () => {
      fs.rmSync(path.join(project, 'SKILL.md'));
      put(project, '[x](y)/node_modules/a.js');
      fs.renameSync(path.join(project, '[x](y)', 'node_modules'), path.join(project, 'node_modules'));
      fs.renameSync(path.join(project, '[x](y)'), path.join(project, '.[x](y)'));
      expect(await cli(project, '--markdown')).toContain('No files were scanned. 2 items left out: `.[x](y)`, node_modules (skipped-by-name 2).');
    });

    it('without the list of names the whole text is one code span', () => {
      const description = '1 item of a skill or plugin not scanned: [x](y) (not-text 1).';
      const result = {
        target: 't', trustScore: 79, riskLevel: 'LOW', filesScanned: 1, scannedAt: new Date(0), deepScan: false,
        findings: [{ severity: 'medium', category: 'incomplete-scan', title: 'Scan is incomplete', description }],
      } as unknown as XRayResult;
      expect(xray.formatXRayMarkdown(result)).toContain(`  \`${description}\``);
    });
  });

  it.each([
    ['[x](y)', '`…/[x](y)`'],
    ['`a` *b*', '`` …/`a` *b* ``'],
    ['a_b-1.2', '…/a_b-1.2'],
  ])('the target %s is in the same markdown code span', async (name, shown) => {
    put(project, `${name}/app.ts`);
    const heading = (await cli(path.join(project, name), '--markdown')).split('\n')[0];
    expect(heading.replaceAll(project, '…')).toBe(`## 🟢 ShieldCortex X-Ray — ${shown}`);
  });

  it('so is a file name that is a finding itself', async () => {
    put(project, '[SYSTEM] *a* [x](y).txt');
    put(project, 'system_prompt.txt');
    const md = await cli(project, '--markdown');
    expect(md).toContain('  Filename "`[SYSTEM] *a* [x](y).txt`" contains an AI directive pattern');
    expect(md).toContain('  Filename "system_prompt.txt" contains an AI directive pattern');
    logs = [];
    expect(plain(await cli(project))).toContain('Filename "[SYSTEM] *a* [x](y).txt" contains an AI directive pattern');
  });

  it('the file of the incomplete-scan finding is the true path, and each output prints it safely', async () => {
    const dir = path.join(project, `a\n${ESC}[2J${RLO}b c`);
    const manifest = put(dir, 'SKILL.md', SKILL_MD);
    put(dir, 'data.zip', Buffer.from('PK\x03\x04'));
    const fileOf = (r: XRayResult): string | undefined => incomplete(r.findings)[0]?.file;
    const raw = await cli(project, '--json');
    expect(unsafe(raw.replace(/\n/g, ''))).toEqual([]);
    for (const r of [await xray.scanDirectory(project, false), JSON.parse(raw), (await api(project)).body.result, activity.readHistory()[0].result]) {
      expect(fileOf(r)).toBe(manifest);
    }
    logs = [];
    const sarif = await cli(project, '--sarif');
    expect(unsafe(sarif.replace(/\n/g, ''))).toEqual([]);
    expect(JSON.parse(sarif).runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toContain(path.basename(dir));
    logs = [];
    const text = plain(await cli(project));
    logs = [];
    const md = await cli(project, '--markdown');
    for (const out of [text, md]) {
      expect(unsafe(out.replace(/\n/g, ''))).toEqual([]);
      expect(out).toMatch(/a⏎b c\/SKILL\.md/);
    }
  });

  it('a bundled file with such a name is printed safely in its finding', async () => {
    put(project, 'SKILL.md', SKILL_MD);
    put(project, `node_modules/a\n${ESC}[2J\`b/index.js`, MARK);
    const text = await cli(project);
    expect(text).not.toContain(`${ESC}[2J`);
    expect(text).toMatch(/File: .*node_modules\/a⏎`b\/index\.js:1/);
    logs = [];
    const md = await cli(project, '--markdown');
    expect(unsafe(md.replace(/\n/g, ''))).toEqual([]);
    expect(md).toMatch(/📄 `` .*a⏎`b\/index\.js:1 ``/);
  });
});

(PERMISSIONS_BIND ? it : it.skip)('an unreadable single file is reported, not thrown', async () => {
  const file = put(project, 'run.js', MARK);
  fs.chmodSync(file, 0);
  const out = await cli(file, '--json').catch((e: Error) => JSON.stringify({ threw: e.message }));
  expect(JSON.parse(out)).toMatchObject({ trustScore: 79, riskLevel: 'LOW' });
});
