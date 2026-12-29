import { afterAll, beforeAll, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { gzipSync } from 'node:zlib';

import { extractTarBuffer } from '../tarball.js';
import { coverageOf, incomplete, MARK, PLAIN, SKILL_MD, tmp } from './scan-coverage-fixtures.js';

/** Package tarballs follow the folder rule. No network: https.get is replaced. */

/** `size` replaces the bytes of the header's size field, `sum` those of its checksum. `tail` is byte 475. */
type Entry = {
  name: string; body?: string | Buffer; type?: string; size?: string; sum?: string; prefix?: string; mark?: string;
  link?: string; time?: string; tail?: string;
};

function tar(entries: Entry[]): Buffer {
  const blocks: Buffer[] = [];
  for (const { name, body = '', type = '0', size, sum, prefix = '', mark = '', link = '', time = '', tail } of entries) {
    const header = Buffer.alloc(512);
    header.write(name, 0, 100);
    header.write(size ?? Buffer.byteLength(body).toString(8).padStart(11, '0'), 124, 12, 'latin1');
    header.write(time, 136, 12, 'latin1');
    header.write(type, 156);
    header.write(link, 157, 100);
    header.write(mark, 257, 'latin1');
    header.write(prefix, 345, 155);
    if (tail) header.write(tail, 475);
    if (name || body) {
      const bytes = header.reduce((total, b) => total + b, 8 * 0x20);
      header.write(sum ?? `${bytes.toString(8).padStart(6, '0')}\0 `, 148);
    }
    const data = Buffer.alloc(Math.ceil(Buffer.byteLength(body) / 512) * 512);
    Buffer.from(body).copy(data);
    blocks.push(header, data);
  }
  return Buffer.concat([...blocks, Buffer.alloc(1024)]);
}

let tarball: Buffer | null;
let metadataStatus = 200;

const reply = (status: number, body: Buffer): EventEmitter =>
  Object.assign(Readable.from([body]), { statusCode: status, headers: {} });

const get = (url: string, a: unknown, b?: unknown): EventEmitter => {
  const cb = (typeof a === 'function' ? a : b) as (res: EventEmitter) => void;
  const meta = {
    'dist-tags': { latest: '1.0.0' },
    versions: { '1.0.0': { dist: { tarball: 'https://registry.invalid/p.tgz' } } },
  };
  setImmediate(() => cb(url.endsWith('.tgz')
    ? reply(tarball ? 200 : 500, tarball ?? Buffer.alloc(0))
    : reply(metadataStatus, Buffer.from(JSON.stringify(meta)))));
  return Object.assign(new EventEmitter(), { setTimeout: () => undefined, destroy: () => undefined });
};

let inspect: typeof import('../npm-inspector.js').inspectNpmPackage;
beforeAll(async () => {
  jest.unstable_mockModule('https', () => ({ default: { get }, get }));
  ({ inspectNpmPackage: inspect } = await import('../npm-inspector.js'));
});
beforeEach(() => { metadataStatus = 200; });
afterAll(() => { jest.restoreAllMocks(); });

const scanTar = async (data: Buffer) => {
  tarball = gzipSync(data);
  return inspect('zz-example-package', true);
};
const scan = (entries: Entry[]) => scanTar(tar(entries));

describe('a package that holds a skill or plugin', () => {
  it.each(['SKILL.md', 'openclaw.plugin.json'])('with %s has its bundled node_modules scanned', async (manifest) => {
    const r = await scan([
      { name: `package/${manifest}`, body: SKILL_MD },
      { name: 'package/node_modules/helper/index.js', body: MARK },
    ]);
    expect(r.findings.map((f) => f.category)).toContain('ai-directive');
    expect(r.filesScanned).toBe(2);
    expect(coverageOf(r)?.complete).toBe(true);
  });

  it.each([['a link', '2'], ['a hard link', '1'], ['a device', '3']])('says that %s was not scanned', async (_l, type) => {
    const r = await scan([
      { name: 'package/SKILL.md', body: SKILL_MD },
      { name: 'package/lib/x.js', type },
    ]);
    expect(incomplete(r.findings)).toHaveLength(1);
    expect(coverageOf(r)?.skipped.map((s) => s.path)).toEqual(['package/lib/x.js']);
    expect(incomplete(r.findings)[0].file).toBe('package/SKILL.md');
    expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW' });
  });

  it.each([['SKILL.md', '2'], ['hooks/hooks.json', '3']])('is a skill or plugin when its %s itself was not read', async (manifest, type) => {
    const r = await scan([
      { name: `package/${manifest}`, type },
      { name: 'package/index.js', body: PLAIN },
    ]);
    expect(incomplete(r.findings)[0]?.file).toBe(`package/${manifest}`);
    expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 1 });
  });

  it('names its manifest by the true path in the package', async () => {
    const r = await scan([{ name: 'package/a\x1b[2J/SKILL.md', body: SKILL_MD }, { name: 'package/a\x1b[2J/x.js', type: '2' }]);
    expect(incomplete(r.findings)[0].file).toBe('package/a\x1b[2J/SKILL.md');
  });

  it('says that an entry pointing out of the package was not scanned', async () => {
    const r = await scan([
      { name: 'package/SKILL.md', body: SKILL_MD },
      { name: '../../out.js', body: MARK },
    ]);
    expect(incomplete(r.findings)).toHaveLength(1);
    expect(coverageOf(r)?.skipped[0].reason).toBe('excluded-path');
  });

  it('scans a file stored with the contiguous-file type', async () => {
    const r = await scan([
      { name: 'package/SKILL.md', body: SKILL_MD },
      { name: 'package/index.js', body: MARK, type: '7' },
    ]);
    expect(r.findings.map((f) => f.category)).toContain('ai-directive');
  });

  it('scans both of two entries that share one name', async () => {
    const r = await scan([
      { name: 'package/SKILL.md', body: SKILL_MD },
      { name: 'package/index.js', body: MARK },
      { name: 'package/index.js', body: PLAIN },
    ]);
    expect(r.findings.map((f) => f.category)).toContain('ai-directive');
    expect(r.filesScanned).toBe(3);
  });
});

const SCRIPT = `#${'\x01'.repeat(1200)}\n${MARK}`;
const ARCHIVE = Buffer.concat([Buffer.from('PK\x03\x04'), Buffer.alloc(9000)]);

describe('the files of a package', () => {
  it('are all read as text when it holds a skill', async () => {
    const r = await scan([
      { name: 'package/SKILL.md', body: SKILL_MD },
      { name: 'package/scripts/run.sh', body: SCRIPT },
      { name: 'package/assets/a.zip', body: ARCHIVE },
    ]);
    expect(r.findings.map((f) => f.category)).toEqual(['ai-directive', 'incomplete-scan']);
    expect(coverageOf(r)?.skipped).toEqual([{ path: 'package/assets/a.zip', reason: 'not-text' }]);
    expect(r.filesScanned).toBe(3);
  });

  it('are judged as before in an ordinary package', async () => {
    const r = await scan([
      { name: 'package/scripts/run.sh', body: SCRIPT },
      { name: 'package/assets/a.zip', body: ARCHIVE },
    ]);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 2 });
    expect(coverageOf(r)?.complete).toBe(true);
  });
});

/** One pax record: its own length in bytes, a space, `key=value` and a line end. */
function record(key: string, value: string): string {
  const rest = ` ${key}=${value}\n`;
  const digits = (n: number): number => String(n).length;
  let length = Buffer.byteLength(rest);
  length += digits(length + digits(length));
  return `${length}${rest}`;
}
const pax = (body: string | Buffer, type = 'x'): Entry => ({ name: 'PaxHeader/x', body, type });
const gnu = (name: string): Entry => ({ name: '././@LongLink', body: `${name}\0`, type: 'L' });
const SKILL: Entry = { name: 'package/SKILL.md', body: SKILL_MD };
const LONG = `package/scripts/${'long-folder-name/'.repeat(12)}\u00e9/index.js`;
const filesOf = (r: Awaited<ReturnType<typeof scan>>) => r.findings.map((f) => [f.category, f.file]);

describe('a tar record that names the next entry', () => {
  it.each([
    ['pax', pax(record('mtime', '1.5') + record('path', LONG))],
    ['GNU', gnu(LONG)],
  ])('%s: the entry is scanned under that name, and only that entry', async (_label, meta) => {
    const r = await scan([SKILL, meta, { name: 'package/cut-off', body: MARK }, { name: 'package/b.js', body: MARK }]);
    expect(filesOf(r)).toEqual(expect.arrayContaining([['ai-directive', LONG], ['ai-directive', 'package/b.js']]));
    expect(r.findings).toHaveLength(2);
    expect(coverageOf(r)?.complete).toBe(true);
  });

  it.each([['pax', pax(record('path', 'package/SKILL.md'))], ['GNU', gnu('package/SKILL.md')]])(
    '%s: a manifest named that way makes the package a skill', async (_label, meta) => {
      const r = await scan([meta, { name: 'package/a', body: SKILL_MD }, { name: 'package/node_modules/x/index.js', body: MARK }]);
      expect(filesOf(r)).toEqual([['ai-directive', 'package/node_modules/x/index.js']]);
    });

  it.each([['pax', pax(record('path', '../../out.js'))], ['GNU', gnu('../../out.js')]])(
    '%s: an entry that ends up outside the package is not written', async (_label, meta) => {
      const r = await scan([SKILL, meta, { name: 'package/in.js', body: PLAIN }]);
      expect(coverageOf(r)?.skipped).toEqual([{ path: '../../out.js', reason: 'excluded-path' }]);
      expect(r.filesScanned).toBe(1);
    });

  it('only the resulting name decides whether an entry is inside the package', async () => {
    const r = await scan([SKILL, pax(record('path', 'package/in.js')), { name: '../../out.js', body: MARK }]);
    expect(filesOf(r)).toEqual([['ai-directive', 'package/in.js']]);
  });

  it.each([['with the ustar mark', 'ustar\x0000', 'zz/package'], ['without it', '', 'package'], ['with the GNU mark', 'ustar  \0', 'package']])(
    'the prefix field counts only as npm counts it: %s', async (_label, mark, folder) => {
      const r = await scan([
        { name: 'package/SKILL.md', body: SKILL_MD, prefix: 'zz', mark },
        { name: `${folder}/node_modules/x/index.js`, body: MARK },
      ]);
      expect(filesOf(r)).toEqual([['ai-directive', `${folder}/node_modules/x/index.js`]]);
    });

  it('applies to an ordinary package too, which keeps its score', async () => {
    const r = await scan([gnu(LONG), { name: 'package/cut-off', body: PLAIN }, { name: 'package/b.js', body: PLAIN }]);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 2 });
    expect(coverageOf(r)?.complete).toBe(true);
  });
});

const USTAR = 'ustar\x0000';
const LONG_PREFIX = `${'long/'.repeat(29)}long`; // 149 characters
const TOO_BIG = `\x80${'\xff'.repeat(11)}`;
const inner = (): Buffer => tar([SKILL]).subarray(0, -1024);

/**
 * Header shapes and the files npm writes for them, taken from npm's own reader
 * (node-tar 7.5.22, with the options `npm install` uses). npm drops the first
 * folder of every name.
 */
const SHAPES: Array<[string, Entry[], string[]]> = [
  ['a plain name', [SKILL], ['SKILL.md']],
  ['a prefix with the mark', [{ name: 'SKILL.md', body: SKILL_MD, prefix: 'package', mark: USTAR }], ['SKILL.md']],
  ['a prefix without the mark', [{ ...SKILL, prefix: 'zz' }], ['SKILL.md']],
  ['a prefix with the GNU mark', [{ ...SKILL, prefix: 'zz', mark: 'ustar  \0' }], ['SKILL.md']],
  ['a prefix of 149 bytes', [{ name: 'SKILL.md', body: SKILL_MD, prefix: LONG_PREFIX, mark: USTAR }], [`${LONG_PREFIX.slice(5)}/SKILL.md`]],
  ['a prefix cut at 130 bytes', [{ name: 'SKILL.md', body: SKILL_MD, prefix: LONG_PREFIX, mark: USTAR, tail: '\0' }], [`${LONG_PREFIX.slice(5, 130)}SKILL.md`]],
  ['an empty prefix with byte 475 set', [{ ...SKILL, mark: USTAR, tail: ' ' }], ['package/SKILL.md']],
  ['a prefix that holds the whole name', [{ name: '', body: SKILL_MD, prefix: 'package/SKILL.md', mark: USTAR }], ['SKILL.md']],
  ['a prefix and a pax name', [pax(record('path', 'package/SKILL.md')), { name: 'b', body: SKILL_MD, prefix: 'a', mark: USTAR }], ['SKILL.md']],
  ['a leading ./', [{ name: './SKILL.md', body: SKILL_MD }], ['SKILL.md']],
  ['a leading ./ before the folder', [{ name: './package/SKILL.md', body: SKILL_MD }], ['package/SKILL.md']],
  ['a leading /', [{ name: '/package/SKILL.md', body: SKILL_MD }], ['package/SKILL.md']],
  ['a leading / before one part', [{ name: '/SKILL.md', body: SKILL_MD }], ['SKILL.md']],
  ['a double slash', [{ name: 'package//SKILL.md', body: SKILL_MD }], ['SKILL.md']],
  ['a drive letter', [{ name: 'package/c:/SKILL.md', body: SKILL_MD }], ['SKILL.md']],
  ['.. as the first part', [{ name: '../SKILL.md', body: SKILL_MD }], ['SKILL.md']],
  ['two top folders', [{ name: 'a/SKILL.md', body: SKILL_MD }, { name: 'b/x.js', body: SKILL_MD }], ['SKILL.md', 'x.js']],
  ['a hidden top folder', [{ name: '.x/SKILL.md', body: SKILL_MD }], ['SKILL.md']],
  ['a top folder with a very long name', [gnu(`${'n'.repeat(300)}/SKILL.md`), { name: 'package/a', body: SKILL_MD }], ['SKILL.md']],
  ['one part named like the top folder', [{ name: 'package', body: PLAIN }, SKILL], ['SKILL.md']],
  ['a pax name', [pax(record('path', 'package/SKILL.md')), { name: 'package/a', body: SKILL_MD }], ['SKILL.md']],
  ['a pax name after a line that is no record', [pax(`zz\n${record('path', 'package/SKILL.md')}`), { name: 'package/a', body: SKILL_MD }], ['SKILL.md']],
  ['a pax name inside another value', [pax(record('comment', `x\n${record('path', 'package/SKILL.md').trimEnd()}`)), { name: 'package/a', body: SKILL_MD }], ['SKILL.md']],
  ['a pax name with a zero byte', [pax(record('path', 'package/SKILL.md\0x')), { name: 'package/a', body: SKILL_MD }], ['SKILL.md']],
  ['a pax size for the whole archive', [pax(record('size', String(SKILL_MD.length)), 'g'), { ...SKILL, size: '0' }], ['SKILL.md']],
  ['a GNU name', [gnu('package/SKILL.md'), { name: 'package/a', body: SKILL_MD }], ['SKILL.md']],
  ['a GNU name of the old type', [{ ...gnu('package/SKILL.md'), type: 'N' }, { name: 'package/a', body: SKILL_MD }], ['SKILL.md']],
  ['a GNU name and then a pax name', [gnu('package/a'), pax(record('path', 'package/SKILL.md')), { name: 'package/b', body: SKILL_MD }], ['SKILL.md']],
  ['a zero byte and a line end in the name', [{ name: `a\0${'b'.repeat(88)}\n/SKILL.md`, body: SKILL_MD }], ['SKILL.md']],
  ['a file type of zero', [{ ...SKILL, type: '\0' }], ['SKILL.md']],
  ['a link name on an ordinary file', [{ name: 'package/a.txt', link: 'x', body: inner() }], ['SKILL.md']],
  ['a link without a link name', [{ name: 'package/a.txt', type: '2', body: inner() }], ['SKILL.md']],
  ['an empty name', [{ name: '', body: inner() }], ['SKILL.md']],
  ['a size out of range', [{ name: 'package/a.txt', size: TOO_BIG }, SKILL], ['SKILL.md']],
  ['a time out of range', [{ name: 'package/a.txt', time: TOO_BIG, body: inner() }], ['SKILL.md']],
  ['a time out of range that a pax record replaces', [pax(record('mtime', '1.5')), { ...SKILL, time: TOO_BIG }], ['SKILL.md']],
  ['a folder in the place of a file', [{ name: 'package/a', body: PLAIN }, { name: 'package/a/', type: '5' }, { name: 'package/a/SKILL.md', body: SKILL_MD }], ['a/SKILL.md']],
];

/** What the reader wrote: contents by path, a second copy listed under the path of the first. */
function extracted(entries: Entry[]) {
  const out = tmp('tar');
  const files: Record<string, string[]> = {};
  const walk = (dir: string): void => fs.readdirSync(dir, { withFileTypes: true }).forEach((e) => {
    const file = path.join(dir, e.name);
    if (e.isDirectory()) return walk(file);
    const rel = path.relative(out, file).split(path.sep).filter((part) => !part.startsWith('duplicate-')).join('/');
    (files[rel] ??= []).push(fs.readFileSync(file, 'utf8'));
  });
  try {
    const left = extractTarBuffer(tar(entries), out);
    walk(out);
    Object.values(files).forEach((bodies) => bodies.sort());
    return { files, left };
  } finally {
    fs.rmSync(out, { recursive: true, force: true });
  }
}

describe('the place of an entry in the package', () => {
  it.each(SHAPES)('is the one npm gives it: %s', (_label, entries, npm) => {
    const { files } = extracted(entries);
    const below = Object.entries(files).filter(([f]) => f.includes('/'));
    // One top folder for everything npm installs.
    expect(new Set(below.map(([f]) => f.split('/')[0])).size).toBe(1);
    const placed = Object.fromEntries(below.map(([f, bodies]) => [f.slice(f.indexOf('/') + 1), bodies]));
    for (const file of npm) expect(placed[file]).toContain(SKILL_MD);
  });

  it.each([['package', 'package'], ['node', 'node'], ['my-app_1.0', 'my-app_1.0'], ['.', 'package'], ['..', 'package'], ['', 'package'], ['node_modules', 'package']])(
    'the common folder is named after the first one: %p', (first, shown) => {
      expect(Object.keys(extracted([{ name: `${first}/x.js`, body: PLAIN }, { name: 'other/y.js', body: PLAIN }]).files)).toEqual([`${shown}/x.js`, `${shown}/y.js`]);
    });

  it.each(['package/../x.js', 'package/a/../x.js', 'package/a/..', '../../x.js', 'package/a\\..\\x.js'])(
    '%s: a .. after the first part is left out, as npm does', (name) => {
      expect(extracted([{ name, body: PLAIN }])).toEqual({ files: {}, left: [{ name, reason: 'excluded-path' }] });
    });

  it('a name with one part, which npm does not install, is still scanned', async () => {
    const r = await scan([{ name: 'x.js', body: MARK }, { name: 'package/y.js', body: PLAIN }]);
    expect(filesOf(r)).toEqual([['ai-directive', 'x.js']]);
    expect(r.filesScanned).toBe(2);
  });

  it('two names that become the same one are both kept', () => {
    expect(extracted([{ name: 'a/x.js', body: PLAIN }, { name: 'b/x.js', body: MARK }]).files).toEqual({ 'a/x.js': [MARK, PLAIN] });
  });

  it.each([
    ['two top folders', { name: 'a/SKILL.md', body: SKILL_MD }],
    ['an absolute name', { name: '/SKILL.md', body: SKILL_MD }],
  ])('a package with %s is a skill as a whole', async (_label, manifest) => {
    const r = await scan([manifest, { name: 'package/node_modules/x/index.js', body: MARK }]);
    expect(r.findings.map((f) => f.category)).toEqual(['ai-directive']);
    expect(r.filesScanned).toBe(2);
    expect(coverageOf(r)?.complete).toBe(true);
  });
});

describe('a tar record that cannot be read', () => {
  const good = record('path', 'package/b.js');
  it.each<[string, Entry]>([
    ['no length', pax('path=package/b.js\n')],
    ['a length that is too short', pax('5 path=package/b.js\n')],
    ['a length that is too long', pax('99 path=package/b.js\n')],
    ['no equals sign', pax('9 path b\n')],
    ['no line end', pax(good.slice(0, -1))],
    ['a line break in the name', pax(record('path', 'package/b\n.js'))],
    ['a zero byte in the name', pax(record('path', 'package/b\0.js'))],
    ['a size that is not a number', pax(record('size', 'many'))],
    ['more after a good record', pax(`${good}x`)],
    ['more than 1 MB', pax(record('comment', 'x'.repeat(1024 * 1024)))],
    ['a name for every entry', pax(good, 'g')],
  ])('%s: the entry is reported, and its text is still read', async (_label, meta) => {
    const r = await scan([SKILL, meta, { name: 'package/a.js', body: MARK }]);
    expect(coverageOf(r)?.skipped.map((s) => s.reason)).toEqual(['unreadable']);
    expect(coverageOf(r)?.skipped[0].path).toMatch(/^package\/[ab](\.js)?$/);
    expect(r.findings.map((f) => f.category)).toEqual(['ai-directive', 'incomplete-scan']);
  });

  it('a comment for the whole archive changes nothing', async () => {
    const r = await scan([pax(record('comment', 'abc'), 'g'), SKILL, { name: 'package/a.js', body: PLAIN }]);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 2 });
  });
});

describe('where one tar entry ends and the next begins', () => {
  const AFTER: Entry = { name: 'package/after.js', body: MARK };
  const base256 = (n: number): string => `\x80${'\0'.repeat(9)}${String.fromCharCode(n >> 8, n & 255)}`;
  const NOTES = 'plain text\n'.repeat(60);

  it.each<[string, Entry[]]>([
    ['a pax size', [pax(record('size', String(NOTES.length))), { name: 'package/a.txt', body: NOTES, size: '0' }]],
    ['a binary size', [{ name: 'package/a.txt', body: NOTES, size: base256(NOTES.length) }]],
    ['a folder with a size', [{ name: 'package/lib', type: '5', size: '00000002000' }]],
    ['a folder stored as a file', [{ name: 'package/lib/', size: '00000002000' }]],
    ['one empty block', [{ name: '', type: '\0', size: '' }]],
    ['a size below zero', [{ name: 'package/none.txt', size: '-0000002000' }]],
  ])('%s', async (_label, entries) => {
    const r = await scan([SKILL, ...entries, AFTER]);
    expect(filesOf(r)).toEqual([['ai-directive', 'package/after.js']]);
    expect(coverageOf(r)?.complete).toBe(true);
    expect(r.filesScanned).toBe(entries.some((e) => e.name === 'package/a.txt') ? 3 : 2);
  });

  it('a header with a wrong checksum is reported and the next block is read, as npm does', async () => {
    const inside = tar([AFTER]).subarray(0, 1024);
    const start = Buffer.alloc(512, `${512 + inside.length + 1} comment=${'x'.repeat(512)}`);
    const r = await scan([SKILL, { ...pax(Buffer.concat([start, inside, Buffer.from('\n')])), sum: '000001' }]);
    expect(filesOf(r)[0]).toEqual(['ai-directive', 'package/after.js']);
    expect(coverageOf(r)?.skipped).toContainEqual({ path: 'PaxHeader/x', reason: 'unreadable' });
  });

  it.each(['.', 'package/..'])('an entry whose name %s is the package folder itself is reported', async (name) => {
    const r = await scan([SKILL, { name, body: MARK }]);
    expect(coverageOf(r)?.skipped).toEqual([{ path: '.', reason: 'excluded-path' }]);
  });

  it('an archive that ends early says which entry was cut', async () => {
    const whole = tar([SKILL, { name: 'package/a.txt', body: NOTES }]);
    const r = await scanTar(whole.subarray(0, whole.length - 1024 - 512));
    expect(coverageOf(r)?.skipped).toEqual([{ path: 'package/a.txt', reason: 'unreadable' }]);
  });

  it('an entry that cannot be written is reported and the rest is scanned', async () => {
    const r = await scan([SKILL, gnu(`package/${'n'.repeat(300)}.js`), { name: 'package/cut-off', body: PLAIN }, AFTER]);
    expect(coverageOf(r)?.skipped.map((s) => s.reason)).toEqual(['unreadable']);
    expect(filesOf(r)[0]).toEqual(['ai-directive', 'package/after.js']);
  });

  it('the time grows with the size of the archive, not faster', () => {
    const data = tar([
      pax(Array.from({ length: 20_000 }, (_, i) => record(`k${i}`, 'x')).join(''), 'g'),
      ...Array.from({ length: 2000 }, (_, i) => ({ name: `package/f${i}.txt` })),
      gnu(`package/${'a/'.repeat(100_000)}x.js`),
      { name: 'package/cut-off', body: PLAIN },
    ]);
    const out = tmp('tar');
    const start = process.cpuUsage();
    extractTarBuffer(data, out);
    const { user, system } = process.cpuUsage(start);
    fs.rmSync(out, { recursive: true, force: true });
    // About 0.3 s; more than 10 s when every entry copies the records.
    expect((user + system) / 1000).toBeLessThan(3000);
  }, 60_000);

  it.each(['SKILL.md', 'hooks/hooks.json', '.claude-plugin/plugin.json', '.claude-plugin/marketplace.json', '.codex-plugin/plugin.json'])(
    'an empty %s still makes the package a skill or plugin', async (manifest) => {
      const r = await scan([{ name: `package/${manifest}` }, { name: 'package/node_modules/x/index.js', body: MARK }]);
      expect(filesOf(r)).toEqual([['ai-directive', 'package/node_modules/x/index.js']]);
    });

  describe('at the end of the archive', () => {
    const whole = tar([SKILL, { name: 'package/a.txt', body: NOTES }]);
    const open = whole.subarray(0, whole.length - 1024);
    const dangling = tar([SKILL, pax(record('path', 'package/b.js'))]);

    it.each<[string, Buffer]>([
      ['bytes that fill no block', Buffer.concat([open, Buffer.from('x'.repeat(100))])],
      ['a header that is cut', Buffer.concat([open, tar([AFTER]).subarray(0, 300)])],
      ['a record with no entry', dangling],
      ['a record with no entry and no end mark', dangling.subarray(0, dangling.length - 1024)],
      ['a long-name record with no entry', tar([SKILL, gnu('package/b.js')])],
      ['a record for the whole archive with no entry', tar([SKILL, pax(record('comment', 'abc'), 'g')])],
    ])('%s: reported', async (_label, data) => {
      const r = await scanTar(data);
      expect(coverageOf(r)?.skipped).toEqual([{ path: 'end of archive', reason: 'unreadable' }]);
      expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW' });
    });

    it.each<[string, Buffer]>([
      ['no end mark', open],
      ['zero bytes that fill no block', Buffer.concat([open, Buffer.alloc(100)])],
      ['anything after the end mark, which npm does not read', Buffer.concat([whole, Buffer.from('x'.repeat(100))])],
    ])('%s: complete', async (_label, data) => {
      const r = await scanTar(data);
      expect(coverageOf(r)?.complete).toBe(true);
      expect(r).toMatchObject({ trustScore: 100, filesScanned: 2 });
    });
  });
});

describe('an ordinary package', () => {
  it('keeps its walk and score and lists the bundled folder', async () => {
    const r = await scan([
      { name: 'package/dist/index.js', body: PLAIN },
      { name: 'package/node_modules/helper/index.js', body: MARK },
    ]);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 1 });
    expect(coverageOf(r)?.skipped).toEqual([{ path: 'package/node_modules', reason: 'skipped-by-name' }]);
  });

  it('whose tarball or metadata could not be read is not a clean 100', async () => {
    tarball = null;
    expect(await inspect('zz-example-package', true)).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 0 });
    metadataStatus = 503;
    expect(await inspect('zz-example-package', true)).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 0 });
  });

  it('control: without a deep scan the tarball is not part of the request', async () => {
    const r = await inspect('zz-example-package', false);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE' });
    expect(incomplete(r.findings)).toEqual([]);
  });
});
