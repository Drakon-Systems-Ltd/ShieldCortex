import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import fs from 'fs';
import path from 'path';

import { scanDirectory, scanSingleFile } from '../dir-scanner.js';
import { coverageOf, incomplete, MARK, PLAIN, put, reasonsFor, SKILL_MD, tmp } from './scan-coverage-fixtures.js';

/**
 * How the files of a skill are read. Every file is checked as text. A file that
 * is not known to be text, media or git's own data is reported, because text
 * checks cannot judge it. Ordinary projects keep their result.
 */

/** Matched by a code pattern, not by the instruction patterns images are checked for. */
const CODE = '// scan marker: eval(value)\n';
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const IMAGES: Record<string, Buffer> = {
  png: PNG,
  jpg: Buffer.from([0xff, 0xd8, 0xff, 0xe0]),
  jpeg: Buffer.from([0xff, 0xd8, 0xff, 0xe0]),
  gif: Buffer.from('GIF89a'),
  bmp: Buffer.from('BM'),
  webp: Buffer.concat([Buffer.from('RIFF'), Buffer.from([1, 0, 0, 0]), Buffer.from('WEBP')]),
};
const ZEROS = Buffer.alloc(9000);
const join = (...parts: Array<string | Buffer>): Buffer =>
  Buffer.concat(parts.map((p) => (typeof p === 'string' ? Buffer.from(p, 'latin1') : p)));

let root: string;
beforeEach(() => { root = tmp('content'); });
afterEach(() => { fs.rmSync(root, { recursive: true, force: true }); });

/** Scan one file inside a skill, or inside an ordinary project. */
async function scanWith(name: string, body: string | Buffer, inSkill = true) {
  put(root, inSkill ? 'SKILL.md' : 'README.md', SKILL_MD);
  put(root, name, body);
  const r = await scanDirectory(root, false);
  return { r, categories: r.findings.map((f) => f.category).filter((c) => (c as string) !== 'incomplete-scan') };
}

const TEXT_CASES: Array<[string, string, Buffer]> = [
  ['a shell script', 'scripts/run.sh', join('#', '\x01'.repeat(1200), '\n', CODE)],
  ['a script stored as UTF-16', 'setup.ps1', Buffer.from(`\ufeff${CODE}`, 'utf16le')],
  ['a source file stored as UTF-16', 'index.js', Buffer.from(`\ufeff${CODE}`, 'utf16le').swap16()],
  ['a script stored as UTF-16 without a mark', 'setup.ps1', Buffer.from(CODE, 'utf16le')],
  ['a source file stored as UTF-16 without a mark', 'index.js', Buffer.from(CODE, 'utf16le').swap16()],
  ['a UTF-16 file with other letters', 'notes.txt', Buffer.from(`\u8868\u683c\u6570\u636e\n${CODE}\u4e00`, 'utf16le')],
  ['a .png file', 'logo.png', join(CODE)],
  ['a .gif file', 'logo.gif', join('GIF89a = 1\n', CODE)],
  ['a .jpg file', 'logo.jpg', join(PNG, ZEROS, CODE)],
];

/** Four bytes for each letter. */
const utf32 = (text: string): Buffer => {
  const letters = [...text];
  const buf = Buffer.alloc(letters.length * 4);
  letters.forEach((letter, i) => buf.writeUInt32LE(letter.codePointAt(0)!, i * 4));
  return buf;
};
const LINE = 'One. Two, three - four * five + six\n';
/** Text with zero bytes left in it, whichever way it is read. */
const ZERO_LETTERS: Array<[string, string, Buffer]> = [
  ['UTF-8 text with a zero byte', 'd.txt', join(`${LINE}\0`.repeat(3))],
  ['UTF-8 text with zero bytes in mixed places', 'e.sh', join(LINE.repeat(3).replace(/([a-z])([a-z])/g, '$1\0$2'))],
  ['UTF-16 text with a zero letter', 'f.txt', Buffer.from(`\ufeff${LINE}\0${LINE}`, 'utf16le')],
  ['UTF-16 text with a zero letter and no mark', 'g.txt', Buffer.from(`${LINE}\0${LINE}`, 'utf16le').swap16()],
  ['UTF-32 text', 'h.txt', utf32(`\ufeff${LINE}`)],
  ['UTF-32 text without a mark', 'i.txt', utf32(LINE)],
  ['big-endian UTF-32 text', 'j.txt', utf32(`\ufeff${LINE}`).swap32()],
];

describe('inside a skill', () => {
  it.each(TEXT_CASES)('reads the text of %s', async (_label, name, body) => {
    const { r, categories } = await scanWith(name, body);
    expect(categories).toEqual(['eval-exec']);
    expect(r).toMatchObject({ trustScore: 40, filesScanned: 2 });
    expect(coverageOf(r)?.complete).toBe(true);
  });

  it('reads the text of data with zero bytes, and says that it is no text', async () => {
    for (const body of [join(ZEROS, CODE), Buffer.from(`\ufeff${LINE}\0${CODE}`, 'utf16le')]) {
      const { r, categories } = await scanWith('data.bin', body);
      expect(categories).toEqual(['eval-exec']);
      expect(r).toMatchObject({ trustScore: 40, filesScanned: 2 });
      expect(reasonsFor(r, 'data.bin')).toEqual(['not-text']);
    }
  });

  it('still looks for invisible letters in UTF-16 text with a zero letter', async () => {
    const { categories } = await scanWith('data.txt', Buffer.from(`\ufeff${LINE}\0a\u200b\u200bb\n`, 'utf16le'));
    expect(new Set(categories)).toEqual(new Set(['unicode-trick']));
  });

  it.each(Object.entries(IMAGES))('reads the text of a whole .%s file', async (ext, head) => {
    const { categories } = await scanWith(`a.${ext}`, join(head, Buffer.alloc(1024 * 1024 + 10), MARK, '\0'));
    expect(categories).toEqual(['ai-directive']);
  });

  it('gives one finding when both image and text checks match', async () => {
    const { categories } = await scanWith('a.png', join(MARK));
    expect(categories).toEqual(['ai-directive']);
  });

  it.each(Object.entries(IMAGES))('leaves an ordinary .%s image without a finding', async (ext, head) => {
    const { r } = await scanWith(`a.${ext}`, join(head, ZEROS));
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 2 });
  });

  it('does not judge single letters in data that is not text', async () => {
    // U+202A as bytes inside data that is not UTF-8.
    const { r } = await scanWith('font.woff2', join('wOF2', ZEROS, '\xff\xe2\x80\xaa\xfe'));
    expect(r).toMatchObject({ trustScore: 100, findings: [] });
    expect(coverageOf(r)?.complete).toBe(true);
  });

  it('reads a single file target the same way', async () => {
    put(root, 'SKILL.md', SKILL_MD);
    const file = put(root, 'scripts/run.sh', TEXT_CASES[0][2]);
    const r = await scanSingleFile(file, false);
    expect(r.findings.map((f) => f.category)).toEqual(['eval-exec']);
  });
});

const elf = join('\x7fELF', ZEROS);
const NOT_TEXT: Array<[string, string, Buffer]> = [
  ['zip', 'a.zip', join('PK\x03\x04', ZEROS)],
  ['empty zip', 'b.jar', join('PK\x05\x06', Buffer.alloc(18))],
  ['spanned zip', 'c.zip', join('PK\x07\x08', ZEROS)],
  ['gzip', 'a.tgz', join('\x1f\x8b\x08', ZEROS)],
  ['bzip2', 'a.bz2', join('BZh91AY&SY', ZEROS)],
  ['xz', 'a.xz', join('\xfd7zXZ\0', ZEROS)],
  ['zstd', 'a.zst', join('\x28\xb5\x2f\xfd', ZEROS)],
  ['7z', 'a.7z', join('7z\xbc\xaf\x27\x1c', ZEROS)],
  ['rar', 'a.rar', join('Rar!\x1a\x07', ZEROS)],
  ['ELF', 'tool', elf],
  ['PE', 'tool.exe', join('MZ', ZEROS)],
  ['Mach-O 64', 'tool-mac', join('\xcf\xfa\xed\xfe', ZEROS)],
  ['Mach-O 32', 'tool-mac32', join('\xce\xfa\xed\xfe', ZEROS)],
  ['Mach-O big-endian', 'tool-ppc', join('\xfe\xed\xfa\xcf', ZEROS)],
  ['Mach-O universal', 'tool-fat', join('\xca\xfe\xba\xbe', ZEROS)],
  ['wasm', 'a.wasm', join('\0asm\x01\0\0\0', ZEROS)],
  ['Python bytecode by signature', 'cache.bin', join('\xf3\x0d\x0d\x0a\0\0\0\0', ZEROS)],
  ['Python bytecode by name', 'cache.PYC', join(ZEROS)],
  ['tar by signature', 'bundle', join(Buffer.alloc(257), 'ustar\x0000', ZEROS)],
  ['tar by name', 'bundle.tar', join(PLAIN)],
  ['ELF as .png', 'logo.png', elf],
  ['ELF as .js', 'index.js', elf],
];

/** Neither text nor any known format: control bytes, and not UTF-8 or UTF-16, or zero bytes that stay. */
const DATA = Buffer.alloc(9000, Buffer.from([0x01, 0xa7, 0xd8, 0xff, 0x7f]));
const ZIP_END = join('PK\x05\x06', Buffer.alloc(18));
const UNKNOWN: Array<[string, string, Buffer]> = [
  ['a zip after a first line of text', 'tool.pyz', join('#!/usr/bin/env python3\nPK\x03\x04', DATA, ZIP_END)],
  ['a zip with a long comment at its end', 'tool.txt', join('text\n', ZIP_END, 'c'.repeat(65_535))],
  ['an image with a zip at its end', 'logo.png', join(PNG, ZEROS, ZIP_END)],
  ['gzip data after lines of text', 'setup.run', join('#!/bin/sh\necho hi\nexit 0\n\x1f\x8b\x08\0', DATA)],
  ['deb', 'a.deb', join('!<arch>\n', DATA)],
  ['lz4', 'a.lz4', join('\x04\x22\x4d\x18', DATA)],
  ['cab', 'a.cab', join('MSCF\0\0\0\0', DATA)],
  ['a database', 'a.db', join('SQLite format 3\0', DATA)],
  ['data with no known signature', 'model', DATA],
  ['data with a .txt name', 'a.txt', DATA],
  ['data with a .js name', 'a.js', DATA],
  ['a .png file that is no image', 'a.png', DATA],
  ['one control byte late in a file that is not UTF-8', 'a.csv', join('caf\xe9;'.repeat(5000), '\x01')],
  ['UTF-16 cut in the middle of a letter', 'b.txt', join(Buffer.from('\ufeffab\u8868', 'utf16le'), '\xe9')],
  ['a git signature outside a .git folder', 'objects/ab/cdef', join('x\x9c', DATA)],
  ['a pack outside a .git folder', 'a.pack', join('PACK\0\0\0\x02', DATA)],
  ['a reverse index outside a .git folder', 'a.rev', join('RIDX\0\0\0\x01', DATA)],
  ['other data inside a .git folder', '.git/data', DATA],
  ['an archive inside a .git folder', '.git/objects/ab/cdef', join('\x1f\x8b\x08\0', DATA)],
  ...ZERO_LETTERS,
];

const KNOWN: Array<[string, string, Buffer]> = [
  ...Object.entries(IMAGES).map(([ext, head]): [string, string, Buffer] => [`a .${ext} image`, `a.${ext}`, join(head, DATA)]),
  ['an icon', 'a.ico', join('\0\0\x01\0', DATA)],
  ['a TIFF image', 'a.tif', join('II*\0', DATA)],
  ['a big-endian TIFF image', 'b.tif', join('MM\0*', DATA)],
  ['a HEIC image', 'a.heic', join('\0\0\0\x18ftypheic', DATA)],
  ['an MP4 film', 'a.mp4', join('\0\0\0\x20ftypisom', DATA)],
  ['a PDF', 'b.pdf', join('%PDF-1.7\n', DATA)],
  ['a TrueType font', 'b.ttf', join('\0\x01\0\0', DATA)],
  ['an OpenType font', 'a.otf', join('OTTO', DATA)],
  ['a font collection', 'a.ttc', join('ttcf', DATA)],
  ['a WOFF font', 'a.woff', join('wOFF', DATA)],
  ['a WOFF2 font', 'a.woff2', join('wOF2', DATA)],
  ['an MP3 file with a tag', 'a.mp3', join('ID3', DATA)],
  ['an MP3 file without a tag', 'b.mp3', join('\xff\xfb\x90\x64', DATA)],
  ['a WAV file', 'a.wav', join('RIFF\x01\0\0\0WAVE', DATA)],
  ['an Ogg file', 'a.ogg', join('OggS', DATA)],
  ['a FLAC file', 'a.flac', join('fLaC', DATA)],
  ['a macOS folder file', '.DS_Store', join('\0\0\0\x01Bud1', DATA)],
  ['a git object', '.git/objects/12/3456', join('x\x01', DATA)],
  ['a git object with another level', '.git/objects/12/3457', join('x\x9c', DATA)],
  ['a git pack', '.git/objects/pack/a.pack', join('PACK\0\0\0\x02', DATA)],
  ['a git pack index', '.git/objects/pack/a.idx', join('\xfftOc\0\0\0\x02', DATA)],
  ['a git index', '.git/index', join('DIRC\0\0\0\x02', DATA)],
  ['a git reverse index', '.git/objects/pack/a.rev', join('RIDX\0\0\0\x01', DATA)],
  ['a git bitmap', '.git/objects/pack/a.bitmap', join('BITM\0\x01', DATA)],
  ['a git index over packs', '.git/objects/pack/multi-pack-index', join('MIDX\x01\x01', DATA)],
  ['a git commit graph', '.git/objects/info/commit-graph', join('CGPH\x01\x01', DATA)],
  ['text in an older encoding', 'c.txt', join('caf\xe9\tau lait\r\n\x0c\x08\x1b[1m\n'.repeat(400))],
  ['UTF-16 text', 'e.txt', Buffer.from('\ufeffFormats tables. \u8868\u683c \ud83d\ude00\n', 'utf16le')],
  ['UTF-16 text without a mark', 'f.txt', Buffer.from('Formats tables. \u8868\u683c \ud83d\ude00\n', 'utf16le')],
  ['an empty file', 'empty.dat', Buffer.alloc(0)],
];

describe('an archive or compiled program inside a skill', () => {
  it.each(NOT_TEXT)('is reported as not judged by text: %s', async (_label, name, body) => {
    const { r } = await scanWith(name, body);
    expect(reasonsFor(r, name)).toEqual(['not-text']);
    expect(incomplete(r.findings)).toHaveLength(1);
    expect(incomplete(r.findings)[0].description).toContain('not-text 1');
    expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 2 });
  });

  it('still has its text read', async () => {
    for (const [, name, body] of [NOT_TEXT[0], NOT_TEXT[9], NOT_TEXT[20], NOT_TEXT[21]]) {
      const { r, categories } = await scanWith(name, join(body, CODE));
      expect({ name, categories, score: r.trustScore }).toEqual({ name, categories: ['eval-exec'], score: 40 });
      fs.unlinkSync(path.join(root, name));
    }
  });

  it.each(UNKNOWN)('is reported when its format is not known: %s', async (_label, name, body) => {
    const { r } = await scanWith(name, body);
    expect(reasonsFor(r, name)).toEqual(['not-text']);
    expect(r.findings.map((f) => f.category)).toEqual(['incomplete-scan']);
    expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 2 });
  });

  it('still has its text read when its format is not known', async () => {
    const { r, categories } = await scanWith('tool.pyz', join(CODE, DATA, ZIP_END));
    expect(categories).toEqual(['eval-exec']);
    expect(r.trustScore).toBe(40);
    expect(reasonsFor(r, 'tool.pyz')).toEqual(['not-text']);
  });

  it('is reported for a single file target', async () => {
    put(root, 'SKILL.md', SKILL_MD);
    const r = await scanSingleFile(put(root, 'bin/tool', elf), false);
    expect(coverageOf(r)?.skipped).toEqual([{ path: 'tool', reason: 'not-text' }]);
    expect(r).toMatchObject({ trustScore: 79, riskLevel: 'LOW', filesScanned: 1 });
  });

  it.each([
    ['a PDF', 'a.pdf', join('%PDF-1.7\n', ZEROS)],
    ['a font', 'a.ttf', join('\0\x01\0\0', ZEROS)],
    ['a git object', '.git/objects/ab/cdef', join('x\x01', ZEROS)],
    ['text with Windows line ends', 'ab.txt', join('ab\r\ncd\r\n')],
    ...KNOWN,
  ])('%s counts as scanned', async (_label, name, body) => {
    const { r } = await scanWith(name, body);
    expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 2 });
    expect(coverageOf(r)?.complete).toBe(true);
  });
});

describe('an ordinary project', () => {
  // An ordinary scan does not enter `.git`.
  it.each([...TEXT_CASES, ...NOT_TEXT, ...UNKNOWN, ...KNOWN].filter(([, name]) => !name.startsWith('.git/')))(
    'keeps its result: %s', async (_label, name, body) => {
      const { r } = await scanWith(name, body, false);
      expect(r).toMatchObject({ trustScore: 100, riskLevel: 'SAFE', findings: [], filesScanned: 2 });
      expect(coverageOf(r)?.complete).toBe(true);
    });
});
