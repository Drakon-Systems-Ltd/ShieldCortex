/**
 * What a file is, judged by its bytes.
 *
 * X-Ray's patterns read text. An archive or a compiled program holds little of
 * it, so finding nothing there does not mean the file was checked.
 */

import path from 'path';

import { isTextData } from '../defence/text-decode.js';

/** Signatures at the start of a file. `latin1` keeps one letter per byte. */
const NOT_TEXT_SIGNATURES = [
  'PK\x03\x04', 'PK\x05\x06', 'PK\x07\x08', // zip, jar
  '\x1f\x8b', // gzip
  '\xfd7zXZ\0', // xz
  '\x28\xb5\x2f\xfd', // zstd
  '7z\xbc\xaf\x27\x1c', // 7z
  'Rar!\x1a\x07', // rar
  '\x7fELF', // Linux program
  '\xfe\xed\xfa\xce', '\xfe\xed\xfa\xcf', '\xce\xfa\xed\xfe', '\xcf\xfa\xed\xfe', // macOS program
  '\xca\xfe\xba\xbe', '\xca\xfe\xba\xbf', // macOS program for several processors, Java class
  '\0asm', // WebAssembly
].map((s) => Buffer.from(s, 'latin1'));

/** File names that are enough on their own: neither format has to start with a signature. */
const NOT_TEXT_EXTENSIONS = new Set(['.pyc', '.tar']);

const startsWith = (buf: Buffer, signature: Buffer): boolean =>
  buf.subarray(0, signature.length).equals(signature);

/** Signatures that need more than their first bytes, because text could start the same way. */
function hasLongSignature(buf: Buffer): boolean {
  const head = buf.toString('latin1', 0, 262);
  return /^BZh[1-9]/.test(head) // bzip2
    || (head.startsWith('MZ') && head.slice(0, 64).includes('\0')) // Windows program
    || (head.startsWith('\r\n', 2) && head.slice(4, 16).includes('\0')) // Python bytecode
    || head.startsWith('ustar', 257); // tar
}

/** A zip is read from its end: this record, followed by at most 65,535 bytes of comment. */
const ZIP_END = Buffer.from('PK\x05\x06', 'latin1');
const ZIP_END_BYTES = 22 + 65_535;

/** True for an archive or a compiled program. `ext` is the lower-case extension. */
function isArchiveOrProgram(buf: Buffer, ext: string): boolean {
  return NOT_TEXT_EXTENSIONS.has(ext)
    || NOT_TEXT_SIGNATURES.some((signature) => startsWith(buf, signature))
    || hasLongSignature(buf)
    || buf.subarray(Math.max(0, buf.length - ZIP_END_BYTES)).includes(ZIP_END);
}

const IMAGE_SIGNATURES: Record<string, RegExp> = {
  '.png': /^\x89PNG\r\n\x1a\n/,
  '.jpg': /^\xff\xd8\xff/,
  '.jpeg': /^\xff\xd8\xff/,
  '.gif': /^GIF8[79]a/,
  '.bmp': /^BM/,
  '.webp': /^RIFF[\s\S]{4}WEBP/,
};

/** Extensions treated as images. */
export const IMAGE_EXTENSIONS = new Set(Object.keys(IMAGE_SIGNATURES));

/** True when the file starts the way an image with this extension does. */
export function hasImageSignature(buf: Buffer, ext: string): boolean {
  return IMAGE_SIGNATURES[ext]?.test(buf.toString('latin1', 0, 12)) ?? false;
}

/** The other media a skill may hold: icons, TIFF, HEIC, AVIF, MP4, PDF, fonts, sound and macOS folder files. */
const MEDIA = /^(?:\0\0\x01\0|II\*\0|MM\0\*|[\s\S]{4}ftyp|%PDF|\0\x01\0\0|OTTO|ttcf|wOFF|wOF2|ID3|\xff[\xf2\xf3\xfa\xfb]|RIFF[\s\S]{4}WAVE|OggS|fLaC|\0\0\0\x01Bud1)/;

/** Git's own data: a zlib object, a pack with its index, reverse index and bitmap, an index over packs, a commit graph or the index. */
const GIT_DATA = /^(?:x[\x01\x5e\x9c\xda]|PACK|\xfftOc|RIDX|BITM|MIDX|CGPH|DIRC)/;

/**
 * True when the text checks say something about this file: it is text, known
 * media, or git's own data in a `.git` folder. Anything else may hold content
 * that they cannot see.
 */
export function canBeJudged(filePath: string, buf: Buffer): boolean {
  if (buf.length === 0) return true;
  if (isArchiveOrProgram(buf, path.extname(filePath).toLowerCase())) return false;
  const head = buf.toString('latin1', 0, 12);
  return Object.values(IMAGE_SIGNATURES).some((signature) => signature.test(head))
    || MEDIA.test(head)
    || (GIT_DATA.test(head) && path.dirname(filePath).split(path.sep).includes('.git'))
    || isTextData(buf);
}

/** The first 8 KB hold few control characters. An empty file does not count as text. */
export function looksLikeText(buf: Buffer): boolean {
  let nonPrintable = 0;
  const sampleSize = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleSize; i++) {
    const b = buf[i];
    if (b < 0x09 || (b > 0x0d && b < 0x20 && b !== 0x1b)) nonPrintable++;
  }
  return nonPrintable / sampleSize < 0.1;
}
