/**
 * The text views of a file: how the programs that open it may read it, and
 * whether it is text at all.
 */

import { isUtf8 } from 'buffer';

/**
 * The byte order of UTF-16 text without a mark: 'be', 'le' or undefined. Most
 * letters of such text have one zero byte, always on the same side. One letter
 * in ten is enough, and a few on the other side do not count against it.
 */
function byteOrder(buf: Buffer): 'le' | 'be' | undefined {
  if (!buf.includes(0)) return undefined;
  let pairs = 0;
  let zeroFirst = 0;
  let zeroSecond = 0;
  for (let i = 0; i + 1 < buf.length; i += 2) {
    if (buf[i] !== 0) {
      pairs++;
      if (buf[i + 1] === 0) zeroSecond++;
    } else if (buf[i + 1] !== 0) {
      pairs++;
      zeroFirst++;
    }
  }
  const most = Math.max(zeroFirst, zeroSecond);
  if (most === 0 || most * 10 < pairs || Math.min(zeroFirst, zeroSecond) * 10 > most) return undefined;
  return most === zeroFirst ? 'be' : 'le';
}

/** The UTF-16 reading, when a byte order mark or the zero bytes point to one. */
function utf16View(buf: Buffer): string | undefined {
  if (buf[0] === 0xff && buf[1] === 0xfe) return buf.toString('utf16le', 2);
  const marked = buf[0] === 0xfe && buf[1] === 0xff;
  const order = marked ? 'be' : byteOrder(buf);
  if (order !== 'be') return order && buf.toString('utf16le');
  const units = Buffer.from(buf.subarray(marked ? 2 : 0, buf.length - (buf.length % 2)));
  return units.swap16().toString('utf16le');
}

/**
 * Nearly always one view, UTF-8. A UTF-16 reading comes in front of it; the
 * UTF-8 one stays, because not every program reads the file as UTF-16.
 */
export function textViews(buf: Buffer): string[] {
  const utf8 = buf.toString('utf-8');
  const utf16 = utf16View(buf);
  return utf16 === undefined ? [utf8] : [utf16, utf8];
}

/** Any control byte other than backspace, tab, line ends, form feed and escape. */
function hasControlBytes(buf: Buffer): boolean {
  return buf.some((b) => (b < 0x20 && (b < 0x08 || b === 0x0b || (b > 0x0d && b !== 0x1b))) || b === 0x7f);
}

/** True when every unit of a UTF-16 reading is a letter or one half of a pair. */
export function isWellFormed(utf16: string): boolean {
  return !/\p{Surrogate}/u.test(utf16);
}

/**
 * True when the whole file is text: valid UTF-8, valid UTF-16, or an older
 * 8-bit encoding, which has no control bytes. A reading that holds U+0000 is
 * not text, so UTF-32 is not either.
 */
export function isTextData(buf: Buffer): boolean {
  if (!buf.includes(0) && isUtf8(buf)) return true;
  const utf16 = buf.length % 2 === 0 ? utf16View(buf) : undefined;
  return (utf16 !== undefined && isWellFormed(utf16) && !utf16.includes('\0')) || !hasControlBytes(buf);
}
