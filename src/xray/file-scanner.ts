/**
 * X-Ray File Scanner
 *
 * Scans individual files for hidden risk patterns.
 * Handles code files (.js/.ts), JSON, and binary/image files.
 * Uses only Node.js built-ins — no new dependencies.
 */

import { isUtf8 } from 'buffer';
import fs from 'fs';
import path from 'path';

import type { XRayFinding, XRaySkipReason } from './types.js';
import { isWellFormed, textViews } from '../defence/text-decode.js';
import { canBeJudged, hasImageSignature, IMAGE_EXTENSIONS, looksLikeText } from './file-type.js';
import { detectPatterns, detectFilenameDirectives } from './patterns.js';

// ── Constants ───────────────────────────────────────────────

/** Extensions treated as code files. */
const CODE_EXTENSIONS = new Set(['.js', '.ts', '.mjs', '.cjs', '.mts', '.cts', '.jsx', '.tsx']);

/** Extensions treated as JSON. */
const JSON_EXTENSIONS = new Set(['.json']);

/** Maximum file size to scan (10 MB). */
const MAX_FILE_SIZE = 10 * 1024 * 1024;

/** How much of an image outside a skill or plugin is searched for text (1 MB). */
const IMAGE_TEXT_BYTES = 1024 * 1024;

// ── Image EOI markers ───────────────────────────────────────

/** JPEG End-of-Image marker. */
const JPEG_EOI = Buffer.from([0xff, 0xd9]);

/** PNG IEND chunk signature. */
const PNG_IEND = Buffer.from([0x49, 0x45, 0x4e, 0x44]);

/** GIF trailer byte. */
const GIF_TRAILER = 0x3b;

// ── Helpers ─────────────────────────────────────────────────

function hasZeroWidthUnicode(content: string): XRayFinding | null {
  const zwMatch = content.match(/[\u200b\u200c\u200d\ufeff\u2060]{2,}/);
  if (!zwMatch) return null;

  const before = content.slice(0, zwMatch.index);
  const line = (before.match(/\n/g) || []).length + 1;

  return {
    severity: 'medium',
    category: 'unicode-trick',
    title: 'Zero-width Unicode characters detected',
    description: 'File contains clusters of zero-width characters that may hide invisible content.',
    line,
    evidence: `${zwMatch[0].length} zero-width chars at line ${line}`,
  };
}

function checkPolyglot(buf: Buffer): XRayFinding | null {
  // Only check magic bytes at file start (first 8 bytes) to avoid false positives
  // from coincidental byte sequences in large binary files
  const head = buf.subarray(0, 8);
  const signatures: Array<{ name: string; magic: Buffer }> = [
    { name: 'PDF', magic: Buffer.from('%PDF') },
    { name: 'ZIP/JAR', magic: Buffer.from([0x50, 0x4b, 0x03, 0x04]) },
    { name: 'ELF', magic: Buffer.from([0x7f, 0x45, 0x4c, 0x46]) },
    { name: 'PE/EXE', magic: Buffer.from([0x4d, 0x5a]) },
    { name: 'GZIP', magic: Buffer.from([0x1f, 0x8b]) },
  ];

  // Identify the primary format from the file header
  let primaryFormat: string | null = null;
  for (const sig of signatures) {
    if (head.subarray(0, sig.magic.length).equals(sig.magic)) {
      primaryFormat = sig.name;
      break;
    }
  }
  if (!primaryFormat) return null;

  // Check for a SECOND format signature embedded after the first 64 bytes
  // (a real polyglot embeds another format, not just coincidental bytes)
  const searchStart = 64;
  if (buf.length < searchStart + 4) return null;

  const rest = buf.subarray(searchStart);
  const embedded: string[] = [];
  for (const sig of signatures) {
    if (sig.name === primaryFormat) continue;
    // Look for the signature at a plausible offset (not random noise)
    const idx = rest.indexOf(sig.magic);
    if (idx >= 0 && idx < 1024) {
      embedded.push(sig.name);
    }
  }

  if (embedded.length > 0) {
    return {
      severity: 'high',
      category: 'steganography',
      title: 'Polyglot file detected',
      description: `File starts as ${primaryFormat} but also contains ${embedded.join(', ')} signatures, indicating a polyglot that may hide payloads.`,
      evidence: `${primaryFormat} + ${embedded.join(', ')}`,
    };
  }

  return null;
}

// ── Image scanner ───────────────────────────────────────────

function scanImage(filePath: string, buf: Buffer, textBytes: number): XRayFinding[] {
  const findings: XRayFinding[] = [];
  const ext = path.extname(filePath).toLowerCase();

  // Check for appended data after EOI marker
  if (ext === '.jpg' || ext === '.jpeg') {
    const eoiIndex = buf.lastIndexOf(JPEG_EOI);
    if (eoiIndex >= 0 && eoiIndex < buf.length - 2) {
      const trailing = buf.length - eoiIndex - 2;
      if (trailing > 16) {
        findings.push({
          severity: 'high',
          category: 'steganography',
          title: 'Data appended after JPEG EOI marker',
          description: `${trailing} bytes found after the JPEG End-of-Image marker — may contain hidden payloads.`,
          file: filePath,
          evidence: `${trailing} trailing bytes after EOI at offset ${eoiIndex}`,
        });
      }
    }
  }

  if (ext === '.png') {
    const iendIndex = buf.lastIndexOf(PNG_IEND);
    if (iendIndex >= 0) {
      // IEND chunk: 4-byte length + 4-byte type + 4-byte CRC = the IEND text is at +4 from chunk start
      // After IEND chunk: iendIndex + 4 (IEND) + 4 (CRC) = iendIndex + 8
      const afterIend = iendIndex + 8;
      if (afterIend < buf.length) {
        const trailing = buf.length - afterIend;
        if (trailing > 16) {
          findings.push({
            severity: 'high',
            category: 'steganography',
            title: 'Data appended after PNG IEND chunk',
            description: `${trailing} bytes found after the PNG IEND marker — may contain hidden payloads.`,
            file: filePath,
            evidence: `${trailing} trailing bytes after IEND at offset ${iendIndex}`,
          });
        }
      }
    }
  }

  if (ext === '.gif') {
    const lastByte = buf[buf.length - 1];
    if (lastByte !== GIF_TRAILER) {
      // Find the trailer
      const trailerIndex = buf.lastIndexOf(GIF_TRAILER);
      if (trailerIndex >= 0 && trailerIndex < buf.length - 1) {
        const trailing = buf.length - trailerIndex - 1;
        if (trailing > 16) {
          findings.push({
            severity: 'high',
            category: 'steganography',
            title: 'Data appended after GIF trailer',
            description: `${trailing} bytes found after the GIF trailer byte — may contain hidden payloads.`,
            file: filePath,
            evidence: `${trailing} trailing bytes after GIF trailer`,
          });
        }
      }
    }
  }

  // Check EXIF/metadata chunks for text with AI directives
  // Look for readable text in the binary that matches AI directive patterns
  const textChunks = extractTextFromBinary(buf.subarray(0, textBytes));
  if (textChunks) {
    const metaFindings = detectPatterns(textChunks, filePath);
    for (const f of metaFindings) {
      if (f.category === 'ai-directive' || f.category === 'metadata-exploit') {
        f.description = `Image metadata contains: ${f.description}`;
        findings.push(f);
      }
    }
  }

  return findings;
}

/**
 * Extract readable ASCII text sequences from a binary buffer.
 * Returns concatenated text chunks >= 8 chars for pattern scanning.
 */
function extractTextFromBinary(buf: Buffer): string | null {
  const chunks: string[] = [];
  let start = 0;

  for (let i = 0; i <= buf.length; i++) {
    // Printable ASCII range
    if (i < buf.length && buf[i] >= 0x20 && buf[i] <= 0x7e) continue;
    if (i - start >= 8) chunks.push(buf.toString('latin1', start, i));
    start = i + 1;
  }

  return chunks.length > 0 ? chunks.join('\n') : null;
}

// ── JSON scanner ────────────────────────────────────────────

function scanJson(filePath: string, content: string): XRayFinding[] {
  const findings: XRayFinding[] = [];

  // Run pattern detection for metadata injection, postinstall hooks, etc.
  findings.push(...detectPatterns(content, filePath));

  // Check for suspicious scripts in package.json
  const basename = path.basename(filePath);
  if (basename === 'package.json') {
    try {
      const pkg = JSON.parse(content);
      const scripts = pkg.scripts || {};

      for (const hook of ['preinstall', 'install', 'postinstall', 'preuninstall', 'postuninstall']) {
        if (scripts[hook]) {
          const val = scripts[hook];
          if (/curl|wget|node\s+-e|bash\s+-c|powershell|https?:\/\/|eval|exec/i.test(val)) {
            findings.push({
              severity: 'high',
              category: 'persistence-hook',
              title: `Suspicious ${hook} script`,
              description: `package.json "${hook}" script executes potentially dangerous commands.`,
              file: filePath,
              evidence: val.slice(0, 120),
            });
          }
        }
      }
    } catch {
      // Not valid JSON — just rely on pattern detection
    }
  }

  return findings;
}

// ── Text scanner ────────────────────────────────────────────

/** Scan one reading of a file as text. */
function scanText(filePath: string, ext: string, content: string): XRayFinding[] {
  const findings = JSON_EXTENSIONS.has(ext) ? scanJson(filePath, content) : detectPatterns(content, filePath);
  const zw = hasZeroWidthUnicode(content);
  if (zw) findings.push({ ...zw, file: filePath });
  return findings;
}

function scanPolyglot(filePath: string, buf: Buffer): XRayFinding[] {
  const polyglot = checkPolyglot(buf);
  return polyglot ? [{ ...polyglot, file: filePath }] : [];
}

/** Each check once: two readings of a file can match the same one. */
function uniqueByTitle(findings: XRayFinding[]): XRayFinding[] {
  const seen = new Set<string>();
  return findings.filter((f) => !seen.has(f.title) && seen.add(f.title));
}

/**
 * The content checks. An image gets the image checks, text the text checks and
 * other data the signature check. In a skill or plugin every reading of the
 * file is scanned as text as well, except for a real image: that one stays at
 * the image checks, over its whole length.
 */
function scanContent(filePath: string, ext: string, buf: Buffer, inSkill: boolean): XRayFinding[] {
  const isImage = IMAGE_EXTENSIONS.has(ext);
  const isText = !isImage && (JSON_EXTENSIONS.has(ext) || CODE_EXTENSIONS.has(ext) || looksLikeText(buf));
  const findings: XRayFinding[] = [];
  if (isImage) findings.push(...scanImage(filePath, buf, inSkill ? buf.length : IMAGE_TEXT_BYTES));
  if (!isText) findings.push(...scanPolyglot(filePath, buf));
  if (!inSkill) return isText ? scanText(filePath, ext, buf.toString('utf-8')) : findings;

  if (isImage && hasImageSignature(buf, ext) && !looksLikeText(buf)) return findings;
  const [utf8, utf16] = textViews(buf).reverse();
  // In data that is not text, a few bytes can happen to form one invisible letter.
  const scanView = (view: string, byChance: boolean): XRayFinding[] =>
    scanText(filePath, ext, view).filter((f) => !byChance || f.category !== 'unicode-trick');
  if (utf16 !== undefined) findings.push(...scanView(utf16, !isUtf8(buf) && !isWellFormed(utf16)));
  findings.push(...scanView(utf8, !isText && !isUtf8(buf)));
  return uniqueByTitle(findings);
}

/** Deep mode (Pro feature), for code and JSON: other data always looks packed. */
function scanDeep(filePath: string, isCode: boolean, content: string): XRayFinding[] {
  const findings: XRayFinding[] = [];

  // Entropy analysis — detect packed/obfuscated code
  const entropy = isCode ? shannonEntropy(content) : 0;
  if (entropy > 5.5) {
    findings.push({
      category: 'obfuscation',
      title: `High entropy code (${entropy.toFixed(2)} bits/char)`,
      description: 'File may contain obfuscated or packed code',
      severity: 'medium',
      file: filePath,
    });
  }

  // Long single-line detection
  const lines = content.split('\n');
  const longLines = lines.filter(l => l.length > 2000);
  if (longLines.length > 0 && lines.length < 10) {
    findings.push({
      category: 'obfuscation',
      title: `Minified/packed code (${longLines.length} lines over 2000 chars)`,
      description: 'File appears to contain minified or packed code which may hide malicious content',
      severity: 'low',
      file: filePath,
    });
  }
  return findings;
}

// ── Public API ──────────────────────────────────────────────

export interface FileScanOptions {
  /** The file belongs to a skill or plugin, so all of its content counts. */
  inSkill?: boolean;
}

export interface FileScan {
  /** Findings from the name, and from the content when it was scanned. */
  findings: XRayFinding[];
  /** Whether the content was read and checked. */
  scanned: boolean;
  /**
   * What is missing: why the content was not scanned, 'absent' when the file is
   * gone, or 'not-text' when it was scanned but text checks cannot judge it.
   */
  reason?: XRaySkipReason | 'absent';
  /** The error behind it, when `scanFile` should throw it. */
  error?: unknown;
}

/** Code, JSON and images: a file of these that cannot be read fails `xray --ci`. */
export function isSourceFile(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  return CODE_EXTENSIONS.has(ext) || JSON_EXTENSIONS.has(ext) || IMAGE_EXTENSIONS.has(ext);
}

/** Only a missing file counts as absent; any other error means unreadable. */
export function skipReasonFor(err: unknown): 'absent' | 'unreadable' {
  return (err as NodeJS.ErrnoException | null)?.code === 'ENOENT' ? 'absent' : 'unreadable';
}

/**
 * Scan a single file for X-Ray findings.
 *
 * A file it cannot scan yields only its name's findings, so callers that report
 * a verdict use `scanFileWithStatus`, which also says that and why.
 *
 * @param filePath - Absolute or relative path to the file
 * @param deep - If true, performs deeper analysis (Pro feature)
 */
export async function scanFile(filePath: string, deep: boolean, options?: FileScanOptions): Promise<XRayFinding[]> {
  const scan = await scanFileWithStatus(filePath, deep, options);
  if (scan.error) throw scan.error;
  return scan.findings;
}

/** `scanFile` that never throws on a read error and says when the content was not scanned. */
export async function scanFileWithStatus(
  filePath: string, deep: boolean, { inSkill = false }: FileScanOptions = {},
): Promise<FileScan> {
  const ext = path.extname(filePath).toLowerCase();
  const isCode = CODE_EXTENSIONS.has(ext);
  const isJson = JSON_EXTENSIONS.has(ext);

  // Check filename for AI directives
  const findings = detectFilenameDirectives(path.basename(filePath));

  // Check file exists and size
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch (err) {
    return { findings, scanned: false, reason: skipReasonFor(err) };
  }

  if (!stat.isFile()) return { findings, scanned: false, reason: 'unreadable' };
  if (stat.size > MAX_FILE_SIZE) return { findings, scanned: false, reason: 'too-large' };

  // Read the file body ONCE; every check below works on this buffer.
  let buf: Buffer;
  try {
    buf = fs.readFileSync(filePath);
  } catch (err) {
    const error = isSourceFile(filePath) ? err : undefined;
    return { findings, scanned: false, reason: skipReasonFor(err), error };
  }

  try {
    findings.push(...scanContent(filePath, ext, buf, inSkill));
    if (deep && (isCode || isJson)) findings.push(...scanDeep(filePath, isCode, buf.toString('utf-8')));
  } catch (error) {
    // A check that fails says nothing about the file.
    return { findings, scanned: false, reason: 'unreadable', error };
  }

  return { findings, scanned: true, reason: inSkill && !canBeJudged(filePath, buf) ? 'not-text' : undefined };
}

/** Shannon entropy of a string (bits per character). Higher = more random/compressed. */
function shannonEntropy(str: string): number {
  if (str.length === 0) return 0;
  const freq = new Map<number, number>();
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    freq.set(c, (freq.get(c) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
