/**
 * X-Ray NPM Package Inspector
 *
 * Downloads package metadata from registry.npmjs.org, analyses it for risk
 * signals, and optionally scans the tarball contents (Pro/deep scan).
 * Uses only Node.js built-ins (https module) — no new dependencies.
 */

import https from 'https';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { createGunzip } from 'zlib';

import type { XRayFinding, XRayResult } from './types.js';
import { buildScanResult, CoverageRecorder } from './coverage.js';
import { detectPatterns } from './patterns.js';
import { scanFileWithStatus } from './file-scanner.js';
import { planWalk } from './scan-walk.js';
import { isManifestFile } from './skill-root.js';
import { extractTarBuffer, MAX_TARBALL_ENTRIES, type LeftOutEntry } from './tarball.js';

// ── Constants ───────────────────────────────────────────────

/**
 * DoS caps for the deep tarball scan. A hostile package can ship a tiny .tgz
 * that decompresses to gigabytes (a zip/gzip "bomb"), redirect a fetch in an
 * endless loop, or hang a socket open forever. These bounds keep the scanner
 * from OOMing or stalling on adversarial input.
 */
/** Max bytes we will download for a tarball (compressed, on the wire). */
const MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024; // 50 MB
/** Max bytes a tarball may decompress to before we abort (gzip-bomb guard). */
const MAX_DECOMPRESSED_BYTES = 100 * 1024 * 1024; // 100 MB
/** Max HTTP redirect hops to follow before giving up. */
const MAX_REDIRECTS = 5;
/** Per-request network timeout (no response / stalled socket). */
const FETCH_TIMEOUT_MS = 30_000;

/** Popular npm packages for typosquat comparison. */
const POPULAR_PACKAGES = [
  'react', 'express', 'lodash', 'axios', 'chalk', 'commander', 'debug',
  'webpack', 'typescript', 'next', 'vue', 'angular', 'moment', 'request',
  'underscore', 'async', 'bluebird', 'uuid', 'dotenv', 'cors', 'ws',
  'body-parser', 'mongoose', 'yargs', 'inquirer', 'glob', 'rimraf',
  'eslint', 'prettier', 'jest', 'mocha', 'chai', 'sinon', 'nodemon',
  'babel', 'rollup', 'vite', 'esbuild', 'fastify', 'koa', 'hapi',
  'socket.io', 'passport', 'jsonwebtoken', 'bcrypt', 'mysql', 'pg',
  'redis', 'mongodb', 'sequelize', 'prisma', 'graphql', 'apollo',
];

// ── Helpers ─────────────────────────────────────────────────

/**
 * Decide whether another redirect hop may be followed. Returns the remaining
 * budget for the next hop, or `null` when the cap is exhausted. Pure + exported
 * so the redirect bound can be unit-tested without standing up a TLS server.
 */
export function nextRedirectBudget(redirectsLeft: number): number | null {
  if (redirectsLeft <= 0) return null;
  return redirectsLeft - 1;
}

/**
 * Simple HTTPS GET returning the response body as a string.
 *
 * Bounds redirect following (max MAX_REDIRECTS hops) and applies a socket
 * timeout so a hostile / mis-configured registry cannot loop or hang us.
 */
export function httpsGet(url: string, redirectsLeft: number = MAX_REDIRECTS): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'Accept': 'application/json' } }, (res) => {
      if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume(); // drain the redirect response so the socket can be reused/freed
        const budget = nextRedirectBudget(redirectsLeft);
        if (budget === null) {
          reject(new Error(`Too many redirects (>${MAX_REDIRECTS}) for ${url}`));
          return;
        }
        httpsGet(res.headers.location, budget).then(resolve, reject);
        return;
      }
      if (res.statusCode !== 200) {
        reject(new Error(`HTTP ${res.statusCode} for ${url}`));
        res.resume();
        return;
      }
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('end', () => resolve(Buffer.concat(chunks).toString('utf-8')));
      res.on('error', reject);
    });
    req.setTimeout(FETCH_TIMEOUT_MS, () => {
      req.destroy(new Error(`Request timed out after ${FETCH_TIMEOUT_MS}ms for ${url}`));
    });
    req.on('error', reject);
  });
}

/**
 * Download a tarball to a temp file and return the path.
 *
 * Bounds redirect following, applies a socket timeout, and caps the number of
 * downloaded bytes (MAX_DOWNLOAD_BYTES) so an attacker cannot fill the disk or
 * stream forever. The compressed cap is a first line of defence; the
 * decompressed cap in extractTarball is the gzip-bomb guard.
 */
function downloadTarball(url: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const tmpFile = path.join(os.tmpdir(), `shieldcortex-xray-${Date.now()}.tgz`);
    const file = fs.createWriteStream(tmpFile);
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      file.destroy();
      fs.rm(tmpFile, { force: true }, () => reject(err));
    };

    const doGet = (targetUrl: string, redirectsLeft: number) => {
      const req = https.get(targetUrl, (res) => {
        if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          if (redirectsLeft <= 0) {
            fail(new Error(`Too many redirects (>${MAX_REDIRECTS}) downloading tarball`));
            return;
          }
          doGet(res.headers.location, redirectsLeft - 1);
          return;
        }
        if (res.statusCode !== 200) {
          res.resume();
          fail(new Error(`HTTP ${res.statusCode} downloading tarball`));
          return;
        }

        let downloaded = 0;
        res.on('data', (chunk: Buffer) => {
          downloaded += chunk.length;
          if (downloaded > MAX_DOWNLOAD_BYTES) {
            req.destroy();
            fail(new Error(`Tarball exceeds ${MAX_DOWNLOAD_BYTES} byte download cap`));
          }
        });
        res.pipe(file);
        file.on('finish', () => {
          if (settled) return;
          settled = true;
          file.close();
          resolve(tmpFile);
        });
        res.on('error', fail);
      });
      req.setTimeout(FETCH_TIMEOUT_MS, () => {
        req.destroy(new Error(`Tarball download timed out after ${FETCH_TIMEOUT_MS}ms`));
      });
      req.on('error', fail);
    };

    file.on('error', fail);
    doGet(url, MAX_REDIRECTS);
  });
}

/**
 * A minimal readable-stream shape: emits `data` (Buffer), then `end`, or
 * `error`. Lets the decompressed-size guard be unit-tested against a tiny fake
 * stream without producing a real 100 MB tarball.
 */
export interface DecompressStream {
  on(event: 'data', listener: (chunk: Buffer) => void): unknown;
  on(event: 'end', listener: () => void): unknown;
  on(event: 'error', listener: (err: Error) => void): unknown;
  destroy?(err?: Error): unknown;
}

/**
 * Accumulate a decompressed stream into a single Buffer, aborting if the total
 * exceeds `maxBytes`. This is the gzip-bomb guard: a hostile .tgz can be tiny
 * on disk yet decompress to gigabytes, so we cap the INFLATED size, not just
 * the download. Pure (no fs/network) so it can be tested with a fake stream.
 */
export function collectDecompressed(
  stream: DecompressStream,
  maxBytes: number = MAX_DECOMPRESSED_BYTES,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let aborted = false;

    stream.on('data', (chunk: Buffer) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        stream.destroy?.(new Error('aborted: decompressed size cap exceeded'));
        reject(new Error(`Decompressed tarball exceeds ${maxBytes} byte cap (possible gzip bomb)`));
        return;
      }
      chunks.push(chunk);
    });
    stream.on('end', () => {
      if (aborted) return;
      resolve(Buffer.concat(chunks));
    });
    stream.on('error', (err: Error) => {
      if (aborted) return;
      reject(err);
    });
  });
}

/**
 * Extract a .tgz to a temp directory using Node built-ins (zlib + tar parsing).
 * Returns the extracted directory and the entries that were left out.
 *
 * Enforces the decompressed-size cap (gzip-bomb guard) while inflating and the
 * entry-count cap while parsing the tar.
 */
async function extractTarball(tgzPath: string): Promise<{ extractDir: string; leftOut: LeftOutEntry[] }> {
  const extractDir = path.join(os.tmpdir(), `shieldcortex-xray-extract-${Date.now()}`);
  fs.mkdirSync(extractDir, { recursive: true });

  const gunzip = createGunzip();
  const input = fs.createReadStream(tgzPath);
  input.on('error', (err) => gunzip.destroy(err));
  input.pipe(gunzip);

  const tarData = await collectDecompressed(gunzip);
  return { extractDir, leftOut: extractTarBuffer(tarData, extractDir) };
}

/**
 * Levenshtein edit distance between two strings.
 */
function editDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));

  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }

  return dp[m][n];
}

/**
 * Download, extract and scan a package tarball. Follows the directory scan's
 * rule: a package that holds a skill or plugin is scanned in full, any other
 * one leaves out bundled `node_modules` and lists it.
 */
async function scanTarball(url: string): Promise<{
  findings: XRayFinding[];
  filesScanned: number;
  recorder: CoverageRecorder;
}> {
  const tgzPath = await downloadTarball(url);
  try {
    const { extractDir, leftOut } = await extractTarball(tgzPath);
    try {
      const recorder = new CoverageRecorder(extractDir, { relativeManifest: true });
      const files = planWalk(extractDir, {
        skipFolder: (name) => name === 'node_modules',
        excluded: () => false,
        limits: { files: MAX_TARBALL_ENTRIES },
      }, recorder);
      const manifest = files.find((f) => f.manifest)?.manifest
        ?? leftOut.map(({ name }) => path.resolve(extractDir, name)).find(isManifestFile);
      for (const { name, reason } of leftOut) {
        recorder.add(path.resolve(extractDir, name), reason, { manifest });
      }

      const findings: XRayFinding[] = [];
      let filesScanned = 0;
      for (const { file, manifest: owner } of files) {
        const { findings: found, scanned, reason } = await scanFileWithStatus(file, true, { inSkill: !!owner });
        for (const f of found) {
          // Make file paths relative to package
          findings.push({ ...f, file: f.file && path.relative(extractDir, path.resolve(extractDir, f.file)) });
        }
        if (scanned) filesScanned++;
        if (reason) recorder.add(file, reason === 'absent' ? 'unreadable' : reason, { manifest: owner });
      }
      return { findings, filesScanned, recorder };
    } finally {
      // Clean up extracted dir
      fs.rmSync(extractDir, { recursive: true, force: true });
    }
  } finally {
    // Clean up tarball
    fs.unlinkSync(tgzPath);
  }
}

// ── Public API ──────────────────────────────────────────────

/**
 * Inspect an npm package for hidden risk.
 *
 * @param packageName - npm package name (e.g. "lodash", "@scope/pkg")
 * @param deep - If true, downloads and scans the tarball (Pro feature)
 */
export async function inspectNpmPackage(packageName: string, deep: boolean = false): Promise<XRayResult> {
  const findings: XRayFinding[] = [];

  // Fetch package metadata
  const encodedName = packageName.startsWith('@')
    ? `@${encodeURIComponent(packageName.slice(1))}`
    : encodeURIComponent(packageName);

  let meta: Record<string, unknown>;
  try {
    const raw = await httpsGet(`https://registry.npmjs.org/${encodedName}`);
    meta = JSON.parse(raw);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    findings.push({
      severity: 'info',
      category: 'dependency-risk',
      title: 'Failed to fetch package metadata',
      description: `Could not fetch metadata from npm registry: ${errMsg}`,
    });
    return buildScanResult({
      target: packageName, deep, findings, filesScanned: 0, recorder: deep ? unscannedTarball() : undefined,
    });
  }

  // Check maintainer count
  const maintainers = meta.maintainers as Array<{ name: string }> | undefined;
  if (maintainers && maintainers.length === 1) {
    findings.push({
      severity: 'low',
      category: 'dependency-risk',
      title: 'Single maintainer',
      description: 'Package has only one maintainer, increasing bus factor risk.',
    });
  }

  // Check publish frequency / time
  const time = meta.time as Record<string, string> | undefined;
  if (time) {
    const versions = Object.keys(time).filter(k => k !== 'created' && k !== 'modified');
    const created = new Date(time.created || '');
    const lastPublish = versions.length > 0 ? new Date(time[versions[versions.length - 1]]) : null;

    // Recently created with very few versions — potential typosquat
    if (lastPublish && versions.length <= 2) {
      const ageMs = Date.now() - created.getTime();
      const ageDays = ageMs / (1000 * 60 * 60 * 24);
      if (ageDays < 30) {
        findings.push({
          severity: 'medium',
          category: 'dependency-risk',
          title: 'Very new package with few versions',
          description: `Package was created ${Math.round(ageDays)} days ago with only ${versions.length} version(s).`,
        });
      }
    }
  }

  // Check latest version metadata
  const distTags = meta['dist-tags'] as Record<string, string> | undefined;
  const latestVersion = distTags?.latest;
  const versions = meta.versions as Record<string, Record<string, unknown>> | undefined;
  const latestMeta = latestVersion && versions ? versions[latestVersion] : null;

  if (latestMeta) {
    // Check scripts
    const scripts = latestMeta.scripts as Record<string, string> | undefined;
    if (scripts) {
      for (const hook of ['preinstall', 'install', 'postinstall']) {
        if (scripts[hook]) {
          const val = scripts[hook];
          findings.push({
            severity: 'medium',
            category: 'persistence-hook',
            title: `Has ${hook} script`,
            description: `Package defines a "${hook}" lifecycle script.`,
            evidence: val.slice(0, 120),
          });

          if (/curl|wget|node\s+-e|bash\s+-c|powershell|https?:\/\/|eval|exec/i.test(val)) {
            findings.push({
              severity: 'high',
              category: 'persistence-hook',
              title: `Suspicious ${hook} script`,
              description: `The "${hook}" script executes potentially dangerous commands.`,
              evidence: val.slice(0, 120),
            });
          }
        }
      }
    }

    // Check description/keywords for AI directives
    const description = latestMeta.description as string | undefined;
    if (description) {
      const descFindings = detectPatterns(JSON.stringify({ description }));
      findings.push(...descFindings);
    }

    const keywords = latestMeta.keywords as string[] | undefined;
    if (keywords) {
      const kwFindings = detectPatterns(JSON.stringify({ keywords }));
      findings.push(...kwFindings);
    }

    // Check dependency count
    const deps = latestMeta.dependencies as Record<string, string> | undefined;
    if (deps && Object.keys(deps).length > 50) {
      findings.push({
        severity: 'low',
        category: 'dependency-risk',
        title: 'High dependency count',
        description: `Package has ${Object.keys(deps).length} direct dependencies, increasing attack surface.`,
      });
    }
  }

  // Typosquatting check
  const baseName = packageName.replace(/^@[^/]+\//, '');
  for (const popular of POPULAR_PACKAGES) {
    if (baseName === popular) break; // It IS the popular package
    const dist = editDistance(baseName, popular);
    if (dist > 0 && dist <= 2) {
      findings.push({
        severity: 'high',
        category: 'dependency-risk',
        title: 'Possible typosquat',
        description: `Package name "${packageName}" is ${dist} edit(s) from popular package "${popular}".`,
        evidence: `edit distance: ${dist}`,
      });
      break;
    }
  }

  // Deep scan: download and scan tarball
  let filesScanned = 0;
  let recorder = deep ? unscannedTarball() : undefined;
  const tarballUrl = (latestMeta?.dist as { tarball?: string } | undefined)?.tarball;
  if (deep && tarballUrl) {
    try {
      const scan = await scanTarball(tarballUrl);
      findings.push(...scan.findings);
      ({ filesScanned, recorder } = scan);
    } catch {
      findings.push({
        severity: 'info',
        category: 'dependency-risk',
        title: 'Tarball scan failed',
        description: 'Could not download or extract the package tarball for deep scanning.',
      });
    }
  }

  return buildScanResult({ target: packageName, deep, findings, filesScanned, recorder });
}

/** Coverage of a deep scan whose tarball was never read. */
function unscannedTarball(): CoverageRecorder {
  const recorder = new CoverageRecorder('.');
  recorder.add('package tarball', 'unreadable');
  return recorder;
}
