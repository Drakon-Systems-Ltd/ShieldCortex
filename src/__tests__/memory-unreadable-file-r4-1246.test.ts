/**
 * #1246 round 4 (Sol r3 B1): a memory file that is discovered but cannot be
 * read is a coverage gap, not a clean scan. Both scan entry points (the CLI
 * audit with its terminal/Markdown reports, and the detailed/API scan) carry
 * it into the path-free coverage result, and "scanned" counts files actually
 * read. A file that is simply not there stays silent.
 *
 * Mode 000 denies reads only on POSIX and not to root, so those tests skip on
 * win32 and as root.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { tmpdir } from 'os';
import {
  MEMORY_FILE_UNREADABLE_REASON,
  scanMemories,
  scanMemoryFilesDetailed,
} from '../audit/memory-scanner.js';
import { formatMarkdownReport, formatTerminalReport } from '../audit/report-formatter.js';
import { calculateGrade, isMemoryDiscoveryGapFinding } from '../audit/types.js';
import type { AuditReport, AuditSeverity, ScannerResult } from '../audit/types.js';
import { closeDatabase, initDatabase } from '../database/init.js';

const ENV_KEYS = [
  'HOME', 'USERPROFILE',
  'OPENCLAW_HOME', 'OPENCLAW_STATE_DIR', 'OPENCLAW_CONFIG_PATH', 'OPENCLAW_PROFILE',
  'OPENCLAW_TEST_FAST', 'CLAWDBOT_STATE_DIR', 'CLAWDBOT_CONFIG_PATH', 'HERMES_HOME',
] as const;

const chmodDenies = process.platform !== 'win32' && !(typeof process.getuid === 'function' && process.getuid() === 0);
const posixIt = chmodDenies ? it : it.skip;

// eslint-disable-next-line no-control-regex
const strip = (text: string) => text.replace(/\x1b\[[0-9;]*m/g, '');

function reportOf(scanner: ScannerResult): AuditReport {
  const bySeverity: Record<AuditSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of scanner.findings) bySeverity[f.severity] += 1;
  return {
    grade: calculateGrade(bySeverity),
    totalFindings: scanner.findings.length,
    bySeverity,
    scanners: [scanner],
    findings: scanner.findings,
    durationMs: 1,
    timestamp: '2026-12-09T00:00:00.000Z',
    version: 'test',
  };
}

describe('#1246 r4: unreadable memory files are a coverage gap', () => {
  let root: string;
  let home: string;
  let cwd: string;
  const savedEnv: Partial<Record<(typeof ENV_KEYS)[number], string | undefined>> = {};
  const locked: string[] = [];

  beforeEach(() => {
    for (const key of ENV_KEYS) {
      savedEnv[key] = process.env[key];
      if (key !== 'HOME' && key !== 'USERPROFILE') delete process.env[key];
    }
    root = mkdtempSync(join(tmpdir(), 'shieldcortex-unreadable-r4-1246-'));
    home = join(root, 'home');
    cwd = join(root, 'project');
    mkdirSync(home, { recursive: true });
    mkdirSync(cwd, { recursive: true });
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    initDatabase(':memory:');
    consoleError.mockRestore();
  });

  afterEach(() => {
    for (const p of locked.splice(0)) chmodSync(p, 0o644);
    closeDatabase();
    for (const key of ENV_KEYS) {
      if (savedEnv[key] === undefined) delete process.env[key];
      else process.env[key] = savedEnv[key];
    }
    rmSync(root, { recursive: true, force: true });
  });

  const write = (p: string, content: string) => {
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  };
  const lock = (p: string) => {
    chmodSync(p, 0o000);
    locked.push(p);
  };

  const OPENCLAW = () => join(home, '.openclaw', 'workspace', 'MEMORY.md');
  const HERMES = () => join(home, '.hermes', 'memories', 'MEMORY.md');
  const READABLE = () => join(home, '.hermes', 'USER.md');

  posixIt('detailed/API scan: unreadable files add the path-free reason and no record', () => {
    write(OPENCLAW(), 'Daily note.');
    write(HERMES(), 'Hermes note.');
    write(READABLE(), 'User note.');
    lock(OPENCLAW());
    lock(HERMES());
    const result = scanMemoryFilesDetailed({ homeDir: home, cwd });
    expect(result.files.map((f) => f.path)).toEqual([READABLE()]);
    expect(result.summary.total).toBe(1);
    expect(result.discovery!.incomplete).toContain(MEMORY_FILE_UNREADABLE_REASON);
    expect(result.discovery!.incomplete.filter((r) => r === MEMORY_FILE_UNREADABLE_REASON)).toHaveLength(1);
    for (const reason of result.discovery!.incomplete) expect(reason).not.toContain(root);
  });

  posixIt('CLI audit: unreadable files are not counted as scanned, and both human formats say so', () => {
    write(OPENCLAW(), 'Daily note.');
    write(HERMES(), 'Hermes note.');
    write(READABLE(), 'User note.');
    lock(OPENCLAW());
    lock(HERMES());
    const scanner = scanMemories({ homeDir: home, cwd });
    expect(scanner.itemsScanned).toBe(1);
    const gaps = scanner.findings.filter(isMemoryDiscoveryGapFinding);
    expect(gaps).toHaveLength(1);
    expect(gaps[0].description).toContain(MEMORY_FILE_UNREADABLE_REASON);
    const report = reportOf(scanner);
    const terminal = strip(formatTerminalReport(report));
    expect(terminal).toContain('Coverage');
    expect(terminal).toContain(MEMORY_FILE_UNREADABLE_REASON);
    expect(terminal).not.toContain(root);
    const markdown = formatMarkdownReport(report);
    expect(markdown).toContain('### Coverage');
    expect(markdown).toContain(MEMORY_FILE_UNREADABLE_REASON);
    expect(markdown).not.toContain(root);
  });

  posixIt('CLI audit: when every discovered file is unreadable the scanner is not skipped and scanned nothing', () => {
    write(OPENCLAW(), 'Daily note.');
    lock(OPENCLAW());
    const scanner = scanMemories({ homeDir: home, cwd });
    expect(scanner.skipped).toBeUndefined();
    expect(scanner.itemsScanned).toBe(0);
    expect(scanner.findings.filter(isMemoryDiscoveryGapFinding)).toHaveLength(1);
  });

  it('control: readable files give no reason, and scanned counts them', () => {
    write(OPENCLAW(), 'Daily note.');
    write(HERMES(), 'Hermes note.');
    expect(scanMemoryFilesDetailed({ homeDir: home, cwd }).discovery!.incomplete).toEqual([]);
    const scanner = scanMemories({ homeDir: home, cwd });
    expect(scanner.itemsScanned).toBe(2);
    expect(scanner.findings.filter(isMemoryDiscoveryGapFinding)).toHaveLength(0);
  });

  it('control: a missing file (an empty workspace, a dangling symlink) is silent', () => {
    mkdirSync(join(home, '.openclaw', 'workspace'), { recursive: true });
    mkdirSync(join(home, '.hermes', 'memories'), { recursive: true });
    if (process.platform !== 'win32') symlinkSync(join(root, 'nowhere.md'), HERMES());
    const result = scanMemoryFilesDetailed({ homeDir: home, cwd });
    expect(result.files).toEqual([]);
    expect(result.discovery!.incomplete).toEqual([]);
    const scanner = scanMemories({ homeDir: home, cwd });
    expect(scanner.findings.filter(isMemoryDiscoveryGapFinding)).toHaveLength(0);
  });
});
