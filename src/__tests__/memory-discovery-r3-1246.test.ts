/**
 * #1246 round 3: coverage a human can see, and Hermes homes as Hermes reads them.
 *
 *  - R4: the terminal and Markdown reports show the one path-free coverage
 *    finding (title + plain reasons, no host path, no Next/command line),
 *    and a memory folder under a new root that exists but cannot be read is
 *    reported as incomplete instead of looking empty.
 *  - R5: HERMES_HOME is expanded the way Hermes expands it (expanduser +
 *    expandvars); a value still relative afterwards is reported, not guessed.
 *  - R7: Hermes candidates are bounded; the resolver dedupes in one pass.
 *
 * Every test runs in a temp home (HOME and USERPROFILE), passes homeDir where
 * it can, and clears the OpenClaw/Hermes overrides.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { tmpdir } from 'os';
import { discoverMemoryFilesWithStatus, scanMemories } from '../audit/memory-scanner.js';
import { formatMarkdownReport, formatTerminalReport } from '../audit/report-formatter.js';
import { MEMORY_DISCOVERY_GAP_ID, calculateGrade, isMemoryDiscoveryGapFinding } from '../audit/types.js';
import type { AuditFinding, AuditReport, AuditSeverity } from '../audit/types.js';
import { openClawWorkspacePaths } from '../setup/openclaw-workspaces.js';
import { closeDatabase, initDatabase } from '../database/init.js';

const ENV_KEYS = [
  'HOME', 'USERPROFILE',
  'OPENCLAW_HOME', 'OPENCLAW_STATE_DIR', 'OPENCLAW_CONFIG_PATH', 'OPENCLAW_PROFILE',
  'OPENCLAW_TEST_FAST', 'CLAWDBOT_STATE_DIR', 'CLAWDBOT_CONFIG_PATH', 'HERMES_HOME',
] as const;

const UNREADABLE = /A memory folder could not be read/;
// Mode 000 denies reads only on POSIX, and not to root: skip there (Opus r3 N5).
const chmodDenies = process.platform !== 'win32' && !(typeof process.getuid === 'function' && process.getuid() === 0);

function write(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}

function reportOf(findings: AuditFinding[]): AuditReport {
  const bySeverity: Record<AuditSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) bySeverity[f.severity] += 1;
  return {
    grade: calculateGrade(bySeverity),
    totalFindings: findings.length,
    bySeverity,
    scanners: [{ name: 'Memory Scanner', itemsScanned: 0, findings, durationMs: 1 }],
    findings,
    durationMs: 1,
    timestamp: '2026-12-09T00:00:00.000Z',
    version: 'test',
  };
}

// eslint-disable-next-line no-control-regex
const strip = (text: string) => text.replace(/\x1b\[[0-9;]*m/g, '');

describe('#1246 r3 discovery: coverage, Hermes expansion, bounds', () => {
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
    root = mkdtempSync(join(tmpdir(), 'shieldcortex-discovery-r3-1246-'));
    home = join(root, 'home');
    cwd = join(root, 'project');
    mkdirSync(home, { recursive: true });
    mkdirSync(cwd, { recursive: true });
    process.env.HOME = home;
    process.env.USERPROFILE = home;
  });

  afterEach(() => {
    for (const dir of locked.splice(0)) chmodSync(dir, 0o755);
    closeDatabase();
    for (const key of ENV_KEYS) {
      if (savedEnv[key] === undefined) delete process.env[key];
      else process.env[key] = savedEnv[key];
    }
    rmSync(root, { recursive: true, force: true });
  });

  const status = (maxFiles?: number) =>
    discoverMemoryFilesWithStatus({ homeDir: home, cwd, ...(maxFiles === undefined ? {} : { maxFiles }) });

  const lock = (dir: string) => {
    chmodSync(dir, 0o000);
    locked.push(dir);
  };

  // ── R4: unreadable vs absent ──

  it('absent OpenClaw and Hermes roots are silent', () => {
    expect(status().incomplete).toEqual([]);
  });

  (chmodDenies ? it : it.skip)('an OpenClaw memory/ folder that cannot be read is reported, not treated as empty', () => {
    const memoryDir = join(home, '.openclaw', 'workspace', 'memory');
    write(join(memoryDir, '2026-12-01.md'), 'Daily note.');
    expect(status().files.map((f) => f.path)).toContain(join(memoryDir, '2026-12-01.md'));
    lock(memoryDir);
    const result = status();
    expect(result.files.map((f) => f.path)).not.toContain(join(memoryDir, '2026-12-01.md'));
    expect(result.incomplete.some((r) => UNREADABLE.test(r))).toBe(true);
    for (const r of result.incomplete) expect(r).not.toContain(root);
  });

  (chmodDenies ? it : it.skip)('an OpenClaw workspace folder that cannot be read is reported', () => {
    const ws = join(home, '.openclaw', 'workspace');
    write(join(ws, 'MEMORY.md'), 'Workspace note.');
    lock(ws);
    expect(status().incomplete.some((r) => UNREADABLE.test(r))).toBe(true);
  });

  (chmodDenies ? it : it.skip)('a Hermes profiles/ or memories/ folder that cannot be read is reported', () => {
    const hh = join(home, '.hermes');
    write(join(hh, 'profiles', 'work', 'memories', 'MEMORY.md'), 'Hermes note.');
    lock(join(hh, 'profiles'));
    expect(status().incomplete.some((r) => UNREADABLE.test(r))).toBe(true);
    chmodSync(join(hh, 'profiles'), 0o755);
    write(join(hh, 'memories', 'MEMORY.md'), 'Hermes note.');
    lock(join(hh, 'memories'));
    expect(status().incomplete.some((r) => UNREADABLE.test(r))).toBe(true);
  });

  // ── R4: the coverage finding is visible to humans ──

  it('scanMemories puts the coverage finding in the report and both human formats show it, path-free', () => {
    write(join(home, '.openclaw', 'openclaw.json'), JSON.stringify({ $include: './more.json', agents: { list: [{ id: 'main' }] } }));
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    initDatabase(':memory:');
    consoleError.mockRestore();
    const scanner = scanMemories();
    const gaps = scanner.findings.filter(isMemoryDiscoveryGapFinding);
    expect(gaps).toHaveLength(1);
    expect(gaps[0].matchedText).toBe(MEMORY_DISCOVERY_GAP_ID);

    const report = reportOf(scanner.findings);
    const terminal = strip(formatTerminalReport(report));
    expect(terminal).toContain('Coverage');
    expect(terminal).toContain('Memory scan did not cover every memory file');
    expect(terminal).toContain('$include');
    expect(terminal).not.toContain(root);
    const coverage = terminal.slice(terminal.indexOf('Coverage'));
    expect(coverage).not.toMatch(/Next:|Rule:|Match:|File:/);

    const markdown = formatMarkdownReport(report);
    expect(markdown).toContain('### Coverage');
    expect(markdown).toContain('Memory scan did not cover every memory file');
    expect(markdown).toContain('$include');
    expect(markdown).not.toContain(root);
  });

  it('other INFO findings stay out of the human formats', () => {
    const info: AuditFinding = {
      scanner: 'memory', severity: 'info', title: 'Some other informational note',
      description: 'Not coverage.', matchedText: 'skill:stealth_instruction', filePath: join(root, 'x.md'),
    };
    const report = reportOf([info]);
    expect(strip(formatTerminalReport(report))).not.toContain('Some other informational note');
    expect(formatMarkdownReport(report)).not.toContain('Some other informational note');
  });

  // ── R5: HERMES_HOME the way Hermes reads it ──

  it.each([
    ['~/hermes-alt'],
    ['$HOME/hermes-alt'],
    ['${HOME}/hermes-alt'],
  ])('HERMES_HOME=%s is expanded and scanned', (value) => {
    const target = join(home, 'hermes-alt', 'memories', 'MEMORY.md');
    write(target, 'Hermes note.');
    process.env.HERMES_HOME = value;
    const result = status();
    expect(result.files.map((f) => f.path)).toContain(target);
    expect(result.incomplete).toEqual([]);
  });

  it('a HERMES_HOME still relative after expansion is reported, and ~/.hermes is still scanned', () => {
    const fallback = join(home, '.hermes', 'memories', 'MEMORY.md');
    write(fallback, 'Hermes note.');
    process.env.HERMES_HOME = 'hermes-alt';
    const result = status();
    expect(result.files.map((f) => f.path)).toContain(fallback);
    expect(result.incomplete.some((r) => /HERMES_HOME is not an absolute path/.test(r))).toBe(true);
  });

  it('an unset variable is left as written (Python expandvars), so the value stays relative and is reported', () => {
    process.env.HERMES_HOME = '$SHIELDCORTEX_TEST_UNSET_1246/hermes';
    delete process.env.SHIELDCORTEX_TEST_UNSET_1246;
    expect(status().incomplete.some((r) => /HERMES_HOME is not an absolute path/.test(r))).toBe(true);
  });

  // ── R7: bounds ──

  it('Hermes candidates are bounded and truncation is reported', () => {
    for (let i = 0; i < 30; i += 1) write(join(home, '.hermes', 'profiles', `p${i}`, 'memories', 'MEMORY.md'), `Hermes note ${i}.`);
    const result = status(4);
    expect(result.files).toHaveLength(4);
    expect(result.truncated).toBe(true);
  });

  it('the workspace resolver keeps first-seen order and drops duplicates in one pass', () => {
    const list = [
      ...Array.from({ length: 2000 }, (_, i) => ({ id: `a${i}`, workspace: join(root, 'ws', `w${i % 7}`) })),
    ];
    const { paths } = openClawWorkspacePaths(home, join(home, '.openclaw'), { kind: 'present', value: { agents: { list } } }, Number.MAX_SAFE_INTEGER);
    expect(new Set(paths).size).toBe(paths.length);
    const explicit = paths.filter((p) => p.startsWith(join(root, 'ws')));
    expect(explicit).toEqual(Array.from({ length: 7 }, (_, i) => join(root, 'ws', `w${i}`)));
  });
});
