/**
 * #1246 round 2: memory discovery budget, completeness status, Hermes roots
 * and filesystem edges.
 *
 * Every test runs in a temp home, passes homeDir explicitly (or points HOME
 * and USERPROFILE at the temp home for scanMemories), and clears the OpenClaw/Hermes env
 * overrides so the real ~/.openclaw and ~/.hermes are never resolved.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { linkSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import {
  discoverMemoryFiles,
  discoverMemoryFilesWithStatus,
  scanMemories,
  scanMemoryFilesDetailed,
} from '../audit/memory-scanner.js';
import { closeDatabase, initDatabase } from '../database/init.js';

const ENV_KEYS = [
  'HOME',
  'USERPROFILE',
  'OPENCLAW_HOME',
  'OPENCLAW_STATE_DIR',
  'OPENCLAW_CONFIG_PATH',
  'OPENCLAW_PROFILE',
  'OPENCLAW_TEST_FAST',
  'CLAWDBOT_STATE_DIR',
  'CLAWDBOT_CONFIG_PATH',
  'HERMES_HOME',
] as const;

function write(path: string, content: string): void {
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, content);
}

/** Write `count` daily notes; note i is i minutes older than note 0 (note 0 newest). */
function seedNotes(dir: string, count: number): string[] {
  const now = Date.now() / 1000;
  const paths: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const p = join(dir, `note-${String(i).padStart(4, '0')}.md`);
    write(p, `Daily note ${i}: the deploy ran.`);
    utimesSync(p, now - i * 60, now - i * 60);
    paths.push(p);
  }
  return paths;
}

describe('#1246 memory discovery: budget, status, Hermes roots, filesystem edges', () => {
  let root: string;
  let home: string;
  let cwd: string;
  const savedEnv: Partial<Record<(typeof ENV_KEYS)[number], string | undefined>> = {};

  beforeEach(() => {
    for (const key of ENV_KEYS) {
      savedEnv[key] = process.env[key];
      if (key !== 'HOME' && key !== 'USERPROFILE') delete process.env[key];
    }
    root = mkdtempSync(join(tmpdir(), 'shieldcortex-discovery-1246-'));
    home = join(root, 'home');
    cwd = join(root, 'project');
    mkdirSync(home, { recursive: true });
    mkdirSync(cwd, { recursive: true });
  });

  afterEach(() => {
    closeDatabase();
    for (const key of ENV_KEYS) {
      if (savedEnv[key] === undefined) delete process.env[key];
      else process.env[key] = savedEnv[key];
    }
    rmSync(root, { recursive: true, force: true });
  });

  const status = (maxFiles?: number) =>
    discoverMemoryFilesWithStatus({ homeDir: home, cwd, ...(maxFiles === undefined ? {} : { maxFiles }) });

  const oc = (...parts: string[]) => join(home, '.openclaw', ...parts);

  // ── Ruling 2: budget ──

  it('250 daily notes + Claude project memory + cwd CLAUDE.md: Claude and cwd scanned, newest notes first, truncated', () => {
    const notes = seedNotes(oc('workspace', 'memory'), 250);
    const claude = join(home, '.claude', 'projects', '-home-dev-app', 'memory', 'MEMORY.md');
    const project = join(cwd, 'CLAUDE.md');
    write(claude, 'Claude project memory note.');
    write(project, 'Project rules.');

    const result = status();
    const paths = result.files.map((f) => f.path);
    expect(result.files).toHaveLength(200);
    expect(paths).toContain(claude);
    expect(paths).toContain(project);
    expect(result.truncated).toBe(true);

    const scannedNotes = notes.filter((p) => paths.includes(p));
    expect(scannedNotes).toHaveLength(198);
    // Newest first: the 198 newest notes are the ones taken.
    expect(scannedNotes).toEqual(notes.slice(0, 198));
  });

  it('300 daily notes and nothing else: 200 scanned, newest first, truncated', () => {
    const notes = seedNotes(oc('workspace', 'memory'), 300);
    const result = status();
    expect(result.files).toHaveLength(200);
    expect(result.files.map((f) => f.path).sort()).toEqual(notes.slice(0, 200).sort());
    expect(result.truncated).toBe(true);
  });

  it('under the cap: nothing truncated, nothing incomplete', () => {
    seedNotes(oc('workspace', 'memory'), 10);
    write(join(cwd, 'CLAUDE.md'), 'Project rules.');
    const result = status();
    expect(result.files).toHaveLength(11);
    expect(result.truncated).toBe(false);
    expect(result.incomplete).toEqual([]);
  });

  it('discoverMemoryFiles returns exactly the files of discoverMemoryFilesWithStatus', () => {
    seedNotes(oc('workspace', 'memory'), 5);
    expect(discoverMemoryFiles({ homeDir: home, cwd })).toEqual(status().files);
  });

  // ── Ruling 2: workspace cap ──

  const explicitWorkspaces = (n: number): string[] => {
    const list = Array.from({ length: n }, (_, i) => ({ id: `agent${i}`, workspace: join(root, 'ws', `w${i}`) }));
    write(oc('openclaw.json'), JSON.stringify({ agents: { list } }));
    const memories = list.map((a) => join(a.workspace, 'MEMORY.md'));
    for (const m of memories) write(m, 'Workspace note.');
    return memories;
  };

  it('17 explicit workspaces with one MEMORY.md each: all 17 found', () => {
    const memories = explicitWorkspaces(17);
    const result = status();
    const paths = result.files.map((f) => f.path);
    for (const m of memories) expect(paths).toContain(m);
    expect(result.incomplete).toEqual([]);
  });

  it('70 explicit workspaces: the first 64 workspaces are scanned and an incomplete reason says so', () => {
    const memories = explicitWorkspaces(70);
    const result = status();
    const paths = new Set(result.files.map((f) => f.path));
    // The cap counts resolved workspaces: the stock ~/.openclaw/workspace is
    // the first of the 64, so 63 of the explicit ones fit.
    expect(memories.filter((m) => paths.has(m))).toEqual(memories.slice(0, 63));
    expect(result.incomplete.some((r) => /More than 64 OpenClaw workspaces/.test(r))).toBe(true);
  });

  // ── Ruling 2: incomplete reasons ──

  it.each([
    ['unparseable config', '{ agents: not json', /could not be parsed/],
    ['config that is not an object', '[1, 2, 3]', /not a JSON object/],
    ['$include config', JSON.stringify({ $include: './more.json', agents: { list: [{ id: 'main' }] } }), /\$include/],
    ['unresolvable workspace value', JSON.stringify({ agents: { defaults: { workspace: 'relative/ws' } } }), /could not be resolved/],
  ])('reports %s as incomplete and still scans the stock workspace', (_name, text, reason) => {
    write(oc('openclaw.json'), text);
    const stock = oc('workspace', 'MEMORY.md');
    write(stock, 'Workspace note.');
    const result = status();
    expect(result.files.map((f) => f.path)).toContain(stock);
    expect(result.incomplete.some((r) => reason.test(r))).toBe(true);
  });

  it('reports a config over the 1 MB read limit', () => {
    write(oc('openclaw.json'), `{"pad":"${'x'.repeat(1024 * 1024 + 16)}"}`);
    const result = status();
    expect(result.incomplete.some((r) => /1 MB read limit/.test(r))).toBe(true);
  });

  it('reports a legacy config candidate (reported, not read)', () => {
    write(oc('clawdbot.json'), JSON.stringify({ agents: { list: [{ id: 'x', workspace: join(root, 'legacy-ws') }] } }));
    write(join(root, 'legacy-ws', 'MEMORY.md'), 'Legacy workspace note.');
    const result = status();
    expect(result.incomplete.some((r) => /legacy config file/.test(r))).toBe(true);
    expect(result.files.map((f) => f.path)).not.toContain(join(root, 'legacy-ws', 'MEMORY.md'));
  });

  it.each([
    ['OPENCLAW_STATE_DIR', 'relative/state', /state directory/],
    ['OPENCLAW_CONFIG_PATH', '~someone/oc.json', /config path override/],
  ])('reports an unresolvable %s', (key, value, reason) => {
    process.env[key] = value;
    const result = status();
    expect(result.incomplete.some((r) => reason.test(r))).toBe(true);
  });

  // #1246 (Sol r4): an explicit override that names a missing file is not the
  // same as an absent default config, and is reported (without its path).
  it.each(['OPENCLAW_CONFIG_PATH', 'CLAWDBOT_CONFIG_PATH'])('reports an explicit %s that names a missing file, without the path', (key) => {
    write(oc('workspace', 'MEMORY.md'), 'Stock workspace note.');
    const missing = join(root, 'elsewhere', 'chosen-openclaw.json');
    process.env[key] = missing;
    const result = status();
    const reason = result.incomplete.find((r) => /configured OpenClaw config file .* was not found/.test(r));
    expect(reason).toBeDefined();
    expect(reason).not.toContain(missing);
    expect(reason).not.toContain(root);
    expect(result.files.map((f) => f.path)).toContain(oc('workspace', 'MEMORY.md'));
  });

  it('control: an absent DEFAULT config is silent', () => {
    write(oc('workspace', 'MEMORY.md'), 'Stock workspace note.');
    const result = status();
    expect(result.incomplete).toEqual([]);
    expect(result.files.map((f) => f.path)).toContain(oc('workspace', 'MEMORY.md'));
  });

  it('control: an explicit override that exists is read whatever its filename', () => {
    const chosen = join(root, 'elsewhere', 'any-name.conf');
    write(chosen, JSON.stringify({ agents: { list: [{ id: 'x', workspace: join(root, 'chosen-ws') }] } }));
    write(join(root, 'chosen-ws', 'MEMORY.md'), 'Chosen workspace note.');
    process.env.OPENCLAW_CONFIG_PATH = chosen;
    const result = status();
    expect(result.incomplete).toEqual([]);
    expect(result.files.map((f) => f.path)).toContain(join(root, 'chosen-ws', 'MEMORY.md'));
  });

  it('incomplete reasons never name a host path', () => {
    write(oc('openclaw.json'), '{ agents: not json');
    process.env.OPENCLAW_STATE_DIR = 'relative/state';
    const result = status();
    expect(result.incomplete.length).toBeGreaterThan(0);
    for (const r of result.incomplete) {
      expect(r).not.toContain(root);
      expect(r).not.toContain(home);
    }
  });

  it('scanMemoryFilesDetailed carries the discovery status', () => {
    write(oc('openclaw.json'), '{ agents: not json');
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    initDatabase(':memory:');
    consoleError.mockRestore();
    const result = scanMemoryFilesDetailed({ homeDir: home, cwd });
    expect(result.discovery?.truncated).toBe(false);
    expect(result.discovery?.incomplete.some((r) => /could not be parsed/.test(r))).toBe(true);
  });

  it('scanMemories adds one path-free info finding when discovery is incomplete', () => {
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    write(oc('openclaw.json'), '{ agents: not json');
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    initDatabase(':memory:');
    consoleError.mockRestore();
    const result = scanMemories();
    const gaps = result.findings.filter((f) => f.matchedText === 'audit:memory_discovery_incomplete');
    expect(gaps).toHaveLength(1);
    expect(gaps[0].severity).toBe('info');
    expect(gaps[0].filePath).toBeUndefined();
    expect(gaps[0].description).toMatch(/could not be parsed/);
    expect(gaps[0].description).not.toContain(root);
  });

  it('scanMemories adds no gap finding when discovery is complete', () => {
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    write(oc('workspace', 'MEMORY.md'), 'Workspace note.');
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    initDatabase(':memory:');
    consoleError.mockRestore();
    const result = scanMemories();
    expect(result.findings.filter((f) => f.matchedText === 'audit:memory_discovery_incomplete')).toEqual([]);
  });

  // ── Ruling 3: Hermes roots ──

  it('HERMES_HOME=<home>/.hermes/profiles/work: root, work and other profiles all found', () => {
    const hh = join(home, '.hermes');
    process.env.HERMES_HOME = join(hh, 'profiles', 'work');
    const wanted = [
      join(hh, 'memories', 'MEMORY.md'),
      join(hh, 'profiles', 'work', 'memories', 'MEMORY.md'),
      join(hh, 'profiles', 'other', 'memories', 'MEMORY.md'),
    ];
    for (const p of wanted) write(p, 'Hermes note.');
    const paths = status().files.map((f) => f.path);
    for (const p of wanted) expect(paths).toContain(p);
  });

  it('HERMES_HOME=<elsewhere>/profiles/work: the root above it and ~/.hermes are both found', () => {
    const other = join(root, 'hermes-root');
    process.env.HERMES_HOME = join(other, 'profiles', 'work');
    const wanted = [
      join(other, 'memories', 'MEMORY.md'),
      join(other, 'profiles', 'work', 'memories', 'MEMORY.md'),
      join(home, '.hermes', 'memories', 'MEMORY.md'),
    ];
    for (const p of wanted) write(p, 'Hermes note.');
    const paths = status().files.map((f) => f.path);
    for (const p of wanted) expect(paths).toContain(p);
  });

  it('scans <hermes home>/MEMORY.md and USER.md', () => {
    const wanted = [join(home, '.hermes', 'MEMORY.md'), join(home, '.hermes', 'USER.md')];
    for (const p of wanted) write(p, 'Hermes note.');
    const byPath = new Map(status().files.map((f) => [f.path, f.source]));
    for (const p of wanted) expect(byPath.get(p)).toBe('Hermes memory');
  });

  // ── Ruling 4: filesystem edges ──

  it('follows a symlinked workspace root', () => {
    const real = join(root, 'real-ws');
    write(join(real, 'MEMORY.md'), 'Workspace note.');
    write(join(real, 'memory', 'day.md'), 'Daily note.');
    mkdirSync(oc(), { recursive: true });
    symlinkSync(real, oc('workspace'), 'dir');
    const paths = status().files.map((f) => f.path);
    expect(paths).toContain(oc('workspace', 'MEMORY.md'));
    expect(paths).toContain(oc('workspace', 'memory', 'day.md'));
  });

  it('skips a symlinked file inside memory/ (disclosed limitation)', () => {
    const target = join(root, 'outside', 'linked.md');
    write(target, 'Linked note.');
    write(oc('workspace', 'memory', 'plain.md'), 'Daily note.');
    symlinkSync(target, oc('workspace', 'memory', 'linked.md'));
    const paths = status().files.map((f) => f.path);
    expect(paths).toContain(oc('workspace', 'memory', 'plain.md'));
    expect(paths).not.toContain(oc('workspace', 'memory', 'linked.md'));
    expect(paths).not.toContain(target);
  });

  it('scans a hard-linked file once', () => {
    const a = oc('workspace', 'MEMORY.md');
    write(a, 'Workspace note.');
    const b = join(cwd, 'MEMORY.md');
    linkSync(a, b);
    const files = status().files;
    expect(files.filter((f) => f.path === a || f.path === b)).toHaveLength(1);
  });

  it('skips a memory file over the size cap', () => {
    const big = oc('workspace', 'memory', 'big.md');
    const small = oc('workspace', 'memory', 'small.md');
    write(big, 'x'.repeat(1024 * 1024 + 1));
    write(small, 'Daily note.');
    const paths = status().files.map((f) => f.path);
    expect(paths).toContain(small);
    expect(paths).not.toContain(big);
  });
});
