/**
 * #1205 — the three repository CLIs are entry files and nothing else; the code
 * behind them lives in libraries under scripts/tooling-lib/ that do nothing
 * when imported.
 *
 *   scripts/lab/audit-report.mjs         ->  scripts/tooling-lib/audit-gate.mjs
 *   scripts/check-docs-contracts.mjs     ->  scripts/tooling-lib/docs-contract-manifest.mjs
 *   scripts/measure-native-contract.mjs  ->  scripts/tooling-lib/native-contract-record.mjs
 *
 * Each entry used to export its helpers AND decide whether to run by comparing
 * `process.argv[1]` with its own `import.meta.url`: one file with two jobs,
 * and the choice between them hung on two spellings of one path agreeing. Now
 * an entry runs whenever it is loaded and exports nothing, and importers load
 * the library instead.
 *
 * Ordinary invocations on benign fixture data only:
 *   1. each library imports with no output and no exit code, its helpers work
 *      on plain inputs, and its assets resolve from the library's own location;
 *   2. each entry, launched the way package.json and CI launch it, exits 0 on a
 *      good input and with its documented error code on a bad one;
 *   3. each entry is a launcher (it imports its library, runs it, exports
 *      nothing, and has no path-identity condition), and the package and CI
 *      commands still name the same entry paths.
 */

import { afterAll, beforeAll, describe, expect, it, jest } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

jest.setTimeout(30_000);

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(HERE, '..', '..');
const repoPath = (...parts: string[]) => join(REPO_ROOT, ...parts);

const AUDIT_ENTRY = 'scripts/lab/audit-report.mjs';
const DOCS_ENTRY = 'scripts/check-docs-contracts.mjs';
const MEASURE_ENTRY = 'scripts/measure-native-contract.mjs';

const AUDIT_LIB = repoPath('scripts', 'tooling-lib', 'audit-gate.mjs');
const DOCS_LIB = repoPath('scripts', 'tooling-lib', 'docs-contract-manifest.mjs');
const MEASURE_LIB = repoPath('scripts', 'tooling-lib', 'native-contract-record.mjs');

const USAGE = 'usage: measure-native-contract.mjs --root <openclaw install root> [--check]\n';

type Waiver = { id: string; advisories: number[]; expires: string };
type Revision = { hostVersion: string; fields: string[] };

const audit = (await import(pathToFileURL(AUDIT_LIB).href)) as {
  WAIVER_FILE: string;
  parseWaivers: (markdown: string) => Waiver[];
  waivedAdvisoryIds: (waivers: Waiver[]) => Set<number>;
  classify: (report: unknown, waived: Set<number>) => { unwaived: Array<{ name: string }>; waived: Array<{ name: string }> };
  auditReportProblems: (report: unknown) => string[];
  runAuditGate: (argv: string[]) => number;
};
const docs = (await import(pathToFileURL(DOCS_LIB).href)) as {
  MANIFEST_NAME: string;
  DEFAULT_CONTRACT_DIR: string;
  checkDocsContracts: (dir: string) => { errors: string[]; files: string[] };
  runDocsContractCheck: (argv: string[]) => number;
};
const measure = (await import(pathToFileURL(MEASURE_LIB).href)) as {
  RECORD_PATH: string;
  USAGE: string;
  parseMeasureArgs: (argv: string[]) => { root: string; check: boolean } | { usageError: string };
  checkRevisionAgainstRecord: (record: unknown, revision: Revision) => { code: number; message: string };
  runMeasureNativeContract: (argv: string[]) => number;
};

/** Every scratch dir this suite makes; removed in afterAll. */
const scratch: string[] = [];
function scratchDir(tag: string): string {
  const dir = mkdtempSync(join(tmpdir(), `sc1205-${tag}-`));
  scratch.push(dir);
  return dir;
}
afterAll(() => {
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Launch an entry with this process's node, from the repository root, as package.json and CI do. */
function runNode(args: string[], env: Record<string, string> = { PATH: '/usr/bin:/bin' }) {
  const res = spawnSync(process.execPath, args, { cwd: REPO_ROOT, encoding: 'utf8', env, timeout: 60_000 });
  return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
}

/** The same path, compared by realpath so a symlinked checkout or tmpdir does not matter. */
function samePath(a: string, b: string): boolean {
  return realpathSync(a) === realpathSync(b);
}

/** Source with comments, blank lines and a shebang removed, one trimmed line per entry. */
function codeLines(file: string): string[] {
  return readFileSync(file, 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('//') && !line.startsWith('#!'));
}

// ── Fixtures (benign data only) ─────────────────────────────────────────────

/** Contract files a docs-contract fixture directory holds, and the manifest listing them. */
function docsFixture(names: string[], manifest: string[] = names): string {
  const dir = scratchDir('docs');
  for (const name of names) writeFileSync(join(dir, name), '');
  writeFileSync(join(dir, 'manifest.txt'), `# fixture\n${manifest.join('\n')}\n`);
  return dir;
}

const record = JSON.parse(readFileSync(repoPath('scripts', 'native-contracts', 'openclaw-sessions-spawn.json'), 'utf8')) as {
  contract: string;
  revisions: Revision[];
};
const NEWEST = record.revisions[record.revisions.length - 1]!;

/** An OpenClaw-shaped install root whose spawn-tool bundle declares exactly `fields`. */
function hostFixture(version: string, fields: string[]): string {
  const root = scratchDir('host');
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'openclaw', version }));
  mkdirSync(join(root, 'dist'));
  const body = fields.map((f) => `\t\t${f}: Type.Optional(Type.String()),`).join('\n');
  writeFileSync(
    join(root, 'dist', 'sessions-spawn-tool-fixture.mjs'),
    `function createSessionsSpawnToolSchema(params) {\n\tconst schema = {\n${body}\n\t};\n\treturn Type.Object(schema);\n}\n`,
  );
  return root;
}

/** A report in the shape npm prints: one node per name, metadata agreeing with the map. */
function auditReport(nodes: Record<string, { severity: string; via: unknown[] }>): string {
  const counts: Record<string, number> = { info: 0, low: 0, moderate: 0, high: 0, critical: 0 };
  for (const node of Object.values(nodes)) counts[node.severity] = (counts[node.severity] ?? 0) + 1;
  return JSON.stringify({
    auditReportVersion: 2,
    vulnerabilities: nodes,
    metadata: { vulnerabilities: { ...counts, total: Object.keys(nodes).length } },
  });
}
const CLEAN_REPORT = auditReport({});

let fakeBin: string;
let npmMarker: string;
beforeAll(() => {
  fakeBin = scratchDir('bin');
  npmMarker = join(fakeBin, 'npm-was-called');
});

/** Put a stand-in `npm` first on PATH: it notes that it ran, prints `stdout`, exits `code`. */
function installFakeNpm(stdout: string, code = 0): Record<string, string> {
  rmSync(npmMarker, { force: true });
  const npm = join(fakeBin, 'npm');
  writeFileSync(
    npm,
    `#!${process.execPath}\n` +
      `process.getBuiltinModule('node:fs').writeFileSync(${JSON.stringify(npmMarker)}, '');\n` +
      `process.stdout.write(${JSON.stringify(stdout)});\n` +
      `process.exitCode = ${code};\n`,
  );
  chmodSync(npm, 0o755);
  const home = scratchDir('home');
  return { PATH: `${fakeBin}:/usr/bin:/bin`, HOME: home, npm_config_cache: join(home, 'npm-cache') };
}

// ── 1. The libraries ────────────────────────────────────────────────────────

describe('#1205 libraries import with no side effects', () => {
  it.each([
    ['audit gate', AUDIT_LIB],
    ['docs-contract manifest', DOCS_LIB],
    ['native-contract record', MEASURE_LIB],
  ])('importing the %s library prints nothing, sets no exit code and runs no npm', (_label, lib) => {
    const env = installFakeNpm(CLEAN_REPORT);
    const probe =
      `await import(${JSON.stringify(pathToFileURL(lib).href)});\n` +
      `if (process.exitCode !== undefined) process.stderr.write('exitCode=' + process.exitCode);\n`;
    const res = runNode(['--input-type=module', '-e', probe], env);
    expect(res).toEqual({ status: 0, stdout: '', stderr: '' });
    expect(existsSync(npmMarker)).toBe(false);
  });

  it('library helpers never decide on their own to run: no process.exit, no process.argv', () => {
    for (const lib of [AUDIT_LIB, DOCS_LIB, MEASURE_LIB]) {
      const code = codeLines(lib).join('\n');
      expect(code).not.toMatch(/process\.exit\s*\(/);
      expect(code).not.toMatch(/process\.argv/);
    }
  });
});

describe('#1205 audit-gate library', () => {
  it('resolves the waiver file from the repository root, wherever the library sits', () => {
    expect(samePath(audit.WAIVER_FILE, repoPath('docs', 'security', 'audit-waivers.md'))).toBe(true);
    expect(Array.isArray(audit.parseWaivers(readFileSync(audit.WAIVER_FILE, 'utf8')))).toBe(true);
  });

  it('reads a fixture waiver and classifies plain reports with it', () => {
    const waivers = audit.parseWaivers(
      '```json audit-waivers\n' +
        JSON.stringify({
          waivers: [{ id: 'FIXTURE-1', advisories: [1001], expires: '2099-12-31', owner: 'test', reason: 'fixture' }],
        }) +
        '\n```\n',
    );
    const waivedIds = audit.waivedAdvisoryIds(waivers);
    expect([...waivedIds]).toEqual([1001]);

    const clean = JSON.parse(CLEAN_REPORT);
    expect(audit.auditReportProblems(clean)).toEqual([]);
    expect(audit.classify(clean, waivedIds).unwaived).toEqual([]);

    const one = JSON.parse(auditReport({ 'fixture-pkg': { severity: 'low', via: [{ source: 1001 }] } }));
    expect(audit.auditReportProblems(one)).toEqual([]);
    expect(audit.classify(one, waivedIds).waived.map((n) => n.name)).toEqual(['fixture-pkg']);
    expect(audit.classify(one, new Set()).unwaived.map((n) => n.name)).toEqual(['fixture-pkg']);
  });

  it('exports the runner the entry calls', () => {
    expect(typeof audit.runAuditGate).toBe('function');
  });
});

describe('#1205 docs-contract manifest library', () => {
  it('resolves its default directory from the library to scripts/docs-contract, which passes', () => {
    expect(samePath(docs.DEFAULT_CONTRACT_DIR, repoPath('scripts', 'docs-contract'))).toBe(true);
    expect(docs.checkDocsContracts(docs.DEFAULT_CONTRACT_DIR).errors).toEqual([]);
  });

  it('accepts a fixture directory that matches its manifest', () => {
    const dir = docsFixture(['alpha-fixture.node-test.mjs', 'beta-fixture.node-test.mjs']);
    expect(docs.checkDocsContracts(dir)).toEqual({
      errors: [],
      files: ['alpha-fixture.node-test.mjs', 'beta-fixture.node-test.mjs'],
    });
  });

  it('reports a fixture contract the manifest does not list', () => {
    const dir = docsFixture(['alpha-fixture.node-test.mjs', 'beta-fixture.node-test.mjs'], ['alpha-fixture.node-test.mjs']);
    expect(docs.checkDocsContracts(dir).errors).toEqual([
      `beta-fixture.node-test.mjs: present but not listed in ${docs.MANIFEST_NAME}`,
    ]);
  });

  it('exports the runner the entry calls', () => {
    expect(typeof docs.runDocsContractCheck).toBe('function');
  });
});

describe('#1205 native-contract record library', () => {
  it('resolves the measurement record from the library to scripts/native-contracts', () => {
    expect(samePath(measure.RECORD_PATH, repoPath('scripts', 'native-contracts', 'openclaw-sessions-spawn.json'))).toBe(true);
    expect(JSON.parse(readFileSync(measure.RECORD_PATH, 'utf8')).contract).toBe('openclaw.sessions_spawn');
    expect(measure.USAGE).toBe(USAGE.trimEnd());
  });

  it('parses the documented arguments and names what is wrong with others', () => {
    expect(measure.parseMeasureArgs(['--root', 'host'])).toEqual({ root: 'host', check: false });
    expect(measure.parseMeasureArgs(['--check', '--root', 'host'])).toEqual({ root: 'host', check: true });
    expect(measure.parseMeasureArgs([])).toEqual({ usageError: '--root is required' });
    expect(measure.parseMeasureArgs(['--root'])).toEqual({ usageError: '--root is required' });
    expect(measure.parseMeasureArgs(['--verbose', '--root', 'host'])).toEqual({ usageError: 'unknown argument --verbose' });
  });

  it('compares a measured revision with a plain record', () => {
    const plain = { revisions: [{ hostVersion: '1.0.0', fields: ['b', 'a'] }] };
    expect(measure.checkRevisionAgainstRecord(plain, { hostVersion: '1.0.0', fields: ['a', 'b'] })).toEqual({
      code: 0,
      message: 'record matches host 1.0.0: 2 declared fields',
    });
    expect(measure.checkRevisionAgainstRecord(plain, { hostVersion: '2.0.0', fields: ['a'] })).toEqual({
      code: 1,
      message: 'no recorded revision for host 2.0.0; measured fields: a',
    });
    expect(measure.checkRevisionAgainstRecord(plain, { hostVersion: '1.0.0', fields: ['a'] })).toEqual({
      code: 1,
      message: 'recorded revision 1.0.0 differs from the install\n  recorded: ["a","b"]\n  measured: ["a"]',
    });
  });

  it('exports the runner the entry calls', () => {
    expect(typeof measure.runMeasureNativeContract).toBe('function');
  });
});

// ── 2. The entries, launched as package.json and CI launch them ─────────────

describe('#1205 scripts/check-docs-contracts.mjs', () => {
  const listed = readFileSync(repoPath('scripts', 'docs-contract', 'manifest.txt'), 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'));

  it('passes the repository contracts with no argument, exactly as the CI step runs it', () => {
    expect(runNode([DOCS_ENTRY])).toEqual({
      status: 0,
      stdout: `docs contracts: ${listed.length} files match manifest.txt\n`,
      stderr: '',
    });
  });

  it('passes a fixture directory named on the command line', () => {
    const dir = docsFixture(['alpha-fixture.node-test.mjs']);
    expect(runNode([DOCS_ENTRY, dir])).toEqual({ status: 0, stdout: 'docs contracts: 1 files match manifest.txt\n', stderr: '' });
  });

  it('exits 1 with one ::error:: line per problem', () => {
    const dir = docsFixture(['alpha-fixture.node-test.mjs'], ['alpha-fixture.node-test.mjs', 'gamma-fixture.node-test.mjs']);
    expect(runNode([DOCS_ENTRY, dir])).toEqual({
      status: 1,
      stdout: '::error::docs-contract: gamma-fixture.node-test.mjs: listed in manifest.txt but not present; CI would not run it\n',
      stderr: '',
    });
  });
});

describe('#1205 scripts/measure-native-contract.mjs', () => {
  it('prints the measured revision of a fixture install', () => {
    const root = hostFixture(NEWEST.hostVersion, NEWEST.fields);
    const res = runNode([MEASURE_ENTRY, '--root', root]);
    expect(res.status).toBe(0);
    expect(res.stderr).toBe('');
    const printed = JSON.parse(res.stdout);
    expect(printed).toMatchObject({
      hostVersion: NEWEST.hostVersion,
      fields: [...NEWEST.fields].sort(),
      evidence: { kind: 'dist-schema', file: 'dist/sessions-spawn-tool-fixture.mjs', script: MEASURE_ENTRY },
    });
  });

  it('--check exits 0 when the repository record carries exactly this revision', () => {
    const root = hostFixture(NEWEST.hostVersion, NEWEST.fields);
    expect(runNode([MEASURE_ENTRY, '--root', root, '--check'])).toEqual({
      status: 0,
      stdout: `record matches host ${NEWEST.hostVersion}: ${NEWEST.fields.length} declared fields\n`,
      stderr: '',
    });
  });

  it('--check exits 1 for a host version the record does not carry', () => {
    const root = hostFixture('0.0.1', ['label', 'task']);
    expect(runNode([MEASURE_ENTRY, '--root', root, '--check'])).toEqual({
      status: 1,
      stdout: '',
      stderr: 'no recorded revision for host 0.0.1; measured fields: label, task\n',
    });
  });

  it('--check exits 1 when the install declares different fields from the record', () => {
    const root = hostFixture(NEWEST.hostVersion, NEWEST.fields.slice(1));
    const res = runNode([MEASURE_ENTRY, '--root', root, '--check']);
    expect(res.status).toBe(1);
    expect(res.stdout).toBe('');
    expect(res.stderr).toMatch(new RegExp(`^recorded revision ${NEWEST.hostVersion.replace(/\./g, '\\.')} differs from the install\n`));
  });

  it('exits 1 naming the problem when the root is not an install', () => {
    const root = scratchDir('empty');
    expect(runNode([MEASURE_ENTRY, '--root', root])).toEqual({
      status: 1,
      stdout: '',
      stderr: `no package.json under ${root}\n`,
    });
  });

  it('exits 2 with the usage line when --root is missing or an argument is unknown', () => {
    expect(runNode([MEASURE_ENTRY])).toEqual({ status: 2, stdout: '', stderr: `--root is required\n${USAGE}` });
    expect(runNode([MEASURE_ENTRY, '--verbose'])).toEqual({ status: 2, stdout: '', stderr: `unknown argument --verbose\n${USAGE}` });
  });
});

describe('#1205 scripts/lab/audit-report.mjs', () => {
  it('passes a clean report and runs npm audit to get it', () => {
    const res = runNode([AUDIT_ENTRY], installFakeNpm(CLEAN_REPORT));
    expect(res.status).toBe(0);
    expect(existsSync(npmMarker)).toBe(true);
    expect(res.stdout).toContain('[audit:release] npm audit --omit=dev\n');
    expect(res.stderr).toBe('[audit:release] PASS — 0 unwaived production advisories (0 waived: none in this tree).\n');
  });

  it('prints the JSON summary with --json', () => {
    const res = runNode([AUDIT_ENTRY, '--json'], installFakeNpm(CLEAN_REPORT));
    expect(res.status).toBe(0);
    expect(JSON.parse(res.stdout)).toMatchObject({ audited: ['--omit=dev'], unwaived: [], pass: true });
  });

  it('exits 1 on an advisory no waiver covers', () => {
    const report = auditReport({ 'fixture-pkg': { severity: 'low', via: [{ source: 1001 }] } });
    const res = runNode([AUDIT_ENTRY], installFakeNpm(report, 1));
    expect(res.status).toBe(1);
    expect(res.stdout).toContain('[audit:release]   UNWAIVED fixture-pkg (low) advisories 1001\n');
    expect(res.stderr).toMatch(/^\[audit:release\] FAIL — 1 unwaived production advisory node\(s\)\./);
  });

  it('exits 2 when npm prints something that is not a report', () => {
    const res = runNode([AUDIT_ENTRY], installFakeNpm('not json', 1));
    expect(res.status).toBe(2);
    expect(res.stdout).toBe('');
    expect(res.stderr).toMatch(/^\[audit:release\] `npm audit --omit=dev --json` produced no JSON \(exit 1\)\./);
  });
});

// ── 3. The entry contract ───────────────────────────────────────────────────

describe('#1205 each entry is a launcher for its library', () => {
  it.each([
    [AUDIT_ENTRY, '../tooling-lib/audit-gate.mjs', 'runAuditGate'],
    [DOCS_ENTRY, './tooling-lib/docs-contract-manifest.mjs', 'runDocsContractCheck'],
    [MEASURE_ENTRY, './tooling-lib/native-contract-record.mjs', 'runMeasureNativeContract'],
  ])('%s imports %s and runs %s on every load, exporting nothing', (entry, lib, runner) => {
    expect(codeLines(repoPath(entry))).toEqual([
      `import { ${runner} } from '${lib}';`,
      `process.exitCode = ${runner}(process.argv.slice(2));`,
    ]);
  });

  it('package.json and CI still launch the same entry paths', () => {
    const pkg = JSON.parse(readFileSync(repoPath('package.json'), 'utf8')) as {
      scripts: Record<string, string>;
      files: string[];
    };
    expect(pkg.scripts['audit:release']).toBe(`node ${AUDIT_ENTRY}`);
    expect(readFileSync(repoPath('.github', 'workflows', 'ci.yml'), 'utf8')).toContain(`node ${DOCS_ENTRY}\n`);
    expect(record.revisions.every((r) => (r as Revision & { evidence: { script: string } }).evidence.script === MEASURE_ENTRY)).toBe(true);
    // Repository tooling, never shipped: neither the entries nor their libraries are in the package.
    expect(pkg.files.filter((f) => /^scripts\/(lab|tooling-lib)\b/.test(f) || f === 'scripts')).toEqual([]);
  });
});
