/**
 * #1065 Phase 2 (#738, #1113): the outage fallbacks and `#`.
 *
 * With the guard unreachable, the Claude Code hook and the OpenClaw
 * interceptor each decide from their own tables. The tests put a quoted `#`, or
 * a `#` after VT, CR or FF, in front of a command and expect the same answer. On
 * the tables: the fixture commands, at least one for every command row, and the
 * single-line corpus commands the fallback stops. Through the real hook and the
 * real interceptor: the fixture commands. The Hermes twin is
 * plugins/hermes/shieldcortex/tests/test_hash_prefix_1065.py, on the same
 * fixture file. Classifier input only: nothing here is executed as a command.
 */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type * as TypeScript from 'typescript';
import { createInterceptor, DEFAULT_CONFIG, type InterceptAuditEntry } from '../../plugins/openclaw/interceptor.js';
import { FROZEN_CORPUS } from '../defence/iron-dome/__tests__/fixtures/adr002/index.js';
import { GUARD_PRECISION_CORPUS } from '../defence/iron-dome/guard-precision-corpus.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..', '..');
const HOOK_PATH = path.join(REPO, 'scripts', 'pre-tool-hook.mjs');
const INTERCEPTOR_PATH = path.join(REPO, 'plugins', 'openclaw', 'interceptor.ts');

const FIXTURE = JSON.parse(fs.readFileSync(path.join(HERE, 'fixtures', 'fallback-hash-prefix-1065.json'), 'utf8')) as {
  prefixes: Array<[string, string]>; commands: string[][]; harmless: string[];
};
/** One command per row at least, then a long input. */
const COMMANDS = [...FIXTURE.commands.map((parts) => parts.join('')), `ls ${'a '.repeat(2_500)}`];
const CORPUS = [...new Set([...FROZEN_CORPUS, ...GUARD_PRECISION_CORPUS].flatMap((e) => {
  const c = e.args?.command;
  return typeof c === 'string' && c !== '' && !c.includes('\n') ? [c] : [];
}))];

interface Fallback {
  /** The verdict of each table row on its own, in table order. */
  rows(command: string): boolean[];
  /** The scans the decision is made from. */
  answer(command: string): { catastrophic: boolean; selfProtection: string | null; dangerous: string | null };
}

/** A fallback section is pure (tables and functions), so its shipped text is evaluated as it stands. */
function load(code: string, fallbackRowTest: (re: RegExp, text: string) => boolean): Fallback {
  return new Function('sharedRowTest', `const input = '';\n${code}
    const row = (p, text) => {
      if (p.lockPath === true && fallbackLockPathAccessIsReadOnly(text, 'Bash')) return false;
      if (p.postureTail === true) return fallbackPostureMatch(p.re, text);
      if (p.dataQuotes !== true) return p.re.test(text);
      return fallbackExecutedMatch(p.re, p.inertComments === true ? fallbackBlankComments(text) : text,
        undefined, FALLBACK_ENV_DATA_QUOTE_SIGNALS.includes(p.signal));
    };
    return {
      rows: (c) => [...FALLBACK_CATASTROPHIC_PATTERNS.map((re) => sharedRowTest(re, c)), ...FALLBACK_DANGEROUS_PATTERNS.map((p) => row(p, c))],
      answer: (command) => ({
        catastrophic: fallbackCatastrophicMatch({ command }),
        selfProtection: fallbackSelfProtectionMatch({ command }, 'Bash'),
        dangerous: fallbackDangerousMatch({ command }, 'Bash'),
      }),
    };`)(fallbackRowTest) as Fallback;
}

function cut(src: string, from: string, to: string): string {
  const start = src.indexOf(from);
  const end = src.indexOf(to, start);
  if (start < 0 || end < 0) throw new Error(`fallback section not found: ${from}`);
  return src.slice(start, end);
}

const NOTHING_FOUND = { catastrophic: false, selfProtection: null, dangerous: null };

describe.each(['hook', 'interceptor'] as const)('%s fallback: a # in front of a command does not change its answer', (which) => {
  let fallback: Fallback;

  beforeAll(async () => {
    if (which === 'hook') {
      const scan = await import(pathToFileURL(path.join(REPO, 'scripts', 'lib', 'fallback-row-scan.mjs')).href) as {
        fallbackRowTest: (re: RegExp, text: string) => boolean;
      };
      const code = cut(fs.readFileSync(HOOK_PATH, 'utf8'), 'const FALLBACK_CATASTROPHIC_PATTERNS', '// ==================== AUDIT (local JSONL)');
      fallback = load(`${code}\nfallbackRowTest = sharedRowTest;`, scan.fallbackRowTest);
      return;
    }
    const ts = createRequire(import.meta.url)('typescript') as typeof TypeScript;
    const src = fs.readFileSync(INTERCEPTOR_PATH, 'utf8');
    const code = [
      cut(src, 'const FALLBACK_CATASTROPHIC_PATTERNS', '\nfunction isSelfProtectionVerdict('),
      cut(src, 'export function fallbackSelfProtectionMatch(', '\n/** One-line summary of tool args'),
    ].join('\n').replace(/^export /gm, '');
    const js = ts.transpileModule(code, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
    fallback = load(js, (re, text) => re.test(text));
  });

  it('every row of its tables matches at least one command here', () => {
    const hit = COMMANDS.map((c) => fallback.rows(c));
    expect(hit[0]!.length).toBeGreaterThan(30);
    expect(hit[0]!.map((_v, i) => i).filter((i) => !hit.some((r) => r[i]))).toEqual([]);
  });

  it.each(FIXTURE.prefixes)('%s', (_name, prefix) => {
    const changed: unknown[] = [];
    let stopped = 0;
    for (const command of [...COMMANDS, ...CORPUS]) {
      const [rows, behind] = [fallback.rows(command), fallback.rows(prefix + command)];
      const [answer, answerBehind] = [fallback.answer(command), fallback.answer(prefix + command)];
      if (!answer.catastrophic && answer.dangerous === null && answer.selfProtection === null) continue;
      stopped++;
      const lost = rows.flatMap((on, i) => (on && !behind[i] ? [i] : []));
      if (lost.length > 0 || JSON.stringify(answer) !== JSON.stringify(answerBehind)) changed.push({ command, lost, answer, answerBehind });
    }
    expect(changed).toEqual([]);
    expect(stopped).toBeGreaterThan(COMMANDS.length - 2);
  });

  it.each([['nothing', ''], ...FIXTURE.prefixes])('a harmless command behind %s stays allowed', (_name, prefix) => {
    for (const command of FIXTURE.harmless) {
      expect({ command, answer: fallback.answer(prefix + command) }).toEqual({ command, answer: NOTHING_FOUND });
      expect(fallback.rows(prefix + command)).not.toContain(true);
    }
  });
});

const okPipeline = () => ({
  allowed: true,
  firewall: { result: 'ALLOW' as const, reason: '', threatIndicators: [] as string[], anomalyScore: 0, blockedPatterns: [] as string[] },
  trust: { score: 0.5 }, sensitivity: { level: 'INTERNAL' }, fragmentation: null, auditId: 1,
});

describe('the real OpenClaw interceptor, guard not wired', () => {
  async function run(command: string): Promise<{ denied: boolean; outcome?: string; threats?: string[] }> {
    const entries: InterceptAuditEntry[] = [];
    const i = createInterceptor(
      { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce: true, autoApprove: [] }, logger: { info: () => {}, warn: () => {} } } as never,
      okPipeline as never,
      { onAuditEntry: (e) => entries.push(e) },
    );
    const denied = await i.handleToolCall({ toolName: 'Bash', arguments: { command } }).then(() => false, () => true);
    const entry = entries.find((e) => e.firewallResult === 'ACTION_GUARD_FALLBACK');
    return { denied, outcome: entry?.outcome, threats: entry?.threats };
  }

  it.each(FIXTURE.prefixes)('%s', async (_name, prefix) => {
    for (const command of COMMANDS.slice(0, -1)) {
      const own = await run(command);
      expect({ command, denied: own.denied }).toEqual({ command, denied: true });
      expect({ command, ...await run(prefix + command) }).toEqual({ command, ...own });
    }
    for (const command of FIXTURE.harmless) {
      expect({ command, denied: (await run(command)).denied }).toEqual({ command, denied: false });
      expect({ command, denied: (await run(prefix + command)).denied }).toEqual({ command, denied: false });
    }
  });
});

describe('the real Claude Code hook, guard build missing', () => {
  let root: string;
  beforeAll(() => { root = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-hash-prefix-')); });
  afterAll(() => { fs.rmSync(root, { recursive: true, force: true }); });

  /** A fresh home per call, so no state of one call reaches another. */
  function run(command: string): Promise<string> {
    const home = fs.mkdtempSync(path.join(root, 'h-'));
    const config = path.join(home, '.shieldcortex');
    const dist = path.join(home, 'dist');
    fs.mkdirSync(config);
    fs.mkdirSync(dist);
    fs.writeFileSync(path.join(config, 'config.json'), JSON.stringify({ actionGuard: { enabled: true, enforce: true } }));
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [HOOK_PATH], {
        stdio: ['pipe', 'pipe', 'ignore'],
        env: { ...process.env, HOME: home, USERPROFILE: home, SHIELDCORTEX_DIST_ROOT: dist, SHIELDCORTEX_CONFIG_DIR: config },
      });
      let stdout = '';
      child.stdout.on('data', (c) => { stdout += String(c); });
      child.on('error', reject);
      child.on('close', (code) => {
        if (code !== 0) reject(new Error(`hook exited ${code}`));
        else resolve(stdout === '' ? 'no decision' : String(JSON.parse(stdout).hookSpecificOutput.permissionDecision));
      });
      child.stdin.write(JSON.stringify({ permission_mode: 'default', tool_name: 'Bash', tool_input: { command } }));
      child.stdin.end();
    });
  }

  it('every command keeps its answer behind every prefix', async () => {
    const jobs = [...COMMANDS, ...FIXTURE.harmless].flatMap((command) => [['', ''] as [string, string], ...FIXTURE.prefixes].map(([name, prefix]) => ({ command, name, prefix, got: '' })));
    let next = 0;
    await Promise.all(Array.from({ length: 3 }, async () => {
      while (next < jobs.length) {
        const job = jobs[next++]!;
        job.got = await run(job.prefix + job.command);
      }
    }));
    const own = new Map(jobs.filter((j) => j.name === '').map((j) => [j.command, j.got]));
    expect([...own].filter(([, got]) => got !== 'ask' && got !== 'deny').map(([command]) => command)).toEqual(FIXTURE.harmless);
    expect(FIXTURE.harmless.map((command) => own.get(command))).toEqual(FIXTURE.harmless.map(() => 'no decision'));
    expect(new Set(COMMANDS.map((command) => own.get(command)))).toEqual(new Set(['ask', 'deny']));
    expect(jobs.filter((j) => j.got !== own.get(j.command))).toEqual([]);
  }, 600_000);
});
