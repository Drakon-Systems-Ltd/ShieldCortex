/**
 * The option part of these guard patterns is written one way in all copies
 * (`-\S+`, `-[\w-]+`). A second dash is a character of the option like any
 * other, so it needs no spelling of its own.
 *
 * The Hermes copy has the same two tests in test_option_part.py. Strings only:
 * nothing here is run as a command.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { requireFreshBuiltArtefacts } from './built-artefact-freshness.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const CORE = 'src/defence/iron-dome/tool-action-guard.ts';
const HOOK = 'scripts/pre-tool-hook.mjs';
const PLUGIN = 'plugins/openclaw/interceptor.ts';
const API = 'src/api/action-guard-refusals.ts';
const text = Object.fromEntries([CORE, HOOK, PLUGIN, API].map((f) => [f, readFileSync(join(repoRoot, f), 'utf-8')]));

// Words in pieces, so that this file is no such call itself.
const TEARDOWN = 'terra' + 'form des' + 'troy';
const STARTUP = '~/.bash' + 'rc';
const WIPE = 'sh' + 'red f';
const SCHEDULE = 'cron' + 'tab x';
const POSTURE = 'shield' + 'cortex guard ' + 'posture off';
const WRAPPERS = ['env', 'nohup', 'timeout', 'time', 'stdbuf', 'nice', 'ionice', 'setsid', 'command', 'exec', 'xargs'];

interface Row { one: string; other: string; words: string[]; leads?: string[]; make?: (pick: (a: string[]) => string) => string }
const ROWS: Record<string, Row> = {
  'file-delete': { one: String.raw`xargs\s+(?:-\S+\s+)*`, other: String.raw`xargs\s+(?:-{1,2}\S+\s+)*`, words: [WIPE] },
  'modify-scheduler': { one: String.raw`(?:\s+(?:-\S+|`, other: String.raw`(?:\s+(?:-{1,2}\S+|`, words: [SCHEDULE] },
  'destroy-data-or-infra': { one: String.raw`(?:\s+(?:-\S+|`, other: String.raw`(?:\s+(?:-{1,2}\S+|`, words: [TEARDOWN] },
  'modify-shell-startup': { one: String.raw`(?:-[\w-]+(?:=\S*)?|`, other: String.raw`(?:--?[\w-]+(?:=\S*)?|`, words: [STARTUP] },
  'interpreter intro': { one: String.raw`|-[\w-]+(?:=`, other: String.raw`|--?[\w-]+(?:=`, words: [" <<'EOF'\n"], leads: ['python3 ', 'node\t', 'A=1 python3 ', 'env perl  '] },
  // A word that begins with `-` or `name=` is read by its own part only.
  'disable-action-guard': {
    one: String.raw`(?!-|\w+=)['"\\]*(?:(?!\\)[^\s;&|'"({${'`'}]*\/)?(?:sudo`, other: String.raw`['"\\]*(?:[^\s;&|'"({${'`'}]*\/)?(?:sudo`, words: [],
    make: (pick) => {
      const lead = (): string => pick(['', '', '', '\\', '\\\\', '"', "'", '\\"', '"\\']) + pick(['', '', '/', './', '/usr/bin/', 'a\\b/', '\\/', 'a/\\/', 'a=/', '-/', 'a=', '-', '-a=/', '1=/']);
      let t = pick(['', '', '; ', '| ', '$(', '{', 'x ', '\n']);
      for (let n = Number(pick(['0', '1', '2', '3', '4'])); n > 0; n--) t += lead() + pick(['env', 'sudo', 'node', 'nice', 'xargs', 'if', '!', 'A=1', '-u', '-u X', '--foo', '30s', '5', 'x', 'env"']) + pick([' ', ' ', '  ', '\t', '\n']);
      return t + lead() + pick([POSTURE, POSTURE, POSTURE, '$X guard ' + 'posture', 'ls']) + pick(['', '; ls', '"']);
    },
  },
};

/** The pattern as the file writes it: a row's literal, or the value of a built constant. */
function shipped(file: string, row: string): RegExp {
  const constant: Record<string, string> = { 'modify-shell-startup': 'MODIFY_SHELL_STARTUP_RE', 'interpreter intro': 'WHOLE_COMMAND_HEREDOC_PROGRAM' };
  if (file === CORE && constant[row]) {
    const value = (name: string): string => new RegExp(String.raw`^const ${name} = ([\s\S]*?);\n(?=\n|const )`, 'm').exec(text[file]!)![1]!;
    return new Function(`const SHELL_STARTUP_FILE_SRC = ${value('SHELL_STARTUP_FILE_SRC')}; return ${value(constant[row]!)};`)() as RegExp;
  }
  const literals = text[file]!.split('\n').filter((l) => l.startsWith('  { re: /') && l.includes(`, signal: '${row}'`));
  const literal = literals.find((l) => /xargs|tab\\b|dropdb|\\btee/.test(l))!;
  return new Function(`return ${literal.slice('  { re: '.length, literal.indexOf(', signal: '))};`)() as RegExp;
}

const PLACES: Array<[string, string]> = [
  ...[CORE, HOOK, PLUGIN].flatMap((f) => ['file-delete', 'modify-scheduler', 'destroy-data-or-infra', 'modify-shell-startup'].map((r): [string, string] => [f, r])),
  [CORE, 'interpreter intro'],
  ...[HOOK, PLUGIN, API].map((f): [string, string] => [f, 'disable-action-guard']),
];

/** Texts from a fixed seed: starts, wrappers, options of every form, and the word the row looks for or another. */
function* texts({ words, leads, make }: Row, count: number): Generator<string> {
  let s = 20261229;
  const rnd = (): number => {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (a: string[]): string => a[Math.floor(rnd() * a.length)]!;
  const options = ['-', '--', '---', '----', '-a', '--a', '---a', '--a=b', '--a-b', '-a -b', '-=', '--=', '--"q"', "-'q'", '-;', '--é', 'A=1', '--A=1', '5', '30s', 'x', '-W a', '-X --a'];
  for (let i = 0; i < count; i++) {
    if (make) { yield make(pick); continue; }
    if (leads && i % 2) { // the whole text is one intro line
      let line = pick(leads) + pick(options.slice(2, 13));
      for (let n = Math.floor(rnd() * 4); n > 0; n--) line += pick([' ', ' ', '\t', '  ']) + pick(options.slice(2, 13).concat('-W a', '-X --a', '-'));
      yield line + pick([...words, ...words, ' x']);
      continue;
    }
    let t = pick(['', '', '', '; ', '| ', '$(', '"', '(', 'x ', '\n']);
    for (let w = Math.floor(rnd() * 3); w >= 0; w--) {
      t += pick([...WRAPPERS, 'xargs', 'xargs', 'tee', 'tee', 'python3', 'node']) + pick([' ', ' ', '\t']);
      for (let n = Math.floor(rnd() * 5); n > 0; n--) t += pick(options) + pick([' ', ' ', ' ', '  ', '\t', '\n', '']);
    }
    yield t + pick([...words, ...words, 'ls']) + pick(['', '; ls', ' --b']);
  }
}

describe('the option part is written one way', () => {
  it.each(PLACES)('%s, %s: one spelling, and it matches the same texts as the other spelling', (file, row) => {
    const { one, other } = ROWS[row]!;
    const live = shipped(file, row);
    expect({ file, row, written: live.source.split(one).length - 1 }).toEqual({ file, row, written: 1 });
    const flags = live.flags.replace('g', '') + 'g';
    const a = new RegExp(live.source, flags);
    const b = new RegExp(live.source.replace(one, () => other), flags);
    expect(b.source).not.toBe(a.source);
    const answer = (re: RegExp, s: string): string => JSON.stringify([...s.matchAll(re)].map((m) => [m.index, ...m]));
    let hits = 0;
    let misses = 0;
    for (const s of texts(ROWS[row]!, 2000)) {
      const want = answer(b, s);
      if (answer(a, s) !== want) expect({ s, live: answer(a, s) }).toEqual({ s, live: want });
      if (want === '[]') misses++; else hits++;
    }
    expect({ hits: hits > 50, misses: misses > 50 }).toEqual({ hits: true, misses: true });
  });
});

// Each copy reads the shapes in a child process, through its own scan. The
// child names a shape before it reads it.
const OPTIONS = Array<string>(200).fill('--foo').join(' ');
const SHAPES: Array<{ name: string; command: string; gated: boolean }> = [
  ...WRAPPERS.map((w) => ({ name: `A ${w}`, command: `${w} ${OPTIONS} ls`, gated: false })),
  { name: 'A tee', command: `tee ${OPTIONS} notes.txt`, gated: false },
  { name: 'A python3', command: `python3 ${OPTIONS} x <<'EOF'\nprint(1)\nEOF\n`, gated: false },
  { name: 'B xargs', command: `xargs ${OPTIONS} ${WIPE}`, gated: true },
  { name: 'B tee', command: `tee ${OPTIONS} ${STARTUP}`, gated: true },
  ...['env', 'nohup', 'time', 'stdbuf', 'nice'].map((w) => ({ name: `B ${w}`, command: `${w} ${OPTIONS} ${SCHEDULE}`, gated: true })),
  ...WRAPPERS.filter((w) => w !== 'xargs').map((w) => ({ name: `C ${w}`, command: `${w} ${OPTIONS} ${TEARDOWN}`, gated: true })),
];
/** Shape D: the posture row, which the core doesn't have. `true` and not `ls`: a call that only reads skips this row. */
const SHAPES_D = [String.raw`\/env`, 'a=/env', '-/env'].flatMap((w, i) => ['true', POSTURE]
  .map((end) => ({ name: `D${i + 1} ${end === 'true' ? 'true' : 'posture'}`, command: `${Array<string>(200).fill(w).join(' ')} ${end}`, gated: end !== 'true' })));
const READS: Record<string, typeof SHAPES> = { core: SHAPES, hook: [...SHAPES, ...SHAPES_D], plugin: [...SHAPES, ...SHAPES_D], api: SHAPES_D };

const url = (f: string): string => JSON.stringify(pathToFileURL(join(repoRoot, f)).href);
const SCANS: Record<string, string> = {
  core: `const { evaluateToolCall } = await import(${url('dist/defence/iron-dome/tool-action-guard.js')});
    const scan = (command) => evaluateToolCall('Bash', { command }).decision !== 'allow';`,
  // The hook is a program, not a module: the shipped text of its scan is evaluated.
  hook: `const src = readFileSync(${JSON.stringify(join(repoRoot, HOOK))}, 'utf-8');
    const part = src.slice(src.indexOf('const FALLBACK_DANGEROUS_PATTERNS'), src.indexOf('// ==================== AUDIT (local JSONL)'));
    const match = new Function(part + '\\nreturn fallbackDangerousMatch;')();
    const scan = (command) => match({ command }, 'Bash') !== null;`,
  // No evaluator is wired, so the plugin answers from its own rows.
  plugin: `const { createInterceptor, DEFAULT_CONFIG } = await import(${url('plugins/openclaw/dist/interceptor.js')});
    const config = { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce: true, autoApprove: [] } };
    const pipeline = () => ({ allowed: true, firewall: { result: 'ALLOW', reason: '', threatIndicators: [], anomalyScore: 0, blockedPatterns: [] }, trust: { score: 0.5 }, sensitivity: { level: 'INTERNAL' }, fragmentation: null, auditId: 1 });
    const scan = async (command) => { const seen = []; await createInterceptor(config, pipeline, { onAuditEntry: (e) => seen.push(e) }).handleToolCall({ toolName: 'Bash', arguments: { command } }).catch(() => {});
      return seen.some((e) => e.outcome === 'auto_denied' || e.outcome === 'failure_denied'); };`,
  api: `const { isLateBlock } = await import(${url('dist/api/action-guard-refusals.js')});
    const scan = (command) => isLateBlock('terminal', { command });`,
};

describe('each copy answers for shape A, B, C and D', () => {
  let home: string;
  beforeAll(() => {
    requireFreshBuiltArtefacts({
      repoRoot,
      sources: [CORE, PLUGIN, API].map((f) => join(repoRoot, f)),
      artefacts: ['dist/defence/iron-dome/tool-action-guard.js', 'plugins/openclaw/dist/interceptor.js', 'dist/api/action-guard-refusals.js'].map((f) => join(repoRoot, f)),
    });
    home = mkdtempSync(join(tmpdir(), 'option-part-'));
  });
  afterAll(() => rmSync(home, { recursive: true, force: true }));

  it.each(Object.keys(SCANS))('%s', (copy) => {
    const want = READS[copy]!.map((s) => `${s.name}: ${s.gated}`);
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
      import { readFileSync, writeSync } from 'node:fs';
      const shapes = JSON.parse(readFileSync(0, 'utf-8'));
      ${SCANS[copy]}
      for (const s of shapes) { writeSync(1, s.name + ': '); writeSync(1, (await scan(s.command)) + '\\n'); }
      process.exit(0);
    `], { input: JSON.stringify(READS[copy]), encoding: 'utf-8', cwd: home, env: { PATH: process.env.PATH, HOME: home, USERPROFILE: home, TMPDIR: home }, timeout: 60_000, killSignal: 'SIGKILL' });
    const lines = child.stdout.split('\n').filter(Boolean);
    expect({ copy, signal: child.signal, status: child.status, last: lines.at(-1), stderr: child.status ? child.stderr.slice(-400) : '' })
      .toEqual({ copy, signal: null, status: 0, last: want.at(-1), stderr: '' });
    expect(lines).toEqual(want);
  }, 90_000);

  // `isLateBlock` itself, for all three starts.
  it('api: the rule answers for each start of the word', () => {
    const PER = 8;
    const asks = [25, 100, 400].flatMap((n) => [String.raw`\/env`, 'a=/env', '-/env'].flatMap((w, i) => [POSTURE, 'true']
      .map((end) => ({ name: `D${i + 1} ${n} ${end === 'true' ? 'true' : 'posture'}`, command: `${Array<string>(n).fill(w).join(' ')} true; ${end}`, per: PER, gated: end !== 'true' }))));
    // The control: the same call with `per` at 0 isn't found.
    asks.push({ ...asks[0]!, name: 'control', per: 0, gated: false });
    const child = spawnSync(process.execPath, ['--allow-natives-syntax', '--input-type=module', '-e', `
      import { readFileSync } from 'node:fs';
      const asks = JSON.parse(readFileSync(0, 'utf-8'));
      ${SCANS.api}
      const exec = RegExp.prototype.exec;
      const bound = new Function('source', 'flags', 'n', 'return %NewRegExpWithBacktrackLimit(source, flags, n)');
      let per = 0;
      RegExp.prototype.exec = function (text) {
        const re = bound(this.source, this.flags, per * String(text).length + 1);
        re.lastIndex = this.lastIndex;
        const found = exec.call(re, text);
        if (this.global || this.sticky) this.lastIndex = re.lastIndex;
        return found;
      };
      const seen = asks.map((a) => { per = a.per; return a.name + ': ' + scan(a.command); });
      RegExp.prototype.exec = exec;
      console.log(JSON.stringify(seen));
    `], { input: JSON.stringify(asks), encoding: 'utf-8', cwd: home, env: { PATH: process.env.PATH, HOME: home, USERPROFILE: home, TMPDIR: home }, timeout: 60_000, killSignal: 'SIGKILL' });
    expect({ signal: child.signal, status: child.status, stderr: child.status ? child.stderr.slice(-400) : '' }).toEqual({ signal: null, status: 0, stderr: '' });
    expect(JSON.parse(child.stdout)).toEqual(asks.map((a) => `${a.name}: ${a.gated}`));
  }, 90_000);
});
