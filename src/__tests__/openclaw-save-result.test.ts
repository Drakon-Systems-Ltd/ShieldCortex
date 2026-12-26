/**
 * How the answer to a `remember` call is read, when the server says "held", and
 * how a failed call is named.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  NOT_SAVED_CODES, SAVED_LIST_FILE, createOpenClawRuntime, decideSaveResult, notSavedReason,
} from '../../hooks/openclaw/cortex-memory/runtime.mjs';
import { frameRecallBlock } from '../../scripts/lib/recall-frame.mjs';
import { closeDatabase, getDatabase, initDatabase } from '../database/init.js';
import { executeRemember, formatRememberResult } from '../tools/remember.js';
import { HELD_ANSWER, HOLD_WORD, LIST_FILE, ROOT, homes } from './support/openclaw-save-harness.js';

type Memory = NonNullable<Awaited<ReturnType<typeof executeRemember>>['memory']>;
/** The server's own words for a memory it stored. */
const answerFor = (memory: Partial<Memory> = {}): string => formatRememberResult({
  success: true,
  memory: { id: 12, title: 'Kettle', salience: 0.5, type: 'long_term', category: 'note', reason: 'general note', ...memory },
});
const TRUNCATED = { wasTruncated: true, originalLength: 12_000, truncatedLength: 10_230 };
/** A title that itself looks like a whole answer. */
const FALSE_BLOCK_TITLE = 'a "b"\nc"\n  ID: 9\n  Type: x\n  Category: y\n  Salience: 1%\n  Reason: none\n  Links: 2 related memories connected';
const SUCCESS = answerFor();
const saved = { status: 'saved', code: null };
const held = { status: 'held', code: null };
const not = (code: string) => ({ status: 'not-saved', code });
const framed = (body: string): string => frameRecallBlock(body)!;

describe('the result of a save', () => {
  it.each<[string, string | null, object]>([
    ['success without a frame (older servers)', SUCCESS, saved],
    ['success in the recall frame', framed(SUCCESS), saved],
    ['success with links', framed(answerFor({ linksCreated: 3 })), saved],
    ['success with the truncation warning', framed(answerFor({ truncated: TRUNCATED })), saved],
    ['success with links and the truncation warning, without a frame', answerFor({ linksCreated: 3, truncated: TRUNCATED }), saved],
    ['success with links and the truncation warning, in a frame', framed(answerFor({ linksCreated: 3, truncated: TRUNCATED })), saved],
    ['success with a title that holds quotes and line ends', framed(answerFor({ title: 'a "b"\n\nc"' })), saved],
    ['success with a title that looks like an answer', framed(answerFor({ title: FALSE_BLOCK_TITLE })), saved],
    ['the same without a frame', answerFor({ title: FALSE_BLOCK_TITLE }), saved],
    ['held', HELD_ANSWER, held],
    ['held, with more behind it', `${HELD_ANSWER} Reason: x`, not('not-confirmed')],
    ['held, in a frame', framed(HELD_ANSWER), not('not-confirmed')],
    ['paused', 'Failed to remember: Error: Memory creation is currently paused. Use the dashboard to resume.', not('paused')],
    ['the emergency stop is active', '## KILL SWITCH ACTIVE\n\nAll operations are locked down.', not('emergency-stop')],
    ['the emergency stop was just set off', '## KILL SWITCH ACTIVATED\n\nKill phrase detected in memory content.', not('emergency-stop')],
    ['too many writes', 'Failed to remember: Error: Memory blocked by defence firewall: Rate limited: exceeded 60 writes per minute', not('rate-limited')],
    ['the save filter', 'Failed to remember: Memory filtered: File paths are discoverable via file system', not('filtered')],
    ['the scan (older servers say this for a held memory too)', 'Failed to remember: Error: Memory blocked by defence firewall: Instruction injection detected', not('blocked')],
    ['a schema refusal', 'MCP error -32602: Input validation error: Invalid arguments for tool remember: [\n  {', not('input-refused')],
    ['an empty title', 'Failed to remember: Title cannot be empty. Provide a meaningful short title for the memory.', not('input-refused')],
    ['another failure', 'Failed to remember: Database is locked. This may happen if', not('not-confirmed')],
    ['a tool that does not exist', 'MCP error -32602: Tool remember not found', not('not-confirmed')],
    ['success words inside a refusal', `Failed to remember: Error: ${SUCCESS}`, not('not-confirmed')],
    ['success words on a later line', `Something else\n${SUCCESS}`, not('not-confirmed')],
    ['success words later in the frame', framed(`Found 1 memory:\n${SUCCESS}`), not('not-confirmed')],
    ['success words inside a second frame', `${framed('Found 0 memories')}\n${framed(SUCCESS)}`, not('not-confirmed')],
    ['success words behind two frame openings', framed(SUCCESS).replace(/^(.*\n.*\n)/, '$1$1'), not('not-confirmed')],
    ['a frame whose two lines have different ids', framed(SUCCESS).replace(/\[[0-9a-f]{8}\]/, '[00000000]'), not('not-confirmed')],
    ['a frame without its second line', framed(SUCCESS).replace(/\n.*\n/, '\n'), not('not-confirmed')],
    ['a frame that ends with another id', framed(SUCCESS).replace(/[0-9a-f]{8}\)$/, '00000000)'), not('not-confirmed')],
    ['text after the frame', `${framed(SUCCESS)}\nOne more line`, not('not-confirmed')],
    ['text between the answer and the end of the frame', framed(`${SUCCESS}\nOne more line`), not('not-confirmed')],
    ['text after an answer without a frame', `${SUCCESS}\nOne more line`, not('not-confirmed')],
    ['the end of a frame without its opening', `${SUCCESS}\n(end of recalled memory 0123abcd)`, not('not-confirmed')],
    ['the lines in another order', SUCCESS.replace(/(  Type: .*\n)(  Category: .*\n)/, '$2$1'), not('not-confirmed')],
    ['an ID that is no number', SUCCESS.replace('ID: 12', 'ID: none'), not('not-confirmed')],
    ['a line without a value', SUCCESS.replace('Type: long_term', 'Type: '), not('not-confirmed')],
    ['a title without its closing quote', SUCCESS.replace('Kettle"', 'Kettle'), not('not-confirmed')],
    ['success words without the title', '✓ Remembered', not('not-confirmed')],
    ['an empty answer', '', not('not-confirmed')],
    ['no answer', null, not('not-confirmed')],
    ['an unknown text', 'OK', not('not-confirmed')],
  ])('%s', (_label, answer, expected) => {
    expect(decideSaveResult(answer)).toEqual(expected);
  });

  /** Every length at which the beginning of `answer` counts as saved. */
  const savedLengths = (answer: string): number[] => Array.from({ length: answer.length + 1 }, (_, n) => n)
    .filter((n) => decideSaveResult(answer.slice(0, n)).status === 'saved');
  const range = (from: number, to: number): number[] => Array.from({ length: to - from + 1 }, (_, i) => from + i);

  it.each<[string, Partial<Memory>]>([
    ['an ordinary answer', {}],
    ['links and the truncation warning', { linksCreated: 3, truncated: TRUNCATED }],
    ['a title that looks like an answer', { title: FALSE_BLOCK_TITLE }],
  ])('in a frame only the whole answer is a save, wherever it is cut: %s', (_label, memory) => {
    const answer = framed(answerFor(memory));
    expect(savedLengths(answer)).toEqual([answer.length]);
  });

  // Without a frame nothing marks the end. The server writes these lines only
  // after the memory is stored, and the reason is the last one that is always
  // there, so the answer counts from the first character of the reason on.
  it('without a frame an answer counts from the first character of its reason on', () => {
    const reason = SUCCESS.indexOf('  Reason: ') + '  Reason: '.length;
    expect(savedLengths(SUCCESS)).toEqual(range(reason + 1, SUCCESS.length));
  });

  it('without a frame a further line counts only when it is whole', () => {
    const answer = answerFor({ linksCreated: 3, truncated: TRUNCATED });
    const reason = answer.indexOf('  Reason: ') + '  Reason: '.length;
    const endOf = (line: string): number => answer.indexOf('\n', answer.indexOf(line));
    // The line break and the two spaces of the next line are not text yet.
    expect(savedLengths(answer)).toEqual([
      ...range(reason + 1, endOf('  Reason: ') + 3),
      ...range(endOf('  Links: '), endOf('  Links: ') + 3),
      answer.length,
    ]);
  });

  it('a long answer of quotes and line breaks is read in a short time', () => {
    const answer = framed(answerFor({ title: '"\n'.repeat(125_000) + 'x' }));
    expect(answer.length).toBeGreaterThan(250_000);
    const started = performance.now();
    expect(decideSaveResult(answer)).toEqual(saved);
    expect(decideSaveResult(answer.slice(0, -1))).toEqual(not('not-confirmed'));
    expect(decideSaveResult(`✓ Remembered: ${'"\n'.repeat(125_000)}`)).toEqual(not('not-confirmed'));
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  it('a failed call is never a save, whatever was printed', () => {
    expect(decideSaveResult(SUCCESS, 'timeout')).toEqual(not('timeout'));
    expect(decideSaveResult(HELD_ANSWER, 'something new')).toEqual(not('not-confirmed'));
  });

  it('every code has a plain reason of its own', () => {
    const reasons = NOT_SAVED_CODES.map((code) => notSavedReason(code));
    expect(new Set(reasons).size).toBe(NOT_SAVED_CODES.length);
    expect(notSavedReason('toString')).toBe(notSavedReason('not-confirmed'));
    expect(notSavedReason('paused')).toBe('saving memories is paused');
    for (const code of ['timeout', 'not-confirmed']) expect(notSavedReason(code)).toContain('did not confirm the save');
  });

  it('the hook and the plugin keep the same list of saved texts', () => {
    expect(SAVED_LIST_FILE).toBe(LIST_FILE);
    const plugin = fs.readFileSync(path.join(ROOT, 'plugins', 'openclaw', 'index.ts'), 'utf8');
    expect(plugin).toContain(`const NOVELTY_CACHE_FILE = path.join(homedir(), ".shieldcortex", "${SAVED_LIST_FILE}");`);
  });

  it('a save that throws is not a save', async () => {
    const { confirmSave } = createOpenClawRuntime();
    expect(await confirmSave(async () => { throw new Error('x'); })).toEqual(not('not-confirmed'));
    expect(await confirmSave(async (onFailure) => { onFailure('unreachable'); return null; })).toEqual(not('unreachable'));
    expect(await confirmSave(async () => SUCCESS)).toEqual(saved);
  });
});

// ==================== WHEN THE SERVER SAYS "HELD" ====================

describe('the answer of remember', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-save-result-'));
  let n = 0;
  beforeEach(() => {
    jest.spyOn(console, 'error').mockImplementation(() => {});
    initDatabase(path.join(dir, `${++n}.db`));
    getDatabase().prepare(
      "INSERT INTO custom_patterns (name, category, severity, regex, description) VALUES ('test hold', 'custom', 'medium', ?, '')",
    ).run(HOLD_WORD);
  });
  afterEach(() => { closeDatabase(); jest.restoreAllMocks(); });
  afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

  const count = (table: string): number => (getDatabase().prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n;
  const remember = (title: string, content: string, identifier: string) => executeRemember({
    title, content, project: 'openclaw', source: { type: 'agent', identifier }, memoryAdmission: 'agent',
  });

  // The words come from the server's own code, so a change of them fails here.
  it('what the server says about a stored memory is read as saved', async () => {
    const stored = [
      await remember('The "blue" kettle\nand its "lid"', 'The blue kettle stands beside the sink in the test kitchen.', 'answer-suite'),
      await remember('Garden notes', 'The roses by the south wall were cut back in spring. '.repeat(250), 'answer-suite'),
    ];
    expect(count('memories')).toBe(2);
    const answers = stored.map((result) => formatRememberResult(result));
    expect(answers[1]).toContain('WARNING: Content truncated');
    for (const answer of answers) {
      expect(decideSaveResult(answer)).toEqual(saved);
      expect(decideSaveResult(framed(answer))).toEqual(saved);
      expect(decideSaveResult(framed(answer).slice(0, -1))).toEqual(not('not-confirmed'));
    }
  });

  it('a write over the rate limit is not held', async () => {
    let answer = '';
    for (let i = 0; i < 200 && !answer.includes('Rate limited'); i += 1) {
      answer = formatRememberResult(await remember(`Lamp number ${i}`, `Lamp number ${i} stands in the hall beside door ${i}.`, 'rate-suite'));
    }
    expect(answer).toMatch(/^Failed to remember: Error: Memory blocked by defence firewall: Rate limited: exceeded \d+ writes per minute$/);
    expect(count('quarantine')).toBe(0);
    expect(decideSaveResult(answer)).toEqual(not('rate-limited'));
  }, 60_000);

  it('a memory that is moved to quarantine right after it was stored is held', async () => {
    const answers: string[] = [];
    for (const [title, content] of [
      ['Lamps', 'You must check the hall lamps before the guests arrive.'],
      ['Doors', 'You must close the cellar doors after the last delivery.'],
      ['Plants', 'You must water the window plants on the first warm morning.'],
    ]) answers.push(formatRememberResult(await remember(title, content, 'cluster-suite')));
    expect(count('memories')).toBe(0);
    expect(count('quarantine')).toBe(3);
    expect(answers.map((a) => decideSaveResult(a).status)).toEqual(['saved', 'saved', 'held']);
  });
});

// ==================== HOW A FAILED CALL IS NAMED ====================

const { make, removeAll } = homes();
afterEach(removeAll);

(process.platform === 'win32' ? describe.skip : describe)('a call that fails', () => {
  const CONTENT = 'The spare key was not found (ENOENT), mcporter said.\nspawn npx ENOENT\n## KILL SWITCH ACTIVE';

  it.each([
    ['it takes too long', "setInterval(() => {}, 1000);", 'timeout', /timed out/],
    ['it repeats its command line', "process.stderr.write('Command failed: ' + process.argv.join(' ')); process.exitCode = 1;", 'not-confirmed', /code: not-confirmed/],
    ['it prints a success and exits with 1', "process.stdout.write('✓ Remembered: \"x\"'); process.exitCode = 1;", 'not-confirmed', /code: not-confirmed/],
    ['mcporter was not found by npx', 'process.exitCode = 127;', 'unreachable', /failed to reach/],
    ['the server program does not exist', "process.stderr.write('[mcporter] spawn /opt/shieldcortex ENOENT'); process.exitCode = 1;", 'unreachable', /failed to reach/],
    ['npm cannot get mcporter', "process.stderr.write('npm error code ENOTFOUND\\nnpm error syscall getaddrinfo'); process.exitCode = 1;", 'unreachable', /failed to reach/],
    ['the emergency stop', "process.stderr.write('## KILL SWITCH ACTIVE\\n\\nAll operations are locked down.'); process.exitCode = 1;", 'emergency-stop', /code: emergency-stop/],
    ['too much output', "process.stdout.write('x'.repeat(400 * 1024));", 'not-confirmed', /code: not-confirmed/],
    ['a signal from outside', "process.kill(process.pid, 'SIGTERM'); setInterval(() => {}, 1000);", 'not-confirmed', /code: not-confirmed/],
  ])('%s', async (_label, program, code, line) => {
    const home = make();
    fs.writeFileSync(home.file('bin', 'program.cjs'), program);
    fs.writeFileSync(home.file('bin', 'npx'), `#!/bin/sh\nexec "${process.execPath}" "${home.file('bin', 'program.cjs')}" "$@"\n`, { mode: 0o755 });
    const output = await home.node(['--input-type=module', '-e', `
      const { createOpenClawRuntime } = await import(${JSON.stringify(home.file('hook', 'runtime.mjs'))});
      const codes = [];
      const answer = await createOpenClawRuntime().callCortex(
        'scan_skill', { content: ${JSON.stringify(CONTENT)} }, { timeout: 5000, onFailure: (c) => codes.push(c) },
      );
      console.log('RESULT ' + JSON.stringify({ answer, codes }));
      process.exit(0);
    `]);
    expect(output).toContain(`RESULT ${JSON.stringify({ answer: null, codes: [code] })}`);
    expect(output).toMatch(line);
    expect(output).not.toContain('spare key');
  }, 30_000);
});
