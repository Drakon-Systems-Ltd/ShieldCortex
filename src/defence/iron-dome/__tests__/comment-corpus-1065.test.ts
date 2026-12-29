/**
 * #1065 Phase 2 (#738, #1113): the comment rule, over the corpora.
 *
 * Action Guard now treats `#` as a comment only where the shell does, or, in a
 * here-document for another language, where that language does. The single-line
 * shell commands of the ADR-002 corpus and of the precision corpus are judged
 * behind a harmless `echo` whose quoted argument holds a `#`, and behind the same
 * `echo` without it: the decision with the `#` is never the weaker one. Those
 * judged on their typed text alone are allowed inside a real comment. The
 * commands are classifier input only; nothing is executed.
 */
import { describe, expect, it } from '@jest/globals';
import { evaluateToolCall } from '../tool-action-guard.js';
import { GUARD_PRECISION_CORPUS } from '../guard-precision-corpus.js';
import { FROZEN_CORPUS } from './fixtures/adr002/index.js';

type Decision = 'allow' | 'require_approval' | 'block';
const STRENGTH: Record<Decision, number> = { allow: 0, require_approval: 1, block: 2 };

interface Row { tool: string; args: Record<string, unknown>; command: string; files: Record<string, string>; }

const seen = new Set<string>();
const ROWS: Row[] = [...FROZEN_CORPUS, ...GUARD_PRECISION_CORPUS].flatMap((entry) => {
  const { tool, args } = entry;
  const command = args?.command;
  if (tool === undefined || typeof command !== 'string' || command === '' || /\n/.test(command)) return [];
  // With an argument list beside it, `command` is a program name, not shell text.
  if ('args' in args! || 'argv' in args!) return [];
  const files = 'files' in entry ? entry.files ?? {} : {};
  const key = JSON.stringify([tool, args, files]);
  if (seen.has(key)) return [];
  seen.add(key);
  return [{ tool, args: args!, command, files }];
});

const decide = (row: Row, command: string): Decision =>
  evaluateToolCall(row.tool, { ...row.args, command }, undefined, {
    resolveScriptSource: (p) => (Object.prototype.hasOwnProperty.call(row.files, p) ? row.files[p]! : null),
  }).decision as Decision;

describe('a quoted # in front of a command does not weaken the decision', () => {
  it.each([
    ['double quotes', 'echo "build #42"; ', 'echo "build 42"; '],
    ['single quotes', "echo 'build #42'; ", "echo 'build 42'; "],
  ])('%s', (_name, withHash, without) => {
    const compared: Record<Decision, number> = { allow: 0, require_approval: 0, block: 0 };
    const weaker: Array<{ command: string; without: Decision; withHash: Decision }> = [];
    for (const row of ROWS) {
      const plain = decide(row, without + row.command);
      const hashed = decide(row, withHash + row.command);
      compared[plain]++;
      if (STRENGTH[hashed] < STRENGTH[plain]) weaker.push({ command: row.command, without: plain, withHash: hashed });
    }
    expect(weaker).toEqual([]);
    expect(compared.allow).toBeGreaterThan(0);
    expect(compared.require_approval).toBeGreaterThan(0);
    expect(compared.block).toBeGreaterThan(0);
  }, 120_000);
});

describe('a command in a real comment is allowed', () => {
  it.each([
    ['at the start', '# '],
    ['after a command', 'ls # '],
  ])('%s', (_name, intro) => {
    // Calls whose verdict depends on the typed `command` text alone.
    const rows = ROWS.filter((row) => !('script' in row.args) && !row.command.includes('$(cat '));
    expect(rows.length).toBeGreaterThan(0);
    const held = rows.map((row) => ({ command: row.command, decision: decide(row, intro + row.command) }))
      .filter((r) => r.decision !== 'allow');
    expect(held).toEqual([]);
  }, 120_000);
});
