/**
 * The two git rows of the fallback scans: a push that overwrites, and one that deletes a
 * branch. The Claude Code hook, the OpenClaw interceptor and the Hermes client have the
 * same two rows, and each row reads the words from a `git` to the first `push` behind it.
 * The rows are taken from the three files themselves. Nothing here is run.
 */
import { describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const FORCE = '--for' + 'ce';
const DELETE = '--del' + 'ete';

/** The sources of the rows in one file: the push row and the branch row. */
const sources = (file: string): string[] =>
  [...readFileSync(join(REPO, file), 'utf8').replace(/\r\n/g, '\n').matchAll(/^ {2}\{ re: \/(\\bgit\\b.*)\/i, signal: 'git-(?:force-push|delete-branch)' \},$/gm)].map(m => m[1]!);
const HOOK = sources('scripts/pre-tool-hook.mjs');
const ROWS = HOOK.map(s => new RegExp(s, 'i'));

/** For each text what the rows of the Hermes client say. */
const inPython = (texts: string[]): { sources: string[]; answers: boolean[][] } => {
  const run = spawnSync('python3', ['-B', '-c', `import json, sys
sys.path.insert(0, sys.argv[1])
import sc_client as c
rows = [p for p in c._FALLBACK_DANGEROUS if p.pattern.startswith(r"\\bgit\\b")]
answers = [[p.search(t) is not None for p in rows] for t in json.load(sys.stdin)]
json.dump({"sources": [p.pattern for p in rows], "answers": answers}, sys.stdout)`,
  join(REPO, 'plugins', 'hermes', 'shieldcortex')], { input: JSON.stringify(texts), encoding: 'utf8' });
  expect({ status: run.status, stderr: run.status === 0 ? '' : run.stderr }).toEqual({ status: 0, stderr: '' });
  return JSON.parse(run.stdout);
};

const TABLE: Array<[text: string, overwrites: boolean, deletes: boolean]> = [
  [`git push ${FORCE}`, true, false],
  ['git push -f origin main', true, false],
  ['git push origin +main', true, false],
  [`GIT PUSH ${FORCE.toUpperCase()}`, true, false],
  [`git -C a push origin push ${FORCE}`, true, false],
  [`git status; git push a; git push ${FORCE}`, true, false],
  [`git push ${FORCE}; git push`, true, false],
  [`git git push push ${FORCE}`, true, false],
  [`git log\ngit push ${FORCE}`, true, false],
  ['git push', false, false],
  [`git push | cat ${FORCE}`, false, false],
  [`git push\ncat ${FORCE}`, false, false],
  [`git log | push ${FORCE}`, false, false],
  [`git pushx ${FORCE}`, false, false],
  [`git-push ${FORCE}`, true, false],
  [`legit push ${FORCE}`, false, false],
  ['git push -fx', false, false],
  [`git ${FORCE} push`, false, false],
  ['git branch -D a', false, true],
  ['git branch  \n -D a', false, true],
  ['git branch a; git branch -D b', false, true],
  ['git push; git branch -D b', false, true],
  ['git branch a -D', false, false],
  ['git log | branch -D', false, false],
  [`git push origin ${DELETE} a`, false, true],
  [`git push a; git push origin ${DELETE} b`, false, true],
  ['git push origin :a', false, true],
  ['git push\n:a', false, true],
  ['git push origin a:b', false, false],
  [`git ${DELETE} push`, false, false],
];

describe('the two git rows of the fallbacks', () => {
  it('are the same in the three copies', () => {
    expect(HOOK.length).toBe(2);
    expect(sources('plugins/openclaw/interceptor.ts')).toEqual(HOOK);
    expect(inPython([]).sources).toEqual(HOOK);
  });

  it('answer by the first push behind a git in the same line and pipeline part', () => {
    expect(TABLE.map(([text]) => [text, ...ROWS.map(re => re.test(text))])).toEqual(TABLE);
    const { answers } = inPython(TABLE.map(([text]) => text));
    expect(TABLE.map(([text], n) => [text, ...answers[n]!])).toEqual(TABLE);
  });
});
