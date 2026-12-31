/**
 * The options of `git push` are read the way git takes them: in full, as an
 * abbreviation that fits no other option, and in a group of short options.
 * A mirror and a lease are a force push; `--prune` and a delete are a branch
 * delete.
 *
 * Every command is a string that is classified; none is run. The words that
 * matter are put together at run time.
 */
import { describe, it, expect } from '@jest/globals';
import { buildApprovalCard } from '../approval-card.js';
import { evaluateToolCall } from '../tool-action-guard.js';
import type { GitPushSignal } from '../git-push-settings.js';

const PUSH = ['pu', 'sh'].join('');
const MIRROR = ['mir', 'ror'].join('');
const FORCE: GitPushSignal = `git-force-${'push'}`;
const DELETE: GitPushSignal = `git-delete-${'branch'}`;

const judge = (command: string) => {
  const v = evaluateToolCall('Bash', { command });
  return { decision: v.decision, severity: v.severity, signals: v.signals };
};
const judgeScript = (command: string) => {
  const v = evaluateToolCall('Write', { file_path: '/home/u/r/setup.sh', content: `#!/bin/sh\n${command}\n` });
  return { decision: v.decision, severity: v.severity, signals: v.signals };
};
const asks = (...signals: string[]) => ({ decision: 'require_approval', severity: 'dangerous', signals });
const allows = (...signals: string[]) => ({ decision: 'allow', severity: signals.length > 0 ? 'sensitive' : 'benign', signals });

/** The options of `git push` that take the next word as their value. */
const VALUES = ['--repo', '--exec', '--receive-pack', '-o', '--push-option', '--rep', '--rece', '--pus', '-qo'];

/** The words behind `git push`, and their signals. */
const COVERED: Array<[string, string[]]> = [
  ...['m', 'mi', 'mir', 'mirr', 'mirro', MIRROR].map((o): [string, string[]] => [`--${o} origin`, [FORCE]]),
  [`origin --${MIRROR}`, [FORCE]],
  ['--force-w origin a:b', [FORCE]],
  ['--force-with-l origin a:b', [FORCE]],
  ['--force-w=b origin a:b', [FORCE]],
  ['--force-with-lease=b:c origin a:b', [FORCE]],
  ['--force-i origin a', [FORCE]],
  ['--force-if-inc origin a', [FORCE]],
  ['--pru origin', [DELETE]],
  ['--prun origin', [DELETE]],
  ['--prune origin', [DELETE]],
  ['--prune --all origin', [DELETE]],
  ['--prune origin "refs/heads/*:refs/heads/*"', [DELETE]],
  ['-d origin a', [DELETE]],
  ['origin -d a', [DELETE]],
  ['-qd origin a', [DELETE]],
  ['-dq origin a', [DELETE]],
  ['-dox origin a', [DELETE]],
  ['-o x -d origin a', [DELETE]],
  ["-o '' -d origin a", [DELETE]],
  ['-ox -d origin a', [DELETE]],
  ["-o'<a>' -d origin a", [DELETE]],
  ["-o')' -d origin a", [DELETE]],
  // A word that is an option's value is no option and does not end the options.
  ...VALUES.flatMap((o): Array<[string, string[]]> => [
    [`${o} -- -d origin a`, [DELETE]],
    [`${o} -o --${MIRROR} origin`, [FORCE]],
    [`${o} -qo --prune`, [DELETE]],
    [`${o} -o --de origin a`, [DELETE]],
    [`${o} >log x --${MIRROR} origin`, [FORCE]],
    [`${o} 2> log -- --${MIRROR} origin`, [FORCE]],
  ]),
  // Quotes, substitutions and a word with a redirection behind it are values like any other.
  ...['"<a>"', '"a>b"', 'x>log', '$(a -- >x)', '`a -- >x`', '>(tee)', '<(cat)'].map((value): [string, string[]] => [`-o ${value} --${MIRROR} origin`, [FORCE]]),
  // An option without a value, one that is not known and a short form that fits several take no word.
  ...['--recurse-submodules', '--recu', '--recurse-submodules=check', '--signed', '--atomic', '-q', '--x-unknown', '--re', '--repo=x', '-ox']
    .map((o): [string, string[]] => [`${o} --${MIRROR} origin`, [FORCE]]),
  ['--de origin a', [DELETE]],
  ['--delet origin a', [DELETE]],
  [`--${MIRROR} --prune origin`, [FORCE, DELETE]],
  [`-C --${MIRROR} origin`, [FORCE]],
  // Over two lines.
  [`\\\n  --${MIRROR} origin`, [FORCE]],
  ['--pr\\\nune origin', [DELETE]],
  ['origin \\\n  -d a', [DELETE]],
];

/** Read more strictly than git reads them. */
const STRICTER: Array<[string, string[]]> = [
  // git ends the options at this "--".
  ['--recu -- -d origin a', [DELETE]],
  [`--recurse-submodules -- --${MIRROR} origin`, [FORCE]],
  // An option in full keeps its signal where git takes it as a value.
  ...VALUES.flatMap((o): Array<[string, string[]]> => [
    [`${o} --${['del', 'ete'].join('')} origin a`, [DELETE]],
    [`${o} --${['for', 'ce'].join('')} origin a`, [FORCE]],
  ]),
];

const TWINS: Array<[string, ReturnType<typeof allows>]> = [
  ['git branch -d x', allows()],
  ...['--dry-run', '--progress', '--porcelain', `--no-${MIRROR}`, '--no-prune', '--no-delete', '--no-force-with-lease', '--tags', '--all', '-u', '-n', '-v',
    '-o d', '-od', '-qo d', '-o -d', '-qo -d', `-o --${MIRROR}`, '-q>d.log', '--force-', '--repo=x -- -d', '--forc', '--pr', '--d'].map((o): [string, ReturnType<typeof allows>] => [`git ${PUSH} ${o} origin x`, allows('git-mutate')]),
  // The word behind an option with a value is that value.
  ...VALUES.flatMap((o) => [`--${MIRROR}`, '--prune', '-d', '-qd', '--force-w', `>log --${MIRROR}`]
    .map((value): [string, ReturnType<typeof allows>] => [`git ${PUSH} ${o} ${value} origin b`, allows('git-mutate')])),
  [`git ${PUSH} -o >log -o -o --${MIRROR} origin`, allows('git-mutate')],
  [`git ${PUSH} -o '$(' -o >log --${MIRROR} origin b`, allows('git-mutate')],
  [`git ${PUSH} --recurse-submodules=check -- -d`, allows('git-mutate')],
  [`git ${PUSH} origin -- -d`, allows('git-mutate')],
  [`git ${PUSH} -- origin --${MIRROR}`, allows('git-mutate')],
  ['git fetch --prune', allows()],
  ['git fetch --prune origin', allows()],
  ['git remote prune origin', allows()],
  [`git clone --${MIRROR} https://example.com/a.git`, allows()],
  [`git commit -m "git ${PUSH} --${MIRROR}"`, allows('git-mutate')],
  [`echo "git ${PUSH} -d origin x"`, allows()],
];

describe('the options of git push', () => {
  it.each(COVERED)('%s', (words, signals) => {
    expect(judge(`git ${PUSH} ${words}`)).toEqual(asks(...signals));
    expect(judgeScript(`git ${PUSH} ${words}`)).toEqual(asks('write-content-dangerous', ...signals));
  });

  it.each(STRICTER)('stricter than git: %s', (words, signals) => {
    expect(judge(`git ${PUSH} ${words}`)).toEqual(asks(...signals));
    expect(judgeScript(`git ${PUSH} ${words}`)).toEqual(asks('write-content-dangerous', ...signals));
  });

  it.each(TWINS)('no push signal: %s', (command, answer) => {
    expect(judge(command)).toEqual(answer);
    expect(judgeScript(command)).toEqual(allows('write-content-scanned'));
  });

  describe.each([
    [`${PUSH} --${MIRROR} origin`, `${PUSH} "--${MIRROR}" 'origin'`, FORCE],
    [`${PUSH} --force-w origin a:b`, `${PUSH} '--force-w' origin "a:b"`, FORCE],
    [`${PUSH} --pru origin`, `${PUSH} --"pru" origin`, DELETE],
    [`${PUSH} -qd origin a`, `${PUSH} -q'd' origin a`, DELETE],
    [`${PUSH} --de origin a`, `${PUSH} "--de" origin a`, DELETE],
  ])('%s', (plain, quoted, signal) => {
    it.each([
      ['quoted', `git ${quoted}`],
      ['-C in front', `git -C /srv/r ${plain}`],
      ['-c in front', `git -c a.b=c ${plain}`],
      ['inside bash -c', `bash -c 'git ${plain}'`],
      ['inside a substitution', `echo $(git ${plain})`],
      ['behind another command', `cd r && git ${plain}`],
    ])('%s', (_where, command) => {
      expect(judge(command)).toEqual(asks(signal));
      expect(judgeScript(command)).toEqual(asks('write-content-dangerous', signal));
    });

    it('behind sudo', () => {
      const command = `sudo git ${plain}`;
      expect(judge(command)).toEqual(asks('privilege-escalation'));
      expect(evaluateToolCall('Bash', { command }).extraSignals).toEqual([signal]);
    });
  });
});

describe('the card for a push option', () => {
  const force = `Force-push to the "origin" remote`;
  const del = 'Delete a branch on the "origin" remote';
  const prune = 'May delete branches on the "origin" remote';
  const up = (text: string) => text.replace('origin', 'up');
  const what = (words: string) => {
    const command = `git ${PUSH} ${words}`;
    const { signals, extraSignals } = evaluateToolCall('Bash', { command });
    return buildApprovalCard({ tool: 'Bash', input: { command }, signals, extraSignals, plane: 'claude-code', gitSystemConfig: [] }).action;
  };
  it.each([
    [`--${MIRROR} origin`, `${force} (git ${PUSH} --force)`],
    ['--mir origin', `${force} (git ${PUSH} --force)`],
    ['--force-w origin a:b', `${force} (branch "a:b") (git ${PUSH} --force)`],
    ['--force-i=x origin', `${force} (git ${PUSH} --force)`],
    ['--force-if-includes origin a', `Send data to the "origin" remote (git ${PUSH})`],
    ['--prune origin', `${prune} (git ${PUSH} --prune)`],
    ['--pru origin', `${prune} (git ${PUSH} --prune)`],
    ['--prune origin a', `${prune} (git ${PUSH} --prune)`],
    ...['--prune origin :', '--prune origin +', '--force-if-includes --prune origin a', '--force-i -o --delete --prune origin a', '--force-if-includes --pru origin :']
      .map((o): [string, string] => [o, `${prune} (git ${PUSH} --prune)`]),
    ['--prune origin :a', `${del} (branch "a") (git ${PUSH} --delete)`],
    ['--prune -d origin a', `${del} (branch "a") (git ${PUSH} --delete)`],
    ['-o --m -d origin a', `${del} (branch "a") (git ${PUSH} --delete)`],
    [`-o --${MIRROR} -d origin a`, `${del} (branch "a") (git ${PUSH} --delete)`],
    ['--delete origin -- --m', `${del} (branch "--m") (git ${PUSH} --delete)`],
    ['-qd origin a', `${del} (branch "a") (git ${PUSH} --delete)`],
    ['--de origin a', `${del} (branch "a") (git ${PUSH} --delete)`],
    // The remote of --repo; one that is a plain word comes first.
    ...['--repo=up', '--repo up', '--rep=up', '--rep up', '--repo=x --repo=up'].map((o): [string, string] => [`--pru ${o}`, `${up(prune)} (git ${PUSH} --prune)`]),
    ['--prune --repo=up origin a', `${prune} (git ${PUSH} --prune)`],
    ['--prune --repo=https://u:p4ssw0rd@example.com/a.git', `May delete branches on a remote server (git ${PUSH} --prune)`],
    ['--prune', `${prune} (git ${PUSH} --prune)`],
    ['--prune --repo=up -d', `${up(del)} (git ${PUSH} --delete)`],
    ['-d --repo=up', `${up(del)} (git ${PUSH} --delete)`],
    [`--${MIRROR} --repo=up`, `${up(force)} (git ${PUSH} --force)`],
    ['--repo up --mir', `${up(force)} (git ${PUSH} --force)`],
    ['-o >log --mir -d origin a', `${del} (branch "a") (git ${PUSH} --delete) and write to "log"`],
  ])('%s', (words, action) => {
    expect(what(words)).toBe(action);
  });

  const both = (branch = '') => `${force}${branch && ` (branch "${branch}")`} and may delete branches there`;
  it.each([
    [`--${MIRROR} --prune origin`, both()],
    [`--prune --${MIRROR} origin`, both()],
    [`--mir --pru origin`, both()],
    ['--force --prune origin', both()],
    ['--force --pru origin a', both('a')],
    ['--prune -f origin a', both('a')],
    ['-fq --prune origin a', both('a')],
    ['--force-with-lease=a:b --prune origin a', both('a')],
    ['--force-if-includes --force-with-lease --prune origin a', both('a')],
    ['--prune --force-i -f origin a', both('a')],
    ['--force-if-includes --prune origin +a', both('a')],
    ['--prune origin +a', both('a')],
    ['-q --prune --all --force origin', both()],
    [`-f --force --${MIRROR} --prune origin`, both()],
    ['-fo x --prune origin a', both('a')],
    ['-fZz --prune origin', both()],
    [`--${MIRROR} --prune --repo=up`, up(both())],
    ['--force --prune --recurse-submodules check origin a', both('a')],
    [`--${MIRROR} --prune --recurse-sub on-demand origin a`, both('a')],
    [`--${MIRROR} --prune --recurse-submodules=check no a`, both('a').replace('origin', 'no')],
    [`--${MIRROR} --prune --recurse-submodules up a`, up(both('a'))],
    ['--prune --receive-pack=/x --force-if-includes origin a', "Contact another machine. Can't tell what the rest does"],
    ['-f --prune --push-o v origin a', both('a')],
    ['--prune --force-w -o :x origin a', both('a')],
    ['--force-w -o --delete --prune origin a', both('a')],
    // Beside another step.
    [`--mir --pru origin && git ${['branch', 'D'].join(' -')} x`, "Contact another machine, use git. Can't tell what the rest does"],
    ['--force --pru origin && ls', "Use git, read or list files. Can't tell what the rest does"],
    ['--force --prune origin && ls', `${both()} (+1 more step)`],
    // A delete that is typed beside them.
    ['--force --prune --delete origin a', `${force} (branch "a") (git ${PUSH} --force)`],
    ['--force --prune -d origin a', `${force} (branch "a") (git ${PUSH} --force)`],
    ['--force --prune origin :a', `${force} (branch "a") (git ${PUSH} --force)`],
    // Names behind "--", and the value of an option.
    ['--prune origin -- --force', `${force} (branch "--force") (git ${PUSH} --force)`],
    ['--prune -o --force origin a', `${force} (branch "a") (git ${PUSH} --force)`],
  ])('overwrites and prunes: %s', (words, action) => {
    expect(what(words)).toBe(action);
  });
});
