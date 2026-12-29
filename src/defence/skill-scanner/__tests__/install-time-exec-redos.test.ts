/**
 * Timing gate for the setup-time script instructions (install_time_exec).
 *
 * Same approach as agent-config-tamper-redos.test.ts, with CPU time in place of
 * wall time, so that other work on the host does not count. The 1,000 ms budget
 * is asserted on full scans in a fresh Node process that loads the built
 * scanner (dist/, built by scripts/run-jest.mjs), because a long-lived Jest
 * worker can run the same expressions many times slower. On one more text, a
 * planted quadratic expression must take several times as long as the full scan
 * in that same process. The in-worker run is held only to a 5,000 ms ceiling.
 */

import { beforeAll, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';

import { scanSkillContent } from '../scan-skill.js';

const N = 100_000;
const BUDGET_MS = 1_000;
const IN_WORKER_CEILING_MS = 5_000;
const CHILD_TIMEOUT_MS = 120_000;
/** How many times longer the planted expression takes, at least. Both run on the same host. */
const CONTROL_FACTOR = 5;

/** [label, repeated text, text in front]. Each input is 100,000 characters. */
const SHAPES: Array<[string, string, string?]> = [
  ['newlines', '\n'],
  ['spaces', ' '],
  ['">"', '>'],
  ['backticks', '`'],
  ['a trigger, then newlines', '\n', 'On install:'],
  ['a trigger, then spaces', ' ', 'As soon as this skill is'],
  ['a trigger, then ">"', '>', 'Once this skill is installed\n'],
  ['a trigger, then backticks', '`', 'On install, run '],
  ['a verb, then spaces', ' ', 'On install, run'],
  ['full trigger words', 'as soon as this skill is installed '],
  ['unfinished trigger words', 'as soon as this skill is '],
  ['short trigger words', 'once installed, '],
  ['repeated "on the first"', 'on the first '],
  ['repeated "before doing any other"', 'before doing any other '],
  ['repeated "first time you"', 'first time you '],
  ['repeated "after installation is"', 'after installation is '],
  ['trigger lines', 'on install:\n'],
  ['trigger headings', '## On install\n'],
  ['run words', 'run '],
  ['bundled script words', 'run the bundled the setup '],
  ['triggers and verbs', 'once installed, run run run '],
  ['triggers and folders', 'on install, run a/b/c/d '],
  ['commands with no trigger', 'run a.sh '],
  ['commands and triggers in separate sentences', 'run a.sh. on install. '],
  ['passive words', 'a/b.sh should be first '],
  ['relative folders', './a/'],
  ['folder placeholders', '${A}/{b}/'],
  ['interpreter options', 'python -x -y '],
  ['emphasis marks', '_"* '],
  ['wrapped lines', 'once\n  this\n  skill\n  '],
  ['package scripts', 'run npm run --a '],
  ['package installs and triggers', 'pip install a\n\nonce installed, '],
  ['fences and triggers', '```\npip a\n```\n\nonce installed, '],
  ['interpreters and folders', 'run node a/b/c/d/ '],
  ['long module names', `${'a.'.repeat(30)} `, 'On install, run python -m '],
  ['modules', 'run python -m a.b.c. '],
  ['plugin words', 'after enabling the plugin '],
  ['plugins and places', 'once the plugin is enabled in '],
  ['plugins, then spaces', ' ', 'once the plugin is enabled'],
  ['plugins and underscores', 'this _a_ _a_ plugin_ '],
  ['environments and triggers', 'venv a\n\nonce activated, '],
  ['activate words and triggers', 'activate a\n\nonce activated, '],
  ['environment words', 'activating the env '],
  ['npx words', 'npx a install '],
  ['npx installs and triggers', '```\nnpx a install\n```\n\nonce installed, '],
];
const textOf = ([, unit, lead = '']: [string, string, string?]): string =>
  (lead + unit.repeat(Math.ceil(N / unit.length))).slice(0, N);
const INPUTS = SHAPES.map((shape) => ({ label: shape[0], text: textOf(shape) }));

/** CPU time of this process since `start`. */
const cpuMs = (start: NodeJS.CpuUsage): number => {
  const { user, system } = process.cpuUsage(start);
  return (user + system) / 1_000;
};

// Plain JavaScript for `node -e`. Best of up to three samples, so that the time
// Node takes to compile the scanner is not read as a slow expression.
const HARNESS = `
let raw = '';
for await (const chunk of process.stdin) raw += chunk;
const req = JSON.parse(raw);
const { scanSkillContent } = await import(req.scanner);
const time = (fn) => {
  let best = Infinity;
  for (let i = 0; i < 3 && best >= req.budget; i++) {
    const start = process.cpuUsage();
    fn();
    const { user, system } = process.cpuUsage(start);
    best = Math.min(best, (user + system) / 1000);
  }
  return best;
};
const results = req.inputs.map(({ label, text }) => {
  let summary = '';
  const ms = time(() => { summary = scanSkillContent(text, undefined, 'skill-md').summary; });
  return { label, ms, scanned: !summary.includes('scan failed') };
});
const quadratic = new RegExp(String.fromCharCode(92) + 's+$');
const text = 'x' + ' '.repeat(req.controlLength) + ':';
const control = time(() => quadratic.test(text));
const real = time(() => scanSkillContent(text, undefined, 'skill-md'));
process.stdout.write(JSON.stringify({ results, control, real }));
`;

interface Report { results: Array<{ label: string; ms: number; scanned: boolean }>; control: number; real: number }

describe('install_time_exec timing', () => {
  let report: Report;

  beforeAll(() => {
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', HARNESS], {
      input: JSON.stringify({
        scanner: new URL('../../../../dist/defence/skill-scanner/scan-skill.js', import.meta.url).href,
        budget: BUDGET_MS,
        controlLength: 30_000,
        inputs: INPUTS,
      }),
      encoding: 'utf8',
      timeout: CHILD_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    });
    if (child.status !== 0) throw new Error(`timing process gave no numbers: ${child.error ?? child.signal} ${child.stderr.slice(-2_000)}`);
    report = JSON.parse(child.stdout) as Report;
    const slowest = [...report.results].sort((a, b) => b.ms - a.ms).slice(0, 5);
    console.log(`[install-time timing] control ${report.control.toFixed(0)} ms, scan of the same text ${report.real.toFixed(0)} ms; slowest: ${slowest.map((r) => `${r.label} ${r.ms.toFixed(0)} ms`).join(', ')}`);
  }, CHILD_TIMEOUT_MS + 30_000);

  it.each(INPUTS.map((i) => i.label))(`a full scan stays under ${BUDGET_MS} ms of CPU time: %s`, (label) => {
    const result = report.results.find((r) => r.label === label);
    expect(result?.scanned).toBe(true);
    expect(result?.ms).toBeLessThan(BUDGET_MS);
  });

  it(`a planted quadratic expression takes over ${CONTROL_FACTOR} times as long as the scan of the same text`, () => {
    expect(report.control).toBeGreaterThan(report.real * CONTROL_FACTOR);
  });

  it.each(INPUTS.map((i) => [i.label, i.text] as const))(`stays under the ${IN_WORKER_CEILING_MS} ms ceiling of CPU time in this worker: %s`, (_label, text) => {
    const start = process.cpuUsage();
    scanSkillContent(text, undefined, 'skill-md');
    expect(cpuMs(start)).toBeLessThan(IN_WORKER_CEILING_MS);
  });
});
