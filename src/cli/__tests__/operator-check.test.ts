/**
 * The shared operator check (operator-check.ts) and the places that use it:
 * approve, deny, allowlist add / remove / scan, the update review, unfreeze
 * and the Action Guard question in setup.
 *
 * One table over all places. Each place runs against a throwaway home and an
 * in-memory allowlist; "changed" compares both before and after.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { runAllowlist } from '../allowlist.js';
import { maybeReviewAllowlistAfterUpdate, reviewScanItems, runAllowlistScan, scriptsNeedAYes } from '../allowlist-scan.js';
import { describeProvenanceRefusal, type ProvenanceVerdict } from '../approve-provenance.js';
import { runApprove } from '../approve.js';
import { runDeny } from '../deny.js';
import { runFreezeCommand, runUnfreezeCommand } from '../freeze.js';
import { provenanceOnce, requireOperator } from '../operator-check.js';
import { describeChooseCommands, offerActionGuardPosture } from '../../setup/action-guard-posture.js';
import { recordPending } from '../../defence/iron-dome/action-approvals.js';
import { exactCallDigest, hashToolCall, recordDenialFingerprint } from '../../defence/iron-dome/retry-control.js';

const NOW = 1_800_000_000_000;
const ACTION_ID = 'act-00000000000000ab';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const RESET = '\x1b[0m';
const NOT_A_TTY = 'Refusing: stdin/stdout are not TTYs, so this could be the agent';

const DETAIL = 'the detail of this verdict.';
const refused: ProvenanceVerdict = { ok: false, reason: 'agent-ancestor', detail: DETAIL, chain: ['one', 'two'] };
const accepted: ProvenanceVerdict = { ok: true, reason: null, detail: 'ok', chain: [] };

let home: string;
let script: string;
let stored: unknown[];
let applied: string[];
let out: string[];
let err: string[];
let asked: number;
let reads: number;

interface Gate {
  interactive: boolean;
  provenance?: () => ProvenanceVerdict;
}

const io = {
  log: (m: string) => { out.push(m); },
  error: (m: string) => { err.push(m); },
};

/** Answers `y`, then no note: one trusted script. `approve` for `--yes`. */
const answering = (first: string) => async () => (asked++ === 0 ? first : '');

const allowlistDeps = (gate: Gate, answer = 'y') => ({
  ...io,
  ...gate,
  now: NOW,
  home,
  env: {},
  cwd: home,
  prompt: answering(answer),
  readEntries: () => { reads += 1; return stored; },
  writeEntries: (entries: Array<Record<string, unknown>>) => { stored = entries; },
});

const streams = (interactive: boolean) => ({ ...io, stdin: { isTTY: interactive }, stdout: { isTTY: interactive } });

function scheduleScript(): void {
  mkdirSync(join(home, '.hermes', 'cron'), { recursive: true });
  writeFileSync(join(home, '.hermes', 'cron', 'jobs.json'), JSON.stringify({ jobs: [{ script: '~/job.sh' }] }));
}

function pend(): string {
  return recordPending(
    { tool: 'Bash', input: { command: 'sudo true' }, summary: 'Bash: sudo true', signals: ['privilege-escalation'] },
    { home, now: NOW },
  ).hash;
}

interface Place {
  name: string;
  /** The command the refusal names; absent where the command words its own. */
  command?: string;
  prepare?: () => void;
  run: (gate: Gate) => unknown;
  onRefused: unknown;
  onAccepted: unknown;
  /** What is printed last without a terminal, and what is returned. */
  noTerminal: { result: unknown; stream: 'out' | 'err'; lines: () => string[] };
}

const nothingReviewed = { pinned: 0, skipped: 0, failed: 0, quit: false };
let hash: string;

const PLACES: Place[] = [
  {
    name: 'approve <hash>',
    command: 'shieldcortex approve',
    prepare: () => { hash = pend(); },
    run: (gate) => runApprove([hash], { ...io, ...gate, home, now: NOW }),
    onRefused: 1,
    onAccepted: 0,
    noTerminal: {
      result: 1,
      stream: 'err',
      lines: () => [
        'shieldcortex approve must be run by a human in an interactive terminal.',
        `${NOT_A_TTY} approving its own blocked command.`,
      ],
    },
  },
  {
    name: 'approve --denial',
    command: 'shieldcortex approve',
    prepare: () => {
      recordDenialFingerprint(
        {
          hash: hashToolCall('Bash', { command: 'sudo true' }),
          tool: 'Bash',
          actionId: ACTION_ID,
          signals: ['privilege-escalation'],
          redactedSurface: 'Bash: [redacted]',
          cwd: home,
          exactDigest: exactCallDigest('Bash', { command: 'sudo true' }),
        },
        { home, now: NOW },
      );
    },
    run: (gate) => runApprove(['--denial', ACTION_ID, '--any-origin'], {
      ...io, ...gate, home, now: NOW, confirm: () => { asked += 1; return true; },
    }),
    onRefused: 1,
    onAccepted: 0,
    noTerminal: {
      result: 1,
      stream: 'err',
      lines: () => [
        'shieldcortex approve --denial must be run by a human in an interactive terminal.',
        `${NOT_A_TTY} authorising its own retry.`,
      ],
    },
  },
  {
    name: 'deny <hash>',
    command: 'shieldcortex deny',
    prepare: () => { hash = pend(); },
    run: (gate) => runDeny([hash], { ...io, ...gate, home, now: NOW }),
    onRefused: 1,
    onAccepted: 0,
    noTerminal: {
      result: 1,
      stream: 'err',
      lines: () => [
        'shieldcortex deny must be run by a human in an interactive terminal.',
        `${NOT_A_TTY} denying its own pending request.`,
      ],
    },
  },
  {
    name: 'allowlist add',
    command: 'shieldcortex allowlist add',
    run: (gate) => runAllowlist(['add', script], allowlistDeps(gate)),
    onRefused: 1,
    onAccepted: 0,
    noTerminal: {
      result: 1,
      stream: 'err',
      lines: () => [
        'shieldcortex allowlist add must be run by a human in an interactive terminal.',
        `${NOT_A_TTY} pinning its own payload as "reviewed".`,
      ],
    },
  },
  {
    name: 'allowlist remove',
    command: 'shieldcortex allowlist remove',
    prepare: () => { stored = [{ path: script, sha256: 'a'.repeat(64) }]; },
    run: (gate) => runAllowlist(['remove', script], allowlistDeps(gate)),
    onRefused: 1,
    onAccepted: 0,
    noTerminal: {
      result: 1,
      stream: 'err',
      lines: () => [
        'shieldcortex allowlist remove must be run by a human in an interactive terminal.',
        `${NOT_A_TTY} pinning its own payload as "reviewed".`,
      ],
    },
  },
  {
    name: 'allowlist scan',
    command: 'shieldcortex allowlist scan',
    prepare: scheduleScript,
    run: (gate) => runAllowlist(['scan'], allowlistDeps(gate)),
    onRefused: 3,
    onAccepted: 0,
    noTerminal: {
      result: 3,
      stream: 'out',
      lines: () => [
        '',
        `1 new/changed need human review — run: ${BOLD}shieldcortex allowlist scan${RESET} in an interactive terminal.`,
      ],
    },
  },
  {
    name: 'allowlist scan --yes',
    command: 'shieldcortex allowlist scan --yes',
    prepare: scheduleScript,
    run: (gate) => runAllowlist(['scan', '--yes'], allowlistDeps(gate, 'approve')),
    onRefused: 1,
    onAccepted: 0,
    noTerminal: {
      result: 1,
      stream: 'err',
      lines: () => [
        'shieldcortex allowlist scan --yes must be run by a human in an interactive terminal.',
        `${NOT_A_TTY} batch-pinning its own payloads as "reviewed".`,
      ],
    },
  },
  {
    name: 'reviewScanItems',
    command: 'shieldcortex allowlist scan',
    run: (gate) => reviewScanItems(
      [{ path: script, status: 'new', networkHint: false, sources: ['glob'] }],
      allowlistDeps(gate),
    ),
    onRefused: nothingReviewed,
    onAccepted: { ...nothingReviewed, pinned: 1 },
    noTerminal: {
      result: nothingReviewed,
      stream: 'err',
      lines: () => [
        'shieldcortex allowlist scan review must be run by a human in an interactive terminal.',
        `${NOT_A_TTY} pinning its own payload as "reviewed".`,
      ],
    },
  },
  {
    name: 'the review in update',
    prepare: scheduleScript,
    run: (gate) => maybeReviewAllowlistAfterUpdate({ ...allowlistDeps(gate), updateFlow: true }),
    onRefused: undefined,
    onAccepted: undefined,
    noTerminal: {
      result: undefined,
      stream: 'out',
      lines: () => [`${DIM}${scriptsNeedAYes(1)} Review: shieldcortex allowlist scan${RESET}`],
    },
  },
  {
    name: 'unfreeze',
    command: 'shieldcortex unfreeze',
    prepare: () => {
      runFreezeCommand(['npm-publish', '--reason', 'hold'], { dir: home, home, user: 'op', streams: streams(true) });
      out = [];
    },
    run: ({ interactive, provenance }) =>
      runUnfreezeCommand(['npm-publish'], { dir: home, home, user: 'op', provenance, streams: streams(interactive) }),
    onRefused: 1,
    onAccepted: 0,
    noTerminal: {
      result: 1,
      stream: 'err',
      lines: () => [
        'unfreeze is operator-only: it needs a real terminal (TTY). An agent must',
        'not lift a freeze that binds it — that is the entire point of the freeze.',
      ],
    },
  },
  {
    name: 'the Action Guard question in setup',
    run: ({ interactive, provenance }) => offerActionGuardPosture({
      tty: interactive,
      provenance,
      ask: async () => { asked += 1; return '2'; },
      log: io.log,
      current: () => 'off',
      apply: (choice) => { applied.push(choice); },
    }),
    onRefused: null,
    onAccepted: 'watch-only',
    noTerminal: { result: null, stream: 'out', lines: () => ['', ...describeChooseCommands()] },
  },
];

/** Everything a place could write: the home tree, the allowlist, the posture. */
function state(): string {
  const files: Record<string, string> = {};
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else files[relative(home, p)] = readFileSync(p, 'utf8');
    }
  };
  walk(home);
  return JSON.stringify({ files, stored, applied });
}

let savedMarker: string | undefined;

beforeEach(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), 'sc-operator-')));
  script = join(home, 'job.sh');
  writeFileSync(script, 'echo hi\n');
  stored = [];
  applied = [];
  out = [];
  err = [];
  asked = 0;
  reads = 0;
  savedMarker = process.env.CLAUDECODE;
});

afterEach(() => {
  if (savedMarker === undefined) delete process.env.CLAUDECODE;
  else process.env.CLAUDECODE = savedMarker;
  rmSync(home, { recursive: true, force: true });
});

const counted = (verdict: ProvenanceVerdict) => {
  const check = Object.assign(() => { check.calls += 1; return verdict; }, { calls: 0 });
  return check;
};

describe.each(PLACES)('operator check: $name', (place) => {
  beforeEach(() => place.prepare?.());

  it('refused: nothing asked, nothing written', async () => {
    const before = state();
    const provenance = counted(refused);
    const result = await place.run({ interactive: true, provenance });
    expect(result).toEqual(place.onRefused);
    expect(state()).toBe(before);
    expect(asked).toBe(0);
    expect(provenance.calls).toBe(1);
    if (place.command) {
      expect(err).toEqual(describeProvenanceRefusal(refused, place.command));
      expect(err[0]).toBe(`${place.command} must be run by a human in a terminal the agent did not open.`);
    }
  });

  it('accepted: goes on and writes', async () => {
    const before = state();
    const provenance = counted(accepted);
    expect(await place.run({ interactive: true, provenance })).toEqual(place.onAccepted);
    expect(state()).not.toBe(before);
    expect(provenance.calls).toBe(1);
  });

  it('no terminal: its own lines and result, provenance not called', async () => {
    const before = state();
    const provenance = counted(refused);
    expect(await place.run({ interactive: false, provenance })).toEqual(place.noTerminal.result);
    const lines = place.noTerminal.lines();
    const printed = place.noTerminal.stream === 'out' ? out : err;
    expect(printed.slice(-lines.length)).toEqual(lines);
    expect(place.noTerminal.stream === 'out' ? err : out).toEqual([]);
    expect(state()).toBe(before);
    expect(asked).toBe(0);
    expect(provenance.calls).toBe(0);
  });

  it('uses operatorProvenance when none is injected', async () => {
    const before = state();
    process.env.CLAUDECODE = '1';
    expect(await place.run({ interactive: true })).toEqual(place.onRefused);
    expect(state()).toBe(before);
    expect(asked).toBe(0);
  });
});

describe('allowlist scan', () => {
  beforeEach(scheduleScript);

  it('refused: the list is still printed', async () => {
    await runAllowlistScan([], allowlistDeps({ interactive: true, provenance: () => refused }));
    expect(out.join('\n')).toContain('1 found');
    expect(out.join('').replace(/\s+/g, '')).toContain('job.sh');
  });

  it('--yes refused: only the refusal, no report and no list read', async () => {
    writeFileSync(join(home, '.hermes', 'cron', 'jobs.json'), '{not json');
    expect(await runAllowlistScan(['--yes'], allowlistDeps({ interactive: true, provenance: () => refused }))).toBe(1);
    expect(err).toEqual(describeProvenanceRefusal(refused, 'shieldcortex allowlist scan --yes'));
    expect(out).toEqual([]);
    expect(reads).toBe(0);
  });

  it.each([[['--json']], [['--json', '--yes']]])('%j reports without the check', async (argv) => {
    const provenance = counted(refused);
    expect(await runAllowlistScan(argv, allowlistDeps({ interactive: true, provenance }))).toBe(3);
    expect(JSON.parse(out.join('\n')).counts.new).toBe(1);
    expect(err).toEqual([]);
    expect(provenance.calls).toBe(0);
  });

  it('nothing to review: exit 0 without the check', async () => {
    writeFileSync(join(home, '.hermes', 'cron', 'jobs.json'), '{"jobs":[]}');
    const provenance = counted(refused);
    expect(await runAllowlistScan([], allowlistDeps({ interactive: true, provenance }))).toBe(0);
    expect(provenance.calls).toBe(0);
  });

  it('incomplete discovery keeps exit 1', async () => {
    writeFileSync(join(home, '.hermes', 'cron', 'jobs.json'), '{not json');
    expect(await runAllowlistScan([], allowlistDeps({ interactive: true, provenance: () => refused }))).toBe(1);
  });
});

describe('other texts and paths', () => {
  it.each([
    [1, '1 new or changed scheduled script is still unreviewed.'],
    [2, '2 new or changed scheduled scripts are still unreviewed.'],
  ])('update says in one line that the review was skipped: %i unreviewed', async (n, unreviewed) => {
    writeFileSync(join(home, 'second.sh'), 'echo two\n');
    scheduleScript();
    if (n === 2) {
      writeFileSync(
        join(home, '.hermes', 'cron', 'jobs.json'),
        JSON.stringify({ jobs: [{ script: '~/job.sh' }, { script: '~/second.sh' }] }),
      );
    }
    await maybeReviewAllowlistAfterUpdate({ ...allowlistDeps({ interactive: true, provenance: () => refused }), updateFlow: true });
    expect(out).toEqual([
      `${DIM}Script review skipped: the operator check refused. ${unreviewed} ` +
        'Run shieldcortex allowlist scan at the prompt of a terminal you opened yourself ' +
        `(over ssh: plain \`ssh host\` first).${RESET}`,
    ]);
    expect(err).toEqual([]);
  });

  it('setup says why it does not ask, then how to choose', async () => {
    await offerActionGuardPosture({ tty: true, provenance: () => refused, ask: async () => '2', log: io.log, apply: () => {} });
    expect(out).toEqual(['', `Not asking the Action Guard question here: ${DETAIL}`, ...describeChooseCommands('in a terminal you opened yourself')]);
    expect(out[out.length - 1]).toBe('Or re-run `shieldcortex setup` in a terminal you opened yourself to be asked.');
    expect(describeChooseCommands().pop()).toBe('Or re-run `shieldcortex setup` in a terminal to be asked.');
  });

  it.each([[[]], [['list']], [['verify']], [['--help']], [['add']], [['add', 'x', '--note']], [['remove']]])(
    'allowlist %j does not need the check',
    async (argv) => {
      const provenance = counted(refused);
      await runAllowlist(argv, allowlistDeps({ interactive: true, provenance }));
      expect(provenance.calls).toBe(0);
    },
  );

  it('freeze does not use the check', () => {
    process.env.CLAUDECODE = '1';
    expect(runFreezeCommand(['install', '--reason', 'hold'], { dir: home, home, streams: streams(true) })).toBe(0);
  });
});

describe.each<[string, () => unknown]>([
  ['throws', () => { throw new Error('no answer'); }],
  ['returns undefined', () => undefined],
  ['returns null', () => null],
  ['returns {}', () => ({})],
  ["returns { ok: 'yes' }", () => ({ ok: 'yes' })],
  ['refuses without a detail', () => ({ ok: false, chain: [] })],
  ['refuses without a chain', () => ({ ok: false, detail: 'x' })],
  ['refuses with an empty detail', () => ({ ok: false, detail: ' ', chain: [] })],
  ['refuses with a chain that is not text', () => ({ ok: false, detail: 'x', chain: [null] })],
])('a check that %s is a refusal', (_name, answer) => {
  const NOT_COMPLETED = 'the operator check could not be completed.';
  const provenance = answer as () => ProvenanceVerdict;

  it('in the helper', () => {
    expect(requireOperator({ command: 'shieldcortex x', notTerminal: [], interactive: true, provenance, err: io.error })).toBe(false);
    expect(err).toEqual(describeProvenanceRefusal({ ok: false, reason: null, detail: NOT_COMPLETED, chain: [] }, 'shieldcortex x'));
  });

  it('in provenanceOnce, which keeps it', () => {
    let calls = 0;
    const once = provenanceOnce(() => { calls += 1; return provenance(); });
    expect([once(), once()].map((v) => [v.ok, v.detail])).toEqual([[false, NOT_COMPLETED], [false, NOT_COMPLETED]]);
    expect(calls).toBe(1);
  });

  it('in setup, which goes on without asking', async () => {
    const picked = await offerActionGuardPosture({
      tty: true,
      provenance,
      ask: async () => { asked += 1; return '2'; },
      log: io.log,
      apply: (choice) => { applied.push(choice); },
    });
    expect(picked).toBeNull();
    expect(asked).toBe(0);
    expect(applied).toEqual([]);
    expect(out[1]).toBe(`Not asking the Action Guard question here: ${NOT_COMPLETED}`);
  });
});

describe('requireOperator', () => {
  const check = (over: Partial<Parameters<typeof requireOperator>[0]>) =>
    requireOperator({ command: 'shieldcortex x', notTerminal: ['no terminal'], interactive: true, err: io.error, ...over });

  it('asks for the terminal first', () => {
    const provenance = counted(refused);
    expect(check({ interactive: false, provenance })).toBe(false);
    expect(err).toEqual(['no terminal']);
    expect(provenance.calls).toBe(0);
  });

  it('prints nothing when it passes', () => {
    expect(check({ provenance: () => accepted })).toBe(true);
    expect(err).toEqual([]);
  });

  it('provenanceOnce asks once and keeps the answer', () => {
    const provenance = counted(refused);
    const once = provenanceOnce(provenance);
    expect([once(), once()]).toEqual([refused, refused]);
    expect(provenance.calls).toBe(1);
  });

  it('the approve text, word for word', () => {
    expect(describeProvenanceRefusal({ ...refused, detail: 'a — b' }, 'shieldcortex approve')).toEqual([
      'shieldcortex approve must be run by a human in a terminal the agent did not open.',
      'Refusing: a — b',
      '  ancestry: one ← two',
      '  If you are a person: log in with plain `ssh host` first, or open the terminal app on the machine itself, then run the command at that prompt.',
      "  A command given to ssh directly, or an editor's remote terminal, can be refused. An agent should ask its person to run it.",
    ]);
  });

  it('cleans process names for display', () => {
    const verdict = { ...refused, detail: 'a\x1b[2J — b\nc', chain: ['o\x1b[31mne', 't\u202ewo'] };
    expect(describeProvenanceRefusal(verdict, 'shieldcortex x').slice(1, 3)).toEqual([
      'Refusing: a — b⏎c',
      '  ancestry: one ← two',
    ]);
  });
});

it('each source file that uses the list writers also calls requireOperator', () => {
  const src = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
  const writers = readdirSync(src, { recursive: true, encoding: 'utf8' })
    .map((f) => f.replace(/\\/g, '/'))
    .filter((f) => f.endsWith('.ts') && !f.includes('__tests__/') && f !== 'cloud/config.ts')
    .filter((f) => /\b(?:pinReviewedScript|setReviewedScripts)\b/.test(readFileSync(join(src, f), 'utf8')));
  expect(writers).toEqual(expect.arrayContaining(['cli/allowlist.ts', 'cli/allowlist-scan.ts']));
  expect(writers.filter((f) => !readFileSync(join(src, f), 'utf8').includes('requireOperator({'))).toEqual([]);
});
