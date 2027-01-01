/**
 * What an `autoApprove` entry releases when a command name is filled in or a
 * home-wide search joins another reason: a reason that joins others releases the
 * call only together with them.
 * The clock stands still but where a test moves it. Every command is a string; none is run.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { PROMPT_ONLY_SIGNALS, autoApproveCovers } from '../../../../plugins/openclaw/interceptor.js';
import * as guard from '../tool-action-guard.js';

const { __furtherJudgingForTest: seam, evaluateToolCall } = guard;
type ToolGuardVerdict = guard.ToolGuardVerdict;

const PUSH = 'git push';
const DROP = `${PUSH} origin :z`;
const FORCE = `push --${'force'} origin a`;
const FILLED = `a=g; b=it; $a$b ${FORCE}`;
const DESTROY = ['terraform', 'destroy'].join(' ');
const RUN = `c=terraform; $c ${DESTROY.split(' ')[1]} -auto-approve`;
const NAME = 'a=su; ${a}do id';
const SEARCH = `grep -r "${'private'} key" ~`;
const ROOT = 'sudo ls /root';

const judge = (command: string, files: Record<string, string> = {}): ToolGuardVerdict =>
  evaluateToolCall('Bash', { command }, undefined, { resolveScriptSource: (path: string) => files[path] ?? null });
const releases = (entries: string[], v: ToolGuardVerdict): boolean => autoApproveCovers(entries, v);

const realNow = seam.now;
beforeEach(() => { seam.now = () => 0; });
afterEach(() => {
  seam.now = realNow;
  if (guard.__additionsForTest) delete guard.__additionsForTest.judging;
});

describe('a reason that joins another one', () => {
  it.each<[string, string, string, string]>([
    ['a filled name behind a redirection', `>log ${DROP}; ${FILLED}`, 'git-delete-branch', 'git-force-push'],
    ['a filled name on joined lines', `${DROP.replace(' ', ' \\\n')}; ${FILLED}`, 'git-delete-branch', 'git-force-push'],
    ['a filled name', `${DROP}; ${RUN}`, 'git-delete-branch', 'destroy-data-or-infra'],
    ['a filled name, first', `${RUN}; ${DROP}`, 'git-delete-branch', 'destroy-data-or-infra'],
    ['a home-wide search', `${DROP}; ${SEARCH}`, 'git-delete-branch', 'touch-sensitive-path'],
    ['a home-wide search as root', `sudo ${SEARCH}`, 'privilege-escalation', 'touch-sensitive-path'],
  ])('%s: only both names release the call', (_name, command, held, added) => {
    const v = judge(command);
    expect(v.decision).toBe('require_approval');
    expect([...v.signals].sort()).toEqual([held, added].sort());
    expect([[added], [held], [v.action], [v.family]].map(entries => releases(entries, v))).toEqual([false, false, false, false]);
    expect(releases([held, added], v)).toBe(true);
  });

  it('in a script it is the same', () => {
    const v = judge('bash x.sh', { 'x.sh': `${DROP}\n${RUN}\n` });
    expect([...v.signals].sort()).toEqual(['destroy-data-or-infra', 'git-delete-branch']);
    expect(v.signals.map(s => releases([s], v))).toEqual([false, false]);
    expect(releases([...v.signals], v)).toBe(true);
  });

  it('a filled name beside a call that asks as typed: only both names release the call', () => {
    const v = judge(`${ROOT}; ${FILLED}`);
    expect([v.signals, v.extraSignals]).toEqual([['privilege-escalation', 'git-force-push'], undefined]);
    expect([releases(['git-force-push'], v), releases(['privilege-escalation'], v), releases([...v.signals], v)]).toEqual([false, false, true]);
  });
});

describe('an added reason beside a push setting or a push option', () => {
  const SETTING = 'git config remote.z.mirror true';

  it.each<[string, string, string]>([
    ['a filled name', RUN, 'destroy-data-or-infra'],
    ['a home-wide search', SEARCH, 'touch-sensitive-path'],
  ])('%s: only both names release the call', (_name, command, added) => {
    expect(releases(['git-force-push'], judge(SETTING))).toBe(true);
    for (const text of [`${command}; ${SETTING}`, `${SETTING}; ${command}`]) {
      const v = judge(text);
      expect([v.decision, [...v.signals].sort()]).toEqual(['require_approval', ['git-force-push', added].sort()]);
      expect([[added], ['git-force-push'], [v.action], [v.family]].map(entries => releases(entries, v))).toEqual([false, false, false, false]);
      expect(releases(['git-force-push', added], v)).toBe(true);
    }
  });

  it('a filled name: only both names release the call', () => {
    const v = judge(`a=git; $a push --${'force'}-with-lease origin a; ${PUSH} --prune z`);
    expect([v.decision, v.signals, v.extraSignals]).toEqual(['require_approval', ['git-delete-branch', 'git-force-push'], undefined]);
    expect([releases(['git-force-push'], v), releases(['git-delete-branch'], v), releases([...v.signals], v)]).toEqual([false, false, true]);
  });

  describe('a filled name beside a reason that only a further reading finds', () => {
    const LS = 'a=l; ${a}s';
    const JOINED = DROP.replace(' ', ' \\\n');
    const rows: Array<[name: string, command: string, files?: Record<string, string>]> = [
      ['the setting last', `>log ${DROP}; ${LS}; ${SETTING}`], ['the setting first', `${SETTING}; ${LS}; >log ${DROP}`],
      ['an option', `>log ${DROP}; ${LS}; ${PUSH} --mirror`], ['a setting for one push', `>log ${DROP}; ${LS}; git -c remote.origin.mirror=true push`],
      ['a joined line', `${JOINED}; ${LS}; ${SETTING}`], ['a script', 'bash x.sh', { 'x.sh': `>log ${DROP}\n${LS}\n${SETTING}\n` }],
    ];

    it.each(rows)('%s: only the typed reason releases the call', (_name, command, files = {}) => {
      const v = judge(command, files);
      expect([v.decision, v.signals, v.action]).toEqual(['require_approval', ['git-delete-branch'], 'delete_branch']);
      expect(v.extraSignals).toContain('git-force-push');
      const others = [...v.extraSignals!, 'force_push', 'delete_file'];
      expect(others.filter(name => releases([name], v))).toEqual([]);
      expect(releases(others, v)).toBe(false);
      expect([releases(['git-delete-branch'], v), releases(['delete_branch'], v)]).toEqual([true, true]);
    });

    it('a name that has a reason: only both names release the call', () => {
      const v = judge(`>log ${DROP}; c=terraform; $c destroy -auto-approve; ${SETTING}`);
      expect([v.decision, v.signals, v.action]).toEqual(['require_approval', ['git-delete-branch', 'destroy-data-or-infra'], 'delete_branch']);
      expect(v.extraSignals).toContain('git-force-push');
      const others = [...v.extraSignals!, 'force_push', 'delete_file'];
      expect([...others, ...v.signals, 'delete_branch'].filter(name => releases([name], v))).toEqual([]);
      expect(releases(others, v)).toBe(false);
      expect(releases([...v.signals], v)).toBe(true);
    });

    it.each([
      ['with a push setting', `>log ${DROP}; ${LS}; ${SETTING}`], ['without one', `>log ${DROP}; ${LS}`],
    ])('%s: an autoApprove entry for the push reason leaves the call held', (_name, command) => {
      const v = judge(command);
      expect({ decision: v.decision, covered: autoApproveCovers(['git-force-push'], v) }).toEqual({ decision: 'require_approval', covered: false });
      expect(autoApproveCovers(['git-delete-branch'], v)).toBe(true);
    });

    it('a file is read once for all of these judgements', () => {
      const texts = [`>log ${DROP}\n${LS}\n${SETTING}\n`, 'ls\n'];
      let reads = 0;
      const v = evaluateToolCall('Bash', { command: 'bash x.sh' }, undefined, { resolveScriptSource: () => texts[reads++] ?? null });
      expect([reads, v.signals]).toEqual([1, ['git-delete-branch']]);
    });
  });

  it('a filled name gives a push setting its reason', () => {
    const v = judge('a=git; $a config remote.z.mirror true');
    expect([v.decision, v.signals]).toEqual(['require_approval', ['git-force-push']]);
  });
});

describe('quoted text in front of a pipe', () => {
  const QUOTED = `echo '${DESTROY} -auto-approve' | sh`;
  const SUDO = "echo 'sudo id' | bash";
  const MIRROR = 'git config remote.z.mirror true';

  it.each<[string, string[]]>([
    [QUOTED, []], [SUDO, []], [`${DROP}; ${QUOTED}`, ['git-delete-branch']], [`${QUOTED}; ${DROP}`, ['git-delete-branch']],
    [`${QUOTED}; ${MIRROR}`, ['git-force-push']], [`${MIRROR}; ${QUOTED}`, ['git-force-push']], [`${ROOT}; ${QUOTED}`, ['privilege-escalation']],
    [`${ROOT}; ${SUDO}`, ['privilege-escalation']], [`${SUDO} && >log ${DROP}`, ['git-delete-branch']], [`${SUDO}; ${PUSH} origin a`, []],
  ])('%s: has the answer of the rest of the call', (command, signals) => {
    const v = judge(command);
    expect([v.decision, v.signals.filter(s => s !== 'git-mutate')]).toEqual([signals.length > 0 ? 'require_approval' : 'allow', signals]);
    if (signals.length > 0) expect(releases(signals, v)).toBe(true);
  });
});

describe('an added reason in a later group of scripts', () => {
  // Scripts that are judged in more than one group.
  const plain = Object.fromEntries(Array.from({ length: 16 }, (_, k) => [`s${k}.sh`, `ls ${k}\n`]));
  const scripts = Object.keys(plain).map(f => `bash ${f}`).join('; ');

  it.each<[string, string, Record<string, string>]>([
    ['a script', scripts, { 's0.sh': `${DROP}\n`, 's15.sh': `${RUN}\n` }], ['the call', `${DROP}; ${scripts}`, { 's15.sh': `${RUN}\n` }],
  ])('joins the reason of %s: only both names release the call', (_name, command, files) => {
    const v = judge(command, { ...plain, ...files });
    expect([v.decision, [...v.signals].sort()]).toEqual(['require_approval', ['destroy-data-or-infra', 'git-delete-branch']]);
    expect(v.signals.map(s => releases([s], v))).toEqual([false, false]);
    expect(releases([...v.signals], v)).toBe(true);
  });

  it.each<[string, string, string, string]>([
    ['a redirection', `>log ${DROP}`, 'git-delete-branch', ''], ['a joined line', DROP.replace(' ', ' \\\n'), 'git-delete-branch', ''],
    ['a redirection, with an allowed push', `>log ${DESTROY} -auto-approve`, 'destroy-data-or-infra', `${PUSH} origin a`],
  ])('a filled name and a reason behind %s in two groups: only both names release the call', (_name, held, reason, beside) => {
    for (const [name, last] of [['s0.sh', 's15.sh'], ['s15.sh', 's0.sh']] as const) {
      const v = judge(scripts, { ...plain, [name]: 'a=su; ${a}do id\n', [last]: `${held}\n${beside}\n` });
      expect([v.decision, [...v.signals].sort()]).toEqual(['require_approval', [reason, 'privilege-escalation'].sort()]);
      expect([['privilege-escalation'], [reason], ['privilege-escalation', 'git-mutate']].map(e => releases(e, v))).toEqual([false, false, false]);
      expect(releases(['privilege-escalation', reason], v)).toBe(true);
    }
  });

  it('a filled name beside quoted text with the same words joins the reason of another group', () => {
    const v = judge(scripts, { ...plain, 's0.sh': "a=su; ${a}do id\necho 'sudo id' | bash\n", 's15.sh': `>log ${DROP}\n` });
    expect([v.decision, [...v.signals].sort()]).toEqual(['require_approval', ['git-delete-branch', 'privilege-escalation']]);
    expect(v.signals.map(s => releases([s], v))).toEqual([false, false]);
    expect(releases([...v.signals], v)).toBe(true);
  });

  it('a typed reason there stays on the record', () => {
    const v = judge(scripts, { ...plain, 's0.sh': `${DROP}\n`, 's15.sh': `${DESTROY} -auto-approve\n` });
    expect([v.signals, v.extraSignals]).toEqual([['git-delete-branch'], ['destroy-data-or-infra']]);
    expect([releases(['destroy-data-or-infra'], v), releases(['git-delete-branch'], v)]).toEqual([false, true]);
  });
});

describe('the name of an allowed command beside an added reason', () => {
  it('is on the record when only a later group of scripts has it', () => {
    const files = Object.fromEntries(Array.from({ length: 18 }, (_, k) => [`s${k}.sh`, k === 17 ? `${PUSH} origin a\n` : `ls ${k}\n`]));
    const v = judge(`${NAME}\n${Object.keys(files).map(f => `bash ${f}`).join('; ')}`, files);
    expect([v.signals, v.extraSignals]).toEqual([['privilege-escalation'], ['git-mutate']]);
    expect(releases(['git-mutate'], v)).toBe(false);
  });

  it.each<[string, string, string[]]>([
    ['a filled name', `${NAME}; ${PUSH} origin a`, ['privilege-escalation']],
    ['a home-wide search', `${SEARCH}; ${PUSH} origin a`, ['touch-sensitive-path']],
    ['a reason behind a redirection, too', `${NAME} && >log ${DROP}`, ['git-delete-branch', 'privilege-escalation']],
    ['a push option, too', `${PUSH} --prune z; ${NAME}; >log ${DROP}`, ['git-delete-branch', 'privilege-escalation']],
  ])('%s: is on the record and releases nothing', (_name, command, signals) => {
    const v = judge(command);
    expect([v.decision, [...v.signals].sort()]).toEqual(['require_approval', signals]);
    expect(v.extraSignals).toContain('git-mutate');
    expect(releases(['git-mutate'], v)).toBe(false);
  });
});

describe('a reason that stands alone or is typed as well', () => {
  it.each<[string, string]>([[FILLED, 'git-force-push'], [RUN, 'destroy-data-or-infra'], [SEARCH, 'touch-sensitive-path']])('%s: its name releases the call', (command, name) => {
    const v = judge(command);
    expect([v.decision, v.signals]).toEqual(['require_approval', [name]]);
    expect(releases([name], v)).toBe(true);
  });

  it('each name of a call that is typed releases it, also when a filled name gives the same command', () => {
    const v = judge(`${ROOT}; ${DESTROY}; ${RUN}`);
    expect([...v.signals].sort()).toEqual(['destroy-data-or-infra', 'privilege-escalation']);
    expect(v.signals.map(s => releases([s], v))).toEqual([true, true]);
  });
});

/** Every order of `items`. */
const orders = <T>(items: readonly T[]): T[][] =>
  (items.length < 2 ? [[...items]] : items.flatMap((x, k) => orders(items.filter((_, i) => i !== k)).map(rest => [x, ...rest])));

describe('an added reason in one of several command fields', () => {
  const FIELDS = ['command', 'cmd', 'script'];
  const call = (texts: readonly string[]): ToolGuardVerdict => evaluateToolCall('Bash', Object.fromEntries(texts.map((t, k) => [FIELDS[k]!, t])));
  const MIRROR = `git config remote.z.mirror true; ${PUSH} z`;
  const TYPED = `${DESTROY} -auto-approve`;

  it.each<[name: string, texts: string[], addition: string, typed: string, added: string]>([
    ['a push setting and a reason, then a filled name', [`${MIRROR}; ${NAME}`, TYPED], NAME, 'destroy-data-or-infra', 'privilege-escalation'],
    ['a push setting, a reason and a filled name', [MIRROR, TYPED, NAME], NAME, 'destroy-data-or-infra', 'privilege-escalation'],
    ['a push setting, a reason and a home-wide search', [MIRROR, TYPED, SEARCH], SEARCH, 'destroy-data-or-infra', 'touch-sensitive-path'],
    ['a filled name and a reason behind a redirection', [NAME, `>log ${DROP}`], NAME, 'git-delete-branch', 'privilege-escalation'],
    ['the same with an ordinary command', [NAME, `>log ${DROP}`, 'ls -l'], NAME, 'git-delete-branch', 'privilege-escalation'],
  ])('%s: the typed reason holds the call, and only both names release it', (_name, texts, addition, typed, added) => {
    for (const order of orders(texts)) {
      const v = call(order);
      const without = call(order.map(t => t.replace(addition, 'ls')));
      expect({ order, signals: without.signals, alone: releases([typed], without) }).toEqual({ order, signals: [typed], alone: true });
      const { decision, family, action, reason } = without;
      expect({ order, decision: v.decision, family: v.family, action: v.action, reason: v.reason, signals: v.signals })
        .toEqual({ order, decision, family, action, reason, signals: [typed, added] });
      const names = [...v.signals, ...(v.extraSignals ?? []), v.action, v.family];
      expect(names.filter(name => releases([name], v))).toEqual([]);
      expect(releases(names.filter(name => ![typed, action, family].includes(name)), v)).toBe(false);
      expect(releases([typed, added], v)).toBe(true);
      expect(v.matches?.map(m => m.signal)).toEqual([...(without.matches ?? []).map(m => m.signal), added]);
    }
  });

  it('a name that a field gave before, though another one outranks it, is not a new one', () => {
    for (const order of orders([ROOT, `${DESTROY} -auto-approve`])) {
      const [v, without] = [RUN, 'ls'].map(third => call([...order, third])) as [ToolGuardVerdict, ToolGuardVerdict];
      expect([v.signals, v.reason]).toEqual([without.signals, without.reason]);
      expect(v.signals).toHaveLength(1);
      expect(releases([...v.signals], v)).toBe(true);
    }
  });
});

describe('an entry that releases the call without the addition', () => {
  it('releases it still when no new name is found', () => {
    const v = judge(`${ROOT}; ${NAME}`);
    expect(v.signals).toEqual(['privilege-escalation']);
    expect([['privilege-escalation'], [v.action]].map(entries => releases(entries, v))).toEqual([true, true]);
  });

  it('keeps its record as it is when nothing joins it', () => {
    const v = judge('bash s1.s\\\nh', { 's1.sh': 'su x\n' });
    expect([v.signals, v.extraSignals]).toEqual([['privilege-escalation', 'opaque-script-invocation'], ['privilege-escalation']]);
  });

  it('is held for its persistence alone only while no name joins', () => {
    const call = (command: string): ToolGuardVerdict => evaluateToolCall('exec', { command, background: true });
    const [plain, v] = [call('ls'), call(NAME)];
    expect([plain.signals, plain.persistenceLift !== undefined]).toEqual([['persistence-risk'], true]);
    expect([v.signals, v.reason, v.persistenceLift]).toEqual([['persistence-risk', 'privilege-escalation'], plain.reason, undefined]);
    expect(v.signals.map(s => releases([s], v))).toEqual([false, false]);
  });

  it('does not when one is', () => {
    const v = judge(`${ROOT}; ${RUN}`);
    expect(v.signals).toEqual(['privilege-escalation', 'destroy-data-or-infra']);
    expect([['privilege-escalation'], ['destroy-data-or-infra'], [v.action]].map(entries => releases(entries, v))).toEqual([false, false, false]);
  });

  it('the name of an ordinary push in one of many scripts stays on the record', () => {
    const files = Object.fromEntries(Array.from({ length: 17 }, (_, k) => [`s${k}.sh`, `ls ${k}\n`]));
    files['s1.sh'] = `${PUSH} origin a; a=git; $a config remote.z.mirror true\n`;
    files['s15.sh'] = `date -u && ${RUN}\n`;
    const v = judge(Object.keys(files).map(f => `bash ${f}`).join('; '), files);
    expect(v.decision).toBe('require_approval');
    expect([v.signals, v.extraSignals]).toEqual([['git-force-push', 'destroy-data-or-infra'], ['git-mutate']]);
    expect(v.matches?.map(m => m.signal).sort()).toEqual(['destroy-data-or-infra', 'git-force-push', 'git-mutate']);
    expect(releases(['git-mutate'], v)).toBe(false);
  });
});

describe('when time runs out', () => {
  const TIME = 'script-check-time-limit';
  // A program that prints what a shell runs is read behind the command itself.
  const PRINTED = `python3 -c "print('true')" | sh`;
  const CALLS: Array<[name: string, command: string]> = [['allowed', `${RUN}; ${PRINTED}`], ['asked about', `${ROOT}; ${RUN}; ${PRINTED}`]];
  const READERS: Array<[name: string, options?: guard.ToolGuardOptions]> = [['without a script reader'], ['with one', { resolveScriptSource: () => null }]];
  const cases = CALLS.flatMap(([call, command]) => READERS.map(([reader, options]) => [call, reader, command, options] as const));
  /** As it is enforced: no entry releases a call with a name that only a person may answer. */
  const lets = (entries: string[], v: ToolGuardVerdict): boolean => !v.signals.some(s => PROMPT_ONLY_SIGNALS.includes(s)) && releases(entries, v);
  const all = (v: ToolGuardVerdict): string[] => [...v.signals, ...(v.extraSignals ?? []), v.action, v.family];

  /** The answer for `command` when reading `at` of the clock and all later ones give `time`. */
  const at = (command: string, options: guard.ToolGuardOptions | undefined, step: number, time: number): ToolGuardVerdict => {
    let looks = 0;
    seam.now = () => (looks++ >= step ? time : 0);
    return evaluateToolCall('Bash', { command }, undefined, options);
  };
  /** How often the clock is read before the judgement with the additions begins. */
  const looksBefore = (command: string, options?: guard.ToolGuardOptions): number => {
    let looks = 0;
    let before = 0;
    seam.now = () => { looks++; return 0; };
    guard.__additionsForTest.judging = () => { before = looks; };
    evaluateToolCall('Bash', { command }, undefined, options);
    delete guard.__additionsForTest.judging;
    return before;
  };
  /** A call that is allowed without the additions asks, and one that asks keeps its answer. */
  const expectHeld = (name: string, command: string, v: ToolGuardVerdict, found: string[]): void => {
    expect(v.decision).toBe('require_approval');
    if (name === 'allowed') {
      expect(v.signals).toEqual(expect.arrayContaining([TIME, ...found]));
      expect(lets(all(v), v)).toBe(false);
    } else {
      seam.now = () => 0;
      const without = judge(command.replace(RUN, 'ls'));
      expect([v.signals, v.reason, v.action]).toEqual([[...without.signals, ...found], without.reason, without.action]);
      expect(v.extraSignals).toContain(TIME);
      expect(all(v).filter(n => lets([n], v))).toEqual(found.length > 0 ? [] : all(without).filter(n => lets([n], without)));
    }
  };

  it('in the judgement of the typed words, a call with a filled name is held and no entries release it', () => {
    const files = Object.fromEntries(Array.from({ length: 20 }, (_, k) => [`s${k}.sh`, k === 0 ? `${NAME}\n` : `ls ${k}\n`]));
    const command = (first: string): string => `git config remote.z.mirror true; ${PUSH} z; ${first}${Object.keys(files).map(f => `bash ${f}`).join('; ')}`;
    const options = { resolveScriptSource: (path: string) => files[path] ?? null };
    let looks = 0;
    seam.now = () => { looks++; return 0; };
    evaluateToolCall('Bash', { command: command('') }, undefined, options);
    const plain = { resolveScriptSource: (path: string) => (path === 's0.sh' ? 'ls 0\n' : files[path] ?? null) };
    let held = 0;
    for (let step = 0; step < looks; step++) {
      if (!at(command(''), plain, step, 6_000).signals.includes(TIME)) continue;
      held++;
      const v = at(command(''), options, step, 6_000);
      expect({ step, time: v.signals.includes(TIME), released: lets(all(v), v) }).toEqual({ step, time: true, released: false });
    }
    expect(held).toBeGreaterThan(0);
  });

  it.each(cases)('in the judgement with the additions, a call that is %s, %s', (name, _reader, command, options) => {
    let looks = -1;
    seam.now = () => (looks < 0 ? 0 : 60_000 * looks++);
    guard.__additionsForTest.judging = () => { looks = 0; };
    const v = evaluateToolCall('Bash', { command }, undefined, options);
    expect(looks).toBeGreaterThan(1);
    expectHeld(name, command, v, ['destroy-data-or-infra']);
  });

  it.each(cases)('before it starts, a call that is %s, %s', (name, _reader, command, options) => {
    const last = looksBefore(command, options) - 1;
    const limit = options ? 9_000 : 900;
    let began = 0;
    guard.__additionsForTest.judging = () => { began++; };
    at(command, options, last, limit);
    expect(began).toBe(1);
    const v = at(command, options, last, limit + 1);
    expect(began).toBe(1);
    expectHeld(name, command, v, []);
  });

  it.each(cases)('the same when it fails, a call that is %s, %s', (name, _reader, command, options) => {
    guard.__additionsForTest.judging = () => { throw new Error('no judgement with the additions'); };
    expectHeld(name, command, evaluateToolCall('Bash', { command }, undefined, options), []);
  });

  it('a name that was only on the record does not become a reason', () => {
    // The script that the call writes and runs is judged behind the call itself.
    const command = `>log ${DROP}\ncat > q.sh <<'E'\nls\nE\nbash q.sh; a=l; \${a}s`;
    const without = judge(command.replace('a=l; ${a}s', 'ls'));
    expect([without.signals, without.extraSignals]).toEqual([['git-delete-branch', 'opaque-script-invocation'], ['git-mutate']]);
    let cut = 0;
    for (let step = 0; step < 20; step++) {
      let looks = -1;
      seam.now = () => (looks < 0 || looks++ < step ? 0 : 3_000);
      guard.__additionsForTest.judging = () => { looks = 0; };
      const v = judge(command);
      if (v.extraSignals?.includes(TIME)) cut++;
      expect({ step, signals: v.signals, released: releases(['git-delete-branch'], v) }).toEqual({ step, signals: without.signals, released: true });
      expect(v.extraSignals).toContain('git-mutate');
    }
    expect(cut).toBeGreaterThan(0);
  });

  it('without a script reader the limit counts from the start of the call for both judgements', () => {
    const command = `${ROOT}; ${RUN}; ${PRINTED}`;
    const last = looksBefore(command) - 1;
    // 900 ms at the start of the second one: it has 900 ms left, and not 1,800.
    let looks = 0;
    seam.now = () => (looks++ < last ? 0 : looks <= last + 2 ? 900 : 1_800);
    expect(evaluateToolCall('Bash', { command }).extraSignals).toContain(TIME);
    looks = 0;
    seam.now = () => (looks++ < last ? 0 : looks <= last + 2 ? 900 : 1_700);
    expect(evaluateToolCall('Bash', { command }).extraSignals ?? []).not.toContain(TIME);
  });
});
