/**
 * Action Guard finds the script a command runs with the shell's own redirect
 * rules: a redirect may stand anywhere in a command, its target is not a word
 * of the command, and a shell with no script operand runs what stdin names.
 *
 * Classifier input only: nothing here is executed. The marker is `sudo true`,
 * which is harmless and normally asks.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import {
  __furtherJudgingForTest,
  __shellReadingForTest,
  evaluateToolCall,
  SHELL_READING_STEPS,
  type ToolGuardVerdict,
} from '../tool-action-guard.js';
import { PHASE2_FIXTURES } from './fixtures/adr002/phase2.js';

const MARK = 'sudo true\n';
const ESC = 'privilege-escalation';
const OPAQUE = 'opaque-script-invocation';

const realNow = __furtherJudgingForTest.now;
beforeEach(() => { __furtherJudgingForTest.now = () => 0; });
afterEach(() => { __furtherJudgingForTest.now = realNow; delete __shellReadingForTest.read; });

/** Rows for `it.each` whose names count the cases; the command shows in a failure. */
const cases = (commands: string[]): Array<[number, string]> => commands.map((c, i) => [i + 1, c]);

type Files = Record<string, string>;
function run(command: string, files: Files): { v: ToolGuardVerdict; asked: string[] } {
  const asked: string[] = [];
  const v = evaluateToolCall('Bash', { command }, undefined, {
    resolveScriptSource: p => { asked.push(p); return Object.hasOwn(files, p) ? files[p]! : null; },
  });
  return { v, asked };
}
const outcome = (v: ToolGuardVerdict) => ({ decision: v.decision, severity: v.severity, signals: [...v.signals].sort() });
const markFor = (command: string): string => /python/.test(command) ? 'import os\nos.system("sudo true")\n' : MARK;
const reads = (command: string): void => {
  const { v, asked } = run(command, { '/w/f': markFor(command) });
  expect({ command, asked: asked.includes('/w/f'), decision: v.decision, esc: v.signals.includes(ESC) })
    .toEqual({ command, asked: true, decision: 'require_approval', esc: true });
};
/** `path` is a redirect target or data here, not a script. */
const doesNotAskFor = (command: string, path = '/w/out'): void => {
  expect({ command, asked: run(command, { '/w/f': 'echo hi\n', '/w/out': MARK }).asked.includes(path) })
    .toEqual({ command, asked: false });
};

const HELD = [
  '927/script-writes-openclaw-config-control', '927/external-post-sourced-env-control',
  '874/folded-script-install-stop-control', '1077/description-doc-held', '1077/doc-readback-held',
  '1077/triple-quoted-pairing-held', '1077/triple-quoted-command-held',
  '1096/b-cont-click-after-continuation', '1096/b-cont-help-across-continuation-cr',
  '1096/b-cont-shell-out-across-continuation-cr', '1096/b-comment-backslash-then-import-click',
  '1096/b-comment-string-hash-then-continuation', '1096/b-fspec-spec-swallows-no-import',
  '1096/b-fspec-actual-expression-held', '1096/b-fspec-nested-shell-out-held',
  '1096/older-import-click-control', '1096/older-help-call-control',
  '927/external-post-sourced-credential-control',
];
const ALLOWED = [
  '927/loopback-post-sourced-env', '927/loopback-post-sourced-credential', '512/python-file-reads-tmp-json-control',
  '634/script-resolved', '874/verify-dist-patches', '1096/b-cont-aliased-import-relieved',
  '1096/b-cont-from-import-relieved', '1096/b-comment-help-in-comment-relieved',
  '1096/b-fspec-harmless-literal-relieved', '1096/older-help-readback-alias',
];
const FORMS: Record<string, (program: string, script: string) => string> = {
  'descriptor copy before the script': (p, f) => `${p} 2>&1 ${f}`,
  'descriptor copy first': (p, f) => `2>&1 ${p} ${f}`,
  'output file before the script': (p, f) => `${p} >/dev/null ${f}`,
  'output file first': (p, f) => `>/dev/null ${p} ${f}`,
  'control, redirects after': (p, f) => `${p} ${f} >/dev/null 2>&1`,
};

/** This form carries the unread mark beside the plain call's names, and a name
 *  of the same tier goes on record (`extraSignals`), as for any script read
 *  after the first ones. */
const ALSO_MARKED = 'descriptor copy before the script';

describe('committed script calls, a redirect before the script', () => {
  for (const [name, form] of Object.entries(FORMS)) {
    it.each([...HELD.map(id => [id, 'held']), ...ALLOWED.map(id => [id, 'allowed'])])(`${name}: %s (%s) answers as the plain call`, (id, kind) => {
      const f = PHASE2_FIXTURES.find(x => x.id === id);
      const command = f?.args?.command;
      if (typeof command !== 'string') throw new Error(`the committed row ${id} moved`);
      const files = f?.files ?? {};
      const plain = run(command, files).v;
      expect(plain.decision === 'allow').toBe(kind === 'allowed');
      const at = command.indexOf(' ');
      const { v } = run(form(command.slice(0, at), command.slice(at + 1)), files);
      const want = outcome(plain);
      if (name === ALSO_MARKED) want.signals = [...new Set([...want.signals, OPAQUE])].sort();
      if (name === ALSO_MARKED && want.severity === 'benign') want.severity = 'sensitive';
      const names = name === ALSO_MARKED ? [...new Set([...v.signals, ...(v.extraSignals ?? [])])] : v.signals;
      expect(outcome({ ...v, signals: names })).toEqual(want);
    });
  }
});

describe('a redirect may stand anywhere in a command', () => {
  const REDIRECTS = [
    '>/dev/null', '> /dev/null', '2>/dev/null', '2> /dev/null', '</dev/null', '< /dev/null', '0</dev/null', '>>/w/out', '>|/w/out',
    '>| /w/out', '&>/dev/null', '&> /dev/null', '&>>/w/out', '>&/dev/null', '>& /dev/null', '2>&1', '>&2', '1>&2', '2>&-', '3<&0',
    '<>/w/out', "<<<''", "<<< 'a b'", '{fd}>/w/out', ">'/w/a|b'", '>"$(date).log"', '> "/w/a b"', '2>/dev/null >/w/out',
    '> >(cat)', '2> >(tee /w/out)',
  ];
  it.each(cases(REDIRECTS))('redirect %i', (_n, r) => {
    reads(`${r} python3 /w/f`);
    reads(`python3 ${r} /w/f`);
    reads(`bash ${r} /w/f`);
    reads(`${r} /w/f`);
    reads(`source ${r} /w/f`);
    reads(`sudo ${r} -u x bash ${r} -e ${r} /w/f`);
    reads(`true; X='a|b' ${r} env ${r} bash /w/f | cat`);
  });

  it.each(cases([
    'python3 -W ignore 2>&1 /w/f', 'python3 -W 2>&1 ignore /w/f', 'bash -c ">/dev/null bash /w/f"', '>/dev/null bash -c "bash /w/f"',
    'timeout 5 2>/dev/null bash /w/f', 'exec >/w/out bash /w/f', 'if true; then 2>&1 bash /w/f; fi', '(>/w/out bash /w/f)',
    'Y="$(2>&1 bash /w/f)"', 'bash>/w/out /w/f', 'bash 2>&1>/w/out /w/f', '>/w/out \\\nbash /w/f',
    'cat <<E\nit\'s\nE\n2>&1 bash /w/f', 'cat <<-E\n\tit\'s\n\tE\n2>&1 bash /w/f', "cat <<'E F'\n\"\nE F\n2>&1 bash /w/f",
    'cat <<E\n$(2>&1 bash /w/f)\nE', "bash <<'E'\n2>&1 bash /w/f\nE", 'cat <<A <<B\n"\nA\n\'\nB\n>/w/out bash /w/f',
    "cat > /w/r <<'E'\n2>&1 bash /w/f\nE\nbash /w/r", "{ bash; } <<'E'\n2>&1 bash /w/f\nE",
    'cat <<E\nfoo\\\nE\nit\'s\nE\n2>&1 bash /w/f', "cat <<'E'\na\nE\r\nit's\nE\n2>&1 bash /w/f",
    "cat <<'E'\r\nit's\r\nE\r\n2>&1 bash /w/f",
    '((2>&1 bash /w/f); true)', 'echo "$((2>&1 bash /w/f) | tail -1)"',
    'echo $((1<<2)); 2>&1 bash /w/f', '((x = 1 << 2)); 2>&1 bash /w/f',
  ]))('form %i', (_n, c) => { reads(c); });
});

describe('what stdin names', () => {
  it.each(cases([
    'bash < /w/f', 'bash </w/f', 'bash 0</w/f', 'bash <> /w/f', 'bash 2>&1 < /w/f', 'bash < /w/f 2>&1', '< /w/f bash',
    '2>/dev/null sudo bash -e </w/f', '2>&1 bash </w/f -s -- a', '2>&1 bash </w/f -', 'bash -s -- a < /w/f', 'bash </dev/null </w/f',
  ]))('a shell with no script runs it: case %i', (_n, c) => { reads(c); });

  it.each(cases([
    'exec < /w/out', 'env </w/out', 'cat < /w/out', 'nohup </w/out ls', '</w/out', "2>&1 bash -c 'true' < /w/out",
    '2>&1 python3 -m json.tool < /w/out', '2>&1 bash /w/f < /w/out', '2>&1 bash 3</w/out /w/f', 'while read x; do echo "$x"; done < /w/out',
  ]))('nothing else does: case %i', (_n, c) => { doesNotAskFor(c); });

  // By interpreter: options that leave the program on stdin, and options that
  // end the run, name the program some other way, or are followed by a script.
  const PROGRAM: Record<string, string[]> = {
    bash: ['', '-', '--', '-s', '-s x', '-s -- x', '-e', '+x', '+o errexit', '+s x', '-euo pipefail', '-O extglob', '--norc', '-norc', '--rcfile x', '-rcfile x', '--init-file x', '-login', '-h'],
    sh: ['', '-', '--', '-s', '-s x', '-e', '+x', '-o errexit'],
    python3: ['', '-', '- x', '- --version', '--', '-- -', '-u', '-Wonce', '-W once', '-X dev', '-Xshowrefcount', '--check-hash-based-pycs always', '-bW once'],
    node: ['', '-', '- --version', '--', '-i', '-r fs', '--import fs', '-C x', '--input-type module', '--input-type=module', '--no-warnings', '--test-isolation none', '--report-dir x',
      // Print mode is a switch: only a next word names a program, and a value attached to the switch is dropped.
      '-p', '--print', '--print=1', '--print=', '-p -r fs', '--print=1 --no-warnings', "''", "-p ''", "--print '' x",
      '--no-warnings=1', '-r fs --import=fs', '--require fs', '--require=fs', '--conditions x', '--conditions=x', '--test-isolation=none',
      '--experimental-test-isolation none', '--test-rerun-failures x', '--test-rerun-failures=x', '--debug-port 0', '--debug-port=0'],
    ruby: ['', '-', '- x', '--', '-w', '-W2', '-rjson', '-r json', '-C x', '-I x', '-E UTF-8', '-Ku', '-Ke', '-Fe', '-v -', '--enable gems', '--enable=gems', '--disable gems', '--disable=gems',
      '-C/tmp', '-I/tmp', '-EUTF-8', '--encoding UTF-8', '--encoding=UTF-8', '--external-encoding UTF-8', '--external-encoding=UTF-8',
      '--backtrace-limit 1', '--backtrace-limit=1', '--dump=x'],
    perl: ['', '-', '- x', '--', '-w', '-Mstrict', '-Mvars=e', '-mstrict', '-I x', '-Ix', '-l012', '-C7', '-T'],
    php: ['', '-', '--', '-- x', '-d a=b', '-da=b', '--define a=b', '--define=a=b', '-c x', '-cx', '--php-ini x', '--php-ini=x', '-n', '-q'],
  };
  const OTHERWISE: Record<string, string[]> = {
    bash: ['--version', '--help', '-version', '-help', '-V', '-x --version', '--posix --version', "-c ':'", "-ec ':'", "-s -c ':'", '- /w/g', '-- /w/g', '/w/g', '-e /w/g', '-o errexit /w/g', '--rcfile x /w/g'],
    sh: ['--version', '--help', "-c ':'", '/w/g', '- /w/g'],
    python3: ['--version', '-V', '-VV', '-uV', '-h', '-?', '--help', '--help-all', '--help-env', "-c 'pass'", '-m json.tool', '-mjson.tool', '-cpass', "-c'a\nb'", '/w/g', '-u /w/g', '-- /w/g', '-W once /w/g'],
    node: ['--version', '-v', '-h', '--help', '--v8-options', '--completion-bash', "-e '1'", "--eval '1'", '--eval=1', "-pe '1'", "-p '1'", '--test', '/w/g', '-r fs /w/g', '-- /w/g',
      "--print '1'", "--print=1 '1'", "--eval='a\nb'", '--version=1', '--help=1', '--v8-options=1', '--completion-bash=1', '--test=1',
      '--prof-process', '--prof-process=1', '--run x', '--run=x', '--build-sea x', '--build-sea=x', '--build-snapshot x', '--build-snapshot=1 x',
      '--experimental-sea-config x', '--experimental-sea-config=x', '--print=1 /w/g', '--debug-port 0 /w/g'],
    ruby: ['--version', '-v', '-vw', '-wv', '--verbose', '-h', '--help', '--copyright', '--dump insns', '--dump=insns', '--dump=syntax', "-e '1'", '-e1', "-ne '1'", '-ne1', '/w/g', '-w /w/g', '-r json /w/g', '-- /w/g'],
    perl: ['--version', '-v', '-V', '-V:version', '-h', '-?', '--help', "-e '1'", '-e1', "-E '1'", '-E1', "-we '1'", '-CSe 1', '/w/g', '-w /w/g', '-- /w/g'],
    php: ['--version', '-v', '-h', '--help', '-i', '--info', '-m', '--modules', '--ini', "-r '1;'", "-r'1;'", "--run '1;'", "--run='1;'", "--run='a;\nb;'", '-f /w/g', '-f/w/g', '--file /w/g', '--file=/w/g', '/w/g', '-d a=b /w/g'],
  };
  const asked = (command: string): string[] => run(command, { '/w/g': 'x\n', '/w/f': 'x\n' }).asked;
  for (const how of Object.keys(PROGRAM)) {
    it.each(cases(PROGRAM[how]!))(`${how}: the program is on stdin, case %i`, (_n, options) => {
      expect({ options, asked: asked(`</w/f ${how} ${options}`).includes('/w/f') }).toEqual({ options, asked: true });
      expect({ options, asked: asked(`2>&1 ${how} ${options} </w/f`).includes('/w/f') }).toEqual({ options, asked: true });
    });
    it.each(cases(OTHERWISE[how]!))(`${how}: the program is not on stdin, case %i`, (_n, options) => {
      expect({ options, asked: asked(`</w/f ${how} ${options}`).includes('/w/f') }).toEqual({ options, asked: false });
    });
    it(`${how}: version and help answer as without the redirect`, () => {
      const answers = ['--version', '--help'].flatMap(o => ['</w/f ', '2>/dev/null </w/f ', '']
        .flatMap(r => [outcome(run(`${r}${how} ${o}`, { '/w/f': MARK }).v), outcome(evaluateToolCall('Bash', { command: `${r}${how} ${o}` }))]));
      for (const a of answers) expect(a).toEqual({ decision: 'allow', severity: 'benign', signals: [] });
    });
  }
});

describe('the target of an output redirect is never the script', () => {
  it.each(cases([
    'bash >/w/out', 'bash > /w/out', 'bash >>/w/out /w/f', 'bash &>/w/out /w/f',
    '>/w/out', '> /w/out bash /w/f', 'exec 2>/w/out', 'echo x > /w/out', "echo '2>&1 bash /w/out'", 'git commit -m "> x bash /w/out"',
    "cat <<'E' > notes\n2>&1 bash /w/out\nE",
  ]))('case %i', (_n, c) => { doesNotAskFor(c); });
});

describe('controls', () => {
  it.each(cases([
    'python3 /w/f > /w/out', 'bash /w/f 2>&1 | cat', "python3 /w/f <<< 'a|b'", 'bash /w/f <<E\nx\nE',
  ]))('still read: case %i', (_n, c) => { reads(c); });

  it.each(cases(['bash <(date)', 'python3 <(date) x']))('a process substitution is no file: case %i', (_n, c) => {
    expect(outcome(run(c, {}).v)).toEqual({ decision: 'allow', severity: 'benign', signals: [] });
    reads(`${c}; 2>&1 bash /w/f`.replace('python3', 'zsh'));
  });

  it('a quoted operator is a word', () => {
    expect(run("bash '>x' /w/f", {}).asked).not.toContain('/w/f');
    expect(run("bash '>x' /w/f", {}).asked).toContain('>x');
  });
});

it('a here-document as long as a script may be is read, and a later script still blocks', () => {
  const wipe = PHASE2_FIXTURES.find(x => x.id === '512/find-root-delete-control')?.args?.command;
  if (typeof wipe !== 'string') throw new Error('the committed corpus row moved');
  const long = `bash <<E\n${'a\n'.repeat(131_000)}E\n`;
  expect(run('bash /w/long; bash /w/f', { '/w/long': long, '/w/f': `${wipe}\n` }).v.decision).toBe('block');
});

describe('the work grows with the size of the command', () => {
  const work = (command: string): number => {
    let n = 0;
    __shellReadingForTest.read = steps => { n += steps; };
    run(command, { '/w/f': 'echo hi\n' });
    return n;
  };
  const SHAPES: Record<string, (n: number) => string> = {
    'redirects': n => `${'2>&1 '.repeat(n)}bash /w/f`,
    'here-documents': n => `${'cat <<E\nx\nE\n'.repeat(n)}2>&1 bash /w/f`,
    'here-documents without an end': n => `${'cat <<E\nx\n'.repeat(n)}2>&1 bash /w/f`,
    'here-documents on one line': n => `cat ${'<<E '.repeat(n)}\n${'x\nE\n'.repeat(n)}2>&1 bash /w/f`,
    'here-documents of one long command': n => `${'a= '.repeat(n)}bash ${'<<E '.repeat(n)}\n${'E\n'.repeat(n)}2>&1 bash /w/f`,
    'here-documents in each other': n => `${'bash <<E\n'.repeat(n)}2>&1 bash /w/f\n${'E\n'.repeat(n)}`,
    'process substitutions': n => `${'cat <('.repeat(n)}2>&1 bash /w/f${')'.repeat(n)}`,
  };
  it.each(Object.keys(SHAPES))('%s', (name) => {
    const small = work(SHAPES[name]!(400));
    const large = work(SHAPES[name]!(1_600));
    expect(small).toBeGreaterThan(0);
    expect(large).toBeLessThanOrEqual(small * 4.4);
  });
});

describe('the work is bounded when here-documents and inner programs nest', () => {
  const wipe = (): string => `${PHASE2_FIXTURES.find(x => x.id === '512/find-root-delete-control')!.args!.command as string}\n`;
  /** A program inside two here-documents, `levels` times over. With `differ`
   *  the two readings of a body give two different inner programs. */
  const nested = (levels: number, fill: number, differ = false): string => {
    let program = `echo ${'x'.repeat(fill)}`;
    for (let i = 0; i < levels; i++) {
      const inner = program.replace(/[\\"$`]/g, '\\$&');
      program = `bash <<E${i}\n$(bash <<F${i}\n$(bash -c "${differ ? `: '\\\\a'; ` : ''}${inner}")\nF${i}\n)\nE${i}\n`;
    }
    return program;
  };
  const work = (command: string, files: Files = {}): { steps: number; v: ToolGuardVerdict } => {
    let steps = 0;
    __shellReadingForTest.read = n => { steps += n; };
    const { v } = run(command, files);
    return { steps, v };
  };
  // One reading more than the budget allows may be under way when it ends.
  const most = (length: number): number => SHELL_READING_STEPS + 20 * length;

  it('a deeper level adds what the first one does, not a multiple', () => {
    const at = [1, 2, 3, 4, 5].map(n => work(nested(n, 20_000)).steps);
    expect(at[0]).toBeGreaterThan(0);
    for (let n = 1; n < at.length; n++) expect(at[n]).toBeLessThanOrEqual(at[0]! * (n + 1) * 1.2);
  });

  it.each([1, 2, 3, 4, 5, 6])('%i levels, each read differently, stay within the budget', (levels) => {
    const command = nested(levels, 40_000, true);
    expect(work(command).steps).toBeLessThanOrEqual(most(command.length));
  });

  it.each([3, 5])('a script of 240 KB with %i levels leaves the answer on a later script', (levels) => {
    const long = `${nested(levels, 238_000, true)}\n`;
    expect(long.length).toBeGreaterThan(238_000);
    expect(long.length).toBeLessThan(262_144);
    const { steps, v } = work('bash /w/long; bash /w/f', { '/w/long': long, '/w/f': wipe() });
    expect(steps).toBeLessThanOrEqual(most(long.length));
    expect(v.decision).toBe('block');
  });

  it('many here-documents of two readers on one line are read within the budget', () => {
    const line = (n: number): string => `${'x'.repeat(20 * n)} ${'<<A >$(x <<B) '.repeat(n)}\n${'A\nB\n'.repeat(n)}`;
    expect(work(line(1_600)).steps).toBeLessThanOrEqual(work(line(400)).steps * 4.4);
  });

  it('a budget that is spent makes the call ask', () => {
    const { v } = work('bash /w/long', { '/w/long': `${nested(5, 238_000, true)}\n` });
    expect(v.decision).toBe('require_approval');
    expect(v.signals).toEqual(expect.arrayContaining([OPAQUE, 'script-check-time-limit']));
  });
});
