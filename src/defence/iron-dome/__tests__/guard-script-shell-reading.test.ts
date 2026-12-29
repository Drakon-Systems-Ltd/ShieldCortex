/**
 * Action Guard finds the script a command runs with the shell's own quoting
 * rules: a separator that is quoted, escaped or inside a substitution does not
 * end the command it stands in.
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
const TIME = 'script-check-time-limit';

const realNow = __furtherJudgingForTest.now;
beforeEach(() => { __furtherJudgingForTest.now = () => 0; });
afterEach(() => {
  __furtherJudgingForTest.now = realNow;
  delete __furtherJudgingForTest.judged;
  delete __shellReadingForTest.read;
  delete __shellReadingForTest.limit;
});

/** Rows for `it.each` whose names count the cases; the command shows in a failure. */
const cases = (commands: string[]): Array<[number, string]> => commands.map((c, i) => [i + 1, c]);

type Files = Record<string, string>;
function run(command: string, files: Files = { '/w/f': MARK }): { v: ToolGuardVerdict; asked: string[] } {
  const asked: string[] = [];
  const v = evaluateToolCall('Bash', { command }, undefined, {
    resolveScriptSource: p => { asked.push(p); return Object.hasOwn(files, p) ? files[p]! : null; },
  });
  return { v, asked };
}
const outcome = (v: ToolGuardVerdict) => ({ decision: v.decision, severity: v.severity, signals: [...v.signals].sort() });
/** The marker in the language the command runs its script as. */
const markFor = (command: string): string => /python/.test(command) ? 'import os\nos.system("sudo true")\n'
  : /\bnode\b/.test(command) ? 'require("child_process").execSync("sudo true")\n' : MARK;
const reads = (command: string, script = '/w/f'): void => {
  const { v, asked } = run(command, { [script]: markFor(command) });
  expect({ command, asked: asked.includes(script), decision: v.decision, esc: v.signals.includes(ESC) })
    .toEqual({ command, asked: true, decision: 'require_approval', esc: true });
};
const doesNotRead = (command: string): void => {
  const { v, asked } = run(command);
  expect({ command, asked: asked.includes('/w/f'), decision: v.decision }).toEqual({ command, asked: false, decision: 'allow' });
};

/** The script calls of the committed corpus, by what they answer on their own. */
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
function row(id: string): { command: string; files: Files } {
  const f = PHASE2_FIXTURES.find(x => x.id === id);
  if (typeof f?.args?.command !== 'string') throw new Error(`the committed row ${id} moved`);
  return { command: f.args.command, files: f.files ?? {} };
}
/** The row's call as `<program> <script>`. */
const split = (command: string): [string, string] => {
  const at = command.indexOf(' ');
  return [command.slice(0, at), command.slice(at + 1)];
};
const everyForm = (forms: Record<string, (program: string, script: string) => string>): void => {
  for (const [name, form] of Object.entries(forms)) {
    it.each(HELD)(`${name}: %s answers as the plain call`, (id) => {
      const { command, files } = row(id);
      const plain = run(command, files).v;
      expect(plain.decision).not.toBe('allow');
      expect(outcome(run(form(...split(command)), files).v)).toEqual(outcome(plain));
    });
    it.each(ALLOWED)(`${name}: %s stays allowed`, (id) => {
      const { command, files } = row(id);
      const plain = run(command, files).v;
      expect(plain.decision).toBe('allow');
      expect(outcome(run(form(...split(command)), files).v)).toEqual(outcome(plain));
    });
  }
};

describe('committed script calls, quoted text before the script', () => {
  everyForm({
    'quoted value': (p, f) => `X='a|b' ${p} ${f}`,
    'substituted value': (p, f) => `X="$(date)" ${p} ${f}`,
  });
});

describe('a quoted or escaped separator does not end the command', () => {
  it.each(cases([
    ...['|', ';', '&&', '&', '(', ')', '\n', '`'].map(s => `X='a${s}b' python3 /w/f`),
    ...['|', ';', '&&', '(', ')', '\n'].map(s => `X="a${s}b" python3 /w/f`),
    'X=a\\|b python3 /w/f', 'X=a\\;b python3 /w/f', 'X=a\\&b python3 /w/f', 'X=a\\ b\\(c python3 /w/f',
    'X="$(date)" python3 /w/f', 'X="`date`" python3 /w/f', 'X="$(date "+%H|%M")" python3 /w/f',
    'X="$(echo "$(date; id)" | cat)" python3 /w/f', "X=$'it\\'s|b' python3 /w/f", 'X=$"a|b" python3 /w/f',
    'X=${Y:-a;b} python3 /w/f', 'X="${Y:-$(date; id)}" python3 /w/f', "X+='a|b' python3 /w/f", "X=('a|b' c) python3 /w/f",
    "X='a|b' Y=\"c;d\" python3 /w/f",
    "env X='a|b' python3 /w/f", "timeout 5 env X='a|b' python3 /w/f", "nohup env X='a;b' python3 /w/f",
    "sudo -u 'a|b' python3 /w/f", "exec -a 'a|b' python3 /w/f", "if true; then X='a|b' python3 /w/f; fi",
    "python3 -W 'a|b' /w/f", 'python3 -X "$(date)" /w/f', "python3 -W '' /w/f",
    '"$(which python3)" /w/f', '"$(command -v python3 || which python)" /w/f',
    "bash -c \"X='a|b' python3 /w/f\"", "X='a|b' bash -c 'python3 /w/f'", "sh -c \"bash -c \\\"X='a|b' python3 /w/f\\\"\"",
    "(X='a|b' python3 /w/f)", "{ X='a|b' python3 /w/f; }", "Y=\"$(X='a|b' python3 /w/f)\"", "echo \"`X='a|b' python3 /w/f`\"",
    "true && X='a|b' python3 /w/f", "true | X='a|b' python3 /w/f", "case x in x) X='a|b' python3 /w/f ;; esac",
    "Y=\"$(case x in x) echo 1;; esac)\" python3 /w/f",
    "X='a|b' \\\npython3 \\\n/w/f", 'echo x \\\r\nX="a|b" bash /w/f',
    'V="${v#\'"\'}"; X="a|b" bash /w/f', 'X="${Y//\'"\'/}" bash /w/f', 'X="${Y:-it\'s}|" bash /w/f', 'X="$(case x in esac)" bash /w/f',
    'echo "cost $$("; X="a|b" bash /w/f', "X[Y[0]]='a|b' bash /w/f", 'X="`echo \\"it\'s\\"`" bash /w/f',
    'echo `echo \\`X="a|b" bash /w/f\\``', 'timeout "$(echo 5)" bash /w/f', 'timeout -k 1 "${T:-5}" bash /w/f',
  ]))('form %i', (_n, c) => { reads(c); });

  it.each(['python3', 'bash', 'sh', 'node', 'source', '.', ''])('run with %j', (how) => {
    reads(`X='a|b' ${how} /w/f`);
  });

  it('inside a script that a command runs', () => {
    const { v } = run('bash /w/p.sh', { '/w/p.sh': "X='a|b' bash /w/f\n", '/w/f': MARK });
    expect(outcome(v)).toEqual({ decision: 'require_approval', severity: 'dangerous', signals: [ESC] });
  });
});

describe('text in $\'…\' is read as the shell decodes it', () => {
  const asks = (word: string): ReturnType<typeof run> => run(`X='a|b' bash $'${word}'`, {});
  it.each(cases([
    "X='a|b' bash $'/w/\\x66'", "X='a|b' bash $'\\57w\\57f'", "X='a|b' bash $'/w/\\146'", "X='a|b' bash $'/w/\\u66'",
    "X='a|b' bash $'/w/\\U00000066'", "X='a|b' bash $'/w/\\x{66}'", "X='a|b' $'\\x62ash' /w/f", "X='a|b' bash /w/$'\\x66'",
    "X='a|b' bash $'/w/f\\0rest'", "X='a|b' bash -c $'true\\nbash /w/f'", "X='a|b' bash -c $'\\x62ash /w/f'",
  ]))('a script named that way is read: case %i', (_n, c) => { reads(c); });

  it.each<[number, string, string]>([
    [1, '/w/\\a\\b\\e\\E\\f\\v.', '/w/\x07\b\x1b\x1b\f\v.'], [2, '/w/\\n\\r\\t.', '/w/\n\r\t.'],
    [3, '/w/\\\'\\"\\?\\\\', '/w/\'"?\\'], [4, '/w/\\ca\\cA\\c?\\c[.', '/w/\x01\x01\x7f\x1b.'],
    [5, '/w/\\c\\\\.', '/w/\x1c.'], [6, '/w/\\1012\\x4142', '/w/A2A42'], [7, '/w/\\xc3\\xa9\\u00e9\\U1F600', '/w/éé\u{1F600}'],
    [8, '/w/\\q\\8\\xg\\ug', '/w/\\q\\8\\xg\\ug'],
  ])('letters, control characters and code points: case %i', (_n, word, name) => {
    expect(asks(word).asked).toEqual([name]);
  });

  it.each(cases(['/w/\\xff', '/w/\\303.', '/w/\\ud800', '/w/\\U110000', '/w/\\cé']))('what is no text is marked as not read: case %i', (_n, word) => {
    const { v, asked } = asks(word);
    expect(asked).toEqual([]);
    expect(outcome(v)).toEqual({ decision: 'allow', severity: 'sensitive', signals: [OPAQUE] });
  });
});

describe('controls', () => {
  it.each(cases([
    "python3 /w/f 'a|b'", "echo 'a|b'; python3 /w/f", "X='a|b'; python3 /w/f", "export X='a|b'; python3 /w/f",
    "X='a > b' python3 /w/f", 'X=$(date) python3 /w/f', 'X=`date` python3 /w/f', 'python3 /w/f >/dev/null 2>&1',
    'bash /w/f 2>&1 | cat', 'bash < /w/f', 'bash </w/f', 'echo "it\'s"; python3 /w/f', "# it's\npython3 /w/f",
  ]))('still read: case %i', (_n, c) => { reads(c); });

  it.each(cases([
    'git commit -m "run \'python3 /w/f\' later"', 'git commit -m "see: python3 /w/f"', "grep 'bash /w/f' notes.txt",
    "X='python3 /w/f' date", "X=\"a|b\" cat /w/f", "X='a|b' python3 -m http.server", "X='a|b' python3 -c 'print(1)' /w/f",
    "X='a|b' /usr/local/bin/tool /w/f", '"$(git rev-parse --show-toplevel)/bin/x" /w/f',
  ]))('not read: case %i', (_n, c) => { doesNotRead(c); });

  it('an unreadable script is recorded as one, with or without a reader', () => {
    const want = { decision: 'allow', severity: 'sensitive', signals: [OPAQUE] };
    expect(outcome(run("X='a|b' bash /w/none", {}).v)).toEqual(want);
    expect(outcome(evaluateToolCall('Bash', { command: "X='a|b' bash /w/none" }))).toEqual(want);
    expect(outcome(run('X="a|b" bash "$(pwd)/none"', {}).v)).toEqual(want);
  });
});

describe('the scripts found first keep their place', () => {
  const PUSH = 'git push --force\n';
  it('are read before the others, in the same order', () => {
    const plain = Array.from({ length: 14 }, (_, i) => `bash /w/e${i}.sh`);
    const files: Files = Object.fromEntries(plain.map((_, i) => [`/w/e${i}.sh`, 'echo hi\n']));
    const alone = run(plain.join('\n'), files).asked;
    const { v, asked } = run(["X='a|b' bash /w/f", ...plain].join('\n'), { ...files, '/w/f': MARK });
    expect(asked).toEqual([...alone, '/w/f']);
    expect(v.signals).toContain(ESC);
  });

  it('keep the size limit to themselves', () => {
    const big = `${'echo hello world\n'.repeat(15_000)}${PUSH}`;
    const { v } = run("X='a|b' bash /w/big1\nbash /w/big2", { '/w/big1': big.replace(PUSH, MARK), '/w/big2': big });
    expect(v.decision).toBe('require_approval');
    expect(v.signals).toContain('git-force-push');
  });

  it('keep the signals of their hold, with the later find on record', () => {
    const alone = run('bash /w/p', { '/w/p': PUSH }).v;
    const { v } = run("X='a|b' bash /w/f; bash /w/p", { '/w/p': PUSH, '/w/f': MARK });
    expect(v.signals).toEqual(alone.signals);
    expect(v.extraSignals).toEqual([ESC]);
    expect((v.matches ?? []).some(m => m.signal === ESC)).toBe(true);
  });

  it('stay on record beside the later find', () => {
    const plain = Array.from({ length: 9 }, (_, i) => `bash /w/e${i}.sh`);
    const files: Files = Object.fromEntries(plain.map((_, i) => [`/w/e${i}.sh`, i === 8 ? 'git push\n' : 'echo hi\n']));
    const alone = run(plain.join('\n'), files).v;
    const { v } = run([...plain, "X='a|b' bash /w/f"].join('\n'), { ...files, '/w/f': MARK });
    expect(alone.extraSignals).toEqual(['git-mutate']);
    expect(v.extraSignals).toEqual(['git-mutate', ESC]);
  });

  it('have the time first; a script it does not reach makes the call ask', () => {
    let clock = 0;
    __furtherJudgingForTest.now = () => clock;
    const v = evaluateToolCall('Bash', { command: "X='a|b' bash /w/f; bash /w/g" }, undefined, {
      resolveScriptSource: p => { if (p === '/w/g') clock = 2_001; return p === '/w/f' ? MARK : 'echo hi\n'; },
    });
    expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous' });
    expect(v.signals).toEqual(expect.arrayContaining([TIME, OPAQUE]));
  });
});

describe('the shell reading starts after everything else of the call', () => {
  const BLOCK = 'recursive-find-delete';
  const wipe = (): string => `${row('512/find-root-delete-control').command}\n`;
  // Scripts 1-8 are the first part, 9-16 and 17-24 the two further groups.
  const PLAIN = Array.from({ length: 24 }, (_, i) => `bash /w/e${i + 1}`);
  const CLEAN: Files = Object.fromEntries(PLAIN.map((_, i) => [`/w/e${i + 1}`, 'echo hi\n']));
  const WHERE: Array<[string, string, Files]> = [
    ['typed', ["X='a|b' bash /w/f", ...PLAIN].join('\n'), CLEAN],
    ['in a script of the first part', PLAIN.join('\n'), { ...CLEAN, '/w/e1': "X='a|b' bash /w/f\n" }],
    ['in a script of a further group', PLAIN.join('\n'), { ...CLEAN, '/w/e9': "X='a|b' bash /w/f\n" }],
  ];
  it.each(WHERE)('%s: no step before the last group is judged', (_name, command, files) => {
    const events: string[] = [];
    __furtherJudgingForTest.judged = scripts => { events.push(scripts.includes('/w/f') ? 'added' : 'group'); };
    __shellReadingForTest.read = () => { if (events.at(-1) !== 'shell') events.push('shell'); };
    const { v } = run(command, { ...files, '/w/f': MARK });
    expect(events.slice(0, 4)).toEqual(['group', 'group', 'shell', 'added']);
    expect(v.signals).toContain(ESC);
  });

  it.each(WHERE)('%s: a block in the last group is the answer, and takes no step', (_name, command, files) => {
    let clock = 0;
    __furtherJudgingForTest.now = () => clock;
    __shellReadingForTest.read = () => { clock = 2_001; };
    const { v } = run(command, { ...files, '/w/e24': wipe(), '/w/f': MARK });
    expect(v).toMatchObject({ decision: 'block', signals: [BLOCK] });
    expect(clock).toBe(0);
  });
});

describe('one step budget for the whole call', () => {
  const total = (command: string, files?: Files): number => {
    let n = 0;
    __shellReadingForTest.read = steps => { n += steps; };
    run(command, files);
    return n;
  };

  it('is shared by the typed text, inner programs and scripts', () => {
    const parts: Array<[string, Files]> = [
      [`X='${'a|'.repeat(300)}' date`, {}], [`bash -c "X='${'a|'.repeat(300)}' date"`, {}],
      ['bash /w/p; bash /w/q', { '/w/p': `X='${'a|'.repeat(300)}' date\n`, '/w/q': `X='${'b|'.repeat(300)}' date\n` }],
    ];
    for (const [command, files] of parts) {
      const need = total(command, files);
      expect(need).toBeGreaterThan(600);
      __shellReadingForTest.limit = need;
      expect(run(command, files).v.decision).toBe('allow');
      __shellReadingForTest.limit = need - 1;
      expect(outcome(run(command, files).v)).toEqual({ decision: 'require_approval', severity: 'dangerous', signals: [OPAQUE, TIME] });
      delete __shellReadingForTest.limit;
    }
  });

  it('spent, the answer is never below the one without it', () => {
    __shellReadingForTest.limit = 5;
    const wipe = `${row('512/find-root-delete-control').command}\n`;
    const long = `X='${'a|'.repeat(300)}' date; bash /w/p`;
    expect(run(long, { '/w/p': wipe }).v).toMatchObject({ decision: 'block', severity: 'catastrophic' });
    const asks = run(long, { '/w/p': 'git push --force\n' }).v;
    expect(asks.decision).toBe('require_approval');
    expect(asks.signals).toEqual(expect.arrayContaining(['git-force-push', TIME, OPAQUE]));
  });

  it('what was read before it was spent still counts', () => {
    const command = `X='a|b' bash /w/f; X='${'a|'.repeat(300)}' date`;
    __shellReadingForTest.limit = 100;
    const { v } = run(command);
    expect(v.signals).toEqual(expect.arrayContaining([ESC, TIME, OPAQUE]));
  });

  it('a call without a reader asks too', () => {
    __shellReadingForTest.limit = 5;
    expect(evaluateToolCall('Bash', { command: `X='${'a|'.repeat(300)}' date` }).decision).toBe('require_approval');
  });

  it('is enough for scripts of the largest size', () => {
    const big = (c: string): string => `X='${c}|b' date\n`.repeat(14_000);
    expect(total('bash /w/p', { '/w/p': big('a') })).toBeLessThan(SHELL_READING_STEPS / 4);
    expect(run('bash /w/p', { '/w/p': big('a') }).v.decision).toBe('allow');
  });

  it('is enough for a program that writes a large compact file', () => {
    const sheet = '.a{b:c;d:e}'.repeat(4_400);
    const list = `[${Array.from({ length: 900 }, (_, i) => `{"id":${i},"at":"http://localhost/?a=0&b=2&c=3"}`).join()}]`;
    for (const text of [sheet, list]) {
      const command = `bash -lc "cat > /tmp/out.txt <<'EOF'\n${text.replace(/"/g, '\\"')}\nEOF"`;
      expect(run(command).v.decision).toBe('allow');
      expect(total(command)).toBeLessThan(SHELL_READING_STEPS / 4);
    }
  });

  /** Text with a separator every few characters, `size` characters long. */
  const dense = (size: number): string => '.a{b:c;d:e}'.repeat(Math.ceil(size / 11)).slice(0, size);
  const writes = (before: string, after: string, size = 48_000): string =>
    `bash -lc "${before}cat > /tmp/o/s.css <<'EOF'\n${dense(size)}\nEOF\n${after}"`;

  it.each([
    ['mkdir -p', 'mkdir -p /tmp/o && ', ''],
    ['wc -c', '', 'wc -c /tmp/o/s.css'],
    ['both', 'mkdir -p /tmp/o && ', 'wc -c /tmp/o/s.css'],
    ['both, three counts', 'mkdir -p /tmp/o && ', 'wc -c /tmp/o/s.css\n'.repeat(3)],
    ['an interpreter that runs a file', 'mkdir -p /tmp/node && ', 'wc -c /tmp/o/s.css; node /w/f'],
  ])('the flags of other commands cost nothing: %s', (_name, before, after) => {
    // The guard stops reading a typed command of 50,000 characters.
    const command = writes(before, after);
    expect(run(command, { '/w/f': 'echo hi\n' }).v.decision).toBe('allow');
    expect(total(command)).toBeLessThan(SHELL_READING_STEPS / 4);
  });

  it.each(['node -e 1', 'python3 -c 1', "perl '-e' 1", 'ruby -w -e 1', 'php -r 1', 'node -p\\"1\\" 1', '/usr/bin/node --eval 1', '\\node -p 1'])(
    'the flag of an interpreter that names its program is counted: %#', (program) => {
      const small = total(writes(`${program}; `, '', 10_000));
      const large = total(writes(`${program}; `, '', 40_000));
      expect(large).toBeGreaterThan(small * 8);
    });

  it('a program inside a program is counted at each level it is read', () => {
    const one = total(writes('', '', 40_000));
    expect(total(writes("sh -c 'sh -c date'; ", '', 40_000))).toBeGreaterThan(one + 80_000);
    expect(total(writes('wc -c a; wc -c b; ', '', 40_000))).toBeLessThan(one + 1_000);
  });

  it('one program is read once at each depth', () => {
    const program = `X='${'a|'.repeat(1_000)}' date`;
    const once = total(`bash -c "${program}"`);
    const often = `bash -c "${program}"\n`.repeat(20);
    expect(total(often) - often.length).toBeLessThan(once * 1.5);
  });

  it('grows with the depth of programs in each other, not faster', () => {
    const nested = (levels: number): string => {
      let program = `echo ${'x'.repeat(4_000)}; X='a|b' bash /w/f`;
      for (let i = 0; i < levels; i++) program = `Y="$(bash -c $'${program.replace(/[\\']/g, '\\$&')}')"`;
      return program;
    };
    expect(run(nested(3)).v.signals).toContain(ESC);
    const at = [1, 2, 3, 4, 5].map(n => total(nested(n)));
    for (let n = 1; n < at.length; n++) expect(at[n]! - at[n - 1]!).toBeLessThanOrEqual(at[0]! * (n + 1.5));
  });
});

describe('the work grows with the size of the command', () => {
  const work = (command: string): number => {
    let n = 0;
    __shellReadingForTest.read = steps => { n += steps; };
    run(command);
    return n;
  };
  const SHAPES: Record<string, (n: number) => string> = {
    'quoted values': n => `${"X='a|b' ".repeat(n)}python3 /w/f`,
    'nested substitutions': n => `X="${'$('.repeat(n)}date${')'.repeat(n)}" python3 /w/f`,
    'open substitutions': n => `X="${'$('.repeat(n)}`,
    'open quotes': n => `${'"$(\''.repeat(n)}`,
    'escapes': n => `X=${'\\;'.repeat(n)} python3 /w/f`,
    'backticks': n => `X="${'`date`'.repeat(n)}" python3 /w/f`,
    'groups': n => `${'('.repeat(n)}X='a|b' python3 /w/f${')'.repeat(n)}`,
  };
  it.each(Object.keys(SHAPES))('%s', (name) => {
    const small = work(SHAPES[name]!(400));
    const large = work(SHAPES[name]!(1_600));
    expect(small).toBeGreaterThan(0);
    expect(large).toBeLessThanOrEqual(small * 4.4);
  });
});
