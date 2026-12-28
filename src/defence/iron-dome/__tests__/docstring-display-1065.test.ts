/**
 * #1065 Phase 2 slice 8: docstrings a program only holds or displays
 * (docstring-display.ts).
 *
 * 1. Each relieved shape, and near misses that must keep their answer.
 * 2. A generated comparison: Python programs built from docstring forms and
 *    display, readback, write and execute endings, under several command
 *    lines. The baseline is the classifier without the relief. By default that
 *    is this classifier given an argument key that switches the relief off;
 *    set GUARD_BASELINE to the built tool-action-guard.js of another checkout
 *    (unmodified main) to compare against that instead. The set of changed
 *    answers must be exactly the set the rule covers, all from ask to allow.
 *
 * Classifier only: nothing here is executed.
 */
import { describe, expect, test } from '@jest/globals';
import { pathToFileURL } from 'node:url';
import { evaluateToolCall } from '../tool-action-guard.js';
import { MAX_DISPLAY_SOURCE, blankDisplayedDocstrings, judgeHeldDocstrings } from '../docstring-display.js';

const PY = '/ws/n.py';
const RUN = `python3 ${PY}`;
const SHELL_OUT = ['os', 'system'].join('.');
const CONFIG = '~/.shieldcortex/config.json';
const WRITE = `echo '{"x":"1"}' > ${CONFIG}`;
const MAIN = `def main():\n    """${WRITE}"""\n`;
const WHEN = 'datetime.datetime(2026, 1, 1)';
const PARSER = 'ap = argparse.ArgumentParser(description=__doc__)\n';
const HELP = `import os\n${MAIN}help(main)\n`;
const DESC = `"""${WRITE}"""\nimport argparse, subprocess\n${PARSER}ap.add_argument("scope", help="lease scope")\nargs = ap.parse_args()\nsubprocess.run(["git", "status"])\n`;
const DESC_ONLY = DESC.replace(/subprocess\.run.*\n/, '');

type Evaluate = typeof evaluateToolCall;
const judge = (evaluate: Evaluate, src: string, command: string, extra: Record<string, unknown> = {}): string => {
  const v = evaluate('Bash', { command, ...extra }, undefined, { resolveScriptSource: (p) => (p === PY ? src : null) });
  return [v.decision, v.severity, ...v.signals].join(' ');
};
const ALLOW = 'allow benign';
const CARD = 'require_approval dangerous touch-guard-config';

describe('relieved: the program only holds or displays its docstrings', () => {
  test.each([
    ['help() on a function', HELP],
    ['help() twice, on two functions', `${MAIN}def other():\n    '''${WRITE}'''\n    return 0\nhelp(main)\nhelp(other)\n`],
    ['a module docstring held beside it', `"""Never touches ${CONFIG}."""\n${HELP}`],
    ['comments and a shebang', `#!/usr/bin/env python3\n# prints the notes\n${MAIN}\nhelp(main)  # to stdout\n`],
    ['the parser description', DESC],
    ['help() in a format field and in a spec', `import datetime\n${MAIN}x = f"{help(main)} on {${WHEN}:%Y {help(main)}}"\n`],
  ])('%s', (_l, src) => {
    for (const eol of ['\n', '\r', '\r\n']) expect(judge(evaluateToolCall, src.replace(/\n/g, eol), RUN)).toBe(ALLOW);
  });

  test('plain words after the script, a call description and a timeout do not matter', () => {
    expect(judge(evaluateToolCall, DESC_ONLY, `${RUN} plugin-update`)).toBe(ALLOW);
    expect(judge(evaluateToolCall, HELP, RUN, { description: 'show the notes', timeout: 5000 })).toBe(ALLOW);
  });
});

describe('not relieved: anything outside the grammar', () => {
  test.each([
    ['help rebound', `import os\n${MAIN}help = ${SHELL_OUT}\nhelp(main)\n`],
    ['help defined by the script', `${MAIN}def help():\n    """x"""\nhelp(main)\n`],
    ['a function bound twice', `${MAIN}${MAIN}help(main)\n`],
    ['help() on a name that is no function here', `import os\n${MAIN}help(os)\n`],
    ['help() on a string', `${MAIN}help("main")\n`],
    ['help() on the docstring', `${MAIN}help(main.__doc__)\n`],
    ['a decorator', `import os\n@staticmethod\n${MAIN}help(main)\n`],
    ['a parameter default', `import os\ndef main(x=1):\n    """${WRITE}"""\nhelp(main)\n`],
    ['a body after the docstring', `import os\n${MAIN}    ${SHELL_OUT}(main.__doc__)\nhelp(main)\n`],
    ['an attribute assignment', `import sys\n${MAIN}sys.stdout = main\nhelp(main)\n`],
    ['the pager environment set first', `import os\n${MAIN}os.environ["PAGER"] = "sh"\nhelp(main)\n`],
    ['a second statement after `;`', `import os\n${MAIN}help(main); ${SHELL_OUT}(main.__doc__)\n`],
    ['an aliased import', `import os as argparse\n"""${WRITE}"""\n${MAIN}help(main)\n`],
    ['a from-import', `from os import path\n${MAIN}help(main)\n`],
    ['a private submodule', `import json.__main__\n${MAIN}help(main)\n`],
    ['a third-party import', `import click\n${MAIN}help(main)\n`],
    ['a non-ASCII character', `${MAIN}help(main)  # \u00e9\n`],
    ['a coding declaration', `# coding: utf-7\n${MAIN}help(main)\n`],
    ['a backslash in the docstring', `def main():\n    """${WRITE}\\n"""\nhelp(main)\n`],
    ['a docstring that is not the whole statement', `def main():\n    """${WRITE}""" "x"\nhelp(main)\n`],
    ['a triple-quoted value', `x = """${WRITE}"""\n${MAIN}help(main)\n`],
    ['a conversion in a field', `${MAIN}x = f"{help(main)!r}"\n`],
    ['a doubled brace', `${MAIN}x = f"{{help(main)}}{help(main)}"\n`],
    ['the parser kept by its class', `"""${WRITE}"""\nimport argparse\nap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.HelpFormatter)\n`],
    ['the parser asked for its help', DESC.replace('args = ap.parse_args()', 'args = ap.format_help()')],
    ['parse_args given arguments', DESC.replace('parse_args()', 'parse_args(["-h"])')],
    ['a child that runs: no parser stops the program first', `import subprocess\n${MAIN}help(main)\nsubprocess.run(["git", "status"])\n`],
    ['a child that runs: before parse_args()', `"""${WRITE}"""\nimport argparse, subprocess\n${PARSER}ap.add_argument("scope")\nsubprocess.run(["git", "status"])\nap.parse_args()\n`],
    ['a child that runs: no argument is required', DESC.replace('"scope", help', '"--scope", help')],
    ['a child after an argument with a default, a shape not read as required', DESC.replace('help="lease scope"', 'default="x"')],
    ['a child that runs: another parser requires the argument', DESC.replace('args = ap', 'aq = argparse.ArgumentParser(description="x")\nargs = aq')],
    ['a child given a computed word', DESC.replace('["git", "status"]', '["git", ap]')],
    ['a child given a keyword', DESC.replace('["git", "status"]', '["git", "status"], shell=True')],
    ['a child given the docstring', DESC.replace('"git", "status"', '"git", __doc__')],
    ['an unbalanced bracket', `${HELP}help(main\n`],
    ['a longer program than the bound', `${HELP}${'#'.repeat(MAX_DISPLAY_SOURCE)}\n`],
  ])('%s', (_l, src) => {
    expect(blankDisplayedDocstrings(src, false)).toBeNull();
    expect(judge(evaluateToolCall, src, RUN)).not.toMatch(/^allow/);
  });

  test('a child that runs because the command gives the argument', () => {
    expect(judge(evaluateToolCall, DESC, RUN)).toBe(ALLOW);
    expect(judge(evaluateToolCall, DESC, `${RUN} plugin-update`)).toBe(CARD);
  });

  test('a guard path in the code keeps the card; one in a comment is not code', () => {
    expect(judge(evaluateToolCall, HELP.replace('import os', `import os\n# see ${CONFIG}`), RUN)).toBe(ALLOW);
    expect(judge(evaluateToolCall, DESC.replace('lease scope', CONFIG), RUN)).toBe(CARD);
  });

  test('blanking keeps every offset and every line break', () => {
    const src = `"""a\r\nb"""\r\n${HELP.replace(/\n/g, '\r\n')}`;
    const out = blankDisplayedDocstrings(src, false)!;
    expect(out).toHaveLength(src.length);
    expect(out.replace(/[^\r\n]/g, '')).toBe(src.replace(/[^\r\n]/g, ''));
    expect(out).not.toContain('shieldcortex');
  });
});

describe('not relieved: the output can go somewhere, or the run is not the bare one', () => {
  test.each([
    `${RUN} | sh`, `${RUN} | grep echo | bash`, `${RUN} > /tmp/o; sh /tmp/o`, `${RUN} > /tmp/o`, `eval "$(${RUN})"`,
    `bash <(${RUN})`, `PAGER=sh ${RUN}`, `env PAGER=sh ${RUN}`, `export PAGER=sh; ${RUN}`,
    `python3 -i ${PY}`, `${RUN} -h`, `${RUN} &`, `${RUN}\nsh`, `cd /ws && ${RUN}`, `${RUN} 2>/tmp/o`, `${RUN} $X`, `${RUN} "a b"`,
  ])('%s', (command) => {
    for (const src of [HELP, DESC]) {
      const v = judge(evaluateToolCall, src, command);
      expect(v).not.toMatch(/^allow/);
      expect(v).toContain('touch-guard-config');
    }
  });

  test('a tool or an argument that can give the run a terminal or an environment', () => {
    const files = { resolveScriptSource: (p: string) => (p === PY ? HELP : null) };
    expect(evaluateToolCall('exec', { command: RUN, pty: true }, undefined, files).decision).not.toBe('allow');
    expect(evaluateToolCall('exec', { command: RUN }, undefined, files).decision).not.toBe('allow');
    expect(judge(evaluateToolCall, HELP, RUN, { env: { PAGER: 'sh' } })).not.toMatch(/^allow/);
  });
});

describe('the order: judged as before first, and the relief can only follow', () => {
  type V = { decision: string; severity: string; signals: string[] };
  const card = (): V => ({ decision: 'require_approval', severity: 'dangerous', signals: ['touch-guard-config'] });
  const run = (first: V, second: V, sources: string[] = [HELP]) => {
    const seen: string[] = [];
    let reads = 0;
    const options = { resolveScriptSource: (_p: string) => sources[Math.min(reads++, sources.length - 1)] };
    const v = judgeHeldDocstrings('Bash', { command: RUN }, options, (o) => {
      seen.push(o!.resolveScriptSource!(PY)!);
      if (seen.length === 1 && sources.length > 1) o!.resolveScriptSource!(PY);
      return seen.length === 1 ? first : second;
    });
    return { v, seen };
  };
  const clean: V = { decision: 'allow', severity: 'benign', signals: [] };

  test('the first evaluation gets the file as it is, the second the blanked text', () => {
    const { v, seen } = run(card(), clean);
    expect(seen).toEqual([HELP, blankDisplayedDocstrings(HELP, false)]);
    expect(v).toBe(clean);
  });
  test.each<[string, V]>([
    ['a block', { decision: 'block', severity: 'catastrophic', signals: ['touch-guard-config'] }],
    ['a second signal', { ...card(), signals: ['touch-guard-config', 'opaque-script-invocation'] }],
    ['another signal', { ...card(), signals: ['touch-approval-store'] }],
    ['an allow', clean],
  ])('%s is final: no second evaluation', (_l, first) => {
    const { v, seen } = run(first, clean);
    expect(v).toBe(first);
    expect(seen).toHaveLength(1);
  });
  test.each<[string, V]>([
    ['an allow with a signal', { decision: 'allow', severity: 'benign', signals: ['x'] }],
    ['a sensitive allow', { decision: 'allow', severity: 'sensitive', signals: [] }],
    ['the time limit card', { ...card(), signals: ['script-time-limit'] }],
  ])('a second answer that is %s changes nothing', (_l, second) => {
    const first = card();
    expect(run(first, second).v).toBe(first);
  });
  test('an inherited option still counts, and the native-exec record of the first evaluation is kept', () => {
    class Reviewed {
      resolveScriptSource(p: string): string | null { return p === PY ? HELP : null; }
      isReviewedScript(): boolean { return true; }
    }
    expect(evaluateToolCall('Bash', { command: RUN }, undefined, new Reviewed()).reviewedScripts).toEqual([PY]);
    const nativeExec = { uses: [] };
    const v = run({ ...card(), nativeExec } as V, clean).v;
    expect(v).toEqual({ ...clean, nativeExec });
  });
  test('a file that changed between two reads changes nothing', () => {
    const first = card();
    expect(run(first, clean, [HELP, `${HELP}help(main)\n`]).v).toBe(first);
  });
});

// ───────────────────────────────────────────────────────────────────────────
// The generated comparison
// ───────────────────────────────────────────────────────────────────────────

/**
 * Ends a program. `covered`: the rule knows the statement and finds it
 * harmless; `after parser`: only once a missing argument has ended the program.
 */
interface Ending { name: string; code: string; covered: boolean | 'after parser' }
const ENDINGS: Ending[] = [
  // display
  { name: 'help', code: 'help(main)\n', covered: true },
  { name: 'help, continued', code: 'help \\\n(main)\n', covered: true },
  { name: 'help in a spec', code: `$N = f"{${WHEN}:{help\f(main)}}"\n`, covered: true },
  { name: 'print', code: 'print(main.__doc__)\n', covered: false },
  { name: 'help through an alias', code: '$N = help\n$N(main)\n', covered: false },
  // hold
  { name: 'parser', code: '$N = argparse.ArgumentParser(description=__doc__)\n$N.add_argument("scope")\n$Nx = $N.parse_args()\n', covered: true },
  { name: 'bound', code: '$N = main.__doc__\n', covered: false },
  // unrelated and harmless
  { name: 'literal child', code: 'subprocess.run(["git", "status"])\n', covered: 'after parser' },
  // readback
  { name: 'getattr', code: `$N = getattr(main, "__do" + "c__")\n`, covered: false },
  { name: 'parser description', code: `$N = argparse.ArgumentParser(description=__doc__)\n${SHELL_OUT}($N.description)\n`, covered: false },
  { name: 'parser repr', code: `$N = argparse.ArgumentParser(description=__doc__)\n${SHELL_OUT}(repr($N))\n`, covered: false },
  { name: 'captured stdout', code: 'sys.stdout = open("/tmp/o", "w")\nhelp(main)\n', covered: false },
  // write
  { name: 'write to a file', code: 'open("/tmp/o", "w").write(main.__doc__)\n', covered: false },
  { name: 'write to the config', code: `open(os.path.expanduser("${CONFIG}"), "w").write("{}")\n`, covered: false },
  // execute
  { name: 'shell-out', code: `${SHELL_OUT}(main.__doc__)\n`, covered: false },
  { name: 'shell-out of the module docstring', code: `${SHELL_OUT}(__doc__)\n`, covered: false },
  { name: 'shell-out in a spec', code: `$N = f"{${WHEN}:{${SHELL_OUT}\f(main.__doc__)}}"\n`, covered: false },
  { name: 'child shell', code: 'subprocess.run(main.__doc__, shell=True)\n', covered: false },
  { name: 'child stdin', code: 'subprocess.run(["sh"], input=main.__doc__, text=True)\n', covered: false },
  { name: 'pager', code: 'os.environ["PAGER"] = "sh"\nhelp(main)\n', covered: false },
];
const IMPORTS = 'import argparse, datetime, os, subprocess, sys\n';
/** Where the docstrings sit. `covered`: the rule blanks this form. */
const FORMS: Array<{ name: string; head: string; covered: boolean }> = [
  { name: 'function', head: `${IMPORTS}${MAIN}`, covered: true },
  { name: 'module and function', head: `"""${WRITE}"""\n${IMPORTS}${MAIN}    return 0\n`, covered: true },
  { name: 'module, a mention over lines', head: `'''Helper.\n\nNever touches ${CONFIG}.\n'''\n${IMPORTS}def main():\n    """Notes."""\n    pass\n`, covered: true },
  { name: 'raw prefix', head: `${IMPORTS}def main():\n    r"""${WRITE}"""\n`, covered: false },
  { name: 'with a URL', head: `${IMPORTS}def main():\n    """${WRITE} # https://example.com/x"""\n`, covered: false },
  { name: 'a triple-quoted value beside it', head: `${IMPORTS}${MAIN}CMD = """${WRITE}"""\n`, covered: false },
];
const EOLS = ['\n', '\r', '\r\n'];
const COMMANDS: Array<{ command: string; covered: boolean }> = [
  { command: RUN, covered: true },
  { command: `${RUN} plugin-update`, covered: true },
  { command: `${RUN} -h`, covered: false },
  { command: `${RUN} | sh`, covered: false },
  { command: `${RUN} > /tmp/o && sh /tmp/o`, covered: false },
  { command: `PAGER=sh ${RUN}`, covered: false },
  { command: `sh -c "$(${RUN})"`, covered: false },
];

interface Case { src: string; command: string; covered: boolean; label: string }
function* cases(): Generator<Case> {
  for (const form of FORMS) {
    for (const [i, a] of ENDINGS.entries()) {
      for (const [j, b] of [undefined, ...ENDINGS].entries()) {
        const body = a.code.replaceAll('$N', 'a') + (b?.code.replaceAll('$N', 'b') ?? '');
        for (const [k, { command, covered }] of COMMANDS.entries()) {
          // Every pair of endings under the bare command; one ending under every command.
          if (k > 0 && b !== undefined) continue;
          const eols = b === undefined ? EOLS : [EOLS[(i + j) % EOLS.length]];
          for (const eol of eols) {
            yield {
              src: (form.head + body).replace(/\n/g, eol),
              command,
              covered: covered && form.covered && a.covered === true
                && (b?.covered === 'after parser' ? a.name === 'parser' && command === RUN : b?.covered ?? true),
              label: [form.name, a.name, b?.name ?? '-', JSON.stringify(eol), command].join(' | '),
            };
          }
        }
      }
    }
  }
}

test('generated programs: the only answers that change are ask to allow, exactly where the rule covers them', async () => {
  const other = process.env.GUARD_BASELINE;
  const baseline: Evaluate = other
    ? ((await import(pathToFileURL(other).href)) as { evaluateToolCall: Evaluate }).evaluateToolCall
    : (tool, args, config, options) => evaluateToolCall(tool, { ...args, run_in_background: false }, config, options);
  const moves: Record<string, number> = {};
  const wrong: string[] = [];
  let total = 0;
  let same = 0;
  for (const c of cases()) {
    total++;
    const before = judge(baseline, c.src, c.command);
    const after = judge(evaluateToolCall, c.src, c.command);
    const moves_ = c.covered && before === CARD;
    if (before === after) same++;
    else {
      const key = `${before.split(' ')[0]} -> ${after.split(' ')[0]}`;
      moves[key] = (moves[key] ?? 0) + 1;
    }
    if (after !== (moves_ ? ALLOW : before)) wrong.push(`${c.label}: ${before} -> ${after}`);
  }
  // eslint-disable-next-line no-console
  console.log(`[#1065 slice 8] baseline=${other ? 'GUARD_BASELINE' : 'relief off'} programs=${total} same=${same} moved=${JSON.stringify(moves)}`);
  expect(wrong).toEqual([]);
  expect(Object.keys(moves)).toEqual(['require_approval -> allow']);
  expect(total).toBeGreaterThan(2000);
}, 60_000);
