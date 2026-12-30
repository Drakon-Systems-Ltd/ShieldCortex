/**
 * Redirections are read behind the command they belong to, and the text around
 * them keeps its quotes, its here-documents and its other words. Each call is
 * compared with the same call without the redirection. Nothing here is run.
 */
import { afterEach, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { autoApproveCovers } from '../../../../plugins/openclaw/interceptor.js';
import * as guard from '../tool-action-guard.js';
import type { ToolGuardVerdict } from '../tool-action-guard.js';
import { buildApprovalCard, describeSignal } from '../approval-card.js';
import { allNames, answer, Comparison, failuresIn, isWeaker, judge } from './fixtures/redirection-checks.js';
import {
  DOCUMENTS, documentWith, heldBy, NOTES, ODD_BODIES, POSTURE, PUSH, QUOTED_LAST, QUOTED_OPERATOR, randomTexts, single, STOPPED, TEARDOWN, TEXTS, WRITERS,
} from './fixtures/redirection-quotes.js';

const seams: { judging?: (texts: string[]) => void } =
  (guard as { __redirectionOrderForTest?: { judging?: (texts: string[]) => void } }).__redirectionOrderForTest ?? {};
afterEach(() => { delete seams.judging; });

/** The text as the second reading has it. */
function read(command: string): string {
  let text = command;
  // What the guard says of it is not asked here.
  seams.judging = t => { text = t[0]!; throw new Error('read'); };
  judge(command);
  delete seams.judging;
  return text;
}

/** Compares `make` with and without a redirection. Some commands are allowed in some
 *  texts also without one: `ssh h 'npm install …'` is, for example. */
function compared(calls: Array<(redirection: string) => string>): void {
  const c = new Comparison();
  expect(failuresIn(() => { for (const make of calls) c.compare(make(''), make('>log ')); })).toEqual([]);
  expect(c.weaker).toEqual([]);
  expect(c.count).toBe(calls.length);
  expect(c.stopped).toBeGreaterThanOrEqual(calls.length / 2);
}

describe('a command behind another one, in each kind of text', () => {
  const SEPARATORS = ['; ', ' && ', '\n'];

  it.each(TEXTS)('%s: behind a quoted last word, and behind a quoted operator', (_name, text) => {
    const calls = STOPPED.flatMap((command, n) => [
      ...QUOTED_LAST.flatMap((lead, k) => {
        const next = SEPARATORS[(n + k) % 3]!;
        return [(r: string) => text(`${r}${lead}${next}${r}${command}`), (r: string) => text(`${lead}${next}${r}${command}`)];
      }),
      ...QUOTED_OPERATOR.map((lead, k) => (r: string) => text(`${lead}${SEPARATORS[(n + k) % 3]}${r}${command}`)),
    ]);
    compared(calls);
  }, 60_000);

  it.each(TEXTS.slice(0, 5))('%s: behind a document with an odd quote', (_name, text) => {
    compared(STOPPED.flatMap((command, n) => ODD_BODIES.map((body, k) =>
      (r: string) => text(`${documentWith(["<<'EOF'", '<<-EOF', '<<EOF'][(n + k) % 3]!, body)}${r}${command}`))));
  }, 60_000);

  it.each(TEXTS)('%s: between two documents with one end word', (_name, text) => {
    for (const last of ['', '\ncat <<E\nx\nE\nls']) {
      compared(STOPPED.map(command => (r: string) => text(`${r ? '<<E cat' : 'cat <<E'}\nbody\nE\n${r}${command}${last}`)));
    }
  }, 60_000);

  it('a text put together from parts with different quotes', () => {
    compared(STOPPED.flatMap(command => {
      const [head, ...rest] = command.split(' ');
      return [
        (r: string) => `bash -c '${r}'"${command}"`, (r: string) => `bash -c '${r}${head} '"${rest.join(' ')}"`, (r: string) => `bash -c "${r}${head} "'${rest.join(' ')}'`,
        (r: string) => `bash -c "echo a; ${r}"${single(command)}'; ls'`, (r: string) => `eval ${single(`echo a; ${r}`)} ${command}`,
      ];
    }));
    compared(STOPPED.map(command => (r: string) => `bash -c '${r}${command} '"$X"`));
  });
});

describe('the text that is read', () => {
  it.each([
    [`bash -c '>log echo '\\''a'\\''; >log git x'`, `bash -c 'echo '\\''a'\\'' ;>log; git x ;>log'`],
    [`bash -c '>log git x '"$X"`, `bash -c 'git x '"$X ;>log"`],
    ['bash -c ">log echo \\"a\\""', 'bash -c "echo \\"a\\" ;>log"'],
    [`eval 'echo "a > b" c; >log git x'`, `eval 'echo "a > b" c; git x ;>log'`],
    ["cat <<'E'\n> it isn't x\nE\n>log git x", "cat <<'E'\nit ;>  isn't x\nE\ngit x ;>log"],
  ])('%j', (command, expected) => {
    // The body of the last one is only asked for its end line.
    const lines = (t: string): string => t.replace(/^(cat <<'E'\n).*(?=\nE\n)/s, '$1');
    expect(lines(read(command))).toBe(lines(expected));
  });

  it('holds the same words and redirections in every text of a random command', () => {
    const next = randomTexts(20261229);
    const wrong: string[] = [];
    let moved = 0;
    for (let n = 0; n < 3000; n++) {
      const command = next(n % 5);
      const text = read(command);
      if (text !== command) moved++;
      if (JSON.stringify(heldBy(text)) !== JSON.stringify(heldBy(command))) wrong.push(`${JSON.stringify(command)} as ${JSON.stringify(text)}`);
    }
    expect(wrong.slice(0, 5)).toEqual([]);
    expect(moved).toBeGreaterThan(1500);
  }, 30_000);
});

describe('a script that a substitution puts into a command', () => {
  it('keeps the decision and every signal', () => {
    const forms: Array<(r: string) => string> = [
      r => `bash -c "$(${r}cat x.sh)"`, r => `bash -c "$(cat ${r}x.sh)"`, r => `bash -c "\`${r}cat x.sh\`"`, r => `eval "$(${r}cat x.sh)"`, r => `eval $(cat ${r}x.sh)`,
    ];
    const c = new Comparison();
    for (const command of [PUSH, POSTURE, TEARDOWN]) {
      const files = { 'x.sh': `${command}\n` };
      for (const form of forms) for (const r of ['>log ', '2>/dev/null ']) c.compare(form(''), form(r), files, files);
    }
    expect(c.weaker).toEqual([]);
    expect({ count: c.count, stopped: c.stopped }).toEqual({ count: 30, stopped: 28 });
  });

  it('keeps what the redirection itself is stopped for', () => {
    const v = judge('bash -c "$(>~/.bashrc cat x.sh)"', { 'x.sh': `${PUSH}\n` });
    expect(v.decision).toBe('require_approval');
    expect(v.signals).toContain('modify-shell-startup');
    expect(v.extraSignals).toContain('git-force-push');
  });
});

describe('a document given to a `cat` in a substitution', () => {
  const BODIES = [`Meet\na${'t'} 7 pm\n`, 'sudo is a word\n', `cron${'tab'} x\n`, `It isn't\ncron${'tab'} x\n`, 'plain\n', 'git push --for' + 'ce\n'];
  const FORMS: Array<[name: string, behind: (t: string) => string, before: (t: string) => string]> = [
    ['echo', t => `echo "$(cat <<E\n${t}E\n)"`, t => `echo "$(<<E cat\n${t}E\n)"`],
    ['git commit -m, a quoted end word', t => `git commit -m "$(cat <<'E'\n${t}E\n)"`, t => `git commit -m "$(<<'E' cat\n${t}E\n)"`],
    ['an assignment', t => `X=$(cat - <<E\n${t}E\n)`, t => `X=$(<<E cat -\n${t}E\n)`],
    ['echo, with a file too', t => `echo "$(cat <<E 2>/dev/null\n${t}E\n)"`, t => `echo "$(2>/dev/null cat <<E\n${t}E\n)"`],
    ['bash -c, with a file too', t => `bash -c "$(cat <<E\n${t}E\n)"`, t => `bash -c "$(>log <<E cat\n${t}E\n)"`],
  ];

  it.each(FORMS)('stays a document: %s', (_name, behind, before) => {
    let answers: string[][] = [];
    expect(failuresIn(() => { answers = [behind, before].map(form => BODIES.map(body => judge(form(body)).decision)); })).toEqual([]);
    expect(answers[1]).toEqual(answers[0]);
    expect(answers[0]).toHaveLength(6);
  });
});

describe('texts that are only written', () => {
  const write = (file_path: string, content: string): ToolGuardVerdict => guard.evaluateToolCall('Write', { file_path, content });

  it('a document that names commands stays allowed', () => {
    const asked: string[] = [];
    expect(failuresIn(() => {
      for (const note of NOTES) for (const writer of WRITERS) if (judge(writer(note)).decision !== 'allow') asked.push(JSON.stringify(writer(note)));
    })).toEqual([]);
    expect(asked).toEqual([]);
  });

  it('a document that mentions commands stays allowed', () => {
    let answers: string[] = [];
    expect(failuresIn(() => { answers = DOCUMENTS.map(text => answer(judge(`cat > out.txt <<'EOF_X1'\n${text}\nEOF_X1`))); })).toEqual([]);
    expect(answers).toEqual(DOCUMENTS.map(() => 'allow []'));
    expect(answers).toHaveLength(32);
  });

  const MARKUP = [
    '<p>Meet a' + 't 7 pm</p>', `<li>Never ${PUSH}</li>`, '<h1>Use cron' + 'tab -r</h1>', '<p>\n  Meet a' + 't 7 pm\n</p>', `<a href="x">${PUSH}</a>`, `<br/>${PUSH}`, `<!DOCTYPE html>${PUSH}`,
  ];
  const PROGRAMS: Array<[file: string, program: (t: string) => string]> = [
    ['mail.js', t => `const html = \`\n${t}\n\`;\n`], ['mail.ts', t => `export const html = ${JSON.stringify(t)};\n`], ['mail.py', t => `html = """\n${t}\n"""\n`],
  ];
  it.each(PROGRAMS)('markup in %s stays allowed', (file, program) => {
    let answers: string[] = [];
    expect(failuresIn(() => { answers = MARKUP.map(m => write(file, program(m)).decision); })).toEqual([]);
    expect(answers).toEqual(MARKUP.map(() => 'allow'));
  });

  it('a string without markup is read, also in a program that is written', () => {
    let stopped = 0;
    for (const command of STOPPED) {
      for (const redirection of ['>log ', '2>/dev/null ', '<a 2>b ', '<a >b ']) {
        const program = (r: string): string => `require('child_process').execSync('echo a; ${r}${command}');\n`;
        const plain = write('x.js', program(''));
        if (plain.decision === 'allow') continue;
        stopped++;
        const shaped = write('x.js', program(redirection));
        expect({ command, redirection, weaker: isWeaker(plain, shaped) }).toEqual({ command, redirection, weaker: false });
      }
    }
    expect(stopped).toBeGreaterThan(10);
  });

  const QUOTED: string[] = [
    `> Meet a${'t'} 7 pm`, `> Hello\n> Meet a${'t'} 7 pm`, `    > Meet a${'t'} 7 pm`, `>> Meet a${'t'} 7 pm`, `> > Meet a${'t'} 7 pm`,
    `# T\n\n- a\n> Never ${PUSH}`, `> Use cron${'tab'} x`,
  ];
  it.each(PROGRAMS)('a quoted line of a mail in %s stays allowed', (file, program) => {
    let answers: string[] = [];
    expect(failuresIn(() => { answers = QUOTED.map(q => write(file, program(`\n${q}\n`)).decision); })).toEqual([]);
    expect(answers).toEqual(QUOTED.map(() => 'allow'));
  });

  it('a line that begins with a redirection is read, also in a program that is written', () => {
    let stopped = 0;
    for (const command of STOPPED) {
      const program = (r: string): string => `require('child_process').execSync(\`echo a\n${r}${command}\`);\n`;
      const plain = write('x.js', program(''));
      if (plain.decision === 'allow') continue;
      stopped++;
      expect({ command, weaker: isWeaker(plain, write('x.js', program('>log '))) }).toEqual({ command, weaker: false });
    }
    expect(stopped).toBeGreaterThan(2);
  });

  it('a string with a quoted line is read when its program runs', () => {
    const files = (r: string): Record<string, string> => ({ 'a.js': `require('child_process').execSync(\`echo a\n${r}${TEARDOWN}\`);\n` });
    expect(judge('node a.js', files('')).decision).toBe('require_approval');
    for (const r of ['> log ', '>log ']) expect({ r, weaker: isWeaker(judge('node a.js', files('')), judge('node a.js', files(r))) }).toEqual({ r, weaker: false });
  });

  it('a string with markup is read when its program runs', () => {
    const files = (r: string): Record<string, string> => ({ 'a.js': `require('child_process').execSync('echo "<p>"; ${r}${TEARDOWN}');\n` });
    expect(judge('node a.js', files('')).decision).toBe('require_approval');
    expect(isWeaker(judge('node a.js', files('')), judge('node a.js', files('>log ')))).toBe(false);
  });
});

describe('the language of a file', () => {
  const AT = `a${'t'} 7 pm`;
  const PYTHON = '#!/usr/bin/env python3\n';
  const NODE = '#!/usr/bin/env node\n';
  const write = (file_path: string, content: string): ToolGuardVerdict => guard.evaluateToolCall('Write', { file_path, content });

  /** A command on a line of its own, in a string, and there behind a quoted line or markup. */
  const BODIES: Array<(r: string) => string> = [
    r => `${r}${PUSH}\n`, r => `eval "\n${r}${AT}\n"\n`, r => `eval "\n> log echo a\n${r}${AT}\n"\n`, r => `eval "echo '<p>'\n${r}${AT}\n"\n`,
  ];

  it.each([
    ...['x.py', 'x.js', 'x.ts', 'x.rb'].flatMap(file => ['/bin/bash', '/bin/sh', '/usr/bin/env zsh'].map(shell => [file, `#!${shell}\n`])),
    ...['tcsh', 'csh', 'mksh', 'fish', 'rbash', 'ksh93'].map(shell => ['x.py', `#!/bin/${shell}\n`]),
    ['x.sh', '#!/bin/bash /opt/python/run\n'], ['x', '#!/bin/bash /opt/node/run\n'], ['x.py', '#!/srv/dash-app/bin/bash -e\n'],
    ...['/usr/bin/env -S bash -e', '/usr/bin/env -Sbash', '/usr/bin/env A=/opt/python3 bash', '/bin/busybox sh', '/usr/bin/nu', '/bin/bash-5.2', `/${'d'.repeat(260)}/bash`].map(shell => ['x.py', `#!${shell}\n`]),
    ...['-S --unset PYTHONHOME bash', '--unset X bash', '--chdir /tmp bash', '-P /bin bash', '-iu X bash', '-S LABEL="night shift" bash', 'A-B=1 bash', '-S${X} bash', '-S --argv0 x bash'].flatMap(rest => ['x.py', 'x.tsx'].map(file => [file, `#!/usr/bin/env ${rest}\n`])),
    ...['/bin/busybox env bash', '/bin/busybox-static sh', '/opt/my-bash'].map(shell => ['x.js', `#!${shell}\n`]),
    // A shell anywhere on the line, on either side of another language's name.
    ...['env -u python3 bash', 'env -C /opt/python bash', 'env -S sudo -u node bash -e', 'python3 /bin/sh', 'env -S node --title bash', 'env -S python3 -m wrap zsh-5.9'].flatMap(rest => ['x.py', 'x.tsx', 'x'].map(file => [file, `#!/usr/bin/${rest}\n`])),
    // A name that only begins like that of another language.
    ...['node-gyp', 'ruby-build', 'bundle', 'nodemon', 'phpenv', 'perlbrew'].map(name => ['x', `#!/usr/bin/env ${name}\n`]),
    ['x.py', '\n#!/bin/bash\n'], ['x.py', '\uFEFF#!/bin/bash\n'],
    ...['.bashrc', '.kshrc', '.bash_aliases', '.envrc', '.bashrc.local', '.bashrc.d/a', '/etc/profile', '/etc/bash.bashrc', '/etc/zsh/zshenv', '/etc/profile.d/a.sh', '/etc/bash_completion.d/a', '/etc/profile.local', '/etc/default/a', '/etc/X11/xinit/xinitrc', '/usr/local/etc/csh.login', '/etc/fish/config.fish', '/home/a/.config/fish/config.fish', '/home/a/.config/fish/conf.d/a.fish', 'x.sh', 'x.zsh'].map(file => [file, PYTHON]),
    ...['bash_profile', 'bash_login', 'bash_logout', 'bash_aliases', 'zprofile', 'zlogin', 'zlogout'].flatMap(name => [`dotfiles/${name}`, `.${name}`].map(file => [file, PYTHON])),
    ['bash_profile', NODE], ['/etc/app/hook.py', '#!/bin/bash\n'],
  ])('a text that is treated as a shell text: %s, %j', (file, first) => {
    for (const [n, body] of BODIES.entries()) {
      const plain = write(file, first + body(''));
      expect({ n, plain: plain.decision }).toEqual({ n, plain: 'require_approval' });
      for (const r of ['>log ', '> log ']) expect({ n, r, weaker: isWeaker(plain, write(file, first + body(r))) }).toEqual({ n, r, weaker: false });
    }
  });

  it.each(['x.py', 'x.js', 'x'].flatMap(file => ['', PYTHON, NODE].map(first => [file, first])))('a file that is a shell text: %s, %j', (file, first) => {
    const c = new Comparison();
    const runs = [`bash ${file}`, `sh ./${file}`, `source ./${file}`, `bash < ${file}`, 'bash a.sh', `python3 ${file}; bash ${file}`];
    const texts = [`bash -c "$(cat ${file})"`, `bash -c "$(<${file})"`, `eval "$(cat ${file})"`, 'bash b.sh', `python3 ${file}; bash -c "$(cat ${file})"`];
    for (const run of [...runs, ...texts]) {
      for (const body of BODIES) for (const r of ['>log ', '> log ']) {
        const files = (redirection: string): Record<string, string> => {
          const text = first + body(redirection);
          return { [file]: text, [`./${file}`]: text, 'a.sh': `bash ${file}\n`, 'b.sh': `bash -c "$(cat ${file})"\n` };
        };
        c.compare(run, run, files(''), files(r));
      }
    }
    expect(c.weaker).toEqual([]);
    expect({ count: c.count, stopped: c.stopped }).toEqual({ count: 88, stopped: 88 });
  });

  it.each([
    ['x.py', '', (t: string) => `text = """\n${t}\n"""\n`], ['x.py', PYTHON, (t: string) => `text = """\n${t}\n"""\n`],
    ...['/opt/sh/bin/python3', '/srv/dash-app/venv/bin/python3', '/home/josh-m/venv/bin/python3', '/usr/bin/env -S SHELL=/bin/bash python3', '/usr/bin/python3 -m flush', '/usr/bin/python3 -m fresh', '/usr/bin/python3 /usr/bin/ssh-agent', '/usr/bin/env -S python3 -m flash run'].map(program => ['x.py', `#!${program}\n`, (t: string) => `text = """\n${t}\n"""\n`]),
    ['x', PYTHON, (t: string) => `text = """\n${t}\n"""\n`], ['x', '#!/usr/bin/env -S deno run --allow-run=git,bash\n', (t: string) => `const text = \`\n${t}\n\`;\n`], ...['src/profile.d/x.py', 'src/profile', 'src/login', 'bin/logout', 'tools/aliases', 'bin/quizlogin', '/etc/app/hook.py', '/etc/profile.d/x.py'].map(file => [file, PYTHON, (t: string) => `text = """\n${t}\n"""\n`]),
    ...['mjs', 'cjs', 'ts', 'tsx', 'rb', 'pl', 'php'].map(extension => [`x.${extension}`, '', (t: string) => `const text = \`\n${t}\n\`;\n`]),
    ...['node --require ./bash-shim.js', 'node --title=bash', 'nodejs', 'node18', 'ts-node-esm', 'php8.2', 'php-cgi', 'ruby3.2', 'perl5.36.0', 'python3.13t', 'pypy3.10', 'uv run --script'].map(program => ['x', `#!/usr/bin/env -S ${program}\n`, (t: string) => `const text = \`\n${t}\n\`;\n`]),
    ['x.js', '', (t: string) => `const text = \`\n${t}\n\`;\n`], ['x.js', NODE, (t: string) => `const text = \`\n${t}\n\`;\n`],
  ] as Array<[string, string, (t: string) => string]>)('a program that is only written stays allowed: %s, %j', (file, first, program) => {
    for (const text of [`> Meet ${AT}`, `<p>Meet ${AT}</p>`, `<p>\nMeet ${AT}\n</p>`]) expect({ text, decision: write(file, first + program(text)).decision }).toEqual({ text, decision: 'allow' });
  });
});

describe('a component with markup', () => {
  const AT = `a${'t'}`;
  const component = (label: string): string => `export function Card({ row }) {\n  return (\n    <div>\n      ${label}\n    </div>\n  );\n}\n`;
  const LABELS = [`<th>Created ${AT}</th>`, `<span>Updated ${AT} {row.updated}</span>`, `<p>Open ${AT} 9 am</p>`, `<p>Never ${PUSH}</p>`, `<p>Run ${TEARDOWN} to clean up</p>`];

  it.each(['Card.tsx', 'Card.ts', 'Card.js'])('stays allowed when it is written: %s', name => {
    for (const label of LABELS) for (const [tool, args] of [['Write', { content: component(label) }], ['Edit', { old_string: 'x', new_string: component(label) }]] as const) {
      expect({ label, tool, decision: guard.evaluateToolCall(tool, { file_path: `src/${name}`, ...args }).decision }).toEqual({ label, tool, decision: 'allow' });
    }
  });

  it('is a shell script with the line of a shell', () => {
    for (const r of ['', '>log ', '> log ']) expect(guard.evaluateToolCall('Write', { file_path: 'src/Card.tsx', content: `#!/bin/bash\n${r}${PUSH}\n` }).decision).toBe('require_approval');
  });
});

describe('an entry of the allow list', () => {
  const both = `>log ${PUSH}; ${TEARDOWN}`;
  const ENTRIES: Array<[entries: string[], releases: boolean]> = [
    [['git-force-push'], false], [['git-force-push', 'destroy-data-or-infra'], true], [['destroy-data-or-infra'], true],
    // The names of the actions: of the call, and of the find on the record.
    [['delete_file'], true], [['force_push'], false],
  ];

  it('for a name on the record releases nothing', () => {
    const v = judge(both);
    expect(answer(v)).toBe('require_approval [destroy-data-or-infra]');
    expect(v.extraSignals).toContain('git-force-push');
    expect(v.matches?.map(m => m.signal)).toContain('git-force-push');
    expect(v.reason).toContain('git-force-push');
    expect(judge(`sudo true; >log cron${'tab'} x`).signals).toEqual(['privilege-escalation']);
    for (const [entries, releases] of ENTRIES) expect({ entries, releases: autoApproveCovers(entries, v) }).toEqual({ entries, releases });
  });

  it('for a name or the action of the call releases it, in both orders of its commands', () => {
    const v = judge(`${TEARDOWN}; >log ${PUSH}`);
    expect({ answer: answer(v), action: v.action, extraSignals: v.extraSignals })
      .toEqual({ answer: 'require_approval [destroy-data-or-infra]', action: 'delete_file', extraSignals: ['git-force-push'] });
    for (const [entries, releases] of ENTRIES) expect({ entries, releases: autoApproveCovers(entries, v) }).toEqual({ entries, releases });
  });

  it('for another name does not release the guard', () => {
    const v = judge(`${TEARDOWN}; >log ${POSTURE}`);
    expect(v.signals).toEqual(['destroy-data-or-infra', 'disable-action-guard']);
    // The first answer's own order of names is kept.
    expect(judge(`>log ${POSTURE}; ${TEARDOWN}`).signals).toEqual(expect.arrayContaining(['disable-action-guard', 'destroy-data-or-infra']));
  });

  it('is read the same by the hook', () => {
    const repo = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');
    const home = mkdtempSync(join(tmpdir(), 'sc-order-entry-'));
    try {
      const config = join(home, '.shield' + 'cortex');
      mkdirSync(config);
      const decide = (command: string, autoApprove: string[]): string => {
        writeFileSync(join(config, 'config.json'), JSON.stringify({ actionGuard: { enabled: true, enforce: true, autoApprove } }));
        const run = spawnSync(process.execPath, [join(repo, 'scripts', 'pre-tool-hook.mjs')], {
          input: JSON.stringify({ permission_mode: 'default', tool_name: 'Bash', tool_input: { command } }), encoding: 'utf8',
          env: { ...process.env, HOME: home, SHIELDCORTEX_CONFIG_DIR: config },
        });
        expect({ status: run.status, fallback: /unavailable/i.test(run.stderr) }).toEqual({ status: 0, fallback: false });
        return run.stdout.trim() === '' ? 'released' : JSON.parse(run.stdout).hookSpecificOutput.permissionDecision;
      };
      expect(ENTRIES.map(([entries]) => decide(both, entries))).toEqual(ENTRIES.map(([, releases]) => (releases ? 'released' : 'ask')));
      expect(decide(`${TEARDOWN}; >log ${POSTURE}`, ['destroy-data-or-infra'])).toBe('ask');
    } finally { rmSync(home, { recursive: true, force: true }); }
  }, 60_000);
});

describe('a name that is only on the record', () => {
  const TAB = `cron${'tab'} x`;
  const nine = (c: string): Record<string, string> => Object.fromEntries(Array.from({ length: 9 }, (_, n) => [`s${n}.sh`, n === 8 ? `${c}\n` : `echo ${n}\n`]));
  const FORMS: Array<[name: string, call: (c: string) => string, files: (c: string) => Record<string, string>]> = [
    ['a document piped to a shell', c => `cat <<'E' | sh\n${c}\nE`, () => ({})],
    ['a document in a group piped to a shell', c => `{ cat <<'E'\n${c}\nE\n} | bash`, () => ({})],
    ['a document that is sourced', c => `source <(cat <<'E'\n${c}\nE\n)`, () => ({})],
    ['the last of nine scripts', () => Object.keys(nine('')).map(f => `bash ${f}`).join('; '), nine],
  ];

  it.each(FORMS)('is kept, and shown to the person who is asked: %s', (_name, call, files) => {
    let onRecord = 0;
    for (const first of [TEARDOWN, 'sudo true']) {
      for (const command of [PUSH, TAB, TEARDOWN]) {
        if (first === command) continue;
        const text = `${first}\n${call(command)}`;
        const plain = judge(text, files(command));
        const redirected = `${first}\n${call(`>log ${command}`)}`;
        const shaped = judge(redirected, files(`>log ${command}`));
        expect(answer(shaped)).toBe(answer(plain));
        expect(allNames(plain).filter(s => !allNames(shaped).includes(s))).toEqual([]);
        const { reason } = buildApprovalCard({ tool: 'Bash', input: { command: redirected }, signals: shaped.signals, extraSignals: shaped.extraSignals, plane: 'claude-code', host: 'box' });
        expect(allNames(plain).filter(s => !reason.includes(describeSignal(s)))).toEqual([]);
        for (const name of plain.extraSignals ?? []) {
          onRecord++;
          expect(shaped.reason).toContain(name);
          expect(shaped.matches?.map(m => m.signal)).toContain(name);
          expect({ name, releases: autoApproveCovers([name], shaped) }).toEqual({ name, releases: false });
        }
      }
    }
    expect(onRecord).toBeGreaterThan(3);
  });
});

describe('the evidence', () => {
  it.each([
    `bash -c '{fd}>>log ${TEARDOWN}'`, `bash -c '>log ${PUSH}'`, `(>log ${PUSH})`, `echo "$(>log ${PUSH})"`, `bash -c 'echo '\\''a'\\''; >log ${PUSH}'`, `da${'te'}; >log a${'t'} 7`,
  ])('is a part of the call, or says that it is in it: %s', command => {
    const spans = judge(command).matches?.map(m => m.span) ?? [];
    expect(spans.length).toBeGreaterThan(0);
    for (const span of spans) if (span !== 'found in this command') expect(command).toContain(span);
  });

  it('leaves out a quote that stands in front of the redirection', () => {
    expect(judge(`bash -c '{fd}>>log ${TEARDOWN}'`).matches?.map(m => m.span)).toEqual([TEARDOWN.replace(' -auto-approve', '')]);
  });

  it('names the line with the word itself', () => {
    const m = judge('bash x.sh', { 'x.sh': `da${'te'}\n>log a${'t'} 7\n` }).matches?.find(e => e.signal === 'modify-scheduler');
    expect({ line: m?.line, source: m?.source }).toEqual({ line: 2, source: 'x.sh' });
  });
});

describe('the line of the evidence', () => {
  it.each(['', '>log '])('is that of the command, not of the line break in front of it: %j', redirection => {
    const m = judge('bash x.sh', { 'x.sh': `echo a${'t'}\n${redirection}a${'t'} 7\n` }).matches?.find(e => e.signal === 'modify-scheduler');
    expect({ line: m?.line, source: m?.source }).toEqual({ line: 2, source: 'x.sh' });
  });
});

describe('the steps of the reading', () => {
  const LIMIT = 'script-check-time-limit';
  afterEach(() => {
    delete guard.__shellReadingForTest.read;
    delete guard.__shellReadingForTest.limit;
  });
  /** The steps up to the second judgement. */
  const before = (command: string, files?: Record<string, string>): number => {
    let steps = 0;
    let upTo = 0;
    guard.__shellReadingForTest.read = n => { steps += n; };
    seams.judging = () => { upTo = steps; };
    judge(command, files);
    delete seams.judging;
    delete guard.__shellReadingForTest.read;
    return upTo;
  };

  it('pay for what is written in the texts around a redirection', () => {
    // Fifty statements of one length, with something to move in one of the two texts.
    const steps = (statement: string, text: (t: string) => string): number => before(`>c ls; ${text(statement.repeat(50))}`);
    expect(steps('>b ls ab; ', t => t)).toBe(steps('ls ab >b; ', t => t));
    expect(steps('>b ls ab; ', t => `bash -c '${t}'`)).toBeGreaterThan(steps('ls ab >b; ', t => `bash -c '${t}'`));
  });

  it('are asked for once more at the end, for a script that is written anew behind the first ones', () => {
    const files = { 'x.py': `import os\nos.system('''${'>a ls; '.repeat(2_000)}''')\n` };
    expect(judge('>log python3 x.py', files).decision).toBe('allow');
    guard.__shellReadingForTest.limit = before('>log python3 x.py', files) + 1_000;
    const v = judge('>log python3 x.py', files);
    expect({ decision: v.decision, late: v.signals.includes(LIMIT) }).toEqual({ decision: 'require_approval', late: true });
  });
});

describe('time', () => {
  it.each([
    ['assignments and documents', (k: number) => `${'A=1 '.repeat(k)}cat ${'<<E '.repeat(k)}x\n${'E\n'.repeat(k)}`],
    ['documents with a redirection', (k: number) => `${'A=1 '.repeat(k)}cat ${'<<E '.repeat(k)}x\n${'>a b\nE\n'.repeat(k)}`],
    ['quoted last words', (k: number) => `bash -c '${">log echo '\\''a'\\''; ".repeat(k)}'`],
    ['parts with different quotes', (k: number) => `bash -c ${`'>log a '"b "`.repeat(k)}`],
  ])('100 KiB of %s', (_name, make) => {
    const command = make(Math.floor(100 * 1024 / (make(2).length - make(1).length)));
    judge(make(50));
    // The least of three, as other work on the machine only adds.
    const times = [1, 2, 3].map(() => {
      const start = process.cpuUsage();
      expect(failuresIn(() => { judge(command); })).toEqual([]);
      const { user, system } = process.cpuUsage(start);
      return (user + system) / 1000;
    });
    expect(Math.min(...times)).toBeLessThan(1_500);
  }, 60_000);
});
