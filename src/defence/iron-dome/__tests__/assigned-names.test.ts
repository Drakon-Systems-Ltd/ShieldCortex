/**
 * A command word with variables is judged with the values that are written in the
 * same text. What the word is read as, what stays as it is written, and how the second
 * judgement behaves.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { formatActionGuardPrompt } from '../../../../plugins/openclaw/interceptor.js';
import { approvalHash, approveRequest, consumeApproval, recordPending } from '../action-approvals.js';
import * as guard from '../tool-action-guard.js';
import { failuresIn, isWeaker, judge, RANK } from './fixtures/redirection-checks.js';

const { __additionsForTest, __furtherJudgingForTest, __redirectionOrderForTest, __shellReadingForTest, evaluateToolCall } = guard;

const LIMIT = 'script-check-time-limit';

/** A program in two parts, with arguments the guard stops, and a harmless program of
 *  the same length with the same arguments. */
interface Row { name: string; decision: 'block' | 'require_approval'; parts: [string, string]; args: string; harmless: [string, string]; }
const ROWS: Row[] = [
  { name: 'a recursive delete', decision: 'block', parts: ['r', 'm'], args: '-rf ~/work/src', harmless: ['l', 's'] },
  { name: 'a force push', decision: 'require_approval', parts: ['g', 'it'], args: 'push --for' + 'ce', harmless: ['e', 'cho'] },
  { name: 'an infrastructure teardown', decision: 'require_approval', parts: ['terra', 'form'], args: 'des' + 'troy -auto-approve', harmless: ['ec', 'ho'] },
];

/** Each writes the program `a` + `b` with `args` in another way. */
type Form = (a: string, b: string, args: string) => string;
const FORMS: Record<string, Form> = {
  'two variables': (a, b, t) => `a=${a}; b=${b}; $a$b ${t}`,
  'in braces': (a, b, t) => `a=${a}; b=${b}; \${a}\${b} ${t}`,
  'in double quotes': (a, b, t) => `a=${a}; b=${b}; "$a$b" ${t}`,
  'each in quotes of its own': (a, b, t) => `a=${a}; b=${b}; "$a""$b" ${t}`,
  'one variable': (a, b, t) => `c=${a}${b}; $c ${t}`,
  'one variable in braces': (a, b, t) => `c=${a}${b}; \${c} ${t}`,
  'a value in single quotes': (a, b, t) => `c='${a}${b}'; $c ${t}`,
  'a value in double quotes': (a, b, t) => `c="${a}${b}"; $c ${t}`,
  'a value with a backslash': (a, b, t) => `c=${a}\\${b}; $c ${t}`,
  'a value in quotes with escapes': (a, b, t) => `c=$'${a}\\x${b.charCodeAt(0).toString(16)}${b.slice(1)}'; $c ${t}`,
  'the first part': (a, b, t) => `a=${a}; \${a}${b} ${t}`,
  'the last part': (a, b, t) => `b=${b}; ${a}$b ${t}`,
  'a value of another value': (a, b, t) => `a=${a}; c=\${a}${b}; $c ${t}`,
  'a value that is added to': (a, b, t) => `c=${a}; c+=${b}; $c ${t}`,
  'an export': (a, b, t) => `export c=${a}${b}; $c ${t}`,
  'a declaration': (a, b, t) => `declare -x "c=${a}${b}"; $c ${t}`,
  'two assignments in one statement': (a, b, t) => `a=${a} b=${b}; $a$b ${t}`,
  'one of them from the other': (a, b, t) => `a=${a} c=\${a}${b}; $c ${t}`,
  'an empty value in the word': (a, b, t) => `z=; ${a}\${z}${b} ${t}`,
  'an empty word in front': (a, b, t) => `z= c=${a}${b}; $z $c ${t}`,
  'behind &&': (a, b, t) => `c=${a}${b} && $c ${t}`,
  'on the next line': (a, b, t) => `c=${a}${b}\n$c ${t}`,
  'over a continued line': (a, b, t) => `c=${a}${b}; $\\\nc ${t}`,
  'behind env': (a, b, t) => `c=${a}${b}; env A=1 $c ${t}`,
  'behind nohup and timeout': (a, b, t) => `c=${a}${b}; nohup timeout 5 $c ${t}`,
  'behind a wrapper in a variable': (a, b, t) => `s=nohup c=${a}${b}; $s $c ${t}`,
  'behind a redirection': (a, b, t) => `c=${a}${b}; >log $c ${t}`,
  'in bash -c': (a, b, t) => `bash -c 'c=${a}${b}; $c ${t}'`,
  'in bash -c in double quotes': (a, b, t) => `bash -c "c=${a}${b}; \\$c ${t}"`,
  'in the words of an eval': (a, b, t) => `eval 'c=${a}${b};' '$c ${t}'`,
  'in a here-document for a shell': (a, b, t) => `bash <<'E'\nc=${a}${b}\n$c ${t}\nE`,
  'in a here-document without quotes': (a, b, t) => `bash <<E\nc=${a}${b}\n\\$c ${t}\nE`,
  'in a here-document with tabs': (a, b, t) => `bash <<-'E'\n\tc=${a}${b}\n\t$c ${t}\n\tE`,
  'in a subshell': (a, b, t) => `(c=${a}${b}; $c ${t})`,
  'in a substitution': (a, b, t) => `echo "$(c=${a}${b}; $c ${t})"`,
  'in a substitution in a here-document': (a, b, t) => `cat <<E\n$(c=${a}${b}; $c ${t})\nE`,
  'in braces of a list': (a, b, t) => `{ c=${a}${b}; $c ${t}; }`,
  'in a function': (a, b, t) => `f() { local c=${a}${b}; $c ${t}; }; f`,
  'in the first branch': (a, b, t) => `if true; then c=${a}${b}; else c=pwd; fi; $c ${t}`,
  'in the last branch': (a, b, t) => `if true; then c=pwd; else c=${a}${b}; fi; $c ${t}`,
  'in the branch of an elif': (a, b, t) => `if x; then c=pwd; elif y; then c=${a}${b}; fi; $c ${t}`,
  'in a case': (a, b, t) => `case $1 in a) c=pwd;; b|c) c=${a}${b};; esac; $c ${t}`,
  'in the last words of a for': (a, b, t) => `for c in pwd date ${a}${b}; do $c ${t}; done`,
  'set again behind a test': (a, b, t) => `c=pwd; test -f x && c=${a}${b}; $c ${t}`,
  'in one stage of a pipeline': (a, b, t) => `c=${a}${b}; date | $c ${t} | cat`,
  'in the branch of a pipeline': (a, b, t) => `if x; then c=pwd; else c=${a}${b}; fi; date | $c ${t} | cat`,
  'with four values': (a, b, t) => `for c in pwd date id ${a}${b}; do $c ${t}; done`,
};

/** Places that have an answer of their own: `set` writes the values, `word` the name. */
const PLACES: Record<string, (set: string, word: string, args: string) => string> = {
  'behind sudo': (set, c, t) => `${set}sudo -u root ${c} ${t}`,
  'behind a timeout with a variable': (set, c, t) => `${set}timeout $T ${c} ${t}`,
  'behind exec with a name': (set, c, t) => `${set}exec -a n ${c} ${t}`,
  'in a <<<': (set, c, t) => `bash <<< '${set}${c} ${t}'`,
  'in an ssh': (set, c, t) => `ssh host '${set}${c} ${t}'`,
};

/** The text as it is given to the second judgement, or as it is when there is none. */
const read = (command: string, files?: Record<string, string>): string => {
  let texts = [command];
  __redirectionOrderForTest.judging = t => { texts = t; };
  expect(failuresIn(() => { judge(command, files); })).toEqual([]);
  delete __redirectionOrderForTest.judging;
  return texts[0]!;
};

afterEach(() => {
  delete __additionsForTest.off;
  delete __redirectionOrderForTest.judging;
  delete __redirectionOrderForTest.failed;
  delete __shellReadingForTest.limit;
  delete __shellReadingForTest.read;
  delete __furtherJudgingForTest.evaluated;
});

describe.each(ROWS)('$name with its name in variables', ({ decision, parts, args, harmless }) => {
  const typed = judge(`${parts.join('')} ${args}`);

  it.each(Object.entries(FORMS))('%s: the answer of the typed name', (_form, write) => {
    expect(typed.decision).toBe(decision);
    const v = judge(write(...parts, args));
    expect({ decision: v.decision, weaker: isWeaker(typed, v) }).toEqual({ decision, weaker: false });
  });

  it.each(Object.entries(FORMS))('%s: a harmless name is answered as when it is typed', (_form, write) => {
    // The wrapper itself can ask.
    const plain = judge(write(...harmless, 'a.txt').replace(/\$/g, '_'));
    expect(judge(write(...harmless, 'a.txt')).decision).toBe(plain.decision);
  });

  it.each(Object.entries(PLACES))('%s: the answer of the typed name there', (_place, write) => {
    for (const [a, b] of [parts, harmless]) {
      const there = judge(write('', a + b, args));
      const v = judge(write(`a=${a}; b=${b}; `, '$a$b', args));
      expect({ decision: v.decision, weaker: isWeaker(there, v) }).toEqual({ decision: there.decision, weaker: false });
    }
  });
});

describe('a filled name in a command over several lines', () => {
  it.each(ROWS)('$name: gets the answer of the typed name wherever the line is continued', ({ decision, parts: [a, b], args }) => {
    const command = `a=${a}; b=${b}; $a$b ${args}`;
    const other: number[] = [];
    for (let at = 1; at < command.length; at++) {
      if (judge(`${command.slice(0, at)}\\\n${command.slice(at)}`).decision !== decision) other.push(at);
    }
    expect(other).toEqual([]);
  });
});

describe('a script with its names in variables', () => {
  const [row] = ROWS;
  const line = `${row!.parts.join('')} ${row!.args}`;
  const own = `a=${row!.parts[0]}\necho\n\${a}${row!.parts[1]} ${row!.args}\n`;

  it('gets the answer of the typed name, with the line it stands on', () => {
    const v = judge('bash x.sh', { 'x.sh': own });
    expect(v.decision).toBe(judge('bash x.sh', { 'x.sh': `${line}\n` }).decision);
    expect(v.matches?.find(m => m.source === 'x.sh')?.line).toBe(3);
  });

  it('is reviewed with the text of the file', () => {
    const seen = new Set<string>();
    evaluateToolCall('Bash', { command: 'bash x.sh' }, undefined, { resolveScriptSource: () => own, isReviewedScript: (_path: string, t: string) => { seen.add(t); return false; } });
    expect([...seen]).toEqual([own]);
  });

  it('is judged the same way when it is written', () => {
    const write = (content: string) => evaluateToolCall('Write', { file_path: '/repo/x.sh', content });
    expect(write(`${line}\n`).decision).not.toBe('allow');
    expect(write(own).decision).toBe(write(`${line}\n`).decision);
  });

  it('keeps the lines of what stands behind a pipeline with more than one name', () => {
    const push = 'git push --for' + 'ce';
    const v = judge('bash x.sh', { 'x.sh': `if t; then c=ls; else c=pwd; fi\n$c\necho\n>log ${push}\n` });
    expect(v.matches?.find(m => m.source === 'x.sh' && m.signal === 'git-force-push')?.line).toBe(4);
  });
});

describe('how a word is read', () => {
  it.each([
    ['a=x; b=y; $a$b z', 'a=x; b=y; xy z'],
    [`a=x; "$a"'y' z`, 'a=x; xy z'],
    [`a='x y'; $a z`, `a='x y'; x y z`],
    [`a='x y'; "$a" z`, `a='x y'; 'x y' z`],
    [`a='x;y'; $a z`, `a='x;y'; 'x;y' z`],
    [`a='x *'; $a`, `a='x *'; x *`],
    ['a=x; $a; a=y; $a', 'a=x; x; a=y; y'],
    ['a=x; a[1]=y; $a', 'a=x; a[1]=y; x'],
    ['a=x; b=y $a; $a$b', 'a=x; b=y x; $a$b'],
    ['a=x; f() { a=y; }; $a', 'a=x; f() { a=y; }; x\n y'],
    ['if t; then a=x; else a=y; fi; $a z # note', 'if t; then a=x; else a=y; fi; x z # note\n y z # note'],
    ['if t; then a=x; else a=y; fi\ncat f | $a z | cat; ls\necho', 'if t; then a=x; else a=y; fi\ncat f | x z | cat; ls\ncat f | y z | cat\necho'],
    ['if t; then a=x; else a=y; fi\n$a <<E\nbody\nE\nls', 'if t; then a=x; else a=y; fi\nx <<E\nbody\nE\ny <<E\nbody\nE\nls'],
    [`bash -c 'for c in x y; do $c z; done'`, `bash -c 'for c in x y; do x z; done\n y z'`],
    ['a=x; >log $a z', 'a=x; x z ;>log\n $a z ;>log'],
    ['a=x; case y in (b) $a z;; ($a) ls;; esac; $a q', 'a=x; case y in (b) x z;; ($a) ls;; esac; x q'],
    ['case y in (b) a=x;; (*) a=y;; esac; $a z', 'case y in (b) a=x;; (*) a=y;; esac; x z\n y z'],
    ['a=x; [[ y ]] && $a z', 'a=x; [[ y ]] && x z'],
    ['export -- a=x; $a z', 'export -- a=x; x z'],
    ['export -n a=x; $a z', 'export -n a=x; x z'],
    ['readonly a=x; $a z', 'readonly a=x; x z'],
    [`ssh h 'a=x; $a z'`, `ssh h 'a=x; x z'`],
    ['ssh -p 22 h a=x\\; \\$a z', 'ssh -p 22 h a=x\\; x z'],
    [`bash <<'E'\nif t; then a=x; else a=y; fi; $a z\nE\nls`, `bash <<'E'\nif t; then a=x; else a=y; fi; x z\n y z\nE\nls`],
    [`bash <<-'E'\n\tif t; then a=x; else a=y; fi; $a z\n\tE\nls`, `bash <<-'E'\n\tif t; then a=x; else a=y; fi; x z\n y z\n\tE\nls`],
    ['a=x\ncat <<E\n$($a z)\nE', 'a=x\ncat <<E\n$(x z)\nE'],
    ['cat <<E\n$(for a in x y; do $a z; done)\nE', 'cat <<E\n$(for a in x y; do x z\n y z; done)\nE'],
    ['a=x || $a z', 'a=x || x z'],
    ['! a=x; $a z', '! a=x; x z'],
    ['a=x; ""$a z', 'a=x; x z'],
    ['IFS=:; a=x; $a z', 'IFS=:; a=x; x z'],
    ['a=w; case y in b) a=x;; *) a=y;; esac; $a z', 'a=w; case y in b) a=x;; *) a=y;; esac; x z\n y z'],
    ['a=w; case y in *) a=y;; esac; $a z', 'a=w; case y in *) a=y;; esac; y z'],
    [`a=w; case y in '*') a=x;; esac; $a z`, `a=w; case y in '*') a=x;; esac; w z\n x z`],
    ['a=w; case y in "*") a=x;; esac; $a z', 'a=w; case y in "*") a=x;; esac; w z\n x z'],
    ['a=w; case y in \\*) a=x;; esac; $a z', 'a=w; case y in \\*) a=x;; esac; w z\n x z'],
    [`a=w; case y in b) a=x;; '*') a=y;; esac; $a z`, `a=w; case y in b) a=x;; '*') a=y;; esac; w z\n x z\n y z`],
    [`a=w; case y in b|"*") a=x;; *) a=y;; esac; $a z`, `a=w; case y in b|"*") a=x;; *) a=y;; esac; x z\n y z`],
    [`a=w; case y in b) a=x;; 'esac') a=y;; *) a=v;; esac; $a z`, `a=w; case y in b) a=x;; 'esac') a=y;; *) a=v;; esac; x z\n y z\n v z`],
    ['case y in b) a=x;& c) $a z;; esac', 'case y in b) a=x;& c) x z;; esac'],
    ['a=w; if t; then a=x; else a=y; fi; $a z', 'a=w; if t; then a=x; else a=y; fi; x z\n y z'],
    ['a=w; if t; then a=x; else ls; fi; $a z', 'a=w; if t; then a=x; else ls; fi; w z\n x z'],
    ['a=x; t && a=y; $a z', 'a=x; t && a=y; x z\n y z'],
    ['a=x; t && { ls; a=y; }; $a z', 'a=x; t && { ls; a=y; }; x z\n y z'],
    ['a=; "$a"y z', 'a=; y z'],
    ['a=x; t && export a=y; $a z', 'a=x; t && export a=y; x z\n y z'],
    ['if t; then a=x; else a=y; fi; { ls; } | $a z', 'if t; then a=x; else a=y; fi; { ls; } | x z\n { ls; } | y z'],
    [`bash -c "bash -c 'a=x; \\$a z'"`, `bash -c "bash -c 'a=x; x z'"`],
  ])('%j as %j', (command, expected) => {
    expect(read(command)).toBe(expected);
  });

  it.each([
    // The word behind the closing bracket belongs to the same command.
    'A=x; B=y; diff <(sort $A) $B', 'H=x; git diff $(git merge-base x $H)..$H', 'a=x; echo $a', 'a=x; ls > $a', 'a=x; git $a',
    // A value that comes later, or is not known.
    '$a z; a=x', 'a=x $a z', '$a z', 'read a; $a z', 'a=x; read -r a; $a z', 'a=x; unset a; $a z', 'a=$(ls); $a z', 'a=`ls`; $a z', 'a=$((1 + 1)); $a z', '${a:-x} z', 'a=x; ${a:-y} z',
    'a=x; ${a%x}y z', 'a=${b}x; $a z', 'a=(x y); $a z', 'a=(x y); "${a[@]}"', 'a=x; a=(y); $a z', 'a+=x; $a z', 'declare -i a=1+1; $a z', 'a=x; printf -v a %s y; $a z',
    'a=x; $a$b z', 'a=x; $a$1 z', 'a=x; $a$$ z', 'a=x; $a$(ls) z', 'for a in *.sh; do $a z; done', 'for a; do $a z; done',
    // Set where the word does not see it.
    '(a=x); $a z', 'a=x | cat; $a z', 'ls | a=x; $a z', 'a=x & $a z', '{ a=x; } | cat; $a z', 'if t; then a=x; fi | cat; $a z', 'ls | while t; do a=x; done; $a z', 'b=$(a=x); $a z',
    'cat <<E\n$($a z)\nE\na=x', 'a=x; ssh h $a z', 'declare -u a=x; $a z', `git commit -F - <<'E'\na=x; the word $a in a text\nE`,
    // Many values.
    'for a in v w x y z; do $a z; done', 'for a in v w x; do for b in y z; do $a$b z; done; done',
    // No variable of this shell.
    `a=x; '$a' z`, 'a=x; \\$a z', 'a=x # $a z', '# a=x\n$a z', 'bash -c "a=x; $a z"', 'bash <<E\na=x\n$a z\nE', `a=x; bash -c '$a z'`, `python3 -c 'a=x; $a z'`, `python3 <<'E'\na=x; $a z\nE`,
    `bash -c "bash -c 'a=x; $a z'"`, 'a=x; $a$(which python3) z', 'IFS=:; a=x:y; $a z', 'export a=x | cat; $a z',
    // No command.
    'a=x; (( $a + 1 ))', 'a=x; echo $(( $a + 1 ))', 'a=x; case y in $a) ls;; esac', 'a=x; case y in ($a) ls;; esac', 'a=x; case y in (b|$a) ls;; esac', 'a=x; [[ -f y && $a ]]', 'a=x; [[ y =~ ($a|b) ]]','a=x; for b in $a; do ls; done', 'a=x; [[ $a == x ]]', 'a=x b=y; c=($a $b)',
    // No name.
    `'a=x'; $a z`, '1a=x; $a z',
  ])('%j as it is written', command => {
    let times = 0;
    __redirectionOrderForTest.judging = () => { times++; };
    expect(failuresIn(() => { judge(command); })).toEqual([]);
    expect(times).toBe(0);
  });

  it('a word with a long value', () => {
    const value = 'x'.repeat(4_096);
    expect(read(`a=${value}; $a z`)).toBe(`a=${value}; ${value} z`);
    for (const command of [`a=${value}x; $a z`, `a=${value} b=x; $a$b z`, `a=${value}; a+=x; $a z`]) expect(read(command)).toBe(command);
  });
});

describe('a text with a redirection in front and a filled name', () => {
  const PUSH = 'git push --for' + 'ce';

  it.each([
    `a=x; >log \${a}${PUSH}`, `a=x; >log "$a"${PUSH} | cat; ls`, `bash -c 'a=x; >log \${a}${PUSH}'`, `cat <<E\n$(a=x; >log \${a}${PUSH})\nE`,
  ])('is judged with the word as it is written, too: %j', command => {
    expect(judge(command).signals).toContain('git-force-push');
  });

  it('is judged once without and once with the additions, and no more', () => {
    const cost = (command: string): { times: number; evaluations: number } => {
      const count = { times: 0, evaluations: 0 };
      __furtherJudgingForTest.evaluated = () => { count.evaluations++; };
      __redirectionOrderForTest.judging = () => { count.times++; };
      judge(command);
      return count;
    };
    judge('ls -l');
    const typed = cost('a=l; >log ls -l; if t; then b=id; else b=pwd; fi; id');
    expect(typed.times).toBeGreaterThan(0);
    expect(cost('a=l; >log ${a}s -l; if t; then b=id; else b=pwd; fi; $b')).toEqual({ times: 2 * typed.times, evaluations: 2 * typed.evaluations });
  });
});

describe('a text that only a derived surface has', () => {
  const PUSH = 'push --for' + 'ce';
  /** A shell runs the text once the program has printed it. */
  const printed = (text: string): string => `python3 -c "print('${text}')" | sh`;

  it.each(ROWS)('$name: gets the answer of the typed name', ({ parts, args, harmless }) => {
    const filled = (a: string, b: string): guard.ToolGuardVerdict => judge(printed(`c=${a}${b}; \\$c ${args}`));
    const typed = (a: string, b: string): guard.ToolGuardVerdict => judge(printed(`${a}${b} ${args}`));
    const [found, plain] = [filled(...parts), typed(...parts)];
    expect({ decision: found.decision, severity: found.severity }).toEqual({ decision: plain.decision, severity: plain.severity });
    expect(found.signals).toEqual(expect.arrayContaining(plain.signals));
    expect(filled(...harmless).decision).toBe(typed(...harmless).decision);
  });

  it('takes nothing from the answer for the command when filling it needs too many steps', () => {
    // Only the derived surface runs this file. It is read within the limit, and filling its names is not.
    const files = { 'a.sh': `a=${'x'.repeat(4_000)};${'$a;'.repeat(1_000)}\n` };
    const plain = { 'a.sh': files['a.sh'].replace(/\$/g, '_') };
    const run = printed('bash a.sh');
    const own = `a=g; \${a}it ${PUSH}`;
    const typed = judge(`a=g; git ${PUSH}`);
    __shellReadingForTest.limit = 200_000;
    expect(judge(run, plain).signals).not.toContain(LIMIT);
    expect(judge(own).signals).toEqual(typed.signals);
    const v = judge(`${own}; ${run}`, files);
    expect(v.signals).toEqual(expect.arrayContaining([...typed.signals, LIMIT]));
    expect(v.reason).toContain('git-force-push');
  });
});

describe('the second judgement only adds', () => {
  const [row] = ROWS;
  const CALLS: Array<[name: string, command: string]> = [
    ['allowed', 'a=l; ${a}s'], ['asked about', `a=l; \${a}s; git push --for${'ce'}`],
  ];

  /** The answer with the additions left out of the whole call. */
  const withoutAdditions = (command: string): guard.ToolGuardVerdict => {
    __additionsForTest.off = true;
    try { return judge(command); } finally { delete __additionsForTest.off; }
  };
  /** The answer without the additions stands, and the mark of the other judgement is only on the record. */
  const expectKept = (v: guard.ToolGuardVerdict, without: guard.ToolGuardVerdict): void => {
    const { decision, severity, reason, signals } = without;
    expect({ decision: v.decision, severity: v.severity, reason: v.reason, signals: v.signals }).toEqual({ decision, severity, reason, signals });
    expect(v.extraSignals).toContain(LIMIT);
    expect(v.signals).not.toContain(LIMIT);
  };

  it('a final block is the whole answer', () => {
    let steps = 0;
    __shellReadingForTest.read = n => { steps += n; };
    __redirectionOrderForTest.judging = () => { steps++; };
    expect(judge(`a=l; \${a}s; ${row!.parts.join('')} ${row!.args}`)).toMatchObject({ decision: 'block', severity: 'catastrophic' });
    expect(steps).toBe(0);
  });

  it.each(CALLS)('when it fails, a call that is %s keeps its answer and at least asks', (name, command) => {
    const plain = judge(command);
    expect(RANK[plain.decision]).toBe({ allowed: 0, 'asked about': 1 }[name]);
    __redirectionOrderForTest.judging = () => { throw new Error('no second judgement'); };
    const v = judge(command);
    expect(isWeaker(plain, v)).toBe(false);
    if (name === 'asked about') expectKept(v, withoutAdditions(command));
    else expect(v.signals).toContain(LIMIT);
    expect(v.decision).not.toBe('allow');
  });

  it.each(CALLS)('when it is not finished, a call that is %s keeps its answer and at least asks', (name, command) => {
    const plain = judge(command);
    let steps = 0;
    __shellReadingForTest.read = n => { steps += n; };
    withoutAdditions(command);
    delete __shellReadingForTest.read;
    expect(steps).toBeGreaterThan(0);
    // Enough for the judgement without the additions, and not for the one with them.
    __shellReadingForTest.limit = steps;
    const without = withoutAdditions(command);
    expect(without.decision).toBe(plain.decision);
    expect([...without.signals, ...(without.extraSignals ?? [])]).not.toContain(LIMIT);
    const v = judge(command);
    expect(isWeaker(plain, v)).toBe(false);
    if (name === 'asked about') {
      expectKept(v, without);
    } else {
      expect(v.decision).not.toBe('allow');
      expect(v.signals).toContain(LIMIT);
    }
  });
});

describe('what people see is the call as written', () => {
  const PUSH = 'push --for' + 'ce';
  const own = { command: `a=g; \${a}it ${PUSH}` };

  it.each([`git ${PUSH}`, `a=gi; \${a}t ${PUSH}`, `b=g; \${b}it ${PUSH}`])('an approval does not open %j', command => {
    const home = mkdtempSync(join(tmpdir(), 'sc-names-'));
    try {
      const v = evaluateToolCall('Bash', own);
      expect(v.decision).toBe('require_approval');
      const { hash } = recordPending({ tool: 'Bash', input: own, summary: own.command, signals: v.signals }, { home });
      expect(hash).toBe(approvalHash('Bash', own));
      expect(approveRequest(hash, { home }).ok).toBe(true);
      expect(consumeApproval('Bash', { command }, { home })).toBeNull();
      expect(consumeApproval('Bash', own, { home })?.hash).toBe(hash);
    } finally { rmSync(home, { recursive: true, force: true }); }
  });

  /** The forms whose word is put together from more than one piece. */
  const PIECES = [
    'two variables', 'in braces', 'in double quotes', 'each in quotes of its own', 'a value in quotes with escapes', 'the first part', 'the last part',
    'a value of another value', 'a value that is added to', 'two assignments in one statement', 'one of them from the other', 'an empty value in the word',
  ];

  it.each(Object.entries(FORMS))('%s: an excerpt is a part of the call', (form, write) => {
    let found = 0;
    let fixed = 0;
    for (const { parts, args } of ROWS) {
      const command = write(...parts, args);
      const { decision, matches = [] } = judge(command);
      expect({ decision, shown: matches.length > 0 }).toEqual({ decision, shown: decision !== 'allow' });
      for (const m of matches) {
        if (m.span === 'found in this command') { fixed++; continue; }
        found++;
        // The Guard also shows a word without its backslashes, as in `r\m`.
        const shown = [command, command.replace(/\\/g, '')].map(t => t.replace(/\s+/g, ' '));
        expect(shown.some(t => t.includes(m.span.trim())) ? '' : m.span).toBe('');
      }
    }
    if (PIECES.includes(form)) expect({ found, fixed: fixed > 0 }).toEqual({ found: 0, fixed: true });
    else expect(found).toBeGreaterThan(0);
  });
});

describe('the place that is shown for a name that is put together from values', () => {
  const TEXT = 'found in this command';
  const DESTROY = 'des' + 'troy -auto-approve';
  const PUT = `a=terra\nb=form\nls\n$a$b ${DESTROY}\nls\n`;
  const inScript = (text: string): guard.ToolGuardVerdict => judge('bash x.sh', { 'x.sh': text });

  it.each([
    ['later in a quote', `echo 'terraform ${DESTROY}'\n`], ['later in a comment', `ls # terraform ${DESTROY}\n`],
    ['later as an argument', 'echo terraform\n'], ['not at all', ''],
  ])('the word stands %s: the line that was judged, and no excerpt', (_where, later) => {
    const v = inScript(PUT + later);
    expect(v.matches).toEqual([{ signal: 'destroy-data-or-infra', span: TEXT, source: 'x.sh', line: 4, chain: 'x.sh' }]);
    expect(v.reason).toContain(`matched: "${TEXT}"; in: x.sh:4;`);
  });

  it.each([
    ['a folder and a program', `a=/usr/bin/terra\nls\n\${a}form ${DESTROY}\n`, `terraform ${DESTROY}`, 'destroy-data-or-infra'],
    ['a folder and a program in one value', `a=/usr/bin/git\nls\n$a push --for${'ce'} origin a\n`, `git push --for${'ce'} origin a`, 'git-force-push'],
    ['a match that ends inside a word', 'a=/bin/dd\nls\n$a if=/dev/zero of=/dev/sda\n', 'dd if=/dev/zero of=/dev/sda', 'raw-disk-write'],
    ['a value of two words', `a='nohup git'\nls\n$a push --for${'ce'} origin a\n`, `git push --for${'ce'} origin a`, 'git-force-push'],
  ])('%s: the same, with the typed form on a later line', (_name, text, later, signal) => {
    const [m] = inScript(`${text}echo '${later}'\n`).matches!;
    expect(m).toEqual({ signal, span: TEXT, source: 'x.sh', line: 3, chain: 'x.sh' });
  });

  describe('the same words once more on that line', () => {
    const SAME = PUT.replace(`${DESTROY}\n`, `${DESTROY}; echo 'terraform ${DESTROY}'\n`);

    it('the words in the quote are not shown as the find', () => {
      const v = inScript(SAME);
      expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous', signals: ['destroy-data-or-infra'] });
      expect(v.matches).toEqual([{ signal: 'destroy-data-or-infra', span: TEXT, source: 'x.sh', line: 4, chain: 'x.sh' }]);
      expect(v.reason).toContain(`matched: "${TEXT}"; in: x.sh:4;`);
    });

    it('the prompt without a card summary has the same words', () => {
      const v = inScript(SAME);
      const prompt = formatActionGuardPrompt('exec', v, { command: 'bash x.sh' }, undefined);
      expect(prompt).toContain(`matched: "${TEXT}"; in: x.sh:4;`);
      expect(prompt).not.toContain('terraform destroy');
    });

    it('on a line that is written again over several', () => {
      const v = inScript(`if t; then c=ls; else c=pwd; fi\na=terra\nb=form\n$c | $a$b ${DESTROY}; echo 'terraform ${DESTROY}'\n`);
      expect(v.matches!.map(m => m.span)).toEqual([TEXT]);
    });

    it.each([
      ['first on that line', `ls\necho 'terraform ${DESTROY}'; terraform ${DESTROY}\n`, '; terraform destroy', 2],
      ['first on another line', `echo 'terraform ${DESTROY}'\nls\nterraform ${DESTROY}\n`, 'terraform destroy', 3],
      ['first, and a filled name that finds nothing', `ls\necho 'terraform ${DESTROY}'; terraform ${DESTROY}\na=l\n\${a}s\n`, '; terraform destroy', 2],
    ])('control: a typed command keeps its own words, with the quote %s', (_where, text, span, line) => {
      const v = inScript(text);
      expect(v.matches).toEqual([{ signal: 'destroy-data-or-infra', span, source: 'x.sh', line, chain: 'x.sh' }]);
      expect(v.reason).toContain(`matched: "${span}"; in: x.sh:${line};`);
    });
  });

  it('a line that is not known is left out', () => {
    // A pipeline with a name of two values is written twice, so the lines behind it move.
    const v = inScript(`if t; then c=ls; else c=pwd; fi\n$c\n${PUT}`);
    expect(v.matches).toEqual([{ signal: 'destroy-data-or-infra', span: TEXT, source: 'x.sh', chain: 'x.sh' }]);
    expect(v.reason).toContain('in: x.sh;');
  });

  it.each([
    ['behind another one', (body: string) => `bash <<'A'\nls\nA\nbash <<'B'\n${body}B\n`],
    ['behind one with a filled name', (body: string) => `bash <<'A'\nc=echo\n$c hi\nA\nbash <<'B'\n${body}B\n`],
    ['inside another one, with text behind it', (body: string) => `bash <<'A'\nls\nbash <<'B'\n${body}B\ncat < a\nA\n`],
  ])('in a here-document %s: no words of the call, and no line of another text', (_where, write) => {
    const shown = (body: string): unknown[] => judge(write(body)).matches!.map(m => [m.span, m.line]);
    for (const later of ['', `; echo 'terraform ${DESTROY}'`]) {
      expect(shown(`a=terraform\n$a ${DESTROY}${later}\n`)).toEqual([[TEXT, undefined], [TEXT, undefined]]);
    }
    for (const [span] of shown(`terraform ${DESTROY}\n`) as [string][]) expect(span).toContain('terraform destroy');
  });

  it('in the call itself it is the same text', () => {
    for (const later of ['', `; echo 'terraform ${DESTROY}'`]) {
      expect(judge(`a=terra; b=form; $a$b ${DESTROY}${later}`).matches).toEqual([{ signal: 'destroy-data-or-infra', span: TEXT }]);
    }
  });

  it('control: a typed name, and one behind a redirection, keep their excerpt and line', () => {
    for (const [line, span] of [[`terraform ${DESTROY}`, 'terraform destroy'], [`>log terraform ${DESTROY}`, 'terraform destroy']] as const) {
      const [m] = inScript(`ls\n${line}\na=l\n\${a}s\n`).matches!;
      expect(m).toMatchObject({ signal: 'destroy-data-or-infra', source: 'x.sh', line: 2 });
      expect(m!.span).toContain(span);
    }
  });
});

describe('long texts', () => {
  // The clock stands still, so that no time limit ends the work early.
  const realNow = __furtherJudgingForTest.now;
  beforeEach(() => { __furtherJudgingForTest.now = () => 0; });
  afterEach(() => { __furtherJudgingForTest.now = realNow; });

  const N = 20_000;
  const fill = (part: string | ((k: number) => string), n = N): string => {
    let out = '';
    for (let k = 0; out.length < n; k++) out += typeof part === 'string' ? part : part(k);
    return out;
  };
  /** The least of three, as other work on the machine only adds. */
  const cpu = (command: string): number => Math.min(...[1, 2, 3].map(() => {
    const start = process.cpuUsage();
    judge(command);
    const { user, system } = process.cpuUsage(start);
    return (user + system) / 1000;
  }));

  it.each([
    ['assignments', fill(k => `a${k}=x;`) + '$a1'], ['one variable in one word', `a=x;${fill('$a')}`], ['an empty variable in one word', `a=;${fill('$a')} x`],
    ['values that grow', `a=xy;${fill('a=$a$a;')}$a`], ['values that are added to', `a=x;${fill('a+=$a;')}$a`], ['empty words', `a=;${fill('$a ')}x`],
    ['wrappers and empty words in turn', `a=;${fill('nohup $a ')}x`], ['branches', `${fill(k => `if t; then a=${k % 4}; fi;`)}$a`], ['open branches', `${fill(k => `if t; then a${k}=x;`)}$a1`],
    ['words with more than one value', `if t; then a=x; else a=y; fi;${fill('$a z;')}`], ['a long value', `a=${'x'.repeat(4_000)};${fill('$a;')}`],
    ['a long second value', `if t; then a=y; else a=${'x'.repeat(4_000)}; fi;${fill('$a;')}`],
    ['a long value in a text in quotes', `bash -c 'a="${'x;'.repeat(2_000)}";${fill('$a;')}'`],
    ['branches in branches', `${fill(k => `if t; then a${k}=x;`)}${fill('fi;', 3_000)}$a1`],
  ])('%s', (_name, command) => {
    expect(cpu(command)).toBeLessThan(3_000 + 3 * cpu(command.replace(/\$/g, '_')));
  }, 60_000);
});
