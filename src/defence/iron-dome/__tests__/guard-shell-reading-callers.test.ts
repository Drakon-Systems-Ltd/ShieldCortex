/**
 * Action Guard reads package runs, pip installs and firewall calls with the
 * shell's own quoting and redirect rules.
 *
 * Classifier input only: nothing here is executed.
 */
import { afterEach, describe, expect, it } from '@jest/globals';
import { __shellReadingForTest, evaluateToolCall, type ToolGuardVerdict } from '../tool-action-guard.js';

afterEach(() => { delete __shellReadingForTest.read; });

const judge = (command: string, files: Record<string, string> = {}, tool = 'Bash'): ToolGuardVerdict =>
  evaluateToolCall(tool, { command }, undefined, {
    resolveScriptSource: p => (Object.hasOwn(files, p) ? files[p]! : null),
  });

/** What may stand before a command without changing which command runs. */
const PREFIXES: Record<string, string> = {
  'nothing': '',
  'quoted pipe': "X='a|b' ",
  'double-quoted semicolon': 'X="a;b" ',
  'escaped separator': 'X=a\\;b ',
  'quoted newline': "X='a\nb' ",
  'substitution': 'X="$(date)" ',
  'substitution with a pipe': 'X="$(date | cut -c1)" ',
  'backticks': 'X=`date` ',
  'output redirect': '>/dev/null ',
  'output redirect apart': '> /dev/null ',
  'joined outputs': '2>&1 ',
  'both outputs': '&>/dev/null ',
  'input redirect': '</dev/null ',
  'assignment and redirect': "X='a|b' 2>&1 >/dev/null ",
  'wrapper option value': "env X='a;b' ",
};

const CALLS: Array<[name: string, command: string, signal: string]> = [
  ['npx', 'npx -y pkg@1.2.3', 'registry-code-exec'],
  ['bunx', 'bunx pkg@1.2.3', 'registry-code-exec'],
  ['pip', 'pip install requests', 'install-package'],
  ['uv pip', 'uv pip install requests', 'install-package'],
  ['iptables', 'iptables -F', 'modify-network-firewall'],
  ['ufw', 'ufw disable', 'modify-network-firewall'],
];

const doubleQuoted = (text: string): string => `"${text.replace(/[\\"$`]/g, '\\$&')}"`;

for (const [name, command, signal] of CALLS) {
  describe(`${name} needs approval with`, () => {
    it.each(Object.entries(PREFIXES))('%s before it', (_, prefix) => {
      // A firewall read beside the call never answers for it.
      const firewall = signal === 'modify-network-firewall';
      const text = firewall ? `iptables -L; ${prefix}${command}` : `${prefix}${command}`;
      const inScript = { '/w/s.sh': `cd /w\n${text}\n` };
      for (const v of [judge(text), judge(`cd /w && ${text}`), judge('bash /w/s.sh', inScript),
        judge(text, {}, 'exec'), ...(firewall ? [judge(`bash -c ${doubleQuoted(text)}`)] : [])]) {
        expect({ decision: v.decision, has: v.signals.includes(signal) }).toEqual({ decision: 'require_approval', has: true });
      }
    });
  });
}

/** Rows for `it.each` whose names count the cases. */
const cases = (commands: string[]): Array<[number, string]> => commands.map((c, i) => [i + 1, c]);

describe('a firewall call on another host', () => {
  it.each([
    ['two status calls', 'ssh host "ufw status; iptables -L"'],
    ['two status calls in a chain', 'ssh root@h "iptables -S && nft list ruleset"'],
    ['two status calls after options', "ssh -p 22 -o BatchMode=yes -i /w/k host -- 'ufw status; iptables -L -n'"],
  ])('%s: allowed', (_, command) => { expect(judge(command).decision).toBe('allow'); });
  it.each([
    ['a change', 'ssh host "iptables -F"'],
    ['a change without quotes', 'ssh host iptables -F'],
    ['a change after a status call', 'ssh host "ufw status; iptables -F"'],
    ['a change beside a status call', 'iptables -L; ssh -p 22 host "iptables -F"'],
    ['a change without quotes beside a status call', 'iptables -L; ssh host iptables -F'],
    ['a change in a shell string there', `ssh host "ufw status; bash -c 'iptables -F'"`],
  ])('%s: asks', (_, command) => {
    expect(judge(command)).toMatchObject({ decision: 'require_approval', signals: ['modify-network-firewall'] });
  });
});

describe('a firewall tool named only in quoted text', () => {
  const text = (call: string): string[] => [`MSG="checks\n${call}\n"\necho "$MSG"`, `git commit -m "Add a check\n\n${call}"`, `watch "date; ${call}"`];
  it.each(cases(text('ufw status')))('a status call, case %i: allowed', (_, command) => {
    for (const v of [judge(command), judge('bash /w/s.sh', { '/w/s.sh': `${command}\n` })]) expect(v.decision).toBe('allow');
  });
  // A commit message is text for the guard's first reading as well.
  it.each(cases(text('ufw disable').filter(c => !c.startsWith('git'))))('a change, case %i: asks', (_, command) => {
    expect(judge(command).signals).toContain('modify-network-firewall');
  });
  it('a change in one text is not covered by a status call elsewhere', () => {
    expect(judge('MSG="\nufw status\n"; watch "iptables -F"').signals).toContain('modify-network-firewall');
  });
});

describe('calls that stay allowed', () => {
  it.each(cases([
    'npx tsc --noEmit -p tsconfig.json',
    "X='a|b' npx tsc --noEmit -p tsconfig.json",
    '2>&1 npx vitest run',
    'python -m venv .venv && .venv/bin/pip install -r requirements.txt',
    "X='a|b' .venv/bin/pip install -r requirements.txt",
    '>/dev/null .venv/bin/pip install -r requirements.txt',
    "X='a|b' pip install --target ./vendor requests",
    "echo 'run npx -y pkg@1.2.3 later'",
    "echo 'a;b' 'pip install requests'",
    'iptables -L',
    'iptables -L -n | grep DROP',
    'ufw status verbose',
    'iptables -L -n 2>&1 | head -5',
    'ufw status; nft list ruleset',
    "bash -c 'iptables -L; iptables -S'",
  ]))('case %i', (_, command) => {
    const v = judge(command);
    expect({ decision: v.decision, signals: v.signals.filter(s => CALLS.some(c => c[2] === s)) })
      .toEqual({ decision: 'allow', signals: [] });
  });
});

it('the work grows with the size of the command, not faster', () => {
  const steps = (n: number): number => {
    let sum = 0;
    __shellReadingForTest.read = s => { sum += s; };
    judge("iptables -L; X='a|b' true; npx tsc; pip list # install\n".repeat(n));
    judge('bash -c "'.repeat(3) + "X='a|b' npx tsc; ".repeat(n) + '"');
    return sum;
  };
  expect(steps(400) / steps(100)).toBeLessThan(4.6);
});
