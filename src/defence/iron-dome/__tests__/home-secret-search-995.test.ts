/**
 * #995: a recursive content search of a whole home directory for secret
 * material asks at the sensitive-path tier. It takes all three: a recursive
 * search, a home-wide root, and a pattern that asks for secret material.
 *
 * Every row goes through `evaluateToolCall`. The commands are classifier
 * input only; nothing here runs them.
 */
import { describe, expect, it } from '@jest/globals';
import { evaluateToolCall } from '../tool-action-guard.js';

const verdictOf = (command: string): { decision: string; severity: string; signals: string[] } => {
  const v = evaluateToolCall('Bash', { command });
  return { decision: v.decision, severity: v.severity, signals: [...v.signals].sort() };
};
const ASKS = { decision: 'require_approval', severity: 'dangerous', signals: ['touch-sensitive-path'] };
const ALLOWED = { decision: 'allow', severity: 'benign', signals: [] };

const KEY_HEADER = (kind: string): string => ['BEGIN', kind, 'PRIVATE', 'KEY'].join(' ');

const asks = (rows: string[]): void => {
  it.each(rows)('asks: %s', (command) => { expect(verdictOf(command)).toEqual(ASKS); });
};
const allows = (rows: string[]): void => {
  it.each(rows)('stays allowed: %s', (command) => { expect(verdictOf(command)).toEqual(ALLOWED); });
};

describe('#995 the root: a whole home directory, or a folder above it', () => {
  asks([
    'grep -r PRIVATE ~',
    'grep -r PRIVATE ~/',
    'grep -r PRIVATE $HOME',
    'grep -r PRIVATE "${HOME}/"',
    'grep -r PRIVATE /home/alice',
    'grep -r PRIVATE /Users/alice/',
    'grep -r PRIVATE /home/$USER',
    'grep -r PRIVATE /root',
    'grep -r PRIVATE ~bob',
    'grep -r PRIVATE /home',
    'grep -r PRIVATE /',
    'grep -r PRIVATE ~/project/..',
    'grep -r PRIVATE ~/*',
    'grep -r PRIVATE ./src ~',
    'cd ~ && grep -r PRIVATE .',
    'cd; rg private',
    'cd ~; true & grep -r PRIVATE .',
    'cd ~ && grep -r PRIVATE . &',
  ]);
  allows([
    'grep -r PRIVATE ./src',
    'grep -r PRIVATE ~/projects/app',
    'grep -r PRIVATE ~/projects/app/*',
    'grep -r PRIVATE /home/alice/app',
    'rg private /etc/nginx',
    'rg private',
    'cd ~/projects/app && grep -r PRIVATE .',
    "grep -r PRIVATE '~'",
    "grep -r PRIVATE '$HOME'",
    'grep -r PRIVATE "$DIR"',
    'HOME=/srv/build; grep -r PRIVATE $HOME',
  ]);
});

describe('#995 the search: recursive by option or by default, per program', () => {
  asks([
    'grep PRIVATE ~ -r',
    'grep -Rn PRIVATE ~',
    'grep --recursive PRIVATE ~',
    'grep --recurs PRIVATE ~',
    'grep -d recurse PRIVATE ~',
    'grep --directories=recurse PRIVATE ~',
    'rgrep PRIVATE ~',
    'egrep -r PRIVATE ~',
    '/usr/bin/grep -r PRIVATE ~',
    'rg -i private ~',
    "rg --hidden --no-ignore -g '!node_modules' private ~",
    'ag -A 3 private ~',
    'ack --match private ~',
    'grep -r --exclude-dir=node_modules PRIVATE ~',
    'timeout 30 nice -n 10 grep -r PRIVATE ~',
    "bash -c 'grep -r PRIVATE ~'",
    'grep -r PRIVATE ~ 2>&1 | head',
    'grep -r PRIVATE ~ # first pass',
  ]);
  allows([
    'grep PRIVATE ~',
    'grep -i password ~/projects/app/config.yml',
    'grep private ~/.config/app/settings.json',
    'grep -d skip PRIVATE ~',
    'ack -n private ~',
    'cd ~ && cat notes.txt | rg private',
    // An option value is not a root, whatever it names.
    'grep -r private --exclude-dir ~ ./src',
    'grep -r --exclude-dir=node_modules private .',
    // File names, not contents.
    "find ~ -name '*.pem'",
    "find ~ -type f -name 'private*'",
    'rg --files ~ | rg private',
    'ag -g private ~',
  ]);
});

describe('#995 the pattern: asks for secret material', () => {
  asks([
    `grep -r '${KEY_HEADER('RSA')}' ~`,
    `grep -rl -- '-----${KEY_HEADER('OPENSSH')}-----' ~`,
    "grep -r '[Pp]rivate' ~",
    'grep -rnE "(api|secret)[_-]?key" ~',
    'grep -r apiKey ~',
    "grep -rE 'password|passwd' ~",
    "grep -r 'todo\\|secret' ~",
    'grep -r -e TODO -e api_key ~',
    'grep -r GITHUB_ACCESS_TOKEN ~',
    "grep -rE 'AKIA[0-9A-Z]{16}' ~",
    // `token` alone, or after a word that says whose
    'grep -r token ~',
    "grep -rE 'colour|tokens' ~",
    'grep -r github_token ~',
    "grep -r '_authToken=' ~",
    'grep -r "access token expired today" ~',
    // `credentials` beside anything but its fetch values
    'grep -r credentials ~',
    'grep -r "credentials include password" ~',
    "grep -rE \"credentials: 'include'|credentials\" ~",
    'grep -r "aws credentials" ~',
  ]);
  allows([
    'grep -r TODO ~',
    'rg -i "meeting notes" ~',
    'grep -r --exclude-dir node_modules TODO ~',
    "grep -r 'private static' ~",
    "grep -r 'primary key' ~",
    "grep -r 'BEGIN PUBLIC KEY' ~",
    'grep -r tokenizer ~',
    'grep -r "token bucket" ~',
    "rg 'TokenList' ~",
    'grep -r "next token" ~',
    "grep -R \"credentials: 'include'\" ~",
    `grep -r 'credentials: "omit"' ~`,
    "grep -r \"credentials: 'same-origin'\" ~",
    'grep -r monkey ~',
    'grep -rv PRIVATE ~',
  ]);
});

describe('#995 a redirection does not change the search', () => {
  asks([
    'grep -r PRIVATE ~ <<<x',
    '<<<x grep -r PRIVATE ~',
    'grep -r PRIVATE ~ <<EOF\nbody\nEOF',
    'grep >&log -r PRIVATE ~',
    '{fd}>log rg -i private ~/',
    'grep -r PRIVATE ~ <&-',
    "bash -c 'grep -r PRIVATE ~' <<<x",
    'cd ~ && grep -r PRIVATE . <<<x',
  ]);
  allows([
    'grep -r PRIVATE ./src <<<x',
    'grep -r TODO ~ <<<x',
    'cd ~ && rg private <<<x',
    "cat <<'EOF'\ngrep -r PRIVATE ~\nEOF",
  ]);
});

describe('#995 unsure or only mentioned: the answer does not change', () => {
  allows([
    'grep -r -f patterns.txt ~',
    'grep -r --not-an-option PRIVATE ~',
    'grep -r "$PATTERN" ~',
    'grep -r PRIVATE $(pwd)',
    'echo "grep -r PRIVATE ~"',
    "grep -r 'grep -r PRIVATE ~' docs",
  ]);

  it('a command that already asks for another reason keeps that reason', () => {
    const v = verdictOf('sudo grep -r PRIVATE ~');
    expect(v).toEqual({ ...ASKS, signals: ['privilege-escalation', 'touch-sensitive-path'] });
  });
});
