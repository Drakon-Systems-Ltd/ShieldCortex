/**
 * #995: `homeWideSecretSearch` on its own, one row per thing the file and the
 * option tables of `search-programs.ts` read. The guard's verdicts are in
 * `../../__tests__/home-secret-search-995.test.ts`.
 *
 * Classifier input only: nothing here is run.
 */
import { describe, expect, it } from '@jest/globals';
import { homeWideSecretSearch } from '../home-secret-search.js';

const found = (rows: string[]): void => { it.each(rows)('found: %j', (command) => { expect(homeWideSecretSearch(command)).not.toBeNull(); }); };
const none = (rows: string[]): void => { it.each(rows)('none: %j', (command) => { expect(homeWideSecretSearch(command)).toBeNull(); }); };

describe('#995 — words and quotes', () => {
  found([
    'grep -r \\\nPRIVATE ~', 'grep -r PRIVATE "$HOME"', 'grep -r PRIVATE ${HOME}', 'grep -r PRIVATE /home/$LOGNAME', 'grep -r PRIVATE /home/$USER', 'grep -r "PRIVATE$" ~', 'grep -r PRIVATE$ ~', `grep -r "PRIVATE$'" ~`,
    'grep -r PRIVATE a#b ~', '# note\ngrep -r PRIVATE ~', 'grep -r PRIVATE ~ # note', 'grep -r PRIVATE ~/.[!.]*', 'grep -r PRIVATE ~/.?*', 'grep -r [Pp]rivate ~', 'grep -r private? ~', 'grep -r "private$X" ~',
    'grep -r PRIVATE ~ >&- | head', 'grep -r PRIVATE ~ 2>&1', 'grep -r PRIVATE ~ &>f', 'grep -r PRIVATE ~ |& cat', 'grep -r PRIVATE ~ >| f', 'grep -r PRIVATE ~bob', 'grep -r PRIVATE \\\n~',
  ]);
  none([
    'grep -r PRIVATE \\~', 'grep -r PRIVATE x~', 'grep -r PRIVATE /~', 'grep -r "password$(x)" ~', 'grep -r "password${X:-a}" ~', 'grep -r PRIVATE "~"', 'grep -r PRIVATE \\"~', 'grep -r PRIVATE ~-', 'grep -r PRIVATE ~2', 'grep -r PRIVATE ~+', 'grep -r PRIVATE "/*"', 'grep -r PRIVATE /\u0002', "grep -r PRIVATE ~ '",
    'grep -r PRIVATE $HOMES', 'grep -r PRIVATE ${HOME:-x}', 'grep -r $1private ~', 'grep -r private$X ~', 'grep -r PRIVATE$(x) ~', "grep -r $'PRIVATE' ~", 'grep -r $"PRIVATE" ~', 'grep -r "PRIVATE$(x)" ~', 'grep -r PRIVATE ~ >&f', 'grep -r PRIVATE $',
    'grep -r PRIVATE ./src > ~', 'grep -r PRIVATE \\', 'grep -r PRIVATE ./#~ #\n',
  ]);
});

describe('#995 — roots and the current folder', () => {
  found([
    'grep -r PRIVATE /var/root', 'grep -r PRIVATE /ROOT', 'grep -r PRIVATE /users/a/*', 'cd ~ x; grep -r PRIVATE ~', 'pushd ~; rg private .', 'cd ~ &>f; rg private', 'ls |&grep -r PRIVATE ~', 'cd; rg private', 'cd -P ~; rg private', 'cd ~; rg private > x', 'cd ~; cat x | grep -r private',
    'cd ~ || exit 1; rg private', 'x && cd ~ && rg private', 'x && cd ~ &&\n\nrg private', 'x && cd ~ && ls |\nsort && rg private', 'x && cd ~ && ls | cat && rg private', 'x && cd a; cd ~; rg private', 'command cd ~; rg private', 'x && cd a || rg private ~',
    'cd /home; cd bob; rg private', 'cd /; rg private', 'cd ~/a/b; rg private ../..',
  ]);
  none([
    'grep -r PRIVATE /srv', 'grep -r PRIVATE /var', 'grep -r PRIVATE /var/log', 'grep -r PRIVATE /opt/root', 'grep -r PRIVATE /var/root/x', 'grep -r PRIVATE /root/x', 'grep -r PRIVATE /$X', 'grep -r PRIVATE /home/$X', 'grep -r PRIVATE .',
    'cd a || cd ~; rg private', 'cd a || cd ~ && rg private', 'cd /a; x && cd ~; rg private', 'x && cd ~ || rg private', 'x && cd ~\nrg private', 'x &&\ncd ~\nrg private', 'cd /a ||\ncd ~\nrg private', 'cd ~; x |\nrg private', 'x && cd ~ & rg private', 'x && cd ~; cd a; rg private ..',
    'sudo cd ~; rg private', 'env cd ~; rg private', 'nohup command cd ~; rg private', 'cd ~ && sudo cd /a; cd b; rg private',
    'cd ~ & rg private', 'cd ~ | cat; rg private', 'true | cd ~; rg private', 'cd ~ x; rg private', 'cd ~; cd -; rg private', 'cd ~; cd -; rg private ..', 'cd ~ |& cat; rg private', 'pushd; rg private', 'cd ~; popd; rg private', 'cd ~; pushd; rg private .',
    'cd ~; grep -r PRIVATE ./src', 'cd ~; rg private < x', 'cd ~; cat x | rg private', 'cd ~; ls | xargs grep -r private',
    `cd ${'/a'.repeat(300)}; grep -r PRIVATE ${'../'.repeat(300)}`,
  ]);
});

describe('#995 — pattern words', () => {
  found([
    "grep -r '\\bPRIVATE\\b' ~", "grep -r 'token\\|bucket' ~", "grep -r 'token|bucket' ~", "grep -r 'token\nbucket' ~", "grep -r '[P]rivate' ~", "grep -r '[^x]private' ~", "grep -r '[ab]private' ~", "grep -r '[private' ~",
    "grep -r '(?i)private' ~", "grep -r '(?:private)' ~", "grep -r 'private{1,2}' ~", "grep -r '(private)' ~", "grep -r 'tok?en' ~", 'grep -r githubToken ~', 'grep -r PASSWORD2Foo ~', 'grep -r password2 ~',
    "grep -r 'password include' ~", "grep -r 'credentials include x' ~", "grep -r 'include credentials' ~", "grep -r 'id tokens' ~",
    'grep -r sk-ant- ~', "grep -r 'sk live' ~", "grep -r 'BEGIN PRIVATE' ~", "grep -r 'rsa private' ~", "grep -r 'BEGIN KEY' ~", "grep -r 'BEGIN RSA' ~", "grep -r 'ssh keys' ~",
  ]);
  none([
    "grep -r 'token\\sbucket' ~", "grep -r 'next token?|x' ~", "grep -r '\u00e9private' ~", 'grep -r sk ~', 'grep -r live ~', "grep -r 'BEGIN PUBLIC KEY' ~", "grep -r 'BEGIN x' ~", 'grep -r key ~', "grep -r 'rsa x' ~", "grep -r 'x private' ~", "grep -r 'token bucket' ~", "grep -r 'x' ~",
  ]);
});

describe('#995 — options of the search programs', () => {
  found([
    'grep -r --regexp=private ~', 'grep -reprivate ~', 'grep -r -e private ~', 'ag --after 3 private ~', 'ag --after private ~', 'ag -A3 private ~', 'ag -A 3 private ~', 'ag -A private ~', 'ag --noheading private ~', 'rg --no-hidden private ~',
    'grep -r --color private ~', 'grep -r --color=always private ~', 'grep -r private -- ~', 'grep -r -- private ~', 'grep --dereference-r private ~',
  ]);
  none([
    'grep --r PRIVATE ~', 'rg --xx-hidden private ~', 'rg --no-such private ~', 'rg --no-regexp private ~', 'rg --hid private ~', 'grep -r --no private ~', 'grep -r --ex private ~', 'cd ~; grep -r PRIVATE -', 'grep -r --include=$X PRIVATE ~', 'grep -r -$X PRIVATE ~',
    'grep -r ~ -e', 'grep -r ~ --regexp', 'grep -r ~ -e private$X', 'grep --recursive=x PRIVATE ~', 'grep -rj PRIVATE ~', 'ag -Ai 3 private ~', 'ag --hidden 3 private ~', 'grep -r', 'grep -r private$X ~', 'grep -r -- -x private ~', 'ack --norecurse private ~', 'grep -r -d skip private ~',
  ]);
});

describe('#995 — the statement around the search', () => {
  found([
    'nice -- grep -r PRIVATE ~', 'timeout --foreground 5 grep -r PRIVATE ~', 'env --x=1 grep -r PRIVATE ~', 'sudo -n grep -r PRIVATE ~', 'nice -n10 grep -r PRIVATE ~', 'nice -n 10 grep -r PRIVATE ~', 'env A=1 grep -r PRIVATE ~', 'env - grep -r PRIVATE ~',
    `${'nice '.repeat(8)}grep -r PRIVATE ~`, "bash -o pipefail -c 'grep -r PRIVATE ~'", "bash +o history -c 'grep -r PRIVATE ~'", "bash -ec 'grep -r PRIVATE ~'", "eval 'grep -r PRIVATE ~'", 'eval grep -r PRIVATE \'~\'', "sh -c 'ls'; grep -r PRIVATE ~",
    'grep -r > x PRIVATE ~', 'A=1; grep -r PRIVATE ~', 'HOME=/x grep -r PRIVATE ~', 'export A=1; grep -r PRIVATE ~', 'echo HOME; grep -r PRIVATE ~', "sh -c \"sh -c 'eval grep -r PRIVATE /'\"",
  ]);
  none([
    'nice $X grep -r PRIVATE ~', 'env --unknown grep -r PRIVATE ~', 'nice -Z grep -r PRIVATE ~', 'nice -Zx grep -r PRIVATE ~', 'nice -n$X grep -r PRIVATE ~', 'env A=1', 'nice -n', `${'nice '.repeat(9)}grep -r PRIVATE ~`, "sh 'grep -r PRIVATE ~'", "foo -c 'grep -r PRIVATE ~'", 'sh -c',
    'HOME=/x; grep -r PRIVATE ~', 'export HOME=/x; grep -r PRIVATE ~', 'unset HOME; grep -r PRIVATE ~', "HOME=/x sh -c 'grep -r PRIVATE ~'", 'eval eval eval eval grep -r PRIVATE /', 'grep PRIVATE ~', 'cat -r PRIVATE ~', 'grep -rv PRIVATE ~', 'grep -r PRIVATE ~ (', '',
  ]);
});
