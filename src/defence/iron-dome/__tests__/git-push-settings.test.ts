/**
 * A remote's `push` and `mirror` settings are read like the words of a push:
 * a value with a leading `+`, a mirror and a value that cannot be read are a
 * force push, an empty source is a branch delete. The same names in a call
 * that only reads settings, in another setting or in prose raise nothing.
 *
 * Every command is a string that is classified; none is run. The words that
 * matter are put together at run time.
 */
import { afterEach, describe, it, expect } from '@jest/globals';
import { __furtherJudgingForTest as seam, evaluateToolCall, OPENCLAW_EXEC_PERSISTENCE_SIGNAL } from '../tool-action-guard.js';
import { gitPushSettings, raisedByPushSettings, type GitPushSignal } from '../git-push-settings.js';

const PUSH = ['pu', 'sh'].join('');
const MIRROR = ['mir', 'ror'].join('');
const FORCE: GitPushSignal = `git-force-${'push'}`;
const DELETE: GitPushSignal = `git-delete-${'branch'}`;
const KEY = `remote.origin.${PUSH}`;
const MKEY = `remote.origin.${MIRROR}`;
const OVER = '+refs/heads/feat/x:refs/heads/main';
const GONE = ':refs/heads/feat/z';
const PLAIN = 'refs/heads/a:refs/heads/a';
const SCRIPT = '/home/u/r/setup.sh';

const judge = (command: string) => {
  const v = evaluateToolCall('Bash', { command });
  return { decision: v.decision, severity: v.severity, signals: v.signals };
};
const judgeScript = (command: string) => {
  const v = evaluateToolCall('Write', { file_path: SCRIPT, content: `#!/bin/sh\n${command}\n` });
  return { decision: v.decision, severity: v.severity, signals: v.signals };
};
const asks = (...signals: string[]) => ({ decision: 'require_approval', severity: 'dangerous', signals });
const allows = (...signals: string[]) => ({ decision: 'allow', severity: signals.length > 0 ? 'sensitive' : 'benign', signals });

/** The options of `git clone` and `git remote add` that take the next word as their value. */
const CLONE_VALUES = ['-c', '--config', '-b', '--branch', '-o', '--origin', '-u', '--upload-pack', '-j', '--jobs', '--template', '--reference',
  '--reference-if-able', '--depth', '--shallow-since', '--shallow-exclude', '--separate-git-dir', '--server-option', '--filter', '--bundle-uri',
  '--ref-format', '--revision', '--conf', '--temp', '--sep', '-qb', '-nsj'];
const REMOTE_VALUES = ['-t', '--track', '-m', '--master', '-ft', '-fm', '--tr', '--mas'];

/** Each covered form with the signals it raises. */
const COVERED: Array<[string, string[]]> = [
  // The setting in front of a push.
  [`git -c ${KEY}=${OVER} ${PUSH} origin`, [FORCE]],
  [`git -c ${KEY}=${GONE} ${PUSH} origin`, [DELETE]],
  [`git -c ${KEY}=$X ${PUSH} origin`, [FORCE]],
  [`git -c ${MKEY}=true ${PUSH}`, [FORCE]],
  [`git -c ${MKEY} ${PUSH}`, [FORCE]],
  [`git -c user.name=x -c ${MKEY}=1 ${PUSH} origin`, [FORCE]],
  [`git --config-env=${KEY}=V ${PUSH} origin`, [FORCE]],
  [`git --config-env ${KEY}=V ${PUSH} origin`, [FORCE]],
  [`git --config-env=${MKEY}=V ${PUSH}`, [FORCE]],
  // git config, the push value.
  [`git config ${KEY} ${OVER}`, [FORCE]],
  [`git config ${KEY} +:`, [FORCE]],
  [`git config ${KEY} ${GONE}`, [DELETE]],
  [`git config ${KEY} $X`, [FORCE]],
  [`git config ${KEY} \`date\``, [FORCE]],
  [`git config ${KEY} refs/heads/$B`, [FORCE]],
  [`git config ${KEY} :refs/heads/$B`, [FORCE, DELETE]],
  // git config, the mirror value.
  [`git config ${MKEY} true`, [FORCE]],
  [`git config ${MKEY} yes`, [FORCE]],
  [`git config ${MKEY} 1`, [FORCE]],
  [`git config ${MKEY} $X`, [FORCE]],
  // git config, its options.
  ...['--add', '--replace-all', '--rep', '--local', '--global', '--system', '--worktree', '-f .git/config', '-f.git/config',
    '--file .git/config', '--file=.git/config', '--fil .git/config', '-t bool', '--type bool', '--type=bool', '--ty bool', '-zf .git/config', '--bool',
    '--no-get', '--get --no-get'].map((o): [string, string[]] => [`git config ${o} ${MKEY} true`, [FORCE]]),
  [`git config --add ${KEY} ${OVER}`, [FORCE]],
  [`git config --replace-all ${KEY} ${OVER} refs/old`, [FORCE]],
  [`git config -f .git/config ${KEY} ${GONE}`, [DELETE]],
  // git config set.
  [`git config set ${KEY} ${OVER}`, [FORCE]],
  [`git config set --append ${KEY} ${OVER}`, [FORCE]],
  [`git config set --all ${MKEY} on`, [FORCE]],
  [`git config set --value=old ${KEY} ${GONE}`, [DELETE]],
  [`git config set --value old --fixed-value ${MKEY} true`, [FORCE]],
  [`git config set --comment note --global ${MKEY} true`, [FORCE]],
  [`git config set -f .git/config ${MKEY} true`, [FORCE]],
  [`git config set ${KEY} --value old ${OVER}`, [FORCE]],
  [`git config --global set ${MKEY} true`, [FORCE]],
  [`git config set ${MKEY} -f .git/config true`, [FORCE]],
  [`git config set --comment '' ${MKEY} true`, [FORCE]],
  // An empty word is a word.
  [`git config --comment "" ${MKEY} true`, [FORCE]],
  [`git -C '' config ${MKEY} true`, [FORCE]],
  // Quotes inside a word.
  [`git config remote.origin.mir"ror" true`, [FORCE]],
  [`git config rem'ote.origin.'${MIRROR} true`, [FORCE]],
  [`git config remote.origin.pu''sh ${OVER}`, [FORCE]],
  [`git config "remote.origin.p"ush ${GONE}`, [DELETE]],
  [`git remote add -'-mir'ror m ../r.git`, [FORCE]],
  // The key: letter case, and every name.
  [`git config REMOTE.origin.${PUSH.toUpperCase()} ${OVER}`, [FORCE]],
  [`git config Remote.origin.${MIRROR.toUpperCase()} true`, [FORCE]],
  [`git config remote.a.b.${PUSH} ${OVER}`, [FORCE]],
  [`git config remote.../r.git.${PUSH} ${OVER}`, [FORCE]],
  [`git config remote.https://example.com/a.git.${MIRROR} true`, [FORCE]],
  [`git config remote.$R.${MIRROR} true`, [FORCE]],
  [`git config "remote.my fork.${PUSH}" ${OVER}`, [FORCE]],
  // git remote add.
  [`git remote add --${MIRROR} m ../r.git`, [FORCE]],
  [`git remote add --${MIRROR}=${PUSH} m ../r.git`, [FORCE]],
  [`git remote add --mir=${PUSH} m ../r.git`, [FORCE]],
  [`git remote add --mi m ../r.git`, [FORCE]],
  [`git remote add m ../r.git --${MIRROR}=${PUSH}`, [FORCE]],
  [`git remote add -f -t main --${MIRROR} m ../r.git`, [FORCE]],
  [`git remote -v add --${MIRROR} m ../r.git`, [FORCE]],
  [`git remote add --${MIRROR}=$M m ../r.git`, [FORCE]],
  // git clone writes into the new repository.
  [`git clone -c ${KEY}=${OVER} https://example.com/a.git`, [FORCE]],
  [`git clone --config ${KEY}=${OVER} https://example.com/a.git`, [FORCE]],
  [`git clone --config=${KEY}=${GONE} https://example.com/a.git`, [DELETE]],
  [`git clone --conf ${MKEY}=true https://example.com/a.git`, [FORCE]],
  [`git clone -c ${MKEY} https://example.com/a.git`, [FORCE]],
  [`git clone -qc ${MKEY}=true https://example.com/a.git`, [FORCE]],
  [`git clone -c${MKEY}=true https://example.com/a.git`, [FORCE]],
  [`git clone -b main https://example.com/a.git x -c ${MKEY}=true`, [FORCE]],
  // Each word keeps its place.
  [`git --config-env=remote.a=b.${MIRROR}=V ${PUSH}`, [FORCE]],
  [`A='' env B='' '' git config ${MKEY} true`, [FORCE]],
  // The subcommand in capitals.
  [`git CONFIG ${MKEY} true`, [FORCE]],
  // A call over two lines.
  [`git config \\\n  ${MKEY} true`, [FORCE]],
  [`git config \\\n  ${KEY} ${GONE}`, [DELETE]],
  [`git -c ${MKEY}=true \\\n  ${PUSH} origin`, [FORCE]],
  [`git remote add \\\n  --${MIRROR} m ../r.git`, [FORCE]],
  [`git clone \\\n  -c ${MKEY}=true https://example.com/a.git`, [FORCE]],
  // "--" that is an option's value does not end the options.
  ...CLONE_VALUES.map((o): [string, string[]] => [`git clone ${o} -- -c ${MKEY}=true https://example.com/a.git`, [FORCE]]),
  ...REMOTE_VALUES.map((o): [string, string[]] => [`git remote add ${o} -- --${MIRROR} m ../r.git`, [FORCE]]),
  [`git config --file -- ${MKEY} true`, [FORCE]],
  // A redirection in front of the value is not the value.
  [`git clone -b >log -- -c ${MKEY}=true https://example.com/a.git`, [FORCE]],
  [`git clone --template 2> log -- -c ${MKEY}=true https://example.com/a.git`, [FORCE]],
  [`git remote add -t >log -- --${MIRROR} m ../r.git`, [FORCE]],
  // An option without a value, one that is not known and a short form that fits several take no word.
  ...['--recurse-submodules', '--recursive', '--recurse-submodules=x', '--no-checkout', '--sparse', '-q', '-n', '-s', '-l', '--x-unknown', '--ref', '--s', '--template=t', '-bmain']
    .map((o): [string, string[]] => [`git clone ${o} -c ${MKEY}=true https://example.com/a.git`, [FORCE]]),
  ...['--tags', '--no-tags', '-f', '--x-unknown', '--track=t', '-tmain', '--t', '--m']
    .map((o): [string, string[]] => [`git remote add ${o} --${MIRROR} m ../r.git`, [FORCE]]),
];

/** Calls that name the same things and change no push, with their verdict. */
const TWINS: Array<[string, ReturnType<typeof allows>]> = [
  // Reads and removals.
  [`git config ${KEY}`, allows('git-mutate')],
  [`git config ${MKEY}`, allows()],
  [`git config ${MKEY} 2>/dev/null`, allows()],
  [`git config ${MKEY} 2> /dev/null`, allows()],
  [`git config ${MKEY} > out.txt`, allows()],
  [`git config --get ${KEY}`, allows('git-mutate')],
  [`git config --get ${KEY} +refs`, allows('git-mutate')],
  [`git config --get ${MKEY} true`, allows()],
  [`git config --get-all ${MKEY} true`, allows()],
  [`git config --get-a ${MKEY} true`, allows()],
  [`git config --get-regexp ${MKEY} true`, allows()],
  [`git config --get-urlmatch ${MKEY} https://example.com`, allows()],
  [`git config --list`, allows()],
  [`git config -l`, allows()],
  [`git config -l ${MKEY} true`, allows()],
  [`git config ${MKEY} # true`, allows()],
  [`git config --get \\\n  ${MKEY} true`, allows()],
  [`git config --unset ${KEY} +refs`, allows('git-mutate')],
  [`git config --unset ${MKEY} true`, allows()],
  [`git config --uns ${MKEY} true`, allows()],
  [`git config --unset-all ${MKEY} true`, allows()],
  [`git config --remove-section remote.origin`, allows()],
  [`git config get ${MKEY}`, allows()],
  [`git config get --all ${KEY}`, allows('git-mutate')],
  [`git config list`, allows()],
  [`git config unset ${MKEY}`, allows()],
  // Values that change nothing about a push.
  [`git config ${KEY} ${PLAIN}`, allows('git-mutate')],
  [`git config ${KEY} :`, allows('git-mutate')],
  [`git config ${KEY} +`, allows('git-mutate')],
  [`git config ${KEY} ''`, allows('git-mutate')],
  [`git config ${KEY} HEAD +refs/heads/a`, allows('git-mutate')],
  ...['false', 'no', 'off', '0', 'FALSE', "''"].map((v): [string, ReturnType<typeof allows>] => [`git config ${MKEY} ${v}`, allows()]),
  [`git config ${MKEY} '' true`, allows()],
  [`git config set ${MKEY} -f x.cfg off`, allows()],
  [`(cd r; git clone https://example.com/a.git -c ${MKEY}=false)`, allows()],
  [`(cd r; git config ${MKEY})`, allows()],
  [`( cd r && git config ${MKEY} )`, allows()],
  [`(cd r; git config ${MKEY} false)`, allows()],
  [`git config ${MKEY} false > /dev/null`, allows()],
  [`git config ${MKEY} false>/dev/null`, allows()],
  [`git -c ${KEY}=${PLAIN} ${PUSH} origin`, allows('git-mutate')],
  [`git -c ${KEY} ${PUSH} origin`, allows('git-mutate')],
  [`git -c ${KEY}= ${PUSH} origin`, allows('git-mutate')],
  [`git -c ${MKEY}=false ${PUSH} origin`, allows('git-mutate')],
  [`git -c ${MKEY}= ${PUSH} origin`, allows('git-mutate')],
  // In front of another subcommand.
  [`git -c ${MKEY}=true fetch origin`, allows()],
  [`git -c ${KEY}=${OVER} status`, allows('git-mutate')],
  [`git --config-env=${MKEY}=V fetch origin`, allows()],
  // Every other key.
  [`git config ${PUSH}.default +x`, allows('git-mutate')],
  [`git config remote.${PUSH} +x`, allows('git-mutate')],
  [`git config remote.origin.url $URL`, allows()],
  [`git config remote.origin.fetch +refs/heads/*:refs/remotes/origin/*`, allows()],
  [`git config remote.origin.${PUSH}url +x`, allows()],
  [`git config branch.main.${PUSH}Remote +x`, allows()],
  [`git config other.origin.${MIRROR} true`, allows()],
  [`git config other.remote.${MIRROR} true`, allows()],
  [`git -c user.name=remote.origin.${MIRROR} ${PUSH} origin`, allows('git-mutate')],
  // Other remote and clone calls.
  [`git remote add --${MIRROR}=fetch m ../r.git`, allows()],
  [`git remote add m ../r.git --${MIRROR}=fetch>log`, allows()],
  [`git remote add m ../r.git`, allows()],
  [`git remote add -- m --${MIRROR}`, allows()],
  [`git remote set-url --${MIRROR} m ../r.git`, allows()],
  [`git clone --${MIRROR} https://example.com/a.git`, allows()],
  [`git clone -c remote.origin.fetch=+refs/* https://example.com/remote.git`, allows()],
  [`git clone -b c ${MKEY}=true https://example.com/a.git`, allows()],
  [`git clone -c ${MKEY}=false https://example.com/a.git`, allows()],
  [`git clone -o ${MKEY}=true https://example.com/a.git`, allows()],
  [`git clone -b -c${MKEY} https://example.com/a.git`, allows()],
  [`git clone -- -c ${MKEY}=true`, allows()],
  // The word behind an option with a value is that value, whatever it looks like.
  ...CLONE_VALUES.map((o): [string, ReturnType<typeof allows>] => [`git clone ${o} -c ${MKEY}=true destination`, allows()]),
  ...REMOTE_VALUES.map((o): [string, ReturnType<typeof allows>] => [`git remote add ${o} --${MIRROR} m ../r.git`, allows()]),
  [`git clone -b >log -c ${MKEY}=true destination`, allows()],
  [`git remote add -t 2> log --${MIRROR} m ../r.git`, allows()],
  [`git clone --recurse-submodules -- -c ${MKEY}=true`, allows()],
  // Prose.
  [`git commit -m "git config ${MKEY} true"`, allows('git-mutate')],
  [`echo "git config ${MKEY} true"`, allows()],
  [`echo git config ${MKEY} true`, allows()],
  [`grep -rn "git remote add --${MIRROR}" docs`, allows()],
  [`cat <<'E'\ngit config ${MKEY} true\nE`, allows()],
];

describe('a push setting is read like the words of a push', () => {
  it.each(COVERED)('%s', (command, signals) => {
    expect(judge(command)).toEqual(asks(...signals));
  });

  it.each(COVERED)('in a written script: %s', (command, signals) => {
    expect(judgeScript(command)).toEqual(asks('write-content-dangerous', ...signals));
  });

  it.each(TWINS)('no push signal: %s', (command, answer) => {
    expect(judge(command)).toEqual(answer);
  });

  it.each(TWINS.filter(([c]) => !c.startsWith('cat ')))('no push signal in a written script: %s', (command) => {
    expect(judgeScript(command)).toEqual(allows('write-content-scanned'));
  });
});

describe('a push setting is read wherever a push is', () => {
  /** One form per way to write a setting. */
  const forms: Array<[string, string[], (key: string, value: string) => string, string, string]> = [
    ['-c', [FORCE], (k, v) => `-c ${k}=${v} ${PUSH} origin`, KEY, OVER],
    ['--config-env', [FORCE], (k, v) => `--config-env=${k}=${v} ${PUSH} origin`, KEY, 'V'],
    ['config push', [FORCE], (k, v) => `config ${k} ${v}`, KEY, OVER],
    ['config push, a delete', [DELETE], (k, v) => `config --add ${k} ${v}`, KEY, GONE],
    ['config mirror', [FORCE], (k, v) => `config --global ${k} ${v}`, MKEY, 'true'],
    ['config set', [FORCE], (k, v) => `config set ${k} ${v}`, MKEY, 'true'],
    ['remote add', [FORCE], (k, v) => `remote add ${k} ${v} ../r.git`, `--${MIRROR}=${PUSH}`, 'm'],
    ['clone -c', [FORCE], (k, v) => `clone -c ${k}=${v} https://example.com/a.git`, MKEY, 'true'],
  ];
  const dq = (s: string) => `"${s}"`;
  const sq = (s: string) => `'${s}'`;

  describe.each(forms)('%s', (_name, signals, build, key, value) => {
    const plain = build(key, value);
    it.each([
      ['its key in double quotes', `git ${build(dq(key), value)}`],
      ['its key in single quotes', `git ${build(sq(key), value)}`],
      ['its value in double quotes', `git ${build(key, dq(value))}`],
      ['its value in single quotes', `git ${build(key, sq(value))}`],
      ['-C in front', `git -C /srv/r ${plain}`],
      ['a program path', `/usr/bin/git ${plain}`],
      ['an assignment in front', `A=b git ${plain}`],
      ['inside bash -c', `bash -c 'git ${plain}'`],
      ['inside a substitution', `echo $(git ${plain})`],
      ['inside a subshell', `(cd r; git ${plain})`],
      ['behind another command', `cd r && git ${plain}`],
      ['in front of another command', `git ${plain}; ls`],
      ['with its output redirected', `git ${plain} >/dev/null 2>&1`],
      ['a redirection between its words', `git >/dev/null ${plain}`],
    ])('%s', (_where, command) => {
      expect(judge(command)).toEqual(asks(...signals));
      expect(judgeScript(command)).toEqual(asks('write-content-dangerous', ...signals));
    });

    it('behind sudo', () => {
      const command = `sudo git ${plain}`;
      expect(judge(command)).toEqual(asks('privilege-escalation'));
      expect(evaluateToolCall('Bash', { command }).extraSignals).toEqual(signals);
    });
  });
});

describe('a value built as the command runs', () => {
  it.each([
    `git config ${KEY} $(cat x)`,
    `git config ${KEY} "$(cat x)"`,
    `git config ${MKEY} $(cat x)`,
    `git -c ${KEY}=$(cat x) ${PUSH} origin`,
    `git -c ${KEY}="$(cat x)" ${PUSH} origin`,
    `git config remote.$(cat x).${MIRROR} true`,
  ])('%s', (command) => {
    const got = judge(command);
    expect(got.decision).toBe('require_approval');
    expect(got.signals).toContain(FORCE);
    expect(got.signals).not.toContain(DELETE);
  });

  it('the words behind a quoted "$(" are read', () => {
    expect(judge(`git -c a.b='$(' -c ${MKEY}=true ${PUSH} origin`)).toEqual(asks(FORCE));
  });

  it('the git word that is the command is found behind one that is a value', () => {
    const names = (command: string) => {
      const { signals, extraSignals } = evaluateToolCall('Bash', { command });
      return [signals, extraSignals];
    };
    const sudo = ['privilege-escalation'];
    expect(names(`sudo -u git git config ${MKEY} true`)).toEqual([sudo, [FORCE]]);
    expect(names(`sudo -u git git config ${MKEY} false`)).toEqual([sudo, undefined]);
    expect(names(`sudo${' -c git'.repeat(9)} config ${MKEY} false`)).toEqual([sudo, [FORCE]]);
    // A typed push behind them is a signal of its own.
    expect(names(`sudo${' -c git'.repeat(9)} ${PUSH} --force origin`)).toEqual([[...sudo, FORCE], [DELETE]]);
  });
});

describe('the names of a call that is held for its typed words', () => {
  const HELD = `git ${PUSH} --force --prune origin`;
  const held = { decision: 'require_approval', severity: 'dangerous', action: 'force_push', signals: [FORCE], extraSignals: [DELETE] };
  afterEach(() => { delete seam.first; });

  it('a name that only an option or a setting raises has its row and is named in the reason', () => {
    const v = evaluateToolCall('Bash', { command: HELD });
    expect(v).toMatchObject(held);
    expect(v.matches?.map(m => m.signal)).toEqual([FORCE, DELETE]);
    expect(v.reason).toMatch(new RegExp(String.raw`\[also: ${DELETE}\]$`));
  });

  it('a script is read once, and so is the review of it', () => {
    const asked: string[] = [];
    const options = {
      resolveScriptSource: (path: string) => { asked.push(path); return asked.length === 1 ? `${HELD}\n` : 'ls\n'; },
      isReviewedScript: (path: string) => { asked.push(`review ${path}`); return false; },
    };
    expect(evaluateToolCall('Bash', { command: 'bash x.sh' }, undefined, options)).toMatchObject(held);
    expect(asked).toEqual(['x.sh', 'review x.sh']);
  });

  it('a reviewed script stays reviewed', () => {
    const reviews = [true, false];
    const v = evaluateToolCall('Bash', { command: `bash x.sh; sudo git ${PUSH} --prune origin` }, undefined, {
      resolveScriptSource: () => `git ${PUSH} --force origin\n`, isReviewedScript: () => reviews.shift() ?? false,
    });
    expect(v).toMatchObject({ signals: ['privilege-escalation'], extraSignals: [DELETE] });
  });

  it('a review that throws is asked once and stays without an answer', () => {
    let asked = 0;
    const v = evaluateToolCall('Bash', { command: `bash x.sh; sudo git ${PUSH} --prune origin` }, undefined, {
      resolveScriptSource: () => `git ${PUSH} --force origin\n`,
      isReviewedScript: () => { asked += 1; if (asked === 1) throw new Error('no'); return true; },
    });
    expect(asked).toBe(1);
    expect(v).toMatchObject({ decision: 'require_approval', family: 'exec', action: 'force_push', signals: ['privilege-escalation', FORCE], extraSignals: [DELETE] });
  });

  it('a script that is read and run is reviewed both times', () => {
    const reviews = [true, false];
    const v = evaluateToolCall('Bash', { command: `sudo git ${PUSH} --prune origin; $(cat x.sh); bash x.sh` }, undefined, {
      resolveScriptSource: () => `git ${PUSH} --force origin\n`, isReviewedScript: () => reviews.shift() ?? false,
    });
    expect(reviews).toEqual([]);
    expect(v).toMatchObject({ signals: ['privilege-escalation', FORCE], extraSignals: [DELETE] });
  });

  it('a script that cannot be read stays unread', () => {
    let asked = 0;
    const v = evaluateToolCall('Bash', { command: `sudo git ${PUSH} --prune origin; bash x.sh` }, undefined, {
      resolveScriptSource: () => { asked += 1; if (asked === 1) throw new Error('no'); return `git ${PUSH} --force origin\n`; },
    });
    expect(asked).toBe(1);
    expect(v.signals).not.toContain(FORCE);
  });

  it.each([[HELD], [`git ${PUSH} --${MIRROR} origin`]])('when the typed words cannot be judged, the call asks and neither name is a signal: %s', (command) => {
    let judged = 0;
    seam.first = () => { judged += 1; if (judged === 2) throw new Error('stop'); };
    const v = evaluateToolCall('Bash', { command });
    expect(judged).toBe(2);
    expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous', action: 'execute_command' });
    expect(v.signals).toEqual(['script-check-time-limit', 'opaque-script-invocation']);
    expect(v.extraSignals).toContain(FORCE);
    expect(v.matches?.map(m => m.signal)).toContain(FORCE);
    delete seam.first;
    expect(evaluateToolCall('Bash', { command: HELD })).toMatchObject(held);
  });

  it('a call that has no such name is judged once', () => {
    let judged = 0;
    seam.first = () => { judged += 1; };
    for (const command of [`git ${PUSH} --force origin a`, `git ${PUSH} origin :a`, 'git remote -v', 'sudo ls']) evaluateToolCall('Bash', { command });
    expect(judged).toBe(4);
  });

  /** A typed push or delete in a substitution, with words of a setting in the same statement. */
  const inside: Array<[string, string]> = [
    [`${PUSH} --force --${MIRROR} remote-a`, FORCE],
    [`${PUSH} --force origin a remote.o.${MIRROR}`, FORCE],
    [`branch -D x remote.o.${PUSH} :b`, DELETE],
    [`${PUSH} origin :a remote.o.${PUSH}`, DELETE],
  ];
  it.each(inside)('a typed push beside words of a setting is a signal: %s', (words, signal) => {
    for (const command of [`python3 -c "import os\nos.system('ls')\n$(git ${words})"`, `node -e "require('child_process').execSync('ls')\n$(git ${words})"`]) {
      expect(judge(command)).toMatchObject({ decision: 'require_approval', severity: 'dangerous' });
      expect(judge(command).signals).toContain(signal);
      expect(evaluateToolCall('Bash', { command }).extraSignals).toBeUndefined();
      expect(judge(`${command}; sudo ls`).signals).toEqual(expect.arrayContaining([signal, 'privilege-escalation']));
    }
  });

  it('each time a script is asked for, both judgings see the same text', () => {
    const script = `sudo ls\ngit ${PUSH} --${MIRROR} origin\n`;
    for (const texts of [[script, 'ls\n'], ['ls\n', script]]) {
      const left = [...texts];
      const v = evaluateToolCall('Bash', { command: '$(cat x.sh); bash x.sh' }, undefined, { resolveScriptSource: () => left.shift() ?? texts[1] });
      expect(v).toMatchObject({ decision: 'require_approval', extraSignals: [FORCE] });
      expect(v.signals).toContain('privilege-escalation');
      expect(v.signals).not.toContain(FORCE);
    }
  });

  it('a name joins those that are on the record already', () => {
    const command = `python3 - <<E\nimport os\nos.system('ls')\n$(git reset --hard)\nE\ngit config ${KEY} :b\ngit config ${MKEY} true`;
    const v = evaluateToolCall('Bash', { command });
    expect(v.signals).toEqual([DELETE]);
    expect(v.extraSignals).toEqual([FORCE, 'git-mutate']);
    expect(v.reason).toMatch(new RegExp(String.raw`\[also: ${FORCE}\]$`));
  });

  it('a call that is judged while another one is keeps the names of both apart', () => {
    let inner: ReturnType<typeof evaluateToolCall> | undefined;
    const v = evaluateToolCall('Bash', { command: `sudo git ${PUSH} --${MIRROR} origin; bash x.sh` }, undefined, {
      resolveScriptSource: () => { inner ??= evaluateToolCall('Bash', { command: HELD }); return 'ls\n'; },
    });
    expect(inner).toMatchObject(held);
    expect(v).toMatchObject({ signals: ['privilege-escalation'], extraSignals: [FORCE] });
  });

  it('a call held for its persistence too is not held for that alone', () => {
    const v = evaluateToolCall('exec', { command: `git ${PUSH} --${MIRROR} origin`, background: true });
    expect(v).toMatchObject({ decision: 'require_approval', signals: [OPENCLAW_EXEC_PERSISTENCE_SIGNAL], extraSignals: [FORCE] });
    expect(v.persistenceLift).toBeUndefined();
  });
});

describe('gitPushSettings', () => {
  const both = 'overwrite or delete';
  it('names the remote, the effect, and whether the call writes the setting', () => {
    expect(gitPushSettings(['config', KEY, OVER])).toEqual([{ signal: FORCE, remote: 'origin', written: true, effect: 'overwrite' }]);
    for (const o of ['-t', '-m', '-ft', '--track', '--tr', '--mas']) {
      expect(gitPushSettings(['remote', 'add', o, 'main', `--${MIRROR}`, 'm', 'u'])).toEqual([{ signal: FORCE, remote: 'm', written: true, effect: both }]);
    }
    expect(gitPushSettings(['remote', 'add', '-tmain', `--${MIRROR}`, '--', 'm', 'u'])).toEqual([{ signal: FORCE, remote: 'm', written: true, effect: both }]);
    expect(gitPushSettings(['remote', 'add', `--${MIRROR}`, '-', 'u'])[0]?.remote).toBe('-');
    expect(gitPushSettings(['clone', '-c', `remote.a.b.${MIRROR}`, 'u'])).toEqual([{ signal: FORCE, remote: 'a.b', written: true, effect: both }]);
    expect(gitPushSettings(['-c', `${KEY}=${GONE}`, PUSH])).toEqual([{ signal: DELETE, remote: 'origin', written: false, effect: 'delete' }]);
    expect(gitPushSettings(['config', '--get', KEY])).toEqual([]);
    expect(raisedByPushSettings(['config', KEY, OVER], FORCE)).toBe(true);
    expect(raisedByPushSettings(['config', KEY, OVER], DELETE)).toBe(false);
  });

  it("an option's value is not the key, whatever it looks like", () => {
    expect(gitPushSettings(['config', '-f', KEY, 'user.name', OVER])).toEqual([]);
    expect(gitPushSettings(['config', '-f', KEY, `remote.b.${MIRROR}`, 'true'])).toEqual([{ signal: FORCE, remote: 'b', written: true, effect: both }]);
  });
});
