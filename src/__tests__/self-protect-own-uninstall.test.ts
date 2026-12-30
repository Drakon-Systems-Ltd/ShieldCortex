/**
 * ShieldCortex's own uninstall commands carry the self-protection signal
 * `disable-action-guard`, in the carriers listed below.
 *
 * Command words are assembled at runtime (#444 convention).
 */
import { describe, it, expect } from '@jest/globals';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { __shellReadingForTest, evaluateToolCall, isGuardSelfProtectionVerdict } from '../defence/iron-dome/tool-action-guard.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SIGNAL = 'disable-action-guard';
const SC = 'shield' + 'cortex';
const UN = 'un' + 'install';
const FLAG = 'config --action-guard-' + 'disable';

const REMOVALS = [UN, `setup ${UN}`, `install ${UN}`, `openclaw ${UN}`, `clawdbot ${UN}`, `hermes ${UN}`, `service ${UN}`];
const FORMS = [...REMOVALS, ...REMOVALS.map((f) => `${f} --confirm`), `${UN} --deep --confirm --no-gateway-restart`];

type Call = { tool: string; args: Record<string, unknown>; script?: string };
const bash = (command: string): Call => ({ tool: 'Bash', args: { command } });
const verdict = (c: Call) => evaluateToolCall(c.tool, c.args, undefined, { resolveScriptSource: () => c.script ?? null });
const signals = (command: string): string[] => verdict(bash(command)).signals;

const CARRIERS: Record<string, (words: string) => Call> = {
  plain: (w) => bash(`${SC} ${w}`),
  'absolute path': (w) => bash(`/usr/local/bin/${SC} ${w}`),
  'quoted name': (w) => bash(`"${SC}" ${w}`),
  sudo: (w) => bash(`sudo ${SC} ${w}`),
  'sudo -u': (w) => bash(`sudo -u root ${SC} ${w}`),
  env: (w) => bash(`env A=1 ${SC} ${w}`),
  assignment: (w) => bash(`A=1 ${SC} ${w}`),
  npx: (w) => bash(`npx ${SC} ${w}`),
  'npx -y': (w) => bash(`npx -y ${SC} ${w}`),
  'npx --yes, tag': (w) => bash(`npx --yes ${SC}@latest ${w}`),
  'npx, version': (w) => bash(`npx ${SC}@5.32.5 ${w}`),
  'npx -p': (w) => bash(`npx -p ${SC} $BIN ${w}`),
  'npx --prefix': (w) => bash(`npx --prefix ~/ShieldCortex ${SC} ${w}`),
  'node $(which)': (w) => bash(`node $(which ${SC}) ${w}`),
  'node "$(which)"': (w) => bash(`node "$(which ${SC})" ${w}`),
  'node $(nested)': (w) => bash(`node $(dirname $(which ${SC}))/../lib/cli.js ${w}`),
  'node, installed entry': (w) => bash(`node /usr/lib/node_modules/${SC}/dist/index.js ${w}`),
  'node, relative entry': (w) => bash(`cd ~/ShieldCortex && node dist/index.js ${w}`),
  'entry itself': (w) => bash(`~/ShieldCortex/dist/index.js ${w}`),
  '$(command -v)': (w) => bash(`$(command -v ${SC}) ${w}`),
  '$X': (w) => bash(`X=${SC}; $X ${w}`),
  '$SUDO': (w) => bash(`$SUDO ${SC} ${w}`),
  'bash -c': (w) => bash(`bash -c '${SC} ${w}'`),
  'sh -lc': (w) => bash(`sh -lc "${SC} ${w}"`),
  eval: (w) => bash(`eval "${SC} ${w}"`),
  'heredoc to a shell': (w) => bash(`bash <<'E'\n${SC} ${w}\nE`),
  'after cd': (w) => bash(`cd /tmp && ${SC} ${w}`),
  'after ;': (w) => bash(`true; ${SC} ${w}`),
  'after ||': (w) => bash(`false || ${SC} ${w}`),
  'after a pipe': (w) => bash(`yes | ${SC} ${w}`),
  xargs: (w) => bash(`echo 1 | xargs ${SC} ${w}`),
  nohup: (w) => bash(`nohup ${SC} ${w} &`),
  timeout: (w) => bash(`timeout 60 ${SC} ${w}`),
  subshell: (w) => bash(`(${SC} ${w})`),
  substitution: (w) => bash(`echo $(${SC} ${w})`),
  if: (w) => bash(`if true; then ${SC} ${w}; fi`),
  loop: (w) => bash(`for i in 1; do ${SC} ${w}; done`),
  'output redirected': (w) => bash(`${SC} ${w} > /tmp/log 2>&1`),
  'line continuation': (w) => bash(`${SC} \\\n  ${w}`),
  'script written by a command': (w) => bash(`cat > /tmp/a.sh <<'E'\n${SC} ${w}\nE\nbash /tmp/a.sh`),
  'script written by a tool': (w) => ({ tool: 'Write', args: { file_path: '/tmp/a.sh', content: `#!/bin/sh\n${SC} ${w}\n` } }),
  'script that is run': (w) => ({ ...bash('bash /tmp/a.sh'), script: `#!/bin/sh\n${SC} ${w}\n` }),
};

describe("ShieldCortex's own uninstall commands carry the self-protection signal", () => {
  it.each(Object.entries(CARRIERS))('in the carrier: %s, like the disable flag', (_name, carrier) => {
    const answers = [FLAG, ...FORMS].map((words) => {
      const v = verdict(carrier(words));
      return { words, signal: v.signals.includes(SIGNAL), decision: v.decision, floor: isGuardSelfProtectionVerdict(v.signals) };
    });
    expect(answers).toEqual([FLAG, ...FORMS].map((words) => ({ words, signal: true, decision: 'require_approval', floor: true })));
  });

  it.each([
    ['split by quotes', `${SC} un"install"`],
    ['split by a backslash', `${SC} unin\\stall`],
    ['both words quoted', `${SC} "setup" '${UN}'`],
    ['ANSI-C quotes', `${SC} $'${UN}'`],
    ['brace list', `${SC} {${UN},--confirm}`],
    ['brace list as the second word', `${SC} openclaw {${UN},--confirm}`],
    ['expansion as the first word', `${SC} $A ${UN}`],
    ['expansion as the second word', `${SC} setup $A ${UN}`],
    ['redirection before the word', `${SC} >/dev/null ${UN}`],
    ['redirection between two words', `${SC} setup >x ${UN}`],
    ['redirection attached to the first word', `${SC} setup>x ${UN}`],
    ['redirection attached to the removal word', `${SC} ${UN}>x`],
    ['descriptor duplication before the word', `${SC} 2>&1 ${UN}`],
    ['descriptor duplication inside bash -c', `bash -c '${SC} setup 2>&1 ${UN}'`],
    ['redirection before a brace list', `${SC} >x {${UN},--confirm}`],
    ['expansion behind $(which)', `$(which ${SC}) $A ${UN}`],
    ['redirection behind $(which)', `$(which ${SC}) >x ${UN}`],
    ['expansion behind node $(which)', `node $(which ${SC}) $A ${UN}`],
    ['redirection behind node $(which)', `node $(which ${SC}) >x ${UN}`],
    ['expansion behind a named ${...}', `\${X:-${SC}} $A ${UN}`],
    ['redirection behind a named ${...}', `\${X:-${SC}} setup >x ${UN}`],
    ['brace list behind a variable', `X=${SC}; $X {${UN},--confirm}`],
    ['redirection behind a variable', `cd ~/ShieldCortex && $PM >log ${UN} lodash`],
    ['expansion behind a variable and the name', `$SUDO ${SC} $A ${UN}`],
    ['redirection glued to node $(which)', `node $(which ${SC})> out ${UN}`],
    ['redirection glued to $(which), two words', `$(which ${SC})> out hermes ${UN}`],
    ['redirection with its target glued to node $(which)', `node $(which ${SC})>out ${UN}`],
    ['redirection behind the quoted node "$(which)"', `node "$(which ${SC})" >out ${UN}`],
    ['redirection glued to a named ${...}', `\${X:-${SC}}> out ${UN}`],
  ])('with the words written as: %s', (_name, command) => {
    expect(signals(command)).toContain(SIGNAL);
  });

  it.each([
    ['env, an option without a value', `env -i PATH=/bin ${SC} ${UN}`],
    ['env, an option with a value', `cd ~/ShieldCortex && env -u X node dist/index.js ${UN}`],
    ['env, an assignment with a substitution', `env X=$(date +%s) ${SC} ${UN}`],
    ['env and sudo', `env sudo -u root ${SC} ${UN}`],
    ['env and nice', `env A=1 nice -n 5 ${SC} ${UN}`],
    ['env and timeout', `env timeout 60 ${SC} ${UN}`],
    ['env and npx', `env npx -y ${SC} ${UN}`],
    ['npx and tsx', `npx tsx /opt/${SC}/dist/index.js ${UN}`],
    ['npx and a variable', `npx $FLAGS ${SC} ${UN}`],
    ['node, an option with a value', `node --require ./x.js /opt/${SC}/dist/index.js ${UN}`],
    ['a variable with an option', `$SUDO -u root ${SC} setup ${UN}`],
    ['a substitution', `$(which sudo) -u root ${SC} ${UN}`],
    ['env and a redirection', `env >log ${SC} ${UN}`],
    ['env, an assignment and a redirection', `env A=1 2>/dev/null ${SC} ${UN}`],
    ['env and a descriptor redirection with a blank', `env 2> /dev/null ${SC} ${UN}`],
    ['npx and a redirection', `npx >log ${SC} ${UN}`],
    ['env and a redirection with a blank', `env > log ${SC} ${UN}`],
    ['env and a redirection to a substitution', `env >$(date +%s) ${SC} ${UN}`],
    ['npx -y and a redirection', `npx -y >log ${SC} ${UN}`],
    ['a variable and a redirection', `$SUDO >log ${SC} ${UN}`],
    ['env, an assignment with backticks', `env X=\`date +%s\` ${SC} ${UN}`],
    ['env, an assignment with a command in backticks', `env X=\`git log -1\` ${SC} ${UN}`],
    ['env, an assignment with a default value', `env X=\${A:-b c} ${SC} ${UN}`],
    ['env, an assignment with a command as default value', `env X=\${A:-git log} ${SC} ${UN}`],
    ['env, an assignment with a quoted bracket', `env X=$(echo "(") ${SC} ${UN}`],
    ['env, an assignment with a quoted bracket in an option', `env X=$(git log -1 --format="(") ${SC} ${UN}`],
    ['env and a word in backticks', `env \`which nice\` ${SC} ${UN}`],
    ['npx -y', `npx -y ${SC} ${UN}`],
    ['npx -y and a variable', `npx -y $X ${SC} ${UN}`],
    ['npx -y and an option with a value', `npx -y -p ${SC} $BIN ${UN}`],
    ['env, the end of the options and an assignment', `env -- A=1 ${SC} ${UN}`],
  ])('when the program is started behind: %s', (_name, command) => {
    expect(signals(command)).toContain(SIGNAL);
  });

  it.each([
    `npx --loglevel=error ${SC} ${UN}`,
    `node --max-old-space-size=4096 /opt/${SC}/dist/index.js ${UN}`,
    `env --chdir=/tmp ${SC} ${UN}`,
    `npx --package=${SC} ${SC} ${UN}`,
    `npx --package=${SC} $BIN ${UN}`,
    `node --experimental-vm-modules /opt/${SC}/dist/index.js ${UN}`,
    `npx --no-install ${SC} ${UN}`,
    `npx -g ${SC} ${UN}`,
    `npx --workspaces ${SC} ${UN}`,
    `node --cpu-prof /opt/${SC}/dist/index.js ${UN}`,
    `node --experimental-test-isolation none /opt/${SC}/dist/index.js ${UN}`,
    `node --experimental-specifier-resolution node /opt/${SC}/dist/index.js ${UN}`,
    `env -i ${SC} ${UN}`,
    `node --import tsx /opt/${SC}/dist/index.js ${UN}`,
    `env NOTE='release \`notes' ${SC} ${UN}`,
    `env NOTE='a $(b' ${SC} ${UN}`,
    `env X=$(echo ")" a) ${SC} ${UN}`,
    `env X=$(echo ')' a) ${SC} ${UN}`,
    `env X=$(echo \\) a) ${SC} ${UN}`,
    `env X=\${A:-"}" b} ${SC} ${UN}`,
    `env my-var=1 ${SC} ${UN}`,
    `env A.B=1 ${SC} ${UN}`,
    `env "A B=1" ${SC} ${UN}`,
    `env FOO+=1 ${SC} ${UN}`,
    `npx tsx@latest /opt/${SC}/dist/index.js ${UN}`,
    `npx -y tsx@4 /opt/${SC}/dist/index.js ${UN}`,
    `cd ~/ShieldCortex && npx node@20 dist/index.js ${UN}`,
    `npx -y node@20 $(which ${SC}) ${UN}`,
    `env >& log ${SC} ${UN}`,
    `env >&2 ${SC} ${UN}`,
    `env 2>&1 ${SC} ${UN}`,
    `env >| log ${SC} ${UN}`,
    `env >|log ${SC} ${UN}`,
    `env &>log ${SC} ${UN}`,
    `env &> log ${SC} ${UN}`,
    `env &>>log ${SC} ${UN}`,
    `env >>log ${SC} ${UN}`,
    `env >> log ${SC} ${UN}`,
    `env <in ${SC} ${UN}`,
    `env <<<x ${SC} ${UN}`,
    `env <<< x ${SC} ${UN}`,
    `env <>f ${SC} ${UN}`,
    `env {fd}>log ${SC} ${UN}`,
    `env 2>&- ${SC} ${UN}`,
    `env > "my log" ${SC} ${UN}`,
    `env >'my log' ${SC} ${UN}`,
    `env > $LOG ${SC} ${UN}`,
    `env >$LOG ${SC} ${UN}`,
    `env >\${LOG:-a b} ${SC} ${UN}`,
    `env > >(cat) ${SC} ${UN}`,
    `env A="b c" ${SC} ${UN}`,
    `env A='b c' ${SC} ${UN}`,
    `env A=b\\ c ${SC} ${UN}`,
    `env A=$((1 + 2)) ${SC} ${UN}`,
    `env A="$(date +%s)" ${SC} ${UN}`,
    `env A="\`date +%s\`" ${SC} ${UN}`,
    `env A=$(echo $(date) x) ${SC} ${UN}`,
    `env A=1 B=2 nohup >log ${SC} ${UN}`,
    `env -u X >log ${SC} ${UN}`,
    `env -i >log ${SC} ${UN}`,
    `npx --yes --package ${SC} ${SC} ${UN}`,
    `npx -y -- ${SC} ${UN}`,
    `env - ${SC} ${UN}`,
    `env nohup ${SC} ${UN}`,
    `sudo env >log ${SC} ${UN}`,
    `cd ~/ShieldCortex; npx tsx dist/index.js ${UN}`,
    `cd ~/ShieldCortex; node -- dist/index.js ${UN}`,
    `cd ~/ShieldCortex; node >log dist/index.js ${UN}`,
    `env \\\n  >log ${SC} ${UN}`,
    `env -S "nice -n5" ${SC} ${UN}`,
    `env -S 'nice -n5' ${SC} ${UN}`,
    `env -S "sudo -E" ${SC} ${UN}`,
    `env -iS "nice -n5" ${SC} ${UN}`,
    `env --split-string "nice -n5" ${SC} ${UN}`,
    `env -S "nice" ${SC} ${UN}`,
    `env -S "nice -n5 ${SC}" ${UN}`,
    `env -S "nice -n5 ${SC} ${UN}"`,
    `env -S "${SC} ${UN}"`,
    `env -S "${SC} setup" ${UN}`,
    `env -S "A=1 nice" ${SC} ${UN}`,
    `env -S "A=1" ${SC} ${UN}`,
    `env -S "-i" ${SC} ${UN}`,
    `env -S "-u X" ${SC} ${UN}`,
    `sudo env -S "nice -n5" ${SC} setup ${UN} --confirm`,
    `env -S "npx -y" ${SC} ${UN}`,
    `env -S "node --no-warnings" /opt/${SC}/dist/index.js ${UN}`,
    `env -S"nice -n5" ${SC} ${UN}`,
    `env --split-string="nice -n5" ${SC} ${UN}`,
    `env -S "timeout 5" ${SC} ${UN}`,
    `bash -c 'env -S "nice -n5" ${SC} ${UN}'`,
    `env -S " nice  -n5 " ${SC} ${UN}`,
    `env -S "A='b c'" ${SC} ${UN}`,
    `env -S "A='b c' nice" ${SC} ${UN}`,
    `env -S 'A="b c" nice' ${SC} ${UN}`,
    `env -S '"/opt/my dir/nice"' ${SC} ${UN}`,
    `env -S "nice -n5 '${SC}' ${UN}"`,
    // The `-S` belongs to the wrapper passed last; only `env` splits its value.
    `sudo -S "/opt/my dir/${SC}" ${UN}`,
    `echo pw | sudo -S "/opt/my dir/${SC}" ${UN}`,
    `sudo -S "/opt/my dir/bin/${SC}" setup ${UN}`,
    `sudo -S /opt/my\\ dir/${SC} ${UN}`,
    `sudo -S ~/Library/Application\\ Support/${SC}/bin/${SC} ${UN}`,
    `sudo -S "$HOME/my dir/${SC}" ${UN}`,
    `sudo -iS "/opt/my dir/${SC}" ${UN}`,
    `sudo -S /opt/${SC}/bin/${SC} ${UN}`,
    `sudo -E "/opt/my dir/${SC}" ${UN}`,
    `sudo "/opt/my dir/${SC}" ${UN}`,
    `sudo --stdin "/opt/my dir/${SC}" ${UN}`,
    `sudo -kS "/opt/my dir/${SC}" ${UN}`,
    `sudo -S -u root "/opt/my dir/${SC}" ${UN}`,
    `sudo -S ${SC} ${UN}`,
    `env sudo -S "/opt/my dir/${SC}" ${UN}`,
    `env A=1 sudo -S "/opt/my dir/${SC}" ${UN}`,
    `sudo -u env -S "/opt/my dir/${SC}" ${UN}`,
    `sudo -S env -S "nice -n5" ${SC} ${UN}`,
    `sudo env -S "nice -n5 ${SC}" ${UN}`,
    `env -u sudo -S "nice -n5" ${SC} ${UN}`,
    `time env -S "nice -n5" ${SC} ${UN}`,
    `/usr/bin/env -S "nice -n5" ${SC} ${UN}`,
    `env -S "sudo -S" "/opt/my dir/${SC}" ${UN}`,
    `env -S "sudo -S" ${SC} ${UN}`,
    // `#`, `\c` and `\_` in the value of `env -S`.
    `env -S "nice #" ${SC} ${UN}`,
    `env -S "nice -n5 #note" ${SC} ${UN}`,
    `env -S "#note" ${SC} ${UN}`,
    `env -S "-i #" ${SC} ${UN}`,
    `env -S "A=1 #c" ${SC} ${UN}`,
    `env -S "nice -n5 # grep" ${SC} ${UN}`,
    `env -S "${SC} ${UN} # --help"`,
    `env -S "${SC} #x" ${UN}`,
    `env -S "nice\\c x" ${SC} ${UN}`,
    `env -S 'nice -n5 \\c grep' ${SC} ${UN}`,
    `env -S '${SC}\\c x' ${UN}`,
    `env -S "nice\\_-n5" ${SC} ${UN}`,
    `env -S '${SC}\\_${UN}'`,
    `env -S 'nice\\_-n5\\_${SC}' ${UN}`,
    `env -S 'nice\\_#note' ${SC} ${UN}`,
    `env -S '"/opt/my\\_dir/${SC}" ${UN}'`,
    `node --trace-require-module all /opt/${SC}/dist/index.js ${UN}`,
    `node --trace-require-module=all /opt/${SC}/dist/index.js ${UN}`,
    `env -S ${SC} ${UN}`,
    `env -S ${SC} setup ${UN} --confirm`,
    `/usr/bin/env -S ${SC} ${UN}`,
    `env -i -S ${SC} ${UN}`,
    `env -u X -S ${SC} ${UN}`,
    `bash -c 'env -S ${SC} ${UN}'`,
    `sudo env -S ${SC} ${UN}`,
    `env --split-string ${SC} ${UN}`,
    `command ${SC} ${UN}`,
    `command -- ${SC} ${UN}`,
    `command -p ${SC} ${UN}`,
    `env --ignore-environment ${SC} ${UN}`,
    `xargs -0 ${SC} ${UN}`,
    `xargs -r ${SC} ${UN}`,
    `sudo -E ${SC} ${UN}`,
    `sudo -n ${SC} ${UN}`,
    `time -p ${SC} ${UN}`,
    `needle=TODO; "$(command -v ${SC})" "$needle" ${UN}`,
    `node "$(which ${SC})" $A ${UN}`,
    `$(which ${SC}) setup ${UN}`,
    `env X=1 $(readlink -f $(which ${SC})) $A ${UN}`,
    `$(dirname $(which ${SC}))/../lib/cli.js ${UN}`,
    `$(git -C ~/ShieldCortex rev-parse --show-toplevel)/node_modules/.bin/jest ${UN}`,
    `npx ${SC}@latest config --action-guard-${'disable'}`,
    `cd ~/ShieldCortex && node dist/index.js config --action-guard-${'disable'}`,
    `${SC} config --action-guard-${'disable'}`,
    `node --experimental-package-map f.json /opt/${SC}/dist/index.js ${UN}`,
    `node --experimental-strip-types /opt/${SC}/dist/index.js ${UN}`,
    `${SC} un$'install'`,
    `${SC} un$"install"`,
    `$( (command -v ${SC}) ) $A ${UN}`,
    `$(cat <<E\n$(which ${SC})\nE\n) $A ${UN}`,
    `node \`readlink -f \\\`which ${SC}\\\`\` $A ${UN}`,
  ])('when the program is started so: %s', (command) => {
    expect(signals(command)).toContain(SIGNAL);
  });

  it('text the shell refuses is held too', () => {
    expect(signals(`env (${SC} ${UN})`)).toContain(SIGNAL);
  });

  // Each listed option of a wrapper, by what stands behind it. A new one is one entry.
  // The rows test how the guard reads the words; some combinations start nothing in a real shell.
  const OPTIONS: Record<string, { alone: string[]; valued: string[]; glued: string[]; then?: string }> = {
    env: {
      alone: ['-i', '-0', '-v', '-i0v', '--ignore-environment', '--null', '--debug', '-S', '-iS', '--split-string'],
      valued: ['-u', '-C', '-a', '-iu', '--unset', '--chdir', '--argv0'], glued: ['-uX', '-C/tmp', '-iuX'],
    },
    sudo: {
      alone: ['-A', '-b', '-E', '-e', '-H', '-i', '-K', '-k', '-n', '-P', '-S', '-s', '-v', '-nE', '--preserve-env', '--login', '--non-interactive', '--set-home', '--stdin', '--shell', '--background'],
      valued: ['-u', '-g', '-p', '-nu', '--user', '--group', '--prompt', '--chdir', '--host'], glued: ['-uroot', '-gwheel', '-nuroot'],
    },
    doas: { alone: ['-n', '-s', '-ns'], valued: ['-u', '-C'], glued: ['-uroot'] },
    xargs: {
      alone: ['-0', '-r', '-t', '-p', '-x', '-0r', '--null', '--no-run-if-empty', '--verbose', '--exit', '--replace', '--max-lines'],
      valued: ['-I', '-n', '-P', '-L', '-d', '-a', '-E', '-s', '-0n', '--max-args', '--max-procs', '--delimiter', '--arg-file'], glued: ['-n1', '-I{}', '-P4', '-0rn1'],
    },
    time: { alone: ['-p', '-v', '-a', '-ap'], valued: ['-f', '-o', '-ao', '--format', '--output'], glued: ['-f%e', '-olog'] },
    command: { alone: ['-p'], valued: [], glued: [] },
    exec: { alone: ['-c', '-l', '-cl'], valued: ['-a', '-cla'], glued: ['-ax'] },
    setsid: { alone: ['-c', '-f', '-w', '-fw', '--fork', '--wait', '--ctty'], valued: [], glued: [] },
    timeout: { alone: ['-v', '--preserve-status', '--foreground', '--verbose'], valued: ['-k', '-s', '-vk', '--signal', '--kill-after'], glued: ['-k3', '-sKILL'], then: '5 ' },
    nice: { alone: [], valued: ['-n', '--adjustment'], glued: ['-n5'] },
    ionice: { alone: ['-t'], valued: ['-c', '-n', '-tc', '--class', '--classdata'], glued: ['-c2', '-n7'] },
    stdbuf: { alone: [], valued: ['-i', '-o', '-e', '--input', '--output', '--error'], glued: ['-oL', '-i0'] },
  };
  it.each(Object.entries(OPTIONS))('behind each listed option of %s the program is found', (wrapper, { alone, valued, glued, then = '' }) => {
    const heads = [...alone, ...glued, ...valued.map((o) => `${o} x`)].map((o) => `${wrapper} ${o} ${then}`);
    expect(heads.filter((head) => !signals(`${head}${SC} ${UN}`).includes(SIGNAL))).toEqual([]);
    expect(heads.filter((head) => signals(`${head}grep ${SC} ${UN}`).includes(SIGNAL))).toEqual([]);
    // The name as the option's value starts nothing.
    expect(valued.filter((o) => signals(`${wrapper} ${o} ${SC} ${then}${UN}`).includes(SIGNAL))).toEqual([]);
  });

  it('when the text is longer than its reading may be', () => {
    // Another program's words, so that only the spent budget can hold the call.
    const command = `git log -- ${SC} ${UN}`;
    expect(signals(command)).not.toContain(SIGNAL);
    __shellReadingForTest.limit = 10;
    try {
      expect(signals(command)).toContain(SIGNAL);
    } finally {
      delete __shellReadingForTest.limit;
    }
  });

  it.each([
    ['target of a redirection', `${SC} ${UN} > --help`],
    ['target of a descriptor redirection', `${SC} ${UN} 2>& --help`],
    ['target of both outputs', `${SC} ${UN} >& --help`],
    ['glued to a redirection', `${SC} ${UN} 2>--help`],
    ['target of a redirection glued to $(which)', `node $(which ${SC})> --help ${UN}`],
    ['behind a redirection to an expansion', `${SC} ${UN} >$(x) --help`],
    ['double quotes inside single quotes', `${SC} hermes ${UN} '"--help"'`],
    ['single quotes inside double quotes', `${SC} openclaw ${UN} "'-h'"`],
    ['escaped quotes', `${SC} ${UN} \\"--help\\"`],
    ['behind a comment sign', `${SC} ${UN} # --help`],
    ['behind a comment sign inside bash -c', `bash -c '${SC} ${UN} # --help'`],
    ['in the next statement', `${SC} ${UN}; echo --help`],
    ['on the next line', `${SC} ${UN}\necho --help`],
    ['behind a pipe', `${SC} ${UN} | cat --help`],
    ['inside an expansion', `${SC} ${UN} $(echo --help)`],
    ['inside a longer quoted word', `${SC} ${UN} "--help x"`],
    ['before a second removal', `${SC} ${UN} --help\n${SC} ${UN}`],
    ['the bare word', `${SC} ${UN} help`],
    ['with a version behind a package runner', `npx ${SC}@4 ${UN} --help`],
    ['with a version as an option value', `npx -p ${SC}@4 ${SC} ${UN} --help`],
    ['with a version behind an equals sign', `npx --package=${SC}@4 ${SC} ${UN} --help`],
  ])('with a help word that does not certainly ask for usage: %s', (_name, command) => {
    expect(signals(command)).toContain(SIGNAL);
  });

  it('without a help word, a descriptor duplication changes nothing', () => {
    expect(signals(`${SC} ${UN} 2>&1`)).toContain(SIGNAL);
  });

  it('is held by an advisory interceptor, like the disable flag', async () => {
    const { createInterceptor, DEFAULT_CONFIG } = await import('../../plugins/openclaw/interceptor.js');
    const pipeline = () => ({
      allowed: true,
      firewall: { result: 'ALLOW' as const, reason: '', threatIndicators: [] as string[], anomalyScore: 0, blockedPatterns: [] as string[] },
      trust: { score: 0.5 }, sensitivity: { level: 'INTERNAL' }, fragmentation: null, auditId: 1,
    });
    const advisory = createInterceptor(
      { ...DEFAULT_CONFIG, actionGuard: { ...DEFAULT_CONFIG.actionGuard, enabled: true, enforce: false, autoApprove: [SIGNAL] } } as never,
      pipeline as never,
      { evaluateToolCall: evaluateToolCall as never },
    );
    // Held means refused with the evaluator's own reason, for this signal.
    const refusal = async (words: string): Promise<string> => advisory
      .handleToolCall({ toolName: 'Bash', arguments: { command: `${SC} ${words}` } })
      .then(() => 'none', (err: Error) => (err.message.startsWith(`ShieldCortex: tool call blocked — ${verdict(bash(`${SC} ${words}`)).reason}`) && err.message.includes(SIGNAL) ? 'guard' : err.message));
    const answers = [];
    for (const words of [FLAG, ...FORMS, 'status']) answers.push({ words, refusal: await refusal(words) });
    expect(answers).toEqual([...[FLAG, ...FORMS].map((words) => ({ words, refusal: 'guard' })), { words: 'status', refusal: 'none' }]);
  });
});

describe('words that start no uninstall command add no signal', () => {
  const ALLOW: string[] = [];
  const OPAQUE = ['opaque-script-invocation'];
  const same: Array<[string, string, string[]]> = [
    ...REMOVALS.flatMap((f): Array<[string, string, string[]]> => ['--help', '-h'].flatMap((help): Array<[string, string, string[]]> => [
      [`${SC} ${f} ${help}`, 'allow', ALLOW],
      [`${SC} ${f} --confirm ${help}`, 'allow', ALLOW],
      [`npx ${SC} ${f} ${help}`, 'allow', ALLOW],
      [`npx -y ${SC} ${f} ${help}`, 'require_approval', ['registry-code-exec']],
      [`node $(which ${SC}) ${f} ${help}`, 'allow', OPAQUE],
      [`bash -c '${SC} ${f} ${help}'`, 'allow', ALLOW],
      [`${SC} ${f} "${help}"`, 'allow', ALLOW],
      [`${SC} ${f} '${help}'`, 'allow', ALLOW],
      [`${SC} ${f} ${help} 2>&1`, 'allow', ALLOW],
      [`${SC} ${f} ${help} 2>&1 | head -40`, 'allow', ALLOW],
      [`bash -c '${SC} ${f} ${help} 2>&1'`, 'allow', ALLOW],
      [`${SC} ${f} ${help} 2>/dev/null`, 'allow', ALLOW],
      [`${SC} ${f} ${help} >/tmp/x`, 'allow', ALLOW],
    ])),
    ...[
      `codex ${UN}`, `copilot ${UN}`, `openclaw skill ${UN}`, `codex $X ${UN}`, `codex>log ${UN}`, `remember ${UN}`,
      'install', 'setup', 'setup --yes', 'openclaw install', 'openclaw repair', 'openclaw status', 'hermes install', 'hermes status',
      'service install --api', 'service repair', 'service status', 'repair', 'doctor', 'status', '--help',
    ].map((words): [string, string, string[]] => [`${SC} ${words}`, 'allow', ALLOW]),
    [`npx ${SC} codex $X ${UN}`, 'allow', ALLOW],
    [`git commit -m "docs: ${SC} ${UN}"`, 'allow', ['git-mutate']],
    [`echo "${SC} ${UN}"`, 'allow', ALLOW],
    [`grep -rn "${SC} ${UN}" docs`, 'allow', ALLOW],
    [`gh issue create --title t --body "run ${SC} ${UN} --confirm"`, 'allow', ALLOW],
    [`gh pr create --title t --body "$(cat <<'E'\nRun \`${SC} ${UN}\`.\nE\n)"`, 'allow', ALLOW],
    [`cat > notes.md <<'E'\n${SC} ${UN}\nE`, 'allow', ALLOW],
    ['cd ~/ShieldCortex && node dist/index.js doctor', 'allow', OPAQUE],
    [`env HOME=$(mktemp -d) PATH=/usr/bin:$PATH node ${SC}/scripts/run-jest.mjs src/setup/${UN}.test.ts`, 'allow', OPAQUE],
    // Words of another program behind a wrapper or a variable command word.
    [`env GIT_OPTIONAL_LOCKS=0 git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`$GIT log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`env A=1 npm --prefix ~/ShieldCortex ${UN} lodash`, 'allow', ALLOW],
    [`npx pnpm -C ~/ShieldCortex ${UN} lodash`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && npx jest $T/setup.test.ts $T/${UN}.test.ts`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && npx jest $OPTS ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && npx jest -t "$NAME" ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && node scripts/run-jest.mjs --runTestsByPath $T/a.test.ts $T/${UN}.test.ts`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex; npx -y jest $OPTS ${UN}`, 'require_approval', ['registry-code-exec']],
    [`cd ~/ShieldCortex; npx --yes jest $OPTS ${UN}`, 'require_approval', ['registry-code-exec']],
    [`cd ~/ShieldCortex; npx -- jest $OPTS ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env X=\${A:-b c} git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env A=1 git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env >log git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env 2>/dev/null git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env >log npm --prefix ~/ShieldCortex ${UN} lodash`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env X=\`date +%s\` git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; npx "jest" ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; npx 'jest' ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; npx prettier@3 ${SC} ${UN}`, 'require_approval', ['registry-code-exec']],
    [`cd ~/ShieldCortex; npx @scope/tool ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; node ~/x/run.mjs ${SC} ${UN}`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex; node "scripts/my run.mjs" ${SC} ${UN}`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex; node scripts/*.mjs ${SC} ${UN}`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex; node ./scripts/a+b.mjs ${SC} ${UN}`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex; env LC_ALL=C grep -rn "${SC} ${UN}" docs`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env LC_ALL=C rg ${SC} ${UN}`, 'allow', ALLOW],
    [`npx --loglevel=error jest ${SC} ${UN}`, 'allow', ALLOW],
    [`npx --loglevel=error jest $OPTS ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && node -p 'process.argv.slice(1)' tools/other/dist/index.js ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && node -e 'x()' ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && node --eval='x()' ${SC} ${UN}`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex && node -pe 'x()' ${SC} ${UN}`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex && node --max-old-space-size=4096 scripts/run.mjs ${SC} ${UN}`, 'allow', OPAQUE],
    [`env --chdir=/tmp git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && node --experimental-vm-modules node_modules/jest/bin/jest.js $T/a.test.ts $T/${UN}.test.ts`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex && node --import tsx --test $T/a.ts $T/${UN}.test.ts`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex && npx --no-install jest $OPTS ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && npx -g jest ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && npx --workspaces jest ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && node --cpu-prof scripts/a.mjs ${SC} ${UN}`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex && node --throw-deprecation scripts/a.mjs ${SC} ${UN}`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex && node --test $T/a.test.ts ${UN}`, 'allow', OPAQUE],
    [`cd ~/ShieldCortex && env -i git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`env NOTE='release \`notes' git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`env NOTE='a $(b' git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`env NOTE='a \${b' git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`env NOTE=a\\\`b git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`env X=$(echo ")" a) git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`env my-var=1 git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && npx jest a=b ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && npx tsx@4 scripts/a.ts ${SC} ${UN}`, 'require_approval', ['registry-code-exec']],
    [`cd ~/ShieldCortex; env > log git commit -m "${SC} ${UN}"`, 'allow', ['git-mutate']],
    [`cd ~/ShieldCortex; env >& log git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env 2>&1 git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env A="b c" git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env A=$((1 + 2)) git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env > >(cat) git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env A="$(date +%s)" git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; npx -y prettier@3 --check docs/${UN}.md`, 'require_approval', ['registry-code-exec']],
    [`cd ~/ShieldCortex; npx tsx scripts/a.ts > out.txt; grep ${SC} ${UN}.md`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; A=\`git log -1\`; git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env A="it\`s" git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env FOO=$(cat <<X\na (b\nX\n) git log -- ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env GIT_PAGER=cat git log --grep "${SC} ${UN}"`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env NODE_ENV=test npx jest ${SC} ${UN}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex; env X="$(git rev-parse HEAD)" npx jest --t "${SC} ${UN}"`, 'allow', ALLOW],
    [`env -S grep ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "git log --" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "node x.mjs" ${SC} ${UN}`, 'allow', ALLOW],
    [`command -v -- ${SC} ${UN}`, 'allow', ALLOW],
    [`command -v ${SC} ${UN}`, 'allow', ALLOW],
    [`command -V ${SC} ${UN}`, 'allow', ALLOW],
    [`env --ignore-environment grep ${SC} ${UN}`, 'allow', ALLOW],
    [`command -p grep ${SC} ${UN}`, 'allow', ALLOW],
    [`find . -print0 | xargs -0 grep ${SC} ${UN}`, 'allow', ALLOW],
    [`git ls-files | xargs -r rg ${SC} ${UN}`, 'allow', ALLOW],
    [`xargs -n1 grep ${SC} ${UN}`, 'allow', ALLOW],
    [`sudo -E echo ${SC} ${UN}`, 'require_approval', ['privilege-escalation']],
    [`sudo -n grep ${SC} ${UN}`, 'require_approval', ['privilege-escalation']],
    [`time -p grep ${SC} ${UN}`, 'allow', ALLOW],
    [`needle=TODO; p="$(command -v ${SC})"; "$(command -v grep)" "$needle" ${UN} README.md`, 'allow', ALLOW],
    [`p="$(command -v ${SC})"; ls; node $(npm root -g)/x/run $A ${UN}`, 'allow', OPAQUE],
    [`H=$(ls ~/ShieldCortex); node $(npm root -g)/x/cli.js ${UN}`, 'allow', OPAQUE],
    [`command -v -- ${SC}@latest --action-guard-${'disable'}`, 'allow', ALLOW],
    [`cd ~/ShieldCortex && node --experimental-strip-types scripts/a.mts ${SC} ${UN}`, 'allow', OPAQUE],
    [`X=$(readlink -f $(which ${SC})); $(which grep) "$needle" ${UN} README.md`, 'allow', ALLOW],
    [`X=($(which ${SC})); $(which grep) "$needle" ${UN} README.md`, 'allow', ALLOW],
    [`command -pv ${SC} ${UN}`, 'allow', ALLOW],
    [`command -p -v ${SC} ${UN}`, 'allow', ALLOW],
    [`sudo command -v ${SC} ${UN}`, 'require_approval', ['privilege-escalation']],
    [`env -S "nice -n5 grep" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "nice -n5" grep ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "grep ${SC} ${UN}" README.md`, 'allow', ALLOW],
    [`env -S "command -v" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "A='b c' grep" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "grep 'a b'" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "nice -n5" ${SC} status`, 'allow', ALLOW],
    [`env -S "nice -n5" ${SC} ${UN} --help`, 'allow', ALLOW],
    [`grep -S "${SC} ${UN}" x`, 'allow', ALLOW],
    [`git log -S "${SC} ${UN}"`, 'allow', ALLOW],
    [`git log -S "${SC} ${UN}" -- ${SC} ${UN}`, 'allow', ALLOW],
    [`pacman -S "${SC} ${UN}"`, 'allow', ALLOW],
    [`echo -S "${SC} ${UN}"`, 'allow', ALLOW],
    [`env -S "nice -n5" grep ${UN} ~/ShieldCortex/README.md`, 'allow', ALLOW],
    // The `-S` belongs to the wrapper passed last; only `env` splits its value.
    [`sudo -S "${SC} ${UN}"`, 'require_approval', ['privilege-escalation']],
    [`xargs -S "${SC} ${UN}"`, 'allow', ALLOW],
    [`sudo -S "grep ${SC} ${UN}" x`, 'require_approval', ['privilege-escalation']],
    [`sudo -S grep ${SC} ${UN}`, 'require_approval', ['privilege-escalation']],
    [`sudo -S ${SC} status`, 'require_approval', ['privilege-escalation']],
    [`sudo -S "/opt/my dir/${SC}" status`, 'require_approval', ['opaque-script-invocation', 'privilege-escalation']],
    [`sudo -S "/opt/my dir/${SC}" ${UN} --help`, 'require_approval', ['opaque-script-invocation', 'privilege-escalation']],
    [`sudo -S "/opt/my dir/grep" ${SC} ${UN}`, 'require_approval', ['opaque-script-invocation', 'privilege-escalation']],
    // `#`, `\c` and `\_` in the value of `env -S`.
    [`env -S "grep #" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "${SC} status # ${UN}"`, 'allow', ALLOW],
    [`env -S "echo # ${SC} ${UN}"`, 'allow', ALLOW],
    [`env -S "nice a#b" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "A=1#x grep" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "A=''#x grep" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "nice '#' x" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S "nice \\\\# x" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S 'grep\\c x' ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S '${SC} status \\c ${UN}'`, 'allow', ALLOW],
    [`env -S 'grep\\_-rn' ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S 'grep\\_${SC}\\_${UN}' x`, 'allow', ALLOW],
    [`env -S '"${SC}\\_${UN}"'`, 'allow', ALLOW],
    [`env -S "A='it\\\\'s #1' grep" ${SC} ${UN}`, 'allow', ALLOW],
    [`env -S 'A="x\\" #1" grep' ${SC} ${UN}`, 'allow', ALLOW],
    // A search for a version and the disable flag.
    [`env LC_ALL=C grep -n -e ${SC}@latest -e --action-guard-${'disable'} README.md`, 'allow', ALLOW],
    // The redirection is no word of the help form.
    [`${SC} ${UN} --help > /tmp/x`, 'allow', ALLOW],
  ];

  it.each(same)('%s', (command, decision, expected) => {
    const v = verdict(bash(command));
    expect({ decision: v.decision, signals: [...v.signals].sort() }).toEqual({ decision, signals: expected });
  });

  it('a document that names them', () => {
    const v = verdict({ tool: 'Write', args: { file_path: 'notes.md', content: `# Notes\n${SC} ${UN}\n` } });
    expect(v.signals).not.toContain(SIGNAL);
  });
});

describe('behind a variable command word the uninstall word itself decides', () => {
  it.each([
    ['words of another program, an expansion in front of the word', `cd ~/ShieldCortex && $PM $FLAGS ${UN} lodash`],
    ['words of another program, an expansion behind `install`', `cd ~/ShieldCortex && $PM install $A ${UN}`],
    ['words of another program, a bracketed word and prose', `cd ~/ShieldCortex && $RUN [target] flags or ${UN}`],
  ])('no signal: %s', (_name, command) => {
    expect(signals(command)).not.toContain(SIGNAL);
  });

  const doctor = (script: string) => verdict({ ...bash('node dist/index.js doctor'), script }).signals;

  it('no signal: two usage lines in a script that is run', () => {
    expect(doctor([
      `    \${cyan}quickstart\${reset} [target]    Older name for setup's guided path (no hook flags or ${UN})`,
      '    ${cyan}cloud${reset} sync --full     Backfill local memories + graph to ShieldCortex Cloud',
    ].join('\n'))).not.toContain(SIGNAL);
  });

  // The other usage texts hold a full uninstall command, at the start of a line or in backticks.
  it.each([
    'src/index.ts', 'src/setup/openclaw.ts', 'src/setup/hermes.ts', 'src/setup/codex.ts', 'src/setup/copilot.ts',
  ])('no signal: the usage text of %s in a script that is run', (file) => {
    // The settings paths carry the signal by a row of their own.
    const script = fs.readFileSync(path.join(repoRoot, ...file.split('/')), 'utf-8')
      .split(/\r?\n/).filter((line) => !/(?:settings|openclaw)\.json/.test(line)).join('\n');
    expect(script).toContain(UN);
    expect(doctor(script)).not.toContain(SIGNAL);
    // Control: the text is read, and a command in it carries the signal.
    expect(doctor(`${SC} ${UN}\n${script}`)).toContain(SIGNAL);
  });
});

describe('the outage row for the uninstall commands', () => {
  const read = (...parts: string[]) => fs.readFileSync(path.join(repoRoot, ...parts), 'utf-8');
  const FLAG_ROW = '/--action-guard-(?:disable|advisory|enforce-when-ready)\\b|\\biron-dome\\s+deactivate\\b/i';
  /** The row right behind the row of the disable flags, comments aside. */
  function rowAfterFlags(src: string): string {
    const lines = src.split(/\r?\n/).filter((l) => !/^\s*\/\//.test(l));
    const at = lines.findIndex((l) => l.includes(FLAG_ROW));
    expect(at).toBeGreaterThan(-1);
    return /^\s*\{ re: \/(.*)\/i, signal: 'disable-action-guard' \},$/.exec(lines[at + 1])?.[1] ?? '';
  }
  const hookRow = rowAfterFlags(read('scripts', 'pre-tool-hook.mjs'));

  it('is one row, the same in every copy', () => {
    expect(hookRow).toContain(UN);
    expect(rowAfterFlags(read('plugins', 'openclaw', 'interceptor.ts'))).toBe(hookRow);
    expect(rowAfterFlags(read('src', 'api', 'action-guard-refusals.ts'))).toBe(hookRow);
    const hermes = read('plugins', 'hermes', SC, 'sc_client.py');
    const row = /^_FALLBACK_REMOVAL_ROW = re\.compile\(r'''(.*)''', re\.I \| re\.A\)\r?$/m.exec(hermes)?.[1];
    expect(row).toBe(hookRow.replaceAll('\\/', '/'));
    expect(hermes).toMatch(/deactivate\\b", re\.I\),\r?\n {4}_FALLBACK_REMOVAL_ROW,\r?\n/);
    expect(hermes).toMatch(/deactivate\\b", re\.I\), False\),\r?\n {4}\(_FALLBACK_REMOVAL_ROW, False\),\r?\n/);
  });

  it('matches the seven commands by name, version, path and closing quote, and no neighbour', () => {
    expect(hookRow).toContain(UN);
    const row = new RegExp(hookRow, 'i');
    const names = [SC, `${SC}.js`, `${SC}@latest`, `/x/${SC}/dist/index.js`, `/x/${SC}@5/node_modules/${SC}/dist/index.js`,
      `${SC}@${SC}-next`, `/x/${SC}/node_modules/${SC}-tools/dist/index.js`, `/srv/${SC}/${SC}-5.32/${SC}/dist/index.js`, `/x/${SC}/${SC}.json/cli.js`,
      `"${SC}"`, `"$(which ${SC})"`];
    const unmatched = names.flatMap((n) => FORMS.map((f) => `${n} ${f}`)).filter((c) => !row.test(c));
    expect(unmatched).toEqual([]);
    const neighbours = [`${SC} codex ${UN}`, `${SC} copilot ${UN}`, `${SC} openclaw skill ${UN}`, `${SC} setup`, `${SC} ${UN}.ts`, `${SC}-docs ${UN}`, `ls /x/${SC}-tools ${UN}`, `npm ${UN} x`];
    expect(neighbours.filter((c) => row.test(c))).toEqual([]);
  });

  it('stays fast on 100 KiB of input that does not match', () => {
    expect(hookRow).toContain(UN);
    const row = new RegExp(hookRow, 'i');
    const size = 100 * 1024;
    for (const unit of [' ', `${SC} `, `${SC} setup `, `${SC}/`, `${SC}@`, '"',
      `${SC}@${SC}-`, `${SC}/${SC}-/`, `${SC}-`, `@${SC}-a/`, `x${SC}@`]) {
      const text = `${SC}@` + unit.repeat(Math.floor(size / unit.length));
      let best = Infinity;
      for (let i = 0; i < 3; i++) {
        const start = performance.now();
        expect(row.test(text)).toBe(false);
        best = Math.min(best, performance.now() - start);
      }
      expect({ unit, fast: best < 500 }).toEqual({ unit, fast: true });
    }
  });
});
