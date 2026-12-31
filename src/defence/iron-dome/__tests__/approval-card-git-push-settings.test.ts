/**
 * The card for a call that writes a remote's push setting says what the call
 * does: it lets later pushes to that remote overwrite or delete branches. The
 * remote's name is shown only after the gate every target goes through. Next to
 * such a setting, a push or a delete that raises a signal is what the card is
 * about, and it keeps its own reason. A name the guard has on its record only
 * gets the reason of what raised it too.
 */
import { describe, it, expect } from '@jest/globals';
import { buildApprovalCard } from '../approval-card.js';
import { evaluateToolCall } from '../tool-action-guard.js';

const PUSH = ['pu', 'sh'].join('');
const MIRROR = ['mir', 'ror'].join('');
const BRANCH = ['branch', 'D'].join(' -');
const BOTH = 'overwrite or delete';
const LET = (where: string, sub: string, effect = BOTH) =>
  `${sub === 'clone' ? 'Clone a repository and l' : 'L'}et pushes to ${where} ${effect} branches (git ${sub})`;
const LATER = (effect = BOTH) => `lets later pushes ${effect} remote branches`;
const CAN = 'can overwrite or delete remote branches';
const PUSHES = 'pushes to a remote branch (may overwrite history)';
const DELETES = 'deletes a git branch';
const ROOT = 'runs with administrator (root) rights';
const ORIGIN = 'the "origin" remote';
const URL = 'https://example.com/a.git';
const MORE = ' (+1 more step)';
const CLONE = 'Contact another machine. Can\'t tell what the rest does';
const UNKNOWN = "Use git. Can't tell what the rest does: parts are only known when it runs";
const WHICH = "Use git. Can't tell which step is risky";

const built = (tool: string, input: Record<string, unknown>, signals: string[], extraSignals?: string[]) => {
  const { action, reason } = buildApprovalCard({ tool, input, signals, extraSignals, plane: 'claude-code', gitSystemConfig: [] });
  return { action, reason };
};
const cardFor = (tool: string, input: Record<string, unknown>) => {
  const { signals, extraSignals } = evaluateToolCall(tool, input);
  return built(tool, input, signals, extraSignals);
};
/** The card for names given by the caller. */
const given = (command: string, signals: string[], extraSignals?: string[]) => built('Bash', { command }, signals, extraSignals);
const card = (command: string) => cardFor('Bash', { command });

describe('the card for a push setting', () => {
  it.each([
    [`git config remote.origin.${PUSH} +a:b`, LET(ORIGIN, 'config', 'overwrite'), LATER('overwrite')],
    [`git config remote.origin.${PUSH} :b`, LET(ORIGIN, 'config', 'delete'), LATER('delete')],
    [`git config --global remote.up.${MIRROR} true`, LET('the "up" remote', 'config'), LATER()],
    [`git remote add --${MIRROR} m ../r.git`, LET('the "m" remote', 'remote'), LATER()],
    [`git config "remote.https://u:p4ssw0rd@example.com/a.git.${MIRROR}" true`, LET('a remote server', 'config'), LATER()],
    [`git config "remote.my fork.${MIRROR}" true`, LET('a remote server', 'config'), LATER()],
    [`cd r && git config remote.origin.${MIRROR} true`, `${LET(ORIGIN, 'config')}${MORE}`, LATER()],
    [`git add . && git config remote.origin.${MIRROR} true`, `${LET(ORIGIN, 'config')}${MORE}`, LATER()],
    [`git CONFIG remote.origin.${MIRROR} true`, LET(ORIGIN, 'config'), LATER()],
    [`git config \\\n  remote.origin.${MIRROR} true`, LET(ORIGIN, 'config'), LATER()],
    [`sudo git config remote.origin.${MIRROR} true`, `${LET(ORIGIN, 'config')}, as administrator (sudo)`, `${ROOT}; ${LATER()}`],
    // git clone.
    [`git clone -c remote.origin.${MIRROR}=true ${URL}`, LET(ORIGIN, 'clone'), LATER()],
    [`git clone -q --depth 1 -c remote.origin.${MIRROR}=true ${URL}`, LET(ORIGIN, 'clone'), LATER()],
    [`git clone -c remote.origin.${PUSH}=:b ${URL}`, LET(ORIGIN, 'clone', 'delete'), LATER('delete')],
    [`git clone --conf remote.up.${PUSH}=+a:b ${URL}`, LET('the "up" remote', 'clone', 'overwrite'), LATER('overwrite')],
    [`git CLONE --config=remote.up.${PUSH}=+a:b ${URL}`, LET('the "up" remote', 'clone', 'overwrite'), LATER('overwrite')],
    [`git clone -c "remote.https://u:p4ssw0rd@example.com/a.git.${MIRROR}=true" ${URL}`, LET('a remote server', 'clone'), LATER()],
    [`git clone -c core.x=y -c remote.origin.${MIRROR}=true ${URL}`, CLONE, LATER()],
    [`git clone -c remote.origin.${MIRROR}=true --template t ${URL}`, CLONE, LATER()],
    // A WHAT that can't name the step.
    [`git config remote.a.${MIRROR} true && git config remote.b.${PUSH} :x`, WHICH, LATER()],
    [`git config remote.a.${PUSH} +x && git config remote.b.${PUSH} :x`, WHICH, LATER()],
    [`git -c user.name=x config remote.origin.${MIRROR} true`, "Use git. Can't tell what the rest does", LATER()],
    [`git config remote.$R.${MIRROR} true`, UNKNOWN, LATER()],
    [`git remote add --${MIRROR}=${PUSH} $N ../r.git`, UNKNOWN, LATER()],
    [`bash -c 'git config remote.origin.${MIRROR} true'`, "Run a shell script (1 line). Can't tell what it does", LATER()],
    [`echo $(git config remote.origin.${PUSH} :b)`, "Run a shell command. Can't tell what it does: parts are only known when it runs", LATER('delete')],
  ])('%s', (command, action, reason) => {
    expect(card(command)).toEqual({ action, reason });
  });

  it.each([
    ['+a:b', 'overwrite'], ['+:', 'overwrite'], [':b', 'delete'], ['+:b', BOTH], ['$X', BOTH], ['+$X', BOTH], [':$B', BOTH],
  ])('names what the value %s does', (value, effect) => {
    expect(card(`git config remote.origin.${PUSH} ${value}`).reason).toBe(LATER(effect));
  });

  it('names the effect of all settings of a call together', () => {
    const set = (value: string) => `git config remote.origin.${PUSH} ${value}`;
    expect(card(`${set('+a')} && ${set('+b')}`)).toEqual({ action: `${LET(ORIGIN, 'config', 'overwrite')}${MORE}`, reason: LATER('overwrite') });
    expect(card(`${set('+a')} && ${set('+:b')}`)).toEqual({ action: `${LET(ORIGIN, 'config')}${MORE}`, reason: LATER() });
    expect(card(`git clone -c remote.origin.${PUSH}=+a -c remote.origin.${PUSH}=:b ${URL}`)).toEqual({ action: LET(ORIGIN, 'clone'), reason: LATER() });
  });
});

describe('the card for a push setting beside other steps', () => {
  const MIRRORED = `git config remote.origin.${MIRROR} true`;
  const DROP = `Delete a git branch: "x"${MORE}`;
  it.each([
    [`${MIRRORED} && git ${BRANCH} x`, DROP, `${DELETES}; ${LATER()}`],
    [`git ${BRANCH} x && ${MIRRORED}`, DROP, `${DELETES}; ${LATER()}`],
    [`git config remote.origin.${PUSH} :b && git ${BRANCH} x`, DROP, DELETES],
    [`git config remote.origin.${PUSH} :b && git ${PUSH} origin :c`, `Delete a branch on ${ORIGIN} (branch "c") (git ${PUSH} --delete)${MORE}`, DELETES],
    [`git ${PUSH} origin :c && git config remote.origin.${PUSH} :b`, `Delete a branch on ${ORIGIN} (branch "c") (git ${PUSH} --delete)${MORE}`, DELETES],
    [`${MIRRORED} && git ${PUSH} origin :b`, `Delete a branch on ${ORIGIN} (branch "b") (git ${PUSH} --delete)${MORE}`, `${DELETES}; ${LATER()}`],
    [`git clone -c remote.up.${PUSH}=:b ${URL}; git ${PUSH} --force origin main`, `Contact another machine, use git. Can't tell what the rest does`, `${PUSHES}; ${LATER('delete')}`],
    // An option of a push.
    [`git config remote.a.${PUSH} :b && git ${PUSH} --${MIRROR} up`, `Force-push to the "up" remote (git ${PUSH} --force)${MORE}`, `${PUSHES}; ${LATER('delete')}`],
    [`git ${PUSH} --prune origin && git ${BRANCH} x`, DROP, DELETES],
    // A setting in front of a push holds for that push.
    [`git -c remote.origin.${MIRROR}=true ${PUSH} origin`, "Contact another machine. Can't tell what the rest does", PUSHES],
    [`git --config-env=remote.origin.${PUSH}=V ${PUSH} origin`, "Contact another machine. Can't tell what the rest does", PUSHES],
    // A plain push raises nothing, so the setting is what the card is about.
    [`${MIRRORED} && git ${PUSH} origin main`, `${LET(ORIGIN, 'config')}${MORE}`, LATER()],
    [`${MIRRORED} && GIT ${PUSH} --force origin main`, "Use git and more. Can't tell what the rest does", PUSHES],
    // Text the card can't read.
    [`eval "git config remote.a.${MIRROR} true"`, "Run a shell command. Can't tell what it does: it runs another command", CAN],
    [`eval "git $X"; git config remote.a.${MIRROR} true`, "Use git and more. Can't tell what the rest does: it runs another command", CAN],
    [`sudo${' -c git'.repeat(9)} config remote.a.${MIRROR} true`, "Use git. Can't tell what the rest does", `${ROOT}; ${CAN}`],
    [`sudo${' -c git'.repeat(9)} ${PUSH} --force origin`, "Use git. Can't tell what the rest does", `${ROOT}; ${PUSHES}; ${CAN}`],
    [`sudo${' -u git'.repeat(9)} ${PUSH} --force origin`, "Run a shell command. Can't tell what it does", `${ROOT}; ${PUSHES}; ${CAN}`],
    [`git $V -D x; ${MIRRORED}`, UNKNOWN, `${DELETES}; ${CAN}`],
    [`git -c remote.origin.${MIRROR}=true ${PUSH.toUpperCase()} origin`, "Use git. Can't tell what the rest does", PUSHES],
    // Another reason beside a typed push.
    [`git ${PUSH} --force origin a && sudo systemctl stop x`, "Stop or restart a program, use git. Can't tell which step is risky", `${ROOT}; ${PUSHES}; stops a running program`],
    [`eval "git ${PUSH} --force"`, "Run a shell command. Can't tell what it does: it runs another command", `${PUSHES}; ${DELETES}`],
    [`git $V --force; git config remote.a.${PUSH} :b`, UNKNOWN, DELETES],
  ])('%s', (command, action, reason) => {
    expect(card(command)).toEqual({ action, reason });
  });

  it('the reason of a setting takes no room from the WHAT', () => {
    const drop = `git ${BRANCH} x`;
    const command = `echo $(${MIRRORED}; ${drop})`;
    const { action } = card(`echo $(${drop})`);
    expect(card(command)).toEqual({ action, reason: `${DELETES}; ${LATER()}` });
    // Also when the card is given both names as signals.
    expect(given(command, ['git-force-push', 'git-delete-branch'])).toEqual({ action, reason: `${LATER()}; ${DELETES}` });
  });

  it('says a reason once when a signal and a name on the record share it', () => {
    const command = `git config remote.origin.${PUSH} :b; ${MIRRORED}`;
    expect(given(command, ['git-force-push'], ['git-delete-branch']).reason).toBe(LATER());
    expect(given(command, ['git-force-push'], ['force-push']).reason).toBe(LATER());
  });

  /** The name of the setting or the option is on the record of these calls. */
  const SUDO = ', as administrator (sudo)';
  it.each([
    [`sudo git config 2>&1 remote.origin.${MIRROR} true`, `${LET(ORIGIN, 'config')}${SUDO}`, `${ROOT}; ${LATER()}`],
    [`sudo git remote add 2>&1 --${MIRROR} m ../r.git`, `${LET('the "m" remote', 'remote')}${SUDO}`, `${ROOT}; ${LATER()}`],
    [`sudo git clone &>log -c remote.origin.${MIRROR}=true ${URL}`, `${LET(ORIGIN, 'clone')} and write to "log"${SUDO}`, `${ROOT}; ${LATER()}`],
    [`git ${BRANCH} x; git config 2>&1 remote.origin.${MIRROR} true`, DROP, `${DELETES}; ${LATER()}`],
    [`git ${PUSH} --force origin a; git config 2>&1 remote.origin.${PUSH} :b`, `Force-push to ${ORIGIN} (branch "a") (git ${PUSH} --force)${MORE}`, `${PUSHES}; ${LATER('delete')}`],
    [`sudo git ${PUSH} --${MIRROR} origin`, `Force-push to ${ORIGIN} (git ${PUSH} --force)${SUDO}`, `${ROOT}; ${PUSHES}`],
    [`sudo git ${PUSH} --prune origin`, `May delete branches on ${ORIGIN} (git ${PUSH} --prune)${SUDO}`, `${ROOT}; ${DELETES}`],
    [`sudo git remote add --${MIRROR} m ../r.git`, `${LET('the "m" remote', 'remote')}${SUDO}`, `${ROOT}; ${LATER()}`],
    [`sudo git config remote.origin.${PUSH} :b`, `${LET(ORIGIN, 'config', 'delete')}${SUDO}`, `${ROOT}; ${LATER('delete')}`],
    [`sudo systemctl stop x; git ${PUSH} --${MIRROR} origin`, `Stop the service: "x"${SUDO}${MORE}`, `${ROOT}; stops a running program; ${PUSHES}`],
    [`git ${PUSH} --${MIRROR} origin; sudo ls /root`, `Run ls (other details not shown)${SUDO}${MORE}`, `${ROOT}; ${PUSHES}`],
    [`git config remote.o.${PUSH} :b; git ${PUSH} --force origin`, `Force-push to ${ORIGIN} (git ${PUSH} --force)${MORE}`, `${PUSHES}; ${LATER('delete')}`],
    [`git ${PUSH} origin :a; git config remote.o.${MIRROR} true`, `Delete a branch on ${ORIGIN} (branch "a") (git ${PUSH} --delete)${MORE}`, `${DELETES}; ${LATER()}`],
    [`git ${PUSH} --force --prune origin`, `Force-push to ${ORIGIN} and may delete branches there`, `${PUSHES}; ${DELETES}`],
    [`eval "git config remote.a.${MIRROR} true"; sudo ls`, "Read or list files and more. Can't tell what the rest does: it runs another command", `${ROOT}; ${CAN}`],
  ])('words the record by what raised it: %s', (command, action, reason) => {
    expect(evaluateToolCall('Bash', { command }).extraSignals ?? []).toHaveLength(1);
    expect(card(command)).toEqual({ action, reason });
  });

  it('a call that writes no push setting keeps its card', () => {
    expect(card('git config remote.origin.url x').action).toBe('Change the git repository (git config)');
    expect(card(`git ${PUSH} --force origin main`)).toEqual({
      action: `Force-push to ${ORIGIN} (branch "main") (git ${PUSH} --force)`,
      reason: PUSHES,
    });
  });
});

describe('the card for a push setting in written text', () => {
  const RISKY = 'writes a file containing a risky command';
  const file_path = '/home/u/r/setup.sh';
  it.each([
    [`git config remote.origin.${MIRROR} true`, `${RISKY}; ${LATER()}`],
    [`git ${PUSH} --force origin main`, `${RISKY}; ${PUSHES}`],
    [`git config remote.origin.${PUSH} :b\ngit ${PUSH} --force origin main`, `${RISKY}; ${PUSHES}; ${LATER('delete')}`],
  ])('%s', (text, reason) => {
    expect(cardFor('Write', { file_path, content: `#!/bin/sh\n${text}\n` })).toEqual({ action: `Write a file: "${file_path}"`, reason });
    expect(cardFor('Edit', { file_path, old_string: 'x', new_string: text })).toEqual({ action: `Change a file: "${file_path}"`, reason });
  });
});
