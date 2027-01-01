/**
 * ShieldCortex — plain-English approval cards (#648).
 *
 * An approval card is a DECISION request: the owner is asked, on a phone, to
 * allow or refuse one held tool call. Until #648 the card inherited the
 * surface built for after-the-fact alerts — `Bash: [redacted action surface;
 * command not persisted …] fields=command`, `Tripped: touch-sensitive-path
 * (dangerous)` — and an approval the approver cannot evaluate is not a
 * control: it is tapped through, or the guard gets switched off.
 *
 * This module builds the three lines a non-technical owner needs to answer in
 * a few seconds:
 *
 *   1. WHAT  — a plain sentence built from derived facts (a verb class plus the
 *              specific target: a path, host, process or package name). Never
 *              the raw command. A target that looks like a credential is shown
 *              as `(withheld: looks like a secret)`; when no target can be
 *              derived the line says so instead of guessing.
 *   2. WHY   — every guard signal id mapped to a short phrase in ONE table
 *              (`SIGNAL_PHRASES`); an unknown id falls back to the id itself.
 *   3. WHO   — the agent, the box and the session.
 *
 * Scope, and the constraint that does NOT move: `denials.jsonl` and the
 * values-free alert fields (`command`, `surface`, `text` — #284/#369/#517,
 * `safeActionGuardSurface` in operator-notify.ts) never carry this summary.
 * It rides on `OperatorNotification.card` / `ActionGuardOutcomeNotification
 * .card` to two readers only: the OpenClaw card channel and, since #815 A,
 * the webhook channel's versioned `card` block (webhook-notify-channel.ts),
 * which carries these three lines and never the raw command. Every target is
 * gated by `safeTarget` as a line is built; the webhook also puts each whole
 * line through `withholdSecretCardLine` before it is clipped or sent, so a
 * field that skipped the target gate cannot leave the box (#815 A review B1).
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readlinkSync, statSync } from 'node:fs';
import { homedir, hostname as osHostname } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { redactCredentials, scanForCredentials } from '../credential-leak/index.js';
import { CONNECTS, HOST_SPELLS, phoneCard, phoneTitle, safeAgentName, signalSeverity, worstCases, type Fact, type Finding, type PhoneCard } from './approval-card-phone.js';
import { copyToHost, goesElsewhere, onlySends, readerOperands, teePassesOn } from './host-sends.js';
import { BASE64_OPTIONS, CAT_OPTIONS, NC_OPTIONS, RSYNC_OPTIONS, SCP_OPTIONS, isFlag, parseOptions, sw, type OptionTable, type ParsedArgs } from './program-options.js';
import { clonesWithPushSettingsOnly, fullCloneOptions, fullPushOptions, gitPushSettings, jointEffect, overwritesAndPrunes, prunesWithoutLease, readPush, type GitPushEffect, type GitPushSetting, type GitPushSignal } from './git-push-settings.js';
import { classifyFamily, evaluateToolCall, extractCommand, extractPath, extractUrl, judgeWithGitSources, normaliseToolName, sendsToNamedHost, type GitSignalSource } from './tool-action-guard.js';
import { exactSpecialContractName } from './tool-input-schema.js';

/** What the card shows in place of a target that looks like a credential. */
export const WITHHELD_SECRET = '(withheld: looks like a secret)';
/** A candidate too long to check is withheld before any pattern runs on it. */
export const WITHHELD_TOO_LONG = '(withheld: too long to check safely)';
/** A candidate carrying control, separator, bidi or zero-width characters. */
export const WITHHELD_UNUSUAL = '(withheld: unusual characters)';
/** The honest line when nothing safe can be said about the action. */
export const UNSUMMARISABLE_SHELL = 'Run a shell command (details withheld: could not summarise safely)';
/** The honest line when the step that tripped the guard cannot be singled out. */
export const UNATTRIBUTED_SHELL = 'Run several commands (the risky part could not be summarised)';
/** Appended when the parse cap cut the command short. */
export const COMMAND_TOO_LONG = '(command too long to summarise fully)';

/** Longest candidate any pattern in this module is run on. */
const MAX_TARGET_CHARS = 256;
/**
 * The characters that never reach a card, as character-class bodies. ONE
 * list for both card planes (#648 r3 R4): plugins/openclaw/interceptor.ts
 * carries the same strings, because the plugin is built with its own rootDir
 * and cannot import from src/ (TS6059); approval-card-648-r3-chars.test.ts
 * fails if the two copies differ by a single character.
 *
 * Line breaks (shown as a space): C0 and C1 controls, NEL U+0085 included,
 * and the Unicode line/paragraph separators (#648 r2 S9).
 */
export const CARD_LINE_BREAK_CLASS = '\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029';
/**
 * Hidden and look-alike characters (shown as `<U+XXXX>`): soft hyphen, Arabic
 * letter mark, Hangul and Mongolian fillers, zero-width marks, bidi
 * embeddings, overrides and isolates, the U+2060-206F invisible operators,
 * variation selectors, tag characters, the BOM, and quotes that look like `"`
 * (#648 r2 S9, r3 R4).
 */
export const CARD_HIDDEN_CHAR_CLASS = [
  '\\u00ad', '\\u061c', '\\u115f', '\\u1160', '\\u17b4', '\\u17b5', '\\u180e', '\\u200b-\\u200f', '\\u202a-\\u202e', '\\u2060-\\u206f',
  '\\u3164', '\\ufe00-\\ufe0f', '\\ufeff', '\\uffa0', '\\u{e0000}-\\u{e007f}', '\\u{e0100}-\\u{e01ef}',
  '\\u201c-\\u201f', '\\u2033', '\\u301d-\\u301f', '\\uff02',
].join('');
const UNUSUAL_CHARS = new RegExp(`[${CARD_LINE_BREAK_CLASS}${CARD_HIDDEN_CHAR_CLASS}]`, 'u');
const CARD_LINE_BREAKS_ALL = new RegExp(`[${CARD_LINE_BREAK_CLASS}]`, 'gu');
const CARD_HIDDEN_ALL = new RegExp(`[${CARD_HIDDEN_CHAR_CLASS}]`, 'gu');
const codePointLabel = (c: string) => `<U+${(c.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}>`;

/**
 * Every signal id the guard (and the planes around it) can put on a verdict,
 * in plain English. ONE table: both card planes read it, and a test pins that
 * every id the guard can emit has an entry. Phrases complete the sentence
 * "ShieldCortex stopped it because it …".
 */
export const SIGNAL_PHRASES: Readonly<Record<string, string>> = Object.freeze({
  // Sensitive files and the guard's own state.
  'touch-sensitive-path': 'touches a sensitive file (keys, passwords or credentials)',
  'credential-access': 'reads passwords or credentials',
  'touch-approval-store': "touches ShieldCortex's own approval records",
  'touch-decisions-ledger': 'touches the decisions ledger or action leases',
  'touch-guard-config': "changes ShieldCortex's own settings",
  'disable-action-guard': 'could switch off or weaken ShieldCortex',
  'modify-shell-startup': 'changes a file that runs every time a shell starts',
  // Data leaving the machine.
  'external-egress': 'sends data off this machine',
  'env-credential-egress': 'may send an environment credential to a URL not recognised as its service',
  'network-egress': 'sends data off this machine',
  'data-exfiltration': 'may copy data off this machine',
  'secret-egress': 'tries to send a secret or credential off this machine',
  'secret-egress-fold': 'tries to send a secret or credential off this machine',
  'reverse-shell': 'opens a shell that another machine can control',
  // Agent memory (SCN-010 PR B).
  'memory-directive': 'stores a standing instruction in agent memory',
  // Running programs and services.
  'stop-process-or-service': 'stops a running program',
  'service-restart': 'restarts a running service',
  'openclaw-process-mutate': 'controls a running command',
  'openclaw-process-inspect': 'looks inside a running command',
  'openclaw-process-unknown-action': "asks a running command to do something ShieldCortex doesn't recognise",
  'privilege-escalation': 'runs with administrator (root) rights',
  // Software installs.
  'install-package': 'installs software on this machine',
  'install-package-global': 'installs software for the whole machine',
  'local-package-install': 'installs packages into this project',
  'registry-code-exec': 'downloads a package and runs it straight away',
  'package-vetting': 'the package check found something to look at',
  'known-malicious-package': 'installs a package listed as malicious',
  // #889 phase 1: the KINDS of the package check's findings, as the webhook
  // card shows them (`describeVettingKinds`). These ids are card vocabulary,
  // not verdict signals: an `unchecked` lookup adds no signal on purpose (a
  // network blip must not change the verdict), yet the phone should still be
  // told the check did not finish. The package name, version and OSV id stay
  // on the interactive card; none of them has a phrase here.
  'package-advisory': 'installs a package version with a published security advisory',
  'package-new-version': 'installs a package version published only days ago',
  'package-install-hook': 'installs a package that runs scripts during install',
  'package-source-only': 'installs a package that runs its setup code during install',
  'package-check-unavailable': 'could not finish the package check',
  // Deleting and overwriting.
  'recursive-force-delete': 'deletes files permanently',
  'delete-root-or-home': 'deletes a whole home folder or disk',
  'delete-critical-path': 'deletes something the system depends on',
  'file-delete': 'deletes files',
  'recursive-find-delete': 'searches for files and deletes what it finds',
  'destroy-data-or-infra': 'destroys a database, cluster or cloud resource',
  'filesystem-destructive': 'can destroy files',
  'destructive-filesystem': 'can destroy files',
  'truncate-to-zero': 'empties a file',
  // The rule also matches any mention of `.bash_history`, not only a wipe.
  'wipe-history-or-logs': 'touches shell history or log files',
  'dd-overwrite': 'overwrites data in place',
  'move-or-copy': 'moves or copies files',
  'change-permissions': 'changes who can read or run files',
  'recursive-perms-on-root': 'changes permissions across the whole system',
  'recursive-perms-system-dir': 'changes permissions on a system folder',
  // Disks.
  'format-filesystem': 'erases a disk by reformatting it',
  'raw-disk-write': 'writes straight onto a disk, which can destroy its data',
  'redirect-to-block-device': 'writes straight onto a disk, which can destroy its data',
  'disk-partition-tool': 'changes disk partitions, which can destroy data',
  'shred-device': 'wipes a disk beyond recovery',
  'fork-bomb': 'could freeze the machine with endless copies of itself',
  // Downloaded or hidden code.
  'pipe-download-to-shell': 'downloads code from the internet and runs it straight away',
  'pipe-download-stdin-exec': 'downloads code from the internet and runs it straight away',
  'pipe-download-module-exec': 'downloads code from the internet and runs it straight away',
  'decode-pipe-to-shell': 'runs hidden (encoded) code',
  'opaque-script-invocation': "runs a script ShieldCortex can't read",
  'opaque-script': "runs a script ShieldCortex can't read",
  'script-check-time-limit': 'takes longer to check than ShieldCortex had time for',
  'opaque-command-substitution': "builds part of the command as it runs, so ShieldCortex can't see all of it",
  'untrusted-script': 'runs a script nobody has reviewed',
  'reviewed-script': 'runs a script on the reviewed list',
  'shell-injection': 'looks like a shell-injection attempt',
  'dangerous-shell': 'runs a risky shell command',
  'command-exec': 'runs a command',
  'exec-like': 'runs a command',
  'oversized-command': 'is too long for ShieldCortex to check fully',
  'command-evidence-unscannable': 'is too large or complex for ShieldCortex to check fully',
  'write-content-catastrophic': 'writes a file containing a destructive command',
  'write-content-dangerous': 'writes a file containing a risky command',
  'write-content-scanned': 'writes a script file',
  // Git.
  // A force flag or `+refspec` on a push: it MAY overwrite history; the
  // branch need not be shared, and `--force-with-lease` may refuse.
  'git-force-push': 'pushes to a remote branch (may overwrite history)',
  'force-push': 'pushes to a remote branch (may overwrite history)',
  'force-push-invocation': 'pushes to a remote branch (may overwrite history)',
  'git-delete-branch': 'deletes a git branch',
  'git-mutate': 'changes the git repository',
  // Scheduling, network and persistence.
  'modify-scheduler': 'changes scheduled jobs',
  'persistence-risk': 'sets something up to keep running or run again later on its own',
  'modify-network-firewall': 'changes firewall or network rules',
  // Tool input ShieldCortex could not fully read.
  'invalid-tool-input': "uses a tool in a way ShieldCortex doesn't recognise",
  'unknown-keys': "passes settings ShieldCortex doesn't recognise",
  'not-object': 'sends tool input in an unexpected shape',
  'nested-invalid': 'sends tool input in an unexpected shape',
  'type-coercion': 'sends tool input in an unexpected shape',
  'missing-handle': 'is missing the id of what it acts on',
  // Plane-level and policy reasons.
  'session-lease': 'clashes with work another agent holds a lease on',
  // The lease refusal rides beside `session-lease` as its verdict word.
  frozen: 'is blocked by a freeze in the decisions ledger',
  held: 'needs a lease another session already holds',
  unknown: 'could not confirm who holds the action lease',
  'fallback-scan': "was flagged by ShieldCortex's backup check (the main check was unavailable)",
  'approval-required': 'needs your approval by policy',
  'redacted-signal': 'matched another safety rule',
  'readiness-demoted': 'is the first call since ShieldCortex went watch-only',
  'readiness-promoted': 'is the first call since ShieldCortex began enforcing',
  'readiness-started': 'is the first call since ShieldCortex began watching here',
  'approval-round-trip-test': 'is a test card (nothing will run)',
});

const SIGNAL_ID_SHAPE = /^[a-z][a-z0-9-]{0,47}$/;

/** One signal id in plain English; an unknown id falls back to the id itself
 *  (shape-checked — a verdict's signals are guard vocabulary, never input). */
export function describeSignal(id: string): string {
  const key = String(id ?? '').trim();
  if (Object.prototype.hasOwnProperty.call(SIGNAL_PHRASES, key)) return SIGNAL_PHRASES[key];
  return SIGNAL_ID_SHAPE.test(key) ? key : 'matched another safety rule';
}

/**
 * What each signal needs the WHAT line to show (#648 r5 R1). ONE table beside
 * `SIGNAL_PHRASES`, pinned to cover every id by test: a shell WHAT that does
 * not show the class of every signal on the verdict goes generic.
 */
export type SignalClass =
  | 'send' | 'target' | 'change' | 'delete' | 'move' | 'perms' | 'stop' | 'install' | 'fetch-run'
  | 'git' | 'scheduler' | 'persist' | 'firewall' | 'disk' | 'script' | 'admin' | 'none';

export const SIGNAL_CLASSES: Readonly<Record<string, SignalClass>> = Object.freeze({
  'touch-sensitive-path': 'target',
  'credential-access': 'target',
  'touch-approval-store': 'target',
  'touch-decisions-ledger': 'target',
  'touch-guard-config': 'target',
  'disable-action-guard': 'target',
  'modify-shell-startup': 'target',
  'external-egress': 'send',
  'env-credential-egress': 'send',
  'network-egress': 'send',
  'data-exfiltration': 'send',
  // #1005: the WHAT must name where the shell is wired to; one that cannot goes generic.
  'reverse-shell': 'send',
  'secret-egress': 'send',
  'secret-egress-fold': 'send',
  'stop-process-or-service': 'stop',
  'service-restart': 'stop',
  'openclaw-process-mutate': 'none',
  'openclaw-process-inspect': 'none',
  'openclaw-process-unknown-action': 'none',
  'privilege-escalation': 'admin',
  'install-package': 'install',
  'install-package-global': 'install',
  'local-package-install': 'install',
  'registry-code-exec': 'install',
  'package-vetting': 'none',
  'known-malicious-package': 'install',
  'package-advisory': 'install',
  'package-new-version': 'install',
  'package-install-hook': 'install',
  'package-source-only': 'install',
  'package-check-unavailable': 'none',
  'recursive-force-delete': 'delete',
  'delete-root-or-home': 'delete',
  'delete-critical-path': 'delete',
  'file-delete': 'delete',
  'recursive-find-delete': 'delete',
  'destroy-data-or-infra': 'delete',
  'filesystem-destructive': 'change',
  'destructive-filesystem': 'change',
  'truncate-to-zero': 'change',
  'wipe-history-or-logs': 'target',
  'dd-overwrite': 'disk',
  'move-or-copy': 'move',
  'change-permissions': 'perms',
  'recursive-perms-on-root': 'perms',
  'recursive-perms-system-dir': 'perms',
  'format-filesystem': 'disk',
  'raw-disk-write': 'disk',
  'redirect-to-block-device': 'disk',
  'disk-partition-tool': 'disk',
  'shred-device': 'disk',
  'fork-bomb': 'none',
  'pipe-download-to-shell': 'fetch-run',
  'pipe-download-stdin-exec': 'fetch-run',
  'pipe-download-module-exec': 'fetch-run',
  'decode-pipe-to-shell': 'none',
  'opaque-script-invocation': 'script',
  'opaque-script': 'script',
  'script-check-time-limit': 'none',
  'opaque-command-substitution': 'none',
  'untrusted-script': 'script',
  'reviewed-script': 'script',
  'shell-injection': 'none',
  'dangerous-shell': 'none',
  'command-exec': 'none',
  'exec-like': 'none',
  'oversized-command': 'none',
  'command-evidence-unscannable': 'none',
  'write-content-catastrophic': 'target',
  'write-content-dangerous': 'target',
  'write-content-scanned': 'target',
  'git-force-push': 'git',
  'force-push': 'git',
  'force-push-invocation': 'git',
  'git-delete-branch': 'git',
  'git-mutate': 'git',
  'modify-scheduler': 'scheduler',
  'persistence-risk': 'persist',
  // SCN-010 PR B: a Write/Edit WHAT that names the memory file shows it; a memory-tool call goes generic.
  'memory-directive': 'persist',
  'modify-network-firewall': 'firewall',
  'invalid-tool-input': 'none',
  'unknown-keys': 'none',
  'not-object': 'none',
  'nested-invalid': 'none',
  'type-coercion': 'none',
  'missing-handle': 'none',
  'session-lease': 'none',
  frozen: 'none',
  held: 'none',
  unknown: 'none',
  'fallback-scan': 'none',
  'approval-required': 'none',
  'redacted-signal': 'none',
  'readiness-demoted': 'none',
  'readiness-promoted': 'none',
  'readiness-started': 'none',
  'approval-round-trip-test': 'none',
});

/** A signal's class; an id outside the table asks nothing of the WHAT. */
export function signalClass(id: string): SignalClass {
  return Object.hasOwn(SIGNAL_CLASSES, id) ? SIGNAL_CLASSES[id] : 'none';
}

/** Reasons that reassure rather than warn: listed last, dropped first. */
const REASSURING_SIGNALS = new Set([
  'reviewed-script', 'approval-required', 'readiness-demoted', 'readiness-promoted', 'readiness-started', 'approval-round-trip-test',
]);
const reasonRank = (id: string) => (signalClass(String(id).trim()) === 'send' ? 0 : REASSURING_SIGNALS.has(String(id).trim()) ? 2 : 1);

/** Between two reasons on the WHY line. No phrase contains it. */
export const REASON_SEPARATOR = '; ';

/** The WHY line's body (#648 r5 R1): EVERY distinct reason, never a count of
 *  hidden ones — data leaving the machine first, reassuring reasons last. */
export function describeSignals(signals: readonly string[] | undefined): string {
  const ids = (Array.isArray(signals) ? signals : []).map((s) => String(s ?? ''));
  const ordered = ids.map((id, i) => ({ id, i })).sort((a, b) => reasonRank(a.id) - reasonRank(b.id) || a.i - b.i);
  const phrases: string[] = [];
  for (const { id } of ordered) {
    const p = describeSignal(id);
    if (!phrases.includes(p)) phrases.push(p);
  }
  return phrases.length === 0 ? 'matched a safety rule' : phrases.join(REASON_SEPARATOR);
}

/** The WHY line's body with every name the guard found: the reasons of `signals`
 *  (`shown`, where the card words them itself), then those only `extraSignals` has,
 *  in the words of `describe`. */
export function describeFound(
  signals: readonly string[] | undefined,
  extraSignals: readonly string[] | undefined,
  shown: string = describeSignals(signals),
  describe: (signals: readonly string[]) => string = describeSignals,
): string {
  if (!Array.isArray(extraSignals) || extraSignals.length === 0) return shown;
  const own = Array.isArray(signals) && signals.length > 0 ? [describeSignals(signals), shown].flatMap((r) => r.split(REASON_SEPARATOR)) : [];
  const others = describe(extraSignals).split(REASON_SEPARATOR).filter((r) => !own.includes(r));
  return [...(own.length > 0 ? [shown] : []), ...others].join(REASON_SEPARATOR);
}

/**
 * Fit a WHY body into `max` characters by whole reasons, from the front: the
 * first reasons (data leaving the machine) stay whole, and the last ones (the
 * reassuring ones) give way first, marked `; …` — never a count. Only a first
 * reason longer than `max` is itself cut.
 */
export function fitReasons(reason: unknown, max: number): string {
  const one = flattenCardText(reason);
  if (one.length <= max) return one;
  const parts = one.split(REASON_SEPARATOR);
  const mark = `${REASON_SEPARATOR}…`;
  let shown = '';
  for (const p of parts) {
    const next = shown ? `${shown}${REASON_SEPARATOR}${p}` : p;
    if (next.length + mark.length > max) break;
    shown = next;
  }
  return shown ? `${shown}${mark}` : `${one.slice(0, Math.max(1, max - 1)).trimEnd()}…`;
}

// ── Targets: shown only after the credential redactor has passed them ──────────

const HOME = (() => {
  try { return homedir(); } catch { return ''; }
})();

/** Names that make `KEY=value` or `--flag value` a credential. Plain literal
 *  alternations, tested one maximal word at a time — never wrapped in an
 *  unbounded `[\w.-]*` on both sides (#648 r2 S2: that shape backtracked
 *  cubically on `token-token-…`). */
const SECRET_KEY_NAME = /token|secret|passw(?:or)?d|passwd|api[_-]?key|auth|credential|bearer|session[_-]?id|private[_-]?key/i;
const SECRET_FLAG_NAME = /token|secret|passw(?:or)?d|passwd|api[_-]?key|credential|private[_-]?key/i;
const ASSIGNS_VALUE = /\s*[=:]\s*\S/y;
const FOLLOWED_BY_VALUE = /\s+\S/y;
const URL_USERINFO = /[^/\s@]+@/y;
const OPAQUE_RUN = /[A-Za-z0-9+_-]{32,}/;
const KEBAB_WORDS = /^[a-z]+(?:-[a-z]+)+$/;

/**
 * Generic credential shapes the vendor-pattern redactor does not own. Linear
 * in the input: one pass over maximal `[\w.-]` words with sticky look-aheads,
 * one `indexOf` walk for URL userinfo, and a split for long opaque runs.
 */
export function looksSecretish(text: string): boolean {
  return namesSecret(text) || hasOpaqueRun(text);
}

/** The named shapes of `looksSecretish`: `KEY=value`, `--token <value>`, URL
 *  userinfo. Everything but the long-opaque-run heuristic. */
function namesSecret(text: string): boolean {
  const WORD = /[\w.-]+/g;
  for (let m = WORD.exec(text); m !== null; m = WORD.exec(text)) {
    const word = m[0];
    const end = m.index + word.length;
    // KEY=value / --token=value / KEY: value where the key names a secret.
    ASSIGNS_VALUE.lastIndex = end;
    if (SECRET_KEY_NAME.test(word) && ASSIGNS_VALUE.test(text)) return true;
    // The same names as a flag whose value is the next word: `--password <value>`.
    if (word.startsWith('-') && (m.index === 0 || /\s/.test(text[m.index - 1])) && SECRET_FLAG_NAME.test(word)) {
      FOLLOWED_BY_VALUE.lastIndex = end;
      if (FOLLOWED_BY_VALUE.test(text)) return true;
    }
  }
  // URL userinfo: scheme://user:pass@ or scheme://token@
  for (let at = text.indexOf('://'); at !== -1; at = text.indexOf('://', at + 3)) {
    if (at === 0 || !/[a-z0-9+.-]/i.test(text[at - 1])) continue;
    URL_USERINFO.lastIndex = at + 3;
    if (URL_USERINFO.test(text)) return true;
  }
  return false;
}

/** A long opaque run in any one segment of a path, host or argument. */
function hasOpaqueRun(text: string): boolean {
  for (const part of text.split(/[\/\\\s:@?&=#,;]+/)) {
    if (OPAQUE_RUN.test(part) && !KEBAB_WORDS.test(part)) return true;
  }
  return false;
}

/**
 * #815 A review B2: the vendor redactor, in every case. A card may show a
 * case-folded form of what was typed (a host is printed in lower case), and
 * folding defeats the case-sensitive vendor shapes: an AWS access-key id in
 * lower case matches nothing, yet upper-casing the card text gives it back
 * exactly. So the redactor reads the text as written AND upper- and
 * lower-cased; any reading that trips it makes the text credential-shaped.
 * (`looksSecretish` is case-blind already, apart from its lower-case kebab
 * exemption, which must not be widened, so it reads the text as written.)
 * Throws what the redactor throws; every caller withholds on a throw.
 */
function vendorShapeInAnyCase(text: string): boolean {
  for (const view of new Set([text, text.toUpperCase(), text.toLowerCase()])) {
    if (redactCredentials(view) !== view) return true;
  }
  return false;
}

/**
 * #815 A fold 4: the redactor's NAMED shapes only — vendor keys, JWTs,
 * private keys, connection strings, env-style assignments, split or whole —
 * in every case, as `vendorShapeInAnyCase` reads them, but without its
 * `high_entropy` net. The net is shape-blind (any 20+ character run of key
 * characters above 4.5 bits a character), so on text whose spaces were taken
 * out it reads prose: `Claude Code on <a macOS runner's generated name>`
 * became one high-entropy token, and the whole WHO line was withheld. Every
 * pattern match the redactor makes is reported as a finding of the pattern's
 * own type, so a finding other than `high_entropy` is exactly a named shape.
 * Throws what the redactor throws; every caller withholds on a throw.
 */
function namedShapeInAnyCase(text: string): boolean {
  for (const view of new Set([text, text.toUpperCase(), text.toLowerCase()])) {
    if (scanForCredentials(view).findings.some((f) => f.type !== 'high_entropy')) return true;
  }
  return false;
}

/** Whitespace other than the ASCII space (NBSP, U+3000, the U+2000 spaces,
 *  tabs …): a reader sees a word break and `flattenCardText` prints a plain
 *  space, but the shell does not split a word on it. */
const UNUSUAL_SPACE_ALL = /[^\S ]/gu;
/** Every space of any kind, plus the two zero-width ones `\s` leaves out. */
const ANY_SPACE_ALL = /[\s\u180e\u200b]/gu;
const nfkc = (text: string): string => text.normalize('NFKC');

/** #815 A review r5 (B4): rounds of `%XX` decoding read, so `%2541` is read
 *  as `%41` and then as `A`. Each round is one more reading; three is the cap. */
const PERCENT_DECODE_ROUNDS = 3;
const PERCENT_RUN = /(?:%[0-9A-Fa-f]{2})+/g;
const UTF8 = new TextDecoder('utf-8');

/**
 * #815 A review r5 (B4): the `%XX`-decoded readings of `text`, one per round
 * until a round changes nothing (at most `PERCENT_DECODE_ROUNDS`). A reader,
 * a browser or `decodeURIComponent` turns `%41KIA…` back into the key; the
 * recognisers did not. Tolerant by design: a `%` not followed by two hex
 * digits stays as written, and bytes that are not UTF-8 read as U+FFFD, so a
 * stray `%` (`100%-done`) is never on its own a reason to withhold a line.
 */
function percentDecodedReadings(text: string): string[] {
  const out: string[] = [];
  let current = text;
  for (let round = 0; round < PERCENT_DECODE_ROUNDS && current.includes('%'); round += 1) {
    const next = current.replace(PERCENT_RUN, (run) => UTF8.decode(Uint8Array.from(run.slice(1).split('%'), (hex) => parseInt(hex, 16))));
    if (next === current) break;
    out.push(next);
    current = next;
  }
  return out;
}

/**
 * #815 A review r4 — the class, not another spelling. Three rounds found a
 * tool-input-derived string that reached the card in a form no recogniser had
 * read: a remote name, a lower-cased host, a key split by NBSP or U+3000 or
 * typed full-width / math-bold. A recogniser sees one string; a reader, a
 * parser or a later transform (fold, flatten, clip) sees another. So a
 * credential is looked for in EVERY reading those would produce, before any
 * of them runs:
 *
 *   - as written, and NFKC-normalised (full-width and math-alphanumeric
 *     letters and digits read as ASCII, compatibility spaces as U+0020);
 *   - each with hidden, zero-width, soft-hyphen, bidi and line-break
 *     characters removed;
 *   - each of those with every non-ASCII space removed as well, and that
 *     NFKC-normalised again (NBSP becomes a plain space under NFKC, so the
 *     strip runs on the written text first);
 *   - and every one of those with ALL whitespace removed (`tight`);
 *   - review r5 (B4): every view above `%XX`-decoded, round by round
 *     (`percentDecodedReadings`), and each decoded text read again in all
 *     of the readings above. This is the ONE decoder: `safeHost` reads a
 *     percent-encoded host through it too, so the host and target paths
 *     cannot drift apart.
 *
 * The redactor's named shapes read every view in every case (review B2),
 * the tight ones included. The named generic shapes (`namesSecret`) read
 * every view but the tight ones. The two shape-blind heuristics — the
 * redactor's entropy net and the long-opaque-run rule — read the spaced views
 * only, and only when `heuristics` is on: prose with its spaces taken out IS
 * a long opaque, high-entropy run, so a tight view judged on them would
 * withhold every such sentence (fold 4: the WHO line of a macOS runner, whose
 * generated name joined `Claude Code on` into one high-entropy token).
 * Throws what the redactor throws; every caller withholds on a throw.
 *
 * Call sites: `safeTarget` (every target of every sentence: paths, hosts as
 * written, branches, remotes, ids), `commandCarriesSplitCredential` (the
 * whole command and its words joined, review r5), `safeHostname` (the WHO line's box name: named
 * shapes here, the entropy net per part), and `withholdSecretCardLine` (the
 * egress gate on every card line the webhook, and `boundedCard`, send off
 * the box).
 */
export function credentialInAnyReading(text: string, opts: { heuristics?: boolean } = {}): boolean {
  const heuristics = opts.heuristics ?? true;
  const spaced = new Set<string>();
  const read = (base: string) => {
    const joined = base.replace(CARD_HIDDEN_ALL, '').replace(CARD_LINE_BREAKS_ALL, '');
    const unspaced = joined.replace(UNUSUAL_SPACE_ALL, '');
    for (const view of [base, joined, unspaced, nfkc(unspaced)]) spaced.add(view);
  };
  for (const base of [text, nfkc(text)]) read(base);
  // Review r5 (B4): decoded after the hidden characters and the NFKC
  // mapping are taken out, so `%4<U+200B>1` and a full-width `%` decode too.
  for (const view of [...spaced]) {
    for (const decoded of percentDecodedReadings(view)) for (const base of [decoded, nfkc(decoded)]) read(base);
  }
  for (const view of spaced) {
    if (heuristics ? vendorShapeInAnyCase(view) : namedShapeInAnyCase(view)) return true;
    if (namesSecret(view)) return true;
    if (heuristics && hasOpaqueRun(view)) return true;
  }
  for (const view of spaced) {
    const tight = view.replace(ANY_SPACE_ALL, '');
    if (!spaced.has(tight) && namedShapeInAnyCase(tight)) return true;
  }
  return false;
}

/**
 * #815 A review r5 (B5): set by `describeShell`, for as long as it describes
 * a command `commandCarriesSplitCredential` flags; `safeTarget` then withholds
 * every target. Synchronous, and restored on the way out.
 */
let commandTargetsWithheld = false;

/**
 * #815 A review r5 (B5): a target read from this machine (a git config URL),
 * not from the command, is checked as before even while the command's own
 * targets are withheld.
 */
function notFromCommand<T>(read: () => T): T {
  const outer = commandTargetsWithheld;
  commandTargetsWithheld = false;
  try {
    return read();
  } finally {
    commandTargetsWithheld = outer;
  }
}

/**
 * #815 A review r5 (B5) — the whole command, before any operand is chosen.
 * A card shows ONE operand of a command (the branch, the path), and that
 * operand alone may be half of a key the shell split in two (`… origin
 * <first 20> <rest>`): every recogniser passes it, and the card shows half
 * the key. So the redactor's named shapes (`credentialInAnyReading`,
 * heuristics off) read the WHOLE command as typed, and its words joined by a
 * space (the tight reading joins them with nothing).
 *
 * A word that is credential-shaped on its own is withheld by `safeTarget`
 * wherever it is shown, so it explains a hit by itself: those words are
 * taken out, and the rest read again. Only a credential that still needs
 * more than one word flags the command, and then every target the command
 * supplies is withheld (`commandTargetsWithheld`) — not a partial. An
 * ordinary word beside a whole key (`git push --force <key> main`) is still
 * named. Throws what the redactor throws; the caller withholds on a throw.
 */
function commandCarriesSplitCredential(command: string, segments: readonly Segment[]): boolean {
  const named = (text: string) => credentialInAnyReading(text, { heuristics: false });
  const words = segments.flatMap((s) => [...s.words, ...s.reads, ...s.writes]);
  if (!named(command) && !named(words.join(' '))) return false;
  const whole = new Set(words.filter(named));
  let residue = command;
  for (const w of whole) residue = residue.split(w).join(' ');
  return named(words.filter((w) => !whole.has(w)).join(' ')) || named(residue);
}

function middleClip(text: string, max: number): string {
  if (text.length <= max) return text;
  const head = Math.ceil((max - 1) / 3);
  const tail = max - 1 - head;
  return `${text.slice(0, head)}…${text.slice(text.length - tail)}`;
}

/**
 * The ONE gate every target passes before it can reach a card. Order matters:
 * the length cap and the character check first, so no pattern ever runs on an
 * oversized or hostile candidate (#648 r2 S2, S9); then the credential redactor
 * (it owns the vendor shapes — AWS key ids, GitHub/Slack/Stripe tokens,
 * private-key blocks — read in every case, #815 A review B2), then the
 * generic shapes it does not own. Anything that trips any of them is withheld
 * whole; a target is never partially masked, because a half-shown secret is
 * still a disclosure. The checks read the target as given: a caller that
 * shows a transformed form (case-folded, cut down) checks the original first.
 *
 * Review r5 (B5): while a command whose words together carry a credential is
 * described (`commandTargetsWithheld`, set by `describeShell`), every target
 * is withheld, before any of the checks below: one operand of a split key
 * passes all of them, and is still half the key.
 */
export function safeTarget(raw: unknown, maxLen = 60): string {
  if (commandTargetsWithheld) return WITHHELD_SECRET;
  if (typeof raw !== 'string') return WITHHELD_SECRET;
  if (raw.length > MAX_TARGET_CHARS * 2) return WITHHELD_TOO_LONG;
  const text = raw.trim();
  if (!text) return WITHHELD_SECRET;
  if (text.length > MAX_TARGET_CHARS) return WITHHELD_TOO_LONG;
  if (UNUSUAL_CHARS.test(text)) return WITHHELD_UNUSUAL;
  try {
    // #815 A review r4: in every reading — NFKC, spaces of any kind and
    // hidden characters removed — so a sentence is never built around a
    // full-width or NBSP-split credential.
    if (credentialInAnyReading(text)) return WITHHELD_SECRET;
  } catch {
    return WITHHELD_SECRET;
  }
  let shown = text;
  if (HOME && HOME.length > 1 && (shown === HOME || shown.startsWith(`${HOME}/`))) shown = `~${shown.slice(HOME.length)}`;
  return middleClip(shown, maxLen);
}

const isWithheld = (shown: string) => shown.startsWith('(withheld');

/**
 * A target as the card prints it: through `safeTarget`, then in visible
 * quotes (#648 r2 S9), so a path that reads like prose — `notes. Why: routine`
 * — cannot pass for card text. A target with a quote of its own could close
 * the quotes early, so it is withheld instead.
 */
function quoted(raw: unknown, maxLen = 60): string {
  const shown = safeTarget(raw, maxLen);
  if (isWithheld(shown)) return shown;
  if (shown.includes('"')) return WITHHELD_UNUSUAL;
  return `"${shown}"`;
}

/**
 * A host name from a URL, `user@host` or `user@host:path`, or null: `host` as
 * the card shows it (lower case; for a URL, the parser's own reading), and
 * `written`, the same span exactly as it was typed (#815 A review B2). For a
 * URL that is the authority after `scheme://`, up to the first `/ ? # \`,
 * after the last `@`, without a port — where the parser reads the host.
 */
function hostParts(text: string): { host: string; written: string } | null {
  const t = String(text ?? '').trim();
  if (!t || t.length > MAX_TARGET_CHARS) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) {
    let host: string;
    try {
      host = new URL(t).hostname.toLowerCase();
    } catch {
      return null;
    }
    if (!host) return null;
    const authority = t.match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#\\]*)/i)?.[1] ?? '';
    const written = authority.slice(authority.lastIndexOf('@') + 1).replace(/:\d*$/, '');
    return { host, written };
  }
  const scp = t.match(/^(?:[^@\s/]+@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}|localhost|\d{1,3}(?:\.\d{1,3}){3}):/);
  if (scp) return { host: scp[1].toLowerCase(), written: scp[1] };
  const at = t.match(/^[^@\s/]+@([A-Za-z0-9.-]+)$/);
  if (at) return { host: at[1].toLowerCase(), written: at[1] };
  return null;
}

/** The host a destination names, as the card shows it, or null. */
function hostOf(text: string): string | null {
  return hostParts(text)?.host ?? null;
}

/**
 * The host only — never userinfo, path or query — after the target gate. A
 * URL carrying credentials in its userinfo (`https://user:pass@…`,
 * `https://<token>@…`) is withheld whole, host included. The path and query
 * are never shown, so only the host itself goes through the redactor.
 *
 * #815 A review B2: the shown host is a TRANSFORM of what was typed (lower
 * case; for a URL, the parser's reading), and a transform can defeat a
 * recogniser — a lower-cased AWS key id matched nothing and reached the card,
 * where upper-casing gave it back. So the host is checked as WRITTEN first,
 * in every reading of the parser's rewrites (percent-decoding, full-width or
 * ignored characters). Only then is the shown form checked (in every case)
 * and printed.
 */
function safeHost(text: string): string | null {
  const parts = hostParts(text);
  if (!parts || !/^[a-z0-9.-]{1,253}$/.test(parts.host)) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\/[^/\s@]+@/i.test(text) || /^[^@\s/]*:[^@\s/]*@/.test(text)) return WITHHELD_SECRET;
  // #815 A review r4 (N4): a rewrite beyond case is not withheld blindly.
  // `safeTarget` reads the written host in every reading the parser's
  // mapping produces — NFKC, ignored characters removed and (review r5, B4)
  // percent-decoded, by the one decoder every target uses. The shown host is
  // then checked itself, in every case, below.
  const asWritten = safeTarget(parts.written, MAX_TARGET_CHARS);
  if (isWithheld(asWritten)) return asWritten;
  return safeTarget(parts.host);
}

const SENSITIVE_PATH_RE =
  /(?:^|[\/~])\.ssh(?:\/|$)|authorized_keys|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\/etc\/(?:passwd|shadow|gshadow|sudoers)\b|\.aws\/|(?:^|\/)\.env(?:\.[\w.-]+)?$|\.gnupg|\.netrc|\.npmrc|\.pgpass|\.git-credentials|\.docker\/config\.json|\.kube\/config|\.shieldcortex(?:\/|$)/i;

/** Where a sensitive file lives, in fixed words. ONE list: the #648 sentence
 *  (`locationOf`) and the #815 A webhook template (`CARD_ACTION_TEMPLATES`)
 *  both read it. */
const CARD_PLACES = Object.freeze({
  ssh: 'in your SSH folder',
  aws: 'in your AWS folder',
  gpg: 'in your GPG keyring',
  shieldcortex: "in ShieldCortex's own folder",
  accounts: 'holding system accounts or passwords',
  secrets: 'of secret settings',
  logins: 'holding saved logins',
});
type CardPlace = keyof typeof CARD_PLACES;

/** Which of `CARD_PLACES` a path is in, or null. */
function placeOf(path: string): CardPlace | null {
  if (/(?:^|[\/~])\.ssh(?:\/|$)|authorized_keys|\bid_(?:rsa|dsa|ecdsa|ed25519)\b/i.test(path)) return 'ssh';
  if (/\.aws\//i.test(path)) return 'aws';
  if (/\.gnupg/i.test(path)) return 'gpg';
  if (/\.shieldcortex(?:\/|$)/i.test(path)) return 'shieldcortex';
  if (/\/etc\/(?:passwd|shadow|gshadow|sudoers)\b/i.test(path)) return 'accounts';
  if (/(?:^|\/)\.env(?:\.[\w.-]+)?$/i.test(path)) return 'secrets';
  if (/\.netrc|\.npmrc|\.pgpass|\.git-credentials|\.docker\/config\.json|\.kube\/config/i.test(path)) return 'logins';
  return null;
}

/** Where a sensitive path lives, for the WHAT line ("… in your SSH folder"). */
function locationOf(path: string): string {
  const place = placeOf(path);
  return place ? ` ${CARD_PLACES[place]}` : '';
}

// ── Shell parsing: just enough to find the verb and its target ──────────────

const MAX_COMMAND_CHARS = 8192;
/** A word longer than this keeps only its head and tail, so no pattern below
 *  ever runs on more than ~257 characters, and `safeTarget` withholds it. */
const MAX_WORD_CHARS = MAX_TARGET_CHARS;
/** A command of more steps than this is not summarised (#648 r3 R1). */
const MAX_STEPS = 64;

/**
 * The WHAT for any command outside the understood subset (#648 r3 R1). The
 * card is correct or generic, never confidently wrong: the WHY line still says
 * why the call was stopped, and the WHO line is unchanged.
 */
export const GENERIC_SHELL = "Run a complex shell command (couldn't summarise it safely)";

/** Every way a command can fall outside the understood subset. */
export type ShellDoubt =
  | 'ansi-c-quoting'
  | 'command-substitution'
  | 'process-substitution'
  | 'variable-expansion'
  | 'brace-expansion'
  | 'heredoc-or-herestring'
  | 'eval-or-source'
  | 'shell-syntax'
  | 'unsupported-redirect'
  | 'network-redirect'
  | 'exec-wrapper'
  | 'inline-code'
  | 'env-prefix'
  | 'git-repo-option'
  | 'git-config-override'
  | 'remote-shell'
  | 'unknown-option'
  | 'unknown-writer'
  | 'hidden-write'
  | 'uncovered-signal'
  | 'too-many-steps';

/**
 * #648 r3 R1 — what the shell summariser does NOT understand, as ONE list.
 *
 * A heuristic bash summariser is an arms race: every round of review found a
 * new way to make it name a harmless decoy. So instead of patching each one,
 * the summariser describes only a small understood subset, and anything on
 * this list makes the WHAT generic (`GENERIC_SHELL`). Git repository options
 * are the one exception: they can only falsify the remote's host, so they
 * drop the host and keep the rest. approval-card-648-r3-gate.test.ts holds a
 * sample for every id and fails if one is missing.
 */
export const OUTSIDE_UNDERSTOOD_SUBSET: Readonly<Record<ShellDoubt, { effect: 'generic' | 'drop-git-host'; what: string }>> = Object.freeze({
  'ansi-c-quoting': { effect: 'generic', what: "ANSI-C and locale quoting: $'…' and $\"…\"" },
  'command-substitution': { effect: 'generic', what: '$(…), $((…)) and backticks' },
  'process-substitution': { effect: 'generic', what: '<(…) and >(…)' },
  'variable-expansion': { effect: 'generic', what: '$VAR, ${…} and $1/$@/$! (only a leading $HOME is understood)' },
  'brace-expansion': { effect: 'generic', what: '{a,b} and {1..9}' },
  'heredoc-or-herestring': { effect: 'generic', what: '<<EOF heredocs and <<< here-strings' },
  'eval-or-source': { effect: 'generic', what: 'eval, source and ., and builtins that run stored code (alias, trap, hash, enable)' },
  'shell-syntax': { effect: 'generic', what: 'subshells, groups, functions, loops, conditionals, negation, unterminated quotes' },
  'unsupported-redirect': { effect: 'generic', what: 'a redirect with no target' },
  'network-redirect': {
    effect: 'generic',
    what: 'a redirect, dd of= or program output onto /dev/tcp/ or /dev/udp/ (a network socket, not a file), in any shape but `cat FILE > /dev/tcp/host/port`',
  },
  'exec-wrapper': {
    effect: 'generic',
    what: 'bash/sh -c, su -c, pkexec, env -S, xargs, find -exec/-execdir/-ok running anything but rm/shred/unlink, sudo -s/-i/-e, and other programs that run a command',
  },
  'inline-code': {
    effect: 'generic',
    what: 'an interpreter running inline code (-c, -e, -r, -p, -E, -Command, eval), reading code from stdin, or given an operand that is not a script path',
  },
  'env-prefix': { effect: 'generic', what: 'PATH, LD_*, DYLD_*, BASH_ENV, ENV, NODE_OPTIONS, PYTHONPATH, IFS and similar variables set for or before a command' },
  'git-repo-option': { effect: 'drop-git-host', what: 'git -C, --git-dir, --work-tree, GIT_DIR and the like, push --repo, or an earlier cd in the same command' },
  'git-config-override': { effect: 'generic', what: 'git -c, --config-env, --exec-path=, --upload-pack, --receive-pack, clone --config or --template' },
  'remote-shell': { effect: 'generic', what: "a command run elsewhere: ssh host 'cmd', nc -e, socat EXEC:, rsync -e, scp -S, systemctl -H" },
  'unknown-option': { effect: 'generic', what: 'an option the flag tables do not know (a long option may take a separate value)' },
  'unknown-writer': { effect: 'generic', what: 'a program that writes a file the card cannot name (time -o, find -fprint, sed w, less -o, curl -J)' },
  'hidden-write': { effect: 'generic', what: 'a write to a sensitive path that the summary does not name' },
  'uncovered-signal': { effect: 'generic', what: 'a signal on the verdict whose class (SIGNAL_CLASSES) the summary does not show, or that another part of the command raises' },
  'too-many-steps': { effect: 'generic', what: `more than ${MAX_STEPS} steps` },
});

/** A table lookup that ignores the prototype (#648 r3 R5): `constructor`,
 *  `toString` and `__proto__` are words a command can contain. */
function own<T>(table: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.hasOwn(table, key) ? table[key] : undefined;
}

interface Segment {
  words: string[];
  masks: string[]; // Each word, quoted and escaped characters masked; longer than the word where `$(` cut it.
  /** Files named by `>`, `>>`, `>|`, `&>`, `<>` and `>& file` in this segment. */
  writes: string[];
  /** A redirection takes its standard output away from a pipe behind it. */
  elsewhere: boolean;
  /** Files named by `<` in this segment. */
  reads: string[];
  /** The file its standard input is: of several `<` the last one, and none of another
   *  descriptor. Null: a copy of another descriptor. */
  stdin?: string | null;
  /** The segment's own text, as typed — what the guard is re-run on. */
  raw: string;
  /** Index of the pipeline (`a | b`) this segment belongs to. */
  pipeline: number;
}

interface ParsedShell {
  segments: Segment[];
  /** Each pipeline's own text, indexed like `Segment.pipeline`. */
  pipelines: string[];
  /** The command was longer than the parse cap. */
  truncated: boolean;
  /** Constructs met that the parser does not model (#648 r3 R1). */
  doubts: Set<ShellDoubt>;
}

const clipWord = (w: string) => (w.length > MAX_WORD_CHARS ? `${w.slice(0, 128)}…${w.slice(-128)}` : w);
const LEADING_HOME = /^(?:\$HOME|\$\{HOME\})(?![A-Za-z0-9_])/;

/**
 * Split a command line into simple commands (on unquoted `;`, `&`, `|`,
 * newlines) of decoded words, the way bash tokenises them: only space and tab
 * separate words, quotes are honoured, `#` starts a comment. Nothing is
 * expanded. Every construct the parser does not model is recorded as a doubt
 * AT THE POINT it is met — up to there the parse matches bash, and a single
 * doubt makes the card generic, so a desync after it cannot reach a card.
 */
function parseShell(command: string): ParsedShell {
  const text = command.slice(0, MAX_COMMAND_CHARS);
  const doubts = new Set<ShellDoubt>();
  const segments: Segment[] = [];
  const pipelines: string[] = [];
  let words: string[] = [];
  let masks: string[] = [];
  let writes: string[] = [];
  let reads: string[] = [];
  let word = '';
  // The word as typed with its quoted and escaped characters masked out:
  // brace expansion and fd numbers only count when they are unquoted.
  let mask = '';
  let inWord = false;
  let redirect: 'write' | 'read' | 'dup' | 'dup-in' | null = null;
  // The redirect under way is of standard output; one of them took it away.
  let ofStdout = false;
  let elsewhere = false;
  // The redirect under way is of standard input; the file that one of them gave it.
  let ofStdin = false;
  let stdin: string | null | undefined;
  let segStart = 0;
  let pipeStart = 0;
  let pipeline = 0;
  const add = (s: string, quotedText: boolean) => {
    word += s;
    mask += quotedText ? '_'.repeat(s.length) : s;
    inWord = true;
  };
  const endWord = () => {
    if (!inWord) return;
    if (/\{(?:[^{},.]|\.(?!\.))*(?:,|\.\.)[^{}]*\}/.test(mask)) doubts.add('brace-expansion');
    const w = clipWord(word);
    if (!redirect) masks.push(clipWord(mask));
    if ((redirect === 'write' || redirect === 'dup') && ofStdout) elsewhere = goesElsewhere(word, redirect === 'dup', elsewhere, false);
    if (ofStdin && (redirect === 'read' || redirect === 'dup-in')) stdin = redirect === 'read' ? w : null;
    if (redirect === 'write') writes.push(w);
    else if (redirect === 'read') reads.push(w);
    else if (redirect === 'dup') { if (!/^(?:\d+-?|-)$/.test(word)) writes.push(w); }
    else if (redirect !== 'dup-in') words.push(w);
    redirect = null;
    word = '';
    mask = '';
    inWord = false;
  };
  const endSegment = (end: number) => {
    endWord();
    if (redirect) doubts.add('unsupported-redirect');
    redirect = null;
    if (words.length > 0 || writes.length > 0 || reads.length > 0) {
      segments.push({ words, masks, writes, elsewhere, reads, stdin, raw: text.slice(segStart, end).trim(), pipeline });
    }
    words = [];
    masks = [];
    writes = [];
    elsewhere = false;
    reads = [];
    stdin = undefined;
    segStart = end + 1;
  };
  const endPipeline = (end: number) => {
    endSegment(end);
    if (segments.some((s) => s.pipeline === pipeline)) {
      pipelines[pipeline] = text.slice(pipeStart, end).trim();
      pipeline += 1;
    }
    pipeStart = end + 1;
  };
  /** `$` at `i`: what does it expand? Only a leading `$HOME` is understood. */
  const dollar = (i: number, inDouble: boolean, atWordStart: boolean) => {
    const next = text[i + 1] ?? '';
    if (next === '(') doubts.add('command-substitution');
    else if (!inDouble && (next === "'" || next === '"')) doubts.add('ansi-c-quoting');
    else if (next === '{' || /[A-Za-z0-9_@*#?$!-]/.test(next)) {
      if (!(atWordStart && LEADING_HOME.test(text.slice(i, i + 8)))) doubts.add('variable-expansion');
    }
  };
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'") {
      const close = text.indexOf("'", i + 1);
      if (close === -1) doubts.add('shell-syntax');
      const end = close === -1 ? text.length : close;
      add(text.slice(i + 1, end), true);
      i = end;
      continue;
    }
    if (ch === '"') {
      let part = '';
      let j = i + 1;
      for (; j < text.length && text[j] !== '"'; j += 1) {
        const c = text[j];
        if (c === '\\' && j + 1 < text.length && '"\\$`\n'.includes(text[j + 1])) {
          if (text[j + 1] !== '\n') part += text[j + 1];
          j += 1;
          continue;
        }
        if (c === '`') doubts.add('command-substitution');
        if (c === '$') dollar(j, true, !inWord && part === '');
        part += c;
      }
      if (j >= text.length) doubts.add('shell-syntax');
      add(part, true);
      i = j;
      continue;
    }
    if (ch === '\\') {
      if (i + 1 < text.length && text[i + 1] !== '\n') add(text[i + 1], true);
      i += 1;
      continue;
    }
    if (ch === '`') {
      doubts.add('command-substitution');
      add(ch, false);
      continue;
    }
    if (ch === '$') {
      dollar(i, false, !inWord);
      add(ch, false);
      continue;
    }
    if (ch === '#' && !inWord) {
      const nl = text.indexOf('\n', i);
      i = (nl === -1 ? text.length : nl) - 1;
      continue;
    }
    if (ch === ' ' || ch === '\t') {
      endWord();
      continue;
    }
    if (ch === '(' || ch === ')') {
      doubts.add('shell-syntax');
      // The word goes on after a simple `$(…)`: its mask keeps that end, or shows it is unknown. The limit keeps many of them cheap.
      if (ch === '(' && mask.endsWith('$')) mask += text.slice(i).match(/^\((?:[^()]|\([^()]*\))*\)((?:[^\s'"\\`;&|()<>]|\$\([^()]*\)){0,256})(?=[\s;&|)]|$)/)?.[1] ?? '(';
      endWord();
      continue;
    }
    if (ch === '\n' || ch === ';' || ch === '|' || ch === '&') {
      if (ch === '&' && text[i + 1] === '>') {
        // `&>` / `&>>`: stdout and stderr to a file.
        endWord();
        if (redirect) doubts.add('unsupported-redirect');
        i += text[i + 2] === '>' ? 2 : 1;
        redirect = 'write';
        ofStdout = true;
        continue;
      }
      if (ch === '|' && text[i + 1] === '&') {
        // `|&` pipes stderr too: still one pipeline.
        endSegment(i);
        i += 1;
        continue;
      }
      // A single `|` joins a pipeline; `||`, `;`, `&`, `&&` and newlines end one.
      if (ch === '|' && text[i + 1] !== '|' && text[i - 1] !== '|') endSegment(i);
      else endPipeline(i);
      continue;
    }
    if (ch === '>' || ch === '<') {
      // A bare fd number (`2>`) or `{fd}` before the operator is not a word.
      // Without a number `>` is of standard output, and `<>` of standard input.
      ofStdout = ch === '>';
      ofStdin = ch === '<';
      if (inWord && /^(?:\d+|\{[A-Za-z_][A-Za-z0-9_]*\})$/.test(mask)) {
        ofStdout = /^0*1$/.test(mask);
        ofStdin = /^0+$/.test(mask);
        word = '';
        mask = '';
        inWord = false;
      } else {
        endWord();
      }
      if (redirect) doubts.add('unsupported-redirect');
      const next = text[i + 1];
      if (next === '(') {
        doubts.add('process-substitution');
        redirect = null;
        continue;
      }
      if (ch === '<') {
        if (next === '<') {
          doubts.add('heredoc-or-herestring');
          i += text[i + 2] === '<' ? 2 : 1;
          redirect = 'read';
        } else if (next === '>') {
          i += 1;
          redirect = 'write';
        } else if (next === '&') {
          i += 1;
          redirect = 'dup-in';
        } else {
          redirect = 'read';
        }
        continue;
      }
      if (next === '>' || next === '|') {
        i += 1;
        redirect = 'write';
      } else if (next === '&') {
        i += 1;
        redirect = 'dup';
      } else {
        redirect = 'write';
      }
      continue;
    }
    add(ch, false);
  }
  endPipeline(text.length);
  return { segments, pipelines, truncated: command.length > MAX_COMMAND_CHARS, doubts };
}

/**
 * Folders whose programs are the system's own. A program named by a path
 * anywhere else (`./cat`, `/tmp/rm`, `~/bin/curl`) is NOT described by its
 * name (#648 r2 S4): a file called `cat` in /tmp can do anything.
 */
const SYSTEM_BIN_DIRS = new Set([
  '/bin', '/sbin', '/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin',
  '/opt/homebrew/bin', '/opt/homebrew/sbin', '/snap/bin',
]);
const isTrustedProgram = (argv0: string) => !argv0.includes('/') || SYSTEM_BIN_DIRS.has(dirname(argv0));

/**
 * A program's option table (`program-options.ts`): an option it does not know
 * can make the card generic (#648 r3 R1). `risky`: options that put the call
 * outside the understood subset, with the doubt they raise.
 */
interface ProgramOptions extends OptionTable {
  risky?: ReadonlyArray<readonly [RegExp, ShellDoubt]>;
}

const GREP_OPTIONS: ProgramOptions = {
  value: 'efmABCdD',
  valueLong: sw('regexp file max-count after-context before-context context include exclude exclude-dir exclude-from label binary-files devices directories group-separator'),
  boolLong: sw(`ignore-case no-ignore-case invert-match files-with-matches files-without-match count line-number recursive dereference-recursive
    fixed-strings extended-regexp perl-regexp basic-regexp word-regexp line-regexp with-filename no-filename only-matching no-messages text
    null-data byte-offset line-buffered color colour initial-tab no-group-separator`),
};
const CHMOD_OPTIONS: ProgramOptions = {
  valueLong: sw('reference from'),
  boolLong: sw('changes dereference no-dereference preserve-root no-preserve-root'),
};
const SUM_OPTIONS: ProgramOptions = { boolLong: sw('check binary text status strict tag ignore-missing warn') };
const SSH_OPTIONS: ProgramOptions = { value: 'BbcDEeFIiJLlmOopQRSWw' };
const JS_INSTALL_OPTIONS: ProgramOptions = {
  value: 'w',
  valueLong: sw('registry prefix cache tag workspace omit include install-strategy filter'),
  boolLong: sw(`save save-dev save-exact save-optional save-peer save-prod no-save global legacy-peer-deps ignore-scripts no-audit no-fund
    production prefer-offline frozen-lockfile dev exact pure-lockfile no-package-lock strict-peer-deps workspaces include-workspace-root
    no-optional prefer-dedupe`),
};
const PY_INSTALL_OPTIONS: ProgramOptions = {
  value: 'ritce',
  valueLong: sw('index-url extra-index-url target root prefix constraint requirement editable find-links trusted-host python only-binary no-binary platform'),
  boolLong: sw('upgrade user break-system-packages no-deps no-cache-dir force-reinstall pre no-build-isolation require-hashes system no-index ignore-installed'),
};
const BAT_OPTIONS: ProgramOptions = {
  value: 'lHrm',
  valueLong: sw('language highlight-line line-range map-syntax style paging theme tabs wrap color decorations italic-text terminal-width file-name diff-context'),
  boolLong: sw('plain number show-all list-themes list-languages no-config diff'),
};
const COPY_OPTIONS: ProgramOptions = {
  value: 'St',
  valueLong: sw('suffix target-directory'),
  boolLong: sw(`archive update backup no-target-directory preserve no-preserve parents link symbolic-link dereference no-dereference one-file-system
    strip-trailing-slashes sparse reflink remove-destination attributes-only copy-contents exchange no-copy`),
};

const HTTP_OPTIONS: ProgramOptions = { value: 'oa', valueLong: sw('output auth auth-type print pretty style verify cert cert-key timeout proxy'), boolLong: sw('follow check-status ignore-stdin offline json form multipart headers body all'), risky: [[/^(?:-d|--download|--continue|--session|--session-read-only)$/, 'unknown-writer']] };
const NPX_OPTIONS: ProgramOptions = { value: 'p', valueLong: sw('package'), boolLong: sw('yes no ignore-existing'), risky: [[/^(?:-c|--call)$/, 'exec-wrapper']] };

const PROGRAM_OPTIONS: Readonly<Record<string, ProgramOptions>> = {
  cat: CAT_OPTIONS,
  head: { value: 'nc', valueLong: sw('lines bytes') },
  tail: { value: 'ncs', valueLong: sw('lines bytes sleep-interval pid max-unchanged-stats'), boolLong: sw('follow retry') },
  less: {
    value: 'bhjkoOpPtTxyz',
    valueLong: sw('pattern tag tag-file tabs window shift max-back-scroll max-forw-scroll'),
    boolLong: sw('quit-if-one-screen RAW-CONTROL-CHARS raw-control-chars chop-long-lines LINE-NUMBERS line-numbers no-init ignore-case IGNORE-CASE squeeze-blank-lines follow-name'),
    risky: [[/^(?:-[oO]|--log-file|--LOG-FILE)$/, 'unknown-writer']],
  },
  bat: BAT_OPTIONS,
  batcat: BAT_OPTIONS,
  strings: { value: 'ntTe', valueLong: sw('bytes radix target encoding output-separator'), boolLong: sw('all print-file-name include-all-whitespace data') },
  xxd: { valueWords: sw('-l -len -s -seek -c -cols -g -groupsize -o -offset -n -name') },
  od: { value: 'ANjtwS', valueLong: sw('address-radix read-bytes skip-bytes format width strings endian'), boolLong: sw('output-duplicates traditional') },
  hexdump: { value: 'nsef', valueLong: sw('length skip format format-file') , boolLong: sw('canonical no-squeezing') },
  base64: {
    ...BASE64_OPTIONS,
    // macOS `-i FILE -o FILE` (GNU `-i` is a switch): which one runs is unknown.
    risky: [[/^(?:-[io]|--input|--output)$/, 'unknown-writer']],
  },
  nl: { value: 'bdfhilnsvw', valueLong: sw('body-numbering section-delimiter footer-numbering header-numbering line-increment join-blank-lines number-format number-separator starting-line-number number-width'), boolLong: sw('no-renumber') },
  wc: { valueLong: sw('files0-from'), boolLong: sw('lines words bytes chars max-line-length') },
  file: { value: 'mfeFP', valueLong: sw('magic-file files-from exclude separator parameter'), boolLong: sw('brief mime mime-type mime-encoding dereference no-dereference special-files uncompress keep-going no-pad print0 raw extension apple') },
  stat: { value: 'fc', valueLong: sw('format printf cached'), boolLong: sw('terse dereference file-system') },
  jq: {
    value: 'fL',
    valueLong: sw('from-file indent'),
    pairLong: sw('arg argjson slurpfile rawfile'),
    boolLong: sw('raw-output compact-output slurp null-input exit-status sort-keys tab join-output ascii-output raw-input seq stream color-output monochrome-output raw-output0 args jsonargs'),
  },
  yq: { value: 'pIo', valueLong: sw('input-format output-format indent expression from-file front-matter'), boolLong: sw('inplace null-input exit-status prettyPrint unwrapScalar no-doc colors no-colors') },
  md5sum: SUM_OPTIONS, sha1sum: SUM_OPTIONS, sha256sum: SUM_OPTIONS,
  sort: {
    value: 'ktoST',
    valueLong: sw('key field-separator output buffer-size temporary-directory parallel batch-size files0-from random-source sort'),
    boolLong: sw(`reverse numeric-sort unique human-numeric-sort general-numeric-sort version-sort random-sort ignore-case stable check merge
      dictionary-order ignore-leading-blanks month-sort ignore-nonprinting`),
    risky: [[/^--compress-program$/, 'exec-wrapper']],
  },
  uniq: { value: 'fsw', valueLong: sw('skip-fields skip-chars check-chars'), boolLong: sw('count repeated unique ignore-case all-repeated group') },
  cut: { value: 'dfbc', valueLong: sw('delimiter fields bytes characters output-delimiter'), boolLong: sw('complement only-delimited') },
  diff: {
    value: 'CUFILxXS',
    valueLong: sw('label ignore-matching-lines exclude exclude-from starting-file from-file to-file horizon-lines line-format tabsize width color palette'),
    boolLong: sw(`recursive brief new-file ignore-all-space ignore-space-change ignore-blank-lines ignore-case text side-by-side report-identical-files
      unified context expand-tabs initial-tab minimal suppress-common-lines strip-trailing-cr`),
  },
  cmp: { value: 'in', valueLong: sw('ignore-initial bytes'), boolLong: sw('print-bytes') },
  grep: GREP_OPTIONS, egrep: GREP_OPTIONS, fgrep: GREP_OPTIONS, ag: GREP_OPTIONS, ack: GREP_OPTIONS,
  rg: {
    value: 'efmABCgtTMjE',
    valueLong: sw(`regexp file max-count after-context before-context context glob iglob type type-not max-columns max-depth threads sort sortr
      encoding replace type-add type-clear colors color path-separator max-filesize ignore-file engine`),
    boolLong: sw(`hidden no-ignore follow files files-with-matches files-without-match count count-matches ignore-case smart-case case-sensitive
      fixed-strings word-regexp line-number no-line-number no-heading heading json vimgrep only-matching multiline pcre2 invert-match type-list
      search-zip no-messages text unrestricted no-ignore-vcs no-ignore-parent sort-files trim crlf passthru line-regexp with-filename no-filename
      column no-config stats`),
    risky: [[/^--pre$/, 'exec-wrapper']],
  },
  rm: { boolLong: sw('dir one-file-system no-preserve-root preserve-root') },
  shred: { value: 'ns', valueLong: sw('iterations size random-source'), boolLong: sw('remove exact zero') },
  rmdir: { boolLong: sw('parents ignore-fail-on-non-empty') },
  unlink: {},
  cp: COPY_OPTIONS,
  mv: COPY_OPTIONS,
  ln: { value: 'St', valueLong: sw('suffix target-directory'), boolLong: sw('backup symbolic logical physical relative no-dereference no-target-directory') },
  install: {
    value: 'gmoSt',
    valueLong: sw('group mode owner suffix target-directory'),
    boolLong: sw('backup directory compare preserve-timestamps strip no-target-directory preserve-context'),
    risky: [[/^--strip-program$/, 'exec-wrapper']],
  },
  chmod: CHMOD_OPTIONS, chown: CHMOD_OPTIONS, chgrp: CHMOD_OPTIONS,
  tee: { boolLong: sw('append ignore-interrupts output-error') },
  touch: { value: 'drt', valueLong: sw('date reference time'), boolLong: sw('no-create no-dereference') },
  truncate: { value: 'sro', valueLong: sw('size reference'), boolLong: sw('no-create io-blocks') },
  mkdir: { value: 'm', valueLong: sw('mode context'), boolLong: sw('parents') },
  sed: {
    value: 'efl',
    valueLong: sw('expression file line-length'),
    boolLong: sw('in-place regexp-extended separate null-data posix sandbox unbuffered follow-symlinks'),
  },
  curl: {
    value: 'ACDEFHKQTUXYbcdeiomrtuwxyz',
    valueLong: sw(`output data data-raw data-binary data-urlencode data-ascii json header user request user-agent referer cookie cookie-jar form
      form-string upload-file proxy proxy-user config max-time connect-timeout write-out range cert key cacert capath resolve retry retry-delay
      retry-max-time url oauth2-bearer dump-header trace trace-ascii stderr libcurl etag-save etag-compare hsts alt-svc output-dir continue-at
      limit-rate max-filesize interface local-port connect-to preproxy noproxy socks5 socks5-hostname socks4 socks4a time-cond variable
      aws-sigv4 ciphers cert-type key-type pass proto proto-redir dns-servers unix-socket abstract-unix-socket request-target url-query`),
    boolLong: sw(`location insecure show-error fail fail-with-body compressed head include progress-bar remote-name remote-name-all create-dirs
      globoff http1.0 http1.1 http2 http3 ipv4 ipv6 no-progress-meter get location-trusted tlsv1 tlsv1.2 tlsv1.3 ssl-reqd no-buffer raw
      path-as-is anyauth basic digest negotiate ntlm netrc netrc-optional retry-all-errors retry-connrefused fail-early no-keepalive
      tcp-nodelay disable styled-output no-styled-output show-headers`),
    // `-i` here is `--include`, a switch; it is listed with the value
    // letters only so the table stays one string — see `CURL_SWITCHES`.
    risky: [[/^(?:-[KJ]|--config|--remote-header-name|--output-dir)$/, 'unknown-writer']],
  },
  wget: {
    value: 'OoaPUeTtwlARDIXQi',
    valueLong: sw(`output-document output-file append-output directory-prefix header post-data post-file user-agent user password http-user
      http-password body-data body-file method timeout tries wait level accept reject domains include-directories exclude-directories quota
      limit-rate referer load-cookies save-cookies execute input-file base config`),
    boolLong: sw(`no-verbose continue no-check-certificate no-parent mirror timestamping spider server-response show-progress content-disposition
      convert-links page-requisites adjust-extension no-host-directories inet4-only inet6-only force-directories no-directories`),
    risky: [[/^(?:-[eiPx]|--execute|--input-file|--config|--directory-prefix|--force-directories|--save-cookies)$/, 'unknown-writer']],
  },
  http: HTTP_OPTIONS, https: HTTP_OPTIONS, xh: HTTP_OPTIONS,
  ssh: SSH_OPTIONS,
  mosh: SSH_OPTIONS,
  scp: { ...SCP_OPTIONS, risky: [[/^-[SF]$/, 'remote-shell']] },
  sftp: { value: 'BbcDFiloPRSs', risky: [[/^-[SFDs]$/, 'remote-shell']] },
  rsync: { ...RSYNC_OPTIONS, risky: [[/^(?:-[eM]|--rsh|--rsync-path|--remote-option)$/, 'remote-shell']] },
  nc: NC_OPTIONS, netcat: NC_OPTIONS,
  ncat: { ...NC_OPTIONS, risky: [[/^(?:-[ox]|--output|--hex-dump|--append-output)$/, 'unknown-writer']] },
  pkill: {
    value: 'sUuGgPtnF',
    valueLong: sw('signal older-than younger-than ns nslist uid euid group pgroup parent session terminal pidfile'),
    boolLong: sw('full exact newest oldest inverse count echo ignore-case list-name list-full logpidfile'),
  },
  killall: { value: 'sUuoyn', valueLong: sw('signal user older-than younger-than ns context'), boolLong: sw('exact ignore-case process-group regexp wait') },
  systemctl: {
    value: 'tpsHMn',
    valueLong: sw('type state property signal kill-whom root host machine lines output job-mode'),
    boolLong: sw('user system global now no-block runtime no-pager all full wait no-reload no-ask-password show-types failed'),
    risky: [[/^(?:-[HM]|--host|--machine)$/, 'remote-shell']],
  },
  npm: JS_INSTALL_OPTIONS, pnpm: JS_INSTALL_OPTIONS, yarn: JS_INSTALL_OPTIONS, bun: JS_INSTALL_OPTIONS,
  pip: PY_INSTALL_OPTIONS, pip3: PY_INSTALL_OPTIONS, pipx: PY_INSTALL_OPTIONS, uv: PY_INSTALL_OPTIONS,
  gem: { value: 'vsin', valueLong: sw('version source install-dir bindir'), boolLong: sw('user-install no-document no-ri no-rdoc conservative pre') },
  cargo: { valueLong: sw('git branch tag rev path root version features registry index target'), boolLong: sw('locked frozen offline all-features no-default-features') },
  'apt-get': { value: 'ot', valueLong: sw('target-release option'), boolLong: sw('yes assume-yes no-install-recommends install-suggests reinstall fix-missing allow-downgrades only-upgrade fix-broken download-only') },
  apt: { value: 'ot', valueLong: sw('target-release option'), boolLong: sw('yes assume-yes no-install-recommends install-suggests reinstall fix-missing allow-downgrades only-upgrade fix-broken download-only') },
  dnf: { valueLong: sw('enablerepo disablerepo setopt releasever installroot'), boolLong: sw('assumeyes nogpgcheck refresh best allowerasing skip-broken') },
  yum: { valueLong: sw('enablerepo disablerepo setopt releasever installroot'), boolLong: sw('assumeyes nogpgcheck refresh best allowerasing skip-broken') },
  apk: { value: 'Xt', valueLong: sw('repository virtual'), boolLong: sw('no-cache update-cache allow-untrusted') },
  brew: { boolLong: sw('cask formula HEAD fetch-HEAD build-from-source') },
  pacman: { valueLong: sw('overwrite'), boolLong: sw('noconfirm needed refresh sysupgrade asdeps asexplicit') },
  snap: { valueLong: sw('channel revision'), boolLong: sw('classic devmode dangerous edge beta candidate stable') },
  npx: NPX_OPTIONS, bunx: NPX_OPTIONS, pnpx: NPX_OPTIONS,
};

/** curl's `-i` is `--include`, a switch, though the letter is shared above. */
const CURL_SWITCHES = 'i';

/** Split `args` into operands and options by `prog`'s option table. */
function parseArgs(prog: string, args: string[], spec: ProgramOptions | undefined = own(PROGRAM_OPTIONS, prog)): ParsedArgs {
  return parseOptions(args, spec, prog === 'curl' ? CURL_SWITCHES : '');
}

/** The operands of `prog`: arguments that are neither options nor an option's value. */
const operands = (prog: string, args: string[]) => parseArgs(prog, args).operands;
/** The values given to any of `names` (`-o`, `--output`). */
const optionValues = (parsed: ParsedArgs, names: readonly string[]) => parsed.options.filter(([f]) => names.includes(f)).map(([, v]) => v);
const hasOption = (parsed: ParsedArgs, names: readonly string[]) => parsed.options.some(([f]) => names.includes(f));

// ── Wrappers: sudo, env, timeout … stripped to find the program they run ────

/** A wrapper's options (`ProgramOptions` shape, short and long), and which of
 *  them make the call one the card cannot follow. */
interface WrapperOptions {
  bool?: string;
  value?: string;
  /** Short letters that run a shell or editor, or otherwise leave the subset. */
  risky?: string;
  boolLong?: readonly string[];
  valueLong?: readonly string[];
  riskyLong?: readonly string[];
  riskyAs?: ShellDoubt;
  /** `nice -10`: a dash number is a switch. */
  numeric?: boolean;
}

const WRAPPERS: Readonly<Record<string, WrapperOptions>> = {
  sudo: {
    bool: 'AbEHkKnPSBNlvV',
    value: 'ugpCDhrtTUR',
    risky: 'sie',
    boolLong: sw('askpass background preserve-env set-home reset-timestamp remove-timestamp non-interactive preserve-groups stdin bell list validate'),
    valueLong: sw('user group prompt close-from chdir host role type command-timeout other-user chroot'),
    riskyLong: sw('shell login edit'),
  },
  doas: { bool: 'nL', value: 'uC', risky: 's' },
  env: { bool: 'i0v', value: 'uC', risky: 'S', boolLong: sw('ignore-environment null debug'), valueLong: sw('unset chdir'), riskyLong: sw('split-string') },
  nohup: {},
  time: { bool: 'pav', value: 'f', risky: 'o', riskyAs: 'unknown-writer', valueLong: sw('format'), boolLong: sw('portability append'), riskyLong: sw('output') },
  nice: { value: 'n', valueLong: sw('adjustment'), numeric: true },
  ionice: { bool: 't', value: 'cnpPu', boolLong: sw('ignore'), valueLong: sw('class classdata pid pgid uid') },
  timeout: { bool: 'v', value: 'sk', boolLong: sw('preserve-status foreground'), valueLong: sw('signal kill-after') },
  stdbuf: { value: 'ioe', valueLong: sw('input output error') },
  setsid: { bool: 'cfw', boolLong: sw('ctty fork wait') },
  command: { bool: 'pvV' },
  exec: { bool: 'cl', value: 'a' },
  builtin: {},
};

interface WrapperScan {
  end: number;
  values: Array<[string, string]>;
  doubts: ShellDoubt[];
}

/** Walk a wrapper's leading options, stopping at the first operand or after `--`. */
function scanWrapperOptions(args: string[], spec: WrapperOptions): WrapperScan {
  const values: Array<[string, string]> = [];
  const doubts: ShellDoubt[] = [];
  const risky = spec.riskyAs ?? 'exec-wrapper';
  let i = 0;
  for (; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--') { i += 1; break; }
    if (!isFlag(a)) break;
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq === -1 ? a.slice(2) : a.slice(2, eq);
      if (spec.riskyLong?.includes(name)) doubts.push(risky);
      if (spec.valueLong?.includes(name)) {
        if (eq === -1) { values.push([`--${name}`, args[i + 1] ?? '']); i += 1; } else values.push([`--${name}`, a.slice(eq + 1)]);
      } else if (!spec.boolLong?.includes(name) && !spec.riskyLong?.includes(name) && !['help', 'version'].includes(name)) {
        doubts.push('unknown-option');
      }
      continue;
    }
    if (spec.numeric && /^-\d+$/.test(a)) continue;
    for (let k = 1; k < a.length; k += 1) {
      const c = a[k];
      if (spec.risky?.includes(c)) doubts.push(risky);
      if (spec.value?.includes(c)) {
        const attached = a.slice(k + 1);
        if (attached) values.push([`-${c}`, attached]);
        else { values.push([`-${c}`, args[i + 1] ?? '']); i += 1; }
        break;
      }
      if (!spec.bool?.includes(c) && !spec.risky?.includes(c)) doubts.push('unknown-option');
    }
  }
  return { end: i, values, doubts };
}

const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*\+?=/;

interface Unwrapped {
  prog: string;
  argv0: string;
  args: string[];
  /** Run through sudo/doas: as root, or as another named user. */
  sudo: 'admin' | 'user' | null;
  /** `NAME=value` words set for (or, standing alone, before) the program. */
  assigns: string[];
  doubts: ShellDoubt[];
  /** A wrapper changed the working directory (`env -C`, `sudo -D`). */
  chdir: boolean;
  /** `sudo -R`: every path is inside another root. */
  rooted: boolean;
}

/** Strip env assignments and wrappers; returns the program and its arguments. */
function unwrap(seg: Segment): Unwrapped {
  const w = [...seg.words];
  let sudo: Unwrapped['sudo'] = null;
  const assigns: string[] = [];
  const doubts: ShellDoubt[] = [];
  let chdir = false;
  let rooted = false;
  for (let guard = 0; w.length > 0 && guard < 32; guard += 1) {
    const head = w[0];
    if (ASSIGNMENT.test(head)) { assigns.push(w.shift() as string); continue; }
    const name = basename(head);
    const spec = own(WRAPPERS, name);
    if (!spec || !isTrustedProgram(head)) break;
    w.shift();
    const scan = scanWrapperOptions(w, spec);
    doubts.push(...scan.doubts);
    w.splice(0, scan.end);
    if (name === 'sudo' || name === 'doas') {
      // `sudo --user root` and `sudo -u '#0'` are root; any other user is not.
      const user = scan.values.filter(([f]) => f === '-u' || f === '--user').map(([, v]) => v).pop();
      sudo = user === undefined || /^(?:root|#0)$/.test(user) ? 'admin' : 'user';
    }
    if (scan.values.some(([f]) => (name === 'env' && (f === '-C' || f === '--chdir')) || (name === 'sudo' && (f === '-D' || f === '--chdir')))) chdir = true;
    if (name === 'sudo' && scan.values.some(([f]) => f === '-R' || f === '--chroot')) rooted = true;
    if (name === 'env') while (w.length > 0 && ASSIGNMENT.test(w[0])) assigns.push(w.shift() as string);
    if (name === 'timeout' && w.length > 0 && /^\d+(?:\.\d+)?[smhd]?$/.test(w[0])) w.shift();
  }
  const argv0 = w[0] ?? '';
  return { prog: argv0 ? basename(argv0) : '', argv0, args: w.slice(1), sudo, assigns, doubts, chdir, rooted };
}

// ── What puts a step outside the understood subset ──────────────────────────

/** Words bash reads as syntax, not as a program. */
const RESERVED_WORDS = new Set(['if', 'then', 'else', 'elif', 'fi', 'for', 'while', 'until', 'do', 'done', 'case', 'esac', 'select', 'function', 'coproc', '{', '}', '!', '[[', ']]']);
/** Builtins that run code stored elsewhere or change what a name runs. */
const EVAL_LIKE = new Set(['eval', 'source', '.', 'alias', 'trap', 'hash', 'enable']);
/** Programs whose job is to run another command. */
const EXEC_WRAPPERS = new Set([
  'xargs', 'parallel', 'pkexec', 'watch', 'flock', 'chroot', 'nsenter', 'unshare', 'setpriv', 'script', 'busybox', 'toybox', 'strace', 'ltrace',
  'sg', 'newgrp', 'sshpass', 'firejail', 'torsocks', 'proxychains', 'proxychains4', 'xvfb-run', 'dbus-run-session', 'systemd-inhibit',
  'caffeinate', 'chrt', 'taskset', 'numactl', 'cpulimit', 'prlimit', 'faketime', 'fakeroot', 'gosu', 'su-exec', 'tini', 'dumb-init', 'entr',
  'ssh-agent', 'runcon', 'catchsegv', 'valgrind', 'gdb',
]);
/** `su`/`runuser` options that hand it a command or a shell. */
const SU_COMMAND = /^(?:-[A-Za-z]*[cs][A-Za-z]*|--(?:command|session-command|shell)(?:=.*)?)$/;
/** Variables that change which program runs or what it loads (#648 r3 R1). */
const RISKY_ENV = new RegExp(`^(?:${[
  'PATH', 'LD_\\w*', 'DYLD_\\w*', 'BASH_ENV', 'ENV', 'NODE_OPTIONS', 'NODE_PATH', 'PYTHON\\w*', 'PERL5\\w*', 'PERLLIB', 'RUBY\\w*', 'GEM_\\w*',
  'IFS', 'HOME', 'ZDOTDIR', 'SHELLOPTS', 'BASHOPTS', 'BASH_FUNC_\\S*', 'PS4', 'PROMPT_COMMAND', 'CDPATH', 'GLOBIGNORE', 'XDG_CONFIG_HOME',
  'SSH_\\w*', 'GIT_\\w+', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'CLASSPATH', 'LUA_\\w*', 'NPM_CONFIG_\\w*', 'npm_config_\\w*', 'PIP_\\w*',
  'CURL_HOME', 'WGETRC', 'EDITOR', 'VISUAL', 'PAGER', 'LESSOPEN', 'LESSCLOSE', 'SUDO_ASKPASS', 'SSH_ASKPASS',
].join('|')})$`);
/** GIT_* variables that only move the repository: the host is dropped. */
const GIT_REPO_ENV = /^GIT_(?:DIR|WORK_TREE|COMMON_DIR|INDEX_FILE|NAMESPACE|CEILING_DIRECTORIES|DISCOVERY_ACROSS_FILESYSTEM|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES)$/;
const DECLARERS = new Set(['export', 'declare', 'typeset', 'local', 'readonly']);
/** ssh options that run a local command. */
const SSH_RISKY_OPTION = /^(?:proxycommand|localcommand|permitlocalcommand|knownhostscommand|match|include)\b/i;

function envDoubt(assignment: string): ShellDoubt | null {
  const name = assignment.slice(0, assignment.search(/\+?=/));
  if (GIT_REPO_ENV.test(name)) return 'git-repo-option';
  return RISKY_ENV.test(name) ? 'env-prefix' : null;
}

const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'mksh', 'ash', 'fish']);
const INTERPRETERS = new Set([...SHELLS, 'python', 'python2', 'python3', 'node', 'nodejs', 'deno', 'ruby', 'perl', 'php', 'tsx', 'ts-node', 'pwsh', 'powershell', 'osascript', 'lua', 'Rscript']);

const PYTHON_OPTIONS: WrapperOptions = { bool: 'BbdEhIiOqsSuvVxP', value: 'WXm', risky: 'c', riskyAs: 'inline-code' };
const SHELL_OPTIONS: WrapperOptions = {
  bool: 'abefhkmnptuvxBCEHPTilrs', value: 'oO', risky: 'c', riskyAs: 'exec-wrapper',
  boolLong: sw('norc noprofile login posix restricted noediting'), riskyLong: sw('rcfile init-file'),
};
/** Interpreter options. A risky option runs inline code (#648 r3 R1), and an
 *  option not listed here is unknown, so the card goes generic either way. */
const INTERPRETER_OPTIONS: Readonly<Record<string, WrapperOptions>> = {
  python: PYTHON_OPTIONS, python2: PYTHON_OPTIONS, python3: PYTHON_OPTIONS,
  node: {
    bool: 'hvi', value: 'C', risky: 'cerp', riskyAs: 'inline-code',
    boolLong: sw(`inspect inspect-brk trace-warnings no-warnings enable-source-maps watch test preserve-symlinks abort-on-uncaught-exception
      no-deprecation throw-deprecation trace-uncaught trace-deprecation pending-deprecation experimental-vm-modules experimental-strip-types
      experimental-transform-types no-experimental-strip-types harmony expose-gc frozen-intrinsics zero-fill-buffers no-addons`),
    valueLong: sw('title input-type stack-size conditions inspect-port unhandled-rejections max-old-space-size'),
    riskyLong: sw('eval print require import loader experimental-loader check env-file'),
  },
  ruby: { bool: 'wWvd', value: 'IC', risky: 'erpnaxlES', riskyAs: 'inline-code', boolLong: sw('disable-gems') },
  perl: { bool: 'wWTtvc', risky: 'eEnpiMmxlsaF0I', riskyAs: 'inline-code' },
  php: { bool: 'nqvh', value: 'f', risky: 'rRBEFdcza', riskyAs: 'inline-code' },
  osascript: { value: 'ls', risky: 'ei', riskyAs: 'inline-code' },
  lua: { bool: 'viEW', risky: 'el', riskyAs: 'inline-code' },
  Rscript: { boolLong: sw('vanilla no-save no-restore no-environ no-site-file no-init-file quiet slave'), risky: 'e', riskyAs: 'inline-code' },
  tsx: { risky: 'epr', riskyAs: 'inline-code', riskyLong: sw('eval print require import'), boolLong: sw('watch no-cache') },
  'ts-node': { bool: 'THv', risky: 'epr', riskyAs: 'inline-code', riskyLong: sw('eval print require'), boolLong: sw('transpile-only swc esm files') },
  fish: { bool: 'nilPN', risky: 'cC', riskyAs: 'exec-wrapper', boolLong: sw('no-execute interactive login private no-config'), riskyLong: sw('command init-command') },
};
for (const shell of SHELLS) if (!Object.hasOwn(INTERPRETER_OPTIONS, shell)) (INTERPRETER_OPTIONS as Record<string, WrapperOptions>)[shell] = SHELL_OPTIONS;
(INTERPRETER_OPTIONS as Record<string, WrapperOptions>).nodejs = INTERPRETER_OPTIONS.node;

/** A script operand the card may name: path characters only (#648 r3 R1 —
 *  a space, quote or parenthesis means it is code, not a file). */
const PATH_SHAPED = /^[A-Za-z0-9._/~+@%,:=-]+$/;
/** …and shown only when it looks like a file, so a bare word — which could be
 *  anything a caller typed — is never printed. */
const LOOKS_LIKE_FILE = /\/|\.[A-Za-z0-9]{1,10}$/;

interface InterpreterRun {
  /** The script, module or `-f` file named, if any. */
  script?: string;
  module?: string;
  /** Reads its program from stdin. */
  stdin: boolean;
  doubts: ShellDoubt[];
}

/** How an interpreter is being run. Anything but a script path or stdin is
 *  outside the understood subset, and its code is never printed. */
function interpreterRun(prog: string, args: string[]): InterpreterRun {
  const doubts: ShellDoubt[] = [];
  if (prog === 'pwsh' || prog === 'powershell') return powershellRun(prog, args);
  if (prog === 'deno') {
    if (args[0] !== 'run') return { stdin: false, doubts: ['inline-code'] };
    const rest = args.slice(1);
    const opts = rest.filter(isFlag);
    if (!opts.every((a) => /^(?:-A|-q|--quiet|--no-prompt|--watch|--check|--no-check|--(?:allow|deny)-[a-z-]+(?:=\S*)?|--unstable(?:-[a-z-]+)?)$/.test(a))) doubts.push('unknown-option');
    const script = rest.find((a) => !isFlag(a));
    return { script, stdin: script === undefined, doubts };
  }
  const spec = own(INTERPRETER_OPTIONS, prog) ?? {};
  const scan = scanWrapperOptions(args, spec);
  doubts.push(...scan.doubts);
  const rest = args.slice(scan.end);
  const module = scan.values.find(([f]) => f === '-m')?.[1];
  if (module !== undefined) return { module, stdin: false, doubts };
  const file = scan.values.find(([f]) => f === '-f')?.[1];
  if (prog === 'php' && file !== undefined) return { script: file, stdin: false, doubts };
  // `bash -s` reads its program from stdin; its operands are arguments.
  const stdinFlag = SHELLS.has(prog) && args.slice(0, scan.end).some((a) => /^-[A-Za-z]*s[A-Za-z]*$/.test(a));
  if (stdinFlag || rest.length === 0 || rest[0] === '-') return { stdin: true, doubts };
  return { script: rest[0], stdin: false, doubts };
}

function powershellRun(prog: string, args: string[]): InterpreterRun {
  const doubts: ShellDoubt[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (!/^[-/]/.test(a)) {
      // Windows PowerShell reads a bare operand as -Command; pwsh as -File.
      return prog === 'pwsh' ? { script: a, stdin: false, doubts } : { stdin: false, doubts: [...doubts, 'inline-code'] };
    }
    const name = a.replace(/^--?|^\//, '').toLowerCase();
    if (['file', 'f'].includes(name)) return { script: args[i + 1], stdin: false, doubts };
    if (['noprofile', 'nop', 'noninteractive', 'nonint', 'nologo', 'nol', 'sta', 'mta'].includes(name)) continue;
    if (['executionpolicy', 'ep', 'ex', 'inputformat', 'outputformat', 'of', 'if'].includes(name)) { i += 1; continue; }
    if (/^(?:c|command|e|ec|en|enc|encodedcommand|encodedarguments)$/.test(name) || name === '') return { stdin: false, doubts: [...doubts, 'inline-code'] };
    doubts.push('unknown-option');
  }
  return { stdin: true, doubts };
}

/** sed scripts that write (`w FILE`, the `s///w` flag) or run (`e`) — the
 *  match is loose on purpose: a false hit only makes the card generic. */
const SED_WRITES_OR_RUNS = /(?:^|[;{}\n])\s*(?:\d+|\$|\/[^/]*\/)?\s*[wWe](?:\s|$)|\/[gIpimM0-9]*[we](?:\s|$)/;

const READERS = new Set(['cat', 'less', 'more', 'head', 'tail', 'bat', 'batcat', 'view', 'strings', 'xxd', 'od', 'hexdump', 'base64', 'nl', 'wc', 'file', 'stat', 'jq', 'yq', 'md5sum', 'sha1sum', 'sha256sum', 'sort', 'uniq', 'cut', 'diff', 'cmp']);
const SEARCHERS = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack']);
const EDITORS = new Set(['vi', 'vim', 'nvim', 'nano', 'emacs', 'pico', 'ed', 'code', 'view']);
const DELETERS = new Set(['rm', 'unlink', 'rmdir', 'shred', 'trash', 'srm']);
const HTTP_CLIENTS = new Set(['curl', 'wget', 'http', 'https', 'xh']);
const RAW_SOCKETS = new Set(['nc', 'ncat', 'netcat', 'telnet', 'socat']);
const COPY_REMOTE = new Set(['scp', 'sftp', 'rsync']);
const SYSTEM_PKG = new Set(['apt', 'apt-get', 'dnf', 'yum', 'apk', 'brew', 'pacman', 'snap']);
const PKG_MANAGERS: Readonly<Record<string, { label: string; install: RegExp }>> = {
  npm: { label: 'npm', install: /^(?:install|i|in|ins|inst|insta|instal|isnt|isntall|add|ci)$/ },
  pnpm: { label: 'pnpm', install: /^(?:install|i|add)$/ },
  yarn: { label: 'yarn', install: /^(?:install|add)$/ },
  bun: { label: 'bun', install: /^(?:install|i|add)$/ },
  pip: { label: 'pip', install: /^install$/ },
  pip3: { label: 'pip', install: /^install$/ },
  pipx: { label: 'pipx', install: /^install$/ },
  uv: { label: 'uv', install: /^(?:add|pip)$/ },
  gem: { label: 'gem', install: /^install$/ },
  cargo: { label: 'cargo', install: /^install$/ },
  go: { label: 'go', install: /^(?:install|get)$/ },
  apt: { label: 'apt', install: /^install$/ },
  'apt-get': { label: 'apt-get', install: /^install$/ },
  dnf: { label: 'dnf', install: /^install$/ },
  yum: { label: 'yum', install: /^install$/ },
  apk: { label: 'apk', install: /^add$/ },
  brew: { label: 'brew', install: /^install$/ },
  pacman: { label: 'pacman', install: /^-S\w*$/ },
  snap: { label: 'snap', install: /^install$/ },
};
const RUNNERS = new Set(['npx', 'bunx', 'pnpx', 'uvx']);
/** Programs whose WHAT names a target taken from their operands: an option
 *  they do not know could hide which word is the target (#648 r3 R1). */
const TARGETED = new Set([
  ...READERS, ...SEARCHERS, ...DELETERS, 'cp', 'mv', 'install', 'ln', 'chmod', 'chown', 'chgrp', 'tee', 'touch', 'truncate', 'mkdir', 'sed',
  ...HTTP_CLIENTS, 'ssh', 'mosh', ...COPY_REMOTE, 'nc', 'ncat', 'netcat', 'pkill', 'killall', 'systemctl', ...RUNNERS,
]);

/**
 * Everything about ONE step that puts it outside the understood subset.
 * `afterCd`: an earlier step changed directory. `fedByDownload`: the step is
 * an interpreter reading stdin from a download earlier in its pipeline — the
 * one stdin form the card understands ("Download from X and run it").
 */
function stepDoubts(seg: Segment, u: Unwrapped, afterCd: boolean, fedByDownload: boolean, typed = false, alone = false): ShellDoubt[] {
  const doubts: ShellDoubt[] = [...u.doubts];
  const { prog, args } = u;
  if (RESERVED_WORDS.has(seg.words[0] ?? '') || RESERVED_WORDS.has(u.argv0)) doubts.push('shell-syntax');
  const assigns = [...u.assigns, ...(DECLARERS.has(prog) ? args.filter((a) => ASSIGNMENT.test(a)) : [])];
  for (const a of assigns) {
    const d = envDoubt(a);
    if (d) doubts.push(d);
  }
  // #648 r6 B2: a socket path is never a file. Any redirect, `dd of=` or
  // program output onto one goes generic, except the single shape `socketSend`
  // describes.
  const ddOut = prog === 'dd' ? args.filter((a) => a.startsWith('of=')).map((a) => a.slice(3)) : [];
  const sockets = [...seg.writes, ...seg.reads, ...(prog ? writerOutputs(prog, args)?.outputs ?? [] : []), ...ddOut].filter(isSocketPath);
  if (sockets.length > 0 && !socketSend(seg, u)) doubts.push('network-redirect');
  if (!prog) return doubts;
  if (EVAL_LIKE.has(prog)) doubts.push('eval-or-source');
  if (EXEC_WRAPPERS.has(prog)) doubts.push('exec-wrapper');
  if ((prog === 'su' || prog === 'runuser') && args.some((a) => SU_COMMAND.test(a))) doubts.push('exec-wrapper');
  if (prog === 'find') {
    args.forEach((a, i) => {
      if (/^-(?:exec|execdir|ok|okdir)$/.test(a) && !/^(?:rm|shred|unlink)$/.test(basename(args[i + 1] ?? ''))) doubts.push('exec-wrapper');
      if (/^-(?:fprint|fprint0|fprintf|fls)$/.test(a)) doubts.push('unknown-writer');
    });
  }
  if (INTERPRETERS.has(prog)) {
    const run = interpreterRun(prog, args);
    doubts.push(...run.doubts);
    if (run.module !== undefined && !/^[A-Za-z_][\w.]*$/.test(run.module)) doubts.push('inline-code');
    if (run.script !== undefined && !PATH_SHAPED.test(run.script.replace(LEADING_HOME, '~'))) doubts.push('inline-code');
    if (run.stdin && !fedByDownload) doubts.push('inline-code');
  }
  if (EDITORS.has(prog) && args.some((a) => isFlag(a) || a.startsWith('+'))) doubts.push('unknown-option');
  if (prog === 'git') doubts.push(...gitDoubts(args, afterCd || u.chdir, typed, alone));
  const parsed = TARGETED.has(prog) || Object.hasOwn(PROGRAM_OPTIONS, prog) ? parseArgs(prog, args) : null;
  if (parsed) {
    if (parsed.unknownLong && (TARGETED.has(prog) || own(PKG_MANAGERS, prog)?.install.test(parsed.operands[0] ?? ''))) doubts.push('unknown-option');
    for (const [re, doubt] of own(PROGRAM_OPTIONS, prog)?.risky ?? []) {
      if (parsed.options.some(([f]) => re.test(f))) doubts.push(doubt);
    }
  }
  if (prog === 'ssh' || prog === 'mosh') {
    const p = parseArgs(prog, args);
    // Anything after the destination is a command for the remote shell.
    if (p.operands.length > 1 || hasOption(p, ['-F'])) doubts.push('remote-shell');
    if (optionValues(p, ['-o']).some((v) => SSH_RISKY_OPTION.test(v))) doubts.push('remote-shell');
  }
  if (prog === 'scp' || prog === 'sftp' || prog === 'rsync') {
    if (optionValues(parseArgs(prog, args), ['-o']).some((v) => SSH_RISKY_OPTION.test(v))) doubts.push('remote-shell');
  }
  if (RAW_SOCKETS.has(prog)) {
    if (args.some((a) => /^(?:-[A-Za-z]*[ec]|--(?:exec|sh-exec|lua-exec)(?:=.*)?)$/.test(a) && prog !== 'socat')) doubts.push('remote-shell');
    if (prog === 'socat' && args.some((a) => /(?:^|[,!])(?:EXEC|SYSTEM)[:,]/i.test(a))) doubts.push('remote-shell');
  }
  if (prog === 'sed') {
    const p = parseArgs(prog, args);
    const scripts = [...optionValues(p, ['-e', '--expression']), ...(hasOption(p, ['-e', '--expression', '-f', '--file']) ? [] : p.operands.slice(0, 1))];
    if (hasOption(p, ['-f', '--file']) || scripts.some((s) => SED_WRITES_OR_RUNS.test(s))) doubts.push('unknown-writer');
  }
  return doubts;
}

// ── Git: the remote's host, only when the command is sure to reach it ───────

const GIT_GLOBAL: ProgramOptions = {
  value: 'Cc',
  valueLong: sw('git-dir work-tree namespace config-env super-prefix'),
  boolLong: sw(`bare no-pager paginate no-replace-objects literal-pathspecs glob-pathspecs noglob-pathspecs icase-pathspecs no-optional-locks
    no-lazy-fetch no-advice exec-path html-path man-path info-path`),
};
const GIT_FETCH_LONG = sw('depth deepen shallow-since shallow-exclude jobs refmap negotiation-tip server-option filter upload-pack recurse-submodules submodule-prefix');
const GIT_FETCH_BOOL = sw(`all append atomic unshallow update-shallow dry-run keep multiple prune prune-tags no-tags tags progress no-progress ipv4 ipv6
  write-fetch-head no-write-fetch-head set-upstream update-head-ok show-forced-updates no-show-forced-updates auto-maintenance auto-gc refetch
  no-recurse-submodules`);
const GIT_SUB_OPTIONS: Readonly<Record<string, ProgramOptions>> = {
  push: {
    value: 'o',
    valueLong: sw('repo receive-pack exec push-option recurse-submodules'),
    boolLong: sw(`all mirror tags follow-tags atomic porcelain delete force-with-lease force-if-includes prune progress no-progress thin no-thin
      set-upstream no-verify verify ipv4 ipv6 no-signed signed no-recurse-submodules no-atomic no-force-with-lease no-follow-tags branches`),
  },
  fetch: { value: 'jo', valueLong: GIT_FETCH_LONG, boolLong: GIT_FETCH_BOOL },
  pull: {
    value: 'josX',
    valueLong: [...GIT_FETCH_LONG, ...sw('strategy strategy-option')],
    boolLong: [...GIT_FETCH_BOOL, ...sw(`rebase no-rebase ff no-ff ff-only squash no-squash commit no-commit edit no-edit stat no-stat autostash
      no-autostash verify no-verify allow-unrelated-histories signoff no-signoff`)],
  },
  clone: {
    value: 'bocju',
    valueLong: sw(`branch origin config jobs upload-pack depth reference reference-if-able separate-git-dir template filter shallow-since shallow-exclude
      server-option bundle-uri recurse-submodules`),
    boolLong: sw(`bare mirror recursive shallow-submodules no-checkout single-branch no-single-branch no-tags progress local no-hardlinks shared
      dissociate sparse remote-submodules no-remote-submodules also-filter-submodules no-reject-shallow reject-shallow`),
  },
  'ls-remote': { value: 'o', valueLong: sw('upload-pack sort server-option'), boolLong: sw('heads tags refs exit-code get-url symref branches') },
};
const GIT_NETWORK = new Set(Object.keys(GIT_SUB_OPTIONS));

/** Where a git command's options and environment put it (#648 r3 R1, R2). `typed` as in `ShellContext`, `alone` for the only step. */
function gitDoubts(args: string[], dirChanged: boolean, typed: boolean, alone: boolean): ShellDoubt[] {
  const doubts: ShellDoubt[] = dirChanged ? ['git-repo-option'] : [];
  const { globals, sub, rest, settings } = splitGit(args, typed, alone);
  // The WHAT names the push setting such a clone writes.
  const named = settings.length > 0 && sub === 'clone' && clonesWithPushSettingsOnly(rest);
  for (const [flag, value] of globals.options) {
    if (/^(?:-C|--git-dir|--work-tree|--namespace)$/.test(flag)) doubts.push('git-repo-option');
    if (/^(?:-c|--config-env|--super-prefix)$/.test(flag) || (flag === '--exec-path' && value)) doubts.push('git-config-override');
  }
  if (globals.unknownLong) doubts.push('unknown-option');
  if (sub && GIT_NETWORK.has(sub)) {
    const p = parseArgs(`git ${sub}`, rest, own(GIT_SUB_OPTIONS, sub));
    if (p.unknownLong) doubts.push('unknown-option');
    for (const [flag] of p.options) {
      if (flag === '--repo') doubts.push('git-repo-option');
      if (named && /^(?:-c|--config)$/.test(flag)) continue;
      if (/^(?:--receive-pack|--exec|--upload-pack|--template|--config)$/.test(flag) || (sub === 'clone' && /^-[cu]$/.test(flag))) doubts.push('git-config-override');
    }
  }
  return doubts;
}

/**
 * git's global options, its subcommand, the subcommand's arguments, and the push settings the call writes.
 * The abbreviated options of a push or a clone that raises a push signal are in full. With `typed` neither is read,
 * except for a push that prunes beside a force option and is the only step (`alone`).
 */
function splitGit(args: string[], typed: boolean, alone = false): { globals: ParsedArgs; sub: string | undefined; rest: string[]; settings: GitPushSetting[]; prunes: boolean; prunesOnly: boolean } {
  let i = 0;
  const head: string[] = [];
  while (i < args.length && isFlag(args[i])) {
    const a = args[i];
    head.push(a);
    if (/^-[Cc]$/.test(a) || (/^--(?:git-dir|work-tree|namespace|config-env|super-prefix)$/.test(a))) { head.push(args[i + 1] ?? ''); i += 1; }
    i += 1;
  }
  const prunes = args[i] === 'push' && overwritesAndPrunes(args.slice(i + 1));
  const prunesOnly = args[i] === 'push' && prunesWithoutLease(args.slice(i + 1));
  const split = { globals: parseArgs('git', head, GIT_GLOBAL), sub: args[i], rest: args.slice(i + 1), settings: [], prunes, prunesOnly };
  if (typed && !((prunes || prunesOnly) && alone)) return split;
  if (split.sub === 'push') return readPush(split.rest).signals.length > 0 ? { ...split, rest: fullPushOptions(split.rest) } : split;
  const settings = gitPushSettings(args).filter((s) => s.written);
  if (settings.length === 0) return split;
  const sub = split.sub?.toLowerCase();
  return { ...split, sub, settings, rest: sub === 'clone' ? fullCloneOptions(split.rest) : split.rest };
}

interface GitConfigEntry { section: string; sub: string | null; key: string; value: string }

/** One config value: quotes removed, a trailing comment cut. null when it
 *  continues on the next line or is otherwise beyond this reader. */
function gitConfigValue(raw: string): string | null {
  let out = '';
  let inQuote = false;
  for (let i = 0; i < raw.length; i += 1) {
    const c = raw[i];
    if (c === '\\') {
      const n = raw[i + 1];
      if (n === undefined) return null;
      out += n === 'n' ? '\n' : n === 't' ? '\t' : n;
      i += 1;
      continue;
    }
    if (c === '"') { inQuote = !inQuote; continue; }
    if (!inQuote && (c === '#' || c === ';')) break;
    out += c;
  }
  return inQuote ? null : out.trim();
}

/** A git config file as entries; null if any line is beyond this reader. */
function parseGitConfig(text: string): GitConfigEntry[] | null {
  const entries: GitConfigEntry[] = [];
  let section = '';
  let sub: string | null = null;
  for (const rawLine of text.split('\n')) {
    let line = rawLine.trim();
    if (line.startsWith('[')) {
      const h = /^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\](.*)$/.exec(line);
      if (!h) return null;
      const name = h[1].toLowerCase();
      if (h[2] !== undefined) {
        section = name;
        sub = h[2].replace(/\\(.)/g, '$1');
      } else {
        const dot = name.indexOf('.');
        section = dot === -1 ? name : name.slice(0, dot);
        sub = dot === -1 ? null : name.slice(dot + 1);
      }
      line = h[3].trim();
    }
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const kv = /^([A-Za-z][A-Za-z0-9-]*)\s*(?:=(.*))?$/.exec(line);
    if (!kv) return null;
    const value = kv[2] === undefined ? 'true' : gitConfigValue(kv[2]);
    if (value === null) return null;
    entries.push({ section, sub, key: kv[1].toLowerCase(), value });
  }
  return entries;
}

/** The repository's git dir and common dir for `cwd`, or null. */
function findGitDirs(cwd: string): { gitDir: string; commonDir: string } | null {
  let dir = cwd;
  for (let depth = 0; depth < 16; depth += 1) {
    const dotGit = join(dir, '.git');
    if (existsSync(dotGit)) {
      if (!statSync(dotGit).isFile()) return { gitDir: dotGit, commonDir: dotGit };
      const m = /^gitdir:\s*(.+)$/m.exec(readFileSync(dotGit, 'utf8').slice(0, 4096));
      if (!m) return null;
      const gitDir = resolve(dir, m[1].trim());
      const common = join(gitDir, 'commondir');
      const commonDir = existsSync(common) ? resolve(gitDir, readFileSync(common, 'utf8').slice(0, 4096).trim()) : gitDir;
      return { gitDir, commonDir };
    }
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
  return null;
}

/** Environment that points git at config this reader cannot see. */
const GIT_CONFIG_ENV = /^GIT_(?:CONFIG|CONFIG_GLOBAL|CONFIG_SYSTEM|CONFIG_NOSYSTEM|CONFIG_COUNT|CONFIG_PARAMETERS|DIR|COMMON_DIR)$/;

/**
 * Every git config the command will read, in git's order (system, global,
 * repository), or null when any of it cannot be read and understood — the
 * caller then drops the host (#648 r3 R2). `repoKnown` is false when there
 * is no working directory to find the repository from.
 */
function loadGitConfig(ctx: ShellContext, wantRepo: boolean): { entries: GitConfigEntry[]; repoKnown: boolean } | null {
  if (Object.keys(process.env).some((k) => GIT_CONFIG_ENV.test(k))) return null;
  const home = process.env.HOME || HOME;
  const xdg = process.env.XDG_CONFIG_HOME || (home ? join(home, '.config') : '');
  const files = [
    ...(ctx.gitSystemConfig ?? ['/etc/gitconfig', '/usr/local/etc/gitconfig', '/opt/homebrew/etc/gitconfig']),
    ...(xdg ? [join(xdg, 'git', 'config')] : []),
    ...(home ? [join(home, '.gitconfig')] : []),
  ];
  let repoKnown = false;
  try {
    if (wantRepo && ctx.cwd && isAbsolute(ctx.cwd)) {
      const dirs = findGitDirs(ctx.cwd);
      if (dirs) {
        files.push(join(dirs.commonDir, 'config'), join(dirs.gitDir, 'config.worktree'));
        repoKnown = true;
      }
    }
    const entries: GitConfigEntry[] = [];
    for (const file of files) {
      if (!existsSync(file)) continue;
      const parsed = parseGitConfig(readFileSync(file, 'utf8').slice(0, 65_536));
      if (!parsed) return null;
      entries.push(...parsed);
    }
    // An include pulls in config this reader does not follow.
    if (entries.some((e) => e.section === 'include' || e.section === 'includeif')) return null;
    return { entries, repoKnown };
  } catch {
    return null;
  }
}

/**
 * The host a git network command will reach, only when it is certain (#648
 * r3 R2): `pushurl` before `url` for a push, every URL agreeing, no
 * `insteadOf`/`pushInsteadOf` rewriting anywhere in the config, and no
 * option or earlier `cd` that moves the repository. Otherwise null — the
 * card then names the remote, or "a remote server", never a host the
 * command may not reach.
 */
function gitRemoteHost(ctx: ShellContext, op: string, remoteArg: string | undefined): string | null {
  if (ctx.dropGitHost) return null;
  const config = loadGitConfig(ctx, op !== 'clone');
  if (!config) return null;
  const { entries, repoKnown } = config;
  if (entries.some((e) => e.section === 'url' && (e.key === 'insteadof' || e.key === 'pushinsteadof'))) return null;
  if (op === 'clone') return remoteArg ? safeHost(remoteArg) : null;
  if (remoteArg === undefined) {
    // No remote named: git picks one from pushDefault / branch.*.pushRemote /
    // branch.*.remote. Only an unambiguous `origin` is followed.
    const redirected = entries.some((e) => (e.section === 'remote' && e.sub === null && e.key === 'pushdefault')
      || (e.section === 'branch' && (e.key === 'pushremote' || (e.key === 'remote' && e.value !== 'origin'))));
    if (redirected) return null;
  }
  const name = remoteArg ?? 'origin';
  const remote = entries.filter((e) => e.section === 'remote' && e.sub === name);
  if (remote.length === 0) {
    // Not a configured remote: a URL, used as typed — if the repository's own
    // config (which may rewrite it) could be read.
    return repoKnown && /^[a-z][a-z0-9+.-]*:\/\/|^[^/\s]+:/i.test(name) ? safeHost(name) : null;
  }
  const urls = remote.filter((e) => e.key === 'url').map((e) => e.value);
  const pushUrls = remote.filter((e) => e.key === 'pushurl').map((e) => e.value);
  const targets = op === 'push' ? (pushUrls.length > 0 ? pushUrls : urls) : urls.slice(0, 1);
  const hosts = new Set(targets.map((u) => notFromCommand(() => safeHost(u))));
  if (hosts.size !== 1) return null;
  return [...hosts][0];
}

/** How the card names a remote it will not put a host on. The name is
 *  command input like any other target, so it goes through the target gate
 *  (#815 A review B1): a credential-shaped name is withheld whole. */
function remoteLabel(op: string, remoteArg: string | undefined, entries: boolean): string {
  if (op === 'clone' || !entries) return 'a remote server';
  const name = remoteArg ?? 'origin';
  if (!/^[A-Za-z0-9._-]{1,32}$/.test(name)) return 'a remote server';
  const shown = safeTarget(name, 32);
  if (shown === name) return `the "${name}" remote`;
  return isWithheld(shown) ? shown : 'a remote server';
}

function describeGit(args: string[], ctx: ShellContext): Described {
  const { sub, rest, settings, prunes, prunesOnly } = splitGit(args, ctx.typed === true, ctx.alone);
  if (settings.length > 0) {
    // Nothing is pushed yet. The remote's name goes through the same gate as a push's.
    const effect = ctx.pushEffect ?? jointEffect(settings.map((s) => s.effect));
    const what = `et pushes to ${remoteLabel('push', settings[0].remote, true)} ${effect} branches (git ${sub})`;
    return sub === 'clone' ? { category: 'network', kind: 'git', sentence: `Clone a repository and l${what}` } : { category: 'git', kind: 'git', sentence: `L${what}` };
  }
  if (sub && GIT_NETWORK.has(sub)) {
    // A push whose options raise a signal is read by git-push-settings.ts, its words without the options' values.
    const read = sub === 'push' && !ctx.typed ? readPush(rest) : null;
    const push = read && read.signals.length > 0 ? read : null;
    const pos = push ? [push.remote, ...push.refs] : parseArgs(`git ${sub}`, rest, own(GIT_SUB_OPTIONS, sub)).operands;
    const words = push ? push.words : rest;
    const remoteArg = pos[0];
    const host = gitRemoteHost(ctx, sub, remoteArg);
    // With no remote named and the default redirected, the remote is unknown.
    const where = host ?? remoteLabel(sub, remoteArg, !(remoteArg === undefined && (ctx.dropGitHost || gitDefaultRedirected(ctx))));
    const force = push?.signals.includes('git-force-push') || (sub === 'push' && words.some((a) => /^(?:-[A-Za-z]*f[A-Za-z]*|--force|--force-with-lease(?:=.*)?|--mirror)$/.test(a) || /^\+./.test(a)));
    const del = sub === 'push' && words.some((a) => /^(?:-d|--delete)$/.test(a) || /^:./.test(a));
    const branch = sub === 'push' ? pos.slice(1).map((b) => b?.replace(/^[+:]/, '')).find(Boolean) : undefined;
    const branchText = branch ? ` (branch ${quoted(branch, 40)})` : '';
    const onlyPrunes = prunesOnly && (push !== null || ctx.alone === true);
    // The WHY line carries "may overwrite history"; the WHAT stays short.
    if (prunes && (force || ctx.alone)) return { category: 'git', kind: 'force-push', sentence: `Force-push to ${where}${branchText} and may delete branches there` };
    if (force && !onlyPrunes) return { category: 'git', kind: 'force-push', sentence: `Force-push to ${where}${branchText} (git push --force)` };
    if (del && !onlyPrunes) return { category: 'git', kind: 'delete-remote-branch', partial: pos.length > 2, sentence: `Delete a branch on ${where}${branchText} (git push --delete)` };
    // A branch named beside `--prune` is pushed; those deleted are not in the call.
    if (push || onlyPrunes) return { category: 'git', kind: 'delete-remote-branch', sentence: `May delete branches on ${where} (git push --prune)` };
    return { category: 'network', kind: 'git-remote', sentence: `Send data to ${where} (git ${sub})` };
  }
  if (sub === 'branch' && rest.some((a) => /^(?:-D|-d|--delete)$/.test(a))) {
    const [name, ...others] = operands('git', rest);
    return { category: 'git', kind: 'delete-branch', partial: others.length > 0, sentence: name ? `Delete a git branch: ${quoted(name, 40)}` : 'Delete a git branch' };
  }
  if (sub === 'reset' && rest.includes('--hard')) return { category: 'git', kind: 'discard-changes', sentence: 'Throw away uncommitted changes (git reset --hard)' };
  if (sub === 'clean') return { category: 'git', kind: 'clean-repo', sentence: 'Delete untracked files in the repository (git clean)' };
  return { category: 'git', sentence: sub && GIT_SUBCOMMANDS.has(sub) ? `Change the git repository (git ${sub})` : 'Change the git repository' };
}

/** The default remote is not plainly `origin` (or the config is unreadable). */
function gitDefaultRedirected(ctx: ShellContext): boolean {
  const config = loadGitConfig(ctx, true);
  if (!config) return true;
  return config.entries.some((e) => (e.section === 'remote' && e.sub === null && e.key === 'pushdefault')
    || (e.section === 'branch' && (e.key === 'pushremote' || (e.key === 'remote' && e.value !== 'origin'))));
}

/** A program name fit to print: a bare, credential-free identifier. */
function safeProgram(prog: string): string | null {
  if (!/^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$/.test(prog)) return null;
  return safeTarget(prog, 32) === prog ? prog : null;
}

/**
 * The only subcommand words a card prints (#648 r2 S8). The first argument of
 * an unknown program is free-form — it can be a password (`tool <secret>`) —
 * so it is never shown; known tools show a word only from their own list.
 */
const SUBCOMMANDS: Readonly<Record<string, ReadonlySet<string>>> = (() => {
  const set = (...w: string[]) => new Set(w);
  const containers = set('run', 'exec', 'build', 'push', 'pull', 'rm', 'rmi', 'stop', 'kill', 'restart', 'start', 'compose', 'system', 'volume', 'image', 'network', 'container', 'login', 'logout', 'cp', 'logs', 'ps', 'images', 'tag', 'save', 'load', 'prune');
  const js = set('run', 'test', 'exec', 'publish', 'uninstall', 'remove', 'rm', 'update', 'upgrade', 'link', 'unlink', 'start', 'build', 'audit', 'version', 'pack', 'config', 'login', 'logout', 'cache', 'dlx', 'create', 'init');
  return {
    docker: containers,
    podman: containers,
    kubectl: set('apply', 'delete', 'exec', 'get', 'describe', 'logs', 'scale', 'rollout', 'edit', 'patch', 'create', 'run', 'cp', 'port-forward', 'drain', 'cordon', 'uncordon', 'label', 'annotate', 'set', 'replace', 'expose', 'config'),
    helm: set('install', 'upgrade', 'uninstall', 'delete', 'rollback', 'template', 'repo', 'list', 'status'),
    terraform: set('apply', 'destroy', 'plan', 'init', 'import', 'state', 'taint', 'untaint', 'refresh', 'output', 'workspace'),
    npm: js, pnpm: js, yarn: js, bun: js,
    gh: set('pr', 'issue', 'repo', 'release', 'api', 'auth', 'secret', 'workflow', 'run', 'gist', 'variable', 'label'),
    cargo: set('run', 'build', 'test', 'publish', 'clean', 'update', 'uninstall', 'add', 'remove'),
    pip: set('uninstall', 'download', 'freeze', 'list', 'show'),
    pip3: set('uninstall', 'download', 'freeze', 'list', 'show'),
    brew: set('uninstall', 'upgrade', 'update', 'services', 'tap', 'untap', 'link', 'unlink', 'cleanup'),
    openclaw: set('gateway', 'config', 'configure', 'plugins', 'channels', 'update', 'cron', 'status', 'agents', 'sessions', 'doctor', 'memory'),
    shieldcortex: set('approve', 'deny', 'allowlist', 'guard', 'config', 'doctor', 'uninstall', 'setup', 'status', 'audit'),
  };
})();
const GIT_SUBCOMMANDS = new Set([
  'add', 'commit', 'rebase', 'merge', 'checkout', 'switch', 'restore', 'stash', 'tag', 'cherry-pick', 'revert',
  'rm', 'mv', 'config', 'remote', 'submodule', 'worktree', 'gc', 'prune', 'reflog', 'filter-branch', 'filter-repo',
  'update-ref', 'notes', 'am', 'apply', 'bisect', 'status', 'log', 'diff', 'show', 'init', 'branch', 'reset', 'clean',
  'lfs', 'replace', 'symbolic-ref', 'update-index', 'sparse-checkout', 'maintenance',
]);
const SERVICE_VERBS = new Set(['start', 'enable', 'reenable', 'daemon-reload', 'status', 'edit', 'set-property', 'isolate', 'link', 'unmask', 'preset', 'revert', 'load', 'bootstrap', 'kickstart', 'set-default']);

type Category =
  | 'read' | 'write' | 'delete' | 'move' | 'perms' | 'stop' | 'network' | 'fetch-run' | 'install'
  | 'git' | 'scheduler' | 'firewall' | 'disk' | 'script' | 'system' | 'other';

interface Described {
  category: Category;
  sentence: string;
  /** #815 A: which fixed webhook template stands for it, where the category
   *  alone is too coarse (a force-push, not just "git"). */
  kind?: CardActionKind;
  /** The sentence does not name, or count, everything the step acts on. */
  partial?: boolean;
  /** What a deleting `find` acts on, for the phone card's own lines. */
  find?: FindDeletes;
  /** The end of the sentence that says what its redirect writes. */
  wrote?: string;
  /** The files it is about, where not every word of the steps counts for its place. */
  files?: readonly string[];
}

interface ShellContext {
  /** For the phone card; see `describeFor`. */
  phone?: boolean;
  signals: readonly string[];
  cwd?: string;
  agentPid?: number;
  procRoot?: string;
  /** A repository option or earlier `cd` moved the repository (#648 r3 R2). */
  dropGitHost?: boolean;
  /** A push or a branch delete typed in the command raises a git signal: the WHAT is about that one,
   *  and the options and settings that raise the signals as well are left to the WHY, except `--prune`
   *  beside an overwrite. */
  typed?: boolean;
  /** The command is one step. */
  alone?: boolean;
  /** What the push settings of the whole command do together. */
  pushEffect?: GitPushEffect;
  /** The answer of `pushSources` for the whole command, where the caller has it. */
  raised?: RaisedPushSignals;
  /** Tests only: the system-level git config files. */
  gitSystemConfig?: readonly string[];
  /** Describe the command only as one send to a host named without a URL and
   *  nothing else (`isSendAlone`). */
  sendAlone?: true;
}

/**
 * How much a path matters, for picking which of several to name (#648 r2 S7):
 * a sensitive file, then the root or a home folder itself, then a system or
 * home path, then any other absolute or parent path, then a local one.
 */
function pathRank(p: string): number {
  if (SENSITIVE_PATH_RE.test(p)) return 5;
  if (/^(?:\/+|~\/?|\$HOME\/?|\$\{HOME\}\/?|\*|\.\.?\/?)$/.test(p)) return 4;
  if (/^(?:~|\$HOME|\$\{HOME\})\//.test(p) || /^\/(?:etc|usr|bin|sbin|lib|lib64|boot|var|opt|srv|root|home|Users|sys|proc|dev|System|Library|private)(?:\/|$)/.test(p)) return 3;
  if (isAbsolute(p) || p.startsWith('../')) return 2;
  return 1;
}

/** The path to name: the highest `pathRank`, the first on a tie. */
function mostSensitive(paths: string[]): string {
  let best = paths[0];
  for (const p of paths) if (pathRank(p) > pathRank(best)) best = p;
  return best;
}

/**
 * Writes the card must name whatever the program (#648 r3 R3): keys and
 * credentials, shell startup files, system config, schedulers, autostart,
 * git hooks and raw disks.
 */
const SENSITIVE_WRITE_RE =
  /(?:^|\/|~)\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv|zlogin|kshrc|cshrc|tcshrc|inputrc|xprofile|xinitrc|xsessionrc|pam_environment)$|\.config\/(?:fish|autostart|systemd)\/|\.local\/share\/systemd\/|\/etc\/|^\/(?:boot|usr|bin|sbin|lib|lib64)\/|\/cron|Library\/Launch(?:Agents|Daemons)\/|\.git\/hooks\/|^\/dev\/(?!null$|stdout$|stderr$|tty$|fd\/)/;
const isSensitiveWrite = (p: string) => SENSITIVE_PATH_RE.test(p) || SENSITIVE_WRITE_RE.test(p);
/** Redirect targets that write nothing anyone keeps. */
const isBitBucket = (p: string) => /^\/dev\/(?:null|stdout|stderr|tty|fd\/\d+)$/.test(p);

// ── Sockets: /dev/tcp and /dev/udp are not files (#648 r6 B2) ───────────────

/** Bash opens a network socket, not a file, for a redirect onto these. */
const isSocketPath = (p: string) => /^\/dev\/(?:tcp|udp)\//.test(p);

/** The host a well-formed `/dev/tcp/<host>/<port>` reaches, through the
 *  target gate, or null for anything malformed or withheld. */
function socketHost(target: string): string | null {
  const m = /^\/dev\/(?:tcp|udp)\/([A-Za-z0-9.-]+)\/(\d{1,5})$/.exec(target);
  const host = m ? safeHost(`x@${m[1]}`) : null;
  return host && !isWithheld(host) ? host : null;
}

/** Readers that pass a named file through unchanged or re-encoded. */
const PASS_THROUGH_READERS = new Set(['cat', 'base64']);

/**
 * `cat FILE > /dev/tcp/host/port` — the ONE socket shape the card describes
 * (as `Send a file … to host`): a trusted pass-through reader given named
 * files, with the socket as its only redirect. Every other redirect, `dd of=`
 * or program output onto a socket is outside the understood subset
 * (`network-redirect`) and goes generic, so a send is never called a copy,
 * a write or a disk operation.
 */
function socketSend(seg: Segment, u: Unwrapped): { files: string[]; host: string } | null {
  if (!PASS_THROUGH_READERS.has(u.prog) || !isTrustedProgram(u.argv0)) return null;
  const writes = seg.writes.filter((w) => !isBitBucket(w));
  if (seg.reads.length > 0 || writes.length !== 1) return null;
  const host = socketHost(writes[0]);
  if (!host) return null;
  const files = operands(u.prog, u.args);
  if (files.length === 0 || files.some((f) => f === '-' || f === '/dev/stdin' || isSocketPath(f))) return null;
  return { files, host };
}

/** `Send a file from your SSH folder ("…") to host`: what is sent, named by
 *  its most sensitive file, and where it goes. */
function sendPhrase(files: string[], dest: string): string {
  const src = mostSensitive(files);
  const from = locationOf(src).replace(/^ in /, ' from ');
  const what = files.length > 1 ? `${files.length} files, including one${from}` : `a file${from}`;
  return `Send ${what} (${quoted(src)}) to ${dest}`;
}

const andMore = (n: number) => (n > 0 ? ` and ${n} more` : '');

function pathPhrase(verb: string, paths: string[], noun = 'a file', many = 'files', among = 'including one'): string {
  const chosen = mostSensitive(paths);
  const loc = locationOf(chosen);
  const target = quoted(chosen);
  if (paths.length > 1) return `${verb} ${paths.length} ${many}, ${among}${loc}: ${target}`;
  return `${verb} ${noun}${loc}: ${target}`;
}

/** A search through folders. Never longer than the text for files, so no card cuts a
 *  path sooner. */
const searchPhrase = (paths: string[]) => pathPhrase('Search', paths, 'a file/folder', 'files/folders', 'one of them');

/** Whether a search goes through folders too: `rg`, `ag` and `ack` always do, grep when
 *  it is told to (`-r`, `-R`, `-d recurse`, or their long forms; the last one counts). */
function searchesFolders(prog: string, args: string[]): boolean {
  if (!/^[ef]?grep$/.test(prog)) return true;
  // grep takes a shortened `--dir=skip` too.
  const mode = (name: string) => name === '-d' || (name.length > 3 && '--directories'.startsWith(name));
  const last = parseArgs(prog, args).options.filter(([name]) => mode(name) || /^(?:-[rR]|--(?:dereference-)?recursive)$/.test(name)).pop();
  return last !== undefined && (!mode(last[0]) || last[1] === 'recurse');
}

/** `cat SRC > DST`: a copy, named by its (most sensitive) source — and by
 *  where it lands when that is the sensitive end (#648 r3 R3). */
function copyPhrase(sources: string[], dest: string): string {
  const src = mostSensitive(sources);
  const from = locationOf(src).replace(/^ in /, ' from ');
  const what = sources.length > 1 ? `${sources.length} files, including one${from}` : `a file${from}`;
  const into = !from && locationOf(dest) ? `a file${locationOf(dest)}: ` : '';
  return `Copy ${what} (${quoted(src)}) to ${into}${quoted(dest)}`;
}

/** The files a step writes, beyond its redirects (#648 r3 R3). */
function writerOutputs(prog: string, args: string[]): { inputs: string[]; outputs: string[] } | null {
  const p = parseArgs(prog, args);
  const pos = p.operands;
  switch (prog) {
    case 'sort': return { inputs: pos, outputs: optionValues(p, ['-o', '--output']) };
    case 'uniq': return { inputs: pos.slice(0, 1), outputs: pos.slice(1, 2) };
    case 'xxd': return { inputs: pos.slice(0, 1), outputs: pos.slice(1, 2) };
    case 'tee': return { inputs: [], outputs: pos };
    case 'curl': return { inputs: [], outputs: optionValues(p, ['-o', '--output', '-c', '--cookie-jar', '-D', '--dump-header', '--trace', '--trace-ascii', '--stderr', '--libcurl', '--etag-save', '--hsts', '--alt-svc']).filter((v) => v !== '-') };
    case 'wget': return { inputs: [], outputs: optionValues(p, ['-O', '--output-document', '-o', '--output-file', '-a', '--append-output']).filter((v) => v !== '-') };
    case 'http': case 'https': case 'xh': return { inputs: [], outputs: optionValues(p, ['-o', '--output']) };
    default: return null;
  }
}

/** pip options whose value is something else to install. */
const OTHER_INSTALL_SOURCES = ['-r', '--requirement', '-e', '--editable'];

function describeInstall(prog: string, args: string[]): Described | null {
  const pm = own(PKG_MANAGERS, prog);
  if (!pm) return null;
  const subIdx = args.findIndex((a) => !isFlag(a) || (prog === 'pacman' && /^-S/.test(a)));
  if (subIdx === -1 || !pm.install.test(args[subIdx])) return null;
  const rest = args.slice(subIdx + 1);
  const global = args.some((a) => /^(?:-g|--global|--location=global)$/.test(a));
  const label = `${pm.label}${global ? ', whole machine' : ''}`;
  const reqIdx = rest.findIndex((a) => a === '-r' || a === '--requirement');
  if (reqIdx !== -1 && rest[reqIdx + 1]) {
    // A second list, or a package named beside it, is not in the sentence.
    const more = parseArgs(prog, rest).operands.length > 0 || optionValues(parseArgs(prog, rest), OTHER_INSTALL_SOURCES).length > 1;
    return { category: 'install', sentence: `Install the packages listed in ${quoted(rest[reqIdx + 1])} (${label})`, partial: more };
  }
  // Options that take a value (`--registry <url>`, `-w <workspace>`) are not package names.
  const given = parseArgs(prog, rest).operands;
  const names = given.filter((a) => !/^[a-z][a-z0-9+.-]*:\/\//i.test(a));
  const partial = names.length < given.length || optionValues(parseArgs(prog, rest), OTHER_INSTALL_SOURCES).length > 0;
  if (names.length === 0) return { category: 'install', sentence: `Install this project's dependencies (${label})`, partial };
  const shown = names.slice(0, 3).map((n) => quoted(n, 40));
  const noun = SYSTEM_PKG.has(prog) ? 'system software' : names.length === 1 ? 'a package' : `${names.length} packages`;
  return { category: 'install', sentence: `Install ${noun}: ${shown.join(', ')}${andMore(names.length - shown.length)} (${label})`, partial };
}

/** HTTP client options that send a body (`-d@file`, `--data=x`, `-T f`). */
const SENDS_BODY = /^(?:-[dFT].*|--(?:data(?:-\w+)?|form(?:-string)?|upload-file|json|post-data|post-file|body-data|body-file)(?:=.*)?)$/;
const WRITE_METHOD = /^(?:POST|PUT|PATCH|DELETE)$/i;

/** The host an HTTP client talks to, through the target gate, or null. */
function httpHost(prog: string, args: string[]): string | null {
  const pos = operands(prog, args);
  const url = pos.find((a) => /^[a-z][a-z0-9+.-]*:\/\//i.test(a)) ?? pos.find((a) => /^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:[/:]|$)/.test(a));
  return url ? safeHost(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`) : null;
}

function describeNetworkTool(prog: string, args: string[], ctx: ShellContext, writes: string[]): Described | null {
  if (HTTP_CLIENTS.has(prog)) {
    const host = httpHost(prog, args);
    const sends = args.some((a) => SENDS_BODY.test(a))
      || args.some((a, i) => /^(?:-X|--request|--method)$/.test(a) && WRITE_METHOD.test(args[i + 1] ?? ''))
      || args.some((a) => /^(?:-X|--request=|--method=)(?:POST|PUT|PATCH|DELETE)$/i.test(a));
    const egress = ctx.signals.some((s) => /egress|exfil/.test(s));
    const verb = sends || egress ? 'Send data to' : 'Download from';
    const kind: CardActionKind = sends || egress ? 'send' : 'download';
    // R3: where the download lands is part of WHAT it does.
    const outputs = [...(writerOutputs(prog, args)?.outputs ?? []), ...writes.filter((w) => !isBitBucket(w))];
    if (outputs.length > 0) {
      const dest = mostSensitive(outputs);
      return { category: 'network', kind, sentence: `${verb} ${host ?? 'a web address it could not show safely'} and write to ${quoted(dest)}${andMore(outputs.length - 1)}` };
    }
    return { category: 'network', kind, sentence: host ? `${verb} ${host} (${prog})` : `${verb} a web address it could not show safely (${prog})` };
  }
  if (prog === 'ssh' || prog === 'mosh') {
    // ssh options that consume the next word (`-p 22`, `-i <key>`) are not the destination.
    const dest = operands(prog, args)[0];
    const host = dest ? safeHost(dest.includes('@') ? dest : `x@${dest}`) : null;
    return { category: 'network', kind: 'remote-login', sentence: host ? `Log in to ${host} over SSH` : 'Log in to another machine over SSH' };
  }
  if (COPY_REMOTE.has(prog)) {
    const pos = operands(prog, args);
    const remoteIdx = pos.findIndex((p) => hostOf(p) !== null && /:/.test(p) && !/^[a-z]+:\/\//i.test(p));
    if (remoteIdx === -1 && prog === 'rsync') return null;
    const host = remoteIdx !== -1 ? safeHost(pos[remoteIdx]) : null;
    const where = host ?? 'another machine';
    return { category: 'network', kind: 'remote-copy', sentence: remoteIdx === pos.length - 1 ? `Copy files to ${where} (${prog})` : `Copy files from ${where} (${prog})` };
  }
  if (RAW_SOCKETS.has(prog)) {
    const host = operands(prog, args)
      .filter((a) => (/[A-Za-z]/.test(a) ? /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(a) : /^\d{1,3}(?:\.\d{1,3}){3}$/.test(a)))
      .map((a) => safeHost(`x@${a}`)).find((h) => h && !isWithheld(h));
    return { category: 'network', kind: 'raw-socket', sentence: host ? `Open a raw network connection to ${host} (${prog})` : `Open a raw network connection (${prog})` };
  }
  if ((prog === 'npm' || prog === 'pnpm' || prog === 'yarn') && args[0] === 'publish') {
    return { category: 'network', kind: 'publish', sentence: `Publish a package to the ${prog} registry` };
  }
  return null;
}

function formatAge(seconds: number): string | null {
  if (!Number.isFinite(seconds) || seconds < 0) return null;
  const unit = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;
  if (seconds < 60) return unit(Math.round(seconds), 'second');
  if (seconds < 3600) return unit(Math.round(seconds / 60), 'minute');
  if (seconds < 86_400) return unit(Math.round(seconds / 3600), 'hour');
  return unit(Math.round(seconds / 86_400), 'day');
}

interface ProcFacts { name: string | null; age: string | null; cwd: string | null; startedByAgent: boolean }

/** Linux /proc facts about one PID. Every read is best-effort; nothing here
 *  ever throws, and every string passes `safeTarget` before it can be shown.
 *  `startedByAgent` is true only when the PID's ancestry reaches
 *  `ctx.agentPid` — the caller passes that only when the process is this
 *  agent's own session (Claude Code), never a shared gateway. */
function procFacts(pid: number, ctx: ShellContext): ProcFacts | null {
  const root = ctx.procRoot ?? (process.platform === 'linux' ? '/proc' : null);
  if (!root) return null;
  const read = (p: string) => {
    try { return readFileSync(join(root, p), 'utf8').slice(0, 4096); } catch { return null; }
  };
  const statOf = (id: number) => {
    const raw = read(`${id}/stat`);
    if (!raw) return null;
    const fields = raw.slice(raw.lastIndexOf(')') + 2).trim().split(/\s+/);
    return { ppid: Number(fields[1]), start: Number(fields[19]) };
  };
  const own = statOf(pid);
  const commRaw = read(`${pid}/comm`)?.trim() ?? null;
  if (!own && !commRaw) return null;
  const name = commRaw && /^[A-Za-z0-9._+:-]{1,32}$/.test(commRaw) && safeTarget(commRaw, 32) === commRaw ? commRaw : null;
  let age: string | null = null;
  const uptime = Number(read('uptime')?.split(/\s+/)[0]);
  // Linux reports start time in clock ticks; USER_HZ is 100 on every
  // mainstream build. An age off by a tick-rate is still "about N minutes".
  if (own && Number.isFinite(own.start) && Number.isFinite(uptime)) age = formatAge(uptime - own.start / 100);
  let cwd: string | null = null;
  try {
    const shown = quoted(readlinkSync(join(root, `${pid}/cwd`)), 32);
    if (!isWithheld(shown)) cwd = shown;
  } catch { /* not ours to read — the card just says less */ }
  let startedByAgent = false;
  if (own && ctx.agentPid && ctx.agentPid > 1) {
    let cur = own.ppid;
    for (let hop = 0; hop < 32 && Number.isFinite(cur) && cur > 1; hop += 1) {
      if (cur === ctx.agentPid) { startedByAgent = true; break; }
      cur = statOf(cur)?.ppid ?? 0;
    }
  }
  return { name, age, cwd, startedByAgent };
}

function describeKill(args: string[], ctx: ShellContext): Described {
  // The first dash word is the signal (`-9`, `-KILL`, `-s KILL`); after it, or
  // after `--`, a dash number is a process group, and `-1` is every process
  // the caller may signal.
  const targets: string[] = [];
  let signalSeen = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--') { targets.push(...args.slice(i + 1)); break; }
    if (/^(?:-s|-n|--signal)$/.test(a)) { i += 1; signalSeen = true; continue; }
    if (isFlag(a) && !signalSeen) { signalSeen = true; continue; }
    targets.push(a);
  }
  if (targets.includes('-1')) return { category: 'stop', sentence: 'Stop ALL your programs' };
  // PID 0 is the caller's own process group (#648 r3 R5).
  if (targets.some((t) => /^0+$/.test(t))) return { category: 'stop', sentence: 'Stop all programs in this group' };
  const groups = targets.filter((t) => /^-\d{1,9}$/.test(t));
  const pids = targets.filter((t) => /^\d{1,9}$/.test(t)).map(Number);
  // A job or a name beside the numbers is not in the sentence.
  const partial = targets.length > groups.length + pids.length;
  if (groups.length > 0) {
    return { category: 'stop', sentence: `Stop a whole group of programs (group ${groups[0].slice(1)})${andMore(groups.length + pids.length - 1)}` };
  }
  if (pids.length === 0 && targets.some((t) => /^%\d*$/.test(t))) return { category: 'stop', sentence: 'Stop a background job in its own shell', partial: targets.length > 1 };
  if (pids.length === 0) return { category: 'stop', sentence: 'Stop a running program', partial };
  if (pids.length > 1) return { category: 'stop', sentence: `Stop ${pids.length} running programs (PIDs ${pids.slice(0, 4).join(', ')}${pids.length > 4 ? ', …' : ''})`, partial };
  const pid = pids[0];
  const facts = procFacts(pid, ctx);
  if (!facts) return { category: 'stop', sentence: `Stop a running program (PID ${pid})`, partial };
  const detail = [facts.name ?? `PID ${pid}`, facts.cwd ? `in ${facts.cwd}` : null].filter(Boolean).join(', ');
  if (facts.startedByAgent && facts.age) return { category: 'stop', sentence: `Stop a program it started ${facts.age} ago (${detail})`, partial };
  if (facts.startedByAgent) return { category: 'stop', sentence: `Stop a program it started (${detail})`, partial };
  return { category: 'stop', sentence: `Stop a running program (${detail}${facts.name ? `, PID ${pid}` : ''}${facts.age ? `, running for ${facts.age}` : ''})`, partial };
}

function describeStop(prog: string, args: string[], ctx: ShellContext): Described | null {
  if (prog === 'kill') return describeKill(args, ctx);
  if (prog === 'pkill' || prog === 'killall') {
    const full = args.some((a) => a === '-f' || a === '--full');
    const names = operands(prog, args);
    if (names.length === 0) return { category: 'stop', sentence: 'Stop running programs by name' };
    const shown = quoted(names[names.length - 1], 48);
    if (full) return { category: 'stop', sentence: `Stop every program whose command line matches: ${shown}` };
    return { category: 'stop', sentence: `Stop every program named ${shown}${ctx.phone ? andMore(names.length - 1) : ''}` };
  }
  if (prog === 'systemctl' || prog === 'service' || prog === 'launchctl') {
    const pos = operands(prog, args);
    const [verb, unit] = prog === 'service' ? [pos[1], pos[0]] : [pos[0], pos[1]];
    const name = unit ? quoted(unit, 48) : 'a service';
    // Only systemctl takes a list of units; launchctl's second word is a path.
    const units = andMore(ctx.phone && prog === 'systemctl' ? pos.length - 2 : 0);
    const partial = prog !== 'systemctl' && pos.length > 2;
    switch (verb) {
      case 'stop': case 'kill': case 'unload': case 'bootout': return { category: 'stop', sentence: `Stop the service: ${name}${units}`, partial };
      case 'disable': return { category: 'stop', sentence: `Stop the service from starting at boot: ${name}${units}` };
      case 'mask': return { category: 'stop', sentence: `Block the service from running at all: ${name}${units}` };
      case 'restart': case 'reload': case 'try-restart': return { category: 'stop', sentence: `Restart the service: ${name}${units}`, partial };
      default: {
        const v = verb && SERVICE_VERBS.has(verb) ? verb : null;
        return { category: 'system', sentence: v ? `Change a system service: ${name} (${prog} ${v})` : `Change a system service (${prog})` };
      }
    }
  }
  return null;
}

const DISK_SIGNAL_RE = /disk|block-device|format-filesystem|shred-device|dd-overwrite/;

/** A step after its wrappers. `feed` is the download whose output an
 *  interpreter in the same pipeline runs (#648 r3 R5). */
interface Step {
  seg: Segment;
  u: Unwrapped;
  feed?: Step;
}

/** A deleting `find`, as its words say it. */
interface FindDeletes {
  /** The files it finds go: `-delete`, or a bare `{}`. */
  found: boolean;
  /** Where it looks. Empty when it names no folder. */
  roots: string[];
  /** Every other operand of its delete commands. */
  others: string[];
  /** All of `others` are taken in each folder it finds a file in (`-execdir`). */
  inEach: boolean;
  /** One folder, the files found there, and nothing else. */
  plain: boolean;
  /** A word of it is not known here, so what it deletes is not said. */
  unclear: boolean;
}

const FIND_TESTS = new Set(sw('-name -iname -path -ipath -wholename -iwholename -regex -iregex -lname -ilname -type -xtype -size -mtime -mmin -atime -amin -ctime -cmin -newer -anewer -cnewer -maxdepth -mindepth -user -group -uid -gid -perm -links -inum -samefile -fstype -regextype -printf'));
const FIND_WORDS = new Set(sw('-delete -print -print0 -ls -depth -xdev -mount -prune -quit -empty -true -false -o -or -a -and -not ! ( ) , -readable -writable -executable -nouser -nogroup -follow -daystart -noleaf -ignore_readdir_race -warn -nowarn'));
const FIND_RUNS = /^-(?:exec|ok)(?:dir)?$/;
const DELETE_PROGRAM = /^(?:rm|shred|unlink)$/;

/** `null` for a `find` that deletes nothing. */
function findDeletes(args: string[]): FindDeletes | null {
  if (!args.some((a, i) => a === '-delete' || (FIND_RUNS.test(a) && DELETE_PROGRAM.test(basename(args[i + 1] ?? ''))))) return null;
  let i = 0;
  while (/^-(?:[HLP]|O\d)$/.test(args[i] ?? '')) i += 1;
  const switches = i;
  const roots: string[] = [];
  while (i < args.length && !/^[-(!,]/.test(args[i])) { roots.push(args[i]); i += 1; }
  if (args.includes('')) return { found: false, roots: roots.filter(Boolean), others: [], inEach: false, plain: false, unclear: true };
  const others = new Set<string>();
  let [found, elsewhere] = [false, false];
  const unclear: FindDeletes = { found: false, roots, others: [], inEach: false, plain: false, unclear: true };
  while (i < args.length) {
    const a = args[i];
    if (FIND_TESTS.has(a) || /^-newer[aBcm][aBcmt]$/.test(a)) {
      if (args[i + 1] === undefined) return unclear;
      i += 2;
    } else if (FIND_WORDS.has(a)) {
      if (a === '-delete') found = true;
      i += 1;
    } else if (FIND_RUNS.test(a)) {
      const prog = basename(args[i + 1] ?? '');
      const rest = args.slice(i + 2);
      const end = rest.findIndex((w, k) => w === ';' || (w === '+' && rest[k - 1] === '{}'));
      const call = parseArgs(prog, end === -1 ? [] : rest.slice(0, end));
      if (!DELETE_PROGRAM.test(prog) || !isTrustedProgram(args[i + 1]) || call.unknownLong || call.operands.length === 0) return unclear;
      for (const w of call.operands) {
        if (w === '{}') { found = true; continue; }
        others.add(w);
        if (!a.endsWith('dir') || /^[/~$`]/.test(w)) elsewhere = true;
      }
      i += 3 + end;
    } else return unclear;
  }
  // The `-delete` was a value (`-name -delete`).
  if (!found && others.size === 0) return null;
  return { found, roots, others: [...others], inEach: others.size > 0 && !elsewhere, plain: found && others.size === 0 && roots.length < 2 && switches === 0, unclear: false };
}

/** The most sensitive of `names` through the safe formatter, and how many more. */
const nameOne = (names: readonly string[], max: number) => `${quoted(mostSensitive([...names]), max)}${andMore(names.length - 1)}`;

/** A `crontab` or `at` call: whose jobs, and whether it only takes jobs away. */
function scheduleCall(prog: string, args: string[]): { account: string | undefined; removes: boolean } {
  const p = parseArgs(prog, args, { value: prog === 'crontab' ? 'u' : 'fqt' });
  const has = (names: string[]) => hasOption(p, names);
  if (prog === 'at') return { account: undefined, removes: has(['-d', '-r']) && !has(['-f', '-t']) };
  return { account: optionValues(p, ['-u']).pop(), removes: has(['-r']) && p.options.every(([o]) => /^-[riu]$/.test(o)) && p.operands.length === 0 };
}

/** Programs that only print. */
const ONLY_READS = new Set(['echo', 'true', 'pwd', 'cd', 'sleep', 'cat', 'ls', 'head', 'tail', 'wc', 'grep', 'ps']);
const ENDING_SIGNAL = /^(?:(?:SIG)?(?:TERM|KILL|INT|QUIT)|15|9|2|3)$/i;

/** Is this step on the short list of those known to set nothing up? Read from
 *  the program and its words, never from what the card calls it. A restart is
 *  not on it: restarting a timer arms it. */
function setsNothingUp({ u: { prog, args } }: Step): boolean {
  if (ONLY_READS.has(prog)) return true;
  if (prog === 'crontab' || prog === 'at') {
    const { options, operands: files } = parseArgs(prog, args, { value: 'u' });
    const lists = prog === 'crontab' && files.length === 0 && options.some(([o]) => o === '-l') && options.every(([o]) => /^-[lu]$/.test(o));
    return lists || scheduleCall(prog, args).removes;
  }
  if (prog === 'systemctl') {
    const [verb, ...units] = args.filter((a) => !/^(?:--now|--user|--system|--quiet|-q|--no-block|--no-pager)$/.test(a));
    return verb === 'stop' && units.length > 0 && !units.some(isFlag);
  }
  if (prog === 'service') return args.length === 2 && /^\w[\w@.-]*$/.test(args[0]) && args[1] === 'stop';
  if (prog === 'kill' || prog === 'pkill' || prog === 'killall') {
    const named = args[0] === '-s' ? args[1] ?? '' : /^-[A-Z0-9]+$/.test(args[0] ?? '') ? args[0].slice(1) : null;
    if (named !== null && !ENDING_SIGNAL.test(named)) return false;
    const targets = named === null ? args : args.slice(args[0] === '-s' ? 2 : 1);
    return targets.length > 0 && !targets.some(isFlag);
  }
  return false;
}

/** Does `command` take jobs off the schedule, with every other step on
 *  the list above? False whenever a part of it is not fully understood. */
function onlyRemovesJobs(command: string): boolean {
  try {
    const { segments, truncated, doubts } = parseShell(command);
    const unclear = (ds: Iterable<ShellDoubt>) => [...ds].some((d) => OUTSIDE_UNDERSTOOD_SUBSET[d].effect === 'generic');
    if (truncated || segments.length > MAX_ATTRIBUTED || unclear(doubts)) return false;
    const steps = segments.map((seg) => ({ seg, u: unwrap(seg) }));
    const removes = ({ u }: Step) => (u.prog === 'crontab' || u.prog === 'at') && scheduleCall(u.prog, u.args).removes;
    return steps.some(removes) && steps.every((step) => step.seg.writes.length === 0 && isTrustedProgram(step.u.argv0)
      && !unclear(stepDoubts(step.seg, step.u, false, false))
      && setsNothingUp(step));
  } catch { return false; }
}

function describeProgram(step: Step, ctx: ShellContext): Described | null {
  const { seg } = step;
  const { prog, argv0, args } = step.u;
  if (!prog) {
    return seg.writes.length > 0 ? { category: 'write', sentence: pathPhrase('Write to', seg.writes) } : null;
  }
  if (!isTrustedProgram(argv0)) {
    // Not the system's own program, whatever it is called (#648 r2 S4).
    const dir = dirname(argv0);
    const where = dir === '.' ? 'this folder' : quoted(dir, 40);
    return { category: 'script', sentence: `Run a program from ${where}: ${quoted(argv0)}` };
  }
  const writes = seg.writes.filter((w) => !isBitBucket(w));
  const pos = operands(prog, args);
  if (READERS.has(prog)) {
    // `cat SRC > /dev/tcp/host/port` sends SRC to host (#648 r6 B2).
    const socket = socketSend(seg, step.u);
    if (socket) return { category: 'network', kind: 'send', sentence: sendPhrase(socket.files, socket.host) };
    // `cat SRC > DST` copies SRC: the card names the source, not just the
    // harmless-looking destination (#648 r2 S3). `sort -o`, `uniq IN OUT`
    // and `xxd IN OUT` write as well (#648 r3 R3).
    const io = writerOutputs(prog, args);
    const inputs = io ? io.inputs : pos;
    const outputs = [...(io?.outputs ?? []), ...writes];
    if (outputs.length > 0) {
      const dest = mostSensitive(outputs);
      const more = andMore(outputs.length - 1);
      if (inputs.length > 0) return { category: 'move', sentence: `${copyPhrase(inputs, dest)}${more}` };
      return { category: 'write', sentence: `${pathPhrase('Write to', [dest])}${more}` };
    }
    if (prog === 'yq' && args.some((a) => /^(?:-i|--inplace)$/.test(a))) {
      const files = pos.slice(/^(?:e|eval|ea|eval-all)$/.test(pos[0] ?? '') ? 2 : 1);
      return files.length > 0 ? { category: 'write', sentence: pathPhrase('Change', files) } : null;
    }
    const inputsRead = inputs.length > 0 ? inputs : seg.reads;
    if (inputsRead.length === 0) return { category: 'read', sentence: `Read input (${prog})` };
    return { category: 'read', sentence: pathPhrase('Read', inputsRead) };
  }
  if (SEARCHERS.has(prog)) {
    // With `-e PATTERN` / `-f FILE` the pattern is not an operand.
    const patternByFlag = args.some((a) => /^(?:-[ef]|--regexp|--file)(?:=.*)?$/.test(a));
    const files = patternByFlag ? pos : pos.slice(1);
    return files.length === 0
      ? { category: 'read', kind: 'search', sentence: `Search inside files (${prog})` }
      : { category: 'read', kind: 'search', sentence: searchesFolders(prog, args) ? searchPhrase(files) : pathPhrase('Search inside', files) };
  }
  if (DELETERS.has(prog)) {
    const recursive = prog === 'rmdir' || args.some((a) => /^-[A-Za-z]*[rR][A-Za-z]*$/.test(a) || a === '--recursive');
    if (pos.length === 0) return { category: 'delete', sentence: 'Delete files' };
    const target = quoted(mostSensitive(pos));
    if (pos.length > 1) {
      return { category: 'delete', sentence: `${recursive ? 'Delete folders and everything in them' : 'Delete files'}: ${target}${andMore(pos.length - 1)}` };
    }
    return { category: 'delete', sentence: recursive ? `Delete a folder and everything in it: ${target}` : `Delete a file: ${target}` };
  }
  if (prog === 'find') {
    const find = ctx.phone ? findDeletes(args) : null;
    if (find) {
      const sentence = find.unclear ? "Delete some files (I can't tell which)"
        : find.found ? `Delete the files it finds under: ${find.roots.length > 0 ? nameOne(find.roots, 60) : 'the current folder'}${andMore(find.others.length)}` : `Delete something: ${nameOne(find.others, 40)}`;
      return { category: 'delete', sentence, partial: !find.plain, find };
    }
    const deletes = !ctx.phone && (args.includes('-delete')
      || args.some((a, i) => (a === '-exec' || a === '-execdir') && /^(?:rm|shred|unlink)$/.test(basename(args[i + 1] ?? ''))));
    const root = args[0] && !args[0].startsWith('-') && !args[0].startsWith('(') && args[0] !== '!' ? quoted(args[0]) : null;
    if (deletes) return { category: 'delete', sentence: `Delete the files it finds under: ${root ?? 'the current folder'}` };
    return { category: 'read', kind: 'search', sentence: root ? `Search for files under: ${root}` : 'Search for files' };
  }
  if (prog === 'mv' || prog === 'cp' || prog === 'install' || prog === 'ln') {
    const p = parseArgs(prog, args);
    // `-t DIR` names the destination up front; every operand is a source (#648 r3 R3).
    const targetDir = optionValues(p, ['-t', '--target-directory']).pop();
    if (prog === 'install' && args.some((a) => /^(?:-[A-Za-z]*d[A-Za-z]*|--directory)$/.test(a))) {
      return pos.length > 0 ? { category: 'write', sentence: `Create a folder: ${quoted(mostSensitive(pos))}${andMore(pos.length - 1)}` } : null;
    }
    if (pos.length === 0) return { category: 'move', sentence: `Move or copy files (${prog})` };
    const dst = targetDir ?? (pos.length > 1 ? pos[pos.length - 1] : null);
    const sources = targetDir !== undefined || !dst ? pos : pos.slice(0, -1);
    const src = mostSensitive(sources);
    const verb = prog === 'mv' ? 'Move' : prog === 'ln' ? 'Link' : 'Copy';
    const loc = locationOf(src);
    const what = sources.length > 1 ? `${sources.length} files, including one${loc}` : `a file${loc}`;
    return {
      category: 'move',
      sentence: dst ? `${verb} ${what}: ${quoted(src, 40)} → ${quoted(dst, 40)}` : `${verb} ${what}: ${quoted(src)}`,
    };
  }
  if (['chmod', 'chown', 'chgrp', 'setfacl', 'chattr'].includes(prog)) {
    const recursive = args.some((a) => /^-[A-Za-z]*R[A-Za-z]*$/.test(a) || a === '--recursive');
    const paths = pos.length > 1 ? pos.slice(1) : pos;
    if (paths.length === 0) return { category: 'perms', sentence: `Change file permissions (${prog})` };
    const target = mostSensitive(paths);
    // `chmod -x a b` and `--reference` have no mode or owner word: the first word cut off above is a file.
    const led = prog === 'chmod' ? /^(?:[0-7]{1,5}|[ugoa]*[+=-].*)$/.test(pos[0]) : (prog === 'chown' || prog === 'chgrp') && !args.some((a) => a.startsWith('--reference'));
    const partial = pos.length > 1 && !led;
    const what = recursive ? 'a folder and everything in it' : 'a file';
    return { category: 'perms', sentence: `Change who can access ${what}${locationOf(target)}: ${quoted(target)}${andMore(paths.length - 1)}`, partial };
  }
  const sedInPlace = prog === 'sed' && args.some((a) => /^-[A-Za-z]*i/.test(a) || a.startsWith('--in-place'));
  if (prog === 'tee' || prog === 'touch' || prog === 'truncate' || prog === 'mkdir' || EDITORS.has(prog) || sedInPlace) {
    const scriptByFlag = prog === 'sed' && args.some((a) => /^(?:-[ef]|--expression|--file)(?:=.*)?$/.test(a));
    const files = prog === 'sed' && !scriptByFlag ? pos.slice(1) : pos;
    if (files.length === 0) return { category: 'write', sentence: `Change a file (${prog})` };
    if (prog === 'truncate') return { category: 'write', sentence: pathPhrase('Empty', files) };
    if (prog === 'mkdir') return { category: 'write', sentence: `Create a folder: ${quoted(files[0])}${andMore(files.length - 1)}` };
    return { category: 'write', sentence: pathPhrase(EDITORS.has(prog) ? 'Edit' : 'Change', files) };
  }
  if (writes.length > 0 && (prog === 'echo' || prog === 'printf')) {
    return { category: 'write', sentence: pathPhrase('Write to', writes) };
  }
  if (prog === 'git') return describeGit(args, ctx);
  if (INTERPRETERS.has(prog)) {
    const run = interpreterRun(prog, args);
    if (run.stdin && step.feed) {
      // A download piped into an interpreter: one action, in the owner's words (#648 r3 R5).
      const host = httpHost(step.feed.u.prog, step.feed.u.args);
      return { category: 'fetch-run', sentence: `Download from ${host ?? 'a web address it could not show safely'} and run it` };
    }
    if (run.module !== undefined) return { category: 'script', sentence: `Run the ${quoted(run.module, 40)} module (${prog})` };
    if (run.script !== undefined) {
      const script = run.script;
      return LOOKS_LIKE_FILE.test(script)
        ? { category: 'script', sentence: `Run a script: ${quoted(script)} (${prog})` }
        : { category: 'script', sentence: `Run a ${prog} script (name not shown)` };
    }
    return null;
  }
  const net = describeNetworkTool(prog, args, ctx, writes);
  if (net) return net;
  const install = describeInstall(prog, args);
  if (install) return install;
  if (RUNNERS.has(prog)) {
    return { category: 'install', kind: 'run-package', partial: args.some((a) => /^(?:-p|--package|--with)(?:=|$)/.test(a)), sentence: pos[0] ? `Download and run a package: ${quoted(pos[0], 40)} (${prog})` : `Download and run a package (${prog})` };
  }
  const stop = describeStop(prog, args, ctx);
  if (stop) return stop;
  if (prog === 'crontab' && !ctx.phone) {
    return args.includes('-r')
      ? { category: 'scheduler', sentence: 'Remove all of its scheduled jobs (crontab -r)' }
      : { category: 'scheduler', sentence: 'Change scheduled jobs (crontab)' };
  }
  if (prog === 'crontab') {
    const { account, removes } = scheduleCall(prog, args);
    const known = account !== undefined && account !== '' && !/[$`*?]/.test(account);
    const name = known ? quoted(account, 20) : '';
    const whose = account === undefined ? '' : !known ? ' for an account it could not identify' : isWithheld(name) ? " for an account it can't show" : ` for account ${name}`;
    // With the account the line has no room for the command's name as well.
    return { category: 'scheduler', sentence: `${removes ? 'Remove all' : 'Change'} scheduled jobs${whose || (removes ? ' (crontab -r)' : ' (crontab)')}` };
  }
  if (ctx.phone && prog === 'at' && scheduleCall(prog, args).removes) return { category: 'scheduler', sentence: 'Remove scheduled jobs (at)' };
  if (['at', 'batch', 'systemd-run', 'schtasks'].includes(prog)) {
    return { category: 'scheduler', sentence: `Schedule a job to run later (${prog})` };
  }
  if (['iptables', 'ip6tables', 'ufw', 'nft', 'firewall-cmd', 'netplan', 'pfctl'].includes(prog)) {
    return { category: 'firewall', sentence: `Change firewall or network rules (${prog})` };
  }
  // Disk tools are recognised by the guard's own disk signals plus the device
  // they name, rather than by a second list of program names here.
  const outFile = args.find((a) => a.startsWith('of='))?.slice(3);
  const device = pos.find((p) => p.startsWith('/dev/')) ?? (outFile?.startsWith('/dev/') ? outFile : undefined);
  if (device && ctx.signals.some((s) => DISK_SIGNAL_RE.test(s))) {
    const shownProg = safeProgram(prog);
    return { category: 'disk', sentence: `Change or erase a disk: ${quoted(device)}${shownProg ? ` (${shownProg})` : ''}` };
  }
  if (outFile) return { category: 'write', sentence: `Write raw data over: ${quoted(outFile)}` };
  if (['reboot', 'shutdown', 'halt', 'poweroff'].includes(prog)) {
    return { category: 'system', sentence: 'Restart or shut down this machine' };
  }
  if (prog === 'history' && args.includes('-c')) return { category: 'write', sentence: 'Clear the shell history' };
  const shown = safeProgram(prog);
  if (!shown) return null;
  // Only an allowlisted subcommand word of a known tool (#648 r2 S8): the
  // first argument of anything else is free-form and may be a secret.
  const sub = args[0] && own(SUBCOMMANDS, prog)?.has(args[0]) ? args[0] : null;
  return { category: 'other', sentence: `Run ${shown}${sub ? ` ${sub}` : ''} (other details not shown)` };
}

/** Programs whose sentence already names where they write. */
const NAMES_OWN_WRITES = new Set([...READERS, ...HTTP_CLIENTS, 'echo', 'printf', 'tee']);

/** One step as a sentence: the program's, then where its redirects write
 *  (#648 r3 R3), then the privilege marker. */
function describeStep(step: Step, ctx: ShellContext): (Described & { step: Step }) | null {
  const base = describeProgram(step, ctx);
  if (!base) return null;
  let sentence = base.sentence;
  let wrote = '';
  const writes = step.seg.writes.filter((w) => !isBitBucket(w));
  if (writes.length > 0 && step.u.prog && !NAMES_OWN_WRITES.has(step.u.prog)) {
    const dest = mostSensitive(writes);
    if (!sentence.includes(quoted(dest))) wrote = ` and write to ${quoted(dest)}${andMore(writes.length - 1)}`;
    sentence += wrote;
  }
  return { ...base, sentence: withSudo(sentence, step), step, ...(wrote ? { wrote } : {}) };
}

function withSudo(sentence: string, step: Step): string {
  if (step.u.sudo === 'admin') return `${sentence}, as administrator (sudo)`;
  if (step.u.sudo === 'user') return `${sentence}, as another user (sudo)`;
  return sentence;
}

// ── Data flow: what a sender sends (#648 r5 R1) ─────────────────────────────

const NO_WEB_HOST = 'a web address it could not show safely';
/** A curl `-F name=@file` / `name=<file` part: the file it uploads. */
const FORM_FILE = /^[^=]*=[@<]([^;]*)/;

/** What a sending step sends: its own upload files, and whether it sends its
 *  stdin. Null when the step is not a sender; scp and rsync are one only in a
 *  call that is such a send and nothing else (`alone`). They send nothing of
 *  what `<` gives them. */
function senderOf(step: Step, alone: boolean): { dest: string | null; files: string[]; stdin: boolean } | null {
  const { prog, argv0, args } = step.u;
  if (!isTrustedProgram(argv0)) return null;
  const files: string[] = [];
  let stdin = false;
  let dest: string | null;
  const source = (v: string) => {
    if (v === '-' || v === '.' || v === '/dev/stdin') stdin = true;
    else if (v) files.push(v);
  };
  if (HTTP_CLIENTS.has(prog)) {
    const sends = args.some((a) => SENDS_BODY.test(a))
      || args.some((a, i) => /^(?:-X|--request|--method)$/.test(a) && WRITE_METHOD.test(args[i + 1] ?? ''));
    if (!sends) return null;
    const p = parseArgs(prog, args);
    for (const [flag, value] of p.options) {
      if (/^(?:-d|--data|--data-binary|--data-ascii|--data-urlencode|--json)$/.test(flag) && value.includes('@')) {
        source(value.slice(value.indexOf('@') + 1));
      } else if (/^(?:-F|--form)$/.test(flag)) {
        const m = FORM_FILE.exec(value);
        if (m) source(m[1]);
      } else if (/^(?:-T|--upload-file|--post-file|--body-file)$/.test(flag)) {
        source(value);
      }
    }
    dest = httpHost(prog, args);
  } else if (RAW_SOCKETS.has(prog)) {
    stdin = true;
    dest = operands(prog, args)
      .filter((a) => (/[A-Za-z]/.test(a) ? /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(a) : /^\d{1,3}(?:\.\d{1,3}){3}$/.test(a)))
      .map((a) => safeHost(`x@${a}`)).find((h) => h && !isWithheld(h)) ?? null;
  } else {
    const copy = alone ? copyToHost(prog, args) : null;
    if (!copy) return null;
    files.push(...copy.files);
    const host = safeHost(`x@${copy.host}`);
    dest = host && !isWithheld(host) ? host : 'another machine';
  }
  return { dest, files, stdin };
}

/** Plain readers a sender's stdin may come from: they pass a file through
 *  unchanged or re-encoded. `tee` passes its own stdin on. A reader takes its
 *  stdin only without an operand or for `-`, and of several `<` the last one
 *  counts (`filesGiven` in `host-sends.ts` reads them the same way). A `tee` with a
 *  `<` is a source only in a call that is one send and nothing else (`alone`), and
 *  there a `tee` that prints a text of its own is none. */
function readerSources(step: Step, alone: boolean): { files: string[]; stdin: boolean } | null {
  const { prog, argv0, args } = step.u;
  if (!isTrustedProgram(argv0) || step.seg.elsewhere || step.seg.writes.some((w) => !isBitBucket(w))) return null;
  const given = typeof step.seg.stdin === 'string' ? [step.seg.stdin] : [];
  if (prog === 'tee' && alone && !teePassesOn(args)) return null;
  if (prog === 'tee') return given.length === 0 || alone ? { files: given, stdin: given.length === 0 } : null;
  const pos = readerOperands(prog, args);
  if (!pos) return null;
  const files = pos.filter((f) => f !== '-');
  const takesStdin = pos.length === 0 || files.length < pos.length;
  if (takesStdin) files.push(...given);
  return { files, stdin: takesStdin && given.length === 0 };
}

/** Whether these steps are one send to a host named without a URL and nothing
 *  else: the last one sends and has no option with another effect (`onlySends`),
 *  those before it are plain readers that feed it, none writes a file, and none has
 *  an assignment in front, which can change what a program does. */
function isSendAlone(steps: Step[]): boolean {
  const last = steps[steps.length - 1];
  const sender = senderOf(last, true);
  if (!sender || !onlySends(last.u.prog, last.u.args)) return false;
  if (steps.length > 1 && (!sender.stdin || last.seg.stdin !== undefined)) return false;
  return steps.every((s, i) => {
    if (s.u.assigns.length > 0 || s.seg.stdin === null) return false;
    const written = [...s.seg.writes, ...(writerOutputs(s.u.prog, s.u.args)?.outputs ?? [])];
    if (written.some((w) => !isBitBucket(w))) return false;
    if (s === last) return true;
    const source = readerSources(s, true);
    return source !== null && (i === 0 || source.stdin);
  });
}

interface Flow extends Described {
  step: Step;
  /** Every step this sentence stands for: the sender's whole pipeline. */
  members: Step[];
}

/**
 * A pipeline that sends data, described by where the data goes:
 * `cat ./readme.txt | curl -d @- https://example.com/in` → `Send a file
 * ("./readme.txt") to example.com`. The files are the sender's own upload
 * files, its `<` reads (`alone`: the last one, and none for a copy), and — when
 * it sends its stdin — files read upstream through plain readers. A source the
 * card cannot follow names no file.
 */
function describeSendFlow(pipelineSteps: Step[], alone: boolean): Flow | null {
  const at = pipelineSteps.findIndex((s) => senderOf(s, alone) !== null);
  if (at === -1 || pipelineSteps.slice(at + 1).some((s) => senderOf(s, alone) !== null)) return null;
  const step = pipelineSteps[at];
  const sender = senderOf(step, alone)!;
  if (writerOutputs(step.u.prog, step.u.args)?.outputs.length || step.seg.writes.some((w) => !isBitBucket(w))) return null;
  const given = !alone ? step.seg.reads : sender.stdin && step.seg.stdin ? [step.seg.stdin] : [];
  const files = [...sender.files, ...given];
  if (sender.stdin && given.length === 0) {
    for (let i = at - 1; i >= 0; i -= 1) {
      const src = readerSources(pipelineSteps[i], alone);
      if (!src) break;
      files.push(...src.files);
      if (!src.stdin) break;
    }
  }
  const raw = RAW_SOCKETS.has(step.u.prog);
  const dest = sender.dest ?? (raw ? 'another machine' : NO_WEB_HOST);
  const sentence = files.length > 0 ? sendPhrase(files, dest) : `Send data to ${dest} (${step.u.prog})`;
  return { category: 'network', kind: 'send', sentence: withSudo(sentence, step), step, members: pipelineSteps, ...(alone ? { files } : {}) };
}

/** Does this WHAT show `cls`? Read from the sentence and its kind. */
function showsClass(d: Described, cls: SignalClass): boolean {
  const s = d.sentence;
  const namesTarget = /"|\(withheld/.test(s) && ['read', 'write', 'delete', 'move', 'perms', 'script', 'network'].includes(d.category);
  switch (cls) {
    case 'none': return true;
    case 'send':
      // A git push names its remote, or says honestly that the host is unknown (r3 R2).
      if (d.category === 'git') return /^(?:Force-push to |Delete a branch on )/.test(s);
      return d.category === 'network' && /^(?:Send |Copy files to |Publish |Open a raw network connection to |Log in to (?!another machine))/.test(s)
        && !s.includes(NO_WEB_HOST) && !/ to another machine\b/.test(s);
    case 'target': return namesTarget || /shell history/.test(s);
    case 'change': return ['write', 'delete', 'move', 'perms', 'disk'].includes(d.category);
    case 'delete': return d.category === 'delete' || (d.category === 'git' && /^Delete /.test(s));
    case 'move': return d.category === 'move' || (d.category === 'network' && /^Copy /.test(s));
    case 'perms': return d.category === 'perms';
    case 'stop': return d.category === 'stop';
    case 'install': return d.category === 'install';
    case 'fetch-run': return d.category === 'fetch-run';
    case 'git': return d.category === 'git' || (d.category === 'network' && /\(git [a-z-]+\)$/.test(s.replace(/, as .*\(sudo\)$/, '')));
    case 'scheduler': return d.category === 'scheduler';
    case 'persist': return d.category === 'scheduler' || namesTarget;
    case 'firewall': return d.category === 'firewall';
    case 'disk': return d.category === 'disk' || (d.category === 'write' && /^Write raw data over/.test(s));
    case 'script': return d.category === 'script';
    case 'admin': return / \(sudo\)/.test(s);
  }
}

/** Which kind of step each signal is about: used only inside the one
 *  pipeline the guard itself pins a signal to (see `describeShell`). Kinds
 *  are tried in order, so a download that is run outranks the download. */
const SIGNAL_CATEGORIES: Array<[RegExp, Category[]]> = [
  [/^(?:touch-|credential-access|modify-shell-startup|disable-action-guard)/, ['read', 'write', 'delete', 'move', 'perms', 'script']],
  [/pipe-download/, ['fetch-run', 'network']],
  [/egress|exfil/, ['network']],
  [/^(?:stop-process|service-restart)/, ['stop']],
  [/install|registry-code-exec/, ['install']],
  [/^(?:git-|force-push)/, ['git', 'network']],
  [/delete|truncate|wipe-history/, ['delete', 'write']],
  [/perms|change-permissions/, ['perms']],
  [/scheduler|persistence/, ['scheduler']],
  [/firewall/, ['firewall']],
  [DISK_SIGNAL_RE, ['disk', 'write']],
  [/move-or-copy/, ['move']],
];

const SEVERITY_RANK: Readonly<Record<string, number>> = { benign: 0, sensitive: 1, dangerous: 2, catastrophic: 3 };
/** Steps (and pipelines) the guard is re-run on to find the risky one. */
const MAX_ATTRIBUTED = 32;

/** The two signals of a push or a branch delete, and what raised each of them. */
const PUSH_SIGNALS: readonly GitPushSignal[] = ['git-force-push', 'git-delete-branch'];
const isPushSignal = (id: string) => PUSH_SIGNALS.some((s) => s === id);
type PushSources = Partial<Record<GitPushSignal, GitSignalSource>>;
interface RaisedPushSignals { sources: PushSources; effect?: GitPushEffect }
/** Which sources of a push signal the WHAT is chosen by. */
type Leads = (source: GitSignalSource | undefined) => boolean;

/**
 * Which reasons the WHAT is chosen by, next to a push setting that is only
 * written. A typed push or delete that raises a push signal leaves out what the
 * push options and settings raise, and any other reason of the call leaves out
 * the written settings. The reasons that stay are in no order here.
 */
function leadingSources(signals: readonly string[], sources: PushSources): Leads {
  const from = signals.map((s) => own<GitSignalSource | undefined>(sources, s));
  if (from.includes('typed')) return (s) => s === undefined || s === 'typed';
  return from.some((s) => s !== 'setting') ? (s) => s !== 'setting' : () => true;
}
const leading = (signals: readonly string[], sources: PushSources, leads: Leads) => signals.filter((s) => leads(own<GitSignalSource | undefined>(sources, s)));

/** The guard's own verdict on one piece of the command, with the push signals
 *  `leads` picks. Synchronous; any failure reads as "tripped nothing". */
function guardOn(text: string, leads: Leads): { signals: readonly string[]; rank: number } {
  try {
    const { verdict: v, sources } = judgeWithGitSources('Bash', { command: text });
    return { signals: Array.isArray(v.signals) ? leading(v.signals, sources, leads) : [], rank: own(SEVERITY_RANK, String(v.severity)) ?? 0 };
  } catch {
    return { signals: [], rank: 0 };
  }
}

/** The index of the piece the guard rates most dangerous among those that
 *  trip one of `wanted`, or -1. Ties go to more matched signals, then first. */
function riskiest(pieces: string[], wanted: ReadonlySet<string>, leads: Leads): number {
  let best = -1;
  let bestRank = -1;
  let bestHits = 0;
  pieces.slice(0, MAX_ATTRIBUTED).forEach((text, i) => {
    const verdict = guardOn(text, leads);
    const hits = verdict.signals.filter((s) => wanted.has(s)).length;
    if (hits === 0) return;
    if (verdict.rank > bestRank || (verdict.rank === bestRank && hits > bestHits)) {
      best = i;
      bestRank = verdict.rank;
      bestHits = hits;
    }
  });
  return best;
}

/** What `describeAction` / `describeShell` say, and how sure they are. */
export interface ActionDescription {
  /** Line 1, ready for the card. */
  text: string;
  /** False when the text is a generic or "could not summarise" line. */
  confident: boolean;
  /** Which entries of `OUTSIDE_UNDERSTOOD_SUBSET` the command met. */
  doubts: readonly ShellDoubt[];
  /** #815 A: the key of the fixed webhook WHAT (`CARD_ACTION_TEMPLATES`)
   *  that stands for this action. A key, never text from the input.
   *  Optional on the public type (`shieldcortex/defence`, #653): a consumer
   *  built against 5.17.4 may still construct `{ text, confident, doubts }`.
   *  Every producer in this module sets it; a reader treats a missing one
   *  as `'tool'`, the generic template. */
  actionClass?: CardActionClass;
  /** The signals known to be about the action this text names, and about no
   *  other part of the call. Missing or left out means not known. */
  shown?: readonly string[];
  /** @internal The deleting `find` steps of an understood command, taken
   *  together and apart from which step `text` is about. */
  find?: readonly FindFacts[];
  /** @internal The part of `text` about a redirect, where it needs a line of its own. */
  wrote?: string;
}

/** Who a step runs as, as far as the card can say. */
type RunAs = 'admin' | 'user' | 'none';

interface FindFacts extends Pick<FindDeletes, 'found' | 'inEach' | 'plain' | 'unclear'> {
  /** The folder it empties, or else searches; null when it names none that can be told. */
  folder: ((max: number) => string) | null;
  others: number;
  other: (max: number) => string;
  who: RunAs;
  more: string;
  /** What their redirects write. */
  writes: string | null;
  /** `text` is about it. */
  told: boolean;
  /** The signals this step raises and no other does; as `shown` above. */
  shown: readonly string[];
  /** Another step deletes what it finds. */
  alsoFinds: boolean;
}

/** The confidence gate's switch. Mutation checks only; nothing sets it off. */
const GATE = { enabled: true };
/** @internal Tests only: prove the gate is load-bearing by switching it off. */
export function __setConfidenceGateForTest(enabled: boolean): void {
  GATE.enabled = enabled;
}

/** The signal-coverage check's switch (#648 r5 R1). Mutation checks only. */
const COVERAGE = { enabled: true };
/** @internal Tests only: prove the coverage check is load-bearing. */
export function __setCoverageCheckForTest(enabled: boolean): void {
  COVERAGE.enabled = enabled;
}

/** The part of the command that `members` are. */
function textOf(members: Step[], steps: Step[], pipelines: string[]): string {
  if (members.length === 1) return members[0].seg.raw;
  const pipe = members[0].seg.pipeline;
  const whole = steps.filter((s) => s.seg.pipeline === pipe).every((s) => members.includes(s));
  return whole ? pipelines[pipe] : members.map((s) => s.seg.raw).join(' | ');
}

/** Steps that only move around or print, so they are never a second action. */
const DOES_NOTHING_ELSE = new Set(['cd', 'pushd', 'popd', 'pwd', 'echo', 'printf', 'true', 'sleep', 'date']);

/** Does a step outside `members`, or another pipeline, raise `signal` too? */
function raisedElsewhere(signal: string, members: Step[], steps: Step[], pipelines: string[], raises: (text: string, signal: string) => boolean): boolean {
  return steps.filter((s) => !members.includes(s)).slice(0, MAX_ATTRIBUTED).some((s) => raises(s.seg.raw, signal))
    || pipelines.slice(0, MAX_ATTRIBUTED).some((p, i) => i !== members[0].seg.pipeline && raises(p, signal));
}

/** R1: does `chosen`, standing for `members`, account for every signal? */
function coversSignals(
  chosen: Described,
  members: Step[],
  steps: Step[],
  pipelines: string[],
  signals: readonly string[],
  raises: (text: string, signal: string) => boolean,
): boolean {
  const ownText = textOf(members, steps, pipelines);
  for (const signal of signals) {
    const cls = signalClass(signal);
    if (cls === 'none') continue;
    if (!showsClass(chosen, cls)) return false;
    if (steps.length === 1 || raises(ownText, signal)) continue;
    if (raisedElsewhere(signal, members, steps, pipelines, raises)) return false;
  }
  return true;
}

/**
 * Line 1 for a shell command (#648 r3 R1: correct or generic, never
 * confidently wrong).
 *
 * Every step is checked against `OUTSIDE_UNDERSTOOD_SUBSET` first; one hit
 * anywhere makes the WHAT `GENERIC_SHELL`. Only then is a step described: a
 * multi-step command by the step that tripped the guard, never simply the
 * first one (#648 r2 S3) — the guard is re-run on each step, and the most
 * dangerous step carrying one of the verdict's signals is named. A signal
 * that only a whole pipeline trips (a download piped into an interpreter) is
 * pinned to that pipeline, and the step is chosen inside it. When nothing can
 * be pinned, the card says so instead of guessing. Last, every write to a
 * sensitive path must appear in the sentence, or it goes generic (R3).
 *
 * #815 A review r5 (B5): before any step is described, the whole command is
 * read for a credential its words carry only together
 * (`commandCarriesSplitCredential`); if one is found, every target the
 * sentence would name is withheld.
 */
export function describeShell(command: string, ctxIn: ShellContext): ActionDescription {
  const outer = commandTargetsWithheld;
  try {
    return describeParsedShell(command, ctxIn);
  } finally {
    commandTargetsWithheld = outer;
  }
}

function describeParsedShell(command: string, ctxIn: ShellContext): ActionDescription {
  const ctx: ShellContext = { ...ctxIn };
  const { segments, pipelines, truncated, doubts } = parseShell(command);
  const tooLong = truncated ? ` ${COMMAND_TOO_LONG}` : '';
  const generic = (): ActionDescription => ({ text: `${GENERIC_SHELL}${tooLong}`, confident: false, doubts: [...doubts], actionClass: 'shell' });
  if (segments.length === 0) return { text: `${UNSUMMARISABLE_SHELL}${tooLong}`, confident: false, doubts: [...doubts], actionClass: 'shell' };
  if (segments.length > MAX_STEPS) doubts.add('too-many-steps');
  const { sources, effect } = ctx.raised ?? pushSources('Bash', { command }, ctx.signals);
  const leads = leadingSources(ctx.signals, sources);
  ctx.signals = leading(ctx.signals, sources, leads);
  ctx.typed = Object.values(sources).includes('typed');
  ctx.pushEffect = effect;
  ctx.alone = segments.length === 1;
  const steps: Step[] = [];
  let dirChanged = false;
  for (const seg of segments.slice(0, MAX_STEPS)) {
    const u = unwrap(seg);
    const step: Step = { seg, u };
    // An interpreter reading stdin from a download earlier in its pipeline.
    const feed = steps.find((s) => s.seg.pipeline === seg.pipeline && HTTP_CLIENTS.has(s.u.prog) && isTrustedProgram(s.u.argv0));
    if (feed && INTERPRETERS.has(u.prog) && isTrustedProgram(u.argv0) && interpreterRun(u.prog, u.args).stdin) step.feed = feed;
    for (const d of stepDoubts(seg, u, dirChanged, step.feed !== undefined, ctx.typed, ctx.alone)) doubts.add(d);
    if (['cd', 'pushd', 'popd'].includes(u.prog) || u.chdir) dirChanged = true;
    steps.push(step);
  }
  // A truncated command has an unseen tail: it cannot be "fully understood".
  const outside = truncated || [...doubts].some((d) => OUTSIDE_UNDERSTOOD_SUBSET[d].effect === 'generic');
  if (GATE.enabled && outside) return generic();
  if (ctx.sendAlone && (pipelines.length !== 1 || !isSendAlone(steps))) return generic();
  ctx.dropGitHost = doubts.has('git-repo-option');
  // Review r5 (B5): the whole command, before any operand is chosen or cut.
  try {
    if (commandCarriesSplitCredential(command, segments)) commandTargetsWithheld = true;
  } catch {
    commandTargetsWithheld = true;
  }
  const verdicts = new Map<string, readonly string[]>();
  const signalsOf = (text: string) => {
    if (!verdicts.has(text)) verdicts.set(text, guardOn(text, leads).signals);
    return verdicts.get(text)!;
  };
  const raises = (text: string, signal: string) => signalsOf(text).includes(signal);
  // Raised by the steps a text stands for, while no other step does that kind
  // of thing: by the guard (two installs can carry two ids), or by what the step
  // is. Not claimed when a step was not looked at or not understood, or when the
  // text leaves out some of its targets.
  const shownBy = (by: Described, members: Step[]): readonly string[] => {
    const ownText = textOf(members, steps, pipelines);
    const others = steps.filter((s) => !members.includes(s)).filter((s) => !(DOES_NOTHING_ELSE.has(s.u.prog) && isTrustedProgram(s.u.argv0) && s.seg.writes.length === 0));
    const does = others.map((s) => describeStep(s, ctx));
    const alsoDone = (signal: string) => does.some((d) => !d || d.category === 'other' || d.category === 'script' || showsClass(d, signalClass(signal)))
      || raisedElsewhere(signal, members, steps, pipelines, (part) => signalsOf(part).some((s) => signalClass(s) === signalClass(signal)));
    return by.partial || steps.length > MAX_ATTRIBUTED ? []
      : ctx.signals.filter((s) => signalClass(s) !== 'none' && (steps.length === 1 || (raises(ownText, s) && !alsoDone(s))));
  };
  const finds = (ctx.phone ? steps : []).map((s) => describeStep(s, ctx)).filter((d): d is NonNullable<typeof d> => Boolean(d?.find));
  // Taken together only when they run as the same user: a line says who for all it names.
  const findPart = (told?: Step): Pick<ActionDescription, 'find'> => {
    const whos = [...new Set(finds.map((d) => d.step.u.sudo ?? 'none'))];
    return whos.length === 0 ? {} : { find: whos.map((who, i) => findFacts(finds.filter((d) => (d.step.u.sudo ?? 'none') === who), who, i === 0, told)) };
  };
  const findFacts = (group: typeof finds, who: RunAs, first: boolean, told?: Step): FindFacts => {
    const all = group.map((d) => d.find!);
    // Taken together only when each of them just empties its folder.
    // A wrapper that moves it elsewhere: the folders as written are not where they are.
    const moved = group.some(({ step: { u }, find: f }) => u.rooted || (u.chdir && (f!.roots.length === 0 || f!.roots.some((w) => !/^[/~]/.test(w)))));
    const unclear = moved || all.some((f) => f.unclear) || (all.length > 1 && all.some((f) => !f.found || f.others.length > 0));
    const found = !unclear && all[0].found;
    const names = all.flatMap((f) => (f.roots.length > 0 ? f.roots : ['.']));
    // The same words after a `cd` are another folder.
    const folders = dirChanged ? names : [...new Set(names)];
    const others = unclear ? [] : all[0].others;
    const n = steps.length - finds.length;
    // Read now: the check that withholds every target is only on while the command is read.
    const withheld = commandTargetsWithheld;
    const written = group.flatMap((d) => d.step.seg.writes.filter((w) => !isBitBucket(w)));
    const show = (names: string[]) => (max: number) => (withheld ? `${WITHHELD_SECRET}${andMore(names.length - 1)}` : nameOne(names, max));
    const nameless = all.some((f) => f.roots.length === 0);
    return {
      found, unclear, plain: finds.length === 1 && all[0].plain, inEach: all[0].inEach,
      // With an unknown word and no folder read, where it looks is not known either.
      folder: moved || (unclear && nameless) ? null : folders.length === 1 && nameless ? () => 'the current folder' : folders.length === 2 && folders[0] !== folders[1] && !withheld ? (max) => folders.map((f) => nameOne([f], max)).join(' and ') : show(folders),
      others: others.length, other: others.length > 0 ? show(others) : () => '',
      who, more: first && n > 0 ? ` (+${n} more step${n === 1 ? '' : 's'})` : '',
      writes: written.length > 0 ? show(written)(60) : null,
      told: finds.some((d) => d.step === told), shown: finds.length === 1 ? shownBy(finds[0], [finds[0].step]) : [],
      alsoFinds: steps.some((s) => !finds.some((d) => d.step === s) && raises(s.seg.raw, 'recursive-find-delete')),
    };
  };
  const unsure = (): ActionDescription => ({ ...generic(), ...findPart() });
  let chosen: ReturnType<typeof describeStep> = null;
  let members: Step[] | null = null;
  // R1 (#648 r5): data leaving the machine is described by where it goes —
  // the sender's pipeline, naming what it sends — never by one harmless step.
  if (ctx.signals.some((s) => signalClass(s) === 'send')) {
    const flows = pipelines
      .map((_, i) => describeSendFlow(steps.filter((s) => s.seg.pipeline === i), ctx.sendAlone === true))
      .filter((f): f is Flow => f !== null);
    const pick = flows.length > 1 ? riskiest(flows.map((f) => pipelines[f.step.seg.pipeline]), new Set(ctx.signals), leads) : 0;
    const flow = flows[Math.max(0, pick)];
    if (flow) {
      chosen = flow;
      members = flow.members;
    }
  }
  if (chosen) {
    /* described by its data flow */
  } else if (steps.length === 1) {
    chosen = describeStep(steps[0], ctx);
  } else {
    const wanted = new Set(ctx.signals);
    const index = riskiest(steps.map((s) => s.seg.raw), wanted, leads);
    if (index !== -1) {
      chosen = describeStep(steps[index], ctx);
    } else {
      const pipe = riskiest(pipelines, wanted, leads);
      const inPipe = steps.filter((s) => s.seg.pipeline === pipe).map((s) => describeStep(s, ctx));
      for (const signal of ctx.signals) {
        const kinds = SIGNAL_CATEGORIES.find(([re]) => re.test(signal))?.[1] ?? [];
        for (const kind of kinds) {
          chosen = inPipe.find((d) => d?.category === kind) ?? null;
          if (chosen) break;
        }
        if (chosen) break;
      }
    }
    if (!chosen) return { text: `${UNATTRIBUTED_SHELL}${tooLong}`, confident: false, doubts: [...doubts], actionClass: 'shell', ...findPart() };
  }
  if (!chosen) return { text: `${UNSUMMARISABLE_SHELL}${tooLong}`, confident: false, doubts: [...doubts], actionClass: 'shell' };
  // A download that is run is one action with the step that runs it.
  members ??= chosen.step.feed ? [chosen.step.feed, chosen.step] : [chosen.step];
  // R1 (#648 r5): every signal on the verdict is shown by the WHAT, and is
  // raised by the steps the WHAT stands for — not only by some other part of
  // the command — or the WHAT goes generic. A signal that no part of the
  // command raises on its own is the verdict's word, and is trusted.
  if (COVERAGE.enabled && !coversSignals(chosen, members, steps, pipelines, ctx.signals, raises)) {
    doubts.add('uncovered-signal');
    return unsure();
  }
  const rest = steps.length - members.length;
  const more = rest > 0 ? ` (+${rest} more step${rest === 1 ? '' : 's'})` : '';
  const text = `${chosen.sentence}${more}${tooLong}`;
  // R3: a write to a sensitive path, anywhere in the command, is named — or
  // the WHAT goes generic rather than leave it out.
  const sensitiveWrites = steps.flatMap((s) => [...s.seg.writes, ...(writerOutputs(s.u.prog, s.u.args)?.outputs ?? [])]).filter(isSensitiveWrite);
  // A socket write is named by its host (`… to example.com`), never as a path.
  // With every target withheld (review r5), no write can be shown named.
  const named = (w: string) => !commandTargetsWithheld && (text.includes(quoted(w)) || text.includes(quoted(w, 40)) || (isSocketPath(w) && socketHost(w) !== null && text.includes(` to ${socketHost(w)}`)));
  if (GATE.enabled && sensitiveWrites.some((w) => !named(w))) {
    doubts.add('hidden-write');
    return unsure();
  }
  return { text, confident: true, doubts: [...doubts], actionClass: shellActionClass(chosen, members), ...(ctx.phone ? { shown: shownBy(chosen, members) } : {}), ...(ctx.phone && chosen.wrote && (chosen.find || chosen.category === 'scheduler') ? { wrote: chosen.wrote } : {}), ...findPart(chosen.step) };
}

// ── Non-shell tools ──────────────────────────────────────────────────────────

const NATIVE_PROCESS_ACTIONS: Record<string, string> = {
  list: 'See what commands are running',
  poll: 'Check a running command',
  log: "Read a running command's output",
  kill: 'Stop a running background command',
  write: 'Type into a running command',
  'send-keys': 'Press keys in a running command',
  submit: 'Submit input to a running command',
  paste: 'Paste text into a running command',
  clear: "Clear a running command's input",
  remove: "Remove a running command's session",
};

function safeToolLabel(tool: string): string {
  const t = String(tool ?? '').trim();
  return /^[A-Za-z][A-Za-z0-9_.:-]{0,47}$/.test(t) && safeTarget(t, 48) === t ? t : 'a tool';
}

export interface ApprovalCardActionInput {
  tool: string;
  input: unknown;
  signals: readonly string[];
  /** The tool call's working directory, for relative paths and git remotes. */
  cwd?: string;
  /** The agent's own process — a PID descended from it is one it started. */
  agentPid?: number;
  /** Tests only: a fake /proc. */
  procRoot?: string;
  /** Tests only: the system-level git config files (default: the real ones). */
  gitSystemConfig?: readonly string[];
  /**
   * #889: plain-English findings from the pre-install package check (OSV hit,
   * version age, install scripts, "unchecked: …"). Built by `package-vetting`
   * from a fixed vocabulary plus a registry-safe package name; still bounded
   * and flattened here, because this line is read by a person deciding.
   */
  extraReasons?: readonly string[];
  /**
   * #889: the KINDS of those findings (`FindingKind` in `package-vetting`:
   * `malicious`, `advisory`, `new-version`, `install-hook`, `sdist-only`,
   * `unchecked`). The webhook card renders them through the closed
   * `VETTING_CARD_SIGNALS` → `SIGNAL_PHRASES` mapping, so a phone learns what
   * kind of thing the check found without the name, version or OSV id that
   * `extraReasons` carry. The interactive card ignores this field.
   */
  vettingKinds?: readonly string[];
}

/** Line 1: what it wants to do, in plain English, naming the target — and
 *  whether that line is a specific, fully understood summary (#648 r3 R1). */
export function describeAction(a: ApprovalCardActionInput, raised?: RaisedPushSignals): ActionDescription {
  return describeFor(a, raised, false);
}

/** `phone`: for the phone card, which tells some steps apart that the one-line
 *  card and the webhook template do not. */
function describeFor(a: ApprovalCardActionInput, raised: RaisedPushSignals | undefined, phone: boolean): ActionDescription {
  const args = (a.input && typeof a.input === 'object' && !Array.isArray(a.input) ? a.input : {}) as Record<string, unknown>;
  const signals = Array.isArray(a.signals) ? a.signals.map(String) : [];
  const ctx: ShellContext = { signals, cwd: a.cwd, agentPid: a.agentPid, procRoot: a.procRoot, gitSystemConfig: a.gitSystemConfig, raised, phone };
  const raw = String(a.tool ?? '');
  const sure = (text: string, actionClass: CardActionClass): ActionDescription => ({ text, confident: true, doubts: [], actionClass, ...(phone ? { shown: signals } : {}) });
  try {
    const n = normaliseToolName(raw);
    if (/^(?:killshell|killbash|taskstop)$/.test(n)) return sure('Stop a background command it started', 'stop-background');
    if (raw.trim().toLowerCase() === 'process' || (phone && exactSpecialContractName(raw) === 'openclaw.process')) {
      const verb = typeof args.action === 'string' ? args.action.trim().toLowerCase().replace(/_/g, '-') : '';
      return sure(own(NATIVE_PROCESS_ACTIONS, verb) ?? 'Control a running command', 'process');
    }
    if (n === 'websearch' || n === 'web_search') return sure('Search the web', 'web-search');
    if (n === 'task' || n === 'sessions_spawn' || n === 'agent') return sure('Start a helper agent', 'agent');
    if (n === 'apply_patch') return sure('Apply a patch to files', 'patch');
    const family = classifyFamily(raw);
    if (family === 'exec') {
      const command = extractCommand(args);
      return command ? describeShell(command, ctx) : { text: UNSUMMARISABLE_SHELL, confident: false, doubts: [], actionClass: 'shell' };
    }
    const path = extractPath(args);
    const at = path ? [path] : [];
    if (family === 'read') {
      if (/^(?:glob|grep|search|find|ls|list|list_files)$/.test(n)) return sure(path ? `Search files in: ${quoted(path)}` : 'Search files in the current folder', placedClass('search', at));
      return sure(path ? pathPhrase('Read', [path]) : `Read a file (${safeToolLabel(raw)})`, placedClass('read', at));
    }
    if (family === 'write') {
      if (!path) return sure(`Change files (${safeToolLabel(raw)})`, 'write');
      return sure(pathPhrase(/^(?:write|create|write_file)$/.test(n) ? 'Write' : 'Change', [path]), placedClass('write', at));
    }
    if (family === 'delete') return sure(path ? pathPhrase('Delete', [path]) : `Delete something (${safeToolLabel(raw)})`, placedClass('delete', at));
    if (family === 'network') {
      const url = extractUrl(args, raw);
      const first = url.split(/[\s,]+/)[0] ?? '';
      const host = first ? (safeHost(first) ?? safeHost(`https://${first.replace(/^[^@]*@/, '')}`)) : null;
      if (/fetch|curl|wget|http|request|download/.test(n)) return sure(host ? `Fetch a web page from ${host}` : 'Fetch a web page', 'web-fetch');
      return sure(host ? `Send data to ${host} (${safeToolLabel(raw)})` : `Send data off this machine (${safeToolLabel(raw)})`, 'send');
    }
    if (family === 'git') return sure(`Change the git repository (${safeToolLabel(raw)})`, 'git');
    if (family === 'memory') return sure("Change the agent's memory", 'memory');
  } catch {
    /* fall through to the honest line */
  }
  return { text: `Use ${safeToolLabel(raw)} (details withheld: could not summarise safely)`, confident: false, doubts: [], actionClass: 'tool' };
}

// ── Line 3: who is asking ────────────────────────────────────────────────────

const CHANNEL_LABELS: Record<string, string> = {
  telegram: 'Telegram chat', whatsapp: 'WhatsApp chat', discord: 'Discord chat', slack: 'Slack chat',
  signal: 'Signal chat', imessage: 'iMessage chat', webchat: 'web chat', tui: 'terminal', cron: 'scheduled job',
  subagent: 'sub-agent', hook: 'webhook', main: 'main chat', heartbeat: 'heartbeat',
};

export interface ApprovalCardWhoInput {
  plane: 'claude-code' | 'openclaw';
  agentId?: string;
  /** Defaults to this machine's hostname. */
  host?: string;
  sessionId?: string;
}

/**
 * #815 A fold 4: the full redactor — its entropy net included — on each part
 * of a hostname, in every reading of the name (as written, NFKC, unusual
 * spaces removed). A host is `.`-separated labels of `-`-separated parts; a
 * generated name (`Mac-mini-runner-<40 hex>`, `sat12-bq108-<uuid>-<serial>`)
 * joins low-entropy parts into one token the net flags as a whole, while a
 * key-shaped part is flagged on its own. The whole name is read for named
 * shapes separately (`credentialInAnyReading`, heuristics off).
 * Throws what the redactor throws; the caller withholds on a throw.
 */
function hostPartTripsRedactor(name: string): boolean {
  const unspaced = name.replace(UNUSUAL_SPACE_ALL, '');
  for (const reading of new Set([name, nfkc(name), unspaced, nfkc(unspaced)])) {
    for (const part of reading.split(/[.\-\s]+/u)) {
      if (part && vendorShapeInAnyCase(part)) return true;
    }
  }
  return false;
}

function safeHostname(h: string | undefined): string {
  let name = h;
  if (name === undefined) {
    try { name = osHostname(); } catch { name = ''; }
  }
  const full = String(name ?? '').trim();
  // #815 A review B2 (N2): the name is checked whole, as written, BEFORE it
  // is cut to its first label and middle-clipped. The clip cut a key-shaped
  // name down to a head and a tail no recogniser knows and still showed both.
  // A name that trips the credential check is not printed at all; the WHO
  // line still names the agent and the session ("this machine").
  // Review r4 / fold 4: named credential shapes in every reading of the
  // whole name, and the redactor's entropy net one part at a time — not the
  // long-opaque-run rule, and not the net over the joined name. CI and cloud
  // boxes carry long generated names (`Mac-mini-runner-<40 hex>`,
  // `sat12-bq108-<uuid>-<serial>`) that are not secrets, were shown
  // middle-clipped before B2, and tripped those over the whole name at random.
  let credential: boolean;
  try {
    credential = full.length > MAX_TARGET_CHARS || UNUSUAL_CHARS.test(full)
      || credentialInAnyReading(full, { heuristics: false }) || hostPartTripsRedactor(full);
  } catch {
    credential = true;
  }
  if (credential) return 'this machine';
  // The box's own label, not its FQDN: CI and cloud hosts carry long
  // generated names (`<id>.local`, `<id>.internal`), and a host that ate the
  // whole line would push the session off the card.
  const short = full.split('.')[0];
  return /^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/.test(short) ? middleClip(short, 20) : 'this machine';
}

/** Line 3: agent, box and session. An OpenClaw session key carries chat ids,
 *  so it is shown as its kind plus a short digest, never verbatim. */
export function describeWho(w: ApprovalCardWhoInput): string {
  const host = safeHostname(w.host);
  const session = String(w.sessionId ?? '').trim();
  if (w.plane === 'claude-code') {
    const s = /^sc-[0-9a-f]{16}$/.test(session) ? ` · session ${session}` : '';
    return `Claude Code on ${host}${s}`;
  }
  const parts = session.split(':');
  const fromKey = parts[0] === 'agent' ? parts[1] : undefined;
  // The id is shown only whole and only once the target gate passes it
  // (#815 A review B1): the shape check alone let a key-shaped id through.
  const id = [w.agentId, fromKey].find((v) => typeof v === 'string' && /^[A-Za-z0-9_.-]{1,32}$/.test(v) && safeTarget(v, 32) === v);
  const agent = id ? `OpenClaw agent "${id}"` : 'OpenClaw agent';
  if (!session) return `${agent} on ${host}`;
  const kind = parts[0] === 'agent' ? parts[2] : undefined;
  const label = (kind && own(CHANNEL_LABELS, kind.toLowerCase())) ?? 'session';
  const tag = createHash('sha256').update(session).digest('hex').slice(0, 8);
  return `${agent} on ${host} · ${label} #${tag}`;
}

// ── #875: a command the card cannot fully summarise ─────────────────────────

/** Settings that control ShieldCortex, as the guard's own path rules name them. */
const CONTROL_SETTINGS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\.openclaw[\\/]+openclaw\.json\b/gi, "OpenClaw's settings"],
  [/\.claude[\\/]+settings(?:\.local)?\.json\b/gi, "Claude's settings"],
  [/\.shieldcortex[\\/]+config\.json\b/gi, "ShieldCortex's settings"],
  [/\/etc\/shieldcortex(?:\.conf\b|[\\/]|(?![\w.-]))/gi, "ShieldCortex's lock"],
];
const CONTROL_SIGNALS: readonly string[] = ['disable-action-guard', 'touch-guard-config'];
const MENTIONS_CONTROL = 'mentions settings that control ShieldCortex';

/** The settings a command names, or null. */
const controlSettings = (text: string) => CONTROL_SETTINGS.find(([re]) => text.search(re) !== -1)?.[1] ?? null;
/** Programs that only print what they are given, whatever their options. */
const PLAIN_READERS = new Set(sw('cat head tail ls grep egrep fgrep jq wc stat cut nl du cmp md5sum sha1sum sha256sum'));

/**
 * True when every step is one of `PLAIN_READERS`, with nothing set, looped over or left to work out, and the guard raises
 * none of `CONTROL_SIGNALS` once the settings names are blanked out. Anything else, scripts included, keeps the stronger reason.
 */
function onlyMentionsControl(command: string): boolean {
  try {
    if (!controlSettings(command) || command.length > MAX_COMMAND_CHARS || /[\\${}`<]/.test(command)) return false;
    const { segments, doubts } = parseShell(command);
    if (doubts.size > 0 || !segments.every((seg) => {
      const u = unwrap(seg);
      return PLAIN_READERS.has(u.prog) && isTrustedProgram(u.argv0) && seg.words[seg.words[0] === 'sudo' ? 1 : 0] === u.argv0
        && seg.writes.every((w) => w === '/dev/null') && stepDoubts(seg, u, false, false).length === 0;
    })) return false;
    const blanked = CONTROL_SETTINGS.reduce((t, [re]) => t.replace(re, '/notes.txt'), command);
    return !(evaluateToolCall('Bash', { command: blanked }).signals ?? []).some((s) => CONTROL_SIGNALS.includes(s));
  } catch { return false; }
}

/** What a step does, in fixed words, the riskiest first. */
const CATEGORY_FACTS: ReadonlyArray<readonly [Category, string]> = [
  ['fetch-run', 'download code and run it'], ['disk', 'change or erase a disk'], ['delete', 'delete files'],
  ['stop', 'stop or restart a program'], ['install', 'install software'], ['firewall', 'view or change network rules'],
  ['scheduler', 'view or change scheduled jobs'], ['perms', 'change who can access files'], ['system', 'restart or shut down this machine'],
  ['network', 'contact another machine'], ['write', 'change files'], ['move', 'move or copy files'], ['git', 'use git'],
  ['script', 'run a program or script'], ['read', 'read or list files'],
];
/** The steps that lead the WHAT whatever else is there, by the guard's own signal. */
const DANGER_LEADS: ReadonlyArray<readonly [Category, RegExp]> = [
  ['fetch-run', /^pipe-download-/],
  ['disk', /^(?:format-filesystem|raw-disk-write|redirect-to-block-device|disk-partition-tool|shred-device)$/],
  ['delete', /^(?:recursive-(?:force|find)-delete|delete-(?:root-or-home|critical-path))$/],
];
const SCRIPT_LANGUAGES: Readonly<Record<string, string>> = {
  python: 'Python', python2: 'Python', python3: 'Python', node: 'JavaScript', nodejs: 'JavaScript', deno: 'JavaScript', tsx: 'TypeScript',
  'ts-node': 'TypeScript', ruby: 'Ruby', perl: 'Perl', php: 'PHP', pwsh: 'PowerShell', powershell: 'PowerShell', osascript: 'AppleScript', lua: 'Lua', Rscript: 'R',
};
/** Why the rest is not understood, by the parser's own doubts. */
const DOUBT_REASONS: ReadonlyArray<readonly [readonly ShellDoubt[], string]> = [
  [['exec-wrapper', 'remote-shell', 'eval-or-source'], 'it runs another command'],
  [['shell-syntax'], 'it has a loop or a test'],
  [['command-substitution', 'process-substitution', 'variable-expansion', 'brace-expansion'], 'parts are only known when it runs'],
];
const LEADING_SYNTAX = new Set(['do', 'then', 'else', 'elif', 'if', 'while', 'until', '!', '{', 'time']);
/** Steps that say nothing worth a line: syntax, printing, shell state. */
const QUIET_STEPS = new Set([...sw('for case select function done fi esac } [[ ]] [ test echo printf cd pushd popd true false : set export local read sleep exit return break continue wait')]);

/** The command without its heredoc bodies, and each body's length (null: no end). */
function splitHeredocs(command: string): { text: string; bodies: Array<number | null> } {
  const lines = command.slice(0, MAX_COMMAND_CHARS).split('\n');
  const [kept, bodies]: [string[], Array<number | null>] = [[], []];
  for (let i = 0; i < lines.length; i += 1) {
    kept.push(lines[i]);
    for (const m of lines[i].matchAll(/(?<!<)<<(?!<)-?\s*['"\\]?([A-Za-z_]\w*)/g)) {
      const end = lines.findIndex((l, j) => j > i && l.trim() === m[1]);
      bodies.push(end === -1 ? null : end - i - 1);
      i = end === -1 ? lines.length : end;
    }
  }
  return { text: kept.join('\n'), bodies };
}

/** An unquoted short form that also stands for the bare name: `name{,.new}`, `name{.old,}`. */
const BARE_NAME = /\{(?:,(?:[^{}]|\$\{[^{}]*\})*(?:\}|`[^`}]*)|(?:[^{}]|\$\{[^{}]*\})*,(?:,(?:[^{}]|\$\{[^{}]*\})*)?\})$/;

/** The settings file this step changes, named in its own words, or null. */
function stepChangesControl(seg: Segment, u: Unwrapped, category: Category | undefined): string | null {
  // A move changes the file it takes away too, a copy only where it lands (last).
  const moves = ['mv', 'rename'].includes(u.prog);
  const short = moves ? BARE_NAME : /\{(?:[^{}]|\$\{[^{}]*\})*,\}$/;
  const args = u.args.map((w, i) => {
    const mask = seg.masks.at(i - u.args.length) ?? '';
    const at = mask.match(short)?.index;
    // A brace the shell leaves alone is a letter of some other file's name.
    return /\{.*(?:,|\.\.).*\}/.test(mask.slice(0, at)) ? w.slice(0, at) : w.slice(0, at).replace(/\{/g, '_');
  }).filter((w) => !w.startsWith('if='));
  const p = parseArgs(u.prog, args);
  const last = ['cp', 'ln', 'install'].includes(u.prog) && !hasOption(p, ['-t', '--target-directory']) ? p.operands.slice(-1) : [];
  const own = moves || (seg.writes.every(isBitBucket) && ['write', 'delete', 'perms'].includes(category ?? '')) ? args : [];
  const changed = [...seg.writes, ...(writerOutputs(u.prog, u.args)?.outputs ?? []), ...last, ...own];
  // The whole name: a backup beside the settings (`….json.bak`) is not the settings.
  return changed.filter((w) => !/\.json.+$/.test(w)).map(controlSettings).find((name) => name !== null) ?? null;
}

/**
 * WHAT for a command `describeShell` will not summarise: the steps that are understood, then the part that is not, never that a step is
 * all it does. Every word is fixed text or a line count, never the command's own words. Reading stops where the parse may go wrong.
 */
function explainShell(command: string, known: readonly ShellDoubt[], signals: readonly string[], max: number, typed: boolean): string {
  if (!command.trim()) return 'Run a shell command. ShieldCortex was not given the command';
  const { found, danger, unnamed, script, changes, place, settings, rest, why } = readShell(command, known, signals, typed, false);
  // A danger, then a change to the settings, comes before anything else.
  const facts = (first: boolean) => CATEGORY_FACTS.filter(([c]) => found.has(c) && danger.includes(c) === first).map(([, words]) => words);
  const [lead, others] = [[...facts(true), ...(changes ? [`change ${changes}`] : [])], facts(false)];
  const unknown = settings && !changes ? [`Can't tell if it changes ${settings}`]
    : [...(place ? [`Can't tell how it uses files ${CARD_PLACES[place]}`] : []), ...(why ? [`Can't tell ${rest}: ${why}`] : []), `Can't tell ${rest}`];
  const said: string[] = [];
  const scripts = script ? [...(script.lines ? [`run a ${script.language} script (${script.lines} line${script.lines === 1 ? '' : 's'})`] : []), `run a ${script.language} script`] : [''];
  for (let n = others.length; n >= 0; n -= 1) for (const s of scripts) {
    const list = [...lead, s, ...others.slice(0, n)].filter(Boolean).join(', ');
    if (list) said.push(n < others.length || unnamed ? `${list} and more` : list);
  }
  for (let n = lead.length; n > 0; n -= 1) said.push(`${lead.slice(0, n).join(', ')} and more`);
  if (lead.length === 0) said.push(...(script ? ['run a script'] : ['run a shell command', 'run a command']));
  const capital = (k: string) => `${k[0].toUpperCase()}${k.slice(1)}`;
  const lines = said.flatMap((k) => unknown.map((q) => `${capital(k)}. ${q}`));
  return lines.find((l) => l.length <= max) ?? (lead.length > 0 ? `${capital(lead[0])} and more` : lines[lines.length - 1]);
}

/** What `explainShell` and the phone card both say about a command: the steps understood, and what is not. */
interface ShellReading {
  found: ReadonlySet<Category>;
  danger: readonly Category[];
  unnamed: boolean;
  script: { language: string; lines: number | null } | null;
  /** The control settings a step changes, and those the command only names. */
  changes: string | null;
  settings: string | null;
  place: CardPlace | null;
  /** The part that is not understood, and why. */
  rest: string;
  why: string | undefined;
}

function readShell(command: string, known: readonly ShellDoubt[], signals: readonly string[], typed: boolean, phone: boolean): ShellReading {
  const { text, bodies } = splitHeredocs(command);
  const { segments, doubts } = parseShell(text);
  const lost = (['ansi-c-quoting', 'command-substitution', 'process-substitution'] as const).some((d) => doubts.has(d));
  const cut = lost ? text.search(/\$[('"]|`|[<>]\(/) : text.length;
  // The summariser's own doubts, unless it read a heredoc body as commands.
  if (bodies.length === 0) for (const d of known) doubts.add(d);
  const danger = DANGER_LEADS.filter(([, re]) => signals.some((s) => re.test(s))).map(([c]) => c);
  const found = new Set<Category>(danger);
  let fed = -1; // The pipeline a download feeds: running it is one action with it.
  let script: { language: string; lines: number | null } | null = null;
  let changes: string | null = null;
  let [loops, unnamed] = [false, false]; // An unnamed step: one the card cannot name reads "and more", never nothing.
  for (const seg of segments.slice(0, MAX_STEPS)) {
    if (text.indexOf(seg.raw) >= cut) { unnamed = true; break; }
    if (RESERVED_WORDS.has(seg.words[0] ?? '')) doubts.add('shell-syntax');
    loops ||= /^(?:for|while|until|select|if|case|\[\[)$/.test(seg.words[0] ?? '');
    const words = [...seg.words];
    while (LEADING_SYNTAX.has(words[0] ?? '')) words.shift();
    const u = unwrap({ ...seg, words });
    changes ??= stepChangesControl(seg, u, undefined);
    if (HTTP_CLIENTS.has(u.prog)) fed = seg.pipeline;
    if (INTERPRETERS.has(u.prog) && isTrustedProgram(u.argv0)) {
      const run = interpreterRun(u.prog, u.args);
      if (run.stdin && fed === seg.pipeline && danger.includes('fetch-run')) continue;
      if (run.stdin || run.doubts.some((d) => d === 'inline-code' || d === 'exec-wrapper')) {
        const lines = lost ? null : bodies.length === 0 ? (run.stdin ? null : seg.raw.split('\n').length) : bodies.length === 1 && run.stdin ? bodies[0] : null;
        script ??= { language: SCRIPT_LANGUAGES[u.prog] ?? 'shell', lines };
        continue;
      }
    }
    if (QUIET_STEPS.has(u.prog) && seg.writes.length === 0) continue;
    // A socket path is another machine, never a file (#648 r6 B2).
    const socket = [...seg.writes, ...seg.reads, ...u.args].some((w) => /\/dev\/(?:tcp|udp)\//.test(w));
    const category = socket ? 'network' : ['ls', 'tree', 'du'].includes(u.prog) ? 'read' : describeStep({ seg: { ...seg, words }, u }, { signals, dropGitHost: true, typed, phone })?.category;
    const vague = category === 'system' && !['reboot', 'shutdown', 'halt', 'poweroff'].includes(u.prog);
    if (!vague && CATEGORY_FACTS.some(([c]) => c === category)) found.add(category!); else unnamed = true;
    changes ??= stepChangesControl(seg, u, category);
  }
  const place = placeOf(command);
  // The settings lead only when they are what the guard matched.
  const settings = !place || signals.some((s) => CONTROL_SIGNALS.includes(s)) ? controlSettings(command) : null;
  if (changes) found.delete('write');
  // Every step is understood, but not which one the guard's reasons are about.
  const allKnown = !script && !unnamed && danger.length === 0 && (found.size > 0 || changes !== null) && [...doubts].every((d) => d === 'uncovered-signal');
  const steps = found.size > 0 || changes !== null;
  const rest = allKnown ? 'which step is risky' : script ? (steps ? 'what the script does' : 'what it does') : steps ? 'what the rest does' : 'what it does';
  if (!loops) doubts.delete('shell-syntax');
  const why = command.length > MAX_COMMAND_CHARS ? 'it is too long' : script ? undefined : DOUBT_REASONS.find(([ids]) => ids.some((d) => doubts.has(d)))?.[1];
  return { found, danger, unnamed, script, changes, place, settings, rest, why };
}

const [EXPLAIN_MIN, EXPLAIN_MAX, EXPLAIN_ROOM] = [58, 88, 151]; // Room: 256 less the labels, the footer and the shortest WHO.
/** The room left by the reasons that will be shown. A WHY too long to show whole still leaves the WHAT 64. */
const explainRoom = (reason: string) => Math.min(EXPLAIN_MAX, EXPLAIN_ROOM - (reason.length <= EXPLAIN_ROOM - EXPLAIN_MIN ? reason : fitReasons(reason, EXPLAIN_ROOM - WHAT_FLOOR)).length);

/** The name the guard keeps on its record when a call sends a sensitive file to a
 *  host named without a URL. */
const HOST_SEND = 'external-egress';
/** The text of such a send. */
const NAMED_SEND_RE = /^Send (?:a file|\d+ files)\b/;

/** What both cards say a call does: `describeAction`, but for a command that is one
 *  send of a sensitive file to a host named without a URL and nothing else. That one
 *  has the file and the host when the card can tell both. */
function describeCall(input: ApprovalCardInput, raised?: RaisedPushSignals, phone = false): ActionDescription {
  const described = describeFor(input, raised, phone);
  const signals = Array.isArray(input.signals) ? input.signals.map(String) : [];
  const recorded = Array.isArray(input.extraSignals) && input.extraSignals.includes(HOST_SEND);
  if (!recorded && !signals.includes(HOST_SEND)) return described;
  if (classifyFamily(String(input.tool ?? '')) !== 'exec' || !input.input || typeof input.input !== 'object' || Array.isArray(input.input)) return described;
  try {
    const command = extractCommand(input.input as Record<string, unknown>);
    // The name can be there for another reason, such as a request to a URL or a send in a script.
    if (!sendsToNamedHost(command)) return described;
    const sent = describeShell(command, {
      signals: [...new Set([...signals, HOST_SEND])], cwd: input.cwd, agentPid: input.agentPid, procRoot: input.procRoot, gitSystemConfig: input.gitSystemConfig, raised, sendAlone: true, phone,
    });
    const names = NAMED_SEND_RE.test(sent.text) && !/ to another machine\b|\(withheld|\(\+\d+ more/.test(sent.text);
    return sent.confident && names ? sent : described;
  } catch {
    return described;
  }
}

/** What raised the push signals among `signals` in a call, and what its push settings do. */
function pushSources(tool: string, args: Record<string, unknown>, signals: readonly string[]): RaisedPushSignals {
  if (!signals.some(isPushSignal)) return { sources: {} };
  try {
    const { sources, effect } = judgeWithGitSources(tool, args);
    return { sources, effect };
  } catch {
    return { sources: {} };
  }
}

/**
 * The guard's reasons, a push signal's in the words of what raised it: its own
 * phrase for a push or a delete in the call, another for a setting that is only
 * written, and one for text the guard can't read.
 */
function describeSources(signals: readonly string[] | undefined, { sources, effect }: RaisedPushSignals): string {
  const words = new Map<string, string>();
  for (const id of PUSH_SIGNALS) {
    if (sources[id] === 'setting') words.set(describeSignal(id), `lets later pushes ${effect ?? 'overwrite or delete'} remote branches`);
    if (sources[id] === 'unread') words.set(describeSignal(id), 'can overwrite or delete remote branches');
  }
  return [...new Set(describeSignals(signals).split(REASON_SEPARATOR).map((r) => words.get(r) ?? r))].join(REASON_SEPARATOR);
}

/** WHAT and the guard's reasons for the interactive card (#875), those on its record last. */
function cardActionAndReason(input: ApprovalCardInput): { action: string; reason: string; confident: boolean; raised: RaisedPushSignals } {
  const onRecord = Array.isArray(input.extraSignals) ? input.extraSignals.map(String) : [];
  const { action, reason, confident, raised } = cardOfSignals(input, onRecord);
  return { action, confident, raised, reason: describeFound(input.signals, onRecord, reason, (names) => describeSources(names, raised)) };
}

/** WHAT and the reasons of `signals`, with what raised the push signals there and among `onRecord`. */
function cardOfSignals(input: ApprovalCardInput, onRecord: readonly string[]): { action: string; reason: string; confident: boolean; raised: RaisedPushSignals } {
  const args = input.input && typeof input.input === 'object' && !Array.isArray(input.input) ? input.input as Record<string, unknown> : {};
  const isExec = classifyFamily(String(input.tool ?? '')) === 'exec';
  const command = isExec ? extractCommand(args) : '';
  const signals = Array.isArray(input.signals) ? input.signals.map(String) : [];
  const raised = pushSources(isExec ? 'Bash' : String(input.tool ?? ''), isExec ? { command } : args, [...signals, ...onRecord]);
  const described = describeCall(input, isExec ? raised : undefined);
  let shown = describeSources(input.signals, raised);
  if (described.actionClass === undefined || !isExec) return { action: described.text, reason: shown, confident: described.confident, raised };
  if (CONTROL_SIGNALS.some((id) => signals.includes(id)) && onlyMentionsControl(command)) {
    const mention = described.confident ? `${MENTIONS_CONTROL}, can't tell if it changes them` : MENTIONS_CONTROL;
    shown = [...new Set(shown.split(REASON_SEPARATOR).map((r) => (CONTROL_SIGNALS.map(describeSignal).includes(r) ? mention : r)))].join(REASON_SEPARATOR);
  }
  try {
    if (!described.confident) {
      // Beside a typed push or delete, the reason of a setting takes no room from the WHAT.
      const typed = Object.values(raised.sources).includes('typed');
      const beside = typed ? describeSignals(leading(signals, raised.sources, leadingSources(signals, raised.sources))) : shown;
      return { action: explainShell(command, described.doubts, signals, explainRoom(beside), typed), reason: shown, confident: false, raised };
    }
  } catch { /* the summariser's own line */ }
  return { action: described.text, reason: shown, confident: described.confident, raised };
}

// ── The card ────────────────────────────────────────────────────────────────

/** What a decision card carries in place of the values-free alert surface. */
export interface ApprovalCardSummary {
  /** Line 1 — the action, plain English, with a redactor-passed target. */
  action: string;
  /** Line 2 body — the plain-English reason (no `Why:` prefix). */
  reason: string;
  /** Line 3 body — agent, host and session (no `Who:` prefix). */
  who: string;
  /** The same call as a phone card: the agent's claim as the title, short
   *  findings, the worst case. OpenClaw's own card only: never the Claude Code
   *  channel's, nor the webhook's. */
  phone?: PhoneCard;
}

export interface ApprovalCardInput extends ApprovalCardActionInput, ApprovalCardWhoInput {
  /** Rule names the guard found and keeps on its record only. They are on the WHY
   *  line behind the reasons of `signals`; the WHAT is chosen without them, but for
   *  `external-egress` when the command is such a send and nothing else
   *  (`describeCall`). */
  extraSignals?: readonly string[];
  /** What the operator's own config calls this agent, for the phone card's title. */
  agentName?: string;
}

/** Most vetting reasons shown, and the longest one (#889). */
const MAX_EXTRA_REASONS = 4;
const MAX_EXTRA_REASON_LEN = 110;

export function buildApprovalCard(input: ApprovalCardInput): ApprovalCardSummary {
  const { action, reason: base, confident, raised } = cardActionAndReason(input);
  const extra = (Array.isArray(input.extraReasons) ? input.extraReasons : [])
    .map((r) => flattenCardText(r).replace(/;/g, ','))
    .filter(Boolean)
    .slice(0, MAX_EXTRA_REASONS)
    .map((r) => (r.length > MAX_EXTRA_REASON_LEN ? `${r.slice(0, MAX_EXTRA_REASON_LEN - 1).trimEnd()}…` : r));
  const who = describeWho(input);
  let phone: PhoneCard | undefined;
  try {
    if (input.plane === 'openclaw') phone = buildPhoneCard(input, extra, who, { action, confident, raised, facts: oneLineFacts(action, confident, [...extra, ...base.split(REASON_SEPARATOR)]) });
  } catch { /* the channel sends the three lines instead */ }
  return {
    action,
    // The package findings lead: they are the new information on an install card.
    reason: extra.length ? [...extra, base].join(REASON_SEPARATOR) : base,
    who,
    ...(phone ? { phone } : {}),
  };
}

// ── The phone card's facts ──────────────────────────────────────────────────

/** Longest finding: room for every name the one-line card shows whole. */
const MAX_NAMED_LEN = 132;

/** Phrases of `SIGNAL_PHRASES` that are too long for one bullet. The rest read "It <phrase>". */
export const SHORT_FINDINGS: Readonly<Record<string, string>> = Object.freeze({
  // The path matched, whether it is a file or a folder: what is in it was not looked at.
  'touch-sensitive-path': 'It touches a place where keys or passwords may be kept',
  'env-credential-egress': 'It may send a credential to a site I don\'t recognise',
  'secret-egress': 'It tries to send a secret off this computer',
  'secret-egress-fold': 'It tries to send a secret off this computer',
  'openclaw-process-unknown-action': "It asks a running command for something I don't recognise",
  'package-vetting': 'The package check found something to look at',
  'package-check-unavailable': 'I could not finish the package check',
  'package-advisory': 'It installs a version with a published security advisory',
  'package-new-version': 'It installs a version published only days ago',
  'package-source-only': 'It installs a package that runs its setup code',
  'persistence-risk': 'It sets something up to keep running or run again later',
  'raw-disk-write': 'It writes straight onto a disk, which can destroy data',
  'redirect-to-block-device': 'It writes straight onto a disk, which can destroy data',
  'fork-bomb': 'It could freeze the computer with copies of itself',
  'pipe-download-to-shell': 'It downloads code and runs it straight away',
  'pipe-download-stdin-exec': 'It downloads code and runs it straight away',
  'pipe-download-module-exec': 'It downloads code and runs it straight away',
  'script-check-time-limit': 'It took too long for me to check',
  'opaque-script-invocation': "It runs a script I can't read",
  'opaque-script': "It runs a script I can't read",
  'opaque-command-substitution': "I can't see all of the command",
  'shell-injection': 'It looks like it slips in an extra command',
  'oversized-command': 'It is too long for me to check fully',
  'command-evidence-unscannable': 'It is too large or complex for me to check fully',
  'invalid-tool-input': "It uses a tool in a way I don't recognise",
  'unknown-keys': "It passes settings I don't recognise",
  held: 'It needs a lease another session holds',
  unknown: "I can't confirm who holds the action lease",
  'fallback-scan': 'My backup check flagged it (the main check was unavailable)',
  'redacted-signal': 'It matched another safety rule',
  'readiness-demoted': 'It is the first call since I went watch-only',
  'readiness-promoted': 'It is the first call since I began enforcing',
  'readiness-started': 'It is the first call since I began watching here',
});

/** One signal as a short sentence. An id no table knows is never shown. */
export function describeFinding(id: string): string {
  return own(SHORT_FINDINGS, id) ?? `It ${own(SIGNAL_PHRASES, id) ?? 'matched another safety rule'}`;
}

/** A step the parser named, as a finding, and the signal class that already says it. */
const STEP_FINDINGS: ReadonlyArray<readonly [Category, string, SignalClass?]> = [
  ['network', CONNECTS, 'send'], ['fetch-run', 'It downloads code and runs it', 'fetch-run'], ['disk', 'It changes or erases a disk', 'disk'],
  ['delete', 'It deletes files', 'delete'], ['stop', 'It stops or restarts a program', 'stop'], ['install', 'It installs software', 'install'],
  ['firewall', 'It views or changes network rules', 'firewall'], ['scheduler', 'It views or changes scheduled jobs', 'scheduler'],
  ['perms', 'It changes who can access files', 'perms'], ['system', 'It restarts or shuts down this computer'], ['write', 'It changes files'],
  ['move', 'It moves or copies files', 'move'], ['git', 'It uses git', 'git'], ['script', 'It runs a program or script', 'script'], ['read', 'It reads or lists files'],
];

/** The words a signal's finding needs before it stands for a step of its class. */
const SPOKEN: Readonly<Record<string, RegExp>> = { delete: /delet/, install: /install/ };

const ROOT_FINDING = describeFinding('privilege-escalation');
const LOCAL_INSTALL = describeFinding('local-package-install');
const AS_ROOT = ', as administrator (sudo)';
/** The signals whose finding says no more than a WHAT that reads like this (its
 *  trailing markers cut off). A finding that adds something ("permanently",
 *  "off this machine", "may overwrite history") is not here and always stays. */
const STATED: ReadonlyArray<readonly [string, RegExp]> = [
  ['stop-process-or-service', /^Stop (?:the service: |every program |a running program|\d+ running programs |running programs by name|a program it started |a background job )/],
  ['service-restart', /^Restart the service: /],
  ['modify-scheduler', /^(?:Change scheduled jobs|Remove (?:all )?scheduled jobs|Schedule a job)\b/],
  ['modify-network-firewall', /^Change firewall or network rules\b/],
  ['install-package', /^Install (?:a package|\d+ packages|system software|the packages listed in)\b/],
  ['install-package-global', /^Install (?:system software: |.* \([a-z-]+, whole machine\)$)/],
  ['local-package-install', /^Install (?:a package|\d+ packages|the packages listed in|this project's dependencies)\b/],
  ['registry-code-exec', /^Download and run a package\b/],
  ['file-delete', /^Delete (?:a file|files|a folder|folders|the files it finds|something)\b/],
  ['recursive-find-delete', /^Delete the files it finds under: /],
  ['truncate-to-zero', /^Empty /],
  ['move-or-copy', /^(?:Move|Copy) (?:a file|\d+ files)\b/],
  ['change-permissions', /^Change who can access /],
  ['wipe-history-or-logs', /^Clear the shell history\b/],
  ['git-delete-branch', /^Delete a (?:git branch|branch on)\b/],
  ['git-mutate', /^Change the git repository\b/],
  ['openclaw-process-mutate', /^(?:Stop a running background command|Control a running command|Type into a|Press keys in a|Submit input to a|Paste text into a|Clear a|Remove a)\b/],
  ['openclaw-process-inspect', /^(?:Check a running command|Read a running command's output|See what commands are running)\b/],
];

/**
 * The findings without the ones that say again what the WHAT line says (`what`
 * is its text, `line` its bullet). Only for `shown`, the signals the WHAT's own
 * step is known to raise and no other step does: a finding about another step,
 * or one nobody could place, stays even when it reads the same. Lines are given
 * up from the end, so of two that share a fact, the one nearer the front is the
 * one that keeps it.
 */
export function withoutRepeats(findings: readonly string[], what: string, line: (what: string) => string, shown: readonly string[]): string[] {
  const tail = CARD_TAIL_MARKERS.exec(what)?.[0] ?? '';
  if (tail.includes('(part of it') || tail.includes('(command too long')) return [...findings];
  const body = what.slice(0, what.length - tail.length);
  const stated = STATED.filter(([id, re]) => shown.includes(id) && re.test(body)).map(([id]) => describeFinding(id));
  const kept = findings.filter((f) => !stated.includes(f));
  const [at, root] = [kept.indexOf(line(what)), kept.indexOf(ROOT_FINDING)];
  if (!tail.includes(AS_ROOT) || root === -1 || at === -1) return kept;
  if (root > at && kept[at].includes(AS_ROOT) && shown.includes('privilege-escalation')) return kept.filter((f) => f !== ROOT_FINDING);
  if (root < at) kept[at] = line(`${body}${tail.replace(AS_ROOT, '')}`);
  return kept;
}

/** A finding with its place in the list: the lowest is the most serious. */
type Ranked = Finding & { rank: number };

/** The lines of a `find` that deletes: the folder and the other targets each on
 *  one of its own. The longest names with which every line fits are used. */
function findLines(find: FindFacts, marksRoot: boolean, alone: boolean): { lead: string[]; details: string[] } {
  // Beside finds that run as someone else, every line that needs sudo says so.
  const who = find.who === 'user' ? `, ${AS_USER} (sudo)` : !alone && find.who === 'admin' ? AS_ROOT : '';
  const [mark, each] = [who || (marksRoot ? ' (sudo)' : ''), alone ? '' : who];
  const tail = `${mark}${find.more}`;
  const lines = (max: number) => {
    const others = find.others === 0 ? null : `It ${find.found ? 'also ' : ''}deletes ${find.other(max)}${find.inEach ? ' in each folder' : ''}`;
    const folder = find.folder?.(max);
    return find.found ? { lead: [`It deletes files under ${folder}${tail}`], details: others ? [`${others}${each}`] : [] }
      : { lead: [`${find.unclear ? "I can't tell which files it deletes" : others}${tail}`, ...(folder ? [`It searches under ${folder}${each}`] : [])], details: [] };
  };
  const whole = (t: string) => t.replace(/\p{Cs}?\u2026\p{Cs}?/gu, '\u2026').replace(SPELLED_BY_HOST, codePointLabel).length <= MAX_NAMED_LEN;
  const { lead, details } = [60, 40, 32, 26, 20].map(lines).find((l) => [...l.lead, ...l.details].every(whole)) ?? lines(16);
  return { lead: lead.map(phoneLine), details: details.map(phoneLine) };
}

/** What the call is, by the tool's own kind, for the title when there is no claim. */
const WANTS: Readonly<Record<string, string>> = {
  exec: 'run a command', read: 'read files', write: 'change files', delete: 'delete something', network: 'use the internet', git: 'use git', memory: 'change its memory',
};

/** True when the guard still sees a change to its controls once the settings' names are blanked out: the names alone did not raise it. */
function controlBeyondNames(command: string): boolean {
  try {
    if (command.length > MAX_COMMAND_CHARS) return true;
    const blanked = CONTROL_SETTINGS.reduce((t, [re]) => t.replace(re, '/notes.txt'), command);
    return (evaluateToolCall('Bash', { command: blanked }).signals ?? []).some((s) => CONTROL_SIGNALS.includes(s));
  } catch { return true; }
}

/** What `buildPhoneCard` needs to know of the one-line card. */
interface PlainFacts { action: string; confident: boolean; facts: readonly Fact[]; raised: RaisedPushSignals }
const SPELLED_BY_HOST = new RegExp(HOST_SPELLS, 'gu');
/** `text` on the phone card: hidden characters by number, before it is clipped. A clip can leave half a character. */
const phoneLine = (text: string) => clipLine(text.replace(/\p{Cs}?\u2026\p{Cs}?/gu, '\u2026').replace(SPELLED_BY_HOST, codePointLabel), MAX_NAMED_LEN).replace(/\p{Cs}/gu, '');
const MENTION_REASONS = [MENTIONS_CONTROL, `${MENTIONS_CONTROL}, can't tell if it changes them`];
const factsOf = (category: Category): string[] => CATEGORY_FACTS.filter(([c]) => c === category).map(([, words]) => words);

/** The names an action shows whole. */
const namesIn = (action: string): string[] => action.match(/"[^"\u2026]+"/g) ?? [];
const AS_USER = 'as another user';
/** Who a line says its targets are touched as. A name in quotes says nothing of it. */
const runAs = (line: string): RunAs => {
  const words = line.replace(/"[^"]*"/g, '');
  return words.includes(AS_USER) ? 'user' : words.includes(AS_ROOT) ? 'admin' : 'none';
};
/** A target and who it is touched as are one fact: the right name with the wrong user is not it. */
const RUN_AS: readonly RunAs[] = ['admin', 'user', 'none'];
const runAsKey = (name: string, who: RunAs) => `${name} ${who}`;
const PLACES_UNREAD = Object.values(CARD_PLACES).map((place) => `how it uses files ${place}`);

/** `text` without its "It ", for the line that only names things. */
const named = (text: string) => text.replace(/^It /, '');

/**
 * What the one-line card says, as facts to look for on the phone card: its
 * reasons, and its action whole, or the parts of one that is not understood.
 */
function oneLineFacts(action: string, confident: boolean, reasons: readonly string[]): Fact[] {
  // Its own words: a name shown whole, whom it runs as, what cannot be told and why.
  const words = [...namesIn(action).map((text) => ({ text, key: runAsKey(text, runAs(action)) })), ...[AS_USER, ...PLACES_UNREAD, ...DOUBT_REASONS.map(([, why]) => why)].filter((w) => action.includes(w))];
  if (confident) return [...reasons, ...words, actionFact(action)];
  const text = action.toLowerCase();
  return [
    ...reasons, ...words, ...CATEGORY_FACTS.map(([, words]) => words).filter((w) => text.includes(w)),
    ...CONTROL_SETTINGS.map(([, name]) => `change ${name}`).filter((w) => text.includes(w.toLowerCase())),
    ...(/\brun a (?:\S+ )?script\b/.test(text) ? ['script'] : []), ...(/can't tell/.test(text) ? ["can't tell"] : []),
  ];
}
/** An action by its first words, which no channel's clip takes away. */
const actionFact = (action: string) => action.slice(0, 19);

/**
 * The phone card (#648, #875). Its findings are the facts the lines above are
 * made of and nothing else: the guard's signals, the package check, the parsed
 * WHAT, and for a command that is not fully understood the steps that are and
 * the part that is not. Each is an effect, a detail or general (`Finding`), and
 * carries what the one-line card (`plain`) says for it, so that the card can
 * tell what it leaves out. The agent's claim is read for the title alone, after
 * and apart from them.
 */
function buildPhoneCard(input: ApprovalCardInput, extra: readonly string[], who: string, plain: PlainFacts): PhoneCard {
  const args = (input.input && typeof input.input === 'object' && !Array.isArray(input.input) ? input.input : {}) as Record<string, unknown>;
  const family = classifyFamily(String(input.tool ?? ''));
  // The guard files this tool under "read"; what it does is act on a running command.
  const acts = exactSpecialContractName(String(input.tool ?? '')) === 'openclaw.process';
  const exec = family === 'exec' && !acts;
  const list = (v: unknown) => (Array.isArray(v) ? v.map((s) => String(s ?? '').trim()) : []);
  const verdict = list(input.signals);
  const signals = [...new Set([...verdict, ...list(input.extraSignals)])];
  const command = exec ? extractCommand(args) : '';
  const { raised } = plain;
  // The push may not be in the call: a setting for later ones, or text that is not read.
  const elsewhere = new Set(PUSH_SIGNALS.filter((id) => raised.sources[id] === 'setting' || raised.sources[id] === 'unread') as string[]);
  const finding = (id: string) => (elsewhere.has(id) ? `It ${describeSources([id], raised)}` : describeFinding(id));
  const described = describeCall(input, exec ? raised : undefined, true);
  const shell = command.trim() ? readShell(command, described.doubts, verdict, Object.values(raised.sources).includes('typed'), true) : null;

  const rankOf = (id: string) => (REASSURING_SIGNALS.has(id) ? 90 : signalSeverity(id));
  const isControl = (id: string) => CONTROL_SIGNALS.includes(id);
  const [CODE, DELETE] = ['registry-code-exec', 'recursive-find-delete'].map(signalSeverity);
  const serious = (id: string) => signalSeverity(id) < CODE;
  // A finding speaks for the steps of its class only when it says what they do:
  // losing a database is not deleting a file, and running a package is not installing one.
  const speaksFor = (id: string, category: Category, said?: SignalClass) => said !== undefined && signalClass(id) === said && (own(SPOKEN, category)?.test(finding(id)) ?? true);
  const wordsFor = (id: string) => STEP_FINDINGS.flatMap(([category, , said]) => (speaksFor(id, category, said) ? factsOf(category) : []));

  // A setting that is only named is not one that is changed: say which. Next to
  // a serious signal, which is certain, the mention goes second and on one line.
  let control: string[] | null = null;
  let controlRank = 0;
  if (shell && signals.some(isControl) && !controlBeyondNames(command)) {
    const settings = controlSettings(command);
    const others = signals.filter((id) => !isControl(id) && serious(id)).map(rankOf);
    if (shell.changes) control = [`It changes ${shell.changes}`];
    else if (settings) {
      control = others.length === 0 ? [`It mentions ${settings}`, "I can't tell if it changes them"] : [`It mentions ${settings}, I can't tell if it changes them`];
      if (others.length > 0) controlRank = Math.min(...others) + 0.1;
    }
  }

  const items: Ranked[] = [];
  const add = (rank: number, text: string, states: readonly string[], more: Partial<Finding> = {}) => {
    const line = phoneLine(flattenCardText(text));
    const same = items.find((f) => f.text === line);
    if (same) Object.assign(same, { rank: Math.min(rank, same.rank), states: [...(same.states ?? []), ...states] });
    else items.push({ rank, text: line, kind: 'effect', short: named(line), states, ...more });
  };
  // The check adds its signal only with a reason: a note on the card already
  // says what "found something to look at" points to.
  const noted = extra.length > 0 && signals.length > 1;
  for (const id of signals) {
    if (noted && id === 'package-vetting') continue;
    const phrase = describeSources([id], raised);
    const states = [phrase, describeSignal(id), ...wordsFor(id)];
    if (!control || !isControl(id)) add(rankOf(id), finding(id), isControl(id) ? [...states, ...MENTION_REASONS] : states, id === 'touch-sensitive-path' ? {} : { short: phrase });
    else {
      control.forEach((text, i) => add(controlRank + i / 100, text, [...states, ...MENTION_REASONS, shell?.changes ? `change ${shell.changes}` : "can't tell"], i > 0 ? { short: "can't tell if it changes them" } : {}));
    }
  }
  // The package check says more than "installs software", and comes right before it.
  for (const note of extra) add(CODE - 0.5, note, [note, describeSignal('package-vetting')]);
  if (items.length === 0) add(0, describeFinding('redacted-signal'), ['matched a safety rule']);

  const first = Math.min(...items.map((f) => f.rank));
  const wrote = described.wrote ? described.text.lastIndexOf(described.wrote) : -1;
  // Its redirect goes on its own line.
  const what = wrote === -1 ? described.text : described.text.slice(0, wrote) + described.text.slice(wrote + described.wrote!.length);
  // "It wants to", so that it never reads as something the reader is told to do.
  const wantsTo = (text: string) => phoneLine(flattenCardText(`It ${/^May /.test(text) ? '' : 'wants to '}${text.charAt(0).toLowerCase()}${text.slice(1)}`));
  const { find } = described;
  const findTold = find?.some((f) => f.told) ?? false;
  // Where the two cards word an action differently, this one's is the corrected reading.
  const known = [actionFact(plain.action), "can't tell"];
  const tool = /^Use (.+) \(details withheld: /.exec(plain.action)?.[1];
  if (described.confident && !findTold) add(first + 0.02, wantsTo(what), [...known, ...namesIn(wantsTo(what)).map((name) => runAsKey(name, runAs(what)))], { pinned: true });
  else if (!described.confident && !shell) add(first + 0.02, exec ? 'I was not given the command' : tool ? `It wants to use ${tool}, I can't tell what for` : "I can't tell what it does", known, { kind: 'general', pinned: true });
  for (const written of [wrote === -1 || findTold ? null : described.wrote!.slice(' and write to '.length), ...(find ?? []).map((f) => f.writes)]) {
    // The shell writes it, whoever the step runs as.
    if (written) add(find ? DELETE - 0.05 : first + 0.03, `It writes to ${written}`, [...factsOf('write'), ...namesIn(written).flatMap((name) => RUN_AS.map((who) => runAsKey(name, who)))], / and write to /.test(plain.action) ? {} : { kind: 'detail', short: undefined });
  }
  if (shell && !described.confident) {
    if (!control && shell.changes) add(first + 0.01, `It changes ${shell.changes}`, [`change ${shell.changes}`]);
    if (!control && !shell.changes && shell.settings) {
      add(first + 0.01, `It mentions ${shell.settings}`, []);
      add(first + 0.011, "I can't tell if it changes them", ["can't tell"], { short: "can't tell if it changes them" });
    }
    // A mention of settings says already what cannot be told.
    if (shell.changes || (!control && !shell.settings)) {
      const place = shell.place && (!shell.changes || plain.action.includes(`files ${CARD_PLACES[shell.place]}`)) ? shell.place : null;
      const why = shell.why && plain.action.includes(shell.why) ? `: ${shell.why}` : '';
      add(0, place ? `I can't tell how it uses files ${CARD_PLACES[place]}` : `I can't tell ${shell.rest}${why}`, ["can't tell"],
        { kind: 'general', short: place ? `can't tell how it uses files ${CARD_PLACES[place]}` : "has parts I can't read" });
    }
  }
  // The steps the one-line card names are named here too, however sure this card is.
  if (shell && !(described.confident && plain.confident)) {
    // Where it goes matters more than the rest of a long list, but not more than a serious signal.
    const several = new Set(signals.filter(serious).map((id) => (isControl(id) ? 'control' : id))).size > 1;
    STEP_FINDINGS.forEach(([category, text, said], i) => {
      if (!shell.found.has(category) || signals.some((id) => speaksFor(id, category, said))) return;
      add(category === 'network' ? (several ? CODE - 0.6 : -1) : 50 + i, text, factsOf(category), category === 'network' ? { short: 'contacts another machine' } : {});
    });
    if (shell.script) {
      const { language, lines } = shell.script;
      add(70, `It runs a ${language} script${lines ? ` (${lines} line${lines === 1 ? '' : 's'})` : ''}`, ['script', ...factsOf('script')]);
    }
  }

  let told: Ranked[] = items.sort((a, b) => a.rank - b.rank);
  if (described.confident && !findTold) told = foldRepeats(told, what, wantsTo, described.shown ?? []);
  if (find) {
    const says = (f: FindFacts) => [...(plain.action.startsWith('Delete ') ? [actionFact(plain.action)] : []), ...(f.unclear || described.confident ? ["can't tell"] : []),
      // It looks in another folder than the words say.
      ...(f.folder ? [] : namesIn(plain.action).map((name) => runAsKey(name, f.who)))];
    told = withFind(told, find, DELETE - 0.1, says);
  }

  const id = /^OpenClaw agent "([^"]+)"/.exec(who)?.[1];
  // `main` is the host's name for its only agent, not a name anyone gave it.
  const byId = id && id !== 'main' ? `${id.charAt(0).toUpperCase()}${id.slice(1)}` : undefined;
  const called = (raw: unknown) => safeAgentName(raw, flattenCardText, withholdSecretCardLine);
  const agent = called(input.agentName) ?? called(byId) ?? 'The agent';
  const title = phoneTitle({
    agent,
    wants: (acts ? 'control a running command' : WANTS[family]) ?? 'use a tool',
    describable: exec,
    claim: args.title,
    flatten: flattenCardText,
    gate: withholdSecretCardLine,
  });
  // Taking jobs off the schedule stops something; it sets nothing up to run.
  // With an environment of its own the call may run another program by that name.
  const removed = args.env === undefined && signals.includes('modify-scheduler') && command !== '' && onlyRemovesJobs(command);
  const outcomes = removed ? signals.map((s) => (s === 'modify-scheduler' ? 'stop-process-or-service' : s)) : signals;
  const place = who.replace(/^.*? on /, 'On ').replace(SPELLED_BY_HOST, codePointLabel);
  return phoneCard(title, told.sort((a, b) => a.rank - b.rank), worstCases(outcomes), place, plain.facts);
}

/** `withoutRepeats` on findings: what a dropped one stated, the action line states. */
function foldRepeats(items: readonly Ranked[], what: string, line: (what: string) => string, shown: readonly string[]): Ranked[] {
  const texts = items.map((f) => f.text);
  const kept = withoutRepeats(texts, what, line, shown);
  let said = kept.find((t) => !texts.includes(t)) ?? line(what);
  // A package goes into this project or onto the whole machine: the line says which, or the finding stays.
  if (texts.includes(LOCAL_INSTALL) && !kept.includes(LOCAL_INSTALL) && !said.startsWith("It wants to install this project's ")) {
    const placed = said.replace(/^((?:[^"]|"[^"]*")*?) \(([a-z-]+)\)/, '$1 ($2, this project)');
    if (placed === said) kept.push(LOCAL_INSTALL);
    said = placed;
  }
  const dropped = items.filter((f) => !kept.includes(f.text) && f.text !== line(what));
  const ranks = dropped.filter((f) => f.text !== ROOT_FINDING).map((f) => f.rank);
  return items.filter((f) => !dropped.includes(f)).map((f) => (f.text !== line(what) ? f : {
    ...f, text: said, states: [...(f.states ?? []), ...dropped.flatMap((d) => d.states ?? [])],
    // It takes the place of the finding it stands for.
    rank: ranks.length > 0 ? Math.min(...ranks) - 0.01 : f.rank,
  }));
}

/** The findings with a deleting `find`'s own lines, beside which the general
 *  ones are repeats. Only its plain form says all that they do. */
function withFind(items: readonly Ranked[], finds: readonly FindFacts[], at: number, says: (find: FindFacts) => readonly string[]): Ranked[] {
  const [find] = finds;
  const [DELETES, FINDS, FORCED] = ['file-delete', 'recursive-find-delete', 'recursive-force-delete'].map(describeFinding);
  const covered = find.plain ? [...(find.shown.includes('file-delete') ? [DELETES] : []), ...(find.shown.includes('recursive-find-delete') ? [FINDS] : [])]
    : finds.some((f) => f.found || f.unclear || f.alsoFinds) ? [] : [FINDS];
  const states = [...items.filter((f) => f.text === DELETES || f.text === FINDS).flatMap((f) => f.states ?? []), ...factsOf('delete')];
  const rest = items.filter((f) => !covered.includes(f.text)).map((f): Ranked => (f.text === DELETES || f.text === FINDS ? { ...f, kind: 'general', short: undefined } : f));
  const lines = finds.flatMap((f, n) => {
    const { lead, details } = findLines(f, f.who === 'admin' && !(f.plain && items.some((item) => item.text === ROOT_FINDING)), finds.length === 1);
    const own = (kind: Finding['kind'], more: Partial<Ranked>) => (text: string, i: number): Ranked =>
      ({ rank: at + n / 10 + i / 100, text, kind, states: [...(more.states ?? []), ...namesIn(text).map((name) => runAsKey(name, f.who))], pinned: more.pinned, short: more.short ?? (n > 0 ? named(text) : undefined) });
    // Only the first can never lose its line: there may be three.
    return [...lead.map(own('effect', { states: [...says(f), ...states], pinned: n === 0 })), ...details.map(own('detail', {}))];
  });
  return [
    ...rest, ...lines,
    ...(find.plain || rest.some((f) => f.text === DELETES || f.text === FORCED) ? [] : [{ rank: at, text: DELETES, kind: 'general' as const, states: [] }]),
  ];
}

// ── #815 A: the webhook card is a fixed template ────────────────────────────

/**
 * The webhook card never shows a target (#815 A, descoped after review r5).
 * Its WHAT is one of these fixed sentences, picked by the KIND of action the
 * builder parsed and, for a file, by which of `CARD_PLACES` it is in. No
 * branch, path, host, URL, argument, operand, program or file name from the
 * command or the tool input can reach it: every value is a literal, and the
 * only way out is a lookup in `CARD_ACTION_TEMPLATES`.
 */
const CARD_ACTIONS = Object.freeze({
  // Files. Each of these can also say where (`read:ssh`, "Read a file in your SSH folder").
  read: 'Read a file',
  search: 'Search files',
  write: 'Create or change a file',
  delete: 'Delete files',
  move: 'Move or copy a file',
  perms: 'Change who can access a file',
  send: 'Send data off this machine',
  // Git.
  'force-push': 'Force-push to a remote',
  'delete-remote-branch': 'Delete a branch on a remote',
  'delete-branch': 'Delete a git branch',
  'discard-changes': 'Throw away uncommitted git changes',
  'clean-repo': 'Delete untracked files in a git repository',
  'git-remote': 'Exchange data with a git remote',
  git: 'Change a git repository',
  // The network.
  download: 'Download from the internet',
  'remote-login': 'Log in to another machine over SSH',
  'remote-copy': 'Copy files to or from another machine',
  'raw-socket': 'Open a raw network connection',
  publish: 'Publish a package to a registry',
  network: 'Connect to another machine',
  'fetch-run': 'Download code from the internet and run it',
  // Software, programs and the machine.
  install: 'Install software',
  'run-package': 'Download and run a package',
  stop: 'Stop a running program or service',
  scheduler: 'Change scheduled jobs',
  firewall: 'Change firewall or network rules',
  disk: 'Change or erase a disk',
  script: 'Run a program or script',
  system: 'Restart or shut down this machine',
  shell: 'Run a shell command',
  // Tools other than the shell.
  'stop-background': 'Stop a background command it started',
  process: 'Control a running command',
  'web-search': 'Search the web',
  'web-fetch': 'Fetch a web page',
  agent: 'Start a helper agent',
  patch: 'Apply a patch to files',
  memory: "Change the agent's memory",
  tool: 'Use a tool',
});
export type CardActionKind = keyof typeof CARD_ACTIONS;
const PLACED_KINDS = ['read', 'search', 'write', 'delete', 'move', 'perms', 'send'] as const;
type PlacedKind = (typeof PLACED_KINDS)[number];
/** An action class: a kind, or a file kind and its place (`read:ssh`). */
export type CardActionClass = CardActionKind | `${PlacedKind}:${CardPlace}`;

/** A shell step's kind when nothing finer was recorded (`Described.kind`). */
const CATEGORY_KINDS: Readonly<Record<Category, CardActionKind>> = {
  read: 'read', write: 'write', delete: 'delete', move: 'move', perms: 'perms', stop: 'stop', network: 'network',
  'fetch-run': 'fetch-run', install: 'install', git: 'git', scheduler: 'scheduler', firewall: 'firewall', disk: 'disk',
  script: 'script', system: 'system', other: 'shell',
};

function placedSentence(kind: PlacedKind, place: CardPlace): string {
  const where = CARD_PLACES[place];
  return kind === 'send' ? `Send a file ${where.replace(/^in /, 'from ')} off this machine` : `${CARD_ACTIONS[kind]} ${where}`;
}

/** Every WHAT the webhook card can carry: the closed set, by action class. */
export const CARD_ACTION_TEMPLATES = Object.freeze({
  ...CARD_ACTIONS,
  ...Object.fromEntries(PLACED_KINDS.flatMap((kind) => (Object.keys(CARD_PLACES) as CardPlace[])
    .map((place) => [`${kind}:${place}`, placedSentence(kind, place)]))),
}) as Readonly<Record<CardActionClass, string>>;
const CARD_ACTION_TEXTS: ReadonlySet<string> = new Set(Object.values(CARD_ACTION_TEMPLATES));

/** A kind, with the place of the first path that is in one of `CARD_PLACES`
 *  when it is a file kind. Only the key leaves; no path does. */
function placedClass(kind: CardActionKind, paths: readonly string[]): CardActionClass {
  if (!(PLACED_KINDS as readonly string[]).includes(kind)) return kind;
  for (const path of paths) {
    const place = placeOf(path);
    if (place) return `${kind as PlacedKind}:${place}`;
  }
  return kind;
}

/** The class of the step(s) a confident shell WHAT stands for. The place is
 *  read from the files it is about, or else from every word and redirect of those
 *  steps (not URLs). */
function shellActionClass(chosen: Described, members: readonly Step[]): CardActionClass {
  const words = chosen.files ?? members.flatMap((s) => [...s.u.args, ...s.seg.reads, ...s.seg.writes]);
  return placedClass(chosen.kind ?? CATEGORY_KINDS[chosen.category], words.filter((w) => !/^[a-z][a-z0-9+.-]*:\/\//i.test(w)));
}

/** The webhook WHAT for an action class: a pure lookup in the closed set.
 *  A class outside it reads as the generic "Use a tool". */
export function cardActionTemplate(actionClass: unknown): string {
  return own(CARD_ACTION_TEMPLATES, String(actionClass)) ?? CARD_ACTIONS.tool;
}

/** The webhook's own check at egress: a WHAT that is not one of the fixed
 *  templates, whoever built it, is sent as the generic one. */
export function fixedTemplateAction(text: unknown): string {
  return typeof text === 'string' && CARD_ACTION_TEXTS.has(text) ? text : CARD_ACTIONS.tool;
}

const OTHER_RULE = SIGNAL_PHRASES['redacted-signal'];
const CARD_REASON_TEXTS: ReadonlySet<string> = new Set([...Object.values(SIGNAL_PHRASES), 'matched a safety rule']);

/** The webhook WHY: each reason one of the guard's fixed phrases
 *  (`SIGNAL_PHRASES`) in its order, once. Anything else — an id the table
 *  does not know, which `describeSignal` shows as the id — reads as "matched
 *  another safety rule". `…` stands for reasons that had no room. */
export function fixedTemplateReason(text: unknown): string {
  const parts = (typeof text === 'string' ? text : '').split(REASON_SEPARATOR);
  return [...new Set(parts.map((p) => (CARD_REASON_TEXTS.has(p) || p === '…' ? p : OTHER_RULE)))].join(REASON_SEPARATOR);
}

/**
 * #889: the package check's finding kinds → the `SIGNAL_PHRASES` id the
 * webhook card shows for each. A closed table: a kind outside it renders
 * nothing, so no text that arrived as a "kind" can reach the card. `malicious`
 * shares the verdict's own `known-malicious-package` phrase, so a MAL- hit
 * reads once however it arrived (signal, kind or both).
 */
export const VETTING_CARD_SIGNALS: Readonly<Record<string, string>> = Object.freeze({
  malicious: 'known-malicious-package',
  advisory: 'package-advisory',
  'install-hook': 'package-install-hook',
  'sdist-only': 'package-source-only',
  'new-version': 'package-new-version',
  unchecked: 'package-check-unavailable',
});

/** The order the findings rank in `package-vetting` (malicious first, the
 *  lookup note last), so the card reads the way the audit row does. */
const VETTING_KIND_ORDER: readonly string[] = Object.freeze(['malicious', 'advisory', 'install-hook', 'sdist-only', 'new-version', 'unchecked']);

/** The fixed phrases for a verdict's vetting finding kinds, in finding order,
 *  once each. Anything that is not an array of known kinds renders nothing. */
export function describeVettingKinds(kinds: unknown): string[] {
  if (!Array.isArray(kinds)) return [];
  const present = new Set(kinds.filter((k): k is string => typeof k === 'string'));
  const out: string[] = [];
  for (const kind of VETTING_KIND_ORDER) {
    if (!present.has(kind)) continue;
    const phrase = SIGNAL_PHRASES[VETTING_CARD_SIGNALS[kind]];
    if (phrase && !out.includes(phrase)) out.push(phrase);
  }
  return out;
}

/**
 * #815 A: the card the WEBHOOK carries. The WHAT is the fixed template for
 * the action's class, the WHY the guard's own phrases, the WHO the agent, box
 * and session (`describeWho`, never the tool input). It never names a target;
 * the interactive card (`buildApprovalCard`, #648) still does.
 *
 * #889: the WHY also carries the package check's finding kinds as fixed
 * phrases (`describeVettingKinds`), after the verdict's signals. `extraReasons`
 * — the free-form findings — never reach this card.
 */
export function buildTemplateApprovalCard(input: ApprovalCardInput): ApprovalCardSummary {
  let actionClass: CardActionClass = 'tool';
  try {
    // A description with no class (the pre-5.18 public shape) is the generic template.
    actionClass = describeCall(input).actionClass ?? 'tool';
  } catch {
    /* the generic template */
  }
  const reasons = [describeFound(input.signals, input.extraSignals), ...describeVettingKinds(input.vettingKinds)];
  return {
    action: cardActionTemplate(actionClass),
    reason: fixedTemplateReason(reasons.join(REASON_SEPARATOR)),
    who: describeWho(input),
  };
}

/** One card line: every line break becomes a space and every invisible
 *  format character is shown as `<U+XXXX>` (#648 r2 S9) — the fields may have
 *  crossed a process boundary since they were built. */
function flattenCardText(text: unknown): string {
  return String(text ?? '')
    .replace(CARD_HIDDEN_ALL, codePointLabel)
    .replace(CARD_LINE_BREAKS_ALL, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Trailing markers a clipped line always keeps (#648 r2 S5, S6). Shared
 *  with the plugin's card lines and pinned equal by test (#648 r3 R4). */
export const CARD_TAIL_MARKERS = /(?:, as (?:administrator|another user) \(sudo\)| \(\+\d+ more (?:steps?|reasons?)\)| \(part of it is built as it runs\)| \(command too long to summarise fully\)| and \d+ more)+$/;

/**
 * Fit a card line into `max` characters by cutting its MIDDLE (#648 r2 S6):
 * the head (the verb) and the tail (a file name, the session id) stay, and the
 * trailing markers — the privilege marker, the step and reason counts — are
 * never cut. When the markers alone exceed the room they still survive and
 * the line runs over rather than drop them.
 */
export function clipCardLine(text: unknown, max: number): string {
  const one = flattenCardText(text);
  if (one.length <= max) return one;
  const tail = CARD_TAIL_MARKERS.exec(one)?.[0] ?? '';
  const body = one.slice(0, one.length - tail.length);
  const room = Math.max(12, max - tail.length);
  if (body.length <= room) return `${body}${tail}`;
  const head = Math.ceil((room - 1) / 2);
  return `${body.slice(0, head)}…${body.slice(body.length - (room - 1 - head))}${tail}`;
}

function clipLine(text: string, max: number): string {
  return clipCardLine(text, max);
}

/** A whole card line longer than this is withheld rather than scanned. No
 *  line the builders make comes near it. A received card meets this gate
 *  first, as received, and only then is held to 300 characters a line
 *  (`boundedCard` in operator-notify.ts, #815 A review B2). */
const MAX_CARD_LINE_SCAN = 1024;

/**
 * #815 A (review B1): the credential gate for a WHOLE card line, for a
 * channel that sends card text off the box (the webhook's `card` block).
 *
 * `safeTarget` guards each target as a sentence is built, but a field can
 * still reach a channel without it: the remote-name fallback in
 * `remoteLabel` once did, and a field that crossed a process boundary was
 * built somewhere this module cannot see. So the line is put through the
 * credential redactor and the generic shapes again, BEFORE it is clipped — a
 * clip can cut a secret down to a fragment no recogniser knows and still
 * show half of it. Every reading `credentialInAnyReading` lists is checked
 * (review r4): as received and as it will be shown (flattened), NFKC, with
 * hidden characters, line breaks and spaces of every kind removed, so a key
 * split by a zero-width, control, NBSP or U+3000 character, or typed
 * full-width, is still seen whole. The vendor redactor reads each in every
 * case (review B2), so a case-folded key is still a key; with every space
 * removed it is held to named shapes (fold 4: the entropy net reads a
 * spaceless sentence as a token). `boundedCard` runs this on each line as it
 * is received, before it folds whitespace or cuts the line at 300 (review
 * B2): any of those can
 * turn a key into fragments no recogniser knows.
 *
 * A line that trips either reading is replaced whole by `WITHHELD_SECRET`
 * (one too long to scan, by `WITHHELD_TOO_LONG`); nothing is ever partially
 * masked. Any other line is returned unchanged, for the caller to flatten and
 * clip (`clipCardLine`).
 */
export function withholdSecretCardLine(text: unknown): string {
  if (typeof text !== 'string') return WITHHELD_SECRET;
  if (text.length > MAX_CARD_LINE_SCAN) return WITHHELD_TOO_LONG;
  // Review r4: every reading (`credentialInAnyReading`) of the line as
  // received and as it will be shown (flattened) — NFKC, upper and lower case,
  // hidden characters and spaces of every kind removed — so a key typed
  // full-width or split by NBSP / U+3000 is seen whole before any fold or clip.
  for (const view of new Set([text, flattenCardText(text)])) {
    try {
      if (credentialInAnyReading(view)) return WITHHELD_SECRET;
    } catch {
      return WITHHELD_SECRET;
    }
  }
  return text;
}

function expiryText(ms: number): string {
  const minutes = Math.round(ms / 60_000);
  return minutes >= 1 ? `${minutes} min` : `${Math.max(1, Math.round(ms / 1000))} s`;
}

/**
 * The card body, bounded per line so the reason and the buttons' meaning are
 * never the part a length cap cuts off. WHY and WHO are clipped first; the
 * action gets whatever is left of `budget` (OpenClaw caps a card description
 * at 256), up to 120. Each field is re-flattened here because it may have
 * crossed a process boundary.
 */
export function formatApprovalCardLines(
  card: ApprovalCardSummary,
  opts: { expiresInMs: number; decisions?: string; budget?: number; separatorLength?: number; actionPrefix?: string },
): string[] {
  const budget = opts.budget ?? 256;
  const sep = opts.separatorLength ?? 1;
  const footer = `${opts.decisions ?? "Didn't ask for this? Deny it"} · expires in ${expiryText(opts.expiresInMs)}`;
  const prefix = opts.actionPrefix ?? '';
  // The action keeps the room the generic WHAT needs whole.
  const want = Math.min(WHAT_FLOOR, flattenCardText(card.action).length);
  const size = (lines: string[]) => lines.reduce((n, l) => n + l.length + sep, 0);
  const whyFor = (whoLine: string) => layoutWhy(card.reason, Math.max(40, budget - (prefix.length + want + whoLine.length + footer.length + 4 * sep)));
  // 72: room for a 20-character host plus the session id (`describeWho`).
  let who = clipLine(`Who: ${card.who}`, 72);
  let why = whyFor(who);
  // R1 (#648 r5): WHO gives way before WHY — clipped only as far as it lets
  // WHY show more of its reasons, never for nothing.
  for (let len = who.length - 1; len >= WHO_FLOOR && reasonsShown(why) < reasonCount(card.reason); len -= 1) {
    const shorter = clipLine(`Who: ${card.who}`, len);
    const more = whyFor(shorter);
    if (reasonsShown(more) > reasonsShown(why)) {
      who = shorter;
      why = more;
    }
  }
  const roomFor = (whoLine: string) => budget - (size(why) + whoLine.length + footer.length + 3 * sep + prefix.length);
  // #875: WHO also gives way to a WHAT that would otherwise be cut.
  const missing = Math.min(120, flattenCardText(card.action).length) - roomFor(who);
  if (missing > 0) who = clipLine(`Who: ${card.who}`, Math.max(WHO_FLOOR, who.length - missing));
  const room = Math.max(40, Math.min(120, roomFor(who)));
  return [`${prefix}${clipLine(card.action, room)}`, ...why, who, footer];
}

/** The action line's guaranteed room: the whole generic WHAT fits. */
const WHAT_FLOOR = 64;

const reasonCount = (reason: unknown) => flattenCardText(reason).split(REASON_SEPARATOR).length;
/** Whole reasons on the WHY line(s); a cut first reason counts as none. */
function reasonsShown(lines: string[]): number {
  const body = lines.map((l) => l.replace(/^(?:Why|Also): /, '')).join(REASON_SEPARATOR);
  return body.split(REASON_SEPARATOR).filter((p) => p && !p.endsWith('…')).length;
}
/** One WHY line at most, label included: the longest single reason fits. */
const WHY_LINE_MAX = 84;
/** WHO is clipped no shorter than this to make room for WHY. */
const WHO_FLOOR = 32;
const WHY_MORE_LABEL = 'Also: ';

/** The WHY body as one or two lines within `room` characters in total
 *  (#648 r5 R1): whole reasons in their order, the first line `Why: …`, a
 *  reason that does not fit there on `Also: …`. Only when both are full are
 *  the last reasons (the reassuring ones) left off, marked `; …`. */
function layoutWhy(reason: unknown, room: number): string[] {
  const body = flattenCardText(reason);
  const cap1 = Math.min(room, WHY_LINE_MAX);
  if (`Why: ${body}`.length <= cap1) return [`Why: ${body}`];
  const parts = body.split(REASON_SEPARATOR);
  const place = (reserve: number) => {
    const lines: string[][] = [[], []];
    const label = (k: number) => (k === 0 ? 'Why: ' : WHY_MORE_LABEL).length;
    const lineLen = (k: number) => label(k) + lines[k].join(REASON_SEPARATOR).length;
    const withPart = (k: number, p: string) => (lines[k].length > 0 ? lineLen(k) + REASON_SEPARATOR.length : label(k)) + p.length;
    let dropped = false;
    for (const p of parts) {
      if (withPart(0, p) <= cap1 - reserve && withPart(0, p) + (lines[1].length > 0 ? lineLen(1) : 0) <= room - reserve) lines[0].push(p);
      else if (lines[0].length > 0 && withPart(1, p) <= Math.min(WHY_LINE_MAX, room - lineLen(0)) - reserve) lines[1].push(p);
      else dropped = true;
    }
    return { lines, dropped };
  };
  let { lines, dropped } = place(0);
  if (dropped) ({ lines } = place(REASON_SEPARATOR.length + 1));
  if (lines[0].length === 0) return [`Why: ${fitReasons(body, Math.max(8, cap1 - 'Why: '.length))}`];
  const out = [`Why: ${lines[0].join(REASON_SEPARATOR)}`];
  if (lines[1].length > 0) out.push(`${WHY_MORE_LABEL}${lines[1].join(REASON_SEPARATOR)}`);
  if (dropped) out[out.length - 1] += `${REASON_SEPARATOR}…`;
  return out;
}
