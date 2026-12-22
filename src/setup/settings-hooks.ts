/**
 * Auto-configure Claude Code hooks in a Claude settings file
 * (`<home>/.claude/settings.json`), for one explicit, validated target home.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import { getAutoMemoryEnableConfig, setAutoMemoryEnableConfig } from '../cloud/config.js';
import { BACKUP_SUFFIX, readJsonConfigOrAbort, writeJsonFileContained } from './json-config.js';
import { withOwnConfigWrite } from '../audit/agent-config-watch-own-write.js';
import { expectedPreToolTimeoutSeconds } from '../defence/iron-dome/hold-eligibility.js';
import {
  resolveHookBinary,
  needsAbsolutePathRepair,
  repairHookCommand,
  isShieldCortexHookCommand,
} from './hook-command-resolution.js';

/**
 * The one Claude settings file a setup, update, repair or doctor run reads and
 * writes. Callers build it once, at the CLI entry point, from the home they
 * are working on (`os.homedir()` is read there and nowhere in this module), and
 * pass it down: detection, the wired check, reconciliation, the backup and the
 * write all use this same target.
 */
export interface ClaudeSettingsTarget {
  /** The home the caller asked for, as given (absolute). */
  readonly home: string;
  /** `<home>/.claude/settings.json`. */
  readonly path: string;
  /** realpath(home) when the target was built; every later check is held to it. */
  readonly realHome: string;
  /** Device and inode of the home directory when the target was built. */
  readonly homeId: { readonly dev: number; readonly ino: number };
  /**
   * True only when the caller built the target from this process's own home
   * (`os.homedir()` at a CLI entry point). ShieldCortex's own config (the Stop
   * and SessionEnd preferences) and its agent-config-watch state resolve from
   * the process environment, so they are read, written and rebaselined only
   * for such a target. For any other home they are left alone: an opted-in
   * SessionEnd entry is kept, the opt-in gates are not synced (with a
   * warning), and no watch baseline is touched. Asking for it is not enough:
   * it is set only when the home's real path is also `os.homedir()`'s.
   */
  readonly ownState: boolean;
}

/** The target home cannot be used safely; nothing was read or written. */
export class ClaudeSettingsTargetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ClaudeSettingsTargetError';
  }
}

function isInside(root: string, candidate: string): boolean {
  const rel = path.relative(root, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/** Where a write to a target lands. */
interface ResolvedSettingsPaths {
  /** realpath of `<home>/.claude`, or the path it will be created at. */
  dir: string;
  /** The regular file to replace: settings.json itself, or the file its in-home link points at. */
  file: string;
}

/**
 * Resolve `.claude` and `settings.json` under `home` against the link policy.
 * Throws ClaudeSettingsTargetError when either is a link that leaves
 * `realHome` or does not resolve.
 */
function resolveSettingsPaths(home: string, realHome: string): ResolvedSettingsPaths {
  const dir = path.join(home, '.claude');
  const file = path.join(dir, 'settings.json');
  const resolved: Partial<ResolvedSettingsPaths> = {};
  for (const [key, p] of [['dir', dir], ['file', file]] as const) {
    let isLink: boolean;
    try {
      isLink = fs.lstatSync(p).isSymbolicLink();
    } catch {
      // Absent: created inside the home on write.
      resolved[key] = key === 'dir' ? path.join(realHome, '.claude') : path.join(resolved.dir!, 'settings.json');
      continue;
    }
    let real: string;
    try {
      real = fs.realpathSync(p);
    } catch {
      throw new ClaudeSettingsTargetError(`Claude settings target: ${p} is a link that does not resolve; refusing to use it`);
    }
    if (!isInside(realHome, real)) {
      throw new ClaudeSettingsTargetError(
        `Claude settings target: ${p} ${isLink ? 'is a link to' : 'resolves to'} ${real}, outside ${home}; ShieldCortex reads and writes Claude settings only inside the target home`,
      );
    }
    resolved[key] = real;
  }
  return resolved as ResolvedSettingsPaths;
}

/**
 * Validate `home` and return its Claude settings target.
 *
 * Link policy: `<home>/.claude` and `<home>/.claude/settings.json` may be
 * symbolic links only when they resolve inside the target home (a dotfiles
 * checkout under the home, say). A link that leaves the home, or does not
 * resolve, is refused. An allowed settings.json link is kept: the write goes
 * to the file it points at, and the link itself is never replaced. The home's
 * real path and identity are pinned here and checked again before every
 * write. Backup and staging files are never opened through an existing name
 * (see writeJsonFileContained). Not atomic against a same-user process that
 * swaps a link between that check and the write.
 */
export function claudeSettingsTarget(home: string, options: { ownState?: boolean } = {}): ClaudeSettingsTarget {
  if (typeof home !== 'string' || !path.isAbsolute(home)) {
    throw new ClaudeSettingsTargetError(`Claude settings target: the home must be an absolute path (got ${JSON.stringify(home)})`);
  }
  let realHome: string;
  try {
    realHome = fs.realpathSync(home);
  } catch {
    throw new ClaudeSettingsTargetError(`Claude settings target: ${home} does not exist`);
  }
  const st = fs.statSync(realHome);
  if (!st.isDirectory()) {
    throw new ClaudeSettingsTargetError(`Claude settings target: ${home} is not a directory`);
  }
  resolveSettingsPaths(home, realHome);
  return Object.freeze({
    home,
    path: path.join(home, '.claude', 'settings.json'),
    realHome,
    homeId: Object.freeze({ dev: st.dev, ino: st.ino }),
    // Asked for AND true: a caller that passes another home gets no companion state.
    ownState: options.ownState === true && realHome === realpathOrNull(os.homedir()),
  });
}

function realpathOrNull(p: string): string | null {
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

/**
 * The pinned home, re-checked: same real path, same directory, and the link
 * policy applied again. Every read and every write of the target calls this
 * immediately before opening the file and opens the path it returns.
 *
 * Limitation: Node has no directory-handle-relative open, so a process running
 * as the same user that swaps a directory or link between this check and the
 * open is not ruled out. That process could edit the settings file directly.
 */
function recheckTarget(target: ClaudeSettingsTarget): ResolvedSettingsPaths {
  let realHome: string;
  let st: fs.Stats;
  try {
    realHome = fs.realpathSync(target.home);
    st = fs.statSync(realHome);
  } catch {
    throw new ClaudeSettingsTargetError(`Claude settings target: ${target.home} is no longer readable; nothing was read or written`);
  }
  if (realHome !== target.realHome || st.dev !== target.homeId.dev || st.ino !== target.homeId.ino) {
    throw new ClaudeSettingsTargetError(`Claude settings target: ${target.home} changed since this run began; nothing was read or written`);
  }
  return resolveSettingsPaths(target.home, target.realHome);
}

/**
 * The settings file to open for a read of `target`, checked against the
 * pinned home just now (see recheckTarget). Callers open the returned path
 * straight away, with no await in between. Throws ClaudeSettingsTargetError
 * when the home changed or a link no longer passes the policy.
 */
export function checkedSettingsFile(target: ClaudeSettingsTarget): string {
  return recheckTarget(target).file;
}

interface HookEntry {
  hooks: Array<{ type: string; command?: string; prompt?: string; timeout?: number; onFailure?: 'continue' | 'block'; async?: boolean }>;
  matcher?: string;
}

/** The `shieldcortex hook <subcommand>` names ShieldCortex installs. */
const OWNED_HOOK_SUBCOMMANDS = ['pre-compact', 'session-start', 'prompt-recall', 'pre-tool', 'stop', 'session-end'] as const;

/** The legacy `npx shieldcortex hook …` form, which migration rewrites. */
const LEGACY_NPX_PREFIX = /^npx\s+(?=shieldcortex\s+hook\s)/;

/**
 * Is this command one ShieldCortex wrote: `shieldcortex hook <subcommand>`
 * (bare or absolute, optional env prefix; see isShieldCortexHookCommand), or
 * the legacy `npx shieldcortex hook <subcommand>` form? With a subcommand,
 * only that one. The one ownership rule for migration, the timeout and
 * onFailure reconciles, the command-path repair and the "is this home wired"
 * trigger: a command that merely mentions the product name is not ours and is
 * never changed.
 */
export function isOwnedHookCommand(command: unknown, subcommand?: string): boolean {
  if (typeof command !== 'string') return false;
  const bare = command.trim().replace(LEGACY_NPX_PREFIX, '');
  const subs: readonly string[] = subcommand ? [subcommand] : OWNED_HOOK_SUBCOMMANDS;
  return subs.some((sub) => isShieldCortexHookCommand(bare, sub));
}

/** `hook <subcommand>` of the canonical command for a settings event, if any. */
function canonicalSubcommand(eventName: string): string | undefined {
  const cmd = CORTEX_HOOKS[eventName]?.hooks?.[0]?.command;
  return typeof cmd === 'string' ? cmd.split(/\s+/).slice(2).join(' ') : undefined;
}

const CORTEX_HOOKS: Record<string, HookEntry> = {
  PreCompact: {
    hooks: [{ type: 'command', command: 'shieldcortex hook pre-compact', timeout: 10 }],
  },
  SessionStart: {
    hooks: [{ type: 'command', command: 'shieldcortex hook session-start', timeout: 5 }],
  },
  // SessionEnd removed from defaults — it causes fatal failures in OpenClaw
  // agents when the session is already gone. PreCompact handles memory
  // extraction. The cortex-memory hook handles session-end for OpenClaw.
  UserPromptSubmit: {
    // Cold-spawn floor for the recall hook is ~1.5 s (Node + better-sqlite3 +
    // FTS query). The previous 2 s ceiling SIGKILLed the hook silently under
    // any IO pressure, dropping recall context with no user-visible error
    // (#43). 5 s leaves ~3 s headroom on a busy host.
    hooks: [{ type: 'command', command: 'shieldcortex hook prompt-recall', timeout: 5 }],
  },
  PreToolUse: {
    // Action guard (P1/WS1 carried over from the OpenClaw plugin): catastrophic
    // ops deny, dangerous ops route through Claude Code's native "ask" dialog.
    // Enforce-by-default — the runtime opt-down lives in ~/.shieldcortex/
    // config.json (`actionGuard.enforce:false` → advisory, `enabled:false` →
    // off) so posture changes never require re-editing settings.json.
    //
    // Fail closed when the pre-tool hook fails or times out: with
    // `onFailure: "block"` Claude Code treats a hook that cannot start, times
    // out, exits with a code other than 0 or 2, or prints invalid JSON as a
    // block. Without the field Claude Code applies its own default,
    // "continue". Claude Code applies the field from 2.1.295, per its
    // changelog (CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR); doctor checks the
    // installed build. The cost is availability: while the hook cannot start
    // or answer, every tool call is blocked, even with the guard off, which
    // `shieldcortex doctor` says in so many words. The durable opt-down is the
    // operator's own `onFailure: "continue"` on this entry, which setup keeps.
    // `actionGuard.enabled:false` still returns allow straight after reading
    // config (before any guard module is imported) while the hook can start,
    // unless a policy lock pins the guard on.
    //
    // Timeout 30 s: the hook is a cold Node start, a second Node spawn and the
    // guard module load before it evaluates anything, and with "block" a
    // cold start that misses the deadline under host load blocks a legitimate
    // call. 30 s leaves that path wide headroom while still bounding how long
    // a stuck hook can hold the agent.
    //
    // An install that can HOLD a call for the owner's card (#853) needs
    // longer: canonicalHookTimeouts raises this one value there, and only
    // there. The hook reads the installed value back and holds only within
    // it, so 30 s means approvable headless calls are denied, never held.
    matcher: '*',
    hooks: [{ type: 'command', command: 'shieldcortex hook pre-tool', timeout: 30, onFailure: 'block' }],
  },
};

/**
 * Canonical list of Claude Code hook names that ShieldCortex installs.
 * Source of truth for `shieldcortex doctor` so doctor and install agree.
 * Keep this alongside CORTEX_HOOKS — drift between the two is what caused #23.
 */
export const REQUIRED_HOOK_NAMES: readonly string[] = Object.freeze(Object.keys(CORTEX_HOOKS));

/**
 * Canonical timeout (seconds) for each ShieldCortex hook. Used by
 * `shieldcortex doctor` to flag drift in hand-edited settings.json files —
 * a too-tight UserPromptSubmit timeout silently dropped recall pre-#43.
 */
export const CANONICAL_HOOK_TIMEOUTS: Readonly<Record<string, number>> = Object.freeze(
  Object.fromEntries(
    Object.entries(CORTEX_HOOKS).map(([name, entry]) => [
      name,
      entry.hooks?.[0]?.timeout ?? 0,
    ]),
  ),
);

/**
 * The timeouts one install should carry: CANONICAL_HOOK_TIMEOUTS, except that
 * PreToolUse is `actionGuard.holdSeconds + 15` where a call can be held (#853
 * hold-time ruling; see hold-eligibility.ts). Fresh installs, the timeout
 * reconcile and doctor all use this. `ownState` false means another home's
 * settings: this process's config says nothing about it, so it gets the
 * standard values.
 */
export function canonicalHookTimeouts(options: { ownState: boolean }): Readonly<Record<string, number>> {
  if (!options.ownState) return CANONICAL_HOOK_TIMEOUTS;
  return { ...CANONICAL_HOOK_TIMEOUTS, PreToolUse: expectedPreToolTimeoutSeconds(CANONICAL_HOOK_TIMEOUTS.PreToolUse!) };
}

/**
 * Canonical `onFailure` for each ShieldCortex hook that sets one. Used by
 * `shieldcortex doctor` (drift check) and by setupHooks' reconcile step, so
 * the two agree on what "configured" means.
 */
export const CANONICAL_HOOK_ON_FAILURE: Readonly<Record<string, 'block'>> = Object.freeze(
  Object.fromEntries(
    Object.entries(CORTEX_HOOKS).flatMap(([name, entry]) =>
      entry.hooks?.[0]?.onFailure === 'block' ? [[name, 'block' as const]] : [],
    ),
  ),
);

const STOP_HOOK: HookEntry = {
  hooks: [{ type: 'command', command: 'shieldcortex hook stop', timeout: 10 }],
};

// SessionEnd is opt-in. The hook script gates execution behind
// `autoMemory.enableSessionEnd` in ~/.shieldcortex/config.json AND a
// process.env-based OpenClaw context detector, so wiring it via this flag
// does NOT regress the v4.10 OpenClaw-crash class on its own.
const SESSION_END_HOOK: HookEntry = {
  hooks: [{ type: 'command', command: 'shieldcortex hook session-end', timeout: 10 }],
};

/**
 * Rewrite every ShieldCortex hook command to an absolute path (#146).
 *
 * Runs on EVERY install and upgrade, not just fresh installs. That is the whole
 * point: fixing the template alone would leave every already-broken box broken
 * forever, and those boxes cannot tell — a bare command that does not resolve
 * fails silently and `doctor` used to report it green.
 *
 * Idempotent and conservative: an already-absolute command is untouched, a
 * command that is not ours is untouched, and if no binary can be located
 * nothing changes at all rather than writing a path that does not exist.
 */
function absolutiseHookCommands(settings: Record<string, any>, frozen: ReadonlySet<unknown>): number {
  const binary = resolveHookBinary();
  if (!binary) return 0;
  let repaired = 0;
  for (const entries of Object.values(settings.hooks ?? {})) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      for (const hook of entry?.hooks ?? []) {
        if (frozen.has(hook)) continue;
        const cmd = hook?.command;
        if (typeof cmd === 'string' && isOwnedHookCommand(cmd) && needsAbsolutePathRepair(cmd)) {
          hook.command = repairHookCommand(cmd, binary);
          repaired++;
        }
      }
    }
  }
  return repaired;
}

/** A copy of a hook template with its command bound to an absolute path. */
function withAbsoluteCommand(entry: HookEntry, binary: string | null): HookEntry {
  if (!binary) return entry;
  return {
    ...entry,
    hooks: entry.hooks.map(h =>
      typeof h.command === 'string' && needsAbsolutePathRepair(h.command)
        ? { ...h, command: repairHookCommand(h.command, binary) }
        : { ...h },
    ),
  };
}

/** A ShieldCortex hook under PreToolUse, and why it would not run as the guard. */
export interface PreToolUseHookView {
  command: string;
  onFailure: unknown;
  matcher: unknown;
  /**
   * Empty when Claude Code runs this hook as the guard: `type: "command"`,
   * our command in shell form, synchronous, on every tool call, every time,
   * with every field a value the schema accepts. A timeout that is not a
   * positive number is reported separately (invalidTimeout): setup heals it.
   */
  problems: string[];
  /** Set when `timeout` is present but not a positive number; Claude Code does not load the hook. */
  invalidTimeout?: unknown;
  /**
   * Set when a later PreToolUse hook in this file has the same dedupe key
   * (shell, command, args, if), is loaded by Claude Code, and would not run
   * as the guard: Claude Code keeps the last loaded hook with a given key, so
   * that one replaces this one. A later hook it does not load is ignored here.
   */
  displacedBy?: string[];
}

/** The fields the 2.1.336 command-hook schema types as optional booleans. */
const BOOLEAN_HOOK_FIELDS = ['async', 'asyncRewake', 'once', 'holdsTools'] as const;
/** The shells the 2.1.336 command-hook schema accepts. */
const HOOK_SHELLS: readonly unknown[] = ['bash', 'powershell'];

/** A matcher that covers every tool: absent, empty or `*`. */
function matchesEveryTool(matcher: unknown): boolean {
  return matcher === undefined || matcher === '' || matcher === '*';
}

/** A value the schema's optional, non-nullable field accepts: absent, or of its type. */
function malformed(value: unknown, ok: (v: unknown) => boolean): boolean {
  return value !== undefined && !ok(value);
}

const NOT_LOADED = 'which Claude Code does not accept, so it does not load this hook';

/**
 * The key Claude Code 2.1.336 dedupes command hooks by within one settings
 * file: shell (bash when unset, on POSIX), command, args and if. The last hook
 * with a key is the one that runs.
 */
function dedupeKey(h: Record<string, unknown>): string {
  const shell = h.shell === undefined && process.platform !== 'win32' ? 'bash' : h.shell;
  return JSON.stringify([h.type, shell, h.command, h.args ?? null, h.if ?? '']);
}

/**
 * Every PreToolUse hook in `settings` whose command is a ShieldCortex hook
 * command (isOwnedHookCommand; a command that only mentions the name is not
 * one, and is neither reported nor changed), with the reasons it would not run
 * as the guard. Doctor and setup agree on this one definition: only a hook
 * with no problems, a valid timeout and no later hook replacing it is counted
 * as the guard, and the others are reported, never attested.
 */
export function inspectPreToolUseHooks(settings: unknown): PreToolUseHookView[] {
  const views: PreToolUseHookView[] = [];
  const keys: string[] = [];
  const entries = (settings as { hooks?: Record<string, unknown> } | null)?.hooks?.PreToolUse;
  if (!Array.isArray(entries)) return views;
  for (const entry of entries) {
    const hooks = (entry as { hooks?: unknown } | null)?.hooks;
    if (!Array.isArray(hooks)) continue;
    const matcher = (entry as { matcher?: unknown }).matcher;
    for (const h of hooks as Array<Record<string, unknown> | null>) {
      if (!h || typeof h !== 'object') continue;
      const command = h.command;
      if (typeof command !== 'string' || !isOwnedHookCommand(command)) continue;
      const view: PreToolUseHookView = { command, onFailure: h.onFailure, matcher, problems: preToolProblems(h, matcher, command) };
      if (malformed(h.timeout, isPositiveNumber)) view.invalidTimeout = h.timeout;
      views.push(view);
      keys.push(dedupeKey(h));
    }
  }
  // Only a hook Claude Code loads takes part in the dedupe: one it rejects on
  // its schema is dropped first, so it cannot replace anything.
  views.forEach((v, i) => {
    const later = views.slice(i + 1).filter((w, j) => keys[i + 1 + j] === keys[i] && w.problems.length > 0 && isLoaded(w));
    if (later.length > 0) v.displacedBy = later[later.length - 1]!.problems;
  });
  return views;
}

/** Claude Code loads the hook: no field holds a value its schema rejects. */
function isLoaded(v: PreToolUseHookView): boolean {
  return v.invalidTimeout === undefined && !v.problems.some((p) => p.endsWith(NOT_LOADED));
}

function isPositiveNumber(v: unknown): boolean {
  return typeof v === 'number' && Number.isFinite(v) && v > 0;
}

/** A view Claude Code runs as the guard. */
export function isGuardView(v: PreToolUseHookView): boolean {
  return v.problems.length === 0 && v.invalidTimeout === undefined && v.displacedBy === undefined;
}

/**
 * Why one PreToolUse hook would not run as the guard. Fields are read as the
 * Claude Code command-hook schema defines them (2.1.336): `async` and
 * `asyncRewake` (which implies async) run it in the background, so its answer
 * is not waited for and `onFailure` is ignored; `once` removes it after one
 * run; `if` (a permission-rule filter) runs it only for matching tool calls;
 * `args` (exec form) runs `command` as an executable name, not as our shell
 * command. A field holding a value the schema does not accept (null for an
 * optional field included) means Claude Code does not load the hook at all.
 * None of these is attested as the guard.
 */
function preToolProblems(h: Record<string, unknown>, matcher: unknown, command: string): string[] {
  const problems: string[] = [];
  if (!isShieldCortexHookCommand(command, 'pre-tool')) problems.push('its command is not `shieldcortex hook pre-tool`');
  if (h.type !== 'command') problems.push(`its type is ${JSON.stringify(h.type ?? null)}, not "command"`);
  for (const field of BOOLEAN_HOOK_FIELDS) {
    if (malformed(h[field], (v) => typeof v === 'boolean')) problems.push(`its ${field} is ${JSON.stringify(h[field])}, ${NOT_LOADED}`);
  }
  if (h.async === true) problems.push('it is async, so Claude Code does not wait for its answer');
  if (h.asyncRewake === true) problems.push('it sets asyncRewake (which implies async), so Claude Code does not wait for its answer');
  if (h.once === true) problems.push('it sets once, so Claude Code removes it after one run');
  if (h.if !== undefined) {
    problems.push(typeof h.if === 'string'
      ? `it has a command-level filter (if: ${JSON.stringify(h.if)}), so it does not run on every tool call`
      : `its if is ${JSON.stringify(h.if)}, ${NOT_LOADED}`);
  }
  if (h.args !== undefined) {
    problems.push(Array.isArray(h.args) && h.args.every((a) => typeof a === 'string')
      ? 'it uses exec form (args), so Claude Code does not run it as the shell command `shieldcortex hook pre-tool`'
      : `its args is ${JSON.stringify(h.args)}, ${NOT_LOADED}`);
  }
  if (malformed(h.shell, (v) => HOOK_SHELLS.includes(v))) problems.push(`its shell is ${JSON.stringify(h.shell)}, ${NOT_LOADED}`);
  if (malformed(h.statusMessage, (v) => typeof v === 'string')) problems.push(`its statusMessage is ${JSON.stringify(h.statusMessage)}, ${NOT_LOADED}`);
  for (const field of ['rewakeMessage', 'rewakeSummary'] as const) {
    if (malformed(h[field], (v) => typeof v === 'string' && v.length > 0)) problems.push(`its ${field} is ${JSON.stringify(h[field])}, ${NOT_LOADED}`);
  }
  if (!matchesEveryTool(matcher)) problems.push(`its matcher ${JSON.stringify(matcher)} does not cover every tool`);
  return problems;
}

/**
 * The file-level hooks switch. Claude Code 2.1.336 reads `disableAllHooks` as
 * an optional boolean; when the last settings source that sets it says true,
 * no hook from settings files runs. Returns null when this file leaves it
 * unset or false; otherwise what it holds.
 */
export function hooksSwitchedOff(settings: unknown): { value: unknown; malformed: boolean } | null {
  if (!settings || typeof settings !== 'object') return null;
  const value = (settings as { disableAllHooks?: unknown }).disableAllHooks;
  if (value === undefined || value === false) return null;
  return { value, malformed: value !== true };
}

/**
 * PreToolUse hooks setup leaves exactly as written: every ShieldCortex hook
 * command under PreToolUse that would still not run as the guard once a legacy
 * `npx` command is migrated. Migration, the timeout and onFailure reconciles
 * and the command-path repair all skip them, so "left unchanged" is true; the
 * canonical entry is added beside them instead. (An invalid timeout alone does
 * not freeze a hook: that is the timeout reconcile's own field.)
 */
function frozenPreToolHooks(settings: Record<string, any>): Set<unknown> {
  const frozen = new Set<unknown>();
  const entries = settings.hooks?.PreToolUse;
  if (!Array.isArray(entries)) return frozen;
  for (const entry of entries) {
    const hooks = entry?.hooks;
    if (!Array.isArray(hooks)) continue;
    for (const h of hooks) {
      if (!h || typeof h !== 'object') continue;
      const command = h.command;
      if (typeof command !== 'string' || !isOwnedHookCommand(command)) continue;
      const migrated = command.trim().replace(LEGACY_NPX_PREFIX, '');
      if (preToolProblems(h, entry.matcher, migrated).length > 0) frozen.add(h);
    }
  }
  return frozen;
}

function hasCortexHook(entries: HookEntry[]): boolean {
  return entries.some((e) => e.hooks?.some((h) => isOwnedHookCommand(h.command)));
}

/** Does any event in `settings` carry a hook ShieldCortex wrote? */
function wiredByShieldCortex(settings: Record<string, any>): boolean {
  return Object.values(settings.hooks ?? {}).some(
    (entries) => Array.isArray(entries) && hasCortexHook(entries as HookEntry[]),
  );
}

// Reads the target's settings.json. A missing file yields {} (fresh install);
// a file that EXISTS but won't parse THROWS — setupHooks() must surface that
// and abort rather than write a hooks-only file over the user's
// permissions/env/model settings. Mirrors uninstall.ts's "aborting to avoid
// corruption" discipline.
function readSettings(target: ClaudeSettingsTarget): Record<string, any> {
  return readJsonConfigOrAbort(checkedSettingsFile(target));
}

/**
 * Backs up an existing settings.json and replaces it, inside the pinned home
 * only: the target is checked again first, the backup and the new content are
 * each written to a fresh exclusive staging file and renamed into place, and
 * an allowed settings.json link keeps pointing where it did (its file is
 * replaced). The agent-config-watch baseline is rebaselined only for the
 * process's own home (ownState).
 */
function writeSettings(target: ClaudeSettingsTarget, settings: Record<string, any>): void {
  const { dir, file } = recheckTarget(target);
  fs.mkdirSync(dir, { recursive: true });
  const spec = { file, backup: path.join(dir, `settings.json${BACKUP_SUFFIX}`) };
  if (target.ownState) {
    withOwnConfigWrite(target.path, () => writeJsonFileContained(spec, settings));
  } else {
    writeJsonFileContained(spec, settings);
  }
}

/**
 * Migrate stale `npx shieldcortex hook ...` commands to `shieldcortex hook ...`.
 * The npx variant hits a stale cache and can crash OpenClaw agents.
 */
function migrateNpxHooks(settings: Record<string, any>, frozen: ReadonlySet<unknown>): number {
  let migrated = 0;
  if (!settings.hooks) return 0;

  for (const [eventName, entries] of Object.entries(settings.hooks)) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries as HookEntry[]) {
      if (!entry?.hooks || !Array.isArray(entry.hooks)) continue;
      for (const hook of entry.hooks) {
        if (frozen.has(hook)) continue;
        const cmd = hook?.command;
        if (typeof cmd === 'string' && LEGACY_NPX_PREFIX.test(cmd.trim()) && isOwnedHookCommand(cmd)) {
          hook.command = cmd.trim().replace(LEGACY_NPX_PREFIX, '');
          migrated++;
          console.log(`  ↑ Hook: ${eventName} (migrated from npx to global binary)`);
        }
      }
    }
  }
  return migrated;
}

/**
 * Reconcile timeouts on existing ShieldCortex hook entries. Doctor warns
 * users when an existing settings.json has a timeout below canonical (e.g.
 * pre-#43 hand-edited 2 s UserPromptSubmit) and tells them to re-run
 * `shieldcortex install` to fix it. Without this reconciliation the install
 * step was a lie — it only added missing hooks. Now it also bumps timeouts
 * on existing shieldcortex entries to match the canonical values for this
 * install (canonicalHookTimeouts). It never lowers a longer one.
 */
function reconcileHookTimeouts(
  settings: Record<string, any>,
  frozen: ReadonlySet<unknown>,
  timeouts: Readonly<Record<string, number>>,
): number {
  let updated = 0;
  if (!settings.hooks) return 0;

  for (const [eventName, expectedTimeout] of Object.entries(timeouts)) {
    if (!expectedTimeout) continue;
    const entries = settings.hooks[eventName];
    if (!Array.isArray(entries)) continue;
    const sub = canonicalSubcommand(eventName);
    for (const entry of entries as HookEntry[]) {
      if (!entry?.hooks || !Array.isArray(entry.hooks)) continue;
      for (const hook of entry.hooks) {
        if (frozen.has(hook) || !isOwnedHookCommand(hook?.command, sub)) continue;
        // A positive number below canonical, or a value Claude Code's schema
        // rejects (zero, negative, a string, null), which stops it loading the hook.
        if (hook.timeout !== undefined && (!isPositiveNumber(hook.timeout) || hook.timeout < expectedTimeout)) {
          const previous = hook.timeout;
          hook.timeout = expectedTimeout;
          updated++;
          console.log(`  ↑ Hook: ${eventName} (timeout ${JSON.stringify(previous)} → ${expectedTimeout}s)`);
        }
      }
    }
  }
  return updated;
}

/**
 * Reconcile `onFailure` on existing ShieldCortex hook entries, alongside the
 * timeout reconcile above and for the same reason: an install written before
 * the field existed has none, which Claude Code reads as "continue". A missing
 * value is drift and is set to the canonical one. An explicit value is an
 * operator's choice and is left alone; doctor reports a "continue" there.
 */
function reconcileHookFailurePolicy(settings: Record<string, any>, frozen: ReadonlySet<unknown>): number {
  let updated = 0;
  if (!settings.hooks) return 0;

  for (const [eventName, expected] of Object.entries(CANONICAL_HOOK_ON_FAILURE)) {
    const entries = settings.hooks[eventName];
    if (!Array.isArray(entries)) continue;
    const sub = canonicalSubcommand(eventName);
    for (const entry of entries as HookEntry[]) {
      if (!entry?.hooks || !Array.isArray(entry.hooks)) continue;
      for (const hook of entry.hooks) {
        // Only our own command, and only on a hook that runs as the guard: a
        // foreign or ineffective hook is never given a blocking policy.
        if (frozen.has(hook) || !isOwnedHookCommand(hook?.command, sub)) continue;
        if (hook.onFailure === undefined) {
          hook.onFailure = expected;
          updated++;
          console.log(`  ↑ Hook: ${eventName} (onFailure → ${expected})`);
        }
      }
    }
  }
  return updated;
}

export interface HookOptInOptions {
  stopHook?: boolean;
  sessionEnd?: boolean;
}

/**
 * CLI flag → opt-in option mapping. An absent flag MUST map to undefined
 * ("leave as-is"), never false: `process.argv.includes()` returning false for
 * an absent flag is exactly how `setup --with-session-end` used to silently
 * flip enableStop off (and vice versa). Disabling is its own explicit flag.
 */
export function parseHookOptInFlags(argv: string[]): HookOptInOptions {
  const opts: HookOptInOptions = {};
  if (argv.includes('--with-stop-hook')) opts.stopHook = true;
  else if (argv.includes('--without-stop-hook')) opts.stopHook = false;
  if (argv.includes('--with-session-end')) opts.sessionEnd = true;
  else if (argv.includes('--without-session-end')) opts.sessionEnd = false;
  return opts;
}

function removeCortexEntries(entries: HookEntry[]): HookEntry[] {
  return entries.filter((e) => !e.hooks?.some((h) => isOwnedHookCommand(h.command)));
}

/** What one setupHooks run changed, for callers that summarise it. */
export interface SetupHooksSummary {
  added: number;
  migrated: number;
  removed: number;
  timeoutsUpdated: number;
  failurePoliciesUpdated: number;
  repairedExisting: number;
  /** PreToolUse hooks naming ShieldCortex that do not run as the guard; left exactly as written. */
  ineffectiveLeft: number;
  /** Whether the settings file was written. */
  written: boolean;
  /** The file sets `disableAllHooks` (left as it is): no hook from it runs while that holds. */
  hooksSwitchedOff: boolean;
}

export function setupHooks(target: ClaudeSettingsTarget, options?: HookOptInOptions): SetupHooksSummary {
  const settings = readSettings(target);
  if (!settings.hooks) {
    settings.hooks = {};
  }

  // An explicit `disableAllHooks` is the operator's: it is never changed, and
  // nothing below is done to "activate" hooks past it. Hooks are reconciled as
  // on any host, and the run says plainly that none of them runs.
  const switchedOff = hooksSwitchedOff(settings);
  if (switchedOff) {
    console.warn(switchedOff.malformed
      ? `  ! Hooks: ${target.path} sets disableAllHooks to ${JSON.stringify(switchedOff.value)}, which Claude Code does not accept (true or false); ShieldCortex leaves it as it is`
      : `  ! Hooks: ${target.path} sets disableAllHooks: true, so Claude Code runs no hook from it; ShieldCortex leaves that setting as it is, and the guard does not run until you remove it`);
  }

  // PreToolUse hooks that would not run as the guard are left exactly as the
  // operator wrote them: nothing below changes them.
  const frozen = frozenPreToolHooks(settings);

  // First: migrate any stale npx commands to direct binary
  const migrated = migrateNpxHooks(settings, frozen);

  // Second: reconcile timeouts on existing shieldcortex entries so doctor's
  // "re-run install to restore canonical timeouts" suggestion actually works.
  const timeouts = canonicalHookTimeouts(target);
  const timeoutsUpdated = reconcileHookTimeouts(settings, frozen, timeouts);
  // Third: the same for onFailure, so an install written before the field
  // existed fails closed after `setup` / `update` like a fresh one.
  const failurePoliciesUpdated = reconcileHookFailurePolicy(settings, frozen);

  // SessionEnd handling:
  //   - sessionEnd === true  → install below (the .mjs gates execution by
  //     config + OpenClaw env so it's safe to wire);
  //   - sessionEnd === false → explicit opt-out (--without-session-end):
  //     remove the wiring; the gate sync below turns the gate off too;
  //   - undefined            → PRESERVE an opted-in hook (runtime gate on).
  //     Residue with the gate off is still cleaned up — that keeps the
  //     OpenClaw-safe default for users who never opted in, without letting
  //     an unrelated run (update.ts calls setupHooks() bare; `setup
  //     --with-stop-hook` passes no sessionEnd) silently drop an opt-in.
  let removed = 0;
  let dropSessionEnd = options?.sessionEnd === false;
  // The preference lives in ShieldCortex's own config, which belongs to this
  // process's home: for any other target, an opted-in entry is kept rather
  // than judged by another home's setting.
  if (options?.sessionEnd === undefined && settings.hooks.SessionEnd && target.ownState) {
    try {
      dropSessionEnd = getAutoMemoryEnableConfig().enableSessionEnd !== true;
    } catch {
      // Unreadable config — don't destroy wiring on a guess.
    }
  }
  if (dropSessionEnd && settings.hooks.SessionEnd && hasCortexHook(settings.hooks.SessionEnd)) {
    settings.hooks.SessionEnd = removeCortexEntries(settings.hooks.SessionEnd);
    if (settings.hooks.SessionEnd.length === 0) delete settings.hooks.SessionEnd;
    removed++;
    console.log('  - Hook: SessionEnd (removed — opt in with `--with-session-end`)');
  }

  // Explicit Stop opt-out (--without-stop-hook) removes the wiring too —
  // gating off while leaving the hook wired is the "wired but runtime gate
  // is off" warn state doctor exists to catch.
  if (options?.stopHook === false && Array.isArray(settings.hooks.Stop) && hasCortexHook(settings.hooks.Stop)) {
    settings.hooks.Stop = removeCortexEntries(settings.hooks.Stop);
    if (settings.hooks.Stop.length === 0) delete settings.hooks.Stop;
    removed++;
    console.log('  - Hook: Stop (removed — opt in with `--with-stop-hook`)');
  }

  let added = 0;

  // Absolute path, resolved now (#146). A bare command name makes enforcement
  // depend on the operator's shell config; three of four fleet boxes could not
  // resolve one from the subprocess a harness spawns hooks in.
  const hookBinary = resolveHookBinary();

  // Repair hooks written by an EARLIER version before doing anything else —
  // upgrade has to fix installs that are already wrong, or they stay wrong.
  const repairedExisting = absolutiseHookCommands(settings, frozen);
  if (repairedExisting > 0) {
    console.log(`  ~ Hooks: repaired ${repairedExisting} bare command(s) to an absolute path (#146)`);
  }

  // Install command hooks (PreCompact, SessionStart, UserPromptSubmit)
  for (const [name, entry] of Object.entries(CORTEX_HOOKS)) {
    if (!Array.isArray(settings.hooks[name])) {
      settings.hooks[name] = [];
    }
    // PreToolUse counts as configured only through a hook that runs as the
    // guard. A malformed, async or narrowly scoped one is left as the
    // operator wrote it, named, and the canonical entry is added after it
    // (last, so a same-command duplicate cannot replace it).
    const views = name === 'PreToolUse' ? inspectPreToolUseHooks(settings) : [];
    const configured = name === 'PreToolUse'
      ? views.some(isGuardView)
      : hasCortexHook(settings.hooks[name]);
    if (name === 'PreToolUse' && !configured) {
      for (const v of views) {
        if (v.problems.length > 0) {
          console.warn(`  ! Hook: PreToolUse entry not effective (${v.problems.join('; ')}); left unchanged, and the canonical entry is added after it. Remove the old one by hand.`);
        } else if (v.displacedBy) {
          console.warn(`  ! Hook: PreToolUse entry is replaced by a later entry with the same command that would not run as the guard (${v.displacedBy.join('; ')}); the canonical entry is added after it. Remove that later entry by hand.`);
        }
      }
    }
    if (!configured) {
      const sized = { ...entry, hooks: entry.hooks.map((h) => ({ ...h, timeout: timeouts[name] })) };
      settings.hooks[name].push(withAbsoluteCommand(sized, hookBinary));
      added++;
      console.log(`  + Hook: ${name}`);
    } else {
      console.log(`  = Hook: ${name} (already configured)`);
    }
  }

  // Optionally install SessionEnd hook
  if (options?.sessionEnd) {
    if (!Array.isArray(settings.hooks.SessionEnd)) {
      settings.hooks.SessionEnd = [];
    }
    if (!hasCortexHook(settings.hooks.SessionEnd)) {
      settings.hooks.SessionEnd.push(withAbsoluteCommand(SESSION_END_HOOK, hookBinary));
      added++;
      console.log(`  + Hook: SessionEnd (opt-in — flipping autoMemory.enableSessionEnd=true)`);
    } else {
      console.log(`  = Hook: SessionEnd (already configured)`);
    }
  }

  // Optionally install Stop hook
  if (options?.stopHook) {
    if (!Array.isArray(settings.hooks.Stop)) {
      settings.hooks.Stop = [];
    }
    if (!hasCortexHook(settings.hooks.Stop)) {
      settings.hooks.Stop.push(withAbsoluteCommand(STOP_HOOK, hookBinary));
      added++;
      console.log(`  + Hook: Stop (opt-in — flipping autoMemory.enableStop=true)`);
    } else {
      console.log(`  = Hook: Stop (already configured)`);
    }
  }

  // `removed` MUST be in this sum: removing a stale SessionEnd entry mutates
  // `settings` but adds nothing, so omitting it meant a removal-only run (every
  // other hook already configured) computed the removal, printed "removed", then
  // took the else-branch and never wrote the file — the entry stayed wired on
  // disk while setup claimed it was gone.
  // `repairedExisting` too: a run that only rewrote a bare command to an
  // absolute path mutated `settings` and must persist it.
  const changed = added + removed + migrated + timeoutsUpdated + failurePoliciesUpdated + repairedExisting;
  if (changed > 0) {
    writeSettings(target, settings);
    const parts = [`${added} added`, `${migrated} migrated`];
    if (removed > 0) parts.push(`${removed} removed`);
    if (timeoutsUpdated > 0) parts.push(`${timeoutsUpdated} timeout${timeoutsUpdated === 1 ? '' : 's'} updated`);
    if (failurePoliciesUpdated > 0) parts.push(`${failurePoliciesUpdated} onFailure set`);
    if (repairedExisting > 0) parts.push(`${repairedExisting} command path${repairedExisting === 1 ? '' : 's'} repaired`);
    console.log(`Hooks: ${parts.join(', ')} in ${target.path}`);
  } else {
    console.log(`Hooks: all hooks already configured in ${target.path}`);
  }

  // Single source of truth: the install flag IS the runtime gate. Wiring the
  // hook in settings.json without flipping autoMemory.enable* was the
  // silent-amnesia failure mode in #41 — passing --with-stop-hook wrote the
  // hook but the runtime gate (default false) made it bail on every fire.
  // Explicit true/false syncs the gate; undefined leaves it alone — callers
  // must never coerce an absent CLI flag to false (use parseHookOptInFlags).
  if (options?.stopHook !== undefined || options?.sessionEnd !== undefined) {
    const updates: { enableStop?: boolean; enableSessionEnd?: boolean } = {};
    if (options.stopHook !== undefined) updates.enableStop = options.stopHook;
    if (options.sessionEnd !== undefined) updates.enableSessionEnd = options.sessionEnd;
    if (!target.ownState) {
      console.warn(`Hooks: the autoMemory gates live in ShieldCortex's own config for this process's home, not ${target.home}; set them there with \`shieldcortex config\``);
    } else {
      try {
        setAutoMemoryEnableConfig(updates);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(`Hooks: could not update autoMemory enable config — ${msg}`);
      }
    }
  }
  return {
    added, migrated, removed, timeoutsUpdated, failurePoliciesUpdated, repairedExisting,
    ineffectiveLeft: frozen.size,
    written: changed > 0,
    hooksSwitchedOff: switchedOff !== null,
  };
}

/**
 * Is this target already wired by ShieldCortex: does its settings file carry a
 * hook ShieldCortex wrote, on any event (isOwnedHookCommand; a command that
 * only mentions the name does not count)? The one "already wired" decision for
 * `update`, `shieldcortex repair` and `doctor --repair`: a file holding only an
 * owned SessionStart entry is wired, so a deleted PreToolUse entry is restored;
 * a file with no owned hook is left to the wiring flow, which asks first.
 * 'unreadable' when the file exists but does not parse.
 */
export function claudeHooksWiredState(target: ClaudeSettingsTarget): 'wired' | 'not-wired' | 'unreadable' {
  let settings: Record<string, any>;
  try {
    settings = readSettings(target);
  } catch {
    return 'unreadable';
  }
  return wiredByShieldCortex(settings) ? 'wired' : 'not-wired';
}

/**
 * The reconcile `update`, `shieldcortex repair` and `doctor --repair` run on a
 * target that is already wired (claudeHooksWiredState): setupHooks, so policy
 * drift (a missing onFailure, a short timeout, a bare command, a deleted
 * entry) heals the way `setup claude` heals it. Returns the run's summary, or
 * null when it did not run (not wired, or unparseable: setup reports that,
 * and repair must not write over it).
 */
export function reconcileWiredClaudeHooks(target: ClaudeSettingsTarget): SetupHooksSummary | null {
  if (claudeHooksWiredState(target) !== 'wired') return null;
  return setupHooks(target);
}
