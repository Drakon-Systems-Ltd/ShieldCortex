/**
 * Claude Code / OpenClaw hook + plugin installer.
 *
 * Copies the cortex-memory hook into the hooks directory and
 * the real-time plugin into the OpenClaw extensions directory.
 * Supports both Claude Code (native binary) and legacy OpenClaw (Node.js).
 */

import fs from 'fs';
import path from 'path';
import os from 'os';
import { execSync, spawnSync, type SpawnSyncReturns } from 'child_process';
import { createHash, randomBytes } from 'crypto';
import semver from 'semver';
import { fileURLToPath, pathToFileURL } from 'url';
import { gatewayRestartAdvice, gatewayBootLogAdvice } from './gateway-restart-command.js';
import { nextCausalSeq } from './causal-seq.js';
import {
  resolveRealtimePluginInstallPath,
  readManagedPinConfig,
  realtimePluginPolicyFrom,
  resolveManagedPinScope,
  MANAGED_PIN_CONFIG_LABEL,
  MANAGED_PIN_ROUTING_KEYS,
  POLICY_EXCLUSION_TEXT,
  type RealtimePluginPolicy,
  findEoverrideRiskPins,
  findLatentEoverridePins,
  stripManagedPinsFromManifest,
} from '../integrations/openclaw-plugin-state.js';
import { summariseCommandOutput } from '../integrations/child-output.js';
import { invokingUserHome, OPENCLAW_HOME_MARKERS } from './user-home.js';
import {
  deviceUnder,
  findLinkOnPath,
  lstatAnswer,
  pathContains,
  refuseLinkedDestination,
  releaseReservation,
  reserveBackupDir,
} from './fs-answers.js';
import { acquireUpdateLock, stageAndPublish, type UpdateLock } from './host-swap.js';
import { helpGate } from '../cli/help-gate.js';
import { COMMAND_HELP_SPECS } from '../cli/wants-help.js';
import { resolveConversationAccessConsent } from './conversation-access-consent.js';
import { withOwnConfigWrite } from '../audit/agent-config-watch-own-write.js';
import {
  BareRetryBudget,
  REALTIME_PLUGIN_PACKAGE,
  assessRealtimeReplacement,
  classifyNpmInstallFailure,
  exactPluginPin,
  landedVersionVerdict,
  realtimePluginInstallArgs,
  realtimePluginInstallCommand,
  runWithNpmSourceFallbackSync,
  parseNpmViewVersion,
  type InstallChildOutcome,
} from './openclaw-plugin-spec.js';
import {
  readRealtimeReplacementEvidence,
  readSelectedRealtimeInstall,
  readSelectedRealtimePluginVersion,
  selectedRealtimePluginVersion,
  noRecordPinDoor,
  homeRelativePath,
  describeUnmeasuredPins,
  readManagedPinEvidence,
  readManagedPinReplacementEvidence,
  readSelectedManagedManifest,
  MANAGED_PIN_INSPECT_HINT,
  type ManifestBinding,
  managedManifestTargetBound,
  managedTargetFileRecheck,
  managedSelectionContradictionKind,
  managedSelectionCertification,
  managedPinProjectDir,
  managedPinProjectBinding,
  managedPinTextConflict,
  admitManagedFile,
  MANAGED_FILE_MAX_BYTES,
  managedSelectedCopyPackageId,
  MANAGED_ADMISSION_OPEN_FLAGS,
  type ManagedAdmissionRefusal,
  MANIFEST_NOT_PLAIN_TEXT,
} from '../integrations/openclaw-realtime-install.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const HOOK_NAME = 'cortex-memory';

// Hook source is in hooks/openclaw/cortex-memory/ relative to project root
// From dist/setup/, go up two levels to project root
const HOOK_SOURCE = path.resolve(__dirname, '..', '..', 'hooks', 'openclaw', HOOK_NAME);

// Plugin compiled output in plugins/openclaw/dist/ relative to project root.
// `SHIELDCORTEX_PLUGIN_SOURCE` overrides for hermetic tests so the install
// path doesn't need a prior `npm run build`. Resolved at call time (not
// module-load) so tests can redirect without reloading the module (#251).
function resolvePluginSource(): string {
  return process.env.SHIELDCORTEX_PLUGIN_SOURCE
    ? path.resolve(process.env.SHIELDCORTEX_PLUGIN_SOURCE)
    : path.resolve(__dirname, '..', '..', 'plugins', 'openclaw', 'dist');
}
function resolvePluginPackageSource(): string {
  return process.env.SHIELDCORTEX_PLUGIN_PACKAGE_SOURCE
    ? path.resolve(process.env.SHIELDCORTEX_PLUGIN_PACKAGE_SOURCE)
    : path.resolve(__dirname, '..', '..', 'plugins', 'openclaw');
}

/** The npm tarball omits src/ and tsconfig.json. Override for hermetic tests. */
export function isSourceCheckout(): boolean {
  if (process.env.SHIELDCORTEX_SOURCE_CHECKOUT === '1') return true;
  if (process.env.SHIELDCORTEX_SOURCE_CHECKOUT === '0') return false;
  const root = path.resolve(__dirname, '..', '..');
  return fs.existsSync(path.join(root, 'tsconfig.json')) && fs.existsSync(path.join(root, 'src'));
}
const PLUGIN_DIR_NAME = 'shieldcortex-realtime';
export const HOOK_FILES = ['HOOK.md', 'handler.ts', 'runtime.mjs'] as const;
const OPENCLAW_SKIP_NATIVE_INSTALL_ENV = 'SHIELDCORTEX_SKIP_NATIVE_OPENCLAW_INSTALL';

// REFACTOR (May 2026 audit): consolidate to 'native' | 'local' (with trusted boolean) | 'skipped'.
// Five modes is a smell — every one is a distinct state the doctor command must recognise.
// Don't ship blind: cross-cuts the install command's "What was installed" log + the
// postinstall script + doctor.ts. See src/__tests__/openclaw-install-mode-contract.test.ts
// for the contract that has to be migrated atomically.
type PluginInstallMode = 'native-package' | 'native-link' | 'trusted-local-copy' | 'untrusted-local-copy' | 'skipped';

// ==================== Docker/Container Detection ====================

/**
 * Detect whether ShieldCortex is running inside a Docker container
 * or similar isolated environment (Umbrel, Unraid, NixOS sandbox, etc.).
 *
 * In these environments, OpenClaw hook/plugin installation may crash or
 * produce broken state. We warn and skip by default.
 */
export function isDockerEnvironment(): boolean {
  // An EXPLICIT opt-out wins over every marker below. `installPlugin`'s own
  // skip message already tells the operator to run
  // `DOCKER=false shieldcortex openclaw install`, and until now that advice did
  // nothing: `/.dockerenv` and the cgroup probe were checked first and
  // unconditionally, so the documented escape hatch could not open. Checked
  // first, because that is what "override" means.
  if (process.env.DOCKER === 'false' || process.env.DOCKER === '0') return false;
  // Standard Docker marker file
  try {
    if (fs.existsSync('/.dockerenv')) return true;
  } catch { /* ignore */ }
  // Explicit env overrides
  if (process.env.DOCKER === 'true' || process.env.DOCKER === '1') return true;
  if (process.env.container === 'docker') return true;
  // /proc/1/cgroup contains "docker" or "kubepods" on containerised systems
  try {
    const cgroup = fs.readFileSync('/proc/1/cgroup', 'utf-8');
    if (/docker|kubepods|containerd/i.test(cgroup)) return true;
  } catch { /* not Linux or not accessible */ }
  return false;
}

/**
 * Resolve the operator home the installer will write under.
 *
 * #472: OPENCLAW_HOME (absolute, or `~/…`) wins, matching OpenClaw's
 * home-dir.ts and doctor's openClawEffectiveHome. Relative / `~user`
 * values are ignored — they resolve against OpenClaw's process cwd,
 * which this CLI cannot know, so probing them would write into the
 * live tree while a throwaway profile thought it was isolated.
 *
 * Everything after the override is `invokingUserHome` (#429's SUDO_USER
 * resolution), shared with the Hermes side since #574/#576 r2: under sudo
 * `os.homedir()` is `/root`, and an `update` that refreshed /root's hooks
 * refreshed nothing the operator runs.
 */
function resolveUserHome(): string {
  const explicit = process.env.OPENCLAW_HOME?.trim();
  if (explicit) {
    if (/^~($|[\\/])/.test(explicit)) {
      const fallback = process.env.HOME?.trim() || process.env.USERPROFILE?.trim() || os.homedir();
      if (fallback && path.isAbsolute(fallback)) {
        return path.resolve(explicit.replace(/^~(?=$|[\\/])/, fallback));
      }
      // relative HOME / missing base: do not path.resolve against cwd.
    } else if (path.isAbsolute(explicit)) {
      return path.resolve(explicit);
    }
    // relative / ~user: fall through to sudo / os.homedir, never cwd.
  }

  return invokingUserHome(OPENCLAW_HOME_MARKERS);
}

/**
 * The OpenClaw home every OpenClaw surface of `update` must resolve through
 * (#574 r2 blocker 3).
 *
 * `runUpdate` used to hand `os.homedir()` to the hook-refresh step, which
 * defeated exactly this function: with `OPENCLAW_HOME` set the update
 * refreshed the wrong tree, and under sudo it refreshed root's. Exported so
 * the update path and `defaultHookDestDir()` (which doctor uses) cannot
 * disagree about the same host.
 */
export function openClawUserHome(): string {
  return resolveUserHome();
}

/**
 * Env for child `openclaw` so it sees the same home this CLI just resolved.
 * Setting HOME to the resolved path while leaving a `~/…` OPENCLAW_HOME
 * would make OpenClaw expand the tilde a second time against the rewritten
 * HOME (#472 GPT-6). Always pass the absolute result as both HOME and
 * OPENCLAW_HOME.
 */
function openClawChildEnv(extra: NodeJS.ProcessEnv = {}, home = resolveUserHome()): NodeJS.ProcessEnv {
  return { ...process.env, HOME: home, OPENCLAW_HOME: home, ...extra };
}

/** Test seam: the env native `openclaw` would inherit. */
export function __openClawChildEnvForTest(home?: string): NodeJS.ProcessEnv {
  return home === undefined ? openClawChildEnv() : openClawChildEnv({}, home);
}

/**
 * Check whether the OpenClaw binary is installed on this system.
 * Tries multiple detection methods to handle different install scenarios.
 */
function isOpenClawInstalled(): boolean {
  // Method 1: Check if 'openclaw' is in PATH
  try {
    execSync('which openclaw', { encoding: 'utf-8', timeout: 5000 });
    return true;
  } catch {
    // not in PATH
  }

  // Method 2: Check common global npm install locations
  const globalPaths = [
    '/usr/lib/node_modules/openclaw',
    '/usr/local/lib/node_modules/openclaw',
  ];
  // Also check npm global prefix
  try {
    const prefix = execSync('npm config get prefix', {
      encoding: 'utf-8',
      timeout: 5000,
    }).trim();
    if (prefix) {
      globalPaths.push(path.join(prefix, 'lib', 'node_modules', 'openclaw'));
    }
  } catch {
    // npm not available or timed out
  }

  for (const p of globalPaths) {
    if (fs.existsSync(p)) return true;
  }

  return false;
}

/**
 * Find ALL valid hook directories for install/uninstall/status.
 *
 * Only returns user-space directories that survive package updates.
 * Creates the hooks/ subdirectory if the parent config dir exists.
 *
 * `locked` restricts it to config roots whose update lock the caller holds
 * (#574 r3 blocker 6): creating `hooks/` is a WRITE, and it used to happen on
 * every root before any lock was taken. Non-writing callers (status,
 * claude-md) pass nothing and see every root, as before.
 */
export function findAllHooksDirs(locked?: ReadonlySet<string>): string[] {
  const home = resolveUserHome();
  const dirs: string[] = [];
  const permitted = (dir: string): boolean => locked === undefined || locked.has(dir);

  // If openclaw is installed but config dir doesn't exist yet, create it
  const openclawDir = path.join(home, '.openclaw');
  if (permitted(openclawDir) && !fs.existsSync(openclawDir) && isOpenClawInstalled()) {
    try {
      fs.mkdirSync(openclawDir, { recursive: true });
    } catch {
      // Could not create config dir — will still try other candidates
    }
  }

  const candidates = [
    { config: '.openclaw', hooks: path.join(home, '.openclaw', 'hooks') },
    { config: '.claude', hooks: path.join(home, '.claude', 'hooks') },
  ];

  for (const { config, hooks } of candidates) {
    const configDir = path.join(home, config);
    if (permitted(configDir) && fs.existsSync(configDir)) {
      if (!fs.existsSync(hooks)) {
        try {
          fs.mkdirSync(hooks, { recursive: true });
        } catch {
          continue;
        }
      }
      dirs.push(hooks);
    }
  }

  return dirs;
}

function preferredHookDir(hooksDir: string): string {
  return path.join(hooksDir, HOOK_NAME);
}

/**
 * Every path the hook installer creates, copies into or DELETES, under one
 * config root (#574 r4 blocker 1).
 *
 * `copyHookFiles` lstats the leaves it writes, but the installer gets to those
 * leaves through `hooks/` and `hooks/internal/`, which it `mkdir -p`s, and it
 * `rm -rf`s the legacy layouts before copying anything. The reviewer made
 * `~/.openclaw/hooks` a link to an external directory: the install overwrote a
 * `cortex-memory/handler.ts` out there and DELETED an external `shieldcortex/`
 * as a "legacy variant", then reported success. Listing the deletions beside
 * the destinations is the point — a removal through a link costs strictly more
 * than a write does.
 */
function hookInstallPaths(configRoot: string): string[] {
  const hooks = path.join(configRoot, 'hooks');
  const internal = path.join(hooks, 'internal');
  return [
    // The destination, and the legacy layouts `removeLegacyHookVariants`
    // deletes. `findLinkOnPath` checks every component from `configRoot` down,
    // so `hooks/` and `hooks/internal/` are covered by the paths beneath them.
    path.join(hooks, HOOK_NAME),
    path.join(hooks, 'shieldcortex'),
    path.join(internal, HOOK_NAME),
    path.join(internal, 'shieldcortex'),
  ];
}

/**
 * Why this config root cannot be installed into, or null when it can.
 *
 * Run BEFORE the first `mkdir`, `copyFileSync` or `rmSync` in the root — a
 * refusal afterwards is not a refusal. "Could not read" refuses too: it is
 * never "there is nothing there" (#569 r6).
 */
function linkedHookInstallPath(configRoot: string): string | null {
  for (const target of hookInstallPaths(configRoot)) {
    const reason = linkedWriteReason(configRoot, target);
    if (reason !== null) return reason;
  }
  return null;
}

/**
 * Why a write under `base` cannot proceed, or null when it can (#583).
 * A link or an unreadable component anywhere from the integration root to
 * the destination is a refusal — `copyFileSync` / `mkdirSync` follow one.
 */
function linkedWriteReason(base: string, target: string): string | null {
  const { link, unreadable } = findLinkOnPath(base, target);
  if (unreadable !== null) return `${unreadable.path} could not be read (${unreadable.error})`;
  if (link !== null) return `${link} is a symlink`;
  return null;
}

function legacyHookDirs(hooksDir: string): string[] {
  return [
    // Legacy: top-level "shieldcortex" directory created by old installers
    path.join(hooksDir, 'shieldcortex'),
    // Legacy: internal/cortex-memory path from v3 and early v4
    path.join(hooksDir, 'internal', HOOK_NAME),
  ];
}

function hasRequiredHookFiles(dir: string): boolean {
  return HOOK_FILES.every(file => fs.existsSync(path.join(dir, file)));
}

/**
 * The standard installed-hook destination: `~/.openclaw/hooks/cortex-memory`.
 * Resolves the real user's home (sudo-aware) so doctor/postinstall agree with
 * the install path.
 */
export function defaultHookDestDir(): string {
  return path.join(resolveUserHome(), '.openclaw', 'hooks', HOOK_NAME);
}

/**
 * Single source of truth for "the installed hook copy is out of date".
 *
 * The cortex-memory hook is installed by FILE COPY (see `copyHookFiles`) into
 * `~/.openclaw/hooks/cortex-memory/`. A package update does NOT automatically
 * re-copy it, so the installed `handler.ts` / `runtime.mjs` can drift behind
 * the package's `HOOK_SOURCE` version. This compares every HOOK_FILE in
 * `destDir` against the packaged source by content.
 *
 * Pure + synchronous (fs reads only, no writes, no side effects). Returns
 * `true` if any required file is missing from `destDir` OR differs byte-for-byte
 * from the packaged source. Returns `false` only when every file is present and
 * identical. On any unexpected read error it returns `true` (fail toward
 * "refresh needed") so a half-readable install is never reported as current.
 *
 * If the package's own `HOOK_SOURCE` is missing (corrupt/partial package), the
 * comparison is impossible, so this returns `false` — we can't claim the
 * install is stale relative to a source we can't read.
 */
/**
 * Whether the packaged hook source exists on this install (#393 SOL r2 B6).
 *
 * `hookFilesStale` deliberately returns `false` when HOOK_SOURCE is missing —
 * the INSTALLER cannot claim staleness against a source it cannot read, and
 * "refresh needed" would be unactionable. But a PROOF caller (doctor's host
 * contract) must not read that same `false` as "byte-current": with no source
 * to compare against, currency is unattestable and the verdict is unknown.
 * This predicate lets proof callers tell the two apart.
 */
export function hookSourceAvailable(): boolean {
  return fs.existsSync(HOOK_SOURCE);
}

export function hookFilesStale(destDir: string = defaultHookDestDir()): boolean {
  // No installed copy at all → definitely needs (re)install.
  if (!fs.existsSync(destDir)) return true;
  // No packaged source to compare against → can't prove staleness.
  if (!fs.existsSync(HOOK_SOURCE)) return false;

  for (const file of HOOK_FILES) {
    const srcPath = path.join(HOOK_SOURCE, file);
    const destPath = path.join(destDir, file);
    try {
      if (!fs.existsSync(srcPath)) {
        // Packaged source is missing this file — can't compare it; skip.
        continue;
      }
      if (!fs.existsSync(destPath)) return true; // installed copy missing a file
      const srcBuf = fs.readFileSync(srcPath);
      const destBuf = fs.readFileSync(destPath);
      if (!srcBuf.equals(destBuf)) return true; // content differs → stale
    } catch {
      // Unreadable file on either side — treat as stale so the user re-copies.
      // DELIBERATE ASYMMETRY with the inline staleness loop in
      // hooks/openclaw/cortex-memory/handler.ts (selfCheckAndHeal), which does
      // NOT flip `stale` on a read error: that runs in the long-lived gateway
      // and must stay quiet on transient errors. This path backs `doctor`, which
      // SHOULD nag on a half-readable install. Keep them divergent.
      return true;
    }
  }

  return false;
}

/**
 * Overlay the packaged hook onto `destDir`, refusing any destination that is a
 * SYMLINK (#574 r3 blocker 4) — `copyFileSync` follows one and truncates its
 * referent. Throws; the caller reports it and installs nothing there.
 */
function copyHookFiles(sourceDir: string, destDir: string): void {
  refuseLinkedDestination(destDir);
  fs.mkdirSync(destDir, { recursive: true });

  for (const file of HOOK_FILES) {
    const src = path.join(sourceDir, file);
    const dest = path.join(destDir, file);
    refuseLinkedDestination(dest);
    fs.copyFileSync(src, dest);

    try {
      fs.accessSync(dest, fs.constants.R_OK);
    } catch {
      console.error(`  Warning: ${dest} was copied but is not readable`);
    }
  }
}

/**
 * Where a cortex-memory hook can be installed: the CONFIG roots, not the
 * `hooks/` directories inside them.
 *
 * Everything the refresh writes outside the live hook directory — the staging
 * tree, `backups/`, the update lock — goes HERE, one level above `hooks/`.
 * That is the whole safety argument on the OpenClaw side: `loadHooksFromDir`
 * enumerates the SUBDIRECTORIES of `<configDir>/hooks` and loads any one that
 * holds a `HOOK.md`, keying them by hook name with later sources winning, so a
 * staging directory inside `hooks/` IS a second `cortex-memory` hook for as
 * long as it exists — the #569 shadowing shape on this plane. Nothing
 * enumerates `<configRoot>/backups/` or `.shieldcortex-hook-staging-*`.
 *
 * (The one residual: an operator who puts `~/.openclaw` itself in
 * `hooks.internal.load.extraDirs` makes OpenClaw scan its children. Even then
 * the staged set loses — `extra` is the LOWEST-precedence source and the
 * managed `hooks/cortex-memory` still wins the name.)
 */
function hookConfigRoots(home: string): string[] {
  return [path.join(home, '.openclaw'), path.join(home, '.claude')];
}

/**
 * The ONE destination a refresh ever writes to, computed from the resolved
 * home and the config root and from nothing else (#574 r3). Nothing self-heals
 * here — a copy that is absent is reported, not reinstalled.
 */
function standardHookDir(configRoot: string): string {
  return path.join(configRoot, 'hooks', HOOK_NAME);
}

/**
 * Is a hook INSTALLED at this path — not merely a directory, but one carrying
 * the file OpenClaw requires to load it (#574 r3)?
 *
 * A directory left half-written by a failed install has a `handler.ts` and no
 * `HOOK.md`; OpenClaw does not load it, so calling it "installed" and skipping
 * it is how a broken host stays broken. A directory that IS installed but
 * whose bytes are behind the package is a different thing — that one is stale,
 * and the ordinary refresh below handles it.
 */
function hookInstalledAt(dir: string): boolean {
  return fs.existsSync(path.join(dir, 'HOOK.md'));
}

/**
 * How a STAGED hook set differs from the package, or null when it does not.
 *
 * Stricter than `hookFilesStale`, on purpose. That comparator SKIPS a file the
 * package does not ship, because it cannot claim staleness against a source it
 * cannot read. This one is the gate in front of a PUBLICATION: a hook
 * directory with a handler and no runtime is a broken hook, so an incomplete
 * packaged set means nothing is published at all.
 */
function hookStagedDifference(staged: string): string | null {
  for (const file of HOOK_FILES) {
    try {
      const src = fs.readFileSync(path.join(HOOK_SOURCE, file));
      if (!src.equals(fs.readFileSync(path.join(staged, file)))) return `${file} differs`;
    } catch {
      return `${file} could not be read`;
    }
  }
  return null;
}

/** What puts the hook back when a refresh could not. Always from the package. */
const HOOK_REINSTALL_COMMAND = 'run `shieldcortex openclaw install`';

interface HookPublishResult {
  ok: boolean;
  /** Where the previous hook directory was kept. Never deleted. */
  backup?: string | null;
  error?: string;
  /** Directories the platform refused to flush. Reported, never swallowed. */
  unsynced?: string[];
  /** Post-rename flushes the DEVICE refused: refreshed, durability unproven. */
  unconfirmed?: string[];
}
/**
 * Replace one hook directory, all or nothing (#574 r2 blocker 2).
 *
 * The old path overwrote `HOOK.md`, `handler.ts` and `runtime.mjs` one at a
 * time, IN PLACE. A failure on the third left the new handler beside the old
 * runtime — a mismatched pair the gateway would import on its next restart,
 * which no amount of error reporting undoes; the reviewer reproduced exactly
 * that. So the full set is staged outside every hook discovery directory,
 * flushed, verified byte-for-byte and only then swapped in. `dir` is always
 * `standardHookDir`, and no path here is ever read off disk.
 */
function publishHookDir(dir: string, now: Date): HookPublishResult {
  const hooksRoot = path.dirname(dir);
  const configRoot = path.dirname(hooksRoot);
  const backupsRoot = path.join(configRoot, 'backups');

  // The two containers the swap writes into, checked before it reserves
  // anything in either. `stageAndPublish` re-checks the three paths it
  // actually renames, so there is no quieter write path that skips a
  // preflight — the reinstall is this same call.
  for (const target of [hooksRoot, backupsRoot]) {
    const { link, unreadable } = findLinkOnPath(configRoot, target);
    if (unreadable !== null) {
      return { ok: false, error: `${unreadable.path} could not be read (${unreadable.error}); nothing written` };
    }
    if (link !== null) return { ok: false, error: `${link} is a symlink; nothing written` };
  }
  // Staging and backups are outside hook discovery by construction; prove it
  // rather than assert it, because the construction is one `path.dirname`
  // away from being wrong.
  if (pathContains(hooksRoot, configRoot)) {
    return { ok: false, error: `${configRoot} is inside ${hooksRoot}, which OpenClaw loads hooks from; nothing written` };
  }

  const outcome = stageAndPublish({
    bound: configRoot,
    target: dir,
    stagingParent: configRoot,
    backupsRoot,
    stamp: now.toISOString().replace(/[:.]/g, '-'),
    stagingPrefix: '.shieldcortex-hook-staging',
    backupPrefix: HOOK_NAME,
    stage: (staged) => copyHookFiles(HOOK_SOURCE, staged),
    verify: hookStagedDifference,
    reinstallCommand: `${HOOK_REINSTALL_COMMAND} by hand`,
  });
  if (outcome.ok) {
    return { ok: true, backup: outcome.backup, unsynced: outcome.unsynced, unconfirmed: outcome.unconfirmed };
  }
  return {
    ok: false,
    unsynced: outcome.unsynced,
    unconfirmed: outcome.unconfirmed,
    error: outcome.targetMissing
      ? `the new hook could not be swapped in — ${outcome.error}, AND the previous copy could not ` +
        `be restored; it is at ${outcome.backup}. ${HOOK_REINSTALL_COMMAND} to put the packaged ` +
        'hook back'
      : outcome.error,
  };
}

/**
 * The installed cortex-memory hook directories that ACTUALLY EXIST (#574).
 *
 * Deliberately not `findAllHooksDirs`: that one CREATES `hooks/` under any
 * config dir it finds, because it is the install path's answer to "where should
 * this go". The refresh path's question is the opposite one — "what is already
 * here" — and an update that conjures a hooks directory on a host that never
 * had the hook would be installing an integration nobody asked for.
 */
export function installedHookDirs(home: string = resolveUserHome()): string[] {
  return hookConfigRoots(home).map(standardHookDir).filter(hookInstalledAt);
}

export interface HookRefreshResult {
  /** Every installed copy found. Never created — see `installedHookDirs`. */
  installed: string[];
  /** Directories whose files were re-copied because they were behind the package. */
  refreshed: string[];
  /** Installed directories that already matched the packaged source. */
  current: string[];
  /**
   * Copies that were installed and stale at discovery and GONE by the time
   * this held the lock (r4 blocker 3). Skipped, never reinstalled: a refresh
   * cannot tell a half-finished swap from an uninstall that happened while it
   * was queueing for the lock.
   */
  vanished: string[];
  /**
   * Copies that were published but whose parent-directory flush the device
   * refused (r4 nit 2) — refreshed, durability not confirmed. Not a clean
   * success and not a failed refresh.
   */
  degraded: Array<{ dir: string; error: string }>;
  /** Directories the copy could not be written to, with the reason. */
  failed: Array<{ dir: string; error: string }>;
  /** Where each replaced hook directory was kept. Never deleted. */
  backups: Array<{ dir: string; backup: string }>;
  /** Non-fatal facts worth printing — directories the platform would not flush. */
  warnings: string[];
  /**
   * False when the PACKAGED hook source is missing, in which case nothing was
   * compared and nothing was copied — `hookFilesStale` cannot answer against a
   * source it cannot read, and neither can this.
   */
  sourceAvailable: boolean;
}

/**
 * Re-copy the packaged hook over every installed copy that is out of date.
 *
 * The hook is installed by FILE COPY, so upgrading the npm package leaves the
 * gateway running the previous `handler.ts` / `runtime.mjs` until somebody runs
 * `shieldcortex openclaw install` (#574). This is the copy half of that command
 * and nothing else: no plugin install, no registry write, no gateway restart.
 * The gateway imports the handler module ONCE into its own long-lived process,
 * so new bytes on disk change nothing until it is restarted — which is the
 * caller's line to print, and the operator's call to make, because a restart
 * kills every in-flight turn on the host.
 *
 * `hookFilesStale` decides staleness, so this and `doctor`'s row can never
 * disagree about the same directory.
 */
export function refreshInstalledHookFiles(
  home: string = resolveUserHome(),
  opts: { now?: Date } = {},
): HookRefreshResult {
  const now = opts.now ?? new Date();
  const result: HookRefreshResult = {
    installed: [],
    refreshed: [],
    current: [],
    vanished: [],
    degraded: [],
    failed: [],
    backups: [],
    warnings: [],
    sourceAvailable: hookSourceAvailable(),
  };
  for (const configRoot of hookConfigRoots(home)) {
    // A config root that is not there holds no hook, and nothing here creates
    // one: `update` refreshes an integration, it does not install one.
    if (!fs.existsSync(configRoot)) continue;
    const dir = standardHookDir(configRoot);
    const installed = hookInstalledAt(dir);
    if (installed) result.installed.push(dir);
    // No source, no comparison and no copy — but the installed copies are
    // still reported, so the caller can tell "nothing to refresh" from
    // "nothing is installed" (they need different words).
    if (!result.sourceAvailable) continue;
    // A hook that is not there is not refreshed into existence (r4): a backup
    // under this root is what a SUCCESSFUL refresh leaves too, so healing from
    // one reinstalls a hook the operator uninstalled.
    if (!installed) continue;
    if (!hookFilesStale(dir)) {
      result.current.push(dir);
      continue;
    }

    // One writer per config root. `openclaw install` takes the same lock, so
    // two commands can never interleave their renames over one hooks tree.
    const acquired = acquireUpdateLock(configRoot, { now });
    if ('busy' in acquired) {
      result.failed.push({ dir, error: `${acquired.busy}; nothing written` });
      continue;
    }
    let published: HookPublishResult | null = null;
    try {
      // Discovery above ran BEFORE the lock, so everything it decided is a
      // claim about a tree another refresher or an uninstall may have changed
      // since (r4 blocker 3). Both answers are re-asked here, under the lock
      // that makes them hold: a copy that is gone is skipped rather than
      // recreated, and one somebody else has already refreshed is current.
      if (!hookInstalledAt(dir)) {
        result.vanished.push(dir);
        continue;
      }
      if (!hookFilesStale(dir)) {
        result.current.push(dir);
        continue;
      }
      published = publishHookDir(dir, now);
    } finally {
      acquired.lock.release();
    }
    if (published === null) continue;
    result.warnings.push(...(published.unsynced ?? []));
    if (!published.ok) {
      result.failed.push({ dir, error: published.error ?? 'refresh failed' });
      continue;
    }
    result.refreshed.push(dir);
    for (const error of published.unconfirmed ?? []) result.degraded.push({ dir, error });
    if (typeof published.backup === 'string') result.backups.push({ dir, backup: published.backup });
  }
  return result;
}

function removeHookDir(dir: string): boolean {
  if (!fs.existsSync(dir)) return false;
  fs.rmSync(dir, { recursive: true, force: true });
  return true;
}

function cleanupLegacyHookParents(hooksDir: string): void {
  const internalDir = path.join(hooksDir, 'internal');
  if (!fs.existsSync(internalDir)) return;

  try {
    if (fs.readdirSync(internalDir).length === 0) {
      fs.rmdirSync(internalDir);
    }
  } catch {
    // Best-effort cleanup only
  }
}

function removeLegacyHookVariants(hooksDir: string): string[] {
  const removed: string[] = [];

  for (const legacyDir of legacyHookDirs(hooksDir)) {
    if (removeHookDir(legacyDir)) {
      removed.push(legacyDir);
    }
  }

  if (removed.length > 0) {
    cleanupLegacyHookParents(hooksDir);
  }

  return removed;
}

function detectLegacyHookVariants(hooksDir: string): string[] {
  return legacyHookDirs(hooksDir).filter(dir => fs.existsSync(dir));
}

// ==================== Cleanup Legacy Plugin ====================

/**
 * Remove genuinely-legacy plugin registration shapes from openclaw.json.
 *
 * The only known legacy shape that caused OpenClaw config validation
 * errors was `plugins.allow` entries containing full file paths to the
 * plugin (pre-v2026.3 format) rather than the bare plugin id. This
 * function strips those.
 *
 * v4.12.11 — used to also unconditionally delete
 * `plugins.entries['shieldcortex-realtime']` here. That key holds the
 * CURRENT-format registration (`{ enabled: true }`) that `trustLocalPlugin`
 * writes; deleting it on every install meant `trustLocalPlugin`'s
 * idempotency check always saw a missing entry and re-wrote the file —
 * defeating the v4.12.11 idempotency fix entirely. Removed.
 */
function cleanupLegacyPlugin(): void {
  const home = resolveUserHome();
  const configPath = path.join(home, '.openclaw', 'openclaw.json');
  if (!fs.existsSync(configPath)) return;

  try {
    const raw = fs.readFileSync(configPath, 'utf-8');
    const config = JSON.parse(raw);
    let changed = false;

    // Remove stale full-path entries from plugins.allow
    // (pre-v2026.3 format used raw file paths instead of plugin IDs)
    if (Array.isArray(config.plugins?.allow)) {
      const before = config.plugins.allow.length;
      config.plugins.allow = config.plugins.allow.filter(
        (e: string) => !e.includes(PLUGIN_DIR_NAME) || e === PLUGIN_DIR_NAME,
      );
      if (config.plugins.allow.length < before) changed = true;
    }

    if (config.plugins && Object.keys(config.plugins).length === 0) delete config.plugins;

    if (changed) {
      // #916: ShieldCortex's own write of a watched config records its own baseline.
      withOwnConfigWrite(configPath, () => { const out = JSON.stringify(config, null, 2) + '\n'; fs.writeFileSync(configPath, out, 'utf-8'); return out; });
      console.log('Cleaned up legacy plugin entries from openclaw.json');
    }
  } catch {
    // Non-critical — don't fail the install
  }
}

/**
 * The openclaw.json this process will read and WRITE.
 *
 * Exported so a test can assert, before it runs anything with side effects,
 * that its home redirect actually reached this module. Under Jest a plain
 * `process.env.HOME` override does NOT redirect `os.homedir()` — jest's
 * `process.env` is a copy that never reaches the native binding — so a suite
 * that assumes it does silently operates on the developer's REAL
 * `~/.openclaw/openclaw.json`. Checking this path first turns that into a
 * loud failure instead of a live config edit.
 */
export function openClawConfigPath(): string {
  return path.join(resolveUserHome(), '.openclaw', 'openclaw.json');
}

/**
 * Pure idempotency check for the openclaw.json plugin registration.
 *
 * Returns true if the config needs to be rewritten — i.e. ANY of the
 * load-bearing fields differ from the desired state. Returns false when
 * the config already matches and a re-install would otherwise produce a
 * no-op write (which churned the gateway's config-watcher every
 * `shieldcortex openclaw install` pre-v4.12.11).
 *
 * Intentionally treats `installedAt` as transient — only differing on
 * that field does NOT force a write, otherwise this function would
 * always trip on its own previous timestamp.
 *
 * Exported for direct unit testing without booting the full installer.
 */
export function pluginInstallNeedsWrite(
  config: unknown,
  pluginId: string,
  _installDir: string,
  _version: string,
  /** #226: only when the operator has asked for conversation access does its
   *  absence count as drift. Default false — an install without that consent is
   *  complete without the grant. */
  requireConversationGrant = false,
): boolean {
  if (!config || typeof config !== 'object') return true;
  const c = config as { plugins?: unknown };
  if (!c.plugins || typeof c.plugins !== 'object') return true;
  const plugins = c.plugins as { allow?: unknown; installs?: unknown; entries?: unknown };

  // `plugins.installs` is no longer user-authored config in OpenClaw 2026.5.x —
  // it migrated to `~/.openclaw/plugins/installs.json`. If a stale entry remains
  // in `openclaw.json`, OpenClaw will try to migrate it on the next config
  // write and (when state-dir permissions block migration) refuse the write
  // entirely. Treat its presence as drift so trustLocalPlugin can clean it up.
  const installs = plugins.installs as Record<string, unknown> | undefined;
  if (installs && pluginId in installs) return true;

  const allow = Array.isArray(plugins.allow) ? (plugins.allow as unknown[]) : [];
  if (!allow.includes(pluginId)) return true;
  const hasStale = allow.some((e) => typeof e === 'string' && e !== pluginId && e.includes(pluginId));
  if (hasStale) return true;

  const entries = (plugins.entries as Record<string, unknown> | undefined) ?? {};
  const entry = entries[pluginId] as { enabled?: unknown; hooks?: unknown } | undefined;
  if (!entry || entry.enabled !== true) return true;

  // #226: `enabled: true` alone does not buy a working install. Conversation
  // hooks — llm_input and llm_output on every build inspected, plus
  // before_agent_run from 2026.5.9-beta.1 — are refused for every NON-BUNDLED
  // plugin unless this gate is exactly `true`; the host's registry drops the
  // registration with a plugin diagnostic and nothing else. A host in that
  // state loads ShieldCortex, gates tool calls, reports "real-time scanning"
  // from every surface, and scans no conversation content at all.
  //
  // It is only DRIFT when the operator has actually asked for the grant. An
  // install that has not been given conversation consent is complete without
  // it — see trustLocalPlugin — and treating the absence as drift would make
  // every run rewrite the config to add a permission nobody requested.
  if (requireConversationGrant && !hasConversationAccessGrant(entry)) return true;

  return false;
}

/** Strict `true`, exactly as the host tests it (`explicitConversationAccess !== true`).
 *  `undefined` and `false` are the same refusal there and must be here. */
export function hasConversationAccessGrant(entry: { hooks?: unknown } | undefined): boolean {
  const hooks = entry?.hooks;
  if (!hooks || typeof hooks !== 'object' || Array.isArray(hooks)) return false;
  return (hooks as { allowConversationAccess?: unknown }).allowConversationAccess === true;
}

/**
 * Re-exported so every existing `from './openclaw.js'` import keeps working;
 * the rule itself moved to its own module in #577 so that `update` and `repair`
 * can parse the consent at their entry point without importing the installer.
 */
export {
  resolveConversationAccessConsent,
  ALLOW_CONVERSATION_ACCESS_FLAG,
  ALLOW_CONVERSATION_ACCESS_ENV,
} from './conversation-access-consent.js';

/**
 * Read the conversation-access grant straight off the config on disk (#226).
 *
 * Used to REPORT after an install rather than to decide anything: the installer
 * must state what the box actually ends up in, not what it was asked for. A
 * write that silently did not land — a read-only config, a race with the
 * gateway, a restore that failed — would otherwise be announced as a grant.
 */
export function readConversationAccessGrantOnDisk(homeArg?: string): boolean {
  const configPath = homeArg
    ? path.join(homeArg, '.openclaw', 'openclaw.json')
    : openClawConfigPath();
  try {
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as {
      plugins?: { entries?: Record<string, { hooks?: unknown } | undefined> };
    };
    return hasConversationAccessGrant(config?.plugins?.entries?.[PLUGIN_DIR_NAME]);
  } catch {
    return false;
  }
}

/**
 * Say — out loud, on every non-skipped install path — whether this box now
 * grants conversation-hook access (#226).
 *
 * Hoisted out of `installPlugin`'s trusted-local-copy branch, which was the
 * only place it ran. The native `openclaw plugins install` path returns from
 * `installPlugin` several branches earlier, so the most common install on a box
 * with the binary printed nothing at all about the grant — the operator saw
 * "Installed real-time plugin", and whether their conversation firewall could
 * see anything was left to be inferred.
 */
function reportConversationAccessState(requested: boolean): void {
  const granted = readConversationAccessGrantOnDisk();
  if (granted) {
    console.log(
      requested
        ? '  Granted conversation-hook access at your request (plugins.entries.shieldcortex-realtime.hooks.allowConversationAccess = true)'
        : '  Conversation-hook access is already granted on this box (plugins.entries.shieldcortex-realtime.hooks.allowConversationAccess = true)',
    );
    console.log('  — this lets ShieldCortex read prompts and model output on this box. Remove the key to revoke it.');
    return;
  }
  if (requested) {
    // Asked for, not on disk. Never silently downgrade this to the ordinary
    // "not granted" note: the operator gave consent and the box did not take
    // it, which is a failed install step, not a default.
    console.warn('  ⚠  Conversation-hook access was REQUESTED but is NOT set in openclaw.json after the install.');
    console.warn('     The conversation firewall will stay inert until it is. Set it by hand:');
    console.warn(`     ${CONVERSATION_ACCESS_REMEDY}`);
    return;
  }
  console.log('  NOTE: conversation-hook access is NOT granted, so OpenClaw will refuse this plugin\'s llm_input/');
  console.log('  llm_output hooks (and, on 2026.5.9-beta.1+, before_agent_run): tool-call gating works,');
  console.log('  conversation scanning does NOT.');
  console.log(`  ${CONVERSATION_ACCESS_REMEDY}`);
}

/** The remedy, in one line, so every surface that reports the gap prints the
 *  same thing and an operator never has to reconstruct the JSON path. */
export const CONVERSATION_ACCESS_REMEDY =
  'Re-run with `shieldcortex openclaw install --allow-conversation-access`, or set ' +
  '"hooks": { "allowConversationAccess": true } on plugins.entries["shieldcortex-realtime"] in ~/.openclaw/openclaw.json, then restart the gateway.';

/**
 * Register a locally-copied plugin in OpenClaw's user config.
 *
 * Writes (or updates) `plugins.allow` and `plugins.entries[pluginId]`. Does
 * NOT write `plugins.installs[pluginId]` — that key is OpenClaw-managed in
 * 2026.5.x+ (kept under `~/.openclaw/plugins/installs.json`). If we authored
 * it and OpenClaw can't migrate (state-dir permission edge case), it
 * refuses the next config write entirely; see
 * `dist/io-E69J4lLI.js:18897` in OpenClaw 2026.5.6 for the migration-block
 * error. Plugin discovery remains correct without `installs`: OpenClaw
 * picks up plugin files from `~/.openclaw/extensions/<id>/` and uses
 * `plugins.allow + plugins.entries[id].enabled` to gate execution.
 *
 * The `installDir` and `version` parameters are accepted for backward
 * compatibility with the old call sites but are no longer persisted.
 *
 * Also actively cleans any legacy `plugins.installs[shieldcortex-realtime]`
 * entry left over from older ShieldCortex versions, so customers upgrading
 * through us never trip OpenClaw's migration-block.
 *
 * Exported for direct unit testing (see
 * trust-local-plugin-preserves-entries.test.ts — pins that other plugins'
 * entries, e.g. `plugins.entries.codex` and its `appServer.networkProxy`
 * settings, pass through byte-for-byte untouched; issue #112 follow-up).
 * `homeArg` injects the home dir for those tests — same seam as
 * repairOpenClawManagedPins(); jest's process.env copy never reaches the
 * native os.homedir() binding, so a HOME override can't work there.
 */
export function trustLocalPlugin(
  _installDir: string,
  _version: string,
  homeArg?: string,
  opts: { grantConversationAccess?: boolean } = {},
): boolean {
  const grantConversationAccess = opts.grantConversationAccess === true;
  const configPath = homeArg
    ? path.join(homeArg, '.openclaw', 'openclaw.json')
    : openClawConfigPath();
  const configDir = path.dirname(configPath);
  const pluginId = PLUGIN_DIR_NAME; // "shieldcortex-realtime"

  try {
    if (!fs.existsSync(configDir)) {
      fs.mkdirSync(configDir, { recursive: true });
    }

    const raw = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf-8') : '{}';
    const config = JSON.parse(raw);

    // Idempotency: skip the write if everything is already correct.
    if (!pluginInstallNeedsWrite(config, pluginId, _installDir, _version, grantConversationAccess)) {
      return true;
    }

    const plugins = typeof config.plugins === 'object' && config.plugins !== null ? config.plugins : {};
    const allow = Array.isArray((plugins as { allow?: unknown }).allow)
      ? ((plugins as { allow?: string[] }).allow ?? [])
      : [];

    // Remove any stale full-path entries for this plugin in `allow`.
    const cleaned = allow.filter(
      (e: string) => !e.includes(PLUGIN_DIR_NAME) || e === pluginId,
    );
    if (!cleaned.includes(pluginId)) {
      cleaned.push(pluginId);
    }

    // Cleanup of legacy `plugins.installs[shieldcortex-realtime]` from
    // pre-v4.15 ShieldCortex versions. Other plugins' installs entries are
    // not touched — their migration is OpenClaw's concern.
    const existingInstalls = typeof plugins.installs === 'object' && plugins.installs !== null
      ? (plugins.installs as Record<string, unknown>)
      : null;
    let installsAfter: Record<string, unknown> | undefined;
    if (existingInstalls) {
      const { [pluginId]: _removed, ...rest } = existingInstalls;
      installsAfter = rest;
    }

    // Add entries to enable the plugin (preserving any user-set `config`
    // or other fields OpenClaw may have added).
    const entries = typeof plugins.entries === 'object' && plugins.entries !== null
      ? { ...(plugins.entries as Record<string, unknown>) }
      : {};
    const existingEntry = entries[pluginId];
    const existingEntryObj = (typeof existingEntry === 'object' && existingEntry !== null)
      ? (existingEntry as Record<string, unknown>)
      : {};
    // #226: the conversation-access grant, written ONLY when asked for.
    //
    // OpenClaw refuses every conversation hook a NON-BUNDLED plugin registers
    // unless `plugins.entries.<id>.hooks.allowConversationAccess` is exactly
    // true. Without it ShieldCortex loads, gates tool calls, and
    // silently scans nothing on the conversation path while every surface it
    // has says real-time scanning is on — a false green of exactly the class
    // #214/#222 were. So the installer must be ABLE to write it.
    //
    // It must not write it unasked. The grant authorises this plugin to read
    // every prompt and every model response on the box; that is a different
    // decision from "install the plugin", with a different blast radius, which
    // is why OpenClaw made it a separate key that defaults off. #225 is
    // explicit: "the operator's call per box — the installer must never set it
    // silently. It should be detected and reported." So consent comes from
    // `--allow-conversation-access` or SHIELDCORTEX_ALLOW_CONVERSATION_ACCESS=1
    // (resolveConversationAccessConsent), the caller passes it in here, and
    // without it the gate is left exactly as found and reported by doctor.
    //
    // Any other hook policy the operator has set (`allowPromptInjection`, …) is
    // preserved — only this one key is ever authored, and only on consent.
    const existingHooks = (typeof existingEntryObj.hooks === 'object' && existingEntryObj.hooks !== null && !Array.isArray(existingEntryObj.hooks))
      ? (existingEntryObj.hooks as Record<string, unknown>)
      : null;
    entries[pluginId] = {
      ...existingEntryObj,
      enabled: true,
      ...(grantConversationAccess
        ? { hooks: { ...(existingHooks ?? {}), allowConversationAccess: true } }
        : existingHooks
          ? { hooks: existingHooks }
          : {}),
    };

    const newPlugins: Record<string, unknown> = {
      ...plugins,
      allow: cleaned,
      entries,
    };
    if (installsAfter !== undefined) {
      // Only carry `installs` forward if there were OTHER plugins under it.
      // If our cleanup left the object empty, drop it entirely so OpenClaw
      // doesn't see a vestigial `installs: {}`.
      if (Object.keys(installsAfter).length > 0) {
        newPlugins.installs = installsAfter;
      } else {
        delete newPlugins.installs;
      }
    }

    config.plugins = newPlugins;

    withOwnConfigWrite(configPath, () => { const out = JSON.stringify(config, null, 2) + '\n'; fs.writeFileSync(configPath, out, 'utf-8'); return out; });
    return true;
  } catch {
    return false;
  }
}

/**
 * Post-install registration verification + restore (#213).
 *
 * Field origin: on 8 Aug 2026 the 4.47.32 installer's native path
 * (`openclaw plugins install`, exit 0) left openclaw.json WITHOUT the
 * shieldcortex-realtime stanza — `plugins.allow` and `plugins.entries` both —
 * and nothing checked. The #74 honest-state self-check proves the RUNNING
 * gateway's roster, which still held the pre-install plugin, so it passed;
 * the box booted unprotected at the next gateway restart while the CLI had
 * reported installed.
 *
 * Invariant: an installer must never reduce the protection state it found.
 * This re-reads the ON-DISK config after any install path — the artifact that
 * decides what loads at the next restart, which no runtime roster can prove —
 * and restores the stanza through trustLocalPlugin (merge-preserving, never a
 * whole-file clobber) when it is missing or disabled. Callers fail LOUD when
 * `registered` comes back false.
 *
 * `homeArg` is the same test seam as trustLocalPlugin's.
 */
export function verifyPluginRegistration(
  homeArg?: string,
  opts: { grantConversationAccess?: boolean } = {},
): {
  registered: boolean;
  restored: boolean;
  detail: string;
} {
  const configPath = homeArg
    ? path.join(homeArg, '.openclaw', 'openclaw.json')
    : openClawConfigPath();
  const pluginId = PLUGIN_DIR_NAME;
  const grantConversationAccess = opts.grantConversationAccess === true;

  const readState = (): { needsWrite: boolean; detail: string } => {
    try {
      if (!fs.existsSync(configPath)) return { needsWrite: true, detail: 'openclaw.json does not exist' };
      const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
      if (!pluginInstallNeedsWrite(config, pluginId, '', '', grantConversationAccess)) {
        return { needsWrite: false, detail: 'registered' };
      }
      // Name WHICH half is missing. "missing or disabled" over a stanza whose
      // only fault is the #226 conversation grant sends an operator looking at
      // an `enabled: true` line and concluding the check is broken.
      const entry = (config?.plugins?.entries ?? {})[pluginId] as { enabled?: unknown; hooks?: unknown } | undefined;
      const detail = entry?.enabled === true && !hasConversationAccessGrant(entry)
        ? `${pluginId} is enabled but hooks.allowConversationAccess is not true — the gateway will refuse its conversation hooks`
        : `${pluginId} missing or disabled in plugins.allow/entries`;
      return { needsWrite: true, detail };
    } catch (err) {
      return { needsWrite: true, detail: `openclaw.json unreadable (${(err as Error).message})` };
    }
  };

  const before = readState();
  if (!before.needsWrite) return { registered: true, restored: false, detail: before.detail };

  const wrote = trustLocalPlugin('', '', homeArg, { grantConversationAccess });
  const after = readState();
  if (!after.needsWrite) return { registered: true, restored: true, detail: `restored: ${before.detail}` };
  return {
    registered: false,
    restored: false,
    detail: wrote
      ? `restore wrote but verification still failed: ${after.detail}`
      : `restore write failed: ${after.detail}`,
  };
}

/**
 * Test seam for the native install path (#226).
 *
 * `tryNativeOpenClawPluginInstall` spawns the real `openclaw` binary, so the
 * branch it guards — the one that returns BEFORE `trustLocalPlugin` ever runs —
 * could not be exercised without one on the box. That is precisely the branch
 * where the conversation-access grant went missing: on any host with the binary
 * on PATH, `--allow-conversation-access` reached an installer that returned
 * early and never wrote it.
 */
let _nativePluginInstallForTest: (() => PluginInstallMode | null) | null = null;
export function __setNativePluginInstallForTest(fn: (() => PluginInstallMode | null) | null): void {
  _nativePluginInstallForTest = fn;
}

/**
 * #251 test seam — inject spawnSync results into the REAL tryNative path so
 * classification/refusal wiring is exercised without a live openclaw binary.
 * Signature mirrors the subset of spawnSync we read (status/stdout/stderr).
 */
type NativeSpawnResult = {
  status: number | null;
  stdout?: string | Buffer | null;
  stderr?: string | Buffer | null;
  signal?: string | null;
  error?: NodeJS.ErrnoException;
};
type NativeSpawnFn = (
  command: string,
  args: readonly string[],
  options: { env?: NodeJS.ProcessEnv; encoding?: BufferEncoding; timeout?: number },
) => NativeSpawnResult;
let _nativeSpawnForTest: NativeSpawnFn | null = null;
export function __setNativeSpawnForTest(fn: NativeSpawnFn | null): void {
  _nativeSpawnForTest = fn;
}

/**
 * #214 — snapshot openclaw.json BEFORE any path that can let
 * `openclaw plugins install` rewrite it. The 8 Aug wipe was recoverable
 * only because Case had a 4-minute-old `.bak`. Restore stays merge-
 * preserving (`verifyPluginRegistration`); this file is the forensic copy.
 *
 * Dated so a second install does not clobber the first snapshot.
 * Returns the backup path, or null when there is nothing to copy.
 */
export function snapshotOpenClawConfig(homeArg?: string): string | null {
  const configPath = homeArg
    ? path.join(homeArg, '.openclaw', 'openclaw.json')
    : openClawConfigPath();
  const openclawDir = path.dirname(configPath);
  const src = lstatAnswer(configPath);
  if ('absent' in src) return null;
  if ('error' in src) {
    console.warn(`  Skipped openclaw.json snapshot — ${configPath} could not be read (${src.error}); nothing written`);
    return null;
  }
  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  const dest = `${configPath}.sc-preinstall.bak-${ts}`;
  // #583: copyFileSync follows a link at the source, the destination, or any
  // ancestor. A planted destination overwrites whatever the link names.
  for (const target of [configPath, dest]) {
    const reason = linkedWriteReason(openclawDir, target);
    if (reason !== null) {
      console.warn(`  Skipped openclaw.json snapshot — ${reason}; nothing written`);
      return null;
    }
  }
  try {
    refuseLinkedDestination(dest);
    fs.copyFileSync(configPath, dest);
    return dest;
  } catch {
    return null;
  }
}

/** #214 — 30s SIGTERM'd `openclaw plugins install` mid-openclaw.json rewrite
 *  on aiquant. Two minutes is still a bound, not a hang. */
export const NATIVE_INSTALL_TIMEOUT_MS = 120_000;

/**
 * #251 — what the native `openclaw plugins install` path last refused with.
 * Kept module-scoped so installPlugin / the final "What was installed" block
 * can still warn after falling back to a local copy. Cleared on native success
 * or when native install is not attempted.
 */
export interface NativePluginInstallRefusal {
  reason: string;
  detail: string[];
  configInvalid: boolean;
  configMissing?: boolean;
  truncated: boolean;
  /** Which attempt produced this refusal (package vs linked). */
  label: string;
  /**
   * #1109 round 2: true only when the npm package could not be had HERE
   * (offline, 404, a host older than `npm:`). Only then may the development
   * installs (`--link`, the local copy) run. Absent/false = they do not.
   */
  npmUnavailable?: boolean;
}

let lastNativePluginInstallRefusal: NativePluginInstallRefusal | null = null;
/**
 * #1109 round 3: the native installer DECLINED to replace an existing install
 * (linked, newer, or unknown) and kept it. `atPin` only when the copy
 * OpenClaw selected is exactly this CLI's version — nothing was installed
 * either way, so the closing screen must not say it was.
 */
let lastNativeKept: { atPin: boolean } | null = null;
let nativePluginInstallRefusals: NativePluginInstallRefusal[] = [];

export function getNativePluginInstallRefusals(): NativePluginInstallRefusal[] {
  return [...nativePluginInstallRefusals];
}

/** Test/doctor seam: last native-install refusal, or null. */
export function getLastNativePluginInstallRefusal(): NativePluginInstallRefusal | null {
  return lastNativePluginInstallRefusal;
}

export function __clearLastNativePluginInstallRefusalForTest(): void {
  lastNativePluginInstallRefusal = null;
  nativePluginInstallRefusals = [];
}

/** Test seam: seed a native-install refusal that installPlugin will surface. */
export function __setLastNativePluginInstallRefusalForTest(
  refusal: NativePluginInstallRefusal | null,
): void {
  lastNativePluginInstallRefusal = refusal;
  nativePluginInstallRefusals = refusal ? [refusal] : [];
}

/**
 * #251 — classify a failed `openclaw plugins install` spawn into an
 * operator-facing reason. Reuses summariseCommandOutput so the cause is not
 * the reassuring last line ("doctor still runs with invalid config") and so
 * secrets in child output are redacted the same way as update/reconcile.
 */
export function classifyNativePluginInstallFailure(
  stdout: string,
  stderr: string,
  status: number | null,
  opts: { home?: string; label?: string; configPath?: string } = {},
): NativePluginInstallRefusal {
  const streams = [stderr ?? '', stdout ?? ''];
  const combined = streams.join('\n');
  const configInvalid = /config is invalid/i.test(combined);
  // Each alternative is line bounded and has a fixed maximum gap, so long
  // hostile child output cannot cause an unbounded backtracking search.
  // The text is only a hint: lines such as "Using config …; package … not
  // found" match it while the real cause is elsewhere. Ground truth decides —
  // a config file that exists is never reported as missing (#706 review).
  const missingSignal = /(?:config(?:uration)?[^\r\n]{0,80}(?:not found|does not exist)|\bno(?: openclaw)? config\b|ENOENT[^\r\n]{0,160}openclaw\.json|openclaw\.json[^\r\n]{0,160}(?:not found|does not exist|ENOENT))/i.test(combined);
  const configMissing = missingSignal && !fs.existsSync(opts.configPath ?? openClawConfigPath());
  // Prefer the stream that carries the refusal signal (usually stderr).
  const withSignal = streams.find((s) => s.trim() && /config is invalid|config not found|no config|does not exist|refus|denied|error|invalid|ENOENT|EACCES/i.test(s));
  const chosen = withSignal ?? streams.find((s) => s.trim()) ?? '';
  const summarised = summariseCommandOutput(chosen, {
    maxLines: 4,
    mode: 'failure',
    neverEmpty: true,
    // This IS a plugins subcommand — its [plugins] lines are the diagnosis.
    dropPluginChatter: false,
    home: opts.home,
  });
  const reason = summarised.lines[0]
    ?? (status === null
      ? 'openclaw plugins install failed with no exit code'
      : `openclaw plugins install exited ${status} with no usable output`);
  return {
    reason,
    detail: summarised.lines,
    configInvalid,
    configMissing,
    truncated: summarised.truncated,
    label: opts.label ?? 'native install',
  };
}

function reportNativePluginInstallRefusal(refusal: NativePluginInstallRefusal): void {
  console.warn(`  Warning: OpenClaw native plugin install refused (${refusal.label}) — ${refusal.reason}`);
  for (const line of refusal.detail) {
    if (line === refusal.reason) continue;
    console.warn(`    ${line}`);
  }
  if (refusal.truncated) {
    console.warn('    … (further OpenClaw output omitted)');
  }
}

function isConfigClassRefusal(refusal: NativePluginInstallRefusal | null): boolean {
  return Boolean(refusal?.configInvalid || refusal?.configMissing);
}

function reportNativePluginConfigRemedy(refusal: NativePluginInstallRefusal | null): void {
  if (refusal?.configMissing) {
    console.warn(`  No OpenClaw config was found at ${openClawConfigPath()}.`);
    console.warn('  Set up OpenClaw and run it once to create the config, then retry `shieldcortex openclaw install`.');
  } else if (refusal?.configInvalid) {
    console.warn('  OpenClaw config is invalid — native install cannot register through OpenClaw until it validates.');
    console.warn('  Fix: run `openclaw config validate`, repair the reported keys, then re-run `shieldcortex openclaw install` or `shieldcortex repair`.');
  }
}

/** How a spawnSync child ended, for the bare-retry allowlist and the fallback class. */
function spawnOutcome(r: {
  status: number | null;
  stdout?: string | Buffer | null;
  stderr?: string | Buffer | null;
  signal?: string | null;
  error?: Error;
}): InstallChildOutcome {
  return {
    stderr: spawnResultText(r.stderr),
    stdout: spawnResultText(r.stdout),
    exitCode: typeof r.status === 'number' ? r.status : null,
    timedOut: (r.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT',
    signal: r.signal ?? null,
  };
}

function spawnResultText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value;
  if (Buffer.isBuffer(value)) return value.toString('utf-8');
  return '';
}

function tryNativeOpenClawPluginInstall(): PluginInstallMode | null {
  // Test seam first: hermetic suites inject success/null without spawning.
  // They may also seed lastNativePluginInstallRefusal via the helper below.
  if (_nativePluginInstallForTest) {
    lastNativeKept = null;
    const mode = _nativePluginInstallForTest();
    if (mode) {
      lastNativePluginInstallRefusal = null;
      nativePluginInstallRefusals = [];
    }
    return mode;
  }

  lastNativePluginInstallRefusal = null;
  nativePluginInstallRefusals = [];
  lastNativeKept = null;
  if (process.env[OPENCLAW_SKIP_NATIVE_INSTALL_ENV] === '1') return null;
  if (!isOpenClawInstalled() && !_nativeSpawnForTest) return null;

  // #214 defect 3: do not destroy ~/.openclaw/extensions/shieldcortex-realtime
  // before we know the native install succeeded. That copy is the rollback
  // state. If OpenClaw refuses "plugin already exists", the --link attempt
  // and the local-copy fallback still have something to work with.

  const env = openClawChildEnv();
  const home = resolveUserHome();
  // The package install is pinned to this CLI's own exact version and forced
  // to npm (`npm:`): OpenClaw 2026.11.5 resolves an unprefixed spec on
  // ClawHub, whose copy is stale. `--force` is what OpenClaw 2026.7+ requires
  // to accept a non-ClawHub source without a terminal — and it overwrites an
  // existing install, which `npm install -g`'s postinstall reaches without
  // anyone asking. So, first (#1109 review): a linked/path install, one newer
  // than this CLI, or one whose link status OpenClaw's records cannot tell, is
  // kept and the command printed instead. A host older than the `npm:` prefix
  // gets one bare-spec retry for this whole install.
  //
  // With no exact version to pin to, NOTHING is installed — not the package,
  // not the development `--link`, not the local copy (#1109 round 2).
  const pin = exactPluginPin(readSelfVersion());
  if (!pin) {
    const refusal: NativePluginInstallRefusal = {
      reason: `could not read this CLI's exact version, so nothing was installed — run \`${realtimePluginInstallCommand(null)}\``,
      detail: [],
      configInvalid: false,
      truncated: false,
      label: 'package install',
      npmUnavailable: false,
    };
    nativePluginInstallRefusals = [refusal];
    lastNativePluginInstallRefusal = refusal;
    return null;
  }
  // #1109 round 3: decided on the copy OpenClaw SELECTED, never the highest
  // version on disk — a stale npm project must not hide a newer selected
  // extension or index-only install from this check.
  // #1110: and on the extension copy this install could replace (OpenClaw
  // <= 2026.4.24 installs the package there), as `update` already does.
  const existing = readRealtimeReplacementEvidence(home, { deleting: [path.join(home, '.openclaw', 'extensions', PLUGIN_DIR_NAME)] });
  const keep = assessRealtimeReplacement(existing, pin);
  if (!keep.replace) {
    // Nothing is installed on this branch. Kept is only fine when the copy
    // OpenClaw selected IS the pin and nothing about it is unknown; anything
    // else is reported, with the command, and the run exits non-zero.
    const atPin = keep.why !== 'unknown'
      && existing.selected.state === 'selected'
      && landedVersionVerdict(existing.selected.version, pin).ok;
    lastNativeKept = { atPin };
    if (atPin) {
      console.log(`Real-time plugin already at v${pin}; ${keep.summary}.`);
    } else {
      console.warn(`  Real-time plugin not installed: ${keep.summary.replace(/^left alone — /, '')}.`);
      console.warn(`  To replace it with v${pin}: ${realtimePluginInstallCommand(pin)}`);
      process.exitCode = 1;
    }
    return keep.why === 'linked' ? 'native-link' : 'native-package';
  }

  const spawn = _nativeSpawnForTest ?? ((command, args, options) =>
    spawnSync(command, args as string[], options));
  const budget = new BareRetryBudget();
  const run = (args: string[]) => spawn('openclaw', args, {
    env,
    encoding: 'utf-8',
    timeout: NATIVE_INSTALL_TIMEOUT_MS,
  });
  const outcomeOf = spawnOutcome;
  /** Exit 0 is not the pinned build: check the copy OpenClaw selected. */
  const verified = (label: string, mode: PluginInstallMode): PluginInstallMode => {
    const landed = landedVersionVerdict(readSelectedRealtimePluginVersion(home), pin);
    if (landed.ok) {
      console.log(`Installed real-time plugin v${landed.version} via OpenClaw ${label}.`);
    } else {
      console.warn(`  Real-time plugin installed by OpenClaw (${label}), but ${landed.summary}.`);
      console.warn(`  Run: ${realtimePluginInstallCommand(pin)}`);
      process.exitCode = 1;
    }
    return mode;
  };

  // 1. The supported install: the npm package at exactly this CLI's version.
  const { result: pkg } = runWithNpmSourceFallbackSync(
    realtimePluginInstallArgs(pin),
    run,
    (r) => (r.status === 0 ? null : outcomeOf(r)),
    budget,
  );
  if (pkg.status === 0) {
    lastNativePluginInstallRefusal = null;
    nativePluginInstallRefusals = [];
    // Registered natively either way — never fall back to a second, copied
    // install — but anything other than the pin is reported, with the
    // command, and the run exits non-zero.
    return verified('package install', 'native-package');
  }
  // #251: do not discard the child's reason.
  const failureClass = classifyNpmInstallFailure(outcomeOf(pkg));
  const refusals: NativePluginInstallRefusal[] = [{
    ...classifyNativePluginInstallFailure(
      spawnResultText(pkg.stdout),
      spawnResultText(pkg.stderr),
      typeof pkg.status === 'number' ? pkg.status : null,
      { home, label: 'package install' },
    ),
    npmUnavailable: failureClass === 'unavailable',
  }];

  // 2. The development exception (#1109 round 2): `--link` to this checkout's
  //    plugins/openclaw — only when the package could not be had HERE
  //    (offline, 404, a host older than `npm:`). Never after an integrity,
  //    trust, policy, consent or config refusal, a timeout or an unknown
  //    failure: those are surfaced, not worked around. Verified against the
  //    pin like the package install. (`--link` takes no `--force`: OpenClaw
  //    rejects the pair.)
  const packageSource = resolvePluginPackageSource();
  if (failureClass === 'unavailable' && fs.existsSync(packageSource)) {
    const linked = run(['plugins', 'install', '--link', packageSource]);
    if (linked.status === 0) {
      lastNativePluginInstallRefusal = null;
      nativePluginInstallRefusals = [];
      console.log('  The npm package could not be installed here; linked the local plugin build instead (development install).');
      return verified('linked install', 'native-link');
    }
    // #1109 round 3: the package was unavailable, but the `--link` attempt's
    // OWN failure still decides the local copy. A refusal (policy, trust,
    // config, …) or a child that timed out / was killed is surfaced, never
    // worked around; only any other `--link` failure leaves the copy open.
    const linkOutcome = outcomeOf(linked);
    const linkEndedAbnormally = linkOutcome.timedOut === true || Boolean(linkOutcome.signal)
      || typeof linkOutcome.exitCode !== 'number';
    refusals.push({
      ...classifyNativePluginInstallFailure(
        spawnResultText(linked.stdout),
        spawnResultText(linked.stderr),
        typeof linked.status === 'number' ? linked.status : null,
        { home, label: 'linked install' },
      ),
      npmUnavailable: !linkEndedAbnormally && classifyNpmInstallFailure(linkOutcome) !== 'refused',
    });
  }

  nativePluginInstallRefusals = refusals;
  // Config failures take priority; otherwise preserve the supported package
  // attempt as the primary diagnosis.
  lastNativePluginInstallRefusal =
    refusals.find((r) => isConfigClassRefusal(r)) ?? refusals[0] ?? null;
  return null;
}

// ==================== Plugin (Extensions Directory) ====================

/**
 * Find or create the OpenClaw global extensions directory.
 * Returns null if ~/.openclaw/ doesn't exist (OpenClaw not installed).
 */
function findExtensionsDir(): string | null {
  const home = resolveUserHome();
  const openclawDir = path.join(home, '.openclaw');
  if (!fs.existsSync(openclawDir)) return null;
  // ~/.openclaw must be a directory — a file there means we cannot host extensions.
  try {
    if (!fs.statSync(openclawDir).isDirectory()) return null;
  } catch {
    return null;
  }

  const extensionsDir = path.join(openclawDir, 'extensions');
  if (!fs.existsSync(extensionsDir)) {
    try {
      fs.mkdirSync(extensionsDir, { recursive: true });
    } catch {
      return null;
    }
  } else {
    // #251: if `extensions` exists as a plain file, existsSync is true and the
    // old code returned that path — copy then failed in catch. Treat non-dir
    // as unavailable so the refusal hard-fail branch can fire cleanly.
    try {
      if (!fs.statSync(extensionsDir).isDirectory()) return null;
    } catch {
      return null;
    }
  }

  return extensionsDir;
}

/**
 * Copy the real-time plugin to ~/.openclaw/extensions/shieldcortex-realtime/
 * so OpenClaw discovers it via the global extensions directory.
 */
function isPluginInLoadPaths(): boolean {
  const configPath = openClawConfigPath();
  if (!fs.existsSync(configPath)) return false;
  try {
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    const paths: unknown[] = config.plugins?.load?.paths ?? [];
    return paths.some(
      (p) => typeof p === 'string' && p.includes(PLUGIN_DIR_NAME),
    );
  } catch {
    return false;
  }
}

/**
 * Install the real-time plugin.
 * In Docker environments, skip with a warning — plugin install can crash
 * the gateway in containers where filesystem permissions differ.
 *
 * @param options.noPlugins  Skip plugin installation entirely (--no-plugins flag)
 */
function installPlugin(options: { noPlugins?: boolean; grantConversationAccess?: boolean } = {}): PluginInstallMode {
  if (options.noPlugins) {
    console.log('  Skipping plugin install (--no-plugins flag).');
    return 'skipped';
  }

  // Docker / container environments: warn and skip
  if (isDockerEnvironment()) {
    console.warn('  ⚠  Docker/container environment detected.');
    console.warn('  Skipping real-time plugin install to avoid gateway crash.');
    console.warn('  To install manually after confirming OpenClaw support:');
    console.warn('    DOCKER=false shieldcortex openclaw install');
    console.warn('  Or suppress this warning: shieldcortex openclaw install --no-plugins');
    return 'skipped';
  }

  // Previously this branch tried to "skip the extensions copy" when the npm
  // global path was on a list of "OpenClaw-searched" paths
  // (/usr/lib/node_modules, /usr/local/lib/node_modules,
  // /opt/homebrew/lib/node_modules). That premise was false: OpenClaw only
  // discovers plugins from its own stock dir and ~/.openclaw/extensions/, not
  // from arbitrary global node_modules entries. The branch deleted the
  // working extension dir and pointed `trustLocalPlugin` at a path OpenClaw
  // never reads, leaving every Mac homebrew (and Linux global) install with
  // an unregistered plugin and a "plugin not found" doctor warning.
  //
  // Now we always go through `tryNativeOpenClawPluginInstall()` first
  // (`openclaw plugins install <pkg>` registers correctly), then fall back
  // to copying into the extensions dir.

  const nativeInstall = tryNativeOpenClawPluginInstall();
  if (nativeInstall) {
    return nativeInstall;
  }

  // #251: surface the native refusal BEFORE falling back. A silent fall-
  // through made copy-path success look like OpenClaw accepted the install.
  for (const refusal of nativePluginInstallRefusals) reportNativePluginInstallRefusal(refusal);
  reportNativePluginConfigRemedy(lastNativePluginInstallRefusal);

  // Native install (--link) registers via load.paths — skip the extensions
  // copy to avoid duplicate plugin ID warnings.
  //
  // #251: config-invalid refusal means OpenClaw will not honour native
  // management — do not report bare 'native-link' success for THIS run, and
  // hard-fail. Non-config-invalid refusals (e.g. "plugin already exists") with
  // a pre-existing load.paths entry are still a valid native-link registration;
  // warn about the refused attempt but keep the mode honest.
  if (isPluginInLoadPaths()) {
    if (isConfigClassRefusal(lastNativePluginInstallRefusal)) {
      console.warn(
        '  Note: plugin is already on plugins.load.paths from a previous install — ' +
        'this run\'s native OpenClaw install still refused because the config is invalid or missing. ' +
        'Not claiming native success.',
      );
      process.exitCode = 1;
      return 'skipped';
    }
    if (lastNativePluginInstallRefusal) {
      console.warn(
        `  Note: native OpenClaw install attempt refused (${lastNativePluginInstallRefusal.reason}) — ` +
        'keeping pre-existing load.paths registration (native-link).',
      );
    } else {
      console.log('Plugin already registered via load.paths, skipping extensions copy.');
    }
    return 'native-link';
  }

  // #1109 round 2: the local copy is the DEVELOPMENT / offline exception, not
  // a second route around OpenClaw. It runs only with an exact version to
  // verify against, and only when the npm package could not be had here (no
  // `openclaw` to ask, offline, 404, a host older than `npm:`) — never after
  // an integrity, trust, policy, consent or config refusal, a timeout, or a
  // failure nobody recognised.
  const copyPin = exactPluginPin(readSelfVersion());
  const blockingRefusal = nativePluginInstallRefusals.find((r) => r.npmUnavailable !== true) ?? null;
  if (!copyPin || blockingRefusal) {
    console.warn(
      !copyPin
        ? '  Nothing was installed: could not read this CLI\'s exact version, so there is no version to install or verify.'
        : '  Nothing was installed: the local plugin copy is only used when the npm package cannot be installed here (offline, not on npm, or an OpenClaw older than the `npm:` source), not after the refusal above.',
    );
    console.warn(`  Fix the reported cause, then run \`${realtimePluginInstallCommand(copyPin)}\` or re-run \`shieldcortex openclaw install\`.`);
    process.exitCode = 1;
    return 'skipped';
  }

  const home = resolveUserHome();
  const openclawDir = path.join(home, '.openclaw');
  const requiredFiles = ['index.js', 'interceptor.js', 'intercept-ingest.js', 'openclaw.plugin.json'];
  const extensionsDirProbe = path.join(openclawDir, 'extensions');
  const destDirProbe = path.join(extensionsDirProbe, PLUGIN_DIR_NAME);
  // #583: the fallback copy writes through mkdir/copyFileSync, which follow a
  // link at extensions/, the plugin dir, or any leaf. Refuse before the first
  // write. Native install (above) does not use this tree.
  const copyTargets = [
    extensionsDirProbe,
    destDirProbe,
    ...requiredFiles.map((file) => path.join(destDirProbe, file)),
    path.join(destDirProbe, 'package.json'),
  ];
  for (const target of copyTargets) {
    const reason = linkedWriteReason(openclawDir, target);
    if (reason !== null) {
      console.warn(`  Skipped plugin copy — ${reason}; nothing written`);
      process.exitCode = 1;
      return 'skipped';
    }
  }

  const pluginSource = resolvePluginSource();
  if (!fs.existsSync(pluginSource)) {
    // #251: when native install was refused (e.g. invalid OpenClaw config) and
    // the local plugin source is also missing, this is not a quiet skip — the
    // operator has neither a native registration nor a fallback copy.
    if (lastNativePluginInstallRefusal) {
      console.warn('  Warning: Plugin source not found — cannot fall back to a local copy after native install refused.');
      if (isSourceCheckout()) {
        console.warn('  Nothing was installed. Fix the reported cause, rebuild (`npm run build`), then retry `shieldcortex openclaw install`.');
      } else {
        console.warn('  Nothing was installed. Installing @drakon-systems/shieldcortex-realtime through OpenClaw failed (reason above); no local plugin copy ships with the npm package.');
        console.warn(`  Fix the reported cause and re-run \`shieldcortex openclaw install\`, or run \`${realtimePluginInstallCommand(readSelfVersion())}\` directly.`);
      }
      process.exitCode = 1;
    } else {
      console.warn('  Warning: Plugin source not found, skipping plugin install');
    }
    return 'skipped';
  }

  const extensionsDir = findExtensionsDir();
  if (!extensionsDir) {
    // #251 sibling of missing-source: native refused, then no writable
    // ~/.openclaw/extensions — must not return quiet skipped/exit 0.
    if (lastNativePluginInstallRefusal) {
      console.warn('  Warning: OpenClaw extensions directory unavailable — cannot fall back to a local copy after native install refused.');
      console.warn('  Nothing was installed. Ensure ~/.openclaw exists and is writable, then retry.');
      process.exitCode = 1;
    }
    return 'skipped';
  }

  const destDir = path.join(extensionsDir, PLUGIN_DIR_NAME);
  try {
    refuseLinkedDestination(destDir);
    fs.mkdirSync(destDir, { recursive: true });

    const requiredFiles = ['index.js', 'interceptor.js', 'intercept-ingest.js', 'openclaw.plugin.json'];
    for (const file of requiredFiles) {
      const src = path.join(pluginSource, file);
      const dest = path.join(destDir, file);
      if (fs.existsSync(src)) {
        refuseLinkedDestination(dest);
        fs.copyFileSync(src, dest);
      } else {
        console.warn(`  Warning: ${file} not found in plugin source (${pluginSource})`);
        if (file === 'openclaw.plugin.json') {
          console.warn('  OpenClaw will fail to load the plugin without this manifest.');
          if (isSourceCheckout()) {
            console.warn('  This is a build issue — try rebuilding with: npm run build');
          } else {
            console.warn('  The npm package has no local plugin copy; install @drakon-systems/shieldcortex-realtime through OpenClaw, then retry `shieldcortex openclaw install`.');
          }
        }
      }
    }

    // Resolve shieldcortex module path and patch the plugin
    const indexDest = path.join(destDir, 'index.js');
    const packageRoot = path.resolve(__dirname, '..', '..');
    const distIndexUrl = pathToFileURL(path.join(packageRoot, 'dist', 'index.js')).href;
    const distDefenceUrl = pathToFileURL(path.join(packageRoot, 'dist', 'defence', 'index.js')).href;

    try {
      let pluginCode = fs.readFileSync(indexDest, 'utf-8');
      pluginCode = pluginCode.replace(/import\("shieldcortex"\)/g, `import("${distIndexUrl}")`);
      pluginCode = pluginCode.replace(/import\("shieldcortex\/defence"\)/g, `import("${distDefenceUrl}")`);

      try {
        const pkg = JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf-8'));
        pluginCode = pluginCode.replace(/version:\s*"[^"]*"/, `version: "${pkg.version}"`);
      } catch {
        // Keep existing version if package.json can't be read
      }

      refuseLinkedDestination(indexDest);
      fs.writeFileSync(indexDest, pluginCode, 'utf-8');
    } catch (e) {
      console.warn(`  Warning: Could not patch plugin imports/version: ${(e as Error).message}`);
    }

    // Write package.json with "type": "module" to prevent ESM reparsing warnings
    try {
      const pluginPkg = { name: 'shieldcortex-realtime-local', type: 'module', private: true };
      const pkgDest = path.join(destDir, 'package.json');
      refuseLinkedDestination(pkgDest);
      fs.writeFileSync(pkgDest, JSON.stringify(pluginPkg, null, 2) + '\n', 'utf-8');
    } catch { /* non-critical */ }

    // Verify readability
    try {
      fs.accessSync(indexDest, fs.constants.R_OK);
    } catch {
      console.warn(`  Warning: ${indexDest} copied but not readable`);
    }

    // Sync the manifest version to the main package version so it never drifts
    let pluginVersion = 'unknown';
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf-8'));
      pluginVersion = pkg.version ?? pluginVersion;

      const manifestPath = path.join(destDir, 'openclaw.plugin.json');
      if (fs.existsSync(manifestPath)) {
        const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
        manifest.version = pluginVersion;
        refuseLinkedDestination(manifestPath);
        fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf-8');
      }
    } catch { /* keep whatever version the manifest has */ }

    // #1109 round 2: verified against the pin like every other install — the
    // copy OpenClaw will select, not just the files written.
    const copied = landedVersionVerdict(readSelectedRealtimePluginVersion(home), copyPin);
    if (!copied.ok) {
      console.warn(`  Local plugin copy written, but ${copied.summary}.`);
      console.warn(`  Run: ${realtimePluginInstallCommand(copyPin)}`);
      process.exitCode = 1;
    }

    const grantConversationAccess = options.grantConversationAccess === true;
    if (trustLocalPlugin(destDir, pluginVersion, undefined, { grantConversationAccess })) {
      console.log('Registered plugin in OpenClaw config (plugins.allow + installs)');
      // The granted/NOT-granted notice used to live HERE, on this branch only —
      // so the native install paths above (`openclaw plugins install`, which is
      // the FIRST thing tried and succeeds on any box with the binary on PATH)
      // printed nothing about conversation access at all. It is now reported
      // once by installOpenClawHook, after the registration verify, for every
      // non-skipped install mode. See reportConversationAccessState.
      console.log(`Installed real-time plugin to ${destDir}`);
      // #251: local-copy after a config-invalid native refusal is still a
      // degraded outcome for scripts/CI — OpenClaw itself refused. Soft-success
      // (exit 0) was the original silent shape; hard-fail the process so repair
      // does not look green while the config is still broken.
      if (isConfigClassRefusal(lastNativePluginInstallRefusal)) {
        process.exitCode = 1;
      }
      return 'trusted-local-copy';
    } else {
      console.warn('  Warning: Could not register plugin in OpenClaw config');
      console.log(`Installed real-time plugin to ${destDir}`);
      if (isConfigClassRefusal(lastNativePluginInstallRefusal)) {
        process.exitCode = 1;
      }
      return 'untrusted-local-copy';
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'EACCES' || code === 'EPERM') {
      console.warn(`  Skipped plugin install (permission denied on ${destDir})`);
    } else {
      console.warn(`  Warning: Could not install plugin: ${(err as Error).message}`);
    }
    // #251: copy/register throw after a native refusal must not quiet-succeed.
    if (lastNativePluginInstallRefusal) {
      console.warn('  Nothing was installed via local fallback after native install refused.');
      process.exitCode = 1;
    }
    return 'skipped';
  }
}

/**
 * Remove the plugin from ~/.openclaw/extensions/shieldcortex-realtime/
 */
function uninstallPlugin(): boolean {
  const extensionsDir = findExtensionsDir();
  if (!extensionsDir) return false;

  const destDir = path.join(extensionsDir, PLUGIN_DIR_NAME);
  if (!fs.existsSync(destDir)) return false;

  try {
    const configPath = openClawConfigPath();
    if (fs.existsSync(configPath)) {
      const raw = fs.readFileSync(configPath, 'utf-8');
      const config = JSON.parse(raw);
      const pluginId = PLUGIN_DIR_NAME;

      // Idempotency: only write the config if there's actually something
      // to remove. Pre-v4.12.11 this rewrote openclaw.json every time
      // even when no SC entries existed (e.g. a re-run of `uninstall
      // --deep` after a previous successful uninstall).
      const allowHasIt = Array.isArray(config.plugins?.allow)
        && config.plugins.allow.some((e: unknown) => typeof e === 'string' && e.includes(pluginId));
      const installsHasIt = !!config.plugins?.installs?.[pluginId];
      const entriesHasIt = !!config.plugins?.entries?.[pluginId];
      const needsWrite = allowHasIt || installsHasIt || entriesHasIt;

      if (needsWrite) {
        if (Array.isArray(config.plugins?.allow)) {
          // Remove both old file-path entries and new short-name entries
          config.plugins.allow = config.plugins.allow.filter(
            (entry: string) => !entry.includes(pluginId),
          );
        }
        if (config.plugins?.installs?.[pluginId]) {
          delete config.plugins.installs[pluginId];
        }
        if (config.plugins?.entries?.[pluginId]) {
          delete config.plugins.entries[pluginId];
        }
        withOwnConfigWrite(configPath, () => { const out = JSON.stringify(config, null, 2) + '\n'; fs.writeFileSync(configPath, out, 'utf-8'); return out; });
      }
    }
    fs.rmSync(destDir, { recursive: true });
    console.log(`Removed real-time plugin from ${destDir}`);
    return true;
  } catch {
    return false;
  }
}

/**
 * Check whether the plugin is installed in the extensions directory.
 *
 * Uses `openclaw.plugin.json` as the canonical marker — every OpenClaw plugin
 * ships one, whereas the entry file may be `index.ts` (raw TypeScript,
 * transpiled by OpenClaw at runtime — current shape of the published tarball)
 * OR `index.js` (locally-built / older releases). Checking only for `index.js`
 * caused `status` to report "not installed" immediately after a successful
 * `openclaw plugins install`.
 */
function pluginStatus(): { installed: boolean; path?: string; entry?: 'index.ts' | 'index.js'; source?: 'extensions' | 'managed-project' } {
  const extensionsDir = findExtensionsDir();
  if (extensionsDir) {
    const destDir = path.join(extensionsDir, PLUGIN_DIR_NAME);
    const manifestPath = path.join(destDir, 'openclaw.plugin.json');
    if (fs.existsSync(manifestPath)) {
      const jsEntry = path.join(destDir, 'index.js');
      const tsEntry = path.join(destDir, 'index.ts');
      if (fs.existsSync(jsEntry)) return { installed: true, path: destDir, entry: 'index.js', source: 'extensions' };
      if (fs.existsSync(tsEntry)) return { installed: true, path: destDir, entry: 'index.ts', source: 'extensions' };
      // Manifest present but no recognised entry — treat as broken install, not hidden.
    }
  }

  // Managed npm project install (OpenClaw >= 2026.6.x): the package lives under
  // ~/.openclaw/npm/projects/drakon-systems-shieldcortex-realtime-*/ rather than
  // extensions/. Reuse the canonical install-discovery helper the #74/#75
  // reconciler work introduced so status agrees with the roster/plugins-list
  // view instead of inventing a second path heuristic (issue #77).
  const managedPath = resolveRealtimePluginInstallPath(resolveUserHome());
  if (managedPath) {
    const jsEntry = path.join(managedPath, 'index.js');
    const tsEntry = path.join(managedPath, 'index.ts');
    const entry = fs.existsSync(jsEntry) ? 'index.js' : fs.existsSync(tsEntry) ? 'index.ts' : undefined;
    return { installed: true, path: managedPath, entry, source: 'managed-project' };
  }

  return { installed: false };
}

/**
 * Check whether the plugin is registered in OpenClaw's config, independently
 * of what's on disk. A discrepancy between disk and config surfaces clearly
 * in `shieldcortex openclaw status`.
 *
 * `inLegacyInstalls` reports the presence of a stale
 * `plugins.installs[shieldcortex-realtime]` entry from pre-v4.15 ShieldCortex
 * versions. It's never load-bearing in OpenClaw 2026.5.x — `trustLocalPlugin`
 * cleans it up on the next install — but surfacing it helps users diagnose
 * config-write failures on the OpenClaw side until they re-run setup.
 */
function pluginConfigStatus(): { inAllow: boolean; inLegacyInstalls: boolean; inEntries: boolean } {
  const configPath = openClawConfigPath();
  if (!fs.existsSync(configPath)) return { inAllow: false, inLegacyInstalls: false, inEntries: false };
  try {
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    const plugins = config.plugins ?? {};
    const allow = Array.isArray(plugins.allow) ? plugins.allow : [];
    const inAllow = allow.some((e: unknown) => typeof e === 'string' && (e === PLUGIN_DIR_NAME || e.endsWith(`/${PLUGIN_DIR_NAME}`) || e.endsWith(`/${PLUGIN_DIR_NAME}/index.js`) || e.endsWith(`/${PLUGIN_DIR_NAME}/index.ts`)));
    const inLegacyInstalls = typeof plugins.installs === 'object' && plugins.installs !== null && PLUGIN_DIR_NAME in plugins.installs;
    const inEntries = typeof plugins.entries === 'object' && plugins.entries !== null && PLUGIN_DIR_NAME in plugins.entries;
    return { inAllow, inLegacyInstalls, inEntries };
  } catch {
    return { inAllow: false, inLegacyInstalls: false, inEntries: false };
  }
}

function localPluginTrustStatus(pluginPath: string | undefined): 'trusted' | 'untrusted' | 'unknown' {
  if (!pluginPath) return 'unknown';
  const jsEntry = path.join(pluginPath, 'index.js');
  const tsEntry = path.join(pluginPath, 'index.ts');
  const configPath = openClawConfigPath();
  if (!fs.existsSync(configPath)) return 'unknown';

  try {
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    const allow = config.plugins?.allow;
    if (Array.isArray(allow) && (allow.includes(PLUGIN_DIR_NAME) || allow.includes(jsEntry) || allow.includes(tsEntry))) {
      return 'trusted';
    }
    return 'untrusted';
  } catch {
    return 'unknown';
  }
}

// ==================== Commands ====================

/**
 * Install options for `shieldcortex openclaw install`.
 */
export interface OpenClawInstallOptions {
  /** Skip hook installation (--no-hooks flag) */
  noHooks?: boolean;
  /** Skip plugin installation (--no-plugins flag) */
  noPlugins?: boolean;
  /**
   * #226: write `plugins.entries[id].hooks.allowConversationAccess = true`
   * (--allow-conversation-access / SHIELDCORTEX_ALLOW_CONVERSATION_ACCESS=1).
   *
   * OFF by default, and deliberately not implied by installing. The grant lets
   * a non-bundled plugin read every prompt and model response on the box —
   * OpenClaw made it a separate, default-off key for that reason, and #225 is
   * explicit that the installer must never set it silently. Without it the
   * conversation hooks are refused by the host and doctor reports the gap.
   */
  grantConversationAccess?: boolean;
  /**
   * Best-effort restart of the OpenClaw gateway after install so the freshly
   * copied hook + plugin files are picked up without manual intervention.
   * Defaults to true. Set to false (or pass `--no-gateway-restart` from the
   * CLI) to skip the restart.
   *
   * Symmetric with `uninstall --deep`'s gateway-restart, which has been live
   * since v4.12.0. Without this on the install side, an upgrade of the npm
   * package leaves the running gateway with the old plugin in memory until
   * something else triggers a restart — observed on Edith 2026-04-25 where
   * the npm package was on 4.12.5 but the plugin loaded was still 4.12.2,
   * silently producing zero memories.
   */
  restartGateway?: boolean;
}

/**
 * Take the update lock on every config root this install may write in, BEFORE
 * the first write (#574 r3 blocker 6).
 *
 * Round 3 locked inside the hook-copy loop, so `findAllHooksDirs` creating
 * `hooks/` and `cleanupLegacyPlugin` rewriting `openclaw.json` ran ahead of
 * it, and the plugin install, the registration rewrite and the gateway restart
 * ran after it. The reviewer drove both ends with the lock held. A busy root is
 * now dropped whole: no `hooks/`, no config rewrite, no plugin, no restart.
 */
export async function installOpenClawHook(options: OpenClawInstallOptions = {}): Promise<void> {
  const home = resolveUserHome();
  const held = new Map<string, UpdateLock>();
  let unavailable = 0;
  for (const configRoot of hookConfigRoots(home)) {
    // `findAllHooksDirs` creates `~/.openclaw` when the binary is on the box.
    // That is a write, so it happens under the lock or not at all.
    const createRoot = configRoot === path.join(home, '.openclaw') && isOpenClawInstalled();
    if (!createRoot && !fs.existsSync(configRoot)) continue;
    const acquired = acquireUpdateLock(configRoot, { createRoot });
    if ('busy' in acquired) {
      console.warn(`  Skipped ${configRoot} — ${acquired.busy}; nothing written`);
      unavailable += 1;
      continue;
    }
    // The hook tree, before the first mkdir/copy/rm anywhere in this root
    // (r4 blocker 1). A linked `hooks/` or `hooks/internal/` is followed by
    // both the install AND the legacy cleanup, so a link there is a write and
    // a DELETE somewhere nobody named. The root is dropped whole, and the
    // lock it briefly held goes back. With `--no-hooks` nothing is copied into
    // or deleted from the hook tree, so its links are not this run's business
    // (r5 nit 3); the root itself was already checked by `acquireUpdateLock`.
    const linked = options.noHooks ? null : linkedHookInstallPath(configRoot);
    if (linked !== null) {
      console.warn(`  Skipped ${configRoot} — ${linked}; nothing written or deleted`);
      acquired.lock.release();
      unavailable += 1;
      continue;
    }
    held.set(configRoot, acquired.lock);
  }
  // A root this run could not write in is a non-zero exit, whether it was one
  // of them or all of them (r4 nit 1): "installed" must not be the verdict on
  // a host where the hook the operator asked for is still the old one.
  if (unavailable > 0) process.exitCode = 1;
  if (held.size === 0 && unavailable > 0) {
    console.error('Nothing was installed: every OpenClaw/Claude config root was locked or refused.');
    return;
  }
  try {
    await writeOpenClawInstall(options, home, new Set(held.keys()));
  } finally {
    for (const lock of held.values()) lock.release();
  }
}

/** The install itself, with every lock it needs already held. */
async function writeOpenClawInstall(
  options: OpenClawInstallOptions,
  home: string,
  locked: ReadonlySet<string>,
): Promise<void> {
  // #977 review: a restart reused from before this moment did not load
  // anything written below. A causal ticket, not epoch ms — a restart in the
  // same millisecond as this line would otherwise tie with it.
  const writesStartedSeq = nextCausalSeq();
  const hooksDirs = findAllHooksDirs(locked);
  // Every write below this line that touches `~/.openclaw` — the config
  // cleanup, the snapshot, the plugin, the registration, the restart — is
  // gated on holding that root's lock.
  const openClawWritable = locked.has(path.join(home, '.openclaw'));

  if (hooksDirs.length === 0) {
    console.error('Could not find OpenClaw or Claude Code config directory.');
    console.error('');
    console.error('Debug info:');
    console.error(`  Home directory: ${home}`);
    console.error(`  ~/.openclaw/ exists: ${fs.existsSync(path.join(home, '.openclaw'))}`);
    console.error(`  ~/.claude/ exists: ${fs.existsSync(path.join(home, '.claude'))}`);
    console.error(`  OpenClaw binary found: ${isOpenClawInstalled()}`);
    console.error('');
    console.error('If OpenClaw is installed, try running directly:');
    console.error('  openclaw skills install shieldcortex');
    console.error(`  ${realtimePluginInstallCommand(readSelfVersion())}`);
    console.error('');
    console.error('Or install OpenClaw first:');
    console.error('  npm install -g openclaw');
    process.exit(1);
  }

  if (!fs.existsSync(HOOK_SOURCE)) {
    console.error('Hook source files not found. Package may be corrupted.');
    process.exit(1);
  }

  // Clean up legacy plugin entry that caused config validation errors
  if (openClawWritable) cleanupLegacyPlugin();

  // Docker / container: warn about environment
  if (isDockerEnvironment()) {
    console.warn('⚠  Docker/container environment detected.');
    console.warn('   Hook and plugin installation may behave differently in containers.');
    console.warn('   Use --no-plugins to skip plugin install, or --no-hooks to skip hooks.');
    console.warn('');
  }

  let installed = 0;
  let migratedLegacy = 0;

  if (!options.noHooks) {
    // Install to ALL detected hook directories
    for (const hooksDir of hooksDirs) {
      const destDir = preferredHookDir(hooksDir);
      try {
        // Clean up legacy paths BEFORE installing to avoid duplicate hooks
        const legacyDirsBeforeInstall = detectLegacyHookVariants(hooksDir);
        if (legacyDirsBeforeInstall.length > 0) {
          console.log(`Detected legacy OpenClaw hook layout in ${hooksDir} — migrating to ${destDir}`);
        }
        for (const removedDir of removeLegacyHookVariants(hooksDir)) {
          console.log(`Removed legacy cortex-memory hook from ${removedDir}`);
          migratedLegacy++;
        }

        copyHookFiles(HOOK_SOURCE, destDir);

        console.log(`Installed cortex-memory hook to ${destDir}`);
        installed++;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        const framework = destDir.includes(`${path.sep}.claude${path.sep}`)
          ? 'Claude Code'
          : destDir.includes(`${path.sep}.openclaw${path.sep}`)
            ? 'OpenClaw'
            : null;
        if (code === 'EACCES' || code === 'EPERM') {
          if (framework === 'Claude Code') {
            console.warn(`  Skipped ${framework} hook install at ${destDir} (permission denied).`);
            console.warn('    This only affects Claude Code memory-sync. OpenClaw integration is unaffected.');
            console.warn(`    To fix: sudo chown -R "$USER":"$USER" ~/.claude`);
          } else if (framework === 'OpenClaw') {
            console.warn(`  Skipped ${framework} hook install at ${destDir} (permission denied).`);
            console.warn('    OpenClaw memory capture will not run until this is fixed.');
            console.warn(`    To fix: sudo chown -R "$USER":"$USER" ~/.openclaw`);
          } else {
            console.warn(`  Skipped ${destDir} (permission denied)`);
          }
        } else {
          // Never throw — warn gracefully
          console.warn(`  Warning: Could not install hook to ${destDir}: ${(err as Error).message}`);
        }
      }
    }

    if (installed === 0) {
      console.warn('Could not install hooks to any directory (permission denied or error).');
      console.log('Try one of these:');
      console.log('  sudo "$(command -v shieldcortex)" openclaw install');
      console.log('  sudo chown -R "$USER":"$USER" ~/.openclaw ~/.claude');
      console.log('  shieldcortex openclaw install --no-hooks  # skip hook install');
      // Do not exit(1) — allow plugin install to continue
    }
  } else {
    console.log('Skipping hook installation (--no-hooks flag).');
    installed = hooksDirs.length; // pretend success so plugin install proceeds
  }

  // #214: snapshot openclaw.json before any path that can rewrite it.
  const noPlugins = options.noPlugins === true || !openClawWritable;
  if (!noPlugins) snapshotOpenClawConfig();

  // Install the real-time plugin to the extensions directory
  const pluginInstallMode = installPlugin({
    noPlugins,
    grantConversationAccess: options.grantConversationAccess,
  });

  // #213: verify the ON-DISK registration after whichever install path ran,
  // BEFORE the gateway restart below — the restart boots from openclaw.json,
  // and the native `openclaw plugins install` path has wiped the stanza in
  // the field while exiting 0. The roster self-check further down cannot
  // catch this: it proves the running gateway, which still holds the
  // pre-install plugin until the restart.
  //
  // #226: the consent is passed THROUGH here, and that is what makes
  // `--allow-conversation-access` mean anything on a native install. Only the
  // trusted-local-copy branch of installPlugin called trustLocalPlugin at all;
  // the native paths return before it, so on any host with the `openclaw`
  // binary on PATH — the common case, and the path installPlugin tries FIRST —
  // the flag was accepted, echoed in the help text, and silently did nothing.
  // This call is the one place every non-skipped install mode converges on, and
  // it both writes the grant and re-reads the file to prove it landed.
  if (pluginInstallMode !== 'skipped') {
    const reg = verifyPluginRegistration(undefined, {
      grantConversationAccess: options.grantConversationAccess === true,
    });
    if (reg.restored) {
      console.warn('⚠  Install left shieldcortex-realtime unregistered in openclaw.json — stanza restored (#213).');
      console.warn(`   (${reg.detail})`);
    } else if (!reg.registered) {
      console.error('✗ SECURITY: shieldcortex-realtime is NOT registered in openclaw.json and restore failed.');
      console.error(`  ${reg.detail}`);
      console.error('  The box will be UNPROTECTED after the next gateway restart even though files were installed.');
      console.error('  Restore by hand: add "shieldcortex-realtime" to plugins.allow and');
      console.error('  plugins.entries["shieldcortex-realtime"] = { "enabled": true } in ~/.openclaw/openclaw.json.');
      process.exitCode = 1;
    }
    // #226: report the conversation-access state for EVERY install mode that
    // did work, reading it back off disk rather than restating what was asked
    // for. Both outcomes matter to an operator and neither should have to be
    // discovered from a config diff: granting lets ShieldCortex read every
    // prompt and model response on this box, and NOT granting leaves the
    // conversation firewall inert while the rest of the product works.
    reportConversationAccessState(options.grantConversationAccess === true);
  }

  console.log('');
  if (migratedLegacy > 0) {
    console.log(`Legacy OpenClaw hook cleanup completed (${migratedLegacy} old path${migratedLegacy === 1 ? '' : 's'} removed).`);
    console.log('');
  }
  console.log('What was installed:');
  if (!options.noHooks) {
    if (installed > 0) {
      console.log('  • cortex-memory hook (memory injection + "remember this:" trigger)');
      console.log('    Auto-save is optional: shieldcortex config --openclaw-auto-memory true');
    } else {
      console.log('  • cortex-memory hook: skipped (see warnings above)');
    }
  } else {
    console.log('  • cortex-memory hook: skipped (--no-hooks)');
  }
  if (pluginInstallMode !== 'skipped') {
    console.log('  • shieldcortex-realtime plugin (real-time LLM input scanning + optional output extraction)');
    const nativeRefusal = getLastNativePluginInstallRefusal();
    if (lastNativeKept) {
      // #1109 round 3: the existing install was kept; nothing was installed.
      if (lastNativeKept.atPin) {
        console.log('    Existing install kept — it is already this CLI\'s version; nothing was installed.');
      } else {
        console.warn('    Not installed — the existing install was kept and is not this CLI\'s version (see above).');
      }
    } else if (pluginInstallMode === 'native-package') {
      console.log('    Installed through native OpenClaw package records.');
    } else if (pluginInstallMode === 'native-link') {
      console.log('    Installed through native OpenClaw linked plugin records.');
    } else if (pluginInstallMode === 'trusted-local-copy') {
      console.log('    Installed as a local fallback and trusted via plugins.allow.');
    } else if (pluginInstallMode === 'untrusted-local-copy') {
      console.log('    Installed as a local fallback, but trust pinning failed.');
    }
    // #251: local-copy success after a native refusal is NOT a plain success —
    // OpenClaw itself still rejected the install (often invalid config).
    if (
      nativeRefusal
      && (pluginInstallMode === 'trusted-local-copy' || pluginInstallMode === 'untrusted-local-copy')
    ) {
      console.warn('    Note: native OpenClaw install was refused — this is a local fallback, not a native registration.');
      if (nativeRefusal.configInvalid) {
        console.warn('    OpenClaw config is still invalid; run `openclaw config validate` before relying on native plugin management.');
      } else if (nativeRefusal.configMissing) {
        // The refusal is historical: trustLocalPlugin writes openclaw.json from
        // {} when it is absent, so only call it missing if it still is.
        // File existence is NOT registration (a write can leave a partial file
        // and fail), so this line states presence only; the registration
        // verdict is the verifyPluginRegistration output above.
        const configPath = openClawConfigPath();
        if (fs.existsSync(configPath)) {
          console.warn(
            `    OpenClaw config was missing when the native install ran; ${configPath} now exists ` +
            '(plugin registration is reported above). Native plugin management was not used.',
          );
        } else {
          console.warn('    OpenClaw config is still missing; native plugin management is unavailable.');
        }
      }
    }
  } else {
    const nativeRefusal = getLastNativePluginInstallRefusal();
    if (nativeRefusal) {
      console.log('  • shieldcortex-realtime plugin: skipped after native install refused (see warnings above)');
      if (isConfigClassRefusal(nativeRefusal) && isPluginInLoadPaths()) {
        // load.paths pre-existed; mode is skipped but files may still be present.
        console.warn('    Pre-existing load.paths registration only — this run\'s native OpenClaw install was refused (not a native success).');
      }
    } else {
      console.log('  • shieldcortex-realtime plugin: skipped');
    }
  }
  console.log('');
  console.log('Native OpenClaw install is also supported:');
  console.log('  openclaw skills install shieldcortex');
  console.log(`  ${realtimePluginInstallCommand(readSelfVersion())}`);

  // Best-effort gateway restart so the new plugin/hook are picked up
  // immediately. Skipped only when the caller explicitly opts out, both
  // capability paths skipped (--no-hooks AND --no-plugins), or no work
  // landed (installed === 0 AND plugin skipped).
  const didInstallSomething = installed > 0 || pluginInstallMode !== 'skipped';
  // A restart while another run is mid-swap in `~/.openclaw` boots the gateway
  // on a half-published tree, so it waits for that root's lock like the writes.
  const restartRequested = options.restartGateway !== false && openClawWritable;
  if (restartRequested && didInstallSomething) {
    const { restartOpenClawGateway } = await import('./deep-clean.js');
    const result = await restartOpenClawGateway();
    console.log('');
    if (result.restarted && result.reused) {
      // #977: one restart per process — a second exec would land mid-stop.
      // But a restart from before these writes did not load them: say so.
      if (result.requestedSeq === undefined || result.requestedSeq < writesStartedSeq) {
        console.warn('OpenClaw gateway was already restarted earlier in this run, before this install —');
        console.warn('not restarting it twice in one run. Restart it once more so the new plugin/hook take effect:');
        console.warn(`  ${gatewayRestartAdvice()}`);
      } else {
        console.log('OpenClaw gateway was already restarted earlier in this run; not restarting it again.');
      }
    } else if (result.restarted) {
      console.log(`OpenClaw gateway restarted via ${result.method}.`);
    } else if (result.timedOut) {
      console.warn(`OpenClaw gateway restart via ${result.method} timed out; the gateway may still be restarting.`);
      console.warn('Check it with `shieldcortex doctor` before restarting it again.');
    } else if (result.attempted) {
      console.warn(`OpenClaw gateway restart via ${result.method} failed: ${result.detail ?? 'unknown'}`);
      console.warn('Restart it manually so the new plugin/hook take effect:');
      console.warn(`  ${gatewayRestartAdvice()}`);
    } else {
      console.log('Restart your agent / OpenClaw gateway to activate.');
    }
  } else {
    console.log('');
    console.log('Restart your agent to activate.');
  }

  // Honest-state self-check (#74): after installing + reloading, verify the
  // plugin ACTUALLY loaded (present in OpenClaw's roster) and — with operator
  // consent — that it enforces. A security plugin must never report success
  // while silently dropped. We never print an "active/protected" all-clear
  // unless both proofs pass; a missing roster entry is a hard error.
  if (restartRequested && didInstallSomething && pluginInstallMode !== 'skipped') {
    try {
      const { runPluginSelfCheck } = await import('./openclaw-selfcheck.js');
      const home = resolveUserHome();
      const check = await runPluginSelfCheck(home, { expectedVersion: readSelfVersion() ?? undefined });
      console.log('');
      if (check.ok) {
        console.log('✓ Honest-state self-check: plugin confirmed loaded (roster), enforcing (live canary), version matches this CLI.');
      } else if (check.rosterState === 'absent') {
        console.warn('✗ Honest-state self-check FAILED: the RUNNING gateway booted WITHOUT the plugin.');
        console.warn('  Protection would report ON while actually OFF (issue #74). Reconcile the install:');
        console.warn('    SHIELDCORTEX_ALLOW_GATEWAY_RECONCILE=1 shieldcortex repair');
        process.exitCode = 1;
      } else if (check.rosterState === 'unproven') {
        // Absence of evidence. Accusing a healthy host of being unprotected on
        // an unreadable log is the #142 false alarm; say what we actually know.
        console.warn('✗ Honest-state self-check INCONCLUSIVE: could not read the running gateway\'s boot roster,');
        console.warn('  so the plugin is not PROVEN loaded — this is unproven, not known-broken. Check it yourself with:');
        console.warn(`    ${gatewayBootLogAdvice()}`);
        process.exitCode = 1;
      } else if (!check.versionProof) {
        // #1109 round 2: say which way it is off — older and newer both fail.
        const versionReason = check.reasons.find((r) => r.startsWith('version proof FAILED'))
          ?.replace(/^version proof FAILED:\s*/, '');
        console.warn(`✗ Honest-state self-check FAILED: the plugin version is not the one this CLI expects — ${versionReason ?? 'version unreadable'}.`);
        console.warn('  Reinstall pinned to the expected version:');
        console.warn('    SHIELDCORTEX_ALLOW_GATEWAY_RECONCILE=1 SHIELDCORTEX_ALLOW_GATEWAY_RESTART=1 shieldcortex repair');
        process.exitCode = 1;
      } else {
        // Loaded + version OK, but enforcement not actively proven (the live
        // canary needs explicit consent to drive a real gateway tool call).
        console.log('• Plugin is loaded in the roster. Enforcement NOT actively proven — confirm the live canary with:');
        console.log('    SHIELDCORTEX_ALLOW_GATEWAY_CANARY=1 shieldcortex repair');
      }
    } catch {
      // Self-check is best-effort on layouts we can't read; never break install.
    }
  }
}

export async function uninstallOpenClawHook(): Promise<void> {
  const hooksDirs = findAllHooksDirs();

  if (hooksDirs.length === 0) {
    console.log('Neither Claude Code nor OpenClaw is installed on this system.');
    return;
  }

  let removed = 0;

  for (const hooksDir of hooksDirs) {
    const destDir = preferredHookDir(hooksDir);
    if (removeHookDir(destDir)) {
      console.log(`Removed cortex-memory hook from ${destDir}`);
      removed++;
    }

    for (const removedDir of removeLegacyHookVariants(hooksDir)) {
      console.log(`Removed legacy cortex-memory hook from ${removedDir}`);
      removed++;
    }
  }

  // Remove the real-time plugin
  uninstallPlugin();

  // Clean up legacy plugin entry if present
  cleanupLegacyPlugin();

  // Remove installed skill copies (#197) — before this, an "uninstalled" box
  // kept a stale ClawHub skill that would silently age (the aiquant disease,
  // in reverse: drift on a box that thinks it is clean).
  uninstallOpenClawSkill();

  if (removed === 0) {
    console.log('cortex-memory hook is not installed.');
  }
}

export async function openClawHookStatus(): Promise<void> {
  const hooksDirs = findAllHooksDirs();

  if (hooksDirs.length === 0) {
    console.log('Claude Code / OpenClaw: not detected');
    return;
  }

  console.log('Claude Code / OpenClaw: detected');
  console.log('');

  for (const hooksDir of hooksDirs) {
    const destDir = preferredHookDir(hooksDir);
    const installed = hasRequiredHookFiles(destDir);
    const legacyDirs = legacyHookDirs(hooksDir).filter(dir => fs.existsSync(dir));

    console.log(`  ${hooksDir}`);
    console.log(`    cortex-memory: ${installed ? 'installed' : 'not installed'}`);
    if (legacyDirs.length > 0) {
      if (installed) {
        console.log(`    legacy duplicates: ${legacyDirs.map(dir => path.relative(hooksDir, dir)).join(', ')} — rerun \`shieldcortex openclaw install\` to clean up`);
      } else {
        console.log(`    legacy install: ${legacyDirs.map(dir => path.relative(hooksDir, dir)).join(', ')} — rerun \`shieldcortex openclaw install\` to migrate`);
      }
    }
  }

  console.log('');
  const plugin = pluginStatus();
  const configState = pluginConfigStatus();
  const anyConfig = configState.inAllow || configState.inLegacyInstalls || configState.inEntries;

  if (!plugin.installed && !anyConfig) {
    console.log('  Real-time plugin: not installed');
    return;
  }

  if (!plugin.installed && anyConfig) {
    // Config says yes, disk says no — the drift case that caused #20.
    const refs = [
      configState.inAllow ? 'plugins.allow' : null,
      configState.inLegacyInstalls ? 'plugins.installs (legacy — will be cleaned on next install)' : null,
      configState.inEntries ? 'plugins.entries' : null,
    ].filter(Boolean).join(' + ');
    console.log(`  Real-time plugin: config references (${refs}) but no files on disk — run \`${realtimePluginInstallCommand(readSelfVersion())}\` to reinstall`);
    return;
  }

  const trust = localPluginTrustStatus(plugin.path);
  const trustSuffix =
    trust === 'trusted'
      ? 'trusted via plugins.allow'
      : trust === 'untrusted'
        ? 'local install not yet trusted'
        : 'native or unknown trust source';
  const entrySuffix = plugin.entry ? ` [${plugin.entry}]` : '';
  const sourceSuffix = plugin.source === 'managed-project' ? ' (managed npm project)' : '';
  console.log(`  Real-time plugin: installed (${plugin.path})${sourceSuffix}${entrySuffix} — ${trustSuffix}`);

  // Surface any config/disk drift even when installed. A legacy `installs`
  // entry alone is not sufficient for OpenClaw to load the plugin — it needs
  // `allow` + `entries[id].enabled` — so don't count `inLegacyInstalls` here.
  if (!configState.inEntries && !configState.inAllow) {
    console.log('    warning: on disk but missing from openclaw.json — OpenClaw may not load it');
  }
  if (configState.inLegacyInstalls) {
    console.log('    note: legacy `plugins.installs` entry detected — will be cleaned on next `shieldcortex openclaw install`');
  }

  await reportLoadAndEnforcement();
}

/**
 * Report LOAD state — and, with consent, enforcement — from `openclaw status`.
 *
 * #154: `doctor` used to send operators here for the live canary, but this
 * command only ever listed install paths and silently ignored
 * `SHIELDCORTEX_ALLOW_GATEWAY_CANARY=1`. An operator ran it at 07:00, got a
 * directory listing, and was no better informed about whether the host was
 * protected — the one question the command's own name promises to answer.
 *
 * Everything above this point is install state. This is load state, which is
 * the thing that actually matters, so `status` now answers it.
 */
async function reportLoadAndEnforcement(): Promise<void> {
  const consented = process.env.SHIELDCORTEX_ALLOW_GATEWAY_CANARY === '1';
  console.log('');

  try {
    const { runPluginSelfCheck } = await import('./openclaw-selfcheck.js');
    const home = resolveUserHome();
    const check = await runPluginSelfCheck(home, { expectedVersion: readSelfVersion() ?? undefined });

    if (check.rosterState === 'loaded') {
      console.log('  Loaded: YES — the running gateway\'s boot roster names the plugin');
    } else if (check.rosterState === 'absent') {
      console.log('  Loaded: NO — the running gateway booted WITHOUT the plugin; this host is NOT protected');
      console.log('    Fix: SHIELDCORTEX_ALLOW_GATEWAY_RECONCILE=1 shieldcortex repair');
    } else {
      console.log('  Loaded: UNPROVEN — could not read the running gateway\'s boot roster');
      console.log('    This is unproven, not known-broken. Check it directly:');
      console.log(`      ${gatewayBootLogAdvice()}`);
    }

    if (check.canaryProof) {
      console.log('  Enforcing: YES — a live canary was denied by the interceptor and audited');
    } else if (consented) {
      // Consent was given and it still did not prove out. Say why, loudly.
      console.log('  Enforcing: NOT PROVEN — the live canary ran but did not confirm enforcement');
      console.log(`    ${check.canary.detail ?? 'no further detail'}`);
    } else {
      console.log('  Enforcing: not probed — re-run with SHIELDCORTEX_ALLOW_GATEWAY_CANARY=1 to drive a live canary');
    }
  } catch (err) {
    // Never let a diagnostic failure masquerade as a healthy status.
    console.log(`  Loaded: UNPROVEN — the load/enforcement check could not run (${err instanceof Error ? err.message : String(err)})`);
  }
}

/**
 * `shieldcortex openclaw repair` (v4.25.5).
 *
 * Diagnoses and fixes the duplicate-plugin-id mess that `shieldcortex doctor`'s
 * "OpenClaw dup installs" check surfaces. Two distinct cases:
 *
 *   1. **Sticky hooks/ duplicate** — when a copy sits at `~/.openclaw/hooks/
 *      shieldcortex-realtime/`, plain `rm -rf` reverts on the next
 *      `openclaw plugins update` because OpenClaw's hook-pack install
 *      tracking re-creates it. The only reliable purge is a full
 *      `openclaw plugins uninstall` + `plugins install @latest` round-trip,
 *      which clears every tracking record at once. Customer-side config
 *      under `~/.openclaw/openclaw.json` → `plugins.entries.shieldcortex-
 *      realtime` (interceptor severity actions, cloudApiKey, autoMemory
 *      thresholds, the enabled flag, allowlist membership) is wiped by
 *      `plugins uninstall`, so this function snapshots it first and
 *      restores it after reinstall.
 *
 *   2. **Extensions/ leftovers** — legacy install locations and
 *      `.trash-*` / `*.disabled-*` directories. No sticky state — a simple
 *      `rm -rf` suffices.
 *
 * Memory data at `~/.shieldcortex/` is never touched.
 *
 * If something fails between uninstall and restore, the snapshot is also
 * written to `~/.openclaw/openclaw.json.repair-backup-<ts>` so the user
 * can recover manually.
 */
/** This package's own version (the shieldcortex lib the realtime plugin should
 * run against), read from the package root. */
function readSelfVersion(): string | null {
  try {
    const root = path.resolve(__dirname, '..', '..');
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf-8')) as { version?: unknown };
    return typeof pkg.version === 'string' ? pkg.version : null;
  } catch {
    return null;
  }
}

/**
 * PR A r22 (Sol r20 B2): a file identity exact above 2^53 — device and inode
 * from `BigIntStats` (`{ bigint: true }`). Numeric `fs.Stats` ids are
 * doubles: two different 64-bit inodes can convert to the same Number.
 */
export interface ExactFileId { dev: bigint; ino: bigint }

/** r22 (Sol r20 B2): the one identity comparator of the managed step — exact (bigint) equality, never Number. */
export function sameFileId(a: ExactFileId, b: ExactFileId): boolean {
  return typeof a.dev === 'bigint' && typeof a.ino === 'bigint' && typeof b.dev === 'bigint' && typeof b.ino === 'bigint'
    && a.dev === b.dev && a.ino === b.ino;
}

/** r22: the exact identity of a descriptor. */
const fdId = (fd: number): ExactFileId & { isFile: boolean } => {
  const st = fs.fstatSync(fd, { bigint: true });
  return { dev: st.dev, ino: st.ino, isFile: st.isFile() };
};
/** r22: the exact (no-follow) stat of a name. */
const nameStat = (file: string): fs.BigIntStats => fs.lstatSync(file, { bigint: true });

/**
 * r22 (Sol r20 B2): the shared `readBoundManifest`, for the managed step
 * only, with the descriptor's identity as `BigIntStats` (the shared reader
 * keeps its numeric contract): one no-follow descriptor, its exact dev and
 * inode, and the sha256 of exactly the bytes read. Throws on a link, a
 * non-regular file, or any read error.
 */
function readBoundExact(file: string, notFile: ExactFileId | null = null): ExactFileId & { sha256: string } {
  const noFollow = fs.constants.O_NOFOLLOW;
  if (typeof noFollow !== 'number') {
    const st = nameStat(file);
    if (st.isSymbolicLink() || !st.isFile()) throw new ManagedAdmissionRefused('not-file');
  }
  const fd = fs.openSync(file, MANAGED_ADMISSION_OPEN_FLAGS);
  try {
    // r27 (Sol r25 BLOCKER 1): the SAME admission predicate as the first read
    // (admitManagedFile: regular, not `notFile`, one link, capped) on this one
    // descriptor, then the caller's byte / identity binding — one bounded read.
    const a = admitManagedFile(fd, notFile);
    if (!a.ok) throw new ManagedAdmissionRefused(a.refusal);
    return { dev: a.stat.dev, ino: a.stat.ino, sha256: createHash('sha256').update(a.bytes).digest('hex') };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * r27 (Sol r25 BLOCKER 1): {@link readBoundExact}'s admission refused the
 * file — an OBSERVED property of it (a second hard link, the copy's own
 * package.json, not a regular file, unlinked, over the cap), never a read
 * error.
 */
class ManagedAdmissionRefused extends Error {
  constructor(readonly refusal: ManagedAdmissionRefusal) {
    super(`not admitted (${refusal})`);
  }
}
/** r27: what an admission refusal at a gate observed about the managed project's package.json. */
const GATE_ADMISSION_TEXT: Record<ManagedAdmissionRefusal, string> = {
  'not-file': 'it is no longer a regular file',
  'same-as-copy': 'it is now the plugin copy\'s own package.json (the same file), not a separate managed project manifest',
  hardlinked: 'it now has a second hard link, so it is not this project\'s own file',
  unlinked: 'it was unlinked from its folder while it was read',
  oversized: 'it is now larger than 256 KiB, so it was not read',
};

/**
 * PR A r21 (TARS A, Sol r19 B1): a file this step created, with its creating
 * descriptor STILL OPEN. While `fd` is held the inode cannot be released and
 * reused, so `fstat(fd)` names exactly the file this run created. Every
 * destructive or attesting decision about the file is made while it is held.
 * r22 (Sol r20 B2): `dev` / `ino` are exact (bigint).
 */
interface HeldFile extends ExactFileId { fd: number; closed: boolean }

/** r21 (TARS B): what an identity-checked removal did — never "left in place". */
type CleanupOutcome = 'removed' | 'not-removed-unverified';

/** r21 (TARS B): a re-check's outcome — an observed mismatch is `differs`; any read/stat error, a vanished path or other doubt is `unverifiable`. */
type Recheck = 'same' | 'differs' | 'unverifiable';

/**
 * r21 (TARS A): unlink `file` only while `held` is open, and only when the
 * name's `lstat` is a regular file (not a link) with the same dev + inode as
 * `fstat` of the held descriptor. A closed or doubtful descriptor, a name
 * that cannot be inspected, any other file at the name, or a failed unlink:
 * nothing is known to be removed — `not-removed-unverified`. The caller
 * closes the descriptor after this decision. r22: both sides exact (bigint).
 */
function removeHeld(file: string, held: HeldFile): CleanupOutcome {
  if (held.closed) return 'not-removed-unverified';
  let mine: ExactFileId;
  try {
    mine = fdId(held.fd);
  } catch {
    return 'not-removed-unverified';
  }
  if (!sameFileId(mine, held)) return 'not-removed-unverified';
  let named: fs.BigIntStats;
  try {
    named = nameStat(file);
  } catch {
    return 'not-removed-unverified';
  }
  if (named.isSymbolicLink() || !named.isFile() || !sameFileId(named, mine)) return 'not-removed-unverified';
  try {
    fs.unlinkSync(file);
    return 'removed';
  } catch {
    return 'not-removed-unverified';
  }
}

/**
 * r21: close a held descriptor once. No removal is ever decided after it.
 * r22 (Sol r20 SF2): returns whether the close succeeded, so a caller can
 * report a failed close.
 */
function closeHeld(held: HeldFile): boolean {
  if (held.closed) return true;
  held.closed = true;
  try {
    fs.closeSync(held.fd);
    return true;
  } catch {
    return false;
  }
}

/**
 * r20 → r21: `createHeld` created the file and then failed while writing it.
 * `cleanup` is what the held-descriptor removal did before the descriptor was
 * closed.
 */
class ExclusiveCreateFailure extends Error {
  constructor(message: string, readonly cleanup: CleanupOutcome) {
    super(message);
  }
}

/**
 * #260 r12: create `file` exclusively (fails on any existing name, a link
 * included) and write `text` to it.
 * r15 (Jarvis 2): it gets `owner` on its descriptor first — a rename must not
 * hand the manifest to whoever ran the repair (under sudo: root, 0600). An
 * fchown that fails fails the create; there is no write that drops ownership.
 * r20 (Sol r18 B1): the identity is read from the `wx` descriptor right after
 * the open, before chown / chmod / write / fsync.
 * r21 (TARS A, Sol r19 B1): the descriptor is returned OPEN — the caller holds
 * it for the file's whole life in this step and closes it with
 * {@link closeHeld} after its last decision. A failure while writing removes
 * the file only through {@link removeHeld}, with the descriptor still held,
 * then closes it and throws {@link ExclusiveCreateFailure}; a failed open
 * throws the open's own error (nothing was created). Only the managed-pin
 * step calls it. r22 (Sol r20 B2): the identity is exact (bigint).
 */
function createHeld(file: string, text: string | Uint8Array, mode: number, owner: { uid: number; gid: number }): HeldFile {
  const fd = fs.openSync(file, 'wx', mode);
  let held: HeldFile | null = null;
  try {
    const id = fdId(fd);
    held = { fd, dev: id.dev, ino: id.ino, closed: false };
    try {
      fs.fchownSync(fd, owner.uid, owner.gid);
    } catch (err) {
      throw new Error(`could not keep the original owner ${owner.uid}:${owner.gid} (${err instanceof Error ? err.message : String(err)})`);
    }
    fs.fchmodSync(fd, mode);
    fs.writeFileSync(fd, text);
    fs.fsyncSync(fd);
    return held;
  } catch (err) {
    // Still holding the descriptor: decide, then close. Without an identity
    // (the fstat failed) nothing is removed.
    const cleanup = held ? removeHeld(file, held) : 'not-removed-unverified';
    if (held) closeHeld(held);
    else { try { fs.closeSync(fd); } catch { /* nothing was decided on it */ } }
    throw new ExclusiveCreateFailure(err instanceof Error ? err.message : String(err), cleanup);
  }
}

/**
 * r21 (TARS B): the shared `managedManifestTargetStillHolds`, three-state, for the
 * managed step only (the shared reader keeps its contract). `differs`: the
 * folder now resolves elsewhere, or its package.json is a link or not a
 * regular file. Any error (EACCES, EIO, a vanished path): `unverifiable`.
 */
function managedTargetRecheck(target: { projectDir: string; manifestPath: string }): { outcome: Recheck; what: string } {
  let real: string;
  try {
    real = fs.realpathSync(target.projectDir);
  } catch {
    return { outcome: 'unverifiable', what: 'its folder could not be resolved again' };
  }
  if (real !== target.projectDir) return { outcome: 'differs', what: 'its folder moved' };
  let st: fs.Stats;
  try {
    st = fs.lstatSync(target.manifestPath);
  } catch {
    return { outcome: 'unverifiable', what: 'its package.json could not be inspected again' };
  }
  if (st.isSymbolicLink() || !st.isFile()) return { outcome: 'differs', what: 'its package.json was replaced (it is now a link or not a regular file)' };
  return { outcome: 'same', what: '' };
}

/**
 * r21 (TARS B): the shared `boundManifestUnchanged`, three-state, for the managed
 * step only (the shared reader keeps its contract). `differs`: a link, not a
 * regular file, another dev / inode / size / mtime, or other bytes. A failed
 * stat or read: `unverifiable`. r22 (Sol r20 B2): dev / inode / size / mtime
 * compared exactly (`BigIntStats`, ns mtime) against the first read's.
 */
function managedBytesRecheck(file: string, read: ManifestBinding, notFile: ExactFileId | null): { outcome: Recheck; what?: string } {
  let st: fs.BigIntStats;
  try {
    st = nameStat(file);
  } catch {
    return { outcome: 'unverifiable' };
  }
  if (st.isSymbolicLink() || !st.isFile()) return { outcome: 'differs' };
  if (!sameFileId(st, read.exact) || st.size !== read.exact.size || st.mtimeNs !== read.exact.mtimeNs) return { outcome: 'differs' };
  let again: ExactFileId & { sha256: string };
  try {
    // r27 (Sol r25 BLOCKER 1): the first read's admission, again.
    again = readBoundExact(file, notFile);
  } catch (err) {
    if (err instanceof ManagedAdmissionRefused) return { outcome: 'differs', what: GATE_ADMISSION_TEXT[err.refusal] };
    return { outcome: 'unverifiable' };
  }
  return { outcome: sameFileId(again, read.exact) && again.sha256 === read.sha256 ? 'same' : 'differs' };
}

/**
 * #260 r15 (Jarvis 1): what the managed-pin heal launches. A parameter, never
 * an environment variable (an env-selectable binary would be a new authority
 * surface); production callers pass nothing and get the real lookup and
 * runner. Tests pass recording fakes, so no test can reach a host's OpenClaw.
 */
export interface ManagedPinRepairDeps {
  /** The `openclaw` binary to run, or null when there is none. */
  resolveOpenClawBin?: () => string | null;
  /** Run `bin` with `args` (enable and the pinned reinstall). */
  runOpenClaw?: (bin: string, args: string[], options: { env: NodeJS.ProcessEnv; timeout: number }) => SpawnSyncReturns<string>;
}

function defaultResolveOpenClawBin(): string | null {
  try {
    const bin = execSync('which openclaw', { encoding: 'utf-8', timeout: 5000 }).trim();
    return bin && fs.existsSync(bin) ? bin : null;
  } catch {
    return null;
  }
}

function defaultRunOpenClaw(bin: string, args: string[], options: { env: NodeJS.ProcessEnv; timeout: number }): SpawnSyncReturns<string> {
  return spawnSync(bin, args, { encoding: 'utf-8', env: options.env, timeout: options.timeout });
}

/**
 * `no-managed-pins` (PR A r3): a copy is installed, but it is in no managed
 * npm project, or that project has no package.json — there are no managed
 * pins, which is not "not installed".
 */
export type ManagedPinRepairStatus = 'not-installed' | 'no-managed-pins' | 'clean' | 'healed' | 'failed';
export interface ManagedPinRepairResult {
  status: ManagedPinRepairStatus;
  message: string;
}

/**
 * Heal the OpenClaw `EOVERRIDE` trap that silently disables the realtime plugin
 * on `openclaw update` (upstream openclaw/openclaw#91772).
 *
 * OpenClaw pins shared deps in the plugin's generated project manifest's
 * `dependencies` (managed peers) but never advances them, while it re-imports
 * its bundled workspace `overrides` each release. When the two drift to
 * different versions for the same package, npm's `assertRootOverrides` throws
 * and OpenClaw disables the plugin. The heal: strip the drifted dependency pins
 * (OpenClaw's reinstall re-derives them at the override version, so they match),
 * advance the stale `shieldcortex` lib pin to the running version, re-enable the
 * plugin if it was auto-disabled, and reinstall so the manifest recomputes
 * consistently. Validated by hand on a real box; mirrors that exact sequence.
 *
 * Returns a structured result; prints progress so `shieldcortex openclaw repair`
 * reads coherently.
 */
export async function repairOpenClawManagedPins(
  homeArg?: string,
  /** The one bare-spec retry for the whole operation (`openclaw repair` shares one). */
  bareRetryBudget: BareRetryBudget = new BareRetryBudget(),
  launch: ManagedPinRepairDeps = {},
): Promise<ManagedPinRepairResult> {
  const resolveBin = launch.resolveOpenClawBin ?? defaultResolveOpenClawBin;
  const runOpenClaw = launch.runOpenClaw ?? defaultRunOpenClaw;
  const home = homeArg ?? resolveUserHome();
  const pluginId = 'shieldcortex-realtime';

  // PR A r2: judge the same evidence doctor's pin row judges, through the
  // same helper — the managed manifest of the copy OpenClaw SELECTED, read
  // tri-state. r25/r26: no other copy's manifest stands in for an unknown
  // selection, and `projectDir` is the managed project bound from the
  // selected copy in OpenClaw's exact managed layout (managedPinProjectDir),
  // never the disk resolver.
  //
  // PR A r6 (envelope a): the scope is judged FIRST, from the environment
  // this command runs in, by the same resolver doctor's row uses — a moved
  // home (OPENCLAW_HOME, sudo), state folder, profile or config refuses here,
  // before anything is read for a verdict, written or launched.
  const scope = resolveManagedPinScope(home);
  if (scope.state === 'unknown') {
    return { status: 'failed', message: `The managed pins could not be checked, so nothing was changed: ${scope.text}. ${MANAGED_PIN_INSPECT_HINT}` };
  }
  // PR A r7: the homes this command and OpenClaw could use disagree and none
  // of them has OpenClaw — main's "not detected" (doctor says the same).
  if (scope.state === 'absent') {
    return { status: 'not-installed', message: 'OpenClaw not detected; no managed pins to reconcile.' };
  }
  // PR A r5 (Sol B2): the env every OpenClaw child of this phase gets is fixed
  // HERE, before any check: this environment with HOME and OPENCLAW_HOME set
  // to `home`, which the scope check just proved is OpenClaw's default home
  // (and its state-folder / profile / config keys, passed through unchanged,
  // the default ones). The `enable` and install children below are launched
  // with this same object, so they use the config the pre-checks judged.
  // PR A r8 (Sol B1): and the four scope selectors are SET to the values the
  // scope check certified, not passed through or left unset: OpenClaw's CLI
  // fills only ABSENT keys from its dotenv files at startup
  // (dotenv-global-CMTOIwtJ.mjs `loadParsedDotEnvFiles`: a key already in the
  // process env is skipped unless it is an override key, and `loadCliDotEnv`
  // passes none), so no `.env` can move the child's state, config or
  // profile. `default` is no profile everywhere OpenClaw reads it
  // (`normalizeProfileName` :27461–27467, `isNamedProfile` :29070–29073).
  const spawnEnv = openClawChildEnv({
    OPENCLAW_STATE_DIR: path.join(home, '.openclaw'),
    OPENCLAW_CONFIG_PATH: path.join(home, '.openclaw', 'openclaw.json'),
    OPENCLAW_PROFILE: 'default',
  }, home);
  // PR A r9 (Sol B2): and no key that would run the child somewhere other
  // than this host (`OPENCLAW_CONTAINER`, see MANAGED_PIN_ROUTING_KEYS). The
  // scope check above already refused when one is set; this keeps it out of
  // the children whatever happens in between.
  for (const key of MANAGED_PIN_ROUTING_KEYS) delete spawnEnv[key];
  const configLabel = MANAGED_PIN_CONFIG_LABEL;
  // PR A r4/r5: ONE snapshot of that config for every pre-check below — the
  // policy and the managed-pin selection's strict rules (which other commands
  // do not use) both judge it; the verdicts and their wording come from it.
  const pinConfig = readManagedPinConfig(home, scope);
  const policy = realtimePluginPolicyFrom(pinConfig);
  const evidence = readManagedPinReplacementEvidence(home, pinConfig);
  // PR A r13 (Sol r11 SF2): when files appeared beside OpenClaw's state
  // database during its live read, the database may have gained them, so the
  // refusals below say what this step did not touch instead of "nothing was
  // changed".
  const unchanged = evidence.stateTouched
    ? 'the managed manifest and the installer were not touched (OpenClaw\'s state database may have gained side files while it was read)'
    : 'nothing was changed';
  const pinEvidence = readManagedPinEvidence(home, evidence);
  // r25 (Sol r23 B2): the project comes from the admitted evidence (no file
  // read), never from main's disk resolver, whose scan plain-reads the
  // selected copy's package.json.
  const projectDir = managedPinProjectDir(home, evidence);
  const manifest = pinEvidence.manifest;
  // PR A r10 (Sol SHOULD-FIX): the operator's policy excludes the plugin AND
  // some evidence could not be checked (which copy is selected, its project,
  // or its manifest — read or not). Both facts are kept, with the read-only
  // inspection; nothing is changed and no config change is suggested. Judged
  // before the "could not be checked" return below, which would drop the
  // known exclusion.
  if (policy.state === 'excluded' && pinEvidence.read.state === 'unknown') {
    return { status: 'failed', message: `OpenClaw's plugin policy excludes the plugin (${POLICY_EXCLUSION_TEXT[policy.by]}); repair does not override that, so ${unchanged}. Also, ${describeUnmeasuredPins(pinEvidence.read)}. ${MANAGED_PIN_INSPECT_HINT}` };
  }
  // PR A r11 (Opus r9 NIT-1), r12 (Sol r10 SF2): a disabled entry the config
  // states is kept beside every "could not be checked" refusal before the
  // backup, as the exclusion is above — also when a manifest is present only
  // as drift evidence (which copy is selected is unknown).
  const disabledFact = policy.state === 'entry-disabled' ? ' OpenClaw config also disables the plugin.' : '';
  if (!manifest) {
    const read = pinEvidence.read;
    if (read.state === 'absent') {
      // PR A r3/r4 (Sol S3, BLOCKER 3): a config that could not be read is
      // never hidden behind "not installed" (it may name the copy) or "no
      // managed pins".
      const why = describeUnmeasuredPins(read);
      const said = `${why.charAt(0).toUpperCase()}${why.slice(1)}`;
      if (policy.state === 'unknown') {
        return {
          status: 'failed',
          message: read.why === 'not-installed'
            ? `The managed pins could not be checked, so ${unchanged}: no install record or copy was found, but the plugin config, which can name one, was not read (${policy.text}). Check it: \`shieldcortex openclaw status\`. ${MANAGED_PIN_INSPECT_HINT}`
            : `${said}, but could not tell whether the plugin is enabled, so ${unchanged}: ${policy.text}. Check it: \`shieldcortex openclaw status\`. ${MANAGED_PIN_INSPECT_HINT}`,
        };
      }
      if (read.why === 'not-installed') {
        return { status: 'not-installed', message: 'Realtime plugin not installed; no managed pins to reconcile.' };
      }
      return { status: 'no-managed-pins', message: `${said}; nothing to reconcile.` };
    }
    // r12 wording for a manifest that is not the selected project's own
    // regular file (PR A r3, Sol B3: now judged before any verdict).
    // PR A r8 (Sol SF): a refusal for something it could not check advertises
    // no install; it ends with the read-only inspection.
    if (read.state === 'unknown' && read.kind === 'not-plain') {
      // r26 (Sol r24 BLOCKER 1): a second hard link, or the plugin copy's own
      // package.json, is said as such (fixed text), not as "a link".
      const what = read.reason === MANIFEST_NOT_PLAIN_TEXT ? MANIFEST_NOT_PLAIN_REFUSAL : `The managed project's package.json ${read.reason}`;
      return { status: 'failed', message: `${what}, so ${unchanged}.${disabledFact} ${MANAGED_PIN_INSPECT_HINT}` };
    }
    // Unknown is never "not installed": nothing is changed, and doctor says
    // the same ("managed pins could not be checked").
    const configNote = read.state === 'unknown' && read.why === 'selection' && policy.state === 'unknown' ? ` (${policy.text})` : '';
    // r8 (Sol SF): every "could not be checked" ends with the read-only hint.
    return { status: 'failed', message: `The managed pins could not be checked: ${describeUnmeasuredPins(read)}${configNote}, so ${unchanged}.${disabledFact} Check it: \`shieldcortex openclaw status\`, then \`shieldcortex doctor\`. ${MANAGED_PIN_INSPECT_HINT}` };
  }
  // A config that cannot be read says nothing about whether the plugin is
  // enabled: never "clean … the plugin is enabled", never a rewrite.
  if (policy.state === 'unknown') {
    return { status: 'failed', message: `Could not tell whether the plugin is enabled, so ${unchanged}: ${policy.text}. Check it: \`shieldcortex openclaw status\`. ${MANAGED_PIN_INSPECT_HINT}` };
  }
  // PR A r3/r4: the operator's policy keeps the plugin out (global disable,
  // deny, or an allow list without it). OpenClaw's install would add it to the
  // allow list and remove it from deny, so the repair would override that
  // policy. It refuses here — before any backup, manifest write or installer.
  // (r10: an exclusion with any unknown evidence was answered above. r25,
  // Sol r23 B2: a manifest here is always the selected or dangling-record
  // project's own — no stand-in is read for an unknown selection.)
  if (policy.state === 'excluded') {
    return { status: 'failed', message: `OpenClaw's plugin policy excludes the plugin (${POLICY_EXCLUSION_TEXT[policy.by]}); repair does not override that, so ${unchanged}. Change ${configLabel} if the plugin should load, then run \`shieldcortex doctor\`.` };
  }

  const risks = findEoverrideRiskPins(manifest);
  // Strip-set: every managed peer co-present in overrides (latent EOVERRIDE),
  // not just the currently-mismatched ones. OpenClaw refreshes the override
  // from its bundled workspace mid-install while preserving the stale dep pin,
  // so a manifest that looks clean at rest still throws EOVERRIDE on reinstall
  // (edith, 2026-06-14). Stripping the co-present dep pin lets the reinstall
  // re-derive it at the current override version.
  const latentPins = findLatentEoverridePins(manifest);
  const disabled = policy.state === 'entry-disabled';
  const selfVersion = readSelfVersion();
  const pin = exactPluginPin(selfVersion);
  const installCommand = realtimePluginInstallCommand(pin);
  const deps = (typeof manifest.dependencies === 'object' && manifest.dependencies
    ? manifest.dependencies
    : {}) as Record<string, unknown>;
  const staleShieldcortex =
    typeof deps.shieldcortex === 'string' && !!selfVersion && deps.shieldcortex !== selfVersion;

  if (risks.length === 0 && !disabled && !staleShieldcortex) {
    // PR A r24 (TARS design, Sol r22 B1/B2): `clean` certifies the selected
    // copy — only one whose metadata equals this CLI's own plugin exactly.
    const certification = managedSelectionCertification(evidence.selected);
    if (!certification.exact) {
      return { status: 'failed', message: `The managed pins could not be checked: ${certification.why}, so ${unchanged}. ${MANAGED_PIN_INSPECT_HINT}` };
    }
    // "enabled" only on positive registration (PR A r3, Sol B1), from the
    // same snapshot as every check above (r4).
    const enabledText = policy.state === 'enabled'
      ? 'the plugin is enabled in OpenClaw config'
      : 'OpenClaw config does not disable the plugin';
    return { status: 'clean', message: `Realtime plugin pins are consistent and ${enabledText}. Nothing to reconcile.` };
  }

  // #1109 review: the heal ends in a forced reinstall. Without an exact pin
  // there is nothing safe to install, and a linked or newer plugin is not
  // ours to replace — refuse before the manifest is touched.
  // PR A r8 (Sol SF): checked in this order, but never an (unpinned) install
  // suggestion: what could not be checked, then the read-only inspection.
  if (!pin) {
    return { status: 'failed', message: `Could not read this CLI's exact version, so which build to install is unknown and ${unchanged}.${disabledFact} ${MANAGED_PIN_INSPECT_HINT}` };
  }
  const keep = assessRealtimeReplacement(evidence, pin);
  if (!keep.replace) {
    // PR A r7 (Sol SF2): with which copy OpenClaw selected unknown, the
    // refusal's advice is the read-only inspection alone — never the forced
    // replacement it could not verify. r8: nor for any other unknown.
    if (evidence.selected.state === 'unknown' || keep.why === 'unknown') {
      return { status: 'failed', message: `Realtime plugin ${keep.summary}; ${unchanged}.${disabledFact} ${MANAGED_PIN_INSPECT_HINT}` };
    }
    return { status: 'failed', message: `Realtime plugin ${keep.summary}; ${unchanged}. To replace it with v${pin}: \`${installCommand}\`.` };
  }
  // r25 (Sol r23 B1): the pin is compared with the selected copy's version
  // TEXT; the same semver value written differently (`+local.1`) is an
  // observed contradiction, not "the same version" — nothing is replaced.
  const pinConflict = managedPinTextConflict(evidence.selected, pin);
  if (pinConflict) {
    return { status: 'failed', message: `Realtime plugin left alone — ${pinConflict}; ${unchanged}.${disabledFact} ${MANAGED_PIN_INSPECT_HINT}` };
  }
  // #260 r11 (Sol): the manifest rewritten below must be the one of the copy
  // the preflight just verified — so compare real paths, and refuse on any
  // doubt. r25 (Sol r23 B2): `projectDir` now comes from that same evidence
  // (managedPinProjectDir), not main's disk resolver.
  // r12 (Sol): the FILE is bound too (a package.json link into another
  // project passed the folder check), by the same check doctor's advice uses.
  // r22 (Sol r20 SF1): the first bind is three-state — "not a plain file"
  // only when observed; a file that could not be inspected is a doubt.
  const target = managedManifestTargetBound(home, evidence, projectDir);
  // r15: refusing to write a project no install record names is an OWNER
  // DECISION (writing one would be the r11 fail-open); the door it prints
  // names the pins to remove by hand, because the reinstall keeps them.
  if (!target.ok && target.why === 'no-record' && projectDir) {
    return { status: 'failed', message: noRecordPinDoor(home, projectDir, manifest, selfVersion) };
  }
  if (!target.ok) {
    const why = target.why === 'folders-disagree'
      ? 'The plugin folders disagree: the managed project this repair would rewrite is not the one holding the copy OpenClaw selected'
      : target.why === 'folders-unverifiable'
        ? 'This repair could not verify the plugin folder: whether the managed project it would rewrite is the one holding the copy OpenClaw selected could not be confirmed (a folder could not be resolved)'
      : target.why === 'manifest-unverifiable'
        ? MANIFEST_UNVERIFIABLE_REFUSAL
        : MANIFEST_NOT_PLAIN_REFUSAL;
    // r8 (Sol SF): the target could not be bound — no install suggestion.
    return { status: 'failed', message: `${why}, so ${unchanged}.${disabledFact} ${MANAGED_PIN_INSPECT_HINT}` };
  }

  // PR A r18 (TARS design; Sol r16 B1/SHOULD-FIX, extending r17's launch
  // gate): ONE gate for EVERY side effect of this step — the backup write,
  // the manifest rewrite (before the rename commits it), `plugins enable`,
  // the forced install and the shared launcher's bare-spec retry (through
  // this step's own launch callback; the shared launcher is unchanged). It
  // judges again, from fresh reads and in this order: (1) the scope; (2) the
  // config; (3) the policy and exclusion; (4) which copy the index selects
  // and whether it is linked, against the originals; (5) the replacement
  // decision; (6) the target — the same project folder and file, still a
  // regular file — and the byte chain for the phase:
  //  - before the backup and before the rename: exactly the bytes AND the
  //    file identity of the preflight's first no-follow read (`original`,
  //    never re-derived by reserialising);
  //  - after the rename: exactly the bytes this repair wrote.
  // Null when all still hold, else what failed: `evidence` (1–5), `target`
  // or `bytes`, with a fixed, path-free reason. A disabled entry is expected
  // to change (the enable), so only an unknown or an exclusion refuses on
  // policy.
  const original = pinEvidence.binding;
  if (!original) {
    // Unreachable (r25, Sol r23 B2: every manifest here is the selected or
    // dangling-record project's own, read with its binding); kept fail-closed.
    return { status: 'failed', message: `The managed pins could not be checked: the manifest analysed is not the one this repair would rewrite, so ${unchanged}.${disabledFact} ${MANAGED_PIN_INSPECT_HINT}` };
  }
  type GatePhase = 'before-backup' | 'before-stage' | 'before-rename' | 'after-rename';
  // r21 (TARS B): `target`, `rebind` and `bytes` carry the re-check's
  // outcome — `differs` (observed) or `unverifiable` (could not re-verify) —
  // and the message says exactly that.
  // r22 (Sol r20 SF1): so does `evidence` — the refusal's lead says "no
  // longer holds" only for an observed difference, "could not re-verify"
  // for doubt.
  type GateDoubt = { kind: 'evidence' | 'target' | 'rebind' | 'bytes'; outcome: 'differs' | 'unverifiable'; why: string; what?: string };
  let writtenSha256: string | null = null;
  // r19 (Sol r17 SF1 / Opus r17 SHOULD-FIX): whether any read of OpenClaw's
  // state database by this step (the preflight's, or a gate's) saw side files
  // appear beside it. Sticky: every later refusal says so.
  let stateTouched = !!evidence.stateTouched;
  // r20 (Sol r18 SF2): the policy the latest gate sampled (null when that
  // gate stopped before reading it), so a refusal states the disabled entry
  // from current evidence, not the preflight's.
  let gatePolicy: RealtimePluginPolicy | null = null;
  const sideEffectGate = (phase: GatePhase): GateDoubt | null => {
    const doubt = (why: string): GateDoubt => ({ kind: 'evidence', outcome: 'unverifiable', why });
    const observed = (why: string): GateDoubt => ({ kind: 'evidence', outcome: 'differs', why });
    gatePolicy = null;
    const scopeNow = resolveManagedPinScope(home);
    if (scopeNow.state !== 'ok') return scopeNow.state === 'unknown' ? doubt(scopeNow.text) : observed('OpenClaw is no longer detected for this home');
    const configNow = readManagedPinConfig(home, scopeNow);
    const policyNow = realtimePluginPolicyFrom(configNow);
    gatePolicy = policyNow;
    if (policyNow.state === 'unknown') return doubt(`OpenClaw config could not be checked (${policyNow.text})`);
    if (policyNow.state === 'excluded') return observed(`OpenClaw's plugin policy now excludes the plugin (${POLICY_EXCLUSION_TEXT[policyNow.by]}); repair does not override that`);
    const evidenceNow = readManagedPinReplacementEvidence(home, configNow);
    if (evidenceNow.stateTouched) stateTouched = true;
    // r23 (Opus r21 NIT-2): a selected copy now observed to be a different
    // plugin, or not the single-entry layout, is an observed change, not doubt.
    if (evidenceNow.selected.state === 'unknown') {
      // r25 (Sol r23 B1): a record whose version text now differs from the
      // copy is observed too, with its own lead.
      const kind = managedSelectionContradictionKind(evidenceNow.selected);
      return kind === 'copy'
        ? observed(`the copy OpenClaw selects is no longer this plugin as it ships (${evidenceNow.selected.why})`)
        : kind === 'record'
          ? observed(`OpenClaw's install record now contradicts the copy it selects (${evidenceNow.selected.why})`)
          : doubt(`could not tell which copy OpenClaw selects (${evidenceNow.selected.why})`);
    }
    if (JSON.stringify(evidenceNow.selected) !== JSON.stringify(evidence.selected)) return observed('OpenClaw\'s install index no longer selects the copy checked before');
    if (JSON.stringify(evidenceNow.linked) !== JSON.stringify(evidence.linked)) return observed('whether the selected copy is a linked install is no longer what was checked before');
    if (!assessRealtimeReplacement(evidenceNow, pin).replace) return observed('the selected copy is no longer one this repair may replace');
    // r25 (Sol r23 B1): the pin against the version TEXT, at every gate.
    const pinConflictNow = managedPinTextConflict(evidenceNow.selected, pin);
    if (pinConflictNow) return observed(pinConflictNow);
    // r20 (Sol r18 SF2): the target refusal names what was observed. "Moved,
    // removed or replaced" only when the bound folder or its package.json was
    // seen to change; otherwise the project could not be bound again, and the
    // refusal says why: the selected copy now confirms no managed project
    // (observed), a different one, or one that could not be re-verified. r25 (Sol r23 B2):
    // that project comes from the fresh admitted evidence, not the resolver.
    // r21 (TARS B): each target and byte re-check is three-state; a read
    // error is "could not be re-verified", never an observed move or edit.
    const rewrote = phase === 'after-rename' ? 'rewrote' : 'would rewrite';
    const held = managedTargetRecheck(target);
    if (held.outcome !== 'same') {
      return { kind: 'target', outcome: held.outcome, what: held.what, why: `the managed project this repair ${rewrote} ${held.outcome === 'differs' ? `changed (${held.what})` : `could not be re-verified (${held.what})`}` };
    }
    // r26 (Sol r24 SHOULD-FIX 1): three answers — found, observed none, or
    // could not be re-verified (a realpath error is never "confirms none").
    const bindingNow = managedPinProjectBinding(home, evidenceNow);
    if (bindingNow.state === 'unknown') return { kind: 'rebind', outcome: 'unverifiable', why: `it could not re-verify the managed project of the copy OpenClaw selects: ${bindingNow.reason}` };
    const projectNow = bindingNow.state === 'project' ? bindingNow.dir : null;
    const targetNow = managedManifestTargetBound(home, evidenceNow, projectNow);
    if (!targetNow.ok && (targetNow.why === 'manifest-not-plain-file' || targetNow.why === 'manifest-unverifiable') && projectNow) {
      const file = managedTargetFileRecheck(projectNow, target.manifestPath);
      const outcome = file.outcome === 'differs' ? 'differs' : 'unverifiable';
      return { kind: 'target', outcome, what: file.what, why: `the managed project this repair ${rewrote} ${outcome === 'differs' ? `changed (${file.what})` : `could not be re-verified (${file.what})`}` };
    }
    if (!targetNow.ok || targetNow.projectDir !== target.projectDir || targetNow.manifestPath !== target.manifestPath) {
      let named: string | null = null;
      let resolved = true;
      try { named = projectNow ? fs.realpathSync(projectNow) : null; } catch { resolved = false; }
      // r26 (Sol r24 SHOULD-FIX 1): a binding that could not be re-verified
      // returned above, so no project here was OBSERVED (the copy's real path
      // is now outside the managed projects folder): an observed change.
      if (!projectNow) return { kind: 'rebind', outcome: 'differs', why: 'the copy OpenClaw selects now confirms no managed project' };
      if (resolved && named !== null && named !== target.projectDir) return { kind: 'rebind', outcome: 'differs', why: 'the copy OpenClaw selects is now in a different managed project' };
      return { kind: 'rebind', outcome: 'unverifiable', why: 'the project it names could not be re-verified as the one holding the copy OpenClaw selects' };
    }
    // r27 (Sol r25 BLOCKER 1): the project manifest is admitted at every gate
    // by the preflight's own predicate, against the copy package.json THIS
    // gate's fresh selection admitted (a selected copy the managed reader did
    // not admit is doubt; a dangling record has no copy file).
    const copyIdNow = managedSelectedCopyPackageId(evidenceNow.selected);
    if (evidenceNow.selected.state === 'selected' && !copyIdNow) return doubt('the copy OpenClaw selects was not admitted again, so its package.json could not be told apart from the managed project\'s');
    if (phase !== 'after-rename') {
      const bytes = managedBytesRecheck(target.manifestPath, original, copyIdNow);
      if (bytes.outcome === 'differs') return { kind: 'bytes', outcome: 'differs', what: bytes.what, why: bytes.what ? `the managed project's package.json was not admitted again (${bytes.what})` : 'the managed project\'s package.json is no longer exactly what this repair read' };
      if (bytes.outcome === 'unverifiable') return { kind: 'bytes', outcome: 'unverifiable', why: 'the managed project\'s package.json could not be re-verified (it could not be read again)' };
      return null;
    }
    let shaNow: string;
    try {
      shaNow = readBoundExact(target.manifestPath, copyIdNow).sha256;
    } catch (err) {
      if (err instanceof ManagedAdmissionRefused) {
        const what = GATE_ADMISSION_TEXT[err.refusal];
        return { kind: 'bytes', outcome: 'differs', what, why: `the managed project's package.json was not admitted again (${what})` };
      }
      return { kind: 'bytes', outcome: 'unverifiable', why: 'the managed project\'s package.json could not be re-verified (it could not be read again)' };
    }
    if (writtenSha256 === null || shaNow !== writtenSha256) return { kind: 'bytes', outcome: 'differs', why: 'the managed project\'s package.json is no longer exactly what this repair wrote' };
    return null;
  };

  // Pre-gate progress is command-free (r18, Sol r16 SHOULD-FIX): the install
  // command is printed only after the gate for that launch passed.
  console.log('Reconciling OpenClaw managed plugin pins (EOVERRIDE guard):');
  if (risks.length) console.log(`  - version-drifted now: ${risks.map((r) => `${r.name} (${r.dependencyVersion}→${r.overrideVersion})`).join(', ')}`);
  if (latentPins.length) console.log(`  - stripping override-shadowed peer pin(s): ${latentPins.join(', ')} (re-derived at the current override on reinstall)`);
  if (staleShieldcortex) console.log(`  - stale shieldcortex lib pin: ${String(deps.shieldcortex)} → ${selfVersion}`);
  // r21 (Sol r19 N2): what was observed, not a cause it cannot prove.
  if (disabled) console.log('  - the plugin\'s entry is disabled in config (`enabled: false`)');

  // 1. Backup the project manifest before touching it. r12: every write here
  //    creates a NEW file inside the verified folder (exclusive create, so
  //    never through an existing name or link), and the manifest is replaced
  //    by rename — which replaces the directory entry and never follows a link
  //    at it. Any doubt or error refuses; there is no fallback to a direct
  //    write. r18: the gate runs before each write.
  const manifestPath = target.manifestPath;
  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  const backupPath = `${manifestPath}.repair-backup-${ts}`;
  // PR A r13 (Sol r11 NIT): the late refusals keep the disabled fact and the
  // read-only native hint the earlier refusals carry.
  // r20 (Sol r18 SF2): the disabled entry as the latest gate saw it — "is
  // disabled" only when that fresh sample still says so; otherwise it is
  // reported as how this repair started.
  // r21 (Sol r19 N2): the same fact on the missing-binary return and the
  // after-rename gate refusal.
  // r22 (Sol r20 SF3): the latest gate sample first — an entry disabled
  // after this repair started is reported too.
  // r23 (Sol r21 SF3): "it was enabled when this repair started" only when
  // the preflight positively observed it enabled; from `not-registered` (or
  // any other start) only the fresh disable is reported.
  const disabledNow = (): string => (gatePolicy?.state === 'entry-disabled'
    ? disabled
      ? ' OpenClaw config also disables the plugin.'
      : policy.state === 'enabled'
        ? ' OpenClaw config now disables the plugin (it was enabled when this repair started).'
        : ' OpenClaw config now disables the plugin.'
    : disabled
      ? ' OpenClaw config disabled the plugin when this repair started.'
      : '');
  const lateFacts = (): string => `${disabledNow()} ${MANAGED_PIN_INSPECT_HINT}`;
  // r21 (TARS B, Sol r19 SF1): after the read-back the backup is reported as
  // where it was written and that this step did not remove it — never as a
  // file that is there now.
  const backupWritten = (): string => `written to ${backupPath} (this step did not remove it)`;
  // r19 (Sol r17 SF1): the preflight's wording for "nothing was changed"
  // once a state read saw side files appear (:2844), and the sentence later
  // phases add to their own facts.
  const nothingChanged = (): string => (stateTouched
    ? 'the managed manifest and the installer were not touched (OpenClaw\'s state database may have gained side files while it was read)'
    : 'nothing was changed');
  const sideFilesNote = (): string => (stateTouched ? ' OpenClaw\'s state database may have gained side files while it was read.' : '');
  // r18: a pre-write gate refusal, by phase. Before the backup nothing was
  // changed; after it (before staging, or before the rename) the backup is
  // kept and named and the manifest was not rewritten (r14, Sol r12 NIT).
  // Inspection only. r19: `staged` — the staged replacement is not the file
  // this run wrote.
  // r21 (TARS B): what the held-descriptor cleanup of the staged file did.
  const stagedCleanupNote = (c: CleanupOutcome | null): string => (c === null
    ? ''
    : c === 'removed'
      ? ' The staged file this repair created was removed.'
      : ` The staged file this repair created at ${tmp} could not be verified or removed; it may remain.`);
  const refuseBeforeWrite = (
    phase: 'before-backup' | 'before-stage' | 'before-rename',
    d: GateDoubt | { kind: 'staged-differs' | 'staged-unverified'; why: string },
    stagedCleanup: CleanupOutcome | null = null,
  ): ManagedPinRepairResult => {
    const backedUp = phase !== 'before-backup';
    const facts = `${stagedCleanupNote(stagedCleanup)}${sideFilesNote()}${lateFacts()}`;
    const kept = `the manifest was not rewritten. A safety backup of the contents read earlier was ${backupWritten()}.`;
    const tail = (): string => `${backedUp ? kept : `${nothingChanged()}.`} Check it again: \`shieldcortex doctor\`.${backedUp ? facts : lateFacts()}`;
    if (d.kind === 'staged-differs') {
      return { status: 'failed', message: `The staged replacement of the managed project's package.json is not the file this repair wrote (it was replaced or changed), so ${tail()}` };
    }
    if (d.kind === 'staged-unverified') {
      return { status: 'failed', message: `The staged replacement of the managed project's package.json could not be verified as the file this repair wrote, so ${tail()}` };
    }
    if (d.kind === 'rebind') {
      return { status: 'failed', message: `This repair could not rebind the managed project (${d.why}), so ${tail()}` };
    }
    if (d.kind === 'target') {
      return { status: 'failed', message: d.outcome === 'differs'
        ? `The managed project changed while this repair was running (${d.what ?? ''}), so ${tail()}`
        : `The managed project could not be re-verified while this repair was running (${d.what ?? ''}), so ${tail()}` };
    }
    if (d.kind === 'bytes') {
      return { status: 'failed', message: d.outcome === 'differs'
        ? `The managed project's package.json changed while this repair was running${d.what ? ` (${d.what})` : ''}; ${tail()}`
        : `The managed project's package.json could not be re-verified while this repair was running (it could not be read again); ${tail()}` };
    }
    const lead = 'outcome' in d && d.outcome === 'differs' ? 'What this repair checked before it no longer holds' : 'This repair could not re-verify what it checked before';
    return { status: 'failed', message: `${lead}, so ${backedUp ? 'the manifest was not rewritten' : nothingChanged()}: ${d.why}.${backedUp ? ` A safety backup of the contents read earlier was ${backupWritten()}.${stagedCleanupNote(stagedCleanup)}${sideFilesNote()}` : ''}${lateFacts()}` };
  };
  const beforeBackup = sideEffectGate('before-backup');
  if (beforeBackup) return refuseBeforeWrite('before-backup', beforeBackup);
  // r13 (Sol) → r18 (Sol r16 B1): what is rewritten derives from exactly the
  // bytes the preflight judged (its first no-follow read), and the gate just
  // proved the file still holds them; the backup IS those bytes.
  let work: Record<string, unknown>;
  try {
    work = JSON.parse(original.text) as Record<string, unknown>;
  } catch {
    // r21: unreachable (the preflight parsed these very bytes); a doubt, not an observed edit.
    return refuseBeforeWrite('before-backup', { kind: 'evidence', outcome: 'unverifiable', why: 'the manifest read earlier could not be parsed again' });
  }
  const workDeps = (typeof work.dependencies === 'object' && work.dependencies
    ? work.dependencies
    : {}) as Record<string, unknown>;
  // 2. Strip co-present (latent) pins from deps AND managedPeerDependencies so
  //    the reinstall re-derives them at the CURRENT override version, then
  //    advance the stale shieldcortex lib pin. `workDeps` is the same object the
  //    strip mutates in place; shieldcortex is never override-shadowed so it
  //    survives the strip. r28 (Sol r26 NIT): done BEFORE the backup, so the
  //    replacement's exact bytes are known first.
  stripManagedPinsFromManifest(work, latentPins);
  if (staleShieldcortex && selfVersion) workDeps.shieldcortex = selfVersion;
  work.dependencies = workDeps;
  // r17: the exact bytes written, kept in memory; after the rename the gate
  // requires the manifest to still hold them before every child.
  const writtenText = JSON.stringify(work, null, 2) + '\n';
  // r28 (Sol r26 NIT): a compact original can expand past the cap when
  // formatted; every later admission of the staged file and the rewritten
  // manifest would refuse it, so refuse here — before the backup is written.
  if (Buffer.byteLength(writtenText, 'utf-8') > MANAGED_FILE_MAX_BYTES) {
    return { status: 'failed', message: `The managed project's package.json would be larger than 256 KiB once rewritten (the most this repair reads back and verifies), so ${nothingChanged()}.${lateFacts()}` };
  }
  writtenSha256 = createHash('sha256').update(writtenText, 'utf-8').digest('hex');
  // Mode and owner from the bound read's own descriptor (r15, Jarvis 2).
  const mode = original.mode & 0o777;
  const owner = { uid: original.uid, gid: original.gid };
  // r21 (TARS A): the backup's creating descriptor is held through the
  // read-back. Only a create that failed while writing, with that descriptor
  // still held, may remove it; once it is written and read back (or the
  // read-back fails) this step never removes it.
  let backupHeld: HeldFile;
  try {
    backupHeld = createHeld(backupPath, original.bytes, mode, owner);
  } catch (err) {
    // r20 → r21 (TARS B): only what is guaranteed, and the cleanup as it was.
    const msg = err instanceof Error ? err.message : String(err);
    const note = !(err instanceof ExclusiveCreateFailure)
      ? ''
      : err.cleanup === 'removed'
        ? ' The partial backup file this repair created was removed.'
        : ` The backup file this repair created at ${backupPath} could not be verified or removed; it may remain (it may be a partial backup).`;
    return { status: 'failed', message: `Could not write a safety backup of the project manifest (${msg}); no managed rewrite and no child ran.${note}${sideFilesNote()}${lateFacts()}` };
  }
  // r18: the backup must read back as exactly the original bytes. r21: and
  // as the file this run created (the held descriptor's dev + inode).
  // r22 (Sol r20 SF2/B2): the outcome says which was observed — another
  // file (exact identity), other bytes, or no read at all.
  let readBack: 'same' | 'identity-differs' | 'bytes-differ' | 'unverifiable';
  try {
    // r27: the same admission predicate; a refusal is "could not be read back".
    const again = readBoundExact(backupPath, managedSelectedCopyPackageId(evidence.selected));
    readBack = !sameFileId(again, backupHeld) ? 'identity-differs' : again.sha256 !== original.sha256 ? 'bytes-differ' : 'same';
  } catch {
    readBack = 'unverifiable';
  }
  // Closed after the read-back; nothing removes the backup from here on.
  let backupCloseFailed = false;
  backupHeld.closed = true;
  try { fs.closeSync(backupHeld.fd); } catch { backupCloseFailed = true; }
  if (readBack !== 'same') {
    const seen = readBack === 'identity-differs'
      ? 'it read back as a different file from the one this repair created'
      : readBack === 'bytes-differ'
        ? 'it did not read back as the bytes read earlier'
        : 'it could not be read back';
    return { status: 'failed', message: `The safety backup written to ${backupPath} could not be verified (${seen}), so the manifest was not rewritten and no child ran; this step did not remove it.${sideFilesNote()}${lateFacts()}` };
  }
  if (backupCloseFailed) {
    return { status: 'failed', message: `The safety backup could not be finished (closing it failed), so the manifest was not rewritten and no child ran. It was ${backupWritten()}.${sideFilesNote()}${lateFacts()}` };
  }
  // r19 (Opus r17 NIT-2): the shared home-relative display (symlink-safe).
  console.log(`  - safety backup: ${homeRelativePath(home, backupPath)}`);

  // (Step 2, the strip and the replacement bytes, ran before the backup: r28.)
  const tmp = path.join(target.projectDir, `.package.json.repair-${process.pid}-${randomBytes(6).toString('hex')}.tmp`);
  // r19 (Sol r17 B1): staging is a side effect in the live project too —
  // the full gate runs before the staged file is created.
  const beforeStage = sideEffectGate('before-stage');
  if (beforeStage) return refuseBeforeWrite('before-stage', beforeStage);
  // r21 (TARS A, Sol r19 B1): the staged file's creating descriptor is held
  // for its whole life here — the gate, the staged-file check, the rename
  // decision and any cleanup — and closed only after the last of them.
  // Cleanup removes the name only through `removeHeld` (the name's lstat
  // equals fstat of the held descriptor, a regular file); never after a close.
  let stagedHeld: HeldFile | null = null;
  const cleanupStage = (): CleanupOutcome => {
    if (!stagedHeld) return 'not-removed-unverified';
    const outcome = removeHeld(tmp, stagedHeld);
    closeHeld(stagedHeld);
    return outcome;
  };
  try {
    stagedHeld = createHeld(tmp, writtenText, mode, owner);
    const beforeRename = sideEffectGate('before-rename');
    if (beforeRename) return refuseBeforeWrite('before-rename', beforeRename, cleanupStage());
    // The file about to be committed is the one this run staged: the name's
    // lstat is the held descriptor's file (dev + inode, regular), and a bound
    // read of it is that same file holding exactly the bytes written.
    // r21 (TARS B): `differs` only for an observed mismatch; any error, or a
    // doubt about the held descriptor itself, is `unverifiable`.
    // r22 (Sol r20 B2): every identity here is exact (`BigIntStats`).
    let stagedVerdict: Recheck;
    try {
      const mine = fdId(stagedHeld.fd);
      const named = nameStat(tmp);
      if (!sameFileId(mine, stagedHeld)) {
        stagedVerdict = 'unverifiable';
      } else if (named.isSymbolicLink() || !named.isFile() || !sameFileId(named, mine)) {
        stagedVerdict = 'differs';
      } else {
        // r27: the same admission predicate (one link, capped, not the copy's file).
        const read = readBoundExact(tmp, managedSelectedCopyPackageId(evidence.selected));
        stagedVerdict = sameFileId(read, mine) && read.sha256 === writtenSha256 ? 'same' : 'differs';
      }
    } catch (err) {
      stagedVerdict = err instanceof ManagedAdmissionRefused ? 'differs' : 'unverifiable';
    }
    if (stagedVerdict !== 'same') {
      return refuseBeforeWrite('before-rename', { kind: stagedVerdict === 'differs' ? 'staged-differs' : 'staged-unverified', why: '' }, cleanupStage());
    }
    fs.renameSync(tmp, manifestPath);
    // Renamed: no decision about the staged name remains. r22 (Sol r20 SF2):
    // a failed close is reported, and no removal is attempted.
    if (!closeHeld(stagedHeld)) console.log('  - the rename completed; closing the staged file failed (no removal attempted)');
  } catch (err) {
    // A create that failed while writing did its own held cleanup; any later
    // error (the rename) is cleaned up here with the descriptor still held.
    // A failed open created nothing.
    const cleanup: CleanupOutcome | null = err instanceof ExclusiveCreateFailure
      ? err.cleanup
      : stagedHeld && !stagedHeld.closed
        ? cleanupStage()
        : stagedHeld
          ? 'not-removed-unverified'
          : null;
    const msg = err instanceof Error ? err.message : String(err);
    return { status: 'failed', message: `Could not write the project manifest (${msg}); the manifest was not rewritten and no child ran. A safety backup of the contents read earlier was ${backupWritten()}.${stagedCleanupNote(cleanup)}${sideFilesNote()}${lateFacts()}` };
  }

  // 3. Resolve the openclaw binary.
  const openclawBin = resolveBin();
  if (!openclawBin) {
    // r19 (Sol r17 SF2 / Opus r17 NIT-1): no gate can run without the
    // binary, so no install or restart is prescribed — inspection only.
    return { status: 'failed', message: `Manifest reconciled, but \`openclaw\` is not on PATH to reinstall, so the reinstall did not run and nothing was checked again. Files were changed by this run (the managed manifest was rewritten); the manifest backup was ${backupWritten()}.${sideFilesNote()}${disabledNow()} Once \`openclaw\` is on PATH: ${MANAGED_PIN_INSPECT_HINT}` };
  }
  // `spawnEnv` was fixed before the pre-checks (r5); every child below uses it.

  // 4. Re-enable if it was auto-disabled. PR A (F5): its result is kept — a
  //    failed enable is never reported as "re-enabled" (checked at the end,
  //    after the reinstall, together with a fresh read of the config).
  // r17: what this run has already changed, for an after-rename gate refusal
  // (the backup is kept; inspection only; no further child runs).
  let enableRan = false;
  let firstInstallRan = false;
  let enableFailed: string | null = null;
  // r21 (Sol r19 N2): a child that could not start was attempted, not run.
  // r22 (Sol r20 SF3): one that started and timed out may have made changes.
  let enableNotStarted = false;
  let enableTimedOut = false;
  // r23 (Sol r21 SF2 / Opus r21 SF-2): launch evidence is a positive pid. A
  // child that started and was then stopped for another error (ENOBUFS: its
  // output passed the buffer limit) may have made changes too.
  let enableStopped: string | null = null;
  const enableStartedText = (): string => (enableTimedOut
    ? 'started and timed out (it may have made changes)'
    : `started and was stopped (${enableStopped}); it may have made changes`);
  const refuseAfterRename = (blocked: string, d: GateDoubt): ManagedPinRepairResult => {
    // r22 (Sol r20 SF1): "no longer holds" only for an observed difference.
    const checked = d.outcome === 'differs' ? 'what this repair checked before it no longer holds' : 'this repair could not re-verify what it checked before';
    const done = ['the managed manifest was rewritten'];
    // r18 (Opus r16 NIT-2): a failed enable keeps its outcome.
    if (enableRan) {
      done.push(enableNotStarted
        ? 'the enable was attempted (it could not start)'
        : enableTimedOut || enableStopped !== null
          ? `the enable ${enableStartedText()}`
          : enableFailed !== null ? `the enable ran and failed (${enableFailed})` : 'the enable ran');
    }
    if (firstInstallRan) done.push('the first install attempt ran');
    const doneText = done.length === 1 ? done[0] : `${done.slice(0, -1).join(', ')} and ${done[done.length - 1]}`;
    const lead = firstInstallRan
      ? `The first install attempt ran (OpenClaw refused its \`npm:\` source), but ${checked}, so ${blocked} did not run`
      : enableRan
        ? `\`openclaw plugins enable ${pluginId}\` ${enableNotStarted ? 'was attempted (it could not start)' : enableTimedOut || enableStopped !== null ? enableStartedText() : 'ran'}, but ${checked}, so ${blocked} did not run`
        : `${checked[0].toUpperCase()}${checked.slice(1)}, so ${blocked} did not run`;
    const why = d.kind === 'rebind' ? `this repair could not rebind the managed project (${d.why})` : d.why;
    return { status: 'failed', message: `${lead}: ${why}. Files were changed by this run (${doneText}); the manifest backup was ${backupWritten()}.${sideFilesNote()}${disabledNow()} ${MANAGED_PIN_INSPECT_HINT}` };
  };
  if (disabled) {
    const d = sideEffectGate('after-rename');
    if (d) return refuseAfterRename(`\`openclaw plugins enable ${pluginId}\` and the reinstall`, d);
    enableRan = true;
    const enabled = runOpenClaw(openclawBin, ['plugins', 'enable', pluginId], { env: spawnEnv, timeout: 30000 });
    if (enabled.status !== 0) {
      // Fixed text only: the child's output can carry host text.
      // r22 (Sol r20 SF3): the shared classifier — a timeout is a child that
      // started; only a spawn error without a timeout could not start.
      // r23 (Sol r21 SF2): "could not start" only without a pid (spawn
      // ENOENT / EACCES); a pid with another error started and was stopped.
      const outcome = spawnOutcome(enabled);
      const started = typeof enabled.pid === 'number' && enabled.pid > 0;
      enableTimedOut = outcome.timedOut === true;
      enableNotStarted = !!enabled.error && !enableTimedOut && !started;
      if (enabled.error && !enableTimedOut && started) {
        enableStopped = (enabled.error as NodeJS.ErrnoException).code === 'ENOBUFS' ? 'output limit' : 'an error';
      }
      enableFailed = enableNotStarted
        ? 'it could not be run'
        : enableTimedOut
          ? 'it started and timed out; it may have made changes'
          : enableStopped !== null
            ? `it started and was stopped (${enableStopped}); it may have made changes`
            : outcome.signal ? `stopped by ${outcome.signal}` : `exit ${String(outcome.exitCode)}`;
    }
    // r16 (Sol r14 SF1) → r17: the enable child reads fresh metadata and can
    // write the config (an operator can edit it meanwhile too); the gate
    // below judges everything again before the forced install.
  }

  // 5. Reinstall so OpenClaw recomputes a consistent manifest (re-derives the
  //    stripped pins at the override version — no more drift).
  //    r17: every install child — the first one and the shared launcher's one
  //    bare-spec retry — goes through the gate first. A refusal returns a
  //    marker in place of a child result: on the first launch it counts as
  //    success to the shared launcher (so no retry is considered), on the
  //    retry it is the result. Either way no child runs after it.
  //    r18: the install command is printed only once its gate passed.
  const gate: { doubt: GateDoubt | null } = { doubt: null };
  const gatedResult = { status: 0, stdout: '', stderr: '', signal: null } as unknown as SpawnSyncReturns<string>;
  const { result: reinstall, args: ranArgs } = runWithNpmSourceFallbackSync(
    realtimePluginInstallArgs(pin),
    (args) => {
      const d = sideEffectGate('after-rename');
      if (d) {
        gate.doubt = d;
        return gatedResult;
      }
      if (!firstInstallRan) console.log(`  - reinstalling: ${installCommand}`);
      const r = runOpenClaw(openclawBin, args, { env: spawnEnv, timeout: 180000 });
      firstInstallRan = true;
      return r;
    },
    (r) => (r === gatedResult || r.status === 0 ? null : spawnOutcome(r)),
    bareRetryBudget,
  );
  if (gate.doubt !== null) {
    return refuseAfterRename(firstInstallRan ? 'the retry with the bare package name' : 'the reinstall', gate.doubt);
  }
  if (reinstall.status !== 0) {
    const out = `${reinstall.stderr ?? ''}${reinstall.stdout ?? ''}`.trim().split('\n').slice(-4).join('\n');
    return { status: 'failed', message: `Reinstall failed after reconciling the manifest:\n${out}\nThe manifest backup was ${backupWritten()}.` };
  }
  // Exit 0 is not the pinned build: the copy OpenClaw SELECTED must be the
  // pin (#1109 round 2 — not the highest version anywhere on disk).
  // PR A r3 (Sol B3): ONE sample of which copy OpenClaw selects backs both
  // the version check and the pin check — no second read of the selection
  // between them.
  // PR A r10 (Sol BLOCKER 3): the scope is judged AGAIN after the children
  // exit — the whole decision (homes, the four selectors, the startup files,
  // the container key), not the object from before the install. The pinned
  // children say where they ran; they are not evidence that the host still
  // meets the envelope. Files have changed by now, so this is a failure with
  // the backup kept, never "nothing was changed".
  const scopeAfter = resolveManagedPinScope(home);
  if (scopeAfter.state !== 'ok') {
    const why = scopeAfter.state === 'unknown' ? scopeAfter.text : 'OpenClaw is no longer detected for this home';
    return { status: 'failed', message: `Reinstall exited 0, but the managed pins could not be checked afterwards: ${why}. Files were changed by this run; the manifest backup was ${backupWritten()}. ${MANAGED_PIN_INSPECT_HINT}` };
  }
  // r5: one snapshot of the same effective config backs the post-install
  // selection AND the post-install policy below.
  const pinConfigAfter = readManagedPinConfig(home, scopeAfter);
  const sample = readManagedPinReplacementEvidence(home, pinConfigAfter);
  const policyAfter = realtimePluginPolicyFrom(pinConfigAfter);
  // PR A r11 (Sol r9 SHOULD-FIX 1): when the envelope re-check after the
  // install is not `ok` (which copy OpenClaw selects is unknown: config, load
  // paths, state backend, index), the run reports what it changed, keeps the
  // backup, keeps any policy fact the fresh config states (an exclusion or a
  // disabled entry), and gives only the read-only inspection hint — never a
  // forced reinstall or a policy change. The version advice below is given
  // only once the selection AND the policy are positively known.
  const policyFact = policyAfter.state === 'excluded' || policyAfter.state === 'entry-disabled'
    ? ` Also, ${notEnabledText(policyAfter, configLabel)}.`
    : '';
  const changedNote = `Files were changed by this run (the managed manifest was rewritten and the reinstall ran); the manifest backup was ${backupWritten()}.`;
  const inspectAfter = `${changedNote} ${MANAGED_PIN_INSPECT_HINT}`;
  if (sample.selected.state === 'unknown') {
    return { status: 'failed', message: `Reinstall exited 0, but could not tell which copy OpenClaw selected — ${sample.selected.why}.${policyFact} ${inspectAfter}` };
  }
  // PR A r12 (Sol r10 SF1): a policy that cannot be read after the install is
  // the same doubt — no enable or config advice for a config it cannot read.
  if (policyAfter.state === 'unknown') {
    return { status: 'failed', message: `Reinstall exited 0, but the plugin's policy could not be checked afterwards: OpenClaw config could not be checked (${policyAfter.text}). ${inspectAfter}` };
  }
  const landed = landedVersionVerdict(selectedRealtimePluginVersion(sample.selected), pin);

  // 6. Verify no residual drift. PR A (F6): in the managed manifest of the
  //    copy OpenClaw now selects, read tri-state — a manifest that is missing,
  //    cannot be read, or is not that project's own regular file is "not
  //    verified", never "no residual drift"; nor is any other project's.
  //    r12 (Sol r10 SF1): judged BEFORE any version advice, and on the doubt
  //    path (what changed, the backup, the known policy fact, inspection only).
  const after = readSelectedManagedManifest(home, sample);
  if (after.state !== 'present' || after.source !== 'selected') {
    const why = after.state === 'unknown' && after.why === 'manifest'
      ? `the package.json of the managed project holding the copy OpenClaw selected ${after.reason}`
      : after.state === 'absent' && after.why === 'no-manifest'
        ? 'the managed project holding the copy OpenClaw selected has no package.json'
        : after.state === 'absent' && after.why === 'not-managed'
          ? 'the copy OpenClaw selected is not in a managed npm project'
          // r27 (Sol r25 SHOULD-FIX): a KNOWN selection whose managed project
          // could not be verified (a position outside OpenClaw's layout, a
          // real path that could not be read) says so — not "which copy".
          : after.state === 'unknown' && after.why === 'project' && after.source === 'selected'
            ? `OpenClaw's selected copy is known, but its managed project could not be verified: ${after.reason}`
            : 'could not tell which copy OpenClaw selected, so which managed project to check is unknown';
    const lead = landed.ok ? `Reinstall landed v${landed.version}` : 'Reinstall exited 0';
    // Path-free (as before r12): "beside it", not the backup's path.
    return { status: 'failed', message: `${lead}, but the managed pins could not be verified afterwards: ${why}.${policyFact} Files were changed by this run (the managed manifest was rewritten and the reinstall ran); the manifest backup from this run was written beside it (this step did not remove it). ${MANAGED_PIN_INSPECT_HINT}` };
  }
  // r11/r12: the reinstall advice for a wrong version only for a known
  // selection (above), a verified project (above) and an enabling policy.
  if (!landed.ok) {
    if (policyAfter.state !== 'enabled') {
      const policyWhy = policyFact !== '' ? policyFact : ` Also, ${notEnabledText(policyAfter, configLabel)}.`;
      return { status: 'failed', message: `Reinstall exited 0, but ${landed.summary}.${policyWhy} ${inspectAfter}` };
    }
    return { status: 'failed', message: `Reinstall exited 0, but ${landed.summary}. Run \`openclaw ${ranArgs.join(' ')}\` then \`openclaw gateway restart\`. The manifest backup was ${backupWritten()}.` };
  }
  // PR A r24 (TARS design): `healed` certifies the copy OpenClaw now selects
  // — only one whose metadata equals this CLI's own plugin exactly.
  const certification = managedSelectionCertification(sample.selected);
  if (!certification.exact) {
    return { status: 'failed', message: `Reinstall landed v${landed.version}, but the copy OpenClaw selects could not be certified: ${certification.why}.${policyFact} ${inspectAfter}` };
  }
  const residual = findEoverrideRiskPins(after.manifest);
  if (residual.length > 0) {
    // PR A r13 (Sol r11 NIT): a known exclusion is reported here too.
    const excludedNow = policyAfter.state === 'excluded' ? ` Also, ${notEnabledText(policyAfter, configLabel)}.` : '';
    return { status: 'failed', message: `Reinstall succeeded but pins still drift: ${residual.map((r) => r.name).join(', ')}.${excludedNow} The manifest backup was ${backupWritten()}.` };
  }

  // 7. PR A (F5): the plugin must be enabled now. PR A r3/r4 (Sol B1/B2):
  //    on POSITIVE registration, read after the reinstall with the same
  //    snapshot semantics as the pre-check — a failed enable, a config that is
  //    gone, empty, has no entry for the plugin, still disables it, excludes
  //    it by policy, or cannot be read is not a heal. (The pre-check already
  //    refused a policy exclusion, so this never certifies an install that
  //    overrode one.)
  if (enableFailed !== null || policyAfter.state !== 'enabled') {
    // r12 (Sol r10 SF1): a known exclusion in the fresh config is reported
    // as such even when the enable also failed — never enable advice then.
    const policyBlock = policyAfter.state === 'excluded';
    const why = policyBlock
      ? `${notEnabledText(policyAfter, configLabel)}${enableFailed !== null ? `; \`openclaw plugins enable ${pluginId}\` also failed (${enableFailed})` : ''}`
      : enableFailed !== null
        ? `\`openclaw plugins enable ${pluginId}\` failed (${enableFailed})`
        : notEnabledText(policyAfter, configLabel);
    const next = policyBlock
      ? `Change ${configLabel} if the plugin should load, then \`openclaw gateway restart\`, then \`shieldcortex doctor\` to confirm.`
      : `Run \`openclaw plugins enable ${pluginId}\`, then \`openclaw gateway restart\`, then \`shieldcortex doctor\` to confirm.`;
    return { status: 'failed', message: `Reconciled the pins and the plugin is at v${landed.version}, but it is not confirmed enabled: ${why}. ${next}` };
  }

  const parts = [`Reconciled ${latentPins.length} override-shadowed pin(s)`];
  if (staleShieldcortex) parts.push(`advanced shieldcortex to ${selfVersion}`);
  parts.push(`plugin at v${landed.version}`);
  if (disabled) parts.push('re-enabled the plugin');
  return { status: 'healed', message: `${parts.join(', ')}. Restart to load it: openclaw gateway restart` };
}

/** r22 (Sol r20 SF1): the first bind could not inspect the manifest (an lstat / realpath error) — a doubt, not an observed file type. */
const MANIFEST_UNVERIFIABLE_REFUSAL = 'The managed project\'s package.json in the folder holding the copy OpenClaw selected could not be verified as a plain file (it could not be inspected)';

/** r12 refusal text for a manifest that is not the selected project's own regular file. */
const MANIFEST_NOT_PLAIN_REFUSAL = 'The managed project\'s package.json is not a plain file in the folder holding the copy OpenClaw selected (it is a link, or not a regular file)';

/** PR A r3/r4 (Sol B1): why a post-install policy snapshot is not positive registration. */
function notEnabledText(p: RealtimePluginPolicy, configLabel: string): string {
  switch (p.state) {
    case 'unknown': return `OpenClaw config could not be checked (${p.text})`;
    case 'entry-disabled': return 'OpenClaw config still disables the plugin';
    case 'excluded': return `OpenClaw's plugin policy excludes it (${POLICY_EXCLUSION_TEXT[p.by]}), which repair does not override`;
    case 'not-registered':
      return p.why === 'no-config'
        ? `${configLabel} is missing, so nothing registers the plugin`
        : p.why === 'no-entry'
          ? 'OpenClaw config has no entry for the plugin'
          : 'OpenClaw config neither enables nor allow-lists the plugin';
    default: return 'OpenClaw config does not enable the plugin';
  }
}

export async function repairOpenClawPlugin(): Promise<void> {
  const home = resolveUserHome();
  const openclawDir = path.join(home, '.openclaw');
  const configPath = path.join(openclawDir, 'openclaw.json');
  const pluginId = 'shieldcortex-realtime';

  if (!fs.existsSync(openclawDir)) {
    // PR A r6 (envelope a): with a moved OpenClaw scope, a missing default
    // ~/.openclaw is not proof there is nothing to repair — the managed-pin
    // step (only) reports "could not be checked" and the command exits 1. The
    // rest of this early exit is unchanged. PR A r7 (Opus SHOULD-FIX-1): only
    // an explicit non-default OPENCLAW_* override does this; homes that merely
    // disagree (sudo, a root shell) keep main's early exit and exit code.
    const scope = resolveManagedPinScope(home);
    if (scope.state === 'unknown' && scope.cause === 'override') {
      const pinResult = await repairOpenClawManagedPins(home);
      console.log(`  ✗ ${pinResult.message}`);
      console.log('');
      process.exitCode = 1;
    }
    console.log('OpenClaw not detected (~/.openclaw missing). Nothing to repair.');
    return;
  }
  // #1109 review: one bare-spec retry for this whole repair — the reconcile,
  // the managed-pin heal and the duplicate repair below share it.
  const bareRetryBudget = new BareRetryBudget();

  // #74 first concern: reconcile conflicted install metadata (installs.json ↔
  // SQLite index ↔ config) and the silent-drop / version-regression states the
  // managed-pin + duplicate-dir logic below does not cover. Diagnosis is always
  // safe; execution requires SHIELDCORTEX_ALLOW_GATEWAY_RECONCILE=1 (it reloads
  // the gateway). Honest-state self-check runs after any remediation.
  try {
    const selfVersion = readSelfVersion();
    if (selfVersion) {
      const { reconcileOpenClawPluginState, formatReconcileReport } = await import('./openclaw-reconcile.js');
      const result = await reconcileOpenClawPluginState({ home, expectedVersion: selfVersion, bareRetryBudget });
      if (result.verdict.state !== 'healthy' || result.applied) {
        for (const line of formatReconcileReport(result)) console.log(`  ${line}`);
        console.log('');
        if (result.applied && !result.ok) process.exitCode = 1;
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.log(`  ✗ metadata reconcile errored — ${msg}`);
    console.log('');
  }

  // Next concern: reconcile managed-pin drift / re-enable a plugin that
  // OpenClaw auto-disabled after an EOVERRIDE on update (openclaw#91772).
  try {
    const pinResult = await repairOpenClawManagedPins(home, bareRetryBudget);
    if (pinResult.status === 'healed') {
      console.log(`  ✓ ${pinResult.message}`);
      console.log('');
    } else if (pinResult.status === 'failed') {
      console.log(`  ✗ ${pinResult.message}`);
      console.log('');
      // #1109 round 2: a heal that did not finish is a repair that did not
      // finish — the command exits non-zero, whatever the steps below do.
      process.exitCode = 1;
    }
    // 'clean' / 'not-installed' → stay quiet and fall through to the dup check.
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.log(`  ✗ managed-pin reconcile errored — ${msg}`);
    console.log('');
    process.exitCode = 1;
  }

  // Find duplicate install locations (same scan as the doctor check).
  const dupCandidates: string[] = [];
  for (const subdir of ['extensions', 'hooks']) {
    const dir = path.join(openclawDir, subdir);
    if (!fs.existsSync(dir)) continue;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (!entry.name.includes(pluginId)) continue;
      const manifest = path.join(dir, entry.name, 'openclaw.plugin.json');
      if (fs.existsSync(manifest)) {
        dupCandidates.push(path.join(dir, entry.name));
      }
    }
  }

  if (dupCandidates.length === 0) {
    console.log('No duplicate shieldcortex-realtime installs detected. Nothing to repair.');
    return;
  }

  const hooksDirPrefix = path.join(openclawDir, 'hooks') + path.sep;
  const hasHooksDup = dupCandidates.some((p) => p.startsWith(hooksDirPrefix));
  const displayPaths = dupCandidates.map((p) => p.replace(home, '~'));

  console.log(`Found ${dupCandidates.length} duplicate install(s):`);
  for (const p of displayPaths) console.log(`  - ${p}`);
  console.log('');

  // #1109 round 2: every branch below deletes something, so the same checks
  // run before EITHER of them — an exact version, nothing linked / newer /
  // unreadable to clobber, that version on npm — and a candidate is only
  // deleted once OpenClaw's records prove a DIFFERENT copy is the one it
  // selected. Otherwise the repair reports and stops, with nothing changed.
  const stop = (lines: string[]): void => {
    for (const l of lines) console.error(l);
    process.exitCode = 1;
  };
  const reinstallPin = exactPluginPin(readSelfVersion());
  if (!reinstallPin) {
    stop([
      'Cannot run repair: could not read this CLI\'s exact version. Nothing was changed.',
      `Run \`${realtimePluginInstallCommand(null)}\` by hand once \`shieldcortex --version\` works.`,
    ]);
    return;
  }
  // #1109 round 3: the selected copy, its link state, and every candidate
  // this repair would delete — a candidate newer than the pin, or one whose
  // version cannot be read, is not a leftover we may remove.
  const keep = assessRealtimeReplacement(
    readRealtimeReplacementEvidence(home, { deleting: dupCandidates }),
    reinstallPin,
  );
  if (!keep.replace) {
    stop([
      `Not repairing: ${keep.summary.replace(/^left alone — /, '')}. Nothing was changed.`,
      `To replace it with v${reinstallPin} anyway: ${realtimePluginInstallCommand(reinstallPin)}`,
    ]);
    return;
  }
  // A candidate newer than the pin is a newer build, not a leftover.
  for (const p of dupCandidates) {
    const v = readCandidateVersion(p);
    if (v && semver.gt(v, reinstallPin)) {
      stop([
        `Not repairing: ${p.replace(home, '~')} holds v${v}, newer than this CLI (v${reinstallPin}). Nothing was changed.`,
        `Remove it yourself if it is a leftover, then re-run \`shieldcortex openclaw repair\`.`,
      ]);
      return;
    }
  }
  const selected = readSelectedRealtimeInstall(home);
  const selectedDir = selected.state === 'selected' ? selected.dir : null;
  const insideCandidate = selectedDir !== null && dupCandidates.some((p) => isSameOrInside(selectedDir, p));
  if (selected.state !== 'selected' || insideCandidate) {
    stop([
      selected.state === 'unknown'
        ? `Not repairing: ${selected.why}. Nothing was changed.`
        : selected.state === 'none'
          ? 'Not repairing: no install record names another copy of the plugin, so these may be the only install. Nothing was changed.'
          : `Not repairing: OpenClaw selected ${selectedDir!.replace(home, '~')} — one of the copies above, not a duplicate. Nothing was changed.`,
      `To reinstall the plugin cleanly: ${realtimePluginInstallCommand(reinstallPin)}`,
    ]);
    return;
  }
  const spawnEnv = openClawChildEnv({}, home);
  const published = (_publishCheckForTest ?? confirmRealtimePluginPublishedSync)(reinstallPin, spawnEnv);
  if (!published.ok) {
    stop([
      `Not repairing: ${published.reason}. Nothing was changed.`,
      `Re-run \`shieldcortex openclaw repair\` once ${REALTIME_PLUGIN_PACKAGE}@${reinstallPin} is on npm.`,
    ]);
    return;
  }

  if (!hasHooksDup) {
    // Simple case: extensions/ leftovers only. No sticky state — just rm. The
    // copy OpenClaw selected (proven above) is elsewhere.
    console.log(`All duplicates are in ~/.openclaw/extensions/ (no sticky state); OpenClaw uses ${selectedDir!.replace(home, '~')} (v${selected.version}). Removing:`);
    let removalFailed = false;
    for (const p of dupCandidates) {
      try {
        fs.rmSync(p, { recursive: true, force: true });
        console.log(`  ✓ removed ${p.replace(home, '~')}`);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.log(`  ✗ failed to remove ${p.replace(home, '~')} — ${msg}`);
        removalFailed = true;
      }
    }
    console.log('');
    // #1109 round 3: nothing was reinstalled on this branch, so "complete"
    // also needs the copy OpenClaw selects NOW to be this CLI's version, and
    // every duplicate gone.
    const landedNow = landedVersionVerdict(readSelectedRealtimePluginVersion(home), reinstallPin);
    if (removalFailed || !landedNow.ok) {
      stop([
        removalFailed
          ? 'Repair incomplete: a duplicate could not be removed (see above).'
          : `Repair incomplete: duplicates removed, but ${landedNow.ok ? '' : landedNow.summary}.`,
        `Run \`${realtimePluginInstallCommand(reinstallPin)}\`, then restart the OpenClaw gateway.`,
      ]);
      return;
    }
    console.log('Repair complete. Restart the OpenClaw gateway to apply.');
    return;
  }

  // Sticky case: ~/.openclaw/hooks/<id>/ duplicate present. Need the full
  // uninstall+reinstall round-trip with config preservation.

  // Step 1: Snapshot the customer's plugin config from openclaw.json.
  let configSnapshot: {
    entry: unknown;
    allowed: boolean;
    raw: Record<string, unknown> | null;
  } = { entry: null, allowed: false, raw: null };

  if (fs.existsSync(configPath)) {
    try {
      const raw = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as Record<string, unknown>;
      const plugins = (raw.plugins ?? {}) as { entries?: Record<string, unknown>; allow?: unknown[] };
      const entry = plugins.entries?.[pluginId] ?? null;
      const allowed = Array.isArray(plugins.allow) && plugins.allow.includes(pluginId);
      configSnapshot = { entry, allowed, raw };
      console.log('Snapshotted customer plugin config:');
      console.log(`  - plugins.entries.${pluginId}: ${entry ? 'present' : '(none — defaults will apply)'}`);
      console.log(`  - plugins.allow membership: ${allowed ? 'yes' : 'no'}`);

      // Also write a backup file so the user can manually restore if the
      // restore step at the end fails for any reason.
      const ts = new Date().toISOString().replace(/[:.]/g, '-');
      const backupPath = `${configPath}.repair-backup-${ts}`;
      try {
        fs.writeFileSync(backupPath, JSON.stringify(raw, null, 2), 'utf-8');
        console.log(`  - safety backup: ${backupPath.replace(home, '~')}`);
      } catch { /* best-effort */ }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.log(`Warning: could not read ${configPath.replace(home, '~')} — ${msg}`);
      console.log('Continuing without snapshot. Customer config may be reset to defaults.');
    }
  } else {
    console.log('No ~/.openclaw/openclaw.json present. Nothing to snapshot.');
  }
  console.log('');

  // Step 2: Resolve openclaw binary.
  let openclawBin: string;
  try {
    openclawBin = execSync('which openclaw', { encoding: 'utf-8', timeout: 5000 }).trim();
    if (!openclawBin || !fs.existsSync(openclawBin)) {
      throw new Error('not on PATH');
    }
  } catch {
    console.error('Cannot run repair: `openclaw` binary not found on PATH.');
    console.error('Install OpenClaw first, or run `shieldcortex openclaw install` to set up the integration.');
    process.exit(1);
  }

  // The preflight above (exact pin, nothing linked/newer/unreadable, a
  // different selected copy, the pin on npm) already ran for this branch too.

  // Step 3: Uninstall the plugin. The uninstall command requires interactive
  // confirmation by default; pipe `y\n` via stdin to auto-confirm.
  console.log('Step 1/3: openclaw plugins uninstall shieldcortex-realtime');
  const uninstallResult = spawnSync(openclawBin, ['plugins', 'uninstall', pluginId], {
    encoding: 'utf-8',
    env: spawnEnv,
    input: 'y\n',
    timeout: 60000,
  });
  if (uninstallResult.status !== 0) {
    console.error('  ✗ uninstall failed:');
    if (uninstallResult.stderr) console.error(uninstallResult.stderr);
    if (uninstallResult.stdout) console.error(uninstallResult.stdout);
    console.error('');
    console.error('Aborting — no destructive change has been made.');
    process.exit(1);
  }
  console.log('  ✓ uninstall succeeded');
  console.log('');

  // Step 4: rm -rf any duplicate locations the uninstall didn't touch.
  // Field discovery (mac, 2026-05-27): `openclaw plugins uninstall` removes
  // only the ~/.openclaw/npm/node_modules/<scope>/<id>/ directory + the
  // openclaw.json `plugins.entries.<id>` entry — it does NOT remove
  // ~/.openclaw/hooks/<id>/ or ~/.openclaw/extensions/<id>/. If those
  // lingering copies are left in place, the next install short-circuits
  // and leaves them intact, so the duplicate persists.
  console.log('Step 2/3: clear lingering duplicate install paths + hook-pack tracking');
  let cleared = 0;
  for (const p of dupCandidates) {
    try {
      fs.rmSync(p, { recursive: true, force: true });
      console.log(`  ✓ removed ${p.replace(home, '~')}`);
      cleared++;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.log(`  ✗ failed to remove ${p.replace(home, '~')} — ${msg}`);
    }
  }
  if (cleared === 0) {
    console.log('  (no duplicate paths required cleanup)');
  }

  // ALSO purge `hooks.internal.installs.<id>` from openclaw.json — this
  // is the legacy-version pin (typically @4.18.3) that drives the
  // hook-pack reinstall on every `openclaw plugins update`. `plugins
  // uninstall` does NOT touch this entry on macOS (confirmed via state
  // inspection 2026-05-27). With the entry removed AND the disk dirs
  // gone, the next install runs against a true clean slate.
  if (fs.existsSync(configPath)) {
    try {
      const current = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as Record<string, unknown>;
      const hooks = (current.hooks ?? {}) as { internal?: { installs?: Record<string, unknown> } };
      const installs = hooks.internal?.installs;
      if (installs && Object.prototype.hasOwnProperty.call(installs, pluginId)) {
        delete installs[pluginId];
        const tmp = `${configPath}.tmp`;
        withOwnConfigWrite(configPath, () => {
          const out = JSON.stringify(current, null, 2);
          fs.writeFileSync(tmp, out, 'utf-8');
          fs.renameSync(tmp, configPath);
          return out;
        });
        console.log(`  ✓ cleared hooks.internal.installs.${pluginId} (legacy 4.18.3 hook-pack pin)`);
      } else {
        console.log(`  (no hooks.internal.installs.${pluginId} entry to clear)`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.log(`  ✗ could not edit openclaw.json — ${msg} (proceeding anyway)`);
    }
  }
  console.log('');

  // Step 5: Reinstall from npm, pinned.
  const reinstallCommand = realtimePluginInstallCommand(reinstallPin);
  console.log(`Step 3/3: ${reinstallCommand}`);
  const { result: installResult, args: reinstallArgs } = runWithNpmSourceFallbackSync(
    realtimePluginInstallArgs(reinstallPin),
    (args) => spawnSync(openclawBin, args, { encoding: 'utf-8', env: spawnEnv, timeout: 120000 }),
    (r) => (r.status === 0 ? null : spawnOutcome(r)),
    bareRetryBudget,
  );
  if (installResult.status !== 0) {
    console.error('  ✗ install failed:');
    if (installResult.stderr) console.error(installResult.stderr);
    if (installResult.stdout) console.error(installResult.stdout);
    console.error('');
    console.error('CRITICAL: uninstall succeeded but reinstall failed. The plugin is currently uninstalled.');
    if (configSnapshot.raw) {
      console.error('Your previous OpenClaw config has been backed up — see the safety backup line above.');
    }
    console.error(`Try again with: openclaw ${reinstallArgs.join(' ')}`);
    process.exit(1);
  }
  // Exit 0 is not the pinned build on disk (the incident was exit 0 and a
  // stale copy). The config is restored below either way; the run ends
  // non-zero with the command when the pin did not land.
  const landed = landedVersionVerdict(readSelectedRealtimePluginVersion(home), reinstallPin);
  if (landed.ok) {
    console.log(`  ✓ install succeeded (v${landed.version})`);
  } else {
    console.error(`  ✗ install exited 0, but ${landed.summary}`);
  }
  console.log('');

  // Step 5: Restore the customer's plugin config snapshot.
  if (configSnapshot.entry || configSnapshot.allowed) {
    try {
      const current = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as Record<string, unknown>;
      const plugins = (current.plugins ?? {}) as {
        entries?: Record<string, unknown>;
        allow?: string[];
      };
      plugins.entries = plugins.entries ?? {};
      plugins.allow = Array.isArray(plugins.allow) ? plugins.allow : [];

      // Restore the customer's entries.<id> subtree (preserves config,
      // enabled flag, anything else they had set).
      if (configSnapshot.entry !== null) {
        plugins.entries[pluginId] = configSnapshot.entry;
      }
      // Restore allowlist membership.
      if (configSnapshot.allowed && !plugins.allow.includes(pluginId)) {
        plugins.allow.push(pluginId);
      }
      current.plugins = plugins;

      // Atomic write.
      const tmp = `${configPath}.tmp`;
      withOwnConfigWrite(configPath, () => {
        const out = JSON.stringify(current, null, 2);
        fs.writeFileSync(tmp, out, 'utf-8');
        fs.renameSync(tmp, configPath);
        return out;
      });
      console.log('Restored customer plugin config:');
      if (configSnapshot.entry) console.log(`  ✓ plugins.entries.${pluginId} restored`);
      if (configSnapshot.allowed) console.log(`  ✓ plugins.allow membership restored`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`Warning: could not restore config — ${msg}`);
      console.error('Your previous config is in the safety backup file (see snapshot section above).');
    }
  }
  console.log('');

  if (!landed.ok) {
    console.error(`Repair not finished: ${landed.summary}. Run: openclaw ${reinstallArgs.join(' ')}`);
    process.exitCode = 1;
    return;
  }
  console.log('Repair complete. Restart the OpenClaw gateway to load the fresh plugin install.');
}

let _publishCheckForTest: ((pin: string, env: NodeJS.ProcessEnv) => { ok: true } | { ok: false; reason: string }) | null = null;
/** Test seam: answer the repair's `npm view` publication check without a real `npm`. */
export function __setRealtimePublishCheckForTest(
  fn: ((pin: string, env: NodeJS.ProcessEnv) => { ok: true } | { ok: false; reason: string }) | null,
): void {
  _publishCheckForTest = fn;
}

/**
 * Is the realtime plugin on npm at exactly `pin`? `npm view` of a version that
 * does not exist prints nothing (or fails E404); anything other than the pin
 * itself — including a timeout or no `npm` — is "cannot confirm".
 */
export function confirmRealtimePluginPublishedSync(
  pin: string,
  env: NodeJS.ProcessEnv,
  spawn: typeof spawnSync = spawnSync,
): { ok: true } | { ok: false; reason: string } {
  const r = spawn('npm', ['view', `${REALTIME_PLUGIN_PACKAGE}@${pin}`, 'version', '--json'], { encoding: 'utf-8', env, timeout: 15000 });
  // A normal exit 0 only: no spawn error, no signal, no timeout.
  if (r.error || r.signal || r.status !== 0) {
    const how = r.error ? r.error.message : r.signal ? `npm view killed by ${r.signal}` : `npm view exited ${r.status}`;
    return { ok: false, reason: `could not confirm ${REALTIME_PLUGIN_PACKAGE}@${pin} on npm (${how})` };
  }
  const listed = parseNpmViewVersion(typeof r.stdout === 'string' ? r.stdout : String(r.stdout ?? ''));
  if (listed.state === 'unparseable') {
    return { ok: false, reason: `could not confirm ${REALTIME_PLUGIN_PACKAGE}@${pin} on npm (npm view printed something other than JSON)` };
  }
  if (listed.versions.length === 1 && listed.versions[0] === pin) return { ok: true };
  return { ok: false, reason: `npm has no ${REALTIME_PLUGIN_PACKAGE}@${pin} yet` };
}

/** The version in a duplicate candidate dir (manifest first, then package.json), or null. */
function readCandidateVersion(dir: string): string | null {
  for (const file of ['openclaw.plugin.json', 'package.json']) {
    try {
      const v = (JSON.parse(fs.readFileSync(path.join(dir, file), 'utf-8')) as { version?: unknown }).version;
      if (typeof v === 'string' && semver.valid(v.trim())) return semver.valid(v.trim());
    } catch { /* next */ }
  }
  return null;
}

function isSameOrInside(child: string, parent: string): boolean {
  const real = (p: string): string => {
    try {
      return fs.realpathSync(p);
    } catch {
      return path.resolve(p);
    }
  };
  const c = real(child);
  const p = real(parent);
  return c === p || c.startsWith(p + path.sep);
}

/**
 * Resolve the `openclaw` binary robustly (#179).
 *
 * `which openclaw` alone fails on every box where user-level binaries are
 * invisible to non-interactive shells — measured on two of five fleet hosts,
 * and the same defect shape that left Claude Code hooks dead for weeks (#146:
 * a bare command name is a bet about someone else's PATH). Fall back to the
 * well-known install locations before giving up.
 */
export function resolveOpenClawBinary(home: string = resolveUserHome()): string | null {
  try {
    const found = execSync('which openclaw', { encoding: 'utf-8', timeout: 5000 }).trim();
    if (found && fs.existsSync(found)) return found;
  } catch { /* not on PATH — try known locations */ }
  const candidates = [
    path.join(home, '.npm-global', 'bin', 'openclaw'),
    '/usr/local/bin/openclaw',
    '/opt/homebrew/bin/openclaw',
    path.join(home, '.local', 'bin', 'openclaw'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

/** The four places an installed skill copy can live, in preference order. */
export function findInstalledSkillDirs(home: string = resolveUserHome()): string[] {
  return [
    path.join(home, '.openclaw', 'workspace', 'skills', 'shieldcortex'),
    path.join(home, '.openclaw', 'skills', 'shieldcortex'),
    path.join(home, 'clawd', 'skills', 'shieldcortex'),
    path.join(home, 'friday', 'skills', 'shieldcortex'),
  ].filter((d) => fs.existsSync(d));
}

/** Parse `version:` out of an installed SKILL.md frontmatter, or null. */
export function readInstalledSkillVersion(skillDir: string): string | null {
  try {
    const text = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf-8').slice(0, 4000);
    const m = text.match(/^\s*version:\s*([\w.\-]+)\s*$/m);
    return m ? m[1] : null;
  } catch {
    return null;
  }
}

/** The ClawHub acknowledge flag OpenClaw 1 gen required (#179). Removed in
 *  OpenClaw 2026.8.1 — passing it there fails every install with
 *  `OpenClaw does not recognize option "--acknowledge-clawhub-risk"`. */
export const LEGACY_CLAWHUB_ACK_FLAG = '--acknowledge-clawhub-risk';

/** Its 2026.8.1 successor. Passed when the installed binary lists it, so a
 *  policy warning cannot hang a quiet, non-interactive update step. */
export const INSTALL_POLICY_ACK_FLAG = '--acknowledge-install-policy-warning';

/** Probe `openclaw skills install --help` for flag support. Null when the
 *  probe itself failed (missing binary, timeout, non-zero exit). */
function probeSkillInstallHelp(bin: string, home: string): string | null {
  try {
    const r = spawnSync(bin, ['skills', 'install', '--help'], {
      encoding: 'utf-8',
      timeout: 15000,
      env: openClawChildEnv({}, home),
    });
    if (r.error || r.status !== 0) return null;
    return `${r.stdout ?? ''}${r.stderr ?? ''}`;
  } catch {
    return null;
  }
}

/**
 * The one arg vector for `openclaw skills install shieldcortex` (#456).
 *
 * OpenClaw 2026.8.1 removed `--acknowledge-clawhub-risk`, so the hardcoded
 * legacy vector made every skills install fail on updated hosts. Feature-
 * detect against the installed binary's own help instead of betting on a
 * version:
 *
 *   - help OFFERS the legacy flag       → legacy args (OpenClaw 1 gen).
 *   - help offers the policy-warning ack → new args + that ack.
 *   - help offers neither               → bare `--force`.
 *   - the probe itself fails            → the 2026.8.1 args. New OpenClaw is
 *     the present; a probe we could not run must not resurrect a dead flag.
 *
 * "Offers" is an option-shaped match (the flag at the start of a help line),
 * not a substring: 2026.8.1's help mentioning the removed flag in prose
 * ("--acknowledge-clawhub-risk was removed") must not resurrect it. And when
 * a transitional help lists BOTH flags, the new ack wins — the legacy flag is
 * the one with a known removal date.
 */
function helpOffersFlag(help: string, flag: string): boolean {
  // Option rows in commander-style help start with optional short aliases
  // then the long flag: `  --force  Overwrite ...`. Prose mentions sit
  // mid-sentence and fail the line-start anchor.
  return new RegExp(`^\\s*(?:-\\w,\\s*)?${flag}(?:\\s|=|$)`, 'm').test(help);
}

export function resolveSkillInstallArgs(
  bin: string,
  opts: {
    home?: string;
    probe?: (bin: string, home: string) => string | null;
    readAgents?: (home: string) => string[] | null;
    agent?: string;
  } = {},
): string[] {
  const home = opts.home ?? resolveUserHome();
  const help = (opts.probe ?? probeSkillInstallHelp)(bin, home);
  const base = ['skills', 'install', 'shieldcortex', '--force'];
  if (help === null) return [...base, INSTALL_POLICY_ACK_FLAG];
  if (helpOffersFlag(help, INSTALL_POLICY_ACK_FLAG)) base.push(INSTALL_POLICY_ACK_FLAG);
  else if (helpOffersFlag(help, LEGACY_CLAWHUB_ACK_FLAG)) base.push(LEGACY_CLAWHUB_ACK_FLAG);
  if (helpOffersFlag(help, '--agent')) {
    const agents = (opts.readAgents ?? readConfiguredAgentIds)(home);
    const agent = opts.agent ?? preferredSkillAgent(agents);
    if (agent) base.push('--agent', agent);
  }
  return base;
}

/** Read only agent identifiers; unreadable configuration is not a default agent.
 *  OpenClaw 2026.9 stores agents as `agents.entries` (id → record). OpenClaw 1
 *  used `agents.list` (`{id}`). Jarvis 5.0.2 update died on the list shape. */
function isOpenClawAgentRecord(value: unknown): boolean {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

export function readConfiguredAgentIds(home: string): string[] | null {
  try {
    const config = JSON.parse(fs.readFileSync(path.join(home, '.openclaw', 'openclaw.json'), 'utf8'));
    const agents = config?.agents;
    if (!agents || typeof agents !== 'object') return null;
    const entries = (agents as { entries?: unknown }).entries;
    if (entries && typeof entries === 'object' && !Array.isArray(entries)) {
      const ids = Object.entries(entries as Record<string, unknown>)
        .filter(([id, rec]) => id.trim().length > 0 && isOpenClawAgentRecord(rec))
        .map(([id]) => id);
      if (ids.length > 0) return [...new Set(ids)];
    }
    const list = (agents as { list?: unknown }).list;
    if (!Array.isArray(list)) return null;
    return [...new Set(list.flatMap((agent) =>
      typeof agent?.id === 'string' && agent.id.trim() ? [agent.id] : []))];
  } catch { return null; }
}

export function preferredSkillAgent(agents: string[] | null): string | null {
  return agents && agents.length > 1 ? (agents.includes('main') ? 'main' : agents[0]) : null;
}

function rejectedFlagFromText(text: unknown): string | null {
  if (typeof text !== 'string') return null;
  const flag = /does not recognize option\s+["'`]?([\w-]+)/i.exec(text)?.[1];
  return flag?.startsWith('--') ? flag : null;
}

function argsWithoutRejectedFlag(args: string[], stderr: unknown, extra?: unknown): string[] | null {
  const flag = rejectedFlagFromText(stderr) ?? rejectedFlagFromText(extra);
  if (!flag) return null;
  const at = args.indexOf(flag);
  if (at < 0) return null;
  const count = args[at + 1] && !args[at + 1].startsWith('-') ? 2 : 1;
  return [...args.slice(0, at), ...args.slice(at + count)];
}

/** Trust a live rejection over help. Retry once, removing the flag and its
 * value. Shared by update's captured runner and the standalone sync runner. */
export async function runSkillInstallWithRetry<T extends { stderr?: string | null; stdout?: string | null }>(
  args: string[],
  run: (args: string[]) => Promise<T>,
): Promise<T> {
  let result: T;
  try {
    result = await run(args);
  } catch (err) {
    const e = err as { stderr?: unknown; stdout?: unknown; message?: unknown };
    const retryArgs = argsWithoutRejectedFlag(args, e.stderr, `${e.stdout ?? ''}\n${e.message ?? ''}`);
    if (retryArgs) return run(retryArgs);
    throw err;
  }
  const retryArgs = argsWithoutRejectedFlag(args, result.stderr, result.stdout);
  return retryArgs ? run(retryArgs) : result;
}

/**
 * `shieldcortex openclaw skill install|update` (#179).
 *
 * Field report, 1 Aug: an operator on a fully-green box typed exactly this
 * command and got the usage screen. Behind it, four stacked failures had let
 * the installed skill silently age 21 releases: the npm tarball does not ship
 * the skill (ClawHub is its distribution channel), the CLI offered no install
 * path, `update` only refreshed a copy that already existed via a bare
 * `openclaw` spawn that breaks on PATH-less hosts, and the ClawHub install now
 * requires an acknowledge flag nothing passed. This command is the one path,
 * and it VERIFIES: the installed SKILL.md version must match this CLI's
 * version, or it says so plainly instead of printing a green line.
 */
export async function installOpenClawSkill(home: string = resolveUserHome(), agent?: string): Promise<boolean> {
  const bin = resolveOpenClawBinary(home);
  if (!bin) {
    console.log('✗ Could not find the `openclaw` binary (PATH or known install locations).');
    console.log('  Install OpenClaw first, or run: openclaw skills install shieldcortex --force');
    return false;
  }
  const r = await runSkillInstallWithRetry(resolveSkillInstallArgs(bin, { home, agent }), async (args) => spawnSync(bin, args, {
    encoding: 'utf-8',
    timeout: 120000,
    env: openClawChildEnv({}, home),
    shell: false,
  }));
  const output = `${r.stdout ?? ''}${r.stderr ?? ''}`;
  if (r.status !== 0) {
    console.log('✗ ClawHub skill install failed:');
    console.log(output.trim().split('\n').slice(-3).map((l) => `  ${l}`).join('\n'));
    return false;
  }
  // Verify by reading what actually landed, never by trusting the exit code.
  const dirs = findInstalledSkillDirs(home);
  const version = dirs.length > 0 ? readInstalledSkillVersion(dirs[0]) : null;
  const cliVersion = JSON.parse(
    fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'package.json'), 'utf-8'),
  ).version as string;
  if (!version) {
    console.log('⚠ Install reported success but no SKILL.md version could be read — check `openclaw skills list`.');
    return false;
  }
  if (version === cliVersion) {
    console.log(`✓ ShieldCortex skill v${version} installed and matches this CLI.`);
    return true;
  }
  console.log(`⚠ Skill installed at v${version}, but this CLI is v${cliVersion} — ClawHub may still be syncing the latest release. Re-run in a few minutes.`);
  return false;
}

/**
 * Ownership check before deleting a skill directory. Fail-closed: an
 * unreadable or foreign SKILL.md means we do not touch the directory —
 * `findInstalledSkillDirs` matches by directory name, and a user's unrelated
 * "shieldcortex" folder must survive our uninstall.
 */
export function skillDirLooksShieldcortex(dir: string): boolean {
  try {
    const text = fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf-8').slice(0, 4000);
    return /^\s*name:\s*['"]?shieldcortex['"]?\s*$/mi.test(text);
  } catch {
    return false;
  }
}

/**
 * Remove installed skill copies (#197). OpenClaw's CLI has install/update but
 * no uninstall verb for skills, so direct removal of the known install
 * locations is the only mechanism — gated on the ownership check above.
 */
export function uninstallOpenClawSkill(home: string = resolveUserHome()): { removed: string[]; skipped: string[] } {
  const removed: string[] = [];
  const skipped: string[] = [];
  for (const dir of findInstalledSkillDirs(home)) {
    if (!skillDirLooksShieldcortex(dir)) {
      console.warn(`Skill: ${dir} does not look ShieldCortex-owned — leaving it alone.`);
      skipped.push(dir);
      continue;
    }
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      console.log(`Skill: removed ${dir}`);
      removed.push(dir);
    } catch (err: any) {
      console.warn(`Skill: failed to remove ${dir}: ${err.message}`);
      skipped.push(dir);
    }
  }
  if (removed.length === 0 && skipped.length === 0) {
    console.log('Skill: no installed copies found.');
  }
  return { removed, skipped };
}

export const OPENCLAW_HELP = `Usage: shieldcortex openclaw <install|uninstall|status|repair|inspect-runtime|skill install>

Install options:
  --no-hooks              Skip hook installation (useful in Docker/CI)
  --no-plugins            Skip plugin installation (useful in Docker/CI)
  --no-gateway-restart    Skip the auto gateway restart after install
  --allow-conversation-access
                          Grant OpenClaw conversation-hook access to the plugin
                          (plugins.entries[id].hooks.allowConversationAccess=true).
                          REQUIRED for llm_input/llm_output scanning, and for the
                          conversation firewall on 2026.5.9-beta.1+. Off by default:
                          it lets the plugin read every prompt and model response
                          on this box, which is your call, not the installer's.
  -h, --help              Show this help and exit (installs nothing)

Repair: diagnose + safely fix duplicate-plugin-id state surfaced by
\`shieldcortex doctor\`. Preserves the customer's OpenClaw-side plugin
config (interceptor settings, cloud API key, allowlist) across the
uninstall+reinstall round-trip needed for sticky cases.
`;

/**
 * `shieldcortex openclaw <verb>` entry point.
 *
 * #577: `openclaw install --help` installed the hook and plugin and restarted
 * the gateway — `--help` simply was not one of the flags `extraArgs` was checked
 * for. The gate runs before the switch, so no verb can mutate on a help flag.
 */
/**
 * `openclaw`'s value-taking options (#577). `--agent help` is an agent id, not
 * a help request: without this list the help gate printed usage and did nothing
 * for `openclaw skill install --agent help`.
 *
 * Re-exported from the shared registry, which `helpGate` below and the
 * whole-argv gates in `src/index.ts` both read (round 3).
 */
export const OPENCLAW_VALUE_FLAGS = COMMAND_HELP_SPECS.openclaw.valueFlags;

export async function handleOpenClawCommand(
  subcommand: string,
  extraArgs: string[] = [],
  deps: {
    install?: typeof installOpenClawHook;
    /**
     * Injectable skill installer (#577). The `--agent <id>` value is the reason
     * this seam exists: `--agent help` used to be eaten by the help gate, and
     * the regression test has to watch the value ARRIVE here without ClawHub
     * installing anything on the box running the suite.
     */
    skillInstall?: typeof installOpenClawSkill;
  } = {},
): Promise<void> {
  if (helpGate([subcommand, ...extraArgs], OPENCLAW_HELP, { command: 'openclaw' }) !== null) return;
  const noHooks = extraArgs.includes('--no-hooks');
  const noPlugins = extraArgs.includes('--no-plugins');
  const restartGateway = !extraArgs.includes('--no-gateway-restart');
  // #226: separate consent, because it is a separate decision — see
  // resolveConversationAccessConsent.
  const grantConversationAccess = resolveConversationAccessConsent({ argv: extraArgs, env: process.env });

  switch (subcommand) {
    case 'install':
      await (deps.install ?? installOpenClawHook)({ noHooks, noPlugins, restartGateway, grantConversationAccess });
      break;
    case 'uninstall':
      await uninstallOpenClawHook();
      break;
    case 'status':
      await openClawHookStatus();
      break;
    case 'inspect-runtime': {
      const { printBoundRuntimeInspect } = await import('../integrations/openclaw-runtime-inspect.js');
      printBoundRuntimeInspect();
      break;
    }
    case 'repair':
      await repairOpenClawPlugin();
      break;
    case 'skill': {
      // `install` and `update` are deliberately the same operation — ClawHub's
      // force-install is idempotent, and the distinction was one more thing
      // for an operator to guess wrong.
      const verb = extraArgs[0] || '';
      if (verb === 'install' || verb === 'update') {
        const agentAt = extraArgs.indexOf('--agent');
        const agent = agentAt >= 0 ? extraArgs[agentAt + 1] : undefined;
        if (agentAt >= 0 && (!agent || agent.startsWith('-'))) {
          console.error('--agent requires an agent id');
          process.exit(1);
        }
        const ok = await (deps.skillInstall ?? installOpenClawSkill)(resolveUserHome(), agent);
        if (!ok) process.exit(1);
      } else if (verb === 'uninstall') {
        uninstallOpenClawSkill();
      } else {
        console.log('Usage: shieldcortex openclaw skill <install|update|uninstall>');
        process.exit(1);
      }
      break;
    }
    default:
      console.log(OPENCLAW_HELP.trimEnd());
      process.exit(1);
  }
}
