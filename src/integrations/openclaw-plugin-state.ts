import fs from 'fs';
import os from 'os';
import path from 'path';
import semver from 'semver';
import { PLUGINS_KEYS, otherPluginEntryShape, pluginsSlotsShape, realtimePluginEntryShape } from './openclaw-managed-shapes.js';
import { invokingUserHomeChecked, OPENCLAW_HOME_MARKERS } from '../setup/user-home.js';
import { observedAbsence } from './openclaw-observed-absence.js';

/**
 * Reading the OpenClaw realtime plugin's *actually-installed* version.
 *
 * OpenClaw 2026.6.1 moved authoritative plugin state into a SQLite index
 * (`~/.openclaw/state/openclaw.sqlite` → `installed_plugin_index`, moved to a
 * `config_machine_state` row in 2026.11.x) and stopped
 * updating the legacy `~/.openclaw/plugins/installs.json` `version` field. So
 * after `openclaw plugins install @latest` bumps the plugin on disk, that
 * registry field goes stale — which made `shieldcortex doctor`/`update` (both
 * of which read it) report the old version.
 *
 * The install *path* in `installs.json` stays correct, and the package.json at
 * that path is ground truth — it's the code OpenClaw actually loads. So we read
 * the version from there, with a scan of `~/.openclaw/npm/projects/` as a
 * fallback for SQLite-only boxes that never had a legacy `installs.json`.
 */

const PLUGIN_ID = 'shieldcortex-realtime';
const PKG_SUBPATH = path.join('node_modules', '@drakon-systems', 'shieldcortex-realtime');

function installsJsonPath(home: string): string {
  return path.join(home, '.openclaw', 'plugins', 'installs.json');
}

function hasPackageJson(installPath: string): boolean {
  return fs.existsSync(path.join(installPath, 'package.json'));
}

function readPackageVersionAt(installPath: string): string | null {
  try {
    const pj = JSON.parse(fs.readFileSync(path.join(installPath, 'package.json'), 'utf-8')) as { version?: unknown };
    return typeof pj.version === 'string' && pj.version.trim() ? pj.version.trim() : null;
  } catch {
    return null;
  }
}

/** Every on-disk realtime install under `~/.openclaw/npm/projects`. */
function scanRealtimeInstalls(home: string): Array<{ path: string; version: string | null }> {
  const out: Array<{ path: string; version: string | null }> = [];
  try {
    const projects = path.join(home, '.openclaw', 'npm', 'projects');
    for (const dir of fs.readdirSync(projects)) {
      if (!dir.includes(PLUGIN_ID)) continue;
      const p = path.join(projects, dir, PKG_SUBPATH);
      if (!hasPackageJson(p)) continue;
      out.push({ path: p, version: readPackageVersionAt(p) });
    }
  } catch {
    // no projects dir
  }
  return out;
}

function newestRealtimeInstall(home: string): string | null {
  const installs = scanRealtimeInstalls(home);
  let best: { path: string; version: string | null } | null = null;
  for (const inst of installs) {
    if (!best) {
      best = inst;
      continue;
    }
    const a = best.version && semver.valid(best.version);
    const b = inst.version && semver.valid(inst.version);
    if (a && b) {
      if (semver.gt(inst.version!, best.version!)) best = inst;
    } else if (b && !a) {
      best = inst;
    }
  }
  return best?.path ?? null;
}

/**
 * The trusted-local-copy install: `~/.openclaw/extensions/shieldcortex-realtime`
 * (#226).
 *
 * This is a FIRST-CLASS install path, not a curiosity. `installPlugin` falls
 * back to it whenever the native `openclaw plugins install` route is
 * unavailable — no `openclaw` binary on PATH, a package install that fails, an
 * air-gapped box — and OpenClaw discovers plugins from this directory. On such
 * a host there is no installs.json record, no SQLite index record and no npm
 * project dir, so every layer the reconciler consulted said "nothing is
 * installed" while the gateway was loading the plugin from disk. Combined with
 * an enabled config stanza (which that same install writes), the verdict was
 * `enabled-not-installed`: a red doctor FAIL claiming the box boots with no
 * memory firewall and no action guard, on a correctly installed, protected box.
 *
 * WHAT COUNTS. Both `index.js` and `openclaw.plugin.json` must be present. A
 * bare directory is not an install: OpenClaw refuses to load a plugin with no
 * manifest, and an interrupted copy or a partially-reaped uninstall routinely
 * leaves an empty or half-populated directory behind. Treating that as an
 * install would trade this false FAIL for a false PASS, which is the worse of
 * the two — it is the #222 shape.
 */
export function resolveLocalExtensionInstall(home: string): string | null {
  const dir = path.join(home, '.openclaw', 'extensions', PLUGIN_ID);
  try {
    for (const required of ['index.js', 'openclaw.plugin.json']) {
      if (!fs.existsSync(path.join(dir, required))) return null;
    }
    return dir;
  } catch {
    return null;
  }
}

/**
 * The version of a trusted-local-copy install, or null.
 *
 * Read from `openclaw.plugin.json` FIRST: the installer rewrites that file's
 * `version` to the ShieldCortex package version on every copy, and it is the
 * manifest OpenClaw itself loads. The sibling `package.json` the installer
 * writes is a three-key ESM marker (`{name, type, private}`) with no version at
 * all, so reading that alone would report a valid install as version-unknown.
 */
export function readLocalExtensionPluginVersion(home: string): string | null {
  const dir = resolveLocalExtensionInstall(home);
  if (!dir) return null;
  for (const file of ['openclaw.plugin.json', 'package.json']) {
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf-8')) as { version?: unknown };
      if (typeof parsed.version === 'string' && parsed.version.trim()) return parsed.version.trim();
    } catch {
      // unreadable/unparseable — try the next, then give up
    }
  }
  return null;
}

/**
 * Resolve the realtime plugin's on-disk install directory (the one containing
 * its package.json), or null when no install can be found.
 */
export function resolveRealtimePluginInstallPath(home: string): string | null {
  const newest = newestRealtimeInstall(home);
  // 1. installPath recorded in installs.json — use it only when it is the
  //    newest on-disk build. A leftover generation dir (4.54.15) sitting
  //    next to a 5.0.0 install is how doctor reported "v5.0.0 running,
  //    v4.54.15 on disk" after OpenClaw hashed a new project.
  try {
    const file = installsJsonPath(home);
    if (fs.existsSync(file)) {
      const json = JSON.parse(fs.readFileSync(file, 'utf-8')) as {
        installRecords?: Record<string, { installPath?: unknown }>;
      };
      const p = json.installRecords?.[PLUGIN_ID]?.installPath;
      if (typeof p === 'string' && hasPackageJson(p)) {
        if (!newest) return p;
        const recorded = readPackageVersionAt(p);
        const latest = readPackageVersionAt(newest);
        if (
          recorded && latest && semver.valid(recorded) && semver.valid(latest) &&
          semver.gte(recorded, latest)
        ) {
          return p;
        }
      }
    }
  } catch {
    // fall through to the newest on-disk install
  }

  return newest;
}

/**
 * The realtime plugin's actually-installed version, read from the on-disk
 * package.json (ground truth). Falls back to the trusted-local-copy install in
 * `~/.openclaw/extensions` (#226), then to the version recorded in
 * installs.json when no on-disk install resolves. Returns null when the plugin
 * is neither installed nor registered.
 */
export function readInstalledRealtimePluginVersion(home: string): string | null {
  const installPath = resolveRealtimePluginInstallPath(home);
  if (installPath) {
    try {
      const pj = JSON.parse(fs.readFileSync(path.join(installPath, 'package.json'), 'utf-8')) as { version?: unknown };
      if (typeof pj.version === 'string') return pj.version;
    } catch {
      // fall through to the recorded version
    }
  }

  // #226: the trusted-local-copy install. Checked before installs.json because
  // it is a REAL install of a REAL build, where the installs.json record is a
  // registry entry that may be stale — and on a local-copy host there is no
  // installs.json at all, which is exactly how this install path came to read
  // as "not installed on this host".
  const localVersion = readLocalExtensionPluginVersion(home);
  if (localVersion) return localVersion;

  // Last resort: the version recorded in installs.json (may be stale on
  // OpenClaw >= 2026.6.1, but better than nothing on layouts we can't resolve).
  try {
    const json = JSON.parse(fs.readFileSync(installsJsonPath(home), 'utf-8')) as {
      installRecords?: Record<string, { version?: unknown; resolvedVersion?: unknown }>;
    };
    const rec = json.installRecords?.[PLUGIN_ID];
    const v = rec?.version ?? rec?.resolvedVersion;
    return typeof v === 'string' ? v : null;
  } catch {
    return null;
  }
}

// ── Managed-project manifest (the EOVERRIDE-drift surface) ──────────────────
//
// OpenClaw installs each plugin into its own npm "project" under
// `~/.openclaw/npm/projects/<name>-<hash>/`, whose generated package.json holds
// the managed `dependencies` (peer pins), `overrides` (imported from OpenClaw's
// bundled pnpm-workspace.yaml), and an `openclaw.managedPeerDependencies` block.
// That manifest — NOT the plugin's published package.json — is where the
// EOVERRIDE trap lives.

const PROJECTS_SUBDIR = path.join('.openclaw', 'npm', 'projects');

/**
 * The OpenClaw managed-project ROOT for the realtime plugin (the dir whose
 * package.json carries the managed dependencies/overrides), or null.
 *
 * The recorded install path may point at the project root OR the nested package
 * dir depending on layout, so we walk up to the direct child of `npm/projects`
 * rather than assuming a fixed depth.
 */
export function resolveRealtimeProjectDir(home: string): string | null {
  const projects = path.join(home, PROJECTS_SUBDIR);
  const installPath = resolveRealtimePluginInstallPath(home);
  if (installPath) {
    let cur = installPath;
    for (let i = 0; i < 8; i++) {
      if (path.dirname(cur) === projects) {
        return fs.existsSync(path.join(cur, 'package.json')) ? cur : null;
      }
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  // Fallback: scan the projects dir for the realtime project root.
  try {
    for (const dir of fs.readdirSync(projects)) {
      if (dir.includes(PLUGIN_ID) && fs.existsSync(path.join(projects, dir, 'package.json'))) {
        return path.join(projects, dir);
      }
    }
  } catch {
    // no projects dir
  }
  return null;
}

/** A package pinned in BOTH `dependencies` and `overrides` at DIFFERENT
 * versions — the exact shape that makes npm's `assertRootOverrides` throw
 * `EOVERRIDE` on the next `openclaw plugins install` / `openclaw update`. */
export interface EoverrideRiskPin {
  name: string;
  dependencyVersion: string;
  overrideVersion: string;
}

/**
 * Find EOVERRIDE-risk pins in an OpenClaw managed-project manifest: packages
 * present as BOTH a direct dependency (a managed peer pin) AND a managed
 * override, with mismatched versions. OpenClaw never advances the dependency
 * pin while its bundled workspace overrides advance each release, so they drift
 * apart and npm refuses the install — disabling the plugin. Same-version
 * co-presence is accepted by npm and is NOT reported (only the drift is).
 *
 * Pure — takes a parsed manifest object so it can be unit-tested without disk.
 */
export function findEoverrideRiskPins(manifest: unknown): EoverrideRiskPin[] {
  if (!manifest || typeof manifest !== 'object') return [];
  const m = manifest as { dependencies?: unknown; overrides?: unknown };
  const deps = m.dependencies && typeof m.dependencies === 'object' ? (m.dependencies as Record<string, unknown>) : {};
  const overrides = m.overrides && typeof m.overrides === 'object' ? (m.overrides as Record<string, unknown>) : {};
  const risks: EoverrideRiskPin[] = [];
  for (const [name, depV] of Object.entries(deps)) {
    const ovV = overrides[name];
    // Only string↔string mismatches are the EOVERRIDE trap. Nested override
    // objects ({".": "x"}) aren't how OpenClaw pins these, so skip non-strings.
    if (typeof depV === 'string' && typeof ovV === 'string' && depV !== ovV) {
      risks.push({ name, dependencyVersion: depV, overrideVersion: ovV });
    }
  }
  return risks;
}

/**
 * Find LATENT EOVERRIDE pins: packages present as BOTH a managed-peer
 * dependency pin AND a managed override, REGARDLESS of whether the versions
 * currently match.
 *
 * findEoverrideRiskPins only catches a *current* mismatch, but the field
 * failure on edith (2026-06-14) proved the mismatch is created DURING
 * `openclaw plugins install`: OpenClaw refreshes the override from its bundled
 * workspace (hono 4.12.18 → 4.12.21) while preserving the stale dependency pin
 * via `nextDependencies[x] = dependencies[x] ?? spec`. At rest the manifest
 * looked clean, so repair stripped nothing and its own reinstall threw
 * EOVERRIDE. Any co-present pin is therefore a latent landmine — the dep pin
 * and the override are maintained by independent mechanisms that drift on the
 * next override bump. Stripping the dep pin lets the reinstall re-derive it at
 * the (current) override version, so they converge.
 *
 * Pure — takes a parsed manifest object so it can be unit-tested without disk.
 */
export function findLatentEoverridePins(manifest: unknown): string[] {
  if (!manifest || typeof manifest !== 'object') return [];
  const m = manifest as { dependencies?: unknown; overrides?: unknown };
  const deps = m.dependencies && typeof m.dependencies === 'object' ? (m.dependencies as Record<string, unknown>) : {};
  const overrides = m.overrides && typeof m.overrides === 'object' ? (m.overrides as Record<string, unknown>) : {};
  const latent: string[] = [];
  for (const [name, depV] of Object.entries(deps)) {
    if (typeof depV === 'string' && typeof overrides[name] === 'string') latent.push(name);
  }
  return latent;
}

/**
 * Remove the named managed-peer pins from a project manifest's `dependencies`
 * AND its `openclaw.managedPeerDependencies` tracking list, in place, returning
 * the same object. Overrides are deliberately left untouched — OpenClaw owns
 * those and the override must remain to govern the re-derived version. This is
 * the proven manual remediation: with the dep pin gone, the next install
 * re-derives it at the current override version instead of preserving a stale
 * value.
 */
export function stripManagedPinsFromManifest(
  manifest: Record<string, unknown>,
  names: string[],
): Record<string, unknown> {
  if (!manifest || typeof manifest !== 'object' || names.length === 0) return manifest;
  const deps = manifest.dependencies;
  if (deps && typeof deps === 'object') {
    for (const n of names) delete (deps as Record<string, unknown>)[n];
  }
  const oc = manifest.openclaw;
  if (oc && typeof oc === 'object') {
    const mpd = (oc as { managedPeerDependencies?: unknown }).managedPeerDependencies;
    if (Array.isArray(mpd)) {
      (oc as { managedPeerDependencies: unknown[] }).managedPeerDependencies = mpd.filter(
        (x) => !names.includes(x as string),
      );
    }
  }
  return manifest;
}

/**
 * PR A r29 (Sol r27 SF1): the ONE replacement-preparation decision of the
 * managed-pin step, shared by Doctor's offer and the repair, so the repair is
 * offered only where it would get past this step. From exactly the admitted
 * manifest bytes (`admittedText`): parse, strip the co-present (latent)
 * peer pins, advance a stale `shieldcortex` pin to `selfVersion`, serialize
 * (2-space JSON plus a newline) and check the result against `cap`. Any
 * throw on the way (a `RangeError` from a deeply nested value included) and
 * a result over the cap are fixed-text, path-free refusals — never an
 * exception. The repair still runs its fresh before-backup gate immediately
 * before writing anything.
 */
export const MANAGED_REPLACEMENT_TOO_LARGE = 'the managed project\'s package.json would be larger than 256 KiB once rewritten (the most this repair reads back and verifies)';
export const MANAGED_REPLACEMENT_UNPREPARED = 'the managed project\'s package.json could not be prepared for rewriting (its JSON could not be written out again, for example because a value is nested too deeply)';
export type ManagedReplacement =
  | { ok: true; text: string; latentPins: string[]; staleShieldcortex: boolean }
  | { ok: false; reason: string };
export function prepareManagedReplacement(admittedText: string, selfVersion: string | null, cap: number): ManagedReplacement {
  let text: string;
  let latentPins: string[];
  let staleShieldcortex: boolean;
  try {
    const work = JSON.parse(admittedText) as unknown;
    if (!work || typeof work !== 'object' || Array.isArray(work)) return { ok: false, reason: MANAGED_REPLACEMENT_UNPREPARED };
    const manifest = work as Record<string, unknown>;
    latentPins = findLatentEoverridePins(manifest);
    const deps = (typeof manifest.dependencies === 'object' && manifest.dependencies
      ? manifest.dependencies
      : {}) as Record<string, unknown>;
    staleShieldcortex = typeof deps.shieldcortex === 'string' && !!selfVersion && deps.shieldcortex !== selfVersion;
    // `deps` is the same object the strip mutates in place; shieldcortex is
    // never override-shadowed, so it survives the strip.
    stripManagedPinsFromManifest(manifest, latentPins);
    if (staleShieldcortex && selfVersion) deps.shieldcortex = selfVersion;
    manifest.dependencies = deps;
    text = JSON.stringify(manifest, null, 2) + '\n';
  } catch {
    return { ok: false, reason: MANAGED_REPLACEMENT_UNPREPARED };
  }
  if (Buffer.byteLength(text, 'utf-8') > cap) return { ok: false, reason: MANAGED_REPLACEMENT_TOO_LARGE };
  return { ok: true, text, latentPins, staleShieldcortex };
}

// ── OpenClaw's effective config, for the managed-pin check ONLY (PR A r5) ──
//
// Everything below is read by doctor's `OpenClaw plugin pins` row and the
// managed-pin repair phase, and by nothing else: `update`, setup install, the
// metadata reconcile and the duplicate repair keep main's readers.

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v);
const hasOwn = (o: unknown, key: string): boolean =>
  isPlainObject(o) && Object.prototype.hasOwnProperty.call(o, key);
/** OpenClaw's `normalizePluginPolicyId`: trimmed, lowercased; '' for anything else. */
const policyId = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '');
const REALTIME_POLICY_ID = policyId(PLUGIN_ID);
/** Past this depth a walk below stops and answers "yes, can't tell" (fail closed). */
const MAX_WALK_DEPTH = 64;

/**
 * PR A r6 (TARS: certify a narrow envelope, do not emulate OpenClaw). The
 * managed-pin check certifies ONLY OpenClaw's default scope, as the
 * environment this command runs in describes it, plus the startup files
 * OpenClaw loads (`<state>/.env` and `~/.config/openclaw/gateway.env`, read as
 * startup files below). Only a gateway service process's own environment
 * (what its service manager sets) is out of scope:
 *
 *  - `OPENCLAW_HOME` is unset, or resolves to the home OpenClaw would use
 *    without it (`HOME`, else `USERPROFILE`, else the OS home — OpenClaw
 *    2026.12.2 managed-handoff-runtime.mjs `resolveRawHomeDir` :12384);
 *  - `OPENCLAW_STATE_DIR` is unset or resolves to `<home>/.openclaw`
 *    (`resolveStateDir` :27555–27569);
 *  - `OPENCLAW_PROFILE` is unset or `default` (`normalizeProfileName`
 *    :27461–27467; a named profile moves the state, :27475–27479);
 *  - `OPENCLAW_CONFIG_PATH` is unset or its LITERAL path (`~` expanded,
 *    resolved, never through a link) is `<home>/.openclaw/openclaw.json`
 *    (`resolveConfigPath` :29175). PR A r7 (Sol B1): with no state folder
 *    set, OpenClaw takes its npm and extensions roots from the folder that
 *    PATHNAME is in (:27583–27589), so an alias elsewhere that links to the
 *    default file still moves those roots — `unknown`.
 *
 * A leading `~` is OpenClaw's home; any other relative value resolves
 * against OpenClaw's own working directory, which is not known here.
 * Anything else is `unknown` with `cause: 'override'`.
 *
 * PR A r7 (Sol SF1, Opus SHOULD-FIX-1 / NIT-1): ONE home decision for doctor
 * and the managed-pin step. The candidate homes are the one OpenClaw would
 * use (above), the OS home, the invoking user's home (the repair's
 * `resolveUserHome()`: the sudo user's, or as root a `/home/*` user with
 * OpenClaw or Claude state) and the home this command was given. When they
 * all name one folder, that is the scope. When they do not: if none of them
 * holds `.openclaw` (and no override is set, above) it is `absent` —
 * "OpenClaw not detected", exactly as before this PR; otherwise `unknown`
 * with `cause: 'home'`, for doctor and the repair alike.
 *
 * PR A r8 (Sol B1): OpenClaw's CLI fills ABSENT environment keys from its
 * global dotenv files before it resolves any path (dist/cli/run-main.js
 * `shouldLoadCliDotEnv` → dotenv-D5Yi5oQf.mjs `loadCliDotEnv`, which loads
 * `<state dir>/.env` and dotenv-global-CMTOIwtJ.mjs's
 * `~/.config/openclaw/gateway.env`; `loadParsedDotEnvFiles` skips a key the
 * process already has). So when `~/.openclaw/.env` or
 * `~/.config/openclaw/gateway.env` sets any of the four selectors to a value
 * the rules above would refuse, or names one in a form this check does not
 * read, it is `unknown` with `cause: 'override'`. (A workspace `.env` cannot:
 * dotenv-C3gkBiDO.mjs blocks every `OPENCLAW_` key there.) The managed-pin
 * step also launches its OpenClaw children with the four selectors SET to the
 * certified values, so no dotenv file can move their scope.
 *
 * PR A r8 (Sol B4, Opus NIT-1): a probe that fails with anything other than
 * ENOENT/ENOTDIR is "could not inspect", never "not there": the invoking
 * user's home lookup and the `.openclaw` probes of the home decision both
 * answer `unknown` then.
 */
export type ManagedPinScope =
  | { state: 'ok'; home: string; configPath: string }
  | { state: 'absent' }
  | { state: 'unknown'; cause: 'override' | 'home'; text: string };

/** What the home decision reads from the host (a test seam replaces it). */
export interface ManagedPinHomeProbe {
  /** The OS home (`os.homedir()`). */
  osHome(): string | undefined;
  /**
   * The invoking user's home, as the repair resolves it with no OPENCLAW_HOME;
   * null when a folder that answer depends on could not be inspected (r8).
   */
  invokingHome(): string | null | undefined;
  /** Does `<home>/.openclaw` exist? `'unknown'` when it could not be inspected (r8). */
  hasOpenClaw(home: string): boolean | 'unknown';
}

const DEFAULT_HOME_PROBE: ManagedPinHomeProbe = {
  osHome: () => os.homedir(),
  invokingHome: () => invokingUserHomeChecked(OPENCLAW_HOME_MARKERS),
  hasOpenClaw: (home) => {
    try {
      fs.statSync(path.join(home, '.openclaw'));
      return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      return code === 'ENOENT' || code === 'ENOTDIR' ? false : 'unknown';
    }
  },
};
let homeProbeForTest: ManagedPinHomeProbe | null = null;

/** Test seam: replace what the home decision reads from the host (null restores it). */
export function __setManagedPinHomeProbeForTest(probe: ManagedPinHomeProbe | null): void {
  homeProbeForTest = probe;
}

/** OpenClaw's `normalizePathForComparison`: the real path, else the resolved one. */
function comparablePath(p: string): string {
  const resolved = path.resolve(p);
  try {
    return fs.realpathSync.native(resolved);
  } catch {
    return resolved;
  }
}

/** The one display name of the config this check reads (no host path). */
export const MANAGED_PIN_CONFIG_LABEL = '~/.openclaw/openclaw.json';

const SCOPE_TAIL_TEXT = `; this check reads only OpenClaw's default home, ~/.openclaw and ${MANAGED_PIN_CONFIG_LABEL}, so the plugin pins and policy were not checked`;

/** The four OpenClaw scope selectors (see {@link resolveManagedPinScope}). */
const SCOPE_SELECTOR_KEYS = ['OPENCLAW_HOME', 'OPENCLAW_STATE_DIR', 'OPENCLAW_CONFIG_PATH', 'OPENCLAW_PROFILE'] as const;
/**
 * PR A r9 (Sol B2): the environment keys that make OpenClaw's CLI run a
 * command somewhere other than this host. OpenClaw 2026.12.2 has one:
 * `OPENCLAW_CONTAINER` (container-target-B7CRKqAo.mjs:7
 * `maybeRunCliInContainer`, called from cli/run-main.js:11
 * `runCliWithPreparedOutputMode` before any command runs; `--container`
 * defaults to it) re-runs the command with `podman`/`docker exec` inside that
 * container. The managed-pin check refuses when it is set (in this
 * environment or a startup dotenv file it reads), and the step deletes it
 * from every OpenClaw child it launches.
 */
export const MANAGED_PIN_ROUTING_KEYS = ['OPENCLAW_CONTAINER'] as const;

const CONTAINER_ROUTING_TEXT = 'which makes OpenClaw\'s CLI run its commands inside a container instead of on this host';

/** OpenClaw reads at most this much of a dotenv file (dotenv-global-CMTOIwtJ.mjs `MAX_DOTENV_FILE_BYTES`). */
const MAX_DOTENV_BYTES = 1048576;

/**
 * PR A r9 (Opus BLOCKER-1): characters that end a line for OpenClaw's dotenv
 * parser but not for this check (U+2028, U+2029: `^` in a JS multiline
 * regex), or that this check does not read at all (NUL and every other C0
 * control except tab, CR and LF). A startup file holding any of them is
 * `unknown`, whatever it mentions.
 */
const DOTENV_UNREAD_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u2028\u2029]/;

/**
 * PR A r8 (Sol B1): the selector assignments in OpenClaw's global dotenv
 * files under `ocHome` (see {@link resolveManagedPinScope}). Only a file that
 * names a selector at all is parsed, and then strictly: every line must be
 * blank, a `#` comment, or one single-line `[export ]KEY=value` assignment
 * (unquoted, or one pair of single or double quotes with no backslash in
 * double quotes). Anything else — a multi-line or escaped value, `KEY: value`,
 * a file that cannot be read or is not a regular file, or one larger than
 * OpenClaw reads — is `unknown` (fail closed). Keys match case-insensitively.
 * Fixed text, no host path.
 *
 * PR A r9: the container key ({@link MANAGED_PIN_ROUTING_KEYS}) is read the
 * same way (Sol B2), and a file holding a character in
 * {@link DOTENV_UNREAD_CHARS} is `unknown` before anything else (Opus
 * BLOCKER-1: a U+2028 inside a `#` comment line starts an assignment for
 * OpenClaw's parser).
 */
type DotenvKey = (typeof SCOPE_SELECTOR_KEYS)[number] | (typeof MANAGED_PIN_ROUTING_KEYS)[number];
function dotenvSelectorValues(ocHome: string):
  | { state: 'ok'; values: Array<{ label: string; key: DotenvKey; value: string }> }
  | { state: 'unknown'; text: string } {
  const files = [
    { label: '~/.openclaw/.env', file: path.join(ocHome, '.openclaw', '.env') },
    { label: '~/.config/openclaw/gateway.env', file: path.join(ocHome, '.config', 'openclaw', 'gateway.env') },
  ];
  const keys: readonly DotenvKey[] = [...SCOPE_SELECTOR_KEYS, ...MANAGED_PIN_ROUTING_KEYS];
  const mentionOf = (list: readonly string[]): RegExp => new RegExp(`(?<![\\w.-])(?:${list.join('|')})(?![\\w.-])`, 'i');
  const mention = mentionOf(keys);
  const mentionsSelector = mentionOf(SCOPE_SELECTOR_KEYS);
  const assignment = /^\s*(?:export\s+)?([\w.-]+)\s*=\s*('[^'\r\n]*'|"[^"\\\r\n]*"|[^#'"`\r\n]*?)\s*(?:#.*)?$/;
  const values: Array<{ label: string; key: DotenvKey; value: string }> = [];
  for (const { label, file } of files) {
    const startup = `${label}, which OpenClaw's CLI loads at startup,`;
    let text: string;
    try {
      const st = fs.statSync(file);
      if (!st.isFile()) return { state: 'unknown', text: `${startup} is not a regular file, so whether it moves OpenClaw's home, state, config or profile is unknown` };
      if (st.size > MAX_DOTENV_BYTES) return { state: 'unknown', text: `${startup} is larger than this check reads, so whether it moves OpenClaw's home, state, config or profile is unknown` };
      text = fs.readFileSync(file, 'utf-8');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ENOTDIR') continue;
      return { state: 'unknown', text: `${startup} could not be read, so whether it moves OpenClaw's home, state, config or profile is unknown` };
    }
    if (DOTENV_UNREAD_CHARS.test(text)) {
      return { state: 'unknown', text: `${startup} contains a line separator or control character this check does not read, so whether it moves OpenClaw's home, state, config or profile, or where its commands run, is unknown` };
    }
    if (!mention.test(text)) continue;
    const unread = {
      state: 'unknown' as const,
      text: mentionsSelector.test(text)
        ? `${startup} names OpenClaw's home, state, config or profile setting in a form this check does not read`
        : `${startup} names OpenClaw's container setting in a form this check does not read`,
    };
    for (const line of text.split(/\r\n|\r|\n/)) {
      if (!line.trim() || /^\s*#/.test(line)) continue;
      const m = assignment.exec(line);
      if (!m) return unread;
      const key = keys.find((k) => k === m[1].toUpperCase());
      if (!key) {
        if (mention.test(m[1])) return unread;
        continue;
      }
      const raw = m[2];
      const value = raw.length >= 2 && (raw[0] === '"' || raw[0] === "'") && raw.at(-1) === raw[0] ? raw.slice(1, -1) : raw.trim();
      values.push({ label, key, value });
    }
  }
  return { state: 'ok', values };
}

export function resolveManagedPinScope(
  home: string,
  env: NodeJS.ProcessEnv = process.env,
  probe: ManagedPinHomeProbe = homeProbeForTest ?? DEFAULT_HOME_PROBE,
): ManagedPinScope {
  const unknown = (what: string, cause: 'override' | 'home' = 'override'): ManagedPinScope => ({
    state: 'unknown',
    cause,
    text: `${what}${SCOPE_TAIL_TEXT}`,
  });
  const norm = (v: string | undefined): string | undefined => (v?.trim() ? v.trim() : undefined);
  const tildeRe = /^~(?=$|[\\/])/;
  // `resolveUserPath` against a known home; null = relative to an unknown base.
  const userPath = (raw: string, against: string): string | null => {
    if (tildeRe.test(raw)) return path.resolve(raw.replace(tildeRe, () => against));
    return path.isAbsolute(raw) ? path.resolve(raw) : null;
  };
  const safe = (read: () => string | undefined): string | undefined => {
    try {
      return norm(read());
    } catch {
      return undefined;
    }
  };
  const osHome = safe(() => probe.osHome());
  const base = norm(env.HOME) ?? norm(env.USERPROFILE) ?? osHome;
  if (!base || !path.isAbsolute(base)) return unknown('the home OpenClaw would use could not be determined', 'home');

  // The four OpenClaw selectors, against OpenClaw's own home: the environment
  // first, then (r8) each dotenv assignment as if it were the only one set.
  const selectors = (e: NodeJS.ProcessEnv): { doubt: string } | { ocHome: string; explicit: string | undefined } => {
    const rel = (name: string): { doubt: string } => ({ doubt: `${name} is a relative path, which OpenClaw resolves against its own working directory` });
    const explicit = norm(e.OPENCLAW_HOME);
    let ocHome = base;
    if (explicit) {
      const resolved = userPath(explicit, base);
      if (!resolved) return rel('OPENCLAW_HOME');
      if (comparablePath(resolved) !== comparablePath(base)) return { doubt: 'OPENCLAW_HOME points OpenClaw at a home other than the one it uses by default' };
      ocHome = resolved;
    }
    const stateOverride = norm(e.OPENCLAW_STATE_DIR);
    if (stateOverride) {
      const resolved = userPath(stateOverride, ocHome);
      if (!resolved) return rel('OPENCLAW_STATE_DIR');
      if (comparablePath(resolved) !== comparablePath(path.join(ocHome, '.openclaw'))) return { doubt: 'OPENCLAW_STATE_DIR moves OpenClaw\'s state outside ~/.openclaw' };
    }
    const profile = norm(e.OPENCLAW_PROFILE);
    if (profile && profile.toLowerCase() !== 'default') return { doubt: 'OPENCLAW_PROFILE selects a profile whose state is outside ~/.openclaw' };
    const configOverride = norm(e.OPENCLAW_CONFIG_PATH);
    if (configOverride) {
      const resolved = userPath(configOverride, ocHome);
      if (!resolved) return rel('OPENCLAW_CONFIG_PATH');
      // Literal: no realpath (an alias in another folder moves OpenClaw's roots).
      const literal = path.join(ocHome, '.openclaw', 'openclaw.json');
      if (resolved !== literal) {
        return {
          doubt: comparablePath(resolved) === comparablePath(literal)
            ? `OPENCLAW_CONFIG_PATH names ${MANAGED_PIN_CONFIG_LABEL} through another path, and OpenClaw takes its plugin folders from the folder that path is in`
            : `OPENCLAW_CONFIG_PATH names a config other than ${MANAGED_PIN_CONFIG_LABEL}`,
        };
      }
    }
    return { ocHome, explicit };
  };
  // r9 (Sol B2): a command that would run in a container is not on this host.
  for (const key of MANAGED_PIN_ROUTING_KEYS) {
    if (env[key] !== undefined && env[key] !== '') return unknown(`${key} is set, ${CONTAINER_ROUTING_TEXT}`);
  }
  const fromEnv = selectors(env);
  if ('doubt' in fromEnv) return unknown(fromEnv.doubt);
  const { ocHome, explicit } = fromEnv;
  const dotenv = dotenvSelectorValues(ocHome);
  if (dotenv.state === 'unknown') return unknown(dotenv.text);
  for (const v of dotenv.values) {
    if ((MANAGED_PIN_ROUTING_KEYS as readonly string[]).includes(v.key)) {
      if (v.value !== '') return unknown(`${v.label}, which OpenClaw's CLI loads at startup, sets ${v.key}, ${CONTAINER_ROUTING_TEXT}`);
      continue;
    }
    if ('doubt' in selectors({ ...env, [v.key]: v.value })) {
      return unknown(`${v.label}, which OpenClaw's CLI loads at startup, sets ${v.key} to a value other than the default`);
    }
  }

  // One home decision (r7): every candidate must name the same folder.
  // r8 (Sol B4): an invoking-home lookup that could not inspect a folder it
  // depends on is "could not tell", never a dropped candidate.
  let invoking: string | undefined;
  if (!explicit) {
    let got: string | null | undefined;
    try {
      got = probe.invokingHome();
    } catch {
      got = null;
    }
    if (got === null) return unknown('the invoking user\'s home could not be determined (a folder it depends on could not be inspected)', 'home');
    invoking = norm(got);
  }
  const candidates = [base, osHome, explicit ? ocHome : invoking, home]
    .filter((h): h is string => !!h && path.isAbsolute(h));
  const real = new Set(candidates.map(comparablePath));
  if (real.size > 1) {
    // r8 (Sol B4, Opus NIT-1): only a CONFIRMED absence under every
    // candidate is "not detected"; a probe that could not inspect is not.
    const found = candidates.map((h) => probe.hasOpenClaw(h));
    if (found.every((f) => f === false)) return { state: 'absent' };
    return unknown(`this command and OpenClaw may use different homes (HOME, the OS home and the invoking user's home are not all the same folder, as under sudo)${found.includes(true) ? '' : ', and whether OpenClaw is under one of them could not be checked'}`, 'home');
  }
  return { state: 'ok', home, configPath: path.join(home, '.openclaw', 'openclaw.json') };
}

/** Why the effective config could not be judged. */
export type ManagedPinConfigDoubt = 'scope' | 'unreadable' | 'parse' | 'include' | 'substitution' | 'shape';

/**
 * One read of the effective config, shared by the policy and the selection
 * checks of one phase. `unknown` carries fixed text (no host path).
 */
export type ManagedPinConfig =
  | { state: 'ok'; scope: Extract<ManagedPinScope, { state: 'ok' }>; config: Record<string, unknown> }
  | { state: 'missing'; scope: Extract<ManagedPinScope, { state: 'ok' }> }
  | { state: 'unknown'; cause: ManagedPinConfigDoubt; text: string };

/** Does `$include` appear on `o` or below it (arrays included)? Past the depth cap: yes. */
function hasConfigInclude(o: unknown, depth = 0): boolean {
  if (!o || typeof o !== 'object') return false;
  if (depth > MAX_WALK_DEPTH) return true;
  if (hasOwn(o, '$include')) return true;
  return Object.values(o as Record<string, unknown>).some((v) => hasConfigInclude(v, depth + 1));
}

/** Does a `${…}` substitution appear in a string, key or value at or below `v`? Past the depth cap: yes. */
function hasSubstitution(v: unknown, depth = 0): boolean {
  if (typeof v === 'string') return v.includes('${');
  if (!v || typeof v !== 'object') return false;
  if (depth > MAX_WALK_DEPTH) return true;
  return Object.entries(v as Record<string, unknown>).some(([k, x]) =>
    (!Array.isArray(v) && k.includes('${')) || hasSubstitution(x, depth + 1));
}

/** The keys of `o` that name the realtime plugin (normalised as OpenClaw does). */
function realtimeKeys(o: unknown): string[] {
  return isPlainObject(o) ? Object.keys(o).filter((k) => policyId(k) === REALTIME_POLICY_ID) : [];
}

/**
 * PR A r5 (Sol SF2, Opus NIT-1): `$include` where it can change THIS
 * plugin's policy or selection. OpenClaw merges an include only into the
 * object that holds it (managed-handoff-runtime.mjs :28838–28891), so these
 * are: the root, `plugins` itself, `plugins.enabled` / `allow` / `deny` /
 * `load` (anywhere inside, arrays included), `plugins.entries` and
 * `plugins.installs` themselves, and the realtime plugin's own entry (not
 * its `config` object, r6) and install record. An include inside ANOTHER
 * plugin's entry, or outside `plugins`, cannot.
 */
function includeAffectsRealtime(cfg: Record<string, unknown>): boolean {
  if (hasOwn(cfg, '$include')) return true;
  const p = cfg.plugins;
  if (Array.isArray(p)) return hasConfigInclude(p);
  if (!isPlainObject(p)) return false;
  if (hasOwn(p, '$include')) return true;
  if (['enabled', 'allow', 'deny', 'load'].some((k) => hasConfigInclude(p[k]))) return true;
  for (const k of ['entries', 'installs']) {
    const o = p[k];
    if (Array.isArray(o) ? hasConfigInclude(o) : hasOwn(o, '$include')) return true;
    if (realtimeKeys(o).some((key) => realtimeRecordInclude(k, (o as Record<string, unknown>)[key]))) return true;
  }
  return false;
}

/**
 * The realtime plugin's own entry or install record. PR A r6 (Opus NIT-3):
 * an include nested in the ENTRY's own `config` object merges into that
 * object only, so it cannot change the entry's `enabled` and is not counted
 * (the same reasoning as a `${…}` there). Anywhere else in the entry, an own
 * `$include` on it, or anywhere in the install record counts.
 */
function realtimeRecordInclude(container: string, value: unknown): boolean {
  if (container !== 'entries' || !isPlainObject(value)) return hasConfigInclude(value);
  if (hasOwn(value, '$include')) return true;
  return Object.entries(value).some(([k, v]) => k !== 'config' && hasConfigInclude(v));
}

/**
 * PR A r5 (Sol B2): OpenClaw resolves `${VAR}` in config strings before it
 * uses them (managed-handoff-runtime.mjs :5248–5262, :70133–70147). This
 * check does not, so a substitution where it can change this plugin's policy
 * or selection — `plugins.enabled` / `allow` / `deny` / `load`, the keys of
 * `plugins.entries`, the realtime entry's `enabled`, its install record — is
 * not read as literal evidence. (Escaped `$${…}` is counted too: stricter.)
 * The realtime entry's own `config` (where secrets may use `${…}`) is not
 * policy and is not counted.
 */
function substitutionAffectsRealtime(cfg: Record<string, unknown>): boolean {
  const p = cfg.plugins;
  if (!isPlainObject(p)) return false;
  if (['enabled', 'allow', 'deny', 'load'].some((k) => hasSubstitution(p[k]))) return true;
  const entries = p.entries;
  if (isPlainObject(entries)) {
    if (Object.keys(entries).some((k) => k.includes('${'))) return true;
    if (realtimeKeys(entries).some((k) => hasSubstitution((entries[k] as { enabled?: unknown } | null)?.enabled))) return true;
  }
  const installs = p.installs;
  if (isPlainObject(installs)) {
    if (Object.keys(installs).some((k) => k.includes('${'))) return true;
    if (realtimeKeys(installs).some((k) => hasSubstitution(installs[k]))) return true;
  }
  return false;
}

/**
 * Read the effective config once (see {@link resolveManagedPinScope}).
 * Missing is `missing`; anything this check cannot judge as literal evidence
 * for the realtime plugin is `unknown`, with wording that says which (PR A r5,
 * Sol SF3): a file that could not be parsed is not claimed to be JSON5, a
 * file that uses includes is not called broken, and what was not verified is
 * the plugin POLICY. No rewrite advice.
 */
export function readManagedPinConfig(home: string, scope: ManagedPinScope = resolveManagedPinScope(home)): ManagedPinConfig {
  if (scope.state === 'unknown') return { state: 'unknown', cause: 'scope', text: scope.text };
  if (scope.state === 'absent') return { state: 'unknown', cause: 'scope', text: 'OpenClaw was not detected under any home this command could use, so the plugin policy was not read' };
  const label = MANAGED_PIN_CONFIG_LABEL;
  // PR A r7 (Sol B2): a regular file, checked before it is opened (a FIFO
  // would block the read; a folder or socket is not a config).
  // r29 (Sol r27 B1): "no config" only as an OBSERVED absence
  // (observedAbsence: `lstat` ENOENT up to an existing real folder); a
  // dangling link or ENOTDIR on the way is could not be read.
  const missingConfig = (err: unknown): boolean =>
    (err as NodeJS.ErrnoException).code === 'ENOENT' && observedAbsence(scope.home, scope.configPath) === 'absent';
  try {
    if (!fs.statSync(scope.configPath).isFile()) {
      return { state: 'unknown', cause: 'unreadable', text: `${label} is not a regular file, so the plugin policy was not verified` };
    }
  } catch (err) {
    if (missingConfig(err)) return { state: 'missing', scope };
    return { state: 'unknown', cause: 'unreadable', text: `${label} cannot be read, so the plugin policy was not verified` };
  }
  let raw: string;
  try {
    raw = fs.readFileSync(scope.configPath, 'utf-8');
  } catch (err) {
    if (missingConfig(err)) return { state: 'missing', scope };
    return { state: 'unknown', cause: 'unreadable', text: `${label} cannot be read, so the plugin policy was not verified` };
  }
  let cfg: unknown;
  try {
    cfg = JSON.parse(raw);
  } catch {
    return {
      state: 'unknown',
      cause: 'parse',
      text: `${label} could not be parsed as strict JSON (it may use JSON5 syntax, which OpenClaw also reads, or it may have a syntax error), so the plugin policy was not verified`,
    };
  }
  if (!isPlainObject(cfg)) return { state: 'unknown', cause: 'unreadable', text: `${label} is not a JSON object, so the plugin policy was not verified` };
  if (includeAffectsRealtime(cfg)) {
    return {
      state: 'unknown',
      cause: 'include',
      text: `${label} uses \`$include\` where this plugin's policy or load paths are set, and this check does not resolve includes, so the plugin policy was not verified. Nothing is wrong with the config because of this`,
    };
  }
  if (substitutionAffectsRealtime(cfg)) {
    return {
      state: 'unknown',
      cause: 'substitution',
      text: `${label} uses a \`\${…}\` substitution in this plugin's policy or load paths, and this check does not resolve substitutions, so the plugin policy was not verified. Nothing is wrong with the config because of this`,
    };
  }
  return { state: 'ok', scope, config: cfg };
}

// ── The realtime plugin's policy, as one snapshot (PR A) ────────────────────

/**
 * What OpenClaw's config says about loading the realtime plugin, normalised
 * the way OpenClaw 2026.12.2 does (config-state-*.mjs
 * `resolvePluginActivationStateShared`, managed-handoff-runtime.mjs
 * `normalizePluginsConfigWithResolverCore` / `normalizePluginPolicyId`): ids in
 * `plugins.allow`, `plugins.deny` and the keys of `plugins.entries` are
 * trimmed, lowercased and matched EXACTLY (no prefix or suffix matching).
 *
 *  - `excluded`: the operator's policy keeps it out — `plugins.enabled:
 *    false` (`all-plugins`), `plugins.deny` names it (`denied`), or a non-empty
 *    `plugins.allow` does not name it (`not-allowed`). OpenClaw's own install
 *    would add it to that allow list and remove it from deny, so a repair that
 *    reinstalls would override the policy; it never does. PR A r5 (Sol B1,
 *    Opus BLOCKER-1): every exclusion is judged BEFORE the entry flag — an
 *    entry `enabled: false` never masks an allow-list exclusion (OpenClaw's
 *    own activation may name the entry first, but the install edits the
 *    allow and deny lists whatever the entry says).
 *  - `entry-disabled`: nothing excludes it, and its own entry says
 *    `enabled: false` (what OpenClaw leaves after a failed install
 *    auto-disables it; the repair re-enables).
 *  - `enabled`: positive registration — its entry says `enabled: true`, or the
 *    allow list names it (OpenClaw's allow-only activation). This is config,
 *    not proof the gateway loaded it.
 *  - `not-registered`: nothing excludes or disables it, but nothing registers
 *    it either (no file, no entry, an entry with no flag). OpenClaw's default
 *    would load a non-bundled plugin here; this reader does not count that as
 *    positive evidence.
 *  - `unknown`: see {@link readManagedPinConfig}, plus a field of a type this
 *    reader cannot judge (`shape`).
 */
export type RealtimePluginPolicy =
  | { state: 'enabled'; via: 'entry' | 'allow' }
  | { state: 'not-registered'; why: 'no-config' | 'no-entry' | 'no-flag' }
  | { state: 'entry-disabled' }
  | { state: 'excluded'; by: 'all-plugins' | 'denied' | 'not-allowed' }
  | { state: 'unknown'; cause: ManagedPinConfigDoubt; text: string };

export function readRealtimePluginPolicy(home: string, scope: ManagedPinScope = resolveManagedPinScope(home)): RealtimePluginPolicy {
  return realtimePluginPolicyFrom(readManagedPinConfig(home, scope));
}

/** The policy from a config snapshot already read (one snapshot per phase). */
export function realtimePluginPolicyFrom(read: ManagedPinConfig): RealtimePluginPolicy {
  if (read.state === 'unknown') return { state: 'unknown', cause: read.cause, text: read.text };
  if (read.state === 'missing') return { state: 'not-registered', why: 'no-config' };
  const label = MANAGED_PIN_CONFIG_LABEL;
  const cfg = read.config;
  const shape = (what: string): RealtimePluginPolicy => ({
    state: 'unknown',
    cause: 'shape',
    text: `${label} has a ${what} this check cannot interpret, so the plugin policy was not verified`,
  });
  const plugins = cfg.plugins;
  if (plugins !== undefined && !isPlainObject(plugins)) return shape('`plugins` field');
  const p = (plugins ?? {}) as Record<string, unknown>;
  if (p.enabled !== undefined && typeof p.enabled !== 'boolean') return shape('`plugins.enabled` value');
  if (p.deny !== undefined && !Array.isArray(p.deny)) return shape('`plugins.deny` value');
  if (p.allow !== undefined && !Array.isArray(p.allow)) return shape('`plugins.allow` value');
  if (p.entries !== undefined && !isPlainObject(p.entries)) return shape('`plugins.entries` value');
  // PR A r13 (Sol r11 BLOCKER): OpenClaw's config schema requires arrays of
  // STRINGS here (`plugins: strictObject({ enabled: boolean(), allow:
  // array(string()), deny: array(string()), ... entries: record(string(),
  // PluginEntrySchema) })`, dist/zod-schema-C7sFMh7S.mjs:33) and its config
  // validator rejects the whole file on a schema failure
  // (dist/validation-core-0R4o2uR2.mjs:22). A non-string member is therefore
  // not a policy this check may read past: dropping it could turn an
  // operator's exclusion into "enabled". Unknown instead.
  if (Array.isArray(p.deny) && p.deny.some((m) => typeof m !== 'string')) return shape('`plugins.deny` member');
  if (Array.isArray(p.allow) && p.allow.some((m) => typeof m !== 'string')) return shape('`plugins.allow` member');
  // r13: every entry this reader walks is held to the same schema
  // (`PluginEntrySchema = strictObject({ enabled: boolean().optional(), ...
  // })`, dist/zod-schema.root-support-cbigp4fq.mjs:7): a non-object entry or
  // a non-boolean `enabled` on ANY entry makes OpenClaw reject the config.
  // (The realtime entry keeps its own, more specific text below.)
  for (const [key, value] of Object.entries((p.entries ?? {}) as Record<string, unknown>)) {
    if (policyId(key) === REALTIME_POLICY_ID) continue;
    if (!isPlainObject(value)) return shape('`plugins.entries` member');
    if (value.enabled !== undefined && typeof value.enabled !== 'boolean') return shape('`plugins.entries` member\'s `enabled` value');
  }
  // PR A r14 (TARS): the rest of OpenClaw's strict `plugins` shape
  // (openclaw-managed-shapes: zod-schema-C7sFMh7S.mjs:33 and
  // zod-schema.root-support-cbigp4fq.mjs:7). A key `plugins` does not define
  // (a typo, or the retired `installs`, whose records OpenClaw would merge
  // over its index), a `slots` of the wrong shape, or an entry with a field
  // `PluginEntrySchema` does not define or types differently, makes OpenClaw
  // reject the config: the policy is unknown.
  if (Object.keys(p).some((k) => !PLUGINS_KEYS.includes(k))) return shape('`plugins` key');
  // (`plugins.load` is held to its strict shape — only `paths`, a list of
  // strings — by the selection reader, `configuredLoadPathsDoubt`, which runs
  // in Doctor, the preflight and the postflight sample alike.)
  if (p.slots !== undefined && !pluginsSlotsShape(p.slots)) return shape('`plugins.slots` value');
  for (const [key, value] of Object.entries((p.entries ?? {}) as Record<string, unknown>)) {
    if (policyId(key) === REALTIME_POLICY_ID) continue;
    if (!otherPluginEntryShape(value)) return shape('`plugins.entries` member');
  }
  // Entry keys are normalised too; like OpenClaw, later keys for the same id
  // override earlier flags.
  let entry = false;
  let entryEnabled: boolean | undefined;
  for (const [key, value] of Object.entries((p.entries ?? {}) as Record<string, unknown>)) {
    if (policyId(key) !== REALTIME_POLICY_ID) continue;
    if (!isPlainObject(value)) return shape(`\`plugins.entries.${PLUGIN_ID}\` value`);
    if (value.enabled !== undefined && typeof value.enabled !== 'boolean') return shape(`\`plugins.entries.${PLUGIN_ID}.enabled\` value`);
    if (!realtimePluginEntryShape(value)) return shape(`\`plugins.entries.${PLUGIN_ID}\` value`);
    entry = true;
    if (typeof value.enabled === 'boolean') entryEnabled = value.enabled;
  }
  const allow = ((p.allow ?? []) as unknown[]).map(policyId).filter(Boolean);
  const deny = ((p.deny ?? []) as unknown[]).map(policyId).filter(Boolean);
  const allowed = allow.includes(REALTIME_POLICY_ID);
  // Exclusion dominates (r5): all three before the entry flag.
  if (p.enabled === false) return { state: 'excluded', by: 'all-plugins' };
  if (deny.includes(REALTIME_POLICY_ID)) return { state: 'excluded', by: 'denied' };
  if (allow.length > 0 && !allowed) return { state: 'excluded', by: 'not-allowed' };
  if (entryEnabled === false) return { state: 'entry-disabled' };
  if (entryEnabled === true) return { state: 'enabled', via: 'entry' };
  if (allowed) return { state: 'enabled', via: 'allow' };
  return { state: 'not-registered', why: entry ? 'no-flag' : 'no-entry' };
}

/** Which operator policy excludes the plugin, as row text. */
export const POLICY_EXCLUSION_TEXT: Record<'all-plugins' | 'denied' | 'not-allowed', string> = {
  'all-plugins': 'plugins.enabled is false, so no plugin loads',
  denied: 'plugins.deny names it',
  'not-allowed': 'plugins.allow does not name it',
};
