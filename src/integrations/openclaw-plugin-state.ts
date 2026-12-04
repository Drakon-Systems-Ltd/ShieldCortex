import fs from 'fs';
import path from 'path';
import semver from 'semver';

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

/** Read+parse the realtime managed-project manifest, or null. */
export function readRealtimeProjectManifest(home: string): Record<string, unknown> | null {
  const dir = resolveRealtimeProjectDir(home);
  if (!dir) return null;
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf-8')) as Record<string, unknown>;
  } catch {
    return null;
  }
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
 * Whether openclaw.json disables the realtime plugin, as one of three answers:
 * `disabled` (`plugins.entries.shieldcortex-realtime.enabled === false`, the
 * state OpenClaw leaves it in after an install failure auto-disables it),
 * `not-disabled` (the file says otherwise, or there is no file), or `unknown`
 * (the file is there but cannot be read, is not strict JSON — OpenClaw also
 * accepts JSON5, which this reader does not — or is not a JSON object). A
 * file that cannot be read is never evidence that the plugin is enabled.
 */
export type RealtimePluginEnabledState =
  | { state: 'disabled' }
  | { state: 'not-disabled' }
  | { state: 'unknown'; reason: string };

export function readRealtimePluginEnabledState(home: string): RealtimePluginEnabledState {
  let raw: string;
  try {
    raw = fs.readFileSync(path.join(home, '.openclaw', 'openclaw.json'), 'utf-8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'not-disabled' };
    return { state: 'unknown', reason: 'cannot be read' };
  }
  let cfg: unknown;
  try {
    cfg = JSON.parse(raw);
  } catch {
    return { state: 'unknown', reason: 'is not strict JSON (JSON5 configs are not read here)' };
  }
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) return { state: 'unknown', reason: 'is not a JSON object' };
  const entries = (cfg as { plugins?: { entries?: Record<string, { enabled?: unknown } | undefined> } }).plugins?.entries;
  return entries?.[PLUGIN_ID]?.enabled === false ? { state: 'disabled' } : { state: 'not-disabled' };
}

/** True when openclaw.json explicitly disables the realtime plugin
 * (`plugins.entries.shieldcortex-realtime.enabled === false`). An unreadable
 * config is `false` here; callers that must not treat that as "enabled" use
 * {@link readRealtimePluginEnabledState}. */
export function isRealtimePluginDisabledInConfig(home: string): boolean {
  return readRealtimePluginEnabledState(home).state === 'disabled';
}
