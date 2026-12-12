import fs from 'fs';
import os from 'os';
import path from 'path';
import { createRequire } from 'module';
import semver from 'semver';
import {
  resolveRealtimePluginInstallPath,
  readInstalledRealtimePluginVersion,
  resolveLocalExtensionInstall,
} from './openclaw-plugin-state.js';
import {
  readLatestBootRoster,
  findRegistrationSince,
  findGatewayAttributedRegistrationSince,
} from './openclaw-gateway-roster.js';
import { readRunningGatewayProcess } from './openclaw-gateway-process.js';
import { REALTIME_PLUGIN_PACKAGE, exactPluginPin, realtimePluginInstallArgs } from '../setup/openclaw-plugin-spec.js';
import { observedAbsence } from './openclaw-observed-absence.js';

/**
 * Reconciling OpenClaw plugin-install state across its three authoritative
 * layers, and reading the SQLite install index that OpenClaw 2026.6.1+ treats
 * as ground truth. The index lives in `~/.openclaw/state/openclaw.sqlite`: in
 * the `installed_plugin_index` table up to 2026.10.x, and in the
 * `config_machine_state` row `plugins.installedIndex` from 2026.11.x, whose
 * migration drops the old table (#260). Both are read; the new row wins.
 *
 * Field incident #74 (aiquant, 2026-07-11): after a disable→enable→restart
 * cycle the realtime interceptor was `enabled:true` in config yet ABSENT from
 * the loaded roster — a security fail-open (protection reports ON while OFF).
 * The root cause was a conflict between the legacy
 * `~/.openclaw/plugins/installs.json` and the shared SQLite
 * `installed_plugin_index`; a toggled plugin re-resolves its install record
 * from the conflicted index and gets silently dropped.
 *
 * This module adds the missing SQLite read + a PURE reconciler that classifies
 * the state and recommends the correct remediation — crucially, routing
 * OpenClaw-tracked plugins through `openclaw plugins update` (not the SC install
 * path, which skips them) and refusing version downgrades.
 */

export const REALTIME_PLUGIN_ID = 'shieldcortex-realtime';

// ── Parsed shapes of the three layers ──────────────────────────────────────

/** One entry from the install index's install records. */
export interface IndexInstallRecord {
  source?: string;
  version?: string;
  resolvedVersion?: string;
  installPath?: string;
}

/** One entry from the install index's plugin list. */
export interface IndexPluginEntry {
  pluginId: string;
  enabled?: boolean;
  origin?: string;
  rootDir?: string;
}

/** The install index, parsed (from either SQLite layout). */
export interface PluginIndexRow {
  installRecords: Record<string, IndexInstallRecord>;
  plugins: IndexPluginEntry[];
  warning?: string | null;
  generatedAtMs?: number;
}

/** The legacy `installs.json` record for a plugin. */
export interface InstallsJsonRecord {
  version?: string | null;
  installPath?: string | null;
}

/**
 * What `~/.openclaw/openclaw.json` says about this plugin — INCLUDING whether
 * we could read the file at all.
 *
 * `readable` is the field this type exists for. Before it, a truncated,
 * permission-denied or half-written openclaw.json was caught by the same
 * `catch` as a file with no entry, and both produced `{ enabled: null, inAllow:
 * false }`. "We could not read the config" then classified identically to "the
 * config says nothing" — so an unreadable file became a confident verdict about
 * a state we had no evidence for, in whichever direction the rules happened to
 * fall. Cannot-read is now its own answer.
 *
 * `present` distinguishes the two readable-absence cases: no file on disk at
 * all (a host that never configured OpenClaw) versus a file that parsed fine
 * and simply has no entry for us (the #222 wipe).
 */
export interface ConfigEnableState {
  enabled: boolean | null;
  inAllow: boolean;
  /** False ⇒ the file exists but could not be read/parsed. Optional so
   *  pre-existing callers and fixtures keep meaning "readable". */
  readable?: boolean;
  /** False ⇒ no openclaw.json on disk. Optional for the same reason. */
  present?: boolean;
}

export interface ReconcileInput {
  pluginId: string;
  /** The version the package expects to be enforcing (pkg.version). */
  expectedVersion: string;
  /**
   * `~/.openclaw/openclaw.json` → plugins.entries[id].enabled + plugins.allow.
   *
   * `readable` distinguishes "the file says this plugin is not registered" from
   * "the file could not be read" — both previously collapsed to
   * `{enabled:null, inAllow:false}`, which would let a corrupt config convict a
   * host as UNPROTECTED (#222). Both flags default to true/present so existing
   * callers and fixtures keep their meaning.
   */
  config: ConfigEnableState;
  /** Legacy installs.json record, or null when absent. */
  installsJson: InstallsJsonRecord | null;
  /** Parsed latest SQLite index row, or null when the index is unreadable. */
  index: PluginIndexRow | null;
  /**
   * The install index EXISTS but could not be read (#260, Sol finding 4): a
   * row that does not parse, has the wrong shape, is over the size cap, or a
   * DB the binding could not open. `index` is null either way; this is what
   * keeps "could not read it" apart from "there is none". Only an unreadable
   * index sets it. Optional: callers that inject `index` directly (and every
   * earlier fixture) leave it unset, which keeps their meaning.
   */
  indexUnreadable?: boolean;
  /** Ground-truth version from the plugin's on-disk package.json, or null. */
  onDiskVersion: string | null;
  /**
   * A VALID plugin build found on disk, with its version unread or unreadable
   * (#226).
   *
   * The trusted-local-copy install — `~/.openclaw/extensions/<id>` — has no
   * installs.json record, no SQLite index record and no npm project dir, so
   * before this field the reconciler saw a host with a working, gateway-loaded
   * plugin and concluded nothing was installed. Paired with the enabled config
   * stanza that same installer writes, the verdict was `enabled-not-installed`:
   * a red FAIL saying the box boots unprotected, about a protected box.
   *
   * It is a PATH, not a directory listing: `resolveLocalExtensionInstall`
   * requires both `index.js` and `openclaw.plugin.json` before returning one,
   * so a bare or half-copied directory left behind by an interrupted install
   * does not qualify. Trading the false FAIL for a false PASS would be the
   * worse bug — that is the #222 shape.
   */
  onDiskInstallPath?: string | null;
  /**
   * Whether the directory the index record's `installPath` names holds a REAL
   * plugin build (#260): a directory whose `openclaw.plugin.json` names this
   * plugin and that has an entry point file (package.json `main`, `index.js`
   * or `dist/index.js`). `false` = looked and there is no build there (gone,
   * empty, or only leftover metadata): that record is a leftover, not proof
   * of an install. `true` = a build is there. null/undefined = not checked
   * (no record, no usable path, or the check itself failed), which keeps the
   * meaning every earlier fixture had.
   */
  indexInstallPathExists?: boolean | null;
  /**
   * The index record names an absolute `installPath`, but the build check
   * there could not run (EACCES, EIO: `indexInstallPathExists` null) — #260
   * r8, Sol. Unread is not empty: that folder is never counted as one that
   * holds no build.
   */
  indexInstallPathUnreadable?: boolean;
  /**
   * The exact version of the build at the record's `installPath` (its
   * package.json, else its openclaw.plugin.json) — meaningful only when
   * `indexInstallPathExists` is true (#260 r8). A copy OpenClaw's index does
   * not select: below expected it convicts, it never clears the row.
   */
  recordPathVersion?: string | null;
  /**
   * The same check for the `rootDir` on the index's plugins entry for this
   * plugin — the copy OpenClaw SELECTED (#260, Sol finding 3). `true` is
   * independent proof that the index's selection points at a real build even
   * when the record's `installPath` is stale. null/undefined = not checked.
   */
  indexRootDirExists?: boolean | null;
  /**
   * The exact version of the build at the index's selected `rootDir`, read
   * out of that directory (its package.json, else its openclaw.plugin.json) —
   * meaningful only when `indexRootDirExists` is true (#260, Case r2 #1).
   * null/undefined = it could not be read. When the selection is verified this
   * is the ONLY version that can clear the row: the newest build a disk scan
   * finds (`onDiskVersion`) and the index record's version may convict (below
   * expected ⇒ fail) but never stand in for it (r6).
   */
  selectedVersion?: string | null;
  /**
   * The index's plugins entry names an absolute `rootDir`, but the build check
   * there could not run (EACCES, EIO: `indexRootDirExists` null) — #260 r7,
   * Sol. The selected copy is named and unmeasured, so, as with a verified
   * build whose version is unreadable, another copy or a record may convict
   * but never clear the row.
   */
  indexRootDirUnreadable?: boolean;
  /**
   * `~/.openclaw/npm/projects/*` dir names matching the plugin.
   *
   * A DUPLICATE-detection signal, not an installation one (#226). An uninstall
   * routinely leaves one of these behind — `openclaw plugins uninstall` drops
   * the install record and the config stanza and does not always reap the npm
   * project dir — so a directory on its own proves nothing about whether a
   * plugin is installed. See the `installed` computation below.
   */
  projectDirs?: string[];
  /**
   * Plugin ids named on the RUNNING gateway's boot roster line, or null when
   * that line could not be read (#103). This is the only ground truth for what
   * the gateway actually loaded; `index.plugins` merely records what is
   * installed and enabled. Null means "cannot prove", never "healthy".
   */
  liveRoster?: string[] | null;
  /**
   * A plugin registration line was sighted AFTER the boot roster snapshot
   * (#142). The snapshot races registration (169 ms margin observed live), so
   * absence-from-snapshot plus a later sighting is ambiguous — CLI processes
   * write identical lines — and must not convict the host as UNPROTECTED.
   *
   * #216: this flag is ONLY for ambiguous (non-gateway-PID) sightings. A
   * registration whose log PID matches the running gateway is live-load proof
   * and is folded into `liveRoster` / `liveLoadEvidence` instead.
   */
  registrationSeenAfterBoot?: boolean;
  /**
   * #216 — how `loadedInLiveRoster === true` was proven for this gather.
   * - `boot-roster`: named on the current process boot line
   * - `gateway-pid-registration`: post-boot/hot-reload registration attributed
   *   to the running gateway PID (Case #213 / issue #216)
   * - omitted/null: not proven loaded via live evidence
   */
  liveLoadEvidence?: 'boot-roster' | 'gateway-pid-registration' | null;
}

export type PluginLoadState =
  | 'healthy'
  | 'not-installed'
  /** Config says enabled, but there is no package on this host to enable. */
  | 'enabled-not-installed'
  /** #222: installed on disk, but no longer registered in openclaw.json —
   *  the #214 installer wipe. Unprotected, and nobody asked for it. */
  | 'installed-not-enabled'
  /** #222: the operator explicitly set enabled:false. Intentional, not damage. */
  | 'disabled-by-operator'
  | 'enabled-not-loaded'
  /** #222: openclaw.json is on disk but could not be read or parsed, so "not
   *  registered" cannot be distinguished from "cannot tell". Unknown is never a
   *  confident verdict. */
  | 'config-unreadable'
  | 'index-unreadable'
  | 'load-unproven'
  | 'version-regressed'
  /** #260 (jarvis r3): the build OpenClaw selected is real, but its version
   *  could not be read and nothing lower was claimed. Not a pass: a version
   *  check that cannot measure does not report one. */
  | 'version-unverified'
  /** #260 r6 (owner ruling): the folders OpenClaw's install index points at
   *  hold no build and its record names a version older than expected, while
   *  a build sits elsewhere on disk. Fails on the STALE RECORD — which copy
   *  runs, and at what version, is unknown; neither version is claimed. */
  | 'stale-index-record'
  | 'conflicted-metadata'
  | 'duplicate-install';

export type ReconcileSeverity = 'ok' | 'warn' | 'fail';

export type RecommendedAction =
  | 'none'
  | 'install'
  | 'update-openclaw-tracked'
  | 'reinstall-pinned'
  | 'dedupe-and-reload'
  /**
   * #222: the package is present and correct; only the openclaw.json
   * registration is missing. Restore the stanza (entry + plugins.allow) — do
   * NOT reinstall. Re-running the installer churns the gateway, does not write
   * the enable flag at all, and (per #214) can wipe the very stanza we are
   * trying to restore.
   */
  | 're-register';

export interface ReconcileVerdict {
  state: PluginLoadState;
  severity: ReconcileSeverity;
  recommendedAction: RecommendedAction;
  enabledInConfig: boolean;
  /**
   * plugins_json carries an enabled entry for the plugin. NOTE: this is the
   * INSTALL index, not the live gateway roster — it says the plugin is
   * installed and enabled, not that the running gateway loaded it (#103).
   */
  loadedInIndex: boolean;
  /**
   * The running gateway's boot roster names the plugin. `null` when that line
   * could not be read — absence of evidence, not evidence of absence.
   */
  loadedInLiveRoster: boolean | null;
  /** The SQLite install index was actually readable (false ⇒ we CANNOT know
   * whether the plugin is loaded — never claim UNPROTECTED off an unreadable index). */
  indexReadable: boolean;
  /**
   * The index is there but could not be read (#260, Sol finding 4) — as
   * opposed to there being no index at all. Absent on hand-built verdicts.
   */
  indexUnreadable?: boolean;
  /** `~/.openclaw/openclaw.json` parsed (false ⇒ every config-derived field
   *  below is absence-of-evidence, not evidence-of-absence). */
  configReadable: boolean;
  /** An openclaw.json exists on disk at all. */
  configPresent: boolean;
  /** An npm install record exists in the SQLite index ⇒ OpenClaw-tracked. */
  openClawTracked: boolean;
  /** The index warning string names this plugin (benign on its own). */
  indexWarnsConflict: boolean;
  /** installs.json and the SQLite index disagree on path or version. */
  metadataConflict: boolean;
  indexVersion: string | null;
  installsJsonVersion: string | null;
  onDiskVersion: string | null;
  expectedVersion: string;
  /**
   * This verdict is `load-unproven` BECAUSE the copy the install index points
   * at holds no build — its selected `rootDir`, or (when no selection is
   * verified) its record's `installPath` — and the running gateway did not
   * prove the load (#260). A build found elsewhere on disk does not clear it:
   * a build on disk is not a selection, and an equal-version record elsewhere
   * is not the selected build. r6: also set on the `version-unverified` the
   * running gateway's proof turns that into (so renderers say the copy holds
   * no build, not that its version "could not be read"), and on
   * `stale-index-record`. False (or absent, on hand-built verdicts) on every
   * other verdict, including other `load-unproven` ones.
   */
  indexPathMissing?: boolean;
  /**
   * No version was measured for the copy the verdict is about (#260): the
   * selected copy holds no build (load proven by the running gateway only),
   * no layer recorded a version at all, or (jarvis r3) the verified selected
   * build's own version could not be read. Never on `healthy` (r4c): the
   * verdict is `version-unverified` (warn), `load-unproven` (warn),
   * `version-regressed` when the claim main would weigh — the disk scan's
   * build, else the install record (Case r5) — is older than expected, or
   * `stale-index-record` (r6) when that record is older than expected but a
   * build elsewhere on disk set it aside.
   * Renderers say "version unverified" — never the expected version, and
   * never the newest build a disk scan found. Absent on every other verdict.
   */
  versionUnverified?: boolean;
  /**
   * The version this verdict measured for the copy it is about, and where it
   * was read (#260, Case r2 #1). `selected-build`: read out of the verified
   * selected `rootDir`. `disk`: the newest build ShieldCortex's own scan found
   * (no selection was checked). `index-record`: only OpenClaw's install record
   * says so. `record-path-build` (r8): read out of the build at the record's
   * `installPath` while the selected copy holds no build — a measured copy,
   * but not the selected one, so it is only ever set to convict. null when
   * nothing was measured. Never the expected version.
   */
  installedVersion?: string | null;
  installedVersionSource?: 'selected-build' | 'disk' | 'index-record' | 'record-path-build' | null;
  reasons: string[];
}

/**
 * A path read out of OpenClaw's files, made safe to put in `reasons` (#260,
 * Case review). Those reach `--json` and verbose terminal output, and the path
 * is whatever the file says: a newline, an ANSI escape or a bidi override in
 * it would forge or hide output. C0/C1 controls, DEL, line/paragraph
 * separators and bidi controls are written as `\u{..}`; anything longer than
 * 512 characters is cut and marked.
 */
export function safeForReason(p: unknown): string {
  const text = typeof p === 'string' ? p : String(p);
  const escaped = text.replace(
    /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g,
    (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`,
  );
  return escaped.length > 512 ? `${escaped.slice(0, 512)}\u2026(truncated)` : escaped;
}

function coerce(v: string | null | undefined): string | null {
  if (!v || typeof v !== 'string') return null;
  const c = semver.valid(v) ?? semver.valid(semver.coerce(v) ?? '');
  return c ?? null;
}

/**
 * #260 r10 (Sol): the ONE rule for a path field of OpenClaw's install index or
 * an install record (`rootDir`, `installPath`), shared by gather, repair's
 * preflight and the prune planner. Only a field that is not there is
 * `absent`. One that is there but empty, blank, not a string, or relative
 * names a folder no one here can find: `unknown` — and unknown refuses
 * pruning and replacement, exactly as `.` does. (An empty string used to be
 * dropped as "names nothing" by preflight and the planner, which then allowed
 * a forced install and scheduled a deletion.) A `path` is only usable: a read
 * of it that fails other than ENOENT/ENOTDIR is still not "absent".
 */
export type IndexPathField =
  | { kind: 'absent' }
  | { kind: 'path'; path: string }
  | { kind: 'unknown'; why: string };

export function indexPathField(value: unknown): IndexPathField {
  if (value === undefined) return { kind: 'absent' };
  if (typeof value !== 'string') return { kind: 'unknown', why: 'is not a string' };
  if (value.trim() === '') return { kind: 'unknown', why: value === '' ? 'is empty' : 'is blank' };
  if (!path.isAbsolute(value)) return { kind: 'unknown', why: `(${safeForReason(value)}) is not an absolute path` };
  return { kind: 'path', path: value };
}

/**
 * #260 r9 (Sol): an index field that names a folder at all — anything but
 * absent ({@link indexPathField}). Such a folder whose build check returned
 * null (a relative or empty path, a permission or I/O error) was NOT checked:
 * it is never "holds no build".
 */
function namesFolder(p: unknown): boolean {
  return indexPathField(p).kind !== 'absent';
}

/** Why a named folder could not be checked (#260 r9): a relative path is never resolved here. */
function uncheckedBecause(p: unknown): string {
  return typeof p === 'string' && path.isAbsolute(p)
    ? 'permission or I/O error'
    : 'not an absolute path, and OpenClaw resolves a relative one against its own working directory, which is not known here';
}

/**
 * Case r5 (#260): the version claim weighed when nothing measured the copy a
 * verdict is about — main's precedence, the disk scan's build if there is
 * one, else OpenClaw's install record. Returned only when that ONE claim is
 * below expected (it convicts as `version-regressed`, flagged
 * `versionUnverified`); otherwise null — a claim at or above expected is not
 * a measurement of what runs, and a stale record is never weighed against a
 * build the scan did find. (r6: where the indexed folders hold no build, such
 * a record still fails — as `stale-index-record`, on the record, not as a
 * version.)
 */
function unmeasuredClaim(
  scanVersion: string | null,
  recordVersion: string | null,
  expected: string | null,
): [string, 'disk' | 'index-record'] | null {
  const claim: [string, 'disk' | 'index-record'] | null = scanVersion
    ? [scanVersion, 'disk']
    : recordVersion
      ? [recordVersion, 'index-record']
      : null;
  return claim && expected && semver.lt(claim[0], expected) ? claim : null;
}

/**
 * Classify a plugin's install state from the three authoritative layers and
 * recommend the correct remediation. PURE — no disk, no SQLite, no mutation —
 * so the #74 field states can be replayed as fixtures.
 */
export function reconcilePluginState(input: ReconcileInput): ReconcileVerdict {
  const { pluginId, expectedVersion, config } = input;
  const index = input.index ?? null;
  const projectDirs = input.projectDirs ?? [];
  const reasons: string[] = [];

  const indexRecord = index?.installRecords?.[pluginId] ?? null;
  const openClawTracked = Boolean(indexRecord && indexRecord.source === 'npm');

  const enabledInConfig =
    config.enabled === true || (config.enabled == null && config.inAllow === true);

  const loadedInIndex = Boolean(
    index?.plugins?.some((p) => p?.pluginId === pluginId && p.enabled === true),
  );

  // #103: the live gateway roster overrides the install index. Null = unread.
  // #216: gather may also prove load via a gateway-PID-attributed registration
  // (hot-reload / post-boot), which is represented either by promoting the
  // plugin id into `liveRoster` or by `liveLoadEvidence`.
  const liveRoster = input.liveRoster ?? null;
  const loadedInLiveRoster =
    liveRoster == null
      ? input.liveLoadEvidence === 'gateway-pid-registration'
        ? true
        : null
      : liveRoster.includes(pluginId) || input.liveLoadEvidence === 'gateway-pid-registration';

  const installsJsonVersion = input.installsJson?.version ?? null;
  const indexVersion = indexRecord?.version ?? indexRecord?.resolvedVersion ?? null;
  const onDiskVersion = input.onDiskVersion ?? null;

  // What counts as INSTALLED (#226). Four sources, all of them records of an
  // install having been performed and still standing:
  //
  //   - installs.json (the legacy install record)
  //   - an on-disk package.json we could read a version out of
  //   - OpenClaw's own install-index record
  //   - a VALID trusted-local-copy build in ~/.openclaw/extensions (index.js +
  //     openclaw.plugin.json both present — see `onDiskInstallPath`). This is
  //     the fallback install path, and none of the three layers above records
  //     it, so without this the whole install read as absent.
  //
  // `projectDirs` is deliberately NOT one of them. It is an npm project
  // directory under `~/.openclaw/npm/projects`, and a deliberate uninstall
  // routinely leaves an empty one behind: the install record goes, the config
  // stanza goes, the directory stays. Counting it made a cleanly uninstalled
  // host classify as installed-not-enabled and report a red FAIL — "the gateway
  // will boot WITHOUT the interceptor" — about a plugin the operator removed on
  // purpose. It stays in the input because it is real evidence of a DUPLICATE
  // (see the `projectDirs.length > 1` branch below); it is just not evidence of
  // an installation.
  //
  // #260: a record is a claim, and the index can outlive what it describes.
  // A record whose directory CONFIRMEDLY holds no build still counts as an
  // install here — every rule below runs exactly as it would without that
  // knowledge. The stale path never clears the row: its record's version (or
  // a scan's) may only convict (see `effective`); with both indexed folders
  // empty and the record below expected it fails on the stale record itself
  // (rule 4b, r6); otherwise it blocks a PASS (see the end of this function).
  //
  // Sol finding 3: the same stale row's plugins entry (`enabled: true`) is
  // what lets control skip rule 4 and reach the pass, so it must not carry the
  // pass on its own. Only independent evidence does: the running gateway
  // proving the load, or the index's own selection (`rootDir`) verified as a
  // real build. A build ShieldCortex found somewhere else on disk is neither.
  //
  // Case r2 / Sol r2: selection, build, provenance and version are checked
  // SEPARATELY. The selection is the plugins entry's `rootDir`:
  //   - verified (a real build there) ⇒ that build is the one the verdict is
  //     about, and only its own version can clear the row (a scan or record
  //     may convict, r6);
  //   - stale (looked, no build there) ⇒ the selected build is missing, even
  //     when the record's `installPath` (or another dir) holds an equal-version
  //     build — a record elsewhere is not the selected build;
  //   - named but its check failed (EACCES/EIO, r7) ⇒ as a verified build
  //     whose version is unreadable: unmeasured, never cleared by another copy;
  //   - not checked ⇒ the record's `installPath` decides, as before.
  const indexRecordPathGone = Boolean(indexRecord) && input.indexInstallPathExists === false;
  const indexSelectionVerified = input.indexRootDirExists === true;
  const indexSelectionStale = input.indexRootDirExists === false;
  // r7 (Sol): a named selection that could not be checked is an unmeasured
  // selected copy, not "no selection" — it takes the verified-but-unreadable
  // path below, never main's scan-else-record precedence.
  const indexSelectionUnreadable =
    input.indexRootDirUnreadable === true && !indexSelectionVerified && !indexSelectionStale;
  const indexPathMissing =
    indexSelectionStale || (indexRecordPathGone && !indexSelectionVerified && !indexSelectionUnreadable);
  // A verified selection is an install in its own right: a linked or path
  // install outside every place the disk scan looks, with no install record,
  // is still a real build OpenClaw selected.
  const installed = Boolean(
    input.installsJson || onDiskVersion || indexRecord || input.onDiskInstallPath || indexSelectionVerified,
  );

  // The index warning is present even on healthy hosts (it names every plugin
  // whose legacy/SQLite metadata differs), so it is a signal, not a verdict.
  const warning = index?.warning ?? '';
  const indexWarnsConflict =
    typeof warning === 'string' &&
    /conflicting plugin install metadata/i.test(warning) &&
    warning.includes(pluginId);

  // Actionable disagreement between the two install layers.
  const installsPath = input.installsJson?.installPath ?? null;
  const indexPath = indexRecord?.installPath ?? null;
  const pathConflict = namesFolder(installsPath ?? undefined) && namesFolder(indexPath ?? undefined) && installsPath !== indexPath;
  const versionLayerConflict = Boolean(
    installsJsonVersion && indexVersion && installsJsonVersion !== indexVersion,
  );
  const metadataConflict = pathConflict || versionLayerConflict;

  // The installed version, from ONE source chosen by what the selection says
  // (Case r2 #1):
  //   - verified selection ⇒ the version read out of that build. Unreadable ⇒
  //     none: the disk scan's newest build and the record's version — even a
  //     record naming that same folder (r6) — are claims, not readings, and
  //     the expected pin is not a measurement at all. A claim below expected
  //     is kept, to convict; it never acquits.
  //   - missing selected build ⇒ nothing measured. Only main's claim (the
  //     scan's build, else the record) below expected is kept, to convict;
  //     otherwise no version is claimed (Case r5).
  //   - selection named but unreadable (r7) ⇒ as a verified selection whose
  //     version is unreadable: nothing measured, a claim may only convict.
  //   - not checked ⇒ on-disk, else the index record — but never a record
  //     whose own directory is gone: that says nothing about what would run.
  // The live roster proves a load, never which version loaded.
  const scanVersion = coerce(onDiskVersion);
  let effective: string | null;
  let installedVersionSource: ReconcileVerdict['installedVersionSource'];
  let selectedVersionUnread = false;
  let staleRecordBelowExpected = false;
  if (indexSelectionVerified || indexSelectionUnreadable) {
    effective = indexSelectionVerified ? coerce(input.selectedVersion) : null;
    installedVersionSource = effective ? 'selected-build' : null;
    // jarvis r3: the build's own version (package.json, else its own
    // openclaw.plugin.json — r6) could not be read. No claim vouches for it —
    // r6 (jarvis 6095709381): not even an install record naming THAT SAME
    // folder, which is a record of an install, not a reading of the build.
    // Case r5: a claim convicts only with main's precedence — the disk scan's
    // build when there is one, else the install record (main:
    // `coerce(onDiskVersion) ?? coerce(indexVersion)`) — and only when that
    // one claim is below expected. Anything else ends in `version-unverified`
    // (warn) at the end of this function — never a pass.
    if (!effective) {
      selectedVersionUnread = true;
      const claim = unmeasuredClaim(scanVersion, coerce(indexVersion), coerce(expectedVersion));
      if (claim) [effective, installedVersionSource] = claim;
    }
  } else if (indexPathMissing) {
    // The copy the index points at holds no build, so nothing here measures
    // what runs. Case r5: main's precedence decides which claim is weighed —
    // the disk scan's build, else the install record — and only a claim below
    // expected convicts (so a record of 4.0.0 with no build anywhere still
    // fails, as on main). A current build on disk is not proof either: control
    // reaches the missing-build rule below, which is never a pass.
    const claim = unmeasuredClaim(scanVersion, coerce(indexVersion), coerce(expectedVersion));
    [effective, installedVersionSource] = claim ?? [null, null];
    // r6 (owner ruling, jarvis 6095709381 + Case 6095672540's conditions): a
    // record below expected that main's precedence set aside (a build sits
    // elsewhere on disk, not below expected) still FAILS — not as a measured
    // regression, but on the STALE INDEX RECORD itself. See rule 4b below.
    // r7 (Sol 3a): only when the indexed folders hold no build.
    // r8 (Sol): the record's folder is tri-state — a build, no build, or not
    // read. A build there is a measured copy (not the selected one): below
    // expected it convicts as a regression of that copy, running version
    // unknown; at or above expected (or its version unreadable) it convicts
    // nothing and the empty selection still blocks a pass (the missing-build
    // rule at the end). A folder that could not be read is not empty: the
    // stale-record rule needs every indexed folder confirmed empty.
    // r9 (Sol): confirmed means the check said `false`. A folder the record
    // names whose check returned null — relative, unresolvable, permission —
    // was not checked, flagged or not; only a record naming no folder has
    // nothing to check.
    const recordFolderConfirmedEmpty =
      input.indexInstallPathExists === false ||
      (input.indexInstallPathExists == null &&
        input.indexInstallPathUnreadable !== true &&
        !namesFolder(indexRecord?.installPath));
    // Likewise the selected rootDir: stale (`false`), or named nowhere.
    const selectedFolderConfirmedEmpty =
      indexSelectionStale ||
      !namesFolder(index?.plugins?.find((p) => p?.pluginId === pluginId)?.rootDir);
    const rec = coerce(indexVersion);
    const exp = coerce(expectedVersion);
    const atRecord = input.indexInstallPathExists === true ? coerce(input.recordPathVersion) : null;
    if (!claim && atRecord && exp && semver.lt(atRecord, exp)) {
      [effective, installedVersionSource] = [atRecord, 'record-path-build'];
    }
    staleRecordBelowExpected =
      !claim &&
      recordFolderConfirmedEmpty &&
      selectedFolderConfirmedEmpty &&
      Boolean(rec && exp && semver.lt(rec, exp));
  } else {
    effective = scanVersion ?? (indexRecordPathGone ? null : coerce(indexVersion));
    installedVersionSource = scanVersion ? 'disk' : effective ? 'index-record' : null;
  }
  const expected = coerce(expectedVersion);
  const regressed = Boolean(effective && expected && semver.lt(effective, expected));
  const versionLabel =
    (selectedVersionUnread ? "the build OpenClaw selected has no readable version, and " : '') +
    (indexPathMissing ? "the copy OpenClaw's install index points at holds no plugin build, and " : '') +
    (installedVersionSource === 'selected-build'
      ? `the build OpenClaw selected is v${effective}`
      : installedVersionSource === 'disk'
        ? `the build on disk is v${effective}`
        : installedVersionSource === 'record-path-build'
          ? `the build in the folder OpenClaw's install record names (${safeForReason(indexRecord?.installPath)}) is v${effective}`
          : `OpenClaw's install record says v${effective}`);

  const indexReadable = index != null;
  const indexUnreadable = index == null && input.indexUnreadable === true;
  // Optional on the input so every pre-existing fixture keeps its meaning: a
  // caller that says nothing about readability is one that read the config.
  const configReadable = config.readable !== false;
  const configPresent = config.present !== false;

  const base = {
    enabledInConfig,
    loadedInIndex,
    loadedInLiveRoster,
    indexReadable,
    configReadable,
    configPresent,
    openClawTracked,
    indexWarnsConflict,
    metadataConflict,
    indexVersion,
    installsJsonVersion,
    onDiskVersion,
    expectedVersion,
    indexUnreadable,
    indexPathMissing: false,
    installedVersion: effective,
    installedVersionSource,
  };

  // ── Priority order: most severe first ────────────────────────────────────

  // 0. THE CONFIG ITSELF IS UNREADABLE. Everything below reasons from
  //    `enabledInConfig`, which is derived from a file we just failed to parse.
  //    Collapsing that into "no entry" manufactures a verdict out of a missing
  //    measurement: on a truncated openclaw.json it reads as the #222 wipe
  //    (false red, sends an operator to repair a config that is merely
  //    half-written), and on a host whose file we cannot open it would just as
  //    happily read as healthy. Neither is knowledge. Report the gap.
  if (!configReadable) {
    reasons.push('~/.openclaw/openclaw.json exists but could NOT be read or parsed (truncated, malformed, or permission-denied) — the enable state is INDETERMINATE, not absent; no protection verdict can be drawn from it');
    if (loadedInLiveRoster === true) reasons.push('the RUNNING gateway has the plugin loaded, so the box is protected right now — but what it will load at the next restart depends on this unreadable file');
    else if (loadedInIndex) reasons.push("OpenClaw's install index lists it as enabled — install state, not load state, and it cannot substitute for the config");
    return { ...base, state: 'config-unreadable', severity: 'warn', recommendedAction: 'none', reasons };
  }

  // 0b. #260 (Sol finding 4): NOTHING found where we look, AND the install
  //     index — the record most installs are known by — is there but could
  //     not be read. Rule 1 below would call that a confirmed absence and, with
  //     config enabling the plugin, FAIL and advise an install. That is a
  //     verdict about a record we never read. Only independent evidence may
  //     convict: a READ live roster that lacks the plugin (with the #142 race
  //     guard). Otherwise it is the diagnostic gap it is — warn, no action.
  if (!installed && enabledInConfig && indexUnreadable) {
    if (loadedInLiveRoster === false && input.registrationSeenAfterBoot !== true) {
      reasons.push('enabled:true in config but ABSENT from the RUNNING gateway boot roster — interceptor not loaded, host unprotected while status reports ON');
      reasons.push("OpenClaw's plugin install index is present but could not be read, so whether a package is installed is unknown; the live roster is what convicts");
      return { ...base, state: 'enabled-not-loaded', severity: 'fail', recommendedAction: 'reinstall-pinned', reasons };
    }
    if (loadedInLiveRoster === false) {
      reasons.push('absent from the boot roster snapshot, but a plugin registration was sighted after that snapshot — registration races the boot line and CLI processes write identical lines, so load state is UNPROVEN; the consent-gated live canary is the arbiter');
      reasons.push("OpenClaw's plugin install index is present but could not be read");
      return { ...base, state: 'load-unproven', severity: 'warn', recommendedAction: 'none', reasons };
    }
    reasons.push("cannot read the loaded roster — OpenClaw's plugin install index is present but could not be read, and no build was found where ShieldCortex looks; whether the plugin is installed is UNKNOWN, not absent");
    if (loadedInLiveRoster === true) reasons.push('the RUNNING gateway has the plugin loaded, so the box is protected right now');
    return { ...base, state: 'index-unreadable', severity: 'warn', recommendedAction: 'none', reasons };
  }

  // 1. Nothing installed anywhere.
  if (!installed) {
    // 1a. …but the config asks for it. This is NOT the benign "nothing is
    //     installed so nothing is claimed" case: openclaw.json enables a
    //     security plugin that is not on this host, so the gateway boots
    //     without it while every config-reading surface says it is on. The old
    //     code returned not-installed/ok here and doctor printed
    //     "skipped (realtime plugin not installed)" over exactly that.
    if (enabledInConfig) {
      reasons.push(
        'openclaw.json ENABLES the realtime plugin but no package is installed on this host (no installs.json record, no index record, no on-disk build) — the gateway boots WITHOUT the interceptor while config reports it ON',
      );
      return { ...base, state: 'enabled-not-installed', severity: 'fail', recommendedAction: 'install', reasons };
    }
    // #1179: config does not claim the plugin, but "not installed" is still a
    // claim about the install records, and the main one is present and was
    // never read. The ok below would rest on that unread record, so this is
    // the same diagnostic gap as 0b: warn, no action — an explicit
    // enabled:false included (an installed copy found elsewhere still reaches
    // the disabled-by-operator warn below). With NO index at all, the ok stands.
    if (indexUnreadable) {
      reasons.push("OpenClaw's plugin install index is present but could not be read, and no build was found where ShieldCortex looks — whether the plugin is installed is UNKNOWN, not absent, so it cannot be reported as not installed");
      if (config.enabled === false) reasons.push(`openclaw.json explicitly disables it (plugins.entries.${pluginId}.enabled = false)`);
      if (loadedInLiveRoster === true) reasons.push('the RUNNING gateway has the plugin loaded; openclaw.json does not enable it, so what loads at the next restart follows that');
      return { ...base, state: 'index-unreadable', severity: 'warn', recommendedAction: 'none', reasons };
    }
    reasons.push('plugin not installed on this host (no config, installs.json, index record, or on-disk build)');
    return { ...base, state: 'not-installed', severity: 'ok', recommendedAction: 'install', reasons };
  }

  // 1b. #222 — THE GATING BUG. Every rule below is guarded by
  //     `enabledInConfig`, so when #214's installer wipe deleted the entry AND
  //     removed the id from `plugins.allow`, all of them were skipped and
  //     control fell through to `healthy`/`ok`. The state that leaves a host
  //     unprotected silenced the alarm built to catch it, and doctor printed a
  //     green "plugin loaded" tick over a box with no memory firewall and no
  //     action guard.
  //
  //     The distinction: rule 1 above ("nothing installed anywhere") is
  //     legitimately ok — nothing is installed, so nothing is claimed. THIS is
  //     different: the package is on disk, the operator believes a security
  //     product is running, and the next gateway restart will boot without it.
  //     That is a fail, and it must be evaluated BEFORE any enabledInConfig
  //     gate can skip it.
  //
  //     One case inside it is NOT a fault: an explicit `enabled: false`. That
  //     is a sentence an operator typed. A security check that reports a
  //     human's own decision back to them as a red FAIL is training them to
  //     ignore it — the same "cry wolf" failure #142 fixed on the roster side.
  //     A wiped stanza (no entry at all) still fails: nobody typed that.
  if (!enabledInConfig) {
    // #226: `enabled: false` is ALWAYS the intentional case, with no evidence
    // test in front of it. The first cut gated it on "was this plugin ever
    // running here" (a stale install-index row, or the live roster) and called
    // the answer prior-enablement evidence. It is not evidence of anything of
    // the kind: the index lags config by design and still lists a plugin the
    // operator disabled minutes ago, and the running gateway is *expected* to
    // still have it loaded from the pre-disable config. So the ordinary
    // sequence — edit openclaw.json, run doctor before restarting — hit both
    // branches and reported an operator's deliberate, correct action as a
    // security failure, which is exactly the alarm-fatigue this rule set is
    // trying to avoid. What the disable DID do to the host is still said out
    // loud below; it is simply not called a fault.
    if (config.enabled === false) {
      reasons.push(`installed on disk and explicitly disabled in openclaw.json (plugins.entries.${pluginId}.enabled = false) — an operator wrote that, so it reads as an INTENTIONAL disable, not a fault`);
      reasons.push('the host is running WITHOUT the memory firewall and action guard: that is what disabled means. Set enabled back to true to restore protection — the package is already installed, nothing needs reinstalling');
      if (loadedInLiveRoster === true) reasons.push('the RUNNING gateway still has it loaded from the config as it was before the disable — protection ends at the next restart');
      // `warn`, not `fail`: it is a deliberate state, fully described, and it
      // maps to exit 0 in an ordinary `shieldcortex doctor` run (see
      // doctorExitCode()). A fleet that wants a disabled host to fail its
      // pipeline uses `doctor --strict`, which escalates every ⚠️ to exit 1.
      // Both audiences are served without either overriding the other.
      return { ...base, state: 'disabled-by-operator', severity: 'warn', recommendedAction: 'none', reasons };
    }

    // The #214 wipe shape: no entry at all, and not allow-listed. Nobody typed
    // that, so unlike the branch above it is a fault.
    reasons.push('installed on disk but NOT registered in openclaw.json (no plugins.entries entry and absent from plugins.allow) — the host is UNPROTECTED: the gateway will boot WITHOUT the interceptor, no memory firewall, no action guard');
    if (loadedInIndex) reasons.push('the SQLite install index still lists it as enabled — the index lags a config wipe; config decides what loads at the next restart');
    if (loadedInLiveRoster === true) reasons.push('the RUNNING gateway did load it — from the config as it was BEFORE the wipe; protection ends at the next restart');
    // Repair by RESTORING the registration for the install that is already
    // here. The old routing sent this state to `openclaw plugins update` /
    // `plugins install --force`, which reinstalls a package that is present and
    // correct and does not write the stanza at all — so remediation ran,
    // reported success, and left the config exactly as unprotected as it found
    // it. The package is correct; only the registration is missing (#228).
    return {
      ...base,
      state: 'installed-not-enabled',
      severity: 'fail',
      recommendedAction: 're-register',
      reasons,
    };
  }

  // 2a. #142 guard on rule 2: the boot line is a snapshot and registration
  //     races it. When a registration line postdates the snapshot, absence
  //     from the snapshot cannot convict — but CLI processes write identical
  //     lines, so it cannot acquit either. Report the ambiguity as a warn and
  //     point at the canary, never a confident UNPROTECTED on a maybe.
  if (enabledInConfig && loadedInLiveRoster === false && input.registrationSeenAfterBoot === true) {
    reasons.push('absent from the boot roster snapshot, but a plugin registration was sighted after that snapshot — registration races the boot line and CLI processes write identical lines, so load state is UNPROVEN; the consent-gated live canary is the arbiter');
    return { ...base, state: 'load-unproven', severity: 'warn', recommendedAction: 'none', reasons };
  }

  // 2. THE #103 silent drop: the RUNNING gateway's boot roster does not name
  //    the plugin. This outranks every index-derived signal — on veronica the
  //    plugin was installed, enabled, allow-listed and present in plugins_json
  //    (so the checks below all read "healthy") while the gateway had booted
  //    without it six days earlier. Install state is not load state.
  if (enabledInConfig && loadedInLiveRoster === false) {
    reasons.push('enabled:true in config but ABSENT from the RUNNING gateway boot roster — interceptor not loaded, host unprotected while status reports ON');
    if (loadedInIndex) reasons.push('the SQLite install index lists it as enabled — install state, not load state; the live roster is authoritative');
    return {
      ...base,
      state: 'enabled-not-loaded',
      severity: 'fail',
      recommendedAction: openClawTracked ? 'update-openclaw-tracked' : 'reinstall-pinned',
      reasons,
    };
  }

  // 3. Cannot read the loaded roster (SQLite index unreadable): a broken
  //    better-sqlite3 binding, a locked DB, or an OpenClaw state DB holding
  //    the index in neither layout we know all return a null index. We literally
  //    cannot know whether the plugin is loaded — reporting the #74 fail-open
  //    here would be a FALSE "UNPROTECTED" on a healthy box (the very binding
  //    fault repair pass-1 exists to fix). Classify as a diagnostic gap (warn),
  //    NEVER as a security fail-open. Only reached when enabled + installed but
  //    the index is unreadable; a genuinely uninstalled plugin fell out at (1).
  if (enabledInConfig && !loadedInIndex && index == null && loadedInLiveRoster !== true) {
    reasons.push('cannot read the loaded roster — the SQLite plugin install index is unreadable (broken better-sqlite3 binding, locked DB, or an OpenClaw state DB that holds no install index in a layout this version knows); cannot confirm whether the interceptor is loaded');
    return { ...base, state: 'index-unreadable', severity: 'warn', recommendedAction: 'none', reasons };
  }

  // 4. A readable INSTALL index still is not the live roster. It can lag the
  // gateway on systemd hosts. Only rule 2's fresh live absence may convict.
  if (enabledInConfig && !loadedInIndex && loadedInLiveRoster !== true) {
    reasons.push('enabled:true in config but missing from the install index; the running gateway roster could not be read — load state is UNPROVEN, not known absent');
    if (indexWarnsConflict) reasons.push('index reports conflicting install metadata for this plugin');
    return {
      ...base,
      state: 'load-unproven',
      severity: 'warn',
      recommendedAction: openClawTracked ? 'update-openclaw-tracked' : 'reinstall-pinned',
      reasons,
    };
  }

  // 4. Version regression (e.g. reinstall regressed 4.47.2 → 4.25.4).
  if (regressed) {
    reasons.push(`${versionLabel}, older than expected ${expected} — refuse downgrade, reinstall pinned`);
    return {
      ...base,
      ...(selectedVersionUnread || indexPathMissing ? { versionUnverified: true } : {}),
      state: 'version-regressed', severity: 'fail', recommendedAction: 'reinstall-pinned', reasons,
    };
  }

  // #260 r15 (Jarvis 3): an index that is present but unreadable (bad JSON,
  // an ill-typed or unknown-shape entry for ANY plugin) is UNKNOWN evidence —
  // not "no index" and not "agrees". Every rule below would read its absence
  // as agreement (no conflict, no duplicate, healthy), where the previous
  // release read the same row and warned. Only the fails above may convict;
  // otherwise warn, and plan no replacement and no prune off what we never read.
  if (indexUnreadable) {
    reasons.push("OpenClaw's plugin install index is present but could not be read, so whether its records agree with installs.json and the build on disk is UNKNOWN — this cannot be reported healthy");
    if (loadedInLiveRoster === true) reasons.push('the RUNNING gateway has the plugin loaded, so the box is protected right now');
    return { ...base, state: 'index-unreadable', severity: 'warn', recommendedAction: 'none', reasons };
  }

  // 4b. #260 r6 (owner ruling): the folders OpenClaw's index points at hold no
  //     build, its install record names a version older than expected, and
  //     main's precedence set that record aside only because a build sits
  //     elsewhere on disk. Nothing shows which copy OpenClaw loaded — not even
  //     a roster naming the plugin, which proves a load, not a copy — and this
  //     is the security tier: a false green here is a silent downgrade. The
  //     BASIS of this fail is the stale index record, not a measured version:
  //     neither the record's version nor the disk build's is reported as
  //     running. Repair reinstalls pinned to the expected version, which
  //     rewrites the stale record (never acting on the record's version).
  //     Rules 2/2a (a read roster that omits the plugin; the #142 race) ran
  //     first and are unchanged. A rootDir verified as a real build never
  //     reaches here: that build is measured and decides. Nor does a verified
  //     build at the record's own path (r7): below expected it already failed
  //     above as a measured copy (r8), otherwise the record is not shown
  //     stale. Nor does a record path that could not be read (r8): unread is
  //     not empty.
  //     Rule 4 (index entry not enabled, roster unread) also runs first and
  //     warns, as it pre-empts even a measured regression on main (r7, 3b).
  if (staleRecordBelowExpected) {
    const selectedRoot = index?.plugins?.find((p) => p?.pluginId === pluginId)?.rootDir;
    const where = safeForReason(indexSelectionStale ? selectedRoot : indexRecord?.installPath);
    reasons.push(
      `OpenClaw's install index points at ${where}, which holds no plugin build (stale index record), and that record names a version older than expected ${expected}; ` +
        'a build found elsewhere on disk is not proven to be the copy OpenClaw loaded, so the running version is unknown — reinstall pinned to rewrite the stale record',
    );
    return {
      ...base, indexPathMissing: true, installedVersion: null, installedVersionSource: null, versionUnverified: true,
      state: 'stale-index-record', severity: 'fail', recommendedAction: 'reinstall-pinned', reasons,
    };
  }

  // 5. installs.json ↔ SQLite index disagree (the precondition for a future drop).
  if (metadataConflict) {
    if (pathConflict) reasons.push(`installs.json install path disagrees with the SQLite index (${safeForReason(installsPath)} vs ${safeForReason(indexPath)})`);
    if (versionLayerConflict) reasons.push(`installs.json version ${installsJsonVersion} disagrees with index version ${indexVersion}`);
    return {
      ...base,
      state: 'conflicted-metadata',
      severity: 'warn',
      recommendedAction: openClawTracked ? 'update-openclaw-tracked' : 'reinstall-pinned',
      reasons,
    };
  }

  // 6. Duplicate project dirs accumulated on disk (authoritative layers agree).
  if (projectDirs.length > 1) {
    // Sol r2: the verdict does not say which dir is stale — it cannot, from
    // names alone. Repair removes a dir only when it is shown to be an older
    // or equal duplicate of the verified build OpenClaw selects
    // (assessDuplicateProjectDirs); otherwise it removes nothing.
    reasons.push(`${projectDirs.length} plugin project dirs on disk — a future toggle could re-resolve to the wrong one; repair removes only copies shown to be older or equal duplicates of the verified build OpenClaw selects`);
    return { ...base, state: 'duplicate-install', severity: 'warn', recommendedAction: 'dedupe-and-reload', reasons };
  }

  // #260: THE ONLY THING A MISSING SELECTED BUILD DOES. Every rule above ran
  // as if the record were sound; control is here because none of them
  // objected, and the next statement would be a pass. But the copy the index
  // points at holds no build — its selected `rootDir`, or its record's path
  // with no verified selection — so nothing on this host backs "installed and
  // enabled at version X".
  //   - The running gateway provably loaded it ⇒ load is proven, but WHICH
  //     version loaded is not known and is not claimed — not even when a
  //     build sits elsewhere on disk (Sol r2): the scan's newest build is not
  //     proven to be the copy that process loaded. An unmeasured version is
  //     never a pass, so this is `version-unverified` (warn), no action. A
  //     claim below expected (main's precedence, Case r5) already failed
  //     above, and so did a record below expected beside a build elsewhere on
  //     disk — as the stale index record it is (rule 4b, r6), not as a
  //     measured regression.
  //   - Otherwise ⇒ neither a pass nor a conviction, whether or not a build
  //     sits elsewhere on disk (Sol finding 3): a build on disk proves an
  //     install, not that OpenClaw selected it.
  if (indexPathMissing) {
    const buildElsewhere = onDiskVersion != null || Boolean(input.onDiskInstallPath);
    const selectedRoot = index?.plugins?.find((p) => p?.pluginId === pluginId)?.rootDir;
    const where = safeForReason(indexSelectionStale ? selectedRoot : indexRecord?.installPath);
    const what = indexSelectionStale ? 'selects the plugin at' : 'records the plugin at';
    // r8 (Sol): say so when the record's own folder could not be checked —
    // it is neither a build nor shown empty.
    // r9: flagged or not, a named folder whose check returned null.
    if (input.indexInstallPathExists == null && (input.indexInstallPathUnreadable === true || namesFolder(indexRecord?.installPath))) {
      reasons.push(
        `the folder OpenClaw's install record names (${safeForReason(indexRecord?.installPath)}) could not be checked (${uncheckedBecause(indexRecord?.installPath)}), so whether it holds a build is unknown`,
      );
    }
    if (loadedInLiveRoster === true) {
      reasons.push(
        input.liveLoadEvidence === 'gateway-pid-registration'
          ? 'enabled, registration attributed to the RUNNING gateway PID after boot (hot-reload / post-boot load)'
          : 'enabled, present on the running gateway boot roster',
      );
      reasons.push(
        buildElsewhere
          ? `load proven by the running gateway; the installed version could not be verified (OpenClaw's install index ${what} ${where}, which holds no plugin build; the build found elsewhere on disk is not proven to be the copy it loaded)`
          : `load proven by the running gateway; the installed version could not be verified (OpenClaw's install index ${what} ${where}, which holds no plugin build)`,
      );
      return {
        ...base, indexPathMissing: true, installedVersion: null, installedVersionSource: null, versionUnverified: true,
        state: 'version-unverified', severity: 'warn', recommendedAction: 'none', reasons,
      };
    }
    reasons.push(
      buildElsewhere
        ? `OpenClaw's install index ${what} ${where}, which holds no plugin build; a build exists elsewhere on disk, but nothing shows OpenClaw selected it and the running gateway did not prove the load — load state is unproven`
        : `OpenClaw's install index ${what} ${where}, which holds no plugin build; no other build was found where ShieldCortex looks — it may be installed elsewhere; load state is unproven`,
    );
    return { ...base, indexPathMissing: true, state: 'load-unproven', severity: 'warn', recommendedAction: 'none', reasons };
  }

  // Say exactly which evidence we have. Claiming "loaded in roster" off the
  // install index alone is what made #103 a false positive.
  // #216: distinguish boot-snapshot proof from PID-attributed hot-reload proof.
  // Case r2 #1: "versions agree" only when a version was measured; otherwise
  // the verdict says it was not, and renderers print "version unverified".
  // jarvis r3: the build OpenClaw selected is verified but its version could
  // not be read, and nothing lower was claimed (that convicted above). A
  // version check that cannot measure must not report a pass: warn, with load
  // evidence stated as it is.
  if (selectedVersionUnread) {
    const selectedRoot = index?.plugins?.find((p) => p?.pluginId === pluginId)?.rootDir;
    reasons.push(
      (indexSelectionUnreadable
        ? `the copy OpenClaw selected (${safeForReason(selectedRoot)}) could not be ${typeof selectedRoot === 'string' && path.isAbsolute(selectedRoot) ? 'read' : 'checked'} (${uncheckedBecause(selectedRoot)}), so its version is not verified against expected ${expected ?? expectedVersion}; `
        : `the build OpenClaw selected (${safeForReason(selectedRoot)}) is there, but its version could not be read (no readable version in its package.json or openclaw.plugin.json), so it is not verified against expected ${expected ?? expectedVersion}; `) +
        (loadedInLiveRoster === true
          ? 'the running gateway proves the load, not which version loaded'
          : 'the running gateway boot roster could NOT be read, so the load is not proven either'),
    );
    return {
      ...base, installedVersion: null, installedVersionSource: null, versionUnverified: true,
      state: 'version-unverified', severity: 'warn', recommendedAction: 'none', reasons,
    };
  }

  // r4c (owner ruling on jarvis r3): no layer recorded a version at all.
  // Nothing was measured, so this is not a pass either.
  const versionUnverified = effective == null;
  const versionClause = versionUnverified
    ? 'the installed version could not be verified'
    : 'versions agree at the expected build';
  reasons.push(
    loadedInLiveRoster === true
      ? input.liveLoadEvidence === 'gateway-pid-registration'
        ? `enabled, registration attributed to the RUNNING gateway PID after boot (hot-reload / post-boot load), ${versionClause}`
        : `enabled, present on the running gateway boot roster, ${versionClause}`
      : `enabled and installed, ${versionClause} — but the running gateway boot roster could NOT be read, so the plugin is not proven loaded`,
  );
  if (versionUnverified) {
    return {
      ...base, installedVersion: null, installedVersionSource: null, versionUnverified: true,
      state: 'version-unverified', severity: 'warn', recommendedAction: 'none', reasons,
    };
  }
  return { ...base, state: 'healthy', severity: 'ok', recommendedAction: 'none', reasons };
}

// ── Remediation planner (pure) ──────────────────────────────────────────────

export type ReconcileStepKind =
  | 'openclaw-update'
  | 'openclaw-install-pinned'
  | 'openclaw-install'
  | 'prune-duplicate-dirs'
  /** #222/#226: restore a wiped openclaw.json registration WITHOUT reinstalling
   *  — write `plugins.entries[id].enabled = true` (+ `plugins.allow`) back,
   *  merge-preserving. The package on disk is already correct; only the stanza
   *  is missing. */
  | 'restore-registration'
  | 'gateway-reload'
  | 'self-check';

export interface ReconcileStep {
  kind: ReconcileStepKind;
  /** argv passed to the `openclaw` binary, when the step shells out. */
  command?: string[];
  /** Project dir names to remove, for the prune step. */
  dirs?: string[];
  description: string;
}

export interface PlanOptions {
  pluginId: string;
  /** npm package spec, e.g. `@drakon-systems/shieldcortex-realtime`. */
  packageName: string;
  expectedVersion: string;
  /** Stale project dirs to prune (the canonical dir is excluded by the caller). */
  duplicateDirsToPrune?: string[];
}

/**
 * Turn a verdict into an ordered, side-effect-free remediation plan. The
 * executor runs these behind the gateway-safety guards; keeping the routing
 * pure lets us prove — in unit tests — that the three aiquant remediation
 * failures are fixed:
 *
 *  - OpenClaw-tracked plugins are refreshed with `plugins update` (the SC
 *    install path skips them → "source not found").
 *  - a regressed build is reinstalled PINNED to the expected version (a
 *    floating spec re-resolved to 4.25.4).
 *  - every plan ends with a gateway reload + honest-state self-check, so a
 *    "registered but inactive" outcome cannot be reported as success.
 */
export function planReconcileActions(verdict: ReconcileVerdict, opts: PlanOptions): ReconcileStep[] {
  const { packageName, expectedVersion } = opts;
  const realtime = packageName === REALTIME_PLUGIN_PACKAGE;
  // Every install is pinned to the expected version and, for the realtime
  // plugin, forced to npm (`npm:`, with the `--force` OpenClaw 2026.7+ needs to
  // accept a non-ClawHub source without a terminal): OpenClaw 2026.11.5
  // resolves an unprefixed spec on ClawHub, whose copy is stale. An expected
  // version that is not exact plans NO command at all — the executor reports
  // the empty install as refused rather than run a floating one.
  const realtimePin = realtime ? exactPluginPin(expectedVersion) : null;
  const pinnedInstall = (): string[] => realtime
    ? (realtimePin ? realtimePluginInstallArgs(realtimePin) : [])
    : ['plugins', 'install', '--force', `${packageName}@${expectedVersion}`];
  // #1109 review: `openclaw plugins update <pkg>` follows the EXISTING install
  // record's source — a stale ClawHub record updates from ClawHub. For the
  // realtime plugin every refresh is the pinned npm install instead.
  const refresh = (description: string): ReconcileStep => realtime
    ? { kind: 'openclaw-install-pinned', command: pinnedInstall(), description: `${description} — reinstalled from npm pinned to ${expectedVersion} (never \`plugins update\`, which follows a ClawHub record)` }
    : { kind: 'openclaw-update', command: ['plugins', 'update', packageName], description };
  const steps: ReconcileStep[] = [];
  const prune = opts.duplicateDirsToPrune ?? [];

  const pruneStep = (): void => {
    if (prune.length > 0) {
      steps.push({
        kind: 'prune-duplicate-dirs',
        dirs: prune,
        description: `prune ${prune.length} duplicate project dir(s) holding an older or equal copy of the verified selected build, so a toggle cannot re-resolve to them`,
      });
    }
  };
  const reloadThenVerify = (): void => {
    steps.push({ kind: 'gateway-reload', description: 'reload the OpenClaw gateway so the reconciled plugin loads' });
    steps.push({ kind: 'self-check', description: 'honest-state self-check: roster proof + live enforcement canary (both required)' });
  };

  switch (verdict.recommendedAction) {
    case 'update-openclaw-tracked':
      pruneStep();
      steps.push(refresh('refresh the OpenClaw-tracked plugin (the SC install path skips tracked plugins)'));
      reloadThenVerify();
      break;

    case 'reinstall-pinned':
      pruneStep();
      steps.push({
        kind: 'openclaw-install-pinned',
        command: pinnedInstall(),
        description: `reinstall pinned to ${expectedVersion} (refuse the downgrade a floating spec re-resolved to)`,
      });
      reloadThenVerify();
      break;

    case 'dedupe-and-reload':
      pruneStep();
      steps.push(refresh('refresh the canonical install after pruning duplicates'));
      reloadThenVerify();
      break;

    case 'install':
      steps.push({
        kind: 'openclaw-install',
        command: pinnedInstall(),
        description: `install the plugin pinned to ${expectedVersion}`,
      });
      reloadThenVerify();
      break;

    // #222/#226: the #214 wipe. The package on disk is present and correct — a
    // reinstall would be churn (and on an OpenClaw-tracked plugin can fail
    // outright), and `plugins install --force` does not write the stanza at
    // all, so the old routing "succeeded" while the host stayed unprotected.
    // Restore the registration, then prove it actually loads.
    case 're-register':
      steps.push({
        kind: 'restore-registration',
        description: 'restore the plugin registration in openclaw.json (plugins.allow + plugins.entries[id].enabled = true), preserving every other plugin\'s config — nothing is reinstalled',
      });
      reloadThenVerify();
      break;

    case 'none':
      // Healthy: never churn the install — just verify honestly.
      steps.push({ kind: 'self-check', description: 'verify the healthy state with the honest-state self-check' });
      break;

    default:
      // An unrouted action must not silently plan a no-op and report success —
      // that is the #222 shape one layer down (repair "succeeds" by doing
      // nothing). Verify honestly and let the self-check speak.
      steps.push({
        kind: 'self-check',
        description: `unrouted remediation '${String(verdict.recommendedAction)}' — no automatic fix available; verifying state honestly instead`,
      });
      break;
  }

  return steps;
}

// ── SQLite index reader (best-effort, read-only, never mutates) ─────────────

function openClawSqlitePath(home: string): string {
  return path.join(home, '.openclaw', 'state', 'openclaw.sqlite');
}

/** Where OpenClaw keeps the install index inside `openclaw.sqlite`. */
const MACHINE_STATE_TABLE = 'config_machine_state';
const MACHINE_STATE_INDEX_KEY = 'plugins.installedIndex';
const LEGACY_INDEX_TABLE = 'installed_plugin_index';

/**
 * The most stored index JSON either reader will parse (#260, Case review).
 * OpenClaw 2026.11.10's own index reader (`safeParseJson(row.value_json)`)
 * applies no cap that we could find, so this is a plain robustness bound: a
 * real index for a few dozen plugins is tens of KiB. A row over it is
 * "could not read", never "absent" and never an empty index. Measured in
 * SQLite (`length(CAST(... AS BLOB))`), so an oversized row is never pulled
 * into this process at all.
 */
export const INSTALL_INDEX_MAX_JSON_BYTES = 16 * 1024 * 1024;

/**
 * The install index row as found, before either reader decides what a bad one
 * means. `fault` says why the row as a whole cannot be used (the stored JSON
 * does not parse, it is over the size cap, or the `{ revision, index }`
 * envelope is wrong); null when it parsed. Legacy only: a single JSON column
 * that did not parse is `undefined` with `fault` set, so the lenient diagnosis
 * reader can keep reading it as empty, as it always has.
 */
interface LocatedIndexRow {
  layout: 'machine-state' | 'legacy';
  fault: string | null;
  /** Legacy only: the fault is one unparseable column, not an oversized row. */
  columnFault?: boolean;
  installRecords: unknown;
  plugins: unknown;
  warning: string | null;
  generatedAtMs: number | undefined;
}

function tableExists(db: import('better-sqlite3').Database, name: string): boolean {
  return db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name) !== undefined;
}

/**
 * Find the install index in an open (read-only) OpenClaw state DB — the one
 * place that knows both layouts, so the two public readers cannot disagree on
 * where the index lives.
 *
 * OpenClaw 2026.11.x migrates the `installed_plugin_index` table into a
 * `config_machine_state` row (`plugins.installedIndex`, JSON `{ revision,
 * index }`) and DROPS the old table. A reader that only knows the old table
 * sees a healthy migrated host as "no index" (#260).
 *
 * When BOTH exist, the one with the later `generatedAtMs` wins (ties go to the
 * new row, which is the one current OpenClaw reads). Both can exist after a
 * downgrade to 2026.10.x: that version writes the legacy table again and
 * leaves the 2026.11.x row behind, so "the new row always wins" would read a
 * stale index (Case review). When the new row's own timestamp cannot be read
 * (bad JSON, over the cap, wrong envelope) its freshness is unknown and it
 * still wins — as an unreadable row, never papered over by the legacy table.
 *
 * Returns null when neither layout holds a row. Throws only what SQLite throws.
 */
function locateInstallIndexRow(db: import('better-sqlite3').Database): LocatedIndexRow | null {
  // Both probes in ONE read transaction: a migration that commits between
  // them would otherwise show us neither copy, and "absent" is an answer a
  // forced install acts on.
  return db.transaction(() => locateInstallIndexRowInSnapshot(db))();
}

function locateInstallIndexRowInSnapshot(db: import('better-sqlite3').Database): LocatedIndexRow | null {
  const machine = tableExists(db, MACHINE_STATE_TABLE) ? readMachineStateIndexRow(db) : null;
  const legacy = tableExists(db, LEGACY_INDEX_TABLE) ? readLegacyIndexRow(db) : null;
  if (machine && legacy) {
    const fresher =
      machine.fault === null &&
      typeof machine.generatedAtMs === 'number' &&
      typeof legacy.generatedAtMs === 'number' &&
      legacy.generatedAtMs > machine.generatedAtMs;
    return fresher ? legacy : machine;
  }
  return machine ?? legacy;
}

function readMachineStateIndexRow(db: import('better-sqlite3').Database): LocatedIndexRow | null {
  const row = db
    .prepare(
      `SELECT length(CAST(value_json AS BLOB)) AS bytes, ` +
        `CASE WHEN length(CAST(value_json AS BLOB)) > ? THEN NULL ELSE value_json END AS value_json ` +
        `FROM ${MACHINE_STATE_TABLE} WHERE state_key = ?`,
    )
    .get(INSTALL_INDEX_MAX_JSON_BYTES, MACHINE_STATE_INDEX_KEY) as { bytes: number | null; value_json: unknown } | undefined;
  if (!row) return null;
  const bad = (fault: string): LocatedIndexRow => ({
    layout: 'machine-state', fault, installRecords: undefined, plugins: undefined, warning: null, generatedAtMs: undefined,
  });
  if (typeof row.bytes === 'number' && row.bytes > INSTALL_INDEX_MAX_JSON_BYTES) {
    return bad(`the install index row is ${row.bytes} bytes, over the ${INSTALL_INDEX_MAX_JSON_BYTES}-byte cap`);
  }
  let value: unknown;
  try {
    value = JSON.parse(String(row.value_json));
  } catch {
    return bad('the install index row is not valid JSON');
  }
  // OpenClaw 2026.11.7+ (`parseCachedInstalledPluginIndex`) reads the index
  // only out of an object with a NUMERIC `revision`; anything else it treats
  // as no usable index. So does this.
  if (!isPlainObject(value) || typeof value.revision !== 'number') {
    return bad('the install index row has no numeric revision');
  }
  if (!isPlainObject(value.index)) return bad('the install index row has no index object');
  const idx = value.index;
  return {
    layout: 'machine-state',
    fault: null,
    installRecords: idx.installRecords,
    plugins: idx.plugins,
    warning: typeof idx.warning === 'string' ? idx.warning : null,
    generatedAtMs: typeof idx.generatedAtMs === 'number' ? idx.generatedAtMs : undefined,
  };
}

function readLegacyIndexRow(db: import('better-sqlite3').Database): LocatedIndexRow | null {
  const cap = (col: string): string =>
    `CASE WHEN length(CAST(${col} AS BLOB)) > @cap THEN NULL ELSE ${col} END AS ${col}`;
  const legacy = db
    .prepare(
      // Case r2 (non-blocking): `a + b` is NULL when either column is SQL
      // NULL, which hid an oversized other column (its CASE below cut it to
      // NULL, and the lenient reader read that as an empty index). Each
      // column counts as 0 bytes when NULL; the sum is never NULL.
      `SELECT coalesce(length(CAST(install_records_json AS BLOB)), 0) + coalesce(length(CAST(plugins_json AS BLOB)), 0) AS bytes, ` +
        `${cap('install_records_json')}, ${cap('plugins_json')}, warning, generated_at_ms ` +
        `FROM ${LEGACY_INDEX_TABLE} ORDER BY generated_at_ms DESC LIMIT 1`,
    )
    .get({ cap: INSTALL_INDEX_MAX_JSON_BYTES }) as
    | { bytes: number | null; install_records_json: unknown; plugins_json: unknown; warning: string | null; generated_at_ms: number }
    | undefined;
  if (!legacy) return null;
  const generatedAtMs = typeof legacy.generated_at_ms === 'number' ? legacy.generated_at_ms : undefined;
  if (typeof legacy.bytes === 'number' && legacy.bytes > INSTALL_INDEX_MAX_JSON_BYTES) {
    return {
      layout: 'legacy',
      fault: `the install index row is ${legacy.bytes} bytes, over the ${INSTALL_INDEX_MAX_JSON_BYTES}-byte cap`,
      installRecords: undefined,
      plugins: undefined,
      warning: null,
      generatedAtMs,
    };
  }
  const parse = (raw: unknown): { ok: boolean; value: unknown } => {
    try {
      return { ok: true, value: JSON.parse(String(raw)) };
    } catch {
      return { ok: false, value: undefined };
    }
  };
  const installRecords = parse(legacy.install_records_json);
  const plugins = parse(legacy.plugins_json);
  const columnsOk = installRecords.ok && plugins.ok;
  return {
    layout: 'legacy',
    fault: columnsOk ? null : 'the install index row is not valid JSON',
    columnFault: !columnsOk,
    installRecords: installRecords.value,
    plugins: plugins.value,
    warning: legacy.warning ?? null,
    generatedAtMs,
  };
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/**
 * The install-record fields our readers select a copy or a version from. Each
 * is `string().optional()` in OpenClaw's own record schema (`source` is a
 * string enum there), so a present non-string value is a record OpenClaw
 * itself refuses — and a record we would otherwise read as "names no path".
 */
const INSTALL_RECORD_STRING_FIELDS = ['source', 'sourcePath', 'installPath', 'version', 'resolvedVersion'] as const;

/**
 * The one shape check both readers and both layouts go through. Like OpenClaw
 * (`parsePluginInstallRecordMap`), ONE bad entry rejects the whole index: a
 * null record for a plugin is a record we could not read, not "no record".
 * Returns why the shape is wrong, or null when it is fine.
 *
 * Plugin-list entries carry the SELECTION evidence (`rootDir` names the copy
 * OpenClaw chose, `enabled` whether it is on). OpenClaw 2026.11.7+'s
 * `InstalledPluginIndexRecordSchema` requires `pluginId: string`,
 * `rootDir: string` and `enabled: boolean` on every entry and discards the
 * whole index otherwise (#260, Sol finding 1) — so in the `config_machine_state`
 * layout (`strict`) they are required here too. A legacy-table row (OpenClaw
 * <= 2026.10.x) is held to the types when the fields are present; it is not
 * failed for omitting them, which keeps the pre-2026.11 behaviour of reading
 * it.
 */
function indexShapeFault(installRecords: unknown, plugins: unknown, strict: boolean): string | null {
  if (!isPlainObject(installRecords) || !Array.isArray(plugins)) return 'the install index row has an unexpected shape';
  for (const [id, record] of Object.entries(installRecords)) {
    if (!isPlainObject(record)) return `the install record for ${JSON.stringify(id)} is not an object`;
    for (const field of INSTALL_RECORD_STRING_FIELDS) {
      if (record[field] !== undefined && typeof record[field] !== 'string') {
        return `the install record for ${JSON.stringify(id)} has a non-string ${field}`;
      }
    }
  }
  for (const p of plugins) {
    if (!isPlainObject(p) || typeof p.pluginId !== 'string') {
      return 'a plugins entry is not an object with a string pluginId';
    }
    const who = JSON.stringify(p.pluginId);
    if (strict ? typeof p.rootDir !== 'string' : p.rootDir !== undefined && typeof p.rootDir !== 'string') {
      return `the plugins entry for ${who} has no string rootDir`;
    }
    if (strict ? typeof p.enabled !== 'boolean' : p.enabled !== undefined && typeof p.enabled !== 'boolean') {
      return `the plugins entry for ${who} has no boolean enabled`;
    }
  }
  return null;
}

/**
 * Read OpenClaw's plugin install index from its shared SQLite state (either
 * layout — see {@link locateInstallIndexRow}) and parse the parts we reconcile
 * against. Opens READ-ONLY and best-effort — returns null if the DB, the index,
 * or better-sqlite3 is unavailable so callers degrade to the
 * installs.json/on-disk layers rather than throwing.
 *
 * Read-only and path-scoped to the supplied `home`, so it is safe to exercise
 * against a temp fixture DB in tests without ever touching live `~/.openclaw`.
 */
export function readPluginInstallIndex(home: string): PluginIndexRow | null {
  const dbPath = openClawSqlitePath(home);
  if (!fs.existsSync(dbPath)) return null;

  let db: import('better-sqlite3').Database | null = null;
  try {
    // Lazy require so environments without the native binding still load this
    // module (the pure reconciler above must remain usable everywhere).
    const require = createRequireSafe();
    const Database = require('better-sqlite3') as typeof import('better-sqlite3');
    db = new Database(dbPath, { readonly: true, fileMustExist: true });
    const found = locateInstallIndexRow(db);
    if (!found) return null;
    // A row we cannot make sense of is "could not read", not an empty index.
    // Legacy table only: ONE column that does not parse (or holds a falsy
    // value) still reads as empty, as it always has. What DID parse is held to
    // the same shape check — a null entry used to reach the reconciler.
    const lenient = found.layout === 'legacy';
    if (found.fault !== null && !(lenient && found.columnFault)) return null;
    const installRecords = lenient ? found.installRecords || {} : found.installRecords;
    const plugins = lenient ? found.plugins || [] : found.plugins;
    if (indexShapeFault(installRecords, plugins, !lenient)) return null;
    return {
      installRecords: installRecords as Record<string, IndexInstallRecord>,
      plugins: plugins as IndexPluginEntry[],
      warning: found.warning,
      generatedAtMs: found.generatedAtMs,
    };
  } catch {
    return null;
  } finally {
    try {
      db?.close();
    } catch {
      // ignore
    }
  }
}

/**
 * PR A r8 (Sol B2): one stored index row as the managed-pin check reads it —
 * the same fault and shape rules as {@link readPluginInstallIndexState}
 * (strict for `config_machine_state`, typed-when-present for the legacy
 * table). For a legacy row, `canonicalKey` is true only when SQLite itself
 * says its `index_key` is TEXT and equal to `installed-plugin-index`
 * (r11, Sol r9 BLOCKER 2: `typeof(index_key) = 'text' AND index_key =
 * 'installed-plugin-index'`, evaluated in SQL on the private copy, with no
 * coercion in JavaScript). A BLOB, number or NULL key — even one whose bytes
 * spell that text — is not canonical: OpenClaw's own migration predicate
 * (`WHERE index_key = 'installed-plugin-index'`) never matches it.
 */
export type InstallIndexRowRead =
  | {
    state: 'ok';
    row: PluginIndexRow;
    canonicalKey?: boolean;
    /**
     * PR A r14: the value OpenClaw's own parser would see for this row —
     * the machine-state row's parsed `{ revision, index }`, or, for a legacy
     * row, the `{ revision, index }` its migration would write
     * (managed-handoff-runtime.mjs:137238–137276). The managed-pin check
     * holds it to the index shape OpenClaw accepts (openclaw-managed-shapes).
     */
    native?: unknown;
  }
  | { state: 'unreadable'; why: string };

/**
 * PR A r8 (Sol B2): BOTH stored layouts, side by side, for the managed-pin
 * check ONLY. {@link locateInstallIndexRow} (main's choice for every other
 * reader) picks one by timestamp; the managed-pin check never chooses by
 * timestamp. OpenClaw 2026.12.2 reads the `plugins.installedIndex` row of
 * `config_machine_state` (managed-handoff-runtime.mjs
 * `readPersistedInstalledPluginIndexRowSync` :180780–180784,
 * `readPluginMetadataStateRowSync` :180763–180766), and its migration copies
 * the legacy `installed-plugin-index` row there only when that key is absent,
 * then drops the table (:137238–137281, `ON CONFLICT(state_key) DO NOTHING`).
 * `legacy` is every row of the legacy table (no `LIMIT`), each with the same
 * size cap. Read-only, in one read transaction: since r12 of the live file in
 * rollback mode (SQLite's shared lock), and of a private double copy in WAL
 * mode (see {@link readInstallIndexLayouts} below).
 */
export type InstallIndexLayouts =
  | { state: 'unreadable'; why: string }
  | { state: 'ok'; machine: InstallIndexRowRead | null; legacy: InstallIndexRowRead[] };

/**
 * PR A r12 (Sol r10 B1; TARS design): how the managed-pin check reads
 * OpenClaw's live state database, routed by the journal mode in the file's
 * own header (bytes 18–19, read with plain `fs`, which is not a SQLite open):
 *
 *  - **Rollback mode (1/1):** the LIVE file is opened read-only
 *    (`readonly: true, fileMustExist: true`) and read in one read
 *    transaction. SQLite's shared lock gives the committed view: a writer that
 *    has spilled uncommitted pages holds an exclusive lock, so the read fails
 *    with SQLITE_BUSY; a hot journal makes a read-only connection fail with
 *    SQLITE_READONLY_ROLLBACK. Both are `unreadable`. A read-only connection in
 *    rollback mode creates no file. Guards: before the open, `-wal`, `-shm`
 *    and `-journal` must be absent (ENOENT only; r13: ENOTDIR is unknown); after it,
 *    `PRAGMA journal_mode` must be `delete`, `truncate` or `persist`; after the
 *    close, `-wal`, `-shm` and `-journal` must still be absent. Any violation
 *    is `unreadable`. Residual: a switch to WAL mode by another process inside
 *    that window could let SQLite create `-shm`/`-wal` beside the file; that
 *    is detected and reported `unreadable`, not prevented.
 *  - **WAL mode (2/2):** the r11 private double copy ({@link copyWalDatabasePrivately}).
 *    In WAL mode the main file is written only by checkpoints, with committed
 *    pages, and uncommitted frames in a copied `-wal` are discarded on open
 *    (commit markers and checksums), so two byte-identical copies, with the
 *    same `-wal` salts, are a committed view.
 *  - **Anything else** (another header value, a file shorter than the
 *    header, a header that cannot be read, not a SQLite file): `unreadable`.
 *
 * No missing database is "absent" while SQLite's side files (`-journal`,
 * `-wal`, `-shm`) are beside its path, or cannot be inspected (r12, Sol r10
 * SF3): that is orphaned state, not proof that there is none.
 */
type PrivateDbCopy =
  | { state: 'unreadable'; why: string }
  | { state: 'ok'; dbPath: string; wal: boolean; cleanup: () => void };

const PRIVATE_COPY_FAILED = 'the OpenClaw state database could not be copied for a read-only look (it changed while it was copied, or could not be read)';
const ROLLBACK_JOURNAL_PRESENT = 'a rollback journal is beside the OpenClaw state database (a write to it is in progress or was interrupted), so what it has committed could not be read';
const ROLLBACK_JOURNAL_UNCHECKED = 'whether a rollback journal is beside the OpenClaw state database could not be checked, so what it has committed could not be read';
const JOURNAL_MODE_MISMATCH = 'the OpenClaw state database\'s journal mode does not match the files beside it, so what it has committed could not be read';
const WAL_HEADER_UNREAD = 'the OpenClaw state database\'s write-ahead log has a header this check could not read (too short, or its salts differ between two copies), so what it has committed could not be read';
const STATE_DB_LOCKED = 'the OpenClaw state database was locked by a write in progress, so what it has committed could not be read';
const STATE_DB_HEADER = 'the OpenClaw state database\'s header could not be read as a SQLite database in a journal mode this check reads';
const STATE_DB_CHANGED_FILES = 'files appeared beside the OpenClaw state database while it was read (a write, or a journal-mode change), so what it has committed could not be read';
const STATE_DB_ORPHANED = 'the OpenClaw state database is missing but files SQLite keeps beside it are there (or could not be inspected), so whether OpenClaw has state could not be checked';

// r13 (Sol r11 SF1): for the state database and its side files only ENOENT
// is absence; ENOTDIR (a path component that is not a folder) is unknown, as
// OpenClaw's own existence probe ignores only ENOENT (native :67964–67971).
/**
 * r13 (Sol r11 SF2): the fixed, path-free reasons this reader gives for a
 * state database it could not read, so the managed-pin callers can show the
 * reason (it never carries host text). `null` for any other text.
 */
const MANAGED_STATE_READ_REASONS: ReadonlySet<string> = new Set([
  PRIVATE_COPY_FAILED, ROLLBACK_JOURNAL_PRESENT, ROLLBACK_JOURNAL_UNCHECKED, JOURNAL_MODE_MISMATCH, WAL_HEADER_UNREAD,
  STATE_DB_LOCKED, STATE_DB_HEADER, STATE_DB_CHANGED_FILES, STATE_DB_ORPHANED,
  'the OpenClaw state database could not be read', 'the OpenClaw state database could not be inspected',
  'the OpenClaw state database is not a regular file',
]);
export function managedStateReadReason(why: string): string | null {
  return MANAGED_STATE_READ_REASONS.has(why) ? why : null;
}
/** r13: the reason given when files appeared beside the database during the live read (it may have gained them). */
export const MANAGED_STATE_SIDE_FILES_APPEARED = STATE_DB_CHANGED_FILES;

const isMissingErr = (err: unknown): boolean => (err as NodeJS.ErrnoException).code === 'ENOENT';
const lookFile = (file: string): fs.Stats | null | 'error' => {
  try {
    return fs.lstatSync(file);
  } catch (err) {
    return isMissingErr(err) ? null : 'error';
  }
};

/** r12: the journal mode in a SQLite file's header (bytes 18–19), read with plain fs. */
function sqliteHeaderMode(file: string): 'rollback' | 'wal' | 'unknown' {
  let fd: number | null = null;
  try {
    fd = fs.openSync(file, 'r');
    const header = Buffer.alloc(100);
    const n = fs.readSync(fd, header, 0, 100, 0);
    if (n < 100 || !header.subarray(0, 16).equals(Buffer.from('SQLite format 3\0', 'latin1'))) return 'unknown';
    if (header[18] === 1 && header[19] === 1) return 'rollback';
    if (header[18] === 2 && header[19] === 2) return 'wal';
    return 'unknown';
  } catch {
    return 'unknown';
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

/** r11: byte-for-byte equality of two regular files, read in chunks. */
function sameBytes(a: string, b: string): boolean {
  const fa = fs.openSync(a, 'r');
  try {
    const fb = fs.openSync(b, 'r');
    try {
      if (fs.fstatSync(fa).size !== fs.fstatSync(fb).size) return false;
      const ba = Buffer.alloc(1 << 16);
      const bb = Buffer.alloc(1 << 16);
      for (;;) {
        const na = fs.readSync(fa, ba, 0, ba.length, null);
        const nb = fs.readSync(fb, bb, 0, bb.length, null);
        if (na !== nb) return false;
        if (na === 0) return true;
        if (!ba.subarray(0, na).equals(bb.subarray(0, nb))) return false;
      }
    } finally {
      fs.closeSync(fb);
    }
  } finally {
    fs.closeSync(fa);
  }
}

/**
 * r12: the `-wal` header salts (bytes 16–23). r13 (Opus r11 BLOCKER-1): a
 * 0-byte `-wal` carries no frames (SQLite reads it as an empty WAL; a
 * read-only open, or a `wal_checkpoint(TRUNCATE)`, leaves exactly that), so it
 * is `empty`; 1–31 bytes (shorter than the header) is `short`.
 */
function walSalts(file: string): Buffer | 'empty' | 'short' {
  const fd = fs.openSync(file, 'r');
  try {
    const header = Buffer.alloc(32);
    const n = fs.readSync(fd, header, 0, 32, 0);
    if (n === 0) return 'empty';
    return n < 32 ? 'short' : header.subarray(16, 24);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * PR A r9/r11, WAL mode only since r12: a private copy of a WAL-mode state
 * database. SQLite opens a WAL-mode database read-only by creating
 * `-shm`/`-wal` beside it, so the live file is never opened in that mode: the
 * database file (and its `-wal`, when there is one) is copied into a fresh
 * `mkdtemp` folder (mode 0700) and the copy is opened; the folder is removed
 * afterwards (best effort: a crash can leave it). Only regular files are
 * copied. The copy is taken twice:
 *   1. `-journal` absent (ENOENT only since r13; anything else is unknown);
 *   2. copy A (the database, and its `-wal` when there is one);
 *   3. `-journal` absent again;
 *   4. copy B (the same files);
 *   5. `-journal` absent a third time;
 *   6. A and B byte-identical (the database, and the `-wal` with the same
 *      presence and the same header salts), and A's header still says WAL.
 * Otherwise `unreadable`. In WAL mode the main file changes only at a
 * checkpoint (committed pages) and the `-wal` grows by appended frames whose
 * uncommitted tail SQLite discards on open, so equal copies are one committed
 * view. Size and inode are only a cheap early exit, never the proof.
 */
function copyWalDatabasePrivately(dbPath: string, db: fs.Stats): PrivateDbCopy {
  const walPath = `${dbPath}-wal`;
  const journalPath = `${dbPath}-journal`;
  const journalFault = (): string | null => {
    const j = lookFile(journalPath);
    if (j === null) return null;
    return j === 'error' ? ROLLBACK_JOURNAL_UNCHECKED : ROLLBACK_JOURNAL_PRESENT;
  };
  let dir: string | null = null;
  const cleanup = (): void => {
    if (dir === null) return;
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // best effort: a private temp folder
    }
    dir = null;
  };
  const fail = (why: string): PrivateDbCopy => {
    cleanup();
    return { state: 'unreadable', why };
  };
  // One copy: the database, then its `-wal` when one is there (regular files only).
  const take = (to: string): { wal: boolean } | 'failed' => {
    fs.copyFileSync(dbPath, to, fs.constants.COPYFILE_EXCL);
    const wal = lookFile(walPath);
    if (wal === 'error' || (wal !== null && !wal.isFile())) return 'failed';
    if (wal !== null) fs.copyFileSync(walPath, `${to}-wal`, fs.constants.COPYFILE_EXCL);
    return { wal: wal !== null };
  };
  try {
    const before = journalFault();
    if (before !== null) return fail(before);
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shieldcortex-openclaw-index-'));
    fs.chmodSync(dir, 0o700);
    const a = path.join(dir, 'openclaw.sqlite');
    const b = path.join(dir, 'snapshot-b.sqlite');
    const copyA = take(a);
    if (copyA === 'failed') return fail(PRIVATE_COPY_FAILED);
    const between = journalFault();
    if (between !== null) return fail(between);
    const copyB = take(b);
    if (copyB === 'failed') return fail(PRIVATE_COPY_FAILED);
    const after = journalFault();
    if (after !== null) return fail(after);
    // Cheap early exit only (never the proof): the live file was replaced or resized.
    const now = lookFile(dbPath);
    if (now === null || now === 'error' || !now.isFile() || now.ino !== db.ino || now.size !== db.size) {
      return fail(PRIVATE_COPY_FAILED);
    }
    // The proof: A and B byte-identical, with the same `-wal` presence and salts.
    if (copyA.wal !== copyB.wal || !sameBytes(a, b) || (copyA.wal && !sameBytes(`${a}-wal`, `${b}-wal`))) {
      return fail(PRIVATE_COPY_FAILED);
    }
    if (copyA.wal) {
      // r13: both copies byte-identical by now; an empty -wal has no salts to compare.
      const sa = walSalts(`${a}-wal`);
      const sb = walSalts(`${b}-wal`);
      const bothEmpty = sa === 'empty' && sb === 'empty';
      if (!bothEmpty && (!Buffer.isBuffer(sa) || !Buffer.isBuffer(sb) || !sa.equals(sb))) return fail(WAL_HEADER_UNREAD);
    }
    // The mode was read from the live header before the copies; A must still say WAL.
    if (sqliteHeaderMode(a) !== 'wal') return fail(JOURNAL_MODE_MISMATCH);
    for (const f of [b, `${b}-wal`]) {
      try {
        fs.rmSync(f, { force: true });
      } catch {
        // best effort: `cleanup` removes the folder
      }
    }
    return { state: 'ok', dbPath: a, wal: copyA.wal, cleanup };
  } catch {
    return fail(PRIVATE_COPY_FAILED);
  }
}

/**
 * r12 test seam: called just before and just after the live rollback-mode read.
 * r13 (Opus r11 NIT-3): inert outside Jest — the setter ignores a hook unless
 * `JEST_WORKER_ID` is set (as the registration probe further down does), so
 * the hook stays null in every production process and nothing in src sets it.
 */
let liveReadHookForTest: ((when: 'before' | 'after') => void) | null = null;
export function __setManagedPinLiveReadHookForTest(hook: ((when: 'before' | 'after') => void) | null): void {
  liveReadHookForTest = process.env.JEST_WORKER_ID === undefined ? null : hook;
}

/** The layouts from an open, read-only connection, in one read transaction. */
function readLayoutsFrom(open: import('better-sqlite3').Database): InstallIndexLayouts {
  return open.transaction((): InstallIndexLayouts => {
    const judge = (found: LocatedIndexRow, canonicalKey?: boolean): InstallIndexRowRead => {
      if (found.fault !== null) return { state: 'unreadable', why: found.fault };
      const fault = indexShapeFault(found.installRecords, found.plugins, found.layout === 'machine-state');
      if (fault) return { state: 'unreadable', why: fault };
      return {
        state: 'ok',
        row: {
          installRecords: found.installRecords as Record<string, IndexInstallRecord>,
          plugins: found.plugins as IndexPluginEntry[],
          warning: found.warning,
          generatedAtMs: found.generatedAtMs,
        },
        ...(canonicalKey !== undefined ? { canonicalKey } : {}),
      };
    };
    const machineRow = tableExists(open, MACHINE_STATE_TABLE) ? readMachineStateIndexRow(open) : null;
    // PR A r14: the machine-state value as OpenClaw parses it, for the
    // index shape (main's reader above keeps only the fields it uses).
    let machineNative: unknown;
    if (machineRow && machineRow.fault === null) {
      const raw = open
        .prepare(`SELECT CASE WHEN length(CAST(value_json AS BLOB)) > ? THEN NULL ELSE value_json END AS value_json FROM ${MACHINE_STATE_TABLE} WHERE state_key = ?`)
        .get(INSTALL_INDEX_MAX_JSON_BYTES, MACHINE_STATE_INDEX_KEY) as { value_json: unknown } | undefined;
      try {
        machineNative = JSON.parse(String(raw?.value_json));
      } catch {
        machineNative = undefined;
      }
    }
    const legacy: InstallIndexRowRead[] = [];
    if (tableExists(open, LEGACY_INDEX_TABLE)) {
      const columns = new Set((open.prepare(`PRAGMA table_info(${LEGACY_INDEX_TABLE})`).all() as Array<{ name: string }>).map((c) => c.name));
      const hasKey = columns.has('index_key');
      // PR A r14: every column OpenClaw's migration reads to build the index
      // (managed-handoff-runtime.mjs:137239–137276); a missing column is
      // `undefined` there, as here.
      const MIGRATED = ['version', 'host_contract_version', 'compat_registry_version', 'migration_version', 'policy_hash', 'workspace_dir', 'refresh_reason', 'diagnostics_json', 'updated_at_ms'] as const;
      const capped = (c: string): string => (columns.has(c) ? `CASE WHEN length(CAST(${c} AS BLOB)) > @cap THEN NULL ELSE ${c} END AS ${c}` : `NULL AS ${c}`);
      // r16 (Sol r14 B2): an over-cap value is NOT SQL NULL. `capped` keeps
      // it out of memory as NULL, so whether ANY migrated column (or
      // `warning` / `generated_at_ms`) was over the cap is selected apart:
      // such a row is unreadable — never a NULL that `Number()` would turn
      // into 0. A genuine SQL NULL stays NULL and becomes what OpenClaw's
      // migration makes of it (`Number(null)` = 0 for the numeric fields,
      // managed-handoff-runtime.mjs:137261–137276).
      const overCapColumns = ['warning', 'generated_at_ms', ...MIGRATED].filter((c) => columns.has(c));
      const overCap = overCapColumns.length
        ? `(${overCapColumns.map((c) => `coalesce(length(CAST(${c} AS BLOB)) > @cap, 0)`).join(' OR ')})`
        : '0';
      const rows = open
        .prepare(
          `SELECT coalesce(length(CAST(install_records_json AS BLOB)), 0) + coalesce(length(CAST(plugins_json AS BLOB)), 0)` +
            `${columns.has('diagnostics_json') ? ' + coalesce(length(CAST(diagnostics_json AS BLOB)), 0)' : ''} AS bytes, ` +
            `CASE WHEN length(CAST(install_records_json AS BLOB)) > @cap THEN NULL ELSE install_records_json END AS install_records_json, ` +
            `CASE WHEN length(CAST(plugins_json AS BLOB)) > @cap THEN NULL ELSE plugins_json END AS plugins_json, ` +
            // r18 (Opus r15 NIT-3): `warning` and `generated_at_ms` are capped in
            // SQL too (still selected by name, as before), so an over-cap value
            // never reaches this process; `over_cap` marks the row unreadable.
            `CASE WHEN length(CAST(warning AS BLOB)) > @cap THEN NULL ELSE warning END AS warning, ` +
            `CASE WHEN length(CAST(generated_at_ms AS BLOB)) > @cap THEN NULL ELSE generated_at_ms END AS generated_at_ms, ` +
            `${MIGRATED.map(capped).join(', ')}, ${overCap} AS over_cap, ` +
            // r11 (Sol r9 BLOCKER 2): the key's type and value judged by SQLite, never coerced here.
            `${hasKey ? "(typeof(index_key) = 'text' AND index_key = 'installed-plugin-index')" : '0'} AS canonical_key ` +
            `FROM ${LEGACY_INDEX_TABLE}`,
        )
        .all({ cap: INSTALL_INDEX_MAX_JSON_BYTES }) as Array<Record<string, unknown> & {
          bytes: number | null; install_records_json: unknown; plugins_json: unknown; warning: string | null; generated_at_ms: unknown; canonical_key: unknown; over_cap: unknown;
        }>;
      for (const r of rows) {
        const canonicalKey = r.canonical_key === 1;
        const generatedAtMs = typeof r.generated_at_ms === 'number' ? r.generated_at_ms : undefined;
        if ((typeof r.bytes === 'number' && r.bytes > INSTALL_INDEX_MAX_JSON_BYTES) || r.over_cap === 1) {
          legacy.push({ state: 'unreadable', why: 'the install index row is over the size cap' });
          continue;
        }
        let installRecords: unknown;
        let plugins: unknown;
        try {
          installRecords = JSON.parse(String(r.install_records_json));
          plugins = JSON.parse(String(r.plugins_json));
        } catch {
          legacy.push({ state: 'unreadable', why: 'the install index row is not valid JSON' });
          continue;
        }
        const read = judge({ layout: 'legacy', fault: null, installRecords, plugins, warning: r.warning ?? null, generatedAtMs }, canonicalKey);
        legacy.push(read.state === 'ok' ? { ...read, native: migratedLegacyIndex(r, columns, installRecords, plugins) } : read);
      }
    }
    const machine = machineRow ? judge(machineRow) : null;
    return { state: 'ok', machine: machine && machine.state === 'ok' ? { ...machine, native: machineNative } : machine, legacy };
  })();
}

/**
 * PR A r14: the `{ revision, index }` value OpenClaw 2026.12.2's migration
 * would write for this legacy row (managed-handoff-runtime.mjs:137239–137276),
 * built the same way: numbers through `Number()`, the optional text fields
 * only when they are strings (`warning` and `refresh_reason` only when
 * non-empty), a missing column `undefined`. Its JSON columns are the ones
 * already parsed; a diagnostics column that is not JSON is `undefined`.
 */
function migratedLegacyIndex(
  r: Record<string, unknown>,
  columns: ReadonlySet<string>,
  installRecords: unknown,
  plugins: unknown,
): unknown {
  const col = (c: string): unknown => (columns.has(c) ? r[c] : undefined);
  let diagnostics: unknown;
  try {
    diagnostics = columns.has('diagnostics_json') ? JSON.parse(String(r.diagnostics_json)) : undefined;
  } catch {
    diagnostics = undefined;
  }
  const warning = col('warning');
  const workspaceDir = col('workspace_dir');
  const refreshReason = col('refresh_reason');
  return {
    revision: Number(col('updated_at_ms')),
    index: {
      version: Number(col('version')),
      ...(typeof warning === 'string' && warning ? { warning } : {}),
      hostContractVersion: col('host_contract_version'),
      compatRegistryVersion: col('compat_registry_version'),
      migrationVersion: Number(col('migration_version')),
      policyHash: col('policy_hash'),
      generatedAtMs: Number(col('generated_at_ms')),
      ...(typeof workspaceDir === 'string' ? { workspaceDir } : {}),
      ...(typeof refreshReason === 'string' && refreshReason ? { refreshReason } : {}),
      installRecords: isPlainObject(installRecords) ? installRecords : null,
      plugins,
      diagnostics,
    },
  };
}

/**
 * r12: rollback mode — the live file, read-only, under SQLite's own locks.
 * r13 (Opus r11 NIT-1): this relies on the filesystem's advisory locks
 * working, as OpenClaw's own reads do; where locks are no-ops, a write rolled
 * back entirely inside the read window could escape both journal looks.
 */
function readRollbackModeLive(dbPath: string): InstallIndexLayouts {
  const sides = { wal: `${dbPath}-wal`, shm: `${dbPath}-shm`, journal: `${dbPath}-journal` };
  const wal = lookFile(sides.wal);
  const shm = lookFile(sides.shm);
  if (wal !== null || shm !== null) return { state: 'unreadable', why: JOURNAL_MODE_MISMATCH };
  const journal = lookFile(sides.journal);
  if (journal !== null) return { state: 'unreadable', why: journal === 'error' ? ROLLBACK_JOURNAL_UNCHECKED : ROLLBACK_JOURNAL_PRESENT };
  let result: InstallIndexLayouts;
  let db: import('better-sqlite3').Database | null = null;
  liveReadHookForTest?.('before');
  try {
    const require = createRequireSafe();
    const Database = require('better-sqlite3') as typeof import('better-sqlite3');
    db = new Database(dbPath, { readonly: true, fileMustExist: true, timeout: 250 });
    const open = db;
    const mode = String(open.pragma('journal_mode', { simple: true })).toLowerCase();
    result = mode === 'delete' || mode === 'truncate' || mode === 'persist'
      ? readLayoutsFrom(open)
      : { state: 'unreadable', why: JOURNAL_MODE_MISMATCH };
  } catch (err) {
    const code = String((err as { code?: unknown }).code ?? '');
    result = {
      state: 'unreadable',
      why: code.startsWith('SQLITE_BUSY') || code.startsWith('SQLITE_LOCKED')
        ? STATE_DB_LOCKED
        : code === 'SQLITE_READONLY_ROLLBACK' ? ROLLBACK_JOURNAL_PRESENT : 'the OpenClaw state database could not be read',
    };
  } finally {
    try {
      db?.close();
    } catch {
      // ignore
    }
    liveReadHookForTest?.('after');
  }
  // After the close: nothing new beside the file (a write, or a switch to WAL mode).
  if (lookFile(sides.wal) !== null || lookFile(sides.shm) !== null || lookFile(sides.journal) !== null) {
    return { state: 'unreadable', why: STATE_DB_CHANGED_FILES };
  }
  return result;
}

/** r12: WAL mode — the r11 private double copy, opened read-only. */
function readWalModePrivately(dbPath: string, db: fs.Stats): InstallIndexLayouts {
  const copied = copyWalDatabasePrivately(dbPath, db);
  if (copied.state === 'unreadable') return { state: 'unreadable', why: copied.why };
  let conn: import('better-sqlite3').Database | null = null;
  try {
    const require = createRequireSafe();
    const Database = require('better-sqlite3') as typeof import('better-sqlite3');
    conn = new Database(copied.dbPath, { readonly: true, fileMustExist: true });
    const open = conn;
    const mode = String(open.pragma('journal_mode', { simple: true })).toLowerCase();
    if (mode !== 'wal') return { state: 'unreadable', why: JOURNAL_MODE_MISMATCH };
    return readLayoutsFrom(open);
  } catch {
    return { state: 'unreadable', why: 'the OpenClaw state database could not be read' };
  } finally {
    try {
      conn?.close();
    } catch {
      // ignore
    }
    copied.cleanup();
  }
}

export function readInstallIndexLayouts(home: string): InstallIndexLayouts {
  const dbPath = openClawSqlitePath(home);
  const db = lookFile(dbPath);
  if (db === null) {
    // r12 (Sol r10 SF3): absent only when none of SQLite's side files is there either.
    // r29 (Sol r27 B1): and only as an OBSERVED absence (observedAbsence:
    // `lstat` ENOENT up to an existing real folder), so a dangling `state`
    // link is could not be inspected, never "no index".
    if (observedAbsence(home, dbPath) !== 'absent') return { state: 'unreadable', why: 'the OpenClaw state database could not be inspected' };
    const sides = ['-journal', '-wal', '-shm'].map((s) => lookFile(`${dbPath}${s}`));
    return sides.every((s) => s === null)
      ? { state: 'ok', machine: null, legacy: [] }
      : { state: 'unreadable', why: STATE_DB_ORPHANED };
  }
  if (db === 'error') return { state: 'unreadable', why: 'the OpenClaw state database could not be inspected' };
  if (!db.isFile()) return { state: 'unreadable', why: 'the OpenClaw state database is not a regular file' };
  const mode = sqliteHeaderMode(dbPath);
  if (mode === 'rollback') return readRollbackModeLive(dbPath);
  if (mode === 'wal') return readWalModePrivately(dbPath, db);
  return { state: 'unreadable', why: STATE_DB_HEADER };
}

/**
 * The install index with "absent" and "could not read" kept apart (#1109
 * round 2). `readPluginInstallIndex` above folds both into null, which is right
 * for a diagnosis but wrong for a decision to overwrite something: a forced
 * install must not read "I could not open OpenClaw's index" as "OpenClaw
 * recorded nothing". Absent = no DB file, or no index row in EITHER layout
 * (#260: a migrated 2026.11.x host has no legacy table and is not absent).
 * Unreadable = the DB, the binding or the stored JSON could not be read.
 */
export type PluginInstallIndexState =
  | { state: 'absent' }
  | { state: 'unreadable'; why: string }
  | { state: 'ok'; row: PluginIndexRow };

export function readPluginInstallIndexState(home: string): PluginInstallIndexState {
  const dbPath = openClawSqlitePath(home);
  try {
    fs.lstatSync(dbPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { state: 'absent' };
    return { state: 'unreadable', why: `cannot stat ${dbPath}: ${(err as Error).message}` };
  }
  let db: import('better-sqlite3').Database | null = null;
  try {
    const require = createRequireSafe();
    const Database = require('better-sqlite3') as typeof import('better-sqlite3');
    db = new Database(dbPath, { readonly: true, fileMustExist: true });
    const found = locateInstallIndexRow(db);
    if (!found) return { state: 'absent' };
    if (found.fault !== null) return { state: 'unreadable', why: found.fault };
    const fault = indexShapeFault(found.installRecords, found.plugins, found.layout === 'machine-state');
    if (fault) return { state: 'unreadable', why: fault };
    return {
      state: 'ok',
      row: {
        installRecords: found.installRecords as Record<string, IndexInstallRecord>,
        plugins: found.plugins as IndexPluginEntry[],
        warning: found.warning,
        generatedAtMs: found.generatedAtMs,
      },
    };
  } catch (err) {
    return { state: 'unreadable', why: `cannot read ${dbPath}: ${err instanceof Error ? err.message : String(err)}` };
  } finally {
    try {
      db?.close();
    } catch {
      // ignore
    }
  }
}

function createRequireSafe(): NodeRequire {
  return createRequire(import.meta.url);
}

// ── Disk gatherer: assemble a ReconcileInput from a host's ~/.openclaw ───────

export interface GatherOptions {
  pluginId?: string;
  expectedVersion: string;
  /**
   * Injectable index reader. When set, it is used as-is and "unreadable"
   * cannot be told from "absent" (`indexUnreadable` stays unset).
   */
  readIndex?: (home: string) => PluginIndexRow | null;
  /**
   * Injectable index-state reader (defaults to {@link readPluginInstallIndexState},
   * the live SQLite read). Used when `readIndex` is not set; it keeps a
   * present-but-unreadable index apart from no index (#260, Sol finding 4).
   */
  readIndexState?: (home: string) => PluginInstallIndexState;
  /**
   * Injectable live-roster reader (defaults to reading the gateway's newest
   * `http server listening` boot line). Returns null when it cannot be proven.
   */
  readLiveRoster?: () => string[] | null;
  /**
   * #216 test seam — gateway-PID-attributed registration since a bound.
   * Production defaults to {@link findGatewayAttributedRegistrationSince}.
   */
  findGatewayAttributedRegistration?: (
    sinceMs: number,
    gatewayPid: number,
  ) => { atMs: number; pid: number | null; version: string } | null;
  /**
   * #142 test seam — any dated registration since a bound (CLI/anonymous
   * inclusive). Production defaults to {@link findRegistrationSince}.
   */
  findAnyRegistrationSince?: (
    sinceMs: number,
  ) => { atMs: number; pid: number | null; version: string } | null;
}

/**
 * Read the enable state out of `~/.openclaw/openclaw.json`, keeping the three
 * outcomes apart: parsed, absent, and UNREADABLE.
 *
 * The old body had one `catch` for all of them and returned `{ enabled: null,
 * inAllow: false }` — so a truncated or permission-denied config was reported
 * as a config that simply says nothing, and the reconciler then drew a
 * confident protection verdict from a file it had never read (#222).
 */
export function readConfigEnable(home: string, pluginId: string): ConfigEnableState {
  const configPath = path.join(home, '.openclaw', 'openclaw.json');
  let raw: string;
  try {
    raw = fs.readFileSync(configPath, 'utf-8');
  } catch (err) {
    // ENOENT is a real answer: there is no config, so nothing enables us. Any
    // other read failure (EACCES, EISDIR, I/O) is a missing measurement.
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT') return { enabled: null, inAllow: false, readable: true, present: false };
    return { enabled: null, inAllow: false, readable: false, present: true };
  }
  try {
    const cfg = JSON.parse(raw) as {
      plugins?: { entries?: Record<string, { enabled?: unknown }>; allow?: unknown };
    };
    // JSON.parse happily accepts `"x"`, `null` and `7`. A config that is not an
    // object is not a config we have read the plugin stanza out of.
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
      return { enabled: null, inAllow: false, readable: false, present: true };
    }
    const entry = cfg.plugins?.entries?.[pluginId];
    const enabled = entry && typeof entry.enabled === 'boolean' ? entry.enabled : null;
    const allow = Array.isArray(cfg.plugins?.allow) ? (cfg.plugins!.allow as unknown[]) : [];
    const inAllow = allow.some(
      (e) => typeof e === 'string' && (e === pluginId || e.endsWith(`/${pluginId}`) || e.includes(`/${pluginId}/`)),
    );
    return { enabled, inAllow, readable: true, present: true };
  } catch {
    // #222: corrupt/truncated openclaw.json. The file is there, we just cannot
    // know what it says. This used to return the same shape as "registered
    // nowhere", so an unreadable config would have been convicted as
    // UNPROTECTED once that became a fail.
    return { enabled: null, inAllow: false, readable: false, present: true };
  }
}

function readInstallsJsonRecord(home: string, pluginId: string): InstallsJsonRecord | null {
  try {
    const json = JSON.parse(
      fs.readFileSync(path.join(home, '.openclaw', 'plugins', 'installs.json'), 'utf-8'),
    ) as { installRecords?: Record<string, { version?: unknown; installPath?: unknown }> };
    const rec = json.installRecords?.[pluginId];
    if (!rec) return null;
    return {
      version: typeof rec.version === 'string' ? rec.version : null,
      installPath: typeof rec.installPath === 'string' ? rec.installPath : null,
    };
  } catch {
    return null;
  }
}

/**
 * Does `dir` hold a REAL build of the plugin (#260, Sol finding 3)? Not "does
 * a marker path exist": a directory named `package.json`, or the
 * `package.json` an uninstall left behind with nothing else, is not something
 * OpenClaw can load. A build is:
 *
 *  - a directory, holding
 *  - an `openclaw.plugin.json` regular file that parses to an object whose
 *    `id` is this plugin (the manifest OpenClaw loads), and
 *  - an entry point regular file: package.json `main` (the npm package's
 *    `./dist/index.js`), else `index.js` (the trusted-local copy), else
 *    `dist/index.js`.
 *
 * `false` = looked, and there is no build there (gone, ENOTDIR, empty, only
 * metadata, a manifest for something else, no entry point). `null` = not
 * checked: no path, a relative one, or a read that failed some other way
 * (EACCES, EIO) — a measurement we do not have, never a verdict either way.
 */
function verifiedPluginBuildAt(rawDir: unknown, pluginId: string): boolean | null {
  const field = indexPathField(rawDir);
  if (field.kind !== 'path') return null;
  // Case r2 (non-blocking): normalise first. A recorded path with `..`, `//`
  // or `.` segments made every resolved entry point fail the containment
  // check below (`path.resolve` normalises them, the raw prefix did not), so
  // a real build read as "no build" — a false `load-unproven`.
  const dir = path.resolve(field.path);
  const gone = (err: unknown): boolean => {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === 'ENOENT' || code === 'ENOTDIR';
  };
  let st: fs.Stats;
  try {
    st = fs.statSync(dir);
  } catch (err) {
    return gone(err) ? false : null;
  }
  if (!st.isDirectory()) return false;

  const readObject = (file: string): Record<string, unknown> | 'missing' | 'invalid' | null => {
    let raw: string;
    try {
      if (!fs.statSync(file).isFile()) return 'invalid';
      raw = fs.readFileSync(file, 'utf-8');
    } catch (err) {
      return gone(err) ? 'missing' : null;
    }
    try {
      const v = JSON.parse(raw) as unknown;
      return isPlainObject(v) ? v : 'invalid';
    } catch {
      return 'invalid';
    }
  };
  const manifest = readObject(path.join(dir, 'openclaw.plugin.json'));
  if (manifest === null) return null;
  if (manifest === 'missing' || manifest === 'invalid' || manifest.id !== pluginId) return false;

  // r7 (Sol): a package.json that cannot be read (EACCES) is handled like a
  // corrupt one — the default entry points still decide, so a real build is
  // verified and its version read (manifest fall-through) — except that "no
  // entry found" is not "no build": its `main` is unknown, so that is null.
  const pkg = readObject(path.join(dir, 'package.json'));
  const entries: string[] = [];
  if (isPlainObject(pkg) && typeof pkg.main === 'string' && pkg.main.trim()) entries.push(pkg.main.trim());
  entries.push('index.js', path.join('dist', 'index.js'));
  let unchecked = pkg === null;
  for (const rel of entries) {
    const file = path.resolve(dir, rel);
    // An entry point outside the build directory is not this build's.
    if (file !== dir && !file.startsWith(dir.endsWith(path.sep) ? dir : dir + path.sep)) continue;
    try {
      if (fs.statSync(file).isFile()) return true;
    } catch (err) {
      if (!gone(err)) unchecked = true;
    }
  }
  return unchecked ? null : false;
}

/**
 * The exact version of the plugin build in `dir` (#260, Case r2 #1): its
 * package.json `version` (the npm package, a linked checkout), else its
 * openclaw.plugin.json `version` (a trusted-local copy writes a version-less
 * package.json and versions the manifest). The first of the two that carries
 * a `version` string decides; one that is not an exact version, or a file
 * that cannot be read, is null — never a guess.
 *
 * `manifestFallback` (#260 r6, jarvis 6095709381): for the version CHECK of
 * the selected build, a package.json that yields no exact version (unreadable,
 * not JSON, "latest") does not stop the read — the build's own
 * openclaw.plugin.json is still a reading of that same build, so an older
 * manifest is a measured regression. The prune planner keeps the strict read:
 * it deletes on the version it reads, and a damaged package.json refuses.
 */
function readExactBuildVersion(dir: unknown, manifestFallback = false): string | null {
  const field = indexPathField(dir);
  if (field.kind !== 'path') return null;
  const v = readBuildVersionState(field.path, manifestFallback);
  return v.state === 'ok' ? v.version : null;
}

type BuildVersionState =
  | { state: 'ok'; version: string }
  /** Neither file is there: no build, nothing to lose. */
  | { state: 'none' }
  | { state: 'unreadable'; why: string };

/** {@link readExactBuildVersion}, keeping "nothing there" apart from "could not read it". */
function readBuildVersionState(dir: string, manifestFallback = false): BuildVersionState {
  let sawFile = false;
  // r6: with `manifestFallback`, a package.json that gives no exact version
  // is remembered and the manifest is still read; its reason is kept.
  let skipped: string | null = null;
  for (const file of ['package.json', 'openclaw.plugin.json']) {
    let why: string | null = null;
    let raw: string | null = null;
    try {
      raw = fs.readFileSync(path.join(dir, file), 'utf-8');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'ENOENT' || code === 'ENOTDIR') continue;
      why = `cannot read ${file} (${code ?? 'error'})`;
    }
    sawFile = true;
    if (raw !== null) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        why = `${file} is not valid JSON`;
      }
      if (!why && isPlainObject(parsed) && typeof parsed.version === 'string') {
        const v = semver.valid(parsed.version.trim());
        if (v) return { state: 'ok', version: v };
        why = `${file} has no exact version`;
      }
    }
    if (why) {
      if (!(manifestFallback && file === 'package.json')) return { state: 'unreadable', why: skipped ?? why };
      skipped = why;
    }
  }
  if (skipped) return { state: 'unreadable', why: skipped };
  return sawFile ? { state: 'unreadable', why: 'no version in package.json or openclaw.plugin.json' } : { state: 'none' };
}

/** {@link verifiedPluginBuildAt} for the path the index RECORD names. */
function indexInstallPathOnDisk(index: PluginIndexRow | null, pluginId: string): boolean | null {
  return verifiedPluginBuildAt(index?.installRecords?.[pluginId]?.installPath, pluginId);
}

/** {@link verifiedPluginBuildAt} for the copy the index's plugins entry SELECTED (`rootDir`). */
function indexRootDirOnDisk(index: PluginIndexRow | null, pluginId: string): boolean | null {
  const entry = index?.plugins?.find((p) => p?.pluginId === pluginId);
  return verifiedPluginBuildAt(entry?.rootDir, pluginId);
}

function scanProjectDirs(home: string, pluginId: string): string[] {
  try {
    return fs
      .readdirSync(path.join(home, '.openclaw', 'npm', 'projects'))
      .filter((d) => d.includes(pluginId));
  } catch {
    return [];
  }
}

/**
 * Read the three authoritative layers off a host's `~/.openclaw` and assemble a
 * {@link ReconcileInput}. Takes `home` explicitly (never `os.homedir()`) so it
 * is fully test-isolable. All reads are best-effort; missing layers degrade to
 * null/empty rather than throwing.
 */
export function gatherReconcileInput(home: string, options: GatherOptions): ReconcileInput {
  const pluginId = options.pluginId ?? REALTIME_PLUGIN_ID;
  // The default roster read touches the host's real gateway log dir (/tmp/openclaw),
  // which no `home` override can redirect — so it must never fire under Jest, or a
  // test would silently inherit THIS box's roster. Tests inject readLiveRoster.
  // #142/#150: bound the boot line by the RUNNING gateway's process start
  // (from OpenClaw's boot-lifecycle table). A line from a previous process, or
  // one we cannot bound, yields null — "cannot prove", never a stale answer.
  //
  // #216: a post-boot registration attributed to the RUNNING gateway PID is
  // live-load proof (hot-reload after stanza restore). CLI-attributed or
  // anonymous registration lines stay ambiguous (`registrationSeenAfterBoot`).
  //
  // Dual-review #281: #142 and #216 must NOT both require processStartedAtMs.
  // - #216 needs gatewayPid + a lower bound (bootAtMs ?? processStartedAtMs)
  // - #142 only needs bootAtMs (a post-snapshot ambiguous sighting)
  let bootAtMs: number | null = null;
  let gatewayPid: number | null = null;
  let processStartedAtMs: number | null = null;
  const readRoster =
    options.readLiveRoster ??
    (() => {
      if (process.env.JEST_WORKER_ID !== undefined) return null;
      const proc = readRunningGatewayProcess(home);
      if (!proc) return null;
      gatewayPid = proc.pid;
      processStartedAtMs = proc.startedAtMs;
      const boot = readLatestBootRoster({ processStartedAtMs: proc.startedAtMs, gatewayPid: proc.pid });
      bootAtMs = boot?.atMs ?? null;
      return boot?.plugins ?? null;
    });
  let liveRoster = readRoster();
  const classified = classifyLiveLoadEvidence({
    pluginId,
    liveRoster,
    gatewayPid,
    bootAtMs,
    processStartedAtMs,
    // Production reads real logs; tests inject via options below when present.
    findGatewayReg:
      options.findGatewayAttributedRegistration ??
      ((sinceMs, pid) =>
        process.env.JEST_WORKER_ID !== undefined
          ? null
          : findGatewayAttributedRegistrationSince(sinceMs, pid)),
    findAnyReg:
      options.findAnyRegistrationSince ??
      ((sinceMs) =>
        process.env.JEST_WORKER_ID !== undefined ? null : findRegistrationSince(sinceMs)),
  });
  liveRoster = classified.liveRoster;
  const liveLoadEvidence = classified.liveLoadEvidence;
  const registrationSeenAfterBoot = classified.registrationSeenAfterBoot;
  // #260 (Sol finding 4): the state reader, so a present-but-unreadable index
  // reaches the reconciler as exactly that. It is also the strict reader: a
  // legacy column that does not parse is unreadable here, where the lenient
  // `readPluginInstallIndex` still reads it as empty.
  let index: PluginIndexRow | null;
  let indexUnreadable: boolean | undefined;
  if (options.readIndex) {
    index = options.readIndex(home);
  } else {
    const st = (options.readIndexState ?? readPluginInstallIndexState)(home);
    index = st.state === 'ok' ? st.row : null;
    indexUnreadable = st.state === 'unreadable';
  }

  const indexRootDirExists = indexRootDirOnDisk(index, pluginId);
  const selectedRootDir = index?.plugins?.find((p) => p?.pluginId === pluginId)?.rootDir;
  const indexInstallPathExists = indexInstallPathOnDisk(index, pluginId);
  const recordInstallPath = index?.installRecords?.[pluginId]?.installPath;
  return {
    pluginId,
    expectedVersion: options.expectedVersion,
    config: readConfigEnable(home, pluginId),
    installsJson: readInstallsJsonRecord(home, pluginId),
    index,
    ...(indexUnreadable !== undefined ? { indexUnreadable } : {}),
    indexInstallPathExists,
    // r8 (Sol): the record's folder, read the way the selected one is — its
    // build's own version when it is a verified build, and "could not be
    // checked" kept apart from "holds no build".
    ...(indexInstallPathExists === true
      ? { recordPathVersion: readExactBuildVersion(recordInstallPath, true) }
      : {}),
    // r9 (Sol): not only an absolute path the check could not read — any
    // named folder whose check returned null (a relative path is never
    // resolved here) is unchecked, never "holds no build".
    ...(indexInstallPathExists === null && namesFolder(recordInstallPath)
      ? { indexInstallPathUnreadable: true }
      : {}),
    indexRootDirExists,
    // Case r2 #1: the selected build's OWN version, read out of `rootDir` —
    // only when that is a verified build. The scan below does not look there
    // (a linked or path install sits outside it), and its newest build is not
    // necessarily the copy OpenClaw selected.
    ...(indexRootDirExists === true
      ? { selectedVersion: readExactBuildVersion(selectedRootDir, true) }
      : {}),
    // r7 (Sol): a named rootDir whose check failed is not "not named".
    // r9: likewise a named rootDir that is relative — an unmeasured selected
    // copy, not "no selection".
    ...(indexRootDirExists === null && namesFolder(selectedRootDir)
      ? { indexRootDirUnreadable: true }
      : {}),
    onDiskVersion: readInstalledRealtimePluginVersion(home),
    // #226: the trusted-local-copy build, only when it is a REAL one (index.js
    // + openclaw.plugin.json). Kept separate from `onDiskVersion` so a valid
    // copy whose manifest version we could not read still counts as installed.
    onDiskInstallPath: resolveLocalExtensionInstall(home),
    projectDirs: scanProjectDirs(home, pluginId),
    liveRoster,
    registrationSeenAfterBoot,
    liveLoadEvidence,
  };
}

/**
 * #216/#142 pure classifier for post-boot live-load evidence.
 *
 * Extracted so Jest can exercise the production decision tree without touching
 * real /tmp/openclaw logs (dual-review #281 blocker).
 */
export function classifyLiveLoadEvidence(input: {
  pluginId: string;
  liveRoster: string[] | null;
  gatewayPid: number | null;
  bootAtMs: number | null;
  processStartedAtMs: number | null;
  findGatewayReg: (sinceMs: number, gatewayPid: number) => { atMs: number; pid: number | null; version: string } | null;
  findAnyReg: (sinceMs: number) => { atMs: number; pid: number | null; version: string } | null;
}): {
  liveRoster: string[] | null;
  liveLoadEvidence: 'boot-roster' | 'gateway-pid-registration' | null;
  registrationSeenAfterBoot: boolean;
} {
  let liveRoster = input.liveRoster;
  let liveLoadEvidence: 'boot-roster' | 'gateway-pid-registration' | null =
    liveRoster != null && liveRoster.includes(input.pluginId) ? 'boot-roster' : null;
  let registrationSeenAfterBoot = false;

  if (liveLoadEvidence != null) {
    return { liveRoster, liveLoadEvidence, registrationSeenAfterBoot };
  }

  // #216 lower bound: prefer boot snapshot time, else process start. Either
  // alone is enough — do not require both (SOL dual-review #281).
  const sinceMs =
    input.bootAtMs != null
      ? input.bootAtMs
      : input.processStartedAtMs != null
        ? input.processStartedAtMs
        : null;

  if (
    sinceMs != null &&
    input.gatewayPid != null &&
    Number.isInteger(input.gatewayPid) &&
    input.gatewayPid > 0
  ) {
    const gatewayReg = input.findGatewayReg(sinceMs, input.gatewayPid);
    if (gatewayReg) {
      liveLoadEvidence = 'gateway-pid-registration';
      if (liveRoster == null) liveRoster = [input.pluginId];
      else if (!liveRoster.includes(input.pluginId)) liveRoster = [...liveRoster, input.pluginId];
      return { liveRoster, liveLoadEvidence, registrationSeenAfterBoot: false };
    }
  }

  // #142: ambiguous post-snapshot registration only needs bootAtMs.
  // Independent of processStartedAtMs — a missing start bound must not turn
  // a race into a confident enabled-not-loaded fail.
  if (liveRoster != null && !liveRoster.includes(input.pluginId) && input.bootAtMs != null) {
    registrationSeenAfterBoot = input.findAnyReg(input.bootAtMs) != null;
  }

  return { liveRoster, liveLoadEvidence, registrationSeenAfterBoot };
}

/** Extract the `~/.openclaw/npm/projects/<name>` directory name from any path
 * that traverses it, or null when the path does not point into projects/. */
export function projectDirNameFromPath(p: string | null | undefined): string | null {
  if (!p || typeof p !== 'string') return null;
  // Match on the POSIX and platform separators — index paths recorded on the
  // host are POSIX even when this runs on another platform's path module.
  for (const sep of new Set([path.sep, '/'])) {
    const marker = `${sep}.openclaw${sep}npm${sep}projects${sep}`;
    const idx = p.indexOf(marker);
    if (idx === -1) continue;
    const rest = p.slice(idx + marker.length);
    const name = rest.split(sep)[0];
    if (name) return name;
  }
  return null;
}

/** The canonical (non-duplicate) project dir, derived from the resolved install
 * path — used by the reconciler to know which duplicate dirs are prunable. */
export function canonicalProjectDir(home: string): string | null {
  return projectDirNameFromPath(resolveRealtimePluginInstallPath(home));
}

/**
 * Which duplicate `~/.openclaw/npm/projects/*` dirs a repair may remove —
 * HOST-SAFETY CRITICAL (#74 finding 4; #260 Sol r2). The one rule: never
 * remove the only intact copy. So a dir is pruned only when ALL of these hold,
 * and otherwise NOTHING is pruned and `refused` says why:
 *
 *  - the install index is readable and names the kept dir unambiguously: its
 *    selection (`rootDir`) and its install record (`installPath`) do not point
 *    at different places;
 *  - the kept dir is bound to the build PHYSICALLY (Case 6095369958): the
 *    selected path's real location sits inside the real projects dir, its
 *    first segment there is the kept dir, the raw index path names that same
 *    dir, and both index paths (when both are recorded) resolve to it. A
 *    selection outside the projects dir cannot be bound, so it refuses;
 *  - the kept copy, at that real location, is a VERIFIED build (manifest
 *    naming the plugin + an entry point) — a stale selection may be the
 *    leftover, and another dir the only intact copy;
 *  - the kept build's exact version can be read;
 *  - every other dir is safe to lose: it holds no copy of the package at all,
 *    or a copy whose exact version reads as older than or equal to the kept
 *    one. A newer copy, or one whose version cannot be read, is never removed;
 *  - no other dir is, contains, or sits inside the REAL location of the kept
 *    build or its project dir (a symlinked kept path resolves into it), and
 *    every one of those real locations can be resolved.
 *
 * Reads only; removes nothing. `packageName` names the package's directory
 * under each project's `node_modules`.
 */
export interface DuplicatePruneAssessment {
  /** Every project dir name matching the plugin. */
  dirs: string[];
  /** The dir kept: the one holding the verified build the index selects. */
  keep: string | null;
  keepVersion: string | null;
  /** Dirs safe to remove. Empty whenever `refused` is set. */
  prune: string[];
  refused?: string;
}

export function assessDuplicateProjectDirs(
  home: string,
  index: PluginIndexRow | null,
  pluginId: string = REALTIME_PLUGIN_ID,
  packageName: string = REALTIME_PLUGIN_PACKAGE,
): DuplicatePruneAssessment {
  const projects = path.join(home, '.openclaw', 'npm', 'projects');
  let dirs: string[];
  try {
    dirs = fs.readdirSync(projects).filter((d) => d.includes(pluginId)).sort();
  } catch {
    return { dirs: [], keep: null, keepVersion: null, prune: [] };
  }
  const nothing = { keep: null, keepVersion: null, prune: [] as string[] };
  if (dirs.length <= 1) return { dirs, ...nothing };
  const refuse = (why: string, kept: Partial<DuplicatePruneAssessment> = {}): DuplicatePruneAssessment => ({
    dirs, ...nothing, ...kept, prune: [],
    refused: `refusing to prune ${dirs.length} duplicate project dir(s): ${why}. Nothing was removed — resolve manually.`,
  });

  if (!index) return refuse("OpenClaw's install index could not be read, so which copy it selects is unknown");
  const entry = index.plugins?.find((p) => p?.pluginId === pluginId);
  // #260 r10 (Sol): a path field that is there but unusable (empty, blank,
  // not a string, relative) is unknown, never "not named": dropping it let the
  // other field alone choose the kept dir and a deletion was scheduled.
  const rootField = indexPathField(entry?.rootDir);
  const recordField = indexPathField(index.installRecords?.[pluginId]?.installPath);
  for (const [name, field] of [['selected rootDir', rootField], ['install record installPath', recordField]] as const) {
    if (field.kind === 'unknown') {
      return refuse(`the install index's ${name} ${field.why}, so which copy it selects is unknown`);
    }
  }
  const rootDir = rootField.kind === 'path' ? rootField.path : null;
  const recordPath = recordField.kind === 'path' ? recordField.path : null;
  // The index's selection first, else its install record.
  const keepBuild = rootDir ?? recordPath;
  if (!keepBuild) return refuse('the authoritative SQLite index does not resolve a live install dir — cannot safely tell which to keep');

  // Case 6095369958: the dir kept must be, physically, the one holding the
  // build that is verified below. A raw index path (`..`, a symlink, a
  // symlinked HOME) can name one project dir while the filesystem resolves it
  // into another. So the kept project is derived ONLY from the build's real
  // location under the real projects dir; the same real path is verified; and
  // anything that cannot be bound that way refuses.
  let realProjects: string;
  try {
    realProjects = fs.realpathSync(projects);
  } catch (err) {
    return refuse(`the real location of the projects dir cannot be resolved (${(err as NodeJS.ErrnoException)?.code ?? 'error'})`);
  }
  type Bound = { real: string; name: string; raw: string | null } | { why: string };
  const bind = (p: string): Bound => {
    if (!path.isAbsolute(p)) return { why: `${safeForReason(p)} is not an absolute path` };
    let real: string;
    try {
      real = fs.realpathSync(p);
    } catch (err) {
      return { why: `the real location of ${safeForReason(p)} cannot be resolved (${(err as NodeJS.ErrnoException)?.code ?? 'error'})` };
    }
    const rel = path.relative(realProjects, real);
    if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) {
      return { why: `${safeForReason(p)} resolves to ${safeForReason(real)}, which is not inside the projects dir, so it cannot be bound to a project dir` };
    }
    return { real, name: rel.split(path.sep)[0], raw: projectDirNameFromPath(p) };
  };
  const namesDir = (raw: string | null): string => (raw ? `names project dir ${safeForReason(raw)}` : 'names no project dir');
  const sel = bind(keepBuild);
  if (rootDir && recordPath) {
    const other = bind(recordPath);
    if (('why' in sel) !== ('why' in other) || ('name' in sel && 'name' in other && sel.name !== other.name)) {
      return refuse(`the install index selects ${safeForReason(rootDir)} but its install record names ${safeForReason(recordPath)}, and they do not resolve to the same project dir — which copy is live is ambiguous`);
    }
    if ('name' in other && other.raw !== other.name) {
      return refuse(`the install record path ${safeForReason(recordPath)} ${namesDir(other.raw)}, but the build there physically lives in ${safeForReason(other.name)}`);
    }
  }
  if ('why' in sel) return refuse(`the copy the index selects cannot be bound to a project dir: ${sel.why}`);
  const keep = sel.name;
  const realKeep = sel.real;
  if (sel.raw !== keep) {
    return refuse(`the index path ${safeForReason(keepBuild)} ${namesDir(sel.raw)}, but the build there physically lives in ${safeForReason(keep)}`, { keep });
  }
  if (!dirs.includes(keep)) {
    return refuse(`the index's live install dir (${safeForReason(keep)}) is not present on disk — cannot safely tell which to keep`);
  }
  const realKeepDir = path.join(realProjects, keep);
  let keepDirReal: string | null = null;
  try {
    keepDirReal = fs.realpathSync(path.join(projects, keep));
  } catch {
    keepDirReal = null;
  }
  if (keepDirReal !== realKeepDir) {
    return refuse(`the kept project dir ${safeForReason(keep)} does not resolve to itself (it is an alias, or cannot be resolved)`, { keep });
  }
  // Verification runs on the SAME real path the kept project was derived from.
  if (verifiedPluginBuildAt(realKeep, pluginId) !== true) {
    return refuse(`the copy the index selects (${safeForReason(keepBuild)}) is not a verified plugin build — it may be the stale one, and another dir the only intact copy`, { keep });
  }
  const keepVersion = readExactBuildVersion(realKeep);
  if (!keepVersion) {
    return refuse(`the version of the kept build (${safeForReason(keepBuild)}) cannot be read, so no other copy can be shown to be older`, { keep });
  }
  // jarvis r3: no other dir may be, contain, or sit inside the kept build or
  // its project dir — compared on the canonical values bound above.
  const keptReal = [realKeep, realKeepDir];
  const overlaps = (a: string, b: string): boolean =>
    a === b || a.startsWith(b + path.sep) || b.startsWith(a + path.sep);

  const unsafe: string[] = [];
  for (const d of dirs) {
    if (d === keep) continue;
    const projectDir = path.join(projects, d);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(projectDir);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'ENOENT') continue;
      unsafe.push(`${safeForReason(d)} cannot be read (${code ?? 'error'})`);
      continue;
    }
    if (!st.isDirectory()) {
      unsafe.push(`${safeForReason(d)} is not a plain directory`);
      continue;
    }
    let real: string;
    try {
      real = fs.realpathSync(projectDir);
    } catch (err) {
      unsafe.push(`the real location of ${safeForReason(d)} cannot be resolved (${(err as NodeJS.ErrnoException)?.code ?? 'error'})`);
      continue;
    }
    if (keptReal.some((k) => overlaps(real, k))) {
      unsafe.push(`${safeForReason(d)} holds the kept build itself (it resolves to the same place as the kept build or its project dir)`);
      continue;
    }
    const copy = readBuildVersionState(path.join(projectDir, 'node_modules', ...packageName.split('/')));
    if (copy.state === 'none') continue;
    if (copy.state === 'unreadable') {
      unsafe.push(`the copy in ${safeForReason(d)} cannot be read (${copy.why})`);
    } else if (semver.gt(copy.version, keepVersion)) {
      unsafe.push(`${safeForReason(d)} holds v${copy.version}, newer than the kept v${keepVersion}`);
    }
  }
  if (unsafe.length > 0) return refuse(unsafe.join('; '), { keep, keepVersion });
  return { dirs, keep, keepVersion, prune: dirs.filter((d) => d !== keep) };
}

/**
 * The LIVE project dir the AUTHORITATIVE SQLite index resolves into — the dir
 * the loaded gateway is actually running from. Derived from the roster entry's
 * `rootDir` first, then the index install record's `installPath`. This is the
 * dir that must NEVER be pruned (#74 finding 4): `canonicalProjectDir` above
 * resolves via installs.json FIRST, which in a conflicted-metadata state points
 * at the STALE dir — pruning by that would delete the live install. Returns
 * null when the index cannot name a live dir (⇒ caller must refuse to prune).
 */
export function canonicalProjectDirFromIndex(
  index: PluginIndexRow | null,
  pluginId: string,
): string | null {
  if (!index) return null;
  const rosterRootDir = index.plugins?.find((p) => p.pluginId === pluginId)?.rootDir ?? null;
  const fromRoster = projectDirNameFromPath(rosterRootDir);
  if (fromRoster) return fromRoster;
  const recordPath = index.installRecords?.[pluginId]?.installPath ?? null;
  return projectDirNameFromPath(recordPath);
}
