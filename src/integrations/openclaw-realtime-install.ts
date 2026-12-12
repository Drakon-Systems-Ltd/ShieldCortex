import fs from 'fs';
import path from 'path';
import { createHash } from 'crypto';
import semver from 'semver';
import { EMBEDDED_OPENCLAW_PLUGIN_MANIFEST, EMBEDDED_OPENCLAW_PLUGIN_PACKAGE } from './openclaw-plugin-metadata.generated.js';
import { REALTIME_PLUGIN_PACKAGE, realtimePluginInstallCommand } from '../setup/openclaw-plugin-spec.js';
import { isPlainAbsolutePath, observedAbsence } from './openclaw-observed-absence.js';
import { PLUGINS_LOAD_KEYS, databaseShape, installRecordMapShape, machineStateIndexValueShape, normalizeInstallRecordMap } from './openclaw-managed-shapes.js';
import { MANAGED_STATE_SIDE_FILES_APPEARED, indexPathField, managedStateReadReason, readInstallIndexLayouts, readPluginInstallIndexState, safeForReason, type InstallIndexRowRead, type PluginIndexRow, type PluginInstallIndexState } from './openclaw-plugin-index.js';
import {
  findLatentEoverridePins,
  resolveLocalExtensionInstall,
  readManagedPinConfig,
  MANAGED_PIN_CONFIG_LABEL,
  type ManagedPinConfig,
} from './openclaw-plugin-state.js';

/**
 * Two questions every forced realtime-plugin install has to answer from
 * OpenClaw's own records before and after it runs (#1109 round 2):
 *
 *  1. Is the plugin a LINKED / path install? Then it is someone's checkout, and
 *     a forced install must not replace it. Decided by what is AT each
 *     `plugins.load.paths` entry (its `package.json` name or its
 *     `openclaw.plugin.json` id), and by any install record whose source is a
 *     local path — in openclaw.json, installs.json, or OpenClaw's SQLite
 *     install index. Never by the path string: the repository's own
 *     `plugins/openclaw` directory does not carry the plugin id in its name.
 *  2. Which copy did OpenClaw SELECT, and what version is it? Not the highest
 *     version anywhere on disk: a leftover project directory at the right
 *     version can sit next to the older copy OpenClaw actually loads.
 *
 * Both answers have a third value, "unknown". A file that exists but cannot be
 * read or parsed is not evidence of absence, and unknown never authorises an
 * overwrite or a success.
 */

const REALTIME_PLUGIN_ID = 'shieldcortex-realtime';

// ── Small readers that keep "missing" and "unreadable" apart ────────────────

type JsonRead =
  | { state: 'missing' }
  | { state: 'unreadable'; why: string }
  | { state: 'ok'; value: Record<string, unknown> };

function readJsonObject(file: string): JsonRead {
  let raw: string;
  try {
    raw = fs.readFileSync(file, 'utf-8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'missing' };
    return { state: 'unreadable', why: `cannot read ${file}: ${(err as Error).message}` };
  }
  try {
    const v = JSON.parse(raw) as unknown;
    if (v && typeof v === 'object' && !Array.isArray(v)) return { state: 'ok', value: v as Record<string, unknown> };
    return { state: 'unreadable', why: `${file} is not a JSON object` };
  } catch {
    // OpenClaw itself accepts JSON5 in openclaw.json; this reader does not, so
    // such a file is "could not tell", never "says nothing".
    return { state: 'unreadable', why: `${file} is not strict JSON` };
  }
}

function tilde(p: string, home: string): string {
  if (p === '~') return home;
  if (p.startsWith('~/')) return path.join(home, p.slice(2));
  return p;
}

/** Is the directory at `entry` (or the file's directory) the realtime plugin? */
function identifyPluginDir(entry: string): { state: 'ours'; dir: string } | { state: 'not-ours' } | { state: 'unknown'; why: string } {
  let st: fs.Stats;
  try {
    st = fs.statSync(entry);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    // Nothing there: OpenClaw cannot load anything from it either.
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'not-ours' };
    return { state: 'unknown', why: `cannot stat ${entry}: ${(err as Error).message}` };
  }
  const dir = st.isDirectory() ? entry : path.dirname(entry);
  const pkg = readJsonObject(path.join(dir, 'package.json'));
  if (pkg.state === 'ok' && pkg.value.name === REALTIME_PLUGIN_PACKAGE) return { state: 'ours', dir };
  const manifest = readJsonObject(path.join(dir, 'openclaw.plugin.json'));
  if (manifest.state === 'ok' && manifest.value.id === REALTIME_PLUGIN_ID) return { state: 'ours', dir };
  if (pkg.state === 'unreadable') return { state: 'unknown', why: pkg.why };
  if (manifest.state === 'unreadable') return { state: 'unknown', why: manifest.why };
  return { state: 'not-ours' };
}

function pathRecordWhere(rec: unknown): string | null {
  if (!rec || typeof rec !== 'object') return null;
  const r = rec as { source?: unknown; sourcePath?: unknown; installPath?: unknown };
  if (r.source !== 'path') return null;
  return typeof r.sourcePath === 'string' ? r.sourcePath : typeof r.installPath === 'string' ? r.installPath : 'a local path';
}

// ── 1. Linked / path install ────────────────────────────────────────────────

export type LinkedRealtimeInstall =
  | { state: 'linked'; at: string }
  | { state: 'absent' }
  | { state: 'unknown'; why: string };

export interface LinkedReadOptions {
  /** Injectable index read (defaults to OpenClaw's SQLite index under `home`). */
  readIndex?: (home: string) => PluginInstallIndexState;
}

/**
 * Is the realtime plugin a linked/path install, as far as OpenClaw's own files
 * under `home` say? Linked evidence anywhere wins (the caller keeps the
 * install); otherwise any source that could not be read makes the answer
 * `unknown`; only when every source was read and none names a link is it
 * `absent`.
 */
export function readLinkedRealtimeInstall(home: string, options: LinkedReadOptions = {}): LinkedRealtimeInstall {
  const linked = readLinked(home, options);
  return linked.state === 'linked' ? { state: 'linked', at: linked.at } : linked;
}

/**
 * The linked reader, plus the plugin dir it already identified for a
 * `plugins.load.paths` entry — so the version is read from that same dir
 * rather than from a second, differently normalized look at the path
 * (#1110 round 3). `dir` is absent for a path install record, whose path was
 * not identified here.
 */
function readLinked(
  home: string,
  options: LinkedReadOptions,
): { state: 'linked'; at: string; dir?: string } | { state: 'absent' } | { state: 'unknown'; why: string } {
  const unknowns: string[] = [];
  const openclawDir = path.join(home, '.openclaw');

  const config = readJsonObject(path.join(openclawDir, 'openclaw.json'));
  if (config.state === 'unreadable') unknowns.push(config.why);
  if (config.state === 'ok') {
    const plugins = config.value.plugins as { load?: { paths?: unknown }; installs?: Record<string, unknown> } | undefined;
    const loadPaths = plugins && typeof plugins === 'object' && plugins.load && Array.isArray(plugins.load.paths)
      ? plugins.load.paths as unknown[]
      : [];
    for (const p of loadPaths) {
      // OpenClaw trims a load path before resolving it; so does every read here.
      const entry = typeof p === 'string' ? p.trim() : '';
      if (!entry) continue;
      const id = identifyPluginDir(path.resolve(openclawDir, tilde(entry, home)));
      if (id.state === 'ours') return { state: 'linked', at: entry, dir: id.dir };
      if (id.state === 'unknown') unknowns.push(id.why);
    }
    const legacy = pathRecordWhere(plugins && typeof plugins === 'object' ? plugins.installs?.[REALTIME_PLUGIN_ID] : null);
    if (legacy) return { state: 'linked', at: legacy };
  }

  const installs = readJsonObject(path.join(openclawDir, 'plugins', 'installs.json'));
  if (installs.state === 'unreadable') unknowns.push(installs.why);
  if (installs.state === 'ok') {
    const records = installs.value.installRecords as Record<string, unknown> | undefined;
    const where = pathRecordWhere(records && typeof records === 'object' ? records[REALTIME_PLUGIN_ID] : null);
    if (where) return { state: 'linked', at: where };
  }

  const index = (options.readIndex ?? readPluginInstallIndexState)(home);
  if (index.state === 'unreadable') unknowns.push(`OpenClaw's plugin install index: ${index.why}`);
  if (index.state === 'ok') {
    const where = pathRecordWhere(index.row.installRecords?.[REALTIME_PLUGIN_ID]);
    if (where) return { state: 'linked', at: where };
  }

  return unknowns.length ? { state: 'unknown', why: unknowns[0] } : { state: 'absent' };
}

// ── 2. The copy OpenClaw selected ───────────────────────────────────────────

export type SelectedRealtimeInstall =
  | {
    state: 'selected';
    dir: string;
    version: string;
    evidence: string;
    /**
     * Where the install record that names this copy says it came from
     * (`npm`, `clawhub`, `path`, …) — absent when no record names it, or the
     * record does not say.
     */
    source?: string;
    /**
     * #1179 r3 (Astra 3): `source` comes from an install record that names a
     * DIFFERENT folder from the copy OpenClaw selects, at the same version —
     * the index roster's copy beside a record for another folder, or (#1110) a
     * linked `plugins.load.paths` copy OpenClaw ranks above the record's. That
     * source is not this copy's provenance. Report-only: `state`, `dir`,
     * `version` and `evidence` do not change, and nothing that replaces or
     * removes a copy reads it.
     */
    sourceUnbound?: true;
  }
  /**
   * Nothing to load and nothing to lose. `dangling` says why when a record
   * DOES name a copy, but that copy is not on disk (#1109 round 4).
   */
  | { state: 'none'; dangling?: string; danglingDirs?: string[] }
  /**
   * `note` (PR A r5): fixed display text (no host path) for why the
   * selection is unknown. Set only by the managed-pin check's own reader
   * ({@link readManagedPinReplacementEvidence}); the shared reader never sets it.
   */
  | { state: 'unknown'; why: string; note?: string };

type DirVersion = { state: 'ok'; version: string } | { state: 'unknown'; why: string };

/**
 * The version of the plugin build in `dir`: its package.json (the npm package
 * and a linked checkout carry one), else its openclaw.plugin.json (a
 * trusted-local copy writes a version-less package.json and versions the
 * manifest). Anything that is not an exact version is unknown.
 */
function readPluginDirVersion(dir: string): DirVersion {
  for (const file of ['package.json', 'openclaw.plugin.json']) {
    const r = readJsonObject(path.join(dir, file));
    if (r.state === 'unreadable') return { state: 'unknown', why: r.why };
    if (r.state === 'ok' && typeof r.value.version === 'string') {
      const v = semver.valid(r.value.version.trim());
      if (v) return { state: 'ok', version: v };
      return { state: 'unknown', why: `${path.join(dir, file)} has no exact version (${JSON.stringify(r.value.version)})` };
    }
  }
  return { state: 'unknown', why: `no readable plugin version in ${dir}` };
}

function sameDir(a: string, b: string): boolean {
  const real = (p: string): string => {
    try {
      return fs.realpathSync(p);
    } catch {
      return path.resolve(p);
    }
  };
  return real(a) === real(b);
}

export interface SelectedReadOptions extends LinkedReadOptions {}

/**
 * Which copy of the realtime plugin OpenClaw selected, and its version.
 *
 * Authority, in order:
 *  - OpenClaw's SQLite install index (2026.6.1+): the latest row's roster
 *    entry (`rootDir`) and its install record (`installPath`) — the install
 *    command rewrites both in one row. When both name a copy and the copies'
 *    versions differ, or the record's own version disagrees with the copy it
 *    names, the evidence conflicts and the answer is `unknown`.
 *  - installs.json's record (`installPath`), on hosts with no index.
 *    Then openclaw.json's own `plugins.installs` record (OpenClaw <= 2026.4.24,
 *    #1110); two records naming copies at different versions are `unknown`,
 *    and so is a record copy beside a linked `plugins.load.paths` copy at a
 *    different (or unreadable) version — OpenClaw loads the linked one.
 *  - a linked `plugins.load.paths` entry, then the copy in
 *    `~/.openclaw/extensions` (trusted-local, or the npm package's own
 *    `dist/index.js` layout) — the two installs no record names. Both at
 *    different versions is ambiguous: `unknown`.
 *
 * A copy a record names that is NOT ON DISK (the directory is gone, or holds
 * neither package.json nor openclaw.plugin.json — a manual delete, a
 * half-reaped uninstall, a cleaned-out npm project) is not "could not tell"
 * (#1109 round 4): there is nothing there to load or to lose, so the answer
 * is whatever OpenClaw would discover without that record, and `none` (with
 * `dangling` saying which record) when that is nothing. A copy that exists but
 * cannot be read (EACCES, bad JSON, no exact version) is still `unknown`.
 *
 * `none` only when every source was read and none names a copy that exists.
 */
export function readSelectedRealtimeInstall(home: string, options: SelectedReadOptions = {}): SelectedRealtimeInstall {
  const readIndex = options.readIndex ?? readPluginInstallIndexState;
  const index = readIndex(home);
  if (index.state === 'unreadable') {
    return { state: 'unknown', why: `OpenClaw's plugin install index could not be read (${index.why})` };
  }
  // Set when a record names a copy that is not on disk (see the doc above).
  let dangling: string | null = null;
  const danglingDirs: string[] = [];
  if (index.state === 'ok') {
    const entry = index.row.plugins?.find((p) => p && p.pluginId === REALTIME_PLUGIN_ID);
    // #260 (Sol finding 1): the roster entry IS the selection evidence. One
    // that names no usable copy (no rootDir, an empty or non-string one) is
    // not "names nothing" — dropping it let a record-less row fall through to
    // `none`, and `none` lets a forced install replace what is there. OpenClaw
    // requires a string rootDir on every entry; the reader enforces the type,
    // and this refuses what is left.
    const roster = indexPathField(entry?.rootDir);
    if (entry && roster.kind !== 'path') {
      return { state: 'unknown', why: `OpenClaw's install index lists the plugin with no usable rootDir${roster.kind === 'unknown' ? ` — its rootDir ${roster.why}` : ''}` };
    }
    // #260 r10 (Sol): the same rule for the record's installPath. An empty or
    // blank one was dropped as "names nothing", which allowed the replacement.
    const record = index.row.installRecords?.[REALTIME_PLUGIN_ID];
    const recordPath = indexPathField(record?.installPath);
    if (recordPath.kind === 'unknown') {
      return { state: 'unknown', why: `OpenClaw's install record's installPath ${recordPath.why}, so which copy it names is unknown` };
    }
    const named = [
      ...(roster.kind === 'path' ? [{ dir: roster.path, evidence: 'install index roster' }] : []),
      ...(recordPath.kind === 'path' ? [{ dir: recordPath.path, evidence: 'install index record' }] : []),
    ];
    if (named.length > 0) {
      const present: Array<{ dir: string; evidence: string; version: string }> = [];
      for (const n of named) {
        const copy = readCopyAt(n.dir);
        if (copy.state === 'unknown') return { state: 'unknown', why: `the copy OpenClaw's ${n.evidence} names: ${copy.why}` };
        if (copy.state === 'ok') present.push({ ...n, version: copy.version });
      }
      if (present.length === 0) {
        dangling = `the copy OpenClaw's ${named.map((n) => n.evidence).join(' and ')} name${named.length === 1 ? 's' : ''} is not on disk (${named[0].dir})`;
        danglingDirs.push(...named.map((n) => n.dir));
      } else {
        const versions = present.map((r) => r.version);
        if (present.length === 2 && !sameDir(present[0].dir, present[1].dir) && versions[0] !== versions[1]) {
          return { state: 'unknown', why: `OpenClaw's install index names two copies (v${versions[0]} loaded, v${versions[1]} recorded)` };
        }
        const recorded = semver.valid(String(record?.resolvedVersion ?? record?.version ?? '')) ?? null;
        if (recorded && recorded !== versions[0]) {
          return { state: 'unknown', why: `OpenClaw's install record says v${recorded}, but the copy it selected is v${versions[0]}` };
        }
        // The record's source describes the selected copy only when the
        // record's own copy is there (same version as the roster's, above).
        const recordCopy = present.find((r) => r.evidence === 'install index record');
        const source = recordCopy && typeof record?.source === 'string' ? record.source : undefined;
        // #1179 r3 (Astra 3): and only when that copy is the selected one by
        // real path. A record for another folder at the same version says
        // nothing about where the roster's copy came from.
        const unbound = recordCopy !== undefined && sourceRefused(source) && !sameDir(recordCopy.dir, present[0].dir);
        return {
          state: 'selected', dir: present[0].dir, version: versions[0], evidence: present[0].evidence,
          ...(source ? { source } : {}),
          ...(unbound ? { sourceUnbound: true as const } : {}),
        };
      }
    }
  }

  if (index.state === 'absent') {
    const openclawDir = path.join(home, '.openclaw');
    const extDir = path.join(openclawDir, 'extensions', REALTIME_PLUGIN_ID);
    const installs = readJsonObject(path.join(openclawDir, 'plugins', 'installs.json'));
    if (installs.state === 'unreadable') return { state: 'unknown', why: installs.why };
    // #1110: OpenClaw <= 2026.4.24 has no installs.json — its own install
    // record is openclaw.json `plugins.installs`, and the copy is the npm
    // package under the extensions directory (the default when the record
    // carries no path). A path record there is the linked reader's. An
    // unreadable openclaw.json is not decided here: an installs.json record
    // copy is still selected; with no such copy the answer is `unknown`, below.
    const config = readJsonObject(path.join(openclawDir, 'openclaw.json'));
    const records: Array<{ rec: unknown; evidence: string; native?: string }> = [
      { rec: installs.state === 'ok' ? (installs.value.installRecords as Record<string, unknown> | undefined)?.[REALTIME_PLUGIN_ID] : undefined, evidence: 'installs.json' },
      { rec: config.state === 'ok' ? (config.value.plugins as { installs?: Record<string, unknown> } | undefined)?.installs?.[REALTIME_PLUGIN_ID] : undefined, evidence: 'openclaw.json plugins.installs', native: extDir },
    ];
    const present: Array<{ dir: string; version: string; evidence: string; source?: string }> = [];
    for (const { rec, evidence, native } of records) {
      if (!rec || typeof rec !== 'object') continue;
      const r = rec as { installPath?: unknown; source?: unknown; version?: unknown; resolvedVersion?: unknown };
      if (native && r.source === 'path') continue;
      // #260 r10 (Sol): a present installPath that is empty, blank or not a
      // string names no folder anyone can check — unknown, never "no path".
      // (openclaw.json's own record keeps its relative/`~` resolution against
      // OpenClaw's dir, #1110; installs.json's relative one is refused below.)
      const field = indexPathField(r.installPath);
      const resolvable = native && typeof r.installPath === 'string' && r.installPath.trim() !== '';
      if (field.kind === 'unknown' && !resolvable) {
        return { state: 'unknown', why: `the copy ${evidence} names: its installPath ${field.why}` };
      }
      const named = field.kind === 'absent' ? null : (r.installPath as string);
      const p = native ? (named ? path.resolve(openclawDir, tilde(named, home)) : native) : named;
      if (!p) continue;
      const copy = readCopyAt(p);
      if (copy.state === 'unknown') return { state: 'unknown', why: `the copy ${evidence} names: ${copy.why}` };
      if (copy.state === 'absent') {
        dangling ??= `the copy ${evidence} names is not on disk (${p})`;
        danglingDirs.push(p);
        continue;
      }
      const recorded = native ? semver.valid(String(r.resolvedVersion ?? r.version ?? '')) : null;
      if (recorded && recorded !== copy.version) {
        return { state: 'unknown', why: `${evidence} says v${recorded}, but the copy it names is v${copy.version}` };
      }
      present.push({ dir: p, version: copy.version, evidence: `${evidence} record`, ...(typeof r.source === 'string' ? { source: r.source } : {}) });
    }
    if (present.length === 2 && !sameDir(present[0].dir, present[1].dir) && present[0].version !== present[1].version) {
      return { state: 'unknown', why: `installs.json and openclaw.json name two copies (v${present[0].version}, v${present[1].version})` };
    }
    if (present.length > 0) {
      // #1110 round 2: OpenClaw ranks a `plugins.load.paths` copy above a
      // record-matched copy, so a record cannot claim the version while a
      // linked copy at another (or an unreadable) version is configured.
      if (config.state === 'ok') {
        const l = readLinkedCopy(home, index);
        if (l.state === 'unknown') return l;
        if (l.state === 'ok' && !sameDir(l.dir, present[0].dir) && l.version !== present[0].version) {
          return { state: 'unknown', why: `a plugins.load.paths copy (v${l.version}, ${l.dir}) and the ${present[0].evidence} copy (v${present[0].version}) disagree` };
        }
        // #1179 r3 (OBS-1): at the same version OpenClaw still loads the
        // linked copy, from another folder: the record's source is not its.
        if (l.state === 'ok' && !sameDir(l.dir, present[0].dir) && sourceRefused(present[0].source)) {
          return { state: 'selected', ...present[0], sourceUnbound: true };
        }
      }
      return { state: 'selected', ...present[0] };
    }
  }

  // No record names a copy that exists. What is left is what OpenClaw
  // discovers on its own.
  const found: Array<{ dir: string; version: string; evidence: string }> = [];
  const linked = readLinkedCopy(home, index);
  if (linked.state === 'unknown') return linked;
  if (linked.state === 'ok') found.push({ dir: linked.dir, version: linked.version, evidence: 'plugins.load.paths' });
  let local = resolveLocalExtensionInstall(home);
  if (!local) {
    // #1110: the npm package's own layout — `dist/index.js`, no root index.js
    // — with no record naming it. Identity from its package.json / manifest.
    const ext = path.join(home, '.openclaw', 'extensions', REALTIME_PLUGIN_ID);
    const id = fs.existsSync(path.join(ext, 'dist', 'index.js')) ? identifyPluginDir(ext) : null;
    if (id?.state === 'unknown') return { state: 'unknown', why: `the extension copy: ${id.why}` };
    if (id?.state === 'ours') local = ext;
  }
  if (local && !found.some((f) => sameDir(f.dir, local))) {
    const v = readPluginDirVersion(local);
    if (v.state === 'unknown') return { state: 'unknown', why: `the local copy: ${v.why}` };
    found.push({ dir: local, version: v.version, evidence: 'extensions directory' });
  }
  if (found.length === 0) return dangling ? { state: 'none', dangling, danglingDirs } : { state: 'none' };
  if (found.length > 1 && found[0].version !== found[1].version) {
    return { state: 'unknown', why: `two unrecorded copies (v${found[0].version} linked, v${found[1].version} in extensions)` };
  }
  return { state: 'selected', ...found[0] };
}

/** The linked copy (a `plugins.load.paths` entry or a path record) and its version. */
function readLinkedCopy(
  home: string,
  index: PluginInstallIndexState,
): { state: 'none' } | { state: 'ok'; dir: string; version: string } | { state: 'unknown'; why: string } {
  const linked = readLinked(home, { readIndex: () => index });
  if (linked.state === 'unknown') return { state: 'unknown', why: linked.why };
  if (linked.state !== 'linked') return { state: 'none' };
  // #1110 round 3: a load path's dir is the one the linked reader identified
  // (no second look at the path). A path record's path is identified here; an
  // identity that cannot be read is unknown, never absence.
  let dir = linked.dir;
  if (dir === undefined) {
    const id = identifyPluginDir(path.resolve(path.join(home, '.openclaw'), tilde(linked.at, home)));
    if (id.state === 'unknown') return { state: 'unknown', why: `the linked copy at ${linked.at}: ${id.why}` };
    if (id.state !== 'ours') return { state: 'none' };
    dir = id.dir;
  }
  const v = readPluginDirVersion(dir);
  if (v.state === 'unknown') return { state: 'unknown', why: `the linked copy: ${v.why}` };
  return { state: 'ok', dir, version: v.version };
}

/**
 * The selected copy's version for a post-install check, or why there is none.
 * `version: null` is never success.
 */
export function readSelectedRealtimePluginVersion(
  home: string,
  options: SelectedReadOptions = {},
): { version: string } | { version: null; reason: string } {
  const r = readSelectedRealtimePluginVersionDetail(home, options);
  return r.version === null ? { version: null, reason: r.reason } : r;
}

/**
 * #1179 r2: the same read, the same answers, and one more fact for the
 * self-check: `wrongSource` marks a null whose copy WAS read, but whose
 * install record names a source other than npm or a local path. That is a
 * known mismatch, not a version that could not be read. Every other caller
 * keeps `readSelectedRealtimePluginVersion`'s shape.
 *
 * r3: `provenanceUnverified` instead when that record names another folder
 * (`sourceUnbound`), and `measuredVersion` on both: the selected copy's own
 * version, read. The null itself never changes.
 */
export function readSelectedRealtimePluginVersionDetail(
  home: string,
  options: SelectedReadOptions = {},
): { version: string } | { version: null; reason: string; wrongSource?: true; provenanceUnverified?: true; measuredVersion?: string } {
  return selectedRealtimePluginVersionDetail(readSelectedRealtimeInstall(home, options));
}

/** The one-sample form of {@link selectedRealtimePluginVersion}, with the self-check's extra facts. */
export function selectedRealtimePluginVersionDetail(
  s: SelectedRealtimeInstall,
): { version: string } | { version: null; reason: string; wrongSource?: true; provenanceUnverified?: true; measuredVersion?: string } {
  if (s.state === 'selected') {
    if (sourceRefused(s.source)) {
      // #1179 r3 (Astra 3): a source recorded for another folder is not this
      // copy's. Still refused (never success), but as unverified provenance,
      // not a known mismatch. Either way the copy's own version was read.
      if (s.sourceUnbound === true) {
        return {
          version: null,
          reason: `an install record says the plugin was installed from ${s.source}, but it names a different folder from the copy OpenClaw selected (both v${s.version}), so where the selected copy was installed from is unverified`,
          provenanceUnverified: true,
          measuredVersion: s.version,
        };
      }
      return { version: null, reason: `the copy OpenClaw selected (v${s.version}) was installed from ${s.source}, not npm`, wrongSource: true, measuredVersion: s.version };
    }
  }
  return selectedRealtimePluginVersion(s);
}

/**
 * The same answer from a selection already read — PR A r3 (Sol B3): the
 * repair's post-install check takes ONE selection sample and judges both the
 * version and the managed pins from it.
 */
export function selectedRealtimePluginVersion(
  s: SelectedRealtimeInstall,
): { version: string } | { version: null; reason: string } {
  if (s.state === 'selected') {
    // #1109 round 4 (npm provenance): OpenClaw <= 2026.4.25 resolves the bare
    // compatibility retry's plain package name on ClawHub FIRST
    // (plugins-install-command.ts → buildPreferredClawHubSpec) and records
    // where the copy came from. An equal version is not npm provenance: a copy
    // whose install record names any source but npm (or a local path — a
    // linked development install) is not the pinned npm build, never success.
    if (sourceRefused(s.source)) {
      return { version: null, reason: `the copy OpenClaw selected (v${s.version}) was installed from ${s.source}, not npm` };
    }
    return { version: s.version };
  }
  if (s.state === 'none') return { version: null, reason: s.dangling ?? 'no install record names the copy OpenClaw loads' };
  return { version: null, reason: `could not tell which copy OpenClaw selected — ${s.why}` };
}

/** Install-record sources a post-install check may accept (see above). */
const PINNED_BUILD_SOURCES: ReadonlySet<string> = new Set(['npm', 'path']);

/** A recorded source the post-install check refuses: present, and not npm or a local path. */
function sourceRefused(source: string | undefined): source is string {
  return source !== undefined && !PINNED_BUILD_SOURCES.has(source);
}


// ── 3. Everything a forced replacement must know (#1109 round 3) ────────────

type CopyRead =
  | { state: 'absent' }
  | { dir: string; state: 'ok'; version: string }
  | { dir: string; state: 'unknown'; why: string };

/**
 * The version of the copy at `dir` — one a record names, or one the caller is
 * about to DELETE. Nothing there — or a directory with neither package.json
 * nor openclaw.plugin.json (an interrupted copy, a half-reaped uninstall) — is
 * `absent`: there is no build to load or to lose. A file that exists but
 * cannot be read, or carries no exact version, is `unknown`.
 */
function readCopyAt(dir: string): CopyRead {
  // #260 r9 (Sol): a relative path names a folder against OpenClaw's own
  // working directory, not this process's. Stat'ing it here measured some
  // other folder, and "not there" let a forced install replace a copy no one
  // checked. Not checked is not absent.
  if (!path.isAbsolute(dir)) {
    return { dir, state: 'unknown', why: `${dir} is not an absolute path, so which folder it names is not known here` };
  }
  let st: fs.Stats;
  try {
    st = fs.statSync(dir);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'absent' };
    return { dir, state: 'unknown', why: `cannot stat ${dir}: ${(err as Error).message}` };
  }
  if (!st.isDirectory()) return { state: 'absent' };
  const pkg = readJsonObject(path.join(dir, 'package.json'));
  const manifest = readJsonObject(path.join(dir, 'openclaw.plugin.json'));
  if (pkg.state === 'missing' && manifest.state === 'missing') return { state: 'absent' };
  const v = readPluginDirVersion(dir);
  return v.state === 'ok' ? { dir, state: 'ok', version: v.version } : { dir, state: 'unknown', why: v.why };
}

export interface ReplacementEvidenceOptions extends SelectedReadOptions {
  /** Copies the caller will delete before or as part of the install. */
  deleting?: readonly string[];
}

/**
 * What `assessRealtimeReplacement` needs before ANY forced install or
 * deletion: the copy OpenClaw selected (not the highest version on disk — a
 * stale npm project must not hide a newer selected extension or index-only
 * install), whether it is linked, and the version of every copy the caller is
 * about to delete.
 */
export function readRealtimeReplacementEvidence(
  home: string,
  options: ReplacementEvidenceOptions = {},
): {
  selected: SelectedRealtimeInstall;
  linked: LinkedRealtimeInstall;
  deleting: Array<{ dir: string; state: 'ok'; version: string } | { dir: string; state: 'unknown'; why: string }>;
} {
  const readIndex = options.readIndex ?? readPluginInstallIndexState;
  // One index read for both answers, so they describe the same moment.
  const index = readIndex(home);
  const opts = { readIndex: () => index };
  const deleting: Array<{ dir: string; state: 'ok'; version: string } | { dir: string; state: 'unknown'; why: string }> = [];
  for (const dir of options.deleting ?? []) {
    const c = readCopyAt(dir);
    if (c.state !== 'absent') deleting.push(c);
  }
  return {
    selected: readSelectedRealtimeInstall(home, opts),
    linked: readLinkedRealtimeInstall(home, opts),
    deleting,
  };
}

/**
 * PR A r26 (Sol r24 BLOCKER 1): the managed npm project that holds a plugin
 * copy, ONLY in OpenClaw's exact managed layout. OpenClaw 2026.12.2 treats a
 * project folder as a managed npm project only when it is a direct child of
 * the projects folder and the package it owns is at
 * `<project>/node_modules/<package name split on "/">`
 * (`isPluginNpmProjectDir`, dist managed-handoff-runtime.mjs:166948–166964;
 * the reverse mapping, package folder → `node_modules` → project root, is
 * `resolveRetainedManagedNpmInstallPackageInfo`, :167084–167099; projects are
 * admitted by their own `package.json`, :167063–167077). So the copy's real
 * path must be exactly
 * `<projects>/<P>/node_modules/@drakon-systems/shieldcortex-realtime` (the
 * package name embedded from plugins/openclaw), and `<projects>/<P>` is the
 * project. Only that relation is mirrored (not native's project-name
 * pattern). Three answers:
 *  - `project`: that layout; the project folder differs from the copy folder;
 *  - `none`: observed — there is no projects folder, or the copy is outside it;
 *  - `unknown`: a real path could not be read, the projects folder cannot be
 *    trusted, or the copy is inside the projects folder in any OTHER position
 *    (the project folder itself, nested deeper, another package path).
 */
export type ManagedProjectBinding =
  | { state: 'project'; dir: string }
  | { state: 'none' }
  | { state: 'unknown'; reason: string };
export const MANAGED_LAYOUT_DOUBT = 'the copy OpenClaw selected is inside the managed npm projects folder but not at <project>/node_modules/@drakon-systems/shieldcortex-realtime, the layout OpenClaw gives a managed npm install, so its managed project could not be identified';
function managedProjectBindingOf(home: string, copyDir: string): ManagedProjectBinding {
  // PR A r8 (Sol B3): only a projects folder physically inside the default
  // npm root, itself inside ~/.openclaw, binds a write.
  const root = managedProjectsRoot(home);
  if (root.state === 'missing') return { state: 'none' };
  if (root.state === 'unknown') return { state: 'unknown', reason: root.reason };
  let real: string;
  try {
    real = fs.realpathSync(copyDir);
  } catch {
    return { state: 'unknown', reason: 'the real path of the copy OpenClaw selected could not be read' };
  }
  const rel = path.relative(root.dir, real);
  if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) {
    // `rel` empty: the copy IS the projects folder — inside it, not a project.
    return rel ? { state: 'none' } : { state: 'unknown', reason: MANAGED_LAYOUT_DOUBT };
  }
  const parts = rel.split(path.sep);
  const pkg = EMBEDDED_OPENCLAW_PLUGIN_PACKAGE.name.split('/');
  const exact = parts.length === 2 + pkg.length
    && parts[1] === 'node_modules'
    && pkg.every((segment, i) => parts[2 + i] === segment);
  if (!exact) return { state: 'unknown', reason: MANAGED_LAYOUT_DOUBT };
  const project = path.join(root.dir, parts[0]);
  if (project === real) return { state: 'unknown', reason: MANAGED_LAYOUT_DOUBT };
  return { state: 'project', dir: project };
}

/**
 * #260 r11 (Sol): the managed npm project folder that holds the copy a
 * replacement preflight verified. r26 (Sol r24 BLOCKER 1): only in
 * OpenClaw's exact managed layout ({@link managedProjectBindingOf}); null
 * for any other answer.
 */
export function verifiedRealtimeProjectDir(
  home: string,
  evidence: { selected: SelectedRealtimeInstall },
): string | null {
  if (evidence.selected.state !== 'selected') return null;
  const b = managedProjectBindingOf(home, evidence.selected.dir);
  return b.state === 'project' ? b.dir : null;
}

// ── The managed-pin check's own selection (PR A r5/r6) ──────────────────────
//
// TARS's r5 decision: the strict rules apply to doctor's `OpenClaw plugin
// pins` row and the managed-pin repair phase ONLY. `update`, setup install,
// the metadata reconcile and the duplicate repair read
// {@link readRealtimeReplacementEvidence} / {@link readSelectedRealtimeInstall},
// which are main's.
//
// TARS's r6 decision: certify a narrow envelope instead of emulating more of
// OpenClaw's discovery. The managed-pin check certifies a copy ONLY when
// (a) the scope is the default and (b) the default config is strict JSON with
// no `$include` / `${…}` that can affect this plugin (both judged by
// `readManagedPinConfig`), (c) `plugins.load.paths` is absent or empty, and
// (d) the copy comes from the realtime row of OpenClaw's install index.
// Everything else is `unknown`, with a stated reason.

/** The evidence the managed-pin check judges: same shape as the shared one, nothing deleted. */
export interface ManagedPinReplacementEvidence {
  selected: SelectedRealtimeInstall;
  linked: LinkedRealtimeInstall;
  deleting: [];
  /**
   * r13 (Sol r11 SF2): files appeared beside OpenClaw's state database while
   * the live rollback-mode read ran (a write, or a switch to WAL mode during
   * the read, may have made SQLite create them), so a refusal must not say
   * "nothing was changed" about that database.
   */
  stateTouched?: true;
}

/**
 * The read-only native inspection the managed-pin check points to when it
 * could not check something. Neither command changes anything.
 */
export const MANAGED_PIN_INSPECT_HINT = 'Inspect it read-only with `openclaw plugins list` and `openclaw config get plugins`.';

/**
 * PR A r8 (Sol B2): the install index for the managed-pin check — ONE answer
 * or `unknown`, never a choice by timestamp (main's shared reader, which
 * other commands keep, prefers a newer legacy table). OpenClaw 2026.12.2
 * reads the `plugins.installedIndex` row of `config_machine_state` and
 * migrates a legacy table into it only when that row is absent (see
 * {@link readInstallIndexLayouts}). So:
 *  - a machine-state row is the index; a legacy table beside it whose own
 *    realtime answer differs, or cannot be read, is `conflict`;
 *  - no machine-state row: the legacy table's row is the index (what the
 *    migration would copy) only when the table holds exactly that one
 *    `installed-plugin-index` row (a TEXT key, judged in SQL); more than one row, or another key, is
 *    `conflict`.
 * `conflict` carries fixed text (no path).
 */
export type ManagedPinIndexState = PluginInstallIndexState | { state: 'conflict'; why: string };

/**
 * PR A r12 (Sol r10 B2) / r14 (TARS): would OpenClaw 2026.12.2 accept this
 * install index? Its loader parses EVERY record with
 * `StrictPluginInstallRecordSchema` (zod-schema.installs-CV8ByVfb.mjs:3;
 * managed-handoff-runtime.mjs :178759–178849); one record that fails makes the
 * whole map invalid (`parsePluginInstallRecordMap`,
 * plugin-install-record-map-BULaY3LO.mjs; :180503–180511), and
 * `requireLoadablePluginInstallRecordState` throws instead of using it
 * (:181013–181015). The index itself and every roster row must pass
 * `InstalledPluginIndexSchema` (installed-plugin-index-store-7b12q3Yq.mjs:5),
 * or `parseInstalledPluginIndex` returns null and OpenClaw does not use the
 * index at all. r14/r15: both are held to the shapes in
 * openclaw-managed-shapes, which mirror what OpenClaw accepts (an install
 * record keeps unknown fields, a roster row or the index drops them; a
 * declared field must have its type and value). Managed-pin evidence only;
 * main's shared reader is unchanged.
 */
const NATIVE_REJECTS_RECORDS = 'OpenClaw\'s install index holds an install record that OpenClaw 2026.12.2 does not accept (a `source` or other value it does not know, a missing required field, or a field of the wrong type), and OpenClaw does not load an index like that';
const NATIVE_REJECTS_INDEX = 'OpenClaw\'s install index does not have the shape OpenClaw 2026.12.2 loads (a missing field, or a wrong type or value, in the index or in its list of plugins), and OpenClaw does not load an index like that';

export function readManagedPinIndex(home: string): ManagedPinIndexState {
  const layouts = readInstallIndexLayouts(home);
  if (layouts.state === 'unreadable') return { state: 'unreadable', why: layouts.why };
  const { machine, legacy } = layouts;
  // r12 (Sol r10 B2): the index OpenClaw would load must be one its loader accepts.
  // r14/r15: and the index and its roster must have the shape OpenClaw accepts.
  const asState = (r: InstallIndexRowRead): ManagedPinIndexState => {
    if (r.state !== 'ok') return { state: 'unreadable', why: r.why };
    if (!machineStateIndexValueShape(r.native)) return { state: 'conflict', why: NATIVE_REJECTS_INDEX };
    if (!installRecordMapShape(r.row.installRecords)) return { state: 'conflict', why: NATIVE_REJECTS_RECORDS };
    // r16 (Sol r14 B1): from here on, every consumer (selection, version,
    // linked path, the post-install sample) sees each record as OpenClaw uses
    // it — trimmed, blank fields absent.
    return { state: 'ok', row: nativeRecordsRow(r.row) };
  };
  if (machine) {
    if (machine.state !== 'ok') return asState(machine);
    const mine = realtimeIndexAnswer(machine.row);
    for (const other of legacy) {
      if (other.state !== 'ok') return { state: 'conflict', why: 'a retired copy of OpenClaw\'s install index is also stored and could not be read' };
      if (!sameRealtimeAnswer(mine, realtimeIndexAnswer(other.row))) {
        return { state: 'conflict', why: 'a retired copy of OpenClaw\'s install index is also stored and names a different folder for this plugin' };
      }
    }
    return asState(machine);
  }
  if (legacy.length === 0) return { state: 'absent' };
  if (legacy.length > 1) return { state: 'conflict', why: 'the retired install index table holds more than one index' };
  const only = legacy[0];
  // PR A r10 (Sol BLOCKER 2b): OpenClaw migrates ONLY the row keyed
  // `installed-plugin-index` (managed-handoff-runtime.mjs:137239
  // `SELECT * FROM installed_plugin_index WHERE index_key =
  // 'installed-plugin-index'`); a table with no `index_key` column, a NULL
  // key, or any other key is never read or migrated by OpenClaw — `conflict`.
  // r11 (Sol r9 BLOCKER 2): the key must be TEXT, judged in SQL
  // (`canonicalKey`); a BLOB key spelling the same bytes is another key. Any
  // twin of the canonical row (a BLOB or other-typed key coercing to the same
  // text) is a second legacy row, so the `legacy.length > 1` rule above already
  // makes it `conflict`.
  if (only.state === 'ok' && only.canonicalKey !== true) {
    return { state: 'conflict', why: 'the retired install index table holds an index under a key OpenClaw does not read' };
  }
  return asState(only);
}

/**
 * The realtime plugin's answer in one index row: its roster folders and its
 * record's EFFECTIVE path (r14, Sol r12 B1: `installPath ?? sourcePath`, as
 * {@link recordPathOf}), plus its sourcePath when both are given.
 */
function realtimeIndexAnswer(row: PluginIndexRow): { roster: unknown[]; record: unknown } {
  // r16 (Sol r14 B1): the record as OpenClaw uses it (trimmed, blank fields absent).
  const rec = nativeRecordsRow(row).installRecords?.[REALTIME_PLUGIN_ID] as { installPath?: unknown; sourcePath?: unknown } | undefined;
  return {
    roster: (row.plugins ?? []).filter((p) => p && policyIdOf(p.pluginId) === REALTIME_PLUGIN_ID).map((p) => p.rootDir),
    record: rec === undefined ? undefined : [rec.installPath ?? rec.sourcePath, rec.installPath !== undefined ? rec.sourcePath : undefined],
  };
}

function sameRealtimeAnswer(a: { roster: unknown[]; record: unknown }, b: { roster: unknown[]; record: unknown }): boolean {
  // r31 (Sol r29 BLOCKER): two spellings agree only as plain absolute paths
  // that resolve to one real folder, or, when neither resolves with
  // `realpath`, are the same text ({@link samePlainFolder}, no `path.resolve`
  // fallback); anything else is a different answer (conflict). r32: this
  // comparison runs before the selection's own plain-form check, and may
  // `realpath` a plain pair before a malformed field is refused here (a read
  // only; still refused, with no write).
  const same = (x: unknown, y: unknown): boolean =>
    x === y || (typeof x === 'string' && typeof y === 'string' && samePlainFolder(x, y) === 'same');
  const ra = Array.isArray(a.record) ? a.record : [a.record];
  const rb = Array.isArray(b.record) ? b.record : [b.record];
  if (ra.length !== rb.length || ra.some((x, i) => !same(x, rb[i]))) return false;
  if (a.roster.length !== b.roster.length) return false;
  const left = [...b.roster];
  for (const x of a.roster) {
    const i = left.findIndex((y) => same(x, y));
    if (i < 0) return false;
    left.splice(i, 1);
  }
  return true;
}

/**
 * r16 (Sol r14 B1): the row with its install records normalised as OpenClaw's
 * `parsePluginInstallRecord` does (openclaw-managed-shapes
 * `normalizeInstallRecord`). A copy; main's shared reader is unchanged.
 */
function nativeRecordsRow<R extends PluginIndexRow>(row: R): R {
  return row.installRecords === undefined ? row : { ...row, installRecords: normalizeInstallRecordMap(row.installRecords) as R['installRecords'] };
}

/** OpenClaw's `normalizePluginPolicyId` for an index id: trimmed, lowercased. */
const policyIdOf = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '');

/** r29: a managed-path ENOENT counts as absence only when {@link observedAbsence} confirms it. */
const absentByLstat = (home: string, p: string, err: unknown): boolean =>
  (err as NodeJS.ErrnoException).code === 'ENOENT' && observedAbsence(home, p) === 'absent';

/**
 * PR A r8 (Sol B3): the real path of `~/.openclaw/npm/projects`, ONLY when it
 * is physically inside the real `~/.openclaw/npm`, which is inside the real
 * `~/.openclaw` (a linked home or a `/var` → `/private/var` alias resolves on
 * both sides, so it still binds). `missing` = one of them is not there —
 * r29 (Sol r27 B1): an OBSERVED absence ({@link observedAbsence}: `lstat`
 * ENOENT up to an existing real folder), never a `realpath` ENOENT alone, so
 * a dangling `npm` or `npm/projects` link is `unknown`, not "not installed";
 * `unknown` = it could not be inspected (ENOTDIR, any other error, a link
 * that does not resolve, or a step that is not a folder), or it escapes.
 * Certification and target binding for the managed-pin check go through here.
 */
export function managedProjectsRoot(home: string):
  | { state: 'ok'; dir: string }
  | { state: 'missing' }
  | { state: 'unknown'; reason: string } {
  const oc = path.join(home, '.openclaw');
  const steps = [oc, path.join(oc, 'npm'), path.join(oc, 'npm', 'projects')];
  const real: string[] = [];
  for (const p of steps) {
    try {
      real.push(fs.realpathSync(p));
    } catch (err) {
      // r14 (Sol r12 NIT): only ENOENT is absence; ENOTDIR (something that
      // is not a folder on the way) could not be inspected. r29 (Sol r27 B1):
      // and only an ENOENT that `lstat` confirms (observedAbsence).
      if (absentByLstat(home, p, err)) return { state: 'missing' };
      return { state: 'unknown', reason: 'OpenClaw\'s managed npm projects folder could not be inspected' };
    }
  }
  // r16 (Sol r14 SF2): realpath succeeds on a plain file too; every step,
  // the final `projects` one included, must be a folder, or it could not be
  // inspected (never "not managed").
  for (const r of real) {
    let isDir = false;
    try {
      isDir = fs.statSync(r).isDirectory();
    } catch {
      isDir = false;
    }
    if (!isDir) return { state: 'unknown', reason: 'OpenClaw\'s managed npm projects folder could not be inspected' };
  }
  const inside = (child: string, parent: string): boolean => {
    const rel = path.relative(parent, child);
    return !!rel && rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel);
  };
  if (!inside(real[1], real[0])) return { state: 'unknown', reason: 'OpenClaw\'s managed npm folder is not physically inside ~/.openclaw (it is linked elsewhere)' };
  if (!inside(real[2], real[1])) return { state: 'unknown', reason: 'OpenClaw\'s managed npm projects folder is not physically inside its managed npm folder (it is linked elsewhere)' };
  return { state: 'ok', dir: real[2] };
}

/**
 * (c) Any configured `plugins.load.paths` entry. OpenClaw ranks a configured
 * copy above an installed one (managed-handoff-runtime.mjs
 * `resolveDuplicatePrecedenceRank` :182628–182640) and discovers plugins
 * inside a configured folder (`discoverFromPath` :180130–180160,
 * `discoverPluginDirectory` :179963–180040); this check does not follow
 * either, so ANY entry — even one that holds only other plugins (a known
 * false warning) — is `unknown`. Fixed text, or null when there is none.
 */
function configuredLoadPathsDoubt(config: Record<string, unknown>): string | null {
  const said = `${MANAGED_PIN_CONFIG_LABEL} sets plugins.load.paths`;
  const why = 'OpenClaw loads plugins from configured paths ahead of installed copies, and this check does not follow them';
  // PR A r7 (Sol B2): only an ABSENT key or an empty list is "no load
  // paths"; `null` or any other value is a field this check cannot read.
  const plugins = config.plugins;
  if (plugins === undefined) return null;
  if (!isPlainObject(plugins)) return `${MANAGED_PIN_CONFIG_LABEL} has a \`plugins\` field this check cannot read`;
  const load = plugins.load;
  if (load === undefined) return null;
  if (!isPlainObject(load)) return `${MANAGED_PIN_CONFIG_LABEL} has a \`plugins.load\` field this check cannot read`;
  // r14 (Sol r12 B2): `plugins.load` is a strict object holding only an
  // optional `paths` list of strings (zod-schema-C7sFMh7S.mjs:33); any other
  // key (a typo such as `path`) makes OpenClaw reject the config, so it is
  // never "no load paths" (Doctor, the preflight and the postflight sample).
  if (Object.keys(load).some((k) => !PLUGINS_LOAD_KEYS.includes(k))) return `${MANAGED_PIN_CONFIG_LABEL} has a \`plugins.load\` field this check cannot read`;
  const paths = load.paths;
  if (paths === undefined) return null;
  if (!Array.isArray(paths)) return `${MANAGED_PIN_CONFIG_LABEL} has a \`plugins.load.paths\` field this check cannot read`;
  return paths.length === 0 ? null : `${said}; ${why}`;
}

/**
 * PR A r10 (Sol BLOCKER 2a): the store OpenClaw reads its install index from.
 * OpenClaw 2026.12.2 keeps the shared `state` family (which holds
 * `plugins.installedIndex`) in SQLite unless the config selects PostgreSQL:
 * `selectDatabaseEngine` (managed-handoff-runtime.mjs:47796–47800) takes
 * `database.families.state.engine`, else `postgres` when `database.engine`
 * is `postgres`, else `sqlite`; the schema admits only `sqlite`/`postgres`
 * for both (`DatabaseFamilySchema` :76150, `DatabaseConfigSchema` :76155).
 * This check reads only the SQLite file, so anything but an absent value or
 * the explicit `sqlite` for either key — or a `database` section in a shape
 * or with an `$include` this check does not read — is a doubt (fixed text).
 * The check comes before the index read, so a missing SQLite file is never
 * "not installed" then.
 */
function stateBackendDoubt(config: Record<string, unknown>): string | null {
  // r11 (Opus r9 NIT-2): the text matches the rule's breadth — either key
  // other than `sqlite` is a doubt, even when `families.state.engine` says
  // `sqlite` and OpenClaw would keep the shared state there.
  const doubt = `${MANAGED_PIN_CONFIG_LABEL} sets database.engine or database.families.state.engine to something other than sqlite (either one, even when the other says sqlite), or writes the database section in a form this check does not read, so the install index this check reads may not be the one OpenClaw uses`;
  const database = config.database;
  if (database === undefined) return null;
  if (!isPlainObject(database)) return doubt;
  const hasInclude = (v: unknown, depth = 0): boolean => {
    if (!v || typeof v !== 'object') return false;
    if (depth > 16) return true;
    if (Object.prototype.hasOwnProperty.call(v, '$include')) return true;
    return Object.values(v as Record<string, unknown>).some((x) => hasInclude(x, depth + 1));
  };
  if (hasInclude(database)) return doubt;
  // r14: the strict shape of the parts read here (zod-schema-C7sFMh7S.mjs:17).
  if (!databaseShape(database)) return doubt;
  const sqliteOrAbsent = (v: unknown): boolean => v === undefined || v === 'sqlite';
  if (!sqliteOrAbsent(database.engine)) return doubt;
  const families = database.families;
  if (families === undefined) return null;
  if (!isPlainObject(families)) return doubt;
  const state = families.state;
  if (state === undefined) return null;
  if (!isPlainObject(state)) return doubt;
  return sqliteOrAbsent(state.engine) ? null : doubt;
}

/** Copies of the realtime plugin under OpenClaw's default artifact roots. */
type DefaultRootCopies =
  | { state: 'ok'; copies: string[]; projects: string[] }
  | { state: 'unknown'; where: string };

/**
 * (d) What is under OpenClaw's default artifact roots, by fixed name (no host
 * path): `copies` are realtime plugin builds — the shared npm root's package,
 * a package in any managed npm project, and any extensions folder whose name,
 * `openclaw.plugin.json` id or package name is this plugin's; `projects` are
 * realtime-named managed npm projects with a package.json. OpenClaw recovers
 * install records from the managed npm root and its projects even without an
 * index row (`mergeRecoveredManagedNpmInstallRecords` /
 * `buildRecoveredManagedNpmInstallRecords`, managed-handoff-runtime.mjs
 * :180896–181018), and discovers the extensions folder itself. Anything that
 * could not be read is `unknown`, never absence.
 */
function realtimeCopiesUnderDefaultRoots(home: string): DefaultRootCopies {
  const oc = path.join(home, '.openclaw');
  const pkgParts = REALTIME_PLUGIN_PACKAGE.split('/');
  const copies: string[] = [];
  const projects: string[] = [];
  // r29 (Sol r27 B1): absence here is only an observed `lstat` ENOENT
  // (observedAbsence); a `stat`/`readdir` ENOENT through a dangling link is
  // could not be read.
  const exists = (p: string): boolean | null => {
    try {
      fs.statSync(p);
      return true;
    } catch (err) {
      return absentByLstat(home, p, err) ? false : null;
    }
  };
  const list = (dir: string): string[] | null | 'missing' => {
    try {
      return fs.readdirSync(dir);
    } catch (err) {
      return absentByLstat(home, dir, err) ? 'missing' : null;
    }
  };
  const json = (file: string): JsonRead => {
    const r = readJsonObject(file);
    return r.state === 'missing' && observedAbsence(home, file) !== 'absent' ? { state: 'unreadable', why: 'not an observed absence' } : r;
  };
  const shared = exists(path.join(oc, 'npm', 'node_modules', ...pkgParts));
  if (shared === null) return { state: 'unknown', where: 'the managed npm root' };
  if (shared) copies.push('the managed npm root');
  const projectsDir = path.join(oc, 'npm', 'projects');
  const entries = list(projectsDir);
  if (entries === null) return { state: 'unknown', where: 'the managed npm projects folder' };
  for (const entry of entries === 'missing' ? [] : entries) {
    // r14: an entry that is not a folder (a stray file) holds no project — a
    // fact read from the entry itself, not an ENOTDIR folded into absence.
    let isDir: boolean;
    try {
      isDir = fs.statSync(path.join(projectsDir, entry)).isDirectory();
    } catch (err) {
      if (!absentByLstat(home, path.join(projectsDir, entry), err)) return { state: 'unknown', where: 'a managed npm project' };
      continue;
    }
    if (!isDir) continue;
    const copy = exists(path.join(projectsDir, entry, 'node_modules', ...pkgParts));
    if (copy === null) return { state: 'unknown', where: 'a managed npm project' };
    if (copy) copies.push('a managed npm project');
    if (entry.includes(REALTIME_PLUGIN_ID)) {
      const manifest = exists(path.join(projectsDir, entry, 'package.json'));
      if (manifest === null) return { state: 'unknown', where: 'a managed npm project' };
      if (manifest) projects.push(path.join(projectsDir, entry));
    }
  }
  const extDir = path.join(oc, 'extensions');
  const exts = list(extDir);
  if (exts === null) return { state: 'unknown', where: 'the extensions folder' };
  for (const entry of exts === 'missing' ? [] : exts) {
    const dir = path.join(extDir, entry);
    if (entry.trim().toLowerCase() === REALTIME_PLUGIN_ID) {
      const there = exists(dir);
      if (there === null) return { state: 'unknown', where: 'the extensions folder' };
      if (there) copies.push('the extensions folder');
      continue;
    }
    // r29: an entry that is not a folder holds no plugin (a fact read from
    // the entry); one that vanished counts only as an observed absence.
    let entryIsDir: boolean;
    try {
      entryIsDir = fs.statSync(dir).isDirectory();
    } catch (err) {
      if (!absentByLstat(home, dir, err)) return { state: 'unknown', where: 'the extensions folder' };
      continue;
    }
    if (!entryIsDir) continue;
    const manifest = json(path.join(dir, 'openclaw.plugin.json'));
    const pkg = json(path.join(dir, 'package.json'));
    if (manifest.state === 'unreadable' || pkg.state === 'unreadable') return { state: 'unknown', where: 'the extensions folder' };
    const id = manifest.state === 'ok' && typeof manifest.value.id === 'string' ? manifest.value.id.trim().toLowerCase() : '';
    if (id === REALTIME_PLUGIN_ID || (pkg.state === 'ok' && pkg.value.name === REALTIME_PLUGIN_PACKAGE)) copies.push('the extensions folder');
  }
  return { state: 'ok', copies, projects };
}

/**
 * PR A r14 (Sol r12 B1): the folder an install record names, as OpenClaw
 * 2026.12.2 resolves it — `installPath ?? sourcePath`
 * (`prepareInstalledPluginPaths`, managed-handoff-runtime.mjs:179766–179774,
 * used for discovery at :180295–180305). A record with only `sourcePath`
 * names that folder. When both are given they must be the same folder
 * physically; otherwise the record names two folders and which one OpenClaw
 * uses depends on what exists there — unknown. r16 (Sol r14 B1): the record
 * reaching here is normalised as OpenClaw normalises it (trimmed, a blank
 * field absent), so a padded path is its trimmed value and a blank one falls
 * back to the other, as in native. The padding check below stays as a guard
 * for a caller passing a raw record. A relative path is still unknown
 * (OpenClaw resolves it with `resolveUserPath`; stricter, fail closed, and
 * OpenClaw never writes one).
 */
function recordPathOf(record: unknown):
  | { state: 'ok'; field: ReturnType<typeof indexPathField> }
  | { state: 'unknown'; why: string } {
  if (!isPlainObject(record)) return { state: 'ok', field: { kind: 'absent' } };
  const one = (v: unknown): ReturnType<typeof indexPathField> =>
    typeof v === 'string' && v !== v.trim() ? { kind: 'unknown', why: 'has surrounding spaces' } : indexPathField(v);
  const install = one(record.installPath);
  const source = one(record.sourcePath);
  if (install.kind === 'unknown') return { state: 'unknown', why: 'OpenClaw\'s install record for this plugin has an installPath this check cannot use' };
  if (source.kind === 'unknown') return { state: 'unknown', why: 'OpenClaw\'s install record for this plugin has a sourcePath this check cannot use' };
  // r31 (Sol r29 BLOCKER): BOTH present fields are judged as stored, before
  // the comparison below and before `installPath` takes precedence — a
  // secondary `sourcePath` in another spelling is never compared away.
  if ((install.kind === 'path' && !isPlainAbsolutePath(install.path)) || (source.kind === 'path' && !isPlainAbsolutePath(source.path))) {
    return { state: 'unknown', why: INDEX_PATH_NOT_PLAIN };
  }
  if (install.kind === 'path' && source.kind === 'path') {
    const same = samePlainFolder(install.path, source.path);
    if (same === 'different') {
      return { state: 'unknown', why: 'OpenClaw\'s install record for this plugin names two different folders (its installPath and its sourcePath disagree)' };
    }
    if (same === 'unknown') return { state: 'unknown', why: RECORD_PATHS_UNPROVED };
  }
  return { state: 'ok', field: install.kind === 'path' ? install : source };
}

/**
 * r31 (Sol r29 BLOCKER): a path used to select the copy (the roster
 * `rootDir`, the record's `installPath` or its `sourcePath`) in any spelling
 * but plain absolute form. Every present field is judged as stored, even one
 * that does not take precedence. (r32, Opus r30 NIT-1: these three fields are
 * the paths judged; the user-facing reason text is unchanged.)
 */
export const INDEX_PATH_NOT_PLAIN = 'a path the OpenClaw index stores for the plugin is not in plain absolute form (its loaded-list folder, or its install record\'s installPath or sourcePath, is relative, has a `.` or `..` part, or a doubled or trailing separator), so which copy it names could not be checked';
const RECORD_PATHS_UNPROVED = 'OpenClaw\'s install record for this plugin names its folder twice (its installPath and its sourcePath, spelled differently), and whether they are the same folder could not be checked';
const INDEX_PATHS_UNPROVED = 'OpenClaw\'s install index names this plugin\'s folder twice (in its loaded list and its install record, spelled differently), and whether they are the same folder could not be checked';

/**
 * r31 (Sol r29 BLOCKER): agreement between two stored paths on the managed
 * path, with no `path.resolve` fallback (main's shared `sameDir` keeps its
 * own). Both must be in plain absolute form. When both resolve with
 * `realpath`, the same real folder is `same` and two real folders are
 * `different`; when neither resolves with `realpath`, the plain strings are
 * compared exactly (never normalised text); when only one resolves,
 * `unknown`. Every answer
 * but `same` is refused by the callers.
 */
function samePlainFolder(a: string, b: string): 'same' | 'different' | 'unknown' {
  if (!isPlainAbsolutePath(a) || !isPlainAbsolutePath(b)) return 'unknown';
  const real = (p: string): string | null => {
    try {
      return fs.realpathSync(p);
    } catch {
      return null;
    }
  };
  const ra = real(a);
  const rb = real(b);
  if (ra !== null && rb !== null) return ra === rb ? 'same' : 'different';
  if (ra === null && rb === null) return a === b ? 'same' : 'different';
  return 'unknown';
}

/**
 * PR A r23 (Sol r21 BLOCKER / Opus r21 SF-1): read one identity file of the
 * selected copy through ONE bounded admission: never through a link
 * (`O_NOFOLLOW` on the file, which sits directly in the copy folder, so its
 * real path is inside that folder), a regular file only, with one hard link,
 * at most 256 KiB, strict JSON — the size and type judged on the descriptor
 * before any byte is read, and the bytes read from that same descriptor.
 * OpenClaw 2026.12.2 opens these files with symlinks rejected
 * (`openRootFileSync`, dist `managed-handoff-runtime.mjs:9409–9426`, through
 * `openPluginRootFileSync` / `readPluginCacheFile`, :153613–153625,
 * :153834–153848) and, for a copy that is not bundled (nor a Nix-store root
 * in Nix mode), refuses hard-linked plugin files
 * (`shouldRejectHardlinkedPluginFiles`, :166474–166478; `discoverPluginDirectory`,
 * :179970–179976; `stat.nlink > 1n`, :9294, :9382). `O_NONBLOCK` keeps a FIFO
 * at that name from blocking the open. Managed-pin reader only.
 * r24 (Sol r22 SHOULD-FIX): the managed selection reads the version, the
 * identity and the certification from these same bytes; no plain read of
 * either file precedes this admission. Only ENOENT is absence. r25 (Sol r23
 * SF1): the read itself is capped (see below), and r25 (Sol r23 B2) no plain
 * read of either file follows it anywhere on the managed row or step.
 */
const MANAGED_IDENTITY_MAX_BYTES = 262144;
/**
 * r25 (Sol r23 SF1): a HARD cap, not only the size fstat reported: at most
 * cap+1 bytes are read from `fd` into a fixed buffer. Null when there were
 * more than `cap` (a file that grew after the fstat). r26 (Sol r24 BLOCKER
 * 1): shared by the identity admission, the managed project manifest's read
 * and the managed step's byte re-checks.
 */
export function readManagedFdCapped(fd: number, cap: number = MANAGED_IDENTITY_MAX_BYTES): Buffer | null {
  const buf = Buffer.alloc(cap + 1);
  let got = 0;
  while (got < buf.length) {
    const n = fs.readSync(fd, buf, got, buf.length - got, got);
    if (n === 0) break;
    got += n;
  }
  return got > cap ? null : buf.subarray(0, got);
}
/** The managed step's cap for any file it reads (256 KiB). */
export const MANAGED_FILE_MAX_BYTES = MANAGED_IDENTITY_MAX_BYTES;
type FileId = { dev: bigint; ino: bigint };

/**
 * PR A r27 (Sol r25 BLOCKER 1): the ONE admission predicate of the managed
 * row and step, applied to a descriptor the caller opened no-follow and
 * non-blocking, so the rules cannot diverge between the first read and a
 * gate. In order: a regular file; not `notFile` (exact BigInt dev + inode —
 * the freshly admitted copy's package.json, for the project manifest);
 * exactly ONE link (`nlink === 1n`: a second hard link, or a file unlinked
 * while held, is refused); at most 256 KiB by size and by the hard-capped
 * read ({@link readManagedFdCapped}). On success, the bytes read and the
 * descriptor's exact stat — one bounded read per call.
 *
 * Callers: the identity admission ({@link readIdentityFileNoFollow}), the
 * project manifest's read for Doctor, the preflight and the postflight
 * ({@link readManagedManifestAt}), and the managed step's bound re-read
 * (`readBoundExact` in setup/openclaw.ts) at every gate (before the backup,
 * before staging, before the rename, the staged-file check, the backup's
 * read-back, and the after-rename gate before `plugins enable`, the first
 * install and the bare-spec retry).
 */
export type ManagedAdmissionRefusal = 'not-file' | 'same-as-copy' | 'hardlinked' | 'unlinked' | 'oversized';
export type ManagedAdmission =
  | { ok: true; bytes: Buffer; stat: fs.BigIntStats }
  | { ok: false; refusal: ManagedAdmissionRefusal };
export function admitManagedFile(fd: number, notFile?: FileId | null): ManagedAdmission {
  const st = fs.fstatSync(fd, { bigint: true });
  if (!st.isFile()) return { ok: false, refusal: 'not-file' };
  if (notFile && st.dev === notFile.dev && st.ino === notFile.ino) return { ok: false, refusal: 'same-as-copy' };
  if (st.nlink > 1n) return { ok: false, refusal: 'hardlinked' };
  if (st.nlink !== 1n) return { ok: false, refusal: 'unlinked' };
  if (st.size > BigInt(MANAGED_IDENTITY_MAX_BYTES)) return { ok: false, refusal: 'oversized' };
  const bytes = readManagedFdCapped(fd);
  if (bytes === null) return { ok: false, refusal: 'oversized' };
  return { ok: true, bytes, stat: st };
}
/** r27: the no-follow, non-blocking, read-only open every admission uses. */
export const MANAGED_ADMISSION_OPEN_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
type IdentityRead =
  | { state: 'missing' }
  | { state: 'unreadable'; link: boolean }
  | { state: 'hardlinked' }
  | { state: 'ok'; value: Record<string, unknown>; id: FileId };
function readIdentityFileNoFollow(file: string): IdentityRead {
  let fd: number;
  try {
    fd = fs.openSync(file, MANAGED_ADMISSION_OPEN_FLAGS);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') return { state: 'missing' };
    return { state: 'unreadable', link: code === 'ELOOP' };
  }
  let raw: string;
  let id: FileId;
  try {
    // r27 (Sol r25 BLOCKER 1): the one admission predicate (admitManagedFile).
    const a = admitManagedFile(fd);
    if (!a.ok) return a.refusal === 'hardlinked' ? { state: 'hardlinked' } : { state: 'unreadable', link: false };
    id = { dev: a.stat.dev, ino: a.stat.ino };
    raw = a.bytes.toString('utf-8');
  } catch {
    return { state: 'unreadable', link: false };
  } finally {
    try { fs.closeSync(fd); } catch { /* read-only descriptor; nothing decided by its close */ }
  }
  try {
    const v = JSON.parse(raw) as unknown;
    if (v && typeof v === 'object' && !Array.isArray(v)) return { state: 'ok', value: v as Record<string, unknown>, id };
  } catch { /* not strict JSON */ }
  return { state: 'unreadable', link: false };
}

/**
 * r25 (Sol r23 B1): a version TEXT read from the copy or the record, shown as
 * written when it is plain (digits, letters, `.`, `+`, `-`), otherwise not
 * shown at all.
 */
function shownVersion(v: string): string {
  return /^[0-9A-Za-z.+-]{1,64}$/.test(v) ? v : 'a version written with other characters';
}

/** Path-free text for a value read from the copy: only a plain package-name-like token is shown. */
function shownToken(v: string): string {
  const t = v.trim();
  return /^[@A-Za-z0-9._/-]{1,64}$/.test(t) ? `"${t}"` : 'another id';
}

/**
 * PR A r22 (Sol r20 B1), narrowed in r23 (Sol r21 BLOCKER / Opus r21 SF-1):
 * the REPLACEMENT identity rule (r24: what lets the preflight and every gate
 * treat the selected copy as this plugin's, which the repair may back up,
 * rewrite and reinstall). It is not a mirror of OpenClaw's admission: an old
 * copy's optional manifest or package fields are not checked one by one
 * here. A copy is only CERTIFIED (pass, clean, healed) when its metadata
 * equals this CLI's own plugin exactly ({@link managedCopyCertification}).
 *
 * - `package.json` `openclaw.extensions` is an array of exactly ONE string
 *   (the published package: `["./dist/index.js"]`). Only then is the
 *   effective registry id the bare manifest id: with more than one entry
 *   OpenClaw 2026.12.2 gives each entry `<manifest id>/<entry basename>`
 *   (dist `managed-handoff-runtime.mjs:179835–179844`, :180031–180037), and a
 *   loaded candidate's id is `candidate.effectivePluginId ?? manifest.id`
 *   (:182709–182722).
 * - Both files pass the one admission ({@link readIdentityFileNoFollow}).
 * - The manifest has an object `configSchema` and a trimmed `id` of exactly
 *   `shieldcortex-realtime` (`loadPluginManifest`, :165661–165700).
 * - No package id hint (`openclaw.plugin.id`, `openclaw.channel.id`, the
 *   unscoped package name less a `-provider`/`-plugin` suffix, :179828–179834)
 *   names another id. Those are discovery hints, not the registry id; a
 *   conflicting one is refused here (stricter, fail-closed).
 * - r24 (Sol r22 B2): a manifest `version`, when present, is an exact semver
 *   version equal to the copy's version (OpenClaw prefers the manifest's,
 *   :165903–165906, :182416–182430). r25 (Sol r23 B1): equal as TEXT — the
 *   package version is required (see {@link readManagedCopyAt}) and the two
 *   strings are compared as written; semver validity is checked, but its
 *   normalised value (which drops build metadata such as `+local.1`) is never
 *   what is compared.
 *
 * `observed`: a contradiction in the files themselves (another id, a
 * conflicting hint, more than one extension, a hard-linked file, two
 * versions). `unverifiable`: anything else outside the rule.
 */
type ManagedCopyIdentity = { kind: 'same' } | { kind: 'observed'; why: string } | { kind: 'unverifiable' };
function managedCopyIdentity(
  manifest: IdentityRead,
  pkg: IdentityRead,
  version: string,
): ManagedCopyIdentity {
  const observed = (why: string): ManagedCopyIdentity => ({ kind: 'observed', why });
  const unverifiable: ManagedCopyIdentity = { kind: 'unverifiable' };
  if (manifest.state !== 'ok') return unverifiable;
  const id = typeof manifest.value.id === 'string' ? manifest.value.id.trim() : '';
  if (!id) return unverifiable;
  if (id !== REALTIME_PLUGIN_ID) return observed('the copy OpenClaw\'s install index names is a different plugin (its plugin manifest names another id)');
  if (pkg.state !== 'ok') return unverifiable;
  const openclaw = pkg.value.openclaw;
  if (!isPlainObject(openclaw)) return unverifiable;
  for (const key of ['plugin', 'channel'] as const) {
    const sub = openclaw[key];
    if (sub === undefined) continue;
    if (!isPlainObject(sub)) return unverifiable;
    if (sub.id === undefined) continue;
    if (typeof sub.id !== 'string') return unverifiable;
    // r24 (Sol r22 NIT): an observed hint conflict, not "a different plugin".
    if (sub.id.trim() && sub.id.trim() !== REALTIME_PLUGIN_ID) {
      return observed(`the copy OpenClaw's install index names has a conflicting id hint: the package's \`openclaw.${key}.id\` names ${shownToken(sub.id)}, not this plugin`);
    }
  }
  const name = pkg.value.name;
  if (name !== undefined) {
    if (typeof name !== 'string') return unverifiable;
    const unscoped = name.trim().slice(name.trim().lastIndexOf('/') + 1);
    const suffix = ['-provider', '-plugin'].find((x) => unscoped.endsWith(x) && unscoped.length > x.length);
    const hint = suffix ? unscoped.slice(0, -suffix.length) : unscoped;
    if (hint && hint !== REALTIME_PLUGIN_ID) {
      return observed(`the copy OpenClaw's install index names has a conflicting id hint: the package's \`name\` names ${shownToken(name)}, not this plugin`);
    }
  }
  const extensions = openclaw.extensions;
  if (!Array.isArray(extensions) || extensions.length === 0) return unverifiable;
  if (extensions.length > 1) return observed('the copy OpenClaw\'s install index names is not the single-entry layout this plugin ships (its package declares more than one extension, so OpenClaw gives each entry its own id)');
  if (typeof extensions[0] !== 'string' || !extensions[0].trim()) return unverifiable;
  if (!isPlainObject(manifest.value.configSchema)) return unverifiable;
  const mv = manifest.value.version;
  if (mv !== undefined) {
    if (typeof mv !== 'string' || semver.valid(mv) === null) return unverifiable;
    if (mv !== version) return observed(`the copy OpenClaw's install index names has two versions (its plugin manifest says ${shownVersion(mv)}, its package.json says ${shownVersion(version)})`);
  }
  return { kind: 'same' };
}

/** Deep equality of two values parsed from JSON (object key order ignored). */
function jsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => jsonEqual(x, b[i]));
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && jsonEqual(a[k], b[k]));
  }
  return false;
}

/**
 * PR A r24 (TARS design, Sol r22 B1/B2): CERTIFICATION — Doctor `pass`,
 * repair `clean`, postflight `healed` — only when the selected copy's
 * metadata equals this CLI's own plugin exactly: its `openclaw.plugin.json`
 * as parsed deep-equals the embedded manifest, and from its `package.json`
 * exactly `name`, `version` and the whole `openclaw` object deep-equal the
 * embedded ones (other package.json keys, which npm may add, are not
 * compared). The embedded metadata is generated from plugins/openclaw by
 * scripts/sync-plugin-version.mjs. Both files come from the one admission.
 */
export type ManagedCopyCertification = { exact: true } | { exact: false; why: string };
function managedCopyCertification(manifest: Record<string, unknown>, pkg: Record<string, unknown>, version: string): ManagedCopyCertification {
  const ours = EMBEDDED_OPENCLAW_PLUGIN_PACKAGE.version;
  if (version !== ours) {
    return { exact: false, why: `the selected copy is version ${shownVersion(version)}; this ShieldCortex can only verify its own plugin ${ours} exactly` };
  }
  const differs: string[] = [];
  if (!jsonEqual(manifest, EMBEDDED_OPENCLAW_PLUGIN_MANIFEST)) differs.push('its openclaw.plugin.json');
  for (const key of ['name', 'version', 'openclaw'] as const) {
    if (!jsonEqual(pkg[key], EMBEDDED_OPENCLAW_PLUGIN_PACKAGE[key])) differs.push(`its package.json \`${key}\``);
  }
  if (differs.length > 0) {
    return { exact: false, why: `the selected copy's plugin metadata is not exactly this ShieldCortex's plugin ${ours} (${differs.join(', ')} differ${differs.length === 1 ? 's' : ''})` };
  }
  return { exact: true };
}

/**
 * PR A r23 (Opus r21 NIT-2): the managed selections that are an OBSERVED
 * contradiction, as opposed to doubt; r24: and each managed `selected`
 * answer's certification. Identity-keyed so the shared selection type keeps
 * its shape.
 */
const managedContradictions = new WeakMap<object, 'copy' | 'record'>();
/**
 * r25 (Sol r23 B1): which contradiction was observed — in the selected copy's
 * own files (`copy`), or between OpenClaw's install record and that copy
 * (`record`, a different version text). Null when none was.
 */
export function managedSelectionContradictionKind(selected: SelectedRealtimeInstall): 'copy' | 'record' | null {
  return managedContradictions.get(selected) ?? null;
}

/**
 * r25 (Sol r23 B1): the managed path compares this CLI's pin with the selected
 * copy's version TEXT exactly. The shared replacement assessment compares
 * semver values, under which `5.22.2+local.1` equals `5.22.2`; a copy whose
 * version text is not exactly the pin yet is the same semver value is an
 * observed contradiction here, never "the same version". Null when the texts
 * are equal, or the values differ (the shared assessment judges that).
 */
export function managedPinTextConflict(selected: SelectedRealtimeInstall, pin: string): string | null {
  if (selected.state !== 'selected' || selected.version === pin) return null;
  const value = semver.valid(selected.version);
  if (value === null || !semver.eq(value, pin)) return null;
  return `the selected copy's version is written ${shownVersion(selected.version)}, not exactly this CLI's ${pin} (they are the same version only once semver drops build metadata or formatting)`;
}
const managedCertifications = new WeakMap<object, ManagedCopyCertification>();
/** r26: the admitted copy package.json's exact identity, per managed `selected` answer. */
const managedCopyPackageIds = new WeakMap<object, FileId>();
/**
 * r27 (Sol r25 BLOCKER 1): the exact identity of the package.json the managed
 * reader admitted for this `selected` answer (null for any other answer, or
 * one this reader did not produce) — the file every gate's project-manifest
 * admission must NOT be.
 */
export function managedSelectedCopyPackageId(selected: SelectedRealtimeInstall): FileId | null {
  return selected.state === 'selected' ? managedCopyPackageIds.get(selected) ?? null : null;
}
/**
 * PR A r24: may this managed selection be certified (pass, clean, healed)?
 * Only a `selected` answer of the managed reader whose copy equals this CLI's
 * plugin exactly; a dangling record (no copy on disk) and any other answer
 * are not.
 */
export function managedSelectionCertification(selected: SelectedRealtimeInstall): ManagedCopyCertification {
  if (selected.state === 'selected') {
    return managedCertifications.get(selected) ?? { exact: false, why: 'the selected copy was not read by the managed-pin check, so it is not certified' };
  }
  if (selected.state === 'none' && selected.dangling) {
    return { exact: false, why: `${selected.dangling}, so there is no plugin copy to verify against this ShieldCortex's own plugin` };
  }
  return { exact: false, why: 'no plugin copy is selected, so there is nothing to verify against this ShieldCortex\'s own plugin' };
}

/**
 * PR A r24 (Sol r22 SHOULD-FIX / B2): the selected folder read once, through
 * the bounded admission, for its version, its replacement identity and its
 * certification (replaces main's `readCopyAt` on the managed path only).
 */
type ManagedCopyRead =
  | { state: 'absent' }
  | { state: 'unknown'; why: string; observed: boolean }
  | { state: 'ok'; version: string; certification: ManagedCopyCertification; packageId: FileId };
const COPY_NOT_READ = 'the copy OpenClaw\'s install index names could not be read';
/** r30 (Sol r28 B1(b)): an indexed path in any spelling but plain absolute form. */
export const COPY_PATH_NOT_PLAIN = 'the indexed path is not in plain absolute form (OpenClaw\'s install index names this plugin\'s folder with a relative path, a `.` or `..` part, or a doubled or trailing separator), so whether a copy is there could not be checked';
/** r30 (Sol r28 B1(a)): something that is not a folder at the indexed path (observed). */
export const COPY_NOT_FOLDER = 'the path the OpenClaw index names for the plugin is not a folder';
const COPY_UNIDENTIFIED = 'could not identify the selected copy: the copy OpenClaw\'s install index names could not be identified as this plugin (its plugin manifest or package.json is missing, could not be read as a regular file without following a link, or is not the single-entry layout with an object configSchema that this plugin ships)';
const COPY_NO_VERSION = 'could not identify the selected copy: the copy OpenClaw\'s install index names has no package.json version, so its version could not be verified (its plugin manifest\'s version is not used in its place)';
function readManagedCopyAt(home: string, dir: string): ManagedCopyRead {
  const doubt = (why: string): ManagedCopyRead => ({ state: 'unknown', why, observed: false });
  // r30 (Sol r28 B1(b)): the exact spelling is looked up and judged; a
  // spelling that is not plain absolute form is refused before any lookup.
  if (!isPlainAbsolutePath(dir)) return doubt(COPY_PATH_NOT_PLAIN);
  let st: fs.Stats;
  try {
    st = fs.statSync(dir);
  } catch (err) {
    // r14 (Sol r12 NIT): only a missing path (ENOENT) is gone. r29 (Sol r27
    // B1): only one `lstat` confirms (observedAbsence) — a `stat` ENOENT
    // through a dangling link on the way is could not be read.
    return absentByLstat(home, dir, err) ? { state: 'absent' } : doubt(COPY_NOT_READ);
  }
  // r30 (Sol r28 B1(a)): something that exists at the indexed path and is
  // not a folder (a file, FIFO, socket, or a link to one) contradicts the
  // index — an observed unknown, never absent, dangling or not installed.
  if (!st.isDirectory()) return { state: 'unknown', why: COPY_NOT_FOLDER, observed: true };
  const pkg = readIdentityFileNoFollow(path.join(dir, 'package.json'));
  const manifest = readIdentityFileNoFollow(path.join(dir, 'openclaw.plugin.json'));
  if (pkg.state === 'missing' && manifest.state === 'missing') return { state: 'absent' };
  // r23b: a hard-linked identity file is an observed refusal. r24 (Sol r22
  // NIT): for package.json, OpenClaw rejects the package file (it may still
  // consider the plugin manifest), so that is what is said.
  if (manifest.state === 'hardlinked') return { state: 'unknown', why: 'the selected copy\'s openclaw.plugin.json is hard-linked; OpenClaw does not load it', observed: true };
  if (pkg.state === 'hardlinked') return { state: 'unknown', why: 'the selected copy\'s package.json is hard-linked; OpenClaw rejects this package file', observed: true };
  if (pkg.state === 'unreadable') return doubt(pkg.link ? COPY_UNIDENTIFIED : COPY_NOT_READ);
  if (pkg.state === 'missing') return doubt(manifest.state === 'unreadable' && !manifest.link ? COPY_NOT_READ : COPY_UNIDENTIFIED);
  // r25 (Sol r23 B1): the version is package.json's own `version`, REQUIRED
  // and kept exactly as written. An absent one is doubt — never filled from
  // the plugin manifest (main's shared reader keeps its own precedence) — and
  // one that is not a semver version is unknown. Validity is semver's; the
  // value compared everywhere below is the raw text.
  const pv = pkg.value.version;
  if (pv === undefined) return doubt(COPY_NO_VERSION);
  if (typeof pv !== 'string' || semver.valid(pv) === null) return doubt(COPY_NOT_READ);
  const version = pv;
  const identity = managedCopyIdentity(manifest, pkg, version);
  if (identity.kind === 'observed') return { state: 'unknown', why: identity.why, observed: true };
  if (identity.kind === 'unverifiable' || manifest.state !== 'ok' || pkg.state !== 'ok') return doubt(COPY_UNIDENTIFIED);
  return { state: 'ok', version, certification: managedCopyCertification(manifest.value, pkg.value, version), packageId: pkg.id };
}

/**
 * (d) The selection from the realtime row of OpenClaw's install index, and
 * nothing else. OpenClaw 2026.12.2 reads install records from its SQLite
 * index (`loadInstalledPluginIndexInstallRecordsSync`,
 * managed-handoff-runtime.mjs :181021–181028); installed-plugin-index-store-path-*.mjs
 * calls `plugins/installs.json` "a retired JSON format", so that sidecar
 * never selects or links here. The row must name ONE folder (its roster entry
 * and its install record agree); r25 (Sol r23 SF1): that agreement is
 * resolved once, and the agreed folder is admitted once
 * ({@link readManagedCopyAt}) — its version, identity and certification come
 * from that one admission. Only a folder that is genuinely gone (ENOENT, or
 * neither identity file present) answers `none` with the copies the row
 * names (dangling) — the caller decides from there. The copy's package
 * version is compared with the record's normalized effective claim
 * (`resolvedVersion ?? version`, trimmed) without SemVer canonicalization
 * (r25, Sol r23 B1; r27, Sol r25 NIT: not "as written").
 */
function selectFromIndexRow(home: string, row: PluginInstallIndexState & { state: 'ok' }): SelectedRealtimeInstall {
  // PR A r7 (Sol SF2): every unknown here carries one fixed, path-free reason,
  // as both `why` (the preflight's summary) and `note` (the row's text).
  const unknown = (reason: string): SelectedRealtimeInstall => ({ state: 'unknown', why: reason, note: reason });
  // PR A r8 (Sol B2): exactly ONE roster entry for this plugin (ids compared
  // as OpenClaw normalises them); a second one is a second answer.
  const entries = (row.row.plugins ?? []).filter((p) => p && policyIdOf(p.pluginId) === REALTIME_PLUGIN_ID);
  if (entries.length > 1) return unknown('OpenClaw\'s install index lists this plugin more than once');
  // PR A r9 (Sol B3): and not zero — an install record with no roster entry
  // is not one answer either (the post-install sample reads through here).
  if (entries.length === 0) return unknown('OpenClaw\'s install index has an install record for this plugin but does not list it among its plugins');
  // r9 (Opus NIT-1): reachable now that `hasRow` compares normalised ids too.
  const entry = entries.find((p) => p && p.pluginId === REALTIME_PLUGIN_ID);
  if (!entry) return unknown('OpenClaw\'s install index lists this plugin under a differently written id');
  const roster = indexPathField(entry.rootDir);
  if (roster.kind !== 'path') return unknown('OpenClaw\'s install index lists this plugin without a folder this check can use');
  // r31 (Sol r29 BLOCKER): the roster's `rootDir` is judged as stored, and
  // `recordPathOf` judges the record's `installPath` and `sourcePath` the
  // same way, all three before any lookup of the copy and before this
  // authoritative selection compares or prefers them (r30 judged only the
  // effective paths; a secondary `sourcePath` was compared away first).
  // r32 (Sol r30 SHOULD-FIX, ordering narrowed): with two index layouts
  // stored, `readManagedPinIndex` may already have compared a plain pair in
  // one layout by `realpath` (a read only) before a malformed field in the
  // other is refused there (conflict) — still refused, with no write.
  // Doctor, the preflight, every gate and the postflight read the selection
  // through this one function.
  if (!isPlainAbsolutePath(roster.path)) return unknown(INDEX_PATH_NOT_PLAIN);
  const record = nativeRecordsRow(row.row).installRecords?.[REALTIME_PLUGIN_ID]; // r16: idempotent; also for an injected reader
  const rp = recordPathOf(record);
  if (rp.state === 'unknown') return unknown(rp.why);
  const recordPath = rp.field;
  const named = [
    ...(roster.kind === 'path' ? [{ dir: roster.path, evidence: 'install index roster' }] : []),
    ...(recordPath.kind === 'path' ? [{ dir: recordPath.path, evidence: 'install index record' }] : []),
  ];
  if (named.length === 0) return unknown('OpenClaw\'s install index has an entry for this plugin that names no copy');
  // r30 (Sol r28 B1(b)) / r31: every path used to select the copy (the
  // roster `rootDir` and the record's `installPath` and `sourcePath`) is
  // already judged in plain absolute form above (main's shared index reader keeps paths as
  // supplied; the refusal is on the managed path).
  // PR A r7 (Sol B3): the roster and the install record are two answers from
  // one index. When they name different folders, which one OpenClaw uses is
  // not certain (its rebuild prefers the records, then a matching global
  // copy), WHATEVER the versions — never guessed. The post-install sample
  // reads through here too. r31: the agreement has no `path.resolve`
  // fallback ({@link samePlainFolder}).
  if (named.length === 2) {
    const same = samePlainFolder(named[0].dir, named[1].dir);
    if (same === 'different') {
      return unknown('OpenClaw\'s install index names two different folders for this plugin (its loaded list and its install record disagree)');
    }
    if (same === 'unknown') return unknown(INDEX_PATHS_UNPROVED);
  }
  // r25 (Sol r23 SF1): the roster and the record agree (above), so they name
  // ONE folder: it is admitted once for this verdict, through the roster's
  // path (the roster is always a path here), never once per alias.
  const agreed = named[0];
  // r24 (Sol r22 SHOULD-FIX / B2): one bounded admission per identity file
  // gives the version, the replacement identity and the certification;
  // main's `readCopyAt` (plain reads) is not used on the managed path.
  // r22/r23/r23b: a folder holding ANOTHER plugin, outside the single-entry
  // layout, or with a hard-linked identity file is an observed
  // contradiction (Opus r21 NIT-2); one that cannot be identified is not
  // this plugin either — never a selection (every gate and the postflight
  // read through here).
  const copy = readManagedCopyAt(home, agreed.dir);
  if (copy.state === 'unknown') {
    const answer = unknown(copy.why);
    if (copy.observed) managedContradictions.set(answer, 'copy');
    return answer;
  }
  // r16 (Sol r14 B1): `record` is already normalised as OpenClaw uses it (a
  // blank `resolvedVersion` is absent, so `version` speaks), and the version
  // it claims is then `resolvedVersion ?? version`, as native takes it
  // (managed-handoff-runtime.mjs:180959–180960). A claimed version that is not
  // a semver version is unknown — the check is never skipped.
  // r17 (Sol r15 B1): checked BEFORE the dangling return below, so a record
  // whose build is gone cannot carry an unreadable version into a write.
  // r25 (Sol r23 B1): validity is semver's; the normalized effective claim
  // is compared without SemVer canonicalization (r27 wording).
  const claimed = record?.resolvedVersion ?? record?.version;
  if (claimed !== undefined && (typeof claimed !== 'string' || semver.valid(claimed) === null)) {
    return unknown('OpenClaw\'s install record names a version this check cannot read');
  }
  // Genuine absence (the folder is gone, or holds neither identity file),
  // kept apart from every doubt above.
  if (copy.state === 'absent') {
    return {
      state: 'none',
      // PR A r8 (Sol residual): fixed text — the post-install summary prints it.
      dangling: `the copy OpenClaw's ${named.map((n) => n.evidence).join(' and ')} name${named.length === 1 ? 's' : ''} is not on disk`,
      danglingDirs: named.map((n) => n.dir),
    };
  }
  // Compared with the installed copy only when a copy exists (above, the
  // claimed version was already found readable). r25 (Sol r23 B1): without
  // SemVer canonicalization — `5.22.2+local.1` is not `5.22.2` — and a difference is an observed
  // contradiction between the record and the copy it points to.
  if (claimed !== undefined && claimed !== copy.version) {
    const answer = unknown('OpenClaw\'s install record names a different version from the copy it points to');
    managedContradictions.set(answer, 'record');
    return answer;
  }
  const source = recordPath.kind === 'path' && typeof record?.source === 'string' ? record.source : undefined;
  const selected: SelectedRealtimeInstall = { state: 'selected', dir: agreed.dir, version: copy.version, evidence: agreed.evidence, ...(source ? { source } : {}) };
  // r24: what this answer may certify (pass, clean, healed).
  managedCertifications.set(selected, copy.certification);
  // r26 (Sol r24 BLOCKER 1): the admitted package.json's identity, so the
  // project manifest is proven to be a DIFFERENT file.
  managedCopyPackageIds.set(selected, copy.packageId);
  return selected;
}

/**
 * PR A r7 (Sol B4): does the retired `plugins/installs.json` hold a record for
 * this plugin that names a folder that exists (anywhere)? It never selects a
 * copy or authorises a write; it only vetoes "not installed". `unknown` when
 * the file exists but cannot be read as a strict JSON object.
 */
function legacySidecarNamesCopy(home: string): 'yes' | 'no' | 'unknown' {
  const sidecarFile = path.join(home, '.openclaw', 'plugins', 'installs.json');
  const read = readJsonObject(sidecarFile);
  // r29 (Sol r27 B1): "no sidecar" only as an observed absence.
  if (read.state === 'missing') return observedAbsence(home, sidecarFile) === 'absent' ? 'no' : 'unknown';
  if (read.state !== 'ok') return 'unknown';
  const records = read.value.installRecords;
  if (records === undefined) return 'no';
  if (!isPlainObject(records)) return 'unknown';
  const record = records[REALTIME_PLUGIN_ID];
  if (record === undefined) return 'no';
  if (!isPlainObject(record)) return 'unknown';
  for (const field of [record.installPath, record.sourcePath]) {
    if (typeof field !== 'string' || !field.trim()) continue;
    if (!path.isAbsolute(field)) return 'unknown';
    try {
      fs.statSync(field);
      return 'yes';
    } catch (err) {
      if (!absentByLstat(home, field, err)) return 'unknown';
    }
  }
  return 'no';
}

/**
 * PR A r6/r7: which copy OpenClaw selected, for the managed-pin check, inside
 * the certify envelope (see above), from ONE read of the default config
 * (`config`, see `readManagedPinConfig`) and ONE read of the install index:
 *  - (a)/(b) the config could not be judged → `unknown` (its own text);
 *  - (c) any `plugins.load.paths` entry, or a load field that is not an
 *    object / list (r7: `null` included) → `unknown`;
 *  - r7 (Sol B4): an index that exists but cannot be read → `unknown`, never
 *    "not installed";
 *  - r7 (Sol B2): no config file → `unknown` when there is anything to
 *    inspect (an index row, a realtime copy or project under the default
 *    roots, a legacy record naming a copy); otherwise `none`;
 *  - (d) the index has a realtime row → that row's selection (the shared
 *    reader's index rules, plus r7: two different folders in one row are
 *    `unknown`). A row whose copies are all gone is `none` (dangling, the
 *    record's managed project) only when no other realtime copy is under the
 *    default roots; otherwise `unknown`;
 *  - (d) no realtime row (a readable index without one, or no index) →
 *    `none` (not installed) only when no realtime copy or project is under
 *    the default roots and (r7) the retired sidecar names no copy that
 *    exists; otherwise `unknown`.
 * Every `unknown` carries a fixed, path-free reason (`why` and `note`).
 * `linked` comes from the index row's own record only.
 */
export function readManagedPinReplacementEvidence(
  home: string,
  config: ManagedPinConfig = readManagedPinConfig(home),
  options: SelectedReadOptions = {},
): ManagedPinReplacementEvidence {
  const unknown = (note: string, why: string = note): ManagedPinReplacementEvidence => ({
    selected: { state: 'unknown', why, note },
    linked: { state: 'unknown', why },
    deleting: [],
  });
  // The config's own reason is the policy's text, which the callers print next
  // to this note; the note says only that the config was not read.
  if (config.state === 'unknown') return unknown('the OpenClaw config was not read', config.text);
  if (config.state === 'ok') {
    const loadDoubt = configuredLoadPathsDoubt(config.config);
    if (loadDoubt) return unknown(loadDoubt);
    // r10 (Sol BLOCKER 2a): before the index read — never "not installed".
    const backendDoubt = stateBackendDoubt(config.config);
    if (backendDoubt) return unknown(backendDoubt);
  }
  const index: ManagedPinIndexState = (options.readIndex ?? readManagedPinIndex)(home);
  if (index.state === 'conflict') return unknown(`${index.why}, so which copy OpenClaw uses is unknown`);
  if (index.state !== 'ok' && index.state !== 'absent') {
    // r13 (Sol r11 SF2): the reader's fixed reason travels with the verdict.
    const reason = managedStateReadReason(index.why);
    const read = unknown(`OpenClaw's install index could not be read, so whether the plugin is installed, and which copy, is unknown${reason ? ` (${reason})` : ''}`);
    return index.why === MANAGED_STATE_SIDE_FILES_APPEARED ? { ...read, stateTouched: true } : read;
  }
  const record = index.state === 'ok' ? nativeRecordsRow(index.row).installRecords?.[REALTIME_PLUGIN_ID] : undefined;
  const hasRow = index.state === 'ok'
    && (record !== undefined || !!index.row.plugins?.some((p) => p && policyIdOf(p.pluginId) === REALTIME_PLUGIN_ID));
  const noConfig = `${MANAGED_PIN_CONFIG_LABEL} does not exist, so the plugin's policy and load paths cannot be certified`;
  if (config.state === 'missing' && hasRow) return unknown(`${noConfig}, and OpenClaw's install index has an entry for this plugin`);
  if (index.state === 'ok' && hasRow) {
    const selected = selectFromIndexRow(home, index);
    if (selected.state === 'unknown') return { selected, linked: { state: 'unknown', why: selected.why }, deleting: [] };
    if (selected.state === 'none') {
      const roots = realtimeCopiesUnderDefaultRoots(home);
      if (roots.state === 'unknown') return unknown(`OpenClaw's install index names a copy of this plugin that is gone, and ${roots.where} could not be read`);
      if (roots.copies.length > 0) {
        return unknown(`OpenClaw's install index names a copy of this plugin that is gone, and another copy is in ${roots.copies[0]}, which OpenClaw may load instead`);
      }
    }
    const where = pathRecordWhere(record);
    return { selected, linked: where ? { state: 'linked', at: where } : { state: 'absent' }, deleting: [] };
  }
  const roots = realtimeCopiesUnderDefaultRoots(home);
  const noRow = config.state === 'missing'
    ? noConfig
    : index.state === 'ok'
      ? 'OpenClaw\'s install index has no entry for this plugin'
      : 'there is no OpenClaw install index';
  if (roots.state === 'unknown') return unknown(`${noRow}, and ${roots.where} could not be read`);
  if (roots.copies.length > 0) return unknown(`${noRow}, but a copy of it is in ${roots.copies[0]}`);
  // PR A r7 (Opus NIT-3): a realtime-named project with no plugin build is not a copy.
  if (roots.projects.length > 0) return unknown(`${noRow}, but a managed npm project for it exists`);
  const sidecar = legacySidecarNamesCopy(home);
  if (sidecar === 'unknown') return unknown(`${noRow}, and the retired plugins/installs.json, which can name a copy, could not be read`);
  if (sidecar === 'yes') return unknown(`${noRow}, but the retired plugins/installs.json names a copy of it that exists`);
  return { selected: { state: 'none' }, linked: { state: 'absent' }, deleting: [] };
}

// ── The managed-project manifest that was actually measured (PR A) ──────────

/**
 * What a managed project's `package.json` says, as one of three answers:
 * `present` (read, strict JSON, a JSON object whose pin fields have the
 * shapes npm and OpenClaw write), `absent` (ENOENT only — it is not
 * there; ENOTDIR or any other error is `unreadable`), or `unknown`.
 * `reason` is fixed text; `kind` says which doubt:
 *  - `unreadable`: it cannot be read, is not strict JSON, or is an array,
 *    `null` or a primitive;
 *  - `not-plain` (PR A r3, Sol B3): it is not the project's OWN regular file —
 *    a link (to another project's clean manifest, say), not a regular file,
 *    or a path that resolves outside that project folder;
 *  - `malformed` (PR A r3, Sol S3): a pin field is there but not a shape
 *    this reader can judge (`dependencies: false`, a non-string dependency
 *    version, `overrides` that is not an object of strings / nested override
 *    objects, `openclaw.managedPeerDependencies` that is not a list of names).
 *    An absent field is valid: it pins nothing.
 *
 * The one rule for this evidence, shared by doctor's pin check and the
 * repair's verification: `unknown` is never "not installed", never a pass,
 * never `clean` or `healed`.
 */
export type ManagedManifestRead =
  | { state: 'present'; file: string; manifest: Record<string, unknown>; binding: ManifestBinding }
  | { state: 'absent'; file: string }
  | { state: 'unknown'; file: string; reason: string; kind: ManagedManifestDoubt };

export type ManagedManifestDoubt = 'unreadable' | 'not-plain' | 'malformed';

/**
 * PR A r18 (Sol r16 B1): the FIRST no-follow read of a managed manifest,
 * bound to the descriptor it came from: the raw bytes, their sha256 and the
 * file's identity (dev, inode, size, mtime) and owner/mode, in the shape of
 * {@link BoundManifestRead} so {@link boundManifestUnchanged} can compare a
 * later read against exactly these bytes and this file. The repair carries
 * it from its preflight to every pre-write checkpoint and writes `bytes` as
 * its backup — never a reserialisation.
 */
export interface ManifestBinding extends BoundManifestRead {
  bytes: Buffer;
  /**
   * r22 (Sol r20 B2): the same descriptor's identity as `BigIntStats` — dev,
   * inode, size and mtime in ns — exact above 2^53, for the managed step's
   * comparisons (the numeric fields keep the shared shape).
   */
  exact: { dev: bigint; ino: bigint; size: bigint; mtimeNs: bigint };
}

/** Fixed text for a `not-plain` manifest. */
export const MANIFEST_NOT_PLAIN_TEXT = 'is not a plain file in that project folder (it is a link, not a regular file, or resolves outside the folder)';

/**
 * r26 (Sol r24 BLOCKER 1): the project manifest is read through the same
 * bounded admission as the identity files — one no-follow, non-blocking
 * descriptor, a regular file with ONE link, at most 256 KiB by a hard cap on
 * the read ({@link readManagedFdCapped}) — once per verdict. `notFile` is the
 * selected copy's admitted package.json: the project manifest must be a
 * DIFFERENT file (exact dev + inode), never the plugin's own package.json.
 */
export const MANIFEST_SAME_AS_COPY_TEXT = 'is the plugin copy\'s own package.json (the same file), not a separate managed project manifest';
export const MANIFEST_HARDLINKED_TEXT = 'has a second hard link, so it is not this project\'s own file';
export const MANIFEST_OVERSIZED_TEXT = 'is larger than 256 KiB, so it was not read';
/** r27: each admission refusal of the project manifest, as fixed text. */
export const MANIFEST_ADMISSION_TEXT: Record<ManagedAdmissionRefusal, string> = {
  'not-file': MANIFEST_NOT_PLAIN_TEXT,
  'same-as-copy': MANIFEST_SAME_AS_COPY_TEXT,
  hardlinked: MANIFEST_HARDLINKED_TEXT,
  unlinked: 'was unlinked from its folder while it was read',
  oversized: MANIFEST_OVERSIZED_TEXT,
};
export function readManagedManifestAt(projectDir: string, notFile?: { dev: bigint; ino: bigint }): ManagedManifestRead {
  const file = path.join(projectDir, 'package.json');
  const unknown = (reason: string, kind: ManagedManifestDoubt): ManagedManifestRead => ({ state: 'unknown', file, reason, kind });
  let st: fs.Stats;
  try {
    st = fs.lstatSync(file);
  } catch (err) {
    // r14 (Sol r12 NIT): only ENOENT is absence.
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { state: 'absent', file };
    return unknown('cannot be read', 'unreadable');
  }
  if (st.isSymbolicLink() || !st.isFile()) return unknown(MANIFEST_NOT_PLAIN_TEXT, 'not-plain');
  try {
    if (fs.realpathSync(file) !== path.join(fs.realpathSync(projectDir), 'package.json')) {
      return unknown(MANIFEST_NOT_PLAIN_TEXT, 'not-plain');
    }
  } catch {
    return unknown('cannot be read', 'unreadable');
  }
  // Read through a no-follow descriptor and confirm it is still a regular
  // file, so a link swapped in after the lstat is refused, not followed.
  let raw: string;
  let binding: ManifestBinding;
  try {
    const fd = fs.openSync(file, MANAGED_ADMISSION_OPEN_FLAGS);
    try {
      // r27 (Sol r25 BLOCKER 1): the one admission predicate, shared with
      // every gate of the managed step (admitManagedFile).
      const a = admitManagedFile(fd, notFile);
      if (!a.ok) return unknown(MANIFEST_ADMISSION_TEXT[a.refusal], a.refusal === 'oversized' || a.refusal === 'unlinked' ? 'unreadable' : 'not-plain');
      const big = a.stat;
      const bytes = a.bytes;
      // The shared numeric shape (a stat, not a read).
      const fst = fs.fstatSync(fd);
      raw = bytes.toString('utf-8');
      binding = {
        bytes,
        exact: { dev: big.dev, ino: big.ino, size: big.size, mtimeNs: big.mtimeNs },
        text: raw,
        dev: fst.dev,
        ino: fst.ino,
        size: fst.size,
        mtimeMs: fst.mtimeMs,
        sha256: createHash('sha256').update(bytes).digest('hex'),
        uid: fst.uid,
        gid: fst.gid,
        mode: fst.mode,
      };
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') return { state: 'absent', file };
    if (code === 'ELOOP') return unknown(MANIFEST_NOT_PLAIN_TEXT, 'not-plain');
    return unknown('cannot be read', 'unreadable');
  }
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return unknown('is not strict JSON', 'unreadable');
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return unknown('is not a JSON object', 'unreadable');
  const bad = malformedPinField(value as Record<string, unknown>);
  if (bad) return unknown(`has ${bad}, so its pins cannot be judged`, 'malformed');
  return { state: 'present', file, manifest: value as Record<string, unknown>, binding };
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v);

/** An npm override value: a version string, or a nested override object of the same. */
function validOverride(v: unknown, depth = 0): boolean {
  if (typeof v === 'string') return true;
  if (!isPlainObject(v) || depth > 32) return false;
  return Object.values(v).every((x) => validOverride(x, depth + 1));
}

/** Fixed text naming the first pin field of the wrong shape, or null. */
function malformedPinField(m: Record<string, unknown>): string | null {
  if (m.dependencies !== undefined) {
    if (!isPlainObject(m.dependencies)) return 'a `dependencies` field that is not an object';
    if (!Object.values(m.dependencies).every((v) => typeof v === 'string')) return 'a `dependencies` version that is not a string';
  }
  if (m.overrides !== undefined) {
    if (!isPlainObject(m.overrides)) return 'an `overrides` field that is not an object';
    if (!Object.values(m.overrides).every((v) => validOverride(v))) return 'an `overrides` value that is neither a version string nor a nested override object';
  }
  if (m.openclaw !== undefined) {
    if (!isPlainObject(m.openclaw)) return 'an `openclaw` field that is not an object';
    const mpd = m.openclaw.managedPeerDependencies;
    if (mpd !== undefined && (!Array.isArray(mpd) || !mpd.every((x) => typeof x === 'string'))) {
      return 'an `openclaw.managedPeerDependencies` field that is not a list of names';
    }
  }
  return null;
}


/**
 * Whether any realtime managed project with a `package.json` is on disk —
 * the confirmation behind "not installed" for a dangling record (r26: no
 * disk resolver is asked; this only stats each project's package.json).
 * `unknown` when the projects folder or an entry cannot be read.
 */
function realtimeProjectsOnDisk(home: string): 'none' | 'some' | 'unknown' {
  const projects = path.join(home, '.openclaw', 'npm', 'projects');
  let entries: string[];
  try {
    entries = fs.readdirSync(projects);
  } catch (err) {
    // r29 (Sol r27 B1): `none` only for an observed absence of the folder;
    // any other failure to list it (EACCES, ENOTDIR, a dangling link) is unknown.
    return absentByLstat(home, projects, err) ? 'none' : 'unknown';
  }
  let found: 'none' | 'some' | 'unknown' = 'none';
  for (const entry of entries) {
    if (!entry.includes(REALTIME_PLUGIN_ID)) continue;
    const dir = path.join(projects, entry);
    let isDir: boolean;
    try {
      isDir = fs.statSync(dir).isDirectory();
    } catch (err) {
      if (!absentByLstat(home, dir, err)) found = 'unknown';
      continue;
    }
    // An entry that is not a folder holds no project (a fact read from it).
    if (!isDir) continue;
    const pkg = path.join(dir, 'package.json');
    try {
      fs.statSync(pkg);
      return 'some';
    } catch (err) {
      if (!absentByLstat(home, pkg, err)) found = 'unknown';
    }
  }
  return found;
}

/**
 * Which managed project's manifest describes the realtime plugin, and where
 * that answer came from:
 *  - `selected`: the project holding the copy OpenClaw selected (its install
 *    index / records — not the newest copy on disk);
 *  - `dangling-record`: the project an install record still names after its
 *    copy was removed (the same project the repair's target check binds).
 * PR A r6 (envelope d): with no index row nothing is measured on disk; the
 * answer is a confirmed absence or `unknown`.
 */
export type ManagedManifestSource = 'selected' | 'dangling-record';

export type SelectedManagedManifest =
  | { state: 'present'; source: ManagedManifestSource; projectDir: string; file: string; manifest: Record<string, unknown>; binding: ManifestBinding }
  /** Confirmed: nothing installed, the selected copy is in no managed project, or that project has no package.json. */
  | { state: 'absent'; why: 'not-installed' | 'not-managed' | 'no-manifest'; source?: ManagedManifestSource; file?: string }
  /** `selection`: which copy OpenClaw selected is unknown. `project`: its project could not be located. `manifest`: its package.json could not be read. */
  | { state: 'unknown'; why: 'selection' | 'project' | 'manifest'; reason: string; source?: ManagedManifestSource; file?: string; kind?: ManagedManifestDoubt };

/**
 * PR A (F1/F2/F6): read the managed manifest of the copy OpenClaw SELECTED,
 * as one tri-state answer. The selection is the install index realtime row's
 * (PR A r6, envelope d); the disk resolver (`resolveRealtimeProjectDir`),
 * which prefers the newest on-disk install and reads the retired sidecar, is
 * never consulted here. Every failure to read is `unknown`, never `absent`.
 */
export function readSelectedManagedManifest(
  home: string,
  evidence: { selected: SelectedRealtimeInstall } = readManagedPinReplacementEvidence(home),
): SelectedManagedManifest {
  const s = evidence.selected;
  const at = (projectDir: string, source: ManagedManifestSource, notFile?: FileId): SelectedManagedManifest => {
    const r = readManagedManifestAt(projectDir, notFile);
    if (r.state === 'present') return { state: 'present', source, projectDir, file: r.file, manifest: r.manifest, binding: r.binding };
    if (r.state === 'absent') return { state: 'absent', why: 'no-manifest', source, file: r.file };
    return { state: 'unknown', why: 'manifest', reason: r.reason, source, file: r.file, kind: r.kind };
  };
  if (s.state === 'unknown') {
    return { state: 'unknown', why: 'selection', reason: `could not tell which copy OpenClaw selected${s.note ? `: ${s.note}` : ''}` };
  }
  if (s.state === 'selected') {
    // r26 (Sol r24 BLOCKER 1): only OpenClaw's exact managed layout binds a
    // project; any other position inside the projects folder is unknown,
    // before the project manifest is read.
    const holder = managedProjectBindingOf(home, s.dir);
    if (holder.state === 'project') {
      const copyPackage = managedCopyPackageIds.get(s);
      if (!copyPackage) return { state: 'unknown', why: 'project', reason: 'the copy OpenClaw selected was not admitted by the managed-pin check, so its managed project is not bound', source: 'selected' };
      return at(holder.dir, 'selected', copyPackage);
    }
    if (holder.state === 'none') return { state: 'absent', why: 'not-managed', source: 'selected' };
    return { state: 'unknown', why: 'project', reason: holder.reason, source: 'selected' };
  }
  // PR A r8 (Sol B3): a dangling record binds a project only inside a
  // contained projects folder; one that escapes or cannot be inspected is unknown.
  const root = managedProjectsRoot(home);
  if (s.dangling && root.state === 'unknown') return { state: 'unknown', why: 'project', reason: root.reason, source: 'dangling-record' };
  // r27 (Sol r25 BLOCKER 2): the dangling binding proves the live relation;
  // a path in any other position inside the projects folder is unknown.
  const named = danglingRecordProjectBinding(home, evidence);
  if (named.state === 'project') return at(named.dir, 'dangling-record');
  if (named.state === 'unknown') return { state: 'unknown', why: 'project', reason: named.reason, source: 'dangling-record' };
  // PR A r8 (Sol B4): the retired sidecar's veto comes before EVERY absence
  // verdict below (it never selects or authorises a write).
  const vetoed = (prefix: string): SelectedManagedManifest | null => {
    const sidecar = legacySidecarNamesCopy(home);
    if (sidecar === 'unknown') return { state: 'unknown', why: 'selection', reason: `could not tell which copy OpenClaw selected: ${prefix}, and the retired plugins/installs.json, which can name a copy, could not be read` };
    if (sidecar === 'yes') return { state: 'unknown', why: 'selection', reason: `could not tell which copy OpenClaw selected: ${prefix}, but the retired plugins/installs.json names a copy of it that exists` };
    return null;
  };
  // PR A r3 (Sol B2): install records name copies that are gone, but not one
  // managed project (they disagree, or one is in none). Which folder OpenClaw
  // would use is unknown — an unrelated project on disk is never evidence
  // here (r25: nor a stand-in that convicts). With no realtime project on
  // disk at all there is nothing to measure.
  if (s.dangling) {
    const scan = realtimeProjectsOnDisk(home);
    if (scan === 'none') return vetoed('OpenClaw\'s install index names a copy of this plugin that is gone') ?? { state: 'absent', why: 'not-installed' };
    return { state: 'unknown', why: 'selection', reason: 'OpenClaw\'s install records name copies that are gone, and not in one managed project, so which project OpenClaw uses is unknown' };
  }
  // PR A r6 (envelope d): `none` with no dangling record is the managed-pin
  // reader's CONFIRMED absence — no index row, and no realtime copy or project
  // under OpenClaw's default roots. No disk resolver (which also reads the
  // retired sidecar) picks a project here.
  return vetoed('OpenClaw\'s install index has no entry for this plugin') ?? { state: 'absent', why: 'not-installed' };
}

/** Where a measured managed manifest came from, as row and message text. */
export const MANAGED_MANIFEST_SOURCE_TEXT: Record<ManagedManifestSource, string> = {
  selected: 'the managed project of the copy OpenClaw selected',
  'dangling-record': 'the managed project OpenClaw\'s install record names',
};

/**
 * PR A: the managed-pin evidence doctor's row AND the repair it recommends
 * both judge, so they reach the same verdict from the same evidence.
 *
 * `manifest` is the selected copy's (or the dangling record's) project
 * manifest, and nothing else. r25 (Sol r23 B2): when which copy OpenClaw
 * selected is unknown, the answer is that unknown — main's disk resolver
 * (`resolveRealtimeProjectDir`), whose scan plain-reads every copy's
 * package.json, the refused selected copy's included, is no longer asked
 * for a stand-in manifest. Nothing is re-read once the managed decision is
 * unknown.
 */
export interface ManagedPinEvidence {
  read: SelectedManagedManifest;
  manifest: Record<string, unknown> | null;
  /** Where `manifest` came from ('' when null). */
  sourceText: string;
  /**
   * r18: the byte/identity binding of `manifest`'s first read — the selected
   * (or dangling-record) project's own manifest, the only manifest read
   * (r25: no stand-in; null exactly when `manifest` is).
   */
  binding: ManifestBinding | null;
}

export function readManagedPinEvidence(
  home: string,
  evidence: { selected: SelectedRealtimeInstall } = readManagedPinReplacementEvidence(home),
): ManagedPinEvidence {
  const read = readSelectedManagedManifest(home, evidence);
  if (read.state === 'present') return { read, manifest: read.manifest, sourceText: MANAGED_MANIFEST_SOURCE_TEXT[read.source], binding: read.binding };
  return { read, manifest: null, sourceText: '', binding: null };
}

/**
 * r25 (Sol r23 B2): the managed project the managed-pin row and step compare
 * against, from the admitted evidence only — the real path of the managed
 * npm project that holds the selected copy (whose path, identity and version
 * came from the one bounded admission) in OpenClaw's exact managed layout
 * (r26, {@link managedProjectBindingOf}), or the one project a dangling
 * record names. Realpath and containment only: no file is read. It replaces main's
 * disk resolver (`resolveRealtimeProjectDir` → `scanRealtimeInstalls` /
 * `readPackageVersionAt`, plain path reads of each copy's package.json) in
 * Doctor's offer, the repair's preflight, every gate and the postflight;
 * sibling callers keep the resolver. Null when no managed project is bound
 * (observed none, or could not be verified; see managedPinProjectBinding).
 */
export function managedPinProjectDir(home: string, evidence: { selected: SelectedRealtimeInstall }): string | null {
  const b = managedPinProjectBinding(home, evidence);
  return b.state === 'project' ? b.dir : null;
}

/**
 * r26 (Sol r24 SHOULD-FIX 1): {@link managedPinProjectDir} as three answers,
 * so a gate can tell "the selected copy is observed in no managed project"
 * from "its managed project could not be re-verified" (a realpath error, an
 * untrusted projects folder, a position outside OpenClaw's layout). A
 * dangling record binds through {@link danglingRecordProjectDir}; it giving
 * no project is reported as could not be verified, never as observed.
 */
export function managedPinProjectBinding(home: string, evidence: { selected: SelectedRealtimeInstall }): ManagedProjectBinding {
  const s = evidence.selected;
  if (s.state === 'selected') return managedProjectBindingOf(home, s.dir);
  if (s.state === 'none' && s.danglingDirs?.length) {
    const b = danglingRecordProjectBinding(home, evidence);
    return b.state === 'none' ? { state: 'unknown', reason: 'the managed project the install record names could not be verified' } : b;
  }
  return { state: 'none' };
}

/**
 * Why no managed manifest was measured, as fixed text naming the evidence
 * source (no path). '' when one was.
 */
export function describeUnmeasuredPins(read: SelectedManagedManifest): string {
  if (read.state === 'absent') {
    if (read.why === 'no-manifest') return `${MANAGED_MANIFEST_SOURCE_TEXT[read.source ?? 'selected']} has no package.json, so there are no managed pins`;
    return read.why === 'not-installed'
      ? 'realtime plugin not installed'
      : 'the copy OpenClaw selected is not in a managed npm project, so it has no managed pins';
  }
  if (read.state === 'unknown') {
    return read.why === 'manifest'
      ? `the package.json of ${MANAGED_MANIFEST_SOURCE_TEXT[read.source ?? 'selected']} ${read.reason}`
      : read.reason;
  }
  return '';
}

/** Where a managed-pin repair may write, or why it may not. */
export type ManagedManifestTarget =
  | { ok: true; projectDir: string; manifestPath: string }
  | { ok: false; why: 'folders-disagree' | 'manifest-not-plain-file' | 'no-record' };

/**
 * r15 (owner ruling, Jarvis 4a): a record whose copy is gone from disk still
 * names its managed project. PR A r27 (Sol r25 BLOCKER 2): only through the
 * same package-to-project relation as a live copy
 * ({@link managedProjectBindingOf}), proved without the missing leaf: for
 * each path the record names, the deepest EXISTING entry (r28, Sol r26
 * BLOCKER: walking up only past components whose `lstat` is ENOENT; that
 * entry must be a real directory — not a link, dangling or not, and not a
 * file) must have the real path `<projects>/<P>` — a direct child of
 * the contained projects folder — and the missing remainder must be,
 * lexically, exactly `node_modules/@drakon-systems/shieldcortex-realtime`
 * (the embedded package name's segments). Three answers:
 *  - `project`: every named path binds, all to the same project;
 *  - `none`: a named path is outside the projects folder, its whole project
 *    is gone too (the projects folder is the deepest existing ancestor and
 *    the rest is exactly `<P>/node_modules/<name>`), or the paths bind
 *    different projects (the caller's existing absence / disagreement rules);
 *  - `unknown`: an entry on the path exists but is not a real directory, an
 *    `lstat` failed with anything but ENOENT, the surviving folder could not
 *    be resolved, the projects folder cannot be trusted, or a path inside the projects folder
 *    is in any other position (an ancestor deeper or shallower than
 *    `<projects>/<P>`, another remainder). Never authorises a write.
 */
/** r28 (Sol r26 BLOCKER): an entry on the named path exists but is not a plain folder. */
export const DANGLING_ENTRY_DOUBT = 'the copy OpenClaw\'s install record names is gone, but an entry on its path still exists and is not a plain folder (a link, possibly dangling, or a file), so its managed project could not be identified';
/** r28: an entry on the named path could not be inspected (an `lstat` error other than ENOENT). */
export const DANGLING_UNINSPECTABLE_DOUBT = 'the copy OpenClaw\'s install record names is gone, and an entry on its path could not be inspected, so its managed project could not be identified';
export const DANGLING_LAYOUT_DOUBT = 'the copy OpenClaw\'s install record names is gone, and its path is inside the managed npm projects folder but not at <project>/node_modules/@drakon-systems/shieldcortex-realtime under a project that still exists, so its managed project could not be identified';
function danglingRecordProjectBinding(home: string, evidence: { selected: SelectedRealtimeInstall }): ManagedProjectBinding {
  const s = evidence.selected;
  if (s.state !== 'none' || !s.danglingDirs?.length) return { state: 'none' };
  // PR A r8 (Sol B3): only a contained projects folder binds (managedProjectsRoot).
  const root = managedProjectsRoot(home);
  if (root.state === 'missing') return { state: 'none' };
  if (root.state === 'unknown') return { state: 'unknown', reason: root.reason };
  const projects = root.dir;
  const suffix = ['node_modules', ...EMBEDDED_OPENCLAW_PLUGIN_PACKAGE.name.split('/')];
  const found = new Set<string>();
  let outside = false;
  for (const dir of s.danglingDirs) {
    const lexical = path.resolve(dir);
    // r28 (Sol r26 BLOCKER): "missing" means `lstat` ENOENT for every
    // component counted in the missing remainder — never a `realpath`
    // failure, which also covers an EXISTING entry that does not resolve (a
    // dangling `node_modules` link). The first entry that exists in any form
    // stops the walk, and it must be a real directory (not a link, not a
    // file); any other `lstat` error is doubt.
    let ancestor: string | null = null;
    let ancestorStat: fs.Stats | null = null;
    for (let cur = lexical; ; cur = path.dirname(cur)) {
      try {
        ancestorStat = fs.lstatSync(cur);
        ancestor = cur;
        break;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === 'ENOTDIR' || code === 'ELOOP') return { state: 'unknown', reason: DANGLING_ENTRY_DOUBT };
        if (code !== 'ENOENT') return { state: 'unknown', reason: DANGLING_UNINSPECTABLE_DOUBT };
      }
      if (path.dirname(cur) === cur) break;
    }
    if (ancestor === null || ancestorStat === null) return { state: 'unknown', reason: 'the managed project the install record names could not be resolved' };
    if (ancestorStat.isSymbolicLink() || !ancestorStat.isDirectory()) return { state: 'unknown', reason: DANGLING_ENTRY_DOUBT };
    let realAncestor: string;
    try {
      realAncestor = fs.realpathSync(ancestor);
    } catch {
      return { state: 'unknown', reason: 'the managed project the install record names could not be resolved' };
    }
    const rel = path.relative(projects, realAncestor);
    if (rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) {
      outside = true;
      continue;
    }
    const remainder = path.relative(ancestor, lexical);
    const missing = remainder ? remainder.split(path.sep) : [];
    const suffixIs = (tail: string[]): boolean => tail.length === suffix.length && suffix.every((segment, i) => tail[i] === segment);
    // The whole project is gone too (the projects folder is the deepest
    // existing ancestor, the rest exactly `<P>/node_modules/<name>`): no
    // project survives to bind or write — the caller's absence rules apply.
    if (rel === '' && missing.length === 1 + suffix.length && missing[0] !== '..' && suffixIs(missing.slice(1))) {
      outside = true;
      continue;
    }
    const exact = rel !== '' && !rel.includes(path.sep) && suffixIs(missing);
    if (!exact) return { state: 'unknown', reason: DANGLING_LAYOUT_DOUBT };
    found.add(path.join(projects, rel));
  }
  if (outside || found.size !== 1) return { state: 'none' };
  return { state: 'project', dir: [...found][0] };
}
/** The bound dangling project's folder, or null for any other answer. */
function danglingRecordProjectDir(home: string, evidence: { selected: SelectedRealtimeInstall }): string | null {
  const b = danglingRecordProjectBinding(home, evidence);
  return b.state === 'project' ? b.dir : null;
}

/**
 * #260 r12 (Sol): the one target check for a managed-pin repair, shared by the
 * repair and by doctor's advice for it. The folder must be the one the
 * preflight verified ({@link verifiedRealtimeProjectDir}) — and so must the
 * FILE: its package.json must be a regular file, not a link, whose real path
 * is that folder's own package.json. A link into a different project passed
 * the folder check and was then written through. Any doubt refuses.
 */
export function managedManifestTarget(
  home: string,
  evidence: { selected: SelectedRealtimeInstall },
  projectDir: string | null,
): ManagedManifestTarget {
  const verified = verifiedRealtimeProjectDir(home, evidence) ?? danglingRecordProjectDir(home, evidence);
  // r15 (owner decision, Jarvis 4b): no record names any copy — refuse; see noRecordPinDoor.
  if (evidence.selected.state === 'none' && !evidence.selected.dangling) return { ok: false, why: 'no-record' };
  if (!verified || !projectDir) return { ok: false, why: 'folders-disagree' };
  try {
    if (fs.realpathSync(projectDir) !== verified) return { ok: false, why: 'folders-disagree' };
  } catch {
    return { ok: false, why: 'folders-disagree' };
  }
  const manifestPath = path.join(verified, 'package.json');
  try {
    const named = path.join(projectDir, 'package.json');
    const st = fs.lstatSync(named);
    if (st.isSymbolicLink() || !st.isFile() || fs.realpathSync(named) !== manifestPath) {
      return { ok: false, why: 'manifest-not-plain-file' };
    }
  } catch {
    return { ok: false, why: 'manifest-not-plain-file' };
  }
  return { ok: true, projectDir: verified, manifestPath };
}

/**
 * r15 (Jarvis 4b): the door for the no-record refusal, shared by the repair and
 * doctor. OpenClaw's reinstall keeps a stale dependency pin (it re-imports only
 * its overrides), so the install alone does not heal this: name the pins and
 * the file, then the install, then doctor. The path is on its own line,
 * `~`-relative and escaped, never on a command line.
 */
export function noRecordPinDoor(home: string, projectDir: string, manifest: unknown, version: string | null): string {
  const pins = findLatentEoverridePins(manifest);
  const shown = homeRelativePath(home, path.join(projectDir, 'package.json'));
  return 'No install record names the managed project holding these pins, so repair will not rewrite it (an owner decision), and a reinstall alone keeps them. ' +
    (pins.length ? `Remove ${pins.map((p) => `dependencies.${p}`).join(', ')} (and the same names from openclaw.managedPeerDependencies, if listed) from that project's package.json, then run` : 'Run') +
    ` \`${realtimePluginInstallCommand(version)}\`, then \`openclaw gateway restart\`, then \`shieldcortex doctor\` to confirm.\nFile: ${quotedHostText(shown)}`;
}

/**
 * PR A r3 (Sol B4): `file` shown `~`-relative when it is under the home —
 * the lexical home OR its real path. A path read back through `realpath`
 * (macOS `/var` → `/private/var`, a linked home) is still under the home.
 */
export function homeRelativePath(home: string, file: string): string {
  const roots = [path.resolve(home)];
  try {
    const real = fs.realpathSync(home);
    if (real !== roots[0]) roots.push(real);
  } catch { /* the lexical home only */ }
  for (const root of roots) {
    if (root === path.sep) continue;
    if (file.startsWith(root + path.sep)) return `~${file.slice(root.length)}`;
  }
  return file;
}

/**
 * Host text for a fix or detail line: one line, quoted, with backticks and
 * quotes escaped — nothing a command-span or line parser can pick up. Shared
 * by doctor's rows and the no-record door (PR A r3, Sol S2).
 */
export function quotedHostText(text: string): string {
  return `"${safeForReason(text).replace(/[`"]/g, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`)}"`;
}

/**
 * PR A r22 (Sol r20 SF1): {@link managedManifestTarget}'s final check,
 * three-state: `differs` only for an observed link / non-regular file / other
 * real path; an lstat or realpath error is `unverifiable`, and so is a second
 * look that sees nothing definitive. Shared by the repair's gates, its first
 * bind and Doctor's repair offer (managed-pin only).
 */
export function managedTargetFileRecheck(projectDir: string, manifestPath: string): { outcome: 'same' | 'differs' | 'unverifiable'; what: string } {
  const named = path.join(projectDir, 'package.json');
  let st: fs.Stats;
  try {
    st = fs.lstatSync(named);
  } catch {
    return { outcome: 'unverifiable', what: 'its package.json could not be inspected again' };
  }
  if (st.isSymbolicLink() || !st.isFile()) return { outcome: 'differs', what: 'its package.json was replaced (it is now a link or not a regular file)' };
  let real: string;
  try {
    real = fs.realpathSync(named);
  } catch {
    return { outcome: 'unverifiable', what: 'its package.json could not be resolved again' };
  }
  if (real !== manifestPath) return { outcome: 'differs', what: 'its package.json now resolves to another file' };
  return { outcome: 'unverifiable', what: 'its package.json could not be confirmed again' };
}

/**
 * PR A r22 (Sol r20 SF1): the first bind for the managed-pin repair and
 * Doctor's offer — {@link managedManifestTarget}, with its non-plain answer
 * split: `manifest-not-plain-file` only when that was observed,
 * `manifest-unverifiable` when the file could not be inspected. The shared
 * function keeps its contract. r23 (Sol r21 SF1): likewise `folders-disagree`
 * only when two resolved folders differ; `folders-unverifiable` when the
 * caller's project is null, the selected copy confirms none, or a realpath
 * failed. r25 (Sol r23 B2): the managed callers pass
 * {@link managedPinProjectDir} (the admitted evidence), not main's resolver.
 */
export function managedManifestTargetBound(
  home: string,
  evidence: { selected: SelectedRealtimeInstall },
  projectDir: string | null,
): ManagedManifestTarget | { ok: false; why: 'manifest-unverifiable' | 'folders-unverifiable' } {
  const target = managedManifestTarget(home, evidence, projectDir);
  // r23 (Sol r21 SF1): the shared answer `folders-disagree` also covers a
  // resolver that returned no project, a selected copy that confirms none,
  // and a realpath that failed. "Disagree" only when both folders were
  // resolved and are different; otherwise the plugin folder could not be
  // verified.
  if (!target.ok && target.why === 'folders-disagree') {
    if (!projectDir) return { ok: false, why: 'folders-unverifiable' };
    const verified = verifiedRealtimeProjectDir(home, evidence) ?? danglingRecordProjectDir(home, evidence);
    if (!verified) return { ok: false, why: 'folders-unverifiable' };
    let real: string;
    try {
      real = fs.realpathSync(projectDir);
    } catch {
      return { ok: false, why: 'folders-unverifiable' };
    }
    return real !== verified ? target : { ok: false, why: 'folders-unverifiable' };
  }
  if (target.ok || target.why !== 'manifest-not-plain-file' || !projectDir) return target;
  let verified: string;
  try {
    verified = path.join(fs.realpathSync(projectDir), 'package.json');
  } catch {
    return { ok: false, why: 'manifest-unverifiable' };
  }
  return managedTargetFileRecheck(projectDir, verified).outcome === 'differs' ? target : { ok: false, why: 'manifest-unverifiable' };
}

/**
 * Re-check, right before a write, that a target {@link managedManifestTarget}
 * approved still holds: the folder's real path is unchanged and its
 * package.json is still a regular file, not a link. False on any doubt.
 */
export function managedManifestTargetStillHolds(target: { projectDir: string; manifestPath: string }): boolean {
  try {
    if (fs.realpathSync(target.projectDir) !== target.projectDir) return false;
    const st = fs.lstatSync(target.manifestPath);
    return !st.isSymbolicLink() && st.isFile();
  } catch {
    return false;
  }
}

/** A manifest read bound to the file it came from (see {@link readBoundManifest}). */
export interface BoundManifestRead {
  text: string;
  dev: number;
  ino: number;
  size: number;
  mtimeMs: number;
  sha256: string;
  /** The file's owner and mode bits, for a replacement that keeps them (r15). */
  uid: number;
  gid: number;
  mode: number;
}

/**
 * #260 r13 (Sol): read `file` through ONE descriptor opened without following
 * a link (`O_NOFOLLOW`; where the platform has none, an lstat gate first),
 * and record that descriptor's identity — dev, inode, size, mtime — and a
 * sha256 of exactly the bytes read. Callers parse from `text`, so what they
 * write back derives from the file {@link boundManifestUnchanged} re-checks.
 * Throws on a link, a non-regular file, or any read error.
 */
export function readBoundManifest(file: string): BoundManifestRead {
  const noFollow = fs.constants.O_NOFOLLOW;
  if (typeof noFollow !== 'number') {
    const st = fs.lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile()) throw new Error('package.json is not a plain file');
  }
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (typeof noFollow === 'number' ? noFollow : 0));
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error('package.json is not a plain file');
    const bytes = fs.readFileSync(fd);
    return {
      text: bytes.toString('utf-8'),
      dev: st.dev,
      ino: st.ino,
      size: st.size,
      mtimeMs: st.mtimeMs,
      sha256: createHash('sha256').update(bytes).digest('hex'),
      uid: st.uid,
      gid: st.gid,
      mode: st.mode,
    };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Re-check, right before a write, that `file` is still the file `read` came
 * from with the same bytes: its entry is not a link, has the same dev, inode,
 * size and mtime, and a fresh bound read has the same identity and sha256. A
 * different regular file (new inode) or the same inode rewritten fails it.
 * False on any doubt.
 */
export function boundManifestUnchanged(file: string, read: BoundManifestRead): boolean {
  try {
    const st = fs.lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile()) return false;
    if (st.dev !== read.dev || st.ino !== read.ino || st.size !== read.size || st.mtimeMs !== read.mtimeMs) return false;
    const again = readBoundManifest(file);
    return again.dev === read.dev && again.ino === read.ino && again.sha256 === read.sha256;
  } catch {
    return false;
  }
}
