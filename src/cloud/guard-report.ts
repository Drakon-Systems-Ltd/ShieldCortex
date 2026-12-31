/**
 * The guard report on the Cloud check-in: which agents on this computer
 * ShieldCortex can guard, and whether each one's guard is on.
 *
 * It holds the package version and, for each agent, a kind and one of three
 * words. Nothing else: no commands, file names, paths, project or profile
 * names, or config values.
 *
 * - `on`       doctor's own readings all agree: the guard is connected, set to
 *              enforce by a signed config, reported as enforcing by the agent's
 *              current process, and not an older copy.
 * - `off`      shown to be off: switched off, not loaded, or not connected, for
 *              every profile found, and no current report says otherwise.
 * - `unknown`  everything else: watch-only, enforce-when-ready, and settings and
 *              a current report that disagree.
 *
 * No rule is written here a second time. The posture comes from
 * guard/posture-switch.ts, the self-reports from posture/, the Claude Code hook
 * from setup/settings-hooks.ts, and plugin versions and copies from the readers
 * doctor's rows use. This file only reads, and starts no process.
 */
import { createHash } from 'crypto';
import fs from 'fs';
import { createRequire } from 'module';
import os from 'os';
import path from 'path';
import semver from 'semver';
import {
  defaultOpenClawConfigPath,
  readPostureInputs,
  resolvePlanePostures,
  type PlaneId,
  type PlaneResult,
  type PostureInputs,
  type ReadPostureOptions,
} from '../guard/posture-switch.js';
import { readInstalledRealtimePluginVersion } from '../integrations/openclaw-plugin-state.js';
import {
  DEFAULT_MAX_AGE_MS,
  GATE_RUNTIMES,
  isValidProfileId,
  postureLevel,
  rollupRecords,
  summarisePosture,
  type GateRuntimeId,
  type PostureRecord,
} from '../posture/posture-record.js';
import { hermesEnvironment, hermesPluginRoots, hintDirsInRoot, resolveHermesHome } from '../setup/hermes-plugins.js';
import { hermesPluginCopyStale, hermesPluginSourceDir } from '../setup/hermes-refresh.js';
import { hookCommandNamesPath, hookCommandResolves } from '../setup/hook-command-resolution.js';
import { HERMES_AGENT_HOME_MARKERS, openclawBinaryOnDisk, scanHostTable, type HostId } from '../setup/host-table.js';
import { checkedSettingsFile, claudeSettingsTarget, hooksSwitchedOff, inspectPreToolUseHooks, isGuardView } from '../setup/settings-hooks.js';

export type GuardState = 'on' | 'off' | 'unknown';

export interface GuardReport {
  guard_version: string;
  agents: Array<{ kind: GateRuntimeId; guard: GuardState }>;
}

/** For tests. The check-in passes only the home, so every reading is doctor's default. */
export interface GuardReportOptions extends ReadPostureOptions {
  packageVersion?: string;
  readHermesHash?: () => string | null;
}

/** The versions Cloud accepts. It throws away the whole report for any other. */
const ACCEPTED_VERSION = /^\d{1,5}\.\d{1,5}\.\d{1,5}(-[0-9A-Za-z.-]{1,32})?$/;

const PACKAGE_VERSION: unknown = (createRequire(import.meta.url)('../../package.json') as { version?: unknown }).version;

const HOST_AND_PLANE: Record<GateRuntimeId, { host: HostId; plane: PlaneId }> = {
  claude_code: { host: 'claude', plane: 'claude' },
  openclaw: { host: 'openclaw', plane: 'openclaw' },
  hermes: { host: 'hermes', plane: 'hermes' },
};

interface Reading {
  home: string;
  openclawPath: string | null;
  packageVersion: string;
  hermesHash: () => string | null;
  inputs: PostureInputs;
  plane: PlaneResult | undefined;
  /** The signed config can be read and its signature holds. */
  configTrusted: boolean;
  /** This agent's tool-gate records. */
  records: PostureRecord[];
}

/**
 * The report, or null when this version is not one Cloud accepts. Throws when
 * the shared readings cannot be made; the caller then sends no report. A
 * failure while judging one agent makes that agent `unknown`.
 */
export function buildGuardReport(opts: GuardReportOptions = {}): GuardReport | null {
  const packageVersion = opts.packageVersion ?? PACKAGE_VERSION;
  if (typeof packageVersion !== 'string' || !ACCEPTED_VERSION.test(packageVersion)) return null;

  const home = opts.home ?? os.homedir();
  const openclawPath = opts.openclawPath === undefined ? defaultOpenClawConfigPath() : opts.openclawPath;
  // The same answer doctor gets, without starting `which`.
  const hostDeps = { openclawBinaryPresent: openclawBinaryOnDisk, ...opts.collect?.hostDeps };
  const inputs = readPostureInputs({ home, configDir: opts.configDir, openclawPath, collect: { ...opts.collect, hostDeps } });
  const posture = resolvePlanePostures(inputs);
  const hosts = scanHostTable(home, hostDeps).rows;

  const agents: GuardReport['agents'] = [];
  for (const kind of GATE_RUNTIMES) {
    const { host, plane } = HOST_AND_PLANE[kind];
    const records = inputs.postureRecords.filter((r) => r.runtime === kind && r.plane === 'tool-gate');
    // On this computer, or a process that is not shown to be gone reported here.
    const here = hosts.some((h) => h.id === host && h.present) || records.some((r) => !r.stale && r.key.instance !== null);
    if (!here) continue;
    let guard: GuardState;
    try {
      guard = JUDGE[kind]({
        home,
        openclawPath,
        packageVersion,
        hermesHash: opts.readHermesHash ?? packagedHermesPluginHash,
        inputs,
        plane: posture.planes.find((p) => p.plane === plane),
        configTrusted: posture.signed !== null && posture.integrity !== 'unsigned',
        records,
      });
    } catch {
      guard = 'unknown';
    }
    agents.push({ kind, guard });
  }
  return { guard_version: packageVersion, agents };
}

const JUDGE: Record<GateRuntimeId, (r: Reading) => GuardState> = {
  claude_code: judgeClaudeCode,
  openclaw: judgeOpenClaw,
  hermes: judgeHermes,
};

// ── Claude Code ─────────────────────────────────────────────────────────────

function judgeClaudeCode(r: Reading): GuardState {
  const hook = claudeHook(r.home, r.inputs.claudeWired);
  if (hook !== 'connected') return hook === 'none' ? offUnlessReported(r.records) : 'unknown';
  if (!r.configTrusted || !r.plane) return 'unknown';
  if (r.plane.posture === 'off') return offUnlessReported(r.records);
  if (r.plane.posture !== 'enforce' || !summarisePosture(r.records).green) return 'unknown';
  // A session that ended with an older hook stays a current record for a day,
  // so only the newest call has to be up to date.
  const newest = rollupRecords(r.records)
    .map((x) => x.runtime_loaded)
    .sort((a, b) => Date.parse(b.observed_at ?? '') - Date.parse(a.observed_at ?? ''))[0];
  return notOlder(newest?.plugin_identity?.version, r.packageVersion) ? 'on' : 'unknown';
}

/**
 * Whether Claude Code runs the guard, by the readings behind doctor's Hooks row.
 * `named` is doctor's looser posture reading: the settings mention ShieldCortex
 * under PreToolUse at all.
 */
function claudeHook(home: string, named: boolean): 'connected' | 'none' | 'unsure' {
  let text: string;
  try {
    text = fs.readFileSync(checkedSettingsFile(claudeSettingsTarget(home)), 'utf-8');
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? 'none' : 'unsure';
  }
  const settings = JSON.parse(text) as unknown;
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) return 'unsure';
  const switchedOff = hooksSwitchedOff(settings);
  if (switchedOff) return switchedOff.malformed ? 'unsure' : 'none';
  const views = inspectPreToolUseHooks(settings);
  // Named in a form that is not ours, such as a wrapper script: it may run.
  if (views.length === 0) return named ? 'unsure' : 'none';
  if (!views.some(isGuardView)) return 'unsure';
  // A command that names no path (`shieldcortex`, the old `npx shieldcortex`) can
  // only be looked up by starting a shell, and setup writes the full path: not
  // proven here.
  return views.every((v) => hookCommandNamesPath(v.command) && hookCommandResolves(v.command)) ? 'connected' : 'unsure';
}

// ── OpenClaw ────────────────────────────────────────────────────────────────

function judgeOpenClaw(r: Reading): GuardState {
  const oc = r.inputs.openclaw;
  const { openclawPath } = r;
  if (oc.state !== 'ok' || openclawPath === null) return 'unknown';
  // Settings merged in from other files are not in what was read.
  if (JSON.stringify(oc.raw).includes('"$include"')) return 'unknown';
  // No plugin entry, or a disabled one. A gateway keeps what it loaded until it
  // restarts, so its report has to agree. These settings answer for their own
  // profile only.
  const off = () => (otherOpenClawHomesReport(r, openclawPath) ? offUnlessReported(r.records) : 'unknown');
  if (!r.plane || r.plane.dormant) return off();
  if (!r.configTrusted) return 'unknown';
  if (r.plane.posture === 'off') return off();
  // The running process, the plugin on disk and this package, as doctor's two
  // plugin version rows compare them.
  const onDisk = readInstalledRealtimePluginVersion(path.dirname(path.dirname(openclawPath)));
  const current = notOlder(onDisk, r.packageVersion);
  const state = weakestProfile(r.records, (x) => current && x.runtime_loaded.plugin_identity?.version === onDisk);
  // The settings read here do not say off, so a report that does is a
  // disagreement: `unknown`.
  return state === 'on' && r.plane.posture === 'enforce' && everyProfileReports(['default'], r.records) && otherOpenClawHomesReport(r, openclawPath) ? 'on' : 'unknown';
}

/**
 * Every OpenClaw home beside the one whose settings were read
 * (`~/.openclaw-<profile>`, where `openclaw --profile` keeps its state) has a
 * report that was judged. Throws when a directory cannot be read, which is
 * `unknown`.
 */
function otherOpenClawHomesReport(r: Reading, openclawPath: string): boolean {
  const home = path.dirname(path.dirname(openclawPath));
  const others = listed(home)
    .filter((name) => name.startsWith('.openclaw-') && listed(path.join(home, name)).includes('openclaw.json'))
    .map((name) => name.slice('.openclaw-'.length));
  // The main profile reports as `default`: another home of that name cannot be told apart.
  return !others.some((name) => name.toLowerCase() === 'default') && everyProfileReports(others, r.records);
}

// ── Hermes ──────────────────────────────────────────────────────────────────

function judgeHermes(r: Reading): GuardState {
  if (r.records.length > 0 && r.records.every((x) => x.stale || x.runtime_loaded.value === 'unobserved') && noHermesPlugin(r)) return 'off';
  const hash = r.hermesHash();
  const state = weakestProfile(r.records, (x) => hash !== null && x.runtime_loaded.plugin_identity?.hash === hash);
  // One profile says off: another that says otherwise is a disagreement.
  if (state === 'off') return everyHermesHomeReports(r) ? offUnlessReported(r.records) : 'unknown';
  return state === 'on' && r.plane?.posture === 'enforce' && everyHermesHomeReports(r) && hermesCopiesCurrent(r.home) ? 'on' : 'unknown';
}

/**
 * Every Hermes home on this computer, the main one and each profile, has a
 * report that was judged. The collector only makes records for profiles that
 * reported, so a profile without the guard is seen here or not at all. It need
 * not hold its own copy: Hermes also loads plugins from the main home, and the
 * report carries the hash of what it loaded. Throws when a directory cannot be
 * read, which is `unknown`.
 */
function everyHermesHomeReports(r: Reading): boolean {
  const main = path.join(r.home, '.hermes');
  // The records and the host table are about ~/.hermes only.
  if (resolveHermesHome(hermesEnvironment(r.home)) !== main) return false;
  const profiles = path.join(main, 'profiles');
  const names = listed(profiles).filter((name) => isHermesHome(path.join(profiles, name)));
  if (isHermesHome(main)) names.push('default');
  return everyProfileReports(names, r.records);
}

/** The host table's markers, but `profiles` alone only holds other homes. */
function isHermesHome(dir: string): boolean {
  const names = listed(dir);
  return HERMES_AGENT_HOME_MARKERS.some((m) => m !== 'profiles' && names.includes(m));
}

/** Names in `dir`; none when it is missing or not a directory. */
function listed(dir: string): string[] {
  try {
    return fs.readdirSync(dir);
  } catch (err) {
    const { code } = err as NodeJS.ErrnoException;
    if (code === 'ENOENT' || code === 'ENOTDIR') return [];
    throw err;
  }
}

/**
 * No plugin directory for any profile found, each one looked up and missing, and
 * no other directory that could be a copy: Hermes goes by the manifest's name.
 * Throws when the profiles cannot be listed, which is `unknown`.
 */
function noHermesPlugin(r: Reading): boolean {
  const home = path.join(r.home, '.hermes');
  if (resolveHermesHome(hermesEnvironment(r.home)) !== home) return false;
  listed(path.join(home, 'profiles'));
  return hermesPluginRoots(home).every((root) => {
    try {
      return !fs.readdirSync(root).includes('shieldcortex') && hintDirsInRoot(root).length === 0;
    } catch (err) {
      return (err as NodeJS.ErrnoException).code === 'ENOENT';
    }
  });
}

/**
 * Each plugin root holds at most one copy that could be ours, and it is the
 * packaged one (the comparison behind doctor's `Hermes plugin` row). Doctor asks
 * Hermes which copy it loads by starting Python. Here the running process has
 * already answered that with the hash of the code it loaded.
 */
function hermesCopiesCurrent(home: string): boolean {
  return hermesPluginRoots(resolveHermesHome(hermesEnvironment(home))).every((root) => {
    const copies = hintDirsInRoot(root);
    return copies.length <= 1 && copies.every((dir) => {
      const { comparable, stale } = hermesPluginCopyStale(dir);
      return comparable && !stale;
    });
  });
}

/**
 * The hash a running Hermes plugin reports when its code is the packaged code:
 * `_plugin_hash` in plugins/hermes/shieldcortex/posture.py. Its version number
 * never changes, so only this tells an old copy from a current one.
 */
export function packagedHermesPluginHash(): string | null {
  const dir = hermesPluginSourceDir();
  try {
    const h = createHash('sha256');
    for (const name of fs.readdirSync(dir).sort()) {
      if (!name.endsWith('.py') && name !== 'plugin.yaml' && name !== 'plugin.yml') continue;
      const file = path.join(dir, name);
      if (!fs.statSync(file).isFile()) continue;
      h.update(`${name}\0`).update(fs.readFileSync(file));
    }
    return `sha256:${h.digest('hex')}`;
  } catch {
    return null;
  }
}

// ── Shared ──────────────────────────────────────────────────────────────────

function notOlder(version: string | null | undefined, than: string): boolean {
  return typeof version === 'string' && semver.valid(version) !== null && semver.gte(version, than);
}

/**
 * For settings, or a profile's report, that say off: `off`, unless a report disagrees or may. A report
 * agrees when it is current and says off. It has nothing to say when its process
 * has ended, or when it is a hook call from more than a day ago.
 */
function offUnlessReported(records: PostureRecord[]): GuardState {
  return records.every((r) => r.stale
    || r.runtime_loaded.value === 'unobserved'
    || (r.membership === 'current' && postureLevel(r) === 'off')
    || (r.liveness.value === 'per-call' && Date.parse(r.collected_at) - Date.parse(r.liveness.observed_at ?? '') > DEFAULT_MAX_AGE_MS)) ? 'off' : 'unknown';
}

/**
 * Every profile named here has a report that was judged, under a name of its
 * own, from a process that has not ended.
 */
function everyProfileReports(names: string[], records: PostureRecord[]): boolean {
  // The plugins report in lower case, and a name outside this grammar as `default`.
  const ids = names.map((name) => name.toLowerCase());
  if (!ids.every(isValidProfileId)) return false;
  // Two homes that report under one name cannot be told apart.
  if (new Set(ids).size !== ids.length) return false;
  const judged = new Set(rollupRecords(records).filter((x) => x.runtime_loaded.value !== 'unobserved').map((x) => x.profile));
  return ids.every((id) => judged.has(id));
}

/** One state for all of an agent's profiles: off if any is off, on only if all are. */
function weakestProfile(records: PostureRecord[], current: (r: PostureRecord) => boolean): GuardState {
  const states: GuardState[] = [];
  for (const profile of new Set(records.map((r) => r.profile))) {
    const mine = records.filter((r) => r.profile === profile);
    const judged = rollupRecords(mine);
    if (judged.length === 0) continue;
    if (judged.every((r) => postureLevel(r) === 'off')) states.push('off');
    else if (summarisePosture(mine).green && judged.every((r) => r.installed.value === 'yes' && current(r))) states.push('on');
    else states.push('unknown');
  }
  if (states.includes('off')) return 'off';
  return states.length > 0 && states.every((s) => s === 'on') ? 'on' : 'unknown';
}
