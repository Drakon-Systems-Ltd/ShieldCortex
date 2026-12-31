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
 * - `off`      shown to be off: switched off, not loaded, or not connected.
 * - `unknown`  everything else, watch-only and enforce-when-ready included.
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
  GATE_RUNTIMES,
  postureLevel,
  rollupRecords,
  summarisePosture,
  type GateRuntimeId,
  type PostureRecord,
} from '../posture/posture-record.js';
import { hermesEnvironment, hermesPluginRoots, hintDirsInRoot, resolveHermesHome } from '../setup/hermes-plugins.js';
import { hermesPluginCopyStale, hermesPluginSourceDir } from '../setup/hermes-refresh.js';
import { hookCommandResolves, needsAbsolutePathRepair } from '../setup/hook-command-resolution.js';
import { openclawBinaryOnDisk, scanHostTable, type HostId } from '../setup/host-table.js';
import { checkedSettingsFile, claudeSettingsTarget, hooksSwitchedOff, inspectPreToolUseHooks, isGuardView } from '../setup/settings-hooks.js';

export type GuardState = 'on' | 'off' | 'unknown';

export interface GuardReport {
  guard_version: string;
  agents: Array<{ kind: GateRuntimeId; guard: GuardState }>;
}

/** For tests. The check-in passes nothing, so every reading is doctor's default. */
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
  const hook = claudeHook(r.home);
  if (hook !== 'connected') return hook === 'none' ? 'off' : 'unknown';
  if (!r.configTrusted || !r.plane) return 'unknown';
  // The hook reads the config on every call, so the config decides `off`, not
  // what an earlier session said.
  if (r.plane.posture === 'off') return 'off';
  if (r.plane.posture !== 'enforce' || !summarisePosture(r.records).green) return 'unknown';
  // A session that ended with an older hook stays a current record for a day,
  // so only the newest call has to be up to date.
  const newest = rollupRecords(r.records)
    .map((x) => x.runtime_loaded)
    .sort((a, b) => Date.parse(b.observed_at ?? '') - Date.parse(a.observed_at ?? ''))[0];
  return notOlder(newest?.plugin_identity?.version, r.packageVersion) ? 'on' : 'unknown';
}

/** Whether Claude Code runs the guard, by the readings behind doctor's Hooks row. */
function claudeHook(home: string): 'connected' | 'none' | 'unsure' {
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
  if (views.length === 0) return 'none';
  if (!views.some(isGuardView)) return 'unsure';
  // A bare command name can only be looked up by starting a shell, and setup
  // writes the full path: not proven here.
  return views.every((v) => !needsAbsolutePathRepair(v.command) && hookCommandResolves(v.command)) ? 'connected' : 'unsure';
}

// ── OpenClaw ────────────────────────────────────────────────────────────────

function judgeOpenClaw(r: Reading): GuardState {
  const oc = r.inputs.openclaw;
  if (oc.state !== 'ok' || r.openclawPath === null) return 'unknown';
  // Settings merged in from other files are not in what was read.
  if (JSON.stringify(oc.raw).includes('"$include"')) return 'unknown';
  // No plugin entry. A gateway that still reports one has not restarted yet.
  if (!r.plane) return r.records.some((x) => !x.stale && x.runtime_loaded.value === 'yes') ? 'unknown' : 'off';
  if (r.plane.dormant) return 'off';
  if (!r.configTrusted) return 'unknown';
  if (r.plane.posture === 'off') return 'off';
  // The running process, the plugin on disk and this package, as doctor's two
  // plugin version rows compare them.
  const onDisk = readInstalledRealtimePluginVersion(path.dirname(path.dirname(r.openclawPath)));
  const current = notOlder(onDisk, r.packageVersion);
  const state = weakestProfile(r.records, (x) => current && x.runtime_loaded.plugin_identity?.version === onDisk);
  return state === 'on' && r.plane.posture !== 'enforce' ? 'unknown' : state;
}

// ── Hermes ──────────────────────────────────────────────────────────────────

function judgeHermes(r: Reading): GuardState {
  if (r.records.length > 0 && r.records.every((x) => x.stale || x.runtime_loaded.value === 'unobserved') && noHermesPlugin(r)) return 'off';
  const hash = r.hermesHash();
  const state = weakestProfile(r.records, (x) => hash !== null && x.runtime_loaded.plugin_identity?.hash === hash);
  if (state !== 'on') return state;
  return r.plane?.posture === 'enforce' && hermesCopiesCurrent(r.home) ? 'on' : 'unknown';
}

/** No plugin directory for any profile found, each one looked up and missing. */
function noHermesPlugin(r: Reading): boolean {
  const home = path.join(r.home, '.hermes');
  if (resolveHermesHome(hermesEnvironment(r.home)) !== home) return false;
  return hermesPluginRoots(home).every((root) => {
    try {
      return !fs.readdirSync(root).includes('shieldcortex');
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
