/**
 * One host table for setup, update, uninstall, and doctor.
 *
 * Presence is a home-dir probe, except OpenClaw also requires a real
 * `openclaw` binary — leftover ~/.openclaw after migrating off OpenClaw
 * is not an install. Wired is an artefact probe. Bound vs memory-only
 * is a product fact, not a live Guard measurement.
 *
 * Never enables Action Guard (the posture is asked separately, TTY only —
 * setup/action-guard-posture.ts, #509). Never grants conversation access. Never
 * invents an OpenClaw plugin entry. Never imports native memory.
 */
import { execSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import readline from 'readline/promises';
import { checkedSettingsFile, claudeSettingsTarget } from './settings-hooks.js';

export type HostId = 'claude' | 'openclaw' | 'hermes' | 'codex' | 'copilot';

export type HostKind = 'bound' | 'memory-only';

export interface HostRow {
  id: HostId;
  label: string;
  kind: HostKind;
  present: boolean;
  wired: boolean;
  wireCommand: string;
  unwireCommand: string;
}

export interface HostTable {
  home: string;
  rows: HostRow[];
}

/** Live Action Guard planes for the HOSTS headline. Product fact, not a switch. */
export type OpenClawGatePosture = 'enforcing' | 'observe-only' | 'off' | 'unknown';

export interface HostGatePlanes {
  /** Signed config is enabled AND enforce (warn-mode is not Enforce). */
  signedEnforce: boolean;
  /** Signed config enabled, even in warn-mode. OpenClaw liveGating uses this today. */
  signedEnabled: boolean;
  /**
   * #878: the signed posture is unknown — it depends on a signature adoption
   * that has not happened (an unsigned config.json, or one behind a symlink,
   * which is never adopted). `signedEnabled`/`signedEnforce` are then false
   * but mean "not proven", and the headline says `unknown`, never `off`. The
   * runtime holds an unadoptable file at the strict posture.
   */
  signedUnknown?: boolean;
  claudeWired: boolean;
  openclaw: OpenClawGatePosture;
  /**
   * #922: the `Action guard posture` row's verdict (hook, plugin and Hermes
   * self-report). When set, `mixed` is exactly a FAIL of that row. Unset, the
   * headline falls back to the hook/plugin rule below.
   */
  postureMismatch?: boolean;
  /**
   * #922: the posture the hook and plugin agree on (Hermes excluded), when the
   * verdict is supplied. `on` then needs it to enforce, so a box where both
   * planes resolve advisory is not headed "Guard on".
   */
  postureNodeReference?: 'off' | 'advisory' | 'enforce-when-ready' | 'enforce' | null;
}

export type GuardHeadline = 'off' | 'on' | 'mixed' | 'advisory' | 'unknown';

export interface HostTableDeps {
  openclawBinaryPresent?: (home: string) => boolean;
}

function labelFor(id: HostId): string {
  switch (id) {
    case 'claude': return 'Claude Code';
    case 'openclaw': return 'OpenClaw';
    case 'hermes': return 'Hermes';
    case 'codex': return 'Codex';
    case 'copilot': return 'Cursor / VS Code';
  }
}

function kindFor(id: HostId): HostKind {
  return id === 'codex' || id === 'copilot' ? 'memory-only' : 'bound';
}

function wireCommand(id: HostId): string {
  switch (id) {
    case 'claude': return 'shieldcortex setup';
    case 'openclaw': return 'shieldcortex openclaw install';
    case 'hermes': return 'shieldcortex hermes install';
    case 'codex': return 'shieldcortex codex install';
    case 'copilot': return 'shieldcortex copilot install';
  }
}

function unwireCommand(id: HostId): string {
  switch (id) {
    case 'claude': return 'shieldcortex setup uninstall';
    case 'openclaw': return 'shieldcortex openclaw uninstall';
    case 'hermes': return 'shieldcortex hermes uninstall';
    case 'codex': return 'shieldcortex codex uninstall';
    case 'copilot': return 'shieldcortex copilot uninstall';
  }
}

export function resolveTableHome(homeArg?: string): string {
  if (homeArg && homeArg.trim()) return path.resolve(homeArg);
  const oc = process.env.OPENCLAW_HOME;
  // OPENCLAW_HOME is the OpenClaw override, not the table home. Table home
  // stays os.homedir() so Claude/Hermes/Codex stay on the operator home.
  void oc;
  return os.homedir();
}

function openclawOperatorHome(home: string): string {
  const explicit = process.env.OPENCLAW_HOME?.trim();
  if (explicit) {
    if (/^~($|[\\/])/.test(explicit)) {
      const fallback = process.env.HOME?.trim() || process.env.USERPROFILE?.trim() || home;
      if (fallback && path.isAbsolute(fallback)) {
        return path.resolve(explicit.replace(/^~(?=$|[\\/])/, fallback));
      }
    } else if (path.isAbsolute(explicit)) {
      return path.resolve(explicit);
    }
  }
  return home;
}

function openclawHome(home: string): string {
  return path.join(openclawOperatorHome(home), '.openclaw');
}

function dirExists(p: string): boolean {
  try {
    return fs.existsSync(p);
  } catch {
    return false;
  }
}

function readText(p: string): string {
  try {
    return fs.readFileSync(p, 'utf8');
  } catch {
    return '';
  }
}

function claudePresent(home: string): boolean {
  return dirExists(path.join(home, '.claude')) || dirExists(path.join(home, '.claude.json'));
}

/**
 * Display only: does the PreToolUse list name ShieldCortex at all? The host
 * table and posture lines show this; no write is decided by it (update,
 * repair and doctor --repair use claudeHooksWiredState in settings-hooks.ts).
 * The file is read through the same validated target as every other Claude
 * settings reader, so a link out of the home reads as not wired.
 */
function claudeWired(home: string): boolean {
  let settingsPath: string;
  try {
    settingsPath = checkedSettingsFile(claudeSettingsTarget(path.resolve(home)));
  } catch {
    return false;
  }
  const raw = readText(settingsPath);
  if (!raw) return false;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return false;
  }
  if (!parsed || typeof parsed !== 'object') return false;
  const hooks = (parsed as { hooks?: unknown }).hooks;
  if (!hooks || typeof hooks !== 'object') return false;
  const pre = (hooks as { PreToolUse?: unknown }).PreToolUse;
  if (!Array.isArray(pre)) return false;
  return pre.some((entry) => {
    if (!entry || typeof entry !== 'object') return false;
    const inner = (entry as { hooks?: unknown }).hooks;
    if (!Array.isArray(inner)) return false;
    return inner.some((h) => {
      if (!h || typeof h !== 'object') return false;
      const cmd = (h as { command?: unknown }).command;
      return typeof cmd === 'string' && cmd.includes('shieldcortex');
    });
  });
}

/** Claude Code PreToolUse is a ShieldCortex command, not stray text + empty PreToolUse. */
export function claudeToolGateWired(homeArg?: string): boolean {
  return claudeWired(resolveTableHome(homeArg));
}

/**
 * Headline for the HOSTS table. `mixed` is the #922 `Action guard posture`
 * row failing (planes disagree) when that verdict is supplied, else one bound
 * plane enforcing and another observe-only/off — not "Guard off". `advisory` (#874)
 * is no plane enforcing while the Claude Code hook is wired and the signed
 * guard is enabled in Watch only: that hook still scans, warns, and denies the
 * catastrophic tier and the self-protection floor, so "off" was untrue.
 */
export function guardHeadlineFromPlanes(planes: HostGatePlanes): GuardHeadline {
  const claudeEnforcing = planes.claudeWired && planes.signedEnforce;
  const ocEnforcing = planes.signedEnabled && planes.openclaw === 'enforcing';
  const ocObserve = planes.openclaw === 'observe-only' || planes.openclaw === 'off';
  if (planes.postureMismatch === true) return 'mixed';
  // #878: an unknown signed posture is not off, whatever the planes below say.
  if (planes.signedUnknown === true) return 'unknown';
  const agreed = planes.postureMismatch === false ? planes.postureNodeReference ?? null : null;
  if (agreed !== null) {
    // #922: the resolved hook/plugin posture decides `on`.
    if (agreed === 'enforce' || agreed === 'enforce-when-ready') return 'on';
  } else {
    if (planes.postureMismatch === undefined && claudeEnforcing && ocObserve) return 'mixed';
    if (claudeEnforcing || ocEnforcing) return 'on';
  }
  if (claudePlaneAdvisory(planes)) return 'advisory';
  return 'off';
}

/** #874: Claude Code hook wired, signed guard enabled, Enforce not on (Watch only). */
export function claudePlaneAdvisory(planes: HostGatePlanes): boolean {
  return planes.claudeWired && planes.signedEnabled && !planes.signedEnforce;
}

export function claudePlaneEnforcing(planes: HostGatePlanes): boolean {
  return planes.claudeWired && planes.signedEnforce;
}

export function openclawPlaneEnforcing(planes: HostGatePlanes): boolean {
  return planes.signedEnabled && planes.openclaw === 'enforcing';
}

/**
 * Same candidate set as resolveOpenClawBinary, kept local so doctor table
 * scan does not load the OpenClaw installer. A leftover ~/.openclaw after
 * migrating to Hermes is not OpenClaw — TARS has the dir and no binary.
 */
function openclawBinaryPresent(home: string): boolean {
  if (openclawBinaryCandidates(home).some(dirExists)) return true;
  try {
    const found = execSync('which openclaw', {
      encoding: 'utf8',
      timeout: 5000,
      env: process.env,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    return Boolean(found && dirExists(found));
  } catch {
    return false;
  }
}

function openclawBinaryCandidates(home: string): string[] {
  return [
    path.join(home, '.npm-global', 'bin', 'openclaw'),
    '/usr/local/bin/openclaw',
    '/opt/homebrew/bin/openclaw',
    path.join(home, '.local', 'bin', 'openclaw'),
  ];
}

/**
 * The same probe without starting a process, for a caller that must not wait on
 * one (the Cloud check-in): the same candidates, then the PATH lookup `which`
 * does. Windows has no `which`, so there only the candidates count, as above.
 */
export function openclawBinaryOnDisk(home: string): boolean {
  if (openclawBinaryCandidates(home).some(dirExists)) return true;
  if (process.platform === 'win32') return false;
  return (process.env.PATH ?? '').split(path.delimiter).some((dir) => {
    const file = path.join(dir || '.', 'openclaw');
    try {
      fs.accessSync(file, fs.constants.X_OK);
      return fs.statSync(file).isFile();
    } catch {
      return false;
    }
  });
}

function openclawPresent(home: string, deps: HostTableDeps): boolean {
  const oc = openclawHome(home);
  if (!dirExists(path.join(oc, 'openclaw.json'))) return false;
  const probe = deps.openclawBinaryPresent ?? openclawBinaryPresent;
  return probe(openclawOperatorHome(home));
}

const OPENCLAW_PLUGIN_ID = 'shieldcortex-realtime';

function openclawPluginEnabled(config: unknown): boolean {
  if (!config || typeof config !== 'object') return false;
  const plugins = (config as { plugins?: unknown }).plugins;
  if (!plugins || typeof plugins !== 'object') return false;
  const entries = (plugins as { entries?: unknown }).entries;
  const allow = (plugins as { allow?: unknown }).allow;
  if (!entries || typeof entries !== 'object' || !Array.isArray(allow)) return false;
  const entry = (entries as Record<string, unknown>)[OPENCLAW_PLUGIN_ID];
  return Boolean(
    entry
    && typeof entry === 'object'
    && (entry as { enabled?: unknown }).enabled === true
    && allow.some((id) => id === OPENCLAW_PLUGIN_ID),
  );
}

function openclawPluginArtifactPresent(oc: string): boolean {
  const local = path.join(oc, 'extensions', OPENCLAW_PLUGIN_ID);
  if (
    dirExists(path.join(local, 'index.js'))
    && dirExists(path.join(local, 'openclaw.plugin.json'))
  ) return true;

  const projects = path.join(oc, 'npm', 'projects');
  try {
    return fs.readdirSync(projects).some((project) => dirExists(path.join(
      projects,
      project,
      'node_modules',
      '@drakon-systems',
      OPENCLAW_PLUGIN_ID,
      'package.json',
    )));
  } catch {
    return false;
  }
}

function openclawWired(home: string): boolean {
  const oc = openclawHome(home);
  let config: unknown;
  try {
    config = JSON.parse(readText(path.join(oc, 'openclaw.json')));
  } catch {
    return false;
  }
  // cortex-memory is a capture hook, not the tool gate. Require OpenClaw's
  // explicit enable+allow contract and plugin bytes it can actually resolve.
  return openclawPluginEnabled(config) && openclawPluginArtifactPresent(oc);
}

/** The files that make a directory a Hermes agent home, not just a directory. */
export const HERMES_AGENT_HOME_MARKERS: readonly string[] = ['config.yaml', 'config.yml', 'profiles', 'SOUL.md'];

/**
 * Whether `root` holds a real Hermes agent home (config, profiles, or
 * SOUL.md). The HOSTS table's presence rule, exported so doctor's Hermes rows
 * (#651) judge "absent" by the same markers instead of a second definition.
 */
export function hermesAgentHomeMarkersPresent(root: string): boolean {
  return HERMES_AGENT_HOME_MARKERS.some((m) => dirExists(path.join(root, m)));
}

function hermesPresent(home: string): boolean {
  const root = path.join(home, '.hermes');
  if (!dirExists(root)) return false;
  // A leftover ~/.hermes/ekho-state dir is not Hermes. Require a real
  // agent home (config, profiles, or SOUL.md). Jarvis 5.0.5 false-presented
  // from ekho-state alone with no hermes binary.
  return hermesAgentHomeMarkersPresent(root);
}

function hermesWired(home: string): boolean {
  return dirExists(path.join(home, '.hermes', 'plugins', 'shieldcortex', 'plugin.yaml'));
}

function codexPresent(home: string): boolean {
  return dirExists(path.join(home, '.codex'));
}

function codexWired(home: string): boolean {
  const toml = readText(path.join(home, '.codex', 'config.toml'));
  return /mcp_servers\.shieldcortex-memory/.test(toml);
}

function vscodeUserDirs(home: string): string[] {
  const platform = process.platform;
  if (platform === 'darwin') {
    return [
      path.join(home, 'Library', 'Application Support', 'Code', 'User'),
      path.join(home, 'Library', 'Application Support', 'Code - Insiders', 'User'),
    ];
  }
  if (platform === 'win32') {
    const app = process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming');
    return [
      path.join(app, 'Code', 'User'),
      path.join(app, 'Code - Insiders', 'User'),
    ];
  }
  return [
    path.join(home, '.config', 'Code', 'User'),
    path.join(home, '.config', 'Code - Insiders', 'User'),
  ];
}

function copilotPresent(home: string): boolean {
  if (dirExists(path.join(home, '.cursor'))) return true;
  return vscodeUserDirs(home).some((d) => dirExists(d));
}

function copilotWired(home: string): boolean {
  const files = [
    path.join(home, '.cursor', 'mcp.json'),
    ...vscodeUserDirs(home).map((d) => path.join(d, 'mcp.json')),
  ];
  return files.some((f) => {
    const t = readText(f);
    return t.includes('shieldcortex-memory') || (/shieldcortex/.test(t) && /mcpServers|"servers"/.test(t));
  });
}

function row(id: HostId, home: string, deps: HostTableDeps): HostRow {
  const present =
    id === 'claude' ? claudePresent(home) :
    id === 'openclaw' ? openclawPresent(home, deps) :
    id === 'hermes' ? hermesPresent(home) :
    id === 'codex' ? codexPresent(home) :
    copilotPresent(home);
  const wired =
    id === 'claude' ? claudeWired(home) :
    id === 'openclaw' ? openclawWired(home) :
    id === 'hermes' ? hermesWired(home) :
    id === 'codex' ? codexWired(home) :
    copilotWired(home);
  return {
    id,
    label: labelFor(id),
    kind: kindFor(id),
    present,
    wired: present && wired,
    wireCommand: wireCommand(id),
    unwireCommand: unwireCommand(id),
  };
}

export const HOST_IDS: readonly HostId[] = ['claude', 'openclaw', 'hermes', 'codex', 'copilot'];

/**
 * #613: the raw ShieldCortex artefact probe for one host, independent of
 * whether the host itself is present. Read-only. The posture record uses
 * this for `installed`; it says nothing about whether a runtime LOADED it.
 */
export function hostArtefactWired(id: HostId, homeArg?: string): boolean {
  const home = resolveTableHome(homeArg);
  switch (id) {
    case 'claude': return claudeWired(home);
    case 'openclaw': return openclawWired(home);
    case 'hermes': return hermesWired(home);
    case 'codex': return codexWired(home);
    case 'copilot': return copilotWired(home);
  }
}

export function scanHostTable(homeArg?: string, deps: HostTableDeps = {}): HostTable {
  const home = resolveTableHome(homeArg);
  return { home, rows: HOST_IDS.map((id) => row(id, home, deps)) };
}

export function presentUnwired(table: HostTable): HostRow[] {
  return table.rows.filter((r) => r.present && !r.wired);
}

export function wiredHosts(table: HostTable): HostRow[] {
  return table.rows.filter((r) => r.wired);
}

/** The full legend under the HOSTS table when a row shows a gate word (#651): `doctor --verbose` only (#1014). */
export const HOST_TABLE_GATE_LEGEND: readonly string[] = [
  '  Header Guard on/off/mixed/advisory: configured posture, not a live check. mixed = the Action guard',
  '  posture row fails: the Claude Code hook and OpenClaw plugin disagree, or a Hermes self-report is',
  '  looser than them. Otherwise: on = the hook and plugin agree on enforce (when unresolved: one',
  '  enforcing; OpenClaw counts only with signed actionGuard.enabled); advisory = not on,',
  '  Claude Code hook in Watch only; off = not on and the Claude Code hook not in Watch only',
  '  (OpenClaw observe-only does not make the header advisory).',
  '  Word after a host: its own configured gate. OpenClaw observe-only = entry not disabled but not',
  '  armed to block (enforce false, or actionGuard/interceptor disabled); off = entry disabled.',
  '  Claude Code advisory = hook wired, signed guard on in Watch only (ordinary dangerous calls run',
  '  with a logged warning; catastrophic calls and changes to the guard itself are still denied);',
  '  Claude Code off = hook wired, signed guard not on.',
  '  unknown (header or Claude Code) = the signed posture depends on a signature not yet adopted',
  '  (an unsigned or symlinked config.json; see the config integrity row) — not off.',
];

const SHORT_HEADLINE_LEGEND: Partial<Record<GuardHeadline, string>> = {
  on: '  Guard on: Action Guard is set to block dangerous calls.',
  off: "  Guard off: overall, not set to block. A tool's own setting can still differ.",
  mixed: '  Guard mixed: Action Guard is not the same everywhere on this host.',
};

/**
 * `enforcing` says no more than the row proves: an OpenClaw row reads only its
 * plugin entry, so it can say `enforcing` under a `Guard off` header. That
 * header line therefore gives the overall result only, not any tool's settings.
 * A Claude Code row on a tampered file reads the strict view, not what the hook
 * runs on. So the line says the tool still may not block. It does not point at
 * the header: `mixed` only reports disagreement and `unknown` confirms nothing.
 * `observe-only` covers a warning guard and a disabled one (#651, #1122), so
 * it never says the plugin is off; a policy lock overrides that entry.
 */
const SHORT_WORD_LEGEND: Record<string, string> = {
  enforcing: '  enforcing: one settings check lets that tool block, but it still may not.',
  advisory: '  advisory: Claude Code only warns, except on the worst calls and guard changes.',
  'observe-only': "  observe-only: OpenClaw's plugin settings turn blocking off, unless locked on.",
  off: '  off: Action Guard is not switched on for that tool.',
  unknown: '  unknown: doctor cannot confirm the signed settings yet. It does not mean off.',
};

/**
 * #1014: the default legend, one line per word this run shows. At most four:
 * the header, Claude Code's word, OpenClaw's word and the closing line. An
 * `advisory` or `unknown` header shares the line of the same row word.
 */
function shortGateLegend(headline: GuardHeadline, words: readonly string[], planes?: HostGatePlanes): string[] {
  // Enforce-when-ready only logs ordinary dangerous calls until it is ready.
  const head = headline === 'on' && planes?.postureNodeReference === 'enforce-when-ready'
    ? '  Guard on: set to block dangerous calls once its readiness checks pass.'
    : SHORT_HEADLINE_LEGEND[headline] ?? SHORT_WORD_LEGEND[headline];
  return [...new Set([
    head,
    ...words.map((w) => SHORT_WORD_LEGEND[w]),
    '  These are settings, not a live test. More: shieldcortex doctor --verbose',
  ])];
}

export function formatHostTable(
  table: HostTable,
  version?: string,
  planes?: HostGatePlanes,
  opts: { verbose?: boolean } = {},
): string[] {
  const lines: string[] = [];
  const headline = planes ? guardHeadlineFromPlanes(planes) : 'off';
  const guardLabel = headline === 'on' ? 'Guard on'
    : headline === 'mixed' ? 'Guard mixed'
      : headline === 'advisory' ? 'Guard advisory'
        : headline === 'unknown' ? 'Guard unknown' : 'Guard off';
  lines.push(version ? `ShieldCortex  ${version}    ${guardLabel}` : `ShieldCortex    ${guardLabel}`);
  lines.push('');
  const width = Math.max(...table.rows.map((r) => r.label.length), 10);
  for (const r of table.rows) {
    const present = r.present ? 'present' : 'absent ';
    const wired = !r.present ? '—' : r.wired ? 'wired   ' : 'not wired';
    const kind = r.kind === 'bound' ? 'memory + tool gate' : 'memory only — not a gate';
    const posture = rowGatePosture(r, planes);
    lines.push(`  ${r.label.padEnd(width)}  ${present}  ${wired}  ${kind}${posture ? `  ${posture}` : ''}`);
  }
  // #651: "Guard off" in the header beside "observe-only" on a row read as a
  // contradiction. They answer different questions; say so once, only when a
  // row actually shows a gate word. Display only — changes no posture. #651 r2:
  // the words below describe `guardHeadlineFromPlanes` and
  // `openclawGatePosture` as they are — observe-only is a collapsed label that
  // includes a disabled guard or interceptor. #922: Hermes feeds only `mixed`.
  const words = table.rows.map((r) => rowGatePosture(r, planes)).filter((w) => w !== undefined);
  if (words.length > 0) {
    lines.push('');
    lines.push(...(opts.verbose ? HOST_TABLE_GATE_LEGEND : shortGateLegend(headline, words, planes)));
  }
  const todo = presentUnwired(table);
  if (todo.length > 0) {
    lines.push('');
    lines.push('Unwired hosts on this box:');
    for (const r of todo) lines.push(`  ${r.wireCommand}`);
  }
  return lines;
}

function rowGatePosture(r: HostRow, planes?: HostGatePlanes): string | undefined {
  if (!planes || !r.present || r.kind !== 'bound') return undefined;
  if (r.id === 'claude') {
    if (!planes.claudeWired) return undefined;
    if (planes.signedUnknown === true) return 'unknown';
    return planes.signedEnforce ? 'enforcing' : claudePlaneAdvisory(planes) ? 'advisory' : 'off';
  }
  if (r.id === 'openclaw') {
    if (planes.openclaw === 'unknown') return undefined;
    return planes.openclaw;
  }
  return undefined;
}

export function isInteractiveTerminal(
  stdinIsTTY = Boolean(process.stdin.isTTY),
  stdoutIsTTY = Boolean(process.stdout.isTTY),
): boolean {
  return stdinIsTTY && stdoutIsTTY;
}

export async function promptYesNo(question: string, defaultYes = true): Promise<boolean> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const suffix = defaultYes ? ' [Y/n] ' : ' [y/N] ';
    const answer = (await rl.question(`${question}${suffix}`)).trim().toLowerCase();
    if (!answer) return defaultYes;
    if (answer === 'y' || answer === 'yes') return true;
    if (answer === 'n' || answer === 'no') return false;
    return defaultYes;
  } finally {
    rl.close();
  }
}

export const NAMED_REPAIR_JOBS = [
  'wire-claude',
  'wire-openclaw',
  'wire-hermes',
  'wire-codex',
  'wire-copilot',
] as const;

export type NamedRepairJob = typeof NAMED_REPAIR_JOBS[number];

export function repairJobsFor(table: HostTable): NamedRepairJob[] {
  const jobs: NamedRepairJob[] = [];
  for (const r of presentUnwired(table)) {
    jobs.push(`wire-${r.id}` as NamedRepairJob);
  }
  return jobs;
}

export async function wireHost(id: HostId): Promise<void> {
  switch (id) {
    case 'claude': {
      const { setupClaudeMd } = await import('./claude-md.js');
      await setupClaudeMd({});
      return;
    }
    case 'openclaw': {
      const { handleOpenClawCommand } = await import('./openclaw.js');
      await handleOpenClawCommand('install');
      return;
    }
    case 'hermes': {
      const { installHermes } = await import('./hermes.js');
      await installHermes();
      return;
    }
    case 'codex': {
      const { installCodex } = await import('./codex.js');
      await installCodex();
      return;
    }
    case 'copilot': {
      const { installCopilot } = await import('./copilot.js');
      await installCopilot();
      return;
    }
  }
}

export async function offerUnwiredHosts(opts: {
  autoApprove?: boolean;
  mode: 'setup' | 'update';
  home?: string;
}): Promise<HostId[]> {
  const table = scanHostTable(opts.home);
  const todo = presentUnwired(table);
  if (todo.length === 0) return [];

  const wired: HostId[] = [];
  const tty = isInteractiveTerminal();
  if (!tty && !opts.autoApprove) {
    console.log('');
    console.log(opts.mode === 'update'
      ? 'Update does not silently wire new hosts. Present but not wired:'
      : 'Non-interactive: not wiring. Present but not wired:');
    for (const r of todo) console.log(`  ${r.label}  →  ${r.wireCommand}`);
    console.log('Run `shieldcortex setup` in a terminal, or pass --install-detected.');
    return [];
  }

  if (!opts.autoApprove) {
    const any = await promptYesNo('Wire the unwired hosts?', true);
    if (!any) {
      console.log('Skipped. Re-run `shieldcortex setup` any time.');
      return [];
    }
  }
  for (const r of todo) {
    const ok = opts.autoApprove
      ? true
      : await promptYesNo(`Install ShieldCortex for ${r.label}?`, true);
    if (!ok) continue;
    console.log('');
    await wireHost(r.id);
    wired.push(r.id);
    console.log('');
  }
  return wired;
}

export function writeRepairAgentBrief(jobs: NamedRepairJob[], dest: string): void {
  const body = [
    '# ShieldCortex bounded repair brief',
    '',
    'Action Guard stays off. Do not enable it. Do not grant conversation access.',
    'Do not import native memory. Do not restart a live gateway unless the operator is idle and asked.',
    '',
    'Named jobs only:',
    ...jobs.map((j) => `- ${j}`),
    '',
    'If a job is not in this list, stop.',
    '',
  ].join('\n');
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, body, { mode: 0o600 });
}

export async function runNamedRepairJobs(jobs: NamedRepairJob[]): Promise<HostId[]> {
  const done: HostId[] = [];
  for (const job of jobs) {
    const id = job.replace(/^wire-/, '') as HostId;
    if (!HOST_IDS.includes(id)) continue;
    await wireHost(id);
    done.push(id);
  }
  return done;
}
