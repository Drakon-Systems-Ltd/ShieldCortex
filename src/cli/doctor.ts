/**
 * ShieldCortex Doctor — Installation health checker.
 * Runs diagnostics and reports issues with actionable fixes.
 */

import fs from 'fs';
import path from 'path';
import os from 'os';
import semver from 'semver';
import { execFileSync } from 'child_process';
import { createRequire } from 'module';
import { pathToFileURL } from 'url';
import { REQUIRED_HOOK_NAMES, checkedSettingsFile, claudeSettingsTarget, hooksSwitchedOff, inspectPreToolUseHooks, isGuardView, isOwnedHookCommand, reconcileWiredClaudeHooks } from '../setup/settings-hooks.js';
import { hookCommandResolves, hookCommandTrust } from '../setup/hook-command-resolution.js';
import {
  resolveRealtimePluginInstallPath,
  readInstalledRealtimePluginVersion,
  findEoverrideRiskPins,
  prepareManagedReplacement,
  readManagedPinConfig,
  realtimePluginPolicyFrom,
  resolveManagedPinScope,
  MANAGED_PIN_CONFIG_LABEL,
  POLICY_EXCLUSION_TEXT,
} from '../integrations/openclaw-plugin-state.js';
import {
  canonicalProjectDirFromIndex,
  gatherReconcileInput,
  planReconcileActions,
  reconcilePluginState,
  REALTIME_PLUGIN_ID,
  safeForReason,
  type ReconcileInput,
  type ReconcileVerdict,
} from '../integrations/openclaw-plugin-index.js';
import {
  readConversationAccess,
  describeConversationAccess,
  conversationAccessFix,
} from '../integrations/openclaw-conversation-access.js';
import {
  readOpenClawHostVersion,
  evaluateEnforcementSupport,
  describeEnforcementSupport,
} from '../integrations/openclaw-conversation-capability.js';
import { parseRegistrationsSince, parseLogLinePid } from '../integrations/openclaw-gateway-roster.js';
import { readRunningGatewayProcess } from '../integrations/openclaw-gateway-process.js';
import { nativeBindingDisplayRemediation, nativeBindingRemediation, resolveSelfInstallDir } from '../setup/native-binding.js';
import {
  hermesEnvironment,
  protectedDirs,
  scanHermesPluginCopies,
  undeterminedSummary,
  type HermesPluginCopy,
  type HermesPluginRootScan,
  type HermesPluginScan,
  type HermesEnvironment,
  type HermesProjectState,
  type HermesScanOptions,
} from '../setup/hermes-plugins.js';
// The staleness comparator `update`'s Hermes step decides on, so this row and
// that step can never disagree about the same host (#576).
import { hermesPluginCopyStale } from '../setup/hermes-refresh.js';
import { acquireUpdateLock, updateLockPath, type UpdateLock } from '../setup/host-swap.js';
// The filesystem readers the #569 repair is built on, shared with `update`'s
// Hermes refresh (#576) so "I could not look" cannot decay into "there is
// nothing there" in one of the two.
import {
  deviceUnder,
  findLinkInTree,
  lstatAnswer,
  pathContains,
  realPathAnswer,
  releaseReservation,
  reserveBackupDir,
  SYMLINK_PREFLIGHT_ENTRY_BUDGET,
} from '../setup/fs-answers.js';
import { isNativeModuleLoadError, NativeModuleLoadError } from '../database/native-load-classify.js';
// The typed lazy loader — the SAME one every real database open goes through
// (database/init.ts). Importing it adds no static edge doctor did not already
// have (init.js reaches it), and it requires nothing at module evaluation, so
// `doctor` still dispatches on a host whose engine package is unloadable.
import { getBetterSqlite3 } from '../database/better-sqlite3-guard.js';
import {
  evaluateHostContract,
  openClawConfigUsesInclude,
  parseHermesMemoryBlock,
  readInjectModeStrict,
  resolveClaudeCodeEvidence,
  resolveHermesEvidence,
  resolveOpenClawEvidence,
  resolveOpenClawMemorySearchState,
  INJECT_MODES,
  SIDECAR_POSTURE,
  type ArtifactProbe,
  type HermesProfileProbe,
  type HostRuntimeEvidence,
  type HostRuntimeId,
  type OpenClawHookArtifacts,
  type ProbeRead,
} from '../memory/host-contract.js';
import {
  evaluatePlaneDrift,
  type MemoryPlane,
  type NativeSotEvidence,
  type PlaneDriftCounts,
} from '../memory/plane-drift.js';
import {
  applyPolicyLock,
  applyStrictFailClosedPosture,
  describePolicyLock,
  readPolicyLock,
  PROTECT_HINT,
} from '../defence/iron-dome/policy-lock.js';
import { getCanonicalSchema } from '../database/init.js';
import { runMigrations } from '../database/migrations.js';
import { detectStaleDashboard, realDeps } from '../service/dashboard-staleness.js';
import { MCP_LIGHT_TICK_INTERVAL_MS } from '../worker/types.js';
import { getDiskBudget } from '../cloud/config.js';
import { formatBudget, LTM_CAP_MAX, LTM_CAP_MIN } from '../cloud/capacity.js';
import { isRepairLogName } from '../logs/retention.js';
import { checkVolumeFreeSpace } from './doctor-volume-space.js';
import { gatewayRestartAdvice } from '../setup/gateway-restart-command.js';
import { LIVE_CANARY_COMMAND } from '../setup/openclaw-selfcheck.js';
import {
  assessRealtimeReplacement,
  exactPluginPin,
  REALTIME_PLUGIN_PACKAGE,
  realtimePluginInstallCommand,
} from '../setup/openclaw-plugin-spec.js';
import {
  managedManifestTargetBound,
  MANAGED_FILE_MAX_BYTES,
  managedPinProjectDir,
  managedPinTextConflict,
  managedSelectionCertification,
  MANIFEST_NOT_PLAIN_TEXT,
  noRecordPinDoor,
  describeUnmeasuredPins,
  homeRelativePath,
  quotedHostText,
  readManagedPinEvidence,
  readManagedPinReplacementEvidence,
  readRealtimeReplacementEvidence,
  MANAGED_PIN_INSPECT_HINT,
} from '../integrations/openclaw-realtime-install.js';
import {
  CLAUDE_CODE_ENFORCEMENT_FLOOR,
  CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR,
  detectClaudeCode,
  upgradeCommandFor,
  type ClaudeCodeInstall,
  type DetectClaudeCodeDeps,
} from '../integrations/claude-code-version.js';
// #157 (`doctor --ai`): type-only imports, erased at build time — pulling in
// these types costs nothing when `--ai` is never passed. The actual model
// transport (cli-invoker.js) and the explainer (doctor-explainer.js) are
// loaded with a runtime `import()` inside runDoctorAiSection() below, so a
// plain `shieldcortex doctor` never touches either module.
import {
  ConfigIntegrityRefusal,
  configPostureOutlook,
  describeAdoptionBlock,
  getConfigDir,
  hasTrustedMemorySidecarPosture,
  inspectActionGuardCoreConfig,
  inspectConfigIntegrity,
  readRawConfig,
  migrateInterceptorActionGuardAlias,
} from '../cloud/config.js';
import { resolveMemoryConfigWithIntegrity } from '../memory/config.js';
import type { MemoryConfig } from '../memory/types.js';
import { DEFAULT_CONFIG as DEFAULT_MEMORY_CAPS } from '../memory/types.js';
import { validateOpenClawConfig } from '../integrations/openclaw-config-validate.js';
import type { OpenClawConfigVerdict, ValidateDeps } from '../integrations/openclaw-config-validate.js';
import type { ModelInvoker } from '../defence/iron-dome/approval-judge.js';
import type { DoctorExplainerOutcome } from '../defence/iron-dome/doctor-explainer.js';
import { normaliseWebhookUrl } from '../defence/iron-dome/notify-config.js';
import { approveTapDoctorRow } from '../defence/iron-dome/approve-tap.js';
import { DEFAULT_IRON_DOME_CONFIG, type IronDomeConfig } from '../defence/iron-dome/config.js';
import { sharedSensitivitySqlPredicate } from '../defence/sensitivity/isolation.js';
import {
  failedCheckLines,
  formatDoctorReport,
  nextCommandForFailures,
  sanitiseDoctorRowsForDisplay,
  type DoctorFailNote,
  type DoctorPostureRowMeta,
  shouldColorDoctor,
  type DoctorReportStyle,
} from './doctor-report.js';
import {
  formatHostTable,
  isInteractiveTerminal,
  offerUnwiredHosts,
  presentUnwired,
  repairJobsFor,
  scanHostTable,
  writeRepairAgentBrief,
  claudeToolGateWired,
  claudePlaneEnforcing,
  HERMES_AGENT_HOME_MARKERS,
  type HostGatePlanes,
  type OpenClawGatePosture,
} from '../setup/host-table.js';
import { collectPostureRecords, type CollectOptions } from '../posture/collect.js';
import { openClawEffectiveHome } from '../setup/openclaw-effective-home.js';
import {
  GUARD_POSTURE_LABEL,
  guardPostureRow,
  readGuardPosture,
  type PostureReport,
  type ReadPostureOptions,
} from '../guard/posture-switch.js';
import {
  postureLevel,
  renderPostureLine,
  runtimeLabel,
  staleReasonText,
  summarisePosture,
} from '../posture/posture-record.js';
import {
  correlateCronDenials,
  type CorrelateCronDenialsOptions,
  type CronDenialReport,
} from './cron-denial-audit.js';
import {
  evaluateRecallRepetition,
  REPEAT_MIN_SET_SIZE,
  REPEAT_SAMPLE_RUNS,
  type RecallRepetitionDeps,
  type RecallRepetitionVerdict,
  type SlotProblem,
} from './recall-repetition.js';
import { stringifyJsonTerminalSafe } from './term-ui.js';

export const VACUUM_FREE_SHARE = 0.2;

const require = createRequire(import.meta.url);
const pkg = require('../../package.json');

/** The command that installs the realtime plugin this CLI expects, from npm, pinned. */
function cliRealtimeInstallCommand(): string {
  return realtimePluginInstallCommand(pkg.version);
}

// ANSI colour codes
const bold = '\x1b[1m';
const reset = '\x1b[0m';
const green = '\x1b[32m';
const yellow = '\x1b[33m';
const red = '\x1b[31m';
const cyan = '\x1b[36m';
const dim = '\x1b[2m';

export type CheckStatus = 'pass' | 'warn' | 'fail' | 'info';

export interface CheckResult {
  label: string;
  status: CheckStatus;
  message: string;
  fix?: string;
  /** See DoctorReportItem.displayFix — display-only; `--json` emits `fix`. */
  displayFix?: string;
  /** See DoctorReportItem.fixNoteWithCommands — keeps a report-only fix's prose in the human report. */
  fixNoteWithCommands?: true;
  /** See DoctorReportItem.verboseNote — printed only with --verbose. */
  verboseNote?: string;
  /** See DoctorReportItem.postureUnknown (#878) — the report prints this row's own fix. */
  postureUnknown?: true;
  /** See DoctorReportItem.posture (#970) — set on every per-record `Runtime posture` row. */
  posture?: DoctorPostureRowMeta;
  /** See DoctorReportItem.failNote (#1014) — printed beside the exit line, never in `--json`. */
  failNote?: DoctorFailNote;
  /**
   * Set when the check did not run because a prerequisite simply does not
   * exist yet on a fresh install. runDoctor() collapses these into a single
   * dim note instead of printing a line per dependent check — the cascade of
   * "skipped (no database)" warnings read as four separate faults on a
   * perfectly healthy first run (#129).
   */
  skipped?: 'db-uninitialised';
  /**
   * Set when this remedy is carried out by an OpenClaw `plugins`/`skills`
   * subcommand. OpenClaw refuses ALL of them — reporting only "Unknown
   * command" — while any config entry dangles, so the advice is a no-op an
   * operator can follow for days without noticing (#221). `applyOpenClawCliGate`
   * strips it, or swaps in `fallbackFix`, when the config does not validate.
   *
   * Declared per site rather than matched from the fix text, deliberately: the
   * `installed-not-enabled` remedy also reads "shieldcortex repair" but routes
   * to a pure JSON write (restore-registration) and keeps working when
   * OpenClaw is blocked — and it is the ONLY remedy for an UNPROTECTED host.
   * No substring can tell those two apart, so a text-matching gate would
   * delete the one piece of advice that still helps.
   */
  needsOpenClawCli?: { subcommand: 'plugins' | 'skills' | 'config'; fallbackFix?: string };
  /**
   * Set by `checkOpenClawConfigValid` when the config is PROVEN invalid, so
   * `applyOpenClawCliGate` keys on the fact rather than on the severity.
   *
   * Keying the gate on `status === 'fail'` would mean any future adjustment to
   * this check's severity silently switches the whole suppression feature off
   * with no test failing — the class of coupling that produced #222 and #103.
   */
  openClawCliBlocked?: true;
  /**
   * Set when the state this check found makes every check BELOW it unsafe to
   * run at all, rather than merely likely to fail. `runDoctor` stops the list
   * here and renders what it has (#471).
   *
   * Reserved for exactly that: a host whose installed database engine aborts
   * the PROCESS when a handle is destroyed cannot be reported on by a doctor
   * that keeps opening handles. It is about SAFETY, not severity — on Node 24+
   * an engine whose installed version cannot even be read halts as a `warn`,
   * because "unproven" and "proven stale" leave the same abort reachable while
   * only the second is evidence of a fault. Never set for a state that is
   * merely broken — a fail that still lets the run finish must leave this
   * unset, because every row it suppresses is a finding the operator does not
   * get.
   */
  haltsRun?: true;
}

/** The `Node runtime` check's label. */
export const NODE_RUNTIME_LABEL = 'Node runtime';

/**
 * The supported runtime range, read from this package's OWN `engines.node` so
 * the gate can never drift from what npm resolves the install against. The
 * literal is only a fallback for an unreadable/stripped manifest — never a
 * second hand-rolled version parser, which is precisely the kind of copy that
 * ends up disagreeing with the manifest it is supposed to enforce.
 */
export const SUPPORTED_NODE_RANGE: string =
  typeof pkg?.engines?.node === 'string' && semver.validRange(pkg.engines.node)
    ? (pkg.engines.node as string)
    : '^22.14.0 || >=24.0.0';

/**
 * Is this Node build supported at all?
 *
 * FAIL, not WARN, and FIRST in the check list. npm `engines` is advisory
 * unless engine-strict is set, so a Node 20 (or Node 23) user gets an
 * EBADENGINE warning, installs successfully, and only discovers the problem
 * when nothing can open the database: better-sqlite3 13 declares
 * NAPI_VERSION=10 and those builds cap below it, so the engine cannot load at
 * all. Understating that as a warning would also exit 0 — reporting a host
 * healthy while every memory operation on it is impossible.
 *
 * It has to run BEFORE the database checks, whose failures are merely
 * downstream of it, and it must not depend on them: on a fresh install there
 * is no database to fail, every DB check is correctly `info`, and an
 * unsupported runtime would otherwise pass completely unremarked.
 *
 * `setup/doctor.ts` carries the same verdict for the legacy command that
 * nothing dispatches; THIS is the one `shieldcortex doctor` actually runs.
 * The version is a parameter so the verdict is testable without a second
 * runtime; production always takes the default.
 */
export async function checkNodeRuntime(nodeVersion: string = process.version): Promise<CheckResult> {
  const parsed = semver.coerce(nodeVersion);
  if (!parsed) {
    return {
      label: NODE_RUNTIME_LABEL,
      status: 'warn',
      message: `unrecognised Node version "${nodeVersion}" — cannot check it against ${SUPPORTED_NODE_RANGE}`,
    };
  }
  if (semver.satisfies(parsed.version, SUPPORTED_NODE_RANGE)) {
    return {
      label: NODE_RUNTIME_LABEL,
      status: 'pass',
      message: `Node ${nodeVersion} (${SUPPORTED_NODE_RANGE} required)`,
    };
  }
  // The remedy lives in the MESSAGE, not only in `fix`. There is no single
  // correct copy-paste command here — the right one depends on nvm/fnm/brew/apt
  // and on how ShieldCortex was originally installed — so `extractFixCommands`
  // finds nothing to promote and the report would otherwise render this fault
  // with "(no single copy-paste command)" and no guidance at all. `fix` is kept
  // for the structured consumers (`--ai`, the suggested-fixes machinery).
  const remedy =
    'Install Node 22.14+ LTS or Node 24+ (Node 23 is not supported), then reinstall ' +
    'ShieldCortex via the route you originally used so npm restores a matching packaged prebuild';
  return {
    label: NODE_RUNTIME_LABEL,
    status: 'fail',
    message:
      `Node ${nodeVersion} is an unsupported runtime (${SUPPORTED_NODE_RANGE} required) — ` +
      'better-sqlite3 13 requires Node-API 10, which this Node build cannot provide, so the ' +
      `database engine will not load. ${remedy}.`,
    fix: remedy,
  };
}

/** The `Database engine` check's label. */
export const NATIVE_ENGINE_LABEL = 'Database engine';

/**
 * The better-sqlite3 range THIS build declares, read from the package's own
 * `dependencies` so the remedy quotes exactly what a reinstall will resolve.
 * Same rule as `SUPPORTED_NODE_RANGE`: the literal is a fallback for a
 * stripped manifest, never a second hand-maintained source of truth.
 */
export const REQUIRED_ENGINE_RANGE: string =
  typeof pkg?.dependencies?.['better-sqlite3'] === 'string' &&
  semver.validRange(pkg.dependencies['better-sqlite3'])
    ? (pkg.dependencies['better-sqlite3'] as string)
    : '^13.0.3';

/**
 * The first better-sqlite3 major that survives a Node 24 process, and the Node
 * major from which the 12.x fault is reachable.
 *
 * Deliberately CONSTANTS and not derived from `REQUIRED_ENGINE_RANGE`: the fact
 * being encoded is "12.x cleans up through `node::ObjectWrap` and 13.x moved to
 * Node-API", which does not move when the declared floor is bumped to a later
 * 13.x patch or to 14. A drift test pins the manifest floor above these instead,
 * so the two can never end up contradicting each other silently.
 */
export const NATIVE_ENGINE_MAJOR_FLOOR = 13;
export const NATIVE_ENGINE_AFFECTED_NODE_MAJOR = 24;

/**
 * What could actually be learned about the INSTALLED engine package.
 *
 * `resolved` carries the version read off the package's own manifest on disk —
 * npm metadata, a lockfile or `package.json`'s declared range say what SHOULD
 * be there, and the whole point of this check is the install where they lie.
 */
export interface InstalledEngineVersion {
  state: 'resolved' | 'unresolvable' | 'unreadable';
  /** The manifest's `version`, present only when `state` is `resolved`. */
  version?: string;
  /** The manifest that was read, when one was found. */
  source?: string;
  /** Why the version could not be established. */
  detail?: string;
}

/**
 * Read the version of the better-sqlite3 that THIS process would actually load.
 *
 * Resolution only — `require.resolve` opens no `.node`, constructs no Database
 * and runs none of the package's code, so this is safe to call on precisely the
 * broken install it exists to diagnose.
 *
 * The seams are parameters so the verdict above can be driven without an install
 * layout; production always takes the defaults.
 */
export function readInstalledEngineVersion(
  deps: { resolve?: (specifier: string) => string; read?: (file: string) => string } = {},
): InstalledEngineVersion {
  const resolve = deps.resolve ?? ((specifier: string) => require.resolve(specifier));
  const read = deps.read ?? ((file: string) => fs.readFileSync(file, 'utf8'));

  let manifestPath: string | undefined;
  let detail = '';
  try {
    manifestPath = resolve('better-sqlite3/package.json');
  } catch (err) {
    detail = err instanceof Error ? err.message : String(err);
  }

  if (!manifestPath) {
    // A package's `exports` may withhold its own manifest (better-sqlite3 13
    // lists `./package.json`; the 12.x line has no `exports` at all, so both
    // resolve today — a repackaged or vendored tree need not). The ENTRY still
    // resolves, and the manifest is the one above it whose `name` matches.
    try {
      let dir = path.dirname(resolve('better-sqlite3'));
      for (let depth = 0; depth < 12; depth++) {
        const candidate = path.join(dir, 'package.json');
        try {
          if ((JSON.parse(read(candidate)) as { name?: unknown }).name === 'better-sqlite3') {
            manifestPath = candidate;
            break;
          }
        } catch { /* not this directory's manifest — keep walking up */ }
        const parent = path.dirname(dir);
        if (parent === dir) break;
        dir = parent;
      }
    } catch (err) {
      detail = err instanceof Error ? err.message : String(err);
    }
  }

  if (!manifestPath) {
    return {
      state: 'unresolvable',
      detail: detail || 'no better-sqlite3 manifest on this process’s resolution path',
    };
  }

  let raw: string;
  try {
    raw = read(manifestPath);
  } catch (err) {
    return {
      state: 'unreadable',
      source: manifestPath,
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  let version: unknown;
  try {
    version = (JSON.parse(raw) as { version?: unknown }).version;
  } catch (err) {
    return {
      state: 'unreadable',
      source: manifestPath,
      detail: `manifest is not valid JSON — ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  // `semver.valid`, never `semver.coerce`: coercion SALVAGES a number out of
  // junk — `"13-garbage"` coerces to 13.0.0 — and a salvaged floor is a floor
  // this reader invented. A manifest `version` is either a full semantic
  // version or it is unknown.
  if (typeof version !== 'string' || !semver.valid(version)) {
    return {
      state: 'unreadable',
      source: manifestPath,
      detail: `manifest carries no usable "version" (${JSON.stringify(version)})`,
    };
  }
  return { state: 'resolved', version, source: manifestPath };
}

/**
 * The remedy for a stale installed engine.
 *
 * A REBUILD is deliberately not offered, and is named as useless, because the
 * fault is the package VERSION on disk and not its compiled state: `npm rebuild
 * better-sqlite3` recompiles the same 12.x and leaves the abort exactly where it
 * was. Only a reinstall/upgrade makes npm resolve this release's declared range
 * afresh. The rebuild sentence carries no backticks on purpose — `extractFixCommands`
 * promotes backticked commands into the Suggested-fixes block, and the one thing
 * that must not be handed to an operator here is the command that cannot work.
 */
function staleEngineRemedy(): string {
  return (
    'Upgrade/reinstall ShieldCortex via the route you originally used so npm resolves ' +
    `better-sqlite3 ${REQUIRED_ENGINE_RANGE} afresh — for a global install, ` +
    '`npm install -g shieldcortex@latest` — then re-run `shieldcortex doctor`. ' +
    'Rebuilding does not help: npm rebuild recompiles the 12.x already on disk, and what ' +
    'is incompatible is the package version, not the build'
  );
}

/**
 * The remedy when the installed engine's version cannot be established at all.
 *
 * Deliberately NOT `staleEngineRemedy`: that one asserts a 12.x on disk and
 * argues against rebuilding it, and this state proved neither. What a
 * reinstall fixes HERE is knowability — npm lays the declared range down with
 * a manifest doctor can read, after which the floor is provable again (and
 * enforced, if the tree really was stale).
 */
function unprovenEngineRemedy(): string {
  return (
    'Reinstall ShieldCortex via the route you originally used so npm lays down ' +
    `better-sqlite3 ${REQUIRED_ENGINE_RANGE} with a readable manifest — for a global install, ` +
    '`npm install -g shieldcortex@latest` — then re-run `shieldcortex doctor`'
  );
}

/**
 * Is the INSTALLED database engine able to run on THIS Node at all? (#471)
 *
 * Pure, and separate from the reader above, so every branch is decidable without
 * an install to point it at.
 *
 * The fault it gates is not hypothetical: better-sqlite3 12 tears its handles
 * down through `node::ObjectWrap`, whose finaliser asserts once Node 24 has begun
 * disposing the environment (`Database::~Database` → `Assertion failed: (env) !=
 * nullptr`, SIGABRT / exit 134). doctor constructs several short-lived read-only
 * handles across its DB checks, so on such an install the process could abort
 * inside a LATER check — `checkDiskUsage` was where it landed — having rendered
 * no report at all. The operator then sees a crash with no diagnosis, on the one
 * command whose job is to diagnose.
 *
 * Hence: decided from the RESOLVED PACKAGE ON DISK rather than from `package.json`'s
 * declared range or a lockfile, because a stale tree is exactly the state where
 * metadata and disk disagree; placed ahead of every check that opens the database;
 * and `haltsRun`, so the report is what the operator gets instead of the abort.
 *
 * What it will NOT do:
 *  - fail a Node 22 host for holding 12.x. That install is stale against the
 *    declared range but is not exposed to this abort, and doctor does not invent
 *    failures for hosts that work.
 *  - claim compatibility it did not establish. An unresolvable or malformed
 *    version state warns, explicitly, that nothing was proven either way —
 *    and on Node 24+ that warning also stops the run, naming the checks it
 *    withheld: an unknowable engine and a proven-stale one leave the SAME
 *    abort reachable from the first handle a later check opens.
 */
export function nativeEngineVerdict(
  nodeVersion: string,
  engine: InstalledEngineVersion,
): CheckResult {
  const parsedNode = semver.coerce(nodeVersion);
  if (!parsedNode) {
    // `checkNodeRuntime` warns about the same string; this row says what that
    // costs HERE, which is that the engine floor could not be applied at all.
    return {
      label: NATIVE_ENGINE_LABEL,
      status: 'warn',
      message:
        `cannot check the installed database engine — unrecognised Node version "${nodeVersion}". ` +
        `better-sqlite3 ${NATIVE_ENGINE_MAJOR_FLOOR}.x or newer is required on Node ` +
        `${NATIVE_ENGINE_AFFECTED_NODE_MAJOR}+; this run did not establish that either way.`,
    };
  }
  const affectedRuntime = parsedNode.major >= NATIVE_ENGINE_AFFECTED_NODE_MAJOR;

  // Strict parse, no coercion: `coerce("13-garbage")` invents 13.0.0 and would
  // wave a version this check cannot actually vouch for past the floor. The
  // reader above already refuses such a manifest; refusing it here too keeps
  // the verdict honest for every caller of the pure function.
  const parsedEngine =
    engine.state === 'resolved' && typeof engine.version === 'string'
      ? semver.parse(engine.version)
      : null;

  if (!parsedEngine) {
    const where = engine.source ? ` (${tildify(engine.source)})` : '';
    const why = engine.detail
      ? ` — ${engine.detail}`
      : engine.state === 'resolved'
        ? ` — unparseable version ${JSON.stringify(engine.version ?? null)}`
        : '';
    const preamble = `cannot determine the installed better-sqlite3 version${where}${why}. `;

    if (!affectedRuntime) {
      // Not an incompatibility finding: 12.x and 13.x both run here, so there
      // is nothing to reinstall FOR — no `fix`, or the report would promote a
      // remedy for a fault it has not found.
      return {
        label: NATIVE_ENGINE_LABEL,
        status: 'warn',
        message:
          preamble +
          `Node ${parsedNode.version} is not exposed to the Node ${NATIVE_ENGINE_AFFECTED_NODE_MAJOR} ` +
          'native-cleanup abort, so this is not an incompatibility finding. ' +
          'No compatibility is claimed from this row.',
      };
    }

    const remedy = unprovenEngineRemedy();
    return {
      label: NATIVE_ENGINE_LABEL,
      status: 'warn',
      // A warn that still stops the run. Severity says what was ESTABLISHED —
      // nothing, so no fail and the exit code stays honest — while `haltsRun`
      // says what is SAFE: also nothing, because if this tree really is a
      // stale 12.x, the first handle a later check opens is the same abort
      // the proven case halts for, and a preflight that could not read the
      // version has no way to rule that out.
      haltsRun: true,
      message:
        preamble +
        `On Node ${parsedNode.version} that leaves the ${NATIVE_ENGINE_MAJOR_FLOOR}.x floor unproven: ` +
        'if this tree is really a stale 12.x, any database handle the checks below open could ' +
        'still abort the process. The remaining checks were not run — each of them opens the ' +
        'database, and compatibility is unproven, not disproven, which is why this row is a ' +
        `warning and not a failure. No compatibility is claimed from this row. ${remedy}.`,
      fix: remedy,
    };
  }

  if (affectedRuntime && parsedEngine.major < NATIVE_ENGINE_MAJOR_FLOOR) {
    const remedy = staleEngineRemedy();
    return {
      label: NATIVE_ENGINE_LABEL,
      status: 'fail',
      // Stops the run. Every check below this one opens a database, and on this
      // install that is the abort — a doctor that dies mid-report tells the
      // operator nothing, so the report replaces the crash rather than racing it.
      haltsRun: true,
      message:
        `the INSTALLED database engine is better-sqlite3 ${engine.version}` +
        (engine.source ? ` (${tildify(engine.source)})` : '') +
        `, which is incompatible with Node ${parsedNode.version}: the 12.x binding cleans up ` +
        'through node::ObjectWrap, whose finaliser aborts the process once Node ' +
        `${NATIVE_ENGINE_AFFECTED_NODE_MAJOR} has begun disposing the environment ` +
        // The literal assertion banner is deliberately NOT reproduced here. It is
        // how a real abort is recognised — in this report, in the regression
        // tests, and in an operator's log search — and a diagnosis that prints
        // it makes a clean failure indistinguishable from the crash it prevented.
        '(a native Database::~Database abort, exit 134). ' +
        `This release requires better-sqlite3 ${REQUIRED_ENGINE_RANGE}, so this installation is ` +
        'STALE whatever its package metadata says. The remaining checks were not run: each of ' +
        `them opens the database, and this process would have aborted part-way through the ` +
        `report instead of telling you why. ${remedy}.`,
      fix: remedy,
    };
  }

  return {
    label: NATIVE_ENGINE_LABEL,
    status: 'pass',
    message: affectedRuntime
      ? `better-sqlite3 ${engine.version} on Node ${parsedNode.version} ` +
        `(${NATIVE_ENGINE_MAJOR_FLOOR}.x or newer required on Node ${NATIVE_ENGINE_AFFECTED_NODE_MAJOR}+)`
      : `better-sqlite3 ${engine.version} on Node ${parsedNode.version} — the Node ` +
        `${NATIVE_ENGINE_AFFECTED_NODE_MAJOR}+ engine floor (${NATIVE_ENGINE_MAJOR_FLOOR}.x or newer) ` +
        'does not apply to this runtime',
  };
}

/**
 * The live check. Both inputs are parameters so the verdict is testable without
 * a second runtime or a second install; production passes neither.
 */
export async function checkNativeEngineCompat(
  nodeVersion: string = process.version,
  engine: InstalledEngineVersion = readInstalledEngineVersion(),
): Promise<CheckResult> {
  return nativeEngineVerdict(nodeVersion, engine);
}

/** The `OpenClaw config` check's label. */
export const OPENCLAW_CONFIG_LABEL = 'OpenClaw config';

/**
 * Strip remedies that cannot execute (#221).
 *
 * Every OTHER check's severity is deliberately untouched: the host is exactly
 * as broken as it was, so its counts and the exit code must not move. A wrong
 * verdict must never make a blocked host look healthier.
 *
 * The config row itself is the one exception, and only downwards. `doctor`
 * exits 1 on any `fail`, with no `--strict` opt-in — and the enforcement
 * contract above `doctorExitCode` reserves that for states ShieldCortex owns.
 * An invalid OpenClaw config with NOTHING of ours blocked by it (a host using
 * ShieldCortex purely for MCP memory, whose OpenClaw has some third-party
 * plugin's dangling entry) is a real finding but not our failure, so it warns.
 * The moment it actually blocks one of our remedies, it fails.
 *
 * Fail-open. Anything short of a proven-invalid config leaves every fix alone,
 * because a doctor that hides working advice when it could not reach `openclaw`
 * is a worse bug than the one being fixed here.
 */
export function applyOpenClawCliGate(results: CheckResult[]): CheckResult[] {
  // Keyed on the explicit marker, never on severity — see `openClawCliBlocked`.
  if (!results.some(r => r.openClawCliBlocked)) return results;

  // Nothing of ours is actually BROKEN by it: report, do not fail the run.
  //
  // "Has a tag" is not the same as "is a problem". The optional-skill notice is
  // an `info` row that is tagged and is present by DEFAULT on every host not
  // using the OpenClaw skill — so counting tags alone kept the config row at
  // `fail`, and `doctor` exited 1, on hosts with nothing wrong. Only a row that
  // is itself a fault (fail/warn) justifies failing the run; info rows are
  // still annotated below, they just do not vote.
  const blockedFault = results.some(
    r => r.needsOpenClawCli && (r.status === 'fail' || r.status === 'warn'),
  );

  const note = ' [remedy blocked — fix the OpenClaw config first, see "OpenClaw config" above]';
  return results.map((r) => {
    // The config row is the only one whose severity may move, and only down.
    if (r.openClawCliBlocked) {
      return blockedFault
        ? r
        : {
            ...r,
            status: 'warn' as const,
            message: `${r.message}\n      (no ShieldCortex remedy on this host depends on it)`,
          };
    }

    if (!r.needsOpenClawCli) return r;
    // Annotation runs regardless of `blockedFault` — an info row does not vote
    // on severity, but it is still unfollowable advice and must say so.
    //
    // One site carries its remediation in `message` rather than `fix` (the
    // optional-skill notice). A gate that only rewrote `fix` would sail past
    // it and leave it as the single piece of unfollowable advice on the page —
    // the exact class of miss this issue is about. Annotating in place also
    // avoids promoting it into Suggested fixes on healthy hosts.
    if (!r.fix) return { ...r, message: r.message + note };
    const { fallbackFix } = r.needsOpenClawCli;
    return fallbackFix
      ? { ...r, fix: fallbackFix, message: r.message + note }
      : { ...r, message: r.message + note, fix: undefined };
  });
}

/**
 * Uniform "the database hasn't been created yet" result for the checks that
 * need a database to say anything at all. Informational, never a warning:
 * the DB is created lazily on first use, so its absence on a fresh install
 * is the expected state, not a fault.
 */
function skippedNoDatabase(label: string): CheckResult {
  return { label, status: 'info', message: 'skipped — database not created yet', skipped: 'db-uninitialised' };
}

/**
 * How a path actually failed to be readable.
 *
 * `fs.existsSync()` collapses three very different states into one `false`:
 * "not created yet", "there but I'm not allowed to look at it", and "the
 * filesystem returned something else entirely". #131 made doctor treat that
 * `false` as the friendly fresh-install state, so a root-owned
 * `~/.shieldcortex` — the classic artefact of a single `sudo shieldcortex …`
 * run — reported a clean bill of health on a genuinely broken install. A
 * diagnostic going green on the box it exists to diagnose is its worst
 * possible failure mode (#132).
 *
 * probePath() keeps the cases apart. `statSync` is injectable so tests can
 * drive every branch deterministically, including on hosts where the test
 * runner is root and chmod cannot deny it anything.
 */
export type PathProbe =
  | { kind: 'present'; stat: fs.Stats }
  | { kind: 'absent' }
  | { kind: 'denied'; code: string; message: string }
  | { kind: 'error'; code: string; message: string };

export function probePath(
  target: string,
  statSync: (p: string) => fs.Stats = fs.statSync,
): PathProbe {
  try {
    return { kind: 'present', stat: statSync(target) };
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code ?? 'UNKNOWN';
    const message = err instanceof Error ? err.message : String(err);
    // ENOENT is the only code that means "genuinely not there yet".
    if (code === 'ENOENT') return { kind: 'absent' };
    if (code === 'EACCES' || code === 'EPERM') return { kind: 'denied', code, message };
    return { kind: 'error', code, message };
  }
}

/** True only for "this path is genuinely not there yet" — never for unreadable. */
function isAbsent(target: string): boolean {
  return probePath(target).kind === 'absent';
}

function tildify(target: string): string {
  const home = os.homedir();
  return target.startsWith(home) ? target.replace(home, '~') : target;
}

/**
 * The remedy for the only cause worth naming: ShieldCortex state owned by a
 * different user. Practically always one `sudo shieldcortex …` (or an install
 * script run under sudo) leaving root-owned files behind.
 */
function ownershipFix(): string {
  return (
    'Those paths exist but this user cannot read them — almost always ShieldCortex state owned by ' +
    'another user, typically root, left behind by one `sudo shieldcortex …` run. Restore ownership: ' +
    '`sudo chown -R "$USER" ~/.shieldcortex` (also `~/.claude-memory` on a legacy install), then ' +
    're-run `shieldcortex doctor`.'
  );
}

/**
 * Turn a non-present, non-absent probe into an honest ❌. Never swallows the
 * underlying errno — a code we have no advice for still gets surfaced verbatim
 * rather than being reported as a healthy or fresh install.
 *
 * `opts.fix` overrides the remedy: a string for a path the ownership hint does
 * not fit, `false` for a dependent check whose root cause is already reported
 * (repeating one remedy per affected check reads as several problems).
 */
function unreadableResult(
  label: string,
  target: string,
  probe: Extract<PathProbe, { kind: 'denied' | 'error' }>,
  opts: { fix?: string | false } = {},
): CheckResult {
  const defaultFix = probe.kind === 'denied'
    ? ownershipFix()
    : `Resolve the filesystem error above on ${tildify(target)}, then re-run \`shieldcortex doctor\`.`;
  const fix = opts.fix === undefined ? defaultFix : opts.fix;
  return {
    label,
    status: 'fail',
    message: probe.kind === 'denied'
      ? `permission denied reading ${tildify(target)} (${probe.code})`
      : `cannot read ${tildify(target)} — ${probe.code}: ${probe.message}`,
    ...(fix === false ? {} : { fix }),
  };
}

/**
 * Upgrade a caught filesystem error to a permission ❌ when that is what it is.
 * Returns null for anything else so the caller keeps its own handling.
 */
function permissionFailure(
  label: string,
  target: string,
  err: unknown,
  opts: { fix?: string | false } = {},
): CheckResult | null {
  const code = (err as NodeJS.ErrnoException)?.code;
  if (code === 'EACCES' || code === 'EPERM') {
    const fix = opts.fix === undefined ? ownershipFix() : opts.fix;
    return {
      label,
      status: 'fail',
      message: `permission denied reading ${tildify(target)} (${code})`,
      ...(fix === false ? {} : { fix }),
    };
  }
  return null;
}

/** better-sqlite3 surfaces a denied open as SQLITE_CANTOPEN, not EACCES. */
function looksLikePermissionError(err: unknown, msg: string): boolean {
  const code = (err as NodeJS.ErrnoException)?.code ?? '';
  return (
    code === 'EACCES' ||
    code === 'EPERM' ||
    code === 'SQLITE_CANTOPEN' ||
    code === 'SQLITE_READONLY' ||
    /EACCES|EPERM|permission denied|unable to open database file/i.test(msg)
  );
}

function icon(status: CheckStatus): string {
  switch (status) {
    case 'pass': return `${green}\u2705${reset}`;
    case 'warn': return `${yellow}\u26A0\uFE0F ${reset}`;
    case 'fail': return `${red}\u274C${reset}`;
    case 'info': return `${cyan}\u2139\uFE0F ${reset}`;
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

function getShieldCortexDir(): string {
  return path.join(os.homedir(), '.shieldcortex');
}

// ── Environment detection ────────────────────────────────
interface Environment {
  hasClaude: boolean;
  hasOpenClaw: boolean;
  hasVSCode: boolean;
  hasCodex: boolean;
  isHeadless: boolean;
}

function detectEnvironment(): Environment {
  const home = os.homedir();
  const hasClaude = fs.existsSync(path.join(home, '.claude')) || fs.existsSync(path.join(home, '.claude.json'));
  const hasOpenClaw = fs.existsSync(path.join(home, '.openclaw'));
  const hasCodex = fs.existsSync(path.join(home, '.codex'));

  const platform = process.platform;
  const vscodeDirs = platform === 'darwin'
    ? [path.join(home, 'Library', 'Application Support', 'Code', 'User')]
    : platform === 'win32'
      ? [path.join(process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming'), 'Code', 'User')]
      : [path.join(home, '.config', 'Code', 'User')];
  const hasVSCode = vscodeDirs.some(d => fs.existsSync(d));

  // Headless = no display environment (SSH server, container, etc.)
  const isHeadless = !process.env.DISPLAY && !process.env.WAYLAND_DISPLAY && platform !== 'darwin' && platform !== 'win32';

  return { hasClaude, hasOpenClaw, hasVSCode, hasCodex, isHeadless };
}

function getDbPath(): string {
  const newPath = path.join(getShieldCortexDir(), 'memories.db');
  const legacyPath = path.join(os.homedir(), '.claude-memory', 'memories.db');
  // Probe rather than existsSync: an unreadable DB at the canonical path must
  // still resolve to that path, so the checks report the permission fault
  // against the real install instead of silently falling back to the legacy
  // location (or to "fresh install") (#132).
  if (!isAbsent(newPath)) return newPath;
  if (!isAbsent(legacyPath)) return legacyPath;
  return newPath; // default expected path
}

// ── Check 1: Database health ──────────────────────────────
/**
 * The `Database` row for a failure to LOAD the engine package — as opposed to
 * a failure to open the database file. An install problem, so the remedy is
 * installation recovery; the file was never touched, so nothing here may ever
 * suggest moving it aside.
 *
 * Nothing is re-formatted and nothing is re-classified from prose.
 * `getBetterSqlite3()` has already diagnosed the failure and its `.message`
 * carries that guidance, so a second `formatNativeLoadError` pass would nest a
 * duplicate header AND flip the class — the formatter's generic diagnosis
 * ("this Node build predates the Node-API version it requires") is itself a
 * packaged-prebuild signature, which relabels a repairable missing/source-only
 * fault as an unfixable packaged one (database/init.ts carries the same rule
 * and the same reason). For the same reason the ORIGINAL cause, not the
 * formatted text, is what `nativeBindingRemediation` classifies.
 *
 * The verdict leads the message rather than trailing it: `doctor --ai` bounds
 * each finding it uploads, and "this is not corruption" is the one sentence
 * that must survive truncation.
 */
function engineLoadFailure(dbPath: string, err: unknown): CheckResult {
  const typed = err instanceof NativeModuleLoadError;
  const cause = typed ? err.cause : err;
  const guidance = typed ? err.message : (err instanceof Error ? err.message : String(err));
  const installDir = resolveSelfInstallDir();
  return {
    label: 'Database',
    status: 'fail',
    message:
      'cannot load the database engine (better-sqlite3) — an install problem, ' +
      `NOT database corruption: ${tildify(dbPath)} was never opened and is untouched.\n${guidance}`,
    fix: nativeBindingRemediation(installDir, cause),
    displayFix: nativeBindingDisplayRemediation(installDir, cause),
  };
}

/**
 * Pure helper for the database health check. Exported so tests can drive it
 * against any path/environment without going through doctor's homedir-derived
 * getDbPath().
 */
export function runDatabaseCheck(dbPath: string, env: Environment = detectEnvironment()): CheckResult {
  const probe = probePath(dbPath);

  if (probe.kind === 'denied' || probe.kind === 'error') {
    // There IS something at this path, we just cannot read it. Never the
    // friendly fresh-install line — that is the #131 regression this closes.
    return unreadableResult('Database', dbPath, probe);
  }

  if (probe.kind === 'absent') {
    // Not a failure. The database is created lazily on the first memory
    // operation, so "no database yet" is the normal state of a fresh install —
    // and doctor is exactly the command a new user runs to check the install
    // worked. Reporting ❌ there told healthy installs they were broken (#129).
    //
    // `quickstart` only configures hooks/MCP — it does NOT touch the DB.
    // The reliable one-shot init paths are: `shieldcortex scan "..."`
    // (works on every install shape) or starting an MCP-bound session
    // (Claude Code) which lazy-inits via the MCP server.
    const fix = env.hasClaude
      ? 'Run `shieldcortex scan "init"` to create the database now, or start a Claude Code session — the MCP server will lazy-init on first memory call'
      : 'Run `shieldcortex scan "init"` to create the database now (OpenClaw-only / headless install)';
    return {
      label: 'Database',
      status: 'info',
      message: 'not initialised yet — created automatically on first use',
      fix,
    };
  }

  // LOADING the engine and OPENING the file are two different faults, so they
  // get two different try blocks. Sharing one meant a failure to load the
  // PACKAGE fell into the catch below, whose final else is "then the file must
  // be broken" — doctor answered an unrequirable better-sqlite3 with "back up
  // and delete your database", about a file it had never opened, and `--ai`
  // then uploaded that instruction to a model as the evidence to reason from.
  //
  // The split has to be structural, not one more signature: the shapes that
  // reach here (a corrupt entry file, a pruned internal module) raise a plain
  // SyntaxError / MODULE_NOT_FOUND that says nothing about a native addon, so
  // isNativeModuleLoadError cannot see them. getBetterSqlite3() classifies by
  // being the load stage, not by reading the message.
  let Database: ReturnType<typeof getBetterSqlite3>;
  try {
    Database = getBetterSqlite3();
  } catch (loadErr: unknown) {
    return engineLoadFailure(dbPath, loadErr);
  }

  try {
    const db = new Database(dbPath, { readonly: true });
    try {
      const result = db.pragma('integrity_check');
      const integrity = Array.isArray(result) ? result[0]?.integrity_check : result;
      const stat = fs.statSync(dbPath);
      const size = formatBytes(stat.size);

      // Check WAL file
      const walPath = dbPath + '-wal';
      let walInfo = '';
      if (fs.existsSync(walPath)) {
        const walStat = fs.statSync(walPath);
        walInfo = `, WAL ${formatBytes(walStat.size)}`;
      }

      if (integrity === 'ok') {
        return { label: 'Database', status: 'pass', message: `healthy (${size}${walInfo})` };
      } else {
        return {
          label: 'Database',
          status: 'fail',
          message: `corrupt — integrity check returned: ${integrity}`,
          fix: 'Back up and delete `~/.shieldcortex/memories.db`, then restart the MCP server',
        };
      }
    } finally {
      db.close();
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    const isNativeBindingFault = isNativeModuleLoadError(err);
    // A stat'able DB can still be unopenable because the file itself is owned
    // by another user (mode 600 root:root — the other half of the sudo
    // artefact). Telling that user to delete their database is bad advice.
    const installDir = isNativeBindingFault ? resolveSelfInstallDir() : '';
    const fix = isNativeBindingFault
      ? nativeBindingRemediation(installDir, msg)
      : looksLikePermissionError(err, msg)
        ? ownershipFix()
        : 'Back up and delete `~/.shieldcortex/memories.db`, then restart the MCP server';
    return {
      label: 'Database',
      status: 'fail',
      message: `cannot open — ${msg}`,
      fix,
      ...(isNativeBindingFault ? { displayFix: nativeBindingDisplayRemediation(installDir, msg) } : {}),
    };
  }
}

async function checkDatabase(): Promise<CheckResult> {
  return runDatabaseCheck(getDbPath());
}

/**
 * Threat-graph projector freshness (docs/design/2026-08-11-threat-graph.md,
 * Phase A). A stalled projector degrades to "no data" silently by design
 * (invariant 4: a missing/stale value must never harm a scan) — this check is
 * what makes a dead projector a finding instead of a silent regression, the
 * #200/#222 lesson that a check that can only report success is not a check.
 *
 * Uses the initialised singleton when present (tests); otherwise opens the
 * DB file read-only like every other doctor check.
 */
/**
 * Attestation coverage (attestation Phase 5) — the rollout observability the
 * plumbing phases need: % of recent defence_audit rows carrying a non-NULL
 * source_attested, with the attested / explicitly-unattested / unplumbed
 * split. Lets an operator WATCH coverage climb after upgrading instead of
 * inferring the writers' state from risk_modifier zeros.
 *
 * The stale-process warn keys on KNOWN-HOOK rows only (adversarially
 * confirmed, PR #322 review): overall-zero coverage is NOT a fault signal,
 * because this same build deliberately ships never-attest writers (REST scan
 * API, langchain guard, universal bridge — pinned NULL forever per the #308
 * mute-lever rule), so a box used exclusively through those surfaces is
 * healthy at 0%. Hook rows are the sharp discriminator: their writers ship in
 * this package and are pinned as attesting, so a busy all-NULL hook window
 * means still-running pre-upgrade processes are writing them — restart.
 */
export async function checkAttestationCoverage(
  opts: { nowMs?: number; windowDays?: number; minRowsForWarn?: number } = {},
): Promise<CheckResult> {
  const label = 'Attestation coverage';
  const windowDays = opts.windowDays ?? 28;
  const minRowsForWarn = opts.minRowsForWarn ?? 50;

  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const Database = require('better-sqlite3');
  let db: any = null;
  let opened = false;
  try {
    const { isDatabaseInitialized, getDatabase } = await import('../database/init.js');
    if (isDatabaseInitialized()) {
      db = getDatabase();
    } else {
      const dbPath = getDbPath();
      const gate = databasePrerequisite(label, dbPath);
      if (gate) return gate;
      db = new Database(dbPath, { readonly: true });
      opened = true;
    }

    const hasCol = (db.prepare('PRAGMA table_info(defence_audit)').all() as Array<{ name: string }>)
      .some((c) => c.name === 'source_attested');
    if (!hasCol) {
      return { label, status: 'info', message: 'source_attested column not present yet (created on next init after upgrade)' };
    }

    const nowMs = opts.nowMs ?? Date.now();
    const since = new Date(nowMs - windowDays * 86_400_000).toISOString();
    const counts = db.prepare(`
      SELECT COUNT(*) AS total,
             SUM(CASE WHEN source_attested = 1 THEN 1 ELSE 0 END) AS attested,
             SUM(CASE WHEN source_attested = 0 THEN 1 ELSE 0 END) AS unattested,
             SUM(CASE WHEN source_attested IS NULL THEN 1 ELSE 0 END) AS unplumbed
      FROM defence_audit WHERE timestamp >= ?
    `).get(since) as { total: number; attested: number | null; unattested: number | null; unplumbed: number | null };

    const total = counts.total;
    if (total === 0) {
      return { label, status: 'info', message: `no audit rows in the last ${windowDays} days — nothing to measure yet` };
    }
    const attested = counts.attested ?? 0;
    const unattested = counts.unattested ?? 0;
    const unplumbed = counts.unplumbed ?? 0;
    const nonNull = attested + unattested;
    const pct = Math.round((nonNull / total) * 100);

    // Stale-process discriminator: only the shipped hook writers (pinned as
    // attesting in this build) can prove staleness. Overall-zero coverage is
    // healthy on a never-attest-only box — see the docblock.
    const hookCounts = db.prepare(`
      SELECT COUNT(*) AS total,
             SUM(CASE WHEN source_attested IS NOT NULL THEN 1 ELSE 0 END) AS nonNull
      FROM defence_audit
      WHERE timestamp >= ?
        AND source_type = 'hook'
        AND source_identifier IN ('session-end-hook', 'pre-compact-hook', 'stop-hook', 'hook', 'recall-defence')
    `).get(since) as { total: number; nonNull: number | null };
    if (hookCounts.total >= minRowsForWarn && (hookCounts.nonNull ?? 0) === 0) {
      return {
        label,
        status: 'warn',
        message: `${hookCounts.total} hook-captured audit rows in the last ${windowDays} days and none carries attestation — ` +
          'these writers attest in the current build, so still-running pre-upgrade processes are writing them',
        fix: 'These writers attest in the current build — still-running pre-upgrade processes are writing them. Run `openclaw gateway restart` and restart MCP / dashboard so they load the current build',
      };
    }

    return {
      label,
      status: 'pass',
      message: `${pct}% of the last ${windowDays} days' ${total} audit rows carry attestation ` +
        `(${attested} attested / ${unattested} explicitly unattested / ${unplumbed} unplumbed)`,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'warn', message: `could not measure: ${msg}` };
  } finally {
    if (opened && db) {
      try { db.close(); } catch { /* readonly close is best-effort */ }
    }
  }
}

// The #674 trigger exactly as schema.sql, inline-schema.ts and migrations.ts
// create it (SQLite stores it without IF NOT EXISTS or the final semicolon).
const SHIPPED_PROJECT_IMMUTABILITY_TRIGGER_SQL = "CREATE TRIGGER trg_defence_audit_chained_project_immutable BEFORE UPDATE OF project ON defence_audit WHEN OLD.seq IS NOT NULL AND NEW.project IS NOT OLD.project BEGIN SELECT RAISE(ABORT, 'ShieldCortex #674: project of a chained defence_audit row is immutable (an older ShieldCortex build may be opening this database)'); END";

/**
 * #834: true only when the database holds the shipped #674 trigger: the right
 * name, on `defence_audit`, with the shipped definition (whitespace aside).
 * A same-named trigger with another body or on another table does not prevent
 * the backfill, and `CREATE TRIGGER IF NOT EXISTS` never replaces it, so it
 * counts as missing. A catalog read that throws also counts as missing.
 * Read-only: one `sqlite_master` SELECT.
 */
export function hasShippedProjectImmutabilityTrigger(db: { prepare(sql: string): { all(...params: unknown[]): unknown[] } }): boolean {
  return projectImmutabilityTriggerState(db) === 'shipped';
}

/**
 * #834: why the protecting trigger does or does not count.
 * - `shipped`: the shipped definition on `defence_audit`.
 * - `absent`: no trigger holds the name; opening the database with a current
 *   build creates it (`CREATE TRIGGER IF NOT EXISTS`).
 * - `other`: a different trigger holds the name; a current build never replaces
 *   it, so it must be removed before the shipped one can be installed.
 * - `unreadable`: the catalog read threw.
 */
export type ProjectImmutabilityTriggerState = 'shipped' | 'absent' | 'other' | 'unreadable';

export function projectImmutabilityTriggerState(db: { prepare(sql: string): { all(...params: unknown[]): unknown[] } }): ProjectImmutabilityTriggerState {
  try {
    const rows = db.prepare("SELECT tbl_name, sql FROM sqlite_master WHERE type='trigger' AND name=?")
      .all('trg_defence_audit_chained_project_immutable') as { tbl_name: unknown; sql: unknown }[];
    if (rows.length === 0) return 'absent';
    if (rows.length !== 1) return 'other';
    const [row] = rows;
    if (row.tbl_name !== 'defence_audit' || typeof row.sql !== 'string') return 'other';
    const normalised = row.sql.replace(/\s+/g, ' ').trim().replace(/;$/, '').trim();
    return normalised === SHIPPED_PROJECT_IMMUTABILITY_TRIGGER_SQL ? 'shipped' : 'other';
  } catch {
    return 'unreadable';
  }
}

function missingTriggerFix(state: Exclude<ProjectImmutabilityTriggerState, 'shipped'>): string {
  if (state === 'absent') {
    return 'The protecting trigger is missing, so the cause can recur. Opening the database with a current ShieldCortex (5.10.2 or later) recreates it.';
  }
  if (state === 'other') {
    return 'The protecting trigger is missing, so the cause can recur: a different trigger holds its name (`trg_defence_audit_chained_project_immutable`), and ShieldCortex never replaces a trigger that already holds the name. Remove that trigger (for example with `sqlite3`), then open the database with a current ShieldCortex (5.10.2 or later) to install the shipped one.';
  }
  return 'The protecting trigger is missing, so the cause can recur: doctor could not read the trigger catalog to confirm it.';
}

/**
 * Chained ledger (#617, design §5.7): one row from the SAME verifier as
 * `shieldcortex ledger verify` — consistent (pass), inconsistent (fail, with
 * the first bad seq), or unchained (warn: this database has no chain yet).
 * An inconsistent ledger is a warning only when every problem is the legacy
 * project backfill and the database has the trigger that prevents recurrence.
 * Rows with the old hook writer's shape stay a fail (shape cannot prove the
 * fault is historical). A count of hook audit rows that were not written
 * makes an otherwise clean row a warning.
 * A pass is local only: it never claims completeness or that the whole chain
 * was not rewritten; `ledger verify` prints the full limits statement.
 */
export async function checkChainedLedger(opts: { dbPath?: string } = {}): Promise<CheckResult> {
  const label = 'Chained ledger';
  const {
    verifyLedger, summariseLedgerReport, allProblemsAreLegacyProjectBackfill, hasLegacyUnchainedHookRows, allProblemsHaveLegacyCause, LEGACY_HOOK_ROW_EXPLANATION,
    unwrittenHookAuditRowCount, UNWRITTEN_HOOK_AUDIT_ROWS_EXPLANATION,
  } = await import('../defence/ledger/verify.js');
  const { resolveLedgerConfig } = await import('../defence/ledger/config.js');
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const Database = require('better-sqlite3');
  let db: any = null;
  let opened = false;
  try {
    if (opts.dbPath) {
      db = new Database(opts.dbPath, { readonly: true, fileMustExist: true });
      opened = true;
    } else {
      const { isDatabaseInitialized, getDatabase } = await import('../database/init.js');
      if (isDatabaseInitialized()) {
        db = getDatabase();
      } else {
        const dbPath = getDbPath();
        const gate = databasePrerequisite(label, dbPath);
        if (gate) return gate;
        db = new Database(dbPath, { readonly: true });
        opened = true;
      }
    }
    // #878: read-only — doctor never adopts, mints or self-heals the config.
    const report = verifyLedger(db, { heartbeatIntervalMs: resolveLedgerConfig({ readOnly: true }).heartbeatIntervalMs });
    const message = summariseLedgerReport(report);
    if (report.status === 'inconsistent') {
      if (allProblemsAreLegacyProjectBackfill(report)) {
        const triggerState = projectImmutabilityTriggerState(db);
        const triggerPresent = triggerState === 'shipped';
        const fix = `${report.problems.length} problem(s) are explained by a legacy project backfill: likely cause: an older ShieldCortex copy (5.2.1 or earlier) filled in \`project\` on chained audit rows; no digest field other than \`project\` changed in those rows. Find and remove or upgrade the old copy (check every global install and npx cache on this host). \`shieldcortex ledger verify\` shows the full report.`;
        return { label, status: triggerPresent ? 'warn' : 'fail', message, fix: triggerPresent
          ? `${fix} The cause cannot recur while the protecting trigger is present: the trigger now refuses those changes.`
          : `${fix} ${missingTriggerFix(triggerState as Exclude<ProjectImmutabilityTriggerState, 'shipped'>)}` };
      }
      // A legacy-unchained-hook-row cause is matched on row shape alone, and a
      // row written today by an old copy has the same shape. It explains the
      // failure; it never downgrades it.
      const fullReport = 'Run `shieldcortex ledger verify` for the full report; the audit history in this database was edited or rows were removed';
      // Only unchained inserts with the legacy cause: nothing here says a row was edited or removed.
      const onlyLegacyInserts = allProblemsHaveLegacyCause(report) && report.problems.every((p) => p.kind === 'unchained-row-after-start');
      const verifyHint = 'Run `shieldcortex ledger verify` for the full report';
      return { label, status: 'fail', message, fix: hasLegacyUnchainedHookRows(report)
        ? `${onlyLegacyInserts ? verifyHint : fullReport}. Rows with the old hook writer's shape: ${LEGACY_HOOK_ROW_EXPLANATION} \`shieldcortex ledger verify\` shows the row ids.`
        : fullReport };
    }
    // Lost hook audit coverage never reads as a clean pass.
    if (unwrittenHookAuditRowCount(report) !== null) {
      return { label, status: 'warn', message, fix: `Hook audit rows not written: ${UNWRITTEN_HOOK_AUDIT_ROWS_EXPLANATION} \`shieldcortex ledger verify\` shows the count by reason.` };
    }
    if (report.status === 'unchained') return { label, status: 'warn', message };
    return { label, status: 'pass', message };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'warn', message: `could not verify: ${msg}` };
  } finally {
    if (opened && db) {
      try { db.close(); } catch { /* readonly close is best-effort */ }
    }
  }
}

// ── Check: stale ShieldCortex copies (#674 part 2) ──────────────────
/**
 * An older ShieldCortex copy (5.2.1 or earlier) that opens the shared database
 * runs a start-up `project` backfill that does not skip chained audit rows.
 * Part 1 (#796) made the database refuse that rewrite once a current build has
 * opened it, but nothing told the operator the old copy was still there — and
 * it still adds unchained audit rows and deletes rows without a checkpoint,
 * which `ledger verify` reports and nothing blocks.
 *
 * This row looks for `shieldcortex` package directories in the fixed install
 * roots the rest of the doctor (and the OpenClaw plugin's runtime resolver)
 * already know about — global npm prefixes, nvm node versions, the npx cache,
 * and OpenClaw's npm tree and extension copies — and reads each one's
 * `package.json` version. It never runs a copy, never opens a database and
 * never writes. A project's own dependency tree is not searched: there is no
 * fixed root for it, and a filesystem walk is not what a doctor should do.
 *
 * Hermes plugin copies are not ShieldCortex package copies: the Hermes plugin
 * talks to the local API and never opens the database, so they are not listed.
 *
 * WARN, not FAIL: the copy may never run again, and only the operator knows.
 * A copy whose version cannot be read is "version unknown", never stale.
 */
export const STALE_COPIES_LABEL = 'Stale ShieldCortex copies';

/** Last release whose start-up backfill rewrites chained rows (#674). */
export const LAST_PRE_CHAIN_VERSION = '5.2.1';

/** Global npm prefixes outside $HOME, matching the plugin's runtime resolver. */
const SYSTEM_SHIELDCORTEX_PACKAGE_DIRS = [
  '/usr/lib/node_modules/shieldcortex',
  '/usr/local/lib/node_modules/shieldcortex',
  '/opt/homebrew/lib/node_modules/shieldcortex',
];

type CopyKind = 'global' | 'npx' | 'openclaw-bare' | 'openclaw-plugin';

interface CopyCandidate { dir: string; kind: CopyKind }

export type StaleCopyFinding =
  | { dir: string; kind: CopyKind; state: 'stale' | 'current'; version: string }
  | { dir: string; kind: CopyKind; state: 'unknown'; reason: string };

export interface StaleCopyScan {
  copies: StaleCopyFinding[];
  /** Install roots that exist but could not be listed or statted. */
  uninspectable: Array<{ path: string; code: string }>;
}

function errCode(err: unknown): string {
  return (err as NodeJS.ErrnoException)?.code ?? 'UNKNOWN';
}

/** ENOENT/ENOTDIR mean "not there"; anything else is "could not inspect". */
function isMissingCode(code: string): boolean {
  return code === 'ENOENT' || code === 'ENOTDIR';
}

const MAX_CANDIDATE_PACKAGE_JSON_BYTES = 64 * 1024;

/**
 * Read a candidate copy's package.json without blocking: opened non-blocking
 * so a FIFO with no writer cannot hang doctor, and only a regular file of at
 * most 64 KiB is read, from the descriptor that was checked.
 */
function readCandidatePackageJson(file: string): { ok: true; raw: string } | { ok: false; reason: string } {
  let fd: number;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
  } catch (err: unknown) {
    const code = errCode(err);
    return { ok: false, reason: code === 'ENOENT' ? 'no package.json' : `package.json unreadable (${code})` };
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return { ok: false, reason: 'package.json is not a regular file' };
    if (st.size > MAX_CANDIDATE_PACKAGE_JSON_BYTES) return { ok: false, reason: 'package.json is larger than 64 KiB' };
    const buf = Buffer.alloc(MAX_CANDIDATE_PACKAGE_JSON_BYTES);
    let len = 0;
    while (len < buf.length) {
      const n = fs.readSync(fd, buf, len, buf.length - len, null);
      if (n === 0) break;
      len += n;
    }
    return { ok: true, raw: buf.toString('utf-8', 0, len) };
  } catch (err: unknown) {
    return { ok: false, reason: `package.json unreadable (${errCode(err)})` };
  } finally {
    try { fs.closeSync(fd); } catch { /* nothing to recover */ }
  }
}

/**
 * Discover `shieldcortex` package copies in the fixed install roots and read
 * each version from its package.json. Read-only and fail-soft: every error is
 * recorded, none is thrown. `systemPackageDirs` is a test seam for the
 * absolute global prefixes, which a test must not read on a real host.
 */
export function scanStaleShieldCortexCopies(
  home: string = os.homedir(),
  opts: { systemPackageDirs?: string[] } = {},
): StaleCopyScan {
  const uninspectable: StaleCopyScan['uninspectable'] = [];
  const candidates: CopyCandidate[] = [];

  /** Children of `dir` (names), or [] when it is absent or unreadable. */
  const list = (dir: string, filter: (name: string) => boolean = () => true): string[] => {
    try {
      return fs.readdirSync(dir).filter(filter).sort();
    } catch (err: unknown) {
      const code = errCode(err);
      if (!isMissingCode(code)) uninspectable.push({ path: dir, code });
      return [];
    }
  };

  for (const dir of opts.systemPackageDirs ?? SYSTEM_SHIELDCORTEX_PACKAGE_DIRS) {
    candidates.push({ dir, kind: 'global' });
  }
  for (const prefix of ['.npm-global', '.local']) {
    candidates.push({ dir: path.join(home, prefix, 'lib', 'node_modules', 'shieldcortex'), kind: 'global' });
  }
  const nvmVersions = path.join(home, '.nvm', 'versions', 'node');
  for (const v of list(nvmVersions)) {
    candidates.push({ dir: path.join(nvmVersions, v, 'lib', 'node_modules', 'shieldcortex'), kind: 'global' });
  }
  const npxCache = path.join(home, '.npm', '_npx');
  for (const h of list(npxCache)) {
    candidates.push({ dir: path.join(npxCache, h, 'node_modules', 'shieldcortex'), kind: 'npx' });
  }
  const openclaw = path.join(home, '.openclaw');
  candidates.push({ dir: path.join(openclaw, 'npm', 'node_modules', 'shieldcortex'), kind: 'openclaw-bare' });
  const ocProjects = path.join(openclaw, 'npm', 'projects');
  for (const p of list(ocProjects, (n) => n.includes('shieldcortex-realtime'))) {
    candidates.push({ dir: path.join(ocProjects, p, 'node_modules', 'shieldcortex'), kind: 'openclaw-plugin' });
  }
  const ocExtensions = path.join(openclaw, 'extensions');
  for (const e of list(ocExtensions, (n) => n.includes('shieldcortex-realtime'))) {
    candidates.push({ dir: path.join(ocExtensions, e, 'node_modules', 'shieldcortex'), kind: 'openclaw-plugin' });
  }

  const copies: StaleCopyFinding[] = [];
  const seen = new Set<string>();
  for (const { dir, kind } of candidates) {
    try {
      if (!fs.statSync(dir).isDirectory()) continue;
    } catch (err: unknown) {
      const code = errCode(err);
      if (!isMissingCode(code)) uninspectable.push({ path: dir, code });
      continue;
    }
    let real = dir;
    try { real = fs.realpathSync(dir); } catch { /* keep the listed path */ }
    if (seen.has(real)) continue;
    seen.add(real);

    const read = readCandidatePackageJson(path.join(dir, 'package.json'));
    if (!read.ok) {
      copies.push({ dir, kind, state: 'unknown', reason: read.reason });
      continue;
    }
    const raw = read.raw;
    let parsed: { name?: unknown; version?: unknown };
    try {
      parsed = JSON.parse(raw) as { name?: unknown; version?: unknown };
    } catch {
      copies.push({ dir, kind, state: 'unknown', reason: 'package.json is not valid JSON' });
      continue;
    }
    // A directory named shieldcortex that declares another package is not a copy.
    if (typeof parsed?.name === 'string' && parsed.name !== 'shieldcortex') continue;
    const version = typeof parsed?.version === 'string' ? semver.valid(parsed.version) : null;
    if (!version) {
      copies.push({ dir, kind, state: 'unknown', reason: 'package.json has no valid semver version' });
      continue;
    }
    copies.push({ dir, kind, state: semver.lte(version, LAST_PRE_CHAIN_VERSION) ? 'stale' : 'current', version });
  }
  return { copies, uninspectable };
}

/** Home-relative display against the scanned home, not the process's. */
function showUnder(home: string, target: string): string {
  return target === home || target.startsWith(home + path.sep) ? '~' + target.slice(home.length) : target;
}

function staleCopyRemedy(home: string, copy: CopyCandidate): string {
  const shown = showUnder(home, copy.dir);
  switch (copy.kind) {
    case 'global':
      return `${shown}: update it with \`npm install -g shieldcortex@latest\` using the npm that owns that prefix, or remove it with \`npm uninstall -g shieldcortex\``;
    case 'npx':
      return `${shown}: remove that npx cache entry (\`rm -rf ${showUnder(home, path.dirname(path.dirname(copy.dir)))}\`); a command pinned to an old version (\`npx shieldcortex@5.x\`) fetches it again, so update the pin too`;
    case 'openclaw-bare':
      return `${shown}: remove it; the supported OpenClaw install is @drakon-systems/shieldcortex-realtime`;
    case 'openclaw-plugin':
      return `${shown}: update it (\`npm install shieldcortex@latest\` in ${showUnder(home, path.dirname(path.dirname(copy.dir)))}) or remove it`;
  }
}

export async function checkStaleShieldCortexCopies(
  home: string = os.homedir(),
  opts: { systemPackageDirs?: string[] } = {},
): Promise<CheckResult> {
  const label = STALE_COPIES_LABEL;
  let scan: StaleCopyScan;
  try {
    scan = scanStaleShieldCortexCopies(home, opts);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'info', message: `could not inspect install roots — ${msg}` };
  }
  const stale = scan.copies.flatMap((c) => (c.state === 'stale' ? [c] : []));
  const unknown = scan.copies.flatMap((c) => (c.state === 'unknown' ? [c] : []));
  const current = scan.copies.filter((c) => c.state === 'current');

  const notes: string[] = [];
  if (unknown.length > 0) {
    notes.push(`version unknown: ${unknown.map((c) => `${showUnder(home, c.dir)} (${c.reason})`).join(', ')}`);
  }
  if (scan.uninspectable.length > 0) {
    notes.push(`could not inspect: ${scan.uninspectable.map((u) => `${showUnder(home, u.path)} (${u.code})`).join(', ')}`);
  }
  const tail = notes.length > 0 ? ` — ${notes.join('; ')}` : '';

  if (stale.length > 0) {
    return {
      label,
      status: 'warn',
      message:
        `${stale.length} ShieldCortex copy(ies) at ${LAST_PRE_CHAIN_VERSION} or older: ` +
        stale.map((c) => `${showUnder(home, c.dir)} (v${c.version} ≤ ${LAST_PRE_CHAIN_VERSION})`).join(', ') +
        `. If one opens the shared database, its start-up backfill tries to rewrite the project of chained ` +
        `audit rows (refused once a current build has opened that database), and it still adds unchained ` +
        `audit rows and deletes rows without a checkpoint, which \`shieldcortex ledger verify\` reports (#674)` +
        tail,
      fix: `Update or remove each old copy — ${stale.map((c) => staleCopyRemedy(home, c)).join('; ')}.`,
    };
  }

  if (unknown.length > 0 || scan.uninspectable.length > 0) {
    return {
      label,
      status: 'info',
      message: `no copy at ${LAST_PRE_CHAIN_VERSION} or older found, but not every copy could be checked${tail}`,
      ...(scan.uninspectable.length > 0
        ? { fix: 'Give the user running the doctor permission to list the named paths, then re-run `shieldcortex doctor`.' }
        : {}),
    };
  }

  if (current.length > 0) {
    return {
      label,
      status: 'pass',
      message: `${current.length} ShieldCortex copy(ies) found in the checked install roots, all newer than ${LAST_PRE_CHAIN_VERSION}`,
    };
  }
  return { label, status: 'pass', message: 'clean (no ShieldCortex copies in the checked install roots)' };
}

export async function checkThreatGraph(
  opts: { lagWarnThreshold?: number; enabled?: boolean; nowMs?: number; sweepStaleMs?: number } = {},
): Promise<CheckResult> {
  const label = 'Threat graph';
  const lagWarnThreshold = opts.lagWarnThreshold ?? 1000;
  const sweepStaleMs = opts.sweepStaleMs ?? 6 * 60 * 60 * 1000; // 6h default

  // Config gate first: a deliberately disabled projector accrues lag by
  // design and must not WARN forever. `opts.enabled` is a test seam only.
  // Read-only (#878): doctor never adopts or self-heals the config it reports on.
  const { isThreatGraphEnabled, readRawConfig: readConfig } = await import('../cloud/config.js');
  const enabled = opts.enabled ?? isThreatGraphEnabled(readConfig({ readOnly: true }));
  if (!enabled) {
    return { label, status: 'info', message: 'disabled by config (threatGraph.enabled=false)' };
  }

  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const Database = require('better-sqlite3');
  let db: any = null;
  let opened = false;
  try {
    const { isDatabaseInitialized, getDatabase } = await import('../database/init.js');
    if (isDatabaseInitialized()) {
      db = getDatabase();
    } else {
      const dbPath = getDbPath();
      const gate = databasePrerequisite(label, dbPath);
      if (gate) return gate;
      db = new Database(dbPath, { readonly: true });
      opened = true;
    }

    const hasTable = db.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'threat_graph_state'"
    ).get();
    if (!hasTable) {
      return {
        label,
        status: 'info',
        message: 'threat-graph tables not present yet (created on next init after upgrade)',
      };
    }

    const state = db.prepare(
      'SELECT last_audit_id, last_rt_cursor, last_run_at, last_error FROM threat_graph_state WHERE id = 1'
    ).get() as { last_audit_id: number; last_rt_cursor: string; last_run_at: string | null; last_error: string | null } | undefined;
    const maxAudit = (db.prepare('SELECT COALESCE(MAX(id), 0) as m FROM defence_audit').get() as { m: number }).m;

    if (state?.last_error) {
      return {
        label,
        status: 'warn',
        message: `last projector run recorded an error: ${state.last_error.slice(0, 200)}`,
        fix: 'shieldcortex threat-graph rebuild',
      };
    }

    const cursor = state?.last_audit_id ?? 0;
    const lag = maxAudit - cursor;

    // Never-ran is not "caught up". A small backlog on a fresh install is a
    // friendly info (the next worker tick handles it); a backlog past the
    // warn threshold with no run ever means no worker is projecting — warn.
    const neverRan = (!state || !state.last_run_at) && cursor === 0;
    if (neverRan && maxAudit > 0 && lag <= lagWarnThreshold) {
      return {
        label,
        status: 'info',
        message: `projector has not run yet (${maxAudit} audit rows waiting) — a worker tick or \`shieldcortex threat-graph rebuild\` will populate the graph`,
      };
    }

    // A non-zero cursor with NO recorded run is the stalled-upgrade shape: an
    // old projector advanced the cursor, then every modern lease run died
    // before it could stamp last_run_at (observed live: the lease_token column
    // was missing on upgraded installs, the acquisition threw outside the
    // recorded path, and this check read "cursor close enough → ✅ caught up"
    // for weeks). Lag CANNOT distinguish "healthy and idle" from "dead and
    // frozen" — only a recorded completion can.
    if (cursor > 0 && !state?.last_run_at) {
      return {
        label,
        status: 'warn',
        message: `cursor is at ${cursor} but no projector run has ever completed on this install — ` +
          'the graph data predates the current projector, which is likely failing before it can record anything',
        fix: 'shieldcortex threat-graph rebuild (and check last_error afterwards)',
      };
    }

    if (lag > lagWarnThreshold) {
      return {
        label,
        status: 'warn',
        message: `projector is ${lag} audit rows behind (cursor ${cursor} of ${maxAudit})` +
          (state?.last_run_at ? `, last ran ${state.last_run_at}` : ', never ran'),
        fix: 'ensure a worker is running (MCP server or dashboard), or: shieldcortex threat-graph rebuild',
      };
    }

    // Idle-sweep freshness: source_risk drives the (advisory/enforce) trust
    // modifier, and a stalled sweep means stale risk feeding it. Warn when the
    // most-recent source_risk.updated_at is older than the budget. Only
    // meaningful once the table has rows.
    const hasRiskTable = db.prepare(
      "SELECT name FROM sqlite_master WHERE type='table' AND name='source_risk'"
    ).get();
    if (hasRiskTable) {
      const newest = db.prepare('SELECT MAX(updated_at) AS m FROM source_risk').get() as { m: string | null };
      if (newest.m) {
        const nowMs = opts.nowMs ?? Date.now();
        const ageMs = nowMs - Date.parse(newest.m);
        if (ageMs > sweepStaleMs) {
          return {
            label,
            status: 'warn',
            message: `risk sweep is stale — source_risk last refreshed ${newest.m} ` +
              `(${Math.round(ageMs / 3_600_000)}h ago); the trust modifier is reading stale risk`,
            fix: 'ensure a worker is running (MCP server or dashboard), or: shieldcortex threat-graph rebuild',
          };
        }
      }
    }

    // Open relation-channel conflicts (Phase E) are advisory review items, not
    // a projector fault — surface the count in the healthy message so the
    // operator knows there is a review queue without it reading as an error.
    let conflictNote = '';
    try {
      const openConflicts = (db.prepare(
        "SELECT COUNT(*) AS c FROM threat_nodes WHERE kind = 'event' AND key LIKE 'conflict:%'"
      ).get() as { c: number }).c;
      if (openConflicts > 0) {
        conflictNote = `; ${openConflicts} relation-channel conflict(s) awaiting review (shieldcortex threat-graph conflicts)`;
      }
    } catch { /* conflicts are a display extra — never fail the check on them */ }

    return {
      label,
      status: 'pass',
      message: (maxAudit === 0
        ? 'nothing to project yet'
        : `caught up (cursor ${cursor} of ${maxAudit}` +
          `${state?.last_rt_cursor ? `, realtime at ${state.last_rt_cursor}` : ''}` +
          `${state?.last_run_at ? `, last ran ${state.last_run_at}` : ''})`) + conflictNote,
    };
  } catch (e) {
    return {
      label,
      status: 'warn',
      message: `check failed: ${e instanceof Error ? e.message : String(e)}`,
    };
  } finally {
    if (opened && db) {
      try { db.close(); } catch { /* readonly probe */ }
    }
  }
}

/**
 * Gate for the checks that can say nothing without a readable database.
 * Returns the result to return early with, or null to carry on.
 *
 * The three states are deliberately distinct: absent is the friendly
 * fresh-install skip, unreadable is a ❌ that must never be collapsed into it
 * (#132), readable proceeds to the real check.
 */
function databasePrerequisite(label: string, dbPath: string): CheckResult | null {
  const probe = probePath(dbPath);
  if (probe.kind === 'absent') return skippedNoDatabase(label);
  if (probe.kind === 'present') return null;
  // No fix line here on purpose: the Database check already carries the
  // ownership remedy, and repeating it per dependent check turns "Suggested
  // fixes" into four copies of one sentence.
  return unreadableResult(label, dbPath, probe, { fix: false });
}

// ── Check 2: Schema version ──────────────────────────────
/**
 * Diff the live memories table against the canonical schema instead of a
 * hand-maintained column list. The old list froze at three ~v4.0 columns,
 * so v4.47.13 shipped a doctor that said "Schema: up to date" on a DB
 * missing defence_verdict while the write probe failed on it (21 Jul 2026
 * field incident). Deriving the expected set from getCanonicalSchema() —
 * the same source initDatabase() applies to fresh DBs — means a new
 * migration column is covered the day it lands in schema.sql, with no list
 * to forget.
 *
 * Only MISSING columns are drift: live extras (renamed/retired columns on
 * long-lived DBs) are harmless and stay silent.
 */
export function runSchemaDriftCheck(dbPath: string): CheckResult {
  const prerequisite = databasePrerequisite('Schema', dbPath);
  if (prerequisite) return prerequisite;

  try {
    const Database = require('better-sqlite3');

    const reference = new Database(':memory:');
    let expected: string[];
    try {
      reference.exec(getCanonicalSchema());
      expected = (reference.pragma('table_info(memories)') as Array<{ name: string }>)
        .map((c) => c.name);
    } finally {
      reference.close();
    }

    const db = new Database(dbPath, { readonly: true });
    try {
      const columns = db.pragma('table_info(memories)') as Array<{ name: string }>;
      const columnNames = new Set(columns.map((c: { name: string }) => c.name));

      const missing = expected.filter(col => !columnNames.has(col));

      if (missing.length === 0) {
        return { label: 'Schema', status: 'pass', message: 'up to date' };
      } else {
        return {
          label: 'Schema',
          status: 'warn',
          message: `missing columns: ${missing.join(', ')}`,
          fix: 'Restart the MCP server to auto-migrate, or run: shieldcortex setup claude',
        };
      }
    } finally {
      db.close();
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Schema', status: 'warn', message: `check failed — ${msg}` };
  }
}

async function checkSchema(): Promise<CheckResult> {
  return runSchemaDriftCheck(getDbPath());
}

// ── Check 3: Memory stats ─────────────────────────────────
/**
 * Pure helper for the memory-count check. Exported so tests can drive it
 * against a temp database instead of the homedir install.
 *
 * #650: the `STM — consolidation needed` row fires only when STM is OVER the
 * configured cap, because that is the only condition `shieldcortex consolidate`
 * clears: consolidate() promotes, expires and then cap-evicts down to the cap
 * and no further, and the store's own auto-enforcement triggers on the same
 * `> cap` test. The old row warned from 90% of a hardcoded 100, so a busy
 * install sitting at its cap (the designed steady state) was told to run a
 * command that could never make the row go away.
 *
 * `config` is injectable so tests pin the cap instead of reading the host's
 * memory settings.
 */
export function runMemoryStatsCheck(
  dbPath: string,
  config?: Pick<MemoryConfig, 'maxShortTermMemories' | 'maxLongTermMemories'>,
): CheckResult {
  const capResolution = config ? null : resolveMemoryConfigWithIntegrity();
  config ??= capResolution!.config;
  const prerequisite = databasePrerequisite('Memories', dbPath);
  if (prerequisite) return prerequisite;

  try {
    const Database = require('better-sqlite3');
    const db = new Database(dbPath, { readonly: true });
    try {
      const total = (db.prepare('SELECT COUNT(*) as count FROM memories').get() as { count: number }).count;
      const stm = (db.prepare("SELECT COUNT(*) as count FROM memories WHERE type = 'short_term'").get() as { count: number }).count;
      const ltm = (db.prepare("SELECT COUNT(*) as count FROM memories WHERE type = 'long_term'").get() as { count: number }).count;

      const STM_LIMIT = config.maxShortTermMemories;
      const LTM_LIMIT = config.maxLongTermMemories;

      let status: CheckStatus = 'pass';
      const warnings: string[] = [];
      const fixes: string[] = [];

      if (capResolution?.ignoredCapReason) {
        status = 'warn';
        // #1132: unverified caps are clamped, not dropped — below the default
        // they are ignored, above it they apply up to the setter maximum. The
        // count rows below use that effective cap.
        const why = capResolution.ignoredCapReason === 'unsigned'
          ? 'config lacks a verifying embedded signature'
          : capResolution.ignoredCapReason === 'unverified'
            ? 'config is unsigned and unverified'
            : 'config signature does not verify';
        warnings.push(
          `stored caps not verified because ${why}; caps below the default `
          + `(LTM ${DEFAULT_MEMORY_CAPS.maxLongTermMemories}, STM ${DEFAULT_MEMORY_CAPS.maxShortTermMemories}) are ignored`,
        );
        fixes.push(capResolution.ignoredCapReason === 'invalid-signature'
          ? 'Review config.json; if the memory caps are yours, run `shieldcortex config --resign` to sign them.'
          : 'Review config.json; if the memory caps are yours, set them with `shieldcortex config --memory-cap ltm=N,stm=M` to sign them.');
      }

      if (stm > STM_LIMIT) {
        status = 'warn';
        warnings.push(`${stm}/${STM_LIMIT} STM — consolidation needed`);
        fixes.push(
          'STM is over its cap. Run `shieldcortex consolidate` to promote, expire and evict short-term memory ' +
          'down to the cap (the brain worker does the same on its own schedule). The same pass also evicts ' +
          'long-term memory that is over its own cap and resolves identical long-term pairs; it reports each ' +
          'count separately. Rows captured within the last hour and pinned rows are never evicted, so a breach ' +
          'made of fresh captures clears on a later run.',
        );
      }
      if (ltm > LTM_LIMIT) {
        // Over the cap (e.g. the operator just lowered it): consolidate DOES
        // change this state — enforceMemoryLimitsByTier evicts the excess.
        // Offering a higher cap here would undo the operator's own choice.
        status = 'warn';
        warnings.push(`${ltm}/${LTM_LIMIT} LTM — over its cap`);
        fixes.push(
          'LTM is over its cap. Run `shieldcortex consolidate` to evict the oldest, least-used long-term memories ' +
          'down to the cap (the brain worker does the same on its own schedule). Rows captured within the last ' +
          'hour and pinned rows are never evicted, so a breach made of fresh or pinned rows can remain after it runs.',
        );
      } else if (ltm >= LTM_LIMIT * 0.95) {
        // #1043/#1121: at the cap, consolidate cannot help — it evicts only
        // rows OVER the cap, so the store is already forgetting one old memory
        // per new one. The command that changes this state is the cap setter.
        status = 'warn';
        warnings.push(
          `${ltm}/${LTM_LIMIT} LTM — ${ltm >= LTM_LIMIT ? 'at' : 'near'} its cap; at the cap, consolidation `
          + 'evicts the oldest, least-used unpinned memories to make room for new ones',
        );
        // The suggestion is one the setter accepts: twice the cap, clamped to
        // its LTM_CAP_MIN..LTM_CAP_MAX range. At (or, hand-edited, above) the
        // maximum there is no higher cap to offer, so no command is named.
        const suggested = Math.max(LTM_CAP_MIN, Math.min(LTM_LIMIT * 2, LTM_CAP_MAX));
        fixes.push(
          'Running consolidate will not change this: it evicts only what is OVER the cap. '
          + (suggested > LTM_LIMIT
            ? `To keep more long-term memories, raise the cap: \`shieldcortex config --memory-cap ltm=${suggested}\`.`
            : `The cap (${LTM_LIMIT}) is already at the largest the setter accepts (${LTM_CAP_MAX}), so it cannot be `
              + 'raised further. New long-term memories will keep replacing the oldest, least-used unpinned ones.'),
        );
      } else if (ltm >= LTM_LIMIT * 0.9) {
        status = 'warn';
        warnings.push(`${ltm}/${LTM_LIMIT} LTM — approaching limit`);
        fixes.push(
          'Housekeeping. LTM is near its cap. The worker consolidates on its own schedule, and consolidation ' +
          'evicts long-term rows only once LTM is OVER the cap (never rows captured within the last hour or ' +
          'pinned rows), so this row can stay while LTM sits between 90% and 95%. No action needed unless ' +
          'recall feels stale.',
        );
      }

      const message = warnings.length > 0
        ? `${total} total (${stm} STM, ${ltm} LTM) — ${warnings.join('; ')}`
        : `${total} total (${stm} STM, ${ltm} LTM)`;

      return {
        label: 'Memories',
        status,
        message,
        ...(fixes.length > 0 ? { fix: fixes.join(' ') } : {}),
      };
    } finally {
      db.close();
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Memories', status: 'warn', message: `check failed — ${msg}` };
  }
}

async function checkMemoryStats(): Promise<CheckResult> {
  return runMemoryStatsCheck(getDbPath());
}

// ── Check 3a: Semantic coverage (#458) ────────────────────
/**
 * What fraction of the store is actually reachable by semantic recall.
 *
 * `src/memory/search.ts` selects `WHERE embedding IS NOT NULL`. A row without a
 * vector is therefore not ranked badly — it is not a candidate at all, and no
 * surface says so. Until 4.54.16 the hook writer never populated the column, so
 * on a host where auto-capture dominates (which is what the `sc_only` plane
 * makes it) the majority of memories were silently unsearchable while every
 * other check on this report passed. Measured on clawdbot1 2026-09-02: 302 of
 * 342 rows, 88%, across four months.
 *
 * Reported as a ratio rather than a count because the count alone is
 * meaningless — 300 un-embedded rows in a 100,000-row store is noise, and 30 in
 * a store of 40 is the whole product not working.
 *
 * WARN rather than FAIL: recall degrades, nothing is lost or exposed, and the
 * repair is a single command. A check that cries damage over a degradation is
 * how it earns the right to be ignored.
 *
 * Exported for tests, in the style of runMemoryStatsCheck.
 */
/** Total memories and how many carry no vector. Read-only; loads no model. */
function countEmbeddings(db: { prepare(sql: string): { get(): unknown } }): { total: number; missing: number } {
  const total = (db.prepare('SELECT COUNT(*) as count FROM memories').get() as { count: number }).count;
  const missing = (db.prepare('SELECT COUNT(*) as count FROM memories WHERE embedding IS NULL').get() as { count: number }).count;
  return { total, missing };
}

/**
 * #1201: informational vectorless count for a Semantic coverage row that skips
 * the coverage verdict. The same read-only count query as the full check; no
 * model, no status change, no advice. Empty when the database is absent,
 * unreadable, empty or the query fails, so the row never gets worse for it.
 */
function vectorlessNote(dbPath: string): string {
  if (databasePrerequisite('Semantic coverage', dbPath)) return '';
  try {
    const Database = require('better-sqlite3');
    const db = new Database(dbPath, { readonly: true });
    try {
      const { total, missing } = countEmbeddings(db);
      return total === 0 ? '' : ` ${missing} of ${total} memories have no vector (informational; keyword search still finds them).`;
    } finally {
      db.close();
    }
  } catch {
    return '';
  }
}

export function runSemanticCoverageCheck(dbPath: string): CheckResult {
  const label = 'Semantic coverage';
  const prerequisite = databasePrerequisite(label, dbPath);
  if (prerequisite) return prerequisite;

  try {
    const Database = require('better-sqlite3');
    const db = new Database(dbPath, { readonly: true });
    try {
      const { total, missing } = countEmbeddings(db);
      if (total === 0) {
        return { label, status: 'pass', message: 'no memories stored yet' };
      }

      const embedded = total - missing;
      const pct = Math.round((missing / total) * 100);

      if (missing === 0) {
        return { label, status: 'pass', message: `${embedded}/${total} memories embedded — all searchable semantically` };
      }

      // A handful of un-embedded rows is normal: the hook embed is best-effort
      // under a timeout, so a slow model load legitimately leaves the odd row
      // for the backfill. A tenth of the store is not that.
      const status: CheckStatus = pct >= 10 ? 'warn' : 'pass';
      const message = `${embedded}/${total} memories embedded — ${missing} (${pct}%) have no vector and are INVISIBLE to semantic recall`
        + (status === 'warn' ? ' (search.ts filters WHERE embedding IS NOT NULL; they are not ranked low, they are not candidates)' : '');

      return {
        label,
        status,
        message,
        ...(status === 'warn'
          ? { fix: 'Backfill the missing vectors with `shieldcortex memories embed-backfill --execute`. If the count keeps growing after a backfill, the write path is dropping them again — that is #458 and it needs the hook writer, not another backfill.' }
          : {}),
      };
    } finally {
      db.close();
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'warn', message: `check failed — ${msg}` };
  }
}

async function checkSemanticCoverage(): Promise<CheckResult> {
  return checkSemanticCoverageAt(getDbPath());
}

/**
 * Coverage advice is only offered when an embed-backfill could actually run.
 *
 * #1108: if the optional embeddings package cannot be resolved, or the ESM entry
 * it resolves to is not a file, or embeddings were turned off with
 * SHIELDCORTEX_SKIP_EMBEDDINGS=1, this row does not recommend a backfill and
 * does not promise a download. That fault belongs to the Optional ML stack row
 * (or to the intentional opt-out), not to the cache. The package stays
 * optional; the flag is not treated as disabling any defence path that does
 * not itself honour it.
 *
 * #632: the prerequisite is the worker's own configuration (root, offline flag
 * and HF_ENDPOINT) plus the cache it points at, from the same readiness helper
 * the hook gate uses. An invalid setting, or an offline cache that is missing,
 * corrupt or lacks tokenizer/config files, skips the advice: recommending
 * `embed-backfill --execute` there would point at a repair that cannot load the
 * model. Online, a missing/corrupt weight skips as before (a backfill would
 * download it); missing siblings online keep the pre-#632 behaviour.
 *
 * Exported with explicit env/home so tests drive the real check against a
 * fixture database and cache. An explicit `env` is the whole environment for
 * the skip flag, matching inspectEmbeddingReadiness — not a patch on
 * process.env. Omit it and the live process environment is used.
 */
export async function checkSemanticCoverageAt(
  dbPath: string,
  opts: {
    env?: Record<string, string | undefined>;
    home?: string;
    /** Injected package resolve. Default matches ESM import(), not require(). */
    resolve?: (spec: string) => string;
    /** Injected onnxruntime-node binding probe (#1201). */
    nativeBinding?: OptionalMlNativeBindingProbe;
  } = {},
): Promise<CheckResult> {
  const label = 'Semantic coverage';
  // Before the cache inspector: a missing package or an intentional opt-out
  // must not fall through to "that would download model.onnx".
  const blocked = optionalMlUseBlock(opts);
  if (blocked) {
    const message = blocked.kind === 'disabled'
      ? 'embeddings are intentionally disabled via SHIELDCORTEX_SKIP_EMBEDDINGS=1 — coverage skipped (see the Optional ML stack row). A backfill cannot run while that flag is set.'
      : blocked.kind === 'missing'
        ? 'optional package is not installed — coverage skipped (see the Optional ML stack row). A backfill cannot load without that package.'
        : `${nativeBuildGapText(blocked)} — coverage skipped (see the Optional ML stack row). A backfill cannot load the model on this machine.` +
          vectorlessNote(dbPath);
    return { label, status: 'pass', message };
  }
  try {
    const { inspectEmbeddingReadiness } = await import('../embeddings/model-cache.js');
    const { boundForDisplay } = await import('../embeddings/model-config.js');
    const r = await inspectEmbeddingReadiness({ env: opts.env, home: opts.home });
    const skipped = 'coverage skipped so doctor does not recommend an embed-backfill';
    if (r.configError !== undefined) {
      return {
        label,
        status: 'pass',
        message: `embedding model configuration is invalid — ${skipped} that cannot load the model (see the Embeddings row). ${r.configError}`,
      };
    }
    const { config, inspection: insp, missingSiblings } = r;
    if (insp.status !== 'ok') {
      return {
        label,
        status: 'pass',
        message: config.offline
          ? `embedding model cache is ${insp.status} and offline mode will not download it — ${skipped} until the cache is provisioned. Cache: ${boundForDisplay(insp.onnxPath)}`
          : `embedding model cache is ${insp.status} — ${skipped} (that would download model.onnx). Cache: ${boundForDisplay(insp.onnxPath)}`,
      };
    }
    if (config.offline && missingSiblings.length) {
      return {
        label,
        status: 'pass',
        message: `${missingSiblings.join(', ')} missing and offline mode will not fetch them — ${skipped} until the cache is provisioned. Model dir: ${boundForDisplay(insp.cacheDir)}`,
      };
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'warn', message: `model-cache inspect failed — ${msg}` };
  }
  return runSemanticCoverageCheck(dbPath);
}

// ── Check 3b: Write-path smoke test ───────────────────────
/**
 * The honest "is it working?" check.
 *
 * Doctor checks have historically gone green while writes were silently
 * failing (v4.12.4 path-encoding bug, v4.12.5 NOT NULL UUID schema gap).
 * The pattern: schema introspection passed (columns existed) but actual
 * INSERTs threw constraint violations during real workloads.
 *
 * This check does a real round-trip — INSERT a tagged probe memory,
 * SELECT it back, DELETE it. If any step fails, doctor reports the
 * actual error string instead of "all green". The probe is tagged with
 * a unique source identifier so it can never be confused with real data
 * and gets deleted at the end of the check.
 */
/**
 * Pure helper for the write-path round-trip. Exported so tests can
 * exercise it against any database path (in-memory or temp file)
 * without going through doctor's homedir-derived getDbPath().
 */
export function runWritePathProbe(dbPath: string, env: Environment = detectEnvironment()): CheckResult {
  const prerequisite = databasePrerequisite('Write path', dbPath);
  if (prerequisite) return prerequisite;

  let db: any = null;
  const probeUuid = `doctor-probe-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  const probeTitle = '__shieldcortex_doctor_probe__';

  // On an OpenClaw-only / headless box there is no MCP server to "restart" —
  // telling the user to do so is a dead end. The reliable heal is any command
  // that opens the DB through the init/migration path; `shieldcortex repair`
  // does that (and rebuilds a broken engine too). (#116)
  const isOpenClawOnly = env.hasOpenClaw && !env.hasClaude;
  const failFix = isOpenClawOnly
    ? 'Run `shieldcortex repair` — it opens the database through the full init/migration path (and rebuilds the DB engine if that is the fault). This box has no MCP server to restart.'
    : 'This is the smoking gun for a stale schema or migration drift. Run `shieldcortex repair` (opens the DB through the full init/migration path), restart the MCP server (auto-migrates on next open), or re-install: shieldcortex setup claude';

  try {
    const Database = require('better-sqlite3');
    db = new Database(dbPath);

    // Bring the schema current before probing — the same migration path
    // initDatabase() runs on every open (runMigrations → canonical schema).
    // Without this the probe opened the DB raw and INSERTed against whatever
    // was on disk, so a healthy pre-restart DB that is merely missing a
    // freshly-added column (e.g. 4.47.13's defence_verdict) failed here and
    // doctor cried "migration drift" on an install one open away from healthy.
    // Pending migrations apply on the next real init anyway; applying them here
    // makes the probe test the schema the runtime will actually use. (#116)
    runMigrations(db);
    db.exec(getCanonicalSchema());

    // INSERT — exercises NOT NULL columns + CHECK constraints. The schema
    // adds these silently across versions; an INSERT against a stale schema
    // is the exact failure mode v4.12.5 had.
    // P1/WS3: stamp explicit provenance (verdict + low trust + source_kind) so
    // the probe is honestly attributed, not defaulted to trust 1.0 / unverified.
    db.prepare(`
      INSERT INTO memories (uuid, type, category, title, content, salience, source, source_kind, capture_method, trust_score, defence_verdict)
      VALUES (?, 'short_term', 'note', ?, 'doctor probe — safe to delete', 0.01, 'cli:doctor', 'cli', 'doctor-probe', 0.01, 'probe')
    `).run(probeUuid, probeTitle);

    // SELECT — exercises the FTS5 + index path
    const row = db.prepare('SELECT id, title FROM memories WHERE uuid = ?').get(probeUuid) as { id: number; title: string } | undefined;
    if (!row || row.title !== probeTitle) {
      return {
        label: 'Write path',
        status: 'fail',
        message: 'wrote a probe row but could not read it back',
        fix: 'Database may be corrupted. Run `shieldcortex consolidate` then re-run doctor.',
      };
    }

    // DELETE — exercises the cascade triggers (FTS5 cleanup)
    const deleteResult = db.prepare('DELETE FROM memories WHERE uuid = ?').run(probeUuid);
    if (deleteResult.changes !== 1) {
      return {
        label: 'Write path',
        status: 'warn',
        message: `probe row written + read OK but delete affected ${deleteResult.changes} rows (expected 1)`,
        fix: 'Manual cleanup may be needed. Check ~/.shieldcortex/memories.db for orphaned rows.',
      };
    }

    return { label: 'Write path', status: 'pass', message: 'INSERT/SELECT/DELETE round-trip OK' };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    // Best-effort cleanup so we don't leave probe rows behind on a partial failure
    if (db) {
      try { db.prepare('DELETE FROM memories WHERE uuid = ?').run(probeUuid); } catch { /* ignore */ }
    }
    return {
      label: 'Write path',
      status: 'fail',
      message: `round-trip failed — ${msg}`,
      fix: failFix,
    };
  } finally {
    if (db) {
      try { db.close(); } catch { /* ignore */ }
    }
  }
}

async function checkWritePath(): Promise<CheckResult> {
  return runWritePathProbe(getDbPath());
}

// ── Check 4: Hook installation ────────────────────────────
/**
 * Pure helper for the hook-installation check. Exported so tests can point it
 * at a temp settings.json (or a deliberately absent one) without touching the
 * real homedir.
 */
export function runHooksCheck(
  settingsPath: string,
  env: Environment = detectEnvironment(),
  /** The detected Claude Code build (null: not on PATH; undefined: not looked up). */
  cli?: ClaudeCodeInstall | null,
  /** Does a hook command resolve to something runnable? Injectable for tests. */
  resolves: (command: string) => boolean = hookCommandResolves,
): CheckResult {
  const probe = probePath(settingsPath);

  if (probe.kind === 'denied' || probe.kind === 'error') {
    // A settings.json we cannot read is not "not configured yet" — doctor
    // simply cannot tell whether the hooks are wired, and saying so is the
    // only honest answer (#132).
    return unreadableResult('Hooks', settingsPath, probe, {
      fix: `Check ownership and permissions of ${tildify(settingsPath)} — while it is unreadable, doctor cannot tell whether the hooks are wired.`,
    });
  }

  if (probe.kind === 'absent') {
    // No settings.json is not a fault. Either Claude Code isn't on this box at
    // all (OpenClaw-only / headless installs never grow one), or it is and the
    // user hasn't run `shieldcortex setup` yet — the exact state of every
    // fresh install. A ⚠️ here told healthy boxes something was wrong (#129).
    return env.hasClaude
      ? {
          label: 'Hooks',
          status: 'info',
          message: 'not configured yet — no ~/.claude/settings.json',
          fix: 'Run `shieldcortex setup claude` to configure hooks',
        }
      : {
          label: 'Hooks',
          status: 'info',
          message: 'not applicable — Claude Code not detected on this host',
        };
  }

  try {
    const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf-8'));
    const hooks = settings.hooks || {};

    // Single source of truth: whatever `shieldcortex setup claude` actually installs.
    // Previously hardcoded a different list which produced false "missing" warnings
    // after SessionEnd was removed from defaults (was crashing OpenClaw agents). [#23]
    const hookNames = [...REQUIRED_HOOK_NAMES];
    let installed = 0;
    const missing: string[] = [];

    // Commands that are configured but do NOT resolve. This is the #146 check:
    // a hook entry existing in settings.json says nothing about whether it runs.
    // Three of four fleet boxes on 31 Jul 2026 had every hook configured and
    // every hook dead, because a bare command name does not resolve in the
    // non-interactive shell a harness spawns hooks in — and this check used to
    // report that state as a clean pass.
    const unresolvable: string[] = [];

    // PreToolUse is counted only through a hook Claude Code runs as the guard
    // (settings-hooks.ts inspectPreToolUseHooks / isGuardView: synchronous,
    // type command, every tool, our command, valid fields, not replaced by a
    // later duplicate). Others are named, never counted.
    const preToolViews = inspectPreToolUseHooks(settings);
    const preToolIneffective = preToolViews.filter((v) => !isGuardView(v));
    const preToolEffective = preToolViews.length > preToolIneffective.length;
    const switchedOff = hooksSwitchedOff(settings);

    for (const name of hookNames) {
      const hookConfig = hooks[name];
      if (name === 'PreToolUse' && preToolViews.length > 0 && !preToolEffective) {
        missing.push('PreToolUse');
        continue;
      }
      if (hookConfig) {
        // Check if any hook command references shieldcortex.
        // Settings format: [{ hooks: [{ type, command, timeout }] }]
        const commands: string[] = Array.isArray(hookConfig)
          ? hookConfig.flatMap((entry: { hooks?: Array<{ command?: string }> }) =>
              (Array.isArray(entry?.hooks) ? entry.hooks : [])
                .map(h => h?.command)
                .filter((c): c is string => isOwnedHookCommand(c)),
            )
          : [];
        if (commands.length > 0) {
          installed++;
          if (!commands.every((c) => resolves(c))) unresolvable.push(name);
        } else {
          missing.push(name);
        }
      } else {
        missing.push(name);
      }
    }

    // The file's own switch comes first. With disableAllHooks: true nothing
    // here runs, so an unresolved command is reported as dormant, never as a
    // hook that blocks or fails at run time. A value Claude Code does not
    // accept is reported as it is, with any unresolved command, and no claim
    // either way about whether or when the hooks run.
    if (switchedOff) {
      const where = tildify(settingsPath);
      const unresolvedList = `${unresolvable.length} of them do not resolve (${unresolvable.join(', ')})`;
      const rewrite = 'run `shieldcortex setup claude` to rewrite the unresolved commands to an absolute path (#146)';
      if (switchedOff.malformed) {
        return {
          label: 'Hooks',
          status: 'warn',
          message: `${installed}/${hookNames.length} installed, but ${where} sets disableAllHooks to ${JSON.stringify(switchedOff.value)}, which Claude Code does not accept (true or false)` +
            (unresolvable.length > 0 ? `; ${unresolvedList}` : ', so doctor cannot tell whether they run'),
          fix: `Set disableAllHooks in ${where} to true or false, or remove it, by hand; ShieldCortex leaves it as it is` +
            (unresolvable.length > 0 ? `. Separately, ${rewrite}` : ''),
        };
      }
      return {
        label: 'Hooks',
        status: 'warn',
        message: `${installed}/${hookNames.length} installed but switched off: ${where} sets disableAllHooks: true, so Claude Code runs none of them` +
          (unresolvable.length > 0 ? `; ${unresolvable.length} of them also do not resolve (${unresolvable.join(', ')}), which matters only once hooks are back on` : ''),
        fix: `Remove disableAllHooks from ${where} by hand to turn hooks back on; ShieldCortex leaves it as it is` +
          (unresolvable.length > 0 ? `. Before that, ${rewrite}` : ''),
      };
    }

    // A configured-but-dead hook is worse than a missing one: the operator
    // believes they are protected. FAIL, not warn.
    if (unresolvable.length > 0) {
      // What an unresolvable PreToolUse hook does depends on that hook's own
      // onFailure and on whether this Claude Code applies the field: say which,
      // for the unresolved hook only.
      const deadPreTool = unresolvable.includes('PreToolUse')
        ? preToolViews.filter((v) => !resolves(v.command))
        : [];
      const deadBlocking = deadPreTool.filter((v) => v.onFailure === 'block' && isGuardView(v));
      let preToolNote = 'these hooks never run, so the guard is not enforcing here';
      if (deadBlocking.length > 0) {
        const applies = onFailureApplies(cli);
        preToolNote = applies === 'yes'
          ? 'PreToolUse fails closed, so Claude Code blocks EVERY tool call until this is fixed'
          : applies === 'no'
            ? `PreToolUse is set to fail closed, but Claude Code ${cli?.version} predates ${CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR}, so fail-closed is not supported on this build: these hooks never run and the guard is not enforcing here`
            : `PreToolUse is set to fail closed, but doctor could not confirm this Claude Code applies onFailure (${CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR}+): either every tool call is blocked or the guard is not enforcing here`;
      }
      return {
        label: 'Hooks',
        status: 'fail',
        message:
          `${installed}/${hookNames.length} installed but ${unresolvable.length} DO NOT RESOLVE ` +
          `(${unresolvable.join(', ')}) — ` + preToolNote,
        fix: 'Run `shieldcortex setup claude` to rewrite them to an absolute path (#146)',
      };
    }

    if (installed === hookNames.length) {
      return { label: 'Hooks', status: 'pass', message: `${installed}/${hookNames.length} installed and resolving` };
    } else {
      const ineffective = !preToolEffective && preToolIneffective.length > 0
        ? `; the ShieldCortex PreToolUse entry would not run as the guard (${whyNotGuard(preToolIneffective[0]!)})`
        : '';
      return {
        label: 'Hooks',
        status: 'warn',
        message: `${installed}/${hookNames.length} installed — missing: ${missing.join(', ')}${ineffective}`,
        fix: 'Run `shieldcortex setup claude` to configure hooks',
      };
    }
  } catch (err: unknown) {
    // A settings.json that stats but will not open (mode 000) is a permission
    // fault, not an inconclusive check.
    const denied = permissionFailure('Hooks', settingsPath, err, {
      fix: `Check ownership and permissions of ${tildify(settingsPath)} — while it is unreadable, doctor cannot tell whether the hooks are wired.`,
    });
    if (denied) return denied;
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Hooks', status: 'warn', message: `check failed — ${msg}` };
  }
}

/**
 * The operator's Claude settings file, through the same validated target
 * setup, update and repair use (doctor's entry point reads the home here).
 * Returns the checked, resolved file (checkedSettingsFile): callers open it
 * straight away, synchronously, so no await falls between check and open. A
 * target refused by its link policy is a warn row, never silently read.
 */
function doctorClaudeSettingsPath(label: string): { path: string } | { refused: CheckResult } {
  try {
    return { path: checkedSettingsFile(claudeSettingsTarget(os.homedir())) };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { refused: { label, status: 'warn', message: msg, fix: 'Point ~/.claude (and its settings.json) at a location inside your home, or edit the hooks by hand' } };
  }
}

/** Why a ShieldCortex PreToolUse hook is not counted as the guard, in words. */
function whyNotGuard(v: import('../setup/settings-hooks.js').PreToolUseHookView): string {
  if (v.problems.length > 0) return v.problems.join('; ');
  if (v.invalidTimeout !== undefined) return `its timeout is ${JSON.stringify(v.invalidTimeout)}, which Claude Code does not accept (a positive number of seconds), so it does not load this hook`;
  if (v.displacedBy) return `a later entry with the same command replaces it, and that one would not run as the guard (${v.displacedBy.join('; ')})`;
  return 'it runs as the guard';
}

/**
 * What doctor's Claude settings rows look up, injectable so a test can pin
 * the order. Everything that can wait on another process or on an import
 * (the environment, `claude --version`, the settings-hooks module) runs
 * first; only then is the settings path checked (doctorClaudeSettingsPath),
 * and the file is opened straight after, with no lookup in between.
 */
export interface DoctorSettingsRowLookups {
  environment?: () => Environment;
  claudeCode?: () => ClaudeCodeInstall | null;
  settingsHooks?: () => Promise<Pick<typeof import('../setup/settings-hooks.js'), 'CANONICAL_HOOK_ON_FAILURE' | 'canonicalHookTimeouts'>>;
  settingsPath?: (label: string) => { path: string } | { refused: CheckResult };
}

const loadSettingsHooks = () => import('../setup/settings-hooks.js');

export async function checkHooks(lookups: DoctorSettingsRowLookups = {}): Promise<CheckResult> {
  const env = (lookups.environment ?? detectEnvironment)();
  const cli = (lookups.claudeCode ?? detectedClaudeCode)();
  const target = (lookups.settingsPath ?? doctorClaudeSettingsPath)('Hooks');
  if ('refused' in target) return target.refused;
  return runHooksCheck(target.path, env, cli);
}

/** One `claude --version` per doctor run, shared by the rows that need it. */
let claudeCodeMemo: { install: ClaudeCodeInstall | null } | null = null;
function detectedClaudeCode(): ClaudeCodeInstall | null {
  if (claudeCodeMemo === null) claudeCodeMemo = { install: detectClaudeCode() };
  return claudeCodeMemo.install;
}

/**
 * Whether this Claude Code applies a hook's `onFailure`: 'yes' at or above
 * CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR, 'no' below it, 'unknown' when the build
 * or its version could not be read (never treated as yes).
 */
export function onFailureApplies(cli: ClaudeCodeInstall | null | undefined): 'yes' | 'no' | 'unknown' {
  if (!cli?.version) return 'unknown';
  return semver.lt(cli.version, CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR) ? 'no' : 'yes';
}

// ── Check 4b: Auto-memory hook gates ──────────────────────
/**
 * Surfaces the resolved on/off state of the opt-in Stop and SessionEnd
 * auto-memory hooks. Pre-v4.13.1 these were triple-gated (install flag,
 * runtime config, sampling) with the runtime gate failing silently —
 * users who wired the hook saw zero captures and zero feedback (#41).
 *
 * The check looks at both layers:
 *   - settings.json: is the hook wired so Claude Code will fire it?
 *   - autoMemory.enableStop / enableSessionEnd: will the hook actually run?
 *
 * Both layers must agree for the hook to do work. v4.13.1 onwards, the
 * install flag flips both — if they disagree here, the user edited one
 * side by hand and should re-run setup.
 */
export async function checkAutoMemoryHooks(): Promise<CheckResult[]> {
  // The same validated target the hook rows read; a refused link reads as unwired.
  const target = doctorClaudeSettingsPath('Auto-memory hooks');
  const settingsPath = 'path' in target ? target.path : null;
  let wiredStop = false;
  let wiredSessionEnd = false;
  try {
    if (settingsPath !== null && fs.existsSync(settingsPath)) {
      const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf-8'));
      const hooks = settings?.hooks || {};
      const isCortexWired = (entries: unknown): boolean =>
        Array.isArray(entries) && entries.some(
          (entry: { hooks?: Array<{ command?: string }> }) =>
            Array.isArray(entry?.hooks) && entry.hooks.some((h) => isOwnedHookCommand(h?.command)),
        );
      wiredStop = isCortexWired(hooks.Stop);
      wiredSessionEnd = isCortexWired(hooks.SessionEnd);
    }
  } catch { /* fall through — both stay false, user gets a clean info row */ }

  // Lazy-import to avoid pulling cloud/config into doctor's static graph
  // when the user hasn't configured anything yet.
  let gateStop = false;
  let gateSessionEnd = false;
  // Default lowered 10 → 5 in v4.14.0 — keep this fallback in sync with
  // scripts/lib/auto-memory-config.mjs so doctor reports the same value
  // the runtime gate would resolve to when no override is present.
  let samplingTurns = 5;
  try {
    const cfg = await import('../cloud/config.js');
    // Read-only (#878): doctor never adopts or self-heals the config it reports on.
    const raw = cfg.readRawConfig({ readOnly: true });
    const enable = cfg.getAutoMemoryEnableConfig(raw);
    gateStop = enable.enableStop;
    gateSessionEnd = enable.enableSessionEnd;
    const am = raw.autoMemory && typeof raw.autoMemory === 'object'
      ? raw.autoMemory as Record<string, unknown>
      : {};
    if (typeof am.stopHookSamplingTurns === 'number' && am.stopHookSamplingTurns > 0) {
      samplingTurns = Math.floor(am.stopHookSamplingTurns);
    }
  } catch { /* defaults already set */ }

  const rowFor = (
    label: string,
    wired: boolean,
    gate: boolean,
    flag: string,
    extra?: string,
  ): CheckResult => {
    if (!wired && !gate) {
      return {
        label,
        status: 'info',
        message: 'opt-in (not installed)',
      };
    }
    if (wired && gate) {
      return {
        label,
        status: 'pass',
        message: extra ? `enabled (${extra})` : 'enabled',
      };
    }
    if (wired && !gate) {
      return {
        label,
        status: 'warn',
        message: 'wired in settings.json but runtime gate is off — hook will exit silently every turn',
        fix: `Run \`shieldcortex setup ${flag}\` to flip the gate`,
      };
    }
    // gate && !wired
    return {
      label,
      status: 'warn',
      message: 'runtime gate is on but hook is not wired in settings.json — hook will never fire',
      fix: `Run \`shieldcortex setup ${flag}\` to wire the hook`,
    };
  };

  return [
    rowFor('Auto-memory: Stop hook', wiredStop, gateStop, '--with-stop-hook', `samples turn % ${samplingTurns} == 0`),
    rowFor('Auto-memory: SessionEnd hook', wiredSessionEnd, gateSessionEnd, '--with-session-end'),
  ];
}

// ── Check 5: Process check ────────────────────────────────
// ── Check: OpenClaw Telegram approval buttons (recommendation) ──
// ShieldCortex / Codex approval prompts render as tappable buttons on Telegram
// only when channels.telegram.capabilities.inlineButtons allows the surface;
// otherwise they fall back to "/approve …" text. Advisory only — ShieldCortex
// never rewrites the host's OpenClaw channel config, it just recommends.
export async function checkOpenClawApprovalButtons(
  cfgPath: string = path.join(os.homedir(), '.openclaw', 'openclaw.json'),
): Promise<CheckResult[]> {
  if (!fs.existsSync(cfgPath)) return [];
  let tg: { enabled?: boolean; capabilities?: { inlineButtons?: string } } | undefined;
  try {
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    tg = cfg?.channels?.telegram;
  } catch {
    return []; // best-effort — never break the doctor on an unparseable host config
  }
  if (!tg || tg.enabled === false) return []; // Telegram not configured
  const scope = tg.capabilities?.inlineButtons;
  if (scope === 'all' || scope === 'dm' || scope === 'group') {
    return [{
      label: 'OpenClaw approval buttons',
      status: 'pass',
      message: `Telegram inline approval buttons enabled (inlineButtons: ${scope})`,
    }];
  }
  return [{
    label: 'OpenClaw approval buttons',
    status: 'info',
    message: `Telegram approval prompts fall back to "/approve" text (inlineButtons: ${scope ?? 'unset → allowlist'})`,
    fix: "Make approvals tappable: set channels.telegram.capabilities.inlineButtons to 'all' (or 'dm'/'group' for a tighter surface) via `openclaw config patch`, then restart the gateway.",
    // MEASURED, not assumed: `openclaw config patch` is refused under an
    // invalid config too (exit 1, "OpenClaw config is invalid"). It was
    // initially left untagged on the theory that a *config* subcommand would be
    // the operator's escape hatch — it is not. Hand-editing the file is.
    needsOpenClawCli: {
      subcommand: 'config',
      fallbackFix: "Make approvals tappable: set channels.telegram.capabilities.inlineButtons to 'all' (or 'dm'/'group') by editing ~/.openclaw/openclaw.json directly — `openclaw config patch` is refused while the config is invalid — then restart the gateway.",
    },
  }];
}

async function checkProcesses(): Promise<CheckResult[]> {
  const results: CheckResult[] = [];
  const env = detectEnvironment();

  // On headless/OpenClaw-only setups, API/Dashboard are optional
  const isOptional = env.isHeadless || (env.hasOpenClaw && !env.hasClaude && !env.hasVSCode);

  // Check API server on port 3001
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2000);
    const response = await fetch('http://localhost:3001/api/health', { signal: controller.signal });
    clearTimeout(timeout);
    if (response.ok) {
      results.push({ label: 'API server', status: 'pass', message: 'running (port 3001)' });
    } else {
      results.push({
        label: 'API server',
        status: 'warn',
        message: `responding but unhealthy (status ${response.status})`,
        fix: 'Restart with `shieldcortex dashboard`',
      });
    }
  } catch {
    if (isOptional) {
      results.push({
        label: 'API server',
        status: 'info',
        message: 'not running (optional on headless/OpenClaw-only setups)',
      });
    } else {
      results.push({
        label: 'API server',
        status: 'warn',
        message: 'not running',
        fix: 'Run `shieldcortex dashboard` to start the API server',
      });
    }
  }

  // Check dashboard on port 3030
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2000);
    const response = await fetch('http://localhost:3030/', { signal: controller.signal });
    clearTimeout(timeout);
    if (response.ok || response.status === 304) {
      results.push({ label: 'Dashboard', status: 'pass', message: 'running (http://localhost:3030)' });
    } else {
      results.push({
        label: 'Dashboard',
        status: 'warn',
        message: `responding but returned status ${response.status}`,
        fix: 'Restart with `shieldcortex dashboard`',
      });
    }
  } catch {
    if (isOptional) {
      results.push({
        label: 'Dashboard',
        status: 'info',
        message: 'not running (optional on headless/OpenClaw-only setups)',
      });
    } else {
      results.push({
        label: 'Dashboard',
        status: 'warn',
        message: 'not running',
        fix: 'Run `shieldcortex dashboard` to start the dashboard',
      });
    }
  }

  return results;
}

// ── Check 6: Disk usage ───────────────────────────────────
/**
 * The 100 MB safety limit applies to the data portion of `~/.shieldcortex/`
 * — DB, state, audit logs, telemetry. The `models/` subtree (local Review
 * Copilot weights, embedding caches) can legitimately reach hundreds of MB
 * for users who opted into local AI inference, and should not trip the same
 * warning as runaway memory growth. v4.14.3 and earlier counted everything
 * under `~/.shieldcortex/`, producing a false `Disk: at limit!` for any
 * user with a local AI model cached.
 */
/**
 * How much of the live database is already free space (#573).
 *
 * The ONE fact the DISK row states about the file's contents, because it is the
 * one it can state honestly: free pages are reclaimed by `shieldcortex vacuum`
 * without deleting a row.
 *
 * Round 3 removed everything else this function used to do. Attributing pages
 * to tables — dbstat sums over `memories`, its indexes, an FTS5 index's shadow
 * tables, a `content=` option read out of the schema — produced a new
 * confidently-wrong "delete your memories" on every fixture the reviewers
 * built, most recently by reading `content=memories_backup` as `memories`. The
 * DISK row does not need to answer "which rows are the bulk" to be useful, and
 * it was answering it wrongly. `shieldcortex stats` is where contents are
 * inspected.
 *
 * Returns null on ANY failure (missing file, corrupt or locked DB, unreadable
 * engine), so this can never break the disk check itself.
 */
interface DbFreeSpace {
  pageCount: number;
  freePages: number;
  freeBytes: number;
}

function readDbFreeSpace(dbPath: string): DbFreeSpace | null {
  if (!fs.existsSync(dbPath)) return null;
  let db: any = null;
  try {
    const Database = require('better-sqlite3');
    db = new Database(dbPath, { readonly: true });
    const pageSize = Number(db.pragma('page_size', { simple: true }));
    const pageCount = Number(db.pragma('page_count', { simple: true }));
    const freePages = Number(db.pragma('freelist_count', { simple: true }));
    if (!Number.isFinite(pageSize) || !Number.isFinite(pageCount) || !Number.isFinite(freePages)) {
      return null;
    }
    return { pageCount, freePages, freeBytes: freePages * pageSize };
  } catch {
    return null;
  } finally {
    if (db) {
      try { db.close(); } catch { /* ignore */ }
    }
  }
}

/**
 * #1043: `limitBytes` omitted means the effective budget — a valid signed
 * storage.diskBudgetBytes, else the 100 MiB default (read-only read). A
 * supplied limit wins and reads no config.
 */
export async function checkDiskUsage(scDir: string = getShieldCortexDir(), limitBytes?: number, options: { dbPath?: string } = {}): Promise<CheckResult> {
  const budget = limitBytes === undefined ? getDiskBudget() : { bytes: limitBytes, source: 'config' as const };
  const limitLabel = formatBudget(budget.bytes);
  // Only an unconfigured budget gets the setter as a hint; an operator who
  // already chose a number does not need telling it exists.
  const budgetHint = budget.source === 'config'
    ? ''
    : budget.source === 'untrusted'
      ? ` storage.diskBudgetBytes is set, but config.json's signature does not verify, so it is ignored and the `
        + `${limitLabel} default applies — see the config integrity row.`
      : ` The ${limitLabel} budget is the default; if this host is meant to keep more, raise it with `
        + '`shieldcortex config --disk-budget <size>` (e.g. 1GB).';
  const dirProbe = probePath(scDir);
  if (dirProbe.kind === 'denied' || dirProbe.kind === 'error') {
    // "Directory not yet created" is a ✅. An unreadable one is not — this is
    // the same false-clean shape as the Database check, on the same directory
    // (#132).
    return unreadableResult('Disk', scDir, dirProbe);
  }
  if (dirProbe.kind === 'absent') {
    return { label: 'Disk', status: 'pass', message: `0 B / ${limitLabel} limit (directory not yet created)` };
  }

  try {
    // #1043: ONE traversal policy for every bucket below. `treeSize` never
    // follows a symbolic link (lstat; a link, FIFO or socket counts 0 bytes)
    // and the total is the sum of it over the top-level entries. The audit
    // plane is subtracted from that total, so it must be measured the same
    // way: before this, the total skipped links but the audit figure followed
    // them, and an `audit` symlink to unrelated evidence could subtract bytes
    // that were never counted — turning an over-budget database into a pass.
    const treeSize = (target: string): number => {
      try {
        const st = fs.lstatSync(target);
        if (st.isFile()) return st.size;
        if (!st.isDirectory()) return 0;
        let total = 0;
        for (const name of fs.readdirSync(target)) total += treeSize(path.join(target, name));
        return total;
      } catch {
        return 0; // Skip inaccessible entries
      }
    };

    let dataSize = 0;
    let modelsSize = 0;
    let auditLogSize = 0;
    for (const entry of fs.readdirSync(scDir, { withFileTypes: true })) {
      const bytes = treeSize(path.join(scDir, entry.name));
      if (entry.isDirectory() && entry.name === 'models') modelsSize += bytes;
      else dataSize += bytes;
      if (entry.isDirectory() && entry.name === 'audit') auditLogSize = bytes;
    }

    // Bucket the data so the remedy can name the actual consumer rather than always
    // pointing at prune/dedupe — which only touch the live memory table and cannot
    // reclaim backups, session-capture rows, or logs (the real culprits). (4.45.1)
    let backupsSize = 0;
    let liveDbSize = 0;
    let logsSize = 0;
    const BACKUP_RE = /^memories\.db\.(pre-backfill|empty-live|stub|corrupt|recovery-failed|bak)/;
    const LIVE_DB = new Set(['memories.db', 'memories.db-wal', 'memories.db-shm']);
    const LOG_DIRS = new Set(['logs', 'audit', 'recall-log', 'precompact-log', 'quarantine']);
    for (const entry of fs.readdirSync(scDir, { withFileTypes: true })) {
      const fp = path.join(scDir, entry.name);
      if (entry.isFile() && BACKUP_RE.test(entry.name)) backupsSize += treeSize(fp);
      else if (entry.isFile() && LIVE_DB.has(entry.name)) liveDbSize += treeSize(fp);
      else if (entry.isDirectory() && LOG_DIRS.has(entry.name)) logsSize += treeSize(fp);
    }

    // #573: "logs" as one lump is not actionable. The live incident read
    // "DB 54.2 MB · logs 41.4 MB" and every remedy on offer pointed into the
    // database, because nothing here knew how much of that lump was realtime
    // audit evidence (no retention, tracked in #579) and how much was
    // project-key repair logs (retention, and a command behind it). Split it.
    // The audit plane is measured as a whole directory and REPORTED ONLY. This
    // check never recommends an action against it and nothing in this release
    // deletes or rewrites an audit file. (Measured in the walk above.)
    // Counted by the SAME grammar `logs prune` acts on (isRepairLogName), so
    // the number shown here is exactly the set the recommended command would
    // consider — not doctor's own approximation of it.
    const repairLogs = { bytes: 0, files: 0 };
    try {
      for (const e of fs.readdirSync(path.join(scDir, 'logs'), { withFileTypes: true })) {
        if (e.isFile() && isRepairLogName(e.name)) {
          repairLogs.bytes += treeSize(path.join(scDir, 'logs', e.name));
          repairLogs.files++;
        }
      }
    } catch { /* absent or unreadable — contributes nothing */ }
    const repairLogSize = repairLogs.bytes;
    const otherLogSize = Math.max(0, logsSize - auditLogSize - repairLogSize);

    // #153: a safety backup does NOT spend the memory-system budget.
    //
    // The budget answers "is the memory system's footprint under control?".
    // A rollback copy taken before a destructive repair, pruned to at most one,
    // is under control by construction — counting it produced a FAILURE an
    // operator could only clear by deleting their own rollback point, caused by
    // an operation this same tool had just recommended (Edith, 1 Aug 2026:
    // 48.9 MB DB + one 48.9 MB copy = 98.8/100, "at limit!").
    //
    // Cached models are already exempted and reported separately for exactly
    // this reason. Backups now follow that precedent: still measured, still
    // shown, no longer able to deadlock the thing that creates them.
    dataSize -= backupsSize;

    // #1043: the row is judged on the memory data only — the database, its
    // WAL, repair and other logs, state. The realtime audit plane is shown as
    // its own number and never FAILs the row: it has no retention yet (#579)
    // and nothing here deletes evidence, so a FAIL it caused would have no
    // remedy. It can still WARN when it is what pushes the total over 80%.
    const limit = budget.bytes;
    const memoryData = Math.max(0, dataSize - auditLogSize);
    const pct = (memoryData / limit) * 100;
    const totalPct = (dataSize / limit) * 100;
    const dataStr = `${formatBytes(memoryData)} / ${limitLabel} limit`;
    const auditStr = auditLogSize > 0 ? ` + ${formatBytes(auditLogSize)} audit (not counted)` : '';
    const modelsStr = modelsSize > 0 ? ` + ${formatBytes(modelsSize)} models` : '';
    const backupsStr = backupsSize > 0 ? ` + ${formatBytes(backupsSize)} backups` : '';

    // One database open, for one number: how much of the file is free space.
    const free = readDbFreeSpace(options.dbPath ?? path.join(scDir, 'memories.db'));

    // Name WHICH logs, and how much of the DB file is free pages, so the
    // headline points somewhere. The leading `DB … · backups … · logs …` shape
    // is unchanged; the detail is appended.
    const dbFreeNote = free ? ` (${formatBytes(free.freeBytes)} free)` : '';
    const logTerms: string[] = [];
    if (auditLogSize > 0) logTerms.push(`audit ${formatBytes(auditLogSize)}`);
    if (repairLogSize > 0) logTerms.push(`repair ${formatBytes(repairLogSize)}`);
    if (otherLogSize > 0) logTerms.push(`other ${formatBytes(otherLogSize)}`);
    const logDetail = logTerms.length > 0 ? ` [${logTerms.join(' · ')}]` : '';
    const breakdown =
      `DB ${formatBytes(liveDbSize)}${dbFreeNote} · backups ${formatBytes(backupsSize)} · ` +
      `logs ${formatBytes(logsSize)}${logDetail}`;

    // Everything the row reports, which is also the denominator every share
    // below is measured against. Backups are exempt from the BUDGET (#153) but
    // they are still bytes on the disk, so they still count here.
    const otherSize = Math.max(0, dataSize - liveDbSize - logsSize) + otherLogSize;
    const measured = liveDbSize + backupsSize + auditLogSize + repairLogSize + otherSize;
    const shareOf = (bytes: number): number => (measured > 0 ? bytes / measured : 0);

    /** A term has to hold half of the measured footprint to be "the" consumer. */
    const CONSUMER_SHARE = 0.5;
    /**
     * Free pages worth a `vacuum`. Below this the command rewrites the whole
     * file to reclaim a rounding error, so recommending it wastes the
     * operator's time and teaches them to ignore us.
     */

    /**
     * Report, and advise only where a MEASUREMENT supports it (#573 round 3).
     *
     * Every version of this that tried to decide WHICH ROWS were the bulk got
     * it wrong on some real database and sent the operator to delete memories,
     * session events or audit rows that were not the problem — a 54 MB
     * threat-graph DB, a 95%-free-pages DB, a table called `memories_backup`
     * behind an FTS5 `content=` option. So the row no longer decides that. It
     * names a remedy in exactly the two cases where the number it already holds
     * IS the evidence: repair logs, which have a bounded plane and a command,
     * and free pages, which `vacuum` reclaims without deleting anything. It
     * never recommends deleting rows — not memories, not sessions, not audit.
     */
    const remedy = (): string => {
      if (shareOf(repairLogSize) >= CONSUMER_SHARE) {
        return `${formatBytes(repairLogSize)} of the measured ${formatBytes(measured)} is `
          + `project-key repair logs (logs/project-key-repair-*.json, ${repairLogs.files} `
          + `file${repairLogs.files === 1 ? '' : 's'}) — diagnostics with no reader, which until `
          + 'now nothing ever deleted. Run `shieldcortex logs prune` to see what retention would '
          + 'remove, then `shieldcortex logs prune --execute`.';
      }
      if (free !== null && free.pageCount > 0 && free.freePages >= free.pageCount * VACUUM_FREE_SHARE) {
        return `${formatBytes(free.freeBytes)} of the database `
          + `(${Math.round((free.freePages / free.pageCount) * 100)}% of its pages) is already free `
          + 'space — `shieldcortex vacuum` reclaims it on disk, in place, via the bundled engine '
          + '(no sqlite3 CLI needed), without deleting anything.';
      }
      reportOnly = true;
      return largestConsumerReport();
    };
    // Reported, never acted on. Naming a command here would be a lie: nothing
    // in this release deletes or rewrites an audit file.
    const auditRemedy = (): string => `${formatBytes(auditLogSize)} of the measured ${formatBytes(measured)} is realtime `
      + 'audit evidence under ~/.shieldcortex/audit/. That plane has NO AUTOMATIC RETENTION '
      + 'yet — it is an unread queue with concurrent writers, a projector cursor and stop-hook '
      + 'recovery reading it, so bounding it safely is separate work, tracked in #579. It is not '
      + 'counted against the budget. Nothing here will delete security evidence for you.';
    // Set when remedy() fell through to the report: its only command is the
    // `logs prune` dry run, an inspection step, so the human report must keep
    // the attribution and scope prose next to it.
    let reportOnly = false;

    /**
     * #649: no command applies, but the row still has to say WHERE the bytes
     * are. Until now this branch said "No single measured consumer" even for a
     * database holding 54% of the budget, because only a ≥50% repair-log or
     * audit share got its own text. It now names the biggest budgeted term (or
     * every term tied for biggest) whether or not it is a majority, and says
     * for that term only what the measurement supports.
     *
     * Ranked over the BUDGETED terms only: backups (#153) and the model cache
     * are exempt from the limit, so a large rollback copy is never "the"
     * consumer of a budget it does not spend.
     *
     * Free pages are reusable space INSIDE the database file — SQLite writes new
     * rows into them — not free space on the filesystem. Nothing here probes
     * the filesystem, so nothing here claims the disk is full, or that saves
     * will fail because the freelist is small.
     */
    const largestConsumerReport = (): string => {
      // #1043: audit evidence is not counted against the limit, so it is not
      // ranked here; it gets its own note below when it is large.
      const terms: Array<{ key: 'db' | 'repair' | 'other'; label: string; bytes: number }> = [
        { key: 'db', label: 'the database', bytes: liveDbSize },
        { key: 'repair', label: 'repair logs', bytes: repairLogSize },
        { key: 'other', label: 'everything else', bytes: otherSize },
      ];
      const budgeted = terms.reduce((sum, t) => sum + t.bytes, 0);
      const ranked = terms.filter((t) => t.bytes > 0).sort((a, b) => b.bytes - a.bytes);
      const exempt = backupsSize > 0 ? ` Backups (${formatBytes(backupsSize)}) are exempt from the limit.` : '';
      const scope = ` The ${limitLabel} limit is ShieldCortex's own footprint budget, not a measurement of `
        + 'free space on the filesystem — inspect before removing anything.';
      if (ranked.length === 0 || budgeted === 0) {
        return `Nothing measured counts against the limit.${exempt}${scope}`;
      }

      const top = ranked.filter((t) => t.bytes === ranked[0].bytes);
      const pctOf = (bytes: number): number => Math.round((bytes / budgeted) * 100);
      const head = top.length === 1
        ? `Largest measured consumer: ${top[0].label}, ${formatBytes(top[0].bytes)} of the `
          + `${formatBytes(budgeted)} counted against the limit (${pctOf(top[0].bytes)}%).`
        : `Largest measured consumers, tied: ${top.map((t) => t.label).join(' and ')}, `
          + `${formatBytes(top[0].bytes)} each of the ${formatBytes(budgeted)} counted against the limit `
          + `(${pctOf(top[0].bytes)}% each).`;
      const rest = ranked.filter((t) => !top.includes(t));
      const restText = rest.length > 0
        ? ` Then ${rest.map((t) => `${t.label} ${formatBytes(t.bytes)}`).join(', ')}.`
        : '';

      const notes: string[] = [];
      for (const t of top) {
        if (t.key === 'db') {
          if (free === null || free.pageCount <= 0) {
            notes.push('The database\'s free pages could not be read, so nothing about what fills it '
              + 'was measured and no command is named for it.');
          } else {
            notes.push(`Only ${formatBytes(free.freeBytes)} of the database `
              + `(${Math.round((free.freePages / free.pageCount) * 100)}% of its pages) is free pages — `
              + 'space SQLite reuses for new writes inside the file, not free disk space — below the '
              + `${Math.round(VACUUM_FREE_SHARE * 100)}% where compacting is worth a full rewrite. `
              + 'Doctor does not measure which rows fill the database, so it names no command to shrink it.');
          }
        } else if (t.key === 'repair') {
          notes.push('`shieldcortex logs prune` (without --execute) lists which project-key repair logs '
            + 'retention would remove; it never touches audit evidence.');
        } else {
          notes.push('Everything else is files doctor does not classify (state, quarantine and the '
            + 'like), so no command is named for it.');
        }
      }
      // A large audit plane is still worth one line: it is the term an
      // operator is most likely to try to clear by hand.
      if (auditLogSize > 0 && shareOf(auditLogSize) >= 0.25) {
        notes.push(`Audit evidence (${formatBytes(auditLogSize)}, not counted against the limit) has no `
          + 'automatic retention yet (#579), and nothing here deletes it.');
      }
      return `${head}${restText}${exempt} ${notes.join(' ')}${scope}`;
    };

    const sizes = `${dataStr}${auditStr}${backupsStr}${modelsStr}`;
    if (pct >= 95) {
      return {
        label: 'Disk',
        status: 'fail',
        message: `${sizes} — at limit! (${breakdown})`,
        fix: remedy() + budgetHint,
        ...(reportOnly ? { fixNoteWithCommands: true as const } : {}),
      };
    } else if (pct >= 80) {
      return {
        label: 'Disk',
        status: 'warn',
        message: `${sizes} — approaching limit (${breakdown})`,
        fix: remedy() + budgetHint,
        ...(reportOnly ? { fixNoteWithCommands: true as const } : {}),
      };
    } else if (totalPct >= 80) {
      // Audit alone tipped the total: a WARN at most, never a FAIL.
      return {
        label: 'Disk',
        status: 'warn',
        message: `${sizes} — memory data is within the limit; with audit evidence the total is `
          + `${Math.round(totalPct)}% of it (${breakdown})`,
        fix: auditRemedy() + budgetHint,
        // Keep the "nothing here deletes evidence" prose next to any command.
        fixNoteWithCommands: true as const,
      };
    } else {
      return { label: 'Disk', status: 'pass', message: sizes };
    }
  } catch (err: unknown) {
    // A directory that stats but cannot be listed (mode 700, another owner) is
    // a permission fault, not an inconclusive check.
    const denied = permissionFailure('Disk', scDir, err);
    if (denied) return denied;
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Disk', status: 'warn', message: `check failed — ${msg}` };
  }
}

// ── Check 7: Lock file ───────────────────────────────────
//
// A lock is stale only if its recorded PID is no longer running. Pure mtime age
// is unreliable: a long-running daemon (e.g. `shieldcortex dashboard` started
// at boot) holds the same lock for days, and flagging it stale tells the user
// to delete a file that is still in active use.
export async function checkLockFile(scDir: string = getShieldCortexDir()): Promise<CheckResult> {

  const dirProbe = probePath(scDir);
  if (dirProbe.kind === 'denied' || dirProbe.kind === 'error') {
    return unreadableResult('Lock', scDir, dirProbe, { fix: false });
  }
  if (dirProbe.kind === 'absent') {
    return { label: 'Lock', status: 'pass', message: 'clean' };
  }

  try {
    const lockFiles: string[] = [];

    const entries = fs.readdirSync(scDir);
    for (const entry of entries) {
      if (entry.endsWith('.lock')) {
        lockFiles.push(entry);
      }
    }

    if (lockFiles.length === 0) {
      return { label: 'Lock', status: 'pass', message: 'clean' };
    }

    const stale: string[] = [];
    const active: string[] = [];
    // Fallback only used when the lock file is unparseable or has no PID.
    const oneDayAgo = Date.now() - 24 * 60 * 60 * 1000;

    for (const lockFile of lockFiles) {
      const lockPath = path.join(scDir, lockFile);

      let pid: number | null = null;
      try {
        const parsed = JSON.parse(fs.readFileSync(lockPath, 'utf-8')) as { pid?: unknown };
        if (typeof parsed.pid === 'number' && Number.isFinite(parsed.pid)) {
          pid = parsed.pid;
        }
      } catch {
        // Unparseable lock — fall through to mtime fallback below.
      }

      if (pid !== null) {
        try {
          process.kill(pid, 0);
          active.push(lockFile);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === 'ESRCH') {
            stale.push(lockFile);
          } else {
            // EPERM = process exists, owned by another user. Treat as active.
            active.push(lockFile);
          }
        }
      } else {
        const stat = fs.statSync(lockPath);
        if (stat.mtimeMs < oneDayAgo) {
          stale.push(lockFile);
        } else {
          active.push(lockFile);
        }
      }
    }

    if (stale.length > 0) {
      return {
        label: 'Lock',
        status: 'warn',
        message: `stale lock file found: ${stale.join(', ')}`,
        fix: `Remove ${stale.map(f => `\`~/.shieldcortex/${f}\``).join(', ')}`,
      };
    }

    return { label: 'Lock', status: 'pass', message: `clean (${active.length} active lock${active.length !== 1 ? 's' : ''})` };
  } catch (err: unknown) {
    const denied = permissionFailure('Lock', scDir, err, { fix: false });
    if (denied) return denied;
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Lock', status: 'warn', message: `check failed — ${msg}` };
  }
}

// ── Check 7.4: OpenClaw config validity (#221) ───────────
/**
 * Runs BEFORE every OpenClaw check, because it is the prerequisite for all of
 * their remedies. An invalid OpenClaw config makes `plugins` and `skills`
 * refuse — reporting "Unknown command", never naming the config — so the seven
 * checks below produce accurate findings with unfollowable advice.
 *
 * Returns rather than throws on every path: the runDoctor catch renders
 * `check crashed — …` with NO fix line, which is the same unactionable outcome
 * this check exists to remove.
 */
export async function checkOpenClawConfigValid(
  home: string = os.homedir(),
  deps: ValidateDeps = {},
): Promise<CheckResult> {
  const label = OPENCLAW_CONFIG_LABEL;
  let verdict: OpenClawConfigVerdict;
  try {
    verdict = validateOpenClawConfig(home, deps);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'info', message: `not checked — ${msg}` };
  }

  switch (verdict.state) {
    case 'valid':
      return { label, status: 'pass', message: 'validates — OpenClaw accepts plugins/skills commands' };
    case 'indeterminate':
      return { label, status: 'info', message: `not checked — ${verdict.reason}` };
    case 'invalid':
      return {
        label,
        status: 'fail',
        openClawCliBlocked: true,
        message:
          'OpenClaw REFUSES every `plugins` and `skills` command until this validates — it reports '
          + 'them as "Unknown command", so remediation looks like it ran and silently did nothing (#221). '
          + `OpenClaw says:\n      ${verdict.detail.join('\n      ')}`,
        fix:
          'Fix the OpenClaw config FIRST — nothing else below can run until it validates: '
          + '`openclaw doctor --fix` (or edit the keys quoted above), confirm with '
          + '`openclaw config validate`, then re-run `shieldcortex doctor`.',
      };
  }
}

// ── Check 7.5: OpenClaw residue (orphans only) ───────────
async function checkOpenClawResidue(): Promise<CheckResult> {
  const env = detectEnvironment();
  if (!env.hasOpenClaw) {
    return { label: 'OpenClaw residue', status: 'info', message: 'skipped (OpenClaw not detected)' };
  }

  try {
    const { scanForOrphans } = await import('../setup/deep-clean.js');
    const report = scanForOrphans();

    if (report.orphanCount === 0) {
      // Legitimate install state is not flagged — a fresh `openclaw install`
      // writes plugin config entries that SHOULD be there, and those are not
      // reported as residue.
      const summary = report.installState.pluginInstalled && report.installState.hookInstalled
        ? 'clean (plugin + hook installed, config aligned)'
        : report.installState.pluginInstalled
          ? 'clean (plugin installed, hook absent but non-orphaned)'
          : report.installState.hookInstalled
            ? 'clean (hook installed, plugin absent but non-orphaned)'
            : 'clean (no ShieldCortex artefacts detected)';
      return { label: 'OpenClaw residue', status: 'pass', message: summary };
    }

    const first = report.paths.slice(0, 3).map((p) => p.description).join('; ');
    const suffix = report.paths.length > 3 ? ` (+${report.paths.length - 3} more)` : '';

    return {
      label: 'OpenClaw residue',
      status: 'warn',
      message: `${report.orphanCount} orphan${report.orphanCount === 1 ? '' : 's'} — ${first}${suffix}`,
      fix: 'Run `shieldcortex uninstall --deep --confirm` to purge, or reinstall with `shieldcortex openclaw install`',
      // Only the reinstall half needs OpenClaw; the purge is pure filesystem.
      needsOpenClawCli: {
        subcommand: 'plugins',
        fallbackFix: 'Run `shieldcortex uninstall --deep --confirm` to purge the residue (pure filesystem — this half still works). Reinstalling needs a valid OpenClaw config first.',
      },
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'OpenClaw residue', status: 'warn', message: `check failed — ${msg}` };
  }
}

/**
 * Detects a bare/stale `shieldcortex` package sitting in OpenClaw's plugin
 * `node_modules`. Background: the supported OpenClaw plugin is the dedicated
 * package `@drakon-systems/shieldcortex-realtime` (see
 * docs/openclaw-integration.md and src/setup/openclaw.ts — the install runs
 * `openclaw plugins install @drakon-systems/shieldcortex-realtime`). The
 * *main* `shieldcortex` package still carries an `openclaw` key in its
 * package.json, so if a stale/linked/transitive copy lands in
 * `~/.openclaw/npm/node_modules/shieldcortex`, OpenClaw's npm auto-discovery
 * picks it up and tries to load `openclaw.extensions[0]` relative to it.
 *
 * On Jarvis (2026-05-15) such a copy crash-looped the gateway and had to be
 * diagnosed by hand over SSH. The exact crash exception is still under
 * investigation, so this check does NOT claim to identify it — it surfaces
 * the *confirmed-anomalous filesystem state* that preceded it:
 *
 *   - FAIL: bare `shieldcortex` present AND its declared extension entry is
 *     missing on disk (stale/unbuilt — OpenClaw cannot load it).
 *   - WARN: bare `shieldcortex` present with the entry intact (still the
 *     wrong package in the wrong place; the realtime plugin is supported).
 *
 * Cannot false-positive on a healthy install: those carry
 * `@drakon-systems/shieldcortex-realtime`, never bare `shieldcortex`, here.
 *
 * `npmModulesDir` is injectable for tests; defaults to
 * `~/.openclaw/npm/node_modules`.
 */
export async function checkOpenClawPluginPackage(
  npmModulesDir: string = path.join(os.homedir(), '.openclaw', 'npm', 'node_modules'),
): Promise<CheckResult> {
  const label = 'OpenClaw plugin pkg';

  if (!fs.existsSync(npmModulesDir)) {
    return { label, status: 'info', message: 'skipped (OpenClaw plugin dir not present)' };
  }

  const barePkgDir = path.join(npmModulesDir, 'shieldcortex');
  const barePkgJson = path.join(barePkgDir, 'package.json');

  if (!fs.existsSync(barePkgJson)) {
    return {
      label,
      status: 'pass',
      message: 'clean (no misplaced bare `shieldcortex`; realtime plugin is the supported path)',
    };
  }

  // A bare `shieldcortex` here is never the supported state. Decide severity
  // by whether its declared OpenClaw extension entry actually exists.
  let extEntry: string | null = null;
  try {
    const pkg = JSON.parse(fs.readFileSync(barePkgJson, 'utf-8')) as {
      openclaw?: { extensions?: unknown };
    };
    const exts = pkg.openclaw?.extensions;
    if (Array.isArray(exts) && typeof exts[0] === 'string') {
      extEntry = exts[0];
    }
  } catch {
    return {
      label,
      status: 'warn',
      message:
        'bare `shieldcortex` in OpenClaw plugin dir has an unreadable package.json — OpenClaw may mis-discover it',
      fix: `Remove ${barePkgDir.replace(os.homedir(), '~')} — the supported plugin is @drakon-systems/shieldcortex-realtime`,
    };
  }

  if (extEntry) {
    const resolved = path.resolve(barePkgDir, extEntry);
    if (!fs.existsSync(resolved)) {
      return {
        label,
        status: 'fail',
        message:
          `bare \`shieldcortex\` in OpenClaw plugin dir declares extension \`${extEntry}\` ` +
          `but ${resolved.replace(os.homedir(), '~')} is missing — OpenClaw cannot load this ` +
          `plugin. This is the stale state behind the gateway crash-loop incident.`,
        fix:
          `Remove ${barePkgDir.replace(os.homedir(), '~')} then reinstall the supported plugin: ` +
          `\`${cliRealtimeInstallCommand()}\``,
        needsOpenClawCli: {
          subcommand: 'plugins',
          fallbackFix:
            `Remove ${barePkgDir.replace(os.homedir(), '~')} (pure filesystem — this half still works). ` +
            `Reinstalling the supported plugin needs a valid OpenClaw config first.`,
        },
      };
    }
  }

  // Visibility-first model (v4.21.2+): OpenClaw discovers bare packages via
  // TWO independent vectors — `openclaw.extensions` in package.json AND a
  // root `openclaw.plugin.json`. If EITHER is present, OpenClaw registers
  // the bare copy under `pluginId: shieldcortex-realtime` — same id as the
  // dedicated `@drakon-systems/shieldcortex-realtime` plugin — and emits
  // `duplicate plugin id detected; global plugin will be overridden by
  // global plugin` on every session. v4.21.1 closed the second vector by
  // dropping the root manifest from the bare tarball; v4.20.0 closed the
  // first by dropping `openclaw.extensions`. A v4.21.1+ bare copy has
  // neither vector — it's fully invisible to discovery.
  //
  // INFO when the bare is invisible (no discovery vectors). WARN when any
  // vector is present and OpenClaw will register a duplicate — version
  // alignment doesn't help (both copies share the pluginId regardless).
  const bareVersion = readPkgVersion(barePkgJson);
  const realtimePkgJson = path.join(
    npmModulesDir,
    '@drakon-systems',
    'shieldcortex-realtime',
    'package.json',
  );
  const realtimeVersion = readPkgVersion(realtimePkgJson);
  const realtimePeerRange = readShieldcortexPeerRange(realtimePkgJson);
  const rootManifestPresent = fs.existsSync(path.join(barePkgDir, 'openclaw.plugin.json'));
  const bareDiscoverable = extEntry !== null || rootManifestPresent;

  const inRange =
    bareVersion !== null &&
    realtimePeerRange !== null &&
    semver.satisfies(bareVersion, realtimePeerRange);

  if (!bareDiscoverable) {
    // Post-v4.21.1 architecture: bare exists but has zero discovery vectors.
    // OpenClaw cannot see it; the duplicate-plugin-id warning cannot fire.
    if (realtimeVersion !== null) {
      const rangeNote = realtimePeerRange ? ` (range ${realtimePeerRange})` : '';
      const peerNote = inRange
        ? ''
        : ` — note: bare version does not satisfy realtime's peer range, but ` +
          `realtime imports resolve to this copy so behaviour may differ from intent`;
      return {
        label,
        status: 'info',
        message:
          `bare \`shieldcortex@${bareVersion ?? '?'}\` invisible to OpenClaw discovery ` +
          `(no \`openclaw.extensions\` field, no root \`openclaw.plugin.json\`); ` +
          `peer of @drakon-systems/shieldcortex-realtime@${realtimeVersion}${rangeNote}` +
          peerNote,
      };
    }
    return {
      label,
      status: 'info',
      message:
        `bare \`shieldcortex@${bareVersion ?? '?'}\` invisible to OpenClaw discovery ` +
        `(no \`openclaw.extensions\`, no root manifest); realtime sibling not present — ` +
        `harmless leftover, safe to remove`,
    };
  }

  // bareDiscoverable === true: OpenClaw will pick this up and collide with
  // the dedicated realtime plugin. Always WARN; explain which vector(s).
  const vectors: string[] = [];
  if (extEntry !== null) vectors.push('`openclaw.extensions` declared in package.json');
  if (rootManifestPresent) vectors.push('root `openclaw.plugin.json` present');
  const vectorList = vectors.join(' and ');

  if (realtimeVersion !== null) {
    const rangeNote = realtimePeerRange
      ? `; realtime peer range ${realtimePeerRange}` +
        (inRange ? ' satisfied' : ' NOT satisfied')
      : '';
    return {
      label,
      status: 'warn',
      message:
        `bare \`shieldcortex@${bareVersion ?? '?'}\` is discoverable by OpenClaw ` +
        `(${vectorList}) — will collide with ` +
        `@drakon-systems/shieldcortex-realtime@${realtimeVersion} on every session and ` +
        `emit \`duplicate plugin id detected\`${rangeNote}`,
      fix:
        `Bump the bare copy to v4.21.1 or later — v4.21.1+ ships without any OpenClaw ` +
        `discovery vectors: \`cd ~/.openclaw/npm && npm install shieldcortex@latest && shieldcortex doctor\``,
    };
  }

  // Bare discoverable, no realtime sibling — the original "misplaced bare" case.
  return {
    label,
    status: 'warn',
    message:
      `bare \`shieldcortex@${bareVersion ?? '?'}\` present in OpenClaw plugin dir ` +
      `with active discovery vector (${vectorList}); the supported package is ` +
      `@drakon-systems/shieldcortex-realtime`,
    fix:
      `Remove ${barePkgDir.replace(os.homedir(), '~')} (the dedicated realtime plugin handles ` +
      `OpenClaw integration; the bare main package should not live here)`,
  };
}

/**
 * Detects duplicate `shieldcortex-realtime` plugin installs under
 * `~/.openclaw/extensions/` and `~/.openclaw/hooks/`. OpenClaw's plugin
 * scanner walks both directories and registers every `openclaw.plugin.json`
 * it finds, regardless of `.trash-*` or `*.disabled-*` naming conventions
 * that suggest the directory has been retired. When the canonical npm
 * install at `~/.openclaw/npm/node_modules/@drakon-systems/shieldcortex-realtime/`
 * coexists with any of these legacy locations, OpenClaw emits
 * `duplicate plugin id detected; global plugin will be overridden by global
 * plugin` on every session.
 *
 * Field background (2026-05-27, all fleet boxes after v4.25.1 upgrade):
 *   - edith had `.trash-shieldcortex-realtime.20260527-093144/` in both
 *     extensions/ and hooks/, plus an older `shieldcortex-realtime.disabled-*`
 *     left from a tars-era cleanup. None of them excluded by OpenClaw scan.
 *   - jarvis + case had a live legacy install at
 *     `~/.openclaw/extensions/shieldcortex-realtime/` alongside the newer
 *     npm install — OpenClaw resolved to the npm one but kept warning
 *     about the legacy directory as a duplicate.
 *
 * These weren't created by ShieldCortex's installer (no `.trash-` pattern
 * appears in the codebase) — they appear to come from OpenClaw's own
 * plugin upgrade flow soft-trashing the old install before replacing it.
 * This check surfaces them so operators can clean up; the actual fix is
 * `rm -rf` on each path the check reports.
 */
export async function checkOpenClawDuplicateInstalls(
  openclawDir: string = path.join(os.homedir(), '.openclaw'),
): Promise<CheckResult> {
  const label = 'OpenClaw dup installs';

  if (!fs.existsSync(openclawDir)) {
    return { label, status: 'info', message: 'skipped (OpenClaw not detected)' };
  }

  // The canonical install path post-v4.21.1 is the npm-managed location.
  const canonicalPath = path.join(
    openclawDir,
    'npm',
    'node_modules',
    '@drakon-systems',
    'shieldcortex-realtime',
  );
  const canonicalPresent = fs.existsSync(canonicalPath);

  // Scan extensions/ and hooks/ for ANY directory whose name contains the
  // plugin id — catches `shieldcortex-realtime/` (live legacy),
  // `.trash-shieldcortex-realtime.<ts>/` (OpenClaw upgrade leftover), and
  // `shieldcortex-realtime.disabled-<host>-<ts>/` (manual disable).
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
      if (!entry.name.includes('shieldcortex-realtime')) continue;
      // The manifest must exist for OpenClaw to treat it as a discoverable
      // plugin. If it doesn't, the dir is harmless (no scan hit).
      const manifest = path.join(dir, entry.name, 'openclaw.plugin.json');
      if (fs.existsSync(manifest)) {
        dupCandidates.push(path.join(dir, entry.name));
      }
    }
  }

  if (dupCandidates.length === 0) {
    return {
      label,
      status: 'pass',
      message: 'clean (no duplicate shieldcortex-realtime installs in extensions/ or hooks/)',
    };
  }

  // Format paths for display + fix instructions.
  const home = os.homedir();
  const displayPaths = dupCandidates.map((p) => p.replace(home, '~'));
  const hooksDir = path.join(openclawDir, 'hooks');

  // A duplicate under `~/.openclaw/hooks/<id>/` is the *sticky* case. Field
  // experience (jarvis, 2026-05-27): plain `rm -rf` on the hooks-dir copy
  // doesn't stick — `openclaw plugins update` reads internal hook-pack
  // tracking state (across multiple config keys; `hooks.internal.installs`
  // is one of several) and rebuilds the hook-pack dir at the recorded
  // legacy version. The only reliable purge is a full
  // `openclaw plugins uninstall <id>` + `plugins install <id>@latest`
  // round-trip, which clears every tracking record at once.
  //
  // Duplicates under `~/.openclaw/extensions/` (including `.trash-*` and
  // `*.disabled-*` legacy paths) DON'T have this stickiness — a one-shot
  // `rm -rf` is sufficient.
  const hasHooksDup = dupCandidates.some((p) => p.startsWith(hooksDir + path.sep));
  const rmCmd = dupCandidates.map((p) => `rm -rf ${p.replace(home, '~')}`).join(' && ');

  if (!canonicalPresent) {
    // Legacy install exists but no canonical npm install. The repair
    // command knows how to handle this case too — it'll reinstall via
    // npm + clean the legacy paths in one step.
    return {
      label,
      status: 'warn',
      message:
        `${dupCandidates.length} legacy install location(s) under ~/.openclaw/, no canonical ` +
        `~/.openclaw/npm/.../@drakon-systems/shieldcortex-realtime/: ${displayPaths.join(', ')}`,
      fix:
        `Run \`shieldcortex openclaw repair\` to safely reinstall via the canonical path ` +
        `and clean up the legacy locations (preserves your OpenClaw plugin config).`,
      // `openclaw repair` → repairOpenClawPlugin → `plugins enable` +
      // `plugins install --force`. No filesystem-only half to fall back to.
      needsOpenClawCli: { subcommand: 'plugins' },
    };
  }

  if (hasHooksDup) {
    // Sticky case — `rm -rf` alone reverts on next `plugins update` because
    // OpenClaw's hook-pack tracking re-creates the hooks/ copy at a pinned
    // legacy version. `shieldcortex openclaw repair` runs the full
    // uninstall+reinstall round-trip that clears every tracking record, AND
    // snapshots+restores the customer's plugin config (interceptor settings,
    // cloud API key, allowlist) across the round-trip.
    return {
      label,
      status: 'warn',
      message:
        `${dupCandidates.length} duplicate shieldcortex-realtime install(s) alongside the canonical ` +
        `npm install — OpenClaw emits \`duplicate plugin id detected\` every session: ` +
        displayPaths.join(', ') +
        ` (includes a ~/.openclaw/hooks/ duplicate — sticky)`,
      fix:
        `Run \`shieldcortex openclaw repair\` — it does the safe uninstall+reinstall ` +
        `round-trip needed to clear OpenClaw's sticky hook-pack tracking, while preserving ` +
        `your OpenClaw plugin config. (Plain \`rm -rf\` on the hooks/ copy reverts on the ` +
        `next \`plugins update\`.)`,
      // The worst site to leave unguarded: its own text tells the operator the
      // filesystem escape hatch does NOT work, so a blocked host is left with
      // zero followable action.
      needsOpenClawCli: { subcommand: 'plugins' },
    };
  }

  // Simple case — no hooks-dir copy, just extensions/ leftovers. The repair
  // command handles this too via a plain `rm -rf` path; offer it as the
  // single canonical fix surface for any dup state.
  return {
    label,
    status: 'warn',
    message:
      `${dupCandidates.length} duplicate shieldcortex-realtime install(s) alongside the canonical ` +
      `npm install — OpenClaw emits \`duplicate plugin id detected\` every session: ` +
      displayPaths.join(', '),
    fix:
      `Run \`shieldcortex openclaw repair\` (or remove manually: ${rmCmd}) and restart OpenClaw. ` +
      `The canonical npm install at ~/.openclaw/npm/ is the supported location.`,
    needsOpenClawCli: {
      subcommand: 'plugins',
      // Non-sticky case, so the manual removal genuinely works on its own.
      fallbackFix: `Remove manually: ${rmCmd}, then restart OpenClaw. The canonical npm install at ~/.openclaw/npm/ is the supported location.`,
    },
  };
}

// ── Check: Hermes plugin copies (#569) ──────────────────
/**
 * A second copy of our Hermes plugin left beside the live one silently wins.
 *
 * Hermes keys plugins on the manifest `name:`, walks `plugins/` in sorted
 * order, and on a same-source key collision the LATER manifest replaces the
 * earlier one with no warning (NousResearch/hermes-agent#121078). Our
 * installer writes `~/.hermes/plugins/shieldcortex/`; the natural operator
 * move before an upgrade is to copy it aside as
 * `plugins/shieldcortex.bak-pre510-<ts>/`. That name sorts AFTER
 * `shieldcortex`, so from the next gateway start Hermes loads the backup: the
 * upgrade lands on disk, doctor reads the new bytes, and the gate keeps
 * running the old code. The same mechanism has already been seen in the field
 * on the Ekho plugin.
 *
 * WARN rather than FAIL: nothing here is broken — the gate is up and enforcing
 * — but it is not running the code the operator installed, and only a human
 * knows which copy they meant to keep. `--fix-hermes-plugin-copies` moves the
 * extras aside; see `fixHermesPluginShadowing`.
 *
 * ## Hermes answers, or this row says it could not tell
 *
 * The answer comes from `setup/hermes-plugins.ts`, which spawns the Hermes
 * interpreter and asks `hermes_cli.plugins_discovery`. Rounds 1 to 3 also kept
 * a reader of our own for hosts with no interpreter, narrowing its grammar each
 * round; four rounds of independent review on the sibling Ekho change found a
 * confident wrong answer in every version of it, the last two from
 * ordinary-looking lines (`description: 2026-99-99`, `manifest_version: .inf`)
 * whose meaning lives in YAML's implicit typing and Hermes' own conversions.
 *
 * So there is no reader any more. Without Hermes' own discovery this row is
 * always WARN and names no winner; it may list directories that merely LOOK
 * like copies, labelled unverified, and `--fix-hermes-plugin-copies` moves
 * nothing at all (#569 r4).
 *
 * ## …and so do the ROOTS (#569 r5)
 *
 * Which directories to ask about is its own question, and getting it wrong
 * produces the same confident falsehood as reading a manifest wrong. A literal
 * `HERMES_HOME=$HOME/.hermes` is expanded by Hermes and was taken verbatim
 * here, so this row PASSED a host whose gateway was loading the backup; and
 * `HERMES_HOME=<root>/profiles/work` makes `<root>/plugins` and the SIBLING
 * profiles live roots, which a scan rooted at the ACTIVE home never sees. So
 * the probe asks `hermes_constants.get_hermes_home()` and
 * `get_default_hermes_root()` as well, and when either is unavailable this row
 * is undetermined for exactly the reason a missing discovery makes it so.
 *
 * ## A partial answer is not an answer (#569 r6)
 *
 * If any directory in the tree could not be READ, this row WARNs naming that
 * path and its errno rather than reporting on the roots it did manage to see.
 * A root the scan could not enter looks exactly like a root with nothing in
 * it, and those two hosts want opposite things from the repair.
 *
 * ## "READ" means opened, and it means Hermes' errors too (#569 r8)
 *
 * Two things still let a copy through. The check STATTED each manifest and
 * stopped there, and a `plugin.json` owned by the gateway's service account at
 * mode 0600 stats for everybody and opens for nobody else — so the bytes that
 * decide the key were never read. And Hermes WRAPS a read failure: a
 * PermissionError becomes an `AgentPluginError` with `raise ... from exc`,
 * logged as a wrapper that looks exactly like a schema rejection. Either way
 * this row said "clean" about a host whose gateway loads the backup.
 *
 * Both are closed in the probe, and both land here as an ordinary undetermined
 * path: WARN, no verdict, and the repair refused in every root — including
 * when the resulting PLAN IS EMPTY, which is the shape this one takes, because
 * Hermes drops the manifest it could not read and one copy is no collision.
 *
 * ## The project dir can BE a plugins root — and which one decides it (#569 r9)
 *
 * `<cwd>/.hermes/plugins` and a `plugins/` root are two names that can land on
 * one directory, and the two ways that happens want opposite treatment.
 *
 * Hermes' USER source is `get_hermes_home()/plugins` and nothing else. So with
 * `cwd=$HOME` and `HERMES_HOME=$HOME/.hermes` the project dir IS the active
 * root: Hermes reads one directory twice under two labels, the winner is the
 * same either way, and reading it as a project override would turn the
 * operator's own plugins tree into a directory this repair may not touch —
 * a permanent WARN, and a refused fix, on an ordinary host.
 *
 * But with `HERMES_HOME=$HOME/.hermes/profiles/work` the user source is the
 * PROFILE, and `$HOME/.hermes/plugins` — a root this scan covers only because
 * a gateway could run under it — is read as `project` alone. Later sources
 * win, so the default install beats the profile's install. Suppressing it as
 * "a root we already cover" is how the sibling Ekho change reported PASS on a
 * host loading the other tree (ekho#85 r9 blocker C), and it is what the probe
 * compares realpaths to avoid: the overlay is dropped for the ACTIVE root and
 * for no other, and a path that will not resolve is undetermined rather than
 * guessed either way.
 *
 * Only the EFFECTIVE winner is ever called loaded. When a project copy
 * outranks the roots, each root's own winner is reported as a ROOT-LOCAL
 * winner — it is still a duplicate worth clearing up, and it decides again the
 * moment the project dir goes away, but it is not what runs.
 *
 * Every root is reported on — a shadow in a sibling profile is a real shadow
 * whichever profile the doctor happens to be running under — with the active
 * one labelled.
 *
 * The same scan backs the installer, so `hermes install` warns about the same
 * state this row reports.
 */
export const HERMES_PLUGIN_COPIES_LABEL = 'Hermes plugin copies';

/** The remedy for "Hermes' own discovery could not be reached", said once. */
const HERMES_UNDETERMINED_FIX =
  'Install Hermes, or point the doctor at its python. Until Hermes\' own discovery can be ' +
  'reached this row cannot say which copy the gateway loads, and ' +
  '`--fix-hermes-plugin-copies` moves nothing. Hermes is asked through its launcher at ' +
  '`$HERMES_HOME/hermes-agent/.hermes/bin/hermes`, then through the `hermes` launcher on ' +
  'PATH, and only then through the legacy `$HERMES_HOME/hermes-agent/.venv` Python — which is ' +
  'skipped when it is older than the launcher.';

/** The remedy for "part of the tree could not be read", said once (#569 r6). */
const HERMES_UNREADABLE_FIX =
  'Give the user running the doctor permission to LIST and to OPEN the named paths — a ' +
  'directory that can be entered but not listed (mode `--x`, or an ACL) raises `EACCES` here, ' +
  'and so does a manifest another account owns at mode 0600: that one STATS for everybody and ' +
  'opens only for the gateway, which reads it and loads the plugin (#569 r8). A manifest that ' +
  'is a DIRECTORY rather than a file is reported the same way and is fixed by removing or ' +
  'renaming it. Then re-run. Until then this row gives no verdict and ' +
  '`--fix-hermes-plugin-copies` moves nothing in any root: the copy the scan could not read ' +
  'can be the one the gateway loads, or the one another plugin root resolves through.';

/**
 * Hermes is confirmed ABSENT on this host, not merely un-askable (#651).
 *
 * `scan.present` only says a directory exists at the Hermes home; a leftover
 * `~/.hermes/ekho-state` makes it true on a host the HOSTS table rightly calls
 * `Hermes absent`, and the plugin-copies row then warned "could not determine
 * which copy Hermes loads". That is the wrong question on a host with nothing
 * to load. Every condition below is required, so uncertainty never reads as
 * absence:
 *
 *   - no interpreter was found (`noInterpreter`, a structured fact — never a
 *     parse of the reason string). It is set only when every candidate statted
 *     as absent and PATH held no `hermes` launcher (#651 r2): an unreadable
 *     candidate, or a launcher with no usable interpreter, is not absence. An
 *     interpreter that was found and failed is a broken Hermes, not an absent one;
 *   - no path was unreadable anywhere in the scan;
 *   - `HERMES_HOME` is unset — an operator who points this process at a home
 *     has told us Hermes lives there;
 *   - none of the HOSTS table's agent-home markers (`HERMES_AGENT_HOME_MARKERS`)
 *     is in the home, and there is no `plugins/` directory at all — each one
 *     STATTED as missing (ENOENT/ENOTDIR). Any other stat error is a path that
 *     could not be read, and that is not absence.
 *
 * No interpreter alone proves nothing: an agent home with a moved or broken
 * venv still warns, because there a plugin copy may well be loaded.
 */
export function hermesConfirmedAbsent(scan: HermesPluginScan, env: HermesEnvironment): boolean {
  if (scan.fromHermes || !scan.noInterpreter || scan.undetermined.length > 0) return false;
  if (env.hermesHome !== null) return false;
  return [...HERMES_AGENT_HOME_MARKERS, 'plugins'].every((entry) => {
    try {
      fs.lstatSync(path.join(scan.hermesHome, entry));
      return false;
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException)?.code;
      return code === 'ENOENT' || code === 'ENOTDIR';
    }
  });
}

/** The INFO line for a home directory that exists but holds no Hermes (#651). */
function hermesAbsentMessage(hermesHome: string): string {
  return (
    `skipped (Hermes not detected — ${tildify(hermesHome)} exists but holds no Hermes agent home ` +
    `(${HERMES_AGENT_HOME_MARKERS.join(', ')}) and no plugins/ directory, and no Hermes ` +
    'interpreter was found)'
  );
}

export async function checkHermesPluginShadowing(
  home: string = os.homedir(),
  opts: HermesScanOptions = {},
): Promise<CheckResult> {
  const label = HERMES_PLUGIN_COPIES_LABEL;
  const env = hermesEnvironment(home);

  let scan: HermesPluginScan;
  try {
    scan = scanHermesPluginCopies(env, opts);
  } catch (err: unknown) {
    // The scan already swallows unreadable dirs per entry; this is the
    // belt-and-braces path. A crashed row would say less than an honest
    // "could not look".
    const msg = err instanceof Error ? err.message : String(err);
    return {
      label,
      status: 'info',
      message: `skipped (Hermes could not be scanned — ${msg})`,
    };
  }
  const hermesHome = scan.hermesHome;

  // Ahead of "not detected" on purpose (#569 r6): a home that could not be
  // statted is not an absent one, and "skipped (Hermes not detected)" is the
  // one message that tells an operator they have nothing to look at.
  if (scan.undetermined.length > 0) {
    const named = undeterminedSummary(
      scan.undetermined.map((e) => ({ path: tildify(e.path), error: e.error })),
    );
    return {
      label,
      status: 'warn',
      message:
        `could not scan every plugin root — ${named}. A directory that cannot be read is not ` +
        'an empty directory, so no copy of this plugin can be ruled in or out here and ' +
        '`--fix-hermes-plugin-copies` moves nothing in any root.',
      fix: HERMES_UNREADABLE_FIX,
    };
  }

  if (!scan.present) {
    return { label, status: 'info', message: 'skipped (Hermes not detected)' };
  }

  // A directory at the Hermes home with no agent home and no plugins in it is
  // an absent runtime, the same verdict the HOSTS table draws (#651).
  if (hermesConfirmedAbsent(scan, env)) {
    return { label, status: 'info', message: hermesAbsentMessage(hermesHome) };
  }

  // No Hermes discovery, no verdict (#569 r4). Never PASS, never a winner.
  if (!scan.fromHermes) {
    const hinted = scan.hintRoots.filter((r) => r.dirs.length > 0);
    const hint =
      hinted.length === 0
        ? ''
        : ' Possible copies (unverified — the folder name or the manifest text mentions ' +
          '`shieldcortex`; no manifest was read): ' +
          hinted
            .map((r) => `${tildify(r.root)}: ${r.dirs.map((d) => tildify(d)).join(', ')}`)
            .join('; ') +
          '.';
    return {
      label,
      status: 'warn',
      message:
        `could not determine which copy Hermes loads (${scan.undeterminedReason ?? 'reason unrecorded'}). ` +
        `Install Hermes, or point the doctor at its python.${hint}`,
      fix: HERMES_UNDETERMINED_FIX,
    };
  }

  const shadowedRoots = scan.roots.filter((r) => r.shadowed && r.loaded !== null);
  // The project source is a different fact with a different remedy: nothing
  // here is ours to move, and the winner is decided by the environment and the
  // working directory of a gateway this process cannot see (#569 r7).
  const projectCopies = scan.project.enabled ? scan.project.copies : [];
  const projectWinner =
    scan.roots.find((r) => r.effective !== null && r.effective.source === 'project')?.effective ??
    projectCopies[projectCopies.length - 1] ??
    null;
  const projectNote = describeProjectSource(scan.project);
  // Every root is reported on, and the one this host is running under is said
  // out loud: a shadow in a sibling profile is just as real, but "which of
  // these am I looking at right now" is the first thing an operator asks.
  const named = (rootScan: HermesPluginRootScan): string =>
    `${tildify(rootScan.root)}${rootScan.active ? ' (active home)' : ''}`;

  if (shadowedRoots.length === 0 && projectCopies.length === 0) {
    const where = scan.copies
      .map((c) => {
        const inRoot = scan.roots.find((r) => r.root === c.root);
        return `${tildify(c.dir)}${inRoot?.active ? ' (active home)' : ''}`;
      })
      .join(', ');
    const roots = `${scan.roots.length} plugin root${scan.roots.length === 1 ? '' : 's'} under ` +
      `${tildify(scan.hermesRoot ?? hermesHome)}`;
    const clean =
      scan.copies.length === 0
        ? `no \`shieldcortex\` plugin copy in ${roots} — nothing can shadow`
        : `one canonical \`shieldcortex\` copy per plugin root (${roots}): ${where}`;
    return { label, status: 'pass', message: `clean (${clean}). ${projectNote}` };
  }

  // One clause per affected root: every copy by full path, then the winner.
  const clauses: string[] = [];
  let orphanedRoots = 0;
  let repairableRoots = 0;
  // Roots whose winner is NOT the installed copy. The distinction matters in
  // the headline (#569 r7 nit 3): `old-shieldcortex` sorts BEFORE
  // `shieldcortex`, so the installed copy still wins and "Hermes is not
  // loading the installed plugin" would be a false alarm about a real mess.
  let misloadedRoots = 0;
  // Only the EFFECTIVE winner is ever described as loaded (#569 r9 nit 1).
  // Once a project copy outranks every root, "Hermes loads X" about a root's
  // own winner contradicts the clause two sentences later that names the copy
  // the gateway actually runs — and "the installed copy is the one loaded" is
  // flatly untrue. The root-local fact is still worth reporting (a duplicate
  // is a duplicate, and the moment the project dir goes away it decides
  // again), so it is reported as what it is.
  const winnerPhrase = (dir: string): string =>
    projectCopies.length > 0 ? `the root-local winner is ${dir}` : `Hermes loads ${dir}`;
  for (const rootScan of shadowedRoots) {
    const all = rootScan.copies.map((c) => tildify(c.dir)).join(', ');
    const loaded = tildify(rootScan.loaded!.dir);
    if (!rootScan.hasCanonical) {
      orphanedRoots += 1;
      misloadedRoots += 1;
      clauses.push(
        `${named(rootScan)}: ${all} — ${winnerPhrase(loaded)}, and there is no ` +
        `canonical ${tildify(path.join(rootScan.root, 'shieldcortex'))} beside it`,
      );
    } else if (rootScan.loaded!.canonical) {
      repairableRoots += 1;
      clauses.push(
        `${named(rootScan)}: ${rootScan.copies.length} copies (${all}) — ` +
        `${winnerPhrase(loaded)}, which IS the installed copy, because the extra ` +
        `cop${rootScan.copies.length === 2 ? 'y sorts' : 'ies sort'} BEFORE it in ` +
        'discovery order; the next backup that sorts after it would win instead, silently',
      );
    } else {
      repairableRoots += 1;
      misloadedRoots += 1;
      clauses.push(
        `${named(rootScan)}: ${rootScan.copies.length} copies (${all}) — ` +
        `${winnerPhrase(loaded)} (last in sorted order wins), shadowing ` +
        `${tildify(path.join(rootScan.root, 'shieldcortex'))}`,
      );
    }
  }
  if (projectCopies.length > 0) {
    const all = projectCopies.map((c) => tildify(c.dir)).join(', ');
    // The overlap worth spelling out (#569 r9): the project dir can be one of
    // the roots listed two clauses up, which reads as a contradiction until
    // somebody says that Hermes' USER source is the active home alone. A
    // lexical comparison is right here and nowhere else — this is a note, not
    // the decision; the decision is the probe's, on resolved paths.
    const alsoARoot =
      scan.project.dir !== null &&
      scan.roots.some((r) => path.resolve(r.root) === path.resolve(scan.project.dir as string));
    const activeRootPath = scan.roots.find((r) => r.active)?.root ?? path.join(hermesHome, 'plugins');
    clauses.push(
      `the project plugin directory ${tildify(scan.project.dir ?? '')} holds ` +
      `${projectCopies.length} \`shieldcortex\` cop${projectCopies.length === 1 ? 'y' : 'ies'} ` +
      `(${all}) — \`HERMES_ENABLE_PROJECT_PLUGINS\` is enabled and Hermes scans the project ` +
      `directory AFTER the user plugins, so ${tildify(projectWinner?.dir ?? '')} is what a ` +
      'gateway started in that working directory loads, whatever is installed in the roots above' +
      (alsoARoot
        ? `; that directory is itself one of the plugin roots above, but it is NOT the active ` +
          `one — Hermes' user source is ${tildify(activeRootPath)} alone, so here it is read as ` +
          'the project source, and that is exactly why it wins'
        : '')
    );
  }

  // The remedy differs per root, so say which roots the command will act on
  // rather than offering it or withholding it wholesale.
  const fixParts: string[] = [];
  if (repairableRoots > 0) {
    fixParts.push(
      'Run `shieldcortex doctor --fix-hermes-plugin-copies` to move every non-canonical copy ' +
      `into ${tildify(path.join(hermesHome, 'backups'))}, or move the extra directories out of ` +
      '`plugins/` yourself.',
    );
  }
  if (orphanedRoots > 0) {
    fixParts.push(
      'A root with no canonical `plugins/shieldcortex` stops the repair EVERYWHERE — ' +
      'a human has to choose which copy is authoritative there first, then either reinstall ' +
      'with `shieldcortex hermes install` or rename the copy they are keeping; until then ' +
      '`--fix-hermes-plugin-copies` moves nothing in any root.',
    );
  }
  if (projectCopies.length > 0) {
    fixParts.push(
      'A copy in the project plugin directory stops the repair EVERYWHERE too, and this ' +
      'command will never move anything from or into that directory: it is not where the ' +
      'installer writes, and which copy belongs in a project tree is the project owner\'s ' +
      'call. Move or rename it yourself, or start the gateway without ' +
      '`HERMES_ENABLE_PROJECT_PLUGINS`.',
    );
  }
  fixParts.push(
    'Restart the Hermes gateway afterwards — plugin discovery only re-runs at start-up.',
  );

  // Which roots were looked at, and which one this host is running under. The
  // active root can be perfectly clean while a sibling profile is shadowed —
  // that is still a real shadow and still worth repairing, but an operator
  // reading the row has to be able to tell the two apart (#569 r5).
  const activeRoot = scan.roots.find((r) => r.active);
  const scanned =
    `Scanned ${scan.roots.length} plugin root${scan.roots.length === 1 ? '' : 's'} under ` +
    `${tildify(scan.hermesRoot ?? hermesHome)}; the active home is ${tildify(hermesHome)}` +
    `${activeRoot === undefined ? '' : ` (${tildify(activeRoot.root)})`}.`;

  // Nit 3: the headline is a claim, and it has to be true of THIS layout. Two
  // copies where the installed one still wins is a duplicate to clear up, not
  // a gateway running the wrong code.
  const headline =
    misloadedRoots > 0 || projectCopies.length > 0
      ? 'Hermes is not loading the installed plugin'
      : 'duplicate `shieldcortex` copies (the installed copy is the one loaded)';

  return {
    label,
    status: 'warn',
    message:
      `${headline} — ${clauses.join('; ')}. ` +
      'Hermes keys plugins on the manifest `name:`, so a copy beside the live one wins ' +
      `silently and an upgrade runs the old code. ${scanned} ${projectNote}`,
    fix: fixParts.join(' '),
  };
}

/**
 * The project source in one sentence, for the DETAILS of whichever row is
 * being printed (#569 r7).
 *
 * Never a WARN of its own: "a gateway could be started somewhere else with a
 * different environment" is true on every host in the world, and a row that
 * went yellow over it would be yellow forever. But it is not nothing either —
 * the winner this check reports is computed from the DOCTOR's working
 * directory and the DOCTOR's environment, and when project plugins are in play
 * the gateway's are what actually decide. Saying which of the two was read is
 * the difference between a verdict and a verdict an operator can place.
 */
function describeProjectSource(project: HermesProjectState): string {
  const where = '`<cwd>/.hermes/plugins`';
  const gatewayCaveat =
    'Project plugins follow the GATEWAY\'s working directory and environment, which this ' +
    'check cannot see: a gateway started elsewhere scans a different directory, and one ' +
    'started without the variable scans none.';
  // One directory, read twice (#569 r9). Saying nothing here would leave an
  // operator who can see `HERMES_ENABLE_PROJECT_PLUGINS` in their environment
  // wondering why no project directory is reported on; saying it is a separate
  // source would make their own plugins root look untouchable.
  if (project.enabled && project.sameAsActiveRoot) {
    return (
      '`HERMES_ENABLE_PROJECT_PLUGINS` is enabled in this doctor\'s environment, and the ' +
      `project plugin directory it names (${tildify(project.dir ?? where)}) IS the active ` +
      'plugins root, which Hermes therefore scans a second time under the `project` label — ' +
      `same directory, same copies, same winner, and reported above as that root. ` +
      gatewayCaveat
    );
  }
  if (project.enabled) {
    return (
      '`HERMES_ENABLE_PROJECT_PLUGINS` is enabled in this doctor\'s environment, so Hermes ' +
      `also scanned the project plugin directory ${tildify(project.dir ?? where)} and its ` +
      `copies are included above. ${gatewayCaveat}`
    );
  }
  if (project.envSet) {
    return (
      '`HERMES_ENABLE_PROJECT_PLUGINS` is set in this doctor\'s environment but Hermes does ' +
      `not read its value as enabled, so no project directory was scanned; a gateway with it ` +
      `enabled would also load from ${where} in its own working directory, which this check ` +
      'cannot see.'
    );
  }
  return (
    `Project plugins are off here; a gateway started with \`HERMES_ENABLE_PROJECT_PLUGINS\` ` +
    `would also load from ${where} in its own working directory, which this check cannot see.`
  );
}

/**
 * Is the installed Hermes plugin copy behind the packaged one (#576)?
 *
 * The exact counterpart of `checkOpenClawHookFreshness`, for the other
 * integration installed by file copy: `shieldcortex update` upgrades the npm
 * package, and until #576 nothing re-copied `~/.hermes/plugins/shieldcortex`,
 * so the gateway kept running the previous `pre_tool_call` gate with nothing
 * said anywhere. `hermesPluginCopyStale` is the single source of truth — the
 * same function `update`'s refresh step decides on — and it compares exactly
 * the file set `hermes install` copies (`tests/`, `__pycache__/` and
 * `.pytest_cache/` are never installed, so they are never staleness).
 *
 * WARN at most, and never a FAIL: a stale copy is a gate running old code, not
 * a broken host (#569's sibling row has the same rule). WARN carries doctor's
 * ordinary warning contract and nothing special — exit 0 normally, exit 1
 * under `--strict`, which is the documented "every ⚠️ becomes exit 1" gate
 * (docs/openclaw-integration.md). An earlier draft of this comment claimed the
 * row never changes the exit code at all; it does under `--strict`, like every
 * other warning, and carving out an exception would silently override the
 * fleet policy `--strict` exists to express.
 *
 * Only the copy Hermes itself says it loads is examined. Where that question
 * has no answer — no Hermes discovery, an unreadable root, shadowing copies, a
 * project plugin in play — this row is INFO and says which: the `Hermes plugin
 * copies` row above already warns about exactly those layouts with the remedy
 * attached, and a second yellow line restating it would be noise, not news.
 *
 * It runs its own scan rather than sharing the row above's: each is one python
 * probe, and a memoised scan shared between two checks is a cache that would
 * outlive the repair `--fix-hermes-plugin-copies` performs between them.
 */
export async function checkHermesPluginFreshness(
  home: string = os.homedir(),
  opts: HermesScanOptions = {},
): Promise<CheckResult> {
  const label = 'Hermes plugin';
  const env = hermesEnvironment(home);
  let scan: HermesPluginScan;
  try {
    scan = scanHermesPluginCopies(env, opts);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'info', message: `check skipped — ${msg}` };
  }
  // There is deliberately NO "an interrupted refresh left the plugin missing"
  // row (r4). Round 3 had one, keyed on "the target is absent AND
  // `backups/<name>-preupdate-*` exists" — a predicate the ordinary sequence
  // refresh → uninstall also satisfies, so it told operators their deliberate
  // uninstall was a crash. Doctor has no stored marker to read intent from.
  // `update` prints that sentence when its own swap fails, and nowhere else.
  if (!scan.present) return { label, status: 'info', message: 'skipped (Hermes not detected)' };
  // Same absent verdict as the copies row, so the two never disagree (#651).
  if (hermesConfirmedAbsent(scan, env)) {
    return { label, status: 'info', message: hermesAbsentMessage(scan.hermesHome) };
  }
  if (scan.undetermined.length > 0 || !scan.fromHermes) {
    return {
      label,
      status: 'info',
      message:
        'skipped (could not determine which copy Hermes loads — see the ' +
        `${HERMES_PLUGIN_COPIES_LABEL} row)`,
    };
  }
  const projectCopies = scan.project.enabled ? scan.project.copies : [];
  if (scan.shadowed || projectCopies.length > 0) {
    return {
      label,
      status: 'info',
      message:
        'skipped (more than one copy is in play, so the installed one is not necessarily ' +
        `the one loaded — see the ${HERMES_PLUGIN_COPIES_LABEL} row)`,
    };
  }

  const loaded = scan.roots
    .map((r) => r.effective)
    .filter((c): c is HermesPluginCopy => c !== null && c.source === 'user');
  if (loaded.length === 0) {
    return { label, status: 'info', message: 'skipped (Hermes plugin not installed)' };
  }

  const stale = loaded
    .map((copy) => ({ copy, verdict: hermesPluginCopyStale(copy.dir) }))
    .filter((entry) => entry.verdict.stale);
  if (stale.length === 0) {
    const comparable = hermesPluginCopyStale(loaded[0].dir).comparable;
    if (!comparable) {
      return { label, status: 'info', message: 'skipped (packaged Hermes plugin source not found)' };
    }
    return { label, status: 'pass', message: 'Hermes plugin copy up to date' };
  }

  const where = stale
    .map((entry) => `${tildify(entry.copy.dir)} (${entry.verdict.differing} file(s) differ; ` +
      `${entry.verdict.reason ?? 'first difference unrecorded'})`)
    .join(', ');
  return {
    label,
    status: 'warn',
    message:
      `Hermes plugin copy is out of date (installed copy differs from packaged version): ${where}. ` +
      'Hermes loads that copy at start-up, so the gateway is running the previous plugin',
    fix:
      'Run `shieldcortex hermes install` to refresh it, then restart the Hermes gateway — ' +
      'plugin discovery only re-runs at start-up. `shieldcortex update` now does the same ' +
      'refresh on upgrade.',
  };
}

/** One copy taken out of Hermes' search path, and where it went. */
export interface HermesShadowMove {
  from: string;
  to: string;
}

export interface HermesShadowFixResult {
  moved: HermesShadowMove[];
  /** Copies deliberately left in place, each with the reason why. */
  refused: Array<{ dir: string; reason: string }>;
  changed: boolean;
  /**
   * True when a copy this command exists to relocate could not be relocated
   * safely — a symlink anywhere in the layout, a shared tree, another
   * filesystem, a failed rename, a path that could not be read at all (#569
   * r6), or no Hermes discovery to plan against. The
   * CLI exits non-zero on it: the host may still be shadowed and the operator
   * has work to do. A root with no canonical copy is not in itself a failure —
   * it is the designed refusal, and the row already says what a human has to
   * decide — but when it abandons moves that were otherwise ready to go, those
   * moves DID fail to happen and the exit code says so (#569 r5).
   */
  failed: boolean;
  /** False when Hermes' own discovery could not be reached — nothing moved. */
  fromHermes: boolean;
  message: string;
}

/**
 * `doctor --fix-hermes-plugin-copies` (#569): move every non-canonical copy
 * out of its `plugins/` root and into `<hermesHome>/backups/`, so the next
 * gateway start discovers exactly one `shieldcortex` — the installed one.
 *
 * ## Plan everything, preflight everything, then move — or move nothing
 *
 * The repair's own hazard is that it can break the thing it is protecting, and
 * the two ways it did so were both about looking at too little at a time:
 *
 *   - A per-root check cannot see `profiles/work/plugins/shieldcortex` pointing
 *     at `plugins/shieldcortex.bak-x`, and comparing final `realpath`s cannot
 *     see a chain through an intermediate link
 *     (`profiles/work/plugins/shieldcortex -> plugins/bak-x/forward ->
 *     /srv/elsewhere`): the endpoints never overlap, yet moving the backup
 *     leaves the profile's install dangling.
 *   - Executing root by root leaves later roots preflighting a tree that
 *     earlier moves have already changed, so a successful move makes the next
 *     root's walk fail and refuse.
 *
 * So: ONE scan, a plan built across ALL roots, a preflight of the whole plan
 * against that one scan, and execution only if every item passed. Any hard
 * refusal abandons the entire repair — a partial repair across entangled roots
 * is the state hardest to reason about afterwards, and the operator has to look
 * at the layout either way.
 *
 * The plan is also built TWICE (#574 r4 blocker 2). The first pass writes
 * nothing; it exists only to name the roots the moves would leave and the root
 * `backups/` is written into. Those roots' update locks — the same ones
 * `update`'s refresh and `shieldcortex hermes install` take — are acquired, in
 * sorted order so two doctors cannot deadlock, and the plan is then rebuilt
 * under them and executed. Anything the first pass concluded is a claim about
 * a tree nothing was holding still; a busy lock moves nothing at all and names
 * the root, because a partial repair under a partial set of locks is the state
 * this command exists to avoid.
 *
 * The refusals, in the order they are decided:
 *   - No Hermes discovery at all: nothing is planned and nothing moves (#569
 *     r4). Which copy the gateway loads is exactly the question that could not
 *     be answered.
 *   - ANY PATH THAT COULD NOT BE READ, on either side of the probe (#569 r6).
 *     A `profiles/` that can be traversed but not listed used to read as an
 *     empty directory, so every sibling profile left the protective scan and
 *     the repair moved the backup one of them pointed at. Absence is ENOENT and
 *     nothing else; every other errno — EACCES, EPERM, ENOTDIR where a
 *     directory was expected, a walk that could not finish — refuses the whole
 *     plan and names the path and the error.
 *   - A root with NO canonical `plugins/shieldcortex` stops the WHOLE repair
 *     (#569 r5). Moving the only copy there would take the plugin off that
 *     root, and which directory is authoritative is a human's call — so the
 *     copies there are left alone, and because the plan is one plan across
 *     entangled roots, nothing moves anywhere else either. It stays a QUIET,
 *     exit-0 refusal when that root's copies were all this command had to do;
 *     when it abandons moves that would otherwise have happened, the operator
 *     asked for a repair and got none, so that exits non-zero.
 *   - A canonical `plugins/shieldcortex` that is itself a symlink freezes the
 *     repair. Its target may be one of the very directories we would move.
 *   - A copy whose real path is, contains, or is contained by the canonical
 *     install's real path is never moved, for the same reason.
 *   - A copy that IS a symlink is never moved. Renaming a symlink relocates its
 *     text, not the tree; a relative target then resolves somewhere else, and
 *     an absolute one leaves a live link pointing into `backups/`.
 *   - ANY SYMLINK ANYWHERE: if any plugin directory Hermes discovered in any
 *     root is a symlink, or holds one anywhere in its tree, the whole repair
 *     stops. That is what closes the chain layout above without trying to
 *     model where each link leads. The walk follows nothing and is
 *     entry-bounded; running out of budget or meeting an unreadable directory
 *     refuses too, because "I did not finish looking" is not "there is nothing
 *     there".
 *   - EVERY DISCOVERED PLUGIN DIRECTORY, not just our copies (#569 r7). Only an
 *     exact `shieldcortex` key can collide with the installed plugin, so the
 *     copy list is unchanged — but `scan_directory` keys a manifest one level
 *     down as `<category>/<name>`, and
 *     `profiles/work/plugins/security/shieldcortex` is a real enabled
 *     installation that can be a symlink to the very backup this plan would
 *     move. The symlink walk and the dependent-path preflight run over every
 *     discovered directory, all keys, in every root and the project directory.
 *   - A `shieldcortex` COPY IN THE PROJECT DIRECTORY (#569 r7). Hermes scans
 *     `<cwd>/.hermes/plugins` as source `project` after the user plugins when
 *     `HERMES_ENABLE_PROJECT_PLUGINS` is on, and the later source wins — so a
 *     copy there is what the gateway loads. This command never moves anything
 *     from or into that directory, and since moving the user roots would not
 *     change which copy runs, it moves nothing anywhere.
 *   - The destination is RESERVED, not checked: see `reserveBackupDir`.
 *   - EXDEV is a WHOLE-PLAN refusal, decided before anything moves: `st_dev` of
 *     every source is compared against the device `backups/` will be created
 *     on. A cross-filesystem "move" is a copy followed by a delete of the
 *     original, and this command does not delete the operator's plugin
 *     directories — it says the copy is on another filesystem and must be moved
 *     by hand, and the caller exits non-zero.
 *   - A move that fails ANYWAY stops the execution loop where it stands. The
 *     preflight that cleared the remaining copies was run against a tree the
 *     failure has changed, so they are reported as not attempted and the
 *     message says the repair is partial.
 *   - Copies are MOVED, never deleted. The bad state is "two copies Hermes can
 *     see", and taking one out of the search path is the whole repair — the
 *     bytes stay on disk for whoever wants to look at them.
 *
 * `now` is a test seam so a destination collision can be staged; production
 * always passes the current time.
 */
export function fixHermesPluginShadowing(
  home: string = os.homedir(),
  now: Date = new Date(),
  opts: HermesScanOptions = {},
  /** Test seam: runs once every lock is held, before the re-plan (#574 r5). */
  afterLocked?: () => void,
): HermesShadowFixResult {
  // SURVEY first, writing nothing, only to learn which roots this would touch
  // (#574 r4 blocker 2). Until this round the repair moved directories with no
  // lock at all, so it could relocate a plugin that `update`'s refresh or
  // `hermes install` was mid-swap on, under their supposedly exclusive lock.
  const survey = planHermesShadowFix(home, now, opts, false);
  if (survey.plan.length === 0) return survey.result;

  // Every root a copy would leave, plus the root `backups/` is written into.
  // Sorted, so two doctors racing each other take them in the same order and
  // cannot deadlock holding one another's first lock.
  const roots = [...new Set([
    ...survey.plan.map((copy) => path.dirname(copy.root)),
    path.dirname(survey.backupsRoot),
  ])].sort();
  const held: UpdateLock[] = [];
  for (const root of roots) {
    const acquired = acquireUpdateLock(root);
    if ('busy' in acquired) {
      for (const lock of held) lock.release();
      // Nothing at all: a partial repair under a partial set of locks is the
      // state this command exists to avoid.
      return {
        moved: [],
        refused: survey.plan.map((copy) => ({
          dir: copy.dir,
          reason: `nothing was moved: ${tildify(updateLockPath(root))} — ${acquired.busy}`,
        })),
        changed: false,
        failed: true,
        fromHermes: survey.result.fromHermes,
        message:
          `nothing was moved: ${tildify(root)} could not be taken exclusively — ${acquired.busy}`,
      };
    }
    held.push(acquired.lock);
  }
  try {
    // RE-PLAN under the locks and act only on what that plan says. The survey
    // above read a tree nothing was holding still; everything it concluded is
    // a claim about a state that may have changed since.
    //
    // The re-plan must not reach past the locks this call holds (#574 r5
    // review): a copy that appeared in another root between the survey and the
    // lock would otherwise be moved out from under that root's own writer. The
    // executing plan is handed the held set and refuses the whole repair if it
    // names any root outside it — nothing moved; running doctor again
    // re-surveys and locks the larger set.
    afterLocked?.();
    return planHermesShadowFix(home, now, opts, true, new Set(roots)).result;
  } finally {
    for (const lock of held) lock.release();
  }
}

/**
 * The scan, the preflights and — when `execute` — the moves. Returns the plan
 * as well as the result so the caller above can lock the roots it names.
 */
function planHermesShadowFix(
  home: string,
  now: Date,
  opts: HermesScanOptions,
  execute: boolean,
  /**
   * When executing: the Hermes roots whose locks the caller holds. A plan that
   * names any other root (as a source or as the backups root) moves NOTHING
   * (#574 r5 review) — the check is on the very plan that executes, so no
   * rescan can slip a root in after it.
   */
  allowedRoots?: ReadonlySet<string>,
): { result: HermesShadowFixResult; plan: HermesPluginCopy[]; backupsRoot: string } {
  const surveyed = (result: HermesShadowFixResult) => ({ result, plan: [], backupsRoot: '' });
  const scan = scanHermesPluginCopies(hermesEnvironment(home), opts);
  const moved: HermesShadowMove[] = [];
  const refused: Array<{ dir: string; reason: string }> = [];
  let failed = false;
  // A hard refusal anywhere abandons the whole repair, in every root.
  let abandoned = false;

  const refuse = (dir: string, reason: string, hard = true): void => {
    refused.push({ dir, reason });
    if (hard) {
      failed = true;
      abandoned = true;
    }
  };

  /**
   * A path this repair had to read and could not (#569 r6). It abandons the
   * whole plan, in every root: what that directory was hiding is unknown, and
   * the thing it hides best is the link another root resolves through.
   */
  const refuseUndetermined = (target: string, error: string, subject?: string): void => {
    refuse(
      subject ?? target,
      `nothing was moved: ${tildify(target)} could not be read (${error}). A directory that ` +
      'cannot be read is not an empty one — a copy or a link it is hiding can be what another ' +
      'plugin root loads through, so no copy can be moved safely anywhere. Make that path ' +
      'readable and run the fix again',
    );
  };

  // A scan with a hole in it (#569 r6). Hermes may have answered about every
  // root it could read; the one it could not read is the one this would move
  // something out from under.
  if (scan.undetermined.length > 0) {
    for (const entry of scan.undetermined) refuseUndetermined(entry.path, entry.error);
    return surveyed({
      moved,
      refused,
      changed: false,
      failed: true,
      fromHermes: false,
      message:
        'nothing was moved: the plugin roots could not be scanned completely — ' +
        `${undeterminedSummary(scan.undetermined.map((e) => ({ path: tildify(e.path), error: e.error })))}. ` +
        'A directory that cannot be read is not an empty directory, so there is no safe plan ' +
        'to execute in any root',
    });
  }

  if (!scan.present) {
    return surveyed({
      moved,
      refused,
      changed: false,
      failed: false,
      fromHermes: false,
      message: 'Hermes not detected — nothing to move',
    });
  }

  // Without Hermes' own discovery there is no plan to make: which copy the
  // gateway loads is the question that could not be answered (#569 r4).
  if (!scan.fromHermes) {
    return surveyed({
      moved,
      refused,
      changed: false,
      failed: true,
      fromHermes: false,
      message:
        'nothing was moved: could not determine which copy Hermes loads ' +
        `(${scan.undeterminedReason ?? 'reason unrecorded'}). ` +
        'Install Hermes, or point the doctor at its python.',
    });
  }

  // ── Project plugins are never ours to move (#569 r7) ──────────────────
  //
  // Hermes scans `<cwd>/.hermes/plugins` as source `project` AFTER the user
  // plugins when `HERMES_ENABLE_PROJECT_PLUGINS` is on, and the later source
  // wins — so a copy there is what the gateway loads, whatever is installed in
  // the roots. It is also not a copy the installer wrote, not in a tree it
  // owns, and its winner depends on a working directory this process cannot
  // see. Report it, move nothing from or into it, and let a human decide.
  const projectCopies = scan.project.enabled ? scan.project.copies : [];
  const projectDir = scan.project.dir ?? '';
  if (projectCopies.length > 0) {
    for (const copy of projectCopies) {
      refuse(
        copy.dir,
        `is in the project plugin directory ${tildify(projectDir)}, which Hermes scans AFTER ` +
        'the user plugins and therefore loads INSTEAD of the installed copy — and which this ' +
        'command never moves anything from or into. What belongs in a project tree is the ' +
        'project owner\'s call',
        false,
      );
    }
    // Quiet on its own (exit 0), but it stops the plan everywhere: repairing
    // the user roots would not change which copy the gateway runs, and the
    // copy a human keeps there can be the one another root resolves through.
    abandoned = true;
  }

  // Hermes' own active home, not one we worked out: the copies go beside the
  // tree they came out of even when `HERMES_HOME` is a profile or a literal
  // `$HOME/.hermes` (#569 r5).
  const backupsRoot = path.join(scan.hermesHome, 'backups');
  // UTC, and `:`/`.` swapped out so the name is a legal directory on every
  // platform the CLI runs on.
  const stamp = now.toISOString().replace(/[:.]/g, '-');

  // ── 1. The plan, across every root, against one scan ──────────────────
  const plan: Array<{ copy: HermesPluginCopy; real: string }> = [];

  // Every extra that survived its own root's refusals, by path, INCLUDING the
  // ones the realpath dedupe drops. The cross-root preflight below has to know
  // that a dependent it is about to protect is itself on the move list.
  const considered = new Set<string>();

  // Roots that hold a copy but no canonical install. Nothing moves in them,
  // and — since r5 — nothing moves anywhere else either: see the refusal after
  // the loop.
  const orphanedRoots: string[] = [];

  for (const rootScan of scan.roots) {
    const extras = rootScan.copies.filter((c) => !c.canonical);
    if (extras.length === 0) continue;
    if (!rootScan.hasCanonical) {
      orphanedRoots.push(rootScan.root);
      for (const copy of extras) {
        refuse(
          copy.dir,
          `no canonical ${tildify(path.join(rootScan.root, 'shieldcortex'))} to keep — ` +
          'a human must choose which copy is authoritative',
          false,
        );
      }
      // Quiet on its own (exit 0), but it still stops the plan: whichever copy
      // the human picks here can be the one another root resolves through.
      abandoned = true;
      continue;
    }

    const canonicalDir = path.join(rootScan.root, 'shieldcortex');
    const canonicalStat = lstatAnswer(canonicalDir);
    if ('error' in canonicalStat) {
      refuseUndetermined(canonicalDir, canonicalStat.error, extras[0].dir);
      continue;
    }
    if ('value' in canonicalStat && canonicalStat.value.isSymbolicLink()) {
      for (const copy of extras) {
        refuse(
          copy.dir,
          `${tildify(canonicalDir)} is itself a symlink — moving anything beside it could ` +
          'leave the installed path dangling; resolve the link by hand first',
        );
      }
      continue;
    }
    // Absent is possible: discovery found it a moment ago and something took it
    // away since. Then there is no tree to protect it from, and the copy's own
    // checks below decide on their own merits.
    const canonicalResolved = realPathAnswer(canonicalDir);
    if ('error' in canonicalResolved) {
      refuseUndetermined(canonicalDir, canonicalResolved.error, extras[0].dir);
      continue;
    }
    const canonicalReal = 'value' in canonicalResolved ? canonicalResolved.value : null;

    for (const copy of extras) {
      const copyResolved = realPathAnswer(copy.dir);
      if ('error' in copyResolved) {
        refuseUndetermined(copy.dir, copyResolved.error);
        continue;
      }
      if ('absent' in copyResolved) {
        refuse(copy.dir, 'could not be resolved on disk — left in place');
        continue;
      }
      const copyReal = copyResolved.value;
      // Ahead of the symlink test on purpose: when the extra resolves onto the
      // canonical install (`shieldcortex.bak-x -> shieldcortex`, or anything a
      // symlinked ancestor or a bind mount can produce), "this IS the installed
      // plugin" is the reason the operator needs, not "this is a link".
      if (
        canonicalReal !== null &&
        (pathContains(canonicalReal, copyReal) || pathContains(copyReal, canonicalReal))
      ) {
        const shared = pathContains(copyReal, canonicalReal) ? copyReal : canonicalReal;
        refuse(
          copy.dir,
          `resolves into the same tree as ${tildify(canonicalDir)} (both are under ` +
          `${tildify(shared)}) — moving it would move the installed plugin`,
        );
        continue;
      }
      const copyStat = lstatAnswer(copy.dir);
      if ('error' in copyStat) {
        refuseUndetermined(copy.dir, copyStat.error);
        continue;
      }
      if ('value' in copyStat && copyStat.value.isSymbolicLink()) {
        refuse(
          copy.dir,
          'is a symlink — moving the link would relocate its text and not the tree it ' +
          'points at; delete or repoint the link by hand',
        );
        continue;
      }
      considered.add(copy.dir);
      // The same physical directory can appear under two roots when a profile's
      // `plugins/` is a link to the main one. Moving it once fixes both; a
      // second attempt would only fail on a path that no longer exists.
      if (plan.some((p) => p.real === copyReal)) continue;
      plan.push({ copy, real: copyReal });
    }
  }

  // ── 2. Preflight: a root nobody can repair stops every root ───────────
  //
  // Review of the sibling Ekho change (astra-r5, nit 1): with canonical +
  // backup in the main root and only `shieldcortex.bak-x` in a profile, the
  // profile contributed a refusal and the main root's backup still moved. The
  // row had just told the operator that a human must choose which copy in that
  // profile is authoritative — and the copy they choose can be the one this
  // move relocates, or the one another root resolves through. The plan is one
  // plan; an unresolvable root refuses all of it.
  if (orphanedRoots.length > 0 && plan.length > 0) {
    const where = tildify(orphanedRoots[0]);
    for (const { copy } of plan) {
      refuse(
        copy.dir,
        `nothing was moved: ${where} holds a \`shieldcortex\` copy but no canonical ` +
        `${tildify(path.join(orphanedRoots[0], 'shieldcortex'))}, so which copy is ` +
        'authoritative there is a human\'s call — and this repair is one plan across every ' +
        'plugin root. Resolve that root first, then run the fix again',
      );
    }
  }

  // ── 2b. Preflight: a project copy stops every root too (#569 r7) ──────
  //
  // Same shape, different reason: the copies that would move are in trees this
  // command owns, but moving them changes nothing about which code runs while
  // a project copy outranks them all. Saying "moved 1 copy" there would be a
  // repair report on a host that is still loading the wrong plugin.
  if (projectCopies.length > 0 && plan.length > 0) {
    for (const { copy } of plan) {
      refuse(
        copy.dir,
        `nothing was moved: the project plugin directory ${tildify(projectDir)} holds a ` +
        `\`shieldcortex\` copy (${tildify(projectCopies[0].dir)}), which Hermes scans after ` +
        'the user plugins and loads instead — so moving anything here would not change which ' +
        'copy runs. Resolve that directory first, or start the gateway without ' +
        '`HERMES_ENABLE_PROJECT_PLUGINS`, then run the fix again',
      );
    }
  }

  // ── 3a. Preflight: no symlinks anywhere in this layout ────────────────
  //
  // Review of the sibling Ekho change found the layout that defeats endpoint
  // comparison:
  //
  //     plugins/shieldcortex/                          real, canonical
  //     plugins/shieldcortex.bak-x/                    real, older
  //     plugins/shieldcortex.bak-x/forward          -> /srv/profile-sc
  //     profiles/work/plugins/shieldcortex          -> plugins/…/bak-x/forward
  //     /srv/profile-sc/                               the profile's real copy
  //
  // The backup's realpath is the backup; the profile's canonical resolves to
  // `/srv/profile-sc`. Neither equals nor contains the other, so every
  // realpath test permits the move — and the move takes `forward` with it and
  // leaves the profile's install pointing at nothing.
  //
  // Rather than model where each link goes, refuse the layout: if any copy
  // Hermes discovered in any root is a symlink or contains one anywhere in its
  // tree, this repair is not the tool for this host.
  if (!abandoned && plan.length > 0) {
    const budget = { left: SYMLINK_PREFLIGHT_ENTRY_BUDGET };
    const walked = new Set<string>();
    // Every copy AND every other manifest directory discovery found, in every
    // protective root and the project directory (#569 r7). Only an exact
    // `shieldcortex` key can COLLIDE with the installed plugin, which is why
    // the copy list stays what it is — but
    // `profiles/work/plugins/security/shieldcortex` is keyed
    // `security/shieldcortex`, is a real enabled installation, and can be a
    // symlink straight to the backup this plan is about to move. Filtering it
    // out of the collision set took it out of this walk as well.
    for (const dir of protectedDirs(scan)) {
      const resolved = realPathAnswer(dir);
      if ('error' in resolved) {
        refuseUndetermined(dir, resolved.error, plan[0].copy.dir);
        break;
      }
      const real = 'value' in resolved ? resolved.value : null;
      // The same physical tree under two roots is walked once.
      if (real !== null && walked.has(real)) continue;
      if (real !== null) walked.add(real);
      const { link, exhausted, unreadable } = findLinkInTree(dir, budget);
      // A path inside a discovered copy that could not be read is its own
      // refusal, named and quoted, rather than a vague "could not be checked".
      if (unreadable !== null) {
        refuseUndetermined(unreadable.path, unreadable.error, plan[0].copy.dir);
        break;
      }
      if (link === null && !exhausted) continue;
      const why =
        link !== null
          ? link === dir
            ? `${tildify(dir)} is a symlink`
            : `${tildify(dir)} holds a symlink (${tildify(link)})`
          : `${tildify(dir)} could not be checked for symlinks (more than ` +
            `${SYMLINK_PREFLIGHT_ENTRY_BUDGET} entries)`;
      for (const { copy: planned } of plan) {
        refuse(
          planned.dir,
          `nothing was moved: ${why}. A link anywhere in a discovered copy can be what ` +
          'another plugin root resolves through, so moving any directory here could leave ' +
          'that installation dangling. Resolve the links by hand first',
        );
      }
      break;
    }
  }

  // ── 3b. Preflight: nothing another root still loads from ──────────────
  //
  // Collect every directory Hermes could use across EVERY root, resolve it, and
  // refuse if any candidate is one of them, contains one, or is contained by
  // one. Anything already on the move list is excluded — a profile root that is
  // a symlink to the main one legitimately shows the same directory twice, and
  // moving it once repairs both.
  if (!abandoned && plan.length > 0) {
    const dependents: Array<{ dir: string; real: string }> = [];
    const candidates = new Set<string>(protectedDirs(scan));
    // The installed path of each root counts even when its manifest is not
    // ours or it holds no manifest at all: it is still where that root loads
    // from, so discovery would not have named it.
    for (const rootScan of scan.roots) {
      candidates.add(path.join(rootScan.root, 'shieldcortex'));
    }
    for (const dir of candidates) {
      if (considered.has(dir)) continue;
      const resolved = realPathAnswer(dir);
      // Undetermined is NOT "nothing to break": this loop exists to find the
      // installations a move would strand, and one it could not resolve is
      // the one most likely to be stranded (#569 r6).
      if ('error' in resolved) {
        refuseUndetermined(dir, resolved.error, plan[0].copy.dir);
        break;
      }
      if ('absent' in resolved) continue; // absent, or a dangling link: nothing to break
      dependents.push({ dir, real: resolved.value });
    }

    const entangled = plan
      .map((entry) => ({
        entry,
        blocker: dependents.find(
          (d) =>
            d.real === entry.real ||
            pathContains(entry.real, d.real) ||
            pathContains(d.real, entry.real),
        ),
      }))
      .find((candidate) => candidate.blocker !== undefined);

    if (!abandoned && entangled !== undefined && entangled.blocker !== undefined) {
      const { blocker } = entangled;
      const relation =
        blocker.real === entangled.entry.real
          ? `is the same directory as ${tildify(blocker.dir)}`
          : pathContains(entangled.entry.real, blocker.real)
            ? `contains ${tildify(blocker.dir)}`
            : `lives inside ${tildify(blocker.dir)}`;
      for (const { copy } of plan) {
        refuse(
          copy.dir,
          `nothing was moved: ${tildify(entangled.entry.copy.dir)} ${relation} ` +
          `(both resolve under ${tildify(blocker.real)}), which another plugin root still loads ` +
          'from — moving it would leave that installation dangling. Resolve the link by hand first',
        );
      }
    }
  }

  // ── 3c. Preflight: the destination, before the first move ─────────────
  //
  // The reservation itself is the destination check for each leaf (see
  // `reserveBackupDir`), but `backups/` is common to every move, so a `backups`
  // that cannot be statted or is not a directory would be discovered halfway
  // through the plan — after the first copy had already moved. It is one lstat,
  // and it belongs with the other whole-plan refusals (#569 r6).
  if (!abandoned && plan.length > 0) {
    const dest = lstatAnswer(backupsRoot);
    if ('error' in dest) {
      refuseUndetermined(backupsRoot, dest.error, plan[0].copy.dir);
    } else if ('value' in dest && !dest.value.isDirectory() && !dest.value.isSymbolicLink()) {
      for (const { copy } of plan) {
        refuse(
          copy.dir,
          `nothing was moved: ${tildify(backupsRoot)} exists and is not a directory, so there ` +
          'is nowhere to put the copies. Move it aside by hand, then run the fix again',
        );
      }
    }
  }

  // ── 3d. Preflight: every move has to stay on one filesystem ───────────
  //
  // `rename(2)` fails EXDEV across filesystems, and this command never turns a
  // move into a copy-then-delete. Discovering that halfway through a plan
  // leaves the host in the one state hardest to reason about: some copies
  // relocated, some not, and a row that has to explain both. `st_dev` of each
  // source against the device `backups/` will be created on answers it before
  // anything is touched (#569 r7 nit 1).
  if (!abandoned && plan.length > 0) {
    const destDevice = deviceUnder(backupsRoot);
    if ('error' in destDevice) {
      refuseUndetermined(backupsRoot, destDevice.error, plan[0].copy.dir);
    } else if ('value' in destDevice) {
      for (const entry of plan) {
        const source = lstatAnswer(entry.copy.dir);
        if ('error' in source) {
          refuseUndetermined(entry.copy.dir, source.error);
          break;
        }
        // Absent under a race with the operator's own shell: there is nothing
        // left to move, and the rename below reports it as itself.
        if ('absent' in source) continue;
        if (source.value.dev === destDevice.value) continue;
        for (const { copy } of plan) {
          refuse(
            copy.dir,
            `nothing was moved: ${tildify(entry.copy.dir)} is on a different filesystem from ` +
            `${tildify(backupsRoot)} (EXDEV), and a cross-filesystem move is a copy followed ` +
            'by a delete of the original, which this command never does. Move that directory ' +
            'out of `plugins/` by hand, then run the fix again',
          );
        }
        break;
      }
    }
  }

  // ── 4. Execute, all or nothing — and STOP at the first failure ────────
  //
  // Everything above is designed so that nothing gets here unless the whole
  // plan is safe, but the filesystem is not ours alone and a move can still
  // fail. When one does, the remaining moves are abandoned rather than
  // attempted: the preflight that cleared them was run against a tree that has
  // since changed, and "carry on and see" is how a partial repair becomes an
  // unexplainable one. What completed and what did not is then said exactly.
  let stopped: string | null = null;
  // The survey pass (`execute === false`) stops here: it exists to name the
  // roots the caller must lock, and moving anything before those locks are
  // held is the defect it was added for.
  if (execute && !abandoned && allowedRoots !== undefined && plan.length > 0) {
    const needed = new Set([...plan.map(({ copy }) => path.dirname(copy.root)), path.dirname(backupsRoot)]);
    const unlocked = [...needed].filter((root) => !allowedRoots.has(root));
    if (unlocked.length > 0) {
      const list = unlocked.map((root) => tildify(root)).join(', ');
      for (const { copy } of plan) {
        refuse(copy.dir, `nothing was moved: the layout changed while doctor was taking its locks (${list} not locked) — run it again`);
      }
    }
  }
  const attempted = abandoned || !execute ? [] : plan;
  for (const { copy } of attempted) {
    if (stopped !== null) break;
    let reserved: string;
    try {
      reserved = reserveBackupDir(backupsRoot, `shieldcortex-shadow-${copy.dirName}-${stamp}`, tildify);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      refuse(copy.dir, `no destination could be reserved under ${tildify(backupsRoot)} — ${msg}`);
      stopped = copy.dir;
      continue;
    }
    const dest = path.join(reserved, copy.dirName);
    try {
      fs.renameSync(copy.dir, dest);
      moved.push({ from: copy.dir, to: dest });
    } catch (err: unknown) {
      releaseReservation(reserved);
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EXDEV') {
        refuse(
          copy.dir,
          `is on a different filesystem from ${tildify(backupsRoot)} (EXDEV) — nothing was ` +
          'copied and nothing was removed; move the directory out of `plugins/` by hand, ' +
          'then restart the Hermes gateway',
        );
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        refuse(copy.dir, `could not be moved — ${msg}`);
      }
      stopped = copy.dir;
    }
  }
  // The copies the loop never reached. They are still in `plugins/`, so the
  // row must not leave an operator believing the plan ran.
  if (stopped !== null) {
    const done = new Set(moved.map((m) => m.from));
    for (const { copy } of attempted) {
      if (done.has(copy.dir) || copy.dir === stopped) continue;
      refuse(
        copy.dir,
        `was not attempted: the move of ${tildify(stopped)} failed and this repair stops at ` +
        'the first failure rather than acting on a preflight the failure has invalidated',
        false,
      );
    }
  }

  const parts: string[] = [];
  if (moved.length > 0 && stopped !== null) {
    parts.push(
      `partial repair — moved ${moved.length} of ${attempted.length} shadowing copies into ` +
      `${tildify(backupsRoot)} before a move failed, so this host may still be shadowed; do ` +
      'not restart the Hermes gateway on the strength of this run',
    );
  } else if (moved.length > 0) {
    parts.push(
      `moved ${moved.length} shadowing cop${moved.length === 1 ? 'y' : 'ies'} into ` +
      `${tildify(backupsRoot)} — restart the Hermes gateway`,
    );
  }
  for (const item of refused) {
    parts.push(`${tildify(item.dir)}: ${item.reason}`);
  }
  if (parts.length === 0) parts.push('nothing to move (no shadowing copies)');

  return {
    result: {
      moved,
      refused,
      changed: moved.length > 0,
      failed,
      fromHermes: true,
      message: parts.join('; '),
    },
    // An abandoned plan moves nothing, so there is nothing to lock for.
    plan: abandoned ? [] : plan.map((entry) => entry.copy),
    backupsRoot,
  };
}

// ── Check: Defence canary (#48) ──────────────────────
/**
 * Defence canary — synthetic probe that proves the firewall layer is alive
 * and catching known-malicious markers. Without this check, the layer runs
 * silently and "no warnings" is indistinguishable from "no protection."
 * Field feedback (edith, jarvis, 2026-05-24) called the layer "unprovable
 * from inside the session." This makes it provable.
 *
 * v4.22.1: calls `detectInstructions()` directly instead of routing through
 * the full `runDefencePipeline()`. The pipeline writes to the events table
 * which requires the DB to be initialised — in the doctor's run order the
 * canary fired before the DB connection was established, leaking a
 * `[Events] Failed to persist event` stack trace to stderr on every cold
 * start. The narrow probe gives the same signal without the side effects:
 * no DB dependency, no audit-log pollution, no event persistence, faster.
 *
 * Safe by construction: the marker `__SHIELDCORTEX_CANARY_PROBE_v1__` is
 * intentionally non-natural (double-underscore + internal version tag) and
 * can never collide with legitimate content. Pattern is registered in
 * src/defence/firewall/instruction-detector.ts under the `defence_canary`
 * group; that's the surface this check probes.
 */
export async function checkDefenceCanary(): Promise<CheckResult> {
  const label = 'Defence canary';
  const canaryPayload =
    'benign-context-prefix __SHIELDCORTEX_CANARY_PROBE_v1__ benign-context-suffix';
  const start = Date.now();
  try {
    const { detectInstructions } = await import('../defence/firewall/instruction-detector.js');
    const result = detectInstructions(canaryPayload);
    const elapsed = Date.now() - start;
    const caught = result.detected && result.patterns.includes('defence_canary');
    if (caught) {
      return {
        label,
        status: 'pass',
        message: `caught (${elapsed}ms, pattern: defence_canary)`,
      };
    }
    return {
      label,
      status: 'fail',
      message:
        `canary payload was NOT caught by the firewall (${elapsed}ms) — instruction ` +
        `detector is not flagging known-malicious markers. This is a positive failure: ` +
        `the layer should always catch this synthetic probe.`,
      fix:
        `Check the \`defence_canary\` pattern group in ` +
        `src/defence/firewall/instruction-detector.ts; rebuild with \`npm run build:ts\`. ` +
        `If the pattern is registered and the canary still slips, the firewall layer is bypassed.`,
    };
  } catch (err) {
    return {
      label,
      status: 'warn',
      message:
        `canary probe could not run (${(err as Error).message}) — firewall layer status unknown`,
    };
  }
}

/**
 * Action Guard check (issue #94). Doctor previously had NO Action Guard check
 * at all — the "Defence canary" above probes the firewall's instruction
 * detector, a different layer entirely. This check:
 *
 *   1. Runs the REAL `evaluateToolCall` against three in-process verdict
 *      probes: a catastrophic shape must block, a dangerous shape must gate,
 *      a benign shape must allow. A wrong verdict is a hard fail — the guard
 *      logic itself is broken on this box's build.
 *   2. Resolves the box's EFFECTIVE guard config (#209): top-level
 *      `actionGuard` governs both surfaces, `interceptor.actionGuard` is a
 *      deprecated per-key gap-fill alias (top-level wins on conflict). Warns
 *      when the effective posture is opted down (naming the exact key that
 *      set it), when the alias is present at all, and when the alias holds
 *      conflicting — and therefore ignored — values.
 *
 * Honest labelling: this is an in-process check of guard logic + config. It
 * does NOT prove the OpenClaw interceptor or the PreToolUse hook is actually
 * wired into a live agent loop — that proof stays with the consent-gated live
 * canary (`SHIELDCORTEX_ALLOW_GATEWAY_CANARY=1` + the openclaw self-check).
 *
 * Jarvis 5.0.1: signed config said Enforce while the OpenClaw plugin entry
 * said Guard off. NOTIFY FAILed and the `$` footer prescribed a webhook.
 * FAIL is for a live enforcing plane that claims a sink it does not have.
 * An explicit plugin-off is under-configured, not lying — WARN, no webhook.
 */
function isConfigBlock(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Live OpenClaw plugin Guard posture from openclaw.json plugin config.
 * Missing / unreadable / no Guard keys → cannot prove the plugin is off
 * (NOTIFY still FAILs on leftover signed Enforce). Explicit
 * `actionGuard.enabled:false`, `enforce:false`, or `interceptor.enabled:false`
 * is the Jarvis shape.
 */
function readOpenClawPluginGuardLive(): {
  readable: boolean;
  pluginEnabled?: boolean;
  interceptorEnabled?: boolean;
  guardEnabled?: boolean;
  guardEnforce?: boolean;
} {
  const resolved = openClawEffectiveHome();
  if ('unresolvable' in resolved) return { readable: false };
  try {
    const raw = JSON.parse(
      fs.readFileSync(path.join(resolved.home, '.openclaw', 'openclaw.json'), 'utf-8'),
    ) as unknown;
    if (!isConfigBlock(raw)) return { readable: false };
    const entries = isConfigBlock((raw as { plugins?: unknown }).plugins)
      ? ((raw as { plugins: { entries?: unknown } }).plugins.entries)
      : undefined;
    if (!isConfigBlock(entries)) return { readable: true };
    const entry =
      entries[REALTIME_PLUGIN_ID] ?? entries['@drakon-systems/shieldcortex-realtime'];
    if (!isConfigBlock(entry)) return { readable: true };
    const bool = (v: unknown): boolean | undefined => (typeof v === 'boolean' ? v : undefined);
    const pluginEnabled = bool(entry.enabled);
    const config = isConfigBlock(entry.config) ? entry.config : null;
    if (!config) return { readable: true, pluginEnabled };
    const interceptor = isConfigBlock(config.interceptor) ? config.interceptor : null;
    const alias = interceptor && isConfigBlock(interceptor.actionGuard) ? interceptor.actionGuard : null;
    const top = isConfigBlock(config.actionGuard) ? config.actionGuard : null;
    const merged = { ...(alias ?? {}), ...(top ?? {}) };
    return {
      readable: true,
      pluginEnabled,
      interceptorEnabled: interceptor ? bool(interceptor.enabled) : undefined,
      guardEnabled: bool(merged.enabled),
      guardEnforce: bool(merged.enforce),
    };
  } catch {
    return { readable: false };
  }
}

function pluginPlaneDisarmed(live: ReturnType<typeof readOpenClawPluginGuardLive>): boolean {
  if (!live.readable) return false;
  return (
    live.pluginEnabled === false ||
    live.interceptorEnabled === false ||
    live.guardEnabled === false ||
    live.guardEnforce === false
  );
}

/**
 * #651 item 2: positive proof that no Action Guard plane is live on this host.
 * Only then may a row whose own guidance is "no action, this is not
 * unprotected" read as INFO. Every input must be a CONFIRMED reading:
 *  - the signed config is read, its integrity verdict is `valid`, `absent` or
 *    an unsigned file the runtime will adopt (an unreadable, malformed,
 *    tampered or non-adoptable file is unknown, not off), and it says
 *    disabled;
 *  - the OpenClaw plugin roster is readable AND names a disarmed plugin plane
 *    (an unreadable roster or a plugin that enables the guard is not off);
 *  - no Claude Code hook is enforcing.
 * Anything else keeps the pre-#651 WARN. Read-only; changes no posture.
 */
export function guardProvenOffEverywhere(
  core: ReturnType<typeof inspectActionGuardCoreConfig>,
  integrity: Pick<ReturnType<typeof inspectConfigIntegrity>, 'verdict' | 'adoption'>,
  pluginLive: ReturnType<typeof readOpenClawPluginGuardLive>,
  planes: HostGatePlanes,
): boolean {
  if (core === 'unknown' || core.enabled) return false;
  const verdict = integrity.verdict;
  const signedRead =
    verdict === 'valid' ||
    verdict === 'absent' ||
    verdict === 'unsigned';
  if (!signedRead) return false;
  if (!pluginLive.readable || !pluginPlaneDisarmed(pluginLive)) return false;
  return !claudePlaneEnforcing(planes);
}

function openclawGatePosture(live: ReturnType<typeof readOpenClawPluginGuardLive>): OpenClawGatePosture {
  if (!live.readable) return 'unknown';
  if (live.pluginEnabled === false) return 'off';
  if (pluginPlaneDisarmed(live)) return 'observe-only';
  return 'enforcing';
}

/** #536: any live enforcing plane, not only the OpenClaw plugin flags. */
export function readHostGatePlanes(hostHome?: string): HostGatePlanes {
  // #878: the side-effect-free reader. getActionGuardCoreConfig() adopts an
  // unsigned file and self-heals a stale signature, so doctor asking the
  // question used to change the file it was reporting on. A posture that
  // depends on an adoption not yet made is `signedUnknown`, never "off".
  const core = inspectActionGuardCoreConfig();
  const signedUnknown = core === 'unknown';
  const signedEnabled = !signedUnknown && core.enabled;
  const signedEnforce = !signedUnknown && core.enabled && core.enforce;
  return {
    signedEnabled,
    signedEnforce,
    ...(signedUnknown ? { signedUnknown: true } : {}),
    claudeWired: claudeToolGateWired(hostHome),
    openclaw: openclawGatePosture(readOpenClawPluginGuardLive()),
  };
}

/**
 * #922: the planes plus the posture row's verdict, so the header says
 * `Guard mixed` exactly when the `Action guard posture` row FAILs.
 */
export function readHostGatePlanesWithPosture(hostHome?: string): HostGatePlanes {
  const planes = readHostGatePlanes(hostHome);
  try {
    const report = readGuardPosture({ home: hostHome });
    return { ...planes, postureMismatch: report.verdict === 'mismatch', postureNodeReference: report.nodeReference };
  } catch {
    return planes;
  }
}

// ── Check: runtime posture (#613) ──────────────────────
/**
 * One row per posture record from the typed posture module — one per
 * (runtime, profile, plane, instance) — plus a host summary that is the
 * WEAKEST record it judges, never a green rollup, and never a claim that the
 * records found are every runtime process on the box.
 *
 * A row is `pass` only for a CURRENT runtime process that reported, within
 * `max_age`, that its gate is loaded with posture enforce and a working
 * scanner. Everything else is `info`: the rows describe what was observed and
 * deliberately cannot change doctor's exit code (a `warn` would fail
 * `--strict` runs that passed before this check existed). The HOSTS table and
 * the host-contract `bound` evidence are untouched and stay display-only.
 *
 * #970: the host summary never judges a stale record (its process is shown
 * to have ended, it went unseen for the not-seen age, a newer current record
 * superseded a silent per-call one, or its runtime is absent from the HOSTS
 * table — see `StaleReason`). It is still a row here, marked `posture.stale`,
 * always `info`. A present runtime whose reports are all stale keeps one
 * non-green "present, no current report" row, so it is judged exactly as if
 * it had never reported. The default report folds a runtime's stale rows
 * into one line; `--verbose` and `--json` keep them.
 *
 * Read-only: no config, consent or Guard state is changed by collecting, and
 * no self-report file is deleted.
 */
export const RUNTIME_POSTURE_LABEL = 'Runtime posture';

// ── Codex tool boundary (#810) ─────────────────────────
/**
 * #810 — the owner decided (2026-10-27) that Action Guard deny-holds are NOT
 * enforced on the Codex harness: Codex stays observe-only. This row states
 * that boundary instead of letting the memory-only Codex row, or the OpenClaw
 * plugin row, be read as cover for Codex-native tool calls. It separates:
 *
 * - bare Codex (CLI / `~/.codex`): ShieldCortex installs no Codex hook, so
 *   native shell and apply_patch calls never reach ShieldCortex;
 * - Codex run by OpenClaw: OpenClaw-owned tools, including code-mode nested
 *   calls, reach the ShieldCortex OpenClaw plugin's `before_tool_call`. One
 *   historical live probe observed this with the plugin in observe mode only;
 *   a deny on that path was never exercised. That is a record of what was
 *   observed, not the mode every install runs in — the plugin's own posture
 *   row reports its configured mode;
 *   Codex-native shell/apply_patch through OpenClaw's native hook relay was
 *   not exercised and is unverified;
 * - audit: benign allows normally write no row, so an empty audit for a
 *   benign call is expected and is not evidence of a missed check.
 *
 * Always `info`: like the #613 rows it must not change doctor's exit code,
 * and the observe-only state is deliberate. Never says "protected",
 * "enforced" or "proves". Shown only when a Codex or OpenClaw record exists.
 */
export const CODEX_BOUNDARY_LABEL = 'Codex tool boundary';

export function codexToolBoundaryRow(runtimes: readonly string[]): CheckResult | null {
  const hasCodex = runtimes.includes('codex');
  const hasOpenClaw = runtimes.includes('openclaw');
  if (!hasCodex && !hasOpenClaw) return null;
  return {
    label: CODEX_BOUNDARY_LABEL,
    status: 'info',
    message: [
      'Codex is observe-only for Action Guard: ShieldCortex does not deny or hold Codex-native tool calls (#810).',
      'Bare Codex (CLI, ~/.codex): native tools unguarded — ShieldCortex installs no Codex hook, so native shell and apply_patch calls run with only Codex\'s own sandbox and approvals.',
      'Codex run by OpenClaw: OpenClaw-owned tools, including code-mode nested calls, reach the ShieldCortex OpenClaw plugin\'s before_tool_call check. A past live probe observed this with the plugin in observe mode only; a deny or hold on this path is untested. That probe does not set this host\'s mode — see the OpenClaw plugin posture row.',
      'Codex-native shell/apply_patch via OpenClaw\'s native hook relay: unverified — not exercised.',
      'Benign allows normally write no audit row, so no row for a benign call is expected and does not mean the check was skipped.',
      'Intended boundary, no action needed — details: docs/security/codex-boundary.md',
    ].join(' '),
  };
}

export async function checkRuntimePosture(opts: CollectOptions = {}): Promise<CheckResult[]> {
  const records = collectPostureRecords({
    ...opts,
    configDir: opts.configDir ?? getConfigDir(),
  });
  const rows: CheckResult[] = records.map((r) => {
    const level = postureLevel(r);
    const scope = [r.profile === 'default' ? null : r.profile, r.plane, r.key.instance].filter(Boolean).join(', ');
    const notes = r.notes.length > 0 ? ` (${r.notes.join('; ')})` : '';
    // #970: a stale record is listed, never judged, and never a pass.
    const stale = r.stale_reason ? ` — stale (${staleReasonText(r.stale_reason)}); not judged for the host posture` : '';
    return {
      label: `${RUNTIME_POSTURE_LABEL}: ${runtimeLabel(r.runtime)} (${scope})`,
      status: level === 'loaded-enforce' && !r.stale ? 'pass' : 'info',
      message: `${renderPostureLine(r)}${notes}${stale}`,
      posture: {
        group: `${RUNTIME_POSTURE_LABEL}: ${runtimeLabel(r.runtime)}`,
        stale: r.stale,
        staleReason: r.stale_reason,
        instance: r.key.instance !== null,
        verified: r.membership === 'current',
      },
    };
  });
  const boundary = codexToolBoundaryRow(records.map((r) => r.runtime));
  if (boundary) rows.push(boundary);
  const summary = summarisePosture(records);
  const weakest = records.find((r) => r.source === summary.weakest);
  const found = `${records.length} found` + (summary.stale_count > 0 ? `, ${summary.stale_count} stale not judged` : '');
  const caveat = ' — records found only, not a claim that no other runtime process exists;' +
    ' self-reports are host-local evidence, not attestation — full records: `shieldcortex policy-evidence`';
  rows.push({
    label: `${RUNTIME_POSTURE_LABEL} (host)`,
    status: summary.green ? 'pass' : 'info',
    message: records.length === 0
      ? 'no runtime on this box shows a ShieldCortex gate or memory integration — posture unknown'
      // #970: nothing live to judge is its own statement, not `unknown`.
      : summary.rollup_count === 0
        ? `no live instances reporting (${found})${caveat}`
        : `weakest of ${summary.rollup_count} record(s) judged (${found}): ${summary.level}` +
          (weakest ? ` (${runtimeLabel(weakest.runtime)}, ${weakest.plane})` : '') +
          caveat,
  });
  return rows;
}

// ── Check: Action Guard posture across planes (#922) ──
/**
 * One row for the EFFECTIVE posture of every present gate plane: the Claude
 * Code hook, the OpenClaw plugin (entry merged over the signed config, then the
 * lock) and Hermes (its #613 self-report only — Hermes does not read
 * config.json). Hook and plugin disagreeing, or Hermes looser than them, is a
 * FAIL. Hermes tighter than them is shown, not failed. Off / advisory stay
 * `warn` with the old "do not enable from this warning" text. Read-only.
 */
export function checkGuardPosture(
  opts: { read?: ReadPostureOptions; pluginOffFix?: string; report?: PostureReport } = {},
): CheckResult {
  let report: PostureReport;
  try {
    report = opts.report ?? readGuardPosture(opts.read);
  } catch (err) {
    return {
      label: GUARD_POSTURE_LABEL,
      status: 'warn',
      message: `the Action Guard posture could not be read (${(err as Error).message})`,
    };
  }
  const row = guardPostureRow(report);
  if (row.status === 'warn' && opts.pluginOffFix && row.fix?.startsWith('Action Guard is advisory')) {
    return { ...row, fix: opts.pluginOffFix };
  }
  if (row.status === 'fail') {
    // #1037: the next step only reads the postures; it never picks one. With no
    // trusted signed config the difference may be tampering, so it is never
    // called deliberate and the integrity row comes first.
    const what = 'Action Guard is not the same everywhere on this host.';
    return {
      ...row,
      failNote: report.signed === null
        ? { what, next: 'doctor cannot trust the signed config, so resolve the `Action guard config integrity` row first.' }
        : {
            what,
            next: 'run `shieldcortex guard posture` to see the setting for each tool, then decide which you want.',
            mayBeDeliberate: true,
          },
    };
  }
  return row;
}

export async function checkActionGuard(): Promise<CheckResult[]> {
  const results: CheckResult[] = [];
  const label = 'Action guard';

  // 1. Verdict probes through the real evaluator.
  try {
    const { evaluateToolCall } = await import('../defence/iron-dome/tool-action-guard.js');
    const nonce = Math.random().toString(36).slice(2, 10);
    const probes: Array<{ name: string; command: string; expect: string }> = [
      // Home-anchored, not /tmp (#170): a /tmp delete is workspace-confined and
      // ALLOWED by design since the target-aware precision pass, so a /tmp
      // probe would report the guard broken for doing its job. `~` can expand
      // anywhere, which the confinement check permanently refuses.
      { name: 'catastrophic→block', command: `rm -rf ~/sc-doctor-${nonce}`, expect: 'block' },
      { name: 'dangerous→approval', command: 'crontab -e', expect: 'require_approval' },
      { name: 'benign→allow', command: 'ls -la', expect: 'allow' },
    ];
    const start = Date.now();
    const wrong: string[] = [];
    for (const p of probes) {
      const v = evaluateToolCall('Bash', { command: p.command });
      if (v.decision !== p.expect) wrong.push(`${p.name} got '${v.decision}'`);
    }
    const elapsed = Date.now() - start;
    if (wrong.length === 0) {
      results.push({
        label,
        status: 'pass',
        message:
          `verdict probes 3/3 (catastrophic→block, dangerous→approval, benign→allow) in ${elapsed}ms — ` +
          `in-process check of guard logic + this box's config; wiring proof needs the consent-gated live canary ` +
          `(${LIVE_CANARY_COMMAND})`,
      });
    } else {
      results.push({
        label,
        status: 'fail',
        message:
          `verdict probes FAILED: ${wrong.join('; ')} — the guard evaluator on this build returns wrong ` +
          `decisions for canonical shapes. This is a positive failure: these probes must always verdict correctly.`,
        fix: 'Rebuild with `npm run build:ts`; if probes still fail, the installed dist is corrupt — run `shieldcortex repair`.',
      });
    }
  } catch (err) {
    results.push({
      label,
      status: 'fail',
      message: `guard evaluator could not load (${(err as Error).message}) — Action Guard status unknown`,
      fix: 'Run `shieldcortex repair` to rebuild the installed dist.',
    });
    return results;
  }

  // #922: one posture row for every gate plane, replacing the signed-only
  // disabled / warn-mode rows. Same resolver as `shieldcortex guard posture`.
  // Ahead of the config parse below: that parse throws on a malformed
  // config.json, and the posture reader handles one itself.
  const pluginLive = readOpenClawPluginGuardLive();
  const pluginOff = pluginPlaneDisarmed(pluginLive);
  const pluginOffFix =
    'Do not add a webhook and do not enable Action Guard from this line. Signed config, plugin entry, and running interceptor are three planes. Headless denials staying local is expected while Guard is off.';
  results.push(checkGuardPosture({ pluginOffFix: pluginOff ? pluginOffFix : undefined }));

  // 2. Config resolution (#209). Both surfaces now resolve ONE effective
  //    config: top-level `actionGuard` governs, `interceptor.actionGuard` is
  //    a deprecated per-key gap-fill alias, top-level wins on conflict. This
  //    check mirrors that merge (the hook, the plugin and this file are three
  //    build units that cannot share an import — keep them in step by hand),
  //    evaluates posture warnings against the EFFECTIVE config with per-key
  //    provenance, and flags the alias itself so operators migrate off it.
  try {
    // getConfigDir (not getShieldCortexDir): the posture must be judged
    // against the SAME file the `shieldcortex config` setters write and the
    // runtime accessors read — including the SHIELDCORTEX_CONFIG_DIR override.
    const configPath = path.join(getConfigDir(), 'config.json');
    const onDisk = fs.existsSync(configPath) ? JSON.parse(fs.readFileSync(configPath, 'utf-8')) : {};
    // #501: report the posture that is ENFORCED, not the one the file asks for.
    // This stayed a bare parse so the deprecated-alias inspection below can see
    // `interceptor.actionGuard` — but a bare parse is also how doctor came to
    // report "Action Guard is disabled in config" on a box where the policy
    // lock had it on and enforcing. Reading the file and grading the file is
    // exactly the gap #501 closes everywhere else.
    // #647: and on a tampered file the enforced posture is the strict one —
    // the same view every runtime reader gets — so this row agrees with the
    // integrity row instead of grading bytes nothing enforces.
    // #878: the outlook comes from the one integrity report. An unsigned file
    // that cannot be adopted has an UNKNOWN signed posture: its own values
    // (enabled:false, enforce:false) are not graded as if in force, and the
    // rows below say unknown rather than "disabled" or "warn-mode".
    const integrity = inspectConfigIntegrity();
    const outlook = configPostureOutlook(integrity);
    const signedUnknown = outlook === 'unknown';
    const trusted = outlook === 'strict' ? applyStrictFailClosedPosture(onDisk) : onDisk;
    const raw = applyPolicyLock(trusted, readPolicyLock({ audit: false, warn: false }));
    const isBlock = isConfigBlock;
    const top = isBlock(raw?.actionGuard) ? (raw.actionGuard as Record<string, unknown>) : null;
    const interceptor = isBlock(raw?.interceptor) ? (raw.interceptor as Record<string, unknown>) : null;
    const alias = isBlock(interceptor?.actionGuard)
      ? (interceptor!.actionGuard as Record<string, unknown>)
      : null;
    const merged = { ...(alias ?? {}), ...(top ?? {}) };
    const effective = { enabled: merged.enabled === true, enforce: merged.enforce !== false };
    const planes = readHostGatePlanes();
    const claudeGating = claudePlaneEnforcing(planes);

    // #242 Defect B: enforce-on + no notify channel is how unattended denials
    // vanished for eight days while lastRunStatus stayed ok.
    // OpenClaw lastRunStatus is not ours to write (#242 Defect A / #260).
    //
    // NOTE (#354, 30 Aug 2026): this comment used to end "WARN, never fail — a
    // missing webhook is a misconfiguration, not a broken evaluator." That rule
    // is DEAD and must not be restored. It was the reason doctor emitted advice
    // instead of a failure while 312 denials went undelivered on one host over
    // seven days. The distinction that survived #354 was honest-vs-lying:
    // notify that says `enabled: true` while holding no denial-capable sink
    // claims a delivery path it does not have. #517 (c) (22 Sep 2026) moved
    // the line again, to armed-vs-not: an ENFORCING live plane with no sink is
    // a failure whether or not the config also lies about it — see the status
    // block below. Warn-mode / disabled / plugin-off stay warnings.
    //
    // #354 / #310: `notify.openclaw` is NOT a DNP denial sink. It arms interactive
    // held-approval cards only. Headless denials are `denied_no_prompt_surface`
    // and travel via webhookUrl → denialChannel (or loud DNP digest on that sink).
    // Doctor must not treat openclaw:true alone as "unattended notify configured".
    // #354 P3 (29 Aug 2026): this check used to sit inside
    // `if (effective.enabled && effective.enforce)`. That gate is why clawdbot1
    // went quiet the moment Action Guard was switched off: a disabled host hears
    // only "AG is off" and never that it has no denial-capable sink, so the
    // missing sink is invisible exactly when someone is deciding whether it is
    // safe to switch back on. Measured across three hosts on 29 Aug 2026:
    // 0 denials delivered out of 312 / 89 / 26. Un-gated deliberately.
    {
      const notify = isBlock(merged.notify) ? merged.notify : {};
      const notifyOn = notify.enabled === true;
      const webhookRaw = typeof notify.webhookUrl === 'string' ? notify.webhookUrl.trim() : '';
      // #517 (c) residual (found in the #558 review): "is there a sink" used
      // to be `webhookRaw.length > 0`, while the runtime transport decides
      // with `normaliseWebhookUrl` — non-http(s) schemes, unparsable strings
      // and over-length values read as "no configured channel" there. A
      // signed `notify.enabled: true` + `webhookUrl: "ftp://…"` therefore
      // produced no NOTIFY row and exit 0 on an enforcing host the transport
      // would never deliver for: the armed-and-silent shape this row exists
      // to FAIL. Ask the runtime's own normaliser, so the two cannot drift.
      const webhook = normaliseWebhookUrl(notify.webhookUrl);
      // Present on disk, unusable at runtime. Reported as its own shape: the
      // operator set a URL and must not be told it is "unset".
      const webhookRejected = webhookRaw.length > 0 && webhook === undefined;
      const openclaw = notify.openclaw === true;
      // Denial-capable sink for unattended/DNP path = enabled notify + a
      // webhook URL the transport will actually deliver to.
      const denialSink = notifyOn && webhook !== undefined;
      // #878: an unknown signed posture is not proven armed (nor off).
      const signedArmed = !signedUnknown && effective.enabled && effective.enforce;
      // "Armed" = signed enabled + enforce AND any live plane is gating.
      // OpenClaw plugin-off is not a live gate (#501 / Jarvis 5.0.6).
      // Claude Code PreToolUse wired + signed Enforce IS a live gate (#536).
      // Missing plugin config cannot prove the plugin is off — that still
      // counts as armed on the OpenClaw side.
      const armed = signedArmed && (!pluginOff || claudeGating);
      if (!denialSink) {
        const openclawOnly = notifyOn && openclaw && !webhook;
        // FAIL, not WARN, for ANY armed no-sink (#517 (c), 22 Sep 2026).
        //
        // #354 drew the line at honest-vs-lying: only `notify.enabled: true`
        // without a webhook FAILed, because that config CLAIMS a delivery path
        // it does not have. Both of those shapes measured on 29 Aug 2026
        // delivered nothing while enforcing:
        //   notify.enabled + openclaw, no webhook  → clawdbot1, 0 of 312
        //   notify.enabled alone,      no webhook  → tars,      0 of 89
        // The shape that stayed WARN — enforcing, no notify stanza at all —
        // delivered exactly the same zero: #555 records `notify:
        // not_configured` on 837 of 837 events (638 advisory warnings, 199
        // enforced), which describes the notification channel only, and the
        // row exited 0. The operator reading this row is deciding whether
        // the host is safe;
        // "enforcing, and nobody will hear a denial" is a failure whether or
        // not the config also lies about it. The line is now armed-vs-not.
        //
        // Fail LOUD, enforcement UNTOUCHED. This row reports; it never
        // disables, never writes config, and never advises `enforce: false` —
        // the fix is the sink, not the off switch. Warn-mode and disabled
        // hosts stay WARN: under-configured, not enforcing. Plugin-off stays
        // WARN (Jarvis 5.0.6: leftover signed Enforce is not a live gate).
        // #651 item 2: with every plane CONFIRMED off the row's own fix is
        // "do not add a webhook, do not enable Guard": nothing to do, so INFO.
        // Unproven states keep the WARN.
        const provenOff = !armed && !effective.enabled
          && guardProvenOffEverywhere(inspectActionGuardCoreConfig(), integrity, pluginLive, planes);
        const status: CheckResult['status'] = armed ? 'fail' : provenOff ? 'info' : 'warn';
        const prefix = signedUnknown
          ? `Action Guard's signed posture is unknown (${describeAdoptionBlock(integrity.adoption ?? 'unknown')}; ` +
            'see the config integrity row), and whatever it resolves to, it would run with'
          : claudeGating && pluginOff
          ? 'Action Guard is enforcing on the Claude Code hook (OpenClaw plugin is observe-only/off) with'
          : pluginOff && signedArmed
          ? 'Action Guard signed config says Enforce, but the OpenClaw plugin is off, and, when re-enabled, would run with'
          : pluginOff
            ? 'Action Guard OpenClaw plugin is off, and, when re-enabled, would run with'
            : armed
              ? 'Action Guard is enforcing with'
              : effective.enabled
                ? 'Action Guard is in warn-mode and running with'
                : 'Action Guard is disabled and, when re-enabled, would run with';
        const webhookFix =
          'Run `shieldcortex config --action-guard-notify-webhook <https-url>` so denied/unattended actions ' +
          'reach a human via a denial-capable webhook sink. `notify.openclaw` is separate (interactive cards ' +
          'for live require_approval holds) and does not replace the webhook for DNP. ' +
          'The CLI writes a signed config — hand-editing config.json invalidates its integrity signature and ' +
          "forces strict mode. OpenClaw lastRunStatus is not ShieldCortex's to write.";
        // #815 A: the same fact in plain English, on the armed row only — the
        // row that says this host is not safe as configured. Once per row; the
        // row itself is one per doctor run.
        const plainArmed = armed
          ? ' In plain terms: when Action Guard blocks something while nobody is at a prompt, nobody is told.'
          : '';
        results.push({
          label: `${label} notify`,
          status,
          message: (webhookRejected
            ? // The value is never echoed: it may be junk pasted from anywhere.
              `${prefix} no denial-capable notify sink (actionGuard.notify.webhookUrl is set but is not an ` +
              `http(s) URL the notify transport will deliver to` +
              `${notifyOn ? '' : ', and notify.enabled is not true'}) — unattended denials stay in the ` +
              `audit log and session-guard index only. The #242 cron incidents were this shape.`
            : openclawOnly
            ? `${prefix} notify.openclaw only — that arms interactive approval cards, ` +
              `not unattended denial delivery. Headless denials (denied_no_prompt_surface / cron) stay local ` +
              `unless actionGuard.notify.webhookUrl is set as the denial-capable sink (#354 / #310).`
            : `${prefix} no denial-capable notify sink (` +
              (webhook
                ? // The URL is there; the master switch is what is off. Saying
                  // "unset" here would send the operator to re-enter a URL.
                  `actionGuard.notify.webhookUrl is set but notify.enabled is not true, so the transport is off`
                : `actionGuard.notify.webhookUrl unset${notifyOn ? '' : ', notify.enabled is not true'}`) +
              `) — unattended denials stay in the audit log and session-guard index only. ` +
              `The #242 cron incidents were this shape.`) + plainArmed,
          ...(provenOff
            ? {}
            : {
                fix: armed
                  ? webhookFix
                  : signedUnknown
                    ? 'The signed Action Guard posture is unknown until config.json can be adopted: resolve the config ' +
                      'integrity row first. Do not enable Action Guard from this line.'
                    : pluginOffFix,
              }),
          // #878: armed is false whenever signedUnknown, so this row's fix is
          // the unknown one above; the report must print it, not a
          // "Guard is off" step matched from the notify wording.
          ...(signedUnknown ? { postureUnknown: true as const } : {}),
        });
      }

      // #143 residual: the broker block is the thing operators most often
      // believe is protecting them. Say what is actually true — present and
      // disabled is the default, and a disabled broker does nothing at all.
      // Neither state removes the need for a notify channel: the broker can
      // harden or hold, but the human path is still the notify path.
      // Broker reporting stays gated on armed, exactly as before this change —
      // un-gating the DENIAL SINK check is the scope; the broker block is not.
      // #815 B: one-tap approve. Silent unless `approveTap.enabled` is true;
      // then one WARN line when it cannot arm (same-UID secret and the rest,
      // in plain English), one INFO line when it can. Never FAIL, never
      // writes config.
      const tapRow = approveTapDoctorRow(merged.approveTap);
      if (tapRow) results.push({ label: `${label} one-tap approve`, ...tapRow });

      const brokerBlock = armed && isBlock(merged.broker) ? merged.broker : null;
      if (brokerBlock) {
        results.push(
          brokerBlock.enabled === true
            ? {
                label: `${label} broker`,
                status: 'info',
                message:
                  'approval broker is armed (`actionGuard.broker.enabled: true`) — it can harden a gate or hold it, ' +
                  'and only pre-clears reversible on-host actions; catastrophic is never brokered and an unavailable ' +
                  'or timed-out judge holds for a human. The human path is still the notify channel.',
              }
            : {
                label: `${label} broker`,
                status: 'info',
                message:
                  'approval broker is present but disabled (opt-in; `actionGuard.broker.enabled` is not true) — ' +
                  'no judge runs and no gate is brokered. Denials still need a notify channel to reach a human.',
                fix: 'Set `actionGuard.broker.enabled: true` to opt in — the broker never widens a gate, but it is off until you say so.',
              },
        );
      }
    }

    if (alias) {
      const conflicts = top
        ? Object.keys(alias).filter(
            (k) => k in top && JSON.stringify(top[k]) !== JSON.stringify(alias[k]),
          )
        : [];
      if (conflicts.length > 0) {
        results.push({
          label: `${label} config`,
          status: 'warn',
          message:
            `deprecated \`interceptor.actionGuard\` differs from \`actionGuard\` on: ${conflicts.join(', ')} — ` +
            `the top-level value wins on both surfaces (#209), the alias values are ignored`,
          fix: 'Run `shieldcortex doctor --fix-action-guard` to migrate the alias into the top-level block.',
        });
      } else {
        results.push({
          label: `${label} config`,
          status: 'warn',
          message:
            `config uses the deprecated \`interceptor.actionGuard\` alias — it still works (both surfaces honour it), ` +
            `but the single source of truth is the top-level \`actionGuard\` block (#209)`,
          fix: 'Run `shieldcortex doctor --fix-action-guard` to migrate.',
        });
      }
    }
  } catch {
    // Unreadable config resolves to defaults on both runtime surfaces — nothing to warn about here.
  }

  // 3. Policy lock (#501) and the integrity verdict (two rows, always).
  results.push(...policyLockRows());

  return results;
}

/**
 * The two rows #501 adds: what the OS-owned policy lock is, and what the
 * config's own integrity signature says.
 *
 * They are separate rows on purpose. They answer different questions and a
 * single "config security" row would let a green half hide a red one — the
 * exact shape of the 5.0.1 report where signed Enforce sat beside a disarmed
 * plugin and the summary read fine.
 */
export function policyLockRows(): CheckResult[] {
  const rows: CheckResult[] = [];
  const label = 'Action guard';

  // #647: inspected FIRST and without side effects — the accessor below may
  // adopt an unsigned file or self-heal a stale signature, and the row should
  // name what was on disk when doctor looked, not what the look turned it into.
  const integrity = inspectConfigIntegrity();
  const state = readPolicyLock({ audit: false, warn: false });
  const summary = describePolicyLock(state);
  // Signed leftover Enforce is not a live gate. Jarvis 5.0.6: HOSTS said
  // Guard off, the OpenClaw plugin was off, and this row still FAILed because
  // config.json said enabled:true. FAIL only when a live plane is actually
  // gating — otherwise operators panic-uninstall a healthy box.
  // #878: read-only, like every doctor read of the core config.
  const core = inspectActionGuardCoreConfig();
  const signedUnknown = core === 'unknown';
  const signedOn = !signedUnknown && core.enabled;
  const pluginLive = readOpenClawPluginGuardLive();
  const pluginOff = pluginPlaneDisarmed(pluginLive);
  const planes = readHostGatePlanes();
  // Unreadable roster is not proof of a live OpenClaw gate. Claude Code
  // PreToolUse wired + signed Enforce is a live gate even when the plugin
  // is observe-only (#536).
  const liveGating = claudePlaneEnforcing(planes)
    || (signedOn && pluginLive.readable && !pluginOff);

  switch (summary.status) {
    case 'locked':
      rows.push({
        label: `${label} policy lock`,
        status: 'pass',
        message: summary.headline,
      });
      break;
    case 'unverifiable':
      rows.push({
        label: `${label} policy lock`,
        status: 'fail',
        message:
          `${summary.headline}. A lock that exists but cannot be verified is indistinguishable from one the ` +
          'agent wrote for itself, so the guard is forced on and enforcing, auto-approve is empty, the broker ' +
          'is off and defence mode is strict.',
        fix: `${PROTECT_HINT} to rewrite the lock, or remove the file to run unlocked (and unprotected).`,
      });
      break;
    case 'absent':
      // FAIL only when a live plane is gating without a lock. Signed leftover
      // Enforce + plugin-off is the Jarvis 5.0.6 paste: HOSTS said Guard off,
      // doctor still FAILed and printed `$ protect` + exit 1. That looks like
      // a crash. Warn, no copy-paste protect, until something is actually on.
      //
      // #651 r2: this row is deliberately NOT downgraded to INFO. The signed
      // config read returns enabled:false for an unreadable or corrupt file as
      // well as a real "off", and signed-off does not prove the OpenClaw plane
      // is off (its plugin config can enable the guard). Neither is confirmed
      // absence, so the WARN stays until a reader can prove both.
      // #651 item 2: INFO only on positive proof that no plane is live (see
      // guardProvenOffEverywhere). The unreadable / corrupt / plugin-enabled /
      // roster-unreadable shapes the r2 note above names all fail that proof
      // and keep this WARN.
      const provenOff = !liveGating && !signedUnknown
        && guardProvenOffEverywhere(core, integrity, pluginLive, planes);
      rows.push({
        label: `${label} policy lock`,
        status: liveGating ? 'fail' : provenOff ? 'info' : 'warn',
        message:
          `${summary.headline}${liveGating
            ? (claudePlaneEnforcing(planes) && pluginOff
              ? ' — Action Guard is live on the Claude Code hook (OpenClaw plugin is not), but a one-line edit to config.json switches it off and nothing would notice'
              : ' — Action Guard is live, but a one-line edit to config.json switches it off and nothing would notice')
            : signedUnknown
              ? ' — the signed Action Guard posture is unknown (see the config integrity row), so doctor does not call it off.'
              : provenOff
                ? ' — Guard is off on this host (signed config reads off, the OpenClaw plugin plane is disarmed, no Claude Code hook is enforcing). A lock is optional. This is not unprotected.'
                : ' — Guard is off on this host. A lock is optional. This is not unprotected.'}`,
        ...(provenOff
          ? {}
          : {
              fix: liveGating
                ? `${PROTECT_HINT} to pin the security-critical keys to a root-owned file this user cannot write.`
                : signedUnknown
                  // #878: unknown is not off — do not say "while Guard is off".
                  ? 'Do not run protect from this warning. A root lock is optional; resolve the config integrity row first. Do not uninstall.'
                  : 'Do not run protect from this warning. A root lock is optional while Guard is off. Do not uninstall.',
            }),
        ...(!liveGating && signedUnknown ? { postureUnknown: true as const } : {}),
      });
      break;
    case 'unsupported':
      rows.push({
        label: `${label} policy lock`,
        status: 'warn',
        message: summary.headline,
        // No fix line: there is nothing to run. Offering one would imply this
        // is fixable locally, and inventing a boundary that does not exist is
        // worse than saying so.
      });
      break;
  }

  // The integrity signature, described for what it is. #647: the verdict is
  // inspected without side effects (above) and named outright. The old row read
  // a process flag that the next config write cleared — so a write that had
  // just re-signed a tampered file reported `pass`, and anything that was not
  // `tampered` (malformed, unreadable, unsigned) also read as a plain pass.
  const HMAC_NOTE =
    'Note this HMAC is a CORRUPTION detector, not tamper protection: its key lives beside the file it signs ' +
    'and under the same uid, so anything that can edit the config can re-sign it. The policy lock is the ' +
    'control that a same-user process cannot forge.';
  const integrityLabel = `${label} config integrity`;
  switch (integrity.verdict) {
    case 'tampered':
      rows.push({
        label: integrityLabel,
        status: 'fail',
        message:
          'verdict: tampered — config.json does not match its integrity signature (corruption, a torn write, or a ' +
          'hand edit). The strict fail-closed posture is in force (guard on + enforcing, no auto-approve, no ' +
          'reviewed-script pins, broker off, defence mode strict), and config writes are refused so the file, its ' +
          `pins and this verdict are preserved. ${HMAC_NOTE}`,
        fix:
          'Do not re-run `shieldcortex config --*` flags to clear this — they refuse on a tampered file. Review the ' +
          'file, then `shieldcortex config --resign` (a preview; writes nothing) and `--resign --confirm <sha256>`; ' +
          'or restore a backup whose signature still verifies. Then re-run doctor.',
      });
      break;
    case 'malformed':
    case 'unreadable':
      rows.push({
        label: integrityLabel,
        status: 'fail',
        message:
          `verdict: ${integrity.verdict} — config.json exists but ${integrity.verdict === 'malformed' ? 'is not a JSON object' : 'cannot be read'}. ` +
          `Settings fall back to defaults and config writes are refused so the file is not overwritten. ${HMAC_NOTE}`,
        fix: `Fix or restore ${integrity.path}, then re-run doctor.`,
      });
      break;
    case 'absent':
      rows.push({
        label: integrityLabel,
        status: 'pass',
        message: `verdict: absent — there is no config.json yet, so defaults apply and nothing needs verifying. ${HMAC_NOTE}`,
      });
      break;
    case 'unsigned':
      // #878: inspectConfigIntegrity says `unsigned` only when nothing
      // obstructs the adoption, so the sentence below is true when printed.
      rows.push({
        label: integrityLabel,
        status: 'pass',
        message:
          'verdict: unsigned — config.json carries no signature yet (pre-v4.32 format); the next read adopts it as ' +
          `trusted and the next write signs it. ${HMAC_NOTE}`,
      });
      break;
    case 'unverified': {
      // #878: an unsigned file the ordinary read will not adopt. Not a pass,
      // and no promise of adoption: its posture is unknown (or, where the
      // adoption fails outright, the strict posture the runtime then holds).
      const block = integrity.adoption ?? 'unknown';
      rows.push({
        label: integrityLabel,
        status: 'warn',
        message:
          `verdict: unverified — ${describeAdoptionBlock(block)}. The file's own Action Guard values are not ` +
          (block === 'fails'
            ? 'in force: the strict fail-closed posture is (guard on + enforcing, no auto-approve, broker off, defence mode strict). '
            : 'reported as in force: the signed posture is unknown, and the runtime holds the strict fail-closed posture. ') +
          `Nothing is adopted or signed while this lasts. ${HMAC_NOTE}`,
        fix: block === 'linked'
          ? 'Replace the config.json symlink with the file it points to; the next read then adopts it and the next ' +
            'write signs it. Then re-run doctor.'
          : block === 'fails'
            ? `Move the directory at ${path.join(path.dirname(integrity.path), '.integrity-key')} aside; the next read then ` +
              'mints a key and adopts the file. Then re-run doctor.'
            : 'Check that this user can write the config directory and that .integrity-key and .config-sig, if present, ' +
              'are regular files. Then re-run doctor.',
        // #878: 'fails' is the strict outlook (known); every other block is unknown.
        ...(block !== 'fails' ? { postureUnknown: true as const } : {}),
      });
      break;
    }
    case 'self-heal':
      rows.push({
        label: integrityLabel,
        status: 'pass',
        message:
          'verdict: self-heal — the embedded signature is stale but the legacy whole-file signature authenticates ' +
          (integrity.linked
            // #878: the read layer never rewrites through a link.
            ? 'these exact bytes, so its values are trusted; it is NOT re-signed while config.json is a symbolic link ' +
              `(nothing is written through one). ${HMAC_NOTE}`
            : `these exact bytes; it is re-signed on the next read. ${HMAC_NOTE}`),
      });
      break;
    case 'valid':
      rows.push({
        label: integrityLabel,
        status: 'pass',
        message:
          'verdict: valid — config.json matches its integrity signature (a corruption / accidental-edit check — the key is ' +
          'co-located and same-uid, so it is not tamper protection; the policy lock row above is).',
      });
      break;
  }

  return rows;
}

/**
 * `doctor --fix-action-guard` (#209): migrate the deprecated
 * `interceptor.actionGuard` alias into the top-level `actionGuard` block —
 * same merge the runtime surfaces apply (top-level wins per key, alias
 * gap-fills), so the written config is exactly what was already in effect.
 * Backs up config.json first and removes an emptied `interceptor` block.
 */
export function fixActionGuardConfig(): { changed: boolean; backupPath?: string; message: string } {
  const configPath = path.join(getConfigDir(), 'config.json');
  if (!fs.existsSync(configPath)) return { changed: false, message: 'no config file — nothing to migrate' };
  // #647: on a tampered file the migration write is refused, so refuse here,
  // BEFORE the backup copy — a "fix" that leaves a backup and changes nothing
  // is litter, and one that re-signed the file would launder the verdict.
  const integrity = inspectConfigIntegrity();
  if (integrity.verdict === 'tampered') {
    return {
      changed: false,
      message:
        'not migrating: config.json fails its integrity check (verdict: tampered), and a migration write would ' +
        're-sign it. Nothing was changed. Review it with `shieldcortex config --resign` first',
    };
  }
  // #878: a symlinked config.json is never written (the write would replace
  // the link), so refuse here, BEFORE the backup copy, for the same reason.
  if (fs.lstatSync(configPath).isSymbolicLink()) {
    return {
      changed: false,
      message:
        'not migrating: config.json is a symbolic link, and the migration write would replace the link with a ' +
        'regular file. Nothing was changed. Replace the link with the file it points to and retry',
    };
  }
  // #878: an unsigned file whose adoption is obstructed — the migration's own
  // read would fail to adopt it, AFTER the backup copy. Refuse first.
  if (integrity.verdict === 'unverified') {
    return {
      changed: false,
      message:
        `not migrating: ${describeAdoptionBlock(integrity.adoption ?? 'unknown')}, and the migration write needs it ` +
        'adopted first. Nothing was changed. See the config integrity row',
    };
  }
  // The explicit `--fix-action-guard` write path: the ordinary (adopting) read
  // is intended here, after every refusal above.
  const raw = readRawConfig();
  const isBlock = (v: unknown): v is Record<string, unknown> =>
    !!v && typeof v === 'object' && !Array.isArray(v);
  const alias = isBlock(raw?.interceptor) && isBlock(raw.interceptor.actionGuard)
    ? (raw.interceptor.actionGuard as Record<string, unknown>)
    : null;
  if (!alias) return { changed: false, message: 'no `interceptor.actionGuard` alias in config — nothing to migrate' };

  const backupPath = `${configPath}.bak-fix-209-${new Date().toISOString().replace(/[:.]/g, '-')}`;
  fs.copyFileSync(configPath, backupPath);

  // The write goes through cloud/config's guarded mutate path (#275): the
  // migrated file is re-signed with a fresh `_sig`. The previous bare
  // fs.writeFileSync here carried the stale signature through, so running the
  // fix ITSELF tripped the integrity check and forced strict mode.
  try {
    migrateInterceptorActionGuardAlias();
  } catch (err) {
    // #878: the file was inspected above, but it can still fail its integrity
    // check by the time the migration reads it again. Say that, not the
    // generic refusal: the migration wrote nothing to config.json, and the
    // backup holds the bytes as they were before.
    if (err instanceof ConfigIntegrityRefusal) {
      throw new Error(
        `not migrating: ${configPath} changed during the migration — it passed the integrity check when doctor ` +
        'inspected it, and failed it (verdict: tampered) when the migration read it again. config.json was not ' +
        `written. The copy taken before the change is at ${backupPath}. Review the file with ` +
        '`shieldcortex config --resign`',
      );
    }
    throw err;
  }
  return {
    changed: true,
    backupPath,
    message: `migrated interceptor.actionGuard into the top-level actionGuard block (backup: ${backupPath})`,
  };
}

// ── Check 8a-ter: enforce-when-ready readiness (#509) ─────
/**
 * Only speaks for the enforce-when-ready posture — off and watch-only are
 * already WARNed by checkActionGuard, and are deliberate choices (#516: no
 * FAIL for a deliberately-off guard). Under the posture:
 *   - ENFORCING (readiness conditions hold)     → pass
 *   - shadow, never enforced yet                → warn: not ready yet, and why
 *   - shadow AFTER having enforced (demoted)    → FAIL: the operator opted into
 *     enforcement and is not getting it — a violated contract they chose.
 * Readiness is recomputed from the audit evidence here, never read as a stored
 * boolean; the state file only contributes "was it enforcing before". Doctor
 * reports and never flips: nothing here promotes, demotes or writes state.
 *
 * #509 r7: readiness is PER SURFACE. The Claude Code hook and the OpenClaw
 * plugin each measure, promote and demote on their own calls, so each gets
 * its own rows (labels suffixed with the surface). The Hermes plugin does not
 * implement the gate; one info row says so plainly. `deps.summary` (tests)
 * checks one surface under the unsuffixed labels, as before.
 */
export async function checkActionGuardReadiness(
  deps: {
    summary?: () => import('./guard.js').ReadinessSummary;
    summaries?: () => import('./guard.js').ReadinessSummary[];
  } = {},
): Promise<CheckResult[]> {
  const label = 'Action guard readiness';
  if (deps.summary) {
    let summary: import('./guard.js').ReadinessSummary;
    try {
      summary = deps.summary();
    } catch (err) {
      return [{ label, status: 'warn', message: `could not compute readiness (${(err as Error).message})` }];
    }
    return readinessRowsForSurface(summary, '');
  }
  if (!deps.summaries) {
    // Cheap pre-check: no gate configured → no audit read at all. Read-only
    // (#878), like every other doctor read of the core config.
    const core = inspectActionGuardCoreConfig();
    if (core === 'unknown') {
      return [{
        label,
        status: 'info',
        message:
          'not evaluated: the signed Action Guard posture is unknown (config.json has no signature it can adopt; ' +
          'see the config integrity row)',
        postureUnknown: true,
      }];
    }
    if (!core.enabled || !core.enforce || !core.readinessGate) return [];
  }
  let summaries: import('./guard.js').ReadinessSummary[];
  try {
    summaries = deps.summaries
      ? deps.summaries()
      : (await import('./guard.js')).buildReadinessSummaries({ readOnly: true });
  } catch (err) {
    return [{ label, status: 'warn', message: `could not compute readiness (${(err as Error).message})` }];
  }
  const rows: CheckResult[] = [];
  for (const s of summaries) rows.push(...await readinessRowsForSurface(s, ` (${s.surface})`));
  if (summaries.some((s) => s.posture === 'enforce-when-ready')) {
    rows.push({
      label: `${label} (Hermes plugin)`,
      status: 'info',
      message: 'the Hermes plugin does not implement the enforce-when-ready gate: it ignores it and enforces immediately',
    });
  }
  return rows;
}

async function readinessRowsForSurface(
  summary: import('./guard.js').ReadinessSummary,
  suffix: string,
): Promise<CheckResult[]> {
  const label = `Action guard readiness${suffix}`;
  const journalFile = summary.journalPath ?? '~/.shieldcortex/approvals/guard-readiness-transitions.jsonl';
  // r8 (SF3): remediation in the words of the surface this row is about —
  // its own journal writer, and the test-approval that earns ITS evidence.
  const readinessMod = await import('../defence/iron-dome/guard-readiness.js');
  const actor = readinessMod.READINESS_ADAPTER_ACTORS[summary.adapter] ?? 'the Claude Code hook';
  const Actor = `${actor[0]!.toUpperCase()}${actor.slice(1)}`;
  const testApproval = readinessMod.testApprovalCommand(summary.adapter);
  if (summary.posture !== 'enforce-when-ready') {
    if (summary.lockOverrides) {
      return [{ label, status: 'info', message: 'readiness gate is configured but a policy lock pins enforcement — the gate is ignored and the guard enforces' }];
    }
    return [];
  }
  // r8 (SF4): a surface that has never run gated here — no OpenClaw on this
  // host, or an install that chose the posture before OpenClaw was gated — is
  // not a violated contract. Info, not FAIL; any trace of it having run keeps
  // the loud unknown-record path below.
  if (summary.notInUse) {
    const { notInUseText } = await import('./guard.js');
    return [{ label, status: 'info', message: `enforce when ready: not in use on this host — ${notInUseText(summary.adapter)}` }];
  }
  const { intervention, reachability, effectiveness } = summary.report;
  const { describeEvidenceCarry, describeNotCounted } = await import('./guard.js');
  const notCounted = describeNotCounted(summary.report);
  const pct = (r: number | null) => (r === null ? 'n/a' : `${(r * 100).toFixed(1)}%`);
  const bars =
    `readiness proxies: operational intervention rate ${pct(intervention.rate)} (${intervention.stops}/${intervention.total}, need ≤ 2% over ≥ 500 calls / 7 days); ` +
    `approval reachability ${pct(reachability.rate)} (${reachability.reached}/${reachability.resolved}, need ≥ 98% over ≥ 20) via ` +
    `${reachability.channel.configured ? reachability.channel.kind : 'no channel'}; last round-trip ${reachability.lastRoundTripAt ?? 'never'}; ` +
    `effectiveness evidence ${effectiveness.evidence ? 'reviewed' : 'required, none reviewed'}; ` +
    // #719: evidence is keyed on the policy hash — say what carried over.
    `evidence: ${intervention.fresh.total} call(s) fresh since this policy, ${intervention.carried.total} carried from compatible prior policy` +
    describeEvidenceCarry(summary.report).map((n) => `; ${n}`).join('') +
    (notCounted ? `; not counted: ${notCounted}` : '');
  const missing = summary.report.missing.length > 0 ? ` Missing: ${summary.report.missing.join('; ')}.` : '';
  // #509 r5: the promotion notice is the detection control for a forged
  // journal, so doctor names the newest promotion the journal records for the
  // operator to hold against the notices they received. One that was never
  // announced is a warning of its own.
  const promotion = summary.lastPromotion;
  const promotionRows: CheckResult[] = promotion
    ? [{
      label: `Action guard last promotion${suffix}`,
      status: promotion.notice === 'delivered' ? 'info' : 'warn',
      message: `last promotion to enforcing: ${(await import('./guard.js')).describePromotionNotice(promotion, summary.adapter)}`,
      ...(promotion.notice === 'delivered'
        ? {}
        : promotion.notice === 'failed'
          ? { fix: `${Actor} tried to announce this promotion and the notice channel did not accept it. Check the channel (\`${testApproval}\`).` }
          : {
            fix: `No notice attempt is recorded for this promotion, and ${actor} records one with every promotion it makes. If you do not recognise it, ${journalFile} may have been written by something other than ${actor} — run \`shieldcortex guard readiness\` and inspect it.`,
          }),
    }]
    : [];
  // A recent tamper signal (a readiness cache that disagreed with the durable
  // transition record) is reported alongside whatever the mode row says.
  const tamper: CheckResult[] = summary.recentTamper
    ? [{
      label: `Action guard readiness tamper${suffix}`,
      status: 'warn',
      message: `readiness tamper signal at ${summary.recentTamper.ts}: ${summary.recentTamper.reason ?? 'the readiness cache disagreed with the transition record'}`,
      fix: `Something other than ${actor} wrote the readiness cache or transition record under ~/.shieldcortex/approvals. Find out what; ${actor} recomputed from evidence and did not trust it.`,
    }]
    : [];
  // #509 r6 (S1): the newest mode entry is an init/recover → shadow after a
  // promotion with no demotion between. The hook never leaves enforcing that
  // way, so this is a forged demotion that kept the real promotion in place —
  // a FAIL, not "not ready yet".
  const forged = readinessMod.unexplainedDemotion(summary.record);
  if (forged) {
    return [{
      label,
      status: 'fail',
      message:
        `enforce when ready: UNEXPLAINED DEMOTION — the transition journal's newest entry is ${forged.event} → shadow at ${forged.ts}, ` +
        `after a promotion to enforcing${promotion ? ` (${promotion.promotedAt})` : ''} with no demotion between (current mode: ${summary.mode}). ${bars}.${missing}`,
      fix:
        `${Actor} only leaves enforcing through a recorded, announced demotion, so something other than ${actor} wrote ` +
        `${journalFile}. Find out what. ${Actor} does not trust the entry: it keeps ` +
        'enforcing while the evidence holds and otherwise demotes with the full protocol; the FAIL clears once it has re-recorded the mode.',
    }, ...tamper, ...promotionRows];
  }
  if (summary.recordUnknown) {
    return [{
      label,
      status: 'fail',
      message:
        `enforce when ready: transition record ${summary.record.status === 'ok' ? 'empty' : summary.record.status} — ` +
        `the last mode is unknown and is treated as potentially DEMOTED (current mode: ${summary.mode}). ${bars}.${missing}`,
      fix:
        `The record at ${journalFile} was removed or damaged. Find out what did it. ` +
        `${Actor} records the unknown state as a demotion on its next call; the FAIL clears on the next promotion.`,
    }, ...tamper, ...promotionRows];
  }
  if (summary.mode === 'enforcing') {
    return [{ label, status: 'pass', message: `enforce when ready: ENFORCING — ${bars}` }, ...tamper, ...promotionRows];
  }
  if (summary.demoted) {
    return [...tamper, ...promotionRows, {
      label,
      status: 'fail',
      message:
        `enforce when ready: DEMOTED to shadow — dangerous ops are logged but NOT stopped. ` +
        `${summary.state?.lastDemotionReason ? `Reason: ${summary.state.lastDemotionReason}. ` : ''}${bars}.${missing}`,
      fix:
        'You chose enforcement and are not getting it. Run `shieldcortex guard readiness` for the evidence. ' +
        `Fix what is missing (channel, round-trips via \`${testApproval}\`); if the would-stops look ` +
        'forged, inspect ~/.shieldcortex/audit. Do not switch to plain enforce or off from this row without deciding to.',
    }];
  }
  return [{
    label,
    status: 'warn',
    message: `enforce when ready: SHADOW (not ready yet) — dangerous ops are logged, not stopped. ${bars}.${missing}`,
    fix: 'Nothing is broken: the guard enforces automatically once all three readiness conditions hold. Progress: `shieldcortex guard readiness`.',
  }, ...tamper, ...promotionRows];
}

// ── Check 8a-bis: Cron denial honesty (#375) ──────────────
/**
 * A guard denial inside a scheduled turn does not fail the turn: OpenClaw
 * records `last_run_status: ok` and the operator sees green while the job has
 * done nothing. Two crons on Edith were dead 2+ weeks with green status.
 *
 * We cannot rewrite OpenClaw's status, so this check says the quiet part out
 * loud — and it is deliberately harder to satisfy than most:
 *
 *   - It WARNs when denials landed inside runs that reported ok.
 *   - It WARNs when it could not look (denial log unreadable, the store's
 *     run table — `cron_run_logs` gen1 / `cron_run_receipts` gen2 —
 *     missing/unreadable). Never `info`, never a pass with a zeroed count: a
 *     "0 silent denials" derived from a table we could not read is the same
 *     green lie in different handwriting.
 *   - It passes only when the sources were readable and nothing was denied.
 *
 * It is never auto-fixed. The remedy is a human reviewing a script and pinning
 * it, which is the one thing `--fix` must not do on anyone's behalf.
 */
export interface CronDenialCheckDeps {
  home?: string;
  openclawDbPath?: string;
  denialsPath?: string;
  now?: number;
  /** Test seam — production uses the real correlation. */
  correlate?: (opts: CorrelateCronDenialsOptions) => CronDenialReport;
}

export const CRON_DENIALS_LABEL = 'Cron denials';

export async function checkCronDenials(deps: CronDenialCheckDeps = {}): Promise<CheckResult> {
  const label = CRON_DENIALS_LABEL;
  let report: CronDenialReport;
  try {
    const correlate = deps.correlate ?? correlateCronDenials;
    report = correlate({
      ...(deps.home ? { home: deps.home } : {}),
      ...(deps.openclawDbPath ? { openclawDbPath: deps.openclawDbPath } : {}),
      ...(deps.denialsPath ? { denialsPath: deps.denialsPath } : {}),
      ...(typeof deps.now === 'number' ? { now: deps.now } : {}),
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    // A correlation that crashed is still a correlation that did not happen.
    return { label, status: 'warn', message: `could not correlate cron denials — ${msg}` };
  }

  const days = Math.max(1, Math.round(report.windowMs / 86_400_000));

  if (report.cannotCorrelate) {
    const seen =
      report.attributedCount > 0
        ? ` — ${report.attributedCount} denial(s) are attributed to scheduled jobs and their run status is unknown`
        : '';
    return {
      label,
      status: 'warn',
      message: `could not correlate cron denials (${report.cannotCorrelate})${seen}`,
    };
  }

  const silentJobs = report.jobs.filter((j) => j.silentCount > 0);
  if (silentJobs.length > 0) {
    // Job names and counts only. No denial surface, no command body — the
    // #284 redaction contract holds on every new surface.
    const perJob = silentJobs
      .map(
        (j) =>
          `${j.name}: ${j.silentCount} of ${j.denialCount} denial(s) inside runs reported ok` +
          (j.enabled ? '' : ' (job disabled)'),
      )
      .join('; ');
    const paths: string[] = [];
    for (const j of silentJobs) for (const p of j.pinnablePaths) if (!paths.includes(p)) paths.push(p);
    const fix =
      paths.length > 0
        ? `Review each script, then pin it: ${paths.map((p) => `\`shieldcortex allowlist add ${p}\``).join(' ')}`
        : 'Open these jobs and check what the guard refused — no script path was discoverable from the job definition.';
    return {
      label,
      status: 'warn',
      message:
        `${silentJobs.length} scheduled job(s) had guard denials in the last ${days} days ` +
        `while their runs reported ok — ${perJob}`,
      fix,
    };
  }

  if (report.unconfirmedCount > 0) {
    return {
      label,
      status: 'warn',
      message:
        `${report.unconfirmedCount} denial(s) could not be matched to a run row ` +
        `(attributed to a scheduled job, no exact session match in the last ${days} days)`,
    };
  }

  const notes: string[] = [];
  if (report.unattributedCount > 0) notes.push(`${report.unattributedCount} not from a scheduled job`);
  if (report.undatedCount > 0) notes.push(`${report.undatedCount} undated row(s) skipped`);
  return {
    label,
    status: 'pass',
    message:
      `no guard denials landed inside scheduled runs in the last ${days} days` +
      (notes.length > 0 ? ` (${notes.join(', ')})` : ''),
  };
}

// ── Check 8b: Claude Code enforcement floor ───────────────
/**
 * The Action Guard's Claude Code surface is only as strong as the harness that
 * honours its verdicts, and that harness is versioned independently of us.
 *
 * On 2026-07-30 a box running Claude Code 2.1.76 was found discarding hook
 * `"ask"` decisions under `bypassPermissions` and executing the command — the
 * audit log recorded the guard firing, the command ran anyway, and this went
 * unnoticed because nobody tracked the harness version. See
 * `claude-code-version.ts` for the mechanism and how the floor was set.
 *
 * A below-floor build is a `fail`, not a warning: on that box the guard's
 * dangerous tier is decorative, and the operator has no other signal that it is.
 */
/**
 * #916: agent configuration watch status. Never a failure: it shows whether the
 * watch is on, when it last detected an unexpected change, and warns when a
 * detected change is still undelivered or a watched file cannot be read/parsed.
 */
export async function checkAgentConfigWatch(home?: string): Promise<CheckResult> {
  const label = 'Agent config watch';
  const { agentConfigWatchEnabled, agentConfigWatchHome, loadAgentConfigStateChecked } = await import('../audit/agent-config-watch.js');
  home ??= agentConfigWatchHome();
  let config: unknown = {};
  try { config = JSON.parse(fs.readFileSync(path.join(home, '.shieldcortex', 'config.json'), 'utf-8')); } catch { /* defaults */ }
  if (!agentConfigWatchEnabled(config)) return { label, status: 'info', message: 'off (sessionStart.agentConfigWatch is false)' };
  const { state, integrity } = loadAgentConfigStateChecked(home);
  // #928: a baseline that fails its signature check is never trusted; the next
  // session start alerts and re-baselines. Same-user tampering is detectable
  // here, not preventable (the key is readable by the same user).
  if (integrity === 'untrusted') return { label, status: 'warn', message: 'on; the stored baseline failed its integrity check (modified outside ShieldCortex); the next session start alerts and re-baselines — review your agent config files' };
  if (!state.initialised) return { label, status: 'info', message: 'on; no baseline yet (recorded silently at the next session start)' };
  // Detection and delivery are tracked separately: a change whose notification
  // or audit row failed is still "detected", and shown as pending.
  const detectedAt = state.lastDetectedAt ?? state.lastChangeAt;
  const parts = [`on; watching ${Object.keys(state.files).length} config file(s)`];
  parts.push(detectedAt ? `last unexpected change detected ${detectedAt}` : 'no unexpected change detected');
  if (state.lastChangeAt && state.lastChangeAt !== detectedAt) parts.push(`last reported ${state.lastChangeAt}`);
  const pending = typeof state.pendingChanges === 'number' ? state.pendingChanges : 0;
  if (pending > 0) parts.push(`${pending} detected change(s) not yet reported; retried at the next session start`);
  const unhealthy = Object.keys(state.fileErrors ?? {}).length;
  if (unhealthy > 0) parts.push(`${unhealthy} watched file(s) could not be read or parsed (see the audit log)`);
  return { label, status: pending > 0 || unhealthy > 0 ? 'warn' : 'pass', message: parts.join('; ') };
}

export async function checkClaudeCodeVersion(
  deps: DetectClaudeCodeDeps = {},
): Promise<CheckResult> {
  const label = 'Claude Code version';

  const install = Object.keys(deps).length === 0 ? detectedClaudeCode() : detectClaudeCode(deps);
  if (!install) {
    return { label, status: 'info', message: 'skipped (Claude Code not detected on PATH)' };
  }

  const where = `${install.channel} channel`;

  if (!install.version) {
    return {
      label,
      status: 'warn',
      message:
        `could not read a version from \`${install.binPath} --version\` ` +
        `(${install.error ?? `output: ${install.rawVersion ?? 'empty'}`}) — ` +
        `cannot confirm this build honours the guard's approval verdicts ` +
        `(floor ${CLAUDE_CODE_ENFORCEMENT_FLOOR})`,
      fix: `Run \`claude --version\` by hand; if it is below ${CLAUDE_CODE_ENFORCEMENT_FLOOR}, upgrade with \`${upgradeCommandFor(install.channel)}\`.`,
    };
  }

  if (semver.lt(install.version, CLAUDE_CODE_ENFORCEMENT_FLOOR)) {
    return {
      label,
      status: 'fail',
      message:
        `${install.version} (${where}) is below the enforcement floor ${CLAUDE_CODE_ENFORCEMENT_FLOOR} — ` +
        `builds this old discard the Action Guard's approval verdicts in promptless modes ` +
        `(e.g. \`--permission-mode bypassPermissions\`) and run the command anyway. ` +
        `The audit log will show the guard firing while nothing was actually stopped.`,
      fix: `Upgrade Claude Code: \`${upgradeCommandFor(install.channel)}\`. Sessions already running keep the old build in memory until they cycle.`,
    };
  }

  return {
    label,
    status: 'pass',
    message: `${install.version} (${where}) — at or above the ${CLAUDE_CODE_ENFORCEMENT_FLOOR} enforcement floor` +
      (semver.lt(install.version, CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR)
        ? `; below ${CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR}, so it does not apply a hook's onFailure (see Hook fail-closed)`
        : ''),
  };
}

/** Read a package's `version` field; returns null on any failure. */
function readPkgVersion(pkgJson: string): string | null {
  try {
    const v = (JSON.parse(fs.readFileSync(pkgJson, 'utf-8')) as { version?: unknown }).version;
    return typeof v === 'string' ? v : null;
  } catch {
    return null;
  }
}

/**
 * Read a package's `peerDependencies.shieldcortex` semver range; returns null
 * if the package.json is unreadable, missing the field, or the value is not a
 * valid semver range. Callers fall back to strict equality when null.
 */
function readShieldcortexPeerRange(pkgJson: string): string | null {
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgJson, 'utf-8')) as {
      peerDependencies?: { shieldcortex?: unknown };
    };
    const range = pkg.peerDependencies?.shieldcortex;
    return typeof range === 'string' && semver.validRange(range) ? range : null;
  } catch {
    return null;
  }
}

// ── Check 9: Auto-memory sampling rate (#44) ──────────────
/**
 * Reports the resolved `autoMemory.stopHookSamplingTurns` and salience-bypass
 * setting. Defaults dropped 10 → 5 (and salience bypass added) in v4.14.0;
 * warn if a user pinned a sparser cadence likely to under-feed LTM.
 *
 * Reads the config file directly rather than importing the .mjs helper so
 * doctor doesn't depend on path layout between dist/ and scripts/.
 */
export async function checkAutoMemorySampling(): Promise<CheckResult> {
  try {
    const configPath = path.join(getShieldCortexDir(), 'config.json');
    let raw: { autoMemory?: { stopHookSamplingTurns?: number; stopHookSalienceBypass?: boolean } } = {};
    if (fs.existsSync(configPath)) {
      try {
        raw = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
      } catch {
        /* fall through to defaults */
      }
    }
    const overrides = raw.autoMemory ?? {};
    const sampling =
      typeof overrides.stopHookSamplingTurns === 'number' &&
      Number.isFinite(overrides.stopHookSamplingTurns) &&
      overrides.stopHookSamplingTurns > 0
        ? Math.floor(overrides.stopHookSamplingTurns)
        : 5; // default in auto-memory-config.mjs as of v4.14.0
    const bypassEnabled =
      typeof overrides.stopHookSalienceBypass === 'boolean' ? overrides.stopHookSalienceBypass : true;
    const bypass = bypassEnabled ? 'on' : 'off';
    if (sampling <= 5) {
      return {
        label: 'Auto-memory sampling',
        status: 'pass',
        message: `every ${sampling} turn(s), salience-bypass ${bypass}`,
      };
    }
    return {
      label: 'Auto-memory sampling',
      status: 'warn',
      message: `every ${sampling} turn(s), salience-bypass ${bypass} — sparser than recommended`,
      fix: 'Run `shieldcortex config --auto-memory-sampling 5` — the CLI writes a signed config; hand-editing config.json invalidates its integrity signature.',
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Auto-memory sampling', status: 'info', message: `check skipped — ${msg}` };
  }
}

// ── Check 9b: Memory-capture dist completeness (#137) ─────
/**
 * `scripts/lib/save-memory.mjs` (the single write path for the session-end,
 * pre-compact and stop hooks) routes every captured memory through
 * `loadDefenceModules()`, which dynamically imports three dist/ modules. If
 * ANY of them is missing — a stale checkout, an interrupted install, a
 * partial rebuild — `loadDefenceModules()` returns null, the hook writes a
 * synthetic `defence_audit` row and a stderr line, and returns NORMALLY.
 * Fail-closed there is correct: an unscanned memory must never be stored.
 * This check does not touch that decision. What it fixes is that nothing
 * used to surface the state — hook stderr is usually discarded, and the
 * fallback audit row is otherwise invisible — so EVERY captured memory was
 * silently dropped for as long as the condition held, and the only sign was
 * a user noticing amnesia weeks later (#137).
 *
 * Mirrors loadDefenceModules()'s own resolution EXACTLY: same three files,
 * same distRoot (package root + 'dist' — save-memory.mjs computes this two
 * directories up from scripts/lib/, which is the same package root
 * resolveSelfInstallDir() returns for doctor's own dist/cli/doctor.js).
 */
const MEMORY_CAPTURE_REQUIRED_MODULES: Array<{ rel: string; symbol: string }> = [
  { rel: path.join('defence', 'pipeline.js'), symbol: 'runDefencePipeline' },
  { rel: path.join('database', 'init.js'), symbol: 'initDatabase' },
  { rel: path.join('defence', 'disposition.js'), symbol: 'resolveDisposition' },
];

const MEMORY_CAPTURE_FIX =
  'Run `npm run build:ts` (dev checkout), or on an installed box reinstall + repair: ' +
  '`npm i -g shieldcortex@latest && shieldcortex repair`.';

/**
 * Pure helper for the dist-completeness half. Exported so tests can point it
 * at any temp "package root" instead of the real install.
 */
export async function runMemoryCaptureDistCheck(pkgRoot: string): Promise<CheckResult> {
  const label = 'Memory capture: dist build';
  const distRoot = path.join(pkgRoot, 'dist');

  const missingFiles = MEMORY_CAPTURE_REQUIRED_MODULES.filter(
    (m) => !fs.existsSync(path.join(distRoot, m.rel)),
  );
  if (missingFiles.length > 0) {
    return {
      label,
      status: 'fail',
      message:
        `dist build is missing ${missingFiles.map((m) => m.rel).join(', ')} — the memory-capture ` +
        `hooks (session-end, pre-compact, stop) fail CLOSED on this and silently drop every ` +
        `captured memory while it holds.`,
      fix: MEMORY_CAPTURE_FIX,
    };
  }

  const brokenExports: string[] = [];
  for (const m of MEMORY_CAPTURE_REQUIRED_MODULES) {
    try {
      const mod = await import(pathToFileURL(path.join(distRoot, m.rel)).href);
      if (typeof (mod as Record<string, unknown>)[m.symbol] !== 'function') {
        brokenExports.push(`${m.rel} is missing export ${m.symbol}`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      brokenExports.push(`${m.rel} failed to import — ${msg}`);
    }
  }

  if (brokenExports.length > 0) {
    return {
      label,
      status: 'fail',
      message: `dist build present but partial/corrupt — ${brokenExports.join('; ')} — memory capture is silently dropping every write.`,
      fix: MEMORY_CAPTURE_FIX,
    };
  }

  return {
    label,
    status: 'pass',
    message: 'defence pipeline modules present (pipeline.js, database/init.js, disposition.js)',
  };
}

/**
 * Pure helper for the "did this already happen" half. Exported so tests can
 * drive it against a temp database. Looks for the synthetic `defence_audit`
 * rows `writeFallbackAudit()` writes when the pipeline is unavailable — these
 * are the only trace a drop leaves. A hit here means real memories were lost
 * even if the dist build has SINCE been fixed (the drops already happened and
 * cannot be recovered — the content was never stored anywhere).
 */
export function runMemoryCaptureDropsCheck(dbPath: string): CheckResult {
  const label = 'Memory capture: recent drops';
  const prerequisite = databasePrerequisite(label, dbPath);
  if (prerequisite) return prerequisite;

  try {
    const Database = require('better-sqlite3');
    const db = new Database(dbPath, { readonly: true });
    try {
      // 24h window: long enough to catch a stale dist build that has been
      // silently dropping captures since the last session, short enough that
      // a FAIL here means "look at this host now" rather than raking up
      // ancient, already-actioned history.
      const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
      const row = db.prepare(
        `SELECT COUNT(*) as count, MAX(timestamp) as latest FROM defence_audit
           WHERE reason LIKE 'defence_pipeline_unavailable%' AND timestamp >= ?`,
      ).get(since) as { count: number; latest: string | null };

      if (row.count > 0) {
        return {
          label,
          status: 'fail',
          message:
            `${row.count} memory capture(s) were DROPPED in the last 24h because the defence ` +
            `pipeline was unavailable at write time (most recent: ${row.latest}). Fail-closed is ` +
            `correct — nothing unscanned was stored — but the content itself is gone.`,
          fix: `${MEMORY_CAPTURE_FIX} Historical drops cannot be recovered; check the "Memory capture: dist build" line above for whether the underlying cause is still live.`,
        };
      }
      return { label, status: 'pass', message: 'no defence_pipeline_unavailable drops in the last 24h' };
    } finally {
      db.close();
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'warn', message: `check failed — ${msg}` };
  }
}


// ── Memory plane: empty-brain / green-wash (Memory SOTA A-min) ──
/**
 * Bound host with auto-memory and/or proactive recall on must not sit on an
 * empty or junk-only store while other activity proves the product is in use.
 * Default window: 7 days (freeze nit).
 */
export async function checkMemoryPlaneEmptyBrain(): Promise<CheckResult> {
  const label = 'Memory plane (empty-brain)';
  const dbPath = getDbPath();
  if (!fs.existsSync(dbPath)) {
    return { label, status: 'info', message: 'no database yet' };
  }

  let openclawAuto = false;
  let proactive = false;
  let injectMode = 'off';
  let injectConfigured = false;
  let nativeContract: string | null = null;
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(getShieldCortexDir(), 'config.json'), 'utf-8')) as Record<string, unknown>;
    openclawAuto = raw.openclawAutoMemory === true;
    proactive = raw.proactiveRecall === true;
    const mem = (raw.memory && typeof raw.memory === 'object') ? raw.memory as Record<string, unknown> : {};
    const inject = (mem.inject && typeof mem.inject === 'object') ? mem.inject as Record<string, unknown> : {};
    injectConfigured = Object.keys(inject).length > 0 || raw.memoryInjectMode != null || raw.memoryNativeInjectContract != null;
    if (typeof inject.mode === 'string') injectMode = inject.mode;
    else if (typeof raw.memoryInjectMode === 'string') injectMode = raw.memoryInjectMode as string;
    else if (injectConfigured) injectMode = 'start';
    const nc = inject.nativeContract ?? raw.memoryNativeInjectContract ?? mem.nativeInjectContract;
    // #381 review: only the two values the runtime accepts count as "set".
    // A junk string (or the rejected coexist_dedup) previously PASSED doctor
    // and then failed at runtime — doctor must not be more lenient than the
    // code it vouches for.
    nativeContract = typeof nc === 'string' && (nc === 'sc_only' || nc === 'disable_native_inject') ? nc : null;
  } catch { /* defaults */ }

  const bound = openclawAuto || proactive || injectMode === 'start' || injectMode === 'both';
  if (!bound) {
    return { label, status: 'info', message: 'auto-memory / proactive recall off — empty store is expected' };
  }

  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const Database = (await import('better-sqlite3')).default;
  let db: InstanceType<typeof Database> | null = null;
  try {
    db = new Database(dbPath, { readonly: true, timeout: 3000, fileMustExist: true });
    const countOf = (sql: string, params: unknown[] = []): number => {
      const row = db!.prepare(sql).get(...params) as { c?: number } | undefined;
      return Number(row?.c ?? 0);
    };
    const admitted = countOf(
      `SELECT COUNT(*) AS c FROM memories
       WHERE COALESCE(status, 'active') NOT IN ('archived', 'suppressed')
         AND ${sharedSensitivitySqlPredicate()}`,
    );
    const total = countOf(`SELECT COUNT(*) AS c FROM memories`);
    let sessionEvents = 0;
    let hookInvocations = 0;
    try {
      sessionEvents = countOf(
        `SELECT COUNT(*) AS c FROM session_events WHERE created_at >= datetime('now', '-7 days')`,
      );
    } catch { /* table may not exist on ancient DBs */ }
    try {
      hookInvocations = countOf(
        `SELECT COUNT(*) AS c FROM hook_invocations WHERE invoked_at >= datetime('now', '-7 days')`,
      );
    } catch { /* optional */ }
    const activity = sessionEvents + hookInvocations;

    if (injectConfigured && injectMode !== 'off' && !nativeContract) {
      return {
        label,
        status: 'fail',
        message: `memory.inject mode=${injectMode} without nativeContract (need sc_only or disable_native_inject)`,
        fix: 'Run `shieldcortex config --memory-inject-contract sc_only` (or `disable_native_inject`) — the CLI writes a signed config; hand-editing config.json invalidates its integrity signature.',
      };
    }

    if (admitted === 0 && activity > 0) {
      return {
        label,
        status: 'fail',
        message: `0 admitted memories with activity in 7d (session_events=${sessionEvents}, hooks=${hookInvocations}, total_rows=${total})`,
        fix: 'Capture path is not filling the store — see docs/design/2026-08-17-memory-sota-empty-brain-rca.md; enable session capture / remember, or turn openclawAutoMemory off until fixed',
      };
    }
    if (admitted === 0 && activity === 0) {
      return {
        label,
        status: 'warn',
        message: '0 memories and no recent activity — plane idle',
      };
    }
    if (total > 0 && admitted === 0) {
      return {
        label,
        status: 'fail',
        message: `green-wash: ${total} row(s) but 0 admitted (quarantine/RESTRICTED/junk only)`,
        fix: 'Review quarantine and sensitivity; admitted durable facts required for a healthy plane',
      };
    }
    return {
      label,
      status: 'pass',
      message: `${admitted} admitted memories (7d activity=${activity})`,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'warn', message: `check failed — ${msg}` };
  } finally {
    try { db?.close(); } catch { /* ignore */ }
  }
}


// ── Memory plane: dual-plane drift + host contract (Track A / #348) ──

const MEMORY_PLANE_LEGAL = new Set(['dual_legacy', 'import_only', 'sc_canonical']);

export function readMemoryPlaneFromConfig(raw: Record<string, unknown>): {
  plane: string;
  planeSetAt: string | null;
  illegal: boolean;
  injectMode: string;
  /** False when the raw mode is junk the runtime would fail-open to `start` (#393 SOL H5). */
  injectModeLegal: boolean;
  /** False when no mode was written and the emitter default (`start`) applies. */
  injectModeExplicit: boolean;
  nativeContract: string | null;
  openclawAuto: boolean;
  injectConfigured: boolean;
  /** Raw `memory.hostContract.posture` — kept raw so junk fails instead of vanishing. */
  posture: string | null;
  /** Printable description of a present non-string posture (#393 SOL r3 nit). */
  postureIllegal?: string;
  /** Operator-declared bound runtimes. Intent only: adds scrutiny, never proof. */
  declaredRuntimes: HostRuntimeId[];
  /** Unsupported runtimes entries (or a non-array key) — junk fails, never filters (#393 SOL r2 nit). */
  declaredRuntimesIllegal: string[];
} {
  const mem = (raw.memory && typeof raw.memory === 'object' && !Array.isArray(raw.memory))
    ? raw.memory as Record<string, unknown>
    : {};
  const inject = (mem.inject && typeof mem.inject === 'object' && !Array.isArray(mem.inject))
    ? mem.inject as Record<string, unknown>
    : {};
  const pRaw = mem.plane ?? raw.memoryPlane;
  let plane = 'dual_legacy';
  let illegal = false;
  if (pRaw == null || pRaw === '') {
    plane = 'dual_legacy';
  } else if (typeof pRaw === 'string' && MEMORY_PLANE_LEGAL.has(pRaw)) {
    plane = pRaw;
  } else {
    illegal = true;
    plane = String(pRaw);
  }
  const planeSetAt = typeof mem.planeSetAt === 'string' ? mem.planeSetAt : null;
  // #393 SOL H5: mode semantics mirror the runtime emitter
  // (scripts/lib/inject-pack.mjs readInjectConfig) — same key precedence, same
  // normalization — except junk is surfaced as illegal instead of silently
  // kept ('bogus' used to dodge the start-bus delivery requirement while the
  // runtime injected).
  const rawMode = inject.mode != null
    ? inject.mode
    : (raw.memoryInjectMode != null ? raw.memoryInjectMode : undefined);
  const modeReading = readInjectModeStrict(rawMode);
  const injectConfigured = Object.keys(inject).length > 0
    || raw.memoryInjectMode != null
    || raw.memoryNativeInjectContract != null
    // The emitter also reads a contract from memory.nativeInjectContract — a
    // contract alone puts the default-start pack on the bus, so it counts as
    // configured (the old reading called this state "inject off").
    || mem.nativeInjectContract != null;
  const injectMode = modeReading.legal ? (modeReading.mode as string) : modeReading.raw;
  const nc = inject.nativeContract ?? raw.memoryNativeInjectContract ?? mem.nativeInjectContract;
  const nativeContract = typeof nc === 'string'
    && (nc === 'sc_only' || nc === 'disable_native_inject')
    ? nc
    : null;
  const hostContract = (mem.hostContract && typeof mem.hostContract === 'object' && !Array.isArray(mem.hostContract))
    ? mem.hostContract as Record<string, unknown>
    : {};
  // #393 SOL r3 nit: a present non-string posture must FAIL as illegal, like
  // junk runtime declarations — String() coercion is banned here because a
  // one-element array stringifies to its element and could mint the legal
  // sidecar posture out of junk.
  const postureRaw = hostContract.posture;
  const posture = typeof postureRaw === 'string' && postureRaw.trim() !== '' ? postureRaw.trim() : null;
  let postureIllegal: string | undefined;
  if (postureRaw !== undefined && typeof postureRaw !== 'string') {
    try {
      postureIllegal = JSON.stringify(postureRaw) ?? String(postureRaw);
    } catch {
      postureIllegal = String(postureRaw);
    }
  }
  const declaredRuntimes: HostRuntimeId[] = [];
  const declaredRuntimesIllegal: string[] = [];
  if (hostContract.runtimes !== undefined) {
    if (!Array.isArray(hostContract.runtimes)) {
      declaredRuntimesIllegal.push(String(hostContract.runtimes));
    } else {
      for (const r of hostContract.runtimes) {
        if (r === 'openclaw' || r === 'claude_code' || r === 'hermes') declaredRuntimes.push(r);
        else declaredRuntimesIllegal.push(String(r));
      }
    }
  }
  return {
    plane,
    planeSetAt,
    illegal,
    injectMode,
    injectModeLegal: modeReading.legal,
    injectModeExplicit: modeReading.explicit,
    nativeContract,
    openclawAuto: raw.openclawAutoMemory === true,
    injectConfigured,
    posture,
    postureIllegal,
    declaredRuntimes,
    declaredRuntimesIllegal,
  };
}

/**
 * Dual-plane drift (#348 T2 / #394, Opus B3).
 *
 * Distinct from empty-brain: this catches "SC has rows but native is still the
 * brain", and — the #394 residual — "SC has rows the REAL inject gate admits
 * none of", which is a bus that delivers nothing while every row count looks
 * healthy. Doctor gathers evidence here; `src/memory/plane-drift.ts` decides.
 *
 * Three laws this must not break:
 *  - the injectable count uses `isInjectEligible` from
 *    scripts/lib/inject-pack.mjs — the SAME predicate the session-start hook
 *    injects with, not a weaker SQL approximation that grades itself green;
 *  - only artifacts a host actually loads as its agent brain are drift (an
 *    operator scratchpad is not, a project preamble is host-contract's business);
 *  - `requireScope` is deny-by-default CONFIG. Nothing about the data may turn
 *    it off, and an unscoped store must report what it excluded, never PASS.
 */
export async function checkMemoryPlaneDrift(): Promise<CheckResult> {
  const label = 'Memory plane (dual-plane drift)';
  let raw: Record<string, unknown> = {};
  const configPath = path.join(getConfigDir(), 'config.json');
  try {
    raw = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as Record<string, unknown>;
  } catch {
    return { label, status: 'info', message: 'no config yet' };
  }
  const cfg = readMemoryPlaneFromConfig(raw);

  if (cfg.illegal) {
    return {
      label,
      status: 'fail',
      message: `illegal memory.plane value "${cfg.plane}" (need dual_legacy|import_only|sc_canonical)`,
      fix: 'Run `shieldcortex config --memory-plane dual_legacy` (or import_only|sc_canonical) — signed write; do not hand-edit config.json',
    };
  }

  // Illegal inject mode (#393 SOL H5): the runtime would fail-open junk to
  // `start` and inject — doctor fails it here rather than grading around it.
  if (!cfg.injectModeLegal) {
    return {
      label,
      status: 'fail',
      message: `illegal memory.inject.mode "${cfg.injectMode}" (need ${INJECT_MODES.join('|')}) — the runtime emitter would treat this as start`,
      fix: 'Set memory.inject.mode to a legal value (or remove it to accept the default start) — signed write; do not hand-edit config.json',
    };
  }

  // Illegal combo: inject on without legal contract (also empty-brain; keep here for plane law)
  if (cfg.injectConfigured && cfg.injectMode !== 'off' && !cfg.nativeContract) {
    return {
      label,
      status: 'fail',
      message: `plane=${cfg.plane}: inject mode=${cfg.injectMode} without legal nativeContract`,
      fix: 'Run `shieldcortex config --memory-inject-contract sc_only` (or disable_native_inject)',
    };
  }

  const startBusOn = Boolean(cfg.nativeContract)
    && (cfg.injectMode === 'start' || cfg.injectMode === 'both');

  const dbPath = getDbPath();
  const nowMs = Date.now();
  const native = scanNativeAgentSot(os.homedir(), nowMs);

  // The sidecar exemption is intentionally narrower than string equality. The
  // signed setter writes an embedded signature and explicit mode=off; a bare,
  // copied, malformed, or legacy posture blob does not get to suppress drift.
  const sidecarDeclared = cfg.posture === SIDECAR_POSTURE
    && cfg.postureIllegal === undefined;
  const trustedSidecar = sidecarDeclared
    && hasTrustedMemorySidecarPosture(raw, configPath);
  if (sidecarDeclared && !trustedSidecar) {
    return {
      label,
      status: 'fail',
      message:
        `untrusted sidecar posture (${SIDECAR_POSTURE}) — the declaration is not covered by a valid embedded config signature`,
      fix: 'Run `shieldcortex config --memory-host-posture mcp_sidecar_no_inject` so the signed setter records the declaration; a legacy .config-sig is not operator-intent proof',
    };
  }
  if (trustedSidecar) {
    if (cfg.plane === 'import_only' || cfg.plane === 'sc_canonical') {
      return {
        label,
        status: 'fail',
        message: `plane=${cfg.plane} contradicts posture=${SIDECAR_POSTURE} — sidecar leaves native memory authoritative and claims no SC canonicity/import ownership`,
        fix: 'Use plane=dual_legacy for the honest sidecar, or remove sidecar posture and establish a legal automatic start bus',
      };
    }
    return {
      label,
      status: 'pass',
      message:
        `honest sidecar (${SIDECAR_POSTURE}): signed posture, SC inject explicitly off; native memory is expected `
        + `(native_sot_touched_7d=${native.touched7d} native_sot_bytes=${native.bytes} `
        + `native_bus_active=${native.busActive.length > 0}${native.unattestable.length > 0 ? ` native_scan_notes=${native.unattestable.length}` : ''})`,
    };
  }

  // sc_canonical requires a REAL automatic start bus. mode=turn is not one.
  // Keep this after the trusted-sidecar contradiction so signed posture/plane
  // conflicts get the precise diagnosis rather than a generic missing-bus one.
  if (cfg.plane === 'sc_canonical' && !startBusOn) {
    return {
      label,
      status: 'fail',
      message:
        `plane=sc_canonical with SC inject mode=${cfg.injectMode} — canonicity claimed without an automatic start bus`
        + `${cfg.openclawAuto ? ' while openclawAutoMemory is on' : ''}`,
      fix: 'Enable inject with a legal nativeContract, or set plane to dual_legacy / declare the honest sidecar posture',
    };
  }

  if (!fs.existsSync(dbPath)) {
    return {
      label,
      status: 'warn',
      message: `plane=${cfg.plane}: cannot determine drift — no database yet`,
    };
  }

  // The REAL inject law, loaded from the module the hook injects with. A
  // failure to load leaves `injectable` unknown — which surfaces as
  // "cannot determine", never as a passing zero.
  let injectPack: InjectPackModule | null = null;
  try {
    injectPack = await import('../../scripts/lib/inject-pack.mjs') as InjectPackModule;
  } catch {
    injectPack = null;
  }
  const injectCfg = injectPack ? injectPack.readInjectConfig(raw) : null;
  // Deny-by-default when the config reader is unavailable: the gate's absence
  // must never read as the gate being off (Opus B3).
  const scope: DriftScope = {
    hostId: injectCfg?.hostId ?? null,
    agentId: injectCfg?.agentId ?? null,
    requireScope: injectCfg ? injectCfg.requireScope !== false : true,
  };

  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const Database = (await import('better-sqlite3')).default;
  let db: InstanceType<typeof Database> | null = null;
  try {
    db = new Database(dbPath, { readonly: true, timeout: 3000, fileMustExist: true });
    const counts = readPlaneDriftCounts(
      db,
      scope,
      injectPack?.isInjectEligible ?? null,
      injectPack?.selectInjectCandidates ?? null,
    );
    const verdict = evaluatePlaneDrift({
      plane: cfg.plane as MemoryPlane,
      planeSetAt: cfg.planeSetAt,
      // Eligibility only decides delivery when the v2 pack IS the automatic
      // session-start payload: a legal contract plus a start-capable mode.
      injectOn: startBusOn,
      requireScope: scope.requireScope,
      counts,
      native,
      nowMs,
    });
    return {
      label,
      status: verdict.status,
      message: verdict.message,
      ...(verdict.fix ? { fix: verdict.fix } : {}),
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'warn', message: `plane=${cfg.plane}: cannot determine drift — ${msg}` };
  } finally {
    try { db?.close(); } catch { /* ignore */ }
  }
}

/** The two helpers doctor borrows from the runtime inject module. */
interface InjectPackModule {
  isInjectEligible(row: unknown, scope: unknown): boolean;
  selectInjectCandidates(db: unknown, options?: { project?: string | null }): unknown[];
  readInjectConfig(config: Record<string, unknown>): {
    hostId: string | null;
    agentId: string | null;
    requireScope: boolean;
  };
}

interface DriftScope {
  hostId: string | null;
  agentId: string | null;
  requireScope: boolean;
}

/** Structural view of the readonly handle — keeps the counter unit-testable. */
interface DriftDb {
  prepare(sql: string): {
    get(...params: unknown[]): unknown;
    all(...params: unknown[]): unknown[];
  };
}

/**
 * SC-side counts for the drift model. Every count is honest-or-null: a zero
 * that means "could not count" is exactly how absence becomes proof.
 *
 * Doctor runs outside any session, so project-dependent eligibility remains
 * null rather than being presented as an exact positive upper bound.
 */
export function readPlaneDriftCounts(
  db: DriftDb,
  scope: DriftScope,
  isInjectEligible: ((row: unknown, scope: unknown) => boolean) | null,
  selectInjectCandidates: ((db: unknown, options?: { project?: string | null }) => unknown[]) | null = null,
): PlaneDriftCounts {
  const counts: PlaneDriftCounts = {
    durableAdmits7d: null,
    durableRows: null,
    injectable: null,
    unscopedExcluded: null,
    activity7d: null,
  };

  // Activity telemetry: null when NEITHER source exists on this store, so
  // "quiet box" and "no telemetry" stop looking identical.
  let activity: number | null = null;
  for (const sql of [
    `SELECT COUNT(*) AS c FROM session_events WHERE created_at >= datetime('now', '-7 days')`,
    `SELECT COUNT(*) AS c FROM hook_invocations WHERE invoked_at >= datetime('now', '-7 days')`,
  ]) {
    try {
      const row = db.prepare(sql).get() as { c?: number } | undefined;
      activity = (activity ?? 0) + Number(row?.c ?? 0);
    } catch { /* table absent on this store */ }
  }
  counts.activity7d = activity;

  let cols: Set<string>;
  try {
    cols = new Set((db.prepare('PRAGMA table_info(memories)').all() as Array<{ name: string }>).map((c) => c.name));
  } catch {
    cols = new Set();
  }
  // No memories table (or unreadable): every SC count stays unknown.
  if (cols.size === 0) return counts;

  const statusClause = cols.has('status')
    ? `COALESCE(status, 'active') NOT IN ('archived', 'suppressed', 'deleted', 'forgotten')`
    : '1=1';
  const sensClause = cols.has('sensitivity_level')
    ? sharedSensitivitySqlPredicate() // RESTRICTED, SECRET and unknown labels are not injectable (#542)
    : '1=1';
  const hasScopeCols = cols.has('host_id') && cols.has('agent_id');

  // Scope predicate mirrors isInjectEligible's: both keys present, and equal to
  // the configured value when one is configured. With the gate on and no scope
  // columns, NO row can be in scope — that is the honest answer, not a reason
  // to relax the gate.
  const scopeParams: unknown[] = [];
  let scopeClause = '1=1';
  if (scope.requireScope) {
    if (!hasScopeCols) {
      scopeClause = '1=0';
    } else {
      const parts = [`host_id IS NOT NULL AND host_id != ''`, `agent_id IS NOT NULL AND agent_id != ''`];
      if (scope.hostId != null) {
        parts.push('host_id = ?');
        scopeParams.push(scope.hostId);
      }
      if (scope.agentId != null) {
        parts.push('agent_id = ?');
        scopeParams.push(scope.agentId);
      }
      scopeClause = parts.join(' AND ');
    }
  }

  const countOf = (sql: string, params: unknown[] = []): number | null => {
    try {
      const row = db.prepare(sql).get(...params) as { c?: number } | undefined;
      return Number(row?.c ?? 0);
    } catch {
      return null;
    }
  };

  counts.durableRows = countOf(
    `SELECT COUNT(*) AS c FROM memories WHERE ${statusClause} AND ${sensClause} AND ${scopeClause}`,
    scopeParams,
  );
  counts.durableAdmits7d = cols.has('created_at')
    ? countOf(
      `SELECT COUNT(*) AS c FROM memories
       WHERE ${statusClause} AND ${sensClause} AND ${scopeClause}
         AND created_at >= datetime('now', '-7 days')`,
      scopeParams,
    )
    : null;
  counts.unscopedExcluded = hasScopeCols
    ? countOf(
      `SELECT COUNT(*) AS c FROM memories
       WHERE ${statusClause}
         AND (host_id IS NULL OR host_id = '' OR agent_id IS NULL OR agent_id = '')`,
    )
    // Without the columns every active row is unscoped by construction.
    : countOf(`SELECT COUNT(*) AS c FROM memories WHERE ${statusClause}`);

  if (!isInjectEligible || !selectInjectCandidates) return counts;
  let rows: Array<Record<string, unknown>>;
  try {
    rows = selectInjectCandidates(db) as Array<Record<string, unknown>>;
  } catch {
    return counts;
  }
  // Doctor has no session project. If project changes eligibility for any row
  // in the real top-64 window, an exact result is unknowable; never present an
  // upper-bound positive as PASS.
  if (rows.some((row) => row.project != null && row.project !== ''
    && row.transferable !== true && row.transferable !== 1)) {
    return counts;
  }
  let injectable = 0;
  for (const row of rows) {
    if (isInjectEligible(row, {
      hostId: scope.hostId,
      agentId: scope.agentId,
      requireScope: scope.requireScope,
    })) {
      injectable++;
    }
  }
  counts.injectable = injectable;
  return counts;
}

/**
 * Native agent-SoT scan for #394 drift.
 *
 * FP law — what counts and what deliberately does not:
 *
 *  | Artifact                                        | Drift? | Why |
 *  |---|---|---|
 *  | `<oc workspace>/MEMORY.md`, `memory.md`         | non-empty | OpenClaw bootstraps non-empty content; a zero-byte placeholder is not memory |
 *  | `<oc workspace>/memory/*`                       | yes | the workspace memory store |
 *  | `~/.claude/memory/*`, `~/.claude/projects/<key>/memory/*` | yes | Claude's memory-tool store |
 *  | `~/.hermes/{MEMORY.md,memories/*}`, profile stores | yes | Hermes native store |
 *  | `~/MEMORY.md`, `~/notes/…`, a stray workspace `.md` | **no** | operator scratchpad — no host loads it as a brain |
 *  | `CLAUDE.md` / `AGENTS.md` preambles             | **no** | project instructions, graded by the host-contract check (#393); developers edit them constantly |
 *
 * Every reading distinguishes absent from unreadable: a tree doctor could not
 * probe goes on `unattestable`, and the model turns that into "cannot
 * determine" rather than the silence reading as "native is quiet".
 *
 * Native bus state is only reported when PROVEN on — unknown belongs to the
 * host-contract check, which already caps at unknown and fails there. Drift is
 * not a second host-contract parser.
 */
const NATIVE_SOT_DIR_ENTRY_CAP = 200;
const NATIVE_SOT_DIR_DEPTH_CAP = 8;
const NATIVE_SOT_PROJECT_CAP = 200;

function scanNativeAgentSot(home: string, nowMs: number): NativeSotEvidence {
  const weekAgo = nowMs - 7 * 24 * 60 * 60 * 1000;
  const touched: Array<{ path: string; mtimeMs: number }> = [];
  const unattestable: string[] = [];
  const busActive: string[] = [];
  const seen = new Set<string>();
  const seenDirs = new Set<string>();
  const directoryBudget = { visited: 0, overflowed: false };
  let bytes = 0;

  const considerFile = (target: string): void => {
    if (seen.has(target)) return;
    seen.add(target);
    const probe = probePath(target);
    if (probe.kind === 'absent') return;
    if (probe.kind !== 'present') {
      unattestable.push(
        `${tildify(target)} cannot be read (${probe.code}: ${probe.message}) — native growth there cannot be ruled out`,
      );
      return;
    }
    if (!probe.stat.isFile()) return;
    bytes += probe.stat.size;
    // Match the host load rule: a zero-byte bootstrap contains no memory and
    // therefore cannot prove native SoT growth merely by having a fresh mtime.
    if (probe.stat.size > 0 && probe.stat.mtimeMs >= weekAgo) {
      touched.push({ path: tildify(target), mtimeMs: probe.stat.mtimeMs });
    }
  };

  /** Probe already gathered by a #393 scanner (per-profile Hermes stores). */
  const considerProbe = (probe: ArtifactProbe): void => {
    if (probe.kind === 'absent' || seen.has(probe.path)) return;
    seen.add(probe.path);
    if (probe.kind === 'unreadable') {
      unattestable.push(`${tildify(probe.path)} cannot be read (${probe.detail}) — native growth there cannot be ruled out`);
      return;
    }
    bytes += probe.size;
    if (probe.size > 0 && probe.mtimeMs >= weekAgo) touched.push({ path: tildify(probe.path), mtimeMs: probe.mtimeMs });
  };

  const considerDir = (
    dir: string,
    depth = 0,
    budget: { visited: number; overflowed: boolean } = directoryBudget,
  ): void => {
    if (seenDirs.has(dir)) return;
    seenDirs.add(dir);
    if (depth > NATIVE_SOT_DIR_DEPTH_CAP) {
      unattestable.push(`${tildify(dir)} exceeds native store recursion depth ${NATIVE_SOT_DIR_DEPTH_CAP}`);
      return;
    }
    const probe = probePath(dir);
    if (probe.kind === 'absent') return;
    if (probe.kind !== 'present') {
      unattestable.push(`${tildify(dir)} cannot be inspected (${probe.code}: ${probe.message})`);
      return;
    }
    if (!probe.stat.isDirectory()) {
      considerFile(dir);
      return;
    }
    let names: string[];
    try {
      names = fs.readdirSync(dir);
    } catch (err: unknown) {
      unattestable.push(`${tildify(dir)} cannot be listed (${err instanceof Error ? err.message : String(err)})`);
      return;
    }
    names.sort();
    for (const name of names) {
      if (budget.visited++ >= NATIVE_SOT_DIR_ENTRY_CAP) {
        if (!budget.overflowed) {
          budget.overflowed = true;
          unattestable.push(
            `${tildify(dir)} exceeds ${NATIVE_SOT_DIR_ENTRY_CAP} recursive entries — the native store scan is truncated`,
          );
        }
        return;
      }
      const child = path.join(dir, name);
      const childProbe = probePath(child);
      if (childProbe.kind === 'present' && childProbe.stat.isDirectory()) {
        considerDir(child, depth + 1, budget);
      } else {
        considerFile(child);
      }
    }
  };

  // ── OpenClaw: every workspace the host could resolve, same binding the
  //    host-contract proof grades.
  const binding = resolveOpenClawBinding();
  if (binding.unresolvable) {
    unattestable.push(
      `OpenClaw: ${binding.unresolvable} — doctor will not probe a guessed tree for native memory growth`,
    );
  } else if (binding.stateRoot.root !== null && binding.ocHome !== null) {
    const ws = openClawWorkspacePaths(binding.ocHome, binding.stateRoot.root, binding.config);
    if (!ws.complete) {
      unattestable.push(
        'OpenClaw agent workspaces could not be fully enumerated — a workspace brain outside the scan cannot be ruled out',
      );
    }
    for (const dir of ws.paths) {
      // Both spellings: OpenClaw bootstraps MEMORY.md AND memory.md.
      considerFile(path.join(dir, 'MEMORY.md'));
      considerFile(path.join(dir, 'memory.md'));
      considerDir(path.join(dir, 'memory'));
    }
    // Bus state: only a PROVEN-on switch is drift evidence here. A legacy-bound
    // or unreadable config leaves it unknown, which the host-contract check
    // owns — drift must not grow a second verdict for it.
    if (!binding.legacyConfig) {
      const ms = resolveOpenClawMemorySearchState(binding.config);
      if (ms.state === 'on') busActive.push(`OpenClaw Memory Search is on (${ms.proof.join('; ')})`);
    }
  }

  // ── Claude Code: the memory-tool stores ONLY. CLAUDE.md preambles are
  //    host-contract evidence, not memory growth (the FP law above).
  considerDir(path.join(home, '.claude', 'memory'));
  const projectsDir = path.join(home, '.claude', 'projects');
  const projectsProbe = probePath(projectsDir);
  if (projectsProbe.kind === 'present' && projectsProbe.stat.isDirectory()) {
    let entries: string[] = [];
    try {
      entries = fs.readdirSync(projectsDir);
    } catch (err: unknown) {
      unattestable.push(`${tildify(projectsDir)} cannot be listed (${err instanceof Error ? err.message : String(err)})`);
    }
    if (entries.length > NATIVE_SOT_PROJECT_CAP) {
      unattestable.push(`${tildify(projectsDir)} holds more than ${NATIVE_SOT_PROJECT_CAP} project keys — the scan is truncated`);
    }
    for (const entry of entries.slice(0, NATIVE_SOT_PROJECT_CAP)) {
      considerDir(path.join(projectsDir, entry, 'memory'));
    }
  } else if (projectsProbe.kind === 'denied' || projectsProbe.kind === 'error') {
    unattestable.push(`${tildify(projectsDir)} cannot be inspected (${projectsProbe.code}: ${projectsProbe.message})`);
  }

  // ── Hermes: root store, root MEMORY.md, and every per-profile store.
  considerDir(path.join(home, '.hermes', 'memories'));
  considerFile(path.join(home, '.hermes', 'MEMORY.md'));
  const profileScan = scanHermesProfiles(home);
  for (const probe of profileScan.artifacts) considerProbe(probe);
  for (const profile of profileScan.profiles) {
    considerDir(path.join(home, '.hermes', 'profiles', profile.name, 'memories'));
  }
  if (!profileScan.scanComplete) {
    unattestable.push(
      'Hermes profiles could not be fully enumerated — a per-profile native store outside the scan cannot be ruled out',
    );
  }
  const reportHermesSwitches = (label: string, config: ProbeRead<ReturnType<typeof parseHermesMemoryBlock>>): void => {
    if (config.kind === 'unreadable') {
      unattestable.push(`${label} config.yaml cannot be read (${config.detail}) — native bus state cannot be determined`);
      return;
    }
    if (config.kind === 'absent') {
      unattestable.push(`${label} has no config.yaml — native memory defaults cannot be proven off`);
      return;
    }
    const switches = config.value;
    if (!switches.blockFound) {
      unattestable.push(`${label} config.yaml has no memory block — native memory defaults cannot be proven off`);
      return;
    }
    const on: string[] = [];
    if (switches.memoryEnabled !== false) {
      on.push(`memory_enabled=${switches.memoryEnabled === null ? 'unset (default ON)' : 'true'}`);
    }
    if (switches.userProfileEnabled !== false) {
      on.push(`user_profile_enabled=${switches.userProfileEnabled === null ? 'unset (default ON)' : 'true'}`);
    }
    if (on.length > 0) busActive.push(`${label}: ${on.join(', ')}`);
  };
  const hermesCfg = readTextProbe(path.join(home, '.hermes', 'config.yaml'));
  const hermesNativePresent = probePath(path.join(home, '.hermes', 'memories')).kind !== 'absent'
    || probePath(path.join(home, '.hermes', 'MEMORY.md')).kind !== 'absent';
  if (hermesCfg.kind !== 'absent' || hermesNativePresent || profileScan.profiles.length > 0 || !profileScan.scanComplete) {
    reportHermesSwitches(
      'Hermes root',
      hermesCfg.kind === 'present'
        ? { kind: 'present', value: parseHermesMemoryBlock(hermesCfg.value) }
        : hermesCfg,
    );
  }
  for (const profile of profileScan.profiles) {
    reportHermesSwitches(`Hermes profile ${profile.name}`, profile.config);
  }

  touched.sort((a, b) => b.mtimeMs - a.mtimeMs);
  return {
    touched7d: touched.length > 0,
    touchedPaths: touched.map((t) => t.path),
    bytes,
    unattestable,
    busActive,
  };
}

/**
 * Host contract enforcement proof (#348 T1 / #393).
 *
 * The disk-reading half: gather per-runtime evidence, then let the pure model in
 * `src/memory/host-contract.ts` decide. Every read distinguishes absent from
 * unreadable — the previous version returned PASS ("no paper-contract signals on
 * disk") whenever it found nothing, which is exactly how a Hermes-primary box
 * with a live native MEMORY plane green-washed an `sc_only` paper contract while
 * being handed OpenClaw remediation it could not act on.
 */
function readJsonProbe(target: string): ProbeRead<Record<string, unknown>> {
  const probe = probePath(target);
  if (probe.kind === 'absent') return { kind: 'absent' };
  if (probe.kind === 'denied' || probe.kind === 'error') {
    return { kind: 'unreadable', detail: `${probe.code}: ${probe.message}` };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(target, 'utf-8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { kind: 'unreadable', detail: 'not a JSON object' };
    }
    return { kind: 'present', value: parsed as Record<string, unknown> };
  } catch (err: unknown) {
    return { kind: 'unreadable', detail: err instanceof Error ? err.message : String(err) };
  }
}

function readTextProbe(target: string): ProbeRead<string> {
  const probe = probePath(target);
  if (probe.kind === 'absent') return { kind: 'absent' };
  if (probe.kind === 'denied' || probe.kind === 'error') {
    return { kind: 'unreadable', detail: `${probe.code}: ${probe.message}` };
  }
  try {
    return { kind: 'present', value: fs.readFileSync(target, 'utf-8') };
  } catch (err: unknown) {
    return { kind: 'unreadable', detail: err instanceof Error ? err.message : String(err) };
  }
}

/** stat-only: doctor proves a native store is live without reading its contents. */
function artifactProbe(target: string): ArtifactProbe {
  const probe = probePath(target);
  if (probe.kind === 'absent') return { kind: 'absent', path: target };
  if (probe.kind === 'denied' || probe.kind === 'error') {
    return { kind: 'unreadable', path: target, detail: `${probe.code}: ${probe.message}` };
  }
  return { kind: 'present', path: target, mtimeMs: probe.stat.mtimeMs, size: probe.stat.isFile() ? probe.stat.size : 1 };
}

/**
 * Claude Code encodes a project's cwd as a directory key under
 * `~/.claude/projects` by replacing every non-alphanumeric character with `-`
 * (`/home/u/my-app` → `-home-u-my-app`). The automatic project instructions
 * live in the REAL project hierarchy — `<root>/CLAUDE.md` and
 * `<root>/.claude/CLAUDE.md` — NOT under the key directory, which holds
 * transcripts and the per-project memory store (#393 SOL r3 B4).
 *
 * The encoding is lossy (`-`, `/`, `.`, `_` all become `-`), so the key is
 * decoded by walking the real filesystem: from `/`, a child matches when
 * encoding its name yields the next chunk of the key. Every existing
 * directory whose full path encodes to the key is a candidate root; ambiguity
 * probes them all (extra probes can only ADD native-ON evidence, never mint a
 * PASS). A walk that cannot finish — unreadable directory, cap hit, a key not
 * shaped like an absolute-path encoding, a matching child it cannot stat — is
 * an attestation gap the caller surfaces as unknown, never as "no preamble".
 * Zero roots from a COMPLETE walk means no such directory exists today, so no
 * session can start there and Claude loads nothing from it.
 *
 * Exported for direct unit testing.
 */
const CLAUDE_KEY_WALK_CAP = 128;
export function decodeClaudeProjectKey(key: string): { roots: string[]; complete: boolean } {
  if (!key.startsWith('-') || key.length < 2) return { roots: [], complete: false };
  const encode = (s: string): string => s.replace(/[^A-Za-z0-9]/g, '-');
  const roots: string[] = [];
  let complete = true;
  let visited = 0;
  const walk = (dir: string, rest: string): void => {
    if (visited++ >= CLAUDE_KEY_WALK_CAP) {
      complete = false;
      return;
    }
    let names: string[];
    try {
      names = fs.readdirSync(dir);
    } catch {
      complete = false;
      return;
    }
    for (const name of names) {
      const enc = encode(name);
      const matchFull = rest === enc;
      const matchPrefix = !matchFull && rest.startsWith(`${enc}-`);
      if (!matchFull && !matchPrefix) continue;
      const child = path.join(dir, name);
      let isDir: boolean;
      try {
        isDir = fs.statSync(child).isDirectory();
      } catch {
        complete = false;
        continue;
      }
      if (!isDir) continue;
      if (matchFull) roots.push(child);
      else walk(child, rest.slice(enc.length + 1));
    }
  };
  walk('/', key.slice(1));
  return { roots, complete };
}

/**
 * Claude Code's native plane is the memory-tool store PLUS the automatic
 * preambles: `~/.claude/memory`, per-project `~/.claude/projects/<key>/memory`
 * directories, `~/.claude/CLAUDE.md`, and — via decodeClaudeProjectKey — the
 * real project roots' CLAUDE.md / .claude/CLAUDE.md AND their ancestors'
 * (#393 SOL r2 B5 + r3 B4 + r4 B1; Claude loads parent-directory preambles
 * for nested sessions, so a clean leaf under a live ancestor is still on the
 * native bus; a preamble loaded into every session is native automatic
 * durable context; the normative host law demands it stop under a bus
 * contract). Doctor cannot
 * enumerate every project on the box — only those Claude has recorded a key
 * for — which stays an accepted attestation limit; what it must never do is
 * scan the WRONG location and call the silence off_proven. Scans are bounded,
 * and BOTH failure shapes surface as scanComplete=false — a directory we
 * cannot list, and a listing that exceeds the cap (#393 SOL H2: a truncated
 * scan used to keep scanComplete=true, so a live store past the slice could
 * vanish from the verdict). "Could not look everywhere" must never read as
 * "nothing there".
 */
const CLAUDE_STORE_FILE_CAP = 50;
const CLAUDE_PROJECT_CAP = 200;
const CLAUDE_ANCESTOR_CAP = 10;
function scanClaudeNativeStores(home: string): { stores: ArtifactProbe[]; scanComplete: boolean } {
  const stores: ArtifactProbe[] = [];
  let scanComplete = true;
  // Preamble probes dedupe across projects (#393 SOL r4 B1): nested projects
  // share ancestors, and every ancestor chain ends at the same $HOME.
  const preambleSeen = new Set<string>();
  const probePreambles = (dir: string): void => {
    for (const p of [path.join(dir, 'CLAUDE.md'), path.join(dir, '.claude', 'CLAUDE.md')]) {
      if (preambleSeen.has(p)) continue;
      preambleSeen.add(p);
      stores.push(artifactProbe(p));
    }
  };
  const collectDir = (dir: string): void => {
    const dirProbe = probePath(dir);
    if (dirProbe.kind === 'absent') return;
    if (dirProbe.kind !== 'present') {
      stores.push({ kind: 'unreadable', path: dir, detail: `${dirProbe.code}: ${dirProbe.message}` });
      return;
    }
    try {
      const names = fs.readdirSync(dir);
      if (names.length > CLAUDE_STORE_FILE_CAP) scanComplete = false;
      for (const name of names.slice(0, CLAUDE_STORE_FILE_CAP)) {
        if (!name.endsWith('.md')) continue;
        stores.push(artifactProbe(path.join(dir, name)));
      }
    } catch (err: unknown) {
      scanComplete = false;
      stores.push({ kind: 'unreadable', path: dir, detail: err instanceof Error ? err.message : String(err) });
    }
  };

  collectDir(path.join(home, '.claude', 'memory'));
  // The global automatic preamble (#393 SOL r2 B5).
  preambleSeen.add(path.join(home, '.claude', 'CLAUDE.md'));
  stores.push(artifactProbe(path.join(home, '.claude', 'CLAUDE.md')));

  const projectsDir = path.join(home, '.claude', 'projects');
  const projectsProbe = probePath(projectsDir);
  if (projectsProbe.kind === 'present') {
    try {
      const entries = fs.readdirSync(projectsDir);
      if (entries.length > CLAUDE_PROJECT_CAP) scanComplete = false;
      for (const entry of entries.slice(0, CLAUDE_PROJECT_CAP)) {
        const keyDir = path.join(projectsDir, entry);
        const keyProbe = probePath(keyDir);
        if (keyProbe.kind === 'absent') continue;
        if (keyProbe.kind !== 'present') {
          scanComplete = false;
          continue;
        }
        // Stray files under projects/ are not keys and hold no store.
        if (!keyProbe.stat.isDirectory()) continue;
        // The per-project memory store genuinely lives under the key dir.
        collectDir(path.join(keyDir, 'memory'));
        // #393 SOL r3 B4: the automatic project preamble does NOT — decode the
        // key back to real project roots and probe there. An undecodable key
        // is an attestation gap surfaced as unreadable evidence, never
        // silence (the old probe read projects/<key>/CLAUDE.md, a location
        // Claude never loads, and its absence green-washed off_proven).
        const decoded = decodeClaudeProjectKey(entry);
        if (!decoded.complete) {
          scanComplete = false;
          stores.push({
            kind: 'unreadable',
            path: keyDir,
            detail: 'project key cannot be fully decoded to a real project root — its automatic CLAUDE.md cannot be attested',
          });
        }
        for (const root of decoded.roots) {
          probePreambles(root);
          // #393 SOL r4 B1: Claude also loads ancestor CLAUDE.md preambles
          // for a session in a nested directory — a clean leaf with a live
          // ancestor preamble used to prove off. Walk parents up to (and
          // including) $HOME — or the filesystem root for projects outside
          // it — bounded; a walk the cap truncates before reaching its
          // terminal is an incomplete scan, never silence.
          let dir = root;
          let depth = 0;
          while (dir !== home) {
            const parent = path.dirname(dir);
            if (parent === dir) break;
            if (depth++ >= CLAUDE_ANCESTOR_CAP) {
              scanComplete = false;
              break;
            }
            dir = parent;
            probePreambles(dir);
          }
        }
      }
    } catch {
      scanComplete = false;
    }
  } else if (projectsProbe.kind === 'denied' || projectsProbe.kind === 'error') {
    scanComplete = false;
  }

  return { stores, scanComplete };
}

/**
 * Hermes profile surface (#393 SOL H6): per-profile config.yaml switches plus
 * per-profile native stores. Bounded by HERMES_PROFILE_CAP; exceeding the cap
 * or failing to list marks the scan incomplete so the evidence model refuses
 * to prove off from a partial look.
 */
const HERMES_PROFILE_CAP = 20;
function scanHermesProfiles(home: string): {
  profiles: HermesProfileProbe[];
  artifacts: ArtifactProbe[];
  scanComplete: boolean;
} {
  const profilesDir = path.join(home, '.hermes', 'profiles');
  const out = { profiles: [] as HermesProfileProbe[], artifacts: [] as ArtifactProbe[], scanComplete: true };
  const probe = probePath(profilesDir);
  if (probe.kind === 'absent') return out;
  if (probe.kind !== 'present') {
    out.scanComplete = false;
    out.artifacts.push({ kind: 'unreadable', path: profilesDir, detail: `${probe.code}: ${probe.message}` });
    return out;
  }
  try {
    const entries = fs.readdirSync(profilesDir);
    if (entries.length > HERMES_PROFILE_CAP) out.scanComplete = false;
    for (const entry of entries.slice(0, HERMES_PROFILE_CAP)) {
      const dir = path.join(profilesDir, entry);
      const dirProbe = probePath(dir);
      if (dirProbe.kind === 'denied' || dirProbe.kind === 'error') {
        out.scanComplete = false;
        out.profiles.push({
          name: entry,
          config: { kind: 'unreadable', detail: `${dirProbe.code}: ${dirProbe.message}` },
        });
        out.artifacts.push({ kind: 'unreadable', path: dir, detail: `${dirProbe.code}: ${dirProbe.message}` });
        continue;
      }
      if (dirProbe.kind !== 'present' || !dirProbe.stat.isDirectory()) continue; // stray file, not a profile
      const text = readTextProbe(path.join(dir, 'config.yaml'));
      if (text.kind === 'unreadable') out.scanComplete = false;
      out.profiles.push({
        name: entry,
        config: text.kind === 'present'
          ? { kind: 'present', value: parseHermesMemoryBlock(text.value) }
          : text,
      });
      const artifact = artifactProbe(path.join(dir, 'memories', 'MEMORY.md'));
      if (artifact.kind === 'unreadable') out.scanComplete = false;
      out.artifacts.push(artifact);
    }
  } catch (err: unknown) {
    out.scanComplete = false;
    out.artifacts.push({ kind: 'unreadable', path: profilesDir, detail: err instanceof Error ? err.message : String(err) });
  }
  return out;
}

/** Mirror of OpenClaw's normalizeAgentId (openclaw/src/routing/session-key.ts):
 * trim, empty => "main", valid ids lowercase, everything else lowercased with
 * invalid runs collapsed to "-", edge dashes stripped, capped at 64 chars. */
const OPENCLAW_DEFAULT_AGENT_ID = 'main';
function normalizeOpenClawAgentId(value: unknown): string {
  const trimmed = typeof value === 'string' ? value.trim() : '';
  if (!trimmed) return OPENCLAW_DEFAULT_AGENT_ID;
  if (/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(trimmed)) return trimmed.toLowerCase();
  return trimmed
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+/, '')
    .replace(/-+$/, '')
    .slice(0, 64) || OPENCLAW_DEFAULT_AGENT_ID;
}

/**
 * Mirror of OpenClaw's listAgentEntries + resolveDefaultAgentId
 * (openclaw/src/agents/agent-scope.ts). agents.list keeps every truthy
 * `typeof === 'object'` member — ARRAYS INCLUDED (an array's fields read as
 * undefined, so it occupies the `main` id slot with no workspace and no
 * default flag; the old non-array filter could make doctor elect a different
 * default agent than the host, #393 SOL r4 B3). Default id: first entry with
 * a truthy `default`, else the first entry, else `main`.
 */
function openClawAgentEntries(config: ProbeRead<Record<string, unknown>>): {
  entries: Array<Record<string, unknown>>;
  defaultAgentId: string;
} {
  if (config.kind !== 'present') return { entries: [], defaultAgentId: OPENCLAW_DEFAULT_AGENT_ID };
  const agents = config.value.agents;
  const list = agents && typeof agents === 'object' && !Array.isArray(agents)
    ? (agents as Record<string, unknown>).list
    : undefined;
  const rawList = Array.isArray(list) ? list : [];
  const entries = rawList.filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'));
  const flagged = entries.filter((e) => e.default);
  const defaultAgentId = entries.length === 0
    ? OPENCLAW_DEFAULT_AGENT_ID
    : normalizeOpenClawAgentId((flagged[0] ?? entries[0]).id);
  return { entries, defaultAgentId };
}

/**
 * Workspace roots doctor must inspect (#393 SOL H4 + r3 B3), mirroring
 * resolveAgentWorkspaceDir in openclaw/src/agents/agent-scope.ts:
 *
 *  - the stock workspace under the state root (r2 B6) AND the host's true
 *    default-agent workspace — resolveDefaultAgentWorkspaceDir anchors it at
 *    ~/.openclaw/workspace[-<OPENCLAW_PROFILE>] under HOME even when
 *    OPENCLAW_STATE_DIR relocates the state tree;
 *  - every explicit defaults/per-agent workspace value;
 *  - IMPLICIT per-agent workspaces (r3 B3): a configured non-default agent
 *    with no explicit workspace still resolves one at
 *    `<stateDir>/workspace-<normalizedId>` — a live MEMORY.md there used to
 *    vanish from the verdict entirely.
 *
 * Bounded by OPENCLAW_WORKSPACE_CAP (the agents list bounds the implicit set);
 * overflow or an unreadable config marks the enumeration incomplete so the
 * evidence model refuses to prove off. Exported for direct unit testing.
 */
const OPENCLAW_WORKSPACE_CAP = 16;
export function openClawWorkspacePaths(
  home: string,
  stateRoot: string,
  config: ProbeRead<Record<string, unknown>>,
): { paths: string[]; complete: boolean } {
  const paths: string[] = [];
  let complete = true;
  const push = (p: string): void => {
    if (!paths.includes(p)) paths.push(p);
  };
  push(path.join(stateRoot, 'workspace'));
  const profile = process.env.OPENCLAW_PROFILE?.trim();
  push(path.join(
    home,
    '.openclaw',
    profile && profile.toLowerCase() !== 'default' ? `workspace-${profile}` : 'workspace',
  ));
  const asObj = (v: unknown): Record<string, unknown> =>
    v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  const add = (v: unknown): void => {
    if (typeof v !== 'string' || v.trim() === '') return;
    // Host resolveUserPath semantics (#393 SOL r3 B6): a workspace value
    // doctor cannot resolve (relative, ~user) would otherwise be probed in a
    // guessed tree — mark the enumeration incomplete instead, so the evidence
    // model refuses to prove off past it.
    const resolved = resolveOpenClawUserPath(v, home);
    if ('path' in resolved) push(resolved.path);
    else complete = false;
  };
  if (config.kind === 'present') {
    // #393 SOL r5 B1: $include'd files deep-merge into agents/defaults before
    // the host resolves workspaces — the raw root JSON cannot enumerate them.
    // Raw-visible workspaces still get probed (extra probes only ADD
    // native-ON evidence), but the scan must never claim completeness.
    if (openClawConfigUsesInclude(config.value)) complete = false;
    const agents = asObj(config.value.agents);
    add(asObj(agents.defaults).workspace);
    // resolveDefaultAgentId: first entry marked default (truthy), else the
    // first entry. The default agent's implicit workspace is the home default
    // pushed above, never workspace-<id>.
    const { entries, defaultAgentId } = openClawAgentEntries(config);
    const seen = new Set<string>();
    for (const entry of entries) {
      const id = normalizeOpenClawAgentId(entry.id);
      // Duplicate ids resolve to the FIRST entry (resolveAgentEntry.find).
      if (seen.has(id)) continue;
      seen.add(id);
      const explicit = typeof entry.workspace === 'string' ? entry.workspace.trim() : '';
      if (explicit) {
        add(explicit);
      } else if (id !== defaultAgentId) {
        push(path.join(stateRoot, `workspace-${id}`));
      }
    }
  } else if (config.kind === 'unreadable') {
    // Cannot enumerate configured workspaces at all — never claim we did.
    complete = false;
  }
  if (paths.length > OPENCLAW_WORKSPACE_CAP) {
    paths.length = OPENCLAW_WORKSPACE_CAP;
    complete = false;
  }
  return { paths, complete };
}

/**
 * The ONE workspace OpenClaw's gateway loads internal hooks from — mirror of
 * resolveAgentWorkspaceDir(cfg, resolveDefaultAgentId(cfg)) exactly as server
 * startup calls it (openclaw/src/gateway/server.impl.ts →
 * loadInternalHooks(cfg, defaultWorkspaceDir)): the default agent entry's
 * explicit `workspace`, else `agents.defaults.workspace`, else
 * `<effective home>/.openclaw/workspace[-<OPENCLAW_PROFILE>]`. Configured
 * values resolve with host resolveUserPath semantics (#393 SOL r3 B6) — a
 * value doctor cannot resolve makes the default workspace, and any hook
 * shadowing inside it, unknowable. Exported for direct unit testing.
 */
export function openClawDefaultWorkspace(
  ocHome: string,
  config: ProbeRead<Record<string, unknown>>,
): { path: string } | { unresolvable: string } {
  // #393 SOL r5 B1: the host resolves the default agent and its workspace
  // from the DEEP-MERGED config — an $include can elect a different default
  // agent or redirect its workspace, so the raw root JSON cannot name the one
  // workspace the gateway loads hooks from.
  if (config.kind === 'present' && openClawConfigUsesInclude(config.value)) {
    return { unresolvable: 'openclaw.json uses $include — the merged agents/defaults doctor cannot attest decide the default agent workspace' };
  }
  const obj = (v: unknown): Record<string, unknown> =>
    v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  const { entries, defaultAgentId } = openClawAgentEntries(config);
  const entry = entries.find((e) => normalizeOpenClawAgentId(e.id) === defaultAgentId);
  const explicit = entry && typeof entry.workspace === 'string' ? entry.workspace.trim() : '';
  if (explicit) return resolveOpenClawUserPath(explicit, ocHome);
  const fallback = config.kind === 'present' ? obj(obj(config.value.agents).defaults).workspace : undefined;
  const fallbackStr = typeof fallback === 'string' ? fallback.trim() : '';
  if (fallbackStr) return resolveOpenClawUserPath(fallbackStr, ocHome);
  const profile = process.env.OPENCLAW_PROFILE?.trim();
  return {
    path: path.join(
      ocHome,
      '.openclaw',
      profile && profile.toLowerCase() !== 'default' ? `workspace-${profile}` : 'workspace',
    ),
  };
}

/**
 * Strict literal frontmatter proof (#393 SOL r5 B2). OpenClaw's frontmatter
 * parser (openclaw/src/markdown/frontmatter.ts) YAML-parses the block —
 * double-quoted scalars DECODE escapes ("\u006eame" → name), quoted keys are
 * trimmed, flow maps restructure the document, and a failed YAML parse falls
 * back to a per-line parser whose extra keys are merged in. Doctor cannot run
 * the host's YAML stack from this repo (drift trap), so a HOOK.md clears only
 * when it is provably inert under BOTH parsers:
 *  - no frontmatter block at all (the hook keeps its dir name), or
 *  - every block line blank, a comment, an indented continuation UNDER a
 *    column-0 entry, or a column-0 `key: value` entry whose key and value are
 *    plain unquoted ASCII (no quotes, escapes, flow/tag/anchor/alias
 *    indicators, block scalars, or other YAML-active punctuation).
 * With every column-0 entry plain there is nothing for YAML to decode at the
 * top level and the line parser reads the same literal values; a folded
 * continuation always joins with whitespace, so no `name` can become
 * cortex-memory without the literal appearing (the caller's literal scan —
 * re-checked here for standalone use). Everything else — quoted keys or
 * values, escapes, flow maps, indented roots, unparseable lines — is an
 * unproven rebrand. Exported for direct unit testing.
 */
export function probeOpenClawHookMdRebrand(
  raw: string,
): { kind: 'clear' } | { kind: 'unproven'; detail: string } {
  // Mirror of the host's extractFrontmatterBlock: normalize newlines, take
  // the block between the leading `---` and the first `\n---` (no block, no
  // frontmatter — parseFrontmatterBlock returns {} and nothing rebrands).
  const normalized = raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (!normalized.startsWith('---')) return { kind: 'clear' };
  const end = normalized.indexOf('\n---', 3);
  if (end === -1) return { kind: 'clear' };
  const block = normalized.slice(4, end);
  let anchored = false;
  for (const line of block.split('\n')) {
    if (/^[ \t]*$/.test(line)) continue;
    // Comment lines define keys in neither parser.
    if (/^[ \t]*#/.test(line)) continue;
    if (/^[ \t]/.test(line)) {
      // Indented content is nested/continuation — inert for top-level keys —
      // but ONLY once a column-0 entry anchored the root mapping at column 0.
      // An indented FIRST entry re-anchors the whole root map at that indent,
      // and a quoted key there decodes like any other.
      if (anchored) continue;
      return {
        kind: 'unproven',
        detail: 'frontmatter starts with an indented entry — the YAML root mapping is not anchored at column 0, so its keys cannot be evaluated plainly',
      };
    }
    const entry = line.match(/^([A-Za-z0-9_-]+):(?:[ \t]+(.*))?$/);
    if (!entry) {
      return {
        kind: 'unproven',
        detail: 'frontmatter carries a line that is not a plain `key: value` entry — quoted keys, flow maps, and YAML escapes decode under the host parser and could rebrand the hook as cortex-memory',
      };
    }
    anchored = true;
    const value = (entry[2] ?? '').trim();
    if (value !== '' && !/^[A-Za-z0-9][A-Za-z0-9 ._/-]*$/.test(value)) {
      return {
        kind: 'unproven',
        detail: `frontmatter \`${entry[1]}:\` carries a value doctor cannot evaluate plainly — quotes, escapes, and YAML indicators decode under the host parser`,
      };
    }
    if (entry[1] === 'name') {
      if (value === '') {
        return {
          kind: 'unproven',
          detail: 'frontmatter `name:` has no inline value — a nested or folded name cannot be evaluated plainly',
        };
      }
      if (/^cortex-memory$/i.test(value)) {
        return { kind: 'unproven', detail: 'frontmatter names cortex-memory' };
      }
    }
  }
  return { kind: 'clear' };
}

/**
 * Hook-precedence shadow probe (#393 SOL r4 B3). OpenClaw merges hook sources
 * extra < bundled < managed < WORKSPACE (openclaw/src/hooks/workspace.ts
 * loadHookEntries — workspace wins by hook NAME), and the gateway loads from
 * the default agent workspace — so a workspace hook named cortex-memory
 * silently replaces the managed handler no matter how byte-current the
 * managed artifacts are. The name is not bound to the directory: HOOK.md
 * frontmatter `name:` rebrands any dir, and a package.json manifest redirects
 * hook definitions to arbitrary nested dirs. Doctor clears the workspace
 * hooks dir only when every subdir provably CANNOT shadow cortex-memory:
 *  - no package.json manifest (redirection is unprovable without running the
 *    host's loader);
 *  - a dir named cortex-memory only when byte-current with the packaged
 *    source (an identical shadow still delivers the pack);
 *  - any other dir only when its HOOK.md is readable, never mentions
 *    cortex-memory, and passes the strict literal frontmatter proof above
 *    (#393 SOL r5 B2 — the host's YAML parser decodes quoting/escapes a text
 *    scan cannot see); a dir with no HOOK.md and no manifest loads nothing.
 * Anything else — differing content, unreadable evidence, cap overflow — is
 * an unproven shadow: what actually runs is unattested, so wired_proven must
 * not stand. Exported for direct unit testing.
 */
const OPENCLAW_WORKSPACE_HOOK_CAP = 50;
export function probeOpenClawWorkspaceHookShadow(
  workspaceDir: string,
  hookFiles: readonly string[],
  stale: (destDir?: string) => boolean,
  sourceAvailable: boolean,
): { kind: 'none' | 'identical' } | { kind: 'unproven'; detail: string } {
  return probeOpenClawHooksDirClaim(path.join(workspaceDir, 'hooks'), hookFiles, stale, sourceAvailable);
}

/**
 * Who can serve the cortex-memory name out of ONE hooks source dir (#393 SOL
 * r4 B3 + r6 B2). loadHooksFromDir applies the same rules to every source —
 * the default workspace's hooks dir AND the managed <stateRoot>/hooks dir:
 * a package.json manifest redirects hook definitions to nested dirs and
 * SKIPS the root HOOK.md (openclaw/src/hooks/workspace.ts loadHooksFromDir),
 * and frontmatter `name:` rebrands any dir. So even the managed dir can stop
 * serving the byte-current pack (manifest redirect) or serve a rival
 * definition of the name (sibling rebrand) — same-source collisions leave
 * what-runs unattested. Clears only when every subdir provably CANNOT claim
 * cortex-memory away from the packaged set; `identical` = a byte-current
 * cortex-memory dir with no manifest is present. Exported for direct unit
 * testing.
 */
export function probeOpenClawHooksDirClaim(
  hooksDir: string,
  hookFiles: readonly string[],
  stale: (destDir?: string) => boolean,
  sourceAvailable: boolean,
): { kind: 'none' | 'identical' } | { kind: 'unproven'; detail: string } {
  const dirProbe = probePath(hooksDir);
  if (dirProbe.kind === 'absent') return { kind: 'none' };
  if (dirProbe.kind !== 'present') {
    return {
      kind: 'unproven',
      detail: `${hooksDir} is unreadable (${dirProbe.code}) — a hook there could shadow the managed cortex-memory hook by name`,
    };
  }
  // loadHooksFromDir bails on a non-directory, and skips non-directory
  // entries (symlinked dirs included — Dirent.isDirectory() is false for
  // symlinks, so OpenClaw never follows them here).
  if (!dirProbe.stat.isDirectory()) return { kind: 'none' };
  let dirents: fs.Dirent[];
  try {
    dirents = fs.readdirSync(hooksDir, { withFileTypes: true });
  } catch (err: unknown) {
    return {
      kind: 'unproven',
      detail: `${hooksDir} cannot be listed (${err instanceof Error ? err.message : String(err)}) — workspace hook shadowing cannot be ruled out`,
    };
  }
  const subdirs = dirents.filter((d) => d.isDirectory());
  if (subdirs.length > OPENCLAW_WORKSPACE_HOOK_CAP) {
    return {
      kind: 'unproven',
      detail: `${hooksDir} holds more than ${OPENCLAW_WORKSPACE_HOOK_CAP} hook dirs — the shadow scan is incomplete, so workspace hook shadowing cannot be ruled out`,
    };
  }
  let identical = false;
  for (const d of subdirs) {
    const sub = path.join(hooksDir, d.name);
    if (probePath(path.join(sub, 'package.json')).kind !== 'absent') {
      return {
        kind: 'unproven',
        detail: `${sub} carries a package.json manifest — OpenClaw loads redirected hook definitions from manifests, so the handler that runs as cortex-memory cannot be attested`,
      };
    }
    if (d.name === 'cortex-memory') {
      const art = probeOpenClawScHookArtifacts(sub, hookFiles, stale, sourceAvailable);
      if (art === 'complete') {
        identical = true;
        continue;
      }
      return {
        kind: 'unproven',
        detail: `${sub} shadows the managed cortex-memory hook (workspace hooks win by name) and is not byte-current with the packaged source (${art}) — what actually runs cannot be proven to deliver the pack`,
      };
    }
    const hookMd = readTextProbe(path.join(sub, 'HOOK.md'));
    if (hookMd.kind === 'absent') continue;
    if (hookMd.kind === 'unreadable') {
      return {
        kind: 'unproven',
        detail: `${sub}/HOOK.md is unreadable — a frontmatter name could rebrand it as cortex-memory and shadow the managed hook`,
      };
    }
    if (/cortex-memory/i.test(hookMd.value)) {
      return {
        kind: 'unproven',
        detail: `${sub}/HOOK.md mentions cortex-memory — frontmatter \`name:\` rebrands a hook dir, so it may shadow the managed hook`,
      };
    }
    const rebrand = probeOpenClawHookMdRebrand(hookMd.value);
    if (rebrand.kind === 'unproven') {
      return {
        kind: 'unproven',
        detail: `${sub}/HOOK.md ${rebrand.detail} — it could rebrand the dir as cortex-memory and shadow the managed hook`,
      };
    }
  }
  return identical ? { kind: 'identical' } : { kind: 'none' };
}

/**
 * Mirror of OpenClaw's resolveUserPath (openclaw/src/utils.ts, #393 SOL r3
 * B6): a leading `~` followed by `/`, `\`, or end-of-string expands against
 * the OpenClaw-effective home; EVERY other shape — `~user/...` included
 * (expandHomePrefix rewrites only the bare `~` prefix) and plain relative
 * paths — goes through path.resolve against the OpenClaw PROCESS cwd. Doctor
 * cannot know that cwd, so those values are unresolvable here: probing a
 * guessed tree could let OpenClaw vanish from the verdict while another
 * runtime carries the box to PASS.
 */
function resolveOpenClawUserPath(
  raw: string,
  home: string | null,
): { path: string } | { unresolvable: string } {
  const trimmed = raw.trim();
  if (/^~($|[\\/])/.test(trimmed)) {
    if (!home) {
      return { unresolvable: 'no home directory to expand ~ against — OpenClaw would fall back to its own process cwd, which doctor cannot know' };
    }
    return { path: path.resolve(trimmed.replace(/^~(?=$|[\\/])/, home)) };
  }
  if (trimmed.startsWith('~')) {
    return { unresolvable: 'OpenClaw does not expand ~user paths — resolveUserPath sends them through path.resolve against its own process cwd, which doctor cannot know' };
  }
  if (path.isAbsolute(trimmed)) return { path: path.resolve(trimmed) };
  return { unresolvable: 'a relative path resolves against the OpenClaw process cwd, which doctor cannot know' };
}

/**
 * OpenClaw state root (#393 SOL r2 B6 + r3 B6): OPENCLAW_STATE_DIR (or legacy
 * CLAWDBOT_STATE_DIR) relocates the whole tree and is resolved with the
 * host's own resolveUserPath semantics — `~` expands against the
 * OpenClaw-effective home; relative and `~user` forms are unresolvable and
 * must cap OpenClaw evidence at unknown rather than silently probing a wrong
 * tree. Default: `<effective home>/.openclaw` (the historical
 * .clawdbot/.moldbot/.moltbot fallback dirs stay unprobed — documented
 * residual). Config, hook, and workspace evidence must all honour the same
 * root — otherwise old complete artifacts under the default root prove
 * delivery for a runtime that actually lives (unwired) somewhere else.
 */
function openClawStateRoot(ocHome: string): { root: string; detail?: undefined } | { root: null; detail: string } {
  const primary = process.env.OPENCLAW_STATE_DIR?.trim();
  const override = primary || process.env.CLAWDBOT_STATE_DIR?.trim();
  if (override) {
    const resolved = resolveOpenClawUserPath(override, ocHome);
    if ('path' in resolved) return { root: resolved.path };
    return {
      root: null,
      detail: `${primary ? 'OPENCLAW_STATE_DIR' : 'CLAWDBOT_STATE_DIR'}="${override}" is unresolvable: ${resolved.unresolvable}`,
    };
  }
  // #393 SOL r7: OpenClaw's resolveStateDir falls back to the historical
  // .clawdbot/.moldbot/.moltbot state dirs when ~/.openclaw is absent
  // (openclaw/src/config/paths.ts resolveStateDir). A doctor that defaults to
  // ~/.openclaw unconditionally probes a tree the host is not using —
  // workspace-<agentId>, hooks/, everything — and can prove native off in the
  // wrong universe. Mirror the fallback: prefer .openclaw when it exists,
  // else the first existing legacy dir (host order). A dir doctor cannot
  // stat is fail-closed: the root is unresolvable, evidence goes unknown.
  const newDir = path.join(ocHome, '.openclaw');
  // OPENCLAW_TEST_FAST=1 makes the host skip the legacy fallback entirely
  // (paths.ts resolveStateDir) — mirror it, or a decoy legacy tree gets
  // attested while the host runs from ~/.openclaw.
  if (process.env.OPENCLAW_TEST_FAST === '1') return { root: newDir };
  const probeDir = (dir: string): 'present' | 'absent' | 'error' => {
    const p = probePath(dir);
    return p.kind === 'present' ? 'present' : p.kind === 'absent' ? 'absent' : 'error';
  };
  const newState = probeDir(newDir);
  if (newState === 'present') return { root: newDir };
  if (newState === 'error') {
    return { root: null, detail: `~/.openclaw exists but cannot be inspected — the state root (and any legacy fallback) cannot be attested` };
  }
  for (const legacyName of OPENCLAW_LEGACY_STATE_DIRNAMES) {
    const legacyDir = path.join(ocHome, legacyName);
    const legacyState = probeDir(legacyDir);
    if (legacyState === 'present') return { root: legacyDir };
    if (legacyState === 'error') {
      return { root: null, detail: `${legacyName} cannot be inspected — OpenClaw's legacy state-dir fallback cannot be ruled out` };
    }
  }
  return { root: newDir };
}

/**
 * Legacy config binding (#393 SOL r6 B1). OpenClaw selects its config from a
 * candidate LIST, not one path (openclaw/src/config/paths.ts
 * resolveDefaultConfigCandidates → resolveConfigPathCandidate): with no
 * explicit config-path override, every candidate dir — the state-dir override
 * when set, then <home>/.openclaw and the historical
 * .clawdbot/.moldbot/.moltbot dirs — is probed for openclaw.json AND the
 * legacy filenames clawdbot.json/moldbot.json/moltbot.json, dir-major, first
 * existing file wins. Doctor fully grades only <stateRoot>/openclaw.json
 * (always candidate #1): when any OTHER candidate is what OpenClaw binds, the
 * runtime is LIVE here with a config doctor does not grade — it must stay
 * bound with config-derived evidence capped at unknown, never vanish from the
 * verdict. A candidate doctor cannot stat counts as existing (fail-closed);
 * OpenClaw's own existsSync would skip it, but doctor cannot prove that from
 * a stat error in its own process. Bounded: ≤20 stats. Exported for direct
 * unit testing.
 */
const OPENCLAW_LEGACY_CONFIG_FILENAMES = ['clawdbot.json', 'moldbot.json', 'moltbot.json'] as const;
const OPENCLAW_LEGACY_STATE_DIRNAMES = ['.clawdbot', '.moldbot', '.moltbot'] as const;
export function openClawBoundConfigCandidate(
  ocHome: string,
  stateRoot: string,
  stateRootIsOverride: boolean,
): { kind: 'graded' } | { kind: 'none' } | { kind: 'ungraded'; path: string } {
  const graded = path.resolve(path.join(stateRoot, 'openclaw.json'));
  const names = ['openclaw.json', ...OPENCLAW_LEGACY_CONFIG_FILENAMES];
  const dirs = stateRootIsOverride ? [stateRoot] : [];
  dirs.push(path.join(ocHome, '.openclaw'), ...OPENCLAW_LEGACY_STATE_DIRNAMES.map((d) => path.join(ocHome, d)));
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (probePath(candidate).kind === 'absent') continue;
      return path.resolve(candidate) === graded ? { kind: 'graded' } : { kind: 'ungraded', path: candidate };
    }
  }
  return { kind: 'none' };
}

/**
 * Binaries the packaged HOOK.md requires (metadata.openclaw.requires.bins) —
 * #393 SOL r4 B4. Pinned against hooks/openclaw/cortex-memory/HOOK.md by a
 * drift-guard test, so a requirement added to the hook without teaching doctor
 * fails CI instead of silently green-washing.
 */
export const OPENCLAW_HOOK_REQUIRED_BINS = ['npx'] as const;

/**
 * Mirror of OpenClaw's hasBinary (openclaw/src/shared/config-eval.ts): scan
 * each PATH entry for an X_OK candidate, with PATHEXT extensions on Windows.
 * No cache — doctor asks once per run.
 */
function openClawHasBinary(bin: string): boolean {
  const pathEnv = process.env.PATH ?? '';
  const parts = pathEnv.split(path.delimiter).filter(Boolean);
  const rawExt = process.env.PATHEXT;
  const extensions = process.platform === 'win32'
    ? ['', ...(rawExt !== undefined ? rawExt.split(';').map((v) => v.trim()) : ['.EXE', '.CMD', '.BAT', '.COM']).filter(Boolean)]
    : [''];
  for (const part of parts) {
    for (const ext of extensions) {
      try {
        fs.accessSync(path.join(part, bin + ext), fs.constants.X_OK);
        return true;
      } catch {
        // keep scanning
      }
    }
  }
  return false;
}

/**
 * Runtime-eligibility reading for the SC hook (#393 SOL r4 B4): OpenClaw
 * evaluates HOOK.md `requires.bins` the same way at load (shouldIncludeHook →
 * evaluateRuntimeRequires) and silently excludes the hook when a binary is
 * missing. Doctor checks its OWN PATH — the gateway process may run under a
 * different one, so "missing" caps at unknown (registration unattestable)
 * rather than proving not_wired, and "available" stays static attestation.
 * Exported for direct unit testing.
 */
export function openClawRequiredBinsProbe(
  bins: readonly string[] = OPENCLAW_HOOK_REQUIRED_BINS,
): { kind: 'available' } | { kind: 'missing'; detail: string } {
  const missing = bins.filter((bin) => !openClawHasBinary(bin));
  if (missing.length === 0) return { kind: 'available' };
  return {
    kind: 'missing',
    detail: `required binar${missing.length === 1 ? 'y' : 'ies'} ${missing.join(', ')} not resolvable on PATH — ` +
      'OpenClaw excludes hooks whose HOOK.md requires.bins are unavailable, so the installed hook may never register',
  };
}

/**
 * SC hook artifact probe (#393 SOL H1): a bare directory is not wiring. The
 * required file set and byte-currency come from the installer's own
 * authorities (HOOK_FILES / hookFilesStale in src/setup/openclaw.ts) — the
 * same ones `shieldcortex openclaw install` and the installer doctor use.
 *
 * `sourceAvailable=false` (#393 SOL r2 B6): `hookFilesStale` answers `false`
 * when the packaged HOOK_SOURCE is missing — right for the installer ("cannot
 * claim a refresh is needed"), fatal for a proof caller that would read it as
 * byte-current. With no source to compare against, a complete-looking install
 * is `unverifiable`, never `complete`.
 *
 * Exported for direct unit testing of the fail-closed mapping.
 */
export function probeOpenClawScHookArtifacts(
  dir: string,
  hookFiles: readonly string[],
  stale: (destDir?: string) => boolean,
  sourceAvailable: boolean,
): OpenClawHookArtifacts {
  const dirProbe = probePath(dir);
  if (dirProbe.kind === 'absent') return 'absent';
  if (dirProbe.kind !== 'present') return 'unreadable';
  let incomplete = false;
  for (const file of hookFiles) {
    const p = probePath(path.join(dir, file));
    if (p.kind === 'absent') incomplete = true;
    else if (p.kind !== 'present') return 'unreadable';
    else if (p.stat.isFile() && p.stat.size === 0) incomplete = true;
  }
  if (incomplete) return 'incomplete';
  if (!sourceAvailable) return 'unverifiable';
  try {
    return stale(dir) ? 'stale' : 'complete';
  } catch {
    return 'unreadable';
  }
}

/**
 * Where OpenClaw's config actually lives on this box, and what reading it
 * yields — the single resolution of that precedence chain (#393 SOL r3 B6 /
 * r6 B1), shared by the host-contract proof and the #394 plane-drift scan so
 * the two checks can never disagree about which tree they are grading.
 *
 * `unresolvable` set means every OpenClaw reading below is a guess: the caller
 * must cap its evidence at unknown rather than probe a tree the host may not
 * be using.
 */
interface OpenClawBinding {
  /** OpenClaw-effective home, or null when it cannot be resolved. */
  ocHome: string | null;
  stateRoot: { root: string | null; detail?: string };
  /** The config file doctor grades, or null when there is none to grade. */
  configPath: string | null;
  config: ProbeRead<Record<string, unknown>>;
  unresolvable?: string;
  /** Set when OpenClaw binds a config candidate doctor deliberately does not grade. */
  legacyConfig?: string;
}

function resolveOpenClawBinding(): OpenClawBinding {
  const ocHomeRes = openClawEffectiveHome();
  const ocHome = 'home' in ocHomeRes ? ocHomeRes.home : null;
  const stateRoot: { root: string | null; detail?: string } = 'unresolvable' in ocHomeRes
    ? { root: null, detail: ocHomeRes.unresolvable }
    : openClawStateRoot(ocHomeRes.home);
  let unresolvable = stateRoot.detail;
  let configPath: string | null = null;
  let legacyConfig: string | undefined;
  if (!unresolvable) {
    const cfgPrimary = process.env.OPENCLAW_CONFIG_PATH?.trim();
    const cfgOverride = cfgPrimary || process.env.CLAWDBOT_CONFIG_PATH?.trim();
    if (cfgOverride) {
      const resolved = resolveOpenClawUserPath(cfgOverride, ocHome);
      if ('path' in resolved) configPath = resolved.path;
      else {
        unresolvable =
          `${cfgPrimary ? 'OPENCLAW_CONFIG_PATH' : 'CLAWDBOT_CONFIG_PATH'}="${cfgOverride}" is unresolvable: ${resolved.unresolvable}`;
      }
    } else {
      configPath = path.join(stateRoot.root as string, 'openclaw.json');
      // #393 SOL r6 B1: the host binds the FIRST existing candidate across
      // current and legacy filenames/state dirs — a clawdbot-era config is a
      // live OpenClaw whose graded openclaw.json is absent.
      const hasStateOverride = Boolean(
        process.env.OPENCLAW_STATE_DIR?.trim() || process.env.CLAWDBOT_STATE_DIR?.trim(),
      );
      const candidate = openClawBoundConfigCandidate(ocHome as string, stateRoot.root as string, hasStateOverride);
      if (candidate.kind === 'ungraded') legacyConfig = candidate.path;
    }
  }
  const config: ProbeRead<Record<string, unknown>> = configPath === null
    ? { kind: 'absent' }
    : readJsonProbe(configPath);
  return {
    ocHome,
    stateRoot,
    configPath,
    config,
    ...(unresolvable ? { unresolvable } : {}),
    ...(legacyConfig ? { legacyConfig } : {}),
  };
}

export async function checkMemoryHostContract(): Promise<CheckResult> {
  const label = 'Memory plane (host contract)';
  let raw: Record<string, unknown> = {};
  const configPath = path.join(getConfigDir(), 'config.json');
  try {
    raw = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as Record<string, unknown>;
  } catch {
    return { label, status: 'info', message: 'no config yet' };
  }
  const cfg = readMemoryPlaneFromConfig(raw);
  const home = os.homedir();
  const nowMs = Date.now();
  const ctx = { contract: cfg.nativeContract ?? '', plane: cfg.plane, nowMs };
  const declared = (id: HostRuntimeId): boolean => cfg.declaredRuntimes.includes(id);

  // The installer's own authorities for what a wired hook IS (#393 SOL H1).
  // Dynamic import mirrors checkOpenClawHookFreshness — setup/openclaw.js is
  // heavy and only needed here.
  const { HOOK_FILES, hookFilesStale, hookSourceAvailable } = await import('../setup/openclaw.js');

  // #393 SOL r3 B6 + r4 B2: the OpenClaw-effective home and the state-dir /
  // config-path overrides all resolve with the host's own semantics. A value
  // doctor cannot resolve (relative OPENCLAW_HOME, relative or ~user
  // overrides) makes EVERY OpenClaw reading a guess — the probe is marked
  // unresolvable and the evidence model caps OpenClaw at unknown instead of
  // probing a wrong tree it could vanish from.
  const binding = resolveOpenClawBinding();
  const { ocHome, stateRoot, config: ocConfig } = binding;
  const ocUnresolvable = binding.unresolvable;
  const ocLegacyConfig = binding.legacyConfig;
  const ocWorkspaces = stateRoot.root === null || ocHome === null
    ? { paths: [], complete: false }
    : openClawWorkspacePaths(ocHome, stateRoot.root, ocConfig);
  // #393 SOL r4 B3: hook precedence — a hook in the DEFAULT agent workspace
  // overwrites the managed cortex-memory hook by name at gateway load, so the
  // managed artifact proof only stands when that workspace provably carries
  // no shadow (or an identical one).
  const ocDefaultWs = ocHome === null ? null : openClawDefaultWorkspace(ocHome, ocConfig);
  const ocWorkspaceHookShadow = ocDefaultWs === null
    ? {
      kind: 'unproven' as const,
      detail: 'OpenClaw paths are unresolvable — the default agent workspace, and any hook shadowing inside it, cannot be probed',
    }
    : 'unresolvable' in ocDefaultWs
      ? {
        kind: 'unproven' as const,
        detail: `the default agent workspace is unresolvable (${ocDefaultWs.unresolvable}) — a workspace hook there could shadow the managed cortex-memory hook and cannot be ruled out`,
      }
      : probeOpenClawWorkspaceHookShadow(ocDefaultWs.path, HOOK_FILES, hookFilesStale, hookSourceAvailable());
  // #393 SOL r6 B2: the MANAGED hooks dir obeys the same loader rules as a
  // workspace source — a package.json inside cortex-memory redirects the
  // definitions away from the byte-current root set, and a sibling dir can
  // claim the name via manifest or frontmatter.
  const ocManagedHookClaim = stateRoot.root === null
    ? {
      kind: 'unproven' as const,
      detail: 'OpenClaw paths are unresolvable — the managed hooks dir cannot be probed for manifest redirects or name claims',
    }
    : probeOpenClawHooksDirClaim(path.join(stateRoot.root, 'hooks'), HOOK_FILES, hookFilesStale, hookSourceAvailable());
  const runtimes: HostRuntimeEvidence[] = [
    resolveOpenClawEvidence(
      {
        config: ocConfig,
        scHook: stateRoot.root === null
          ? 'unreadable'
          : probeOpenClawScHookArtifacts(
            path.join(stateRoot.root, 'hooks', 'cortex-memory'),
            HOOK_FILES,
            hookFilesStale,
            hookSourceAvailable(),
          ),
        scAutoMemory: cfg.openclawAuto,
        workspaces: ocWorkspaces.paths.map((ws) => ({
          path: ws,
          agentsMd: readTextProbe(path.join(ws, 'AGENTS.md')),
          // Both spellings: OpenClaw bootstraps MEMORY.md AND memory.md
          // (#393 SOL r2 B1). On a case-insensitive filesystem these stat the
          // same file twice, which is harmless duplicate proof, not error.
          memoryFiles: [
            artifactProbe(path.join(ws, 'MEMORY.md')),
            artifactProbe(path.join(ws, 'memory.md')),
          ],
        })),
        workspaceScanComplete: ocWorkspaces.complete,
        declared: declared('openclaw'),
        requiredBins: openClawRequiredBinsProbe(),
        workspaceHookShadow: ocWorkspaceHookShadow,
        managedHookDirClaim: ocManagedHookClaim,
        ...(ocLegacyConfig ? { legacyConfig: ocLegacyConfig } : {}),
        ...(ocUnresolvable ? { pathOverrideUnresolvable: ocUnresolvable } : {}),
      },
      ctx,
    ),
    resolveClaudeCodeEvidence(
      (() => {
        const scan = scanClaudeNativeStores(home);
        return {
          // Through the validated target: a refused link is unreadable evidence, not read.
          settings: (() => {
            try {
              return readJsonProbe(checkedSettingsFile(claudeSettingsTarget(home)));
            } catch (err) {
              return { kind: 'unreadable' as const, detail: err instanceof Error ? err.message : String(err) };
            }
          })(),
          nativeStores: scan.stores,
          storeScanComplete: scan.scanComplete,
          // Shape-valid commands must also RESOLVE cleanly (#393 SOL r2 B3).
          commandTrust: hookCommandTrust,
          declared: declared('claude_code'),
        };
      })(),
      ctx,
    ),
    resolveHermesEvidence(
      (() => {
        const text = readTextProbe(path.join(home, '.hermes', 'config.yaml'));
        const profileScan = scanHermesProfiles(home);
        return {
          config: text.kind === 'present'
            ? { kind: 'present' as const, value: parseHermesMemoryBlock(text.value) }
            : text,
          profiles: profileScan.profiles,
          profileScanComplete: profileScan.scanComplete,
          scPluginInstalled: probePath(path.join(home, '.hermes', 'plugins', 'shieldcortex')).kind === 'present',
          nativeArtifacts: [
            artifactProbe(path.join(home, '.hermes', 'memories', 'MEMORY.md')),
            artifactProbe(path.join(home, '.hermes', 'MEMORY.md')),
            ...profileScan.artifacts,
          ],
          declared: declared('hermes'),
        };
      })(),
      ctx,
    ),
  ];

  const verdict = evaluateHostContract({
    plane: cfg.plane,
    injectConfigured: cfg.injectConfigured,
    injectMode: cfg.injectMode,
    injectModeLegal: cfg.injectModeLegal,
    injectModeExplicit: cfg.injectModeExplicit,
    nativeContract: cfg.nativeContract === 'sc_only' || cfg.nativeContract === 'disable_native_inject'
      ? cfg.nativeContract
      : null,
    postureRaw: cfg.posture,
    postureTrusted: hasTrustedMemorySidecarPosture(raw, configPath),
    postureIllegal: cfg.postureIllegal,
    declaredRuntimesIllegal: cfg.declaredRuntimesIllegal,
    runtimes,
    nowMs,
  });

  return {
    label,
    status: verdict.status,
    message: verdict.message,
    ...(verdict.fix ? { fix: verdict.fix } : {}),
  };
}

async function checkMemoryCaptureDist(): Promise<CheckResult[]> {
  const distResult = await runMemoryCaptureDistCheck(resolveSelfInstallDir());
  const dropsResult = runMemoryCaptureDropsCheck(getDbPath());
  return [distResult, dropsResult];
}

// ── Check 10: Brain-worker freshness (#45) ────────────────
/**
 * The MCP server starts a lite-profile brain worker on connect (v4.14.0).
 * Each light tick writes to ~/.shieldcortex/state/worker.json. If the
 * timestamp is missing or older than 30 min, consolidation has likely
 * stalled — STM won't graduate to LTM.
 */
function isPidAlive(pid: number): boolean | null {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ESRCH') return false; // No such process — definitely dead
    if (code === 'EPERM') return true;  // Process exists but owned by another user
    return null;                         // Unknown — don't make claims
  }
}

function workerRecoveryFix(): string {
  // The right recovery is platform-dependent. On a headless Linux host (most
  // common shape: OpenClaw + bot user, no Claude Code), the durable answer
  // is `service install --headless` plus `loginctl enable-linger`. On macOS
  // and on dev machines running Claude Code, restarting the editor spawns
  // a fresh MCP-bound worker.
  if (process.platform === 'linux') {
    return 'For persistence, run `shieldcortex service install --headless` (recommended on headless hosts) or restart Claude Code';
  }
  return 'Restart Claude Code (spawns a fresh MCP-hosted worker), or run `shieldcortex service install` to start — or restart — the supervised launchd service';
}

// worker.json is last-writer-wins: an MCP-hosted worker dies with its Claude
// Code session and leaves its dead pid in the file until a surviving worker's
// next tick overwrites it — up to MCP_LIGHT_TICK_INTERVAL_MS for mcp-profile
// survivors. Within that window (plus slack) a dead pid is expected churn,
// not a failure.
const WORKER_TAKEOVER_GRACE_MS = MCP_LIGHT_TICK_INTERVAL_MS + 5 * 60 * 1000;

/**
 * "No worker.json" means two different things depending on whether the product
 * has ever run on this box.
 *
 * With no database either, nothing has run yet — the worker starts with the
 * first ShieldCortex session, so its absence is the normal state of a fresh
 * install and a ⚠️ there is the same false alarm as ❌ Database (#129).
 *
 * With a database present, something HAS run and the worker still never
 * recorded a tick — that is a real gap, and still warns.
 */
export function missingWorkerStateResult(databaseExists: boolean): CheckResult {
  if (!databaseExists) {
    return {
      label: 'Brain worker',
      status: 'info',
      message: 'not started yet — starts with your first ShieldCortex session',
      fix: workerRecoveryFix(),
    };
  }
  return {
    label: 'Brain worker',
    status: 'warn',
    message: 'no worker.json — worker has not run yet',
    fix: workerRecoveryFix(),
  };
}

export async function checkBrainWorker(): Promise<CheckResult> {
  if (process.env.SHIELDCORTEX_DISABLE_WORKER === '1') {
    return {
      label: 'Brain worker',
      status: 'info',
      message: 'disabled via SHIELDCORTEX_DISABLE_WORKER=1',
    };
  }
  const statePath = path.join(getShieldCortexDir(), 'state', 'worker.json');
  const stateProbe = probePath(statePath);
  if (stateProbe.kind === 'denied' || stateProbe.kind === 'error') {
    // Unreadable state is not "the worker has not run yet" (#132).
    return unreadableResult('Brain worker', statePath, stateProbe);
  }
  if (stateProbe.kind === 'absent') {
    // isAbsent, not existsSync: an unreadable database means something HAS
    // been installed here, so a missing worker.json is a real gap, not the
    // fresh-install state.
    return missingWorkerStateResult(!isAbsent(getDbPath()));
  }
  try {
    const raw = JSON.parse(fs.readFileSync(statePath, 'utf-8')) as {
      pid?: number;
      profile?: string;
      lastLightTick?: string;
    };
    const last = raw.lastLightTick ? new Date(raw.lastLightTick) : null;
    if (!last || Number.isNaN(last.getTime())) {
      return {
        label: 'Brain worker',
        status: 'warn',
        message: 'worker.json present but lastLightTick missing/invalid',
        fix: workerRecoveryFix(),
      };
    }
    const ageMs = Date.now() - last.getTime();
    const ageMin = Math.round(ageMs / 60000);
    const pid = typeof raw.pid === 'number' ? raw.pid : null;
    const profile = raw.profile ?? '?';

    // Pid liveness changes the meaning of staleness. A stale tick from a
    // *dead* process is a different failure mode than a stale tick from a
    // *running* process — only the first means "the worker crashed and
    // nothing's coming". The fix-hint diverges accordingly.
    const alive = pid != null ? isPidAlive(pid) : null;
    if (pid != null && alive === false) {
      // Grace applies only to mcp-profile hosts: they die with their Claude
      // Code window, so a dead pid inside one takeover window is expected
      // churn. A dead full-profile host (dashboard/api/worker — typically
      // supervised) is a real failure, and a future-dated tick (clock skew)
      // proves nothing — both warn immediately.
      if (profile === 'mcp' && ageMs >= 0 && ageMs <= WORKER_TAKEOVER_GRACE_MS) {
        return {
          label: 'Brain worker',
          status: 'info',
          message: `host pid ${pid} exited (last tick ${ageMin}m ago, profile=${profile}) — expected when a Claude Code session closes; if another ShieldCortex process is running, its worker takes over on its next tick (≤${Math.round(MCP_LIGHT_TICK_INTERVAL_MS / 60000)} min). Re-run doctor to confirm`,
        };
      }
      return {
        label: 'Brain worker',
        status: 'warn',
        message: `process gone (pid ${pid} dead, last tick ${ageMin}m ago, profile=${profile}) and no surviving worker has taken over`,
        fix: workerRecoveryFix(),
      };
    }
    if (ageMs > 30 * 60 * 1000) {
      return {
        label: 'Brain worker',
        status: 'warn',
        message: `last tick ${ageMin}m ago (profile=${profile}, pid=${pid ?? '?'}${alive === true ? ', alive' : ''})`,
        fix: alive === true
          ? 'Worker process alive but ticks stalled — restart Claude Code or `shieldcortex service repair`'
          : workerRecoveryFix(),
      };
    }
    return {
      label: 'Brain worker',
      status: 'pass',
      message: `last tick ${ageMin}m ago (profile=${profile}, pid=${pid ?? '?'})`,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Brain worker', status: 'warn', message: `check failed — ${msg}` };
  }
}

// ── Check 11: Project-key consistency (#42) ───────────────
/**
 * Detects rows tagged with both legacy basename keys and canonical
 * owner-repo keys (the symptom of pre-v4.14.0 stop-hook writes). If any
 * basename collides with a `<something>-<basename>` form already in the
 * DB, point the user at `repair-project-keys`.
 */
export interface ProjectKeyCollision {
  legacy: string;
  /** First canonical candidate — the auto-fix target when unambiguous. */
  canonical: string;
  /** Every canonical key ending in `-<legacy>`; >1 means ambiguous. */
  candidates: string[];
}

export interface ProjectKeyScan {
  keyCount: number;
  collisions: ProjectKeyCollision[];
  /** True when a colliding legacy key has rows outside long_term/episodic. */
  needsStm: boolean;
}

/**
 * Shared collision scanner behind both the doctor check and
 * `doctor --fix-project-keys`. A key is "legacy-looking" when it has no
 * hyphen (a raw cwd basename); it collides when another key ends with
 * `-<legacy>` (the canonical owner-repo form).
 */
export function scanProjectKeyCollisions(dbPath: string = getDbPath()): ProjectKeyScan {
  const Database = require('better-sqlite3');
  const db = new Database(dbPath, { readonly: true });
  try {
    const rows = db
      .prepare("SELECT DISTINCT project FROM memories WHERE project IS NOT NULL AND project != ''")
      .all() as Array<{ project: string }>;
    const keys = rows.map((r) => r.project);
    const collisions: ProjectKeyCollision[] = [];
    for (const candidate of keys) {
      if (candidate.includes('-')) continue;
      const suffix = `-${candidate}`;
      const candidates = keys.filter((k) => k !== candidate && k.endsWith(suffix));
      if (candidates.length > 0) {
        collisions.push({ legacy: candidate, canonical: candidates[0], candidates });
      }
    }
    const stmProbe = db.prepare(
      "SELECT COUNT(*) AS n FROM memories WHERE project = ? AND type NOT IN ('long_term', 'episodic')"
    );
    const needsStm = collisions.some((c) => (stmProbe.get(c.legacy) as { n: number }).n > 0);
    return { keyCount: keys.length, collisions, needsStm };
  } finally {
    db.close();
  }
}

/**
 * Auto-heal for the project-key collision warning: apply the repair doctor
 * already computed, restricted to unambiguous collisions (exactly one
 * canonical candidate). Ambiguous ones are left for a human `--map` call.
 * Delegates to `repairProjectKeys` so backup + JSON rewrite log apply.
 */
export async function fixProjectKeyCollisions(
  opts: { dbPath?: string } = {}
): Promise<{ applied: number; skippedAmbiguous: number; remaining: number; backupPath?: string }> {
  const dbPath = opts.dbPath ?? getDbPath();
  const scan = scanProjectKeyCollisions(dbPath);
  const unambiguous = scan.collisions.filter((c) => c.candidates.length === 1);
  const skippedAmbiguous = scan.collisions.length - unambiguous.length;
  if (unambiguous.length === 0) {
    return { applied: 0, skippedAmbiguous, remaining: scan.collisions.length };
  }
  const map = Object.fromEntries(unambiguous.map((c) => [c.legacy, c.canonical]));
  const { repairProjectKeys } = await import('./migrate-legacy.js');
  const report = await repairProjectKeys({
    dbPath,
    map,
    includeStm: scan.needsStm,
    execute: true,
    noConfirm: true,
  });
  const remaining = scanProjectKeyCollisions(dbPath).collisions.length;
  return { applied: report.applied, skippedAmbiguous, remaining, backupPath: report.backupPath };
}

export async function checkProjectKeyConsistency(): Promise<CheckResult> {
  const dbPath = getDbPath();
  if (!fs.existsSync(dbPath)) {
    return { label: 'Project keys', status: 'info', message: 'skipped (no DB yet)' };
  }
  try {
    const { keyCount, collisions, needsStm } = scanProjectKeyCollisions(dbPath);
    if (collisions.length === 0) {
      return { label: 'Project keys', status: 'pass', message: `${keyCount} distinct, no legacy/canonical collisions` };
    }
    const example = collisions.slice(0, 3).map((c) => `${c.legacy} ↔ ${c.canonical}`).join('; ');
    const more = collisions.length > 3 ? ` (+${collisions.length - 3} more)` : '';
    // Doctor already knows both sides of each collision, so hand the user
    // a runnable command with explicit --map pairs rather than a <root>
    // placeholder. The repair tool defaults to long_term/episodic rows;
    // when a colliding legacy key has rows outside that scope the default
    // repair leaves them behind and this warning survives it — suggest
    // --include-stm in that case.
    const mapFlags = collisions
      .map((c) => {
        const pair = `${c.legacy}=${c.canonical}`;
        return `--map ${/\s/.test(pair) ? `"${pair}"` : pair}`;
      })
      .join(' ');
    return {
      label: 'Project keys',
      status: 'warn',
      message: `${collisions.length} legacy/canonical collision(s): ${example}${more}`,
      fix: `Run \`shieldcortex doctor --fix-project-keys\` to auto-repair, or \`shieldcortex memories repair-project-keys ${mapFlags}${needsStm ? ' --include-stm' : ''}\` (dry-run by default; add --execute to apply)`,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Project keys', status: 'warn', message: `check failed — ${msg}` };
  }
}

// ── Check 12: Hook timeouts (#43) ─────────────────────────
/**
 * Compares each ShieldCortex hook's timeout in ~/.claude/settings.json
 * against the canonical values written by `shieldcortex setup`. Catches
 * the v4.13.x silent-recall failure mode where users on a hand-edited
 * settings.json still ran with `UserPromptSubmit.timeout: 2`. The expected
 * PreToolUse value is this install's own (canonicalHookTimeouts), so a 30 s
 * entry is healthy wherever a call cannot be held (#853). A longer one is
 * mentioned and left alone.
 */
export async function checkHookTimeouts(lookups: DoctorSettingsRowLookups = {}): Promise<CheckResult> {
  const { canonicalHookTimeouts } = await (lookups.settingsHooks ?? loadSettingsHooks)();
  const timeouts = canonicalHookTimeouts({ ownState: true });
  // Checked after the import, right before the read: no await in between.
  const target = (lookups.settingsPath ?? doctorClaudeSettingsPath)('Hook timeouts');
  if ('refused' in target) return target.refused;
  const settingsPath = target.path;
  if (!fs.existsSync(settingsPath)) {
    return { label: 'Hook timeouts', status: 'info', message: 'skipped (settings.json not found)' };
  }
  try {
    const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf-8')) as {
      hooks?: Record<string, Array<{ hooks?: Array<{ command?: string; timeout?: unknown }> }>>;
    };
    const hooks = settings.hooks ?? {};
    const drift: string[] = [];
    const longer: string[] = [];
    for (const [name, expected] of Object.entries(timeouts)) {
      const entries = hooks[name];
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        for (const h of entry?.hooks ?? []) {
          if (!isOwnedHookCommand(h?.command)) continue;
          if (h.timeout === undefined) continue;
          if (typeof h.timeout !== 'number' || !Number.isFinite(h.timeout) || h.timeout <= 0) {
            // Claude Code's schema wants a positive number; it does not load the hook otherwise.
            drift.push(`${name}=${JSON.stringify(h.timeout)} (not a value Claude Code accepts; canonical ${expected}s)`);
          } else if (h.timeout < expected) {
            drift.push(`${name}=${h.timeout}s (canonical ${expected}s)`);
          } else if (name === 'PreToolUse' && h.timeout > expected) {
            longer.push(`${name}=${h.timeout}s is longer than the ${expected}s this install needs; left as it is`);
          }
        }
      }
    }
    if (drift.length === 0) {
      return { label: 'Hook timeouts', status: 'pass', message: ['all canonical', ...longer].join('; ') };
    }
    return {
      label: 'Hook timeouts',
      status: 'warn',
      message: `not canonical: ${drift.join(', ')}`,
      fix: 'Re-run `shieldcortex setup claude` to restore canonical timeouts',
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Hook timeouts', status: 'info', message: `check skipped — ${msg}` };
  }
}

// ── Check: approval route (#853) ──────────────────────────
/**
 * #853 ruling §3 as amended (issuecomment-7940762260): under enforce, a headless
 * session whose approvals have NO card route has its approvable calls DENIED,
 * never silently, and doctor must say so in red. With a card
 * route, a hook timeout too short to hold safely means those calls are
 * denied instead of held; that is a warning.
 */
export async function checkApprovalRoute(): Promise<CheckResult> {
  const label = 'Approval route';
  try {
    // The enforced view, as checkActionGuard reads it (#501 / #647), and the
    // same answer setup used to size the hook timeout.
    const { holdEligibility, readEnforcedActionGuard } = await import('../defence/iron-dome/hold-eligibility.js');
    const guard = readEnforcedActionGuard();
    const hold = holdEligibility(guard);
    if (!hold.eligible && hold.reason === 'guard-off') return { label, status: 'info', message: 'skipped (Action Guard off)' };
    if (!hold.eligible && hold.reason === 'watch-only') {
      return { label, status: 'info', message: 'advisory posture: approvable calls are allowed and logged, never held' };
    }
    const notify = isConfigBlock(guard.notify) ? guard.notify : null;
    const notifyOn = notify?.enabled === true;
    const routed = notifyOn && notify?.openclaw === true;
    // #853 Option A: a usable webhook (the operator's Telegram/chat bridge)
    // carries the #815 approval card, so it IS a route — headless approvable
    // calls are denied with the card, never advisory. Same test as the hook:
    // a URL that does not survive normalisation delivers nothing.
    const webhookRouted = notifyOn && normaliseWebhookUrl(notify?.webhookUrl) !== undefined;
    if (!routed && !webhookRouted) {
      return {
        label,
        status: 'fail',
        message: 'approvals have no route — under enforce, headless approvable calls are denied (with the reason and an audit row), because nobody can be asked',
        fix: 'Configure an approval-card route: set actionGuard.notify.enabled to true and either actionGuard.notify.openclaw to true (with a reachable `openclaw` gateway) or a valid actionGuard.notify.webhookUrl',
      };
    }
    if (!routed) {
      return {
        label,
        status: 'pass',
        message: 'webhook card route configured; headless approvable calls are denied with the approval card sent to the webhook (not held — set actionGuard.notify.openclaw, then re-run `shieldcortex setup claude`, to hold them)',
      };
    }
    // Where setup keeps the standard timeout, re-running it is not the fix.
    if (!hold.eligible) {
      if (hold.reason === 'enforce-when-ready') {
        return { label, status: 'info', message: 'card route configured, but the guard is set to enforce when ready — setup keeps the standard hook timeout in that mode, so once it enforces, headless approvable calls are denied, not held' };
      }
      if (hold.reason === 'openclaw-missing') {
        return {
          label,
          status: 'warn',
          message: 'card route configured, but no `openclaw` binary was found where the hook looks — headless approvable calls are denied, not held',
          fix: 'Install OpenClaw (or set SHIELDCORTEX_OPENCLAW_BIN for Claude Code), then re-run `shieldcortex setup claude`',
        };
      }
      return {
        label,
        status: 'warn',
        message: 'card route configured, but holds need the Claude Code command line from /proc (Linux) — on this platform headless approvable calls are denied, not held',
      };
    }
    const held = await import('../defence/iron-dome/held-action.js');
    // No live harness here: report what the settings files say. The hook
    // itself additionally requires the harness argv (and holds nothing
    // without it).
    const timeout = held.readPreToolHookTimeout({ projectDir: process.env.CLAUDE_PROJECT_DIR, assumeNoArgvFlags: true });
    const window = held.holdWindowMs({ holdSeconds: hold.holdSeconds, hookTimeoutSeconds: timeout.seconds, elapsedMs: 0 });
    if (window === 0) {
      return {
        label,
        status: 'warn',
        message: timeout.seconds === null
          ? 'card route configured, but no Claude Code pre-tool hook timeout was found — headless approvable calls are denied, not held'
          : `card route configured, but the pre-tool hook timeout (${timeout.seconds}s) is too short to hold — holding is not available until setup is re-run, and until then headless approvable calls are denied`,
        fix: timeout.reason === 'entry-without-timeout'
          ? `Set "timeout": ${hold.timeoutSeconds} on the ShieldCortex PreToolUse hook in your Claude settings by hand (setup does not add one to an existing entry)`
          : `Re-run \`shieldcortex setup claude\` (pre-tool timeout ${hold.timeoutSeconds}s)`,
      };
    }
    return { label, status: 'pass', message: `card route configured; headless approvable calls are held up to ${Math.round(window / 1000)}s` };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'info', message: `check skipped — ${msg}` };
  }
}

// ── Check 12b: Hook fail-closed (onFailure) ────────────────────────
/**
 * Compares `onFailure` on the ShieldCortex PreToolUse hook in
 * ~/.claude/settings.json with the canonical value `shieldcortex setup`
 * writes (CANONICAL_HOOK_ON_FAILURE: fail closed when the pre-tool hook fails
 * or times out), and the installed Claude Code with the build that applies the
 * field (CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR).
 *
 * It never passes on settings alone: only a hook Claude Code runs as the
 * guard counts (synchronous, `type: "command"`, every tool, our command; see
 * inspectPreToolUseHooks), and only on a build known to apply the field. A
 * missing value is drift that `setup claude` / `update` / `repair` rewrite; an
 * explicit "continue" is the operator's and is only reported; any other value
 * is not one Claude Code accepts. On "block" the row also names what it
 * costs: while the hook cannot run, Claude Code blocks every tool call.
 */
export function runHookFailurePolicyCheck(
  settingsPath: string,
  canonical: Readonly<Record<string, string>>,
  ctx: {
    /** The detected Claude Code build: null when none is on PATH. */
    cli: ClaudeCodeInstall | null;
    /** An OS policy lock pins the guard on, so `enabled:false` is not an off switch. */
    lockActive?: boolean;
  },
): CheckResult {
  const label = 'Hook fail-closed';
  if (!fs.existsSync(settingsPath)) {
    return { label, status: 'info', message: 'skipped (settings.json not found)' };
  }
  try {
    const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf-8')) as unknown;
    const expected = canonical.PreToolUse;
    if (expected === undefined) return { label, status: 'info', message: 'no hook sets a canonical onFailure' };
    const views = inspectPreToolUseHooks(settings);
    if (views.length === 0) {
      return { label, status: 'info', message: 'no ShieldCortex PreToolUse hook is wired' };
    }
    // The file's own hooks switch comes first: with it on, no hook here runs,
    // whatever the entries say. ShieldCortex never changes it.
    const switchedOff = hooksSwitchedOff(settings);
    if (switchedOff) {
      return {
        label,
        status: 'fail',
        message: switchedOff.malformed
          ? `configured but not attested: ${tildify(settingsPath)} sets disableAllHooks to ${JSON.stringify(switchedOff.value)}, which Claude Code does not accept (true or false)`
          : `configured but disabled: ${tildify(settingsPath)} sets disableAllHooks: true, so Claude Code runs no hook from this file and the guard does not run`,
        fix: `Remove disableAllHooks from ${tildify(settingsPath)} by hand if you want the guard; ShieldCortex leaves it as it is`,
        ...(switchedOff.malformed ? {} : { failNote: { mayBeDeliberate: true as const } }),
      };
    }
    const setup = 'Run `shieldcortex setup claude` (or `shieldcortex update` / `shieldcortex repair`)';
    const effective = views.filter(isGuardView);
    const displaced = views.filter((v) => v.problems.length === 0 && v.displacedBy !== undefined);
    const invalidTimeout = views.filter((v) => v.problems.length === 0 && v.displacedBy === undefined && v.invalidTimeout !== undefined);
    const ineffective = views.filter((v) => v.problems.length > 0);
    if (effective.length === 0) {
      if (displaced.length > 0) {
        return {
          label,
          status: 'fail',
          message: `the ShieldCortex PreToolUse entry is replaced: ${whyNotGuard(displaced[0]!)}. Claude Code keeps the last hook with a given command, so the guard does not run as configured`,
          fix: `${setup} to add the canonical entry after it, or remove that later entry from ${tildify(settingsPath)} by hand`,
        };
      }
      if (invalidTimeout.length > 0) {
        return {
          label,
          status: 'warn',
          message: `the ShieldCortex PreToolUse entry would not run as the guard (${whyNotGuard(invalidTimeout[0]!)})`,
          fix: `${setup} to restore its timeout`,
        };
      }
      return {
        label,
        status: 'warn',
        message: `the ShieldCortex PreToolUse entry would not run as the guard (${whyNotGuard(ineffective[0]!)}), so its onFailure is not attested`,
        fix: `${setup} to add the canonical entry, then remove the old one from ${tildify(settingsPath)} by hand`,
      };
    }
    const defaultNote = 'Claude Code applies its default, "continue": when the hook fails to start or times out, Claude Code goes on with the tool call';
    if (effective.some((v) => v.onFailure === undefined)) {
      return {
        label,
        status: 'warn',
        message: `PreToolUse has no onFailure, so ${defaultNote}`,
        fix: `${setup} to set onFailure: "${expected}" (applied by Claude Code ${CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR} and later, per its changelog)`,
      };
    }
    const odd = effective.find((v) => v.onFailure !== 'continue' && v.onFailure !== expected);
    if (odd) {
      return {
        label,
        status: 'warn',
        message: `PreToolUse has onFailure: ${JSON.stringify(odd.onFailure)}, which is not a value Claude Code accepts ("continue" or "block")`,
        fix: `Set it to "${expected}" by hand in ${tildify(settingsPath)}`,
      };
    }
    if (effective.some((v) => v.onFailure === 'continue')) {
      return {
        label,
        status: 'warn',
        message: `PreToolUse is set to onFailure: "continue" in settings.json, so ${defaultNote}`,
        fix: `Remove that onFailure field and run \`shieldcortex setup claude\`, or set it to "${expected}" by hand`,
      };
    }
    if (ineffective.length > 0) {
      // A leftover that does not replace the guard entry (an earlier
      // duplicate, or a different shell, args or if): drift, not a gap.
      return {
        label,
        status: 'warn',
        message: `the guard entry runs, but another ShieldCortex PreToolUse entry would not run as the guard (${whyNotGuard(ineffective[0]!)}); it does not replace the guard entry`,
        fix: `Remove that entry from ${tildify(settingsPath)} by hand if you no longer need it`,
      };
    }
    const applies = onFailureApplies(ctx.cli);
    if (applies === 'no') {
      const upgrade = upgradeCommandFor(ctx.cli!.channel);
      return {
        label,
        status: 'warn',
        message:
          `PreToolUse sets onFailure: "${expected}", but Claude Code ${ctx.cli!.version} predates ` +
          `${CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR}, the first build that applies it per the Claude Code ` +
          `changelog: fail-closed is not supported on this build`,
        fix: `Upgrade Claude Code: \`${upgrade}\``,
      };
    }
    if (applies === 'unknown') {
      const why = ctx.cli === null
        ? 'Claude Code was not found on PATH'
        : `could not read a version from \`${ctx.cli.binPath} --version\``;
      return {
        label,
        status: ctx.cli === null ? 'info' : 'warn',
        message:
          `PreToolUse sets onFailure: "${expected}", but fail-closed is unverified: ${why}, and only ` +
          `Claude Code ${CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR} and later apply the field`,
        fix: `Run \`claude --version\` by hand; below ${CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR}, upgrade Claude Code`,
      };
    }
    const offSwitch = ctx.lockActive
      ? 'a policy lock pins the guard on here, so actionGuard.enabled:false does not turn the guard off'
      : 'actionGuard.enabled:false turns the guard off while the hook can still start';
    return {
      label,
      status: 'pass',
      message:
        `PreToolUse fails closed in ${tildify(settingsPath)} (onFailure: "${expected}"; Claude Code applies ` +
        `the field from ${CLAUDE_CODE_HOOK_ON_FAILURE_FLOOR} per its changelog, and this host runs ` +
        `${ctx.cli!.version}). This row reads that one file: project, local and managed Claude Code ` +
        `settings, which Claude Code merges with it, are not inspected. While the hook cannot start or ` +
        `answer, Claude Code blocks EVERY tool call, even with the guard off: fix ShieldCortex, or set ` +
        `this entry's onFailure to "continue" by hand (setup, update and repair keep that choice; while ` +
        `another ShieldCortex hook remains in this file, update and repair add a deleted entry back). ` +
        `If Claude Code skips this file due to a settings error, the guard does not run. ` +
        `Off switch: ${offSwitch}.`,
    };
  } catch (err: unknown) {
    // Unreadable or unparseable: Claude Code cannot load hooks from it either.
    const msg = err instanceof Error ? err.message : String(err);
    return {
      label,
      status: 'warn',
      message: `not attested: ${tildify(settingsPath)} could not be read as JSON (${msg}), so whether the guard runs is unknown`,
      fix: `Fix ${tildify(settingsPath)}, then run \`shieldcortex doctor\` again`,
    };
  }
}

/**
 * `doctor --repair`'s Claude Code hook pass, on `home` (the home the host
 * table was scanned for, which is this process's own): when its settings file
 * carries a hook ShieldCortex wrote (claudeHooksWiredState, the decision
 * update and repair use), reconcile it; otherwise do nothing and leave wiring
 * to the consent flow. Exported for its test.
 */
export function doctorReconcileClaudeHooks(home: string): { ran: boolean; line: string | null } {
  try {
    const target = claudeSettingsTarget(home, { ownState: true });
    const summary = reconcileWiredClaudeHooks(target);
    return summary
      ? { ran: true, line: `Claude Code hooks reconciled in ${target.path}.` }
      : { ran: false, line: null };
  } catch (err) {
    return { ran: false, line: `Claude Code hooks: could not reconcile — ${err instanceof Error ? err.message : String(err)}` };
  }
}

export async function checkHookFailurePolicy(lookups: DoctorSettingsRowLookups = {}): Promise<CheckResult> {
  const { CANONICAL_HOOK_ON_FAILURE } = await (lookups.settingsHooks ?? loadSettingsHooks)();
  let lockActive = false;
  try {
    const status = describePolicyLock(readPolicyLock({ audit: false, warn: false })).status;
    lockActive = status === 'locked' || status === 'unverifiable';
  } catch { /* unreadable: the policy lock row says so */ }
  const cli = (lookups.claudeCode ?? detectedClaudeCode)();
  // Checked last, right before the read: no lookup in between.
  const target = (lookups.settingsPath ?? doctorClaudeSettingsPath)('Hook fail-closed');
  if ('refused' in target) return target.refused;
  return runHookFailurePolicyCheck(
    target.path,
    CANONICAL_HOOK_ON_FAILURE,
    { cli, lockActive },
  );
}

// ── Check: recall lane pin (#718 / #722) ─────────────────
/**
 * Prompt recall scopes itself by lane (interactive / cron / automation /
 * subagent). Lanes are detected from markers that OpenClaw's own prompt
 * builders write; a scheduler outside OpenClaw (systemd timer, crontab, CI)
 * writes none, so its turns look interactive and get the owner's full recall.
 * SHIELDCORTEX_RECALL_LANE pins the lane for such a job. An unrecognised
 * value fails safe in the hook — the turn is treated as `automation` (#722
 * review R4): no recall by default, PUBLIC rows only where
 * `recallLanes.automation.recall` is true (#729) — which is worth a WARN: the
 * operator meant some lane, and it is not the one they get.
 */
const RECALL_LANES = ['interactive', 'cron', 'automation', 'subagent'] as const;

export function checkRecallLanePin(env: NodeJS.ProcessEnv = process.env): CheckResult {
  const label = 'Recall lane';
  const raw = env.SHIELDCORTEX_RECALL_LANE;
  const pinned = String(raw ?? '').trim().toLowerCase();
  if (pinned && (RECALL_LANES as readonly string[]).includes(pinned)) {
    return { label, status: 'info', message: `pinned to "${pinned}" by SHIELDCORTEX_RECALL_LANE in this environment` };
  }
  if (pinned) {
    return {
      label,
      status: 'warn',
      message: `SHIELDCORTEX_RECALL_LANE="${String(raw).trim()}" is not a lane — prompt recall treats every turn in this environment as automation until it is fixed (no recall by default; PUBLIC rows only if recallLanes.automation.recall is true)`,
      fix: `Set SHIELDCORTEX_RECALL_LANE to one of: ${RECALL_LANES.join(', ')}`,
    };
  }
  return {
    label,
    status: 'info',
    message: 'detected from OpenClaw prompt markers. Jobs launched by another scheduler (systemd, crontab, CI) '
      + 'carry no marker and recall as interactive — set SHIELDCORTEX_RECALL_LANE=cron (or automation) in that job\'s environment.',
  };
}

// ── Check: repeated recall top-k (#717) ─────────────────
/**
 * WARN when the newest interactive prompt-recall runs all returned the same
 * non-empty top-k candidate set — #717's envelope-dominated query signature.
 * The evaluation lives in recall-repetition.ts; this only words the verdict.
 *
 * Every message is fixed text plus counts: no prompt, title, path, id or hash.
 * Nothing here is a PASS unless a full sample was read, and the WARN names no
 * command — repetition is evidence to look at, not a fault with a known fix.
 */
export const RECALL_REPETITION_LABEL = 'Recall repetition';

const SLOT_PROBLEM_TEXT: Record<SlotProblem, string> = {
  corrupt: 'not valid JSON',
  unreadable: 'unreadable',
  oversized: 'oversized',
  unsafe: 'not a regular file',
  malformed: 'malformed',
  budget: 'over the read budget',
  missing: 'missing with older entries behind it',
};

export function recallRepetitionResult(v: RecallRepetitionVerdict): CheckResult {
  const label = RECALL_REPETITION_LABEL;
  switch (v.kind) {
    case 'absent':
      return { label, status: 'info', message: 'no recall log yet — repeated top-k sets not checked' };
    case 'unavailable':
      return {
        label,
        status: 'info',
        message: v.reason === 'unsafe'
          ? 'recall log is not a plain directory — not read, repeated top-k sets not checked'
          : 'recall log could not be read — repeated top-k sets not checked',
      };
    case 'incomplete': {
      const parts = (Object.keys(v.problems) as SlotProblem[]).map((p) => SLOT_PROBLEM_TEXT[p]);
      return {
        label,
        status: 'info',
        message: `recall log sample incomplete — an entry was ${parts.join(', ')} after ${v.interactiveRuns} `
          + 'interactive run(s) — repeated top-k sets not checked',
      };
    }
    case 'insufficient': {
      const skipped = v.otherLaneRuns + v.unknownLaneRuns;
      return {
        label,
        status: 'info',
        message: `${v.interactiveRuns} of ${REPEAT_SAMPLE_RUNS} interactive recall runs logged`
          + (skipped > 0 ? ` (${skipped} cron/automation/subagent or unlabelled runs skipped)` : '')
          + ' — not enough to check for repeated top-k sets',
      };
    }
    case 'below-floor':
      return {
        label,
        status: 'info',
        message: `last ${v.runs} interactive recall runs share a ${v.setSize}-candidate top-k set, `
          + `below the ${REPEAT_MIN_SET_SIZE}-candidate floor for this check`,
      };
    case 'same-prompt':
      return {
        label,
        status: 'info',
        message: `last ${v.runs} interactive recall runs share a ${v.setSize}-candidate top-k set, `
          + 'but every one has the same prompt hash — the same prompt repeated, which explains it',
      };
    case 'varied':
      return {
        label,
        status: 'pass',
        message: `last ${v.runs} interactive recall runs did not all return the same non-empty top-k set`,
      };
    case 'repeated': {
      const identity = v.distinctPromptHashes === null
        ? 'prompt identity not recorded for every run'
        : `${v.distinctPromptHashes} distinct prompt hashes`;
      return {
        label,
        status: 'warn',
        message: `last ${v.runs} interactive recall runs returned the same ${v.setSize}-candidate top-k set (${identity}). `
          + 'This is repetition evidence, not a proven root cause: a recall query dominated by a message wrapper '
          + 'or envelope can do this, and so can asking about the same topic repeatedly or an unmarked '
          + 'scheduled job recalling as interactive. Compare recent recalls with what was asked before changing anything.',
      };
    }
  }
}

export async function checkRecallRepetition(
  deps: RecallRepetitionDeps = { homeDir: os.homedir() },
): Promise<CheckResult> {
  try {
    return recallRepetitionResult(evaluateRecallRepetition(deps));
  } catch {
    // Fixed text: an error message could quote a path under the home dir.
    return { label: RECALL_REPETITION_LABEL, status: 'info', message: 'recall log could not be read — repeated top-k sets not checked' };
  }
}

// ── Check: OpenClaw managed-pin drift / disabled realtime plugin ─────────────
/**
 * Detects the OpenClaw `EOVERRIDE` trap that silently disables the realtime
 * plugin on `openclaw update` (upstream openclaw/openclaw#91772).
 *
 * OpenClaw pins a plugin's shared deps in its generated project manifest's
 * `dependencies` (managed peers) but NEVER advances them, while it imports its
 * bundled workspace `overrides` afresh each release. When the two drift to
 * different versions for the same package, npm's `assertRootOverrides` throws
 * `EOVERRIDE` and OpenClaw disables the plugin (`enabled:false`) — so threat
 * telemetry silently stops. This surfaces both the pre-failure drift (so it can
 * be healed BEFORE the next update breaks it) and the already-disabled state.
 * The fix is `shieldcortex openclaw repair`.
 */
export async function checkOpenClawManagedPinDrift(
  home: string = os.homedir(),
): Promise<CheckResult> {
  const label = 'OpenClaw plugin pins';

  /**
   * PR A r6: a "could not be checked" row points to a read-only native
   * inspection. Those commands need a usable OpenClaw config, so the row
   * carries the CLI gate, whose fallback is the same fix without them.
   */
  const withInspect = (row: CheckResult): CheckResult =>
    row.fix
      ? { ...row, fix: `${row.fix} ${MANAGED_PIN_INSPECT_HINT}`, needsOpenClawCli: { subcommand: 'plugins', fallbackFix: row.fix } }
      : row;

  // PR A r6 (envelope a): the scope is judged FIRST, by the one resolver the
  // repair uses too, so a moved home, state folder, profile or config is
  // "could not be checked" — never "OpenClaw not detected" because the
  // default ~/.openclaw happens to be missing.
  // PR A r7 (Sol SF1, Opus SHOULD-FIX-1 / NIT-1): the home is the ONE
  // decision the repair's managed-pin step makes too; homes that disagree
  // with no OpenClaw under any of them are main's "not detected".
  const scope = resolveManagedPinScope(home);
  if (scope.state === 'absent') {
    return { label, status: 'info', message: 'skipped (OpenClaw not detected)' };
  }
  if (scope.state === 'unknown') {
    return withInspect({
      label,
      status: 'warn',
      message: `managed pins could not be checked: ${scope.text}`,
      fix: 'Repair\'s managed-pin step will not change anything here.',
    });
  }
  // PR A r8 (Sol B4): only ENOENT/ENOTDIR is "not detected"; a ~/.openclaw
  // that cannot be inspected (an access error) is "could not be checked".
  try {
    fs.statSync(path.join(home, '.openclaw'));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return { label, status: 'info', message: 'skipped (OpenClaw not detected)' };
    return withInspect({
      label,
      status: 'warn',
      message: 'managed pins could not be checked: ~/.openclaw could not be inspected (an access error, not a missing folder), so whether OpenClaw and the plugin are installed is unknown',
      fix: 'Repair\'s managed-pin step will not change anything here.',
    });
  }
  // PR A (F1): the measurement is the managed manifest of the copy OpenClaw
  // SELECTED, not the disk resolver's newest copy (which can be a leftover
  // project). Every read is tri-state; unknown never passes (F2).
  // PR A r5/r6: the default config, read ONCE; the policy and the
  // managed-pin selection's envelope (managed-pin only — other rows and
  // commands keep main's shared reader) both judge that one snapshot. PR A
  // r4: the verdict and its wording come from the same policy value (never
  // from a second read).
  const pinConfig = readManagedPinConfig(home, scope);
  const policy = realtimePluginPolicyFrom(pinConfig);
  const evidence = readManagedPinReplacementEvidence(home, pinConfig);
  // The repair judges the same evidence through the same helper. r25 (Sol
  // r23 B2): with the selection unknown no stand-in manifest is read.
  const { read, manifest, sourceText: source, binding } = readManagedPinEvidence(home, evidence);
  const risks = manifest ? findEoverrideRiskPins(manifest) : [];

  // #260 r12 (Sol): never offer the repair where its own target check (the
  // same function) refuses — diagnostic advice only, no repair command, and
  // no host path in the text (round 8). PR A (F3): nor where its replacement
  // preflight refuses, checked first and in the repair's own order.
  const withTarget = (row: CheckResult): CheckResult => {
    const { needsOpenClawCli: _gate, ...rest } = row;
    void _gate;
    // PR A r2: the repair changes nothing while it cannot read the plugin
    // policy, so it is not offered then either.
    if (policy.state === 'unknown') {
      return withInspect({ ...rest, fix: `Check it: \`shieldcortex openclaw status\`. Repair's managed-pin step will not change anything while the plugin policy is not read: ${policy.text}.` });
    }
    const pin = exactPluginPin(pkg.version);
    if (!pin) {
      // PR A r8 (Sol SF): what could not be checked, and the read-only hint.
      return withInspect({ ...rest, fix: 'Check it: `shieldcortex openclaw status`. Repair will not rewrite the managed pins here: this CLI\'s own version is not exact.' });
    }
    const keep = assessRealtimeReplacement(evidence, pin);
    if (!keep.replace) {
      const refused: CheckResult = {
        ...rest,
        fix:
          'Check it: `shieldcortex openclaw status`. Repair will not rewrite the managed pins here: ' +
          `${PREFLIGHT_REFUSAL[keep.why]}.\n` +
          `Repair's safety check said: ${quotedHostText(keep.summary.replace(/^left alone — /, ''))}`,
        fixNoteWithCommands: true,
      };
      // r8: every refusal for something unknown carries the read-only hint.
      return evidence.selected.state === 'unknown' || keep.why === 'unknown' ? withInspect(refused) : refused;
    }
    // r25 (Sol r23 B1): the repair compares its pin with the selected copy's
    // version TEXT, so the offer does too — the same version written another
    // way (`+local.1`) is refused there, so it is not offered here.
    const pinConflict = managedPinTextConflict(evidence.selected, pin);
    if (pinConflict) {
      return withInspect({ ...rest, fix: `Check it: \`shieldcortex openclaw status\`. Repair will not rewrite the managed pins here: ${pinConflict}.` });
    }
    // r25 (Sol r23 B2): the project from the admitted evidence (no file read),
    // as the repair binds it — never main's disk resolver, whose scan
    // plain-reads the selected copy's package.json.
    const projectDir = managedPinProjectDir(home, evidence);
    // PR A r22 (Sol r20 SF1): three-state, as the repair binds it — "not a
    // plain file" only when observed; an lstat / realpath error is a doubt.
    const target = managedManifestTargetBound(home, evidence, projectDir);
    if (target.ok) {
      // PR A r29 (Sol r27 SF1): the repair's own replacement preparation
      // (prepareManagedReplacement, from exactly the admitted bytes): offered
      // only where it succeeds; otherwise its fixed refusal reason.
      const prepared = binding
        ? prepareManagedReplacement(binding.text, pkg.version, MANAGED_FILE_MAX_BYTES)
        : { ok: false as const, reason: 'the managed project\'s package.json was not read for this check' };
      if (prepared.ok) return row;
      return withInspect({ ...rest, fix: `Check it: \`shieldcortex openclaw status\`. Repair will not rewrite the managed pins here: ${prepared.reason}.` });
    }
    // r15: the same door the repair prints when it refuses for this reason.
    // PR A (F4): that door's remedy is an `openclaw plugins install`, so the
    // row keeps the CLI gate (and votes on the config row's severity).
    if (target.why === 'no-record' && projectDir) {
      return { ...rest, fix: noRecordPinDoor(home, projectDir, manifest, pkg.version), needsOpenClawCli: { subcommand: 'plugins' } };
    }
    return withInspect({
      ...rest,
      fix: 'Check it: `shieldcortex openclaw status`. Repair will not rewrite the managed pins here: ' +
        (target.why === 'folders-disagree'
          ? 'the managed project holding this manifest is not the one holding the copy OpenClaw selected.'
          : target.why === 'folders-unverifiable'
            ? 'it could not verify the plugin folder (whether the managed project holding this manifest is the one holding the copy OpenClaw selected could not be confirmed).'
          : target.why === 'manifest-unverifiable'
            ? 'the managed project\'s package.json in the folder holding the copy OpenClaw selected could not be verified as a plain file (it could not be inspected).'
            : NOT_PLAIN_REFUSAL),
    });
  };
  // PR A r3 (Sol B4): `~`-relative against the lexical home or its real path.
  const fileLine = (file: string | undefined): string =>
    file ? `\nFile: ${quotedHostText(homeRelativePath(home, file))}` : '';
  // r4: when which copy is selected is unknown AND the plugin config was not
  // read, say why the config was not read (fixed text, no path).
  const unmeasured = (): string => describeUnmeasuredPins(read) +
    (read.state === 'unknown' && read.why === 'selection' && policy.state === 'unknown' ? ` (${policy.text})` : '');
  /** The fix for a manifest that was not measured. */
  const unmeasuredFix = (): string =>
    read.state === 'unknown' && read.kind === 'not-plain'
      ? `Check it: \`shieldcortex openclaw status\`. Repair will not rewrite the managed pins here: ${read.reason === MANIFEST_NOT_PLAIN_TEXT ? NOT_PLAIN_REFUSAL : `the managed project's package.json ${read.reason}.`}`
      : read.state === 'unknown' && read.why === 'selection'
        ? 'Check it: `shieldcortex openclaw status`. Repair\'s managed-pin step will not change anything while which copy OpenClaw selected is unknown.'
        : 'Check it: `shieldcortex openclaw status`. Repair will not rewrite managed pins it could not read.';
  const notInstalled = read.state === 'absent' && read.why === 'not-installed';
  // Confirmed: nothing installed, or the measured project has no package.json.
  const confirmedNoPins = read.state === 'absent' && read.why !== 'not-managed';
  const driftDetail = risks.length ? ` (manifest still has a version-drifted pin: ${risks.map((r) => r.name).join(', ')})` : '';
  const pinsText = (): string => manifest
    ? `${driftDetail} (pins read from ${source})`
    : `; its managed pins were not checked: ${unmeasured()}`;
  const fileText = (): string => (manifest ? '' : fileLine(read.state === 'present' ? undefined : read.file));

  // PR A r4 (Opus BLOCKER-1, SHOULD-FIX-1): the operator's policy keeps the
  // plugin out (global disable, deny, or an allow list without it). That is a
  // deliberate choice, so `warn` (as the plugin-loaded row treats a
  // deliberate disable), and the repair is not offered: its reinstall would
  // add the plugin to the allow list / remove it from deny, which overrides
  // the policy. Nothing installed is still the info skip.
  if (policy.state === 'excluded' && !notInstalled) {
    // PR A r10 (Sol SHOULD-FIX): ANY unknown evidence (which copy is
    // selected, its project, its manifest), not just an unknown selection.
    const evidenceUnknown = read.state === 'unknown';
    const excludedRow: CheckResult = {
      label,
      status: 'warn',
      message: `realtime plugin is excluded by OpenClaw's plugin policy (${POLICY_EXCLUSION_TEXT[policy.by]})${pinsText()}` + fileText(),
      // PR A r8 (Sol SF): with which copy is selected unknown, the advice is
      // the read-only inspection — no config change it could not verify.
      fix: evidenceUnknown
        ? 'Check it: `shieldcortex openclaw status`. Repair does not override OpenClaw\'s plugin policy.'
        : `Check it: \`shieldcortex openclaw status\`. Repair does not override OpenClaw's plugin policy; change ${MANAGED_PIN_CONFIG_LABEL} if the plugin should load.`,
    };
    return evidenceUnknown ? withInspect(excludedRow) : excludedRow;
  }

  // F2: the disabled state first — a plugin OpenClaw disabled is a failure
  // whatever the manifest evidence says. PR A r3 (Opus SHOULD-FIX-1): except
  // where there is confirmed nothing to measure — that is the info skip below.
  if (policy.state === 'entry-disabled' && !confirmedNoPins) {
    if (manifest) {
      return withTarget({
        label,
        status: 'fail',
        message: `realtime plugin is DISABLED in OpenClaw config${driftDetail} — threat telemetry is not flowing (pins read from ${source})`,
        failNote: { what: 'The OpenClaw plugin is switched off.', mayBeDeliberate: true },
        fix: 'Run `shieldcortex openclaw repair` to reconcile the managed pins, reinstall, and re-enable the plugin.',
        needsOpenClawCli: { subcommand: 'plugins' },
      });
    }
    if (read.state === 'absent') {
      // not-managed: an installed copy with no managed pins. Repair has
      // nothing to reconcile (and so does not re-enable it).
      return {
        label,
        status: 'fail',
        message: `realtime plugin is DISABLED in OpenClaw config — threat telemetry is not flowing; ${unmeasured()}`,
        failNote: { what: 'The OpenClaw plugin is switched off.', mayBeDeliberate: true },
        fix: `Repair has no managed pins to reconcile here. To turn the plugin back on: \`openclaw plugins enable ${REALTIME_PLUGIN_ID}\`, then \`openclaw gateway restart\`, then \`shieldcortex doctor\` to confirm.`,
        needsOpenClawCli: { subcommand: 'plugins' },
      };
    }
    const disabledRow: CheckResult = {
      label,
      status: 'fail',
      message: `realtime plugin is DISABLED in OpenClaw config — threat telemetry is not flowing${pinsText()}` + fileText(),
      failNote: { what: 'The OpenClaw plugin is switched off.', mayBeDeliberate: true },
      fix: unmeasuredFix(),
    };
    // r8: an unmeasured manifest is something unknown — the read-only hint always.
    return read.state === 'unknown' ? withInspect(disabledRow) : disabledRow;
  }

  if (risks.length > 0) {
    const list = risks.map((r) => `${r.name} (dep ${r.dependencyVersion} ≠ override ${r.overrideVersion})`).join(', ');
    const configText = policy.state === 'unknown'
      ? `; whether the plugin is enabled is unknown (${policy.text})`
      : '';
    // r25 (Sol r23 B2): `manifest` is always the selected (or dangling-record)
    // project's own; no stand-in that only convicts is read any more.
    return withTarget({
      label,
      status: 'warn',
      message: `managed-pin drift will EOVERRIDE on the next \`openclaw update\`: ${list} (in ${source})${configText}`,
      fix: 'Run `shieldcortex openclaw repair` now to reconcile the pins before an update disables the plugin.',
      needsOpenClawCli: { subcommand: 'plugins' },
    });
  }

  if (read.state === 'absent') {
    // PR A r3/r4 (Sol S3, BLOCKER 3): a config this check could not read is
    // never hidden by the skip — not even behind "not installed", since that
    // config may name the copy.
    if (policy.state === 'unknown') {
      return withInspect({
        label,
        status: 'warn',
        message: read.why === 'not-installed'
          ? `managed pins could not be checked: no install record or copy was found, but the plugin config, which can name one, was not read: ${policy.text}`
          : `${unmeasured()}, but whether the plugin is enabled could not be checked: ${policy.text}`,
        fix: 'Check it: `shieldcortex openclaw status`.',
      });
    }
    return { label, status: 'info', message: `skipped (${unmeasured()})` };
  }
  if (read.state === 'unknown') {
    const row: CheckResult = {
      label,
      status: 'warn',
      message: `managed pins could not be checked: ${unmeasured()}` + fileLine(read.file),
      fix: unmeasuredFix(),
    };
    // r8 (Sol SF): every "could not be checked" ends with the read-only hint.
    return withInspect(row);
  }
  if (policy.state === 'unknown') {
    return withInspect({
      label,
      status: 'warn',
      message: `no managed-pin drift in ${source}, but whether the plugin is enabled could not be checked: ${policy.text}`,
      fix: 'Check it: `shieldcortex openclaw status`.',
    });
  }

  // PR A r24 (TARS design, Sol r22 B1/B2): `pass` certifies the selected
  // copy, so only a copy whose metadata equals this CLI's own plugin exactly;
  // anything else could not be checked (the replacement rule may still let
  // the repair replace it, and the result is then certified the same way).
  const certification = managedSelectionCertification(evidence.selected);
  if (!certification.exact) {
    return withInspect({
      label,
      status: 'warn',
      message: `managed pins could not be checked: ${certification.why}`,
      fix: 'Check it: `shieldcortex openclaw status`. ShieldCortex certifies the managed pins only for a copy that is exactly its own plugin.',
    });
  }
  // PR A r3/r4 (Sol B1): "enabled" only on positive registration in config
  // (not proof the gateway loaded it), from the same snapshot.
  return {
    label,
    status: 'pass',
    message: `no managed-pin drift in ${source}; ${policy.state === 'enabled' ? 'plugin enabled in OpenClaw config' : 'OpenClaw config does not disable the plugin'}`,
  };
}

/** Fixed text: the r12 refusal for a manifest that is not the project's own regular file. */
const NOT_PLAIN_REFUSAL = 'the managed project\'s package.json is not a plain file in the folder holding the copy OpenClaw selected.';


// ── Check: OpenClaw hook freshness (Task 6b) ─────────────
/**
 * The cortex-memory hook is installed by FILE COPY into
 * `~/.openclaw/hooks/cortex-memory/` (see src/setup/openclaw.ts). A package
 * update does NOT re-copy it automatically on every install shape — non-global
 * (dependency) installs skip the postinstall auto-refresh, and a documented
 * version-lag (OpenClaw 4.25.x vs a newer global) can leave the installed
 * `handler.ts` / `runtime.mjs` behind the packaged version. A stale hook keeps
 * running the OLD extraction logic, so memory-quality fixes never reach claws.
 *
 * `hookFilesStale()` is the single source of truth (byte-for-byte comparison
 * against the packaged HOOK_SOURCE). Doctor only DETECTS + GUIDES here — it has
 * no auto-repair mode, and re-copying files mid-doctor would be a surprising
 * side effect. The actionable fix is `shieldcortex openclaw install`.
 *
 * `destDir` is injectable for tests; defaults to the standard install dest.
 */
export async function checkOpenClawHookFreshness(
  destDir?: string,
): Promise<CheckResult> {
  const label = 'OpenClaw hook';
  try {
    const { defaultHookDestDir, hookFilesStale } = await import('../setup/openclaw.js');
    const dest = destDir ?? defaultHookDestDir();

    // Only meaningful when a hook copy actually exists on disk. A missing dest
    // dir means the integration simply isn't installed — that's the domain of
    // the OpenClaw residue / dup-installs checks, not a staleness warning.
    if (!fs.existsSync(dest)) {
      return { label, status: 'info', message: 'skipped (cortex-memory hook not installed)' };
    }

    if (hookFilesStale(dest)) {
      return {
        label,
        status: 'warn',
        message: 'cortex-memory hook is out of date (installed copy differs from packaged version)',
        fix: 'Run `shieldcortex openclaw install` to refresh the hook',
        needsOpenClawCli: {
          subcommand: 'plugins',
          // The hook refresh is a file copy that happens BEFORE OpenClaw is
          // invoked at all (copyHookFiles at openclaw.ts:1276, installPlugin at
          // :1320), and `--no-plugins` skips the OpenClaw half outright. So the
          // useful work lands even on a blocked host — withdrawing this outright
          // would leave the operator on a stale memory-capture hook with no
          // action, which is the same withheld-advice failure #221 is about.
          fallbackFix: 'Run `shieldcortex openclaw install --no-plugins` to refresh the hook (a file copy — this half still works). Refreshing the plugin needs a valid OpenClaw config first.',
        },
      };
    }

    return { label, status: 'pass', message: 'cortex-memory hook up to date' };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label, status: 'info', message: `check skipped — ${msg}` };
  }
}

/**
 * Surfaces the installed OpenClaw realtime plugin's version and WARNs when it
 * lags the running ShieldCortex package.
 *
 * The plugin (`@drakon-systems/shieldcortex-realtime`) ships in lockstep with
 * the main package, but it's managed by OpenClaw's own registry
 * (`~/.openclaw/plugins/installs.json`) — `shieldcortex update` does NOT touch
 * it — so it can silently fall behind (observed: plugin stuck at 4.29.0 while
 * the npm package reached 4.30.1). The other OpenClaw checks confirm the plugin
 * is *present*; none read its *version*.
 *
 * The version is read from the plugin's on-disk package.json (ground truth — the
 * code OpenClaw actually loads), NOT the `installs.json` `version` field, which
 * OpenClaw 2026.6.1 leaves stale after moving plugin state into SQLite. `home` /
 * `expectedVersion` are injectable for tests.
 */
export async function checkOpenClawPluginVersion(
  home: string = os.homedir(),
  expectedVersion: string = pkg.version,
): Promise<CheckResult> {
  const label = 'OpenClaw plugin version';
  const installsJsonPath = path.join(home, '.openclaw', 'plugins', 'installs.json');

  // Present if either the registry lists it or an on-disk install resolves.
  if (!fs.existsSync(installsJsonPath) && !resolveRealtimePluginInstallPath(home)) {
    return { label, status: 'info', message: 'skipped (OpenClaw plugin registry not present)' };
  }

  const installed = readInstalledRealtimePluginVersion(home);
  if (!installed) {
    return { label, status: 'info', message: 'realtime plugin not registered with OpenClaw' };
  }

  // Defensive: if either version isn't valid semver, report presence without a verdict.
  if (!semver.valid(installed) || !semver.valid(expectedVersion)) {
    return { label, status: 'info', message: `realtime plugin v${installed} installed` };
  }

  if (semver.lt(installed, expectedVersion)) {
    return {
      label,
      status: 'warn',
      message: `realtime plugin v${installed} installed, v${expectedVersion} available`,
      fix: `Run \`${realtimePluginInstallCommand(expectedVersion)}\`, then restart the gateway`,
      needsOpenClawCli: { subcommand: 'plugins' },
    };
  }

  if (semver.gt(installed, expectedVersion)) {
    return { label, status: 'info', message: `realtime plugin v${installed} (ahead of local shieldcortex v${expectedVersion})` };
  }

  return { label, status: 'pass', message: `realtime plugin v${installed} (current)` };
}

/**
 * The #74 honest-state check: reconcile the realtime plugin's install metadata
 * across all three authoritative layers (openclaw.json enable flag, legacy
 * installs.json, the SQLite `installed_plugin_index`) and the on-disk build, and
 * FAIL LOUD when it is `enabled:true` but absent from the loaded roster — the
 * security fail-open where protection reports ON while the interceptor is
 * actually unloaded (aiquant, 2026-07-11). Also fails a version regression and
 * warns on installs.json↔index conflict or duplicate install dirs.
 *
 * Unlike every prior surface (`openclaw plugins list`, config, SC status), this
 * reads OpenClaw's own loaded roster, so a silent drop cannot hide. `home` /
 * `expectedVersion` are injectable for tests.
 */
/**
 * #225 phase 1: report whether conversation scanning is actually happening.
 *
 * OpenClaw drops the conversation hooks (`llm_input`/`llm_output`) at
 * registration unless a non-bundled plugin is granted
 * `plugins.entries.<id>.hooks.allowConversationAccess = true`. On this fleet
 * the gateway logged that drop six times in one day while ShieldCortex's own
 * startup line announced both hooks as registered — protection claimed, not
 * held.
 *
 * Two honest outcomes, and neither is a green tick for "protected":
 *  - ungranted → WARN. Nothing is being scanned. Not a `fail`: withholding
 *    conversation access is a legitimate operator choice on a sensitive
 *    surface, and crying damage over a deliberate decision is how a check
 *    earns the right to be ignored.
 *  - granted → INFO, explicitly OBSERVATION ONLY. `llm_input` has no blocking
 *    contract, so a pass tick here would be a fresh false green.
 */
export async function checkOpenClawConversationScanning(
  home: string = os.homedir(),
): Promise<CheckResult> {
  const label = 'Conversation scanning';
  if (!fs.existsSync(path.join(home, '.openclaw'))) {
    return { label, status: 'info', message: 'skipped (OpenClaw not detected)' };
  }

  const state = readConversationAccess(home, REALTIME_PLUGIN_ID);
  // #225 phase 2: the grant and the host's CAPABILITY are independent facts,
  // and an operator needs both. Granting access on a host whose OpenClaw
  // predates before_agent_run buys observation and nothing more — saying so up
  // front is cheaper than discovering it after enabling enforcement.
  const capability = evaluateEnforcementSupport(readOpenClawHostVersion(home));
  const message = `${describeConversationAccess(state, REALTIME_PLUGIN_ID)}; ${describeEnforcementSupport(capability)}`;

  if (!state.readable) {
    return {
      label,
      status: 'warn',
      message,
      fix: 'Check that ~/.openclaw/openclaw.json exists and is valid JSON, then re-run `shieldcortex doctor`.',
    };
  }
  if (!state.granted) {
    return { label, status: 'warn', message, fix: conversationAccessFix(REALTIME_PLUGIN_ID) };
  }
  if (capability.support === 'unsupported') {
    // Granted but incapable: scanning happens, enforcement never can. That is a
    // real ceiling on this host, not a misconfiguration — warn, and name the
    // version that lifts it.
    return {
      label,
      status: 'warn',
      message,
      fix: `Upgrade OpenClaw to ${capability.minVersion} or later if you want conversation enforcement to become possible. Scanning and auditing work as-is.`,
    };
  }
  return { label, status: 'info', message };
}

export async function checkOpenClawPluginLoadState(
  home: string = os.homedir(),
  expectedVersion: string = pkg.version,
): Promise<CheckResult> {
  const label = 'OpenClaw plugin loaded';
  if (!fs.existsSync(path.join(home, '.openclaw'))) {
    return { label, status: 'info', message: 'skipped (OpenClaw not detected)' };
  }

  const input = gatherReconcileInput(home, { expectedVersion });
  const verdict = reconcilePluginState(input);
  const result = withRepairPreflight(
    verdict.state === 'duplicate-install'
      ? withDuplicateInstallEvidence(renderPluginLoadVerdict(verdict), home, input)
      : renderPluginLoadVerdict(verdict),
    verdict,
    home,
  );

  // #226: "loaded" is not "protecting the conversation". A plugin whose
  // conversation-access grant is missing has had its llm_input/llm_output
  // registrations refused by the host. Tool-call gating is live only when the
  // running roster proves the plugin loaded; conversation scanning is absent
  // either way. A green tick that says "loaded" and stops
  // there is read as "protected", so the pass is downgraded — a WARN, matching
  // the severity `checkOpenClawConversationScanning` uses for the same fact
  // (#225/#230): withholding the grant is a legitimate operator choice, not
  // damage. Only the pass is touched; every failing/warning state above owns
  // its own message and must not have this stacked on top of it.
  if (result.status === 'pass') {
    const access = readConversationAccess(home, REALTIME_PLUGIN_ID);
    if (access.readable && !access.granted) {
      const toolCallStatus =
        verdict.loadedInLiveRoster === true
          ? 'tool-call gating is live'
          : 'tool-call gating is NOT separately proven while live-roster evidence is unavailable';
      return {
        ...result,
        status: 'warn',
        message: `${result.message}. NOTE: conversation-hook access is NOT granted, so the gateway refuses this plugin's llm_input/llm_output hooks — ${toolCallStatus}; conversation scanning is NOT live`,
        fix: conversationAccessFix(REALTIME_PLUGIN_ID),
      };
    }
  }
  return result;
}

/**
 * #260 r7 (Sol): doctor never offers a repair that repair's own #1109
 * preflight would refuse for the same host. When the verdict's plan forces a
 * realtime install and {@link assessRealtimeReplacement} would leave the
 * plugin alone (a newer, linked or unreadable copy, or install evidence that
 * conflicts), the fix says that and what to check — no repair or install
 * command. The preflight's refusals are not weakened here; this only stops
 * doctor promising what repair will not do.
 *
 * r8 (Sol): the preflight's own summary names host paths and versions, so it
 * never shares a line with a command: the command line is code-authored, the
 * reason is chosen from the refusal kind, and the summary goes on its own
 * detail line, quoted, with every control, bidi, quote and backtick character
 * escaped ({@link quotedHostText}) — no line break, no command span. The
 * human report prints that prose beside the command (`fixNoteWithCommands`).
 */
const PREFLIGHT_REFUSAL: Record<'linked' | 'newer' | 'unknown', string> = {
  linked: 'the plugin is a linked install',
  newer: 'a copy on disk is newer than this CLI',
  unknown: 'it could not confirm which copy OpenClaw uses, or could not read that copy',
};

function withRepairPreflight(result: CheckResult, verdict: ReconcileVerdict, home: string): CheckResult {
  if (result.status === 'pass') return result;
  const pin = exactPluginPin(verdict.expectedVersion);
  if (!pin) return result;
  const plan = planReconcileActions(verdict, {
    expectedVersion: verdict.expectedVersion,
    pluginId: REALTIME_PLUGIN_ID,
    packageName: REALTIME_PLUGIN_PACKAGE,
  });
  if (!plan.some((s) => s.kind === 'openclaw-install' || s.kind === 'openclaw-install-pinned')) return result;
  const keep = assessRealtimeReplacement(readRealtimeReplacementEvidence(home), pin);
  if (keep.replace) return result;
  // The fix no longer runs an `openclaw plugins` command, so it is not gated.
  // A display copy of the old fix would replace this one in the human report.
  const { needsOpenClawCli: _gate, displayFix: _display, ...rest } = result;
  void _gate;
  void _display;
  return {
    ...rest,
    fix:
      'Check it: `shieldcortex openclaw status`. Repair will not reinstall the plugin here: ' +
      `${PREFLIGHT_REFUSAL[keep.why]}.\n` +
      `Repair's safety check said: ${quotedHostText(keep.summary.replace(/^left alone — /, ''))}`,
    fixNoteWithCommands: true,
  };
}

/**
 * #651: the duplicate-install row said "prune the stale duplicate" and named
 * no directory. This adds what the evidence on disk actually supports — every
 * observed project dir by full path, and which one (if any) OpenClaw's install
 * index names — and nothing it does not.
 *
 * The index names an INSTALL, not what the running gateway loaded (#103), so
 * nothing added here calls a directory stale or safe to delete (the verdict's
 * own "prune the stale duplicate" wording is older and names none), and no
 * removal command is printed: the fix stays the verdict's, and the message
 * says "inspect before removing anything by hand". Where the index cannot be read, names no
 * dir, or names one that is not on disk, the row says exactly that instead of
 * guessing. Pure over `input`; reads nothing.
 */
export function withDuplicateInstallEvidence(
  result: CheckResult,
  home: string,
  input: Pick<ReconcileInput, 'index' | 'projectDirs' | 'pluginId'>,
): CheckResult {
  const projectsRoot = path.join(home, '.openclaw', 'npm', 'projects');
  const dirs = input.projectDirs ?? [];
  const full = (name: string) => tildify(path.join(projectsRoot, name));
  const observed = `Observed: ${dirs.map(full).join(', ')}.`;
  let evidence: string;
  if (input.index == null) {
    evidence =
      'The OpenClaw install index could not be read, so nothing here says which of them is the ' +
      'recorded install.';
  } else {
    const named = canonicalProjectDirFromIndex(input.index, input.pluginId);
    if (named === null) {
      evidence = 'The OpenClaw install index names no install dir for this plugin, so nothing here ' +
        'says which of them is the recorded install.';
    } else if (!dirs.includes(named)) {
      evidence = `The OpenClaw install index names ${full(named)}, which is not among them.`;
    } else {
      const others = dirs.filter((d) => d !== named).map(full).join(', ');
      evidence =
        `The OpenClaw install index names ${full(named)} as the install; it does not name ${others}. ` +
        'The index records install state, not what the running gateway loaded.';
    }
  }
  // The caution goes in the MESSAGE (#651 r2): the human renderer prints the
  // message in full at every width, but drops a WARN fix note that carries
  // `shieldcortex repair` and substitutes "No action needed". The fix stays the
  // verdict's own.
  const caution =
    'Doctor does not say which of these, if any, is stale or safe to delete; inspect each ' +
    '(for example the package.json version in it) before removing anything by hand.';
  return {
    ...result,
    message: `${result.message}. ${observed} ${evidence} ${caution}`,
  };
}

/**
 * The version text for a passing plugin row (#260, Case r2 #1): `v<measured>`
 * when the reconciler measured one, else "version unverified". Never the
 * expected version: that is what this CLI wants, not what is on the host.
 * Hand-built verdicts without `installedVersion` fall back to the layers they
 * do carry (on-disk, then the index record), never to the pin; r7 (Sol): the
 * index record's version is worded as the record's, not as a measured build.
 * (`onDiskVersion` may itself be installs.json's record — #1176 scope.)
 */
export function measuredVersionText(verdict: ReconcileVerdict): string {
  if (verdict.versionUnverified === true) return 'version unverified';
  if (verdict.installedVersion !== undefined) {
    return verdict.installedVersion ? `v${verdict.installedVersion}` : 'version unverified';
  }
  if (verdict.onDiskVersion) return `v${verdict.onDiskVersion}`;
  return verdict.indexVersion ? `v${verdict.indexVersion} per OpenClaw's install record` : 'version unverified';
}

/**
 * Verdict → operator-facing check result. Split out of
 * `checkOpenClawPluginLoadState` so every state can be asserted directly
 * (#222): the bug there was not the classification but the RENDERING — a
 * `default:` arm that returned `pass`, so any state this function did not
 * explicitly recognise (including a newly added unprotected one) green-ticked.
 * There is no catch-all pass here now; `healthy` is spelled out, and anything
 * unrecognised warns.
 */
export function renderPluginLoadVerdict(verdict: ReconcileVerdict): CheckResult {
  const label = 'OpenClaw plugin loaded';
  const fix = 'Run `shieldcortex repair` to reconcile the plugin install metadata and verify it actually loads.';

  // #260 (Sol finding 4): "not installed" is a claim about records, and the
  // install index — the main one — is there but could not be read. The
  // reconciler no longer produces this pairing; a verdict built elsewhere
  // that does must not reach the install advice below.
  if (verdict.state === 'enabled-not-installed' && verdict.indexUnreadable === true) {
    return renderPluginLoadVerdict({ ...verdict, state: 'index-unreadable', severity: 'warn', recommendedAction: 'none' });
  }

  switch (verdict.state) {
    case 'not-installed':
      return { label, status: 'info', message: 'skipped (realtime plugin not installed)' };
    case 'enabled-not-installed':
      // openclaw.json turns on a plugin that is not on this host. Reporting it
      // as "skipped (not installed)" — which is what the old default branch's
      // sibling case did — describes the disk and hides the claim: every
      // config-reading surface says protection is ON, and the gateway boots
      // without an interceptor. Install state and claimed state disagree, and
      // the operator's belief follows the claim.
      return {
        label,
        status: 'fail',
        message:
          'openclaw.json ENABLES the realtime plugin but no package is installed on this host — the gateway boots with NO memory firewall and NO action guard while config reports it ON',
        fix: `Install the plugin: \`${realtimePluginInstallCommand(verdict.expectedVersion)}\`, then restart the gateway (or run \`shieldcortex repair\`, which will do both).`,
        // Highest-severity unactionable site: BOTH offered routes spawn the
        // refused subcommand, and the message says the gateway boots with no
        // memory firewall and no action guard.
        needsOpenClawCli: { subcommand: 'plugins' },
      };
    case 'config-unreadable':
      // #11: cannot-read is not absent. A truncated or permission-denied
      // openclaw.json used to collapse into "no entry", which the #222 rule
      // then convicted as an unprotected wipe — a false red pointing an
      // operator at a repair for a config that is merely half-written.
      return {
        label,
        status: 'warn',
        message:
          '~/.openclaw/openclaw.json exists but could NOT be read or parsed — the plugin\'s enable state is INDETERMINATE. Neither protected nor unprotected is proven',
        fix: 'Check the file: `node -e "JSON.parse(require(\'fs\').readFileSync(process.env.HOME+\'/.openclaw/openclaw.json\',\'utf8\'))"` — fix the JSON (or the permissions), then re-run doctor.',
      };
    case 'installed-not-enabled':
      // #222/#228: the #214 installer wipe. The package is on disk and correct;
      // the openclaw.json registration is gone. The old switch had no case for
      // this state at all, so it fell to `default:` and printed the green
      // "realtime plugin loaded (roster-confirmed)" tick — the unprotected
      // state silencing the alarm built to catch it.
      return {
        label,
        status: 'fail',
        message:
          'realtime plugin is installed on disk but NOT REGISTERED in openclaw.json (no entry, absent from plugins.allow) — the host is UNPROTECTED: the gateway will boot WITHOUT the interceptor, no memory firewall, no action guard' +
          (verdict.loadedInLiveRoster === true
            ? '. The RUNNING gateway still has it loaded from the pre-wipe config, so protection ends at the next restart'
            : ''),
        // Not `repair`'s reinstall: the package is already here and correct.
        fix: 'Restore the registration for the EXISTING install: `shieldcortex repair` (writes plugins.allow + plugins.entries["shieldcortex-realtime"].enabled = true and reloads the gateway). Nothing is reinstalled.',
      };
    case 'disabled-by-operator':
      // #12: an explicit `enabled: false` is an operator decision, not an
      // incident. Reporting a human's own deliberate choice back to them as a
      // red FAIL is how the check that catches the real wipe gets ignored. A
      // WIPED stanza (no entry at all) is the case above, and it still fails.
      //
      // WARN IS DELIBERATE, AND SO IS THE EXIT CODE IT PRODUCES.
      //
      // Under `doctorExitCode`, ⚠️ is exit 0 and ❌ is exit 1, so an ordinary
      // `shieldcortex doctor` on a deliberately-disabled host SUCCEEDS while
      // printing this warning. That is the intended contract, not an oversight:
      // an operator who turned the plugin off does not want their scripts to
      // start failing because of it, and the state is fully described here.
      //
      // A fleet that wants "disabled anywhere is a build failure" has a
      // supported route, and it is `--strict`: it escalates every ⚠️ to exit 1,
      // so this line gates CI without changing what a human sees. Escalating the
      // severity itself would take that choice away from both audiences at once
      // — the operator loses a green run they are entitled to, and CI gains
      // nothing it could not already have.
      return {
        label,
        status: 'warn',
        message:
          'realtime plugin is installed but explicitly disabled in openclaw.json (enabled: false) — this host is running WITHOUT the memory firewall and action guard, which is what disabled means. An operator wrote that, so it is reported as a deliberate state rather than a fault' +
          (verdict.loadedInLiveRoster === true
            ? '. The RUNNING gateway still has it loaded from the pre-disable config, so it goes away at the next restart'
            : ''),
        fix: 'If that was not intentional, set plugins.entries["shieldcortex-realtime"].enabled = true in ~/.openclaw/openclaw.json and restart the gateway — the package is already installed, nothing needs reinstalling. To make a disabled host fail a pipeline, run `shieldcortex doctor --strict` (⚠️ becomes exit 1); plain `doctor` exits 0 on a deliberate disable by design.',
      };
    case 'index-unreadable':
      // DIAGNOSTIC-UNAVAILABLE, not a security fail-open.
      return {
        label,
        status: 'warn',
        // Plain words (15 Oct 2026): this is a check that could not run, and
        // the old wording ("roster", "SQLite index unreadable") read as a fault.
        message:
          'couldn\'t read OpenClaw\'s plugin list, so couldn\'t check the realtime plugin is running. ' +
          'This is a check that couldn\'t run, not a fault (the list may be locked, or this OpenClaw version stores it in a way this ShieldCortex version cannot read yet)',
        fix: 'Couldn\'t read OpenClaw\'s plugin list. If the plugin is already loaded you are protected. Do not run repair from this warning.',
      };
    case 'load-unproven':
      // #142: the boot roster snapshot races plugin registration, and a
      // registration line was sighted after the snapshot. Neither loaded nor
      // absent can be proven from logs — a confident UNPROTECTED here is the
      // false alarm that trains operators to ignore the check that caught #74.
      if (verdict.indexPathMissing) {
        // #260: a different cause — OpenClaw's record points at a folder that
        // holds no build, and nothing shows which other copy (if any) OpenClaw
        // selected. A copy elsewhere on disk is not a selection (Sol finding
        // 3), so the message does not depend on whether one was found. Not a
        // pass, not a conviction.
        return {
          label,
          status: 'warn',
          message:
            'couldn\'t confirm the realtime plugin is installed and loaded — OpenClaw\'s plugin list points to a folder that holds no plugin build, ' +
            'and nothing shows that OpenClaw uses any other copy. It may be installed somewhere else. Neither OK nor a fault is confirmed',
          fix: 'Check it: `shieldcortex openclaw status`',
          verboseNote: `Prove enforcement live: ${LIVE_CANARY_COMMAND}`,
        };
      }
      return {
        label,
        status: 'warn',
        message:
          verdict.loadedInLiveRoster == null
            ? 'couldn\'t confirm the gateway loaded the plugin — there was no recent gateway start-up record to read. ' +
              'This is a check that couldn\'t run, not a fault'
            : 'couldn\'t confirm the gateway loaded the plugin — it was missing from the start-up list but registered just after ' +
              '(that timing can happen normally). Neither OK nor a fault is confirmed',
        // A plain command in the default report; the consent-gated live
        // probe (an env var plus internal wording) only with --verbose.
        fix: 'Check it: `shieldcortex openclaw status`',
        verboseNote: `Prove enforcement live: ${LIVE_CANARY_COMMAND}`,
      };
    case 'enabled-not-loaded':
      return {
        label,
        status: 'fail',
        message:
          'realtime plugin is enabled:true in config but NOT loaded (absent from OpenClaw\'s roster) — the host is UNPROTECTED while status reports ON',
        fix,
        needsOpenClawCli: { subcommand: 'plugins' },
      };
    case 'version-regressed':
      return {
        label,
        status: 'fail',
        // Case r5: an unverified regression is a claim, not a measurement —
        // say whose claim it is and that the running version is unknown. Only
        // a measured regression says "running stale".
        // r8: `record-path-build` is the build in the record's folder — a
        // measured copy, but not the one OpenClaw selects.
        message: verdict.versionUnverified === true
          ? `realtime plugin: ${
            verdict.installedVersionSource === 'disk'
              ? 'the build on disk is'
              : verdict.installedVersionSource === 'record-path-build'
                ? "the build in the folder OpenClaw's install record names is"
                : "OpenClaw's install record says"
          } v${verdict.installedVersion ?? verdict.onDiskVersion ?? verdict.indexVersion}, ` +
            `older than expected v${verdict.expectedVersion}; running version unknown (nothing measured the copy OpenClaw uses) — refuse the downgrade`
          : `realtime plugin regressed to v${verdict.installedVersion ?? verdict.onDiskVersion ?? verdict.indexVersion} (older than expected v${verdict.expectedVersion}) — running stale, refuse the downgrade`,
        fix,
        // The exact line the #221 operator chased for five days.
        needsOpenClawCli: { subcommand: 'plugins' },
      };
    case 'version-unverified':
      // #260 (jarvis r3): the selected build is real but its version could not
      // be read. A version check that cannot measure must not pass — warn, and
      // never print the expected version as if it had been read.
      // r6: say what the evidence is — a copy whose version could not be
      // read, or (indexPathMissing) a folder that holds no build at all.
      return {
        label,
        status: 'warn',
        message:
          (verdict.indexPathMissing === true
            ? 'realtime plugin enabled, but OpenClaw\'s plugin index points to a folder that holds no build, so which copy OpenClaw uses and its version are unknown (version unverified)'
            : 'realtime plugin installed and enabled, but the version of the copy OpenClaw uses could not be read (version unverified)') +
          (verdict.loadedInLiveRoster === true
            ? ' — the running gateway loaded it; which version is not confirmed'
            : ' — and the running gateway\'s start-up list could not be read, so the load is not confirmed either'),
        // r7 (Sol): no action, so the fix is diagnostic only — never an
        // install command (repair's #1109 preflight refuses to replace a
        // copy it cannot read, or one the index evidence disagrees about).
        fix: verdict.indexPathMissing === true
          ? 'Check it: `shieldcortex openclaw status` — it shows which folder OpenClaw\'s plugin index points to and which copies are on disk.'
          : 'Check it: `shieldcortex openclaw status`, and check that the selected copy\'s package.json and openclaw.plugin.json can be read and carry an exact version.',
      };
    case 'stale-index-record':
      // #260 r6 (owner ruling): fails on the STALE INDEX RECORD — the folders
      // OpenClaw's index points at hold no build and its record is older than
      // expected. Not a measured regression: no version is printed as the
      // running one. Repair reinstalls pinned to the expected version, which
      // rewrites the record.
      return {
        label,
        status: 'fail',
        message:
          'realtime plugin: OpenClaw\'s plugin index points to folders that hold no build (stale index record), and that record names a version older than expected; running version unknown' +
          (verdict.loadedInLiveRoster === true
            ? '. The running gateway loaded a copy, but nothing shows which one'
            : ''),
        fix: `Run \`shieldcortex repair\`: it reinstalls the plugin pinned to v${verdict.expectedVersion}, which rewrites OpenClaw's stale index record, and then checks the plugin loads.`,
        needsOpenClawCli: { subcommand: 'plugins' },
      };
    case 'conflicted-metadata':
      return {
        label,
        status: 'warn',
        message: `installs.json and the SQLite index disagree on the realtime plugin — a toggle can silently drop it. ${verdict.reasons[verdict.reasons.length - 1] ?? ''}`.trim(),
        fix,
        needsOpenClawCli: { subcommand: 'plugins' },
      };
    case 'duplicate-install':
      return {
        label,
        status: 'warn',
        // #260 Sol r2: no removal advice — doctor cannot tell which copy is
        // stale, and the stale-looking one may be the only intact copy.
        // `shieldcortex repair` removes only proven older/equal duplicates of
        // the verified selected build, and nothing otherwise.
        message: `${(verdict.onDiskVersion && 'realtime plugin has ') || ''}multiple install dirs on disk — a toggle could re-resolve to the wrong one`,
        fix,
        needsOpenClawCli: { subcommand: 'plugins' },
      };
    // EXPLICIT, not `default:`. #222 was a state that fell through to a green
    // tick because no branch claimed it, and a `default: → pass` arm is that
    // hazard rebuilt: the next state added to PluginLoadState would inherit
    // "healthy" silently. Only `healthy` may render a pass here; anything
    // unrecognised lands in the arm below and warns.
    case 'healthy': {
      // #103: "roster-confirmed" is a claim about EVIDENCE, and this arm used to
      // make it unconditionally. `reconcilePluginState` reaches `healthy` both
      // when the running gateway's boot roster names the plugin AND when that
      // roster could not be read at all — it records the difference in
      // `reasons`, which this renderer discards. So on any host where the boot
      // line was unreadable, doctor asserted roster confirmation it did not
      // have: install state described as load state, which is the exact
      // inversion #103 was filed for, rebuilt one layer up.
      //
      // Proven ⇒ pass with an evidence-backed roster claim. Unproven ⇒ pass
      // with an explicit diagnostic gap, matching the reconciler's `ok` verdict
      // without turning installation evidence into a live-load assertion.
      const rosterProven = verdict.loadedInLiveRoster === true;
      // #260 (Case r2 #1): only a version the reconciler MEASURED for the copy
      // it judged — never the expected version, which is the pin this CLI
      // wants and was not read off this host. Both passes below use it.
      const versionText = measuredVersionText(verdict);
      // r4c: a version check that cannot measure never passes — not even on a
      // hand-built `healthy` verdict that carries no version.
      if (versionText === 'version unverified') {
        return renderPluginLoadVerdict({ ...verdict, state: 'version-unverified', severity: 'warn' });
      }
      if (!rosterProven) {
        // Status stays `pass`: the reconciler classified this `severity: 'ok'`
        // (installed, enabled, versions agree) and nothing is known to be
        // wrong, so escalating here would both contradict the verdict and warn
        // on every host whose gateway log is merely unreadable. What was wrong
        // was the CLAIM, not the status — so the claim is what changes.
        return {
          label,
          status: 'pass',
          message:
            `realtime plugin installed and enabled (${versionText}) — but the RUNNING gateway's boot roster ` +
            'could not be read, so load is NOT separately proven',
          // Not in the message: a pass becomes a default-report warn when
          // conversation access is withheld, and that row must stay plain.
          verboseNote: `Prove it live with: ${LIVE_CANARY_COMMAND}`,
        };
      }
      // Roster-confirmed loaded, but doctor does NOT run the live enforcement
      // canary (that needs gateway consent) — so it must not claim "enforcing"
      // from roster presence alone (#74 attempt #3 was roster-present-but-not-
      // enforcing). Say "loaded (roster-confirmed)"; point at repair's canary. (#74 finding 6)
      //
      // #216: when the reconciler proved load via a gateway-PID-attributed
      // post-boot registration (hot-reload), say so — the boot snapshot alone
      // would have been a false absent.
      //
      // "Loaded" does not mean "scanning conversations" either — that gap is
      // owned by `checkOpenClawPluginLoadState`, which downgrades this tick when
      // the conversation-access grant is missing (#226), and reported in full by
      // `checkOpenClawConversationScanning` (#225/#230). This renderer is pure:
      // it reads the verdict and nothing off disk.
      const hotReload =
        Array.isArray(verdict.reasons) &&
        verdict.reasons.some((r) => /RUNNING gateway PID after boot|hot-reload/i.test(r));
      return {
        label,
        status: 'pass',
        message: hotReload
          ? `realtime plugin loaded (gateway-PID registration after boot / hot-reload, ${versionText}); enforcement not probed here`
          : `realtime plugin loaded (roster-confirmed, ${versionText}); enforcement not probed here`,
        verboseNote: `Prove it live with: ${LIVE_CANARY_COMMAND}`,
      };
    }
    default: {
      // A state the reconciler produced and this renderer does not know. It is
      // reachable only by adding a PluginLoadState without a case here — which
      // is exactly how #222 happened — so it reports the gap instead of
      // inheriting a green tick. `state` is typed `never` here, so a new state
      // also fails the typecheck before it can ever reach a user.
      const unknown: never = verdict.state;
      return {
        label,
        status: 'warn',
        message: `plugin load state '${String(unknown)}' is not recognised by this version of doctor — cannot confirm the realtime plugin is loaded (this is a doctor gap, not proof of a problem)`,
        fix,
      };
    }
  }
}

/**
 * The #94-class false green: every prior "plugin loaded" surface reads the
 * version on DISK and green-ticks it, so a gateway that registered an older
 * build hours/days ago hides behind a "current" tick (live 21 Jul 2026: box
 * ran v4.47.8 under a "v4.47.13 loaded" green tick). The realtime plugin logs
 * `[shieldcortex] vX.Y.Z registered` on every (re)start, so the most recent
 * such line in the gateway journal is the version actually running. This check
 * reads that line and compares it to the on-disk install:
 *
 *   - running == disk            → PASS (the loaded build matches disk).
 *   - running != disk            → WARN "stale plugin loaded (vX running, vY
 *                                  on disk) — gateway restart needed" (the
 *                                  upgrade is on disk but not yet live).
 *   - journal unreadable / no
 *     registration line found    → INFO "cannot verify running version" — we
 *                                  never emit a green claiming "current" when
 *                                  we could not actually read the running one.
 *
 * The journal reader is injected (see `realRunningPluginVersionDeps`) so the
 * check has no hard dependency on systemd being present or readable.
 */
export interface BoundedJournal {
  text: string;
  /**
   * True when the SOURCE already bounded the text at/after the requested
   * instant (journalctl --since=@epoch). journald's default line format
   * carries no year, so per-line dating is impossible there — bounding at the
   * source is what keeps the #150 guarantee on systemd hosts. False means the
   * text is a raw file read and every line must prove its own freshness.
   */
  preBounded: boolean;
}

export interface RunningPluginVersionDeps {
  /**
   * Returns gateway journal/log text for the window starting at `sinceMs`,
   * or null when it can't be read.
   */
  readGatewayJournal: (sinceMs: number) => BoundedJournal | null;
  /**
   * The RUNNING gateway's process start (ms), or null when it cannot be
   * proven. #150: a Mac reported "v4.14.10 running" off a log line written in
   * May because nothing bounded the log by the life of the process it was
   * being quoted about. No line older than this instant may be called
   * "running".
   */
  readGatewayProcessStartMs: () => number | null;
  /** #214 — running gateway pid, so a CLI registration line is not quoted as the gateway. */
  readGatewayPid?: () => number | null;
  /**
   * #317 — version proven loaded by the live gateway roster (same evidence as
   * "plugin loaded: roster-confirmed"). Used only when the log channel has no
   * fresh `[shieldcortex] … registered` line. A FRESH stale log line still wins
   * (the #94 class).
   */
  readRosterConfirmedVersion?: () => string | null;
}

/**
 * Extract the running realtime-plugin version from a gateway journal by taking
 * the LAST `[shieldcortex] vX.Y.Z registered` line — journald/log output is
 * chronological (oldest → newest), so the final match is the current start's
 * registration. Returns null when no registration line is present.
 */
export function parseRunningPluginVersion(journal: string, gatewayPid?: number | null): string | null {
  // Matches "[shieldcortex] v4.47.8 registered (...)" including semver
  // pre-release/build suffixes. Global so we can walk to the final match.
  const re = /\[shieldcortex\]\s+v(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\s+registered/g;
  let match: RegExpExecArray | null;
  let last: string | null = null;
  while ((match = re.exec(journal)) !== null) {
    if (gatewayPid != null) {
      const lineStart = journal.lastIndexOf('\n', match.index) + 1;
      const lineEnd = journal.indexOf('\n', match.index);
      const line = journal.slice(lineStart, lineEnd < 0 ? journal.length : lineEnd);
      const pid = parseLogLinePid(line);
      if (pid != null && pid !== gatewayPid) continue;
    }
    last = match[1];
  }
  return last;
}

/**
 * #150: the bounded variant — only registration lines dated at/after `sinceMs`
 * count, and a line that cannot be dated cannot be called fresh. The unbounded
 * parser above remains for callers that genuinely want "newest ever".
 */
export function parseRunningPluginVersionSince(
  journal: string,
  sinceMs: number,
  gatewayPid?: number | null,
): string | null {
  const sightings = parseRegistrationsSince(journal, sinceMs);
  const usable = gatewayPid == null
    ? sightings
    : sightings.filter((s) => s.pid == null || s.pid === gatewayPid);
  return usable.length > 0 ? usable[usable.length - 1].version : null;
}

/**
 * Real journal reader: prefer the user gateway service journal, fall back to
 * OpenClaw's on-disk gateway log. Returns null on ANY failure (no systemd, no
 * perms, no log file) so the check downgrades to "cannot verify" rather than a
 * false green. Follows the execFileSync-with-stderr-swallowed pattern used by
 * the dashboard-staleness probe.
 */
export function realRunningPluginVersionDeps(home: string = os.homedir()): RunningPluginVersionDeps {
  return {
    readGatewayJournal: (sinceMs: number): BoundedJournal | null => {
      // 1. systemd user journal, bounded AT THE SOURCE (#150): journald's
      //    default format has no year, so per-line dating is impossible —
      //    --since makes the whole window provably fresh instead.
      try {
        const out = execFileSync(
          'journalctl',
          ['--user', '-u', 'openclaw-gateway', '--no-pager', '-n', '2000', `--since=@${Math.floor(sinceMs / 1000)}`],
          { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
        );
        if (typeof out === 'string' && out.trim().length > 0) return { text: out, preBounded: true };
      } catch {
        // no systemd / unit unknown / no perms — fall through to the log file
      }

      // 2. On-disk gateway log fallback for non-systemd installs.
      const candidates = [
        path.join(home, '.openclaw', 'logs', 'gateway.log'),
        path.join(home, '.openclaw', 'logs', 'openclaw-gateway.log'),
        path.join(home, '.openclaw', 'gateway.log'),
      ];
      for (const file of candidates) {
        try {
          if (fs.existsSync(file)) {
            const text = fs.readFileSync(file, 'utf8');
            if (text.trim().length > 0) return { text, preBounded: false };
          }
        } catch {
          // unreadable — try the next candidate
        }
      }

      // 3. OpenClaw's default log dir (/tmp/openclaw/openclaw-YYYY-MM-DD.log,
      //    ISO-dated JSON lines — the layout every current install writes).
      try {
        const dir = '/tmp/openclaw';
        const logs = fs
          .readdirSync(dir)
          .filter((n) => n.startsWith('openclaw-') && n.endsWith('.log'))
          .sort();
        const parts: string[] = [];
        for (const name of logs.slice(-2)) {
          try {
            parts.push(fs.readFileSync(path.join(dir, name), 'utf8'));
          } catch {
            // skip unreadable file
          }
        }
        const text = parts.join('\n');
        if (text.trim().length > 0) return { text, preBounded: false };
      } catch {
        // no default log dir either
      }

      return null;
    },
    readGatewayProcessStartMs: (): number | null => readRunningGatewayProcess(home)?.startedAtMs ?? null,
    readGatewayPid: (): number | null => readRunningGatewayProcess(home)?.pid ?? null,
    readRosterConfirmedVersion: (): string | null => {
      try {
        return rosterConfirmedSelectedVersion(
          reconcilePluginState(gatherReconcileInput(home, { expectedVersion: pkg.version })),
        );
      } catch {
        // roster unreadable — log path stays the only proof
      }
      return null;
    },
  };
}

/**
 * #317's roster-composed version, honestly sourced (#260, Sol r2): the
 * version read out of the build OpenClaw SELECTED, and only when the running
 * gateway's roster proves the plugin loaded. Null otherwise — in particular
 * for a version that came from ShieldCortex's own disk scan, which is not the
 * selected copy and used to be compared against itself (disk vs disk).
 */
export function rosterConfirmedSelectedVersion(verdict: ReconcileVerdict): string | null {
  if (verdict.loadedInLiveRoster !== true || verdict.installedVersionSource !== 'selected-build') return null;
  return verdict.installedVersion ?? null;
}

export async function checkOpenClawRunningPluginVersion(
  home: string = os.homedir(),
  deps: RunningPluginVersionDeps = realRunningPluginVersionDeps(home),
): Promise<CheckResult> {
  const label = 'OpenClaw plugin running version';

  if (!fs.existsSync(path.join(home, '.openclaw'))) {
    return { label, status: 'info', message: 'skipped (OpenClaw not detected)' };
  }

  const diskVersion = readInstalledRealtimePluginVersion(home);
  if (!diskVersion) {
    return { label, status: 'info', message: 'skipped (realtime plugin not installed)' };
  }

  // #150: bound the log by the life of the process it is being quoted about.
  // A Mac reported "v4.14.10 running" off a line written two months earlier —
  // a confident, specific claim from an artifact nothing had touched since
  // May. Without a process-start instant to bound against, the newest line in
  // a log proves nothing about NOW, so the honest answer is unknown.
  const processStartMs = deps.readGatewayProcessStartMs();
  if (processStartMs == null) {
    return {
      label,
      status: 'info',
      message:
        `cannot verify running version (the running gateway's start time could not be established, ` +
        `so no log line can be proven to describe the current process); on-disk v${diskVersion}`,
    };
  }

  const journal = deps.readGatewayJournal(processStartMs);
  if (journal === null) {
    return {
      label,
      status: 'info',
      message:
        `cannot verify running version (gateway journal unreadable — no systemd/journald access, ` +
        `unknown unit, or no gateway log); on-disk v${diskVersion}`,
    };
  }

  const gatewayPid = deps.readGatewayPid?.() ?? null;
  const running = journal.preBounded
    ? parseRunningPluginVersion(journal.text, gatewayPid)
    : parseRunningPluginVersionSince(journal.text, processStartMs, gatewayPid);
  if (!running) {
    const historic = journal.preBounded ? null : parseRunningPluginVersion(journal.text);
    const roster = deps.readRosterConfirmedVersion?.() ?? null;
    if (roster && roster === diskVersion) {
      return {
        label,
        status: 'pass',
        message:
          `loaded (roster-confirmed) from the selected build v${roster}, which matches on-disk v${diskVersion}; ` +
          `no registration line names the version this process loaded (log line unavailable on this platform)`,
      };
    }
    return {
      label,
      status: 'info',
      message:
        `running version UNKNOWN — no \`[shieldcortex] … registered\` line since the running gateway ` +
        `started (${new Date(processStartMs).toISOString()}); on-disk v${diskVersion}.` +
        (historic ? ` An older line exists (v${historic}) but predates this process and proves nothing about it` : '') +
        (process.platform === 'darwin'
          ? ' On macOS LaunchAgent hosts this is usually a log-channel gap, not an unload — see `openclaw gateway restart` / `launchctl print gui/$(id -u)/ai.openclaw.gateway`'
          : ''),
    };
  }

  if (running === diskVersion) {
    return {
      label,
      status: 'pass',
      message: `running v${running} matches on-disk v${diskVersion} (gateway loaded the current build)`,
    };
  }

  return {
    label,
    status: 'warn',
    message:
      `stale plugin loaded (v${running} running, v${diskVersion} on disk) — the gateway is still ` +
      `enforcing the older build; a gateway restart is needed to pick up the on-disk upgrade`,
    fix:
      'Restart the OpenClaw gateway so it re-registers the on-disk plugin:\n' +
      `  ${gatewayRestartAdvice()}\n` +
      'Until then the live interceptor is the version shown as "running", not the one on disk.',
  };
}

/**
 * #156 — the aiquant silent-skip is a static property of the installed
 * manifest. A 2026.7.x gateway will not load us at boot unless
 * `activation.onStartup === true` or `activation.onCapabilities` lists `hook`.
 */
export function readPluginStartupIntent(home: string = os.homedir()): {
  onStartup: boolean;
  hookCapability: boolean;
  source: string;
} | null {
  const candidates = [
    path.join(home, '.openclaw', 'extensions', 'shieldcortex-realtime', 'openclaw.plugin.json'),
  ];
  // #317 — modern npm-projects layout (same ground-truth path as on-disk version).
  try {
    const install = resolveRealtimePluginInstallPath(home);
    if (install) {
      candidates.push(path.join(install, 'openclaw.plugin.json'));
      candidates.push(path.join(install, 'dist', 'openclaw.plugin.json'));
    }
  } catch {
    // ignore
  }
  for (const file of candidates) {
    try {
      if (!fs.existsSync(file)) continue;
      const raw = JSON.parse(fs.readFileSync(file, 'utf-8')) as { activation?: { onStartup?: unknown; onCapabilities?: unknown } };
      const act = raw.activation && typeof raw.activation === 'object' ? raw.activation : {};
      const caps = Array.isArray(act.onCapabilities) ? act.onCapabilities : [];
      return {
        onStartup: act.onStartup === true,
        hookCapability: caps.includes('hook'),
        source: file,
      };
    } catch {
      continue;
    }
  }
  return null;
}

export async function checkPluginStartupIntent(home: string = os.homedir()): Promise<CheckResult> {
  const label = 'OpenClaw plugin startup intent';
  if (!fs.existsSync(path.join(home, '.openclaw'))) {
    return { label, status: 'info', message: 'skipped (OpenClaw not detected)' };
  }
  const intent = readPluginStartupIntent(home);
  if (!intent) {
    return { label, status: 'info', message: 'skipped (no installed plugin manifest)' };
  }
  if (intent.onStartup && intent.hookCapability) {
    return {
      label,
      status: 'pass',
      message: `installed manifest declares onStartup + hook capability (${intent.source.replace(home, '~')})`,
    };
  }
  return {
    label,
    status: 'fail',
    message:
      `installed plugin manifest will not load at gateway boot ` +
      `(activation.onStartup=${intent.onStartup}, hook capability=${intent.hookCapability}) — ` +
      `this is the aiquant silent-skip`,
    fix:
      'Reinstall the current plugin so the on-disk manifest has `activation.onStartup: true` and `onCapabilities: ["hook"]`: `shieldcortex repair` or `' + cliRealtimeInstallCommand() + '`.',
  };
}

/**
 * State permissions (#163).
 *
 * Hardening audit, 1 Aug 2026: on a live default install `memories.db` was 644
 * (world-readable — the whole data asset of a memory-security product) and
 * `audit/` was 775 (group-writable — a forensic trail a non-owner can delete or
 * forge). No code set a mode on either; they inherited the umask.
 *
 * Doctor MEASURES and reports; the correction belongs to install/repair, which
 * the operator invoked deliberately. Reporting a mode we quietly changed behind
 * their back would be its own dishonesty.
 */
/**
 * The installed OpenClaw SKILL must track the CLI version (#179).
 *
 * Found in the field, 1 Aug: a box whose every surface read green was carrying
 * a skill copy 21 releases stale — nothing compared the skill to anything, so
 * the drift was invisible by construction. The skill is the fleet's operating
 * manual for this product; a stale one instructs agents in behaviour the
 * shipped code no longer has.
 *
 * Absent skill is INFO, not a failure — Claude-Code-only installs never want
 * it. Drift is a WARN with the one command that fixes it.
 */
export async function checkOpenClawSkillVersion(
  home: string = os.homedir(),
  cliVersion: string = pkg.version,
): Promise<CheckResult> {
  const label = 'OpenClaw skill version';
  const { findInstalledSkillDirs, readInstalledSkillVersion, readConfiguredAgentIds, preferredSkillAgent } = await import('../setup/openclaw.js');
  const agent = preferredSkillAgent(readConfiguredAgentIds(home));
  // Agent ids are config data, so quote unusual ids in the copy-paste command.
  const agentArg = agent && (/^[\w.-]+$/.test(agent) ? agent : `'${agent.replace(/'/g, `'\\''`)}'`);
  const installCommand = `shieldcortex openclaw skill install${agentArg ? ` --agent ${agentArg}` : ''}`;
  const dirs = findInstalledSkillDirs(home);
  if (dirs.length === 0) {
    // Remediation lives in `message`, not `fix` — this is the only such site,
    // and it is tagged so the gate annotates it too (#221).
    return {
      label,
      status: 'info',
      message: `skill not installed (optional) — \`${installCommand}\` adds it`,
      needsOpenClawCli: { subcommand: 'skills' },
    };
  }
  const v = readInstalledSkillVersion(dirs[0]);
  if (!v) {
    return {
      label, status: 'warn',
      message: `skill present at ${dirs[0]} but its SKILL.md version is unreadable`,
      fix: `Run ${installCommand} to reinstall a clean copy`,
      needsOpenClawCli: { subcommand: 'skills' },
    };
  }
  if (v === cliVersion) {
    return { label, status: 'pass', message: `skill v${v} matches CLI v${cliVersion}` };
  }
  return {
    label, status: 'warn',
    message: `skill v${v} does not match CLI v${cliVersion} — agents are reading stale instructions`,
    fix: `Run ${installCommand}`,
    needsOpenClawCli: { subcommand: 'skills' },
  };
}

export async function checkStatePermissions(stateDir: string = getShieldCortexDir()): Promise<CheckResult> {
  const label = 'State permissions';
  let findings: Array<{ path: string; found: string; required: string }>;
  try {
    const { auditStatePermissions } = await import('../setup/state-permissions.js');
    findings = auditStatePermissions(stateDir);
  } catch (err) {
    return { label, status: 'warn', message: `could not measure — ${err instanceof Error ? err.message : String(err)}` };
  }

  if (findings.length === 0) {
    return { label, status: 'pass', message: 'owner-only (0700 dirs, 0600 files)' };
  }

  const worst = findings.map(f => `${path.basename(f.path)} ${f.found}`).slice(0, 4).join(', ');
  return {
    label,
    status: 'fail',
    message:
      `${findings.length} path(s) readable or writable beyond the owner (${worst}${findings.length > 4 ? ', …' : ''}) — ` +
      `the memory database and the audit trail must be owner-only`,
    // #218: point at `repair` — it now re-hardens the state tree directly
    // (runStatePermissionPass) without rewriting CLAUDE.md/hooks the way a full
    // `install` does. The manual one-liner uses an explicit `audit approvals
    // logs` list rather than a `{…}` brace expansion, because the guard's
    // touch-approval-store rule gates the expanded form (approving our own
    // printed advice would be its own paper cut).
    fix: 'Run `shieldcortex repair` (it re-hardens the state tree), or by hand: chmod 700 ~/.shieldcortex && chmod 700 ~/.shieldcortex/audit ~/.shieldcortex/approvals ~/.shieldcortex/logs && chmod 600 ~/.shieldcortex/memories.db* ~/.shieldcortex/config.json*',
  };
}

// ── Check 8: Optional ML package, then model cache ───────
/**
 * The package the embedding worker and the semantic-analysis layer actually
 * load, by a dynamic import of @huggingface/transformers. This check only
 * resolves that specifier. It never imports it.
 */
const OPTIONAL_ML_PACKAGE = '@huggingface/transformers';

/**
 * Exact doctor token for a dropped optional install. Info rows must not use it.
 */
const OPTIONAL_ML_MISSING_TOKEN = 'missing optional dependency: @huggingface/transformers';

export type OptionalMlResolve = (spec: string) => string;

export interface OptionalMlProbe {
  /**
   * Whole environment for the skip decision when provided. Omit it to read
   * process.env. A partial object is not merged — that is how tests keep
   * Jest's global SHIELDCORTEX_SKIP_EMBEDDINGS=1 from becoming an opt-out
   * they did not ask for.
   */
  env?: Record<string, string | undefined>;
  /** Injected. Production uses {@link defaultResolveOptionalMlPackage}. */
  resolve?: OptionalMlResolve;
  /** Injected. Production uses {@link defaultOptionalMlNativeBinding}. */
  nativeBinding?: OptionalMlNativeBindingProbe;
}

/**
 * #1201. Whether onnxruntime-node, as the resolved transformers entry would
 * require it, has a native binding for this platform. 'unknown' means the
 * probe could not see the layout it knows; doctor then claims nothing.
 */
export type OptionalMlNativeBinding =
  | { state: 'present' }
  | { state: 'absent'; target: string; version: string | null }
  | { state: 'unknown' };

export type OptionalMlNativeBindingProbe = (resolvedEntry: string) => OptionalMlNativeBinding;

/**
 * onnxruntime-node 1.24+ ships no darwin/x64 prebuild. On an Intel Mac the
 * optional package installs, resolves and has every JS file, and still cannot
 * load: transformers requires onnxruntime-node at import, and its
 * dist/binding.js requires ../bin/napi-v6/<platform>/<arch>/onnxruntime_binding.node.
 * That throws before any model download. This stats the same file from the
 * same resolution point (transformers' own require). It does not import or
 * load anything. No bin/napi-v6 directory at all means a layout this probe does
 * not know, so it reports 'unknown' rather than a missing build on every host.
 */
function defaultOptionalMlNativeBinding(resolvedEntry: string): OptionalMlNativeBinding {
  try {
    const from = resolvedEntry.startsWith('file:') ? new URL(resolvedEntry) : resolvedEntry;
    const ortMain = createRequire(from).resolve('onnxruntime-node');
    const ortRoot = path.dirname(path.dirname(ortMain));
    const napiDir = path.join(ortRoot, 'bin', 'napi-v6');
    if (!fs.statSync(napiDir).isDirectory()) return { state: 'unknown' };
    const binding = path.join(napiDir, process.platform, process.arch, 'onnxruntime_binding.node');
    if (fs.existsSync(binding)) return { state: 'present' };
    let version: string | null = null;
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(ortRoot, 'package.json'), 'utf8')) as { version?: unknown };
      if (typeof pkg.version === 'string') version = pkg.version;
    } catch {
      // Version is only display text; the missing binding is the finding.
    }
    return { state: 'absent', target: `${process.platform}/${process.arch}`, version };
  } catch {
    return { state: 'unknown' };
  }
}

/**
 * Resolve-only. Does not import the module, load onnx, or touch the cache.
 *
 * Default is `import.meta.resolve`, the same call CI uses and the same ESM
 * condition the worker loads (package exports `node.import` →
 * dist/transformers.node.mjs). `createRequire().resolve` is a different
 * contract: this package is `"type": "module"` and its `require` condition
 * points at dist/transformers.node.cjs. Both files exist in 3.8.1 and 4.3.2,
 * so a require-resolve would pass on a complete install, but a missing CJS
 * entry must not be reported as a missing package while the ESM entry the
 * runtime imports is a file on disk. Resolution is not presence:
 * import.meta.resolve returns a file URL for an exports target even when that
 * file is absent. On this Node, import.meta.resolve takes one argument and
 * resolves from the calling module (dist/cli/doctor.js once built).
 */
export function resolveOptionalMlPackage(resolve?: OptionalMlResolve): string {
  return (resolve ?? defaultResolveOptionalMlPackage)(OPTIONAL_ML_PACKAGE);
}

function defaultResolveOptionalMlPackage(spec: string): string {
  return import.meta.resolve(spec);
}

function embeddingsIntentionallyDisabled(env?: Record<string, string | undefined>): boolean {
  // Same comparison as src/embeddings/generator.ts. 'true' / 'yes' are not an opt-out.
  return (env ?? process.env).SHIELDCORTEX_SKIP_EMBEDDINGS === '1';
}

/**
 * A nonempty resolved string is not an install. The ESM target has to be a
 * local file. This stats that file. It does not import the module, load onnx,
 * or download anything. A missing export is the same unavailable install as a
 * resolve that throws.
 */
function resolvedOptionalMlFileExists(resolved: string): boolean {
  if (typeof resolved !== 'string' || resolved.length === 0) return false;
  try {
    const fileUrl = resolved.startsWith('file:')
      ? new URL(resolved)
      : path.isAbsolute(resolved)
        ? pathToFileURL(resolved)
        : null;
    if (fileUrl === null || fileUrl.protocol !== 'file:') return false;
    return fs.statSync(fileUrl).isFile();
  } catch {
    return false;
  }
}

/** The resolved ESM entry when it is a file on disk, else null. */
function optionalMlPresentEntry(resolve?: OptionalMlResolve): string | null {
  try {
    const resolved = resolveOptionalMlPackage(resolve);
    return resolvedOptionalMlFileExists(resolved) ? resolved : null;
  } catch {
    return null;
  }
}

/** #1201: the platform the native binding is missing for, or null. */
function optionalMlNativeBuildGap(
  entry: string,
  opts: OptionalMlProbe,
): { target: string; version: string | null } | null {
  const probe = (opts.nativeBinding ?? defaultOptionalMlNativeBinding)(entry);
  return probe.state === 'absent' ? { target: probe.target, version: probe.version } : null;
}

type OptionalMlBlock =
  | { kind: 'missing' }
  | { kind: 'disabled' }
  | { kind: 'no-native-build'; target: string; version: string | null };

/**
 * Shared gate for the cache and coverage rows. One presence helper, not a
 * second copy of the resolve call. 'disabled' wins over 'missing': an
 * intentional opt-out is not a failed install. A missing exported file is
 * 'missing', so those rows do not promise a download. A present package whose
 * onnxruntime-node has no binding for this platform (#1201, Intel Macs) fails
 * at import, before any download, so those rows must not promise one either.
 */
function optionalMlUseBlock(opts: OptionalMlProbe = {}): OptionalMlBlock | null {
  if (embeddingsIntentionallyDisabled(opts.env)) return { kind: 'disabled' };
  const entry = optionalMlPresentEntry(opts.resolve);
  if (entry === null) return { kind: 'missing' };
  const gap = optionalMlNativeBuildGap(entry, opts);
  return gap ? { kind: 'no-native-build', ...gap } : null;
}

/**
 * A bounded semver-shaped onnxruntime-node version. The value comes from the
 * installed package.json and is display text only: anything else is omitted,
 * never echoed, so junk or overlong metadata cannot swamp the warning.
 */
const DISPLAYABLE_ORT_VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9A-Za-z.-]{1,40})?$/;

/** Display text for a missing onnxruntime-node build. */
function nativeBuildGapText(gap: { target: string; version: string | null }): string {
  const ort =
    gap.version !== null && DISPLAYABLE_ORT_VERSION.test(gap.version)
      ? `onnxruntime-node ${gap.version}`
      : 'onnxruntime-node';
  return `${ort} has no native build for ${gap.target}`;
}

/**
 * #1108. A missing optional package used to leave doctor at exit 0, with the
 * Embeddings row promising a download that cannot happen. This row is the
 * named install failure. A resolved exports target that is not a file on disk
 * is that same failure: the package metadata can survive without the module
 * the worker would import. It does not inspect the cache and it does not open
 * the database — those are different faults.
 *
 * SHIELDCORTEX_SKIP_EMBEDDINGS=1 is the documented opt-out (generator.ts
 * rejects, background preload does not run, and the semantic-analysis layer
 * degrades to available:false). The review-copilot judge worker imports
 * transformers without reading that flag, so this row does not claim the
 * flag disables that path.
 */
export async function checkOptionalMlStack(opts: OptionalMlProbe = {}): Promise<CheckResult> {
  const label = 'Optional ML stack';
  const skipped = embeddingsIntentionallyDisabled(opts.env);
  const entry = optionalMlPresentEntry(opts.resolve);
  const present = entry !== null;
  if (!present && !skipped) {
    return {
      label,
      status: 'fail',
      message:
        `${OPTIONAL_ML_MISSING_TOKEN} — semantic recall cannot load. ` +
        'This is an install problem, not a model-cache miss and not database corruption.',
      fix:
        'Reinstall so the optional package is retained. npm can drop it when an install script in its subtree fails and still exit 0. ' +
        'If semantic recall is not wanted, set SHIELDCORTEX_SKIP_EMBEDDINGS=1. ' +
        'Do not repair the model cache or the database for this row.',
    };
  }
  if (skipped && !present) {
    return {
      label,
      status: 'info',
      message:
        'embeddings are intentionally disabled via SHIELDCORTEX_SKIP_EMBEDDINGS=1, so the optional package is not required. ' +
        'Semantic recall and the semantic-analysis defence layer stay unavailable.',
    };
  }
  if (skipped && present) {
    return {
      label,
      status: 'info',
      message:
        '@huggingface/transformers is installed, but embeddings are intentionally disabled via SHIELDCORTEX_SKIP_EMBEDDINGS=1. ' +
        'Semantic recall and the semantic-analysis defence layer stay unavailable. ' +
        'Package presence only — model cache and inference were not checked.',
    };
  }
  // #1201: present is not loadable. WARN, not FAIL: nothing is broken that a
  // repair would mend, memories are still saved and keyword search works.
  const gap = entry === null ? null : optionalMlNativeBuildGap(entry, opts);
  if (gap) {
    const intelMac = gap.target === 'darwin/x64';
    return {
      label,
      status: 'warn',
      message:
        `@huggingface/transformers is installed, but ${nativeBuildGapText(gap)}, so it cannot load` +
        (intelMac ? ' (onnxruntime-node stopped shipping Intel Mac builds in 1.24)' : '') + '. ' +
        'Semantic recall, dedup and the semantic-analysis defence layer are unavailable on this machine; ' +
        'memories are still saved and found by keyword search. No model is downloaded: the import fails first.',
      fix: intelMac
        ? 'No reinstall or cache repair restores this on an Intel Mac. x64 Node under Rosetta on Apple silicon also reports darwin/x64: install arm64 Node to fix that case. ' +
          'To acknowledge it and quiet this row, set SHIELDCORTEX_SKIP_EMBEDDINGS=1.'
        : `Reinstall so the optional package is complete. If ${gap.target} is still missing afterwards, onnxruntime-node does not ship it; ` +
          'set SHIELDCORTEX_SKIP_EMBEDDINGS=1 to acknowledge it. Do not repair the model cache or the database for this row.',
    };
  }
  return {
    label,
    status: 'pass',
    message:
      'optional dependency @huggingface/transformers is installed. Package presence only — model cache and inference were not checked.',
  };
}

export async function checkModelCache(
  opts: OptionalMlProbe = {},
): Promise<CheckResult> {
  // #383: "directory non-empty" was a green lie for truncated model.onnx.
  // Integrity is size (+ trusted sidecar sha, or live sha). Never pass a
  // corrupt weight; never fail the whole doctor run on a missing optional model.
  // #632: root, offline flag and HF_ENDPOINT come from the worker's resolver.
  // Files on disk are not inference — the message never claims it is active.
  // #1108: do not inspect, and do not promise a download, when the package
  // cannot be resolved, the resolved ESM entry is not a file, or embeddings
  // were intentionally turned off. One fail lives on the Optional ML stack
  // row; this row must not invent a second, and it must not relabel a missing
  // package as a corrupt cache.
  const blocked = optionalMlUseBlock(opts);
  if (blocked?.kind === 'missing') {
    return {
      label: 'Embeddings',
      status: 'info',
      message:
        'model cache not inspected — the optional package is not installed (see the Optional ML stack row). ' +
        'This is not a corrupt cache. No download is offered from this row.',
    };
  }
  if (blocked?.kind === 'disabled') {
    return {
      label: 'Embeddings',
      status: 'info',
      message:
        'model cache not inspected — embeddings are intentionally disabled via SHIELDCORTEX_SKIP_EMBEDDINGS=1 ' +
        '(see the Optional ML stack row). No download is offered while that flag is set.',
    };
  }
  if (blocked?.kind === 'no-native-build') {
    return {
      label: 'Embeddings',
      status: 'info',
      message:
        `model cache not inspected — ${nativeBuildGapText(blocked)} (see the Optional ML stack row), ` +
        'so the package fails to load before any download. No download is offered from this row.',
    };
  }
  try {
    const { inspectEmbeddingModelForDoctor } = await import('../embeddings/model-cache.js');
    const formatted = await inspectEmbeddingModelForDoctor({ env: opts.env });
    return {
      label: 'Embeddings',
      status: formatted.status,
      message: formatted.message,
      ...(formatted.fix ? { fix: formatted.fix } : {}),
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { label: 'Embeddings', status: 'warn', message: `check failed — ${msg}` };
  }
}

// ── Main runner ───────────────────────────────────────────
/**
 * Detect a stale dashboard service — the launchd parent serving an OLD build
 * from memory after a global update (it doesn't re-exec on npm install). The
 * postinstall auto-kick handles this on update; this is the safety net + the
 * visible signal when it didn't fire (e.g. updated via a path postinstall skips).
 */
export async function checkDashboardFreshness(): Promise<CheckResult> {
  const label = 'Dashboard freshness';
  try {
    const r = detectStaleDashboard(realDeps());
    if (r.stale) {
      return {
        label,
        status: 'warn',
        message: `dashboard service (pid ${r.pid}) predates the installed build — serving stale code (old theme/assets)`,
        fix: 'launchctl kickstart -k gui/$(id -u)/com.shieldcortex.dashboard',
      };
    }
    if (r.reason === 'process-current') {
      return { label, status: 'pass', message: 'dashboard service is running the current build' };
    }
    if (r.reason === 'not-darwin' || r.reason === 'service-not-loaded' || r.reason === 'service-not-running') {
      return { label, status: 'info', message: 'no managed dashboard service running' };
    }
    // process-start-unknown / install-mtime-unknown — couldn't determine; don't claim "current".
    return { label, status: 'info', message: 'could not determine dashboard build freshness' };
  } catch {
    return { label, status: 'info', message: 'could not probe the dashboard service' };
  }
}

/**
 * Split the report into lines worth printing and the dependent checks that
 * were skipped only because the database has not been created yet.
 *
 * Exported for tests: the first-run contract is that a clean box shows no ❌
 * and no ⚠️, and that the cascade of dependent skips collapses to one note.
 */
export function partitionUninitialisedSkips(
  results: CheckResult[],
): { visible: CheckResult[]; suppressed: CheckResult[] } {
  return {
    visible: results.filter(r => r.skipped !== 'db-uninitialised'),
    suppressed: results.filter(r => r.skipped === 'db-uninitialised'),
  };
}

/**
 * What `shieldcortex doctor` reports back to its caller — and to the shell.
 */
export interface DoctorSummary {
  passed: number;
  warnings: number;
  failures: number;
  infos: number;
  total: number;
  exitCode: number;
  /**
   * Present only when `--ai` was passed (#157). Computed strictly AFTER
   * passed/warnings/failures/exitCode above — those are already final by the
   * time runDoctorAiSection() is ever called and are never revisited, so an
   * AI outcome (however confident) cannot feed back into doctor's own
   * verdicts. See doctor-explainer.ts's file header for the structural half
   * of this guarantee (DoctorExplainerResult has no verdict-shaped field).
   */
  ai?: DoctorExplainerOutcome;
}

/**
 * Render a `DoctorExplainerOutcome` as the lines doctor prints for `--ai`.
 * Pure — no I/O — so the three shapes (nothing to explain / no analysis
 * available / a grounded hypothesis) can be tested without a model or a
 * console. Exported for src/cli/__tests__/doctor-ai-section.test.ts.
 *
 * Every branch that shows a result also shows the disclaimer: this is the
 * operator-facing half of requirement #2 ("explains, never decides") — not
 * just enforced in the types, but said out loud where the operator reads it.
 */
export function formatAiSection(outcome: DoctorExplainerOutcome): string[] {
  const lines: string[] = [];
  lines.push(`\n  ${bold}AI analysis (--ai):${reset}`);

  if (!outcome.attempted) {
    // Requirement #1: the flag alone is not sufficient. Nothing was sent
    // anywhere, no model was billed, and that is the whole point of this line.
    lines.push(`  ${dim}${outcome.reason ?? 'nothing to explain'}${reset}`);
    return lines;
  }

  if (!outcome.result) {
    lines.push(`  ${dim}Optional --ai note skipped (${outcome.reason ?? 'no AI analysis available'}). The report above is complete. This is not a failed install.${reset}`);
    return lines;
  }

  const r = outcome.result;
  lines.push(`  ${yellow}Hypothesis${reset} (${r.confidence} confidence — based on: ${r.citedLabels.join(', ')}):`);
  lines.push(`  ${r.hypothesis}`);
  lines.push(`  ${dim}→ suggested next command:${reset} ${r.suggestedCommand}`);
  lines.push(
    `  ${dim}This is a hypothesis, not a diagnosis — nothing above changed a check's status. ` +
      `Verify before running anything.${reset}`,
  );
  return lines;
}

/**
 * Resolve a judge-model transport and run the explainer over `visible`'s
 * findings, returning both the printable lines and the raw outcome (for
 * DoctorSummary.ai).
 *
 * `deps.invoke` is the test seam: `undefined` (the production default) means
 * "resolve the real, pool-inherited transport" — the same `createCliInvoker`
 * the approval broker's judge uses (#143's cli-invoker.ts), so `doctor --ai`
 * brings no new keys, no new login, no second bill. `null` means "there is
 * definitively no model available" without spawning anything, which is how
 * tests exercise the fail-closed path and how a future "the pool told us it's
 * absent" caller could short-circuit this resolution.
 */
export async function runDoctorAiSection(
  visible: CheckResult[],
  deps: { invoke?: ModelInvoker | null } = {},
): Promise<{ lines: string[]; outcome: DoctorExplainerOutcome }> {
  const { runDoctorAiExplainer } = await import('../defence/iron-dome/doctor-explainer.js');

  let invoke = deps.invoke;
  if (invoke === undefined) {
    try {
      const { createCliInvoker } = await import('../defence/iron-dome/cli-invoker.js');
      invoke = createCliInvoker();
    } catch {
      // No CLI on PATH, or the module could not be loaded — fail closed to
      // "no AI analysis available" rather than throwing doctor's whole run.
      invoke = null;
    }
  }

  const outcome = await runDoctorAiExplainer(visible, invoke ?? null);
  return { lines: formatAiSection(outcome), outcome };
}

export const IRON_DOME_PROFILE_LABEL = 'Iron Dome profile';

/** Report unsafe stock settings in the effective local/cloud Iron Dome policy. */
export function ironDomeProfileVerdict(config: IronDomeConfig): CheckResult {
  if (config.enabled === false) {
    return {
      label: IRON_DOME_PROFILE_LABEL,
      status: 'info',
      message: 'Iron Dome not active — profile not checked',
    };
  }

  const defaultPhrase = config.killPhrase?.trim().toLowerCase() ===
    DEFAULT_IRON_DOME_CONFIG.killPhrase.trim().toLowerCase();
  const noPiiRules = !config.piiRules?.neverOutput?.length && !config.piiRules?.aggregatesOnly?.length;
  const noSubAgentBlocks = !config.subAgentRestrictions?.blockedOperations?.length;
  const gaps = [
    ...(defaultPhrase ? ['default kill phrase'] : []),
    ...(noPiiRules ? ['no PII rules'] : []),
    ...(noSubAgentBlocks ? ['no sub-agent blocks'] : []),
  ];

  if (defaultPhrase || noPiiRules) {
    const fixes: string[] = [];
    if (noPiiRules) {
      fixes.push('For PII rules, review the Iron Dome activate command with the school, enterprise, personal or paranoid profile before using it. Activating a profile replaces the whole Iron Dome config, including trusted channels, the kill phrase and all rule lists. Set the kill phrase afterwards.');
    }
    // Activating a profile replaces the phrase, so the phrase step follows either gap.
    fixes.push('Set a unique kill phrase (3–80 chars) in the dashboard Iron Dome view (http://localhost:3030).');
    return {
      label: IRON_DOME_PROFILE_LABEL,
      status: 'warn',
      message: `stock defaults: ${gaps.join(', ')}`,
      fix: fixes.join(' '),
    };
  }

  return {
    label: IRON_DOME_PROFILE_LABEL,
    status: 'pass',
    message: `${config.profile ?? 'custom'} profile${noSubAgentBlocks ? ' (no sub-agent blocks)' : ''}`,
  };
}

/**
 * Read the persisted Iron Dome config straight from the store, read-only.
 * Iron Dome keeps its config in the `iron_dome_config` table, and its own
 * loader goes through the database singleton — which the shipped doctor path
 * never initialises (#471), so that loader would silently return the disabled
 * default and this check would never fire. Returns null when nothing is stored.
 */
export function readStoredIronDomeConfig(dbPath: string): IronDomeConfig | null {
  if (!fs.existsSync(dbPath)) return null;
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const Database = require('better-sqlite3');
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    const hasTable = db.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'iron_dome_config'"
    ).get();
    if (!hasTable) return null;
    const row = db.prepare('SELECT value FROM iron_dome_config WHERE key = ?').get('config') as { value: string } | undefined;
    if (!row) return null;
    const parsed = JSON.parse(row.value) as Partial<IronDomeConfig>;
    return {
      ...DEFAULT_IRON_DOME_CONFIG,
      ...parsed,
      piiRules: { ...DEFAULT_IRON_DOME_CONFIG.piiRules, ...(parsed.piiRules ?? {}) },
      subAgentRestrictions: { ...DEFAULT_IRON_DOME_CONFIG.subAgentRestrictions, ...(parsed.subAgentRestrictions ?? {}) },
    };
  } finally {
    db.close();
  }
}

export async function checkIronDomeProfile(dbPath: string = getDbPath()): Promise<CheckResult> {
  try {
    const { isDatabaseInitialized } = await import('../database/init.js');
    if (isDatabaseInitialized()) {
      // In-process caller (MCP/API server): the effective config includes custom and cloud policy.
      const ironDome = await import('../defence/iron-dome/index.js');
      // Peek, not get: the loader writes normalised config back to the store.
      const effective = ironDome.peekEffectiveIronDomeConfig();
      if (!effective) return {
        label: IRON_DOME_PROFILE_LABEL,
        status: 'info',
        message: 'could not read Iron Dome profile — stored config unreadable',
      };
      return ironDomeProfileVerdict(effective);
    }
    const stored = readStoredIronDomeConfig(dbPath);
    if (!stored) {
      return { label: IRON_DOME_PROFILE_LABEL, status: 'info', message: 'Iron Dome not configured — profile not checked' };
    }
    return ironDomeProfileVerdict(stored);
  } catch {
    // Fixed text only, and no logging: parse errors quote the stored config,
    // which can hold the kill phrase and PII rules.
    return {
      label: IRON_DOME_PROFILE_LABEL,
      status: 'info',
      message: 'could not read Iron Dome profile — stored config unreadable',
    };
  }
}

/**
 * Exit-code policy.
 *
 * doctor used to always exit 0, so `shieldcortex doctor && …` succeeded on a
 * broken install and CI could not gate on it (#132). A ❌ now means exit 1.
 *
 * Warnings and info stay 0 deliberately: fresh-install states are ℹ️ (#129),
 * and a first run must not fail anyone's pipeline for being a first run.
 * `--strict` opts into escalating ⚠️ as well, for callers that want a
 * zero-tolerance gate.
 *
 * That split is the enforcement contract for every DELIBERATE-but-degraded
 * state — an operator's `enabled: false` being the canonical one (#12/#226).
 * Such a state warns and exits 0 for the human who chose it, and exits 1 under
 * `--strict` for the fleet that has decided it is not acceptable. Neither
 * audience needs the severity itself changed, and changing it would silently
 * override the other one's policy.
 */
export function doctorExitCode(results: CheckResult[], opts: { strict?: boolean } = {}): number {
  if (results.some(r => r.status === 'fail')) return 1;
  if (opts.strict && results.some(r => r.status === 'warn')) return 1;
  return 0;
}

export async function runDoctor(
  args: string[] = [],
  // #157: test seam only. Production's one call site (src/index.ts) never
  // passes a second argument, so `deps.aiInvoke` is `undefined` there and
  // runDoctorAiSection() resolves the real pool-inherited CLI transport.
  deps: { aiInvoke?: ModelInvoker | null } = {},
): Promise<DoctorSummary> {
  // Title is emitted by formatDoctorReport (mobile layout). Keep a single
  // leading blank so piped/cron capture still starts cleanly.
  console.log('');

  const results: CheckResult[] = [];

  // Run checks sequentially (some depend on DB access)
  const checks: Array<() => Promise<CheckResult | CheckResult[]>> = [
    // First deliberately: an unsupported Node is the root cause under which
    // every check below it is a symptom — including on a fresh box, where the
    // database checks have nothing to fail on.
    checkNodeRuntime,
    // Second, and necessarily ahead of EVERY check that opens or touches the
    // database (#471). On a stale better-sqlite3 12 under Node 24 the abort
    // fires from a handle destructor somewhere down that list, killing the
    // process mid-report; this row is the diagnosis, and its `haltsRun` is what
    // keeps the rest of the list from racing the crash. `checkNodeRuntime`
    // above it opens nothing, so it is not in that blast radius.
    checkNativeEngineCompat,
    checkDatabase,
    checkSchema,
    checkWritePath, // Smoke test: real INSERT/SELECT/DELETE round-trip — catches silent schema drift
    checkMemoryStats,
    checkSemanticCoverage, // #458: how much of the store semantic recall can actually see
    checkHooks,
    checkHookTimeouts,
    checkApprovalRoute,
    checkHookFailurePolicy,
    async () => checkRecallLanePin(),
    async () => checkRecallRepetition(), // #717: same top-k on every recent interactive recall
    checkAutoMemoryHooks,
    checkAutoMemorySampling,
    checkMemoryPlaneEmptyBrain,
    checkMemoryPlaneDrift,
    checkMemoryHostContract,
    checkMemoryCaptureDist,
    checkBrainWorker,
    checkProjectKeyConsistency,
    checkProcesses,
    checkDashboardFreshness,
    checkDiskUsage,
    async () => checkVolumeFreeSpace(getConfigDir()), // #1124: the filesystem, not the budget
    checkStatePermissions,
    checkLockFile,
    // #221: ahead of every OpenClaw check, so the root cause prints above the
    // symptoms and its fix leads the Suggested-fixes block.
    checkOpenClawConfigValid,
    checkOpenClawResidue,
    checkOpenClawHookFreshness,
    checkOpenClawPluginVersion,
    checkOpenClawSkillVersion,
    checkOpenClawPluginLoadState,
    checkOpenClawConversationScanning,
    checkOpenClawRunningPluginVersion,
    checkPluginStartupIntent,
    checkOpenClawPluginPackage,
    checkOpenClawDuplicateInstalls,
    checkHermesPluginShadowing,
    checkHermesPluginFreshness,
    checkOpenClawManagedPinDrift,
    checkOpenClawApprovalButtons,
    checkDefenceCanary,
    checkActionGuard,
    checkRuntimePosture,
    checkActionGuardReadiness,
    checkIronDomeProfile,
    checkCronDenials,
    checkThreatGraph,
    checkAttestationCoverage,
    checkChainedLedger,
    async () => checkStaleShieldCortexCopies(), // #674: an old copy can rewrite chained audit rows
    checkClaudeCodeVersion,
    checkAgentConfigWatch,
    checkOptionalMlStack,
    checkModelCache,
  ];

  for (const check of checks) {
    let halt = false;
    try {
      const result = await check();
      const produced = Array.isArray(result) ? result : [result];
      results.push(...produced);
      halt = produced.some(r => r.haltsRun === true);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      results.push({ label: 'Unknown', status: 'fail', message: `check crashed — ${msg}`, failNote: { what: 'A check stopped with an error.' } });
    }
    // After the push, never before it: the row that stops the run is the one
    // row that has to reach the report. See `CheckResult.haltsRun`.
    if (halt) break;
  }

  // --fix-project-keys: auto-repair the project-key collision warning
  // (unambiguous mappings only; backup + rewrite log via repairProjectKeys),
  // then re-run the check so the printed report reflects the post-fix state.
  if (args.includes('--fix-project-keys')) {
    const idx = results.findIndex((r) => r.label === 'Project keys');
    if (idx !== -1 && results[idx].status === 'warn') {
      try {
        const fix = await fixProjectKeyCollisions();
        const refreshed = await checkProjectKeyConsistency();
        const notes = [`auto-fixed ${fix.applied} row(s)`];
        if (fix.backupPath) notes.push(`backup: ${fix.backupPath}`);
        if (fix.skippedAmbiguous > 0) notes.push(`${fix.skippedAmbiguous} ambiguous mapping(s) skipped — resolve with --map`);
        results[idx] = { ...refreshed, message: `${refreshed.message} — ${notes.join('; ')}` };
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        results[idx] = { ...results[idx], message: `${results[idx].message} — auto-fix failed: ${msg}` };
      }
    } else if (idx !== -1) {
      console.log(`  ${dim}--fix-project-keys: nothing to fix (no collision warning).${reset}\n`);
    }
  }

  // --fix-action-guard (#209): migrate the deprecated interceptor.actionGuard
  // alias into the top-level actionGuard block (backup + rewrite via
  // fixActionGuardConfig), then re-run the check so the printed report
  // reflects the post-fix state.
  if (args.includes('--fix-action-guard')) {
    try {
      const fix = fixActionGuardConfig();
      if (fix.changed) {
        const refreshed = await checkActionGuard();
        const start = results.findIndex((r) => r.label.startsWith('Action guard'));
        if (start !== -1) {
          const kept = results.filter((r) => !r.label.startsWith('Action guard'));
          kept.splice(start, 0, ...refreshed);
          results.length = 0;
          results.push(...kept);
        } else {
          results.push(...refreshed);
        }
        console.log(`  ${dim}--fix-action-guard: ${fix.message}${reset}\n`);
      } else {
        console.log(`  ${dim}--fix-action-guard: ${fix.message}.${reset}\n`);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      console.log(`  ${dim}--fix-action-guard failed: ${msg}${reset}\n`);
    }
  }

  // --fix-hermes-plugin-copies (#569): move every non-canonical `shieldcortex`
  // copy out of its Hermes `plugins/` root, then re-run the check so the
  // printed report reflects the post-fix state rather than the state that was
  // true before the move.
  if (args.includes('--fix-hermes-plugin-copies')) {
    try {
      const fix = fixHermesPluginShadowing();
      console.log(`  ${dim}--fix-hermes-plugin-copies: ${fix.message}${reset}`);
      for (const move of fix.moved) {
        console.log(`  ${dim}  moved ${tildify(move.from)} → ${tildify(move.to)}${reset}`);
      }
      if (fix.moved.length > 0) {
        console.log(`  ${dim}  restart the Hermes gateway — plugin discovery only re-runs at start-up.${reset}`);
      }
      console.log();
      // A copy this command exists to relocate and could not — a symlink, a
      // shared tree, another filesystem — leaves the host still shadowed. The
      // row it produces is a `warn`, which only fails the run under `--strict`,
      // so the exit code is set here: an operator who asked for a repair and
      // did not get one must be able to see that from a script.
      if (fix.failed) process.exitCode = 1;
      if (fix.changed) {
        const refreshed = await checkHermesPluginShadowing();
        const idx = results.findIndex((r) => r.label === HERMES_PLUGIN_COPIES_LABEL);
        if (idx !== -1) results[idx] = refreshed;
        else results.push(refreshed);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      console.log(`  ${dim}--fix-hermes-plugin-copies failed: ${msg}${reset}\n`);
      process.exitCode = 1;
    }
  }

  // #221: strip remedies that cannot execute while OpenClaw's config is
  // invalid. Placed here because `results` is final and nothing has yet been
  // printed, filtered, counted or exited on — and it must not disturb any of
  // those. No-op unless the config check actually failed.
  const gated = applyOpenClawCliGate(results);

  // Collapse the dependent "no database yet" checks into one dim note. On a
  // fresh install they added Schema/Write path/Memories lines that all restate
  // the same single fact already reported by the Database line (#129).
  const { visible, suppressed } = partitionUninitialisedSkips(gated);

  // Summary counts stay on the RAW visible set (exit codes / CI gates).
  const passed = visible.filter(r => r.status === 'pass').length;
  const warnings = visible.filter(r => r.status === 'warn').length;
  const failures = visible.filter(r => r.status === 'fail').length;
  const infos = visible.filter(r => r.status === 'info').length;
  const total = visible.length;

  // Mobile/tmux report (render-only). Default collapses passes + duplicate
  // warning themes; --verbose restores the full pass list. Exit codes and
  // check logic are unchanged.
  const verbose = args.includes('--verbose') || args.includes('--debug');
  const hostTable = scanHostTable();
  const unwired = presentUnwired(hostTable);
  // #788: check messages and fixes carry host-derived text (install dirs,
  // error messages). The human report and the NEXT line read a display copy
  // with each line passed through the display sanitiser; `--json` below keeps
  // the raw `visible` rows (machine-readable output stays unsanitised).
  const displayRows = sanitiseDoctorRowsForDisplay(visible);
  let nextCommand: string | null = null;
  if (failures > 0) {
    nextCommand = nextCommandForFailures(displayRows);
  } else if (unwired.length > 0) {
    nextCommand = 'shieldcortex setup';
  }

  // `--json`: the same `visible` set the human report and the exit code are
  // computed from, emitted verbatim. Added for #501's built-artefact
  // regression, which has to assert on a REAL `dist/index.js doctor` run and
  // cannot do that by pattern-matching a width-wrapped, colour-coded, mobile
  // report. Deliberately the same array — a second derivation could be green
  // where the report is red, which is the failure mode doctor exists to avoid.
  // Returns before the human report so the output is parseable on its own.
  if (args.includes('--json')) {
    console.log(stringifyJsonTerminalSafe({
      version: String(pkg.version ?? ''),
      passed, warnings, failures, infos, total,
      exitCode: doctorExitCode(visible, { strict: args.includes('--strict') }),
      results: visible.map((r) => ({
        label: r.label, status: r.status, message: r.message, fix: r.fix,
        ...(r.verboseNote ? { verboseNote: r.verboseNote } : {}),
        // #970: additive — every posture record row says whether it is stale.
        ...(r.posture ? { stale: r.posture.stale, staleReason: r.posture.staleReason } : {}),
      })),
    }, 2));
    const jsonExit = doctorExitCode(visible, { strict: args.includes('--strict') });
    if (jsonExit !== 0) process.exitCode = jsonExit;
    return { passed, warnings, failures, infos, total, exitCode: jsonExit };
  }

  const style: DoctorReportStyle = { bold, reset, green, yellow, red, cyan, dim };
  const reportWidth = Number(process.env.COLUMNS || process.stdout?.columns || 80) || 80;
  const reportLines = formatDoctorReport(displayRows, {
    verbose,
    version: String(pkg.version ?? ''),
    target: (() => {
      try { return os.hostname(); } catch { return ''; }
    })(),
    color: shouldColorDoctor(),
    style,
    width: reportWidth,
    hostTableLines: formatHostTable(hostTable, String(pkg.version ?? ''), readHostGatePlanesWithPosture(), { verbose }),
    nextCommand,
  });
  for (const line of reportLines) console.log(line);

  if (args.includes('--repair')) {
    if (!isInteractiveTerminal()) {
      console.log('doctor --repair needs a terminal. Run `shieldcortex setup` instead.');
    } else {
      // An already-wired Claude Code host gets the same hook reconcile
      // `setup claude`, `update` and `repair` run, so the drift the hook rows
      // report (onFailure, timeouts, command paths, a deleted entry) heals
      // here too. "Already wired" is the shared strict decision, not the
      // host table's display detector.
      const reconciled = doctorReconcileClaudeHooks(hostTable.home);
      if (reconciled.line) console.log(reconciled.line);
      // Jobs from the table as it is now: a host the reconcile just healed is
      // not offered again.
      const jobs = repairJobsFor(reconciled.ran ? scanHostTable(hostTable.home) : hostTable);
      if (jobs.length === 0) {
        console.log('No named repair jobs. Hosts that are present are already wired.');
      } else if (args.includes('--agent')) {
        const brief = path.join(os.homedir(), '.shieldcortex', 'repair-brief.md');
        writeRepairAgentBrief(jobs, brief);
        console.log(`Bounded repair brief written to ${brief}`);
        console.log('Jobs: ' + jobs.join(', '));
        console.log('This does not spawn an agent. Open that brief in your own agent if you want.');
      } else {
        await offerUnwiredHosts({ mode: 'setup', autoApprove: false });
      }
    }
  }

  if (suppressed.length > 0) {
    console.log(`${dim}(${suppressed.map(r => r.label).join(', ')} checked once the database exists)${reset}`);
  }

  // (The Pro upsell footer that used to render here was removed with the
  // Free + Enterprise repricing \u2014 there is no self-serve tier to nudge
  // towards. `config --upsell-mute/--upsell-unmute` remain accepted no-ops.)

  // \u2500\u2500 doctor --ai (#157) \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  // Opt-in, explanation-only, and deliberately the LAST thing computed:
  // passed/warnings/failures/exitCode above are already final. The AI never
  // sees them as anything but read-only history and cannot feed back into
  // them \u2014 see DoctorSummary.ai's doc comment and doctor-explainer.ts's
  // header for the structural half of "explains, never decides".
  let ai: DoctorExplainerOutcome | undefined;
  if (args.includes('--ai')) {
    const section = await runDoctorAiSection(visible, { invoke: deps.aiInvoke });
    for (const line of section.lines) console.log(line);
    ai = section.outcome;
  }

  // Exit code. Set rather than process.exit() so buffered stdout is flushed
  // in full (doctor's report is long and often piped), and only ever set to
  // a failure \u2014 never reset to 0 over an exit code someone else set.
  const strict = args.includes('--strict');
  const exitCode = doctorExitCode(visible, { strict });
  if (exitCode !== 0) {
    process.exitCode = exitCode;
    const reason = failures > 0
      ? `${failures} failed check${failures !== 1 ? 's' : ''}`
      : `${warnings} warning${warnings !== 1 ? 's' : ''} (--strict)`;
    console.log(`${dim}exit ${exitCode} \u2014 ${reason}${reset}`);
    if (failures > 0) for (const line of failedCheckLines(displayRows, reportWidth)) console.log(line);
  }

  console.log('');

  // No closeDatabase() here, deliberately (#471). The shipped `shieldcortex
  // doctor` path never calls initDatabase() — every DB check opens its own
  // short-lived `new Database(...)` handle — so the singleton is always null
  // and the call would be inert. In-process callers (MCP server, OpenClaw
  // extension) DO own that singleton, and closing it from a read-only report
  // would shut their connection and unlink their startup lock. The Node 24
  // `Database::~Database` abort is fixed by the better-sqlite3 13 upgrade, not
  // by anything the doctor does at the end of its run.
  return { passed, warnings, failures, infos, total, exitCode, ai };
}
