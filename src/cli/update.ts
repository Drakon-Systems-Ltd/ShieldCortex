/**
 * `shieldcortex update` — animated, captured-output release flow.
 *
 * Replaces the v4.14.x wall-of-text update output with:
 *   - a header banner showing the version delta
 *   - one stage per concern (npm package, plugin, hooks, skill)
 *   - per-stage spinner + ✓/⚠/✗ + duration + condensed summary
 *   - npm and openclaw stdout/stderr captured; printed only on error
 *   - graceful fallback to plain text when not on a TTY (CI, piped output)
 *
 * Behaviour-preserving — every step does what the old inline flow did.
 */

import { spawn } from 'child_process';
import fs from 'fs';
import path from 'path';
import { homedir } from 'os';
import { fileURLToPath } from 'url';
import semver from 'semver';
import { resolveRealtimePluginInstallPath, readInstalledRealtimePluginVersion } from '../integrations/openclaw-plugin-state.js';
import {
  readRealtimeReplacementEvidence,
  readSelectedRealtimePluginVersion,
  type LinkedRealtimeInstall,
} from '../integrations/openclaw-realtime-install.js';
import { describeRunFailure, sanitiseForReport } from '../integrations/child-output.js';
import {
  BareRetryBudget,
  REALTIME_PLUGIN_PACKAGE,
  assessRealtimeReplacement,
  exactPluginPin,
  isLegacyNpmProtocolRefusal,
  landedVersionVerdict,
  parseNpmViewVersion,
  realtimePluginInstallArgs,
  realtimePluginInstallCommand,
  type ExistingRealtimeInstall,
  type RealtimePluginSpecSource,
} from '../setup/openclaw-plugin-spec.js';
import type { CapturedError } from '../integrations/child-output.js';
import {
  GATEWAY_BOOT_ENV_DISPLAY,
  redactGatewayCredentials,
  resolveGatewayBootCredentials,
  type GatewayBootCredentials,
  type GatewayCredentials,
  type SystemctlRunner,
} from '../integrations/openclaw-gateway-boot-env.js';
import {
  getWidth,
  supportsColor,
  supportsUnicode,
  renderUpdatePanel,
  deriveUpdateVerdict,
  defaultColorStyle,
  NO_STYLE,
  type VerdictKind,
  type UpdatePanelRow,
  sanitiseDisplayField,
} from './term-ui.js';
// Type-only: erased at compile time, so this adds no runtime edge to the
// native-binding module (which `stepVerifyEngine` still imports lazily).
import type { EnsureResult } from '../setup/native-binding.js';
// Type-only again: the two host-copy refreshers are loaded lazily inside their
// steps (they reach fs and, for Hermes, a python probe), so `update` keeps
// paying for them only on the run that uses them.
import type { HookRefreshResult as HookRefreshShape } from '../setup/openclaw.js';
import type { HermesRefreshResult as HermesRefreshShape } from '../setup/hermes-refresh.js';
// Classification only — the side-effect-free classifier module, never the
// better-sqlite3 loader.
import { isPackagedPrebuildLoadError } from '../database/native-load-classify.js';
import { helpGate } from './help-gate.js';
import {
  buildUpdateSummary,
  renderUpdateSummary,
  crossesGuardDefaultOff,
  renderGuardDefaultOffNotice,
  type UpdateSummaryInput,
} from './update-summary.js';
import type { ProtectionFacts } from '../setup/openclaw-reconcile.js';
import {
  resolveConversationAccessConsent,
  ALLOW_CONVERSATION_ACCESS_FLAG,
} from '../setup/conversation-access-consent.js';

// ── ANSI ────────────────────────────────────────────────────

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  magenta: '\x1b[35m',
  gray: '\x1b[90m',
};

const isTTY = Boolean(process.stdout.isTTY);

function paint(color: keyof typeof ANSI, s: string): string {
  // Color follows NO_COLOR / TERM=dumb / FORCE_COLOR — not bare isTTY alone.
  return supportsColor() ? `${ANSI[color]}${s}${ANSI.reset}` : s;
}

// ── Progress runner ─────────────────────────────────────────

const SPINNER_FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const LABEL_WIDTH = 24;

interface StepResult {
  status: 'ok' | 'warn' | 'skip' | 'failed' | 'blocked' | 'unproven';
  summary?: string;
  /**
   * What the failing child process actually said (#221). `summary` is padded
   * onto a single line, so anything multi-line has to live here or it destroys
   * the layout — and a cause that does not fit on one line is exactly the kind
   * that was previously thrown away.
   */
  detail?: string[];
  /** True when `detail` is a reduction of longer output (#221). */
  truncated?: boolean;
  /**
   * The step did not do the work it was asked to: a root another run holds, an
   * integration copy it could not refresh, a copy that vanished mid-swap, a
   * durability it could not confirm. `update` exits NON-ZERO on any of these
   * (#574/#576 r4 nit 1) — the warning was printed and the exit code was still
   * 0, so an unattended upgrade that refreshed nothing at all looked from a
   * script exactly like one that refreshed everything.
   */
  unfinished?: boolean;
  /**
   * The exact command that finishes this step by hand (#604). Set only when the
   * step could not confirm its own end state — the footer lists every such step
   * instead of closing the run on a bare "✓ done".
   */
  rerun?: string;
  /**
   * The command that finishes this step when repeating it as-is would NOT
   * (#952): a drain the force install cannot settle (`openclaw plugins reload
   * … --wait`), or a secret reference OpenClaw could not resolve for `update`'s
   * own install child — then the force install itself, run where `openclaw`
   * resolves that reference (#1071), never `shieldcortex update`. Like `rerun`
   * it puts the step on the footer's unresolved list — an unfinished step must
   * never close the run on a bare "✓ done" — but it is never offered as a
   * re-run of the step. `note` says where or how to run it.
   */
  recovery?: { command: string; note?: string };
  /**
   * #1105: the version OpenClaw's own `plugins list --json` still names,
   * enabled, after OpenClaw refused this run's install. The closing screen
   * then says the plugin was not updated and is still on this version — not
   * that OpenClaw is running without it.
   */
  stillOn?: string;
  /** Machine-readable cause, for plain wording on the closing screen only. */
  reason?: string;
  /** Plugin-check facts for the closing screen (protection step only). */
  facts?: ProtectionFacts;
}

/** Default budget for each OpenClaw install child (#604). 120 s was measured
 * short: a plugin install that landed at 126.6 s was reported as failed. */
export const DEFAULT_OPENCLAW_STEP_TIMEOUT_MS = 300_000;

/**
 * The per-command timeout for the OpenClaw plugin and skill installs, overridable
 * with `SHIELDCORTEX_UPDATE_OPENCLAW_TIMEOUT_MS` (#604). Anything that is not a
 * positive integer falls back to the default rather than disabling the timeout.
 */
export function openClawStepTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.SHIELDCORTEX_UPDATE_OPENCLAW_TIMEOUT_MS?.trim();
  if (!raw || !/^\d+$/.test(raw)) return DEFAULT_OPENCLAW_STEP_TIMEOUT_MS;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : DEFAULT_OPENCLAW_STEP_TIMEOUT_MS;
}

/** How a timed-out or non-zero install reads in a step line, e.g. "timed out after 300s". */
function describeInstallEnd(err: unknown, timeoutMs: number): string {
  const e = err as CapturedError;
  if (e?.timedOut) return `timed out after ${Math.round(timeoutMs / 1000)}s`;
  if (typeof e?.exitCode === 'number') return `exited ${e.exitCode}`;
  return 'did not finish';
}

/**
 * Two OpenClaw install endings that are NOT a finished plugin swap (#952), read
 * off the child's own words before any end-state check. Each says exactly what
 * is wrong, and neither is handled by the plain #604 end-state read and re-run
 * that an ordinary timeout or non-zero exit gets. Both
 * patterns are OpenClaw's exact refusal wording (gateway/credentials.ts and
 * gateway/server-plugin-reload-cleanup.ts), not a looser paraphrase: OpenClaw
 * also says a bare "did not settle" about other things (an unsettled gateway
 * start, an approval), and a secret reference can be mentioned without being
 * refused.
 *
 *  - `secret-ref`: "<path> is configured as a secret reference but is
 *    unavailable in this command path." The install never ran: OpenClaw could
 *    not resolve the reference for `update`'s child. #1071: that is not the end
 *    of the step — the same force install is retried once, through the same
 *    `openclaw`, and if that is refused too, the force install itself (run
 *    where `openclaw` resolves the reference) is the fix. The operator report
 *    had it succeed at once from the shell `update` ran in, while the old
 *    advice, `shieldcortex update`, only repeated the refused install.
 *    #1105: when this environment has neither OPENCLAW_GATEWAY_TOKEN nor
 *    OPENCLAW_GATEWAY_PASSWORD, the retry's env alone gets them from the local
 *    gateway's own boot env (see `openclaw-gateway-boot-env.ts` for every
 *    check); never logged, printed or written.
 *  - `drain`: "plugin <id> admitted work did not settle within 60s; the
 *    previous plugin generation stays active." The files were saved and the
 *    on-disk version already equals the CLI's, so the #604 end-state read used
 *    to call the step **ok** while the gateway still ran the old plugin.
 *    OpenClaw's own refusal names the recovery, `openclaw plugins reload <id>
 *    --wait`, which waits for the admitted work without a deadline.
 */
export function classifyOpenClawInstallEnding(text: string): 'secret-ref' | 'drain' | null {
  if (/is configured as a secret reference but is unavailable/i.test(text)) return 'secret-ref';
  if (/admitted work did not settle|previous plugin generation stays active/i.test(text)) return 'drain';
  return null;
}

/** A step left unresolved: what it was and the exact command that finishes it. */
export interface UnresolvedStep {
  label: string;
  /** The command that finishes the step — a re-run, or a step's `recovery`. */
  rerun: string;
  /** 'run' for a `recovery` command, which is not a repeat of the step (#952). */
  verb?: 'run';
  note?: string;
}

/**
 * Every step that could not confirm its own end state (#604) or that left its
 * work unfinished with a recovery other than a re-run (#952), with the command
 * that finishes it. The footer and the closing panel both name them.
 */
export function collectUnresolved(steps: Array<{ label: string; result: StepResult }>): UnresolvedStep[] {
  return steps.flatMap(({ label, result }): UnresolvedStep[] => {
    if (result.rerun) return [{ label, rerun: result.rerun }];
    if (result.recovery) return [{ label, rerun: result.recovery.command, verb: 'run', note: result.recovery.note }];
    return [];
  });
}

/**
 * What `update` exits with, and what its closing panel calls the run.
 *
 * Lifted out of `runUpdate` so the decision is reachable from a test: the flow
 * around it resolves the registry, spawns npm and re-execs the new CLI. A step
 * that did not finish the work it was asked to — a busy integration root, a
 * copy it could not publish, one that vanished mid-swap, a durability the
 * device would not confirm — is NON-ZERO (#574/#576 r4 nit 1). It was printed
 * as a warning and exited 0, so from a script an unattended upgrade that
 * refreshed nothing looked exactly like one that refreshed everything.
 *
 * INCOMPLETE rather than FAILED when that is all that went wrong: the upgrade
 * itself landed, and npm failing is a different sentence.
 */
export function updateVerdict(args: {
  failed: boolean;
  attention: boolean;
  unfinished: boolean;
}): { exitCode: number; verdict: VerdictKind } {
  const exitCode = args.failed || args.unfinished ? 1 : 0;
  return {
    exitCode,
    verdict: deriveUpdateVerdict({
      exitCode,
      failed: args.failed,
      incomplete: args.unfinished && !args.failed,
      attention: args.attention,
    }),
  };
}

export async function step(
  label: string,
  fn: () => Promise<StepResult | string | void>,
): Promise<StepResult> {
  const start = Date.now();
  const padded = label.padEnd(LABEL_WIDTH);
  let frame = 0;
  let timer: NodeJS.Timeout | null = null;

  const width = getWidth();
  const narrow = width < 60;
  if (isTTY && !narrow) {
    process.stdout.write(`  ${paint('cyan', SPINNER_FRAMES[0])}  ${padded}`);
    timer = setInterval(() => {
      frame = (frame + 1) % SPINNER_FRAMES.length;
      process.stdout.write(`\r  ${paint('cyan', SPINNER_FRAMES[frame])}  ${padded}`);
    }, 80);
    timer.unref();
  } else if (!isTTY) {
    process.stdout.write(`  ·  ${label}…\n`);
  }

  try {
    const raw = await fn();
    if (timer) clearInterval(timer);
    const result: StepResult =
      typeof raw === 'string' ? { status: 'ok', summary: raw } :
      raw && typeof raw === 'object' ? raw :
      { status: 'ok' };
    const elapsed = ((Date.now() - start) / 1000).toFixed(1) + 's';
    const icon =
      result.status === 'ok' ? paint('green', '✓') :
      result.status === 'warn' ? paint('yellow', '⚠') :
      paint('gray', '·');
    const summary = result.summary
      ? paint('gray', result.summary).padEnd(LABEL_WIDTH + 9)
      : ''.padEnd(LABEL_WIDTH);
    if (isTTY && !narrow) {
      process.stdout.write(`\r  ${icon}  ${padded}  ${summary}  ${paint('gray', elapsed)}\n`);
    } else {
      const mark = result.status === 'ok' ? '✓' : result.status === 'warn' ? '!' : '·';
      process.stdout.write(
        `  ${mark}  ${label}: ${result.summary ?? 'done'} (${elapsed})\n`,
      );
    }
    // #221: print what the child actually said, indented under its step. This
    // is the difference between "update failed — run <the command that just
    // failed>" and a message naming the config key to fix.
    for (const line of result.detail ?? []) {
      process.stdout.write(`     ${paint('gray', line)}\n`);
    }
    if (result.truncated) {
      process.stdout.write(`     ${paint('gray', '… output truncated — run the command directly for the full text')}\n`);
    }
    return result;
  } catch (err) {
    if (timer) clearInterval(timer);
    const elapsed = ((Date.now() - start) / 1000).toFixed(1) + 's';
    const icon = paint('red', '✗');
    if (isTTY) {
      process.stdout.write(`\r  ${icon}  ${padded}  ${paint('red', 'failed')}                          ${paint('gray', elapsed)}\n`);
    } else {
      process.stdout.write(`  ✗  ${label}: failed (${elapsed})\n`);
    }
    // #248: this used to write `(e.stderr || '') + (e.stdout || '')` straight
    // to the terminal. `runQuiet` hands the child `{...process.env}`, so
    // NPM_TOKEN / CLAWHUB_TOKEN are values WE supplied — and npm echoes them
    // back verbatim in a 401 body. Route through the same redaction #221
    // built for the OpenClaw steps so a credential never reaches output that
    // gets pasted into an issue or support thread.
    // `neverEmpty` because a step that failed on noise-only output (or an
    // ENOENT/timeout with nothing captured) must still show SOMETHING — the
    // regression #248 was reopened against: `detail` alone is `[]` in exactly
    // those cases, but `reason` is never empty.
    const report = describeRunFailure(err, { neverEmpty: true });
    process.stderr.write('\n' + paint('gray', '── output ─────────────────────────────────────────') + '\n');
    process.stderr.write(report.reason + '\n');
    // When the reason was derived from detail[0], printing both duplicates the
    // headline on the common failure path — skip the line the reason already is.
    const detailLines = report.reasonFromDetail ? report.detail.slice(1) : report.detail;
    for (const line of detailLines) process.stderr.write(line + '\n');
    if (report.truncated) {
      process.stderr.write(paint('gray', '… output truncated — run the command directly for the full text') + '\n');
    }
    process.stderr.write(paint('gray', '───────────────────────────────────────────────────') + '\n');
    throw err;
  }
}

// ── Captured subprocess ─────────────────────────────────────

export interface RunOpts {
  timeout?: number;
  env?: NodeJS.ProcessEnv;
}

function runQuiet(cmd: string, args: string[], opts: RunOpts = {}): Promise<{ stdout: string; stderr: string }> {
  // Async on purpose: spawnSync blocks the event loop, which froze the spinner
  // for the full duration of `npm install` (30–60s). Using `spawn` lets the
  // setInterval-driven braille animation keep ticking while the child runs.
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: opts.env ?? process.env,
      shell: false,
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let timer: NodeJS.Timeout | null = null;

    child.stdout?.setEncoding('utf-8');
    child.stderr?.setEncoding('utf-8');
    child.stdout?.on('data', (chunk: string) => { stdout += chunk; });
    child.stderr?.on('data', (chunk: string) => { stderr += chunk; });

    if (opts.timeout) {
      timer = setTimeout(() => {
        timedOut = true;
        child.kill('SIGTERM');
        // Grace period before SIGKILL — long npm tarball extracts can take
        // a few seconds to wind down even after SIGTERM.
        setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* already dead */ } }, 5000).unref();
      }, opts.timeout);
      timer.unref();
    }

    child.on('error', (err) => {
      if (timer) clearTimeout(timer);
      // #221: a spawn failure is a DIFFERENT thing from a non-zero exit, and
      // reporting them identically is how "openclaw is not installed" reads as
      // "openclaw rejected the command".
      const e = err as CapturedError;
      e.spawnFailed = true;
      e.exitCode = null;
      e.command = `${cmd} ${args.join(' ')}`;
      reject(e);
    });

    child.on('close', (code, signal) => {
      if (timer) clearTimeout(timer);
      if (timedOut) {
        const err = new Error(`timeout: ${cmd} ${args.join(' ')}`) as CapturedError;
        err.stdout = stdout;
        err.stderr = stderr;
        err.timedOut = true;
        err.exitCode = null;
        err.command = `${cmd} ${args.join(' ')}`;
        return reject(err);
      }
      if (typeof code === 'number' && code !== 0) {
        const err = new Error(`exit ${code}: ${cmd} ${args.join(' ')}`) as CapturedError;
        err.stdout = stdout;
        err.stderr = stderr;
        err.exitCode = code;
        err.command = `${cmd} ${args.join(' ')}`;
        return reject(err);
      }
      // #1109 round 2: a child killed by a signal did not succeed. It used to
      // resolve here exactly like exit 0 (`code` is null, not a number).
      if (code !== 0) {
        const err = new Error(`killed by ${signal ?? 'a signal'}: ${cmd} ${args.join(' ')}`) as CapturedError;
        err.stdout = stdout;
        err.stderr = stderr;
        err.exitCode = null;
        err.signal = signal ?? 'unknown';
        err.command = `${cmd} ${args.join(' ')}`;
        return reject(err);
      }
      resolve({ stdout, stderr });
    });
  });
}

/** Test seam (#1109 round 2): the captured runner, to prove a signal-killed child rejects. */
export const __runQuietForTest = runQuiet;

// ── Header / footer ─────────────────────────────────────────

function header(currentVersion: string, latestVersion: string | null): void {
  process.stdout.write('\n');
  process.stdout.write(`  ${paint('magenta', '◆')} ${paint('bold', 'ShieldCortex')}\n`);
  if (latestVersion && latestVersion !== currentVersion) {
    process.stdout.write(
      `    ${paint('gray', `v${currentVersion}`)}  ${paint('cyan', '→')}  ${paint('green', `v${latestVersion}`)}\n\n`,
    );
  } else if (latestVersion) {
    process.stdout.write(`    ${paint('green', `v${currentVersion}`)} ${paint('gray', '· already on latest')}\n\n`);
  } else {
    process.stdout.write(`    ${paint('green', `v${currentVersion}`)}\n\n`);
  }
}

export function footer(
  totalMs: number,
  mainUpdated: boolean,
  latest: LatestVersionResult,
  unresolved: UnresolvedStep[] = [],
): void {
  const elapsed = (totalMs / 1000).toFixed(1) + 's';
  process.stdout.write(
    `\n  ${paint('gray', '──────────────────────────────────────────────────────────────')}\n`,
  );
  if (unresolved.length > 0) {
    // #604: a run that could not confirm a step's end state must not close on
    // a bare "✓ done" — name each open step and the command that finishes it.
    const n = unresolved.length;
    process.stdout.write(
      `  ${paint('yellow', '⚠')}  ${paint('bold', 'done')}  ${paint('gray', `in ${elapsed} · ${n} step${n === 1 ? '' : 's'} unresolved`)}${mainUpdated ? `  ${paint('cyan', '·')}  ${paint('yellow', 'restart Claude Code / OpenClaw gateway')}` : ''}\n`,
    );
    for (const u of unresolved) {
      const note = u.note ? ` ${paint('gray', `— ${sanitiseDisplayField(u.note)}`)}` : '';
      process.stdout.write(`     ${paint('gray', `${u.label}: ${u.verb ?? 're-run'}`)} ${sanitiseDisplayField(u.rerun)}${note}\n`);
    }
    process.stdout.write('\n');
  } else if (mainUpdated) {
    process.stdout.write(
      `  ${paint('green', '✓')}  ${paint('bold', 'done')}  ${paint('gray', `in ${elapsed}`)}  ${paint('cyan', '·')}  ${paint('yellow', 'restart Claude Code / OpenClaw gateway')}\n\n`,
    );
  } else if (latest.version === null) {
    // #248: `mainUpdated` is false both when we ARE current AND when the
    // registry lookup never resolved (E401, ENOTFOUND, timeout) — `header()`
    // already tells the two apart; the footer must not close an E401/ENOTFOUND
    // run with the same reassuring "already on latest" line as a real check.
    const reason = latest.reason ? ` — ${latest.reason}` : '';
    process.stdout.write(`  ${paint('yellow', '⚠')}  ${paint('bold', 'done')}  ${paint('gray', `in ${elapsed} · latest version unknown${reason}`)}\n\n`);
  } else {
    process.stdout.write(`  ${paint('green', '✓')}  ${paint('bold', 'done')}  ${paint('gray', `in ${elapsed} · already on latest`)}\n\n`);
  }
}

// ── Steps ───────────────────────────────────────────────────

function readPackageVersion(): string {
  const __filename = fileURLToPath(import.meta.url);
  const pkgPath = path.resolve(path.dirname(__filename), '..', '..', 'package.json');
  return JSON.parse(fs.readFileSync(pkgPath, 'utf-8')).version ?? 'unknown';
}

// Capture once, before npm can replace the files backing this process.
const IN_PROCESS_VERSION = readPackageVersion();

/** Hand off to this install's freshly replaced entrypoint, not a different
 * shieldcortex earlier on PATH. The child owns the remaining update and status. */
export async function reexecUpdatedCli(
  currentVersion: string,
  deps: {
    readVersion?: () => string;
    env?: NodeJS.ProcessEnv;
    argv?: string[];
    launch?: (bin: string, args: string[], env: NodeJS.ProcessEnv) => Promise<number>;
    warn?: (message: string) => void;
  } = {},
): Promise<number | 'failed' | null> {
  const env = deps.env ?? process.env;
  if (env.SHIELDCORTEX_UPDATE_REEXEC === '1') return null;
  try {
    if ((deps.readVersion ?? readPackageVersion)() === currentVersion) return null;
    const entry = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../dist/index.js');
    const launch = deps.launch ?? ((bin, args, childEnv) => new Promise<number>((resolve, reject) => {
      const child = spawn(bin, args, { env: childEnv, stdio: 'inherit', shell: false });
      child.once('error', reject);
      child.once('close', (code) => resolve(code ?? 1));
    }));
    return await launch(process.execPath, [entry, ...(deps.argv ?? process.argv.slice(2))], {
      ...env,
      SHIELDCORTEX_UPDATE_REEXEC: '1',
      SHIELDCORTEX_UPDATE_FROM_VERSION: currentVersion,
    });
  } catch (err) {
    const reason = describeRunFailure(err).reason;
    (deps.warn ?? console.warn)(`⚠ Update could not start the newly installed CLI — ${reason}; continuing with protection unproven. Re-run shieldcortex update.`);
    return 'failed';
  }
}

export interface LatestVersionResult {
  version: string | null;
  /**
   * Why the lookup failed (#248). E401 (bad/expired token), ENOTFOUND
   * (offline/DNS) and a proxy failure all used to collapse to a bare `null`,
   * which the caller reported as "registry unreachable" — true for
   * ENOTFOUND, actively wrong for a rejected token, and downstream a bare
   * `null` reads as "already up to date".
   */
  reason?: string;
}

/** `run` is injectable so the failure path can be tested without a real spawn. */
export async function fetchLatestVersion(deps: { run?: typeof runQuiet } = {}): Promise<LatestVersionResult> {
  const run = deps.run ?? runQuiet;
  try {
    const { stdout } = await run('npm', ['view', 'shieldcortex', 'version'], { timeout: 10000 });
    return { version: stdout.trim() || null };
  } catch (err) {
    return { version: null, reason: describeRunFailure(err).reason };
  }
}

/**
 * The env the core `npm install -g` child runs with (#1109 round 2). The new
 * package's postinstall would otherwise run `shieldcortex openclaw install` on
 * an OpenClaw host — its own plugin install, with its own bare-spec retry —
 * before this `update` run reaches its plugin step. `SHIELDCORTEX_SKIP_AUTO_OPENCLAW=1`
 * is the long-standing postinstall switch for that (scripts/postinstall.mjs),
 * so even an older or newer package's postinstall honours it. Scoped to this
 * one child: `process.env` is copied, never changed. `update` refreshes the
 * plugin, skill and hook itself, from the new CLI it re-execs into.
 */
export function coreInstallRunOpts(env: NodeJS.ProcessEnv = process.env): RunOpts {
  return { timeout: 180000, env: { ...env, SHIELDCORTEX_SKIP_AUTO_OPENCLAW: '1' } };
}

export async function stepNpmPackage(
  currentVersion: string,
  latest: LatestVersionResult,
  force: boolean,
  run: typeof runQuiet = runQuiet,
): Promise<{ updated: boolean; result: StepResult }> {
  const latestVersion = latest.version;
  if (!latestVersion) {
    const summary = latest.reason ? `registry check failed — ${latest.reason}` : 'registry unreachable';
    const result = await step('npm package', async () => ({ status: 'warn' as const, summary }));
    return { updated: false, result };
  }
  if (latestVersion === currentVersion && !force) {
    const result = await step('npm package', async () => `v${currentVersion} (current)`);
    return { updated: false, result };
  }
  if (latestVersion === currentVersion && force) {
    const result = await step('npm package', async () => {
      await run('npm', ['install', '-g', 'shieldcortex@latest', '--silent', '--no-audit', '--no-fund'], coreInstallRunOpts());
      return `v${currentVersion} (reinstalled)`;
    });
    return { updated: true, result };
  }
  const result = await step('npm package', async () => {
    await run('npm', ['install', '-g', 'shieldcortex@latest', '--silent', '--no-audit', '--no-fund'], coreInstallRunOpts());
    return `v${currentVersion} → v${latestVersion}`;
  });
  return { updated: true, result };
}

/**
 * Verify the better-sqlite3 native binding loads and self-heal it if not.
 *
 * `npm install -g` reports success on its exit code even when the native
 * binding never built for this platform/ABI (common on arm64 / a Node newer
 * than the prebuilds) — leaving the package installed-but-broken. This step
 * runs AFTER the install completes (not nested inside it), attempts only the
 * recovery appropriate to the detected binding class, and reports honestly.
 */
export interface EngineVerifyOutcome {
  /** Copy-paste remediation selected for the detected failure class, if failed. */
  remediation: string | null;
  /**
   * True when the failure is the packaged-prebuild / Node-API class. For that
   * class `ensureNativeBinding` deliberately attempts NO rebuild (a source
   * build cannot override a packaged v13 prebuild), so any summary claiming a
   * rebuild was tried — or telling the user to run one — is false.
   */
  packagedPrebuild: boolean;
}

/**
 * Collapse an `EnsureResult` into what `update`'s reporting needs, carrying
 * the failure CLASS forward. Pure, and the single place that classification
 * happens for the update flow.
 */
export function engineOutcomeFromEnsure(result: EnsureResult): EngineVerifyOutcome {
  if (result.status !== 'failed') return { remediation: null, packagedPrebuild: false };
  return {
    remediation: result.remediation ?? null,
    packagedPrebuild: isPackagedPrebuildLoadError(result.error),
  };
}

/**
 * EVERY line `update` prints about a failed engine verification, plus the
 * closing-panel detail row. Returns null when there is nothing to report.
 *
 * Split out and made pure because the old inline strings contradicted the
 * recovery actually selected: for the packaged-prebuild / Node-API class the
 * flow deliberately runs no rebuild and tells the user a source build cannot
 * help, while the summary still said the engine "could not be rebuilt
 * automatically" and that the binding "needs manual rebuild" — recommending
 * the exact futile remedy the class-aware remediation exists to retire.
 */
export function renderEngineFailure(
  outcome: EngineVerifyOutcome,
): { headline: string; body: string[]; detail: string } | null {
  if (!outcome.remediation) return null;
  const headline = outcome.packagedPrebuild
    ? 'Database engine binding remains unavailable; follow the remediation below.'
    : 'Database engine could not be rebuilt automatically.';
  const detail = outcome.packagedPrebuild
    ? 'engine: binding remains unavailable; follow remediation above'
    : 'engine: database binding needs manual rebuild';
  return { headline, body: outcome.remediation.split('\n').map(sanitiseDisplayField), detail };
}

async function stepVerifyEngine(): Promise<EngineVerifyOutcome> {
  let outcome: EngineVerifyOutcome = { remediation: null, packagedPrebuild: false };
  await step('Database engine', async () => {
    const { ensureNativeBinding } = await import('../setup/native-binding.js');
    const r = await ensureNativeBinding();
    if (r.status === 'ok') return 'native binding OK';
    if (r.status === 'healed') return 'rebuilt native binding';
    outcome = engineOutcomeFromEnsure(r);
    return { status: 'warn' as const, summary: 'binding failed — see remediation below' };
  });
  return outcome;
}

/**
 * Is the realtime plugin registered with OpenClaw's plugin registry?
 *
 * OpenClaw's modern `openclaw plugins install` stores the package under
 * `~/.openclaw/npm/projects/<name>-<hash>/node_modules/` and records it in
 * `~/.openclaw/plugins/installs.json`. The old detection only checked
 * `~/.openclaw/extensions/` (the legacy file-copy layout) and a non-existent
 * `~/.openclaw/npm/node_modules/...` path, so a registry-managed install was
 * invisible — `update` reported "not installed" and silently SKIPPED it,
 * leaving the plugin stale while the npm package moved on. Read the registry
 * (the authoritative source `doctor` also trusts) instead.
 */
export interface RegistryReadResult {
  registered: boolean;
  /**
   * True when `installs.json` exists but could not be read or parsed (#248).
   * A permission-denied or truncated registry is NOT evidence the plugin is
   * absent — it means the host's install state is unknown. Callers that
   * would otherwise report "not installed" on `registered: false` must check
   * this first, or an unreadable registry renders a false-green skip on a
   * host that update never actually touched.
   */
  unreadable: boolean;
  detail?: string;
}

/**
 * Read whether the realtime plugin is registered with OpenClaw, distinguishing
 * "genuinely not installed" from "installs.json exists but could not be
 * confirmed" (#248). `isRealtimePluginRegistered` collapses both into `false`
 * for callers that only need a yes/no; `stepOpenClawPlugin` needs the
 * distinction so it never reports "not installed" on a registry it could not
 * actually read.
 */
export function readRealtimePluginRegistration(home: string): RegistryReadResult {
  // An on-disk install resolves even on boxes whose authoritative plugin state
  // is SQLite-only (no legacy installs.json) — check that first.
  if (resolveRealtimePluginInstallPath(home)) return { registered: true, unreadable: false };

  const installsPath = path.join(home, '.openclaw', 'plugins', 'installs.json');

  // No existsSync pre-check: it swallows a traversal EACCES on the plugins
  // DIRECTORY into a plain `false`, rendering the exact false-green "not
  // installed" skip #248 exists to kill — at directory level instead of file
  // level (sudo-damaged perms under user dirs are a documented fleet failure
  // mode). Read directly and branch on the errno; this also removes the
  // exists→read TOCTOU.
  let raw: string;
  try {
    raw = fs.readFileSync(installsPath, 'utf-8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return { registered: false, unreadable: false };
    return {
      registered: false,
      unreadable: true,
      detail: sanitiseForReport(
        `could not read installs.json: ${err instanceof Error ? err.message : String(err)}`,
        { home },
      ),
    };
  }

  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    // #248: V8 embeds up to ~30 chars of the raw file in one of its two
    // parse-error forms, so including `err.message` here would echo a
    // corrupt registry's own head bytes to the terminal. The parse offset
    // tells an operator nothing they cannot get by opening the file — drop
    // it entirely rather than try to sanitise it.
    return {
      registered: false,
      unreadable: true,
      detail: 'installs.json is malformed JSON',
    };
  }

  if (!json || typeof json !== 'object' || Array.isArray(json)) {
    return {
      registered: false,
      unreadable: true,
      detail: 'installs.json has invalid registry shape',
    };
  }
  const registry = json as { installRecords?: Record<string, unknown>; plugins?: Array<{ pluginId?: string }> };

  if (registry.installRecords && Object.prototype.hasOwnProperty.call(registry.installRecords, 'shieldcortex-realtime')) {
    return { registered: true, unreadable: false };
  }
  const registered = Array.isArray(registry.plugins) && registry.plugins.some((p) => p?.pluginId === 'shieldcortex-realtime');
  return { registered, unreadable: false };
}

export function isRealtimePluginRegistered(home: string): boolean {
  return readRealtimePluginRegistration(home).registered;
}

/**
 * The plugin version this CLI expects, read from the package.json on disk NOW
 * — after the npm step that is the newly installed core, also when the re-exec
 * into it failed and this (older) process carries on. Never
 * `IN_PROCESS_VERSION`, which is the version being replaced. The plugin ships
 * in lockstep with core, so this is the exact version to install. Null when it
 * cannot be read or is not an exact version: the step then installs NOTHING
 * (#1109 review — no automated floating install).
 */
function expectedPluginVersion(read: () => string = readPackageVersion): string | null {
  try {
    return exactPluginPin(read());
  } catch {
    return null;
  }
}

/** What `npm view <plugin>@<pin> version --json` established before any destructive step. */
export type PluginPublishCheck = { published: true } | { published: false; reason: string };

/**
 * Is the realtime plugin published on npm at exactly `pin`? The release
 * workflow publishes core before the plugin, so a freshly installable core can
 * briefly name a plugin version that does not exist yet. `npm view` of a
 * missing version prints nothing (or fails with E404); anything other than the
 * pin itself is "cannot confirm".
 */
export async function confirmRealtimePluginPublished(
  pin: string,
  run: typeof runQuiet = runQuiet,
): Promise<PluginPublishCheck> {
  try {
    // `run` resolves only on a normal exit 0 (non-zero, timeout and signal all
    // reject). The answer must parse as JSON and be exactly the pin.
    const { stdout } = await run('npm', ['view', `${REALTIME_PLUGIN_PACKAGE}@${pin}`, 'version', '--json'], { timeout: 15000 });
    const listed = parseNpmViewVersion(stdout);
    if (listed.state === 'unparseable') {
      return { published: false, reason: `could not confirm ${REALTIME_PLUGIN_PACKAGE}@${pin} on npm (npm view printed something other than JSON)` };
    }
    return listed.state === 'versions' && listed.versions.length === 1 && listed.versions[0] === pin
      ? { published: true }
      : { published: false, reason: `npm has no ${REALTIME_PLUGIN_PACKAGE}@${pin} yet` };
  } catch (err) {
    return { published: false, reason: `could not confirm ${REALTIME_PLUGIN_PACKAGE}@${pin} on npm (${describeRunFailure(err).reason})` };
  }
}

/**
 * How the core npm step ended, for the plugin step's honesty about its pin
 * (#1109 review 7). `elsewhere` (#1109 round 4): npm reported installing a new
 * version, but the install running this update still reads its old one — npm
 * wrote a DIFFERENT ShieldCortex install (its own global prefix, while this
 * process is a project-local, npx or other-prefix copy). This process's
 * version is then not the core npm just installed, so it is no plugin pin.
 */
export type CoreUpdateOutcome = 'updated' | 'current' | 'failed' | 'unavailable' | 'elsewhere';

/** Run in the parent only (see `CoreUpdateOutcome`); `handoff` is `reexecUpdatedCli`'s answer, when it ran. */
export function coreUpdateOutcome(a: {
  mainUpdated: boolean;
  npmStatus: StepResult['status'];
  reexeced: boolean;
  latestVersion: string | null;
  currentVersion: string;
  handoff?: number | 'failed' | null;
}): CoreUpdateOutcome {
  // `reexecUpdatedCli` answers null in the parent only when this install's
  // package.json still reads `currentVersion` after npm said it installed
  // `latestVersion` — a version this process was not on.
  if (a.mainUpdated && !a.reexeced && a.handoff === null && a.latestVersion !== null && a.latestVersion !== a.currentVersion) {
    return 'elsewhere';
  }
  if (a.mainUpdated) return 'updated';
  if (a.npmStatus === 'failed') return 'failed';
  return !a.reexeced && !a.latestVersion ? 'unavailable' : 'current';
}

/** What the plugin step and the protection check say when npm updated another install (#1109 round 4). */
const CORE_ELSEWHERE_RECOVERY = {
  command: 'shieldcortex update',
  note: 'with the shieldcortex npm just updated first on PATH (its prefix: `npm prefix -g`)',
};
/**
 * #952: the command that finishes a swap OpenClaw refused because the previous
 * generation's admitted work had not settled. It is the recovery OpenClaw's own
 * refusal names; `--wait` waits for that work without a deadline. The OpenClaw
 * plugins *tool* offers no equivalent — its action enum is `reload`, nothing
 * more — so the advice names the CLI command, not a tool action.
 */
const PLUGIN_RELOAD_WAIT = 'openclaw plugins reload shieldcortex-realtime --wait';
/** Where the secret-reference recovery has to run (#952, #1071). */
const SECRET_REF_NOTE = 'from the shell where openclaw resolves the gateway secret reference';

/** A read of what a step actually left on the host: a version, or why none could be read. */
export type EndState = { version: string } | { version: null; reason: string };

/**
 * The `shieldcortex-realtime` version out of `openclaw plugins list --json`, or
 * null. Tolerates plugin log lines ahead of the JSON document; an entry without
 * a valid semver version is not a version.
 */
export function parsePluginListVersion(stdout: string, id = 'shieldcortex-realtime'): string | null {
  return parsePluginListEntry(stdout, id)?.version ?? null;
}

/**
 * The plugin's entry in `openclaw plugins list --json`: its version (valid
 * semver or null) and whether OpenClaw lists it as enabled. OpenClaw's record
 * carries `enabled` and `status` (`enabled ? "loaded" : "disabled"`, OpenClaw
 * 2026.11.4 dist/status-snapshot-*.mjs); `enabled` is null when neither says.
 * Null when the document or the entry is missing.
 */
export function parsePluginListEntry(
  stdout: string,
  id = 'shieldcortex-realtime',
): { version: string | null; enabled: boolean | null } | null {
  // A log line can itself start with `[` ("[plugins] loading…"), so try each
  // line that could open the document until one parses.
  let json: unknown = undefined;
  for (const m of stdout.matchAll(/^[[{]/gm)) {
    try {
      json = JSON.parse(stdout.slice(m.index));
      break;
    } catch { /* not the document — keep looking */ }
  }
  if (json === undefined) return null;
  const list = Array.isArray(json) ? json
    : json && typeof json === 'object' && Array.isArray((json as { plugins?: unknown }).plugins)
      ? (json as { plugins: unknown[] }).plugins
      : null;
  if (!list) return null;
  const entry = list.find((p) => (p as { id?: unknown } | null)?.id === id) as
    { version?: unknown; enabled?: unknown; status?: unknown } | undefined;
  if (!entry) return null;
  const version = typeof entry.version === 'string' && semver.valid(entry.version) ? entry.version : null;
  const enabled = typeof entry.enabled === 'boolean' ? entry.enabled
    : entry.status === 'loaded' ? true
    : entry.status === 'disabled' || entry.status === 'error' ? false
    : null;
  // `enabled: true` with an error status is not a plugin OpenClaw is running.
  return { version, enabled: enabled === true && entry.status === 'error' ? false : enabled };
}

/**
 * #1105: after OpenClaw refused the install, what its own plugin list says is
 * still there — the version it names, when it names one AND lists the plugin
 * as enabled. Null otherwise, including when the list cannot be read: the
 * closing screen then keeps whatever the plugin check found. Run with this
 * process's env and the step's HOME only — never the gateway credential.
 */
async function readStillListedVersion(home: string, run: typeof runQuiet): Promise<string | null> {
  try {
    const { stdout } = await run('openclaw', ['plugins', 'list', '--json'],
      { timeout: 60000, env: { ...process.env, HOME: home } });
    const entry = parsePluginListEntry(stdout);
    return entry?.enabled === true && entry.version ? entry.version : null;
  } catch {
    return null;
  }
}

/**
 * After an install child timed out or exited non-zero, read what is REALLY
 * installed (#604): the child can outlive its budget and land anyway (measured:
 * reported failed at 120.1 s, plugin 5.2.1 loaded at 126.6 s). Never a guess.
 *
 * #1109 round 4: the SAME evidence as after an exit 0 — the copy OpenClaw
 * selected (`readLanded`). `openclaw plugins list --json` is not that: it
 * reports the index's recorded package version, and it keeps listing a
 * disabled entry whose files are gone. So the list is read only to say what
 * it claims when the selected copy cannot be told; it never makes a failed
 * install a finished one.
 */
export async function readRealtimePluginEndState(
  home: string,
  deps: { run: typeof runQuiet; readLanded: (home: string) => { version: string } | { version: null; reason: string } },
): Promise<EndState> {
  const landed = deps.readLanded(home);
  if (landed.version !== null && semver.valid(landed.version)) return { version: landed.version };
  const why = landed.version === null ? landed.reason : 'installed package version unreadable';
  let listed = '';
  try {
    const { stdout } = await deps.run('openclaw', ['plugins', 'list', '--json'],
      { timeout: 60000, env: { ...process.env, HOME: home } });
    const v = parsePluginListVersion(stdout);
    if (v) listed = `; openclaw plugins list --json names v${v}, but that is OpenClaw's index, not the copy on disk`;
  } catch {
    // Diagnostic only: nothing to add.
  }
  return { version: null, reason: `${why}${listed}` };
}

/** `run`/`rm` are injectable so the failure paths can be tested without a real spawn or a root-owned dir. */
export async function stepOpenClawPlugin(
  home: string,
  deps: {
    run?: typeof runQuiet;
    rm?: typeof fs.rmSync;
    readPluginVersion?: typeof readInstalledRealtimePluginVersion;
    readCliVersion?: typeof readPackageVersion;
    /** Defaults to `npm view` through `run`. */
    confirmPublished?: (pin: string) => Promise<PluginPublishCheck>;
    /** Defaults to OpenClaw's own files under `home` (the linked install's package/manifest, path records). */
    readLinkedInstall?: (home: string) => LinkedRealtimeInstall;
    /**
     * Before the install (#1109 round 3): the copy OpenClaw SELECTED, its link
     * state, and every copy this step is about to delete. Defaults to
     * OpenClaw's own records under `home`; a suite that injects
     * `readPluginVersion` gets that reader as the selected copy (it is
     * scripting "what is installed").
     */
    readExistingInstall?: (home: string, deleting: readonly string[]) => ExistingRealtimeInstall;
    /**
     * After the install: the version of the copy OpenClaw SELECTED (#1109
     * round 2), or why it could not be told. Defaults to OpenClaw's install
     * records; a suite that injects only `readPluginVersion` gets that reader
     * here too (it is scripting "what landed").
     */
    readLandedVersion?: (home: string) => { version: string } | { version: null; reason: string };
    /** How the core npm step ended; anything but 'updated'/'current' is said out loud. */
    coreUpdate?: CoreUpdateOutcome;
    /** The one bare-spec retry for the whole `update` run (shared with the protection check's reconcile). */
    bareRetryBudget?: BareRetryBudget;
    /** How the #1105 boot-env fallback asks systemd for the gateway unit's EnvironmentFiles; defaults to this host's systemctl. */
    bootEnvSystemctl?: SystemctlRunner | null;
  } = {},
): Promise<StepResult> {
  const run = deps.run ?? runQuiet;
  const rm = deps.rm ?? fs.rmSync;
  const readVersion = deps.readPluginVersion ?? readInstalledRealtimePluginVersion;
  const extDir = path.join(home, '.openclaw', 'extensions', 'shieldcortex-realtime');
  const legacy = fs.existsSync(extDir);
  const registration = readRealtimePluginRegistration(home);
  // #248: an unreadable/malformed registry is not evidence the plugin is
  // absent — reporting "not installed" here is a false-green skip on a host
  // whose actual state we could not confirm.
  if (!legacy && registration.unreadable) {
    return await step('OpenClaw plugin', async () => ({
      status: 'warn' as const,
      summary: `plugin registry unreadable — ${registration.detail ?? 'could not confirm install state'}`,
    }));
  }
  if (!legacy && !registration.registered) {
    return await step('OpenClaw plugin', async () => ({ status: 'skip' as const, summary: 'not installed' }));
  }
  // Everything below this line WRITES in `~/.openclaw` — it deletes the legacy
  // extension directory and hands the native installer the same root — so it
  // takes that root's lock like every other writer (#574 r4 blocker 2). It
  // used to run outside the lock entirely, which meant `update` could delete
  // an extension directory that `openclaw install` was copying into under its
  // supposedly exclusive lock. Loaded lazily: this step is skipped on most
  // hosts and the module reaches the filesystem on import.
  const { acquireUpdateLock } = await import('../setup/host-swap.js');
  const acquired = acquireUpdateLock(path.join(home, '.openclaw'));
  if ('busy' in acquired) {
    // Attention, not a pass: the plugin on this host is still the old one.
    return await step('OpenClaw plugin', async () => ({
      status: 'warn' as const,
      summary: 'skipped — ~/.openclaw could not be taken exclusively',
      detail: [scrubHomePath(acquired.busy, home)],
      unfinished: true,
      rerun: realtimePluginInstallCommand(expectedPluginVersion(deps.readCliVersion)),
    }));
  }
  try {
    return await stepOpenClawPluginLocked(home, {
      run,
      rm,
      readVersion,
      readCliVersion: deps.readCliVersion,
      ...(deps.bootEnvSystemctl !== undefined ? { bootEnvSystemctl: deps.bootEnvSystemctl } : {}),
      confirmPublished: deps.confirmPublished ?? ((pin) => confirmRealtimePluginPublished(pin, run)),
      readExisting: deps.readExistingInstall ?? ((h, deleting) => {
        const evidence = readRealtimeReplacementEvidence(h, { deleting });
        const linked = deps.readLinkedInstall ? deps.readLinkedInstall(h) : evidence.linked;
        if (!deps.readPluginVersion) return { ...evidence, linked };
        const v = readVersion(h);
        return { ...evidence, linked, selected: v ? { state: 'selected' as const, version: v } : { state: 'none' as const } };
      }),
      readLanded: deps.readLandedVersion ?? (deps.readPluginVersion
        ? (h) => {
          const v = readVersion(h);
          return v ? { version: v } : { version: null, reason: 'installed version unreadable' };
        }
        : (h) => readSelectedRealtimePluginVersion(h)),
      coreUpdate: deps.coreUpdate,
      bareRetryBudget: deps.bareRetryBudget ?? new BareRetryBudget(),
      extDir,
      legacy,
    });
  } finally {
    acquired.lock.release();
  }
}

/** The writing half of the step above, with `~/.openclaw`'s lock already held. */
async function stepOpenClawPluginLocked(
  home: string,
  ctx: {
    run: typeof runQuiet;
    rm: typeof fs.rmSync;
    readVersion: typeof readInstalledRealtimePluginVersion;
    readCliVersion?: typeof readPackageVersion;
    bootEnvSystemctl?: SystemctlRunner | null;
    confirmPublished: (pin: string) => Promise<PluginPublishCheck>;
    readExisting: (home: string, deleting: readonly string[]) => ExistingRealtimeInstall;
    readLanded: (home: string) => { version: string } | { version: null; reason: string };
    coreUpdate?: CoreUpdateOutcome;
    bareRetryBudget: BareRetryBudget;
    extDir: string;
    legacy: boolean;
  },
): Promise<StepResult> {
  const { run, rm, readVersion, extDir, legacy } = ctx;
  return await step('OpenClaw plugin', async () => {
    // #1109 review: the exact version this run installs, captured ONCE, before
    // anything is deleted or installed. Every later comparison is against this
    // value, never a fresh re-read.
    const pinned = expectedPluginVersion(ctx.readCliVersion);
    // The core npm step did not land a new CLI: the pin is the CLI still
    // installed here, and the closing screen says so (#1109 review 7).
    const coreNote = ctx.coreUpdate === 'failed' || ctx.coreUpdate === 'unavailable'
      ? [`the CLI itself was not updated (npm step ${ctx.coreUpdate === 'failed' ? 'failed' : 'could not reach the registry'}), so the plugin is matched to the CLI still installed${pinned ? ` (v${pinned})` : ''}`]
      : [];
    // #1109 round 4: npm updated a different ShieldCortex install than this
    // one. This process's version is the OLD copy's, not the core just
    // installed — pinning the plugin to it would install a stale build. Touch
    // nothing; the update run from the updated install does this step.
    if (ctx.coreUpdate === 'elsewhere') {
      return {
        status: 'warn' as const,
        summary: `not updated — npm updated a different ShieldCortex install than the one running this update (this one is still${pinned ? ` v${pinned}` : ' on its old version'}), so the plugin was left as it is`,
        detail: [
          `installing${pinned ? ` v${pinned}` : ''} here would pin the plugin to this older copy, not to the CLI npm just installed`,
          `run \`${CORE_ELSEWHERE_RECOVERY.command}\` ${CORE_ELSEWHERE_RECOVERY.note}`,
        ],
        unfinished: true,
        recovery: CORE_ELSEWHERE_RECOVERY,
      };
    }
    if (!pinned) {
      return {
        status: 'warn' as const,
        summary: 'not updated — could not read this CLI\'s exact version, so nothing was installed',
        detail: [...coreNote, `run \`${realtimePluginInstallCommand(null)}\` once the CLI version is readable (\`shieldcortex --version\`)`],
        unfinished: true,
        rerun: realtimePluginInstallCommand(null),
      };
    }
    // Never clobber a deliberate or newer install: `--force` would replace a
    // linked checkout or downgrade a newer plugin, and `npm install -g`'s
    // postinstall reaches this code without anyone asking for that. #1109
    // round 3: decided on the copy OpenClaw SELECTED — a stale npm project
    // must not hide a newer selected extension or index-only install — and on
    // the legacy extension this step is about to delete.
    const existing = ctx.readExisting(home, legacy ? [extDir] : []);
    const before = existing.selected.state === 'selected' ? existing.selected.version : null;
    const keep = assessRealtimeReplacement(existing, pinned);
    if (!keep.replace) {
      // Kept is only "done" when the SELECTED copy is exactly the pin and
      // nothing about it is unknown; anything else is unfinished.
      const atPin = keep.why !== 'unknown' && landedVersionVerdict(before, pinned).ok;
      return {
        status: atPin ? 'ok' as const : 'warn' as const,
        summary: keep.summary,
        detail: [...coreNote, `to replace it with v${pinned}: \`${realtimePluginInstallCommand(pinned)}\``],
        ...(atPin ? {} : { unfinished: true, rerun: realtimePluginInstallCommand(pinned) }),
      };
    }
    // The pin must exist on npm before anything is deleted (the legacy purge
    // below) or forced in. Unconfirmed is not confirmed.
    const publish = await ctx.confirmPublished(pinned);
    if (!publish.published) {
      return {
        status: 'warn' as const,
        summary: `not updated — ${publish.reason}${before ? `; still on v${before}` : ''}`,
        detail: [...coreNote, `run \`${realtimePluginInstallCommand(pinned)}\` once v${pinned} is on npm`],
        unfinished: true,
        rerun: realtimePluginInstallCommand(pinned),
      };
    }
    // Drop any legacy file-copied extension so OpenClaw's registry copy is the
    // single source of truth (prevents the dup-install state doctor flags).
    let purgeFailure: string | null = null;
    if (legacy) {
      try {
        rm(extDir, { recursive: true, force: true });
      } catch (err) {
        // #248: this used to be `catch { /* ignore */ }`. A denied purge
        // (root-owned dir, EPERM) left the duplicate in place with no hint it
        // was even attempted — the next `doctor` run reported a dup install
        // as if nothing had tried to fix it.
        purgeFailure = err instanceof Error ? err.message : String(err);
      }
    }
    const timeoutMs = openClawStepTimeoutMs();
    // `HOME` is the home this step read the registry from. `OPENCLAW_HOME`, when
    // the operator set one, passes through untouched, so OpenClaw resolves its
    // own home exactly as it does for the same command typed in this shell.
    const installOpts = { timeout: timeoutMs, env: { ...process.env, HOME: home } };
    // The one install command, for the first attempt and the #1071 retry alike:
    // the bare name, no shell, this exact env object. The child's own PATH
    // lookup (from `installOpts.env`) picks the executable, so the retry runs
    // the very `openclaw` that refused — never a copy found some other way.
    // #1105: `credentials` (the local gateway's boot credential, retry only) go
    // into a copy of that env for this one child — never into `process.env`,
    // never onto the command line, never anywhere else.
    //
    // The spec is `npm:@drakon-systems/shieldcortex-realtime@<pinned>`: an
    // exact pin from npm, because OpenClaw 2026.11.5 resolves an unprefixed
    // spec on ClawHub, which carries a stale copy. A host that predates the
    // `npm:` prefix refuses it outright; that refusal (an anchored stderr line,
    // nothing else wrong) earns ONE bare (still exact) run for this whole
    // `update` — the secret-ref retry below cannot add a second — and every
    // later printed command uses the bare form on that host.
    const budget = ctx.bareRetryBudget;
    let source: RealtimePluginSpecSource = 'npm';
    const rerunCommand = (): string => realtimePluginInstallCommand(pinned, source);
    const install = async (credentials?: GatewayCredentials) => {
      const opts = credentials ? { ...installOpts, env: { ...installOpts.env, ...credentials } } : installOpts;
      try {
        return await run('openclaw', realtimePluginInstallArgs(pinned, source), opts);
      } catch (err) {
        const e = err as CapturedError;
        // Allowlist (#1109 round 2): a normal non-zero exit whose every
        // stderr line is a known form of the legacy refusal. A timeout, a
        // signal, a spawn failure or any other line is surfaced, not retried.
        if (source !== 'npm' || e?.spawnFailed || !isLegacyNpmProtocolRefusal({
          stderr: e?.stderr,
          stdout: e?.stdout,
          exitCode: typeof e?.exitCode === 'number' ? e.exitCode : null,
          timedOut: e?.timedOut === true,
          signal: e?.signal ?? null,
        })) throw err;
        if (!budget.take()) throw err;
        source = 'bare';
        return await run('openclaw', realtimePluginInstallArgs(pinned, source), opts);
      }
    };

    /** The install child exited 0: report what it ACTUALLY left on disk, against the pin. */
    const installed = (): StepResult => {
      // Report the ACTUAL on-disk transition, not just command success — the old
      // "updated via openclaw" was printed even when the version never moved.
      // #1109 round 2: the copy OpenClaw SELECTED, not the highest version on
      // disk — a leftover project dir at the pin can sit beside an older copy
      // OpenClaw actually loads. Could-not-tell is not success.
      const selected = ctx.readLanded(home);
      const after = selected.version;
      const landed = landedVersionVerdict(selected, pinned);
      const changed = before && after && before !== after ? `${before} → ${after}` : null;
      // The install was pinned to exactly `pinned`; any other version — older
      // (a stale ClawHub copy) or newer — is not what was asked for, never
      // "up to date".
      const transition = landed.ok
        ? changed ?? `up to date (v${landed.version})`
        : landed.version === null
          ? `could not confirm the installed version — ${selected.version === null ? selected.reason : 'unreadable'}`
          : `${changed ? `${changed}; ` : ''}${landed.summary}`;
      // #606 r1 (3): a child that exited 0 but left anything other than the pin,
      // or a version this step cannot read, has not done the work it was asked
      // to — it is unfinished (`update` exits non-zero), and the footer carries
      // the command that finishes it. That holds with a purge failure too.
      const unresolved = landed.ok ? {} : { unfinished: true, rerun: rerunCommand() };
      // #1109 round 4: on a host that predates `npm:` the bare retry is
      // resolved on ClawHub first when ClawHub has that exact version. Say
      // so, and what removes the ambiguity.
      const legacyNote = !landed.ok && source === 'bare'
        ? [`this OpenClaw predates the \`npm:\` source and resolves the plain package name on ClawHub before npm; upgrade OpenClaw (2026.4.26 or later), then run \`${realtimePluginInstallCommand(pinned)}\``]
        : [];
      if (purgeFailure) {
        return {
          status: 'warn' as const,
          summary: `${transition} — legacy copy left behind`,
          detail: [...coreNote, ...legacyNote, sanitiseForReport(`could not remove legacy extension at ${extDir}: ${purgeFailure}`, { home })],
          ...unresolved,
        };
      }
      const detail = [...coreNote, ...legacyNote];
      return landed.ok
        ? { status: 'ok' as const, summary: transition, ...(detail.length ? { detail } : {}) }
        : { status: 'warn' as const, summary: transition, ...(detail.length ? { detail } : {}), ...unresolved };
    };

    /** The install child failed: say why, and name the one command that finishes the step. */
    const failed = async (err: unknown): Promise<StepResult> => {
      // Don't propagate — surface as warn instead of failing the whole flow.
      //
      // #221: this used to restate the command that had just failed and throw
      // the reason away. When OpenClaw's config is invalid it says so exactly,
      // names the offending key and gives the repair — and an operator chased
      // this line for five days because that message was discarded here while
      // `runQuiet` had it in hand the whole time.
      const report = describeRunFailure(err);
      const purgeDetail = purgeFailure
        ? [sanitiseForReport(`also: could not remove legacy extension at ${extDir}: ${purgeFailure}`, { home })]
        : [];
      const e = err as CapturedError;
      // #952: what the child SAID outranks what it left behind. Both endings
      // below can leave the target version on disk, and the #604 read would
      // then report a finished swap that did not happen.
      const said = installSaid(err);
      const ending = classifyOpenClawInstallEnding(said);
      if (ending === 'secret-ref') {
        // #1071: reached only after the retry below was refused the same way.
        // The command that finishes the step is the force install itself, run
        // where `openclaw` resolves the reference — the operator report had it
        // succeed straight away from the very shell `update` ran in. Never
        // `shieldcortex update`: that re-runs the install OpenClaw just refused.
        const key = secretRefKey(said);
        // #1105: the install never ran, so whatever plugin was there is still
        // there. Ask OpenClaw's own list before the closing screen says
        // anything about it: "not updated, still on X" is the finding, not
        // "OpenClaw isn't running the plugin".
        const stillOn = await readStillListedVersion(home, run);
        return {
          status: 'warn' as const,
          summary: stillOn
            ? `not updated — still on v${stillOn}; OpenClaw refused twice: ${key} is a gateway secret reference it could not resolve here`
            : `not applied — OpenClaw refused twice: ${key} is a gateway secret reference it could not resolve here`,
          detail: [
            ...report.detail,
            ...(stillOn
              ? [`OpenClaw's own plugin list still shows shieldcortex-realtime v${stillOn}, enabled — the refused install did not replace it`]
              : []),
            `run \`${rerunCommand()}\` from the shell where \`openclaw\` resolves that reference (an env-sourced reference reads the variable its id names); re-running \`shieldcortex update\` repeats the install OpenClaw just refused`,
            ...purgeDetail,
          ],
          truncated: report.truncated,
          unfinished: true,
          recovery: { command: rerunCommand(), note: SECRET_REF_NOTE },
          ...(stillOn ? { stillOn } : {}),
        };
      }
      if (ending === 'drain') {
        return {
          status: 'warn' as const,
          summary: 'files saved — the previous plugin generation stays active until a reload settles its admitted work',
          detail: [
            ...report.detail,
            `do not re-run \`openclaw plugins install --force\`; run \`${PLUGIN_RELOAD_WAIT}\` to wait for the admitted work to settle and finish the swap (the recovery OpenClaw's refusal names)`,
            ...purgeDetail,
          ],
          truncated: report.truncated,
          unfinished: true,
          recovery: { command: PLUGIN_RELOAD_WAIT },
        };
      }
      // #604: a timeout or a non-zero exit says how the CHILD ended, not what it
      // left behind. Read the end state before calling the step failed.
      if (!e?.spawnFailed && (e?.timedOut || typeof e?.exitCode === 'number')) {
        const end = await readRealtimePluginEndState(home, { run, readLanded: ctx.readLanded });
        const expected = pinned;
        const how = describeInstallEnd(err, timeoutMs);
        // Exactly the pin, captured before the install — a newer copy is not
        // "the target version in place" any more than an older one is.
        if (end.version && landedVersionVerdict(end.version, pinned).ok) {
          return {
            status: purgeFailure ? 'warn' as const : 'ok' as const,
            summary: e.timedOut
              ? `v${end.version} installed (slow — install ${how}; end state verified)`
              : `v${end.version} installed — install ${how}, but the target version is in place`,
            detail: [...(e.timedOut ? [] : report.detail), ...purgeDetail],
            truncated: e.timedOut ? undefined : report.truncated,
          };
        }
        const endLine = end.version !== null
          ? `installed is v${end.version}, target v${expected} — re-run: ${rerunCommand()}`
          : `end state unknown (${end.reason}) — re-run: ${rerunCommand()}`;
        return {
          status: 'warn' as const,
          summary: `update failed — ${report.reason}`,
          detail: [...report.detail, endLine, ...purgeDetail],
          truncated: report.truncated,
          rerun: rerunCommand(),
          unfinished: true,
        };
      }
      return {
        status: 'warn' as const,
        summary: `update failed — ${report.reason}`,
        detail: [...report.detail, ...purgeDetail],
        truncated: report.truncated,
        rerun: rerunCommand(),
        unfinished: true,
      };
    };

    try {
      // `openclaw plugins update` no-ops when OpenClaw recorded an exact-pinned
      // spec (observed 2026-06-09: the index pinned @4.30.2 → "up to date" while
      // npm had 4.31.0). A forced install pinned to this CLI's own version
      // advances the plugin to exactly that version, from npm; every later
      // `shieldcortex update` re-pins it the same way.
      await install();
      return installed();
    } catch (err) {
      if (classifyOpenClawInstallEnding(installSaid(err)) !== 'secret-ref') return await failed(err);
      // #1109 review: on a host that predates `npm:` the refused install WAS
      // this run's one bare-spec run. A second identical bare run is past the
      // budget — report the refusal and the command instead.
      if (budget.spent) {
        const r = await failed(err);
        return {
          ...r,
          detail: [
            'not retried: this OpenClaw predates the `npm:` source, and this run\'s one retry with the plain package name was the install it just refused',
            ...(r.detail ?? []),
          ],
        };
      }
      // #1071: OpenClaw refused before installing anything — it could not
      // resolve the gateway secret reference for this child. That is not a
      // reason to give up: the same `openclaw plugins install --force` is the
      // route OpenClaw resolves its own references on (OpenClaw 2026.11.3's CLI
      // gateway call resolves them before it selects credentials), and the
      // operator's copy succeeded at once from the shell `update` ran in. Try
      // it exactly once more, and report what landed.
      //
      // #1105: a reference only the operator's interactive shell resolves (a
      // shell function that sources an env file) is refused again by an
      // identical retry. The gateway service itself has the value, in the boot
      // env OpenClaw wrote for its unit. When this environment has neither
      // OPENCLAW_GATEWAY_TOKEN nor OPENCLAW_GATEWAY_PASSWORD, and the refusal
      // named the local gateway's own auth, and that file passes every check in
      // `resolveGatewayBootCredentials` (the unit's own EnvironmentFiles as
      // systemd lists them, inside ~/.openclaw, else the fixed file; owner, mode, a local
      // gateway OpenClaw would resolve the same way — including no gateway
      // URL, port or location override in the dotenv files OpenClaw loads
      // into the child itself — no Node spawn diagnostics, plain KEY=VALUE),
      // the retry's env — and only the retry's — carries those two keys. Their values are never logged,
      // printed or written; nothing that child says is shown (its failure is
      // reported in fixed words), and every string the step returns is
      // scrubbed of the exact values as well.
      //
      // The retry never widens what runs: same executable, same args, same env
      // (plus at most those two keys), no shell, one retry only. It does NOT
      // re-resolve the binary (#1071 r2): `resolveOpenClawBinary` treats a
      // failing `which` as "not on PATH" and falls back to well-known install
      // locations, so a host whose PATH has a working `openclaw` but no usable
      // `which` would have retried through a different copy than the one that
      // refused.
      const said = installSaid(err);
      const boot: GatewayBootCredentials = resolveGatewayBootCredentials({
        home,
        refusedPath: secretRefPath(said),
        ...(ctx.bootEnvSystemctl !== undefined ? { systemctl: ctx.bootEnvSystemctl } : {}),
      });
      const firstRefusal = boot.used
        ? `first install refused: ${secretRefKey(said)} is a gateway secret reference OpenClaw could not resolve for it; retried \`openclaw plugins install --force\` once with ${boot.keys.join(' and ')} from the local gateway's boot env (${bootSources(boot)}), passed only to that child`
        : `first install refused: ${secretRefKey(said)} is a gateway secret reference OpenClaw could not resolve for it; retried the same \`openclaw plugins install --force\` once`;
      let r: StepResult;
      let retryFailed = false;
      try {
        await install(boot.used ? boot.env : undefined);
        r = installed();
      } catch (retryErr) {
        retryFailed = true;
        // A child that carried the credential is reported in fixed words only
        // (#1105 r2): what it said is used to classify its ending, never
        // shown — no scrub can find a value it quoted, escaped, trimmed or
        // cut apart.
        r = await failed(boot.used ? credentialedRetryFailure(retryErr, boot.env, rerunCommand()) : retryErr);
      }
      // Why the boot env did not help, when it matters: the retry failed too.
      const bootNote = !boot.used && retryFailed ? [`gateway boot env not used: ${boot.reason}`] : [];
      const out: StepResult = { ...r, detail: [firstRefusal, ...bootNote, ...(r.detail ?? [])] };
      // Second line of defence: nothing above carries the child's words, but
      // every string that reaches the screen is scrubbed of the exact values.
      return boot.used ? redactStepResult(out, boot.env) : out;
    }
  });
}

/** Everything an install child said, for the ending classifier (#952). */
function installSaid(err: unknown): string {
  const e = err as CapturedError;
  const report = describeRunFailure(err);
  return [e?.stderr ?? '', e?.stdout ?? '', report.reason, ...report.detail].join('\n');
}

/** Which config value OpenClaw's secret-ref refusal named, in display words. */
function secretRefKey(said: string): string {
  const named = secretRefPath(said);
  if (named === 'gateway.auth.token' || named === 'gateway.auth.password') return named;
  if (/\bgateway\.auth\.token\b/.test(said)) return 'gateway.auth.token';
  if (/\bgateway\.auth\.password\b/.test(said)) return 'gateway.auth.password';
  return 'a gateway config value';
}

/** The exact config path OpenClaw's secret-ref refusal named (`<path> is configured as …`), or null (#1105). */
function secretRefPath(said: string): string | null {
  return said.match(/\b(gateway\.[A-Za-z0-9_.]+)\s+is configured as a secret reference but is unavailable/)?.[1] ?? null;
}

/** What a credentialed retry's report says instead of its output (#1105 r2). */
const CREDENTIALED_OUTPUT_WITHHELD = 'its output is withheld: this retry carried the gateway credential';

/**
 * The boot env file(s) the borrowed keys came from, as `~/.openclaw/…` (never
 * an absolute path): the unit's EnvironmentFiles that set them when systemd
 * listed them, else the fixed `~/.openclaw/gateway.systemd.env`.
 */
function bootSources(boot: Extract<GatewayBootCredentials, { used: true }>): string {
  return (boot.from && boot.from.length > 0 ? boot.from : [GATEWAY_BOOT_ENV_DISPLAY]).join(', ');
}

/**
 * The credentialed retry's failure, as the reporter will see it: fixed words
 * only, never what that child said (#1105 r2). Its stdout and stderr could
 * carry the borrowed credential in a form no exact scrub finds — quoted,
 * JSON-escaped, trimmed, cut across lines or streams — so they are used only
 * to CLASSIFY the ending (scrubbed first all the same), and the report is
 * built from that class and how the child ended: OpenClaw's secret-reference
 * refusal (with the config key from a fixed set), its unsettled-reload
 * refusal, an exit status, a timeout, or a child that could not start.
 */
function credentialedRetryFailure(err: unknown, creds: GatewayCredentials, command: string): CapturedError {
  const e = (err ?? {}) as CapturedError;
  const said = redactGatewayCredentials(installSaid(err), creds);
  const ending = classifyOpenClawInstallEnding(said);
  const exitCode = typeof e.exitCode === 'number' ? e.exitCode : null;
  const lines: string[] = [];
  if (ending === 'secret-ref') {
    lines.push(`${secretRefKey(said)} is configured as a secret reference but is unavailable in this command path.`);
  } else if (ending === 'drain') {
    lines.push('plugin shieldcortex-realtime admitted work did not settle; the previous plugin generation stays active.');
  } else if (!e.spawnFailed && !e.timedOut && exitCode !== null) {
    lines.push(`openclaw plugins install exited ${exitCode} (${CREDENTIALED_OUTPUT_WITHHELD})`);
  }
  if (!e.spawnFailed && (ending !== null || e.timedOut)) lines.push(CREDENTIALED_OUTPUT_WITHHELD);
  const out = new Error(e.timedOut ? 'openclaw plugins install timed out' : 'openclaw plugins install failed') as CapturedError;
  out.command = command;
  out.stdout = '';
  out.stderr = lines.join('\n');
  out.exitCode = exitCode;
  if (e.timedOut) out.timedOut = true;
  if (e.spawnFailed) {
    out.spawnFailed = true;
    // Node's spawn errno, kept only in its own shape.
    if (typeof e.code === 'string' && /^E[A-Z0-9]{1,15}$/.test(e.code)) out.code = e.code;
  }
  return out;
}

/**
 * A step result with every gateway credential value scrubbed from every
 * string the closing screen or footer can print (#1105) — a second line of
 * defence behind `credentialedRetryFailure`.
 */
function redactStepResult(r: StepResult, creds: GatewayCredentials): StepResult {
  const scrub = (v: string) => redactGatewayCredentials(v, creds);
  return {
    ...r,
    ...(r.summary !== undefined ? { summary: scrub(r.summary) } : {}),
    ...(r.detail ? { detail: r.detail.map(scrub) } : {}),
    ...(r.rerun !== undefined ? { rerun: scrub(r.rerun) } : {}),
    ...(r.reason !== undefined ? { reason: scrub(r.reason) } : {}),
    ...(r.stillOn !== undefined ? { stillOn: scrub(r.stillOn) } : {}),
    ...(r.recovery
      ? { recovery: { command: scrub(r.recovery.command), ...(r.recovery.note !== undefined ? { note: scrub(r.recovery.note) } : {}) } }
      : {}),
  };
}

/** Every seam is injectable so the #604 end-state branches are testable without a real `openclaw`. */
export async function stepOpenClawSkill(
  home: string,
  deps: {
    run?: typeof runQuiet;
    resolveBin?: (home: string) => string | null;
    resolveArgs?: (bin: string) => string[];
    findDirs?: (home: string) => string[];
    readSkillVersion?: (dir: string) => string | null;
    readCliVersion?: typeof readPackageVersion;
  } = {},
): Promise<StepResult> {
  // #179: this step used to be four stacked failures — it spawned a bare
  // `openclaw` (invisible to non-interactive PATH on two of five fleet hosts),
  // omitted the acknowledge flag ClawHub now requires (so even a resolvable
  // binary cancelled), skipped silently when no copy existed, and reported
  // "@latest installed" off the exit code without reading what landed. The
  // measured result: a box carrying a skill 21 releases stale with every
  // surface green. Now: resolved binary, feature-detected acknowledge flag
  // (#456 — OpenClaw 2026.8.1 removed `--acknowledge-clawhub-risk`, so a
  // hardcoded flag is a bet against the installed binary), verify-by-reading,
  // and the skip names the command that installs.
  //
  // #604: after a timeout or non-zero exit, read what landed before calling it
  // failed; and a forced @latest install that lands a version older than this
  // package is ClawHub lagging npm, not a fault on this box — say so.
  const setup = await import('../setup/openclaw.js');
  const findDirs = deps.findDirs ?? setup.findInstalledSkillDirs;
  const readSkillVersion = deps.readSkillVersion ?? setup.readInstalledSkillVersion;
  const run = deps.run ?? runQuiet;
  if (findDirs(home).length === 0) {
    return await step('OpenClaw skill', async () => ({
      status: 'skip' as const,
      summary: 'not installed — `shieldcortex openclaw skill install` adds it',
    }));
  }
  return await step('OpenClaw skill', async () => {
    const bin = (deps.resolveBin ?? setup.resolveOpenClawBinary)(home);
    if (!bin) {
      return {
        status: 'warn' as const,
        summary: 'openclaw binary not found — run `shieldcortex openclaw skill install`',
        rerun: 'shieldcortex openclaw skill install',
      };
    }
    const args = (deps.resolveArgs ?? ((b: string) => setup.resolveSkillInstallArgs(b, { home })))(bin);
    const expected = (deps.readCliVersion ?? readPackageVersion)();
    const timeoutMs = openClawStepTimeoutMs();
    let lastArgs = args;
    let lastStdout = '';
    // #606 r1 (1): the copy this run is measured against. On failure the end
    // state is read from THIS directory, never from a path the failing child
    // happened to mention — a box with two copies (workspace v5.2.0 and
    // ~/.openclaw/skills v5.1.0) otherwise compares different installations.
    const before = skillEndState(home, '', { findDirs, readSkillVersion });
    try {
      const out = await setup.runSkillInstallWithRetry(args, (a) => {
        lastArgs = a;
        return run(bin, a, { timeout: timeoutMs, env: { ...process.env, HOME: home } });
      });
      lastStdout = out?.stdout ?? '';
      const end = skillEndState(home, lastStdout, { findDirs, readSkillVersion });
      // #606 r1 (3): exit 0 with no readable version is unresolved, not merely warned.
      if (!end.version) {
        return {
          status: 'warn' as const,
          summary: `installed but version unreadable (${end.reason}) — re-run: openclaw ${lastArgs.join(' ')}`,
          rerun: `openclaw ${lastArgs.join(' ')}`,
        };
      }
      const lag = clawHubLagNote(end.version, expected);
      return lag ? { status: 'ok' as const, summary: `v${end.version} installed — ${lag}` } : `v${end.version} installed`;
    } catch (err) {
      // #221: same defect as the plugin step, and worse here — ClawHub skill
      // installs fail for several distinct reasons (moderation lag, the
      // acknowledge flag, an invalid OpenClaw config) and all of them read
      // identically once the reason is dropped.
      const report = describeRunFailure(err);
      const e = err as CapturedError;
      const rerun = `openclaw ${lastArgs.join(' ')}`;
      if (e?.spawnFailed || !(e?.timedOut || typeof e?.exitCode === 'number')) {
        return {
          status: 'warn' as const,
          summary: `reinstall failed — ${report.reason}`,
          detail: report.detail,
          truncated: report.truncated,
          rerun,
        };
      }
      const how = describeInstallEnd(err, timeoutMs);
      // #606 r1 (1)+(2): after a failure the ONLY thing that recovers the step is
      // the target version confirmed at the directory measured before the run.
      // A rewritten file is not a completed install (a touched v5.1.0 with an
      // EACCES exit must stay warn + re-run), a changed version at some other
      // path is a different installation, and neither is proof of what the
      // registry serves — so no ClawHub-lag certainty is derived here either.
      const end = skillEndState(home, '', { findDirs, readSkillVersion, dir: before.dir });
      const landed = Boolean(end.version)
        && semver.valid(end.version!) !== null && semver.valid(expected) !== null
        && semver.gte(end.version!, expected);
      if (landed) {
        return {
          status: 'ok' as const,
          summary: `v${end.version} installed (slow — install ${how}; end state verified)`,
          detail: e.timedOut ? [] : report.detail,
        };
      }
      const endLine = end.version
        ? `installed is still v${end.version}, target v${expected} — re-run: ${rerun}`
        : `end state unknown (${end.reason}) — re-run: ${rerun}`;
      return {
        status: 'warn' as const,
        summary: `reinstall failed — ${report.reason}`,
        detail: [...report.detail, endLine],
        truncated: report.truncated,
        rerun,
      };
    }
  });
}

/** `v<skill>` older than `v<package>` after a forced @latest install: ClawHub is behind npm. */
function clawHubLagNote(skillVersion: string, packageVersion: string): string | null {
  if (!semver.valid(skillVersion) || !semver.valid(packageVersion)) return null;
  return semver.lt(skillVersion, packageVersion)
    ? `latest on ClawHub is v${skillVersion}, behind package v${packageVersion} (ClawHub lags npm; not a fault on this box)`
    : null;
}

/**
 * What skill copy is installed now (#604): the directory the install command
 * reported, if its output named one that holds a SKILL.md, else the first known
 * skills dir. `mtimeMs` lets a caller tell a rewrite from a copy left untouched.
 */
export function skillEndState(
  home: string,
  installOutput: string,
  deps: {
    findDirs: (home: string) => string[];
    readSkillVersion: (dir: string) => string | null;
    /** #606 r1 (1): read THIS directory, ignoring `installOutput` and discovery. */
    dir?: string | null;
  },
): { version: string | null; mtimeMs: number | null; reason: string; dir: string | null } {
  const reported = deps.dir ? [] : [...installOutput.matchAll(/(\/[^\s'"`]*\/skills\/shieldcortex)(?=[\s'"`/]|$)/g)]
    .map((m) => m[1])
    .filter((d) => fs.existsSync(path.join(d, 'SKILL.md')));
  const dir = deps.dir ?? reported[0] ?? deps.findDirs(home)[0] ?? null;
  if (!dir) return { version: null, mtimeMs: null, reason: 'no installed skill directory found', dir: null };
  const version = deps.readSkillVersion(dir);
  let mtimeMs: number | null = null;
  try { mtimeMs = fs.statSync(path.join(dir, 'SKILL.md')).mtimeMs; } catch { /* unreadable */ }
  return version
    ? { version, mtimeMs, reason: '', dir }
    : { version: null, mtimeMs, reason: `SKILL.md version unreadable in ${scrubHomePath(dir, home)}`, dir };
}

/**
 * Home-scrub one of OUR OWN report lines — and nothing more (#574/#576).
 *
 * `sanitiseForReport` is built for text a CHILD PROCESS produced, where npm can
 * echo an NPM_TOKEN back at us: it redacts any 20-character fragment that looks
 * high-entropy. `shieldcortex-preupdate-2026-09-24T23-10-23-474Z` — the backup
 * directory now holding the operator's previous plugin — is exactly such a
 * fragment, and redacting it destroys the one fact the line exists to carry.
 * These lines are built here out of paths this process computed, carry no child
 * output and no environment value, so the home scrub is the whole treatment
 * they need.
 */
function scrubHomePath(text: string, home: string): string {
  return home.length > 1 ? text.split(home).join('~') : text;
}

/**
 * Refresh the FILE-COPIED cortex-memory hook (#574).
 *
 * `update` already advances the npm package, the registry-managed plugin and
 * the ClawHub skill — but the hook at `~/.openclaw/hooks/cortex-memory/` is
 * plain files that `installOpenClawHook` copies, and nothing here re-copied
 * them. Every upgrade left the old handler in place until an operator noticed
 * the doctor warning, so hosts that upgrade unattended kept a stale hook
 * indefinitely.
 *
 * Deliberately NOT done here: `openclaw plugins install` (that is the step
 * above) and the gateway restart. The gateway imports the handler once into its
 * long-lived process, so the refreshed files do NOTHING until it restarts — and
 * a restart from this step would kill every in-flight turn on the host, which
 * is the caution the installer documents and the reason `restartOpenClawGateway`
 * refuses without a TTY or an explicit env. So the step SAYS a restart is
 * needed and leaves it to the operator; the footer's restart line already
 * appears on any run that changed the package.
 */
export async function stepOpenClawHook(
  deps: { refresh?: (home: string) => HookRefreshShape; home?: string } = {},
): Promise<StepResult> {
  return await step('OpenClaw hook', async () => {
    const openclaw = await import('../setup/openclaw.js');
    // The OpenClaw home, resolved by OpenClaw's own resolver — the one
    // `defaultHookDestDir()` (and therefore doctor) uses. `runUpdate` used to
    // pass `os.homedir()` in here, which silently beat both `OPENCLAW_HOME`
    // and the sudo resolution: with `HOME=A` and `OPENCLAW_HOME=B` the update
    // refreshed A and left B stale, while doctor kept warning about B. There
    // is deliberately no positional parameter any more, so a caller cannot
    // reintroduce that by passing the wrong home (#574 r2 blocker 3).
    const home = deps.home ?? openclaw.openClawUserHome();
    const refresh = deps.refresh ?? openclaw.refreshInstalledHookFiles;
    const result = refresh(home);
    const scrub = (line: string): string => scrubHomePath(line, home);
    if (result.installed.length === 0) {
      return result.failed.length > 0
        ? {
          status: 'warn' as const,
          summary: 'the hook could not be refreshed — run `shieldcortex openclaw install`',
          detail: result.failed.map((f) => scrub(f.error)),
          unfinished: true,
        }
        : { status: 'skip' as const, summary: 'not installed — `shieldcortex openclaw install` adds it' };
    }
    if (!result.sourceAvailable) {
      return { status: 'warn' as const, summary: 'packaged hook source not found — nothing to copy from', detail: [], unfinished: true };
    }
    const written = result.refreshed.length;
    const detail = [
      ...result.refreshed.map((dir) => scrub(`refreshed ${dir}`)),
      ...result.backups.map((b) => scrub(`previous hook kept at ${b.backup}`)),
      ...result.vanished.map((dir) => scrub(`${dir}: not installed, nothing to refresh`)),
      ...result.degraded.map((d) => scrub(`${d.dir}: refreshed, durability not confirmed: ${d.error}`)),
      ...result.warnings.map(scrub),
      ...result.failed.map((f) => scrub(`could not refresh ${f.dir}: ${f.error}`)),
    ];
    if (result.failed.length > 0) {
      return {
        status: 'warn' as const,
        summary: `${result.failed.length} cop${result.failed.length === 1 ? 'y' : 'ies'} could not be refreshed — run \`shieldcortex openclaw install\``,
        detail,
        unfinished: true,
      };
    }
    // Published, but the device refused to flush a rename parent (r4 nit 2).
    // The bytes are in place and may not survive a power cut, which is neither
    // a failed refresh nor a clean one.
    if (result.degraded.length > 0) {
      return {
        status: 'warn' as const,
        summary: `refreshed ${written} cop${written === 1 ? 'y' : 'ies'}, durability not confirmed`,
        detail,
        unfinished: true,
      };
    }
    // Installed and stale when it was discovered, gone by the time the lock
    // was held (r4 blocker 3). Skipped, never reinstalled.
    if (result.vanished.length > 0) {
      return {
        status: 'warn' as const,
        summary: `${result.vanished.length} cop${result.vanished.length === 1 ? 'y was' : 'ies were'} removed mid-refresh — run \`shieldcortex openclaw install\` to reinstall`,
        detail,
        unfinished: true,
      };
    }
    if (written === 0) {
      return {
        status: 'ok' as const,
        summary: `current (${result.current.length} cop${result.current.length === 1 ? 'y' : 'ies'})`,
        detail,
      };
    }
    return {
      status: 'ok' as const,
      summary: `refreshed ${written} cop${written === 1 ? 'y' : 'ies'} — restart the gateway to load it`,
      detail: [
        ...detail,
        'the gateway reads the hook once at start-up; the new files take effect on the next restart',
      ],
    };
  });
}

/**
 * Refresh the FILE-COPIED Hermes plugin (#576) — the Hermes counterpart of the
 * step above, and subject to #569's rule about which copy that is.
 *
 * All the judgement lives in `refreshHermesPluginCopies`: it writes only where
 * Hermes' own discovery answered completely and cleanly, only over a copy that
 * already exists, and never inside a `plugins/` root. This step is its
 * reporting surface. The gateway is never restarted from here either — Hermes
 * runs plugin discovery once at start-up, so the step says so.
 */
export async function stepHermesPlugin(
  deps: { refresh?: (home: string) => HermesRefreshShape; home?: string; verbose?: boolean } = {},
): Promise<StepResult> {
  return await step('Hermes plugin', async () => {
    // Hermes' own root resolution runs inside the probe; what this has to get
    // right is WHOSE environment the probe runs under. `os.homedir()` is the
    // process's home — `/root` under sudo — so it went the same way the
    // OpenClaw step did (#576 r2 blocker 3). `HERMES_HOME` is deliberately not
    // read here: it travels unexpanded to Hermes, which resolves it itself.
    const { hermesUserHome } = await import('../setup/user-home.js');
    const home = deps.home ?? hermesUserHome();
    const refresh = deps.refresh
      ?? (await import('../setup/hermes-refresh.js')).refreshHermesPluginCopies;
    const result = refresh(home);
    const detail = result.detail.map((line) => scrubHomePath(line, home));
    const summary = scrubHomePath(result.summary, home);
    if (result.status === 'not-installed') return { status: 'skip' as const, summary, detail };
    // Every `warn` this refresher returns is work it was asked for and did not
    // finish: a busy root, a copy it could not publish, one that vanished, a
    // durability it could not confirm (r4 nit 1).
    if (result.status === 'warn') {
      // Plain words for the one cause a user can act on directly. The
      // probe's own wording prints under it only with --verbose.
      if (result.reason === 'no-interpreter') {
        return {
          status: 'warn' as const,
          summary: "couldn't find Hermes' Python, so Hermes wasn't updated",
          detail: deps.verbose ? [summary, ...detail] : [],
          unfinished: true,
          reason: 'no-interpreter',
        };
      }
      return { status: 'warn' as const, summary, detail, unfinished: true };
    }
    return { status: 'ok' as const, summary, detail };
  });
}

/**
 * Reconcile the Claude Code hooks of `home`, when it is already wired. The
 * "already wired" decision is the shared strict one (claudeHooksWiredState on
 * the validated target: a hook ShieldCortex wrote, on any event), so a file
 * left with only an owned SessionStart entry gets its PreToolUse entry back.
 * The host table's broader detector is used only to word a skip. A home with
 * no ShieldCortex hook is left to `shieldcortex setup`, which asks first.
 * `ownState`: `home` is this process's own home (runUpdate passes homedir()).
 * Exported for its test.
 */
export async function stepClaudeHooks(home: string, options: { ownState?: boolean } = {}): Promise<StepResult> {
  return await step('Claude Code hooks', async () => {
    const { claudeSettingsTarget, claudeHooksWiredState, reconcileWiredClaudeHooks } = await import('../setup/settings-hooks.js');
    let target;
    try {
      target = claudeSettingsTarget(home, options);
    } catch (err) {
      return { status: 'warn' as const, summary: `not reconciled — ${err instanceof Error ? err.message : String(err)}` };
    }
    const state = claudeHooksWiredState(target);
    if (state === 'unreadable') {
      return { status: 'warn' as const, summary: `not reconciled — ${target.path} does not parse; \`shieldcortex setup claude\` says why` };
    }
    if (state === 'not-wired') {
      const { scanHostTable } = await import('../setup/host-table.js');
      const present = scanHostTable(home).rows.find((r) => r.id === 'claude')?.present;
      return {
        status: 'skip' as const,
        summary: present ? 'present but not wired — `shieldcortex setup` asks first' : 'not installed',
      };
    }
    // setupHooks logs its own progress; keep it quiet and summarise from the
    // counts it returns.
    const logBuffer: string[] = [];
    const origLog = console.log;
    const origWarn = console.warn;
    console.log = (...args: unknown[]) => { logBuffer.push(args.map(String).join(' ')); };
    console.warn = (...args: unknown[]) => { logBuffer.push(args.map(String).join(' ')); };
    let summary;
    try {
      summary = reconcileWiredClaudeHooks(target);
    } finally {
      console.log = origLog;
      console.warn = origWarn;
    }
    if (summary === null) {
      return { status: 'skip' as const, summary: 'no ShieldCortex hook command in the settings file — `shieldcortex setup` asks first' };
    }
    const described = describeClaudeHookRun(summary);
    return summary.hooksSwitchedOff
      ? { status: 'warn' as const, summary: described }
      : described;
  });
}

/**
 * The `update` summary of one Claude Code hook reconcile. Every change the run
 * wrote is named; "all canonical" only when it wrote nothing and left no
 * ineffective PreToolUse entry behind. Exported for its test.
 */
export function describeClaudeHookRun(summary: import('../setup/settings-hooks.js').SetupHooksSummary): string {
  const parts: string[] = [];
  if (summary.added > 0) parts.push(`${summary.added} added`);
  if (summary.migrated > 0) parts.push(`${summary.migrated} migrated`);
  if (summary.removed > 0) parts.push(`${summary.removed} removed`);
  if (summary.timeoutsUpdated > 0) parts.push(`${summary.timeoutsUpdated} timeout fix`);
  if (summary.failurePoliciesUpdated > 0) parts.push(`${summary.failurePoliciesUpdated} onFailure fix`);
  if (summary.repairedExisting > 0) parts.push(`${summary.repairedExisting} command path fix`);
  if (summary.ineffectiveLeft > 0) parts.push(`${summary.ineffectiveLeft} ineffective PreToolUse entry left unchanged`);
  const off = summary.hooksSwitchedOff ? ['the file sets disableAllHooks, so no hook from it runs (left as it is)'] : [];
  if (parts.length === 0) return [summary.written ? 'settings rewritten' : 'all canonical', ...off].join('; ');
  return [parts.join(', '), ...off].join('; ');
}

// ── Dashboard discovery hint ────────────────────────────────

/**
 * After a successful update, surface the dashboard command on non-headless
 * systems where it isn't already running. The dashboard never auto-starts;
 * this is purely a "did you know?" line.
 */
async function maybePrintDashboardHint(): Promise<void> {
  try {
    const { getDashboardHint } =
      await import('../../scripts/lib/dashboard-hint.mjs');
    const hint = (await getDashboardHint()) as
      | {
          title: string;
          command: string;
          url: string;
          detail: string;
          alwaysOnCommand?: string;
          alwaysOnDetail?: string;
        }
      | null;
    if (!hint) return;

    process.stdout.write(`  ${paint('cyan', hint.title)}:\n`);
    process.stdout.write(`     ${paint('yellow', hint.command)}  ${paint('gray', `→ ${hint.url}`)}\n`);
    process.stdout.write(`     ${paint('gray', hint.detail)}\n`);
    if (hint.alwaysOnCommand) {
      process.stdout.write(`     ${paint('yellow', hint.alwaysOnCommand)}  ${paint('gray', hint.alwaysOnDetail ?? '')}\n`);
    }
    process.stdout.write('\n');
  } catch { /* hint is best-effort */ }
}

// ── 4.11.0 boundary notice (preserved from old flow) ────────

function maybePrint411Notice(currentVersion: string, mainUpdated: boolean): void {
  if (!mainUpdated || !/^\d+\.\d+\.\d+/.test(currentVersion)) return;
  const [maj, min] = currentVersion.split('.').map(Number);
  if (!(maj < 4 || (maj === 4 && min < 11))) return;

  process.stdout.write('\n');
  process.stdout.write(`  ${paint('yellow', '!')}  ${paint('bold', 'v4.11.0 default behaviour changes')}\n`);
  process.stdout.write('     • Proactive recall on prompt submit became opt-in in 4.11: it runs only when\n');
  process.stdout.write('       config.json has proactiveRecall: true. An existing config is kept as it is.\n');
  process.stdout.write('     • Tool-call interceptor no longer blocks critical/high writes with approval prompts.\n');
  process.stdout.write('     • SessionStart preamble OFF; memory cap reduced 15 → 5.\n');
  process.stdout.write('     • PreCompact thresholds raised; auto-memories cap 5 → 2.\n');
  process.stdout.write(`     ${paint('gray', 'restore pre-4.11 with: ')}${paint('cyan', 'shieldcortex config --restore-4.10-defaults')}\n`);
  process.stdout.write(`     ${paint('gray', 'changelog: ')}${paint('cyan', 'https://github.com/Drakon-Systems-Ltd/ShieldCortex/blob/main/CHANGELOG.md')}\n\n`);
}

/**
 * The Action Guard default-off migration notice. Printed once: only on the
 * update that crosses the release where the default changed (4.54.15), the
 * same way the 4.11 notice gates on the version crossed. It used to print on
 * every update, in internal words, pointing at the wrong status command.
 */
export function guardDefaultOffNoticeLines(
  fromVersion: string,
  mainUpdated: boolean,
  opts: { color?: boolean; ascii?: boolean } = {},
): string[] {
  if (!mainUpdated) return [];
  if (!crossesGuardDefaultOff(fromVersion, (a, b) => semver.compare(semver.coerce(a) ?? a, b))) return [];
  const style = opts.color ? defaultColorStyle() : NO_STYLE;
  return ['', ...renderGuardDefaultOffNotice({ style, ascii: opts.ascii }), ''];
}

function maybePrintActionGuardDefaultOffNotice(fromVersion: string, mainUpdated: boolean): void {
  const color = supportsColor();
  for (const line of guardDefaultOffNoticeLines(fromVersion, mainUpdated, { color, ascii: !color || !supportsUnicode() })) {
    process.stdout.write(line + '\n');
  }
}

// ── #171: the two install-path fixes update was missing ─────

/**
 * Harden state permissions — the #163 fix, which `update` silently skipped.
 *
 * The audit hardening runs in `setupClaudeMd()` step 5, and `install` reaches
 * it. `update` calls `setupHooks()` DIRECTLY, so every box that upgraded via
 * `shieldcortex update` rather than the full install command kept its
 * world-readable memories.db. The recurring codebase defect, again: a fix that
 * lands on one of two call sites. Both surfaces now run the same helper.
 */
async function stepStatePermissions(): Promise<StepResult> {
  return await step('State permissions', async () => {
    const { secureStatePermissions } = await import('../setup/state-permissions.js');
    const { getConfigDir } = await import('../cloud/config.js');
    const findings = secureStatePermissions(getConfigDir());
    const fixed = findings.filter((f) => f.fixed).length;
    const failed = findings.length - fixed;
    if (failed > 0) return { status: 'warn' as const, summary: `${failed} path(s) could not be tightened` };
    return fixed > 0 ? `tightened ${fixed} path(s) to owner-only` : 'owner-only';
  });
}

/**
 * Finish by proving the update actually PROTECTS the box (#156/#171).
 *
 * Before this, `update` force-installed the plugin, printed the on-disk
 * version transition, and left the gateway running the OLD build with one gray
 * "restart …" hint in the footer. That gap — on-disk current, gateway stale —
 * is the exact state three fleet boxes spent this week stuck in, and the state
 * an operator explicitly cannot diagnose from our own output (doctor reads the
 * disk; the gateway enforces from memory).
 *
 * So update now ends the same way repair does: reconcile → restart → wait for
 * the gateway to prove it is the new process → self-check → one plain-English
 * verdict line. Consent follows #156 exactly — an interactive terminal IS the
 * consent (you typed `update`; a plugin update that leaves the old build
 * enforcing is not an update), while headless runs still require the explicit
 * envs and degrade to today's hint rather than restarting a gateway out from
 * under an agent.
 *
 * The dynamic import is deliberate: npm has just replaced this package on
 * disk, so importing here loads the FRESHLY INSTALLED reconcile/self-check —
 * the new version verifies itself with its own logic, not last release's.
 */
export async function stepVerifyProtection(
  home: string,
  /**
   * Verbosity is resolved once at the entry point (`parseUpdateOptions`) and
   * passed in (#577) — this step used to read `process.argv` and
   * SHIELDCORTEX_VERBOSE itself, which is how `update --help` reached the
   * upgrade with nobody having parsed the flags.
   */
  options: { verbose?: boolean; allowConversationAccess?: boolean; bareRetryBudget?: BareRetryBudget } = {},
): Promise<StepResult> {
  // #248: split unreadable vs absent. Caller owns process.exitCode from ledger.
  const registration = readRealtimePluginRegistration(home);
  if (registration.unreadable) {
    process.stdout.write('\n');
    const detail = registration.detail ?? 'could not confirm install state';
    process.stdout.write(
      `  ${paint('yellow', '!')}  ${paint('gray', `protection check skipped — plugin registry unreadable: ${detail}`)}\n`,
    );
    return { status: 'unproven', summary: 'registry unreadable', detail: [detail] };
  }
  if (!registration.registered) return { status: 'skip', summary: 'plugin not registered' };
  process.stdout.write('\n');
  try {
    const {
      reconcileOpenClawPluginState,
      formatReconcileReport,
      protectionLedgerFromReconcile,
    } = await import('../setup/openclaw-reconcile.js');
    const result = await reconcileOpenClawPluginState({
      home,
      expectedVersion: readPackageVersion(),
      // #577: parsed at the entry point, not re-read from process.argv down
      // here — that deep read was invisible to update's own argument parser.
      grantConversationAccess: options.allowConversationAccess ?? false,
      // #1109 review: one bare-spec retry for the whole `update` run.
      ...(options.bareRetryBudget ? { bareRetryBudget: options.bareRetryBudget } : {}),
    });
    // The closing screen says what this found, in plain words. The forensic
    // report (load-list state, probe results) prints only with --verbose.
    if (options.verbose) {
      for (const line of formatReconcileReport(result, { compact: false })) {
        process.stdout.write(`  ${line}\n`);
      }
    }
    const ledger = protectionLedgerFromReconcile(result);
    return {
      status: ledger.status === 'warn' ? 'warn' : ledger.status,
      summary: ledger.summary,
      detail: ledger.detail,
      facts: ledger.facts,
    };
  } catch (err) {
    const msg = sanitiseForReport(err instanceof Error ? err.message : String(err), { home });
    process.stdout.write(`  ${paint('gray', `protection check skipped — ${msg}`)}\n`);
    return { status: 'unproven', summary: 'protection check skipped', detail: [msg] };
  }
}

// ── Public entry ────────────────────────────────────────────

/**
 * Every flag `update` honours. Anything else is an error, not a no-op (#577).
 *
 * The list is the WHOLE call graph's, not this file's: `--allow-conversation-access`
 * is consumed by the plugin reconcile several modules down (#226). A strict
 * parser that only knows the flags its own function body reads rejects working
 * invocations — so every `process.argv` reader reachable from `runUpdate` is
 * represented here. (The other reachable readers are `process.argv[1]`, a path,
 * and the re-exec forward, which is this same list round-tripping.)
 */
export const UPDATE_FLAGS = [
  '--force',
  '-f',
  '--verbose',
  ALLOW_CONVERSATION_ACCESS_FLAG,
] as const;

export const UPDATE_HELP = `Usage: shieldcortex update [options]

Upgrade the shieldcortex npm package, then reconcile this host: native DB
engine, OpenClaw plugin + skill, Claude Code hooks, state permissions. This
MUTATES the host — it installs globally and rewrites hook config.

Options:
  -f, --force   Reinstall every stage even when already on the latest version
      --verbose Full forensic plugin-reconcile output (default: compact)
      --allow-conversation-access
                Consent, for this run only, to the OpenClaw conversation-access
                hook gate the plugin reconcile restores. Without it the gate is
                left exactly as found (#226).
  -h, --help    Show this help and exit (never starts the upgrade)

Environment:
  SHIELDCORTEX_VERBOSE=1
      Same as --verbose.
  SHIELDCORTEX_ALLOW_CONVERSATION_ACCESS=1
      Same as --allow-conversation-access.
  SHIELDCORTEX_UPDATE_OPENCLAW_TIMEOUT_MS=<ms>
      Budget for each OpenClaw plugin / skill install child (default 300000).
      A child that runs past it is stopped, then the installed version is read
      back before the step is reported as failed.
  SHIELDCORTEX_UPDATE_REEXEC=1
      Internal. Set by update on the child it launches after the npm install,
      so the second process skips the install and owns the remaining stages.
  SHIELDCORTEX_UPDATE_FROM_VERSION
      Internal. The version that child reports as the "from" side of the
      version-delta banner.
`;

export interface UpdateOptions {
  /** Reinstall every stage regardless of the installed version. */
  force: boolean;
  /** Full forensic plugin-reconcile output instead of the compact default. */
  verbose: boolean;
  /**
   * Operator consent to close the OpenClaw conversation-access gate on this run
   * (#226). Parsed here and passed down to the reconcile, so the flag the
   * parser accepts and the consent the registry writer sees are one value.
   */
  allowConversationAccess: boolean;
}

/**
 * The one place update's arguments are read (#577).
 *
 * Previously `runUpdate` reached into `process.argv` twice, several hundred
 * lines apart, for `--force` and `--verbose` — so no code path had ever looked
 * at the argument list as a whole and `update --help` ran the upgrade. Parsing
 * once at the entry point means an unrecognised argument is visible, and a flag
 * cannot be honoured in one stage and missed in another.
 */
export function parseUpdateOptions(
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): UpdateOptions {
  return {
    force: args.includes('--force') || args.includes('-f'),
    verbose: args.includes('--verbose') || env.SHIELDCORTEX_VERBOSE === '1',
    allowConversationAccess: resolveConversationAccessConsent({ argv: args, env }),
  };
}

/**
 * `shieldcortex update` entry point: gate, parse, then run.
 *
 * Sets `process.exitCode` to 2 for an unknown argument and returns without
 * touching the registry or the filesystem. On the run path `runUpdate` owns the
 * exit code, exactly as before.
 */
export async function handleUpdateCommand(
  args: readonly string[],
  deps: {
    run?: (options: UpdateOptions) => Promise<void>;
    env?: NodeJS.ProcessEnv;
    log?: (message: string) => void;
    error?: (message: string) => void;
  } = {},
): Promise<void> {
  const gate = helpGate(args, UPDATE_HELP, { command: 'update', known: UPDATE_FLAGS, log: deps.log, error: deps.error });
  if (gate !== null) {
    process.exitCode = gate;
    return;
  }
  await (deps.run ?? runUpdate)(parseUpdateOptions(args, deps.env ?? process.env));
}

/**
 * The host table and the offer to wire present-but-unwired hosts, at the end
 * of `update`.
 *
 * #1109 round 5 (Astra B5): when npm updated a different ShieldCortex install
 * (`coreUpdate === 'elsewhere'`), accepting that offer would run THIS older
 * copy's OpenClaw installer, pinning the realtime plugin to its version. The
 * offer is skipped with the same recovery the plugin step and the protection
 * check name; an installed plugin's unfinished step still makes the run exit 1.
 */
export async function stepOfferUnwiredHosts(
  home: string,
  ctx: { currentVersion: string; coreUpdate: CoreUpdateOutcome },
): Promise<void> {
  try {
    const { offerUnwiredHosts, formatHostTable, scanHostTable } = await import('../setup/host-table.js');
    const table = scanHostTable(home);
    const todo = table.rows.filter((r) => r.present && !r.wired);
    if (todo.length === 0) return;
    if (ctx.coreUpdate === 'elsewhere') {
      process.stdout.write(
        `\n  ${paint('yellow', '⚠')}  ${paint('gray', `host setup not offered — npm updated a different ShieldCortex install than the one running this update; run \`${CORE_ELSEWHERE_RECOVERY.command}\` ${CORE_ELSEWHERE_RECOVERY.note}`)}\n`,
      );
      return;
    }
    process.stdout.write('\n');
    for (const line of formatHostTable(table, ctx.currentVersion)) {
      process.stdout.write(`${line}\n`);
    }
    await offerUnwiredHosts({ mode: 'update', home });
  } catch {
    /* update must not fail on the host table */
  }
}

export async function runUpdate(options: UpdateOptions): Promise<void> {
  const home = homedir();
  const currentVersion = IN_PROCESS_VERSION;
  const fromVersion = process.env.SHIELDCORTEX_UPDATE_FROM_VERSION || currentVersion;
  const flowStart = Date.now();
  const force = options.force;

  // Header — show current version immediately, then update with latest once we know it.
  // (We resolve `latest` before drawing the arrow so the banner is correct.)
  const latest = await fetchLatestVersion();
  const reexeced = process.env.SHIELDCORTEX_UPDATE_REEXEC === '1';
  if (!reexeced) {
    header(currentVersion, latest.version);
    if (force) {
      process.stdout.write(`  ${paint('yellow', '!')}  ${paint('gray', '--force: reinstall everything regardless of version')}\n\n`);
    }
  }

  let mainUpdated = reexeced;
  let npmStatus: StepResult['status'] = 'ok';
  try {
    // The parent already installed npm; even --force must not install twice.
    if (!reexeced) {
      const npmStep = await stepNpmPackage(currentVersion, latest, force);
      mainUpdated = npmStep.updated;
      npmStatus = npmStep.result?.status ?? 'ok';
    }
  } catch {
    // npm failure already surfaced by step(); continue with reconcile.
    npmStatus = 'failed';
  }

  let reexecFailed = false;
  let handoff: number | 'failed' | null | undefined;
  if (mainUpdated) {
    handoff = await reexecUpdatedCli(currentVersion);
    if (typeof handoff === 'number') process.exit(handoff);
    reexecFailed = handoff === 'failed';
  }

  // Verify (and self-heal) the native DB binding after the install completes.
  // Runs unconditionally: a pre-existing broken binding heals on any update.
  const engineResult = await stepVerifyEngine();

  // #1109 review 7: how the core step ended decides what the plugin pin means.
  // #1109 round 4: including npm having updated a different install.
  const coreUpdate: CoreUpdateOutcome = coreUpdateOutcome({
    mainUpdated, npmStatus, reexeced, latestVersion: latest.version, currentVersion, handoff,
  });
  // #1109 review: at most one bare-spec install for this whole run — the
  // plugin step and the protection check's reconcile share it.
  const bareRetryBudget = new BareRetryBudget();
  const pluginResult = await stepOpenClawPlugin(home, { coreUpdate, bareRetryBudget });
  const skillResult = await stepOpenClawSkill(home);
  // The two FILE-COPIED host integrations the upgrade path used to walk past
  // (#574, #576). Both refresh only what is already installed, and neither
  // restarts the host that loads it.
  const hookResult = await stepOpenClawHook();
  const hermesResult = await stepHermesPlugin({ verbose: options.verbose });
  await stepClaudeHooks(home, { ownState: true });
  await stepStatePermissions();

  // #604/#952: every step left unresolved, with the exact command that
  // finishes it — the footer and the closing panel both name them.
  const unresolved: UnresolvedStep[] = collectUnresolved([
    { label: 'OpenClaw plugin', result: pluginResult },
    { label: 'OpenClaw skill', result: skillResult },
  ]);
  footer(Date.now() - flowStart, mainUpdated, latest, unresolved);

  const protection: StepResult = reexecFailed
    ? { status: 'unproven', summary: 'protection unproven', detail: ['New CLI could not be started; re-run update before verifying protection.', 'next: shieldcortex update'] }
    // #1109 round 4: the protection check's reconcile installs the plugin at
    // THIS process's version — the old copy's, when npm updated another one.
    : coreUpdate === 'elsewhere'
      ? { status: 'unproven', summary: 'protection unproven', detail: ['npm updated a different ShieldCortex install than the one running this update; nothing was reconciled against this older copy.', `next: ${CORE_ELSEWHERE_RECOVERY.command} ${CORE_ELSEWHERE_RECOVERY.note}`] }
    : await stepVerifyProtection(home, {
      verbose: options.verbose,
      allowConversationAccess: options.allowConversationAccess,
      bareRetryBudget,
    });

  // If the binding couldn't be auto-healed, print the exact copy-paste fix.
  // Headline and panel detail come from renderEngineFailure so they can never
  // drift back into contradicting the class-aware remediation below them.
  const engineFailure = renderEngineFailure(engineResult);
  if (engineFailure) {
    process.stdout.write(`\n  ${paint('yellow', '⚠')}  ${paint('bold', engineFailure.headline)}\n`);
    for (const line of engineFailure.body) {
      process.stdout.write(`     ${paint('gray', line)}\n`);
    }
    process.stdout.write('\n');
  }

  let keyAttention = false;
  try {
    const { fixProjectKeyCollisions } = await import('./doctor.js');
    const heal = await fixProjectKeyCollisions();
    if (heal.applied > 0) {
      process.stdout.write(
        `  ${paint('green', '✓')}  ${paint('gray', `project keys: remapped ${heal.applied} legacy row(s)`)}\n`,
      );
    } else if (heal.skippedAmbiguous > 0) {
      keyAttention = true;
      process.stdout.write(
        `  ${paint('yellow', '⚠')}  ${paint('gray', `project keys: ${heal.skippedAmbiguous} ambiguous collision(s) — run shieldcortex doctor --fix-project-keys`)}\n`,
      );
    }
  } catch {
    /* update must not fail on project-key heal */
  }

  // #309 — allowlist review / pointer before the closing panel.
  try {
    const { maybeReviewAllowlistAfterUpdate } = await import('./allowlist-scan.js');
    await maybeReviewAllowlistAfterUpdate({
      log: (m: string) => process.stdout.write(`  ${paint('gray', m)}\n`),
      updateFlow: true,
      verbose: options.verbose,
    });
  } catch {
    /* update must not fail on allowlist scan */
  }

  maybePrint411Notice(fromVersion, mainUpdated);
  maybePrintActionGuardDefaultOffNotice(fromVersion, mainUpdated);
  await maybePrintDashboardHint();

  await stepOfferUnwiredHosts(home, { currentVersion, coreUpdate });

  // Guard switch as configured. Off is the default since 4.54.15, and an
  // off-by-design Guard is neutral: a plugin-load check that could not
  // confirm enforcement is not a warning when there is no Guard to enforce.
  // A config that cannot be read, parsed or confirmed without writing is
  // unknown, never "off": the row says so and protection attention stays as
  // if Guard were on.
  const guard = await readGuardSwitch();
  const guardOn = guard !== 'off';
  const guardNeutral = guard === 'off' &&
    (protection.status === 'unproven' || protection.status === 'warn' || protection.status === 'blocked');

  // Closing panel — kept for --verbose (design lock v3 detail).
  const rows: UpdatePanelRow[] = [
    { label: 'package', status: npmStatus === 'failed' ? 'failed' : npmStatus === 'warn' ? 'warn' : 'ok' },
    { label: 'engine', status: engineResult.remediation ? 'warn' : 'ok' },
    { label: 'plugin', status: pluginResult.status === 'warn' ? 'warn' : pluginResult.status === 'skip' ? 'skipped' : 'ok' },
    { label: 'skill', status: skillResult.status === 'warn' ? 'warn' : skillResult.status === 'skip' ? 'skipped' : 'ok' },
    {
      label: 'guard',
      status:
        protection.status === 'failed' ? 'failed' :
        protection.status === 'unproven' ? 'unproven' :
        protection.status === 'skip' ? 'skipped' :
        protection.status === 'warn' ? 'warn' : 'ok',
    },
  ];
  const details: string[] = [];
  // Prefer the plain-English ledger headline once — not "selfchk:" jargon.
  if (protection.detail?.length) {
    for (const d of protection.detail) {
      if (d.startsWith('next:')) continue;
      details.push(d);
    }
  }
  if (engineFailure) details.push(engineFailure.detail);
  if (keyAttention) details.push('keys: ambiguous project-key collisions remain');
  // A host integration that could not be refreshed is a stale gate still
  // running, so the panel names it rather than leaving it scrolled off above.
  if (hookResult.status === 'warn') details.push(`hook: ${sanitiseDisplayField(hookResult.summary ?? 'could not be refreshed')}`);
  if (hermesResult.status === 'warn') details.push(`hermes: ${sanitiseDisplayField(hermesResult.summary ?? 'could not be refreshed')}`);

  // Unproven is attention, not failure. Only true unprotected / npm fail exit 1.
  const failed = protection.status === 'failed' || npmStatus === 'failed';
  // A host integration this run did not finish refreshing — a busy root, a
  // copy it could not publish, one that vanished mid-swap, a durability it
  // could not confirm. Distinct from an npm failure, and still non-zero: the
  // gate running on that host is the old one, and an unattended upgrade that
  // refreshed nothing at all used to exit 0 (r4 nit 1).
  const unfinished = [pluginResult, hookResult, hermesResult].some((r) => r.unfinished === true);
  const attention =
    keyAttention ||
    pluginResult.status === 'warn' ||
    skillResult.status === 'warn' ||
    hookResult.status === 'warn' ||
    hermesResult.status === 'warn' ||
    Boolean(engineResult.remediation) ||
    (!guardNeutral && (
      protection.status === 'unproven' ||
      protection.status === 'warn' ||
      protection.status === 'blocked'));

  const { exitCode, verdict } = updateVerdict({ failed, attention, unfinished });
  process.exitCode = exitCode;

  const next: string[] = [];
  // Prefer next from protection detail (openclaw gateway restart) over generic doctor when present.
  const nextFromGuard = (protection.detail ?? [])
    .filter((d) => d.startsWith('next:'))
    .map((d) => d.replace(/^next:\s*/, ''));
  for (const n of nextFromGuard) if (!next.includes(n)) next.push(n);
  // Prefer the single best next. If guard already named a restart, don't stack doctor on 40-col.
  if ((attention || failed) && next.length === 0) {
    next.push('shieldcortex doctor --ai');
  } else if (failed && !next.some((n) => n.includes('doctor'))) {
    next.push('shieldcortex doctor --ai');
  }
  if (keyAttention) next.push('shieldcortex doctor --fix-project-keys');
  for (const u of unresolved) if (!next.includes(u.rerun)) next.push(u.rerun);

  const color = supportsColor();
  const ascii = !color || !supportsUnicode();
  const style = color ? defaultColorStyle() : NO_STYLE;

  const summaryInput: UpdateSummaryInput = {
    fromVersion,
    toVersion: latest.version || currentVersion,
    packageState:
      npmStatus === 'failed' ? 'failed' :
      !latest.version ? 'unknown' :
      mainUpdated ? 'updated' : 'current',
    engine: {
      ok: !engineResult.remediation,
      packagedPrebuild: engineResult.packagedPrebuild,
      remediation: engineResult.remediation,
    },
    plugin: {
      status: pluginResult.status,
      rerun: pluginResult.rerun,
      recovery: pluginResult.recovery,
      ...(pluginResult.stillOn ? { stillOn: pluginResult.stillOn } : {}),
    },
    skill: { status: skillResult.status, rerun: skillResult.rerun },
    hook: { status: hookResult.status },
    hermes: { status: hermesResult.status, reason: hermesResult.reason },
    guardOn,
    guardUnknown: guard === 'unknown',
    protection: {
      status: protection.status,
      loaded: protection.facts?.loaded,
      versionOk: protection.facts?.versionOk,
      ...(protection.facts?.versionUnconfirmed ? { versionUnconfirmed: true } : {}),
      pluginVersion: protection.facts?.pluginVersion ?? null,
      expectedVersion: protection.facts?.expectedVersion ?? null,
      gatewayReloaded: protection.facts?.gatewayReloaded,
      gatewayRestart: protection.facts?.gatewayRestart,
      ...(protection.facts?.restartCommand ? { restartCommand: protection.facts.restartCommand } : {}),
      ...(protection.facts?.changesUnloaded ? { changesUnloaded: true } : {}),
      nextCommand: protection.facts?.nextCommand ?? nextFromGuard[0] ?? (reexecFailed ? 'shieldcortex update' : undefined),
    },
    projectKeysAmbiguous: keyAttention,
  };
  const summary = buildUpdateSummary(summaryInput);
  const screen = renderUpdateSummary(summary, summaryInput, { width: getWidth(), style, ascii });
  process.stdout.write('\n');
  for (const line of screen) process.stdout.write(`${line}\n`);
  if (!options.verbose) return;

  const panel = renderUpdatePanel(
    {
      fromVersion,
      toVersion: latest.version || currentVersion,
      verdict,
      rows,
      details,
      next,
    },
    { width: getWidth(), style, unicode: !ascii },
  );
  process.stdout.write('\n');
  process.stdout.write(`${paint('gray', 'Details (--verbose)')}\n`);
  for (const line of panel) process.stdout.write(`${line}\n`);
}

/**
 * Action Guard switch as configured, read without writing anything (no sig
 * adoption, key minting, self-heal or audit). A config that cannot be read,
 * or whose answer depends on a write, is 'unknown'.
 */
export async function readGuardSwitch(): Promise<'on' | 'off' | 'unknown'> {
  try {
    const { readActionGuardCoreConfigReadOnly } = await import('../cloud/config.js');
    const core = readActionGuardCoreConfigReadOnly();
    if (!core) return 'unknown';
    return core.enabled ? 'on' : 'off';
  } catch {
    return 'unknown';
  }
}
