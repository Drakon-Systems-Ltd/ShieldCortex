/**
 * `shieldcortex repair` — fix a broken install in place.
 *
 * Two passes:
 *  1. Heal the better-sqlite3 native binding (the #1 post-update breakage on
 *     arm64 / newer-than-prebuilt Node): verify → rebuild → re-verify.
 *  2. Reconcile the OpenClaw realtime plugin's install metadata (#74): detect
 *     the conflicted-metadata / silent-drop state across installs.json, the
 *     SQLite install index, and the config enable flag, and (with operator
 *     consent) route it through the correct remediation, then hard-verify the
 *     plugin actually loaded + enforces. Diagnosis is always safe; execution
 *     requires SHIELDCORTEX_ALLOW_GATEWAY_RECONCILE=1 because it reloads the
 *     gateway.
 */

import os from 'os';
import { ensureNativeBinding } from '../setup/native-binding.js';
import { secureStatePermissions } from '../setup/state-permissions.js';
import { getConfigDir } from '../cloud/config.js';
import { helpGate } from './help-gate.js';
import { sanitiseDisplayField } from './term-ui.js';
import {
  resolveConversationAccessConsent,
  ALLOW_CONVERSATION_ACCESS_FLAG,
} from '../setup/conversation-access-consent.js';
import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const pkg = require('../../package.json') as { version: string };

const isTTY = Boolean(process.stdout.isTTY);
const c = (code: string, s: string) => (isTTY ? `\x1b[${code}m${s}\x1b[0m` : s);

/**
 * Every flag `repair` honours (#577).
 *
 * `--allow-conversation-access` is not read in this file — the plugin-reconcile
 * pass consumes it (#226) — which is precisely why it has to be listed here: a
 * parser that knows only its own function body's flags rejects a working
 * invocation. It is the ONLY such flag: walking repair's call graph, the other
 * `process.argv` readers are `process.argv[1]` (a path) and `debugLog()`, which
 * only fires from `initDatabase()` — and repair never opens the memory database.
 */
export const REPAIR_FLAGS = [ALLOW_CONVERSATION_ACCESS_FLAG] as const;

export const REPAIR_HELP = `Usage: shieldcortex repair

Heal a broken install in place. Reconciles the ShieldCortex hooks in an
already-wired ~/.claude/settings.json (the same step \`setup claude\` and
\`update\` run), rebuilds and re-verifies the better-sqlite3 native binding,
reconciles the OpenClaw realtime plugin's install metadata, and re-hardens the
state-tree permissions. This MUTATES the install.

Options:
      --allow-conversation-access
                Consent, for this run only, to the OpenClaw conversation-access
                hook gate the plugin reconcile restores. Without it the gate is
                left exactly as found (#226).
  -h, --help    Show this help and exit (repairs nothing)

Environment:
  SHIELDCORTEX_ALLOW_GATEWAY_RECONCILE=1
      Let the plugin-reconcile pass execute remediation (it reloads the OpenClaw
      gateway). Diagnosis only without it.
  SHIELDCORTEX_ALLOW_CONVERSATION_ACCESS=1
      Same as --allow-conversation-access.
  SHIELDCORTEX_CONFIG_DIR
      State tree to re-harden (default ~/.shieldcortex).
`;

export interface RepairOptions {
  /** Operator consent to close the OpenClaw conversation-access gate (#226). */
  allowConversationAccess: boolean;
}

/** The one place repair's arguments are read (#577). */
export function parseRepairOptions(
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): RepairOptions {
  return { allowConversationAccess: resolveConversationAccessConsent({ argv: args, env }) };
}

/**
 * `shieldcortex repair` entry point (#577).
 *
 * The arguments used to be named `_args` and dropped on the floor, so
 * `repair --help` rebuilt the native binding, reloaded plugin state and
 * chmod'd the state tree instead of printing usage. Gate first, mutate second.
 */
export async function runRepair(
  args: string[] = [],
  deps: { run?: (options: RepairOptions) => Promise<void>; env?: NodeJS.ProcessEnv; home?: string } = {},
): Promise<void> {
  const gate = helpGate(args, REPAIR_HELP, { command: 'repair', known: REPAIR_FLAGS });
  if (gate !== null) {
    process.exitCode = gate;
    return;
  }
  // The CLI entry point: the one place repair reads the operator's home. Only
  // that home owns this process's ShieldCortex config and watch state.
  const home = deps.home ?? os.homedir();
  const ownState = deps.home === undefined;
  await (deps.run ?? ((options: RepairOptions) => repairInstall(options, home, ownState)))(
    parseRepairOptions(args, deps.env ?? process.env),
  );
}

async function repairInstall(options: RepairOptions, home: string, ownState: boolean): Promise<void> {
  process.stdout.write(`\n  ${c('35', '◆')} ${c('1', 'ShieldCortex repair')}\n\n`);
  await runClaudeHookReconcilePass(home, { ownState });
  process.stdout.write(`  ${c('90', 'Checking the native database engine (better-sqlite3)…')}\n`);

  const r = await ensureNativeBinding();

  if (r.status === 'ok') {
    process.stdout.write(`  ${c('32', '✓')}  Database engine: healthy (no rebuild needed)\n`);
  } else if (r.status === 'healed') {
    process.stdout.write(`  ${c('32', '✓')}  Database engine: rebuilt and verified\n`);
    process.stdout.write(`  ${c('90', 'Restart Claude Code / the OpenClaw gateway so running processes reload it.')}\n`);
  } else {
    // failed
    const attemptedRebuild = r.rebuildOutput !== undefined;
    const failure = attemptedRebuild
      ? 'Database engine: still cannot load after a rebuild'
      : 'Database engine: packaged binding cannot load on this Node/platform';
    process.stdout.write(`  ${c('31', '✗')}  ${failure}\n`);
    process.stdout.write(formatEngineFailureDetail(r, c));
    process.exitCode = 1;
    return; // A broken engine blocks the reconciler (it needs to read the index).
  }

  await runPluginReconcilePass(options);
  runStatePermissionPass();
}

/**
 * Third repair pass: re-harden the state-tree permissions (#218).
 *
 * doctor's permission check fails after a gateway restart when a runtime
 * recreates a lock file or a log dir under the default umask. The create-time
 * modes (state-permissions.mkdirSecure / SECURE_OPEN_MODE) stop new paths
 * landing loose, but a create-mode cannot retro-tighten a path that ALREADY
 * exists — so a fleet box that was recreated loose once needs an explicit
 * correction. `install`/`update` already run this; `repair` did not, which is
 * exactly the gap doctor's own "run repair to reconcile" advice fell into.
 * Now it does, so the fix doctor points at actually corrects what doctor fails.
 */
function runStatePermissionPass(): void {
  process.stdout.write(`\n  ${c('90', 'Checking state-tree permissions…')}\n`);
  try {
    // getConfigDir() (honours SHIELDCORTEX_CONFIG_DIR) — the SAME resolver
    // install/update pass to secureStatePermissions, so repair hardens exactly
    // the tree they do rather than a hardcoded-homedir subset.
    const findings = secureStatePermissions(getConfigDir());
    const corrected = findings.filter(f => f.fixed);
    const failed = findings.filter(f => !f.fixed);
    if (findings.length === 0) {
      process.stdout.write(`  ${c('32', '✓')}  Permissions: already owner-only\n`);
    } else {
      for (const f of corrected) {
        process.stdout.write(`  ${c('32', '✓')}  Tightened ${f.path} (${f.found} → ${f.required})\n`);
      }
      for (const f of failed) {
        process.stdout.write(`  ${c('31', '✗')}  Could not tighten ${f.path} (${f.found} → ${f.required})${f.error ? `: ${f.error}` : ''}\n`);
      }
      if (failed.length > 0) process.exitCode = 1;   // never report a false all-clear
    }
    process.stdout.write('\n');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stdout.write(`  ${c('90', `State-permission check skipped — ${msg}`)}\n\n`);
  }
}

/**
 * Second repair pass: reconcile the OpenClaw plugin install metadata and verify
 * honest state. Best-effort — a host without OpenClaw simply reports "not
 * detected" and returns cleanly.
 */
async function runPluginReconcilePass(options: RepairOptions): Promise<void> {
  process.stdout.write(`\n  ${c('90', 'Checking the OpenClaw realtime plugin (install metadata + honest load state)…')}\n`);
  try {
    const { reconcileOpenClawPluginState, formatReconcileReport } = await import('../setup/openclaw-reconcile.js');
    const result = await reconcileOpenClawPluginState({
      expectedVersion: pkg.version,
      // #577: parsed once in runRepair, not re-read from process.argv inside
      // the reconciler — repair's own parser has to be able to see this flag.
      grantConversationAccess: options.allowConversationAccess,
    });
    for (const line of formatReconcileReport(result)) {
      process.stdout.write(`  ${line}\n`);
    }
    process.stdout.write('\n');
    // Applied-but-failed is a hard error (never report a false all-clear).
    if (result.applied && !result.ok) process.exitCode = 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stdout.write(`  ${c('90', `OpenClaw plugin check skipped — ${msg}`)}\n\n`);
  }
}

/**
 * The detail block under a failed engine check: first error line, the build
 * tail and the recommended recovery. Every line is host-derived (install
 * directory, compiler output, error text), so each one goes through the
 * display sanitiser before it reaches the terminal (#788). Ordinary text is
 * unchanged.
 *
 * Kept below the repair passes: the #218 source-shape test reads runRepair up
 * to the next export and expects the permission pass inside that span.
 */
export function formatEngineFailureDetail(
  r: { error?: string; rebuildOutput?: string; remediation?: string },
  paint: (code: string, s: string) => string = c,
): string {
  let out = '';
  if (r.error) out += `     ${paint('90', sanitiseDisplayField(r.error.split('\n')[0]))}\n`;

  // Surface the REAL build error when a source-only repair was attempted.
  // Packaged-prebuild / Node-API failures deliberately perform no rebuild,
  // because a source build cannot override that prebuild in this release.
  const buildTail = (r.rebuildOutput ?? '').trim();
  if (buildTail) {
    const lines = buildTail.split('\n').slice(-12);
    out += `\n  ${paint('90', 'Build output (last lines):')}\n`;
    for (const line of lines) out += `     ${paint('90', sanitiseDisplayField(line))}\n`;
  }

  out += `\n  ${paint('1', 'Recommended recovery:')}\n`;
  for (const line of (r.remediation ?? '').split('\n')) {
    out += `     ${paint('33', sanitiseDisplayField(line))}\n`;
  }
  out += '\n';
  return out;
}

/**
 * First repair pass: when `<home>/.claude/settings.json` already carries a hook
 * ShieldCortex wrote, run the reconcile `setup claude` and `update` run
 * (settings-hooks.ts setupHooks), so the drift doctor reports (a missing
 * onFailure, a short timeout, a bare command path) heals here too. A home with
 * no such hook is not wired by repair; `shieldcortex setup` asks first. Only
 * that one home's settings file is read or written. Exported for its test.
 */
export async function runClaudeHookReconcilePass(home: string, options: { ownState?: boolean } = {}): Promise<void> {
  process.stdout.write(`  ${c('90', 'Checking the Claude Code hook entries…')}\n`);
  try {
    const { claudeSettingsTarget, reconcileWiredClaudeHooks } = await import('../setup/settings-hooks.js');
    const target = claudeSettingsTarget(home, options);
    const ran = reconcileWiredClaudeHooks(target);
    process.stdout.write(ran
      ? `  ${c('32', '✓')}  Claude Code hooks: reconciled in ${target.path}\n\n`
      : `  ${c('90', 'Claude Code hooks: not wired here (run `shieldcortex setup claude` to wire them)')}\n\n`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stdout.write(`  ${c('31', '✗')}  Claude Code hooks: could not reconcile — ${msg}\n\n`);
    process.exitCode = 1;
  }
}
