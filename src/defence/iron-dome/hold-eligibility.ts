/**
 * ShieldCortex — can this install HOLD a Claude Code call (#853 / #959)?
 *
 * Hold-time ruling (#853, issuecomment-7941794757): the longer PreToolUse
 * timeout a held call needs (`holdSeconds + 15`) is installed only where a
 * call can be held. Everywhere else the shipped 30 s stays. Setup, its
 * reconcile step and doctor all ask this one module, so none of them can
 * flag or rewrite what another one calls healthy.
 *
 * Read-only: nothing here writes, and the hook does not use it. The hook
 * proves its own budget on every call (held-action.ts).
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { getConfigDir, inspectConfigIntegrity } from '../../cloud/config.js';
import { normaliseHoldSeconds, requiredPreToolTimeoutSeconds } from './held-action.js';
import { resolveOpenClawBinaryLite } from './openclaw-approval-channel.js';
import { applyPolicyLock, applyStrictFailClosedPosture, readPolicyLock } from './policy-lock.js';

export type HoldIneligibleReason =
  | 'guard-off'
  | 'watch-only'
  /** `readinessGate`: runs as a shadow until ready, so enforce is not simply on. */
  | 'enforce-when-ready'
  /** No route, or only one that notifies (a webhook cannot carry an answer back to a held call). */
  | 'no-answer-route'
  /** `notify.openclaw` is on, but no `openclaw` binary is where the hook looks. */
  | 'openclaw-missing'
  /** Holds need the Claude Code command line from /proc. */
  | 'platform';

export type HoldEligibility =
  | { eligible: true; holdSeconds: number; timeoutSeconds: number }
  | { eligible: false; reason: HoldIneligibleReason };

function isBlock(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/**
 * The Action Guard block as the hook enforces it: integrity verdict, policy
 * lock, then the deprecated `interceptor.actionGuard` alias under the
 * top-level block. Throws when config.json exists but cannot be read.
 */
export function readEnforcedActionGuard(): Record<string, unknown> {
  const configPath = join(getConfigDir(), 'config.json');
  const parsed: unknown = existsSync(configPath) ? JSON.parse(readFileSync(configPath, 'utf-8')) : {};
  const onDisk = isBlock(parsed) ? parsed : {};
  const trusted = inspectConfigIntegrity().verdict === 'tampered' ? applyStrictFailClosedPosture(onDisk) : onDisk;
  const raw = applyPolicyLock(trusted, readPolicyLock({ audit: false, warn: false }));
  const alias = isBlock(raw.interceptor) && isBlock(raw.interceptor.actionGuard) ? raw.interceptor.actionGuard : {};
  return { ...alias, ...(isBlock(raw.actionGuard) ? raw.actionGuard : {}) };
}

export interface HoldEligibilityDeps {
  platform?: NodeJS.Platform;
  /** The `openclaw` binary the hook would use, or null. */
  openclawBin?: () => string | null;
}

/** Whether a guard block, as enforced, can hold a call; and the timeout that needs. */
export function holdEligibility(guard: Record<string, unknown>, deps: HoldEligibilityDeps = {}): HoldEligibility {
  if (guard.enabled !== true) return { eligible: false, reason: 'guard-off' };
  if (guard.enforce === false) return { eligible: false, reason: 'watch-only' };
  if (guard.readinessGate === true) return { eligible: false, reason: 'enforce-when-ready' };
  const notify = isBlock(guard.notify) ? guard.notify : {};
  if (notify.enabled !== true || notify.openclaw !== true) return { eligible: false, reason: 'no-answer-route' };
  if ((deps.openclawBin ?? resolveOpenClawBinaryLite)() === null) return { eligible: false, reason: 'openclaw-missing' };
  if ((deps.platform ?? process.platform) !== 'linux') return { eligible: false, reason: 'platform' };
  const holdSeconds = normaliseHoldSeconds(guard.holdSeconds);
  return { eligible: true, holdSeconds, timeoutSeconds: requiredPreToolTimeoutSeconds(holdSeconds) };
}

/**
 * The PreToolUse timeout this process's own install should carry: `standard`
 * unless it can hold a call. An unreadable config is not proof that it can.
 */
export function expectedPreToolTimeoutSeconds(standard: number, deps: HoldEligibilityDeps = {}): number {
  try {
    const hold = holdEligibility(readEnforcedActionGuard(), deps);
    return hold.eligible ? Math.max(standard, hold.timeoutSeconds) : standard;
  } catch {
    return standard;
  }
}
