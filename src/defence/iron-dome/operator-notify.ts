/**
 * ShieldCortex — channel-agnostic operator-notification transport (#143).
 *
 * Design: docs/design/2026-07-31-ai-approval-broker.md, acceptance criterion 1.
 *
 * The missing half of the approval broker. Everything else in this feature —
 * the decision core (approval-broker.ts), the judge (approval-judge.ts), the
 * one-shot store (action-approvals.ts, #118) — already existed. What did not
 * exist was a way to REACH the operator when the guard holds: 433 real stops
 * on the Jarvis box in July all dead-ended on the Claude Code hook path,
 * because it had no channel at all, only a hash printed somewhere nobody was
 * watching.
 *
 * This module is deliberately small and does exactly one thing: try a
 * sequence of channels (TUI if attended, then a configured channel) and
 * report which one — if any — successfully handed a human-readable
 * notification to a transport that can carry it to the operator.
 *
 * The one invariant every export here exists to protect:
 *
 *   **Delivering a notification is not consent.**
 *
 * `requestOperatorApproval` can never return an approval, a denial, or
 * anything that looks like one — its result type is `{ deliveredVia, attempts
 * }` and nothing else, by construction (see the adversarial tests in
 * __tests__/operator-notify.test.ts, which prove a channel cannot smuggle an
 * "approved" field through it). The human's actual answer always arrives
 * later, out of band, through `approveRequest` / `denyRequest` in
 * action-approvals.ts, keyed to the SAME hash this notification carries. This
 * module does not import that store at all — not "does not call it", does
 * not import it — so it is structurally incapable of granting anything, not
 * merely disciplined about not doing so.
 *
 * Consequences that follow from that one property:
 *   - A channel that throws, hangs past its deadline, or returns a malformed
 *     result is indistinguishable from one that was never configured: all of
 *     them fall through to the next channel, and ultimately to `null`.
 *   - `null` is not a failure state for this module — it is the honest
 *     answer whenever no channel is configured (issue #143 requirement 7:
 *     default off, nothing changes for an operator who has not opted in) or
 *     every configured channel failed. The caller's existing hash-in-terminal
 *     fallback (#118's `shieldcortex approve <hash>`) is NEVER removed and
 *     is not this module's concern — it is the floor beneath this module,
 *     not a rung of it.
 */

import { PHONE_TITLE_MAX, phoneCard, type PhoneCard } from './approval-card-phone.js';
import { fitReasons, withholdSecretCardLine, type ApprovalCardSummary } from './approval-card.js';

/**
 * What actually happened to the held call, from the operator's point of view.
 *
 * The distinction is not cosmetic. On a promptless box — `bypassPermissions`,
 * which is how every unattended agent and cron on this fleet runs — the hook
 * cannot raise a prompt, so the guard DENIES rather than leaving an
 * unanswerable ask (#139). Before this discriminator existed, both outcomes
 * were notified with the same "approval needed" wording, so the operator was
 * asked to approve something that had already been refused and handed back to
 * the agent seconds earlier. Measured cost of that on this fleet: 41 gated
 * actions hard-denied in one week with nobody told a job had died.
 *
 *   'approval_requested'      — the call is HELD, a human answer still decides it.
 *   'denied_no_prompt_surface' — the call is DEAD. Nothing is waiting on the
 *                                operator; this is an incident report, and the
 *                                only forward path is authorising a RETRY.
 *   'conversation_threat'      — the conversation firewall saw something on the
 *                                INPUT path (#225). There is no held tool call,
 *                                no approval hash, and nothing for the operator
 *                                to approve — see ConversationThreatNotification.
 */
export type OperatorNotificationEvent =
  | 'approval_requested'
  | 'denied_no_prompt_surface'
  | 'conversation_threat';

export type ActionGuardOutcomeEvent = 'action_guard_denial' | 'action_guard_warning';

/** What the judge (approval-judge.ts) found, carried for display only. This
 *  module never re-derives a decision from it — see the module doc above. */
export interface NotificationJudgeSummary {
  assessment: string;
  confidence: number;
  inContext: boolean;
  injectionSuspected: boolean;
  rationale?: string;
}

/**
 * The full notification content. Every field the operator needs to resist
 * social engineering is here: the exact command, what tripped, the tier, the
 * judge's own read if one ran, and a fallback hint bound to the SAME hash a
 * reply must act on (design doc requirement: "readable enough that you can't
 * be tricked into tapping yes on something you didn't initiate").
 */
export interface OperatorNotification {
  /** Which of the two outcomes this is. Required, because a notification whose
   *  wording does not match what happened is worse than none: the operator
   *  learns that these messages are approximately true and stops reading them.
   *  Every pre-existing construction site supplies 'approval_requested', which
   *  is exactly what they all meant before the discriminator existed.
   *
   *  'conversation_threat' is deliberately NOT assignable here: that event has
   *  no hash, tool or command, so it gets its own type
   *  (`ConversationThreatNotification`) rather than this one with holes in it.
   *  Excluding it also makes the two a real discriminated union. */
  event: Exclude<OperatorNotificationEvent, 'conversation_threat'>;
  /** The hash the request is filed under in action-approvals.ts. The one thing every
   *  reply — tap, webhook, or terminal — must be bound to. */
  hash: string;
  shortHash: string;
  /** #509 R4-2: the delivered attempt this notification is. A reply binds to
   *  it: `shieldcortex approve <hash> --attempt <id>` (and the card waiter)
   *  grant nothing once a newer attempt for the same command replaced it.
   *  Absent on a caller that predates attempt ids — then the printed commands
   *  are the #118 hash-only form. */
  attemptId?: string;
  tool: string;
  /** The exact command/target the guard flagged — never a paraphrase. */
  command: string;
  /** Signals from the guard verdict — "what tripped". */
  signals: string[];
  /** Rule names the guard found and keeps on its record only. Shown behind
   *  `signals` (`foundNames`); absent when there are none. */
  extraSignals?: string[];
  /** Guard tier (dangerous/sensitive/...). Catastrophic never reaches here —
   *  it hard-blocks before any approval flow exists (approval-broker.ts). */
  severity: string;
  reason: string;
  /** The broker's judge verdict, when the broker ran one. Null means no
   *  judge ran — rendered explicitly, never silently omitted, so "no AI
   *  looked at this" is as visible as a verdict would be. */
  judge: NotificationJudgeSummary | null;
  /** WHY no prompt could be raised, verbatim from the hook's
   *  `noPromptSurfaceReason` (e.g. `bypassPermissions mode shows no prompt`).
   *  Only set on 'denied_no_prompt_surface' — on the approval path there is
   *  nothing to explain, the ask went out. */
  deniedReason?: string;
  /** Which job this was. An alert that says "something was blocked somewhere"
   *  is unactionable: the operator's next move is always to go look at the job
   *  that died, and these two fields are the only handle on it this hook has
   *  (`session_id` / `cwd` off the harness payload). Carried on both events —
   *  useful on an ask, load-bearing on a denial. */
  sessionId?: string;
  cwd?: string;
  /** The `shieldcortex approve <hash>` / `shieldcortex deny <hash>` text for a
   *  LIVE hold (#118). On DNP this is `shieldcortex approve --denial <id>` —
   *  bare `approve` cannot spend a fingerprint. */
  fallbackHint: string;
  /** #310 action id when this notification is a headless denial. */
  actionId?: string;
  /** #648 — the plain-English summary an approval CARD shows (what, why, who).
   *  Only on 'approval_requested'. Read by the card channel
   *  (openclaw-approval-channel.ts), where every target in it has been
   *  through the credential redactor on the box, and, since #815 A, laid out
   *  by the webhook channel as its versioned `card` block: there the hook
   *  hands a fixed-template card that never names the target, and the
   *  webhook sends only fixed template lines whatever it is handed. The
   *  values-free `command` surface and `denials.jsonl` are unchanged. */
  card?: ApprovalCardSummary;
}

/**
 * What the conversation firewall did about what it saw (#225).
 *
 *   'blocked'     — posture `enforce` and a dirty verdict: the run did NOT go
 *                   to the model.
 *   'observed'    — a dirty verdict under posture `observe`: the run PROCEEDED.
 *                   Saying "blocked" here would be the same lie #143's event
 *                   discriminator exists to prevent.
 *   'unavailable' — the scanner could not be run at all. The turn proceeded
 *                   UNSCANNED, which is neither clean nor protected and must
 *                   never be rendered as either.
 */
export type ConversationThreatOutcome = 'blocked' | 'observed' | 'unavailable';

/**
 * A conversation-firewall detection, on its way to a human (#225).
 *
 * Deliberately NOT an `OperatorNotification`. There is no held call behind it,
 * so there is no `hash`, no `tool`, no `command` and no approve/deny pair — and
 * because those fields do not exist on this type, no channel can render an
 * Approve button bound to `undefined`, which is exactly what the first cut of
 * this feature did by casting an ad-hoc `{kind, ...}` object through
 * `NotifyChannel.send`. A notification the operator can tap and change nothing
 * is how they learn to ignore the ones that matter.
 *
 * What it carries is bounded and derived: a risk SUMMARY from the scanner, the
 * posture, the outcome, and enough identity to find the session. It never
 * carries the prompt — the input that tripped a prompt-injection detector is
 * hostile text by assumption, and forwarding it onto a chat surface would
 * relay the attack to the operator's phone.
 */
export interface ConversationThreatNotification {
  event: 'conversation_threat';
  outcome: ConversationThreatOutcome;
  /** The configured posture at the moment of the decision (off/observe/enforce). */
  posture: string;
  /** Scanner verdict summary, e.g. `HIGH (2 detections)`. Never prompt text. */
  summary: string;
  /** One-line operator-facing explanation, built by the caller. */
  reason: string;
  /** Which conversation, so the operator can go and look. */
  sessionId?: string;
  /** Model the run would have gone to, when the host names it. */
  model?: string;
  /** Which box. A fleet alert with no host is unactionable. */
  host?: string;
  detectedAt: string;
}

/**
 * A terminal Action Guard outcome alert (#242/#243).
 *
 * This is deliberately NOT an `OperatorNotification`: there is no pending
 * approval handle, no hash that can authorise the already-refused call, and the
 * command surface is redacted/allowlisted by the caller before construction.
 * Denied commands are enriched for secret/data-egress content by construction;
 * forwarding them verbatim would turn the alert channel into a leak path.
 */
export interface ActionGuardOutcomeNotification {
  event: ActionGuardOutcomeEvent;
  outcome: string;
  tool: string;
  /** Redacted/allowlisted description only — never the raw command body. */
  surface: string;
  signals: string[];
  severity: string;
  reason: string;
  /** Action-scoped correlation (#284); legacy session-scoped sc- still accepted. */
  correlationId?: string;
  actionId?: string;
  sessionId?: string;
  origin?: string;
  detectedAt: string;
  /** #815 A — the plain-English what/why/who for the operator's chat. Only
   *  on `action_guard_denial`: the fixed-template card built on the box by
   *  approval-card.ts (`buildTemplateApprovalCard`), which never names the
   *  target, bounded again here (`boundedCard`). The webhook payload carries
   *  it as a versioned `card` block of fixed template lines; `denials.jsonl`
   *  never does — the hook hands it to this builder only, never to the
   *  forensic row. */
  card?: ApprovalCardSummary;
}

/** Every shape a channel can be handed. */
export interface MaintenanceFailNotification {
  event: 'maintenance_fail';
  checks: Array<{ label: string; status: 'fail'; message: string }>;
}

/** Only doctor's already-rendered check names and messages; never memory rows. */
export function buildMaintenanceFailNotification(checks: MaintenanceFailNotification['checks']): MaintenanceFailNotification {
  return { event: 'maintenance_fail', checks: checks.map(({ label, message }) => ({ label, status: 'fail', message })) };
}

/**
 * A changed or suspicious MCP tool description (#915). Plain and values-free:
 * it names the server and tool(s) and a short fixed reason, never the
 * description text (which may be the injected instructions). There is no hash,
 * no held call and nothing to approve, so no Approve/Deny affordance exists.
 */
export interface McpToolChangeNotification {
  event: 'mcp_tool_change';
  kind: 'changed' | 'suspicious';
  server: string;
  tools: string[];
  /** Total affected tools; may exceed `tools.length` when the list is capped. */
  toolCount: number;
  /** Fixed-vocabulary reason, only for kind 'suspicious'. */
  reason?: string;
}

const MCP_NAME_MAX = 64;
const MCP_TOOLS_SHOWN = 3;
/** Tool and server names are server-controlled: keep a safe charset and length. */
function safeMcpName(raw: unknown): string {
  const cleaned = String(raw ?? '').replace(/[^A-Za-z0-9_.:\/@ -]/g, '?').trim();
  return (cleaned || 'unknown').slice(0, MCP_NAME_MAX);
}

export function buildMcpToolChangeNotification(input: {
  kind: 'changed' | 'suspicious';
  server: string;
  tools: string[];
  reason?: string;
}): McpToolChangeNotification {
  const n: McpToolChangeNotification = {
    event: 'mcp_tool_change',
    kind: input.kind === 'suspicious' ? 'suspicious' : 'changed',
    server: safeMcpName(input.server),
    tools: input.tools.slice(0, MCP_TOOLS_SHOWN).map(safeMcpName),
    toolCount: input.tools.length,
  };
  if (n.kind === 'suspicious' && input.reason) n.reason = input.reason.replace(/[^A-Za-z0-9 ,;.-]/g, '').slice(0, 80);
  return n;
}

export function formatMcpToolChangeNotification(n: McpToolChangeNotification): string {
  const extra = n.toolCount - n.tools.length;
  const names = n.tools.join(', ') + (extra > 0 ? ` and ${extra} more` : '');
  const subject = n.toolCount === 1 ? `the tool ${names}` : `the tools ${names}`;
  return n.kind === 'changed'
    ? `ShieldCortex: ${subject} on ${n.server} changed ${n.toolCount === 1 ? 'its' : 'their'} description since you last used ${n.toolCount === 1 ? 'it' : 'them'}.`
    : `ShieldCortex: ${subject} on ${n.server} looks suspicious${n.reason ? `: ${n.reason}` : ''}.`;
}

/**
 * An unexpected change to an agent or editor config file (#916). Plain and
 * values-free: the file, the kind of change and a sanitised entry name, never
 * the command or value (which may be the injected payload). No hash, no held
 * call, nothing to approve, so no Approve/Deny affordance.
 */
export interface AgentConfigChangeNotification {
  event: 'agent_config_change';
  file: string;
  changes: Array<{ label: string; name: string }>;
  changeCount: number;
  /** `high`: a traffic/credential redirect, sandbox or trust weakening, or a planted instruction file. */
  severity?: 'high';
  /** #889: report-only package check of a newly added MCP server that launches a package. */
  packageChecks?: Array<{ name: string; malicious: boolean; reasons: string[] }>;
  /** #889: the package-check follow-up to a change notice already sent for this file, not a second change. */
  packageCheckFollowUp?: true;
}

export function buildAgentConfigChangeNotification(input: { file: string; changes: Array<{ label: string; name: string }>; changeCount: number; severity?: string; packageChecks?: Array<{ name: string; malicious: boolean; reasons: string[] }>; packageCheckFollowUp?: boolean }): AgentConfigChangeNotification {
  const safe = (raw: unknown, max: number): string => (String(raw ?? '').replace(/[^A-Za-z0-9_.:\/@ ~-]/g, '?').trim() || 'unknown').slice(0, max);
  return {
    event: 'agent_config_change',
    file: safe(input.file, 120),
    changes: input.changes.slice(0, 3).map((c) => ({ label: safe(c.label, 40), name: safe(c.name, 64) })),
    changeCount: Math.max(input.changeCount, input.changes.length),
    ...(input.severity === 'high' ? { severity: 'high' as const } : {}),
    ...(input.packageChecks && input.packageChecks.length > 0
      ? { packageChecks: input.packageChecks.slice(0, 3).map((p) => ({ name: safe(p.name, 64), malicious: p.malicious === true, reasons: p.reasons.slice(0, 3).map((r) => safe(r, 110)) })) }
      : {}),
    ...(input.packageCheckFollowUp === true ? { packageCheckFollowUp: true as const } : {}),
  };
}

export function formatAgentConfigChangeNotification(n: AgentConfigChangeNotification): string {
  const shown = n.changes.map((c) => `${c.label} (${c.name})`).join(', ');
  const extra = n.changeCount - n.changes.length;
  const pkg = (n.packageChecks ?? []).map((p) => `${p.malicious ? 'KNOWN MALICIOUS PACKAGE' : 'Package check'} for MCP server ${p.name}: ${p.reasons.join('; ')}.`).join(' ');
  const tail = pkg ? ` ${pkg}` : '';
  if (n.packageCheckFollowUp) {
    // Sent after the change notice it follows (#889): name that notice, never re-announce the change.
    const malicious = n.packageChecks?.some((p) => p.malicious) === true;
    return `ShieldCortex${malicious ? ' HIGH SEVERITY' : ''}: package check, follow-up to the ${n.file} change notice (${shown}${extra > 0 ? ` and ${extra} more` : ''}).${tail}${malicious ? ' Remove that MCP server before starting an agent.' : ''}`;
  }
  if (n.packageChecks?.some((p) => p.malicious)) {
    return `ShieldCortex HIGH SEVERITY: ${n.file} changed outside ShieldCortex: ${shown}${extra > 0 ? ` and ${extra} more` : ''}.${tail} Remove that MCP server before starting an agent.`;
  }
  if (n.severity === 'high') {
    return `ShieldCortex HIGH SEVERITY: ${n.file} changed outside ShieldCortex: ${shown}${extra > 0 ? ` and ${extra} more` : ''}. This can redirect your agent's traffic or credentials, weaken its sandbox, or plant instructions it will obey. If you did not make this change, review the file before starting an agent.${tail}`;
  }
  return `ShieldCortex: ${n.file} changed outside ShieldCortex: ${shown}${extra > 0 ? ` and ${extra} more` : ''}. If you did not make this change, review the file.${tail}`;
}

export type AnyOperatorNotification = OperatorNotification | ConversationThreatNotification | ActionGuardOutcomeNotification | MaintenanceFailNotification | McpToolChangeNotification | AgentConfigChangeNotification;

export function isActionGuardOutcomeNotification(
  n: AnyOperatorNotification,
): n is ActionGuardOutcomeNotification {
  return n.event === 'action_guard_denial' || n.event === 'action_guard_warning';
}

export function isConversationThreatNotification(
  n: AnyOperatorNotification,
): n is ConversationThreatNotification {
  return (n as { event?: unknown })?.event === 'conversation_threat';
}

export type ChannelSendResult =
  | { delivered: true }
  | { delivered: false; reason: string };

/**
 * A channel is anything that can hand a notification to a human and report
 * whether the HANDOFF succeeded — never anything that reports the human's
 * decision. Structurally typed and narrow on purpose (mirrors
 * `ModelInvoker` in approval-judge.ts and `BrokerInvokerContext` in
 * broker-invoker.ts): a narrow seam is one a fake can honestly satisfy in
 * tests, and one a real transport (a TUI, a webhook, an OpenClaw gateway
 * message call) can implement without dragging its client library into the
 * guard core. See webhook-notify-channel.ts and
 * plugins/openclaw/gateway-notify-channel.ts for concrete implementations —
 * NOTHING channel-specific (no Telegram client, no fetch call) lives here.
 */
export interface NotifyChannel {
  name: string;
  send(notification: AnyOperatorNotification, opts: { timeoutMs: number }): Promise<ChannelSendResult>;
}

export interface RequestOperatorApprovalInput {
  hash: string;
  /** #509 R4-2 — see `OperatorNotification.attemptId`. */
  attemptId?: string;
  tool: string;
  command: string;
  signals: string[];
  /** See `OperatorNotification.extraSignals`. */
  extraSignals?: string[];
  severity: string;
  reason: string;
  judge?: NotificationJudgeSummary | null;
  /** Defaults to 'approval_requested' — so a caller written before the
   *  discriminator existed keeps producing byte-identical notifications.
   *  A conversation-firewall alert is not requested through here: it has no
   *  hash to bind a reply to. Use `buildConversationThreatNotification` +
   *  `deliverOperatorNotification`. */
  event?: Exclude<OperatorNotificationEvent, 'conversation_threat'>;
  /** Only meaningful with event: 'denied_no_prompt_surface'; ignored otherwise
   *  rather than rendered, so a caller cannot accidentally tell the operator an
   *  action was blocked when it is merely held. */
  deniedReason?: string;
  sessionId?: string;
  cwd?: string;
  /** #310 fingerprint id. On DNP this is the spendable `--denial` target.
   *  Live holds still use `shieldcortex approve <hash>`. */
  actionId?: string;
  /** #648 — see `OperatorNotification.card`. Ignored on a denial. */
  card?: ApprovalCardSummary;
}

export interface RequestOperatorApprovalDeps {
  /** Tried FIRST, and only when `attended` is true. In practice this tier is
   *  usually satisfied by the host's own synchronous UI (Claude Code's ask
   *  dialog, OpenClaw's `context.requireApproval` card) rather than a channel
   *  built against this interface — so callers on those surfaces typically
   *  leave this unset and rely on their own existing prompt, using this
   *  module only for the tiers below it. It exists so a surface WITHOUT one
   *  of those (a bespoke TUI) has somewhere to plug in. */
  tui?: NotifyChannel;
  attended?: boolean;
  /** The configured channel — webhook, gateway message call, whatever the
   *  operator set up. Absent means "not opted in" (#143 requirement 7:
   *  default off) and this tier is skipped entirely, not attempted-and-failed. */
  channel?: NotifyChannel;
  /** Per-channel delivery deadline. A hanging transport must not hang the
   *  guard — same instinct as cli-invoker.ts's hard kill deadline. */
  timeoutMs?: number;
  /** Test/observability seam — fired after each attempt, success or failure. */
  onAttempt?: (channel: string, result: ChannelSendResult) => void;
}

export interface RequestOperatorApprovalResult {
  /** Which channel delivered, or null if none did (including "none configured").
   *  This is the ONLY outcome field. There is deliberately no field here that
   *  could be mistaken for, or repurposed into, an approval — see module doc. */
  deliveredVia: string | null;
  attempts: Array<{ channel: string; result: ChannelSendResult }>;
}

const DEFAULT_TIMEOUT_MS = 10_000;
/** A notification is a short alert, not a document. Bounding the rendered
 *  command keeps a single pathological tool call from producing a
 *  multi-megabyte push notification or webhook payload. */
const MAX_COMMAND_CHARS = 2_000;
/** Session id, cwd and the denial reason all arrive from the harness's own
 *  JSON payload, which this module does not control. Same instinct as
 *  MAX_COMMAND_CHARS: bound anything that crosses in from outside before it
 *  becomes a push notification. */
const MAX_CONTEXT_CHARS = 500;

function truncate(text: string, max: number): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max)}… [truncated ${text.length - max} chars]`;
}

/** A bounded, non-empty string, or undefined — a field we cannot render
 *  honestly is omitted rather than shown as "undefined". */
function optionalText(v: unknown): string | undefined {
  if (typeof v !== 'string') return undefined;
  const trimmed = v.trim();
  if (!trimmed) return undefined;
  return truncate(trimmed, MAX_CONTEXT_CHARS);
}

/** #648: the card summary crosses from the hook process as plain data — keep
 *  it to three bounded single-line strings or drop it entirely.
 *  #815 A review B2: each line meets the credential gate AS RECEIVED, before
 *  whitespace is folded or the line is cut at 300 — folding split a key
 *  across a line break into two halves no recogniser knows, and the cut left
 *  the head of a key at the end of the line. A line that trips the gate is
 *  withheld whole (`withholdSecretCardLine`); every channel then sees the
 *  same withheld line. */
function boundedCard(card: unknown): ApprovalCardSummary | undefined {
  if (!card || typeof card !== 'object') return undefined;
  const c = card as Record<string, unknown>;
  const line = (v: unknown) => (typeof v === 'string' && v.trim()
    ? truncate(withholdSecretCardLine(v).replace(/\s+/g, ' ').trim(), 300)
    : undefined);
  const action = line(c.action);
  // Whole reasons, and `…` as one of its own for those without room.
  const all = typeof c.reason === 'string' ? withholdSecretCardLine(c.reason).replace(/\s+/g, ' ').trim() : '';
  const reason = all.length > 300 ? fitReasons(all, 300) : all;
  const who = line(c.who);
  if (!action || !reason || !who) return undefined;
  const phone = boundedPhoneCard(c.phone);
  return { action, reason, who, ...(phone ? { phone } : {}) };
}

/** The phone card by the same rule, each line on its own. A part that is not
 *  what the builder makes drops it, and the three lines are shown instead. */
function boundedPhoneCard(phone: unknown): PhoneCard | undefined {
  if (!phone || typeof phone !== 'object') return undefined;
  const p = phone as Record<string, unknown>;
  const line = (v: unknown, max: number) => (typeof v === 'string' ? truncate(withholdSecretCardLine(v).replace(/\s+/g, ' ').trim(), max) : '');
  const lines = (v: unknown, count: number, max: number) => (Array.isArray(v) ? v.slice(0, count).map((l) => line(l, max)) : []);
  const title = line(p.title, PHONE_TITLE_MAX);
  const findings = lines(p.findings, 200, 90);
  const worst = lines(p.worst, 2, 40);
  if (!title || findings.length === 0 || worst.length === 0 || ![...findings, ...worst].every(Boolean)) return undefined;
  return phoneCard(title, findings, worst, line(p.place, 90), p.keep === 1 || p.keep === 2 || p.keep === 3 ? p.keep : undefined);
}

/** Build the notification content once, so every channel in the resolution
 *  order sees byte-identical fields — no channel gets a "friendlier" or
 *  differently-scoped version of what tripped. */
function buildNotification(input: RequestOperatorApprovalInput): OperatorNotification {
  const shortHash = input.hash.slice(0, 12);
  const denied = input.event === 'denied_no_prompt_surface';
  const actionId = optionalText(input.actionId);
  const denialTarget = actionId ?? '<actionId>';
  const attemptId = typeof input.attemptId === 'string' && /^[0-9a-f]{8,64}$/i.test(input.attemptId) ? input.attemptId : undefined;
  const attemptArg = attemptId ? ` --attempt ${attemptId}` : '';
  const notification: OperatorNotification = {
    event: denied ? 'denied_no_prompt_surface' : 'approval_requested',
    hash: input.hash,
    shortHash,
    tool: input.tool,
    command: truncate(input.command, MAX_COMMAND_CHARS),
    signals: [...input.signals],
    severity: input.severity,
    reason: input.reason,
    judge: input.judge ?? null,
    // Live hold: #118 hash. DNP: spendable fingerprint, never bare approve.
    fallbackHint: denied
      ? `shieldcortex approve --denial ${denialTarget}   (authorises a RETRY — the blocked call is already gone)`
      : `shieldcortex approve ${shortHash}${attemptArg}   |   shieldcortex deny ${shortHash}${attemptArg}`,
  };
  if (Array.isArray(input.extraSignals) && input.extraSignals.length > 0) notification.extraSignals = [...input.extraSignals];
  if (!denied && attemptId) notification.attemptId = attemptId;
  if (!denied) {
    const card = boundedCard(input.card);
    if (card) notification.card = card;
  }
  if (denied && actionId) notification.actionId = actionId;
  if (denied) {
    const deniedReason = optionalText(input.deniedReason);
    if (deniedReason) notification.deniedReason = deniedReason;
  }
  const sessionId = optionalText(input.sessionId);
  if (sessionId) notification.sessionId = sessionId;
  const cwd = optionalText(input.cwd);
  if (cwd) notification.cwd = cwd;
  return notification;
}

/** The bounded fields a caller may supply for a conversation-firewall alert.
 *  Everything here is truncated and type-checked before it becomes a payload:
 *  the caller is the OpenClaw plugin, running inside a gateway whose input is
 *  by definition untrusted on this path. */
export interface ConversationThreatInput {
  outcome: ConversationThreatOutcome;
  posture: string;
  summary: string;
  reason: string;
  sessionId?: string;
  model?: string;
  host?: string;
  /** ISO timestamp; supplied by the caller so a test can pin it. */
  detectedAt: string;
}

export interface ActionGuardOutcomeInput {
  event: ActionGuardOutcomeEvent;
  outcome: string;
  tool: string;
  surface: string;
  signals: string[];
  severity: string;
  reason: string;
  /** Stable non-secret correlation key — action-scoped act-… (#284); legacy sc- accepted. */
  correlationId?: string;
  /** #284 Face 3 — action-scoped id (same value as correlationId going forward). */
  actionId?: string;
  /** #284 Face 3 — session key when known (sc-…), separate from action id. */
  sessionId?: string;
  /** #284 Face 2 — which plane produced the denial. */
  origin?: string;
  /** ISO timestamp; supplied by the caller so a test can pin it. */
  detectedAt: string;
  /** #815 A — see `ActionGuardOutcomeNotification.card`. Ignored on a warning. */
  card?: ApprovalCardSummary;
}

const SAFE_ACTION_GUARD_TOOLS = new Set([
  'Bash', 'Edit', 'MultiEdit', 'Write', 'Read', 'Glob', 'Grep', 'LS', 'Task',
  'TodoWrite', 'WebFetch', 'WebSearch', 'NotebookEdit', 'Workflow',
  // #436: keep parity with the hook's SAFE_TOOL_NAMES — the native
  // background-shell control plane must be nameable on a notify/denial row.
  'BashOutput', 'KillShell', 'KillBash', 'TaskOutput', 'TaskStop',
]);
const SAFE_ACTION_GUARD_SIGNALS = new Set([
  'secret-egress', 'approval-required', 'fallback-scan', 'privilege-escalation',
  'filesystem-destructive', 'destructive-filesystem', 'dangerous-shell',
  'command-exec', 'network-egress', 'credential-access', 'data-exfiltration',
  'untrusted-script', 'reviewed-script', 'shell-injection', 'persistence-risk',
  // #284 Face 1 — keep real guard signals on operator-notify / denial rows.
  'install-package', 'git-force-push', 'local-package-install', 'move-or-copy', 'file-delete', 'service-restart', 'exec-like',
  'recursive-force-delete', 'delete-root-or-home', 'fork-bomb', 'format-filesystem',
  'raw-disk-write', 'redirect-to-block-device', 'disk-partition-tool',
  'pipe-download-to-shell', 'pipe-download-stdin-exec', 'pipe-download-module-exec',
  'recursive-perms-on-root', 'shred-device', 'git-delete-branch',
  'stop-process-or-service', 'modify-network-firewall', 'install-package-global',
  'modify-scheduler', 'truncate-to-zero', 'wipe-history-or-logs', 'destroy-data-or-infra', 'reverse-shell',
  'memory-directive',
  'touch-sensitive-path', 'touch-approval-store', 'touch-decisions-ledger', 'modify-shell-startup',
  'dd-overwrite', 'recursive-perms-system-dir', 'registry-code-exec',
  'decode-pipe-to-shell', 'change-permissions', 'git-mutate',
  'recursive-find-delete', 'external-egress', 'env-credential-egress', 'oversized-command',
  'opaque-script-invocation', 'opaque-script', 'opaque-command-substitution', 'secret-egress-fold',
  'script-check-time-limit',
  'force-push', 'force-push-invocation',
  // #436: parity with the hook's SAFE_SIGNALS. Guard reason codes, not
  // operator data — redacting them left the row with nothing to act on.
  'invalid-tool-input', 'unknown-keys', 'not-object', 'nested-invalid',
  'type-coercion', 'missing-handle', 'write-content-catastrophic',
  'write-content-dangerous', 'delete-critical-path', 'session-lease',
  // #509: the enforce-when-ready gate demoting itself to shadow mode, and
  // (r5) promoting itself to enforcing — both announced when they happen.
  // r8: a surface starting its record, watching first.
  'readiness-demoted', 'readiness-promoted', 'readiness-started',
  // #874: parity with the hook — the other two self-protection floor signals.
  'touch-guard-config', 'disable-action-guard',
  // #889: the pre-install package check's own reason codes (no operator data).
  'package-vetting', 'known-malicious-package',
]);
const SAFE_ACTION_GUARD_OUTCOMES = new Set([
  'auto_denied', 'denied_no_prompt_surface', 'failure_denied', 'warned', 'failure_allowed',
  'readiness_demoted', 'readiness_promoted', 'readiness_started',
  // #673: the session-end report of recorded approval timeouts. Report only —
  // it has its own reason below, never the advisory-warning copy.
  'approval_expiry_digest',
]);
const SAFE_ACTION_GUARD_SEVERITIES = new Set(['critical', 'dangerous', 'high', 'medium', 'low', 'benign', 'unknown']);

function safeActionGuardTool(v: unknown): string {
  return SAFE_ACTION_GUARD_TOOLS.has(String(v ?? '')) ? String(v) : 'tool';
}

function safeActionGuardOutcome(v: unknown): string {
  const outcome = String(v ?? '');
  return SAFE_ACTION_GUARD_OUTCOMES.has(outcome) ? outcome : 'guard_outcome';
}

function safeActionGuardSeverity(v: unknown, event: ActionGuardOutcomeEvent): string {
  const severity = String(v ?? '');
  if (SAFE_ACTION_GUARD_SEVERITIES.has(severity)) return severity;
  return event === 'action_guard_denial' ? 'high' : 'medium';
}

function safeActionGuardSignals(signals: unknown): string[] {
  if (!Array.isArray(signals)) return [];
  const out: string[] = [];
  let redacted = false;
  for (const raw of signals) {
    const signal = String(raw ?? '').trim();
    if (SAFE_ACTION_GUARD_SIGNALS.has(signal)) out.push(signal);
    else if (signal) redacted = true;
  }
  if (redacted) out.push('redacted-signal');
  return out.filter((signal, index) => out.indexOf(signal) === index).slice(0, 25);
}

/**
 * #673 — the closed-set projection the outcome notification already applies,
 * exported so the expiry digest renders the SAME membership decisions rather
 * than a second vocabulary. An unknown tool is `tool`, an unknown signal is
 * `redacted-signal`, severity comes from its closed set.
 */
export function projectActionGuardFields(input: {
  tool?: unknown;
  signals?: unknown;
  severity?: unknown;
  event?: ActionGuardOutcomeEvent;
}): { tool: string; signals: string[]; severity: string } {
  return {
    tool: safeActionGuardTool(input.tool),
    signals: safeActionGuardSignals(input.signals),
    severity: safeActionGuardSeverity(input.severity, input.event === 'action_guard_denial' ? 'action_guard_denial' : 'action_guard_warning'),
  };
}

export const APPROVAL_EXPIRY_DIGEST_REASON =
  'Approval timeouts recorded in one OpenClaw session; report only; nothing was approved.';

function safeActionGuardReason(event: ActionGuardOutcomeEvent, outcome: string): string {
  if (outcome === 'approval_expiry_digest') return APPROVAL_EXPIRY_DIGEST_REASON;
  if (event === 'action_guard_warning') {
    if (outcome === 'readiness_demoted') {
      return 'Action Guard (enforce when ready) was DEMOTED to shadow mode: dangerous tool calls are now logged but NOT stopped, because this install no longer meets its readiness conditions. Run `shieldcortex guard readiness` for details.';
    }
    if (outcome === 'readiness_started') {
      return 'Action Guard (enforce when ready) on this surface now WATCHES FIRST: it had no readiness record (the posture was chosen before this surface implemented the gate, when it enforced from the start). Dangerous tool calls here are now logged, not stopped, until it meets its own readiness conditions; the catastrophic floors still enforce. Run `shieldcortex guard readiness`.';
    }
    if (outcome === 'readiness_promoted') {
      return 'Action Guard (enforce when ready) was PROMOTED to enforcing: dangerous tool calls now need approval. If you did not expect this, run `shieldcortex doctor` — a promotion you were not told about means the readiness journal was written by something other than the hook.';
    }
    return outcome === 'failure_allowed'
      ? 'Action Guard was unavailable or advisory-only and the tool call was not blocked; inspect local audit for details.'
      : 'Action Guard warning in advisory mode; inspect local audit for details.';
  }
  if (outcome === 'denied_no_prompt_surface') {
    return 'Action Guard required approval but this session has no prompt surface; the tool call was denied.';
  }
  if (outcome === 'failure_denied') {
    return 'Action Guard was unavailable and fallback policy denied the tool call; inspect local audit for details.';
  }
  return 'Action Guard denied the tool call; inspect local audit for details.';
}

function safeActionGuardCorrelationId(v: unknown): string | undefined {
  const text = String(v ?? '').trim();
  // #284: correlationId is action-scoped (act-…) going forward; keep sc- for legacy.
  return /^(?:act|sc)-[a-f0-9]{16}$/.test(text) ? text : undefined;
}

function safeDetectedAt(v: unknown): string {
  const text = String(v ?? '').trim();
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(text)
    ? text
    : '1970-01-01T00:00:00.000Z';
}

/** #369 — a values-free action surface for outcome alerts. The caller's
 *  surface is already redacted (`Tool: [redacted...] fields=file_path`), but
 *  this builder used to throw even that away and pin the literal string
 *  `redacted action surface`, which rendered as `Command: (empty)` on the
 *  operator's phone. Keep it: strip anything that looks like a value (quotes,
 *  slashes-with-content beyond a bounded length), keep tool + field names. */
const SAFE_SURFACE_RE =
  /^[A-Za-z][A-Za-z0-9_.-]{0,63}: \[redacted[^\][]{0,120}\](?: fields=[a-z_][a-z0-9_,]{0,120}| no command field)?$/;

function safeActionGuardSurface(raw: unknown): string {
  if (typeof raw !== 'string') return 'redacted action surface';
  const trimmed = raw.trim();
  // ALLOWLIST, not blocklist: only the hook's own redacted-surface shape
  // (`Tool: [redacted …] fields=a,b` / `… no command field`) passes. URLs,
  // quoting, paths, free text — anything else — flattens to the placeholder,
  // so this can never become a smuggling path for command text or secrets.
  if (!SAFE_SURFACE_RE.test(trimmed)) return 'redacted action surface';
  return truncate(trimmed, 200);
}

export function buildActionGuardOutcomeNotification(
  input: ActionGuardOutcomeInput,
): ActionGuardOutcomeNotification {
  const event: ActionGuardOutcomeEvent = input.event === 'action_guard_warning' ? 'action_guard_warning' : 'action_guard_denial';
  const outcome = safeActionGuardOutcome(input.outcome);
  const n: ActionGuardOutcomeNotification = {
    event,
    outcome,
    tool: safeActionGuardTool(input.tool),
    surface: safeActionGuardSurface((input as { surface?: unknown }).surface),
    signals: safeActionGuardSignals(input.signals),
    severity: safeActionGuardSeverity(input.severity, event),
    reason: safeActionGuardReason(event, outcome),
    detectedAt: safeDetectedAt(input.detectedAt),
  };
  const correlationId = safeActionGuardCorrelationId(input.correlationId)
    ?? safeActionGuardCorrelationId(input.actionId);
  if (correlationId) n.correlationId = correlationId;
  const actionId = safeActionGuardCorrelationId(input.actionId) ?? correlationId;
  if (actionId) n.actionId = actionId;
  const sessionRaw = String(input.sessionId ?? '').trim();
  if (/^sc-[a-f0-9]{16}$/.test(sessionRaw)) n.sessionId = sessionRaw;
  const origin = String(input.origin ?? '').trim();
  if (origin === 'claude-code-hook' || origin === 'openclaw-interceptor') {
    n.origin = origin;
  }
  // #815 A: a denial may carry the readable card; an advisory warning never
  // does (nothing was stopped, so there is nothing to approve or explain).
  if (event === 'action_guard_denial') {
    const card = boundedCard((input as { card?: unknown }).card);
    if (card) n.card = card;
  }
  return n;
}

/**
 * Build a conversation-threat notification (#225). The single construction
 * point, mirroring `buildNotification` for the approval path: every channel
 * then sees byte-identical, bounded fields, and no caller can smuggle prompt
 * text through by putting it in a field this builder does not truncate.
 */
export function buildConversationThreatNotification(
  input: ConversationThreatInput,
): ConversationThreatNotification {
  const n: ConversationThreatNotification = {
    event: 'conversation_threat',
    outcome: input.outcome,
    posture: truncate(String(input.posture ?? 'unknown'), 32),
    summary: truncate(String(input.summary ?? 'unspecified'), MAX_CONTEXT_CHARS),
    reason: truncate(String(input.reason ?? ''), MAX_CONTEXT_CHARS),
    detectedAt: input.detectedAt,
  };
  const sessionId = optionalText(input.sessionId);
  if (sessionId) n.sessionId = sessionId;
  const model = optionalText(input.model);
  if (model) n.model = model;
  const host = optionalText(input.host);
  if (host) n.host = host;
  return n;
}

/**
 * Render a conversation-firewall alert (#225).
 *
 * Three properties this rendering must keep, all of them learned the expensive
 * way in #143: it names WHAT HAPPENED to the turn before anything else (an
 * "observed" alert that reads like a block teaches operators the alerts are
 * approximately true); it offers NO approve/deny affordance, because there is
 * nothing to approve; and it never prints the offending text.
 */
export function formatConversationThreatNotification(n: ConversationThreatNotification): string {
  const headline =
    n.outcome === 'blocked'
      ? '🛡️ ShieldCortex — conversation BLOCKED: this turn did NOT reach the model'
      : n.outcome === 'unavailable'
        ? '🛡️ ShieldCortex — conversation NOT SCANNED: the scanner was unavailable, the turn ran unscanned'
        : '🛡️ ShieldCortex — conversation threat detected: the turn RAN (observe posture, nothing was blocked)';
  const lines = [headline, ''];
  lines.push(
    `Verdict:   ${n.summary}`,
    `Posture:   ${n.posture}`,
    `Outcome:   ${n.outcome}`,
    `Detail:    ${n.reason}`,
  );
  if (n.sessionId) lines.push(`Session:   ${n.sessionId}`);
  if (n.model) lines.push(`Model:     ${n.model}`);
  if (n.host) lines.push(`Host:      ${n.host}`);
  lines.push(`At:        ${n.detectedAt}`);
  lines.push('');
  // No [Approve]/[Deny]: there is no held call and no hash. What an operator
  // can actually do is change the posture or go and read the session.
  lines.push(
    n.outcome === 'observed'
      ? 'Nothing was blocked. To make this posture stop the turn, set interceptor.conversation.posture=enforce.'
      : n.outcome === 'unavailable'
        ? 'The turn was NOT scanned. Check the ShieldCortex install on this host — this is an unprotected turn, not a clean one.'
        : 'The turn was refused before it reached the model. No action is pending.',
  );
  lines.push('The prompt itself is deliberately NOT included in this alert.');
  return truncate(lines.join('\n'), 4_000);
}

export function formatActionGuardOutcomeNotification(n: ActionGuardOutcomeNotification): string {
  const extra = n as ActionGuardOutcomeNotification & { digestText?: string; digestCount?: number };
  if (typeof extra.digestText === 'string' && extra.digestText.trim()) {
    return truncate(extra.digestText, 4_000);
  }
  const denied = n.event === 'action_guard_denial';
  const headless = n.outcome === 'denied_no_prompt_surface';
  const lines = [
    denied
      ? headless
        ? '🛡️ ShieldCortex — DENIED (headless session): nothing is waiting for approval'
        : '🛡️ ShieldCortex — Action Guard BLOCKED a tool call'
      : '🛡️ ShieldCortex — Action Guard warning: advisory-mode tool call ran',
    '',
    `Tool:      ${n.tool}`,
    `Surface:   ${n.surface}`,
    `Tripped:   ${n.signals.join(', ') || 'none'}`,
    `Tier:      ${n.severity}`,
    `Outcome:   ${n.outcome}`,
    `Reason:    ${n.reason}`,
  ];
  if (typeof extra.digestCount === 'number') {
    lines.push(`Digest:    ${extra.digestCount} DNP in current host window`);
  }
  if (n.origin) lines.push(`Origin:    ${n.origin}`);
  if (n.actionId) lines.push(`Action:    ${n.actionId}`);
  if (n.sessionId) lines.push(`Session:   ${n.sessionId}`);
  if (n.correlationId) lines.push(`Correlation: ${n.correlationId}`);
  lines.push(`At:        ${n.detectedAt}`);
  lines.push('');
  lines.push(
    denied
      ? 'The call was already refused. No approval is pending; inspect the local audit row/session before authorising any retry.'
      : 'The call was allowed only because actionGuard.enforce=false. Treat this as a degraded-protection signal, not a clean pass.',
  );
  lines.push('The raw command is deliberately NOT included in this alert.');
  return truncate(lines.join('\n'), 4_000);
}

/** Every name the guard found: those in `signals`, then those only on its record. */
export function foundNames(n: { signals: string[]; extraSignals?: string[] }): string[] {
  const extra = Array.isArray(n.extraSignals) ? n.extraSignals : [];
  return [...n.signals, ...extra.filter((s) => !n.signals.includes(s))];
}

/** Human-readable rendering, used by channels that send plain text (webhook
 *  bodies, gateway chat messages). Channels are free to build their own
 *  richer presentation (inline buttons, etc.) from the structured
 *  `OperatorNotification` instead — this is the lowest common denominator. */
export function formatOperatorNotification(n: AnyOperatorNotification): string {
  if (n.event === 'mcp_tool_change') return formatMcpToolChangeNotification(n);
  if (n.event === 'agent_config_change') return formatAgentConfigChangeNotification(n);
  if (n.event === 'maintenance_fail') {
    return ['ShieldCortex maintenance: doctor checks failed', ...n.checks.map(c => `${c.label}: ${c.status} — ${c.message}`)].join('\n');
  }
  // #242/#243 terminal guard alerts have no hash and no command. They are not
  // approval requests; the operator gets a redacted incident report and enough
  // session identity to find the real row locally.
  if (isActionGuardOutcomeNotification(n)) return formatActionGuardOutcomeNotification(n);
  // #225 alerts have no hash, no tool and no command — they get their own
  // rendering rather than an approval layout with empty fields in it.
  if (isConversationThreatNotification(n)) return formatConversationThreatNotification(n);
  // A stale caller (an older dist, a plugin built before the discriminator)
  // can hand over an object with no `event` at all. Anything that is not
  // EXACTLY the denial reads as the approval wording — the same value every
  // pre-#143-denial caller meant — so an unknown value degrades to today's
  // text rather than to a false "this was blocked".
  const denied = n.event === 'denied_no_prompt_surface';
  const lines = denied
    ? ['🛡️ ShieldCortex — BLOCKED: this action did NOT run', '']
    : ['🛡️ ShieldCortex — approval needed', ''];
  lines.push(
    `Tool:      ${n.tool}`,
    `Command:   ${n.command}`,
    `Tripped:   ${foundNames(n).join(', ') || 'none'}`,
    `Tier:      ${n.severity}`,
    `Reason:    ${n.reason}`,
  );
  if (denied) {
    // WHICH JOB DIED. Without this the alert is a fact about the fleet rather
    // than something an operator can act on — the incident this fixes was
    // found by reading audit jsonl by hand precisely because the alert (when
    // it arrived at all) never named the session or the working directory.
    lines.push(`Blocked:   ${n.deniedReason ?? 'no prompt surface in this session'}`);
    if (n.sessionId) lines.push(`Session:   ${n.sessionId}`);
    if (n.cwd) lines.push(`Cwd:       ${n.cwd}`);
  }
  lines.push('');
  if (n.judge) {
    lines.push(
      `AI judge:  ${n.judge.assessment} (confidence ${n.judge.confidence})` +
        `${n.judge.inContext ? '' : ', out of context'}` +
        `${n.judge.injectionSuspected ? ', INJECTION SUSPECTED' : ''}`,
    );
    if (n.judge.rationale) lines.push(`  "${n.judge.rationale}"`);
  } else {
    lines.push('AI judge:  no judge ran — this verdict is rules-only');
  }
  lines.push('');
  if (denied) {
    // No Approve/Deny pair: there is nothing left to deny, and the approve
    // command means something different here — it authorises the NEXT attempt,
    // which is the only thing that can still happen.
    lines.push('The agent has already been refused; this job did not do the work.');
    lines.push('To authorise a RETRY, run in YOUR terminal:');
    lines.push(`  shieldcortex approve --denial ${n.actionId ?? '<actionId>'}`);
  } else {
    const attemptArg = n.attemptId ? ` --attempt ${n.attemptId}` : '';
    lines.push(`[Approve]  shieldcortex approve ${n.shortHash}${attemptArg}`);
    lines.push(`[Deny]     shieldcortex deny ${n.shortHash}${attemptArg}`);
  }
  return truncate(lines.join('\n'), 4_000);
}

/**
 * Race one channel against a deadline, and normalise EVERY failure mode
 * (throw, timeout, malformed result) to the same `{ delivered: false }`
 * shape. There is no path through this function that turns a broken channel
 * into a delivered one.
 */
async function tryChannel(
  channel: NotifyChannel,
  notification: AnyOperatorNotification,
  timeoutMs: number,
): Promise<ChannelSendResult> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([
      channel.send(notification, { timeoutMs }),
      new Promise<ChannelSendResult>((resolve) => {
        timer = setTimeout(() => resolve({ delivered: false, reason: `timed out after ${timeoutMs}ms` }), timeoutMs);
      }),
    ]);
    if (!result || typeof result !== 'object' || typeof (result as { delivered?: unknown }).delivered !== 'boolean') {
      return { delivered: false, reason: 'channel returned a malformed result' };
    }
    if (result.delivered !== true) {
      const reason = (result as { reason?: unknown }).reason;
      return { delivered: false, reason: typeof reason === 'string' ? reason : 'channel reported delivery failure' };
    }
    // Narrow to exactly the shape this module promises callers — a hostile or
    // careless channel returning extra fields (`approved: true`, `decision:
    // 'approve'`) does not leak past this point.
    return { delivered: true };
  } catch (err) {
    return { delivered: false, reason: err instanceof Error ? err.message : String(err) };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Try to reach the operator: TUI first (only if `attended`), then the
 * configured channel. Returns which one delivered, or null.
 *
 * Despite the name, this also carries the `denied_no_prompt_surface` event
 * (see `OperatorNotificationEvent`) — the transport, the resolution order and
 * the deadline are identical whether the news is "a human must decide this" or
 * "a job just died and nobody was told", and duplicating all of that to change
 * one string would be the more dangerous change. The name is kept because
 * every caller, every channel and the #118 store already speak it.
 *
 * This function does not record a pending approval, does not consume one,
 * and does not decide approve/deny — see the module doc. Callers keep doing
 * exactly what they did before #143 (record the pending hash, offer the
 * terminal fallback); this is purely an additional, best-effort ping layered
 * in front of that unchanged floor.
 */
export async function requestOperatorApproval(
  input: RequestOperatorApprovalInput,
  deps: RequestOperatorApprovalDeps,
): Promise<RequestOperatorApprovalResult> {
  const notification = buildNotification(input);

  const candidates: NotifyChannel[] = [];
  if (deps.attended && deps.tui) candidates.push(deps.tui);
  if (deps.channel) candidates.push(deps.channel);

  return deliverOperatorNotification(notification, {
    channels: candidates,
    timeoutMs: deps.timeoutMs,
    onAttempt: deps.onAttempt,
  });
}

export interface DeliverNotificationDeps {
  /** Tried in order; the first delivery wins. An empty list is the honest
   *  "nothing configured" case and returns `deliveredVia: null` without
   *  pretending an attempt was made. */
  channels: NotifyChannel[];
  timeoutMs?: number;
  onAttempt?: (channel: string, result: ChannelSendResult) => void;
}

/**
 * Hand an already-built notification to the first channel that will take it
 * (#225 uses this directly; `requestOperatorApproval` is now a thin wrapper
 * that builds the approval-shaped notification and calls straight through).
 *
 * ONE delivery core, deliberately: the #225 conversation sink must not grow a
 * second transport with its own timeout handling and its own idea of what
 * "delivered" means. Every guarantee `tryChannel` makes — bounded deadline,
 * every failure mode normalised, nothing but the boolean read back from a
 * channel — therefore holds for conversation alerts too, unchanged.
 */
export async function deliverOperatorNotification(
  notification: AnyOperatorNotification,
  deps: DeliverNotificationDeps,
): Promise<RequestOperatorApprovalResult> {
  const timeoutMs = deps.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const attempts: RequestOperatorApprovalResult['attempts'] = [];

  for (const ch of deps.channels ?? []) {
    if (!ch || typeof ch.send !== 'function') continue;
    const result = await tryChannel(ch, notification, timeoutMs);
    attempts.push({ channel: ch.name, result });
    deps.onAttempt?.(ch.name, result);
    if (result.delivered) return { deliveredVia: ch.name, attempts };
  }

  return { deliveredVia: null, attempts };
}
