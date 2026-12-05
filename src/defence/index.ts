/**
 * Defence layer — top-level re-exports
 */

// Pipeline
export { runDefencePipeline, runDefencePipelineWithVerify } from './pipeline.js';

// Config & types
export { DEFAULT_DEFENCE_CONFIG } from './types.js';
export type {
  DefenceConfig,
  DefencePipelineResult,
  DefencePipelineResultWithVerify,
  DefenceSource,
  FirewallAnalysis,
  FirewallResult,
  FragmentationAnalysis,
  SensitivityClassification,
  SensitivityLevel,
  ThreatIndicator,
  TrustScore,
  VerifyResult,
  VerifyThreat,
  QuarantineEntry,
  AuditEntry,
} from './types.js';

// Input Sanitisation (Layer 1)
export { sanitiseInput } from './input-sanitisation/index.js';
export type { SanitisationResult, SanitisationCategory } from './input-sanitisation/index.js';

// Trust
export { scoreSource, filterByTrust } from './trust/index.js';

// Firewall
export { analyzeFirewall } from './firewall/index.js';
// L2 provenance policy — exported so out-of-process ingresses (the OpenClaw
// realtime plugin, the memory-capture hook writer) apply the SAME floor the
// in-process firewall does, rather than growing a second copy of it.
export {
  describeProvenance,
  detectNonAuthoritativeInstruction,
  isProvenanceLabel,
  isTrustedProvenance,
  isUntrustedDataOrigin,
  NAI_PATTERN,
  PROVENANCE_LABELS,
  TRUSTED_PROVENANCE_SOURCES,
  UNTRUSTED_DATA_ORIGIN_SOURCES,
} from './firewall/index.js';
export type { NonAuthoritativeInstructionResult, NonAuthoritativePattern } from './firewall/index.js';
// SCN-010 memory-directive screen — exported for the same reason: the OpenClaw
// realtime plugin's auto-memory path screens candidates out of process.
export {
  MEMORY_DIRECTIVE_INDICATOR,
  MEMORY_DIRECTIVE_PATTERN,
  detectMemoryDirective,
  memoryCandidateText,
} from './firewall/index.js';
export type { MemoryDirectivePattern, MemoryDirectiveResult } from './firewall/index.js';
export type { MemoryAdmission } from './types.js';

// Sensitivity
export { classifySensitivity, redactContent, redactForDisplay } from './sensitivity/index.js';

// Fragmentation
export { analyzeFragmentation, storeFragmentationData } from './fragmentation/index.js';

// Semantic Analysis (Layer 3 — async/deep-scan path only; degrades gracefully)
export { analyzeSemanticSimilarity, SEMANTIC_SIMILARITY_THRESHOLD } from './semantic/index.js';
export type { SemanticAnalysisResult, Embedder } from './semantic/index.js';
export { ATTACK_CORPUS } from './semantic/attack-corpus.js';

// Credential Leak Detection (Layer 6)
export { scanForCredentials, redactCredentials, DEFAULT_CREDENTIAL_CONFIG } from './credential-leak/index.js';
export type { CredentialScanResult, CredentialFinding, CredentialDetectionConfig, CredentialType, CredentialSeverity } from './credential-leak/index.js';

// Audit
export { logAudit, queryAuditLogs, getAuditStats } from './audit/index.js';

// Skill Scanner
export { scanSkill, scanSkillContent, discoverSkillFiles, detectFormat, detectFormatFromContent, parseSkillFile, readSkillFile } from './skill-scanner/index.js';
export type { SkillScanResult, SkillScanOptions, SkillThreatFinding, ParsedSkill, SkillFormat } from './skill-scanner/index.js';

// Tool Response Scanner (read-path scan; pure, no DB handle required —
// the audit write is guarded by isDatabaseInitialized()). Exposed here so the
// OpenClaw realtime plugin can scan in-process instead of shelling out to the
// MCP server per message.
export { scanToolResponse, shouldScanToolResponse } from './tool-response-scanner.js';
export type { ToolResponseScanResult } from './types.js';

// Iron Dome — Behaviour Protection Layer
export {
  activateIronDome,
  deactivateIronDome,
  getIronDomeStatus,
  isChannelTrusted,
  isActionAllowed,
  scanForInjection,
  checkPII,
  handleKillPhrase,
  IRON_DOME_PROFILES,
  DEFAULT_IRON_DOME_CONFIG,
} from './iron-dome/index.js';
// Policy lock (#501) — the OS-owned floor under the security-critical config.
// Exported HERE, from the package's `./defence` entry point, because that is the
// one module specifier the OpenClaw plugin can resolve: it builds standalone and
// cannot import from src/. Both enforcement surfaces must read the same lock or
// the lock protects neither.
export {
  resolveProtectedRoot,
  verifyProtectedFile,
  verifyProtectedDirectoryChain,
  describeProtectedFailure,
  emitProtectedAudit,
  defaultProtectedFsSeam,
  DEFAULT_PROTECTED_ROOT,
  PROTECTED_ROOT_POINTER,
  PROTECTED_AUDIT_ACTION,
  PROTECTED_AUDIT_OUTCOMES,
} from './iron-dome/protected-root.js';
export type {
  ProtectedFsSeam,
  ProtectedStat,
  ProtectedFileVerdict,
  ProtectedFileFailure,
  ProtectedRootResolution,
  ProtectedAuditOutcome,
  ProtectedAuditEvent,
} from './iron-dome/protected-root.js';
export {
  readPolicyLock,
  policyLockPath,
  policyLockCoverage,
  isPolicyKeyLocked,
  applyPolicyLock,
  applyStrictFailClosedPosture,
  assertPolicyLockAllows,
  wouldLoosen,
  describePolicyLock,
  clearPolicyLockReportState,
  PolicyLockRefusal,
  PROTECTED_POLICY_KEYS_V1,
  STRICT_FAILCLOSED_POSTURE,
  POLICY_LOCK_FILENAME,
  PROTECT_HINT,
} from './iron-dome/policy-lock.js';
export type {
  PolicyLockState,
  PolicyLockOptions,
  PolicyLockSummary,
  LockedPolicy,
  LockedActionGuard,
  LockedDefenceMode,
  ProtectedPolicyKey,
} from './iron-dome/policy-lock.js';

// Tool Action Guard — gates what the agent DOES at runtime (shell/file/network/git).
// #889: pre-install package vetting (OSV + registry), consumed by the hook and the OpenClaw plugin.
export { vetToolCall, vetMcpServers, vetPackages, parseInstallCommands, applyVettingToVerdict, normalisePackageVettingConfig } from './iron-dome/package-vetting.js';
export type { ToolVettingOutcome, PackageVettingConfig } from './iron-dome/package-vetting.js';

export { evaluateToolCall, classifyFamily, isCriticalPath, normaliseToolName, detectScriptInvocation, nativeArtifactCaptures, nativeExecObservation } from './iron-dome/tool-action-guard.js';
export type { ToolGuardVerdict, ToolGuardDecision, ToolGuardSeverity, ToolFamily, ToolGuardOptions, NativeExecObservation, NativeExecUse } from './iron-dome/tool-action-guard.js';
// #1025 — audit-only native-exec provenance store. Exported so the OpenClaw
// interceptor (which receives the defence module injected) can bind the
// per-call probe and record write/compile targets, the same route
// `evaluateToolCall` travels. Observation only: nothing here gates a call.
export {
  createNativeArtifactProbe, recordNativeArtifactCaptures, pruneNativeProvenance,
  resolveNativeProvenanceDir, classifyNativeProvenance, isNativeImageHeader,
  createNativeProvenanceBudget,
} from './iron-dome/native-exec-provenance.js';
export type {
  NativeArtifactKind, NativeArtifactProvenance, NativeArtifactCapture, NativeArtifactRecord,
  NativeProvenanceBudget,
} from './iron-dome/native-exec-provenance.js';
// #648: the plain-English what/why/who an approval card shows. The OpenClaw
// interceptor takes `buildApprovalCard` through its runtime seam.
export { buildApprovalCard, describeAction, describeShell, describeSignal, describeSignals, describeWho, fitReasons, formatApprovalCardLines, GENERIC_SHELL, OUTSIDE_UNDERSTOOD_SUBSET, safeTarget, SIGNAL_CLASSES, SIGNAL_PHRASES, signalClass } from './iron-dome/approval-card.js';
export type { ActionDescription, ApprovalCardSummary, ApprovalCardInput, ShellDoubt } from './iron-dome/approval-card.js';
// #594 (ADR-002 §5C): the reviewed native contracts are judged per HOST
// VERSION. The adapter that knows the host version records it here once; the
// drift observation then names the judging revision and why it was chosen.
export {
  setNativeHostVersion, nativeHostVersion, resolveOpenClawSpawnContract, currentOpenClawSpawnContract,
  measuredOpenClawSpawnRevisions, compareHostVersions,
} from './iron-dome/tool-input-schema.js';
export type { ContractDriftObservation, ContractRevisionSelection, ResolvedContractRevision, MeasuredContractRevision } from './iron-dome/tool-input-schema.js';
// #598 (ADR-002 §2.1/§2.2): the taint and lineage contract as a pure core —
// band from provenance (fail-closed), taint by band or content lineage, a
// store keyed by host-owned session identity with no clear and no TTL.
// UNWIRED: nothing in the effect plane reads it yet; exported so the §5B
// taint controls and a later wiring PR reach one implementation.
export { bandForSpan, spanTaints, createSessionTaintLineage, isTaintMarker, TRUST_BANDS, MAX_LINEAGE_ENTRIES } from './iron-dome/session-taint-lineage.js';
export type {
  TrustBand, SpanAttestation, SpanLineage, SpanProvenance, BandDecision, TaintDecision,
  SessionIdentity, TaintRefusal, TaintRoute, TaintOrigin, TaintState, TaintOutcome, SessionTaintLineage,
  TaintMarker, MemoryFrameTaint, MemoryEvidence, MemoryWriteOutcome, SessionTaintLineageOptions,
} from './iron-dome/session-taint-lineage.js';
export {
  sessionKeyFor,
  sessionKeySalt,
  appendSessionGuardIndex,
  recordActionGuardDegraded,
  GUARD_DEGRADED_OUTCOMES,
  isGuardIndexOrigin,
  isSummaryOrigin,
  readSessionGuardIndexBounded,
  appendExpiryDigestRecord,
  EXPIRY_DIGEST_MAX_INDEX_BYTES,
  EXPIRY_DIGEST_MAX_INDEX_LINES,
  EXPIRY_DIGEST_MAX_LINE_BYTES,
} from './iron-dome/session-guard.js';
export type { BoundedIndexRead, ExpiryDigestPhase, ExpiryDigestRecordInput } from './iron-dome/session-guard.js';
export {
  buildApprovalExpiryDigest,
  isApprovalTimeoutEntry,
  projectHostVersion,
  EXPIRY_DIGEST_FOOTER,
  EXPIRY_DIGEST_MAX_CHARS,
  EXPIRY_DIGEST_MAX_ENTRIES,
} from './iron-dome/expiry-digest.js';
export type { ApprovalExpiryDigest } from './iron-dome/expiry-digest.js';
export {
  REQUIRED_BINDING_FIELDS,
  hasRequiredBinding,
  attachEnforcementBinding,
  actionKeyForToolCall,
  nextAuditSeq,
  resolveInstanceId,
  bindRuntimeInspectPayload,
} from './iron-dome/enforcement-binding.js';
export type { EnforcementPlane, EnforcementBinding, BindingContext } from './iron-dome/enforcement-binding.js';
// Session action lease (#227) — the freeze that binds every self, not just the
// careful one. Pure core + fs layer exported through the same runtime seam as
// `evaluateToolCall` so both enforcement planes reach ONE implementation.
export { checkSessionLease, leasePermits, scopeForToolCall, findFreeze, SCOPE_KEYWORDS, DEFAULT_LEASE_TTL_MS } from './iron-dome/session-lease.js';
export type { LeaseScope, LeaseRecord, LeaseDecision, LeaseVerdict, LeaseCheckInput } from './iron-dome/session-lease.js';
export { evaluateToolCallLease, releaseToolCallLease, acquireOrRefreshLease, releaseLease, listLeases, readDecisionsLedger, decisionsLedgerPath, resolveStateDir } from './iron-dome/session-lease-store.js';
export type { LeaseGateResult, LeaseGateOptions } from './iron-dome/session-lease-store.js';
// #854: the one lease identity both planes act as (hook + OpenClaw interceptor).
export { leaseIdentityFor } from './iron-dome/session-lease-identity.js';
export { proveCrossPlaneHolder, captureOpenClawInstallRoot } from './iron-dome/session-lease-cross-plane.js';
export type { CrossPlaneProof, CrossPlaneProofInput, HostSessionStoreLike } from './iron-dome/session-lease-cross-plane.js';
// AI-assisted approval broker (#143) — the decision core, the judge layer and
// their config. Exported so a host transport (the OpenClaw plugin, the Claude
// Code hook) can reach them at runtime without importing the package at compile
// time, the same seam `evaluateToolCall` already uses.
export { brokerDecision, timeoutOutcome, isPreClearable, PRE_CLEARABLE_SIGNALS, DEFAULT_BROKER_POLICY } from './iron-dome/approval-broker.js';
export type { BrokerInput, BrokerDecision, BrokerOutcome, BrokerAudit, BrokerPolicy, BrokerVerdictLike, JudgeResult, JudgeUnavailableReason } from './iron-dome/approval-broker.js';
export { runJudge, runJudgeDetailed, buildJudgePrompt, parseJudgeResponse, JUDGE_SYSTEM_PROMPT } from './iron-dome/approval-judge.js';
export type { JudgeRequest, JudgeRunResult, JudgeFailureReason, ModelInvoker, RunJudgeOptions } from './iron-dome/approval-judge.js';
export { normaliseBrokerConfig, normaliseBrokerModel, toBrokerPolicy, approvalTimeoutMs, DEFAULT_BROKER_CONFIG } from './iron-dome/broker-config.js';
export type { BrokerConfig, BrokerGatedSeverity } from './iron-dome/broker-config.js';
export { createCliInvoker } from './iron-dome/cli-invoker.js';
export type { CliInvokerOptions, SpawnLike } from './iron-dome/cli-invoker.js';
export type {
  IronDomeConfig,
  IronDomeProfile,
  InjectionScanResult,
  InjectionDetection,
  InjectionSeverity,
  InjectionCategory,
  GatewayResult,
  ActionGateResult,
  ActionDecision,
  PiiCheckResult,
  PiiViolation,
  KillSwitchResult,
} from './iron-dome/index.js';

// Cloud
export { getCloudConfig, setCloudConfig, clearCloudConfigCache, getTrustedSkills, addTrustedSkill, removeTrustedSkill, getDeviceId, getDeviceName, getDefenceMode, setDefenceMode, isConfigTampered, getVerifyConfig, setVerifyConfig, getOpenClawAutoMemory, setOpenClawAutoMemory, getOpenClawMemoryConfig, setOpenClawMemoryConfig } from '../cloud/config.js';
export type { CloudConfig, DefenceMode, VerifyConfig, OpenClawMemoryConfig } from '../cloud/config.js';
export { syncToCloud } from '../cloud/sync.js';
export { syncQuarantineToCloud } from '../cloud/quarantine-sync.js';
export { submitVerification, pollVerification } from '../cloud/verify.js';

// Operator notification (#143 transport, reused by the #225 conversation sink).
// Exported from the barrel so the OpenClaw plugin — which builds across a
// package boundary and can only reach us through `shieldcortex/defence` — can
// route a conversation-threat detection to a human instead of a log file.
// It gets the BUILDER and the DELIVERY CORE, not just the pieces: a caller that
// has to assemble its own notification object is a caller that can assemble a
// malformed one, which is precisely how the first cut of #225 ended up casting
// an ad-hoc `{kind, ...}` literal through `NotifyChannel.send`.
export { normaliseNotifyConfig, normaliseWebhookUrl } from './iron-dome/notify-config.js';
export type { NotifyConfig } from './iron-dome/notify-config.js';
export { createWebhookNotifyChannel } from './iron-dome/webhook-notify-channel.js';
export {
  formatOperatorNotification,
  formatConversationThreatNotification,
  buildConversationThreatNotification,
  buildActionGuardOutcomeNotification,
  deliverOperatorNotification,
  isConversationThreatNotification,
  projectActionGuardFields,
  APPROVAL_EXPIRY_DIGEST_REASON,
} from './iron-dome/operator-notify.js';

// #509 r7: the enforce-when-ready readiness gate, for the OpenClaw
// interceptor — the SAME implementation the Claude Code hook imports from
// dist, reached through the barrel because that is the plugin's only way in.
// Each adapter resolves its own readiness (`adapter: 'openclaw-interceptor'`).
export {
  READINESS_ADAPTERS,
  resolveReadiness,
  // r8 (SF6): the gateway's resolve — the evidence read yields to its loop.
  resolveReadinessAsync,
  currentReadinessPin,
  describeHumanChannel,
  describeDemotion,
  recordApprovalReach,
  recordTransitionNotice,
  newReachAttemptId,
  adapterStartedMessage,
} from './iron-dome/guard-readiness.js';
export type {
  OperatorNotification,
  ConversationThreatNotification,
  ConversationThreatOutcome,
  AnyOperatorNotification,
  NotifyChannel,
  ChannelSendResult,
} from './iron-dome/operator-notify.js';
