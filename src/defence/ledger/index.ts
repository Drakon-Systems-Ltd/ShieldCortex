export {
  GENESIS_PREV_HASH,
  ROW_HASH_DOMAIN,
  AUDIT_CONTENT_FIELDS,
  canonicalJson,
  contentDigest,
  rowHash,
  sha256Hex,
  auditRowContent,
  markerRowContent,
} from './canonical.js';
export type { LedgerMarkerKind } from './canonical.js';
export {
  ensureLedger,
  readLedgerMeta,
  hasLedgerTables,
  insertChainedAuditRow,
  appendLedgerMarker,
  writeHeartbeatIfDue,
  resetLedgerEpoch,
  recordPrunedAuditRows,
  noteAuditWriteFailure,
  flushPendingAuditLoss,
  __setLedgerFaultForTests,
  __resetLedgerStateForTests,
} from './chain.js';
export type { LedgerMeta, PrunedRun } from './chain.js';
export {
  verifyLedger,
  formatLedgerReport,
  summariseLedgerReport,
  allProblemsAreLegacyProjectBackfill,
  allProblemsHaveLegacyCause,
  hasLegacyUnchainedHookRows,
  unwrittenHookAuditRowCount,
  LEGACY_UNCHAINED_HOOK_ROW_SQL,
  HOOK_AUDIT_LOSS_TABLE,
  LEDGER_LIMITS_STATEMENT,
  CHECKPOINT_COMMITMENT,
} from './verify.js';
export type { LedgerReport, LedgerProblem, LedgerProblemCause, LedgerStatus } from './verify.js';
export { resolveLedgerConfig, DEFAULT_HEARTBEAT_MINUTES } from './config.js';
export type { LedgerConfig } from './config.js';
