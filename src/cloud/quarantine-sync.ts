import {
  getCloudConfig,
  getCloudSyncControls,
  getDeviceId,
  getDeviceName,
  isSensitiveLevel,
  shouldSyncProject,
  type CloudSyncControls,
} from './config.js';
import { enqueueFailedQuarantineSync } from './sync-queue.js';
import { getDatabase } from '../database/init.js';
import { redactCredentials } from '../defence/credential-leak/index.js';
import { sanitiseInput } from '../defence/input-sanitisation/index.js';
import { classifySensitivity, hasRedactionToken, redactForPersistence } from '../defence/sensitivity/index.js';
import {
  isScannedMemoryFileRow,
  readMemoryFileRowCheck,
  type MemoryFileRowCheck,
} from '../defence/quarantine/memory-file-row-checks.js';
import { readHeldRowOrigin } from '../defence/quarantine/new-text-marker.js';
import { highestLevel } from '../defence/sensitivity/levels.js';
import type { SensitivityLevel } from '../defence/types.js';

/**
 * What one memory is stored with, for a text that belongs to it. A level that
 * is missing, empty or unknown is never read as PUBLIC.
 */
export interface QuarantineMemoryValues {
  /** The memory is excluded from Cloud. */
  cloudExcluded: boolean;
  /** The level the memory is stored with. */
  sensitivityLevel: string | null;
  project: string | null;
}

/** A quarantine entry as presented to the cloud sync gate. */
export interface QuarantineSyncEntry {
  original_content: string;
  original_title?: string;
  source_type: string;
  source_identifier: string;
  reason: string;
  threat_indicators: string[];
  anomaly_score: number;
  firewall_result: string;
  /** Project the quarantined write belongs to (for the project filter). */
  project?: string | null;
  /** Sensitivity classification of the content (for `excludeSensitive`). */
  sensitivity_level?: string | null;
  /**
   * Set only for an entry made from a stored `memory_file` row: which row it
   * is, and the status it was read with. The gate reads the row and its record
   * each time it decides. Never part of the payload. The live path uses other
   * source types; a `memory_file` entry without it is held in full mode.
   */
  memory_file_row?: { id: unknown; status: unknown };
  /**
   * Set only when the caller says that the text may be sent: the stored values
   * of every memory the text belongs to, or an empty list when it belongs to
   * none. Without it nothing is sent. Never part of the payload.
   */
  memories?: QuarantineMemoryValues[];
}

/** The exact body POSTed to `/v1/quarantine/ingest` after gating + redaction. */
export interface QuarantineSyncPayload extends Omit<QuarantineSyncEntry, 'memory_file_row' | 'memories'> {
  original_content: string;
  original_title: string | undefined;
  content_redacted: boolean;
  device_id: string;
  device_name: string;
  timestamp: string;
}

/** The row behind a `memory_file` entry as it is now. Other source types never cause a read. */
function currentRowCheck(
  entry: Pick<QuarantineSyncEntry, 'source_type' | 'original_content' | 'memory_file_row'>,
): MemoryFileRowCheck | undefined {
  if (entry.source_type !== 'memory_file') return undefined;
  if (!entry.memory_file_row) return { pending: false, credential: 'missing' };
  return readMemoryFileRowCheck({ ...entry.memory_file_row, original_content: entry.original_content });
}

/**
 * Why the stored text of a `memory_file` row must stay on this device, or null.
 *
 *   - `scan`: a pending row with no matching full-text record. It is held until
 *     its file is scanned again.
 *   - `reviewed`: a row that is no longer pending, unless its record says the
 *     checks finished without finding a recognised credential. A review is
 *     never a reason to send stored text.
 *
 * Neither depends on `excludeSensitive`. Metadata mode replaces the title and
 * the content and keeps the source and finding metadata, so it is not held.
 */
function memoryFileRowHold(row: MemoryFileRowCheck | undefined, controls: CloudSyncControls): 'scan' | 'reviewed' | null {
  if (!row || row.credential === 'none' || controls.contentMode === 'metadata') return null;
  if (!row.pending) return 'reviewed';
  return row.credential === 'missing' ? 'scan' : null;
}

/**
 * True when the entry would be considered for sync but is held until its file is
 * scanned again. An entry without `memories` is not considered for sync.
 */
export function isHeldForScan(
  entry: Pick<QuarantineSyncEntry, 'project' | 'source_type' | 'original_content' | 'memory_file_row' | 'memories'>,
  controls: CloudSyncControls,
): boolean {
  return entry.memories !== undefined
    && shouldSyncProject(entry.project ?? null, controls)
    && memoryFileRowHold(currentRowCheck(entry), controls) === 'scan';
}

/** {@link isHeldForScan} for a stored row, without building the rest of its sync entry. */
export function isRowHeldForScan(row: Record<string, unknown>, controls: CloudSyncControls): boolean {
  return isScannedMemoryFileRow(row)
    && isHeldForScan({ project: rowProject(row), ...rowText(row), memories: [] }, controls);
}

function rowProject(row: Record<string, unknown>): string | null {
  return typeof row.project === 'string' ? row.project : null;
}

/** The entry fields that say which row this is and what text it was read with. */
function rowText(row: Record<string, unknown>): Pick<QuarantineSyncEntry, 'source_type' | 'original_content' | 'memory_file_row'> {
  return {
    original_content: typeof row.original_content === 'string' ? row.original_content : '',
    source_type: typeof row.source_type === 'string' ? row.source_type : 'unknown',
    ...(row.source_type === 'memory_file' ? { memory_file_row: { id: row.id, status: row.status } } : {}),
  };
}

/** Plain words for the bulk sync response when `count` rows are held until a scan. */
export function describeHeldForScan(count: number): string {
  return count === 1
    ? '1 memory-file row is held from Cloud sync until its file is scanned again. '
      + 'If a new scan does not clear it, review the row to close it.'
    : `${count} memory-file rows are held from Cloud sync until their files are scanned again. `
      + 'If a new scan does not clear a row, review that row to close it.';
}

/**
 * Build the quarantine row → cloud payload, applying the user's
 * CloudSyncControls and credential redaction BEFORE any content leaves the
 * device. Returns `null` when the entry must NOT be sent at all.
 *
 * This is the one gate for quarantine content. It applies the Cloud project,
 * exclusion and sensitivity settings when a new payload is prepared. The live
 * sync below and `prepareStoredQuarantineItem`, for the bulk sync, both use it.
 *
 *   - `memories` — required. An entry without it is not sent, and neither is
 *     one with a memory that is excluded from Cloud, in any content mode
 *   - project filter (`shouldSyncProject`) — excluded projects never sync. The
 *     project of the entry and of every memory must pass
 *   - the level is the highest of the entry's own and every memory's. The
 *     payload carries it. A missing, empty or unknown level counts as at least
 *     CONFIDENTIAL
 *   - `excludeSensitive` — items rated PERSONAL or higher are dropped, and so is
 *     a `memory_file` row whose record is a yes now, whatever level it was given
 *   - stored `memory_file` rows — see `memoryFileRowHold`
 *   - `contentMode: 'metadata'` — content/title are redacted to a placeholder
 *   - #510: PII identifiers (and the contact details beside them) are redacted
 *     with `[REDACTED:<kind>]` by the same write-time redactor every
 *     persistence boundary uses. The automatic callers hand over the LIVE
 *     pipeline text, not the write-redacted row, so this stage is what keeps
 *     an NI number / SSN / salary out of the outbound body and out of the
 *     local retry queue. It honours the redactor's own explicit opt-out
 *     (`SHIELDCORTEX_PII_REDACTION=off`); opting IN to sensitive sync
 *     (`excludeSensitive: false`) is not a PII-redaction opt-out.
 *   - credentials/secrets are always redacted with [REDACTED-{type}]
 */
export function prepareQuarantineSyncPayload(
  entry: QuarantineSyncEntry,
  controls: CloudSyncControls = getCloudSyncControls(),
): QuarantineSyncPayload | null {
  const { memories } = entry;
  if (!Array.isArray(memories)) return null;
  // A gap in the list, or an item that is not an object, is refused here too.
  if ([...memories].some((memory) => memory?.cloudExcluded !== false)) return null;
  const projects = [entry.project, ...memories.map((memory) => memory.project)];
  if (!projects.every((project) => shouldSyncProject(project ?? null, controls))) return null;
  const level = highestLevel([entry.sensitivity_level, ...memories.map((memory) => memory.sensitivityLevel)]);
  if (controls.excludeSensitive && isSensitiveLevel(level)) return null;
  const check = currentRowCheck(entry);
  if (controls.excludeSensitive && check?.credential === 'found') return null;
  if (memoryFileRowHold(check, controls) !== null) return null;

  const metadataOnly = controls.contentMode === 'metadata';

  // Always redact credentials; metadata-only mode replaces content entirely.
  // #510: PII identifiers never leave the device either — run the persistence
  // redactor FIRST, then credential redaction over what it returns.
  const pii = redactForPersistence({ title: entry.original_title, content: entry.original_content }).fields;
  const safeContent = metadataOnly
    ? '[ShieldCortex] Quarantine content redacted by local sync policy.'
    : redactCredentials(pii.content ?? '');
  const safeTitle = metadataOnly
    ? '[Metadata only]'
    : pii.title
      ? redactCredentials(pii.title)
      : pii.title;

  const { memory_file_row: _localRow, memories: _localValues, ...sendable } = entry;
  return {
    ...sendable,
    sensitivity_level: level,
    original_content: safeContent,
    original_title: safeTitle,
    content_redacted: metadataOnly,
    device_id: getDeviceId(),
    device_name: getDeviceName(),
    timestamp: new Date().toISOString(),
  };
}

/**
 * The level in the `defence_audit` row that is linked to a held row, as stored.
 * Empty when there is no link or the linked row is gone: the stored text then
 * decides alone. A linked row that cannot be read gives a level that is not
 * known, and `highestLevel` counts that as CONFIDENTIAL.
 */
function linkedAuditLevel(auditId: unknown): unknown[] {
  if (auditId === null || auditId === undefined) return [];
  try {
    const row = getDatabase()
      .prepare('SELECT sensitivity_level FROM defence_audit WHERE id = ?')
      .get(auditId) as { sensitivity_level: unknown } | undefined;
    return row ? [row.sensitivity_level] : [];
  } catch {
    return [null];
  }
}

/**
 * Reconstruct the sensitivity level the live pipeline would have assigned to
 * a persisted `quarantine` row. The table stores no level of its own, and the
 * stored text is NOT what the pipeline classified:
 *
 *   - the pipeline classifies the SANITISED content (NFKC, zero-width / bidi
 *     controls stripped — `sanitiseInput`) beside the ORIGINAL title, so a
 *     zero-width-split sort code or a fullwidth `＠` that classifies PUBLIC
 *     raw is CONFIDENTIAL live;
 *   - persistence (#510) replaces identifiers with `[REDACTED:<kind>]`
 *     tokens, so the stored text can classify lower than the identifier did.
 *
 * Regex classification is not monotonic under normalisation: stripping a
 * zero-width character from the title can remove a word boundary a pattern
 * spanning title and content needed. So the text is classified in three
 * views — raw content + raw title, sanitised content + ORIGINAL title (the
 * exact pair the live pipeline classifies), and sanitised content +
 * sanitised title — and the result is the HIGHEST of those, the live level
 * recorded on the linked `defence_audit` row (trusted provenance, when the
 * row has one; an empty or unknown value there, or a row that cannot be read,
 * counts as CONFIDENTIAL), and a CONFIDENTIAL floor when the stored text
 * carries a write-time redaction token (an identifier was present at
 * persistence, and identifier-grade PII is at least CONFIDENTIAL). Rows
 * without an audit link (manual / cluster quarantine, or a link cleared when
 * its audit row was deleted) get everything except provenance. For a row whose stored text is
 * what the pipeline saw, the live-pair view alone reproduces the live
 * classification, so the maximum is never lower than it; where persistence
 * rewrote the text, the token floor and provenance are the evidence.
 *
 * A `memory_file` row stores an excerpt, so it also gets a CONFIDENTIAL floor
 * when its full-text record says that the checks found a recognised credential
 * or did not finish. Without a record `memoryFileRowHold` decides.
 */
export function reconstructQuarantineSensitivity(row: Record<string, unknown>): SensitivityLevel {
  const content = typeof row.original_content === 'string' ? row.original_content : '';
  const title = typeof row.original_title === 'string' ? row.original_title : '';

  const sanitisedContent = sanitiseInput(content).sanitised;
  const levels: unknown[] = [
    classifySensitivity(content, title).level,
    classifySensitivity(sanitisedContent, title).level,
    classifySensitivity(sanitisedContent, sanitiseInput(title).sanitised).level,
  ];
  if (hasRedactionToken(content) || hasRedactionToken(title)) levels.push('CONFIDENTIAL');
  levels.push(...linkedAuditLevel(row.audit_id));
  if (currentRowCheck(rowText(row))?.credential === 'found') levels.push('CONFIDENTIAL');

  return highestLevel(levels);
}

/**
 * Whether a stored row is positively known to be one that may go. A row with
 * the type of a memory file needs the trace of the memory-file scanner. Every
 * other row must be a new memory held by the scan, with the marker of its
 * writer and a level in its audit row. What a row says about itself (type,
 * source, reason) is not enough; stored evidence decides.
 */
function isKnownToBeSendable(row: Record<string, unknown>): boolean {
  if (row.source_type === 'memory_file') return isScannedMemoryFileRow(row);
  const origin = readHeldRowOrigin(row.id);
  return origin.newText && origin.auditLevel !== null;
}

export interface StoredQuarantineItem {
  /** What the bulk sync may send, or null. */
  payload: QuarantineSyncPayload | null;
  heldForScan: boolean;
  /** The bulk sync keeps the row back: it is pending and not positively known to be sendable. */
  keptOnDevice: boolean;
}

/**
 * Prepare one stored row for the bulk sync. The row, its audit row and its
 * memory-file record are read in one read transaction, so the payload and the
 * two answers describe the same state. It has ended when this returns: send
 * the request afterwards. A row that is gone or no longer pending gives no
 * payload and counts in neither answer.
 */
export function prepareStoredQuarantineItem(id: number): StoredQuarantineItem {
  const controls = getCloudSyncControls();
  const db = getDatabase();
  return db.transaction((): StoredQuarantineItem => {
    const row = db.prepare("SELECT * FROM quarantine WHERE id = ? AND status = 'pending'")
      .get(id) as Record<string, unknown> | undefined;
    if (!row) return { payload: null, heldForScan: false, keptOnDevice: false };
    const entry = quarantineRowToSyncEntry(row);
    return {
      payload: prepareQuarantineSyncPayload(entry, controls),
      heldForScan: isHeldForScan(entry, controls),
      keptOnDevice: entry.memories === undefined,
    };
  })();
}

/** Plain words for the bulk sync response when it keeps back `count` rows. */
export function describeKeptOnDevice(count: number): string {
  return `The bulk sync kept back ${count} quarantine item${count === 1 ? '' : 's'}. `
    + 'It sends only eligible new memories and memory-file findings.';
}

/**
 * Map a persisted `quarantine` table row to a sync entry. A row that is not
 * positively known to be sendable gets no `memories`, so the gate refuses it.
 *
 * The sensitivity level comes from `reconstructQuarantineSensitivity`: the
 * live level when the row carries its audit link, and never lower than what
 * the stored text (raw, as the live pipeline paired it, or fully sanitised)
 * or its redaction evidence implies. The entry describes the row it is given.
 * It carries the stored text as-is; `prepareQuarantineSyncPayload` applies the
 * PII + credential redaction before anything leaves the device.
 */
export function quarantineRowToSyncEntry(row: Record<string, unknown>): QuarantineSyncEntry {
  const title = typeof row.original_title === 'string' ? row.original_title : undefined;
  const indicators: string[] = (() => {
    try {
      const parsed = JSON.parse((row.threat_indicators as string) ?? '[]');
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch { return []; }
  })();

  return {
    ...rowText(row),
    original_title: title,
    source_identifier: typeof row.source_identifier === 'string' ? row.source_identifier : 'unknown',
    reason: typeof row.reason === 'string' ? row.reason : 'Unknown reason',
    threat_indicators: indicators,
    anomaly_score: typeof row.anomaly_score === 'number' ? row.anomaly_score : 0,
    firewall_result: typeof row.firewall_result === 'string' ? row.firewall_result : 'QUARANTINE',
    project: rowProject(row),
    sensitivity_level: reconstructQuarantineSensitivity(row),
    memories: isKnownToBeSendable(row) ? [] : undefined,
  };
}

/**
 * Fire-and-forget: sends quarantined content to ShieldCortex cloud.
 * Never blocks, never throws. Failed requests are logged and queued for retry.
 *
 * Gating + redaction live in `prepareQuarantineSyncPayload` (shared with the
 * dashboard bulk route) — see that function for the rules applied.
 */
export function syncQuarantineToCloud(entry: QuarantineSyncEntry): void {
  const config = getCloudConfig();
  if (!config.cloudEnabled || !config.cloudApiKey) return;

  const payload = prepareQuarantineSyncPayload(entry);
  if (!payload) return;

  const url = `${config.cloudBaseUrl}/v1/quarantine/ingest`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);

  fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${config.cloudApiKey}`,
    },
    body: JSON.stringify(payload),
    signal: controller.signal,
  })
    .then((res) => {
      if (!res?.ok) {
        console.error(`[shieldcortex] Quarantine sync failed: HTTP ${res.status}`);
        try { enqueueFailedQuarantineSync(payload); } catch { /* non-critical */ }
      }
    })
    .catch((e: unknown) => {
      console.error('[shieldcortex] Quarantine sync failed:', e instanceof Error ? e.message : String(e));
      try { enqueueFailedQuarantineSync(payload); } catch { /* non-critical */ }
    })
    .finally(() => clearTimeout(timeout));
}
