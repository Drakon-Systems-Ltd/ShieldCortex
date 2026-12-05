/**
 * Shapes for every object the managed-pin check consumes, hand-mirrored from
 * OpenClaw 2026.12.2's own schemas (no zod dependency). A value counts as
 * evidence only when it passes its shape here. r15 (TARS, binding): each shape
 * mirrors native's ACCEPTANCE, object by object. Its mode tag says how:
 *  - `strict` — zod `strictObject` / `.strict()`: an unknown key is rejected;
 *  - `strip` — zod `object()` (or a hand reader that looks only at named
 *    keys): an unknown key is accepted and ignored;
 *  - `passthrough` — zod `.passthrough()` / `unknown()`: unknown keys (or any
 *    value) are accepted, and kept by OpenClaw;
 *  - `catch` — zod `.catch(...)`: any value is accepted (a bad one is dropped).
 * In every mode a declared key is checked exactly as native checks it: a
 * required key must be present, a present key must have its type (JSON `null`
 * is not "absent"), and an enum or literal must match exactly. A key accepted
 * and ignored is NEVER read by the managed-pin code: it reads only `pluginId`
 * and `rootDir` from a roster row and `installPath`, `sourcePath`, `version`,
 * `resolvedVersion` and `source` from an install record, all declared and
 * checked here. Any violation means "could not be checked" — in Doctor's pins
 * row, the repair's preflight and its postflight alike. Managed-pin evidence
 * only: main's shared readers do not use this module.
 *
 * Citations are to the OpenClaw 2026.12.2 package's `dist/` files
 * (`file:line:column`, as the files are minified).
 */

/** A predicate over one parsed JSON value. */
export type Shape = (v: unknown) => boolean;

const own = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

/** A JSON object (not an array, not null). */
export const isJsonObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v);

// ── combinators (zod's meaning, mirrored) ────────────────────────────────────
const str: Shape = (v) => typeof v === 'string';
/** zod `string().min(1)`. */
const str1: Shape = (v) => typeof v === 'string' && v.length > 0;
const bool: Shape = (v) => typeof v === 'boolean';
/** zod `number()` (finite; JSON has no NaN, a migrated SQL column can). */
const num: Shape = (v) => typeof v === 'number' && Number.isFinite(v);
/** zod `number().int().nonnegative()` (and `.safe()`). */
const nonNegInt: Shape = (v) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
/** zod `number().int().positive().max(n)`. */
const posIntMax = (max: number): Shape => (v) => typeof v === 'number' && Number.isSafeInteger(v) && v > 0 && v <= max;
const literal = (x: unknown): Shape => (v) => v === x;
const oneOf = (xs: readonly string[]): Shape => (v) => typeof v === 'string' && xs.includes(v);
const arrayOf = (item: Shape): Shape => (v) => Array.isArray(v) && v.every(item);
/** zod `record(key, value)`. */
const recordOf = (value: Shape, key: Shape = str): Shape => (v) =>
  isJsonObject(v) && Object.entries(v).every(([k, x]) => key(k) && value(x));
/** zod `unknown()` / `.catch(...)`: any value at all. */
const anything: Shape = () => true;

/** Every required key present and passing; every present optional key passing. */
function declared(v: Record<string, unknown>, required: Record<string, Shape>, optional: Record<string, Shape>): boolean {
  for (const [k, s] of Object.entries(required)) if (!own(v, k) || !s(v[k])) return false;
  for (const [k, s] of Object.entries(optional)) if (own(v, k) && !s(v[k])) return false;
  return true;
}

/**
 * Mode `strict` (zod `strictObject`): every key is `required` or `optional`,
 * and the declared keys pass. `ignore` names keys left out of the check
 * entirely (only `$include` on another plugin's entry, which OpenClaw
 * resolves before it validates).
 */
function strict(required: Record<string, Shape>, optional: Record<string, Shape> = {}, ignore: readonly string[] = []): Shape {
  return (v) => {
    if (!isJsonObject(v)) return false;
    for (const k of Object.keys(v)) {
      if (ignore.includes(k)) continue;
      if (!own(required, k) && !own(optional, k)) return false;
    }
    return declared(v, required, optional);
  };
}

/**
 * Mode `strip` (zod `object()`) or `passthrough` (zod `.passthrough()`): the
 * declared keys pass; any other key is accepted (OpenClaw strips or keeps it)
 * and is never read here.
 */
function open(required: Record<string, Shape>, optional: Record<string, Shape> = {}): Shape {
  return (v) => isJsonObject(v) && declared(v, required, optional);
}

// ── openclaw.json `plugins` (zod-schema-C7sFMh7S.mjs:33:11459) ───────────────
// plugins: strictObject({ enabled: boolean().optional(),
//   allow: array(string()).optional(), deny: array(string()).optional(),
//   load: strictObject({ paths: array(string()).optional() }).optional(),
//   slots: strictObject({ memory: string().optional(),
//                         contextEngine: string().optional() }).optional(),
//   entries: record(string(), PluginEntrySchema).optional() }).optional()

/** Mode `strict` — the keys `plugins` may hold (zod-schema-C7sFMh7S.mjs:33:11459). */
export const PLUGINS_KEYS: readonly string[] = ['enabled', 'allow', 'deny', 'load', 'slots', 'entries'];
export const pluginsStringList: Shape = arrayOf(str);
/** Mode `strict` — `plugins.load` (zod-schema-C7sFMh7S.mjs:33:11459): only an optional `paths`, a list of strings. */
export const PLUGINS_LOAD_KEYS: readonly string[] = ['paths'];
export const pluginsLoadShape: Shape = strict({}, { paths: arrayOf(str) });
/** Mode `strict` — `plugins.slots` (zod-schema-C7sFMh7S.mjs:33:11459). */
export const pluginsSlotsShape: Shape = strict({}, { memory: str, contextEngine: str });

// PluginEntrySchema (zod-schema.root-support-cbigp4fq.mjs:7:2722):
// strictObject({ enabled, allowMetrics, memoryBackend: boolean().optional(),
//   hooks: strictObject({ allowPromptModification, allowConversationAccess,
//     allowModelRequest: boolean().optional(),
//     timeoutMs: number().int().positive().max(6e5).optional(),
//     timeouts: record(string(), number().int().positive().max(6e5)).optional() }).optional(),
//   subagent: strictObject({ allowModelOverride: boolean().optional(),
//     allowedModels: array(string()).optional() }).optional(),
//   llm: strictObject({ allowModelOverride: boolean().optional(),
//     allowedModels, allowedCompletionModels: array(string()).optional(),
//     allowAuthProfileOverride, allowAgentIdOverride: boolean().optional() }).optional(),
//   config: record(string(), unknown()).optional() })
const ENTRY_TIMEOUT_MS = posIntMax(600_000);
const PLUGIN_ENTRY_FIELDS: Record<string, Shape> = {
  enabled: bool,
  allowMetrics: bool,
  memoryBackend: bool,
  // Mode `strict`.
  hooks: strict({}, {
    allowPromptModification: bool,
    allowConversationAccess: bool,
    allowModelRequest: bool,
    timeoutMs: ENTRY_TIMEOUT_MS,
    timeouts: recordOf(ENTRY_TIMEOUT_MS),
  }),
  // Mode `strict`.
  subagent: strict({}, { allowModelOverride: bool, allowedModels: arrayOf(str) }),
  // Mode `strict`.
  llm: strict({}, {
    allowModelOverride: bool,
    allowedModels: arrayOf(str),
    allowedCompletionModels: arrayOf(str),
    allowAuthProfileOverride: bool,
    allowAgentIdOverride: bool,
  }),
  // Mode `passthrough` — `record(string(), unknown())`: the plugin's own settings, never read here.
  config: recordOf(anything),
};
/** Mode `strict` — this plugin's own entry; `$include` not allowed (refused earlier as well). */
export const realtimePluginEntryShape: Shape = strict({}, PLUGIN_ENTRY_FIELDS);
/**
 * Mode `strict` — another plugin's entry: the same shape, except that a
 * top-level `$include` is left out of the check — OpenClaw resolves it before
 * it validates, and what it includes cannot change this plugin's policy or
 * selection (PR A r5). Its sibling keys are still held to the shape.
 */
export const otherPluginEntryShape: Shape = strict({}, PLUGIN_ENTRY_FIELDS, ['$include']);

// ── openclaw.json `database` (zod-schema-C7sFMh7S.mjs:17:696) ────────────────
// DatabaseConfigSchema = strictObject({ engine: enum(['sqlite','postgres']).optional(),
//   families: strictObject({ state, agent, workboard, logbook, 'team-reports':
//     DatabaseFamilySchema }).optional(), postgres: strictObject({...}).optional() })
// DatabaseFamilySchema = strictObject({ engine: DatabaseFamilyEngineSchema }).optional()
const DB_ENGINE = oneOf(['sqlite', 'postgres']);
/** Mode `strict`. */
const DB_FAMILY = strict({ engine: DB_ENGINE });
/**
 * Mode `strict` — the parts of `database` the state-backend check reads.
 * `postgres` (`strict` in native) must be an object; its own fields are not
 * mirrored here (they do not choose the state family's engine) — a residual,
 * disclosed.
 */
export const databaseShape: Shape = strict({}, {
  engine: DB_ENGINE,
  families: strict({}, { state: DB_FAMILY, agent: DB_FAMILY, workboard: DB_FAMILY, logbook: DB_FAMILY, 'team-reports': DB_FAMILY }),
  postgres: isJsonObject,
});

// ── install records (zod-schema.installs-CV8ByVfb.mjs:3:2194) ────────────────
// StrictPluginInstallRecordSchema = object({ ...InstallRecordShape,
//   source: union([InstallSourceSchema, literal('marketplace')]), ... }), read
// as `StrictPluginInstallRecordSchema.passthrough()`
// (plugin-install-record-map-BULaY3LO.mjs:3:65): unknown fields are kept.
const INSTALL_SOURCE = oneOf(['npm', 'archive', 'path', 'clawhub', 'git', 'marketplace']);
const RECORD_STRING_FIELDS = [
  'spec', 'sourcePath', 'installPath', 'version', 'resolvedName', 'resolvedVersion', 'resolvedSpec', 'integrity', 'shasum',
  'resolvedAt', 'installedAt', 'clawhubUrl', 'clawhubPackage', 'clawhubTrustScanStatus', 'clawhubTrustModerationState',
  'clawhubTrustCheckedAt', 'clawhubTrustAcknowledgedAt', 'npmIntegrity', 'npmShasum', 'npmTarballName', 'clawpackSha256',
  'clawpackManifestSha256', 'gitUrl', 'gitRef', 'gitCommit', 'marketplaceName', 'marketplaceSource', 'marketplacePlugin',
  'acceptedSurfaceHash', 'acceptedSurfaceAt', 'acceptedSurfaceIntegrity',
] as const;
const SHA256_HEX = /^[a-f0-9]{64}$/;
const sha256Hex: Shape = (v) => typeof v === 'string' && SHA256_HEX.test(v);
const ACCEPTED_SURFACE_KEYS = ['channels', 'providers', 'tools', 'contracts', 'hooks', 'mcpServers', 'cliCommands', 'cliBackends', 'skills', 'dangerousConfigFlags'] as const;
/** Mode `passthrough` — one install record. */
export const installRecordShape: Shape = open({ source: INSTALL_SOURCE }, {
  ...Object.fromEntries(RECORD_STRING_FIELDS.map((k) => [k, str])),
  clawhubFamily: oneOf(['code-plugin', 'bundle-plugin']),
  clawhubChannel: oneOf(['official', 'community', 'private']),
  clawhubTrustDisposition: oneOf(['clean', 'review-recommended', 'review-required', 'blocked']),
  clawhubTrustReasons: arrayOf(str),
  clawhubTrustPending: bool,
  clawhubTrustStale: bool,
  artifactKind: oneOf(['legacy-zip', 'npm-pack']),
  artifactFormat: oneOf(['zip', 'tgz']),
  clawpackSpecVersion: nonNegInt,
  clawpackSize: nonNegInt,
  contextEngineIdsByPlugin: recordOf(arrayOf(str1), str1),
  // Mode `strict` — `acceptedSurface: strictObject({...})`.
  acceptedSurface: strict(Object.fromEntries(ACCEPTED_SURFACE_KEYS.map((k) => [k, arrayOf(str1)]))),
  // SourceSnapshotDigestsSchema: a record whose entries are [string().min(1),
  // strictObject({ contentDigest, dependencyClosureDigest: sha256 hex })] —
  // mode `strict` per entry.
  sourceSnapshotDigests: recordOf(strict({ contentDigest: sha256Hex, dependencyClosureDigest: sha256Hex }), str1),
});
/** The record map: an object; ONE bad record rejects the whole map (`parsePluginInstallRecordMap`, plugin-install-record-map-BULaY3LO.mjs:3). */
export const installRecordMapShape: Shape = recordOf(installRecordShape);

/**
 * r16 (Sol r14 B1): a record as OpenClaw 2026.12.2 USES it, after
 * `parsePluginInstallRecord` (plugin-install-record-map-BULaY3LO.mjs:3): each
 * of its NORMALIZED_STRING_FIELDS (the same list as {@link RECORD_STRING_FIELDS})
 * is trimmed, and deleted when that leaves it empty; `clawhubTrustReasons` is
 * trimmed member by member, empty members dropped, and deleted when none is
 * left. Applied after {@link installRecordShape} has accepted the raw record
 * (native validates first, then normalises); a value that is not a string is
 * left as it is. Returns a copy; anything that is not an object is returned
 * unchanged. `source` is not normalised (native checks it exactly against
 * its enum).
 */
export function normalizeInstallRecord(record: unknown): unknown {
  if (!isJsonObject(record)) return record;
  const out: Record<string, unknown> = { ...record };
  for (const k of RECORD_STRING_FIELDS) {
    const v = out[k];
    if (typeof v !== 'string') continue;
    const t = v.trim();
    if (t) out[k] = t;
    else delete out[k];
  }
  if (Array.isArray(out.clawhubTrustReasons)) {
    const reasons = out.clawhubTrustReasons.map((r) => (typeof r === 'string' ? r.trim() : r)).filter((r) => r !== '');
    if (reasons.length > 0) out.clawhubTrustReasons = reasons;
    else delete out.clawhubTrustReasons;
  }
  return out;
}

/** r16: every record of a record map normalised as {@link normalizeInstallRecord}. */
export function normalizeInstallRecordMap(records: unknown): unknown {
  if (!isJsonObject(records)) return records;
  return Object.fromEntries(Object.entries(records).map(([k, r]) => [k, normalizeInstallRecord(r)]));
}

// ── the installed-plugin index (installed-plugin-index-store-7b12q3Yq.mjs:5) ─
// Every object schema below is zod `object()`: mode `strip`.
const STRING_ARRAY = arrayOf(str);
/** Mode `strip` — InstalledPluginFileSignatureSchema (:5:585). */
const FILE_SIGNATURE = open({ size: num, mtimeMs: num }, { ctimeMs: num });
/** Mode `strip` — InstalledPluginIndexStartupSchema (:5:47). */
const STARTUP = open({ sidecar: bool, memory: bool, agentHarnesses: STRING_ARRAY }, { configPaths: STRING_ARRAY });
/** Mode `strip` — InstalledPluginIndexContributionSchema (:5:206). */
const CONTRIBUTIONS = open({
  channels: STRING_ARRAY,
  channelConfigs: STRING_ARRAY,
  providers: STRING_ARRAY,
  modelCatalogProviders: STRING_ARRAY,
  modelSupportPrefixes: STRING_ARRAY,
  modelSupportPatterns: STRING_ARRAY,
  autoEnableProviderIds: STRING_ARRAY,
  commandAliases: STRING_ARRAY,
  contracts: recordOf(STRING_ARRAY),
});
/**
 * Mode `strip` — InstalledPluginIndexRecordSchema, the roster row (:5:695).
 * OpenClaw fills several sub-objects from the plugin's own package content
 * (`buildInstalledPluginIndexRecords`, installed-plugin-index-D3kWvWxW.mjs:17:5303:
 * `packageBuild` is a clone of `package.json` `openclaw.build`, which real
 * plugins fill with `openclawVersion`, `workerEntries`, `staticAssets`, ...),
 * so their unknown keys are accepted (r15, Opus r13 BLOCKER-1).
 */
export const rosterRowShape: Shape = open(
  {
    pluginId: str,
    manifestPath: str,
    manifestHash: str,
    rootDir: str,
    origin: str,
    enabled: bool,
    startup: STARTUP,
    compat: STRING_ARRAY,
  },
  {
    installOwner: str,
    installOwnerAmbiguous: literal(true),
    packageName: str,
    packageVersion: str,
    installRecordHash: str,
    // Mode `catch` — `record(...).optional().catch(void 0)`: a bad value is dropped, the row kept.
    sourceAdmissions: anything,
    // Mode `passthrough` — `unknown().optional()`.
    sourceSnapshot: anything,
    // Mode `strip`.
    sourceSnapshotWarning: open({ artifactPath: str, message: str }),
    // Mode `passthrough` — `unknown().optional()`.
    packageInstall: anything,
    // Mode `passthrough` — `unknown().optional()`.
    packageChannel: anything,
    // Mode `strip` — `object({ bundledDist: boolean().optional() })` (:5:1217).
    packageBuild: open({}, { bundledDist: bool }),
    contextEngineIds: STRING_ARRAY,
    doctorContractHash: str,
    doctorContractFile: FILE_SIGNATURE,
    manifestFile: FILE_SIGNATURE,
    format: str,
    bundleFormat: str,
    source: str,
    setupSource: str,
    // Mode `strip`.
    packageJson: open({ path: str, hash: str }, { fileSignature: FILE_SIGNATURE }),
    enabledByDefault: bool,
    enabledByDefaultOnPlatforms: STRING_ARRAY,
    syntheticAuthRefs: STRING_ARRAY,
    contributions: CONTRIBUTIONS,
  },
);
/** Mode `strip` — PluginDiagnosticSchema (:5:2107). */
const diagnosticShape: Shape = open(
  { level: oneOf(['warn', 'error']), message: str },
  { pluginId: str, source: str, code: str, configDisposition: literal('preserve'), errorCode: str, fixHint: str },
);
/**
 * Mode `strip` — InstalledPluginIndexSchema (:5:2399). `installRecords` is
 * `unknown().optional()` in the schema, but `parseInstalledPluginIndex` then
 * requires a record map and returns null otherwise, so here it must be an
 * object (its records are judged by {@link installRecordMapShape}, with their
 * own reason).
 */
export const installedIndexShape: Shape = open(
  {
    version: literal(1),
    hostContractVersion: str,
    compatRegistryVersion: str,
    migrationVersion: literal(1),
    policyHash: str,
    generatedAtMs: num,
    installRecords: isJsonObject,
    plugins: arrayOf(rosterRowShape),
    diagnostics: arrayOf(diagnosticShape),
  },
  // Mode `passthrough` for each retired snapshot — `array(unknown())`.
  { warning: str, workspaceDir: str, refreshReason: str, retiredSourceSnapshots: arrayOf(anything) },
);
/**
 * Mode `strip` — the `plugins.installedIndex` row's value `{ revision, index }`
 * (`parseCachedInstalledPluginIndex`, installed-plugin-index-store-7b12q3Yq.mjs:5,
 * reads only `revision` and `index`). r15 (Opus r13 NIT-1): `revision` must be a
 * FINITE number. The migrated value is JSON-stringified by OpenClaw first
 * (managed-handoff-runtime.mjs:137271–137274), turning NaN into `null`, which
 * its `typeof … === 'number'` check refuses. A stored `1e999` (Infinity) is
 * refused here although that check would pass it: stricter than native,
 * disclosed — OpenClaw never writes one.
 */
export const machineStateIndexValueShape: Shape = open({ revision: num, index: installedIndexShape });
