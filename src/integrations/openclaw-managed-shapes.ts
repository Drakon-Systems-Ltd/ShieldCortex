/**
 * PR A r14 (TARS, binding): STRICT shapes for every object the managed-pin
 * check consumes, hand-mirrored from OpenClaw 2026.12.2's own schemas (no zod
 * dependency). A value counts as evidence only when it passes its shape here:
 *  - an unknown key is rejected (also where OpenClaw's zod `object()` would
 *    strip it or `.passthrough()` would keep it: a field newer than the
 *    mirrored schema may change what the object means, so it is unknown);
 *  - a required field must be present;
 *  - every present field must have its type (JSON `null` is not "absent");
 *  - an enum or literal must match exactly.
 * Any violation means "could not be checked" — in Doctor's pins row, the
 * repair's preflight and its postflight alike. Managed-pin evidence only:
 * main's shared readers do not use this module.
 *
 * Citations are to the OpenClaw 2026.12.2 package's `dist/` files.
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
/** zod `number()` (finite; JSON has no NaN or Infinity, a migrated SQL column can). */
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
/** zod `unknown()`: any value at all. */
const anything: Shape = () => true;

/**
 * A strict object: every key is `required` or `optional`, every required key
 * is present, and every present key passes its shape. `ignore` names keys
 * left out of the check entirely (only `$include` on another plugin's entry,
 * which OpenClaw resolves before it validates).
 */
function strict(required: Record<string, Shape>, optional: Record<string, Shape> = {}, ignore: readonly string[] = []): Shape {
  return (v) => {
    if (!isJsonObject(v)) return false;
    for (const k of Object.keys(v)) {
      if (ignore.includes(k)) continue;
      if (!own(required, k) && !own(optional, k)) return false;
    }
    for (const [k, s] of Object.entries(required)) if (!own(v, k) || !s(v[k])) return false;
    for (const [k, s] of Object.entries(optional)) if (own(v, k) && !s(v[k])) return false;
    return true;
  };
}

// ── openclaw.json `plugins` (zod-schema-C7sFMh7S.mjs:33) ─────────────────────
// plugins: strictObject({ enabled: boolean().optional(),
//   allow: array(string()).optional(), deny: array(string()).optional(),
//   load: strictObject({ paths: array(string()).optional() }).optional(),
//   slots: strictObject({ memory: string().optional(),
//                         contextEngine: string().optional() }).optional(),
//   entries: record(string(), PluginEntrySchema).optional() }).optional()

/** The keys `plugins` may hold (zod-schema-C7sFMh7S.mjs:33). */
export const PLUGINS_KEYS: readonly string[] = ['enabled', 'allow', 'deny', 'load', 'slots', 'entries'];
export const pluginsStringList: Shape = arrayOf(str);
/** `plugins.load` (zod-schema-C7sFMh7S.mjs:33): only an optional `paths`, a list of strings. */
export const PLUGINS_LOAD_KEYS: readonly string[] = ['paths'];
export const pluginsLoadShape: Shape = strict({}, { paths: arrayOf(str) });
/** `plugins.slots` (zod-schema-C7sFMh7S.mjs:33). */
export const pluginsSlotsShape: Shape = strict({}, { memory: str, contextEngine: str });

// PluginEntrySchema (zod-schema.root-support-cbigp4fq.mjs:7):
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
  hooks: strict({}, {
    allowPromptModification: bool,
    allowConversationAccess: bool,
    allowModelRequest: bool,
    timeoutMs: ENTRY_TIMEOUT_MS,
    timeouts: recordOf(ENTRY_TIMEOUT_MS),
  }),
  subagent: strict({}, { allowModelOverride: bool, allowedModels: arrayOf(str) }),
  llm: strict({}, {
    allowModelOverride: bool,
    allowedModels: arrayOf(str),
    allowedCompletionModels: arrayOf(str),
    allowAuthProfileOverride: bool,
    allowAgentIdOverride: bool,
  }),
  // Passed through untouched: its contents are the plugin's own settings.
  config: recordOf(anything),
};
/** This plugin's own entry: strict, `$include` not allowed (refused earlier as well). */
export const realtimePluginEntryShape: Shape = strict({}, PLUGIN_ENTRY_FIELDS);
/**
 * Another plugin's entry: the same strict shape, except that a top-level
 * `$include` is left out of the check — OpenClaw resolves it before it
 * validates, and what it includes cannot change this plugin's policy or
 * selection (PR A r5). Its sibling keys are still held to the shape.
 */
export const otherPluginEntryShape: Shape = strict({}, PLUGIN_ENTRY_FIELDS, ['$include']);

// ── openclaw.json `database` (zod-schema-C7sFMh7S.mjs:17) ────────────────────
// DatabaseConfigSchema = strictObject({ engine: enum(['sqlite','postgres']).optional(),
//   families: strictObject({ state, agent, workboard, logbook, 'team-reports':
//     DatabaseFamilySchema }).optional(), postgres: strictObject({...}).optional() })
// DatabaseFamilySchema = strictObject({ engine: DatabaseFamilyEngineSchema }).optional()
const DB_ENGINE = oneOf(['sqlite', 'postgres']);
const DB_FAMILY = strict({ engine: DB_ENGINE });
/**
 * The parts of `database` the state-backend check reads. `postgres` must be an
 * object; its own fields are not mirrored here (they do not choose the state
 * family's engine) — a residual, disclosed.
 */
export const databaseShape: Shape = strict({}, {
  engine: DB_ENGINE,
  families: strict({}, { state: DB_FAMILY, agent: DB_FAMILY, workboard: DB_FAMILY, logbook: DB_FAMILY, 'team-reports': DB_FAMILY }),
  postgres: isJsonObject,
});

// ── install records (zod-schema.installs-CV8ByVfb.mjs:3) ─────────────────────
// StrictPluginInstallRecordSchema = object({ ...InstallRecordShape,
//   source: union([InstallSourceSchema, literal('marketplace')]), ... }) — the
// map reader adds `.passthrough()` (plugin-install-record-map-BULaY3LO.mjs);
// here an unknown field is unknown (see the header).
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
export const installRecordShape: Shape = strict({ source: INSTALL_SOURCE }, {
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
  acceptedSurface: strict(Object.fromEntries(ACCEPTED_SURFACE_KEYS.map((k) => [k, arrayOf(str1)]))),
  // SourceSnapshotDigestsSchema: a record whose entries are [string().min(1),
  // strictObject({ contentDigest, dependencyClosureDigest: sha256 hex })].
  sourceSnapshotDigests: recordOf(strict({ contentDigest: sha256Hex, dependencyClosureDigest: sha256Hex }), str1),
});
/** The record map: an object; ONE bad record rejects the whole map (`parsePluginInstallRecordMap`). */
export const installRecordMapShape: Shape = recordOf(installRecordShape);

// ── the installed-plugin index (installed-plugin-index-store-7b12q3Yq.mjs:5) ─
const STRING_ARRAY = arrayOf(str);
const FILE_SIGNATURE = strict({ size: num, mtimeMs: num }, { ctimeMs: num });
// InstalledPluginIndexRecordSchema: the roster row.
export const rosterRowShape: Shape = strict(
  {
    pluginId: str,
    manifestPath: str,
    manifestHash: str,
    rootDir: str,
    origin: str,
    enabled: bool,
    startup: strict({ sidecar: bool, memory: bool, agentHarnesses: STRING_ARRAY }, { configPaths: STRING_ARRAY }),
    compat: STRING_ARRAY,
  },
  {
    installOwner: str,
    installOwnerAmbiguous: literal(true),
    packageName: str,
    packageVersion: str,
    installRecordHash: str,
    // `.optional().catch(void 0)`: OpenClaw drops a bad value instead of
    // rejecting the row, so any value passes here too.
    sourceAdmissions: anything,
    sourceSnapshot: anything,
    sourceSnapshotWarning: strict({ artifactPath: str, message: str }),
    packageInstall: anything,
    packageChannel: anything,
    packageBuild: strict({}, { bundledDist: bool }),
    contextEngineIds: STRING_ARRAY,
    doctorContractHash: str,
    doctorContractFile: FILE_SIGNATURE,
    manifestFile: FILE_SIGNATURE,
    format: str,
    bundleFormat: str,
    source: str,
    setupSource: str,
    packageJson: strict({ path: str, hash: str }, { fileSignature: FILE_SIGNATURE }),
    enabledByDefault: bool,
    enabledByDefaultOnPlatforms: STRING_ARRAY,
    syntheticAuthRefs: STRING_ARRAY,
    contributions: strict({
      channels: STRING_ARRAY,
      channelConfigs: STRING_ARRAY,
      providers: STRING_ARRAY,
      modelCatalogProviders: STRING_ARRAY,
      modelSupportPrefixes: STRING_ARRAY,
      modelSupportPatterns: STRING_ARRAY,
      autoEnableProviderIds: STRING_ARRAY,
      commandAliases: STRING_ARRAY,
      contracts: recordOf(STRING_ARRAY),
    }),
  },
);
// PluginDiagnosticSchema.
const diagnosticShape: Shape = strict(
  { level: oneOf(['warn', 'error']), message: str },
  { pluginId: str, source: str, code: str, configDisposition: literal('preserve'), errorCode: str, fixHint: str },
);
/**
 * InstalledPluginIndexSchema. `installRecords` is `unknown().optional()` in
 * the schema, but `parseInstalledPluginIndex` then requires a record map and
 * returns null otherwise, so here it must be an object (its records are judged
 * by {@link installRecordMapShape}, with their own reason).
 */
export const installedIndexShape: Shape = strict(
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
  { warning: str, workspaceDir: str, refreshReason: str, retiredSourceSnapshots: arrayOf(anything) },
);
/**
 * The `plugins.installedIndex` row's value: `{ revision, index }`
 * (`parseCachedInstalledPluginIndex` reads an object with a numeric
 * `revision` — `typeof` only, as there — and its `index`).
 */
export const machineStateIndexValueShape: Shape = strict({ revision: (v) => typeof v === 'number', index: installedIndexShape });
