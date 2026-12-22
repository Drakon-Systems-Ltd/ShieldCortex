/**
 * #412 — closed tool-input schemas on the enforcement path.
 *
 * Downstream extractors (extractCommand/path/url) used to read an open bag.
 * Unknown nested keys or smuggled shapes could carry security-relevant data
 * that was never intended for the guard. This module:
 *   1. Accepts only plain objects
 *   2. For known tool families, allows a closed key set (+ optional nested
 *      objects validated recursively)
 *   3. Rejects unknown keys (fail closed) when `mode: 'enforce'`
 *   4. In `mode: 'annotate'` (default for hash/approve stability), strips
 *      unknown keys but never invents values — EXCEPT the extractor keys
 *      (see EXTRACTOR_KEYS), which always survive so annotate cannot blind
 *      the guard on non-exec surfaces such as `Workflow.script`
 *
 * ── Native contract drift ──────────────────────────────────────────────────
 *
 * The closed bag was doing two jobs at once. Job A — evidence discipline: make
 * sure a command-bearing key on a delegation tool gets SCANNED rather than
 * read-short-circuited. Load-bearing, kept. Job B — novelty rejection: deny any
 * key not enumerated when the contract was last measured. Job B is a staleness
 * alarm wired to the deny path, and it caused a card storm on ordinary work
 * every time a host shipped a field (13 of `sessions_spawn`'s 28 live fields
 * denied; three hand-widenings in a row: #436, #445, and this one).
 *
 * For EXACT-SPECIAL native contracts only, the unknown-key verdict is now split
 * by SCANNABILITY rather than by membership:
 *
 *   - unknown key IN `GUARD_EVIDENCE_KEYS` → unchanged. `UNKNOWN_KEYS`, fail
 *     closed, raw-evidence rescan; a spawn that grows a `command` or `argv` is
 *     precisely the smuggle this module exists to catch, and an `argv` wipe
 *     stays catastrophic and doorless.
 *   - unknown key OUTSIDE it → dropped BEFORE nested validation and before any
 *     extractor, the call proceeds, and the key NAME (never its value) is
 *     returned in `strippedKeys` as a bounded contract-drift observation.
 *
 * The two Hermes contracts opt OUT of that split: `hermes.terminal` and
 * `hermes.process_manage` set `rejectUnknown`, so every undeclared key there is
 * still `UNKNOWN_KEYS` (#1295).
 *
 * Inertness is decided by ShieldCortex's OWN reader lists, so a caller cannot
 * nominate its key as inert. A dropped key is never forwarded, never granted
 * semantics, and can never widen a verdict — it just stops minting cards.
 */

export type ToolInputMode = 'enforce' | 'annotate';

export interface ToolInputValidationOk {
  ok: true;
  args: Record<string, unknown>;
  strippedKeys: string[];
}

export interface ToolInputValidationErr {
  ok: false;
  reason: string;
  code: 'NOT_OBJECT' | 'UNKNOWN_KEYS' | 'NESTED_INVALID' | 'TYPE_COERCION' | 'MISSING_HANDLE';
  unknownKeys?: string[];
}

export type ToolInputValidation = ToolInputValidationOk | ToolInputValidationErr;

/**
 * ── Canonical extractor/evidence key lists ─────────────────────────────────
 *
 * ShieldCortex's OWN readers, in one place. `tool-action-guard.ts` imports
 * these arrays rather than restating them, so "which keys does a scanner
 * actually read?" has exactly one answer and a contract fold cannot be built
 * against a stale copy. ORDER IS LOAD-BEARING: `pickString` is first-wins.
 *
 * Nothing here is caller-supplied. A tool cannot nominate its key into (or out
 * of) these lists — that is what keeps the drift fold below from becoming
 * "trust the payload's own idea of what is inert".
 */
export const COMMAND_KEYS = [
  'command', 'cmd', 'script', 'code', 'input', 'shell', 'run',
] as const;

export const PATH_KEYS = [
  'path', 'file_path', 'filePath', 'file', 'target', 'destination', 'dir', 'directory',
] as const;

export const URL_KEYS = ['url', 'uri', 'endpoint', 'href', 'host', 'to', 'cc', 'bcc'] as const;

/**
 * Recipient keys whose LIVE contract is `string | string[]`. Gmail's
 * `send_message`/`reply`/`forward` all declare `to`/`cc`/`bcc` as arrays of
 * addresses, and `to` sits in `URL_KEYS` (it is an egress destination), so the
 * blanket "a scanned key must be a string" rule below denied every real
 * multi-recipient send as `NESTED_INVALID`.
 *
 * This is a per-KEY relaxation, not a per-TYPE one: `url`/`uri`/`endpoint`/
 * `href`/`host` stay string-only, so "URL evidence may be an array" remains
 * false everywhere except the three recipient spellings. The array itself is
 * still shape-checked — every element must be a string and the list is bounded
 * — and the elements are still read by `extractUrl`, so a smuggled exfil
 * destination is weighed exactly as the single-string spelling is.
 */
export const RECIPIENT_LIST_KEYS: ReadonlySet<string> = new Set(['to', 'cc', 'bcc']);

/** Longest recipient list accepted. Beyond this the shape is not a live send. */
export const RECIPIENT_LIST_MAX = 256;

/** Longest list an `ExactSpecialSchema.stringListFields` field accepts. Same bound as recipients. */
export const STRING_LIST_MAX = RECIPIENT_LIST_MAX;

export const WRITE_CONTENT_KEYS = [
  'new_string', 'content', 'contents', 'file_text', 'body', 'text',
] as const;

/** Command-bearing aliases the schema-failure recovery pass must union-scan. */
export const COMMAND_EVIDENCE_KEYS = [...COMMAND_KEYS, 'args', 'argv'] as const;

/** Keys `hasOutboundData` consults to decide a network call carries a payload. */
export const OUTBOUND_DATA_KEYS = [
  'body', 'data', 'json', 'form', 'payload', 'formData', 'files',
] as const;

/** Keys `hasOutboundData` consults for the HTTP verb. */
export const OUTBOUND_METHOD_KEYS = ['method', 'httpMethod', 'verb'] as const;

/** Process-stream keys carried into the exec bag and scanned as strings. */
export const STREAM_KEYS = ['stdin', 'stdout', 'stderr', 'env'] as const;

/**
 * EVERY key any ShieldCortex reader consults by name — the union of the lists
 * above. This is the fail-closed floor for the exact-special contract fold:
 * an UNDECLARED key in this set is never inert, because a scanner would have
 * read it. `command`/`cmd`/`script`/`run`/`args`/`argv`/`path`/`url` and every
 * other extractor alias therefore keep the pre-fold behaviour byte for byte —
 * `UNKNOWN_KEYS`, raw-evidence rescan, catastrophic stays terminal.
 */
export const GUARD_EVIDENCE_KEYS: ReadonlySet<string> = new Set<string>([
  ...COMMAND_KEYS,
  ...PATH_KEYS,
  ...URL_KEYS,
  ...WRITE_CONTENT_KEYS,
  ...COMMAND_EVIDENCE_KEYS,
  ...OUTBOUND_DATA_KEYS,
  ...OUTBOUND_METHOD_KEYS,
  ...STREAM_KEYS,
  'old_string',
]);

const EXEC_KEYS = new Set<string>([
  ...COMMAND_KEYS,
  'description', 'timeout', 'run_in_background', 'dangerouslyDisableSandbox',
  'cwd', 'working_directory', 'env',
  'stdin', 'stdout', 'stderr', 'args', 'argv',
]);

const WRITE_KEYS = new Set<string>([
  ...PATH_KEYS,
  'old_string', ...WRITE_CONTENT_KEYS,
  'description',
  // Non-exec tools may still carry these keys; extractors + field discipline decide weight.
  ...COMMAND_KEYS,
]);

const READ_KEYS = new Set([
  'path', 'file_path', 'filePath', 'file', 'target', 'offset', 'limit', 'description',
]);

const NETWORK_KEYS = new Set<string>([
  ...URL_KEYS, 'method', 'headers', 'body',
  'query', 'description', 'timeout',
]);

const MEMORY_KEYS = new Set([
  'title', 'content', 'query', 'category', 'type', 'project', 'tags', 'limit',
  'importance', 'scope', 'transferable', 'memoryPurpose', 'memoryScope',
  'source', 'sourceType', 'sourceIdentifier', 'sessionId', 'agentId', 'workspaceDir',
  'includeDecayed', 'includeGlobal', 'mode', 'id', 'memoryId',
]);

/**
 * Keys the downstream extractors (extractCommand / extractPath / extractUrl /
 * extractWriteContent) actually read. Stripping one of these in annotate mode
 * blinds the guard: `Workflow.script` carrying a force-push scanned clean and
 * returned `allow`. These survive annotate for EVERY family, and must be
 * strings — a smuggled object/array here is fail-closed, not silently ignored.
 */
const EXTRACTOR_KEYS = new Set<string>([
  ...COMMAND_KEYS, ...PATH_KEYS, ...URL_KEYS,
  'stdin', 'old_string', ...WRITE_CONTENT_KEYS,
]);

/** Command/path/url keys the scanners actually read as strings. Object/array here is fail-closed. Messaging `content`/`body`/`text` are NOT in this set — Block Kit payloads must not trip the guard. */
const STRING_SCAN_KEYS = new Set<string>([
  ...COMMAND_KEYS, 'stdin', ...PATH_KEYS, ...URL_KEYS,
]);

const UNKNOWN_FAMILY_KEYS = new Set<string>([
  'description', 'timeout', 'title', 'name', 'id',
  // Messaging / notification tools: free-form body is data, not shell (field discipline).
  'content', 'message', 'text', 'body', 'channel', 'to', 'cc', 'bcc', 'subject',
  // Extractor keys may appear on unknown tools; keep for scan, do not invent semantics.
  ...COMMAND_KEYS,
  'path', 'file_path', 'filePath', 'file', 'url', 'uri',
]);

/**
 * #436 — Claude Code's own background-shell CONTROL plane. `BashOutput` reads
 * an already-running shell's buffered output; `KillShell`/`KillBash` stop it.
 * Neither starts an OS process: the originating `Bash` call was scanned when it
 * was made. Their handle keys (`bash_id`/`shell_id`/`task_id`) are absent from
 * EXEC_KEYS, so the substring `bash`/`shell` match sent every live control call
 * to `invalid_tool_input` — a hard block on the guard's own read-and-stop path.
 *
 * The schema stays CLOSED and deliberately omits every exec key: a control tool
 * must not be able to smuggle a command through this bag. Nothing here is added
 * to EXEC_KEYS, so real `Bash` enforcement is untouched.
 */
interface ShellControlSchema {
  /** Closed allowed-key set. */
  allowed: Set<string>;
  /** At least one of these must carry a non-empty string, else fail closed. */
  handles: string[];
  /**
   * Per-field primitive type; absent means `'string'`. The live host
   * contract for `TaskOutput` requires `block: boolean` and `timeout: number`
   * beside `task_id`, so the blanket string rule below denied every real call.
   * Types stay EXACT: an array, an object, or a coerced `'true'` in one of
   * these fields fails closed exactly as a non-string handle does.
   */
  fieldTypes?: Record<string, 'string' | 'boolean' | 'number'>;
  /**
   * Inclusive numeric bounds for a `'number'` field, copied from the host's own
   * JSON Schema. `Number.isFinite` alone accepted `-1` and `600001`, neither of
   * which the host will ever send: the contract is a RANGE, and a bag that
   * claims to be the live contract has to enforce the whole of it. Out of range
   * fails closed like any other shape the host cannot produce.
   */
  numericRanges?: Record<string, { min: number; max: number }>;
}

/**
 * P0 reviewed host contracts. These are exact spellings, not suffix/pattern
 * matches: an unrelated third-party `*_spawn` / `*run*` tool must retain the
 * old fail-closed family behaviour.
 *
 * NATIVE SPELLINGS ONLY. The `mcp__web__run` / `mcp__openclaw__sessions_spawn`
 * / `mcp__collaboration__spawn_agent` spellings used to sit here, which handed
 * any MCP server that chose one of those names a reviewed contract on the
 * strength of caller-supplied identity. They are gone. After this exact lookup,
 * every syntactically MCP-fronted name resolves to the `unknown` schema family:
 * harmless structured host fields are stripped from the guard view, while the
 * shared raw-evidence pass still scans command/cmd/script/run/args/argv before
 * schema handling. That is neither trusted identity nor an open schema.
 */
interface ExactSpecialSchema {
  /** Closed set of DECLARED host fields. */
  allowed: ReadonlySet<string>;
  /**
   * For a contract measured PER HOST VERSION: which revision `allowed` is, and
   * how it was selected for the host that made the call. Carried into the
   * drift observation so a dropped key is reported WITH the reason the
   * judging revision might be stale (#594). Absent on single-revision bags.
   */
  revision?: ResolvedContractRevision;
  /**
   * Declared fields whose VALUE no ShieldCortex reader ever consults, and whose
   * live shape `validateNested` cannot express. `sessions_spawn.outputSchema`
   * is an arbitrary caller-authored JSON Schema (`Type.Record(String, Unknown)`)
   * — nested two deep, so it tripped `NESTED_INVALID` even once its key was
   * allowed. These are DROPPED before nested validation and before any
   * extractor: deleted, not judged. Declared, so this is not drift.
   */
  inert?: Set<string>;
  family: 'read' | 'network' | 'exec';
  /**
   * Per-field primitive type for DECLARED fields whose live contract is not a
   * string — the same discipline `ShellControlSchema` uses for `TaskOutput`'s
   * `{block: boolean, timeout: number}`. Unlike the control bag there is NO
   * `'string'` default here: an exact-special contract may legitimately declare
   * an array field (`process.keys`, `process.hex`), so an undeclared type means
   * "shape-checked by `validateNested` as before", not "must be a string".
   * A declared type stays EXACT — a coerced `'true'` or a `['x']` in a boolean
   * field is a shape the host cannot send, and fails closed.
   */
  fieldTypes?: Record<string, 'string' | 'boolean' | 'number'>;
  /**
   * Typed fields where a supplied `null` or `''` fails the type check instead
   * of counting as absent. See `OPENCLAW_EXEC_PRESENCE_TYPED`.
   */
  presenceTyped?: ReadonlySet<string>;
  /** Declared whole-number fields and their inclusive floor, if any. No ceiling. */
  integerFields?: Record<string, { min?: number }>;
  /**
   * Declared fields that carry a flat list of strings, bounded by
   * `STRING_LIST_MAX`. `orBoolean` also accepts a plain boolean.
   */
  stringListFields?: Record<string, { orBoolean: boolean }>;
  /**
   * When true, EVERY undeclared key is `UNKNOWN_KEYS`, not only the ones a
   * scanner would read. Absent keeps the drop-and-report drift rule.
   */
  rejectUnknown?: boolean;
  /** Stable label for the contract-drift observation. Never a payload value. */
  contract: string;
}

const WEB_RUN_KEYS = new Set<string>([
  'search_query', 'open', 'click', 'find', 'image_query', 'calculator',
  'weather', 'finance', 'sports', 'time', 'response_length',
]);

/**
 * ── The OpenClaw `sessions_spawn` contract, PER HOST VERSION (ADR-002 §5C, #594) ──
 *
 * One flat bag was the fourth-widening trap: every host schema move was met by
 * a hand-widening (#436, #445, the 13-of-28 round), and between widenings the
 * host declared fields the bag did not carry, so ordinary coordinator dispatch
 * (`expectsCompletionMessage`) wrote a CONTRACT DRIFT warning on every routine
 * call — a channel the operator learns to ignore, which is how the next real
 * move goes unnoticed.
 *
 * The contract is now a table of MEASURED REVISIONS, ascending by host version.
 * Each revision is the declared top-level field set of
 * `createSessionsSpawnToolSchema` with every capability flag on — the base
 * block, the swarm block, `VISIBLE_SESSIONS_SPAWN_SCHEMA`, the attachment block
 * and the ACP block. The revision that judges a call is SELECTED from the host
 * version the plugin detects (`setNativeHostVersion`); see
 * {@link resolveOpenClawSpawnContract} for the selection rule. Nothing is
 * guessed upward: a host newer than every measurement is judged by the newest
 * revision and the observation SAYS SO, so a drifted key on such a host reads
 * as "re-measure", not as noise.
 *
 * `scripts/native-contracts/openclaw-sessions-spawn.json` is the measurement
 * record these revisions are transcribed from, and
 * `scripts/measure-native-contract.mjs` regenerates a revision from a host's
 * shipped `dist` schema. `native-contract-per-host-version-594.test.ts` pins
 * this table to the record, so a revision cannot be edited here without a
 * measurement landing there first.
 *
 * Not one key in any revision is a GUARD_EVIDENCE_KEY — the invariant that
 * makes the whole contract inert to the scanners, pinned per revision.
 */
export interface MeasuredContractRevision {
  /** The host version string the fields were measured at (CalVer `YYYY.M.D`). */
  hostVersion: string;
  /** Declared top-level field names at that version. */
  keys: ReadonlySet<string>;
}

const OPENCLAW_SPAWN_REVISIONS: readonly MeasuredContractRevision[] = [
  {
    // Measured from the released 2026.8.1 package's shipped
    // `dist/sessions-spawn-tool-*.js` (28 fields). The earlier hand-transcribed
    // bag carried `category` (an internal gateway mapping, never a declared
    // input) and `timeoutSeconds` (another tool's field) and lacked `group`;
    // the measurement corrected all three (#595 review). Floor revision for
    // anything older.
    hostVersion: '2026.8.1',
    keys: new Set<string>([
      'task', 'taskName', 'label', 'runtime', 'agentId', 'model',
      'runTimeoutSeconds', 'thinking', 'cwd', 'thread', 'mode', 'cleanup',
      'sandbox', 'context', 'lightContext',
      // swarm block (config-gated upstream)
      'collect', 'outputSchema', 'fastMode', 'groupId',
      // visible-session family
      'visible', 'group', 'worktree', 'worktreeName', 'worktreeBaseRef',
      'attachments', 'attachAs',
      // ACP block (config-gated upstream)
      'resumeSessionId', 'streamTo',
    ]),
  },
  {
    // Measured from the shipped `dist/sessions-spawn-tool-*.mjs` on 26 Sep
    // 2026 (33 fields): `expectsCompletionMessage`, `completionTarget`,
    // `projectId`, `projectGitUrl` and `placement` are declared in addition to
    // the 2026.8.1 set; no field has been removed between the two.
    hostVersion: '2026.9.6',
    keys: new Set<string>([
      'task', 'taskName', 'label', 'runtime', 'agentId', 'model',
      'runTimeoutSeconds', 'thinking', 'cwd', 'thread', 'mode', 'cleanup',
      'expectsCompletionMessage', 'completionTarget',
      'sandbox', 'context', 'lightContext',
      // swarm block (config-gated upstream)
      'collect', 'outputSchema', 'fastMode', 'groupId',
      // visible-session family
      'placement', 'visible', 'group', 'projectId', 'projectGitUrl',
      'worktree', 'worktreeName', 'worktreeBaseRef',
      'attachments', 'attachAs',
      // ACP block (config-gated upstream)
      'resumeSessionId', 'streamTo',
    ]),
  },
];

/** The measured revisions, oldest first, as plain arrays — for the record pin test. */
export function measuredOpenClawSpawnRevisions(): { hostVersion: string; keys: string[] }[] {
  return OPENCLAW_SPAWN_REVISIONS.map((r) => ({ hostVersion: r.hostVersion, keys: [...r.keys].sort() }));
}

/**
 * How a revision was chosen for the host that made the call:
 *   - `exact`        the host version equals a measured revision;
 *   - `floor`        the host lies BETWEEN measurements; judged by the nearest
 *                    older revision, so a field the host added since is
 *                    reported as drift — correctly, and with this reason;
 *   - `beyond`       the host is NEWER than every measurement; judged by the
 *                    newest revision. Drift here means "re-measure";
 *   - `below`        the host is OLDER than every measurement; judged by the
 *                    oldest revision;
 *   - `unknown-host` no usable host version; judged by the UNION of measured
 *                    revisions, so no measured field is reported and only a
 *                    field no measured host ever declared is.
 * The selection never widens a verdict: whichever revision judges the call,
 * an undeclared key is dropped and reported, and an evidence key is
 * fail-closed, exactly as before.
 */
export type ContractRevisionSelection = 'exact' | 'floor' | 'beyond' | 'below' | 'unknown-host';

export interface ResolvedContractRevision {
  /** The revision(s) that judged the call: a version, or `union:<v1>,<v2>` for `unknown-host`. */
  measuredAt: string;
  /** The host version the selection was made for (bounded, neutralised), or null. */
  hostVersion: string | null;
  selection: ContractRevisionSelection;
  keys: ReadonlySet<string>;
}

/** Longest host version string carried into an observation. Host-supplied text; bound it. */
const HOST_VERSION_MAX_LEN = 32;
const HOST_VERSION_CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;

/**
 * CalVer / semver-shaped comparison: exactly three numeric parts and an
 * optional `-prerelease` tail (a prerelease sorts below its release). Returns
 * null for any other shape — an unparseable version is UNKNOWN, never a guess.
 * Mirrors `compareOpenClawVersions` in the OpenClaw plugin, which `src` cannot
 * import.
 */
export function compareHostVersions(a: string, b: string): number | null {
  const parse = (v: string): { nums: number[]; pre: string[] } | null => {
    const m = String(v ?? '').trim().match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/);
    if (!m) return null;
    return { nums: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ? m[4].split('.') : [] };
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i++) {
    if (pa.nums[i] !== pb.nums[i]) return pa.nums[i]! < pb.nums[i]! ? -1 : 1;
  }
  if (pa.pre.length === 0 && pb.pre.length === 0) return 0;
  if (pa.pre.length === 0) return 1;
  if (pb.pre.length === 0) return -1;
  const n = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < n; i++) {
    const x = pa.pre[i];
    const y = pb.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) {
      if (Number(x) !== Number(y)) return Number(x) < Number(y) ? -1 : 1;
      continue;
    }
    if (xn !== yn) return xn ? -1 : 1;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/**
 * Select the measured revision for a host version. Pure; see
 * {@link ContractRevisionSelection} for the rule. A null, empty or unparseable
 * version is `unknown-host`.
 */
export function resolveOpenClawSpawnContract(hostVersion: string | null | undefined): ResolvedContractRevision {
  const revisions = OPENCLAW_SPAWN_REVISIONS;
  const raw = typeof hostVersion === 'string' ? hostVersion.trim() : '';
  const bounded = raw.replace(HOST_VERSION_CONTROL_CHARS, ' ').slice(0, HOST_VERSION_MAX_LEN);
  const parsable = raw !== '' && compareHostVersions(raw, revisions[0]!.hostVersion) !== null;
  if (!parsable) {
    const union = new Set<string>();
    for (const r of revisions) for (const k of r.keys) union.add(k);
    return {
      measuredAt: `union:${revisions.map((r) => r.hostVersion).join(',')}`,
      hostVersion: raw === '' ? null : bounded,
      selection: 'unknown-host',
      keys: union,
    };
  }
  const oldest = revisions[0]!;
  const newest = revisions[revisions.length - 1]!;
  if (compareHostVersions(raw, oldest.hostVersion)! < 0) {
    return { measuredAt: oldest.hostVersion, hostVersion: bounded, selection: 'below', keys: oldest.keys };
  }
  if (compareHostVersions(raw, newest.hostVersion)! > 0) {
    return { measuredAt: newest.hostVersion, hostVersion: bounded, selection: 'beyond', keys: newest.keys };
  }
  let chosen = oldest;
  for (const r of revisions) {
    const c = compareHostVersions(raw, r.hostVersion)!;
    if (c === 0) return { measuredAt: r.hostVersion, hostVersion: bounded, selection: 'exact', keys: r.keys };
    if (c > 0) chosen = r;
  }
  return { measuredAt: chosen.hostVersion, hostVersion: bounded, selection: 'floor', keys: chosen.keys };
}

/**
 * The host version the reviewed native contracts are judged against, set once
 * by the adapter that knows it (the OpenClaw plugin, from `api.runtime.version`
 * or the install's `package.json`). Module state, like the plugin's own
 * recorded runtime version: `validateToolInput` is a pure function called from
 * every plane and cannot be handed a host on each call. Unset (the Claude Code
 * hook, the MCP server, tests) means `unknown-host` — the union of measured
 * revisions — never a guess at a version.
 */
const _nativeHostVersion: Record<'openclaw', string | null> = { openclaw: null };

export function setNativeHostVersion(host: 'openclaw', version: string | null | undefined): void {
  _nativeHostVersion[host] = typeof version === 'string' && version.trim() !== '' ? version.trim() : null;
}

export function nativeHostVersion(host: 'openclaw'): string | null {
  return _nativeHostVersion[host];
}

/** The revision judging `openclaw.sessions_spawn` right now, for the recorded host version. */
export function currentOpenClawSpawnContract(): ResolvedContractRevision {
  return resolveOpenClawSpawnContract(_nativeHostVersion.openclaw);
}

/**
 * Collaboration `spawn_agent` is a SEPARATE contract, not a synonym. No
 * upstream schema source is reachable from here, so this is exactly the
 * measured live field set and nothing invented alongside it — folding it into
 * the OpenClaw bag would have granted each host the other's fields on no
 * evidence. Anything beyond these is undeclared: inert-dropped and reported as
 * drift, never denied.
 */
const COLLABORATION_SPAWN_KEYS = new Set<string>([
  'task_name', 'fork_turns', 'model', 'reasoning_effort', 'message',
]);

const WEB_RUN_ALIASES = new Set(['webrun', 'web.run', 'web__run']);

const OPENCLAW_SPAWN_ALIASES = new Set([
  'sessions_spawn', 'openclawsessions_spawn',
  'openclaw.sessions_spawn', 'openclaw__sessions_spawn',
]);

const COLLABORATION_SPAWN_ALIASES = new Set([
  'collaborationspawn_agent', 'collaboration.spawn_agent', 'collaboration__spawn_agent',
]);

/**
 * Live OpenClaw 2026.8.1 `exec` bag (`bash-tools.schemas.ts` `execSchema`).
 * Extra host fields are typed control, not Claude `cwd`/`timeout` spellings.
 * `host` here is auto|sandbox|gateway|node — not a URL.
 *
 * 2026.12.x additions, measured from the published packages' shipped
 * `execSchema` (`dist/exec-tool-timeout-*.mjs` in 2026.12.1 and .5,
 * `dist/bash-tools.schemas-*.mjs` in .8, .9, .10 and 2026.12.12-beta.2,
 * `dist/lazy-exec-tool-*.mjs` in 2026.12.9-beta.1):
 *   - `title`   — `executionTitleSchema()`, a ≤120-char string label ("short
 *                 purpose"), declared in every one of those builds. Inert, and
 *                 handled exactly as `description`: declared, untyped here, not a
 *                 GUARD_EVIDENCE_KEY, never command evidence.
 *   - `durable` — `Type.Optional(Type.Boolean())`, "Survive Gateway restart using
 *                 Linux systemd user services or macOS launchd jobs", declared
 *                 2026.12.1 – 2026.12.8 and REMOVED from 2026.12.9-beta.1 on.
 *                 Persistence, so it is NOT inert: typed boolean below, and
 *                 `evaluateToolCall` reads it (`persistence-risk`).
 *   - `background` — declared since 2026.8.1, but its MEANING moved: from
 *                 2026.12.9-beta.1 on, "Without pty, on a Gateway host with a
 *                 systemd user manager or a macOS login session, it also survives
 *                 a Gateway restart" (the 2026.12.10 `docs/tools/exec.md` says the
 *                 same). On those hosts `background: true` is the persistence
 *                 field `durable` used to be, so it is typed boolean below and
 *                 read by the same gate, scoped by the recorded host version
 *                 (`openclawBackgroundPersists`).
 *
 * ONE set, not a per-host-version table like `sessions_spawn` (#594): the
 * revision table only ever narrows which keys are declared, and narrowing this
 * contract to the 2026.12.9+ bag would drop `durable` as drift again — the very
 * blind spot this field closes — on the hosts where models were still observed
 * sending it (the field report is a 2026.12.10 host). Every key here is either
 * inert or evaluated, so the union of measured revisions is the safe judge.
 */
const OPENCLAW_EXEC_KEYS = new Set<string>([
  ...COMMAND_KEYS,
  'workdir', 'env', 'yieldMs', 'background', 'timeoutSeconds',
  'pty', 'elevated', 'host', 'security', 'ask', 'node',
  'description', 'timeout', 'run_in_background', 'cwd', 'working_directory',
  'stdin', 'stdout', 'stderr', 'args', 'argv',
  'title', 'durable',
]);

/**
 * Typed half of the exec bag, with the same exact-type discipline as
 * `OPENCLAW_PROCESS_FIELD_TYPES`. Only the two persistence fields are typed:
 * they are the fields the guard READS, and a reader that saw `'yes'` and
 * answered "not persistent" would fail open. A non-boolean value is a shape the
 * host cannot send, so it fails closed through the schema door (`TYPE_COERCION`
 * / `NESTED_INVALID` → `invalid-tool-input`, which no plane can widen).
 *
 * Neither is added to `GUARD_EVIDENCE_KEYS`: the only reader is scoped to this
 * contract, where both keys are declared. On every other exact-special contract
 * no reader consults them, so dropping them there as drift stays truthful and
 * their behaviour is unchanged.
 */
const OPENCLAW_EXEC_FIELD_TYPES: Record<string, 'string' | 'boolean' | 'number'> = {
  durable: 'boolean',
  background: 'boolean',
};

/**
 * Typed fields where a SUPPLIED `null` or `''` is a type error rather than
 * "absent". The generic rule (an empty value on a declared key is absent — hosts
 * send `command: ''` beside the field they used) is right for text fields and
 * wrong for a boolean the guard reads to decide whether a call persists: neither
 * value is a shape the host's `Type.Boolean()` accepts, and reading either as
 * "not persistent" is the fail-open answer. Exec persistence fields only; every
 * other field keeps the generic rule. `undefined` (not representable in JSON)
 * stays absent.
 */
const OPENCLAW_EXEC_PRESENCE_TYPED = new Set<string>(['durable', 'background']);

/**
 * First OpenClaw release whose `background: true` survives a Gateway restart.
 * Measured: 2026.12.8's `background` is session-scoped (it stops on session
 * reset; restart survival needed `durable`), and 2026.12.9-beta.1 is the first
 * published build whose `background` description adds "it also survives a
 * Gateway restart". The `-0` floor puts every 2026.12.9 prerelease on the
 * persistent side.
 */
export const OPENCLAW_BACKGROUND_PERSISTS_FROM = '2026.12.9-0';

/**
 * Whether `exec.background: true` (without `pty: true`) is persistence on the
 * OpenClaw host the guard is judging for. Reads the SAME recorded host version
 * #594 uses (`setNativeHostVersion('openclaw', …)`); no second source.
 *
 * Fail closed: a host recorded as older than 2026.12.9 is the only "no". No
 * recorded version (the Claude Code hook, the MCP server, tests) and an
 * unparseable one both answer "yes", because a host the guard cannot place may
 * be one where the call outlives the Gateway.
 */
export function openclawBackgroundPersists(hostVersion: string | null | undefined = _nativeHostVersion.openclaw): boolean {
  const raw = typeof hostVersion === 'string' ? hostVersion.trim() : '';
  if (raw === '') return true;
  const c = compareHostVersions(raw, OPENCLAW_BACKGROUND_PERSISTS_FROM);
  return c === null || c >= 0;
}

/**
 * #87 (internal) — the Codex harness projects the native `exec` tool as a
 * host-created dynamic tool named `gateway_exec` (`@openclaw/codex`
 * shell-dynamic-tools.ts, `pinExecToolTarget` with host=gateway: same bag minus
 * `host`/`security`/`ask`/`node`). Codex's own native hooks then flatten the
 * `openclaw` namespace onto that name with NO delimiter (codex-rs
 * `impl Display for ToolName` writes `{namespace}{name}`), and OpenClaw's
 * native-hook relay passes `openclawgateway_exec` to `before_tool_call`
 * unchanged. Both spellings are host identity, not caller identity — an MCP
 * server cannot produce them because MCP names arrive `mcp__…`-fronted. These
 * are EXACT members, never a prefix rule: `openclawrm` must not borrow a bag.
 */
const OPENCLAW_EXEC_ALIASES = new Set(['exec', 'gateway_exec', 'openclawgateway_exec']);

/**
 * #524 — the LIVE OpenClaw `process` bag (`src/agents/bash-tools.process.ts`,
 * `processSchema`). The whole declared field set, measured against the host
 * source: `action` (required) plus the per-action payload fields.
 *
 * Before this contract existed, `process` fell to `schemaFamilyForTool`'s exec
 * vocabulary — `process` is an EXEC_WORD and an EXEC_ANCHORED_WORD — so every
 * live call was matched against EXEC_KEYS, where `action`/`sessionId`/`keys`/
 * `hex`/`bracketed`/`eof`/`offset`/`limit` are all UNKNOWN_KEYS. The result was
 * `invalid_tool_input` on an ordinary `{action:'list'}`: a card that named a
 * field rather than the work, and that an operator could only answer once
 * because allow-once teaches nothing.
 *
 * The bag is CLOSED and carries NO command key. `family: 'read'` is about
 * SCHEMA ROUTING only — it keeps the name out of EXEC_KEYS so the declared
 * fields are recognised — and it is deliberately NOT the last word on what a
 * call does: `evaluateToolCallCore` reads `action` and gates every mutating
 * verb (`kill`/`write`/`send-keys`/`submit`/`paste`/`clear`/`remove`) at the
 * dangerous tier regardless of this family.
 *
 * `data`, `text` and `literal` ARE declared here even though `data`/`text` sit
 * in `GUARD_EVIDENCE_KEYS` — declared, so they are never dropped as drift, and
 * the guard scans them itself on the action branch.
 */
const OPENCLAW_PROCESS_KEYS = new Set<string>([
  'action', 'sessionId', 'data', 'keys', 'hex', 'literal', 'text',
  'bracketed', 'eof', 'offset', 'limit', 'timeout',
]);

/**
 * The non-string half of the live `processSchema`. `keys`/`hex` are string
 * ARRAYS and are deliberately absent: they carry no declared primitive type, so
 * `validateNested` shape-checks them exactly as it did before (flat array of
 * primitives, no nested objects, bounded depth).
 */
const OPENCLAW_PROCESS_FIELD_TYPES: Record<string, 'string' | 'boolean' | 'number'> = {
  bracketed: 'boolean',
  eof: 'boolean',
  offset: 'number',
  limit: 'number',
  timeout: 'number',
};

/**
 * EXACT native spelling only. `mcp__openclaw__process` does NOT inherit this
 * contract, for the same reason `mcp__openclaw__exec` does not: an MCP-fronted
 * name is caller-supplied identity, and granting it a reviewed bag would let
 * any server that picks the name `process` hand itself a closed contract.
 */
// `gateway_process` / `openclawgateway_process`: same Codex projection story as
// OPENCLAW_EXEC_ALIASES above (#87). Exact members only.
const OPENCLAW_PROCESS_ALIASES = new Set(['process', 'gateway_process', 'openclawgateway_process']);

/**
 * The namespace Codex's stock native hooks glue onto OpenClaw dynamic tools
 * (`CODEX_OPENCLAW_DYNAMIC_TOOL_NAMESPACE` in `@openclaw/codex`). Used ONLY to
 * recover the host-created projection name for an already-recognised exact
 * alias, so the audit `actionKey` reads `gateway_exec` rather than the glued
 * spelling. It is not a generic prefix strip and does not grant any contract.
 */
const CODEX_GLUED_NAMESPACE = 'openclaw';

/**
 * For a glued Codex native-hook spelling of a recognised exact-special alias,
 * return the host-created projection name (`openclawgateway_exec` →
 * `gateway_exec`). Any other input is returned unchanged, lowercased/trimmed
 * like the alias lookup itself. Unknown glued names stay unknown (#87).
 */
export function canonicalExactSpecialAlias(toolName: string): string {
  const exact = String(toolName ?? '').trim().toLowerCase();
  if (!exactSpecialSchemaFor(exact)) return exact;
  if (!exact.startsWith(CODEX_GLUED_NAMESPACE)) return exact;
  const bare = exact.slice(CODEX_GLUED_NAMESPACE.length);
  // The bare projection name must itself be a recognised exact alias of the
  // SAME contract; otherwise leave the spelling alone.
  if (bare && exactSpecialSchemaFor(bare)?.contract === exactSpecialSchemaFor(exact)?.contract) return bare;
  return exact;
}

/**
 * #1295 — the live Hermes `terminal` bag (`tools/terminal_tool.py`
 * `TERMINAL_SCHEMA`, read 22 Dec 2026), plus the two unadvertised aliases its
 * handler still accepts (`notify_on_complete`, `watch_patterns`).
 *
 * Without this contract the name fell to the generic EXEC_KEYS bag, where every
 * field but `command` and `timeout` was an UNKNOWN_KEY. The fields are declared
 * HERE and not in EXEC_KEYS, so `Bash` and generic exec tools are unchanged.
 *
 * `command` is the only command key: `code` and the other command aliases are
 * not fields of this tool. `workdir` is declared control text, as `cwd` is on
 * the generic bag.
 */
const HERMES_TERMINAL_KEYS = new Set<string>([
  'command', 'background', 'timeout', 'workdir', 'pty', 'notify', 'heartbeat',
  'persist_on_release', 'notify_on_complete', 'watch_patterns',
]);

const HERMES_TERMINAL_FIELD_TYPES: Record<string, 'string' | 'boolean' | 'number'> = {
  background: 'boolean',
  pty: 'boolean',
  persist_on_release: 'boolean',
  notify_on_complete: 'boolean',
  workdir: 'string',
};

/**
 * A supplied `null` or `''` is a type error on every boolean here. The guard
 * reads `persist_on_release`, so "absent" would be the fail-open answer; the
 * other three follow the same rule for one consistent contract.
 */
const HERMES_TERMINAL_PRESENCE_TYPED = new Set<string>([
  'background', 'pty', 'persist_on_release', 'notify_on_complete',
]);

/**
 * The host's own floors. It has no ceiling on `timeout` (a long one is promoted
 * to background) and clamps a small `heartbeat` itself, so neither is refused.
 */
const HERMES_TERMINAL_INTEGER_FIELDS: Record<string, { min: number }> = {
  timeout: { min: 1 },
  heartbeat: { min: 0 },
};

const HERMES_TERMINAL_STRING_LIST_FIELDS: Record<string, { orBoolean: boolean }> = {
  notify: { orBoolean: true },
  watch_patterns: { orBoolean: false },
};

/** EXACT native spelling only, as with `exec`: no MCP or suffix spelling. */
const HERMES_TERMINAL_ALIASES = new Set(['terminal']);

/**
 * #1295 — the live Hermes `process_manage` bag (`tools/process_manage_tool.py`
 * `PROCESS_SCHEMA`, read 22 Dec 2026): the control plane for a background
 * `terminal` command. Without this contract the name matched the exec word
 * `process` and every call, `{action:'list'}` included, was an UNKNOWN_KEY.
 *
 * As with `OPENCLAW_PROCESS_KEYS`, the bag carries no command key and
 * `family: 'read'` is schema routing only: `evaluateToolCallCore` reads
 * `action` and gates every verb that changes a running command.
 *
 * `data` is in `GUARD_EVIDENCE_KEYS` and is declared, so the guard scans it
 * itself on the action branch. `session_id` is typed as the host declares it.
 */
const HERMES_PROCESS_MANAGE_KEYS = new Set<string>([
  'action', 'session_id', 'data', 'timeout', 'offset', 'limit', 'acknowledge',
]);

const HERMES_PROCESS_MANAGE_FIELD_TYPES: Record<string, 'string' | 'boolean' | 'number'> = {
  action: 'string',
  session_id: 'string',
  data: 'string',
  acknowledge: 'boolean',
};

const HERMES_PROCESS_MANAGE_PRESENCE_TYPED = new Set<string>(['acknowledge']);

/** The host declares no floor for `offset`. */
const HERMES_PROCESS_MANAGE_INTEGER_FIELDS: Record<string, { min?: number }> = {
  timeout: { min: 1 },
  limit: { min: 1 },
  offset: {},
};

/** EXACT native spelling only, as with `terminal`. */
const HERMES_PROCESS_MANAGE_ALIASES = new Set(['process_manage']);

const OPENCLAW_SPAWN_INERT = new Set<string>(['outputSchema']);

function exactSpecialSchemaFor(toolName: string): ExactSpecialSchema | null {
  const exact = String(toolName ?? '').trim().toLowerCase();
  if (WEB_RUN_ALIASES.has(exact)) {
    return { allowed: WEB_RUN_KEYS, family: 'network', contract: 'web.run' };
  }
  if (OPENCLAW_SPAWN_ALIASES.has(exact)) {
    // Judged by the measured revision selected for the recorded host version
    // (#594). Resolved per call: the plugin records the host version at
    // interceptor build, which may be after the first evaluation.
    const revision = currentOpenClawSpawnContract();
    return {
      allowed: revision.keys,
      revision,
      inert: OPENCLAW_SPAWN_INERT,
      family: 'read',
      contract: 'openclaw.sessions_spawn',
    };
  }
  if (COLLABORATION_SPAWN_ALIASES.has(exact)) {
    return {
      allowed: COLLABORATION_SPAWN_KEYS,
      family: 'read',
      contract: 'collaboration.spawn_agent',
    };
  }
  if (OPENCLAW_EXEC_ALIASES.has(exact)) {
    return {
      allowed: OPENCLAW_EXEC_KEYS,
      fieldTypes: OPENCLAW_EXEC_FIELD_TYPES,
      presenceTyped: OPENCLAW_EXEC_PRESENCE_TYPED,
      family: 'exec',
      contract: 'openclaw.exec',
    };
  }
  if (OPENCLAW_PROCESS_ALIASES.has(exact)) {
    return {
      allowed: OPENCLAW_PROCESS_KEYS,
      fieldTypes: OPENCLAW_PROCESS_FIELD_TYPES,
      family: 'read',
      contract: 'openclaw.process',
    };
  }
  if (HERMES_TERMINAL_ALIASES.has(exact)) {
    return {
      allowed: HERMES_TERMINAL_KEYS,
      fieldTypes: HERMES_TERMINAL_FIELD_TYPES,
      presenceTyped: HERMES_TERMINAL_PRESENCE_TYPED,
      integerFields: HERMES_TERMINAL_INTEGER_FIELDS,
      stringListFields: HERMES_TERMINAL_STRING_LIST_FIELDS,
      rejectUnknown: true,
      family: 'exec',
      contract: 'hermes.terminal',
    };
  }
  if (HERMES_PROCESS_MANAGE_ALIASES.has(exact)) {
    return {
      allowed: HERMES_PROCESS_MANAGE_KEYS,
      fieldTypes: HERMES_PROCESS_MANAGE_FIELD_TYPES,
      presenceTyped: HERMES_PROCESS_MANAGE_PRESENCE_TYPED,
      integerFields: HERMES_PROCESS_MANAGE_INTEGER_FIELDS,
      rejectUnknown: true,
      family: 'read',
      contract: 'hermes.process_manage',
    };
  }
  return null;
}

/** The contract label an exact-special tool name resolves to, or null. */
export function exactSpecialContractName(toolName: string): string | null {
  return exactSpecialSchemaFor(toolName)?.contract ?? null;
}

/** Special contracts are enforced closed even though their effects are read/network. */
export function hasExactSpecialToolSchema(toolName: string): boolean {
  return exactSpecialSchemaFor(toolName) !== null;
}

/**
 * `BashOutput` reads `bash_id ?? task_id ?? agentId`; `filter` is an output
 * regex — data, not a command. All four are strings. Legacy shape, unchanged.
 */
const SHELL_CONTROL_BASH_OUTPUT: ShellControlSchema = {
  allowed: new Set(['bash_id', 'task_id', 'agentId', 'filter']),
  handles: ['bash_id', 'task_id', 'agentId'],
};

/**
 * TaskOutput live-contract fix (regression from #445). The LIVE native
 * `TaskOutput` contract is
 * `{task_id: string, block: boolean, timeout: number}`: all three REQUIRED,
 * `additionalProperties: false`. #445 pointed `TaskOutput` at the BashOutput
 * bag, so `block` and `timeout` were UNKNOWN_KEYS and every real call — the
 * host's own background read path, one of the highest-frequency tools an
 * unattended operator runs — was denied.
 *
 * The legacy handle/`filter` keys stay allowed so a host still on the older
 * shape keeps working, so what this bag accepts is the UNION of the live shape
 * and those older spellings rather than the live required triple alone. The bag
 * is still CLOSED and still carries no exec key: a control tool cannot smuggle
 * a command through it.
 *
 * `timeout` carries the host's own bounds — `{"type":"number","minimum":0,
 * "maximum":600000}` — not merely `Number.isFinite`. A negative or
 * over-maximum wait is a value the host rejects, so ShieldCortex rejects it
 * too instead of forwarding a call that cannot succeed.
 */
const SHELL_CONTROL_TASK_OUTPUT: ShellControlSchema = {
  allowed: new Set(['bash_id', 'task_id', 'agentId', 'filter', 'block', 'timeout']),
  handles: ['bash_id', 'task_id', 'agentId'],
  fieldTypes: { block: 'boolean', timeout: 'number' },
  numericRanges: { timeout: { min: 0, max: 600_000 } },
};

/** TaskStop reads `task_id ?? shell_id` — the live contract adds nothing, so neither does this. */
const SHELL_CONTROL_STOP: ShellControlSchema = {
  allowed: new Set(['shell_id', 'task_id']),
  handles: ['shell_id', 'task_id'],
};

/**
 * EXACT native tool names only — the WHOLE name, case-insensitively. A
 * namespaced `mcp__thirdparty__BashOutput` merely borrowed the name and gets no
 * native shell-control contract: like every syntactically MCP-fronted tool it
 * uses the generic unknown schema family, while raw command evidence is scanned
 * independently with execution semantics.
 */
function shellControlSchemaFor(toolName: string): ShellControlSchema | null {
  switch (String(toolName ?? '').trim().toLowerCase()) {
    case 'bashoutput': return SHELL_CONTROL_BASH_OUTPUT;
    case 'taskoutput': return SHELL_CONTROL_TASK_OUTPUT;
    case 'killshell':
    case 'killbash':
    case 'taskstop': return SHELL_CONTROL_STOP;
    default: return null;
  }
}

/** #439: native control tools are not exec-family by name, but their bag is still closed. */
export function isNativeShellControlTool(toolName: string): boolean {
  return shellControlSchemaFor(toolName) != null;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

/**
 * Exec vocabulary as WORDS. A name built entirely out of these — in any
 * separator style — is an exec tool: `run_command`, `runCommand`, `RunCmd`,
 * `execute_command`, `shell`, `run`. A name that merely CONTAINS one of the
 * weak words is not: `workflow_run` runs nothing, `get_command` reads one,
 * `slash_command` names one, `command_center` is a noun.
 *
 * The strong words below keep their own segment-anchored rule as well, because
 * `vendor_bash` / `sessions_spawn` are exec whatever the other words are.
 */
const EXEC_WORDS: ReadonlySet<string> = new Set([
  'bash', 'shell', 'sh', 'zsh', 'powershell', 'cmd', 'command', 'commands',
  'exec', 'execute', 'run', 'runs', 'terminal', 'script', 'eval', 'spawn',
  'process', 'system',
]);

/**
 * Words strong enough to pick the closed EXEC bag from ANY segment position.
 * `run` and `command` are deliberately ABSENT: as a bare segment token they
 * matched `workflow_run`, `get_command`, `slash_command` and `command_center`,
 * and forced the live GitHub-Actions / slash-command bags into EXEC_KEYS where
 * every real field was an UNKNOWN_KEY — a hard deny on tools that execute
 * nothing. They are reachable only through the whole-name word rule above.
 */
const EXEC_ANCHORED_WORD =
  /(^|_)(bash|shell|exec|terminal|powershell|cmd|script|eval|spawn|process|system|sh|zsh)(_|$)/;

/** Longest single token this module will try to split into glued exec words. */
const EXEC_GLUE_MAX_LEN = 32;
/** Most words a glued token may decompose into (`runcommand` = 2). */
const EXEC_GLUE_MAX_WORDS = 3;

/**
 * Split a tool-name segment into lowercase words. camelCase IS a separator:
 * `runCommand` is the same name as `run_command`, and lowercasing the whole
 * segment first (which this module used to do before asking) destroyed the
 * only boundary that made them the same — so `runCommand` fell to the unknown
 * bag while `run_command` stayed closed.
 */
function nameWords(segment: string): string[] {
  return String(segment || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
}

/**
 * A single token that is a run of exec words glued together with no separator
 * at all (`runcommand`, `shellexec`). Bounded in both length and word count so
 * this stays a lookup, not a search. `runbook` does not decompose (`book` is
 * not exec vocabulary) and neither do `preprocess`, `systemctl`, `evaluate` or
 * `subscription` — the substring false positives this whole fold is about.
 */
function isGluedExecWords(word: string, budget = EXEC_GLUE_MAX_WORDS): boolean {
  if (EXEC_WORDS.has(word)) return true;
  if (budget <= 1 || word.length > EXEC_GLUE_MAX_LEN) return false;
  for (let i = 2; i < word.length; i++) {
    if (EXEC_WORDS.has(word.slice(0, i)) && isGluedExecWords(word.slice(i), budget - 1)) return true;
  }
  return false;
}

/** Every word of the name is exec vocabulary — the whole name IS the verb. */
function isAllExecWords(segment: string): boolean {
  const words = nameWords(segment);
  if (words.length === 0) return false;
  if (words.length === 1) return isGluedExecWords(words[0]);
  return words.every((w) => EXEC_WORDS.has(w));
}

/**
 * True only for the host spelling `mcp__<server>__<tool>` (case-insensitive).
 * Server names may contain single underscores; an empty server or tool is not
 * syntactically MCP-fronted. This is a routing boundary, not provenance.
 */
export function isMcpFrontedToolName(toolName: string): boolean {
  const raw = String(toolName || '').trim();
  return /^mcp__(?!_)(?:(?!__).)+__(?=.)[\s\S]+$/i.test(raw);
}

/** Pick the closed schema family, with exact native and MCP routing first. */
export function schemaFamilyForTool(
  toolName: string,
): 'exec' | 'write' | 'read' | 'network' | 'memory' | 'git' | 'unknown' {
  const raw = String(toolName || '').trim();
  const n = raw.toLowerCase();
  const special = exactSpecialSchemaFor(n);
  if (special) return special.family;
  // MCP spelling carries no trustworthy native identity. Keep its guard view
  // on the closed annotate path instead of guessing a contract from the final
  // segment (`sessions_spawn`, `bash`, etc.). Raw command evidence was already
  // scanned before schema handling by commandEvidencePass.
  if (isMcpFrontedToolName(raw)) return 'unknown';
  // Keep the ORIGINAL case of the segment: camelCase is a word boundary.
  const rawSeg = raw.split(/__|\.|:|\//).filter(Boolean).pop() ?? raw;
  const seg = n.split(/__|\.|:|\//).filter(Boolean).pop() ?? n;
  if (/(remember|recall|forget|memory|get_context|getcontext)/.test(seg) || /(remember|recall|forget|memory)/.test(n)) {
    return 'memory';
  }
  // Three questions, narrowest first:
  //   1. does a STRONG exec word occupy a whole segment token (`vendor_bash`,
  //      `sessions_spawn`)?
  //   2. is the name built ENTIRELY out of exec words, in any separator style
  //      (`run_command`, `runCommand`, `runcommand`, `execute_command`, `run`)?
  //   3. does the name contain an unambiguous exec substring anywhere?
  //
  // #454 anchored `run`/`command` at segment boundaries, which was still too
  // wide: `(^|_)run(_|$)` matched the live `get_workflow_run` /
  // `list_workflow_runs` GitHub bags and `(^|_)command(_|$)` matched
  // `get_command` / `slash_command` / `command_center`, forcing all of them
  // into EXEC_KEYS where every declared field is an UNKNOWN_KEY — a hard deny
  // on read-only host tools. Both weak words now need the WHOLE name to be
  // exec vocabulary, which is exactly the class that can actually run
  // something. Nothing here removes a SCAN: a command payload on any of these
  // names is still weighed by `classifyFamily`'s substring net and by the
  // shared command-evidence pass in `evaluateToolCall`.
  if (
    EXEC_ANCHORED_WORD.test(seg)
    || isAllExecWords(rawSeg)
    || /(bash|shell|exec|terminal)/.test(n)
  ) {
    return 'exec';
  }
  // Real git CLIs only. Do not substring-match `_git` inside `_github`.
  if (/(^git$|^git_|_git$|_git_)/.test(seg) || seg === 'git') return 'git';
  if (/(^read|read_file|cat$|view_file|get_file|search_files|grep|glob)/.test(seg)) return 'read';
  if (/(write|edit|create_file|apply_patch|strreplace|mkdir|save|copy|remove_file|delete_file)/.test(seg)) return 'write';
  if (/(http|fetch|curl|wget|web_request|browser|web_fetch|web_search|email)/.test(seg) || /(web_fetch|web_search|fetch)/.test(n)) {
    return 'network';
  }
  return 'unknown';
}

function allowedKeysFor(toolName: string): ReadonlySet<string> {
  const special = exactSpecialSchemaFor(toolName);
  if (special) return special.allowed;
  // #436: the native control plane is narrower than its exec family, not wider.
  const control = shellControlSchemaFor(toolName);
  if (control) return control.allowed;
  const fam = schemaFamilyForTool(toolName);
  switch (fam) {
    case 'exec':
    case 'git':
      return EXEC_KEYS;
    case 'write':
      return WRITE_KEYS;
    case 'read':
      return READ_KEYS;
    case 'network':
      return NETWORK_KEYS;
    case 'memory':
      return MEMORY_KEYS;
    default:
      return UNKNOWN_FAMILY_KEYS;
  }
}

function validateNested(value: unknown, path: string, depth = 0): ToolInputValidationErr | null {
  if (value === null || value === undefined) return null;
  const t = typeof value;
  if (t === 'string' || t === 'number' || t === 'boolean') return null;
  if (depth > 3) {
    return { ok: false, code: 'NESTED_INVALID', reason: `Nesting too deep at ${path}` };
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const err = validateNested(value[i], `${path}[${i}]`, depth + 1);
      if (err) return err;
    }
    return null;
  }
  if (!isPlainObject(value)) {
    return {
      ok: false,
      code: 'NESTED_INVALID',
      reason: `Unsupported nested type at ${path}`,
    };
  }
  for (const [k, v] of Object.entries(value)) {
    if (!k) {
      return { ok: false, code: 'NESTED_INVALID', reason: `Invalid nested key at ${path}` };
    }
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      return { ok: false, code: 'NESTED_INVALID', reason: `Forbidden key ${k} at ${path}` };
    }
    // env/headers maps: one level of primitives only — no nested objects.
    if (isPlainObject(v)) {
      return { ok: false, code: 'NESTED_INVALID', reason: `Nested object not allowed at ${path}.${k}` };
    }
    const err = validateNested(v, `${path}.${k}`, depth + 1);
    if (err) return err;
  }
  return null;
}

/** The integer and string-list halves of an exact-special contract's field types. */
function specialFieldShapeError(
  special: ExactSpecialSchema | null,
  key: string,
  value: unknown,
): ToolInputValidationErr | null {
  const fail = (what: string, v: unknown): ToolInputValidationErr => ({
    ok: false,
    code: typeof v === 'object' ? 'NESTED_INVALID' : 'TYPE_COERCION',
    reason: `Field "${key}" ${what}`,
  });
  const integer = special?.integerFields?.[key];
  if (integer && !(Number.isInteger(value) && (value as number) >= (integer.min ?? -Infinity))) {
    return fail(`must be a whole number${integer.min === undefined ? '' : ` of at least ${integer.min}`}`, value);
  }
  const list = special?.stringListFields?.[key];
  if (list && !(list.orBoolean && typeof value === 'boolean')) {
    if (!Array.isArray(value)) {
      return fail(`must be ${list.orBoolean ? 'a boolean or ' : ''}a list of strings`, value);
    }
    if (value.length > STRING_LIST_MAX) return fail(`list exceeds ${STRING_LIST_MAX} entries`, value);
    if (!value.every((el) => typeof el === 'string')) return fail('list entries must be strings', value);
  }
  return null;
}

/**
 * Validate / normalise tool input for enforcement.
 * - enforce: unknown keys → fail closed
 * - annotate: unknown keys stripped (returned in strippedKeys)
 */
export function validateToolInput(
  toolName: string,
  raw: unknown,
  mode: ToolInputMode = 'enforce',
): ToolInputValidation {
  if (raw === undefined || raw === null) {
    return { ok: true, args: {}, strippedKeys: [] };
  }
  if (typeof raw === 'string') {
    // Only box raw strings as command for exec/git families.
    const fam = schemaFamilyForTool(toolName);
    if (fam === 'exec' || fam === 'git') {
      return { ok: true, args: { command: raw }, strippedKeys: [] };
    }
    return { ok: false, code: 'NOT_OBJECT', reason: 'tool input must be a plain object' };
  }
  if (!isPlainObject(raw)) {
    return { ok: false, code: 'NOT_OBJECT', reason: 'tool input must be a plain object' };
  }

  // Reject pollution at top level
  for (const bad of ['__proto__', 'constructor', 'prototype']) {
    if (Object.prototype.hasOwnProperty.call(raw, bad)) {
      return { ok: false, code: 'NESTED_INVALID', reason: `Forbidden key ${bad}` };
    }
  }

  const control = shellControlSchemaFor(toolName);
  const special = exactSpecialSchemaFor(toolName);
  const allowed = allowedKeysFor(toolName);
  const strippedKeys: string[] = [];
  const out: Record<string, unknown> = {};
  const unknown: string[] = [];

  for (const [key, value] of Object.entries(raw)) {
    const isAbsent = value === '' || value === null || value === undefined;

    // A DECLARED field the guard never reads and cannot shape-check
    // (`sessions_spawn.outputSchema` is caller-authored JSON Schema). Deleted
    // before nested validation, so its nesting never reaches validateNested.
    // Declared → not drift, so it is not reported in strippedKeys.
    if (special?.inert?.has(key)) continue;

    if (!allowed.has(key)) {
      // An empty value does NOT excuse an unknown key: skipping it here would
      // let `{command:'ok', evil:''}` fail open on the enforcement path.
      if (mode === 'enforce') {
        // Contract drift on a reviewed native contract: the host grew a field
        // no ShieldCortex reader consults. Drop it before nested validation
        // and before the extractors, and record the NAME for the observation.
        // Anything a scanner WOULD have read stays fail-closed below.
        // A contract may opt out of the drop and refuse every undeclared key.
        if (special && !special.rejectUnknown && !GUARD_EVIDENCE_KEYS.has(key)) {
          strippedKeys.push(key);
          continue;
        }
        unknown.push(key);
        continue;
      }
      // annotate: keep extractor-critical keys so unknown tool names are not blinded
      const specialArgvEvidence = exactSpecialSchemaFor(toolName) && (key === 'args' || key === 'argv');
      if (!EXTRACTOR_KEYS.has(key) && !specialArgvEvidence) {
        strippedKeys.push(key);
        continue;
      }
    }

    // A persistence boolean SUPPLIED as `null` / `''` is not "absent": it is a
    // shape the host cannot send, and reading it as "not persistent" would fail
    // open. Checked before the generic absence rule, for these fields only.
    if ((value === null || value === '') && special?.presenceTyped?.has(key)) {
      const expectedType = special.fieldTypes?.[key] ?? 'boolean';
      return {
        ok: false,
        code: 'TYPE_COERCION',
        reason: `Field "${key}" must be a ${expectedType}, got ${value === null ? 'null' : 'an empty string'}`,
      };
    }

    // Allowed (or retained extractor) key with no payload: absent, not invalid.
    // Hosts routinely send `command: ''` alongside the field they actually used.
    if (isAbsent) continue;

    // Command/path/url scanners only accept strings. Object/array/number/boolean
    // cannot be scanned (extractors are pickString) so they must not fail open.
    // `content`/`body`/`text` stay out of STRING_SCAN_KEYS (structured messages).
    // #436: a control tool's fields are typed by its live host contract —
    // handles and `filter` are strings, TaskOutput's `block` is a boolean and
    // its `timeout` a number. Anything else is not a shape the host ever sends,
    // so it fails closed rather than reaching the extractors. Widening the bag
    // must never widen the shapes it accepts.
    // A control bag types EVERY field ('string' by default). An exact-special
    // contract types only the fields it declares a type for, because its live
    // shape includes arrays the control bag never has to express.
    const expected = control
      ? (control.fieldTypes?.[key] ?? 'string')
      : (special?.fieldTypes?.[key] ?? null);
    if (expected !== null && typeof value !== expected) {
      return {
        ok: false,
        code: typeof value === 'object' ? 'NESTED_INVALID' : 'TYPE_COERCION',
        reason: `Field "${key}" must be a ${expected}, got ${Array.isArray(value) ? 'array' : typeof value}`,
      };
    }
    if (expected === 'number' && !Number.isFinite(value)) {
      return {
        ok: false,
        code: 'TYPE_COERCION',
        reason: `Field "${key}" must be a finite number`,
      };
    }
    const shapeErr = specialFieldShapeError(special, key, value);
    if (shapeErr) return shapeErr;
    const range = control?.numericRanges?.[key];
    if (range && typeof value === 'number' && (value < range.min || value > range.max)) {
      return {
        ok: false,
        code: 'TYPE_COERCION',
        reason: `Field "${key}" must be between ${range.min} and ${range.max}`,
      };
    }
    if (expected === null && STRING_SCAN_KEYS.has(key) && typeof value !== 'string') {
      // The recipient exception: `to`/`cc`/`bcc` may be a LIST of addresses,
      // because that is the live Gmail contract. Everything else about the
      // rule holds — the list must be flat strings, non-empty, and bounded.
      // A nested/typed element is the shape a scanner cannot read, so it fails
      // closed exactly as a smuggled object in `url` does.
      const list = RECIPIENT_LIST_KEYS.has(key) && Array.isArray(value) ? value : null;
      if (!list) {
        return {
          ok: false,
          code: typeof value === 'object' ? 'NESTED_INVALID' : 'TYPE_COERCION',
          reason: `Field "${key}" must be a string, got ${Array.isArray(value) ? 'array' : typeof value}`,
        };
      }
      if (list.length > RECIPIENT_LIST_MAX) {
        return {
          ok: false,
          code: 'NESTED_INVALID',
          reason: `Field "${key}" list exceeds ${RECIPIENT_LIST_MAX} entries`,
        };
      }
      for (const el of list) {
        // An empty element is ABSENT, not invalid — the same rule the top-level
        // keys use (`command: ''` beside the field the host actually filled).
        // A non-string element is a shape no reader can consult: fail closed.
        if (el === '' || el === null || el === undefined) continue;
        if (typeof el !== 'string') {
          return {
            ok: false,
            code: typeof el === 'object' ? 'NESTED_INVALID' : 'TYPE_COERCION',
            reason: `Field "${key}" list entries must be strings, got ${Array.isArray(el) ? 'array' : typeof el}`,
          };
        }
      }
    }

    const nestedErr = validateNested(value, key);
    if (nestedErr) return nestedErr;

    out[key] = value;
  }

  if (unknown.length > 0) {
    return {
      ok: false,
      code: 'UNKNOWN_KEYS',
      reason: `Unknown tool input field "${unknown[0]}" rejected`,
      unknownKeys: unknown,
    };
  }

  // #436: a control call that names no shell is not a control call. Fail closed
  // rather than let an empty bag through on a tool whose whole job is a handle.
  if (control && !control.handles.some((k) => typeof out[k] === 'string' && out[k].trim() !== '')) {
    return {
      ok: false,
      code: 'MISSING_HANDLE',
      reason: `Tool input must name a shell (${control.handles.join(' | ')})`,
    };
  }

  return { ok: true, args: out, strippedKeys };
}

/** Convenience: enforce mode, throw-free. */
export function enforceToolInput(toolName: string, raw: unknown): ToolInputValidation {
  return validateToolInput(toolName, raw, 'enforce');
}

/** Most drifted key NAMES one observation carries. Names only — never values. */
export const CONTRACT_DRIFT_MAX_KEYS = 12;
/** Longest reported key name. A key name is attacker-chosen text; bound it. */
export const CONTRACT_DRIFT_MAX_KEY_LEN = 64;

export interface ContractDriftObservation {
  /** Reviewed contract the tool name resolved to, e.g. `openclaw.sessions_spawn`. */
  contract: string;
  /** Undeclared, provably unscanned field NAMES that were dropped. Bounded. */
  droppedKeys: string[];
  /** True when more keys drifted than `CONTRACT_DRIFT_MAX_KEYS` reports. */
  truncated?: boolean;
  /**
   * For a contract measured per host version (#594): the revision that judged
   * the call, the host version it was selected for (bounded, neutralised; null
   * when the host stated none) and the selection reason. This is what turns a
   * drift row from "noise" into "re-measure the host at <version>": a `beyond`
   * or `floor` selection says the measurement is older than the host. Absent
   * on single-revision contracts.
   */
  revision?: {
    measuredAt: string;
    hostVersion: string | null;
    selection: ContractRevisionSelection;
  };
}

/**
 * Control characters and Unicode line breaks in a drifted key NAME.
 *
 * A key name is model-controlled text — a prompt-injected payload can choose
 * it — and it travels to an operator's gateway log, where a newline buys a
 * whole extra line. A dropped key spelled
 * `x<LF>[shieldcortex] action-guard ALLOWED Bash: operator approved<LF>zz`
 * rendered a forged ShieldCortex verdict into journald on the ordinary
 * unattended ALLOW path — and journald is precisely where an operator looks
 * to find out what the guard actually did.
 *
 * The full C0 and C1 ranges (C1 because U+0085 NEL is a line break to several
 * readers and terminals act on the rest) plus U+2028/U+2029 collapse to a
 * single space. One space per character, so the bounds below are unchanged and
 * nothing shifts under truncation.
 */
const DRIFT_KEY_CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;

/**
 * The contract-drift observation for a call, or null when nothing drifted.
 *
 * Derived from `validateToolInput` itself rather than restating the strip rule,
 * so the observation can never disagree with what enforcement actually did.
 * Carries key NAMES only: no value, no length, no shape — a drifted field may
 * hold a prompt, a token, or a whole JSON Schema, and none of that belongs in
 * an audit row.
 *
 * Names are neutralised HERE, at the single point they are minted, rather than
 * at each sink: the observation reaches a gateway log line, a jsonl audit row
 * and an operator summary, and a rule applied per-sink is a rule one new sink
 * forgets.
 */
export function contractDriftFor(toolName: string, raw: unknown): ContractDriftObservation | null {
  const special = exactSpecialSchemaFor(toolName);
  if (!special) return null;
  const contract = special.contract;
  const validated = validateToolInput(toolName, raw, 'enforce');
  if (!validated.ok || validated.strippedKeys.length === 0) return null;
  const droppedKeys = validated.strippedKeys
    .slice(0, CONTRACT_DRIFT_MAX_KEYS)
    .map((k) => k.replace(DRIFT_KEY_CONTROL_CHARS, ' ').slice(0, CONTRACT_DRIFT_MAX_KEY_LEN));
  const rev = special.revision;
  return {
    contract,
    droppedKeys,
    ...(validated.strippedKeys.length > CONTRACT_DRIFT_MAX_KEYS ? { truncated: true } : {}),
    ...(rev ? { revision: { measuredAt: rev.measuredAt, hostVersion: rev.hostVersion, selection: rev.selection } } : {}),
  };
}
