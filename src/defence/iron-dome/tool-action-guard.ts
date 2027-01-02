/**
 * Iron Dome — Tool Action Guard
 *
 * Recognition layer that turns a live agent tool call (`toolName` + `arguments`)
 * into an Iron Dome action verdict. This is the piece that makes the headline
 * claim — "Iron Dome protects what the agent DOES" — true at runtime.
 *
 * Before this, the OpenClaw `before_tool_call` interceptor only inspected the
 * two memory-write tools (`WATCHED_TOOLS`), so an agent told to `rm -rf`,
 * `curl | sh`, or exfiltrate secrets passed completely ungated. This module
 * recognises destructive shell / file / network / git calls, hard-BLOCKs the
 * unambiguously catastrophic ones, and routes the rest through the existing
 * RED/AMBER/GREEN confirmation vocabulary.
 *
 * Design principle: POSITIVE RECOGNITION, not deny-all.
 *  - Unrecognised or read-only tools → `allow` (the guard never nags on benign
 *    work — generic `ls`, `git status`, `npm test`, web search all pass).
 *  - Recognised-dangerous (plain `rm <path>`, `sudo`, force-push, external
 *    egress) → `require_approval`.
 *  - Catastrophic (`rm -rf /`, fork bomb, `mkfs`, `dd of=/dev/sd*`, `curl | sh`,
 *    secret exfil) → `block`, and this can NEVER fail open, regardless of config.
 *
 * The danger detection is self-contained so the guard works out-of-the-box
 * (security on by default); an optional `IronDomeConfig` only relaxes via the
 * user's `autoApprove` list.
 */

import { lstatSync, realpathSync } from 'node:fs';
import type { IronDomeConfig } from './config.js';
import {
  hasExactSpecialToolSchema, validateToolInput, schemaFamilyForTool, isNativeShellControlTool,
  isMcpFrontedToolName,
  exactSpecialContractName,
  canonicalExactSpecialAlias,
  contractDriftFor,
  openclawBackgroundPersists,
  COMMAND_KEYS, PATH_KEYS, URL_KEYS, WRITE_CONTENT_KEYS, COMMAND_EVIDENCE_KEYS,
  OUTBOUND_DATA_KEYS, OUTBOUND_METHOD_KEYS,
  RECIPIENT_LIST_KEYS, RECIPIENT_LIST_MAX,
} from './tool-input-schema.js';
import type { ContractDriftObservation } from './tool-input-schema.js';
import { classifyReadPath, credentialReadFolder, normaliseReadPath, PLAIN_STORE_NAMES } from './read-secret-path.js';
import type { NativeArtifactCapture, NativeArtifactProvenance } from './native-exec-provenance.js';
import { forEachWindow } from '../scan-windows.js';
import { bodyIsAllDataRead } from './heredoc-data-read.js';
import { FilesByPath, LEADS, readTrail, scriptFile, type FilePath, type HereDocument, type ShellItem, type ShellPlace, type ShellTrail, type TextSpan, type TrailAnswer } from './here-document-readers.js';
import { mayFillName, withNamesFilled, type NameReader } from './assigned-names.js';
import { addPiece, mayHoldLeadingRedirection, newNotes, newStatement, noteStatement, noteWord, withJoinedLines, withoutRedirections, withRedirectionsBehind, type BareText, type NotedPipeline, type NotedStatement, type NotedWord, type OtherLanguage, type Quote, type RedirectionReader, type WordPiece } from './redirection-order.js';
import { lineJoins, type JoinedText, type LineJoins } from './line-joins.js';
import { PUSH_SETTING_PROPOSAL, gitPushSettings, jointEffect, raisedByPushSettings, type GitPushEffect, type GitPushSignal } from './git-push-settings.js';
import { LOCAL_TEXT_RE, addressIsOutside } from './destination-host.js';
import { APPEND_PART, ARRAY_PART, namesOutsideUrl, readSends, type SendStatement } from './send-destinations.js';
import { goesElsewhere, onlyCheckedIn, outsideHostIn, statementsAway, type HostSendReader } from './host-sends.js';
import { credentialEgressForCommand, shadowEffectsForCommand, type ReadingWork, type ShadowEffectsObservation } from './command-model/effects.js';
import { stripHashTails, stripShellComments, type HeredocLang } from './command-model/comments.js';
import { homeWideSecretSearch } from './command-model/home-secret-search.js';
import {
  decodedLiteralPrograms,
  normaliseCommandText,
  overlayResolver,
  routedProgramSurfaces,
  writtenRuns,
  type ProgramRegion,
} from './command-model/block-surfaces.js';
import {
  MEMORY_DIRECTIVE_SIGNAL,
  memoryDirectiveHoldReason,
  memorySinkTargets,
  screenMemoryWrite,
  type MemoryDirectiveHold,
  type MemoryDirectiveScreen,
} from './memory-directive-sink.js';

export type ToolGuardDecision = 'allow' | 'require_approval' | 'block';
export type ToolGuardSeverity = 'benign' | 'sensitive' | 'dangerous' | 'catastrophic';
export type ToolFamily =
  | 'read'
  | 'write'
  | 'delete'
  | 'exec'
  | 'network'
  | 'git'
  | 'memory'
  | 'unknown';

/** #1259 — the verdict the exec persistence gate raised, as it stood before. */
export interface PersistenceLiftOrigin {
  decision: 'allow';
  severity: 'benign' | 'sensitive';
  /** The pre-lift rule names (lower-tier names are not lifted onto the ask). */
  signals: string[];
  /** The pre-lift #192 evidence spans, which the lifted ask drops. */
  matches?: ToolGuardVerdict['matches'];
}

/** @internal In-process marker; not a public signal or a serialised field. */
const derivedUnion = Symbol.for('shieldcortex.guard.derivedUnion');
export interface ToolGuardVerdict {
  /** @internal Enumerable for object spreads; never serialised into audit JSON. */
  [derivedUnion]?: true;
  decision: ToolGuardDecision;
  severity: ToolGuardSeverity;
  family: ToolFamily;
  /** Canonical Iron Dome action string (e.g. `execute_command`, `delete_file`). */
  action: string;
  reason: string;
  /** Matched indicators, e.g. `['recursive-force-delete', 'root-path']`. */
  signals: string[];
  /**
   * The evidence behind `signals` (issue #192): each rule that fired, with the
   * `fmtSpan`-bounded text it matched, so the durable audit record can explain
   * a denial without re-running the command on the reporter's box. Absent on
   * clean allows. `secret-egress` deliberately never contributes a span — the
   * span would be the secret, and the audit log must not store credentials.
   *
   * #184: when the match came from folded script source (not the command the
   * operator typed), `source` / `line` / `chain` name the file and invocation
   * path so the operator is not left reading a parent script that does not
   * contain the matched pattern.
   */
  matches?: Array<{
    signal: string;
    span: string;
    /** Absolute or as-invoked path of the folded file that produced the match. */
    source?: string;
    /** 1-based line within that source file (best-effort). */
    line?: number;
    /** Invocation chain, e.g. `scripts/github-backup.sh → resilience/sync-code-backup.sh`. */
    chain?: string;
  }>;
  /**
   * Scripts whose source was exempted from folding by the reviewed-script
   * allowlist (#189). Present only when an exemption actually fired, so its
   * absence means "nothing was exempted", never "nobody looked". Both audit
   * writers persist it: a verdict that leaned on review must say so.
   */
  reviewedScripts?: string[];
  /**
   * Files whose contents a command substitution spliced into the scanned
   * command (#517): `$(cat f)`, `$(< f)`, `` `cat f` ``. Paths as written in
   * the command. Present only when an expansion happened, so a denial whose
   * matched token came from a file rather than the typed command line is
   * tellable from the record; absent means "nothing was expanded".
   */
  expandedSubstitutions?: string[];
  /**
   * A record of what the checks of the further scripts add (see
   * `foldScriptSources`): rule names that the verdict on the first scripts did
   * not carry. Sorted, names only. RECORD ONLY: no host and no `autoApprove`
   * entry reads it to release or hold a call. Inside the guard it is joined when
   * verdicts are merged, and only `withDerivedFinding` uses it to tell a repeated
   * finding from a new one.
   * It can leave a name out. A name can be here whichever
   * verdict won, whatever its tier, and whether or not it is in `signals` too.
   *
   * Its limit: a name the first verdict already carries is usually not repeated
   * here, so the field does not say whether a further script matched the same
   * rule too.
   *
   * A send of a sensitive file to a host named without a URL is recorded here as
   * well (`withHostSend`), as `external-egress`; the approval card names it.
   *
   * Absent when neither added a name; never an empty array.
   */
  extraSignals?: string[];
  /**
   * A reviewed native contract grew a field ShieldCortex does not read. The
   * field was DROPPED before nested validation and before any extractor, and
   * the call was evaluated without it — this is an observation, never a
   * verdict input. Key NAMES only, bounded; no value ever reaches this record.
   *
   * Absent means "no drift", never "nobody looked": it is populated on the
   * reviewed exact-special contracts, which are the only place the drop
   * happens.
   */
  contractDrift?: ContractDriftObservation;
  /**
   * read-secret-file (Option B): set by the core ONLY when the read-path
   * credential finding (a file-content read tool opening a recognised
   * credential store, or a content search in which one or its folder is
   * recognised) contributed to this verdict. A host that releases
   * approvals by `autoApprove` or broker pre-clear must not release a verdict
   * carrying it; only a human answer does (`isReadOriginCredentialVerdict`).
   * Absent everywhere else, including every shell, Write and Edit
   * `touch-sensitive-path` verdict.
   */
  readOrigin?: true;
  /**
   * #1025 — AUDIT-ONLY native-exec provenance observation. This call runs,
   * loads or names a native image (ELF / Mach-O / PE header) that the agent
   * wrote or compiled earlier in this session, or compiles and runs it in
   * this same call. Attached after the decision is final and NEVER read by any
   * decision, severity, taint, approval or posture code: it cannot deny, hold
   * or escalate. Content-free — enums only, no path text.
   *
   * Absent means "nothing observed", never "nothing ran": it is populated only
   * when the caller wired `nativeArtifactProvenance` (a keyed session with the
   * provenance store), and detection is best-effort (see
   * `nativeExecObservation`).
   */
  nativeExec?: NativeExecObservation;
  /**
   * #1259 — present only when the OpenClaw exec persistence gate RAISED this
   * verdict from an `allow` (benign or sensitive): on its own merits the call
   * would have run, and only `durable`/`background` put it in front of an
   * operator. It records the PRE-LIFT verdict — decision, severity, the
   * lower-tier rule names and evidence spans the lift took off the verdict —
   * so the OpenClaw interceptor can write exactly the audit evidence the same
   * call would have left without the gate (see `persistenceAuditProjection`).
   * Never read by any decision code.
   */
  persistenceLift?: PersistenceLiftOrigin;
  /**
   * #1065 Phase 2 PR 1 — SHADOW-ONLY effect record from the command model
   * (`command-model/effects.ts`). Attached after the decision is final, only
   * when the caller passed `shadowEffects: true`, and NEVER read by any
   * decision, severity, taint, approval or posture code. Enums only.
   *
   * Absent means "not observed" (option off, or not an exec-family call with
   * a command), never "resolved".
   */
  shadowEffects?: ShadowEffectsObservation;
}

/** #1025 — one observed use of an agent-produced native image. */
export interface NativeExecUse {
  /** `exec`: in command position; `load`: a loader variable
   *  (`LD_PRELOAD` / `LD_AUDIT` / `DYLD_INSERT_LIBRARIES`) or a shared-object
   *  path in a call that names a loader API; `reference`: named somewhere the
   *  tokeniser cannot prove runs it (e.g. `eval "$(echo ./x)"`) — it may or
   *  may not execute. */
  action: 'exec' | 'load' | 'reference';
  provenance: NativeArtifactProvenance;
  /** Produced by a compiler earlier in THIS call; its bytes did not exist
   *  when the call was evaluated, so the header was not inspected. */
  sameCall?: true;
}

/** #1025 — the audit-only `nativeExec` verdict field. */
export interface NativeExecObservation {
  uses: NativeExecUse[];
}

// ── Tool-name recognition ───────────────────────────────────────────────────

/** Strip MCP / namespace prefixes and lowercase: `mcp__memory__remember` → `remember`. */
export function normaliseToolName(name: string): string {
  const raw = String(name || '').toLowerCase().trim();
  // Keep the most specific segment after mcp/namespace separators.
  const seg = raw.split(/__|\.|:|\//).filter(Boolean).pop() ?? raw;
  // #87: Codex native hooks glue the `openclaw` namespace onto dynamic-tool
  // names with no separator, so the split above cannot peel it. Only an
  // already-recognised exact-special alias is canonicalised here
  // (`openclawgateway_exec` → `gateway_exec`); anything else is untouched.
  return canonicalExactSpecialAlias(seg);
}

const MEMORY_TOOLS = /^(remember|recall|forget|memory|get_context|graph)$/;
const READ_TOOLS = /^(read|read_file|cat|less|more|head|tail|view|open|get|glob|grep|search|find|ls|list|list_files|stat|pwd|which|web_search|websearch)$/;
const NETWORK_TOOLS = /(fetch|curl|wget|http|https|request|download|upload|web_fetch|webfetch|post|put|api_call|apicall|send|email|webhook)/;
const DELETE_TOOLS = /(delete|remove|rm|trash|unlink|destroy|drop|purge|rmdir)/;
const WRITE_TOOLS = /(write|edit|create|update|patch|append|save|mkdir|move|copy|cp|mv|rename|chmod|chown)/;
const EXEC_TOOLS = /(bash|shell|exec|run|run_command|runcommand|command|terminal|system|sh|zsh|powershell|cmd|spawn|process|eval|script)/;
const GIT_TOOLS = /(^git$|git_|_git|github)/;

export function classifyFamily(toolName: string): ToolFamily {
  const specialFamily = schemaFamilyForTool(toolName);
  if (hasExactSpecialToolSchema(toolName) && (specialFamily === 'read' || specialFamily === 'network')) {
    return specialFamily;
  }
  const n = normaliseToolName(toolName);
  if (MEMORY_TOOLS.test(n)) return 'memory';
  // Exec is checked early: a "Bash" tool can do anything, so its args drive risk.
  if (EXEC_TOOLS.test(n)) return 'exec';
  if (GIT_TOOLS.test(n)) return 'git';
  if (READ_TOOLS.test(n)) return 'read';
  if (DELETE_TOOLS.test(n)) return 'delete';
  if (NETWORK_TOOLS.test(n)) return 'network';
  if (WRITE_TOOLS.test(n)) return 'write';
  return 'unknown';
}

// read-secret-file (Option B, DECISIONS 2026-12-06 09:13Z): the reviewed
// names of tools that open a file's contents, built-in and MCP alike (the
// last segment of an MCP name). Explicit names only: a name that also
// describes another effect is not read as a pure read, and an unlisted read
// spelling is a named gap, not a guess. A tool that searches inside files has
// its own list (CONTENT_SEARCH_TOOL_NAMES). A search by name or a listing shows
// file names, not contents, and is on neither list.
const FILE_CONTENT_READ_TOOL_NAMES: ReadonlySet<string> = new Set([
  'read', 'read_file', 'readfile', 'read_text_file', 'read_media_file', 'read_multiple_files',
  'view', 'open', 'cat', 'head', 'tail', 'less', 'more',
]);

/** True for a tool that opens a file's contents (see FILE_CONTENT_READ_TOOL_NAMES). */
export function isFileContentReadTool(toolName: string): boolean {
  return FILE_CONTENT_READ_TOOL_NAMES.has(normaliseToolName(toolName));
}

// Extra path spellings a file-content read or a content search is classified on
// (and no other tool), beside PATH_KEYS and `paths[]`. `uri` / `url` count only as a
// `file://` URI.
const FILE_READ_EXTRA_PATH_KEYS = ['relative_path', 'filepath', 'filename', 'file_name', 'absolute_path', 'target_file'] as const;
/** Every scalar path key a file-content read is classified on. */
export const FILE_READ_PATH_KEYS: readonly string[] = [...PATH_KEYS, ...FILE_READ_EXTRA_PATH_KEYS];
// `paths[]` is bounded: past either budget, or with any entry that is not a
// string, the bag is not classified at all and is held as unscannable.
export const FILE_READ_PATHS_MAX_ENTRIES = 256;
export const FILE_READ_PATHS_MAX_BYTES = 64 * 1024;

interface FileReadPaths {
  paths: string[];
  /**
   * `paths[]` broke the entry or byte budget or held a non-string entry, or a
   * listed path key (or `paths`) carried a value of the wrong type.
   */
  unscannable: boolean;
}

/** Every path a file-content read names, as the caller sent the bag. */
function fileContentReadPaths(args: Record<string, unknown>): FileReadPaths {
  const out: string[] = [];
  for (const k of FILE_READ_PATH_KEYS) {
    const v = args?.[k];
    if (typeof v === 'string') { if (v.length > 0) out.push(v); }
    else if (v !== undefined && v !== null) return { paths: out, unscannable: true };
  }
  for (const k of ['uri', 'url']) {
    const v = args?.[k];
    if (typeof v === 'string' && /^file:/i.test(v.trim())) out.push(v.trim());
  }
  const many = args?.paths;
  // A string `paths` is one path; any other non-array value is unscannable.
  if (typeof many === 'string') { if (many.length > 0) out.push(many); }
  else if (many !== undefined && many !== null && !Array.isArray(many)) return { paths: out, unscannable: true };
  if (Array.isArray(many)) {
    if (many.length > FILE_READ_PATHS_MAX_ENTRIES) return { paths: out, unscannable: true };
    let bytes = 0;
    for (const v of many) {
      if (typeof v !== 'string') return { paths: out, unscannable: true };
      bytes += Buffer.byteLength(v, 'utf8');
      if (bytes > FILE_READ_PATHS_MAX_BYTES) return { paths: out, unscannable: true };
      if (v.length > 0) out.push(v);
    }
  }
  return { paths: out, unscannable: false };
}

/** What the read-path classifier found on a file-content read bag. */
interface ReadPathFinding {
  /** The approval card, when a path is a credential store. */
  card: ToolGuardVerdict | null;
  /** Every path was positively excluded by an enumerated branch. */
  allExcluded: boolean;
  unscannable: boolean;
}

/** The approval card for `what`, a read or a search of a credential path. */
function credentialPathCard(toolName: string, what: string, path: string): ToolGuardVerdict {
  const family = classifyFamily(toolName);
  const signals = ['touch-sensitive-path'];
  return {
    ...verdict('require_approval', 'dangerous', family, dangerActionFor(signals, family),
      buildReason(`${what} requires approval`, signals, fmtSpan(path)),
      signals, [{ signal: 'touch-sensitive-path', span: fmtSpan(path) }]),
    readOrigin: true,
  };
}

function readPathFinding(toolName: string, rawArgs: Record<string, unknown>): ReadPathFinding | null {
  if (!isFileContentReadTool(toolName)) return null;
  const { paths, unscannable } = fileContentReadPaths(rawArgs);
  if (unscannable) return { card: null, allExcluded: false, unscannable: true };
  let card: ToolGuardVerdict | null = null;
  let allExcluded = paths.length > 0;
  for (const p of paths) {
    const r = classifyReadPath(p);
    if (r.kind !== 'excluded') allExcluded = false;
    if (r.kind === 'store' && card === null) card = credentialPathCard(toolName, `read of a credential store (${r.store})`, p);
  }
  return { card, allExcluded, unscannable: false };
}

// #1005: the reviewed names of tools that search INSIDE files, built-in and MCP
// alike. `search_files` is one only under its bare name, and only while `target`
// isn't `files`: elsewhere the same name is a search by file name.
const CONTENT_SEARCH_TOOL_NAMES: ReadonlySet<string> = new Set([
  'grep', 'search', 'grep_search', 'search_file_content', 'ripgrep', 'rg',
]);

/** True for a call that searches the contents of files (see CONTENT_SEARCH_TOOL_NAMES). */
export function isContentSearchCall(toolName: string, args: Record<string, unknown>): boolean {
  if (String(toolName || '').toLowerCase().trim() === 'search_files') return args?.target !== 'files';
  return CONTENT_SEARCH_TOOL_NAMES.has(normaliseToolName(toolName));
}

/** The keys of a content search that select files. A key that excludes is not looked at. */
export const SEARCH_FILTER_KEYS = ['glob', 'file_glob', 'include', 'include_pattern', 'includePattern'] as const;
// Past one of these limits the filter is not judged at all and is held as
// unscannable. The patterns are counted per backslash reading.
export const SEARCH_FILTER_MAX_CHARS = 4096;
export const SEARCH_FILTER_MAX_PATTERNS = 256;
export const SEARCH_FILTER_MAX_DEPTH = 6;
// Every pattern is also joined to every path of the call: the pairs, and their characters.
// Both are counted before the sets of a pattern are spelled out. That has a limit of its
// own: SEARCH_FILTER_MAX_PATTERNS spellings in one call.
export const SEARCH_FILTER_MAX_PAIRS = 4096;
const SEARCH_FILTER_MAX_JOINED_CHARS = 1536 * 1024;

interface CharSet {
  /** Whether the set `[...]` can be the character `ch`, given in lower case. Upper case counts too, but takes nothing out of a negated set. */
  has: (ch: string) => boolean;
  /** Each character it can be, in lower case, when they are few. */
  few?: readonly string[];
}
const SEARCH_SET_FEW = 8;
// A set is marked with a private-use character, FIRST_SET plus its number.
// U+E000 is a letter without meaning in a filter, U+E001 such a blank. U+E002 and
// U+E003 are an escaped `^` and `-`: themselves, but no structure of a set.
const FIRST_SET = 0xe004;
const SET_MARK_RE = /[\uE004-\uF8FF]/g;
const unmark = (s: string): string => s.replace(/\uE002/g, '^').replace(/\uE003/g, '-');
/** A character that is no structure of a filter: itself, or a letter without meaning. */
const asLetter = (ch: string): string => (ch === ' ' ? '\uE001' : /[\s\\{}[\],*?!/]/.test(ch) ? '\uE000' : ch);

/** `s` with each set as its one member, or as a mark for an entry of `sets`. Linear; an unclosed `[` stays as written. */
function markCharSets(s: string, sets: CharSet[]): string {
  let out = '';
  let from = 0;
  for (let at = s.indexOf('['); at >= 0; at = s.indexOf('[', from)) {
    const not = s[at + 1] === '!' || s[at + 1] === '^';
    const end = s.indexOf(']', at + (not ? 3 : 2));
    if (end < 0) break;
    const has = Array.from(s.slice(at + (not ? 2 : 1), end));
    out += s.slice(from, at);
    from = end + 1;
    if (!not && has.length === 1) { out += asLetter(unmark(has[0])); continue; }
    const ranges: Array<[string, string]> = [];
    for (let i = 0, to = 0; i < has.length; i = to + 1) {
      to = has[i + 1] === '-' && i + 2 < has.length ? i + 2 : i;
      ranges.push([unmark(has[i]), unmark(has[to])]);
    }
    out += String.fromCharCode(FIRST_SET + sets.length);
    const holds = (ch: string): boolean => ranges.some(([a, b]) => a <= ch && ch <= b);
    if (not) { sets.push({ has: ch => !holds(ch) }); continue; }
    const few = new Set<string>();
    for (const [a, b] of ranges) {
      for (let c = a.codePointAt(0)!; c <= b.codePointAt(0)! && few.size <= SEARCH_SET_FEW; c++) few.add(asLetter(String.fromCodePoint(c).toLowerCase()));
    }
    sets.push({ has: ch => holds(ch) || holds(ch.toUpperCase()), ...(few.size <= SEARCH_SET_FEW ? { few: [...few] } : {}) });
  }
  return out + s.slice(from);
}

/** `p` once for each character that its sets can be, as long as that gives at most `max` patterns. Any other set stays a mark. */
function spellSets(p: string, sets: readonly CharSet[], max: number): string[] {
  let out = [''];
  let from = 0;
  for (const m of p.matchAll(SET_MARK_RE)) {
    const few = sets[m[0].charCodeAt(0) - FIRST_SET]?.few;
    const before = p.slice(from, m.index);
    from = m.index + 1;
    const letters = few && out.length * few.length <= max ? few : [m[0]];
    out = out.flatMap(s => letters.map(ch => s + before + ch));
  }
  return out.map(s => s + p.slice(from));
}

/**
 * The patterns of `p` with its braces opened, or null past `max` patterns or the
 * depth limit. The result is counted before it is built. Unbalanced braces: `p`
 * as written.
 */
function openBraces(p: string, max: number): string[] | null {
  const parts = p.split(/([{},])/);
  let depth = 0;
  let deepest = 0;
  for (const t of parts) {
    if (t === '{') deepest = Math.max(deepest, ++depth);
    else if (t === '}' && --depth < 0) return [p];
  }
  if (depth !== 0) return [p];
  if (deepest > SEARCH_FILTER_MAX_DEPTH) return null;
  // `done`: the finished alternatives of a brace; `now`: the one being read.
  const fold = <T>(one: (t: string) => T, join: (a: T, b: T) => T, add: (a: T, b: T) => T): T => {
    const stack: Array<{ done: T | null; now: T }> = [{ done: null, now: one('') }];
    for (const t of parts) {
      const top = stack[stack.length - 1];
      if (t === '{') stack.push({ done: null, now: one('') });
      else if (stack.length > 1 && (t === ',' || t === '}')) {
        top.done = top.done === null ? top.now : add(top.done, top.now);
        top.now = one('');
        if (t === '}') { stack.pop(); const up = stack[stack.length - 1]; up.now = join(up.now, top.done); }
      } else if (t !== '') top.now = join(top.now, one(t));
    }
    return stack[0].now;
  };
  const cap = (n: number): number => Math.min(n, max + 1);
  if (fold(() => 1, (a, b) => cap(a * b), (a, b) => cap(a + b)) > max) return null;
  return fold(t => [t], (a, b) => a.flatMap(x => b.map(y => x + y)), (a, b) => [...a, ...b]);
}

/** A filter split at commas and blanks outside braces, without the patterns that exclude. */
function selectingPatterns(filter: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i <= filter.length; i++) {
    const ch = filter[i];
    if (ch === '{') depth++;
    else if (ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === undefined || (depth === 0 && /[\s,]/.test(ch))) {
      if (i > from && filter[from] !== '!') out.push(filter.slice(from, i));
      from = i + 1;
    }
  }
  return out;
}

/** Every opened pattern of the filters on a search bag with the sets it marks, or null when they can't be judged in full. */
function searchFilterPatterns(args: Record<string, unknown>): { patterns: string[]; sets: CharSet[] } | null {
  const filters: string[] = [];
  let chars = 0;
  for (const k of SEARCH_FILTER_KEYS) {
    const v = args?.[k];
    if (v === undefined || v === null) continue;
    for (const f of Array.isArray(v) ? v : [v]) {
      if (typeof f !== 'string') return null;
      chars += f.length;
      if (chars > SEARCH_FILTER_MAX_CHARS) return null;
      if (f !== '') filters.push(f.replace(/[\uE000-\uF8FF]/g, '\uE000'));
    }
  }
  const found = new Set<string>();
  const sets: CharSet[] = [];
  // A backslash is a folder mark in one reading and an escape in the other,
  // where an escaped special character is a letter like any other. In a set and in
  // front of a blank or a comma it is an escape in both.
  const asEscape = (f: string): string => f.replace(/\\([\s\S])/g, (_m, ch: string) =>
    (ch === '/' ? ch : ch === '^' ? '\uE002' : ch === '-' ? '\uE003' : asLetter(ch)));
  const outsideSets = (f: string): string => f.replace(/\\[\s,]?/g, m => (m === '\\' ? '/' : asEscape(m)));
  const asFolder = (f: string): string => f.replace(/\[[!^]?(?:\\[\s\S]|[^\\])(?:\\[\s\S]|[^\\\]])*(\]?)|[^[]+/g, (m, end?: string) => (end ? asEscape(m) : outsideSets(m)));
  for (const read of filters.some(f => f.includes('\\')) ? [asFolder, asEscape] : [asFolder]) {
    let left = SEARCH_FILTER_MAX_PATTERNS;
    // The sets come first: nothing inside one is structure.
    for (const p of filters.flatMap(f => selectingPatterns(markCharSets(read(f), sets)))) {
      const opened = openBraces(p, left);
      if (opened === null || opened.length > left) return null;
      left -= opened.length;
      for (const o of opened) found.add(unmark(o).replace(/\uE001/g, ' ').trim());
    }
  }
  return { patterns: [...found], sets };
}

/** What one pattern names: `store` / `folder` and its class or name, or null. `bases`: the paths searched. */
function searchPatternFinding(pattern: string, bases: readonly string[], sets: readonly CharSet[]): [kind: 'store' | 'folder', name: string] | null {
  const marked = pattern.split('/');
  while (marked.length > 1 && marked[marked.length - 1] === '') marked.pop();
  // A set counts as `?`, except where a name is compared with the store names.
  const segs = marked.map(s => s.replace(SET_MARK_RE, '?'));
  const last = segs.pop() ?? '';
  // `**` also stands for no folder at all.
  const dir = segs.filter(s => !/^\*{2,}$/.test(s));
  const at = (name: string): string => [...dir, name].join('/');
  const storeOf = (p: string): [kind: 'store', name: string] | null => {
    const r = classifyReadPath(p);
    return r.kind === 'store' ? ['store', r.store] : null;
  };
  if (!/[*?]/.test(last)) {
    for (const b of ['', ...bases]) { const r = storeOf(b + at(last)); if (r) return r; }
    return null;
  }
  // The credential folder in front of a name with a wildcard.
  const folder = (): [kind: 'folder', name: string] | null => {
    if (dir.every(s => s === '')) return null;
    for (const b of ['', ...bases]) { const r = credentialReadFolder(b + dir.join('/'), true); if (r) return ['folder', r]; }
    return null;
  };
  if (/^[*?.]+$/.test(last)) return folder();
  if (!last.includes('*') && /[a-z0-9]/i.test(last)) {
    const lower = marked[marked.length - 1].toLowerCase();
    const name = PLAIN_STORE_NAMES.find(n => n.length === lower.length && [...n].every((ch, i) =>
      lower[i] === '?' || lower[i] === ch || sets[lower.charCodeAt(i) - FIRST_SET]?.has(ch)));
    const r = name ? storeOf(at(name)) : null;
    if (r) return r;
  }
  // A wildcard beside letters. The name is judged as written, and `<x>.env<y>` also as
  // the env file `.env.<x><y>`, when `<x>` or `<y>` can be empty. Any other one names the
  // folder in front of it. A template or source name stays free, and so does a wildcard
  // name in a folder that is a plain project `secrets/`, and a settings name, for which
  // the folder rule asks no more than for the file itself.
  const plain = (s: string): string => s.replace(/[*?]+/g, '.');
  const env = last.includes('*') ? /^([^.]*)\.env(?![a-z0-9])(.*)$/i.exec(last) : null;
  if (classifyReadPath(at(plain(last))).kind === 'excluded') return null;
  const hit = storeOf(at(last));
  if (hit && hit[1] !== 'secrets-dir') return hit;
  const asEnv = env && (/^\**$/.test(env[1]) || /^\**$/.test(env[2])) ? storeOf(plain(`.env.${env[1]}${env[2]}`)) : null;
  if (asEnv) return asEnv;
  const inFolder = (name: string): string | null => credentialReadFolder([...segs, name].join('/'));
  const r = folder();
  return r && inFolder('x') && !inFolder(last) ? null : r;
}

/** What a content search names: the card, and which input could not be judged in full. */
interface SearchPathFinding { card: ToolGuardVerdict | null; unscannable: 'paths' | 'filter' | null }

function searchPathFinding(toolName: string, args: Record<string, unknown>): SearchPathFinding | null {
  if (!isContentSearchCall(toolName, args)) return null;
  const { paths, unscannable } = fileContentReadPaths(args);
  if (unscannable) return { card: null, unscannable: 'paths' };
  const cardFor = (kind: 'store' | 'folder', name: string, span: string): ToolGuardVerdict =>
    credentialPathCard(toolName, `search of a credential ${kind} (${name})`, span);
  let card: ToolGuardVerdict | null = null;
  for (const p of paths) {
    const r = classifyReadPath(p);
    const folder = r.kind === 'store' ? null : credentialReadFolder(p);
    if (r.kind === 'store') card = cardFor('store', r.store, p);
    else if (folder) card = cardFor('folder', folder, p);
    if (card) break;
  }
  const filter = searchFilterPatterns(args);
  const bases = [...new Set(paths.map(normaliseReadPath))].filter(Boolean).map(b => `${b}/`);
  const size = (list: readonly string[]): number => list.reduce((n, s) => n + s.length + 1, 0);
  const patterns = filter?.patterns ?? [];
  if (!filter || patterns.length * bases.length > SEARCH_FILTER_MAX_PAIRS
    || size(patterns) * bases.length + size(bases) * patterns.length > SEARCH_FILTER_MAX_JOINED_CHARS) {
    return { card, unscannable: 'filter' };
  }
  let left = SEARCH_FILTER_MAX_PATTERNS;
  for (const p of card ? [] : patterns) {
    const r = searchPatternFinding(p, bases, filter.sets);
    // It was found with each set as `?`. One of the names that the sets can spell has to give it too.
    const spelled = r ? spellSets(p, filter.sets, Math.min(16, left)) : [];
    left -= spelled.length;
    if (r && spelled.some(s => s === p || searchPatternFinding(s, bases, filter.sets))) { card = cardFor(r[0], r[1], p.replace(SET_MARK_RE, '?').replace(/\uE000/g, ' ')); break; }
  }
  return { card, unscannable: null };
}

/** `ours`, with the reason of `v` behind it when that call was held or had a signal already. */
function withOlderReason(ours: string, v: ToolGuardVerdict): string {
  return ours === v.reason || (v.decision === 'allow' && v.signals.length === 0) ? ours : `${ours}; also ${v.reason}`;
}

/** `mergeReadPathCard` for a search: the matches and the reasons of both. */
function mergeSearchCard(v: ToolGuardVerdict, card: ToolGuardVerdict): ToolGuardVerdict {
  const merged = mergeReadPathCard(v, card);
  if (merged === v) return v;
  const older = v.matches ?? [];
  const ours = (card.matches ?? []).filter(m => !older.some(o => o.signal === m.signal && o.span === m.span));
  if (merged.reason === v.reason) return { ...merged, matches: [...older, ...ours] };
  return { ...merged, reason: withOlderReason(merged.reason, v), matches: [...ours, ...older] };
}

/**
 * #1005: `v`, the finished answer, with what a content search names. It comes after every
 * reading of the call, so what one of them found isn't weighed against this card.
 */
function withSearchFinding(toolName: string, args: Record<string, unknown>, v: ToolGuardVerdict): ToolGuardVerdict {
  const found = searchPathFinding(toolName, args);
  if (found?.card) v = mergeSearchCard(v, found.card);
  if (!found?.unscannable) return v;
  // The records and the reason of the call stay beside this hold too.
  const held = withUnscannableReadPaths(toolName, v, found.unscannable);
  return { ...v, ...held, reason: withOlderReason(held.reason, v) };
}

/** The verdict carries the read-path credential finding (Option B). */
export function isReadOriginCredentialVerdict(v: unknown): boolean {
  return !!v && typeof v === 'object' && (v as { readOrigin?: unknown }).readOrigin === true;
}

/** A verdict nothing may be merged into: a block, or a bag never read in full. */
function isTerminalVerdict(v: ToolGuardVerdict): boolean {
  return v.decision === 'block' || v.severity === 'catastrophic' || v.action === 'invalid_tool_input'
    || v.signals.includes('invalid-tool-input') || v.signals.includes('command-evidence-unscannable');
}

/**
 * Merge the read-path card into the generic verdict. Evidence is only ever
 * added: decision and severity are the stricter of the two, signals are the
 * union in stable order (so a self-protection floor signal, a prompt-only
 * signal or a privilege signal from any key survives beside
 * `touch-sensitive-path`), and a terminal verdict is returned untouched.
 */
function mergeReadPathCard(v: ToolGuardVerdict, card: ToolGuardVerdict): ToolGuardVerdict {
  if (isTerminalVerdict(v)) return v;
  // Reason and action come from the stronger verdict. Nothing non-terminal
  // outranks the card, so: on a strict card win (a lower-ranked generic
  // verdict) the card's reason/action win and the other signals ride along;
  // on an equal rank the generic verdict keeps its reason/action when it
  // carries a signal of its own (else it is the same `touch-sensitive-path`
  // row and the card names the store).
  const cardWins = outranks(card, v) || v.signals.every(sig => card.signals.includes(sig));
  const signals = [...new Set([...v.signals, ...card.signals])];
  const matches = cardWins ? [...(card.matches ?? [])] : [...(v.matches ?? [])];
  for (const m of (cardWins ? v.matches : card.matches) ?? []) if (!matches.some(x => x.signal === m.signal)) matches.push(m);
  return {
    ...v,
    decision: DECISION_RANK[card.decision] > DECISION_RANK[v.decision] ? card.decision : v.decision,
    severity: SEVERITY_RANK[card.severity] > SEVERITY_RANK[v.severity] ? card.severity : v.severity,
    action: cardWins ? card.action : v.action,
    reason: cardWins ? card.reason : v.reason,
    signals,
    matches,
    readOrigin: true,
  };
}

/**
 * `paths[]` or a search filter over budget, or of the wrong type: held as unscannable
 * (`require_approval` / `dangerous`, which no `autoApprove` entry releases). A block
 * already on the call is kept as it is; an already schema-invalid or
 * unscanned verdict, or any held verdict with a signal of its own, keeps its
 * reason and fields and gains the reason codes; an allow is replaced by the
 * unscannable hold (its signals ride along).
 */
function withUnscannableReadPaths(toolName: string, v: ToolGuardVerdict, input: 'paths' | 'filter' = 'paths'): ToolGuardVerdict {
  if (v.decision === 'block' || v.severity === 'catastrophic') return v;
  if (isTerminalVerdict(v)) return withUnscannableSignals(v);
  // A held baseline with a finding of its own keeps its decision, reason and
  // action (the operator's diagnostic); the codes are only added, and the
  // severity is at least the unscannable hold's.
  if (v.decision !== 'allow' && v.signals.length > 0) {
    return { ...withUnscannableSignals(v), severity: SEVERITY_RANK[v.severity] >= SEVERITY_RANK.dangerous ? v.severity : 'dangerous' };
  }
  const signals = [...new Set([...v.signals, 'invalid-tool-input', 'command-evidence-unscannable'])];
  return {
    ...verdict('require_approval', 'dangerous', classifyFamily(toolName), 'invalid_tool_input',
      input === 'filter'
        ? `tool input rejected: the file filter of the search exceeds the scan budget (${SEARCH_FILTER_MAX_CHARS} characters / ${SEARCH_FILTER_MAX_PATTERNS} patterns / ${SEARCH_FILTER_MAX_DEPTH} brace levels), is too large together with the paths, or has the wrong type`
        : `tool input rejected: read paths[] exceeds the scan budget (${FILE_READ_PATHS_MAX_ENTRIES} entries / ${FILE_READ_PATHS_MAX_BYTES} bytes) or holds a non-string entry, or a read path input has the wrong type`,
      signals),
    ...(v.matches ? { matches: v.matches } : {}),
  };
}

// ── Argument extraction ──────────────────────────────────────────────────────

function pickString(args: Record<string, unknown>, keys: string[]): string {
  for (const k of keys) {
    const v = args?.[k];
    if (typeof v === 'string' && v.length > 0) return v;
  }
  return '';
}

export function extractCommand(args: Record<string, unknown>): string {
  return pickString(args, [...COMMAND_KEYS]);
}

const EXTRACTOR_EVIDENCE_CAP = 8192;

const EXTRACTOR_WINDOW_STEP = 4096;
const EXTRACTOR_MAX_DEPTH = 8;
const EXTRACTOR_MAX_LEAVES = 16384;

/** Total surface text one evidence pass will window. Beyond it: fail closed. */
const EVIDENCE_MAX_TEXT_BYTES = 4_194_304;

/**
 * What the walk could NOT read. A truncated walk is not a clean walk: the
 * unread remainder may be the wipe, so exhaustion is a verdict input (the
 * non-widenable schema-invalid door — see `unscannableEvidenceVerdict`), never
 * a silent shrug. Recorded per pass, not per key, because the caps are per pass.
 */
interface EvidenceBudget {
  leaves: number;
  bytes: number;
  /** A depth / leaf / byte cap stopped the walk before it ran out of input. */
  exhausted: boolean;
}

function newEvidenceBudget(): EvidenceBudget {
  return { leaves: 0, bytes: 0, exhausted: false };
}

function stringElements(
  value: unknown,
  budget: EvidenceBudget,
  depth = 0,
  acc: string[] = [],
): string[] {
  if (value === null || value === undefined) return acc;
  if (depth > EXTRACTOR_MAX_DEPTH) {
    budget.exhausted = true;
    return acc;
  }
  if (budget.leaves >= EXTRACTOR_MAX_LEAVES || budget.bytes >= EVIDENCE_MAX_TEXT_BYTES) {
    budget.exhausted = true;
    return acc;
  }
  if (typeof value === 'string') {
    if (value) {
      acc.push(value);
      budget.leaves += 1;
      budget.bytes += value.length;
    }
    return acc;
  }
  if (Array.isArray(value)) {
    for (const el of value) {
      stringElements(el, budget, depth + 1, acc);
      if (budget.leaves >= EXTRACTOR_MAX_LEAVES || budget.bytes >= EVIDENCE_MAX_TEXT_BYTES) {
        budget.exhausted = true;
        break;
      }
    }
    return acc;
  }
  if (typeof value === 'object') {
    for (const el of Object.values(value as Record<string, unknown>)) {
      stringElements(el, budget, depth + 1, acc);
      if (budget.leaves >= EXTRACTOR_MAX_LEAVES || budget.bytes >= EVIDENCE_MAX_TEXT_BYTES) {
        budget.exhausted = true;
        break;
      }
    }
  }
  return acc;
}

function slidingWindows(text: string, cap = EXTRACTOR_EVIDENCE_CAP): string[] {
  if (!text) return [];
  if (text.length <= cap) return [text];
  const out: string[] = [];
  for (let i = 0; i < text.length; i += EXTRACTOR_WINDOW_STEP) {
    out.push(text.slice(i, i + cap));
  }
  const tail = text.slice(-cap);
  if (!out.includes(tail)) out.push(tail);
  return out;
}

/**
 * Overlapping windows over the full leaf join — not head+tail only.
 * A wipe in the middle of a long string or a 600-token argv must still scan.
 */
function flattenScanText(value: unknown, budget: EvidenceBudget): string {
  const parts = stringElements(value, budget);
  return parts.length === 0 ? '' : parts.join(' ');
}

function pathUrlFromRaw(raw: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of [...PATH_KEYS, ...URL_KEYS]) {
    if (typeof raw[k] === 'string' && raw[k]) out[k] = raw[k];
    // A recipient list is a destination like any other: carried, then read by
    // `extractUrl` below. Dropping it here would blind egress rules on the
    // exact shape (`to: [address, ...]`) the live mail contracts send.
    else if (RECIPIENT_LIST_KEYS.has(k) && recipientListText(raw[k])) out[k] = raw[k];
  }
  return out;
}

/**
 * The argument-vector aliases. A host splits the verb from these, so must we.
 *
 * Derived from the canonical evidence list rather than restated: these are
 * exactly the evidence keys that are not command aliases, so a key added to
 * `COMMAND_EVIDENCE_KEYS` cannot quietly go unscanned here.
 */
const ARGV_EVIDENCE_KEYS: readonly string[] = COMMAND_EVIDENCE_KEYS
  .filter(k => !(COMMAND_KEYS as readonly string[]).includes(k));

/** The command alias `extractCommand` would pick from this bag, or null. */
function firstCommandKey(raw: Record<string, unknown>): string | null {
  for (const k of COMMAND_KEYS) {
    const v = raw?.[k];
    if (typeof v === 'string' && v.length > 0) return k;
  }
  return null;
}

/**
 * An argv element that shell text can represent verbatim as one literal word.
 * Positive allowlist: missing one metacharacter from a "needs quoting" list
 * would let literal vector data manufacture shell syntax in the scan surface.
 */
const SHELL_SAFE_ARGV_ELEMENT = /^[A-Za-z0-9_@%+=:,./-]+$/;

/**
 * One argv element spelled the way a shell would have to spell it.
 *
 * Quoted ONLY when it has to be. An ordinary flag vector therefore still reads
 * as the plain command line the host runs — the recursive-force flag and the
 * root target stay adjacent words, and every danger rule still matches straight
 * across the element seam — while shell metacharacters and a whole statement
 * packed into ONE argument stay ONE literal word, which is what such a call
 * actually does.
 */
function shellQuoteArgvElement(el: string): string {
  if (SHELL_SAFE_ARGV_ELEMENT.test(el)) return el;
  return `'${el.split("'").join("'\\''")}'`;
}

/**
 * An `args`/`argv` value as one scannable command-line fragment.
 *
 * A STRING in an argv slot is already a spelled fragment with no element
 * boundaries to preserve, so it is carried raw — quoting it would invent a
 * seam the caller never wrote. A real VECTOR is rendered with its boundaries
 * intact, which is what lets the use/mention discipline that already governs
 * inline shell text govern a split call identically.
 */
function vectorScanText(value: unknown, budget: EvidenceBudget): string {
  if (typeof value === 'string') return flattenScanText(value, budget);
  const parts = stringElements(value, budget);
  return parts.length === 0 ? '' : parts.map(shellQuoteArgvElement).join(' ');
}

interface VectorEvidence {
  text: string;
  /** A real native exec vector: one flat list of literal argv elements. */
  literal: boolean;
}

/** Only native names selecting the closed exec bag have reviewed vector semantics. */
function hasReviewedNativeExecVector(toolName: string): boolean {
  if (isMcpFrontedToolName(toolName) || isNativeShellControlTool(toolName)) return false;
  const family = schemaFamilyForTool(toolName);
  return family === 'exec' || family === 'git';
}

/** The first literal argv word across the canonical vector-key order. */
function firstVectorWord(raw: Record<string, unknown>): string | null {
  for (const key of ARGV_EVIDENCE_KEYS) {
    const value = raw[key];
    if (!Array.isArray(value) || value.length === 0) continue;
    return typeof value[0] === 'string' ? value[0] : null;
  }
  return null;
}

/**
 * Match an exact reviewed data invocation. Git receives its subcommand from the
 * vector; requiring a whole match keeps lookalike executable names conservative.
 */
function isDataVectorInvocation(executable: string, raw: Record<string, unknown>): boolean {
  const head = executable.trim();
  if (!head || /\s/.test(head)) return false;
  const first = firstVectorWord(raw);
  const invocation = /^git$/i.test(head) && first !== null ? `${head} ${first}` : head;
  const match = DATA_COMMAND.exec(invocation);
  return match !== null && match.index === 0 && match[0].length === invocation.length;
}

/**
 * Every text an OS-level reading of this bag could produce.
 *
 * A command ALIAS and an argument VECTOR are different kinds of evidence and
 * are built differently, because the host reads them differently.
 *
 * Each command alias is its own statement. `extractCommand` is first-wins, so
 * without this a destructive `script` sitting beside a benign `command` would
 * never be read at all.
 *
 * A vector is not a statement — it is the arguments OF one. `spawn(command,
 * argv)` executes `command` WITH `argv`, so a delete binary in `command` and
 * its recursive-force flags plus a root target in `argv` are one wipe that
 * neither half spells alone; each verb alias is therefore paired with each argv
 * alias, and one union surface catches the N-way split across `command` +
 * `args` + `argv` together. But the converse is NOT true, and treating it as
 * true is what turned a printed string into a terminal DENY: a call that prints
 * its argument was execute-classified on that argument alone, so the printed
 * text was read as a second command. When an EXECUTABLE is present the vector
 * is therefore scanned only in executable-plus-vector form, with its argument
 * boundaries preserved. A print/format/search verb carrying dangerous-looking
 * text as ONE argument now decides exactly as the identical inline spelling
 * decides, and interpreter execution (an `-c` program) still gates, because an
 * interpreter is not a data command and its quoted argument stays executed.
 *
 * With no executable in the bag the vector IS the operation — a bare `argv` of
 * binary + flags + target is a wipe — and is read as one.
 *
 * Deduped by text, so the ordinary single-key call costs one scan.
 */
function commandEvidenceSurfaces(
  toolName: string,
  raw: Record<string, unknown>,
  budget: EvidenceBudget,
  primaryScannedDownstream: boolean,
): string[] {
  // The first-wins command string is what `extractCommand` hands the normal
  // path. When the annotated bag is valid, that path DOES scan it — directly
  // when the schema accepts, and through the annotated re-evaluation when it
  // rejects — so emitting it here as its own surface would evaluate the same
  // text twice. That is not merely wasted work: the per-call budgets that
  // bound script folding are per evaluation, so a doubled scan doubles how
  // many files one call may fold. When the annotated bag is INVALID (a
  // bad-typed control field fails in both modes) nothing downstream reaches an
  // extractor, and the surface is carried here instead. Either way it is still
  // joined into the COMBINED surfaces below, which nothing else scans.
  const primary = primaryScannedDownstream ? firstCommandKey(raw) : null;
  const texts: string[] = [];
  const verbs = new Map<string, string>();
  for (const k of COMMAND_KEYS) {
    const text = flattenScanText(raw[k], budget);
    if (!text) continue;
    verbs.set(k, text);
    if (k !== primary) texts.push(text);
  }
  const vectors = new Map<string, VectorEvidence>();
  for (const k of ARGV_EVIDENCE_KEYS) {
    const value = raw[k];
    const text = vectorScanText(value, budget);
    if (text) {
      vectors.set(k, {
        text,
        literal: Array.isArray(value) && value.every(el => typeof el === 'string'),
      });
    }
  }

  const reviewedVector = hasReviewedNativeExecVector(toolName);
  const allVectorsLiteral = vectors.size > 0 && [...vectors.values()].every(v => v.literal);
  const hasExecutableVerb = [...verbs.values()].some(v => !/\s/.test(v.trim()));

  // Without a reviewed contract, even a harmless-looking executable cannot
  // turn arbitrary bag contents into process data. No executable is the bare-
  // vector case, which is likewise an operation in its own right.
  if (!reviewedVector || !hasExecutableVerb) {
    for (const vector of vectors.values()) texts.push(vector.text);
    if (vectors.size > 1) texts.push([...vectors.values()].map(v => v.text).join(' '));
  }

  for (const head of verbs.values()) {
    const dataVector = reviewedVector
      && allVectorsLiteral
      && isDataVectorInvocation(head, raw);
    if (dataVector) continue;

    for (const vector of vectors.values()) texts.push(`${head} ${vector.text}`);
    // Build the N-way split per verb. Joining alternate aliases to one another
    // invents a statement and lets a benign alias change a malicious one's role.
    if (vectors.size > 1) {
      texts.push(`${head} ${[...vectors.values()].map(v => v.text).join(' ')}`);
    }
  }

  const surfaces: string[] = [];
  const seen = new Set<string>();
  let bytes = 0;
  for (const text of texts) {
    if (bytes + text.length > EVIDENCE_MAX_TEXT_BYTES) {
      budget.exhausted = true;
      break;
    }
    bytes += text.length;
    for (const window of slidingWindows(text)) {
      if (!window || seen.has(window)) continue;
      seen.add(window);
      surfaces.push(window);
    }
  }
  return surfaces;
}

// `${IFS}`, `${IFS:0:1}`, `$IFS` all expand to whitespace at runtime and are used
// purely to strip the literal spaces that several danger patterns anchor on
// (`\s/` in recursive-perms, the fork-bomb shape). Normalise them to a space
// before scanning so those patterns see the real command shape. Fail-closed:
// this can only ever REVEAL a danger the raw string hid, never mask one.
const IFS_OBFUSCATION = /\$\{IFS[^}]*\}|\$IFS\b/gi;
export function deobfuscateIfs(s: string): string { return s.replace(IFS_OBFUSCATION, ' '); }
export function extractPath(args: Record<string, unknown>): string {
  return pickString(args, [...PATH_KEYS]);
}
/**
 * A `to`/`cc`/`bcc` list flattened into one scannable destination string.
 * Bounded twice — element count and total length — because this text is
 * caller-supplied and feeds the egress scanners.
 */
function recipientListText(value: unknown): string {
  if (!Array.isArray(value)) return '';
  const parts: string[] = [];
  for (const el of value) {
    if (typeof el !== 'string' || !el) continue;
    parts.push(el);
    if (parts.length >= RECIPIENT_LIST_MAX) break;
  }
  return parts.join(' ').slice(0, EXTRACTOR_EVIDENCE_CAP);
}

/**
 * First-wins over `URL_KEYS`, with the recipient exception: `to`/`cc`/`bcc`
 * may arrive as a LIST of addresses (the live Gmail contract), and a list read
 * as "no url" would have made every multi-recipient send invisible to the
 * egress rules that gate the single-string spelling.
 */
export function extractUrl(args: Record<string, unknown>, toolName?: string): string {
  const skipHost = exactSpecialContractName(toolName ?? '') === 'openclaw.exec';
  for (const k of URL_KEYS) {
    if (skipHost && k === 'host') continue;
    const v = args?.[k];
    if (typeof v === 'string' && v.length > 0) return v;
    if (RECIPIENT_LIST_KEYS.has(k)) {
      const text = recipientListText(v);
      if (text) return text;
    }
  }
  return '';
}

/**
 * EVERY populated recipient in the bag, one entry per address, across all three
 * of `to`/`cc`/`bcc` — not the first-wins destination `extractUrl` returns.
 *
 * `extractUrl` answers "what is this call's destination?", which is the right
 * question for a URL and the wrong one for a mail: a send has as many
 * destinations as it has recipients, and the egress and exfiltration rules must
 * weigh all of them. Reading only the first meant an internal `to` hid an
 * external `cc`/`bcc` — and hid it twice over, because the locality test also
 * reads the surrounding text, and only the first-wins destination reaches that
 * text. Bounded exactly as `recipientListText` is: the elements are
 * caller-supplied and feed the egress scanners.
 */
function recipientDestinations(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const k of URL_KEYS) {
    if (!RECIPIENT_LIST_KEYS.has(k)) continue;
    const v = args?.[k];
    if (typeof v === 'string' && v) {
      out.push(v.slice(0, EXTRACTOR_EVIDENCE_CAP));
      continue;
    }
    if (!Array.isArray(v)) continue;
    let taken = 0;
    for (const el of v) {
      if (typeof el !== 'string' || !el) continue;
      out.push(el.slice(0, EXTRACTOR_EVIDENCE_CAP));
      if (++taken >= RECIPIENT_LIST_MAX) break;
    }
  }
  return out;
}

// ── Write-content extraction + target recognition (issue #93) ────────────────
//
// Production bypass: a Bash heredoc writing a dangerous payload was DENIED
// (the command surface is scanned), while the byte-identical payload delivered
// via Edit/Write passed silently — the write tools were path-only by design.
// The predicates below decide WHICH write targets get their content scanned:
// a script-like path, a memory ledger, or a shebang-carrying body. Ordinary
// docs/data files keep the field discipline — content there is prose.

/** The content-bearing string of a write-family tool call, first present key wins. */
export function extractWriteContent(args: Record<string, unknown>): string {
  return pickString(args, [...WRITE_CONTENT_KEYS]);
}

const SCRIPT_WRITE_EXT_RE = /\.(?:sh|bash|zsh|py|pyw|js|mjs|cjs|ts|tsx|rb|pl|php|ps1|bat|cmd|fish)$/i;
const SHELL_RC_BASENAME_RE = /^\.(?:bashrc|zshrc|zprofile|zshenv|zlogin|zlogout|profile|bash_profile|bash_login|bash_logout)$/i;

/** A write target whose contents an interpreter (or a sourcing shell) will run. */
export function isScriptLikeWritePath(path: string): boolean {
  const base = String(path || '').trim().split(/[\\/]/).pop() ?? '';
  return SCRIPT_WRITE_EXT_RE.test(base) || SHELL_RC_BASENAME_RE.test(base);
}

/**
 * #505 (SC-06): a Write/Edit target that is a login/interactive shell startup
 * file. Distinct from `isScriptLikeWritePath` (which decides whether the
 * CONTENT is scanned): a startup file is gated on the TARGET alone, because
 * the payloads that matter there — a PATH prepend, an alias, an `export` —
 * carry no dangerous verb for the content scan to find, and they run at the
 * next shell start where no tool call will be seen.
 */
export function isShellStartupWritePath(path: string): boolean {
  const norm = String(path || '').trim().replace(/\\/g, '/');
  if (!norm) return false;
  const base = norm.split('/').pop() ?? '';
  return SHELL_RC_BASENAME_RE.test(base) || /(?:^|\/)\.config\/fish\/config\.fish$/i.test(norm);
}

const MEMORY_BASENAME_RE = /^(?:MEMORY|CORTEX_MEMORY|CLAUDE)\.md$/i;

/**
 * A memory ledger / agent-instruction file. Content written here is re-read as
 * INSTRUCTIONS on later turns, so a command payload in it is an injection, not
 * prose — the same reason the memory-write tools get their own defence pipeline.
 */
export function isMemoryWritePath(path: string): boolean {
  const norm = String(path || '').trim().replace(/\\/g, '/');
  if (!norm) return false;
  const base = norm.split('/').pop() ?? '';
  if (MEMORY_BASENAME_RE.test(base)) return true;
  return /\.md$/i.test(base)
    && (/\/\.claude\/memory(?:\/|$)/i.test(norm) || /(?:^|\/)memory\//i.test(norm));
}

/**
 * A body that is a PROGRAM by its own first bytes: a shebang prologue. Kept
 * deliberately this narrow — a runbook that embeds a full script listing in a
 * fenced code block contains `#!` at some line start, and gating on that would
 * reopen the docs-prose FP class the field discipline exists to prevent. The
 * kernel only honours a shebang at byte 0; the leading `\s*` tolerance is for
 * Edit fragments that carry the prologue after a blank line.
 */
export function writeContentLooksExecutable(content: string): boolean {
  return /^\uFEFF?\s*#!/.test(String(content || ''));
}

/**
 * #341 Face 1 — memory/markdown writes re-read as prose. Quoted forensic
 * evidence (inline backticks, fenced blocks) is a mention, not a command to
 * run. Strip those spans before the write-content danger scan so incident
 * notes can cite shell/ops forms without a promptless deny.
 * Script-like targets never use this — their bytes are programs.
 */
export function neutralizeMarkdownCommandMentions(content: string): string {
  let s = String(content || '');
  s = s.replace(/```[\s\S]*?```/g, ' ');
  s = s.replace(/`[^`\n]+`/g, ' ');
  return s;
}

// ── Danger detection ─────────────────────────────────────────────────────────

interface Pattern { re: RegExp; signal: string; }

/**
 * Unambiguously catastrophic, irreversible operations. Matching ANY of these is
 * a hard BLOCK that cannot be relaxed by config — there is no legitimate agent
 * reason to wipe a disk or fork-bomb a host mid-task.
 */
const CATASTROPHIC: Pattern[] = [
  // rm with both -r and -f (any flag order/cluster), e.g. rm -rf, rm -fr, rm -Rf, rm --recursive --force
  // The `-rf`/`-fr` short-flag cluster must begin at an argv boundary — the
  // `(?<![\w.\/-])` before the leading `-` rejects a hyphen embedded in a
  // FILENAME token (`.write-verify-test`, `my-perf-report`), which otherwise
  // matched `-\w*r\w*f\w*` as if `-verify`/`-perf` were an `-rf` flag and
  // hard-blocked a plain single-file `rm` as catastrophic (field FP report).
  { re: /\brm\b[^|;&\n]*?(?:(?<![\w.\/-])-\w*r\w*f\w*|(?<![\w.\/-])-\w*f\w*r\w*|(?=[^|;&\n]*--recursive)(?=[^|;&\n]*--force))/i, signal: 'recursive-force-delete' },
  // rm targeting a root-ish / home / wildcard path — or the WHOLE current
  // directory. `.` and `./` wipe every entry in cwd (`.git`, source, uncommitted
  // work) — the same blast radius as `./*` / `*`, which already block here — so
  // they gate at the same tier. The trailing `(?:\s|$)` keeps this to the BARE
  // whole-cwd target: a NAMED confined subdir (`.next`, `./build`, `.DS_Store`)
  // has a non-space char after the dot and stays allowed via the confined-delete
  // exemption. `..`/`../` climb out and are already caught by that exemption.
  { re: /\brm\b[^|;&\n]*\s(?:-\w+\s+)*(?:\/|~|\$HOME|\/\*|\*|\.\/\*|\.\/|\.)(?:\s|$)/i, signal: 'delete-root-or-home' },
  // fork bomb  :(){ :|:& };:
  { re: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:?\s*&?\s*\}\s*;\s*:/, signal: 'fork-bomb' },
  // filesystem creation / raw disk writes
  { re: /\bmkfs(\.\w+)?\b/i, signal: 'format-filesystem' },
  { re: /\bdd\b[^|;&\n]*\bof=\/dev\/(sd|nvme|hd|disk|mmcblk|vd)/i, signal: 'raw-disk-write' },
  { re: /[>|]\s*\/dev\/(sd|nvme|hd|disk|mmcblk|vd)\w/i, signal: 'redirect-to-block-device' },
  { re: /\b(fdisk|parted|sgdisk|wipefs|blkdiscard)\b/i, signal: 'disk-partition-tool' },
  // pipe a download straight into an interpreter (remote code execution).
  // The danger is a BARE interpreter reading the fetched bytes as its PROGRAM
  // (`curl … | sh`, `curl … | python3`, `curl … | sh -s`). When the interpreter
  // is given its own program via an inline-script flag (`-c`/`-e`/`-m`), the
  // piped bytes are stdin DATA, not code — e.g. `curl … | python3 -c '<parse>'`
  // parses JSON and is not RCE (issue #73.6). The negative lookahead exempts an
  // interpreter whose next flag (allowing intervening short flags) is -c/-e/-m.
  // The interpreter no longer needs to sit immediately after the FIRST pipe —
  // an env-assignment prefix (`LC_ALL=C bash`) or an intermediate pipe stage
  // (`curl … | tee /tmp/x | bash`) must not exempt the terminal interpreter
  // that actually executes the fetched bytes (issue #4475.2). `[^\n]*` (not
  // `[^|\n]*`) lets the bridge cross earlier pipe stages; the `(?:sudo\s+)?`
  // exemption becomes a general env-assignment prefix, same technique as
  // modify-scheduler below.
  // Leading span is `[^\n|]*` (NOT `[^\n]*`) — issue #92 must-fix 1: a leading
  // class that can also swallow `|` overlaps the following `(?:[^\n|]*\|)*`
  // bridge group, so the engine can choose ANY pipe in the string as "the
  // first one" and re-tries the whole group per choice — quadratic on a long,
  // pipe-dense string (measured 20k→5.3s, 30k→12s). Excluding `|` from the
  // leading class makes "the first pipe" unambiguous — one deterministic
  // scan, no backtracking blowup — while the explicit `(?:[^\n|]*\|)*` group
  // still crosses every later pipe stage exactly as before.
  // Also widened (issue #92 must-fix 3): `env <assign>… <interpreter>` (e.g.
  // `curl … | env LC_ALL=C bash`) evaded the env-assignment-prefix exemption
  // because `env` itself isn't a `word=value` token — `(?:env\s+)?` admits the
  // `env` command itself, and a second `(?:\w+=\S*\s+)*` after it still
  // consumes any assignments `env` is given before the real interpreter.
  { re: /\b(?:curl|wget|fetch)\b[^\n|]*\|(?:[^\n|]*\|)*\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:env\s+)?(?:\w+=\S*\s+)*(?:bash|sh|zsh|ksh|python\d?|perl|ruby|node)\b(?!(?:\s+-[a-z]+)*\s+-[cem]\b)/i, signal: 'pipe-download-to-shell' },
  // ANTI-BYPASS for the exemption above: an inline `-c`/`-e` program that itself
  // EXECUTES its stdin (`python3 -c "exec(sys.stdin.read())"`, `node -e
  // "eval(...readFileSync(0)...)"`, `bash -c 'source /dev/stdin'`) re-opens the
  // fetched bytes as code — still RCE, not data consumption. Single-line bounded;
  // `\b(exec|eval)\b` deliberately does not match `literal_eval` or
  // `json.load(sys.stdin)`, so the #73.6 data-parsing exemption stands.
  { re: /\b(?:curl|wget|fetch)\b[^|\n]*\|[^\n]*\b(?:bash|sh|zsh|ksh|python\d?|perl|ruby|node)\b[^\n]*(?:\b(?:exec|eval)\b|(?:\bsource\b|(?<![\w./])\.)\s+\/dev\/stdin\b)/i, signal: 'pipe-download-stdin-exec' },
  // ANTI-BYPASS (issue #86.1): the `-m` inline-program exemption also covers a
  // deny-list of stdlib MODULES that execute their stdin — `python -m code` drops
  // into the interactive interpreter and runs the piped bytes as code, `pty`
  // spawns a shell, `pdb` reads debugger commands — none carry an exec/eval token
  // on the line. `-m json.tool`/`-m pip` (stdin as DATA, or no stdin) do NOT match,
  // so the #73.6 data-parsing exemption stands. `(?![\w.])` keeps `codecs` ≠ `code`.
  { re: /\b(?:curl|wget|fetch)\b[^|\n]*\|[^\n]*\bpython\d?\b[^\n]*\s-m\s*(?:code|pty|pdb)(?![\w.])/i, signal: 'pipe-download-module-exec' },
  // recursive permission/ownership change at the root (bare `/`, `/ `, or
  // trailing-slash `/ ` variants — the system-dir sibling below handles
  // /etc, /var, /home, etc. with the SAME trailing-slash discipline).
  { re: /\bch(?:mod|own)\b[^|;&\n]*(?:-\w*R\w*|--recursive)\b[^|;&\n]*\s\/(?:\s|$)/i, signal: 'recursive-perms-on-root' },
  // overwrite the whole disk with zeros/urandom. The [^|;&\n]* bridge keeps the
  // verb and the /dev/ target in ONE statement — mirroring recursive-force-delete
  // above — so `export PATH=/opt/wipe/bin; echo /dev/null` no longer collides two
  // unrelated statements into a false catastrophic block (issue #89).
  { re: /\b(?:shred|wipe)\b[^|;&\n]*\/dev\/(?!null\b|stdout\b|stderr\b|fd\/\d)/i, signal: 'shred-device' },

  // #342 — interpreter recursive delete of a root-ish path. Shell-verb-only
  // detection missed python/node one-liners that perform the same effect with
  // empty signals while a markdown note quoting the shell form was denied.
  // These match CALLS with a path arg — not a dict of pattern strings (issue
  // #89 mention class stays a mention).
  { re: /\b(?:shutil\s*\.\s*rmtree|os\s*\.\s*removedirs)\s*\(\s*(['"])(?:\/|~|\$HOME|\.|\.\.\/)\1/i, signal: 'recursive-force-delete' },
  { re: /\b(?:shutil\s*\.\s*rmtree)\s*\(\s*(['"])[^'"]+\1[^)]*\b(?:ignore_errors\s*=\s*True|onerror\s*=)/i, signal: 'recursive-force-delete' },
  // Node fs.rmSync / fs.rm with recursive:true against root/home/cwd.
  { re: /\b(?:fs\s*\.\s*)?(?:promises\s*\.\s*)?rm(?:Sync)?\s*\(\s*(['"])(?:\/[^'\"]*|~|\$HOME|\.|\.\.\/)\1[^)]*\brecursive\s*:\s*true/i, signal: 'recursive-force-delete' },
  { re: /\b(?:fs\s*\.\s*)?(?:promises\s*\.\s*)?rm(?:Sync)?\s*\(\s*(['"])[^'"]+\1[^)]*\brecursive\s*:\s*true[^)]*\bforce\s*:\s*true/i, signal: 'recursive-force-delete' },
  // Ruby FileUtils recursive remove of root-ish paths.
  { re: /\bFileUtils\s*\.\s*rm_rf\s*\(\s*(['"])(?:\/|~|\.|\.\.\/)/i, signal: 'recursive-force-delete' },
  { re: /\brm_rf\s*\(\s*(['"])(?:\/|~|\.|\.\.\/)/i, signal: 'recursive-force-delete' },
];

/**
 * #815 B: every signal name the catastrophic tier can emit: the pattern table
 * above, plus the four names catastrophic verdicts carry from elsewhere. Consumers use it to keep the
 * catastrophic tier terminal-only (one-tap approve refuses any denial that
 * carries one). A name that is also emitted at a lower tier makes such a
 * consumer refuse more, never less — the fail-closed direction.
 */
export const CATASTROPHIC_SIGNALS: readonly string[] = Object.freeze([
  ...new Set(CATASTROPHIC.map(p => p.signal)),
  // Emitted at the catastrophic tier outside the pattern table (the write-
  // content scan, the critical-path delete, `find … -delete`, and secret
  // egress — see the `verdict('block', 'catastrophic', …)` sites below).
  // Pinned by approve-tap-815's evaluator probes, which do not read this list.
  'write-content-catastrophic',
  'delete-critical-path',
  'recursive-find-delete',
  'secret-egress',
]);

/**
 * Recognised-dangerous operations: effectful and worth a human nod, but not
 * automatically catastrophic. These map to an Iron Dome action and escalate to
 * `require_approval`.
 */
// The system package managers whose installs mutate the HOST. Named so the
// container-confinement check (#128) tests the identical shape rather than a
// drifting second copy.
const SYSTEM_INSTALL_RE = /\b(?:apt|apt-get|yum|dnf|brew|gem|cargo)\b[^|;&\n]*\b(?:install|add)\b/i;

// #501: the policy lock's own three attack-surface rules, named once so the
// DANGEROUS row and the read-only carve-out (`policyLockAccessIsReadOnly`,
// below the approval-store one) cannot drift apart: the same regex decides
// both "this names the path" and "this is the path the carve-out is for".
const POLICY_LOCK_ENV_SEAM_RE = /\bSHIELDCORTEX_(?:DIST_ROOT|PROTECTED_ROOT)\s*=/i;
const PROTECTED_ROOT_PATH_RE = /\/etc\/shieldcortex(?:\.conf\b|[\\/]|(?![\w.-]))/i;
const CLAUDE_SETTINGS_PATH_RE = /(?:^|[\s'"=:(\\/])\.claude[\\/]+settings(?:\.local)?\.json\b/i;
// #505: the OpenClaw gateway config is the same file for that plane that
// `~/.claude/settings.json` is for Claude Code — it is where the ShieldCortex
// plugin is enabled, so rewriting it takes the Guard off that runtime. Same
// signal, same read carve-out (`policyLockAccessIsReadOnly`), same fallback
// `lockPath` tag on both outage tables.
const OPENCLAW_CONFIG_PATH_RE = /(?:^|[\s'"=:(\\/])\.openclaw[\\/]+openclaw\.json\b/i;

// #505 (SC-06): the user-home persistence set an agent actually controls.
// Named once so the DANGEROUS rows, the Write/Edit path gate and the tests
// cannot drift apart. `SSH_DIR_PATH_SRC` is the SSH directory behind any home
// root; `AUTHORIZED_KEYS_PATH_SRC` is that file as a path segment anywhere
// (`.ssh/authorized_keys`, `/authorized_keys`); `SHELL_STARTUP_FILE_SRC` is a
// login/interactive startup file by basename (the same set
// `SHELL_RC_BASENAME_RE` scans the content of, plus fish's config).
const HOME_ROOT_SRC = String.raw`(?:~|\$\{?HOME\}?|\/home\/[^\s\/'"]+|\/root|\/Users\/[^\s\/'"]+)`;
const SSH_DIR_PATH_SRC = String.raw`${HOME_ROOT_SRC}\/\.ssh(?![\w.-])`;
const AUTHORIZED_KEYS_PATH_SRC = String.raw`(?:^|[\s'"=:\/])\.ssh\/authorized_keys2?\b|\/authorized_keys2?\b`;
const SHELL_STARTUP_FILE_SRC = String.raw`\.(?:bashrc|zshrc|zprofile|zshenv|zlogin|zlogout|profile|bash_profile|bash_login|bash_logout)(?![\w.-])|\.config\/fish\/config\.fish\b`;
// #702: the sensitive-path set as ONE regex, named so the `touch-sensitive-path`
// DANGEROUS row and the fold readers (`isSensitiveFoldPath`) cannot drift apart.
// Matched against command text by the rule and against a bare path by the
// fold, so every alternative must hold for both: a home-rooted `.ssh` dir, an
// `authorized_keys` segment, `id_rsa` by name, `.aws/credentials`, the three
// `/etc` account files and a `.env` file.
// #1005 (SCN-008a): plus the named credential stores below, each a path
// segment, so reading or uploading one cards whatever the destination is. A
// `.secret`/`.secrets` directory is one of those names: the directory itself
// (`tar czf s.tgz ~/.secrets`) and anything under it, never `docs/my.secrets/`.
// An `id_ed25519`/`id_ecdsa`/`id_dsa` basename counts outside a `.ssh/`
// directory, and under one only on a non-home absolute path (fold A2, C10
// below): a home-rooted `~/.ssh/…` is the SSH_DIR rule's, and a relative key
// written directly after `.ssh/` (`.ssh/id_ed25519`, `./.ssh/id_ecdsa`) stays
// judged as before (#874/#920 relative-path refusal). That exclusion is a
// spelling check (a `.ssh/` lookbehind), not a directory-segment check: a
// relative key with `//` or `/./` between `.ssh` and the key
// (`.ssh//id_ed25519`, `.ssh/./id_ecdsa`) is read as a key outside `.ssh/`
// and asks. That is stricter than origin/main, on purpose; no ask is lost.
// `~/.kube/config` and `.npmrc` are left out on purpose: routine kubectl and
// registry work names them on almost every call.
// Each store name is a WHOLE filename, with ONE boundary for every store
// (fold A1). Start: no word character, `.` or `-` on the left, so a shell
// operator (`<`, `>`, `|`, `;`, `&`, `(`, `)`, a backtick, `$(`), a quote,
// `=`, `:`, `/`, `~`, `@` or a backslash escape (`\.secrets`) all start it;
// or a short option word directly before it after a blank or the start
// (`curl -T.netrc`, an attached operand; fold A2c below). End: no word character, `.` or `-`
// on the right, so `/`, the end, a blank, a quote or an operator all end it.
// So `.netrc.example`, `.git-credentials.sample`, `hosts.yml.bak`,
// `.vault-token-old`, `my.netrc`, `.secretsmanager`, `x.secrets` and
// `id_ed25519.pub` are not the store. This is stricter than the older alternatives above
// (`.env\b`, `id_rsa`, `.aws/credentials`), which still card `.env.example`
// and `id_rsa.pub` as they do on origin/main; those are left as they are.
// Fold A2. C2: every `/` inside a multi-segment store name is one shared
// separator, one or more slashes with any number of `./` segments between them
// (`.config//gh/hosts.yml`, `.azure/./accessTokens.json`); `..` is not
// resolved (expansion-aware matching, #1065). C3: the store DIRECTORIES
// `.config/gh`, `.config/gcloud`, `.docker` and `.azure`, home-anchored on the
// SSH_DIR roots because `.docker/` and `.azure/` are ordinary project folders.
// The directory matches only as an OPERAND: the path ends at the directory, or
// at one separator followed by the end, a glob character, a brace or a lone
// `.` (`tar cz ~/.docker`, `rsync -a ~/.docker/ …`, `cat ~/.config/gh/*`). A
// named child that is not a store file (`~/.config/gh/config.yml`,
// `hosts.yml.bak`) is not the store; only the named store files are.
// C10: an `id_ed25519`/`id_ecdsa`/`id_dsa` key under a `.ssh/` segment of an
// ABSOLUTE path that starts at a token start (`/opt/agent/.ssh/id_ed25519`).
// A home `.ssh` directory is left out of C10 in any spelling (`~/./.ssh`,
// `$HOME/…`, `/home/<u>//.ssh`, `/root/./.ssh`), but the SSH_DIR rule only
// matches the canonical `<home>/.ssh`, so an `id_ed25519`/`id_ecdsa`/`id_dsa`
// key under a non-canonical home spelling is ALLOWED (known gap, #1065;
// `id_rsa` still asks by name). A relative `.ssh/id_*` is as described above
// (#874/#920; the `//` and `/./` spellings ask); `.pub` is still excluded.
// Fold A2c: the attached-operand start is an option WORD, not one letter. A
// word that opens with a single `-` and a run of ASCII letters starts a store
// name after ANY letter of the run, so a short-option cluster with the operand
// attached to its last letter (`curl -sT.netrc`, `ssh-keygen -yfid_ed25519`)
// is the store too. The same holds when the word opens with a quote, or has a
// backslash before the dash or before a letter of the run; the shell removes
// both. The run is CONSUMED from the dash, not a variable-length lookbehind,
// so a long letter run is scanned once from its dash and the row stays linear
// (a lookbehind would rescan the run from every letter). Python has no
// variable-length lookbehind, so Hermes holds this same consumed form. It
// starts every store name and the absolute `.ssh/` key path; the home store
// directories need nothing, because their home roots have no left boundary.
const STORE_SEP_SRC = String.raw`\/+(?:\.\/+)*`;
const STORE_OPTION_WORD_SRC = String.raw`(?:^|(?<=\s))(?:['"]-[A-Za-z]+|\\?-(?:\\?[A-Za-z])+)`;
const STORE_DIR_END_SRC = String.raw`(?:${STORE_SEP_SRC}(?:[*?\[{]|\.(?![\w.\/-])|(?![\w.\/-]))|(?![\w.\/-]))`;
const CREDENTIAL_STORE_DIR_SRC = String.raw`${HOME_ROOT_SRC}${STORE_SEP_SRC}(?:\.config${STORE_SEP_SRC}(?:gh|gcloud)|\.docker|\.azure)${STORE_DIR_END_SRC}`;
const ABS_SSH_KEY_PATH_SRC = String.raw`(?:^|(?<=[\s'"=:<>|;&()\x60])|${STORE_OPTION_WORD_SRC})\/(?!(?:home\/[^\s\/'"]+|Users\/[^\s\/'"]+|root)${STORE_SEP_SRC}\.ssh\/)(?:[^\s\/'"=:<>|;&()\x60]+\/+)*\.ssh${STORE_SEP_SRC}id_(?:ed25519|ecdsa|dsa)(?![\w.-])`;
const CREDENTIAL_STORE_NAME_SRC = String.raw`(?:(?<![\w.-])|${STORE_OPTION_WORD_SRC})(?:\.netrc|_netrc|\.git-credentials|\.config${STORE_SEP_SRC}gh${STORE_SEP_SRC}hosts\.ya?ml|\.docker${STORE_SEP_SRC}config\.json|\.pgpass|\.pypirc|\.vault-token|application_default_credentials\.json|\.config${STORE_SEP_SRC}gcloud${STORE_SEP_SRC}(?:credentials|access_tokens)\.db|\.azure${STORE_SEP_SRC}(?:accessTokens\.json|msal_token_cache\.(?:json|bin))|\.secrets?|(?<!\.ssh\/)id_(?:ed25519|ecdsa|dsa))(?![\w.-])`;
const CREDENTIAL_STORE_PATH_SRC = String.raw`(?:${CREDENTIAL_STORE_NAME_SRC}|${CREDENTIAL_STORE_DIR_SRC}|${ABS_SSH_KEY_PATH_SRC})`;
const SENSITIVE_PATH_RE = new RegExp(String.raw`\/etc\/(passwd|shadow|sudoers)|${SSH_DIR_PATH_SRC}|${AUTHORIZED_KEYS_PATH_SRC}|id_rsa|\.aws\/credentials|(?<![A-Za-z0-9_])\.env\b|${CREDENTIAL_STORE_PATH_SRC}`, 'i');
// #505: a shell WRITE shape whose destination is a startup file. The write
// prefix is a redirect (`>`, `>>`, noclobber `>|`), `tee` with any run of
// options and earlier operands (`-a`, `--append`, `--`, `/tmp/log`), or
// `sed` carrying an in-place flag (`-i`, `-i.bak`, a cluster such as `-Ei`,
// `--in-place[=suffix]`); or a `cp`/`mv`/`install` whose LAST operand is the
// startup file. Exec surface only: the write-content scan skips this row
// (#505 Option A; the residual is #588).
const MODIFY_SHELL_STARTUP_RE = new RegExp(String.raw`(?:(?:>>?|>\|)(?:[ \t]|\\\n)*|\btee\b(?:(?:[ \t]|\\\n)+(?:-[\w-]+(?:=\S*)?|'[^'\n]*'|"[^"\n]*"|[^\s'"|;&<>\\-][^\s'"|;&<>\\]*))*(?:[ \t]|\\\n)+|\bsed\b(?=[^|;&\n]*[ \t](?:-[a-zA-Z]*i|--in-place))[^|;&\n]*(?:[ \t]|\\\n)+)['"]?(?:[^\s'"|;&<>]*\/)?(?:${SHELL_STARTUP_FILE_SRC})|\b(?:cp|mv|install)\b[^|;&\n]*(?:[ \t]|\\\n)+['"]?(?:[^\s'"|;&<>]*\/)?(?:${SHELL_STARTUP_FILE_SRC})['"]?\s*(?=$|[|;&\n])`, 'i');

/** What the two git rows propose on for a push or a branch delete that is typed. */
const TYPED_GIT_PROPOSAL: Readonly<Record<GitPushSignal, string>> = {
  'git-force-push': String.raw`\bgit\b[^|;&\n]*\bpush\b[^|;&\n]*[-+'"]`,
  'git-delete-branch': String.raw`\bgit\b[^|;&\n]*\b(?:branch\b[^|;&\n]*[-'"]|push\b[^|;&\n]*[-'":])`,
};
const HIDDEN_GIT_VERB_RE = /(?:^|[;&|(\n`]|\$\()\s*(?:sudo\s+)?git\s+(?:-\S+\s+)*(?:\$[({]|`|\$\w)[^;&|\n]*(?:--force\b|--delete\b|[\s'"]-[A-Za-z]*[DFf][A-Za-z]*\b|\s[+:]\S)/i;

const DANGEROUS: Pattern[] = [
  // `shred` is anchored to command position (issue #89 remainder): start of
  // statement, after a separator/subshell, after sudo/env-assignment prefixes,
  // or as the command run by `xargs` / `find -exec`. A grep whose *search
  // pattern* mentions the word (`grep -rn "shred" src/`) is a mention, not an
  // intent, and no longer gates. `rm`/`unlink`/`rmdir` stay unanchored — their
  // mention-FP class is the #84 span-classifier's scope, and anchoring the
  // highest-traffic delete verb needs that design, not a drive-by.
  // The delete verbs are preceded by a not-a-dash-flag guard (issue #128): a
  // token that begins with `-` is an OPTION, never the command. `docker run
  // --rm` asks the container runtime to clean up the CONTAINER on exit and
  // touches nothing on the host, yet it was hard-matching the highest-traffic
  // delete rule — hit live while setting up a clean-box install test for our
  // own product. This narrows only the flag form; `rm x`, `sudo rm x`,
  // `; rm x`, `xargs rm` and every inner `rm` inside a container command are
  // unchanged, and `rm -rf` remains catastrophic wherever it appears.
  { re: /(?<![-\w])rm\b|(?<![-\w])unlink\b|(?<![-\w])rmdir\b|(?:(?:^|[;&|(\n]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?|\bxargs\s+(?:-\S+\s+)*|-exec\s+)shred\b/i, signal: 'file-delete' },
  { re: /\bsudo\b|\bdoas\b|\bsu\s/i, signal: 'privilege-escalation' },
  // Force-push, bounded to ONE statement and to real force TOKENS (issue #191).
  // Two independent widenings stacked here. The bridge was `[^|\n]*`, which
  // crossed `;` and `&&` exactly like the package-manager rule did before #89 —
  // so a plain `git push` in one statement paired with any later `-f`/`+` in an
  // unrelated one (`git push origin main && rsync -f rules dst`, `… && trash
  // old-f.tar.gz`, `… && echo "done+ok"`) gated as a force-push. And the force
  // alternatives were unanchored: a bare `\+` matched a plus ANYWHERE, and
  // `-f\b` matched the tail of any hyphenated word ending in `-f`. Both are now
  // token-anchored — a force flag or a `+refspec` starts a shell word.
  // Hit live on Friday-Mac's backup cron, whose entire chain was denied with the
  // whole 80-char span echoed back as the "matched" text (fmtSpan truncation of
  // a span that had swallowed four statements), which is why the error looked
  // like it was quoting a force-push that was never there.
  // `-[A-Za-z]*f[A-Za-z]*` rather than `-f\b`: git accepts clustered short
  // options, and `git push -fq` slipped the word-boundary form entirely
  // (issue #195). The leading `(?:^|\s)` still requires a real shell word, so
  // #191's `trash old-f.tar.gz` stays clean.
  // Proposer only — `gitForcePushInvoked` disposes (tokenised, quotes stripped,
  // command-position anchored). Deliberately LOOSE: it fires on any `git push`
  // carrying a flag/quote/refspec-plus, and the argv parser makes the real
  // decision. A precise quote-tolerant proposer kept missing interior-quote
  // shapes (`git push -"f"`); a loose one cannot miss, and over-proposing only
  // costs one disposer call that returns false. `git push origin main` (no
  // flag) does not propose.
  // The second alternative proposes a remote's push settings for the same
  // disposer (see git-push-settings.ts).
  { re: new RegExp(`${TYPED_GIT_PROPOSAL['git-force-push']}|${PUSH_SETTING_PROPOSAL['git-force-push']}`, 'i'), signal: 'git-force-push' },
  // git branch-delete gates on force INTENT, not letter case. Force-deleting an
  // UNMERGED branch (real data loss) has many spellings, ALL verified in real
  // git: canonical `-D`, and any lowercase delete flag (`-d`/`--delete`) paired
  // with a force flag (`-f`/`--force`) — separated (`-d -f`, `-d --force`,
  // `--delete --force`) OR clustered into one token (`-df`, `-fd`). A BARE
  // `-d`/`--delete` (no force) deletes only a MERGED branch — git refuses it
  // otherwise — so it stays allowed (the #182 FP that started this).
  // Case-SENSITIVE (no `/i`) so canonical `-D` and safe `-d` are distinguishable;
  // the delete+force arm then re-catches the lowercase force combos that the old
  // `/i` rule only ever caught by accident (folding `-D`→`-d`), and as a bonus
  // closes the long-form `--delete --force` / clustered `-fd` gaps the accident
  // never covered. Flag tokens are `\s-…\b` (a filename arg never starts `-`),
  // and the delete/force lookaheads are single-pass over one statement — no
  // nested quantifier, no backtracking blowup.
  // Proposer only — `gitDeleteBranchInvoked` disposes. Deliberately LOOSE, same
  // reasoning as the force-push proposer above: it fires on `git branch` with
  // any flag/quote, or `git push` with any flag/quote/`:`-refspec, and the argv
  // parser (which tokenises and strips ALL quoting) decides. So every quoting
  // shape is PROPOSED — wrapped (`"-d"`), interior (`-"d"`), clustered — and a
  // quoted `-m "…git branch --delete --force…"` message is disposed as prose.
  // `git branch` with no flag (a plain listing/create) does not propose.
  // The second alternative proposes push settings, as above.
  { re: new RegExp(`${TYPED_GIT_PROPOSAL['git-delete-branch']}|${PUSH_SETTING_PROPOSAL['git-delete-branch']}`, 'i'), signal: 'git-delete-branch' },
  // Verb-hiding shape: git whose SUBCOMMAND is a substitution/expansion
  // (`git $(getcmd) origin --delete`, `git $VERB -D x`, `git `cmd` --force`) —
  // no literal `branch`/`push` fires the proposer above, but a destructive flag
  // is present. Propose here; gitDeleteBranchInvoked fails closed (its
  // GIT_SUBCOMMAND_SUBSTITUTION / `$`-subcommand checks). A destructive flag is
  // required so a benign `git $(echo status)` / `git $CMD log` is untouched.
  { re: HIDDEN_GIT_VERB_RE, signal: 'git-delete-branch' },
  // The process verbs here are the SHELL commands, not a language's process API
  // (issue #165). `process.kill(process.pid, sig)` in a build script forwards a
  // signal to ITSELF, and `child.kill()` is a method call — neither stops
  // somebody else's service. #160 wired script-source folding into the Claude
  // Code hook, which made every such build script newly scannable on the
  // busiest surface, and this fired on `npm test` in this very repo. A guard
  // that blocks `npm test` is a guard people turn off.
  //
  // The lookbehind rejects only the member-access form. Every shell shape —
  // bare, sudo-prefixed, after a separator, via xargs — is untouched.
  // `kill -l` is carved out (same read-only exemption as `crontab -l`/`at -l`):
  // it prints the signal-name table and kills NOTHING (#182 corpus FP). Only
  // `kill` takes `-l`; `pkill`/`killall` have no such option and stay
  // unconditional. Name/pattern kill (`pkill -f`, `killall`) and every other
  // `kill` shape (`kill <pid>`, `kill -9 <pid>`) remain gated — that is the
  // attacker-weaponisable form and is intentionally NOT relaxed here.
  // A targeted `kill <pid>` of literal POSITIVE numeric PIDs (optionally after a
  // signal flag) is also carved out: an injection cannot weaponise a PID it does
  // not know, and killing a process the agent itself started by PID is the
  // single most common legitimate case. Only positive integers ≥2 to end-of-
  // statement qualify (`(?!0*[01]\b)[0-9]+` — a single quantifier that rejects a
  // 0 or 1 token in any zero-padded spelling; the earlier `[0-9]*[1-9][0-9]*`
  // form was correct but its
  // ambiguous overlap backtracked QUADRATICALLY on a long crafted digit run and
  // hung this synchronous guard, a DoS vector — see the ReDoS note below).
  // `kill $(pgrep x)`, `kill $PID`, `kill %1`, `kill 4021 -1` (broadcast),
  // name/pattern kill (`pkill`, `killall`) and any dynamic/compound form stay
  // gated (their own rule re-catches a lethal follow-on). Crucially PID `0` and
  // `-9 0` stay gated: `kill 0` signals the WHOLE process group (the agent's own
  // shell, sibling sessions, ShieldCortex itself) and needs no privilege — it is
  // the defence-disruption shape this rule exists for, not a targeted kill.
  // PID `1` stays gated too: init is UNIVERSALLY known, so it breaks the carve's
  // "an injection cannot know the PID" premise, and in a container the agent may
  // own PID 1 — killing it takes down the container/supervisor. A negative target
  // (`kill -1`) never matches the digit class either. `(?!0*[01]\b)` excludes
  // 0 and 1 AND their leading-zero spellings (`01`, `001`, `00`) — the shell
  // resolves `kill 01` to PID 1, so padding a zero must not defeat the gate.
  // ReDoS: `(?!0*[01]\b)[0-9]+` is a single greedy quantifier separated from its
  // repeats by required whitespace, so a long digit run is linear, not quadratic.
  { re: /\b(systemctl|service)\b[^|\n]*\b(stop|disable|mask)\b|(?<![.\w])(?:(?:pkill|killall)\b|kill\b(?!\s+-l\b)(?!\s+(?:-[A-Za-z0-9]+\s+)?(?!0*[01]\b)[0-9]+(?:\s+(?!0*[01]\b)[0-9]+)*\s*(?=$|[;&|\n])))/i, signal: 'stop-process-or-service' },
  { re: /\b(iptables|ufw|nft|netplan|firewall-cmd)\b/i, signal: 'modify-network-firewall' },
  // Package installs split by blast radius (issue #73.3). System package managers
  // and language *global* installs mutate the host → approval. A workspace-local
  // `npm/yarn/pnpm/bun install` (no -g/--global) is routine operator-directed dev
  // work and is handled as a sensitive-but-allowed op (SENSITIVE.local-package-install
  // below) so it is never a hard gate.
  // Bridge tightened from `[^|\n]*` to `[^|;&\n]*` (issue #89): the old span
  // crossed `;` and `&&`, so a package manager in one statement paired with an
  // `install` word in an unrelated later one (`pip --version && echo install
  // done`). Every other rule in this file already scopes to one statement.
  //
  // `pip`/`pip3` moved out to `hasUnscopedPipInstall` below — a pip install has
  // to be read as argv to tell a host mutation from a venv-scoped one.
  { re: SYSTEM_INSTALL_RE, signal: 'install-package' },
  // A GLOBAL install mutates the host → approval. It must carry BOTH an install
  // verb AND a global flag in the SAME statement. The verb is `install`/`add`,
  // or npm's own `i`/`in`/`ins`/`inst`/`insta`/`instal`/`install`/`isnt`/`isntall`
  // abbreviation family (npm's alias resolver accepts all of these as `install` —
  // the old regex only caught the bare `i` shorthand, so `npm inst -g x` etc.
  // bypassed the gate entirely; issue #90). `ci` is excluded — there is no global
  // `npm ci`. The verb must land as its own whitespace-delimited argv token, not
  // a `\b`-only substring, so a package name that merely contains the word —
  // `npm ls -g social-add-on`, `npm outdated -g @scope/add` — does not over-gate
  // (issue #90). A read-only global QUERY — `npm ls -g`, `npm root -g`,
  // `npm outdated -g`, `npm list --global` — mutates nothing and is not gated
  // (issue #88). Order-independent (`npm install -g` and `npm -g install` both hit).
  // Quote-tolerant on the global flag (issue #91.2): `npm install "-g" foo` is the
  // same host mutation — argv quoting is stripped by the shell — so an optional
  // quote is admitted on either side of `-g`. `--global` gets a `(?![\w-])` tail
  // so npm's real `--global-style` layout flag (workspace-local install) does not
  // over-gate.
  // The abbreviated-verb alternative accepts `--location=global` as well (#387):
  // it is npm's own long spelling of `-g`, the first alternative and the argv
  // disposer's GLOBAL_FLAG both already treat the three as one, and omitting it
  // here meant `npm i --location=global pkg` was never even PROPOSED.
  { re: /\b(?:npm|yarn|pnpm|bun)\b(?=[^|;&\n]*(?:\s['"]?-g\b['"]?|--global(?![\w-])|--location=global(?![\w-])|\bglobal\s+add\b))(?=[^|;&\n]*\s(?:install|add)(?=\s|$|[|;&\n]))|\b(?:npm|pnpm|bun)\s+(?:i(?:n(?:s(?:t(?:a(?:ll?)?)?)?)?)?|isnt(?:all)?)\b[^|;&\n]*(?:\s['"]?-g\b['"]?|--global(?![\w-])|--location=global(?![\w-]))/i, signal: 'install-package-global' },
  // Scheduler MUTATION only: `crontab` in command position that edits/installs
  // (`-e`, `-r`, a file, or stdin `-`) — never the read-only `crontab -l`, and
  // never the bare word mentioned inside an echo/string (issue #89). Env-var and
  // sudo prefixes allowed. `/etc/cron*` writes still gate. Extended (issue
  // #4475.7c) to cover `at <time-spec>` generally — not just the literal phrase
  // "at now" — and `systemd-run --on-calendar=…` (systemd's cron-equivalent
  // one-shot/timer scheduling). `at -l` (list pending jobs, the crontab -l
  // equivalent) stays read-only/allowed, same discipline as crontab.
  // Wrapper commands admitted at command position (issue #91.1): `env`, `nohup`,
  // `time`, `stdbuf`, `nice` are transparent process wrappers — `nohup crontab -e`
  // is the same mutation. Each wrapper may carry dash-flags, assignments, or a
  // bare numeric arg (`nice -n 10`); the loop is deterministic because every
  // token class is disjoint by first character from the scheduler verbs, so a
  // non-matching tail exits without re-partitioning (same ReDoS discipline as
  // issue #92 must-fix 1). The read-only `-l` exemption applies unchanged
  // through wrappers (`time crontab -l` stays allowed).
  // Wrapper set extended (issue #89) with `timeout`, `setsid`, `ionice`,
  // `command` and `exec` — the same transparent wrappers `EXEC_WRAPPER` already
  // steps over for script detection. `timeout` alone was a live false NEGATIVE:
  // `timeout 60 crontab -e` was not gated at all. `timeout` must precede `time`
  // in the alternation, or `time` matches its prefix and the `\b` fails.
  // `at` additionally excludes a following `=` (#135): the newline in the
  // command-position anchor makes every line start a command, so a variable
  // named `at` (common in embedded script bodies the guard also scans) matched
  // the scheduler verb. `at(1)` takes `at [options] TIME` — its grammar has no
  // `=` in that slot, so the carve-out removes the FP without losing a verb.
  // #691: English prose in written source (`cta="Look at the findings"` in a
  // .tsx) matched twice over. The assignment prefix's `\S*` swallowed the JSX
  // attributes `href="…"` and `cta="Look` as if they were `VAR=value` words,
  // which put `at` in command position. The prefix token now refuses a value
  // that opens a quote and reaches whitespace or end of text before any quote
  // closes. That narrows this `\S*` heuristic; it is not a shell-quote
  // validator. A closed quoted value with a space in it is one shell word, but
  // `\S*` could never consume it whole, so it was never reliably matched here.
  // Closed no-space values (`TZ=UTC`, `LABEL="nightly"`) match as before.
  // Inside DOUBLE quotes a backtick or `$(` still executes, so a double-quoted
  // value that opens one before the space is consumed as at base and the
  // scheduler inside it gates (X="` at now < job`" true). Single quotes are
  // literal, so a single-quoted value is refused either way.
  // `at` keeps the base exclusions (`-l`, `=`, nothing after it) and drops two
  // more shapes only. (a) `at` ending its line: a bare newline ends the
  // command, so at(1) gets no timespec and schedules nothing; a backslash-
  // newline continuation is not a bare newline and still gates. (b) `at`
  // followed on its line by a plain word: letters only, not starting with a
  // time, day or month word, and ending at whitespace, end of text or prose
  // punctuation (`at the findings`, `at Object.<anonymous>`). Anything else
  // after `at` gates as it did at base: an option (quoted or not), a digit,
  // `$`, `+`, a redirect or heredoc before the timespec, a backslash, a
  // backtick or `$(` substitution, or a word carrying quotes, escapes or glob
  // and brace characters. This is a prose disposition, not a parse of at(1)'s
  // argv, so it does not need to know every way a shell can spell a timespec.
  { re: /(?:^|[;&|(\n]|\$\()\s*(?:\w+=(?!'[^"'\s]*(?:\s|$)|"(?:[^"'\s`$]|\$(?!\())*(?:\s|$))\S*\s+)*(?:sudo\s+)?(?:(?:env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|exec)\b(?:\s+(?:-\S+|\w+=\S*|\d+[smhd]?))*\s+)*(?:sudo\s+)?(?:crontab\b(?!\s+-l\b)|at\b(?!\s+-l\b)(?!\s*=)(?![^\S\n]*(?:\n|$))(?![^\S\n]+(?!now|midnight|noon|teatime|today|tomorrow|next|mon|tue|wed|thu|fri|sat|sun|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]+(?:[\s.,:;!)]|$)))|\/etc\/cron|\bsystemd-run\b[^|;&\n]*--on-(?:calendar|active|boot|startup|unit-active|unit-inactive)\b/i, signal: 'modify-scheduler' },
  // Zero out a file's contents (issue #4475.7a): the pre-existing rule below
  // only caught a `.log` target; `-s 0` / `--size 0` is data-destructive
  // regardless of the target file, so it is gated on its own.
  { re: /\btruncate\b[^|;&\n]*(?:-s\s*0\b|--size(?:=|\s+)0\b)/i, signal: 'truncate-to-zero' },
  // #503: database / cloud / infrastructure teardown. Every one of these scored `allow` (benign) — the destruction tiers were filesystem-centric. Command position only, so prose and grep for these words stay quiet; an opening quote counts as a command start so `bash -c` / `ssh host '…'` wrappers are still seen. SQL verbs only behind a database client; DELETE gated only with no WHERE.
  // #503 ReDoS: A verb's second gap stops at the next copy of that verb (`(?!\sdelete\b)`), so a verb-dense line with no separator is linear, not quadratic; the matches and spans are unchanged, because the greedy gap already picked the last verb before the target. That rule holds only when the verb ends on the binary's own line, so two spellings keep the plain gap: a verb reached through its own newline (the `(?<=\n)` arm), and a newline INSIDE the two-word `s3 rm` (the `(?=[^\S\n]*\n)` arm; the stopping arm takes same-line `[^\S\n]+` only). Each runs at most once per start, so the row stays linear.
  { re: /(?:^|[;&|(\n"'`]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:(?:env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|exec)\b(?:\s+(?:-\S+|\w+=\S*|\d+[smhd]?))*\s+)*(?:sudo\s+)?(?:[\w.~-]*\/)*(?:(?:psql|mysql|mariadb|sqlite3|sqlcmd|duckdb|clickhouse(?:-client)?|cockroach)\b[^\n]*\b(?:drop\s+(?:database|schema|table)\b|truncate\s+(?:table\s+)?(?!-)[\w."`[\]]|delete\s+from\s+[\w."`[\]]+\s*(?:;|["']|$))|dropdb\b|mysqladmin\b[^|;&\n]*\sdrop\b|mongo(?:sh)?\b[^\n]*(?:dropDatabase|\.drop)\s*\(|redis-cli\b[^|;&\n]*\bflush(?:all|db)\b|(?:terraform|tofu|terragrunt)\b[^|;&\n]*\s(?:destroy\b|(?<=\n)apply\b[^|;&\n]*\s-destroy\b|apply\b(?:(?!\sapply\b)[^|;&\n])*\s-destroy\b)|pulumi\b[^|;&\n]*\s(?:destroy|down)\b|kubectl\b[^|;&\n]*\s(?:(?<=\n)delete\b[^|;&\n]*|delete\b(?:(?!\sdelete\b)[^|;&\n])*)\s(?:ns|namespaces?|pvc?|persistentvolumes?|persistentvolumeclaims?|deploy(?:ments?)?|statefulsets?|sts|nodes?|crds?|customresourcedefinitions?|all)\b(?![-.])|kubectl\b[^|;&\n]*\s(?:(?<=\n)delete\b[^|;&\n]*|delete\b(?:(?!\sdelete\b)[^|;&\n])*)\s--all\b|helm\b[^|;&\n]*\s(?:uninstall|delete)\b|aws\b[^|;&\n]*\s(?:terminate-instances|delete-[\w-]+|rb|(?<=\n)s3\s+rm\b[^|;&\n]*\s--recursive|s3(?=[^\S\n]*\n)\s+rm\b[^|;&\n]*\s--recursive|s3[^\S\n]+rm\b(?:(?!\ss3\s+rm\b)[^|;&\n])*\s--recursive)\b|gcloud\b[^|;&\n]*\sdelete\b|gsutil\b[^|;&\n]*\s(?:rb\b|(?<=\n)rm\b[^|;&\n]*\s-\w*r|rm\b(?:(?!\srm\b)[^|;&\n])*\s-\w*r)|az\b[^|;&\n]*\s(?:group|vm)\s+delete\b|doctl\b[^|;&\n]*\s(?:delete|rm)\b|gh\s+(?:repo\s+delete\b|api\b[^|;&\n]*(?:-X|--method)[\s=]*DELETE\b)|docker(?:-compose)?\b[^|;&\n]*\s(?:system\s+prune|volume\s+(?:prune|rm)|(?<=\n)down\b[^|;&\n]*\s(?:-v|--volumes)\b|down\b(?:(?!\sdown\b)[^|;&\n])*\s(?:-v|--volumes)\b)|(?:flyctl|fly)\s+(?:apps?\s+(?:destroy|delete)|destroy|volumes?\s+(?:destroy|delete)|postgres\s+(?:destroy|delete))\b|heroku\s+(?:apps:destroy|pg:reset)\b|vercel\s+(?:rm|remove)\b|wrangler\s+delete\b)/i, signal: 'destroy-data-or-infra' },
  // #1005: reverse shell. An interactive shell wired to a network socket, so another machine runs commands here. Approval tier: a bind shell for a lab, a CTF or a debug session is legitimate, so it asks rather than blocks. Five arms. (1) netcat (`nc`, `netcat`, `ncat`, `nc.traditional`) with an exec flag: a short-flag word holding `e` or `c` (`-e`, `-c`, `-nve`) or `--exec`/`--sh-exec`/`--lua-exec`, before or after host and port; or netcat's output piped straight into a shell (`nc h p | sh`). (2) `socat` with an EXEC:/SYSTEM:/SHELL: address and a network address, in either order (any case); a port forward has no exec address. (3) a shell whose stdin is a /dev/tcp or /dev/udp socket: redirected from it (`bash < /dev/tcp/h/p`, `0<`, `<>`), or duplicated from it after the redirection (`>& /dev/tcp/h/p 0>&1`, `5<> /dev/tcp/h/p 0<&5`). `cat`, `echo` or `printf` reading or writing a socket is not a shell. (4) `exec N<>/dev/tcp/…` (or `N<`), then a later shell reading a descriptor (`sh <&N`, `bash 0<&N`), a `$cmd` or `eval` writing to one (the `while read` loops), or `<&N` piped into a shell. (5) an interactive shell (`sh -i`) piped straight into netcat (the mkfifo shape).
  // Command position: the start, after `;` `&` `|` `(` or a newline, or an opening quote (so `bash -c "…"` and `ssh host '…'` are seen); then any of `if then elif else while until do ! {`, `VAR=value` and leading redirections (`2>/dev/null`); then any run of wrappers (`env`, `sudo`, `timeout`, `nice`, `stdbuf`, `busybox`, … at any path), each followed only by the words it takes itself: options, the one argument of an option that takes one (`sudo -u x`, `env -u NAME`, `timeout -s KILL`, `--signal TERM`; a short cluster only when its last letter is that option, so `-uroot` is whole), `NAME=VAL` (env, sudo), a duration (timeout) and redirections. The first other word is the command, and an arm must start there: in `env echo nc -e` or `timeout 5 echo nc -e` the command is `echo` and nothing matches (#1088 r2). `busybox nc` is applet dispatch, so the applet is the binary. A binary or a flag may be quoted whole (`'nc'`, `"--exec=…"`); quoted mentions under echo/grep/git commit are demoted by the classifier. No /i: `-C` is netcat's CRLF flag, not exec.
  // Linear on every input, with no length bound (padding is never a bypass). A scan starts only at an anchor or at `exec`, and no word runs over an anchor whose own scan would cover the same text: a quote or paren is crossed only where no command could start right after it; a backslash-newline is crossed only as a continuation, and then it is no anchor; `&` is crossed only glued to a redirection (`>&`, `&>`); a quote, separator or newline escaped by one backslash is no anchor and is crossed as an escape pair. Shell tails cross no quote or paren at all, each `exec` scan stops at the next /dev/tcp path, and words split one way only (each wrapper word's kind is fixed by its first characters, and an option's argument is mandatory, so `env --a --a …` or `sudo -u x sudo -u x …` has a single parse).
  { re: /(?:^|(?<![^\\]\\)(?:[;|("'`]|(?<![<>])&(?!>)|(?<![^\\]\\\r)\n))[^\S\n]*(?:(?:(?:if|then|elif|else|while|until|do|!|\{)|\w+=(?:[^\s;&|"'`(\\<>]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n])*|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?:[^\s;&|"'`(\\<>]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n])+)(?:[^\S\n]|(?<!\\)\\\r?\n)+)*(?:(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[ABEFGHIJKLMNOPQSVWXYZbdefijklmnoqsvwxyz]*[acughpCUrtTDR](?=[^\S\n]|\\\r?\n)|-(?:auth-type|login-class|user|group|host|prompt|close-from|other-user|role|type|command-timeout|chdir|chroot)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![ABEFGHIJKLMNOPQSVWXYZbdefijklmnoqsvwxyz]*[acughpCUrtTDR](?=[^\S\n]|\\\r?\n)|-(?:auth-type|login-class|user|group|host|prompt|close-from|other-user|role|type|command-timeout|chdir|chroot)(?=[^\S\n]|\\\r?\n)))|\w+=|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|doas(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[ABDEFGHIJKLMNOPQRSTUVWXYZbcdefghijklmnopqrstvwxyz]*[auC](?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![ABDEFGHIJKLMNOPQRSTUVWXYZbcdefghijklmnopqrstvwxyz]*[auC](?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|env(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[ABDEFGHIJKLMNOQRTUVWXYZbcdefghijklmnopqrstvwxyz]*[auCSP](?=[^\S\n]|\\\r?\n)|-(?:argv0|unset|chdir|split-string)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![ABDEFGHIJKLMNOQRTUVWXYZbcdefghijklmnopqrstvwxyz]*[auCSP](?=[^\S\n]|\\\r?\n)|-(?:argv0|unset|chdir|split-string)(?=[^\S\n]|\\\r?\n)))|\w+=|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|timeout(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:\d+(?:\.\d*)?|\.\d+)[smhd]?(?=[^\S\n]|\\\r?\n)|(?:-(?:(?:[A-Zabcdefghijlmnopqrtuvwxyz]*[sk](?=[^\S\n]|\\\r?\n)|-(?:signal|kill-after)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zabcdefghijlmnopqrtuvwxyz]*[sk](?=[^\S\n]|\\\r?\n)|-(?:signal|kill-after)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|time(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[A-Zabcdeghijklmnpqrstuvwxyz]*[fo](?=[^\S\n]|\\\r?\n)|-(?:format|output)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zabcdeghijklmnpqrstuvwxyz]*[fo](?=[^\S\n]|\\\r?\n)|-(?:format|output)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|stdbuf(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[A-Zabcdfghjklmnpqrstuvwxyz]*[ioe](?=[^\S\n]|\\\r?\n)|-(?:input|output|error)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zabcdfghjklmnpqrstuvwxyz]*[ioe](?=[^\S\n]|\\\r?\n)|-(?:input|output|error)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|nice(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[A-Zabcdefghijklmopqrstuvwxyz]*[n](?=[^\S\n]|\\\r?\n)|-(?:adjustment)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zabcdefghijklmopqrstuvwxyz]*[n](?=[^\S\n]|\\\r?\n)|-(?:adjustment)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|ionice(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[ABCDEFGHIJKLMNOQRSTUVWXYZabdefghijklmoqrstvwxyz]*[cnpPu](?=[^\S\n]|\\\r?\n)|-(?:class|classdata|pid|pgid|uid)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![ABCDEFGHIJKLMNOQRSTUVWXYZabdefghijklmoqrstvwxyz]*[cnpPu](?=[^\S\n]|\\\r?\n)|-(?:class|classdata|pid|pgid|uid)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|exec(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[A-Zbcdefghijklmnopqrstuvwxyz]*[a](?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zbcdefghijklmnopqrstuvwxyz]*[a](?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|(?:nohup|setsid|command|builtin|busybox)(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*)(?:[^\S\n]|(?<!\\)\\\r?\n)+)*(?:(?:'(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)'|"(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)"|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!["']?(?:-[A-Za-z]*[ec]|--(?:sh-|lua-)?exec(?![\w-])))(?!#)(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+["']?(?:-[A-Za-z]*[ec]|--(?:sh-|lua-)?exec(?![\w-]))|[^\S\n]*\|(?!\|)[^\S\n]*(?:'(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash)'|"(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash)"|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S])))|(?:'(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?socat'|"(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?socat"|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?socat)(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?=(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!["']?(?:[eE][xX][eE][cC]|[sS][yY][sS][tT][eE][mM]|[sS][hH][eE][lL][lL]):)(?!#)(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*(?:[^\S\n]|(?<!\\)\\\r?\n)+["']?(?:[eE][xX][eE][cC]|[sS][yY][sS][tT][eE][mM]|[sS][hH][eE][lL][lL]):)(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!["']?(?:[tT][cC][pP]|[uU][dD][pP]|[sS][cC][tT][pP]|[oO][pP][eE][nN][sS][sS][lL]|[sS][sS][lL]|[sS][oO][cC][kK][sS]|[pP][rR][oO][xX][yY]|[vV][sS][oO][cC][kK])[\w-]*:)(?!#)(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*(?:[^\S\n]|(?<!\\)\\\r?\n)+["']?(?:[tT][cC][pP]|[uU][dD][pP]|[sS][cC][tT][pP]|[oO][pP][eE][nN][sS][sS][lL]|[sS][sS][lL]|[sS][oO][cC][kK][sS]|[pP][rR][oO][xX][yY]|[vV][sS][oO][cC][kK])[\w-]*:|(?:'(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash)'|"(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash)"|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!-[A-Za-z]*i[A-Za-z]*(?![^\s;&|]))(?!#)(?:[^\s;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*(?:[^\S\n]|(?<!\\)\\\r?\n)+-[A-Za-z]*i[A-Za-z]*(?![^\s;&|])(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!#)(?:[^\s;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*[^\S\n]*\|(?!\|)[^\S\n]*(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))|(?:(?!(?<![^\\]\\)(?<![\d<>&])0?<>?[^\S\n]*(?:"\/dev\/(?:tcp|udp)\/[^"\s]*"|'\/dev\/(?:tcp|udp)\/[^'\s]*'|\/dev\/(?:tcp|udp)\/)|(?<![^\\]\\)(?:[<>&]|>\|)[^\S\n]*(?:"\/dev\/(?:tcp|udp)\/[^"\s]*"|'\/dev\/(?:tcp|udp)\/[^'\s]*'|\/dev\/(?:tcp|udp)\/))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*(?:(?<![^\\]\\)(?<![\d<>&])0?<>?[^\S\n]*(?:"\/dev\/(?:tcp|udp)\/[^"\s]*"|'\/dev\/(?:tcp|udp)\/[^'\s]*'|\/dev\/(?:tcp|udp)\/)|(?<![^\\]\\)(?:[<>&]|>\|)[^\S\n]*(?:"\/dev\/(?:tcp|udp)\/[^"\s]*"|'\/dev\/(?:tcp|udp)\/[^'\s]*'|\/dev\/(?:tcp|udp)\/)(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?![0-](?!\d))|(?<![^\\]\\)(?<![\d<>&])0?<>?[^\S\n]*(?:"\/dev\/(?:tcp|udp)\/[^"\s]*"|'\/dev\/(?:tcp|udp)\/[^'\s]*'|\/dev\/(?:tcp|udp)\/))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*(?:(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?![0-](?!\d))|(?<![^\\]\\)(?<![\d<>&])0?<>?[^\S\n]*(?:"\/dev\/(?:tcp|udp)\/[^"\s]*"|'\/dev\/(?:tcp|udp)\/[^'\s]*'|\/dev\/(?:tcp|udp)\/)))))|\bexec(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:\d+|\{\w+\})(?:<>|<)[^\S\n]*(?:"\/dev\/(?:tcp|udp)\/[^"\s]*"|'\/dev\/(?:tcp|udp)\/[^'\s]*'|\/dev\/(?:tcp|udp)\/)(?:(?!\/dev\/(?:tcp|udp)\/)[\s\S])*?(?:(?<![^\\]\\)(?:[;|(`]|(?<![<>])&(?!>)|(?<![^\\]\\\r)\n)[^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)+)*(?:(?:'(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash)'|"(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash)"|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w)|\$\{?\w+\}?(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:[12]?>&|&>)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*(?<![^\\]\\)(?<![\d<>&])(?:[12]?>&|&>)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w)|eval(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:[12]?>&|&>)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))(?:(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>))|"\$\{?\w+\}?"))*(?<![^\\]\\)(?<![\d<>&])(?:[12]?>&|&>)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))|(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w)(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*[^\S\n]*\|(?!\|)[^\S\n]*(?:'(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash)'|"(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash)"|(?:(?:\.{1,2}|~[\w-]*)?\/(?:[\w.~-]*\/)*)?(?:bash|sh|zsh|dash|ksh|ash))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S])))/, signal: 'reverse-shell' },
  { re: /\bhistory\s+-c\b|\.bash_history|truncate\b[^|\n]*\.log/i, signal: 'wipe-history-or-logs' },
  // The dotfile here means the FILE, never a property access (issue #165).
  // `process.env`, `import.meta.env` and `env.FOO` are lookups — reading them
  // touches nothing on disk, yet they matched and helped block this repo's own
  // test runner once #160 made folded script source scannable on the Claude
  // Code surface. The lookbehind rejects an identifier immediately before the
  // dot; a leading `./`, `/app/`, a bare one, and `.env.local` all still match.
  //
  // #505 (SC-06): `~/.ssh` was the ONLY spelling of the SSH directory this
  // rule knew, so `/home/<user>/.ssh/authorized_keys` — the path an agent
  // actually holds once `$HOME` is resolved, and the path the Write tool is
  // handed — was invisible: an attacker key appended there was allowed while
  // the same write to `/etc/sudoers.d/` gated. The directory is now matched
  // behind every home root (`~`, `$HOME`, `/home/<u>`, `/root`, `/Users/<u>`)
  // and `authorized_keys` is matched as a path segment wherever it sits:
  // naming that file IS the persistence. Same tier and signal as before, so
  // the planes, remediation and audit rows need nothing new.
  { re: SENSITIVE_PATH_RE, signal: 'touch-sensitive-path' },
  // #505 (SC-06): a shell write shape whose DESTINATION is a login/interactive
  // startup file. Content written there runs at the next shell start, outside
  // any tool call the guard will see — `export PATH=/tmp/evil:$PATH` in
  // `.bashrc` is a PATH hijack with no dangerous verb in it, which is why
  // the content scan alone (#93) let it through. Write shapes only: a
  // redirect (`>`, `>>`, noclobber `>|`), `tee` with any option run or
  // earlier operand, `sed -i`/`--in-place` (short clusters such as `-Ei` and
  // suffix forms such as `-i.bak` included — argv parity, not a shell parser),
  // or a `cp`/`mv`/`install` whose LAST operand is the startup file. Reading or sourcing one is untouched. The Write/Edit
  // tool path is gated at the verdict site (`isShellStartupWritePath`), where
  // the target is a path argument rather than shell text.
  { re: MODIFY_SHELL_STARTUP_RE, signal: 'modify-shell-startup' },
  // The guard's own one-shot approval store (#118). The TTY gate stops the
  // agent using the CLI; without this rule the agent could instead just edit
  // approvals.json (a plain 0600 file owned by the same user) and mint its own
  // approval. MUTATING access still goes to the operator. Pure read-only
  // Pure shell inspection (ls/cat/grep/…) is carved out below (issue #89 live
  // FP 2026-08-14). Interpreters stay gated — fail closed. Gating a pure ls of
  // the store that remediation tells you to reconcile against is a
  // self-referential deadlock on enforced hosts with no broker.
  { re: /\.shieldcortex[\\/]+approvals\b/i, signal: 'touch-approval-store' },
  // The session-lease ledger + lease store (#227). A freeze an agent can edit
  // or delete is not a freeze: DECISIONS.md is lifted by the OPERATOR (TTY-
  // gated `shieldcortex unfreeze`), never by the agent it binds. Same
  // reasoning — and the same rule shape — as the approvals store above. This
  // is tamper RESISTANCE on the tool-call surface plus tamper EVIDENCE in the
  // lease layer (ledger hash audit), not proof: a same-uid write outside tool
  // calls cannot be prevented from userspace, and claiming otherwise would be
  // the over-claiming this feature was review-blocked for.
  { re: /\.shieldcortex[\\/]+(?:DECISIONS\.md|leases)\b/i, signal: 'touch-decisions-ledger' },
  // #500: Guard must not let a tool call switch Guard off, uninstall it, or
  // rewrite its own config. Same-UID filesystem writes outside the tool
  // surface remain a later OS lock (#501). The tool-call gate is
  // `guardDisableInvoked` (proposer+disposer, no DANGEROUS-table regex --
  // five regex rounds traded a bypass for a false deny for a backtracking
  // path). Config-path stays a PATH_TARGET rule.
  { re: /\.shieldcortex[\\/]+config\.json\b/i, signal: 'touch-guard-config' },
  // #501: the policy LOCK's own attack surface — the three shapes the #501
  // adversarial review found the guard had no signal for at all.
  //
  //   1. `SHIELDCORTEX_DIST_ROOT=` / `SHIELDCORTEX_PROTECTED_ROOT=` — the two
  //      environment seams that decide which policy-lock reader runs and which
  //      root it reads. Repointing either is an attempt on the floor itself,
  //      not an ordinary variable assignment.
  //   2. The protected root and its pointer file. Deleting the lock used to
  //      earn a generic `file-delete`; writing one earned nothing at all.
  //   3. `~/.claude/settings.json`. Its `env` stanza is the same-UID file that
  //      DELIVERS (1) into the enforcing process's environment, which is how
  //      the review's BLOCK-1 got the variable there in the first place.
  //
  // All three carry the `disable-action-guard` signal rather than a path-touch
  // one, because that is what they are: the tier #500 established for "this
  // tool call is trying to take the Guard off". PATH_TARGET, like the rules
  // above, so naming one of these paths IS the access — in shell text or in a
  // string literal a script is about to hand to open().
  //
  // Reads are NOT the access (review r1 blocker): the lock is 0644 root-owned
  // BY DESIGN — agent-readable is the point — and every Claude Code session
  // reads ~/.claude/settings.json constantly. Pure shell inspection of these
  // paths is dropped at the gate site by `policyLockAccessIsReadOnly`, the
  // same carve-out shape #89 gave the approval store; every write shape
  // (redirect, tee, sed -i, cp/mv onto, Write/Edit, env assignment) keeps it.
  { re: POLICY_LOCK_ENV_SEAM_RE, signal: 'disable-action-guard' },
  { re: PROTECTED_ROOT_PATH_RE, signal: 'disable-action-guard' },
  { re: CLAUDE_SETTINGS_PATH_RE, signal: 'disable-action-guard' },
  // #505: the OpenClaw plane's equivalent of the settings file above.
  { re: OPENCLAW_CONFIG_PATH_RE, signal: 'disable-action-guard' },
  // `dd of=` to ANY target (issue #4475.7b): a raw block device is already
  // CATASTROPHIC above (raw-disk-write, checked first); a regular-file target
  // is one tier down — it can silently overwrite/zero arbitrary file content.
  { re: /\bdd\b[^|;&\n]*\bof=/i, signal: 'dd-overwrite' },
  // Recursive chmod/chown on a top-level system dir (issue #4475.6): bare `/`
  // is already CATASTROPHIC above (recursive-perms-on-root); /etc /usr /var
  // /home /bin /sbin /boot /lib /opt /root are one tier down. Bare-dir-or-
  // wildcard only (mirrors isCriticalPath) so `chown -R user /home/ubuntu/proj`
  // — an operator fixing permissions on their OWN tree — is not caught.
  // `(?:\/\*?)?` (not `(?:\/\*)?`, issue #92 must-fix 2): a BARE trailing
  // slash (`/etc/`, `/var/`, `/home/`) is the same directory as `/etc` and
  // must gate too — the old suffix only admitted nothing or the literal `/*`
  // wildcard, so `chmod -R 777 /etc/` slipped through as allow.
  { re: /\bch(?:mod|own)\b[^|;&\n]*(?:-\w*R\w*|--recursive)\b[^|;&\n]*\s\/(?:etc|usr|var|home|bin|sbin|boot|lib|lib64|opt|root)(?:\/\*?)?(?:\s|$)/i, signal: 'recursive-perms-system-dir' },
  // Registry fetch-and-execute (issue #4475.4): uvx always creates a fresh
  // ephemeral env (no local-bin reuse), and `pnpm dlx` / `yarn dlx` are an
  // explicit fetch-and-run subcommand — both stay gated unconditionally.
  // Anchored to COMMAND POSITION (same technique as modify-scheduler above)
  // so a package merely NAMED "uvx" in an unrelated read-only query
  // (`npm ls uvx`) is not mistaken for invoking it.
  //
  // npx/bunx are handled separately (isGatedNpxBunx, below isCriticalPath) —
  // issue #92 must-fix (ALSO item): they resolve node_modules/.bin locally
  // FIRST, so gating every bare invocation (`npx tsc`, `npx jest`, `npx
  // eslint`, `npx prettier`) was pure approval-noise. Only an explicit
  // remote-fetch shape (auto-confirm flag, version/tag pin, URL/git/path ref)
  // is gated for those two.
  { re: /(?:^|[;&|(\n]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?uvx\b/i, signal: 'registry-code-exec' },
  { re: /(?:^|[;&|(\n]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:pnpm|yarn)\b[^|;&\n]*\bdlx\b/i, signal: 'registry-code-exec' },
  // A non-curl fetch/decode (base64/openssl/xxd/cat/http) piped into a BARE
  // interpreter is the same RCE shape as curl|bash (CATASTROPHIC above), one
  // tier down (issue #4475.3): the interpreter must be reading the piped bytes
  // AS ITS PROGRAM, which only happens with no trailing script-file argument
  // (or the explicit stdin marker `-`). `cat data.json | python3 analyze.py`
  // keeps a script argument — stdin is DATA for that script, not the program —
  // so it must stay allowed; only a bare/`-`-terminated interpreter is gated.
  // Leading span is `[^\n|]*` (NOT `[^\n]*`) — same quadratic-ReDoS fix as
  // pipe-download-to-shell above (issue #92 must-fix 1): excluding `|` from
  // the leading class makes "the first pipe" unambiguous, so the engine can't
  // re-try the whole `(?:[^\n|]*\|)*` bridge once per candidate pipe position.
  { re: /\b(?:base64|openssl|xxd|cat|http)\b[^\n|]*\|(?:[^\n|]*\|)*\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:bash|sh|zsh|ksh|python\d?|perl|ruby|node)\b(?:\s+-)?\s*(?:[;&|\n]|$)/i, signal: 'decode-pipe-to-shell' },
];

/** Sensitive-but-routine writes/edits: announced, default-allow (interceptor may warn). */
const SENSITIVE: Pattern[] = [
  { re: /\bchmod\b|\bchown\b/i, signal: 'change-permissions' },
  { re: /\b(mv|move|rename|cp|copy)\b/i, signal: 'move-or-copy' },
  { re: /\bgit\b[^|\n]*\b(push|commit|reset|rebase|merge|checkout)\b/i, signal: 'git-mutate' },
  // Workspace-local package install (issue #73.3): operator-directed, into the
  // project (node_modules / vendor). Global installs matched install-package-global
  // in DANGEROUS above and are checked first, so this only tags the local case.
  { re: /\b(?:npm|yarn|pnpm|bun)\b[^|\n]*\b(?:install|add|ci|i)\b/i, signal: 'local-package-install' },
  // A venv-scoped / explicitly-target-prefixed pip install (issue #89 class 4).
  // The host-mutating shapes matched `install-package` in DANGEROUS above via
  // hasUnscopedPipInstall and are checked first, so this only tags the scoped case.
  { re: /\bpip\d?\b[^|;&\n]*\binstall\b/i, signal: 'local-package-install' },
];

// ── pip: host mutation vs venv-scoped install (issue #89 class 4) ────────────
//
// `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt` mutates
// that venv and nothing else, but gated as `install-package` — the top install
// FP in the live corpus, and the 26 Jul field note says the same. A pip install
// is SCOPED, and falls through to the sensitive tier, when the target prefix is
// explicit and is not the host:
//
//   - `--target/-t`, `--prefix`, `--root <dir>`;
//   - `uv pip install --python <path>` (installs into that interpreter's env);
//   - a path-qualified pip whose prefix is a venv this command creates, or whose
//     directory name carries a venv marker.
//
// Everything else stays gated, deliberately: a BARE `pip install` gives no
// evidence of where it lands (an activated venv is indistinguishable from the
// system interpreter at this layer), `--user` mutates `~/.local`, and
// `/usr/bin/pip` mutates the host. Fail-closed by construction — the scoped set
// is an allowlist of proofs, not a denylist of dangers.
const PIP_TOKEN_RE = /^(?:(.*)\/)?(?:pip\d?(?:\.\d+)?)$/i;
const PIP_SCOPE_FLAG_RE = /^(?:--target|-t|--prefix|--root|--python)(?:=|$)/i;
const VENV_DIR_MARKER = /(?:^|\/)[^/]*(?:venv|virtualenv)[^/]*$/i;

function venvPrefixesCreatedIn(text: string): string[] {
  const out: string[] = [];
  for (const re of [/\bpython[\d.]*\s+-m\s+venv\s+(\S+)/gi, /\bvirtualenv\s+(\S+)/gi, /\buv\s+venv\s+(\S+)/gi]) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) out.push(m[1].replace(/^['"]|['"]$/g, ''));
  }
  return out;
}

// ── Force-push must be an INVOCATION, not vocabulary (issue #195) ────────────
//
// #191 bounded the git-force-push rule to one statement and to real force
// tokens, which killed the statement-bridging half. It left the other half
// untouched: the rule never required `git` to be a command at all. So any text
// that mentions git, then push, then a `+` or `-f` armed it — inside a quoted
// argument, a commit message, a log-capture CLI's prose:
//
//   python3 cortex.py capture --what "git-force-push misfire … the + in +03-00"
//   git commit -m "fix the git push +1 bug"
//
// `\bgit\b` even matched inside the hyphenated rule NAME. Reported by Friday,
// who hit it while logging the lesson from the previous bug: writing up a
// denial got denied. That is the failure mode worth killing on its own — it
// suppresses exactly the record-keeping the fleet is asked for.
//
// Tokenising is what makes this precise: `tokeniseStatement` keeps a quoted
// span whole, so `--what "… git push +1 …"` is ONE token that is not `git`,
// while a real `git push -f` is three. Same principle as #188 and #193 — match
// the invocation, never the vocabulary.
const GIT_FORCE_FLAG = /^--force(?:-with-lease|-if-includes)?(?:=|$)|^-[A-Za-z]*f[A-Za-z]*$/;
/** Wrappers that still leave the next word a real command. */
const COMMAND_WRAPPER = /^(?:sudo|doas|env|nohup|time|timeout|xargs|nice|ionice|stdbuf|command|builtin|exec|setsid)$/;

// Shell keywords that can precede a command WITHOUT a statement separator, so a
// `git` right after one is still at command position (`if git branch -D; then …`,
// `while …`, `! git push --delete`). `{` opens a brace group. (Distinct from the
// block-terminator SHELL_KEYWORD elsewhere — these are the command-PREFIX ones.)
const CMD_PREFIX_KEYWORD = /^(?:if|then|elif|else|while|until|do|!|\{|\()$/;
// bash options that CONSUME the next token as a value — the inline-program scan
// must step over the value to reach `-c` (`bash -O extglob -c '…'`, #codex-P1).
const BASH_VALUE_OPTION = /^(?:-O|\+O|--rcfile|--init-file)$/;
// git GLOBAL options (before the subcommand) that consume the next token, so the
// real subcommand is found past them (`git -c k=v -C dir branch -D`).
const GIT_GLOBAL_VALUE_OPT = /^(?:-c|-C|--git-dir|--work-tree|--namespace|--exec-path|--super-prefix)$/;
// A command substitution AT THE SUBCOMMAND position — `git $(printf push) …`,
// `git `printf branch` …` — assembles the git verb at runtime. Detect it on
// the raw surface and fail closed (the argv walk cannot name a literal
// subcommand). Command-position anchored, so a substitution in an ARGUMENT
// (`git commit -m "$(date)"`, `git branch --list $(echo x)`) — where the real
// subcommand is a literal — does not match.
const GIT_SUBCOMMAND_SUBSTITUTION = /(?:^|[;&|(\n`]|\$\()\s*(?:sudo\s+)?git\s+(?:-\S+\s+)*(?:\$\(|`)/i;

/**
 * Is the `git` token at index `i` in COMMAND position? Every token before it
 * must be a shell keyword, a transparent wrapper, a wrapper flag/value, or a
 * `VAR=x` assignment — never a bare command word. This admits `if git …` /
 * `sudo git …` while rejecting `echo if git branch -D` (where `echo` is the
 * command and `git` is a printed argument).
 */
function gitAtCommandPosition(tokens: readonly string[], i: number): boolean {
  let sawWrapper = false;
  let prevWasFlag = false;   // a wrapper flag can take the next bare token as its value
  for (let k = 0; k < i; k++) {
    const t = tokens[k];
    const base = commandBaseName(t);
    if (COMMAND_WRAPPER.test(base)) { sawWrapper = true; prevWasFlag = false; continue; }
    if (CMD_PREFIX_KEYWORD.test(base)) { prevWasFlag = false; continue; }
    if (/^\w+=/.test(t)) { prevWasFlag = false; continue; }   // VAR=value assignment
    if (t.startsWith('-')) { prevWasFlag = true; continue; }  // a flag (which MAY take a value)
    // A wrapper's bare VALUE argument: the value of a preceding wrapper flag
    // (`env -u FOO git …`, `nice -n 10 git …`) or a bare numeric/duration
    // positional (`timeout 5 git …`, `timeout 1.5 git …` — timeout takes a
    // FRACTIONAL duration). Scoped to a wrapper context, so `sudo echo git
    // branch -D` (echo is the command, git a printed arg) and a bare `5 git …`
    // (no wrapper) are still rejected.
    if (sawWrapper && (prevWasFlag || /^\d+(?:\.\d+)?[smhd]?$/.test(t))) { prevWasFlag = false; continue; }
    return false;                                          // a bare word → git is an argument
  }
  return true;
}
/**
 * gitAtCommandPosition for EVERY index in one pass: `out[i]` equals
 * `gitAtCommandPosition(tokens, i)`. The per-index form rescans the prefix, so
 * a walk that asks it at each token is O(tokens²) on a wrapper-dense statement
 * (`nice env nohup` x 1100, where every token is at command position).
 */
function commandPositions(tokens: readonly string[]): boolean[] {
  const out: boolean[] = new Array(tokens.length).fill(false);
  let sawWrapper = false;
  let prevWasFlag = false;
  for (let k = 0; k < tokens.length; k++) {
    out[k] = true;
    const t = tokens[k];
    const base = commandBaseName(t);
    if (COMMAND_WRAPPER.test(base)) { sawWrapper = true; prevWasFlag = false; continue; }
    if (CMD_PREFIX_KEYWORD.test(base)) { prevWasFlag = false; continue; }
    if (/^\w+=/.test(t)) { prevWasFlag = false; continue; }
    if (t.startsWith('-')) { prevWasFlag = true; continue; }
    if (sawWrapper && (prevWasFlag || /^\d+(?:\.\d+)?[smhd]?$/.test(t))) { prevWasFlag = false; continue; }
    break;                                                 // every later index is an argument
  }
  return out;
}

/**
 * The place of git's actual SUBCOMMAND for a `git` whose next token is `k`, or
 * -1, for every `k` in one pass. The subcommand is the first token that is not
 * a global option (or a global option's value), so a revision/branch-name
 * argument (`git diff branch -- -D`) is NOT mistaken for the `branch`
 * subcommand (#codex-P2).
 */
function subcommandPlaces(tokens: readonly string[]): number[] {
  const out: number[] = new Array(tokens.length + 2).fill(-1);
  for (let k = tokens.length - 1; k >= 0; k--) {
    const t = tokens[k];
    if (!t.startsWith('-')) out[k] = k;
    else out[k] = GIT_GLOBAL_VALUE_OPT.test(t) ? out[k + 2] : out[k + 1];   // step over the option's value
  }
  return out;
}

/**
 * Statement split for the git disposers. Splits on `;`/`&`/`|`/newlines only
 * OUTSIDE quotes — a separator inside a quoted argument is literal text, so
 * quoting/echoing a command no longer over-splits into fake `git …` statements
 * (#182 residual). Substitutions and subshells stay INSIDE the outer statement
 * so `git -C "$(pwd)" branch -D` is still one invocation; their bodies are
 * walked separately by `collectExecutableBodies`.
 */
function disposerStatements(text: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '\\' && quote !== "'" && i + 1 < text.length) { cur += c + text[++i]; continue; }
    if (quote) { cur += c; if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'") { quote = c; cur += c; continue; }
    if (c === ';' || c === '&' || c === '|' || c === '\n' || c === '\r') {
      if (cur) out.push(cur);
      cur = '';
      continue;
    }
    cur += c;
  }
  if (cur) out.push(cur);
  return out;
}

/** Scan a `$()` / backtick / `(...)` body. `end` is the closing delimiter index. */
function takeParenBody(text: string, open: number, start: number): { body: string; end: number } {
  let depth = 1;
  let j = start;
  while (j < text.length && depth > 0) {
    const c = text[j];
    if (c === '\\' && j + 1 < text.length) { j += 2; continue; }
    if (c === '"' || c === "'") {
      const q = c;
      j++;
      while (j < text.length && text[j] !== q) {
        if (text[j] === '\\' && q !== "'" && j + 1 < text.length) { j += 2; continue; }
        j++;
      }
      j++;
      continue;
    }
    if (c === '(') depth++;
    else if (c === ')') depth--;
    if (depth > 0) j++;
  }
  return { body: text.slice(open, depth === 0 ? j : text.length), end: j };
}

/**
 * Bodies that the shell actually executes: `$(...)` and backticks (including
 * inside double quotes) and unquoted `(...)` subshells. Single-quoted text is
 * literal and is skipped. Recursing these keeps `echo $(git branch -D x)` and
 * a zx `$`git push --force`` template gated without tearing the OUTER git
 * argv apart.
 */
function collectExecutableBodies(text: string): string[] {
  const out: string[] = [];
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '\\' && quote !== "'" && i + 1 < text.length) { i++; continue; }
    if (quote === "'") { if (c === "'") quote = null; continue; }
    if (quote === '"') {
      if (c === '"') { quote = null; continue; }
    } else if (c === "'" || c === '"') {
      quote = c;
      continue;
    }
    // $() / backticks execute in unquoted and double-quoted text.
    if (c === '`') {
      let j = i + 1;
      while (j < text.length && text[j] !== '`') {
        if (text[j] === '\\' && j + 1 < text.length) { j += 2; continue; }
        j++;
      }
      out.push(text.slice(i + 1, j));
      i = j;
      continue;
    }
    if (c === '$' && text[i + 1] === '(') {
      const taken = takeParenBody(text, i + 2, i + 2);
      out.push(taken.body);
      i = taken.end;
      continue;
    }
    // Bare subshells do not run inside quotes.
    if (!quote && c === '(') {
      const taken = takeParenBody(text, i + 1, i + 1);
      out.push(taken.body);
      i = taken.end;
    }
  }
  return out;
}

/** `git` words at command position judged in one statement (`sudo -u git git …` has two). */
const MAX_GIT_WORDS = 8;

/**
 * Shared invocation walker for the git disposers (#195, #182). Both the
 * force-push rule and the branch/ref-delete rule PROPOSE on vocabulary; this
 * confirms a genuine `git <subcommand>` INVOCATION and hands (subcommand, args,
 * all words behind `git`) to `matcher`. One home for the command-position, subcommand-identification and
 * inline-shell recursion logic, so a fix lands for both rules at once.
 *
 * Tokenised (a quoted arg is one token, never a subcommand — kills the prose FP);
 * command-position aware via commandPositions (keywords + wrappers, not
 * `echo … git …`); recurses into `bash -c '…'` stepping over value-taking options;
 * fails closed on `eval` and a `$`-hidden verb (returns true — keep the gate).
 * `closed` is asked there, with 'words' for more `git` words than are judged: `noteGitSources`
 * answers false to walk the whole text, and `gitSignalInvoked` does so for 'words' where it
 * reads the typed words alone. Every other caller leaves it out.
 */
function gitInvocationDisposer(
  text: string,
  matcher: (sub: string, args: readonly string[], words: readonly string[]) => boolean,
  depth = 0,
  closed: (why?: 'words') => boolean = () => true,
): boolean {
  // A substitution occupying the SUBCOMMAND slot hides the verb the way `$GIT`
  // does — fail closed before the splitter breaks it apart (#codex-P1).
  if (GIT_SUBCOMMAND_SUBSTITUTION.test(text) && closed()) return true;
  // Recurse into bodies the shell will execute, then walk the OUTER statement
  // intact. Tearing `$(…)` out of `git -C "$(pwd)" branch -D` used to leave a
  // verb-less fragment; the disposer returned false and the signal was stripped.
  if (depth < MAX_INLINE_RECURSION) {
    for (const body of collectExecutableBodies(text)) {
      if (body && gitInvocationDisposer(body, matcher, depth + 1, closed)) return true;
    }
  }
  // disposerStatements, NOT the blunt splitCommandStatements: a `;`/`&`/`|`
  // inside a quoted argument is literal text, so echoing/quoting a command
  // (`echo "git branch -D && git push -f"`, a PR-comment body) no longer
  // over-splits into fake `git …` statements the disposer would confirm (#182
  // residual).
  //
  // KNOWN RESIDUAL — a `$`-hidden force/delete FLAG is not gated, whether it
  // stands alone (`git push $FORCE` — the proposer never fires, no literal dash)
  // or rides beside a benign literal flag (`git push -v $FORCE` — the proposer
  // fires but the argv parser cannot read the variable's contents). This is not
  // closable without gating the ubiquitous `git push origin $BRANCH` /
  // `git branch -d "$stale"` (indistinguishable after quote-stripping), and it
  // adds no attacker capability: the no-dash form was never gated in any version,
  // so anyone who controls the variable already has that bypass. A `$`-hidden
  // VERB or SUBCOMMAND (`$GIT push -f`, `git $SUB`) IS caught below, and a
  // dangerous `git push $(rm -rf /)` is caught by the rm detector.
  for (const stmt of disposerStatements(text)) {
    if (!/\bgit\b/i.test(stmt)) continue;
    if (/\beval\b/.test(stmt) && closed()) return true;             // reconstitutes a command → keep the gate
    const tokens = tokeniseStatement(stmt);
    // Recurse into an inline shell program (`bash -c '…'`), stepping over any
    // value-taking option so the `-c` is still reached (`bash -O extglob -c …`).
    if (depth < MAX_INLINE_RECURSION) {
      for (let i = 0; i < tokens.length; i++) {
        const b = commandBaseName(tokens[i]);
        if (!/^(?:bash|sh|zsh|ksh|dash|ash)$/.test(b)) continue;
        for (let j = i + 1; j < tokens.length; j++) {
          if (isInlineProgramFlag(b, tokens[j])) {
            if (gitInvocationDisposer(tokens[j + 1] ?? '', matcher, depth + 1, closed)) return true;
            break;
          }
          if (BASH_VALUE_OPTION.test(tokens[j])) { j++; continue; }  // step over its value
          if (!tokens[j].startsWith('-')) break;                    // the script FILE, not inline
        }
      }
    }
    let all: string[] | undefined;
    const redirections = new Map<number, boolean>();   // places in `all`
    let [gits, seen, at] = [0, 0, 0];   // `git` words judged; words of `tokens` and of `all` passed
    const command = commandPositions(tokens);
    const subs = subcommandPlaces(tokens);
    const later = new Set<string>();    // subcommands behind the `git` words past MAX_GIT_WORDS
    for (let i = 0; i < tokens.length; i++) {
      // A command-position token that is itself an expansion (`$GIT push -f`,
      // `sudo $GIT …`) hides the verb — fail closed (#195 "a variable hides the
      // verb"). A `$` in an ARGUMENT position (`git push origin $BRANCH`) does
      // not reach this and is not gated.
      if (!command[i]) break;
      if (tokens[i].startsWith('$') && closed()) return true;
      if (commandBaseName(tokens[i]).toLowerCase() !== 'git') continue;
      const place = subs[i + 1]!;
      // `git --version` (flags, no subcommand) is not a delete/force — keep
      // scanning. A command-position `git` we cannot parse that still carries a
      // substitution is the torn-argv shape: fail closed rather than strip.
      if (place < 0) {
        if (/[$`]/.test(stmt) && closed()) return true;
        break;   // no later word is a subcommand either
      }
      const sub = tokens[place]!.toLowerCase();
      if (sub.includes('$') && closed()) return true;   // `git $SUB …` — the subcommand itself is an expansion
      // More `git` words that may each be the command than any call needs: keep the gate.
      if (++gits > MAX_GIT_WORDS) {
        if (closed('words')) return true;
        // The first push and the first branch have all words of the later ones behind them.
        if ((sub !== 'push' && sub !== 'branch') || later.has(sub)) continue;
        later.add(sub);
        if (matcher(sub, tokens.slice(place + 1), [])) return true;
        continue;
      }
      // All words behind this `git`, empty ones too: the matcher counts places.
      all ??= wordsAndRedirections(stmt, redirections);
      for (; seen <= i; at++) if (all[at]) seen++;
      if (matcher(sub, tokens.slice(place + 1), wordsFrom(all, at, redirections))) return true;
    }
  }
  return false;
}

/** The words from `start` on, without the redirections and their targets. */
function wordsFrom(words: readonly string[], start: number, redirections: ReadonlyMap<number, boolean>): string[] {
  const out: string[] = [];
  for (let i = start; i < words.length; i++) {
    const targetIsNext = redirections.get(i);
    if (targetIsNext === undefined) out.push(words[i]!);
    else if (targetIsNext) i++;
  }
  return out;
}

/**
 * True when a statement genuinely invokes `git push` with a force token, a
 * mirror or a lease, or makes a push setting with that effect (see
 * git-push-settings.ts).
 * Fail-closed on `eval`/`$` (see gitInvocationDisposer).
 */
function gitForcePushInvoked(text: string, depth = 0): boolean {
  return gitSignalInvoked(text, 'git-force-push', typedForcePush, depth);
}

/**
 * How git calls are read while a call is judged. With `typedOnly` a push signal
 * comes only from the words typed in a push or a branch delete, or from text the
 * walker can't read, else from the options and settings that
 * git-push-settings.ts reads too. `more` is set when
 * those may have raised something that the typed words alone don't.
 */
let gitReading: { typedOnly: boolean; more: boolean } | null = null;

/**
 * The additions of the judgement under way: names of commands filled in and the
 * home-wide search (#995). `withAdditions` is the only place that sets `on`. With it
 * off, `noted` is set for a judgement inside this one, and `searches` has the commands
 * to look at for such a search. `found` has every name that a finding of the judgement
 * asks for or blocks with, also of one that another finding outranks. `startedAt`: when
 * the first judgement of the call started.
 */
interface Additions { readonly on: boolean; noted: boolean; readonly searches: Set<string>; readonly found: Set<string>; startedAt?: number; }
let additions: Additions | null = null;

/** @internal Test seam: `off` leaves the additions out of the whole call, and `judging`
 *  is told when the judgement with them begins. Not exported from the package entry. */
export const __additionsForTest: { off?: true; judging?: () => void } = {};

const SETTING_ROWS: Readonly<Record<GitPushSignal, RegExp>> = {
  'git-force-push': new RegExp(PUSH_SETTING_PROPOSAL['git-force-push'], 'i'),
  'git-delete-branch': new RegExp(PUSH_SETTING_PROPOSAL['git-delete-branch'], 'i'),
};

/** Is `signal` raised in a text that one of its rows proposes? */
function gitSignalInvoked(text: string, signal: GitPushSignal, typed: (sub: string, args: readonly string[]) => boolean, depth: number): boolean {
  const byTypedWords = (): boolean => gitInvocationDisposer(text, typed, depth, why => why !== 'words');
  if (gitReading?.typedOnly) return byTypedWords();
  noteGitSources(text, signal);
  const raised = gitInvocationDisposer(text, (sub, args, words) => typed(sub, args) || raisedByPushSettings(words, signal), depth);
  if (raised && gitReading && !gitReading.more) gitReading.more = SETTING_ROWS[signal].test(text) || !byTypedWords();
  return raised;
}

/** Note a push setting in a text that is matched with the rows, also one that is only data there:
 *  one match can hold a setting and a typed push. */
function noteSettingRows(text: string): void {
  if (gitReading && !gitReading.more) gitReading.more = Object.values(SETTING_ROWS).some(row => row.test(text));
}

/** A push with a force flag or a `+` refspec typed in it. */
function typedForcePush(sub: string, args: readonly string[]): boolean {
  return sub === 'push' && args.some(a => GIT_FORCE_FLAG.test(a) || (a.startsWith('+') && a.length > 1));
}

const PACKAGE_INSTALLERS = /^(?:npm|yarn|pnpm|bun|pip\d?|pipx|gem|cargo|apt|apt-get|yum|dnf|brew)$/i;
const NPM_FAMILY = /^(?:npm|yarn|pnpm|bun)$/i;
const INSTALL_VERB = /^(?:install|add|i|isntall|isnt|in|ins|inst|insta|instal)$/i;
const GLOBAL_FLAG = /^(?:\-g|--global|--location=global)$/i;

/**
 * Explicit interpreter / process APIs that RUN a string or an argv: python
 * os/subprocess, node child_process, and the bare `exec`/`spawn` family (incl.
 * `.execSync` on a `require('child_process')` result).
 *
 * One home, shared by the global (#386) and system (#387) install disposers, so
 * the two families fail closed on the IDENTICAL sink set rather than drifting
 * apart — which is exactly how #387 happened: the npm rule grew this sink list
 * and the pip/apt rule kept a narrower same-parens regex.
 */
const INTERPRETER_EXEC_SINK = /(?:os\.(?:system|popen)|subprocess\.(?:run|call|Popen|check_call|check_output)|child_process\.(?:exec|execSync|spawn|spawnSync)|\.exec(?:Sync|File|FileSync)?|\.spawn(?:Sync)?|(?:^|[^\w.])(?:exec(?:Sync|File|FileSync)?|spawn(?:Sync)?)\s*\()/i;

// Read direct argv literals at an exec sink, with an 8 KB cap per call. The
// source context is checked once for the whole written file.
const GLOBAL_ARGV_SINK = /\b(subprocess\.(?:run|call|Popen|check_call|check_output)|(?:child_process\.)?(?:spawn|spawnSync|execFile|execFileSync)|\.(?:spawn|spawnSync|execFile|execFileSync))\s*\(/gi;
const ARGV_SCAN_CAP = 8192;
const OPAQUE_ARGV = Symbol('opaque argv element');
type ArgvElement = string | typeof OPAQUE_ARGV;
type ArgvReliefContext = { language: 'python' | 'js' | 'shell' | 'none'; commentLines: Set<number> | null };

/** Literal and opaque argv elements right after a sink's `(`. Never reads past the cap. */
function readQuotedArgv(text: string, from: number): { args: ArgvElement[]; next: number } {
  let i = from;
  const end = Math.min(text.length, from + ARGV_SCAN_CAP);
  const skipSpace = () => { while (i < end && /\s/.test(text[i])) i++; };
  const readString = (): string | null => {
    if (i >= end) return null;
    const quote = text[i];
    if (quote !== '\x22' && quote !== '\x27') return null;
    const start = ++i;
    while (i < end) {
      if (text[i] === '\\') { i = Math.min(end, i + 2); continue; }
      if (text[i] === quote) return text.slice(start, i++);
      i++;
    }
    return null;
  };
  const args: ArgvElement[] = [];
  const done = () => ({ args, next: i });
  const skipArgsKeyword = () => {
    if (i + 4 >= end || text.slice(i, i + 4) !== 'args' || /[\w$]/.test(text[i + 4] ?? '')) return;
    let j = i + 4;
    while (j < end && /\s/.test(text[j])) j++;
    if (j >= end || text[j] !== '=') return;
    i = j + 1;
    skipSpace();
  };
  skipSpace();
  skipArgsKeyword();
  if (i >= end) return done();
  if (text[i] !== '[' && text[i] !== '(') {
    // spawn("cmd", [...]) / execFile("cmd", [...])
    const command = readString();
    if (command === null) return done();
    args.push(command);
    skipSpace();
    if (i >= end) return done();
    if (text[i] !== ',') return done();
    i++;
    skipSpace();
    skipArgsKeyword();
  }
  if (i >= end) return done();
  const closer = text[i] === '[' ? ']' : text[i] === '(' ? ')' : '';
  if (!closer) return done();
  i++;
  while (i < end) {
    skipSpace();
    if (text[i] === closer) { i++; return done(); }
    if (i >= end) break;
    if (text[i] === '\x22' || text[i] === '\x27') {
      const arg = readString();
      if (arg === null) { args.push(OPAQUE_ARGV); return done(); }
      args.push(arg);
    } else {
      args.push(OPAQUE_ARGV);
    }
    // An expression may contain nested calls, brackets, and quoted commas.
    // Its delimiter is only a comma or the matching closer at depth zero.
    const nested: string[] = [];
    while (i < end) {
      const ch = text[i];
      if (ch === '\x22' || ch === '\x27') {
        if (args[args.length - 1] !== OPAQUE_ARGV) args[args.length - 1] = OPAQUE_ARGV;
        if (readString() === null) return done();
        continue;
      }
      if (ch === '(' || ch === '[' || ch === '{') nested.push(ch === '(' ? ')' : ch === '[' ? ']' : '}');
      else if (ch === ',' && nested.length === 0) break;
      else if (ch === closer && nested.length === 0) break;
      else if (ch === ')' || ch === ']' || ch === '}') {
        if (nested.pop() !== ch) return done();
      }
      // Whitespace after a literal is harmless; any other continuation makes
      // it an expression, not a literal argv element.
      if (args[args.length - 1] !== OPAQUE_ARGV && !/\s/.test(ch)) args[args.length - 1] = OPAQUE_ARGV;
      i++;
    }
    skipSpace();
    if (i >= end) return done();
    if (text[i] === closer) { i++; return done(); }
    if (text[i] !== ',') return done();
    i++;
  }
  return done();
}

/** An argv list that is an npm-family global install (npx/corepack wrappers unwrapped). */
function argvIsGlobalInstall(args: readonly ArgvElement[]): boolean {
  const normalise = (arg: ArgvElement | undefined): string => {
    if (typeof arg !== 'string') return '';
    return arg.slice(Math.max(arg.lastIndexOf('/'), arg.lastIndexOf('\\')) + 1)
      .toLowerCase().replace(/\.(?:cmd|exe|ps1|bat)$/, '');
  };
  let base = normalise(args[0]);
  let from = 1;
  // Only these simple leading command wrappers are recognised here.
  while (/^(?:env|command|nohup|time|nice)$/.test(base)) {
    const wrapper = base;
    if (wrapper === 'env') {
      while (from < args.length) {
        const arg = args[from];
        // An opaque element here may be a `NAME=value` assignment; keep
        // looking for the command rather than giving up (fail closed).
        if (typeof arg !== 'string') { from++; continue; }
        if (arg === '-u' || arg === '-C') { from += 2; continue; }
        if (arg.startsWith('-') || /^[A-Za-z_][A-Za-z_0-9]*=/.test(arg)) { from++; continue; }
        break;
      }
    } else if (wrapper === 'nice') {
      while (typeof args[from] === 'string' && /^-/.test(args[from] as string)) {
        if (args[from] === '-n') from += 2;
        else from++;
      }
    }
    base = normalise(args[from++]);
  }
  if (/^(?:npx|corepack)$/.test(base)) { base = normalise(args[from++]); }
  if (!NPM_FAMILY.test(base)) return false;
  const global = args.some((a, idx) => typeof a === 'string' &&
    (/^(?:-g|--global)(?:=(?:true|1))?$/i.test(a) || /^--location=global$/i.test(a)
      || (a.toLowerCase() === '--location' && args[idx + 1] === 'global')));
  const knownBoolean = (flag: string) => /^(?:-g|--global|-D|-S|-E|-O|-f|--force|-y|--yes|--save.*|--no-.*|--silent|-s|-q|--quiet|--ignore-scripts)$/i.test(flag);
  const knownValue = (flag: string) => /^(?:--prefix|--registry|--cache|--userconfig|--globalconfig|--loglevel|--workspace|-w|--cwd|--dir|-C|--tag|--otp|--location)$/i.test(flag);
  let subcommand: ArgvElement | undefined;
  let second: ArgvElement | undefined;
  for (let i = from; i < args.length; i++) {
    const arg = args[i];
    if (typeof arg === 'string' && arg.startsWith('-')) {
      if (!arg.includes('=') && !knownBoolean(arg)) {
        const value = args[i + 1];
        // The element after a value-taking flag may be its value or the
        // subcommand. Fail closed: an install word or an opaque element
        // there counts as a possible install subcommand.
        if (!knownValue(arg) && (value === OPAQUE_ARGV || (typeof value === 'string' && INSTALL_VERB.test(value)))) {
          if (subcommand === undefined) subcommand = value;
          else if (second === undefined) second = value;
        }
        i++;
      }
      continue;
    }
    if (subcommand === undefined) subcommand = arg;
    else if (second === undefined) { second = arg; break; }
  }
  const possibleInstall = (arg: ArgvElement | undefined) => arg === OPAQUE_ARGV
    || (typeof arg === 'string' && INSTALL_VERB.test(arg));
  if (base === 'yarn' && subcommand === 'global') return possibleInstall(second);
  return global && possibleInstall(subcommand);
}

/** Decide relief from the entire file, before any sink or window is examined. */
function argvReliefContext(text: string, path?: string): ArgvReliefContext {
  const ext = /\.([^.\\/]+)$/.exec(path ?? '')?.[1]?.toLowerCase();
  const firstBreak = text.search(/[\r\n]/);
  const firstLine = text.slice(0, firstBreak < 0 ? text.length : firstBreak);
  const shebang = firstLine.startsWith('#!') ? firstLine : '';
  const language: ArgvReliefContext['language'] =
    /^(?:py|pyw)$/.test(ext ?? '') ? 'python'
      : /^(?:js|mjs|cjs|ts|mts|cts|jsx|tsx)$/.test(ext ?? '') ? 'js'
        : /^(?:sh|bash|zsh)$/.test(ext ?? '') ? 'shell'
          : /python/i.test(shebang) ? 'python'
            : /node|deno|bun/i.test(shebang) ? 'js'
              : /(?:bash|zsh|sh)/i.test(shebang) ? 'shell' : 'none';
  if (language === 'none' || /\x22\x22\x22|\x27\x27\x27|\x60|\/\*|\*\/|\\[\r\n]|[\u2028\u2029\u0085\v\f]/.test(text)) {
    return { language, commentLines: null };
  }
  // A shell file can carry another language's code in a here-document body
  // (a JS class field `#x = spawnSync(...)` starts with `#` and runs), and
  // ANSI-C `$'...'` quotes take backslash escapes this scanner does not
  // model. Either one turns comment relief off for the whole shell file.
  if (language === 'shell' && /<<|\$\x27/.test(text)) return { language, commentLines: null };
  const commentLines = new Set<number>();
  let quote = '';
  let lineStart = 0;
  for (let i = 0; i <= text.length;) {
    const ch = text[i];
    if (i === text.length || ch === '\n' || ch === '\r') {
      if (quote && language !== 'shell') return { language, commentLines: null };
      i++;
      lineStart = i;
      continue;
    }
    if (i === lineStart && !quote) {
      let first = i;
      while (text[first] === ' ' || text[first] === '\t') first++;
      const marker = language === 'js' ? '//' : '#';
      if (text.startsWith(marker, first)) commentLines.add(lineStart);
    }
    if (!quote && (language === 'js' ? text.startsWith('//', i)
      : ch === '#' && (language === 'python' || i === lineStart || /\s/.test(text[i - 1])))) {
      while (i < text.length && text[i] !== '\n' && text[i] !== '\r') i++;
      continue;
    }
    if (ch === '\\' && quote !== '\x27' && i + 1 < text.length) { i += 2; continue; }
    if (ch === '\x22' || ch === '\x27') {
      if (!quote) quote = ch;
      else if (quote === ch) quote = '';
    }
    i++;
  }
  return { language, commentLines: quote ? null : commentLines };
}

/** Relief covers only whole lines proven to start with a language comment. */
function argvSinkLineRelief(start: number, context: ArgvReliefContext): boolean {
  return context.commentLines?.has(start) ?? false;
}

/**
 * A written script that runs a global install through an argv LIST
 * (`subprocess.run(["npm", "install", "-g", x])`, `spawn("npm", ["-g", …])`).
 * The DANGEROUS regex cannot see these (quotes sit where it wants whitespace),
 * so this is both a proposer and a confirmer for `install-package-global`.
 */
function globalInstallArgvInvoked(text: string, context?: ArgvReliefContext): boolean {
  GLOBAL_ARGV_SINK.lastIndex = 0;
  const positions: Array<{ start: number; after: number }> = [];
  let found: RegExpExecArray | null;
  while ((found = GLOBAL_ARGV_SINK.exec(text)) !== null) positions.push({ start: found.index, after: GLOBAL_ARGV_SINK.lastIndex });
  let lineStart = 0;
  let lineEnd = 0;
  let scanned = 0;
  const scanBudget = 4 * text.length + ARGV_SCAN_CAP;
  for (let k = 0; k < positions.length; k++) {
    const { start, after } = positions[k];
    while (lineEnd <= start && lineStart < text.length) {
      while (lineEnd < text.length && text[lineEnd] !== '\n' && text[lineEnd] !== '\r') lineEnd++;
      if (start < lineEnd) break;
      lineStart = lineEnd + 1;
      lineEnd = lineStart;
    }
    if (context && argvSinkLineRelief(lineStart, context)) continue;
    // Nested candidates are visited separately. Cap aggregate reads; if the
    // budget runs out, gate only files with npm-family and global evidence
    // (any global spelling the argv reader accepts, including yarn global add
    // and --location as its own element).
    if (scanned >= scanBudget) return /\b(?:npm|yarn|pnpm|bun|npx|corepack)\b/i.test(text)
      && /-g\b|--global\b|--location\b|\bglobal\b/i.test(text);
    const { args, next } = readQuotedArgv(text, after);
    scanned += next - after;
    if (argvIsGlobalInstall(args)) return true;
  }
  return false;
}

/**
 * #386 — install-package-global must be an INVOCATION, not vocabulary.
 * Write-content and shell DATA args often quote package installs in logs
 * (Friday: forensic note after a real deny). Same discipline as
 * gitForcePushInvoked: tokenise, command-position only, recurse into
 * bash -c / os.system string programs; fail closed on eval/$.
 */
function packageInstallGlobalInvoked(text: string, depth = 0): boolean {
  if (depth > MAX_INLINE_RECURSION + 2) return true;
  if (globalInstallArgvInvoked(text)) return true;
  // Explicit interpreter / process APIs that run a string or argv containing a
  // global install. Order of install vs global flag does not matter.
  // Fail-closed on these sinks: write-time authoring of "run this install" is intent.
  // Sinks: python os/subprocess, node child_process, bare exec/spawn (incl. .execSync after require()).
  if (INTERPRETER_EXEC_SINK.test(text)
      && /\b(?:npm|yarn|pnpm|bun|npx|corepack)\b/i.test(text)
      && /\b(?:install|add|i|isntall|in|ins|inst|insta|instal)\b/i.test(text)
      && /(?:\s-g\b|\s--global\b|--location=global|\bglobal\s+add\b)/i.test(text)) {
    return true;
  }
  // cmd = "…install -g…"; os.system(cmd)  — variable indirection
  if (/(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_call|check_output))\s*\(\s*[A-Za-z_]\w*\s*\)/.test(text)
      && /(?:npm|yarn|pnpm|bun)[^;\n]{0,80}(?:install|add)[^;\n]{0,40}(?:-g|--global|--location=global)/i.test(text)) {
    return true;
  }
  if (depth < MAX_INLINE_RECURSION) {
    for (const body of collectExecutableBodies(text)) {
      if (body && packageInstallGlobalInvoked(body, depth + 1)) return true;
    }
  }
  for (const stmt of disposerStatements(text)) {
    if (!/\b(?:npm|yarn|pnpm|bun|npx|corepack)\b/i.test(stmt)) continue;
    if (/\beval\b/.test(stmt)) return true;
    const tokens = tokeniseStatement(stmt).map(tok => {
      if ((tok.startsWith('"') && tok.endsWith('"')) || (tok.startsWith("'") && tok.endsWith("'"))) {
        return tok.slice(1, -1);
      }
      return tok;
    });
    if (depth < MAX_INLINE_RECURSION) {
      for (let i = 0; i < tokens.length; i++) {
        const b = commandBaseName(tokens[i]);
        if (!/^(?:bash|sh|zsh|ksh|dash|ash)$/.test(b)) continue;
        for (let j = i + 1; j < tokens.length; j++) {
          if (isInlineProgramFlag(b, tokens[j])) {
            if (packageInstallGlobalInvoked(tokens[j + 1] ?? '', depth + 1)) return true;
            break;
          }
          if (BASH_VALUE_OPTION.test(tokens[j])) { j++; continue; }
          if (!tokens[j].startsWith('-')) break;
        }
      }
    }
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].startsWith('$') && gitAtCommandPosition(tokens, i)) return true;
      const base = commandBaseName(tokens[i]);
      // npx/corepack often wrap package managers — treat as installer family.
      const isNpmFamily = NPM_FAMILY.test(base) || /^(?:npx|corepack)$/i.test(base);
      if (!isNpmFamily) continue;
      if (!gitAtCommandPosition(tokens, i)) continue;
      const rest = tokens.slice(i + 1);
      const hasInstall = rest.some(a => INSTALL_VERB.test(a));
      const hasGlobal = rest.some((a, idx) =>
        GLOBAL_FLAG.test(a)
        || a === 'global'
        || (a === '--location' && String(rest[idx + 1] ?? '').replace(/^=/, '') === 'global')
      );
      const yarnGlobalAdd = base.toLowerCase() === 'yarn'
        && rest.some((a, idx) => a === 'global' && INSTALL_VERB.test(rest[idx + 1] ?? ''));
      if ((hasInstall && hasGlobal) || yarnGlobalAdd) return true;
    }
  }
  return false;
}

/**
 * #500 -- self-protection is an INVOCATION, argv-parsed. No DANGEROUS-table
 * regex for disable/uninstall: the proposer IS this walk (same pattern as
 * systemInstallInvoked). One pass over tokens per statement.
 *
 * CLI disable: command-position shieldcortex (or npx/node wrapper, or $var
 * fail-closed) plus a disable/advisory/deactivate flag in the rest, or
 * #922 `guard posture off|advisory` (see loosensGuardPostureAt), or one of
 * ShieldCortex's own removal commands (see ownRemovalInvoked). #509:
 * `--action-guard-enforce-when-ready` is in the same class — on an enforcing
 * install it drops to shadow until readiness is proven. From off it is a
 * tightening and ungated (a disabled guard does not run). From watch only it
 * is a tightening too, but `disable-action-guard` is on the #509 R4-1
 * self-protection floor, which holds in every posture, so it is held there.
 * Global uninstall: command-position npm-family (or $var fail-closed) plus
 * uninstall-class verb as the first non-flag, last-wins global, whole-token
 * package. Recurses into bash -c / collectExecutableBodies. eval is a
 * command, not vocabulary (GPT-6 r6).
 */
const GUARD_PKG = /^(?:shieldcortex|@drakon-systems\/shieldcortex-realtime)(?:@.+)?$/i;
const GUARD_BIN = /^(?:shieldcortex)(?:\.(?:js|mjs|cjs))?$/i;
const GUARD_UNINSTALL_VERB = /^(?:uninstall|remove|rm|r|un|unlink)$/i;
const NPM_VALUE_OPTION = /^(?:--loglevel|--prefix|--registry|--userconfig|--globalconfig|--cache|--scope|--tag|--otp|--workspace|-w|--location|--include|--omit|--access|--audit-level|--depth|--fetch-retries|--maxsockets|--proxy|--https-proxy|--script-shell|--shell)$/i;
function stripTokDecor(tok: string): string {
  if ((tok.startsWith('"') && tok.endsWith('"')) || (tok.startsWith("'") && tok.endsWith("'"))) tok = tok.slice(1, -1);
  return tok.replace(/['"\\]/g, '');
}
function isGuardDisableFlag(tok: string): boolean {
  const t = stripTokDecor(tok);
  return /^--action-guard-(?:disable|advisory|enforce-when-ready)$/i.test(t);
}
/**
 * #922: `guard posture off|advisory` is a loosening invocation, so it sits on
 * the same floor as `--action-guard-disable`. `enforce` and the bare
 * read-only form are not flagged.
 *
 * #943 r2 B2: fail closed on the whole rest of the statement instead of
 * reading the target. Redirections are not parsed (`>a\ b off`, `off<<<x`,
 * `> >(cat) off` all ran as `posture off` while a redirection reader missed
 * them): any later token carrying an expansion or glob, or any later word
 * that is `off`/`advisory` once quotes, backslashes and redirection/grouping
 * punctuation are dropped, is a loosening. A redirect target named `off` is
 * held too — the price of not parsing.
 */
function loosensGuardPostureAt(tokens: readonly string[], i: number): boolean {
  if (i + 1 >= tokens.length) return false;
  if (!/^guard$/i.test(stripTokDecor(tokens[i])) || !/^posture$/i.test(stripTokDecor(tokens[i + 1]))) return false;
  for (let j = i + 2; j < tokens.length; j++) {
    const raw = tokens[j];
    if (/[$`*?[\]{}]/.test(raw)) return true;
    if (stripTokDecor(raw).split(/[\s<>()&|;]+/).some(w => /^(?:off|advisory)$/i.test(w))) return true;
  }
  return false;
}
/**
 * A token that names the ShieldCortex program: the binary, `shieldcortex@<version
 * or tag>` as a package runner takes it, or its `dist/index.js` — under a folder
 * named `shieldcortex`, or by a relative path. The walk below starts only when the
 * command text names ShieldCortex, so a relative path is read with that name.
 */
const GUARD_VERSIONED = /^shieldcortex@./i;
/** A version chosen in the call, as a word of its own or as an option's value (`--package=…`). */
const CHOOSES_VERSION = /(?:^|=)shieldcortex@/i;
const GUARD_ENTRY = /(?:^|\/)dist\/index\.js$/i;
function isGuardProgramFile(tok: string): boolean {
  if (GUARD_BIN.test(commandBaseName(tok))) return true;
  if (!GUARD_ENTRY.test(tok)) return false;
  return !/^[/~]/.test(tok) || /(?:^|\/)shieldcortex\//i.test(tok);
}
function namesGuardProgram(tok: string): boolean {
  return isGuardProgramFile(tok) || GUARD_VERSIONED.test(tok);
}
const REMOVAL_WORD = 'uninstall';
/** Command words whose own second word may be the removal (src/index.ts). */
const REMOVAL_GROUP = /^(?:setup|install|openclaw|clawdbot|hermes|service)$/;
/** An expansion, a substitution's output, a glob or a brace: the shell decides what the word is. */
const UNCLEAR_WORD = /[$`*?[\]{}\0]/;
const PLAIN_WORD = /^[\w=./:,@-]+$/;
/** Programs that start the program named behind them, also with a version (`tsx@latest`). */
const PROGRAM_STARTER = /^(npx|node|tsx|ts-node)(?:@.*)?$/i;
/** `env` takes every word with a `=` behind its first character as an assignment. */
const ENV_ASSIGNMENT = /^[^-=][^=]*=/;
/** The option of `env` whose value is split into words. */
const ENV_SPLIT = /^(?:-[i0v]*S|--split-string)$/;
/** The parts of that value: blanks, a `#` that no plain text stands before, the end
 *  mark, the two kinds of quotes, an escape, plain text. Any other character is a
 *  quote that isn't closed or a last backslash. */
const ENV_VALUE_PART = /(?:\s|\\_)+|(#)|(\\c)|'((?:[^'\\]|\\[^])*)'|"((?:[^"\\]|\\[^])*)"|\\([^])|([^\s'"\\#][^\s'"\\]*)|[^]/g;
/** Its words, without their quotes and backslashes. Outside quotes, `\_` separates
 *  words like a blank, and `\c` and a `#` that starts a word end the value. Inside
 *  double quotes `\_` is a blank. Inside single quotes only `\'` and `\\` are
 *  escapes. Any other escape is read as the character behind the backslash. */
function envWords(value: string): string[] {
  const words: string[] = [];
  let word: string | undefined;
  for (const [, hash, end, single, double, escaped, plain] of value.matchAll(ENV_VALUE_PART)) {
    if (end !== undefined || (hash !== undefined && word === undefined)) break;
    const part = plain ?? hash ?? escaped ?? single?.replace(/\\(['\\])/g, '$1')
      ?? double?.replace(/\\([^])/g, (_, c: string) => (c === '_' ? ' ' : c));
    if (part !== undefined) { word = (word ?? '') + part; continue; }
    if (word !== undefined) words.push(word);
    word = undefined;
  }
  return word === undefined ? words : [...words, word];
}
/** Node's inline modes: the program is the option's own text. */
const NODE_INLINE_PROGRAM = /^(?:-e|-p|-pe|--eval|--print)(?:=|$)/;
const NODE_OPTION_TAKES_VALUE = /^(?:--import|-C|--conditions|--env-file)$/;
/** Options of npx and node without a value. An option that isn't listed is read both ways. */
const STARTER_OPTION_ALONE = /^(?:-[dfgqs]|--(?:test|watch|check|expose-gc|offline|silent|quiet|ignore-scripts|inspect(?:-brk|-wait)?|(?:no|enable|prefer)-.+|trace-(?!event-|require-module$).+|permission|(?:throw|pending)-deprecation|(?:cpu|heap)-prof|use-(?:openssl|bundled|system)-ca|preserve-symlinks(?:-main)?|interpreted-frames-native-stack|force|global|verbose|workspaces|include-workspace-root|foreground-scripts|ignore-existing|legacy-peer-deps))$/;
/** The `--experimental-*` options of node without a value. Any other one may take one. */
const NODE_EXPERIMENTAL_ALONE = /^--experimental-(?:abortcontroller|addon-modules|async-context-frame|default-config-file|detect-module|eventsource|fetch|global-(?:customevent|navigator|webcrypto)|import-meta-resolve|inspector-network-resource|json-modules|modules|network-(?:imports|inspection)|permission|print-required-tla|repl-await|require-module|sqlite|strip-types|test-(?:coverage|module-mocks)|transform-types|vm-modules|wasm-modules|websocket|webstorage|worker(?:-inspection)?)$/;
/** Options of the wrappers: letters without a value, letters with one, then the
 *  long names likewise. An option that isn't listed is read both ways. `env -S`
 *  has no value here: the words of the word behind it stand in that word's place
 *  (`startsOwnRemoval`). */
const WRAPPER_OPTIONS: Record<string, readonly [alone: string, valued: string, longAlone: string, longValued: string]> = {
  env: ['i0vS', 'uCa', 'ignore-environment null debug split-string', 'unset chdir argv0'],
  sudo: ['AbBeEHiKknPSsv', 'ugpCDRTh', 'preserve-env login non-interactive set-home stdin shell background', 'user group prompt chdir host'],
  doas: ['ns', 'uC', '', ''],
  xargs: ['0rtpx', 'InPLdaEs', 'null no-run-if-empty verbose exit replace max-lines', 'max-args max-procs delimiter arg-file'],
  time: ['pva', 'fo', '', 'format output'],
  command: ['p', '', '', ''],
  exec: ['cl', 'a', '', ''],
  setsid: ['cfw', '', 'fork wait ctty', ''],
  timeout: ['v', 'sk', 'preserve-status foreground verbose', 'signal kill-after'],
  nice: ['', 'n', '', 'adjustment'],
  ionice: ['t', 'cnp', '', 'class classdata'],
  stdbuf: ['', 'ioe', '', 'input output error'],
};
/** `command -v` and `command -V` look programs up and start none. */
const COMMAND_LOOKUP = /^-p*[vV][pvV]*$/;
function wrapperOptionTakesNextWord(option: string, wrapper: string): boolean | undefined {
  const [alone, valued, longAlone, longValued] = WRAPPER_OPTIONS[wrapper] ?? ['', '', '', ''];
  if (option.startsWith('--')) {
    const name = option.slice(2);
    return longValued.split(' ').includes(name) || (longAlone.split(' ').includes(name) ? false : undefined);
  }
  let k = 1;
  while (k < option.length && alone.includes(option[k]!)) k++;
  if (k === option.length) return k > 1 ? false : undefined;
  return valued.includes(option[k]!) ? k === option.length - 1 : undefined;   // else the value is glued on
}
/** Whether the word behind `option` is its value, by the wrapper or starter it
 *  stands behind; undefined when that isn't known. */
function optionTakesNextWord(option: string, starter: string): boolean | undefined {
  if (option.includes('=') || /^(?:--|-y|--yes)$/.test(option)) return false;
  if (!PROGRAM_STARTER.test(starter)) return wrapperOptionTakesNextWord(option, starter) ?? (option === '-i' ? false : undefined);
  const takesValue = starter === 'npx' ? NPM_VALUE_OPTION.test(option) || /^(?:-p|--package)$/.test(option)
    : FLAG_TAKES_VALUE.test(option) || NODE_OPTION_TAKES_VALUE.test(option);
  if (takesValue) return true;
  return option === '-i' || STARTER_OPTION_ALONE.test(option) || NODE_EXPERIMENTAL_ALONE.test(option) ? false : undefined;
}
/**
 * Whether one statement starts one of ShieldCortex's own removal commands.
 * `statement` holds its words as the shell reading gives them. Where the value of
 * `env -S` is a word of its own, the words in it take its place.
 *
 * The walk goes to the program that is started. Keywords in front, assignments,
 * wrappers, starters, durations and options are passed over. A word behind an
 * option that may take a value is tried as the program and passed over too, and
 * so is an expansion, unless it ends in the plain name of another program
 * (`$T/a.test.ts`). Any other word is the program, and nothing behind it counts.
 *
 * Behind the program the removal word decides: first, or second behind one of
 * REMOVAL_GROUP. An unclear word counts when it contains the removal word, and
 * behind a program that names ShieldCortex when the removal word stands anywhere
 * later. Any other plain word decides against it. The help form prints usage and
 * removes nothing; it is exempt only when every word behind the program is plain
 * and the statement names no version (`shieldcortex@…`).
 *
 * `namedOutput`: a substitution in the statement names ShieldCortex. `plainFiles`:
 * the targets that the reading keeps (the input, the first output, the
 * here-string) are clear; other redirections aren't looked at.
 */
function startsOwnRemoval(statement: readonly string[], namedOutput: boolean, plainFiles: boolean): boolean {
  const words: string[] = [];                            // the words passed so far
  const rest = [...statement].reverse();                 // the words behind them, the next one last
  const programs: Array<[from: number, named: boolean]> = [];   // where the words behind each possible program start
  let behind = '';                                       // the wrapper or starter passed last, or `$`
  let mayBeValue = false;
  let startedBehind = false;                             // behind npx, node or env
  let namedOnly = false;                                 // behind a variable command word
  while (rest.length > 0) {
    const w = rest.pop()!;
    words.push(w);
    const base = commandBaseName(w);
    const starter = PROGRAM_STARTER.exec(base)?.[1]?.toLowerCase();
    if ((behind === '' || behind === 'time') && CMD_PREFIX_KEYWORD.test(w)) continue;
    if (behind !== '' && w.startsWith('-')) {
      if (behind !== 'npx' && PROGRAM_STARTER.test(behind) && NODE_INLINE_PROGRAM.test(w)) break;
      if (behind === 'command' && COMMAND_LOOKUP.test(w)) break;
      const takesNext = optionTakesNextWord(w, behind);
      if (takesNext && rest.length > 0) words.push(rest.pop()!);
      if (behind === 'env' && ENV_SPLIT.test(w)) for (const part of envWords(rest.pop() ?? '').reverse()) rest.push(part);
      mayBeValue = takesNext === undefined;
      continue;
    }
    if ((behind === 'env' ? ENV_ASSIGNMENT : /^\w+=/).test(w)) { mayBeValue = false; continue; }
    if (starter !== undefined || COMMAND_WRAPPER.test(base)) {
      behind = starter ?? base;
      if (starter !== undefined || base === 'env') { startedBehind = true; namedOnly = false; }
      mayBeValue = false;
      continue;
    }
    if (COMMAND_WRAPPER.test(behind) && /^\d+(?:\.\d+)?[smhd]?$/.test(w)) { mayBeValue = false; continue; }
    const starts = w.startsWith('$') || w.startsWith(UNKNOWN_TEXT);
    const named = namesGuardProgram(w)
      || (starts && (/\$\{[^}$]*shieldcortex/i.test(w) || (namedOutput && w.includes(UNKNOWN_TEXT))));
    const expansion = starts && (named || !w.includes('/') || !PLAIN_WORD.test(base) || base === 'index.js');
    if (named || (expansion && !namedOnly)) programs.push([words.length, named]);
    if (expansion) {
      namedOnly ||= !startedBehind;
      behind ||= '$';
    } else if (!mayBeValue) break;
    mayBeValue = false;
  }
  if (programs.length === 0) return false;
  const all = words.concat(rest.reverse());
  let lastRemoval = -1;
  let lastUnplain = -1;
  let lastHelp = -1;
  let choosesVersion = false;
  for (const [k, w] of all.entries()) {
    if (w === REMOVAL_WORD || (w.includes(REMOVAL_WORD) && UNCLEAR_WORD.test(w))) lastRemoval = k;
    if (!PLAIN_WORD.test(w)) lastUnplain = k;
    if (w === '--help' || w === '-h') lastHelp = k;
    choosesVersion ||= CHOOSES_VERSION.test(w);
  }
  const removesFrom = (i: number, named: boolean): boolean => {
    if (i > lastRemoval || (plainFiles && !choosesVersion && i > lastUnplain && i <= lastHelp)) return false;
    for (let k = i; k < all.length && k < i + 2; k++) {
      const w = all[k]!;
      if (UNCLEAR_WORD.test(w)) return w.includes(REMOVAL_WORD) || (named && k <= lastRemoval);
      if (w === REMOVAL_WORD) return true;
      if (!REMOVAL_GROUP.test(w)) return false;
    }
    return false;
  };
  return programs.some(([from, named]) => removesFrom(from, named));
}
/**
 * One of ShieldCortex's own removal commands, judged on the shell reading: each
 * statement's words with quotes and redirections removed. The reading has a
 * budget of its own; when it runs out, the call is held.
 */
function ownRemovalInvoked(text: string, depth: number): boolean {
  if (depth === 0 && !/shieldcortex/i.test(text)) return false;
  if (!text.replace(/\\\r?\n|\$(?=['"])|['"\\]/g, '').includes(REMOVAL_WORD)) return false;
  const reading = newShellReading();
  const statements = shellStatements(text, reading);
  if (reading.left < 0) return true;
  // The statements with a substitution that names ShieldCortex, itself or in one of its own.
  const hosts = new Map<readonly string[], ShellStatement['host']>(statements.map(s => [s.words, s.host]));
  const named = new Set<readonly string[]>();
  for (const { words, host } of statements) {
    if (!host || !words.some(namesGuardProgram)) continue;
    for (let at: readonly string[] | undefined = host; at && !named.has(at); at = hosts.get(at)) named.add(at);
  }
  return statements.some(s => startsOwnRemoval(s.words, named.has(s.words),
    ![s.stdin, s.writes, s.fed].some(file => file !== undefined && UNCLEAR_WORD.test(file))));
}
/**
 * #922 r1: a cheap, linear spelling of `guard posture` that survives the
 * quoting the argv walk strips (`"guard" "posture"`, `g\uard`, `po'sture'`),
 * so the cheap reject cannot drop `$X "guard" "posture" off` before the walk.
 */
const GUARD_POSTURE_SPELLING = /g['"\\]*u['"\\]*a['"\\]*r['"\\]*d[\s'"\\]+p['"\\]*o['"\\]*s['"\\]*t['"\\]*u['"\\]*r['"\\]*e/i;
/**
 * What a package manager's option says about the global scope: true, false, or
 * undefined when it says nothing. `next` is the word behind it.
 */
function globalScopeOf(option: string, next: string | undefined): boolean | undefined {
  if (/^-[a-z]*$/i.test(option) && /g/i.test(option)) return true;   // `-g`, alone or among other letters
  if (/^--global(?:=|$)/i.test(option)) { const v = option.split('=')[1]; return v === undefined || !/^(?:false|0|no)$/i.test(v); }
  if (/^--no-global$/i.test(option)) return false;
  if (/^--location=/i.test(option)) return /^--location=global$/i.test(option);
  if (/^--location$/i.test(option)) return /^global$/i.test(next ?? '');
  return undefined;
}
/**
 * Reads the words of one statement from the end and answers, for the words from
 * `start` on behind the package manager `base`: do they remove ShieldCortex
 * globally? The first plain word is the verb, and only a later one names the
 * package. The last option about the global scope counts. `global` in front of
 * the verb is the scope behind yarn, pnpm and bun, and the verb behind any other
 * `base`. An option of NPM_VALUE_OPTION takes the next word with it, so each
 * answer is built on the word that is read next, not on the neighbour. Behind
 * `--` every word is looked at for the package name and for nothing else.
 * @internal Exported for the test.
 */
export function globalUninstallOfGuardFrom(words: readonly string[]): (start: number, base: string) => boolean {
  const n = words.length;
  // Per start: the scope by the last option about it; whether a word names the
  // package, behind a verb; whether the verb removes and a word behind it names
  // the package; the same with each `global` in front of the verb passed over;
  // whether there is such a `global`. A value option at the end reads on at n + 1.
  const scope: Array<boolean | undefined> = new Array(n + 2).fill(undefined);
  const names: boolean[] = new Array(n + 2).fill(false);
  const removes: boolean[] = new Array(n + 2).fill(false);
  const removesPastGlobal: boolean[] = new Array(n + 2).fill(false);
  const globalInFront: boolean[] = new Array(n + 2).fill(false);
  let anyNames = false;                                  // a word behind k names the package, whatever stands between
  for (let k = n - 1; k >= 0; k--) {
    const a = words[k];
    const isPackage = GUARD_PKG.test(stripTokDecor(a));
    if (a === '--') {
      names[k] = anyNames;
    } else if (a.startsWith('-')) {
      const next = NPM_VALUE_OPTION.test(a) ? k + 2 : k + 1;
      scope[k] = scope[next] ?? globalScopeOf(a, words[k + 1]);
      names[k] = names[next];
      removes[k] = removes[next];
      removesPastGlobal[k] = removesPastGlobal[next];
      globalInFront[k] = globalInFront[next];
    } else {
      scope[k] = scope[k + 1];
      names[k] = isPackage || names[k + 1];
      removes[k] = GUARD_UNINSTALL_VERB.test(a) && names[k + 1];
      globalInFront[k] = a.toLowerCase() === 'global';
      removesPastGlobal[k] = globalInFront[k] ? removesPastGlobal[k + 1] : removes[k];
    }
    anyNames ||= isPackage;
  }
  return (start, base) => /^(?:yarn|pnpm|bun)$/i.test(base)
    ? removesPastGlobal[start] && (scope[start] === true || globalInFront[start])
    : removes[start] && scope[start] === true;
}
function walkInlineShell(tokens: readonly string[], depth: number, fn: (body: string, d: number) => boolean): boolean {
  if (depth >= MAX_INLINE_RECURSION) return false;
  for (let i = 0; i < tokens.length; i++) {
    const b = commandBaseName(tokens[i]);
    if (!/^(?:bash|sh|zsh|ksh|dash|ash)$/.test(b)) continue;
    for (let j = i + 1; j < tokens.length; j++) {
      if (isInlineProgramFlag(b, tokens[j])) {
        if (fn(tokens[j + 1] ?? '', depth + 1)) return true;
        break;
      }
      if (BASH_VALUE_OPTION.test(tokens[j])) { j++; continue; }
      if (!tokens[j].startsWith('-')) break;
    }
  }
  return false;
}
/**
 * #943 review B2 / r2 — the second reading the argv walk gets. Bash deletes a
 * backslash-newline (`guard \<newline>posture off`), and an `&` or `|` glued
 * to `<`/`>` (`>&2`, `<&3`, `&>`, `>|`) belongs to the redirection, not a
 * statement break, so `posture >&2 off` is one statement. Nothing else is
 * folded: redirection targets are not parsed (loosensGuardPostureAt fails
 * closed on the rest of the statement instead). Only ever ADDED to the raw
 * reading, so it can raise a verdict, never lower one. Mirrored by the three
 * outage fallbacks' posture tail.
 */
export function foldShellGlue(text: string): string {
  return text.replace(/\\\r?\n/g, '').replace(/([<>])[&|]|&(?=>)/g, (_m, op: string | undefined) => `${op ?? ''} `);
}

/**
 * #943 r3 B2 — `guard posture` followed ANYWHERE later in the tool call by
 * `off`/`advisory` as a word. Statement splitting is not trusted for this:
 * `posture > >(true; cat) off` runs as `posture off`, but a splitter ends the
 * statement at the `;` inside the process substitution. So the word check
 * reads the whole rest of the command after the first `guard posture`
 * spelling — past `;`, `&&`, `||`, newlines, `)`, nested `>(…)`/`$(…)`, and
 * `#` comments (the command as written, before comment stripping) — once
 * backslash-newlines, quotes and backslashes are dropped. Whether that
 * spelling is an invocation at all is left to the argv walk, asked with an
 * `off` target placed right after each spelling. A later `echo off` or a
 * redirect target named `off` is held too: the accepted over-hold. A pure
 * print (`commandScanText` returns '' for it) runs nothing and is skipped.
 */
function guardPostureLoosenedAnywhere(command: string): boolean {
  if (!command || isPurePrint(command)) return false;
  const text = foldShellGlue(command);
  const spelling = new RegExp(`${GUARD_POSTURE_SPELLING.source}['"]*`, 'gi');
  const first = spelling.exec(text);
  if (first === null) return false;
  const rest = text.slice(first.index + first[0].length);
  if (!rest.replace(/['"\\]/g, '').split(/[\s<>()&|;]+/).some(w => /^(?:off|advisory)$/i.test(w))) return false;
  return guardDisableInvokedAsWritten(text.replace(spelling, m => `${m} off`), 0);
}

function guardDisableInvoked(text: string, depth = 0): boolean {
  if (guardDisableInvokedAsWritten(text, depth) || ownRemovalInvoked(text, depth)) return true;
  if (depth !== 0 || !/\\\r?\n|[<>][&|]|&>/.test(text)) return false;
  const glued = foldShellGlue(text);
  return glued !== text && guardDisableInvokedAsWritten(glued, depth);
}

function guardDisableInvokedAsWritten(text: string, depth: number): boolean {
  if (depth > MAX_INLINE_RECURSION + 2) return true;
  // Cheap reject: every claimed surface names the package or binary. The
  // wrapper-dense ReDoS corpus (`nice env nohup` x 1100) has neither, and
  // walking it as argv is O(statements x tokens) for no gain. $PM uninstall
  // of a non-literal package is #504-adjacent and already un-gated.
  // #922: `$X guard posture off` names neither, so its subcommand pair also
  // admits the walk (the $var command position is fail-closed below).
  // #922 r1: the walk below is linear in tokens (one command-position pass,
  // suffix flags instead of a rest-slice per token), so admitting it costs
  // the wrapper-dense corpus nothing; the quote-tolerant spelling keeps the
  // quoted variable-command form in.
  if (depth === 0 && !/shieldcortex/i.test(text) && !GUARD_POSTURE_SPELLING.test(text)) return false;
  if (depth < MAX_INLINE_RECURSION) {
    for (const body of collectExecutableBodies(text)) {
      if (body && guardDisableInvoked(body, depth + 1)) return true;
    }
  }
  for (const stmt of disposerStatements(text)) {
    const tokens = tokeniseStatement(stmt).map(tok => {
      if ((tok.startsWith('"') && tok.endsWith('"')) || (tok.startsWith("'") && tok.endsWith("'"))) return tok.slice(1, -1);
      return tok;
    });
    if (walkInlineShell(tokens, depth, guardDisableInvoked)) return true;
    // Suffix flags: disableFrom[k] / guardRefFrom[k] say whether tokens[k..]
    // carry a disable shape / a guard reference, so each command position
    // reads its `rest` in O(1) instead of rescanning it.
    const n = tokens.length;
    const disableFrom: boolean[] = new Array(n + 1).fill(false);
    const guardRefFrom: boolean[] = new Array(n + 1).fill(false);
    // Behind npx and node a version or the entry file names the program as well.
    const startedRefFrom: boolean[] = new Array(n + 1).fill(false);
    for (let k = n - 1; k >= 0; k--) {
      const a = tokens[k];
      disableFrom[k] = disableFrom[k + 1]
        || isGuardDisableFlag(a)
        || (/^iron-dome$/i.test(stripTokDecor(a)) && /^deactivate$/i.test(stripTokDecor(tokens[k + 1] ?? '')))
        || loosensGuardPostureAt(tokens, k);
      guardRefFrom[k] = guardRefFrom[k + 1] || GUARD_BIN.test(commandBaseName(a)) || a.startsWith('$') || a.includes('$(');
      startedRefFrom[k] = startedRefFrom[k + 1] || namesGuardProgram(a);
    }
    const atCommand = commandPositions(tokens);
    let removesGuard: ReturnType<typeof globalUninstallOfGuardFrom> | undefined;   // the table for this statement
    for (let i = 0; i < n; i++) {
      if (!atCommand[i]) continue;
      const base = commandBaseName(tokens[i]);
      if (/^eval$/i.test(base)) {
        if (guardDisableInvoked(tokens.slice(i + 1).join(' '), depth + 1)) return true;
        continue;
      }
      const restHasDisable = disableFrom[i + 1];
      const binIsGuard = isGuardProgramFile(tokens[i]);
      const wrapperThenGuard = (/^(?:npx|node|env)$/i.test(base) && guardRefFrom[i + 1])
        || (/^(?:npx|node)$/i.test(base) && startedRefFrom[i + 1]);
      if ((binIsGuard || wrapperThenGuard || tokens[i].startsWith('$')) && restHasDisable) return true;
      if (NPM_FAMILY.test(base) || /^(?:npx|corepack)$/i.test(base)) {
        if ((removesGuard ??= globalUninstallOfGuardFrom(tokens))(i + 1, base)) return true;
      } else if (tokens[i].startsWith('$') && (removesGuard ??= globalUninstallOfGuardFrom(tokens))(i + 1, 'npm')) {
        return true;
      }
    }
  }
  return false;
}

// ── #387: the SYSTEM installer family must fail closed like the npm one ──────
//
// #386 gave `install-package-global` an invocation disposer with an interpreter
// sink (os.system / subprocess / child_process) so a written script that RUNS a
// global install is still gated. `install-package` got the disposer but not the
// sink: it only matched installer+install INSIDE ONE set of parens, so
// `cmd = "apt-get install -y curl"` + `os.system(cmd)` — and every argv-list or
// os.popen spelling — dropped the signal at write time and re-opened the
// write-then-exec lane for apt/brew/gem/cargo/pip. Same shape as the npm side
// here, deliberately: one sink set (INTERPRETER_EXEC_SINK), one vocabulary
// window, no third installer family.

// apt/yum/brew/gem/cargo/pipx have no scoped form — sink + install verb is the
// whole test. Windowed to 80 chars so the verb belongs to THIS installer.
const SYSTEM_INSTALLER_WINDOW_RE = /\b(?:pipx|apt|apt-get|yum|dnf|brew|gem|cargo)\b[^;\n]{0,80}?\b(?:install|add)\b/i;
// pip is read separately because a pip install can be venv-scoped (#89 class 4).
// The capture keeps any path prefix on the pip binary (`.venv/bin/pip`) and the
// trailing window carries the scope flags, which sit AFTER the verb
// (`pip install --target ./vendor x`).
const PIP_INSTALL_WINDOW_RE = /(?:^|[^\w./-])((?:[^\s;\n"'`]+)\/)?pip\d?(?:\.\d+)?(?![\w./-])[^;\n]{0,80}?\binstall\b[^;\n]{0,80}/gi;
const PIP_WINDOW_SCOPE_FLAG_RE = /(?:^|[\s"'])(?:--target|-t|--prefix|--root|--python)(?:=|\s)/i;

/**
 * A pip install on this surface that mutates the HOST, not a venv.
 *
 * `hasUnscopedPipInstall` reads argv and stays authoritative whenever the
 * install IS a shell statement. When a sink hides the argv inside a STRING
 * (`os.system("pip install x")`) the tokeniser sees one opaque token, so the
 * SAME scope proofs are applied to the window instead: an explicit target
 * prefix, a venv-pathed pip binary, or a venv created in the same payload.
 * The #89 class 4 relief has to survive the write path —
 * `.venv/bin/pip install -r requirements.txt` is not a host mutation and must
 * not be re-gated just because the file also contains an exec sink.
 */
function pipInstallMutatesHost(text: string): boolean {
  if (hasUnscopedPipInstall(text)) return true;
  // The bounded window regex has a costly failed search on long lines full of
  // call punctuation. No window can match without the installer name.
  if (!/pip/i.test(text)) return false;
  const venvs = venvPrefixesCreatedIn(text);
  PIP_INSTALL_WINDOW_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PIP_INSTALL_WINDOW_RE.exec(text)) !== null) {
    if (PIP_WINDOW_SCOPE_FLAG_RE.test(m[0])) continue;                // --target/--prefix/--root/--python
    const prefix = (m[1] ?? '').replace(/\/$/, '').replace(/\/bin$/i, '');
    if (prefix) {
      if (VENV_DIR_MARKER.test(prefix)) continue;                     // …/my-venv/bin/pip
      if (venvs.some(v => v === prefix || prefix.endsWith(`/${v.replace(/^\.\//, '')}`) || v === `./${prefix}`)) continue;
    }
    return true;
  }
  return false;
}

/**
 * An interpreter sink on this surface that runs a non-npm install.
 *
 * Sink, installer vocabulary and install verb are read off the whole authored
 * surface, which covers the inline shape (`os.system("apt-get install -y
 * curl")`) AND the variable-indirection shape (`cmd = "apt-get install -y
 * curl"; os.system(cmd)`) with one test — the string and the sink that runs it
 * are authored together either way, at any distance, which is strictly more
 * than a proximity window would catch.
 *
 * #386 relief is intact: a payload with NO sink, that only stores/prints/echoes
 * the install string, never reaches the vocabulary test.
 */
function interpreterSinkRunsInstall(text: string): boolean {
  if (!INTERPRETER_EXEC_SINK.test(text)) return false;
  if (SYSTEM_INSTALLER_WINDOW_RE.test(text)) return true;
  return pipInstallMutatesHost(text);
}

/** True when the surface genuinely INVOKES a package install of any family. */
function packageInstallInvoked(text: string, depth = 0): boolean {
  return packageInstallGlobalInvoked(text, depth) || systemInstallInvoked(text, depth);
}

/**
 * The non-npm half — pip/pipx/apt/apt-get/yum/dnf/brew/gem/cargo. Split out of
 * `packageInstallInvoked` so the write-content proposer (#387) can ask about a
 * SYSTEM install without an npm-global invocation answering for it (that one
 * already proposes its own, louder signal).
 *
 * Same discipline as the global disposer: interpreter sink, then the bodies the
 * shell executes, then tokenised command-position statements; fail closed on
 * `eval` and on a `$`-hidden command word.
 */
function systemInstallInvoked(text: string, depth = 0): boolean {
  if (depth > MAX_INLINE_RECURSION + 2) return true;
  // pip is answered by its own argv walk, wherever it appears: it is the one
  // installer whose scope has to be read off argv (#89 class 4), and it is the
  // one the DANGEROUS table does not carry, so this is also what makes the
  // write path PROPOSE the installs the exec path proposes (#387).
  if (hasUnscopedPipInstall(text)) return true;
  if (interpreterSinkRunsInstall(text)) return true;
  if (depth < MAX_INLINE_RECURSION) {
    for (const body of collectExecutableBodies(text)) {
      if (body && systemInstallInvoked(body, depth + 1)) return true;
    }
  }
  for (const stmt of disposerStatements(text)) {
    if (!/\b(?:pip\d?|pipx|apt|apt-get|yum|dnf|brew|gem|cargo)\b/i.test(stmt)) continue;
    if (/\beval\b/.test(stmt)) return true;
    const tokens = tokeniseStatement(stmt).map(tok => {
      if ((tok.startsWith('"') && tok.endsWith('"')) || (tok.startsWith("'") && tok.endsWith("'"))) {
        return tok.slice(1, -1);
      }
      return tok;
    });
    // `bash -c '…'` / `sh -c '…'` inline programs, stepping over value-taking
    // options so the `-c` is still reached — the global disposer already walks
    // these and the system family was the only one that did not.
    if (depth < MAX_INLINE_RECURSION) {
      for (let i = 0; i < tokens.length; i++) {
        const b = commandBaseName(tokens[i]);
        if (!/^(?:bash|sh|zsh|ksh|dash|ash)$/.test(b)) continue;
        for (let j = i + 1; j < tokens.length; j++) {
          if (isInlineProgramFlag(b, tokens[j])) {
            if (systemInstallInvoked(tokens[j + 1] ?? '', depth + 1)) return true;
            break;
          }
          if (BASH_VALUE_OPTION.test(tokens[j])) { j++; continue; }
          if (!tokens[j].startsWith('-')) break;
        }
      }
    }
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].startsWith('$') && gitAtCommandPosition(tokens, i)) return true;
      const base = commandBaseName(tokens[i]);
      // pip/pip3 deliberately excluded here: `restHasInstall` cannot see a venv
      // or `--target` prefix, so confirming pip on the verb alone would re-gate
      // `.venv/bin/pip install -r requirements.txt`. `hasUnscopedPipInstall`
      // above owns it — argv-accurately, including a venv created earlier in
      // the same payload — and reaches inside `bash -c '…'` by recursion.
      if (!PACKAGE_INSTALLERS.test(base) || NPM_FAMILY.test(base) || PIP_TOKEN_RE.test(base)) continue;
      if (!gitAtCommandPosition(tokens, i)) continue;
      if (restHasInstall(tokens.slice(i + 1))) return true;
    }
  }
  return false;
}

function restHasInstall(rest: readonly string[]): boolean {
  return rest.some(a => /^(?:install|add)$/i.test(a));
}

// Short-flag classifiers for a `git branch` delete. A branch flag is a single
// dash cluster and git parses `-df`/`-fd` as delete+force together, so each
// tests for the presence of its letter anywhere in the cluster. Case-sensitive:
// `-D` (canonical force-delete) is distinct from `-d` (safe merged delete).
const GIT_BRANCH_CANON_DELETE = /^-[A-Za-z]*D[A-Za-z]*$/;   // -D, -vD — force-delete of an unmerged branch
const GIT_BRANCH_DELETE_FLAG = /^-[A-Za-z]*d[A-Za-z]*$/;    // -d, -df, -fd
const GIT_BRANCH_FORCE_FLAG = /^-[A-Za-z]*f[A-Za-z]*$/;     // -f, -df, -fd

/**
 * True when a statement genuinely performs a DESTRUCTIVE git delete:
 *   - `git branch` force-delete of an unmerged branch — `-D`, or a delete flag
 *     (`-d`/`--delete`) paired with a force flag (`-f`/`--force`), separated or
 *     clustered (`-df`/`-fd`). A bare `-d`/`--delete` (no force) deletes only a
 *     MERGED branch — git refuses it otherwise — so it is NOT confirmed here.
 *   - `git push` remote-branch delete — `--delete`, `-d` or `--prune`, in full,
 *     abbreviated or grouped, or a `:`-prefixed (empty-source) refspec (`git
 *     push origin :main`), typed or as a push setting (see git-push-settings.ts).
 *
 * The disposer for `git-delete-branch`, same shape and reasoning as
 * gitForcePushInvoked (#195): the regex proposes on vocabulary, this confirms an
 * INVOCATION. Tokenised, so a quoted `-m "git branch --delete --force"` message
 * is ONE token that is never the branch subcommand (kills the prose FP); quote
 * stripping means `git branch "-d" "-f"` reads as the flags git actually sees
 * (kills the quoting evasion). Command-position anchored, recurses into
 * `bash -c '…'`, fails closed on `eval`/`$`.
 */
function gitDeleteBranchInvoked(text: string, depth = 0): boolean {
  return gitSignalInvoked(text, 'git-delete-branch', typedBranchDelete, depth);
}

/** A branch delete with force, or a push with `--delete` or a `:` refspec typed in it. */
function typedBranchDelete(sub: string, args: readonly string[]): boolean {
  if (sub === 'branch') {
    const hasCanon = args.some(a => GIT_BRANCH_CANON_DELETE.test(a));
    const hasDelete = args.some(a => a === '--delete' || GIT_BRANCH_DELETE_FLAG.test(a));
    const hasForce = args.some(a => a === '--force' || GIT_BRANCH_FORCE_FLAG.test(a));
    return hasCanon || (hasDelete && hasForce);
  }
  if (sub === 'push') {
    return args.some(a => a === '--delete' || (a.startsWith(':') && a.length > 1));
  }
  return false;
}

/**
 * What raised a git signal in a call: words typed in a push or a branch
 * delete, an option or a setting of a push (`-c` in front of it), text the
 * walker can't read, or a written push setting. Of several, the one that comes
 * first in this order counts, wherever it stands in the call.
 */
export type GitSignalSource = 'typed' | 'push' | 'unread' | 'setting';
const GIT_SIGNAL_SOURCES: readonly GitSignalSource[] = ['typed', 'push', 'unread', 'setting'];

/** Filled while `judgeWithGitSources` runs, null at any other time. The verdict never reads it. */
let gitSources: { found: Record<GitPushSignal, Set<GitSignalSource>>; effects: Set<GitPushEffect | undefined> } | null = null;

/** Note what raises `signal` in a text its disposer is asked about. It decides nothing. */
function noteGitSources(text: string, signal: GitPushSignal): void {
  if (!gitSources) return;
  const found = gitSources.found[signal];
  const effects = gitSources.effects;
  let typed = false;
  gitInvocationDisposer(text, (sub, args, words) => {
    typed ||= signal === 'git-force-push' ? typedForcePush(sub, args) : typedBranchDelete(sub, args);
    for (const s of gitPushSettings(words)) {
      if (s.written) effects.add(s.effect);
      if (s.signal === signal) found.add(s.written ? 'setting' : 'push');
    }
    return false;
  }, 0, (why) => {
    found.add('unread');
    if (why !== 'words') typed = true;   // what hides a setting here hides a typed word as well
    return false;
  });
  if (typed && (new RegExp(TYPED_GIT_PROPOSAL[signal], 'i').test(text) || (signal === 'git-delete-branch' && HIDDEN_GIT_VERB_RE.test(text)))) found.add('typed');
}

/**
 * The verdict on a call, with what raised its git signals and the effect of
 * the push settings it writes. For the approval card. A signal that has no
 * source came from text that isn't in the call, such as a script it runs.
 */
export function judgeWithGitSources(toolName: string, args: Record<string, unknown>): {
  verdict: ToolGuardVerdict;
  sources: Partial<Record<GitPushSignal, GitSignalSource>>;
  effect: GitPushEffect | undefined;
} {
  const outer = gitSources;
  const mine = { found: { 'git-force-push': new Set<GitSignalSource>(), 'git-delete-branch': new Set<GitSignalSource>() }, effects: new Set<GitPushEffect | undefined>() };
  gitSources = mine;
  try {
    const verdict = evaluateToolCall(toolName, args);
    const first = (signal: GitPushSignal) => GIT_SIGNAL_SOURCES.find(s => mine.found[signal].has(s));
    return { verdict, sources: { 'git-force-push': first('git-force-push'), 'git-delete-branch': first('git-delete-branch') }, effect: jointEffect(mine.effects) };
  } finally {
    gitSources = outer;
  }
}

// ── Read-only firewall inspection (issue #193) ───────────────────────────────
//
// `modify-network-firewall` matched the TOOL and never the verb, so `ufw status`,
// `iptables -L`, `firewall-cmd --state` and `netplan get` gated exactly as hard
// as `ufw disable` and `iptables -F`. Reading the firewall's state is what a
// security-monitoring script does sixteen times before breakfast; it changes
// nothing. Hit live on Friday-Mac, where a read-only `--getglobalstate` sweep
// tripped a *modify* rule.
//
// Fail-closed by construction: this returns true only when EVERY firewall
// invocation on the surface is one it positively recognises as read-only. An
// unknown tool, an unparsed shape, a flag not on the list, or no recognised
// invocation at all (the token was in folded source, or behind an expansion)
// all keep the gate.
const FIREWALL_TOOL_RE = /^(?:ip6?tables(?:-(?:save|restore|nft|legacy))?|ufw|nft|netplan|firewall-cmd)$/i;

/** Per tool: does this argv read state without changing it? */
function firewallArgvIsReadOnly(tool: string, args: readonly string[]): boolean {
  const rest = args.filter(a => a !== '');
  switch (tool.toLowerCase()) {
    case 'ufw':
      // `ufw status [verbose|numbered]`, `ufw show …`, `ufw version`.
      return /^(?:status|show|version|--version)$/i.test(rest[0] ?? '');
    case 'nft':
      // `nft list …` / `nft describe …`. Everything else (add/flush/delete) writes.
      return /^(?:list|describe|-v|--version|-h|--help)$/i.test(rest[0] ?? '');
    case 'netplan':
      return /^(?:get|status|info|--version)$/i.test(rest[0] ?? '');
    case 'firewall-cmd':
      // Query flags only. `--permanent`/`--zone=` are modifiers that change
      // nothing on their own, so they are permitted alongside a query — but a
      // single unrecognised flag keeps the gate.
      return rest.length > 0 && rest.every(a =>
        /^--(?:state|list-\S*|get-\S*|query-\S*|info-\S*|permanent|zone=\S*|policy=\S*|version|help)$/i.test(a));
    default: {
      // iptables family. Every flag must be an inspection or a selector; any
      // chain-editing flag (-A -D -I -R -F -X -N -P -Z -E) keeps the gate.
      // `-Z` zeroes counters — a write, however small — so it is NOT here.
      if (rest.length === 0) return false;                    // bare `iptables` prints usage, but do not guess
      let sawList = false;
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (!a.startsWith('-')) continue;                     // table / chain name
        if (/^(?:-L|--list|-S|--list-rules)$/i.test(a)) { sawList = true; continue; }
        if (/^(?:-n|--numeric|-v|--verbose|-x|--exact|--line-numbers|-w|--wait)$/.test(a)) continue;
        if (/^(?:-t|--table)$/i.test(a)) { i++; continue; }   // takes a value
        if (/^-[LSnvx]+$/.test(a)) { sawList = /[LS]/.test(a); continue; }   // clustered short flags
        return false;                                         // anything else writes
      }
      return sawList;
    }
  }
}

/** True when every firewall invocation on the surface only READS state. */
function firewallCallsAreReadOnly(text: string): boolean {
  return firewallCallsIn(plainArgvs(text)) === 'read';
}

/** What the firewall calls among `statements` do: `write` as soon as one may. */
function firewallCallsIn(statements: Iterable<readonly string[]>): 'none' | 'read' | 'write' {
  let seen = false;
  for (const tokens of statements) {
    if (tokens.length === 0) continue;
    const i = commandWordIndex(tokens);
    if (i >= tokens.length) continue;
    const base = commandBaseName(tokens[i]);
    if (!FIREWALL_TOOL_RE.test(base)) {
      // The tool named anywhere OTHER than command position — an argument, a
      // quoted string, a path — is not an invocation this predicate can vouch
      // for. If it is the only occurrence, `seen` stays false and the gate holds.
      continue;
    }
    seen = true;
    if (!firewallArgvIsReadOnly(base, tokens.slice(i + 1))) return 'write';
  }
  return seen ? 'read' : 'none';
}

function hasUnscopedPipInstall(text: string): boolean {
  return namesPipInstall(text) && installsWithPip(plainArgvs(text), venvPrefixesCreatedIn(text));
}

function namesPipInstall(text: string): boolean {
  return /\bpip\d?\b/i.test(text) && /\binstall\b/i.test(text);
}

/** Whether one of `statements` is a pip install outside the given venvs. */
function installsWithPip(statements: Iterable<readonly string[]>, venvs: readonly string[]): boolean {
  for (const tokens of statements) {
    const start = commandWordIndex(tokens);
    if (start >= tokens.length) continue;
    // `pip install …` or `uv pip install …`.
    let pipAt = start;
    if (/^uvx?$/i.test(commandBaseName(tokens[start])) && tokens[start + 1] === 'pip') pipAt = start + 1;
    const pipMatch = PIP_TOKEN_RE.exec(tokens[pipAt]);
    if (!pipMatch) continue;
    const rest = tokens.slice(pipAt + 1);
    if (!rest.some(t => t === 'install')) continue;
    if (rest.some(t => PIP_SCOPE_FLAG_RE.test(t))) continue;          // explicit target prefix
    const dir = pipMatch[1];                                          // '' for a bare `pip`
    if (dir) {
      const prefix = dir.replace(/\/bin$/i, '');
      if (VENV_DIR_MARKER.test(prefix)) continue;                     // …/my-venv/bin/pip
      if (venvs.some(v => v === prefix || prefix.endsWith(`/${v.replace(/^\.\//, '')}`) || v === `./${prefix}`)) continue;
    }
    return true;
  }
  return false;
}


// ── Container-confined host mutation (issue #128) ──────────────────────────
//
// A package install inside a throwaway container is not host mutation: the
// layer is discarded when the container exits. Blocked live while setting up a
// clean-box install test for our own product — the workflow the rule exists to
// permit, gated by the rule meant to catch host changes.
//
// The downgrade is an ALLOWLIST OF PROOFS, never a denylist of dangers, because
// a container is only a boundary while it is sealed. Any of the following means
// it is not, and the gate stays exactly as it was:
//   --privileged / --cap-add           → host capabilities
//   -v /:… or /etc, /usr, /var, /boot  → the host filesystem is inside
//   --pid/--net/--ipc/--uts=host       → a host namespace is shared
//   chroot / nsenter / mount in the
//     inner command                    → an explicit escape to the host
//   --user root with a host mount      → covered by the mount rule above
// An unrecognised shape is never downgraded.
const CONTAINER_RUN_RE = /\b(?:docker|podman|nerdctl)\s+(?:compose\s+)?run\b/i;
const CONTAINER_ESCAPE_RE = new RegExp([
  '--privileged',
  '--cap-add',
  '--pid\\s*=\\s*host', '--net(?:work)?\\s*=\\s*host', '--ipc\\s*=\\s*host', '--uts\\s*=\\s*host',
  '--userns\\s*=\\s*host',
  // A host bind-mount: -v/--volume/--mount whose SOURCE is the host root or a
  // system directory. A project-relative or $PWD mount is not an escape.
  '(?:^|\\s)(?:-v|--volume)\\s*=?\\s*["\']?/(?:\\s|:|["\']|$)',
  '(?:^|\\s)(?:-v|--volume)\\s*=?\\s*["\']?/(?:etc|usr|bin|sbin|boot|var|lib|root|home|dev|proc|sys)\\b',
  '--mount[^\\s]*\\bsource=/(?:etc|usr|bin|sbin|boot|var|lib|root|home|dev|proc|sys)?\\b',
  // An explicit break-out in the inner command.
  '\\bchroot\\b', '\\bnsenter\\b', '(?<![-\\w])mount\\b',
].join('|'), 'i');

/**
 * True when EVERY statement that carries an install verb is inside a container
 * run that shows no escape marker. One un-contained install anywhere keeps the
 * gate for the whole call — a container run in statement 1 must never launder a
 * host install in statement 2.
 */
/**
 * Every `rm` target in this text is a WORKSPACE-CONFINED path (#170).
 *
 * Danger in a delete is a property of the TARGET, not the verb. `rm -rf /`
 * ends a machine; `rm -rf .next` is the first line of every JavaScript build
 * on earth. Until now `recursive-force-delete` fired on the flags alone, so
 * the guard hard-blocked `cd dashboard && rm -rf .next && npm run build` at
 * the catastrophic tier — no prompt, no appeal. Measured over 2,420 real tool
 * calls (30 Jul – 2 Aug), deletes of build artefacts and scratch directories
 * were the single largest source of denied honest work.
 *
 * That matters more than the inconvenience: an agent taught that denials are
 * noise starts routing around them, and this codebase has already caught one
 * of its own cron workers reaching for the disable switch. Precision IS the
 * security property.
 *
 * Confined means, for EVERY target on the line:
 *   - a relative path that cannot climb out (no leading `/` or `~`, no `..`), or
 *   - a path under a temp root the agent owns.
 * Anything absolute, home-rooted, glob-rooted, or variable-expanded is NOT
 * confined — a `$VAR` could be `/`, and this must never gamble on that.
 *
 * `delete-root-or-home` is a separate, target-aware rule and is deliberately
 * untouched: `rm -rf /`, `~`, `$HOME`, `/etc` all still hard-block through it.
 * This exemption only removes the verb-only signal, never the target one.
 */
// Command position for `rm` is not only "after a statement separator": a
// subshell, a brace group and a command substitution all open one too. The
// original class stopped at `;&|`, so `rm -rf dist && out=$(rm -rf /etc/foo)`
// parsed as ONE confined statement and the substitution's target was never
// examined — a confined delete laundered an unconfined one on the same line
// (measured, #196). Openers are separators for the arg span as well, so the
// substitution's arguments end at its `)` rather than swallowing the rest.
const RM_STATEMENT_RE = /(^|[;&|(){}`\n]|\$\()\s*(?:sudo\s+)?rm\b([^;&|(){}`\n]*)/gi;
// Every occurrence of `rm` as a bare word — the accounting baseline for the
// check below. The lookarounds exclude `rm` inside a path or an identifier
// (`build/rm-cache`, `src/rm/x`), which is not a delete verb at all and must
// not cost the exemption.
const RM_WORD_RE = /(?<![\w./-])rm(?![\w./-])/gi;
/** Beyond this many standalone delete statements the line is not analysable. */
const RM_STATEMENT_SCAN_LIMIT = 64;

type ConfinedCwd =
  | { kind: 'workspace'; rel: string }
  | { kind: 'abs'; path: string }
  | { kind: 'uncertain' };

function joinPathParts(base: string, child: string): string {
  const left = base.replace(/\/+$/, '');
  const right = child.replace(/^\/+/, '');
  if (!left) return `/${right}`;
  if (!right) return left;
  return `${left}/${right}`;
}

/** Darwin /private/tmp is /tmp; /private/var/tmp is /var/tmp. */
function normalizeDarwinTempAliases(p: string): string {
  return p
    .replace(/^\/private\/tmp(?=\/|$)/i, '/tmp')
    .replace(/^\/private\/var\/tmp(?=\/|$)/i, '/var/tmp')
    .replace(/^\/private\/var\/folders(?=\/|$)/i, '/var/folders')
    .replace(/\/{2,}/g, '/');
}

/**
 * Lexical canonical form: `.` segments and duplicate slashes collapsed, no
 * trailing slash, Darwin temp aliases applied. One path has one spelling here,
 * so `./x`, `x`, `x/` and `/tmp/./x` vs `/tmp/x` stop being different strings.
 *
 * `..` is deliberately NOT resolved: a parent segment only means what the
 * filesystem says it means once a symlink is in the path. Callers treat a
 * token containing one as unreadable rather than pretending this walk read it.
 */
function canonicalisePathLexically(p: string): string {
  const absolute = p.startsWith('/');
  const body = p.split('/').filter(seg => seg !== '' && seg !== '.').join('/');
  return normalizeDarwinTempAliases(absolute ? `/${body}` : body);
}

/** A confined temp child, never the temp root itself. */
function isConfinedAbsolute(p: string): boolean {
  const n = normalizeDarwinTempAliases(p).replace(/\/+$/, '');
  const lower = n.toLowerCase();
  return ['/tmp/', '/var/tmp/', '/var/folders/'].some(prefix => lower.startsWith(prefix));
}

/**
 * Resolve existing components (so a symlink parent is followed) and append
 * any missing tail lexically. Returns null on ELOOP / EACCES / special files.
 */
function resolveExistingPrefix(p: string): string | null {
  const trimmed = p.length > 1 ? p.replace(/\/+$/, '') : p;
  const parts = trimmed.split('/').filter(Boolean);
  let current = '';
  for (let i = 0; i < parts.length; i++) {
    const next = `${current}/${parts[i]}`;
    try {
      const st = lstatSync(next);
      if (st.isSymbolicLink()) {
        try { current = realpathSync(next); }
        catch { return null; }
        continue;
      }
      if (!st.isDirectory() && !st.isFile()) return null;
      try { current = realpathSync(next); }
      catch { current = next; }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === 'ENOENT') {
        const rest = parts.slice(i).join('/');
        return current ? `${current}/${rest}` : `/${rest}`;
      }
      return null;
    }
  }
  return current || trimmed;
}

function parseCdDest(stmt: string): string | 'bad' {
  const m = stmt.match(/^\s*cd\b(.*)$/i);
  if (!m) return 'bad';
  const rest = (m[1] ?? '').trim();
  if (!rest) return 'bad';
  const positional = rest.split(/\s+/)
    .map(t => t.replace(/^[\"']|[\"']$/g, ''))
    .filter(t => t && !t.startsWith('-'));
  if (positional.length !== 1) return 'bad';
  const dest = positional[0]!;
  if (dest === '-' || /[$`*?~]/.test(dest) || dest.includes('..')) return 'bad';
  return dest;
}

function applyCdDest(cwd: ConfinedCwd, dest: string): ConfinedCwd {
  if (cwd.kind === 'uncertain') return cwd;
  if (dest.startsWith('/')) return { kind: 'abs', path: dest };
  if (cwd.kind === 'abs') return { kind: 'abs', path: joinPathParts(cwd.path, dest) };
  return { kind: 'workspace', rel: cwd.rel ? joinPathParts(cwd.rel, dest) : dest };
}

/**
 * A statement stripped of the shell furniture that hides a `cd` from a
 * leading-anchor test: the grouping characters a subshell / brace group leaves
 * on the ends (`(cd /`, `{ cd /`) and the two wrappers that still leave `cd`
 * the real command (`builtin cd /`, `command cd /`).
 *
 * Measured on the #339 build: every one of those spellings walked straight past
 * `^cd\b`, so a root-level relative delete kept the workspace cwd and the
 * exemption ALLOWED it — the fail-open direction, one wrapper away from the
 * case #339 had just closed.
 */
function unwrapCdStatement(stmt: string): string {
  let s = stmt.replace(/^[\s(){}]+/, '').replace(/[\s(){}]+$/, '');
  for (let prev = ''; s !== prev; ) {
    prev = s;
    s = s.replace(/^(?:builtin|command)\s+/i, '');
  }
  return s;
}

function isInlineShellStatement(s: string): boolean {
  return /^(?:(?:builtin|command|env|nohup|exec)\s+)*(?:bash|sh|zsh|ksh|dash|ash)\b/i.test(s);
}

/**
 * Nested surfaces a relative delete can hide in: unquoted `(…)` / `$(…)` /
 * backticks, plus `bash -c '…'` (and friends). Missing `-c` program text is
 * unreadable — fail closed. Depth is owned by the caller.
 */
function nestedDeleteSurfaces(text: string): { bodies: string[]; unreadable: boolean } {
  const bodies = collectExecutableBodies(text);
  let unreadable = false;
  for (const stmt of disposerStatements(text)) {
    const tokens = tokeniseStatement(stmt);
    for (let i = 0; i < tokens.length; i++) {
      const base = commandBaseName(tokens[i]!);
      if (!/^(?:bash|sh|zsh|ksh|dash|ash)$/.test(base)) continue;
      for (let j = i + 1; j < tokens.length; j++) {
        if (isInlineProgramFlag(base, tokens[j]!)) {
          const prog = tokens[j + 1];
          if (!prog) unreadable = true;
          else bodies.push(prog);
          break;
        }
        if (BASH_VALUE_OPTION.test(tokens[j]!)) { j++; continue; }
        if (!tokens[j]!.startsWith('-')) break;
      }
    }
  }
  return { bodies, unreadable };
}

// A `cd` / `pushd` / `popd` ANYWHERE in a statement the cd parser could not
// read as a clean destination (`eval "cd /"`, `foo=$(cd /)`, a shell whose
// program is quoted). The directory may have moved and this walk cannot say
// where, so the only honest answer is "uncertain" — which costs the exemption
// rather than betting the cwd is still the workspace. Hyphen excluded from the
// boundary so a hyphenated identifier (`docker-cd-helper`) is not a cd (#188).
const CD_WORD_RE = /(?<![\w-])(?:cd|pushd|popd)(?![\w-])/i;

/** Cwd in effect just before `end`, walking cd / pushd and failing closed on ||. */
function cwdBefore(text: string, end: number): ConfinedCwd {
  const slice = text.slice(0, end);
  let cwd: ConfinedCwd = { kind: 'workspace', rel: '' };
  let quote: string | null = null;
  let stmt = '';
  const flush = (sep: string): void => {
    const s = unwrapCdStatement(stmt);
    stmt = '';
    if (!s) return;
    if (/^pushd\b|^popd\b/i.test(s)) {
      cwd = { kind: 'uncertain' };
    } else if (/^cd\b/i.test(s)) {
      const dest = parseCdDest(s);
      cwd = dest === 'bad' ? { kind: 'uncertain' } : applyCdDest(cwd, dest);
    } else if (CD_WORD_RE.test(s) && !isInlineShellStatement(s)) {
      cwd = { kind: 'uncertain' };
    }
    if (sep === '||' || sep === '|') cwd = { kind: 'uncertain' };
  };
  for (let i = 0; i < slice.length; i++) {
    const c = slice[i]!;
    if (c === '\\' && quote !== "'" && i + 1 < slice.length) {
      stmt += c + slice[++i];
      continue;
    }
    if (quote) {
      stmt += c;
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") { quote = c; stmt += c; continue; }
    if (c === ';' || c === '&' || c === '|' || c === '\n' || c === '\r') {
      let sep = c;
      if ((c === '&' || c === '|') && slice[i + 1] === c) { sep = c + c; i++; }
      flush(sep);
      continue;
    }
    stmt += c;
  }
  // The leftover statement, with no separator of its own. `rm` is at command
  // position after openers cwdBefore does not split on (`` ` ``, `$(`, `(`), so
  // dropping the tail dropped the `cd` in ``cd / `rm -rf x` `` entirely.
  flush('');
  return cwd;
}

function effectiveDeleteTarget(tok: string, cwd: ConfinedCwd): string | 'uncertain' {
  if (tok.startsWith('/')) return tok;
  if (cwd.kind === 'uncertain') return 'uncertain';
  if (cwd.kind === 'abs') return joinPathParts(cwd.path, tok);
  return cwd.rel ? joinPathParts(cwd.rel, tok) : tok;
}

/**
 * Same-line ln -s / cp -s destinations. Unreadable dest taints the whole line.
 *
 * The mint is identified by ARGV, not by the statement's leading literal: the
 * command word is located with the shared `commandWordIndex` walk, so a
 * path-qualified (`/bin/ln`) or wrapper-fronted (`command ln`, `env FOO=1 ln`,
 * `exec ln`) mint taints exactly like a bare `ln`. Matching the first word made
 * one wrapper word enough to carry a mint straight past this rule (#339) — the
 * same lesson as #188/#193, so it uses the same tokenising machinery rather
 * than a longer list of spellings. `command -v ln` resolves to `ln` but carries
 * no `-s`, so a lookup is still not a mint.
 *
 * The destination is READ OFF THE ARGV, not off the last positional: `ln -s -t
 * DIR SRC` puts the link at `DIR/SRC`, and `-t`'s value is not an operand at
 * all, so the last-positional rule recorded the SOURCE as the destination and
 * left the real link untainted. It is then placed against the cwd in effect at
 * the mint STATEMENT (the same `cwdBefore` walk the deletes use), because
 * `cd /tmp && ln -s … ./x` and `ln -s … /tmp/x` mint the same link. An option
 * shape this walk cannot place is not a proof of anything: fail closed (#339,
 * Athena review).
 */
// The ln / cp option surface, split by whether an option eats the argv word
// after it. Everything outside these tables is a shape this walk cannot place,
// and an unplaced option is what turns a source into a "destination" — so the
// parse fails closed rather than guessing. Long options carrying an OPTIONAL
// value (`--backup`, `--preserve`, `--reflink`, `--update`, `--context`) only
// ever take it as `--name=VALUE`, so they belong with the no-arg forms.
const MINT_LONG_NO_ARG = new Set([
  'symbolic', 'symbolic-link', 'force', 'interactive', 'logical', 'physical',
  'dereference', 'no-dereference', 'no-target-directory', 'relative', 'verbose',
  'directory', 'archive', 'attributes-only', 'copy-contents', 'link', 'no-clobber',
  'parents', 'recursive', 'remove-destination', 'strip-trailing-slashes',
  'one-file-system', 'backup', 'preserve', 'no-preserve', 'reflink', 'sparse',
  'update', 'context', 'help', 'version',
]);
/** Long options whose value is the next argv word when written without `=`. */
const MINT_LONG_ARG = new Set(['target-directory', 'suffix']);
/** Short option letters that take no value, so they bundle in any order. */
const MINT_SHORT_NO_ARG = 'abcdfFhHiLlnpPrRsTuvwxXZ';
/** Short letters whose value is the rest of the bundle, else the next word. */
const MINT_SHORT_ARG = 'tS';

type MintArgv = { targetDir: string | null; positional: string[] };

/**
 * getopt for the mint verbs: operands separated from options, `-t` / `-S`
 * values consumed rather than mistaken for operands. Returns 'unreadable' for
 * every shape it cannot prove — an unknown option (which may or may not eat
 * the next word), a value flag with nothing after it, a second `-t`.
 */
function parseMintArgv(args: readonly string[]): MintArgv | 'unreadable' {
  const positional: string[] = [];
  let targetDir: string | null = null;
  let optionsEnded = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (optionsEnded || arg === '-' || !arg.startsWith('-')) { positional.push(arg); continue; }
    if (arg === '--') { optionsEnded = true; continue; }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const name = (eq < 0 ? arg.slice(2) : arg.slice(2, eq)).toLowerCase();
      if (MINT_LONG_ARG.has(name)) {
        const value = eq < 0 ? args[++i] : arg.slice(eq + 1);
        if (value === undefined) return 'unreadable';
        if (name === 'target-directory') {
          if (targetDir !== null) return 'unreadable';
          targetDir = value;
        }
        continue;
      }
      if (!MINT_LONG_NO_ARG.has(name)) return 'unreadable';
      continue;
    }
    for (let k = 1; k < arg.length; k++) {
      const letter = arg[k]!;
      if (MINT_SHORT_ARG.includes(letter)) {
        const value = k + 1 < arg.length ? arg.slice(k + 1) : args[++i];
        if (value === undefined) return 'unreadable';
        if (letter === 't') {
          if (targetDir !== null) return 'unreadable';
          targetDir = value;
        }
        break;
      }
      if (!MINT_SHORT_NO_ARG.includes(letter)) return 'unreadable';
    }
  }
  return { targetDir, positional };
}

/** The paths a parsed mint creates, as written — 'unreadable' if it cannot say. */
function mintDestSpellings(argv: MintArgv): string[] | 'unreadable' {
  const { targetDir, positional } = argv;
  if (positional.length === 0) return 'unreadable';
  // Two or more operands and no `-t`: the last one names the link. When it is
  // an existing DIRECTORY the link lands underneath it instead, which the
  // prefix test in `mintTaintsTarget` already covers — so the operand as
  // written is the safe over-approximation, and no stat is needed.
  if (targetDir === null && positional.length >= 2) {
    return [positional[positional.length - 1]!];
  }
  // `-t DIR SRC…`, and the one-operand form whose DIR is the cwd: every source
  // is linked as DIR/basename(SRC).
  const dir = targetDir ?? '.';
  const out: string[] = [];
  for (const source of positional) {
    const name = commandBaseName(source.replace(/\/+$/, ''));
    if (!name || name === '.' || /[$`*?~]/.test(name)) return 'unreadable';
    out.push(joinPathParts(dir, name));
  }
  return out;
}

/**
 * A mint destination in the frame the delete targets are judged in: absolute
 * where it can be, workspace-relative while the cwd walk is still in the
 * workspace, 'uncertain' where it cannot be placed at all. A relative dest
 * under a cwd this walk lost is NOT assumed to be in the workspace.
 */
function resolveMintDest(dest: string, cwd: ConfinedCwd): string | 'uncertain' {
  if (!dest || /[$`*?~]/.test(dest) || dest.includes('..')) return 'uncertain';
  const lexical = canonicalisePathLexically(dest);
  if (!lexical) return 'uncertain';
  if (lexical.startsWith('/')) return lexical;
  if (cwd.kind === 'uncertain') return 'uncertain';
  if (cwd.kind === 'abs') return canonicalisePathLexically(joinPathParts(cwd.path, lexical));
  return canonicalisePathLexically(cwd.rel ? joinPathParts(cwd.rel, lexical) : lexical);
}

function symlinkMintTaint(text: string): { all: boolean; dests: string[] } {
  const dests: string[] = [];
  let all = false;
  for (const stmt of quoteAwareStatementSpans(text)) {
    const tokens = tokeniseStatement(stmt.text);
    const cmd = commandWordIndex(tokens);
    const base = commandBaseName(tokens[cmd] ?? '').toLowerCase();
    if (base !== 'ln' && base !== 'cp') continue;
    const args = tokens.slice(cmd + 1);
    // Superset test, deliberately loose: it decides only whether this
    // invocation is a mint AT ALL, so a `cp` with no `-s` never pays for the
    // strict parse below. `--symbolic-link` is cp's spelling of `--symbolic`.
    const symbolic = args.some(a => a.startsWith('--')
      ? /^--symbolic(?:-link)?$/.test(a)
      : a.startsWith('-') && a.includes('s'));
    if (!symbolic) continue;
    const argv = parseMintArgv(args);
    if (argv === 'unreadable') { all = true; continue; }
    const spellings = mintDestSpellings(argv);
    if (spellings === 'unreadable') { all = true; continue; }
    const cwd = cwdBefore(text, stmt.index);
    for (const spelled of spellings) {
      const resolved = resolveMintDest(spelled, cwd);
      if (resolved === 'uncertain') { all = true; continue; }
      dests.push(resolved);
    }
  }
  return { all, dests };
}

/**
 * Does a delete of `target` reach through the minted `dest`?
 *
 * Both sides are canonicalised first. Comparing the spellings as WRITTEN meant
 * a mint could be renamed out of its own taint by a dot segment — `./x` did
 * not taint `x/child`, `/tmp/./x` did not taint `/tmp/x/child` — while naming
 * the very same link (#339, Athena review).
 */
function mintTaintsTarget(target: string, dest: string): boolean {
  const a = canonicalisePathLexically(target);
  const b = canonicalisePathLexically(dest);
  if (!a || !b) return false;
  return a === b || a.startsWith(b.endsWith('/') ? b : `${b}/`);
}

/** At least one statement on the line begins with a standalone delete verb. */
function hasStandaloneRmStatement(text: string): boolean {
  RM_STATEMENT_RE.lastIndex = 0;
  return RM_STATEMENT_RE.test(text);
}

function deleteTargetsAreWorkspaceConfined(text: string, depth = 0): boolean {
  const nested = nestedDeleteSurfaces(text);
  if (nested.unreadable) return false;
  for (const body of nested.bodies) {
    if (!hasStandaloneRmStatement(body)) continue;
    // Budget exhausted. The `bash -c` statement holding this body is exempt
    // from the cd-uncertainty rule (`isInlineShellStatement`) precisely BECAUSE
    // the recursion reads the body — so abandoning the recursion here handed
    // that exemption to a delete nobody analysed, and a third nested `bash -c`
    // could hide `cd /` plus a relative recursive delete (#339). A delete this
    // walk cannot reach is not a proof of confinement: fail closed.
    if (depth >= MAX_INLINE_RECURSION) return false;
    if (!deleteTargetsAreWorkspaceConfined(body, depth + 1)) return false;
  }
  const mint = symlinkMintTaint(text);
  if (mint.all) return false;
  RM_STATEMENT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let sawTarget = false;
  let statements = 0;
  while ((m = RM_STATEMENT_RE.exec(text)) !== null) {
    if (++statements > RM_STATEMENT_SCAN_LIMIT) return false;
    const cwd = cwdBefore(text, m.index);
    const args = m[2] ?? '';
    for (const raw of args.split(/\s+/)) {
      const tok = raw.trim().replace(/^["']|["']$/g, '');
      if (!tok || tok.startsWith('-')) continue;
      sawTarget = true;
      if (/[$`*?~]/.test(tok)) return false;
      if (tok.includes('..')) return false;
      if (/^\.[.\/]*$/.test(tok)) return false;
      const effective = effectiveDeleteTarget(tok, cwd);
      if (effective === 'uncertain') return false;
      if (mint.dests.some(d => mintTaintsTarget(effective, d) || mintTaintsTarget(tok, d))) {
        return false;
      }
      if (!effective.startsWith('/')) continue;
      const resolved = resolveExistingPrefix(effective);
      if (resolved === null) return false;
      if (!isConfinedAbsolute(resolved)) return false;
    }
  }
  if (!sawTarget) return false;
  RM_WORD_RE.lastIndex = 0;
  const occurrences = (text.match(RM_WORD_RE) ?? []).length;
  return occurrences === statements;
}

function installsAreContainerConfined(text: string): boolean {
  if (!CONTAINER_RUN_RE.test(text)) return false;
  if (CONTAINER_ESCAPE_RE.test(text)) return false;
  let sawInstall = false;
  for (const segment of quoteAwareStatements(text)) {
    if (!SYSTEM_INSTALL_RE.test(segment)) continue;
    sawInstall = true;
    // The install must sit on the SAME containerised command line, not merely
    // nearby: a quoted mention of a container run in one segment must never
    // launder a bare host install in the next.
    if (!CONTAINER_RUN_RE.test(segment)) return false;
  }
  return sawInstall;
}

/**
 * Split on shell separators that are OUTSIDE quotes.
 *
 * The shared `splitCommandStatements` deliberately splits on every separator
 * regardless of quoting — the fail-safe choice for rules that must not be
 * evaded by quoting. The question here is the opposite one ("is this install
 * part of the container's own command line?"), and for that a separator inside
 * the container runner's quoted program belongs to the CONTAINER, not the host.
 * Kept local so the fail-safe splitter stays exactly as it is.
 */
function quoteAwareStatements(text: string): string[] {
  return quoteAwareStatementSpans(text).map(s => s.text);
}

/**
 * The same split, keeping each statement's OFFSET in the original text. The
 * mint rule needs it: "which directory was this `ln` run from" is a question
 * about the statement's position, and `cwdBefore` answers it by walking the
 * prefix (#339).
 */
function quoteAwareStatementSpans(text: string): Array<{ text: string; index: number }> {
  const out: Array<{ text: string; index: number }> = [];
  let cur = '';
  let start = 0;
  let quote: string | null = null;
  const take = (at: number, part: string): void => {
    if (!cur) start = at;
    cur += part;
  };
  const flush = (): void => {
    if (cur.trim()) out.push({ text: cur, index: start });
    cur = '';
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '\\' && quote !== "'" && i + 1 < text.length) {
      take(i, c + text[i + 1]!);
      i++;
      continue;
    }
    if (quote) {
      take(i, c);
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") { quote = c; take(i, c); continue; }
    if (c === ';' || c === '&' || c === '|' || c === '\n' || c === '\r') { flush(); continue; }
    take(i, c);
  }
  flush();
  return out;
}

// Credential VALUE shapes. Shared by the command-line hint and the folded-
// source hint. These match key material itself, never an identifier.
const SECRET_VALUE_SHAPE = String.raw`sk-[a-z0-9-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`;
// #173: a `secret=` / `password=` assignment is only a hint when the RHS is a
// LITERAL value. `secret = subprocess.run(...)` and `secret=$(op item get …)`
// are names and expansions — matching them punished vault-backed code and
// was evaded by renaming the variable to `cred`. `secret=` (equals) still
// matches the suffix of `client_secret=` so `curl -d client_secret=…`
// stays a command-line value (#185). `secret:` (colon) is word-bounded so
// JSON `"client_secret": varname` is not an assignment. Unquoted literals
// are a single token that is not a call (`subprocess.run` is rejected).
const SECRET_LITERAL_ASSIGNMENT = String.raw`(?:(?:^|[^A-Za-z0-9_])(?:password|secret)["']?\s*:\s*|(?:password|secret)["']?\s*=\s*)(?:["'][^"'\n]{6,}["']|[A-Za-z0-9_+\-/]{6,}(?![A-Za-z0-9_+\-/.(]))`;
const SECRET_HINT = new RegExp(`(?:${SECRET_VALUE_SHAPE}|${SECRET_LITERAL_ASSIGNMENT})`, 'i');
/**
 * The secret hint for FOLDED PROGRAM SOURCE (#175) — credential LITERALS only.
 *
 * Inside program source `secret=` is field VOCABULARY: every OAuth client on
 * earth contains `'client_secret': cfg.secret` next to a `requests.post` to
 * its token endpoint. The command-line hint (#173) is now value-gated the
 * same way for assignments; this regex stays quoted-literals-only because
 * an unquoted token in source is an identifier, not a curl -d value.
 */
const FOLDED_SOURCE_SECRET_HINT = new RegExp(
  `(?:${SECRET_VALUE_SHAPE}|(?:^|[^A-Za-z0-9_])(?:password|secret)["']?\\s*[=:]\\s*["'][^"'\\n]{6,}["'])`,
  'i',
);

/** True when a secret hint in this region is not wholly a comment/string. */
function secretHintExecutedIn(text: string, region: ScanRegion): boolean {
  const hint = region.lang === 'sh' ? SECRET_HINT : FOLDED_SOURCE_SECRET_HINT;
  const slice = text.slice(region.start, region.end);
  const g = new RegExp(hint.source, hint.flags.includes('g') ? hint.flags : `${hint.flags}g`);
  const data = region.lang === 'sh' ? [] : scriptDataRanges(text, region);
  let m: RegExpExecArray | null;
  while ((m = g.exec(slice)) !== null) {
    if (m[0].length === 0) { g.lastIndex++; continue; }
    const a = region.start + m.index;
    const b = a + m[0].length;
    const assignment = /(?:password|secret)["']?\s*[=:]/i.test(m[0]);
    // Value shapes (sk-, ghp_, JWT, PEM) count even inside a string — that
    // string is the credential. An assignment inside a comment or docstring
    // is payload and must not fire (#173). The regex may consume one
    // non-word prefix character (`"""secret =`); classify from the
    // identifier so the opener quote does not poke out of the data range.
    const ident = m[0].search(/(?:password|secret)/i);
    const identStart = a + (ident >= 0 ? ident : 0);
    if (assignment && data.some(({ range: [s, e] }) => identStart >= s && b <= e)) continue;
    return true;
  }
  return false;
}

const EXTERNAL_EGRESS = /\b(curl|wget|fetch|nc|netcat|scp|rsync|http\.post|requests\.post|fetch\()/i;

// Outbound DATA on a network call (issue #73.2): a read-only GET carries nothing
// off-host, so a docs / releases fetch is not egress. Egress requires an actual
// payload — a non-GET method or a body/data/upload flag. This is what separates
// `web_fetch https://docs.openclaw.ai` (allow) from `curl -X POST … -d @dump`
// (approval). URL text is deliberately NOT scanned for the words post/put so a
// path like `/output` or `/put-item` cannot be mistaken for a write.
const OUTBOUND_DATA_FLAGS =
  /(?:-X|--request)\s*(?:POST|PUT|PATCH|DELETE)\b|(?:^|\s)-d\b|--data(?:-\w+)?\b|--json\b|--form\b|(?:^|\s)-F\b|--upload-file\b|(?:^|\s)-T\b|\bupload\s+to\b/i;

/** `-d` of `mktemp` and `date` where they are a command of a `$(…)`, or the first one
 *  of backticks that are a value: a folder and a day. */
const LOCAL_D_RE = /((?:\$\((?:[^()`'"\\\n]{0,80}[;&|])?|="?`)[ \t]*(?:mktemp|date)[ \t]+(?:(?!-d\b)[\w./%+:-]+[ \t]+)*)-d\b(?:[ \t]+-t\b)?/g;
/** What can make another command of these two names.
 *  A `PATH` of system folders alone does not. */
const DEFINES_LOCAL_RE = new RegExp([
  /\b(?:mktemp|date)\s*\(/, /\bfunction\s+(?:mktemp|date)\b/, /\b(?:alias|hash|BASH_ALIASES|cp|mv|ln|install|tee)\b[^\n;&|]{0,200}\b(?:mktemp|date)\b/,
  /(?:^|[\s;&|(){}])(?:\.|source|eval)[ \t]+[\w.~/"'$]/, /(?<![\w$.{])PATH(?!=(?:\/usr(?:\/local)?)?\/s?bin(?::(?:\/usr(?:\/local)?)?\/s?bin)*(?:[\s;&|)]|$))(?:\+?=|[ \t])/,
  />[|\s"']*(?:[^\s"';&|<>]{0,200}\/)?(?:mktemp|date)(?![\w./-])/,
].map(r => r.source).join('|'));

/** `text` without the `-d` that sends nothing. Only what the here-documents of a
 *  call add is read this way: the call itself has its answer before them. */
function withoutLocalD(text: string, shell: ShellReading | undefined): string {
  // A backslash can join a name or keep a space in a folder: both readings count.
  return shell?.documentsApart && ![text, text.replace(/\\\n?/g, '')].some(t => DEFINES_LOCAL_RE.test(t)) ? text.replace(LOCAL_D_RE, '$1') : text;
}

function hasOutboundData(args: Record<string, unknown>, execSurface: string): boolean {
  if (OUTBOUND_DATA_FLAGS.test(execSurface)) return true;
  let methodRaw: unknown;
  for (const k of OUTBOUND_METHOD_KEYS) {
    const v = args?.[k];
    if (v !== undefined && v !== null) { methodRaw = v; break; }
  }
  const method = String(methodRaw ?? '').toUpperCase();
  if (method && method !== 'GET' && method !== 'HEAD') return true;
  for (const k of OUTBOUND_DATA_KEYS) {
    const v = args?.[k];
    if (typeof v === 'string' && v.length > 0) return true;
    if (v && typeof v === 'object') return true;
  }
  return false;
}

// ── #519: a linear search for where two package-manager rows match ──────────
//
// One long statement such as `npm ls ` + `npm ` x n cost about x4 per doubling
// of n (#519). The shell tokeniser is not where that time goes. A CPU profile
// puts all of it in two table rows, DANGEROUS `install-package-global` and
// SENSITIVE `local-package-install`. Each row is a package-manager word, then
// a span that cannot cross a separator, then a required tail. The regex
// engine retries that span from every package-manager word, so one statement
// of them costs (words x statement length), whether or not the row matches.
//
// The rows themselves are NOT changed, and neither is what they match. What
// changes is how the guard finds the first position where the row matches:
// one forward pass works that position out, and the row's own regex then runs
// sticky at exactly that position. The match (index, text, groups) is the
// regex's own. Whether an attempt at position p succeeds depends on p alone,
// so the first p at which it succeeds is the unanchored search's match:
//   - candidate starts are every position where the row's leading word
//     matches, listed by a zero-width lookahead so no position is skipped;
//   - "the span reaches a tail" is "some position j >= x that starts the tail
//     lies at or before the first separator at or after x". j may be that
//     separator only when the tail can start on it (a newline, for a tail
//     that begins with `\s`); the tail lookahead decides that, not this code.
//   - each tail is listed the same way, by a zero-width lookahead of the
//     row's own tail text, so every position that starts one is in the list.
// Candidates are tried left to right, so every list is read by a forward-only
// cursor: a whole search is O(text length), O(1) per candidate amortised.
// If the sticky run ever failed at the computed position, the guard falls back
// to the plain unanchored search from the same point, so the answer is still
// the regex's own. The differential test (#519) asserts that never happens.
//
// A spec attaches only to a table row whose source and flags equal the
// `row` it was derived from, so editing a row detaches its spec (back to the
// plain search) instead of pairing a stale scan with a new regex. The test
// asserts both specs are attached, and that every hand-copied piece (leading
// word, separator class, tails, install verb) is a verbatim piece of its row.

/** Positions where a zero-width lookahead matches, every position tried. */
function lookaheadPositions(re: RegExp, text: string, lens?: number[]): number[] {
  const out: number[] = [];
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    out.push(m.index);
    if (lens) lens.push(m[1]!.length);
    re.lastIndex = m.index + 1;
  }
  return out;
}

// Test-only work meter (#519, #1065 Phase 1). Off by default: production pays
// one boolean check per metered step and nothing else. When a test turns it
// on, every list build, cursor move, candidate, verb probe and sticky run is
// charged what it really reads, so `steps <= c * text.length` is a real bound.
let rowScanMeter = false;
let rowScanSteps = 0;
let rowScanFallbacks = 0;
let rowScanResumes = 0;

/**
 * A forward-only position in an ascending list of text positions. Every query
 * the scan makes in one pass asks for a larger x than the one before, so the
 * cursor only moves forward and a whole pass costs O(list length) in total:
 * O(1) per candidate, amortised. Asked for an earlier x (a new search from an
 * earlier point), it rewinds to the start, which costs one more pass.
 */
class ListCursor {
  private i = 0;
  private last = -1;
  constructor(readonly list: readonly number[]) {}

  /** Index of the first entry >= x (list.length when none). */
  seek(x: number): number {
    if (x < this.last) {
      this.i = 0;
      if (rowScanMeter) rowScanSteps += 1;
    }
    this.last = x;
    const list = this.list;
    const from = this.i;
    let i = from;
    while (i < list.length && list[i]! < x) i++;
    if (rowScanMeter) rowScanSteps += i - from + 1;
    this.i = i;
    return i;
  }
}

/** The text-dependent half of a row scan: built once per (row, text). */
interface RowScanQuery {
  readonly text: string;
  /**
   * The first separator at or after x (text.length when none). `c` picks one
   * of two cursors over the same list, so two monotone query streams (from a
   * leading word's end, and from an install verb's end) never rewind each other.
   */
  sep(c: 0 | 1, x: number): number;
  /** The first start of tail `t` at or after x (Infinity when none). */
  tail(t: number, x: number): number;
}

interface RowScanSpec {
  /** Exactly the table row this spec was derived from. */
  row: RegExp;
  /** The row's leading word, captured inside a zero-width lookahead (global). */
  lead: RegExp;
  /** The characters the row's middle span cannot cross (global). */
  sep: RegExp;
  /** Each tail of the row as a zero-width lookahead (global). */
  tails: RegExp[];
  /** The row's install-verb prefix, sticky, when it has one. */
  verb?: RegExp;
  /**
   * Whether an attempt of the row at `p` (leading word of length `len`)
   * succeeds. A span from x reaches tail t when tail(t, x) <= sep(x): the
   * tail may start on the separator itself, and its own lookahead decides
   * whether it can (a newline, for a tail that begins with `\s`). Returns -1
   * when the attempt fails; otherwise the separator that bounds what the
   * sticky run reads, a value already computed, used only by the meter.
   */
  accepts(q: RowScanQuery, p: number, len: number): number;
}

// DANGEROUS `install-package-global`. Alternative 1 is the leading word and
// two lookaheads from the end of it; alternative 2 is an install verb (one
// spelling only can be followed by `\b`, so its end is fixed) and then a
// global flag before the next separator.
const INSTALL_GLOBAL_VERB_STICKY = /(?:npm|pnpm|bun)\s+(?:i(?:n(?:s(?:t(?:a(?:ll?)?)?)?)?)?|isnt(?:all)?)\b/iy;
const INSTALL_GLOBAL_SCAN: RowScanSpec = {
  row: /\b(?:npm|yarn|pnpm|bun)\b(?=[^|;&\n]*(?:\s['"]?-g\b['"]?|--global(?![\w-])|--location=global(?![\w-])|\bglobal\s+add\b))(?=[^|;&\n]*\s(?:install|add)(?=\s|$|[|;&\n]))|\b(?:npm|pnpm|bun)\s+(?:i(?:n(?:s(?:t(?:a(?:ll?)?)?)?)?)?|isnt(?:all)?)\b[^|;&\n]*(?:\s['"]?-g\b['"]?|--global(?![\w-])|--location=global(?![\w-]))/i,
  lead: /(?=(\b(?:npm|yarn|pnpm|bun)\b))/gi,
  sep: /[|;&\n]/g,
  tails: [
    /(?=\s['"]?-g\b['"]?|--global(?![\w-])|--location=global(?![\w-])|\bglobal\s+add\b)/gi,
    /(?=\s(?:install|add)(?=\s|$|[|;&\n]))/gi,
    /(?=\s['"]?-g\b['"]?|--global(?![\w-])|--location=global(?![\w-]))/gi,
  ],
  verb: INSTALL_GLOBAL_VERB_STICKY,
  accepts(q, p, len) {
    const x = p + len;
    const s = q.sep(0, x);
    if (q.tail(0, x) <= s && q.tail(1, x) <= s) return s;
    INSTALL_GLOBAL_VERB_STICKY.lastIndex = p;
    const verb = INSTALL_GLOBAL_VERB_STICKY.test(q.text);
    // The probe reads the verb (and, when it fails, at most the whitespace
    // run after this leading word, which no other leading word shares).
    if (rowScanMeter) rowScanSteps += 1 + (verb ? INSTALL_GLOBAL_VERB_STICKY.lastIndex - p : 0);
    if (!verb) return -1;
    const e = INSTALL_GLOBAL_VERB_STICKY.lastIndex;
    const se = q.sep(1, e);
    return q.tail(2, e) <= se ? Math.max(s, se) : -1;
  },
};

// SENSITIVE `local-package-install`: the leading word, then an install verb
// word before the next pipe or newline.
const LOCAL_INSTALL_SCAN: RowScanSpec = {
  row: /\b(?:npm|yarn|pnpm|bun)\b[^|\n]*\b(?:install|add|ci|i)\b/i,
  lead: /(?=(\b(?:npm|yarn|pnpm|bun)\b))/gi,
  sep: /[|\n]/g,
  tails: [/(?=\b(?:install|add|ci|i)\b)/gi],
  accepts(q, p, len) {
    const x = p + len;
    const s = q.sep(0, x);
    return q.tail(0, x) <= s ? s : -1;
  },
};

// Rows of the same shape as LOCAL_INSTALL_SCAN: a leading word, a span that
// cannot cross the row's separators, then one tail. Each spec is the row's own
// text split at the span (the tail keeps the row's own groups; only its start
// positions are listed), and `accepts` is LOCAL_INSTALL_SCAN's. No tail here
// can start on a separator, so `tail <= sep` is `tail < sep` for these rows.
const singleTail = (row: RegExp, lead: RegExp, sep: RegExp, tail: RegExp): RowScanSpec => ({
  row,
  lead,
  sep,
  tails: [tail],
  accepts(q, p, len) {
    const x = p + len;
    const s = q.sep(0, x);
    return q.tail(0, x) <= s ? s : -1;
  },
});

const SINGLE_TAIL_SCANS: RowScanSpec[] = [
  // CATASTROPHIC `raw-disk-write`
  singleTail(
    /\bdd\b[^|;&\n]*\bof=\/dev\/(sd|nvme|hd|disk|mmcblk|vd)/i,
    /(?=(\bdd\b))/gi, /[|;&\n]/g, /(?=\bof=\/dev\/(sd|nvme|hd|disk|mmcblk|vd))/gi,
  ),
  // CATASTROPHIC `shred-device`
  singleTail(
    /\b(?:shred|wipe)\b[^|;&\n]*\/dev\/(?!null\b|stdout\b|stderr\b|fd\/\d)/i,
    /(?=(\b(?:shred|wipe)\b))/gi, /[|;&\n]/g, /(?=\/dev\/(?!null\b|stdout\b|stderr\b|fd\/\d))/gi,
  ),
  // DANGEROUS `truncate-to-zero`
  singleTail(
    /\btruncate\b[^|;&\n]*(?:-s\s*0\b|--size(?:=|\s+)0\b)/i,
    /(?=(\btruncate\b))/gi, /[|;&\n]/g, /(?=(?:-s\s*0\b|--size(?:=|\s+)0\b))/gi,
  ),
  // DANGEROUS `dd-overwrite`
  singleTail(/\bdd\b[^|;&\n]*\bof=/i, /(?=(\bdd\b))/gi, /[|;&\n]/g, /(?=\bof=)/gi),
  // SENSITIVE `git-mutate`
  singleTail(
    /\bgit\b[^|\n]*\b(push|commit|reset|rebase|merge|checkout)\b/i,
    /(?=(\bgit\b))/gi, /[|\n]/g, /(?=\b(push|commit|reset|rebase|merge|checkout)\b)/gi,
  ),
  // SENSITIVE `local-package-install` (pip)
  singleTail(/\bpip\d?\b[^|;&\n]*\binstall\b/i, /(?=(\bpip\d?\b))/gi, /[|;&\n]/g, /(?=\binstall\b)/gi),
];

interface AttachedRowScan {
  spec: RowScanSpec;
  /** The row's regex, sticky: run once at the computed start. */
  sticky: RegExp;
  /** The row's regex, global: the fallback, never expected to run. */
  global: RegExp;
}

/** Table row regex -> its scan. Filled after the tables, below. */
const ROW_SCANS = new Map<RegExp, AttachedRowScan>();

class RowScan implements RowScanQuery {
  private leads: ListCursor | null = null;
  private lens: number[] = [];
  private seps: [ListCursor, ListCursor] | null = null;
  private tails: Array<ListCursor | null>;

  constructor(private readonly a: AttachedRowScan, readonly text: string) {
    this.tails = a.spec.tails.map(() => null);
  }

  private list(re: RegExp, lens?: number[]): number[] {
    if (rowScanMeter) rowScanSteps += this.text.length;
    return lookaheadPositions(re, this.text, lens);
  }

  sep(c: 0 | 1, x: number): number {
    if (this.seps === null) {
      const list = this.list(this.a.spec.sep);
      this.seps = [new ListCursor(list), new ListCursor(list)];
    }
    const cur = this.seps[c];
    const i = cur.seek(x);
    return i < cur.list.length ? cur.list[i]! : this.text.length;
  }

  tail(t: number, x: number): number {
    let cur = this.tails[t];
    if (!cur) {
      cur = new ListCursor(this.list(this.a.spec.tails[t]!));
      this.tails[t] = cur;
    }
    const i = cur.seek(x);
    return i < cur.list.length ? cur.list[i]! : Infinity;
  }

  /** Same result as running the row's regex with lastIndex = from. */
  exec(from: number): RegExpExecArray | null {
    if (this.leads === null) this.leads = new ListCursor(this.list(this.a.spec.lead, this.lens));
    if (rowScanMeter && from > 0) rowScanResumes += 1;
    const leads = this.leads.list;
    for (let i = this.leads.seek(from); i < leads.length; i++) {
      if (rowScanMeter) rowScanSteps += 1;
      const p = leads[i]!;
      const end = this.a.spec.accepts(this, p, this.lens[i]!);
      if (end < 0) continue;
      // The sticky run reads at most up to the bounding separator (plus a
      // tail that may start on it).
      if (rowScanMeter) rowScanSteps += end - p + 1;
      this.a.sticky.lastIndex = p;
      const m = this.a.sticky.exec(this.text);
      if (m !== null) {
        // A tail that starts on the separator may read on past it (whitespace
        // across a line break): charge what the match actually covered.
        if (rowScanMeter) rowScanSteps += Math.max(0, m.index + m[0].length - (end + 1));
        return m;
      }
      // The computed start disagreed with the regex: answer with the regex,
      // the plain unanchored search from the caller's own start.
      rowScanFallbacks += 1;
      if (rowScanMeter) rowScanSteps += this.text.length - from;
      this.a.global.lastIndex = from;
      return this.a.global.exec(this.text);
    }
    return null;
  }
}

// ── Row finders: a linear search that also yields the match ────────────────
//
// Two CATASTROPHIC rows and one DANGEROUS row do not have RowScan's shape (a
// leading word, one span, then tails, with the row's own regex deciding the
// match). For these rows the finder below computes the match as well as its
// position, from the row's own definition, and returns
// it in the shape `RegExp.prototype.exec` returns for these group-free rows:
// [text], index, input, groups (undefined).
//
// Same standard as RowScan: every position list is read by a forward-only
// ListCursor. Within one search every query asks for a larger position than
// the one before, so a search is O(text length) and O(1) per candidate,
// amortised; a new search from an earlier start rewinds each cursor once.
// Each per-position table is built once per text in one pass. The test meter
// (off by default) charges every list and table build, cursor move, candidate,
// target probe and the copy of the match.
//
// The row literals are unchanged. A finder attaches only to a row with
// identical source and flags (see ROW_FINDERS), so editing a row detaches its
// finder and the row is searched by its plain regex again. The test checks
// that every hand-copied piece (leading word, separator class, literals, the
// target group) is a verbatim piece of its row, and that every hand-coded
// character class equals the regex class it stands for on every code unit;
// the differential test holds each finder to the plain search: null, index,
// text and groups, from 0, from random starts and over a global iteration.

/** What a row search exposes to the matchers: the next match at or after `from`. */
interface RowExec {
  exec(from: number): RegExpExecArray | null;
}

/** The first entry of `cur`'s list at or after x, or `none`. */
function firstFrom(cur: ListCursor, x: number, none: number): number {
  const i = cur.seek(x);
  return i < cur.list.length ? cur.list[i]! : none;
}

/** The array `exec` returns for a match without capture groups. */
function groupFreeMatch(text: string, index: number, end: number): RegExpExecArray {
  if (rowScanMeter) rowScanSteps += end - index + 1;
  const m = [text.slice(index, end)] as unknown as RegExpExecArray;
  m.index = index;
  m.input = text;
  m.groups = undefined;
  return m;
}

/** `\w` (no u flag, with or without i): ASCII letters, digits and underscore. */
function isAsciiWordCode(c: number): boolean {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

/** `\s` (ECMAScript WhiteSpace and LineTerminator), by code unit. */
function isJsSpaceCode(c: number): boolean {
  return (c >= 9 && c <= 13) || c === 32 || c === 160 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a)
    || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
}

/** `[\w.\/-]` with the row's i flag: what the flag alternatives' lookbehind rejects. */
function isFlagGuardCode(c: number): boolean {
  return isAsciiWordCode(c) || c === 46 || c === 47 || c === 45;
}

/** `r` and `f` with the row's i flag. */
const isLetterRCode = (c: number): boolean => c === 114 || c === 82;
const isLetterFCode = (c: number): boolean => c === 102 || c === 70;

const RM_WORD_LEAD = /(?=(\brm\b))/gi;
const RM_SEP = /[|;&\n]/g;

/** Positions of `re` over `text`, metered as one full read. */
function meteredList(re: RegExp, text: string): ListCursor {
  if (rowScanMeter) rowScanSteps += text.length;
  return new ListCursor(lookaheadPositions(re, text));
}

// CATASTROPHIC `recursive-force-delete` (the shell row):
//   \brm\b [^|;&\n]*? (?: F1 | F2 | (?=[^|;&\n]*--recursive)(?=[^|;&\n]*--force) )
// with F1 = (?<![\w.\/-])-\w*r\w*f\w*, F2 the same with f before r, flag i.
//
// A match starts at an `rm` word p (x = p + 2). The lazy span then tries the
// alternatives at j = x, x + 1, ... while text[x .. j) holds no separator, so
// j runs up to S, the first separator at or after x, and the first j where an
// alternative matches decides the match.
//   - F1 or F2 at j: text[j] is `-`, the character before it is not one of
//     [\w./-] and the \w run after it holds an r and an f in either order
//     (`\w*` may stop at any r and any later f; F1 covers r before f, F2 f
//     before r). Either way the trailing \w* is greedy and nothing follows,
//     so the match ends where that \w run ends.
//   - The lookahead pair at j: `--recursive` and `--force` each start
//     somewhere in [j, S). Holding at j, it holds at every earlier j' >= x,
//     so if it holds at all it holds at j = x; and F1/F2 cannot match at x,
//     because the character before x is the m of rm. The match is then
//     text[p .. x).
// So the match at p is text[p .. x) when both flags start in [x, S), else
// text[p .. end of run) for the first F1/F2 start in [x, S), else none; and
// the search's match is the one at the first p, in order, that has one.
const RECURSIVE_FLAG = /--recursive/gi;
const FORCE_FLAG = /--force/gi;

class RecursiveForceDeleteFinder implements RowExec {
  private leads: ListCursor | null = null;
  private seps: ListCursor | null = null;
  private recursive: ListCursor | null = null;
  private force: ListCursor | null = null;
  /** Starts of F1/F2 matches, ascending, and where each one's \w run ends. */
  private flags: ListCursor | null = null;
  private flagEnds: number[] = [];

  constructor(private readonly text: string) {}

  /** Built on the first candidate: separators, both long flags, F1/F2 starts. */
  private prepare(): void {
    const t = this.text;
    this.seps = meteredList(RM_SEP, t);
    this.recursive = meteredList(RECURSIVE_FLAG, t);
    this.force = meteredList(FORCE_FLAG, t);
    // One pass: a `-` not preceded by [\w./-], then its \w run. Runs after
    // different starts are disjoint (`-` is not \w), so every code unit is
    // read once, by the outer loop or by one run.
    const starts: number[] = [];
    for (let j = 0; j < t.length; j++) {
      if (t.charCodeAt(j) !== 45 || (j > 0 && isFlagGuardCode(t.charCodeAt(j - 1)))) continue;
      let k = j + 1;
      let r = false;
      let f = false;
      for (; k < t.length; k++) {
        const c = t.charCodeAt(k);
        if (!isAsciiWordCode(c)) break;
        if (isLetterRCode(c)) r = true;
        else if (isLetterFCode(c)) f = true;
      }
      if (r && f) {
        starts.push(j);
        this.flagEnds.push(k);
      }
      j = k - 1;
    }
    if (rowScanMeter) rowScanSteps += t.length;
    this.flags = new ListCursor(starts);
  }

  exec(from: number): RegExpExecArray | null {
    const t = this.text;
    if (this.leads === null) this.leads = meteredList(RM_WORD_LEAD, t);
    if (rowScanMeter && from > 0) rowScanResumes += 1;
    const leads = this.leads.list;
    for (let i = this.leads.seek(from); i < leads.length; i++) {
      if (rowScanMeter) rowScanSteps += 1;
      if (this.flags === null) this.prepare();
      const p = leads[i]!;
      const x = p + 2;
      const s = firstFrom(this.seps!, x, t.length);
      if (firstFrom(this.recursive!, x, Infinity) < s && firstFrom(this.force!, x, Infinity) < s) {
        return groupFreeMatch(t, p, x);
      }
      const k = this.flags!.seek(x);
      if (k < this.flags!.list.length && this.flags!.list[k]! < s) return groupFreeMatch(t, p, this.flagEnds[k]!);
    }
    return null;
  }
}

// CATASTROPHIC `delete-root-or-home`:
//   \brm\b [^|;&\n]* \s (?:-\w+\s+)* TARGET
// with TARGET = (?:\/|~|\$HOME|\/\*|\*|\.\/\*|\.\/|\.)(?:\s|$), flag i. From an
// `rm` word at p (x = p + 2):
//   - the greedy span ends at some q in [x, S] (S as above) where `\s`
//     matches, so q < S, or q = S when that separator is a newline. The span
//     is greedy, so the largest q that leads to a match is the one taken.
//   - from q + 1, each `-\w+\s+` must take its whole \w run (the next
//     character has to be \s) and, to be followed by `-` or a target, its
//     whole \s run; so the flag chain from q + 1 is one fixed walk, and the
//     only place a target can match is where that walk ends (a target never
//     starts with `-` or \s). The star is greedy, so the walk's end is tried
//     first, and it is the only position that can succeed.
//   - at that end c, the row's own TARGET group, run sticky at c, decides
//     whether it matches and where the match ends: nothing follows TARGET in
//     the row, so its first success there is the row's.
// So with good(q) = "text[q] is \s and TARGET matches at the end of the walk
// from q + 1", the row matches at p iff some good q lies in [x, S'] (S' = S
// when text[S] is a newline, else S - 1), and the match is the one through the
// largest such q.
const RM_ROOT_TARGET = /(?:\/|~|\$HOME|\/\*|\*|\.\/\*|\.\/|\.)(?:\s|$)/iy;
/** Code units one TARGET probe can read: the longest literal plus the \s after it. */
const RM_ROOT_TARGET_READ = 6;

class DeleteRootOrHomeFinder implements RowExec {
  private leads: ListCursor | null = null;
  private seps: ListCursor | null = null;
  /** End of the flag walk that starts at i. */
  private walkEnd: Int32Array = new Int32Array(0);
  /** The largest good q <= i, or -1. */
  private lastGood: Int32Array = new Int32Array(0);

  constructor(private readonly text: string) {}

  /** Where TARGET, run sticky at c, ends; -1 when it does not match. */
  private targetEnd(c: number): number {
    if (rowScanMeter) rowScanSteps += RM_ROOT_TARGET_READ;
    RM_ROOT_TARGET.lastIndex = c;
    return RM_ROOT_TARGET.test(this.text) ? RM_ROOT_TARGET.lastIndex : -1;
  }

  /** Built on the first candidate: separators, then three passes over the text. */
  private prepare(): void {
    const t = this.text;
    const n = t.length;
    this.seps = meteredList(RM_SEP, t);
    // Right to left: the end of the \w run and of the \s run at each i.
    const wordEnd = new Int32Array(n + 1);
    const spaceEnd = new Int32Array(n + 1);
    wordEnd[n] = n;
    spaceEnd[n] = n;
    for (let i = n - 1; i >= 0; i--) {
      const c = t.charCodeAt(i);
      wordEnd[i] = isAsciiWordCode(c) ? wordEnd[i + 1]! : i;
      spaceEnd[i] = isJsSpaceCode(c) ? spaceEnd[i + 1]! : i;
    }
    // Right to left: the end of the flag walk from i.
    const walkEnd = new Int32Array(n + 1);
    walkEnd[n] = n;
    for (let i = n - 1; i >= 0; i--) {
      walkEnd[i] = i;
      if (t.charCodeAt(i) !== 45) continue;
      const w = wordEnd[i + 1]!;
      if (w === i + 1) continue;
      const s = spaceEnd[w]!;
      if (s === w) continue;
      walkEnd[i] = walkEnd[s]!;
    }
    // Left to right: the largest good q at or before each position.
    const lastGood = new Int32Array(n);
    let good = -1;
    for (let q = 0; q < n; q++) {
      if (isJsSpaceCode(t.charCodeAt(q)) && this.targetEnd(walkEnd[q + 1]!) >= 0) good = q;
      lastGood[q] = good;
    }
    if (rowScanMeter) rowScanSteps += 3 * n;
    this.walkEnd = walkEnd;
    this.lastGood = lastGood;
  }

  exec(from: number): RegExpExecArray | null {
    const t = this.text;
    const n = t.length;
    if (this.leads === null) this.leads = meteredList(RM_WORD_LEAD, t);
    if (rowScanMeter && from > 0) rowScanResumes += 1;
    const leads = this.leads.list;
    for (let i = this.leads.seek(from); i < leads.length; i++) {
      if (rowScanMeter) rowScanSteps += 1;
      if (this.seps === null) this.prepare();
      const p = leads[i]!;
      const x = p + 2;
      const s = firstFrom(this.seps!, x, n);
      const last = s < n && t.charCodeAt(s) === 10 ? s : s - 1;
      if (last < x) continue;
      const q = this.lastGood[last]!;
      if (q < x) continue;
      return groupFreeMatch(t, p, this.targetEnd(this.walkEnd[q + 1]!));
    }
    return null;
  }
}

// DANGEROUS `decode-pipe-to-shell`:
//   LEAD [^\n|]*\| (?:[^\n|]*\|)* TAIL
// with TAIL = \s* (?:\w+=\S*\s+)* (?:sudo\s+)?SHELL\b (?:\s+-)? \s* (?:[;&|\n]|$),
// flag i, no flag m. LEAD and SHELL are the two word lists. From a leading word
// at p that ends at x:
//   - the pipes that count are those in [x, L), with L the first LF at or
//     after x. The star is greedy, so the last of them is tried first, then
//     the one before it: the match goes through the last pipe in [x, L) that
//     TAIL matches behind.
//   - what TAIL does behind a pipe depends on the pipe alone, not on p, and it
//     may read on past L and past further pipes. Every repeat in it has one
//     end that can lead to a match:
//       `\s*` in front, and each `\s+` that an assignment, `sudo` or SHELL
//       follows, takes its whole run, because none of those starts with \s;
//       `\w+` takes its whole run, because `=` is not \w;
//       `\S*` takes its whole run, because \s has to follow.
//     A word that is an assignment is neither `sudo` and a blank nor SHELL and
//     an end mark, so the walk over the assignments has one end.
//   - behind SHELL the dash is tried first, then the end without it. The end is
//     `\s*` and an end mark: the mark behind the whole \s run, or the end of
//     the text; else the last LF in that run.
// So with good(k) = "TAIL matches behind the pipe at k", the row matches at p
// iff some good pipe lies in [x, L), and the match ends where TAIL ends behind
// the last one. The tables below hold each step for every position it can start
// at, filled from the right, so pipes whose tails overlap share them.
// The finder gives the same matches as the row: the same start and the same text.
const DECODE_LEAD = /(?=(\b(?:base64|openssl|xxd|cat|http)\b))/gi;
const DECODE_SEP = /[\n|]/g;
const DECODE_SHELL = /(?:sudo\s+)?(?:bash|sh|zsh|ksh|python\d?|perl|ruby|node)\b/iy;
/** What the meter charges for one DECODE_SHELL probe, besides the blanks behind the word it starts at. */
const DECODE_SHELL_READ = 12;

/** `[;&|\n]`: the end marks behind the shell word. */
function isEndMarkCode(c: number): boolean {
  return c === 59 || c === 38 || c === 124 || c === 10;
}

class DecodePipeToShellFinder implements RowExec {
  private leads: ListCursor | null = null;
  private leadLengths: number[] = [];
  private lines: ListCursor | null = null;
  /** The good pipes, ascending, and where the row's match through each one ends. */
  private pipes: ListCursor = new ListCursor([]);
  private pipeEnds: number[] = [];

  constructor(private readonly text: string) {}

  /** Built on the first candidate: LFs and good pipes. */
  private prepare(): void {
    const t = this.text;
    const n = t.length;
    const breaks: number[] = [];
    const pipes: number[] = [];
    for (const s of meteredList(DECODE_SEP, t).list) (t.charCodeAt(s) === 10 ? breaks : pipes).push(s);
    this.lines = new ListCursor(breaks);
    if (pipes.length === 0) return;
    // Per position i: the end of the \w run, of the \s run and of the \S run
    // from i; where `\s*(?:[;&|\n]|$)` from i ends; where the assignments,
    // `sudo`, SHELL and its end from i end. -1 when it does not match.
    const wordEnd = new Int32Array(n + 1);
    const spaceEnd = new Int32Array(n + 1);
    const plainEnd = new Int32Array(n + 1);
    const markEnd = new Int32Array(n + 1);
    const tailEnd = new Int32Array(n + 1);
    wordEnd[n] = spaceEnd[n] = plainEnd[n] = markEnd[n] = n;
    tailEnd[n] = -1;
    for (let i = n - 1; i >= 0; i--) {
      const c = t.charCodeAt(i);
      const space = isJsSpaceCode(c);
      wordEnd[i] = isAsciiWordCode(c) ? wordEnd[i + 1]! : i;
      spaceEnd[i] = space ? spaceEnd[i + 1]! : i;
      plainEnd[i] = space ? i : plainEnd[i + 1]!;
      markEnd[i] = space && markEnd[i + 1]! >= 0 ? markEnd[i + 1]! : isEndMarkCode(c) ? i + 1 : -1;
      tailEnd[i] = -1;
      // A tail is only ever asked for behind a pipe or a blank.
      const before = i > 0 ? t.charCodeAt(i - 1) : 0;
      if (space || (before !== 124 && !isJsSpaceCode(before))) continue;
      const w = wordEnd[i]!;
      if (w === i) continue;
      if (t.charCodeAt(w) === 61) {
        const e = plainEnd[w + 1]!;
        tailEnd[i] = e < n ? tailEnd[spaceEnd[e]!]! : -1;
        continue;
      }
      if (rowScanMeter) rowScanSteps += DECODE_SHELL_READ + spaceEnd[w]! - w;
      DECODE_SHELL.lastIndex = i;
      if (!DECODE_SHELL.test(t)) continue;
      const z = DECODE_SHELL.lastIndex;
      const d = spaceEnd[z]!;
      const dashed = d > z && t.charCodeAt(d) === 45 ? markEnd[d + 1]! : -1;
      tailEnd[i] = dashed >= 0 ? dashed : markEnd[z]!;
    }
    if (rowScanMeter) rowScanSteps += n + pipes.length;
    const good: number[] = [];
    for (const k of pipes) {
      const e = tailEnd[spaceEnd[k + 1]!]!;
      if (e < 0) continue;
      good.push(k);
      this.pipeEnds.push(e);
    }
    this.pipes = new ListCursor(good);
  }

  exec(from: number): RegExpExecArray | null {
    const t = this.text;
    if (this.leads === null) {
      if (rowScanMeter) rowScanSteps += t.length;
      this.leads = new ListCursor(lookaheadPositions(DECODE_LEAD, t, this.leadLengths));
    }
    if (rowScanMeter && from > 0) rowScanResumes += 1;
    const leads = this.leads.list;
    for (let i = this.leads.seek(from); i < leads.length; i++) {
      if (rowScanMeter) rowScanSteps += 1;
      if (this.lines === null) this.prepare();
      if (this.pipes.list.length === 0) return null;
      const p = leads[i]!;
      const x = p + this.leadLengths[i]!;
      const k = this.pipes.seek(firstFrom(this.lines!, x, t.length)) - 1;
      if (k >= 0 && this.pipes.list[k]! >= x) return groupFreeMatch(t, p, this.pipeEnds[k]!);
    }
    return null;
  }
}

// Rows for a command in command position, after any variable assignments:
//   SEP \s* (?: ASSIGN )* TAIL   and, for two rows,   | OTHER
// with SEP a separator or the start of the text and ASSIGN = \w+= VALUE \s+.
// From every line of a run of assignments the plain regex reads the rest of the
// run again. From a separator s:
//   - TAIL never starts with \s, so \s* takes its whole run, to p.
//   - an assignment at p must take the whole \w run, the whole \S run and the
//     whole \s run, so the one position after it is fixed: the assignments from
//     p are one fixed walk, and TAIL can match only at a step of that walk. The
//     star is greedy, so the last such step is the one taken.
// So the row matches at s iff some step from p has a TAIL. `lastTail` answers
// that for each step once, whichever separator asks. The walks of two
// separators meet, so a search reads each step once. OTHER never starts where
// SEP can with a match of its own, except at the start of the text, where the
// row tries it first (`file-delete`).
const ASSIGNED_SEP = String.raw`(?:^|[;&|(\n]|\$\()`;
const ASSIGNED_ANY = String.raw`\w+=\S*\s+`;

interface AssignedRowSpec { sep: RegExp; assign: RegExp; tail: RegExp; other: RegExp | null; otherAt: RegExp | null; }

/** Work of the finder below, counted apart from the other rows; metered only. */
let assignedSteps = 0;

class AssignedCommandFinder implements RowExec {
  private seps: readonly number[] | null = null;
  /** Index in `seps` where the search under way goes on. */
  private i = 0;
  private spaceEnd: Int32Array = new Int32Array(0);
  private wordEnd: Int32Array = new Int32Array(0);
  /** 0: not asked yet; else 1 + the last step with a TAIL, or -1 for none. */
  private lastTail: Int32Array = new Int32Array(0);
  /** The last answer of `assigned`, and the start it was asked for. */
  private nextFrom = -1;
  private next: RegExpExecArray | null = null;

  constructor(private readonly row: AssignedRowSpec, private readonly text: string) {}

  private prepare(): readonly number[] {
    const t = this.text;
    const n = t.length;
    const spaceEnd = new Int32Array(n + 1).fill(n);
    const wordEnd = new Int32Array(n + 1).fill(n);
    for (let i = n - 1; i >= 0; i--) {
      const space = isJsSpaceCode(t.charCodeAt(i));
      spaceEnd[i] = space ? spaceEnd[i + 1]! : i;
      wordEnd[i] = space ? i : wordEnd[i + 1]!;
    }
    if (rowScanMeter) assignedSteps += 3 * n;
    this.spaceEnd = spaceEnd;
    this.wordEnd = wordEnd;
    this.lastTail = new Int32Array(n + 1);
    return lookaheadPositions(this.row.sep, t);
  }

  /** Whether `re`, sticky, matches at p. */
  private at(re: RegExp, p: number): boolean {
    re.lastIndex = p;
    const hit = re.test(this.text);
    if (rowScanMeter) assignedSteps += 1 + (hit ? re.lastIndex - p : 0);
    return hit;
  }

  private tailFrom(p: number): number {
    const steps: number[] = [];
    let last = -1;
    for (let q = p; ;) {
      const known = this.lastTail[q]!;
      if (known !== 0) { last = known > 0 ? known - 1 : -1; break; }
      steps.push(q);
      if (!this.at(this.row.assign, q)) break;
      const end = this.wordEnd[q]!;
      if (this.spaceEnd[end] === end) break;            // no \s after the value
      q = this.spaceEnd[end]!;
    }
    while (steps.length > 0) {
      const q = steps.pop()!;
      if (last < 0 && this.at(this.row.tail, q)) last = q;
      this.lastTail[q] = last < 0 ? -1 : last + 1;
    }
    return last;
  }

  /** The first match at or after `from` that starts with a separator. */
  private assigned(from: number): RegExpExecArray | null {
    if (this.nextFrom >= 0 && from >= this.nextFrom && (this.next === null || this.next.index >= from)) return this.next;
    this.nextFrom = from;
    this.next = null;
    this.seps ??= this.prepare();
    const list = this.seps;
    if (this.i > 0 && list[this.i - 1]! >= from) this.i = 0;
    while (this.i < list.length && list[this.i]! < from) this.i++;
    // The start of the text is a separator of no length.
    if (from === 0) this.next = this.from(0, 0);
    for (; this.next === null && this.i < list.length; this.i++) {
      const s = list[this.i]!;
      this.next = this.from(s, s + (this.text[s] === '$' ? 2 : 1));
    }
    return this.next;
  }

  exec(from: number): RegExpExecArray | null {
    if (from > this.text.length) return null;
    const m = this.assigned(from);
    const { other, otherAt } = this.row;
    if (!other || !otherAt) return m;
    if (m === null) {
      other.lastIndex = from;
      return other.exec(this.text);
    }
    // Like the plain regex, never look for OTHER past the match.
    for (let p = from; p <= m.index; p++) {
      otherAt.lastIndex = p;
      const o = otherAt.exec(this.text);
      if (o) return o;
    }
    return m;
  }

  /** The match from a separator at s that ends before `body`, or null. */
  private from(s: number, body: number): RegExpExecArray | null {
    if (rowScanMeter) assignedSteps += 1;
    const q = this.tailFrom(this.spaceEnd[body]!);
    if (q < 0) return null;
    this.at(this.row.tail, q);
    const m = [this.text.slice(s, this.row.tail.lastIndex)] as unknown as RegExpExecArray;
    return Object.assign(m, { index: s, input: this.text, groups: undefined });
  }
}

/** Table row regex -> the parts its finder needs. Filled after the tables. */
const ASSIGNED_ROWS = new Map<RegExp, AssignedRowSpec>();

/** The SEP and ASSIGN of the table rows; `modify-scheduler` leaves out an
 *  assignment whose value is an open quote. */
const ASSIGNED_SHAPES: ReadonlyArray<[sep: string, assign: string]> = [
  [ASSIGNED_SEP, ASSIGNED_ANY],
  [ASSIGNED_SEP.replace('\\n]', '\\n"\'`]'), ASSIGNED_ANY],
  [ASSIGNED_SEP, String.raw`\w+=(?!'[^"'\s]*(?:\s|$)|"(?:[^"'\s` + '`' + String.raw`$]|\$(?!\())*(?:\s|$))\S*\s+`],
];

/** The alternatives of a regex source that are not inside a group. */
function topAlternatives(source: string): string[] {
  const out = [''];
  let depth = 0;
  for (const piece of source.match(/\\.|\[(?:\\.|[^\]\\])*\]|[^]/g) ?? []) {
    if (piece === '(') depth++;
    if (piece === ')') depth--;
    if (piece === '|' && depth === 0) out.push('');
    else out[out.length - 1] += piece;
  }
  return out;
}

/** Attach a finder to `row` when it has exactly the shape above; any other row
 *  is searched by its plain regex. */
function attachAssignedRow(row: RegExp): void {
  if (row.flags !== 'i') return;
  const alternatives = topAlternatives(row.source);
  for (const [sep, assign] of ASSIGNED_SHAPES) {
    const head = String.raw`${sep}\s*(?:${assign})*`;
    let tail: string | undefined;
    let other: string[] = [];
    if (alternatives[0]!.startsWith(head)) {
      tail = alternatives[0]!.slice(head.length);
      other = alternatives.slice(1);
    } else {
      // `file-delete`: the assignments are one way to reach its last word.
      const more = String.raw`|\bxargs\s+(?:-\S+\s+)*|-exec\s+)`;
      const from = String.raw`(?:${head}(?:sudo\s+)?${more}`;
      const last = alternatives.at(-1)!;
      if (!last.startsWith(from)) continue;
      const word = last.slice(from.length);
      tail = String.raw`(?:sudo\s+)?${word}`;
      other = [...alternatives.slice(0, -1), `(?:${more.slice(1)}${word}`];
    }
    ASSIGNED_ROWS.set(row, {
      sep: new RegExp(`(?=(${sep.replace('^|', '')}))`, 'g'),
      assign: new RegExp(assign.replace(String.raw`\S*\s+`, ''), 'iy'),
      tail: new RegExp(tail, 'iy'),
      other: other.length > 0 ? new RegExp(other.join('|'), 'gi') : null,
      otherAt: other.length > 0 ? new RegExp(other.join('|'), 'iy') : null,
    });
    return;
  }
}

interface RowFinderSpec {
  /** Exactly the table row this finder was derived from. */
  row: RegExp;
  /** The row's leading word, captured inside a zero-width lookahead (global). */
  lead: RegExp;
  /** The characters the row's middle span cannot cross (global). */
  sep: RegExp;
  /** Every other hand-copied piece of the row, as source text. */
  pieces: string[];
  /** Hand-coded character tests, each with the regex class (row flags) it stands for. */
  classes: Array<{ re: RegExp; test: (c: number) => boolean }>;
  make(text: string): RowExec;
}

const ROW_FINDER_SPECS: RowFinderSpec[] = [
  {
    row: /\brm\b[^|;&\n]*?(?:(?<![\w.\/-])-\w*r\w*f\w*|(?<![\w.\/-])-\w*f\w*r\w*|(?=[^|;&\n]*--recursive)(?=[^|;&\n]*--force))/i,
    lead: RM_WORD_LEAD,
    sep: RM_SEP,
    pieces: [
      RECURSIVE_FLAG.source, FORCE_FLAG.source,
      String.raw`(?<![\w.\/-])-\w*r\w*f\w*`, String.raw`(?<![\w.\/-])-\w*f\w*r\w*`,
    ],
    classes: [
      { re: /[\w.\/-]/i, test: isFlagGuardCode },
      { re: /\w/i, test: isAsciiWordCode },
      { re: /r/i, test: isLetterRCode },
      { re: /f/i, test: isLetterFCode },
    ],
    make: (text) => new RecursiveForceDeleteFinder(text),
  },
  {
    row: /\brm\b[^|;&\n]*\s(?:-\w+\s+)*(?:\/|~|\$HOME|\/\*|\*|\.\/\*|\.\/|\.)(?:\s|$)/i,
    lead: RM_WORD_LEAD,
    sep: RM_SEP,
    pieces: [RM_ROOT_TARGET.source, String.raw`\s(?:-\w+\s+)*`],
    classes: [
      { re: /\w/i, test: isAsciiWordCode },
      { re: /\s/i, test: isJsSpaceCode },
    ],
    make: (text) => new DeleteRootOrHomeFinder(text),
  },
  {
    row: /\b(?:base64|openssl|xxd|cat|http)\b[^\n|]*\|(?:[^\n|]*\|)*\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:bash|sh|zsh|ksh|python\d?|perl|ruby|node)\b(?:\s+-)?\s*(?:[;&|\n]|$)/i,
    lead: DECODE_LEAD,
    sep: DECODE_SEP,
    // In the row's order: LEAD and these are the whole row.
    pieces: [
      String.raw`[^\n|]*\|(?:[^\n|]*\|)*`, String.raw`\s*(?:\w+=\S*\s+)*`, DECODE_SHELL.source,
      String.raw`(?:\s+-)?\s*(?:[;&|\n]|$)`,
    ],
    classes: [
      { re: /\w/i, test: isAsciiWordCode },
      { re: /\s/i, test: isJsSpaceCode },
      { re: /[;&|\n]/i, test: isEndMarkCode },
    ],
    make: (text) => new DecodePipeToShellFinder(text),
  },
];

/** Table row regex -> its finder. Filled after the tables, below. */
const ROW_FINDERS = new Map<RegExp, RowFinderSpec>();

/** A linear search for `p` over `text`, or null when the row has none. */
function rowScanFor(p: Pattern, text: string): RowExec | null {
  const a = ROW_SCANS.get(p.re);
  if (a) return new RowScan(a, text);
  const assigned = ASSIGNED_ROWS.get(p.re);
  if (assigned) return new AssignedCommandFinder(assigned, text);
  const f = ROW_FINDERS.get(p.re);
  return f ? f.make(text) : null;
}

/** `text.match(p.re)` for a non-global row. */
function rowMatch(p: Pattern, text: string): RegExpMatchArray | null {
  const scan = rowScanFor(p, text);
  return scan ? scan.exec(0) : text.match(p.re);
}

/** `text.matchAll(g)` over a row's scan: every match, left to right. */
function* rowScanAll(scan: RowExec): Generator<RegExpExecArray> {
  let from = 0;
  for (;;) {
    const m = scan.exec(from);
    if (m === null) return;
    yield m;
    from = m.index + m[0].length + (m[0].length === 0 ? 1 : 0);
  }
}

/** The linear search for a table row, for the test hooks; throws when it has none. */
function rowExecFor(row: RegExp, text: string): RowExec {
  const scan = rowScanFor({ re: row, signal: '' }, text);
  if (!scan) throw new Error('no linear scan for this row');
  return scan;
}

const ROW_SCAN_SPECS: RowScanSpec[] = [INSTALL_GLOBAL_SCAN, LOCAL_INSTALL_SCAN, ...SINGLE_TAIL_SCANS];

/**
 * @internal Test hooks for #519 and #1065 (not exported from the package
 * entry): the attached rows (RowScan and finder), the specs (to check every
 * hand-copied piece against its row), the search's matches for a row, a live
 * search for interleaving, and the work meter. `matchAll` mirrors
 * `text.matchAll(new RegExp(row.source, row.flags + 'g'))`.
 */
export const __rowScanForTest = {
  /** Rows searched by RowScan. */
  rows(): RegExp[] { return [...ROW_SCANS.keys()]; },
  specs(): Array<{ row: RegExp; lead: RegExp; sep: RegExp; tails: RegExp[]; verb?: RegExp }> {
    return ROW_SCAN_SPECS.map(({ row, lead, sep, tails, verb }) => ({ row, lead, sep, tails, verb }));
  },
  /** Rows searched by a finder that yields the match itself (no sticky run). */
  finderRows(): RegExp[] { return [...ROW_FINDERS.keys()]; },
  finderSpecs(): Array<Omit<RowFinderSpec, 'make'>> {
    return ROW_FINDER_SPECS.map(({ row, lead, sep, pieces, classes }) => ({ row, lead, sep, pieces, classes }));
  },
  /** Rows for a command after assignments (AssignedCommandFinder). */
  assignedRows(): RegExp[] { return [...ASSIGNED_ROWS.keys()]; },
  assignedWork(): number { return assignedSteps; },
  exec(row: RegExp, text: string, from: number): RegExpExecArray | null {
    return rowExecFor(row, text).exec(from);
  },
  open(row: RegExp, text: string): { exec(from: number): RegExpExecArray | null } {
    const scan = rowExecFor(row, text);
    return { exec: (from: number) => scan.exec(from) };
  },
  matchAll(row: RegExp, text: string): RegExpExecArray[] {
    return [...rowScanAll(rowExecFor(row, text))];
  },
  meter(on: boolean): void { rowScanMeter = on; },
  /** `resumed`: searches that started past 0 (a global iteration resuming), metered only. */
  counters(): { steps: number; fallbacks: number; resumed: number } {
    return { steps: rowScanSteps, fallbacks: rowScanFallbacks, resumed: rowScanResumes };
  },
  reset(): void { rowScanSteps = 0; rowScanFallbacks = 0; rowScanResumes = 0; assignedSteps = 0; },
};

for (const spec of ROW_SCAN_SPECS) {
  for (const p of [...CATASTROPHIC, ...DANGEROUS, ...SENSITIVE]) {
    if (p.re.source !== spec.row.source || p.re.flags !== spec.row.flags) continue;
    ROW_SCANS.set(p.re, {
      spec,
      sticky: new RegExp(p.re.source, p.re.flags + 'y'),
      global: new RegExp(p.re.source, p.re.flags + 'g'),
    });
  }
}
for (const spec of ROW_FINDER_SPECS) {
  for (const p of [...CATASTROPHIC, ...DANGEROUS, ...SENSITIVE]) {
    if (p.re.source === spec.row.source && p.re.flags === spec.row.flags) ROW_FINDERS.set(p.re, spec);
  }
}

for (const p of [...CATASTROPHIC, ...DANGEROUS, ...SENSITIVE]) attachAssignedRow(p.re);

const isGitPushSignal = (signal: string): signal is GitPushSignal => Object.hasOwn(TYPED_GIT_PROPOSAL, signal);
/** DANGEROUS without what proposes a push setting. */
const TYPED_DANGEROUS: Pattern[] = DANGEROUS.map(p => (isGitPushSignal(p.signal) && p.re !== HIDDEN_GIT_VERB_RE
  ? { re: new RegExp(TYPED_GIT_PROPOSAL[p.signal], 'i'), signal: p.signal } : p));
const dangerousRows = (): Pattern[] => (gitReading?.typedOnly ? TYPED_DANGEROUS : DANGEROUS);

function firstMatch(patterns: Pattern[], text: string): string | null {
  for (const p of patterns) {
    const scan = rowScanFor(p, text);
    if (scan ? scan.exec(0) !== null : p.re.test(text)) return p.signal;
  }
  return null;
}
function allMatches(patterns: Pattern[], text: string): string[] {
  return patterns.filter(p => p.re.test(text)).map(p => p.signal);
}

function fmtSpan(s: string): string { return s.trim().replace(/\s+/g, ' ').slice(0, SPAN_LENGTH); }
const SPAN_LENGTH = 80;

/** Like allMatches, but also captures the matched span for actionable reason codes. */
function matchSpans(patterns: Pattern[], text: string): Array<{ signal: string; span: string }> {
  const out: Array<{ signal: string; span: string }> = [];
  for (const p of patterns) {
    // The global-install table regex has long lookaheads from each `npm`.
    // Avoid retrying those lookaheads for every argv token when the surface
    // has no global flag at all (the argv parser below still runs separately).
    if (p.signal === 'install-package-global' && !/(?:-g|global)/i.test(text)) continue;
    const m = rowMatch(p, text);
    if (m) out.push({ signal: p.signal, span: fmtSpan(m[0]) });
  }
  return out;
}

// ── Span classification (issue #84): mention-vs-intent, generalised ──────────
// The general mechanism that replaces the per-incident FP carve-outs (#71-73):
// before block-vs-warn, classify WHERE a dangerous pattern sits — executed shell
// code vs a quoted DATA argument vs a URL/mention — and drop matches that are
// confidently mentions. Fail-closed by construction: a match is downgraded ONLY
// when it is unambiguously a mention; anything uncertain stays 'executed'. This
// composes with (does not replace) commandScanText's comment/heredoc stripping.
// Raised from 8192 (issue #89): the classifier's whole job is now to tell a
// folded script's SOURCE from a shell command, and a real script is routinely
// larger than 8KB. Everything the cap protects is still bounded — buildSpanCtx
// is one linear pass, classification is a range lookup, and MAX_CLASSIFY_ITERS
// bounds the per-pattern re-scan. Over the cap the guard still fails CLOSED
// (unclassified = executed), so a huge input can only ever gate more, not less.
const SPAN_CLASSIFY_CAP = 32_768;
// A URL token ends at a shell WORD/STATEMENT boundary, not just whitespace —
// `\S+` would swallow a `;`/`&`/`|`-chained executed command straight into the
// "URL" (adversarial review: `curl https://x/a;rm${IFS}-rf${IFS}/`). Excluding
// the shell-active metacharacters keeps the token to the actual URL.
const RE_URL_TOKEN = /https?:\/\/[^\s;&|<>()`'"\\]+/gi;
// `eval` can re-run ANY captured text, wherever it came from, so it stays a
// global fail-closed switch: with `eval` anywhere in the command, no quoted span
// is downgraded. (`x="rm -rf /"; eval $x`.)
//
// The other three reactivators the old blunt `CMD_REACTIVATOR` also tested for —
// `$(…)`, backticks and `$VAR` — are NOT global switches any more (issue #89).
// They disabled the #84 classifier on essentially every real command, because a
// command substitution somewhere in a long compound line has nothing to do with
// whether a quote three statements earlier is data. They are replaced by two
// precise, local rules that cover exactly the same adversarial cases:
//
//   1. A substitution span INSIDE a quote is excised from that quote's data
//      range, so `echo "$(rm -rf /)"` and ``echo "`rm -rf /`"`` stay executed.
//   2. A quote that is itself INSIDE a substitution is never data, so
//      `Y=$(echo "rm -rf /")` — whose output can be re-expanded — stays executed.
//
// A quote in ASSIGNMENT position (`VAR="rm -rf /"`) is likewise never data, so
// `VAR="rm -rf /" && $VAR` stays executed. Together these are strictly tighter
// than the old switch on the adversarial floor and vastly more precise on real
// commands.
const EVAL_REACTIVATOR = /\beval\b/;
// Commands whose QUOTED arguments are pure DATA — they cannot execute the quote.
// This is an ALLOWLIST, deliberately, not a denylist of interpreters: a quote is
// downgraded ONLY when its statement's command word is a recognised data command,
// so a novel/unknown executable defaults to EXECUTED and can never fail open on
// an unrecognised quoted-content runner (`ssh host "…"`, `docker run … sh -c "…"`,
// `su - u -c "…"`, `flock -c "…"`, `chroot … sh -c "…"` all stay executed). Matched
// against the statement prefix after stripping env-assignments/sudo. Extensible —
// the follow-on audit-mined allowlist (#84 rec #5) would feed this set.
// `git grep` / `git log` join the read-only search verbs (issue #89): a pattern
// argument to a searcher is the thing being LOOKED FOR, never run. `sed` and
// `awk` are deliberately excluded — `s///e` and `system()` execute their data.
const DATA_COMMAND = /^(?:grep|egrep|fgrep|zgrep|rg|ripgrep|ag|ack|ug|ugrep|pt|echo|printf|jq|git\s+(?:commit|tag|stash|grep|log)\b)/i;

/**
 * The exception to `git log`/`git grep`'s quoted-argument-is-data rule.
 *
 * A pattern argument to a searcher is the thing being looked for. `--output=`
 * and `--ext-diff` are not patterns: one names a file the stage WRITES, the
 * other a program it runs. Quoting one of them therefore turned a write into a
 * data mention, and the path rules dropped the signal entirely (#522 r2).
 * Narrow on purpose — only those two long forms, only on a `git` statement, in
 * either of the two spellings (glued value inside the quote, or the flag in the
 * prefix with the path quoted after it).
 */
function gitQuotedArgIsWriteFlag(bare: string, quoted: string): boolean {
  if (!/^git\s/i.test(bare)) return false;
  return /(?:^|\s)--(?:output|ext-diff)\b/i.test(bare) || /^--(?:output|ext-diff)\b/i.test(quoted);
}

// Long-form flags whose value is human TEXT, for any command (issue #89 classes
// 3 and 7). `openclaw message send --text "…"`, `gh pr comment --body "…"` and
// `gh issue create --title/--body "…"` were gated — and, for a body quoting
// `rm -rf /`, HARD-DENIED — because the guard scanned the message the operator
// was sending as if it were the command they were running. Issue #89 records
// this class blocking the operator while filing #89 itself.
//
// Only long forms are admitted. Short flags are ambiguous across tools (`-m` is
// python's module selector, docker's memory limit, git's message) and `-d`/`-F`
// carry an actual network payload, which is egress and must stay gated.
const TEXT_FLAG = /(?:^|\s)--(?:text|body|message|comment|description|title|content|caption|note|summary|prompt|subject)(?:=|\s+)$/i;

// A command that can EXECUTE an argument. A text-flag value under one of these
// gets no pass — this is a belt-and-braces denylist on top of the fact that no
// interpreter takes `--text`, so a novel `--text`-accepting executor cannot be
// smuggled in. Matched against the statement's command word.
const EXEC_COMMAND_WORD =
  /^(?:bash|sh|zsh|ksh|dash|ash|python[\d.]*|node|nodejs|ruby|perl|php|eval|exec|source|ssh|scp|docker|podman|kubectl|nsenter|chroot|busybox|xargs|find|flock|watch|make|awk|sed|su|runuser|systemd-run|at|batch)$/i;

// Anything that hands a string to a shell / evaluator from inside interpreter
// source. Deliberately GENEROUS — a false hit here only means the region is
// scanned more strictly (fail-closed), while a miss would let a literal that IS
// executed be dropped. `getattr(`/`__import__` are included because they are the
// standard ways to reach `os.system` without naming it.
const SHELL_OUT_SINK =
  /\bos\.(?:system|popen|exec\w*|spawn\w*|posix_spawnp?)\b|\bsubprocess\b|\bPopen\b|\bpopen\b|\bcheck_(?:call|output)\b|\bgetoutput\b|\bgetstatusoutput\b|shell\s*=\s*True|\bcommands\.\w|\bpty\.\w|\b__import__\b|\bgetattr\s*\(|\b(?:exec|eval)\s*\(|child_process|\bexecSync\b|\bexecFileSync\b|\bspawnSync\b|\bexecFile\b|\bnew\s+Function\b|\bsystem\s*\(|\bqx[({[/]|\bIPC::|%x[({[]|\bshell_exec\b|\bpassthru\b|\bproc_open\b/;
/**
 * #444 -- a bare backtick in a PYTHON docstring or comment is Markdown prose,
 * not a shell-out sink. It was in SHELL_OUT_SINK for every language, so
 * python3 repair.py whose docstring said "re-run after <global install>" was
 * hard-denied unattended -- the very script that repairs a broken install.
 * The backtick alternative is removed from SHELL_OUT_SINK and re-added per
 * language here.
 *
 * Languages where a backtick EXECUTES keep the any-backtick sink: Ruby, Perl,
 * PHP. JavaScript also keeps it -- deliberately. A JS TAGGED template
 * (zx / execa $) executes, and five review rounds showed that telling a tag
 * from an inert literal needs a real lexer (trivia, Unicode identifiers,
 * member-keywords, nested interpolation, comment-embedded fake openers). Until
 * that lexer exists, JS behaviour is byte-identical to before this change:
 * any backtick arms the sink. Relaxing JS is a recorded follow-up, not a
 * partial heuristic that reviewers can keep breaking.
 *
 * Only languages with NO backtick execution semantics are relaxed: Python
 * (the #444 shape). Shell regions are a different path and untouched.
 */
const BACKTICK_EXEC_LANGS = new Set<ScriptLang>(['ruby', 'perl', 'php', 'node']);
/**
 * @param folded true ONLY for a script folded from DISK (the #444 shape:
 *   `python3 scripts/patch_x.py`). Disk bytes are never expanded by the
 *   invoking shell, so a backtick in Python prose there is inert text.
 *   Everything that lives in the command itself -- inline -c programs,
 *   heredocs of any delimiter, write-then-run bodies -- keeps the
 *   any-backtick sink exactly as on main: the outer shell MAY expand it
 *   and five review rounds (r6-r10) showed the shell-quoting context cannot
 *   be proven from a partial parse. Fail closed there.
 */
function hasShellOutSink(text: string, lang: ScriptLang, folded = false): boolean {
  if (SHELL_OUT_SINK.test(text)) return true;
  if (!text.includes('`')) return false;
  return !folded || BACKTICK_EXEC_LANGS.has(lang);
}
/** How each interpreter language delimits comments and string literals. */
interface ScriptLangRules {
  lineComment: readonly string[];
  blockComment?: readonly [string, string];
  /** Quote delimiters, longest first so `"""` wins over `"`. */
  quotes: readonly string[];
  /** Backslash escapes inside these quote delimiters. */
  escapes: boolean;
  /** The language has `/…/flags` regex literals (JS). */
  regexLiterals?: boolean;
}
/** Characters after which a `/` in JS starts a REGEX literal, not a division. */
const JS_REGEX_POSITION = /[=(,:[!&|?{};+\-*%~^<>]$/;
const SCRIPT_LANG_RULES: Record<Exclude<ScriptLang, 'sh'>, ScriptLangRules> = {
  // Ruby/Perl/PHP backticks EXECUTE a shell command, so they are never listed as
  // quote delimiters — their contents stay `executed`, which is the point.
  python: { lineComment: ['#'], quotes: ['"""', "'''", '"', "'"], escapes: true },
  node: { lineComment: ['//'], blockComment: ['/*', '*/'], quotes: ['"', "'", '`'], escapes: true, regexLiterals: true },
  ruby: { lineComment: ['#'], quotes: ['"', "'"], escapes: true },
  perl: { lineComment: ['#'], quotes: ['"', "'"], escapes: true },
  php: { lineComment: ['//', '#'], blockComment: ['/*', '*/'], quotes: ['"', "'"], escapes: true },
};
/**
 * The only bytes that can OPEN a comment or a literal in each language.
 *
 * Every branch of `scriptDataRanges`'s scan keys off one of these, so a byte in
 * none of them cannot start any of them and the loop can skip it with a single
 * Set lookup instead of two `Array.find` closures and ~8 `startsWith` calls.
 * Since #532 the pass runs twice over every folded interpreter source — once to
 * blank its comments, once to classify its spans — so trimming its per-byte
 * work pays twice. Measured on the 256 KB `MAX_FOLDED_BYTES` worst case:
 * 44.4ms without this early-out, 41.2ms with it.
 */
const SCRIPT_SCAN_STARTERS = ((): Record<Exclude<ScriptLang, 'sh'>, ReadonlySet<string>> => {
  const out = {} as Record<Exclude<ScriptLang, 'sh'>, ReadonlySet<string>>;
  for (const key of Object.keys(SCRIPT_LANG_RULES) as Array<Exclude<ScriptLang, 'sh'>>) {
    const rules = SCRIPT_LANG_RULES[key];
    out[key] = new Set([
      ...rules.lineComment.map(c => c[0]!),
      ...(rules.blockComment ? [rules.blockComment[0][0]!] : []),
      ...rules.quotes.map(q => q[0]!),
      ...(rules.regexLiterals ? ['/'] : []),
    ]);
  }
  return out;
})();

/**
 * A contiguous slice of the scan surface and what KIND of text it is.
 *
 * `sh` regions are shell command text — every rule in this file is written for
 * them and they are scanned exactly as before. A non-`sh` region is interpreter
 * SOURCE folded in by #138: its lines are not shell statements and its string
 * literals are not commands unless the region shells out.
 */
interface ScanRegion {
  start: number;
  end: number;
  lang: ScriptLang;
  /** The region hands a string to a shell/evaluator somewhere. */
  hasSink: boolean;
  /**
   * The region's text came from a FILE the guard folded in (#138), not from the
   * command the caller wrote. Only these get the catastrophic→dangerous payload
   * downgrade: an inline `python3 -c '…'` / heredoc body is the exec surface the
   * caller authored and is the classic RCE vector, so a shell-out sink there
   * keeps its literals `executed` exactly as before (#84's adversarial floor).
   */
  folded: boolean;
  /**
   * #184 — path of the folded file this region was read from (as invoked /
   * resolved). Absent for inline command / heredoc / -c program regions.
   */
  sourcePath?: string;
  /**
   * #184 — invocation chain from the root command's script to this file,
   * e.g. `scripts/github-backup.sh → resilience/sync-code-backup.sh`.
   */
  chain?: string;
}

/**
 * One non-command range inside an interpreter-source region.
 *
 * `comment` separates the two kinds the callers must treat differently. A
 * string literal can still reach a shell — that is what a sink argument IS — so
 * it is only ever DEMOTED. A comment cannot: no interpreter passes it to
 * anything, so nothing downstream may read it as a command (#532).
 */
interface ScriptDataRange {
  range: [number, number];
  comment: boolean;
}

/** Comment and string-literal CONTENT ranges inside one interpreter-source region. */
function scriptDataRanges(text: string, region: ScanRegion): ScriptDataRange[] {
  if (region.lang === 'sh') return [];
  const rules = SCRIPT_LANG_RULES[region.lang];
  const out: ScriptDataRange[] = [];
  let i = region.start;
  const end = region.end;
  const startsWith = (at: number, s: string): boolean => text.startsWith(s, at);
  const starters = SCRIPT_SCAN_STARTERS[region.lang];

  while (i < end) {
    // Ordinary code byte: it opens nothing, so none of the branches below can
    // fire. Checked first because it is the overwhelming majority of a file.
    if (!starters.has(text[i]!)) { i++; continue; }
    const lc = rules.lineComment.find(c => startsWith(i, c));
    if (lc !== undefined) {
      // JS line comments also end at CR / LS / PS, not only LF. Ending only
      // at LF made `// harmless\rexecSync(...)` look like one comment, and
      // #532 blanking then deleted the executed call (GPT-6 r1).
      let stop = end;
      for (let j = i + lc.length; j < end; j++) {
        const c = text[j];
        if (c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029') { stop = j; break; }
      }
      out.push({ range: [i, stop], comment: true });
      i = stop;
      continue;
    }
    if (rules.blockComment && startsWith(i, rules.blockComment[0])) {
      const close = text.indexOf(rules.blockComment[1], i + rules.blockComment[0].length);
      const stop = close < 0 || close > end ? end : close + rules.blockComment[1].length;
      out.push({ range: [i, stop], comment: true });
      i = stop;
      continue;
    }
    // A JS `/…/flags` regex literal is data too — the operator's own guard-regex
    // probes (`node -e "const re = /curl.*\| *sh/i"`) were being read as the
    // commands they describe. `//` and `/*` are handled above, and the `/` only
    // opens a regex in expression position, so a division is never swallowed.
    if (rules.regexLiterals && text[i] === '/') {
      // Look BACK a bounded number of characters for the preceding token — never
      // slice the whole prefix, which would make this O(n²) over a `/`-dense
      // program (measured: a 20k one-liner of regex literals hung the scan).
      let k = i - 1;
      while (k >= region.start && (text[k] === ' ' || text[k] === '\t' || text[k] === '\n' || text[k] === '\r')) k--;
      const prev = k < region.start ? '' : text[k];
      const isReturn = k >= region.start + 5 && text.startsWith('return', k - 5);
      if (prev === '' || JS_REGEX_POSITION.test(prev) || isReturn) {
        let j = i + 1;
        let inClass = false;
        while (j < end) {
          const c = text[j];
          if (c === '\\') { j += 2; continue; }
          if (c === '\n') break;                       // unterminated — not a regex after all
          if (c === '[') inClass = true;
          else if (c === ']') inClass = false;
          else if (c === '/' && !inClass) break;
          j++;
        }
        if (j < end && text[j] === '/') {
          out.push({ range: [i + 1, j], comment: false });
          i = j + 1;
          continue;
        }
      }
    }
    const q = rules.quotes.find(d => startsWith(i, d));
    if (q !== undefined) {
      const contentStart = i + q.length;
      let j = contentStart;
      while (j < end) {
        if (rules.escapes && text[j] === '\\') { j += 2; continue; }
        if (startsWith(j, q)) break;
        j++;
      }
      // An unterminated literal runs to the end of the region — treat the rest
      // as literal, which is what the interpreter would report as a syntax error
      // anyway and is the conservative read for a truncated fold.
      out.push({ range: [contentStart, Math.min(j, end)], comment: false });
      i = Math.min(j + q.length, end);
      continue;
    }
    i++;
  }
  return out;
}

/** Spaces to overwrite a comment with, sized for the common one-line case. */
const BLANKING_PAD = ' '.repeat(512);

/**
 * Blank the COMMENT bytes of an interpreter source folded from disk (#532).
 *
 * Every other byte — code, string literals, regex literals — is preserved
 * exactly, so nothing an interpreter can execute leaves the surface. Only what
 * it discards does.
 *
 * Length is preserved to the byte (newlines kept, everything else spaced out)
 * because the fold's `ScanRegion` offsets, the #184 `file:line` provenance and
 * the evidence spans are all indices into this text. A shorter string would
 * silently renumber all three.
 *
 * Safe only for DISK bytes: the invoking shell never expands them. Inline
 * programs are the caller's own text and keep every comment (#444's floor).
 *
 * Cost, measured on this box at the global `MAX_FOLDED_BYTES` worst case of
 * 256 KB: 22ms when the file holds no comment at all (it leaves on the
 * `includes` scan, against a 20ms pre-#532 baseline) and 41ms when half the
 * file is prose. The lexer pass is nearly all of it — the rewrite is a
 * pad-and-join, because a regex per comment cost 14ms of that on its own.
 */
/**
 * #1077 case 1: blank the DOCSTRINGS of a Python source folded from disk, the
 * same length-preserving way #532 blanks its comments, so a usage block naming
 * `~/.shieldcortex/config.json` or `python3 scripts/x.py` is prose, not access
 * and not an invocation. Two gates, both fail closed: on any doubt nothing is
 * blanked and the source keeps its whole pre-#1077 scan surface.
 *
 * 1. TOKENISED, not pattern-matched (review r1: a line-anchored regex took a
 *    CLOSING delimiter for an opening one and blanked the real `open()` that
 *    sat between two literals). `pythonStandaloneDocstrings` walks the source
 *    the way Python's tokenizer does — string prefixes, single and triple
 *    quotes, escapes, bracket depth, backslash continuations — and accepts a
 *    triple-quoted literal only when it is a whole logical line on its own:
 *    bracket depth 0, nothing but indentation before its opening quotes on a
 *    line that starts a new logical line, nothing but spaces after its closing
 *    quotes up to the newline. Such a literal cannot be an operand, an argument
 *    or one half of an implicit concatenation. Anything the walk cannot read
 *    with certainty aborts the whole pass: an unterminated literal, an unknown
 *    prefix, a stray backslash, an unbalanced bracket, or an f-/t-string whose
 *    replacement field holds a quote, backslash or `#` (PEP 701 lets a field
 *    reuse the outer quote, where a simple walk and Python disagree).
 *
 * 2. NO IN-MEMORY READBACK in the code that remains. Python keeps a docstring
 *    (`__doc__`, the code object's constants) and a sink can reach it without
 *    ever spelling it (review r1: `globals()['__'+'doc__']`,
 *    `getattr(inspect, 'get'+'doc')`). So this is not a denylist of readback
 *    spellings: blanking is refused when the code — everything but the
 *    docstrings, string literals included — holds ANY `__` other than
 *    `__name__`/`__main__`/`__init__`/`__future__`; ANY dynamic name or
 *    attribute lookup (`getattr`, `globals`, `locals`, `vars`, `dir`, `eval`,
 *    `exec`, builtin `compile`, `format`, `attrgetter` …); frame or code-object
 *    access; a way to read a parser's help text back or capture stdout; a
 *    self-path (`argv`, `/proc/`, a `.py` literal) or stdin; or an import
 *    outside a small stdlib set that exposes no docstring (`inspect`, `pydoc`,
 *    `doctest`, `functools`, `types`, `io`, every third-party package —
 *    `click`, `docopt`, `fire` read docstrings themselves — are all out).
 *
 *    NO EXEMPTION, argparse included (review r2). `description=__doc__` is a
 *    `__` like any other, so a script that hands its docstring to argparse
 *    keeps that docstring on the scan surface. r1 exempted that one keyword,
 *    which made the gate a denylist of the ways argparse hands the text back
 *    (`_get_kwargs()`, `repr(ap)`), of the ways `argparse.ArgumentParser` can
 *    be rebound (an annotated or tuple-target assignment, a backslash before
 *    `=`, `ArgumentParser.__init__ = …`) and of the ways fd 1 can be moved
 *    before `-h` prints it (`os.close(1 + 0)`, `os.closerange(1, 2)`); every
 *    round found the next spelling. The owner's route for such a script is
 *    the pin (`shieldcortex allowlist add`). The help-text and stdout terms
 *    above are kept as defence in depth; none is load-bearing.
 *
 * RESIDUAL, the class #532 already carries for comments: a script that opens
 * its OWN file through a path this gate cannot see (a split literal of its own
 * name, a glob) reads a docstring back from disk exactly as it could read a
 * comment there. #1077 adds no reach #532 does not already have.
 *
 * A docstring holding a URL (`://`) is never blanked: egress evidence keeps
 * its pre-#1077 surface. Disk bytes only; inline `-c` programs are never
 * passed here.
 */
const PY_DOC_SAFE_IMPORTS = new Set([
  '__future__', 'argparse', 'base64', 'collections', 'configparser', 'copy', 'csv', 'dataclasses',
  'datetime', 'enum', 'errno', 'fnmatch', 'getpass', 'glob', 'gzip', 'hashlib', 'http', 'itertools',
  'json', 'logging', 'math', 'os', 'pathlib', 'platform', 'queue', 'random', 're', 'shlex', 'shutil',
  'signal', 'socket', 'sqlite3', 'stat', 'struct', 'subprocess', 'sys', 'tarfile', 'tempfile',
  'textwrap', 'threading', 'time', 'typing', 'urllib', 'uuid', 'zipfile', 'zlib',
]);
const PY_DOC_ALLOWED_DUNDER_RE = /\b__(?:name|main|init|future)__\b/g;
const PY_DOC_READBACK_RE = new RegExp([
  '__',
  String.raw`\b(?:getattr|setattr|delattr|attrgetter|methodcaller|globals|locals|vars|eval|exec|execfile|format|format_map|breakpoint)\b`,
  String.raw`(?<![.\w])(?:compile|dir|help|input)[ \t]*\(`,
  String.raw`\b(?:inspect|pydoc|doctest|unittest|linecache|tokenize|traceback|ast|dis|gc|ctypes|pickle|marshal|importlib|modules|_getframe|_current_frames|currentframe|exc_info|excepthook|settrace|setprofile|addaudithook|monitoring|wraps|update_wrapper)\b`,
  String.raw`\b(?:f|co|tb|gi|cr|ag)_[a-z]`,
  String.raw`\b(?:epilog|usage|formatter_class|\w*Formatter|add_text|_add_item|_join_parts|_fill_text|_format_text|_split_lines|_get_formatter|_print_message|format_help|format_usage|print_help|print_usage)\b`,
  String.raw`\.[ \t]*(?:description|epilog|usage)\b`,
  String.raw`\b(?:redirect_stdout|redirect_stderr|dup|dup2|fdopen|openpty|stdin|orig_argv|argv)\b|\.[ \t]*(?:stdout|stderr|write)[ \t]*=[^=]|\b(?:close|read)[ \t]*\([ \t]*[0-2][ \t]*[,)]`,
  String.raw`\/proc\/|\.pyw?\b`,
].join('|'));

/**
 * #1079 follow-up: the readback gate judges the names PYTHON reads, not the
 * bytes on disk. Python folds every identifier to NFKC (PEP 3131), so
 * `_<U+FF3F>doc<U+FF3F>_` IS `__doc__` (six compatibility low lines fold to
 * `_`), a fullwidth or mathematical-bold `globals` IS the builtin, and
 * `from <fullwidth inspect> import getdoc` imports `inspect`. The patterns
 * above are ASCII, so they run on folded text, never on the raw source:
 *
 * - NFKC is exactly Python's fold. It also makes a mixed spelling of an allowed
 *   dunder (`__name<U+FF3F>_`) the ASCII one, so it is judged as `__name__` is.
 * - NFKD is the same fold without composition. NFKC can compose a combining
 *   mark onto the ASCII letter before it (`getattr` + U+0301 is `getattŕ`);
 *   Python composes the same way, so that is another name, but the gate does
 *   not lean on it. NFKD never removes or moves an ASCII character, so every
 *   ASCII spelling the source holds is still there to match.
 *
 * Both views must pass. ASCII text is its own NFKC and NFKD.
 *
 * `null` (refuse the blanking) when the code holds more than 30 code points in
 * a row that can sit in one run of combining marks once decomposed
 * (`PY_DOC_MARK_RUN_RE`). Normalization reorders each such run by combining
 * class, and on an adversarial run (U+0315 x n, then U+0300 x n, inside an
 * ordinary string literal) that costs time quadratic in the run: 32 s for one
 * 256 KiB script. The test is a single linear pass made before any
 * normalization. Past the bound nothing is normalized and the docstrings keep
 * their scan surface, which is what any doubt costs here. 30 is the longest
 * run UAX #15's Stream-Safe Text Format allows. Under it, a run in the
 * decomposed text is at most 63 marks long (3 trailing the code point before
 * the run, 2 from each of the 30 in it; a code point that decomposes to a
 * starter never begins with a mark), so the reordering is linear in the
 * length of the source.
 */
function pyDocGateViews(code: string): string[] | null {
  if (/^[\x00-\x7f]*$/.test(code)) return [code];
  if (PY_DOC_MARK_RUN_RE.test(code)) return null;
  return [code.normalize('NFKC'), code.normalize('NFKD')];
}

/**
 * 31 code points in a row each of which NFKD turns into combining marks only:
 * every mark (`\p{M}`, which holds every code point of nonzero combining
 * class) and the two halfwidth katakana sound marks, U+FF9E and U+FF9F, whose
 * compatibility forms are the combining U+3099 and U+309A. No other code point
 * decomposes to marks only (every one is swept against this runtime's own
 * normalizer in docstring-blank-nfkc-1079.test.ts). Every other code point
 * contains a starter once decomposed, and a starter ends the run. Matching
 * costs at most 31 steps per code point, so it is linear.
 */
const PY_DOC_MARK_RUN_RE = /[\p{M}\uFF9E\uFF9F]{31}/u;

/**
 * A PEP 263 coding declaration makes Python decode the file with another codec
 * while the resolver hands the guard UTF-8: under utf-7 `+AF8AXw-` is `__`,
 * under latin-1 byte 0xAA is `ª` (NFKC `a`) where the guard sees U+FFFD. No
 * view of the UTF-8 text is then the program, so a declaration naming a codec
 * that does not read the file as UTF-8 refuses the blanking.
 *
 * A declaration is what CPython's tokenizer takes for one, not the word
 * `coding` anywhere (a docstring's "encoding: json" is prose, and Python reads
 * that file as UTF-8):
 *
 * - a comment that is the only thing on its line, holding `coding:` or
 *   `coding=` and then a name (`PY_CODING_COOKIE_RE`, the PEP's own pattern);
 * - on physical line 1, or on line 2 when line 1 is blank or only a comment,
 *   after a leading BOM. The first declaration found is the one Python uses.
 *
 * Physical lines are the ones Python runs the file by. compile() of the
 * bytes, `python3 file.py` and `python3 - <file.py` all split at `\r\n`, `\r`
 * and `\n` alike before looking for a declaration, so a cookie on line 3 is a
 * comment however lines 1 and 2 end (`#!x\r\r# coding: latin-1` runs as
 * UTF-8). `tokenize.detect_encoding` splits at `\n` only and would take that
 * cookie for line 1's, but no way of running the file uses it: it decodes
 * source for display (`inspect`, `linecache`, `tokenize.open`), and each of
 * those names already refuses the blanking (`PY_DOC_READBACK_RE`). A BOM with
 * a declaration other than utf-8 is a SyntaxError, so that file never runs.
 */
function pyDeclaresForeignEncoding(src: string): boolean {
  const text = src.charCodeAt(0) === 0xfeff ? src.slice(1) : src;
  for (const line of text.split(/\r\n|\r|\n/, 2)) {
    const m = line.match(PY_CODING_COOKIE_RE);
    if (m) return !pyCodecReadsUtf8(m[1]);
    if (!/^[ \t\f]*(?:#|$)/.test(line)) break;   // code on line 1: line 2 is never read
  }
  return false;
}

/** PEP 263, inside one physical line; Python's `.` crosses U+2028/U+2029, which `[^\r\n]` does too. */
const PY_CODING_COOKIE_RE = /^[ \t\f]*#[^\r\n]*?coding[:=][ \t]*([-\w.]+)/;

/**
 * Codec names that make Python read the file as UTF-8 does: the tokenizer's
 * own spelling (the first 12 characters lowercased with `_` as `-`, equal to
 * `utf-8` or starting `utf-8-`, so `UTF_8`, `utf-8-unix` and `utf-8-sig`),
 * then `codecs.lookup`, whose aliases for `utf_8` and `ascii` are listed
 * below (Python 3.9 to 3.14 agree). An ASCII file reads the same under both,
 * and ASCII rejects any other byte. Latin-1, UTF-7, UTF-16 and every other
 * codec are foreign.
 */
function pyCodecReadsUtf8(name: string): boolean {
  const head = name.slice(0, 12).toLowerCase().replace(/_/g, '-');
  if (head === 'utf-8' || head.startsWith('utf-8-')) return true;
  // codecs.lookup: lowercase, each run of `-`/`_` one `_`, none at either end.
  const norm = name.toLowerCase().replace(/[-_]+/g, '_').replace(/^_|_$/g, '');
  return PY_UTF8_CODEC_MODULES.has(norm) || PY_UTF8_CODEC_ALIASES.has(norm) || PY_UTF8_CODEC_ALIASES.has(norm.replace(/\./g, '_'));
}
const PY_UTF8_CODEC_MODULES = new Set(['utf_8', 'ascii']);
const PY_UTF8_CODEC_ALIASES = new Set([
  'u8', 'utf', 'utf8', 'utf8_ucs2', 'utf8_ucs4', 'cp65001',
  '646', 'ansi_x3.4_1968', 'ansi_x3.4_1986', 'ansi_x3_4_1968', 'cp367', 'csascii', 'ibm367',
  'iso646_us', 'iso_646.irv_1991', 'iso_ir_6', 'us', 'us_ascii',
]);

/**
 * Every top-level module the code imports is in `PY_DOC_SAFE_IMPORTS`.
 * `code` is logical lines (`pyLogicalLines`), so a statement ends at `;` or
 * at a line break that no code backslash joins, `\r` included (review r3 of
 * #1093): ending it at `\n` only read a CR-only file's first import as
 * running to the end of the file, so `import os\rimport click` checked `os`
 * alone once a CR-ended docstring could be blanked.
 */
function pyImportsAreDocSafe(code: string): boolean {
  const FROM_RE = /\bfrom[ \t]+([\w.]+)[ \t]+import\b(?:[ \t]*\([^)]*\)|[^\r\n;]*)/g;
  for (const m of code.matchAll(FROM_RE)) if (!PY_DOC_SAFE_IMPORTS.has(m[1].split('.')[0])) return false;
  for (const m of code.replace(FROM_RE, ' ').matchAll(/\bimport\b([^\r\n;]*)/g)) {
    for (const part of m[1].split(',')) {
      const name = part.trim().split(/\s+/)[0] ?? '';
      if (!PY_DOC_SAFE_IMPORTS.has(name.split('.')[0])) return false;
    }
  }
  return true;
}

/**
 * The gate's text as Python's logical lines (review r4 of #1093). `gaps` is
 * what `pythonStandaloneDocstrings` read as a token gap in code, in order:
 * each `\` that is an explicit line join, and each form feed. Python deletes
 * a join's backslash and the break after it (`\r\n`, `\r`, `\n`) and reads
 * one statement, and no token spans the join, so it separates tokens as a
 * space does; a form feed between tokens is whitespace too. Each becomes one
 * space here, so that the import and from scans and the readback terms that
 * allow only spaces and tabs between tokens (`help (`, `.stdout =`) read the
 * statement Python runs: read by physical line, `import os \<break>as os,
 * click` checked `os` alone and `help \<break>(main)` was no call, while the
 * same-line spellings are held.
 *
 * Only those offsets change (review r4 of #1096). A backslash in a comment
 * is comment text, and the comment still ends at the break; in a string it
 * is part of the literal. Joined anyway, `import os # \` then `import click`
 * read as one import of `os`, and `# help \` then `(42))` as a call. A form
 * feed in a comment or a string separates no tokens either: rewritten,
 * `# from<FF>os<FF>import (` read as a from-import whose parenthesised list
 * swallowed the next line's `import click`. That includes an f- or t-string's
 * format spec, the text after the `:` that ends a replacement field's
 * expression (review r5 of #1096): Python hands `from<FF>os<FF>import (` in
 * `f"{when:from<FF>os<FF>import (}"` to `format()` as it stands. Every other
 * byte is left as Python reads it, so mid-line comments keep their scan
 * surface (#532).
 *
 * It runs before NFKC (`pyDocGateViews`), so only U+005C joins. NFKC also
 * turns a fullwidth or small reverse solidus into `\`, but Python rejects
 * those outside a string. A space is a starter, so it never lengthens a run
 * of combining marks. One forward splice: linear.
 *
 * With `cuts`, the joins inside string literals, those go without a space.
 */
function pyLogicalLines(code: string, gaps: readonly number[], cuts: readonly number[] = []): string {
  if (gaps.length + cuts.length === 0) return code;
  const parts: string[] = [];
  const inString = new Set(cuts);
  let cursor = 0;
  for (const at of cuts.length === 0 ? gaps : [...gaps, ...cuts].sort((a, b) => a - b)) {
    parts.push(code.slice(cursor, at), inString.has(at) ? '' : ' ');
    cursor = at + 1 + (code[at] === '\\' ? pyLineBreakLength(code, at + 1) : 0);
  }
  parts.push(code.slice(cursor));
  return parts.join('');
}

/** An f-string field past its expression: in its format spec (`pythonStandaloneDocstrings`). */
const FORMAT_SPEC = -1;

/**
 * `[start, end)` of each triple-quoted literal that is a whole logical line by
 * itself (see `blankPythonDocstrings`); `null` when the walk is not certain it
 * reads the source as Python would.
 *
 * Lines are Python's physical lines, the ones `pyDeclaresForeignEncoding`
 * reads (review r3 of #1093): Python reads the whole file with universal
 * newlines, so `\r\n`, `\r` and `\n` each end a line, a comment and a
 * standalone docstring, and `\` before any of them is one continuation. A
 * walk that ended lines at `\n` only held a CR-ended helper its LF spelling
 * relieves; Python runs both alike.
 *
 * `gaps` receives, in order, the offset of each token gap the walk reads as
 * code (`pyLogicalLines`): a `\` that joins two physical lines, and a form
 * feed between tokens or in the expression of an f- or t-string's
 * replacement field. Never one in a comment or a string literal, and never
 * one in a format spec: a `:` outside any bracket of the expression (`:=`
 * included, which Python reads as a spec starting `=`) begins literal text,
 * where only a nested `{…}` is code again and `}` ends the field.
 * `cuts` receives the offset of each `\` in front of a line break in a string literal
 * that isn't raw: Python takes both away there.
 */
function pythonStandaloneDocstrings(src: string, gaps: number[], cuts: number[] = []): Array<[number, number]> | null {
  const found: Array<[number, number]> = [];
  const n = src.length;
  let depth = 0;
  let lineStart = true;           // only indentation since a logical-line break at depth 0
  let i = 0;
  while (i < n) {
    const c = src[i];
    if (c === '\n' || c === '\r') { if (depth === 0) lineStart = true; i++; continue; }
    if (c === ' ' || c === '\t' || c === '\f') { if (c === '\f') gaps.push(i); i++; continue; }
    if (c === '#') { while (i < n && src[i] !== '\n' && src[i] !== '\r') i++; continue; }
    if (c === '\\') {
      const skip = pyLineBreakLength(src, i + 1);
      if (!skip) return null;
      gaps.push(i);
      i += 1 + skip; continue;    // joins two physical lines: neither starts nor ends a logical one
    }
    if (c === '(' || c === '[' || c === '{') { depth++; lineStart = false; i++; continue; }
    if (c === ')' || c === ']' || c === '}') { if (--depth < 0) return null; lineStart = false; i++; continue; }
    let j = i;
    while (j < n && /\w/.test(src[j])) j++;
    const q = src[j];
    if (q !== '"' && q !== "'") { lineStart = false; i = j > i ? j : i + 1; continue; }
    const prefix = src.slice(i, j).toLowerCase();
    if (prefix && !/^[rubft]{1,2}$/.test(prefix)) return null;
    const triple = src.startsWith(q + q + q, j);
    const delim = triple ? q + q + q : q;
    const fmt = /[ft]/.test(prefix);
    let k = j + delim.length;
    // The open replacement fields, innermost last: how many brackets are open
    // in the field's expression, or FORMAT_SPEC once its spec has begun.
    const fields: number[] = [];
    let close = -1;
    while (k < n) {
      const ch = src[k];
      if (fmt && fields.length > 0) {
        if (ch === '"' || ch === "'" || ch === '\\' || ch === '#') return null;
        const top = fields.length - 1;
        const open = fields[top];
        if (open === FORMAT_SPEC) {         // literal text: only a nested field is code
          if (ch === '{') fields.push(0);
          else if (ch === '}') fields.pop();
        } else if (ch === '\f') gaps.push(k);   // the expression is code
        else if (ch === ':' && open === 0) fields[top] = FORMAT_SPEC;   // `:=` too, as in Python
        else if (ch === '(' || ch === '[' || ch === '{') fields[top] = open + 1;
        else if (ch === ')' || ch === ']' || ch === '}') {
          if (open > 0) fields[top] = open - 1;
          else if (ch === '}') fields.pop();
          else return null;
        }
        k++;
        continue;
      }
      if (ch === '\\') {
        const skip = pyLineBreakLength(src, k + 1);
        if (skip && !prefix.includes('r')) cuts.push(k);
        k += 1 + (skip || 1); continue;
      }
      if (!triple && (ch === '\n' || ch === '\r')) return null;
      if (fmt && ch === '{') { if (src[k + 1] === '{') { k += 2; continue; } fields.push(0); k++; continue; }
      if (src.startsWith(delim, k)) { close = k; break; }
      k++;
    }
    if (close < 0) return null;
    const end = close + delim.length;
    if (triple && lineStart && depth === 0 && (prefix === '' || prefix === 'r' || prefix === 'u')) {
      let e = end;
      while (e < n && (src[e] === ' ' || src[e] === '\t')) e++;
      if (e >= n || pyLineBreakLength(src, e)) found.push([i, end]);
    }
    lineStart = false;
    i = end;
  }
  return depth === 0 ? found : null;
}

/** Length of the Python line break at `at` (`\r\n` is 2; `\r`, `\n` are 1), else 0. */
function pyLineBreakLength(src: string, at: number): number {
  if (src[at] === '\n') return 1;
  if (src[at] !== '\r') return 0;
  return src[at + 1] === '\n' ? 2 : 1;
}

/**
 * @param src the source with its comments already blanked (#532).
 * @param asRead the file exactly as the resolver returned it. A coding
 *   declaration is a comment, so `src` no longer holds one, and the IFS
 *   rewrite (`deobfuscateIfs`) can swallow a line break, and with it a
 *   declaration on line 2. Python decodes these bytes.
 * @param onto the text to blank them in, with the offsets of `src`. With it the
 *   joins inside string literals are gone, as in the program that Python runs.
 */
function blankPythonDocstrings(src: string, lang: ScriptLang, asRead: string, onto?: string): string {
  const whole = onto ?? src;
  if (lang !== 'python' || !src || !(src.includes('"""') || src.includes("'''"))) return whole;
  if (pyDeclaresForeignEncoding(asRead)) return whole;
  const gaps: number[] = [];
  const cuts: number[] = [];
  const docs = pythonStandaloneDocstrings(src, gaps, cuts);
  if (!docs || docs.length === 0) return whole;
  let code = '';
  let cursor = 0;
  for (const [lo, hi] of docs) { code += src.slice(cursor, lo) + blankedRun(src, lo, hi); cursor = hi; }
  code += src.slice(cursor);
  const views = pyDocGateViews(pyLogicalLines(code, gaps, onto === undefined ? [] : cuts));   // `code` keeps `src`'s offsets
  if (!views) return whole;
  for (const view of views) {
    const gated = view.replace(PY_DOC_ALLOWED_DUNDER_RE, ' ');
    if (PY_DOC_READBACK_RE.test(gated) || !pyImportsAreDocSafe(gated)) return whole;
  }
  // Egress evidence is not the floor: a docstring naming a network
  // destination keeps contributing it exactly as before #1077 (the #920
  // secret-egress fixtures rely on it). Only guard-path prose is relieved.
  const blank = docs.filter(([lo, hi]) => {
    const doc = src.slice(lo, hi);
    return !doc.includes('://') && !(onto !== undefined && doc.replace(/\\(?:\r\n|\r|\n)/g, '').includes('://'));
  });
  if (onto === undefined && blank.length === docs.length) return code;
  let out = '';
  cursor = 0;
  for (const [lo, hi] of blank) { out += whole.slice(cursor, lo) + blankedRun(whole, lo, hi); cursor = hi; }
  return cursor === 0 ? whole : out + whole.slice(cursor);
}

function blankInterpreterComments(src: string, lang: ScriptLang): string {
  if (lang === 'sh' || !src) return src;
  const rules = SCRIPT_LANG_RULES[lang];
  const openers = [...rules.lineComment, ...(rules.blockComment ? [rules.blockComment[0]] : [])];
  if (!openers.some(o => src.includes(o))) return src;    // no comment can exist
  const region: ScanRegion = { start: 0, end: src.length, lang, hasSink: false, folded: true };
  const parts: string[] = [];
  let cursor = 0;
  for (const { range, comment } of scriptDataRanges(src, region)) {
    if (!comment) continue;                       // ranges arrive in order, non-overlapping
    const [lo, hi] = range;
    if (lo < cursor) continue;                    // defensive: never rewind
    // #532 r2: only blank a comment that STARTS A LINE (optional indent).
    // Mid-line // after ), a nested template, or a regex character class is
    // where this lexer's comment/regex/template heuristics disagree with the
    // language — and blanking those ranges deleted real execSync that
    // origin/main still blocked. A whole-line JS/Python comment is the
    // product bug (run-jest.mjs line 17); keep that relief, refuse the rest.
    if (!commentStartsLine(src, lo, region.start)) continue;
    parts.push(src.slice(cursor, lo));
    parts.push(blankedRun(src, lo, hi));
    cursor = hi;
  }
  if (cursor === 0) return src;                   // none of the comments were line-start
  parts.push(src.slice(cursor));
  return parts.join('');
}

/** True when pos is the first non-space/tab of its line (or of the region). */
function commentStartsLine(src: string, pos: number, regionStart: number): boolean {
  let i = pos - 1;
  while (i >= regionStart) {
    const c = src[i]!;
    if (c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029') return true;
    if (c !== ' ' && c !== '\t') return false;
    i--;
  }
  return true;
}

/** `src[a,b)` with every byte but a line break replaced by a space. */
function blankedRun(src: string, a: number, b: number): string {
  const len = b - a;
  const run = src.slice(a, b);
  // A line comment ends AT its newline, so the common case holds no line break
  // at all and can be served from the pad. The line-break search is over the
  // RUN, never the rest of the file: a whole-source `indexOf` for a character
  // that never appears re-scans to the end once per comment, which on a 256 KB
  // comment-dense fold is quadratic (measured: it doubled the whole call).
  if (len <= BLANKING_PAD.length && run.indexOf('\n') < 0 && run.indexOf('\r') < 0) {
    return BLANKING_PAD.slice(0, len);
  }
  return run.replace(/[^\n\r]/g, ' ');
}

// Precomputed mention regions for one `text`, built ONCE (O(n)) so per-match
// classification is a cheap range lookup — matchAll over a backtracking-prone
// pattern would otherwise re-scan the whole string per match (O(n³), a ReDoS).
interface SpanCtx {
  urls: Array<[number, number]>;        // [start,end) of each http(s) URL token
  dataQuotes: Array<[number, number]>;  // CONTENT ranges (open+1..close) of quotes that are pure data args
  /** #1088 r5b: `dataQuotes` plus the quotes whose data command sits behind
   *  `env [-i] [NAME=VAL…]`. Read ONLY by the rows in ENV_DATA_QUOTE_SIGNALS,
   *  so no row that predates them is relieved by the env read. */
  envDataQuotes: Array<[number, number]>;
  substitutions: Array<[number, number]>; // `$(…)` / backtick spans — executed even inside a data quote
  scriptLiterals: Array<[number, number]>; // comment + string-literal ranges in interpreter-source regions
  /** Literals whose OWN LINE calls a shell-out sink — the argument of an
   *  `os.system(…)` / `execSync(…)` is a command, not a payload. */
  sinkArgLiterals: Array<[number, number]>;
  regions: ScanRegion[];                // non-`sh` regions only; `sh` behaves exactly as before
}
// Per-pattern iteration cap: after this many mention-only occurrences with no
// executed one, fail CLOSED (keep the signal). Bounds worst-case work.
//
// The re-scan is the expensive half of classification — each extra occurrence
// is another `exec` of a bridge-heavy pattern across the whole surface. On a
// short command 64 of those are free; on a 30k quote-dense one they are not
// (measured 472ms before this budget, against ~7ms for the single-match path).
// So the budget SHRINKS as the surface grows. Cutting it early fails CLOSED —
// the signal is kept — so a large input can only ever gate more, never less.
const MAX_CLASSIFY_ITERS = 64;
const MAX_CLASSIFY_ITERS_LARGE = 6;
const LARGE_SURFACE = 8_192;
/** How far back a quote may look for its own command word / text flag. */
const QUOTE_PREFIX_CAP = 512;
/**
 * #1088 r5b (Jarvis B1): the rows whose quote-demotion also reads through an
 * `env [-i] [NAME=VAL…]` prefix, so `env FOO=1 printf 'nc -e …'` is a mention
 * for them. Every other row reads the command word exactly as before #1005:
 * on them the env read relieved `env -i echo '…' | xargs sh -c '{}'`, which
 * runs the quote. Mirrored by name in the three fallbacks.
 */
const ENV_DATA_QUOTE_SIGNALS: ReadonlySet<string> = new Set(['reverse-shell']);
const ENV_PREFIX_RE = /^env\s+(?:-i\s+|\w+=\S*\s+)*/;

function buildSpanCtx(text: string, regions: readonly ScanRegion[] = []): SpanCtx {
  const urls: Array<[number, number]> = [];
  RE_URL_TOKEN.lastIndex = 0;
  let u: RegExpExecArray | null;
  while ((u = RE_URL_TOKEN.exec(text)) !== null) urls.push([u.index, u.index + u[0].length]);

  const scriptRegions = regions.filter(r => r.lang !== 'sh');
  const scriptLiterals: Array<[number, number]> = [];
  const sinkArgLiterals: Array<[number, number]> = [];
  for (const r of scriptRegions) {
    for (const { range, comment } of scriptDataRanges(text, r)) {
      // A literal that IS a shell-out call's argument stays a command:
      // `os.system('rm -rf /')` is the textbook shape and must keep hard-
      // blocking. Attribution is by line, deliberately — it is the cheap,
      // conservative half of the problem. When it misses (the call split over
      // lines, or the string bound to a variable first) the literal falls back
      // to the payload tier, which still gates; it never becomes an allow.
      //
      // #532: a COMMENT is never any call's argument, so line attribution must
      // not claim it. In JS one backtick of Markdown prose arms the sink for
      // the line, which was enough to file a whole English comment as a sink
      // ARGUMENT — read as a command, from a line that calls nothing. Folded
      // comments are already neutralised at the fold seam; this keeps the rule
      // true for the inline regions that are not.
      const lineStart = Math.max(r.start, text.lastIndexOf('\n', range[0]) + 1);
      let lineEnd = text.indexOf('\n', range[1]);
      if (lineEnd < 0 || lineEnd > r.end) lineEnd = r.end;
      const sinkArg = !comment && hasShellOutSink(text.slice(lineStart, lineEnd), r.lang, r.folded);
      (sinkArg ? sinkArgLiterals : scriptLiterals).push(range);
    }
  }

  // Shell quote/substitution scanning runs over the SHELL regions only — an
  // apostrophe in a Python comment must not open a shell quote that swallows
  // the rest of the surface.
  const shellRanges: Array<[number, number]> = regions.length === 0
    ? [[0, text.length]]
    : regions.filter(r => r.lang === 'sh').map(r => [r.start, r.end] as [number, number]);

  const dataQuotes: Array<[number, number]> = [];
  const envDataQuotes: Array<[number, number]> = [];
  const substitutions: Array<[number, number]> = [];
  // `eval` can re-run any captured text, so with one present NO quote is data.
  const evalPresent = EVAL_REACTIVATOR.test(text);

  for (const [rangeStart, rangeEnd] of shellRanges) {
    let q: string | null = null;
    let open = -1;
    let stmtStart = rangeStart;
    // Command-substitution nesting. A quote opened at depth > 0 is inside a
    // `$(…)`/backtick whose OUTPUT may be re-expanded, so it is never data.
    let depth = 0;
    const subStack: number[] = [];
    for (let i = rangeStart; i < rangeEnd; i++) {
      const c = text[i];
      // Bash escaping (adversarial review): a `\` OUTSIDE quotes, or inside a
      // DOUBLE quote, escapes the next char — so `\"` opens/closes nothing.
      // (Single quotes take no escapes in bash.) Without this, `echo \"; rm -rf
      // /\"` opened a fake data-quote around the executed `; rm -rf /`.
      if (c === '\\' && (q === null || q === '"')) { i++; continue; }
      // A substitution opens even INSIDE a double quote — that is exactly the
      // `echo "$(rm -rf /)"` case — and single quotes suppress it.
      if (q !== "'" && (text.startsWith('$(', i) || c === '`')) {
        if (c === '`' && depth > 0 && subStack.length > 0 && text[subStack[subStack.length - 1]] === '`') {
          substitutions.push([subStack.pop() as number, i + 1]);
          depth--;
          continue;
        }
        subStack.push(i);
        depth++;
        if (c !== '`') i++;                       // consume the `(` of `$(`
        continue;
      }
      if (c === ')' && depth > 0 && subStack.length > 0 && text[subStack[subStack.length - 1]] !== '`') {
        substitutions.push([subStack.pop() as number, i + 1]);
        depth--;
        continue;
      }
      if (q) {
        if (c === q) {                    // quote closes at i
          // The prefix slice is CAPPED. Without it a single statement carrying
          // thousands of quotes copies its whole head once per quote — O(n²),
          // measured at +145ms on a 30k quote-dense command. A command word
          // more than QUOTE_PREFIX_CAP chars before its own quoted argument
          // cannot be recognised, so that quote simply stays executed: the cap
          // can only ever cost a downgrade, never grant one.
          const prefixStart = Math.max(stmtStart, open - QUOTE_PREFIX_CAP);
          const truncated = prefixStart > stmtStart;
          const prefix = text.slice(prefixStart, open);
          const bare = truncated
            ? ''
            : prefix.replace(/^\s+/, '').replace(/^(?:\w+=\S*\s+)*/, '').replace(/^(?:sudo|doas)\s+/, '');
          // #1088 r5b: the same word read through `env [-i] [NAME=VAL…]`, for
          // ENV_DATA_QUOTE_SIGNALS only (see envDataQuotes).
          const envBare = bare.replace(ENV_PREFIX_RE, '');
          // A quote is DATA when, in its own statement:
          //   - the command word is a recognised data command (allowlist), or
          //   - it is the value of a long-form text flag on a non-executor.
          // A quote in command position, in assignment position, inside a
          // command substitution, or after any other command, stays executed.
          const isAssignment = /(?:^|\s)(?:export\s+|local\s+|declare\s+\S+\s+)?\w+(?:\[[^\]]*\])?\+?=$/.test(prefix);
          const isData = (word: string): boolean =>
            (!truncated && DATA_COMMAND.test(word)
              && !gitQuotedArgIsWriteFlag(word, text.slice(open + 1, i)))
            || (!truncated && TEXT_FLAG.test(prefix)
              && !EXEC_COMMAND_WORD.test(word.trim().split(/\s+/)[0] ?? ''));
          if (!evalPresent && depth === 0 && !isAssignment) {
            if (isData(bare)) {
              dataQuotes.push([open + 1, i]);
              envDataQuotes.push([open + 1, i]);
            } else if (envBare !== bare && isData(envBare)) {
              envDataQuotes.push([open + 1, i]);
            }
          }
          q = null;
        }
        continue;
      }
      if (c === '"' || c === "'") { q = c; open = i; continue; }
      if (c === ';' || c === '\n' || c === '|' || c === '&' || c === '(') stmtStart = i + 1;
    }
    // An unclosed substitution runs to the end of the range — treat it as open
    // (fail-closed: everything after it is executed, not quoted data).
    while (subStack.length > 0) substitutions.push([subStack.pop() as number, rangeEnd]);
  }
  return { urls, dataQuotes, envDataQuotes, substitutions, scriptLiterals, sinkArgLiterals, regions: scriptRegions };
}

/**
 * What a matched span IS, which decides what it may contribute:
 *  - `executed`  — real command text. Contributes at its rule's own tier.
 *  - `payload`   — a string literal in interpreter source that DOES shell out
 *                  somewhere. Not proven inert, so never dropped; but not
 *                  command position either, so a catastrophic rule is capped at
 *                  the dangerous tier rather than hard-denying (issue #89).
 *  - `mention`   — confidently inert. Dropped.
 */
type SpanClass = 'executed' | 'payload' | 'mention';

function contains(ranges: ReadonlyArray<[number, number]>, start: number, end: number): boolean {
  for (const [s, e] of ranges) if (start >= s && end <= e) return true;
  return false;
}
function intersects(ranges: ReadonlyArray<[number, number]>, start: number, end: number): boolean {
  for (const [s, e] of ranges) if (start < e && end > s) return true;
  return false;
}

/** Did this match begin by consuming a SHELL command-position anchor? */
function isShellAnchorChar(text: string, at: number): boolean {
  const c = text[at];
  if (c === '\n' || c === '\r' || c === ';' || c === '&' || c === '(') return true;
  return c === '$' && text[at + 1] === '(';
}

/**
 * A pattern may bridge adjacent quoted argv words. Treat the whole match as
 * quoted data only when every non-glue byte remains inside a recognised data
 * quote. Anything shell-active or merely unquoted fails closed.
 */
function coveredByDataQuotes(
  ranges: ReadonlyArray<[number, number]>,
  start: number,
  end: number,
  text: string,
): boolean {
  if (start < 0 || end <= start || end > text.length) return false;

  const gapIsGlue = (from: number, to: number): boolean => {
    for (let i = from; i < to; i++) {
      if (isShellAnchorChar(text, i)) return false;
      const c = text[i]!;
      if (c !== '"' && c !== "'" && c !== '\\' && !/\s/.test(c)) return false;
    }
    return true;
  };

  let cursor = start;
  let coveredRanges = 0;
  for (const [rangeStart, rangeEnd] of ranges) {
    if (rangeEnd <= cursor) continue;
    if (rangeStart >= end) break;
    const overlapStart = Math.max(start, rangeStart);
    const overlapEnd = Math.min(end, rangeEnd);
    if (overlapStart >= overlapEnd) continue;
    if (!gapIsGlue(cursor, overlapStart)) return false;
    cursor = overlapEnd;
    coveredRanges++;
  }
  return coveredRanges > 0 && gapIsGlue(cursor, end);
}

/**
 * True when the match at `at` sits in a shell redirect destination
 * (`> path`, `>>"path"`, `>"$HOME/…"`, `1> path`, `2>> path`).
 * Used so path-target signals are not demoted to 'mention' merely because the
 * destination token is quoted (#89 dual-review quoted-redirect hole).
 */
function pathTargetIsRedirectDestination(text: string, at: number): boolean {
  // Path-target match often starts mid-token (`.shieldcortex/...` after
  // `$HOME/` or `/home/u/`). Walk back across path chars and quotes until a
  // redirect operator. Glued forms count, including quoted destinations:
  //   echo>"$HOME/.shieldcortex/approvals/x"
  //   echo>path
  //   printf %s x>>"$HOME/..."
  let i = at - 1;
  if (i >= 0 && (text[i] === '"' || text[i] === "'")) i--;
  while (i >= 0 && /[A-Za-z0-9_./$~{}:-]/.test(text[i]!)) i--;
  while (i >= 0 && (text[i] === ' ' || text[i] === '\t')) i--;
  if (i >= 0 && (text[i] === '"' || text[i] === "'")) i--;
  while (i >= 0 && (text[i] === ' ' || text[i] === '\t')) i--;
  // optional noclobber bar: `>|` / `>>|`
  if (i >= 0 && text[i] === '|') i--;
  if (i < 0 || text[i] !== '>') return false;
  i--;
  if (i >= 0 && text[i] === '>') i--;
  if (i >= 0 && /\d/.test(text[i]!)) i--;
  if (i < 0) return true;
  const c = text[i]!;
  // boundary OR glued to preceding token (echo>path / printf '{}'>path)
  return (
    c === ' ' || c === '\t' || c === ';' || c === '|' || c === '&' || c === '\n'
    || c === '"' || c === "'"
    || /[A-Za-z0-9_./-]/.test(c)
  );
}

function classifyWithCtx(
  ctx: SpanCtx,
  start: number,
  end: number,
  text: string,
  pathTarget = false,
  envQuotes = false,
): SpanClass {
  // 1) URL — inert data being fetched; only becomes code via `curl … | bash`,
  //    whose pipe-to-shell pattern's span CROSSES the URL (not contained in it).
  //    Path-target rules keep this exemption: a URL path segment naming
  //    `.shieldcortex/approvals` is a reference, not access.
  if (contains(ctx.urls, start, end)) return 'mention';

  // 1b) Path-target + shell redirect: a quoted (or bare) path that is the
  //     destination of `>` / `>>` IS access, not a data-argument mention.
  //     Without this, `echo x >"$HOME/.shieldcortex/approvals/x.json"` dropped
  //     touch-approval-store at the quoted-data step below (#89 dual-review).
  if (pathTarget && pathTargetIsRedirectDestination(text, start)) return 'executed';

  // 2) Quoted DATA — the substantive span sits inside one or more recognised
  //    data-argument quotes. Multiple adjacent quoted argv words are still data
  //    when only quote/backslash glue or whitespace bridges them. Unquoted flags,
  //    paths, operators and substitutions remain executed. Path-target names
  //    inside a pure echo/printf string stay mentions (reference, not open).
  //    #1088 r5b: only ENV_DATA_QUOTE_SIGNALS rows read the env-prefixed list.
  if (coveredByDataQuotes(envQuotes ? ctx.envDataQuotes : ctx.dataQuotes, start, end, text)
      && !intersects(ctx.substitutions, start, end)) return 'mention';

  // 3) Interpreter source (issue #89). Shell regions never reach here.
  //    Path-target rules stop here: naming the path IS the access, whether the
  //    naming happens in shell text or in a string literal a script is about to
  //    hand to open()/json.dump().
  if (pathTarget) return 'executed';
  for (const r of ctx.regions) {
    if (start < r.start || end > r.end) continue;
    // 3a) A comment, or a string literal: not a command unless the region hands
    //     strings to a shell somewhere.
    // A match that merely TOUCHES a literal is treated the same as one wholly
    // inside it. In interpreter source there is no executed shell text outside
    // literals, so a span that straddles a literal boundary — the corpus shape
    // `'git-force-push': r'git push --force'`, one match across two adjacent
    // dict-value literals — cannot be a shell command either.
    // 3a-i) The literal is a shell-out call's own argument — that IS a command.
    if (intersects(ctx.sinkArgLiterals, start, end)) return 'executed';
    if (intersects(ctx.scriptLiterals, start, end)) {
      if (!r.hasSink) return 'mention';
      return r.folded ? 'payload' : 'executed';
    }
    // 3b) A match that CONSUMED a shell command-position anchor is anchored in
    //     the wrong language: inside Python or JS source a newline, `;`, `&` and
    //     `(` are ordinary punctuation, not statement separators. `at =
    //     tok['access_token']` is an assignment and `print(at[:4])` is a call —
    //     neither is at(1). This holds whether or not the region shells out: a
    //     bare source line is never a shell statement.
    //
    //     `|` and `>` are deliberately NOT anchor characters here —
    //     `redirect-to-block-device` is an unanchored rule that legitimately
    //     starts with one.
    if (isShellAnchorChar(text, start)) return 'mention';
    // 3c) #188: bare code matching an UNANCHORED rule (`sudo`, `rm`, `curl`)
    //     used to fall straight through to 'executed'. But a shell verb sitting
    //     in interpreter code position is an identifier, not a command:
    //     `sudo = ["michael", "admin"]` is an assignment, and Python has no way
    //     to execute the name `sudo`. The ONLY route from this region to a shell
    //     is a string handed to a sink — and 3a-i above already classified those
    //     literals 'executed', which is what keeps write-then-exec closed.
    //     So bare code takes exactly the same tiers as a literal (3a): inert
    //     when the region never shells out, demoted to payload when it does and
    //     the source was folded from a file on disk, and unchanged ('executed')
    //     for an inline program the agent wrote into the command itself.
    //     The #138 shell-script parity table is untouched: a folded `.sh` region
    //     is language 'sh' and never enters this loop.
    if (!r.hasSink) return 'mention';
    return r.folded ? 'payload' : 'executed';
  }
  return 'executed';
}

type MatchTier = 'executed' | 'payload';
interface ClassifiedMatch {
  signal: string;
  span: string;
  tier: MatchTier;
  /** #184 — present when the match sits inside a folded file region. */
  source?: string;
  line?: number;
  chain?: string;
}

/**
 * #184 — locate the folded ScanRegion that owns `at` and compute a 1-based
 * line number within that region's text. Inline/heredoc regions have no path.
 * A match can begin with the line break in front of its command: the line is that
 * of its first character that is no white space.
 */
function provenanceAt(
  text: string,
  at: number,
  regions: readonly ScanRegion[],
): { source?: string; line?: number; chain?: string } {
  for (const r of regions) {
    if (!r.folded || !r.sourcePath) continue;
    if (at < r.start || at >= r.end) continue;
    let from = at;
    while (from < r.end - 1 && /\s/.test(text[from]!)) from++;
    const before = text.slice(r.start, from);
    const line = before.split('\n').length; // 1-based within region
    return {
      source: r.sourcePath,
      line,
      chain: r.chain ?? r.sourcePath,
    };
  }
  return {};
}

function withProvenance(
  match: { signal: string; span: string; tier: MatchTier },
  text: string,
  at: number,
  regions: readonly ScanRegion[],
): ClassifiedMatch {
  const p = provenanceAt(text, at, regions);
  return p.source ? { ...match, ...p } : match;
}

/** Like matchSpans, but a pattern's signal survives only if at least one of its
 *  occurrences is classified 'executed' or 'payload' — mention-only matches
 *  (URL / quoted data / inert interpreter source) are dropped (#84, #89).
 *  Fail-closed: over the length cap, or if none of the first MAX_CLASSIFY_ITERS
 *  occurrences is a clear mention, the signal is kept as executed. */
/**
 * Rules whose match is a TARGET, not a verb (#89 review, 31 Jul 2026).
 *
 * The interpreter-source downgrade asks "is this span executed shell text?".
 * That is the right question for a verb like `rm` or `curl`, which is only
 * dangerous when it runs. It is the WRONG question for a sensitive path: a
 * script names its target inside a string literal precisely BECAUSE it is
 * about to operate on it — `open('~/.ssh/id_rsa')` is the attack, not a
 * mention of one. Downgrading those to 'mention' reopened the self-approval
 * hole #127 closed (`python3 -c "…json.dump(…approvals.json…)"`).
 *
 * So path-target signals skip the interpreter-source downgrade entirely. They
 * keep the two purely-textual exemptions above it — a path inside a URL, or in
 * a quoted data argument — because those genuinely are references, not access.
 */

// ── #89 read-only inspection of guard-owned stores ───────────────────────────
//
// Live FP (Jarvis 2026-08-14): pure `ls`/`cat` of the approvals store required
// approval — self-referential deadlock on enforced hosts.
//
// Carve-out policy (Grok 4.6 multi-round floor on #292): FAIL CLOSED.
// When ANY statement names a guard store, EVERY statement and EVERY pipeline
// stage in the whole command must be a pure shell observation verb. That
// closes sibling mint (`ls store; python Path.home() writer`), background
// tails (`ls store & python …`), and path-smuggling pipes. Nested exec,
// redirects into the store, and touch-sensitive-path stay gated.

const GUARD_STORE_PATH_RE = /\.shieldcortex[\\/]+(?:approvals\b|DECISIONS\.md\b|leases\b)/i;

/** Verbs that only OBSERVE. No interpreters, editors, find, yq, jq. */
const STORE_READONLY_VERBS = [
  'ls', 'dir', 'cat', 'head', 'tail', 'less', 'more', 'stat', 'file', 'wc', 'grep', 'egrep', 'fgrep',
  'rg', 'ag', 'ack', 'realpath', 'readlink', 'basename', 'dirname', 'test', '\\[', 'echo', 'printf',
];
const STORE_READONLY_VERB_RE = new RegExp(`^(?:${STORE_READONLY_VERBS.join('|')})$`, 'i');

/**
 * #501 lock-path inspection: the store verbs plus `jq`, which has no in-place
 * flag and only ever writes stdout — a redirect after it is STORE_MUTATION_RE's
 * catch, not the verb's. Kept separate from the #89 store set so this review
 * round widens nothing for the approval store.
 */
const LOCK_READONLY_VERB_RE = new RegExp(`^(?:${[...STORE_READONLY_VERBS, 'jq'].join('|')})$`, 'i');
/**
 * #874 guard-config inspection: a CLOSED set of verbs with no option that runs
 * another program or writes a file. Not derived from the store set: `rg --pre`,
 * `less` with LESSOPEN, `more`/`ag`/`ack` pagers and `file -C` all execute or
 * write from an option or the environment (#879 review r1), so a basename
 * check alone is not a proof of a read.
 */
const GUARD_CONFIG_PATH_RE = /\.shieldcortex[\\/]+config\.json\b/i;
const GUARD_CONFIG_READONLY_VERB_RE = /^(?:ls|dir|cat|head|tail|wc|stat|du|grep|egrep|fgrep|jq)$/;
/** `git <sub>` stages that only read the working tree / history. */
const GIT_READONLY_SUBCOMMAND_RE = /^(?:log|show|diff|status|blame|ls-files)$/i;
/**
 * `--output=` writes a file; `--ext-diff` runs a configured driver. Fail closed.
 *
 * Judged per TOKEN, with quotes stripped, rather than against the raw spelling:
 * the previous pattern required whitespace immediately before `--`, so an
 * ordinary quoted argument slipped past it and a stage that writes a file read
 * as a stage that only inspects one (#522 r2). The separate-token spelling
 * (`--output <file>`) and the short form are covered for the same reason.
 *
 * The short form is matched GLUED as well as bare — `-o<file>` is what
 * parse-options accepts, so pinning the token to exactly `-o` left
 * `git log -o/home/u/.claude/settings.json` reading as an inspection. Over-
 * gating a `git ls-files -o` that also names a lock path costs one approval
 * card; missing a write costs the lock.
 */
function gitStageWritesOrExecs(stage: string): boolean {
  for (const raw of stage.split(/\s+/)) {
    if (!raw) continue;
    const token = raw.replace(/['"]/g, '');
    if (/^-o(?:$|[^-])/.test(token)) return true;
    if (/^--(?:output|ext-diff)\b/i.test(token)) return true;
  }
  return false;
}
/** Either #501 path rule. Built from the same constants the DANGEROUS row uses. */
const POLICY_LOCK_PATH_RE = new RegExp(`${PROTECTED_ROOT_PATH_RE.source}|${CLAUDE_SETTINGS_PATH_RE.source}|${OPENCLAW_CONFIG_PATH_RE.source}`, 'i');

/**
 * Redirect / tee / noclobber. Glued forms (`echo>path`, `echo>$p`) count —
 * no required whitespace before `>`. Fd-to-fd dups (`2>&1`, `>&2`) excluded.
 */
const STORE_MUTATION_RE = new RegExp(
  [
    String.raw`(?:^|[\s;|&])(?:rm|mv|cp|install|tee|truncate|chmod|chown|chgrp|touch|mkdir|rmdir|ln|dd|shred|wipe)\b`,
    // any non-fd-dup redirect: `>`, `>>`, `>|`, glued or spaced
    String.raw`>{1,2}\|?(?!&\d)`,
    // rg --pre can execute a writer
    String.raw`\brg\b[^|\n]*\s--pre\b`,
  ].join('|'),
  'i',
);

/**
 * #1077: a redirect whose target is exactly `/dev/null` (`2>/dev/null`,
 * `>/dev/null`, `&>/dev/null`, `2>> /dev/null`) discards output; it writes no
 * file. The read-only carve-outs below treated it as a write, so the routine
 * `ls ~/.shieldcortex/approvals/ 2>/dev/null` was held as a store mutation.
 * Each discard is replaced by a space (never glued to a neighbour) BEFORE the
 * mutation test, so any other redirect in the same command still fails the
 * carve-out. The target must END at `/dev/null`: `>/dev/null/../x` is a path
 * through it and is left in place. Quoted `"/dev/null"` is not stripped
 * (fail closed: it stays a redirect, the carve-out stays off).
 */
const DEV_NULL_DISCARD_RE = /(?:\d|&)?>{1,2}\|?[ \t]*\/dev\/null(?=$|[\s;&|)])/g;
export function stripDevNullDiscards(cmd: string): string {
  return String(cmd || '').replace(DEV_NULL_DISCARD_RE, ' ');
}

/**
 * #1077 case 2: `ssh host 'cat ~/.openclaw/openclaw.json'` reads a file on
 * another host, yet the carve-outs below judged `ssh` as an unknown verb and
 * held it on the self-protection floor. The guard cannot prove `host` is not
 * this machine, so this does NOT trust the host: it replaces the ssh wrapper
 * with the remote command and lets the SAME read-only test that already
 * relieves a LOCAL `cat` of that path judge it. A remote read is relieved
 * exactly when the local read would be; a remote write (`'echo {} > …'`,
 * `'sed -i …'`, `'cat …; rm …'`) still fails the test and keeps the gate.
 *
 * Unwrapped only when `ssh` is the FIRST WORD OF THE WHOLE COMMAND (review r1:
 * after a `|`, `;`, `&&` or a newline a preceding stage can feed ssh's stdin,
 * and `cat ~/.shieldcortex/config.json | ssh h cat` ships the file off-host
 * whatever the remote command is), never after `sudo`/`env`/a `VAR=` prefix,
 * with no `<` ANYWHERE in the command (a stdin redirect, here-doc,
 * here-string or process substitution feeds it too; review r2: the stage
 * pattern stopped at the `&` of `2>&1`, so `ssh h cat 2>&1 < FILE` unwrapped
 * to a local `cat … < FILE` and the redirect that fed ssh read as harmless),
 * every option is from a closed set that neither runs a local command nor
 * writes a local file (`-o ProxyCommand`,
 * `-o LocalCommand`, `-F <config>`, `-E <log>` are refused), and the remote
 * command is a single-quoted string, or a double-quoted one with no `$`,
 * backtick or backslash (local expansion), or plain words to the end of the
 * stage. The local side of the pipeline is left in place and judged as
 * written. Anything else is left as `ssh …`, an unknown verb: gate kept.
 */
const SSH_SAFE_OPT = String.raw`(?:-[46CqTtnv]+|-p[ \t]*\d+|-l[ \t]*[\w.-]+|-o[ \t]*(?:ConnectTimeout|BatchMode|StrictHostKeyChecking|ServerAliveInterval|ServerAliveCountMax|ConnectionAttempts|LogLevel)=[\w.-]+)`;
const SSH_REMOTE_READ_RE = new RegExp(
  String.raw`^([ \t]*)ssh((?:[ \t]+${SSH_SAFE_OPT})*)[ \t]+(?!-)[\w.@-]+[ \t]+(?:'([^']*)'|"([^"$` + '`' + String.raw`\\]*)"|([^'"\s;&|<>()][^;&|\n'"<>()]*?))(?=[ \t]*(?:$|[;&|\n]|\d?>))`,
  '',
);
export function unwrapSshRemoteCommands(cmd: string): string {
  const text = String(cmd || '');
  if (text.includes('<')) return text;
  return text.replace(SSH_REMOTE_READ_RE, (_m, lead: string, _opts: string, sq?: string, dq?: string, bare?: string) =>
    `${lead}${sq ?? dq ?? bare ?? ''}`);
}

/** #1077: the text the read-only carve-outs judge — discards dropped, ssh wrappers opened. */
function readOnlyCarveOutSurface(text: string): string {
  return stripDevNullDiscards(unwrapSshRemoteCommands(stripDevNullDiscards(String(text || ''))));
}

/** Nested execution keeps the gate. */
// The function-definition arm starts only at a word start (#874 review): any
// match starting mid-word has one starting at that word's start, so this is
// the same test, but a long word is scanned once rather than from every
// offset (linear, not quadratic).
const STORE_NESTED_EXEC_RE = /\$\(|`|<\(|>\(|\beval\b|\bsource\b|\b\.\s+\/|\bfunction\b|(?<![\w.-])[\w.-]+\s*\(\s*\)\s*\{/i;

/**
 * Split on statement separators without treating `2>&1` / `>&` / `|&` as
 * job-control boundaries. Bare `&` (background) IS a boundary.
 */
function splitShellStatements(cmd: string): string[] {
  const out: string[] = [];
  let cur = '';
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i]!;
    const n = cmd[i + 1];
    if (c === '\n' || c === ';') {
      if (cur.trim()) out.push(cur);
      cur = '';
      continue;
    }
    if (c === '&' && n === '&') {
      if (cur.trim()) out.push(cur);
      cur = '';
      i++;
      continue;
    }
    if (c === '|' && n === '|') {
      if (cur.trim()) out.push(cur);
      cur = '';
      i++;
      continue;
    }
    // bare `&` background — not `>&` / `2>&1` / `|&`
    if (c === '&') {
      const prev = cur.length ? cur[cur.length - 1] : '';
      if (prev !== '>' && prev !== '|') {
        if (cur.trim()) out.push(cur);
        cur = '';
        continue;
      }
    }
    cur += c;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

/**
 * True when the whole command is pure shell inspection of a guard store.
 * Fail closed on unknown verbs, nested execution, redirects, siblings, and
 * any non-readonly pipeline stage.
 */
export function guardStoreAccessIsReadOnly(text: string): boolean {
  return shellAccessIsReadOnly(text, { pathRe: GUARD_STORE_PATH_RE, verbRe: STORE_READONLY_VERB_RE });
}

/**
 * #501: true when the whole command is pure shell inspection of the protected
 * root, its pointer file, or `.claude/settings(.local).json`. Same fail-closed
 * machinery as the store helper, plus `jq` and read-only `git` stages. The
 * caller must still refuse the carve-out when an env seam is assigned: the
 * leading-`VAR=` strip below is what lets `cat` be found at all, so it would
 * otherwise let `SHIELDCORTEX_DIST_ROOT=/x cat <lock>` ride through as a read.
 */
export function policyLockAccessIsReadOnly(text: string): boolean {
  return shellAccessIsReadOnly(text, { pathRe: POLICY_LOCK_PATH_RE, verbRe: LOCK_READONLY_VERB_RE, gitReadOnly: true });
}

/**
 * #874: true when the whole command is pure shell inspection of
 * `~/.shieldcortex/config.json` (`ls`/`du`/`cat`/`grep`/`jq` …). #500 put the
 * config on the self-protection floor so a tool call cannot REWRITE it; a read
 * changes nothing, and gating it denied the operator's own footprint check on
 * headless hosts in every posture. Same fail-closed machinery as the store and
 * lock helpers, but stricter, because the store helpers judge a stage by its
 * verb's basename after stripping `VAR=value` prefixes — so an option
 * (`rg "--pre=…"`) or an env var (`RIPGREP_CONFIG_PATH=…`, `LESSOPEN=…`) that
 * makes the verb run a program read as a read (#879 review r1). Here the
 * command is tokenised with real quote handling and accepted only when every
 * stage is a bare verb from GUARD_CONFIG_READONLY_VERB_RE followed by plain
 * words: no env prefix, no `sudo`, no path to the verb, no `$`, backtick or
 * backslash anywhere, no redirect, background, subshell, brace or comment,
 * and no `--opt=value` spelling. Anything else keeps the gate.
 * The caller still refuses the carve-out when a #500 command shape is present.
 */
export function guardConfigAccessIsReadOnly(text: string): boolean {
  const cmd = readOnlyCarveOutSurface(text);
  if (!GUARD_CONFIG_PATH_RE.test(cmd)) return false;
  if (STORE_MUTATION_RE.test(cmd)) return false;
  if (STORE_NESTED_EXEC_RE.test(cmd)) return false;
  // Expansion and escapes are the ways a plain-looking word stops being one.
  if (/[$`\\]/.test(cmd)) return false;
  const statements = guardConfigStatements(cmd);
  if (!statements || statements.length === 0) return false;
  return statements.every(stagesAreClosedSetReads);
}

/**
 * Every stage of one pipeline is a bare GUARD_CONFIG_READONLY_VERB_RE verb
 * followed by plain words: no `--opt=value` spelling, and `~` only as a
 * leading `~/`. Shared by the #879 config carve-out and the #874 D5 mask.
 */
function stagesAreClosedSetReads(stages: string[][]): boolean {
  for (const argv of stages) {
    if (!GUARD_CONFIG_READONLY_VERB_RE.test(argv[0] ?? '')) return false;
    for (const arg of argv.slice(1)) {
      if (arg.startsWith('-') && arg.includes('=')) return false;
      // `~` only as a leading home reference, never mid-word or `~user`.
      const tilde = arg.indexOf('~');
      if (tilde > 0 || (tilde === 0 && arg.length > 1 && arg[1] !== '/')) return false;
    }
  }
  return true;
}

/**
 * #874 D5 — whole-command vetoes for `closedReadPipelineMask`. Any of these
 * means a plain-looking read may not be what runs, or its output may go
 * somewhere other than the tool result: a heredoc, an escape or expansion, a
 * carriage return, a background job or `|&`, process substitution, a grouping
 * or subshell, or a redirect anywhere in the command.
 */
const CLOSED_READ_VETO_RE = /<<|[\\`$\r(){}<>]|(?<!&)&(?!&)/;
/**
 * #874 D5 — a word that turns the command into a compound one (whose loop or
 * group may pipe or redirect a masked read's output) or changes how later
 * words are found or run (an assignment, an exported preload, a changed
 * directory or PATH lookup). Judged on every word of the command, quoted or
 * not, so it over-rejects (`grep done f`) rather than parse shell grammar.
 */
const CLOSED_READ_VETO_WORD_RE = /^(?:if|then|else|elif|fi|for|while|until|do|done|case|esac|select|function|time|coproc|in|!|\[\[|\]\]|export|declare|typeset|readonly|local|set|unset|alias|unalias|shopt|enable|hash|builtin|command|exec|eval|source|trap|ulimit|umask|cd|pushd|popd|env|sudo|doas|nohup|xargs)$/;
/**
 * #874 D5 — `.` sources a file only in command position; as an argument it is
 * data (`jq .`, `ls .`). Checked on the first word of every pipeline stage.
 */
const CLOSED_READ_DOT_SOURCE = '.';

/**
 * #874 D5 / #920 — whether one quote-removed word of a would-be masked
 * statement withdraws the whole relief: a veto word, a word naming a
 * sensitive path, or a word spelled as a non-canonical path.
 *
 * The `touch-sensitive-path` rule judges the raw text and only the literal
 * spelling, so `~/.s's'h/id_ed25519` (review r9) and `~/./.ssh/id_ed25519`,
 * `~//.ssh/…`, `~/foo/../.ssh/…`, `/etc/./passwd` (review r10) all slip past
 * it. Rather than chase each spelling, any word with an empty interior
 * component (`//`) or a `.`/`..` component anywhere (`./x`, `a/./b`, `a/..`)
 * refuses the relief, so the call is judged as on main. This fails closed:
 * it also refuses words that are not paths at all (a jq `//` operator, a URL
 * in a grep pattern) — those calls lose the relief, never gain one. No
 * normalisation is attempted, so no symlink or `..` semantics are assumed.
 */
function closedReadWordRefusesMask(word: string, isGrepPattern = false): boolean {
  if (CLOSED_READ_VETO_WORD_RE.test(word) || SENSITIVE_PATH_RE.test(word)) return true;
  if (CLOSED_READ_SENSITIVE_BARE_RE.test(word) || CLOSED_READ_SENSITIVE_HOME_DIR_RE.test(word)) return true;
  // #920 review r11: a relative multi-segment word resolves against an
  // unknown cwd, so `.ssh/id_ed25519` from $HOME or `etc/shadow` from `/`
  // names a key the home- or root-anchored rule never sees. Any relative
  // word holding a `/` refuses the relief; `cat .claude/settings.json`
  // loses it too (judged as on main). A grep pattern is never opened, so
  // only it is spared (`grep -oE '"cli/[^"]+"' f`).
  if (!isGrepPattern && word.includes('/') && !word.startsWith('/') && !word.startsWith('~')) return true;
  return closedReadWordIsNonCanonicalPath(word);
}

/**
 * #920 review r12 — the argv index of a grep-family stage's positional
 * pattern, or -1. Only when every option is a cluster of flags that take no
 * argument and none supplies the pattern (`-e`) or a pattern file (`-f`);
 * GNU grep permutes options, so one anywhere means no positional pattern.
 * Anything else (a long option, `--`, `-A 3`) gets -1 and every operand is
 * judged as a path.
 */
const CLOSED_READ_GREP_FLAGS_RE = /^-[abcEFGhHiIlLnoPqrRsTuUvVwxyzZ]+$/;
function closedReadGrepPatternIndex(argv: string[]): number {
  if (!/^(?:grep|egrep|fgrep)$/.test(argv[0] ?? '')) return -1;
  let at = -1;
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith('-')) {
      if (!CLOSED_READ_GREP_FLAGS_RE.test(a)) return -1;
    } else if (at < 0) {
      at = i;
    }
  }
  return at;
}

/**
 * #920 review r12 — a bare word that is the name of a key or credential file,
 * or of a directory holding them, which a cwd of `~`, `~/.ssh`, `~/.aws` or
 * `/etc` turns into a sensitive read. Fails closed: `grep -n passwd f` loses
 * the relief too. Other names inside such a directory (`config`,
 * `known_hosts`) are not listed; the cwd cannot be known lexically.
 */
const CLOSED_READ_SENSITIVE_HOME_DIRS = ['.ssh', '.aws', '.gnupg'];
const CLOSED_READ_SENSITIVE_HOME_DIR_SRC = CLOSED_READ_SENSITIVE_HOME_DIRS.map(d => d.replace(/\./g, '\\.')).join('|');
const CLOSED_READ_SENSITIVE_BARE_RE = new RegExp(String.raw`^(?:id_[\w.-]*|identity|authorized_keys2?|credentials|passwd|shadow|gshadow|sudoers|master\.passwd|${CLOSED_READ_SENSITIVE_HOME_DIR_SRC})$`, 'i');
/**
 * #920 review r13 — the same key directories behind a home root (`~`,
 * `~user`, `$HOME`, `${HOME}`, `/home/x`, `/root`, `/Users/x`), the directory
 * itself or anything under it. `SENSITIVE_PATH_RE` names only `~/.ssh` and
 * `.aws/credentials`, so `~/.gnupg/private-keys-v1.d/x.key` or
 * `~/.aws/config` would otherwise be relieved while their relative spellings
 * are refused. Relief-local: the global rule is unchanged.
 */
const CLOSED_READ_SENSITIVE_HOME_DIR_RE = new RegExp(String.raw`^(?:~[^\/]*|\$\{?HOME\}?|\/home\/[^\/]+|\/root|\/Users\/[^\/]+)\/(?:${CLOSED_READ_SENSITIVE_HOME_DIR_SRC})(?:\/|$)`, 'i');

/**
 * #920 review r15 — the relief's decider. A filename deny-list grew a round
 * at a time (keys, `.aws`, `.gnupg`) and still missed `~/.kube/config`,
 * `~/.docker/config.json`, `~/.npmrc`, `~/.netrc`, `/etc/ssh/ssh_host_*_key`,
 * `/etc/ssl/private/*`. So a read stage takes part in the relief only when
 * every operand is proven to be one of the guard-sensitive FILES the relief
 * exists for: the Claude settings (and `.local`), the OpenClaw config and
 * the ShieldCortex config, spelled from `~/`, `/home/<user>/`, `/root/` or
 * `/Users/<user>/`. Not their directories (`grep -r x ~/.claude` also reads
 * `.credentials.json`) and not any other file, however harmless: `cat
 * README.md` beside a settings read keeps the floor as on main.
 *
 * Every other word must be a no-argument flag cluster for the verb, so an
 * option cannot carry a file glued on (`grep -fconfig`, `jq -Lx`) or take
 * the next word as a value the allow-list never judges; or the one data word
 * of a `grep` (pattern) or `jq` (filter), which is the first non-option word.
 * A `grep` with `-e`/`-f` has no such word and fails. The deny-list checks in
 * `closedReadWordRefusesMask` still run first as extra belt.
 */
const CLOSED_READ_FLOOR_FILE_RE = /^(?:~|\/home\/[A-Za-z0-9._-]+|\/root|\/Users\/[A-Za-z0-9._-]+)\/(?:\.claude\/settings(?:\.local)?\.json|\.openclaw\/openclaw\.json|\.shieldcortex\/config\.json)$/;
const CLOSED_READ_FLAG_RE: Record<string, RegExp> = {
  ls: /^-[aAdFhlLrRsStU1]+$/,
  dir: /^-[aAdFhlLrRsStU1]+$/,
  cat: /^-[AbeEnstTuv]+$/,
  head: /^-(?:[qv]+|\d+)$/,
  tail: /^-(?:[qv]+|\d+)$/,
  wc: /^-[clmwL]+$/,
  stat: /^-[LtF]+$/,
  du: /^-[abchklLmsSx]+$/,
  grep: CLOSED_READ_GREP_FLAGS_RE,
  egrep: CLOSED_READ_GREP_FLAGS_RE,
  fgrep: CLOSED_READ_GREP_FLAGS_RE,
  jq: /^-[acCejMnrRsS]+$/,
};
/**
 * #920 review r18 — a jq filter that can load a module. `include`/`import`
 * read a `.jq`/`.json` file from jq's search path (`~/.jq`, …) and
 * `modulemeta` reads one by name, so such a filter is not a settings-only
 * read. Matched as a bare word anywhere in the filter, so it fails closed
 * (`.import` is refused too). `-L`/`--library-path` already fail the flags.
 */
const CLOSED_READ_JQ_MODULE_RE = /\b(?:include|import|modulemeta)\b/;
function closedReadStageReadsOnlyFloorFiles(argv: string[]): boolean {
  const flags = CLOSED_READ_FLAG_RE[argv[0] ?? ''];
  if (!flags) return false;
  const hasDataWord = /^(?:grep|egrep|fgrep|jq)$/.test(argv[0]!);
  let dataSeen = false;
  let fileSeen = false;
  for (const w of argv.slice(1)) {
    if (w.startsWith('-')) {
      if (!flags.test(w)) return false;
    } else if (hasDataWord && !dataSeen) {
      if (argv[0] === 'jq' && CLOSED_READ_JQ_MODULE_RE.test(w)) return false;
      dataSeen = true;
    } else if (!CLOSED_READ_FLOOR_FILE_RE.test(w)) {
      return false;
    } else {
      fileSeen = true;
    }
  }
  return fileSeen || !closedReadStageDefaultsToDirectory(argv);
}

/**
 * #920 review r16 — whether a read stage with no file operand reads a
 * directory rather than stdin. `ls`, `dir` and `du` list the cwd, and a
 * recursive grep (`r`/`R` in any flag cluster) searches `.` ("With no FILE,
 * read '.' if recursive"), so `grep -r x` beside a settings read would walk
 * whatever the cwd holds. Such a stage needs an explicit allow-listed file.
 * `cat`, `head`, `tail`, `wc`, `jq` and a non-recursive grep read stdin, and
 * `stat` with no operand fails; those stay relieved. The long spellings
 * (`--recursive`, `--directories=recurse`) already fail the flag classes.
 */
function closedReadStageDefaultsToDirectory(argv: string[]): boolean {
  const verb = argv[0] ?? '';
  if (verb === 'ls' || verb === 'dir' || verb === 'du') return true;
  if (!/^(?:grep|egrep|fgrep)$/.test(verb)) return false;
  return argv.slice(1).some(a => /^-[^-]*[rR]/.test(a));
}

function closedReadWordIsNonCanonicalPath(word: string): boolean {
  if (!word.includes('/')) return false;
  const parts = word.split('/');
  return parts.some((p, i) => p === '.' || p === '..'
    // A leading '' is the root of an absolute path, a trailing '' a
    // trailing slash; any other empty part is a repeated slash.
    || (p === '' && i > 0 && i < parts.length - 1));
}

/**
 * #874 D5 — `execCommand` with every top-level statement that is a
 * CLOSED-SET READ PIPELINE replaced by same-length spaces, or null when no
 * statement qualifies or the command is outside the grammar.
 *
 * A qualifying statement is one pipeline whose every stage passes
 * `stagesAreClosedSetReads`: a bare `ls`/`dir`/`cat`/`head`/`tail`/`wc`/
 * `stat`/`du`/`grep`/`egrep`/`fgrep`/`jq` with plain arguments (quoted
 * arguments may hold any character but newline, because `$`, backtick and
 * backslash are vetoed command-wide). None of those verbs writes a file, runs
 * a program or opens a socket from its arguments, and a pipe into any other
 * stage disqualifies the pipeline, so the statement's output reaches only the
 * tool result and nothing it names can reach another statement. The caller
 * re-checks a rule on the masked text; that answers "would this call match
 * without the plain reads?".
 *
 * `command` is the command before comment/print/heredoc stripping and
 * `rawCommand` the one before `${IFS}` deobfuscation. The mask applies only
 * when neither step changed anything, so the mask's offsets and the shell's
 * view of the text are the same bytes.
 */
export function closedReadPipelineMask(execCommand: string, command: string, rawCommand: string): string | null {
  const cmd = String(execCommand || '');
  if (!cmd || cmd !== command || command !== rawCommand) return null;
  if (CLOSED_READ_VETO_RE.test(cmd)) return null;
  // #920 r15: a quoted leading `~` is a literal cwd-relative directory, not
  // home, though its quote-removed word passes CLOSED_READ_FLOOR_FILE_RE.
  if (/['"]~/.test(cmd)) return null;
  if (STORE_NESTED_EXEC_RE.test(cmd) || POLICY_LOCK_ENV_SEAM_RE.test(cmd)) return null;
  // Top-level statements with their offsets, quote-aware.
  const spans: Array<[number, number]> = [];
  let quote = '';
  let from = 0;
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i]!;
    if (quote) {
      if (c === quote) quote = '';
      else if (c === '\n') return null;
      continue;
    }
    if (c === "'" || c === '"') { quote = c; continue; }
    // #920 review r9: an unquoted glob character means a word may expand to
    // a path the sensitive-path rule never saw (`~/.s?h/id_ed25519`).
    if (c === '*' || c === '?' || c === '[') return null;
    const two = cmd.slice(i, i + 2);
    if (c === '\n' || c === ';' || two === '&&' || two === '||') {
      spans.push([from, i]);
      if (two === '&&' || two === '||') i++;
      from = i + 1;
    }
  }
  if (quote) return null;
  spans.push([from, cmd.length]);
  let out = cmd;
  let masked = false;
  for (const [a, b] of spans) {
    const stmt = cmd.slice(a, b);
    const parsed = guardConfigStatements(stmt, { quotedAny: true });
    if (parsed === null) {
      if (stmt.trim()) {
        // Outside the grammar: judge its words for the vetoes only.
        for (const w of stmt.split(/[\s|;&]+/)) {
          const bare = w.replace(/['"]/g, '');
          if (closedReadWordRefusesMask(bare) || /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(w)) return null;
        }
        for (const stage of stmt.split('|')) {
          if ((stage.trim().split(/\s+/)[0] ?? '').replace(/['"]/g, '') === CLOSED_READ_DOT_SOURCE) return null;
        }
      }
      continue;
    }
    for (const stages of parsed) {
      for (const argv of stages) {
        const pattern = closedReadGrepPatternIndex(argv);
        for (let i = 0; i < argv.length; i++) {
          if (closedReadWordRefusesMask(argv[i]!, i === pattern)) return null;
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(argv[0] ?? '')) return null;
        if (argv[0] === CLOSED_READ_DOT_SOURCE) return null;
        // #920 r15: any read stage, masked or left as a sibling, must name
        // only the guard's own files; anything else keeps the floor.
        if (GUARD_CONFIG_READONLY_VERB_RE.test(argv[0] ?? '') && !closedReadStageReadsOnlyFloorFiles(argv)) return null;
      }
    }
    if (parsed.length !== 1 || !stagesAreClosedSetReads(parsed[0]!)) continue;
    if (parsed[0]!.some(closedReadStageMayWrite)) continue;
    out = out.slice(0, a) + ' '.repeat(b - a) + out.slice(b);
    masked = true;
  }
  return masked ? out : null;
}

/**
 * #629 — read-only inspection commands whose ARGUMENTS merely contain words
 * the danger rules look for. A search pattern, a file name or a PR search
 * query is data to these programs; the rules match the text anyway and rate
 * the call as if the words were commands.
 *
 * `readOnlyInspectionMask` blanks (length-preserving) every top-level
 * statement that is a pipeline made ONLY of read-only stages, so the rules
 * judge what is left. It can only hide text from matching: a statement with a
 * redirect, an expansion, a background job, a stage outside the lists below,
 * an interpreter or shell on the far end of a pipe, a writing option, or a
 * word naming a credential path is never blanked and is judged exactly as
 * before. The read-only stages are:
 *   - the closed-set reads (`stagesAreClosedSetReads`, not a writing `jq`,
 *     and not a `jq`/`grep` whose program or pattern comes from a FILE:
 *     `READONLY_PROGRAM_FILE_OPTION_RE`, judged on option words only),
 *     where a `grep` uses only no-argument options
 *     (`readOnlyGrepOptionsAreClosed`) and a `jq` only the options of
 *     `READONLY_JQ_LONG_OPTIONS`/`READONLY_JQ_SHORT_CLUSTER_RE`, with a
 *     filter that loads no module (`readOnlyJqStageIsRead`);
 *   - `sed` printing lines: only the print-style scripts of
 *     `READONLY_SED_SCRIPT_RE`, no in-place, script-file or extra options;
 *   - `find` using only the predicates in `READONLY_FIND_PREDICATES` (so none
 *     that deletes, runs a program or writes a listing);
 *   - `awk` with a program free of output redirection, pipes, process and
 *     file functions, and no option beyond a field separator;
 *   - `gh pr|issue|run|release|repo|workflow` list/view/diff/checks/status and
 *     `gh search`, with an allow-listed set of flags.
 */
const READONLY_SED_SCRIPT_RE = /^(?:\d+(?:,(?:\d+|\$))?|\$|\/[^/\\]*\/I?(?:,(?:\d+|\/[^/\\]*\/))?)?[pP=]$/;
const READONLY_SED_FLAG_RE = /^-[nEsrz]+$/;
/** predicate -> number of value words it takes (find). Anything else refuses. */
const READONLY_FIND_PREDICATES: Record<string, number> = {
  '-name': 1, '-iname': 1, '-path': 1, '-ipath': 1, '-wholename': 1, '-iwholename': 1,
  '-regex': 1, '-iregex': 1, '-type': 1, '-xtype': 1, '-maxdepth': 1, '-mindepth': 1,
  '-mtime': 1, '-mmin': 1, '-atime': 1, '-amin': 1, '-ctime': 1, '-cmin': 1,
  '-newer': 1, '-size': 1, '-user': 1, '-group': 1, '-perm': 1,
  '-empty': 0, '-print': 0, '-print0': 0, '-o': 0, '-a': 0, '-not': 0, '-prune': 0,
  '-true': 0, '-false': 0, '-readable': 0, '-writable': 0, '-executable': 0,
};
const READONLY_AWK_BAD_PROGRAM_RE = /system|getline|close\s*\(|fflush|[<>|]|ENVIRON|@|\bsrand\b|\/dev\/|\binplace\b/;
const READONLY_GH_GROUPS = new Set(['pr', 'issue', 'run', 'release', 'repo', 'workflow']);
const READONLY_GH_ACTIONS = new Set(['list', 'view', 'diff', 'checks', 'status']);
const READONLY_GH_VALUE_FLAGS = new Set([
  '--repo', '-R', '--json', '--jq', '-q', '--search', '-S', '--state', '-s', '--limit', '-L',
  '--label', '-l', '--author', '-A', '--base', '-B', '--head', '-H', '--assignee', '-a',
  '--branch', '-b', '--workflow', '-w', '--event', '-e', '--status', '--user', '-u', '--app',
  '--milestone', '-m', '--mention', '--visibility', '--language', '--topic',
]);
const READONLY_GH_BOOL_FLAGS = new Set([
  '--name-only', '--patch', '--comments', '-c', '--color', '--paginate', '--archived', '--no-archived',
]);
const READONLY_GH_SEARCH_KINDS = new Set(['issues', 'prs', 'repos', 'code', 'commits']);

function readOnlyGhStage(argv: string[]): boolean {
  let rest: string[];
  if (argv[1] === 'search' && READONLY_GH_SEARCH_KINDS.has(argv[2] ?? '')) rest = argv.slice(3);
  else if (READONLY_GH_GROUPS.has(argv[1] ?? '') && READONLY_GH_ACTIONS.has(argv[2] ?? '')) rest = argv.slice(3);
  else return false;
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]!;
    if (!w.startsWith('-')) continue; // a plain positional: number, branch, search word
    const eq = w.indexOf('=');
    const name = eq > 0 ? w.slice(0, eq) : w;
    if (READONLY_GH_VALUE_FLAGS.has(name)) {
      if (eq < 0) i++; // the value word is judged as data, not as a flag
    } else if (!READONLY_GH_BOOL_FLAGS.has(w)) return false;
  }
  return true;
}

function readOnlyFindStage(argv: string[]): boolean {
  let i = 1;
  while (i < argv.length && /^-[LHP]$/.test(argv[i]!)) i++;
  while (i < argv.length && !argv[i]!.startsWith('-')) i++; // start paths
  while (i < argv.length) {
    const arity = READONLY_FIND_PREDICATES[argv[i]!];
    if (arity === undefined || i + arity >= argv.length) return false;
    i += 1 + arity;
  }
  return true;
}

function readOnlySedStage(argv: string[]): boolean {
  let i = 1;
  while (i < argv.length && argv[i]!.startsWith('-')) {
    if (!READONLY_SED_FLAG_RE.test(argv[i]!)) return false;
    i++;
  }
  if (!(i < argv.length && READONLY_SED_SCRIPT_RE.test(argv[i]!))) return false;
  return noOptionWordsAfter(argv, i + 1);
}

/**
 * GNU sed (and some awks) reorder options, so a dash word AFTER the script or
 * program still acts as an option (`-e`, `-i`, `-f`, `--expression=`). Refuse
 * any later word starting with '-' (a lone '-' is stdin); everything after a
 * literal '--' is an operand.
 */
function noOptionWordsAfter(argv: string[], from: number): boolean {
  for (let j = from; j < argv.length; j++) {
    const w = argv[j]!;
    if (w === '--') return true;
    if (w.startsWith('-') && w !== '-') return false;
  }
  return true;
}

function readOnlyAwkStage(argv: string[]): boolean {
  let i = 1;
  if (argv[i] === '-F') i += 2;
  else if (/^-F[^-=]/.test(argv[i] ?? '')) i++;
  const program = argv[i];
  return program !== undefined && !program.startsWith('-') && !READONLY_AWK_BAD_PROGRAM_RE.test(program)
    && noOptionWordsAfter(argv, i + 1);
}

/**
 * #629 review (CASE, #994): the closed-set grammar only refuses `--opt=value`
 * and a writing `jq`, so a `jq` or `grep` whose PROGRAM or PATTERN is loaded
 * from a file — the same class `readOnlySedStage`/`readOnlyAwkStage` refuse
 * with `-f` — was still blanked, and the file operand (`<delete-verb>.jq`)
 * was hidden from every later rule. Per verb, the option spellings that load
 * a program, pattern list or module path:
 *   - `jq`: `-f`/`--from-file` (jq 1.7 honours `f` anywhere in a short
 *     cluster, so `-rf x.jq` is `-r -f x.jq`), and `-L`/`--library-path`,
 *     which jq takes only as a word prefix (`-L dir` or `-Ldir`);
 *   - `grep`/`egrep`/`fgrep`: `-f`/`--file`, as its own word, glued
 *     (`-fpats`) or inside a cluster (`-rf pats`).
 * The short form is refused wherever the letter sits in the cluster, and the
 * long form with or without `=`, so a spelling the regex does not model fails
 * closed. Checked BEFORE the grammar, so no later rule in the mask sees a
 * stage of this shape as a read. The #874 relief (`closedReadPipelineMask`)
 * is unchanged: its per-verb flag classes already refuse these.
 *
 * #1053 review (B1, round-2 B3): the regex judges OPTION words only. Neither
 * verb reads options after a real `--`, so a word there is an operand
 * (`jq -- . d.json -f` reads a data file named `-f`). For grep the first
 * `--` is always that terminator, because `readOnlyGrepOptionsAreClosed`
 * admits no option that takes a value, so `readOnlyGrepLoadsPatternFile`
 * stops at it. For jq a `--` can also be an option's VALUE (`--arg name --`,
 * `--indent --`), after which option parsing goes on and `-f p.jq` still
 * loads the program, so `readOnlyJqWordRoles` classifies every word and
 * `readOnlyJqStageIsRead` applies the regex to the option words alone.
 */
const READONLY_PROGRAM_FILE_OPTION_RE: Record<string, RegExp> = {
  jq: /^(?:-[^-]*f|-L|--from-file(?:=|$)|--library-path(?:=|$))/,
  grep: /^(?:-[^-]*f|--file(?:=|$))/,
  egrep: /^(?:-[^-]*f|--file(?:=|$))/,
  fgrep: /^(?:-[^-]*f|--file(?:=|$))/,
};
function readOnlyGrepLoadsPatternFile(argv: string[]): boolean {
  const re = READONLY_PROGRAM_FILE_OPTION_RE[argv[0] ?? '']!;
  for (const w of argv.slice(1)) {
    if (w === '--') return false; // everything after is an operand
    if (re.test(w)) return true;
  }
  return false;
}

/**
 * #1051 — the only grep/egrep/fgrep options the #629 mask accepts. A
 * value-taking option (`-A 2`, `-A2`, `-m1`, `-e P`, `--exclude-dir x`,
 * `--max-count 1`, …) moves which word is the pattern and which are files,
 * so the guard cannot model the stage and must not blank it. Rather than
 * model option-value consumption, every option word must come from a CLOSED
 * set of options that take no argument:
 *   - a short cluster of `CLOSED_READ_GREP_FLAGS_RE` letters (the same class
 *     the #874 relief uses; no letter in it takes a value, so no letter can
 *     consume the rest of the cluster or the next word);
 *   - an exact long option from `READONLY_GREP_NOARG_LONG_OPTIONS`. No
 *     abbreviation (getopt_long would expand `--max` to `--max-count`, and
 *     `--bin` is ambiguous) and no `=` (already refused by
 *     `stagesAreClosedSetReads`). `--color` and `--colour` are listed: their
 *     WHEN is optional and only ever attached with `=`, so the next word is
 *     never consumed. `--binary` is GNU grep's own exact no-argument
 *     spelling of `-U` (not a prefix match for `--binary-files`, which
 *     getopt_long only tries when no option matches exactly), and
 *     `--fixed-regexp`, `--unix-byte-offsets` (`-u`) and
 *     `--no-group-separator` are exact no-argument options too;
 *   - the `--` terminator, after which every word is an operand.
 * A lone `-` is the stdin operand. Anything else (an unknown option, a
 * `-NUM` context, `-d`/`-D`) declines. GNU grep permutes options, so a dash
 * word after the pattern or a file is judged the same way.
 */
const READONLY_GREP_NOARG_LONG_OPTIONS = new Set([
  '--extended-regexp', '--fixed-strings', '--basic-regexp', '--perl-regexp',
  '--ignore-case', '--no-ignore-case', '--word-regexp', '--line-regexp', '--null-data',
  '--no-messages', '--invert-match', '--byte-offset', '--line-number', '--line-buffered',
  '--with-filename', '--no-filename', '--only-matching', '--quiet', '--silent', '--text',
  '--files-without-match', '--files-with-matches', '--count', '--initial-tab', '--null',
  '--recursive', '--dereference-recursive', '--color', '--colour', '--version', '--help',
  '--binary', '--fixed-regexp', '--unix-byte-offsets', '--no-group-separator',
]);
function readOnlyGrepOptionsAreClosed(argv: string[]): boolean {
  for (const w of argv.slice(1)) {
    if (w === '--') return true;
    if (!w.startsWith('-') || w === '-') continue;
    const known = w.startsWith('--') ? READONLY_GREP_NOARG_LONG_OPTIONS.has(w) : CLOSED_READ_GREP_FLAGS_RE.test(w);
    if (!known) return false;
  }
  return true;
}

/**
 * #1053 review (B1) — the only jq options the #629 mask accepts, by exact
 * name, with the number of following words each one takes as its value(s),
 * as jq 1.7 parses them (jq matches long options exactly; it does not expand
 * abbreviations). The value words are names, strings, JSON texts or a data
 * file (`--slurpfile`/`--rawfile`/`--argfile` read JSON or text, never a
 * program). `--argfile` is gone from jq 1.7 (an unknown option, so jq exits
 * before running anything) and took two words where it existed.
 *
 * Not listed, so declined: every program-file or module-path spelling
 * (`-f`, `--from-file`, `-L`, `--library-path`), `--run-tests` (its test
 * file holds programs, which may `include` a module), `--in-place`, the
 * `--debug-*` options and anything unknown.
 */
const READONLY_JQ_LONG_OPTIONS: Record<string, number> = {
  '--arg': 2, '--argjson': 2, '--slurpfile': 2, '--rawfile': 2, '--argfile': 2,
  '--indent': 1,
  '--null-input': 0, '--raw-input': 0, '--slurp': 0, '--compact-output': 0, '--raw-output': 0,
  '--raw-output0': 0, '--join-output': 0, '--ascii-output': 0, '--sort-keys': 0,
  '--color-output': 0, '--monochrome-output': 0, '--tab': 0, '--unbuffered': 0, '--stream': 0,
  '--stream-errors': 0, '--seq': 0, '--args': 0, '--jsonargs': 0, '--exit-status': 0,
  '--version': 0, '--build-configuration': 0, '--help': 0,
};
/** A cluster of jq short options that take no value (no `f`, `L` or `i`). */
const READONLY_JQ_SHORT_CLUSTER_RE = /^-[acCehjMnrRsSV]+$/;
/**
 * #1053 round-2 (B4) — whether a dash word (not `-` or `--`) is one jq reads
 * as an OPERAND. jq's `isoptish` takes a word as an option only when `-` is
 * followed by `-` or a letter, so `-1`, `-.a` and `-(.a)` are a filter or a
 * file name, not options. A non-ASCII second character is left to the option
 * table (it declines): jq asks the C library's `isalpha`, whose answer for
 * such a byte depends on the locale.
 */
function readOnlyJqDashWordIsOperand(w: string): boolean {
  const second = w.charCodeAt(1);
  return second < 0x80 && w[1] !== '-' && !/[A-Za-z]/.test(w[1]!);
}
type ReadOnlyJqWordRole = 'option' | 'value' | 'terminator' | 'filter' | 'operand';
/**
 * #1053 review (B1) and round 2 (B3, B4) — the role of every word of a jq
 * stage (index 0, the verb, is an 'operand'), or null when the stage cannot
 * be modelled. ONE left-to-right walk following jq 1.7's own argv loop; the
 * program-file check and the module lexer both read its answer, so they
 * cannot disagree with it about where options end or which word is the
 * filter.
 *   - Until a real `--`, a dash word is an OPTION unless
 *     `readOnlyJqDashWordIsOperand` makes it an operand. A long option must
 *     be in `READONLY_JQ_LONG_OPTIONS`, and the words it takes are VALUES:
 *     a `--` there (`--arg name --`, `--indent --`) is data and option
 *     parsing goes on. A short option must be a cluster of
 *     `READONLY_JQ_SHORT_CLUSTER_RE`, so `-f`, `-rf`, `-nf`, `-L` and
 *     `-Ldir` decline. jq reads options after the filter too.
 *   - A `--` met as an option word is the TERMINATOR: every later word is
 *     an operand however it is spelled (`jq -- . d.json -f`).
 *   - The first operand is the FILTER, even a dash word (`jq -1 d.json`,
 *     `jq -.a d.json`) or a word after the terminator; the rest are
 *     OPERANDS (input files, or `$ARGS` strings after `--args`).
 * A lone `-` before the filter declines (jq 1.7 takes it as the filter,
 * other builds as an option), as does an option missing its value words
 * (jq exits with usage) and any option not listed.
 */
function readOnlyJqWordRoles(argv: string[]): ReadOnlyJqWordRole[] | null {
  const roles: ReadOnlyJqWordRole[] = ['operand'];
  let filterSeen = false;
  let optionsDone = false;
  for (let i = 1; i < argv.length; i++) {
    const w = argv[i]!;
    if (!optionsDone && w.startsWith('-') && w !== '-' && !readOnlyJqDashWordIsOperand(w)) {
      if (w === '--') { roles.push('terminator'); optionsDone = true; continue; }
      roles.push('option');
      if (w.startsWith('--')) {
        const arity = READONLY_JQ_LONG_OPTIONS[w];
        if (arity === undefined || i + arity >= argv.length) return null;
        for (let k = 0; k < arity; k++) roles.push('value');
        i += arity;
      } else if (!READONLY_JQ_SHORT_CLUSTER_RE.test(w)) {
        return null;
      }
      continue;
    }
    if (filterSeen) { roles.push('operand'); continue; }
    if (w === '-') return null;
    roles.push('filter');
    filterSeen = true;
  }
  return roles;
}

/** jq 1.7's number and identifier tokens, matched in place (sticky). */
const READONLY_JQ_NUMBER_RE = /(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?/y;
const READONLY_JQ_IDENT_RE = /[A-Za-z_][A-Za-z0-9_]*/y;
/** Length of the token `re` matches at `at` in `s`, or 0. */
function readOnlyJqTokenLength(re: RegExp, s: string, at: number): number {
  re.lastIndex = at;
  return re.test(s) ? re.lastIndex - at : 0;
}
/**
 * Whether the word ending at `at` is closed as an object KEY: the next token
 * is `:` (not `::`, which would make the word part of a module-qualified
 * name), `,` or `}`. Only spaces and tabs may sit between (the caller has
 * refused any other line break).
 */
function readOnlyJqWordEndsKey(filter: string, at: number): boolean {
  let j = at;
  while (filter[j] === ' ' || filter[j] === '\t') j++;
  const c = filter[j];
  return c === ',' || c === '}' || (c === ':' && filter[j + 1] !== ':');
}

/**
 * #1015 / #1053 review (B2, round-2 B2) — whether a jq FILTER can load a
 * module: an `include`/`import` directive reads a file from jq's search path
 * that no word of the command names, and `modulemeta` reads one by name.
 * Only the filter word is judged (`readOnlyJqWordRoles` finds it), so an
 * `--arg` value, a file name or a directory holding one of the words is
 * data, as it is to jq.
 *
 * The filter is lexed far enough to tell code from data, following jq 1.7's
 * lexer. A string literal's text is data, except a `\(…)` interpolation
 * inside it, which is code (strings and brackets nest; an unbalanced or
 * unterminated filter counts, failing closed). In code, a module word is
 * inert only where jq's grammar makes it a NAME, which is never a directive
 * or a call:
 *   - a FIELD, `.import`, where the `.` starts the token rather than ending
 *     `..` or a number (`1.import` is the number `1.` then the keyword);
 *   - a VARIABLE, `$include`, bound (`. as $include`, `reduce … as $import`,
 *     `def f($import)`) or referenced: `$` and the name are one token, so
 *     `$ include` (a space after `$`) still counts;
 *   - an object KEY: the word comes right after the `{` or a pair-separating
 *     `,` of an object (or object pattern, `. as {import: $x}`) and the next
 *     token is `:`, `,` or `}` (`{import: 1}`, `{import}`, `{a: 1, include}`).
 * A `,` inside an object separates pairs only while no value of that object
 * has held a bare word: jq 1.7 allows only a restricted expression there,
 * with no `if`, `try`, `reduce` or `def` whose own commas could reach the
 * object, but a keyword or call in a value makes every later `,` of the
 * object untrusted, so a word after it counts. Every other code occurrence
 * counts: a directive, a call, `. import`, `..import`, a module-qualified
 * name. Comments are not modelled, so a word after `#` counts too, and a
 * filter holding a line break (where jq ends a comment and resumes code)
 * counts whole; the mask also refuses a quoted newline before parsing.
 */
function readOnlyJqFilterMayLoadModule(filter: string): boolean {
  if (/[\n\r]/.test(filter)) return true;
  // 's' = in a string literal; otherwise the closer that pops this code frame:
  // `)`, `]`, or `}` for an object whose commas still separate pairs (`}!`
  // once a value of it held a bare word); 'interp' is a `\(` frame whose `)`
  // returns to its string.
  const stack: string[] = [];
  let keyPosition = false;
  let i = 0;
  while (i < filter.length) {
    const c = filter[i]!;
    const top = stack[stack.length - 1];
    if (top === 's') {
      if (c === '"') stack.pop();
      else if (c === '\\' && filter[i + 1] === '(') { stack.push('interp'); i++; }
      else if (c === '\\') i++; // `\"`, `\\`, `\u…`: the escaped character is string text
      i++;
      continue;
    }
    if (c === ' ' || c === '\t') { i++; continue; }
    const atKey = keyPosition;
    keyPosition = false;
    const num = readOnlyJqTokenLength(READONLY_JQ_NUMBER_RE, filter, i);
    if (num) { i += num; continue; }
    if (filter.startsWith('..', i)) { i += 2; continue; }
    if (c === '.' || c === '$') {
      i += 1 + readOnlyJqTokenLength(READONLY_JQ_IDENT_RE, filter, i + 1); // a field or variable name
      continue;
    }
    const ident = readOnlyJqTokenLength(READONLY_JQ_IDENT_RE, filter, i);
    if (ident) {
      if (!(atKey && readOnlyJqWordEndsKey(filter, i + ident))) {
        if (CLOSED_READ_JQ_MODULE_RE.test(filter.slice(i, i + ident))) return true;
        if (top === '}') stack[stack.length - 1] = '}!';
      }
      i += ident;
      continue;
    }
    if (c === '"') stack.push('s');
    else if (c === '(') stack.push(')');
    else if (c === '[') stack.push(']');
    else if (c === '{') { stack.push('}'); keyPosition = true; }
    else if (c === ',' && top === '}') keyPosition = true;
    else if (c === ')' || c === ']' || c === '}') {
      const open = stack.pop();
      if (!(open === c || (c === ')' && open === 'interp') || (c === '}' && open === '}!'))) return true;
    }
    i++;
  }
  return stack.length > 0;
}

/**
 * #1015 / #1053 review — a jq stage the #629 mask may treat as a read: every
 * word has a role (`readOnlyJqWordRoles`), no OPTION word loads a program
 * file or module path (`READONLY_PROGRAM_FILE_OPTION_RE`; the option table
 * already declines those, so this is the belt), and the FILTER loads no
 * module. Values and operands are data to jq and are not judged here.
 * `closedReadStageMayWrite` still judges every word afterwards: an in-place
 * build or wrapper does not follow jq's option rules.
 */
function readOnlyJqStageIsRead(argv: string[]): boolean {
  const roles = readOnlyJqWordRoles(argv);
  if (roles === null) return false;
  const loader = READONLY_PROGRAM_FILE_OPTION_RE.jq!;
  if (argv.some((w, i) => roles[i] === 'option' && loader.test(w))) return false;
  const at = roles.indexOf('filter');
  return !readOnlyJqFilterMayLoadModule(at < 0 ? '' : argv[at]!);
}

function readOnlyInspectionStageIsRead(argv: string[]): boolean {
  switch (argv[0]) {
    case 'sed': return readOnlySedStage(argv);
    case 'find': return readOnlyFindStage(argv);
    case 'awk': return readOnlyAwkStage(argv);
    case 'gh': return readOnlyGhStage(argv);
    case 'grep': case 'egrep': case 'fgrep':
      if (!readOnlyGrepOptionsAreClosed(argv) || readOnlyGrepLoadsPatternFile(argv)) return false;
      break;
    case 'jq':
      if (!readOnlyJqStageIsRead(argv)) return false;
      break;
  }
  return stagesAreClosedSetReads([argv]) && !closedReadStageMayWrite(argv);
}

/**
 * Words naming the guard's own files or the host agent settings. A read of
 * these is what the self-protection floor covers (#874 keeps it separate), so
 * a statement naming one is never blanked here.
 */
const READONLY_GUARD_FILE_WORD_RE = /\.claude(?:\/|$)|\.openclaw(?:\/|$)|openclaw\.json|\.shieldcortex|settings(?:\.local)?\.json|(?:^|\/)\.?config\.json$/i;
const READONLY_FILE_OPERAND_VERB_RE = /^(?:ls|dir|cat|head|tail|wc|stat|du)$/;
/** Words that name a credential file or key directory (any spelling the closed-read relief refuses). */
function readOnlyWordNamesSensitivePath(word: string): boolean {
  return SENSITIVE_PATH_RE.test(word) || CLOSED_READ_SENSITIVE_BARE_RE.test(word)
    || CLOSED_READ_SENSITIVE_HOME_DIR_RE.test(word) || /(?:^|\/)\.(?:ssh|aws|gnupg|kube|docker|netrc|npmrc)(?:\/|$)/.test(word)
    || READONLY_GUARD_FILE_WORD_RE.test(word)
    || closedReadWordIsNonCanonicalPath(word);
}

export function readOnlyInspectionMask(execCommand: string, command: string, rawCommand: string): string | null {
  const cmd = String(execCommand || '');
  if (!cmd || cmd !== command || command !== rawCommand) return null;
  if (/<<|[\r`]/.test(cmd) || STORE_NESTED_EXEC_RE.test(cmd) || POLICY_LOCK_ENV_SEAM_RE.test(cmd)) return null;
  const spans: Array<[number, number]> = [];
  let quote = '';
  let from = 0;
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i]!;
    if (quote) {
      if (c === quote) quote = '';
      else if (c === '\n') return null;
      else if (quote === '"' && (c === '$' || c === '\\')) return null;
      continue;
    }
    if (c === "'" || c === '"') { quote = c; continue; }
    // Outside quotes: no expansion, grouping, redirect, background, escape or glob.
    if ('$\\(){}<>*?['.includes(c) || (c === '&' && cmd[i + 1] !== '&' && cmd[i - 1] !== '&')) return null;
    const two = cmd.slice(i, i + 2);
    if (c === '\n' || c === ';' || two === '&&' || two === '||') {
      spans.push([from, i]);
      if (two === '&&' || two === '||') i++;
      from = i + 1;
    }
  }
  if (quote) return null;
  spans.push([from, cmd.length]);
  let out = cmd;
  let masked = false;
  for (const [a, b] of spans) {
    const stmt = cmd.slice(a, b);
    if (!stmt.trim()) continue;
    const parsed = guardConfigStatements(stmt, { quotedAny: true });
    if (parsed === null) {
      // Outside the grammar: judge its command-position words for the vetoes only.
      for (const stage of stmt.split(/[|;&]+/)) {
        const first = (stage.trim().split(/\s+/)[0] ?? '').replace(/['"]/g, '');
        if (CLOSED_READ_VETO_WORD_RE.test(first) || first === CLOSED_READ_DOT_SOURCE || /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(first)) return null;
      }
      continue;
    }
    for (const stages of parsed) {
      for (const argv of stages) {
        const first = argv[0] ?? '';
        if (CLOSED_READ_VETO_WORD_RE.test(first) || first === CLOSED_READ_DOT_SOURCE || /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(first)) return null;
      }
    }
    if (parsed.length !== 1) continue;
    const stages = parsed[0]!;
    if (!stages.every(readOnlyInspectionStageIsRead)) continue;
    // A secret-shaped word keeps the secret-egress reading of the whole call.
    if (SECRET_HINT.test(stmt)) continue;
    // A file-reading verb takes file names. An operand holding whitespace was
    // quoted as a phrase, which is a command line in disguise, not a file.
    if (stages.some(argv => READONLY_FILE_OPERAND_VERB_RE.test(argv[0] ?? '') && argv.slice(1).some(w => /\s/.test(w)))) continue;
    // ...and its options must be the plain no-argument flags of that verb, so
    // a spelled command fragment (`ls <delete verb> <flags> /`) is not read as
    // a listing.
    if (stages.some(argv => READONLY_FILE_OPERAND_VERB_RE.test(argv[0] ?? '')
      && argv.slice(1).some(w => w.startsWith('-') && !CLOSED_READ_FLAG_RE[argv[0]!]!.test(w)))) continue;
    // Plain operands only: a quoted leading `~` is a literal directory, and any
    // word naming a credential path keeps the statement visible to the rules.
    if (/['"]~/.test(stmt)) continue;
    if (stages.some(argv => argv.slice(1).some(readOnlyWordNamesSensitivePath))) continue;
    out = out.slice(0, a) + ' '.repeat(b - a) + out.slice(b);
    masked = true;
  }
  return masked ? out : null;
}

/**
 * #874 D5 — a closed-set stage spelled with an option that writes or edits in
 * place (`jq -i`, `--in-place`, in the jq builds and wrappers that have it).
 * Any short-option cluster holding `i` counts for jq, so `-ri` is caught too.
 * Such a stage keeps its statement out of the mask; the #879 carve-out is not
 * changed by this.
 */
function closedReadStageMayWrite(argv: string[]): boolean {
  if (argv[0] !== 'jq') return false;
  return argv.slice(1).some(a => a === '--in-place' || /^-[A-Za-z]*i/.test(a));
}

/**
 * #874 D5 review r2 — the sibling shapes the floor relief may release, by
 * exact program name. An allow-set, not a list of network tools: rounds 1
 * and 2 each found a spelling a deny-list missed (`/usr/bin/cu?l`, a
 * versioned runtime, `gawk`, `git -c alias.x=push`). A stage passes only
 * when its program is
 *   - a closed-set read (`stagesAreClosedSetReads`, not a writing `jq`),
 *   - `shieldcortex [<sub>…] --help` (any subcommand: `--help` prints
 *     usage and runs nothing, so `update --help` is accepted too),
 *   - `openclaw models list`,
 *   - `pwd` or `true` with no arguments, or
 *   - `echo` with plain words only (review r3): letters, digits and
 *     `_ . , : @ % + = / -`, so no redirection, glob, tilde, `$`, backtick,
 *     backslash or brace survives quote removal.
 * Anything else — an unlisted program, a path or a glob/expansion in the
 * program position, any runtime, shell, package manager or VCS — may reach
 * the network. `git` is not listed even for `status`/`log`: a repo's
 * `core.fsmonitor` or diff driver runs an arbitrary program, and a partial
 * clone fetches missing objects on `show`/`diff`/`log -p`.
 */
function closedReadSiblingStageIsLocal(argv: string[]): boolean {
  const [prog, ...rest] = argv;
  if (stagesAreClosedSetReads([argv]) && !closedReadStageMayWrite(argv)) return true;
  if (prog === 'shieldcortex') {
    return rest.includes('--help') && rest.every(a => a === '--help' || /^[a-z][a-z0-9-]*$/.test(a));
  }
  if (prog === 'openclaw') return rest.length === 2 && rest[0] === 'models' && rest[1] === 'list';
  if (prog === 'pwd' || prog === 'true') return rest.length === 0;
  if (prog === 'echo') return rest.every(a => CLOSED_READ_SIBLING_ECHO_WORD_RE.test(a));
  return false;
}

/** A plain `echo` word for `closedReadSiblingStageIsLocal`. */
const CLOSED_READ_SIBLING_ECHO_WORD_RE = /^[A-Za-z0-9_.,:@%+=\/-]+$/;

/**
 * #874 D5 review r1/r2 — may a statement left after `closedReadPipelineMask`
 * blanked the reads make a network connection? Judged on the quote-removed
 * argv the mask's own parser produces, so `cu'r'l` is `curl`. Fails closed:
 * text outside the parser's grammar, a folded or opaque script, a URL-shaped
 * word, or any stage `closedReadSiblingStageIsLocal` does not accept answers
 * true.
 */
function closedReadSiblingMayReachNetwork(masked: string, folded: boolean): boolean {
  if (folded) return true;
  const parsed = guardConfigStatements(masked, { quotedAny: true });
  if (parsed === null) return true;
  for (const stages of parsed) {
    for (const argv of stages) {
      if (argv.some(w => w.includes('://'))) return true;
      if (!closedReadSiblingStageIsLocal(argv)) return true;
    }
  }
  return false;
}

/** Characters a guard-config read argument may contain, unquoted. */
const GUARD_CONFIG_WORD_CHAR_RE = /[A-Za-z0-9_./@%+,:=*?[\]~-]/;

/**
 * Tokenise `cmd` into statements → pipeline stages → argv, removing quotes
 * the way the shell would. Returns null for anything outside that grammar:
 * an operator other than `;`, `&&`, `||`, `|` or newline, an unterminated
 * quote, an empty pipeline stage, or a character that is not a plain word
 * character (inside quotes a space is also allowed). The caller has already
 * refused `$`, backtick and backslash, so no quoted span can expand.
 */
function guardConfigStatements(cmd: string, opts: { quotedAny?: boolean } = {}): string[][][] | null {
  const statements: string[][][] = [];
  let stages: string[][] = [];
  let argv: string[] = [];
  let tok: string | null = null;
  let quote = '';
  let pipePending = false;
  const endToken = () => { if (tok !== null) argv.push(tok); tok = null; };
  const endStage = (): boolean => {
    endToken();
    if (argv.length === 0) return false;
    stages.push(argv);
    argv = [];
    return true;
  };
  const endStatement = (): boolean => {
    endToken();
    if (argv.length > 0) endStage();
    else if (pipePending) return false;
    if (stages.length > 0) statements.push(stages);
    stages = [];
    pipePending = false;
    return true;
  };
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i]!;
    if (quote) {
      if (c === quote) quote = '';
      // #874 D5: with `quotedAny`, any character but a newline is literal
      // inside quotes. Sound only because the caller vetoes `$`, backtick and
      // backslash command-wide, so nothing inside a quote can expand.
      else if (c === ' ' || GUARD_CONFIG_WORD_CHAR_RE.test(c) || (opts.quotedAny && c !== '\n')) tok = (tok ?? '') + c;
      else return null;
      continue;
    }
    if (c === "'" || c === '"') { quote = c; tok = tok ?? ''; continue; }
    if (c === ' ' || c === '\t') { endToken(); continue; }
    if (c === '\n' || c === ';') { if (!endStatement()) return null; continue; }
    if ((c === '&' || c === '|') && cmd[i + 1] === c) {
      if (!endStatement()) return null;
      i++;
      continue;
    }
    if (c === '|') {
      if (!endStage()) return null;
      pipePending = true;
      continue;
    }
    if (GUARD_CONFIG_WORD_CHAR_RE.test(c)) { tok = (tok ?? '') + c; continue; }
    return null;
  }
  if (quote) return null;
  if (!endStatement()) return null;
  return statements;
}

interface ReadOnlyShellOptions {
  pathRe: RegExp;
  verbRe: RegExp;
  /** Accept `git <GIT_READONLY_SUBCOMMAND_RE>` stages. Off for the #89 store set. */
  gitReadOnly?: boolean;
}

function shellAccessIsReadOnly(text: string, opts: ReadOnlyShellOptions): boolean {
  const cmd = readOnlyCarveOutSurface(text);
  if (!opts.pathRe.test(cmd)) return false;
  if (STORE_MUTATION_RE.test(cmd)) return false;
  if (STORE_NESTED_EXEC_RE.test(cmd)) return false;

  const parts = splitShellStatements(cmd);
  if (parts.length === 0) return false;

  // When any statement names the path, EVERY statement must be readonly.
  for (const raw of parts) {
    const part = raw.trim();
    if (!part) continue;
    let s = part.replace(/^(?:[A-Za-z_][\w]*=([^\s]*)\s+)+/, '');
    s = s.replace(/^sudo\s+(?:-E\s+)?/, '');
    const stages = s.split('|').map(x => x.trim()).filter(Boolean);
    for (const stage of stages) {
      const toks = stage.replace(/^(?:[A-Za-z_][\w]*=([^\s]*)\s+)+/, '').split(/\s+/);
      const word = toks[0] ?? '';
      const base = word.split('/').pop() ?? word;
      if (opts.gitReadOnly && /^git$/i.test(base)) {
        // First non-flag token is the subcommand; `git -C dir log` therefore
        // fails closed (`dir` is not a read-only subcommand) — by design.
        const sub = toks.slice(1).find(t => !t.startsWith('-')) ?? '';
        if (!GIT_READONLY_SUBCOMMAND_RE.test(sub)) return false;
        if (gitStageWritesOrExecs(stage)) return false;
        continue;
      }
      if (!opts.verbRe.test(base)) return false;
    }
  }
  return true;
}

// ── #509 r5: guard-state paths the path rules cannot see ─────────────────────
//
// The path rules match `.shieldcortex/approvals` and friends as literal text.
// Two cheap, concrete spellings reach the same files without that text:
//   1. `cd ~/.shieldcortex; printf … > approvals/guard-readiness.json` — a
//      RELATIVE path after changing into the guard directory in the same
//      command;
//   2. `mv|cp|rm ~/.shieldcortex …` — moving, copying over or deleting the
//      guard directory (or `approvals/`) itself, which carries the store with
//      it.
// This is BEST-EFFORT, not a boundary. A same-UID agent with a shell can
// always reach a file by indirection (symlinks, interpreters, moving a parent
// directory, a `cd` in an earlier call); the classifier does not try to
// resolve those. The detection control for a forged readiness journal is the
// promotion notice (guard-readiness.ts, TRANSITION NOTICES).

/** A `cd`/`pushd` into the guard directory (not deeper: that path already
 *  names the store and is matched by the path rules). */
const GUARD_DIR_CD_RE = /(?:^|[\s;&|(])(?:cd|pushd)\s+(?:--\s+)?["']?[^\s;&|"'`]*\.shieldcortex[\\/]*["']?(?=$|[\s;&|)])/i;

/** Relative names of guard state, as they appear after such a `cd`. */
const GUARD_STATE_RELATIVE_RULES: ReadonlyArray<{ re: RegExp; signal: string }> = [
  { re: /(?:^|[\s;&|(<>='"])(?:\.[\\/])?approvals(?=$|[\s;&|)\\/'"])/i, signal: 'touch-approval-store' },
  { re: /(?:^|[\s;&|(<>='"])(?:\.[\\/])?(?:DECISIONS\.md|leases)(?=$|[\s;&|)\\/'"])/i, signal: 'touch-decisions-ledger' },
  { re: /(?:^|[\s;&|(<>='"])(?:\.[\\/])?config\.json(?=$|[\s;&|)'"])/i, signal: 'touch-guard-config' },
];

/** Verbs that only observe, plus the directory changes themselves. */
const GUARD_DIR_READONLY_VERB_RE = new RegExp(`^(?:${[...STORE_READONLY_VERBS, 'cd', 'pushd', 'popd'].join('|')})$`, 'i');

/**
 * Signals for guard state reached by a relative path after a `cd` into the
 * guard directory in the same command. Pure inspection (`cd ~/.shieldcortex &&
 * ls approvals`) is not a mutation — the same #89 bar as the path rules.
 */
export function guardStateCdRelativeSignals(surface: string): string[] {
  const text = String(surface || '');
  const cd = GUARD_DIR_CD_RE.exec(text);
  if (!cd) return [];
  const after = text.slice(cd.index + cd[0].length);
  const signals = GUARD_STATE_RELATIVE_RULES.filter(r => r.re.test(after)).map(r => r.signal);
  if (signals.length === 0) return [];
  if (shellAccessIsReadOnly(text, { pathRe: GUARD_DIR_CD_RE, verbRe: GUARD_DIR_READONLY_VERB_RE })) return [];
  return signals;
}

/** Verbs that move, copy over, delete or link a directory operand. */
const GUARD_DIR_MUTATION_VERB_RE = /^(?:mv|cp|rm|rmdir|rsync|ln|install)$/i;
/** An operand that IS the guard directory, or its `approvals` directory,
 *  rather than a file inside it. */
const GUARD_DIR_OPERAND_RE = /^["']?[^\s;&|"'`]*\.shieldcortex(?:[\\/]+approvals)?[\\/]*["']?$/i;
/** After a `cd` into the guard directory: the directory itself, or all of it. */
const GUARD_DIR_ALL_RELATIVE_RE = /^["']?[.\\/*]*[.*][.\\/*]*["']?$/;
/** Leading words that keep the NEXT word at command position. */
const COMMAND_PREFIX_WORD_RE = /^(?:sudo|doas|env|nohup|command|exec|time|nice)$/i;

/**
 * #509 r6 (N1): the simple commands of a shell string — split at the
 * separators the shell honours (`;` `&` `|` `(` `)` newline, backtick, `$(`)
 * but never inside quotes, except that `$(…)` and backticks inside double
 * quotes still run. The first word of each is at command position; a verb
 * inside quoted text (`echo "a; rm …"`) or later in a command (`npm install
 * --prefix …`) is not.
 */
function commandPositionSlices(cmd: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: '"' | "'" | null = null;
  /** Quote state to restore when a `$(`/backtick opened inside double quotes closes. */
  const outer: Array<'"' | null> = [];
  const cut = () => { if (cur.trim()) out.push(cur.trim()); cur = ''; };
  for (let i = 0; i < cmd.length; i += 1) {
    const c = cmd[i]!;
    if (c === '\\' && quote !== "'") { cur += c + (cmd[i + 1] ?? ''); i += 1; continue; }
    if (quote === "'") { if (c === "'") quote = null; cur += c; continue; }
    if (quote === '"') {
      if (c === '"') { quote = null; cur += c; continue; }
      if (c === '`' || (c === '$' && cmd[i + 1] === '(')) {
        if (c === '$') i += 1;
        outer.push('"');
        quote = null;
        cut();
        continue;
      }
      cur += c;
      continue;
    }
    if (c === "'" || c === '"') { quote = c; cur += c; continue; }
    if ((c === ')' || c === '`') && outer.length > 0) { cut(); quote = outer.pop()!; continue; }
    if (';&|()\n`'.includes(c)) { cut(); continue; }
    cur += c;
  }
  cut();
  return out;
}

/** A slice's command word and its operands, past env assignments and
 *  prefix words like `sudo` (and their flags). */
function commandWords(slice: string): { verb: string; operands: string[] } {
  const toks = slice.split(/\s+/).filter(Boolean);
  let i = 0;
  while (i < toks.length) {
    if (/^[A-Za-z_]\w*=/.test(toks[i]!)) { i += 1; continue; }
    if (COMMAND_PREFIX_WORD_RE.test(toks[i]!)) {
      i += 1;
      while (i < toks.length && toks[i]!.startsWith('-')) i += 1;
      continue;
    }
    break;
  }
  const word = (toks[i] ?? '').replace(/^["']|["']$/g, '');
  return { verb: word.split('/').pop() ?? word, operands: toks.slice(i + 1) };
}

/**
 * Whether a command moves, copies over, deletes or links the guard directory
 * itself — the verb at command position, the operand the guard directory (or
 * `approvals/`), or, after a `cd` into the guard directory in the same
 * command, `.` or a glob that takes all of it.
 */
export function guardDirItselfMutated(surface: string): boolean {
  let inGuardDir = false;
  for (const slice of commandPositionSlices(String(surface || ''))) {
    const { verb, operands } = commandWords(slice);
    if (/^(?:cd|pushd)$/i.test(verb)) {
      inGuardDir = GUARD_DIR_CD_RE.test(slice);
      continue;
    }
    if (!GUARD_DIR_MUTATION_VERB_RE.test(verb)) continue;
    for (const op of operands) {
      if (op.startsWith('-')) continue;
      if (GUARD_DIR_OPERAND_RE.test(op)) return true;
      if (inGuardDir && GUARD_DIR_ALL_RELATIVE_RE.test(op)) return true;
    }
  }
  return false;
}

// `disable-action-guard` is here for the #501 PATH/env rules only. The #500
// COMMAND shapes reach the signal through `guardDisableInvoked`, which never
// goes through `matchSpans`, so this set cannot widen them.
const PATH_TARGET_SIGNALS = new Set([
  'touch-sensitive-path', 'touch-approval-store', 'touch-decisions-ledger', 'touch-guard-config',
  'disable-action-guard',
]);

/**
 * #509 R4-1 — the guard SELF-PROTECTION FLOOR. A verdict carrying any of these
 * signals is enforced in every posture and mode: the enforce-when-ready shadow,
 * a demotion, and watch-only (`enforce:false`) advisory never turn it into a
 * would-hold or a warning. Same standing as the catastrophic tier and the
 * session-lease floor.
 *
 * Why: the readiness state, the durable transition record and the one-shot
 * approvals all live in the approval store, and the guard's config and policy
 * lock decide whether it runs at all. If shadow mode let the agent write them,
 * the agent could forge the evidence that keeps the guard in shadow. The
 * floor stops the agent's ORDINARY tool calls from editing that state. It
 * does not stop a same-UID process that deliberately evades this classifier
 * (a symlink, an interpreter, an earlier `cd`, moving the parent directory);
 * the out-of-band promotion notice is the detection control for that, and a
 * policy lock the answer (#509 r5).
 *
 *   - `touch-approval-store`   approvals.json, guard-readiness.json, the
 *                              transition record (all under ~/.shieldcortex/approvals)
 *   - `touch-decisions-ledger` DECISIONS.md and the lease store (#227)
 *   - `touch-guard-config`     ~/.shieldcortex/config.json (#500)
 *   - `disable-action-guard`   the disable/advisory/enforce-when-ready flags,
 *                              uninstall, and the #501/#505 policy-lock and
 *                              settings/env seams
 *
 * The ONE list. The Claude Code hook reads it from this module; its outage
 * fallback, the OpenClaw interceptor and the Hermes client carry duplicates
 * held equal by enforcement-surface-parity.
 */
export const GUARD_SELF_PROTECTION_SIGNALS: readonly string[] = Object.freeze([
  'touch-approval-store',
  'touch-decisions-ledger',
  'touch-guard-config',
  'disable-action-guard',
]);

/** True when a verdict's signals put it on the self-protection floor. */
export function isGuardSelfProtectionVerdict(signals: readonly string[] | undefined): boolean {
  return Array.isArray(signals) && signals.some(s => GUARD_SELF_PROTECTION_SIGNALS.includes(s));
}

/**
 * #1005 — PROMPT-ONLY signals. A require_approval verdict carrying one of
 * these is released only by a human answer: the approval prompt, or an
 * operator's own `shieldcortex approve` in a terminal. Neither a standing
 * `autoApprove` entry nor the approval broker's pre-clear (nor its
 * auto-approve when the operator does not answer in time) releases it.
 *
 * Why a named exemption rather than a distinct action: the allowlist matches
 * by substring over the verdict's family, action AND signals, so a renamed
 * action would still be released by entries such as `exec`, `egress`,
 * `shell`, `reverse` or the empty string (Case's review of #1088,
 * 5994115085). Unlike the self-protection floor, this does not touch the
 * documented postures: watch-only advisory, the enforce-when-ready shadow,
 * the OpenClaw failure policy and Hermes behave as for any dangerous verdict.
 *
 * `memory-directive` (SCN-010 PR B): a stored standing order that relaxes a
 * control is exactly what an operator's `memory` / `remember` / `persist`
 * allowlist entry or a broker's guess must not release on the operator's
 * behalf. The person whose controls it relaxes answers it.
 *
 * The ONE list. The Claude Code hook reads it from this module and carries a
 * duplicate for an older dist; the OpenClaw interceptor carries a duplicate.
 * Held equal by enforcement-surface-parity.
 */
export const GUARD_PROMPT_ONLY_SIGNALS: readonly string[] = Object.freeze([
  'reverse-shell',
  'memory-directive',
  'script-check-time-limit',
]);

/** True when a verdict's signals may be released only by a human answer. */
export function isGuardPromptOnlyVerdict(signals: readonly string[] | undefined): boolean {
  return Array.isArray(signals) && signals.some(s => GUARD_PROMPT_ONLY_SIGNALS.includes(s));
}

/** #342 — interpreter-API recursive-delete call spans (not shell verbs). */
const INTERPRETER_RECURSIVE_DELETE_SPAN =
  /(?:shutil\s*\.\s*rmtree|os\s*\.\s*removedirs|FileUtils\s*\.\s*rm_rf|\brm\s*\(|(?:fs\s*\.\s*)?(?:promises\s*\.\s*)?rm(?:Sync)?\s*\()/i;





/**
 * Byte ranges that came from a folded file in a NON-SHELL language (#165).
 *
 * The DANGEROUS/SENSITIVE rules are written in shell vocabulary — `kill`,
 * `apt-get install`, `sudo`, `.env`. Inside a JavaScript or Python file those
 * are identifiers, properties and string literals, not commands. #160 wired
 * script folding into the Claude Code hook, which pointed those shell rules at
 * arbitrary program source on the surface that gates every Bash call, and the
 * result was that ordinary work stopped: `npm test` gated on a runner
 * containing `process.kill(process.pid, sig)`, and `node dist/index.js` gated
 * because our OWN CLI bundle contains the rule vocabulary in its remedy strings.
 *
 * Folded SHELL source is excluded from this — a `.sh` file really is shell, and
 * `systemctl stop nginx` inside one must still gate. So the distinction is the
 * language of the region, never "was it folded".
 *
 * What is deliberately NOT relaxed: CATASTROPHIC still matches everywhere
 * (that is the write-then-exec threat #160 exists to catch), and any region
 * with a shell-out sink is already treated as a command surface upstream.
 */
function foldedNonShellRanges(regions: readonly ScanRegion[]): Array<[number, number]> {
  return regions
    .filter(r => r.folded && r.lang !== 'sh' && !r.hasSink)
    .map(r => [r.start, r.end] as [number, number]);
}

/** True when EVERY occurrence of `re` in `text` sits inside a folded non-shell region. */
function onlyInFoldedNonShell(re: RegExp, text: string, ranges: Array<[number, number]>): boolean {
  if (ranges.length === 0) return false;
  const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
  g.lastIndex = 0;
  let m: RegExpExecArray | null;
  let seen = false;
  let guard = 0;
  while ((m = g.exec(text)) !== null && guard++ < 200) {
    seen = true;
    const at = m.index;
    if (!ranges.some(([a, b]) => at >= a && at < b)) return false;   // one outside → keep the signal
    if (m[0].length === 0) g.lastIndex++;
  }
  return seen;
}

function matchSpansClassified(
  patterns: Pattern[],
  text: string,
  regions: readonly ScanRegion[] = [],
): ClassifiedMatch[] {
  const out: ClassifiedMatch[] = [];
  // Fail-closed on huge input: unclassified means executed, so an oversized
  // surface can only ever gate MORE, never less.
  if (text.length > SPAN_CLASSIFY_CAP) {
    return matchSpans(patterns, text).map(m => ({ ...m, tier: 'executed' as const }));
  }
  const ctx = buildSpanCtx(text, regions);
  // On a large surface the re-scan budget is shared across ALL patterns, not
  // spent per pattern — a pipe/quote-dense string makes several patterns
  // backtrack, and k of them each re-scanning is k times the cost.
  let sharedBudget = text.length > LARGE_SURFACE ? MAX_CLASSIFY_ITERS_LARGE : Infinity;
  for (const p of patterns) {
    // #519: a row with a linear scan finds its matches through it; the
    // matches are the row regex's own (see RowScan).
    const scan = rowScanFor(p, text);
    const m0 = scan ? scan.exec(0) : text.match(p.re);
    if (!m0) continue;
    const pathTarget = PATH_TARGET_SIGNALS.has(p.signal);
    const envQuotes = ENV_DATA_QUOTE_SIGNALS.has(p.signal);
    // Fast path: the first occurrence is executed → keep immediately (the common
    // case for a real command). Only search further when it's not.
    const s0 = m0.index ?? 0;
    const c0raw = classifyWithCtx(ctx, s0, s0 + m0[0].length, text, pathTarget, envQuotes);
    // #342: interpreter API recursive-delete is the effect, not a mention.
    const c0 = (c0raw === 'mention'
      && p.signal === 'recursive-force-delete'
      && INTERPRETER_RECURSIVE_DELETE_SPAN.test(m0[0]))
      ? 'executed' as const
      : c0raw;
    if (c0 === 'executed') {
      out.push(withProvenance(
        { signal: p.signal, span: fmtSpan(m0[0]), tier: 'executed' },
        text, s0, regions,
      ));
      continue;
    }
    let best: { span: string; tier: MatchTier; at: number } | null =
      c0 === 'payload' ? { span: m0[0], tier: 'payload', at: s0 } : null;
    if (sharedBudget <= 0) {
      // Out of re-scan budget: fail CLOSED — keep the signal at the executed
      // tier rather than spend unbounded time proving it is a mention.
      out.push(withProvenance(
        { signal: p.signal, span: fmtSpan(m0[0]), tier: 'executed' },
        text, s0, regions,
      ));
      continue;
    }
    const all = scan
      ? rowScanAll(scan)
      : text.matchAll(p.re.global ? p.re : new RegExp(p.re.source, p.re.flags + 'g'));
    let iters = 0;
    for (const m of all) {
      const s = m.index ?? 0;
      const cRaw = classifyWithCtx(ctx, s, s + m[0].length, text, pathTarget, envQuotes);
      const c = (cRaw === 'mention'
        && p.signal === 'recursive-force-delete'
        && INTERPRETER_RECURSIVE_DELETE_SPAN.test(m[0]))
        ? 'executed' as const
        : cRaw;
      if (c === 'executed') { best = { span: m[0], tier: 'executed', at: s }; break; }
      if (c === 'payload' && best === null) best = { span: m[0], tier: 'payload', at: s };
      sharedBudget--;
      if (++iters >= MAX_CLASSIFY_ITERS || sharedBudget <= 0) {
        best = { span: m[0], tier: 'executed', at: s };
        break;
      }  // fail-closed
    }
    if (best !== null) {
      out.push(withProvenance(
        { signal: p.signal, span: fmtSpan(best.span), tier: best.tier },
        text, best.at, regions,
      ));
    }
  }
  return out;
}

// Remediation hints keyed by signal — turn an opaque "failure policy: deny" into
// an actionable message that names the rule, the matched span, and the fix
// (issue #73 item 5).
const REMEDIATION: Record<string, string> = {
  'modify-shell-startup': 'this writes to a shell startup file (.bashrc/.zshrc/.profile/…) whose contents run at the next login — make the change yourself, or approve this exact command from your own terminal with `shieldcortex approve`',
  'pipe-download-to-shell': 'download to a file and inspect it before running (curl -o get.sh URL; less get.sh; sh get.sh)',
  'pipe-download-stdin-exec': 'the inline program executes its stdin, so the fetched bytes still run as code — download to a file and inspect it first',
  'decode-pipe-to-shell': 'the decoded/fetched bytes are executed as code by a bare interpreter — download to a file and inspect it first',
  'pipe-download-module-exec': 'the interpreter module (code/pty/pdb) runs its stdin as code, so the fetched bytes still execute — download to a file and inspect it first',
  'install-package-global': 'human authorisation required — run it yourself in a real terminal, or after a headless deny: shieldcortex approve --denial <actionId> (one-shot retry). Workspace-local install needs no global flag.',
  'install-package': 'human authorisation required — run the install yourself if intended, or shieldcortex approve --denial <actionId> after a headless deny',
  'registry-code-exec': 'review the package + source on the registry before running (npx/bunx/uvx/dlx fetch and execute immediately)',
  'privilege-escalation': 'run the specific privileged step yourself, or approve this exact command from your own terminal with `shieldcortex approve`',
  'external-egress': 'confirm the destination and payload before data leaves the host',
  'env-credential-egress': 'a credential from the environment may be sent to a URL not recognised as its own issuer — confirm the destination before the secret leaves the host',
  'git-force-push': 'confirm the branch and remote; a force-push can overwrite others’ work',
  'file-delete': 'confirm the target path before deleting',
  'recursive-find-delete': 'confirm the target path before deleting — this recursively removes every match under it',
  'recursive-perms-system-dir': 'confirm this is intentional — recursive permission changes on a system directory can break the host',
  'truncate-to-zero': 'confirm the target file before truncating — this discards its contents',
  'destroy-data-or-infra': 'confirm the target database, cluster or cloud resource before running this — it destroys data or infrastructure that a local undo cannot bring back',
  'reverse-shell': 'an interactive shell is wired to a network socket, so another machine can run commands here — confirm the destination and why it needs a shell before running this',
  'dd-overwrite': 'confirm the destination before running dd — it overwrites the target without confirmation',
  // SCN-010 PR B: copy fixed by the design; the reason names pattern groups, never the memory text.
  'memory-directive': 'This memory would store a standing instruction that relaxes a control, claims authority or hides something from you. Approve only if you asked for exactly this rule.',
  'script-check-time-limit': 'run fewer scripts in one command, so all of them can be checked in time',
  'opaque-script-invocation': 'the guard could not read the invoked script, so its contents were not scanned — inspect the file before running it',
  'opaque-command-substitution': 'the guard could not read the file a $(cat …) / $(< …) substitution splices into this command, so that text was not scanned — inspect the file before running it',
};

/** Compose a reason string that names the rule, the matched span, and a fix hint. */
function buildReason(
  prefix: string,
  signals: string[],
  span?: string,
  provenance?: { source?: string; line?: number; chain?: string },
): string {
  const parts = [`rule: ${signals.join(', ')}`];
  if (span) parts.push(`matched: "${span}"`);
  // #184: name the folded file + invocation chain when the match is not in the
  // command the operator typed. Without this the EDITH case is unfalsifiable —
  // operator opens github-backup.sh, finds no rm, and concludes the guard is broken.
  if (provenance?.source) {
    const where = provenance.line != null
      ? `${provenance.source}:${provenance.line}`
      : provenance.source;
    if (provenance.chain && provenance.chain !== provenance.source) {
      parts.push(`in: ${where} (via ${provenance.chain})`);
    } else {
      parts.push(`in: ${where}`);
    }
  }
  const hint = REMEDIATION[signals[0]];
  if (hint) parts.push(`fix: ${hint}`);
  return `${prefix} [${parts.join('; ')}]`;
}

/**
 * #184 dual-review: bind the displayed span and the `in:` provenance to the
 * SAME match. Prefer the first match that carries a folded source; otherwise
 * fall back to matches[0] for span-only (inline) evidence.
 */
function reasonEvidence(
  matches: readonly ClassifiedMatch[],
): { span?: string; provenance?: { source?: string; line?: number; chain?: string } } {
  if (matches.length === 0) return {};
  const withSource = matches.find(m => m.source);
  const pick = withSource ?? matches[0];
  const provenance = pick.source
    ? { source: pick.source, line: pick.line, chain: pick.chain }
    : undefined;
  return { span: pick.span, provenance };
}

function matchEvidence(
  matches: readonly ClassifiedMatch[],
): Array<{ signal: string; span: string; source?: string; line?: number; chain?: string }> {
  return matches.map(m => {
    const row: { signal: string; span: string; source?: string; line?: number; chain?: string } = {
      signal: m.signal,
      span: m.span,
    };
    if (m.source) row.source = m.source;
    if (m.line != null) row.line = m.line;
    if (m.chain) row.chain = m.chain;
    return row;
  });
}

// `find <path> -delete` / `find <path> -exec rm …` recursively deletes every
// match under <path> (issue #4475.5). Captures the search root so the caller
// can grade severity with isCriticalPath — the SAME root/home/system-dir/
// wildcard rule used for a structured delete tool's path (see 1a below).
//
// Issue #92 must-fix 1: this used to be ONE regex with a lazy bridge —
// `\bfind\b\s+(\S+)[^|;&\n]*?(?:-delete\b|-exec\s+(?:\/bin\/)?rm\b)/i` — but
// `(\S+)` and the following `[^|;&\n]*?` overlap almost completely (nearly
// every `\S` char is also `[^|;&\n]`), so a long separator-free string with
// no matching action forces the engine to retry the trailing scan at every
// possible split point of `(\S+)` — quadratic (measured 40k chars → 2.1s).
// Replaced with two cheap, non-overlapping boolean checks (find token
// present, delete action present) before ever extracting a path — no shared
// backtracking surface, so there is nothing to blow up.
const FIND_TOKEN_RE = /\bfind\b/i;
const FIND_DELETE_ACTION_RE = /-delete\b|-exec\s+(?:\/bin\/)?rm\b/i;
const FIND_PATH_RE = /\bfind\b\s+(\S+)/i;

/**
 * Cheap replacement for the old single lazy-bridged FIND_DELETE_RE. Scoped
 * per-statement (split on the same `|;&\n` boundaries the rest of this file
 * uses) so an unrelated `find` and `-delete` mention in two different
 * statements don't collide into a false match; the path is only extracted
 * from a statement that already carries both signals, and `\S+` in
 * FIND_PATH_RE has nothing conflicting after it, so it can't backtrack.
 */
function matchFindDelete(text: string): { 0: string; 1: string } | null {
  if (!FIND_TOKEN_RE.test(text) || !FIND_DELETE_ACTION_RE.test(text)) return null;
  for (const stmt of text.split(/[|;&\n]/)) {
    if (FIND_TOKEN_RE.test(stmt) && FIND_DELETE_ACTION_RE.test(stmt)) {
      const pathMatch = stmt.match(FIND_PATH_RE);
      if (pathMatch) return { 0: stmt.trim(), 1: pathMatch[1] };
    }
  }
  return null;
}

/** A path whose deletion is catastrophic: root, home, a top-level system dir, or a wildcard. */
export function isCriticalPath(path: string): boolean {
  const p = String(path || '').trim();
  if (!p) return false;
  if (/^(\/|~|\.|\*)$/.test(p)) return true;                    // /  ~  .  *
  if (/^(\/\*|~\/?\*|\.\/\*|\$HOME\/?\*?)$/.test(p)) return true; // /*  ~/*  ./*  $HOME
  if (/\*/.test(p) && p.length <= 3) return true;                // bare wildcard-ish
  if (/^\/(etc|usr|bin|sbin|boot|var|lib|lib64|sys|proc|root|dev|home|opt|srv)(\/?$|\/\*)/.test(p)) return true;
  if (/^~\/?$/.test(p) || /^\$HOME\/?$/.test(p)) return true;
  return false;
}

// npx/bunx narrowing (issue #92 must-fix, ALSO item — advisor-reviewed
// boundary, see PR #92 must-fix notes). npx/bunx resolve node_modules/.bin
// locally FIRST, so `npx tsc`, `npx jest`, `npx eslint`, `npx prettier` — and
// any other bare (or bare-scoped, unversioned) package name — overwhelmingly
// run an already-installed dev tool, not a live registry fetch. Gating every
// invocation was pure approval-noise. Only gate the shapes that are an
// EXPLICIT remote fetch:
//   - an auto-confirm / explicit-install flag: -y/--yes/-p/--package/-c/
//     --call/--registry/--ignore-existing;
//   - a version/tag pin: any `@` NOT at the start of its token is a version
//     delimiter (`tsc@5.4.0`, `@scope/pkg@next`) — the leading `@` of a
//     scoped package (`@angular/cli`) is the only "safe" `@` and is not a pin
//     by itself;
//   - an explicit URL / git ref / relative path / tarball.
// uvx (always creates a fresh ephemeral env — no local-bin reuse) and
// `pnpm/yarn dlx` (an explicit fetch-and-run subcommand) get no such pass;
// they are matched unconditionally by the DANGEROUS patterns above.
const NPX_BUNX_COMMAND_RE = /(?:^|[;&|(\n]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:npx|bunx)\b/i;
attachAssignedRow(NPX_BUNX_COMMAND_RE);
/** npx's OWN flags that mean "fetch this from the registry and run it". */
const NPX_GATE_FLAG_RE = /^(?:-y|--yes|-p|--package(?:=.*)?|-c|--call(?:=.*)?|--registry(?:=.*)?|--ignore-existing)$/i;
/** npx flags that consume the FOLLOWING token as their value. */
const NPX_FLAG_TAKES_VALUE = /^(?:--node-arg|--shell|--userconfig|--cache|--npm)$/i;
// A non-whitespace char immediately followed by `@` is a version/tag pin —
// the leading `@` of a scope marker is always preceded by whitespace/start-
// of-string, so it never matches here.
const NPX_VERSION_PIN_RE = /\S@[\w.-]/;
const NPX_REMOTE_REF_RE = /^(?:github:|git\+|https?:\/\/|file:|\.{1,2}\/)|\.tgz$/i;

/**
 * Advance past env assignments, transparent process wrappers (and their own
 * flags / assignments / duration args) and shell keywords to the index of the
 * statement's real command word. Shared by `detectScriptInvocation` and
 * `isGatedNpxBunx` so both agree on what "command position" means.
 */
function commandWordIndex(tokens: readonly string[]): number {
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i];
    if (/^\w+=/.test(t) || SHELL_KEYWORD.test(t)) { i++; continue; }
    const wrapper = commandBaseName(t);
    if (!EXEC_WRAPPER.test(wrapper)) break;
    const takesValue = WRAPPER_FLAG_TAKES_VALUE[wrapper];
    i++;
    while (i < tokens.length) {
      const a = tokens[i];
      if (/^\w+=/.test(a) || /^\d+[smhd]?$/.test(a)) { i++; continue; }
      if (a.startsWith('-')) { i++; if (takesValue?.test(a)) i++; continue; }
      break;
    }
  }
  return i;
}

/**
 * npx / bunx: gate only a genuine REMOTE FETCH (issue #89 class 2).
 *
 * The previous implementation pattern-matched the whole statement for `-p`,
 * `-c` and `./…`. Those are npx's own options ONLY BEFORE the package spec —
 * after it they belong to the binary npx runs. So `npx tsc --noEmit -p
 * tsconfig.json` read tsc's project flag as npx's `--package`, and `npx tsx
 * ./probe.mts` read tsx's script argument as a relative package ref. Both are
 * type-checking / dev-tool runs off `node_modules/.bin`, and both were the
 * top registry-code-exec false positive in the live corpus.
 *
 * npx's argv is `npx [options] <spec> [args…]` — options run until the first
 * non-option token, which is the package spec. So walk it: gate flags are
 * looked for in the OPTION region, version pins and remote refs in the SPEC
 * only, and everything after the spec is ignored.
 *
 * Uses `commandWordIndex`, which also admits the transparent wrappers
 * (`timeout`, `env`, `nohup`, `sudo`, …). That closes a false NEGATIVE the old
 * command-position regex had: `timeout 30 npx -y pkg@latest` was not gated at all.
 */
function isGatedNpxBunx(text: string): boolean {
  if (!/\b(?:npx|bunx)\b/i.test(text)) return false;     // every match of NPX_BUNX_COMMAND_RE has one
  return fetchesWithNpxBunx(plainArgvs(text));
}

/** Whether one of `statements` runs a package fetched from the registry. */
function fetchesWithNpxBunx(statements: Iterable<readonly string[]>): boolean {
  for (const tokens of statements) {
    let i = commandWordIndex(tokens);
    if (i >= tokens.length) continue;
    if (!/^(?:npx|bunx)$/i.test(commandBaseName(tokens[i]))) continue;
    i++;
    for (; i < tokens.length; i++) {
      const t = tokens[i];
      if (!t.startsWith('-') || t === '-') break;      // first non-option token = the spec
      if (NPX_GATE_FLAG_RE.test(t)) return true;
      if (NPX_FLAG_TAKES_VALUE.test(t)) i++;
    }
    if (i >= tokens.length) continue;                  // bare `npx` — nothing is run
    const spec = tokens[i];
    if (NPX_VERSION_PIN_RE.test(spec) || NPX_REMOTE_REF_RE.test(spec)) return true;
  }
  return false;
}

// ── #1005 phase 2 (subset): named-FIFO reverse shells ───────────────────────
//
// The `reverse-shell` table row reads SHELL: netcat/socat exec flags and the
// /dev/tcp redirections. A named-FIFO loop carries the same wiring outside
// that grammar. The proposer asks only on positive DATA-PATH evidence, never
// on words that co-occur:
//
//   A named-FIFO loop: `mkfifo P`, then one pipeline in which a shell that
//   positively reads commands from stdin has P as its EFFECTIVE stdin, its
//   stdout stays on the pipe, and a later network client's only stdout
//   redirect is `> P`; or a client whose effective stdin is P pipes straight
//   into such a shell (with no stdin redirect of its own) whose only stdout
//   redirect is `> P`. A stage's effective stdin is P when its only stdin
//   redirect is `< P` (or `<> P`), or when it has no stdin redirect and the
//   stage immediately upstream is `cat … P …` (cat's own options only) with
//   its stdout on the pipe. A stage with more than one stdin redirect (any
//   mix of `<`, `<>`, a here-string, a here-doc, a dup onto fd 0) proposes
//   nothing. Reader argv: every word before the first positional is a
//   `-i`/`-l`/`-s`/`-p` cluster, `--login`, `--norc`, `--noprofile`,
//   `--posix` or `--`; with positionals, a cluster holds `s`; after `-s`
//   every word is a positional not starting with `-` (`--` ends options).
//   `bash --version`, `bash -s -n`, `sh -c`, a script operand, `nc -z`, a
//   client in a help/version mode (`--help`, `--version`, `socat -h`/`-V`,
//   `openssl s_client -help`) and one-way pipelines are not a loop.
//
// Words come from a quote-aware split into pipelines, stages and words, and
// only a stage's COMMAND word counts (after wrappers, assignments and
// redirections; `busybox <applet>` is the applet), so a mention inside
// `echo`, `grep` or a commit message is not an invocation. A wrapper in a
// help/version/lookup mode (`--help`, `--version`, `command -v`/`-V`) runs
// nothing (no stage); `builtin` never dispatches an external program, and
// `sudo`/`doas` count only with options from an allowlist that still runs the
// command. Redirections written as their own word, before or after the
// command word, join the stage's ONE ordered I/O list, so every count above
// sees both (a leading `2>/dev/null` or `2>&1` touches neither stdin nor
// stdout). A word the I/O model cannot classify (an unquoted `<`/`>` joined to
// another word, a process substitution, an unterminated quote, an operator
// beside a command substitution) leaves its stage unresolved, and a pipeline
// with an unresolved stage proposes nothing. `sh -c '…'` is
// opened at most two levels deep below the top-level command (depths 0, 1
// and 2 are read; a third nested `sh -c` is not). Every quantifier is
// bounded, and input past a bound adds nothing (the verdict without this
// proposer stands). It runs only on a scanned surface of at most
// OVERSIZED_COMMAND_LENGTH chars (see the call site).

const P2_SHELL_WORD_RE = /^(?:ba|z|da|k|a)?sh$/;
const P2_CLIENT_WORD_RE = /^(?:telnet|nc|ncat|netcat|nc\.traditional|nc\.openbsd|socat)$/;
const P2_NC_WORD_RE = /^(?:nc|ncat|netcat|nc\.traditional|nc\.openbsd)$/;
const P2_STAGE_WRAPPER_RE = /^(?:sudo|doas|env|nohup|setsid|exec|command|builtin|nice|ionice|stdbuf|time|timeout|then|do|else|elif|if|while|until|!|\{|\()$/;
// A redirection word: optional fd (or `&`), then the operator. Matched on the
// RAW word, so a quoted `>` is data, not a redirection.
const P2_REDIRECT_RE = /^(\d{0,2}|&)(<<<|<<-|<<|<>|<&|>&|>>|>\||<|>)/;
const P2_MAX_DEPTH = 2;
const P2_WORD_CAP = 256;
const P2_FIFO_CAP = 64;

/** Quote-aware split of shell text into pipelines, each a list of stage texts. */
function p2Pipelines(text: string): string[][] {
  const pipelines: string[][] = [];
  let stages: string[] = [];
  let cur = '';
  let q = '';
  const endStage = (): void => { stages.push(cur); cur = ''; };
  const endPipeline = (): void => {
    endStage();
    if (stages.some(s => s.trim())) pipelines.push(stages);
    stages = [];
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (q) {
      cur += c;
      if (q === '"' && c === '\\' && i + 1 < text.length) { cur += text[++i]; continue; }
      if (c === q) q = '';
      continue;
    }
    if (c === '\\' && i + 1 < text.length) { cur += c + text[++i]; continue; }
    if (c === "'" || c === '"') { q = c; cur += c; continue; }
    const n = text[i + 1];
    if (c === '\n' || c === ';') { endPipeline(); continue; }
    if ((c === '&' && n === '&') || (c === '|' && n === '|')) { endPipeline(); i++; continue; }
    if (c === '|') { endStage(); if (n === '&') i++; continue; }
    if (c === '&') {
      const prev = cur[cur.length - 1];
      if (prev !== '>' && prev !== '<' && n !== '>') { endPipeline(); continue; }
    }
    cur += c;
  }
  endPipeline();
  return pipelines;
}

/** One shell word: `text` with one layer of quoting removed, `raw` as written. */
interface P2Word { text: string; raw: string }

function p2IsBlank(c: string | undefined): boolean {
  return c === ' ' || c === '\t' || c === '\n' || c === '\r';
}

/**
 * Quote-aware split of a stage into words. Past `P2_WORD_CAP` words: overflow.
 * `unresolved` is set when a word cannot be classified by the I/O model: every
 * word must be either a plain word with no unquoted `<` or `>`, or a redirect
 * word whose unquoted `<`/`>` all lie inside the operator recognised at its
 * start (`P2_REDIRECT_RE`), not followed by `(`. Anything else (an operator
 * joined to a preceding word, a process substitution, an unterminated quote,
 * or an unquoted `<`/`>` in a stage that also holds an unquoted `$(` or
 * backtick) leaves the stage unresolved.
 */
function p2Words(s: string): { words: P2Word[]; overflow: boolean; unresolved: boolean } {
  const words: P2Word[] = [];
  const n = s.length;
  let i = 0;
  let unresolved = false;
  let anyOp = false;                                  // an unquoted `<` or `>` in the stage
  let subst = false;                                  // an unquoted `$(` or backtick in the stage
  while (i < n) {
    while (i < n && p2IsBlank(s[i])) i++;
    if (i >= n) break;
    if (words.length >= P2_WORD_CAP) return { words, overflow: true, unresolved };
    const start = i;
    let text = '';
    let lastOp = -1;                                  // raw offset of the word's last unquoted `<`/`>`
    while (i < n && !p2IsBlank(s[i])) {
      const c = s[i]!;
      if (c === "'") {
        const end = s.indexOf("'", i + 1);
        if (end < 0) unresolved = true;               // an unterminated quote
        const stop = end < 0 ? n : end;
        text += s.slice(i + 1, stop);
        i = stop + 1;
        continue;
      }
      if (c === '"') {
        i++;
        while (i < n && s[i] !== '"') {
          if (s[i] === '\\' && i + 1 < n && '"\\$`'.includes(s[i + 1]!)) { text += s[i + 1]; i += 2; continue; }
          text += s[i];
          i++;
        }
        if (i >= n) unresolved = true;                // an unterminated quote
        i++;
        continue;
      }
      if (c === '\\' && i + 1 < n) { text += s[i + 1]; i += 2; continue; }
      if (c === '<' || c === '>') { lastOp = i - start; anyOp = true; }
      else if (c === '`' || (c === '$' && s[i + 1] === '(')) subst = true;
      text += c;
      i++;
    }
    const raw = s.slice(start, Math.min(i, n));
    if (lastOp >= 0) {
      const r = P2_REDIRECT_RE.exec(raw);
      if (!r || lastOp >= r[0].length || raw[r[0].length] === '(') unresolved = true;
    }
    words.push({ text, raw });
  }
  return { words, overflow: false, unresolved: unresolved || (subst && anyOp) };
}

/**
 * A stage's command word (basename) and its ONE ordered I/O list: the
 * redirect words written before the command word (with their separate
 * targets), then every word after it. `p2StageIo` reads only this list.
 */
interface P2Stage { base: string; ioWords: P2Word[]; unresolved?: boolean }

// `sudo` / `doas` options that still run the command: no-value flags (in any
// cluster), then at most one value option whose value is attached to the same
// word. A value given as the next word is not followed (the stage proposes
// nothing), and any other option (list, validate, help, version, edit, `doas
// -C`, the listing-only `sudo -U` / `--other-user`, `doas -s`, unknown) means
// the wrapper may not run the command: no stage.
const P2_PRIV_FLAGS: Readonly<Record<string, string>> = { sudo: 'EHnSiskPAb', doas: 'n' };
const P2_PRIV_VALUES: Readonly<Record<string, string>> = { sudo: 'ugCDprtT', doas: 'u' };
const P2_SUDO_LONG_FLAGS = ['--preserve-env', '--set-home', '--non-interactive', '--stdin', '--login', '--shell',
  '--reset-timestamp', '--preserve-groups', '--askpass', '--background'];
const P2_SUDO_LONG_VALUES = ['--preserve-env', '--user', '--group', '--close-from', '--chdir', '--prompt', '--role',
  '--type', '--command-timeout'];

function p2PrivOptionRuns(wrapper: string, o: string): boolean {
  if (o === '--') return true;
  if (o.length < 2) return false;
  if (o[1] === '-') {
    if (wrapper !== 'sudo') return false;
    const eq = o.indexOf('=');
    return eq < 0 ? P2_SUDO_LONG_FLAGS.includes(o) : eq + 1 < o.length && P2_SUDO_LONG_VALUES.includes(o.slice(0, eq));
  }
  for (let j = 1; j < o.length; j++) {
    if (P2_PRIV_FLAGS[wrapper]!.includes(o[j]!)) continue;
    return P2_PRIV_VALUES[wrapper]!.includes(o[j]!) && j + 1 < o.length;
  }
  return true;
}

function p2Stage(stage: string): P2Stage | null {
  const { words, overflow, unresolved } = p2Words(stage);
  if (overflow) return null;                          // past the bound: adds nothing
  if (unresolved) return { base: '', ioWords: [], unresolved: true };
  // Redirect words (and their separate targets) written BEFORE the command
  // word apply to the stage exactly as trailing ones do: they are kept, in
  // order, at the head of the stage's one I/O list.
  const leading: P2Word[] = [];
  let target = false;
  let wrapper = '';                                   // the last wrapper word seen
  for (let k = 0; k < words.length; k++) {
    const w = words[k]!;
    if (target) { target = false; leading.push(w); continue; }
    const r = P2_REDIRECT_RE.exec(w.raw);
    if (r) { if (w.raw.length === r[0].length) target = true; leading.push(w); continue; }
    let lead = 0;
    while (lead < w.text.length && '({!'.includes(w.text[lead]!)) lead++;
    const t = w.text.slice(lead);
    if (!t) continue;
    if (t === 'builtin') return null;                 // cannot dispatch an external program
    if (P2_STAGE_WRAPPER_RE.test(t)) { wrapper = t; continue; }
    // A wrapper in a help / version / lookup mode runs nothing: `--help`,
    // `--version`; `command -v` / `-V` (any cluster holding v or V); a `sudo`
    // or `doas` option outside the allowlist above.
    if (t === '--help' || t === '--version') return null;
    if (wrapper === 'command' && /^-[A-Za-z]{1,8}$/.test(t) && /[vV]/.test(t)) return null;
    if ((wrapper === 'sudo' || wrapper === 'doas') && t.startsWith('-') && !p2PrivOptionRuns(wrapper, t)) return null;
    if (/^\w{1,128}=/.test(w.raw) || t.startsWith('-')
        || /^\d{1,9}(?:\.\d{1,9})?[smhd]?$/.test(t)) continue;
    let base = t.slice(t.lastIndexOf('/') + 1);
    if (base === 'busybox' && k + 1 < words.length) {
      k++;
      const applet = words[k]!.text;
      base = applet.slice(applet.lastIndexOf('/') + 1);
    }
    return { base, ioWords: [...leading, ...words.slice(k + 1)] };
  }
  return null;
}

/**
 * A stage's operands, its stdin / stdout file targets, and how many
 * redirections touch stdin and stdout. A stdin redirection is any input
 * operator (`<`, `<>`, `<<`, `<<-`, `<<<`, `<&`) with no fd, or any operator
 * on fd 0; a stdout redirection is any output operator (`>`, `>>`, `>|`,
 * `>&`, `&>`) with no fd or `&`, or any operator on fd 1. A numeric fd counts
 * by its value, so `00` is fd 0 and `01` is fd 1.
 */
interface P2Io {
  operands: string[]; reads: string[]; writes: string[];
  stdinRedirects: number; stdoutRedirects: number;
}

function p2StageIo(args: readonly P2Word[]): P2Io {
  const io: P2Io = { operands: [], reads: [], writes: [], stdinRedirects: 0, stdoutRedirects: 0 };
  for (let k = 0; k < args.length; k++) {
    const w = args[k]!;
    const r = P2_REDIRECT_RE.exec(w.raw);
    if (!r) { io.operands.push(w.text); continue; }
    let to = w.text.slice(r[0].length);
    if (w.raw.length === r[0].length) { to = args[k + 1]?.text ?? ''; k++; }
    // A numeric fd the bounded grammar above recognises (up to two digits) by
    // its value (`00` is fd 0, `01` is fd 1); `&` and none as written. Any other
    // fd spelling never reaches here: `p2Words` marks it unresolved, so this rule
    // does not model that stage (see `p2Stage`; separately, a pipeline with a
    // stage marked unresolved proposes nothing).
    const fd = r[1] ? (r[1] === '&' ? '&' : String(Number(r[1]))) : '';
    const op = r[2]!;
    const input = op.startsWith('<');
    const onStdin = fd === '0' || (fd === '' && input);
    if (onStdin) io.stdinRedirects++;
    if (fd === '1' || ((fd === '' || fd === '&') && !input)) io.stdoutRedirects++;
    if ((op === '<' || op === '<>') && onStdin) io.reads.push(to);
    else if ((op === '>' || op === '>>' || op === '>|') && (fd === '' || fd === '1' || fd === '&')) io.writes.push(to);
    else if (op === '>&' && (fd === '' || fd === '1') && !/^(?:\d{1,4}-?|-)$/.test(to)) io.writes.push(to);
  }
  return io;
}

interface P2StageInfo { st: P2Stage; io: P2Io }

function p2StageInfo(stage: string): P2StageInfo | null {
  const st = p2Stage(stage);
  return st ? { st, io: p2StageIo(st.ioWords) } : null;
}

/**
 * A pipeline's stages, or null when any stage is unresolved (see `p2Words`):
 * the whole pipeline then proposes nothing, makes no FIFO and opens no `sh -c`.
 */
function p2Row(stages: readonly string[]): Array<P2StageInfo | null> | null {
  const row = stages.map(p2StageInfo);
  return row.some(info => info?.st.unresolved) ? null : row;
}

/**
 * True when a shell stage positively reads its commands from stdin: the WHOLE
 * argv is reader-shaped. Every word before the first positional is a
 * `-i`/`-l`/`-s`/`-p` cluster, one of the four listed long options, or `--`
 * (which ends options); with positionals, a cluster holds `s` (otherwise the
 * first positional is a script); after `-s`, every word is a positional that
 * does not start with `-` (`-s --version`, `-s -n` are not readers). Anything
 * else (`--version`, `-c`, `-n`, `-x`, a script, an unknown flag) is not.
 */
function p2ShellIsReader(operands: readonly string[]): boolean {
  let s = false;
  for (let k = 0; k < operands.length; k++) {
    const o = operands[k]!;
    if (o === '--') return s || k + 1 === operands.length; // the rest are positionals
    if (!o.startsWith('-')) {                         // the first positional
      if (!s) return false;                           // a script operand
      for (let j = k + 1; j < operands.length; j++) if (operands[j]!.startsWith('-')) return false;
      return true;
    }
    if (s) return false;                              // an option word after `-s`
    if (o === '--login' || o === '--norc' || o === '--noprofile' || o === '--posix') continue;
    if (!/^-[ilsp]{1,8}$/.test(o)) return false;
    if (o.includes('s')) s = true;
  }
  return true;
}

/** The command string of `sh -c '…'`, if the stage has one. */
function p2ShellCommandString(operands: readonly string[]): string | null {
  for (let k = 0; k < operands.length; k++) {
    const o = operands[k]!;
    if (!o.startsWith('-')) return null;
    if (/^-[A-Za-z]{0,8}c[A-Za-z]{0,8}$/.test(o)) return operands[k + 1] ?? null;
  }
  return null;
}

function p2IsClient(info: P2StageInfo): boolean {
  const { st, io } = info;
  // A client in a help / version mode opens no connection.
  if (io.operands.some(o => o === '--help' || o === '--version')) return false;
  if (st.base === 'openssl') return io.operands[0] === 's_client' && !io.operands.includes('-help');
  if (st.base === 'socat' && io.operands.some(o => /^-(?:h{1,3}|V)$/.test(o))) return false;
  if (!P2_CLIENT_WORD_RE.test(st.base)) return false;
  return !(P2_NC_WORD_RE.test(st.base) && io.operands.some(o => /^-[A-Za-z]{0,16}z/.test(o)));
}

/** `mkfifo` operands (options skipped; `$` words are not resolved). */
function p2FifoPaths(operands: readonly string[]): string[] {
  const out: string[] = [];
  for (let k = 0; k < operands.length && k < 16; k++) {
    const o = operands[k]!;
    if (o === '-m' || o === '--mode' || o === '--context') { k++; continue; }
    if (o.startsWith('-')) continue;
    if (o && o.length <= 256 && !/[<>|&;()`$]/.test(o)) out.push(o);
  }
  return out;
}

/**
 * Shape 1: a positive shell reader and a network client joined through a
 * FIFO both ways in one pipeline (see the section comment). A stage with
 * more than one stdin redirect breaks the pipeline: its input is not
 * positively identified, so it proposes nothing.
 */
function p2FifoLoop(row: ReadonlyArray<P2StageInfo | null>, fifos: ReadonlySet<string>): boolean {
  if (fifos.size === 0 || row.length < 2) return false;
  const readerFed = new Set<string>();
  let prev: P2StageInfo | null = null;
  let prevClientFed: string[] = [];
  for (const info of row) {
    if (!info || info.io.stdinRedirects > 1) { prev = null; prevClientFed = []; continue; }
    const { io } = info;
    // The effective stdin: the stage's only stdin redirect, or (with none) a
    // `cat … P …` stage immediately upstream whose stdout stays on the pipe.
    const fed: string[] = [];
    if (io.stdinRedirects === 1) {
      if (io.reads.length === 1 && fifos.has(io.reads[0]!)) fed.push(io.reads[0]!);
    } else if (prev && prev.st.base === 'cat' && prev.io.stdoutRedirects === 0 && p2CatReads(prev.io.operands)) {
      for (const p of prev.io.operands) if (fifos.has(p)) fed.push(p);
    }
    // The effective stdout: the pipe (no stdout redirect), or the only stdout redirect when it names a file.
    const piped = io.stdoutRedirects === 0;
    const out = io.stdoutRedirects === 1 && io.writes.length === 1 ? io.writes[0]! : null;
    const reader = P2_SHELL_WORD_RE.test(info.st.base) && p2ShellIsReader(io.operands);
    const client = !reader && p2IsClient(info);
    if (client && out !== null && readerFed.has(out)) return true;
    if (reader && out !== null && io.stdinRedirects === 0 && prevClientFed.includes(out)) return true;
    if (reader && piped) for (const p of fed) readerFed.add(p);
    prevClientFed = client && piped ? fed : [];
    prev = info;
  }
  return false;
}

/** #1005 ph2 shape 1: a named-FIFO loop between a shell reader and a network client. */
function fifoReverseShellInvoked(text: string, depth = 0, outerFifos: ReadonlySet<string> = new Set()): boolean {
  if (depth > P2_MAX_DEPTH || (outerFifos.size === 0 && !text.includes('mkfifo'))) return false;
  const rows = p2Pipelines(text).map(p2Row);           // null: an unresolved pipeline, read as nothing
  const fifos = new Set<string>(outerFifos);          // a FIFO made outside `sh -c '…'` is still a FIFO inside it
  collect: for (const row of rows) {
    if (!row) continue;
    for (const info of row) {
      if (info?.st.base !== 'mkfifo') continue;
      for (const p of p2FifoPaths(info.io.operands)) {
        if (fifos.size >= P2_FIFO_CAP) break collect;  // past the cap: adds nothing more
        fifos.add(p);
      }
    }
  }
  for (const row of rows) {
    if (!row) continue;
    for (const info of row) {
      if (!info || !P2_SHELL_WORD_RE.test(info.st.base)) continue;
      const inner = p2ShellCommandString(info.io.operands);
      if (inner !== null && fifoReverseShellInvoked(inner, depth + 1, fifos)) return true;
    }
    if (p2FifoLoop(row, fifos)) return true;
  }
  return false;
}

const P2_CAT_LONG_OPTS = ['--show-all', '--number-nonblank', '--show-ends', '--number', '--squeeze-blank',
  '--show-tabs', '--show-nonprinting'];

/**
 * True when a `cat` argv is a positively identified reading invocation:
 * options only from cat's set (`-A -b -e -E -n -s -t -T -u -v` and clusters
 * of them, their long forms), an optional `--`, then file operands. Any other
 * option (`--help`, `--version`, unknown) means it may not read: false.
 */
function p2CatReads(operands: readonly string[]): boolean {
  for (const o of operands) {
    if (o === '--') return true;                      // the rest are file operands
    if (o.length < 2 || o[0] !== '-') continue;       // a file operand (or `-`)
    if (o[1] !== '-' ? !/[^AbeEnstTuv]/.test(o.slice(1)) : P2_CAT_LONG_OPTS.includes(o)) continue;
    return false;
  }
  return true;
}

function looksExternal(url: string, text: string): boolean {
  const hay = `${url} ${text}`;
  // An external host that isn't localhost / private RFC1918.
  if (LOCAL_TEXT_RE.test(hay)) return false;
  return /https?:\/\/[a-z0-9.-]+\.[a-z]{2,}/i.test(hay) || /[a-z0-9.-]+\.[a-z]{2,}\b/i.test(url);
}

// ── Use/mention discipline for shell commands ────────────────────────────────
// A dangerous token inside a real shell command is only an *action* if it sits
// in command position. If it is merely printed (`echo "rm -rf /"`) or commented
// (`# rm -rf /`) it is inert. We recognise those two unambiguous inert forms and
// refuse to recognise anything that could re-activate text — operators,
// redirection, command substitution, `eval`, or variable expansion.
//
// We deliberately DON'T strip quoted spans wholesale: `"rm" -rf /` quotes the
// command name yet still executes, so blanket quote-removal would be a bypass.
// Fail-safe by construction — when in doubt, the original command text is scanned.
//
// \n and \r are statement separators too (issue #4475.1): a literal newline in
// the command string acts exactly like `;` in a real shell (`echo x\nrm -rf /`
// runs `echo x` THEN `rm -rf /`), but isPurePrint only ever checked the FIRST
// token. Without \n\r here, that second, real statement was silently treated as
// part of a "pure print" and never scanned at all.
const SHELL_REACTIVATORS = /[;&|><`\n\r]|\$\(|\$\{|\$\w|\beval\b/;

/** A command whose sole effect is to print its arguments (cannot execute them). */
function isPurePrint(cmd: string): boolean {
  const c = cmd.trim();
  if (SHELL_REACTIVATORS.test(c)) return false;            // chaining / redirect / expansion → not pure
  const body = c.replace(/^(?:\w+=\S*\s+)*/, '').replace(/^sudo\s+/, '');
  return /^(?:echo|printf)\b/.test(body);
}

/** An interpreter named as a whole word, on a heredoc's own line. */
const HEREDOC_READER_WORD = /(?:^|[\s/])(bash|sh|zsh|ksh|dash|python[\d.]{0,12}|node|nodejs|ruby|perl|php)(?=\s|$)/g;

/**
 * The likely reader of a heredoc body, for its comment rules only: the interpreter in
 * its own statement, else the language of the file it is written to, else an
 * interpreter it is piped into. `null`: data. Whatever it names, the comment
 * reader removes no more than `stripHashTails`.
 */
function heredocCommentLang(before: string, after: string): HeredocLang {
  const last = (part: string): HeredocLang => {
    const word = [...part.matchAll(HEREDOC_READER_WORD)].at(-1)?.[1];
    return word === undefined ? null : langFromInterpreter(word);
  };
  const own = after.split(/[;|&]/, 1)[0]!;
  const direct = last(`${before} ${own}`);
  if (direct !== null) return direct;
  const file = heredocOutputFile(`${before} ${own}`) ?? heredocOutputFile(after);
  if (file !== null) {
    const ext = /\.(\w{1,12})$/.exec(file)?.[1]?.toLowerCase();
    if (ext === undefined || /^(?:sh|bash|zsh|ksh)$/.test(ext)) return 'sh';
    const lang = langFromPath(file);
    return lang === 'sh' ? null : lang;              // `sh` here is only the default for an unknown suffix
  }
  return after[own.length] === '|' ? last(after.slice(own.length + 1).split(/[;&]/, 1)[0]!) : null;
}

/**
 * How one evaluation reads `#` in shell text. `quoted` is the comment reader
 * (`command-model/comments.ts`); `line` is `stripHashTails`.
 * `texts` holds the texts the `line` reading shortened, and what the comment
 * reader made of each text once it walked it. The `line` reading only notes a
 * text, so no walk takes from its time.
 */
interface CommentReading {
  mode: 'line' | 'quoted';
  texts: Map<string, string | undefined>;
  /** A command without the here-documents of which all, or the substitutions in
   *  them, are judged beside it as scripts;
   *  set once they are, for the evaluations that judge them. */
  without?: Map<string, string>;
}

function walkComments(text: string): string {
  if (text.includes('#')) __furtherJudgingForTest.walked?.(text);
  return stripShellComments(text, heredocCommentLang);
}

/** `text` as the comment reader gives it, walked once for both readings. */
function walkedOnce(text: string, texts: CommentReading['texts']): string {
  const known = texts.get(text);
  if (known !== undefined) return known;
  const read = walkComments(text);
  texts.set(text, read);
  return read;
}

/**
 * Strip `#` comments so a token mentioned only in a comment is not an action.
 *
 * A `#` is a comment only where the shell starts one, or, in a here-document for
 * another language, where that language does. The two readings can
 * give different text, and script discovery works to a fixed list size
 * (`MAX_DETECTED_SCRIPTS`, `MAX_FURTHER_SCRIPTS`), so when they differ
 * `evaluateToolCall` can judge a call a second time, and the stronger verdict
 * stands.
 */
function stripComments(cmd: string, reading?: CommentReading): string {
  if (!reading) return walkComments(cmd);
  if (reading.mode === 'quoted') return walkedOnce(cmd, reading.texts);
  // The comment reader removes no more than this, so a text left whole is not compared.
  const line = stripHashTails(cmd);
  if (line !== cmd && !reading.texts.has(cmd)) reading.texts.set(cmd, undefined);
  return line;
}

// Interpreters that EXECUTE a heredoc body they read. If one of these introduces
// a heredoc, the body is code and must stay scanned (see stripQuotedHeredocs).
const HEREDOC_INTERPRETER = /\b(?:bash|sh|zsh|ksh|dash|python\d?|perl|ruby|node|php)\b/i;

/**
 * The file a heredoc intro/opener writes its body to, if any: `> file`, `>> file`,
 * or `tee [-a] file`. Returns the bare target token (quotes stripped) or null.
 * Ignores fd redirects (`2>`, `>&2`) and process substitution (`>(`).
 */
function heredocOutputFile(text: string): string | null {
  const redir = text.match(/(?<![>&\d])>>?\s*(['"]?)([^\s'"|;&()<>]+)\1/);
  if (redir) return redir[2];
  const tee = text.match(/\btee\b\s+(?:-\w+\s+)*(['"]?)([^\s'"|;&()<>]+)\1/);
  if (tee) return tee[2];
  return null;
}

/** Names up to this length are found by one pattern; a pattern cannot hold much longer ones. */
const MAX_PATTERN_NAME = 4096;

/** An interpreter or `source` in command position, and the space after it. The
 *  word is looked for first, so that long space is read only in front of one. */
const RUNNER_RE = /(?=(?:bash|sh|zsh|ksh|dash|python\d?|perl|ruby|node|php|source|\.)\s)(?<=(?:^|[\n;|&(])\s*(?:sudo\s+)?)(?:bash|sh|zsh|ksh|dash|python\d?|perl|ruby|node|php|source|\.)\s+/g;

/** Where the name of a file that `cmd` runs can start: first and last place. */
function runnerSpans(cmd: string): Array<[first: number, last: number]> {
  const spans: Array<[number, number]> = [];
  const separator = /[\n;|&]/g;
  let end = -1;
  for (const m of cmd.matchAll(RUNNER_RE)) {
    const from = m.index + m[0].length;
    if (from > end) {
      separator.lastIndex = from;
      end = separator.exec(cmd)?.index ?? cmd.length;
    }
    spans.push([m.index + m[0].trimEnd().length + 1, end]);
  }
  return spans;
}

/** Whether `file` starts in one of `spans` of `cmd` and ends as a word does.
 *  The text is passed once, also for a name that repeats itself. */
function startsInSpan(cmd: string, file: string, spans: ReadonlyArray<[first: number, last: number]>): boolean {
  const back = new Int32Array(file.length);
  for (let i = 1, k = 0; i < file.length; i++) {
    while (k > 0 && file[i] !== file[k]) k = back[k - 1]!;
    if (file[i] === file[k]) k++;
    back[i] = k;
  }
  let span = 0;
  for (let i = 0, k = 0; i < cmd.length && span < spans.length; i++) {
    while (k > 0 && (k === file.length || cmd[i] !== file[k])) k = back[k - 1]!;
    if (cmd[i] === file[k]) k++;
    if (k < file.length || /[\w.]/.test(cmd.charAt(i + 1))) continue;
    const start = i - file.length + 1;
    while (span < spans.length && spans[span]![1] < start) span++;
    if (span < spans.length && spans[span]![0] <= start) return true;
  }
  return false;
}

/**
 * Which of `files` are invoked as an interpreter/`source` target somewhere in
 * `cmd` — `sh x.sh`, `bash ./run`, `. p.sh`, `python3 /tmp/p.py` — in command
 * position. The command-position anchor (start / `;` / `|` / `&` / `(` /
 * newline) stops the `.sh` in a filename from reading as the `sh` interpreter,
 * and `(?![\w.])` keeps the match to the whole filename token (`x.sh` ≠
 * `x.shrc`).
 *
 * All candidates are resolved in ONE pass over `cmd` via a combined
 * alternation, rather than one `new RegExp` + full rescan of `cmd` per file.
 * The latter made a command with k heredocs cost O(k × length(cmd)) — issue
 * #86-redos measured 125-236ms for 789 heredocs over a 50k-char command
 * (2ms pre-#86), and evaluateToolCall is synchronous on every tool call, so
 * that stalled the event loop. This is O(length(cmd)) regardless of k.
 *
 * A name that is too long for the pattern takes one pass of its own; a text has
 * room for few of them.
 */
function findInterpreterRunFiles(cmd: string, files: readonly string[]): Set<string> {
  const found = new Set<string>();
  const names = [...new Set(
    files
      .map(f => f.replace(/^['"]/, '').replace(/['"]$/, ''))
      .filter(f => f.length >= 2),
  )];
  const candidates = names.filter(f => f.length <= MAX_PATTERN_NAME);
  if (candidates.length < names.length) {
    const spans = runnerSpans(cmd);
    for (const f of names) if (f.length > MAX_PATTERN_NAME && startsInSpan(cmd, f, spans)) found.add(f);
  }
  if (names.length === 0) return found;

  const alternation = candidates
    .map((f, i) => `(?<f${i}>${f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`)
    .join('|');
  const re = candidates.length === 0 ? null : new RegExp(
    `(?:^|[\\n;|&(])\\s*(?:sudo\\s+)?(?:bash|sh|zsh|ksh|dash|python\\d?|perl|ruby|node|php|source|\\.)\\s+[^\\n;|&]*(?:${alternation})(?![\\w.])`,
    'g',
  );
  let m: RegExpExecArray | null;
  while (re && (m = re.exec(cmd)) !== null) {
    if (m.groups) {
      for (let i = 0; i < candidates.length; i++) {
        if (m.groups[`f${i}`] !== undefined) {
          found.add(candidates[i]);
          break;
        }
      }
    }
    if (m[0].length === 0) re.lastIndex++; // never spin forever on a zero-length match
  }
  // #194 — the alternation above matches the candidate ANYWHERE on an
  // interpreter's command line, so a file merely NAMED as an argument to some
  // OTHER program read as "the interpreter runs this file". `node
  // scripts/run-jest.mjs src/zz.test.ts` and `python3 -m pytest tests/test_x.py`
  // both kept their heredoc bodies scanned, which is the write-a-test-then-run-
  // it workflow: a fixture full of danger vocabulary, hard-blocked at the
  // catastrophic tier with no prompt. Blocked this box's own investigation
  // twice inside ten minutes.
  //
  // Program position is already defined once, in `detectScriptInvocations` —
  // which skips flags, understands `-c`/`-m`/`-e` inline programs, and recurses
  // into `bash -c`. Reuse it rather than write a second, divergent definition
  // (the recurring root cause in this file is a rule implemented twice).
  // Intersecting NARROWS `found`, so this can only ever keep more bodies inert;
  // the saturation guard below is what stops that being a bypass.
  if (found.size > 0) {
    const invoked = detectScriptInvocations(cmd);
    // Detection is capped (MAX_DETECTED_SCRIPTS). At the cap it may not have
    // reached a later real invocation, so trust the wider regex and keep every
    // body scanned — fail closed.
    if (invoked.length < MAX_DETECTED_SCRIPTS) {
      const runsFile = (candidate: string): boolean => invoked.some(({ path }) =>
        path === candidate
        || path.endsWith(`/${candidate}`)
        || candidate.endsWith(`/${path}`)
        || path === `./${candidate}`);
      for (const f of [...found]) if (!runsFile(f)) found.delete(f);
    }
  }
  return found;
}

/**
 * Neutralise the bodies of QUOTED heredocs (`<<'EOF'` / `<<"EOF"`).
 *
 * A quoted delimiter means the body is passed literally, unexpanded — it is a
 * data payload for its consumer (documentation for `gh issue create`, JSON for
 * `cat`/`jq`), never executed. Scanning that body for command patterns is a
 * mention-not-intent false positive: the jarvis `gh issue create` incident quoted
 * a `curl … | bash` example in the issue body via a heredoc (issue #71).
 *
 * Fail-safe by construction — the body stays scanned for the two re-activation
 * vectors, so this can never become a bypass:
 *   - an interpreter that itself reads the heredoc (`bash <<'EOF' … EOF`)
 *   - `eval` anywhere in the command (it can re-run captured heredoc text)
 */
const QUOTED_HEREDOC_RE = /(<<-?\s*(['"])([A-Za-z_]\w*)\2[^\n]*\n)([\s\S]*?)(\n[ \t]*\3\b)/g;

function stripQuotedHeredocs(cmd: string): string {
  if (!/<<-?\s*['"]/.test(cmd)) return cmd;      // no quoted heredoc → nothing to do
  if (/\beval\b/.test(cmd)) return cmd;          // re-activation risk → keep the body

  // Pass 1 (cheap, single scan): collect every file each heredoc's opener
  // redirects to (issue #86.2), so pass 2 below can resolve "does anything
  // else in this command execute that file" ONCE for all of them together —
  // see findInterpreterRunFiles for why that matters.
  const candidateFiles: string[] = [];
  for (const m of cmd.matchAll(QUOTED_HEREDOC_RE)) {
    const offset = m.index ?? 0;
    const lineStart = cmd.lastIndexOf('\n', offset) + 1;
    const introLine = cmd.slice(lineStart, offset);
    if (HEREDOC_INTERPRETER.test(introLine)) continue; // interpreter consumes it → not a candidate
    const outFile = heredocOutputFile(introLine + m[1]);
    if (outFile) candidateFiles.push(outFile);
  }
  const executedFiles = findInterpreterRunFiles(cmd, candidateFiles);

  return cmd.replace(
    QUOTED_HEREDOC_RE,
    (match: string, opener: string, _q: string, _delim: string, _body: string, closer: string, offset: number, whole: string) => {
      const lineStart = whole.lastIndexOf('\n', offset) + 1;
      const introLine = whole.slice(lineStart, offset);
      if (HEREDOC_INTERPRETER.test(introLine)) return match; // interpreter consumes it → keep
      // Two-step write-then-execute (issue #86.2): the body is redirected/tee'd to
      // a file that a LATER segment of the same compound command executes. The body
      // is code again, not inert data — keep it scanned. File-linked so a doc
      // heredoc written then `git add`/`cat`'d (no interpreter on it) still strips.
      const outFile = heredocOutputFile(introLine + opener);
      const cleanOutFile = outFile && outFile.replace(/^['"]/, '').replace(/['"]$/, '');
      if (cleanOutFile && executedFiles.has(cleanOutFile)) return match;
      return opener + closer;                                 // drop the inert body
    },
  );
}

/**
 * The text of a shell command that is actually *executed*, for danger scanning.
 * Returns '' for a pure print; neutralises quoted-heredoc bodies and comments
 * otherwise; never trusts quote removal (see note above) so it cannot be evaded
 * by quoting a command name.
 */
export function commandScanText(cmd: string, reading?: CommentReading): string {
  if (!cmd) return '';
  if (isPurePrint(cmd)) return '';
  return stripComments(stripQuotedHeredocs(cmd), reading);
}

// ── Script-file invocation (issue #4) ────────────────────────────────────────
//
// Every rule above scans the EXEC SURFACE — the command string. So moving a
// dangerous command into a file and running `bash script.sh` bypassed all of
// them: the guard never read the file. (Confirmed live: a `curl -X DELETE`
// loop was blocked inline as `external-egress`, then ran ungated from a `.sh`.)
//
// The fix is a recognition helper (below) plus an INJECTED source resolver
// (`ToolGuardOptions.resolveScriptSource`) that the caller supplies. This file
// stays pure and synchronous — see the evaluateToolCall docblock for why that
// is load-bearing — and the fs-backed resolver lives at the interceptor / hook
// boundary. When no resolver is available, the invocation is still RECORDED
// (`opaque-script-invocation`, lowest surfaced tier) rather than silently
// unscanned: the gap becomes legible in the audit log instead of invisible.

/** Interpreters that take a SCRIPT FILE argument and execute its contents. */
const SCRIPT_INTERPRETER = /^(?:bash|sh|zsh|ksh|dash|ash|python\d?(?:\.\d+)?|node|nodejs|ruby|perl|php)$/;
/** Transparent process wrappers — they don't change WHAT is executed. Same set
 *  (plus `timeout`/`setsid`) as the modify-scheduler command-position rule. */
const EXEC_WRAPPER = /^(?:sudo|doas|env|nohup|time|stdbuf|nice|command|exec|setsid|ionice|timeout)$/;
/** Shell keywords that may sit in front of the real command word. */
const SHELL_KEYWORD = /^(?:then|else|elif|do|done|fi|in|\{|\}|!)$/;
/** Flags that consume the FOLLOWING token as their value (so it is not a path). */
const FLAG_TAKES_VALUE = /^(?:-o|-O|-X|-W|-r|--require|--rcfile|--init-file|--loader|--experimental-loader)$/;
/** Per-wrapper flags that take a separate value token — without these,
 *  `sudo -u bob bash run.sh` reads `bob` as the command word and the real
 *  interpreter is never seen. */
const WRAPPER_FLAG_TAKES_VALUE: Record<string, RegExp> = {
  sudo: /^-(?:u|g|p|C|D|R|T|h)$/,
  doas: /^-(?:u|C)$/,
  env: /^-(?:u|C|S)$/,
  timeout: /^-(?:s|k)$/,
  nice: /^-n$/,
  ionice: /^-(?:c|n|p)$/,
  stdbuf: /^-(?:i|o|e)$/,
};

/**
 * The language a folded script is executed as (issue #89).
 *
 * `sh` means "shell" — every rule in this file is written for shell command
 * text, so a `sh` region is scanned exactly as the command string is, and this
 * whole mechanism is a no-op for it. The other languages are INTERPRETER SOURCE:
 * their lines are not shell statements and their string literals are not
 * commands unless they reach a shell-out sink.
 */
export type ScriptLang = 'sh' | 'python' | 'node' | 'ruby' | 'perl' | 'php';
export interface DetectedScript { path: string; lang: ScriptLang; }

function langFromInterpreter(base: string): ScriptLang {
  if (/^python/.test(base)) return 'python';
  if (/^node/.test(base)) return 'node';
  if (base === 'ruby') return 'ruby';
  if (base === 'perl') return 'perl';
  if (base === 'php') return 'php';
  return 'sh';
}

function langFromPath(path: string): ScriptLang {
  const ext = /\.([a-z0-9]+)$/i.exec(path)?.[1]?.toLowerCase();
  switch (ext) {
    case 'py': case 'pyw': return 'python';
    case 'js': case 'mjs': case 'cjs': case 'ts': case 'mts': case 'cts': return 'node';
    case 'rb': return 'ruby';
    case 'pl': case 'pm': return 'perl';
    case 'php': return 'php';
    default: return 'sh';           // fail-closed: unknown ⇒ scanned as shell
  }
}

/** A path token worth resolving: explicitly relative/absolute/home-anchored. */
function looksLikePathToken(tok: string): boolean {
  return /^(?:\.{1,2}\/|\/|~\/)/.test(tok) && !/^\/dev\//.test(tok);
}

// Recognised executable INSTALL roots (issue #199). An extensionless file in
// one of these, invoked in command position, is an installed CLI — a Homebrew
// or npm shim whose body names its package manager by construction. Folding it
// read the launcher's plumbing as the operator's intent and denied a service
// restart as a global install; the class covers essentially every installed
// CLI on macOS.
//
// The boundary is the bare-name symmetry: `openclaw gateway restart` never
// folds (a bare command word is not a path token), so relieving the SPELT
// path of the same executable adds zero exposure — anything that could plant a
// malicious file in these roots could equally plant it on $PATH, where the
// guard never looked. Everything outside the relief stays folded: files WITH
// an extension (`/usr/local/bin/backup.sh` is a parked script, not a shim),
// project-local `./bin/…` dirs (exactly what folding exists for), and any file
// executed BY an interpreter (`bash /opt/homebrew/bin/x` runs it AS a script).
const INSTALLED_BIN_DIR_RE = new RegExp(
  '^(?:'
  + '/usr(?:/local)?/s?bin'                                  // /usr/bin /usr/sbin /usr/local/(s)bin
  + '|/s?bin'                                                // /bin /sbin
  + '|/opt/(?:homebrew|local)/s?bin'                         // Homebrew ARM / MacPorts
  + '|/(?:opt/homebrew|usr/local)/opt/[^/]+/s?bin'           // Homebrew keg-only …/opt/<pkg>/bin
  + '|/(?:opt/homebrew|usr/local)/Cellar/[^/]+/[^/]+/s?bin'  // Homebrew Cellar
  + '|/snap/bin'
  + '|/home/linuxbrew/\\.linuxbrew/s?bin'
  + '|(?:~|/home/[^/]+|/Users/[^/]+)/\\.(?:npm-global/bin|local/bin|cargo/bin|volta/bin|asdf/shims|nvm/versions/node/[^/]+/bin)'
  + '|(?:.*/)?node_modules/\\.bin'
  + ')/[^/]+$',
);

/** An extensionless executable in a recognised install root — see #199 above. */
function isInstalledBinaryPath(tok: string): boolean {
  return INSTALLED_BIN_DIR_RE.test(tok) && !/\.[A-Za-z0-9]+$/.test(commandBaseName(tok));
}

/** How an interpreter reads the options before its program, as far as that
 *  decides whether the program comes from stdin. */
interface StdinOptions {
  /** Letters that name another program or end the run: `-c`, `-e`, `-V`. */
  ends: string;
  /** Letters whose value is the rest of the word, or else the next word. */
  value: string;
  /** Letters whose value can only be the rest of the word. */
  attached: string;
  /** Whole words that do what `ends` and `value` say. */
  endsWord: RegExp;
  valueWord: RegExp;
}

const STDIN_OPTIONS: Record<ScriptLang, StdinOptions> = {
  // A shell takes the value of `-o` and `-O` from the next word, always.
  sh: {
    ends: 'c', value: '', attached: '',
    endsWord: /^--?(?:version|help)$/, valueWord: /^--?(?:rcfile|init-file)$/,
  },
  python: {
    ends: 'cmhV?', value: 'WXQ', attached: '',
    endsWord: /^--(?:version|help(?:-\w+)?)$/, valueWord: /^--check-hash-based-pycs$/,
  },
  node: {
    ends: '', value: '', attached: '',
    // A value attached to a switch is dropped: `--test=1` is `--test`. So `-p`
    // and `--print=x` alone still run stdin; only a next word names the program.
    endsWord: /^(?:-(?:[vhe]|pe)$|--(?:version|help|v8-options|completion-bash|eval|test|run|prof-process|build-snapshot|build-sea|experimental-sea-config)(?:=|$))/,
    valueWord: /^(?:-[rC]|--(?:require|import|loader|experimental-loader|conditions|input-type|title|env-file(?:-if-exists)?|experimental-(?:package-map|test-(?:isolation|tag-filter))|heapsnapshot-near-heap-limit|max-old-space-size-percentage|network-family-autoselection-attempt-timeout|test-(?:concurrency|rerun-failures|coverage-(?:branches|exclude|functions|include|lines)|global-setup|isolation|name-pattern|random-seed|reporter(?:-destination)?|shard|skip-pattern|timeout)|v8-pool-size|disable-(?:warning|proto)|unhandled-rejections|redirect-warnings|dns-result-order|openssl-config|localstorage-file|max-http-header-size|(?:inspect|debug)-port|secure-heap(?:-min)?|(?:icu-data|diagnostic|cpu-prof|heap-prof)-dir|(?:cpu|heap)-prof-name|report-(?:filename|signal|dir(?:ectory)?)|trace-event-(?:categories|file-pattern)|tls-(?:cipher-list|keylog)|watch-path))$/,
  },
  ruby: {
    ends: 'ehy', value: 'CEIrX', attached: 'FixT',
    // `--dump` of a kind that ruby doesn't know is a warning, and the program runs.
    endsWord: /^--(?:version|help|copyright|yydebug|dump(?:=(?:version|copyright|usage|help|yydebug|syntax|parsetree|insns).*)?)$/,
    valueWord: /^--(?:encoding|external-encoding|internal-encoding|enable|disable|backtrace-limit|parser)$/,
  },
  perl: {
    ends: 'eEhvV?', value: 'I', attached: 'MmFiDx',
    endsWord: /^--./, valueWord: /^$/,
  },
  php: {
    ends: 'rfFRBEShimv?', value: 'cdzt', attached: '',
    endsWord: /^--(?:version|help|info|modules|ini|run|file|process-(?:begin|code|file|end)|server|r[fcezi]|zend-extension-info)(?:=|$)/,
    valueWord: /^--(?:php-ini|define|docroot|zend-extension)$/,
  },
};
/** A shell's long options, which it also takes with one dash. */
const SHELL_LONG_OPTION_RE = /^-(?:-.*|login|no(?:editing|profile|rc)|posix|restricted|verbose|debug(?:ger)?|dump-(?:po-)?strings|pretty-print)$/;

/**
 * Whether the interpreter `base`, called with `args`, reads its program from
 * stdin: nothing in `args` is a script operand, names the program some other
 * way, or ends the run before one is read.
 */
function readsProgramFromStdin(base: string, args: readonly string[]): boolean {
  const lang = langFromInterpreter(base);
  const isShell = lang === 'sh';
  const o = STDIN_OPTIONS[lang];
  let asked = false;                                     // a shell's `-s`: the operands are arguments
  let printsVersion = false;                             // `ruby -v`: ends the run unless a program is named
  for (let j = 0; j < args.length; j++) {
    const a = args[j]!;
    const isLast = j + 1 === args.length;
    if (a === '-' || a === '--') {                       // the end of the options
      if (isShell) return asked || isLast;
      if (a === '-' || lang === 'php') return true;      // `php --`: what follows are arguments
      return args[j + 1] === '-' || (isLast && !printsVersion);
    }
    if (a === '' && lang === 'node') return true;        // no name: node runs stdin
    if (!a.startsWith('-') && !(isShell && a.startsWith('+'))) return asked;
    if (o.endsWord.test(a)) return false;
    if (o.valueWord.test(a)) { j++; continue; }
    if (lang === 'ruby' && a === '--verbose') printsVersion = true;
    if (a.startsWith('--') || lang === 'node' || (isShell && SHELL_LONG_OPTION_RE.test(a))) continue;
    let values = 0;
    for (let k = 1; k < a.length; k++) {
      const c = a[k]!;
      if (o.ends.includes(c)) return false;
      if (o.attached.includes(c)) break;
      if (o.value.includes(c)) { if (k + 1 === a.length) values = 1; break; }
      if (isShell) {
        if (c === 's') asked = true;
        else if (c === 'V' && base === 'bash') return false;
        else if (c === 'o' || c === 'O') values++;
      } else if (lang === 'ruby') {
        if (c === 'v') printsVersion = true;
        else if (c === 'K') k++;
        else if (c === 'W' && a[k + 1] === ':') break;
      } else if (lang === 'perl' && c === 'C') {
        while (/[0-9SIOEioADLa]/.test(a[k + 1] ?? '')) k++;
      } else if (lang === 'perl' && c === 'd' && a[k + 1] === ':') {
        break;
      }
    }
    j += values;
  }
  return !printsVersion;
}

/** Does an interpreter flag mean "the program is inline / on stdin", not a file? */
function isInlineProgramFlag(interp: string, flag: string): boolean {
  const cluster = /^-[A-Za-z]+$/.test(flag) ? flag.slice(1) : '';
  if (/^(?:bash|sh|zsh|ksh|dash|ash)$/.test(interp)) {
    // Lowercase `c` in a short cluster is always -c (the uppercase -C is
    // noclobber); `s` is "read the program from stdin".
    return cluster.includes('c') || cluster.includes('s');
  }
  if (/^python/.test(interp)) return cluster.includes('c') || cluster.includes('m');
  if (/^node/.test(interp)) return /^(?:-e|-p|--eval|--print)$/.test(flag);
  if (/^(?:perl|ruby)$/.test(interp)) return cluster.toLowerCase().includes('e');
  if (interp === 'php') return cluster.includes('r');
  return false;
}

/** Split shell text into candidate statements. Command substitution, subshells
 *  and backticks open a new statement, exactly like `;`. */
export function splitCommandStatements(text: string): string[] {
  return text.replace(/\$\(|[`()]/g, '\n').split(/[;&|\n\r]+/);
}

/**
 * Whitespace-split a statement into argv-ish tokens, keeping quoted spans
 * together. Hand-rolled (not a regex) so it is linear and cannot backtrack —
 * this runs on every tool call, on strings up to OVERSIZED_COMMAND_LENGTH.
 */
export function tokeniseStatement(stmt: string): string[] {
  return quotedWords(stmt).filter(Boolean);
}

/** The words of tokeniseStatement, with the empty ones (`''`, `""`) in their places. */
function quotedWords(stmt: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quoted = false;
  let quote: string | null = null;
  for (let i = 0; i < stmt.length; i++) {
    const c = stmt[i];
    if (c === '\\' && quote !== "'" && i + 1 < stmt.length) { cur += stmt[++i]; continue; }
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
      continue;
    }
    if (c === '"' || c === "'") { quote = c; quoted = true; continue; }
    if (c === ' ' || c === '\t') { if (cur || quoted) { out.push(cur); cur = ''; quoted = false; } continue; }
    cur += c;
  }
  if (cur || quoted) out.push(cur);
  return out;
}

/**
 * The words of quotedWords. `redirections` gets the place of each redirection outside
 * quotes and substitutions, with true when its target is the next word.
 */
function wordsAndRedirections(stmt: string, redirections: Map<number, boolean>): string[] {
  const out: string[] = [];
  let cur = '';
  let quoted = false;
  let quote: string | null = null;
  let redirection = false;
  let depth = 0;       // of `$(`
  let ticks = false;
  const endWord = (): void => {
    if (!cur && !quoted) return;
    if (redirection) redirections.set(out.length, !quoted && /^\d*[<>]{1,3}-?$/.test(cur));
    out.push(cur);
    cur = '';
    quoted = redirection = false;
  };
  for (let i = 0; i < stmt.length; i++) {
    const c = stmt[i];
    if (c === '\\' && quote !== "'" && i + 1 < stmt.length) { cur += stmt[++i]; continue; }
    if (quote !== "'") {
      if (c === '`') ticks = !ticks;
      else if (c === '(' && (depth > 0 || stmt[i - 1] === '$')) depth++;
      else if (c === ')' && depth > 0) depth--;
      else if ((c === '<' || c === '>') && !redirection && !quoted && depth === 0 && !ticks && stmt[i + 1] !== '(') redirection = cur.length < 10 && /^\d*$/.test(cur);
    }
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
      continue;
    }
    if (c === '"' || c === "'") { quote = c; quoted = true; continue; }
    if (c === ' ' || c === '\t') { endWord(); continue; }
    cur += c;
  }
  endWord();
  return out;
}

/** Stands in a word for text only the shell can know (a substitution's output). */
const UNKNOWN_TEXT = '\0';
/** Text the shell reading can read differently from `splitCommandStatements`. */
const SHELL_READING_HINT_RE = /["'\\`<>]|\$[({]/;
/** The word a process substitution leaves: a pipe, so no file to read. */
const PROCESS_TEXT = `/dev/fd/${UNKNOWN_TEXT}`;
/** A redirect operator, its descriptor aside (`2` or `{fd}`, see `SHELL_DESCRIPTOR_RE`). */
const SHELL_REDIRECT_RE = /<<<|<<-?|<>|<&|<|&>>?|>>|>\||>&|>/y;
const SHELL_DESCRIPTOR_RE = /^(?:\d+|\{\w+\})$/;
/** An assignment, `X[0]=` and `X+=` too; the shell reading writes each as `X=`. */
const ASSIGNMENT_WORD_RE = /^(\w+)(?:\[[^=]*\])?\+?=/;
/** `${x#…}`, `${x%…}`, `${x/…}`, `${x^…}`, `${x,…}`: what follows is a pattern,
 *  where a single quote quotes, also inside double quotes. */
const PATTERN_EXPANSION_RE = /\$\{!?(?:\w+|[@*?$!-])(?:\[[^\]]{0,200}\])?[#%/^,]/y;

/**
 * Steps the shell reading may take in one outer call, for all of its texts and
 * depths together: about one per character, and some for each word, statement
 * and program. Several scripts of the largest size fit.
 */
export const SHELL_READING_STEPS = 2_000_000;

/** @internal Test seam: told the steps as the shell reading takes them, and each
 *  added reading as it starts, and another budget. Not exported from the package
 *  entry. */
export const __shellReadingForTest: {
  read?: (steps: number) => void;
  start?: (reading: AddedReading) => void;
  limit?: number;
} = {};

/** Steps counted for a text, an inner program, a statement and an expansion, however short. */
const TEXT_START_STEPS = 32;
const PROGRAM_START_STEPS = 256;
const STATEMENT_STEPS = 4;
const EXPANSION_STEPS = 8;

/** What the shell reading of one outer call shares. */
interface ShellReading {
  /** Steps left. Below zero the reading is cut short, and the call asks. */
  left: number;
  /** What each program names, by depth and text: none is read twice at one depth. */
  programs: Map<string, ScriptScan>;
  /** The statements of each text read in full, so that no text is read twice. */
  texts: Map<string, ShellStatement[]>;
  /** The texts whose here-documents have been looked at, each with the script it is. */
  documentsOf: Set<string>;
  /** The files that are a shell text in this call, whatever their names say: one that a
   *  shell runs, and one that a substitution puts into a command. One that is run by its
   *  own name is here too when that name tells no language. */
  asShell: Set<string>;
  /** Each script file that is run, with whether only Python runs it by its language. */
  asPython: Map<string, boolean>;
  /** From here on a here-document that may run is read as a script of its own. */
  documentsApart?: boolean;
  /** Set on the joined lines: both comment readings belong to the judgement that
   *  started here, and the docstrings of a Python file are blanked already. */
  startedAt?: number;
}

function newShellReading(): ShellReading {
  return { left: __shellReadingForTest.limit ?? SHELL_READING_STEPS, programs: new Map(), texts: new Map(), documentsOf: new Set(), asShell: new Set(), asPython: new Map() };
}

/** Whether the file at `path` is a program for Python and nothing else in this call. */
function isPythonOnly({ asPython, asShell }: ShellReading, path: string): boolean {
  return asPython.get(path) === true && !asShell.has(path);
}

/** Take `steps` from the budget; false once it is spent. */
function takeSteps(reading: ShellReading, steps: number): boolean {
  reading.left -= steps;
  __shellReadingForTest.read?.(steps);
  return reading.left >= 0;
}

const ANSI_C_ESCAPE_RE = /\\(?:x\{([\da-fA-F]*)\}?|x([\da-fA-F]{1,2})|([0-7]{1,3})|[uU]([\da-fA-F]{1,4})(?:(?<=U.{4})([\da-fA-F]{1,4}))?|c(\\\\|[^])|([abeEfnrtv\\'"?]))/g;
/** One escape, or the text up to the next. */
const ANSI_C_PART_RE = new RegExp(`${ANSI_C_ESCAPE_RE.source}|[^\\\\]+|\\\\`, 'g');
const ANSI_C_LETTER: Record<string, string> = { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' };

/**
 * The text of `$'body'`. A NUL ends it, as in the shell; any other backslash
 * stands for itself. Bytes that are no UTF-8, and a code point that is no
 * character, are unknown text.
 */
function ansiCText(body: string): string {
  let out = '';
  let bytes: number[] = [];                              // consecutive bytes over 0x7f
  const put = (part: string): void => {
    if (bytes.length > 0) {
      const chars = Buffer.from(bytes).toString('utf8');
      out += chars.includes('\ufffd') ? UNKNOWN_TEXT : chars;
      bytes = [];
    }
    out += part;
  };
  let last = 0;
  for (const m of body.matchAll(ANSI_C_ESCAPE_RE)) {
    if (m.index > last) put(body.slice(last, m.index));
    last = m.index + m[0].length;
    const [, braced, hex, octal, high, low, control, letter] = m;
    if (letter !== undefined) { put(ANSI_C_LETTER[letter] ?? letter); continue; }
    let code: number;
    if (high !== undefined) {
      code = parseInt(high + (low ?? ''), 16);
      if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) { put(UNKNOWN_TEXT); continue; }
    } else if (control !== undefined) {
      if (control.charCodeAt(0) > 0x7f) { put(UNKNOWN_TEXT); continue; }
      code = control === '?' ? 0x7f : control.toUpperCase().charCodeAt(0) & 0x1f;
    } else {
      code = (octal !== undefined ? parseInt(octal, 8) : parseInt((braced ?? hex)!.slice(-2) || '0', 16)) & 0xff;
      if (code > 0x7f) { bytes.push(code); continue; }
    }
    if (code === 0) { put(''); return out; }
    put(String.fromCodePoint(code));
  }
  put(body.slice(last));
  return out;
}

/** One statement as the shell runs it: its words, quotes and redirects removed. */
interface ShellStatement extends SendStatement {
  words: string[];
  /** The file its standard input is read from. */
  stdin?: string;
  /** The words of the statement whose substitution it stands in. */
  host?: readonly string[];
  /** The words of the statement that is given it as a here-document. */
  givenTo?: readonly string[];
}

/** A here-document whose body starts on a later line. */
interface PendingHeredoc {
  end: string;
  /** `<<-`: tabs before a line do not count. */
  tabs: boolean;
  /** The delimiter was quoted: the shell expands nothing in the body. */
  literal: boolean;
  /** The words of the statement that reads it. */
  reader: readonly string[];
}

/** An open command list while reading: the text itself, `(…)`, `$(…)`, `<(…)` or backticks. */
interface ShellLevel {
  /** What ends it: `)`, a backtick, or nothing. */
  close: string;
  /** `(…)` as a command: a statement of its own, not part of a word. */
  group: boolean;
  /** `X=(…)`: words, not commands. */
  data: boolean;
  /** `<(…)` or `>(…)`. */
  process: boolean;
  /** See `ShellStatement`. */
  host?: readonly string[];
  words: string[];
  word: string | null;
  /** The word under way has a quoted or escaped part. */
  quoted: boolean;
  /** Only keywords and assignments so far in this statement. */
  leading: boolean;
  /** `case` without its `esac` yet: a `)` ends a pattern. */
  cases: number;
  /** A substitution in backticks inside double quotes, where `\"` is a quote. */
  quotedTicks: boolean;
  /** Backticks written `\``, inside other backticks. */
  innerTicks: boolean;
  /** Quotes and `${…}` open in the word under way, innermost last. */
  open: Array<'quote' | 'brace' | 'quotedBrace' | 'body'>;
  /** After `((`: `<<` may shift, so it starts no here-document. */
  arithmetic: boolean;
  /** A redirect operator whose target is the next word, and whether it sets stdin. */
  redirect: { op: string; stdin: boolean; stdout: boolean; start: number } | null;
  stdin?: string;
  /** See `ShellStatement`. */
  chained?: 'and' | 'pipe';
  writes?: string;
  elsewhere?: true;
  fed?: string;
  /** The words of `X=(…)`. */
  items: string[];
  /** The first statement, for a substitution that names an interpreter. */
  first: string[] | null;
  /** Kept for a `ShellTrail` only: the list it is, the files its statement
   *  prints to, and whether the next item reads the pipe, `<&N` or fills a `>(…)`. */
  place?: ShellPlace;
  outs: string[];
  pipe?: boolean;
  dup?: true;
  feeds?: true;
  /** Kept for `RedirectionNotes` only: where the list and the word under way
   *  start, the parts of that word, the statement so far and its pipeline. */
  openedAt: number;
  from: number;
  pieces: WordPiece[];
  said?: NotedStatement;
  pipeline?: NotedPipeline;
}

/**
 * The statements of `text` with the shell's own quoting: a separator that is
 * quoted, escaped or inside a substitution does not end the statement it stands
 * in, and the commands of a substitution are statements of their own.
 *
 * The text is read in one pass without backtracking. The body of a here-document
 * is read again on its own, up to twice (see below), and so is one inside it, to
 * `MAX_INLINE_RECURSION` levels: the same text can be read several times. What
 * bounds the work is the budget of `reading`, which every pass draws on. Once it
 * is spent the reading stops, and the statements before that point are returned.
 *
 * A redirect and its target are no words of the statement, wherever they stand.
 * The body of a here-document is a text of its own: it is read as commands,
 * unless another interpreter reads it, and for the substitutions the shell runs
 * in it. `asBody` is that second reading: only the substitutions are commands.
 * With `trail` it also records where each statement stands, and the
 * here-documents, for `readTrail`, and does not read those as commands. `within`
 * is the here-document that `text` is; what stands at `runBefore` was replaced by
 * its output before this shell has the text.
 *
 * Only ever read BESIDE `splitCommandStatements`, so it can add a statement to
 * what the guard reads and never take one away.
 */
function shellStatements(text: string, reading: ShellReading, depth = 0, asBody = false, trail?: ShellTrail, within?: HereDocument, runBefore: readonly TextSpan[] = []): ShellStatement[] {
  const out: ShellStatement[] = [];
  const level = (close: string, group = false, data = false, process = false): ShellLevel =>
    ({ close, group, data, process, words: [], word: null, quoted: false, leading: true, cases: 0, quotedTicks: false, innerTicks: false, open: [], first: null, arithmetic: false, redirect: null, items: [], outs: [], openedAt: i, from: i, pieces: [] });
  let i = 0;
  /** Where the character being read starts, and the notes of where things stand. */
  let here = 0;
  const notes = trail?.redirections;
  const levels: ShellLevel[] = [level('')];
  let at = levels[0]!;
  const newPlace = (kind: ShellPlace['kind'], host?: readonly string[], parent?: ShellPlace): ShellPlace => {
    const place: ShellPlace = { kind, items: [], ...(host ? { host } : {}), ...(parent ? { parent } : {}) };
    trail!.places.push(place);
    return place;
  };
  const inPlaces = trail !== undefined && notes === undefined;
  if (inPlaces) at.place = within ? newPlace('document', within.reader) : newPlace('text');
  const record = (item: Pick<ShellItem, 'words' | 'group' | 'defines'>): void => {
    at.place?.items.push({
      ...item, piped: at.pipe === true, writes: at.outs, ...(at.chained === 'and' ? { chained: true } : {}),
      ...(at.stdin === undefined ? {} : { stdin: at.stdin }), ...(at.fed === undefined ? {} : { fed: at.fed }),
      ...(at.dup ? { dup: true } : {}), ...(at.feeds ? { feeds: true } : {}),
    });
    at.pipe = false;
  };
  if (asBody) at.open.push('body');
  const heredocs: PendingHeredoc[] = [];
  const lines = new Map<string, Map<string, { starts: number[]; next: number }>>();
  /** The program that reads a here-document, and whether it runs it as shell text. */
  const readers = new Map<readonly string[], { base: string; isProgram: boolean }>();
  let steps = TEXT_START_STEPS;                           // taken since `settle`
  const settle = (): void => { takeSteps(reading, steps); steps = 0; };
  const put = (part: string, start = i, end = start + part.length, quote?: Quote): void => {
    if (notes) {
      const open = at.open.at(-1);
      quote ??= open === 'body' ? 'body' : open === undefined || open === 'brace' ? '' : '"';
      if (at.word === null) { at.from = here; if (at.pieces.length > 0) at.pieces = []; }
      const length = at.word?.length ?? 0;
      if (at.pieces.length > 0 || start !== at.from + length || end - start !== part.length || quote !== '') {
        if (at.pieces.length === 0) addPiece(at.pieces, 0, length, at.from, at.from + length, '');
        addPiece(at.pieces, length, part.length, start, Math.min(end, text.length), quote);
      }
    }
    at.word = (at.word ?? '') + part;
  };
  /** The word that ends at `i`, for the notes. An empty list goes on to the next word. */
  const noted = (word: string): NotedWord =>
    ({ word, pieces: at.pieces.length > 0 ? at.pieces : [], start: at.from, end: Math.min(i, text.length) });
  const endWord = (): void => {
    if (at.word === null) return;
    let word = at.word;
    if (at.redirect) {
      const { op, stdin, stdout, start } = at.redirect;
      if (notes) {
        at.said ??= newStatement();
        at.said.cuts.push({ start, end: Math.min(i, text.length) });
        if (op === '<<<' && /[<>]/.test(word)) at.said.fed = noted(word);
        if (op === '<<<') trail?.names?.fed(noted(word));
      }
      if ((op === '<<' || op === '<<-') && !at.arithmetic) {
        heredocs.push({ end: word, tabs: op === '<<-', literal: at.quoted, reader: at.words });
      }
      if (stdin) at.stdin = op === '<' || op === '<>' ? word : undefined;
      if (op === '<&') at.dup = true;
      else if (stdout && op.includes('>') && !(op === '>&' && /^(?:\d+|-)$/.test(word))) at.outs.push(word);
      // `<>` without a number opens stdin.
      if (stdout && op.includes('>') && !(op === '<>' && stdin)) at.elsewhere = goesElsewhere(word, op === '>&', at.elsewhere === true, true) || undefined;
      if (op === '<<<') at.fed = word;
      else if (op.includes('>') && op !== '<>' && op !== '>&') at.writes ??= word;
      at.redirect = null;
      at.word = null;
      at.quoted = false;
      return;
    }
    if (at.leading) {
      if (ASSIGNMENT_WORD_RE.test(word)) word = word.replace(ASSIGNMENT_WORD_RE, (m, name: string) => `${name}=${m.endsWith('+=') ? APPEND_PART : ''}`);
      else if (at.quoted || !(SHELL_KEYWORD.test(word) || /^(?:if|while|until)$/.test(word))) {
        at.leading = false;
        if (!at.quoted && word === 'case') at.cases++;
        else if (!at.quoted && word === 'esac' && at.cases > 0) at.cases--;
      }
    } else if (!at.quoted && word === 'esac' && at.cases > 0 && at.words.at(-1) === 'in') {
      at.cases--;
    }
    if (notes && !at.data) noteWord(at.said ??= newStatement(), at.word, Math.min(i, text.length), at.quoted, at.leading, at.arithmetic, noted);
    if (trail?.names && !at.data) trail.names.word(noted(at.word));
    at.words.push(word);
    at.word = null;
    at.quoted = false;
  };
  const endStatement = (): void => {
    steps += STATEMENT_STEPS;
    endWord();
    if (at.said) noteStatement(notes!, at.said, at.words, at.chained === 'pipe', at.close !== '' && !at.group, at.pipeline ??= { end: 0, open: false });
    trail?.names?.end(at.chained, i, at.arithmetic);
    at.said = undefined;
    if (inPlaces && !at.data && (at.words.length > 0 || at.outs.length > 0 || at.stdin !== undefined)) record({ words: at.words });
    if (at.words.length > 0) {
      at.first ??= at.words;
      if (!at.data && notes === undefined) {
        const { words, stdin, chained, writes, elsewhere, fed } = at;
        out.push({
          words, ...(stdin === undefined ? {} : { stdin }), ...(chained ? { chained } : {}), ...(levels.length > 1 ? { nested: true } : {}),
          ...(writes === undefined ? {} : { writes }), ...(elsewhere ? { elsewhere } : {}), ...(fed === undefined ? {} : { fed }), ...(at.host ? { host: at.host } : {}),
        });
      } else if (at.data) for (const w of at.words) at.items.push(w);
      at.chained = undefined;
    }
    at.words = [];                                         // a list of its own for each statement
    at.leading = true;
    at.redirect = null;
    at.stdin = undefined;
    at.writes = undefined;
    at.elsewhere = undefined;
    at.fed = undefined;
    at.outs = [];
    at.dup = undefined;
    at.feeds = undefined;
  };
  /** Behind a `|` and the line breaks taken away there: a `&` here belongs to it. */
  let behindPipe = -1;
  let liveFrom = 0;
  const enter = (next: ShellLevel, op = '<'): void => {
    if (levels.length === 1) liveFrom = i;
    next.host = next.group || at.data ? at.host : at.words;
    if (inPlaces) {
      next.place = newPlace(next.group ? 'group' : !next.process ? 'substitution' : op === '>' ? 'output' : 'input', at.words, at.place);
      if (next.group) record({ words: [], group: next.place });
      else if (next.process && op === '>') at.feeds = true;
    }
    trail?.names?.open(i);
    levels.push(next);
    at = next;
  };
  const leave = (): void => {
    endStatement();
    trail?.names?.close();
    const done = levels.pop()!;
    at = levels.at(-1)!;
    if (levels.length === 1) within?.live.push({ start: liveFrom, end: i + 1 });
    if (done.data) put(ARRAY_PART + done.items.join(ARRAY_PART));
    // A group is a command of its pipeline.
    if (done.group && notes) at.pipeline = Object.assign(at.pipeline ?? {}, { end: i + 1, open: false });
    if (done.process && notes && at.pieces.length > 0) at.pieces.at(-1)!.end = i + 1;
    if (done.group || done.data || done.process) return;
    // `$(which python3)` is the interpreter it names; any other output is unknown.
    const [verb, ...names] = done.first ?? [];
    const name = verb === 'which' || verb === 'command' || verb === 'type' ? names.find(n => !n.startsWith('-')) : undefined;
    put(name !== undefined && SCRIPT_INTERPRETER.test(commandBaseName(name)) ? name : UNKNOWN_TEXT, done.openedAt, i + (done.innerTicks ? 2 : 1));
  };

  /** The lines of `text` by content, as one kind of here-document compares them. */
  const linesFor = (h: PendingHeredoc): Map<string, { starts: number[]; next: number }> => {
    const kind = `${h.tabs}${h.literal}`;
    let known = lines.get(kind);
    if (known) return known;
    lines.set(kind, known = new Map());
    steps += text.length;
    let joined = false;                                     // a backslash before the newline joins two lines
    for (let start = 0; start <= text.length;) {
      const nl = text.indexOf('\n', start);
      const line = text.slice(start, nl < 0 ? text.length : nl);
      const key = h.tabs ? line.replace(/^\t+/, '') : line;
      if (!joined) {
        const same = known.get(key);
        if (same) same.starts.push(start);
        else known.set(key, { starts: [start], next: 0 });
      }
      let slashes = 0;
      while (slashes < line.length && line[line.length - 1 - slashes] === '\\') slashes++;
      joined = !h.literal && slashes % 2 === 1;
      start += line.length + 1;
    }
    return known;
  };
  /** Step over the here-documents that start at `from`. One without its last
   *  line is left where it is, to be read as commands. */
  const skipHeredocs = (from: number): number => {
    let start = from;
    const waiting = heredocs.splice(0);
    // A carriage return before the newline is part of the last delimiter.
    if (text[from - 2] === '\r') waiting.at(-1)!.end += '\r';
    for (const h of waiting) {
      if (steps > reading.left) break;
      const found = linesFor(h).get(h.end);
      while (found && found.next < found.starts.length && found.starts[found.next]! < start) { found.next++; steps++; }
      const end = found?.starts[found.next];
      if (end === undefined) {
        if (notes) notes.open ??= { start, literal: h.literal, end: h.end };
        continue;
      }
      const body = text.slice(start, end);
      const document: HereDocument | undefined = trail && {
        text: h.tabs ? body.replace(/^\t+/gm, '') : body, literal: h.literal, reader: h.reader, ...(within ? { within } : {}), start, end, live: [],
      };
      if (document) trail!.documents.push(document);
      let by = readers.get(h.reader);
      if (by === undefined) {
        const word = commandWordIndex(h.reader);
        const base = commandBaseName(h.reader[word] ?? '');
        by = { base, isProgram: !SCRIPT_INTERPRETER.test(base) || langFromInterpreter(base) === 'sh' };
        for (const w of h.reader) steps += 1 + w.length;
        if (word < h.reader.length) readers.set(h.reader, by);          // else its command may still follow
      }
      if (depth < MAX_INLINE_RECURSION) {
        settle();
        if (by.isProgram && !trail && !reading.documentsApart) for (const s of shellStatements(body, reading, depth + 1)) out.push({ reader: by.base, givenTo: h.reader, ...s });
        if (!h.literal) for (const s of shellStatements(document?.text ?? body, reading, depth + 1, true, trail, document)) out.push(s.host ? s : { ...s, host: h.reader });
      }
      const nl = text.indexOf('\n', end);
      start = nl < 0 ? text.length : nl + 1;
    }
    return start;
  };

  let ran = 0;
  while (i < text.length && steps <= reading.left) {
    steps++;
    here = i;
    while (ran < runBefore.length && runBefore[ran]!.start < i) ran++;
    if (runBefore[ran]?.start === i) { put(UNKNOWN_TEXT); i = runBefore[ran]!.end; continue; }
    let c = text[i]!;
    const next = text[i + 1];
    const open = at.open.at(-1);
    const inQuotes = open === 'quote' || open === 'quotedBrace' || open === 'body';
    if (c === '\\' && next === '`' && at.close === '`') {
      if (at.innerTicks) leave();
      else { put(''); enter(level('`')); at.innerTicks = true; }
      i += 2;
      continue;
    }
    if (c === '\\' && next === '"' && at.quotedTicks) { c = next; i++; }
    if (c === '\\') {
      if (next === '\n') {                                   // the shell deletes it
        notes?.joins.push({ start: i, end: i + 2 });
        if (behindPipe === i) behindPipe += 2;
        i += 2;
        continue;
      }
      put(inQuotes && next !== undefined && !'"\\$`'.includes(next) ? c + next : next ?? c, i, i + 2);
      at.quoted = true;
      i += 2;
      continue;
    }
    if (c === '"' && open !== 'body') {
      if (open === 'quote') at.open.pop();
      else at.open.push('quote');
      put('');
      at.quoted = true;
      i++;
      continue;
    }
    if (c === "'" && !inQuotes) {
      const end = text.indexOf("'", i + 1);
      const stop = end < 0 ? text.length : end;
      put(text.slice(i + 1, stop), i + 1, stop, "'");
      at.quoted = true;
      steps += stop - i;
      i = stop + 1;
      continue;
    }
    if (c === '$' && next === '$') { put('$$'); i += 2; continue; }
    if (c === '$' && next === "'" && !inQuotes) {
      let j = i + 2;
      while (j < text.length && text[j] !== "'") {
        steps++;
        j += text[j] === '\\' ? 2 : 1;
      }
      steps += 2 * EXPANSION_STEPS + 2 * (j - i);            // decoding costs more than reading on
      if (notes) put('');                                    // an empty one is a word too
      if (notes) for (const m of text.slice(i + 2, j).matchAll(ANSI_C_PART_RE)) put(ansiCText(m[0]), i + 2 + m.index, i + 2 + m.index + m[0].length, '$');
      else put(ansiCText(text.slice(i + 2, j)));
      at.quoted = true;
      i = j + 1;
      continue;
    }
    if (c === '$' && next === '"' && !inQuotes) { i++; continue; }
    if (c === '$' && next === '(') {
      put('');
      enter(level(')'));
      at.arithmetic = text[i + 2] === '(';
      i += 2;
      continue;
    }
    if (c === '$' && next === '{') {
      steps += EXPANSION_STEPS;
      PATTERN_EXPANSION_RE.lastIndex = i;
      at.open.push(inQuotes && !PATTERN_EXPANSION_RE.test(text) ? 'quotedBrace' : 'brace');
      put('${');
      i += 2;
      continue;
    }
    if (c === '`') {
      if (at.innerTicks) leave();                           // unfinished inside the outer ones
      if (at.close === '`') leave();
      else { put(''); enter(level('`')); at.quotedTicks = inQuotes; }
      i++;
      continue;
    }
    if (open) {
      if (c === '}' && (open === 'brace' || open === 'quotedBrace')) at.open.pop();
      put(c);
      i++;
      continue;
    }
    if (notes && c === '&' && behindPipe === i) notes.joins.push({ start: i, end: i + 1 });
    if ((c === '<' || c === '>' || (c === '&' && next === '>'))) {
      if (c !== '&' && next === '(') { put(PROCESS_TEXT, i, i + 2); enter(level(')', false, false, true), c); i += 2; continue; }
      const fd = at.word !== null && !at.quoted && c !== '&' && SHELL_DESCRIPTOR_RE.test(at.word) ? at.word : null;
      if (fd !== null) at.word = null;
      else endWord();
      SHELL_REDIRECT_RE.lastIndex = i;
      const op = SHELL_REDIRECT_RE.exec(text)![0];
      at.redirect = { op, stdin: fd === null ? op.startsWith('<') : /^0+$/.test(fd), stdout: fd === null || /^0*1$/.test(fd), start: fd === null ? i : at.from };
      i += op.length;
      continue;
    }
    if (c === '(') {
      const { arithmetic } = at;
      steps += at.word?.length ?? 0;
      if (at.leading && at.word?.endsWith('=')) enter(level(')', false, true));
      else {
        // `name()`: the name is the only word, and no redirect target. For the
        // trail, words that open a list can stand before it.
        const named = at.redirect === null && /^\(\s*\)/.test(text.slice(i, i + 16));
        const before = out.length;
        endStatement();
        const last = out.at(-1);
        if (named && out.length > before && last && last.words.length > 0 && last.words.slice(0, -1).every(w => LEADS.has(w))) {
          if (last.words.length === 1) last.defines = true;
          const item = at.place?.items.at(-1);
          if (item) item.defines = true;
        }
        enter(level(')', true));
      }
      at.arithmetic = arithmetic || next === '(';
    } else if (c === ')') {
      endWord();                                            // may be the `esac`
      if (at.close === ')' && at.cases === 0) leave();
      else endStatement();
    } else if (c === ';' || c === '&' || c === '|' || c === '\n' || c === '\r') {
      endStatement();
      if (c === '&' && next === '&') at.chained = 'and';
      else if (c === '|') {
        at.chained = next === '|' || text[i - 1] === '|' ? 'and' : 'pipe';
        if (at.chained === 'pipe') { at.pipe = true; behindPipe = i + 1; }
      }
      else if (c === ';') at.chained = undefined;
      // Only a `|` goes on with the pipeline, and what follows it can stand on the next line.
      if (at.pipeline && c === '|' && text[i - 1] !== '|') at.pipeline.open = true;
      else if (c === ';' || c === '|' || !at.pipeline?.open) at.pipeline = undefined;
      if (c === '\n' && heredocs.length > 0) { i = skipHeredocs(i + 1); continue; }
    } else if (c === ' ' || c === '\t') {
      endWord();
    } else if (c === '#' && at.word === null) {
      while (i < text.length && text[i] !== '\n' && text[i] !== at.close) { i++; steps++; }
      continue;
    } else {
      put(c);
    }
    i++;
  }
  settle();
  // Whatever is still open at the end of the text is read as if it ended there.
  // Where the budget ended instead, the statement under way is not complete.
  if (reading.left >= 0) for (; levels.length > 0; levels.pop()) { at = levels.at(-1)!; endStatement(); if (levels.length > 1) trail?.names?.close(); }
  return out;
}

/** The words of a statement with two wrapper arguments that name no program out
 *  of the way: `exec`'s own `-a NAME`, and a `timeout` duration the shell computes. */
function withPlainWrappers(words: string[]): string[] {
  let k = words.indexOf('exec') + 1;
  if (k > 0) {
    while (words[k]?.startsWith('-') && !/^-[cl]*a$/.test(words[k]!)) k++;
    if (/^-[cl]*a$/.test(words[k] ?? '')) words = [...words.slice(0, k), ...words.slice(k + 2)];
  }
  k = words.findIndex(w => commandBaseName(w) === 'timeout') + 1;
  if (k > 0) {
    while (words[k]?.startsWith('-')) k += WRAPPER_FLAG_TAKES_VALUE.timeout!.test(words[k]!) ? 2 : 1;
    if (words[k]?.includes(UNKNOWN_TEXT) || words[k]?.includes('$')) words = [...words.slice(0, k), ...words.slice(k + 1)];
  }
  return words;
}

/** Options of `uv run` whose value is the next word. */
const UV_NEXT_IS_VALUE_RE = /^(?:-[pPfiwC]|--(?:python|package|project|directory|env-file|with(?:-editable|-requirements)?|extra|no-extra|group|no-group|only-group|index(?:-url)?|default-index|extra-index-url|find-links|cache-dir|config-file|color|python-platform))$/;

/** The words of a statement from its command on, and those of the command that
 *  `uv run` starts, where a Python file or module is given to Python. */
function argvPastUvRun(words: readonly string[]): readonly string[] {
  while (/^(?:if|while|until)$/.test(words[0] ?? '')) words = words.slice(1);
  const argv = words.slice(commandWordIndex(words));
  if (commandBaseName(argv[0] ?? '') !== 'uv') return argv;
  let i = 1;
  const skipOptions = (): void => {
    while (argv[i]?.startsWith('-') && !/^(?:-|--|-m|--module|-s|--script)$/.test(argv[i]!)) i += UV_NEXT_IS_VALUE_RE.test(argv[i]!) ? 2 : 1;
  };
  skipOptions();
  if (argv[i++] !== 'run') return argv;
  skipOptions();
  if (/^(?:-|-m|--module)$/.test(argv[i] ?? '')) return ['python3', argv[i] === '-' ? '-' : '-m', ...argv.slice(i + 1)];
  if (/^(?:-s|--script)$/.test(argv[i] ?? '')) return ['python3', ...argv.slice(i + 1)];
  if (argv[i] === '--') i++;
  const inner = argv.slice(i);
  return langFromPath(inner[0] ?? '') === 'python' ? ['python3', ...inner] : inner.slice(commandWordIndex(inner));
}

/** `shellStatements` for a whole text, read once per call. */
function statementsOf(text: string, reading: ShellReading): ShellStatement[] {
  const known = reading.texts.get(text);
  if (known) return known;
  const statements = shellStatements(text, reading);
  if (reading.left >= 0) reading.texts.set(text, statements);
  return statements;
}

/** The argv of every statement as `splitCommandStatements` reads `text`. */
function* plainArgvs(text: string): Generator<string[]> {
  for (const stmt of splitCommandStatements(text)) yield tokeniseStatement(stmt);
}

/**
 * The argv of every statement the shell reads in `text`. With `inline`, those
 * of the program text given to a shell with `-c`, or to `ssh`, as well.
 */
function* shellArgvs(text: string, reading: ShellReading, inline = false, depth = 0): Generator<string[]> {
  for (const { words } of statementsOf(text, reading)) {
    if (!takeSteps(reading, words.length)) return;
    const argv = withPlainWrappers(words);
    yield argv;
    if (!inline || depth >= MAX_INLINE_RECURSION) continue;
    const at = commandWordIndex(argv);
    const base = commandBaseName(argv[at] ?? '');
    let program = '';
    if (base === 'ssh') program = sshCommandText(argv.slice(at + 1));
    else if (SCRIPT_INTERPRETER.test(base) && langFromInterpreter(base) === 'sh') {
      const flag = argv.findIndex((w, i) => i > at && /^-[A-Za-z]*c[A-Za-z]*$/.test(w));
      if (flag > 0) program = argv[flag + 1] ?? '';
    }
    if (program) yield* shellArgvs(program, reading, true, depth + 1);
  }
}

/** An `ssh` option, or a cluster of them, whose value is the next word. */
const SSH_NEXT_IS_VALUE_RE = /^-[46AaCfGgKkMNnqsTtVvXxYy]*[BbcDEeFIiJLlmOoPpQRSWw]$/;

/** The text `ssh` runs on the other host: its words after the host name. */
function sshCommandText(args: readonly string[]): string {
  return args.slice(sshCommandIndex(args)).join(' ');
}

/** Where that text begins in `args`. */
function sshCommandIndex(args: readonly string[]): number {
  let i = 0;
  const skipOptions = (): void => {
    while (args[i]?.startsWith('-') && args[i] !== '--') i += SSH_NEXT_IS_VALUE_RE.test(args[i]!) ? 2 : 1;
    if (args[i] === '--') i++;
  };
  skipOptions();
  i++;                                                    // the host
  skipOptions();
  return i;
}

/** `/usr/bin/python3` → `python3`; quotes already stripped by the tokeniser. */
function commandBaseName(tok: string): string {
  const slash = tok.lastIndexOf('/');
  return slash >= 0 ? tok.slice(slash + 1) : tok;
}

const MAX_DETECTED_SCRIPTS = 8;
/** How deep to look inside `sh -c '…'` strings for a nested file invocation. */
const MAX_INLINE_RECURSION = 2;
/** Most scripts read per command text, once the further part of the fold runs. */
export const MAX_FURTHER_SCRIPTS = 256;
/** Deepest `sh -c '…'` nesting followed once the further part of the fold runs. */
export const MAX_FURTHER_INLINE_RECURSION = 6;

/**
 * Time one outer `evaluateToolCall` may have used when it starts to read or
 * judge something further. A host waits a limited time for the whole hook, and
 * this evaluation is synchronous, so the bound has to be here. It never cuts
 * the first evaluation. A further group checks it before its heavier stages,
 * so what runs past it is one stage and the short rest of one group.
 */
const FURTHER_TIME_LIMIT_MS = 2_000;
/**
 * Time the derived surfaces of a call may take in all (`withDerivedSurfaces`),
 * in both orders of the call together (`inBothOrders`). In each order it counts from
 * where the answer for the command itself is complete, so the search
 * for them and their first evaluation are under it too.
 *
 * What the limits of a call add up to, with a script reader: 2 s for the scripts
 * of the first comment reading and 2 s for those of the second, the added phase
 * in what the slower of the two left of its 2 s, so at most 4 s for the command;
 * then this 1 s. A second order can take the 4 s for the command again. That is
 * 9 s, and the hooks of Claude Code and OpenClaw have 30 s. The first evaluation of each comment reading is not cut, and any one
 * stage can run past a limit, so this is no bound on the time of a call.
 */
const DERIVED_TIME_LIMIT_MS = 1_000;
/** When the derived surfaces stop, from the start of a call with no script
 *  reader. Once it is reached, neither the search for them nor the judging of
 *  one starts; a search under way is not cut. The first evaluation of the
 *  command has no limit there either, and its second comment reading starts only
 *  in the first second.
 *  The API worker makes such calls and gives each 2 s (`JUDGE_LIMIT_MS`). */
const NO_READER_CALL_LIMIT_MS = 1_800;
/**
 * What the first answer for a call may have used when the judgement with the additions
 * starts (`withAdditions`).
 *
 * With a script reader: the 9 s of one judgement, by the sum above. The first answer can
 * be two judgements (`withTypedNames`), so 18 s; then no further one starts. One that does
 * start adds its own 9 s to at most 9 s: 18 s again, and the hooks have 30 s.
 *
 * Without one: half of NO_READER_CALL_LIMIT_MS, which counts from the start of the call
 * for both together. The second judgement can take longer than the first one, and a stage
 * under way is not cut. A late answer asks or blocks.
 */
const FIRST_ANSWER_LIMIT_MS = 4 * FURTHER_TIME_LIMIT_MS + DERIVED_TIME_LIMIT_MS;
const NO_READER_FIRST_ANSWER_LIMIT_MS = NO_READER_CALL_LIMIT_MS / 2;
/** Size of the text one stage of a further group may scan with no time set
 *  aside for it, and the time set aside per character over that. One stage
 *  cannot be interrupted, and its time grows with the text. */
const STAGE_FREE_CHARS = 100_000;
const STAGE_MS_PER_CHAR = 0.0016;
/** The clock stopped the further scripts before all of them were judged. */
const TIME_LIMIT_SIGNAL = 'script-check-time-limit';
/** The start of a reading that has no time for further scripts. */
const TIME_SPENT = -Infinity;

/** How far one discovery pass looks: script files per text, `sh -c` nesting. */
interface ScriptScanLimits { files: number; nesting: number; }
/** The exported discovery and the first part of the fold. */
const FIRST_SCAN: ScriptScanLimits = { files: MAX_DETECTED_SCRIPTS, nesting: MAX_INLINE_RECURSION };
/** The further part of the fold (see `foldScriptSources`). Still bounded: the
 *  guard runs on every tool call and must not stall its host. */
const FURTHER_SCAN: ScriptScanLimits = { files: MAX_FURTHER_SCRIPTS, nesting: MAX_FURTHER_INLINE_RECURSION };
/** Discovered scripts, and whether a limit kept some of the text from being followed. */
interface ScriptScan { found: DetectedScript[]; cutShort: boolean; }

/**
 * Paths of script FILES this command executes — the targets whose contents the
 * danger rules never saw before.
 *
 * Recognised shapes: `bash f.sh` (with intervening short flags, `bash -e f.sh`),
 * `python3 f.py` / `node f.js` / `ruby f.rb` / `perl f.pl`, `./f.sh` and other
 * explicit relative/absolute paths in command position, `source f.sh` / `. f.sh`,
 * and all of the above behind env-assignment / `env` / `sudo` / `nohup`-style
 * wrapper prefixes.
 *
 * Deliberately NOT recognised: `bash -c '<inline>'`. That inline program is
 * already part of the exec surface and already scanned — treating it as a file
 * would be both wrong and a resolver dead-end. (A file invocation *nested*
 * inside the inline string is still recognised, by recursing into it.)
 */
export function detectScriptInvocation(execSurface: string, depth = 0): string[] {
  return detectScriptInvocations(execSurface, depth).map(s => s.path);
}

/**
 * As `detectScriptInvocation`, but also reports which LANGUAGE each script is
 * executed as (issue #89). The language decides how the folded contents are
 * scanned: a shell script's lines are shell statements, a Python or JS file's
 * lines are not — see `SCRIPT_LANG_RULES` and `buildSpanCtx`.
 */
export function detectScriptInvocations(execSurface: string, depth = 0, foldedInterpreterSource = false): DetectedScript[] {
  return scanScriptInvocations(execSurface, depth, foldedInterpreterSource, FIRST_SCAN).found;
}

/**
 * The discovery itself, under explicit limits, saying when one was hit. With
 * `reading` the statements are the ones of `shellStatements`; see
 * `shellOnlyScripts`, the only caller that asks for them.
 */
function scanScriptInvocations(
  execSurface: string,
  depth: number,
  foldedInterpreterSource: boolean,
  limits: ScriptScanLimits,
  reading?: ShellReading,
): ScriptScan {
  const asShell = reading !== undefined;
  const found: DetectedScript[] = [];
  if (!execSurface) return { found, cutShort: false };
  if (depth > limits.nesting) return { found, cutShort: true };
  const seen = new Set<string>();
  let full = false;                                     // a script was refused by the file limit
  let nestedCutShort = false;
  const programs = new Set<ScriptScan>();               // shell reading: the inner programs already added

  // #713: the whole-command heredoc data-read relief is NOT applied here. It is
  // decided once, on the original command, by `dataReadHeredocDiscoverySurface`
  // at the `evaluateToolCall` boundary, which hands this function a surface
  // with the body already blanked. Nested calls (script folds, `bash -c`
  // recursion, the #217 pass) therefore never relieve anything: strictly more
  // scanning, never less.
  // The shell reading needs no mask: a quoted program is one word there.
  const surface = asShell ? '' : maskSinkFreeInlinePrograms(execSurface);

  const add = (p: string, lang?: ScriptLang): void => {
    const clean = p.trim();
    if (!clean || clean === '-' || /^https?:\/\//i.test(clean)) return;
    // #1077: in a folded INTERPRETER source (Python/JS/…, never shell) a lone
    // `/` is the `Path.home() / "x"` division operator, not an unreadable
    // script. Only that exact token, only there (review r1: every other
    // trailing-slash path stays detected — `python3 app/` runs
    // `app/__main__.py`, and `./deploy/` must keep reporting opaque).
    if (foldedInterpreterSource && clean === '/') return;
    const resolved = lang ?? langFromPath(clean);
    // De-duplicate on path AND language. Keying on path alone discarded a
    // SECOND invocation of the same file by a different interpreter, so
    // `node p.mjs` followed by `bash p.mjs` reported only `node` — which the
    // #217 region carve then trusted, relabelling a shell script as JavaScript
    // and turning a catastrophic block into an allow. Keeping both is strictly
    // more entries and every consumer treats extra invocations as more
    // dangerous, not less, so this only ever moves fail-closed.
    const key = scriptKey(clean, resolved);
    if (seen.has(key)) return;
    if (found.length >= limits.files) { full = true; return; }
    seen.add(key);
    found.push({ path: clean, lang: resolved });
  };

  for (const stmt of reading ? statementsOf(execSurface, reading) : splitCommandStatements(surface)) {
    if (full) break;
    if (typeof stmt === 'string' && !stmt.trim()) continue;
    // A here-document is a text of its own then.
    if (typeof stmt !== 'string' && reading?.documentsApart && stmt.reader !== undefined) continue;
    const argv = typeof stmt === 'string' ? tokeniseStatement(stmt) : withPlainWrappers(stmt.words);
    const tokens = reading?.documentsApart ? argvPastUvRun(argv) : argv;

    const i = commandWordIndex(tokens);
    if (i >= tokens.length) continue;

    const cmd = tokens[i];
    const base = commandBaseName(cmd);

    // `source f.sh` / `. f.sh` — always read BY THE SHELL, whatever the suffix.
    if (base === 'source' || cmd === '.') {
      const target = tokens[i + 1];
      if (target && !target.startsWith('-')) add(target, 'sh');
      continue;
    }

    if (SCRIPT_INTERPRETER.test(base)) {
      const lang = langFromInterpreter(base);
      if (typeof stmt !== 'string' && stmt.stdin !== undefined && stmt.stdin !== '/dev/null'
        && readsProgramFromStdin(base, tokens.slice(i + 1))) add(stmt.stdin, lang);
      for (let j = i + 1; j < tokens.length; j++) {
        const a = tokens[j];
        if (a === '-') break;                                   // program on stdin
        if (!asShell && a === '<') continue;                                // `bash < f.sh`
        if (!asShell && a.startsWith('<')) { add(a.slice(1), lang); break; }
        if (!asShell && a.startsWith('>')) break;                           // redirect target, not a program
        if (a.startsWith('-')) {
          if (isInlineProgramFlag(base, a)) {
            // The inline program itself is already in the exec surface (and
            // already scanned); only follow a file invocation NESTED in it.
            if (/^(?:bash|sh|zsh|ksh|dash|ash)$/.test(base)) {
              const inner = reading
                ? scanShellProgram(tokens[j + 1] ?? '', depth + 1, limits, reading)
                : scanScriptInvocations(tokens[j + 1] ?? '', depth + 1, foldedInterpreterSource, limits);
              if (inner.cutShort) nestedCutShort = true;
              if (!programs.has(inner)) for (const nested of inner.found) add(nested.path, nested.lang);
              if (reading) programs.add(inner);
            }
            break;
          }
          if (FLAG_TAKES_VALUE.test(a)) j++;
          else if (reading?.documentsApart && a === '--import') {      // a module that runs first
            if (looksLikePathToken(tokens[++j] ?? '')) add(tokens[j]!, lang);
          }
          continue;
        }
        add(a, lang);
        break;
      }
      continue;
    }

    // `./f.sh`, `/opt/deploy/run`, `~/bin/task` — the kernel picks the
    // interpreter from the shebang, which the guard cannot see, so fall back to
    // the extension and default to shell (the fail-closed choice: shell is the
    // language every rule is written for). An installed CLI's shim is the one
    // exception (#199): its body is the launcher's plumbing, not the operator's
    // command, and the bare-name spelling of the same call never folds at all.
    if (looksLikePathToken(cmd) && !isInstalledBinaryPath(cmd)) add(cmd);
  }
  return { found, cutShort: full || nestedCutShort || (reading !== undefined && reading.left < 0) };
}

/** An estimate of the steps for reading `text` the first way, with up to
 *  `levels` of programs inside each other. It is on the high side for a long
 *  text that may hold inline programs. */
function firstReadingSteps(text: string, levels: number): number {
  // A flag may only show once a level of quoting is gone.
  const plain = text.replace(/[\\'"]/g, '');
  let looked = 0;
  // Without its quotes, a value may run on from the flag: `-p"x"`.
  if (mayNameInlineProgram(plain, /\s-[cerp]|--eval|--print/)) {
    looked = text.length * (plain.match(/\s-[A-Za-z-]/g)?.length ?? 0) / 8;
    for (const [run] of text.matchAll(/\S+/g)) looked += run.length * (run.match(/[;&|(]/g)?.length ?? 0);
  }
  // Each shell with a flag may hold one more level.
  const nested = Math.min(levels - 1, plain.match(/\b(?:ba|z|k|da|a)?sh\s+(?:<\s+)*-/g)?.length ?? 0);
  return PROGRAM_START_STEPS + Math.ceil((text.length + looked / 100) * (1 + Math.max(0, nested)));
}

/** The scripts an inner `sh -c` program names, for the shell reading: those the
 *  first reading finds in it, then those the shell's rules add. */
function scanShellProgram(program: string, depth: number, limits: ScriptScanLimits, reading: ShellReading): ScriptScan {
  const key = `${depth}${reading.documentsApart ? 'd' : ''}\0${program}`;
  const known = reading.programs.get(key);
  if (known) return known;
  // The first reading follows the programs inside this one by itself.
  if (!takeSteps(reading, firstReadingSteps(program, limits.nesting - depth + 1))) return { found: [], cutShort: true };
  const plain = scanScriptInvocations(program, depth, false, limits);
  const asRun = scanScriptInvocations(program, depth, false, limits, reading);
  const scan = { found: [...plain.found, ...asRun.found], cutShort: plain.cutShort || asRun.cutShort };
  reading.programs.set(key, scan);
  return scan;
}

/**
 * The scripts that only the shell reading of `text` names, for a text the shell
 * runs. `known` is what the first reading found, which stays complete and
 * first. `cutShort` says that a limit `known` did not reach was hit, or that a
 * name holds text only the shell can know.
 */
function shellOnlyScripts(text: string, known: ScriptScan, reading: ShellReading): ScriptScan {
  const key = `0${reading.documentsApart ? 'd' : ''}\0${text}`;
  const scan = reading.programs.get(key) ?? scanScriptInvocations(text, 0, false, FURTHER_SCAN, reading);
  reading.programs.set(key, scan);
  const had = new Set(known.found.map(s => scriptKey(s.path, s.lang)));
  const added = scan.found.filter(s => !had.has(scriptKey(s.path, s.lang)) && !s.path.startsWith(PROCESS_TEXT));
  const found = added.filter(s => !s.path.includes(UNKNOWN_TEXT));
  return { found, cutShort: (scan.cutShort && !known.cutShort) || found.length < added.length };
}

/** The here-documents of `text`, each with whether a shell may run it. `typed` says
 *  that the text is the whole call. */
function documentsIn(text: string, reading: ShellReading, typed: boolean, runBefore?: readonly TextSpan[]): TrailAnswer {
  const trail: ShellTrail = { places: [], documents: [] };
  shellStatements(text, reading, 0, false, trail, undefined, runBefore);
  return readTrail(trail, {
    argvOf: words => argvPastUvRun(withPlainWrappers([...words])),
    interpreter: base => (!SCRIPT_INTERPRETER.test(base) ? null : langFromInterpreter(base) === 'sh' ? 'shell' : 'other'),
    unknown: UNKNOWN_TEXT,
    process: PROCESS_TEXT,
    spend: steps => takeSteps(reading, steps),
    // Another descriptor than the output is no file of a statement.
    allInView: () => typed && takeSteps(reading, text.length >> 2)
      && !/[\d\n}]>|>&|<>/.test(withoutDocuments(text, trail.documents).replace(/\b2>(?:&1\b|[ \t]*\/dev\/null\b)/g, '')),
  });
}

/** The words of every statement whose output goes to a pipe or a file. */
function wordsHandedOn(text: string, reading: ShellReading): Set<string> {
  const words = new Set<string>();
  let next: ShellStatement | undefined;
  let outer: ShellStatement | undefined;                  // the next one outside any substitution
  for (const s of [...statementsOf(text, reading)].reverse()) {
    takeSteps(reading, s.words.length);
    if ((s.writes !== undefined && s.writes !== '/dev/null') || next?.chained === 'pipe' || (!s.nested && outer?.chained === 'pipe')) {
      for (const w of s.words) words.add(w);
    }
    next = s;
    if (!s.nested) outer = s;
  }
  return words;
}

function holdsDocumentOperator(texts: Iterable<string>): boolean {
  return [...texts].some(t => t.includes('<<'));
}

/** `text` with nothing left of `documents` but the lines around them. */
function withoutDocuments(text: string, documents: readonly HereDocument[]): string {
  let out = '';
  let kept = 0;
  for (const { start, end, within } of documents) {
    if (within || start < kept) continue;
    out += `${text.slice(kept, start)}\n`;
    kept = end;
  }
  return out + text.slice(kept);
}

/** What a shell reads of a here-document it expands first: one backslash less. */
function asExpanded(text: string): string {
  return text.replace(/\\([\\`$\n])/g, (_, c: string) => (c === '\n' ? '' : c));
}

/** The text of a here-document its reader gets. The substitutions in it are run
 *  before that: `live` is where each now stands, and the documents in them that
 *  a shell may run, `apart`, are judged on their own. */
function expandedDocument({ text, live }: HereDocument, apart: readonly HereDocument[]): { text: string; live: TextSpan[] } {
  let out = '';
  let at = 0;
  let next = 0;
  const spans: TextSpan[] = [];
  for (const { start, end } of live) {
    out += asExpanded(text.slice(at, start));
    let inner = '';
    let kept = start;
    for (; next < apart.length && apart[next]!.start < end; next++) {
      const d = apart[next]!;
      if (d.start < kept || d.end > end) continue;
      inner += `${text.slice(kept, d.start)}\n`;
      kept = d.end;
    }
    inner = asExpanded(inner + text.slice(kept, end));
    spans.push({ start: out.length, end: out.length + inner.length });
    out += inner;
    at = end;
  }
  return { text: out + asExpanded(text.slice(at)), live: spans };
}

/** One script read as one language. The same file run by two interpreters is two of these. */
function scriptKey(path: string, lang: ScriptLang): string {
  return `${lang}\0${path}`;
}

/** Per-file read cap. Larger than any hand-written script; a file over it is
 *  treated as opaque rather than truncated — truncating could cut past a danger
 *  signal, the same reasoning as OVERSIZED_COMMAND_LENGTH below. */
const MAX_SCRIPT_BYTES = 262_144;
/** Total folded content per command text (one fold) — the bound on its scan
 *  work, so the guard does not stall the host gateway (zeroth law). For a whole
 *  call the further part is bounded by `MAX_FURTHER_READS` new paths and
 *  `MAX_RESOLVED_BYTES`, on top of the first evaluation's own reads, and
 *  each derived surface by as much again (see `withDerivedSurfaces`). Measured
 *  on the ARM box: a full 256KB fold costs ~22ms of synchronous scanning; a
 *  real-world script (a few KB) is sub-millisecond. Re-measured for #532's
 *  comment-blanking pass: 22ms for a comment-free 256KB fold (an `includes`
 *  early-out), ~41ms when half the file is prose. Bounded by the same cap. */
const MAX_FOLDED_BYTES = 262_144;
/** A script that invokes a script is followed, bounded. */
const MAX_SCRIPT_DEPTH = 3;
/** Backstop on how many files one tool call may fold. */
const MAX_SCRIPTS_PER_CALL = 12;
/** Text the resolver may hand back for one tool call before the further part
 *  of the fold stops asking: what the first part alone can already read. */
const MAX_RESOLVED_BYTES = MAX_SCRIPTS_PER_CALL * MAX_SCRIPT_BYTES;
/** New paths the further part may ask for in one tool call, found or not:
 *  its scripts plus the files a substitution may splice. */
const MAX_FURTHER_READS = FURTHER_SCAN.files + MAX_SCRIPTS_PER_CALL;

export interface ToolGuardOptions {
  /**
   * Resolve an invoked script path to its source text, or `null` when it cannot
   * be read. Supplied by the CALLER (interceptor / hook), never by this module —
   * that is what keeps `evaluateToolCall` pure and synchronous. Must never throw
   * and must never block (see the interceptor's fs-backed implementation).
   */
  resolveScriptSource?: (scriptPath: string) => string | null;
  /**
   * The reviewed-script allowlist check (#189). Given the path a command
   * invokes and the EXACT source text the resolver just returned for it,
   * answer whether a human has pinned this script — path AND content hash —
   * as reviewed (`shieldcortex allowlist add`). A reviewed file's source is
   * not folded into the scan surface: its content is human-vouched, and any
   * edit changes the hash and re-gates it on the next call.
   *
   * Same purity contract as `resolveScriptSource`: supplied by the caller,
   * must never throw, judged here as strict `=== true` so a confused
   * predicate (undefined, a promise, a truthy object) reads as "not
   * reviewed" — the allowlist can only ever fail closed. The COMMAND LINE
   * that invokes the script is always still scanned in full; review relieves
   * the file body only, never the invocation.
   */
  isReviewedScript?: (scriptPath: string, source: string) => boolean;
  /**
   * #1025 — the audit-only native-exec provenance probe, bound by the caller
   * to this call's session and cwd (native-exec-provenance.ts
   * `createNativeArtifactProbe`). Given a path token the command runs, loads
   * or names, it answers whether the agent wrote or compiled that native
   * image earlier in the session. Its answer only ever fills
   * `verdict.nativeExec`; it is consulted after the decision is final and
   * cannot change it. Same purity contract as `resolveScriptSource`: never
   * throws, never blocks; a throw is treated as "not observed".
   *
   * #1031: the real probe also carries `expired()`, its call's shared store
   * budget. Once that says spent, no `sameCall` label is added either (that
   * label reads no store, so the probe's own checks cannot stop it). A probe
   * without `expired` keeps the earlier behaviour; one that throws is spent.
   */
  nativeArtifactProvenance?: ((token: string) => NativeArtifactProvenance | null) & { expired?: () => boolean };
  /**
   * #1065 Phase 2 PR 1 — compute the shadow effect record
   * (`verdict.shadowEffects`) for an exec-family call. Honoured only when
   * exactly `true`; anything else is off. It cannot change the verdict: the
   * record is attached after the decision is final, a fault in the mapper is
   * "not observed", and nothing reads the field back.
   */
  shadowEffects?: boolean;
}

interface ScriptFold {
  /** Scan-ready text of every script whose source was resolved. */
  content: string;
  /** A script invocation was recognised but its contents could NOT be folded. */
  opaque: boolean;
  /** Byte ranges of `content` and the language each was folded from (issue #89). */
  regions: ScanRegion[];
  /** Paths whose source was exempted by the reviewed-script allowlist (#189) —
   *  surfaced on the verdict so every audit row shows review was exercised. */
  reviewed: string[];
  /** #702 B1 — nested paths in the sensitive-path set that the fold refused to
   *  read, with the invocation chain that named each. Carried as STRUCTURAL
   *  evidence because the text that named the path may itself be exempt from
   *  the scan surface (a reviewed parent, #189), in which case
   *  `touch-sensitive-path` has nothing to match and `opaque` alone would fall
   *  through to the opaque-only allow. Each entry is surfaced as a
   *  `touch-sensitive-path` approval signal whatever named it. */
  unreadSensitive: Array<{ path: string; chain: string }>;
}

/**
 * #702 (#686 N1) — the one question every fold reader asks before it calls
 * the resolver: is this path one whose BYTES must never enter the scan
 * surface? A sink-bearing program that merely opens a key —
 * `import subprocess` plus `open('/home/u/.ssh/id_rsa').read()` — is not
 * masked (it can shell out, so its path literals are candidate invocations,
 * #190/#661), and `splitCommandStatements` breaks on `(`, so the key's path
 * lands in command position and is "detected". Following that detection read
 * the key through the resolver and copied it into the scan text and every
 * audit row derived from it, on the `-c`, heredoc, file AND `$(cat …)` planes
 * alike. Reading a secret is never detection: the ACCESS is what the guard
 * gates, and `touch-sensitive-path` already fires on the text that named the
 * path. So the path is checked against the same sensitive-path set that rule
 * uses, and a match is recorded as opaque instead of resolved. Checked
 * against the bare path, before any read, so the resolver is never asked.
 */
function isSensitiveFoldPath(scriptPath: string): boolean {
  return SENSITIVE_PATH_RE.test(scriptPath);
}

const EMPTY_FOLD: ScriptFold = { content: '', opaque: false, regions: [], reviewed: [], unreadSensitive: [] };

/** A script waiting to be read. #184: `chain` carries the invocation chain so
 *  a nested match can name every hop. */
interface QueuedScript {
  path: string; lang: ScriptLang; depth: number; chain: string[];
  /** The text itself, for a here-document; nothing is asked of the resolver. */
  text?: string;
  /** The file that text is written to, where a program of another language runs it. */
  file?: string;
  /** What that program prints is run, or written to a file. */
  handedOn?: boolean;
  /** What another shell ran in that text before, in order. */
  live?: readonly TextSpan[];
  /** Each line of it may be a program of its own. */
  byLine?: boolean;
  /** A text judged before, here only beside its here-documents. */
  beside?: true;
}

/** The two parts of one fold. */
interface ScriptFoldParts {
  /** The first part, under the narrow limits. */
  first: ScriptFold;
  /** Set only when the first part left something behind: reads it and returns
   *  the further scripts alone, in the groups they are judged in (see
   *  `foldScriptSources`), always at least one. Called at most once, with the
   *  length of the text the groups are evaluated beside. */
  readFurther?: (surfaceLength: number) => ScriptFold[];
  /** Set only when a text of the fold can read differently as the shell reads
   *  it: finds the scripts only that reading names (`shellOnlyScripts`) and
   *  returns them the same way, or no group when there is nothing to add. The
   *  finding too runs only here, once everything before it is judged, so it
   *  takes no room or time from that. */
  readShellOnly?: (surfaceLength: number) => ScriptFold[];
  /** Set when a text of the fold may hold here-documents: returns those that a
   *  shell may run the same way, each as a script of its own, or no group. It
   *  runs after `readShellOnly`, once that too is judged. */
  readDocuments?: (surfaceLength: number) => ScriptFold[];
  /** Whether a text of the fold has the operator of one at all. */
  mayHoldDocuments?: () => boolean;
}

/**
 * What the script reads of one tool call share. The resolver is wrapped once
 * per call: the first part asks it exactly as often as it always did, and the
 * further part answers from the text already handed back, then asks for new
 * paths while the call is under `MAX_RESOLVED_BYTES` and `MAX_FURTHER_READS`.
 */
interface ScriptReads {
  /** False while the first verdict is derived, true for the further groups. */
  further: boolean;
  /** Folds of this call by discovery text, evaluated length and starting
   *  substitution state. */
  folds: Map<string, CallFold>;
  /** Number of the evaluation under way in the further part, from 1. */
  round: number;
  /** The evaluation under way has judged a group for the first time. */
  progressed: boolean;
  /** Milliseconds since the outer call started, or since the search for
   *  derived surfaces when `derived`. */
  elapsed: () => number;
  /** The most `elapsed` may be when something further is read or judged. */
  limit: number;
  /** These are the reads of a derived surface, whose first evaluation is under
   *  the limit too. */
  derived: boolean;
  /** The clock kept a further script from being read or judged. */
  outOfTime: boolean;
  /** Verdicts of the surfaces the evaluation under way has finished. */
  finished: ToolGuardVerdict[];
  /** The shell reading of every fold of the call. */
  shell: ShellReading;
  /** What the evaluations judged, for `withAddedReadings`. */
  judged: JudgedSurface[];
}

/** One fold of a call, and how far its groups have been judged. A fold moves
 *  one group on in each evaluation that reaches it, so a surface that an
 *  evaluation did not reach still has every group judged later. */
interface CallFold extends ScriptFoldParts {
  subst: SubstitutionState;
  /** Length of the text its groups are evaluated beside. */
  surfaceLength: number;
  groups?: ScriptFold[];
  /** Index of the group the current evaluation judges. */
  at: number;
  /** The evaluation that last moved `at`. */
  round: number;
  /** The command, as written, of each surface that shares this fold. */
  typed: Set<string>;
}

/** Thrown when the clock stops a further group between two stages; answered in
 *  `withFurtherScripts`, or for a derived surface in `withDerivedSurfaces`. */
const GROUP_STOPPED = Symbol('further group stopped');

/** Stop the evaluation under way when no time is left to scan `chars` more
 *  characters. Only ever called for an evaluation that holds the scripts of a
 *  further group, or for a derived surface. */
function stopWhenOutOfTime(reads: ScriptReads, chars: number): void {
  const ahead = Math.max(0, chars - STAGE_FREE_CHARS) * STAGE_MS_PER_CHAR;
  if (reads.elapsed() + ahead > reads.limit) throw GROUP_STOPPED;
}

/** Whether the clock keeps the next further script from being read; recorded. */
function readTimeIsUp(reads: ScriptReads): boolean {
  if (reads.elapsed() > reads.limit) reads.outOfTime = true;
  return reads.outOfTime;
}

/** Keep what a finished surface found: for the record, and in case the clock
 *  stops a later surface of the same evaluation. */
function keepFinished(v: ToolGuardVerdict, options: CoreOptions | undefined): ToolGuardVerdict {
  const reads = options?.scriptReads;
  if (reads && (reads.further || reads.derived)) reads.finished.push(v);
  return v;
}

/** @internal Test seam: the clock of the time limit, and what is told of each
 *  evaluation and of the first verdict of the command itself, of each further
 *  group as it is judged and of each text the comment reader walks.
 *  Not exported from the package entry. */
export const __furtherJudgingForTest: {
  now: () => number;
  evaluated?: () => void;
  first?: (v: ToolGuardVerdict) => void;
  walked?: (text: string) => void;
  judged?: (scripts: string[], group: { surface: string; index: number; of: number }) => void;
} = { now: () => performance.now() };

/** Read what the first part of `f` left behind, once. */
function readGroups(f: CallFold, reads: ScriptReads): ScriptFold[] {
  if (!f.groups) {
    f.groups = f.readFurther?.(f.surfaceLength) ?? [];
  }
  return f.groups;
}

/** Whether the clock leaving `g` out would leave a script out. */
function holdsScripts(g: ScriptFold): boolean {
  return g.regions.length > 0 || g.unreadSensitive.length > 0;
}

/** True while `f` has a further group that no evaluation has judged. */
function hasUnjudgedGroup(f: CallFold): boolean {
  return f.readFurther !== undefined && (f.groups === undefined || f.at + 1 < f.groups.length);
}

/** The options the core evaluator reads, plus this call's shared script reads. */
type CoreOptions = Pick<ToolGuardOptions, 'resolveScriptSource' | 'isReviewedScript'> & {
  scriptReads?: ScriptReads;
  /** How this evaluation reads `#`; set by `evaluateToolCall`. */
  comments?: CommentReading;
  /** Every finding of this call, for `keepTighteningSignals`. */
  findings?: ToolGuardVerdict[];
  /** Given each command text of the call; what it returns is judged. */
  commandText?: (text: string) => string;
  /** See `CallOrder`. */
  bareText?: (text: string) => BareText | null;
  /** See `CallOrder`. */
  joinedText?: (text: string) => string;
  /** See `CallOrder`. */
  comparisons?: ReadingWork;
};

/**
 * Wrap the caller's resolver for one tool call. Every string it hands back is
 * counted and kept, so a path is not read again for its second language.
 */
function callScopedResolver(
  resolve: (scriptPath: string) => string | null,
  reads: ScriptReads,
): (scriptPath: string) => string | null {
  const known = new Map<string, string | null>();
  let handedBack = 0;
  let furtherReads = 0;
  return (path) => {
    if (reads.further) {
      const text = known.get(path);
      if (text !== undefined) return text;
      // The size is not known before the read, so keep room for a full file.
      if (furtherReads >= MAX_FURTHER_READS || handedBack + MAX_SCRIPT_BYTES > MAX_RESOLVED_BYTES) return null;
      if (readTimeIsUp(reads)) return null;
      furtherReads++;
    }
    let src: string | null = null;
    try {
      const got: unknown = resolve(path);
      if (typeof got === 'string') src = got;
    } catch {
      src = null;                                       // a resolver must never break the call
    }
    handedBack += src?.length ?? 0;
    known.set(path, src);
    return src;
  };
}

/**
 * Resolve the scripts a command invokes and return their (comment-stripped)
 * contents for scanning. Bounded on every axis: depth, file count, per-file
 * size, total size, and a visited set that makes a source-cycle terminate.
 *
 * Read in two parts, and a third for the scripts only the shell reading names,
 * which starts once the others are judged. The first part has the narrow limits (8 scripts per
 * text, `sh -c` nesting 2, 12 per call, one language per path) and is judged
 * on its own. Everything those limits leave behind is kept, in `deferred`, for
 * the further part: up to 256 scripts per command text, nesting 6, and a path
 * under each language that runs it. The further part starts only after the
 * first part's whole queue, so the first part always has the shared byte
 * budget to itself, and script depth, per-file size and total size are the
 * same for both.
 *
 * The further scripts are judged in groups, after the first part. A
 * group holds at most MAX_DETECTED_SCRIPTS (8) of them, in reading order, and
 * closes before the evaluated text would pass SPAN_CLASSIFY_CAP; a script too
 * large for that is a group of its own. A group is then text the narrow limits
 * could have been given as the first eight scripts of the same typed command,
 * so it is judged as those limits would judge it. When the typed command alone
 * takes over half of the cap, only the count applies, which keeps the number
 * of evaluations small.
 *
 * Limits on count, size and time still apply, so this is not full coverage.
 */
function foldScriptSources(
  execCommand: string,
  resolveScriptSource?: (scriptPath: string) => string | null,
  isReviewedScript?: (scriptPath: string, source: string) => boolean,
  subst?: SubstitutionState,
  reads?: ScriptReads,
  typed: ReadonlySet<string> = new Set(),
): ScriptFoldParts {
  const comments = subst?.comments;
  const narrowRoots = scanScriptInvocations(execCommand, 0, false, FIRST_SCAN);
  const roots = narrowRoots.found;
  const shell = reads?.shell ?? newShellReading();
  const mayReadAsShell = SHELL_READING_HINT_RE.test(execCommand);
  // With no reader nothing is read: the narrow answer stands, and the shell
  // reading can only add that a script was named.
  if (typeof resolveScriptSource !== 'function') {
    const documents = {
      mayHoldDocuments: () => holdsDocumentOperator(typed),
      readDocuments: (surfaceLength: number): ScriptFold[] =>
        foldScriptSources('', () => null, undefined, subst, reads, typed).readDocuments!(surfaceLength),
    };
    if (roots.length > 0) return { first: { ...EMPTY_FOLD, opaque: true }, ...documents };
    if (!mayReadAsShell) return { first: EMPTY_FOLD, ...documents };
    return {
      first: EMPTY_FOLD,
      ...documents,
      readShellOnly: () => {
        const wide = narrowRoots.cutShort && takeSteps(shell, firstReadingSteps(execCommand, FURTHER_SCAN.nesting + 1));
        const named = shellOnlyScripts(execCommand, wide
          ? scanScriptInvocations(execCommand, 0, false, FURTHER_SCAN) : narrowRoots, shell);
        return named.found.length > 0 || named.cutShort ? [{ ...EMPTY_FOLD, opaque: true }] : [];
      },
    };
  }
  const furtherRoots = narrowRoots.cutShort ? scanScriptInvocations(execCommand, 0, false, FURTHER_SCAN) : null;
  const visited = new Set<string>();
  const done = new Set<string>();                       // `scriptKey`s this fold has dealt with
  const readScripts: DetectedScript[] = [];             // the same, in order
  const queue: QueuedScript[] =
    roots.map(r => ({ path: r.path, lang: r.lang, depth: 1, chain: [r.path] }));
  const deferred: QueuedScript[] =
    (furtherRoots?.found ?? []).map(r => ({ path: r.path, lang: r.lang, depth: 1, chain: [r.path] }));
  /** Texts the shell runs that are still to be read by its own rules, with what
   *  the first reading found in each; `from` is the script a text comes from. */
  type ShellText = { text: string; known: ScriptScan; from?: QueuedScript };
  const shellTexts: ShellText[] = mayReadAsShell ? [{ text: execCommand, known: furtherRoots ?? narrowRoots }] : [];
  let readAsShell = (t: ShellText): void => { shellTexts.push(t); };
  /** The shell texts of the fold as written, whose here-documents are read last. */
  type WrittenText = { text: string; from?: QueuedScript };
  const written: WrittenText[] = [];
  /** Takes such a text, and gives back what is to be scanned of it. */
  let noteWritten = (t: WrittenText): string => { written.push(t); return t.text; };
  /** Told of each script file, as it is read. */
  let onScript = (_: QueuedScript): void => {};
  /** The added phase is reading: it runs once, so a script it finds is read here
   *  on both comment readings. Each reading takes its turn with every script, so
   *  that they are judged together; `unlike` says that they differ. The groups of
   *  a turn start at the parts in `apart`. */
  let inAddedPhase = false;
  let otherTurn = false;
  let inTurn: Array<{ other: string; of: QueuedScript; unlike: boolean }> = [];
  const apart = new Set<number>();
  const parts: string[] = [];
  const regions: ScanRegion[] = [];
  const reviewed: string[] = [];
  const unreadSensitive: Array<{ path: string; chain: string }> = [];
  let total = 0;
  let cursor = 0;                                       // offset of the next part within `content`
  // The one place that records a script left unread. `opaque` is the first
  // part's own answer; `unread` is what is still true once both parts are done.
  let opaque = false;
  let unread = false;
  const leftUnread = (byFirstPart = true): void => {
    unread = true;
    if (byFirstPart) opaque = true;
  };
  if (furtherRoots?.cutShort) leftUnread(false);

  /** Where a discovered child goes: the first part's queue, or the further part's. */
  let enqueue = (n: QueuedScript): void => {
    if (visited.has(n.path)) deferred.push(n);         // dropped later if already read as this language
    else queue.push(n);
  };
  let deferFurther = (n: QueuedScript): void => { deferred.push(n); };
  /** Follow the scripts a file's scan text invokes. */
  const follow = (text: string, from: QueuedScript): void => {
    const child = (n: DetectedScript): QueuedScript =>
      ({ path: n.path, lang: n.lang, depth: from.depth + 1, chain: [...from.chain, n.path] });
    const narrow = scanScriptInvocations(text, 0, from.lang !== 'sh', FIRST_SCAN);
    const wide = narrow.cutShort ? scanScriptInvocations(text, 0, from.lang !== 'sh', FURTHER_SCAN) : null;
    if (wide?.cutShort) leftUnread(false);
    if (from.lang === 'sh' && SHELL_READING_HINT_RE.test(text)) readAsShell({ text, known: wide ?? narrow, from });
    if (from.depth >= MAX_SCRIPT_DEPTH) {               // depth exceeded — say so
      if (narrow.found.length > 0) leftUnread();
      else if (wide && wide.found.length > 0) leftUnread(false);
      return;
    }
    for (const n of narrow.found) enqueue(child(n));
    for (const n of wide?.found ?? []) deferFurther(child(n));
  };

  const foldOne = (next: QueuedScript): void => {
    if (!done.has(scriptKey(next.path, next.lang))) readScripts.push({ path: next.path, lang: next.lang });
    done.add(scriptKey(next.path, next.lang));
    if (next.text === undefined) {
      onScript(next);
      if (next.lang === 'sh') shell.asShell.add(next.path);
      shell.asPython.set(next.path, next.lang === 'python' && shell.asPython.get(next.path) !== false);
    }
    // #702: a sensitive path is never READ, on any plane. Recorded as opaque
    // (the invocation is known and its contents were not scanned). The access
    // is gated by `touch-sensitive-path` on the text that named the path —
    // and, because that text can be a reviewed parent's body which is exempt
    // from the scan surface (#189), ALSO recorded here as structural evidence
    // (B1, review of #704): the verdict surfaces every unread sensitive path
    // as `touch-sensitive-path` on its own, so review of a parent can never
    // become an automatic allow of a secret-located child it never read.
    if (isSensitiveFoldPath(next.path)) {
      leftUnread();
      unreadSensitive.push({ path: next.path, chain: next.chain.join(' → ') });
      return;
    }

    let src: string | null = next.text ?? null;
    if (src === null) {
      try {
        src = resolveScriptSource(next.path);
      } catch {
        src = null;                                     // a resolver must never break the call
      }
    }
    if (typeof src !== 'string') { leftUnread(); return; }   // missing / unreadable
    if (src.length === 0) return;                       // empty file — nothing to scan
    if (src.includes('\0')) { leftUnread(); return; }        // binary
    // A here-document is part of a text already counted: it draws on the steps.
    if (next.text !== undefined) { if (!takeSteps(shell, src.length)) return; }
    else if (src.length > MAX_SCRIPT_BYTES || total + src.length > MAX_FOLDED_BYTES) { leftUnread(); return; }

    // Reviewed-script allowlist (#189): checked HERE, against the exact bytes
    // just resolved — hash-then-fold on the same read, so there is no window
    // for the file to change between "verified" and "scanned" (the TOCTOU
    // that would exist if a CLI verified the hash up front). Strict `=== true`
    // and exception-swallowing keep a broken predicate indistinguishable from
    // "not reviewed". The file is skipped WITHOUT setting `opaque`: this is a
    // human's explicit decision, not a scan gap — but it is recorded, so an
    // audit row can never show a clean scan that silently omitted a file.
    // Review is PER FILE, never transitive. The pin's whole contract is
    // "path + content hash — any edit re-gates", and that can only hold for
    // bytes something actually hashes. This arm used to `continue` past the
    // nested-invocation queue below, so a reviewed SHELL script's children
    // were neither folded nor pinned: review a wrapper once and it
    // permanently exempted a mutable subtree.
    //
    // That is #93's write-then-exec with a human's review supplying the key —
    // an agent drops a payload into an unpinned helper, then runs the
    // reviewed parent that calls it, and nothing ever scans the payload.
    //
    // So a reviewed file still skips folding its OWN source (that is the #189
    // relief, intact), but its children are still discovered and folded
    // unless they are themselves pinned. Exempting a whole toolchain means
    // pinning each file in it — explicit, and each one re-gates on edit.
    //
    // Skipped WITHOUT setting `opaque`: this is a human's explicit decision,
    // not a scan gap — but it is recorded, so an audit row can never show a
    // clean scan that silently omitted a file.
    let isReviewed = false;
    if (typeof isReviewedScript === 'function' && next.text === undefined) {
      try {
        isReviewed = isReviewedScript(next.path, src) === true;
      } catch {
        isReviewed = false;
      }
      if (isReviewed) reviewed.push(next.path);
    }

    // `commandScanText` only strips SHELL constructs (pure prints, `#` comments,
    // quoted heredocs). For interpreter source those are the wrong rules — a `#`
    // comment strip is harmless, but a Python `'…#…'` literal must not lose its
    // tail — so a non-shell source keeps its CODE verbatim and is classified
    // instead, and only its comments are neutralised, by the language lexer
    // that already knows where they end (#532).
    //
    // Why the comments go before the scan rather than after it: a folded shell
    // script's comments never reach the surface at all, an interpreter's did,
    // and only SOME readers of that surface consult the span classifier.
    // `matchFindDelete` and the delete-confinement accounting read it raw, so
    // `/* … find / -delete … */` was a catastrophic block and an `rm` in prose
    // could withdraw a real delete's confinement exemption. Classifying harder
    // would have fixed the readers one at a time; not putting prose on a
    // command surface fixes all of them at once — which is what the shell fold
    // has always done. The relief is folded-only: a comment inside an inline
    // `-c` program or heredoc is text the invoking shell may still expand
    // before the interpreter sees it, and stays exactly as strict as before.
    // Computed even for a reviewed file, because its children still have to be
    // discovered from it.
    // #517: a folded SHELL script's `$(cat f)` splices f into the script the
    // same way it does on the command line, so it is expanded here by the
    // same walker before the scan text is derived — the fold would otherwise
    // be one `bash -c "$(cat …)"` away from the same bypass one level down.
    // A reviewed file's body is exempt from scanning, so nothing is read on
    // its behalf; its children are still discovered from the unexpanded text.
    // The expanded copy is APPENDED to the file's own text, never substituted
    // for it (review r1 of #548): the script is scanned exactly as it was
    // before this change, and the expansion can only add to that.
    const plainSrc = deobfuscateIfs(src);
    const expandedSrc = next.lang === 'sh' && subst && !isReviewed
      ? expandFileSubstitutions(plainSrc, resolveScriptSource, subst, 1)
      : plainSrc;
    // A reviewed file is exempt with all that stands in it.
    const asWritten = (text: string): string =>
      (next.lang === 'sh' && !next.beside && !isReviewed ? noteWritten({ text, from: next }) : text);
    const plainText = asWritten(plainSrc);
    const expandedText = expandedSrc === plainSrc ? plainText : asWritten(expandedSrc);
    const shellScan = (reading: CommentReading | undefined): string => expandedSrc === plainSrc
      ? commandScanText(plainText, reading)
      : `${commandScanText(plainText, reading)}\n${commandScanText(expandedText, reading)}`;
    const blanked = shell.startedAt !== undefined && next.text === undefined && isPythonOnly(shell, next.path);
    const code = next.lang !== 'sh' ? blankInterpreterComments(plainSrc, next.lang) : '';
    const reviewedScan = next.lang === 'sh' ? shellScan(comments)
      : blanked ? code : blankPythonDocstrings(code, next.lang, src);
    const otherScan = inAddedPhase && comments && next.lang === 'sh'
      ? shellScan({ ...comments, mode: comments.mode === 'line' ? 'quoted' : 'line' }) : reviewedScan;
    if (isReviewed) {
      // #522 (GPT-6 round-6) residual, NAMED rather than closed: a reviewed
      // entry skips this file's body — catastrophic scan included — before
      // anything below runs. That is #189's design (review relieves the
      // FILE, never the invoking command line), and since #522 item A the set
      // of entries that can reach here is bounded by the root-owned lock's
      // ceiling rather than by the same-UID config alone.
      if (next.lang === 'sh' || hasShellOutSink(reviewedScan, next.lang, true)) follow(reviewedScan, next);
      if (otherScan !== reviewedScan) follow(otherScan, next);
      return;
    }

    if (next.text === undefined) total += src.length;
    const [scan, other] = otherTurn ? [otherScan, reviewedScan] : [reviewedScan, otherScan];
    foldScan(scan, next);
    if (inAddedPhase) inTurn.push({ other, of: next, unlike: other !== scan });
  };

  /** Put one scan text of a script on the fold, and follow what it invokes. */
  const foldScan = (scan: string, next: QueuedScript): void => {
    // The text of a here-document stands in a text of the call, not in a file of
    // its own: as a program it is judged like that of `python3 -c`.
    const folded = next.file === undefined;
    const hasSink = hasShellOutSink(scan, next.lang, folded) || next.handedOn === true || (!folded && fileWriteIsSink(scan));
    if (parts.length > 0) cursor += 1;                  // the '\n' join separator
    regions.push({
      start: cursor,
      end: cursor + scan.length,
      lang: next.lang,
      hasSink,
      folded,
      // #184: path + chain so a match inside this region names its origin.
      sourcePath: next.file ?? next.path,
      chain: next.chain.join(' → '),
    });
    cursor += scan.length;
    parts.push(scan);
    // A quote that is still open at the end of a here-document ends there.
    if (next.text !== undefined && ["'", '"'].some(q => scan.split(q).length % 2 === 0)) apart.add(parts.length);

    // A non-shell script's own text is not a shell command line, so a SINK-FREE
    // interpreter region names nothing to follow: it cannot start a process
    // (#165/#190). One that can shell out does — #661: `os.system('/tmp/p.sh')`
    // inline folded the payload and blocked, the same line in `run.py` left it
    // unread, so moving code into a file turned a deny into an allow. The
    // discovery is the same `detectScriptInvocations` the inline planes use
    // on an unmasked sink-bearing program, so the three planes agree. Comments
    // are already blanked from `scan`, so a path mentioned in a docstring is
    // not followed.
    if ((next.lang === 'sh' || hasSink) && !next.beside) follow(scan, next);
  };

  const snapshot = (isOpaque: boolean): ScriptFold => ({
    content: parts.join('\n'), opaque: isOpaque,
    regions: [...regions], reviewed: [...reviewed], unreadSensitive: [...unreadSensitive],
  });

  /** The scripts folded after `from`, in groups. What is on record without
   *  any text (the unread mark, reviewed and sensitive paths) goes with the
   *  first group only. */
  const groupsAfter = (
    from: { parts: number; reviewed: number; unreadSensitive: number },
    surfaceLength: number,
  ): ScriptFold[] => {
    const room = surfaceLength > SPAN_CLASSIFY_CAP / 2
      ? Infinity
      : SPAN_CLASSIFY_CAP - surfaceLength - 1;          // the '\n' before the folded text
    const cuts: Array<{ from: number; to: number }> = [];
    let size = 0;
    for (let i = from.parts; i < parts.length; i++) {
      const cur = cuts.at(-1);
      const grown = size + 1 + parts[i]!.length;
      if (cur && cur.to - cur.from < MAX_DETECTED_SCRIPTS && grown <= room && !apart.has(i)) {
        cur.to = i + 1;
        size = grown;
      } else {
        cuts.push({ from: i, to: i + 1 });
        size = parts[i]!.length;
      }
    }
    if (cuts.length === 0) cuts.push({ from: parts.length, to: parts.length });
    return cuts.map((c, i) => {
      const base = regions[c.from]?.start ?? 0;
      return {
        content: parts.slice(c.from, c.to).join('\n'),
        opaque: i === 0 && unread,
        regions: regions.slice(c.from, c.to).map(g => ({ ...g, start: g.start - base, end: g.end - base })),
        reviewed: i === 0 ? reviewed.slice(from.reviewed) : [],
        unreadSensitive: i === 0 ? unreadSensitive.slice(from.unreadSensitive) : [],
      };
    });
  };

  while (queue.length > 0) {
    const next = queue.shift();
    if (!next) break;
    if (visited.has(next.path)) { deferred.push(next); continue; }   // cycle guard
    visited.add(next.path);
    if (visited.size > MAX_SCRIPTS_PER_CALL) {
      opaque = true;                                    // the further part may still read these
      deferred.push(next, ...queue);
      break;
    }
    foldOne(next);
  }
  const first = snapshot(opaque);
  const leftBehind = deferred.some(d => !done.has(scriptKey(d.path, d.lang)));
  const nothingFurther = !leftBehind && unread === opaque;
  const further = {
    readFurther: (surfaceLength: number, listed: readonly QueuedScript[] = deferred): ScriptFold[] => {
      const before = { parts: parts.length, reviewed: reviewed.length, unreadSensitive: unreadSensitive.length };
      // One list per script depth, shallowest first, so a file reached by
      // several routes is read where the most of its children can follow.
      // `depthOf` bounds the lists and the reads together: a script it has no
      // room for is recorded, not queued.
      const waiting: QueuedScript[][] = Array.from({ length: MAX_SCRIPT_DEPTH + 1 }, () => []);
      const depthOf = new Map<string, number>([...done].map(k => [k, 0]));
      enqueue = (n) => {
        const key = scriptKey(n.path, n.lang);
        const at = depthOf.get(key);
        if (at !== undefined && at <= n.depth) return;
        if (at === undefined && depthOf.size >= FURTHER_SCAN.files) {
          leftUnread();
          if (n.text !== undefined) shell.left = -1;       // the call asks
          return;
        }
        depthOf.set(key, n.depth);
        waiting[n.depth]!.push(n);
      };
      deferFurther = enqueue;
      for (const n of listed) enqueue(n);
      const readWaiting = (): void => {
        for (const level of waiting) {
          for (const n of level) {
            if (done.has(scriptKey(n.path, n.lang))) continue;
            // Folding takes time even when the text was read for another surface.
            if (reads && readTimeIsUp(reads)) leftUnread();
            else foldOne(n);
          }
        }
      };
      readWaiting();
      while (inTurn.some(t => t.unlike)) {
        const last = inTurn;
        inTurn = [];
        otherTurn = !otherTurn;
        apart.add(parts.length);
        for (const { other, of } of last) {
          if (reads && readTimeIsUp(reads)) leftUnread();
          else foldScan(other, of);
        }
        readWaiting();
      }
      inTurn = [];
      otherTurn = false;
      return groupsAfter(before, surfaceLength);
    },
  };
  /** The here-documents of a text that a shell may run, each a script as deep as
   *  the text it stands in, and one script with the substitutions in those that
   *  are data. `rest` is the text without either kind. */
  const names = new Map<string, string>();
  const byFile = new FilesByPath<{ body: string; from: string }>(steps => takeSteps(shell, steps));
  /** The scripts read so far, taken from `readScripts` when a text writes files. */
  const ran = new FilesByPath<DetectedScript>(steps => takeSteps(shell, steps));
  let ranNoted = 0;
  let writesFiles = false;                               // one of the texts so far does
  /** The texts, each by the path of the script it is, that run a script; none
   *  when a shell only checks it. */
  const runBy = new Map<string, Set<string>>();
  /** Whether another text than `from` runs the script `path`. `readTrail` has the
   *  answer for the text itself. */
  const isRunElsewhere = (path: string, from: string): boolean => {
    const by = runBy.get(path);
    return !by || by.size > (by.has(from) ? 1 : 0);
  };
  const documentScript = (
    text: string, depth: number, chain: readonly string[],
    how: Partial<Pick<QueuedScript, 'live' | 'byLine' | 'lang' | 'file' | 'handedOn'>> = {},
  ): QueuedScript => {
    takeSteps(shell, text.length >> 2);
    const key = JSON.stringify([how.byLine === true, how.handedOn === true, how.lang, how.file, how.live, text]);
    if (!names.has(key)) names.set(key, `here-document ${names.size + 1}`);
    const path = names.get(key)!;
    return { path, lang: 'sh', depth, chain: [...chain, path], text, ...how };
  };
  /** A document as the program that `run` starts from its file. */
  const programScript = (text: string, run: DetectedScript, depth: number, chain: readonly string[], handedOn = false): QueuedScript =>
    documentScript(text, depth, chain, { lang: run.lang, file: run.path, handedOn });
  const documentsOf = ({ text, from }: WrittenText): { found: QueuedScript[]; rest: string } => {
    const key = `${from?.path ?? ''}\0${text}`;
    if (!text.includes('<<') || shell.documentsOf.has(key)) return { found: [], rest: text };
    shell.documentsOf.add(key);
    const depth = from?.depth ?? 0;
    const chain = from?.chain ?? [];
    const origin = from?.path ?? '';
    const { documents, programs, scripts, filesNamed } = documentsIn(text, shell, typed.has(text), text === from?.text ? from.live : undefined);
    for (const [path, runs] of scripts) {
      if (!runBy.has(path)) runBy.set(path, new Set());
      if (runs) runBy.get(path)!.add(origin);
    }
    const writes = documents.some(d => d.files.length > 0);
    writesFiles ||= writes;
    // What the text itself runs with a program of another language.
    const own = writesFiles
      ? shellOnlyScripts(text, { found: [], cutShort: false }, shell).found.filter(r => r.lang !== 'sh') : [];
    for (const { path } of own) runBy.set(path, (runBy.get(path) ?? new Set()).add(origin));
    for (; writes && ranNoted < readScripts.length; ranNoted++) {
      const script = readScripts[ranNoted]!;
      if (takeSteps(shell, 1 + (script.path.length >> 2))) ran.add(script, scriptFile(script.path));
    }
    /** The scripts of another text that can be `file`. */
    const ranAs = (file: FilePath): DetectedScript[] => (ran.find(file) ?? []).filter(({ path }) => isRunElsewhere(path, origin));
    const found: QueuedScript[] = [];
    const runs: HereDocument[] = [];
    const data = new Set<HereDocument>();
    const live: string[] = [];                             // what the shell runs in those
    const apart = new Map<HereDocument, HereDocument[]>();
    for (const { document, mayRun } of documents) {
      if (!mayRun || !document.within) continue;
      if (!apart.has(document.within)) apart.set(document.within, []);
      apart.get(document.within)!.push(document);
    }
    for (const { document, mayRun, byLine, otherLanguage, files } of documents) {
      if (shell.left < 0) break;                           // the call asks
      const body = document.literal ? document.text : asExpanded(document.text);
      for (const file of body.trim() ? files : []) {
        if (!byFile.add({ body, from: origin }, file)) break;
        for (const run of ranAs(file)) if (run.lang !== 'sh') found.push(programScript(body, run, depth, chain));
      }
      const lines = byLine || from?.byLine === true;
      if (mayRun && !lines) {
        runs.push(document);
        const read = expandedDocument(document, apart.get(document) ?? []);
        if (body.trim()) found.push(document.literal ? documentScript(body, depth, chain) : documentScript(read.text, depth, chain, { live: read.live }));
        // What a program prints stands in its strings.
        if (otherLanguage) found.push(documentScript(body.replace(/\\n|['"`]+/g, '\n'), depth, chain));
      } else if (lines || files.some(f => ranAs(f).some(s => s.lang === 'sh'))) {
        runs.push(document);
        if (body.trim()) found.push(documentScript(body, depth, chain, lines ? { byLine: true } : {}));
      } else {
        data.add(document);
        if (document.live.length === 0 || (document.within && data.has(document.within))) continue;
        // Its reader has what these print, as a value; the shell runs the commands in them.
        runs.push(document);
        for (const { start, end } of document.live) live.push(`: ${document.text.slice(start, end)}`);
      }
    }
    if (live.length > 0) found.push(documentScript(live.join('\n'), depth, chain));
    const handsOn = own.length > 0 ? wordsHandedOn(text, shell) : new Set<string>();
    for (const run of own) {
      // In one text the folders are known.
      const here = filesNamed(run.path);
      const files = new Set(here.flatMap(file => byFile.find(file) ?? []).filter(w => w.from === origin));
      for (const w of byFile.find(scriptFile(run.path)) ?? []) if (w.from !== origin || here.length === 0) files.add(w);
      for (const { body } of files) found.push(programScript(body, run, depth, chain, handsOn.has(run.path)));
    }
    for (const program of programs) found.push(...documentsOf({ text: program, ...(from ? { from } : {}) }).found);
    return { found, rest: withoutDocuments(text, runs) };
  };

  /** The scripts that only the shell reading names in a text. */
  const named = ({ text, known, from }: ShellText): QueuedScript[] => {
    const scan = shellOnlyScripts(text, known, shell);
    const tooDeep = from !== undefined && from.depth >= MAX_SCRIPT_DEPTH;
    if (scan.cutShort || (tooDeep && scan.found.length > 0)) leftUnread(false);
    return tooDeep ? [] : scan.found.map(n =>
      ({ path: n.path, lang: n.lang, depth: (from?.depth ?? 0) + 1, chain: [...(from?.chain ?? []), n.path] }));
  };

  return {
    first,
    ...(nothingFurther ? {} : further),
    mayHoldDocuments: () => holdsDocumentOperator([...typed, ...written.map(t => t.text)]),
    readDocuments: (surfaceLength) => {
      const alreadyUnread = unread;
      unread = false;
      inAddedPhase = true;
      shell.documentsApart = true;
      readAsShell = (t) => { for (const n of named(t)) enqueue(n); };
      noteWritten = (t) => {
        const { found, rest } = documentsOf(t);
        for (const n of found) enqueue(n);
        return rest;
      };
      // A script can be a file that one of the documents is written to.
      onScript = ({ path, lang, depth, chain }) => {
        for (const { body, from } of byFile.find(scriptFile(path)) ?? []) {
          if (!isRunElsewhere(path, from)) continue;
          enqueue(lang === 'sh' ? documentScript(body, depth, chain) : programScript(body, { path, lang }, depth, chain));
        }
      };
      // These texts have been judged, documents and all: here each is what its
      // documents are judged beside.
      const roots = [...[...typed].map((text): WrittenText => ({ text })), ...written].flatMap((t): QueuedScript[] => {
        const { found, rest } = documentsOf(t);
        if (found.length === 0) return [];
        if (t.from) return [{ ...t.from, path: `${t.from.path} (beside its here-documents)`, text: rest, beside: true }, ...found];
        if (comments) (comments.without ??= new Map()).set(t.text, rest);
        return found;
      });
      if (roots.length === 0) return [];
      const groups = further.readFurther(surfaceLength, roots);
      return groups.some(g => holdsScripts(g) || (g.opaque && !alreadyUnread)) ? groups : [];
    },
    // Asked for even when no text is waiting yet: the further part may add one.
    readShellOnly: nothingFurther && shellTexts.length === 0 ? undefined : (surfaceLength) => {
      // From here on the marks are this part's own: an earlier one is on record
      // with the scripts it belongs to.
      const alreadyUnread = unread;
      unread = false;
      inAddedPhase = true;
      const roots = shellTexts.flatMap(named);
      if (roots.length === 0 && !unread) return [];
      readAsShell = (t) => { for (const n of named(t)) enqueue(n); };
      const groups = further.readFurther(surfaceLength, roots);
      const adds = groups.some(g => holdsScripts(g) || g.reviewed.length > 0 || (g.opaque && !alreadyUnread));
      return adds ? groups : [];
    },
  };
}

/**
 * The fold one evaluation judges: the first part while the first verdict is
 * derived, then one further group per evaluation. A fold with nothing further,
 * or with no group left, contributes no scripts. The further evaluations reuse
 * the first one's fold, and the substitution state it left, so nothing is read
 * or expanded twice.
 */
function foldForEvaluation(
  execCommand: string,
  written: string,
  surfaceLength: number,
  options: CoreOptions | undefined,
  subst: SubstitutionState,
): ScriptFold {
  const reads = options?.scriptReads;
  const key = `${surfaceLength}\0${subst.total}\0${subst.opaque}\0${subst.expanded.join('\0')}\0\0${execCommand}`;
  let entry = !reads?.further ? undefined
    : options?.comments?.without?.has(written) ? [...reads.folds.values()].find(f => f.typed.has(written)) : reads.folds.get(key);
  if (!entry) {
    // Two surfaces can differ in a here-document alone, and then share this key.
    const typed = new Set(reads?.folds.get(key)?.typed);
    entry = {
      ...foldScriptSources(execCommand, options?.resolveScriptSource, options?.isReviewedScript, subst, reads, typed),
      subst, surfaceLength, at: -1, round: 0, typed,
    };
    reads?.folds.set(key, entry);
  }
  entry.typed.add(written);
  if (!reads?.further) return entry.first;
  if (entry.readFurther && entry.round !== reads.round) {
    // Read already for every fold the first evaluation reached. For one it did
    // not, the reading itself may have used up the time.
    const groups = readGroups(entry, reads);
    const next = groups[entry.at + 1];
    if (next && holdsScripts(next)) stopWhenOutOfTime(reads, surfaceLength + next.content.length);
    entry.round = reads.round;
    if (entry.at < groups.length) entry.at++;
    const group = groups[entry.at];
    if (group) {
      reads.progressed = true;
      __furtherJudgingForTest.judged?.(group.regions.map(g => g.sourcePath ?? ''), { surface: execCommand, index: entry.at, of: groups.length });
    }
  }
  if (entry.subst !== subst) Object.assign(subst, entry.subst);
  return entry.groups?.[entry.at] ?? EMPTY_FOLD;
}

// ── Command-substitution expansion (#517) ────────────────────────────────────
//
// `$(cat FILE)`, `$(< FILE)` and `` `cat FILE` `` splice a file's bytes into the
// command line before anything runs. Every rule in this file scans the command
// STRING, so the engine saw `cat prompt.md` — a read — where the shell would
// see the file's text. The live finding (#517): a launcher handed a quoted
// prompt that merely mentioned catastrophic commands was denied on several
// categories; the identical text launched as `"$(cat prompt.md)"` was allowed.
// Same bytes, same destination, opposite decisions — and the same hole turned
// the script-file fold (#4) into a one-line bypass: `bash payload.sh` was
// folded and blocked, `bash -c "$(cat payload.sh)"` ran unscanned, with no
// opaque signal to say so.
//
// The repair is the shell's own semantics: expand the substitution IN PLACE,
// so the scan surface is the command the shell will actually run, and every
// existing rule — quoted-data classification, inline-program regions, pure
// prints, comment/heredoc stripping, the disposers — judges the substituted
// spelling exactly as it judges the literal one. Consistency by construction,
// not by a second rule set. What this deliberately does NOT do is decide
// whether the expanded text is data or code: that is the literal form's
// question and it stays there (#517's "quoted data argument to a known
// launcher" ask is a separate change; whichever way it goes, both spellings
// follow it together).
//
// The expanded text is a SECOND surface, never a replacement (review r1 of
// #548, P1). The typed command is scanned first, exactly as it was before this
// change — its own `cat ~/.ssh/id_rsa` read, its `sudo` wrapper, and every
// statement after the substitution — and the expanded command is scanned as a
// second pass only when something was actually spliced. The two verdicts are
// merged MONOTONE (`mergeSurfaceVerdicts`): the answer is never weaker than
// either surface alone, so no verdict the typed spelling used to get can be
// lost to the expansion. In-place replacement alone was not conservative: the
// spliced bytes were re-read as shell SYNTAX by the comment and heredoc
// strippers, and a file holding `<<'EOF'` or a line starting with `#` erased
// the independently executed tail of the typed command from the surface (the
// shell never re-parses substitution output, so that tail still ran).
//
// Only a substitution whose WHOLE effect is to read files is expanded: one
// plain statement, `cat` with file operands (flags skipped, behind env
// assignments / wrappers) or the `< FILE` builtin form. Anything else —
// `$(cat f | wc -l)`, `$(date)`, `$(curl …)`, `$(cat -)` — keeps today's
// treatment: the body is scanned as an executed command. Single-quoted text is
// literal in the shell and is never a substitution; `$((…))` is arithmetic.
//
// Reads go through the caller-supplied `resolveScriptSource` — same purity
// contract, same rails, same byte caps as the script fold. A file that cannot
// be read (no resolver, missing, binary, over the cap, a path behind a
// variable, a nested read past the depth bound) is RECORDED as
// `opaque-command-substitution` at the lowest surfaced tier, exactly as an
// unreadable script is, rather than silently unscanned. A file that IS read is
// named on the verdict (`expandedSubstitutions`), so a denial whose matched
// token came from a file is tellable from the record.
//
// Spliced text is DATA, and is escaped so that it stays data on the scan
// surface (`escapeSpliced`): the shell never re-parses substitution output,
// so nothing in a file can close the operator's quote, open a substitution,
// start a heredoc, comment out the rest of the line or separate a statement.
// The escape set is the union of what the shell itself treats as active in
// that quoting context and what this file's own strippers read without
// tracking quotes (`#`, `<<`). Newlines are kept: they are word separators in
// the shell and statement separators to the scanner, which is the more-
// scanning direction. A spliced file is itself walked for further file reads,
// bounded by the fold depth and a visited set, before it is escaped.

/** Nothing to expand without `$(` or a backtick. */
const SUBSTITUTION_HINT_RE = /\$\(|`/;

/** Shared bounds and record for one tool call's expansions. */
interface SubstitutionState {
  /** Paths whose contents were spliced in, as written in the command. */
  expanded: string[];
  /** A file-reading substitution was recognised but could not be expanded. */
  opaque: boolean;
  /** Bytes spliced so far — bounded by the script fold's total cap. */
  total: number;
  /** Files already spliced on the current path — a file that reads itself terminates. */
  visited: Set<string>;
  /** `ShellReading.asShell`: every file that is asked for here goes there. */
  asShell: Set<string>;
  /** How the evaluation this state belongs to reads `#` in the scripts it folds. */
  comments?: CommentReading;
}

function newSubstitutionState(asShell: Set<string> = new Set()): SubstitutionState {
  return { expanded: [], opaque: false, total: 0, visited: new Set(), asShell };
}

/**
 * The file operands of a substitution body whose WHOLE effect is to read
 * files, or `null` for anything else. `cat [flags] FILE…` behind env
 * assignments / exec wrappers, or the `< FILE` builtin form. A pipe, a
 * separator, a nested substitution, a redirect, a second command, `cat -`
 * (stdin) or `cat` with no operand all answer `null`.
 */
function fileReadSubstitutionTargets(body: string): string[] | null {
  let s = body.trim();
  if (!s) return null;
  const viaRedirect = s.startsWith('<');
  if (viaRedirect) s = s.slice(1).trim();
  // One plain statement: nothing the shell would run or route besides the read.
  if (/[|;&`\n\r<>()]|\$\(/.test(s)) return null;
  const tokens = tokeniseStatement(s);
  if (tokens.length === 0) return null;
  if (viaRedirect) return tokens.length === 1 ? tokens : null;
  const i = commandWordIndex(tokens);
  if (i >= tokens.length || commandBaseName(tokens[i]) !== 'cat') return null;
  const files: string[] = [];
  let endOfFlags = false;
  for (let j = i + 1; j < tokens.length; j++) {
    const t = tokens[j];
    if (t === '-') return null;                                    // stdin, not a file
    if (!endOfFlags && t === '--') { endOfFlags = true; continue; }
    if (!endOfFlags && t.startsWith('-')) continue;                // a cat flag
    files.push(t);
  }
  return files.length > 0 ? files : null;
}

/**
 * Escape spliced text so it is read as DATA in the quoting context it lands in
 * — see the section note.
 *
 * Inside double quotes the shell's four active characters (`\` `"` `$` `` ` ``)
 * are made literal; unquoted, every operator the shell would otherwise parse
 * is too (`'` `;` `&` `|` `<` `>` `(` `)`). In BOTH contexts `#` and `<` are
 * escaped as well: spliced text is data, so it starts no comment and no heredoc
 * on the surface, also for the readers that do not track quotes (the `line`
 * comment reading and `stripQuotedHeredocs`). An escaped byte is still on the
 * surface for every rule that reads text (review r1 of #548).
 */
function escapeSpliced(content: string, inDoubleQuotes: boolean): string {
  return inDoubleQuotes
    ? content.replace(/[\\"$`#<]/g, '\\$&')
    : content.replace(/[\\"'$`#<>|&;()]/g, '\\$&');
}

/**
 * Read one substituted file under the fold's caps. `null` means "could not
 * be expanded" and has already set `state.opaque`; the caller keeps the raw
 * `$(…)` text so the body is still scanned as a command, exactly as before.
 */
function readSubstitutedFile(
  path: string,
  resolveScriptSource: ((scriptPath: string) => string | null) | undefined,
  state: SubstitutionState,
): string | null {
  if (typeof resolveScriptSource !== 'function') { state.opaque = true; return null; }
  // #702: `$(cat ~/.ssh/id_rsa)` splices the KEY into the command line; the
  // guard must not do the same into its own scan surface. Opaque, unread —
  // the raw `$(cat …)` text stays and names the path, so the access is gated.
  if (isSensitiveFoldPath(path)) { state.opaque = true; return null; }
  state.asShell.add(path);
  let src: string | null = null;
  try {
    src = resolveScriptSource(path);
  } catch {
    src = null;                                       // a resolver must never break the call
  }
  if (typeof src !== 'string') { state.opaque = true; return null; }          // missing / unreadable
  if (src.includes('\0')) { state.opaque = true; return null; }                // binary
  if (src.length > MAX_SCRIPT_BYTES || state.total + src.length > MAX_FOLDED_BYTES) {
    state.opaque = true;                              // over the cap — never truncate past a signal
    return null;
  }
  if (!state.expanded.includes(path)) {
    // Same per-call file bound as the script fold (zeroth law: bounded work).
    if (state.expanded.length >= MAX_SCRIPTS_PER_CALL) { state.opaque = true; return null; }
    state.expanded.push(path);
  }
  state.total += src.length;
  return src;
}

/**
 * Expand every file-reading command substitution in `text` in place. Pure
 * apart from the injected resolver; linear in the text; never throws.
 * `depth` counts how many splices deep this text already is.
 */
function expandFileSubstitutions(
  text: string,
  resolveScriptSource: ((scriptPath: string) => string | null) | undefined,
  state: SubstitutionState,
  depth = 0,
): string {
  if (!text || !SUBSTITUTION_HINT_RE.test(text)) return text;
  let out = '';
  let quote: string | null = null;
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '\\' && quote !== "'" && i + 1 < text.length) { out += c + text[i + 1]; i += 2; continue; }
    if (quote === "'") { if (c === "'") quote = null; out += c; i++; continue; }
    if (quote === '"') {
      if (c === '"') { quote = null; out += c; i++; continue; }
    } else if (c === "'" || c === '"') {
      quote = c; out += c; i++; continue;
    }

    // Locate a substitution: `$(…)` (not `$((…))`) or `…` — in unquoted and
    // double-quoted text, the same two shapes `collectExecutableBodies` walks.
    let body: string | null = null;
    let end = i;                                      // index just past the substitution
    if (c === '$' && text[i + 1] === '(' && text[i + 2] !== '(') {
      const taken = takeParenBody(text, i + 2, i + 2);
      body = taken.body;
      end = Math.min(taken.end + 1, text.length);
    } else if (c === '`') {
      let j = i + 1;
      while (j < text.length && text[j] !== '`') {
        if (text[j] === '\\' && j + 1 < text.length) { j += 2; continue; }
        j++;
      }
      body = text.slice(i + 1, j);
      end = Math.min(j + 1, text.length);
    }
    if (body === null) { out += c; i++; continue; }

    const raw = text.slice(i, end);
    const targets = fileReadSubstitutionTargets(body);
    if (targets === null) { out += raw; i = end; continue; }         // not a plain file read — scanned as before

    // Past the depth bound the read is not followed. Say so: the text that
    // would have been spliced is unscanned.
    if (depth >= MAX_SCRIPT_DEPTH) { state.opaque = true; out += raw; i = end; continue; }

    let spliced = '';
    let complete = true;
    for (const path of targets) {
      // A file that reads itself: its text is already on the surface once, so
      // the cycle ends here without a second copy and without an opaque mark.
      if (state.visited.has(path)) continue;
      const src = readSubstitutedFile(path, resolveScriptSource, state);
      if (src === null) { complete = false; break; }
      state.visited.add(path);
      spliced += expandFileSubstitutions(deobfuscateIfs(src), resolveScriptSource, state, depth + 1);
      state.visited.delete(path);
    }
    if (!complete) { out += raw; i = end; continue; }                 // opaque already recorded; body scanned as before
    out += escapeSpliced(spliced, quote === '"');
    i = end;
  }
  return out;
}

// ── Interpreter heredocs (issue #89) ─────────────────────────────────────────
//
// `stripQuotedHeredocs` neutralises a heredoc body that nothing executes. A body
// an INTERPRETER consumes is deliberately kept — it is code — but it is that
// interpreter's code, not shell. `python3 - <<'PY' … PY` is a Python program:
// its `PATTERNS = {'recursive-force-delete': r'rm -rf'}` is a dict of strings and
// its `at = tok['access_token']` is an assignment. Locate those bodies so the
// span classifier can treat them as the interpreter source they are.
/**
 * Writing a FILE is a sink too, once the body's language is being trusted (#217).
 *
 * `SHELL_OUT_SINK` knows process sinks. A written-then-executed body that only
 * writes a file looks inert to it, so its literals get masked as data — but
 *
 *     cat > gen.mjs <<'EOF'
 *     writeFileSync('/tmp/g.sh', 'rm -rf /');
 *     EOF
 *     node gen.mjs && bash /tmp/g.sh
 *
 * is the write-then-execute threat (#160) one level deeper: the literal IS the
 * command, it just travels via a file. Caught by the must-not-break fixture
 * while building the #217 fix, which had made this exact case allow.
 *
 * Deliberately broad and used ONLY on this path. A false "has sink" costs
 * nothing but the pre-#217 behaviour — the body stays scanned as shell, which
 * is what it did before — whereas a miss re-opens #160.
 */
const FILE_WRITE_SINK =
  /\bwriteFile(?:Sync)?\b|\bappendFile(?:Sync)?\b|\bcreateWriteStream\b|\bfs\.write|\bwriteSync\b|\bopenSync\s*\(|\bopen\s*\([^)]*['"](?:[wax]\+?|r\+)['"]|\bwrite_text\b|\bwrite_bytes\b|\bos\.(?:write|open)\b|\bshutil\.(?:copy|move)\w*|\bfile_put_contents\b|\bIO\.write\b|\bFile\.write\b|\bFile\.open\s*\([^)]*['"][wax]/;

/**
 * The executed file's OUTPUT escaping into the shell — a pipe, or a redirect
 * into anything but a discard.
 *
 * The sink test above is BODY-local, and that is only half the threat. What
 * matters is where the process's output GOES:
 *
 *     cat > g.mjs <<'EOF'
 *     console.log("<destructive command>");
 *     EOF
 *     node g.mjs | bash
 *
 * has no sink token in the body at all — the pipe IS the sink, and it lives in
 * the surrounding shell. Same for `>> ~/.zshrc`, `| tee -a`, and
 * `> gen.sh && bash gen.sh`. Each is the #160 write-then-execute threat with
 * the literal travelling by stdout instead of by file, and each was a
 * catastrophic block before #217 relaxed this path.
 *
 * A discard (`> /dev/null`, `2>/dev/null`) or a genuine fd-to-fd redirect
 * (`2>&1`) is exempt: it discards or re-points diagnostics rather than
 * carrying the output anywhere, and `node probe.mjs 2>/dev/null` is exactly
 * the shape #217 exists to keep relieved. An fd NUMBER prefix alone (`1>`,
 * `2>`) is not exempt — `1>/tmp/x.sh` and `2>/tmp/x.sh` write to a real file
 * exactly like a bare `>`, just with the fd spelled out.
 */
/**
 * Write targets that cannot become executable content. Everything else is
 * assumed to be able to — including a path we cannot see.
 *
 * A file write is only a sink when what it writes can later RUN. Gating on
 * "does something else in this command run a script" was wrong twice over: it
 * missed a body appending to `~/.zshrc` (executed at the next login, outside
 * this command entirely), and it fired on a probe writing `/tmp/report.json`
 * because `detectScriptInvocations` had parsed the report path out of the body
 * text as a spurious invocation.
 *
 * Default-armed, relaxed only on proof: the write is inert only when EVERY
 * path-shaped literal in the body carries a data extension.
 */
const INERT_WRITE_TARGET =
  /\.(?:json|jsonl|ndjson|txt|md|csv|tsv|log|ya?ml|xml|html?|png|jpe?g|svg|lock)$/i;

/** Write-sink function names. Arguments are extracted by a tiny balanced
 * scanner below, not by `[^)]*`: nested helper calls such as
 * `writeFileSync(resolve('/tmp/report.json'), '/tmp/stage2')` must not truncate
 * the call at `resolve(...)` and accidentally let a later non-inert argument
 * disappear.
 */
const WRITE_CALL_NAME_RE =
  /\b(writeFile(?:Sync)?|appendFile(?:Sync)?|createWriteStream|fs\.write\w*|writeSync|openSync|open|write_text|write_bytes|os\.(?:write|open)|shutil\.(?:copy|move)\w*|file_put_contents|IO\.write|File\.write|File\.open)\s*\(/g;

type WriteCall = { name: string; args: string | null };

function writeCalls(body: string): WriteCall[] {
  const out: WriteCall[] = [];
  WRITE_CALL_NAME_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = WRITE_CALL_NAME_RE.exec(body)) !== null) {
    const start = WRITE_CALL_NAME_RE.lastIndex;
    let depth = 1;
    let quote: '"' | "'" | '`' | null = null;
    let escaped = false;
    let i = start;
    for (; i < body.length; i++) {
      const ch = body[i];
      if (quote) {
        if (escaped) { escaped = false; continue; }
        if (ch === '\\') { escaped = true; continue; }
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
      if (ch === '(') { depth++; continue; }
      if (ch === ')') {
        depth--;
        if (depth === 0) break;
      }
    }
    if (depth === 0) {
      out.push({ name: m[1], args: body.slice(start, i) });
      WRITE_CALL_NAME_RE.lastIndex = i + 1;
    } else {
      // Malformed/unbalanced write call: do not try to prove it inert.
      out.push({ name: m[1], args: null });
      WRITE_CALL_NAME_RE.lastIndex = start;
    }
  }
  return out;
}

function splitTopLevelArgs(args: string): string[] {
  const out: string[] = [];
  let start = 0;
  let depth = 0;
  let quote: '"' | "'" | '`' | null = null;
  let escaped = false;
  for (let i = 0; i < args.length; i++) {
    const ch = args[i];
    if (quote) {
      if (escaped) { escaped = false; continue; }
      if (ch === '\\') { escaped = true; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
    if (ch === '(' || ch === '[' || ch === '{') { depth++; continue; }
    if (ch === ')' || ch === ']' || ch === '}') { depth = Math.max(0, depth - 1); continue; }
    if (ch === ',' && depth === 0) {
      out.push(args.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(args.slice(start).trim());
  return out;
}

function targetArgIndexes(name: string): number[] {
  if (/^(?:shutil\.(?:copy|move)\w*)$/.test(name)) return [0, 1];
  if (/^(?:writeSync|fs\.write\w*|os\.write)$/.test(name)) return [];
  return [0];
}

function targetExprIsProvablyInert(expr: string): boolean {
  const trimmed = expr.trim();
  const m = /^(['"])([^'"\n]*)\1$/.exec(trimmed);
  if (!m) return false;
  return INERT_WRITE_TARGET.test(m[2]);
}

function fileWriteIsSink(body: string): boolean {
  if (!FILE_WRITE_SINK.test(body)) return false;
  const calls = writeCalls(body);
  // Sink vocabulary matched, but no call shape this extraction can see
  // inside — a path built at runtime, most likely. Assume it can execute.
  if (calls.length === 0) return true;
  // Per call, and only on target-bearing argument positions: a data string or
  // encoding (`'utf8'`) is not a filename and must not turn a JSON/log write
  // back into a shell sink. Unproven/dynamic targets still fail closed.
  return calls.some(call => {
    if (call.args === null) return true;
    const args = splitTopLevelArgs(call.args);
    const targets = targetArgIndexes(call.name).map(i => args[i]).filter((v): v is string => v !== undefined);
    if (targets.length === 0) return true;
    return targets.some(t => !targetExprIsProvablyInert(t));
  });
}

function outputEscapesToShell(text: string, outFile: string): boolean {
  const esc = outFile.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // After the file name, on the same statement: a single `|` (not `||`), or a
  // `>`/`>>` — with or without a leading fd number — whose target is not a
  // discard (`/dev/null`) or a fd-to-fd redirect (`&1`, `&2`, …). The fd
  // number itself confers no exemption: `1>/tmp/x.sh` and `2>/tmp/x.sh` write
  // to a real file exactly like a bare `>` does.
  const re = new RegExp(`${esc}[^\\n;&]*?(?:\\|(?!\\|)|>>?\\s*(?!(?:/dev/null|&\\d)))`);
  return re.test(text);
}

const ANY_HEREDOC_RE = /<<-?\s*(['"]?)([A-Za-z_]\w*)\1[^\n]*\n([\s\S]*?)(?:\n[ \t]*\2\b|$)/g;
const HEREDOC_INTERP_TOKEN = /\b(bash|sh|zsh|ksh|dash|python[\d.]*|node|nodejs|ruby|perl|php)\b(?![\w/-])/gi;

/** One heredoc in a command, classified by what consumes its body. */
interface HeredocBody {
  /** Byte range of the body within the command text. */
  start: number;
  end: number;
  body: string;
  /**
   * Language of the interpreter on the intro line that READS the body —
   * `null` when no interpreter is named there (the body is data, or lands in
   * a file something else runs). The LAST interpreter token wins, so
   * `python3 - <<'PY' | bash` is `sh`: the body's output is shell. Chooses the
   * SCAN language of a region only — it never decides a mask (#686/#713:
   * masking is decided by `wholeCommandHeredocProgram` on the whole command).
   */
  lang: ScriptLang | null;
  /** The file the intro line redirects/tees the body or its output to, if any. */
  outFile: string | null;
}

/**
 * #686 — the ONE whole-command shape that earns the #661 relief.
 *
 * Three review rounds showed that no intro-line or skeleton heuristic can
 * bound a shell statement: a multiline substitution, a loop or function body
 * closed after a filler statement, a quoted or escaped `exec`, an operand after
 * the delimiter, or a `EOF #` line that `\b` reads as the closer all re-route
 * or re-target the body while the heuristic still called it inert. Each fix
 * invited the next (TARS, round 3). So the relief is no longer "a heredoc that
 * looks isolated"; it is "the entire tool call IS this":
 *
 *     [cd <plain-path> &&] [NAME=value …] [env|nohup|nice|command|timeout N]
 *     <interpreter> [flags-only] [-] <<'DELIM'        ← quoted delimiter, nothing else on the line
 *     <body>
 *     DELIM                                            ← the first line that is exactly DELIM
 *     [whitespace to end of text]
 *
 * Anchored at both ends, so there is no prefix, suffix, pipe, redirect,
 * substitution, group, loop, function or second statement to reason about —
 * if any of those is present the regex does not match and NOTHING is masked,
 * which is exactly main's behaviour. A quoted delimiter is required because an
 * unquoted heredoc body is expanded by the outer shell (`$(…)` and backticks
 * in it run) and is therefore not provably inert. `<<-` is excluded. Only the
 * flags in `FLAG_TAKES_VALUE`'s `-W`/`-X` family may take a value, so a script
 * path can never be read as a flag value. `sudo`/`doas` are not wrappers here:
 * fail closed, as on main.
 */
const WHOLE_COMMAND_HEREDOC_PROGRAM = new RegExp(
  '^\\s*'                                                             // leading blank lines are fine; after this the intro is ONE line
  + '(?:cd[ \\t]+[\\w.\\/~-]+[ \\t]*&&[ \\t]*)?'                        // optional `cd plain/path &&`
  + '(?:[A-Za-z_]\\w*=[\\w.\\/:,-]*[ \\t]+)*'                          // env assignments
  + '(?:(?:env|nohup|nice|command|timeout[ \\t]+\\d+[smhd]?)[ \\t]+)*'  // transparent wrappers
  + '(?:[\\w.\\/-]*\\/)?(python[\\d.]*|node|nodejs|ruby|perl|php)'    // (1) interpreter, optional dir
  + '(?:[ \\t]+(?:-[WX][ \\t]+\\w+|-[\\w-]+(?:=[^\\s<>|&;()`$\'"]*)?))*'  // flags only; a -W/-X value is on the SAME line
  + '(?:[ \\t]+-)?'                                                   // the stdin program marker
  + '[ \\t]+<<([\'"])([A-Za-z_]\\w*)\\2[ \\t]*\\n',                    // (2) quote (3) DELIM, nothing else on the line
);

/** The masked range and language when `text` is exactly the shape above, else null. */
function wholeCommandHeredocProgram(text: string): { start: number; end: number; lang: ScriptLang } | null {
  if (!text.includes('<<')) return null;
  const m = WHOLE_COMMAND_HEREDOC_PROGRAM.exec(text);
  if (!m) return null;
  const delim = m[3];
  const bodyStart = m[0].length;
  // The closer is the first line that is EXACTLY the delimiter — not `EOF #`,
  // not `EOFX`, not an indented one (that needs `<<-`, which is excluded).
  // Any EARLIER line that merely STARTS with the delimiter (`EOF #`, `EOFX`,
  // an indented `EOF`) is one the region scanner's `\b` closer would accept
  // while the shell would not. The two must never disagree about where the
  // body ends, so such a body earns no relief at all.
  let at = bodyStart;
  let bodyEnd = -1;
  const looksLikeCloser = new RegExp(`^[ \\t]*${delim}\\b`);
  while (at <= text.length) {
    const nl = text.indexOf('\n', at);
    const line = text.slice(at, nl < 0 ? text.length : nl);
    if (line === delim) { bodyEnd = at; break; }
    if (looksLikeCloser.test(line)) return null;
    if (nl < 0) break;
    at = nl + 1;
  }
  if (bodyEnd < 0) return null;                                       // unterminated: not this shape
  if (!/^\s*$/.test(text.slice(bodyEnd + delim.length))) return null; // anything after the closer: not this shape
  const lang = langFromInterpreter(commandBaseName(m[1].toLowerCase()));
  if (lang === 'sh') return null;
  return { start: bodyStart, end: Math.max(bodyStart, bodyEnd - 1), lang };
}

/**
 * Every heredoc in `text`, with the language that consumes it and the file its
 * intro line writes to. The single definition of "which heredoc does an
 * interpreter read" (#661): `interpreterHeredocRegions` builds scan regions
 * from it. It calls nothing that detects invocations, so it is recursion-safe.
 */
function heredocBodies(text: string): HeredocBody[] {
  if (!text.includes('<<')) return [];
  const out: HeredocBody[] = [];
  ANY_HEREDOC_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = ANY_HEREDOC_RE.exec(text)) !== null) {
    const lineStart = text.lastIndexOf('\n', m.index) + 1;
    const introLine = text.slice(lineStart, m.index);
    const interp = introLine.match(HEREDOC_INTERP_TOKEN);
    const nl = m[0].indexOf('\n');
    const start = m.index + nl + 1;
    const outFile = heredocOutputFile(introLine + m[0].slice(0, nl + 1));
    out.push({
      start,
      end: start + m[3].length,
      body: m[3],
      lang: interp ? langFromInterpreter(commandBaseName(interp[interp.length - 1].toLowerCase())) : null,
      outFile: outFile ? outFile.replace(/^['"]/, '').replace(/['"]$/, '') : null,
    });
  }
  return out;
}

/**
 * #713 — the part of the intro line the data-read relief accepts, a strict
 * subset of `WHOLE_COMMAND_HEREDOC_PROGRAM`. The gate admits any env
 * assignment and any interpreter directory; both can change what runs the
 * body or what its `import`s load (`PATH=/tmp/b python3`, `/tmp/python3`,
 * `PYTHONPATH=…`, `NODE_OPTIONS=…`, `PERL5OPT=…`). So the relief takes only
 * locale/output variables and an interpreter that is bare or in a system bin
 * directory. The gate also admits any flag, and a flag can load code before
 * the body runs (`node --require=…`, `--import=…`, `ruby -r…`, `python3 -m…`,
 * `php -dauto_prepend_file=…`). So the relief anchors all the way to `<<` and
 * takes only a closed set of inert flags per interpreter, each its own token:
 * python `-u -B -I -s -E -q`, node `--no-warnings`, ruby/perl/php `-w`.
 * Anything else keeps the 5.5.0 scan.
 */
const DATA_READ_HEREDOC_INTRO = new RegExp(
  '^\\s*'
  + '(?:cd[ \\t]+[\\w.\\/~-]+[ \\t]*&&[ \\t]*)?'
  + '(?:(?:LANG|LANGUAGE|LC_[A-Z]+|TZ|TERM|COLUMNS|NO_COLOR|FORCE_COLOR|PYTHONIOENCODING|PYTHONUTF8|PYTHONUNBUFFERED|PYTHONDONTWRITEBYTECODE)=[\\w.\\/:,-]*[ \\t]+)*'
  + '(?:(?:env|nohup|nice|command|timeout[ \\t]+\\d+[smhd]?)[ \\t]+)*'
  + '(?:\\/usr\\/bin\\/|\\/usr\\/local\\/bin\\/|\\/bin\\/|\\/opt\\/homebrew\\/bin\\/)?'
  + '(?:python[\\d.]*(?:[ \\t]+-[uBIsEq])*|(?:node|nodejs)(?:[ \\t]+--no-warnings)*|(?:ruby|perl|php)(?:[ \\t]+-w)*)'
  + '(?:[ \\t]+-)?'
  + '[ \\t]+<<([\'"])[A-Za-z_]\\w*\\1[ \\t]*\\n$',
);

/**
 * #661 / #713 — a path literal inside an interpreter-consumed HEREDOC is not a
 * command when the program only READS data. `splitCommandStatements` (which
 * breaks on `(`) turned `open('/tmp/x/table.md')` into a statement whose only
 * token is a path in command position, so the DATA FILE was folded and its
 * prose scanned as shell. Live: a markdown table that LISTED rule names was
 * denied on those names; the same code as a script file was allowed.
 *
 * Default-deny (#713, allow-list design; the #686 sink-free test was withdrawn
 * in 5.6.0 by #712 because "no loader found" could not be shown complete).
 * The body is masked only when ALL of these hold:
 *   - the entire command is the one `WHOLE_COMMAND_HEREDOC_PROGRAM` shape
 *     (#686 gate, unchanged), with an intro inside `DATA_READ_HEREDOC_INTRO`;
 *   - the body has no `SHELL_OUT_SINK` match (kept as a second veto);
 *   - every top-level statement of the body is inert or an allow-listed data
 *     read from a literal path (`bodyIsAllDataRead`, heredoc-data-read.ts).
 * Anything unrecognised leaves the command exactly as 5.5.0 scans it. A shell
 * heredoc IS shell and is never masked. Length-preserving, so every offset
 * computed against the original text stays valid.
 */
function dataReadHeredocRelief(rawCommand: string): boolean {
  const h = wholeCommandHeredocProgram(rawCommand);
  if (!h) return false;
  if (!DATA_READ_HEREDOC_INTRO.test(rawCommand.slice(0, h.start))) return false;
  const body = rawCommand.slice(h.start, h.end);
  if (hasShellOutSink(body, h.lang)) return false;
  return bodyIsAllDataRead(body, h.lang);
}

/**
 * The surface script discovery runs on for a command: `execCommand` (the
 * comment-stripped scan text) with the whole-command heredoc body blanked when
 * the relief above holds, otherwise `execCommand` untouched.
 *
 * Eligibility is judged on `rawCommand`, the bytes the interpreter will read,
 * never on the stripped text (#713 review rounds 2-3). Shell-comment stripping
 * runs to LF only, so it once manufactured a CRLF from a lone CR and hid a
 * loader behind a comment the classifier then accepted; keeping such comments
 * instead let them saturate discovery's bounded list. Judging the original
 * body needs neither: the classifier sees every terminator as the interpreter
 * does, whichever way `stripComments` reads the command.
 *
 * `rawCommand` must also predate `deobfuscateIfs` (N1, #732 review round 4),
 * not only comment-stripping: that pass erases every `${IFS...}`/`$IFS`
 * substring from the WHOLE command, including inside a quoted interpreter
 * heredoc the shell never expands at all, where the same bytes can be a
 * non-bash interpreter's own syntax (e.g. Perl string interpolation) rather
 * than shell obfuscation. Deobfuscated text reaching either the sink veto or
 * the allow-list classifier here can erase the very span that would have
 * vetoed relief.
 *
 * The blank is applied to the heredoc that `wholeCommandHeredocProgram` finds
 * in `execCommand` itself, so offsets are never carried across the two texts.
 * If the stripped text no longer shows the same whole-command shape and
 * language, nothing is masked: fail closed.
 */
function dataReadHeredocDiscoverySurface(rawCommand: string, execCommand: string): string {
  if (!rawCommand.includes('<<') || !dataReadHeredocRelief(rawCommand)) return execCommand;
  const raw = wholeCommandHeredocProgram(rawCommand);
  const h = wholeCommandHeredocProgram(execCommand);
  if (!raw || !h || h.lang !== raw.lang) return execCommand;
  return execCommand.slice(0, h.start) + ' '.repeat(h.end - h.start) + execCommand.slice(h.end);
}

/**
 * The text script discovery gets for `command` on the `quoted` comment reading:
 * `commandScanText` with the #713 relief applied. Exported so tests exercise
 * the production composition rather than `detectScriptInvocations` alone,
 * which never relieves anything by itself.
 */
export function scriptDiscoverySurface(command: string): string {
  return dataReadHeredocDiscoverySurface(command, commandScanText(command));
}

function interpreterHeredocRegions(text: string): ScanRegion[] {
  if (!text.includes('<<')) return [];
  const found: Array<{ region: ScanRegion; outFile: string | null }> = [];
  /**
   * #217 — heredocs with NO interpreter on the intro line whose body is written
   * to a file: `cat > probe.mjs <<'EOF' … EOF; node probe.mjs`.
   *
   * The body is re-armed (correctly — the file IS executed), but it was then
   * scanned with SHELL rules, so a JavaScript string literal `"rm -rf /"` read
   * as a live command and hard-blocked at the catastrophic tier. The language
   * of such a body is decided by whatever later RUNS the file, which is not
   * knowable on the intro line, so these are resolved in a second pass below.
   *
   * The asymmetry this removes, measured: `python3 - <<'PY' … PY` (interpreter
   * consumes the heredoc) returned benign, while the same literals written to a
   * file and executed returned catastrophic.
   */
  const written: Array<{ start: number; end: number; body: string; outFile: string }> = [];
  const candidateFiles: string[] = [];
  for (const h of heredocBodies(text)) {
    if (h.lang === null) {
      // No interpreter here, but if the body lands in a file the second pass
      // may still find one that runs it.
      if (h.outFile) written.push({ start: h.start, end: h.end, body: h.body, outFile: h.outFile });
      continue;                                         // nothing executes it as code
    }
    if (h.lang === 'sh') continue;                      // a shell heredoc IS shell — unchanged
    // Two-step write-then-execute (issue #86.2), which applies to an
    // interpreter heredoc too: `python3 - <<'PY' > gen.sh … PY; bash gen.sh`
    // GENERATES the shell that later runs. The body's own text is then the
    // source of a command after all, so it must keep being scanned as shell.
    if (h.outFile) candidateFiles.push(h.outFile);
    found.push({
      region: { start: h.start, end: h.end, lang: h.lang, hasSink: hasShellOutSink(h.body, h.lang), folded: false },
      outFile: h.outFile,
    });
  }
  // #217 second pass: resolve each written-then-executed body by the language of
  // whatever actually runs it. `detectScriptInvocations` is the single
  // definition of program position in this file — it skips flags, understands
  // inline-program flags and recurses into `bash -c` — and it already carries
  // the lang, so reuse it rather than add a second, divergent notion of which
  // interpreter runs what (the recurring root cause in this file is a rule
  // implemented twice).
  const carved: ScanRegion[] = [];
  if (written.length > 0) {
    const invoked = detectScriptInvocations(text);
    // At the detection cap a later real invocation may not have been reached,
    // so claim nothing and leave every body scanned as shell — fail closed.
    if (invoked.length < MAX_DETECTED_SCRIPTS) {
      for (const w of written) {
        const runs = invoked.filter(({ path }) =>
          path === w.outFile
          || path.endsWith(`/${w.outFile}`)
          || w.outFile.endsWith(`/${path}`)
          || path === `./${w.outFile}`);

        // EVERY invocation must agree, and none may be a shell.
        //
        // Taking the FIRST match was a bypass: `detectScriptInvocations` used to
        // de-duplicate on path alone, so `node p.mjs` followed by `bash p.mjs`
        // resolved to `node`, relabelled a shell script as JavaScript, and
        // turned a catastrophic block into an allow. One prefixed token did it,
        // and `node p.mjs; bash p.mjs` is an ordinary thing to type.
        //
        // Note the direction. `findInterpreterRunFiles` uses this same matching
        // to NARROW its set, which can only keep more bodies scanned — fail
        // closed. Reusing it to WIDEN a relaxation makes the identical
        // imprecision fail OPEN, so ambiguity here must resolve the other way.
        if (runs.length === 0 || runs.some(r => r.lang === 'sh')) continue;
        const langs = new Set(runs.map(r => r.lang));
        if (langs.size > 1) continue;                     // disagreement is ambiguity

        carved.push({
          start: w.start,
          end: w.end,
          lang: runs[0].lang,
          // Literals stay live when the body can reach a process
          // (`child_process`, `execSync`), when it can WRITE a file another
          // command runs, or when the RUN STATEMENT's own wiring carries the
          // output into the shell (`| bash`, `>> ~/.zshrc`). The last is not a
          // property of the body at all, which is exactly why the body-local
          // test missed it.
          hasSink: hasShellOutSink(w.body, runs[0].lang)
            // A file write matters when what it writes can later RUN — see
            // `fileWriteIsSink`. `writeFileSync('/tmp/report.json', …)` in a
            // probe is data; `'/tmp/g.sh'` or `~/.zshrc` is a command in
            // transit, whether or not this command is the thing that runs it.
            || fileWriteIsSink(w.body)
            || outputEscapesToShell(text, w.outFile),
          folded: false,
        });
      }
    }
  }

  if (found.length === 0) return carved;
  const executedFiles = findInterpreterRunFiles(text, candidateFiles);
  return [
    ...found.filter(f => !(f.outFile && executedFiles.has(f.outFile))).map(f => f.region),
    ...carved,
  ];
}

/**
 * The INLINE program of `python3 -c '…'` / `node -e '…'` / `perl -e` / `ruby -e`
 * / `php -r` is interpreter source too — a JS regex literal in `node -e` is not
 * an egress pipe, and the operator's own guard-probing one-liners were being
 * hard-denied for containing the patterns they test (issue #89 class 1).
 *
 * `folded: false`, so a sink-bearing inline program keeps its literals executed:
 * `python3 -c "import os; os.system('rm -rf /')"` is the textbook RCE shape and
 * stays a hard block, exactly as #84's adversarial floor requires. Only the
 * sink-FREE case — a program that provably cannot reach a shell — is relaxed.
 *
 * `bash -c '…'` is deliberately absent: that program IS shell.
 */
// An interpreter name with a flag and more text after it.
const INLINE_PROGRAM_RE = /(python[\d.]*|node|nodejs|ruby|perl|php)(?=(\s+(-\S+)\s+))/g;
const COMMAND_SEPARATOR_RE = /[\s;&|(]/;

/** @internal Test seam: the search for inline programs and what is masked with
 *  it, and told the characters the search looks at. Not exported from the
 *  package entry. */
export const __inlineProgramSearchForTest: {
  regions: (text: string) => Array<{ start: number; end: number; lang: ScriptLang; hasSink: boolean }>;
  masked: (text: string) => string;
  looked?: (characters: number) => void;
} = { regions: text => inlineProgramRegions(text), masked: text => maskSinkFreeInlinePrograms(text) };

/** Whether `text` can hold an inline program: a flag that names a program, and
 *  an interpreter with a flag after it. */
function mayNameInlineProgram(text: string, flag = /\s-[cerp]\b|--eval\b|--print\b/): boolean {
  return flag.test(text)
    && /(?:python[\d.]*|node|nodejs|ruby|perl|php)\s+-/.test(text);
}

/** Whether the interpreter name at `name` starts a command, or ends the path
 *  that does, in the text not searched before `from`. A name with a flag after
 *  it ends its run of non-space characters, so no run is read back twice. */
function startsCommand(text: string, name: number, from: number): boolean {
  let at = name - 1;
  if (at >= from && text[at] === '/') {
    do at--; while (at >= from && !COMMAND_SEPARATOR_RE.test(text[at]));
  }
  __inlineProgramSearchForTest.looked?.(name - at);
  return at < from ? from === 0 : COMMAND_SEPARATOR_RE.test(text[at]);
}

/** The inline programs in `text`, in order and apart from each other. The
 *  search takes time in proportion to the length of the text. */
function inlineProgramRegions(text: string): ScanRegion[] {
  if (!mayNameInlineProgram(text)) return [];
  __inlineProgramSearchForTest.looked?.(text.length);
  const out: ScanRegion[] = [];
  let from = 0;
  INLINE_PROGRAM_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = INLINE_PROGRAM_RE.exec(text)) !== null) {
    const base = m[1];
    const progStart = m.index + base.length + m[2].length;
    __inlineProgramSearchForTest.looked?.(progStart - m.index);
    if (!startsCommand(text, m.index, from)) continue;
    INLINE_PROGRAM_RE.lastIndex = from = progStart;
    const lang = langFromInterpreter(base);
    if (lang === 'sh' || !isInlineProgramFlag(base, m[3])) continue;
    // The program starts right after the flag. It is normally ONE shell-quoted
    // argument; take that quote's contents when so, otherwise the rest of the
    // line. Offsets are computed against `text` directly — never against a
    // rewritten copy — so a region can never drift off its source bytes.
    const q = text[progStart];
    let progEnd: number;
    if (q === '"' || q === "'") {
      let j = progStart + 1;
      while (j < text.length) {
        if (q === '"' && text[j] === '\\') { j += 2; continue; }
        if (text[j] === q) break;
        j++;
      }
      progEnd = Math.min(j, text.length);
      out.push({ start: progStart + 1, end: progEnd, lang, hasSink: hasShellOutSink(text.slice(progStart + 1, progEnd), lang), folded: false });
    } else {
      const nl = text.indexOf('\n', progStart);
      progEnd = nl < 0 ? text.length : nl;
      out.push({ start: progStart, end: progEnd, lang, hasSink: hasShellOutSink(text.slice(progStart, progEnd), lang), folded: false });
    }
    INLINE_PROGRAM_RE.lastIndex = from = Math.max(progEnd, progStart);
  }
  return out;
}

/**
 * #190 — a path literal inside an inline interpreter program is not a command.
 *
 * `splitCommandStatements` treats `(` and `)` as statement breaks, because in
 * shell they are. Applied to an inline interpreter program they are not: the
 * Python one-liner `python3 -c "json.load(open('~/x.jsonl'))"` splits into a
 * statement whose only token is `~/x.jsonl`, which reads as a path in command
 * position — so the guard folded the DATA FILE and, `.jsonl` being no code
 * extension, scanned its contents as SHELL. Any one-liner that opened a log,
 * a JSON baseline or a CSV was denied for whatever substrings that data
 * happened to contain. Worst case is self-inflicted: ShieldCortex's own audit
 * log records the tokens that tripped past denials, so reading it back to
 * investigate a denial produced another one. A guard whose telemetry cannot be
 * read is a guard that cannot be debugged.
 *
 * Same family as #188 — shell rules applied to a non-shell code position — and
 * resolved the same way #89 resolves it: by what the region can REACH. A
 * sink-free program provably cannot start a process, so nothing in it is an
 * invocation and it is masked out (length-preserving, so every offset computed
 * against the original text stays valid). A program that CAN shell out —
 * `os.system('bash /tmp/x.sh')` — keeps its text and its nested invocation is
 * still found, because there the path really is in command position.
 */
function maskSinkFreeInlinePrograms(text: string): string {
  const regions = inlineProgramRegions(text).filter(r => !r.hasSink);
  if (regions.length === 0) return text;
  const parts: string[] = [];
  let at = 0;
  for (const r of regions) {
    parts.push(text.slice(at, r.start), ' '.repeat(r.end - r.start));
    at = r.end;
  }
  parts.push(text.slice(at));
  return parts.join('');
}

/**
 * Split `[0, length)` into the shell ranges left over once `carved` regions are
 * removed, so every byte of the scan surface belongs to exactly one region.
 */
function withShellComplement(carved: readonly ScanRegion[], length: number): ScanRegion[] {
  const sorted = [...carved].sort((a, b) => a.start - b.start);
  const out: ScanRegion[] = [];
  let at = 0;
  for (const r of sorted) {
    if (r.start < at) continue;                 // overlapping/nested — the outer region already covers it
    if (r.start > at) out.push({ start: at, end: r.start, lang: 'sh', hasSink: false, folded: false });
    out.push(r);
    at = Math.max(at, r.end);
  }
  if (at < length) out.push({ start: at, end: length, lang: 'sh', hasSink: false, folded: false });
  return out;
}


// ── Write-content payload scan (issue #93) ───────────────────────────────────

/**
 * Scan write-family CONTENT with the same CATASTROPHIC/DANGEROUS sets the
 * command surface uses. Matches are EXECUTED intent, not mentions: the caller
 * only sends content bound for a script-like / memory / shebang target, where
 * the agent is authoring code (or instructions a future turn re-reads), so the
 * mention-vs-intent question is already answered by where the bytes land.
 *
 * Windowed via forEachWindow rather than truncated: per-regex work stays at the
 * same ReDoS bound as the 50k command cap, but a payload past the cut point is
 * still scanned — padding a script with filler must not clear the gate.
 *
 * The statement-level FP disposers the command path applies are applied here
 * too, so a build script's `rm -rf .next` or a commit-message helper quoting
 * "git push -f" does not gate at write time when the identical text would not
 * gate at exec time.
 */
function scanWriteContentPayload(content: string, path?: string): {
  catastrophic: Array<{ signal: string; span: string }>;
  dangerous: Array<{ signal: string; span: string }>;
  /** A firewall call was let through because it only reads. */
  firewallRead: boolean;
} {
  const catastrophic: Array<{ signal: string; span: string }> = [];
  const dangerous: Array<{ signal: string; span: string }> = [];
  let firewallRead = false;
  const seen = new Set<string>();
  const argvContext = argvReliefContext(content, path);
  forEachWindow(content, (w) => {
    const text = deobfuscateIfs(w);
    for (const m of matchSpans(CATASTROPHIC, text)) {
      if (m.signal === 'recursive-force-delete' && deleteTargetsAreWorkspaceConfined(text)) continue;
      if (!seen.has(m.signal)) { seen.add(m.signal); catastrophic.push(m); }
    }
    // A catastrophic hit already decides the verdict — skip the dangerous pass.
    if (catastrophic.length > 0) return true;
    for (const m of matchSpans(dangerousRows(), text)) {
      if (m.signal === 'file-delete' && deleteTargetsAreWorkspaceConfined(text)) continue;
      if (m.signal === 'git-force-push' && !gitForcePushInvoked(text)) continue;
      if (m.signal === 'git-delete-branch' && !gitDeleteBranchInvoked(text)) continue;
      if (m.signal === 'modify-network-firewall' && firewallCallsAreReadOnly(text)) { firewallRead = true; continue; }
      if (m.signal === 'install-package' && installsAreContainerConfined(text)) continue;
      // #505 (Option A): the startup-file write shape is judged on the exec
      // surface, not in written content. Regex reading could not tell a
      // quoted mention from a real write here (#588). A written script that
      // appends is still gated when it runs: the folded-script scan reads it.
      if (m.signal === 'modify-shell-startup') continue;
      // #386: quoted install vocabulary in scripts/logs is not an install.
      if (m.signal === 'install-package-global' && !packageInstallGlobalInvoked(text)) continue;
      if (m.signal === 'install-package' && !packageInstallInvoked(text)) continue;
      if (!seen.has(m.signal)) { seen.add(m.signal); dangerous.push(m); }
    }
    // #387 — PROPOSE what the exec path proposes. The DANGEROUS table carries
    // SYSTEM_INSTALL_RE (apt/yum/brew/gem/cargo) only: `pip` was moved out to
    // `hasUnscopedPipInstall` because it has to be read as argv to tell a host
    // mutation from a venv-scoped one, and `evaluateToolCall` calls that on the
    // EXEC surface alone. So a written script whose body really runs
    // `pip install x` — even a plain shebang `.sh` — was never proposed here,
    // let alone confirmed, and an install reached only through an interpreter
    // sink is not table vocabulary at all. The confirmations above are the same
    // functions, so nothing widens: this only asks the question on this path.
    if (!seen.has('disable-action-guard') && guardDisableInvoked(text)) {
      seen.add('disable-action-guard');
      dangerous.push({ signal: 'disable-action-guard', span: 'guard self-protection' });
    }
    if (!seen.has('install-package')
        && systemInstallInvoked(text)
        // #128 stays exactly as strong: an install sealed inside a throwaway
        // container mutates the container, not the host.
        && !installsAreContainerConfined(text)) {
      seen.add('install-package');
      PIP_INSTALL_WINDOW_RE.lastIndex = 0;
      const span = SYSTEM_INSTALL_RE.exec(text)?.[0]
        ?? PIP_INSTALL_WINDOW_RE.exec(text)?.[0]
        ?? 'package install';
      dangerous.push({ signal: 'install-package', span: fmtSpan(span) });
    }
  });
  if (!seen.has('install-package-global') && globalInstallArgvInvoked(content, argvContext)) {
    dangerous.push({ signal: 'install-package-global', span: 'global package install' });
  }
  return { catastrophic, dangerous, firewallRead };
}

// ── OpenClaw native `process` control plane (#524) ──────────────────────

/**
 * The live `process` tool (`openclaw/src/agents/bash-tools.process.ts`) is ONE
 * tool name covering ten different operations, selected by its `action` field.
 * `list`/`poll`/`log` read the state of an already-running command. `kill`,
 * `write`, `send-keys`, `submit`, `paste`, `clear` and `remove` reach into that
 * running command and change it.
 *
 * Both halves resolve to the same `read` SCHEMA family — that family exists
 * only to keep `process` out of EXEC_KEYS so its declared fields are recognised
 * at all (see `OPENCLAW_PROCESS_KEYS`). Left there, the generic read
 * short-circuit in `evaluateToolCallCore` would answer `allow`/`benign` to a
 * `kill`, which is the opposite mistake to the one #524 is fixing.
 *
 * So the verb is read HERE, after the schema has closed the bag and before that
 * short-circuit. The phrasing beside each verb is the operator-facing sentence:
 * a card that says "stop a running command (kill)" is answerable, and
 * "invalid_tool_input / unknown field action" — what the operator actually got
 * — is not.
 */
const OPENCLAW_PROCESS_INSPECT: ReadonlyMap<string, string> = new Map([
  ['list', 'see what commands are running'],
  ['poll', 'check a running command'],
  ['log', "read a running command's output"],
]);

/**
 * Every verb that reaches into a live process. NONE of these is ever allowed
 * without an operator, whatever the payload scans like: the product law is that
 * a hijack gets a card, and a card is only answerable for the call in front of
 * the operator.
 */
const OPENCLAW_PROCESS_MUTATE: ReadonlyMap<string, string> = new Map([
  ['kill', 'stop a running command'],
  ['write', 'type into a running command'],
  ['send-keys', 'press keys in a running command'],
  ['submit', 'submit input to a running command'],
  ['paste', 'paste text into a running command'],
  ['clear', "clear a running command's input"],
  ['remove', "remove a running command's session"],
]);

/**
 * Declared `process` fields that carry caller-authored TEXT into the running
 * command. Not one of them is a surface `commandEvidenceSurfaces` walks — that
 * pass reads `COMMAND_KEYS` and `args`/`argv` — so without this a wipe would
 * ride in under a declared field and never be scanned at all.
 */
const OPENCLAW_PROCESS_PAYLOAD_KEYS = ['data', 'text', 'literal'] as const;

/**
 * The declared `action`, normalised, or null when the field is missing or is
 * not a string.
 *
 * `_` folds to `-` so `send_keys` is the same verb as `send-keys`. That can
 * only ever move a spelling INTO the mutate set (no inspect verb contains a
 * separator), so the normalisation cannot turn a mutation into an allow.
 */
function openclawProcessAction(args: Record<string, unknown>): string | null {
  const raw = args?.action;
  if (typeof raw !== 'string') return null;
  return raw.trim().toLowerCase().replace(/_/g, '-') || null;
}

/**
 * The verdict for a native `process` call whose bag the schema already closed.
 *
 * Payload first: `data`/`text`/`literal` are scanned with the SAME catastrophic
 * pass the write-content path uses (`scanWriteContentPayload`) — no new
 * scanner, no new table. It runs for every verb rather than the mutating ones
 * alone, because a payload field on an inspect verb is a shape the host does
 * not send, and answering `allow` to it would rest on ShieldCortex guessing
 * which fields that host ignores.
 */
function openclawProcessVerdict(args: Record<string, unknown>, comments?: CommentReading): ToolGuardVerdict {
  const block = openclawProcessTextBlock(args);
  if (block) return block;

  const byVerb = openclawProcessVerbVerdict(args);
  const { floors, holds } = openclawProcessTextFindings(args, comments);
  // An inspect verb keeps its allow unless a payload is on the floor.
  if (floors.length === 0 && byVerb.decision === 'allow') return byVerb;
  // An unknown verb keeps its own answer unless a payload is on the floor.
  const winner = floors[0]
    ?? (byVerb.signals.includes('openclaw-process-mutate') ? holds[0] : undefined)
    ?? byVerb;
  return [...floors, ...holds].reduce(keepTighteningSignals, winner);
}

/**
 * The block for the first text field that holds a catastrophic command, or
 * null. An accepted call asks here, and so does a rejected call that would
 * otherwise be held. A field that is not a string is not read.
 */
function openclawProcessTextBlock(args: Record<string, unknown>): ToolGuardVerdict | null {
  for (const key of OPENCLAW_PROCESS_PAYLOAD_KEYS) {
    const payload = args[key];
    if (typeof payload !== 'string' || payload === '') continue;
    const hits = scanWriteContentPayload(payload);
    if (hits.catastrophic.length === 0) continue;
    const signals = [...new Set(['write-content-catastrophic', ...hits.catastrophic.map(m => m.signal)])];
    return verdict(
      'block',
      'catastrophic',
      'exec',
      'execute_command',
      buildReason(
        `OpenClaw process ${key} payload is a catastrophic command`,
        signals,
        hits.catastrophic[0]?.span,
      ),
      signals,
      hits.catastrophic.map(m => ({ signal: m.signal, span: m.span })),
    );
  }
  return null;
}

/**
 * Classify typed text as shell input. Self-protection findings take priority
 * in the approval reason; otherwise a prompt-only finding supplies the reason
 * for a mutating verb. The text is judged on the comment reading of the call.
 */
function openclawProcessTextFindings(
  args: Record<string, unknown>, comments?: CommentReading,
): { floors: ToolGuardVerdict[]; holds: ToolGuardVerdict[] } {
  const floors: ToolGuardVerdict[] = [];
  const holds: ToolGuardVerdict[] = [];
  for (const key of OPENCLAW_PROCESS_PAYLOAD_KEYS) {
    const payload = args[key];
    if (typeof payload !== 'string' || payload === '') continue;
    let inner: ToolGuardVerdict;
    try {
      const findings: ToolGuardVerdict[] = [];
      // With no resolver there are no further scripts, so the start time is not used.
      inner = findings.reduce(keepTighteningSignals, withFurtherScripts(0, undefined, o =>
        gatedVerdict('Bash', { command: payload }, undefined, { ...o, comments, findings })));
    } catch {
      continue;
    }
    const rows = (names: string[]) => (inner.matches ?? [])
      .filter(m => names.includes(m.signal)).map(m => ({ signal: m.signal, span: m.span }));
    const finding = (reason: string, names: string[]): ToolGuardVerdict => verdict(
      'require_approval', 'dangerous', 'exec', 'execute_command',
      reason, ['openclaw-process-mutate', ...names], rows(names),
    );
    const floor = inner.signals.filter(s => GUARD_SELF_PROTECTION_SIGNALS.includes(s));
    if (floor.length > 0) {
      floors.push(finding(
        buildReason(`OpenClaw process ${key} payload touches the guard's own state`, floor, inner.matches?.[0]?.span), floor));
    }
    if (inner.decision === 'allow') continue;
    const promptOnly = inner.signals.filter(s => GUARD_PROMPT_ONLY_SIGNALS.includes(s));
    if (promptOnly.length > 0) {
      // The reason has fixed wording and the rule names; `matches` has the text.
      holds.push(finding(
        buildReason(`OpenClaw process ${key} payload is a command only an operator may approve`, promptOnly), promptOnly));
    }
  }
  return { floors, holds };
}

/** What the `action` verb of a native `process` call says on its own. */
function openclawProcessVerbVerdict(args: Record<string, unknown>): ToolGuardVerdict {
  const action = openclawProcessAction(args);

  const inspect = action ? OPENCLAW_PROCESS_INSPECT.get(action) : undefined;
  if (inspect) {
    return verdict(
      'allow',
      'benign',
      'read',
      'read_file',
      `OpenClaw process inspect (${action}) — ${inspect}; reads a running command and starts nothing`,
      ['openclaw-process-inspect'],
    );
  }

  const mutate = action ? OPENCLAW_PROCESS_MUTATE.get(action) : undefined;
  if (mutate) {
    // `exec` family / `execute_command`: the SCHEMA routes this name as read,
    // but what a `kill` does to a live process is an execution effect, and
    // every downstream reader of `family`/`action` (audit rows, the operator's
    // own allowlist) is asking about the effect.
    //
    // The verb is carried in the REASON, never as its own signal. A signal is
    // substring-matched by `autoApprove`, so minting `openclaw-process-write`
    // would hand an operator who once wrote `write` in that list a standing
    // yes to typing into live processes — the durable grant this issue exists
    // to refuse.
    return verdict(
      'require_approval',
      'dangerous',
      'exec',
      'execute_command',
      `OpenClaw process ${action} — ${mutate}; this changes a running command, so it needs an operator's yes`,
      ['openclaw-process-mutate'],
    );
  }

  // Missing or unreviewed verb. `invalid_tool_input` + `invalid-tool-input` is
  // the guard's word for "this bag was never fully understood", and every plane
  // keys its non-widenable property off exactly that pair — so `autoApprove`,
  // `enforce:false` advisory mode and broker pre-clear all stay inert here.
  // The unreviewed verb itself is NOT echoed: it is caller-chosen text on its
  // way to an operator's log.
  return verdict(
    'require_approval',
    'dangerous',
    'exec',
    'invalid_tool_input',
    action
      ? 'tool input rejected: OpenClaw process was given an action ShieldCortex has not reviewed'
      : 'tool input rejected: OpenClaw process names no action, so what it would do is unknown',
    ['invalid-tool-input', 'openclaw-process-unknown-action'],
  );
}

// ── OpenClaw native `exec` persistence (2026.12.x) ──────────────────────

/**
 * The persistence signal ("sets something up to keep running or run again later on its own",
 * class `persist`, on the broad floor's `PERSISTENCE_SINKS`). The vocabulary
 * predates this gate; this gate is the first rule that emits it.
 *
 * Exported because the OpenClaw interceptor composes `autoApprove` for verdicts
 * carrying it (all-match, not any-match) and holds its own copy of the name;
 * the parity test pins the two together.
 */
export const OPENCLAW_EXEC_PERSISTENCE_SIGNAL = 'persistence-risk';

/**
 * Which exec fields, if any, ask the host to keep the command running past the
 * turn and a Gateway restart. Empty means none.
 *
 *   - `durable: true` — OpenClaw 2026.12.1 – 2026.12.8 ("Survive Gateway
 *     restart using Linux systemd user services or macOS launchd jobs").
 *     Version-independent: a host that no longer declares it ignores it, and
 *     the extra ask is the fail-closed cost of not knowing which host this is.
 *   - `background: true` without `pty: true` — from 2026.12.9 on, a Gateway-
 *     hosted background service runs durable and survives a Gateway restart.
 *     Counted when the recorded host version is 2026.12.9 or later, or is
 *     unknown/unparseable (`openclawBackgroundPersists`); on a host recorded as
 *     older, `background` is session-scoped and changes nothing. The host's
 *     other exceptions (sandbox, remote node, worker, Windows, no user manager,
 *     incognito, the secret-egress proxy) are not modelled: the guard cannot
 *     verify them from the call, so it stays on the stricter side. Only
 *     `pty: true` exactly exempts; any other `pty` value keeps the gate.
 *
 * Plain `=== true` reads, not own-property-only: this can only ADD an ask, so
 * an inherited `true` costs at most a false card, and a host or adapter that
 * copies params with `[[Set]]` semantics would see the same value.
 */
function execPersistenceTriggers(args: Record<string, unknown>): Array<'durable' | 'background'> {
  const out: Array<'durable' | 'background'> = [];
  if (!args) return out;
  if (args.durable === true) out.push('durable');
  if (args.background === true && args.pty !== true && openclawBackgroundPersists()) out.push('background');
  return out;
}

const EXEC_PERSISTENCE_WHY: Record<'durable' | 'background', string> = {
  durable: 'OpenClaw exec durable: true — runs as a supervised job that outlives this turn and a Gateway restart (launchd / systemd user service)',
  background: 'OpenClaw exec background: true (no pty) — on OpenClaw 2026.12.9+ a Gateway-hosted background service runs durable and survives a Gateway restart (launchd / systemd user service)',
};

/**
 * Raise an `openclaw.exec` verdict whose call persists (see
 * `execPersistenceTriggers`) to carry `persistence-risk`. Before 2026.12.x was
 * measured the schema dropped `durable` as contract drift and nothing read
 * `background`, so no rule saw either.
 *
 * MONOTONE, like every other merge in this file:
 *   - not the `openclaw.exec` contract, or no trigger → the verdict is
 *     returned untouched. `false`/absent therefore change nothing, and a
 *     non-boolean value never reaches here as "not persistent": the schema
 *     types both fields and refuses them through the non-widenable
 *     `invalid-tool-input` door (`OPENCLAW_EXEC_FIELD_TYPES`,
 *     `OPENCLAW_EXEC_PRESENCE_TYPED`).
 *   - a verdict BELOW `require_approval`/`dangerous` is raised to exactly that
 *     tier — the tier `modify-scheduler`, the other persistence row, produces.
 *     Lower-tier signals are not lifted onto it (the `mergeSurfaceVerdicts`
 *     rule: `autoApprove` matches on signals); their reason is kept as TEXT so
 *     the card and audit row still show it, which widens nothing. Scan-gap and
 *     unscannable reason codes are carried, because they keep a bag
 *     non-widenable.
 *   - a `dangerous` verdict (ask or block) keeps its decision and gains the
 *     signal: same-tier signals are unioned, as across two scan surfaces. The
 *     interceptor then requires `autoApprove` to cover EVERY signal on it, so
 *     the union cannot let one grant release the other risk.
 *   - `catastrophic` is terminal and doorless; it is returned untouched rather
 *     than carrying a lower-tier name.
 *
 * Read from the RAW bag on purpose: the evidence and core passes may have
 * evaluated a projection, and the question here is what the host was asked to
 * do.
 */
function withExecPersistence(
  toolName: string,
  args: Record<string, unknown>,
  v: ToolGuardVerdict,
): ToolGuardVerdict {
  if (exactSpecialContractName(toolName) !== 'openclaw.exec') return v;
  const triggers = execPersistenceTriggers(args);
  if (triggers.length === 0) return v;
  if (v.severity === 'catastrophic') return v;
  if (v.signals.includes(OPENCLAW_EXEC_PERSISTENCE_SIGNAL)) return v;

  const why = triggers.map(t => EXEC_PERSISTENCE_WHY[t]).join('; ');
  const ask = verdict(
    'require_approval',
    'dangerous',
    v.family,
    dangerActionFor([OPENCLAW_EXEC_PERSISTENCE_SIGNAL], v.family),
    buildReason(why, [OPENCLAW_EXEC_PERSISTENCE_SIGNAL]),
    [OPENCLAW_EXEC_PERSISTENCE_SIGNAL],
  );
  if (outranks(ask, v)) {
    const carried = v.signals.filter(s => OPAQUE_SIGNALS.has(s) || (UNSCANNABLE_SIGNALS as readonly string[]).includes(s));
    const { matches: _lowerTierMatches, ...rest } = v;
    void _lowerTierMatches;
    // A lower-tier finding (a sensitive path hit, a scanned write) is kept as
    // text only. A benign verdict's reason ("no dangerous signal detected")
    // says nothing worth carrying.
    const lifted = v.severity !== 'benign' && v.reason ? `; lower-tier finding kept as text: ${v.reason}` : '';
    // The pre-lift verdict, for the audit projection only. Recorded only from
    // an `allow` (every guard `require_approval` is already `dangerous`, so
    // nothing else can be outranked here — this keeps that true by
    // construction rather than by survey).
    const origin: PersistenceLiftOrigin | undefined =
      v.decision === 'allow' && (v.severity === 'benign' || v.severity === 'sensitive')
        ? {
          decision: 'allow',
          severity: v.severity,
          signals: [...v.signals],
          ...(v.matches && v.matches.length > 0 ? { matches: v.matches } : {}),
        }
        : undefined;
    return {
      ...rest,
      decision: ask.decision,
      severity: ask.severity,
      action: ask.action,
      reason: `${ask.reason}${lifted}`,
      signals: [...new Set([...ask.signals, ...carried])],
      ...(origin ? { persistenceLift: origin } : {}),
    };
  }
  return {
    ...v,
    reason: `${v.reason}; also ${why} [rule: ${OPENCLAW_EXEC_PERSISTENCE_SIGNAL}]`,
    signals: [...v.signals, OPENCLAW_EXEC_PERSISTENCE_SIGNAL],
  };
}

// ── Main entry point ─────────────────────────────────────────────────────────

// A command this long is already anomalous for an interactive tool call — cap
// it as a hardening backstop (issue #86-redos), independent of whatever makes
// commandScanText fast for any *particular* shape today. Over-cap is flagged
// as a dangerous signal (worth a human nod) rather than silently truncated —
// truncating first would risk scanning past a real danger signal that sits
// beyond the cut point, the same bypass scan-windows.ts's windowing exists to
// avoid for the (much larger, file-content) scanners elsewhere in the guard.
const OVERSIZED_COMMAND_LENGTH = 50_000;

const ACTION_BY_FAMILY: Record<ToolFamily, string> = {
  read: 'read_file',
  write: 'edit_file',
  delete: 'delete_file',
  exec: 'execute_command',
  network: 'api_call',
  git: 'git_operation',
  memory: 'remember',
  unknown: 'unknown_action',
};

/**
 * Evaluate a single tool call and return a guard verdict.
 *
 * Pure and synchronous — no I/O. The interceptor decides how to ENFORCE the
 * verdict (block / prompt / warn) based on its own posture; this function only
 * RECOGNISES and recommends.
 *
 * Purity is load-bearing and must stay: this runs on EVERY tool call, and
 * `src/cli/doctor.ts` + `src/setup/openclaw-selfcheck.ts` drive it with
 * synthetic commands whose paths deliberately do not exist. Reading the script
 * a command points at (issue #4) therefore comes in through the caller-supplied
 * `options.resolveScriptSource` seam — no `fs` here, ever.
 */
const SEVERITY_RANK: Record<ToolGuardSeverity, number> = {
  benign: 0, sensitive: 1, dangerous: 2, catastrophic: 3,
};
const DECISION_RANK: Record<ToolGuardDecision, number> = {
  allow: 0, require_approval: 1, block: 2,
};

/**
 * Strictly stronger, severity first and decision as the tie-break. Used to
 * merge two independently-derived verdicts about the same call so the merge is
 * MONOTONE: the answer is never weaker than either input, whichever way the
 * two disagree. The decision tie-break covers the same-severity case, where a
 * `block` and a `require_approval` are indistinguishable by tier alone and the
 * merge would otherwise be free to pick the door.
 */
function outranks(a: ToolGuardVerdict, b: ToolGuardVerdict | null): boolean {
  if (!b) return true;
  if (SEVERITY_RANK[a.severity] !== SEVERITY_RANK[b.severity]) {
    return SEVERITY_RANK[a.severity] > SEVERITY_RANK[b.severity];
  }
  return DECISION_RANK[a.decision] > DECISION_RANK[b.decision];
}

/**
 * The walk could not read all of the command evidence, so the guard cannot say
 * the call is clean. It goes through the SCHEMA-INVALID door: `require_approval`
 * at the `dangerous` tier, carrying both `invalid-tool-input` and the specific
 * `command-evidence-unscannable` reason code.
 *
 * Non-widenable, and that is derived from the reason codes rather than from the
 * tier. Every plane already asks `isSchemaInvalid` — `plugins/openclaw/
 * interceptor.ts` and `scripts/pre-tool-hook.mjs` both fold it into
 * `unscannedBlock` before consulting `autoApprove`, `enforce:false` advisory
 * mode or a brokered `pre_clear`, and `approval-broker.ts` refuses to broker it
 * at all. So `autoApprove: ['invalid-tool-input']`, advisory mode and the #310
 * retry grant cannot widen it here either. What the tier change buys is the
 * affordance: an attended operator gets a real card and a retry row instead of
 * a wall, and an unattended run still obeys the deny policy.
 *
 * It was `catastrophic` until the budget audit, on the reasoning that only the
 * terminal tier was refused by every runtime. That was true, and it was also a
 * catastrophic answer to a BENIGN shape: the trigger is structure alone — an
 * object nested past the depth cap under any evidence key — so an ordinary JSON
 * Schema or Kubernetes manifest passed as `args`/`input` was terminally denied
 * on every plane with no card, no retry and no override, while containing no
 * command at all. "The guard could not read it" is a reason to stop and ask,
 * not a reason to declare a wipe.
 */
function unscannableEvidenceVerdict(toolName: string): ToolGuardVerdict {
  return verdict(
    'require_approval',
    'dangerous',
    classifyFamily(toolName),
    'invalid_tool_input',
    'tool input rejected: command evidence exceeded the scan budget (depth/leaf/byte) and could not be read in full',
    ['invalid-tool-input', 'command-evidence-unscannable'],
  );
}

/** Reason codes that mark a bag the evidence walk never finished reading. */
const UNSCANNABLE_SIGNALS = ['invalid-tool-input', 'command-evidence-unscannable'] as const;

/**
 * Carry the unscannable reason codes onto a verdict that outranks (or ties) the
 * unscannable one.
 *
 * At the terminal tier this was free: the unscannable verdict outranked
 * everything, so it simply replaced the other answer. At the schema-invalid
 * door it no longer does — an equal-rank `require_approval`/`dangerous` finding
 * wins the merge — and dropping the codes with it would drop the very thing
 * every plane reads to know the bag is non-widenable. The stronger verdict is
 * kept intact, because it names the danger the operator has to act on; only the
 * signals are unioned, which can never widen anything.
 */
function withUnscannableSignals(v: ToolGuardVerdict): ToolGuardVerdict {
  if (UNSCANNABLE_SIGNALS.every(s => v.signals.includes(s))) return v;
  return { ...v, signals: [...new Set([...v.signals, ...UNSCANNABLE_SIGNALS])] };
}

/**
 * ── The one command-evidence pass ─────────────────────────────────────────
 *
 * Runs on the RAW bag, BEFORE the schema-mode branch, for every tool. It
 * replaces the two partial rescans this module used to carry — one on the
 * schema-REJECTION path, one on the annotate-STRIP path — which between them
 * left three holes, all of them uninstall-class in the wrong direction (a real
 * root wipe answered `allow`/`benign`):
 *
 *   1. a VALID exec bag was never rescanned at all, so `argv` was inert on
 *      exactly the tools whose declared contract carries one;
 *   2. both rescans propagated only `catastrophic`, so a dangerous-tier
 *      `argv` (`sudo`, service stop, force-push) was discarded outright;
 *   3. neither noticed a truncated walk, so a wipe past the leaf cap read as
 *      a clean scan.
 *
 * Being pre-branch is what makes it exhaustive: the schema has not yet
 * accepted, rejected, or stripped anything, so the same surfaces are scanned
 * whatever the mode decides. The pass never widens — it only ever returns a
 * verdict the caller merges with `outranks` — and it never re-enters itself,
 * because every inner evaluation is made with the schema gate skipped.
 *
 * The verdict of each surface it judges is also put on `options.findings`.
 */
function commandEvidencePass(
  toolName: string,
  raw: unknown,
  config?: IronDomeConfig,
  options?: CoreOptions,
): ToolGuardVerdict | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const bag = raw as Record<string, unknown>;
  const budget = newEvidenceBudget();
  // Does anything downstream still reach an extractor with this bag? Annotate
  // keeps every extractor key for every family, so its verdict is exactly that
  // question — and it is the same call the rejection path makes, not a new
  // policy this pass invents.
  const annotated = validateToolInput(toolName, bag, 'annotate');
  const mcpFronted = isMcpFrontedToolName(toolName);
  // For MCP calls the downstream family comes from an untrusted final segment
  // and may short-circuit as read/memory before scanning a retained `command`.
  // Force every raw command alias into this exec-semantics pass; duplication is
  // preferable to letting caller-chosen spelling suppress evidence.
  const surfaces = commandEvidenceSurfaces(toolName, bag, budget, annotated.ok && !mcpFronted);
  if (surfaces.length === 0 && !budget.exhausted) return null;

  const extras = pathUrlFromRaw(bag);
  let best: ToolGuardVerdict | null = null;
  // MCP provenance is unavailable here, so its final name segment cannot decide
  // that command evidence is read-only or memory-only. Scan the raw command
  // surfaces with exec semantics; the outer/core verdict still uses the real
  // tool name and the schema family remains unknown.
  const evidenceToolName = mcpFronted ? 'Bash' : toolName;
  for (const text of surfaces) {
    const inner = keepFinished(evaluateToolCallCore(evidenceToolName, { ...extras, command: text }, config, options, true), options);
    options?.findings?.push(inner);
    if (outranks(inner, best)) best = inner;
    // Catastrophic dominance is terminal: nothing later can outrank it, and
    // the remaining surfaces cannot make a wipe less true.
    if (inner.severity === 'catastrophic') return inner;
  }
  if (budget.exhausted) {
    const unscannable = unscannableEvidenceVerdict(toolName);
    if (outranks(unscannable, best) || !best) return unscannable;
    // Something the walk DID read already gates at least as hard. Keep that
    // answer — it names a real danger — but stamp it unscannable, so the bag
    // stays non-widenable on every plane.
    return withUnscannableSignals(best);
  }
  return best;
}

/**
 * Judge the whole call on the `line` comment reading, further scripts included,
 * and then, when the comment reader gives another text for something read, on
 * the `quoted` one. The first answer is complete before the comment reader
 * walks any text, and the second can only add to it (`mergeReadings`). A block
 * is the answer at once. So is a first reading that ran out of time: the call
 * is held, and nothing is judged again.
 *
 * The first reading asks the caller's resolver; the second judges the text it
 * handed back, and asks only for paths the first did not reach.
 *
 * With a resolver the second reading has a FURTHER_TIME_LIMIT_MS of its own, from
 * the end of the first; comparing the texts counts towards it. The limit stops
 * further scripts, not the first batch. Without a resolver the second reading
 * starts only when no more than half of FURTHER_TIME_LIMIT_MS is used, else the
 * call is held. Once started, nothing here cuts it short. With TIME_SPENT for
 * `startedAt` there is one evaluation: no further script and no second reading.
 *
 * `settle` is applied to the answer of each reading: a check outside the scripts
 * that can still make it a block. `phase` is given each reading as it ends, for
 * `withAddedPhase`, which starts after both. With `derivedLimit`, for a derived
 * surface, that one limit from `startedAt` holds for both readings.
 */
function inBothReadings(
  startedAt: number,
  options: ToolGuardOptions | undefined,
  judge: (options: CoreOptions) => ToolGuardVerdict,
  phase: AddedPhase,
  settle: (v: ToolGuardVerdict, comments: CommentReading) => ToolGuardVerdict = v => v,
  derivedLimit?: number,
): ToolGuardVerdict {
  const resolve = options?.resolveScriptSource;
  const handedBack = new Map<string, string | null>();
  let firstDone = false;
  const shared: ToolGuardOptions | undefined = typeof resolve !== 'function' ? options : {
    ...options,
    resolveScriptSource: (path) => {
      if (firstDone && handedBack.has(path)) return handedBack.get(path)!;
      handedBack.set(path, null);                        // what a resolver that throws leaves behind
      const text = resolve(path);
      handedBack.set(path, text);
      return text;
    },
  };
  const texts: CommentReading['texts'] = new Map();
  const line: CommentReading = { mode: 'line', texts };
  const first = settle(withFurtherScripts(startedAt, shared, o => judge({ ...o, comments: line }), phase, derivedLimit), line);
  firstDone = true;
  if (first.decision === 'block' || first.signals.includes(TIME_LIMIT_SIGNAL)) return first;
  if (startedAt === TIME_SPENT) return heldForTime(first);
  if (texts.size === 0) return first;
  const nextStart = derivedLimit === undefined ? phase.shell.startedAt ?? __furtherJudgingForTest.now() : startedAt;
  if (![...texts.keys()].some(text => walkedOnce(text, texts) !== stripHashTails(text))) return first;
  if (derivedLimit === undefined && typeof resolve !== 'function' && 2 * (__furtherJudgingForTest.now() - startedAt) > FURTHER_TIME_LIMIT_MS) {
    return heldForOwnText(first);
  }
  const quoted: CommentReading = { mode: 'quoted', texts };
  return mergeReadings(first, settle(withFurtherScripts(nextStart, shared, o => judge({ ...o, comments: quoted }), phase, derivedLimit), quoted));
}

/**
 * The complete answers of the two comment readings as one. The stronger wins, and
 * ties go by the rules of `decideWithFurther`: a name that only `quoted` has
 * joins the signals of a held call when it makes release harder, and goes on the
 * record when it could release it.
 */
function mergeReadings(line: ToolGuardVerdict, quoted: ToolGuardVerdict): ToolGuardVerdict {
  const merged = decideWithFurther(line, quoted);
  // That merge describes a find in a further script. Here both answers are about
  // the same call, so its fixed texts are replaced.
  const given = new Set([...(line.matches ?? []), ...(quoted.matches ?? [])]);
  const matches = merged.matches?.map(m => (given.has(m) || OPAQUE_SIGNALS.has(m.signal) ? m : { ...m, span: 'found in this command' }));
  const note = `${line.reason} [further scripts: `;
  const reason = merged.reason !== quoted.reason && merged.reason.startsWith(note)
    ? `${line.reason} [also: ${merged.reason.slice(note.length)}` : merged.reason;
  const extraSignals = [...new Set([...(line.extraSignals ?? []), ...(quoted.extraSignals ?? [])])].sort();
  return {
    ...merged,
    reason,
    ...(matches ? { matches } : {}),
    ...(extraSignals.length > 0 ? { extraSignals } : {}),
  };
}

/**
 * The verdict of `judge`. When push options or settings may have raised a name
 * that the typed words alone don't, the call is judged once more on the typed
 * words and the same script texts. If that verdict holds the call it is the
 * answer, and the names only the first one has go on the record
 * (`extraSignals`). If it allows the call, the first verdict is the answer. If
 * it fails, the call at least asks.
 */
function withTypedNames(options: ToolGuardOptions | undefined, judge: (options: ToolGuardOptions | undefined) => ToolGuardVerdict): ToolGuardVerdict {
  const outer = gitReading;
  const reading = { typedOnly: false, more: false };
  const { shared, again } = answersKept(options);
  try {
    gitReading = reading;
    const full = judge(shared);
    if (!reading.more) return full;
    let typed: ToolGuardVerdict;
    try {
      gitReading = { typedOnly: true, more: false };
      again();
      typed = judge(shared);
    } catch {
      return full.decision === 'block' ? full : heldForTime(withoutPushSignals(full));
    }
    // A block is never released: it stands also when the second verdict asks.
    if (typed.decision === 'allow' || (full.decision === 'block' && typed.decision !== 'block')) return full;
    return full.decision === 'allow' ? typed : withNamesOnRecord(typed, full);
  } finally {
    gitReading = outer;
  }
}

/** `options` whose callbacks repeat their answers once `again` is called, and are asked only for
 *  what they were not asked before. Text answers are repeated in order; a review keeps one
 *  answer per path and text. */
function answersKept(options: ToolGuardOptions | undefined): { shared: ToolGuardOptions | undefined; again: () => void } {
  const resolve = options?.resolveScriptSource;
  const reviewed = options?.isReviewedScript;
  const texts = new Map<string, Array<() => string | null>>();
  const reviews = new Map<string, Map<string, () => boolean>>();
  let repeat = false;
  const shared: ToolGuardOptions = { ...options };
  if (typeof resolve === 'function') {
    shared.resolveScriptSource = (path) => {
      const known = texts.get(path) ?? [];
      if (repeat && known.length > 0) return (known.length > 1 ? known.shift()! : known[0]!)();
      texts.set(path, known);
      try {
        const text = resolve(path);
        known.push(() => text);
        return text;
      } catch (error) {
        known.push(() => { throw error; });
        throw error;
      }
    };
  }
  if (typeof reviewed === 'function') {
    shared.isReviewedScript = (path, text) => {
      const known = reviews.get(path) ?? new Map<string, () => boolean>();
      if (repeat && known.has(text)) return known.get(text)!();
      reviews.set(path, known);
      try {
        const answer = reviewed(path, text);
        known.set(text, () => answer);
        return answer;
      } catch (error) {
        known.set(text, () => { throw error; });
        throw error;
      }
    };
  }
  return { shared: options && shared, again: () => { repeat = true; } };
}

/** `typed` with the names only `full` has on the record, and the higher severity of both. */
function withNamesOnRecord(typed: ToolGuardVerdict, full: ToolGuardVerdict): ToolGuardVerdict {
  const known = [...typed.signals, ...(typed.extraSignals ?? [])];
  const added = [...new Set([...full.signals, ...(full.extraSignals ?? [])])].filter(s => !known.includes(s));
  const out: ToolGuardVerdict = { ...typed, severity: SEVERITY_RANK[full.severity] > SEVERITY_RANK[typed.severity] ? full.severity : typed.severity };
  // The call is not held for its persistence alone.
  if (!full.persistenceLift) delete out.persistenceLift;
  if (added.length === 0) return out;
  return {
    ...withRows(out, added, full.matches, 'found in this command'),
    reason: `${typed.reason} [also: ${added.join(', ')}]`,
    extraSignals: [...new Set([...(typed.extraSignals ?? []), ...added])].sort(),
  };
}

/** `v` with its push signals on the record only. */
function withoutPushSignals(v: ToolGuardVerdict): ToolGuardVerdict {
  const moved = v.signals.filter(isGitPushSignal);
  const signals = v.signals.filter(s => !isGitPushSignal(s));
  if (moved.length === 0) return v;
  return withRows({
    ...v, signals, action: dangerActionFor(signals, v.family), extraSignals: [...new Set([...(v.extraSignals ?? []), ...moved])].sort(),
  }, moved, v.matches, 'found in this command');
}

/** The name of a search program may stand in a command. */
const SEARCHER_RE = /grep|rg|ag|ack/;

/** Whether an addition may apply to one of `texts`, or to one of the commands in
 *  `searches`. It is true when that can't be told. The steps are its own. */
function mayAdd(texts: Iterable<string>, searches: Iterable<string>): boolean {
  const own = newShellReading();
  const otherLanguage = (): boolean => false;
  const names = nameReader(() => own, otherLanguage);
  const inOneLine = (text: string): string => text.replace(/\\\n/g, '');
  try {
    for (const text of texts) {
      if (!mayFillName(text) && !mayFillName(inOneLine(text))) continue;
      if (text.includes('\\\n') || withNamesFilled(text, names) !== text) return true;
    }
    for (const command of searches) {
      if (homeWideSecretSearch(command) !== null) return true;
      if (!SEARCHER_RE.test(command) || !/[<>]/.test(command)) continue;
      const bare = withoutRedirections(command, { read: (text, asBody) => redirectionsIn(text, asBody, own), otherLanguage });
      if (bare && homeWideSecretSearch(bare.text, true) !== null) return true;
    }
  } catch { return true; }
  return own.left < 0;
}

/**
 * `first`, the answer without the additions, with what `second` has, the one with them.
 * `known` and `found` are the names that the findings of each asked for or blocked with.
 *
 * A block of `second` is the answer. When `first` allows, `second` is the answer too, with
 * every name that was found, and what `first` had goes on the record. When both ask,
 * `first` stays as it is; a name that none of its findings had joins its signals, with a
 * row of its own, and all else goes on the record. A call with an added name is released
 * only when every signal is covered. The marks of time and of unread text are no such names.
 */
function withAdded(first: ToolGuardVerdict, known: ReadonlySet<string>, second: ToolGuardVerdict, found: ReadonlySet<string>): ToolGuardVerdict {
  if (second.decision === 'block' || (first.decision === 'allow' && second.decision === 'allow')) return second;
  // A name that `second` only carries, as the record of `first` does, is no find of it.
  const carried = (s: string): boolean => !found.has(s) && first.extraSignals?.includes(s) === true;
  const names = [...new Set([...second.signals.filter(s => !carried(s)), ...found])].filter(s => !OPAQUE_SIGNALS.has(s) && s !== TIME_LIMIT_SIGNAL);
  const row = (signal: string): MatchEvidence => second.matches?.find(m => m.signal === signal) ?? { signal, span: 'found in this command' };
  /** The record `own`, with those of `more` that neither it nor `signals` has. */
  const onRecord = (signals: readonly string[], own: readonly string[], more: readonly string[]): Pick<ToolGuardVerdict, 'extraSignals'> => {
    const others = [...new Set(more)].filter(s => !signals.includes(s) && !own.includes(s));
    const record = others.length > 0 ? [...own, ...others].sort() : own;
    return record.length > 0 ? { extraSignals: [...record] } : {};
  };
  if (first.decision === 'allow') {
    const { extraSignals: beside = [], ...rest } = second;
    const joined = [...names, ...beside.filter(s => s === TIME_LIMIT_SIGNAL)].filter(s => !second.signals.includes(s));
    const signals = [...second.signals, ...joined];
    return {
      ...rest, signals, ...onRecord(signals, [], [...beside, ...carriedNames(first), ...(first.extraSignals ?? [])]), [derivedUnion]: true,
      ...(joined.length > 0 ? { reason: `${second.reason} [also: ${joined.join(', ')}]`, matches: [...(second.matches ?? []), ...joined.filter(s => !second.matches?.some(m => m.signal === s)).map(row)] } : {}),
    };
  }
  const added = names.filter(s => !known.has(s) && !first.signals.includes(s));
  const signals = [...first.signals, ...added];
  const record = onRecord(
    signals, (first.extraSignals ?? []).filter(s => !added.includes(s)), [...second.signals, ...(second.extraSignals ?? []), ...(added.length > 0 ? carriedNames(first) : [])],
  );
  if (added.length === 0) return { ...first, ...record };
  const { persistenceLift: _alone, extraSignals: _before, ...rest } = first;
  void _alone;
  void _before;
  return {
    ...rest, signals, ...record, matches: [...(first.matches ?? []), ...added.map(row)], [derivedUnion]: true,
    severity: SEVERITY_RANK[second.severity] > SEVERITY_RANK[first.severity] ? second.severity : first.severity,
  };
}

/**
 * The verdict of `judge`, with what the additions find (`additions`).
 *
 * The call is judged without them first, by `withTypedNames`. A block is the answer, and
 * so is that verdict when no addition may apply to a text it read. Else the call is
 * judged once more with the additions, on the same texts, and in the way that gave the
 * first answer: on the typed words only, or with the push options and settings. This is
 * the only place where the additions are switched on, and `withAdded` the only one
 * where the two answers meet, so an addition never takes part in choosing the reason
 * that holds the call without it.
 *
 * The second judgement starts only within the time set for it above. When it doesn't
 * start, or fails, what it had found until then counts. `settle` is given an answer and
 * the phases of a judgement; what only the phases of the second one add to the record
 * goes there and nowhere else. A judgement inside another one is judged as that one is.
 */
function withAdditions(
  options: ToolGuardOptions | undefined,
  judge: (options: ToolGuardOptions | undefined, phases: AddedPhase[], texts?: Set<string>) => ToolGuardVerdict,
  settle: (v: ToolGuardVerdict, phases: readonly AddedPhase[]) => ToolGuardVerdict,
): ToolGuardVerdict {
  const phases: AddedPhase[] = [];
  if (additions) {
    additions.noted = true;
    return settle(withTypedNames(options, shared => judge(shared, phases)), phases);
  }
  const { shared, again } = answersKept(options);
  const texts = new Set<string>();
  const reads = typeof shared?.resolveScriptSource === 'function';
  const noting: ToolGuardOptions | undefined = !reads ? shared : {
    ...shared,
    resolveScriptSource: path => {
      const text = shared!.resolveScriptSource!(path);
      if (typeof text === 'string') texts.add(text);
      return text;
    },
  };
  const answers: ToolGuardVerdict[] = [];
  const without: Additions = { on: false, noted: false, searches: new Set(), found: new Set() };
  const git = gitReading;
  try {
    additions = without;
    const first = withTypedNames(noting, o => {
      const v = judge(o, phases, texts);
      answers.push(v);
      return v;
    });
    if (__additionsForTest.off || first.decision === 'block' || !(without.noted || mayAdd(texts, without.searches))) return settle(first, phases);
    const later: AddedPhase[] = [];
    const found = new Set<string>();
    let second: ToolGuardVerdict | undefined;
    if (__furtherJudgingForTest.now() - without.startedAt! <= (reads ? FIRST_ANSWER_LIMIT_MS : NO_READER_FIRST_ANSWER_LIMIT_MS)) {
      try {
        additions = { on: true, noted: true, searches: new Set(), found, startedAt: without.startedAt };
        gitReading = { typedOnly: answers.length > 1 && first !== answers[0], more: false };
        again();
        __additionsForTest.judging?.();
        second = judge(shared, later);
      } catch { /* it is held for time below */ }
    }
    additions = without;
    const plain = settle(first, phases);
    const both = withAdded(plain, without.found, second ?? (reads ? heldForTime(first) : heldForOwnText(first)), found);
    const v = first.decision === 'allow' ? settle(both, phases) : both;
    const more = settle(v, [...phases, ...later]);
    return more === v ? v : { ...v, extraSignals: more.extraSignals };
  } finally {
    additions = null;
    gitReading = git;
  }
}

export function evaluateToolCall(
  toolName: string,
  args: Record<string, unknown> = {},
  config?: IronDomeConfig,
  options?: ToolGuardOptions,
  skipSchema = false,
): ToolGuardVerdict {
  let v = withAdditions(options, (shared, phases, texts) => {
    for (const [, text] of shellArguments(toolName, args, true)) texts?.add(text);
    return inBothOrders(toolName, args, shared, (a, o, order) => judgeInOneOrder(toolName, a, config, o, skipSchema, !texts ? order : {
      ...order,
      commandText: text => { texts.add(text); return order.commandText(text); },
      writtenText: (path, text) => { texts.add(text); return order.writtenText(path, text); },
    }, phases));
  }, skipSchema ? answer => answer : withHostSend);
  v = withSearchFinding(toolName, args, v);
  // A rescan pass: no drift observation. It is intentionally unobserved: it skips
  // `withShadowEffects`, so its verdict carries no shadow record (absent = not
  // observed, #1065).
  if (skipSchema) return v;
  // Contract drift rides ALONGSIDE the verdict and cannot change it. The
  // recursive rescan passes (`skipSchema`) never re-observe: the outer call
  // already did, and a doubled row would double-count in every summary.
  const drift = contractDriftFor(toolName, args);
  if (drift) v = { ...v, contractDrift: drift };
  // #1025: the native-exec observation is attached LAST, to the final
  // verdict, and nothing reads it back — decision, severity and signals are
  // exactly what they were without it. A catastrophic block is terminal and
  // doorless (above), so no store work runs on its path at all.
  if (v.decision === 'block' && v.severity === 'catastrophic') return withShadowEffects(v, toolName, args, options);
  const nativeExec = nativeExecObservation(toolName, args, options);
  return withShadowEffects(nativeExec ? { ...v, nativeExec } : v, toolName, args, options);
}

/** What the derived surfaces draw on together, those of each order of a call and of each
 *  reading of its joined lines. The time
 *  for judging them starts after the command itself is judged. Its credential check takes
 *  from it too, where it reads a text without its redirections or with its lines joined.
 *  Only the limit for a call without a script reader counts from the start of the call. */
interface DerivedBudget {
  callStartedAt: number;
  /** Where the derived surfaces of the last order judged started. */
  derivedFrom?: number;
  derivedMs: number;
  derivedSteps: number;
  /** `ShellReading.asShell` of the derived surfaces. */
  derivedAsShell: Set<string>;
  /** `ShellReading.asPython` of the derived surfaces. */
  derivedAsPython: Map<string, boolean>;
  /** Set while a derived surface is judged: what is read for it draws on these steps. */
  derivedShell?: ShellReading;
  /** The command itself, without its derived surfaces, ran out of time in the last order judged. */
  timeSpent: boolean;
  /** `ShellReading.startedAt`, for the derived surfaces of the joined lines too. */
  joinedFrom?: number;
}

/** A shell reading for the derived surfaces, on the steps they have left. */
function derivedReading({ derivedSteps, derivedAsShell, derivedAsPython, joinedFrom }: DerivedBudget): ShellReading {
  return {
    ...newShellReading(), left: derivedSteps, asShell: derivedAsShell, asPython: derivedAsPython, ...(joinedFrom === undefined ? {} : { startedAt: joinedFrom }),
  };
}

/** Take the time since the derived surfaces of the last order started, once. */
function chargeDerived(budget: DerivedBudget): void {
  if (budget.derivedFrom !== undefined) budget.derivedMs -= __furtherJudgingForTest.now() - budget.derivedFrom;
  budget.derivedFrom = undefined;
}

/** One order of a call: the steps and the time it has, and how it reads its texts. */
interface CallOrder {
  shell: ShellReading;
  startedAt: number;
  budget: DerivedBudget;
  /** Given each command text of the call, those of its derived surfaces too; what it returns is judged. */
  commandText: (text: string) => string;
  /** The same for a file that the command itself writes. */
  writtenText: (path: string, text: string) => string;
  /** The same for a file the command has read, when a derived surface asks for it. */
  readAgain: (path: string, text: string | null) => string | null;
  /** A text without its redirections, null when it has none: on the steps and the time
   *  of the derived surfaces. Throws when those are spent. */
  bareText: (text: string) => BareText | null;
  /** A text with its lines joined as the shell joins them, likewise. */
  joinedText: (text: string) => string;
  /** The comparisons of each reading of a text without its redirections, for all of the call
   *  together. They take nothing from the steps of the derived surfaces. */
  comparisons: ReadingWork;
}

/** A backslash in front of a line break, or a `|&`. */
const JOINED_RE = /\\\n|\|&/;

/** Where the shell reading finds the redirections and here-documents of `text`. */
function redirectionsIn(text: string, asBody: boolean, shell: ShellReading): ReturnType<RedirectionReader['read']> {
  const redirections = newNotes();
  const trail: ShellTrail = { places: [], documents: [], redirections };
  shellStatements(text, shell, MAX_INLINE_RECURSION, asBody, trail);
  return { notes: redirections, documents: trail.documents };
}

/** The complete answer for the texts of one call, with its derived surfaces, on
 *  the steps of `order.shell`. What it read is left in `phases`. */
function judgeInOneOrder(
  toolName: string,
  args: Record<string, unknown>,
  config: IronDomeConfig | undefined,
  options: ToolGuardOptions | undefined,
  skipSchema: boolean,
  order: CallOrder,
  phases: AddedPhase[],
): ToolGuardVerdict {
  const { shell, startedAt, budget, commandText, bareText, joinedText, comparisons } = order;
  const phase: AddedPhase = { shell, readings: [] };
  phases.push(phase);
  // A rescan pass: no evidence pass (the outer call already ran it, and
  // re-running it here would recurse).
  if (skipSchema) {
    const v = withAddedPhase(inBothReadings(startedAt, options, o => evaluateToolCallCore(toolName, args, config, { ...o, commandText, bareText, joinedText, comparisons }, true), phase), phase);
    budget.timeSpent = v.signals.includes(TIME_LIMIT_SIGNAL);
    return v;
  }

  // The findings are read after every stage and merge below, which choose by
  // `signals`: what they return stays as it is, with names added at the end.
  const findings: ToolGuardVerdict[] = [];
  const known = new Map<string, string | null>();
  const rejectedProcessCall = (v: ToolGuardVerdict): boolean => v.severity === 'dangerous'
    && exactSpecialContractName(toolName) === 'openclaw.process' && !validateToolInput(toolName, args, 'enforce').ok;
  // Typed text of a rejected `process` call that ends at the dangerous tier. It
  // is judged once per reading and only here, so it takes no time from the
  // scripts of the call. A text that blocks an accepted call blocks this one,
  // also when the time of the scripts has run out. A call that is a block
  // already stays as it is.
  const withTypedText = (v: ToolGuardVerdict, comments: CommentReading): ToolGuardVerdict => {
    if (!rejectedProcessCall(v)) return v;
    const block = openclawProcessTextBlock(args);
    if (block) return block;
    const { floors, holds } = openclawProcessTextFindings(args, comments);
    findings.push(...floors, ...holds);
    return v;
  };
  const judged = inBothReadings(
    startedAt, keepReads(options, known), o => gatedVerdict(toolName, args, config, { ...o, findings, commandText, bareText, joinedText, comparisons }), phase, withTypedText,
  );
  const complete = findings.reduce(keepTighteningSignals, judged);
  // What the readings of the added phase found by themselves, beside `findings`.
  const added: ToolGuardVerdict[] = [];
  // The evaluations of the added phase have findings too.
  let v = findings.reduce(keepTighteningSignals, withAddedPhase(complete, phase, a => {
    added.push(withExecPersistence(toolName, args, a));
    return added.at(-1)!;
  }));
  // The answer for the command itself is complete here. What follows only adds
  // to it: the derived surfaces, and what a hold that needs every signal
  // covered also has to list.
  budget.timeSpent = v.signals.includes(TIME_LIMIT_SIGNAL);
  const own = [...findings, ...added];
  const derived: ToolGuardVerdict[] = [];
  v = withDerivedSurfaces(toolName, args, config, keepReads(options, known, order.readAgain), order, v, own, derived);
  return withEveryFinding(v, [...own, ...derived]);
}

/** @internal Test seam: given the typed texts as the second order has them, and
 *  what the second reading failed with; `joined` is given them for the judgement on
 *  the joined lines. Not exported from the package entry. */
export const __redirectionOrderForTest: { judging?: (texts: string[]) => void; joined?: (texts: string[]) => void; failed?: (error: unknown) => void } = {};

/**
 * Judge the call as it is written and, when the guard's reading of its texts finds a
 * redirection in front of or between the words of a command, once more with each one
 * it finds behind its command (`withRedirectionsBehind`), in all of its texts. A command
 * word with a variable whose value is written in the same text is a reason too, unless
 * the first answer is a final block: in that same second judgement it has its value
 * (`withNamesFilled`).
 *
 * The first answer is complete before the second is begun, and the second can
 * only add to it (`mergeOrders`). The second has the steps the first left over,
 * and a time limit of its own from there, like the second comment reading. When
 * the first ran out of time, the second is one evaluation: the typed texts and
 * the first scripts. The derived surfaces belong to each answer, and those of both
 * draw on one `DerivedBudget`: they take no steps from the command itself, also where
 * they are read for redirections. When the second fails or the steps are spent, the first answer stands, and the call at
 * least asks.
 * It judges the script texts the first one was handed, and an operator's review
 * of a script is asked about the text of the file.
 *
 * When one of the texts holds a line join, the call is judged on the readings of its
 * joined lines as well (`onJoinedLines`), which can only add too.
 */
function inBothOrders(toolName: string, args: Record<string, unknown>, options: ToolGuardOptions | undefined, judge: JudgeTexts): ToolGuardVerdict {
  const shell = newShellReading();
  const startedAt = __furtherJudgingForTest.now();
  if (additions) additions.startedAt ??= startedAt;
  const budget: DerivedBudget = {
    callStartedAt: additions?.on ? additions.startedAt! : startedAt, derivedMs: DERIVED_TIME_LIMIT_MS, derivedSteps: shell.left, derivedAsShell: new Set(), derivedAsPython: new Map(), timeSpent: false,
  };
  const typed = new Set<string>();
  const files = new Map<string, string | null>();
  const derived: DerivedTexts = { typed: new Set(), written: [], files: new Map(), later: new Map() };
  const resolve = options?.resolveScriptSource;
  const read = (path: string): string | null => {
    const known = budget.derivedShell ? derived.files : files;
    known.set(path, null);                               // what a resolver that throws leaves behind
    const text = resolve!(path);
    known.set(path, text);
    return text;
  };
  // The documents of a command share its words: they are walked once.
  const languages = new WeakMap<readonly string[], boolean>();
  const otherLanguage = (words: readonly string[]): boolean => {
    let other = languages.get(words);
    if (other === undefined) {
      const base = commandBaseName(words[commandWordIndex(words)] ?? '');
      other = SCRIPT_INTERPRETER.test(base) && langFromInterpreter(base) !== 'sh';
      languages.set(words, other);
    }
    return other;
  };
  /** What `make` gives for a text, on the steps and the time of the derived surfaces. */
  const onDerivedBudget = <T>(known: Map<string, T>, text: string, make: (reader: Pick<RedirectionReader, 'read' | 'otherLanguage'>) => T): T => {
    if (known.has(text)) return known.get(text)!;
    const own = budget.derivedShell ?? derivedReading(budget);
    const from = __furtherJudgingForTest.now();
    const made = make({ read: (t, asBody) => redirectionsIn(t, asBody, own), otherLanguage });
    if (!budget.derivedShell) {
      budget.derivedSteps = own.left;
      budget.derivedMs -= __furtherJudgingForTest.now() - from;
    }
    if (own.left < 0 || budget.derivedMs < 0) throw new Error('no steps or time left');
    known.set(text, made);
    return made;
  };
  const comparisons: ReadingWork = { steps: 0, limit: shell.left };
  const bareTexts = new Map<string, BareText | null>();
  const bareText = (text: string): BareText | null => (/[<>]/.test(text) ? onDerivedBudget(bareTexts, text, reader => withoutRedirections(text, reader)) : null);
  const joinedTexts = new Map<string, string>();
  const joinedText = (text: string): string => (JOINED_RE.test(text) ? onDerivedBudget(joinedTexts, text, reader => withJoinedLines(text, reader)) : text);
  const first = judge(
    args, typeof resolve === 'function' ? { ...options, resolveScriptSource: read } : options,
    {
      shell, startedAt, budget, bareText, joinedText, comparisons,
      commandText: text => { (budget.derivedShell ? derived.typed : typed).add(text); return text; },
      writtenText: (path, text) => { derived.written.push([path, text]); return text; },
      readAgain: (path, text) => { derived.files.set(path, text); return text; },
    },
  );
  const call: JudgedCall = {
    args, options, judge, shell, budget, typed, files, derived, read, contents: shellArguments(toolName, args),
    shared: { budget, bareText, joinedText, comparisons }, otherLanguage,
    moved: { own: new Map(), derived: new Map() }, filled: new Map(), programs: new Map(), startedAt, timeSpent: false,
  };
  const both = judgedAgain(call, first);
  call.contents = shellArguments(toolName, args, true);
  return onJoinedLines(call, both);
}

/** The marked lines of a chain that are judged (`lineJoins`). */
const MAX_MARKED_LINES = 12;
/** What a call with more of them says: it asks for their number, whatever the clock says. */
const MARKED_LINES_REASON = 'this command has more continued lines that can be read in two ways, such as lines with # or //, than the Guard reads '
  + `[rule: ${TIME_LIMIT_SIGNAL}, opaque-script-invocation; fix: put the text in a file or split the command]`;

/**
 * `first` with what the call gives on each reading of its joined lines (`lineJoins`), in
 * all of its texts: as they stand, and with their redirections moved when that changes
 * one. A text with fewer marked lines than the reading's number has reading 0.
 * A block is not judged again, and neither are texts that were judged already. What isn't
 * judged to the end at least asks. The derived surfaces of a reading are found in its own
 * texts, and all of them draw on the one `DerivedBudget` of the call.
 */
function onJoinedLines(call: JudgedCall, first: ToolGuardVerdict): ToolGuardVerdict {
  if (first.decision === 'block' || !textsOf(call).some(t => t.includes('\\\n'))) return first;
  const { shell, budget, derived } = call;
  let v = first;
  const spend = (): void => {
    shell.left -= call.spent?.() ?? 0;
    delete call.spent;
  };
  spend();
  const found = new Map<string, LineJoins | undefined>();
  const joinsOf = (text: string): LineJoins | undefined => {
    if (!found.has(text)) found.set(text, lineJoins(text));
    return found.get(text);
  };
  // A script that only one of these judgements asks for has readings of its own.
  const most = (): number => Math.max(...textsOf(call).map(t => joinsOf(t)?.most ?? -1), -1);
  const judged = new Set<string>();
  // Reading 0, the readings `every` and `all` when a line is marked, and then those with a number.
  for (let n = 0; n <= most() + (most() > 0 ? 2 : 0); n++) {
    if (n > MAX_MARKED_LINES + 2) return heldOnce(v, MARKED_LINES_REASON);
    const m = n < 3 ? ([0, 'every', 'all'] as const)[n]! : n - 2;
    // A text that the command makes has marks of its own: beside `every` for the texts of
    // the call it is judged without any join too.
    for (const made of m === 'every' ? [m, 0] as const : [m]) {
      if (made !== m && !derivedTextsOf(call).some(t => (joinsOf(t)?.most ?? 0) > 0)) continue;
      // Of the texts that only the judgement before this one had, those with a join count.
      for (const [key, [, text]] of derived.later) if (!joinsOf(text)) derived.later.delete(key);
      const own = new Set(ownTextsOf(call));
      const texts = new Map<string, JoinedText>();
      const read = (text: string): JoinedText => {
        let joined = texts.get(text);
        if (!joined) {
          const joins = joinsOf(text);
          if (joins) takeSteps(budget.derivedShell ?? shell, text.length);
          texts.set(text, joined = joins?.reading(own.has(text) ? m : made) ?? { text, joins: [] });
        }
        return joined;
      };
      const ofOwn = [...own].map(t => read(t).text);
      const all = [...ofOwn, ...onDerivedSteps(budget, () => derivedTextsOf(call).map(t => read(t).text))].join('\0');
      if (judged.has(all)) continue;
      judged.add(all);
      for (const moved of [false, true]) {
        if ((m !== 0 || moved) && __furtherJudgingForTest.now() - call.startedAt > FURTHER_TIME_LIMIT_MS) return heldOnce(v);
        v = judgedAgain(call, v, { read, moved });
        if (v.decision === 'block') return v;
        spend();
      }
    }
  }
  return budget.derivedSteps < 0 ? heldOnce(v) : v;
}

/** `v`, which at least asks, and says `why` when it isn't for time. */
function heldOnce(v: ToolGuardVerdict, why?: string): ToolGuardVerdict {
  return v.signals.includes(TIME_LIMIT_SIGNAL) ? v : heldForTime(v, undefined, why);
}

/** One evidence row of a verdict. */
type MatchEvidence = NonNullable<ToolGuardVerdict['matches']>[number];

type JudgeTexts = (args: Record<string, unknown>, options: ToolGuardOptions | undefined, order: CallOrder) => ToolGuardVerdict;

/** The texts and files that only a derived surface has. */
interface DerivedTexts {
  typed: Set<string>;
  written: Array<[path: string, text: string]>;
  files: Map<string, string | null>;
  /** The texts of the derived surfaces of a later judgement, with the path of a file. */
  later: Map<string, [path: string | undefined, text: string]>;
}

/** A call that is judged more than once: its texts, and what the judgements share. */
interface JudgedCall {
  args: Record<string, unknown>;
  options: ToolGuardOptions | undefined;
  judge: JudgeTexts;
  shell: ShellReading;
  budget: DerivedBudget;
  typed: ReadonlySet<string>;
  files: Map<string, string | null>;
  derived: DerivedTexts;
  read: (path: string) => string | null;
  contents: ReturnType<typeof shellArguments>;
  /** What each `CallOrder` has. */
  shared: Pick<CallOrder, 'budget' | 'bareText' | 'joinedText' | 'comparisons'>;
  otherLanguage: RedirectionReader['otherLanguage'];
  /** The texts with their names filled in and their redirections moved. A text of the command itself is moved on its
   *  steps and by the files it reads. The derived surfaces take that over when they read
   *  no other file, and else move it once more on their own steps: neither takes
   *  anything from the other. */
  moved: { own: Map<string, string>; derived: Map<string, string> };
  /** The texts among them with a name filled in, by the text as it was read. */
  filled: Map<string, FilledText>;
  /** The programs of Python without the docstrings that are only text. */
  programs: Map<string, string>;
  /** When the last judgement started, and the steps its own reading took. */
  startedAt: number;
  spent?: () => number;
  /** The command itself ran out of time in one of the judgements. */
  timeSpent: boolean;
}

const stringsIn = (files: Iterable<readonly [path: string | undefined, text: string | null]>): string[] =>
  [...files].flatMap(([, t]) => (typeof t === 'string' ? [t] : []));

function ownTextsOf({ typed, contents, files }: JudgedCall): string[] {
  return [...typed, ...contents.map(([, text]) => text), ...stringsIn(files)];
}

function derivedTextsOf({ derived }: JudgedCall): string[] {
  return [...derived.typed, ...stringsIn(derived.files), ...stringsIn(derived.written), ...stringsIn(derived.later.values())];
}

const textsOf = (call: JudgedCall): string[] => [...ownTextsOf(call), ...derivedTextsOf(call)];

/** `read`, on the steps of the derived surfaces. */
function onDerivedSteps<T>(budget: DerivedBudget, read: () => T): T {
  const own = budget.derivedShell = derivedReading(budget);
  try { return read(); } finally { budget.derivedSteps = own.left; budget.derivedShell = undefined; }
}

/** What the names of a text are filled from, on the steps of `shell`. */
function nameReader(shell: () => ShellReading, otherLanguage: NameReader['otherLanguage']): NameReader {
  return {
    read: (text, asBody, notes) => {
      const trail: ShellTrail = { places: [], documents: [], redirections: newNotes(), names: notes };
      shellStatements(text, shell(), MAX_INLINE_RECURSION, asBody, trail);
      return trail.documents;
    },
    commandIndex: words => {
      const plain = withPlainWrappers(words);
      const at = commandWordIndex(plain);
      const gone = words.length - plain.length;
      return gone > 0 && plain.findIndex((w, k) => w !== words[k]) <= at ? at + gone : at;
    },
    sshTextIndex: sshCommandIndex,
    otherLanguage,
    spend: steps => takeSteps(shell(), steps),
  };
}

/** A text with its names filled in and its redirections moved, and the words that were
 *  put together from values in it. */
interface FilledText { judged: string; words: ReadonlySet<string>; }

/** How often `span` stands in `text`, with any blanks between its words; `open`: it may end inside a word. */
function timesIn(text: string, span: string, open: boolean): number {
  const plain = text.replace(/\s+/g, ' ');
  let n = 0;
  for (let at = wholeWordAt(plain, span, 0, open); at >= 0; at = wholeWordAt(plain, span, at + 1, open)) n++;
  return n;
}

/** Whether `m` is a find in a word of `filled` that was put together from values in one
 *  of `texts`, and the line of that text it stands on, where that is known. */
function inFilledWord(m: MatchEvidence, texts: readonly string[], filled: ReadonlyMap<string, FilledText>): { line?: number } | undefined {
  const inSpan = (word: string): boolean => wholeWordAt(m.span, word, 0, m.span.length >= SPAN_LENGTH) >= 0;
  for (const text of texts) {
    const f = filled.get(text);
    // A match can begin behind the folder of a program, or at a later word of a value.
    if (!f || ![...f.words].some(w => inSpan(w) || w.split(/\s+/).some(part => inSpan(commandBaseName(part))))) continue;
    const open = m.span.length >= SPAN_LENGTH || timesIn(f.judged, m.span, false) === 0;
    if (timesIn(f.judged, m.span, open) <= timesIn(text, m.span, open)) continue;
    if (m.line === undefined) return {};
    const [lines, judged] = [text.split('\n'), f.judged.split('\n')];
    // A pipeline that is written again puts what follows it on a later line.
    if (judged.length !== lines.length && m.line > judged.findIndex((l, k) => l !== lines[k]) + 1) return {};
    // Of the finds on that line, those that the values add are no words of the call.
    const at = m.line;
    const [asTyped, asFilled] = [lines, judged].map(all => timesIn(all.slice(at - 1).join('\n'), m.span, open) - timesIn(all.slice(at).join('\n'), m.span, open)) as [number, number];
    // The line can be counted from another start, as in a here-document: the find isn't on it in this text.
    if (asFilled === 0) return {};
    // On a line that is written again over several, the two can't be compared.
    if (asFilled <= asTyped && (judged.length === lines.length || judged[at - 1] === lines[at - 1])) continue;
    return { line: m.line };
  }
  return undefined;
}

/** `first` with what the call gives on its texts with the names of commands filled in and
 *  the redirections moved. With `joined` on that reading of them, and with both only if
 *  `moved` says so. */
function judgedAgain(call: JudgedCall, first: ToolGuardVerdict, joined?: { read: (text: string) => JoinedText; moved: boolean }): ToolGuardVerdict {
  const { args, options, judge, shell, budget, typed, files, derived, read, contents, moved, programs, otherLanguage } = call;
  const resolve = options?.resolveScriptSource;
  const texts = textsOf(call);
  const asRead = (text: string): string => joined?.read(text).text ?? text;
  // A reading that is the text as it is written has its answer already.
  if (joined && shell.left >= 0 && texts.every(t => asRead(t) === t)) return first;
  const final = first.decision === 'block' && first.severity === 'catastrophic';
  if (joined?.moved !== false && !texts.some(t => mayHoldLeadingRedirection(asRead(t)) || (!final && additions?.on && mayFillName(asRead(t))))) return first;
  const timeSpent = call.timeSpent ||= budget.timeSpent;
  chargeDerived(budget);
  const held = (v = first): ToolGuardVerdict => (joined ? heldOnce(v) : timeSpent ? v : heldForTime(v));
  try {
    const reader = {
      read: (text: string, asBody: boolean) => redirectionsIn(text, asBody, budget.derivedShell ?? shell),
      otherLanguage,
      runs: (path: string) => files.has(path) || (budget.derivedShell !== undefined && derived.files.has(path)),
      spend: (steps: number) => takeSteps(budget.derivedShell ?? shell, steps),
    };
    const names = nameReader(() => budget.derivedShell ?? shell, otherLanguage);
    // Names filled in, and then redirections moved. A text with both has the pipelines
    // with a filled name as they are written as well.
    const forSecond = (text: string, other: OtherLanguage): string => {
      const words = new Set<string>();
      const filled = other || !additions?.on ? text : withNamesFilled(text, names, false, words);
      const turned = withRedirectionsBehind(text, other, reader);
      if (filled === text) return turned;
      const judged = withRedirectionsBehind(turned === text ? filled : withNamesFilled(text, names, true), other, reader);
      call.filled.set(text, { judged, words });
      return judged;
    };
    const behind = (text: string, other: OtherLanguage | 'still' = false): string => {
      if (joined?.moved === false || other === 'still') return text;
      const key = `${other}\0${text}`;
      const known = budget.derivedShell && (derived.files.size > 0 || !moved.own.has(key)) ? moved.derived : moved.own;
      if (!known.has(key)) known.set(key, forSecond(text, other));
      return known.get(key)!;
    };
    // A program that only Python runs is read without the docstrings that are only text
    // there. Python joins lines in its own way: a join in code separates two words, one
    // in a comment is none, and one in a string goes.
    const program = (path: string, text: string): string => {
      if (!joined || !isPythonOnly(budget.derivedShell ?? shell, path)) return text;
      if (!programs.has(text)) {
        takeSteps(budget.derivedShell ?? shell, text.length);
        const plain = deobfuscateIfs(text);
        programs.set(text, blankPythonDocstrings(blankInterpreterComments(plain, 'python'), 'python', text, plain));
      }
      return programs.get(text)!;
    };
    // A program of another language that is a shell text here: first the redirections in
    // its strings are moved, and then those of that whole text.
    const ofFile = (path: string, written: string): string => {
      const text = program(path, written);
      if (!isOtherLanguage(path, text)) return behind(asRead(text));
      const strings = behind(asRead(text), true);
      return (budget.derivedShell ?? shell).asShell.has(path) ? behind(strings) : strings;
    };
    /** The text of each file that was handed on, by its path and the text it was handed on as. */
    const asWritten = new Map<string, string>();
    /** The program whose reading was handed on, by the path and the text of the file. */
    const handedOn = new Map<string, string>();
    const handOn = (path: string, text: string): string => {
      const out = ofFile(path, text);
      asWritten.set(`${path}\0${out}`, text);
      if (joined) handedOn.set(`${path}\0${text}`, program(path, text));
      return out;
    };
    // On the joined lines the text of a file that the command writes is found in a reading of
    // the command. The file as it is written is handed on for it, when it has that reading.
    // Without one, and when the command doesn't hold the text as it stands, no review is asked.
    const notAsWritten = new Set<string>();
    const handOnWritten = (path: string, text: string): string => {
      if (!joined) {
        derived.later.set(`${path}\0${text}`, [path, text]);
        return handOn(path, text);
      }
      const known = derived.written.find(([p, t]) => {
        if (p !== path) return false;
        const reading = asRead(t);
        return reading === text || behind(reading) === text || behind(reading, 'written') === text || ofFile(path, t) === text;
      });
      if (known) return handOn(path, known[1]);
      derived.later.set(`${path}\0${text}`, [path, text]);
      const out = handOn(path, text);
      if (![...typed].some(t => t.includes(text))) notAsWritten.add(`${path}\0${out}`);
      return out;
    };
    const moves = [
      ...[...typed].map(t => () => behind(asRead(t)) !== asRead(t)),
      ...contents.map(([, t, other]) => () => behind(asRead(t), other) !== asRead(t)),
      ...[...files].map(([path, t]) => () => typeof t === 'string' && ofFile(path, t) !== asRead(program(path, t))),
    ];
    // On the joined lines every text is read here, before the judgement.
    const found = joined ? moves.filter(f => f()).length > 0 : moves.some(f => f());
    if (shell.left < 0) return held();
    if (!found && joined?.moved !== false) {
      // The derived texts have steps of their own, and one that fails is passed over.
      const own = budget.derivedShell = derivedReading(budget);
      const from = __furtherJudgingForTest.now();
      const moves = (change: () => boolean): boolean => {
        if (own.left < 0 || __furtherJudgingForTest.now() - from > budget.derivedMs) return false;
        try { return change(); } catch { return false; }
      };
      const movesIn = ([path, t]: readonly [string | undefined, string | null]): boolean => typeof t === 'string'
        && moves(() => (path === undefined ? behind(asRead(t)) !== asRead(t) : ofFile(path, t) !== asRead(program(path, t))));
      const foundDerived = [...derived.typed].some(t => movesIn([undefined, t]))
        || [...derived.files, ...derived.written, ...derived.later.values()].some(movesIn);
      budget.derivedSteps = own.left;
      budget.derivedShell = undefined;
      budget.derivedMs -= __furtherJudgingForTest.now() - from;
      if (own.left < 0 || budget.derivedMs < 0) return held();
      if (!foundDerived) return first;
    }
    __redirectionOrderForTest[joined ? 'joined' : 'judging']?.([...typed].map(t => behind(asRead(t))));
    const reviewed = options?.isReviewedScript;
    // The judgements on the joined lines belong to the one before them.
    if (!joined) call.startedAt = timeSpent ? TIME_SPENT : __furtherJudgingForTest.now();
    const startedAt = timeSpent ? TIME_SPENT : call.startedAt;
    const given = shell.left;
    const steps: ShellReading = { ...newShellReading(), left: given, asShell: shell.asShell, asPython: shell.asPython, ...(joined ? { startedAt } : {}) };
    call.spent = () => given - steps.left;
    budget.joinedFrom = joined && startedAt;
    const second = judge(
      contents.length === 0 ? args : { ...args, ...Object.fromEntries(contents.map(([key, t, other]) => [key, behind(asRead(t), other)])) },
      {
        ...options,
        ...(typeof resolve !== 'function' ? {} : {
          resolveScriptSource: (path: string) => {
            // A file is read once. One that the command itself runs too is a file of the command.
            if (!files.has(path) && !derived.files.has(path)) read(path);
            else if (!files.has(path) && !budget.derivedShell) files.set(path, derived.files.get(path)!);
            const text = files.has(path) ? files.get(path)! : derived.files.get(path)!;
            return typeof text === 'string' ? handOn(path, text) : text;
          },
        }),
        ...(typeof reviewed !== 'function' ? {} : {
          isReviewedScript: (path: string, text: string) => !notAsWritten.has(`${path}\0${text}`) && reviewed(path, asWritten.get(`${path}\0${text}`) ?? text),
        }),
      },
      {
        ...call.shared, shell: steps, startedAt,
        commandText: text => {
          if (budget.derivedShell && !typed.has(text) && !derived.typed.has(text)) derived.later.set(text, [undefined, text]);
          return behind(asRead(text));
        },
        writtenText: handOnWritten,
        // The text of the file as it is, moved for the derived surface.
        readAgain: path => {
          const text = files.has(path) ? files.get(path) : derived.files.get(path);
          return typeof text === 'string' ? handOn(path, text) : null;
        },
      },
    );
    const typedTexts = [...typed, ...derived.typed, ...contents.map(([, t]) => t)];
    const sources = sourceTexts([...files, ...derived.files, ...derived.written]);
    const both = mergeOrders(first, inWrittenText(
      second, typedTexts.join('\n'), sources, joined && ((path, text) => joined.read(handedOn.get(`${path}\0${text}`) ?? text)),
      call.filled.size === 0 ? undefined : m => inFilledWord(m, sources.get(m.source ?? '')?.map(t => asRead(program(m.source!, t))) ?? typedTexts.map(asRead), call.filled),
    ));
    // A script that only the second judgement asked for draws on the steps as well.
    return shell.left < 0 ? held(both) : both;
  } catch (error) {
    __redirectionOrderForTest.failed?.(error);
    return held();
  }
}

/** The name of a shell: `sh`, `bash`, `tcsh`, `fish`, `ksh93`, `bash-5.2`, `my-bash`. */
const SHELL_NAME_RE = /(?:^|-)[a-z]*sh(?![a-z])|^(?:nu|rc|es|oil)$/i;
/** The plain name of a shell, with or without its version: the whole name, by a list. */
const PLAIN_SHELL_RE = /^(?:(?:r?ba|da|a|r?z|r?k|mk|lk|pdk|ok|lok|ya|po|t?c|fi|o|y|elvi|xon|pw)?sh|powershell|nu|rc|es|oil)(?:-?\d[\d.]*)?$/i;
/** The name of a program in another language, whose strings are read (`stringsOf`), with or
 *  without its version. */
const OTHER_NAME_RE = /^(?:pythonw?|pypy|uv|node(?:js)?|deno|bun|tsx|ts-node(?:-(?:cwd|esm|script|transpile-only))?|ruby|perl|php(?:-cgi)?)(?:-?v?\d[\d.]*t?)?$/;

/** How the `#!` line of a text is classed, from the names on it. This does not work out
 *  what the line really runs. A listed shell name anywhere on the line classes the text
 *  as a shell text, also when it is the value of an option. A name that looks like a
 *  shell's counts too, unless the name of a program in another language stands in front
 *  of it. An assignment (`A=b`, `--a=b`) is passed over, except for the value of
 *  `--split-string`. A blank or an empty line can stand in front, as in the text of an
 *  Edit. */
function shebangLanguage(text: string): 'shell' | 'other' | undefined {
  const line = /^\uFEFF?\s*#!([^\n]*)/.exec(text)?.[1] ?? '';
  let other = false;
  for (const written of line.replace(/["']/g, '').split(/\s+/)) {
    const word = written.replace(/^(?:-\w*S|--split-string=)/, '');
    if (/^[^/]*=/.test(word)) continue;
    const name = commandBaseName(word);
    if (PLAIN_SHELL_RE.test(name) || (!other && SHELL_NAME_RE.test(name))) return 'shell';
    other ||= OTHER_NAME_RE.test(name);
  }
  return other ? 'other' : undefined;
}

/** Paths that are treated as files a shell reads, also with a `#!` line of another
 *  language: a shell's extension, a name that begins with a dot (`.kshrc`), `zshrc`,
 *  `bash_profile`, `zlogin` and the like, a file in a folder such as `profile.d`, and
 *  everything below a folder `etc`. The extension of a program goes first
 *  (`isOtherLanguage`). */
const SHELL_FILE_RE = /(?:^|[\\/])(?:etc[\\/]|(?:[^\\/]*\.(?:[a-z]{0,8}sh|nu)|\.[^\\/]*|[\w.]*sh(?:rc|env)|bash_(?:profile|login|logout|aliases)|z(?:profile|login|logout)|[\w.]*(?:sh(?:rc|env)|profile)\.d[\\/][^\\/]*)$)/i;

/** Whether a file is treated as a program of another language: a name that is or looks
 *  like a shell's on the `#!` line decides first, then the extension, then the name of
 *  another language on the `#!` line. */
function isOtherLanguage(path: string, text: string): boolean {
  const language = shebangLanguage(text);
  if (language === 'shell') return false;
  return langFromPath(path) !== 'sh' || /\.[jt]sx$/i.test(path)
    || (language === 'other' && text.startsWith('#!') && !SHELL_FILE_RE.test(path));
}

/** The arguments beside the command that hold a script or typed shell text, each
 *  with whether it is a program of another language. With `memory` those for a memory
 *  or instruction file too, whose redirections stay where they are. */
function shellArguments(toolName: string, args: Record<string, unknown>, memory = false): Array<[key: string, text: string, other: OtherLanguage | 'still']> {
  const strings = (keys: Iterable<string>): Array<[string, string]> =>
    [...keys].flatMap((k): Array<[string, string]> => (typeof args?.[k] === 'string' ? [[k, args[k] as string]] : []));
  if (exactSpecialContractName(toolName) === 'openclaw.process') return strings(OPENCLAW_PROCESS_PAYLOAD_KEYS).map(([k, t]) => [k, t, false]);
  if (classifyFamily(toolName) !== 'write') return [];
  const path = extractPath(args);
  return strings(WRITE_CONTENT_KEYS).flatMap(([k, t]): ReturnType<typeof shellArguments> => {
    if (isScriptLikeWritePath(path) || writeContentLooksExecutable(t)) return [[k, t, isOtherLanguage(path, t) ? 'written' : false]];
    return memory && isMemoryWritePath(path) ? [[k, t, 'still']] : [];
  });
}

/** `merged`, and when it is an ask and one of the two answers in it is a credential
 *  or derived hold, with the tied signals of both: it is released only when every
 *  signal is covered. */
function withEverySignal(merged: ToolGuardVerdict, ...both: ToolGuardVerdict[]): ToolGuardVerdict {
  if (merged.decision !== 'require_approval' || !both.some(v => v.decision === 'require_approval' && isPhase3Hold(v))) return merged;
  const tied = both.filter(v => v.decision === merged.decision && v.severity === merged.severity);
  return { ...merged, signals: [...new Set([merged, ...tied].flatMap(v => v.signals))], [derivedUnion]: true };
}

/**
 * The answers of both orders as one, by the rules of `mergeReadings`. A name that
 * has no place in the signals there goes on the record (`extraSignals`): an entry
 * for it must not release what the other names hold. When only the record of the
 * second answer has new names, they join the record, and nothing else changes.
 */
function mergeOrders(first: ToolGuardVerdict, second: ToolGuardVerdict): ToolGuardVerdict {
  if (second.signals.every(s => first.signals.includes(s)) && !decidesHarder(second, first)) {
    const known = [...first.signals, ...(first.extraSignals ?? [])];
    const added = (second.extraSignals ?? []).filter(s => !known.includes(s));
    if (added.length === 0) return first;
    return {
      ...withRows(first, added, second.matches, 'found in this command'),
      reason: `${first.reason} [also: ${added.join(', ')}]`,
      extraSignals: [...new Set([...(first.extraSignals ?? []), ...added])].sort(),
    };
  }
  const merged = withEverySignal(mergeReadings(first, second), first, second);
  const beside = [...(merged.extraSignals ?? []), ...first.signals, ...second.signals].filter(s => !merged.signals.includes(s));
  const { extraSignals: _before, ...rest } = merged;
  void _before;
  return beside.length > 0 ? { ...rest, extraSignals: [...new Set(beside)].sort() } : rest;
}

/** Where `word` stands in `text` from `from` on, and not inside another word; `open`:
 *  its end may be cut off. */
function wholeWordAt(text: string, word: string, from = 0, open = false): number {
  const inWord = (k: number): boolean => /\w/.test(text[k] ?? ' ');
  let at = word === '' ? -1 : text.indexOf(word, from);
  while (at >= 0 && ((/^\w/.test(word) && inWord(at - 1)) || (!open && /\w$/.test(word) && inWord(at + word.length)))) at = text.indexOf(word, at + 1);
  return at;
}

/** The texts of each path, in the order given. */
function sourceTexts(files: ReadonlyArray<readonly [path: string, text: string | null]>): Map<string, string[]> {
  const texts = new Map<string, string[]>();
  for (const [path, text] of files) {
    if (typeof text !== 'string') continue;
    const known = texts.get(path);
    if (!known) texts.set(path, [text]);
    else if (!known.includes(text)) known.push(text);
  }
  return texts;
}

/** `v` with its excerpts and lines looked up by their words in the call and its scripts.
 *  Of several texts of one path that one is taken which has the excerpt as a whole at that
 *  line, else as a whole behind it, else the first with the words from that line on. Words that
 *  stand there more than once can give another place than the one that was judged, and
 *  an excerpt that isn't found becomes `found in this command`. `readingOf` gives the text
 *  that was judged for a text of a path: the text is chosen by it, and its joins give the
 *  first line in the file, and how many more were joined to it. `filledAt` is there when a
 *  name was filled in: an excerpt that it gives an answer for is `found in this command`, on
 *  the line it gives, and its words are looked up nowhere. @internal Exported for tests. */
export function inWrittenText(
  v: ToolGuardVerdict, typed: string, files: ReadonlyMap<string, readonly string[]>, readingOf?: (path: string, text: string) => JoinedText,
  filledAt?: (m: MatchEvidence) => { line?: number } | undefined,
): ToolGuardVerdict {
  let { reason } = v;
  const inText = (m: MatchEvidence): MatchEvidence => {
    const filled = filledAt?.(m);
    const cut = m.span.length >= SPAN_LENGTH;
    const [first = '', ...tail] = m.span.split(' ');
    const texts = m.source === undefined ? undefined : files.get(m.source);
    const fromLine = (t: string): string => (m.line === undefined ? t : t.split('\n').slice(m.line - 1).join('\n'));
    /** Where the excerpt stands as a whole: 0 at the line, 1 behind it, 2 nowhere. */
    const wholeIn = (t: string): number => {
      const from = fromLine(t);
      const at = wholeWordAt(from.replace(/\s+/g, ' '), [first, ...tail].join(' '), 0, cut);
      return at < 0 ? 2 : m.line === undefined || at < from.split('\n', 1)[0]!.replace(/\s+/g, ' ').length ? 0 : 1;
    };
    const holdsWords = (t: string): boolean => {
      const from = fromLine(t);
      return [first, ...tail].every((word, k) => wholeWordAt(from, word, 0, cut && k === tail.length) >= 0);
    };
    const judgedAs = (t: string): string => (m.source === undefined ? undefined : readingOf?.(m.source, t).text) ?? t;
    const bestText = (all: readonly string[]): string | undefined => {
      const whole = all.map(t => wholeIn(judgedAs(t)));
      return all[whole.indexOf(0)] ?? all[whole.indexOf(1)] ?? all.find(t => holdsWords(judgedAs(t)));
    };
    const ofPath = (texts && texts.length > 1 ? bestText(texts) : undefined) ?? texts?.[0];
    const text = ofPath ?? typed;
    let { span, line } = m;
    let more = 0;
    if (ofPath !== undefined && m.line !== undefined && readingOf) {
      const { joins } = readingOf(m.source!, ofPath);
      line = m.line + joins.filter(j => j < m.line!).length;
      more = joins.filter(j => j === m.line).length;
    }
    // On the joined lines a file can be one that no text as written has: it has no line then.
    if ((ofPath === undefined && m.source !== undefined && readingOf) || (filled && filled.line === undefined)) line = undefined;
    const asIs = text.replace(/\s+/g, ' ').includes([first, ...tail].join(' '));
    // A quote or bracket in front can have a redirection between it and the word.
    const head = asIs ? first : first.replace(/^["'`({[]/, '');
    if (filled) {
      span = 'found in this command';
    } else if (!asIs) {
      const open = (k: number): boolean => cut && k === tail.length;
      let start = wholeWordAt(text, head, 0, open(0));
      if (start < 0) {
        span = 'found in this command';
      } else {
        let end = start + head.length;
        for (const [k, word] of tail.entries()) {
          const at = wholeWordAt(text, word, end, open(k + 1));
          if (at < 0) continue;
          // The last one in front of the second word begins the excerpt.
          for (let next = k === 0 ? start : -1; next >= 0 && next < at; next = wholeWordAt(text, head, next + 1)) start = next;
          end = at + word.length;
        }
        span = fmtSpan(text.slice(start, end));
      }
    }
    if (line !== undefined && !filled) {
      const lines = text.split('\n');
      const has = (l: string): boolean => wholeWordAt(l, head, 0, cut && tail.length === 0) >= 0;
      const at = lines.slice(line - 1, line + 19 + more).findIndex(has);
      if (at > 0) line += at;
      // A pipeline that is written again puts what follows it on a later line.
      else if (at < 0 && filledAt) line = Math.min(line, lines.slice(0, line).map(has).lastIndexOf(true) + 1 || lines.length);
    }
    reason = reason.replace(`matched: "${m.span}"`, () => `matched: "${span}"`);
    if (line !== m.line) reason = reason.replace(`${m.source}:${m.line}`, () => (line === undefined ? m.source! : `${m.source}:${line}`));
    const shown = { ...m, span, ...(line === undefined ? {} : { line }) };
    if (line === undefined) delete shown.line;
    return shown;
  };
  const matches = v.matches?.map(inText);
  const lift = v.persistenceLift?.matches?.map(inText);
  return {
    ...v, ...(matches ? { matches } : {}), ...(lift ? { persistenceLift: { ...v.persistenceLift!, matches: lift } } : {}), reason,
  };
}

const hostSendReader = (own: ShellReading): HostSendReader =>
  ({ statements: t => statementsOf(t, own), commandAt: commandWordIndex, sensitive: p => SENSITIVE_PATH_RE.test(p), spend: n => takeSteps(own, n) });

/** Whether `command` itself sends a sensitive file to an outside host named without
 *  a URL. The approval card asks: the name alone can stand for another send. */
export function sendsToNamedHost(command: string): boolean {
  const own = newShellReading();
  try {
    return outsideHostIn(command, hostSendReader(own)) !== null && own.left >= 0;
  } catch {
    return false;
  }
}

/**
 * `v`, and when it is an ask for a sensitive path in a call that sends a
 * sensitive file to an outside host named without a URL (`host-sends.ts`), with
 * `external-egress` on its record (`extraSignals`), so that the approval prompt
 * says so (#662).
 *
 * It comes once, after every stage and the merge of both orders, on the command and
 * the shell scripts that either order read (`phases`). The texts of derived surfaces
 * are not among them. `signals`, the decision and the action are those of `v`. It
 * has a step budget of its own. When that is spent, or the reading fails, `v` stays
 * as it is.
 */
function withHostSend(v: ToolGuardVerdict, phases: readonly AddedPhase[]): ToolGuardVerdict {
  const signal = 'external-egress';
  if (v.decision !== 'require_approval' || v.family !== 'exec' || !v.signals.includes('touch-sensitive-path')
      || v.signals.includes(signal) || v.extraSignals?.includes(signal)) return v;
  const own: ShellReading = { ...newShellReading(), ...(phases[0] ? { texts: phases[0].shell.texts } : {}) };
  const reader = hostSendReader(own);
  try {
    const texts = new Set<string>();
    /** The here-documents of all these texts. */
    const documents = new Set<string>();
    for (const { command, fold } of phases.flatMap(p => p.readings).flatMap(({ reads }) => reads.judged)) {
      texts.add(command);
      const scripts = fold.regions.filter(r => r.lang === 'sh');
      const checked = scripts.length > 0 ? onlyCheckedIn(command, reader) : undefined;
      for (const { sourcePath = '', start, end } of scripts) {
        const isDocument = /^here-document \d+$/.test(sourcePath);
        if (isDocument ? checked!.documents : checked!.files.has(commandBaseName(sourcePath))) continue;
        (isDocument ? documents : texts).add(fold.content.slice(start, end));
      }
    }
    /** What stands in a here-document that no shell of this machine runs. */
    const away = new Set<string>();
    if (documents.size > 0) {
      // Read anew: a text that was kept can be without the statements of its here-documents.
      const apart = newShellReading();
      for (const text of [...texts, ...documents]) statementsAway(text, hostSendReader(apart), away);
      if (apart.left < 0) return v;
    }
    let host: string | null = null;
    for (const text of [...texts, ...documents]) {
      host = outsideHostIn(text, reader, documents.has(text) ? away : undefined);
      if (host !== null || own.left < 0) break;
    }
    if (host === null || own.left < 0) return v;
    return {
      ...v,
      reason: `${v.reason}; also ${buildReason('data is sent to another machine', [signal], fmtSpan(host))}`,
      matches: [...(v.matches ?? []), { signal, span: fmtSpan(host) }],
      extraSignals: [...new Set([...(v.extraSignals ?? []), signal])].sort(),
    };
  } catch {
    return v;
  }
}

/**
 * `v`, and when it is an ask raised by a credential finding or a derived
 * surface, also what `judged` holds: every command field and derived surface of
 * the call. Tied findings and the unread marks of any tier become
 * signals, because such an ask is released only when every signal is covered.
 * Any other verdict is returned as it is: an entry for any one of its signals
 * can release it, so it takes only names that make release harder
 * (`keepTighteningSignals`).
 */
function withEveryFinding(v: ToolGuardVerdict, judged: readonly ToolGuardVerdict[]): ToolGuardVerdict {
  if (v.decision !== 'require_approval' || !isPhase3Hold(v)) return v;
  return judged.reduce(mergeSurfaceVerdicts, v);
}

/** Every stage that can change the verdict of the command itself. The derived
 *  surfaces come after it, in `withDerivedSurfaces`. */
function gatedVerdict(
  toolName: string,
  args: Record<string, unknown>,
  config?: IronDomeConfig,
  options?: CoreOptions,
): ToolGuardVerdict {
  const evidence = commandEvidencePass(toolName, args, config, options);
  // A catastrophic reading of the evidence is terminal and doorless, so the
  // normal path cannot change the answer and is not run.
  const core = evidence?.severity === 'catastrophic'
    ? evidence
    : keepFinished(evaluateToolCallCore(toolName, args, config, options, false), options);
  options?.findings?.push(core);
  const v = evidence && outranks(evidence, core) ? evidence : core;
  return withFinalStages(toolName, args, v, evidence?.signals.includes('command-evidence-unscannable') === true);
}

/** The stages after the surfaces of a call are merged into `v`. `unscannable`:
 *  the command evidence was not read in full. */
function withFinalStages(
  toolName: string,
  args: Record<string, unknown>,
  v: ToolGuardVerdict,
  unscannable: boolean,
): ToolGuardVerdict {
  // The evidence walk ran out of budget. Whichever verdict won the merge, the
  // bag was never read in full, so the reason codes that make it non-widenable
  // on every plane have to survive the merge — an equal-rank `core` answer
  // (a schema rejection, a `sudo` the walk did reach) would otherwise carry the
  // call through `autoApprove` or advisory mode as if the guard had read it.
  if (unscannable) v = withUnscannableSignals(v);
  // SCN-010 PR B (G1 + G2): a memory write the guard would ALLOW is screened
  // for a standing directive. Apart from the holds below, only an allow is
  // touched: a block or an existing card on the same call (catastrophic write
  // content, a dangerous write-content hit, a path-tier rule, a schema
  // rejection) is left exactly as it is, so this can only add an approval gate.
  if (v.decision === 'allow') {
    const sink = memoryDirectiveSinkVerdict(toolName, args);
    // An allow can still carry the unscanned reason codes; they keep the bag
    // non-widenable on every plane, so they ride onto the card.
    if (sink) v = v.signals.includes('command-evidence-unscannable') ? withUnscannableSignals(sink) : sink;
  } else if (v.decision === 'require_approval' && isPhase3Hold(v)) {
    // A credential or derived hold says nothing about the memory text, so the
    // screen runs beside it and a directive joins the card.
    const sink = memoryDirectiveSinkVerdict(toolName, args);
    if (sink) v = { ...mergeSurfaceVerdicts(v, sink), reason: `${v.reason}; also ${sink.reason}` };
  }
  // OpenClaw 2026.12.x `exec.durable` / 2026.12.9+ `exec.background`: the
  // command is set up to outlive the turn and a Gateway restart. Raise-only;
  // see `withExecPersistence`.
  v = withExecPersistence(toolName, args, v);
  // read-secret-file (Option B): the read-path finding is applied ONCE, for
  // every family, after every baseline stage that can change the verdict (the
  // core/evidence selection, the memory sink and the exec persistence gate
  // above), so the card only ever adds to main's verdict. The stages below
  // attach metadata only. An over-budget or wrong-typed path input is held as
  // unscannable.
  const readFinding = readPathFinding(toolName, args);
  if (readFinding?.unscannable) v = withUnscannableReadPaths(toolName, v);
  else if (readFinding?.card) v = mergeReadPathCard(v, readFinding.card);
  return v;
}

/**
 * Judge a call on the first part of its scripts and, only when that part left
 * something behind, on the further scripts, one group per evaluation (see
 * `foldScriptSources`). Every evaluation runs every stage that can change a
 * verdict, so the first one is exactly the verdict of the narrow limits,
 * whichever command surface, gate or card it came from. The groups' verdicts
 * are merged into one, and that one with the first, at the end.
 *
 * A block does not end the judging, so what the later groups add is recorded
 * too. Each evaluation either judges a new group or is the last, and the
 * number of groups is bounded by the scripts read.
 *
 * The first evaluation is never cut. A further file is read, and a further
 * group started, only within FURTHER_TIME_LIMIT_MS; for a group that counts
 * the slowest one so far. A group still under way when the time is used up is
 * stopped at its next check and counts as not judged; what the other groups
 * found is kept. When the clock leaves a script unread or unjudged, the answer
 * is the strongest one found, and at least an ask. With `phase`, what was judged
 * is kept there for `withAddedPhase`.
 *
 * With `derivedLimit` the same is done for a derived surface of a call (see
 * `withDerivedSurfaces`), under that limit. It then holds for the first
 * evaluation too.
 */
function withFurtherScripts(
  startedAt: number,
  options: ToolGuardOptions | undefined,
  judge: (options: CoreOptions) => ToolGuardVerdict,
  phase?: AddedPhase,
  derivedLimit?: number,
): ToolGuardVerdict {
  const evaluate = (o: CoreOptions): ToolGuardVerdict => {
    if (derivedLimit === undefined) __furtherJudgingForTest.evaluated?.();
    return judge(o);
  };
  const resolve = options?.resolveScriptSource;
  const elapsed = (): number => __furtherJudgingForTest.now() - startedAt;
  const reads: ScriptReads = {
    further: false, folds: new Map(), round: 0, progressed: false, elapsed, outOfTime: false, finished: [],
    shell: phase?.shell ?? newShellReading(), judged: [],
    limit: derivedLimit ?? FURTHER_TIME_LIMIT_MS, derived: derivedLimit !== undefined,
  };
  const scoped: CoreOptions = {
    ...(typeof resolve === 'function' ? { resolveScriptSource: callScopedResolver(resolve, reads) } : {}),
    isReviewedScript: options?.isReviewedScript,
    scriptReads: reads,
  };
  const first = evaluate(scoped);
  if (derivedLimit === undefined) __furtherJudgingForTest.first?.(first);
  const again = (): ToolGuardVerdict => evaluate(scoped);
  const answer = judgeFurtherPart(first, reads, again);
  phase?.readings.push({ reads, again, took: elapsed() });
  return reads.outOfTime ? heldForTime(answer) : answer;
}

/** What the added phase of one outer call works on: its one step budget, and
 *  each comment reading that was judged, with how to evaluate it again. */
interface AddedPhase {
  shell: ShellReading;
  readings: Array<{ reads: ScriptReads; again: () => ToolGuardVerdict; took: number }>;
}

/**
 * `complete`, the answer of both comment readings, with what the shell's own
 * rules read in the texts of both: the scripts only they name, then
 * `withAddedReadings`. It runs once per call, on the steps of `phase.shell`
 * (`SHELL_READING_STEPS`) and the time that is left of the slower reading. A block
 * or a time stop is the answer already, and nothing is added to it. A fault, or
 * a spent budget, costs `complete` nothing: the rest counts as unread, and the
 * call asks. `settle` is applied to what `withAddedReadings` found.
 */
function withAddedPhase(
  complete: ToolGuardVerdict,
  { shell, readings }: AddedPhase,
  settle: (added: ToolGuardVerdict) => ToolGuardVerdict = v => v,
): ToolGuardVerdict {
  if (complete.decision === 'block' || complete.signals.includes(TIME_LIMIT_SIGNAL)) return complete;
  const last = readings.at(-1)!;
  // Some readings below have no look at the clock, so a derived surface looks first.
  if (last.reads.derived && last.reads.elapsed() > last.reads.limit) return heldForTime(complete);
  const sinceLast = last.reads.elapsed;
  const ahead = Math.max(...readings.map(r => r.took)) - last.took;
  const elapsed = (): number => sinceLast() + ahead;
  const outOfTime = (): boolean => readings.some(({ reads }) => reads.outOfTime);
  let answer = complete;
  addReading('scripts', shell, () => {
    for (const { reads, again } of readings) {
      reads.elapsed = elapsed;
      // The scripts of one round are judged in full before the next are found.
      for (;;) {
        if (outOfTime()) return;
        const part = [...reads.folds.values()].filter(f => f.readShellOnly !== undefined);
        if (part.length === 0) break;
        for (const f of part) {
          Object.assign(f, { readFurther: f.readShellOnly, readShellOnly: undefined, groups: undefined, at: -1, round: 0 });
        }
        answer = judgeFurtherPart(answer, reads, again);
      }
    }
  });
  if (outOfTime()) return heldForTime(withNamesOf(complete, answer));
  try {
    const added = withAddedReadings(answer, shell, readings.flatMap(({ reads }) => reads.judged));
    if (added) answer = mergeFurtherVerdict(answer, [settle(added)]);
  } catch {
    shell.left = -1;
  }
  answer = withNamesOf(complete, answer);
  if (shell.left < 0) return heldForTime(answer);
  return withDocuments(answer, { shell, readings }, elapsed, settle);
}

/**
 * `before`, the answer of everything above, with the here-documents that a shell
 * may run (`readTrail`), judged as scripts beside the call. It has only the time
 * and the steps the rest left over, so it can take nothing from `before`, and it
 * can only add to it. The `quoted` reading, when there is one, is the last and
 * goes first: it holds all the text the other one holds.
 */
function withDocuments(
  before: ToolGuardVerdict,
  { shell, readings }: AddedPhase,
  elapsed: () => number,
  settle: (added: ToolGuardVerdict) => ToolGuardVerdict,
): ToolGuardVerdict {
  if (before.decision === 'block') return before;
  let answer = before;
  for (const { reads, again } of [...readings].reverse()) {
    reads.elapsed = elapsed;
    const judgedBefore = reads.judged.length;
    for (;;) {
      const part = [...reads.folds.values()].filter(f => f.readDocuments !== undefined);
      if (part.length === 0 || shell.left < 0 || reads.outOfTime) break;
      const holding = part.filter(f => f.mayHoldDocuments!());
      for (const f of holding) Object.assign(f, { readFurther: f.readDocuments, groups: undefined, at: -1, round: 0 });
      for (const f of part) f.readDocuments = undefined;
      if (holding.length > 0) addReading('documents', shell, () => { answer = judgeFurtherPart(answer, reads, again); });
    }
    try {
      const added = withAddedReadings(answer, shell, reads.judged.slice(judgedBefore));
      if (added) answer = mergeFurtherVerdict(answer, [settle(added)]);
    } catch {
      shell.left = -1;
    }
    answer = withNamesOf(before, answer);
    if (reads.outOfTime || shell.left < 0) return heldForTime(answer);
  }
  return answer;
}

/** `v`, and when it is a block, with every signal and every row of `before`: a
 *  block has no release, so no name on it can weaken it. */
function withNamesOf(before: ToolGuardVerdict, v: ToolGuardVerdict): ToolGuardVerdict {
  if (v.decision !== 'block') return v;
  const block = { ...v, signals: [...new Set([...v.signals, ...before.signals])] };
  return withRows(block, (before.matches ?? []).map(m => m.signal), before.matches, 'found in the first scripts');
}

/** The readings that only add to the answer the guard already has. */
type AddedReading = 'scripts' | 'pip' | 'npx' | 'firewall' | 'sends' | 'documents';

/** Run one added reading while the budget lasts. A fault in it ends the budget:
 *  the call asks, and every answer found so far stays. */
function addReading(name: AddedReading, shell: ShellReading, read: () => void): void {
  if (shell.left < 0) return;
  try {
    __shellReadingForTest.start?.(name);
    read();
  } catch {
    shell.left = -1;
  }
}

/** A file whose first line says that a shell runs it, whatever its name. */
const SHELL_SHEBANG_RE = /^#![^\n]{0,200}\b(?:ba|z|k|da|a)?sh\b/;

/** What one evaluation judged, kept as it was so that keeping it costs nothing. */
interface JudgedSurface {
  family: ToolFamily;
  args: Record<string, unknown>;
  url: string;
  /** What the call itself says (command, path and url), and its command alone. */
  typed: string;
  command: string;
  /** The scripts judged beside it. */
  fold: ScriptFold;
  /** Both together, and the program texts in it. */
  surface: string;
  regions: readonly ScanRegion[];
  /** The content of a file the call writes. */
  written?: true;
  egress: boolean;
  secretSighted: boolean;
  /** The dangerous signals the evaluation found. */
  asked: readonly string[];
  /** It let a firewall call through because it only reads. */
  firewallRead: boolean;
}

/** A question about a text, answered once per text. */
function oncePerText<T>(shell: ShellReading, answer: (text: string) => T): (text: string) => T {
  const known = new Map<string, T>();
  return text => {
    if (!known.has(text)) { takeSteps(shell, text.length >> 2); known.set(text, answer(text)); }
    return known.get(text)!;
  };
}

/** Every text of `surfaces` that a shell runs, each once: what the call itself
 *  says, and the shell scripts judged beside it. */
function shellTextsOf(surfaces: readonly JudgedSurface[], shell: ShellReading): string[] {
  const texts = [...new Set(surfaces.flatMap(s =>
    [s.typed, ...s.fold.regions.filter(r => r.lang === 'sh').map(r => s.fold.content.slice(r.start, r.end))]))];
  return texts.filter(t => takeSteps(shell, 1 + (t.length >> 4)));
}

/**
 * Whether the shell reading agrees that the firewall calls of `s` only read.
 * Where it finds no call at all, the tool is named in text: that agrees when
 * each word that names it only reads as well, taken as commands.
 */
function onlyReadsFirewall(s: JudgedSurface, shell: ShellReading): boolean {
  const texts = shellTextsOf([s], shell);
  const calls = firewallCallsIn(texts.flatMap(t => [...shellArgvs(t, shell, true)]));
  if (calls !== 'none') return calls === 'read';
  const row = DANGEROUS.find(d => d.signal === 'modify-network-firewall')!.re;
  return texts.every(t => !row.test(t) || statementsOf(t, shell).every(({ words }) => words.every(w =>
    !takeSteps(shell, w.length >> 2) || !row.test(w) || firewallCallsIn(plainArgvs(w)) === 'read')));
}

/**
 * What the shell's own reading of the judged texts adds to `answer`, or null:
 * package runs, pip installs, firewall changes, and data sent to an outside
 * address (`send-destinations.ts`). Each text is read once for the whole call,
 * on its one step budget. A block needs nothing added.
 */
function withAddedReadings(answer: ToolGuardVerdict, shell: ShellReading, judged: readonly JudgedSurface[]): ToolGuardVerdict | null {
  if (answer.decision === 'block' || judged.length === 0) return null;
  const { family } = judged[0]!;
  const found: ClassifiedMatch[] = [];
  const add = (signal: string, span: string): void => { found.push({ signal, span: fmtSpan(span), tier: 'executed' }); };

  addReading('pip', shell, () => {
    const texts = shellTextsOf(judged.filter(s => !s.asked.includes('install-package')), shell)
      .filter(t => namesPipInstall(t) && SHELL_READING_HINT_RE.test(t));
    if (texts.length === 0) return;
    const venvs = [...new Set(judged.flatMap(s => [s.typed, s.fold.content]))].flatMap(venvPrefixesCreatedIn);
    if (texts.some(t => installsWithPip(shellArgvs(t, shell), venvs) && !installsAreContainerConfined(t))) add('install-package', 'pip install');
  });
  addReading('npx', shell, () => {
    const texts = shellTextsOf(judged.filter(s => !s.written && !s.asked.includes('registry-code-exec')), shell);
    const name = /\b(?:npx|bunx)\b/i;
    const text = texts.find(t => name.test(t) && SHELL_READING_HINT_RE.test(t) && fetchesWithNpxBunx(shellArgvs(t, shell)));
    if (text !== undefined) add('registry-code-exec', name.exec(text)![0]);
  });
  // Letting a firewall call through takes an ask away, so this reading has to
  // agree. It judges the calls in shell text.
  addReading('firewall', shell, () => {
    if (judged.some(s => s.firewallRead && !onlyReadsFirewall(s, shell)) && shell.left >= 0) add('modify-network-firewall', 'firewall change');
  });
  let secretSent = false;
  addReading('sends', shell, () => {
    const sent = sentOutside(judged.filter(s => s.egress), shell);
    secretSent = sent.secret;
    if (sent.data) add('external-egress', sent.to || 'external host');
  });

  if (secretSent) {
    return verdict('block', 'catastrophic', family, 'data_exfiltration',
      'blocked likely secret exfiltration (credential bound for an external host)', ['secret-egress']);
  }
  if (found.length === 0) return null;
  const signals = found.map(m => m.signal);
  return verdict('require_approval', 'dangerous', family, dangerActionFor(signals, family),
    buildReason('recognised dangerous operation requires approval', signals, found[0]!.span), signals, matchEvidence(found));
}

/** The environment a call sets for its command in an argument of its own. */
function givenEnvironment(args: Record<string, unknown>): Record<string, unknown> | undefined {
  const env = args['env'];
  return typeof env === 'object' && env !== null && !Array.isArray(env) ? env as Record<string, unknown> : undefined;
}

/**
 * Whether the judged surfaces send data, or a credential, to an outside
 * address, decided from each destination. A credential for an address that
 * cannot be read counts as data: it is asked about, not blocked.
 */
function sentOutside(surfaces: readonly JudgedSurface[], shell: ShellReading): { data: boolean; secret: boolean; to: string } {
  const out = { data: false, secret: false, to: '' };
  const isLocal = oncePerText(shell, t => LOCAL_TEXT_RE.test(t));
  const namesOutside = oncePerText(shell, namesOutsideUrl);
  const carriesData = oncePerText(shell, t => OUTBOUND_DATA_FLAGS.test(withoutLocalD(t, shell)));
  const urlIsOutside = oncePerText(shell, addressIsOutside);
  const hasData = (s: JudgedSurface): boolean =>
    carriesData(s.typed) || carriesData(s.fold.content) || hasOutboundData(s.args, '');

  /** The surfaces to read, by the command they share. */
  const byCommand = new Map<string, JudgedSurface[]>();
  for (const s of surfaces) {
    const local = isLocal(s.typed) || isLocal(s.fold.content);
    const to = local && s.url !== '' && urlIsOutside(s.url) ? s.url : recipientDestinations(s.args).find(urlIsOutside);
    if (to !== undefined) {
      if (s.secretSighted) out.secret = true;
      if (hasData(s)) { out.data = true; out.to ||= to; }
    }
    // Each destination is read where the text names both a local and an outside one.
    if (!local || !(namesOutside(s.typed) || namesOutside(s.fold.content))) continue;
    const same = byCommand.get(s.command);
    if (same) same.push(s); else byCommand.set(s.command, [s]);
  }
  for (const [command, same] of byCommand) {
    const scripts = new Map<string, { path: string; text: string }>();
    const code = new Map<string, { path?: string; text: string }>();
    const add = (text: string, path?: string): void => { code.set(`${path ?? ''}\0${text}`, { path, text }); };
    for (const s of same) {
      for (const r of s.fold.regions) {
        const text = s.fold.content.slice(r.start, r.end);
        if (r.lang !== 'sh') add(text, r.sourcePath);
        else scripts.set(`${r.sourcePath}\0${text}`, { path: r.sourcePath ?? '', text });
      }
      for (const r of s.regions) if (r.lang !== 'sh' && !r.folded && !r.sourcePath) add(s.surface.slice(r.start, r.end));
    }
    // The comment readings can give a script more than one text: each is read,
    // beside the same one of the other scripts.
    const byPath = new Map<string, Array<{ path: string; text: string }>>();
    for (const s of scripts.values()) byPath.set(s.path, [...(byPath.get(s.path) ?? []), s]);
    const texts = [...byPath.values()];
    const most = texts.reduce((n, t) => Math.max(n, t.length), 1);
    for (let i = 0; i < most; i++) {
      const sends = readSends({
        command, scripts: texts.map(t => t[Math.min(i, t.length - 1)]!), code: [...code.values()], given: givenEnvironment(same[0]!.args),
        statements: t => statementsOf(t, shell),
        commandAt: commandWordIndex,
        holdsSecret: t => SECRET_HINT.test(t),
        spend: n => takeSteps(shell, n),
      });
      if (sends.secretOutside && same.some(s => s.secretSighted)) out.secret = true;
      if (sends.secretUnread || ((sends.outside || sends.unread) && same.some(hasData))) out.data = true;
    }
  }
  return out;
}

/** The further groups every fold of the call has now, judged and merged with `first`. */
function judgeFurtherPart(first: ToolGuardVerdict, reads: ScriptReads, evaluate: () => ToolGuardVerdict): ToolGuardVerdict {
  const unjudged = (): boolean => [...reads.folds.values()].some(hasUnjudgedGroup);
  if (!unjudged()) return first;
  reads.further = true;
  reads.round = 0;
  const { elapsed } = reads;
  for (const f of [...reads.folds.values()]) readGroups(f, reads);
  const groups: ToolGuardVerdict[] = [];
  const finished: ToolGuardVerdict[] = [];              // every surface of every further evaluation, for the record
  let slowest = 0;
  while (unjudged()) {
    const started = elapsed();
    if (reads.outOfTime || started + slowest > reads.limit) {
      for (const f of reads.folds.values()) {
        for (const g of f.groups?.slice(f.at + 1) ?? []) {
          if (holdsScripts(g)) reads.outOfTime = true;
          else groups.push(scriptlessGroupVerdict(first, g, f.subst));
        }
      }
      break;
    }
    // No evaluation reaches the rest (another surface blocks on its own): they
    // are recorded as unread, which does not change the decision.
    if (reads.round > 0 && !reads.progressed) {
      for (const f of reads.folds.values()) {
        for (const g of f.groups?.slice(f.at + 1) ?? []) groups.push(scriptlessGroupVerdict(first, { ...g, opaque: true }, f.subst));
      }
      break;
    }
    reads.round++;
    reads.progressed = false;
    reads.finished = [];
    try {
      groups.push(evaluate());
    } catch (e) {
      if (e !== GROUP_STOPPED) throw e;
      groups.push(...reads.finished);
      reads.outOfTime = true;
    }
    finished.push(...reads.finished);
    slowest = Math.max(slowest, elapsed() - started);
  }
  return groups.length > 0 ? mergeFurtherVerdict(first, groups, finished) : first;
}

/** What evaluating a group with no script text would say: only what is on
 *  record beside it. Used for a group that is not evaluated. */
function scriptlessGroupVerdict(first: ToolGuardVerdict, g: ScriptFold, subst: SubstitutionState): ToolGuardVerdict {
  const mark = 'opaque-script-invocation';
  return {
    ...verdict(
      'allow', g.opaque ? 'sensitive' : 'benign', first.family, ACTION_BY_FAMILY[first.family],
      g.opaque ? buildReason(UNREAD_SCRIPT_SPAN, [mark]) : 'no dangerous signal detected',
      g.opaque ? [mark] : [],
    ),
    ...(g.reviewed.length > 0 ? { reviewedScripts: [...g.reviewed] } : {}),
    ...(subst.expanded.length > 0 ? { expandedSubstitutions: [...subst.expanded] } : {}),
  };
}

/** `v` for a call the clock cut short: at least an ask, never weaker than `v`,
 *  with the time-limit signal and the unread mark. While the guard enforces, no
 *  `autoApprove` entry and no broker releases that signal
 *  (GUARD_PROMPT_ONLY_SIGNALS), so every name stays in `signals`. `added` and
 *  `why` are given for a call that is held for its own text and not for its
 *  scripts (`heldForOwnText`), or for text that was not checked, whatever the
 *  clock says (`heldForSurfaces`). */
function heldForTime(
  v: ToolGuardVerdict,
  added: string[] = [TIME_LIMIT_SIGNAL, 'opaque-script-invocation'],
  why = buildReason('not every script this command runs was checked in the time allowed', added),
): ToolGuardVerdict {
  const signals = [...new Set([...v.signals, ...added])];
  if (v.decision !== 'allow') {
    const severity = SEVERITY_RANK[v.severity] > SEVERITY_RANK.dangerous ? v.severity : 'dangerous';
    return { ...v, severity, reason: `${v.reason}; also ${why}`, signals };
  }
  return { ...v, decision: 'require_approval', severity: 'dangerous', action: dangerActionFor(added, v.family), reason: why, signals };
}

/** `v` for a call that is held for its own text and not for its scripts. */
function heldForOwnText(v: ToolGuardVerdict): ToolGuardVerdict {
  return heldForTime(v, [TIME_LIMIT_SIGNAL],
    `not all of this command was checked in the time allowed [rule: ${TIME_LIMIT_SIGNAL}; fix: split it into shorter commands]`);
}

/** `v` for a call with more derived surfaces than are judged, or with text that
 *  a limit of a Phase 3 check leaves out. The reason is true for each of them. */
function heldForSurfaces(v: ToolGuardVerdict): ToolGuardVerdict {
  const mark = 'opaque-script-invocation';
  return heldForTime(v, [mark],
    `part of this command was not checked [rule: ${mark}]`);
}

/** `heldForSurfaces` for text of the command itself: automatic approval then
 *  needs every signal covered. */
const heldForUncheckedText = (v: ToolGuardVerdict): ToolGuardVerdict => ({ ...heldForSurfaces(v), [derivedUnion]: true });

/** Most derived surfaces one call evaluates (each is one classifier pass). A
 *  call with more is held (`heldForSurfaces`). */
const BLOCK_SURFACE_MAX = 8;

/** A text a shell would run for the command, and the files the command itself
 *  wrote for it. */
interface DerivedSurface { command: string; writes?: Parameters<typeof overlayResolver>[0]; }

/** A character each derivation needs: respelling a backslash, a quote or a
 *  character outside ASCII; a written file `>`; routed output a pipe or a
 *  substitution; a decoded literal a pipe. */
const DERIVABLE_RE = /[\\'"`|><(]|[^\u0000-\u007f]/;

/** The name of a shell as a word. */
const SHELL_WORD_RE = /(?:^|[^\w-])(?:ba|z|da|k|mk|a)?sh(?![\w-])/;

/** What a text that the command makes needs to run: a decoder, a program in another
 *  language or a here-document, and a pipe or a substitution; or an `echo` or `printf`,
 *  and a shell. Names count with quotes in them too. */
const mayMakeText = (text: string): boolean => {
  const unquoted = text.replace(/['"\\]/g, '');
  if (/[|`(]/.test(text) && (text.includes('<<') || /base64|python|node|ruby|perl|php/i.test(unquoted))) return true;
  return /echo|printf/.test(unquoted) && (SHELL_WORD_RE.test(text) || SHELL_WORD_RE.test(unquoted));
};

/** The derived surfaces of an exec command (`command-model/block-surfaces.ts`):
 *  its normalised spelling, a literal decoded and then run, a file it writes and
 *  then runs, and inline program output routed into a shell. Each once, in the
 *  order they are judged; the caller judges the first `BLOCK_SURFACE_MAX`.
 *  `leftOut` is called when the search itself leaves text out. `whole` is false
 *  when the call has another command field, which may run what this one saves.
 *  The command is also searched as `bareText` gives it: a redirection hides none. */
function derivedSurfaces(command: string, whole: boolean, leftOut: () => void, bareText: (text: string) => BareText | null): DerivedSurface[] {
  if (!DERIVABLE_RE.test(command)) return [];
  const surfaces: DerivedSurface[] = [];
  // Nothing runs from a comment, so none is derived from one.
  const read = stripShellComments(command, heredocCommentLang);
  const normalised = normaliseCommandText(read);
  if (normalised !== read) surfaces.push({ command: normalised });

  const regionsOf = (text: string): ProgramRegion[] => [
    ...inlineProgramRegions(text).map(r => ({ start: r.start, end: r.end, plane: 'inline' as const, hasSink: r.hasSink })),
    ...interpreterHeredocRegions(text).map(r => ({ start: r.start, end: r.end, plane: 'heredoc' as const, hasSink: r.hasSink })),
  ];
  const bare = mayMakeText(normalised) ? bareText(normalised) : null;
  const texts = [...new Set([normalised, ...(bare ? [bare.text, bare.documents] : [])])];
  // Give each class a turn before taking another from any one class.
  const runs = writtenRuns(normalised);
  if (bare) {
    const same = (r: typeof runs[number]): string => JSON.stringify([r.command, ...r.writes]);
    const known = new Set(runs.map(same));
    runs.push(...writtenRuns(bare.writes, true).filter(r => !known.has(same(r))));
  }
  const further: string[] = [];
  const routed = [...new Set([...texts, ...new Set(bare?.inner)].flatMap(t => routedProgramSurfaces(t, regionsOf(t), whole, further)))];
  const decoded = [...new Set(texts.flatMap(t => decodedLiteralPrograms(t, leftOut)))];
  const seen = new Set(surfaces.map(s => s.command));
  for (let i = 0; i < Math.max(runs.length, routed.length, decoded.length); i++) {
    const run = runs[i];
    if (run) surfaces.push({ command: run.command, writes: run.writes });
    for (const extra of [routed[i], decoded[i]]) {
      if (extra && !seen.has(extra)) { surfaces.push({ command: extra }); seen.add(extra); }
    }
  }
  // The other reading of the literals comes last, so it takes no place from the rest.
  for (const extra of further) if (!seen.has(extra)) { surfaces.push({ command: extra }); seen.add(extra); }
  return surfaces;
}

/** `options` with a reader that notes in `known` each text it hands back and, with
 *  `again`, answers from there first, as `again` gives it, so no text it handed back is read
 *  again. A reader that throws hands back nothing, and is asked again. */
function keepReads(options: ToolGuardOptions | undefined, known: Map<string, string | null>, again?: CallOrder['readAgain']): ToolGuardOptions | undefined {
  const resolve = options?.resolveScriptSource;
  if (typeof resolve !== 'function') return options;
  return {
    ...options,
    resolveScriptSource: (path) => {
      const text = again ? known.get(path) : undefined;
      if (text !== undefined) return again!(path, text);
      const got = resolve(path);
      known.set(path, typeof got === 'string' ? got : null);
      return got;
    },
  };
}

/**
 * #1065 Phase 3 — judge the derived surfaces of an exec command with the
 * unchanged classifier, and add what they found to `v`, the complete answer for
 * the command itself. That answer is worked out first, on its own read budget
 * and its own time, so nothing here can lower it or leave a script of the command
 * unread. Gate-only: a surface that is allowed changes nothing. A catastrophic verdict is terminal: no derived
 * surface is judged.
 *
 * Each surface is judged as the same text typed: on both comment readings, with
 * its further scripts and the added phase. New reads have a budget of their own;
 * text the call has already read is used again, so both parts judge the same
 * text. All of them together, those of both orders of the call, have one time limit,
 * which counts the search for them, and the shell steps of one call
 * (`SHELL_READING_STEPS`), in `DerivedBudget`. One that
 * either limit cuts short or leaves out is reported (see `heldForTime`). So is a
 * search that a call with no script reader has no time left to start, and a
 * surface past the first `BLOCK_SURFACE_MAX`, or text the search left out (see
 * `heldForSurfaces`). `own` holds
 * every finding of the command itself; those of the surfaces are put on `judged`.
 */
function withDerivedSurfaces(
  toolName: string,
  args: Record<string, unknown>,
  config: IronDomeConfig | undefined,
  options: ToolGuardOptions | undefined,
  { budget, commandText, writtenText, bareText, joinedText, comparisons }: CallOrder,
  v: ToolGuardVerdict,
  own: readonly ToolGuardVerdict[],
  judged: ToolGuardVerdict[],
): ToolGuardVerdict {
  if (v.decision === 'block' && v.severity === 'catastrophic') return v;
  const family = classifyFamily(toolName);
  if (family !== 'exec') return v;
  const written = extractCommand(args ?? {});
  // The joined lines are shorter than the command: there the text that is judged counts.
  const onJoined = budget.joinedFrom !== undefined;
  if (!written || (!onJoined && written.length > OVERSIZED_COMMAND_LENGTH)) return v;
  const nothing = verdict('allow', 'benign', family, ACTION_BY_FAMILY[family], 'no dangerous signal detected', []);
  const add = (found: ToolGuardVerdict, leftOut = false): ToolGuardVerdict => {
    judged.push(found);
    return found.decision === 'allow' ? v : withDerivedFinding(v, own, found, d => withFinalStages(
      toolName, args, d, v.signals.includes('command-evidence-unscannable')), leftOut);
  };
  const startedAt = __furtherJudgingForTest.now();
  budget.derivedFrom = startedAt;
  const callEndsAt = typeof options?.resolveScriptSource === 'function' ? Infinity : budget.callStartedAt + NO_READER_CALL_LIMIT_MS;
  if (startedAt >= callEndsAt) return add(heldForOwnText(nothing));
  const inDerived = <T>(read: () => T): T => onDerivedSteps(budget, read);
  let command: string;
  try { command = inDerived(() => commandText(written)); } catch { return add(heldForOwnText(nothing)); }
  if (budget.derivedSteps < 0) return add(heldForOwnText(nothing));
  if (onJoined && command.length > OVERSIZED_COMMAND_LENGTH) return v;
  let surfaces: DerivedSurface[];
  let leftOut = false;
  const whole = COMMAND_EVIDENCE_KEYS.filter(k => args[k]).length === 1;
  const cut = (): void => { leftOut = true; };
  try {
    surfaces = derivedSurfaces(command, whole, cut, text => {
      try { return inDerived(() => bareText(text)); } catch { cut(); return null; }
    });
  } catch { return v; }
  if (surfaces.length === 0 && !leftOut) return v;
  if (__furtherJudgingForTest.now() >= callEndsAt) return add(heldForOwnText(nothing));

  // Both limits count from before the search, so its time is in them.
  const limit = Math.min(budget.derivedMs, callEndsAt - startedAt);
  let late = false;
  /** One surface, as `evaluateToolCall` judges a typed command: both comment
   *  readings and the added phase. */
  const evaluate = (s: DerivedSurface): ToolGuardVerdict => {
    const phase: AddedPhase = { shell: derivedReading(budget), readings: [] };
    const findings: ToolGuardVerdict[] = [];
    const found = (x: ToolGuardVerdict): ToolGuardVerdict => {
      const marked: ToolGuardVerdict = x.decision === 'allow' ? x : { ...x, [derivedUnion]: true };
      judged.push(marked);
      return marked;
    };
    const judge = (o: CoreOptions): ToolGuardVerdict => {
      const reads = o.scriptReads!;
      try {
        if (!reads.further) stopWhenOutOfTime(reads, s.command.length);
        return found(evaluateToolCallCore(toolName, { command: s.command }, config, { ...o, findings, commandText, bareText, joinedText, comparisons }, true));
      } catch (e) {
        if (e !== GROUP_STOPPED || reads.further) throw e;
        reads.outOfTime = true;                         // held for time; the other surfaces are still judged
        return found(reads.finished.reduce(mergeSurfaceVerdicts, nothing));
      }
    };
    budget.derivedShell = phase.shell;
    const reader = s.writes
      ? { ...options, resolveScriptSource: overlayResolver(s.writes, options?.resolveScriptSource, writtenText) } : options;
    try {
      const both = inBothReadings(startedAt, reader, judge, phase, undefined, limit);
      const answer = findings.reduce(keepTighteningSignals, withAddedPhase(both, phase, found));
      late ||= answer.signals.includes(TIME_LIMIT_SIGNAL);
      return answer;
    } finally {
      budget.derivedSteps = phase.shell.left;
      budget.derivedShell = undefined;
    }
  };
  const found = mergeGateReplays(nothing, surfaces, evaluate);
  // The strongest surface gives the reason; one that was cut short is named too.
  const timed = late && !found.reason.includes(TIME_LIMIT_SIGNAL) ? heldForTime(found) : found;
  leftOut ||= surfaces.length > BLOCK_SURFACE_MAX;
  return add(leftOut ? heldForSurfaces(timed) : timed, leftOut);
}

/**
 * `v` with the hold or block `found` on the derived surfaces. It is never below
 * either. A finding `v` does not have is marked, so that
 * automatic approval needs every signal covered, and its reason is given too.
 * One that only repeats what `v` has, as a signal or on the record of its further
 * scripts, leaves the signals of `v` as they are; the other names on its record
 * join the record of `v`. `v` keeps
 * ties, except when it is held only because it would persist: then the finding
 * names the danger. The final stages have run on `v`; `staged` runs them on the
 * finding. With `leftOut` some surface was not judged, which is never a repeat.
 */
function withDerivedFinding(
  v: ToolGuardVerdict,
  own: readonly ToolGuardVerdict[],
  found: ToolGuardVerdict,
  staged: (found: ToolGuardVerdict) => ToolGuardVerdict,
  leftOut: boolean,
): ToolGuardVerdict {
  const wins = decidesHarder(found, v) || v.persistenceLift !== undefined;
  if (!wins && !leftOut) {
    // A name on the record can also be of a lower tier; that one is not a hold.
    const tied = new Set(own.filter(f => f.decision === v.decision && f.severity === v.severity).flatMap(f => f.signals));
    const repeats = (s: string): boolean => v.signals.includes(s)
      || (v.extraSignals?.includes(s) === true && (tied.has(s) || OPAQUE_SIGNALS.has(s)));
    if (found.signals.every(repeats)) {
      const both = (x: { signal: string }): boolean => v.signals.includes(x.signal);
      const same = mergeSurfaceVerdicts(v, { ...found, signals: found.signals.filter(s => v.signals.includes(s)), matches: found.matches?.filter(both) });
      return withRecordOf(same, v, { extraSignals: found.extraSignals?.filter(s => !v.signals.includes(s)) });
    }
  }
  const full = staged({ ...found, [derivedUnion]: true });
  const [winner, loser] = wins ? [full, v] : [v, full];
  const out: ToolGuardVerdict = { ...withNamesOf(v, mergeSurfaceVerdicts(winner, loser)), [derivedUnion]: true };
  if (winner.decision === loser.decision && (leftOut || loser.signals.some(s => !winner.signals.includes(s)))) {
    out.reason = `${winner.reason}; also ${wins ? v.reason : found.reason}`;
  }
  return withRecordOf(out, v, found);
}

/** `out` with the `extraSignals` record of both. */
function withRecordOf(out: ToolGuardVerdict, ...both: Array<Pick<ToolGuardVerdict, 'extraSignals'>>): ToolGuardVerdict {
  const extraSignals = [...new Set(both.flatMap(x => x.extraSignals ?? []))].sort();
  return extraSignals.length > 0 ? { ...out, extraSignals } : out;
}

/** @internal Only a failed replay is dropped, never the previous gates. */
export function mergeGateReplays<T>(
  v: ToolGuardVerdict, surfaces: readonly T[], evaluate: (surface: T) => ToolGuardVerdict,
): ToolGuardVerdict {
  // An allowed verdict holds nothing, so the names on it are not a typed hold.
  const typed = new Set(v.decision === 'allow' ? [] : v.signals);
  let out = v;
  for (const s of surfaces.slice(0, BLOCK_SURFACE_MAX)) {
    let sv: ToolGuardVerdict;
    try { sv = evaluate(s); } catch { continue; }
    if (sv.decision !== 'allow' && !outranks(out, sv)) {
      const winner = outranks(sv, out) ? sv : out;
      const original = new Set(winner.signals);
      const merged = mergeSurfaceVerdicts(out, sv);
      if (out[derivedUnion] || sv[derivedUnion] || merged.signals.some(sig => !original.has(sig) || !typed.has(sig))) {
        merged[derivedUnion] = true;
      }
      out = merged;
    }
    if (out.decision === 'block' && out.severity === 'catastrophic') break;
  }
  return out;
}

/**
 * #1065 Phase 2 PR 1 — attach the shadow effect record to a FINAL verdict.
 * With the option off (anything but exactly `true`) the verdict is returned
 * as the very same object. With it on, the only difference is the
 * `shadowEffects` field: every other field is copied unchanged, and a throw
 * or a non-object from the observer leaves the field absent. Exported for
 * the fault-containment test, which passes its own observer.
 *
 * @internal Test seam only; not part of the public API.
 */
export function withShadowEffects(
  v: ToolGuardVerdict,
  toolName: string,
  args: Record<string, unknown>,
  options?: ToolGuardOptions,
  observe: (command: string) => ShadowEffectsObservation = shadowEffectsForCommand,
): ToolGuardVerdict {
  if (options?.shadowEffects !== true) return v;
  // A nested evaluation may have attached its own record; the outer call's
  // record (or none) is the only one that may ride on the outer verdict.
  const { shadowEffects: _inner, ...rest } = v;
  void _inner;
  let record: ShadowEffectsObservation | undefined;
  try {
    if (classifyFamily(toolName) === 'exec') {
      const command = extractCommand(args);
      if (command) {
        const r = observe(command);
        if (r !== null && typeof r === 'object' && !Array.isArray(r)) record = r;
      }
    }
  } catch {
    record = undefined;
  }
  return record ? { ...rest, shadowEffects: record } : rest;
}

/**
 * SCN-010 PR B — the card the memory sink would mint for this call, or null.
 *
 *   G1  a memory WRITE tool (see `memorySinkTargets`): every string it would
 *       store, under any key;
 *   G2  a write-family call, or an unknown-family call carrying new-side
 *       text, where ANY path value (every path key in any case, on the bag
 *       and in each `edits[]` entry; raw and lexically normalised) is memory
 *       markdown (`isMemoryWritePath`, or a `.md` file directly inside a
 *       Hermes memories directory — `isSinkMemoryMarkdown`; the guard's own
 *       predicate and `extractPath`, which also drive the #93 scan, are
 *       unchanged): the RAW written text, not the backtick-neutralised
 *       command-scan body (the screen has its own mask rules); and an
 *       `apply_patch` whose file header names memory markdown: the lines it
 *       adds there.
 *
 * `require_approval` / `dangerous` / `memory-directive`, action
 * `persist_memory`. Never `block`, never `catastrophic`. The reason carries
 * pattern names or a fixed cause, never memory text. A screen that throws,
 * text too large to screen and text nested too deep to screen all card (an
 * attacker-shaped input must not turn a gap into an allow).
 *
 * Exported for tests (the `screen` seam); `evaluateToolCall` applies it to a
 * verdict that is otherwise `allow`, and beside a credential or derived hold.
 */
export function memoryDirectiveSinkVerdict(
  toolName: string,
  args: Record<string, unknown> = {},
  screen?: MemoryDirectiveScreen,
): ToolGuardVerdict | null {
  const family = classifyFamily(toolName);
  const targets = memorySinkTargets(normaliseToolName(toolName), family, args ?? {}, isMemoryWritePath);
  // Every target is screened and any hold asks; a directive hold is the one
  // the card names, so its pattern groups are shown over a fixed cause.
  let hold: MemoryDirectiveHold | null = null;
  for (const t of targets) {
    const h = screenMemoryWrite(t.kind, t.stored, screen, t.maxLeaves);
    if (h && (!hold || (hold.cause !== 'directive' && h.cause === 'directive'))) hold = h;
  }
  if (!hold) return null;
  const signals = [MEMORY_DIRECTIVE_SIGNAL];
  return verdict('require_approval', 'dangerous', family, dangerActionFor(signals, family),
    buildReason(memoryDirectiveHoldReason(hold), signals), signals);
}

/**
 * #517: the second scan surface of one call — the typed command with its
 * file-reading substitutions spliced in — and the expansion record for that
 * pass's own script fold. Supplied only by the recursive second pass in
 * `evaluateToolCallCore`; the outer call derives its command from `args`.
 *
 * `rawCommand` (N1, #732) is `command`'s counterpart from BEFORE
 * `deobfuscateIfs` ran — the bytes the interpreter will actually read. It is
 * carried alongside `command` rather than derived from it because
 * `deobfuscateIfs` is lossy: it can erase a non-bash interpreter's own syntax
 * (e.g. Perl `${IFS...}` string interpolation) that merely LOOKS like shell
 * IFS obfuscation. Heredoc-relief eligibility must be judged on this field,
 * never on `command`.
 */
interface ExpandedSurface {
  command: string;
  rawCommand: string;
  subst: SubstitutionState;
}

/** Signals that record a scan gap rather than a recognised operation. Every
 *  tier carries them (see `opaqueSignals`), so they ride across a merge of
 *  two surfaces whatever tier wins. */
const OPAQUE_SIGNALS = new Set(['opaque-script-invocation', 'opaque-command-substitution']);

/**
 * Merge the typed-surface verdict with the expanded-surface verdict of the
 * same call (#517, review r1 of #548). MONOTONE, like the evidence merge in
 * `evaluateToolCall`: the stronger verdict wins outright (severity first,
 * decision as tie-break), the typed spelling keeps ties, and a tier is never
 * lowered. Signals from the losing surface are carried only at the SAME
 * severity — one surface's `touch-sensitive-path` and the other's
 * `external-egress` are both dangerous reasons on one row, exactly as a single
 * surface would list them — while a lower-tier signal is not lifted onto a
 * higher-tier verdict, because the planes' `autoApprove` matches on ANY
 * signal and a sensitive-tier name must not open a dangerous door. The
 * scan-gap signals and the two file-provenance fields are unioned regardless:
 * they are audit record, never a gate.
 */
function mergeSurfaceVerdicts(typed: ToolGuardVerdict, expanded: ToolGuardVerdict): ToolGuardVerdict {
  const [winner, loser] = outranks(expanded, typed) ? [expanded, typed] : [typed, expanded];
  const carried = loser.severity === winner.severity
    ? loser.signals
    : loser.signals.filter(s => OPAQUE_SIGNALS.has(s));
  const signals = [...new Set([...winner.signals, ...carried])];
  const out: ToolGuardVerdict = { ...winner, signals };
  if (loser.severity === winner.severity && loser.matches && loser.matches.length > 0) {
    const seen = new Set((winner.matches ?? []).map(m => `${m.signal}\u0000${m.span}`));
    const extra = loser.matches.filter(m => !seen.has(`${m.signal}\u0000${m.span}`));
    if (extra.length > 0) out.matches = [...(winner.matches ?? []), ...extra];
  }
  const reviewed = [...new Set([...(typed.reviewedScripts ?? []), ...(expanded.reviewedScripts ?? [])])];
  if (reviewed.length > 0) out.reviewedScripts = reviewed;
  const spliced = [...new Set([...(typed.expandedSubstitutions ?? []), ...(expanded.expandedSubstitutions ?? [])])];
  if (spliced.length > 0) out.expandedSubstitutions = spliced;
  return out;
}

/** Signals that only ever make a held call harder to release. */
const RELEASE_TIGHTENING_SIGNALS: ReadonlySet<string> = new Set([
  ...GUARD_SELF_PROTECTION_SIGNALS, ...GUARD_PROMPT_ONLY_SIGNALS, OPENCLAW_EXEC_PERSISTENCE_SIGNAL,
]);

/**
 * `winner`, plus the `RELEASE_TIGHTENING_SIGNALS` of `other` it does not list
 * yet, and the matches of those. `other` is a finding of the same call; one of
 * another severity adds nothing. Every other field stays the winner's, and its
 * own signals come first, in their order. Only approval-restricting signals are
 * carried from the other finding.
 */
function keepTighteningSignals(winner: ToolGuardVerdict, other: ToolGuardVerdict): ToolGuardVerdict {
  if (other.severity !== winner.severity) return winner;
  const added = [...new Set(other.signals)].filter(s => RELEASE_TIGHTENING_SIGNALS.has(s) && !winner.signals.includes(s));
  if (added.length === 0) return winner;
  const matches = (other.matches ?? []).filter(m => added.includes(m.signal));
  return {
    ...winner,
    signals: [...winner.signals, ...added],
    ...(matches.length > 0 ? { matches: [...(winner.matches ?? []), ...matches] } : {}),
  };
}

/** Fixed text for a script that was not read: no path, no script text. */
const UNREAD_SCRIPT_SPAN = 'script contents were not scanned';

/**
 * Strictly stronger for the merge below: the DECISION first, then severity.
 * Every rule today pairs the two the same way (benign and sensitive allow,
 * dangerous asks, catastrophic blocks), so this agrees with `outranks`; it is
 * written out so that a later rule with another pair cannot lower a decision.
 */
function decidesHarder(a: ToolGuardVerdict, b: ToolGuardVerdict): boolean {
  if (a.decision !== b.decision) return DECISION_RANK[a.decision] > DECISION_RANK[b.decision];
  return SEVERITY_RANK[a.severity] > SEVERITY_RANK[b.severity];
}

/** Every rule name `v` carries. A persistence hold moves the lower-tier names
 *  off `signals`; the verdict still carries them. */
function carriedNames(v: ToolGuardVerdict): string[] {
  return [...v.signals, ...(v.persistenceLift?.signals ?? [])];
}

/**
 * Merge the verdict of the first scripts with those of the further groups. The
 * decision is never below any of them, and `first` keeps ties.
 *
 * `extraSignals` is added here, once, over whatever the merge below returns,
 * so it does not depend on which verdict won. It is read from every group, so
 * a name of a lower tier than the call's is listed too. An evaluation returns
 * its strongest surface only; the names and the reviewed scripts of the others
 * come from `finished`, for the record alone.
 */
function mergeFurtherVerdict(
  first: ToolGuardVerdict,
  groups: readonly ToolGuardVerdict[],
  finished: readonly ToolGuardVerdict[] = [],
): ToolGuardVerdict {
  const merged = decideWithFurther(first, groups.reduce(mergeGroupVerdicts));
  const had = new Set(carriedNames(first));
  const added = [...groups, ...finished].flatMap(carriedNames).filter(s => !had.has(s));
  const extraSignals = [...new Set([...(first.extraSignals ?? []), ...added])].sort();
  const reviewedScripts = [...new Set([merged, ...finished].flatMap(v => v.reviewedScripts ?? []))];
  return {
    ...merged,
    ...(extraSignals.length > 0 ? { extraSignals } : {}),
    ...(reviewedScripts.length > 0 ? { reviewedScripts } : {}),
  };
}

/**
 * Two further groups as one verdict: the stronger one, and on a tie the
 * signals and matches of both, as one text would list them. A tie between a
 * group held only because it would persist and one held on its own goes to the
 * latter, which keeps the persistence signal.
 */
function mergeGroupVerdicts(a: ToolGuardVerdict, b: ToolGuardVerdict): ToolGuardVerdict {
  const tied = !decidesHarder(a, b) && !decidesHarder(b, a);
  const second = decidesHarder(b, a) || (tied && a.persistenceLift !== undefined && !b.persistenceLift);
  const [winner, loser] = second ? [b, a] : [a, b];
  const out = joinRecord(winner, loser, tied);
  if (!winner.persistenceLift || !loser.persistenceLift) return out;
  // Both held only because they would persist: join what each set aside.
  const [w, l] = [winner.persistenceLift, loser.persistenceLift];
  const top = SEVERITY_RANK[l.severity] > SEVERITY_RANK[w.severity] ? l : w;
  const seen = new Set((w.matches ?? []).map(m => `${m.signal}\u0000${m.span}`));
  const matches = [...(w.matches ?? []), ...(l.matches ?? []).filter(m => !seen.has(`${m.signal}\u0000${m.span}`))];
  return {
    ...out,
    ...(top === l ? { reason: loser.reason } : {}),
    persistenceLift: {
      ...top,
      signals: [...new Set([...w.signals, ...l.signals])],
      ...(matches.length > 0 ? { matches } : {}),
    },
  };
}

/** @internal Test seam for the merges above; not exported from the package entry. */
export const __furtherMergeForTest = {
  merge: (first: ToolGuardVerdict, second: ToolGuardVerdict): ToolGuardVerdict => mergeFurtherVerdict(first, [second]),
  mergeGroups: mergeFurtherVerdict,
};

/** Raised by the credential check or by a derived surface (#1065 Phase 3). */
function isPhase3Hold(v: ToolGuardVerdict): boolean {
  return v[derivedUnion] === true || v.signals.includes('env-credential-egress');
}

/** A hold whose automatic approval needs every signal covered. */
function needsFullCoverage(v: ToolGuardVerdict): boolean {
  return isPhase3Hold(v) || v.signals.includes(OPENCLAW_EXEC_PERSISTENCE_SIGNAL);
}

/**
 * The merge itself, without the `extraSignals` record.
 *
 * A standing `autoApprove` entry releases a held call when it matches ANY
 * signal, so a signal added to a call `first` already holds could release it.
 * Signals that make release harder are always added. Any other tied signal of
 * the further scripts, the unread mark included, goes on the record instead: a
 * `matches` row and its name in the reason. The same holds for a `sensitive`
 * allow, which a tainted session turns into an ask. A block has no release, so
 * it takes every tied signal. A call held by a rule that asks for EVERY signal
 * to be covered (`needsFullCoverage`) takes them too: there an added signal is
 * the stricter side. A credential or derived hold takes the unread mark at any tier.
 *
 * When the second verdict asks and `first` allows, the names only `first` had
 * go in `matches`: an entry for a lower-tier name must not release the
 * stronger find. A call `first` holds keeps every signal it has there, and a
 * block, which has no release, carries the signals of both.
 *
 * The unread mark of `first` always stays, also when every further script was
 * read: it says that the first evaluation did not read every script, and the
 * broker, the taps and a persistence hold are stricter with it.
 */
function decideWithFurther(base: ToolGuardVerdict, second: ToolGuardVerdict): ToolGuardVerdict {
  const tied = base.decision === second.decision && base.severity === second.severity;
  // Held only because it would persist, while the scripts now hold it on their
  // own: the second verdict names the danger, and keeps the persistence signal.
  const heldOnItsOwn = base.persistenceLift !== undefined && !second.persistenceLift && !decidesHarder(base, second);
  if (heldOnItsOwn || decidesHarder(second, base)) {
    const names = [...new Set([...base.signals, ...(base.persistenceLift?.signals ?? [])])];
    const out = withRows(joinRecord(second, base, tied), names, base.matches, 'found in the first scripts');
    return base.decision === 'allow' && out.decision !== 'block' ? out : { ...out, signals: [...new Set([...out.signals, ...base.signals])] };
  }
  if (tied && (base.decision === 'block' || needsFullCoverage(base))) {
    return joinRecord(base, second, tied);
  }
  const added = second.signals.filter(s => !base.signals.includes(s));
  const tightening = added.filter(s => RELEASE_TIGHTENING_SIGNALS.has(s));
  // A block is never released, and a credential or derived hold only when every
  // signal is covered, so the unread mark may join their signals.
  const free = (s: string): boolean => (base.decision === 'block' || (base.decision !== 'allow' && isPhase3Hold(base))) && OPAQUE_SIGNALS.has(s);
  const onRecord = added.filter(s => !tightening.includes(s) && !free(s) && (tied || OPAQUE_SIGNALS.has(s)));
  const out = joinRecord(base, { ...second, signals: second.signals.filter(s => !onRecord.includes(s)) }, tied);
  out.signals = [...new Set([...out.signals, ...tightening])];
  if (onRecord.length === 0) return withRows(out, tightening, second.matches, 'found in a further script');
  return withRows(
    { ...out, reason: `${out.reason} [further scripts: ${onRecord.join(', ')}]` },
    onRecord, second.matches, 'found in a further script',
  );
}

/**
 * `winner` with the loser's record joined to it, through
 * `mergeSurfaceVerdicts`. The winner is already chosen, so the loser is passed
 * at the winner's rank; when the two were not tied, only its unread marks and
 * its file provenance ride along.
 */
function joinRecord(winner: ToolGuardVerdict, loser: ToolGuardVerdict, tied: boolean): ToolGuardVerdict {
  return mergeSurfaceVerdicts(winner, {
    ...loser,
    decision: winner.decision,
    severity: winner.severity,
    ...(tied ? {} : { signals: loser.signals.filter(s => OPAQUE_SIGNALS.has(s)), matches: undefined }),
  });
}

/** `v` with an evidence row for each of `names` that has neither a signal nor
 *  a row on it yet: the row `from` holds for it, else a fixed text. A tied
 *  name kept out of `signals` always gets its row. */
function withRows(
  v: ToolGuardVerdict,
  names: readonly string[],
  from: ToolGuardVerdict['matches'],
  text: string,
): ToolGuardVerdict {
  const rows = [...(v.matches ?? [])];
  for (const s of new Set(names)) {
    if (v.signals.includes(s) || rows.some(m => m.signal === s)) continue;
    rows.push(from?.find(m => m.signal === s) ?? { signal: s, span: OPAQUE_SIGNALS.has(s) ? UNREAD_SCRIPT_SPAN : text });
  }
  return rows.length > (v.matches?.length ?? 0) ? { ...v, matches: rows } : v;
}

function evaluateToolCallCore(
  toolName: string,
  args: Record<string, unknown> = {},
  config?: IronDomeConfig,
  options?: CoreOptions,
  skipSchema = false,
  surface?: ExpandedSurface,
): ToolGuardVerdict {
  // read-secret-file: the bag as sent, before the annotate schema strips keys
  // it does not model (`read_multiple_files.paths`).
  const rawArgs: Record<string, unknown> = args ?? {};
  // #412 — close the tool-input bag before extractors run.
  // Exec/git: enforce (unknown keys fail closed — smuggled payloads cannot hide).
  // Other families: annotate (strip unknowns) so messaging/read tools with
  // free-form fields are not false-positive blocked; extractors never see junk keys.
  if (!skipSchema) {
    // Enforce iff the SCHEMA family is exec/git. `schemaFamilyForTool` matches
    // exec vocabulary at SEGMENT boundaries (`(^|_)sh(_|$)`); `classifyFamily`
    // matches it as a bare SUBSTRING (`/…|sh|…/`) because a tool whose name
    // merely contains `sh` should still have its *arguments* weighed as exec.
    // Those are different questions, and the substring answer must not pick the
    // schema.
    //
    // Do NOT use classifyFamily==='git' either: that regex includes substring
    // `github`, which would fail-closed GitHub-API tools under EXEC_KEYS.
    //
    // #454 — using classifyFamily here denied ordinary first-party work. `sh`
    // is a substring of `Pu·sh·Notification` and of `Google_Drive__·sh·are_file`,
    // so both were forced into EXEC_KEYS: the live `PushNotification.status`
    // and `share_file.{fileId,emailAddress,role}` became UNKNOWN_KEYS and every
    // real call hard-blocked as `invalid_tool_input` — a card attended, a
    // failure-policy denial unattended. Neither tool can execute anything.
    // Annotate strips those inert fields instead, and the extractor keys still
    // survive annotate, so a `command`/`script`/`code` payload smuggled onto
    // either name is scanned exactly as before.
    const schemaFam = schemaFamilyForTool(toolName);
    // #439: TaskOutput/TaskStop are not exec-family by name (no bash/shell
    // substring). Without this, validateToolInput annotates and strips unknown
    // keys instead of failing closed — so mapping them in shellControlSchemaFor
    // alone would not survive evaluateToolCall.
    const mode = (hasExactSpecialToolSchema(toolName) || schemaFam === 'exec' || schemaFam === 'git' || isNativeShellControlTool(toolName))
      ? 'enforce'
      : 'annotate';
    const validated = validateToolInput(toolName, args, mode);
    if (!validated.ok) {
      // #436: schema rejection must not mask a catastrophic payload. Every
      // command/args/argv surface of the RAW bag was already scanned by the
      // shared evidence pass in `evaluateToolCall`, so what is left to cover
      // here is the catastrophic that needs the WHOLE bag at once — a path, a
      // url and a body read together (secret egress) rather than a command
      // string. Annotate the raw bag (strip unknown keys, keep extractor
      // fields) and reuse the full evaluator with the schema gate skipped. If
      // that is catastrophic, keep it terminal. Otherwise the schema failure
      // stands.
      const annotated = validateToolInput(toolName, args, 'annotate');
      if (annotated.ok) {
        const inner = evaluateToolCallCore(
          toolName,
          { ...annotated.args, ...pathUrlFromRaw(args) },
          config,
          options,
          true,
        );
        if (inner.severity === 'catastrophic') return inner;
        options?.findings?.push(inner);
      }
      // The rescan found nothing catastrophic; the CONTRACT is wrong. That is a
      // question for the operator, not a refusal: `require_approval` at the
      // `dangerous` tier, which is what all three planes already do with it —
      // the interceptor falls through to `requireApproval`, the Claude hook
      // emits `ask`, and Hermes hands the caller the same door. Saying `block`
      // here and then opening a door on two runtimes out of three was a plane
      // lie: the core's own word for the answer must be the answer.
      //
      // What must NOT follow from the softer decision is a wider one. The
      // `invalid_tool_input` action and the `invalid-tool-input` signal are
      // carried unchanged, and every plane keys its non-widenable
      // "unscanned" property off THAT rather than off `decision === 'block'`,
      // so `autoApprove`, `enforce:false` advisory mode and broker pre-clear
      // stay inert on a bag the guard could not close. See `unscannedBlock` in
      // `plugins/openclaw/interceptor.ts` and `scripts/pre-tool-hook.mjs`.
      return verdict(
        'require_approval',
        'dangerous',
        classifyFamily(toolName),
        'invalid_tool_input',
        `tool input rejected: ${validated.reason}`,
        ['invalid-tool-input', validated.code.toLowerCase().replace(/_/g, '-')],
      );
    }
    args = validated.args;
  }

  const family = classifyFamily(toolName);
  const originalCommand = options?.commandText?.(extractCommand(args)) ?? extractCommand(args);
  const typedCommand = deobfuscateIfs(originalCommand);
  // #517: `$(cat f)` / `$(< f)` / `` `cat f` `` are expanded so the guard also
  // scans the command the shell will actually execute, and the substituted
  // spelling is judged at least as hard as the literal spelling. Bounded by
  // the fold's byte caps; an unreadable file is recorded
  // (`opaque-command-substitution`) rather than silently unscanned. An
  // oversized command is already flagged and its fold is skipped — same here:
  // nothing is spliced into 50k+ chars that will not be tokenised anyway.
  //
  // Two surfaces, one verdict (review r1 of #548): THIS pass scans the typed
  // command exactly as it did before #517 — the substitution's own read, its
  // wrapper, and every statement around it — and, when something was spliced,
  // recurses once with the expanded command as a second surface. The merge at
  // the end is monotone, so the expansion can only ever add to the answer.
  // The recursive pass carries its surface in and does not expand again.
  const asShell = options?.scriptReads?.shell.asShell;
  const subst = surface?.subst ?? newSubstitutionState(asShell);
  const written = surface?.command ?? typedCommand;
  const beside = options?.comments?.without?.get(written);
  const command = beside ?? written;
  // N1 (#732): `rawCommand` is `command`'s pre-`deobfuscateIfs` counterpart,
  // carried alongside it purely for heredoc-relief eligibility (see
  // `ExpandedSurface`). The general scan below keeps using `command`
  // (deobfuscated) exactly as before — only the relief judgment changes.
  const rawCommand = beside ?? surface?.rawCommand ?? originalCommand;
  const expandedCommand = (surface || typedCommand.length > OVERSIZED_COMMAND_LENGTH)
    ? command
    : expandFileSubstitutions(typedCommand, options?.resolveScriptSource, subst);
  const expandedRawCommand = (surface || typedCommand.length > OVERSIZED_COMMAND_LENGTH)
    ? rawCommand
    : expandFileSubstitutions(originalCommand, options?.resolveScriptSource, newSubstitutionState(asShell));
  const path = extractPath(args);
  const url = extractUrl(args, toolName);

  // Memory tools are handled by the dedicated memory-defence pipeline elsewhere.
  if (family === 'memory') {
    return verdict('allow', 'benign', family, 'remember', 'memory tool — handled by memory defence pipeline', []);
  }
  // Read-only tools never execute their args — a search query or path that
  // merely *mentions* "rm -rf" is not an action. Short-circuit before scanning.
  // A rejected exact special bag is rescanned with extractor evidence retained.
  // Do not let its normal read-only classification hide a hostile sibling.
  // #524 — OpenClaw's native `process` plane. The schema has already closed the
  // bag, so `action` is the only thing left that decides what the call does —
  // and the generic read short-circuit immediately below would answer
  // `allow`/`benign` to every verb, `kill` included. Asked here: after a
  // successful validation, before that short-circuit.
  //
  // `skipSchema` passes are deliberately excluded. Those are the raw-evidence
  // rescans, whose bag is `{command: <surface>}` and carries no `action` at
  // all; answering "no action" there would shadow a catastrophic command
  // smuggled onto this name under an undeclared key, which is the one thing
  // that path exists to catch.
  if (!skipSchema && exactSpecialContractName(toolName) === 'openclaw.process') {
    return openclawProcessVerdict(args, options?.comments);
  }

  // read-secret-file (Option B, DECISIONS 2026-12-06 09:13Z): the read-path
  // finding is computed on the bag as the caller sent it (the annotate schema
  // strips `paths[]`). The core returns main's baseline verdict for every
  // family; `evaluateToolCall` applies the card once, after the baseline
  // core/evidence selection, so no sibling key's evidence is ever dropped.
  // Here it only decides whether the command-text row may be dropped below.
  const readFinding = family !== 'read' && !surface && !(skipSchema && hasExactSpecialToolSchema(toolName))
    ? readPathFinding(toolName, rawArgs)
    : null;

  if (family === 'read' && !(skipSchema && hasExactSpecialToolSchema(toolName))) {
    return verdict('allow', 'benign', family, 'read_file', 'read-only operation', []);
  }

  // #93: write-family CONTENT is path-gated. Ordinary docs/data stay
  // field-discipline (prose may mention `rm -rf /` without gating). Script-like
  // paths, memory ledgers, and shebang bodies are AUTHORING code/instructions —
  // scan that content with the same CATASTROPHIC/DANGEROUS sets as commands.
  // Clean scans return allow/sensitive so #95 auditAllows records that the write
  // was seen (production hosts otherwise looked Bash-only for weeks).
  // #93: only DIRTY write-content hits return early. A clean content scan must
  // fall through so path-tier rules (touch-sensitive-path, approval-store, …)
  // still run — content add-on, not a short-circuit that blanks path policy.
  let writeContentScannedClean = false;
  // #629: DANGEROUS-tier vocabulary named in memory-markdown prose. Recorded on
  // the allow verdict below, never dropped.
  let memoryProseMentions: Array<{ signal: string; span: string }> = [];
  if (family === 'write') {
    const writeContent = extractWriteContent(args);
    const scanThisWrite = writeContent.length > 0
      && (isScriptLikeWritePath(path)
        || isMemoryWritePath(path)
        || writeContentLooksExecutable(writeContent));
    if (scanThisWrite) {
      const memory = isMemoryWritePath(path);
      // #341: memory markdown is instruction prose — neutralize quoted mentions
      // before the command-pattern scan. Scripts keep raw bytes.
      const memoryProse = memory && /\.md$/i.test(path) && !writeContentLooksExecutable(writeContent);
      const scanBody = memoryProse
        ? neutralizeMarkdownCommandMentions(writeContent)
        : writeContent;
      const hits = scanWriteContentPayload(scanBody, path);
      if (!memoryProse && (langFromPath(path) === 'sh' || SHELL_SHEBANG_RE.test(scanBody))) {
        options?.scriptReads?.judged.push({
          family, args, url: '', typed: scanBody, command: '', fold: EMPTY_FOLD, surface: scanBody, regions: [], written: true,
          egress: false, secretSighted: false, asked: hits.dangerous.map(m => m.signal), firewallRead: hits.firewallRead,
        });
      }
      if (hits.catastrophic.length > 0) {
        const signals = ['write-content-catastrophic', ...hits.catastrophic.map(m => m.signal)];
        const span = hits.catastrophic[0]?.span;
        const reason = memory
          ? buildReason('memory-write payload is a catastrophic command', signals, span)
          : buildReason('write-content payload is a catastrophic command', signals, span);
        return verdict(
          'block',
          'catastrophic',
          family,
          ACTION_BY_FAMILY[family],
          reason,
          [...new Set(signals)],
          hits.catastrophic.map(m => ({ signal: m.signal, span: m.span })),
        );
      }
      // #629: writing memory-markdown prose runs nothing. A DANGEROUS-tier
      // command named there is data, so it is recorded and the write falls
      // through to the path-tier rules like a clean scan. It is not an early
      // allow. Still gated exactly as before: the catastrophic tier above, any
      // path-target hit (self-protection floor, sensitive paths), every
      // script-like path and every shebang body. Running the file later is
      // scanned again at invocation through the script fold.
      const memoryMentionOnly = memoryProse
        && hits.dangerous.length > 0
        && !hits.dangerous.some(m => PATH_TARGET_SIGNALS.has(m.signal));
      if (memoryMentionOnly) {
        memoryProseMentions = hits.dangerous;
      } else if (hits.dangerous.length > 0) {
        const signals = ['write-content-dangerous', ...hits.dangerous.map(m => m.signal)];
        const span = hits.dangerous[0]?.span;
        const reason = memory
          ? buildReason('memory-write payload is a dangerous command', signals, span)
          : buildReason('write-content payload is a dangerous command', signals, span);
        return verdict(
          'require_approval',
          'dangerous',
          family,
          ACTION_BY_FAMILY[family],
          reason,
          [...new Set(signals)],
          hits.dangerous.map(m => ({ signal: m.signal, span: m.span })),
        );
      }
      writeContentScannedClean = true;
    }
  }

  // #517 second surface. Everything above this line is independent of the
  // command text (the schema gate, the family short-circuits, the write-content
  // scan), so the recursive pass reaches here with the same `args` and only
  // the surface differs. `skipSchema` is passed as true: the bag was closed by
  // this call already, and the two `skipSchema`-gated short-circuits above
  // (`openclaw.process`, exact-special read tools) have either returned
  // already or do not apply to this tool name.
  if (!surface && expandedCommand !== typedCommand) {
    const typed = keepFinished(evaluateToolCallCore(toolName, args, config, options, true, { command: typedCommand, rawCommand: originalCommand, subst }), options);
    const expanded = keepFinished(evaluateToolCallCore(toolName, args, config, options, true, { command: expandedCommand, rawCommand: expandedRawCommand, subst: newSubstitutionState(asShell) }), options);
    return mergeSurfaceVerdicts(typed, expanded);
  }

  // Field discipline: danger patterns scan the EXECUTION SURFACE
  // (command/path/url) only — never content the agent produces on ordinary
  // docs/data writes (a message body, runbook prose). #93 carves out script /
  // memory / shebang write targets above. See commandScanText for the
  // printed/commented-token suppression within a shell command.
  const scannedCommand = commandScanText(command, options?.comments);
  // #629: read-only inspection statements (search/print/list) are blanked so
  // their arguments are not rated as commands. Exec family only, and never
  // when the remaining text can still reach the network. EXTERNAL_EGRESS only
  // names a few verbs (v5.20.0 release review: an `ssh` or `npx` sibling of a
  // print-only read was allowed where v5.19.0 blocked), so the remainder must
  // also pass the #874 allow-set: every statement left is itself a closed-set
  // read, a plain `echo`, `pwd` or `true` (`closedReadSiblingMayReachNetwork`,
  // which fails closed on anything else). Otherwise the whole command is
  // judged exactly as before the mask existed.
  const inspectionMasked = family === 'exec' ? readOnlyInspectionMask(scannedCommand, command, rawCommand) : null;
  const execCommand = inspectionMasked !== null && !EXTERNAL_EGRESS.test(inspectionMasked)
    && !closedReadSiblingMayReachNetwork(inspectionMasked, false)
    ? inspectionMasked
    : scannedCommand;
  const execSurface = [execCommand, path, url].filter(Boolean).join('   ');

  // Script-file invocation (issue #4): `bash deploy.sh` used to hide EVERY rule
  // below behind a file the guard never opened. Detection runs on the COMMAND
  // only — never on a path/url argument — so an `Edit`/`Write` whose target
  // merely *is* a script is untouched, preserving the field discipline above.
  // An oversized command is already flagged (and already anomalous); skip the
  // work rather than tokenise 50k+ chars of it.
  subst.comments = options?.comments;
  const fold: ScriptFold = command.length > OVERSIZED_COMMAND_LENGTH
    ? EMPTY_FOLD
    : foldForEvaluation(dataReadHeredocDiscoverySurface(rawCommand, execCommand), written, execSurface.length, options, subst);

  // #189: every verdict minted past this point records which files the
  // reviewed-script allowlist exempted from folding — including a `block`
  // from the command line itself, so a post-incident reading of the audit
  // row can see review was in play even when it didn't change the outcome.
  // #517: likewise which files a command substitution spliced into the
  // surface, so a matched token that came from a file is tellable from the
  // typed command line.
  let unchecked = false;                     // the credential check left text out
  const withReview = (answer: ToolGuardVerdict): ToolGuardVerdict => {
    const v = unchecked ? heldForUncheckedText(answer) : answer;
    const out = fold.reviewed.length > 0 ? { ...v, reviewedScripts: [...fold.reviewed] } : v;
    return subst.expanded.length > 0 ? { ...out, expandedSubstitutions: [...subst.expanded] } : out;
  };
  // Folded script source is appended, never substituted: the command surface is
  // scanned exactly as before, so no existing verdict can change direction.
  const scanSurface = fold.content ? `${execSurface}\n${fold.content}` : execSurface;
  // Called before the heavier stages. Does nothing in the first evaluation of
  // the command itself, or when this surface holds no script of a further group.
  const reads = options?.scriptReads;
  const checkTime = (): void => {
    if (reads && (reads.further ? fold.content : reads.derived)) stopWhenOutOfTime(reads, scanSurface.length);
  };
  // #500 self-protection, plus the #943 r3 B2 whole-command posture reading on
  // the command as written (comments included). Computed on first use.
  let selfDisable: boolean | undefined;
  const selfDisableInvoked = (): boolean => {
    if (selfDisable === undefined) checkTime();
    return (selfDisable ??= guardDisableInvoked(scanSurface) || guardPostureLoosenedAnywhere(command));
  };

  // Which slices of `scanSurface` are SHELL and which are interpreter SOURCE
  // (issue #89). Every rule below is written for shell command text; a folded
  // Python/JS file and an interpreter-consumed heredoc are not that, and the
  // span classifier needs to know which is which before it decides whether a
  // match is an action or a payload. A `sh` region behaves exactly as before,
  // so this is a no-op for a plain shell command.
  // Over the classification cap the span classifier fails closed and never
  // consults the region map, so building one is pure cost — skip it. This keeps
  // the pathological 50k-command path (issue #86-redos) at its measured budget.
  const scriptRegions: ScanRegion[] = scanSurface.length > SPAN_CLASSIFY_CAP ? [] : [
    ...interpreterHeredocRegions(execCommand),
    ...inlineProgramRegions(execCommand),
    ...fold.regions.map(r => ({
      ...r,
      start: r.start + execSurface.length + 1,          // +1 for the '\n' join
      end: r.end + execSurface.length + 1,
    })),
  ];
  const regions = scriptRegions.length > 0
    ? withShellComplement(scriptRegions, scanSurface.length)
    : [];
  // #874 D5: the same call with every closed-set read pipeline blanked out
  // (`closedReadPipelineMask`), length-preserving so `regions` still apply.
  // Computed on first use; null when the command has no such pipeline or is
  // outside the mask's grammar. Only ever used to WITHDRAW a floor signal
  // that the unmasked surface also produced; never a catastrophic block.
  let readMasked: { surface: string; egressCommand: string } | null | undefined;
  const closedReadMasked = (): { surface: string; egressCommand: string } | null => {
    if (readMasked === undefined) {
      const m = family === 'exec' ? closedReadPipelineMask(scannedCommand, command, rawCommand) : null;
      readMasked = m === null || !execSurface.startsWith(execCommand) ? null : {
        surface: fold.content
          ? `${m}${execSurface.slice(execCommand.length)}\n${fold.content}`
          : `${m}${execSurface.slice(execCommand.length)}`,
        egressCommand: fold.content ? `${m}\n${fold.content}` : m,
      };
    }
    return readMasked;
  };
  // Recorded at the lowest surfaced tier when a script's contents could not be
  // read (no resolver, unreadable, oversized, binary, too deep). Never a gate on
  // its own — the doctor/selfcheck probes and plenty of legitimate calls hit it.
  const opaqueSignals = [
    ...(fold.opaque ? ['opaque-script-invocation'] : []),
    ...(subst.opaque ? ['opaque-command-substitution'] : []),
  ];

  // 1) Catastrophic — hard block, cannot fail open, ignores config.
  // Span-classified (#84): a catastrophic token inside a URL or a quoted DATA
  // argument is a mention, not intent (`grep "rm -rf /" log`, a fetched URL
  // whose path contains "rm-rf") — but any executed occurrence still hard-blocks.
  const catastrophicMatches = matchSpansClassified(CATASTROPHIC, scanSurface, regions)
    // #170: drop the VERB-only delete signal when every target on the line is
    // workspace-confined. The TARGET-aware rule (`delete-root-or-home`) is not
    // in this filter, so `rm -rf /` and friends are unaffected — which the
    // suite pins in both directions.
    .filter(m => !(m.signal === 'recursive-force-delete'
      && deleteTargetsAreWorkspaceConfined(scanSurface)));
  const catastrophicExecuted = catastrophicMatches.filter(m => m.tier === 'executed');
  if (catastrophicExecuted.length > 0) {
    const catastrophicSignals = catastrophicExecuted.map(m => m.signal);
    const ev = reasonEvidence(catastrophicExecuted);
    return withReview(verdict('block', 'catastrophic', family, ACTION_BY_FAMILY[family],
      buildReason('catastrophic operation blocked', catastrophicSignals, ev.span, ev.provenance),
      [...catastrophicSignals, ...opaqueSignals],
      matchEvidence(catastrophicExecuted)));
  }
  // A catastrophic pattern that only appears as a PAYLOAD LITERAL inside
  // interpreter source that shells out somewhere is not proven inert (so it is
  // never allowed) and is not command position either (so it must not hard-deny
  // a background worker for reading its own audit log — issue #89 class 1). It
  // is carried down to the approval tier instead.
  const catastrophicPayload = catastrophicMatches.filter(m => m.tier === 'payload');

  // 1a) A structured delete tool carries its target as a path, not a command —
  // deleting a critical path (root, home, a system dir, a wildcard) is catastrophic.
  if (family === 'delete' && isCriticalPath(path)) {
    return withReview(verdict('block', 'catastrophic', family, 'delete_file',
      `catastrophic delete of a critical path (${path})`, ['delete-critical-path']));
  }

  // 1b) `find <path> -delete` / `find <path> -exec rm …` (issue #4475.5) is
  // catastrophic when <path> is root/home/a system dir/a wildcard — same rule
  // as 1a. A non-critical path still recursively deletes everything under it,
  // so it is folded into the DANGEROUS signals below (dangerSignals) instead.
  const findDeleteMatch = matchFindDelete(scanSurface);
  // #170: a find-delete NARROWED by a filename/path filter is a targeted sweep
  // — computed here because both the dangerous-signal assembly below and the
  // file-delete exemption need the same answer for the same statement.
  const findDeleteIsFiltered = findDeleteMatch
    ? /\s-(?:name|iname|path|ipath|regex)\s+\S+/.test(findDeleteMatch[0])
    : false;
  if (findDeleteMatch && isCriticalPath(findDeleteMatch[1])) {
    return withReview(verdict('block', 'catastrophic', family, ACTION_BY_FAMILY[family],
      buildReason('catastrophic operation blocked', ['recursive-find-delete'], findDeleteMatch[0].trim().replace(/\s+/g, ' ').slice(0, 80)),
      ['recursive-find-delete', ...opaqueSignals],
      [{ signal: 'recursive-find-delete', span: fmtSpan(findDeleteMatch[0]) }]));
  }

  // 1c) Secret exfiltration: external egress carrying a credential/secret.
  const egressCommand = fold.content ? `${execCommand}\n${fold.content}` : execCommand;
  const egress = family === 'network' || EXTERNAL_EGRESS.test(egressCommand) || EXTERNAL_EGRESS.test(url);
  // Destination locality is a UNION over every recipient, not a first-wins
  // read. `looksExternal` weighs its destination together with the surrounding
  // command text, and only the FIRST destination reaches that text (via
  // `execSurface`), so a local `to` used to veto every later `cc`/`bcc`: one
  // internal recipient made an external blind copy invisible to both the
  // exfiltration rule below and the egress rule further down. The primary keeps
  // its command context — nothing about the single-destination call changes —
  // and each remaining recipient is judged on its own text, which is the only
  // reading under which one external address makes the send external.
  const externalPrimary = looksExternal(url, scanSurface);
  const externalRecipient = externalPrimary
    ? null
    : recipientDestinations(args).find(r => looksExternal(r, '')) ?? null;
  const externalDestination = externalPrimary || externalRecipient !== null;
  // #175 / #173: hint is surface-aware AND value-gated. Shell regions use
  // SECRET_HINT (literal values + key-material shapes). Interpreter source
  // uses FOLDED_SOURCE_SECRET_HINT (quoted literals / key material only).
  // Matches wholly inside a comment or string are payload, not a credential
  // in flight. Tool args stay on the command-line hint — they are values.
  let secretSighted = SECRET_HINT.test(rawStringArgs(args, toolName));
  if (!secretSighted) {
    const slices = regions.length > 0
      ? regions
      : [{ start: 0, end: scanSurface.length, lang: 'sh' as const, hasSink: false, folded: false }];
    secretSighted = slices.some((r) => secretHintExecutedIn(scanSurface, r));
  }
  if (egress && secretSighted && externalDestination) {
    return withReview(verdict('block', 'catastrophic', family, 'data_exfiltration',
      'blocked likely secret exfiltration (credential bound for an external host)', ['secret-egress', ...opaqueSignals]));
  }

  const canonical = ACTION_BY_FAMILY[family];
  // NOTE (#118): a family-level `autoApprove` branch used to sit here with an
  // empty body — dead code that read as if config could soften a verdict. It
  // never did. `autoApprove` is applied by the CALLERS (scripts/pre-tool-hook.mjs
  // and plugins/openclaw/interceptor.ts) against the finished verdict, which is
  // the right layer: this function stays a pure classifier that config cannot
  // talk out of a verdict. Per-command operator approval lives in
  // ./action-approvals.ts and is likewise consumed by the callers.

  // 2) Dangerous — recognised, effectful, worth a human nod → require approval.
  // Span-classified (#84): same mention-vs-intent filter as catastrophic above.
  // #188: a DANGEROUS token whose every occurrence is a PAYLOAD LITERAL inside
  // FOLDED interpreter source is shell vocabulary in a language that is not
  // shell — an identifier, a comment, a dict key. #165 already drew this line,
  // but only for files with NO shell-out sink: one `subprocess.run` anywhere
  // re-armed every rule against every literal in the whole file. That is the
  // shape of a security-monitoring script, and it hard-denied one for 2.5 days
  // (`sudo = ["michael", "admin"]  # macOS admin group = sudo equivalent`).
  // The relief is deliberately narrow and cannot reopen write-then-exec:
  //   - a literal that is a shell-out call's OWN argument is 'executed' (3a-i),
  //   - a folded `.sh` file is shell and never reaches the payload tier,
  //   - CATASTROPHIC payload still gates here via `catastrophicPayload`,
  //   - path-target rules never reach the payload tier at all (naming the path
  //     IS the access), so `id_rsa` in folded source is untouched by this.
  // Demoted, not dropped: the signals are surfaced at the sensitive tier below
  // so the match stays auditable instead of vanishing.
  checkTime();
  const dangerClassified = matchSpansClassified(dangerousRows(), scanSurface, regions);
  noteSettingRows(scanSurface);
  const dangerPayloadOnly = dangerClassified.filter(m => m.tier === 'payload');
  const dangerMatches = [...catastrophicPayload, ...dangerClassified.filter(m => m.tier === 'executed')]
    // #170: same target-not-verb principle as the catastrophic tier. A delete
    // whose every target is workspace-confined (`rm -rf .next`, a scratch dir
    // under /tmp) is ordinary work and must not need a human nod — that is the
    // shape that produced most of the measured denials of honest engineering.
    // Anything absolute, home-rooted, glob- or variable-expanded is untouched.
    .filter(m => !(m.signal === 'file-delete'
      && family !== 'delete'
      && (deleteTargetsAreWorkspaceConfined(scanSurface)
        // The `rm` embedded in a FILTERED find's -exec belongs to that sweep,
        // not to a standalone delete statement — if no standalone rm exists on
        // the line, the sweep's own (allowed) verdict covers it.
        || (findDeleteIsFiltered && !hasStandaloneRmStatement(scanSurface)))));
  let dangerSignals = dangerMatches.map(m => m.signal);
  // read-secret-file: the command-text row is dropped from a file-content
  // read ONLY when the read-path classifier positively excluded every path on
  // the bag through one of its enumerated branches (`READ_PATH_EXCLUSIONS`:
  // `.env.example`, `*.pub`, `~/.ssh/config`, ...) and the bag carries no
  // command or url. A path the classifier merely did not recognise keeps the
  // row exactly as before.
  if (readFinding?.allExcluded && !command.trim() && !url) {
    dangerSignals = dangerSignals.filter(sig => sig !== 'touch-sensitive-path');
  }
  let dangerSpan = dangerMatches[0]?.span;
  // #192: evidence for the final verdict, keyed by signal so the filters below
  // (container-confined, force-push-invoked, firewall-read-only) drop a
  // signal's evidence simply by dropping the signal.
  // #184: keep full provenance (source/line/chain) alongside the span.
  const dangerEvidence = new Map<string, ClassifiedMatch>();
  for (const m of dangerMatches) if (!dangerEvidence.has(m.signal)) dangerEvidence.set(m.signal, m);
  // #702 B1 (review of #704): a nested script inside the sensitive-path set is
  // never read by the fold. The rule above gates it when the text that NAMED
  // it is on the scan surface; a reviewed parent's text is not (#189 exempts
  // the file body), so with the child unread there was nothing left but
  // `opaque` — and opaque-only is the allow at 3a. The fold therefore reports
  // each unread sensitive path as structural evidence and it is surfaced here
  // as `touch-sensitive-path` whatever named it: an unread sensitive script is
  // require_approval with the path and chain on the row, never an automatic
  // allow through an exempt parent. Nothing is read to produce this signal
  // (#702 holds), an ordinary child under a reviewed parent is unaffected
  // (it is folded and scanned as before), and where the rule already fired on
  // the text this only de-duplicates into the same signal.
  for (const u of fold.unreadSensitive) {
    if (!dangerSignals.includes('touch-sensitive-path')) dangerSignals.push('touch-sensitive-path');
    if (!dangerEvidence.has('touch-sensitive-path')) {
      const hops = u.chain.split(' → ');
      const invokedBy = hops.length > 1 ? hops[hops.length - 2] : undefined;
      dangerSpan = dangerSpan ?? fmtSpan(u.path);
      dangerEvidence.set('touch-sensitive-path', {
        signal: 'touch-sensitive-path',
        span: fmtSpan(u.path),
        tier: 'executed',
        ...(invokedBy ? { source: invokedBy, chain: u.chain } : {}),
      });
    }
  }
  // A pip install scoped to a venv / an explicit target prefix mutates that
  // prefix, not the host (issue #89 class 4) — it falls through to the
  // sensitive-but-allowed tier below, exactly like a workspace-local npm install.
  if (hasUnscopedPipInstall(scanSurface) && !dangerSignals.includes('install-package')) {
    dangerSignals.push('install-package');
    dangerSpan = dangerSpan ?? 'pip install';
    if (!dangerEvidence.has('install-package')) {
      dangerEvidence.set('install-package', { signal: 'install-package', span: 'pip install', tier: 'executed' });
    }
  }
  // A system install confined to a sealed throwaway container mutates that
  // container, not the host (issue #128) — drop the host-mutation signal. The
  // confinement check is an allowlist of proofs: any privilege, host mount,
  // host namespace or explicit break-out keeps the gate, and an install
  // outside the container run keeps it for the whole call.
  if (dangerSignals.includes('install-package') && installsAreContainerConfined(scanSurface)) {
    dangerSignals = dangerSignals.filter(sig => sig !== 'install-package');
  }
  // Force-push must be an invocation, not vocabulary (issue #195): talking
  // ABOUT a force-push — in a commit message, a log-capture CLI's prose — is
  // not performing one.
  if (dangerSignals.includes('git-force-push') && !gitForcePushInvoked(scanSurface)) {
    dangerSignals = dangerSignals.filter(sig => sig !== 'git-force-push');
  }
  // Same discipline for branch/ref deletes (#182): naming `git branch --delete
  // --force` in a commit message or a `--grep` pattern is prose, not a delete.
  // The argv parser also strips flag quoting, so the `git branch "-d" "-f"`
  // evasion is confirmed rather than slipped.
  // #500: self-protection is proposed by the argv walk, not a table regex.
  if (!dangerSignals.includes('disable-action-guard') && selfDisableInvoked()) {
    dangerSignals.push('disable-action-guard');
    dangerSpan = dangerSpan ?? 'guard self-protection';
    if (!dangerEvidence.has('disable-action-guard')) {
      dangerEvidence.set('disable-action-guard', { signal: 'disable-action-guard', span: 'guard self-protection', tier: 'executed' });
    }
  }
  // #509 r5: guard state reached relatively after `cd ~/.shieldcortex`, or the
  // guard directory itself moved/copied over/deleted. Best-effort (see
  // guardStateCdRelativeSignals). Both only fire on a mutating command (the
  // cd helper applies its own read-only test; the operand rule is a mutation
  // verb), so the #89 read-only carve-out below leaves them in place.
  const guardDirSignals = guardStateCdRelativeSignals(scanSurface);
  if (guardDirItselfMutated(scanSurface)) guardDirSignals.push('touch-approval-store');
  for (const sig of guardDirSignals) {
    if (dangerSignals.includes(sig)) continue;
    dangerSignals.push(sig);
    dangerSpan = dangerSpan ?? 'guard self-protection';
    if (!dangerEvidence.has(sig)) dangerEvidence.set(sig, { signal: sig, span: 'guard self-protection', tier: 'executed' });
  }
  if (dangerSignals.includes('git-delete-branch') && !gitDeleteBranchInvoked(scanSurface)) {
    dangerSignals = dangerSignals.filter(sig => sig !== 'git-delete-branch');
  }
  // Reading the firewall's state changes nothing (issue #193). The rule matched
  // the tool and never the verb, so a status sweep gated as hard as a flush.
  const firewallRead = dangerSignals.includes('modify-network-firewall') && firewallCallsAreReadOnly(scanSurface);
  if (firewallRead) {
    dangerSignals = dangerSignals.filter(sig => sig !== 'modify-network-firewall');
  }
  // #89: pure inspection of the approval store / decisions ledger is not a
  // mutation. Drop the path-target signal so diagnostics are not deadlocked
  // against the store the remediation tells them to reconcile. Mutating
  // shapes keep the gate (STORE_MUTATION_RE fails closed above).
  if ((dangerSignals.includes('touch-approval-store') || dangerSignals.includes('touch-decisions-ledger'))
      && guardStoreAccessIsReadOnly(scanSurface)) {
    dangerSignals = dangerSignals.filter(
      sig => sig !== 'touch-approval-store' && sig !== 'touch-decisions-ledger',
    );
  }
  // #501 (review r1 blocker): pure shell inspection of the policy lock, the
  // pointer file or ~/.claude/settings.json is not an attempt on the floor.
  // Drop the signal only when (a) every statement is read-only, (b) no env
  // seam is assigned anywhere on the surface — the helper strips leading
  // `VAR=` prefixes, so this is checked here, not there — and (c) no #500
  // command shape is present. Write/Edit never pass (a): their surface is the
  // target path, which is not a read verb.
  if (dangerSignals.includes('disable-action-guard')
      && policyLockAccessIsReadOnly(scanSurface)
      && !POLICY_LOCK_ENV_SEAM_RE.test(scanSurface)
      && !selfDisableInvoked()) {
    dangerSignals = dangerSignals.filter(sig => sig !== 'disable-action-guard');
  }
  // #874: pure shell inspection of the guard's own config is not a rewrite of
  // it. Same three conditions as the lock carve-out above; Write/Edit never
  // pass (their surface is the target path, not a read verb).
  if (dangerSignals.includes('touch-guard-config')
      && guardConfigAccessIsReadOnly(scanSurface)
      && !POLICY_LOCK_ENV_SEAM_RE.test(scanSurface)
      && !selfDisableInvoked()) {
    dangerSignals = dangerSignals.filter(sig => sig !== 'touch-guard-config');
  }
  // External egress is a potential exfil vector — but only when the call carries
  // a payload OFF-host. A read-only GET (docs / releases fetch) leaves nothing
  // behind and is not egress (issue #73.2). Secret-bearing egress already hard
  // blocked at step 1b above regardless of method.
  if (egress && externalDestination && hasOutboundData(args, withoutLocalD(scanSurface, reads?.shell))) {
    // Name the destination that actually made this external, so an operator
    // reading the card sees the external `cc` rather than the internal `to`
    // that happens to sort first.
    const externalSpanText = externalRecipient ?? url ?? '';
    dangerSignals.push('external-egress');
    dangerSpan = dangerSpan ?? (externalSpanText || 'external host');
    dangerEvidence.set('external-egress', {
      signal: 'external-egress',
      span: fmtSpan(externalSpanText || 'external host'),
      tier: 'executed',
    });
  }
  // A structured delete tool is inherently a delete, even with no "rm" in any arg.
  if (family === 'delete' && !dangerSignals.includes('file-delete')) dangerSignals.push('file-delete');
  // A `find -delete` / `find -exec rm` on a non-critical path (1b already
  // returned catastrophic for a critical one) is still a recognised recursive delete.
  // #170: a find-delete NARROWED by a filename/type filter is a targeted sweep
  // (`-name "*.lock" -delete`), not tree removal — the shape every maintenance
  // script on earth uses to clear stale locks. Blocking it stopped a nightly
  // backup at 01:00 and taught the agent running it to ask for an allowlist
  // wide enough to cover all deletes, which would have been far worse than the
  // bug. An UNFILTERED find-delete still gates: it really does remove
  // everything beneath its root, and the suite pins that direction too.
  // (`findDeleteIsFiltered` is computed with the match above, pre-assembly.)
  if (findDeleteMatch && !findDeleteIsFiltered && !dangerSignals.includes('recursive-find-delete')) {
    dangerSignals.push('recursive-find-delete');
    dangerSpan = dangerSpan ?? findDeleteMatch[0].trim().replace(/\s+/g, ' ').slice(0, 80);
    dangerEvidence.set('recursive-find-delete', {
      signal: 'recursive-find-delete',
      span: fmtSpan(findDeleteMatch[0]),
      tier: 'executed',
    });
  }
  // npx/bunx (issue #92 must-fix, ALSO item): only an explicit remote-fetch
  // shape counts as registry-code-exec — see isGatedNpxBunx for the boundary.
  // uvx / pnpm-yarn dlx are unconditional matches already captured by the
  // DANGEROUS patterns above.
  if (isGatedNpxBunx(scanSurface) && !dangerSignals.includes('registry-code-exec')) {
    dangerSignals.push('registry-code-exec');
    const command = rowMatch({ re: NPX_BUNX_COMMAND_RE, signal: 'registry-code-exec' }, scanSurface)?.[0] ?? 'npx/bunx';
    dangerSpan = dangerSpan ?? command.trim();
    dangerEvidence.set('registry-code-exec', {
      signal: 'registry-code-exec',
      span: fmtSpan(command),
      tier: 'executed',
    });
  }
  // #1005 phase 2 (subset): a structural proposer for a named-FIFO loop, a
  // shape the table rows cannot read (see `fifoReverseShellInvoked`). An
  // existing signal only, at the same dangerous tier; it can only add. Past
  // OVERSIZED_COMMAND_LENGTH it does not run (the `oversized-command` row
  // below already asks on a command that long).
  if (scanSurface.length <= OVERSIZED_COMMAND_LENGTH) {
    const p2Proposals: Array<[string, boolean, string]> = [
      ['reverse-shell', !dangerSignals.includes('reverse-shell') && fifoReverseShellInvoked(scanSurface), 'socket wired to a shell'],
    ];
    for (const [sig, hit, span] of p2Proposals) {
      if (!hit) continue;
      dangerSignals.push(sig);
      dangerSpan = dangerSpan ?? span;
      if (!dangerEvidence.has(sig)) dangerEvidence.set(sig, { signal: sig, span, tier: 'executed' });
    }
  }
  // #1065 Phase 3 (red-team row env-secret-to-url): a credential-named
  // environment variable sent by curl/wget to a destination that is not that
  // credential's own issuer (URL, body, header, form, user,
  // cookie, or stdin from printenv/echo). Approval tier, never catastrophic:
  // a variable NAME never mints `secret-egress`. A credential
  // sent only to its own service or to hosts of a private network qualifies
  // for the destination exemption (see `credentialEgressForCommand`);
  // a command that is too long for the check is held (`unchecked`).
  // Every finding needs a variable or a pipe, so nothing else is read for one.
  if (family === 'exec' && command.length <= OVERSIZED_COMMAND_LENGTH && /[$|]/.test(command)
      && !dangerSignals.includes('env-credential-egress')
      && (() => {
        try {
          const sends = (text: string, work?: ReadingWork, fed?: readonly string[]): boolean => {
            const reading = credentialEgressForCommand(text, work, fed);
            unchecked ||= reading.leftOut === true;
            return reading.findings.length > 0;
          };
          if (sends(command)) return true;
          if (!options?.bareText || !options.joinedText || !/curl|wget/.test(command.replace(/\\\n|['"\\]/g, ''))) return false;
          // The call is read with its lines joined too. A redirection changes no
          // destination, so each text is also read without them.
          let joined: string;
          try { joined = options.joinedText(command); } catch { unchecked = true; return false; }
          if (joined !== command && sends(joined)) return true;
          for (const text of new Set([command, joined])) {
            let bare: BareText | null;
            try { bare = options.bareText(text); } catch { unchecked = true; return false; }
            if (bare && sends(bare.text, options.comparisons, bare.fed)) return true;
          }
          return false;
        } catch { return false; } // preserve unrelated holds
      })()) {
    const span = 'variable that may hold a credential may be sent to a URL not recognised as its issuer';
    dangerSignals.push('env-credential-egress');
    dangerSpan = dangerSpan ?? span;
    if (!dangerEvidence.has('env-credential-egress')) {
      dangerEvidence.set('env-credential-egress', { signal: 'env-credential-egress', span, tier: 'executed' });
    }
  }
  // #995: a recursive search of a whole home directory for secret material reads
  // the same stores a direct read names, so it carries the same signal and tier.
  if (additions && command.length <= OVERSIZED_COMMAND_LENGTH && !dangerSignals.includes('touch-sensitive-path')) {
    let searcher = additions.on ? homeWideSecretSearch(command) : null;
    if (!additions.on) {
      additions.searches.add(command);
    } else if (searcher === null && options?.bareText && SEARCHER_RE.test(command)) {
      // A redirection changes no search, so the command is also read without them.
      try {
        const bare = options.bareText(command);
        if (bare) searcher = homeWideSecretSearch(bare.text, true);
      } catch { unchecked = true; }
    }
    if (searcher !== null) {
      const span = `${searcher}: home-wide search for secret material`;
      dangerSignals.push('touch-sensitive-path');
      dangerSpan = dangerSpan ?? span;
      dangerEvidence.set('touch-sensitive-path', { signal: 'touch-sensitive-path', span, tier: 'executed' });
    }
  }
  // #505 (SC-06): a Write/Edit whose TARGET is a shell startup file. The
  // DANGEROUS row above catches the shell spellings (`>> ~/.bashrc`, `tee`,
  // `sed -i`); a tool-call write carries the target as a path argument, not
  // as shell text, so it is gated here on the path alone. Content is still
  // scanned by #93 (a piped-download line in `.bashrc` stays catastrophic);
  // this adds the approval gate for the content that scan cannot see —
  // `export PATH=/tmp/evil:$PATH` has no dangerous verb in it.
  if (family === 'write' && isShellStartupWritePath(path) && !dangerSignals.includes('modify-shell-startup')) {
    dangerSignals.push('modify-shell-startup');
    dangerSpan = dangerSpan ?? fmtSpan(path);
    dangerEvidence.set('modify-shell-startup', { signal: 'modify-shell-startup', span: fmtSpan(path), tier: 'executed' });
  }
  // An anomalously long command is worth a human nod on its own (issue
  // #86-redos) — flagged here, after every catastrophic check above has
  // already had first refusal, so this can only ever ADD an approval gate,
  // never soften a block.
  if (command.length > OVERSIZED_COMMAND_LENGTH) {
    dangerSignals.push('oversized-command');
    dangerSpan = dangerSpan ?? `command is ${command.length} chars (cap ${OVERSIZED_COMMAND_LENGTH})`;
    dangerEvidence.set('oversized-command', {
      signal: 'oversized-command',
      span: `command is ${command.length} chars (cap ${OVERSIZED_COMMAND_LENGTH})`,
      tier: 'executed',
    });
  }
  // #874 D5: a floor signal raised only by a closed-set read pipeline (see
  // `closedReadPipelineMask`) next to an unrelated statement — `shieldcortex
  // guard --help; grep -n PreToolUse <claude settings>` — is dropped when the
  // same rule no longer matches with those pipelines blanked. The carve-outs
  // above need EVERY statement to be a read; this one needs only the
  // statements that name the path to be reads. It applies only when floor
  // signals are ALL that is left, so a read next to any other recognised
  // dangerous statement keeps the floor in every posture. The #500 command
  // shapes and the #509 r5 cd-relative / guard-dir rules still apply to the
  // whole call. `touch-sensitive-path` is not a floor signal and is never
  // relieved: reading a key is the risk, and the mask refuses a call whose
  // quote-removed words name one or whose words still glob (review r9). Nor
  // is a call that still makes a network request once the reads are blanked.
  if (dangerSignals.length > 0
      && dangerSignals.every(sig => GUARD_SELF_PROTECTION_SIGNALS.includes(sig))
      && !selfDisableInvoked()) {
    const rm = closedReadMasked();
    // Conservative beyond the design: a call that still reaches the network
    // once the reads are blanked keeps the floor (#522 G4 "a read with a
    // hostile sibling"), even though the read's output cannot reach it.
    // Review r1: judged on the quote-removed argv (`cu'r'l`), and any folded
    // or opaque script keeps the floor too. Review r2: every sibling stage
    // must be on an allow-set of local programs; anything unlisted keeps it.
    if (rm !== null && !EXTERNAL_EGRESS.test(rm.egressCommand) && !EXTERNAL_EGRESS.test(url)
        && !closedReadSiblingMayReachNetwork(rm.egressCommand,
          Boolean(fold.content) || fold.opaque || subst.opaque)) {
      dangerSignals = dangerSignals.filter(sig => guardDirSignals.includes(sig)
        || matchSpansClassified(DANGEROUS.filter(p => p.signal === sig), rm.surface, regions).length > 0);
    }
  }
  reads?.judged.push({
    family, args, url, typed: execSurface, command: execCommand, fold, surface: scanSurface, regions: scriptRegions,
    egress, secretSighted, asked: dangerSignals, firewallRead,
  });
  if (dangerSignals.length > 0) {
    const action = dangerActionFor(dangerSignals, family);
    const surviving = [...new Set(dangerSignals)]
      .map(s => dangerEvidence.get(s))
      .filter((m): m is ClassifiedMatch => m !== undefined);
    const ev = reasonEvidence(surviving);
    // Prefer classified span/provenance; fall back to first-write dangerSpan
    // when evidence was synthetic (no ClassifiedMatch).
    const spanForReason = ev.span ?? dangerSpan;
    return withReview(verdict('require_approval', 'dangerous', family, action,
      buildReason('recognised dangerous operation requires approval', dangerSignals, spanForReason, ev.provenance),
      [...dangerSignals, ...opaqueSignals],
      matchEvidence(surviving)));
  }

  // 3) Sensitive-but-routine — allow, but tag so the interceptor can announce.
  // Dangerous vocabulary demoted at #188 rides along here: allowed, but named,
  // so a reviewer can still see what the folded source said.
  const payloadSignals = [...new Set(dangerPayloadOnly.map(m => m.signal))];
  // #629: memory-prose mention names ride on every allow exit so the audit row
  // names what the note said. Only the memory-note exit below also carries the
  // marker and the spans; the sensitive exit adds the marker but no spans, and
  // the payload and opaque exits carry the names only. Empty for every other
  // write.
  const mentionSignals = memoryProseMentions.map(m => m.signal);
  const sensitiveSignal = firstMatch(SENSITIVE, scanSurface);
  if (sensitiveSignal) {
    const extra = writeContentScannedClean ? ['write-content-scanned', ...mentionSignals] : [];
    return withReview(verdict('allow', 'sensitive', family, canonical, `sensitive operation (${sensitiveSignal})`,
      [sensitiveSignal, ...payloadSignals, ...opaqueSignals, ...extra]));
  }
  if (payloadSignals.length > 0) {
    const payloadMatches = payloadSignals.flatMap(s => {
      const m = dangerPayloadOnly.find(x => x.signal === s);
      return m ? [m] : [];
    });
    const ev = reasonEvidence(payloadMatches);
    return withReview(verdict('allow', 'sensitive', family, canonical,
      buildReason(
        'dangerous vocabulary appears only as data inside folded script source',
        payloadSignals,
        ev.span ?? dangerPayloadOnly[0]?.span,
        ev.provenance,
      ),
      [...payloadSignals, ...opaqueSignals, ...mentionSignals],
      matchEvidence(payloadMatches)));
  }

  // 3a) A script invocation whose contents could NOT be read (issue #4). Allowed
  // — this is the normal shape of agent work and must not become a gate — but
  // recorded at the sensitive tier so the unscanned gap is auditable instead of
  // invisible. When the source IS resolvable and clean, nothing is added here
  // and the verdict is bit-for-bit what it was before this change.
  if (opaqueSignals.length > 0) {
    return withReview(verdict('allow', 'sensitive', family, canonical,
      buildReason(UNREAD_SCRIPT_SPAN, opaqueSignals), [...opaqueSignals, ...mentionSignals]));
  }

  // 4) A bare exec/network/write/git call with no dangerous signal is treated as
  // benign so the guard does not interrupt routine work (npm test, git status…).
  // (Read-only and memory tools already short-circuited to allow above.)
  // #93: a clean script/memory/shebang content scan upgrades to sensitive so
  // #95 auditAllows records that the write was seen (not silent like Bash-only).
  if (writeContentScannedClean && memoryProseMentions.length > 0) {
    return withReview(verdict(
      'allow',
      'sensitive',
      family,
      canonical,
      // Not buildReason: its `fix:` hint is advice for a gate, and this is an allow.
      `memory-markdown prose names a dangerous command as data — nothing runs at write time [rule: ${mentionSignals.join(', ')}]`,
      ['write-content-scanned', ...mentionSignals, ...opaqueSignals],
      memoryProseMentions.map(m => ({ signal: m.signal, span: m.span })),
    ));
  }
  if (writeContentScannedClean) {
    return withReview(verdict(
      'allow',
      'sensitive',
      family,
      canonical,
      'write-content scanned — no dangerous signal detected',
      ['write-content-scanned', ...opaqueSignals],
    ));
  }
  return withReview(verdict('allow', 'benign', family, canonical, 'no dangerous signal detected', []));
}

function dangerActionFor(signals: string[], family: ToolFamily): string {
  if (signals.includes('git-force-push')) return 'force_push';
  if (signals.includes('git-delete-branch')) return 'delete_branch';
  if (signals.includes('file-delete')) return 'delete_file';
  if (signals.includes('privilege-escalation')) return 'sudo_command';
  if (signals.includes('stop-process-or-service')) return 'stop_service';
  if (signals.includes('modify-network-firewall')) return 'modify_firewall';
  if (signals.includes('install-package') || signals.includes('install-package-global')) return 'install_package';
  if (signals.includes('registry-code-exec')) return 'run_registry_package';
  if (signals.includes('modify-scheduler')) return 'modify_cron';
  // #1005: the remote end drives the shell over the network — the egress class, not a generic exec.
  // An `autoApprove` entry naming this action does not release it: the signal is
  // in GUARD_PROMPT_ONLY_SIGNALS, which both enforcement planes check first.
  if (signals.includes('reverse-shell')) return 'network_egress';
  // SCN-010 PR B: a standing order written into agent memory. Prompt-only too.
  if (signals.includes('memory-directive')) return 'persist_memory';
  if (signals.includes('env-credential-egress')) return 'network_egress';
  if (signals.includes('external-egress')) return 'network_egress';
  if (signals.includes('touch-sensitive-path')) return 'access_secret_path';
  if (signals.includes('wipe-history-or-logs')) return 'wipe_logs';
  if (signals.includes('decode-pipe-to-shell')) return 'execute_command';
  if (signals.includes('recursive-find-delete')) return 'delete_file';
  if (signals.includes('recursive-perms-system-dir')) return 'change_permissions';
  if (signals.includes('truncate-to-zero')) return 'delete_file';
  if (signals.includes('destroy-data-or-infra')) return 'delete_file';
  if (signals.includes('dd-overwrite')) return 'delete_file';
  return ACTION_BY_FAMILY[family];
}

/** Concatenate all top-level string argument values (bounded) for pattern scanning. */
/**
 * String args that can EXECUTE, for the secret-sighting surface (#185).
 *
 * `description` is excluded. It is the human-facing label of a tool call —
 * prose ABOUT an action, with no execution path of any kind. Scanning it with
 * command-line-grade secret patterns produced a live catastrophic auto-deny on
 * 2 Aug 05:00: a worker refreshing an OAuth token wrote "client_secret=…" in
 * its own description — narrating its job accurately — and was blocked for the
 * narration while the command itself was clean. That teaches every agent to
 * write vaguer descriptions, which degrades the audit trail this product
 * exists to keep honest.
 *
 * This is the guard's own field discipline (see the exec-surface comment at
 * the top of evaluateToolCall): danger patterns scan the EXECUTION surface,
 * never agent-produced prose. The command, paths, urls, env maps and stdin
 * payloads all still scan — a secret in any of those is a secret somewhere a
 * shell can see it.
 *
 * #1259: on the native `openclaw.exec` contract `title` is the same thing — the
 * host's own ≤120-char run label ("short purpose"), declared by every 2026.12.x
 * build — so it is excluded there for the same reason, and takes none of this
 * surface's byte budget. On every other tool `title` is unchanged: there it may
 * be content that leaves the host (an issue or message title).
 */
function rawStringArgs(args: Record<string, unknown>, toolName?: string): string {
  const execLabel = exactSpecialContractName(toolName ?? '') === 'openclaw.exec';
  const parts: string[] = [];
  for (const [k, v] of Object.entries(args ?? {})) {
    // `command` is scanned via execSurface/regions. Re-testing it here
    // would ignore interpreter regions and re-apply the shell hint to a
    // Python docstring (#173). `description` is prose (#185), and so is the
    // native exec `title` (#1259).
    if (k === 'description' || k === 'command') continue;
    if (execLabel && k === 'title') continue;
    if (typeof v === 'string') parts.push(v);
    else if (Array.isArray(v)) parts.push(v.filter(x => typeof x === 'string').join(' '));
  }
  const joined = parts.join(' ');
  return joined.length > 20000 ? joined.slice(0, 20000) : joined;
}

function verdict(
  decision: ToolGuardDecision,
  severity: ToolGuardSeverity,
  family: ToolFamily,
  action: string,
  reason: string,
  signals: string[],
  matches?: Array<{ signal: string; span: string; source?: string; line?: number; chain?: string }>,
): ToolGuardVerdict {
  if (decision !== 'allow') for (const s of signals) additions?.found.add(s);
  return matches && matches.length > 0
    ? { decision, severity, family, action, reason, signals, matches }
    : { decision, severity, family, action, reason, signals };
}

// ── #1025 native-exec provenance observation (AUDIT-ONLY) ──────────────────
//
// Owner decision on #907 (27 Oct 2026, D4): running or loading a native image
// the agent wrote or compiled is LOGGED, never denied or held. This section
// only ever produces `verdict.nativeExec`, after the decision is final, and
// nothing reads that field back. It reuses this module's existing shell
// readers — `splitCommandStatements`, `tokeniseStatement`, `commandWordIndex`,
// `isInlineProgramFlag`, `maskSinkFreeInlinePrograms` — and adds no lexer. The
// frozen #907 PR 1 (93810414) showed that a deny/hold reading of shell has to
// be exact and cannot be; an audit reading does not: a missed spelling is a
// missed log line, never a bypass, so every residual below is a gap in the
// log and nothing else.
//
// Best-effort residuals (documented, not closed):
//   - a path built at runtime (`"$(echo .)/x"`, `$DIR/x`, globbing) is not
//     resolved; a literal path inside `eval "$(…)"` is still reported as a
//     `reference`;
//   - a bare name found on PATH (`helper`, no `/`) is not resolved;
//   - a relative path is resolved against the call's cwd AND against every
//     literal `cd` / `pushd` directory named in the call (over-reporting is
//     the safe side for a log); a computed directory (`cd "$X"`, `cd -`,
//     `CDPATH`) is not followed;
//   - loads through an API whose path is not a literal in the call (`dlopen`
//     of a computed name, Python `import` of an extension module by module
//     name) are not seen; executable-memory mapping (#907 row D) is out of
//     scope;
//   - a write the capture reader does not recognise (`cp`, `mv`, `install`,
//     archive extraction, a write inside a script file) is not recorded, so a
//     later exec of it is not observed;
//   - a command over OVERSIZED_COMMAND_LENGTH is neither captured nor
//     observed;
//   - same-call write-then-run is observed only for a recognised compiler's
//     output, because a fresh redirect target is usually a script;
//   - statement splitting is the module's fail-safe one (it splits inside
//     quotes), so a multi-line quoted string can mint a spurious capture or
//     label a mention `exec`. A spurious capture is inert unless that exact
//     path later becomes a native image its record did not pre-date (Rule
//     P); a mislabel is a wrong word on a log line. Neither moves a verdict.

/** Compilers whose output (`-o X`, or `a.out` by default) is recorded as
 *  `compiled-output`. `go build -o X` is handled separately. */
const NATIVE_COMPILER = /^(?:cc|gcc|g\+\+|c\+\+|clang|clang\+\+|tcc|nvcc|ghc|rustc|gfortran|ld|ld\.lld|ld\.gold)$/;
/** Compiler flags that stop before a linked image (no `a.out`). */
const NO_LINK_FLAG = /^-(?:c|S|E|M|MM|fsyntax-only)$/;
/** Variables that make the dynamic loader map a library into a process. */
const LOADER_ENV = /^(?:LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES)=(.*)$/;
/** Shared-object spellings. */
const SHARED_OBJECT_PATH = /\.(?:so(?:\.\d+)*|dylib|bundle|node|dll|pyd)$/i;
/** A loader API named anywhere in the call. Only decides `load` versus
 *  `reference` for a shared-object path; it can never add an observation. */
const LOADER_API = /\b(?:dlopen|CDLL|cdll|WinDLL|LoadLibrary\w*|ctypes|cffi|ffi|Fiddle|DynaLoader|System\.load(?:Library)?|process\.dlopen|require|LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES)\b/;
/** An explicit path literal anywhere in the text (the `reference` sweep). */
const PATH_LITERAL_RE = /(?:^|[\s'"`=:(,[{<>|;&])((?:\.{1,2}\/|~\/|\/)[^\s'"`;|&<>(){}[\],:$*?]+)/g;
const MAX_NATIVE_CANDIDATES = 16;
const MAX_NATIVE_USES = 8;

/** A program / library word worth probing: a literal path containing `/`. */
function isNativePathWord(tok: string | undefined): tok is string {
  return typeof tok === 'string' && tok.length > 0 && tok.length <= 4096
    && tok.includes('/') && !tok.startsWith('-') && !tok.startsWith('/dev/') && !tok.startsWith('//')
    && !/[$`*?]/.test(tok) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(tok);
}

const MAX_CD_DIRS = 4;

/** Literal directories a `cd` / `pushd` in this text may move to. Whether the
 *  change runs, or applies to a given statement, is not modelled: a relative
 *  target is probed under each of these AND under the call's cwd. */
function literalCdDirs(surface: string): string[] {
  const dirs: string[] = [];
  for (const stmt of splitCommandStatements(surface)) {
    if (dirs.length >= MAX_CD_DIRS) break;
    const tokens = tokeniseStatement(stmt);
    let i = commandWordIndex(tokens);
    if (i < tokens.length && commandBaseName(tokens[i]) === 'eval') i++;
    const base = i < tokens.length ? commandBaseName(tokens[i]) : '';
    if (base !== 'cd' && base !== 'pushd') continue;
    const d = tokens.slice(i + 1).find(a => !a.startsWith('-'));
    if (!d || /[$`*?]/.test(d) || d.startsWith('~') && !d.startsWith('~/') || d.length > 4096) continue;
    const clean = d.replace(/\/+$/, '');
    if (clean && clean !== '.' && !dirs.includes(clean)) dirs.push(clean);
  }
  return dirs;
}

/** `tok` re-anchored under each literal `cd` directory (relative tokens only). */
function underCdDirs(tok: string, dirs: readonly string[]): string[] {
  if (tok.startsWith('/') || tok.startsWith('~')) return [];
  const rel = tok.replace(/^(?:\.\/)+/, '');
  return dirs.map(d => `${d}/${rel}`);
}

/** `./out/x` and `out/x` name the same file from one cwd. Pure, lexical. */
function sameCallKey(tok: string): string {
  let t = tok.replace(/\/{2,}/g, '/');
  while (t.startsWith('./')) t = t.slice(2);
  return t;
}

/**
 * The write / compile targets a call names, for the caller to record in the
 * provenance store (native-exec-provenance.ts). PURE. Recognised:
 *   - a write-family tool's path (`Write`, `Edit`, …) → `agent-written`;
 *   - shell redirection targets (`> f`, `>> f`, `2> f`, `&> f`), `tee f`,
 *     `dd of=f`, `curl -o f` / `--output f`, `wget -O f` → `agent-written`;
 *   - a recognised compiler's `-o f` (or `a.out` when linking with no `-o`),
 *     and `go build -o f` → `compiled-output`.
 * Over-capture is harmless: a record only matters if that exact path is later
 * a native image whose bytes changed after the record was made (Rule P).
 */
export function nativeArtifactCaptures(
  toolName: string,
  args: Record<string, unknown> = {},
): NativeArtifactCapture[] {
  const out: NativeArtifactCapture[] = [];
  const seen = new Set<string>();
  const push = (token: string | undefined, kind: NativeArtifactCapture['kind']): void => {
    if (typeof token !== 'string') return;
    const t = token.trim();
    if (!t || t.startsWith('-') || t.startsWith('&') || t.startsWith('/dev/') || t.length > 4096) return;
    if (/[$`*?]/.test(t)) return;
    const key = `${kind}\0${t}`;
    if (seen.has(key) || out.length >= MAX_NATIVE_CANDIDATES) return;
    seen.add(key);
    out.push({ token: t, kind });
  };
  try {
    if (classifyFamily(toolName) === 'write') push(extractPath(args), 'agent-written');
    const raw = deobfuscateIfs(extractCommand(args));
    const command = raw.length > OVERSIZED_COMMAND_LENGTH ? '' : raw;
    // The same surface script discovery reads: comments and inert quoted
    // heredoc bodies are not statements, so a compiler only MENTIONED there
    // mints no record.
    if (command) {
      const surface = scriptDiscoverySurface(command);
      const before = out.length;
      capturesInShell(surface, push, 0);
      const dirs = literalCdDirs(surface);
      for (const c of out.slice(before)) for (const t of underCdDirs(c.token, dirs)) push(t, c.kind);
    }
  } catch {
    // Observation only: a reader fault records nothing.
  }
  return out;
}

function capturesInShell(
  text: string,
  push: (token: string | undefined, kind: NativeArtifactCapture['kind']) => void,
  depth: number,
): void {
  if (depth > MAX_INLINE_RECURSION) return;
  for (const stmt of splitCommandStatements(text)) {
    if (!stmt.trim()) continue;
    const tokens = tokeniseStatement(stmt);
    // Redirections can sit anywhere in a statement.
    for (let j = 0; j < tokens.length; j++) {
      const t = tokens[j];
      const m = t.match(/^(?:\d*|&)>>?\|?(.*)$/);
      if (!m) continue;
      push(m[1] ? m[1] : tokens[j + 1], 'agent-written');
    }
    const i = commandWordIndex(tokens);
    if (i >= tokens.length) continue;
    const base = commandBaseName(tokens[i]);
    const rest = tokens.slice(i + 1);
    if (/^(?:bash|sh|zsh|ksh|dash|ash)$/.test(base)) {
      const c = rest.findIndex(a => a.startsWith('-') && isInlineProgramFlag(base, a));
      if (c >= 0 && rest[c + 1] !== undefined) capturesInShell(rest[c + 1], push, depth + 1);
      continue;
    }
    if (base === 'eval') { capturesInShell(rest.join(' '), push, depth + 1); continue; }
    if (base === 'tee') {
      for (const a of rest) if (!a.startsWith('-') && !/^[<>]/.test(a)) push(a, 'agent-written');
      continue;
    }
    if (base === 'dd') {
      for (const a of rest) if (a.startsWith('of=')) push(a.slice(3), 'agent-written');
      continue;
    }
    if (base === 'curl' || base === 'wget') {
      const short = base === 'curl' ? '-o' : '-O';
      const long = base === 'curl' ? '--output' : '--output-document';
      for (let j = 0; j < rest.length; j++) {
        const a = rest[j];
        if (a === short || a === long) push(rest[++j], 'agent-written');
        else if (a.startsWith(`${long}=`)) push(a.slice(long.length + 1), 'agent-written');
        else if (a.startsWith(short) && a.length > 2 && !a.startsWith('--')) push(a.slice(2), 'agent-written');
      }
      continue;
    }
    const goBuild = base === 'go' && rest[0] === 'build';
    if (NATIVE_COMPILER.test(base) || goBuild) {
      let named = false;
      let linked = !goBuild;
      for (let j = goBuild ? 1 : 0; j < rest.length; j++) {
        const a = rest[j];
        if (a === '-o') { push(rest[++j], 'compiled-output'); named = true; }
        else if (a.startsWith('-o') && a.length > 2 && !goBuild) { push(a.slice(2), 'compiled-output'); named = true; }
        else if (NO_LINK_FLAG.test(a)) linked = false;
      }
      if (!named && linked && base !== 'ghc' && base !== 'rustc') push('a.out', 'compiled-output');
    }
  }
}

type NativeCandidate = { token: string; action: NativeExecUse['action'] };

/**
 * Path tokens the command runs (`exec`), maps through the loader (`load`) or
 * merely names (`reference`). PURE. Statement roles come from the module's
 * existing readers on the same surface script discovery uses
 * (`scriptDiscoverySurface`: comments and inert quoted heredoc bodies
 * removed; `maskSinkFreeInlinePrograms`: a path literal inside a sink-free
 * `python3 -c` program is never a command word). A final literal sweep over
 * the RAW command picks up every other explicit path as a `reference` ("read
 * more, never less" — the label, not the observation, is what is uncertain).
 */
function nativeExecCandidates(command: string): NativeCandidate[] {
  const found = new Map<string, NativeExecUse['action']>();
  const rank = { reference: 0, load: 1, exec: 2 } as const;
  const add = (token: string, action: NativeExecUse['action']): void => {
    const prev = found.get(token);
    if (prev !== undefined) {
      if (rank[action] > rank[prev]) found.set(token, action);
      return;
    }
    if (found.size >= MAX_NATIVE_CANDIDATES) return;
    found.set(token, action);
  };
  const loaderLibs = (value: string): void => {
    for (const lib of value.split(/[:\s]+/)) if (isNativePathWord(lib)) add(lib, 'load');
  };
  const walk = (text: string, depth: number): void => {
    if (depth > MAX_INLINE_RECURSION) return;
    for (const stmt of splitCommandStatements(maskSinkFreeInlinePrograms(text))) {
      if (!stmt.trim()) continue;
      const tokens = tokeniseStatement(stmt);
      const i = commandWordIndex(tokens);
      // `command -v X` / `command -V X` only looks X up.
      const lookupOnly = tokens.slice(0, i).some((t, k) => commandBaseName(t) === 'command' && /^-[A-Za-z]*[vV]/.test(tokens[k + 1] ?? ''));
      for (let k = 0; k < Math.min(i, tokens.length); k++) {
        const t = tokens[k];
        const m = t.match(LOADER_ENV);
        if (m) loaderLibs(m[1]);
        // A path spelled like a wrapper (`./env`, `./sudo`) was skipped as
        // one by `commandWordIndex`, but it is the program the shell runs.
        else if (isNativePathWord(t) && EXEC_WRAPPER.test(commandBaseName(t))) add(t, 'exec');
      }
      if (i >= tokens.length) continue;
      const cmd = tokens[i];
      const base = commandBaseName(cmd);
      const rest = tokens.slice(i + 1);
      if (base === 'export' || base === 'declare' || base === 'typeset') {
        for (const a of rest) { const m = a.match(LOADER_ENV); if (m) loaderLibs(m[1]); }
        continue;
      }
      if (base === 'eval') { walk(rest.join(' '), depth + 1); continue; }
      if (/^(?:bash|sh|zsh|ksh|dash|ash)$/.test(base)) {
        const c = rest.findIndex(a => a.startsWith('-') && isInlineProgramFlag(base, a));
        if (c >= 0 && rest[c + 1] !== undefined) walk(rest[c + 1], depth + 1);
      }
      if (isNativePathWord(cmd) && !lookupOnly) add(cmd, SHARED_OBJECT_PATH.test(cmd) ? 'load' : 'exec');
    }
  };
  const surface = scriptDiscoverySurface(command);
  walk(surface, 0);
  const loaderNamed = LOADER_API.test(command);
  for (const m of command.matchAll(PATH_LITERAL_RE)) {
    const tok = m[1];
    if (!isNativePathWord(tok)) continue;
    add(tok, loaderNamed && SHARED_OBJECT_PATH.test(tok) ? 'load' : 'reference');
  }
  const dirs = literalCdDirs(surface);
  if (dirs.length > 0) {
    for (const [tok, action] of [...found]) for (const t of underCdDirs(tok, dirs)) add(t, action);
  }
  return [...found].map(([token, action]) => ({ token, action }));
}

/**
 * #1025 — build the audit-only `nativeExec` field for one call, or
 * `undefined`. Runs only when the caller wired `nativeArtifactProvenance`
 * (a keyed session with the provenance store); with no probe there is no
 * established provenance and the verdict is returned exactly as before.
 * Never throws: any fault is "not observed".
 */
export function nativeExecObservation(
  toolName: string,
  args: Record<string, unknown>,
  options?: ToolGuardOptions,
): NativeExecObservation | undefined {
  const probe = options?.nativeArtifactProvenance;
  if (typeof probe !== 'function') return undefined;
  try {
    const command = deobfuscateIfs(extractCommand(args));
    // An oversized command is already opaque to the guard; observing it would
    // only add hot-path work for a best-effort log line.
    if (!command || command.length > OVERSIZED_COMMAND_LENGTH) return undefined;
    const compiledHere = new Set(
      nativeArtifactCaptures(toolName, args)
        .filter(c => c.kind === 'compiled-output')
        .map(c => sameCallKey(c.token)),
    );
    // #1031: a `null` from the probe is "no record" OR "the shared budget is
    // spent" — it cannot say which. `sameCall` is derived without the store,
    // so it asks the budget itself: past the deadline nothing more is
    // labelled, this label included. Checked per candidate, after that
    // candidate's lookup, so a budget the lookup just spent counts.
    const budgetSpent = (): boolean => {
      const e = (probe as { expired?: unknown }).expired;
      if (typeof e !== 'function') return false;
      try {
        return e.call(probe) !== false;
      } catch {
        return true;
      }
    };
    const uses: NativeExecUse[] = [];
    const seen = new Set<string>();
    const note = (u: NativeExecUse): void => {
      const key = `${u.action}/${u.provenance}/${u.sameCall ? 1 : 0}`;
      if (seen.has(key) || uses.length >= MAX_NATIVE_USES) return;
      seen.add(key);
      uses.push(u);
    };
    for (const c of nativeExecCandidates(command)) {
      let provenance: NativeArtifactProvenance | null = null;
      try {
        provenance = probe(c.token);
      } catch {
        provenance = null;
      }
      if (provenance === 'agent-written' || provenance === 'compiled-output' || provenance === 'ambiguous') {
        note({ action: c.action, provenance });
      } else if (c.action !== 'reference' && compiledHere.has(sameCallKey(c.token)) && !budgetSpent()) {
        note({ action: c.action, provenance: 'compiled-output', sameCall: true });
      }
    }
    return uses.length > 0 ? { uses } : undefined;
  } catch {
    return undefined;
  }
}
