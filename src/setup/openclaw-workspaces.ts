/**
 * OpenClaw workspace resolution, shared by doctor (host-contract proof) and
 * the memory audit's file discovery (src/audit/memory-scanner.ts), so both
 * read the same workspaces. Everything below the imports, except
 * openClawConfigPathOverride, moved here from src/cli/doctor.ts (precedent:
 * openclaw-effective-home.ts); doctor imports it back and re-exports
 * openClawWorkspacePaths and openClawBoundConfigCandidate for its tests. Two
 * changes on the way, neither changing doctor's result: openClawWorkspacePaths
 * takes an optional `cap` (default OPENCLAW_WORKSPACE_CAP, doctor's 16, so
 * doctor's bound is unchanged and the memory audit can pass a larger one), and
 * it dedupes with a Set instead of `includes` (same paths, same order, linear).
 */
import path from 'path';
import { openClawConfigUsesInclude, type ProbeRead } from '../memory/host-contract.js';
import { probePath } from './path-probe.js';

export const OPENCLAW_LEGACY_STATE_DIRNAMES = ['.clawdbot', '.moldbot', '.moltbot'] as const;

/** Mirror of OpenClaw's normalizeAgentId (openclaw/src/routing/session-key.ts):
 * trim, empty => "main", valid ids lowercase, everything else lowercased with
 * invalid runs collapsed to "-", edge dashes stripped, capped at 64 chars. */
const OPENCLAW_DEFAULT_AGENT_ID = 'main';
export function normalizeOpenClawAgentId(value: unknown): string {
  const trimmed = typeof value === 'string' ? value.trim() : '';
  if (!trimmed) return OPENCLAW_DEFAULT_AGENT_ID;
  if (/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(trimmed)) return trimmed.toLowerCase();
  return trimmed
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+/, '')
    .replace(/-+$/, '')
    .slice(0, 64) || OPENCLAW_DEFAULT_AGENT_ID;
}

/**
 * Mirror of OpenClaw's listAgentEntries + resolveDefaultAgentId
 * (openclaw/src/agents/agent-scope.ts). agents.list keeps every truthy
 * `typeof === 'object'` member — ARRAYS INCLUDED (an array's fields read as
 * undefined, so it occupies the `main` id slot with no workspace and no
 * default flag; the old non-array filter could make doctor elect a different
 * default agent than the host, #393 SOL r4 B3). Default id: first entry with
 * a truthy `default`, else the first entry, else `main`.
 */
export function openClawAgentEntries(config: ProbeRead<Record<string, unknown>>): {
  entries: Array<Record<string, unknown>>;
  defaultAgentId: string;
} {
  if (config.kind !== 'present') return { entries: [], defaultAgentId: OPENCLAW_DEFAULT_AGENT_ID };
  const agents = config.value.agents;
  const list = agents && typeof agents === 'object' && !Array.isArray(agents)
    ? (agents as Record<string, unknown>).list
    : undefined;
  const rawList = Array.isArray(list) ? list : [];
  const entries = rawList.filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'));
  const flagged = entries.filter((e) => e.default);
  const defaultAgentId = entries.length === 0
    ? OPENCLAW_DEFAULT_AGENT_ID
    : normalizeOpenClawAgentId((flagged[0] ?? entries[0]).id);
  return { entries, defaultAgentId };
}

/**
 * Workspace roots doctor must inspect (#393 SOL H4 + r3 B3), mirroring
 * resolveAgentWorkspaceDir in openclaw/src/agents/agent-scope.ts:
 *
 *  - the stock workspace under the state root (r2 B6) AND the host's true
 *    default-agent workspace — resolveDefaultAgentWorkspaceDir anchors it at
 *    ~/.openclaw/workspace[-<OPENCLAW_PROFILE>] under HOME even when
 *    OPENCLAW_STATE_DIR relocates the state tree;
 *  - every explicit defaults/per-agent workspace value;
 *  - IMPLICIT per-agent workspaces (r3 B3): a configured non-default agent
 *    with no explicit workspace still resolves one at
 *    `<stateDir>/workspace-<normalizedId>` — a live MEMORY.md there used to
 *    vanish from the verdict entirely.
 *
 * Bounded by OPENCLAW_WORKSPACE_CAP (the agents list bounds the implicit set);
 * overflow or an unreadable config marks the enumeration incomplete so the
 * evidence model refuses to prove off. Exported for direct unit testing.
 */
const OPENCLAW_WORKSPACE_CAP = 16;
export function openClawWorkspacePaths(
  home: string,
  stateRoot: string,
  config: ProbeRead<Record<string, unknown>>,
  cap: number = OPENCLAW_WORKSPACE_CAP,
): { paths: string[]; complete: boolean } {
  const paths: string[] = [];
  // A Set, not paths.includes: one pass stays linear however many agents
  // a (size-capped) config lists.
  const seenPaths = new Set<string>();
  let complete = true;
  const push = (p: string): void => {
    if (seenPaths.has(p)) return;
    seenPaths.add(p);
    paths.push(p);
  };
  push(path.join(stateRoot, 'workspace'));
  const profile = process.env.OPENCLAW_PROFILE?.trim();
  push(path.join(
    home,
    '.openclaw',
    profile && profile.toLowerCase() !== 'default' ? `workspace-${profile}` : 'workspace',
  ));
  const asObj = (v: unknown): Record<string, unknown> =>
    v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  const add = (v: unknown): void => {
    if (typeof v !== 'string' || v.trim() === '') return;
    // Host resolveUserPath semantics (#393 SOL r3 B6): a workspace value
    // doctor cannot resolve (relative, ~user) would otherwise be probed in a
    // guessed tree — mark the enumeration incomplete instead, so the evidence
    // model refuses to prove off past it.
    const resolved = resolveOpenClawUserPath(v, home);
    if ('path' in resolved) push(resolved.path);
    else complete = false;
  };
  if (config.kind === 'present') {
    // #393 SOL r5 B1: $include'd files deep-merge into agents/defaults before
    // the host resolves workspaces — the raw root JSON cannot enumerate them.
    // Raw-visible workspaces still get probed (extra probes only ADD
    // native-ON evidence), but the scan must never claim completeness.
    if (openClawConfigUsesInclude(config.value)) complete = false;
    const agents = asObj(config.value.agents);
    add(asObj(agents.defaults).workspace);
    // resolveDefaultAgentId: first entry marked default (truthy), else the
    // first entry. The default agent's implicit workspace is the home default
    // pushed above, never workspace-<id>.
    const { entries, defaultAgentId } = openClawAgentEntries(config);
    const seen = new Set<string>();
    for (const entry of entries) {
      const id = normalizeOpenClawAgentId(entry.id);
      // Duplicate ids resolve to the FIRST entry (resolveAgentEntry.find).
      if (seen.has(id)) continue;
      seen.add(id);
      const explicit = typeof entry.workspace === 'string' ? entry.workspace.trim() : '';
      if (explicit) {
        add(explicit);
      } else if (id !== defaultAgentId) {
        push(path.join(stateRoot, `workspace-${id}`));
      }
    }
  } else if (config.kind === 'unreadable') {
    // Cannot enumerate configured workspaces at all — never claim we did.
    complete = false;
  }
  if (paths.length > cap) {
    paths.length = cap;
    complete = false;
  }
  return { paths, complete };
}

/**
 * Mirror of OpenClaw's resolveUserPath (openclaw/src/utils.ts, #393 SOL r3
 * B6): a leading `~` followed by `/`, `\`, or end-of-string expands against
 * the OpenClaw-effective home; EVERY other shape — `~user/...` included
 * (expandHomePrefix rewrites only the bare `~` prefix) and plain relative
 * paths — goes through path.resolve against the OpenClaw PROCESS cwd. Doctor
 * cannot know that cwd, so those values are unresolvable here: probing a
 * guessed tree could let OpenClaw vanish from the verdict while another
 * runtime carries the box to PASS.
 */
export function resolveOpenClawUserPath(
  raw: string,
  home: string | null,
): { path: string } | { unresolvable: string } {
  const trimmed = raw.trim();
  if (/^~($|[\\/])/.test(trimmed)) {
    if (!home) {
      return { unresolvable: 'no home directory to expand ~ against — OpenClaw would fall back to its own process cwd, which doctor cannot know' };
    }
    return { path: path.resolve(trimmed.replace(/^~(?=$|[\\/])/, home)) };
  }
  if (trimmed.startsWith('~')) {
    return { unresolvable: 'OpenClaw does not expand ~user paths — resolveUserPath sends them through path.resolve against its own process cwd, which doctor cannot know' };
  }
  if (path.isAbsolute(trimmed)) return { path: path.resolve(trimmed) };
  return { unresolvable: 'a relative path resolves against the OpenClaw process cwd, which doctor cannot know' };
}

/**
 * OpenClaw state root (#393 SOL r2 B6 + r3 B6): OPENCLAW_STATE_DIR (or legacy
 * CLAWDBOT_STATE_DIR) relocates the whole tree and is resolved with the
 * host's own resolveUserPath semantics — `~` expands against the
 * OpenClaw-effective home; relative and `~user` forms are unresolvable and
 * must cap OpenClaw evidence at unknown rather than silently probing a wrong
 * tree. Default: `<effective home>/.openclaw` (the historical
 * .clawdbot/.moldbot/.moltbot fallback dirs stay unprobed — documented
 * residual). Config, hook, and workspace evidence must all honour the same
 * root — otherwise old complete artifacts under the default root prove
 * delivery for a runtime that actually lives (unwired) somewhere else.
 */
export function openClawStateRoot(ocHome: string): { root: string; detail?: undefined } | { root: null; detail: string } {
  const primary = process.env.OPENCLAW_STATE_DIR?.trim();
  const override = primary || process.env.CLAWDBOT_STATE_DIR?.trim();
  if (override) {
    const resolved = resolveOpenClawUserPath(override, ocHome);
    if ('path' in resolved) return { root: resolved.path };
    return {
      root: null,
      detail: `${primary ? 'OPENCLAW_STATE_DIR' : 'CLAWDBOT_STATE_DIR'}="${override}" is unresolvable: ${resolved.unresolvable}`,
    };
  }
  // #393 SOL r7: OpenClaw's resolveStateDir falls back to the historical
  // .clawdbot/.moldbot/.moltbot state dirs when ~/.openclaw is absent
  // (openclaw/src/config/paths.ts resolveStateDir). A doctor that defaults to
  // ~/.openclaw unconditionally probes a tree the host is not using —
  // workspace-<agentId>, hooks/, everything — and can prove native off in the
  // wrong universe. Mirror the fallback: prefer .openclaw when it exists,
  // else the first existing legacy dir (host order). A dir doctor cannot
  // stat is fail-closed: the root is unresolvable, evidence goes unknown.
  const newDir = path.join(ocHome, '.openclaw');
  // OPENCLAW_TEST_FAST=1 makes the host skip the legacy fallback entirely
  // (paths.ts resolveStateDir) — mirror it, or a decoy legacy tree gets
  // attested while the host runs from ~/.openclaw.
  if (process.env.OPENCLAW_TEST_FAST === '1') return { root: newDir };
  const probeDir = (dir: string): 'present' | 'absent' | 'error' => {
    const p = probePath(dir);
    return p.kind === 'present' ? 'present' : p.kind === 'absent' ? 'absent' : 'error';
  };
  const newState = probeDir(newDir);
  if (newState === 'present') return { root: newDir };
  if (newState === 'error') {
    return { root: null, detail: `~/.openclaw exists but cannot be inspected — the state root (and any legacy fallback) cannot be attested` };
  }
  for (const legacyName of OPENCLAW_LEGACY_STATE_DIRNAMES) {
    const legacyDir = path.join(ocHome, legacyName);
    const legacyState = probeDir(legacyDir);
    if (legacyState === 'present') return { root: legacyDir };
    if (legacyState === 'error') {
      return { root: null, detail: `${legacyName} cannot be inspected — OpenClaw's legacy state-dir fallback cannot be ruled out` };
    }
  }
  return { root: newDir };
}

/**
 * Legacy config binding (#393 SOL r6 B1). OpenClaw selects its config from a
 * candidate LIST, not one path (openclaw/src/config/paths.ts
 * resolveDefaultConfigCandidates → resolveConfigPathCandidate): with no
 * explicit config-path override, every candidate dir — the state-dir override
 * when set, then <home>/.openclaw and the historical
 * .clawdbot/.moldbot/.moltbot dirs — is probed for openclaw.json AND the
 * legacy filenames clawdbot.json/moldbot.json/moltbot.json, dir-major, first
 * existing file wins. Doctor fully grades only <stateRoot>/openclaw.json
 * (always candidate #1): when any OTHER candidate is what OpenClaw binds, the
 * runtime is LIVE here with a config doctor does not grade — it must stay
 * bound with config-derived evidence capped at unknown, never vanish from the
 * verdict. A candidate doctor cannot stat counts as existing (fail-closed);
 * OpenClaw's own existsSync would skip it, but doctor cannot prove that from
 * a stat error in its own process. Bounded: ≤20 stats. Exported for direct
 * unit testing.
 */
const OPENCLAW_LEGACY_CONFIG_FILENAMES = ['clawdbot.json', 'moldbot.json', 'moltbot.json'] as const;
export function openClawBoundConfigCandidate(
  ocHome: string,
  stateRoot: string,
  stateRootIsOverride: boolean,
): { kind: 'graded' } | { kind: 'none' } | { kind: 'ungraded'; path: string } {
  const graded = path.resolve(path.join(stateRoot, 'openclaw.json'));
  const names = ['openclaw.json', ...OPENCLAW_LEGACY_CONFIG_FILENAMES];
  const dirs = stateRootIsOverride ? [stateRoot] : [];
  dirs.push(path.join(ocHome, '.openclaw'), ...OPENCLAW_LEGACY_STATE_DIRNAMES.map((d) => path.join(ocHome, d)));
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (probePath(candidate).kind === 'absent') continue;
      return path.resolve(candidate) === graded ? { kind: 'graded' } : { kind: 'ungraded', path: candidate };
    }
  }
  return { kind: 'none' };
}

/**
 * The explicit config-path override, if any: OPENCLAW_CONFIG_PATH (or legacy
 * CLAWDBOT_CONFIG_PATH), resolved with host resolveUserPath semantics.
 * `null` means no override is set and the config is `<stateRoot>/openclaw.json`.
 * Extracted from doctor's resolveOpenClawBinding so the memory audit honours
 * the same override.
 */
export function openClawConfigPathOverride(
  ocHome: string | null,
): { path: string } | { unresolvable: string } | null {
  const cfgPrimary = process.env.OPENCLAW_CONFIG_PATH?.trim();
  const cfgOverride = cfgPrimary || process.env.CLAWDBOT_CONFIG_PATH?.trim();
  if (!cfgOverride) return null;
  const resolved = resolveOpenClawUserPath(cfgOverride, ocHome);
  if ('path' in resolved) return { path: resolved.path };
  return {
    unresolvable:
      `${cfgPrimary ? 'OPENCLAW_CONFIG_PATH' : 'CLAWDBOT_CONFIG_PATH'}="${cfgOverride}" is unresolvable: ${resolved.unresolvable}`,
  };
}
