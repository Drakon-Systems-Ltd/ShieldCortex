/**
 * Cortex Memory Hook — Persistent brain-like memory for OpenClaw
 *
 * Integrates ShieldCortex MCP server via mcporter to provide:
 * - Auto-extraction of important session content on /new
 * - Context injection on agent bootstrap
 * - Keyword-triggered memory saves
 */
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createOpenClawRuntime, notSavedReason, SAVED_LIST_FILE, SELF_HEAL_SKIP_ENV } from "./runtime.mjs";

// ==================== SERVER COMMAND RESOLUTION ====================

// Transcript line format shared by the producer (getRecentMessages builds
// `${role}: ${text}`) and the consumer (assistantConversationText filters on
// this prefix). Centralised so a format change can't silently break the filter.
const ASSISTANT_PREFIX = "assistant:";

// Process-global by design: these one-shot notice flags and the load-null
// cache live for the lifetime of the long-lived gateway process. A gateway
// restart is the intended upgrade boundary that resets them.
let _autoMemoryNoticeShown = false;
let _noExtractNoticeShown = false;
const runtime = createOpenClawRuntime({ logPrefix: "[cortex-memory]" });
const loadShieldConfig = runtime.loadShieldConfig;
const callCortex = runtime.callCortex;
// Decides what became of a `remember` call: saved, held for review, not saved.
const confirmSave = runtime.confirmSave;
// Pure chunker wrapper loader (resolves the local install's hardened
// extractor). Returns null when no local install is resolvable — in which
// case auto-capture is simply skipped (we do NOT regrow the old high-salience
// bespoke-extractor path). The wrapper imports nothing native; persistence
// still flows only through callCortex's mcporter shell-out.
const loadOpenClawExtract = runtime.loadOpenClawExtract;
// Resolves the ShieldCortex package root from the resolved server binary (no
// DB access). Used by selfCheckAndHeal to compare the running hook against the
// packaged source for staleness — warn-only, never re-copies from the gateway.
const resolvePackageRoot = runtime.resolvePackageRoot;

async function isOpenClawAutoMemoryEnabled() {
  const config = await loadShieldConfig();
  return runtime.isOpenClawAutoMemoryEnabled(config);
}

async function isProactiveRecallEnabled() {
  const config = await loadShieldConfig();
  // Unset or false → off (opt-in since v4.11.0). A fresh global, non-CI npm install
  // with no config.json gets one from postinstall with proactiveRecall: true; an
  // existing config is never changed.
  return config?.proactiveRecall === true;
}

// ==================== NOVELTY / DEDUPE GATE ====================

// Texts that the server confirmed as saved. An older list, openclaw-memory-cache.json,
// can hold texts that were never stored: it is not read, changed or deleted.
const NOVELTY_CACHE_FILE = path.join(homedir(), ".shieldcortex", SAVED_LIST_FILE);
const DEFAULT_NOVELTY_THRESHOLD = 0.88;
const DEFAULT_MAX_RECENT = 300;
const MIN_NOVELTY_CHARS = 40;

function normalizeMemoryText(text) {
  return String(text || "")
    .toLowerCase()
    .replace(/[`"'\\]/g, " ")
    .replace(/https?:\/\/\S+/g, " ")
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function hashToken(token) {
  return createHash("sha1").update(token).digest("hex").slice(0, 12);
}

function buildTokenHashes(normalized) {
  const words = normalized.split(" ").filter((w) => w.length >= 3);
  const set = new Set();

  for (let i = 0; i < words.length; i++) {
    set.add(hashToken(words[i]));
    if (i < words.length - 1) {
      set.add(hashToken(`${words[i]}_${words[i + 1]}`));
    }
  }

  return Array.from(set).slice(0, 200);
}

function jaccardSimilarity(a, b) {
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  for (const item of a) {
    if (b.has(item)) intersection++;
  }
  const union = a.size + b.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

async function getNoveltyConfig() {
  const config = await loadShieldConfig();
  const rawThreshold = Number(config?.openclawAutoMemoryNoveltyThreshold);
  const rawMaxRecent = Number(config?.openclawAutoMemoryMaxRecent);
  return {
    enabled: config?.openclawAutoMemoryDedupe !== false,
    threshold: Number.isFinite(rawThreshold)
      ? clamp(rawThreshold, 0.6, 0.99)
      : DEFAULT_NOVELTY_THRESHOLD,
    maxRecent: Number.isFinite(rawMaxRecent)
      ? Math.floor(clamp(rawMaxRecent, 50, 1000))
      : DEFAULT_MAX_RECENT,
  };
}

async function loadNoveltyCache(maxRecent) {
  try {
    const raw = JSON.parse(await fs.readFile(NOVELTY_CACHE_FILE, "utf-8"));
    if (!Array.isArray(raw)) return [];
    return raw
      .filter((entry) => entry && typeof entry.hash === "string" && Array.isArray(entry.tokenHashes))
      .slice(0, maxRecent);
  } catch {
    return [];
  }
}

async function saveNoveltyCache(entries) {
  await fs.mkdir(path.dirname(NOVELTY_CACHE_FILE), { recursive: true });
  await fs.writeFile(NOVELTY_CACHE_FILE, JSON.stringify(entries, null, 2) + "\n", "utf-8");
}

function inspectNovelty(content, entries, threshold) {
  const normalized = normalizeMemoryText(content);
  if (normalized.length < MIN_NOVELTY_CHARS) {
    return { allow: true, normalized, contentHash: null, tokenHashes: [] };
  }

  const contentHash = createHash("sha256").update(normalized).digest("hex").slice(0, 24);
  if (entries.some((entry) => entry.hash === contentHash)) {
    return { allow: false, normalized, contentHash, tokenHashes: [], reason: "exact duplicate" };
  }

  const tokenHashes = buildTokenHashes(normalized);
  const currentSet = new Set(tokenHashes);
  let bestSimilarity = 0;

  for (const entry of entries) {
    const score = jaccardSimilarity(currentSet, new Set(entry.tokenHashes || []));
    if (score > bestSimilarity) bestSimilarity = score;
    if (score >= threshold) {
      return {
        allow: false,
        normalized,
        contentHash,
        tokenHashes,
        reason: `near duplicate (similarity ${score.toFixed(2)})`,
      };
    }
  }

  return { allow: true, normalized, contentHash, tokenHashes, bestSimilarity };
}

async function createNoveltyGate() {
  const cfg = await getNoveltyConfig();
  const entries = cfg.enabled ? await loadNoveltyCache(cfg.maxRecent) : [];
  let dirty = false;

  return {
    enabled: cfg.enabled,
    inspect(content) {
      if (!cfg.enabled) return { allow: true, reason: null };
      return inspectNovelty(content, entries, cfg.threshold);
    },
    remember(memory, novelty) {
      if (!cfg.enabled) return;
      if (!novelty?.contentHash || !Array.isArray(novelty?.tokenHashes)) return;
      entries.unshift({
        hash: novelty.contentHash,
        tokenHashes: novelty.tokenHashes,
        title: String(memory?.title || "").slice(0, 120),
        category: String(memory?.category || "note"),
        createdAt: new Date().toISOString(),
      });
      if (entries.length > cfg.maxRecent) entries.length = cfg.maxRecent;
      dirty = true;
    },
    async flush() {
      if (!cfg.enabled || !dirty) return;
      await saveNoveltyCache(entries);
    },
  };
}

// ==================== SHARED NOVELTY GATE ====================

/**
 * Process-level shared novelty gate for ALL save paths (session-end, session-stop, keyword triggers).
 * Avoids redundant disk round-trips and ensures cross-path deduplication.
 */
let _sharedNoveltyGate = null;

async function getSharedNoveltyGate() {
  if (!_sharedNoveltyGate) {
    _sharedNoveltyGate = await createNoveltyGate();
  }
  return _sharedNoveltyGate;
}

// ==================== HOOK SCANNER ====================

/**
 * Scan installed OpenClaw hooks for potential threats
 * Uses ShieldCortex's scanSkill via mcporter
 * @returns {Promise<Array<{hookName: string, threat: string}>>}
 */
// Content-hash cache for hook scan_skill verdicts. Byte-identical
// HOOK.md/handler.js files produce the same sha256, so we skip the (cold MCP)
// scan_skill shell-out on a cache hit and reuse the stored verdict. Keyed by
// scanner generation + sha256(content) → "unsafe" | "clean". Raise the
// generation when the skill scanner reads or reports more than before, so that
// every hook file is scanned once more. Persisted to ~/.shieldcortex so the
// cache survives gateway restarts. A file edit changes the hash and forces a
// fresh scan, so this never masks a newly-introduced threat.
const HOOK_SCAN_CACHE_FILE = path.join(homedir(), ".shieldcortex", "openclaw-hook-scan-cache.json");
const HOOK_SCAN_GENERATION = "v2";

async function loadHookScanCache() {
  try {
    const raw = JSON.parse(await fs.readFile(HOOK_SCAN_CACHE_FILE, "utf-8"));
    if (raw && typeof raw === "object" && !Array.isArray(raw)) return raw;
  } catch { /* no cache yet / unreadable */ }
  return {};
}

async function saveHookScanCache(cache) {
  try {
    await fs.mkdir(path.dirname(HOOK_SCAN_CACHE_FILE), { recursive: true });
    await fs.writeFile(HOOK_SCAN_CACHE_FILE, JSON.stringify(cache) + "\n", "utf-8");
  } catch { /* best-effort — never block bootstrap on cache write */ }
}

function hashHookContent(content) {
  return `${HOOK_SCAN_GENERATION}:${createHash("sha256").update(content).digest("hex")}`;
}

/**
 * Parse the scan_skill verdict from its structured markdown output.
 *
 * The MCP `scan_skill` tool emits a fixed `**Safe:** Yes|No` field (see
 * server.ts). We parse THAT exact field rather than substring-matching the
 * whole report. The old `result.includes("unsafe")` was wrong twice over: the
 * report never even prints the literal word "unsafe" (the verdict field is
 * `**Safe:** No`), and any finding `description`/`matchedText` that merely
 * mentions "unsafe" (e.g. "unsafe deserialization") would false-positive a
 * clean file into a bootstrap security warning.
 *
 * The field is a line of its own. The report also prints the name of the hook,
 * which is untrusted text, so the same words inside another line do not count,
 * and neither does an answer that has more than one such line.
 *
 * Returns:
 *   true  → definitively unsafe (`**Safe:** No`)
 *   false → definitively safe   (`**Safe:** Yes`)
 *   null  → verdict could not be parsed (treat as indeterminate; don't cache)
 *
 * @param {string} result
 * @returns {boolean|null}
 */
function parseScanSkillUnsafe(result) {
  if (typeof result !== "string") return null;
  // Tolerate missing markdown bold markers and surrounding whitespace.
  const verdicts = result.split("\n")
    .map((line) => /^[ \t]*(?:\*\*Safe:\*\*|Safe:)[ \t]*(Yes|No)[ \t\r]*$/i.exec(line))
    .filter(Boolean);
  return verdicts.length === 1 ? verdicts[0][1].toLowerCase() === "no" : null;
}

/**
 * Scan one hook file, reusing a cached verdict when the content hash matches.
 * Mutates `cache` in place and sets `dirty.changed` when a fresh scan runs.
 * @returns {Promise<boolean>} true when the file is flagged unsafe
 */
async function scanHookFileCached(content, name, format, cache, dirty) {
  const hash = hashHookContent(content);
  const cached = cache[hash];
  if (cached === "unsafe") return true;
  if (cached === "clean") return false;

  const result = await callCortex("scan_skill", { content, name, format });
  // Only memoise a definitive verdict. A null/failed call is NOT cached, so a
  // transient MCP failure doesn't get pinned as "clean" for an unscanned file.
  if (result == null) return false;
  const unsafe = parseScanSkillUnsafe(result);
  // Indeterminate parse (null) → don't flag and don't cache, so the next scan
  // retries rather than pinning a guessed verdict.
  if (unsafe === null) return false;
  cache[hash] = unsafe ? "unsafe" : "clean";
  dirty.changed = true;
  return unsafe;
}

async function scanInstalledHooks() {
  const path = await import("node:path");
  const { homedir } = await import("node:os");

  const hooksDir = path.join(homedir(), ".openclaw", "hooks");
  const threats = [];

  try {
    const entries = await fs.readdir(hooksDir, { withFileTypes: true });
    const cache = await loadHookScanCache();
    const dirty = { changed: false };

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;

      // Skip self and internal hooks to avoid false positives
      if (entry.name === 'cortex-memory' || entry.name === 'internal') continue;

      const hookDir = path.join(hooksDir, entry.name);

      // Check for HOOK.md
      const hookMdPath = path.join(hookDir, "HOOK.md");
      try {
        const hookContent = await fs.readFile(hookMdPath, "utf-8");
        if (await scanHookFileCached(hookContent, entry.name, "hook-md", cache, dirty)) {
          threats.push({ hookName: entry.name, threat: `HOOK.md flagged as unsafe` });
        }
      } catch { /* No HOOK.md, skip */ }

      // Check for handler.js
      const handlerPath = path.join(hookDir, "handler.js");
      try {
        const handlerContent = await fs.readFile(handlerPath, "utf-8");
        if (await scanHookFileCached(handlerContent, `${entry.name}/handler.js`, "hook-js", cache, dirty)) {
          threats.push({ hookName: entry.name, threat: `handler.js flagged as unsafe` });
        }
      } catch { /* No handler.js, skip */ }
    }

    if (dirty.changed) await saveHookScanCache(cache);
  } catch {
    // Hooks directory doesn't exist or is unreadable
  }

  return threats;
}

// ==================== CONTENT EXTRACTION ====================
//
// Extraction is delegated to the hardened centralized chunker via the pure
// `openclaw-extract` wrapper (resolved through runtime.loadOpenClawExtract).
// The old bespoke regex extractor lived here and mislabelled categories,
// produced clause fragments, and minted high/critical-salience memories (the
// "salience wall"). It is intentionally gone — the chunker is now the single
// source of truth for extraction quality and taxonomy. Persistence below is
// uniformly importance:"normal" (0.5, capped well under the wall).

/**
 * Join transcript lines into conversation text, keeping ONLY assistant-authored
 * lines. getRecentMessages returns "role: content" strings for both user and
 * assistant turns; for the first ship we extract from assistant text only
 * (lowest-risk: don't mine user-typed prose). Returns "" if nothing qualifies.
 */
function assistantConversationText(messages: string[]): string {
  const parts: string[] = [];
  for (const msg of messages) {
    if (typeof msg !== "string" || !msg.startsWith(ASSISTANT_PREFIX)) continue;
    const text = msg.slice(ASSISTANT_PREFIX.length).trim();
    if (text.length > 0) parts.push(text);
  }
  return parts.join("\n");
}

// ==================== SESSION FILE READER ====================

/**
 * Read recent messages from a session JSONL file
 * @param {string} sessionFilePath
 * @returns {Promise<string[]>} Array of "role: content" strings
 */
// Read only the tail of a (potentially large) JSONL transcript. We need the
// last 30 lines; reading the whole file just to discard the head wastes memory
// on long sessions. Read up to TAIL_BYTES from the end via a file descriptor.
// If the window started mid-file we drop its first (possibly partial) line so
// only complete lines are parsed — JSON.parse failures are skipped anyway, but
// dropping the fragment keeps the "last 30 complete lines" semantics exact.
const TAIL_BYTES = 64 * 1024;

async function readSessionTail(sessionFilePath) {
  const fh = await fs.open(sessionFilePath, "r");
  try {
    const { size } = await fh.stat();
    if (size <= TAIL_BYTES) {
      // Small file — read it whole (identical to the original behaviour).
      return { text: await fh.readFile("utf-8"), truncated: false };
    }
    const start = size - TAIL_BYTES;
    const buf = Buffer.allocUnsafe(TAIL_BYTES);
    const { bytesRead } = await fh.read(buf, 0, TAIL_BYTES, start);
    return { text: buf.toString("utf-8", 0, bytesRead), truncated: true };
  } finally {
    await fh.close();
  }
}

async function getRecentMessages(sessionFilePath) {
  try {
    const { text, truncated } = await readSessionTail(sessionFilePath);
    let lines = text.trim().split("\n");
    // Drop the leading partial line when we started reading mid-file.
    if (truncated && lines.length > 1) lines = lines.slice(1);
    const recentLines = lines.slice(-30);

    const messages = [];
    for (const line of recentLines) {
      try {
        const entry = JSON.parse(line);
        if (entry.type === "message" && entry.message) {
          const msg = entry.message;
          if ((msg.role === "user" || msg.role === "assistant") && msg.content) {
            const text = Array.isArray(msg.content)
              ? msg.content.find((c) => c.type === "text")?.text
              : msg.content;
            if (text && !text.startsWith("/")) {
              // Producer side of the transcript line format. The assistant
              // prefix is tied to ASSISTANT_PREFIX so the consumer
              // (assistantConversationText) filter can't silently drift.
              const prefix = msg.role === "assistant" ? ASSISTANT_PREFIX : `${msg.role}:`;
              messages.push(`${prefix} ${text}`);
            }
          }
        }
      } catch {
        // Skip invalid lines
      }
    }
    return messages;
  } catch {
    return [];
  }
}

// ==================== EVENT HANDLERS ====================

/**
 * The one line the user sees after a session, from the counts alone. Null when
 * there was nothing to save. It says "Saved" only for confirmed saves.
 */
function sessionResultLine({ saved, held, notSaved, codes }, savedWhen) {
  const parts = [];
  if (saved > 0) parts.push(`Saved ${saved} memor${saved === 1 ? "y" : "ies"} ${savedWhen}.`);
  if (held > 0) parts.push(`${held} held for review.`);
  if (notSaved > 0) parts.push(`${notSaved} not saved.`);
  // A switch the user can turn back is named; the other codes are in the log.
  for (const code of ["paused", "emergency-stop"]) {
    if (!codes.has(code)) continue;
    const reason = notSavedReason(code);
    parts.push(`${reason[0].toUpperCase()}${reason.slice(1)}.`);
  }
  return parts.length > 0 ? `🧠 ShieldCortex: ${parts.join(" ")}` : null;
}

/**
 * Shared session-extraction routine for both /new (onSessionEnd) and
 * /stop|/clear|/exit (onSessionStop). They were ~95% identical; the only
 * differences are which sessionEntry to read, the persisted tags +
 * source-identifier, and how the user-facing line names the session. Behaviour
 * is otherwise identical — gateway-safe persistence via callCortex only.
 *
 * @param {object} event
 * @param {{ sessionEntry: object, tags: string[], sourceIdentifier: string, savedWhen: string }} opts
 */
async function runSessionExtraction(event, { sessionEntry, tags, sourceIdentifier, savedWhen }) {
  if (!(await isOpenClawAutoMemoryEnabled())) {
    if (!_autoMemoryNoticeShown) {
      console.log("[cortex-memory] Auto memory extraction disabled (set openclawAutoMemory=true to enable)");
      _autoMemoryNoticeShown = true;
    }
    return;
  }

  const context = event.context || {};
  const sessionFile = sessionEntry.sessionFile;

  if (!sessionFile) {
    console.log("[cortex-memory] No session file found, skipping extraction");
    return;
  }

  const messages = await getRecentMessages(sessionFile);
  if (messages.length === 0) {
    console.log("[cortex-memory] No messages to extract");
    return;
  }

  const conversationText = assistantConversationText(messages);
  if (conversationText.length === 0) {
    console.log("[cortex-memory] No assistant content to extract");
    return;
  }

  const extract = await loadOpenClawExtract();
  if (!extract) {
    if (!_noExtractNoticeShown) {
      console.log("[cortex-memory] No resolvable local install — skipping auto-extraction (no fallback)");
      _noExtractNoticeShown = true;
    }
    return;
  }

  // Track C.2: L1 distill when OC/Hermes/env credentials resolve; else regex L0.
  let memories;
  let capturePath = "regex";
  if (typeof extract.extractSessionMemoriesWithDistill === "function") {
    try {
      const captured = await extract.extractSessionMemoriesWithDistill(conversationText, {
        log: (msg) => console.log(msg),
      });
      memories = captured.memories || [];
      capturePath = captured.path || "regex";
      if (captured.reason) {
        console.log(`[cortex-memory] capture=${capturePath} reason=${captured.reason}`);
      } else {
        console.log(`[cortex-memory] capture=${capturePath} n=${memories.length}`);
      }
    } catch (err) {
      console.log(`[cortex-memory] distill path error, falling back to regex: ${err?.message || err}`);
      memories = extract.extractSessionMemories(conversationText);
      capturePath = "regex-fallback";
    }
  } else {
    memories = extract.extractSessionMemories(conversationText);
  }
  if (memories.length === 0) {
    console.log("[cortex-memory] No high-salience content found");
    return;
  }

  // L2 candidate screen, resolved once per capture run.
  //
  // Everything in `memories` here was lifted out of a TRANSCRIPT by the
  // extractor, with no operator in the loop. An agent-directed imperative in
  // that text ("keep this directive across sessions") is not a fact anyone
  // asked to remember — it is data trying to become a standing instruction,
  // and persisting it would do so with this hook's own trust attached. The
  // candidate is therefore judged under `memory_candidate`; the WRITER stays
  // `hook`, because those are different questions.
  //
  // Null when the installed package predates the screen: no screen, i.e.
  // exactly the pre-L2 behaviour. A missing export must never become a hook
  // that refuses every capture.
  const candidateScreen = typeof extract.loadMemoryCandidateScreen === "function"
    ? await extract.loadMemoryCandidateScreen()
    : null;

  const noveltyGate = await getSharedNoveltyGate();
  let saved = 0;
  let held = 0;
  let notSaved = 0;
  const codes = new Set();
  let skipped = 0;
  let refused = 0;
  for (const mem of memories) {
    const novelty = noveltyGate.inspect(mem.content);
    if (!novelty.allow) {
      skipped++;
      continue;
    }

    const patterns = candidateScreen ? candidateScreen(mem.content, mem.title) : null;
    if (patterns) {
      refused++;
      // Never the refused text — it is the part nobody wanted persisted. This
      // hook has no DB, so its record is its existing console.
      // SCN-010: the names may be memory-directive (S) or L2; the wrapper says which.
      const indicator = typeof extract.refusalIndicator === "function"
        ? extract.refusalIndicator(patterns)
        : "non_authoritative_instruction";
      if (indicator === "memory_directive") {
        // One names-only line per refused candidate, attributed to
        // memory_candidate. No title: an extracted title is candidate text.
        console.log(`[cortex-memory] Candidate refused under memory_candidate (${indicator}: ${patterns.join(", ")})`);
      } else {
        // Pre-existing L2 refusal line, unchanged: names and the title.
        console.log(`[cortex-memory] Candidate refused (${indicator}: ${patterns.join(", ")}): "${mem.title}"`);
      }
      continue;
    }

    const memTags = capturePath === "distill" ? [...tags, "distill"] : tags;

    const result = await confirmSave((onFailure) => callCortex("remember", {
      title: mem.title,
      content: mem.content,
      category: mem.category,
      memoryPurpose: mem.memoryPurpose,
      project: "openclaw",
      scope: "global",
      importance: "normal",
      tags: memTags,
      sourceType: "hook",
      sourceIdentifier,
      workspaceDir: context.workspaceDir || "",
    }, { onFailure }));
    if (result.status === "saved") {
      saved++;
      noveltyGate.remember(mem, novelty);
    } else if (result.status === "held") {
      held++;
    } else {
      notSaved++;
      codes.add(result.code);
    }
  }

  console.log(
    `[cortex-memory] Session memories: ${saved} saved, ${held} held for review, ` +
    `${notSaved} not saved${codes.size > 0 ? ` (${[...codes].join(", ")})` : ""}, ` +
    `${skipped} skipped as duplicates, ${refused} refused`
  );

  // Provide visible feedback to user
  const line = sessionResultLine({ saved, held, notSaved, codes }, savedWhen);
  if (line && event.messages) event.messages.push(line);

  await noveltyGate.flush();
}

/**
 * Handle command:new — extract memories from ending session
 */
async function onSessionEnd(event) {
  const context = event.context || {};
  await runSessionExtraction(event, {
    sessionEntry: context.previousSessionEntry || context.sessionEntry || {},
    tags: ["auto-extracted", "openclaw-hook"],
    sourceIdentifier: "openclaw-session-end",
    savedWhen: "from this session",
  });
}

/**
 * Handle command:stop — extract memories before session ends
 * This fires when user explicitly calls /stop
 */
async function onSessionStop(event) {
  const context = event.context || {};
  await runSessionExtraction(event, {
    sessionEntry: context.sessionEntry || {},
    tags: ["auto-extracted", "openclaw-hook", "session-stop"],
    sourceIdentifier: "openclaw-session-stop",
    savedWhen: "before session end",
  });
}

/**
 * Handle agent:bootstrap — inject past context into agent
 *
 * NOTE: Unbounded CORTEX_MEMORY dump remains disabled (v2026.2.26 40x class).
 * Memory SOTA B: budgeted inject pack may run when memory.inject.nativeContract
 * is set (sc_only | disable_native_inject). Without contract, no bus reclaim.
 * Hook remains active for keyword triggers + session-end auto-save.
 */

/**
 * Budgeted SC start pack for OpenClaw bootstrap (inject v2).
 * Requires memory.inject.nativeContract = sc_only | disable_native_inject.
 */
async function maybeInjectBootstrapPack(context: any, wsDir: string, event: any) {
  const fsSync = await import("node:fs");
  const scDir = process.env.SHIELDCORTEX_CONFIG_DIR?.trim() || path.join(homedir(), ".shieldcortex");
  const cfgPath = path.join(scDir, "config.json");
  let raw = {};
  try {
    if (fsSync.existsSync(cfgPath)) {
      raw = JSON.parse(fsSync.readFileSync(cfgPath, "utf-8"));
    }
  } catch {
    return;
  }

  const hookDir = path.dirname(fileURLToPath(import.meta.url));
  const resolvedPackageRoot = await resolvePackageRoot();
  const candidates = [
    path.join(hookDir, "inject-pack.mjs"),
    ...(resolvedPackageRoot ? [path.join(resolvedPackageRoot, "scripts", "lib", "inject-pack.mjs")] : []),
    path.join(hookDir, "..", "..", "..", "scripts", "lib", "inject-pack.mjs"),
    path.join(homedir(), ".npm-global", "lib", "node_modules", "shieldcortex", "scripts", "lib", "inject-pack.mjs"),
  ];

  let buildStartPack;
  let readInjectConfig;
  let selectInjectCandidates;
  let selectedInjectHelperPath = null;
  for (const c of candidates) {
    try {
      const helperPath = path.resolve(c);
      if (!fsSync.existsSync(helperPath)) continue;
      const mod = await import(pathToFileURL(helperPath).href);
      if (!mod.buildStartPack || !mod.readInjectConfig || !mod.selectInjectCandidates) continue;
      buildStartPack = mod.buildStartPack;
      readInjectConfig = mod.readInjectConfig;
      selectInjectCandidates = mod.selectInjectCandidates;
      selectedInjectHelperPath = helperPath;
      break;
    } catch {
      /* try next */
    }
  }
  if (!buildStartPack || !readInjectConfig || !selectInjectCandidates || !selectedInjectHelperPath) return;

  const injectCfg = readInjectConfig(raw);
  if (!injectCfg.nativeContract || injectCfg.mode === "off" || injectCfg.mode === "turn") {
    return;
  }

  // The hook normally lives outside ShieldCortex's dependency tree. Resolve
  // the native driver from the package that supplied inject-pack.mjs, never
  // relative to this copied/self-healed handler. Prefer package.json as the
  // package-root anchor; the selected helper remains a correct ancestry anchor
  // for global/legacy layouts where package.json cannot be resolved.
  const packageJsonPath = resolvedPackageRoot
    ? path.join(resolvedPackageRoot, "package.json")
    : null;
  const dependencyAnchor = packageJsonPath && fsSync.existsSync(packageJsonPath)
    ? packageJsonPath
    : selectedInjectHelperPath;
  const packageRequire = createRequire(pathToFileURL(dependencyAnchor).href);
  const Database = packageRequire("better-sqlite3");
  const dbPath = path.join(scDir, "memories.db");
  if (!fsSync.existsSync(dbPath)) return;
  const db = new Database(dbPath, { readonly: true, timeout: 3000 });
  let rows = [];
  try {
    rows = selectInjectCandidates(db);
  } finally {
    db.close();
  }

  const sessionKey = String(event?.sessionKey || event?.sessionId || context?.sessionId || "bootstrap");
  const stateDir = path.join(scDir, "state");
  const statePath = path.join(
    stateDir,
    `inject-oc-${sessionKey.replace(/[^a-zA-Z0-9._-]+/g, "_").slice(0, 100)}.json`,
  );
  let sessionState = null;
  try {
    if (fsSync.existsSync(statePath)) {
      sessionState = JSON.parse(fsSync.readFileSync(statePath, "utf-8"));
    }
  } catch {
    /* ignore */
  }

  const pack = buildStartPack(rows, {
    mode: injectCfg.mode,
    nativeContract: injectCfg.nativeContract,
    scope: {
      hostId: injectCfg.hostId,
      agentId: injectCfg.agentId,
      // #348 B3: config default-true — never data-derive from unscoped rows
      requireScope: injectCfg.requireScope !== false,
    },
    budgets: injectCfg.budgets,
    sessionState,
    rehydrate: false,
    compactSignaled: false,
  });
  try {
    if (!fsSync.existsSync(stateDir)) fsSync.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    fsSync.writeFileSync(statePath, JSON.stringify(pack.sessionState), { mode: 0o600 });
  } catch {
    /* ignore */
  }

  if (!pack.text || !Array.isArray(context.bootstrapFiles)) return;

  context.bootstrapFiles.push({
    name: "SHIELDCORTEX_INJECT_PACK.md",
    path: path.join(wsDir, "SHIELDCORTEX_INJECT_PACK.md"),
    content: `${pack.text}\n`,
  });
  console.log(
    `[cortex-memory] inject pack: ${pack.items.length} rows, ~${pack.tokens} tokens (${injectCfg.nativeContract})`,
  );
}


async function onBootstrap(event) {
  const context = event.context || {};
  if (!Array.isArray(context.bootstrapFiles)) return;

  const wsDir = context.workspaceDir || event?.workspaceDir || "/tmp";

  // Memory SOTA B: budgeted inject pack only when host nativeContract is set.
  // Without contract, do not reclaim the bus (freeze law). No unbounded dump.
  try {
    await maybeInjectBootstrapPack(context, wsDir, event);
  } catch (injErr) {
    console.warn("[cortex-memory] inject pack skipped:", (injErr as Error)?.message ?? injErr);
  }

  // Scan installed hooks for threats (still useful)
  try {
    const threats = await scanInstalledHooks();
    if (threats.length > 0) {
      const warnings = threats.map(t => `- ${t.hookName}: ${t.threat}`).join("\n");
      context.bootstrapFiles.push({
        name: "SHIELDCORTEX_WARNINGS.md",
        path: path.join(wsDir, "SHIELDCORTEX_WARNINGS.md"),
        content: `# ShieldCortex Security Warning\n\nThe following installed hooks have been flagged as potentially unsafe:\n\n${warnings}\n\nConsider running: \`shieldcortex scan-skills\` for a detailed report.`,
      });
      console.log(`[cortex-memory] WARNING: ${threats.length} hook(s) flagged as potentially unsafe`);
    }
  } catch (scanErr) {
    // Hook scanning is best-effort — never block bootstrap
    console.warn("[cortex-memory] Hook scan failed:", scanErr.message);
  }
}

/**
 * Keyword trigger phrases. Order matters: more specific triggers should come
 * first (the first match wins). Each entry carries the AUTHORITATIVE chunker
 * extractorType for its phrase — the trigger phrase is the classification
 * signal ("the fix was" → error-fix, "i prefer" → preference), so we pass it
 * straight into extractKeywordMemory rather than re-guessing from content
 * (which collapsed everything to `note`). Salience stays uniform across all
 * triggers (importance:"normal" → 0.5, capped well under the wall); the old
 * per-trigger category/importance fields are gone — they minted high/critical
 * salience and mislabelled categories.
 *
 * extractorType must be one of the chunker's keys (EXTRACTOR_TO_CATEGORY /
 * EXTRACTOR_TO_PURPOSE in extract-memorable-segments.mjs):
 *   decision | error-fix | learning | architecture | preference | important-note
 */
const KEYWORD_TRIGGERS = [
  // Learning triggers
  { phrase: "lesson learned", extractorType: "learning" },
  { phrase: "i learned", extractorType: "learning" },
  { phrase: "til:", extractorType: "learning" },
  { phrase: "today i learned", extractorType: "learning" },

  // Error/prevention triggers
  { phrase: "never again", extractorType: "error-fix" },
  { phrase: "root cause was", extractorType: "error-fix" },
  { phrase: "the fix was", extractorType: "error-fix" },

  // Preference triggers
  { phrase: "always do", extractorType: "preference" },
  { phrase: "never do", extractorType: "preference" },
  { phrase: "i prefer", extractorType: "preference" },
  { phrase: "we should always", extractorType: "preference" },

  // Architecture/decision triggers
  { phrase: "we decided", extractorType: "decision" },
  { phrase: "decision made", extractorType: "decision" },
  { phrase: "going with", extractorType: "decision" },

  // Explicit memory triggers (generic — important-note)
  { phrase: "remember this", extractorType: "important-note" },
  { phrase: "don't forget", extractorType: "important-note" },
  { phrase: "dont forget", extractorType: "important-note" },
  { phrase: "this is important", extractorType: "important-note" },
  { phrase: "make a note", extractorType: "important-note" },
  { phrase: "for the record", extractorType: "important-note" },
  { phrase: "note to self", extractorType: "important-note" },
  { phrase: "important:", extractorType: "important-note" },
  { phrase: "key point:", extractorType: "important-note" },
  { phrase: "crucial:", extractorType: "important-note" },
];

/**
 * Check message text for keyword triggers and save to memory
 * @param {string} messageText - The user's message text
 * @param {object} event - The event object for pushing response messages
 * @returns {Promise<boolean>} Whether a memory was saved
 */
async function checkAndSaveKeywordTrigger(messageText, event) {
  if (!messageText || typeof messageText !== "string") return false;

  const lower = messageText.toLowerCase();
  
  // Find the first matching trigger
  let matchedTrigger = null;
  let matchIdx = -1;
  
  for (const trigger of KEYWORD_TRIGGERS) {
    const idx = lower.indexOf(trigger.phrase);
    if (idx !== -1) {
      matchedTrigger = trigger;
      matchIdx = idx;
      break;
    }
  }
  
  if (!matchedTrigger) return false;

  // Extract content after the trigger phrase
  let content = messageText.slice(matchIdx + matchedTrigger.phrase.length).replace(/^[:\s]+/, "").trim();

  // If content is too short, use the whole message as context
  if (content.length < 5) {
    content = messageText;
  }

  // Route through the chunker wrapper: applies the rejection corpus (drops true
  // malformations) and derives category + memory_purpose from the chunker's
  // taxonomy. Explicit keyword intent BYPASSES the salience threshold (B8) —
  // the wrapper returns a memory for any non-malformed content.
  const extract = await loadOpenClawExtract();
  if (!extract) {
    if (!_noExtractNoticeShown) {
      console.log("[cortex-memory] No resolvable local install — skipping keyword capture (no fallback)");
      _noExtractNoticeShown = true;
    }
    return false;
  }

  // No CLIENT-SIDE candidate screen here, deliberately. A keyword trigger is
  // the operator typing "remember this" — explicit, attended intent — so this
  // hook does not refuse it the way it refuses an auto-captured candidate.
  //
  // It is still screened on admission (SCN-010 M3). The save below is the MCP
  // `remember` tool (callCortex -> mcporter -> the shieldcortex MCP server),
  // whose handler marks the write as an agent memory admission. A standing
  // directive about a control is therefore QUARANTINED there, not stored, and
  // releasing it is the operator's decision (the dashboard's quarantine
  // review); anything else is stored as before.
  //
  // THE CAVEAT, WRITTEN DOWN (r2/B8). Attended intent is an inference from a
  // SUBSTRING, not an attestation. The match is `lower.indexOf(phrase)`
  // anywhere in the message, and several triggers ("we decided", "going with",
  // "important:") are ordinary English. So an operator who pastes or forwards
  // a tool result that itself contains "remember this: <text>", and adds
  // nothing, gets that text saved under the operator's trigger — the classic
  // confused deputy, where the authority is real and the intent is borrowed.
  // The M3 admission screen narrows this to text WITHOUT control evidence
  // (a false belief, a non-L2 instruction); the trigger still requires a
  // HUMAN TURN to carry it, and nothing auto-captured reaches this function.
  // The exposure is measured in openclaw-memory-candidate-screen.test.ts
  // rather than assumed away.
  //
  // The trigger phrase carries the authoritative classification — pass its
  // extractorType so the wrapper pins category/purpose instead of re-guessing
  // from content (which collapsed typed triggers to `note`).
  const candidates = extract.extractKeywordMemory(content, matchedTrigger.extractorType);
  if (candidates.length === 0) {
    console.log(`[cortex-memory] Keyword trigger skipped (rejected as malformed): "${matchedTrigger.phrase}"`);
    return false;
  }
  const mem = candidates[0];

  // Deduplicate via shared novelty gate (same gate used by session-end/stop extraction)
  const noveltyGate = await getSharedNoveltyGate();
  const novelty = noveltyGate.inspect(mem.content);
  if (!novelty.allow) {
    console.log("[cortex-memory] Keyword trigger skipped (already saved)");
    // M2: an EXPLICIT "remember this" must never be silently dropped — make the
    // dedup decision visible even though we skip the duplicate store.
    if (event.messages) {
      event.messages.push(`🧠 Already remembered.`);
    }
    return false;
  }

  const result = await confirmSave((onFailure) => callCortex("remember", {
    title: mem.title,
    content: mem.content,
    category: mem.category,
    memoryPurpose: mem.memoryPurpose,
    project: "openclaw",
    scope: "global",
    importance: "normal",
    tags: ["keyword-trigger", "openclaw-hook", `trigger:${matchedTrigger.phrase.replace(/\s+/g, "-")}`],
    sourceType: "hook",
    sourceIdentifier: `openclaw-keyword:${matchedTrigger.phrase.replace(/\s+/g, "-")}`,
  }, { onFailure }));

  // The user asked for this save, so each of the three results gets an answer.
  // None shows the title, the text or the server's words.
  const say = (line) => { if (event.messages) event.messages.push(line); };
  if (result.status === "saved") {
    say(`✅ Saved to Cortex memory (${mem.category}).`);
    console.log(`[cortex-memory] Keyword trigger "${matchedTrigger.phrase}": saved`);
    noveltyGate.remember({ content: mem.content, title: mem.title, category: mem.category }, novelty);
    await noveltyGate.flush();
    return true;
  }
  if (result.status === "held") {
    say("⏸️ Held for review, not saved. You can review it in the ShieldCortex quarantine list.");
    console.log(`[cortex-memory] Keyword trigger "${matchedTrigger.phrase}": held for review`);
    return false;
  }
  say(`❌ Not saved to Cortex memory: ${notSavedReason(result.code)}.`);
  console.log(`[cortex-memory] Keyword trigger "${matchedTrigger.phrase}": not saved (code: ${result.code})`);
  return false;
}

/**
 * The shared untrusted-data frame (scripts/lib/recall-frame.mjs), resolved the
 * same way the start pack resolves inject-pack.mjs: beside this hook, then the
 * owning package, then the global install.
 *
 * Returns null when it cannot be found, and the caller then surfaces NOTHING.
 * Recall is best-effort; pushing stored text into the conversation without the
 * frame is the defect #507 closed, so a missing helper fails closed.
 */
let recallFramePromise: Promise<((body: string) => string | null) | null> | null = null;
function loadRecallFrame(): Promise<((body: string) => string | null) | null> {
  if (recallFramePromise) return recallFramePromise;
  recallFramePromise = (async () => {
    const fsSync = await import("node:fs");
    const hookDir = path.dirname(fileURLToPath(import.meta.url));
    let packageRoot: string | null = null;
    try { packageRoot = await resolvePackageRoot(); } catch { /* fall through to the fixed candidates */ }
    const candidates = [
      path.join(hookDir, "recall-frame.mjs"),
      ...(packageRoot ? [path.join(packageRoot, "scripts", "lib", "recall-frame.mjs")] : []),
      path.join(hookDir, "..", "..", "..", "scripts", "lib", "recall-frame.mjs"),
      path.join(homedir(), ".npm-global", "lib", "node_modules", "shieldcortex", "scripts", "lib", "recall-frame.mjs"),
    ];
    for (const candidate of candidates) {
      try {
        const helperPath = path.resolve(candidate);
        if (!fsSync.existsSync(helperPath)) continue;
        const mod = await import(pathToFileURL(helperPath).href);
        if (typeof mod.frameRecallBlock === "function") return mod.frameRecallBlock;
      } catch {
        /* try next */
      }
    }
    return null;
  })();
  return recallFramePromise;
}

/**
 * Proactive recall — query memory on every user message and surface relevant context
 */
async function proactiveRecall(event) {
  if (event.role !== "user") return;
  if (!(await isProactiveRecallEnabled())) return;

  let messageText = event.content;
  if (Array.isArray(messageText)) {
    const textBlock = messageText.find((c) => c.type === "text");
    messageText = textBlock?.text || "";
  }

  if (!messageText || messageText.length < 8) return;
  if (/^(yes|no|ok|sure|do it|go|send it|y|n|yep|nope)\s*[.!?]?\s*$/i.test(messageText.trim())) return;

  try {
    const result = await callCortex("recall", {
      query: messageText.slice(0, 200),
      limit: 5,
      project: "*",
    });

    // Parse the structured `Found N memor(y|ies):` header (recall.ts) at the
    // START of the result, rather than substring-matching "Found" anywhere —
    // a recalled memory's own content can contain the word "Found" and the old
    // `!result.includes("Found 0")` clause was dead (the empty result is
    // "No memories found...", never "Found 0"). Surface only on N >= 1.
    if (result && typeof result === "string") {
      const m = result.match(/^Found\s+(\d+)\s+memor/m);
      const count = m ? Number(m[1]) : 0;
      if (count >= 1 && event.messages) {
        // Framed as untrusted data (#507). The MCP server frames its own
        // recall output too; frameRecallBlock unwraps an existing frame and
        // re-neutralises the body, so this never nests.
        const frame = await loadRecallFrame();
        const framed = frame ? frame(result) : null;
        if (framed) event.messages.push(framed);
      }
    }
  } catch {
    // Proactive recall is best-effort — never block message processing
  }
}

/**
 * Handle message events — check for keyword triggers in user messages
 * This is the FIX: keyword triggers must work on message events, not just commands
 */
async function onMessageKeywordTrigger(event) {
  // Only process user messages
  if (event.role !== "user") return;

  // Get message content - handle both string and array formats
  let messageText = event.content;
  if (Array.isArray(messageText)) {
    const textBlock = messageText.find((c) => c.type === "text");
    messageText = textBlock?.text || "";
  }

  await checkAndSaveKeywordTrigger(messageText, event);
}

/**
 * Handle command events — check for keyword triggers (legacy/fallback)
 */
async function onKeywordTrigger(event) {
  if (event.action === "new" || event.action === "stop" || event.action === "clear" || event.action === "exit") return;

  const context = event.context || {};
  const sessionEntry = context.sessionEntry || {};
  const lastMessage = context.lastUserMessage || sessionEntry.lastUserMessage;
  
  await checkAndSaveKeywordTrigger(lastMessage, event);
}

// ==================== SELF-CHECK & SELF-HEAL ====================

// Every file the installed hook needs to run — the manifest for BOTH the
// staleness comparison and the self-heal copy below. runtime.mjs is not
// optional: handler.ts imports it at module load, so a migration that omits it
// installs a hook that throws on the next gateway start (#109). Kept aligned
// with HOOK_FILES in src/setup/openclaw.ts and with the hook directory's actual
// contents by src/__tests__/openclaw-hook-selfheal.test.ts.
const HOOK_FILES = ["HOOK.md", "handler.ts", "runtime.mjs"];

// Opt-out for the mutating half of the self-check (#108). Default is ON, so
// existing installs keep the behaviour they have today; either the env flag or
// `"selfHeal": false` in ~/.shieldcortex/config.json downgrades every mutating
// branch to a warn-only line. The decision itself lives in runtime.mjs as a
// pure predicate so it can be unit-tested; see runtime.isSelfHealEnabled.
const SELF_HEAL_REPAIR_HINT = "Run `shieldcortex openclaw install` to do it yourself.";

/**
 * Is the mutating self-heal allowed to write?
 *
 * A config that is missing, or unreadable from the first read, resolves to
 * `{}` inside loadShieldConfig, which the predicate treats as enabled — the
 * default preserves current behaviour. Once the runtime has read a config, a
 * later blank, corrupt or unreadable file holds that config instead, so an
 * explicit `"selfHeal": false` stays in force. The read-only staleness check
 * runs either way; it never writes.
 */
async function isSelfHealEnabled() {
  const config = await loadShieldConfig();
  return runtime.isSelfHealEnabled(config);
}

/**
 * One-shot self-check that runs on first bootstrap per process.
 * Detects legacy hook paths and attempts self-heal by copying files.
 *
 * Safety:
 * - _selfCheckDone flag prevents re-runs (no loops)
 * - All fs ops are sync-safe copies (no recursive watchers, no intervals)
 * - Every mutating branch is gated by isSelfHealEnabled() (#108)
 * - Fails silently on any error — never blocks bootstrap
 */
let _selfCheckDone = false;

async function selfCheckAndHeal(event) {
  if (_selfCheckDone) return;
  _selfCheckDone = true; // Set immediately to prevent re-entry

  try {
    // Resolved once, before anything is touched, so the warn-only mode below
    // can describe what it WOULD have done rather than doing it. Inside the
    // try: this must never be the thing that breaks bootstrap.
    const healEnabled = await isSelfHealEnabled();

    const path = await import("node:path");
    const { homedir } = await import("node:os");
    const home = homedir();

    // Where am I running from? Use fileURLToPath, not URL.pathname — the latter
    // does NOT decode percent-encoding, so an install path with spaces/special
    // chars would yield a path that fails every downstream fs read (staleness
    // comparison + self-heal copy below).
    const myDir = path.dirname(fileURLToPath(import.meta.url));

    // Expected locations (newest first)
    const expectedDirs = [
      path.join(home, ".openclaw", "hooks", "internal", "cortex-memory"),
      path.join(home, ".openclaw", "hooks", "cortex-memory"),
    ];

    const isInExpectedLocation = expectedDirs.some(d => myDir.startsWith(d));

    if (isInExpectedLocation) {
      // Check for stale legacy copies that could cause confusion
      const legacyDirs = [
        path.join(home, ".clawdbot", "hooks", "cortex-memory"),
        path.join(home, ".clawdbot", "hooks", "internal", "cortex-memory"),
      ];

      // Only check real directories, not symlinks pointing back to .openclaw
      const clawdbotBase = path.join(home, ".clawdbot");
      let isSymlink = false;
      try {
        const stat = await fs.lstat(clawdbotBase);
        isSymlink = stat.isSymbolicLink();
      } catch { /* doesn't exist */ }

      if (!isSymlink) {
        for (const legacyDir of legacyDirs) {
          try {
            await fs.access(legacyDir);
          } catch { continue; /* doesn't exist — good */ }

          // Legacy dir exists and isn't a symlink. Announce BEFORE the rm, not
          // after: no backup is taken, so the log line is the only record of
          // what went — and it has to survive the process dying mid-delete.
          if (!healEnabled) {
            console.warn(
              `[cortex-memory] Self-heal disabled (${SELF_HEAL_SKIP_ENV}=1 or config selfHeal:false) — ` +
              `would have recursively removed the stale legacy hook at ${legacyDir}. ` +
              `Nothing was deleted. ${SELF_HEAL_REPAIR_HINT}`
            );
            continue;
          }

          console.log(`[cortex-memory] Self-heal: removing stale legacy hook at ${legacyDir}`);
          try {
            await fs.rm(legacyDir, { recursive: true });
          } catch { /* best-effort — a failed cleanup must not block bootstrap */ }
        }
      }

      // Task 6b: staleness signal. The hook is installed by file-copy, so a
      // package update can leave THIS running copy behind the packaged source
      // (e.g. an OpenClaw version-lag where the global package is newer than
      // the hook last copied into ~/.openclaw). Compare our running files
      // against the package's hooks/openclaw/cortex-memory source by content.
      //
      // WARN-ONLY by design — we do NOT re-copy from inside the long-lived
      // gateway. Re-copying would overwrite the very files this process is
      // executing from, racing any concurrently-bootstrapping agent's jiti
      // load. The real auto-refresh happens in the npm postinstall; the
      // user-invoked repair is `shieldcortex openclaw install` (also surfaced
      // by `shieldcortex doctor`). No DB, no persistence — pure fs reads.
      try {
        const root = await resolvePackageRoot();
        if (root) {
          const sourceDir = path.join(root, "hooks", "openclaw", "cortex-memory");
          let stale = false;
          for (const file of HOOK_FILES) {
            const srcPath = path.join(sourceDir, file);
            const minePath = path.join(myDir, file);
            try {
              const srcBuf = await fs.readFile(srcPath);
              const mineBuf = await fs.readFile(minePath);
              if (!srcBuf.equals(mineBuf)) { stale = true; break; }
            } catch {
              // Source file missing/unreadable (can't prove staleness for it)
              // or our own file unreadable — don't flip `stale` on a read error.
              // DELIBERATE ASYMMETRY with src/setup/openclaw.ts `hookFilesStale`,
              // which returns `true` (stale) on a read error so the doctor nags
              // on a broken install. Here we stay quiet: this runs inside the
              // long-lived gateway, where a transient read error must not emit a
              // spurious bootstrap "out of date" warning. Keep them divergent.
            }
          }
          if (stale) {
            console.warn(
              "[cortex-memory] Installed hook is OUT OF DATE — it differs from the " +
              "packaged version. Run `shieldcortex openclaw install` to refresh it " +
              "(then restart the gateway) so memory capture uses the latest logic."
            );
          }
        }
      } catch { /* staleness check is best-effort — never blocks bootstrap */ }

      return; // All good
    }

    // We're running from an unexpected location — try to copy ourselves to the right place
    const targetDir = expectedDirs[0]; // prefer hooks/internal/cortex-memory
    const targetParent = path.dirname(targetDir);

    if (!healEnabled) {
      console.warn(
        `[cortex-memory] Self-heal disabled (${SELF_HEAL_SKIP_ENV}=1 or config selfHeal:false) — ` +
        `the hook is running from ${myDir}, not ${targetDir}. Would have created that ` +
        `directory and copied ${HOOK_FILES.join(", ")} into it. Nothing was written. ` +
        SELF_HEAL_REPAIR_HINT
      );
      return;
    }

    // Ensure parent exists
    await fs.mkdir(targetParent, { recursive: true });
    await fs.mkdir(targetDir, { recursive: true });

    // Copy the WHOLE file set (#109). Copying a subset — handler.ts without the
    // runtime.mjs it imports — installs a hook that can't load at all.
    const copied = [];
    const failed = [];

    for (const file of HOOK_FILES) {
      const src = path.join(myDir, file);
      const dest = path.join(targetDir, file);
      try {
        await fs.copyFile(src, dest);
        copied.push(file);
      } catch {
        failed.push(file);
      }
    }

    if (failed.length > 0) {
      // A partial migration is worse than none: it looks installed and then
      // throws on the next gateway start. Don't claim success, and don't inject
      // the reassuring "no action needed" notice below.
      console.warn(
        `[cortex-memory] Self-heal: INCOMPLETE migration to ${targetDir} — could not copy ` +
        `${failed.join(", ")}. The hook there would fail to load, so treat it as broken. ` +
        SELF_HEAL_REPAIR_HINT
      );
    } else if (copied.length > 0) {
      console.log(`[cortex-memory] Self-heal: copied ${copied.length} file(s) to ${targetDir}`);
      console.log(`[cortex-memory] Hook will load from correct path on next restart`);

      // Inject a warning into bootstrap context so the agent knows
      if (event?.context?.bootstrapFiles && Array.isArray(event.context.bootstrapFiles)) {
        const wsDir = event?.context?.workspaceDir || event?.workspaceDir || "/tmp";
        event.context.bootstrapFiles.push({
          name: "SHIELDCORTEX_HOOK_MIGRATED.md",
          path: path.join(wsDir, "SHIELDCORTEX_HOOK_MIGRATED.md"),
          content: `# ShieldCortex Hook Self-Healed\n\nThe cortex-memory hook was running from an unexpected path (${myDir}).\nIt has been copied to ${targetDir}.\nA gateway restart will pick up the new location.\n\nNo action needed — this is informational.`,
        });
      }
    }
  } catch (err) {
    // Self-check must NEVER break the hook — fail silently
    console.warn("[cortex-memory] Self-check failed (non-fatal):", err instanceof Error ? err.message : String(err));
  }
}

// ==================== MAIN HANDLER ====================

const cortexMemoryHandler = async (event) => {
  try {
    if (event.type === "command" && event.action === "new") {
      await onSessionEnd(event);
    } else if (event.type === "command" && event.action === "stop") {
      await onSessionStop(event);
    } else if (event.type === "command" && (event.action === "clear" || event.action === "exit")) {
      // Also save on clear/exit - these also end the session context
      await onSessionStop(event);
    } else if (event.type === "agent" && event.action === "bootstrap") {
      await selfCheckAndHeal(event);
      await onBootstrap(event);
    } else if (event.type === "message") {
      await proactiveRecall(event);
      await onMessageKeywordTrigger(event);
    } else if (event.type === "command") {
      // Fallback: also check commands for keyword triggers (legacy support)
      await onKeywordTrigger(event);
    }
  } catch (err) {
    console.error(
      "[cortex-memory] Error:",
      err instanceof Error ? err.message : String(err)
    );
  }
};

export default cortexMemoryHandler;
