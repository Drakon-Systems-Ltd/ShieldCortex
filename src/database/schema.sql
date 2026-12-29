-- Claude Memory Database Schema
-- Brain-like memory storage with full-text search

-- Main memories table
CREATE TABLE IF NOT EXISTS memories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  uuid TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL CHECK(type IN ('short_term', 'long_term', 'episodic')),
  category TEXT NOT NULL DEFAULT 'note',
  title TEXT NOT NULL,
  content TEXT NOT NULL,
  project TEXT,
  tags TEXT DEFAULT '[]',  -- JSON array
  salience REAL DEFAULT 0.5 CHECK(salience >= 0 AND salience <= 1),
  decayed_score REAL,  -- Cached decay calculation for efficient sorting
  access_count INTEGER DEFAULT 0,
  last_accessed TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  metadata TEXT DEFAULT '{}',  -- JSON object
  embedding BLOB,  -- Vector embedding for semantic search
  scope TEXT DEFAULT 'project',  -- Scope: project or global
  transferable INTEGER DEFAULT 0,  -- Cross-project sharing flag
  trust_score REAL DEFAULT 1.0,
  sensitivity_level TEXT DEFAULT 'INTERNAL',
  source TEXT DEFAULT 'user:direct',
  content_hash TEXT,
  status TEXT DEFAULT 'active' CHECK(status IN ('active', 'archived', 'suppressed', 'canonical')),
  pinned INTEGER DEFAULT 0,
  reviewed_at TIMESTAMP,
  reviewed_by TEXT,
  source_kind TEXT DEFAULT 'user',
  capture_method TEXT DEFAULT 'manual',
  -- P1/WS3 provenance invariant: the defence pipeline's disposition for this
  -- row. The sanctioned funnel (store.ts:addMemory) stamps the real verdict;
  -- a write that never went through a provenance-aware path is honestly
  -- labelled 'unverified' (never silently trusted), and the BEFORE INSERT
  -- trigger below rejects any attempt to NULL provenance out entirely.
  defence_verdict TEXT DEFAULT 'unverified',
  cloud_excluded INTEGER DEFAULT 0,
  graph_extraction_version INTEGER DEFAULT 0,
  memory_purpose TEXT DEFAULT 'project',
  memory_scope TEXT DEFAULT 'private',
  downvote_count INTEGER DEFAULT 0,
  last_downvoted_at TIMESTAMP,
  host_id TEXT,
  agent_id TEXT,
  capture_layer TEXT,
  -- Channel identity provenance. NULL = legacy/unplumbed, 0 = explicitly
  -- un-attested, 1 = system-derived. Attestation never raises trust by itself.
  source_attested INTEGER,
  -- #402 two-key inject: write-time form stamp ('fact'|'directive'|'mixed'|
  -- 'unknown'). NULL = legacy/unstamped = NOT injectable unless pinned
  -- (fail-closed, Opus B1). Stamped by store.ts via classifyContentForm.
  content_form TEXT,

  -- Index for common queries
  CONSTRAINT valid_category CHECK(category IN (
    'architecture', 'pattern', 'preference', 'error',
    'context', 'learning', 'todo', 'note', 'relationship', 'custom'
  ))
);

-- Full-text search virtual table
CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
  title,
  content,
  tags,
  content='memories',
  content_rowid='id',
  tokenize='porter unicode61'
);

-- P1/WS3 provenance invariant (issue #60): a durable memory write must carry
-- provenance. Every column here has a permissive DEFAULT, so an omitting insert
-- is stamped (source='user:direct', trust=1.0, verdict='unverified') rather than
-- admitted null — but an insert that deliberately NULLs any of source, trust, or
-- the defence verdict is REJECTED. This is the DB-level backstop; the primary
-- guarantee is that store.ts:addMemory is the only sanctioned write funnel and
-- stamps the pipeline's real verdict + scanned trust.
CREATE TRIGGER IF NOT EXISTS trg_memories_provenance BEFORE INSERT ON memories
WHEN NEW.source IS NULL OR NEW.trust_score IS NULL OR NEW.defence_verdict IS NULL
BEGIN
  SELECT RAISE(ABORT, 'provenance invariant: a memory write must carry source, trust, and a defence verdict');
END;

-- Triggers to keep FTS index in sync
CREATE TRIGGER IF NOT EXISTS memories_ai AFTER INSERT ON memories BEGIN
  INSERT INTO memories_fts(rowid, title, content, tags)
  VALUES (new.id, new.title, new.content, new.tags);
END;

CREATE TRIGGER IF NOT EXISTS memories_ad AFTER DELETE ON memories BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, title, content, tags)
  VALUES('delete', old.id, old.title, old.content, old.tags);
END;

CREATE TRIGGER IF NOT EXISTS memories_au AFTER UPDATE OF title, content, tags ON memories BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, title, content, tags)
  VALUES('delete', old.id, old.title, old.content, old.tags);
  INSERT INTO memories_fts(rowid, title, content, tags)
  VALUES (new.id, new.title, new.content, new.tags);
END;

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_memories_type ON memories(type);
CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_uuid ON memories(uuid);
CREATE INDEX IF NOT EXISTS idx_memories_project ON memories(project);
CREATE INDEX IF NOT EXISTS idx_memories_category ON memories(category);
CREATE INDEX IF NOT EXISTS idx_memories_salience ON memories(salience DESC);
CREATE INDEX IF NOT EXISTS idx_memories_decayed_score ON memories(decayed_score DESC);
CREATE INDEX IF NOT EXISTS idx_memories_last_accessed ON memories(last_accessed DESC);
CREATE INDEX IF NOT EXISTS idx_memories_created ON memories(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_memories_updated ON memories(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_memories_status ON memories(status);
CREATE INDEX IF NOT EXISTS idx_memories_pinned ON memories(pinned DESC);
CREATE INDEX IF NOT EXISTS idx_memories_source_kind ON memories(source_kind);
CREATE INDEX IF NOT EXISTS idx_memories_host_agent ON memories(host_id, agent_id);
CREATE INDEX IF NOT EXISTS idx_memories_source ON memories(source);
CREATE INDEX IF NOT EXISTS idx_memories_content_hash ON memories(content_hash);

-- Session tracking for consolidation
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project TEXT,
  started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  ended_at TIMESTAMP,
  summary TEXT,
  memories_created INTEGER DEFAULT 0,
  memories_accessed INTEGER DEFAULT 0
);

-- v4.17 Session capture: turn-by-turn events for replay.
-- Populated by the hook capture pipeline + JSONL importer. Read by the
-- timeline reader powering the dashboard replay UI. Distinct from the
-- summary `sessions` table above — this is the full event stream.
--
-- `content_hash` powers idempotent re-import. The JSONL importer writes
-- a SHA-256 of `kind + payload`; live capture leaves it NULL. SQLite
-- treats NULL as distinct in UNIQUE indexes by default, so live rows
-- never conflict with each other while imported rows are de-duplicated
-- across reruns of the same transcript.
CREATE TABLE IF NOT EXISTS session_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  project TEXT,
  ts TIMESTAMP NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN (
    'prompt', 'response', 'tool_call', 'tool_result', 'tool_error', 'hook_fire'
  )),
  actor TEXT,
  payload TEXT NOT NULL,
  duration_ms INTEGER,
  audit_id INTEGER,
  content_hash TEXT,
  -- v4.28 (Fix #10): defence classifier verdict for this event.
  -- PUBLIC | INTERNAL | CONFIDENTIAL | RESTRICTED. Lets the dashboard
  -- replay UI mask or strip sensitive prompts/responses.
  sensitivity_level TEXT DEFAULT 'INTERNAL',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (audit_id) REFERENCES defence_audit(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_session_events_session ON session_events(session_id, ts);
CREATE INDEX IF NOT EXISTS idx_session_events_project ON session_events(project, ts DESC);
CREATE INDEX IF NOT EXISTS idx_session_events_sensitivity ON session_events(sensitivity_level);
-- #110: bare-ts index for the retention purge (DELETE ... WHERE ts < ?).
-- The composite (session_id, ts)/(project, ts) indexes can't serve a bare
-- ts range predicate, so without this the age purge would full-scan.
CREATE INDEX IF NOT EXISTS idx_session_events_ts ON session_events(ts);
CREATE UNIQUE INDEX IF NOT EXISTS idx_session_events_dedupe
  ON session_events(session_id, ts, kind, content_hash);

-- Memory relationships (for linked memories)
CREATE TABLE IF NOT EXISTS memory_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_id INTEGER NOT NULL,
  target_id INTEGER NOT NULL,
  relationship TEXT NOT NULL, -- 'related', 'supersedes', 'conflicts', 'supports'
  strength REAL DEFAULT 0.5,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (source_id) REFERENCES memories(id) ON DELETE CASCADE,
  FOREIGN KEY (target_id) REFERENCES memories(id) ON DELETE CASCADE,
  UNIQUE(source_id, target_id)
);

CREATE INDEX IF NOT EXISTS idx_links_source ON memory_links(source_id);
CREATE INDEX IF NOT EXISTS idx_links_target ON memory_links(target_id);

-- Events table for cross-process IPC (MCP → Dashboard)
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  data TEXT,  -- JSON stringified event payload
  timestamp TEXT NOT NULL,
  processed INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_events_processed ON events(processed, id);

-- Ontology: Unique entities (people, tools, concepts, files, projects)
CREATE TABLE IF NOT EXISTS entities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  aliases TEXT DEFAULT '[]',
  first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  memory_count INTEGER DEFAULT 0,
  UNIQUE(name, type)
);

CREATE INDEX IF NOT EXISTS idx_entities_name ON entities(name);
CREATE INDEX IF NOT EXISTS idx_entities_name_nocase ON entities(name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_entities_type ON entities(type);

-- Ontology: Subject-predicate-object triples
CREATE TABLE IF NOT EXISTS triples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subject_id INTEGER NOT NULL,
  predicate TEXT NOT NULL,
  object_id INTEGER NOT NULL,
  source_memory_id INTEGER,
  confidence REAL DEFAULT 0.8,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  -- Phase E (ShadowMerge defence): write-time provenance + dispute flag.
  valid_from TEXT,       -- when the assertion became live (NULL = created_at)
  valid_to TEXT,         -- NULL = open; set only by an operator conflict resolution
  writer_source TEXT,    -- canonical source tuple of the memory write
  writer_trust REAL,     -- trust at write time, stored already-capped (min 0.7 unless attested)
  disputed INTEGER NOT NULL DEFAULT 0, -- 1 when the projector flags a relation-channel conflict
  FOREIGN KEY (subject_id) REFERENCES entities(id) ON DELETE CASCADE,
  FOREIGN KEY (object_id) REFERENCES entities(id) ON DELETE CASCADE,
  FOREIGN KEY (source_memory_id) REFERENCES memories(id) ON DELETE SET NULL,
  UNIQUE(subject_id, predicate, object_id)
);

CREATE INDEX IF NOT EXISTS idx_triples_subject ON triples(subject_id);
CREATE INDEX IF NOT EXISTS idx_triples_object ON triples(object_id);
CREATE INDEX IF NOT EXISTS idx_triples_predicate ON triples(predicate);

-- Ontology: Link memories to entities they mention
CREATE TABLE IF NOT EXISTS memory_entities (
  memory_id INTEGER NOT NULL,
  entity_id INTEGER NOT NULL,
  role TEXT DEFAULT 'mention',
  FOREIGN KEY (memory_id) REFERENCES memories(id) ON DELETE CASCADE,
  FOREIGN KEY (entity_id) REFERENCES entities(id) ON DELETE CASCADE,
  PRIMARY KEY (memory_id, entity_id)
);

-- Threat graph (docs/design/2026-08-11-threat-graph.md): a deterministic
-- projection of the defence_audit ledger (+ the realtime JSONL) into an event
-- graph. The ledgers are truth; these tables are a derived view — rebuildable
-- at any time within the retention window via `shieldcortex threat-graph rebuild`.
CREATE TABLE IF NOT EXISTS threat_nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK(kind IN
    ('source','session','pattern','indicator','event','campaign','operator','entity_ref')),
  key TEXT NOT NULL,
  label TEXT,
  attrs TEXT NOT NULL DEFAULT '{}',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  UNIQUE(kind, key)
);
CREATE INDEX IF NOT EXISTS idx_threat_nodes_kind ON threat_nodes(kind);
CREATE INDEX IF NOT EXISTS idx_threat_nodes_last_seen ON threat_nodes(last_seen);

-- Closed predicate vocabulary (CHECK, not free text — the free-text predicate
-- column on `triples` is a mistake we do not repeat).
CREATE TABLE IF NOT EXISTS threat_edges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  src INTEGER NOT NULL REFERENCES threat_nodes(id) ON DELETE CASCADE,
  predicate TEXT NOT NULL CHECK(predicate IN
    ('triggered','observed_in','from_source','in_session','matched',
     'mentions','decided','allows','part_of','conflicts_with')),
  dst INTEGER NOT NULL REFERENCES threat_nodes(id) ON DELETE CASCADE,
  count INTEGER NOT NULL DEFAULT 1,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  valid_to TEXT,
  writer TEXT NOT NULL CHECK(writer IN ('projector','operator','backfill')),
  confidence REAL NOT NULL DEFAULT 1.0,
  evidence TEXT NOT NULL DEFAULT '[]',
  attrs TEXT NOT NULL DEFAULT '{}',   -- allowance bookkeeping (Loop 3): approvals, exemplar hashes, strikes
  UNIQUE(src, predicate, dst)
);
CREATE INDEX IF NOT EXISTS idx_threat_edges_src ON threat_edges(src);
CREATE INDEX IF NOT EXISTS idx_threat_edges_dst ON threat_edges(dst);
CREATE INDEX IF NOT EXISTS idx_threat_edges_pred ON threat_edges(predicate);

-- Projector checkpoint + single-writer lease. Two cursors: one per ledger.
CREATE TABLE IF NOT EXISTS threat_graph_state (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  last_audit_id INTEGER NOT NULL DEFAULT 0,
  last_rt_cursor TEXT NOT NULL DEFAULT '',
  projector_version INTEGER NOT NULL DEFAULT 1,
  lease_expires_at TEXT,
  lease_token TEXT,
  last_run_at TEXT,
  last_campaign_at TEXT,
  last_conflict_at TEXT,
  last_error TEXT,
  rebuild_pending TEXT,
  risk_snapshot TEXT
);

-- Hot-path read surface: one row per source, precomputed async (Phase B).
-- The sync pipeline reads this by primary key or not at all; no JSON here.
CREATE TABLE IF NOT EXISTS source_risk (
  source_key TEXT PRIMARY KEY,
  risk REAL NOT NULL DEFAULT 0.0,
  attested INTEGER NOT NULL DEFAULT 0,
  block_count_28d INTEGER NOT NULL DEFAULT 0,
  quarantine_count_28d INTEGER NOT NULL DEFAULT 0,
  scan_count_28d INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

-- Defence: Full audit trail for all memory operations
CREATE TABLE IF NOT EXISTS defence_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  memory_id INTEGER,
  project TEXT,
  timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  source_type TEXT NOT NULL,
  source_identifier TEXT NOT NULL,
  trust_score REAL NOT NULL,
  sensitivity_level TEXT NOT NULL DEFAULT 'INTERNAL',
  firewall_result TEXT NOT NULL CHECK(firewall_result IN ('ALLOW', 'BLOCK', 'QUARANTINE')),
  operation TEXT,                       -- provenance ledger: 'read' | 'write' | 'delete' (NULL on legacy rows)
  content_hash TEXT,                    -- SHA-256 of content at write time (tamper-evidence)
  anomaly_score REAL DEFAULT 0.0,
  threat_indicators TEXT DEFAULT '[]',  -- JSON array of ThreatIndicator strings
  blocked_patterns TEXT DEFAULT '[]',   -- JSON array of matched patterns
  reason TEXT,
  fragmentation_score REAL,
  pipeline_duration_ms INTEGER,
  source_attested INTEGER,              -- threat-graph Phase B: 1 = identity system-derived or strict-mode; NULL = legacy/unplumbed
  risk_modifier REAL,                   -- threat-graph Phase B: advisory trust modifier computed for this scan
  -- #617 chained ledger (design §5.7). NULL on unchained (pre-migration) rows.
  ledger_id TEXT,                       -- random 128-bit id of this database's ledger (hex)
  epoch INTEGER,                        -- ledger epoch; a reset starts epoch+1 at seq 0
  seq INTEGER,                          -- position in the chain, shared with ledger_marker
  prev_hash TEXT,                       -- row_hash of seq-1 (all zeros at seq 0)
  content_digest TEXT,                  -- H(canonical(row content)); kept in ledger_skeleton when pruned
  row_hash TEXT,                        -- H(domain | prev_hash | seq | content_digest)
  FOREIGN KEY (memory_id) REFERENCES memories(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_memory ON defence_audit(memory_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON defence_audit(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_result ON defence_audit(firewall_result);
CREATE INDEX IF NOT EXISTS idx_audit_source ON defence_audit(source_type);
CREATE INDEX IF NOT EXISTS idx_audit_project ON defence_audit(project);
CREATE INDEX IF NOT EXISTS idx_audit_operation ON defence_audit(operation);
CREATE INDEX IF NOT EXISTS idx_audit_source_ident_ts ON defence_audit(source_type, source_identifier, timestamp);
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_chain ON defence_audit(ledger_id, epoch, seq);

-- #674: a chained row's project cannot change. Builds up to v5.2.1 backfill
-- project on every startup without skipping chained rows, which would break the
-- content digest; this refuses the change whichever build issues it. No-op
-- updates pass, and only UPDATE OF project fires it (the writer's finalise,
-- memory FK SET NULL and retention DELETEs do not). Compatibility protection,
-- not a tamper boundary: verification stays with `ledger verify`. Same DDL as
-- migrations.ts and inline-schema.ts.
CREATE TRIGGER IF NOT EXISTS trg_defence_audit_chained_project_immutable
BEFORE UPDATE OF project ON defence_audit
WHEN OLD.seq IS NOT NULL AND NEW.project IS NOT OLD.project
BEGIN
  SELECT RAISE(ABORT, 'ShieldCortex #674: project of a chained defence_audit row is immutable (an older ShieldCortex build may be opening this database)');
END;

-- #617 chained ledger (design §5.7). One ledger per database: ledger_meta holds
-- its identity, current epoch and head (updated in the same transaction as
-- every chained append). ledger_marker holds the chained rows that are not
-- security events (epoch-start, heartbeat, lost-coverage, checkpoint) so the
-- stats, threat-graph and digest readers of defence_audit never see them; the
-- two tables share one seq space. ledger_skeleton keeps (seq, content_digest)
-- for pruned rows so a pruned range can still be recomputed.
CREATE TABLE IF NOT EXISTS ledger_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  ledger_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  head_seq INTEGER NOT NULL,
  head_hash TEXT NOT NULL,
  head_timestamp TEXT NOT NULL,
  chain_started_at TEXT NOT NULL,
  unchained_max_id INTEGER NOT NULL DEFAULT 0,
  unchained_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ledger_marker (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ledger_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('epoch-start', 'heartbeat', 'lost-coverage', 'checkpoint')),
  timestamp TEXT NOT NULL,
  payload TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  content_digest TEXT NOT NULL,
  row_hash TEXT NOT NULL,
  UNIQUE(ledger_id, epoch, seq)
);

CREATE TABLE IF NOT EXISTS ledger_skeleton (
  ledger_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  content_digest TEXT NOT NULL,
  PRIMARY KEY (ledger_id, epoch, seq)
);

-- Defence: cumulative audit aggregate (single row, id=1). Retention purges roll
-- the to-be-deleted rows' lifetime-stat contributions into this row BEFORE
-- deleting, so getLifetimeStats() = this aggregate + a scan of the (bounded)
-- live defence_audit table. Without it, retention would make lifetime stats
-- silently undercount after every purge.
CREATE TABLE IF NOT EXISTS audit_aggregates (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  total_scans INTEGER NOT NULL DEFAULT 0,
  threats_blocked INTEGER NOT NULL DEFAULT 0,
  quarantined INTEGER NOT NULL DEFAULT 0,
  memories_protected INTEGER NOT NULL DEFAULT 0,
  credential_leaks INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT
);

-- Defence: Quarantine for blocked/suspicious memories pending review
CREATE TABLE IF NOT EXISTS quarantine (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  original_content TEXT NOT NULL,
  original_title TEXT,
  project TEXT,
  source_type TEXT NOT NULL,
  source_identifier TEXT NOT NULL,
  reason TEXT NOT NULL,
  threat_indicators TEXT DEFAULT '[]',  -- JSON array
  anomaly_score REAL DEFAULT 0.0,
  firewall_result TEXT NOT NULL CHECK(firewall_result IN ('BLOCK', 'QUARANTINE')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected', 'expired')),
  reviewed_at TIMESTAMP,
  reviewed_by TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  expires_at TIMESTAMP,
  audit_id INTEGER,
  FOREIGN KEY (audit_id) REFERENCES defence_audit(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine(status);
CREATE INDEX IF NOT EXISTS idx_quarantine_created ON quarantine(created_at DESC);

-- Defence: Local Review Copilot annotations for quarantine review
CREATE TABLE IF NOT EXISTS quarantine_annotations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_id INTEGER NOT NULL,
  category TEXT NOT NULL,
  suggested_action TEXT NOT NULL,
  confidence REAL NOT NULL,
  similar_group_key TEXT,
  copilot_version TEXT NOT NULL,
  annotation_json TEXT NOT NULL,
  generated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (item_id) REFERENCES quarantine(id) ON DELETE CASCADE,
  UNIQUE(item_id, copilot_version)
);

CREATE INDEX IF NOT EXISTS idx_quarantine_annotations_item ON quarantine_annotations(item_id);
CREATE INDEX IF NOT EXISTS idx_quarantine_annotations_category ON quarantine_annotations(category);
CREATE INDEX IF NOT EXISTS idx_quarantine_annotations_action ON quarantine_annotations(suggested_action);
CREATE INDEX IF NOT EXISTS idx_quarantine_annotations_group ON quarantine_annotations(similar_group_key);

-- Defence: whether the checks of the full-text scan of a memory_file quarantine
-- row finished without finding a recognised credential (credential_found = 0).
-- Kept beside the row, not on it (several routes SELECT * from quarantine).
-- content_digest is the sha256 of the stored original_content it belongs to;
-- window_digest is a sha256 used only to tell an edited file from an unchanged one.
-- Storing a row's text, also the same text again, clears its record (triggers below),
-- so a record always belongs to the last write.
CREATE TABLE IF NOT EXISTS memory_file_row_checks (
  quarantine_id INTEGER PRIMARY KEY REFERENCES quarantine(id) ON DELETE CASCADE,
  credential_found INTEGER NOT NULL CHECK (credential_found IN (0,1)),
  content_digest TEXT NOT NULL,
  window_digest TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS memory_file_row_checks_au AFTER UPDATE OF original_content ON quarantine
WHEN NEW.source_type = 'memory_file'
BEGIN
  DELETE FROM memory_file_row_checks WHERE quarantine_id = NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS memory_file_row_checks_ai AFTER INSERT ON quarantine
WHEN NEW.source_type = 'memory_file'
BEGIN
  DELETE FROM memory_file_row_checks WHERE quarantine_id = NEW.id;
END;

-- Defence: Extracted entities for cross-reference fragmentation analysis
CREATE TABLE IF NOT EXISTS fragmentation_entities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  memory_id INTEGER NOT NULL,
  entity_value TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  context_snippet TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (memory_id) REFERENCES memories(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_frag_entities_memory ON fragmentation_entities(memory_id);
CREATE INDEX IF NOT EXISTS idx_frag_entities_text ON fragmentation_entities(entity_value);
CREATE INDEX IF NOT EXISTS idx_frag_entities_type ON fragmentation_entities(entity_type);

-- Cloud sync retry queue
CREATE TABLE IF NOT EXISTS sync_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  payload TEXT NOT NULL,
  attempts INTEGER DEFAULT 0,
  max_attempts INTEGER DEFAULT 3,
  next_retry_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','failed','synced')),
  last_error TEXT,
  created_at TEXT DEFAULT (datetime('now')),
  synced_at TEXT,
  -- #408 atomic claim / lease (NULL = unowned; expired lease is reclaimable)
  lease_owner TEXT,
  lease_token TEXT,
  lease_expires_at TEXT,
  -- #409 transactional outbox idempotency key (NULL for legacy failed-retry enqueues)
  delivery_key TEXT
);

CREATE INDEX IF NOT EXISTS idx_sync_queue_status_retry ON sync_queue(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_sync_queue_lease_exp ON sync_queue(lease_expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sync_queue_delivery_key
  ON sync_queue(delivery_key) WHERE delivery_key IS NOT NULL;

-- Pro feature: Custom injection patterns
CREATE TABLE IF NOT EXISTS custom_patterns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'custom',
  severity TEXT NOT NULL DEFAULT 'medium' CHECK(severity IN ('critical', 'high', 'medium', 'low')),
  regex TEXT NOT NULL,
  description TEXT DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_custom_patterns_enabled ON custom_patterns(enabled);

-- Pro feature: Custom Iron Dome policies
CREATE TABLE IF NOT EXISTS iron_dome_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT DEFAULT '',
  config TEXT NOT NULL DEFAULT '{}',
  is_active INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- At most one active policy at any time
CREATE UNIQUE INDEX IF NOT EXISTS idx_dome_policies_active ON iron_dome_policies(is_active) WHERE is_active = 1;

-- Pro feature: Custom firewall rules
CREATE TABLE IF NOT EXISTS firewall_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 100,
  condition_type TEXT NOT NULL,
  condition_value TEXT NOT NULL,
  action TEXT NOT NULL CHECK(action IN ('block', 'allow', 'quarantine')),
  enabled INTEGER NOT NULL DEFAULT 1,
  built_in INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_firewall_rules_priority ON firewall_rules(priority);
CREATE INDEX IF NOT EXISTS idx_firewall_rules_enabled ON firewall_rules(enabled);
CREATE INDEX IF NOT EXISTS idx_firewall_rules_built_in ON firewall_rules(built_in);

-- Rate limits (cross-process, persisted)
CREATE TABLE IF NOT EXISTS rate_limits (
  source_key TEXT PRIMARY KEY,
  write_count INTEGER NOT NULL DEFAULT 1,
  window_start_ms INTEGER NOT NULL
);

-- Control state (single row, cross-process kill-switch / pause)
CREATE TABLE IF NOT EXISTS control_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  mode TEXT NOT NULL DEFAULT 'active' CHECK (mode IN ('active','paused','kill_switch')),
  meta_json TEXT,
  updated_at TEXT NOT NULL
);

-- Phase 14: MCP tool-description hashes (drift / rug-pull detection).
-- `shieldcortex mcp scan` stores a sha256 of each MCP server's advertised tool
-- definition; a CHANGED hash on a re-scan flags a silently-altered (rug-pulled)
-- tool description.
CREATE TABLE IF NOT EXISTS mcp_tool_hashes (
  server_name TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  first_seen TEXT,
  last_seen TEXT,
  last_changed TEXT,
  PRIMARY KEY (server_name, tool_name)
);

-- #925: structured findings of the automatic MCP tool check (full, untruncated).
-- `pending` rows hold an alert that could not be delivered; the audit row in
-- defence_audit keeps only a truncated reason, so this table is the record.
CREATE TABLE IF NOT EXISTS mcp_tool_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  audit_id INTEGER,
  server_name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('changed', 'suspicious', 'error', 'pending')),
  alert_kind TEXT,
  source TEXT,
  severity TEXT,
  finding_json TEXT,
  detail TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_tool_findings_server ON mcp_tool_findings(server_name, kind, created_at);
