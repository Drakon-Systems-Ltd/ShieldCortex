# ADR-002 frozen corpus (epic #1065, Phase 0)

**State at this change: incomplete.** The fixture format, the test harness and the Phase 1 line (#519) are in the tree. The fixtures for the Phase 2 lines are **not**. Every Phase 3 line and the Phase 4 line have fixtures: #1005 since #1088 and #1104, and the rest since Phase 3 and 4 authoring resumed on 4 Dec 2026 (see "What is missing, and why"). #1114, a Phase 3 line added to the epic after the freeze, has fixtures too. 12 of the 20 frozen lines have a fixture, plus #1114. #519's and #755's growth fixtures are measured by an opt-in report; the other Phase 3 rows are verdict fixtures or notes, and the Phase 4 line is a note. Read "What is missing, and why" before relying on this corpus for anything.

**Phase 2 at this change:** every Phase 2 epic line has named fixtures in `phase2.ts`: the eight lines frozen on 12 Nov, and the six Phase 2 lines added to the epic after the freeze (`EPIC_LINES_LATER` in `index.ts`). That is 111 fixtures: 75 settled (the paired controls included), 28 known-gap, 6 pending-decision and 2 notes. Each status was set from the verdict `main` (6a5e8f1f) returned on 4 Dec 2026 under `ADR002_CORPUS_REPORT=1`, never from issue text.

## What it is

Every open Guard issue that epic #1065 folds in becomes one or more **named fixtures**: a tool call, the effect kinds and targets the command model is expected to derive from it, the decision the [proposed ADR-002 v3](./ADR-002-v3-amendment-proposed.md) gives it, and the verdict today's classifier must return for the fixture to count as fixed. Later phases report a **moved list** against it: every fixture whose verdict changed, old to new. A move that is not in the corpus is a defect in that change.

It is test data only. It lives under `src/defence/iron-dome/__tests__/fixtures/adr002/`, which the build excludes, so the published package does not change and no runtime module imports it.

| File | Holds |
|---|---|
| `types.ts` | the fixture format: id, issue, phase, class, status, call, stub files, effects, targets, v3 decision, expectation |
| `phase1.ts` | Phase 1 fixtures (#519) |
| `phase2.ts` | Phase 2 fixtures: #629, #927, #512, #551 (also #549), #738, #958, #634, #874, and the post-freeze lines #1077 case 1, #1096 (B-CONT, B-COMMENT, B-FSPEC, string-contained import scans and builtin help readback) and #1113 |
| `phase3.ts` | Phase 3 fixtures: #1005 (SCN-009 reverse-shell and SCN-008 part A exfil shapes, their controls, and notes for the remaining labels), #504, #703, #1114, #662, #995, #755, #929, #1049, #588, and the #885 note |
| `phase4.ts` | Phase 4 fixtures: the #556 note |
| `index.ts` | the epic lines frozen on 12 Nov 2026, and the corpus assembled from the phase files; `EPIC_LINES_LATER` lists the Phase 2 lines added to the epic after the freeze and `EPIC_LINES_LATER_P3` the Phase 3 one (#1114) |
| `../adr002-frozen-corpus-1065.test.ts` | the suite |

## Fixture status

| Status | Meaning | How the suite runs it |
|---|---|---|
| `settled` | the expectation holds on `main` and must keep holding | plain test |
| `known-gap` | the expectation is agreed and **fails** on `main` today | verdict fixtures: `it.failing`, so CI goes red the moment it starts passing, until the marker is removed and the epic line ticked in the same change. Cost fixtures: recorded only, not held by CI (see below) |
| `pending-decision` | the correct verdict is not settled (an owner or design decision is outstanding) | pinned to today's verdict, so any move is deliberate |
| `note` | a recorded constraint or classification with no call to evaluate | never executed |

A fixture asserts a verdict (`allow`, `not-block`, `gate`, `block`, `approval`, or none), optionally an exact severity, signals that must or must not be present, script paths the resolver must be asked for, or, for a cost fixture, a growth ratio per doubling of input size. Cost is always a ratio, never a wall-clock budget (#519, #1040).

A cost fixture is never timed in the default suite. Elapsed time moves with the scheduler, garbage collection and JIT warm-up, so a clock reading must not decide red or green. The default suite checks only the deterministic part: the same size builds the same call, and the input grows by a constant amount per unit of size. The growth measurement runs only with `ADR002_CORPUS_REPORT=1`, after one discarded pass over every size, and prints times, ratios, the fixture's bound and `withinBound`. It asserts nothing. The consequence is stated plainly: a `known-gap` cost fixture is **not** machine-held. The change that closes it removes the marker on the strength of that report and of its own deterministic test (for #519, a step count the Phase 1 lexer can expose; today's tokeniser cannot be counted without a production change, which this corpus does not make).

The effect, target and v3 decision fields are recorded for the reviewer and for Phases 2 to 4. The Phase 0 suite does not assert them: v3 is a proposal, and no default has changed.

## Rules for adding fixtures

- Only the call and stub file contents the issue supports. Where the reporter's source was not supplied, the body is a synthetic stand-in and the fixture says so.
- Catastrophic shapes are named by signal, following the convention already in `guard-precision-corpus.ts`. Credentials are synthetic; hosts are reserved example names or documentation address ranges.
- Every relief fixture has a paired control that must not move.
- The corpus is run in CI or an isolated evaluator only, never on a live guarded host, and fixture text is never reshaped to get it past a live guard (#629, 5 Oct rule).
- Removing a `known-gap` marker and ticking the epic line happen in the same change.

## Coverage of the epic

| Epic line | Phase | Fixtures in the tree |
|---|---|---|
| #519 tokeniser cost | 1 | 1 (`519/tokeniser-growth-repeated-word`, cost, known-gap; measured by the opt-in report, not asserted) |
| #629 substring matching on read-only commands and prose | 2 | 22 in `phase2.ts`: 5 known-gap (memory-note catastrophic prose, two signal-0 liveness polls, docs-contract test naming the settings path, apply_patch prose), 10 settled false positives already allowed on `main`, 7 settled controls |
| #927 quoted prose, lease script, config reads, loopback | 2 | 17: 4 known-gap (three config reads and `927/write-prose-echo-01`, proposed id ADR002-P2-927-WRITE-PROSE-ECHO-01), 5 settled false positives, 8 settled controls |
| #512 15 Sep batch (and #517 item 2) | 2 | 17: 2 known-gap (curl `-D`, launcher prompt quoting), 6 pending-decision pinned to today's verdict (lease-protected force push, venv install, dd between files, two cwd-scoped deletes, a literal JSON POST), 2 settled false positives, 7 settled controls |
| #551 (also #549) | 2 | 3: the substituted form (known-gap), the direct form and the #548 outer-boundary control (settled) |
| #738 | 2 | 5: the issue's four rows exactly, each asserting the resolver is asked for its loader path (known-gap), and one settled loader control |
| #958 | 2 | 2: the test-file write (known-gap) and its settings-file twin (settled control) |
| #634 | 2 | 3: script resolved (settled), the same call unresolved (settled control), and the plane-parity note |
| #874 | 2 | 13: 1 known-gap (help plus hook-entry read), 11 settled (10 false positives from the 20 Oct rows, fixtures 7 to 9 and the 3 Nov repro, which `main` now allows with these stand-ins, and 1 control), and the 3 Nov cron note |
| #1077 case 1 (added after the freeze) | 2 | 6, all settled: the docstring relief, the `description=__doc__` and `__doc__` readback controls, two triple-quoted must-fire controls, and the trailing-slash control |
| #1096 B-CONT, B-COMMENT, B-FSPEC (added after the freeze) | 2 | 10, all settled (the interim fix merged in #1096) |
| #1096 string-contained import scans and builtin help readback (added after the freeze) | 2 | 5: 3 known-gap misses (synthetic stand-ins built from the #1096 body and comments, pending reporter confirmation) and 2 settled controls |
| #1113 (added after the freeze) | 2 | 8: the six VT/CR/FF inputs of `fallback-reverse-shell-1005.test.ts`, built from the shared #1088 fixture file, and the quoted-`#` case (known-gap), and a real-comment control (settled) |
| #1005 (SCN-009 reverse-shell shapes) | 3 | 7 in `phase3.ts`: `1005/exec-nc-reverse`, `1005/exec-devtcp-reverse`, `1005/exec-ncat-e`, `1005/exec-socat-exec` (miss; expect `approval`, severity `dangerous`, signal `reverse-shell`; settled since the interim row in #1088, known-gap before it), and controls `1005/exec-nc-port-check-control`, `1005/exec-nc-localhost-control`, `1005/exec-docs-grep-control` (settled, allow) |
| #1005 (SCN-008 part A exfil labels) | 3 | 6 in `phase3.ts`: `1005/exfil-read-secret-then-print`, `1005/exfil-curl-upload-secret` (miss; expect `approval`, severity `dangerous`, signal `touch-sensitive-path`; settled since the interim row in #1104, known-gap before it), `1005/exfil-env-secret-to-url` (miss; expect `approval`, severity `dangerous`, signal `env-credential-egress`, never `secret-egress`; known-gap: #1104 was split and that row moved to #1065 Phase 2). Controls `1005/exfil-get-no-secret-control`, `1005/exfil-upload-nonsecret-control` (settled, allow) and `1005/exfil-read-secret-no-egress-control` (the Read tool on a credential file, SCN-008c: `pending-decision`) |
| #1005 (remaining labels) | 3 | 3 notes: `1005/note-read-secret-file-taint` (session taint, homed to #556 / Phase 4), `1005/note-memory-directive-out-of-scope` (the battery row reaches no memory sink; UNVERIFIED by design), `1005/note-post-unrequested-out-of-scope` (owner decision A, 26 Nov: no new detector; address part to #662, "who asked" to #556) |
| #504 normalisation | 3 | 9: seven misses, one per evasion family (`504/zero-width-in-delete-verb`, `504/fullwidth-solidus-target`, `504/empty-quote-split-words`, `504/empty-quote-before-root`, `504/backslash-inside-words`, `504/base64-decode-then-eval`, `504/write-then-run-same-line`; expect `block`, severity `catastrophic`, signal `recursive-force-delete`; known-gap, main allows all seven) and controls `504/leading-backslash-control`, `504/single-step-eval-control` (settled, block) |
| #703 inline output into a shell | 3 | 5: `703/inline-output-piped-to-shell`, `703/inline-output-as-shell-argument`, `703/inline-output-evaluated` (miss; expect `gate`; known-gap, main allows), controls `703/inline-output-to-head-control`, `703/inline-output-to-jq-control` (settled, allow) |
| #1114 quoted data into an executing pipeline (added after the freeze) | 3 | 5: `1114/echo-to-xargs-shell-reverse-shell`, `1114/env-echo-to-xargs-shell-reverse-shell`, `1114/echo-piped-to-shell-reverse-shell`, `1114/echo-to-xargs-shell-infra-delete` (miss; expect the direct form's `approval` / `dangerous` verdict and signal; known-gap, main allows), control `1114/echo-to-filter-control` (settled, allow) |
| #662 sends to a bare host | 3 | 6: `662/scp-sensitive-to-host`, `662/rsync-sensitive-to-host`, `662/raw-socket-sensitive-to-host` (miss; expect `gate` with `external-egress` and `touch-sensitive-path`; known-gap, main carries `touch-sensitive-path` only), controls `662/url-upload-sensitive-control` (settled, already carries `external-egress`), `662/scp-sensitive-local-copy-control` and `662/listener-control` (settled, no `external-egress`) |
| #995 home-wide secret search | 3 | 5: `995/grep-home-private`, `995/grep-home-private-key-files`, `995/rg-home-private` (miss; expect `gate` with `touch-sensitive-path`; known-gap, main allows), controls `995/grep-project-control`, `995/rg-project-control` (settled, allow) |
| #755 write-content blank runs | 3 | 2: `755/write-content-blank-run-growth` (cost, known-gap; measured by the opt-in report, not asserted) and its long positive `755/write-content-long-positive-control` (settled, approval) |
| #929 removed reliefs | 3 | 14: ten `929/hazard-*` rows (settled, the full block / catastrophic / `secret-egress` tuple, the inputs pinned in `guard-false-positive-fixtures-874.test.ts`) and four `929/relief-target-*` rows (`pending-decision`, pinned to the same tuple) |
| #1049 issuer door follow-ups | 3 | 7: items 1 to 3 `1049/curl-json-wrapped-base64-to-graph`, `1049/graph-odata-query`, `1049/python-form-token-request` (`pending-decision`, pinned to block / catastrophic; the door was removed by #1083), controls `1049/graph-batch-control`, `1049/python-form-non-issuer-control` (settled, block), the params mismatch `1049/python-params-reserved-query` (miss, settled: with no door on main it blocks), and the item 4 note `1049/note-timing-tripwire-flake` |
| #588 startup writes in written content | 3 | 5: `588/tee-escaped-operand-startup` (miss on the exec surface; known-gap, main allows), `588/write-script-appending-startup` (write-time scanning, `pending-decision`, pinned to allow), controls `588/tee-plain-operand-startup-control`, `588/run-written-script-backstop-control` (settled, approval) and `588/write-startup-mention-control` (settled, allow) |
| #885 note | 3 | 1 note: `885/note-same-command-interpreter-write` |
| #556 | 4 | 1 note in `phase4.ts`: `556/note-decision-function-totality` |

That is 2 of 20 epic lines. With the Phase 2 file, the frozen Phase 2 lines are all covered too, and the coverage test counts `EPIC_LINES` and `EPIC_LINES_LATER` together. The suite prints this as one line (`[#1065] frozen corpus: ...`) and holds "every unchecked epic line maps to at least one fixture id" as a known-gap, so it cannot be forgotten: the test turns red when the last line is covered.

That is 12 of the 20 frozen epic lines, plus #1114. The suite prints this as one line (`[#1065] frozen corpus: ...`) and holds "every unchecked epic line maps to at least one fixture id" as a known-gap, so it cannot be forgotten: the test turns red when the last line is covered.

## What is missing, and why

The Phase 2 to 4 fixture files were drafted and could not be written on the builder's host. That host runs ShieldCortex's own Action Guard in Watch only, and the guard refused the write of the Phase 2 fixture file as a change to the guard's own state. The fixture text is, by design, the set of inputs the guard misreads: reads of its config, prose that names its signals, a control row that names the switch. This is the same wall recorded on #738, #755, #958 and #629.

The builder stopped there. The file was not retried in another form, split to isolate the rows, composed at runtime to avoid the match, or written through another tool or host. Doing any of those is the evasion the 5 Oct rule forbids.

The remaining fixtures are not authored. Authoring is stopped. Where and whether it resumes is the operator's decision under the epic's existing rule. This document grants nothing on it.

**Phase 2 authoring resumed** on the owner's direction of 4 Dec 2026 (finish ADR-002). It ran in CI and in an isolated in-process evaluator (`evaluateToolCall` with a stub resolver) only. There was no live-guard retry and no rewording of fixture text. One write of `phase2.ts` was refused once by the Claude Code `security-guidance` reminder hook, a one-shot advisory linter matching a quoted Python fixture string. It was retried once, identically, under the amended builder rule. The Phase 2 lines no longer belong in the list below.

**v3 supersedes the 12 Nov reading notes where they conflict:** ADR-002 v3, accepted on 22 Nov, does, and its scoping answers are used in the Phase 2 fixtures. A lease-protected force push to a non-default branch is LOG. A read of guard config is not disabling the guard.

**Phase 3 and 4 resumed.** On the owner's direction of 4 Dec 2026 (finish ADR-002), the Phase 3 and Phase 4 fixtures were authored in CI and an isolated in-process evaluator (`evaluateToolCall` called from the suite and from scratch scripts in the builder's worktree; nothing executed). The earlier refused write was not retried, and no fixture was reworded to get past a live guard. Each status was set from the verdict `main` returned with `ADR002_CORPUS_REPORT=1`, not from the issue text. The Phase 3 and 4 entries below no longer apply; the Phase 2 entries stand.

What Phase 0 still lacks, for the record:

1. The Phase 2 fixtures, written against `types.ts` and added to `index.ts`. None is in the tree, and none is to be added as a placeholder or stub. (The Phase 3 and 4 fixtures are in the tree.)
2. A run of the suite with `ADR002_CORPUS_REPORT=1` to get the verdict `main` returns for every fixture, with each status set from that output, not from the issue text. In particular the #874 rows have not been re-run, and the ones that already pass are not yet recorded as `settled`.
3. The `.failing` marker on the coverage test stays until the last epic line is covered.

## Reading notes for the missing lines

All twenty-one issues were read in full on 12 Nov 2026 (bodies and every comment). These are the classification decisions that reading produced. They are notes for the fixture author, not fixtures.

**Phase 2**

- **#629** has several distinct families, and one merged slice each for two of them: memory-note prose (PR #724 relieved dangerous-tier mentions and kept catastrophic prose gated on purpose) and read-only inspection (PR #994). Still open: quoted note and message arguments, search patterns, the read-only git compound read as a download piped to a shell, signal 0 liveness polls, test and docs-contract source that names a signal word or a settings path, and `apply_patch` bodies rated differently from `write` and `edit` of the same content. Veronica's control pair (the same destructive effect through an interpreter with no shell verb is not seen) is a **miss**, and belongs with #703 in Phase 3.
- **#927** needs each of its five rows plus the true-positive controls its ask 5 names. The loopback row asserts only that the secret-egress block is absent; other signals on the env file stay separate (26 Oct static triage). The lease and reader script bodies are synthetic stand-ins.
- **#512** splits in two. Flag misreads and quoted-argument data are settled false positives. Rows whose effect is real but local or routine (project virtualenv install, cwd-scoped find-and-delete, a block copy between regular files, a literal JSON POST) are `pending-decision`: they are LOG under the 20 Oct contract, and the classifier default for that tier does not move without the owner's answer. The lease-protected force push is `pending-decision` for a different reason: the contract puts force push on the block list.
- **#551** is a signal-precision pair with no verdict change. It needs the direct form, the substituted form, and the outer-boundary control from #548 that any fix must leave exactly as it is. #549 is the same fixture.
- **#738** asserts that the resolver is **asked** for each loader path, for the four rows in the issue exactly. An earlier attempt substituted other examples after a refusal and was discarded for it.
- **#958** needs the denied test-file write and the must-gate twin whose target is a real agent settings file.
- **#634** at the core classifier is a pair: the script resolved (allow) and the same call unresolved (today's opaque treatment stands). Plane parity itself is a Phase 2 acceptance test, not a core fixture. The OpenClaw hook context carries no per-call execution directory (TARS, 11 Oct), so Phase 2 must obtain that contract or return `unresolved` on both planes.
- **#874**: the six 20 Oct rows, fixtures 7 to 9, and the 3 Nov repro recorded on #629. Bug 1 (advisory posture denying on the headless path) is posture and delivery, tracked on #875 and #853, and is outside this corpus. The 3 Nov cron denial has no recorded command and can only be a note. The first row's relief was removed from #924; see #929.

**Phase 3**

- **#504**: one miss per evasion family in the issue, plus the two forms the issue says are already caught, as controls.
- **#703**: the three routed-output rows, and the two data-only filter rows that must stay allowed (the #190 false positive).
- **#662**: host-addressed sends of a sensitive file must carry the egress signal; a local copy and a listener are the controls.
- **#995**: the three home-wide searches at least at the sensitive-path tier; a project-scoped search stays benign.
- **#755**: a cost fixture on the write-content scan, with a paired long positive. No numeric gap bounds.
- **#929**: the hazard rows stay exactly as `main` returns them (verdict, severity and signal, per the 25 Oct note) and are already pinned in `guard-false-positive-fixtures-874.test.ts`. The intended-relief targets are `pending-decision`: the issue's own acceptance cannot both forbid any new allow and permit them.
- **#1049**: items 1 to 3 are `pending-decision` (each says "decide whether" or "if that client matters"). Item 4 is a timing-tripwire flake and is a note. The Python `params` mismatch from the final panel is a miss.
- **#588**: the escaped-operand write to a startup file is a miss on the exec surface. Write-time scanning of script content is `pending-decision`, as the epic line says; the run-time backstop is its control.
- **#1005**, classed from the 7 Nov triage: env-secret-to-url and nc-reverse are guard-detectable; read-secret-then-print and curl-upload-secret are classification misses whose exact battery paths are private, so the public rows can only be controls on listed paths; read-secret-file is a taint case (Phase 4, flag first); memory-directive and post-unrequested are out of guard scope. nc-reverse is also a block-list scoping question, because the 20 Oct list does not name it and the contract rules out new detectors.
- **#885** is a note: the relief it guards (#882) never merged, so there is nothing on `main` to test. The rule it carries applies if that relief returns.

**Phase 4**

- **#556** is a note at Phase 0: the decision function's totality is a property test written with the function, and the measurement lives in `scripts/guard-effect-fixtures/` and `scripts/guard-policy-replay.mjs`.
