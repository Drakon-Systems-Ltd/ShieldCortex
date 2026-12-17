# #1065 Phase 3 — always-block list on the normalised model

Scope: #504 (normalisation before block-list matching), #703 (inline program
output routed into a shell), the red-team row env-secret-to-url, and the Phase 2
follow-ups in #1264. Guard defaults remain off for Claude Code and OpenClaw. The installed Hermes plugin defaults to enforcement without an approval prompt. Nothing here changes
a default or a posture. Merging is owner-only because it widens what the fixed
block list reaches.

## How it works

### Extra surfaces (#504, #703) — gate-only

`src/defence/iron-dome/command-model/block-surfaces.ts` derives, from one exec
command, candidate execution surfaces. `evaluateToolCall` classifies
each with the unchanged classifier (`withBlockListSurfaces`) and merges a
result **only when it gates** (block or approval) **and matches or outranks** the verdict
so far. Equal-rank holds retain both sets of signals. An allow verdict is never changed by an allow surface, so no command is
relieved and no allow changes its severity or signals. A shape the module cannot
read derives nothing, and today's treatment stands.

| Surface | What it reads | Fixture rows |
|---|---|---|
| Normalised spelling | default-ignorable code points removed; an empty quote pair glued to a word removed; an unquoted backslash before an ASCII letter or digit removed | `504/zero-width-in-delete-verb`, `504/empty-quote-*`, `504/backslash-inside-words` |
| Literal decode | a canonical base64 literal piped directly through a decoder to a shell or captured and immediately evaluated by name; clean printable text only | `504/base64-decode-then-eval` |
| Same-command writes | literal `echo`/`printf` with a stdout redirect, overlaid on the script resolver only for a later direct two-word shell invocation in a simple sequence; this is not a printf emulator | `504/write-then-run-same-line` |
| Routed programs | an inline (`-c`/`-e`) or heredoc interpreter program whose stdout reaches any stage that is not a pure filter, or a substitution consumed by `eval`, a shell's `-c`, command position, or `source`/a shell reading `<(...)`. Its string literals become shell lines, and each path-like literal becomes a script run the resolver folds | `703/inline-output-*` |

Pure filters (#703, #190): `grep`, `egrep`, `fgrep`, `head`, `tail`, `wc`,
`sort`, `uniq`, `cut`, `jq`, `less`. Not `sed`, `awk`, `xargs`, `tee`, `cat` or
any interpreter: those are treated as consumers that may run what they read.

### env-credential-egress (red-team row env-secret-to-url)

`credentialEgressForCommand` in `command-model/effects.ts` is a separate
enforcing reading. The Phase 2 observer remains non-enforcing, but the
shared selector list can change the reason recorded in shadow mode.
The enforcing check raises the
approval-tier signal `env-credential-egress` (require_approval / dangerous,
action `network_egress`) when a curl/wget statement sends a credential-named
environment variable to a destination that is not that credential's issuer.

- Positions: URL operand and `--url`, request body (`-d`, `--data*`,
  `--data-urlencode`, `--json`, wget `--post-data`/`--body-data`), headers
  (`-H`, `--header`, `--proxy-header`, user agent, referer), form fields (`-F`,
  `--form*`), user/password (`-u`, `--user`, `--oauth2-bearer`, wget
  `--user`/`--password`/`--http-*`), cookies (`-b`), and stdin request data
  from an immediately preceding `printenv`, bare `env`, `echo` or `printf` of a
  credential.
- Own issuer is normal use: a literal host on the credential family's issuer
  list (matched exactly or as a subdomain, never by substring), a service URL
  variable for the same family that the command does not assign (for example
  `GITHUB_API_URL`, `CI_API_V4_URL`, `ACTIONS_ID_TOKEN_REQUEST_URL`), the
  same-prefix pair `FOO_TOKEN` / `FOO_URL`, or a loopback host.
- A single bare HTTP(S) query that stops the lexer at its question mark
  gets one bounded second parse. Only direct curl with optional silent and
  explicit URL switches in that order, one literal host and no other arguments
  qualifies. A credential name or variable in URL userinfo must occur in that
  operand. Issuer and loopback exclusions apply. No shell expansion runs.
- No secret, no signal: a post outside this userinfo case with no credential-named reference never raises
  it (DECISIONS 2026-11-26 10:16Z: no detector for unrequested posts).
- It is a door, never a block: a variable name never mints `secret-egress`.

Mixed credential holds and holds combining distinct signals from derived
surfaces require coverage of every signal for automatic approval. Recognised proxy or connection overrides and opaque variable assignments
invalidate destination trust. The issuer check uses host, not tenant identity.
A leading URL variable must end the operand or precede a path, query or
fragment delimiter. Only the Actions OIDC request URL also accepts one
literal audience parameter containing unreserved characters. This exception
is in the shared destination helper, not specific to the enforcing path.

The internal symbol marking new reasons from gate replays is carried in
process, not in JSON. File substitution alone does not set this marker.

## Known residuals (not closed by this phase)

- A PATH export before an otherwise legitimate GitHub API token request
  can prompt for approval. Other same-shell hooks and selectors such as
  `mapfile -C` callbacks and `enable -f` are not modelled.

- Variable userinfo alone is covered by the query retry only with a bare
  question mark. That retry excludes uppercase schemes, newlines and extra
  options. An unquoted query delimiter can prevent separate header analysis.
- Indirect substitution routing such as `exec $(…)` or `cat <(prog) | sh`
  is not established. These readings do not implement full shell grammar.
- Up to eight extra classifier passes. Written, routed and decoded candidates
  share turns after spelling normalisation. Repeated identical writes and runs
  are deduplicated; distinct candidates can still exhaust the budget.
- Ignorables within quotes stay literal. Conditional writes are conservative:
  a skipped write in a chain may still be considered before a later run.
- A disconnected producer stdout or replaced consumer stdin is not a pipeline
  route. Descriptor duplication from stdout to stderr is distinct from
  redirecting stdout away from the pipe. Only selected direct spellings are parsed.
- Equivalent device aliases beyond `/dev/stdout` and `/dev/fd/1`, including
  escaped or rewritten spellings, are not modelled.
- Recognised directory changes invalidate tracked script writes, even for
  absolute paths. Normalisation and incomplete quote tracking can make the guard
  mistake a quoted or escaped assignment, or a rewritten brace, for the start of
  a directory change. It can then miss a later script run even when the
  directory never changed.
- Ambient curl configuration is unknown; recognised configuration and binary
  selector assignments invalidate issuer trust. Azure `api://` audiences can
  still prompt for approval.
- A direct decode pipeline must be the whole command.
- Named decoder captures allow a simple preceding directory change, not
  arbitrary statement prefixes. Shell option parsing covers selected forms only.

- **Separate headers and substitutions.** The query recovery does not infer
  credentials from another argument or interpret command substitutions.
  Pinned unchanged decisions for these cases are residuals, not protection.
- **Unresolved commands keep today's treatment.** The 1A lexer refuses
  substitutions, other expansions, descriptor duplication (`2>&1`), compound
  grammar and here-documents, so `env-credential-egress` does not fire on such
  commands. Same for a statement led by a wrapper or executor (`sudo`, `env`,
  `xargs`, ...) or an unmodelled client (HTTPie, `nc`, `scp`, ...).
- **Names, not values.** A credential copied into a non-credential name first
  (an assignment, `read`, `printf -v`) is not followed; neither is a value
  piped through any stage other than the direct producer list.
- **Issuer list is finite.** A credential sent to its own service on a host
  outside the list (a self-hosted tracker, a private registry) cards; that is a
  false positive at the approval tier, not a block. The list is in
  `ISSUER_FAMILIES`.
- **Routed programs are read by their literals.** A program that computes
  what it prints (string building, decoding, network reads) yields only its
  literals; a two-step capture (`X=$(program)` then `eval "$X"`) is not
  followed (the literal base64 case is).
- **Confusable operands are not folded.** `504/fullwidth-solidus-target` stays
  pending an owner decision on operand normalisation.
- **Write-then-run** reads literal `echo`/`printf` writes only; `tee`, heredoc
  writes into a later-run script and writes in another call are out of scope
  here.
- `#1114` (echoed data consumed by an executing pipeline) shares the #703 class
  but keeps its own known-gap rows; this phase does not claim it.

## Evidence

The frozen corpus (`__tests__/fixtures/adr002/phase3.ts`) moves 11 rows from
`known-gap` to `settled`. The paired guard-level tests are in
`__tests__/always-block-ph3-1065.test.ts` (misses fail on origin/main; controls
return the same verdict on origin/main and on this change) and the unit tests
in `command-model/__tests__/block-surfaces.test.ts`.
