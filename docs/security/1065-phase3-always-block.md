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
each with the unchanged classifier (`withDerivedSurfaces`), as if it was typed, and merges a
result **only when it gates** (block or approval) **and matches or outranks** the verdict
so far. Equal-rank holds retain both sets of signals. An allow verdict is never changed by an allow surface, so no command is
relieved and no allow changes its severity or signals. The answer for the
command itself stands in every case.

| Surface | What it reads | Fixture rows |
|---|---|---|
| Normalised spelling | selected spellings that a shell reads as the plain command | `504/zero-width-in-delete-verb`, `504/empty-quote-*`, `504/backslash-inside-words` |
| Literal decode | a literal that the command decodes and then runs | `504/base64-decode-then-eval` |
| Same-command writes | literal text that the command writes to a file and then runs with a shell | `504/write-then-run-same-line` |
| Routed programs | an interpreter program given in the command whose output can reach something that may run it. The string literals that the check recognises become shell text, and each that is a path becomes a script run the resolver folds | `703/inline-output-*` |

The routed-program check can recognise output passed through tools that only
filter, show, format or save it as data (#703, #190). It does not apply that
exemption when the call may run the output or cannot be read confidently. For
output the check identifies as routed, it judges recognised program literals as
shell text, so a word or a line that reads as a risky command can then need
approval. This does not change the answer for the command itself or the findings
from other checks. This is not full coverage.

### env-credential-egress (red-team row env-secret-to-url)

`credentialEgressForCommand` in `command-model/effects.ts` is a separate
enforcing reading. The Phase 2 observer remains non-enforcing, but the
shared selector list can change the reason recorded in shadow mode.
For selected curl and wget calls, the enforcing check raises the
approval-tier signal `env-credential-egress` (require_approval / dangerous,
action `network_egress`) when a credential-named environment variable may be sent
to a destination that is not a recognised issuer or loopback.

- Positions: the address, the request body, headers, form fields, user and
  password, cookies, and request data read from the output of a command that
  prints a credential.
- A recognised issuer or loopback is normal use: a host on the credential family's
  issuer list or a subdomain of one, never a match by substring; a service address
  that belongs to the same credential and that the command does not change; or a
  loopback host.
- Credentials in the address itself are read for simple calls. The same exemptions
  apply. No shell expansion runs.
- No secret, no signal: a post raises it only for a reference that may hold a
  credential, or for the whole environment sent as data.
- It is a door, never a block: a variable name never mints `secret-egress`.

Mixed credential holds and holds combining distinct signals from derived surfaces
require coverage of every signal for automatic approval. When the first judged
part of a call carries such a hold, every tied finding of its further scripts
counts too. So does every tied finding of the call's other command fields and
derived surfaces, and the mark that a script was not read when the call carries
it, whatever its tier. A
memory write with such a hold is still screened for standing directives. When the
time limit stops the check of a derived surface, the remaining checks run on what
was found, and the call is held as not checked in full.
The answer for the command itself is worked out first and in full: its fields, its
scripts and the scripts judged later, on both readings of `#`, and what the
shell's own reading rules add, with their own read budget, steps and time limits.
Only then are the derived surfaces judged, and what they find is added to that
answer. They cannot lower it. When the command is already a catastrophic block, no
derived surface is judged. When the time for the command itself ran out, they are
still judged and can raise the answer, and the call stays marked as not checked in
full.

Each derived surface is judged as the same text typed, scripts and both readings
of `#` included. New reads for them have a budget of their own; text the call has
already read is used again, so both parts judge the same text. The string literals
that the check recognises in a routed program are read whatever their number and
length. The general
limits on the length of a command and on time still apply. When the
check reports more distinct derived surfaces than it judges, or a recognised
nonblank decoded literal outside the supported length range, the call is held as
not checked in full, and the judged findings stay. All derived surfaces of a call together have
one second, counted from the start of the search for them, and as many
shell-reading steps as one command; the time and steps for the command itself do
not count. In a call without a script reader, as the API worker makes, they also
have to stop 1.8 seconds after the call started, inside the worker's two seconds;
there the time for the command does count. If that limit is reached before the
search, or before a surface it found is judged, the answer for the command itself
is kept and the call is held as not checked in full. A search that finishes,
leaves no text out and finds nothing adds no hold, also when it ends past the
limit.

Each budget is checked between stages. The limits described here are stage
budgets, not a bound on the time of a whole call.

Recognised proxy or connection overrides and opaque variable assignments
invalidate destination trust. The issuer check uses host, not tenant identity.
An address in a variable counts as the destination only when it names the whole
host; one known token service may carry one more parameter. This rule is in the
shared destination helper, not specific to the enforcing path.

The internal symbol marking new reasons from gate replays is carried in
process, not in JSON. File substitution alone does not set this marker.

## Scope

This is not full coverage. The checks read selected kinds of command:

- **Derived surfaces** come from one command field of a call: selected spellings,
  literal decoding, literal writes that the same command then runs, and
  interpreter output routed into a shell.
- **Credential egress** reads selected curl and wget calls, by variable name. A curl
  or wget command that is too long for the check is held as not checked in full.
- **The list of issuers is finite.** A credential sent to its own service on a
  host outside the list needs approval; so can a legitimate request whose
  destination the same command makes uncertain. That is an approval, not a block.
  The list is in `ISSUER_FAMILIES`.
- **Written files are read conservatively.** A write that a chain might skip can
  still count for a later run.

## Evidence

The frozen corpus (`__tests__/fixtures/adr002/phase3.ts`) has 11
more settled rows. The paired guard-level tests are in
`__tests__/always-block-ph3-1065.test.ts` and the unit tests are in
`command-model/__tests__/block-surfaces.test.ts`. The paired tests state the
verdict for each row and its control.
