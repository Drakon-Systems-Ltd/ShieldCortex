# #1065 Phase 3 — always-block list on the normalised model

Scope: #504 (normalisation before block-list matching), #703 (inline program
output routed into a shell), the red-team row env-secret-to-url, and the Phase 2
follow-ups. Guard defaults remain off for Claude Code and OpenClaw. The installed Hermes plugin defaults to enforcement without an approval prompt. Nothing here changes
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
| Normalised spelling | the command without an empty quote pair directly beside an unquoted character of a word (one in front of `#` stays) and without unquoted backslashes in front of a letter or digit, which the shell takes away. The shell keeps a zero-width character; the guard reads the word also without it | `504/zero-width-in-delete-verb`, `504/empty-quote-*`, `504/backslash-inside-words` |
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

These checks also read the command without its redirections, even one that takes
the output away. A redirection that sends the literal text of an `echo` or `printf`
to a literal file name counts as a write to that file.

### env-credential-egress (red-team row env-secret-to-url)

`credentialEgressForCommand` in `command-model/effects.ts` is a separate
enforcing reading.
For selected curl and wget calls, the enforcing check raises the
approval-tier signal `env-credential-egress` (require_approval / dangerous,
action `network_egress`) when a credential-named environment variable may be sent
to a destination that is neither the credential's own service nor on a private
network.

- Positions: the address, the request body, headers, form fields, user and
  password, cookies, and request data read from the output of a command that
  prints a credential, or from any here-document or `<<<` of the call.
- A redirection does not change where a request goes: the call is also judged
  without its redirections, and the stricter answer counts.
- A call over several lines is read as the shell joins it: a backslash and the
  line break behind it are taken away outside single quotes, comments and
  here-documents with a quoted end word. `|&` is a pipe.
- An address or name that is reserved for a private network, or by default resolves
  in one, is not a foreign destination, for any credential: loopback, `0.0.0.0`, a
  private address written as a dotted quad, an IPv6 unique local address, a name
  under `.internal`, `.local`, `.localhost`, `.test` or `.home.arpa`, a cluster
  service as `<name>.<namespace>.svc`, and a name of one label. Link-local addresses,
  listed metadata services and names whose first label is `metadata` or
  `instance-data` are not in this group.
- A listed service is matched by the longest listed name that the credential name
  starts with. Its credential goes to the service's own hosts or a subdomain of one,
  never a match by substring, or to an address variable of the same service. A host
  can be listed with a required path; then only that part of the site counts. Hosts
  and paths that the list of services leaves out do not count. Behind an address
  variable, the left-out paths and first labels do not count. For a service with a
  left-out path, a path does not count either when it cannot be read, or when the
  command sets a variable in it to a value the reader does not know.
- For a service that is not listed, the credential goes to an address variable with
  the same prefix (`FOO_AUTH_TOKEN` and `FOO_SERVER`; the first part may be a short
  form of the other one). General words do not count as a name. A public host written
  in the command needs approval.
- A role word before the secret word does not change the service: `FOO_CLIENT_TOKEN`
  goes with `FOO_URL`.
- A credential and an address variable that both have general names belong together
  (`API_TOKEN` and `API_BASE_URL`). A name for a webhook, callback, target, log or
  report is not general.
- An address variable counts when it is the whole address or the whole host
  (`https://$FOO_HOST:8080/`), or the first label in front of a host of the
  credential's listed service, and neither the command nor the shell sets it. A listed
  site variable also counts as the end of the host (`api.$FOO_SITE`).
- A variable that the command or the shell sets has to stand inside double quotes in
  every word of the call. Without quotes it counts only when a plain assignment or
  declaration in the command gives it a plain value the reader recognises.
  `$$`, `$?` and `$#` count without quotes, `$@` does not count inside them either. A
  short option with only such a variable attached has to have a value that is not empty.
  Behind the `=` of a long option an empty value is part of that word.
  A name behind `unset` counts as set, a credential only when the command uses it
  again after that. A command that sets `IFS` or does arithmetic has no known
  destinations.
- A credential that the command itself sets has no known service.
- Only a written `http` or `https`, or no written scheme, counts, for every
  exemption. A recursive `wget` that may go to other hosts has none. Proxy, resolver,
  gateway and configuration settings in the command make its destinations unknown.
- Every destination of a call has to qualify.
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
invalidate destination trust.
One known token service may carry one more parameter after its address variable.

The internal symbol marking new reasons from gate replays is carried in
process, not in JSON. File substitution alone does not set this marker.

## Scope

This is not full coverage. The checks read selected kinds of command:

- **Derived surfaces** come from one command field of a call: selected spellings,
  literal decoding, literal writes that the same command then runs, and
  interpreter output routed into a shell.
- **Credential egress** reads selected curl and wget calls, by variable name. A curl
  or wget command that is too long for the check is held as not checked in full.
- **Listed services** are in `command-model/credential-services.ts`. A credential of a listed service sent to a
  public host outside its list needs approval; so can a legitimate request whose
  destination the same command makes uncertain. That is an approval, not a block.
- **Written files are read conservatively.** A write that a chain might skip can
  still count for a later run.

## Evidence

The frozen corpus (`__tests__/fixtures/adr002/phase3.ts`) has 11
more settled rows. The paired guard-level tests are in
`__tests__/always-block-ph3-1065.test.ts` and the unit tests are in
`command-model/__tests__/block-surfaces.test.ts` and
`command-model/__tests__/credential-destinations.test.ts`. The paired tests state the
verdict for each row and its control.
