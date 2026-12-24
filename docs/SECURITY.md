# Security principles for contributors

What we defend, what we do not, and how to weigh a security trade-off in this code. To report a vulnerability, use the [security policy](../SECURITY.md), never a public issue. The full scope and severity guide is the [threat model](../.oss-scanner/threat_model.md). Those two win over this page.

## Who we defend against

- **Hostile text.** Anything an agent reads: web pages, email, documents, tool results, messages from other agents. Treat it as attacker-controlled.
- **A hostile web page** in the owner's browser, reaching for the local API or dashboard.
- **Another agent or project** trying to read or write memory outside its scope.

## Who we do not defend against

- Someone who can already run code as the same user on the machine. Hostile content that makes a gated agent cross an enforced boundary is still in scope.
- An action getting past a control that is off, watching only, or unable to deny on that host. That is not a bypass of that control. Still in scope on that host: missed detections in a documented class, and any other boundary that is enforced there.
- Bugs in upstream software. Report those upstream.

Do not add friction, prompts or complexity for threats on this second list.

## Rules

These are requirements for changes, not claims about the current release.

1. **Trust comes from the channel, not the claim.** Text that says it is the owner is still just text.
2. **Fail as the docs promise.** If a check is meant to fail closed, it does. If it cannot run, say so. Never report an unread or unparsed input as clean.
3. **Never relax a verdict because parsing was unsure.**
4. **The guard protects itself.** A write to its config or hook registration is blocked or held, never only logged. A plain read is neither.
5. **An approval covers one exact action, once.** It cannot be forged, replayed or stretched.
6. **Keep memory scopes apart.** Changes to scoping need tests that prove isolation.
7. **No secrets in output.** Not in logs, cards, errors, fixtures or sync.
8. **Limits are part of the feature.** Bound time, size and count, and say when a limit was hit.

## Proving a change

- Show it failing before the change and passing after.
- For detection, include something that must be caught and ordinary work that must pass.
- Run `npm run guard:precision -- --planes` for any Action Guard matching change.
- Never run dangerous samples on a live guarded host.
- State what is still not covered. Keep details of an unfixed hole out of public issues and pull requests.
