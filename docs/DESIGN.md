# Design principles

How ShieldCortex should look and read, in the terminal, the local dashboard and approval cards. It summarises the locked design notes; the linked record wins if the two differ.

## Everywhere

1. **Decision first, evidence on demand.** Lead with the answer. Details come when asked for.
2. **Honest status.** Off means off, in words. Unknown, unavailable, off, advisory and on are five different states. Never turn an unproven or failed check green.
3. **Plain English.** Say what happened and what to do next. No issue numbers or internal names in a headline.
4. **Only real data.** Do not invent a score, a reason or a field. If a value could not be read, say so.
5. **A finding needs a fix.** If there is nothing to do, it is information, not a warning.
6. **Never show secrets.** Cards leave out the raw command and any credential.

## Terminal

- Design for a 40-column phone screen first. Wider is a bonus.
- End each command with one clear verdict.
- Use the shared marks: `[ok] [!] [x] [i]`.
- Clean untrusted text before printing it.
- Respect `NO_COLOR`, plain terminals and `--json`. JSON output carries no decoration.
- Anything other than a clear yes means no.

Record: [terminal UX](design/2026-08-21-terminal-ux.md)

## Dashboard

- Each screen answers one question near the top: am I protected, what needs me, or what changed?
- Every automatic behaviour in Settings has a switch and one line on what flipping it does.
- Destructive actions name their target and ask first. Show the real result, never an assumed success.
- One shell and one set of `--sc-*` tokens, in light and dark. Colour carries meaning: green healthy, amber waiting, red blocked, blue neutral, violet links.
- Meet AA contrast, work by keyboard, and respect reduced motion. Nothing moves for decoration.
- Keep existing links working, and keep API changes additive.

Record: [dashboard v2](design/2026-09-13-dashboard-v2-ux.md)

## Approval cards

- Three things in plain words: what it does, why it was held, who asked.
- Then two choices: approve or deny.
- If approval is not possible from where the owner is, say so and say where it is.

## Dependencies

No new runtime dependency for looks. If one is essential, write the reason in the design note.
