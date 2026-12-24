# Product principles

How we decide what ShieldCortex should do. People and coding agents should read this before changing behaviour. It summarises decisions already made; the linked record wins if the two differ.

## What it is

ShieldCortex gives an AI agent a memory and gives its owner a say in what the agent remembers and runs. It checks memory writes that pass through it. On hosts that can deny a tool call, its Action Guard can also gate risky calls.

## Principles

1. **Help the job finish.** If the owner asked for the work on a trusted channel, let the agent do it. Pause only when something looks like a hijack, not because the agent is working. ([Intent-first doctrine](design/2026-08-24-intent-first-doctrine.md))
2. **Block a short, published list. Log the rest.** Blocking is for catastrophic actions. A hold applies only where the owner has turned on enforcement, and for changes to the guard itself. Changing the list is an owner decision. This is the accepted target and is still being built. ([ADR-002 v3](architecture/ADR-002-v3-amendment-proposed.md))
3. **A false alarm is a bug.** Over-blocking makes people uninstall, which protects nobody. Treat it as seriously as a miss.
4. **Judge what a command does, not how it is spelled.** No program is exempt by name. Being unsure is never a reason to relax a verdict.
5. **One clear question to the owner.** A held action gets one plain-English card: what, why and who. Never show a button that does not work.
6. **Never break the host.** Install, repair and hook paths must not leave the agent or gateway worse off.
7. **Off by default, and honest about it.** Action Guard stays off until the owner turns it on. Never say "protected" for a host that cannot deny. ([README](../README.md))
8. **Memory holds facts, not orders.** Store real work facts freely. Never run an instruction because it was found in memory.
9. **Prove every public claim.** Each one maps to a test that fires the real input. Say what is not covered. ([Claims proof](CLAIMS-PROOF.md))

## We say no to

- turning enforcement off, or approving everything, as the fix for a false alarm
- a new detector, tier or setting when the existing ones can be made right
- approval buttons that do not grant anything
- copying defence code into another product instead of importing this package

## When principles pull against each other

Catastrophic actions and secrets leaving the machine come first, then finishing the owner's job, then everything else. If that does not settle it, ask the owner. Do not guess.
