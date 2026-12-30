---
name: verify
description: Use after any change to ShieldCortex source, hooks, scanners or the CLI, and before every push or PR. Runs the built CLI in a throwaway home folder and says which of the project's checks your change needs.
---

# Verify ShieldCortex

A green test suite is not the same as a working change. Run the real command and
read what it prints.

## 1. Run the product

```bash
npm ci                # first time in a checkout
npm run build:ts
.claude/skills/verify/verify.sh
```

`npm ci` and the build are ordinary setup, outside the script's isolation: npm uses
your real home folder for its cache and logs.

The script runs the built CLI as a user would and prints `[PASS]` or `[FAIL]` per
step: version, help, a text scan, a safe and a malicious test skill, saving and
reading a note, status, the audit ledger, and Iron Dome. Exit code 0 means all passed,
1 means a step failed, 2 means it could not start. It needs GNU `timeout`; on macOS
run `brew install coreutils` first.

It does not cover the dashboard, the agent hooks, the OpenClaw or Hermes plugins,
or the cloud sync. It also leaves out `doctor`, which always contacts localhost ports
3001 and 3030 and so can reach a ShieldCortex service you are really running.

## 2. Exercise your own change

The script proves the basics still work. It does not prove your change works.

- Run the exact command your change affects, before and after, and compare the output.
  If it is one of the commands listed under Safety, do this only in a disposable VM.
- For a scanner or guard change, try one case that must be caught and one ordinary
  case that must not be.
- For a hook change, run the built hook as its own process and check that its effect
  really happened, such as a row in the audit log.

Use the same isolation as the script: a new folder as `HOME` and as the working
directory. This protects your home folder only. It does not contain a command that
changes the machine.

It does not block the network either. A command that fetches a URL, such as
`env scan <url>`, or contacts a service, local or remote, really does so. Use the
recipe only for commands that work offline, and run the rest in a disposable VM.

From the repo root:

```bash
H="$(mktemp -d)"; CLI="$PWD/dist/index.js"
(cd "$H" && env -i PATH="$PATH" HOME="$H" NO_COLOR=1 SHIELDCORTEX_SKIP_EMBEDDINGS=1 \
  CLAUDE_MEMORY_DB="$H/db/memories.db" npm_config_update_notifier=false \
  npm_config_cache="$H/npm/cache" npm_config_logs_dir="$H/npm/logs" node "$CLI" <command>)
```

Keep `CLAUDE_MEMORY_DB`, and don't point it at the default path. From a folder named
`ShieldCortex` the CLI refuses the default database, to protect a real one.

Never pass `--db`, or any path that points at a real database, to a command. An
explicit path overrides `CLAUDE_MEMORY_DB`, so the command would open that database.

## 3. Run the checks your change needs

| You changed | Run |
| --- | --- |
| Anything | the test files for it: `node scripts/run-jest.mjs <path>` |
| Any TypeScript | `npm run typecheck:tests` and `npm run test:dist` |
| Action Guard matching | `npm run guard:precision -- --planes` |
| Docs, or code that docs describe | `node scripts/check-docs-contracts.mjs`, then `node --test scripts/docs-contract/*.node-test.mjs` |
| The Hermes plugin | `python3 -m unittest discover -s plugins/hermes/shieldcortex/tests` |
| The dashboard | in `dashboard/`: `npm ci`, `npm run lint`, `npm run build`, `npm test -- --ci` |

CI runs the full suite on Linux and macOS. Code that touches files, links or
`/proc` can pass on Linux and fail on macOS, so wait for the macOS job.

## Safety

- Never test against your real home folder.
- Never run a command that changes the machine on your own computer, whatever `HOME`
  is set to: `setup`, `quickstart`, `install`, `migrate`, `uninstall`, `update`,
  `repair`, `protect`, `service`, or anything else that installs, removes or starts
  something. They can write system paths, global npm packages or services. Test them in
  a disposable VM that holds nothing you need, and delete it afterwards.
- Run `doctor` there too, or on a machine with nothing listening on ports 3001 and 3030.
- Never switch off or loosen a guard to make a check pass.
- This repository is public. Don't put details of an unfixed security problem in
  code, tests, commits or PR text. Follow [SECURITY.md](../../../SECURITY.md).

## When something fails

1. Find the cause before you change anything.
2. Fix the product. Change a test only if the behaviour was meant to change, and say so.
3. After three rounds, stop and hand over: the failing step, its output, what you
   tried and your best explanation.

A step that passes only on a retry is unreliable. Report it. Don't rerun until it is green.

## What to report

List the commands you ran, their results, and anything you did not check.
