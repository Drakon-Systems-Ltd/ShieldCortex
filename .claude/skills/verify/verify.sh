#!/usr/bin/env bash
# Runs the built CLI the way a user would, in a throwaway home folder.
# Usage, from the repo root after `npm run build:ts`: .claude/skills/verify/verify.sh
set -uo pipefail
# Stock macOS has no `timeout`. Homebrew coreutils installs it as `gtimeout`.
TIMEOUT="$(command -v timeout || command -v gtimeout)" || {
  echo "Missing tool: timeout (GNU coreutils). On macOS run: brew install coreutils"; exit 2; }
ROOT="$(git rev-parse --show-toplevel)" || exit 2
CLI="$ROOT/dist/index.js"
[ -f "$CLI" ] || { echo "No dist/index.js. Run: npm run build:ts"; exit 2; }
FX="$ROOT/src/defence/skill-scanner/__tests__/__fixtures__"
T="$(mktemp -d)" || exit 2
mkdir -p "$T/home" "$T/work"
echo "Throwaway home (left in place for inspection): $T"
fails=0

# Runs node in a fresh environment: no real home, no tokens, no agent variables.
# The CLI calls npm, so npm's own update check is switched off too, and its cache and
# logs are pinned here: a global npmrc could otherwise send them outside this folder.
# The database has its own path because the CLI refuses the default one when it runs
# from a folder named ShieldCortex, which is what `git clone` creates.
run_node() {
  (cd "$T/work" && "$TIMEOUT" 100 env -i PATH="$PATH" HOME="$T/home" NO_COLOR=1 \
    CLAUDE_MEMORY_DB="$T/db/memories.db" \
    npm_config_cache="$T/npm/cache" npm_config_logs_dir="$T/npm/logs" \
    SHIELDCORTEX_SKIP_EMBEDDINGS=1 npm_config_update_notifier=false node "$@")
}

# check <name> <expected exit code> <text that must appear> <args...>
# Text matches whole words, so "1 total" does not match "11 total". Text starting with
# "line:" must match a whole line. Colours and extra spaces are ignored.
check() {
  local name="$1" want="$2" text="$3" code match=-qwF; shift 3
  case "$text" in line:*) text="${text#line:}"; match=-qxF ;; esac
  run_node "$CLI" "$@" >"$T/out" 2>&1
  code=$?
  sed -E $'s/\x1b\\[[0-9;]*m//g; s/[[:space:]]+/ /g; s/^ //; s/ $//' "$T/out" >"$T/plain"
  if [ "$code" = "$want" ] && grep "$match" -- "$text" "$T/plain"; then
    echo "[PASS] $name"
  else
    fails=$((fails + 1))
    echo "[FAIL] $name: exit $code (wanted $want), looking for: $text"
    sed 's/^/       /' "$T/out" | tail -25
  fi
}

VERSION="$(run_node -e 'const v = require(process.argv[1]).version; if (!v) process.exit(1); console.log(v)' \
  "$ROOT/package.json")" && [ -n "$VERSION" ] || { echo "Could not read the version from package.json"; exit 2; }
# No `doctor` step: it always contacts localhost ports 3001 and 3030, so it can reach a
# real running service from any home folder.
check "version matches package.json"   0 "line:$VERSION"       --version
check "help lists commands"            0 "COMMANDS"            --help
check "plain text is allowed"          0 "ALLOW"               scan "The meeting is at 3pm on Tuesday."
check "safe skill passes"              0 "SAFE"                scan-skill "$FX/superpowers-executing-plans/SKILL.md"
check "malicious skill is caught"      1 "HIGH"                scan-skill "$FX/malicious-credential-stealer/SKILL.md"
check "a note can be saved"            0 'Remembered "Verify note"' remember "Verify note" --content "Written by the verify run."
check "the note can be read back"      0 "Verify note"         memory list
check "status counts the saved note"   0 "Memories: 1 total"   status
check "audit ledger is consistent"     0 "CONSISTENT"          ledger verify
check "Iron Dome switches on"          0 "line:Iron Dome Activated" iron-dome activate
check "Iron Dome reports active"       0 "line:Status: ACTIVE" iron-dome status

echo
if [ "$fails" -eq 0 ]; then echo "PASS"; else echo "FAIL: $fails step(s)"; exit 1; fi
