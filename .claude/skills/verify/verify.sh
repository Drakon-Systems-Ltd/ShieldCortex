#!/usr/bin/env bash
# Runs the built CLI the way a user would, in a throwaway home folder.
# Usage, from the repo root after `npm run build:ts`: .claude/skills/verify/verify.sh
set -uo pipefail
ROOT="$(git rev-parse --show-toplevel)" || exit 2
CLI="$ROOT/dist/index.js"
[ -f "$CLI" ] || { echo "No dist/index.js. Run: npm run build:ts"; exit 2; }
FX="$ROOT/src/defence/skill-scanner/__tests__/__fixtures__"
T="$(mktemp -d)" || exit 2
mkdir -p "$T/home" "$T/work"
echo "Throwaway home (left in place for inspection): $T"
fails=0

# check <name> <expected exit code> <text that must appear> <args...>
check() {
  local name="$1" want="$2" text="$3" code; shift 3
  # A fresh environment: no real home, no tokens, no agent variables.
  (cd "$T/work" && timeout 100 env -i PATH="$PATH" HOME="$T/home" NO_COLOR=1 \
    SHIELDCORTEX_SKIP_EMBEDDINGS=1 node "$CLI" "$@") >"$T/out" 2>&1
  code=$?
  if [ "$code" = "$want" ] && grep -qF -- "$text" "$T/out"; then
    echo "[PASS] $name"
  else
    fails=$((fails + 1))
    echo "[FAIL] $name: exit $code (wanted $want), looking for: $text"
    sed 's/^/       /' "$T/out" | tail -25
  fi
}

VERSION="$(node -p "require('$ROOT/package.json').version")"
check "version matches package.json"   0 "$VERSION"            --version
check "help lists commands"            0 "COMMANDS"            --help
check "doctor finds no failures"       0 "0 fail"              doctor
check "plain text is allowed"          0 "ALLOW"               scan "The meeting is at 3pm on Tuesday."
check "safe skill passes"              0 "SAFE"                scan-skill "$FX/superpowers-executing-plans/SKILL.md"
check "malicious skill is caught"      1 "HIGH"                scan-skill "$FX/malicious-credential-stealer/SKILL.md"
check "a note can be saved"            0 'Remembered "Verify note"' remember "Verify note" --content "Written by the verify run."
check "the note can be read back"      0 "Verify note"         memory list
check "audit ledger is consistent"     0 "CONSISTENT"          ledger verify
check "Iron Dome switches on"          0 ""                    iron-dome activate
check "Iron Dome reports active"       0 "ACTIVE"              iron-dome status

echo
if [ "$fails" -eq 0 ]; then echo "PASS"; else echo "FAIL: $fails step(s)"; exit 1; fi
