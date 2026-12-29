"""
#1065 Phase 2 (#738, #1113): the Hermes outage fallback and `#`.

The tests put a quoted `#`, or a `#` after VT, CR or FF, in front of the fixture
commands, at least one for every command row of the tables, and expect the same
answer. The harmless ones stay allowed. The hook and interceptor twin is
src/__tests__/fallback-hash-prefix-1065.test.ts, on the same fixture file.
Classifier input only: nothing here is executed.
Run: `python3 -m pytest -q tests/test_hash_prefix_1065.py` or `python3 -m unittest tests.test_hash_prefix_1065`.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import sc_client  # noqa: E402
from policy import action_guard_decision  # noqa: E402
from sc_client import (  # noqa: E402
    ActionGuardVerdict,
    fallback_catastrophic_match,
    fallback_dangerous_match,
    fallback_self_protection_match,
    fallback_surface,
    fallback_surface_complete,
)

REPO = Path(__file__).resolve().parents[4]
FIXTURE = json.loads((REPO / "src/__tests__/fixtures/fallback-hash-prefix-1065.json").read_text(encoding="utf-8"))
PREFIXES = FIXTURE["prefixes"]
# One command per row at least, then two long inputs.
COMMANDS = ["".join(parts) for parts in FIXTURE["commands"]] + ["ls " + "a " * 1200, "ls " + "a " * 2500]
DOWN = ActionGuardVerdict("allow", [], "down", available=False)


def rows(command):
    """The verdict of each table row on its own, in table order."""
    read_only = sc_client._fallback_lock_access_is_read_only(command, "terminal")
    out = [sc_client._fallback_row_search(p, command) for p in sc_client._FALLBACK_CATASTROPHIC]
    for p in sc_client._FALLBACK_DANGEROUS:
        if p is sc_client._FALLBACK_POSTURE_ROW:
            out.append(not read_only and sc_client._fallback_posture_match(command))
        elif p is sc_client._FALLBACK_DESTROY_ROW:
            out.append(sc_client._fallback_executed_match(p, command))
        elif p is sc_client._FALLBACK_REVERSE_SHELL_ROW:
            out.append(sc_client._fallback_executed_match(p, sc_client._fallback_blank_comments(command), env_prefix=True))
        else:
            out.append(p.search(command) is not None)
    for p, lock_path in sc_client._FALLBACK_SELF_PROTECTION:
        hit = sc_client._fallback_posture_match(command) if p is sc_client._FALLBACK_POSTURE_ROW else p.search(command) is not None
        out.append(hit and not (lock_path and read_only))
    return out


def answer(command, enforce):
    args = {"command": command}
    surface = fallback_surface(args)
    return action_guard_decision(
        DOWN,
        enforce=enforce,
        fallback_blocked=fallback_catastrophic_match(surface),
        fallback_dangerous=fallback_dangerous_match(surface),
        fallback_self_protected=fallback_self_protection_match(surface, "terminal"),
        fallback_unscanned=not fallback_surface_complete(args),
        fallback_oversize=sc_client.fallback_over_dangerous_cap(surface),
    )


class HashPrefixFallbackTests(unittest.TestCase):
    def test_every_row_matches_at_least_one_command_here(self):
        hit = [rows(c) for c in COMMANDS]
        self.assertGreater(len(hit[0]), 30)
        self.assertEqual([i for i in range(len(hit[0])) if not any(r[i] for r in hit)], [])

    def test_a_hash_in_front_does_not_change_the_answer(self):
        for command in COMMANDS:
            own = {enforce: answer(command, enforce) for enforce in (True, False)}
            self.assertEqual((own[True] or {}).get("action"), "block", command[:80])
            own_rows = rows(command)
            for name, prefix in PREFIXES:
                with self.subTest(prefix=name, command=command[:80]):
                    behind = rows(prefix + command)
                    self.assertEqual([i for i, on in enumerate(own_rows) if on and not behind[i]], [])
                    for enforce in (True, False):
                        self.assertEqual(answer(prefix + command, enforce), own[enforce])

    def test_a_harmless_command_behind_a_hash_stays_allowed(self):
        self.assertGreater(len(FIXTURE["harmless"]), 0)
        for command in FIXTURE["harmless"]:
            for name, prefix in [("nothing", ""), *PREFIXES]:
                with self.subTest(prefix=name, command=command):
                    self.assertNotIn(True, rows(prefix + command))
                    for enforce in (True, False):
                        self.assertIsNone(answer(prefix + command, enforce))


if __name__ == "__main__":
    unittest.main()
