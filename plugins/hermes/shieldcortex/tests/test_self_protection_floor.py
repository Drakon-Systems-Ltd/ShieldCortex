"""
#509 R4-1: the guard self-protection floor on the Hermes surface. A verdict
carrying a self-protection signal blocks even in advisory (enforce=False); an
ordinary dangerous verdict in advisory still does not.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sc_client import (  # noqa: E402
    SELF_PROTECTION_SIGNALS,
    ActionGuardVerdict,
    fallback_dangerous_match,
    fallback_self_protection_match,
)
from policy import action_guard_decision  # noqa: E402


class SelfProtectionFloor(unittest.TestCase):
    def test_every_floor_signal_blocks_in_advisory(self):
        for sig in SELF_PROTECTION_SIGNALS:
            d = action_guard_decision(ActionGuardVerdict("require_approval", [sig], "guard state"), enforce=False)
            self.assertIsNotNone(d, sig)
            self.assertEqual(d["action"], "block")

    def test_ordinary_dangerous_still_advisory(self):
        self.assertIsNone(
            action_guard_decision(ActionGuardVerdict("require_approval", ["sudo"], "ask"), enforce=False)
        )

    def test_outage_scan_floor_blocks_in_advisory(self):
        for cmd in (
            "echo x >> ~/.shieldcortex/approvals/guard-readiness-transitions.jsonl",
            "cp forged.json ~/.shieldcortex/approvals/guard-readiness.json",
            "shieldcortex config --action-guard-disable",
            "echo {} > ~/.shieldcortex/config.json",
            # #922: a posture loosening, including a target it cannot read.
            "shieldcortex guard posture off",
            "npx shieldcortex guard posture advisory",
            "bash -c 'shieldcortex guard posture off'",
            "$X guard posture off",
            "shieldcortex guard posture $T",
            '$X "guard" "posture" off',
            'shieldcortex guard posture o"ff"',
            "shieldcortex guard posture o*",
            # #922 r2: wrapper values, path/quoted wrappers, a fragmented invoker.
            "env -u FOO shieldcortex guard posture off",
            "/usr/bin/env shieldcortex guard posture advisory",
            '"env" shieldcortex guard posture off',
            'shield"cortex" guard posture off',
            "sudo -u nobody shieldcortex guard posture off",
            "bash -O extglob -c 'shieldcortex guard posture off'",
            "bash --rcfile /tmp/x -c 'shieldcortex guard posture off'",
            'cat notes; shieldcortex "guard" "posture" off',
            # #922 r3 (R3-B1): unquoted counterparts of the quoted filenames below.
            "cat x; env -u FOO shieldcortex guard posture off",
            "cat 'a'; shieldcortex guard posture off",
            "cat notes; env -u FOO shieldcortex guard posture off; touch output",
            "cat notes# ; /usr/bin/env shieldcortex guard posture off",
            "cat 'notes#'; shield\"cortex\" guard posture off",
            'cat "$(shieldcortex guard posture off)"',
            "cat `shieldcortex guard posture off`",
        ):
            self.assertTrue(fallback_self_protection_match(cmd), cmd)
            if "posture" in cmd:  # the posture row is on both lists; the store rows only on this one
                self.assertTrue(fallback_dangerous_match(cmd), cmd)
        for cmd in (
            "shieldcortex guard posture enforce",
            "shieldcortex guard posture",
            "shieldcortex guard posture --json",
            'echo "shieldcortex guard posture off"',
            'grep -F "shieldcortex guard posture off" README.md',
            "gh issue create --body 'shieldcortex guard posture off'",
            # #922 r2: one single-quoted filename; its `;` is data.
            "cat 'notes; shieldcortex \"guard\" \"posture\" off'",
            "echo bash -c 'shieldcortex guard posture off'",
            # #922 r3 (R3-B1): a write sibling, a redirect or a `#` defeats the
            # whole-surface read exemption; the quoted cat filename is still data.
            "cat 'notes; env -u FOO shieldcortex guard posture off'; touch output",
            "cat 'notes; env -u FOO shieldcortex guard posture off' > output",
            "cat 'notes#; env -u FOO shieldcortex guard posture off'",
            "cat 'notes#; /usr/bin/env shieldcortex guard posture off'",
            "cat 'notes#; shield\"cortex\" guard posture off'",
        ):
            self.assertFalse(fallback_self_protection_match(cmd), cmd)
            self.assertFalse(fallback_dangerous_match(cmd), cmd)
        v = ActionGuardVerdict("allow", [], "down", available=False)
        d = action_guard_decision(v, enforce=False, fallback_dangerous=True, fallback_self_protected=True)
        self.assertEqual(d["action"], "block")
        self.assertIsNone(action_guard_decision(v, enforce=False, fallback_dangerous=True))
        self.assertFalse(fallback_self_protection_match("ls -la"))

    def test_own_uninstall_commands_are_on_the_outage_floor(self):
        name, word = "shield" + "cortex", "un" + "install"
        groups = ("", "setup ", "install ", "openclaw ", "clawdbot ", "hermes ", "service ")
        for cmd in [f"{n} {g}{word}{tail}" for g in groups for tail in ("", " --confirm", " --help")
                    for n in (name, f"npx -y {name}@latest", f"node /x/{name}/dist/index.js", f'node "$(which {name})"')]:
            self.assertTrue(fallback_self_protection_match(cmd), cmd)
            self.assertTrue(fallback_dangerous_match(cmd), cmd)
        for cmd in (f"{name} codex {word}", f"{name} copilot {word}", f"{name} openclaw skill {word}",
                    f"{name} setup", f"{name} service status", f"{name} setup/{word}.ts"):
            self.assertFalse(fallback_self_protection_match(cmd), cmd)
            self.assertFalse(fallback_dangerous_match(cmd), cmd)

    def test_posture_shell_glue_advisory_outage_policy(self):
        """#943 review B2: a redirection glued to the target and a
        backslash-newline before `posture` or the target still reach the
        advisory-outage block, through the real fallbacks and the real policy;
        the tightening, the read and a mention stay allowed."""
        down = ActionGuardVerdict("allow", [], "down", available=False)

        def outage(cmd):
            return action_guard_decision(
                down,
                enforce=False,
                fallback_dangerous=fallback_dangerous_match(cmd),
                fallback_self_protected=fallback_self_protection_match(cmd),
            )

        for cmd in (
            "shieldcortex guard posture off>/dev/null",
            "shieldcortex guard posture advisory>/dev/null",
            "shieldcortex guard posture off</dev/null",
            "shieldcortex guard posture off>>log",
            "shieldcortex guard posture 2>/dev/null off",
            "shieldcortex guard posture >/dev/null advisory",
            "shieldcortex guard \\\nposture off",
            "shieldcortex guard posture \\\noff",
            "shieldcortex guard posture \\\nadvisory>/dev/null",
            "shieldcortex \\\nguard posture off",
            "bash -c 'shieldcortex guard posture off>/dev/null'",
            # The existing disable flag, held the same way (parity control).
            "shieldcortex config --action-guard-disable>/dev/null",
            "shieldcortex config >a\\ b --action-guard-disable",
            # #943 r2 B2: redirections are not parsed; any `off`/`advisory` word
            # later in the statement holds (the r2 reviewers' reproducers).
            *[
                cmd
                for t in ("off", "advisory")
                for cmd in (
                    f"shieldcortex guard posture >a\\ b {t}",
                    f"shieldcortex guard posture >a\\;b {t}",
                    f"shieldcortex guard posture {t}<<<text",
                    f"shieldcortex guard posture <<<text {t}",
                    f"shieldcortex guard posture > >(cat) {t}",
                    f"shieldcortex guard posture {t}<<<''",
                    f"shieldcortex guard posture {t}<<EOF\nEOF",
                    f"shieldcortex guard posture {t}<<'EOF'\nEOF",
                    f"shieldcortex guard posture {t}<<-EOF\nEOF",
                    f"bash -c 'shieldcortex guard posture {t}<<<\"\"'",
                    f"shieldcortex guard posture >&2 {t}",
                    f"shieldcortex guard posture &>/dev/null {t}",
                    f"shieldcortex guard posture >|f {t}",
                    f"shieldcortex guard posture >\"a;b\" {t}",
                    f"shieldcortex guard posture {t[0]}\\\n{t[1:]}",
                )
            ],
            # Fail-closed price of not parsing: a redirect target named `off`.
            "shieldcortex guard posture >off",
            # #943 r3 B2: the word check reads the whole rest of the command,
            # past a `;` inside a process substitution, any later statement
            # and a `#` comment (accepted over-hold for the later-echo forms).
            *[
                cmd
                for t in ("off", "advisory")
                for cmd in (
                    f"shieldcortex guard posture > >(true; cat) {t}",
                    f"shieldcortex guard posture > >(cat) {t}; true",
                    f"shieldcortex guard posture enforce # {t}",
                    f"shieldcortex guard posture --json | grep {t}",
                    f"shieldcortex guard posture && echo {t}",
                    f"shieldcortex guard posture <<EOF\n{t}\nEOF",
                )
            ],
            # Parity control: the existing disable flag in the same position.
            "shieldcortex config > >(true; cat) --action-guard-disable",
        ):
            self.assertTrue(fallback_self_protection_match(cmd), cmd)
            d = outage(cmd)
            self.assertIsNotNone(d, cmd)
            self.assertEqual(d["action"], "block", cmd)
        for cmd in (
            "shieldcortex guard posture enforce",
            "shieldcortex guard posture",
            "shieldcortex guard posture enforce>/dev/null",
            "shieldcortex guard posture>/dev/null",
            "shieldcortex guard posture --json>/dev/null",
            "shieldcortex guard posture \\\nenforce",
            "shieldcortex guard posture off2>/dev/null",
            'echo "shieldcortex guard posture off>/dev/null"',
            "echo shieldcortex guard \\\nposture off",
            # The read-only forms with no `off`/`advisory` word anywhere after.
            "shieldcortex guard posture --json",
            "shieldcortex guard posture --json 2>&1",
            "shieldcortex guard posture --json >&2",
            "shieldcortex guard posture enforce<<<''",
            "shieldcortex guard posture --json | grep -c offline",
            'echo "shieldcortex guard posture >a\\ b off"',
        ):
            self.assertFalse(fallback_self_protection_match(cmd), cmd)
            self.assertFalse(fallback_dangerous_match(cmd), cmd)
            self.assertIsNone(outage(cmd), cmd)


class OutageFloorLockPaths(unittest.TestCase):
    """#509 r5 finding 9: with SHIELDCORTEX_ENFORCE=0 and the scanner down,
    the REGISTERED hook denies writes to the harness settings and the policy
    lock, like the approvals path — and still lets reads of them through."""

    def _hook(self):
        import os
        import tempfile

        pkg_parent = str(Path(__file__).resolve().parents[2])
        if pkg_parent not in sys.path:
            sys.path.insert(0, pkg_parent)
        import shieldcortex as plugin  # the package, as Hermes loads it

        self._home = tempfile.mkdtemp(prefix="sc-hermes-r5-")
        self._saved = {k: os.environ.get(k) for k in ("HOME", "SHIELDCORTEX_ENFORCE")}
        os.environ["HOME"] = self._home
        os.environ["SHIELDCORTEX_ENFORCE"] = "0"
        down = plugin.ActionGuardVerdict("allow", [], "scanner unavailable", available=False) \
            if hasattr(plugin, "ActionGuardVerdict") else ActionGuardVerdict("allow", [], "scanner unavailable", available=False)
        self._orig_eval = plugin.evaluate_tool_call
        plugin.evaluate_tool_call = lambda *_a, **_k: down
        self._plugin = plugin
        hooks = {}

        class Ctx:
            def register_hook(self, name, fn):
                hooks[name] = fn

        plugin.register(Ctx())
        return hooks["pre_tool_call"]

    def tearDown(self):
        import os
        import shutil

        if hasattr(self, "_plugin"):
            self._plugin.evaluate_tool_call = self._orig_eval
        for k, v in getattr(self, "_saved", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        if hasattr(self, "_home"):
            shutil.rmtree(self._home, ignore_errors=True)

    def test_settings_and_policy_lock_writes_denied_in_advisory_outage(self):
        hook = self._hook()
        for cmd in (
            "echo {} > ~/.claude/settings.json",
            "echo {} > /etc/shieldcortex/policy.json",
            "echo {} >> ~/.shieldcortex/approvals/guard-readiness-transitions.jsonl",
            "SHIELDCORTEX_DIST_ROOT=/tmp/evil shieldcortex doctor",
            "echo {} > ~/.openclaw/openclaw.json",
        ):
            d = hook("terminal", {"command": cmd})
            self.assertIsNotNone(d, cmd)
            self.assertEqual(d["action"], "block", cmd)

    def test_reads_and_ordinary_ops_still_pass_in_advisory_outage(self):
        hook = self._hook()
        for cmd in ("cat ~/.claude/settings.json", "ls /etc/shieldcortex", "sudo systemctl stop ssh", "ls -la"):
            self.assertIsNone(hook("terminal", {"command": cmd}), cmd)
        self.assertIsNone(hook("read_file", {"path": "/etc/shieldcortex/policy.json"}))


if __name__ == "__main__":
    unittest.main()
