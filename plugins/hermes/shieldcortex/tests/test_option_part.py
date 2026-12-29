"""
The option part of these patterns is written one way in all copies (`-\\S+`,
`-[\\w-]+`): a second dash is a character of the option like any other.
The other copies have the same two tests in guard-option-part.test.ts.
Strings only: nothing here is run as a command.
"""
import json
import random
import re
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

# Words in pieces, so that this file is no such call itself.
TEARDOWN = "terra" + "form des" + "troy"
STARTUP = "~/.bash" + "rc"
WIPE = "sh" + "red f"
SCHEDULE = "cron" + "tab x"
POSTURE = "shield" + "cortex guard " + "posture off"
WRAPPERS = ["env", "nohup", "timeout", "time", "stdbuf", "nice", "ionice", "setsid", "command", "exec", "xargs"]

# row: (a part of the pattern that names it, the one spelling, the second dash spelled out, the word it looks for)
ROWS = {
    "file-delete": (r"\brmdir\b", r"xargs\s+(?:-\S+\s+)*", r"xargs\s+(?:-{1,2}\S+\s+)*", WIPE),
    "modify-scheduler": (r"/etc/cron", r"(?:\s+(?:-\S+|", r"(?:\s+(?:-{1,2}\S+|", SCHEDULE),
    "destroy-data-or-infra": (r"dropdb\b", r"(?:\s+(?:-\S+|", r"(?:\s+(?:-{1,2}\S+|", TEARDOWN),
    "modify-shell-startup": (r"|\btee\b", r"(?:-[\w-]+(?:=\S*)?|", r"(?:--?[\w-]+(?:=\S*)?|", STARTUP),
    # A word that begins with `-` or `name=` is read by its own part only.
    "disable-action-guard": (r"|bunx|", r'''(?!-|\w+=)['"\\]*(?:(?!\\)[^\s;&|'"({`]*/)?(?:sudo''',
                             r'''['"\\]*(?:[^\s;&|'"({`]*/)?(?:sudo''', None),
}


def posture_texts(count):
    rnd = random.Random(20261229)
    c = rnd.choice

    def lead():
        return c(["", "", "", "\\", "\\\\", '"', "'", '\\"', '"\\']) + c(
            ["", "", "/", "./", "/usr/bin/", "a\\b/", "\\/", "a/\\/", "a=/", "-/", "a=", "-", "-a=/", "1=/", "\u00e9=/"])

    for _ in range(count):
        t = c(["", "", "; ", "| ", "$(", "{", "x ", "\n"])
        for _ in range(rnd.randint(0, 4)):
            t += lead() + c(["env", "sudo", "node", "nice", "xargs", "if", "!", "A=1", "-u", "-u X", "--foo", "30s", "5", "x", 'env"'])
            t += c([" ", " ", "  ", "\t", "\n"])
        yield t + lead() + c([POSTURE, POSTURE, POSTURE, "$X guard " + "posture", "ls"]) + c(["", "; ls", '"'])


def texts(word, count):
    rnd = random.Random(20261229)
    options = ["-", "--", "---", "----", "-a", "--a", "---a", "--a=b", "--a-b", "-a -b", "-=", "--=", '--"q"', "-'q'",
               "-;", "--\u00e9", "A=1", "--A=1", "5", "30s", "x"]
    for _ in range(count):
        t = rnd.choice(["", "", "", "; ", "| ", "$(", '"', "(", "x ", "\n"])
        for _ in range(rnd.randint(1, 3)):
            t += rnd.choice(WRAPPERS + ["xargs", "xargs", "tee", "tee"]) + rnd.choice([" ", " ", "\t"])
            for _ in range(rnd.randint(0, 4)):
                t += rnd.choice(options) + rnd.choice([" ", " ", " ", "  ", "\t", "\n", "\u00a0", ""])
        yield t + rnd.choice([word, word, "ls"]) + rnd.choice(["", "; ls", " --b"])


def shapes():
    options = " ".join(["--foo"] * 200)
    return (
        [(f"A {w}", f"{w} {options} ls", False) for w in WRAPPERS]
        + [("A tee", f"tee {options} notes.txt", False)]
        + [("B xargs", f"xargs {options} {WIPE}", True), ("B tee", f"tee {options} {STARTUP}", True)]
        + [(f"B {w}", f"{w} {options} {SCHEDULE}", True) for w in ("env", "nohup", "time", "stdbuf", "nice")]
        + [(f"C {w}", f"{w} {options} {TEARDOWN}", True) for w in WRAPPERS if w != "xargs"]
        + [(f"D{i} {name}", " ".join([w] * 200) + " " + end, end != "true")  # not `ls`: a call that only reads skips this row
           for i, w in enumerate(("\\/env", "a=/env", "-/env"), 1) for name, end in (("true", "true"), ("posture", POSTURE))]
    )


CHILD = """
import json, sys
sys.path.insert(0, sys.argv[1])
from sc_client import fallback_dangerous_match, fallback_surface
for name, command in json.load(sys.stdin):
    print(name, end=": ", flush=True)
    print(fallback_dangerous_match(fallback_surface({"command": command})), flush=True)
"""


class OptionPartTests(unittest.TestCase):
    def _one_way(self, row):
        from sc_client import _FALLBACK_DANGEROUS
        names, one, other, word = ROWS[row]
        found = [p for p in _FALLBACK_DANGEROUS if names in p.pattern]
        self.assertEqual(len(found), 1, row)
        live = found[0]
        self.assertEqual((row, live.pattern.count(one)), (row, 1))
        spelled = re.compile(live.pattern.replace(one, other), live.flags)
        hits = misses = 0
        for s in texts(word, 2000) if word else posture_texts(2000):
            a, b = ([(m.span(), m.group(), m.groups()) for m in p.finditer(s)] for p in (live, spelled))
            self.assertEqual(a, b, s)
            hits, misses = hits + bool(b), misses + (not b)
        self.assertGreater(hits, 50)
        self.assertGreater(misses, 50)

    def test_file_delete_is_written_one_way_and_matches_the_same_text(self):
        self._one_way("file-delete")

    def test_modify_scheduler_is_written_one_way_and_matches_the_same_text(self):
        self._one_way("modify-scheduler")

    def test_destroy_data_or_infra_is_written_one_way_and_matches_the_same_text(self):
        self._one_way("destroy-data-or-infra")

    def test_modify_shell_startup_is_written_one_way_and_matches_the_same_text(self):
        self._one_way("modify-shell-startup")

    def test_disable_action_guard_is_written_one_way_and_matches_the_same_text(self):
        self._one_way("disable-action-guard")

    def test_this_copy_answers_for_shape_a_b_c_and_d(self):
        want = shapes()
        child = subprocess.Popen([sys.executable, "-c", CHILD, str(HERE.parent)], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
        try:
            out, err = child.communicate(json.dumps([(n, c) for n, c, _ in want]), timeout=60)
            answered = True
        except subprocess.TimeoutExpired:
            child.kill()
            out, err = child.communicate()
            answered = False
        lines = out.splitlines()
        self.assertEqual((answered, lines[-1:], err[-400:]), (True, [f"{want[-1][0]}: {want[-1][2]}"], ""))
        self.assertEqual(lines, [f"{n}: {gated}" for n, _, gated in want])


if __name__ == "__main__":
    unittest.main()
