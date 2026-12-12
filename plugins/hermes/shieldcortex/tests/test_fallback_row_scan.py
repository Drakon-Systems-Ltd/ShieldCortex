"""
#1065: bound guard evaluation cost in the Hermes outage fallback.

Three catastrophic rows (the two `rm` rows and the recursive-permissions row)
are answered by a forward pass that must give the same answer as the row's
`search`; the dangerous scan reads at most _FALLBACK_DANGEROUS_SCAN_CAP
characters and counts a longer surface as dangerous.

Held here: every hand-copied piece is a verbatim piece of its row and runs
with the row's flags; the hand-coded class test equals its regex class on
every code point; the checks agree with `search` from the start and from at
least 8 random starts (a suffix), on named edge cases, SEEDED random strings
with lone surrogates and Unicode whitespace (each row hits and misses at least
5%), and every string of up to 4 tokens over a vocabulary biased to these
rows; with the test meter on (off by default) the charge per character is
bounded and grows by at most 2.2 per doubling, including a dense input that
matches nothing. Classifier input only: nothing here is executed.
Run: `python3 -m unittest test_fallback_row_scan` from this directory.
"""
import random
import re
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import sc_client  # noqa: E402
from sc_client import (  # noqa: E402
    _FALLBACK_CATASTROPHIC,
    _FALLBACK_DANGEROUS_SCAN_CAP,
    _FALLBACK_SURFACE_CAP,
    _fallback_row_search,
    fallback_catastrophic_match,
    fallback_dangerous_match,
    fallback_surface,
    fallback_surface_complete,
)

SEED = 106544
RANDOM_CASES = 25000
RANDOM_FROMS = 8
RM = "".join(["r", "m"])
CH = "".join(["ch", "mod"])
O = "".join(["-r", "f"])

FAMILY = {
    "rm": [
        RM, RM, RM, RM.upper(), "Rm", "x" + RM, RM + "x", RM + "_", "-" + RM,
        O, "-fr", "-Rf", "-rF", "-r", "-f", "-R", "-rx", "-xfr", "-v", "-a", "-1", "-_", "-", "-é", "-٣",
        "a" + O, "." + O, "/" + O, "-" + O, "-r-f", "é" + O,
        "--recursive", "--force", "--RECURSIVE", "--Force", "--recurſive", "--forced", "--",
        "/", "~", "$HOME", "$home", "$HOMEx", "/*", "*", "./*", "./", ".", "..", "/tmp", "~/x", "/.", "*/", "//",
    ],
    "ch": [
        CH, CH, CH, "chown", "CHMOD", "Chown", "x" + CH, CH + "x", "-R", "-R", "-r", "-xRx", "-Rv", "-v", "-", "-R-",
        "--recursive", "--recursivex", "--RECURSIVE", "R", "/", "/", "/", "/x", "/*", "//", "755", "a-R", "-\u00e9R",
    ],
}
NOISE = [
    # separators
    "|", "||", ";", "&", "&&", "\n", "\r\n",
    # whitespace that \s matches here, including Unicode whitespace
    " ", " ", " ", "  ", "\t", "\v", "\f", "\xa0", "\x1c", "\x1f", "\x85", "\u1680", "\u2000", "\u2028",
    "\u2029", "\u202f", "\u3000",
    # quotes, substitutions, escapes, unicode, lone surrogates
    '"', "'", "`", "$(", ")", "(", "\\", "#", "=", "x", "a", "_", "1", "echo", "sudo",
    "\u00e9", "\u017f", "\u212a", "\u0131", "\u0663", "\ufeff", "\U0001F600", "\ud800", "\udfff", "a\ud83d", "\ude00b",
]


def random_command(rng, family):
    out = []
    for _ in range(rng.randint(1, 16)):
        glue = " " if rng.random() < 0.7 else ("" if rng.random() < 0.5 else rng.choice(NOISE))
        out.append(glue + rng.choice(family if rng.random() < 0.75 else NOISE))
    return "".join(out)


def edge_cases():
    return [
        "", RM, RM + " ", f"{RM} {O}", f"{RM} {O} /", f"{RM} -x{O}", f"{RM} a{O}", f"{RM} .{O}", f"{RM} é{O}",
        f"{RM} --recursive --force x", f"{RM} --recursive x; --force", f"{RM} x --recursive\n--force",
        f"{RM} --recurſive --force", f"{RM} /", f"{RM} ~", f"{RM} $HOME", f"{RM} $home", f"{RM} $HOMEx",
        f"{RM} /*", f"{RM} *", f"{RM} ./*", f"{RM} ./", f"{RM} /tmp", f"{RM} /\n", f"{RM}\n/", f"{RM} -a /",
        f"{RM} -a\n-b\n/", f"{RM} x;/", f"{RM} x\n/", f"{RM}\x1c/", f"{RM} -a\x85/", f"{RM} -é /", f"{RM} -٣ /",
        f"{RM} / \n", f"{RM} -- /",
        CH, f"{CH} -R /", f"{CH} -R /x", f"{CH} -R x /", f"{CH} -R\n/", f"{CH} x\n-R /", f"{CH} -R; /",
        f"{CH} --recursive /", f"{CH} --recursivex /", f"{CH} -r /", f"{CH} a-R /", f"{CH} -R /\n", f"{CH} -R //",
        f"{CH}x -R /", f"x{CH} -R /", f"{CH} / -R", f"{CH} -éR /", f"{CH} -R\x1f/", f"{CH} -R /\x85",
    ]


def covered_rows():
    return [p for p in _FALLBACK_CATASTROPHIC if (p.pattern, p.flags) in sc_client._FALLBACK_ROW_CHECKS]


def is_ch_row(row):
    return row.pattern.startswith(r"\bch")


def random_froms(rng, text):
    return [0] + [rng.randint(0, len(text)) for _ in range(RANDOM_FROMS)]


class RowCheckAttachmentTests(unittest.TestCase):
    def test_each_check_attaches_to_exactly_one_row(self):
        rows = covered_rows()
        self.assertEqual(len(rows), 3)
        self.assertEqual(len({sc_client._FALLBACK_ROW_CHECKS[(p.pattern, p.flags)] for p in rows}), 3)

    def test_other_flags_or_source_use_the_regex(self):
        for p in covered_rows():
            for other in (re.compile(p.pattern), re.compile(p.pattern + "(?:)", re.I)):
                self.assertNotIn((other.pattern, other.flags), sc_client._FALLBACK_ROW_CHECKS)

    def test_every_hand_copied_piece_is_a_verbatim_piece_of_its_row(self):
        rows = covered_rows()
        self.assertEqual(set(sc_client._FALLBACK_ROW_PIECES), {p.pattern for p in rows})
        for row in rows:
            for piece in sc_client._FALLBACK_ROW_PIECES[row.pattern]:
                self.assertIn(piece, row.pattern, (row.pattern, piece))
            # Every negated span of the row excludes exactly the separator class.
            spans = re.findall(r"\[\^([^\]]*)\]\*", row.pattern)
            self.assertTrue(spans, row.pattern)
            for span in spans:
                self.assertEqual("[" + span + "]", sc_client._STATEMENT_SEP.pattern, row.pattern)

    def test_every_regex_the_checks_run_has_the_rows_flags(self):
        flags = {p.flags for p in covered_rows()}
        self.assertEqual(flags, {re.I | re.U})
        cased = [
            sc_client._RM_LEAD, sc_client._CH_LEAD, sc_client._LETTER_R, sc_client._LETTER_F,
            sc_client._LONG_RECURSIVE, sc_client._LONG_FORCE, sc_client._RM_TARGET, sc_client._ROOT_SLASH,
        ]
        for rx in cased:
            self.assertEqual(rx.flags, re.I | re.U, rx.pattern)
        # These run without re.I: the flag changes none of their members on any code point.
        for rx in (sc_client._STATEMENT_SEP, sc_client._WORD_RUN, sc_client._SPACE_RUN):
            body = rx.pattern[:-1] if rx.pattern.endswith("+") else rx.pattern
            with_i, without = re.compile(body, re.I), re.compile(body)
            differ = [c for c in range(0x110000) if (with_i.fullmatch(chr(c)) is None) != (without.fullmatch(chr(c)) is None)]
            self.assertEqual(differ, [], rx.pattern)

    def test_hand_coded_flag_guard_equals_its_class_on_every_code_point(self):
        cls = re.compile(r"[\w" + sc_client._FLAG_GUARD_OTHER + "]", re.I)
        self.assertIn(cls.pattern, sc_client._ROW_RM_RECURSIVE_FORCE)
        wrong = []
        for c in range(0x110000):
            text = chr(c) + "-"
            got = sc_client._flag_guard_before(text, 1, sc_client._run_ends(text, sc_client._WORD_RUN))
            if got != (cls.fullmatch(chr(c)) is not None):
                wrong.append(c)
        self.assertEqual(wrong, [])


class RowCheckDifferentialTests(unittest.TestCase):
    def assert_same(self, row, text, froms=(0,)):
        first = False
        for start in froms:
            t = text[start:]
            want = row.search(t) is not None
            if start == 0:
                first = want
            self.assertEqual(_fallback_row_search(row, t), want, (row.pattern, t))
        return first

    def test_agrees_on_named_edge_cases_from_every_start(self):
        for row in covered_rows():
            hits = sum(self.assert_same(row, t, range(len(t) + 1)) for t in edge_cases())
            self.assertGreater(hits, 0, row.pattern)

    def test_agrees_on_seeded_random_commands_with_hit_and_miss_floors(self):
        rng = random.Random(SEED)
        for row in covered_rows():
            family = FAMILY["ch"] if is_ch_row(row) else FAMILY["rm"]
            hit = 0
            for _ in range(RANDOM_CASES):
                text = random_command(rng, family)
                hit += self.assert_same(row, text, random_froms(rng, text))
            self.assertGreaterEqual(hit, RANDOM_CASES // 20, row.pattern)
            self.assertGreaterEqual(RANDOM_CASES - hit, RANDOM_CASES // 20, row.pattern)

    def test_agrees_on_every_string_of_up_to_four_tokens_at_every_start(self):
        tokens = {
            "rm": [RM, " ", "\n", O, "-r", "--recursive", "--force", "/", "~", ";", "-", "x"],
            "ch": [CH, " ", "\n", "-R", "-r", "--recursive", "/", "/x", ";", "-", "x", "a-R"],
        }
        strings = 0
        for family, toks in tokens.items():
            rows = [r for r in covered_rows() if is_ch_row(r) == (family == "ch")]
            self.assertTrue(rows)
            layer = [""]
            for _ in range(4):
                layer = [prefix + t for prefix in layer for t in toks]
                for text in layer:
                    strings += 1
                    for row in rows:
                        self.assert_same(row, text, range(len(text) + 1))
        self.assertEqual(strings, 2 * (12 + 12 ** 2 + 12 ** 3 + 12 ** 4))


class RowCheckLinearWorkTests(unittest.TestCase):
    """With the meter on, the charge per character is bounded (no clock)."""

    # One check on its own, over any shape below (measured at most 12.0; the
    # bound leaves 50% headroom so a small change to a check's accounting does
    # not fail here, while a growing charge still does).
    ONE_ROW_STEPS_PER_CHAR = 18
    # One check over shape A, which matches nothing (measured at most 9.2,
    # same 50% headroom).
    NO_MATCH_STEPS_PER_CHAR = 14

    def setUp(self):
        sc_client._fallback_row_meter(True)
        sc_client._fallback_row_steps(reset=True)

    def tearDown(self):
        sc_client._fallback_row_meter(False)
        sc_client._fallback_row_steps(reset=True)

    @staticmethod
    def dense(n):
        return f"x {O} --recursive --force -R / ~ | {RM} | {CH} | " * n

    def steps(self, row, text):
        sc_client._fallback_row_steps(reset=True)
        _fallback_row_search(row, text)
        return sc_client._fallback_row_steps(reset=True)

    def test_meter_is_off_by_default_and_charges_nothing_while_off(self):
        sc_client._fallback_row_meter(False)
        self.assertFalse(sc_client._row_meter_on)
        for row in covered_rows():
            _fallback_row_search(row, f"{RM} -a {O} / ; {CH} -R /")
        self.assertEqual(sc_client._fallback_row_steps(), 0)

    def test_shape_a_has_a_fixed_charge_per_character(self):
        for n in (100, 200, 400, 800):
            text = self.dense(n)
            for row in covered_rows():
                self.assertIsNone(row.search(text))
                per_char = self.steps(row, text) / len(text)
                self.assertLessEqual(per_char, self.NO_MATCH_STEPS_PER_CHAR, (n, row.pattern[:32], per_char))

    def test_every_shape_is_linear(self):
        shapes = [
            ("shape A", self.dense, (100, 200, 400)),
            ("shape B", lambda n: f"{RM} " * n, (1000, 2000, 4000)),
            ("shape C", lambda n: f"{RM} " * n + "/", (1000, 2000, 4000)),
            ("shape D", lambda n: f"{RM} -a " * n, (1000, 2000, 4000)),
            ("shape E", lambda n: RM + " -a" * n, (1000, 2000, 4000)),
            ("shape F", lambda n: RM + " -a\n" * n + "x", (1000, 2000, 4000)),
            ("shape G", lambda n: f"{RM} -" + "r" * n, (2000, 4000, 8000)),
            ("shape H", lambda n: f"{RM} --recursive " * n, (500, 1000, 2000)),
            ("shape I", lambda n: f"{RM} " + " \u3000\n\x85" * n + "x", (1000, 2000, 4000)),
            ("shape M", lambda n: f"{RM} " + " " * n, (2000, 4000, 8000)),
            ("shape J", lambda n: f"{CH} -R " * n, (1000, 2000, 4000)),
            ("shape K", lambda n: f"{CH} -R x " * n, (1000, 2000, 4000)),
            ("shape L", lambda n: f"{CH} -R" + " " * n + "x", (2000, 4000, 8000)),
        ]
        for label, make, sizes in shapes:
            texts = [make(n) for n in sizes]
            for row in covered_rows():
                counts = [self.steps(row, t) for t in texts]
                shown = (label, row.pattern[:32], counts)
                for c, t in zip(counts, texts):
                    self.assertGreater(c, 0, shown)
                    self.assertLessEqual(c / len(t), self.ONE_ROW_STEPS_PER_CHAR, shown)
                for a, b in zip(counts, counts[1:]):
                    self.assertLessEqual(b / a, 2.2, shown)


class BoundedScanTests(unittest.TestCase):
    def test_catastrophic_scan_returns_in_a_bounded_child(self):
        script = (
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('scc', sys.argv[1])\n"
            "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
            "rm, ch = sys.argv[2], sys.argv[3]\n"
            "def long_statement(unit):\n"
            "    return (unit * (4096 // len(unit) + 1))[:4096]\n"
            "for unit in (rm + ' ', rm + ' -a ', rm + ' --recursive ', ch + ' -R ', ch + ' -R x '):\n"
            "    m.fallback_catastrophic_match(long_statement(unit))\n"
            "print('done')\n"
        )
        r = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script, str(Path(sc_client.__file__).resolve()), RM, CH],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "done"), r.stderr[-2000:])

    def test_dangerous_scan_returns_in_a_bounded_child(self):
        # A hang watchdog, not a timing check: the deadline is far above any
        # host's scan time and only catches a scan that does not return.
        script = (
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('scc', sys.argv[1])\n"
            "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
            "rm, ch, cap = sys.argv[2], sys.argv[3], m._FALLBACK_DANGEROUS_SCAN_CAP\n"
            "for unit in (rm + ' ', rm + ' -a ', rm + ' --recursive ', ch + ' -R ', ch + ' -R x '):\n"
            "    m.fallback_dangerous_match((unit * (cap // len(unit) + 1))[:cap])\n"
            "print('done')\n"
        )
        r = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script, str(Path(sc_client.__file__).resolve()), RM, CH],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "done"), r.stderr[-2000:])

    def test_dangerous_scan_only_ever_reads_up_to_its_cap(self):
        # What bounds the dangerous scan is its input, not a clock: past the
        # cap it answers before scanning, and every scan it starts reads at
        # most the cap. The spy sits on the scan's first step, which every
        # scanning call reaches before any pattern runs.
        cap = _FALLBACK_DANGEROUS_SCAN_CAP
        seen = []
        first_step = sc_client._fallback_lock_access_is_read_only

        def spy(content):
            seen.append(len(content))
            return first_step(content)

        lengths = (1, cap - 1, cap, cap + 1, 2 * cap, _FALLBACK_SURFACE_CAP)
        units = (f"{RM} ", f"{CH} -R ", "\U0001F600 ")
        with mock.patch.object(sc_client, "_fallback_lock_access_is_read_only", spy):
            for n in lengths:
                for unit in units:
                    text = (unit * (n // len(unit) + 1))[:n]
                    self.assertEqual(len(text), n)
                    answer = fallback_dangerous_match(text)
                    if n > cap:
                        self.assertTrue(answer, (n, unit))
        self.assertEqual(sorted(set(seen)), [1, cap - 1, cap])
        self.assertEqual(len(seen), 3 * len(units))

    def test_verdicts_on_long_surfaces_are_unchanged(self):
        filler = ("x " * 2048)[:4000]
        self.assertTrue(fallback_catastrophic_match(filler + f" ; {RM} {O} /"))
        self.assertFalse(fallback_catastrophic_match(filler + " ; echo done"))

    def test_dangerous_scan_reads_up_to_the_cap_and_fails_closed_past_it(self):
        self.assertEqual(_FALLBACK_DANGEROUS_SCAN_CAP, 2304)
        at_cap = ("echo a " * 400)[:2304]
        self.assertEqual(len(at_cap), 2304)
        self.assertFalse(fallback_dangerous_match(at_cap))
        self.assertTrue(fallback_dangerous_match(at_cap + "x"))
        self.assertFalse(fallback_dangerous_match(""))

    def test_the_dangerous_cap_counts_code_points(self):
        # A supplementary-plane character is one code point (four UTF-8 bytes,
        # two UTF-16 units): the cap counts it once.
        astral = "\U0001F600"
        self.assertFalse(fallback_dangerous_match(astral * 2304))
        self.assertTrue(fallback_dangerous_match(astral * 2305))

    def test_the_dangerous_cap_measures_the_joined_surface_of_any_tool(self):
        # Every field the fallback reads counts, joined with three spaces,
        # whatever the tool: 1150 + 3 + 1151 = 2304 is scanned, one more is not.
        text = "y" * 1150
        at_cap = fallback_surface({"text": text, "path": "z" * 1151})
        self.assertEqual(len(at_cap), 2304)
        self.assertFalse(fallback_dangerous_match(at_cap))
        self.assertTrue(fallback_dangerous_match(fallback_surface({"text": text, "path": "z" * 1152})))
        # A field the fallback does not read never counts.
        self.assertEqual(fallback_surface({"description": "d" * 5000}), "")

    def test_the_surface_is_complete_up_to_its_cap_in_code_points(self):
        self.assertEqual(_FALLBACK_SURFACE_CAP, 4096)
        for unit in ("a", "\U0001F600"):
            self.assertTrue(fallback_surface_complete({"command": unit * 4096}))
            self.assertFalse(fallback_surface_complete({"command": unit * 4097}))
            self.assertEqual(len(fallback_surface({"command": unit * 4097})), 4096)
        self.assertTrue(fallback_surface_complete({"command": "a" * 2046, "path": "b" * 2047}))
        self.assertFalse(fallback_surface_complete({"command": "a" * 2046, "path": "b" * 2048}))
        self.assertTrue(fallback_surface_complete({"description": "d" * 5000}))
        self.assertTrue(fallback_surface_complete(None))


class WallClockSmokeTests(unittest.TestCase):
    """The meter counts what the checks charge; this catches what it cannot
    see (an expensive native search, an unmetered pass) in the catastrophic
    scan, which is metered and linear: well under a second per fixed mid-size
    input, on the first warmed sample. The dangerous scan is bounded by its
    input cap instead (BoundedScanTests), so it has no clock here."""

    def test_each_fixed_input_scans_in_under_one_second(self):
        for unit in (f"{RM} ", f"{RM} -a ", f"{RM} --recursive ", f"{CH} -R ", f"{CH} -R x "):
            surface = (unit * (_FALLBACK_SURFACE_CAP // len(unit) + 1))[:_FALLBACK_SURFACE_CAP]
            fallback_catastrophic_match(surface)
            started = time.perf_counter()
            fallback_catastrophic_match(surface)
            elapsed = time.perf_counter() - started
            self.assertLess(elapsed, 1.0, (len(unit), elapsed))


if __name__ == "__main__":
    unittest.main()
