#!/usr/bin/env python3
"""Tests for approval_policy_check.py. Stdlib only: python3 -m unittest -v test_approval_policy_check
Fixture cases live in fixtures/cases.json; each names its inputs and the expected state plus
substrings that must appear in the reasons."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import approval_policy_check as apc  # noqa: E402

POLICY = os.path.join(HERE, "fixtures", "policy-basic.yml")
HEAD = "a" * 40
OLD = "b" * 40


def base_case():
    return {
        "pr": {"number": 7, "head_sha": HEAD, "title": "fix: thing", "state": "open", "draft": False,
               "labels": [], "changed_files": 1, "author": "lane-bot"},
        "files": [{"filename": "src/app.ts", "patch": "+x"}],
        "reviews": [],
        "comments": [{"user": "lane-bot", "created_at": "2026-11-28T10:00:00Z",
                      "body": "REVIEW head %s | sol: APPROVE | reports: reports/r/7-sol.md" % HEAD}],
        "checks": [{"name": "test", "status": "completed", "conclusion": "success", "app": "github-actions"}],
        "statuses": [],
    }


def with_content(files):
    """Fixture default: a file with a patch and no explicit content reads at the head as its added lines.
    Set "content" to give the whole file, or "unreadable": true for a file that cannot be read or decoded."""
    out = []
    for f in files:
        f = dict(f)
        if f.pop("unreadable", False):
            f.pop("content", None)
        elif "content" not in f and f.get("patch") is not None and f.get("status") != "removed":
            f["content"] = "\n".join(x[1:] for x in f["patch"].splitlines() if x.startswith("+"))
        out.append(f)
    return out


def run(case, policy=None):
    p = policy or apc.load_policy(POLICY)
    return apc.evaluate(p, case["pr"], with_content(case["files"]), case["reviews"], case["comments"],
                        case["checks"], case["statuses"])


def apply_patch(case, patch):
    c = copy.deepcopy(case)
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(c.get(k), dict):
            c[k].update(v)
        else:
            c[k] = v
    if "files" in patch and "changed_files" not in patch.get("pr", {}):
        c["pr"]["changed_files"] = len(c["files"])
    return c


class FixtureCases(unittest.TestCase):
    def test_cases_json(self):
        with open(os.path.join(HERE, "fixtures", "cases.json"), encoding="utf-8") as f:
            cases = json.load(f)
        self.assertGreater(len(cases), 15)
        for case in cases:
            with self.subTest(case["name"]):
                body = json.loads(json.dumps(apply_patch(base_case(), case.get("patch", {})))
                                  .replace("<HEAD>", HEAD).replace("<OLD>", OLD))
                res = run(body)
                self.assertEqual(res["state"], case["expect"], "%s: %s" % (case["name"], res["reasons"]))
                joined = " | ".join(res["reasons"])
                for needle in case.get("reasons_contain", []):
                    self.assertIn(needle, joined, case["name"])
                for cls in case.get("classes", []):
                    self.assertIn(cls, res["classes"], case["name"])


class ParserFailsClosed(unittest.TestCase):
    def bad(self, text, needle=None):
        with self.assertRaises(apc.PolicyError) as cm:
            apc.validate_policy(apc.parse_yaml_subset(text))
        if needle:
            self.assertIn(needle, str(cm.exception))

    def good_text(self):
        with open(POLICY, encoding="utf-8") as f:
            return f.read()

    def test_good_policy_parses(self):
        p = apc.validate_policy(apc.parse_yaml_subset(self.good_text()))
        self.assertEqual([c["name"] for c in p["classes"]][-1], "default")

    def test_tabs_rejected(self):
        self.bad(self.good_text().replace("  owner: [owner-login]", "\towner: [owner-login]"), "tabs")

    def test_unknown_top_key(self):
        self.bad(self.good_text() + "\nautomerge: true\n", "unknown top-level")

    def test_unknown_requirement(self):
        self.bad(self.good_text().replace("      owner: true", "      owner: true\n      skip: true"), "unknown requirement")

    def test_unknown_seat(self):
        self.bad(self.good_text().replace("seats: [sol]\n", "seats: [grok]\n"), "unknown seat")

    def test_ci_cannot_be_switched_off(self):
        self.bad(self.good_text().replace("      any_seats: 1", "      any_seats: 1\n      ci: false"), "ci cannot")

    def test_class_must_require_something(self):
        self.bad(self.good_text().replace("      any_seats: 1", "      fable: true"), "must require")

    def test_alias_and_anchor_rejected(self):
        self.bad(self.good_text().replace("lane: test0000", "lane: &x test0000"), "unsupported")

    def test_yes_no_ambiguous(self):
        self.bad(self.good_text().replace("fleet_stand_in: true", "fleet_stand_in: yes"), "ambiguous")

    def test_duplicate_key(self):
        self.bad(self.good_text() + "version: 1\n", "duplicate")

    def test_bad_version(self):
        self.bad(self.good_text().replace("version: 1", "version: 2"), "version")

    def test_bad_indent(self):
        self.bad(self.good_text().replace("  lane: [lane-bot]", "   lane: [lane-bot]"))

    def test_empty(self):
        self.bad("# nothing\n", "empty")

    def test_block_scalar_rejected(self):
        self.bad(self.good_text().replace('purpose: "Existing lane rule: Sol plus green CI."', "purpose: |"))

    def test_bad_regex(self):
        self.bad(self.good_text().replace("titles: ['^release\\b']", "titles: ['(']"), "bad regex")

    def test_default_class_must_exist(self):
        self.bad(self.good_text().replace("default_class: default", "default_class: nope"), "default_class")


class FailClosedEvaluation(unittest.TestCase):
    def test_unclassified_path_without_default(self):
        p = apc.load_policy(POLICY)
        p["classes"] = [c for c in p["classes"] if c["name"] != "default"]
        p.pop("default_class")
        res = run(base_case(), p)
        self.assertEqual(res["state"], "failure")
        self.assertIn("unclassified path: src/app.ts", res["reasons"])

    def test_cli_policy_error_is_failure(self):
        with tempfile.TemporaryDirectory() as d:
            pol = os.path.join(d, "p.yml")
            with open(pol, "w") as f:
                f.write("version: 1\nrepo: [broken\n")
            fx = os.path.join(d, "fx.json")
            with open(fx, "w") as f:
                c = base_case()
                c["files"] = with_content(c["files"])  # offline fixtures carry the whole file as "content"
                json.dump(c, f)
            r = subprocess.run([sys.executable, os.path.join(HERE, "approval_policy_check.py"),
                                "--fixture", fx, "--policy", pol], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("policy error", r.stdout)
            r = subprocess.run([sys.executable, os.path.join(HERE, "approval_policy_check.py"),
                                "--validate", pol], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)

    def test_cli_fixture_success(self):
        with tempfile.TemporaryDirectory() as d:
            fx = os.path.join(d, "fx.json")
            with open(fx, "w") as f:
                c = base_case()
                c["files"] = with_content(c["files"])  # offline fixtures carry the whole file as "content"
                json.dump(c, f)
            r = subprocess.run([sys.executable, os.path.join(HERE, "approval_policy_check.py"),
                                "--fixture", fx, "--policy", POLICY], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_description_fits_status_limit(self):
        c = apply_patch(base_case(), {"files": [{"filename": "f%d/x.ts" % i} for i in range(1)],
                                       "comments": [], "checks": []})
        res = run(c)
        self.assertLessEqual(len(apc.describe(res)), 140)


class RequiredCI(unittest.TestCase):
    def pol(self):
        p = apc.load_policy(POLICY)
        p["ci"]["required"] = ["test"]
        p["ci"]["required_unless_only"] = ["docs-tests"]
        return p

    def chk(self, **kw):
        c = {"name": "test", "status": "completed", "conclusion": "success", "id": 1, "suite": 10,
             "app": "github-actions"}
        c.update(kw)
        return c

    def test_required_green(self):
        c = apply_patch(base_case(), {"checks": [self.chk()]})
        self.assertEqual(run(c, self.pol())["state"], "success")

    def test_required_missing_is_pending_not_green(self):
        c = apply_patch(base_case(), {"checks": [self.chk(name="lint")]})
        res = run(c, self.pol())
        self.assertEqual(res["state"], "pending")
        self.assertIn("test (required, not reported by github-actions)", " ".join(res["reasons"]))

    def test_required_from_other_app_does_not_count(self):
        c = apply_patch(base_case(), {"checks": [self.chk(app="some-other-app")]})
        self.assertNotEqual(run(c, self.pol())["state"], "success")

    def test_required_skipped_is_not_success(self):
        c = apply_patch(base_case(), {"checks": [self.chk(conclusion="skipped")]})
        self.assertEqual(run(c, self.pol())["state"], "failure")

    def test_docs_only_waives_required_and_presence(self):
        c = apply_patch(base_case(), {"files": [{"filename": "docs/a.md", "patch": "+x"}], "checks": []})
        self.assertEqual(run(c, self.pol())["state"], "success")

    def test_rerun_replaces_only_its_own_attempt(self):
        c = apply_patch(base_case(), {"checks": [self.chk(conclusion="failure", id=1), self.chk(id=2)]})
        self.assertEqual(run(c, self.pol())["state"], "success")

    def test_same_name_in_two_suites_both_count(self):
        c = apply_patch(base_case(), {"checks": [self.chk(id=2, suite=10),
                                                  self.chk(id=1, suite=11, conclusion="failure")]})
        self.assertEqual(run(c, self.pol())["state"], "failure")


class OneSeatStandIns(unittest.TestCase):
    """DECISIONS 2026-11-28 12:10Z Q2: on one-seat lanes only a Tars or Case formal APPROVE fills a seat."""
    def pol(self):
        p = apc.load_policy(POLICY)
        p["stand_in_logins"] = ["TARSDrakon", "CASE-Drakon"]
        p["stand_in_formal_only"] = True
        return p

    def rv(self, user, commit=HEAD):
        return {"user": user, "state": "APPROVED", "commit_id": commit, "submitted_at": "2026-11-28T09:00:00Z"}

    def test_case_formal_fills(self):
        c = apply_patch(base_case(), {"comments": [], "reviews": [self.rv("CASE-Drakon")]})
        self.assertEqual(run(c, self.pol())["state"], "success")

    def test_case_comment_does_not_fill(self):
        c = apply_patch(base_case(), {"comments": [{"user": "CASE-Drakon", "created_at": "t", "body": "x: APPROVE at %s" % HEAD}]})
        self.assertEqual(run(c, self.pol())["state"], "failure")

    def test_veronica_formal_does_not_fill(self):
        c = apply_patch(base_case(), {"comments": [], "reviews": [self.rv("Veronica-Drakon")]})
        p = self.pol()
        p["trusted"]["fleet"].append("Veronica-Drakon")
        self.assertEqual(run(c, p)["state"], "failure")

    def test_veronica_block_still_blocks(self):
        p = self.pol()
        p["trusted"]["fleet"].append("Veronica-Drakon")
        c = apply_patch(base_case(), {"reviews": [{"user": "Veronica-Drakon", "state": "CHANGES_REQUESTED",
                                                    "commit_id": HEAD, "submitted_at": "2026-11-28T09:00:00Z"}]})
        self.assertIn("Veronica-Drakon CHANGES_REQUESTED", " ".join(run(c, p)["reasons"]))

    def test_owner_formal_still_fills(self):
        c = apply_patch(base_case(), {"comments": [], "reviews": [self.rv("owner-login")]})
        self.assertEqual(run(c, self.pol())["state"], "success")

    def test_stand_in_logins_must_be_fleet(self):
        p = apc.load_policy(POLICY)
        p["stand_in_logins"] = ["stranger"]
        with self.assertRaises(apc.PolicyError):
            apc.validate_policy(p)


class QuotesAndEdits(unittest.TestCase):
    def test_longer_fence_not_closed_by_shorter(self):
        body = "````\n```\nREVIEW head %s | sol: APPROVE\n```\n````" % HEAD
        self.assertNotIn("REVIEW", apc.strip_quoted(body))

    def test_unclosed_fence_hides_rest(self):
        self.assertEqual(apc.strip_quoted("ok\n~~~\nREVIEW head x"), "ok")

    def test_fleet_first_physical_line_quoted_is_not_approval(self):
        c = apply_patch(base_case(), {"comments": [{"user": "TARSDrakon", "created_at": "t",
                                                    "body": "> APPROVE at %s\nquoting Sol" % HEAD}]})
        self.assertEqual(run(c)["state"], "failure")

    def test_edited_withdrawal_wins_over_later_created_approval(self):
        c = apply_patch(base_case(), {"comments": [
            {"user": "lane-bot", "created_at": "2026-11-28T10:00:00Z", "body": "REVIEW head %s | sol: APPROVE | reports: reports/r/sol.md" % HEAD},
            {"user": "CASE-Drakon", "created_at": "2026-11-28T09:00:00Z", "updated_at": "2026-11-28T12:00:00Z",
             "body": "CHANGES REQUESTED: withdrawn"},
            {"user": "CASE-Drakon", "created_at": "2026-11-28T11:00:00Z", "body": "x: APPROVE at %s" % HEAD}]})
        self.assertIn("CASE-Drakon comment CHANGES_REQUESTED", " ".join(run(c)["reasons"]))


class PathWaiver(unittest.TestCase):
    def test_all_files_ci_ignored_waives_required(self):
        p = apc.load_policy(POLICY)
        p["ci"]["required"] = ["test"]
        p["ci"]["required_unless_all_paths"] = ["**/*.md", "/LICENSE"]
        c = apply_patch(base_case(), {"files": [{"filename": "CLAUDE.md", "patch": "+x"}], "checks": [],
                                      "comments": [{"user": "lane-bot", "created_at": "t", "body":
                                                    "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/r/sol.md, reports/r/opus.md" % HEAD},
                                                   {"user": "lane-bot", "created_at": "u", "body":
                                                    "FABLE GREEN-LIGHT head %s | decision: MERGE | ref: reports/fable-greenlights/x.md" % HEAD}]})
        self.assertEqual(run(c, p)["state"], "success")
        c2 = apply_patch(c, {"files": [{"filename": "CLAUDE.md", "patch": "+x"}, {"filename": "src/a.ts", "patch": "+x"}]})
        self.assertNotEqual(run(c2, p)["state"], "success")


class CIPresence(unittest.TestCase):
    def test_other_app_or_skipped_check_is_not_ci_presence(self):
        for chk in ({"name": "external", "app": "some-other-app", "status": "completed", "conclusion": "success"},
                    {"name": "x", "app": "github-actions", "status": "completed", "conclusion": "skipped"}):
            c = apply_patch(base_case(), {"checks": [chk]})
            self.assertIn("no CI result on head", " ".join(run(c)["reasons"]))

    def test_status_context_alone_is_not_ci_presence(self):
        c = apply_patch(base_case(), {"checks": [], "statuses": [{"context": "ci/x", "state": "success"}]})
        self.assertIn("no CI result on head", " ".join(run(c)["reasons"]))


class PriceContent(unittest.TestCase):
    """The generated policies' price patterns (owner-only content), checked against real-shaped lines."""
    def test_generated_price_patterns(self):
        import glob
        pols = sorted(glob.glob(os.path.join(HERE, "..", "approval-policy.yml")) +
                      glob.glob(os.path.join(HERE, "approval-policy.yml")) +
                      glob.glob(os.path.join(HERE, "policies", "*.yml")))
        if not pols:
            self.skipTest("no generated policy next to the tests")
        p = apc.load_policy(pols[0])
        for line, hit in [('    "price_monthly": 29,', True), ('"unit_amount": 2900', True),
                          ("const CUSTOMIZER_PRICE_GBP_PENCE = 2000;", True), ("price: '\u00a312'", True),
                          ("const PRICE_LABEL = 'Pro plan'", False), ("show_price = True", False)]:
            got = bool(apc.content_hits(p, [{"filename": "src/x.py", "patch": "+" + line, "content": line}]).get("owner-only"))
            self.assertEqual(got, hit, line)


class Globs(unittest.TestCase):
    def m(self, pat, path):
        return bool(apc.glob_to_regex(pat).match(path))

    def test_globs(self):
        self.assertTrue(self.m("**/*.md", "README.md"))
        self.assertTrue(self.m("**/*.md", "a/b/c.md"))
        self.assertTrue(self.m(".github/**", ".github/workflows/ci.yml"))
        self.assertFalse(self.m(".github/**", "x/.github/workflows/ci.yml"))
        self.assertTrue(self.m("CODEOWNERS", "docs/CODEOWNERS"))
        self.assertTrue(self.m("/CLAUDE.md", "CLAUDE.md"))
        self.assertFalse(self.m("/CLAUDE.md", "pkg/CLAUDE.md"))
        self.assertTrue(self.m("src/auth/**", "src/auth/a/b.ts"))
        self.assertFalse(self.m("src/auth/**", "src/authx/b.ts"))
        self.assertTrue(self.m("**/*crypto*", "src/lib/webcrypto.ts"))
        self.assertTrue(self.m("lefthook*", "lefthook.yml"))


class PositiveFiltering(unittest.TestCase):
    """F11: positives are filtered by kind before anything supersedes them; only negatives supersede."""
    def test_later_comment_does_not_erase_formal_approve(self):
        p = apc.load_policy(POLICY)
        p["stand_in_logins"] = ["CASE-Drakon"]
        p["stand_in_formal_only"] = True
        c = apply_patch(base_case(), {"comments": [
            {"user": "CASE-Drakon", "created_at": "2026-11-28T11:00:00Z", "body": "x: APPROVE at %s" % HEAD}],
            "reviews": [{"user": "CASE-Drakon", "state": "APPROVED", "commit_id": HEAD,
                         "submitted_at": "2026-11-28T09:00:00Z"}]})
        self.assertEqual(run(c, p)["state"], "success")


class VerdictGrammar(unittest.TestCase):
    def test_table(self):
        h = HEAD
        for body, want in [("APPROVE at %s" % h, ("APPROVE", h)), ("Sol: **APPROVE** at `%s`." % h, ("APPROVE", h)),
                           ("LOOP-REVIEW: APPROVE @%s" % h, ("APPROVE", h)), ("APPROVED at %s\n\nnotes" % h, ("APPROVE", h)),
                           ("APPROVE at %s once CI passes" % h, ("NEGATIVE", "")),
                           ("If green: APPROVE at %s" % h, ("NEGATIVE", "")),
                           ("> APPROVE at %s" % h, ("NEGATIVE", "")), ("LGTM", ("NEGATIVE", "")),
                           ("APPROVE at %s\n> CHANGES REQUESTED earlier" % h, ("NEGATIVE", "")),
                           ("Patrol: deploy blocked on billing, non-blocking nit", None), ("thanks", None),
                           ("BLOCKER: x", ("NEGATIVE", "")), ("do not merge yet", ("NEGATIVE", ""))]:
            self.assertEqual(apc.fleet_verdict(body), want, body)

    def test_globs_span_newlines(self):
        self.assertTrue(apc.glob_to_regex(".github/**").match(".github/a\nb/c.yml"))
        self.assertTrue(apc.glob_to_regex("**/migrations/**").match("x\ny/migrations/1.sql"))


# --------------------------------------------------------------------------- live path, against a fake API
import http.server  # noqa: E402
import re  # noqa: E402
import threading  # noqa: E402

REPO = "Example-Org/example"


class V3Rules(unittest.TestCase):
    """One test per v3 rule (DECISIONS 2026-11-29 08:31Z; threat model: our own agents' mistakes)."""
    REV = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/r/sol.md, reports/r/opus.md" % HEAD
    GATE = "MIGRATION GATE head %s | downgrade: round-trip 0050->0049->0050 ok | backward-compatible: yes | backup: bk-1" % HEAD

    def review(self, user, state, sha, t):
        return {"user": user, "state": state, "commit_id": sha, "submitted_at": t}

    def test_F1_block_stays_until_same_account_approves_exact_head(self):
        neg = self.review("CASE-Drakon", "CHANGES_REQUESTED", HEAD, "2026-11-29T01:00:00Z")
        other = self.review("TARSDrakon", "APPROVED", HEAD, "2026-11-29T02:00:00Z")
        old = self.review("CASE-Drakon", "APPROVED", OLD, "2026-11-29T03:00:00Z")
        c = apply_patch(base_case(), {"reviews": [neg, other, old]})
        self.assertIn("CASE-Drakon CHANGES_REQUESTED", " ".join(run(c)["reasons"]))
        good = self.review("CASE-Drakon", "APPROVED", HEAD, "2026-11-29T04:00:00Z")
        self.assertEqual(run(apply_patch(c, {"reviews": [neg, other, old, good]}))["state"], "success")

    def test_Q3_owner_formal_approve_at_head_clears_older_fleet_blocks_only(self):
        neg = self.review("CASE-Drakon", "CHANGES_REQUESTED", HEAD, "2026-11-29T01:00:00Z")
        cneg = {"user": "TARSDrakon", "created_at": "2026-11-29T01:30:00Z", "body": "Do not merge: bug in x"}
        own = self.review("owner-login", "APPROVED", HEAD, "2026-11-29T02:00:00Z")
        c = apply_patch(base_case(), {"reviews": [neg, own]})
        c["comments"].append(cneg)
        self.assertEqual(run(c)["state"], "success", run(c)["reasons"])
        own_old = self.review("owner-login", "APPROVED", OLD, "2026-11-29T02:00:00Z")
        self.assertEqual(run(apply_patch(c, {"reviews": [neg, own_old]}))["state"], "failure")
        later = self.review("CASE-Drakon", "CHANGES_REQUESTED", HEAD, "2026-11-29T03:00:00Z")
        self.assertIn("CASE-Drakon CHANGES_REQUESTED", " ".join(run(apply_patch(c, {"reviews": [neg, own, later]}))["reasons"]))

    def test_F2_control_character_in_path_is_red(self):
        for name in ("src/a\nb.ts", "src/a\x7fb.ts", "docs/x\t.md"):
            c = apply_patch(base_case(), {"files": [{"filename": name, "patch": "+x"}]})
            res = run(c)
            self.assertEqual(res["state"], "failure", name)
            self.assertIn("unsupported character in path", " ".join(res["reasons"]))

    def test_F3_fable_ref_shape(self):
        def case(ref):
            return apply_patch(base_case(), {"files": [{"filename": ".github/x.yml", "patch": "+x"}], "comments": [
                {"user": "lane-bot", "created_at": "t1", "body": self.REV},
                {"user": "lane-bot", "created_at": "t2",
                 "body": "FABLE GREEN-LIGHT head %s | decision: MERGE | ref: %s" % (HEAD, ref)}]})
        self.assertEqual(run(case("reports/fable-greenlights/sc-1200.md"))["state"], "success")
        for bad in ("notes/fable-greenlights-sc.md", "reports/fable-greenlights/../x.md",
                    "reports/fable-greenlights/sub/x.md", "x/reports/fable-greenlights/a.md"):
            self.assertIn("needs FABLE GREEN-LIGHT", " ".join(run(case(bad))["reasons"]), bad)

    def test_F4_price_scanned_in_the_whole_file_not_only_the_patch(self):
        f = {"filename": "src/plans.py", "patch": "+# copy tweak", "content": "PRO = 'price_ABCDEFGHIJKLMNOP'\n\n# copy tweak\n"}
        res = run(apply_patch(base_case(), {"files": [f]}))
        self.assertEqual(res["state"], "failure")
        self.assertIn("owner-only content in src/plans.py", " ".join(res["reasons"]))
        gone = {"filename": "src/old.py", "status": "removed", "patch": "-PRO = 'price_ABCDEFGHIJKLMNOP'"}
        self.assertIn("owner-only", " ".join(run(apply_patch(base_case(), {"files": [gone]}))["reasons"]))

    def test_F5_undecodable_file_goes_to_the_owner_unless_excluded_by_path(self):
        def loader(_name):
            return b"\xff\xfe".decode("utf-8")
        p = apc.load_policy(POLICY)
        c = base_case()
        c["files"] = [{"filename": "src/blob.bin", "status": "added", "patch": None}]
        res = apc.evaluate(p, c["pr"], c["files"], [], c["comments"], c["checks"], [], loader)
        self.assertIn("cannot read src/blob.bin at the head (UnicodeDecodeError)", " ".join(res["reasons"]))
        self.assertIn("owner-only", " ".join(res["reasons"]))
        c["files"] = [{"filename": "tests/blob.bin", "status": "added", "patch": None}]
        res = apc.evaluate(p, c["pr"], c["files"], [], c["comments"], c["checks"], [], loader)
        self.assertEqual(res["state"], "success", res["reasons"])

    def test_F7_rename_is_scanned_under_both_names(self):
        # content: an exclusion applies only when BOTH names are excluded
        f = {"filename": "tests/plan.py", "previous_filename": "src/plan.py", "status": "renamed",
             "patch": "", "content": "STRIPE_PRICE = 'price_ABCDEFGHIJKLMNOP'\n"}
        self.assertIn("owner-only", " ".join(run(apply_patch(base_case(), {"files": [f]}))["reasons"]))
        # migrations: a file renamed out of migrations/ keeps that class and is read whole
        m = {"filename": "src/old_0050.sql", "previous_filename": "migrations/0050.sql", "status": "renamed",
             "patch": "", "content": "DROP TABLE customers;"}
        res = run(apply_patch(base_case(), {"files": [m], "comments": [
            {"user": "lane-bot", "created_at": "t1", "body": self.REV},
            {"user": "lane-bot", "created_at": "t2", "body": self.GATE}]}))
        self.assertIn("migrations", res["classes"])
        self.assertIn("destructive migration src/old_0050.sql", " ".join(res["reasons"]))

    def test_Q2_migration_takes_panel_plus_gate_and_destructive_forward_is_owner(self):
        mig = "from alembic import op\n\ndef upgrade():\n    op.add_column('t', 'c')\n\n" \
              "def downgrade():\n    op.drop_column('t', 'c')\n"
        f = {"filename": "migrations/versions/0050.py", "patch": "+x", "content": mig}
        panel = {"user": "lane-bot", "created_at": "t1", "body": self.REV}
        res = run(apply_patch(base_case(), {"files": [f], "comments": [panel]}))
        self.assertIn("needs MIGRATION GATE", " ".join(res["reasons"]))
        self.assertNotIn("owner-only", " ".join(res["reasons"]))
        gate = {"user": "lane-bot", "created_at": "t2", "body": self.GATE}
        self.assertEqual(run(apply_patch(base_case(), {"files": [f], "comments": [panel, gate]}))["state"], "success")
        f2 = dict(f, content=mig.replace("op.add_column('t', 'c')", "op.execute('TRUNCATE customers')\n    op.drop_table('x')"))
        res = run(apply_patch(base_case(), {"files": [f2], "comments": [panel, gate]}))
        self.assertIn("destructive migration", " ".join(res["reasons"]))
        self.assertIn("owner-only", " ".join(res["reasons"]))

    def test_Q4_opener_may_post_seat_lines_that_cite_reports(self):
        c = base_case()  # the author lane-bot posts the REVIEW line, citing reports: -> counts
        self.assertEqual(c["pr"]["author"], "lane-bot")
        self.assertEqual(run(c)["state"], "success")
        for line in ("REVIEW head %s | sol: APPROVE" % HEAD, "REVIEW head %s | sol: APPROVE | reports: none" % HEAD,
                     "REVIEW head %s | sol: APPROVE | reports:" % HEAD):
            c2 = apply_patch(c, {"comments": [{"user": "lane-bot", "created_at": "t", "body": line}]})
            self.assertIn("needs APPROVE at aaaaaaa from seat(s): sol", " ".join(run(c2)["reasons"]), line)

    def test_r2_modified_file_without_patch_is_unknown_for_prices(self):
        # Sol r1 F1: GitHub omits the patch for a large diff, so removed price lines cannot be seen
        f = {"filename": "src/plans.py", "status": "modified", "patch": None, "content": "# pricing removed\n"}
        res = run(apply_patch(base_case(), {"files": [f]}))
        self.assertIn("no patch for src/plans.py: removed lines not checked", " ".join(res["reasons"]))
        self.assertIn("owner-only", " ".join(res["reasons"]))
        pure = {"filename": "src/b.py", "previous_filename": "src/a.py", "status": "renamed", "changes": 0,
                "patch": None, "content": "x = 1\n"}
        self.assertEqual(run(apply_patch(base_case(), {"files": [pure]}))["state"], "success")

    def test_r2_downgrade_inside_a_string_or_twice_is_unknown(self):
        # Sol r1 F3: a docstring line "def downgrade():" must not hide the real forward code
        mig = 'def upgrade():\n    """Rollback example:\ndef downgrade():\n    pass\n    """\n' \
              "    op.drop_table('customers')\n\ndef downgrade():\n    pass\n"
        f = {"filename": "migrations/versions/0051.py", "patch": "+x", "content": mig}
        res = run(apply_patch(base_case(), {"files": [f], "comments": [
            {"user": "lane-bot", "created_at": "t1", "body": self.REV},
            {"user": "lane-bot", "created_at": "t2", "body": self.GATE}]}))
        self.assertIn("owner-only", " ".join(res["reasons"]))
        one = 'def upgrade():\n    """see def downgrade below"""\n    pass\n\ndef downgrade():\n    pass\n'
        res = run(apply_patch(base_case(), {"files": [dict(f, content=one)], "comments": [
            {"user": "lane-bot", "created_at": "t1", "body": self.REV},
            {"user": "lane-bot", "created_at": "t2", "body": self.GATE}]}))
        self.assertIn("mentions downgrade inside a string", " ".join(res["reasons"]))

    def test_r2_every_generated_policy_puts_alembic_in_migrations(self):
        # Sol r1 F2: an Alembic tree is the migrations class in every repo, never the default class
        import glob
        pols = sorted(glob.glob(os.path.join(HERE, "policies", "*.yml")) +
                      glob.glob(os.path.join(HERE, "..", "approval-policy.yml")))
        if not pols:
            self.skipTest("no generated policy next to the tests")
        for path in pols:
            p = apc.load_policy(path)
            per_file, _lvl, _pr = apc.classify(p, {"labels": [], "title": "x"},
                                               [{"filename": "alembic/versions/0050_x.py"}])
            self.assertIn("migrations", per_file["alembic/versions/0050_x.py"], path)

    def test_unknown_file_count_is_red(self):
        c = apply_patch(base_case(), {"pr": {"changed_files": 3001}})
        self.assertIn("file list truncated", " ".join(run(c)["reasons"]))


class V31Rules(unittest.TestCase):
    """v3.1 (SCI#276; Fable reports/fable-greenlights/approval-policy-v3-1-20261129.md): renames and copies are
    classified by BOTH names and are never docs/tests-only; the CI waiver needs every name; f-strings; exact seats."""
    REV = V3Rules.REV
    GATE = V3Rules.GATE

    @staticmethod
    def sci_like():
        """policy-basic with ShieldCortex-internal's CI waiver (self-contained: runs in every repo copy)."""
        p = apc.load_policy(POLICY)
        p["ci"]["required"] = ["Typecheck + tests"]
        p["ci"]["required_unless_all_paths"] = ["**/*.md", "docs/**", "/LICENSE", ".github/ISSUE_TEMPLATE/**"]
        return apc.validate_policy(p)

    def cls(self, f, policy=None):
        p = policy or apc.load_policy(POLICY)
        per_file, _lvl, problems = apc.classify(p, {"labels": [], "title": "x"}, [f])
        return per_file[f["filename"]], problems

    def test_rename_code_into_tests_or_docs_keeps_default(self):
        for new in ("tests/foo.test.ts", "docs/core.md"):
            for st in ("renamed", "copied"):
                f = {"filename": new, "previous_filename": "src/core/foo.ts", "status": st}
                got, problems = self.cls(f)
                self.assertIn("default", got, (new, st))
                self.assertIn("docs-tests", got, (new, st))
                self.assertEqual(problems, [])
                res = run(apply_patch(base_case(), {"files": [dict(f, patch="", changes=0, content="x\n")],
                                                    "comments": []}))
                self.assertIn("default", res["classes"], (new, st))
                self.assertIn("needs APPROVE at aaaaaaa from seat(s): sol", " ".join(res["reasons"]), (new, st))

    def test_rename_out_of_tests_or_docs_keeps_default(self):
        for old in ("tests/foo.test.ts", "docs/core.md"):
            got, _p = self.cls({"filename": "src/core/foo.ts", "previous_filename": old, "status": "renamed"})
            self.assertIn("default", got, old)

    def test_rename_within_docs_is_still_not_docs_only(self):
        got, _p = self.cls({"filename": "docs/b.md", "previous_filename": "docs/a.md", "status": "renamed"})
        self.assertIn("default", got)
        # an unchanged docs file alone is still docs-only
        got, _p = self.cls({"filename": "docs/b.md", "status": "modified"})
        self.assertEqual(got, ["docs-tests"])

    def test_rename_takes_the_stricter_class_of_either_name(self):
        got, _p = self.cls({"filename": "tests/auth_test.py", "previous_filename": "src/auth/login.py",
                            "status": "renamed"})
        self.assertIn("security", got)
        got, _p = self.cls({"filename": "src/auth/login.py", "previous_filename": "tests/auth_test.py",
                            "status": "copied"})
        self.assertIn("security", got)

    def test_excludes_apply_per_name(self):
        p = apc.load_policy(POLICY)
        # .env -> .env.example: the old name is a credentials file, its own name is not excluded
        got, _p = self.cls({"filename": "config/.env.example", "previous_filename": "config/.env",
                            "status": "renamed"}, p)
        self.assertIn("owner-only", got)
        # .env.example -> src/x: neither name is an owner-only path once each name's excludes apply
        got, _p = self.cls({"filename": "src/x.ts", "previous_filename": "config/.env.example",
                            "status": "renamed"}, p)
        self.assertNotIn("owner-only", got)
        self.assertIn("default", got)

    def test_move_without_old_name_or_default_is_red(self):
        _got, problems = self.cls({"filename": "docs/x.md", "status": "renamed"})
        self.assertIn("renamed file without its old name: docs/x.md", " ".join(problems))
        p = apc.load_policy(POLICY)
        p["default_class"] = None
        p["classes"] = [c for c in p["classes"] if c["name"] != "default"]
        _got, problems = self.cls({"filename": "docs/x.md", "previous_filename": "src/x.ts", "status": "renamed"}, p)
        joined = " ".join(problems)
        self.assertIn("unclassified path: src/x.ts", joined)
        self.assertIn("no default class matches it: docs/x.md", joined)

    def test_sci_rename_into_docs_does_not_waive_ci(self):
        p = self.sci_like()
        moved = [{"filename": "docs/notes.md", "previous_filename": "src/importer.ts", "status": "renamed"}]
        ok, msg = apc.ci_state(p, [], [], ["docs", "default"], moved)
        self.assertFalse(ok)
        self.assertIn("Typecheck + tests (required, not reported", msg)
        # a skipped CI run (GitHub's paths-ignore) is not success either
        skipped = [{"name": "Typecheck + tests", "status": "completed", "conclusion": "skipped", "app": "github-actions"}]
        self.assertFalse(apc.ci_state(p, skipped, [], ["docs", "default"], moved)[0])
        # the reverse direction too
        rev = [{"filename": "src/importer.ts", "previous_filename": "docs/notes.md", "status": "renamed"}]
        self.assertFalse(apc.ci_state(p, [], [], ["docs", "default"], rev)[0])
        # every name docs: the waiver still mirrors paths-ignore
        both = [{"filename": "docs/b.md", "previous_filename": "docs/a.md", "status": "renamed"}]
        self.assertTrue(apc.ci_state(p, [], [], ["docs", "default"], both)[0])
        plain = [{"filename": "docs/notes.md", "status": "modified"}]
        self.assertTrue(apc.ci_state(p, [], [], ["docs"], plain)[0])

    def test_class_waiver_never_applies_to_a_move(self):
        p = apc.load_policy(POLICY)
        p["ci"]["required_unless_only"] = ["docs-tests"]
        moved = [{"filename": "docs/a.md", "previous_filename": "docs/b.md", "status": "renamed"}]
        self.assertFalse(apc.ci_state(p, [], [], ["docs-tests"], moved)[0])
        self.assertTrue(apc.ci_state(p, [], [], ["docs-tests"], [{"filename": "docs/a.md"}])[0])

    def test_end_to_end_sci_rename_into_docs_needs_full_panel_and_ci(self):
        p = self.sci_like()
        c = base_case()
        c["files"] = [{"filename": "docs/notes.md", "previous_filename": "src/importer.ts", "status": "renamed",
                       "changes": 0, "patch": None, "content": "notes\n"}]
        c["checks"] = []
        c["comments"] = []
        res = apc.evaluate(p, c["pr"], c["files"], [], c["comments"], [], [])
        joined = " ".join(res["reasons"])
        self.assertEqual(res["state"], "failure")
        self.assertIn("default", res["classes"])
        self.assertIn("from seat(s): sol", joined)
        self.assertIn("Typecheck + tests", joined)
        # with the seat and CI evidenced it goes green: the rule adds requirements, it does not wedge the PR
        c["comments"] = [{"user": "lane-bot", "created_at": "t", "body": "REVIEW head %s | sol: APPROVE | reports: reports/r/sol.md" % HEAD}]
        ci = [{"name": "Typecheck + tests", "status": "completed", "conclusion": "success", "app": "github-actions"}]
        res = apc.evaluate(p, c["pr"], c["files"], [], c["comments"], ci, [])
        self.assertEqual(res["state"], "success", res["reasons"])

    def test_fstring_downgrade_is_unknown(self):
        mig = 'def run():\n    sql = f"""\ndef downgrade():\n    pass\n    """\n    conn.execute("DROP TABLE customers")\n'
        text, why = apc.without_python_downgrade("migrations/versions/0052.py", mig)
        self.assertIsNone(text)
        self.assertIn("downgrade", why)
        f = {"filename": "migrations/versions/0052.py", "patch": "+x", "content": mig}
        res = run(apply_patch(base_case(), {"files": [f], "comments": [
            {"user": "lane-bot", "created_at": "t1", "body": self.REV},
            {"user": "lane-bot", "created_at": "t2", "body": self.GATE}]}))
        self.assertIn("owner-only", " ".join(res["reasons"]))
        one_line = 'def upgrade():\n    x = f"see downgrade {1}"\n\ndef downgrade():\n    pass\n'
        self.assertIn("inside a string", apc.without_python_downgrade("m.py", one_line)[1])

    def test_comment_mentioning_downgrade_outside_its_def_is_unknown(self):
        text, why = apc.without_python_downgrade("m.py", "def upgrade():\n    pass\n# downgrade intentionally omitted\n")
        self.assertIsNone(text)
        self.assertIn("refers to downgrade outside its def", why)
        text, why = apc.without_python_downgrade("m.py", "def upgrade():\n    pass  # see downgrade\n")
        self.assertIsNone(text)
        # a comment inside the downgrade block is part of that block
        ok = "def upgrade():\n    op.add_column('t', 'c')\n\ndef downgrade():\n    # undo the downgrade-safe add\n" \
             "    op.drop_column('t', 'c')\n"
        text, why = apc.without_python_downgrade("m.py", ok)
        self.assertIsNone(why)
        self.assertNotIn("drop_column", text)

    def test_r1_comment_after_the_downgrade_body_is_unknown(self):
        # Sol F1 / Daybreak F1 / Grok F1: comments the block heuristic used to swallow
        w = apc.without_python_downgrade
        for mig in ('def upgrade():\n    pass\n\ndef downgrade():\n    pass\n\n# downgrade intentionally omitted elsewhere\n',
                    'def upgrade():\n    pass\n\ndef downgrade():\n    pass\n# downgrade intentionally omitted\n',
                    'def upgrade():\n    op.add_column("t", "c")\n\ndef downgrade():\n    op.drop_column("t", "c")\n'
                    '# downgrade does not restore existing rows\n',
                    'def upgrade():\n    op.add_column("t", "c")\n\ndef downgrade():\n    op.drop_column("t", "c")\n'
                    ' # downgrade cannot restore rows\n',
                    'def upgrade():\n    op.add_column("t", "c")\n# Downgrade intentionally omitted\n',
                    '# DOWNGRADE: none\ndef upgrade():\n    pass\n'):
            text, why = w("m.py", mig)
            self.assertIsNone(text, mig)
            self.assertIn("downgrade", why, mig)
        f = {"filename": "migrations/versions/0001_x.py", "patch": "+x", "content":
             'def upgrade():\n    op.add_column("t", "c")\n\ndef downgrade():\n    op.drop_column("t", "c")\n'
             '# downgrade does not restore existing rows\n'}
        res = run(apply_patch(base_case(), {"files": [f], "comments": [
            {"user": "lane-bot", "created_at": "t1", "body": self.REV},
            {"user": "lane-bot", "created_at": "t2", "body": self.GATE}]}))
        self.assertIn("owner-only", " ".join(res["reasons"]))

    def test_r1_comments_inside_the_downgrade_body_and_alembic_template_pass(self):
        w = apc.without_python_downgrade
        alembic = ('"""add c\n\nRevision ID: 0050\nRevises: 0049\n"""\nfrom alembic import op\n\n'
                   'revision = "0050"\ndown_revision = "0049"\n\n\n'
                   'def upgrade() -> None:\n    """Upgrade schema."""\n'
                   '    # ### commands auto generated by Alembic - please adjust! ###\n'
                   '    op.add_column("t", sa.Column("c", sa.Integer()))\n    # ### end Alembic commands ###\n\n\n'
                   'def downgrade() -> None:\n    """Downgrade schema."""\n'
                   '    # ### commands auto generated by Alembic - please adjust! ###\n'
                   '    # downgrade: drop the new column\n'
                   '    op.drop_column("t", "c")  # Downgrade step\n    # ### end Alembic commands ###\n')
        text, why = w("migrations/versions/0050.py", alembic)
        self.assertIsNone(why)
        self.assertNotIn("drop_column", text)
        self.assertIn("add_column", text)

    def test_r1_def_line_default_argument_is_scanned(self):
        # Opus F1: the def line runs at import, so it stays in the scanned text
        text, why = apc.without_python_downgrade(
            "m.py", 'def upgrade():\n    pass\n\ndef downgrade(x=op.drop_table("customers")):\n    pass\n')
        self.assertIsNone(why)
        self.assertIn("drop_table", text)

    def test_r1_copies_through_ci_state_and_whole_file_read(self):
        # Opus F5 / F3: copies take the same CI path; a move without a status is still read whole
        p = self.sci_like()
        cp = [{"filename": "docs/notes.md", "previous_filename": "src/importer.ts", "status": "copied"}]
        self.assertFalse(apc.ci_state(p, [], [], ["docs", "default"], cp)[0])
        p2 = apc.load_policy(POLICY)
        p2["ci"]["required_unless_only"] = ["docs-tests"]
        cp2 = [{"filename": "docs/a.md", "previous_filename": "docs/b.md", "status": "copied"}]
        self.assertFalse(apc.ci_state(p2, [], [], ["docs-tests"], cp2)[0])
        m = {"filename": "src/old_0050.sql", "previous_filename": "migrations/0050.sql",
             "patch": "", "content": "DROP TABLE customers;"}
        res = run(apply_patch(base_case(), {"files": [m], "comments": [
            {"user": "lane-bot", "created_at": "t1", "body": self.REV},
            {"user": "lane-bot", "created_at": "t2", "body": self.GATE}]}))
        self.assertIn("destructive migration src/old_0050.sql", " ".join(res["reasons"]))

    def test_r2_multiline_downgrade_signature_is_scanned(self):
        # Sol F1 / Daybreak F1 / Opus F1 (r2): default arguments on continuation lines run at import
        w = apc.without_python_downgrade
        mig = 'def upgrade():\n    pass\n\ndef downgrade(\n    x=op.drop_table("customers"),\n):\n    pass\n'
        text, why = w("m.py", mig)
        self.assertIsNone(why)
        self.assertIn("drop_table", text)
        f = {"filename": "migrations/versions/0060.py", "patch": "+x", "content": mig}
        res = run(apply_patch(base_case(), {"files": [f], "comments": [
            {"user": "lane-bot", "created_at": "t1", "body": self.REV},
            {"user": "lane-bot", "created_at": "t2", "body": self.GATE}]}))
        self.assertIn("destructive migration", " ".join(res["reasons"]))
        # Grok F1 (r2): a backslash continuation of the signature too
        text, why = w("m.py", 'def upgrade():\n    pass\n\ndef downgrade(x=\\\n    op.drop_table("customers")):\n    pass\n')
        self.assertIsNone(why)
        self.assertIn("drop_table", text)
        # a comment inside the signature is not in the body
        text, why = w("m.py", 'def upgrade():\n    pass\n\ndef downgrade(\n    # Downgrade intentionally omitted\n'
                              '    x=None,\n):\n    pass\n')
        self.assertIsNone(text)
        # an annotated one-line header with a colon inside the brackets still ends at the right colon
        text, why = w("m.py", 'def upgrade():\n    pass\n\ndef downgrade(x: int = 1) -> dict[str, int]:\n'
                              '    op.drop_column("t", "c")\n')
        self.assertIsNone(why)
        self.assertNotIn("drop_column", text)

    def test_r2_line_numbers_agree_with_tokenize(self):
        # Opus F2 (r2): \x0c or   before the def must not shift comment rows into the body
        w = apc.without_python_downgrade
        for pre in ("\x0c\n", 'S = "a b"\n'):
            for tail in ('x = 1  # Downgrade cannot restore rows\n', '    # Downgrade cannot restore rows\n'):
                mig = pre + 'def upgrade():\n    op.add_column("t","c")\n\ndef downgrade():\n    op.drop_column("t","c")\n' + tail
                text, why = w("m.py", mig)
                self.assertIsNone(text, repr(mig))

    def test_r2_default_class_excludes_apply(self):
        # Sol F2 / Daybreak F2 (r2)
        p = apc.load_policy(POLICY)
        for c in p["classes"]:
            if c["name"] == "default":
                c["exclude_paths"] = ["vendor/**", "src/**"]
        got, problems = self.cls({"filename": "vendor/x.py", "status": "modified"}, p)
        self.assertEqual(got, [])
        self.assertIn("unclassified path: vendor/x.py", " ".join(problems))
        got, problems = self.cls({"filename": "docs/new.md", "previous_filename": "src/old.ts", "status": "renamed"}, p)
        joined = " ".join(problems)
        self.assertIn("unclassified path: src/old.ts", joined)

    def test_r2_pure_copy_is_not_a_missing_patch(self):
        # Opus F5 (r2): a copy with no changes and no patch is read at the head, not "removed lines not checked"
        f = {"filename": "src/b.py", "previous_filename": "src/a.py", "status": "copied", "changes": 0,
             "patch": None, "content": "x = 1\n"}
        self.assertEqual(run(apply_patch(base_case(), {"files": [f]}))["state"], "success")
        f2 = dict(f, content="PRO = 'price_ABCDEFGHIJKLMNOP'\n")
        self.assertIn("owner-only", " ".join(run(apply_patch(base_case(), {"files": [f2]}))["reasons"]))

    def test_seat_match_is_exact(self):
        seats = apc.load_policy(POLICY)["seats"]
        for lab in ("not-sol", "x/sol", "openai/sol", "notsol", "sol2", "unsolicited"):
            self.assertIsNone(apc.seat_of(lab, seats), lab)
        for lab in ("sol", " SOL ", "gpt-6.2-sol", "Opus", "claude-opus-5-5"):
            self.assertIsNotNone(apc.seat_of(lab, seats), lab)
        c = apply_patch(base_case(), {"comments": [{"user": "lane-bot", "created_at": "t",
                                                    "body": "REVIEW head %s | not-sol: APPROVE | reports: reports/r/x.md" % HEAD}]})
        self.assertIn("from seat(s): sol", " ".join(run(c)["reasons"]))


def shipped_policy_path():
    """This repo's own policy: next to the tests in the selftest job, one level up in the checkout."""
    for p in (os.path.join(HERE, "approval-policy.yml"), os.path.join(HERE, "..", "approval-policy.yml")):
        if os.path.exists(p):
            return p
    raise AssertionError("approval-policy.yml not found next to the tests or one level up")


class V32Rules(unittest.TestCase):
    """SCI#277 (TARS on ShieldCortex#1193, comment 7258214892): (a) a seat's CHANGES_REQUESTED stays blocking
    until a qualifying later APPROVE; (b) each seat APPROVE is bound to its own report; (c) `release: vX.Y.Z`."""
    T1, T2, T3, T4 = "2026-12-01T01:00:00Z", "2026-12-01T02:00:00Z", "2026-12-01T03:00:00Z", "2026-12-01T04:00:00Z"

    def line(self, t, body, user="lane-bot"):
        return {"user": user, "created_at": t, "body": body}

    def tars_formal(self, t=None):  # a fleet stand-in that would fill the sol seat (fleet_stand_in: true)
        return {"user": "TARSDrakon", "state": "APPROVED", "commit_id": HEAD, "submitted_at": t or self.T3}

    def reasons(self, c, policy=None):
        return " | ".join(run(c, policy)["reasons"])

    # (a) ------------------------------------------------------------------------------------------------
    def test_a1_seat_change_request_on_an_older_head_still_blocks(self):
        c = apply_patch(base_case(), {"comments": [
            self.line(self.T1, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol.md" % OLD)],
            "reviews": [self.tars_formal()]})
        res = run(c)
        self.assertEqual(res["state"], "failure", res["reasons"])
        self.assertIn("seat sol CHANGES_REQUESTED at bbbbbbb", " | ".join(res["reasons"]))

    def test_a2_qualifying_later_approve_at_head_clears_it(self):
        c = apply_patch(base_case(), {"comments": [
            self.line(self.T1, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol.md" % OLD),
            self.line(self.T2, "REVIEW head %s | sol: APPROVE | reports: reports/r/sol-r2.md" % HEAD)]})
        self.assertEqual(run(c)["state"], "success", run(c)["reasons"])

    def test_a3_approve_without_its_own_report_does_not_clear_it(self):
        for later in ("REVIEW head %s | sol: APPROVE" % HEAD,
                      "REVIEW head %s | sol: APPROVE | reports: none" % HEAD,
                      "REVIEW head %s | sol: NO VERDICT (timed out) | reports: reports/r/sol.md" % HEAD):
            c = apply_patch(base_case(), {"comments": [
                self.line(self.T1, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol.md" % HEAD),
                self.line(self.T2, later)], "reviews": [self.tars_formal()]})
            res = run(c)
            self.assertEqual(res["state"], "failure", later)
            self.assertIn("seat sol CHANGES_REQUESTED at head", " | ".join(res["reasons"]), later)

    def test_a4_approve_on_an_older_head_does_not_clear_it(self):
        c = apply_patch(base_case(), {"comments": [
            self.line(self.T1, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol.md" % OLD),
            self.line(self.T2, "REVIEW head %s | sol: APPROVE | reports: reports/r/sol.md" % OLD)],
            "reviews": [self.tars_formal()]})
        self.assertIn("seat sol CHANGES_REQUESTED at bbbbbbb", self.reasons(c))

    def test_a5_change_request_after_the_approve_wins(self):
        c = apply_patch(base_case(), {"comments": [
            self.line(self.T1, "REVIEW head %s | sol: APPROVE | reports: reports/r/sol.md" % HEAD),
            self.line(self.T2, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol-late.md" % OLD)]})
        self.assertIn("seat sol CHANGES_REQUESTED at bbbbbbb", self.reasons(c))

    def test_a6_same_comment_approve_does_not_clear_its_own_change_request(self):
        body = "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol.md\n" \
               "REVIEW head %s | sol: APPROVE | reports: reports/r/sol-2.md" % (OLD, HEAD)
        c = apply_patch(base_case(), {"comments": [self.line(self.T1, body)], "reviews": [self.tars_formal()]})
        self.assertIn("seat sol CHANGES_REQUESTED", self.reasons(c))

    def test_a7_Q3_owner_formal_approve_at_head_clears_older_seat_blocks_only(self):
        own = {"user": "owner-login", "state": "APPROVED", "commit_id": HEAD, "submitted_at": self.T2}
        c = apply_patch(base_case(), {"comments": [
            self.line(self.T1, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol.md" % OLD)], "reviews": [own]})
        self.assertEqual(run(c)["state"], "success", run(c)["reasons"])
        c2 = apply_patch(c, {"comments": [
            self.line(self.T3, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol.md" % HEAD)]})
        self.assertIn("seat sol CHANGES_REQUESTED at head", self.reasons(c2))

    def test_a8_untrusted_author_seat_lines_count_for_nothing(self):
        c = apply_patch(base_case(), {"comments": [
            self.line(self.T1, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol.md" % OLD, user="stranger"),
            self.line(self.T2, "REVIEW head %s | sol: APPROVE | reports: reports/r/sol.md" % HEAD)]})
        self.assertEqual(run(c)["state"], "success", run(c)["reasons"])

    # (b) ------------------------------------------------------------------------------------------------
    SEC = [{"filename": "src/auth/a.ts", "patch": "+x"}]  # security class: sol + opus

    def sec(self, body):
        return apply_patch(base_case(), {"files": self.SEC, "comments": [self.line(self.T1, body)]})

    def test_b1_each_seat_needs_its_own_report(self):
        res = run(self.sec("REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/r/sol.md" % HEAD))
        self.assertEqual(res["state"], "failure")
        joined = " | ".join(res["reasons"])
        self.assertIn("from seat(s): opus", joined)
        self.assertIn("seat opus APPROVE at aaaaaaa cites no report of its own", joined)
        ok = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/r/x/1193-sol.md, reports/r/x/1193-claude-opus-5-5.md" % HEAD
        self.assertEqual(run(self.sec(ok))["state"], "success", run(self.sec(ok))["reasons"])

    def test_b2_a_shared_directory_or_file_binds_no_seat(self):
        for body in ("REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/panel-1193/" % HEAD,
                     "INDEPENDENT REVIEW PANEL head %s | sol: APPROVE | opus: APPROVE | reports: r.md" % HEAD,
                     "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/r/sol-and-opus.md" % HEAD):
            res = run(self.sec(body))
            self.assertEqual(res["state"], "failure", body)
            self.assertIn("from seat(s): opus, sol", " | ".join(res["reasons"]), body)

    def test_b3_report_named_inside_the_seat_field_binds_that_seat(self):
        body = "REVIEW head %s | sol: APPROVE (opus substitute, sol silent 2 runs) reports/x/sub-1.md | " \
               "opus: APPROVE reports/x/o.md" % HEAD
        self.assertEqual(run(self.sec(body))["state"], "success", run(self.sec(body))["reasons"])

    def test_b4_one_report_never_serves_two_seats(self):
        for body in ("REVIEW head %s | sol: APPROVE reports/x/a.md | opus: APPROVE reports/x/a.md" % HEAD,
                     "REVIEW head %s | sol: APPROVE (opus substitute) reports/x/sub.md | opus: APPROVE "
                     "reports/x/sub.md" % HEAD):
            res = run(self.sec(body))
            self.assertEqual(res["state"], "failure", body)
            self.assertIn("APPROVE of seat(s) opus, sol", " | ".join(res["reasons"]), body)
        # an inline report whose file name names ANOTHER seat binds nothing (panel r1, Opus F4)
        body = "REVIEW head %s | sol: APPROVE (opus substitute) reports/x/opus.md | opus: APPROVE | " \
               "reports: reports/x/opus.md" % HEAD
        self.assertIn("seat sol APPROVE at aaaaaaa cites no report of its own", self.reasons(self.sec(body)))
        # across comments too: a later line may not reuse another seat's report
        c = apply_patch(base_case(), {"files": self.SEC, "comments": [
            self.line(self.T1, "REVIEW head %s | opus: APPROVE reports/x/a.md" % HEAD),
            self.line(self.T2, "REVIEW head %s | sol: APPROVE reports/x/a.md" % HEAD)]})
        self.assertIn("APPROVE of seat(s) opus, sol", self.reasons(c))

    def test_b5_any_seats_counts_only_bound_seats(self):
        docs = [{"filename": "docs/a.md", "patch": "+x"}]
        c = apply_patch(base_case(), {"files": docs, "comments": [
            self.line(self.T1, "REVIEW head %s | opus: APPROVE | reports: reports/panel/" % HEAD)]})
        self.assertIn("needs 1 reviewer APPROVE", self.reasons(c))

    # panel round 1 on #287 / ShieldCortex#1198 (Sol + Opus) ---------------------------------------------
    def test_r1_shared_report_approve_does_not_clear_a_seat_block(self):  # Sol F1
        c = apply_patch(base_case(), {"files": self.SEC, "comments": [
            self.line(self.T1, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol.md" % OLD),
            self.line(self.T2, "REVIEW head %s | sol: APPROVE reports/x/a.md | opus: APPROVE reports/x/a.md" % HEAD)],
            "reviews": [self.tars_formal()]})
        res = run(c)
        self.assertEqual(res["state"], "failure", res["reasons"])
        self.assertIn("seat sol CHANGES_REQUESTED at bbbbbbb", " | ".join(res["reasons"]))

    def test_r2_listed_reports_must_be_files(self):  # Sol F2, Opus F1
        for val in ("sol, opus", "reports/p/ (sol opus)", "reports/p-sol reports/p-opus", "reports/p/sol, reports/p/opus"):
            body = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: %s" % (HEAD, val)
            res = run(self.sec(body))
            self.assertEqual(res["state"], "failure", val)
            self.assertIn("from seat(s): opus, sol", " | ".join(res["reasons"]), val)
        for val in ("`reports/p/1-sol.md`, `reports/p/1-opus.md`", "<reports/p/1-sol.md> reports/p/1-opus.md;"):
            body = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: %s" % (HEAD, val)
            self.assertEqual(run(self.sec(body))["state"], "success", (val, run(self.sec(body))["reasons"]))

    def test_r3_one_report_spelt_two_ways_is_still_one_report(self):  # Sol F4, Opus F2
        for body in ("REVIEW head %s | sol: APPROVE reports/x/1.md | opus: APPROVE reports/x/./1.md" % HEAD,
                     "REVIEW head %s | sol: APPROVE reports/x/1.md | opus: APPROVE `reports/X/1.md`" % HEAD):
            res = run(self.sec(body))
            self.assertEqual(res["state"], "failure", body)

    def test_r4_each_seat_field_binds_its_own_report(self):  # Sol F3
        # a report-less APPROVE field does not borrow the report of another field for the same seat
        body = "REVIEW head %s | sol: APPROVE | sol: NO VERDICT reports/x/s.md | opus: APPROVE reports/x/o.md" % HEAD
        res = run(self.sec(body))
        self.assertEqual(res["state"], "failure", res["reasons"])
        self.assertIn("seat sol APPROVE at aaaaaaa cites no report of its own", " | ".join(res["reasons"]))
        # and a later duplicate field does not strip a valid citation from an earlier APPROVE field
        body = "REVIEW head %s | sol: APPROVE reports/x/s.md | sol: NO VERDICT | opus: APPROVE reports/x/o.md" % HEAD
        self.assertEqual(run(self.sec(body))["state"], "success", run(self.sec(body))["reasons"])

    def test_r5_inline_report_naming_another_seat_binds_nothing(self):  # Opus F4
        body = "REVIEW head %s | sol: APPROVE reports/x/1193-opus.md | opus: APPROVE reports/x/o2.md" % HEAD
        res = run(self.sec(body))
        self.assertEqual(res["state"], "failure", res["reasons"])
        self.assertIn("seat sol APPROVE at aaaaaaa cites no report of its own", " | ".join(res["reasons"]))

    def test_r6_editing_an_older_approve_does_not_clear_a_later_block(self):  # Opus F5
        old = self.line(self.T1, "REVIEW head %s | sol: APPROVE | reports: reports/r/sol.md" % HEAD)
        old["updated_at"] = self.T3
        c = apply_patch(base_case(), {"comments": [
            old, self.line(self.T2, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol-2.md" % HEAD)],
            "reviews": [self.tars_formal()]})
        self.assertIn("seat sol CHANGES_REQUESTED at head", self.reasons(c))

    def test_r7_later_no_verdict_keeps_an_earlier_qualifying_approve(self):  # Opus#1198 F1: pinned on purpose
        c = apply_patch(base_case(), {"files": self.SEC, "comments": [
            self.line(self.T1, "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/p/1-sol.md, "
                               "reports/p/1-opus.md" % HEAD),
            self.line(self.T2, "REVIEW head %s | sol: NO VERDICT (timed out) | reports: reports/p/2-sol.md" % HEAD)]})
        self.assertEqual(run(c)["state"], "success", run(c)["reasons"])

    def test_r8_a_superseded_approve_report_is_not_reusable_by_another_seat(self):  # Opus#1198 F3
        first = [self.line(self.T1, "REVIEW head %s | opus: APPROVE reports/x/a.md" % HEAD),
                 self.line(self.T2, "REVIEW head %s | opus: APPROVE reports/x/b.md" % HEAD)]
        ok = apply_patch(base_case(), {"files": self.SEC, "comments": first + [
            self.line(self.T3, "REVIEW head %s | sol: APPROVE reports/x/c.md" % HEAD)]})
        self.assertEqual(run(ok)["state"], "success", run(ok)["reasons"])  # control: own files only
        bad = apply_patch(base_case(), {"files": self.SEC, "comments": first + [
            self.line(self.T3, "REVIEW head %s | sol: APPROVE reports/x/a.md" % HEAD)]})
        res = run(bad)
        self.assertEqual(res["state"], "failure", res["reasons"])
        # r2 (Sol F5/F6): only the reusing APPROVE is disqualified; opus keeps its own newer report
        self.assertIn("from seat(s): sol", " | ".join(res["reasons"]))
        self.assertIn("APPROVE of seat(s) sol", " | ".join(res["reasons"]))

    # panel round 2 -------------------------------------------------------------------------------------
    def test_r9_a_later_reused_citation_does_not_undo_a_qualifying_approve(self):  # Sol r2 F5/F6
        base = [self.line(self.T1, "REVIEW head %s | opus: APPROVE reports/x/a.md" % HEAD),
                self.line(self.T2, "REVIEW head %s | opus: APPROVE reports/x/b.md | sol: APPROVE reports/x/c.md" % HEAD)]
        reuse = self.line(self.T4, "REVIEW head %s | sol: APPROVE reports/x/a.md" % HEAD)
        ok = apply_patch(base_case(), {"files": self.SEC, "comments": base + [reuse]})
        self.assertEqual(run(ok)["state"], "success", run(ok)["reasons"])
        # but a reused citation never lifts a block posted after the last qualifying APPROVE
        cr = self.line(self.T3, "REVIEW head %s | sol: CHANGES_REQUESTED | reports: reports/r/sol-cr.md" % HEAD)
        bad = apply_patch(base_case(), {"files": self.SEC, "comments": base + [cr, reuse]})
        self.assertIn("seat sol CHANGES_REQUESTED at head", self.reasons(bad))

    def test_r10_inline_citations_are_parsed_whole(self):  # Sol r2 F7 / #287 F2, Opus r2 F5
        ok = "REVIEW head %s | sol: APPROVE ./reports/p/1-s.md | opus: APPROVE (reports/p/1-o.md)" % HEAD
        self.assertEqual(run(self.sec(ok))["state"], "success", run(self.sec(ok))["reasons"])
        bad = "REVIEW head %s | sol: APPROVE reports/p/1-s.md-backup | opus: APPROVE reports/p/1-o.md" % HEAD
        self.assertIn("seat sol APPROVE at aaaaaaa cites no report of its own", self.reasons(self.sec(bad)))
        same = "REVIEW head %s | sol: APPROVE ./reports/x/1.md | opus: APPROVE reports/x/1.md" % HEAD
        self.assertIn("APPROVE of seat(s) opus, sol", self.reasons(self.sec(same)))

    def test_r11_placeholder_words_void_the_field_but_not_a_path(self):  # Sol #287 r2 F6
        ok = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/pending/1-sol.md, reports/pending/1-opus.md" % HEAD
        self.assertEqual(run(self.sec(ok))["state"], "success", run(self.sec(ok))["reasons"])
        bad = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/p/1-sol.md, reports/p/1-opus.md (pending)" % HEAD
        self.assertIn("from seat(s): opus, sol", self.reasons(self.sec(bad)))

    def test_r13_wrapped_or_punctuated_placeholders_void_the_field(self):  # Sol #287 r3 F7 / #1198 r3 F8
        for word in ("(none)", "TBD.", "none.", "`n/a`", "[TBD]", "**none**", "<todo>", "(N/A),", "skipped;", "(?)",
                     "'none'", "(none", "none)", "-."):
            for where in ("%s, reports/p/1-sol.md, reports/p/1-opus.md", "reports/p/1-sol.md, reports/p/1-opus.md %s",
                          "reports/p/1-sol.md %s reports/p/1-opus.md extra words"):
                val = where % word
                body = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: %s" % (HEAD, val)
                self.assertIn("from seat(s): opus, sol", self.reasons(self.sec(body)), val)
        # a wrapped placeholder voids only the `reports:` field; a seat field's own inline report is unaffected,
        # and ordinary wrapping of a real path still binds (r10)
        ok = ("REVIEW head %s | sol: APPROVE reports/p/1-sol.md | opus: APPROVE (reports/p/1-opus.md) "
              "| reports: (none)" % HEAD)
        self.assertEqual(run(self.sec(ok))["state"], "success", run(self.sec(ok))["reasons"])
        ok2 = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: (reports/p/1-sol.md), `reports/p/1-opus.md`." % HEAD
        self.assertEqual(run(self.sec(ok2))["state"], "success", run(self.sec(ok2))["reasons"])

    def test_r14_any_non_path_entry_voids_the_reports_field(self):  # Daybreak #288 r4 F1, Sol #1200 r4 F1
        # Structural rule (DECISIONS 2026-12-01 08:37Z): a `reports:` field holds report paths only; ANY entry
        # that is not a report path cancels the whole field (fails closed), whatever its punctuation.
        for word in ("TBD?", "none?", "(none?)", "n/a?", "TBD!", "none!!", "TBD…", "none...", "TBD？", "none‽",
                     "¿n/a?", "«none»", "“TBD”", "none。", "blah", "and", "(no blockers)", "(daybreak skipped)",
                     "see-thread", "sol", "—", "&", "reports/p/1-sol.md?", "https://x.test/reports/p/1.md"):
            for where in ("%s, reports/p/1-sol.md, reports/p/1-opus.md", "reports/p/1-sol.md, reports/p/1-opus.md %s",
                          "reports/p/1-sol.md %s reports/p/1-opus.md"):
                val = where % word
                body = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: %s" % (HEAD, val)
                self.assertIn("from seat(s): opus, sol", self.reasons(self.sec(body)), val)
            self.assertEqual(apc.listed_reports(["reports: reports/p/1-sol.md %s" % word]), [], word)
        # path-only lines keep working, with commas, spaces, wrapping or a trailing full stop
        for val in ("reports/p/1-sol.md, reports/p/1-opus.md", "reports/p/1-sol.md reports/p/1-opus.md",
                    "`reports/p/1-sol.md`, (reports/p/1-opus.md).", "./reports/p/1-sol.md,reports/p/1-opus.md"):
            body = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: %s" % (HEAD, val)
            self.assertEqual(run(self.sec(body))["state"], "success", (val, run(self.sec(body))["reasons"]))
        # a voided `reports:` field leaves a seat field's own inline report standing
        ok = "REVIEW head %s | sol: APPROVE reports/p/1-sol.md | opus: APPROVE reports/p/1-opus.md | reports: TBD?" % HEAD
        self.assertEqual(run(self.sec(ok))["state"], "success", run(self.sec(ok))["reasons"])

    def test_r15_reports_field_grammar_round5(self):  # Sol #288/#1200 r5 F1, Daybreak #288 r5 F1, Opus #1200 r5 F1-F3
        # `;` separates entries like `,` (with or without spaces around it)
        for val in ("reports/p/1-sol.md;reports/p/1-opus.md", "reports/p/1-sol.md ; reports/p/1-opus.md",
                    "reports/p/1-sol.md; reports/p/1-opus.md;", "`reports/p/1-sol.md`;`reports/p/1-opus.md`."):
            body = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: %s" % (HEAD, val)
            self.assertEqual(run(self.sec(body))["state"], "success", (val, run(self.sec(body))["reasons"]))
        # the seat list is per LINE: a void `reports:` field voids every `reports:` field on that line, either order
        good = "reports: reports/p/1-sol.md, reports/p/1-opus.md"
        for bad in ("reports: TBD?", "reports: none", "reports: reports/p/1-sol.md and"):
            for parts in ([good, bad], [bad, good]):
                self.assertEqual(apc.listed_reports(parts), [], parts)
                body = "REVIEW head %s | sol: APPROVE | opus: APPROVE | %s" % (HEAD, " | ".join(parts))
                self.assertIn("from seat(s): opus, sol", self.reasons(self.sec(body)), parts)
        # a listed entry must be a file under reports/, like an inline one: a path-shaped placeholder is no report
        for word in ("n/a.md", "TBD/1-sol.md", "tmp/1-sol.md", "pending/later.md", "x.test/reports/1-sol.md"):
            self.assertEqual(apc.listed_reports(["reports: reports/p/1-opus.md, %s" % word]), [], word)
            body = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: reports/p/1-opus.md, %s" % (HEAD, word)
            self.assertIn("from seat(s): opus, sol", self.reasons(self.sec(body)), word)

    def test_r12_listed_reports_need_a_directory(self):  # Opus #287 r2 F6
        for val in ("sol-6.2, opus-5.5", "claude-opus-5.5 gpt-6.2-sol", "sol.md opus.md"):
            body = "REVIEW head %s | sol: APPROVE | opus: APPROVE | reports: %s" % (HEAD, val)
            self.assertIn("from seat(s): opus, sol", self.reasons(self.sec(body)), val)

    # (c) ------------------------------------------------------------------------------------------------
    def test_c1_release_title_convention_is_the_full_panel_class(self):
        p = apc.load_policy(shipped_policy_path())
        docs = [{"filename": "docs/CHANGELOG.md"}]
        for title in ("release: v5.23.0", "release: v10.0.0", "Release: v5.23.0-rc.1", "chore(release): v5.23.0",
                      "release(v5.23.0): notes", "release v5.23.0"):
            _pf, lvl, _pr = apc.classify(p, {"labels": [], "title": title}, docs)
            self.assertIn("security", lvl, title)
        for title in ("docs: releases page", "fix: prerelease flag", "chore: bump"):
            _pf, lvl, _pr = apc.classify(p, {"labels": [], "title": title}, docs)
            self.assertNotIn("security", lvl, title)

    def test_c2_release_title_needs_every_panel_seat(self):
        p = apc.load_policy(shipped_policy_path())
        lane = p["trusted"]["lane"][0]
        c = apply_patch(base_case(), {"pr": {"title": "release: v5.23.0", "author": lane},
                                      "files": [{"filename": "docs/CHANGELOG.md", "patch": "+x"}],
                                      "comments": [self.line(self.T1, "REVIEW head %s | sol: APPROVE | reports: reports/r/sol.md"
                                                             % HEAD, user=lane)]})
        # read the panel and CI names from the shipped policy: the same test runs in every repo copy
        c["checks"] = [{"name": n, "status": "completed", "conclusion": "success", "app": "github-actions"}
                       for n in p["ci"]["required"]]
        panel = [cl for cl in p["classes"] if cl["name"] == "security"][0]["require"]["seats"]
        res = run(c, p)
        self.assertEqual(res["state"], "failure")
        self.assertIn("from seat(s): %s" % ", ".join(sorted(set(panel) - {"sol"})), " | ".join(res["reasons"]))

    def test_c3_release_title_passes_with_the_full_shipped_panel(self):  # Sol #288 r4 F3 / r5 F3
        p = apc.load_policy(shipped_policy_path())
        lane = p["trusted"]["lane"][0]
        panel = sorted([cl for cl in p["classes"] if cl["name"] == "security"][0]["require"]["seats"])
        line = "REVIEW head %s | %s | reports: %s" % (
            HEAD, " | ".join("%s: APPROVE" % s for s in panel), ", ".join("reports/p/1-%s.md" % s for s in panel))
        for title in ("release: v5.23.0", "chore(release): v5.23.0"):
            c = apply_patch(base_case(), {"pr": {"title": title, "author": lane},
                                          "files": [{"filename": "docs/CHANGELOG.md", "patch": "+x"}],
                                          "comments": [self.line(self.T1, line, user=lane)]})
            c["checks"] = [{"name": n, "status": "completed", "conclusion": "success", "app": "github-actions"}
                           for n in p["ci"]["required"]]
            res = run(c, p)
            self.assertEqual(res["state"], "success", (title, res["reasons"]))
            # and the same line with one non-path entry in `reports:` fills no seat
            c["comments"] = [self.line(self.T1, line + " TBD?", user=lane)]
            self.assertIn("from seat(s): %s" % ", ".join(panel), " | ".join(run(c, p)["reasons"]), title)

    # small #277 items ----------------------------------------------------------------------------------
    MIG = "from alembic import op\n\ndef upgrade():\n    op.add_column('t', 'c')\n\ndef downgrade():\n    op.drop_column('t', 'c')\n"

    def test_n1_crlf_migration_reads_like_lf(self):  # Opus r3 nit: pin today's (correct) behaviour
        text, why = apc.without_python_downgrade("m.py", self.MIG.replace("\n", "\r\n"))
        self.assertIsNone(why)
        self.assertNotIn("drop_column", text)
        bad = self.MIG.replace("op.add_column('t', 'c')", "op.drop_table('x')").replace("\n", "\r\n")
        text, why = apc.without_python_downgrade("m.py", bad)
        self.assertIn("drop_table", text)

    def test_n2_lone_cr_migration_is_unknown(self):  # Opus r3 nit: a lone-CR file cannot be read, so owner-only
        text, why = apc.without_python_downgrade("m.py", self.MIG.replace("\n", "\r"))
        self.assertIsNone(text)
        self.assertIn("destructive change not ruled out", why)

    def test_n3_copy_without_old_name_never_reports_ci_green(self):  # Opus r3 nit: "CI green (0)" misled
        p = apc.load_policy(POLICY)
        p["ci"]["required"] = ["test"]
        p["ci"]["required_unless_all_paths"] = ["**/*.md"]
        f = {"filename": "docs/a.md", "status": "copied", "patch": "+x"}
        ok, msg = apc.ci_state(p, [], [], ["docs-tests", "default"], [f])
        self.assertFalse(ok, msg)
        self.assertNotIn("CI green", msg)


class FakeGitHub:
    """A local stand-in for api.github.com: routes[(method, path)] -> (code, body) or a callable(query) -> that.
    Records every POST to /statuses. Binds 127.0.0.1 only."""

    def __init__(self):
        self.routes, self.posts, self.calls = {}, [], []
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self, method):
                path, _, query = self.path.partition("?")
                fake.calls.append((method, self.path))
                body = None
                if method == "POST":
                    body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")
                r = fake.routes.get((method, path))
                if callable(r):
                    r = r(query, body)
                if r is None and method == "POST" and "/statuses/" in path:
                    r = (201, {"state": (body or {}).get("state")})
                if r is None:
                    r = (404, {"message": "not found"})
                code, out = r[0], r[1]
                link = r[2] if len(r) > 2 else ""
                if method == "POST" and code < 300:
                    fake.posts.append((path, body))
                data = out if isinstance(out, bytes) else json.dumps(out).encode()
                self.send_response(code)
                if link:
                    self.send_header("Link", link)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._do("GET")

            def do_POST(self):
                self._do("POST")

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()

    def pr(self, num, sha, *, files=None, reviews=None, comments=None, events=None, author="lane-bot",
           content=None):
        """Register everything one PR evaluation reads. Default: default class, sol APPROVE, green CI."""
        base = "/repos/%s" % REPO
        self.routes[("GET", "%s/pulls/%d" % (base, num))] = (200, {
            "number": num, "head": {"sha": sha}, "title": "fix", "state": "open", "draft": False, "labels": [],
            "changed_files": len(files or [1]), "user": {"login": author}})
        self.routes[("GET", "%s/pulls/%d/files" % (base, num))] = (200, files or [
            {"filename": "src/app.ts", "status": "modified", "patch": "+x"}])
        self.routes[("GET", "%s/issues/%d/events" % (base, num))] = (200, events or [])
        self.routes[("GET", "%s/pulls/%d/reviews" % (base, num))] = (200, reviews or [])
        self.routes[("GET", "%s/issues/%d/comments" % (base, num))] = (200, comments if comments is not None else [
            {"user": {"login": "lane-bot"}, "created_at": "2026-11-28T10:00:00Z",
             "body": "REVIEW head %s | sol: APPROVE | reports: reports/r/sol.md" % sha}])
        self.routes[("GET", "%s/commits/%s/check-runs" % (base, sha))] = (200, {"check_runs": [
            {"name": "test", "status": "completed", "conclusion": "success", "id": 1, "check_suite": {"id": 1},
             "app": {"slug": "github-actions"}}]})
        self.routes[("GET", "%s/commits/%s/statuses" % (base, sha))] = (200, [])
        # every listed file is read whole at the head (content scan): default contents = its added lines
        for f in files or [{"filename": "src/app.ts", "status": "modified", "patch": "+x"}]:
            if f.get("status") != "removed" and f.get("patch") is not None:
                self.routes[("GET", "%s/contents/%s" % (base, f["filename"]))] = (200, "\n".join(
                    x[1:] for x in f["patch"].splitlines() if x.startswith("+")).encode())
        for path, data in (content or {}).items():
            self.routes[("GET", "%s/contents/%s" % (base, path))] = (200, data)

    def open_list(self, prs, page_size=1):
        """Paginated GET /pulls?state=open over [(num, sha)]."""
        def h(query, _body):
            page = int((re.search(r"page=(\d+)", query.replace("per_page", "")) or [0, "1"])[1])
            chunk = prs[(page - 1) * page_size: page * page_size]
            nxt = '<%s/repos/%s/pulls?state=open&per_page=100&page=%d>; rel="next"' % (self.url, REPO, page + 1) \
                if page * page_size < len(prs) else ""
            return 200, [{"number": n, "head": {"sha": s}} for n, s in chunk], nxt
        self.routes[("GET", "/repos/%s/pulls" % REPO)] = h

    def status_of(self, sha):
        got = [b for p, b in self.posts if p == "/repos/%s/statuses/%s" % (REPO, sha)]
        return got[-1] if got else None


class LivePath(unittest.TestCase):
    """F8, F9, F12: main() end to end against the fake API: event fan-out, open-PR listing, stale heads,
    per-PR isolation, posting, the policy-error branch, dismissal events, strict decoding, and the
    workflow's own fail-closed step."""

    def setUp(self):
        self.gh = FakeGitHub()
        self.old_api = apc.API
        apc.API = self.gh.url
        self.tmp = tempfile.TemporaryDirectory()
        self.env = {k: os.environ.get(k) for k in ("GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_STEP_SUMMARY",
                                                    "GITHUB_RUN_ID")}
        os.environ.update({"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": REPO})
        for k in ("GITHUB_STEP_SUMMARY", "GITHUB_RUN_ID"):
            os.environ.pop(k, None)

    def tearDown(self):
        apc.API = self.old_api
        self.gh.close()
        self.tmp.cleanup()
        for k, v in self.env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def event(self, ev):
        path = os.path.join(self.tmp.name, "event.json")
        with open(path, "w") as f:
            json.dump(ev, f)
        return path

    def main(self, ev, policy=POLICY):
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return apc.main(["--policy", policy, "--event", self.event(ev)])

    def test_workflow_run_without_pr_list_finds_pr_on_a_later_page(self):
        a, b = "1" * 40, "2" * 40
        self.gh.pr(12, b)
        self.gh.open_list([(11, a), (12, b)], page_size=1)
        rc = self.main({"workflow_run": {"head_sha": b, "pull_requests": []}})
        self.assertEqual(rc, 0)
        self.assertEqual(self.gh.status_of(b)["state"], "success")
        self.assertIsNone(self.gh.status_of(a))

    def test_check_suite_partial_list_is_completed_from_open_prs(self):
        b = "2" * 40
        self.gh.pr(12, b)
        self.gh.pr(13, b)
        self.gh.open_list([(12, b), (13, b)])
        self.main({"check_suite": {"head_sha": b, "pull_requests": [{"number": 12, "head": {"sha": b}}]}})
        # both PRs were evaluated; the shared head makes each red (one status cannot serve two PRs)
        self.assertEqual(self.gh.status_of(b)["state"], "failure")
        self.assertIn(("GET", "/repos/%s/pulls/13" % REPO), self.gh.calls)

    def test_push_to_default_reevaluates_every_open_pr_and_isolates_post_errors(self):
        a, b = "1" * 40, "2" * 40
        self.gh.pr(1, a)
        self.gh.pr(2, b)
        self.gh.open_list([(1, a), (2, b)], page_size=5)
        self.gh.routes[("POST", "/repos/%s/statuses/%s" % (REPO, a))] = (500, {"message": "boom"})
        rc = self.main({"ref": "refs/heads/main", "before": "0" * 40, "after": "f" * 40,
                        "repository": {"default_branch": "main"}})
        self.assertEqual(rc, 1)  # non-zero, so the workflow's fail-closed step runs
        self.assertEqual(self.gh.status_of(b)["state"], "success")  # the second PR was still posted
        tries = [c for c in self.gh.calls if c == ("POST", "/repos/%s/statuses/%s" % (REPO, a))]
        self.assertEqual(len(tries), 2)  # one retry

    def test_push_to_another_branch_does_nothing(self):
        self.gh.open_list([(1, "1" * 40)])
        rc = self.main({"ref": "refs/heads/feature", "before": "0" * 40, "after": "f" * 40,
                        "repository": {"default_branch": "main"}})
        self.assertEqual(rc, 0)
        self.assertEqual(self.gh.posts, [])

    def test_head_moving_between_reads_posts_failure(self):
        a, b = "1" * 40, "2" * 40
        self.gh.pr(5, a)
        self.gh.pr(5, b)  # registers b's evidence; the meta route below alternates heads
        flip = {"n": 0}

        def meta(_q, _b):
            flip["n"] += 1
            sha = a if flip["n"] % 2 else b
            return 200, {"number": 5, "head": {"sha": sha}, "title": "fix", "state": "open", "draft": False,
                         "labels": [], "changed_files": 1, "user": {"login": "lane-bot"}}
        self.gh.routes[("GET", "/repos/%s/pulls/5" % REPO)] = meta
        self.gh.routes[("GET", "/repos/%s/commits/%s/check-runs" % (REPO, a))] = \
            self.gh.routes[("GET", "/repos/%s/commits/%s/check-runs" % (REPO, b))]
        self.gh.routes[("GET", "/repos/%s/commits/%s/statuses" % (REPO, a))] = (200, [])
        self.gh.open_list([(5, b)])
        self.main({"inputs": {"pr": "5"}})
        posted = [b_ for _p, b_ in self.gh.posts]
        self.assertTrue(posted and all(x["state"] == "failure" for x in posted), posted)
        self.assertIn("kept changing", posted[-1]["description"])

    def test_api_error_mid_evaluation_posts_failure_on_the_known_head(self):
        a = "1" * 40
        self.gh.pr(6, a)
        self.gh.open_list([(6, a)])
        self.gh.routes[("GET", "/repos/%s/pulls/6/reviews" % REPO)] = (500, {"message": "boom"})
        self.assertEqual(self.main({"inputs": {"pr": "6"}}), 0)
        self.assertEqual(self.gh.status_of(a)["state"], "failure")
        self.assertIn("check error", self.gh.status_of(a)["description"])

    def test_dismissed_change_request_read_from_issue_events_blocks(self):
        a = "1" * 40
        self.gh.pr(7, a, reviews=[{"id": 9, "user": {"login": "CASE-Drakon"}, "state": "DISMISSED", "commit_id": a,
                                   "submitted_at": "2026-11-28T09:00:00Z", "body": ""}],
                   events=[{"event": "review_dismissed", "dismissed_review": {"review_id": 9,
                                                                              "state": "changes_requested"}}])
        self.gh.open_list([(7, a)])
        self.main({"inputs": {"pr": "7"}})
        self.assertEqual(self.gh.status_of(a)["state"], "failure")
        self.assertIn("dismissed CHANGES_REQUESTED", self.gh.status_of(a)["description"])

    def test_dismissed_approval_read_from_issue_events_is_no_block(self):
        a = "1" * 40
        self.gh.pr(7, a, reviews=[{"id": 9, "user": {"login": "CASE-Drakon"}, "state": "DISMISSED", "commit_id": a,
                                   "submitted_at": "2026-11-28T09:00:00Z", "body": ""}],
                   events=[{"event": "review_dismissed", "dismissed_review": {"review_id": 9, "state": "approved"}}])
        self.gh.open_list([(7, a)])
        self.main({"inputs": {"pr": "7"}})
        self.assertEqual(self.gh.status_of(a)["state"], "success")

    def test_undecodable_patchless_file_is_owner_only(self):
        a = "1" * 40
        self.gh.pr(8, a, files=[{"filename": "src/plans.dat", "status": "added"}],
                   content={"src/plans.dat": b"\xff\xfe\x00price"})
        self.gh.open_list([(8, a)])
        self.main({"inputs": {"pr": "8"}})
        st = self.gh.status_of(a)
        self.assertEqual(st["state"], "failure")
        self.assertIn("cannot read src/plans.dat", st["description"])

    def test_policy_error_marks_each_pr_red_in_isolation(self):
        a, b = "1" * 40, "2" * 40
        self.gh.pr(1, a)
        self.gh.pr(2, b)
        self.gh.open_list([(1, a), (2, b)], page_size=5)
        self.gh.routes[("GET", "/repos/%s/pulls/1" % REPO)] = (500, {"message": "boom"})
        bad = os.path.join(self.tmp.name, "bad.yml")
        with open(bad, "w") as f:
            f.write("version: 1\nrepo: [broken\n")
        rc = self.main({"ref": "refs/heads/main", "before": "0" * 40, "after": "f" * 40,
                        "repository": {"default_branch": "main"}}, policy=bad)
        self.assertEqual(rc, 1)
        self.assertEqual(self.gh.status_of(a)["state"], "failure")  # via the sha from the open-PR listing
        self.assertEqual(self.gh.status_of(b)["state"], "failure")

    def test_unrecognised_event_is_an_error_not_a_silent_success(self):
        self.assertEqual(self.main({"something": 1}), 3)

    def fallback_script(self):
        for cand in (os.path.join(HERE, "..", "workflows", "approval-policy.yml"),
                     os.path.join(HERE, "workflows", "approval-policy.yml")):
            if os.path.exists(cand):
                with open(cand, encoding="utf-8") as f:
                    text = f.read()
                break
        else:
            self.fail("approval-policy.yml workflow not found next to the tests")
        m = re.search(r"python3 -I - <<'PY'\n(.*?)\n\s*PY\n", text, re.S)
        self.assertIsNotNone(m, "fail-closed step not found")
        import textwrap
        return textwrap.dedent(m.group(1))

    def test_workflow_fail_closed_step(self):
        a, b = "1" * 40, "2" * 40
        self.gh.pr(1, a)
        self.gh.pr(2, b)
        self.gh.pr(3, b)
        self.gh.open_list([(1, a), (2, b), (3, b)], page_size=1)
        self.gh.routes[("POST", "/repos/%s/statuses/%s" % (REPO, a))] = (500, {"message": "boom"})
        script = os.path.join(self.tmp.name, "fallback.py")
        with open(script, "w") as f:
            f.write(self.fallback_script())
        env = {"GITHUB_API_URL": self.gh.url, "REPO": REPO, "GITHUB_TOKEN": "t", "RUN_URL": "http://run/1",
               "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        # a CI event with no PR list: the step lists every open PR (3 pages) and matches the head
        env["GITHUB_EVENT_PATH"] = self.event({"workflow_run": {"head_sha": b, "pull_requests": []}})
        r = subprocess.run([sys.executable, "-I", script], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.gh.status_of(b)["state"], "failure")
        self.assertEqual(len([1 for p, _ in self.gh.posts if p.endswith(b)]), 2)  # PRs 2 and 3
        # a push re-evaluation: every open PR; the first post fails, the rest are still posted, exit non-zero
        self.gh.posts.clear()
        env["GITHUB_EVENT_PATH"] = self.event({"ref": "refs/heads/main", "before": "0" * 40, "after": "f" * 40})
        r = subprocess.run([sys.executable, "-I", script], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(len([1 for p, _ in self.gh.posts if p.endswith(b)]), 2)


if __name__ == "__main__":
    unittest.main()
