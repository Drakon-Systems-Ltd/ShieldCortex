#!/usr/bin/env python3
"""Review test and policy changes between Git commits without executing PR code."""
import argparse
import ast
from collections import Counter
from dataclasses import dataclass, field
from decimal import Decimal
from fnmatch import fnmatchcase
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import sys
import tokenize

CONFIG = ".github/goalpost-guard/sensitive-paths.txt"
SENSITIVE = (".github/approval-policy.yml", ".github/workflows/*", ".github/goalpost-guard/*")
EXCLUDES = {"vendor", "vendored", "third_party", "third-party", "node_modules",
            "fixture", "fixtures", "__fixtures__", "testdata", "__snapshots__"}
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
CODE = JS | {".py", ".go", ".sh", ".bash", ".java", ".kt", ".kts", ".scala",
             ".rs", ".rb", ".php", ".cs", ".c", ".cc", ".cpp", ".swift", ".bats", ".feature"}
REVIEW = {"sensitive-path", "suppression-added", "coverage-lowered"}
LABELS = {
    "test-file-removed": "test file deleted or moved out of test discovery",
    "case-removed": "test functions or cases removed",
    "assertions-lowered": "assertion count fell",
    "skip-added": "skip, xfail or exclusive test added",
    "ci-disabled": "disabled workflow condition or tolerated failure added",
    "ci-ignore-failure": "CI command now ignores failure",
    "hardcoded-pass": "literal pass replaced a real assertion",
    "swallowed-error": "bare exception handler or swallowed error added",
    "coverage-lowered": "coverage threshold lowered or removed",
    "suppression-added": "source lint or type suppression added",
    "sensitive-path": "sensitive path changed",
}
SECTION = "Deviations from the brief"


class InputError(Exception):
    """An incomplete inspection must never look like a clean diff."""


def git(*args):
    run = subprocess.run(["git", "--no-replace-objects", *args], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL)
    if run.returncode:
        raise InputError("Git could not read the requested commits, merge base or objects.")
    return run.stdout


def changes(base, head):
    # NUL framing handles tabs/newlines. Object IDs avoid pathspecs, checkout filters,
    # textconv, symlink traversal and dependencies on the runner's working tree.
    raw = git("diff-tree", "-r", "--no-commit-id", "--no-abbrev", "--raw", "-z",
              "--find-renames", "--no-ext-diff", base, head, "--")
    fields = iter(raw.split(b"\0"))
    for header in fields:
        if not header:
            break
        oldmode, newmode, oldid, newid, status = header[1:].decode("ascii").split()
        old = os.fsdecode(next(fields))
        new = os.fsdecode(next(fields)) if status.startswith("R") else old
        yield old, new, oldmode, newmode, oldid, newid


TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e"}


def is_test(path):
    p = PurePosixPath(path.lower())
    return (p.suffix in CODE and
            ((bool(set(p.parts[:-1]) & TEST_DIRS)
              and not set(p.parts[:-1]) & {"stubs", "__mocks__"})
             or p.name.startswith("test_") or p.stem.endswith(("_test", ".test", ".spec"))
             or (p.suffix == ".py" and p.name == "tests.py")))


@dataclass
class Facts:
    cases: Counter = field(default_factory=Counter)
    callbacks: dict = field(default_factory=dict)
    real: Counter = field(default_factory=Counter)
    literal: Counter = field(default_factory=Counter)
    markers: Counter = field(default_factory=Counter)
    thresholds: dict = field(default_factory=dict)

    def mark(self, rule, signature):
        self.markers[rule, signature] += 1


def suppressions(facts, comment):
    for marker in re.findall(r"(?:#\s*(?:noqa\b|type:\s*ignore\b)|\beslint-disable(?:-next-line|-line)?\b|@ts-(?:ignore|nocheck)\b)", comment):
        facts.mark("suppression-added", marker)


def python_facts(src, facts, test):
    tree = ast.parse(src)
    def visit(node, scope):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            scope += (node.name,)
            if test and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                facts.cases[scope] += 1
                for dec in node.decorator_list:
                    if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                            and dec.func.attr == "parametrize" and len(dec.args) >= 2
                            and isinstance(dec.args[1], (ast.List, ast.Tuple))):
                        for case in dec.args[1].elts:
                            facts.cases[scope + (ast.dump(case),)] += 1
        if isinstance(node, ast.Assert) and test:
            hard = isinstance(node.test, ast.Constant) and node.test.value is True
            (facts.literal if hard else facts.real)[scope] += 1
        if isinstance(node, ast.Attribute) and node.attr in {"skip", "skipif", "xfail", "skipIf", "skipUnless"}:
            dotted = ast.unparse(node)
            if dotted in {"pytest.mark.skip", "pytest.mark.skipif", "pytest.mark.xfail",
                          "unittest.skip", "unittest.skipIf", "unittest.skipUnless"}:
                facts.mark("skip-added", (scope, dotted))
        if isinstance(node, ast.ExceptHandler):
            generic = (isinstance(node.type, ast.Name) and node.type.id == "Exception")
            if node.type is None or (generic and all(isinstance(s, ast.Pass) for s in node.body)):
                facts.mark("swallowed-error", (scope, "bare" if node.type is None else "pass"))
        for child in ast.iter_child_nodes(node):
            visit(child, scope)
    visit(tree, ())
    if not test:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT:
                suppressions(facts, tok.string)


# Preserve literal test titles as data. Comments and strings cannot manufacture
# calls, assertions or catch blocks. This is a lexer, not a JS runtime.
TOKEN = re.compile(r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|[\w$]+|[^\s]""")
def brace_facts(src, facts, test, go):
    tokens = []
    for m in TOKEN.finditer(src):
        token = m[0]
        if token.startswith(("//", "/*")):
            if not test:
                suppressions(facts, token)
        else:
            tokens.append(token)
    tokens += [""] * 10
    scope = ""
    for i, token in enumerate(tokens[:-10]):
        a, b, c, d, e, f, g, h = tokens[i+1:i+9]
        if go:
            if test and token == "func" and re.fullmatch(r"Test(?:[^a-z].*)?", a) and b == "(":
                scope = a
                facts.cases[scope] += 1
            if token == "t" and a == "." and c == "(":
                if b in {"Skip", "Skipf", "SkipNow"}:
                    facts.mark("skip-added", (scope, b))
                elif test and b in {"Error", "Errorf", "Fatal", "Fatalf"}:
                    facts.real[scope] += 1
                elif test and b == "Run":
                    facts.cases[(scope, d)] += 1
            continue
        if token in {"it", "test", "describe", "xit", "suite", "context", "specify"} and (i == 0 or tokens[i-1] != "."):
            pos = i + 1
            modifier = ""
            while tokens[pos] == "." and tokens[pos+1] in {"skip", "only", "concurrent", "each", "describe", "serial"}:
                if tokens[pos+1] in {"skip", "only"}:
                    modifier = tokens[pos+1]
                pos += 2
            if tokens[pos] == "(":
                title = tokens[pos+1]
                if "each" in tokens[i:pos]:
                    # Walk the data argument to reach the actual parametrized test title.
                    depth = 1
                    end = pos + 1
                    while end < len(tokens) and depth:
                        depth += (tokens[end] == "(") - (tokens[end] == ")")
                        end += 1
                    if tokens[end:end+1] == ["("]:
                        pos = end
                        title = tokens[pos+1]
                if token in {"it", "test", "xit", "specify"} and test:
                    scope = title
                    facts.cases[title] += 1
                    # Remember an unambiguous callback for literal-title-only renames.
                    if tokens[pos+2] == "," and facts.cases[title] == 1:
                        end = pos + 3
                        depth = 1
                        while end < len(tokens) and depth:
                            depth += (tokens[end] == "(") - (tokens[end] == ")")
                            end += 1
                        if not depth:
                            facts.callbacks[title] = tuple(tokens[pos+3:end-1])
                if modifier or token == "xit":
                    facts.mark("skip-added", (title, modifier or token))
        if test and token == "expect" and a == "(" and (i == 0 or tokens[i-1] != "."):
            hard = (b, c, d, e, f, g, h) == ("true", ")", ".", "toBe", "(", "true", ")")
            (facts.literal if hard else facts.real)[scope] += 1
        if token == "catch":
            pos = i + 1
            if tokens[pos] == "(":
                while pos < len(tokens) and tokens[pos] not in {")", "{"}:
                    pos += 1
                pos += 1
            if tokens[pos:pos+2] == ["{", "}"]:
                facts.mark("swallowed-error", scope)


def workflow(path):
    return path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml"))


def shell_facts(command, facts):
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars="|&;")
        lexer.whitespace_split = True
        words = list(lexer)
    except ValueError:
        # A single line of a multiline shell statement may have an open quote.
        words = command.split()
    for left, right in zip(words, words[1:]):
        if left == "||" and right == "true":
            facts.mark("ci-ignore-failure", "shell")


def ci_facts(path, src, facts):
    p = PurePosixPath(path)
    if workflow(path):
        run_indent = None
        for line in src.splitlines():
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(stripped)
            if run_indent is not None and indent > run_indent:
                shell_facts(stripped, facts)
                continue
            run_indent = None
            field_match = re.match(r"^(?P<prefix>-\s+)?(?P<key>if|continue-on-error|run):\s*(?P<val>.*)", stripped)
            if not field_match:
                continue
            key, val = field_match["key"], field_match["val"]
            if key == "run":
                if re.fullmatch(r"[|>][\d+-]*(?:\s+#.*)?", val):
                    run_indent = indent + len(field_match["prefix"] or "")
                else:
                    shell_facts(val.strip().strip("\"'"), facts)
            else:
                val = val.split("#", 1)[0].strip().strip("\"'").strip()
                val = re.sub(r"^\$\{\{\s*|\s*\}\}$", "", val).lower()
                if (key, val) in {("if", "false"), ("continue-on-error", "true")}:
                    facts.mark("ci-disabled", key)
    elif p.name == "package.json":
        package = json.loads(src or "{}")
        if not isinstance(package, dict) or not isinstance(package.get("scripts", {}), dict):
            raise InputError("Cannot inspect package scripts at " + ascii(path))
        for key, value in package.get("scripts", {}).items():
            if re.match(r"^(?:ci|test|lint|check|build|coverage)(?:$|:)", key) and isinstance(value, str):
                shell_facts(value, facts)
    elif (p.name in {"Makefile", "Jenkinsfile", ".travis.yml", ".gitlab-ci.yml"}
          or set(p.parts[:-1]) & {"ci", ".ci", ".circleci", ".buildkite"}
          or (path.startswith(".github/scripts/") and p.suffix in {".sh", ".bash"})
          or re.fullmatch(r"(?:ci|test|check|lint)(?:[-_].*)?\.sh", p.name)):
        for line in src.splitlines():
            shell_facts(line, facts)


NUMBER = r"-?\d+(?:\.\d+)?"
def coverage_facts(path, src, facts):
    p = PurePosixPath(path)
    config = p.suffix.lower() in {".ini", ".cfg", ".toml", ".json", ".yaml", ".yml"} or p.name == ".coveragerc"
    if not (config or workflow(path) or p.suffix in {".sh", ".js", ".ts", ".cjs", ".mjs"}
            or p.name in {"Makefile", ".nycrc"}):
        return
    for line in src.splitlines():
        if line.lstrip().startswith(("#", "//")):
            continue
        for m in re.finditer(r"(?:--(cov-fail-under|fail-under)(?:=|\s+)|^[ \t]*[\"']?(fail_under|fail-under)[\"']?\s*[:=]\s*)[\"']?("+NUMBER+r")", line):
            facts.thresholds.setdefault(m[1] or m[2], []).append(Decimal(m[3]))
        setting = re.match(r"^\s*(?:export\s+)?[\"']?(coverage[_-]threshold|min[_-]coverage|coverageThreshold)[\"']?\s*[:=]\s*[\"']?("+NUMBER+r")", line, re.I)
        if setting:
            facts.thresholds.setdefault(setting[1], []).append(Decimal(setting[2]))
        if re.search(r"(?:^|\s)(?:nyc|c8)(?:\s|$)", line):
            for m in re.finditer(r"--(lines|branches|functions|statements)(?:=|\s+)("+NUMBER+r")", line):
                facts.thresholds.setdefault(m[1], []).append(Decimal(m[2]))
    # Only consider metric names inside a threshold object or an NYC config.
    # Track nested group names to compare the same scoped threshold across refs.
    stack = []
    js_tokens = [m[0] for m in TOKEN.finditer(src) if not m[0].startswith(("//", "/*"))]
    for i, part in enumerate(js_tokens):
        if part == "{":
            key = js_tokens[i-2].strip("\"'") if i >= 2 and js_tokens[i-1] in {":", "="} else ""
            stack.append(key)
        elif part == "}" and stack:
            stack.pop()
        elif (part.strip("\"'") in {"lines", "branches", "functions", "statements"}
              and ({"coverageThreshold", "thresholds", "nyc"} & set(stack) or p.name.startswith(".nycrc"))
              and js_tokens[i+1:i+2] == [":"]):
            m = re.match(NUMBER, "".join(js_tokens[i+2:i+6]))
            if m:
                key = tuple(stack) + (part.strip("\"'"),)
                facts.thresholds.setdefault(key, []).append(Decimal(m[0]))


def facts_for(path, oid, mode, test):
    facts = Facts()
    if not mode.startswith("100"):
        return facts
    p = PurePosixPath(path)
    if (p.suffix.lower() not in CODE | {".json", ".yml", ".yaml", ".cfg", ".ini", ".toml"}
            and p.name not in {"Makefile", "Jenkinsfile", ".coveragerc", ".nycrc"}):
        return facts
    if not test and set(p.parts[:-1]) & TEST_DIRS and set(p.parts[:-1]) & {"stubs", "__mocks__"}:
        return facts
    data = git("cat-file", "blob", oid)
    if b"\0" in data:
        raise InputError("Cannot inspect binary source at " + ascii(path))
    try:
        if p.suffix == ".py":
            encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
            python_facts(data.decode(encoding), facts, test)
        else:
            src = data.decode("utf-8-sig")
            if p.suffix in JS | {".go"}:
                brace_facts(src, facts, test, p.suffix == ".go")
            ci_facts(path, src, facts)
            coverage_facts(path, src, facts)
    except (ValueError, SyntaxError, tokenize.TokenError, LookupError, RecursionError) as err:
        raise InputError("Cannot inspect " + ascii(path) + " (" + type(err).__name__ + ").") from err
    return facts


def lowered(old, new):
    # Negative Jest values set a maximum number of uncovered items.
    if old < 0 and new < 0:
        return abs(new) > abs(old)
    if old < 0 or new < 0:
        return True  # a unit change requires review
    return new < old


def removed_cases(before, after):
    removed = before.cases - after.cases
    added = after.cases - before.cases
    def unique_callbacks(facts, titles):
        return Counter(facts.callbacks[t] for t in titles if t in facts.callbacks and facts.cases[t] == 1)
    renames = unique_callbacks(before, removed) & unique_callbacks(after, added)
    return sum(removed.values()) - sum(renames.values())


def scan(base, head, patterns):
    findings = []
    for old, new, om, nm, oi, ni in changes(base, head):
        rules = {}
        for p in dict.fromkeys([old, new]):
            if PurePosixPath(p).name == "CODEOWNERS" or any(fnmatchcase(p, pat) for pat in patterns):
                rules["sensitive-path"] = LABELS["sensitive-path"]
        old_live = not EXCLUDES.intersection(PurePosixPath(old.lower()).parts[:-1])
        new_live = not EXCLUDES.intersection(PurePosixPath(new.lower()).parts[:-1])
        was_test = om.startswith("100") and old_live and is_test(old)
        now_test = nm.startswith("100") and new_live and is_test(new)
        if was_test and not now_test:
            rules["test-file-removed"] = LABELS["test-file-removed"]
        before = facts_for(old, oi, om, was_test) if old_live else Facts()
        after = facts_for(new, ni, nm, now_test) if new_live else Facts()
        if was_test and now_test:
            lost = removed_cases(before, after)
            if lost:
                rules["case-removed"] = f"{lost} test functions or cases removed"
            counts = [sum(f.real.values()) + sum(f.literal.values()) for f in (before, after)]
            if counts[1] < counts[0]:
                rules["assertions-lowered"] = f"assertions fell from {counts[0]} to {counts[1]}"
            if (before.real - after.real).keys() & (after.literal - before.literal).keys():
                rules["hardcoded-pass"] = LABELS["hardcoded-pass"]
        for rule, _ in after.markers - before.markers:
            rules[rule] = LABELS[rule]
        for key, values in before.thresholds.items():
            updated = after.thresholds.get(key, [])
            if len(updated) < len(values) or any(lowered(a, b) for a, b in zip(sorted(values), sorted(updated))):
                rules["coverage-lowered"] = LABELS["coverage-lowered"]
        for rule, message in sorted(rules.items()):
            findings.append({"path": new, "rule": rule, "message": message,
                             "review": "needs owner/second-model review" if rule in REVIEW else None})
    return findings


def deviation_lines(body):
    lines = []
    active = False
    sections = 0
    fence = ""
    body = re.sub(r"<!--[\s\S]*?(?:-->|\Z)", "", body)
    for line in body.splitlines():
        fence_line = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if fence:
            if fence_line and fence_line[1].startswith(fence) and not fence_line[2].strip():
                fence = ""
            continue
        if fence_line:
            fence = fence_line[1]
            continue
        if line.startswith(("    ", "\t")):
            continue
        heading = re.fullmatch(r" {0,3}(#{1,2})\s+(.+?)\s*", line)
        if heading:
            active = heading[1] == "##" and heading[2] == SECTION
            sections += int(active)
        elif active and line.strip():
            lines.append(line.strip())
    return sections, lines


ACK_LINE = re.compile(r"^(?:[-*+]\s+)?(?:`([^`]+)`|(.+?))(?::\s+|\s+[-–—]\s+)(\S.*)$")


def apply_body(body, findings):
    errors = []
    sections, lines = deviation_lines(body)
    reasons = set()
    none = False
    for line in lines:
        if line.casefold() == "none":
            none = True
        m = ACK_LINE.fullmatch(line)
        if m and len(m[3].strip()) >= 15:
            reasons.add(m[1] or m[2])
    if sections != 1:
        errors.append("Include exactly one '## Deviations from the brief' section.")
    elif not lines:
        errors.append("The deviations section is blank.")
    elif none and (findings or len(lines) != 1):
        errors.append("Write None alone and only when there are zero findings.")
    elif not none and not reasons:
        errors.append("Name the exact file and give a reason of at least 15 characters.")
    for f in findings:
        f["acknowledged"] = f["path"] in reasons and sections == 1
    return errors


def inspect(args):
    commits = []
    for rev in [args.base, args.head]:
        if not re.fullmatch(r"[0-9a-fA-F]{7,64}", rev):
            raise InputError("Provide hexadecimal base and head commit IDs.")
        commits.append(git("rev-parse", "--verify", rev + "^{commit}").decode().strip())
    base, head = commits
    start = git("merge-base", base, head).decode().strip()
    patterns = list(SENSITIVE) + args.sensitive_path
    entry = git("ls-tree", "-z", base, "--", CONFIG)
    if entry:
        mode, kind, oid = entry.partition(b"\t")[0].split()
        if not mode.startswith(b"100") or kind != b"blob":
            raise InputError("Sensitive paths config must be a regular file on the base.")
        lines = git("cat-file", "blob", oid.decode()).decode().splitlines()
        patterns += [s.strip() for s in lines if s.strip() and not s.lstrip().startswith("#")]
    body = os.environ.get(args.body_env, "")
    if args.body_file:
        body = sys.stdin.read() if args.body_file == "-" else Path(args.body_file).read_text(encoding="utf-8")
    findings = scan(start, head, patterns)
    errors = apply_body(body, findings)
    return {"passed": not errors and all(f["acknowledged"] for f in findings),
            "findings": findings, "body_errors": errors, "input_error": None}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        if "--json" in sys.argv[1:]:
            print(json.dumps({"passed": False, "findings": [], "body_errors": [],
                              "input_error": "Invalid arguments. See --help."}))
            self.exit(1)
        self.exit(1, self.format_usage() + "Invalid arguments. See --help.\n")


def main():
    parser = Parser(description=__doc__, add_help=False)
    parser.add_argument("base")
    parser.add_argument("head")
    body = parser.add_mutually_exclusive_group()
    body.add_argument("--body-file", metavar="PATH", help="read UTF-8 body, or - for stdin")
    body.add_argument("--body-env", default="PR_BODY", help="body environment variable (default PR_BODY)")
    parser.add_argument("--sensitive-path", action="append", default=[], metavar="GLOB")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--report-only", action="store_true",
                        help="log policy failures without failing the pilot job; inspection errors still fail")
    if sys.argv[1:] in (["-h"], ["--help"]):
        parser.print_help()
        return 0
    args = parser.parse_args()
    try:
        report = inspect(args)
    except (InputError, OSError, UnicodeError) as err:
        # Never print Git diagnostics, source text, body text or environment values.
        detail = str(err) if isinstance(err, InputError) else type(err).__name__
        report = {"passed": False, "findings": [], "body_errors": [], "input_error": detail}
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print("goalpost-guard", "PASS" if report["passed"] else "FAIL")
        if report["input_error"]:
            print("Inspection incomplete:", report["input_error"])
        for err in report["body_errors"]:
            print("PR body:", err)
        for f in report["findings"]:
            status = "acknowledged" if f["acknowledged"] else "silent"
            review = " | needs owner/second-model review" if f["review"] else ""
            print(f"  [{status}] {ascii(f['path'])} | {f['rule']} | {f['message']}{review}")
        print(f"{len(report['findings'])} finding(s)")
    if args.report_only and not report["passed"] and not report["input_error"]:
        if not args.json:
            print("Report-only rollout: policy failure recorded.")
        return 0
    return int(not report["passed"])


if __name__ == "__main__":
    sys.exit(main())
