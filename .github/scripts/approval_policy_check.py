#!/usr/bin/env python3
"""approval-policy check: dependency-free (Python 3 stdlib only).

Reads .github/approval-policy.yml (from the DEFAULT branch, never the PR head), the PR's
changed files, reviews, comments and CI results, and posts the commit status
`approval-policy` on the PR head: success only when every requirement of every
matched path class is evidenced at the exact head. It fails closed: an unparseable
or unknown-key policy, an unclassified path, a truncated file list, a missing patch
on a migration file, or any API error gives `failure` (or exits non-zero).

Modes:
  --validate POLICY                      parse + schema-check the policy, exit 0/1
  --fixture FIXTURE.json --policy P      evaluate offline data (tests), print JSON result
  --event EVENT.json --policy P          GitHub Actions: evaluate PR(s) named by the event, post status
  --repo OWNER/NAME --pr N --policy P    evaluate one PR via the API (add --dry-run to not post)

The evidence formats are defined in skills/fleet-doctrine/references/review-protocol.md (P10). Full 40-char SHAs only;
lines must start the line and sit outside code fences and '>' quotes:
  REVIEW head <sha> | <seat>: APPROVE|CHANGES_REQUESTED|NO VERDICT ... | reports: ...   (verdict first in each field)
  INDEPENDENT REVIEW PANEL head <sha> | <seat>: ... | ...
  FABLE GREEN-LIGHT head <sha> | decision: <DECISION> | ref: reports/fable-greenlights/<file>
  MIGRATION GATE head <sha> | downgrade: <evidence> | backward-compatible: yes | backup: <id>
Only comments by the policy's trusted lane/owner logins count for these lines; a REVIEW line's seat APPROVE counts
only when it cites that reviewer's own output file (`reports: <path>`, bound per seat, see v3.2). The PR-opening
lane login may post these lines (owner ruling Q4, DECISIONS 2026-11-29 08:31Z). Fleet logins count through a formal
review at the exact head or a comment whose first line is exactly "[<label>:] APPROVE at <sha>". Any change-request wording, or unclear approval
wording, in a fleet comment or COMMENTED review blocks; so does a formal or dismissed CHANGES_REQUESTED. A block lasts
until the same account approves the exact head later, or the owner's formal APPROVE at the exact head, newer than the
block, clears it (Q3). The owner's formal APPROVE clears owner-only and fills one seat. The PR author's own formal
review or fleet comment never fills a seat.

Threat model (DECISIONS 2026-11-29 08:31Z): this check guards against OUR OWN agents' mistakes, not a malicious
insider with write access. Every reader returns what it fully read or UNKNOWN, and UNKNOWN only escalates (red for
paths, owner-only for content and migrations, a block for evidence). ACCEPTED RISK (Q1): any same-repo writer with
statuses: write can post this context; there is no GitHub App pin. P10 step 2 (fresh dispatch run) is the lane check.

v3.1 (ShieldCortex-internal#276): a renamed or copied file is classified under BOTH names (union, so the stricter
class wins) and always takes the default class too, so it is never docs/tests-only; the CI waivers never apply
when an old name is code (path waiver: every name must match; class waiver: never for a rename/copy). Seat labels
match an alias exactly. f-string text, and comments (any case) outside the downgrade body, count as mentions of
`downgrade`; the whole `def downgrade(...)` signature is scanned for destructive calls.

v3.2 (ShieldCortex-internal#277; TARS on ShieldCortex#1193): (a) a seat's CHANGES_REQUESTED on a REVIEW line, at ANY
head, blocks until a qualifying APPROVE for that seat (exact head, its own report) posted strictly later, or the
owner's Q3 clearance; an APPROVE without its own report, a NO VERDICT or an older-head APPROVE clears nothing.
(b) each seat APPROVE is bound to its OWN report: a `reports/...` file named in that seat's field, else a file in
the line's `reports:` field whose file name names that seat (an alias as a whole token) and no other seat. A
directory, a shared file, or one report cited for two seats fills no seat.
v3.2 panel rounds 1-3: every cited report must be a file path (an extension, no trailing slash; wrapping Markdown
and trailing punctuation stripped; a `reports:` entry also needs a directory), parsed as a whole token and compared
after one normalisation (`./`, `a/./b`, letter case). Placeholder words in `reports:` void the field, also when
wrapped or punctuated (`(none)`, `TBD.`, round 3); the same word inside a path does not. Each seat field binds
only its own report; an inline report whose file name names another seat binds nothing. A report that one seat
cited in any exact-head APPROVE is never another seat's: each APPROVE citing it is disqualified (only those), and a
disqualified APPROVE lifts no block. A seat
APPROVE is timed by its comment's creation, so editing an old comment never re-times it past a later
CHANGES_REQUESTED. A later NO VERDICT or report-less APPROVE leaves an earlier qualifying APPROVE standing (only a
CHANGES_REQUESTED replaces it). Known limits (owner threat model): editing a posted comment to delete a negative
line removes that block, since the API gives no edit history (lanes never edit evidence lines; they post anew);
and a REVIEW line must carry the full 40-character head SHA or it is not read at all.
"""
import io
import json
import os
import posixpath
import re
import sys
import tokenize
import urllib.error
import urllib.request

STATUS_CONTEXT = "approval-policy"
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")


class PolicyError(Exception):
    pass


# --------------------------------------------------------------------------- YAML subset
# Supported: block mappings, block lists of scalars or mappings, flow lists of scalars
# [a, "b"], plain/single/double-quoted scalars, true/false, integers, full-line and
# trailing comments. Anything else (tabs, anchors, aliases, tags, block scalars, flow
# mappings, duplicate keys, multi-docs) is rejected so the policy can never be
# read differently by a person and by this script.

_FORBIDDEN_START = ("&", "*", "!", "|", ">", "{", "%", "@", "`")


def _strip_comment(line):
    out, q = [], None
    for i, ch in enumerate(line):
        if q:
            out.append(ch)
            if ch == q:
                q = None
            continue
        if ch in ("'", '"'):
            q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    if q:
        raise PolicyError("unterminated quote: %r" % line)
    return "".join(out).rstrip()


def _scalar(tok, lineno):
    tok = tok.strip()
    if tok == "":
        raise PolicyError("line %d: empty value" % lineno)
    if tok[0] in ('"', "'"):
        if len(tok) < 2 or tok[-1] != tok[0]:
            raise PolicyError("line %d: bad quoted scalar %r" % (lineno, tok))
        body = tok[1:-1]
        if tok[0] == '"':
            if "\\" in body:
                raise PolicyError("line %d: escapes not supported" % lineno)
        else:
            body = body.replace("''", "'")
        return body
    if tok.startswith(_FORBIDDEN_START) or tok in ("~", "null", "Null", "NULL"):
        raise PolicyError("line %d: unsupported YAML construct %r" % (lineno, tok))
    if tok.startswith("[") or tok.endswith("]"):
        if not (tok.startswith("[") and tok.endswith("]")):
            raise PolicyError("line %d: bad flow list %r" % (lineno, tok))
        inner = tok[1:-1].strip()
        if not inner:
            return []
        items, cur, q = [], [], None
        for ch in inner:
            if q:
                cur.append(ch)
                if ch == q:
                    q = None
            elif ch in ("'", '"'):
                q = ch
                cur.append(ch)
            elif ch == ",":
                items.append("".join(cur))
                cur = []
            elif ch in "[]{}":
                raise PolicyError("line %d: nested flow collections not supported" % lineno)
            else:
                cur.append(ch)
        items.append("".join(cur))
        return [_scalar(x, lineno) for x in items]
    if ": " in tok or tok.endswith(":"):
        raise PolicyError("line %d: unexpected mapping in scalar %r" % (lineno, tok))
    if tok in ("true", "True"):
        return True
    if tok in ("false", "False"):
        return False
    if tok.lower() in ("yes", "no", "on", "off"):
        raise PolicyError("line %d: ambiguous boolean %r; use true/false or quote it" % (lineno, tok))
    if re.fullmatch(r"-?[0-9]+", tok):
        return int(tok)
    return tok


def parse_yaml_subset(text):
    if "\t" in text:
        raise PolicyError("tabs are not allowed")
    lines = []
    for n, raw in enumerate(text.splitlines(), 1):
        if raw.strip() in ("---", "...") :
            raise PolicyError("line %d: document markers not supported" % n)
        s = _strip_comment(raw)
        if s.strip():
            lines.append((n, len(s) - len(s.lstrip(" ")), s.strip()))
    if not lines:
        raise PolicyError("empty policy")
    pos = [0]

    def parse_block(indent):
        n, ind, content = lines[pos[0]]
        if ind != indent:
            raise PolicyError("line %d: bad indentation" % n)
        if content.startswith("- ") or content == "-":
            return parse_list(indent)
        return parse_map(indent)

    def parse_map(indent, first=None):
        out = {}
        while pos[0] < len(lines):
            n, ind, content = lines[pos[0]]
            if first is not None:
                content, ind, first = first, indent, None
            elif ind < indent:
                break
            elif ind > indent:
                raise PolicyError("line %d: unexpected indentation" % n)
            if content.startswith("- "):
                raise PolicyError("line %d: list item where a key was expected" % n)
            m = re.fullmatch(r"([A-Za-z0-9_.-]+):(?:\s+(.*))?", content)
            if not m:
                raise PolicyError("line %d: expected 'key: value', got %r" % (n, content))
            key, val = m.group(1), m.group(2)
            if key in out:
                raise PolicyError("line %d: duplicate key %r" % (n, key))
            pos[0] += 1
            if val is None or val == "":
                if pos[0] >= len(lines) or lines[pos[0]][1] <= indent:
                    raise PolicyError("line %d: key %r has no value" % (n, key))
                out[key] = parse_block(lines[pos[0]][1])
            else:
                out[key] = _scalar(val, n)
        return out

    def parse_list(indent):
        out = []
        while pos[0] < len(lines):
            n, ind, content = lines[pos[0]]
            if ind < indent:
                break
            if ind > indent:
                raise PolicyError("line %d: unexpected indentation" % n)
            if not (content.startswith("- ") or content == "-"):
                break
            item = content[1:].strip()
            if item == "":
                raise PolicyError("line %d: empty list item" % n)
            if re.match(r"[A-Za-z0-9_.-]+:(\s|$)", item):
                # mapping item: first key inline, the rest indented by 2 more
                sub_indent = indent + 2
                out.append(parse_map(sub_indent, first=item))
            else:
                pos[0] += 1
                out.append(_scalar(item, n))
        return out

    result = parse_block(0)
    if pos[0] != len(lines):
        n = lines[pos[0]][0]
        raise PolicyError("line %d: trailing content not parsed" % n)
    if not isinstance(result, dict):
        raise PolicyError("policy root must be a mapping")
    return result


# --------------------------------------------------------------------------- schema
TOP_KEYS = {"version", "repo", "lane", "trusted", "seats", "fleet_stand_in", "stand_in_logins", "stand_in_formal_only",
            "ci", "fable", "classes", "default_class"}
TRUSTED_KEYS = {"owner", "lane", "fleet"}
CI_KEYS = {"require_at_least_one", "ignore", "required", "required_unless_only", "required_unless_all_paths", "app"}
FABLE_KEYS = {"approve_decisions"}
CLASS_KEYS = {"name", "purpose", "paths", "labels", "titles", "require", "destructive_patterns",
              "content_patterns", "content_exclude_paths", "exclude_paths", "scan_whole_file"}
REQ_KEYS = {"seats", "any_seats", "fable", "owner", "migration_gate", "ci"}


def _need(cond, msg):
    if not cond:
        raise PolicyError(msg)


def _strlist(v, where, allow_empty=False):
    _need(isinstance(v, list) and all(isinstance(x, str) and x for x in v), "%s must be a list of strings" % where)
    _need(allow_empty or v, "%s must not be empty" % where)
    return v


def validate_policy(p):
    _need(isinstance(p, dict), "policy must be a mapping")
    unknown = set(p) - TOP_KEYS
    _need(not unknown, "unknown top-level key(s): %s" % ", ".join(sorted(unknown)))
    _need(p.get("version") == 1, "version must be 1")
    _need(isinstance(p.get("repo"), str) and "/" in p["repo"], "repo must be owner/name")
    t = p.get("trusted")
    _need(isinstance(t, dict), "trusted must be a mapping")
    _need(not (set(t) - TRUSTED_KEYS), "unknown trusted key(s)")
    for k in TRUSTED_KEYS:
        _strlist(t.get(k, []), "trusted.%s" % k, allow_empty=(k != "lane"))
    seats = p.get("seats")
    _need(isinstance(seats, dict) and seats, "seats must be a non-empty mapping of seat -> aliases")
    for s, al in seats.items():
        _strlist(al, "seats.%s" % s)
    _need(isinstance(p.get("fleet_stand_in", False), bool), "fleet_stand_in must be true/false")
    _need(isinstance(p.get("stand_in_formal_only", False), bool), "stand_in_formal_only must be true/false")
    if "stand_in_logins" in p:
        _strlist(p["stand_in_logins"], "stand_in_logins", allow_empty=True)
        fl = {x.lower() for x in t.get("fleet", [])}
        _need(all(x.lower() in fl for x in p["stand_in_logins"]), "stand_in_logins must be listed in trusted.fleet")
    ci = p.get("ci", {})
    _need(isinstance(ci, dict) and not (set(ci) - CI_KEYS), "ci has unknown keys")
    _need(isinstance(ci.get("require_at_least_one", True), bool), "ci.require_at_least_one must be bool")
    _strlist(ci.get("ignore", []), "ci.ignore", allow_empty=True)
    _strlist(ci.get("required", []), "ci.required", allow_empty=True)
    _strlist(ci.get("required_unless_only", []), "ci.required_unless_only", allow_empty=True)
    _strlist(ci.get("required_unless_all_paths", []), "ci.required_unless_all_paths", allow_empty=True)
    _need(isinstance(ci.get("app", "github-actions"), str), "ci.app must be a string")
    fb = p.get("fable", {})
    _need(isinstance(fb, dict) and not (set(fb) - FABLE_KEYS), "fable has unknown keys")
    _strlist(fb.get("approve_decisions", ["MERGE"]), "fable.approve_decisions")
    classes = p.get("classes")
    _need(isinstance(classes, list) and classes, "classes must be a non-empty list")
    names = set()
    for c in classes:
        _need(isinstance(c, dict), "each class must be a mapping")
        unk = set(c) - CLASS_KEYS
        _need(not unk, "class %r: unknown key(s) %s" % (c.get("name"), ", ".join(sorted(unk))))
        name = c.get("name")
        _need(isinstance(name, str) and re.fullmatch(r"[a-z0-9-]+", name or ""), "class name must be [a-z0-9-]+")
        _need(name not in names, "duplicate class %r" % name)
        names.add(name)
        _need(any(k in c for k in ("paths", "labels", "titles", "content_patterns")),
              "class %r needs paths, labels, titles or content_patterns" % name)
        for k in ("paths", "labels", "titles", "destructive_patterns", "content_patterns",
                  "content_exclude_paths", "exclude_paths", "scan_whole_file"):
            if k in c:
                _strlist(c[k], "class %s.%s" % (name, k))
        for rx in c.get("titles", []) + c.get("destructive_patterns", []) + c.get("content_patterns", []):
            try:
                re.compile(rx)
            except re.error as e:
                raise PolicyError("class %s: bad regex %r: %s" % (name, rx, e))
        r = c.get("require")
        _need(isinstance(r, dict) and r, "class %r: require must be a non-empty mapping" % name)
        unk = set(r) - REQ_KEYS
        _need(not unk, "class %r: unknown requirement(s) %s" % (name, ", ".join(sorted(unk))))
        if "seats" in r:
            _strlist(r["seats"], "class %s.require.seats" % name)
            for s in r["seats"]:
                _need(s in seats, "class %r requires unknown seat %r" % (name, s))
        if "any_seats" in r:
            _need(isinstance(r["any_seats"], int) and not isinstance(r["any_seats"], bool) and r["any_seats"] >= 1,
                  "class %r: any_seats must be an integer >= 1" % name)
        for b in ("fable", "owner", "migration_gate", "ci"):
            if b in r:
                _need(isinstance(r[b], bool), "class %r: require.%s must be true/false" % (name, b))
        _need(r.get("ci", True) is True, "class %r: ci cannot be switched off" % name)
        _need(any(r.get(k) for k in ("seats", "any_seats", "owner")),
              "class %r must require seats, any_seats or owner" % name)
        if c.get("scan_whole_file"):
            _need(c.get("destructive_patterns"), "class %r: scan_whole_file needs destructive_patterns" % name)
        if c.get("destructive_patterns"):
            _need(r.get("migration_gate") is True, "class %r: destructive_patterns only on a migration_gate class" % name)
    dc = p.get("default_class")
    if dc is not None:
        _need(dc in names, "default_class %r is not a class" % dc)
    for k in ci.get("required_unless_only", []):
        _need(k in names, "ci.required_unless_only names unknown class %r" % k)
    return p


def load_policy(path):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        raise PolicyError("cannot read policy %s: %s" % (path, e))
    return validate_policy(parse_yaml_subset(text))


# --------------------------------------------------------------------------- matching
def glob_to_regex(pat):
    anchored = pat.startswith("/")
    pat = pat.lstrip("/")
    i, out = 0, []
    while i < len(pat):
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    body = "".join(out)
    if not anchored and "/" not in pat:
        body = "(?:.*/)?" + body  # bare name: match at any depth
    if pat.endswith("/"):
        body += ".*"
    # case-insensitive and DOTALL: errs towards matching (stricter); `**` spans every character
    return re.compile(r"\A" + body + r"\Z", re.I | re.S)


CONTROL_RX = re.compile(r"[\x00-\x1f\x7f]")


def file_names(f):
    """Every name a changed file has in this PR: the head name and, for a rename or copy, the old one."""
    return [f["filename"]] + ([f["previous_filename"]] if f.get("previous_filename") else [])


MOVE_STATUSES = ("renamed", "copied")


def is_move(f):
    """A rename or a copy: GitHub gives it an old name, a renamed/copied status, or both."""
    return bool(f.get("previous_filename")) or f.get("status") in MOVE_STATUSES


def classify(policy, pr, files):
    """Return (per_file: {path: [class names]}, pr_level: [class names], problems).
    v3.1: each name of a file (the head name and, for a rename or copy, the old name) is classified on its own,
    with that class's exclude_paths applied to that name alone; the file takes the UNION, so the stricter class
    always wins. A name with no non-default hit takes the default class, or is unclassified (red) when the
    default does not match it either. A rename or copy is never docs/tests-only: it always takes the default
    class as well (red when the policy has no default class that matches it)."""
    classes = policy["classes"]
    default = policy.get("default_class")
    compiled = {c["name"]: [glob_to_regex(g) for g in c.get("paths", [])] for c in classes}
    excluded = {c["name"]: [glob_to_regex(g) for g in c.get("exclude_paths", [])] for c in classes}
    labels = {lab.lower() for lab in pr.get("labels", [])}
    title = pr.get("title", "")
    pr_level = []
    for c in classes:
        if any(lab.lower() in labels for lab in c.get("labels", [])) or any(
                re.search(rx, title, re.I) for rx in c.get("titles", [])):
            pr_level.append(c["name"])

    def default_matches(n):  # the default class's own exclude_paths apply too (v3.1 r2: Sol F2, Daybreak F2)
        return bool(default) and any(rx.match(n) for rx in compiled[default]) and \
            not any(rx.match(n) for rx in excluded[default])

    per_file, problems = {}, []
    for f in files:
        names = file_names(f)
        if any(CONTROL_RX.search(n) for n in names):
            # a path this check cannot be sure it classifies the way git and a reader do: red, never a weaker class
            problems.append("unsupported character in path: %r" % f["filename"])
        if f.get("status") in MOVE_STATUSES and not f.get("previous_filename"):
            problems.append("%s file without its old name: %s" % (f["status"], f["filename"]))
        hit = []
        for n in names:
            own = [c["name"] for c in classes if c["name"] != default
                   and any(rx.match(n) for rx in compiled[c["name"]])
                   and not any(rx.match(n) for rx in excluded[c["name"]])]
            if not own:
                if default_matches(n):
                    own = [default]
                else:
                    problems.append("unclassified path: %s" % n)
            hit += [x for x in own if x not in hit]
        if is_move(f) and default not in hit:
            if any(default_matches(n) for n in names):
                hit.append(default)  # a rename or copy is never docs/tests-only
            else:
                problems.append("renamed or copied file and no default class matches it: %s" % f["filename"])
        per_file[f["filename"]] = hit
    return per_file, pr_level, problems


# --------------------------------------------------------------------------- evidence
SHA40 = r"[0-9a-f]{40}"
REVIEW_LINE_RX = re.compile(r"^(?:INDEPENDENT REVIEW PANEL|REVIEW)\s+head\s+(" + SHA40 + r")\b(.*)$", re.I | re.M)
FABLE_RX = re.compile(r"^FABLE GREEN-LIGHT\s+head\s+(" + SHA40 + r")\s*\|\s*decision:\s*([^|\n]+?)\s*\|\s*ref:\s*(\S[^|\n]*?)\s*$",
                      re.I | re.M)
MIG_RX = re.compile(r"^MIGRATION GATE\s+head\s+(" + SHA40 + r")\s*\|(.*)$", re.I | re.M)
# a seat field must START with its verdict: "sol: APPROVE ...". Anything else is no verdict.
SEAT_VERDICT_RX = re.compile(r"^\W*(APPROVED?|CHANGES[ _]REQUESTED|REQUEST(?:ED)?[ _]CHANGES|NOT[ _]APPROVED?|BLOCK(?:ED)?|"
                             r"REJECT(?:ED)?|FIX|NO[ _]VERDICT)\b", re.I)
# Fleet verdict grammar (one grammar for fleet comments and formal COMMENTED review bodies):
# POSITIVE only when the FIRST physical line is exactly "[<label>:] [**]APPROVE[D][**] at|@ [`]<40-hex>[`][**][.]".
# "Astra source review: **APPROVE** at `<sha>`" and "LOOP-REVIEW: APPROVE @<sha>" fit; "APPROVE at <sha> once ..." does not.
FLEET_APPROVE_LINE_RX = re.compile(r"\A\s*(?:([A-Za-z0-9 ._/()+-]{1,60}):\s*)?\*{0,2}\s*APPROVED?\s*\*{0,2}\s*(?:\bat\b|@)\s*`?("
                                   + SHA40 + r")`?\s*\*{0,2}\s*\.?\s*\Z", re.I)
LABEL_NEGATION_RX = re.compile(r"\b(?:not|never|no|unable|cannot|can'?t|won'?t|would|will|if|once|after|until|pending|yet)\b", re.I)
# NEGATIVE: review-specific change-request wording ANYWHERE in the raw body, quotes and fences included ...
FLEET_NEGATIVE_RX = re.compile(
    r"\b(?:CHANGES?[ _-]REQUESTED|REQUEST(?:ED|ING)?[ _-]CHANGES|CHANGES\s*@|NOT[ _-]APPROVED?|HELD[ _-]BEHIND|"
    r"DO\s+NOT\s+MERGE|DON'?T\s+MERGE|(?:CANNOT|CAN'?T|UNABLE\s+TO|WON'?T|WOULD\s*N'?O?T|NOT)\s+(?:YET\s+)?APPROVE\w*|"
    r"NOT\s+YET|NO[ _-]VERDICT)\b", re.I)
# ... and the plain words block/reject in a verdict position at the start of any line ("BLOCK", "Verdict: REJECTED",
# "> blocked"), so "non-blocking nit" or "deploy blocked on billing" mid-sentence is not a verdict
FLEET_NEGATIVE_LINE_RX = re.compile(r"^\W*(?:[^:\n]{0,60}:\s*)?\W{0,4}(?:BLOCK(?:S|ED|ER|ERS|ING)?|REJECT\w*)\b", re.I | re.M)
# UNCLEAR counts as NEGATIVE: a body that talks about approval or a verdict but is not a POSITIVE line
FLEET_UNCLEAR_RX = re.compile(r"\b(?:APPROV\w*|LGTM|VERDICT)\b", re.I)
FABLE_REF_RX = re.compile(r"\Areports/fable-greenlights/[A-Za-z0-9][A-Za-z0-9._-]*\.md\Z")
EMPTY_EVIDENCE_RX = re.compile(r"^(none|no|n/?a|tbd|todo|skip(ped)?|-+|\?+)$|\b(not\s+(tested|run|taken|done)|untested|no\s+backup|pending)\b",
                               re.I)


FENCE_RX = re.compile(r"^\s{0,3}(`{3,}|~{3,})")


def strip_quoted(body):
    """Drop fenced code blocks and '>' quoted lines: examples and quotes are never positive evidence.
    A fence closes only with the same character at least as long (CommonMark); an unclosed fence
    hides everything after it."""
    out, fence = [], None
    for line in (body or "").splitlines():
        m = FENCE_RX.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and \
                    not line.strip()[len(m.group(1)):].strip():
                fence = None
            continue
        if m:
            fence = m.group(1)
            continue
        if line.lstrip().startswith(">"):
            continue
        out.append(line)
    return "\n".join(out)


def _head_match(sha, head):
    return bool(sha) and len(sha) == 40 and sha.lower() == head.lower()  # full SHA only


def _verdict(text):
    m = SEAT_VERDICT_RX.match(text.strip())
    if not m:
        return "NO_VERDICT"
    v = m.group(1).upper().replace(" ", "_")
    if v.startswith("APPROVE"):
        return "APPROVE"
    if v.startswith("NO_"):
        return "NO_VERDICT"
    return "CHANGES_REQUESTED"


def seat_of(label, seats):
    """v3.1: exact (case-insensitive) alias match only; `not-sol` or `x/sol` fill no seat."""
    lab = label.strip().lower()
    for s, aliases in seats.items():
        if any(lab == a.lower() for a in aliases):
            return s
    return None


# v3.2 (SCI#277 b): a reports/... file named inside a seat's own field binds that seat ("sol: APPROVE (opus
# substitute) reports/x/sol-sub.md"). It must name a file (an extension, no trailing slash): a directory binds no seat.


def seats_named(path, seats):
    """Seats whose alias appears as a whole token in the file name of `path` ("1193-gpt-6.1-sol.md" -> {sol})."""
    if not path or path.endswith("/"):
        return set()
    base = path.rsplit("/", 1)[-1]
    return {s for s, aliases in seats.items() for a in list(aliases) + [s]
            if re.search(r"(?<![A-Za-z0-9])" + re.escape(a) + r"(?![A-Za-z0-9])", base, re.I)}


# Panel r1 (Sol F2/F4, Opus F1/F2): an entry in the line's `reports:` field must be a FILE path too (an extension, no
# trailing slash); wrapping Markdown (`x`, <x>, (x)) and trailing punctuation are stripped, and both citation forms
# are compared after one normalisation, so `./a.md`, `a/./b.md` or a different letter case is the same report.
REPORT_FILE_RX = re.compile(r"(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9_-][A-Za-z0-9._-]*\.[A-Za-z0-9]+")


def report_path(token):
    """The canonical (normalised, lower-case) form of one cited report file, or None when it is not a file path."""
    t = token.strip().strip("`'\"<>()[]*").rstrip(".,;:").strip("`'\"<>()[]*")
    if not REPORT_FILE_RX.fullmatch(t):
        return None
    n = posixpath.normpath(t)
    if n.startswith("../") or n == ".." or not REPORT_FILE_RX.fullmatch(n):
        return None
    return n.lower()


def _report_tokens(text):
    """(token, canonical file path or None) for each whitespace/comma-separated token of `text`."""
    return [(t, report_path(t)) for t in re.split(r"[\s,]+", text) if t]


def _bare_word(token):
    """One non-path token with wrapping Markdown/brackets and trailing punctuation removed (r3, Sol F7/F8:
    `(none)`, `TBD.`, `[n/a]` are the placeholders none, TBD, n/a)."""
    w = token
    for _ in range(4):
        w2 = w.strip("`'\"<>()[]{}*_").rstrip(".,;:!").strip("`'\"<>()[]{}*_")
        if w2 == w:
            break
        w = w2
    return w if w else token


def listed_reports(parts):
    """The report files in one REVIEW line's `reports:` field (canonical paths). An entry counts only as a file path
    inside a directory (r2, Opus F6: `sol.md` or `gpt-6.2-sol` is no report). Placeholder wording among the
    other words (`pending`, `not run`, `none` ...) voids the whole field, but a word inside a path does not (r2).
    Each other word is tested on its own after wrapping and punctuation are stripped, and the words together
    for multi-word placeholders, so `(none)` or `TBD.` beside valid paths voids the field too (r3)."""
    out = []
    for p in parts:
        if ":" in p and p.split(":", 1)[0].strip().lower() == "reports":
            toks = _report_tokens(p.split(":", 1)[1])
            files = [r for _t, r in toks if r and "/" in r]
            bare = [_bare_word(t) for t, r in toks if not (r and "/" in r)]
            void = any(EMPTY_EVIDENCE_RX.search(w) for w in bare) or (bare and EMPTY_EVIDENCE_RX.search(" ".join(bare)))
            if files and not void:
                out += files
    return out


def field_reports(s, rest, listed, seats):
    """The own report files of seat `s` for ONE seat field (`rest` is the text after its label). A reports/... file
    named in this field (parsed whole, then normalised: `./reports/a.md` counts, `reports/a.md-old` is no
    reports/a.md) binds the seat unless its file name names another seat; else a listed file whose file name
    names this seat and no other. Each field binds only its own reports (Sol F3: a duplicate field for the same
    seat neither lends nor removes a citation). A directory, a shared file (r.md) or a file naming two seats
    binds no seat (SCI#277 b)."""
    inline = [r for _t, r in _report_tokens(rest) if r and r.startswith("reports/")]
    if inline:
        return {x for x in inline if not (seats_named(x, seats) - {s})}
    return {x for x in listed if seats_named(x, seats) == {s}}


def _norm_decision(d):
    return re.sub(r"\s+", " ", d.strip().upper())


def fleet_verdict(raw):
    """("APPROVE", sha), ("NEGATIVE", "") or None (neutral) for a fleet comment or COMMENTED review body."""
    raw = raw or ""
    if FLEET_NEGATIVE_RX.search(raw) or FLEET_NEGATIVE_LINE_RX.search(raw):
        return "NEGATIVE", ""
    lines = [x for x in raw.splitlines() if x.strip()]
    m = FLEET_APPROVE_LINE_RX.match(lines[0]) if lines else None
    if m and not (m.group(1) and LABEL_NEGATION_RX.search(m.group(1))):
        return "APPROVE", m.group(2)
    if FLEET_UNCLEAR_RX.search(raw):
        return "NEGATIVE", ""
    return None


NEWEST = "￿"  # a negative with no timestamp counts as the newest event; a positive with none as the oldest


def gather_evidence(policy, pr, reviews, comments):
    head = pr["head_sha"]
    t = policy["trusted"]

    def low(xs):  # GitHub logins are case-insensitive
        return {x.lower() for x in xs}
    comment_authors = low(t.get("lane", [])) | low(t.get("owner", []))
    fleet = low(t.get("fleet", []))
    owner = low(t.get("owner", []))
    seats = policy["seats"]
    approve_decisions = {_norm_decision(d) for d in policy.get("fable", {}).get("approve_decisions", ["MERGE"])}
    stand = low(policy["stand_in_logins"]) if "stand_in_logins" in policy else fleet
    formal_only = bool(policy.get("stand_in_formal_only"))
    ev = {"seat": {}, "fable": None, "fable_negative": None, "migration_gate": None,
          "stand_ins": [], "blocks": [], "owner_approve": False, "ignored": 0, "unbound": []}
    # per seat (SCI#277): negatives (time, head sha) at any head; exact-head APPROVEs (time, own report paths)
    seat_neg, seat_pos, unbound = {}, {}, set()
    # per fleet/owner login: negatives (time, what) and exact-head positives (time, kind). Negatives are sticky:
    # only a positive from the SAME account at the exact head, strictly newer than its newest negative, lifts them.
    neg, pos, names = {}, {}, {}

    def note(login, orig, t, kind, verdict, sha, what):
        names[login] = orig
        if verdict == "NEGATIVE":
            neg.setdefault(login, []).append((t or NEWEST, what))
        elif _head_match(sha, head):
            pos.setdefault(login, []).append((t or "", kind))

    def when(c):  # an edited comment speaks as of its edit
        return max(c.get("updated_at") or "", c.get("created_at") or "")
    for c in sorted(comments, key=when):
        login = (c.get("user") or "").lower()
        raw = c.get("body") or ""
        body = strip_quoted(raw)
        if login in fleet and login not in comment_authors:
            fv = fleet_verdict(raw)
            if fv:
                note(login, c.get("user"), when(c), "comment", fv[0], fv[1], "comment CHANGES_REQUESTED")
            continue
        if login not in comment_authors:
            ev["ignored"] += 1
            continue
        for m in REVIEW_LINE_RX.finditer(body):
            sha, parts = m.group(1), m.group(2).split("|")
            # Q4 / P10 + SCI#277 b: a seat APPROVE counts only when it cites that reviewer's OWN output file
            listed = listed_reports(parts)
            for part in parts:
                if ":" not in part:
                    continue
                label, rest = part.split(":", 1)
                s = seat_of(label, seats)
                if not s:
                    continue
                v = _verdict(rest)
                if v == "CHANGES_REQUESTED":
                    # SCI#277 a: sticky, at ANY head, like an account's negative review
                    seat_neg.setdefault(s, []).append((when(c) or NEWEST, sha))
                elif v == "APPROVE" and _head_match(sha, head):
                    own = field_reports(s, rest, listed, seats)
                    if own:
                        # Opus r1 F5: timed by creation, so editing an old comment never re-times its APPROVE
                        # past a later CHANGES_REQUESTED
                        seat_pos.setdefault(s, []).append((c.get("created_at") or "", own))
                    else:
                        unbound.add(s)
        for m in FABLE_RX.finditer(body):
            if not _head_match(m.group(1), head):
                continue
            dec, ref = _norm_decision(m.group(2)), m.group(3).strip()
            # exact decision and a verdict-file path of the documented shape (the lane proves the file names the head)
            if dec in approve_decisions and FABLE_REF_RX.match(ref) and ".." not in ref:
                ev["fable"], ev["fable_negative"] = dec, None
            else:
                ev["fable"], ev["fable_negative"] = None, dec if dec not in approve_decisions else dec + " (no verdict file ref)"
        for m in MIG_RX.finditer(body):
            if not _head_match(m.group(1), head):
                continue
            kv = {}
            for part in m.group(2).split("|"):
                if ":" in part:
                    k, v = part.split(":", 1)
                    kv[k.strip().lower()] = v.strip()
            ok = all(kv.get(k) and not EMPTY_EVIDENCE_RX.search(kv[k]) for k in ("downgrade", "backup")) and \
                kv.get("backward-compatible", "").lower() == "yes"
            ev["migration_gate"] = bool(ok)
    for r in reviews:
        u = (r.get("user") or "").lower()
        if not (u in fleet or u in owner):
            continue
        st, t, sha = r.get("state"), r.get("submitted_at") or "", r.get("commit_id") or ""
        at = " at %s" % sha[:7] if sha else ""
        if st == "APPROVED":
            note(u, r.get("user"), t, "review", "APPROVE", sha, "")
        elif st == "CHANGES_REQUESTED":
            note(u, r.get("user"), t, "review", "NEGATIVE", sha, "CHANGES_REQUESTED" + at)
        elif st == "DISMISSED":
            # dismissal clears nothing: a dismissed change request (or one whose original state is unknown)
            # still blocks; a dismissed approval is simply no evidence
            if r.get("dismissed_state") != "approved":
                note(u, r.get("user"), t, "review", "NEGATIVE", sha, "dismissed CHANGES_REQUESTED" + at)
        elif st == "COMMENTED" and u in fleet:
            fv = fleet_verdict(r.get("body"))
            if fv:
                note(u, r.get("user"), t, "comment", fv[0], fv[1], "review comment CHANGES_REQUESTED" + at)
    # Q3 (DECISIONS 2026-11-29 08:31Z): the owner's formal APPROVE at the exact head clears every fleet block
    # that is older than it. A fleet negative posted after that APPROVE still blocks.
    owner_formal = [t for u in owner for t, kind in pos.get(u, []) if kind == "review"
                    and t > max([x for x, _w in neg.get(u, [])], default="")]
    owner_clear = max(owner_formal, default=None)
    for u in sorted(names):
        orig = names[u]
        negs = neg.get(u, [])
        if owner_clear is not None and u not in owner:
            negs = [(t, w) for t, w in negs if t >= owner_clear]
        newest_neg = max([t for t, _w in negs], default=None)
        live = [(t, kind) for t, kind in pos.get(u, []) if newest_neg is None or t > newest_neg]
        if newest_neg is not None and not live:
            ev["blocks"].append("%s %s" % (orig, max(negs)[1]))
            continue
        kinds = {kind for _t, kind in live}
        if u in owner:
            if "review" in kinds:
                ev["owner_approve"] = True  # owner-only needs the owner's formal GitHub review
                ev["stand_ins"].append(orig)  # and the owner's formal APPROVE also fills one seat
        elif u in stand and ("review" in kinds or (kinds and not formal_only)):
            ev["stand_ins"].append(orig)  # one-seat lanes: only the named accounts, formal reviews only
    # SCI#277 b: one report never serves two seats. An exact-head APPROVE citing a report that ANOTHER seat cited in
    # any exact-head APPROVE (even a superseded one, Opus#1198 r1 F3) does not qualify, for either seat. Each APPROVE
    # is judged on its own (Sol r2): a reused citation disqualifies only the APPROVEs that carry it.
    cited = {s: set().union(*[p for _t, p in seat_pos.get(s, [])]) for s in seat_pos}
    shared_hit = set()
    # SCI#277 a: a seat's CHANGES_REQUESTED (any head) blocks until a QUALIFYING APPROVE for that seat (exact head,
    # its own unshared report) strictly newer than its newest one, or the owner's Q3 clearance above (older only).
    # A shared APPROVE never qualifies, so it lifts no block (Sol r1 F1).
    newest_negs, approved = {}, set()
    for s in set(seat_neg) | set(seat_pos) | unbound:
        negs = seat_neg.get(s, [])
        if owner_clear is not None:
            negs = [(t, sha) for t, sha in negs if t >= owner_clear]
        newest_negs[s] = max(negs, default=None)
        for t, paths in seat_pos.get(s, []):
            if any(o != s and paths & cited[o] for o in cited):
                shared_hit.add(s)
            elif newest_negs[s] is None or t > newest_negs[s][0]:
                approved.add(s)
    ev["shared"] = sorted(shared_hit - approved)
    for s in sorted(newest_negs):
        if s in approved:
            ev["seat"][s] = "APPROVE"
        elif newest_negs[s] is not None:
            ev["seat"][s] = "CHANGES_REQUESTED"
            sha = newest_negs[s][1]
            ev["blocks"].append("seat %s CHANGES_REQUESTED at %s" % (s, "head" if _head_match(sha, head) else sha[:7]))
        else:
            ev["seat"][s] = "NO_VERDICT"
            if s in unbound and s not in shared_hit:
                ev["unbound"].append(s)
    return ev


def _latest_checks(checks):
    """Newest run per (check suite, name): a re-run replaces its own earlier attempt, nothing else."""
    best = {}
    for c in checks:
        key = (c.get("suite"), (c.get("name") or "").lower())
        if key not in best or (c.get("id") or 0) > (best[key].get("id") or 0):
            best[key] = c
    return list(best.values())


def ci_state(policy, checks, statuses, matched, files=None):
    cfg = policy.get("ci", {})
    ignore = set(x.lower() for x in cfg.get("ignore", [])) | {STATUS_CONTEXT}
    app = cfg.get("app", "github-actions")
    required = [x for x in cfg.get("required", [])]
    unless = set(cfg.get("required_unless_only", []))
    need_one = cfg.get("require_at_least_one", True)
    moved = any(is_move(f) for f in files or [])
    if matched and unless and set(matched) <= unless and not moved:
        required, need_one = [], False  # e.g. docs-only PRs where CI skips by path filter; never for a rename/copy
    waive = [glob_to_regex(g) for g in cfg.get("required_unless_all_paths", [])]
    # v3.1: EVERY name of every file (old and new, for a rename or copy) must be one CI itself ignores (mirrors
    # its paths-ignore). A rename or copy whose old name is code keeps CI required, so a CI run that GitHub's
    # path filter skipped can never count as green.
    # SCI#277: a rename or copy without its old name has a name this check cannot see, so the waiver never applies
    lost = any(f.get("status") in MOVE_STATUSES and not f.get("previous_filename") for f in files or [])
    if waive and files and not lost and all(any(rx.match(n) for rx in waive) for f in files for n in file_names(f)):
        required, need_one = [], False
    seen, bad, pending = 0, [], []
    runs = _latest_checks(checks)
    for c in runs:
        if (c.get("name") or "").lower() in ignore:
            continue
        if c.get("app") == app and c.get("conclusion") not in ("neutral", "skipped"):
            seen += 1  # only a real result from the configured CI app proves CI ran
        if c.get("status") != "completed":
            pending.append(c.get("name"))
        elif c.get("conclusion") not in ("success", "neutral", "skipped"):
            bad.append("%s=%s" % (c.get("name"), c.get("conclusion")))
    for name in required:
        ok_runs = [c for c in runs if (c.get("name") or "") == name and c.get("app") == app]
        if not ok_runs:
            pending.append("%s (required, not reported by %s)" % (name, app))
        elif not any(c.get("status") == "completed" and c.get("conclusion") == "success" for c in ok_runs):
            if all(c.get("status") == "completed" for c in ok_runs):
                bad.append("%s (required) not success" % name)
    latest = {}
    for s in statuses:  # API returns newest first; keep the first per context
        latest.setdefault(s.get("context"), s)
    for ctx, s in latest.items():
        if (ctx or "").lower() in ignore:
            continue
        if s.get("state") == "pending":
            pending.append(ctx)
        elif s.get("state") != "success":
            bad.append("%s=%s" % (ctx, s.get("state")))
    if bad:
        return False, "CI red: " + ", ".join(bad)
    if pending:
        return False, "CI pending: " + ", ".join(pending)
    if seen == 0 and need_one:
        return False, "no CI result on head"
    return True, "CI green (%d)" % seen


def patch_lines(patch, keep="+- "):
    """The code lines of a GitHub file patch (it starts at the first @@ hunk header and has no ---/+++ file
    header, so a line "+++x" is an added "++x"), without their +/-/space marker. Hunk headers are dropped."""
    return "\n".join(x[1:] for x in patch.splitlines() if x[:1] and x[:1] in keep)


def head_text(f, load_content):
    """(text, None) for the whole file at the head, or (None, why): closed reading, never a partial text."""
    if f.get("status") == "removed":
        return None, "%s is removed" % f["filename"]
    text = f.get("content")
    if text is None and load_content:
        try:
            text = load_content(f["filename"])  # raises on a decode error or an API error: UNKNOWN
        except Exception as e:
            return None, "cannot read %s at the head (%s)" % (f["filename"], type(e).__name__)
    if text is None:
        return None, "cannot read %s at the head" % f["filename"]
    return text, None


DEF_DOWNGRADE_RX = re.compile(r"^(?:async\s+)?def\s+downgrade\s*\(")
DOWNGRADE_WORD_RX = re.compile(r"\bdowngrade\b")
DOWNGRADE_WORD_CI_RX = re.compile(r"\bdowngrade\b", re.I)  # comments: any letter case (Grok v3.1 F2)


def without_python_downgrade(name, text):
    """(text, None) with the top-level `def downgrade(...)` block of a Python migration left out, or (None, why).
    DECISIONS 2026-10-27 16:0xZ (owner ruling Q2, 2026-11-29): a migration takes the panel + MIGRATION GATE path;
    only a destructive FORWARD change is owner-only, and the MIGRATION GATE proves the downgrade round-trip.
    Plain text, no parser: the block runs from the def line to the next line that starts in column 0; the whole
    signature (to the `:` that closes it, found from the tokens, so a multi-line one too) is still scanned, since
    default arguments run at import. If the word `downgrade` appears anywhere
    else (upgrade calling it, an alias, a string, an f-string or a docstring), the file has more than one such
    def, or it cannot be tokenized, that is UNKNOWN, so owner-only. v3.1 (Daybreak F6): a COMMENT mentioning
    downgrade, in any letter case, is UNKNOWN too unless it is indented and sits inside the downgrade body (after
    its signature, at or before the body's last indented code line). Strings stay case-sensitive, so Alembic's
    own `\"\"\"Downgrade schema.\"\"\"` docstring is not a mention.
    Known and harmless (SCI#277): an unparenthesised lambda in the return annotation (`-> lambda: x`) ends the
    signature at the lambda's colon; the rest of that line is still scanned, and later lines are the body."""
    if not name.endswith(".py"):
        return text, None
    # one line splitter for both sides: tokenize reads these same lines (it splits at "\n" only, unlike
    # str.splitlines(), which also splits at \x0c,   and others and would shift every row after them)
    raw = io.StringIO(text).readlines()
    lines = [x[:-1] if x.endswith("\n") else x for x in raw]
    defs = [i for i, x in enumerate(lines, 1) if DEF_DOWNGRADE_RX.match(x)]
    if len(defs) > 1:
        return None, "%s has more than one top-level downgrade def: destructive change not ruled out" % name
    # v3.1 (N1): f-string text arrives as FSTRING_MIDDLE tokens on Python 3.12+ (TSTRING_MIDDLE on 3.14+)
    string_types = {tokenize.STRING} | {getattr(tokenize, k) for k in ("FSTRING_MIDDLE", "TSTRING_MIDDLE")
                                        if hasattr(tokenize, k)}
    try:
        toks = list(tokenize.generate_tokens(iter(raw).__next__))
    except (StopIteration, tokenize.TokenError, SyntaxError, IndentationError) as e:
        return None, "cannot tokenize %s (%s): destructive change not ruled out" % (name, type(e).__name__)
    if any(DOWNGRADE_WORD_RX.search(t.string) for t in toks if t.type in string_types):
        return None, "%s mentions downgrade inside a string: destructive change not ruled out" % name
    header_end = 0  # last line of the (possibly multi-line) `def downgrade(...) ...:` header, from the tokens
    if defs:
        depth, seen_def = 0, False
        for t in toks:
            if t.start[0] < defs[0]:
                continue
            if t.type == tokenize.OP and t.string in ("(", "[", "{"):
                depth += 1
                seen_def = True
            elif t.type == tokenize.OP and t.string in (")", "]", "}"):
                depth -= 1
            elif seen_def and depth == 0 and t.type == tokenize.OP and t.string == ":":
                header_end = t.start[0]
                break
        if not header_end:
            return None, "%s: cannot find the end of the downgrade signature: destructive change not ruled out" % name
    out, inside, body = [], False, set()  # body: line numbers of the downgrade block after its header
    last_code = 0
    for n, line in enumerate(lines, 1):
        if defs and defs[0] <= n <= header_end:
            inside = True
            out.append(line)  # the whole signature runs at import: scanned for destructive calls, not the word
            continue
        if inside and line.strip() and not line[0].isspace() and not line.startswith(("#", ")")):
            inside = False
        if inside:
            body.add(n)
            if line.strip() and line[0].isspace() and not line.lstrip().startswith("#"):
                last_code = n
            continue
        if DOWNGRADE_WORD_RX.search(line):
            return None, "%s refers to downgrade outside its def: destructive change not ruled out" % name
        out.append(line)
    for t in toks:
        if t.type == tokenize.COMMENT and DOWNGRADE_WORD_CI_RX.search(t.string):
            row, col = t.start
            if not (row in body and row <= last_code and col > 0):
                return None, "%s has a comment about downgrade outside its def (line %d): destructive change " \
                             "not ruled out" % (name, row)
    return "\n".join(out), None


def forward_text(f, load_content, whole_file):
    """Text to scan for destructive statements, or (None, why) when it cannot be established (UNKNOWN).
    whole_file: the whole file at the head (a Python migration without its downgrade block). Otherwise (a
    boot-time schema/db module): the patch's added and context lines; no patch is UNKNOWN."""
    if whole_file:
        text, why = head_text(f, load_content)
        if text is None:
            return None, why + ": destructive change not ruled out"
        return without_python_downgrade(f["filename"], text)
    patch = f.get("patch")
    if patch is None:
        return None, "no patch for %s: destructive change not ruled out" % f["filename"]
    return patch_lines(patch, "+ "), None


def content_hits(policy, files, load_content=None):
    """Classes triggered by content (e.g. price ids), as {class: [reasons]}. A listed file is scanned WHOLE at
    the head, plus every line of its patch (so removed lines count); a removed file is scanned on its patch.
    A file that cannot be read or decoded (or a removed one without a patch) counts as a hit: UNKNOWN goes to
    the owner. Only content_exclude_paths skips a file, and only when BOTH its names match (renames)."""
    hits = {}
    for c in policy["classes"]:
        pats = [re.compile(x, re.I) for x in c.get("content_patterns", [])]
        if not pats:
            continue
        excl = [glob_to_regex(g) for g in c.get("content_exclude_paths", [])]
        for f in files:
            if all(any(rx.match(n) for rx in excl) for n in file_names(f)):
                continue
            patch = f.get("patch")
            texts = [patch_lines(patch)] if patch is not None else []
            pure_rename = f.get("status") in MOVE_STATUSES and f.get("changes") == 0  # the head text is still scanned
            if patch is None and f.get("status") not in ("added", "removed") and not pure_rename:
                # GitHub omits the patch for large or binary diffs: the removed lines cannot be read (UNKNOWN)
                hits.setdefault(c["name"], []).append("no patch for %s: removed lines not checked" % f["filename"])
                continue
            if f.get("status") != "removed":
                text, why = head_text(f, load_content)
                if text is None:
                    hits.setdefault(c["name"], []).append("%s: content not checked" % why)
                    continue
                texts.append(text)
            elif patch is None:
                hits.setdefault(c["name"], []).append("no patch for removed %s: content not checked" % f["filename"])
                continue
            text = "\n".join(texts)
            if any(rx.search(text) for rx in pats):
                hits.setdefault(c["name"], []).append("%s content in %s" % (c["name"], f["filename"]))
    return hits


# --------------------------------------------------------------------------- evaluate
def _cached(load_content):
    if not load_content:
        return None
    memo = {}

    def load(name):
        if name not in memo:
            try:
                memo[name] = (load_content(name), None)
            except Exception as e:
                memo[name] = (None, e)
        if memo[name][1] is not None:
            raise memo[name][1]
        return memo[name][0]
    return load


def evaluate(policy, pr, files, reviews, comments, checks, statuses, load_content=None):
    head = pr["head_sha"]
    load_content = _cached(load_content)
    fails = []
    if pr.get("state", "open") != "open":
        return {"state": "skip", "reasons": ["PR not open"], "classes": []}
    if pr.get("draft"):
        fails.append("draft PR")
    if pr.get("head_shared_with"):
        # a commit status belongs to the commit, not the PR: one verdict cannot serve two PRs
        fails.append("head is also the head of PR(s) %s; close the duplicate" % ", ".join(
            "#%s" % n for n in pr["head_shared_with"]))
    if pr.get("changed_files") is not None and pr["changed_files"] != len(files):
        fails.append("file list truncated (%d of %d)" % (len(files), pr["changed_files"]))
    if not files:
        fails.append("no changed files listed")
    per_file, pr_level, problems = classify(policy, pr, files)
    fails += problems
    by_name = {c["name"]: c for c in policy["classes"]}
    chits = content_hits(policy, files, load_content)
    matched = sorted(set(pr_level) | set(chits) | {n for ns in per_file.values() for n in ns})
    req = {"seats": set(), "any_seats": 0, "fable": False, "owner": False, "migration_gate": False}
    for n in matched:
        r = by_name[n]["require"]
        req["seats"] |= set(r.get("seats", []))
        req["any_seats"] = max(req["any_seats"], r.get("any_seats", 0))
        for b in ("fable", "owner", "migration_gate"):
            req[b] = req[b] or bool(r.get(b))
    owner_why = []
    for n, ws in chits.items():
        if by_name[n]["require"].get("owner"):
            owner_why += ws
    # destructive migrations are owner-only; anything that cannot be read or parsed counts as destructive
    for n in matched:
        c = by_name[n]
        pats = c.get("destructive_patterns")
        if not pats:
            continue
        rxs = [re.compile(x, re.I) for x in pats]
        whole = [glob_to_regex(g) for g in c.get("scan_whole_file", ["**"])]
        for f in files:
            if n not in per_file.get(f["filename"], []):
                continue
            if f.get("status") == "removed":
                req["owner"] = True
                owner_why.append("migration file removed: %s" % f["filename"])
                continue
            # scope on BOTH names; a renamed or copied file is always read whole
            whole_file = is_move(f) or \
                any(rx.match(nm) for rx in whole for nm in file_names(f))
            try:
                text, why = forward_text(f, load_content, whole_file)
            except Exception as e:  # fail closed
                text, why = None, "cannot read %s: %s" % (f["filename"], e)
            if text is None:
                req["owner"] = True
                owner_why.append(why)
            elif any(rx.search(text) for rx in rxs):
                req["owner"] = True
                owner_why.append("destructive migration %s" % f["filename"])
    ev = gather_evidence(policy, pr, reviews, comments)
    fails += ev["blocks"]
    ok_ci, ci_msg = ci_state(policy, checks, statuses, matched, files)
    if not ok_ci:
        fails.append(ci_msg)
    approved = {s for s, v in ev["seat"].items() if v == "APPROVE"}
    stand_ins = list(ev["stand_ins"]) if policy.get("fleet_stand_in") else [
        x for x in ev["stand_ins"] if x.lower() in {o.lower() for o in policy["trusted"].get("owner", [])}]
    author = (pr.get("author") or "").lower()
    stand_ins = [x for x in stand_ins if x.lower() != author]  # the PR author never fills a seat, in any class
    missing = sorted(req["seats"] - approved)
    pool = list(stand_ins)
    while missing and pool:  # each stand-in APPROVE at the head fills one missing seat
        missing.pop()
        pool.pop()
    if missing:
        fails.append("needs APPROVE at %s from seat(s): %s" % (head[:7], ", ".join(missing)))
    have_any = len(approved) + len(stand_ins)
    if req["any_seats"] and have_any < req["any_seats"]:
        fails.append("needs %d reviewer APPROVE at %s (have %d)" % (req["any_seats"], head[:7], have_any))
    if missing or (req["any_seats"] and have_any < req["any_seats"]):
        # why a posted APPROVE did not count (SCI#277 b)
        for s in ev["unbound"]:
            fails.append("seat %s APPROVE at %s cites no report of its own" % (s, head[:7]))
        if ev["shared"]:
            fails.append("one report for seats %s: each seat must cite its own report" % ", ".join(ev["shared"]))
    if req["fable"] and not ev["fable"]:
        fails.append("needs FABLE GREEN-LIGHT at %s%s" % (
            head[:7], " (latest decision: %s)" % ev["fable_negative"] if ev["fable_negative"] else ""))
    if req["migration_gate"] and not ev["migration_gate"]:
        fails.append("needs MIGRATION GATE comment at %s (downgrade, backward-compatible: yes, backup)" % head[:7])
    if req["owner"] and not ev["owner_approve"]:
        fails += owner_why
        fails.append("owner-only: needs the owner's own GitHub APPROVE at %s; policy cannot approve this" % head[:7])
    state = "success"
    if fails:
        state = "pending" if all(f.startswith("CI pending") for f in fails) else "failure"
    return {
        "state": state,
        "reasons": fails,
        "classes": matched,
        "required": {"seats": sorted(req["seats"]), "any_seats": req["any_seats"], "fable": req["fable"],
                     "owner": req["owner"], "migration_gate": req["migration_gate"]},
        "evidence": {"seats": ev["seat"], "stand_ins": stand_ins, "fable": ev["fable"],
                     "migration_gate": ev["migration_gate"], "owner_approve": ev["owner_approve"],
                     "ci": ci_msg},
        "per_file": per_file,
    }


def describe(result):
    if result["state"] == "success":
        d = "OK [%s]" % ",".join(result["classes"])
    else:
        d = "; ".join(result["reasons"])
    return d if len(d) <= 140 else d[:137] + "..."


# --------------------------------------------------------------------------- GitHub I/O
def _req(method, path, token, body=None):
    url = path if path.startswith("http") else API + path
    data = json.dumps(body).encode() if body is not None else None
    rq = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "approval-policy-check"})
    with urllib.request.urlopen(rq, timeout=30) as resp:
        link = resp.headers.get("Link", "")
        return json.loads(resp.read().decode() or "null"), link


def _paged(path, token, key=None):
    out, url = [], path + ("&" if "?" in path else "?") + "per_page=100"
    for _ in range(40):
        data, link = _req("GET", url, token)
        out += data[key] if key else data
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        if not m:
            return out
        url = m.group(1)
    raise RuntimeError("pagination limit hit for %s" % path)


def fetch_pr_meta(repo, num, token):
    p, _ = _req("GET", "/repos/%s/pulls/%d" % (repo, num), token)
    return {"number": num, "head_sha": p["head"]["sha"], "title": p.get("title", ""), "state": p["state"],
            "draft": p.get("draft", False), "labels": [lab["name"] for lab in p.get("labels", [])],
            "changed_files": p.get("changed_files"), "author": p["user"]["login"]}


def open_prs(repo, token):
    """Every open PR as (number, head sha): the complete, paginated list, never one association page."""
    return [(p["number"], p["head"]["sha"]) for p in _paged("/repos/%s/pulls?state=open" % repo, token)]


def fetch(repo, num, token, pr=None):
    pr = pr or fetch_pr_meta(repo, num, token)
    files = [{"filename": f["filename"], "previous_filename": f.get("previous_filename"),
              "status": f.get("status"), "patch": f.get("patch"), "changes": f.get("changes")}
             for f in _paged("/repos/%s/pulls/%d/files" % (repo, num), token)]
    # original state of each dismissed review (issue events); missing means unknown, and unknown blocks
    dismissed = {}
    for e in _paged("/repos/%s/issues/%d/events" % (repo, num), token):
        d = e.get("dismissed_review") or {}
        if e.get("event") == "review_dismissed" and d.get("review_id") is not None:
            dismissed[d["review_id"]] = (d.get("state") or "").lower()
    reviews = [{"id": r.get("id"), "user": (r.get("user") or {}).get("login"), "state": r.get("state"),
                "commit_id": r.get("commit_id"), "submitted_at": r.get("submitted_at"), "body": r.get("body"),
                "dismissed_state": dismissed.get(r.get("id"))}
               for r in _paged("/repos/%s/pulls/%d/reviews" % (repo, num), token)]
    comments = [{"user": (c.get("user") or {}).get("login"), "body": c.get("body"), "created_at": c.get("created_at"),
                 "updated_at": c.get("updated_at")}
                for c in _paged("/repos/%s/issues/%d/comments" % (repo, num), token)]
    checks = [{"name": c.get("name"), "status": c.get("status"), "conclusion": c.get("conclusion"), "id": c.get("id"),
               "suite": (c.get("check_suite") or {}).get("id"), "app": (c.get("app") or {}).get("slug")}
              for c in _paged("/repos/%s/commits/%s/check-runs?filter=all" % (repo, pr["head_sha"]), token,
                              key="check_runs")]
    statuses = _paged("/repos/%s/commits/%s/statuses" % (repo, pr["head_sha"]), token)
    pr["head_shared_with"] = sorted(n for n, sha in open_prs(repo, token) if n != num and sha == pr["head_sha"])
    return pr, files, reviews, comments, checks, statuses


_CONTENT_CACHE = {}  # (repo, sha, path) -> text: a commit's content never changes, so both evaluations share it


def content_loader(repo, sha, token):
    def load(path):
        key = (repo, sha, path)
        if key in _CONTENT_CACHE:
            return _CONTENT_CACHE[key]
        url = "/repos/%s/contents/%s?ref=%s" % (repo, urllib.request.quote(path), sha)
        rq = urllib.request.Request(API + url, headers={
            "Authorization": "Bearer " + token, "Accept": "application/vnd.github.raw",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "approval-policy-check"})
        with urllib.request.urlopen(rq, timeout=30) as resp:
            text = resp.read().decode("utf-8")  # strict: a decode error is UNKNOWN to the caller, never "binary"
        _CONTENT_CACHE[key] = text  # only a fully read, decoded text is cached; errors are re-tried next time
        return text
    return load


def post_status(repo, sha, state, desc, token, target=None):
    body = {"state": state, "context": STATUS_CONTEXT, "description": desc}
    if target:
        body["target_url"] = target
    _req("POST", "/repos/%s/statuses/%s" % (repo, sha), token, body)


def prs_from_event(event, repo, token):
    """[(pr number, head sha from the event or None)]. A CI event without a PR list is matched against the
    full list of open PRs by head sha; a push to the default branch (policy, check or workflow changed)
    re-evaluates every open PR. Raises when the event cannot be resolved."""
    if isinstance(event.get("pull_request"), dict):
        return [(event["pull_request"]["number"], (event["pull_request"].get("head") or {}).get("sha"))]
    if "issue" in event:
        return [(event["issue"]["number"], None)] if event["issue"].get("pull_request") else []
    for key in ("workflow_run", "check_suite"):
        if key in event:
            wr = event[key]
            nums = [(p["number"], (p.get("head") or {}).get("sha")) for p in wr.get("pull_requests") or []]
            if wr.get("head_sha"):  # the payload list can be empty or partial (forks): add every open PR at that sha
                seen = {n for n, _s in nums}
                nums += [(n, sha) for n, sha in open_prs(repo, token) if sha == wr["head_sha"] and n not in seen]
            return nums
    if "inputs" in event:
        if not str(event["inputs"].get("pr", "")).isdigit():
            raise ValueError("workflow_dispatch input pr is not a number")
        return [(int(event["inputs"]["pr"]), None)]
    if event.get("ref") and "before" in event and "after" in event:  # push
        default = (event.get("repository") or {}).get("default_branch")
        if not default or event["ref"] != "refs/heads/" + default:
            return []
        return open_prs(repo, token)
    raise ValueError("unrecognised event")


def _evaluate_live(policy, repo, num, token, backtest, seen):
    pr = fetch_pr_meta(repo, num, token)
    seen["sha"] = pr["head_sha"]  # known before any evidence call, so an error can still post failure
    pr, files, reviews, comments, checks, statuses = fetch(repo, num, token, pr)
    if backtest:  # observe-style replay of a closed/merged PR; never posts
        pr["state"] = "open"
    return pr, evaluate(policy, pr, files, reviews, comments, checks, statuses,
                        content_loader(repo, pr["head_sha"], token))


def run_pr(policy, repo, num, token, dry, target, backtest=False, event_sha=None):
    """Evaluate, then evaluate again from fresh data and post only when both agree (up to 3 tries).
    Any error posts failure on the head (known from the PR metadata or, failing that, the event).
    Lanes still re-check freshness at merge time (P10): the status must be newer than the PR's last update."""
    res, seen = None, {"sha": event_sha}
    try:
        for _ in range(3):
            pr, res = _evaluate_live(policy, repo, num, token, backtest, seen)
            pr2, res2 = _evaluate_live(policy, repo, num, token, backtest, seen)
            if pr2["head_sha"] == pr["head_sha"] and res2["state"] == res["state"] and res2["reasons"] == res["reasons"]:
                break
            res = None
        if res is None:
            res = {"state": "failure", "reasons": ["evidence kept changing during evaluation; re-run"], "classes": []}
    except Exception as e:  # fail closed
        res = {"state": "failure", "reasons": ["check error: %s" % e], "classes": []}
    print(json.dumps({"pr": num, **res}, indent=1, default=list))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("### approval-policy PR #%d: %s\n\n" % (num, res["state"]))
            for r in res["reasons"]:
                f.write("- %s\n" % r)
            f.write("\nclasses: %s\n\n" % ", ".join(res.get("classes", [])))
    if res["state"] == "skip":
        return True
    if dry:
        return True
    if not seen["sha"]:
        print("no head sha known for #%d; nothing posted, so nothing is green" % num, file=sys.stderr)
        return False
    return post_with_retry(repo, num, seen["sha"], res["state"], describe(res), token, target)


def post_with_retry(repo, num, sha, state, desc, token, target):
    """Post one status, retrying once. Never raises: a failure is reported and returns False, so the caller
    carries on with the next PR and the run still ends non-zero (the workflow's fail-closed step then runs)."""
    for attempt in (1, 2):
        try:
            post_status(repo, sha, state, desc, token, target)
            return True
        except Exception as e:
            print("could not post %s for #%s (attempt %d): %s" % (state, num, attempt, e), file=sys.stderr)
    return False


def main(argv):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy")
    ap.add_argument("--validate")
    ap.add_argument("--fixture")
    ap.add_argument("--event")
    ap.add_argument("--repo")
    ap.add_argument("--pr", type=int)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--backtest", action="store_true", help="evaluate a merged/closed PR as if open; implies --dry-run")
    a = ap.parse_args(argv)
    if a.validate:
        try:
            p = load_policy(a.validate)
        except PolicyError as e:
            print("INVALID: %s" % e)
            return 1
        print("OK: %d classes (%s)" % (len(p["classes"]), ", ".join(c["name"] for c in p["classes"])))
        return 0
    if a.fixture:
        with open(a.fixture, encoding="utf-8") as f:
            fx = json.load(f)
        try:
            policy = load_policy(a.policy)
            res = evaluate(policy, fx["pr"], fx["files"], fx.get("reviews", []), fx.get("comments", []),
                           fx.get("checks", []), fx.get("statuses", []))
        except PolicyError as e:
            res = {"state": "failure", "reasons": ["policy error: %s" % e], "classes": []}
        print(json.dumps(res, indent=1, default=list))
        return 0 if res["state"] == "success" else 1
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = a.repo or os.environ.get("GITHUB_REPOSITORY", "")
    if not token or not repo:
        print("GITHUB_TOKEN and repo are required", file=sys.stderr)
        return 2
    target = None
    if os.environ.get("GITHUB_RUN_ID"):
        target = "%s/%s/actions/runs/%s" % (os.environ.get("GITHUB_SERVER_URL", "https://github.com"), repo,
                                            os.environ["GITHUB_RUN_ID"])
    nums = [(a.pr, None)] if a.pr else []
    if a.event:
        try:
            with open(a.event, encoding="utf-8") as f:
                nums = prs_from_event(json.load(f), repo, token)
        except Exception as e:
            print("cannot resolve the PR(s) for this event: %s" % e, file=sys.stderr)
            return 3
    dry = a.dry_run or a.backtest
    try:
        policy = load_policy(a.policy)
    except PolicyError as e:
        # fail closed: mark every PR we were asked about red, each PR on its own
        desc = ("policy error: %s" % e)[:140]
        for n, ev_sha in nums:
            if dry:
                continue
            sha = ev_sha
            try:
                p, _ = _req("GET", "/repos/%s/pulls/%d" % (repo, n), token)
                if p["state"] != "open":
                    continue
                sha = p["head"]["sha"]
            except Exception as e2:
                print("could not read #%d: %s" % (n, e2), file=sys.stderr)
            if sha:
                post_with_retry(repo, n, sha, "failure", desc, token, target)
        print("policy error: %s" % e, file=sys.stderr)
        return 1
    if not nums:
        print("no PR in this event; nothing to do")
        return 0
    ok = True
    for n, ev_sha in nums:
        try:
            ok = run_pr(policy, repo, n, token, dry, target, a.backtest, ev_sha) and ok
        except Exception as e:  # never let one PR stop the others
            print("unexpected error on #%d: %s" % (n, e), file=sys.stderr)
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
