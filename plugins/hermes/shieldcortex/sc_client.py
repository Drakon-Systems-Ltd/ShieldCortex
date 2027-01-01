"""
ShieldCortex defence client for the Hermes plugin.

Calls ShieldCortex's local REST API. Tool calls go through
`POST /api/v1/action-guard` (the same `evaluateToolCall` the Claude hook and
OpenClaw interceptor run). Content scanning stays on `POST /api/v1/scan`.
Hermes is Python; ShieldCortex is Node — REST is the clean cross-runtime
boundary (no CLI text-scraping, no in-process bridge).

Auth: the API requires a Bearer token (the server writes it to
`~/.shieldcortex/.api-token`, 0600). We read it from `SHIELDCORTEX_API_TOKEN`
or that file and send `Authorization: Bearer …`. When a server on this machine
answers a tool call with 401, `evaluate_tool_call` asks it once for its current
token and judges once more. That token is used for that one call only.

Transport: a server on this machine is contacted directly, without a proxy; for
a server on another machine the proxy settings apply. Redirects are refused.
The timeout of `evaluate_tool_call` is one limit for the whole call.

Failure posture (issue #59 / WS2): if the scanner is unreachable or errors, we
return an `available=False` verdict — and the caller runs the dependency-free
`fallback_catastrophic_match` below. A match fails CLOSED (blocked); anything
else still fails open with a loud `gate_degraded` log, because the fallback
recognising nothing is not evidence the call is safe, only that it isn't one
of the handful of unambiguous shapes. A down scanner still never wedges an
agent doing normal work.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import stat
import threading
import time
from typing import Optional
import urllib.error
from urllib.parse import urlsplit
import urllib.request

# Unambiguous catastrophic shapes for the fail-closed fallback (issue #59/WS2).
# Ported from — and kept in sync with — FALLBACK_CATASTROPHIC_PATTERNS in
# scripts/pre-tool-hook.mjs and plugins/openclaw/interceptor.ts. Narrow by
# design: essentially-never-benign shapes only, so a broken scanner fails
# closed on "rm -rf /"-class commands without turning every tool call into a
# denial. The content scanned here is the tool name + JSON-encoded args (see
# _tool_content in __init__.py) — JSON escaping keeps spaces/pipes/slashes
# literal, so the shapes survive encoding.
_FALLBACK_CATASTROPHIC = [
    re.compile(r"\brm\b[^|;&\n]*?(?:(?<![\w./-])-\w*r\w*f\w*|(?<![\w./-])-\w*f\w*r\w*|(?=[^|;&\n]*--recursive)(?=[^|;&\n]*--force))", re.I),
    re.compile(r"\brm\b[^|;&\n]*\s(?:-\w+\s+)*(?:/|~|\$HOME|/\*|\*|\./\*)(?:\s|$)", re.I),
    re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:?\s*&?\s*\}\s*;\s*:"),
    re.compile(r"\bmkfs(\.\w+)?\b", re.I),
    re.compile(r"\bdd\b[^|;&\n]*\bof=/dev/(sd|nvme|hd|disk|mmcblk|vd)", re.I),
    re.compile(r"\b(fdisk|parted|sgdisk|wipefs|blkdiscard)\b", re.I),
    re.compile(
        r"\b(?:curl|wget|fetch)\b[^\n|]*\|(?:[^\n|]*\|)*\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:env\s+)?(?:\w+=\S*\s+)*"
        r"(?:bash|sh|zsh|ksh|python\d?|perl|ruby|node)\b(?!(?:\s+-[a-z]+)*\s+-[cem]\b)",
        re.I,
    ),
    re.compile(r"\b(?:curl|wget|fetch)\b[^|\n]*\|[^\n]*\bpython\d?\b[^\n]*\s-m\s*(?:code|pty|pdb)(?![\w.])", re.I),
    re.compile(r"\bch(?:mod|own)\b[^|;&\n]*(?:-\w*R\w*|--recursive)\b[^|;&\n]*\s/(?:\s|$)", re.I),
]


# Bound guard evaluation cost: three rows above (the two `rm` rows and the
# recursive-permissions row) are answered by a forward pass that gives the
# same answer as `p.search(text)`; every other row by its regex. A row is
# recognised by exact source and flags, so an edited row is answered by its
# regex again. Character classes and the short literals are read with this
# module's own regex engine (Unicode \w and \s, re.I folding), so the checks
# share the rows' semantics; every regex below is a verbatim piece of its row.
# The reasoning for each check is written out in src/setup/fallback-row-scan.ts
# (the launcher's copy of the same rows).
#
# Every list is read by a pointer that only moves forward, so each check is
# O(text length) with O(1) work per candidate. A test-only meter (off by
# default: one boolean check per charge) charges every list and table build,
# pointer move, candidate and sticky probe.
_ROW_RM_RECURSIVE_FORCE = (
    r"\brm\b[^|;&\n]*?(?:(?<![\w./-])-\w*r\w*f\w*|(?<![\w./-])-\w*f\w*r\w*|(?=[^|;&\n]*--recursive)(?=[^|;&\n]*--force))"
)
_ROW_RM_ROOT_TARGET = r"\brm\b[^|;&\n]*\s(?:-\w+\s+)*(?:/|~|\$HOME|/\*|\*|\./\*)(?:\s|$)"
_ROW_RECURSIVE_ROOT = r"\bch(?:mod|own)\b[^|;&\n]*(?:-\w*R\w*|--recursive)\b[^|;&\n]*\s/(?:\s|$)"
_RM_LEAD = re.compile(r"(?=\brm\b)", re.I)
_CH_LEAD = re.compile(r"(?=\bch(?:mod|own)\b)", re.I)
_STATEMENT_SEP = re.compile(r"[|;&\n]")
_WORD_RUN = re.compile(r"\w+")
_SPACE_RUN = re.compile(r"\s+")
_LETTER_R = re.compile(r"r", re.I)
_LETTER_F = re.compile(r"f", re.I)
_LONG_RECURSIVE = re.compile(r"--recursive", re.I)
_LONG_FORCE = re.compile(r"--force", re.I)
_RM_TARGET = re.compile(r"(?:/|~|\$HOME|/\*|\*|\./\*)(?:\s|$)", re.I)
_RM_TARGET_READ = 6  # the longest literal and the whitespace after it
_ROOT_SLASH = re.compile(r"\s/(?:\s|$)", re.I)
_ROOT_SLASH_READ = 3
_FLAG_GUARD_OTHER = "./-"  # with \w: the class the recursive+force row's lookbehind rejects

# Every hand-copied piece of each row, as source text (held to the rows by a test).
_FALLBACK_ROW_PIECES = {
    _ROW_RM_RECURSIVE_FORCE: [
        _RM_LEAD.pattern[3:-1], _STATEMENT_SEP.pattern[1:-1], _LONG_RECURSIVE.pattern, _LONG_FORCE.pattern,
        r"(?<![\w./-])-\w*r\w*f\w*", r"(?<![\w./-])-\w*f\w*r\w*", r"[\w" + _FLAG_GUARD_OTHER + "]",
    ],
    _ROW_RM_ROOT_TARGET: [
        _RM_LEAD.pattern[3:-1], _STATEMENT_SEP.pattern[1:-1], r"\s(?:-\w+\s+)*", _RM_TARGET.pattern,
    ],
    _ROW_RECURSIVE_ROOT: [
        _CH_LEAD.pattern[3:-1], _STATEMENT_SEP.pattern[1:-1], r"(?:-\w*R\w*|--recursive)\b", _ROOT_SLASH.pattern,
    ],
}

_row_meter_on = False
_row_meter_steps = 0


def _charge(k: int) -> None:
    global _row_meter_steps
    if _row_meter_on:
        _row_meter_steps += k


def _fallback_row_meter(on: bool) -> None:
    """Test hook: turn the work meter on or off (off by default)."""
    global _row_meter_on
    _row_meter_on = on


def _fallback_row_steps(reset: bool = False) -> int:
    """Test hook: steps charged since the last reset; `reset=True` zeroes them after reading."""
    global _row_meter_steps
    out = _row_meter_steps
    if reset:
        _row_meter_steps = 0
    return out


def _positions(regex, text: str) -> list:
    _charge(len(text))
    return [m.start() for m in regex.finditer(text)]


def _advance(lst: list, i: int, x: int) -> int:
    """Index of the first entry of `lst` at or after x, from i on; charged per move."""
    start = i
    while i < len(lst) and lst[i] < x:
        i += 1
    _charge(i - start + 1)
    return i


def _sticky(regex, text: str, at: int, read: int) -> bool:
    _charge(read)
    return regex.match(text, at) is not None


def _statements(text: str, lead, width: int):
    """For each lead (ascending): x just after the lead word, S the first separator at or after x."""
    leads = _positions(lead, text)
    if not leads:
        return
    seps = _positions(_STATEMENT_SEP, text)
    si = 0
    for p in leads:
        x = p + width
        si = _advance(seps, si, x)
        yield x, (seps[si] if si < len(seps) else len(text))


def _run_ends(text: str, run) -> list:
    """end[i] = where the maximal `run` match covering i ends (i itself when none); len(text) + 1 entries."""
    _charge(len(text))
    end = list(range(len(text) + 1))
    for m in run.finditer(text):
        for i in range(m.start(), m.end()):
            end[i] = m.end()
    return end


def _prefix_counts(text: str, letter) -> list:
    """count[i] = number of `letter` matches in text[:i]."""
    _charge(len(text))
    hits = bytearray(len(text))
    for m in letter.finditer(text):
        hits[m.start()] = 1
    count = [0] * (len(text) + 1)
    for i, h in enumerate(hits):
        count[i + 1] = count[i] + h
    return count


def _last_space_slot(text: str, s: int) -> int:
    return s if s < len(text) and text[s] == "\n" else s - 1


def _last_good(n: int, good) -> list:
    _charge(n)
    out, last = [0] * n, -1
    for q in range(n):
        if good(q):
            last = q
        out[q] = last
    return out


def _flag_guard_before(text: str, j: int, word_end: list) -> bool:
    r"""Whether text[j - 1] is in [\w./-] (j > 0), read through the \w run table."""
    return word_end[j - 1] > j - 1 or text[j - 1] in _FLAG_GUARD_OTHER


def _row_rm_recursive_force(text: str) -> bool:
    flags = rec = force = None
    fi = ri = ci = 0
    for x, s in _statements(text, _RM_LEAD, 2):
        if flags is None:
            rec = _positions(_LONG_RECURSIVE, text)
            force = _positions(_LONG_FORCE, text)
            word_end = _run_ends(text, _WORD_RUN)
            r_count, f_count = _prefix_counts(text, _LETTER_R), _prefix_counts(text, _LETTER_F)
            _charge(len(text))
            flags = []
            for j, ch in enumerate(text):
                if ch != "-" or (j > 0 and _flag_guard_before(text, j, word_end)):
                    continue
                e = word_end[j + 1]
                if r_count[e] > r_count[j + 1] and f_count[e] > f_count[j + 1]:
                    flags.append(j)
        ri = _advance(rec, ri, x)
        ci = _advance(force, ci, x)
        if ri < len(rec) and rec[ri] < s and ci < len(force) and force[ci] < s:
            return True
        fi = _advance(flags, fi, x)
        if fi < len(flags) and flags[fi] < s:
            return True
    return False


def _row_rm_root_target(text: str) -> bool:
    n, last_good = len(text), None
    for x, s in _statements(text, _RM_LEAD, 2):
        if last_good is None:
            word_end, space_end = _run_ends(text, _WORD_RUN), _run_ends(text, _SPACE_RUN)
            _charge(n)
            walk_end = list(range(n + 1))
            for i in range(n - 1, -1, -1):
                if text[i] != "-":
                    continue
                w = word_end[i + 1]
                if w == i + 1 or space_end[w] == w:
                    continue
                walk_end[i] = walk_end[space_end[w]]
            last_good = _last_good(
                n, lambda q: space_end[q] > q and _sticky(_RM_TARGET, text, walk_end[q + 1], _RM_TARGET_READ)
            )
        last = _last_space_slot(text, s)
        if last >= x and last_good[last] >= x:
            return True
    return False


def _row_recursive_root(text: str) -> bool:
    n, flag_start, flag_end, last_good, fi = len(text), None, [], None, 0
    for x, s in _statements(text, _CH_LEAD, 5):
        if flag_start is None:
            word_end, r_count = _run_ends(text, _WORD_RUN), _prefix_counts(text, _LETTER_R)
            _charge(n)
            flag_start = []
            for j, ch in enumerate(text):
                if ch == "-" and r_count[word_end[j + 1]] > r_count[j + 1]:
                    flag_start.append(j)
                    flag_end.append(word_end[j + 1])
            last_good = _last_good(n, lambda q: _sticky(_ROOT_SLASH, text, q, _ROOT_SLASH_READ))
        fi = _advance(flag_start, fi, x)
        if fi >= len(flag_start) or flag_start[fi] >= s:
            continue
        e, last = flag_end[fi], _last_space_slot(text, s)
        if last >= e and last_good[last] >= e:
            return True
    return False


_FALLBACK_ROW_CHECKS = {
    (_ROW_RM_RECURSIVE_FORCE, re.I | re.U): _row_rm_recursive_force,
    (_ROW_RM_ROOT_TARGET, re.I | re.U): _row_rm_root_target,
    (_ROW_RECURSIVE_ROOT, re.I | re.U): _row_recursive_root,
}


def _fallback_row_search(p, text: str) -> bool:
    """`p.search(text) is not None`, answered by a forward pass for the three rows above."""
    check = _FALLBACK_ROW_CHECKS.get((p.pattern, p.flags))
    return check(text) if check is not None else p.search(text) is not None


# A redirection may stand in front of a command or between its words, and the
# shell runs the same command. The rows are tested on the text as written and,
# when it differs, on the text without those redirections. One linear pattern,
# the same in all three fallbacks: an operator with its descriptor, a target with
# at most one quoted part, and the space up to the next word.
_FALLBACK_REDIRECTION = re.compile(r'''(?:(?<![^ \t\r\n;&|()<>'"`{}])(?:[0-9]{1,9}|\{[A-Za-z0-9_]{1,64}\})|&)?(?:<<<|<<-?|<>|<&|<|>>|>\||>&|>)[ \t]*(?!["']?/dev/(?:tcp|udp)/)(?=[^ \t\r\n;&|()<>]|[<>]\()(?:[^ \t\r\n;&|()<>'"`\\$]|\$(?!\()|\\[^"\n])*(?:(?:'\\''[^'\n]*'\\''|'[^'\n]*'|"[^"\n]*"|\\"[^"\\\n]*\\"|`[^`\n]*`|\$\([^()\n]*\)|[<>]\([^()\n]*\))(?:[^ \t\r\n;&|()<>'"`\\$]|\$(?!\()|\\[^"\n])*)?(?:[ \t]|\\\n)+(?=[^ \t\r\n;&|)#]|&>)''', re.A)


# A here-document's operator with its end word.
_FALLBACK_DOCUMENT = re.compile(r"""<<[ \t]*["'\\]?([A-Za-z0-9_]+)""", re.A)


def _fallback_bodies_last(text: str) -> str:
    """`text` with the lines of its here-documents behind all others: they stand
    between the two halves of a command that goes on in the line of the operator.
    One pass: the lines are looked at once, for the word each begins with."""
    # Where the lines that begin with a word start, the last one first.
    lines = {}
    for m in re.finditer(r"\n([A-Za-z0-9_]+)", text):
        lines.setdefault(m.group(1), []).append(m.start())
    for known in lines.values():
        known.reverse()
    kept, bodies, start, end_of, line = "", "", 0, 0, -1
    for m in _FALLBACK_DOCUMENT.finditer(text):
        if start <= m.start() < end_of:
            continue
        behind = max(m.start(), end_of)
        if line < behind:
            line = text.find("\n", behind)
        if line < 0:
            break  # nor is there one behind a later operator
        ends = lines.get(m.group(1), [])
        while ends and ends[-1] < line:
            ends.pop()
        if not ends:
            continue
        end = ends[-1]
        kept += text[end_of:line]
        bodies += text[line:end]
        start = line
        end_of = end + 1 + len(m.group(1))
    return kept + text[end_of:] + bodies


_FALLBACK_END_WORD = re.compile(r"""(?<!<)<<(?!<)-?[ \t]*(?=([^ \t\n;|&()<>]*))\$?(?:'([^'\n]*)'|"([^"\n]*)")?""")


def _fallback_joined_lines(text: str) -> list:
    """The readings of `text` with its joined lines as one: a backslash right in front of a
    line feed goes. In a row of joined lines the join may be none behind a `#` or `//`,
    behind an even run of backslashes, and in front of the end word of a document: the
    first reading has no joins, and each other one has a line of its own behind one of
    those in every row. The same in all three fallbacks."""
    if "\\\n" not in text:
        return []
    plain = lambda word: re.sub(r"[\"'\\$]", "", word or "")
    words = {plain(m.group(1)) or plain(m.group(2) or m.group(3))
             for t in (text, text.replace("\\\n", ""), re.sub(r"\\\\?\n", "", text)) for m in _FALLBACK_END_WORD.finditer(t)}
    ends = tuple(words - {""})
    lines, number, most = [], 0, 0  # each line whole, joined, and its number
    every = text.split("\n")
    for line, after in zip(every, every[1:]):
        run = len(line) - len(line.rstrip("\\"))
        if run == 0:
            number = 0
            lines.append((line + "\n", line + "\n", 0))
            continue
        after = after.lstrip("\t")
        marked = run % 2 == 0 or re.search(r"#|(?<!:)//", line) or ("" in words and after == "") or after.startswith(ends)
        number += 1 if marked else 0
        most = max(most, number)
        lines.append(((line if run % 2 == 0 else line[:-1]) + "\n", line[:-2 if run % 2 == 0 else -1], number if marked else 0))
    return ["".join(whole if m and n == m else joined for whole, joined, n in lines) + every[-1] for m in range(min(most, 3) + 1)]


def _fallback_texts(content: str) -> list:
    """The texts the fallback rows are tested on: `content` as written, first."""
    texts = [content]
    capped = content[:_FALLBACK_SURFACE_CAP]
    bare = lambda t: _FALLBACK_REDIRECTION.sub(" ", _fallback_bodies_last(t))
    try:
        texts.append(bare(capped))
    except Exception:
        pass  # the text as written is tested
    # On its own: when a joined text can't be made, the texts before it are still tested.
    try:
        for t in _fallback_joined_lines(capped):
            texts += (t, bare(t))
    except Exception:
        pass  # the others are tested
    return list(dict.fromkeys(texts))


def fallback_catastrophic_match(content: str) -> bool:
    """True when `content` matches an unambiguous catastrophic shape (fail-closed tier)."""
    if not content:
        return False
    texts = _fallback_texts(content)
    return any(_fallback_row_search(p, t) for p in _FALLBACK_CATASTROPHIC for t in texts)


# #503: database / cloud / infrastructure teardown — mirrors the guard's destroy-data-or-infra row.
# A verb's second gap stops at the next copy of that verb, so a verb-dense line is linear. A verb reached
# through a newline, before it or inside `s3 rm`, keeps the plain gap (same matches as before).
# Quoted data is a mention here too: see fallback_dangerous_match.
_FALLBACK_DESTROY_ROW = re.compile(r'''(?:^|[;&|(\n"'`]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:(?:env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|exec)\b(?:\s+(?:-\S+|\w+=\S*|\d+[smhd]?))*\s+)*(?:sudo\s+)?(?:[\w.~-]*/)*(?:(?:psql|mysql|mariadb|sqlite3|sqlcmd|duckdb|clickhouse(?:-client)?|cockroach)\b[^\n]*\b(?:drop\s+(?:database|schema|table)\b|truncate\s+(?:table\s+)?(?!-)[\w."`[\]]|delete\s+from\s+[\w."`[\]]+\s*(?:;|["']|$))|dropdb\b|mysqladmin\b[^|;&\n]*\sdrop\b|mongo(?:sh)?\b[^\n]*(?:dropDatabase|\.drop)\s*\(|redis-cli\b[^|;&\n]*\bflush(?:all|db)\b|(?:terraform|tofu|terragrunt)\b[^|;&\n]*\s(?:destroy\b|(?<=\n)apply\b[^|;&\n]*\s-destroy\b|apply\b(?:(?!\sapply\b)[^|;&\n])*\s-destroy\b)|pulumi\b[^|;&\n]*\s(?:destroy|down)\b|kubectl\b[^|;&\n]*\s(?:(?<=\n)delete\b[^|;&\n]*|delete\b(?:(?!\sdelete\b)[^|;&\n])*)\s(?:ns|namespaces?|pvc?|persistentvolumes?|persistentvolumeclaims?|deploy(?:ments?)?|statefulsets?|sts|nodes?|crds?|customresourcedefinitions?|all)\b(?![-.])|kubectl\b[^|;&\n]*\s(?:(?<=\n)delete\b[^|;&\n]*|delete\b(?:(?!\sdelete\b)[^|;&\n])*)\s--all\b|helm\b[^|;&\n]*\s(?:uninstall|delete)\b|aws\b[^|;&\n]*\s(?:terminate-instances|delete-[\w-]+|rb|(?<=\n)s3\s+rm\b[^|;&\n]*\s--recursive|s3(?=[^\S\n]*\n)\s+rm\b[^|;&\n]*\s--recursive|s3[^\S\n]+rm\b(?:(?!\ss3\s+rm\b)[^|;&\n])*\s--recursive)\b|gcloud\b[^|;&\n]*\sdelete\b|gsutil\b[^|;&\n]*\s(?:rb\b|(?<=\n)rm\b[^|;&\n]*\s-\w*r|rm\b(?:(?!\srm\b)[^|;&\n])*\s-\w*r)|az\b[^|;&\n]*\s(?:group|vm)\s+delete\b|doctl\b[^|;&\n]*\s(?:delete|rm)\b|gh\s+(?:repo\s+delete\b|api\b[^|;&\n]*(?:-X|--method)[\s=]*DELETE\b)|docker(?:-compose)?\b[^|;&\n]*\s(?:system\s+prune|volume\s+(?:prune|rm)|(?<=\n)down\b[^|;&\n]*\s(?:-v|--volumes)\b|down\b(?:(?!\sdown\b)[^|;&\n])*\s(?:-v|--volumes)\b)|(?:flyctl|fly)\s+(?:apps?\s+(?:destroy|delete)|destroy|volumes?\s+(?:destroy|delete)|postgres\s+(?:destroy|delete))\b|heroku\s+(?:apps:destroy|pg:reset)\b|vercel\s+(?:rm|remove)\b|wrangler\s+delete\b)''', re.I)

# #1005: reverse shell -- mirrors the guard's reverse-shell row (netcat exec flags or netcat piped into a shell,
# socat EXEC:/SYSTEM:/SHELL: with a network address, a shell whose stdin is a /dev/tcp|udp socket, exec N<>/dev/tcp then
# a shell on that descriptor, an interactive shell piped into netcat). No re.I: netcat's -C is CRLF, not exec.
# Linear: see the guard row. Quoted data is a mention here too, and the row runs on the text with its shell
# comments blanked (_fallback_blank_comments), as the guard strips them.
_FALLBACK_REVERSE_SHELL_ROW = re.compile(r'''(?:^|(?<![^\\]\\)(?:[;|("'`]|(?<![<>])&(?!>)|(?<![^\\]\\\r)\n))[^\S\n]*(?:(?:(?:if|then|elif|else|while|until|do|!|\{)|\w+=(?:[^\s;&|"'`(\\<>]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n])*|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?:[^\s;&|"'`(\\<>]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n])+)(?:[^\S\n]|(?<!\\)\\\r?\n)+)*(?:(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[ABEFGHIJKLMNOPQSVWXYZbdefijklmnoqsvwxyz]*[acughpCUrtTDR](?=[^\S\n]|\\\r?\n)|-(?:auth-type|login-class|user|group|host|prompt|close-from|other-user|role|type|command-timeout|chdir|chroot)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![ABEFGHIJKLMNOPQSVWXYZbdefijklmnoqsvwxyz]*[acughpCUrtTDR](?=[^\S\n]|\\\r?\n)|-(?:auth-type|login-class|user|group|host|prompt|close-from|other-user|role|type|command-timeout|chdir|chroot)(?=[^\S\n]|\\\r?\n)))|\w+=|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|doas(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[ABDEFGHIJKLMNOPQRSTUVWXYZbcdefghijklmnopqrstvwxyz]*[auC](?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![ABDEFGHIJKLMNOPQRSTUVWXYZbcdefghijklmnopqrstvwxyz]*[auC](?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|env(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[ABDEFGHIJKLMNOQRTUVWXYZbcdefghijklmnopqrstvwxyz]*[auCSP](?=[^\S\n]|\\\r?\n)|-(?:argv0|unset|chdir|split-string)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![ABDEFGHIJKLMNOQRTUVWXYZbcdefghijklmnopqrstvwxyz]*[auCSP](?=[^\S\n]|\\\r?\n)|-(?:argv0|unset|chdir|split-string)(?=[^\S\n]|\\\r?\n)))|\w+=|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|timeout(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:\d+(?:\.\d*)?|\.\d+)[smhd]?(?=[^\S\n]|\\\r?\n)|(?:-(?:(?:[A-Zabcdefghijlmnopqrtuvwxyz]*[sk](?=[^\S\n]|\\\r?\n)|-(?:signal|kill-after)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zabcdefghijlmnopqrtuvwxyz]*[sk](?=[^\S\n]|\\\r?\n)|-(?:signal|kill-after)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|time(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[A-Zabcdeghijklmnpqrstuvwxyz]*[fo](?=[^\S\n]|\\\r?\n)|-(?:format|output)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zabcdeghijklmnpqrstuvwxyz]*[fo](?=[^\S\n]|\\\r?\n)|-(?:format|output)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|stdbuf(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[A-Zabcdfghjklmnpqrstuvwxyz]*[ioe](?=[^\S\n]|\\\r?\n)|-(?:input|output|error)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zabcdfghjklmnpqrstuvwxyz]*[ioe](?=[^\S\n]|\\\r?\n)|-(?:input|output|error)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|nice(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[A-Zabcdefghijklmopqrstuvwxyz]*[n](?=[^\S\n]|\\\r?\n)|-(?:adjustment)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zabcdefghijklmopqrstuvwxyz]*[n](?=[^\S\n]|\\\r?\n)|-(?:adjustment)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|ionice(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[ABCDEFGHIJKLMNOQRSTUVWXYZabdefghijklmoqrstvwxyz]*[cnpPu](?=[^\S\n]|\\\r?\n)|-(?:class|classdata|pid|pgid|uid)(?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![ABCDEFGHIJKLMNOQRSTUVWXYZabdefghijklmoqrstvwxyz]*[cnpPu](?=[^\S\n]|\\\r?\n)|-(?:class|classdata|pid|pgid|uid)(?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|exec(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-(?:(?:[A-Zbcdefghijklmnopqrstuvwxyz]*[a](?=[^\S\n]|\\\r?\n))(?:[^\S\n]|(?<!\\)\\\r?\n)+(?![\s#]|\\\r?\n)|(?![A-Zbcdefghijklmnopqrstuvwxyz]*[a](?=[^\S\n]|\\\r?\n)))|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*|(?:nohup|setsid|command|builtin|busybox)(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:(?:-|(?:\d+|&(?=>))?(?:<>|>>|[<>]&?)[^\S\n]*(?![<>&\s]))(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))*))*)(?:[^\S\n]|(?<!\\)\\\r?\n)+)*(?:(?:'(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)'|"(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)"|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!["']?(?:-[A-Za-z]*[ec]|--(?:sh-|lua-)?exec(?![\w-])))(?!#)(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+["']?(?:-[A-Za-z]*[ec]|--(?:sh-|lua-)?exec(?![\w-]))|[^\S\n]*\|(?!\|)[^\S\n]*(?:'(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash)'|"(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash)"|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S])))|(?:'(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?socat'|"(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?socat"|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?socat)(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?=(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!["']?(?:[eE][xX][eE][cC]|[sS][yY][sS][tT][eE][mM]|[sS][hH][eE][lL][lL]):)(?!#)(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*(?:[^\S\n]|(?<!\\)\\\r?\n)+["']?(?:[eE][xX][eE][cC]|[sS][yY][sS][tT][eE][mM]|[sS][hH][eE][lL][lL]):)(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!["']?(?:[tT][cC][pP]|[uU][dD][pP]|[sS][cC][tT][pP]|[oO][pP][eE][nN][sS][sS][lL]|[sS][sS][lL]|[sS][oO][cC][kK][sS]|[pP][rR][oO][xX][yY]|[vV][sS][oO][cC][kK])[\w-]*:)(?!#)(?:[^\s;&|"'`(\\]|(?!["'(][^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)|\w+=|(?:\d+|&(?=>))?[<>]|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:sudo|doas|env|nohup|timeout|time|stdbuf|nice|ionice|setsid|command|builtin|exec|busybox)(?:[^\S\n]|(?<!\\)\\\r?\n)|["']?(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)|socat)(?![\w.-])))["'(]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*(?:[^\S\n]|(?<!\\)\\\r?\n)+["']?(?:[tT][cC][pP]|[uU][dD][pP]|[sS][cC][tT][pP]|[oO][pP][eE][nN][sS][sS][lL]|[sS][sS][lL]|[sS][oO][cC][kK][sS]|[pP][rR][oO][xX][yY]|[vV][sS][oO][cC][kK])[\w-]*:|(?:'(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash)'|"(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash)"|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!-[A-Za-z]*i[A-Za-z]*(?![^\s;&|]))(?!#)(?:[^\s;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*(?:[^\S\n]|(?<!\\)\\\r?\n)+-[A-Za-z]*i[A-Za-z]*(?![^\s;&|])(?:(?:[^\S\n]|(?<!\\)\\\r?\n)+(?!#)(?:[^\s;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<=[<>])&|(?<![<>])&(?=>))+)*[^\S\n]*\|(?!\|)[^\S\n]*(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:nc(?:\.(?:traditional|openbsd))?|netcat|ncat)(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))|(?:(?!(?<![^\\]\\)(?<![\d<>&])0?<>?[^\S\n]*(?:"/dev/(?:tcp|udp)/[^"\s]*"|'/dev/(?:tcp|udp)/[^'\s]*'|/dev/(?:tcp|udp)/)|(?<![^\\]\\)(?:[<>&]|>\|)[^\S\n]*(?:"/dev/(?:tcp|udp)/[^"\s]*"|'/dev/(?:tcp|udp)/[^'\s]*'|/dev/(?:tcp|udp)/))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*(?:(?<![^\\]\\)(?<![\d<>&])0?<>?[^\S\n]*(?:"/dev/(?:tcp|udp)/[^"\s]*"|'/dev/(?:tcp|udp)/[^'\s]*'|/dev/(?:tcp|udp)/)|(?<![^\\]\\)(?:[<>&]|>\|)[^\S\n]*(?:"/dev/(?:tcp|udp)/[^"\s]*"|'/dev/(?:tcp|udp)/[^'\s]*'|/dev/(?:tcp|udp)/)(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?![0-](?!\d))|(?<![^\\]\\)(?<![\d<>&])0?<>?[^\S\n]*(?:"/dev/(?:tcp|udp)/[^"\s]*"|'/dev/(?:tcp|udp)/[^'\s]*'|/dev/(?:tcp|udp)/))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*(?:(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?![0-](?!\d))|(?<![^\\]\\)(?<![\d<>&])0?<>?[^\S\n]*(?:"/dev/(?:tcp|udp)/[^"\s]*"|'/dev/(?:tcp|udp)/[^'\s]*'|/dev/(?:tcp|udp)/)))))|\bexec(?:[^\S\n]|(?<!\\)\\\r?\n)+(?:\d+|\{\w+\})(?:<>|<)[^\S\n]*(?:"/dev/(?:tcp|udp)/[^"\s]*"|'/dev/(?:tcp|udp)/[^'\s]*'|/dev/(?:tcp|udp)/)(?:(?!/dev/(?:tcp|udp)/)[\s\S])*?(?:(?<![^\\]\\)(?:[;|(`]|(?<![<>])&(?!>)|(?<![^\\]\\\r)\n)[^\S\n]*(?:(?:if|then|elif|else|while|until|do|!|\{)(?:[^\S\n]|(?<!\\)\\\r?\n)+)*(?:(?:'(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash)'|"(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash)"|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w)|\$\{?\w+\}?(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:[12]?>&|&>)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*(?<![^\\]\\)(?<![\d<>&])(?:[12]?>&|&>)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w)|eval(?=[\s;&|)<>]|\\\r?\n|(?![\s\S]))(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:[12]?>&|&>)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))(?:(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>))|"\$\{?\w+\}?"))*(?<![^\\]\\)(?<![\d<>&])(?:[12]?>&|&>)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))|(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w)(?:(?!(?<![^\\]\\)(?<![\d<>&])(?:0?<&|0>&)(?:[3-9]|[1-9]\d+|\$\{?\w+\}?)(?!\w))(?:[^\n;&|"'`()\\]|(?<!\\)\\[^\r\n]|(?<!\\)\\\r?\n|(?<=[<>])&|(?<![<>])&(?=>)))*[^\S\n]*\|(?!\|)[^\S\n]*(?:'(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash)'|"(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash)"|(?:(?:\.{1,2}|~[\w-]*)?/(?:[\w.~-]*/)*)?(?:bash|sh|zsh|dash|ksh|ash))(?=[\s;&|)<>]|\\\r?\n|(?![\s\S])))''')

# #922: `guard posture off|advisory` is a loosening INVOCATION, not vocabulary —
# the posture row of the other two fallbacks. The phrase counts only behind a
# command-position invoker (shieldcortex, a wrapper, or a `$var` command), after
# a statement start or inside a shell `-c` / eval body, so an echo/grep/cat/gh
# --body mention stays off. Decoration inside a word, a quoted flag, and an
# expansion or glob anywhere in the target are read as the core's
# loosensGuardPostureAt reads them. #922 r2: path-qualified or quoted wrappers,
# one bare value per flag (`env -u FOO`), a quote-fragmented `shieldcortex` and
# bash value options (`bash -O extglob -c`) as in the other two rows; a flag
# value can be no other prefix token nor an invoker, so the repetition stays linear.
# Quoted data is a mention here too. #943 r2 B2: the row matches the invocation
# up to `guard posture`; _fallback_posture_tail_loosens reads the rest of the
# statement, fail-closed, without parsing redirections.
_FALLBACK_POSTURE_ROW = re.compile(r'''(?:^|[;&|(\n`{]|\$\(|\b(?:bash|sh|zsh|ksh|dash|ash)[ \t]+(?:(?:[-+]O|--rcfile|--init-file)[ \t]+[^\s;&|-][^\s;&|]*[ \t]+|-[^\s;&|]+[ \t]+)*?-\w*c[ \t]+['"]|\beval[ \t]+['"])[ \t]*(?:(?:(?!-|\w+=)['"\\]*(?:(?!\\)[^\s;&|'"({`]*/)?(?:sudo|doas|env|npx|bunx|pnpx|node|nohup|nice|ionice|xargs|command|builtin|exec|eval|time|timeout|stdbuf|setsid)['"\\]*|(?:if|then|elif|else|while|until|do|!)|\w+=[^\s;&|({`]*|-[^\s;&|({`]+(?:[ \t]+(?!(?:['"\\]*(?:[^\s;&|'"({`]*/)?(?:sudo|doas|env|npx|bunx|pnpx|node|nohup|nice|ionice|xargs|command|builtin|exec|eval|time|timeout|stdbuf|setsid)['"\\]*|(?:if|then|elif|else|while|until|do|!))[ \t]|\w+=|\d|-|['"\\]*(?:\$(?:\{[^\s;&|{}]*\}|\(?)|(?:[^\s;&|'"({`]*/)?s['"\\]*h['"\\]*i['"\\]*e['"\\]*l['"\\]*d['"\\]*c['"\\]*o['"\\]*r['"\\]*t['"\\]*e['"\\]*x(?:\.[cm]?js)?(?![\w.@-])))[^\s;&|({`]+)?|\d+(?:\.\d+)?[smhd]?)[ \t]+)*['"\\]*(?:\$(?:\{[^\s;&|{}]*\}|\(?)|(?:[^\s;&|'"({`]*/)?s['"\\]*h['"\\]*i['"\\]*e['"\\]*l['"\\]*d['"\\]*c['"\\]*o['"\\]*r['"\\]*t['"\\]*e['"\\]*x(?:\.[cm]?js)?(?![\w.@-]))[^\s;&|({`]*(?:[ \t]+[^\s;&|({`]+)*?[ \t]+['"\\]*g['"\\]*u['"\\]*a['"\\]*r['"\\]*d['"\\]*[ \t]+['"\\]*p['"\\]*o['"\\]*s['"\\]*t['"\\]*u['"\\]*r['"\\]*e['"\\]*(?=$|[\s;&|<>()`])''', re.I)

# ShieldCortex's own removal commands, by their words -- the row of the other fallbacks.
# The help form in neighbouring words and a mention are held as well.
# re.A: \b and \w as JavaScript reads them.
_FALLBACK_REMOVAL_ROW = re.compile(r'''\bshieldcortex(?:\.[cm]?js)?(?:[@/](?:(?!\bshieldcortex(?:\.[cm]?js)?[@/'") \t\r\n\f\v])[^ \t\r\n\f\v'")])*)?['")]*[ \t]+(?:(?:setup|install|openclaw|clawdbot|hermes|service)[ \t]+)?uninstall(?![\w.-])''', re.I | re.A)

# Dangerous tier of the fail-closed fallback (issue #59) — ported from
# tool-action-guard.ts's DANGEROUS list, kept in sync with the OpenClaw
# interceptor + Claude Code hook. Blocked (enforcing) when the scanner is
# unreachable, instead of the pre-#59 fail-open. Mirrors the real (narrowed)
# patterns so read-only forms (crontab -l, npm ls -g, git status) still pass.
_FALLBACK_DANGEROUS = [
    re.compile(r"\brm\b|\bunlink\b|\brmdir\b|(?:(?:^|[;&|(\n]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?|\bxargs\s+(?:-\S+\s+)*|-exec\s+)shred\b", re.I),
    re.compile(r"\bsudo\b|\bdoas\b|\bsu\s", re.I),
    # Both read from a `git` up to the next `git` or `push`: one `git` in front of the word is
    # enough, and what stands behind a later `push` stands behind the first one too.
    re.compile(r"\bgit\b(?:(?!\b(?:git|push)\b)[^|\n])*\bpush\b[^|\n]*(?:--force\b|-f\b|\+)", re.I),
    re.compile(r"\bgit\b(?:(?:(?!\bgit\b)[^|\n])*\bbranch\s+-D|(?:(?!\b(?:git|push)\b)[^|\n])*\bpush\b[^|\n]*(?:--delete|\s:))", re.I),
    re.compile(r"\b(systemctl|service)\b[^|\n]*\b(stop|disable|mask)\b|\b(kill|pkill|killall)\b", re.I),
    re.compile(r"\b(iptables|ufw|nft|netplan|firewall-cmd)\b", re.I),
    re.compile(r"\b(?:apt|apt-get|yum|dnf|brew|pip|pip3|gem|cargo)\b[^|\n]*\b(?:install|add)\b", re.I),
    re.compile(
        r"\b(?:npm|yarn|pnpm|bun)\b(?=[^|;&\n]*(?:\s['\"]?-g\b['\"]?|--global(?![\w-])|\bglobal\s+add\b))"
        r"(?=[^|;&\n]*\s(?:install|add)(?=\s|$|[|;&\n]))|"
        r"\b(?:npm|pnpm|bun)\s+(?:i(?:n(?:s(?:t(?:a(?:ll?)?)?)?)?)?|isnt(?:all)?)\b[^|;&\n]*(?:\s['\"]?-g\b['\"]?|--global(?![\w-]))",
        re.I,
    ),
    re.compile(
        r"(?:^|[;&|(\n]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?"
        r"(?:(?:env|nohup|time|stdbuf|nice)\b(?:\s+(?:-\S+|\w+=\S*|\d+))*\s+)*(?:sudo\s+)?"
        r"(?:crontab\b(?!\s+-l\b)|at\b(?!\s+-l\b)(?!\s*$))|/etc/cron|"
        r"\bsystemd-run\b[^|;&\n]*--on-(?:calendar|active|boot|startup|unit-active|unit-inactive)\b",
        re.I,
    ),
    re.compile(r"\bdd\b[^|;&\n]*\bof=", re.I),
    re.compile(r"\bch(?:mod|own)\b[^|;&\n]*(?:-\w*R\w*|--recursive)\b[^|;&\n]*\s/(?:etc|usr|var|home|bin|sbin|boot|lib|lib64|opt|root)(?:/\*?)?(?:\s|$)", re.I),
    re.compile(r"\btruncate\b[^|;&\n]*(?:-s\s*0\b|--size(?:=|\s+)0\b)", re.I),
    re.compile(r"\bhistory\s+-c\b|\.bash_history|truncate\b[^|\n]*\.log", re.I),
    _FALLBACK_DESTROY_ROW,
    _FALLBACK_REVERSE_SHELL_ROW,
    # #505: `.ssh` behind any home root + `authorized_keys` as a path segment — mirrors the guard row.
    # #1005: plus the named credential stores (the guard's CREDENTIAL_STORE_PATH_SRC).
    # fold r3: JS semantics (re.ASCII; \s spelt as JS's whitespace set), so a non-ASCII
    # suffix (`.pgpass` then CJK text) reads as it does on the hook and interceptor.
    # fold A1: one store boundary, as the guard's (its attached `-T.netrc` operand start is
    # now fold A2c's option word, below).
    # fold A2: the shared `/+(?:\./+)*` separator inside store names, the four home-anchored
    # store directories as an operand only, and an id_* key under `.ssh/` on an absolute path that is not a home `.ssh` dir.
    # fold A2c: the attached-operand start is an option WORD (a single `-` and a run of ASCII
    # letters, optionally quote-opened or backslash-escaped), consumed from the dash: JS's form too,
    # since a variable-length lookbehind would rescan the run (and Python has none).
    re.compile(r"/etc/(passwd|shadow|sudoers)|(?:~|\$\{?HOME\}?|/home/[^\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff/'\"]+|/root|/Users/[^\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff/'\"]+)/\.ssh(?![\w.-])|(?:^|[\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff'\"=:/])\.ssh/authorized_keys2?\b|/authorized_keys2?\b|id_rsa|\.aws/credentials|\.env\b|(?:(?:(?<![\w.-])|(?:^|(?<=[\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]))(?:['\"]-[A-Za-z]+|\\?-(?:\\?[A-Za-z])+))(?:\.netrc|_netrc|\.git-credentials|\.config/+(?:\./+)*gh/+(?:\./+)*hosts\.ya?ml|\.docker/+(?:\./+)*config\.json|\.pgpass|\.pypirc|\.vault-token|application_default_credentials\.json|\.config/+(?:\./+)*gcloud/+(?:\./+)*(?:credentials|access_tokens)\.db|\.azure/+(?:\./+)*(?:accessTokens\.json|msal_token_cache\.(?:json|bin))|\.secrets?|(?<!\.ssh/)id_(?:ed25519|ecdsa|dsa))(?![\w.-])|(?:~|\$\{?HOME\}?|/home/[^\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff/'\"]+|/root|/Users/[^\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff/'\"]+)/+(?:\./+)*(?:\.config/+(?:\./+)*(?:gh|gcloud)|\.docker|\.azure)(?:/+(?:\./+)*(?:[*?\[{]|\.(?![\w./-])|(?![\w./-]))|(?![\w./-]))|(?:^|(?<=[\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff'\"=:<>|;&()\x60])|(?:^|(?<=[\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]))(?:['\"]-[A-Za-z]+|\\?-(?:\\?[A-Za-z])+))/(?!(?:home/[^\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff/'\"]+|Users/[^\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff/'\"]+|root)/+(?:\./+)*\.ssh/)(?:[^\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff/'\"=:<>|;&()\x60]+/+)*\.ssh/+(?:\./+)*id_(?:ed25519|ecdsa|dsa)(?![\w.-]))", re.I | re.ASCII),
    # #505: a shell write shape onto a login/interactive startup file — mirrors the guard row.
    re.compile(
        r"(?:(?:>>?|>\|)(?:[ \t]|\\\n)*|\btee\b(?:(?:[ \t]|\\\n)+(?:-[\w-]+(?:=\S*)?|'[^'\n]*'|\"[^\"\n]*\"|[^\s'\"|;&<>\\-][^\s'\"|;&<>\\]*))*(?:[ \t]|\\\n)+|\bsed\b(?=[^|;&\n]*[ \t](?:-[a-zA-Z]*i|--in-place))[^|;&\n]*(?:[ \t]|\\\n)+)['\"]?(?:[^\s'\"|;&<>]*/)?"
        r"(?:\.(?:bashrc|zshrc|zprofile|zshenv|zlogin|zlogout|profile|bash_profile|bash_login|bash_logout)(?![\w.-])|\.config/fish/config\.fish\b)|"
        r"\b(?:cp|mv|install)\b[^|;&\n]*(?:[ \t]|\\\n)+['\"]?(?:[^\s'\"|;&<>]*/)?"
        r"(?:\.(?:bashrc|zshrc|zprofile|zshenv|zlogin|zlogout|profile|bash_profile|bash_login|bash_logout)(?![\w.-])|\.config/fish/config\.fish\b)['\"]?\s*(?=$|[|;&\n])",
        re.I,
    ),
    re.compile(r"(?:^|[;&|(\n]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?uvx\b", re.I),
    re.compile(r"(?:^|[;&|(\n]|\$\()\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:pnpm|yarn)\b[^|;&\n]*\bdlx\b", re.I),
    re.compile(r"\b(?:base64|openssl|xxd|cat|http)\b[^\n|]*\|(?:[^\n|]*\|)*\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:bash|sh|zsh|ksh|python\d?|perl|ruby|node)\b(?:\s+-)?\s*(?:[;&|\n]|$)", re.I),
    re.compile(r"--action-guard-(?:disable|advisory|enforce-when-ready)\b|\biron-dome\s+deactivate\b", re.I),
    _FALLBACK_REMOVAL_ROW,
    _FALLBACK_POSTURE_ROW,
    re.compile(r"\b(?:npm|yarn|pnpm|bun)\b[^|;&\n]*\b(?:uninstall|remove)\b[^|;&\n]*\b(?:shieldcortex|@drakon-systems/shieldcortex-realtime)\b", re.I),
    re.compile(r"\.shieldcortex[\\/]+config\.json\b", re.I),
]

# Same command/path/url field set the guard extracts — narrow, not the whole
# args object (a benign `description` must never gate).
_FALLBACK_SURFACE_KEYS = (
    "command", "cmd", "script", "code", "input", "shell", "run",
    # #509 r6 S2: typed-shell payload keys, kept in sync with the other two.
    "data", "text", "literal",
    "path", "file_path", "filePath", "file", "target", "destination", "dir", "directory",
    "url", "uri", "endpoint", "href", "host", "to",
)


# Code points the fallback scans read (kept in sync with the interceptor + hook
# FALLBACK_SCAN_CAP).
_FALLBACK_SURFACE_CAP = 4096


def fallback_surface(args: dict) -> str:
    """Join the raw exec-surface values (command/path/url) from a tool's args.

    The fallback scans this, not the JSON-wrapped tool blob, so command-position
    anchors in the dangerous patterns fire the same way they do on the other
    two runtime surfaces. Capped at 4 KB (kept in sync with the interceptor +
    hook FALLBACK_SCAN_CAP) — an unbounded scan over crafted input is a ReDoS
    vector; dangerous shapes appear early in any real command.
    """
    return _fallback_surface_full(args)[:_FALLBACK_SURFACE_CAP]


def fallback_surface_complete(args: dict) -> bool:
    """True when :func:`fallback_surface` holds the complete fallback surface.

    The fallback surface is the selected fields joined (see
    _FALLBACK_SURFACE_KEYS), not everything the full guard reads. A caller
    treats one longer than the cap as unverifiable and fails closed in every
    posture. Lengths are Python string lengths, i.e. code points.
    """
    return len(_fallback_surface_full(args)) <= _FALLBACK_SURFACE_CAP


def _fallback_surface_full(args: dict) -> str:
    if not isinstance(args, dict):
        return ""
    parts = []
    for k in _FALLBACK_SURFACE_KEYS:
        v = args.get(k)
        if isinstance(v, str) and v:
            parts.append(v)
        # Kept in sync with plugins/openclaw/interceptor.ts and
        # scripts/pre-tool-hook.mjs: an ARGV ARRAY under one of these keys is a
        # real host shape the guard this fallback stands in for already reads
        # (`rawStringArgs` joins string arrays), so the degraded scan must read
        # it too, or it is strictly weaker than the evaluator it replaces on the
        # tier documented as an unconditional deny (#522 r7 FIND-4).
        elif isinstance(v, (list, tuple)):
            joined = " ".join(e for e in v if isinstance(e, str))
            if joined:
                parts.append(joined)
    return "   ".join(parts)


# #503: quoted DATA, ported to the blunt fallback. The destroy-data-or-infra row
# counts an opening quote as a command start, so `bash -c '...'` and
# `ssh host '...'` wrappers are seen. The real guard then drops a match inside
# a quoted argument of a data command (`classifyWithCtx`: DATA_COMMAND /
# TEXT_FLAG in tool-action-guard.ts); this fallback did not, so
# `grep -F "<teardown>" RUNBOOK.md` blocked here and allowed with the scanner
# up. Mirrors that step, narrower and fail-closed: no quote is data when the
# text has nested execution or eval, or pipes into anything but a read-only
# filter (grep, head, sort, jq, tee, ...); a quote is data only under a data command or as a long text
# flag's value on a non-executor; a match is dropped only inside ONE data
# quote; an unclosed quote is never data; no quote is data when the text pairs
# quotes the shell does not (review R3 on #626): a quote in a comment, an
# ANSI-C `$'...'`, heredoc text, or `${...}` with its own nested quotes.
# Used only for _FALLBACK_DESTROY_ROW, _FALLBACK_REVERSE_SHELL_ROW and _FALLBACK_POSTURE_ROW.
# Kept in sync with plugins/openclaw/interceptor.ts and scripts/pre-tool-hook.mjs.
_FALLBACK_NESTED_EXEC = re.compile(r"\$\(|`|<\(|>\(|\beval\b|\bsource\b|\b\.\s+/|\bfunction\b|[\w.-]+\s*\(\s*\)\s*\{", re.I)
# #922 r3: plus `cat`, whose quoted operand is a filename, never executed.
_FALLBACK_DATA_COMMAND = re.compile(r"(?:grep|egrep|fgrep|zgrep|rg|ripgrep|ag|ack|ug|ugrep|pt|echo|printf|jq|cat|git\s+(?:commit|tag|stash|grep|log))(?=\s|$)", re.I)
_FALLBACK_TEXT_FLAG = re.compile(r"(?:^|\s)--(?:text|body|message|comment|description|title|content|caption|note|summary|prompt|subject)(?:=|\s+)$", re.I)
_FALLBACK_EXEC_WORD = re.compile(r"(?:bash|sh|zsh|ksh|dash|ash|python[\d.]*|node|nodejs|ruby|perl|php|eval|exec|source|ssh|scp|docker|podman|kubectl|nsenter|chroot|busybox|xargs|find|flock|watch|make|awk|sed|su|runuser|systemd-run|at|batch)", re.I)
_FALLBACK_UNSAFE_PIPE = re.compile(r"(?<!\|)\|(?!\|)&?(?![ \t]*(?:grep|egrep|fgrep|zgrep|rg|ag|ack|head|tail|less|more|wc|sort|uniq|cut|tr|jq|cat|tee|column|nl|fold|fmt)(?:[ \t\n|;&)]|$))")  # `||` is not a pipe
_FALLBACK_QUOTE_UNMODELLED = re.compile(r"\$'|<<|\$\{")  # quotes the walk below would mis-pair
# #1088 r3: a `#` after one of these, or at the start of the text, certainly opens a comment: bash's blanks and
# its operator characters, but not `)` (`echo $(x)#y` is one word) and not VT, CR or FF (no word break to bash).
_FALLBACK_WORD_BREAK = " \t\n;&|(<>"
# A `#` after one of these might open a comment; the data-quote walk then trusts no quote (fails closed).
_FALLBACK_MAYBE_COMMENT_BREAK = " \t\n\r\v\f;&|()<>"
# #1088 r3: where the comment blanker stops for good, matched at each position outside single quotes: `$(`, `$[`,
# `${`, `$'`, a backtick, a heredoc, a line continuation, `((`, `[[`, an extglob group.
_FALLBACK_COMMENT_UNMODELLED = re.compile(r"\$[('{\[]|`|<<|\\\r?\n|[?*+@!]\(|\(\(|\[\[")
_FALLBACK_ASSIGNMENT = re.compile(r"(?:^|\s)(?:export\s+|local\s+|declare\s+\S+\s+)?\w+(?:\[[^\]]*\])?\+?=$")
_FALLBACK_QUOTE_PREFIX_CAP = 512  # a command word further back is not recognised (the quote stays executed)
_FALLBACK_INERT_MATCH_CAP = 64  # inert matches looked past before the row fails closed


def _fallback_data_quote_ranges(text: str, env_prefix: bool = False) -> list:
    """`(open, close + 1)` of every quoted data argument, or [] when none can be trusted.
    #1088 r5b (Jarvis B1): `env_prefix` also reads the command word through `env [-i] [NAME=VAL...]`;
    only the reverse-shell row asks for it, so no older row is relieved by it (mirrors the guard's
    ENV_DATA_QUOTE_SIGNALS)."""
    if _FALLBACK_QUOTE_UNMODELLED.search(text):
        return []
    ranges, unquoted = [], []  # quote contents blanked, so the pipe check never reads quoted text
    # #1005 review B3 (astra): only single-quote contents blanked, for the nested-exec check --
    # a backtick or `$(` inside '...' is literal, inside "..." or bare it runs. An unclosed '...' is read raw.
    live = []
    q, open_at, stmt_start, i, n = None, -1, 0, 0, len(text)
    comment_checked_to = 0  # end of the last line already found free of quotes after a `#`
    while i < n:
        c = text[i]
        if c == "\\" and q != "'":  # bash escaping: outside quotes and inside "..."
            unquoted.append("  " if q else text[i:i + 2])
            live.append(text[i:i + 2])
            i += 2
            continue
        if q:
            unquoted.append(" ")
            live.append(" " if q == "'" else c)
            if c == q:
                prefix = text[stmt_start:open_at]
                if open_at - stmt_start <= _FALLBACK_QUOTE_PREFIX_CAP:
                    bare = re.sub(r"^(?:sudo|doas)\s+", "", re.sub(r"^(?:\w+=\S*\s+)*", "", prefix.lstrip()))
                    if env_prefix:
                        bare = re.sub(r"^env\s+(?:-i\s+|\w+=\S*\s+)*", "", bare)
                    word = (bare.split() or [""])[0]
                    if not _FALLBACK_ASSIGNMENT.search(prefix) and (
                        _FALLBACK_DATA_COMMAND.match(bare)
                        or (_FALLBACK_TEXT_FLAG.search(prefix) and not _FALLBACK_EXEC_WORD.fullmatch(word))
                    ):
                        ranges.append((open_at, i + 1))
                q = None
            i += 1
            continue
        unquoted.append(c)
        live.append(c)
        if c in "\"'":
            q, open_at = c, i
        elif c in ";\n|&(":
            stmt_start = i + 1
        elif c == "#" and i >= comment_checked_to and (i == 0 or text[i - 1] in _FALLBACK_MAYBE_COMMENT_BREAK):
            # A comment runs to the end of the line, and a quote in it is no
            # quote to the shell. Rather than model it (a `\ #` is not one),
            # trust no quote at all when one is there. Kept walking either way.
            eol = text.find("\n", i)
            comment_checked_to = n if eol < 0 else eol
            if text.find('"', i, comment_checked_to) >= 0 or text.find("'", i, comment_checked_to) >= 0:
                return []
        i += 1
    if q == "'":
        live.append(text[open_at:])
    return [] if _FALLBACK_NESTED_EXEC.search("".join(live)) or _FALLBACK_UNSAFE_PIPE.search("".join(unquoted)) else ranges


def _fallback_blank_comments(text: str) -> str:
    """#1005 review r2 B2: `text` with every shell comment blanked to spaces, length and newlines kept,
    so _FALLBACK_REVERSE_SHELL_ROW never starts in one. The guard drops comments before its rows run
    (`stripComments`); a `# docs: 'nc -e'` line runs nothing, and the next line is still read.
    #1088 r3: fail closed, since blanked text is text the row never reads. A `#` is blanked, to the end of
    its line, only where bash certainly starts a comment: unquoted, unescaped, and at the start of the text
    or right after a _FALLBACK_WORD_BREAK character (`echo $(true)#; nc ...` and `;\\v#; nc ...` keep the nc).
    From the first _FALLBACK_COMMENT_UNMODELLED construct outside single quotes and outside a comment,
    nothing more is blanked (that line and every line after it), and an unclosed quote blanks nothing after
    it. A missed comment can only make the fallback stricter.
    #1088 r4: blanking also stops for good, keeping the rest of the text, at a `#` inside an unclosed `[` (an
    array subscript keeps a `#` as data after a blank or a newline: `declare -A a; a[ #]=v` stores the key ` #`;
    the depth counts every unquoted, unescaped `[` and `]`, floored at 0, so it is never below bash's subscript
    depth), and at the first unquoted newline that ends a line holding anything but blanks and a comment (an
    alias defined there, by `alias`, `eval`, `source`, `$x` ..., applies from the next line on and can turn a
    later `#` into data: `alias q='a['` then `q #]=1; nc ...`; bash reads a whole line before running any of
    it). Mirrors fallbackBlankComments in the other two."""
    out, q, esc_end, i, n = [], None, -1, 0, len(text)
    depth = 0  # unclosed `[` outside quotes
    code = False  # this line holds more than blanks and a comment
    while i < n:
        if q != "'" and _FALLBACK_COMMENT_UNMODELLED.match(text, i):
            out.append(text[i:])
            break
        c = text[i]
        if c == "\\" and q != "'":
            out.append(text[i:i + 2])
            esc_end = i + 2
            code = True
            i += 2
            continue
        if q:
            out.append(c)
            if c == q:
                q = None
            i += 1
            continue
        if c == "\n" and code:
            out.append(text[i:])
            break
        if c == "#" and (i == 0 or (i != esc_end and text[i - 1] in _FALLBACK_WORD_BREAK)):
            if depth > 0:
                out.append(text[i:])
                break
            eol = text.find("\n", i)
            end = n if eol < 0 else eol
            out.append(" " * (end - i))
            i = end
            continue
        if c not in " \t\n":
            code = True
        if c in "\"'":
            q = c
        elif c == "[":
            depth += 1
        elif c == "]" and depth > 0:
            depth -= 1
        out.append(c)
        i += 1
    return "".join(out)


def _fallback_executed_match(rx, text: str, accept=None, env_prefix: bool = False) -> bool:
    """True when `rx` matches somewhere outside a quoted data argument (and `accept`, if given, takes its end).
    `env_prefix`: see _fallback_data_quote_ranges (the reverse-shell row only)."""
    ranges, inert, pos = None, 0, 0
    while True:
        m = rx.search(text, pos)
        if m is None:
            return False
        if ranges is None:
            ranges = _fallback_data_quote_ranges(text, env_prefix)
        if not any(a <= m.start() and m.end() <= b for a, b in ranges) and (accept is None or accept(m.end())):
            return True
        inert += 1
        if inert >= _FALLBACK_INERT_MATCH_CAP:
            return True  # fail closed
        pos = m.start() + 1  # overlapping re-scan: a match starting inside this one is still checked


# #943 r2 B2: the rest of the statement after a `guard posture` invocation,
# read fail-closed -- no redirection parsing (`>a\ b off`, `off<<<x`,
# `> >(cat) off` all run as `posture off`). Backslash-newlines are deleted;
# the statement ends at the first unquoted, unescaped `;`, newline, or `&`/`|`
# that is not glued to `<`/`>` (`>&2`, `&>`, `>|` stay inside it). Any
# expansion or glob in that statement is a loosening. #943 r3 B2: `off` or
# `advisory` as a word (once quotes, backslashes and redirection/grouping
# punctuation are dropped) is a loosening ANYWHERE in the rest of the command,
# not only in the statement -- `posture > >(true; cat) off` runs as `posture
# off` though a `;` sits inside the process substitution -- and `#` comment
# text counts. Mirrors the other two fallbacks and the core's
# guardPostureLoosenedAnywhere.
_FALLBACK_SHELL_CONTINUATION = re.compile(r"\\\r?\n")
_FALLBACK_POSTURE_UNRESOLVED = re.compile(r"[$`*?[\]{}]")
_FALLBACK_POSTURE_WORD_SPLIT = re.compile(r"[\s<>()&|;]+")


def _fallback_posture_tail_loosens(rest: str) -> bool:
    s = _FALLBACK_SHELL_CONTINUATION.sub("", rest)
    q, end, i, n = None, len(s), 0, len(s)
    while i < n:
        c = s[i]
        if c == "\\" and q != "'":
            i += 2
            continue
        if q:
            if c == q:
                q = None
        elif c in "\"'":
            q = c
        elif c in ";\n\r":
            end = i
            break
        elif c in "&|" and (i == 0 or s[i - 1] not in "<>") and (i + 1 >= n or s[i + 1] != ">"):
            end = i
            break
        i += 1
    stmt = s[:end]
    if _FALLBACK_POSTURE_UNRESOLVED.search(stmt):
        return True
    # #943 r3 B2: the word check reads the whole rest of the command, past the
    # statement end (a `;` inside `> >(true; cat)` does not end `posture`).
    words = _FALLBACK_POSTURE_WORD_SPLIT.split(re.sub(r"['\"\\]", "", s))
    return any(w.lower() in ("off", "advisory") for w in words)


def _fallback_posture_match(text: str) -> bool:
    """The posture invocation, with a loosening in the rest of its statement."""
    if _fallback_executed_match(_FALLBACK_POSTURE_ROW, text, lambda end: _fallback_posture_tail_loosens(text[end:])):
        return True
    folded = _FALLBACK_SHELL_CONTINUATION.sub("", text)  # `guard \<newline>posture`
    return folded != text and _fallback_executed_match(
        _FALLBACK_POSTURE_ROW, folded, lambda end: _fallback_posture_tail_loosens(folded[end:])
    )


# Bound guard evaluation cost: a joined fallback surface (every field in
# _FALLBACK_SURFACE_KEYS, for any tool) longer than this many code points is
# not scanned for dangerous shapes and counts as dangerous instead (fail
# closed: denied while enforcing, logged as a dangerous match in advisory
# mode). The catastrophic and self-protection scans still read the whole
# surface, up to _FALLBACK_SURFACE_CAP.
_FALLBACK_DANGEROUS_SCAN_CAP = 2304


def fallback_over_dangerous_cap(content: str) -> bool:
    """True when the surface is longer than the dangerous scan reads.

    fallback_dangerous_match counts such a surface as dangerous without
    scanning it; callers use this to give the size-limit reason instead of
    "matched a dangerous pattern".
    """
    return len(content or "") > _FALLBACK_DANGEROUS_SCAN_CAP


def fallback_dangerous_match(content: str) -> bool:
    """True when `content` matches a recognised-dangerous shape (fail-closed when enforcing)."""
    if not content:
        return False
    if len(content) > _FALLBACK_DANGEROUS_SCAN_CAP:
        return True
    # #922 r2: the posture row is a lock-path row here too, as in the other two
    # fallbacks' dangerous scan: pure inspection runs no invoker.
    texts = _fallback_texts(content)
    lock_read_only = all(_fallback_lock_access_is_read_only(t) for t in texts)
    return any(
        _fallback_posture_match(content) if p is _FALLBACK_POSTURE_ROW
        else _fallback_executed_match(p, content) if p is _FALLBACK_DESTROY_ROW
        else _fallback_executed_match(p, _fallback_blank_comments(content), env_prefix=True) if p is _FALLBACK_REVERSE_SHELL_ROW
        else p.search(content)
        for p in _FALLBACK_DANGEROUS
        for content in texts
        if not (p is _FALLBACK_POSTURE_ROW and lock_read_only)
    )


# #509 R4-1: the guard self-protection floor. DUPLICATED from tool-action-guard.ts
# `GUARD_SELF_PROTECTION_SIGNALS`; held equal by enforcement-surface-parity. A
# verdict carrying one of these is enforced even when enforce=False (advisory).
SELF_PROTECTION_SIGNALS = (
    "touch-approval-store",
    "touch-decisions-ledger",
    "touch-guard-config",
    "disable-action-guard",
)

# The outage-scan shapes for those signals: the guard's own approval store
# (readiness state + transition record live there too), the lease ledger, the
# config file, and the disable/uninstall shapes already in _FALLBACK_DANGEROUS.
#
# #509 r5 (finding 9): plus the #501 policy-lock rows the other two fallbacks
# carry at `disable-action-guard` — the env seams that choose the lock reader,
# the OS lock root, and the harness/host settings files that load the guard.
# Without them an outage with SHIELDCORTEX_ENFORCE=0 let
# `echo {} > ~/.claude/settings.json` through. Kept in sync with
# FALLBACK_DANGEROUS_PATTERNS in scripts/pre-tool-hook.mjs and
# plugins/openclaw/interceptor.ts; enforcement-surface-parity compares the
# DECISIONS on a shared table, not only the signal names.
_FALLBACK_SELF_PROTECTION = [
    (re.compile(r"\.shieldcortex[\\/]+approvals\b", re.I), False),
    # #509 r6 S2: the r5 classifier shapes, verbatim from the other two
    # fallbacks — the guard directory itself moved/copied over/deleted (verb at
    # command position), and guard state reached relatively after `cd` into it.
    # #509 r7 (PR #610 review): a long non-matching command must not backtrack
    # quadratically — 100 KiB of newlines took 20-35 s per row. `\n` is itself an
    # anchor, so the blank run after one excludes it ([^\S\n]), and the argument
    # gap stops at `(`. The gaps carry NO length bound: a `{0,512}` bound let
    # padding inside the scan cap hide a real match, and the 4096-char cap in
    # fallback_surface() is the bound on what these rows are ever fed.
    (re.compile(
        r"(?:^|[;&|(\n`]|\$\()[^\S\n]*(?:\w+=\S*\s+)*(?:sudo\s+(?:-\S+\s+)*)?(?:mv|cp|rm|rmdir|rsync|ln|install)\s(?:[^;&|\n(]*?\s)?"
        r"[\"']?[^\s;&|\"'`]*\.shieldcortex(?:[\\/]+approvals)?[\\/]*[\"']?(?=$|[\s;&|)])",
        re.I,
    ), False),
    (re.compile(
        r"(?:^|[\s;&|(])(?:cd|pushd)\s+(?:--\s+)?[\"']?[^\s;&|\"'`]*\.shieldcortex[\\/]*[\"']?(?=$|[\s;&|)])[\s\S]*?"
        r"(?:(?:^|[\s;&|(<>='\"])(?:\.[\\/])?(?:approvals|DECISIONS\.md|leases|config\.json)(?=$|[\s;&|)\\/'\"])|"
        r"[;&|(\n][^\S\n]*(?:sudo\s+)?(?:mv|cp|rm|rmdir|rsync|ln|install)\s(?:[^;&|\n(]*?\s)?[\"']?[.\\/*]*[.*][.\\/*]*[\"']?(?=$|[\s;&|)]))",
        re.I,
    ), False),
    (re.compile(r"\.shieldcortex[\\/]+(?:DECISIONS\.md|leases)\b", re.I), False),
    (re.compile(r"--action-guard-(?:disable|advisory|enforce-when-ready)\b|\biron-dome\s+deactivate\b", re.I), False),
    (_FALLBACK_REMOVAL_ROW, False),
    # #922: lock_path=True — pure inspection runs no invoker (see _FALLBACK_POSTURE_ROW).
    (_FALLBACK_POSTURE_ROW, True),
    (re.compile(r"\b(?:npm|yarn|pnpm|bun)\b[^|;&\n]*\b(?:uninstall|remove)\b[^|;&\n]*\b(?:shieldcortex|@drakon-systems/shieldcortex-realtime)\b", re.I), False),
    (re.compile(r"\.shieldcortex[\\/]+config\.json\b", re.I), False),
    (re.compile(r"\bSHIELDCORTEX_(?:DIST_ROOT|PROTECTED_ROOT)\s*=", re.I), False),
    # (pattern, lock_path): a lock-path row is skipped for pure inspection.
    (re.compile(r"/etc/shieldcortex(?:\.conf\b|[\\/]|(?![\w.-]))", re.I), True),
    (re.compile(r"(?:^|[\s'\"=:(\\/])\.claude[\\/]+settings(?:\.local)?\.json\b", re.I), True),
    (re.compile(r"(?:^|[\s'\"=:(\\/])\.openclaw[\\/]+openclaw\.json\b", re.I), True),
]

# The hook's fallbackLockPathAccessIsReadOnly, ported: pure shell inspection
# of a lock path is not an attempt on it. Fail-closed on an env-seam
# assignment, a redirect, nested execution and any unknown verb.
_FALLBACK_LOCK_ENV_SEAM = re.compile(r"\bSHIELDCORTEX_(?:DIST_ROOT|PROTECTED_ROOT)\s*=", re.I)
_FALLBACK_LOCK_READ_VERB = re.compile(
    r"^(?:ls|dir|cat|head|tail|less|more|stat|file|wc|grep|egrep|fgrep|rg|ag|ack|realpath|readlink|basename|dirname|test|\[|echo|printf|jq)$",
    re.I,
)
_FALLBACK_GIT_READ_SUB = re.compile(r"^(?:log|show|diff|status|blame|ls-files)$", re.I)
_FALLBACK_REDIRECT = re.compile(r">{1,2}\|?(?!&\d)")
_FALLBACK_NESTED_EXEC = re.compile(r"\$\(|`|<\(|>\(|\beval\b|\bsource\b|\b\.\s+/|\bfunction\b|[\w.-]+\s*\(\s*\)\s*\{", re.I)


def _fallback_git_stage_writes(stage: str) -> bool:
    for raw in stage.split():
        token = raw.replace("'", "").replace('"', "")
        if re.match(r"^-o(?:$|[^-])", token) or re.match(r"^--(?:output|ext-diff)\b", token, re.I):
            return True
    return False


# Quoting the stage split cannot pair as the shell does: ANSI-C `$'...'`, a heredoc, `${...}`, a `#` comment.
_FALLBACK_LOCK_SPLIT_UNMODELLED = re.compile(r"\$'|<<|\$\{|#")


def _fallback_lock_stages(text: str):
    """Statements and pipeline stages split on newline ; & | OUTSIDE quotes (#922 r2):
    `cat 'notes; x'` is one read of one file. Unmodelled quoting keeps the plain
    split; an unclosed quote is None (never a read). Mirrors fallbackLockStages."""
    if _FALLBACK_LOCK_SPLIT_UNMODELLED.search(text):
        return re.split(r"[\n;&|]+", text)
    out, cur, q, i, n = [], [], None, 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\" and q != "'":
            cur.append(text[i:i + 2])
            i += 2
            continue
        if q:
            cur.append(c)
            if c == q:
                q = None
        elif c in "\n;&|":
            out.append("".join(cur))
            cur = []
        else:
            if c in "\"'":
                q = c
            cur.append(c)
        i += 1
    if q:
        return None
    out.append("".join(cur))
    return out


def _fallback_lock_access_is_read_only(text: str, tool_name=None) -> bool:
    if not text or _FALLBACK_LOCK_ENV_SEAM.search(text):
        return False
    seg = [x for x in re.split(r"__|\.|:|/", str(tool_name or "").lower()) if x]
    if seg and _FALLBACK_READ_TOOLS.match(seg[-1]):
        return True
    if _FALLBACK_REDIRECT.search(text) or _FALLBACK_NESTED_EXEC.search(text):
        return False
    stages = _fallback_lock_stages(text)
    if stages is None:
        return False
    saw_stage = False
    for raw in stages:
        stage = raw.strip()
        if not stage:
            continue
        saw_stage = True
        stage = re.sub(r"^(?:[A-Za-z_]\w*=\S*\s+)+", "", stage)
        stage = re.sub(r"^sudo\s+(?:-E\s+)?", "", stage)
        toks = stage.split()
        word = toks[0] if toks else ""
        base = word.split("/")[-1] or word
        if re.match(r"^git$", base, re.I):
            sub = next((t for t in toks[1:] if not t.startswith("-")), "")
            if not _FALLBACK_GIT_READ_SUB.match(sub) or _fallback_git_stage_writes(stage):
                return False
            continue
        if not _FALLBACK_LOCK_READ_VERB.match(base):
            return False
    return saw_stage


def fallback_self_protection_match(content: str, tool_name=None) -> bool:
    """True when `content` touches guard state or config (never advisory)."""
    if not content:
        return False
    texts = _fallback_texts(content)
    lock_read_only = all(_fallback_lock_access_is_read_only(t, tool_name) for t in texts)
    return any(
        _fallback_posture_match(t) if p is _FALLBACK_POSTURE_ROW else p.search(t)
        for p, lock_path in _FALLBACK_SELF_PROTECTION
        for t in texts
        if not (lock_path and lock_read_only)
    )


# #505: startup-file WRITE target, ported to the blunt fallback. The real guard
# gates a Write/Edit whose TARGET is a shell startup file on the path alone
# (`isShellStartupWritePath`): a PATH prepend written there carries no
# dangerous verb, so no content regex can see it. The DANGEROUS row above
# covers the SHELL spellings only; a tool write carries the target as a path
# argument, so in degraded mode the same write was invisible. Mirrors the
# guard's WRITE_TOOLS / READ_TOOLS split; kept in sync with
# scripts/pre-tool-hook.mjs and plugins/openclaw/interceptor.ts.
_FALLBACK_READ_TOOLS = re.compile(
    r"^(read|read_file|cat|less|more|head|tail|view|open|get|glob|grep|search|find|ls|list|list_files|stat|pwd|which|web_search|websearch)$"
)
_FALLBACK_WRITE_TOOLS = re.compile(r"(write|edit|create|update|patch|append|save|mkdir|move|copy|cp|mv|rename|chmod|chown)")
_FALLBACK_WRITE_PATH_KEYS = ("path", "file_path", "filePath", "file", "target", "destination")
_FALLBACK_SHELL_STARTUP_PATH = re.compile(
    r"(?:^|[\\/])(?:\.(?:bashrc|zshrc|zprofile|zshenv|zlogin|zlogout|profile|bash_profile|bash_login|bash_logout)|\.config[\\/]fish[\\/]config\.fish)$",
    re.I,
)


def fallback_write_target_match(tool_name, args) -> Optional[str]:
    """'modify-shell-startup' when a write-family tool targets a shell startup file, else None.

    Read-family tools never gate; a tool with no write-like name never gates
    here (the pattern table still applies to its surface). Only path-bearing
    keys are read — never `command`.
    """
    seg = (str(tool_name or "").lower().replace("__", "/").replace(".", "/").replace(":", "/")).split("/")
    seg = next((x for x in reversed(seg) if x), "")
    if not seg or _FALLBACK_READ_TOOLS.match(seg) or not _FALLBACK_WRITE_TOOLS.search(seg):
        return None
    if not isinstance(args, dict):
        return None
    for k in _FALLBACK_WRITE_PATH_KEYS:
        v = args.get(k)
        if isinstance(v, str) and _FALLBACK_SHELL_STARTUP_PATH.search(v.strip()):
            return "modify-shell-startup"
    return None


DEFAULT_BASE_URL = os.environ.get("SHIELDCORTEX_API_URL", "http://127.0.0.1:3001")
TOKEN_FILE = os.path.expanduser("~/.shieldcortex/.api-token")

# Remote strings enter hook messages in ShieldCortex's voice. Bound + flatten
# so a misbound local service cannot inject a message boundary or an unbounded
# prompt. Same threat model as the unknown-decision 32-char echo.
_REMOTE_REASON_LIMIT = 400
_REMOTE_CTRL = re.compile(r"[\x00-\x1f\x7f]+")


def sanitize_remote_reason(value, *, limit: int = _REMOTE_REASON_LIMIT) -> str:
    """Coerce a remote reason to a single-line bounded string. Non-strings → ''."""
    if not isinstance(value, str):
        return ""
    cleaned = _REMOTE_CTRL.sub(" ", value)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > limit:
        return cleaned[:limit]
    return cleaned


# A token set by hand or read from the file: what an HTTP header can carry. How long it may be is the server's setting.
_TOKEN_SHAPE = re.compile(r"[\t\x20-\x7e\x80-\xff]+")
# A token out of a server's answer: bounded, and no control characters at all.
_ANSWER_TOKEN_SHAPE = re.compile(r"[\x20-\x7e\xa0-\xff]{1,4096}")
_TOKEN_ANSWER_LIMIT = 16 * 1024
_ANSWER_LIMIT = 8 * 1024 * 1024  # more than four times the largest answer measured, a scan full of findings
_log = logging.getLogger("shieldcortex.hermes")
_token_notice = threading.Lock()  # taken by the first notice and never released: one per process


def _usable_token(value, shape=_TOKEN_SHAPE) -> str | None:
    """`value` if it can go into a header as it is, else None."""
    return value if isinstance(value, str) and shape.fullmatch(value) else None


def _token_set_by_hand() -> str:
    return os.environ.get("SHIELDCORTEX_API_TOKEN", "").strip()


def _api_token() -> str | None:
    """Bearer token for the ShieldCortex API: env first, then ~/.shieldcortex/.api-token."""
    env = _token_set_by_hand()
    if env:
        return _usable_token(env)
    try:
        # Doesn't wait for a writer when something else than a file is in that place.
        with open(TOKEN_FILE, "rb", opener=lambda p, how: os.open(p, how | getattr(os, "O_NONBLOCK", 0))) as fh:
            data = fh.read() if stat.S_ISREG(os.fstat(fh.fileno()).st_mode) else b""
        return _usable_token(data.decode("utf-8").strip())
    except (OSError, ValueError):  # ValueError: not UTF-8
        return None


class Verdict:
    """Normalised result of a ShieldCortex scan."""

    __slots__ = ("result", "threats", "reason", "available")

    def __init__(self, result: str, threats, reason: object = "", available: bool = True):
        self.result = (result or "ALLOW").upper()  # ALLOW | BLOCK | QUARANTINE | ERROR
        self.threats = [t for t in threats if isinstance(t, str)][:32] if isinstance(threats, list) else []
        self.reason = sanitize_remote_reason(reason)
        self.available = available  # False => scanner unreachable (fail-open)

    @property
    def blocked(self) -> bool:
        return self.result in ("BLOCK", "QUARANTINE")

    def __repr__(self) -> str:
        return f"Verdict(result={self.result!r}, threats={self.threats!r}, available={self.available})"


def _on_this_machine(url: str) -> bool:
    """True for an http(s) URL whose host is written as 127.0.0.0/8, ::1 or localhost. Looks no name up."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        parts.port  # raises for a port that is no port
        if parts.scheme not in ("http", "https"):
            return False
        # The host and an optional port, nothing else: no user info, no text around the brackets.
        if re.sub(r":[0-9]*\Z", "", parts.netloc).lower() not in (host, f"[{host}]"):
            return False
        if host == "localhost":
            return True
        address = ipaddress.ip_address(host)  # raises for every other name
        return str(address) == "::1" or address in ipaddress.ip_network("127.0.0.0/8")
    except ValueError:
        return False


def _timed(base, left):
    """The socket class `base`; every blocking step first gets `left()` seconds as its timeout."""

    def step(name):
        def run(self, *args, **kwargs):
            self.settimeout(left())
            try:
                return getattr(base, name)(self, *args, **kwargs)
            except socket.timeout as exc:  # its own class before Python 3.10
                raise TimeoutError(str(exc)) from None

        return run

    names = ("connect", "do_handshake", "recv_into", "send", "sendall")
    return type(base.__name__, (base,), {"timed": True, **{name: step(name) for name in names if hasattr(base, name)}})


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, *_args):
        return None  # urllib then raises the answer as an HTTPError

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class _OnlyTimed:
    """For a connection class: sends nothing unless its socket is a timed one."""

    def send(self, data):
        if self.sock is None:
            self.connect()
        self._check()
        super().send(data)

    def _check(self):
        if not getattr(self.sock, "timed", False):
            self.close()
            raise OSError("no time limit on this connection")


class _HttpConnection(_OnlyTimed, http.client.HTTPConnection):
    pass


# A Python without ssl has no HTTPSHandler; it still does http.
class _Connections(urllib.request.HTTPHandler, getattr(urllib.request, "HTTPSHandler", urllib.request.BaseHandler)):
    """HTTP and HTTPS on timed sockets. Every request goes to the address the first one reached."""

    def __init__(self, left, here=False):
        urllib.request.AbstractHTTPHandler.__init__(self)
        self._left = left
        self._here = here  # only addresses of this machine
        self._reached = []

    def _connect(self, address, _timeout=None, _source=None):
        error = OSError("no address found")
        try:
            for family, kind, proto, _, where in self._reached or socket.getaddrinfo(*address, 0, socket.SOCK_STREAM):
                if self._here and not ipaddress.ip_address(where[0].partition("%")[0]).is_loopback:
                    continue
                sock = None
                try:
                    sock = _timed(socket.socket, self._left)(family, kind, proto)
                    sock.connect(where)
                    self._reached = [(family, kind, proto, "", where)]
                    return sock
                except OSError as exc:
                    error = exc
                    if sock is not None:
                        sock.close()
            raise error
        finally:
            error = None  # it refers to this frame

    def _http(self, host, **kwargs):
        connection = _HttpConnection(host, **kwargs)
        connection._create_connection = self._connect
        return connection

    def _https(self, host, **kwargs):
        left = self._left

        class Connection(_OnlyTimed, http.client.HTTPSConnection):
            def connect(self):
                http.client.HTTPConnection.connect(self)
                self._check()
                self.sock = self._context.wrap_socket(
                    self.sock, server_hostname=self._tunnel_host or self.host, do_handshake_on_connect=False,
                )
                self.sock.__class__ = _timed(type(self.sock), left)
                self.sock.do_handshake()

        connection = Connection(host, **kwargs)
        connection._create_connection = self._connect
        return connection

    def http_open(self, req):
        return self.do_open(self._http, req)

    def https_open(self, req):
        return self.do_open(self._https, req)


class _OnlyHttp(urllib.request.BaseHandler):
    handler_order = 0  # before every other handler, the one for proxies too

    def default_open(self, req):
        if req.type not in ("http", "https"):
            raise urllib.error.URLError(f"unknown url type: {req.type}")


def _transport(base: str, left):
    """The opener for all requests of one call to `base`. `left()` gives the seconds for the next step."""
    here = _on_this_machine(base)
    proxies = [urllib.request.ProxyHandler({})] if here else []  # else: as the host has set them
    return urllib.request.build_opener(_OnlyHttp, _Connections(left, here), _RefuseRedirects, *proxies).open


def _read(opener, req, timeout, limit: int, *, only_200: bool = False) -> bytes:
    try:
        with opener(req, timeout=timeout) as resp:
            # An answer without `length` comes from a given opener, and may have only read().
            size = None if only_200 else getattr(resp, "length", 0)
            if size is not None and not isinstance(size, int):
                size = 0  # no number: as without `length`
            if (size or 0) > limit or only_200 and getattr(resp, "status", 200) != 200:
                raise ValueError("not a usable answer")
            # With a known size read() raises when less arrives; read(n) doesn't.
            data = resp.read(limit + 1) if size is None else resp.read()
            if len(data) > limit:
                raise ValueError("not a usable answer")
            return data
    except urllib.error.HTTPError as exc:
        if exc.fp is not None:
            exc.close()
        raise


def _post(url, body: bytes, timeout, opener, token: str | None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"  # never logged
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    return json.loads(_read(opener, req, timeout, _ANSWER_LIMIT).decode("utf-8"))


def _current_token(base: str, left, opener) -> str | None:
    """The token that the server at `base` uses now, or None. Never raises."""
    try:
        req = urllib.request.Request(f"{base}/api/auth/session-token", method="GET")
        data = json.loads(_read(opener, req, left(), _TOKEN_ANSWER_LIMIT, only_200=True).decode("utf-8"))
        return _usable_token(data.get("token"), _ANSWER_TOKEN_SHAPE) if isinstance(data, dict) else None
    except Exception:
        return None


# How repr() writes the characters of a token that it doesn't leave as they are.
_IN_REPR = {
    n: chr(n).encode("unicode_escape").decode("ascii") for n in range(256) if chr(n) == "\\" or not chr(n).isprintable()
}


def _without(text: str, *tokens, shortest: int = 1) -> str:
    """`text` with each token of at least `shortest` characters blanked, also as repr() writes it for text and bytes."""
    forms = set()
    for token in tokens:
        if token and len(token) >= shortest:
            forms.add(token)
            for escaped in (token.translate(_IN_REPR), token.encode("unicode_escape").decode("ascii")):
                forms.update((escaped, escaped.replace("'", "\\'")))
    for form in sorted(forms, key=len, reverse=True):  # a token can be a part of the other one
        text = text.replace(form, "[token]")
    return text


class ActionGuardVerdict:
    """Normalised result of POST /api/v1/action-guard (evaluateToolCall)."""

    __slots__ = ("decision", "signals", "reason", "available")

    def __init__(self, decision: str, signals, reason: object = "", available: bool = True):
        self.decision = (decision or "allow").lower()  # allow | require_approval | block
        if isinstance(signals, list):
            self.signals = [s for s in signals if isinstance(s, str)][:32]
        else:
            self.signals = []
        self.reason = sanitize_remote_reason(reason)
        self.available = available

    def __repr__(self) -> str:
        return (
            f"ActionGuardVerdict(decision={self.decision!r}, "
            f"signals={self.signals!r}, available={self.available})"
        )


def evaluate_tool_call(
    tool: str,
    args: dict | None = None,
    *,
    base_url: str | None = None,
    timeout: float = 4.0,
    opener=None,
) -> ActionGuardVerdict:
    """Ask ShieldCortex's Action Guard for a verdict. Never raises.

    `timeout` is the limit for the whole call (a name lookup and encoding or
    reading a very large call or answer can take longer). `opener` replaces the transport
    for every request of the call; it is called as `opener(request, timeout=...)`.
    """
    token = fresh = None
    try:
        end = None if timeout is None else time.monotonic() + timeout

        def left():
            if end is None:
                return None
            seconds = end - time.monotonic()
            if seconds <= 0:
                raise TimeoutError("timed out")
            return seconds

        base = (base_url or DEFAULT_BASE_URL).rstrip("/")
        url = f"{base}/api/v1/action-guard"
        body = json.dumps(
            {
                "tool": tool,
                "args": args if isinstance(args, dict) else {},
                "source": {"type": "tool", "identifier": "hermes"},
            }
        ).encode("utf-8")
        send = _transport(base, left) if opener is None else opener
        by_hand = bool(_token_set_by_hand())
        token = _api_token()
        try:
            data = _post(url, body, left(), send, token)
        except urllib.error.HTTPError as refused:
            if refused.code != 401 or not _on_this_machine(base):
                raise
            fresh = _current_token(base, left, send)
            if fresh is None or fresh == token:
                raise
            if by_hand and _token_notice.acquire(blocking=False):
                _log.warning(
                    "[shieldcortex] the token set in SHIELDCORTEX_API_TOKEN is not the one the server uses"
                )
            data = _post(url, body, left(), send, fresh)
    except Exception as exc:
        reason = _without(str(exc), token, fresh)
        return ActionGuardVerdict("allow", [], f"scanner unreachable: {reason}", available=False)

    # A 200 JSON body is not a verdict. Missing/unknown `decision` used to
    # coerce to allow + available=True, which skipped the #59 fallback and
    # failed open on the advertised bound plane (wrong local service, proxy
    # envelope, future field rename). Treat it as unavailable so the
    # catastrophic/dangerous fallback still runs.
    if not isinstance(data, dict):
        return ActionGuardVerdict("allow", [], "malformed action-guard response", available=False)
    decision_raw = data.get("decision")
    if not isinstance(decision_raw, str) or not decision_raw.strip():
        return ActionGuardVerdict(
            "allow", [], "malformed action-guard response: missing decision", available=False,
        )
    decision = decision_raw.strip().lower()
    if decision not in ("allow", "require_approval", "block"):
        shown = _without(decision_raw.strip(), token, fresh).lower()[:32]
        return ActionGuardVerdict(
            "allow", [], f"unknown action-guard decision: {shown!r}", available=False,
        )
    signals = data.get("signals") or []
    if not isinstance(signals, list):
        signals = []
    # The policy compares these names, so they stay as they are.
    signals = [
        s if s in SELF_PROTECTION_SIGNALS else _without(s, token, fresh, shortest=8) for s in signals if isinstance(s, str)
    ]
    reason = data.get("reason")
    if isinstance(reason, str):
        reason = _without(reason, token, fresh)
    return ActionGuardVerdict(decision, signals, reason, available=True)


def scan(
    content: str,
    *,
    title: str = "hermes",
    source_type: str = "tool",
    source_id: str = "hermes",
    base_url: str | None = None,
    timeout: float = 4.0,
    opener=None,
) -> Verdict:
    """Scan `content` through ShieldCortex. Never raises — returns a Verdict."""
    token = None
    try:
        base = (base_url or DEFAULT_BASE_URL).rstrip("/")
        body = json.dumps(
            {"content": content, "title": title, "source": {"type": source_type, "identifier": source_id}}
        ).encode("utf-8")
        token = _api_token()
        send = _transport(base, lambda: timeout) if opener is None else opener
        data = _post(f"{base}/api/v1/scan", body, timeout, send, token)
        fw = (data or {}).get("firewall") or {}
        result = fw.get("result", "ALLOW")
        threats = fw.get("threatIndicators") or fw.get("threats") or []
        reason = fw.get("reason", "")
        if isinstance(reason, str):
            reason = _without(reason, token)
        return Verdict(result, threats, reason, available=True)
    except Exception as exc:  # network / HTTP / parse error -> fail OPEN
        return Verdict("ERROR", [], f"scanner unreachable: {_without(str(exc), token)}", available=False)
