/**
 * Linear checks for three rows of the hook's outage fallback list
 * (FALLBACK_CATASTROPHIC_PATTERNS in pre-tool-hook.mjs).
 *
 * Bound guard evaluation cost: `fallbackRowTest(pattern, text)` returns the
 * same answer as `pattern.test(text)`. Two `rm` rows and the
 * recursive-permissions row are answered by a forward pass; every other row
 * by its regex. A row is recognised by exact source and flags, so an edited
 * row is answered by its regex again.
 *
 * Plain-JavaScript twin of src/setup/fallback-row-scan.ts (the launcher's
 * copy, which cannot import from scripts/); the reasoning for each check is
 * written out there. No imports: the hook loads this when the guard modules
 * are what is broken. A test holds both copies to the regexes, to the same
 * work bound, and to the rows' own pieces.
 */

// Test-only work meter. Off by default: each charge is one boolean check.
let meter = false;
let steps = 0;
function charge(k) {
  if (meter) steps += k;
}

const RM_LEAD = /(?=\brm\b)/gi;
const CH_LEAD = /(?=\bch(?:mod|own)\b)/gi;
const SEP = /[|;&\n]/g;
const RECURSIVE = /--recursive/gi;
const FORCE = /--force/gi;
/** The root-target row's target group, run sticky at one position. */
const ROOT_TARGET = /(?:\/|~|\$HOME|\/\*|\*|\.\/\*)(?:\s|$)/iy;
/** Code units one ROOT_TARGET probe can read: the longest literal and the \s after it. */
const ROOT_TARGET_READ = 6;
/** The recursive-permissions row's tail, run sticky at a whitespace. */
const ROOT_SLASH = /\s\/(?:\s|$)/iy;
const ROOT_SLASH_READ = 3;

const RECURSIVE_FORCE_SOURCE =
  String.raw`\brm\b[^|;&\n]*?(?:(?<![\w.\/-])-\w*r\w*f\w*|(?<![\w.\/-])-\w*f\w*r\w*|(?=[^|;&\n]*--recursive)(?=[^|;&\n]*--force))`;
const ROOT_TARGET_SOURCE = String.raw`\brm\b[^|;&\n]*\s(?:-\w+\s+)*(?:\/|~|\$HOME|\/\*|\*|\.\/\*)(?:\s|$)`;
const RECURSIVE_ROOT_SOURCE = String.raw`\bch(?:mod|own)\b[^|;&\n]*(?:-\w*R\w*|--recursive)\b[^|;&\n]*\s\/(?:\s|$)`;

/** Start positions of `re` (global) over `text`, charged one full read. */
function positions(re, text) {
  charge(text.length);
  return Array.from(text.matchAll(re), (m) => m.index);
}

/** `\w` (no u flag, with or without i): ASCII letters, digits and underscore. */
function isWord(c) {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

/** `\s`: ECMAScript WhiteSpace and LineTerminator, by code unit. */
function isSpace(c) {
  return (c >= 9 && c <= 13) || c === 32 || c === 160 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a)
    || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
}

/** `[\w.\/-]`: what the recursive+force row's lookbehind rejects before a `-`. */
function isFlagGuard(c) {
  return isWord(c) || c === 46 || c === 47 || c === 45;
}

/** `r` and `f` with the rows' i flag. */
function isLetterR(c) {
  return c === 114 || c === 82;
}
function isLetterF(c) {
  return c === 102 || c === 70;
}

/** Whether the sticky `re` matches at `at`, charged `read` code units. */
function stickyAt(re, text, at, read) {
  charge(read);
  re.lastIndex = at;
  return re.test(text);
}

/** For each lead (ascending), [x, S]: x just after the lead word, S the first separator at or after x. */
function* leadsWithStatementEnd(text, lead, width) {
  const leads = positions(lead, text);
  if (leads.length === 0) return;
  const seps = positions(SEP, text);
  let si = 0;
  for (const p of leads) {
    const x = p + width;
    const from = si;
    while (si < seps.length && seps[si] < x) si++;
    charge(si - from + 1);
    yield [x, si < seps.length ? seps[si] : text.length];
  }
}

/** Index of the first entry of `list` at or after x, from `i` on; charged per move. */
function advance(list, i, x) {
  const from = i;
  while (i < list.length && list[i] < x) i++;
  charge(i - from + 1);
  return i;
}

/** Last position a whitespace q may take in a statement ending at S. */
function lastSpaceSlot(text, s) {
  return s < text.length && text.charCodeAt(s) === 10 ? s : s - 1;
}

/** lastGood[q] = the largest q' <= q with good(q'), or -1. One pass, charged n. */
function lastGoodTable(n, good) {
  charge(n);
  const out = new Int32Array(n);
  let last = -1;
  for (let q = 0; q < n; q++) {
    if (good(q)) last = q;
    out[q] = last;
  }
  return out;
}

/** Same answer as `pattern.test(text)` for the recursive+force `rm` row. */
export function recursiveForceRowTest(text) {
  let flags = null;
  let rec = [];
  let force = [];
  let fi = 0;
  let ri = 0;
  let ci = 0;
  for (const [x, s] of leadsWithStatementEnd(text, RM_LEAD, 2)) {
    if (flags === null) {
      rec = positions(RECURSIVE, text);
      force = positions(FORCE, text);
      // One pass: a `-` not preceded by [\w./-], then its \w run. Runs after
      // different starts are disjoint (`-` is not \w), so each code unit is
      // read once.
      charge(text.length);
      flags = [];
      for (let j = 0; j < text.length; j++) {
        if (text.charCodeAt(j) !== 45 || (j > 0 && isFlagGuard(text.charCodeAt(j - 1)))) continue;
        let k = j + 1;
        let r = false;
        let f = false;
        for (; k < text.length && isWord(text.charCodeAt(k)); k++) {
          const c = text.charCodeAt(k);
          if (isLetterR(c)) r = true;
          else if (isLetterF(c)) f = true;
        }
        if (r && f) flags.push(j);
        j = k - 1;
      }
    }
    ri = advance(rec, ri, x);
    ci = advance(force, ci, x);
    if (ri < rec.length && rec[ri] < s && ci < force.length && force[ci] < s) return true;
    fi = advance(flags, fi, x);
    if (fi < flags.length && flags[fi] < s) return true;
  }
  return false;
}

/** Same answer as `pattern.test(text)` for the root-target `rm` row. */
export function rootTargetRowTest(text) {
  const n = text.length;
  let lastGood = null;
  for (const [x, s] of leadsWithStatementEnd(text, RM_LEAD, 2)) {
    if (lastGood === null) {
      // Right to left: the end of the \w run and of the whitespace run at
      // each i, then the end of the flag walk from i.
      charge(2 * n);
      const wordEnd = new Int32Array(n + 1);
      const spaceEnd = new Int32Array(n + 1);
      const walkEnd = new Int32Array(n + 1);
      wordEnd[n] = n;
      spaceEnd[n] = n;
      walkEnd[n] = n;
      for (let i = n - 1; i >= 0; i--) {
        const c = text.charCodeAt(i);
        wordEnd[i] = isWord(c) ? wordEnd[i + 1] : i;
        spaceEnd[i] = isSpace(c) ? spaceEnd[i + 1] : i;
      }
      for (let i = n - 1; i >= 0; i--) {
        walkEnd[i] = i;
        if (text.charCodeAt(i) !== 45) continue;
        const w = wordEnd[i + 1];
        if (w === i + 1 || spaceEnd[w] === w) continue;
        walkEnd[i] = walkEnd[spaceEnd[w]];
      }
      lastGood = lastGoodTable(n, (q) =>
        isSpace(text.charCodeAt(q)) && stickyAt(ROOT_TARGET, text, walkEnd[q + 1], ROOT_TARGET_READ));
    }
    const last = lastSpaceSlot(text, s);
    if (last >= x && lastGood[last] >= x) return true;
  }
  return false;
}

/** Same answer as `pattern.test(text)` for the recursive-permissions row. */
export function recursiveRootRowTest(text) {
  const n = text.length;
  let flagStart = null;
  const flagEnd = [];
  let lastGood = null;
  let fi = 0;
  for (const [x, s] of leadsWithStatementEnd(text, CH_LEAD, 5)) {
    if (flagStart === null) {
      // One pass: each `-` and its \w run (disjoint, as above).
      charge(n);
      flagStart = [];
      for (let j = 0; j < n; j++) {
        if (text.charCodeAt(j) !== 45) continue;
        let k = j + 1;
        let r = false;
        for (; k < n && isWord(text.charCodeAt(k)); k++) if (isLetterR(text.charCodeAt(k))) r = true;
        if (r) {
          flagStart.push(j);
          flagEnd.push(k);
        }
        j = k - 1;
      }
      lastGood = lastGoodTable(n, (q) => isSpace(text.charCodeAt(q)) && stickyAt(ROOT_SLASH, text, q, ROOT_SLASH_READ));
    }
    fi = advance(flagStart, fi, x);
    if (fi >= flagStart.length || flagStart[fi] >= s) continue;
    const e = flagEnd[fi];
    const last = lastSpaceSlot(text, s);
    if (last >= e && lastGood[last] >= e) return true;
  }
  return false;
}

/** The linear check that answers `pattern`, or null when its regex does (any other source or flags). */
export function fallbackRowCheckFor(pattern) {
  if (pattern.flags !== 'i') return null;
  if (pattern.source === RECURSIVE_FORCE_SOURCE) return recursiveForceRowTest;
  if (pattern.source === ROOT_TARGET_SOURCE) return rootTargetRowTest;
  if (pattern.source === RECURSIVE_ROOT_SOURCE) return recursiveRootRowTest;
  return null;
}

/** `pattern.test(text)`, answered by a linear check for the three rows above. */
export function fallbackRowTest(pattern, text) {
  const check = fallbackRowCheckFor(pattern);
  return check ? check(text) : pattern.test(text);
}

const leadWord = (re) => re.source.slice(3, -1);

/**
 * Test hooks: the work meter, every hand-copied piece of each row
 * (as source text), and every hand-coded character test with the regex class
 * (rows' flags) it stands for.
 */
export const __fallbackRowScanForTest = {
  meter(on) { meter = on; },
  steps() { return steps; },
  reset() { steps = 0; },
  rows() {
    return [
      {
        source: RECURSIVE_FORCE_SOURCE, flags: 'i', sep: SEP.source,
        pieces: [
          leadWord(RM_LEAD), RECURSIVE.source, FORCE.source,
          String.raw`(?<![\w.\/-])-\w*r\w*f\w*`, String.raw`(?<![\w.\/-])-\w*f\w*r\w*`,
        ],
      },
      {
        source: ROOT_TARGET_SOURCE, flags: 'i', sep: SEP.source,
        pieces: [leadWord(RM_LEAD), String.raw`\s(?:-\w+\s+)*`, ROOT_TARGET.source],
      },
      {
        source: RECURSIVE_ROOT_SOURCE, flags: 'i', sep: SEP.source,
        pieces: [leadWord(CH_LEAD), String.raw`(?:-\w*R\w*|--recursive)\b`, ROOT_SLASH.source],
      },
    ];
  },
  /** Every regex the module runs itself, with its flags. */
  regexes() { return [RM_LEAD, CH_LEAD, SEP, RECURSIVE, FORCE, ROOT_TARGET, ROOT_SLASH]; },
  classes() {
    return [
      { re: /\w/i, test: isWord },
      { re: /\s/i, test: isSpace },
      { re: /[\w.\/-]/i, test: isFlagGuard },
      { re: /r/i, test: isLetterR },
      { re: /f/i, test: isLetterF },
      { re: /R/i, test: isLetterR },
    ];
  },
};
