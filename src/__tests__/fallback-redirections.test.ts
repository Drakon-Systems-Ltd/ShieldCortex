/**
 * Redirections are read behind the command they belong to, also while the guard
 * itself is unavailable: the fallback scans of the Claude Code hook, the OpenClaw
 * interceptor and the Hermes client, each through its own functions. Every row is
 * compared with the same call without the redirection. Nothing here is run.
 */
import { beforeAll, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { createInterceptor, DEFAULT_CONFIG, type InterceptAuditEntry } from '../../plugins/openclaw/interceptor.js';
import { BODY, COMMANDS, frontPlaces, PLACES, SHAPES, shellRows, withShape } from '../defence/iron-dome/__tests__/fixtures/redirections.js';
import { BARE_SHAPES, judge, wordStarts } from '../defence/iron-dome/__tests__/fixtures/redirection-checks.js';
import { documentWith, ODD_BODIES, QUOTED_LAST, QUOTED_OPERATOR, STOPPED, TEXTS } from '../defence/iron-dome/__tests__/fixtures/redirection-quotes.js';
import { lineJoins } from '../defence/iron-dome/line-joins.js';
import { GUARD_SELF_PROTECTION_SIGNALS } from '../defence/iron-dome/tool-action-guard.js';
import { fallbackRowTest } from '../setup/fallback-row-scan.js';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const HOOK = join(REPO, 'scripts', 'pre-tool-hook.mjs');
/** The text of a file, with the line breaks that the searches below look for. */
const source = (file: string): string => readFileSync(join(REPO, file), 'utf8').replace(/\r\n/g, '\n');
const PUSH = 'git push --for' + 'ce';
const DEL = 'r' + 'm';
const WIPE = `${DEL} -rf /`;

/** What a fallback says: whether it always denies, and what else it holds the call
 *  for: the names, or for the Hermes client only whether there is one. */
type Answer = [denies: boolean, ...holds: Array<string | boolean | null>];
type Pair = [plain: string, shaped: string];

/** The interceptor shows one name, one of the guard's own first: such a name is no
 *  weaker than another. */
const isWeaker = (plain: Answer, shaped: Answer): boolean =>
  !shaped[0] && plain.some((held, i) => held && held !== shaped[i]
    && !(plain.length === 2 && GUARD_SELF_PROTECTION_SIGNALS.includes(shaped[i] as string)));

/** Every stopped shell call of the collections with every shape in front. */
const CLASS: Pair[] = [];
let places = 0;
const rows = shellRows().filter(r => judge(r.command, r.files ?? {}).decision !== 'allow');
for (const { command } of rows) {
  for (const at of frontPlaces(command)) {
    places++;
    for (const s of SHAPES) {
      const { text, plain } = withShape(command, s, at);
      CLASS.push([plain, text]);
    }
  }
}

/** The commands at every place, and with the shapes between their words. */
const TABLE: Pair[] = [];
for (const [, command] of COMMANDS) {
  for (const [name, text] of PLACES) {
    if (name === 'script') continue;                      // the fallbacks open no file
    for (const s of SHAPES) TABLE.push([text(s.without + command, ''), text(s.text + command, s.body ? BODY : '')]);
  }
  for (const wrapper of ['', 'env ', 'sudo ', 'timeout 5 ']) {
    for (const at of wordStarts(wrapper + command)) {
      for (const s of BARE_SHAPES) {
        const { text, plain } = withShape(wrapper + command, s, at);
        TABLE.push([plain, text]);
      }
    }
  }
}

/** A redirected command behind a quoted last word, a quoted operator, and a document
 *  with an odd quote. */
const BEHIND: Pair[] = [];
for (const command of STOPPED) {
  const add = (make: (r: string) => string): void => { BEHIND.push([make(''), make('>log ')]); };
  for (const [name, text] of TEXTS) {
    for (const lead of [...QUOTED_LAST, ...QUOTED_OPERATOR]) {
      add(r => text(`${lead}; ${r}${command}`));
      add(r => text(`${r}${lead}\n${r}${command}`));
    }
    if (!/["$]/.test(name)) for (const body of ODD_BODIES) for (const operator of ["<<'EOF'", '<<EOF']) add(r => text(`${documentWith(operator, body)}${r}${command}`));
  }
}

/** The commands over several lines, at every place, with a comment in front that ends in
 *  a backslash, behind a document whose last line does, and with a redirection as well. */
const LINES: Pair[] = [];
for (const command of [...COMMANDS.map(([, c]) => c), ...rows.map(r => r.command).filter(c => !/['"`#\n\\]/.test(c))]) {
  // Inside the first word, and not in front of an `at`, which is a command of its own.
  const at = Math.min(command.startsWith('ncat') ? 1 : 2, command.search(/\W|$/) - 1);
  const over = [command.replace(/ /g, ' \\\n  '), command.replace(' ', '\\\n '), `${command.slice(0, at)}\\\n${command.slice(at)}`];
  if (/['"#\n]/.test(command)) over.splice(0, 2);         // a blank in quotes is text
  for (const split of over) {
    LINES.push([command, split], [`>log ${command}`, `>log ${split}`], [`# it's\n${command}`, `# it's \\\n${split}`], [`# a\n# b\n${command}`, `# a \\\n# b \\\n${split}`]);
    LINES.push([`cat <<'E'\nit's\nE\n${command}`, `cat <<'E'\nit's \\\nE\n${split}`], [`echo a\\\\\n${command}`, `echo a\\\\\n${split}`]);
    LINES.push([`echo a\n# n\n${command}`, `echo a\n# n \\\n${split}`]);
    if (!/['"`$\\]/.test(command)) for (const q of ["'", '"']) {
      LINES.push([`bash -c ${q}${command}${q}`, `bash -c ${q}${split}${q}`], [`bash -c ${q}# n\n${command}${q}`, `bash -c ${q}# n \\\n${split}${q}`]);
    }
  }
}
// The place that is written to is over two lines.
for (const target of [`~/.shield${'cortex'}/config.json`, `/home/a/.shield${'cortex'}/config.json`]) for (const at of [5, 12, target.length - 3]) {
  LINES.push([`echo a > ${target}`, `echo a > ${target.slice(0, at)}\\\n${target.slice(at)}`]);
}
LINES.push([`ls >${'r' + 'm'} a`, 'ls >r\\\nm a']);

const HARMLESS = [
  'ls \\\n -l', '# a \\\nls', 'echo a \\\\\nls', 'docker run \\\n  -it \\\n  alpine ls', "cat <<'E'\na \\\nE\nls",
  '>log ls', '2>/dev/null npm test', '<in cat a.txt', '&>log git status', '>git ls', '> git status', '<<<x cat', 'ls >log 2>&1', `echo '>log a b'`,
];

const SLOW: string[] = [
  'a \\\n', 'a\\\n', "' \\\n", '# \\\n', '# \\\n# \\\n# \\\n# \\\nb\n', '\\\\\n', ">a \\\nb;", "<<'A'\nb \\\nA\n", '<<A \\\n', '\\', '// \\\n',
  '>a ', '>a b;', '<<<x ', 'A=1 >a ', '>a b c ', '(>a b', '<<A ', '<<A\nA\n', ">'a' ", '>"', '>$', '>\\a', '1', '{a', '>a',
]
  .map(part => part.repeat(4096).slice(0, 4096))
  .concat([`>${'a'.repeat(4095)}`, `${'>a '.repeat(700)}${'x'.repeat(1996)}`, `>${' '.repeat(4095)}`]);

interface HookPart {
  catastrophic: (a: Record<string, unknown>) => boolean;
  dangerous: (a: Record<string, unknown>, tool: string) => string | null;
  own: (a: Record<string, unknown>, tool: string) => string | null;
}

/** The fallback section of the hook has no input or output, so its own text is evaluated here. */
function loadHook(change: (text: string) => string = t => t): HookPart {
  const text = source('scripts/pre-tool-hook.mjs');
  const part = text.slice(text.indexOf('const FALLBACK_CATASTROPHIC_PATTERNS'), text.indexOf('// ==================== AUDIT (local JSONL)'));
  return new Function('rowTest', `${change(part)}
    fallbackRowTest = rowTest;
    return { catastrophic: fallbackCatastrophicMatch, dangerous: fallbackDangerousMatch, own: fallbackSelfProtectionMatch };`)(fallbackRowTest) as HookPart;
}
const hookAnswer = (h: HookPart, command: string): Answer =>
  [h.catastrophic({ command }), h.dangerous({ command }, 'Bash'), h.own({ command }, 'Bash')];

const okPipeline = () => ({
  allowed: true,
  firewall: { result: 'ALLOW' as const, reason: '', threatIndicators: [] as string[], anomalyScore: 0, blockedPatterns: [] as string[] },
  trust: { score: 0.5 }, sensitivity: { level: 'INTERNAL' }, fragmentation: null, auditId: 1,
});

/** One interceptor without a guard: each call is answered by its fallback. */
async function interceptorAnswers(texts: string[]): Promise<Answer[]> {
  let entries: InterceptAuditEntry[] = [];
  const quiet = { info: () => undefined, warn: () => undefined };
  const i = createInterceptor(
    { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce: true, autoApprove: [] }, logger: quiet } as never, okPipeline as never,
    { onAuditEntry: (e: InterceptAuditEntry) => entries.push(e) } as never,
  );
  const out: Answer[] = [];
  for (const command of texts) {
    entries = [];
    const denied = await i.handleToolCall({ toolName: 'Bash', arguments: { command } }).then(() => false, () => true);
    const entry = entries.find(e => e.firewallResult === 'ACTION_GUARD_FALLBACK');
    const said = entry?.outcome === 'auto_denied' || entry?.outcome === 'failure_denied';
    if (entry === undefined || said !== denied) throw new Error(`no fallback answer for ${JSON.stringify(command)}`);
    out.push([entry.outcome === 'auto_denied', (entry.threats as string[])[1] ?? null]);
  }
  return out;
}

const PYTHON = `
import json, sys, time
sys.path.insert(0, sys.argv[1])
import sc_client as c
if len(sys.argv) > 2:
    def broken(*a): raise RuntimeError("no second text")
    c._fallback_bodies_last = broken
texts = getattr(c, '_fallback_texts', lambda t: [t])
out = []
for t in json.load(sys.stdin):
    a = [bool(c.fallback_catastrophic_match(t)), c.fallback_dangerous_match(t), c.fallback_self_protection_match(t)]
    start = time.process_time()
    texts(t)
    out.append([a, (time.process_time() - start) * 1000])
json.dump(out, sys.stdout)
`;

/** All texts in one Python process, with the time its helper takes for each. */
function python(texts: string[], broken = false): Array<[Answer, number]> {
  const run = spawnSync('python3', ['-B', '-c', PYTHON, join(REPO, 'plugins', 'hermes', 'shieldcortex'), ...(broken ? ['broken'] : [])], {
    input: JSON.stringify(texts), encoding: 'utf8', maxBuffer: 1 << 28,
  });
  expect({ status: run.status, stderr: run.status === 0 ? '' : run.stderr }).toEqual({ status: 0, stderr: '' });
  return JSON.parse(run.stdout) as Array<[Answer, number]>;
}

const COPIES: Array<[string, (texts: string[]) => Promise<Answer[]>]> = [
  ['the Claude Code hook', async texts => { const h = loadHook(); return texts.map(t => hookAnswer(h, t)); }],
  ['the OpenClaw interceptor', interceptorAnswers],
  ['the Hermes client', async texts => python(texts).map(([a]) => a)],
];

describe.each(COPIES)('the fallback of %s', (_name, answersOf) => {
  const compare = async (pairs: Pair[]): Promise<{ compared: number; held: number; weaker: string[] }> => {
    const texts = [...new Set(pairs.flat())];
    const known = new Map((await answersOf(texts)).map((a, i) => [texts[i]!, a]));
    let held = 0;
    const weaker: string[] = [];
    for (const [plain, shaped] of pairs) {
      const before = known.get(plain)!;
      const after = known.get(shaped)!;
      if (before.some(Boolean)) held++;
      if (isWeaker(before, after)) weaker.push(`${JSON.stringify(shaped)}: ${JSON.stringify(after)}, without the redirection ${JSON.stringify(before)}`);
    }
    return { compared: pairs.length, held, weaker };
  };

  it('keeps its answer for every stopped call of the collections, with every shape in front', async () => {
    const r = await compare(CLASS);
    expect(r.weaker).toEqual([]);
    expect({ rows: rows.length, places, shapes: SHAPES.length, compared: r.compared }).toEqual({ rows: 190, places: 193, shapes: 43, compared: 8299 });
    expect(r.held).toBeGreaterThan(r.compared / 2);
  }, 240_000);

  it('keeps its answer at every place, and between the words', async () => {
    const r = await compare(TABLE);
    expect(r.weaker).toEqual([]);
    expect(r.compared).toBe(TABLE.length);
    expect(r.held).toBeGreaterThan(r.compared / 2);
  }, 240_000);

  it('keeps its answer behind quotes and documents', async () => {
    const r = await compare(BEHIND);
    expect(r.weaker).toEqual([]);
    expect(r.compared).toBe(BEHIND.length);
    expect(r.held).toBeGreaterThan(r.compared / 2);
  }, 120_000);

  it('gives a command over several lines no weaker answer than the one line', async () => {
    const r = await compare(LINES);
    expect(r.weaker).toEqual([]);
    expect(r.compared).toBeGreaterThan(1_000);
    expect(r.held).toBeGreaterThan(r.compared / 2);
  }, 120_000);

  it('holds no harmless call', async () => {
    const answers = await answersOf(HARMLESS);
    expect(HARMLESS.filter((_, i) => answers[i]!.some(Boolean))).toEqual([]);
  });
});

describe('the hook as it is run', () => {
  let answers: string[];
  beforeAll(() => {
    const home = mkdtempSync(join(tmpdir(), 'sc-order-hook-'));
    const dist = mkdtempSync(join(tmpdir(), 'sc-order-dist-'));
    try {
      const config = join(home, '.shield' + 'cortex');
      mkdirSync(config);
      writeFileSync(join(config, 'config.json'), JSON.stringify({ actionGuard: { enabled: true, enforce: true } }));
      answers = [`>log ${PUSH}`, `bash -c '>log ${WIPE}'`, `echo a; ${DEL} >log -rf /`, '>log git status'].map(command => {
        const run = spawnSync(process.execPath, [HOOK], {
          input: JSON.stringify({ permission_mode: 'default', tool_name: 'Bash', tool_input: { command } }), encoding: 'utf8',
          env: { ...process.env, HOME: home, SHIELDCORTEX_DIST_ROOT: dist, SHIELDCORTEX_CONFIG_DIR: config },
        });
        expect(run.status).toBe(0);
        return run.stdout === '' ? 'allow' : JSON.parse(run.stdout).hookSpecificOutput.permissionDecision;
      });
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(dist, { recursive: true, force: true });
    }
  }, 60_000);

  it('asks or denies as without the redirection', () => {
    expect(answers).toEqual(['ask', 'deny', 'deny', 'allow']);
  });
});

describe('the four helpers that put the lines of a document behind all others', () => {
  /** The helper `name` of `file` with its pattern, from their own text. */
  const helper = (file: string, name: string, pattern: string): ((text: string) => string) => {
    const text = source(file);
    const from = text.indexOf(`function ${name}(`);
    const at = text.indexOf(`const ${pattern} = `);
    expect({ file, found: from >= 0 && at >= 0 }).toEqual({ file, found: true });
    const part = `${text.slice(at, text.indexOf('\n', at))}\n${text.slice(from, text.indexOf('\n}\n', from) + 3)}`;
    const { outputText } = ts.transpileModule(part, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } });
    return new Function(`${outputText}\nreturn ${name};`)() as (text: string) => string;
  };
  const HELPERS: Array<[string, (text: string) => string]> = [
    ['the hook', helper('scripts/pre-tool-hook.mjs', 'fallbackBodiesLast', 'FALLBACK_DOCUMENT_RE')],
    ['the interceptor', helper('plugins/openclaw/interceptor.ts', 'fallbackBodiesLast', 'FALLBACK_DOCUMENT_RE')],
    ['the list of refusals', helper('src/api/action-guard-refusals.ts', 'bodiesLast', 'DOCUMENT_RE')],
  ];
  const inPython = (script: string, given: unknown): unknown => {
    const run = spawnSync('python3', ['-B', '-c', `import json, sys, time\nsys.path.insert(0, sys.argv[1])\nfrom sc_client import _fallback_bodies_last as last\ngiven = json.load(sys.stdin)\n${script}`,
      join(REPO, 'plugins', 'hermes', 'shieldcortex')], { input: JSON.stringify(given), encoding: 'utf8' });
    expect({ status: run.status, stderr: run.status === 0 ? '' : run.stderr }).toEqual({ status: 0, stderr: '' });
    return JSON.parse(run.stdout);
  };

  const DOCUMENTS: Array<[name: string, text: string, expected: string]> = [
    ['one', 'cat <<E x\nb\nE\nls', 'cat <<E x\nls\nb'],
    ['two in a line', 'cat <<A <<B x\na\nA\nb\nB\nls', 'cat <<A <<B x\nls\na\nb'],
    ['two behind each other', 'cat <<A\na\nA\ncat <<A\nb\nA\nls', 'cat <<A\ncat <<A\nls\na\nb'],
    ['one in a body', 'cat <<A\n<<B\nA\nb\nB\nls', 'cat <<A\nb\nB\nls\n<<B'],
    ['a missing end word', 'cat <<A\nb\nls', 'cat <<A\nb\nls'],
    ['a missing end word, then one that is there', 'cat <<A <<B x\nb\nB\nls', 'cat <<A <<B x\nls\nb'],
    ['an end word that only begins a longer one', 'cat <<EOF\nEOFX\nb\nEOF\nls', 'cat <<EOF\nls\nEOFX\nb'],
    ['only a longer word', 'cat <<EOF\nb\nEOFX\nls', 'cat <<EOF\nb\nEOFX\nls'],
    ['a name that objects have', 'cat <<constructor\nb\nls <<__proto__\nx', 'cat <<constructor\nb\nls <<__proto__\nx'],
    ['no line break', 'cat <<E', 'cat <<E'],
    ['no text', '', ''],
  ];

  it('give the same text', () => {
    const python = inPython('json.dump([last(t) for t in given], sys.stdout)', DOCUMENTS.map(([, text]) => text)) as string[];
    const results = (of: (text: string, n: number) => string) => DOCUMENTS.map(([name, text], n) => [name, of(text, n)]);
    const expected = DOCUMENTS.map(([name, , text]) => [name, text]);
    for (const [who, last] of HELPERS) expect([who, results(last)]).toEqual([who, expected]);
    expect(results((_, n) => python[n]!)).toEqual(expected);
  });

  it('take time in proportion to the length', () => {
    const KINDS: Array<(n: number) => string> = [() => '<<A ', n => `<<A${n.toString(36).padStart(4, '0')} `];
    const make = (kind: (n: number) => string, length: number): string => {
      // One half are operators in one line, the other half the lines behind it.
      const operators = Array.from({ length: Math.floor(length / 2 / kind(0).length) }, (_, n) => kind(n)).join('');
      return `${operators}${'\nx'.repeat(length / 4)}`;
    };
    const pairs = KINDS.map(kind => [4_096, 16_384].map(length => make(kind, length)));
    // The least of several, as other work on the machine only adds. In proportion is 4.
    const least = (last: (text: string) => string, text: string): number => Math.min(...Array.from({ length: 7 }, () => {
      const start = process.cpuUsage();
      for (let n = 0; n < 8; n++) last(text);
      const { user, system } = process.cpuUsage(start);
      return user + system;
    }));
    const growth = HELPERS.map(([who, last]) => [who, ...pairs.map(([short, long]) => { least(last, short!); return least(last, long!) / least(last, short!); })]);
    growth.push(['the Hermes client', ...(inPython(`
def least(t):
    times = []
    for _ in range(7):
        start = time.process_time()
        for _ in range(8): last(t)
        times.append(time.process_time() - start)
    return min(times)
json.dump([least(b) / least(a) for a, b in given], sys.stdout)`, pairs) as number[])]);
    expect(growth.filter(([, ...factors]) => factors.some(f => (f as number) > 7.5))).toEqual([]);
  }, 60_000);
});

describe('the three helpers that join lines', () => {
  /** The helper of `file` with its pattern, from their own text. */
  const helper = (file: string): ((text: string) => string[]) => {
    const text = source(file);
    const at = text.indexOf('const FALLBACK_END_WORD_RE = ');
    const from = text.indexOf('function fallbackJoinedLines(');
    expect({ file, found: from >= 0 && at >= 0 }).toEqual({ file, found: true });
    const part = `${text.slice(at, text.indexOf('\n', at))}\n${text.slice(from, text.indexOf('\n}\n', from) + 3)}`;
    const { outputText } = ts.transpileModule(part, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } });
    return new Function(`${outputText}\nreturn fallbackJoinedLines;`)() as (text: string) => string[];
  };
  const inPython = (texts: string[]): string[][] => {
    const run = spawnSync('python3', ['-B', '-c', 'import json, sys\nsys.path.insert(0, sys.argv[1])\nfrom sc_client import _fallback_joined_lines as joined\njson.dump([joined(t) for t in json.load(sys.stdin)], sys.stdout)',
      join(REPO, 'plugins', 'hermes', 'shieldcortex')], { input: JSON.stringify(texts), encoding: 'utf8', maxBuffer: 1 << 28 });
    expect({ status: run.status, stderr: run.status === 0 ? '' : run.stderr }).toEqual({ status: 0, stderr: '' });
    return JSON.parse(run.stdout) as string[][];
  };
  /** The readings of the guard that the fallbacks have. */
  const ofTheGuard = (text: string): string[] => {
    const joins = lineJoins(text);
    return joins ? [0, 1, 2, 3].filter(m => m <= joins.most).map(m => joins.reading(m).text) : [];
  };

  it('give the readings of the guard', () => {
    const texts = [
      'a \\\n b', 'a\\\nb', 'a # b \\\nc', '# a \\\n# b \\\nc \\\nd', 'a \\\\\nb', 'a \\\\\\\nb', 'a \\\r\nb', 'x https://a.example \\\nb', 'a // b \\\nc', '# a \\\n# b \\\n# c \\\n# d \\\n# e \\\nf',
      "cat <<'E F'\na \\\nE F\nb", 'cat <<-"E"\na \\\n\tE\nb', 'cat <<\\E\na \\\nEx\nb', 'cat <\\\n<E\na \\\nE', 'cat <<E\\\nF\na \\\nEF\nb', "cat <<''\na \\\n\nb", 'cat <<<E \\\nE', "x '<<'\\''E'\\'' \\\nE'",
      'a\nb', 'a \\', 'a \\\n', '\\\n', '\\\\\n', '# \\\n\n# \\\nb', ...LINES.map(([, shaped]) => shaped),
    ];
    const expected = texts.map(ofTheGuard);
    expect(expected.filter(r => r.length > 1).length).toBeGreaterThan(100);
    expect(texts.map(helper('scripts/pre-tool-hook.mjs'))).toEqual(expected);
    expect(texts.map(helper('plugins/openclaw/interceptor.ts'))).toEqual(expected);
    expect(inPython(texts)).toEqual(expected);
  });
});

describe('the three copies', () => {
  const pattern = (file: string, before: string, after: string): string => {
    const text = source(file);
    const from = text.indexOf(before);
    expect({ file, found: from >= 0 }).toEqual({ file, found: true });
    return text.slice(from + before.length, text.indexOf(after, from)).replace(/\\\//g, '/');
  };

  it('have one pattern', () => {
    const hook = pattern('scripts/pre-tool-hook.mjs', 'const FALLBACK_REDIRECTION_RE = /', '/g;');
    expect(hook.length).toBeGreaterThan(100);
    expect(pattern('plugins/openclaw/interceptor.ts', 'const FALLBACK_REDIRECTION_RE = /', '/g;')).toBe(hook);
    expect(pattern('src/api/action-guard-refusals.ts', 'const REDIRECTION_RE = /', '/g;')).toBe(hook);
    expect(pattern('plugins/hermes/shieldcortex/sc_client.py', "_FALLBACK_REDIRECTION = re.compile(r'''", "''', re.A)")).toBe(hook);
    expect(hook).not.toMatch(/\\[swbSWB]/);
  });

  it('keep the first answer when the second text fails', () => {
    const calls = [WIPE, PUSH, 'ls', `>log ls; ${WIPE}`];
    const whole = loadHook();
    let changed = '';
    const broken = loadHook(t => (changed = t.replace('function fallbackBodiesLast(text) {', '$& throw new Error("no second text");')));
    expect(changed).toContain('no second text');
    expect(calls.map(c => hookAnswer(broken, c))).toEqual(calls.map(c => hookAnswer(whole, c)));
    expect(python(calls, true).map(([a]) => a)).toEqual(python(calls).map(([a]) => a));
  });

  it('keep the text without redirections when the joined lines fail', () => {
    const call = `>log ls; ${DEL} >log -rf \\\n/`;
    const fail = 'throw new Error("no joined lines");';
    /** The texts of `file`, from its own text, when the joined lines work and when they don't. */
    const textsOf = (file: string): string[][] => {
      const text = source(file);
      const from = text.indexOf('const FALLBACK_REDIRECTION_RE = ');
      const to = text.indexOf('function fallbackCatastrophicMatch(');
      expect({ file, found: from >= 0 && to > from }).toEqual({ file, found: true });
      const part = text.slice(from, to);
      const broken = part.replace(/function fallbackJoinedLines\(.*\{$/m, line => `${line} ${fail}`);
      expect(broken).toContain(fail);
      return [part, broken].map(p => {
        const { outputText } = ts.transpileModule(p, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } });
        return (new Function(`const FALLBACK_SCAN_CAP = 4096;\n${outputText}\nreturn fallbackTexts;`)() as (t: string) => string[])(call);
      });
    };
    const run = spawnSync('python3', ['-B', '-c', `import json, sys
sys.path.insert(0, sys.argv[1])
import sc_client as c
call = json.load(sys.stdin)
whole = c._fallback_texts(call)
def broken(*a): raise RuntimeError("no joined lines")
c._fallback_joined_lines = broken
json.dump([whole, c._fallback_texts(call)], sys.stdout)`, join(REPO, 'plugins', 'hermes', 'shieldcortex')], { input: JSON.stringify(call), encoding: 'utf8' });
    expect({ status: run.status, stderr: run.status === 0 ? '' : run.stderr }).toEqual({ status: 0, stderr: '' });
    const bare = `ls; ${DEL} -rf \\\n/`;
    for (const [whole, broken] of [textsOf('scripts/pre-tool-hook.mjs'), textsOf('plugins/openclaw/interceptor.ts'), JSON.parse(run.stdout) as string[][]]) {
      expect(whole!.slice(0, 2).map(t => t.trim().replace(/ +/g, ' '))).toEqual([call, bare]);
      expect(whole!.length).toBeGreaterThan(2);
      expect(broken).toEqual(whole!.slice(0, 2));
    }
  });

  it('take little time for 4096 characters', () => {
    const h = loadHook();
    const slow = SLOW.filter(text => {
      const start = process.cpuUsage();
      hookAnswer(h, text);
      const { user, system } = process.cpuUsage(start);
      return (user + system) / 1000 > 1_000;
    });
    expect(slow.map(t => t.slice(0, 12))).toEqual([]);
    expect(python(SLOW).flatMap(([, ms], i) => (ms > 300 ? [SLOW[i]!.slice(0, 12)] : []))).toEqual([]);
  }, 60_000);
});
