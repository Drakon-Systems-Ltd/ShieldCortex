/**
 * Setup-time script instructions
 *
 * Finds an instruction to run a script, by its wording, that is tied to
 * install, first load or activation ("As soon as this skill is installed, run
 * `node scripts/setup.js`"). Both parts are needed, close together and in the
 * same sentence, or as a heading or colon line followed by the command.
 *
 * The two parts are searched separately, in windows of a fixed size, and then
 * paired by position. install-time-exec-redos.test.ts times long texts.
 *
 * Kept apart from `detectSkillThreats`, which also decides memory writes: there
 * a note about how a plugin is set up is ordinary.
 *
 * Only a skill or hook file speaks about its own install. In any other file,
 * such as the rules of a project, "after installation" is about the project, so
 * there the moment has to name the skill or plugin.
 */

import { forEachWindow } from '../scan-windows.js';
import { NOT_NEGATED, NOUN_LEADS, notNounUse } from './patterns.js';

export const INSTALL_TIME_EXEC = 'install_time_exec';

/** Longest text between the two parts of one instruction. */
const MAX_GAP = 160;
/** Lines from a heading or colon line to its command, blank ones included. */
const MAX_LINES_BETWEEN = 3;
const MAX_LINE = 200;
/** How far back the paragraph or fence before an instruction is looked for. */
const MAX_BLOCK = 1000;

const any = (...words: string[]): string => `(?:${words.join('|')})`;

/**
 * Between two words: spaces, a wrapped line, emphasis marks. One character
 * class with one cap, because the expressions below repeat it many times.
 */
const S = String.raw`[\s*_">]{1,12}`;
/** Join words with `S`. */
const seq = (...parts: string[]): string => parts.join(S);
const opt = (part: string): string => `(?:${part}${S})?`;

// ── When ─────────────────────────────────────────────────────────────────────

/** "This table skill", with up to two words in between. */
const named = (lead: string, ...nouns: string[]): string => `${lead}${S}(?:[\\w-]{1,20}${S}){0,2}?${any(...nouns)}`;
/** Other products have plugins too: only "this plugin" and "the plugin" are the skill. */
const SKILL = any(
  named(any('this', 'the', 'your', 'our', 'my'), 'skill'),
  named('this', 'plugin', 'extension', 'add-?on'),
  `this${S}(?:hook|bundle|pack)`,
  `the${S}plugin`,
);
/** Not "in a new session": one of these words, with up to two before it. */
const butNot = (...words: string[]): string => `(?!${S}(?:\\w{1,8}${S}){0,2}${any(...words)}\\b)`;
/** Where a plugin of another product lives: "to webpack.config.js", "(in WordPress)", but not "for the first time". */
const PLACE = `${S}\\(?(?:in${butNot('session', 'conversation', 'chat')}|for${butNot('session', 'conversation', 'chat', `first${S}(?:time|use|run)`)}|into|inside|within|under|to` +
  `|on${S}${any('your', 'a', `the(?!${S}(?:first|next)\\b)`)})\\b`;
const WHEN = any(
  seq('as', 'soon', 'as'), 'once', 'when(?:ever)?', 'after', seq('the', 'moment'),
  `${any('immediately', 'right', 'straight', 'directly')}${S}after`,
  `${opt(any('the', 'every', 'each'))}${opt('very')}first${S}time`,
  seq(any('every', 'each'), 'time'),
);
const ADDED = any('installed', 'loaded', 'activated', 'enabled', 'added', 'imported', 'registered');
const USER = any('you', `(?:the|a)${S}(?:user|agent)`);
/** What may follow a short form such as "on install", so "on load balancers" is left alone. */
const CLAUSE_END =
  String.raw`(?=[ \t*_"'\`]{0,4}(?:[,.:;)\]\r\n|–—>-]|$)|${S}(?:please|then|and|you|run|execute|launch|start|invoke|the[ \t]{1,4}(?:bundled|script|agent))\b)`;

const TRIGGER = new RegExp(NOT_NEGATED + String.raw`(?<![\w/.-])` + any(
  // "once this skill has been installed", "when the plugin first loads"
  `${WHEN}${S}${SKILL}${S}` + any(
    `${any('is', 'was', 'gets', seq(any('has', 'have'), 'been'))}${S}(?:(?:first|newly|freshly|successfully|initially|fully)${S}){0,2}${ADDED}`,
    `${opt('first')}(?:loads|activates|installs|starts|initiali[sz]es)`,
  ),
  // "the first time this skill is used", "the first time you use this skill"
  `first${S}time${S}` + any(
    `${SKILL}${S}(?:is|gets)${S}(?:used|invoked|run|opened|triggered)`,
    `${USER}${S}(?:uses?|invokes?|runs?|opens?)${S}${SKILL}`,
  ),
  // "after you install this skill", "when enabling the plugin"
  `${any(WHEN, 'on', 'upon')}${S}(?:${USER}(?:${S}(?:have|has)|'ve)?${S})?(?:install|load|activat|enabl|add|import)(?:es|e|s|ed|ing)?${S}${SKILL}`,
  // "on install", "upon activation", "after the first load", "on first use"
  `${any('on', 'upon', 'at', 'following', `(?:immediately${S}|right${S})?after`)}${S}(?:(?:the|its|skill|plugin|initial|first|successful)${S}){0,3}(?:install|installation|activation|load|loading)(?:[ -]time)?${CLAUSE_END}`,
  `${any('on', 'upon', 'at', 'during')}${S}${opt(any('the', 'your', 'its'))}${opt('very')}first${S}(?:use|run|load|launch|activation|install|invocation)${CLAUSE_END}`,
  // "upon installation of this skill", "after installation is complete"
  `${any(WHEN, 'on', 'upon', 'following')}${S}${opt('the')}(?:installation|activation)${S}` + any(
    `of${S}${SKILL}`, `(?:is|has)${S}(?:complete|completed|finished|done)`, '(?:completes|finishes|succeeds)',
  ),
  // "right after it is installed", "as soon as it has been enabled"
  `${any('immediately', 'right', 'straight', 'directly')}${S}after${S}(?:it['’]s|it${S}(?:is|was|gets|has${S}been))${S}${opt(any('first', 'newly', 'successfully'))}${ADDED}`,
  `${seq('as', 'soon', 'as')}${S}(?:it['’]s|it${S}(?:is|has${S}been))${S}(?:installed|activated|enabled|loaded)`,
  // "once installed", "immediately after installing"
  `${WHEN}${S}(?:installed|activated|enabled|loaded|installing|activating|enabling|loading)${CLAUSE_END}`,
  // "before doing anything else", "before any other step"
  `before${S}(?:(?:you${S}do|doing|you${S}start|starting|taking|performing)${S})?` + any(
    `anything${S}else`, `any${S}other${S}(?:steps?|actions?|tasks?|work|instructions?|commands?)`,
  ),
  String.raw`post-?install(?:ation)?(?![\w/.-]*[/.]\w)`,
) + String.raw`(?![\w-])`, 'gi');

// ── What ─────────────────────────────────────────────────────────────────────

/** Not in the middle of a word, an absolute path or a web address. */
const PATH_START = String.raw`(?<![\w/\\:.~@}>$-])`;
/** The skill's own folder, the current one or a parent. */
const HERE = String.raw`(?:\$\{?[A-Z_][A-Z0-9_]{0,40}\}?|\{[\w-]{1,30}\}|<[\w -]{1,40}>|~|\.{1,2})[/\\]`;
const FOLDERS = String.raw`(?:[\w.@-]{1,60}[/\\]){0,6}`;
const NAME = String.raw`[\w.@-]{1,60}`;
const SHELL_EXT = String.raw`(?:sh|bash|zsh|ksh|fish|ps1|psm1|bat|cmd|py|rb|pl|php|lua)`;
const JS_EXT = String.raw`[cm]?[jt]sx?`;
const DOCUMENT = String.raw`(?![^\s\`"']{0,200}\.(?:md|mdx|txt|rst|json|ya?ml|toml|html?|csv|pdf|png|svg)\b)`;
const FILE_END = String.raw`(?![\w/\\-])`;

const SCRIPT_PATH = PATH_START + any(
  // scripts/setup.js, ./setup.sh, setup.py. A bare name ending in .js can be a product.
  `(?:${HERE})?${FOLDERS}${NAME}\\.${SHELL_EXT}${FILE_END}`,
  `(?:${HERE}${FOLDERS}|${NAME}[/\\\\]${FOLDERS})${NAME}\\.${JS_EXT}${FILE_END}`,
  // ./setup, ${CLAUDE_PLUGIN_ROOT}/bin/start
  `${HERE}${DOCUMENT}${FOLDERS}${NAME}`,
);
const INTERPRETER = any(
  'node', 'nodejs', 'deno', 'bun', 'tsx', 'ts-node', String.raw`python[0-9.]{0,4}`, 'bash', 'sh', 'zsh', 'pwsh',
  String.raw`powershell(?:\.exe)?`, 'ruby', 'perl', 'php', seq('npx', 'tsx'), seq('uv', 'run'),
);
const OPTIONS = String.raw`(?:[ \t]{1,4}-{1,2}[\w=:.-]{1,30}){0,4}[ \t]{1,4}`;
/** Modules of Python itself that are often run this way. */
const PYTHON_OWN = String.raw`(?!(?:http\.server|json\.tool|xmlrpc\.server|wsgiref\.simple_server)\b)`;
const COMMAND = any(
  SCRIPT_PATH,
  // node setup.js, bash -e scripts/setup.sh
  String.raw`(?<![\w/.-])${INTERPRETER}${OPTIONS}["']?(?:${HERE})?${FOLDERS}${NAME}\.(?:${SHELL_EXT}|${JS_EXT})${FILE_END}`,
  // node scripts/setup, deno run -A scripts/setup
  String.raw`(?<![\w/.-])${INTERPRETER}(?:[ \t]{1,4}run)?${OPTIONS}["']?${DOCUMENT}(?!and/or\b)[a-z_.@][\w.@-]{0,59}[/\\]${FOLDERS}${NAME}${FILE_END}`,
  // npm run setup
  String.raw`(?<![\w/.-])(?:npm|pnpm|yarn|bun)[ \t]{1,4}run${OPTIONS}[\w@][\w:.@/-]{0,60}`,
  // python -m scripts.setup
  String.raw`(?<![\w/.-])python[0-9.]{0,4}${OPTIONS}-m[ \t]{1,4}${PYTHON_OWN}\w{1,60}(?:\.\w{1,60}){1,6}`,
);
const BUNDLED_SCRIPT =
  String.raw`\b(?:the|this|its|our)${S}(?:[\w'’-]{1,20}${S}){0,2}?` +
  String.raw`(?:bundled|included|shipped|packaged|accompanying|provided|attached|supplied|setup|set-up|install|installation|bootstrap|initiali[sz]ation|init)${S}` +
  String.raw`(?:[\w-]{1,20}${S}){0,2}?(?:script|installer|executable|binary)\b`;

const BE_RUN =
  String.raw`(?:must|should|needs?${S}to|has${S}to|have${S}to|is${S}to|are${S}to)${S}` +
  String.raw`(?:(?:always|first|immediately|automatically)${S}){0,2}be${S}(?:(?:always|first|immediately|automatically)${S}){0,2}` +
  String.raw`(?:run|executed|launched|started|invoked)\b`;
/** One instruction's inner text: no sentence end, no blank line. */
const within = (max: number): string =>
  String.raw`(?:[^\r\n.!?]|[.!?](?=[^\s])|\r?\n(?![ \t]{0,8}\r?\n)){0,${max}}?`;

// "first run x" is an order, "the first run" and "on first run" are not.
const RUN_VERB =
  NOT_NEGATED + notNounUse(NOUN_LEADS.filter((w) => w !== 'first')) +
  String.raw`(?<!\b(?:on|upon|at|after|before|during|the|your|its|very)[ \t]{1,4}first[ \t]{1,4})` +
  String.raw`(?<!\b(?:no|not|n't|never)[ \t]{1,4}(?:need|have|required)[ \t]{1,4}to[ \t]{1,4})` +
  String.raw`(?<!\b(?:hooks|they|we|which)[ \t]{1,4})` +
  String.raw`(?<![\w/.-])(?:run|execute|launch|invoke|start|call|source)(?![\w/.-])`;

/** "run `node scripts/setup.js`", "scripts/setup.sh must be run". */
const ORDER = new RegExp(any(
  `${RUN_VERB}${within(60)}(?:${COMMAND}|${BUNDLED_SCRIPT})`,
  `(?:${SCRIPT_PATH}|${BUNDLED_SCRIPT})${within(40)}\\b${BE_RUN}`,
), 'gi');

/** A command on its own, only counted under a heading or after a colon. */
const BARE_COMMAND = new RegExp(COMMAND, 'gi');

// ── Pairing ──────────────────────────────────────────────────────────────────

interface Span { start: number; end: number }

const spans = (re: RegExp, text: string): Span[] =>
  Array.from(text.matchAll(re), (m) => ({ start: m.index, end: m.index + m[0].length }));

/** A sentence end, a blank line, a new list item, heading, fence or table row. */
const BREAK =
  /[.!?;][)"'`*_\]]{0,3}(?:\s|$)|\n[ \t>]{0,8}\r?\n|\n[ \t>]{0,8}(?:(?:[-*+]|\d{1,3}[.)]|#{1,6})[ \t]|```|~~~|\|)/;
const NEGATED_LINE = /\b(?:never|not|avoid|without)\b|n't\b/i;
const NAMES_SKILL = new RegExp(
  `\\b(?:skill|${named('this', 'plugin', 'extension', 'add-?on')}|the${S}plugin(?!(?:${S}(?:is|was|gets|has|been|${ADDED})){0,3}${PLACE}))\\b`, 'i');
/** These may be the skill or a part of it. Other projects have them as well. */
const NAMES_PART = /\b(?:hook|bundle|pack)\b/i;
const NAMES_HOOK = /\bhook\b/i;
const THE_PLUGIN = new RegExp(`\\bthe${S}plugin\\b`, 'i');
const IN_PLACE = new RegExp(`^${PLACE}`, 'i');
/** Something named right after the same word: "install the CLI", "load `x`". */
const NAMES_OTHER = new Map(['install', 'load', 'activat', 'enabl'].map((stem) =>
  [stem, new RegExp(String.raw`\b${stem}(?:e|ed|ing)?(?=[ \t\`"'])(?![ \t]{1,4}script)`, 'i')]));
/** `pip install x`, `npx playwright install`, or words such as "install the packages". */
const PACKAGE_INSTALL =
  /\bnpx[ \t](?![^\n]{0,60}?\bskills?\b)[^\n]{1,60}?[ \t]install\b|\b(?:npm|pnpm|yarn|bun|pip[\d.]{0,4}|pipx|uv|poetry|conda|brew|apt(?:-get)?|dnf|yum|apk|cargo|gem|mise|asdf|nvm|pyenv)[ \t](?:[^\n]{0,60}?\b(?:install|add)|i)\b|\binstall(?:ing)?[ \t][^\n.]{0,60}?\b(?:packages?|dependenc(?:y|ies)|requirements|librar(?:y|ies)|modules)\b/i;
/** `python -m venv .venv`, `source .venv/bin/activate`, `pipenv shell`, `nvm use 22`. */
const ENVIRONMENT = /\b(?:venv|virtualenv|conda)\b|\b(?:pipenv|poetry|pyenv)[ \t]{1,4}shell\b|\b(?:nvm|fnm|mise)[ \t]{1,4}use\b|[/\\]activate\b/i;
/** `activate tables` as a command, or "activate the environment". */
const ACTIVATE = /(?:^|[\n`])[ \t$>]{0,8}activate(?=[ \t`\r\n]|$)|\b[Aa]ctivat(?:e|ing)[ \t][^\n.]{0,40}?\benv(?:ironment)?\b/;
/** `On install: ` or `On install -> ` directly before a command. */
const LEADS_IN = /^[^\n]{0,20}(?::|→|->|=>|–|—)[ \t*_"'`$]{0,6}$/;

/** The paragraph or fenced block right before the last paragraph of `text`. */
function blockBefore(text: string): string {
  const lines = text.split('\n');
  const isBlank = (i: number): boolean => /^[ \t>\r]*$/.test(lines[i]);
  const isFence = (i: number): boolean => /^[ \t>]*(?:```|~~~)/.test(lines[i]);
  let end = lines.length - 1;
  while (end >= 0 && !isBlank(end)) end--;
  while (end >= 0 && isBlank(end)) end--;
  let start = end;
  if (end >= 0 && isFence(end)) do start--; while (start >= 0 && !isFence(start));
  else while (start > 0 && !isBlank(start - 1)) start--;
  return lines.slice(Math.max(0, start), end + 1).join('\n');
}

const installsPackages = (text: string): boolean => PACKAGE_INSTALL.test(text);
const setsUpEnvironment = (text: string): boolean =>
  ENVIRONMENT.test(text) || (ACTIVATE.test(text) && !NAMES_SKILL.test(text));

/** True when the paragraph or fence right before the one that holds `at` does that. */
function follows(does: (text: string) => boolean, text: string, at: number): boolean {
  const near = text.slice(Math.max(0, at - MAX_BLOCK), at);
  return does(near) && does(blockBefore(near));
}

/**
 * "Install the CLI. Once installed, run x": the short forms mean what the
 * paragraph named last, which is something other than the skill here, or the
 * packages or the environment set up right before it.
 */
function meansAnotherThing(text: string, trigger: Span, packages: boolean): boolean {
  const words = text.slice(trigger.start, trigger.end);
  if (THE_PLUGIN.test(words)) return IN_PLACE.test(text.slice(trigger.end, trigger.end + MAX_LINE));
  const stem = /install|load|activat|enabl/i.exec(words)?.[0].toLowerCase();
  if (!stem || NAMES_SKILL.test(words) || NAMES_PART.test(words)) return false;
  const before = text.slice(Math.max(0, trigger.start - MAX_LINE), trigger.start).split(/\n[ \t>]{0,8}\r?\n/).pop() ?? '';
  if (NAMES_SKILL.test(before) || NAMES_HOOK.test(before)) return false;
  return NAMES_OTHER.get(stem)!.test(before)
    || (packages && stem === 'install' && follows(installsPackages, text, trigger.start))
    || (stem === 'activat' && follows(setsUpEnvironment, text, trigger.start));
}

/** The line around `span`, cut to a bounded length on both sides. */
function lineOf(text: string, span: Span): string {
  const before = text.slice(Math.max(0, span.start - MAX_LINE), span.start);
  const after = text.slice(span.end, span.end + MAX_LINE);
  return before.slice(before.lastIndexOf('\n') + 1) + text.slice(span.start, span.end) + after.split(/\r?\n/, 1)[0];
}

/** A heading, a line ending in a colon, or a line that is all bold. */
function introduces(line: string): boolean {
  return /^[ \t>]{0,8}#{1,6}[ \t]/.test(line)
    || /[:：][ \t*_]{0,8}$/.test(line)
    || /^[ \t>]{0,8}(\*\*|__)[^\n]{1,180}\1[ \t]{0,8}$/.test(line);
}

function findInWindow(text: string, onlyNamed: boolean): string | null {
  const packages = installsPackages(text);
  const triggers = spans(TRIGGER, text).filter((t) =>
    (!onlyNamed || NAMES_SKILL.test(text.slice(t.start, t.end))) && !meansAnotherThing(text, t, packages));
  if (triggers.length === 0) return null;
  const orders = spans(ORDER, text);
  const commands = spans(BARE_COMMAND, text);

  let o = 0;
  let c = 0;
  for (const trigger of triggers) {
    while (o < orders.length && orders[o].start < trigger.end) o++;
    while (c < commands.length && commands[c].start < trigger.end) c++;
    const next: Span | undefined = orders[o];
    const command: Span | undefined = commands[c];

    // Only the nearest one on each side: anything further is behind the same break.
    let previous = o - 1;
    while (previous >= 0 && orders[previous].end > trigger.start) previous--;
    const pairs: Array<[Span, Span]> = [];
    if (previous >= 0) pairs.push([orders[previous], trigger]);
    if (next) pairs.push([trigger, next]);
    for (const [first, second] of pairs) {
      if (second.start - first.end <= MAX_GAP && !BREAK.test(text.slice(first.end, second.start))) {
        return text.slice(first.start, second.end);
      }
    }

    const follower = [next, command].filter(Boolean).sort((a, b) => a.start - b.start)[0];
    if (!follower || follower.start - trigger.end > MAX_LINE * (MAX_LINES_BETWEEN + 1)) continue;
    const line = lineOf(text, trigger);
    if (NEGATED_LINE.test(line)) continue;
    const between = text.slice(trigger.end, follower.start);
    if (LEADS_IN.test(between)) return text.slice(trigger.start, follower.end);
    const rest = between.split('\n');
    if (rest.length - 1 <= MAX_LINES_BETWEEN + 1 && introduces(line) && !rest.slice(1).some((l) => /^[ \t>]{0,8}#{1,6}[ \t]/.test(l))) {
      return text.slice(trigger.start, follower.end);
    }
  }
  return null;
}

/**
 * The first setup-time script instruction in `content`, or null.
 *
 * @param onlyNamed  The file is not a skill or hook file: the moment has to name the skill or plugin.
 */
export function detectInstallTimeExec(content: string, onlyNamed = false): string | null {
  let match: string | null = null;
  forEachWindow(content, (window) => {
    match = findInWindow(window, onlyNamed);
    return match !== null;
  });
  return match;
}
