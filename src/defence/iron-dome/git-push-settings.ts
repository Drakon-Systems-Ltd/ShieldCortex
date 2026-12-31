/**
 * A remote's push settings, read like the words of a push.
 *
 * `remote.<name>.push` and `remote.<name>.mirror` have the same effect on a
 * push as a refspec or `--mirror` typed in it, so they get the same signals:
 * a value with a leading `+`, a mirror, and a value that cannot be read are a
 * force push; an empty source is a branch delete. This file reads them where
 * a git call sets them: in front of a push (`-c`, `--config-env`), in
 * `git config`, in `git remote add --mirror` and in `git clone -c`.
 *
 * The options of the push itself are read here too, in full, abbreviated, and
 * in a group of short options.
 *
 * It works on words that are already unquoted.
 */

export type GitPushSignal = 'git-force-push' | 'git-delete-branch';

/** What a push setting lets later pushes do to remote branches, in the words of the approval card. */
export type GitPushEffect = 'overwrite' | 'delete' | 'overwrite or delete';

export interface GitPushSetting {
  signal: GitPushSignal;
  /** The remote the setting is for, as written; '' for an option of the push. Text from the call. */
  remote: string;
  /** True when the call writes the setting, false when it holds for this one push. */
  written: boolean;
  /** For a setting only. */
  effect?: GitPushEffect;
}

/** `word` as a pattern, with room for the quotes and backslashes that may stand in it. */
const spelled = (word: string): string => [...word].map((c) => (c === '.' ? String.raw`\.` : c)).join(String.raw`['"\\]{0,3}`);
const REST = String.raw`[^|;&\n]*`;
/** The start of a statement that names git and a remote. Each question is asked from that start only. */
const STATEMENT = String.raw`(?<![^|;&\n])(?=${REST}\bgit\b)(?=${REST}${spelled('remote')})`;
const PUSH_KEY = String.raw`${REST}?${spelled('.push')}\b`;

/**
 * What the two git rows propose on besides a push: a statement that may hold
 * a push setting. Loose on purpose, `raisedByPushSettings` decides.
 */
export const PUSH_SETTING_PROPOSAL: Readonly<Record<GitPushSignal, string>> = {
  'git-force-push': String.raw`${STATEMENT}(?:${REST}?(?:${spelled('.mirror')}\b|${spelled('--mi')})|(?=${REST}(?:[+$${'`'}]|--config-env))${PUSH_KEY})`,
  'git-delete-branch': String.raw`${STATEMENT}(?=${REST}:)${PUSH_KEY}`,
};

/** git's options in front of the subcommand whose value is the next word. */
const GLOBAL_VALUE_OPTIONS: ReadonlySet<string> = new Set(['-C', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix', '--attr-source']);

/** The long options of `git config`: those that write no push setting, those with a value, the others. */
const CONFIG_READS = ['get', 'get-all', 'get-regexp', 'get-urlmatch', 'get-color', 'get-colorbool', 'list', 'unset', 'unset-all',
  'rename-section', 'remove-section', 'edit'];
const CONFIG_VALUES = ['file', 'type', 'blob', 'default', 'comment', 'value'];
const CONFIG_OTHERS = ['global', 'system', 'local', 'worktree', 'add', 'append', 'all', 'replace-all', 'null', 'name-only', 'includes',
  'show-origin', 'show-names', 'show-scope', 'fixed-value', 'bool', 'int', 'bool-or-int', 'bool-or-str', 'path', 'expiry-date'];
const CONFIG_OPTIONS = [...CONFIG_READS, ...CONFIG_VALUES, ...CONFIG_OTHERS];

/** Is `name` one of `group`, in full or as an abbreviation that fits no other option? */
function isOptionOf(group: readonly string[], name: string): boolean {
  if (CONFIG_OPTIONS.includes(name)) return group.includes(name);
  const fits = CONFIG_OPTIONS.filter((o) => o.startsWith(name));
  return fits.length > 0 && fits.every((o) => group.includes(o));
}

const FALSE_VALUES: ReadonlySet<string> = new Set(['', 'false', 'no', 'off', '0']);
/** Text only the shell can know. */
const EXPANSION = /[$`]/;
/** A redirection, and one whose target is the next word. */
const REDIRECTION = /^\d*[<>]/;
const REDIRECTION_ALONE = /^\d*[<>][<>|-]*$/;

/** `remote.<name>.push` or `remote.<name>.mirror`; the name is all between the first and the last dot. */
function pushKey(key: string | undefined): { remote: string; mirror: boolean } | null {
  if (key === undefined) return null;
  const first = key.indexOf('.');
  const last = key.lastIndexOf('.');
  if (last <= first + 1 || key.slice(0, first).toLowerCase() !== 'remote') return null;
  const word = key.slice(last + 1).toLowerCase();
  return word === 'push' || word === 'mirror' ? { remote: key.slice(first + 1, last), mirror: word === 'mirror' } : null;
}

/** What the value of a push setting raises. `true` stands for one that cannot be read. */
function valueSignals(mirror: boolean, value: string | true): GitPushSignal[] {
  if (value === true) return ['git-force-push'];
  if (mirror) return FALSE_VALUES.has(value.toLowerCase()) ? [] : ['git-force-push'];
  const out: GitPushSignal[] = [];
  if (EXPANSION.test(value) || (value.startsWith('+') && value.length > 1)) out.push('git-force-push');
  if (value.startsWith(':') && value.length > 1) out.push('git-delete-branch');
  return out;
}

/** What a setting that raises a signal does. A mirror, a value that cannot be read and `+:x` can do both. */
function valueEffect(mirror: boolean, value: string | true): GitPushEffect {
  if (mirror || value === true || EXPANSION.test(value) || (value.startsWith('+:') && value.length > 2)) return 'overwrite or delete';
  return value.startsWith('+') ? 'overwrite' : 'delete';
}

/** The effect of several settings together, or undefined when there is none. */
export function jointEffect(effects: Iterable<GitPushEffect | undefined>): GitPushEffect | undefined {
  const all = new Set(effects);
  return all.size > 1 ? 'overwrite or delete' : [...all][0];
}

function setting(key: string | undefined, value: string | true, written: boolean): GitPushSetting[] {
  const k = pushKey(key);
  return k ? valueSignals(k.mirror, value).map((signal) => ({ signal, remote: k.remote, written, effect: valueEffect(k.mirror, value) })) : [];
}

/** `<key>=<value>` as `-c` takes it: a key alone is a true mirror, and no push value. */
function assigned(text: string | undefined, written: boolean): GitPushSetting[] {
  if (text === undefined) return [];
  const at = text.indexOf('=');
  if (at >= 0) return setting(text.slice(0, at), bareWord(text.slice(at + 1)), written);
  return setting(text, pushKey(text)?.mirror ? 'true' : '', written);
}

/** A word without a redirection behind it and without the `)` of a subshell around the call. */
function bareWord(word: string): string {
  const cut = word.search(/[<>]/);
  let end = cut < 0 ? word.length : cut;
  if (!word.includes('(')) while (end > 0 && word[end - 1] === ')') end--;
  return word.slice(0, end);
}

/** An option of `git config`: does it make the call a read, or undo that, and is its value the next word? */
function configOption(w: string): { reads?: boolean; takesNext?: boolean } {
  if (w.startsWith('--')) {
    const at = w.indexOf('=');
    const name = w.slice(2, at < 0 ? undefined : at);
    if (name.startsWith('no-')) return isOptionOf(CONFIG_READS, name.slice(3)) ? { reads: false } : {};
    return isOptionOf(CONFIG_READS, name) ? { reads: true } : { takesNext: at < 0 && isOptionOf(CONFIG_VALUES, name) };
  }
  const value = w.search(/[ft]/);
  const flags = value < 0 ? w : w.slice(0, value);
  return { ...(/[le]/.test(flags) ? { reads: true } : {}), takesNext: value === w.length - 1 };
}

/** The value behind the key of `git config`, or '' when there is none. */
function configValue(words: readonly string[], from: number, isSet: boolean): string {
  for (let i = from; i < words.length; i++) {
    const w = words[i]!;
    if (REDIRECTION.test(w)) {
      if (REDIRECTION_ALONE.test(w)) i++;
      continue;
    }
    if (isSet && w.startsWith('-')) {
      if (configOption(w).takesNext) i++;
      continue;
    }
    return w.startsWith('#') ? '' : bareWord(w);
  }
  return '';
}

/** `git config [options] <key> <value>` and `git config set [options] <key> <value>`. */
function configSettings(words: readonly string[]): GitPushSetting[] {
  let reads = false;
  let isSet = false;
  let i = 0;
  for (; i < words.length; i++) {
    const w = words[i]!;
    if (w === '--') { i++; break; }
    if (w.length > 1 && w.startsWith('-')) {
      const o = configOption(w);
      reads = o.reads ?? reads;
      if (o.takesNext) i++;
      continue;
    }
    if (isSet || w !== 'set') break;
    isSet = true;
  }
  return reads || !pushKey(words[i]) ? [] : setting(words[i], configValue(words, i + 1, isSet), true);
}

/** The options of one subcommand: which take the next word as their value, and the names of the others. */
interface OptionTable {
  /** Short options with a value. */
  letters: string;
  /** Long options with a value. */
  values: readonly string[];
  others: readonly string[];
  /** A long option behind which `--` does not end the options here. That is stricter than git. */
  keepsReading?: string;
}

const CLONE_TABLE: OptionTable = {
  letters: 'cbouj',
  values: ['config', 'branch', 'origin', 'upload-pack', 'jobs', 'template', 'reference', 'reference-if-able', 'depth', 'shallow-since',
    'shallow-exclude', 'separate-git-dir', 'server-option', 'filter', 'bundle-uri', 'ref-format', 'revision'],
  others: ['bare', 'mirror', 'local', 'hardlinks', 'no-hardlinks', 'shared', 'recursive', 'recurse-submodules', 'dissociate', 'checkout',
    'no-checkout', 'single-branch', 'tags', 'no-tags', 'shallow-submodules', 'remote-submodules', 'also-filter-submodules', 'sparse',
    'reject-shallow', 'progress', 'verbose', 'quiet', 'ipv4', 'ipv6'],
};
const REMOTE_ADD_TABLE: OptionTable = { letters: 'tm', values: ['track', 'master'], others: ['mirror', 'fetch', 'tags', 'no-tags'] };
const PUSH_TABLE: OptionTable = {
  letters: 'o',
  values: ['repo', 'exec', 'receive-pack', 'push-option'],
  others: ['all', 'branches', 'mirror', 'delete', 'tags', 'follow-tags', 'dry-run', 'porcelain', 'force', 'force-with-lease', 'force-if-includes',
    'recurse-submodules', 'thin', 'set-upstream', 'progress', 'prune', 'verify', 'no-verify', 'signed', 'atomic', 'ipv4', 'ipv6', 'verbose', 'quiet'],
  keepsReading: 'recurse-submodules',
};

/** The name of a long option: in full for an abbreviation that fits one option of the subcommand, else as typed. */
function fullName(table: OptionTable, name: string): string {
  const fits = [...table.values, ...table.others].filter((o) => o.startsWith(name));
  return fits.length === 1 ? fits[0]! : name;
}

/** A long option's name and its value behind `=`. */
function optionParts(word: string): [name: string, value: string | undefined] {
  const w = bareWord(word);
  const at = w.indexOf('=');
  return at < 0 ? [w.slice(2), undefined] : [w.slice(2, at), w.slice(at + 1)];
}

interface ReadOption {
  /** `-c`, `--config`: a long option in full where its name is known. */
  name: string;
  /** As written, glued to the option or in the next word. */
  value?: string;
  /** The place of the word the option stands in. */
  at: number;
}

/**
 * The words behind a subcommand as options and operands. An option that takes
 * a value takes the next word, whatever that looks like; an option that is
 * not in the table, or an abbreviation that fits several, takes none.
 */
function readOptions(words: readonly string[], table: OptionTable): { options: ReadOption[]; operands: string[] } {
  const options: ReadOption[] = [];
  const operands: string[] = [];
  let kept = -2;   // the place of a `keepsReading` option
  for (let i = 0; i < words.length; i++) {
    const word = words[i]!;
    const at = i;
    if (word === '--') {
      if (kept === i - 1) continue;
      return { options, operands: operands.concat(words.slice(i + 1)) };
    }
    if (word.length < 2 || !word.startsWith('-')) {
      operands.push(word);
    } else if (word.startsWith('--')) {
      const [typed, given] = optionParts(word);
      const name = fullName(table, typed);
      const value = given !== undefined ? word.slice(word.indexOf('=') + 1) : table.values.includes(name) ? words[++i] : undefined;
      options.push({ name: `--${name}`, value, at });
      if (name === table.keepsReading && given === undefined) kept = at;
    } else {
      for (let k = 1; k < word.length && word[k] !== '<' && word[k] !== '>'; k++) {
        const takesValue = table.letters.includes(word[k]!);
        options.push({ name: `-${word[k]}`, value: !takesValue ? undefined : k < word.length - 1 ? word.slice(k + 1) : words[++i], at });
        if (takesValue) break;
      }
    }
  }
  return { options, operands };
}

/** The words with every abbreviated long option in full. */
function spelledOut(words: readonly string[], table: OptionTable): string[] {
  const out = [...words];
  for (const { name, at } of readOptions(words, table).options) {
    if (name.startsWith('--')) out[at] = `${name}${words[at]!.slice(2 + optionParts(words[at]!)[0].length)}`;
  }
  return out;
}

/** `git remote add --mirror[=push] <name> <url>`. */
function remoteSettings(words: readonly string[]): GitPushSetting[] {
  let i = 0;
  while (words[i]?.startsWith('-')) i++;
  if (words[i] !== 'add') return [];
  const { options, operands } = readOptions(words.slice(i + 1), REMOTE_ADD_TABLE);
  const mirror = options.some(({ name, value }) => name === '--mirror' && (value === undefined || bareWord(value) !== 'fetch'));
  return mirror ? [{ signal: 'git-force-push', remote: operands[0] ?? '', written: true, effect: 'overwrite or delete' }] : [];
}

/** `git clone -c <key>=<value>` and `--config`: settings of the new repository. */
function cloneSettings(words: readonly string[]): GitPushSetting[] {
  return readOptions(words, CLONE_TABLE).options.flatMap(({ name, value }) => (name === '-c' || name === '--config' ? assigned(value, true) : []));
}

/** Are the settings that `git clone` is given all push settings? */
export function clonesWithPushSettingsOnly(words: readonly string[]): boolean {
  return readOptions(words, CLONE_TABLE).options.every(({ name, value }) => (name !== '-c' && name !== '--config') || pushKey(value?.split('=', 1)[0]) !== null);
}

/** The options of `git push` with a signal. */
const PUSH_OPTIONS: ReadonlyMap<string, GitPushSignal> = new Map([
  ['--mirror', 'git-force-push'],
  ['--force-with-lease', 'git-force-push'],
  ['--force-if-includes', 'git-force-push'],
  ['--prune', 'git-delete-branch'],
  ['--delete', 'git-delete-branch'],
  ['-d', 'git-delete-branch'],
]);

/**
 * The signals that the options behind `git push` raise, and where the push goes:
 * the first plain word, else the value of `--repo`. Behind `--` a word is no option.
 * `words` are the options in full and the plain words, without the options' values.
 * A mode behind `--recurse-submodules` is not where the push goes.
 */
export function readPush(words: readonly string[]): { signals: GitPushSignal[]; words: string[]; remote: string | undefined; refs: string[] } {
  const { options, operands } = readOptions(words, PUSH_TABLE);
  const modes = new Set(options.flatMap(({ name, value, at }) => (name === '--recurse-submodules' && value === undefined && /^(?:check|on-demand|only|no)$/.test(words[at + 1] ?? '') ? at + 1 : [])));
  const places = modes.size === 0 ? operands : readOptions(words.filter((_, i) => !modes.has(i)), PUSH_TABLE).operands;
  return {
    words: options.map(({ name }) => name).concat(operands),
    signals: options.flatMap(({ name }) => PUSH_OPTIONS.get(name) ?? []),
    remote: places[0] ?? options.filter(({ name }) => name === '--repo').pop()?.value,
    refs: places.slice(1),
  };
}

function pruning(words: readonly string[]): { overwrites: boolean; ifIncludes: boolean } | null {
  const { options, operands } = readOptions(words, PUSH_TABLE);
  const names = options.map(({ name }) => name);
  if (!names.includes('--prune') || names.includes('-d') || names.includes('--delete') || operands.some((w) => /^:./.test(w))) return null;
  const ifIncludes = names.includes('--force-if-includes');
  const forces = (n: string) => n === '-f' || n === '--force' || (n !== '--force-if-includes' && PUSH_OPTIONS.get(n) === 'git-force-push');
  return { overwrites: names.some(forces) || operands.some((w) => /^\+./.test(w)), ifIncludes };
}

/** Does the push overwrite and prune, and delete no branch by name? */
export const overwritesAndPrunes = (words: readonly string[]): boolean => pruning(words)?.overwrites === true;
export function prunesWithoutLease(words: readonly string[]): boolean {
  const p = pruning(words);
  return p !== null && p.ifIncludes && !p.overwrites;
}

/** The words behind `git push` and `git clone` with every abbreviated long option in full. */
export const fullPushOptions = (words: readonly string[]): string[] => spelledOut(words, PUSH_TABLE);
export const fullCloneOptions = (words: readonly string[]): string[] => spelledOut(words, CLONE_TABLE);

/** The words with every `$(...)` and `` `...` `` in one word again. */
function joinSubstitutions(words: readonly string[]): string[] {
  const out: string[] = [];
  let waiting: string[] = [];
  let depth = 0;
  let ticks = false;
  for (const w of words) {
    for (let i = 0; i < w.length; i++) {
      const c = w[i];
      if (c === '`') ticks = !ticks;
      else if (c === '(' && (depth > 0 || w[i - 1] === '$')) depth++;
      else if (c === ')' && depth > 0) depth--;
    }
    waiting.push(w);
    if (depth > 0 || ticks) continue;
    out.push(waiting.length === 1 ? w : waiting.join(' '));
    waiting = [];
  }
  if (waiting.length > 0) out.push(waiting.join(' '));
  return out;
}

function readSettings(words: readonly string[]): GitPushSetting[] {
  const once: GitPushSetting[] = [];
  let i = 0;
  for (; i < words.length && words[i]!.startsWith('-'); i++) {
    const w = words[i]!;
    if (w === '-c') once.push(...assigned(words[++i], false));
    else if (w === '--config-env' || w.startsWith('--config-env=')) {
      const text = w === '--config-env' ? words[++i] ?? '' : w.slice('--config-env='.length);
      once.push(...setting(text.slice(0, Math.max(0, text.lastIndexOf('='))), true, false));
    } else if (GLOBAL_VALUE_OPTIONS.has(w)) i++;
  }
  const rest = words.slice(i + 1);
  switch (words[i]?.toLowerCase()) {
    case 'push': return [...once, ...readPush(rest).signals.map((signal) => ({ signal, remote: '', written: false }))];
    case 'config': return configSettings(rest);
    case 'remote': return remoteSettings(rest);
    case 'clone': return cloneSettings(rest);
    default: return [];
  }
}

/**
 * The push settings and push options of a git call that overwrite or delete remote branches.
 * `words` are all words behind `git`. A substitution with spaces in it is
 * several words to the tokeniser, so such a call is read both ways.
 */
export function gitPushSettings(words: readonly string[]): GitPushSetting[] {
  const found = readSettings(words);
  return words.some((w) => w.includes('$(') || w.includes('`')) ? [...found, ...readSettings(joinSubstitutions(words))] : found;
}

/** Does the call have a push setting or a push option that raises `signal`? */
export function raisedByPushSettings(words: readonly string[], signal: GitPushSignal): boolean {
  return gitPushSettings(words).some((s) => s.signal === signal);
}
