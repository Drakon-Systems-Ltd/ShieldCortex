/**
 * How the words of a command line divide into options, their values and
 * operands. Shared by the approval card, which describes a command, and by
 * `host-sends.ts`, which decides whether one sends data to a host.
 */

export const isFlag = (a: string): boolean => a.startsWith('-') && a !== '-';
export const sw = (s: string): readonly string[] => s.split(/\s+/).filter(Boolean);

/**
 * What a program's options are, so its operands can be told from option
 * values (#648 r2 S7) and an option it does not know can be noticed
 * (#648 r3 R1). `value`: short letters that take a value (attached or the next
 * word). `valueLong`/`boolLong`: long options.
 */
export interface OptionTable {
  value?: string;
  valueLong?: readonly string[];
  boolLong?: readonly string[];
  /** Long options that take TWO values (`jq --arg name value`). */
  pairLong?: readonly string[];
  /** Single-dash words that take a value (`xxd -cols 8`). */
  valueWords?: readonly string[];
}

/** Switches every GNU-style tool shares. */
export const COMMON_SWITCHES: ReadonlySet<string> = new Set(sw('help version verbose quiet silent force recursive dry-run interactive no-clobber debug null zero zero-terminated'));

export const NC_OPTIONS: OptionTable = {
  value: 'IiMmOPpqsTVWwXxdo',
  valueLong: sw('proxy proxy-type proxy-auth source-port source wait idle-timeout max-conns'),
  boolLong: sw('listen keep-open udp nodns ssl crlf recv-only send-only no-shutdown'),
};
export const SCP_OPTIONS: OptionTable = { value: 'cFiloPSJD' };
export const RSYNC_OPTIONS: OptionTable = {
  value: 'efBTM',
  valueLong: sw(`rsh rsync-path remote-option exclude include exclude-from include-from files-from chmod info bwlimit timeout port backup-dir
      suffix filter temp-dir block-size compare-dest copy-dest link-dest`),
  boolLong: sw(`archive compress delete progress partial recursive human-readable checksum update times perms links hard-links stats
      itemize-changes remove-source-files delete-after delete-before delete-during delete-excluded inplace append sparse one-file-system
      numeric-ids owner group devices specials no-perms ignore-existing size-only backup mkpath copy-links safe-links relative no-motd`),
};

export const CAT_OPTIONS: OptionTable = { boolLong: sw('number number-nonblank show-all show-ends show-tabs show-nonprinting squeeze-blank') };
export const BASE64_OPTIONS: OptionTable = { value: 'wb', valueLong: sw('wrap break'), boolLong: sw('decode ignore-garbage') };
export const GZIP_OPTIONS: OptionTable = {
  value: 'Sb',
  valueLong: sw('suffix bits'),
  boolLong: sw('ascii stdout to-stdout decompress uncompress force keep no-name name quiet silent recursive rsyncable synchronous verbose fast best'),
};

/** Whether `word` is a group of short options (a dash, then letters only) with
 *  `letter` in it. Each character is read once. */
export function inShortGroup(word: string, letter: string): boolean {
  if (word[0] !== '-') return false;
  let found = false;
  for (let k = 1; k < word.length; k += 1) {
    const c = word[k]!;
    if (!/[A-Za-z]/.test(c)) return false;
    if (c === letter) found = true;
  }
  return found;
}

export interface ParsedArgs {
  operands: string[];
  /** Every option met, with its value (`''` for a switch). */
  options: Array<[string, string]>;
  /** A long option the program's table does not know, without `=value`. */
  unknownLong: boolean;
}

/** Split `args` into operands and options by the option table `spec`. Everything
 *  after `--` is an operand. A short letter in `switches` takes no value, whatever
 *  the table says. */
export function parseOptions(args: readonly string[], spec: OptionTable | undefined, switches = ''): ParsedArgs {
  const operands: string[] = [];
  const options: Array<[string, string]> = [];
  let unknownLong = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i]!;
    if (a === '--') { for (const rest of args.slice(i + 1)) operands.push(rest); break; }
    if (!isFlag(a)) { operands.push(a); continue; }
    if (spec?.valueWords) {
      if (spec.valueWords.includes(a)) { options.push([a, args[i + 1] ?? '']); i += 1; } else options.push([a, '']);
      continue;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq === -1 ? a.slice(2) : a.slice(2, eq);
      if (spec?.pairLong?.includes(name)) { options.push([`--${name}`, args[i + 1] ?? '']); i += 2; continue; }
      if (eq !== -1) { options.push([`--${name}`, a.slice(eq + 1)]); continue; }
      if (spec?.valueLong?.includes(name)) { options.push([`--${name}`, args[i + 1] ?? '']); i += 1; continue; }
      if (!spec?.boolLong?.includes(name) && !COMMON_SWITCHES.has(name)) unknownLong = true;
      options.push([`--${name}`, '']);
      continue;
    }
    for (let k = 1; k < a.length; k += 1) {
      const c = a[k]!;
      if (spec?.value?.includes(c) && !switches.includes(c)) {
        const attached = a.slice(k + 1);
        if (attached) options.push([`-${c}`, attached]);
        else { options.push([`-${c}`, args[i + 1] ?? '']); i += 1; }
        break;
      }
      options.push([`-${c}`, '']);
    }
  }
  return { operands, options, unknownLong };
}
