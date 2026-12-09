/**
 * Hermes' own expansion of a `HERMES_HOME` value, shared by the Hermes plugin
 * probe (hermes-plugins.ts) and the memory audit's Hermes discovery
 * (audit/memory-scanner.ts). Hermes resolves its home with
 * `hermes_constants._expand_hermes_home` = `expanduser(expandvars(path))`;
 * #569 r5 is what happens when that is taken literally.
 *
 * Moved verbatim from hermes-plugins.ts; only the `export`s are new.
 */

import path from 'path';

/**
 * `os.path.expandvars` for the same strings Hermes sees: `$NAME` and
 * `${NAME}`, left verbatim when the variable is unset — which is what Python
 * does, and the reason an unset variable does not collapse a path to a
 * relative one.
 */
export function expandVars(value: string, env: NodeJS.ProcessEnv): string {
  return value.replace(/\$(\w+|\{[^}]*\})/g, (whole, token: string) => {
    const name = token.startsWith('{') ? token.slice(1, -1) : token;
    const found = env[name];
    return typeof found === 'string' ? found : whole;
  });
}

/** `os.path.expanduser` for the only form Hermes homes take: a leading `~`. */
export function expandUser(value: string, home: string): string {
  if (value === '~') return home;
  if (value.startsWith(`~${path.sep}`) || value.startsWith('~/')) {
    return path.join(home, value.slice(2));
  }
  return value;
}

/**
 * A `HERMES_HOME` value expanded the way Hermes expands it, with `home` as
 * `$HOME` and `~`. Not resolved: a value that is still relative afterwards is
 * returned relative, so the caller can tell it apart from an absolute one.
 */
export function expandHermesHomeValue(value: string, home: string): string {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home, USERPROFILE: home };
  return expandUser(expandVars(value, env), home);
}
