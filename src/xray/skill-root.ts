/**
 * Skill and plugin folders
 *
 * One rule, shared by the directory scan, the package scan and watch mode, for
 * "is this folder a skill or plugin?". An agent can load or run anything in
 * such a folder, so X-Ray leaves none of it out by folder name.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';

/** Files that make the folder holding them a skill or plugin (lower case). */
const MANIFESTS = ['skill.md', 'hook.md', 'openclaw.plugin.json', 'gemini-extension.json'];

/** The same, one folder down: `hooks/hooks.json` makes the folder above `hooks` a plugin. */
const FOLDER_MANIFESTS = new Map([
  ['.claude-plugin', ['plugin.json', 'marketplace.json']],
  ['.codex-plugin', ['plugin.json']],
  ['hooks', ['hooks.json']],
]);

/**
 * Spellings tried one by one when a folder may be entered but not listed.
 * A listing is compared case-insensitively instead.
 */
const UNLISTED_NAMES = [
  'SKILL.md', 'HOOK.md', ...MANIFESTS,
  ...[...FOLDER_MANIFESTS].flatMap(([dir, names]) => names.map((name) => path.join(dir, name))),
];

/** Case-insensitive file systems also fold compatibility letters. */
const fold = (name: string): string => name.normalize('NFKC').toLowerCase();

/** True for a manifest file name in any letter case. */
export function isManifestName(name: string): boolean {
  return MANIFESTS.includes(fold(name));
}

/** True for a file that is a manifest where it is: `SKILL.md`, or `hooks.json` in a folder `hooks`. */
export function isManifestFile(file: string): boolean {
  const name = path.basename(file);
  return isManifestName(name)
    || (FOLDER_MANIFESTS.get(fold(path.basename(path.dirname(file))))?.includes(fold(name)) ?? false);
}

function folderManifest(dir: string, names: string[]): string | null {
  try {
    const name = fs.readdirSync(dir).find((n) => names.includes(fold(n)));
    return name ? path.join(dir, name) : null;
  } catch (err) {
    // Not absent, only unreadable: treat it as the manifest it may hold.
    const { code } = err as NodeJS.ErrnoException;
    return code === 'ENOENT' || code === 'ENOTDIR' ? null : dir;
  }
}

/**
 * The manifest that makes `dir` a skill or plugin folder, or null.
 * Pass `entries` when the folder has already been listed.
 */
export function skillManifest(dir: string, entries?: fs.Dirent[]): string | null {
  let list = entries;
  if (!list) {
    try {
      list = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return UNLISTED_NAMES.map((n) => path.join(dir, n)).find((p) => fs.existsSync(p)) ?? null;
    }
  }
  for (const entry of list) {
    if (!entry.isDirectory() && isManifestName(entry.name)) return path.join(dir, entry.name);
    const names = entry.isFile() ? undefined : FOLDER_MANIFESTS.get(fold(entry.name));
    const manifest = names && folderManifest(path.join(dir, entry.name), names);
    if (manifest) return manifest;
  }
  return null;
}

/**
 * The skill or plugin folders at `dir`: the folder itself, or else those
 * directly in it. Throws when the folder cannot be listed and is not one itself.
 */
export function skillsAt(dir: string): Array<{ dir: string; manifest: string }> {
  const own = skillManifest(dir);
  if (own) return [{ dir, manifest: own }];
  return fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory()).flatMap((e) => {
    const folder = path.join(dir, e.name);
    const manifest = skillManifest(folder);
    return manifest ? [{ dir: folder, manifest }] : [];
  });
}

/** The real path, or the path as given when it cannot be resolved. */
export function realpathOr(p: string): string {
  try {
    return fs.realpathSync(p);
  } catch {
    return p;
  }
}

/**
 * The nearest skill or plugin folder above `child` (a file or folder), however
 * far up. Looks along the path as given and along its real path, and stops at
 * the home folder and the file system root: a manifest there would claim every
 * project. A folder both paths share is looked up once.
 */
export function enclosingSkillRoot(
  child: string,
  manifestOf: (dir: string) => string | null = skillManifest,
): { dir: string; manifest: string } | null {
  const given = path.resolve(child);
  const home = path.resolve(os.homedir());
  const seen = new Set([home, realpathOr(home)]);
  for (const from of [given, realpathOr(given)]) {
    seen.add(path.parse(from).root);
    // Everything above a folder already seen has been looked up as well.
    for (let dir = path.dirname(from); !seen.has(dir); dir = path.dirname(dir)) {
      seen.add(dir);
      const manifest = manifestOf(dir);
      if (manifest) return { dir, manifest };
    }
  }
  return null;
}
