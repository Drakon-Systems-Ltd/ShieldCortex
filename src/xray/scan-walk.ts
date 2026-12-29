/**
 * X-Ray directory walk
 *
 * Decides which files a scan reads and records everything it leaves out.
 *
 * An ordinary project skips folders by name and stops at a file limit. A skill
 * or plugin folder skips nothing by name and has its own limit, so a large
 * project cannot use up the budget of a skill inside it, and one skill cannot
 * use up the budget of the next.
 */

import fs from 'fs';
import path from 'path';

import type { XRaySkipReason } from './types.js';
import { CoverageRecorder } from './coverage.js';
import { skipReasonFor } from './file-scanner.js';
import { enclosingSkillRoot, isManifestName, realpathOr, skillManifest, skillsAt } from './skill-root.js';

export interface WalkLimits {
  /** Files read from the ordinary part of a project. */
  files: number;
  /** Files read from one skill or plugin folder. */
  skillFiles: number;
  /** Files read from all skill and plugin folders together. */
  allSkillFiles: number;
  /** Folder levels below the target, and again below a skill or plugin folder. */
  depth: number;
  /** Folders opened only to look for skills once `files` is used up. */
  searchFolders: number;
  /** Folders opened inside skill and plugin folders. */
  skillFolders: number;
}

/**
 * Measured on this repository's dependencies: about 0.5 ms of CPU per file and
 * 0.05 ms per folder, so a skill at its limit takes about 5 s. The largest real
 * skill or plugin folder checked holds 269 files. 10,000 is also the entry
 * limit of a package tarball.
 */
export const DEFAULT_LIMITS: WalkLimits = {
  files: 5_000,
  skillFiles: 10_000,
  allSkillFiles: 50_000,
  depth: 20,
  searchFolders: 20_000,
  skillFolders: 100_000,
};

export interface WalkRules {
  /** Folder names an ordinary project leaves out. */
  skipFolder: (name: string) => boolean;
  /** System locations that are never scanned. */
  excluded: (fullPath: string) => boolean;
  limits?: Partial<WalkLimits>;
}

export interface PlannedFile {
  file: string;
  /** Manifest of the skill or plugin the file belongs to, if any. */
  manifest: string | null;
}

/** One skill or plugin folder. */
interface Skill {
  manifest: string;
  /** Real path of the outermost skill folder: links may not lead out of it. */
  boundary: string;
  own: string[];
  bundled: string[];
}

/**
 * Split `total` over `counts` so that small ones are met in full and only the
 * large ones are cut.
 */
export function fairShare(counts: number[], total: number): number[] {
  const share = counts.map(() => 0);
  const order = counts.map((_, i) => i).sort((a, b) => counts[a] - counts[b]);
  let left = total;
  order.forEach((i, done) => {
    share[i] = Math.min(counts[i], Math.floor(left / (order.length - done)));
    left -= share[i];
  });
  return share;
}

/** True when `target` is `folder` or lies below it. */
function isWithin(folder: string, target: string): boolean {
  const rel = path.relative(folder, target);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

/** Read first inside a skill, so nothing next to them can use up the limit. */
const readFirst = (name: string): boolean => isManifestName(name) || name === 'package.json';

/**
 * The files a scan of `target` reads, in order. A package.json at its root is
 * one of them even when it is a link or past the file limit.
 */
export function planWalk(target: string, rules: WalkRules, recorder: CoverageRecorder): PlannedFile[] {
  const limits = { ...DEFAULT_LIMITS, ...rules.limits };
  const ordinary: string[] = [];
  const skills: Skill[] = [];
  /** Bundled folders wait until every skill's own files are collected. */
  const bundled: Array<{ dir: string; depth: number; skill: Skill }> = [];
  /** Real paths of the skill folders that links of an ordinary project lead to. */
  const linkedSkills = new Set<string>();
  /** What each folder behind a link holds, so that many links to one folder cost one lookup. */
  const linkTargets = new Map<string, ReturnType<typeof skillsAt>>();
  const realTarget = realpathOr(target);
  const packageJson = path.join(target, 'package.json');
  let packageJsonHandled = false;
  let searched = 0;
  let opened = 0;

  function openSkill(dir: string, manifest: string, outer: Skill | null): Skill {
    const skill: Skill = { manifest, boundary: outer?.boundary ?? realpathOr(dir), own: [], bundled: [] };
    skills.push(skill);
    return skill;
  }

  function addFile(file: string, skill: Skill | null, isBundled: boolean): void {
    if (skill) {
      if (skill.own.length + skill.bundled.length >= limits.skillFiles) {
        recorder.add(file, 'file-limit', { manifest: skill.manifest });
      } else {
        (isBundled ? skill.bundled : skill.own).push(file);
      }
    } else if (rules.excluded(file)) {
      recorder.add(file, 'excluded-path');
    } else if (ordinary.length < limits.files) {
      ordinary.push(file);
    } else if (file !== packageJson) {
      recorder.add(file, 'file-limit');
    }
  }

  /**
   * Links are never followed. One whose target lies in the same skill needs no
   * entry: the walk meets that target itself. The same goes for a project,
   * except that its target may be in a folder left out by name. That folder has
   * its own entry, and a skill in it that a link leads to is scanned where it
   * is. A link to a folder of skills leads to each skill directly in it, and
   * one to a folder that cannot be listed is recorded as unreadable.
   */
  function addLink(file: string, skill: Skill | null): void {
    let manifest = skill?.manifest ?? null;
    try {
      const real = fs.realpathSync(file);
      const inside = isWithin(skill?.boundary ?? realTarget, real);
      if (!skill && fs.statSync(real).isDirectory()) {
        const found = linkTargets.get(real) ?? skillsAt(real);
        linkTargets.set(real, found);
        manifest = found[0]?.manifest ?? null;
        if (inside) for (const { dir } of found) linkedSkills.add(dir);
      }
      if (inside) return;
    } catch (err) {
      if (skipReasonFor(err) === 'unreadable') {
        recorder.add(file, 'unreadable', { manifest });
        return;
      }
    }
    // The scan reads an ordinary project's root package.json through a link.
    if (!skill && file === packageJson && fs.existsSync(file)) return;
    if (file === packageJson) packageJsonHandled = true;
    recorder.add(file, 'symlink-outside', { manifest });
  }

  function visit(dir: string, depth: number, skill: Skill | null, isBundled: boolean): void {
    const leaveOut = (reason: XRaySkipReason): void =>
      recorder.add(dir, reason, { folder: true, manifest: skill?.manifest ?? skillManifest(dir) });
    if (depth > limits.depth) return leaveOut('depth-limit');
    const overBudget = skill
      ? ++opened > limits.skillFolders
      : ordinary.length >= limits.files && ++searched > limits.searchFolders;
    if (overBudget) return leaveOut('file-limit');

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      // A folder that is gone again left nothing out, unless it is the target or part of a skill.
      return skipReasonFor(err) === 'absent' && dir !== target && !skill ? undefined : leaveOut('unreadable');
    }

    if (!isBundled) {
      const manifest = skillManifest(dir, entries);
      if (manifest) {
        if (!skill) depth = 0;
        skill = openSkill(dir, manifest, skill);
      }
    }
    if (skill) {
      const rank = (e: fs.Dirent): number => (e.isDirectory() ? 2 : readFirst(e.name) ? 0 : 1);
      entries.sort((a, b) => rank(a) - rank(b));
    }

    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        // A system location is not even listed. Inside a skill only its own
        // location counts, not what its folders are called.
        if (!skill && rules.excluded(`${full}/`)) {
          recorder.add(full, 'excluded-path', { folder: true });
        // A skill may itself be called `build` or `dist`.
        } else if (isBundled || !rules.skipFolder(entry.name) || skillManifest(full)) {
          visit(full, depth + 1, skill, isBundled);
        } else if (skill) {
          bundled.push({ dir: full, depth: depth + 1, skill });
        } else {
          recorder.add(full, 'skipped-by-name', { folder: true });
        }
      } else if (entry.isFile()) {
        addFile(full, skill, isBundled);
      } else if (entry.isSymbolicLink()) {
        addLink(full, skill);
      } else {
        // A socket, pipe or device: nothing to read as a file.
        recorder.add(full, 'unreadable', { manifest: skill?.manifest });
      }
    }
  }

  const enclosing = enclosingSkillRoot(target);
  if (rules.excluded(`${target}/`)) {
    // Recorded with its manifest, so the report names the skill or plugin it belongs to.
    recorder.add(target, 'excluded-path', { folder: true, manifest: enclosing?.manifest ?? skillManifest(target) });
  } else {
    visit(target, 0, enclosing && openSkill(target, enclosing.manifest, null), false);
  }
  // Sorted, so that a skill comes before the skills inside it, which it covers.
  const covered = new Set(skills.map((s) => s.boundary));
  for (const real of [...linkedSkills].sort()) {
    let at = real;
    while (!covered.has(at) && at !== realTarget && at !== path.dirname(at)) at = path.dirname(at);
    if (covered.has(at)) continue;
    covered.add(real);
    const dir = path.join(target, path.relative(realTarget, real));
    if (rules.excluded(`${dir}/`)) recorder.add(dir, 'excluded-path', { folder: true, manifest: skillManifest(dir) });
    else visit(dir, 0, null, false);
  }
  for (const { dir, depth, skill } of bundled) visit(dir, depth, skill, true);

  const files: PlannedFile[] = ordinary.map((file) => ({ file, manifest: null }));
  let left = limits.allSkillFiles;
  for (const part of ['own', 'bundled'] as const) {
    const share = fairShare(skills.map((s) => s[part].length), left);
    skills.forEach((s, i) => {
      left -= share[i];
      s[part].forEach((file, n) => {
        if (n < share[i]) files.push({ file, manifest: s.manifest });
        else recorder.add(file, 'file-limit', { manifest: s.manifest });
      });
    });
  }

  const listed = packageJsonHandled || files.some((f) => f.file === packageJson);
  if (!listed && fs.existsSync(packageJson)) files.push({ file: packageJson, manifest: null });
  return files;
}
