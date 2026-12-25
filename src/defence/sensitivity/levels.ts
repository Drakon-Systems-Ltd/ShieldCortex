/** The order of the sensitivity levels, lowest first. */
import type { SensitivityLevel } from '../types.js';
import { normaliseSensitivityLabel } from './isolation.js';

const LEVELS: SensitivityLevel[] = ['PUBLIC', 'INTERNAL', 'PERSONAL', 'CONFIDENTIAL', 'RESTRICTED'];

/** The stored value as a level, or null when it is missing, empty or not one of the levels. */
export function knownLevel(value: unknown): SensitivityLevel | null {
  if (typeof value !== 'string') return null;
  const label = normaliseSensitivityLabel(value);
  return LEVELS.find((level) => level === label) ?? null;
}

/** The highest of the levels. A value that is not a level counts as CONFIDENTIAL, never as PUBLIC. */
export function highestLevel(values: unknown[]): SensitivityLevel {
  return LEVELS[Math.max(...values.map((value) => LEVELS.indexOf(knownLevel(value) ?? 'CONFIDENTIAL')))];
}

export function isAtLeast(level: SensitivityLevel, floor: SensitivityLevel): boolean {
  return LEVELS.indexOf(level) >= LEVELS.indexOf(floor);
}
