/**
 * The operator check shared by the commands that record a person's decision:
 * `approve`, `deny`, `allowlist add` / `remove` / `scan`, `unfreeze` and the
 * Action Guard question in `setup`.
 *
 * Two questions, in this order: is there a terminal, and does
 * `operatorProvenance()` accept the process this runs in. A caller asks before
 * it prompts or writes, and stops when the answer is false. No environment
 * variable or flag switches the check off.
 */

import { describeProvenanceRefusal, operatorProvenance, type ProvenanceVerdict } from './approve-provenance.js';

export type ProvenanceCheck = () => ProvenanceVerdict;

/** The answer when the check throws or returns something that isn't a verdict. */
const NOT_COMPLETED: ProvenanceVerdict = {
  ok: false,
  reason: null,
  detail: 'the operator check could not be completed.',
  chain: [],
};

/** Runs the check. Passes on `ok === true` only; never throws. */
function settle(provenance: ProvenanceCheck): ProvenanceVerdict {
  try {
    const verdict = provenance();
    if (verdict.ok === true) return verdict;
    const printable =
      verdict.ok === false && typeof verdict.detail === 'string' && verdict.detail.trim() !== '' &&
      Array.isArray(verdict.chain) && verdict.chain.every((name) => typeof name === 'string');
    return printable ? verdict : NOT_COMPLETED;
  } catch {
    return NOT_COMPLETED;
  }
}

export interface OperatorCheck {
  /** The command as the operator types it, e.g. `shieldcortex deny`. */
  command: string;
  /** The lines this command prints when there is no terminal. */
  notTerminal: readonly string[];
  interactive: boolean;
  /** Injected by tests; default {@link operatorProvenance}. */
  provenance?: ProvenanceCheck;
  err: (line: string) => void;
  /** Replaces the standard refusal text where a command goes on afterwards. */
  describeRefusal?: (verdict: ProvenanceVerdict) => readonly string[];
}

/** True when the command may go on. Otherwise the reason has been printed. */
export function requireOperator(check: OperatorCheck): boolean {
  if (!check.interactive) {
    for (const line of check.notTerminal) check.err(line);
    return false;
  }
  const verdict = settle(check.provenance ?? operatorProvenance);
  if (verdict.ok) return true;
  const lines = check.describeRefusal?.(verdict) ?? describeProvenanceRefusal(verdict, check.command);
  for (const line of lines) check.err(line);
  return false;
}

/**
 * One verdict for a command that checks in more than one step: the first call
 * asks, later calls get the same answer, also when the check threw.
 */
export function provenanceOnce(provenance: ProvenanceCheck = operatorProvenance): ProvenanceCheck {
  let verdict: ProvenanceVerdict | undefined;
  return () => (verdict ??= settle(provenance));
}
