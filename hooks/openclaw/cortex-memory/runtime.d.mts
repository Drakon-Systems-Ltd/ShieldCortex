export const SELF_HEAL_SKIP_ENV: 'SHIELDCORTEX_SKIP_SELF_HEAL';
export const configSignatureVerdict: typeof import('../../../scripts/lib/config-authenticity.mjs').configSignatureVerdict;
export const verdictAuthenticates: typeof import('../../../scripts/lib/config-authenticity.mjs').verdictAuthenticates;
export function isSelfHealEnabled(config: { selfHeal?: boolean } | null | undefined, env?: NodeJS.ProcessEnv): boolean;
/** Name of the list of saved texts, in ~/.shieldcortex. */
export const SAVED_LIST_FILE: 'openclaw-saved-memories.json';
/** The closed list of codes of a save that did not happen. */
export const NOT_SAVED_CODES: readonly string[];
export function notSavedReason(code: string | null): string;
/** What became of one `remember` call. `code` is set only for "not-saved". */
export interface SaveResult { status: 'saved' | 'held' | 'not-saved'; code: string | null }
export function decideSaveResult(answer: string | null, failure?: string | null): SaveResult;
export function createOpenClawRuntime(opts?: { logPrefix?: string; configPath?: string }): {
  callCortex: (tool: string, args?: Record<string, unknown>, options?: { retries?: number; timeout?: number; onFailure?: (code: string) => void }) => Promise<string | null>;
  confirmSave: (send: (onFailure: (code: string) => void) => Promise<string | null>) => Promise<SaveResult>;
  isOpenClawAutoMemoryEnabled: (config: { openclawAutoMemory?: boolean } | null | undefined) => boolean;
  isSelfHealEnabled: typeof isSelfHealEnabled;
  loadShieldConfig: () => Promise<Record<string, unknown>>;
  resolveServerCmd: () => Promise<string>;
  resolvePackageRoot: () => Promise<string | null>;
  loadOpenClawExtract: () => Promise<{
    extractSessionMemories: typeof import('../../../scripts/lib/openclaw-extract.mjs').extractSessionMemories;
    extractKeywordMemory: typeof import('../../../scripts/lib/openclaw-extract.mjs').extractKeywordMemory;
    extractSessionMemoriesWithDistill: typeof import('../../../scripts/lib/openclaw-extract.mjs').extractSessionMemoriesWithDistill | null;
    loadMemoryCandidateScreen: typeof import('../../../scripts/lib/openclaw-extract.mjs').loadMemoryCandidateScreen | null;
    refusalIndicator: typeof import('../../../scripts/lib/openclaw-extract.mjs').refusalIndicator | null;
  } | null>;
};
