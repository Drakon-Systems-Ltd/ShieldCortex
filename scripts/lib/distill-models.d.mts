export interface DistillRequestExtras {
  readonly body: Readonly<Record<string, unknown>>;
  readonly jsonMode: boolean;
}
export type DistillFamily = 'anthropic' | 'openai' | 'codex' | 'google' | 'deepseek' | 'openrouter' | 'nous' | 'minimax' | 'qwen' | 'xai';
export const DISTILL_DEFAULTS: Readonly<Record<DistillFamily, Readonly<{ owner: string; model: string; extras: DistillRequestExtras }>>>;
export const RETIRED_DISTILL_MODELS: readonly string[];
export function defaultDistillModel(family: string): string | undefined;
export function distillRequestExtras(model: string, owner: string): DistillRequestExtras;
