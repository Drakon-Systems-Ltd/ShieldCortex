/**
 * The default models for background capture distill, in one place.
 *
 * capture-distill.mjs and openclaw-distill-auth.mjs each match provider names
 * their own way, then ask here for the model of that family. Change a default
 * here and nowhere else, and add the id it replaces to RETIRED_DISTILL_MODELS
 * when the provider has dropped it.
 *
 * Next to each id stands what a request to that model needs beyond the plain
 * one, at its provider's own address. A custom address may refuse such a field,
 * so there, and for a model that is not in this table, the request is plain.
 */

const NO_FIELDS = Object.freeze({});

/**
 * @param {string} owner whose address takes these extras, as in capture-distill.mjs
 * @param {string} model
 * @param {{ body?: object, jsonMode?: boolean }} [extras]
 *   body: fields added to the request.
 *   jsonMode: false when the model does not take `response_format: json_object`.
 */
function entry(owner, model, { body = NO_FIELDS, jsonMode = true } = {}) {
  return Object.freeze({ owner, model, extras: Object.freeze({ body: Object.freeze(body), jsonMode }) });
}

// These models think unless told not to. Distill is a short extraction with a
// 12 second limit, so thinking is off, or as low as the model allows.
const THINKING_OFF = Object.freeze({ type: 'disabled' });

/** Checked against each provider's model list on 2026-12-31. */
export const DISTILL_DEFAULTS = Object.freeze({
  anthropic: entry('anthropic', 'claude-haiku-5-5', { body: { thinking: THINKING_OFF } }),
  openai: entry('openai', 'gpt-6-luna', { body: { reasoning_effort: 'none' } }),
  codex: entry('openai', 'gpt-6-luna', { body: { reasoning_effort: 'none' } }),
  google: entry('google', 'gemini-3.5-flash-lite'),
  deepseek: entry('deepseek', 'deepseek-flash', { body: { thinking: THINKING_OFF } }),
  openrouter: entry('openrouter', 'openai/gpt-6-luna', { body: { reasoning_effort: 'none' } }),
  nous: entry('nous', 'openai/gpt-6-luna', { body: { reasoning_effort: 'none' } }),
  // Thinking cannot be switched off on this one; "low" is its lowest setting.
  minimax: entry('minimax', 'MiniMax-M3.1-Flash', { body: { reasoning_effort: 'low' }, jsonMode: false }),
  qwen: entry('qwen', 'qwen3.6-flash', { body: { enable_thinking: false } }),
  xai: entry('xai', 'grok-4.3'),
});

/**
 * Former defaults that must not come back: the provider has shut them down, has
 * set an end date, has retired them for the login they were the default of, or
 * does not list them (state on 2026-12-31).
 */
export const RETIRED_DISTILL_MODELS = Object.freeze([
  // Ends 2027-01-14. https://developers.openai.com/api/docs/deprecations
  'gpt-4.1-mini',
  // Retired from Codex with ChatGPT sign-in on 2026-10-14; API-key use not affected.
  // https://learn.chatgpt.com/docs/models
  'gpt-5.5',
  // Shut down 2026-06-01. https://ai.google.dev/gemini-api/docs/deprecations
  'gemini-2.0-flash',
  // Discontinued 2026-07-24. https://api-docs.deepseek.com/updates
  'deepseek-chat',
  // Expires 2027-01-14. https://openrouter.ai/openai/gpt-4.1-mini
  'openai/gpt-4.1-mini',
  // Not in the Nous catalogue. https://portal.nousresearch.com/models
  'hermes-3-llama-3.1-8b',
  // Not in the current or legacy list. https://platform.minimax.io/docs/guides/models-intro
  'MiniMax-M2',
  // Planned offline 2027-03-01. Model list: https://www.alibabacloud.com/help/en/model-studio/models
  'qwen3-coder-flash',
]);

/**
 * The default model of a provider family, or undefined for a name that is not one.
 * @param {string} family a key of DISTILL_DEFAULTS
 */
export function defaultDistillModel(family) {
  return Object.hasOwn(DISTILL_DEFAULTS, family) ? DISTILL_DEFAULTS[family].model : undefined;
}

/**
 * What a request to this model needs beyond the plain one. The id must match a
 * table entry exactly. Fields are added only at the address of that entry's
 * owner. JSON mode is left out at any address: leaving a field out is safe.
 * @param {string} model
 * @param {string} owner the known owner of the address, '' for a custom one
 */
export function distillRequestExtras(model, owner) {
  const entries = Object.values(DISTILL_DEFAULTS).filter((e) => e.model === model);
  return {
    body: entries.find((e) => e.owner === owner)?.extras.body ?? NO_FIELDS,
    jsonMode: entries.every((e) => e.extras.jsonMode),
  };
}
