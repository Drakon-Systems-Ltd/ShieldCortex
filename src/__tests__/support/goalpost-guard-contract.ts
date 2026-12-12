import yaml from 'js-yaml';

const bindings: Record<string, string> = {
  BASE_SHA: '${{ github.event.pull_request.base.sha }}',
  HEAD_SHA: '${{ github.event.pull_request.head.sha }}',
};
const script = [
  'path=.github/goalpost-guard/goalpost_guard.py',
  'trusted_guard="$RUNNER_TEMP/goalpost_guard.py"',
  'git show "$BASE_SHA:$path" > "$trusted_guard"',
  'python3 -I "$trusted_guard" "$BASE_SHA" "$HEAD_SHA" --report-only',
].join('\n');
const scripts = new Set([script, 'set -euo pipefail\n' + script].flatMap(s => [s, s + '\n']));

function fail(code: string): never {
  throw new Error('goalpost-guard contract: ' + code);
}
function map(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('shape');
  return value as Record<string, unknown>;
}

/** Slice one: the decoder, trigger, expression boundary and complete script.
 * Other workflow/step properties are the structural slice's responsibility. */
export function expectGoalpostGuardContract(source: string): void {
  const text = source.replace(/\r\n/g, '\n');
  if (/[^\x20-\x7e\n]/.test(text)) fail('bytes');

  let document: unknown;
  try {
    document = yaml.safeLoad(text, { schema: yaml.FAILSAFE_SCHEMA });
  } catch {
    // Includes duplicate mapping keys and multiple documents.
    fail('yaml');
  }
  const root = map(document);
  const trigger = root.on;
  if (!trigger || typeof trigger !== 'object' || Array.isArray(trigger) ||
      Object.keys(trigger).length !== 1 || !Object.hasOwn(trigger, 'pull_request')) fail('trigger');
  const steps = map(map(root.jobs)['goalpost-guard']).steps;
  if (!Array.isArray(steps)) fail('shape');
  const step = map(steps[1]);
  const env = map(step.env);
  for (const [key, value] of Object.entries(bindings)) {
    if (env[key] !== value) fail('binding');
  }

  // Count raw openings as well: a loader deliberately drops YAML comments.
  // Every admitted opening must occupy its own canonical binding line.
  const lines = text.split('\n').filter(line => line.includes('${{')).map(line => line.trimStart());
  const permitted = Object.entries(bindings).map(([key, value]) => key + ': ' + value);
  if (lines.length !== permitted.length || !permitted.every(line => lines.includes(line))) fail('expression');

  // Decoding may introduce an opening or expose the same scalar via an alias.
  // Never expand shared/cyclic collections; they aren't needed by this contract.
  const seen = new Set<object>();
  function inspect(value: unknown, path: string[]): void {
    if (typeof value === 'string' && value.includes('${{')) {
      const key = path[path.length - 1];
      if (JSON.stringify(path) !== JSON.stringify(['jobs', 'goalpost-guard', 'steps', '1', 'env', key]) ||
          !Object.hasOwn(bindings, key) || value !== bindings[key]) fail('expression');
    }
    if (value && typeof value === 'object') {
      if (seen.has(value) || path.length > 64) fail('shape');
      seen.add(value);
      for (const [key, child] of Object.entries(value)) {
        if (key.includes('${{')) fail('expression');
        inspect(child, [...path, key]);
      }
    }
  }
  inspect(document, []);
  if (typeof step.run !== 'string' || !scripts.has(step.run)) fail('script');
}
