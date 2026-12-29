import { isDeepStrictEqual } from 'node:util';
import yaml from 'js-yaml';

const bindings: Record<string, string> = {
  BASE_SHA: '${{ github.event.pull_request.base.sha }}',
  HEAD_SHA: '${{ github.event.pull_request.head.sha }}',
  PR_BODY: '${{ github.event.pull_request.body }}',
};

// Pin the entire decoded scalar independently of the fixture, including comments
// and the final newline. Actions expands expressions before bash sees comments.
const script = `set -euo pipefail
path=.github/goalpost-guard/goalpost_guard.py
trusted_guard="$RUNNER_TEMP/goalpost_guard.py"
entry=$(git ls-tree "$BASE_SHA" -- "$path" || true)
if [[ -z "$entry" ]]; then
  echo "::warning::goalpost-guard NOT INSPECTED: the base commit has no vendored guard or it could not be looked up, so this PR was not checked. Report-only pilot; this does not fail the PR."
  exit 0
fi
git show "$BASE_SHA:$path" > "$trusted_guard" || { echo "::warning::goalpost-guard NOT INSPECTED: could not read the base guard. Report-only pilot, not failing the PR."; exit 0; }
# Report-only pilot: this step must never fail a PR (policy findings or inspection errors).
# NOTE: when enforcing is enabled, remove BOTH --report-only and the "|| echo" fallback below; the fallback swallows the exit code.
python3 -I "$trusted_guard" "$BASE_SHA" "$HEAD_SHA" --report-only || echo "::warning::goalpost-guard step errored; report-only pilot, not failing the PR."
`;

function fail(code: string): never {
  throw new Error('goalpost-guard contract: ' + code);
}
function map(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('shape');
  return value as Record<string, unknown>;
}

function exactKeys(scope: string, obj: Record<string, unknown>, keys: string[]): void {
  for (const key of Object.keys(obj)) {
    if (!keys.includes(key)) fail(scope + '-' + key);
  }
  if (!keys.every(key => Object.hasOwn(obj, key))) fail(scope + '-keys');
}

/** Validate the decoded workflow, never the comment-stripped executable surface. */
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
  const jobs = map(root.jobs);
  if (Object.keys(jobs).length !== 1 || !Object.hasOwn(jobs, 'goalpost-guard')) fail('one-job');
  const job = map(jobs['goalpost-guard']);
  const steps = job.steps;
  if (!Array.isArray(steps) || steps.length !== 2) fail('two-steps');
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

  exactKeys('workflow', root, ['name', 'on', 'permissions', 'jobs']);
  if (root.name !== 'goalpost-guard') fail('workflow-name');
  const pr = map(map(trigger).pull_request);
  exactKeys('pull-request', pr, ['types', 'branches']);
  if (!isDeepStrictEqual(pr.branches, ['main'])) fail('branches');
  if (!isDeepStrictEqual(pr.types, ['opened', 'synchronize', 'reopened', 'edited', 'ready_for_review'])) fail('types');
  const permissions = map(root.permissions);
  exactKeys('permissions', permissions, ['contents']);
  if (permissions.contents !== 'read') fail('contents');

  // FAILSAFE_SCHEMA leaves numeric and boolean inputs as strings.
  exactKeys('job', job, ['name', 'runs-on', 'timeout-minutes', 'steps']);
  if (job.name !== 'goalpost-guard') fail('job-name');
  if (job['runs-on'] !== 'ubuntu-latest') fail('runner');
  if (job['timeout-minutes'] !== '5') fail('timeout');
  // That also hides quotes and string tags, so decode again with numbers typed.
  const typed = map(yaml.safeLoad(text, { schema: yaml.JSON_SCHEMA }));
  if (map(map(typed.jobs)['goalpost-guard'])['timeout-minutes'] !== 5) fail('timeout-number');

  const checkout = map(steps[0]);
  exactKeys('checkout', checkout, ['uses', 'with']);
  if (typeof checkout.uses !== 'string' || !/^actions\/checkout@[a-fA-F0-9]{40}$/.test(checkout.uses)) {
    fail('checkout-pin');
  }
  const inputs = map(checkout.with);
  exactKeys('inputs', inputs, ['fetch-depth', 'persist-credentials']);
  if (inputs['fetch-depth'] !== '0') fail('depth');
  if (inputs['persist-credentials'] !== 'false') fail('credentials');

  exactKeys('inspection', step, ['name', 'env', 'shell', 'run']);
  if (step.name !== "Inspect PR using the base branch's guard") fail('inspection-name');
  exactKeys('env', env, Object.keys(bindings));
  if (step.shell !== 'bash') fail('step-shell');
  if (step.run !== script) fail('script');
}
