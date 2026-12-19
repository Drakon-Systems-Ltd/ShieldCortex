/**
 * #466 — the YAML-subset reader behind the scanner-claim rule.
 *
 * The rule that "a scanner result may appear in SKILL.md only if a workflow
 * actually runs it" is only as good as this: if the reader misses a `run:`, a
 * true claim is refused (annoying, but the safe direction); if it invents one,
 * a false claim is permitted. Review found three ways to invent one, and each
 * time `snyk: no-known-vulnerabilities` went back into SKILL.md:
 *
 *     # snyk is not installed or run      a comment is not a step
 *     env: { run: snyk }                  a value under a key spelled `run`
 *     run: echo "snyk is not installed"   a step that names it and runs echo
 *
 * So there are two independent questions and both are pinned below. WHERE a
 * value came from — `executableSurface` reads only `jobs.<id>.steps[].run`,
 * `jobs.<id>.steps[].uses` and `jobs.<id>.uses`, from jobs and steps that are
 * not switched off. And WHETHER it invokes the scanner — `invokesScanner` wants
 * the scanner to be the command a statement starts, or the owner/repository of
 * an action.
 *
 * Both directions are pinned, against hand-written fixtures AND against the
 * repo's real workflow files — a subset reader that cannot read the actual
 * `.github/workflows` would make the rule vacuous in exactly the way a
 * substring check was.
 */

import { describe, expect, it } from '@jest/globals';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  executableSurface,
  invokesScanner,
  isDisabledCondition,
  parseWorkflow,
  parseWorkflowStrict,
  stripComment,
  workflowExecutableSteps,
  workflowExecutableText,
  type WorkflowNode,
} from './support/workflow-executable-surface.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKFLOWS = join(HERE, '..', '..', '.github', 'workflows');

/** The values a workflow will execute, in order. */
const surface = (yaml: string): string[] => executableSurface(parseWorkflow(yaml)).map((step) => step.value);

/** A one-job workflow whose job body is the lines given, at job indentation. */
const job = (...lines: string[]): string => ['jobs:', '  ci:', ...lines.map((line) => `    ${line}`)].join('\n');

/** A one-job workflow whose `steps:` are the lines given. */
const steps = (...lines: string[]): string => job('steps:', ...lines.map((line) => `  ${line}`));

/** The value at a path of mapping keys, or `undefined`. */
const at = (node: WorkflowNode | undefined, ...keys: string[]): WorkflowNode | undefined =>
  keys.reduce<WorkflowNode | undefined>(
    (found, key) => (found?.kind === 'map' ? found.entries.find(([k]) => k === key)?.[1] : undefined),
    node,
  );

/** How the inspection step must take the guard from the base commit and run that copy, in this order. */
const GOALPOST_BASE_COPY = [
  'path=.github/goalpost-guard/goalpost_guard.py',
  'trusted_guard="$RUNNER_TEMP/goalpost_guard.py"',
  'git show "$BASE_SHA:$path" > "$trusted_guard"',
  'python3 -I "$trusted_guard" "$BASE_SHA" "$HEAD_SHA" --report-only',
];

/** A contract failure carries a stable code so a mutation row proves it hit ITS check, not an earlier one. */
const must = (code: string, ok: boolean): void => {
  if (!ok) throw new Error(`goalpost-guard contract: ${code}`);
};

/** Keys here are matched as plain text; an escaped or exotic spelling could hide a banned key from the lookup. */
const mustHavePlainKeys = (node: WorkflowNode | undefined): void => {
  if (node?.kind !== 'map') return;
  must('key-syntax', node.entries.every(([key]) => /^[A-Za-z0-9_-]+$/.test(key)));
};

/** Refuse any of `keys` at this scope. */
const mustLack = (code: string, node: WorkflowNode | undefined, ...keys: string[]): void =>
  must(code, keys.every((key) => at(node, key) === undefined));

/**
 * goalpost-guard.yml is two steps: a checkout pinned to a full commit SHA, then
 * the BASE commit's copy of the checker under isolated Python, with no
 * `npm ci`. A line-level pin of that shape against drift, not a shell analysis
 * and not a replacement for reviewing the workflow.
 */
function expectGoalpostGuardContract(text: string): void {
  const doc = parseWorkflowStrict(text);
  // Counted on the parsed document too: the executable surface omits switched-off steps.
  const jobs = at(doc, 'jobs');
  must('jobs-mapping', jobs?.kind === 'map');
  if (jobs?.kind !== 'map') return;
  must('one-job', jobs.entries.length === 1);
  const jobNode = jobs.entries[0][1];
  const declared = at(jobNode, 'steps');
  must('steps-sequence', declared?.kind === 'seq');
  if (declared?.kind !== 'seq') return;
  must('two-steps', declared.items.length === 2);
  const [checkoutStep, inspectionStep] = declared.items;
  for (const scope of [doc, jobNode, checkoutStep, inspectionStep]) mustHavePlainKeys(scope);
  // A conditional job or inspection step could skip the check and still report green.
  mustLack('conditional', jobNode, 'if');
  mustLack('conditional', inspectionStep, 'if');
  // A tolerated failure turns a failed guard into a green job or run.
  mustLack('continue-on-error', jobNode, 'continue-on-error');
  mustLack('continue-on-error', checkoutStep, 'continue-on-error');
  mustLack('continue-on-error', inspectionStep, 'continue-on-error');

  const surfaced = workflowExecutableSteps(text);
  must('surface-kinds', JSON.stringify(surfaced.map((step) => step.kind)) === '["uses","run"]');
  const [checkout, inspection] = surfaced;
  must('checkout-pin', /^actions\/checkout@[0-9a-f]{40}$/.test(checkout.value));
  must('no-install', !inspection.value.includes('npm ci'));

  // The environment, shell and container decide which `python3` runs: nothing may be set but the two SHAs.
  mustLack('workflow-env', doc, 'env');
  mustLack('job-env', jobNode, 'env');
  mustLack('workflow-defaults', doc, 'defaults');
  mustLack('job-defaults', jobNode, 'defaults');
  mustLack('job-container', jobNode, 'container', 'services');
  must('trigger', !JSON.stringify(at(doc, 'on') ?? null).includes('pull_request_target'));
  mustLack('step-shell', inspectionStep, 'shell', 'working-directory');
  const stepEnv = at(inspectionStep, 'env');
  must('step-env', stepEnv?.kind === 'map' && stepEnv.entries.map(([key]) => key).join() === 'BASE_SHA,HEAD_SHA');
  for (const side of ['base', 'head']) {
    const bound = at(stepEnv, `${side.toUpperCase()}_SHA`);
    must(
      `${side}-sha`,
      bound?.kind === 'scalar' && bound.value === `\${{ github.event.pull_request.${side}.sha }}`,
    );
  }
  // The script is the base-copy lines exactly; only blank lines and `set -euo pipefail` may differ.
  const lines = inspection.value
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && line !== 'set -euo pipefail');
  must('script', JSON.stringify(lines) === JSON.stringify(GOALPOST_BASE_COPY));
}

describe('#466 — comments are not code', () => {
  it('drops a whole-line comment', () => {
    expect(stripComment('# snyk is not installed or run')).toBe('');
  });

  it('drops a trailing comment, leaving the separator whitespace for the caller to trim', () => {
    expect(stripComment('  - run: npm test  # not snyk')).toBe('  - run: npm test  ');
    expect(surface(steps('- run: npm test  # not snyk'))).toEqual(['npm test']);
  });

  it('keeps a `#` that belongs to the value', () => {
    expect(stripComment('  - uses: acme/scan@abc#def')).toBe('  - uses: acme/scan@abc#def');
    expect(stripComment("  - run: echo 'a # b'")).toBe("  - run: echo 'a # b'");
    expect(stripComment('  - run: echo "#1"')).toBe('  - run: echo "#1"');
  });
});

describe('#466 — the executable surface is a step’s run: and uses:, nothing else', () => {
  it('collects a shell step and an action step', () => {
    expect(surface(steps('- uses: actions/checkout@v4', '- run: npm test'))).toEqual([
      'actions/checkout@v4',
      'npm test',
    ]);
  });

  it('records which key each value came from', () => {
    expect(executableSurface(parseWorkflow(steps('- uses: actions/checkout@v4', '- run: npm test')))).toEqual([
      { kind: 'uses', value: 'actions/checkout@v4' },
      { kind: 'run', value: 'npm test' },
    ]);
  });

  it('collects every line of a block scalar', () => {
    expect(surface(steps('- run: |', '    npm ci', '    npx snyk test'))).toEqual(['npm ci\nnpx snyk test']);
  });

  it('collects a folded block scalar as the ONE line the shell will see', () => {
    // `>` folds newlines to spaces. `|` keeps them (tested above). Joining a
    // folded scalar with `\n` manufactured a second statement the workflow
    // never runs — review used that to back a scanner claim.
    expect(surface(steps('- run: >-', '    npm ci', '    && npm test'))).toEqual(['npm ci && npm test']);
  });

  it('collects a job-level reusable-workflow call', () => {
    expect(surface(job('uses: acme/.github/.workflows/scan.yml@v1'))).toEqual([
      'acme/.github/.workflows/scan.yml@v1',
    ]);
  });

  it('keeps a quoted value without its quotes', () => {
    expect(surface(steps("- run: 'npm test'"))).toEqual(['npm test']);
  });

  it('is empty for a file with nothing executable in it', () => {
    expect(surface('# snyk is not installed or run\n')).toEqual([]);
    expect(surface('')).toEqual([]);
    expect(surface('name: CI\non:\n  push:\n    branches: [main]\n')).toEqual([]);
  });

  // ── Only the three positions Actions executes ────────────────────────────
  //
  // An earlier version walked the whole document and collected any nested key
  // spelled `run` or `uses`. Review's decisive fixture was a job-level
  // `env: { run: snyk }` alongside one real step that printed "skipped": no
  // scanner ran, and the claim was permitted anyway.

  it('ignores a value under a key merely SPELLED run, in a job environment', () => {
    expect(surface(job('env:', '  run: snyk', 'steps:', '  - run: printf "skipped"'))).toEqual([
      'printf "skipped"',
    ]);
  });

  it('ignores name:, env: and with: on a step', () => {
    expect(
      surface(
        steps(
          '- name: run snyk here one day',
          '  env:',
          '    run: snyk test',
          '  with:',
          '    args: snyk test',
          '    run: snyk test',
          '  run: npm test',
        ),
      ),
    ).toEqual(['npm test']);
  });

  it('ignores a run: outside any job', () => {
    expect(surface('run: snyk test\nuses: snyk/actions/node@v1\n')).toEqual([]);
    expect(surface('steps:\n  - run: snyk test\n')).toEqual([]);
  });

  it('ignores a run: parked under a matrix or an outputs block', () => {
    expect(
      surface(
        job(
          'strategy:',
          '  matrix:',
          '    run: snyk',
          'outputs:',
          '  run: snyk',
          'steps:',
          '  - run: npm test',
        ),
      ),
    ).toEqual(['npm test']);
  });

  it('ignores a job whose steps are not a sequence', () => {
    expect(surface(job('steps: snyk test'))).toEqual([]);
  });
});

describe('#466 — a switched-off step is not an executable step', () => {
  it.each(['false', 'False', 'FALSE', "'false'", '${{ false }}', 'off', 'no'])(
    'prunes a step guarded by if: %s',
    (condition) => {
      expect(isDisabledCondition(condition)).toBe(true);
      expect(surface(steps(`- if: ${condition}`, '  run: snyk test'))).toEqual([]);
    },
  );

  it.each(["github.ref == 'refs/heads/main'", 'success()', '${{ github.event_name == \'push\' }}', 'true'])(
    'keeps a step guarded by the real condition if: %s',
    (condition) => {
      expect(isDisabledCondition(condition)).toBe(false);
      expect(surface(steps(`- if: ${condition}`, '  run: snyk test'))).toEqual(['snyk test']);
    },
  );

  /**
   * A conjunction is false whenever any conjunct is, and review found a step
   * hidden behind `${{ false && true }}` — constantly false, but not the bare
   * word `false`. Only trivially-constant conjuncts are evaluated: nothing here
   * knows what `github.event_name` is.
   */
  it.each([
    '${{ false && true }}',
    '${{ false && github.event_name == \'push\' }}',
    '${{ github.event_name == \'push\' && false }}',
    'false && success()',
    '${{ 0 && success() }}',
  ])('prunes a step guarded by the constantly-false expression if: %s', (condition) => {
    expect(isDisabledCondition(condition)).toBe(true);
    expect(surface(steps(`- if: ${condition}`, '  run: snyk test'))).toEqual([]);
  });

  /**
   * An `||` means a false operand decides nothing, so the condition reads as
   * unknown — and unknown means the step runs somewhere, which is the one
   * direction this module deliberately errs towards permitting.
   */
  it.each(['${{ false || true }}', '${{ false || github.event_name == \'push\' }}', '!false'])(
    'keeps a step whose condition it cannot evaluate: if: %s',
    (condition) => {
      expect(isDisabledCondition(condition)).toBe(false);
      expect(surface(steps(`- if: ${condition}`, '  run: snyk test'))).toEqual(['snyk test']);
    },
  );

  it('prunes every step of a job that is switched off', () => {
    expect(surface(job('if: false', 'steps:', '  - run: snyk test', '  - run: npm test'))).toEqual([]);
  });

  it('prunes a job switched off by a constantly-false expression too', () => {
    expect(surface(job('if: ${{ false && true }}', 'steps:', '  - run: snyk test'))).toEqual([]);
  });

  it('prunes only the step that is switched off', () => {
    expect(surface(steps('- if: false', '  run: snyk test', '- run: npm test'))).toEqual(['npm test']);
  });
});

describe('#466 — a step invokes a scanner, or it only names one', () => {
  const invokes = (scanner: string, ...lines: string[]): boolean =>
    invokesScanner(workflowExecutableSteps(steps(...lines)), scanner);

  it.each([
    '- run: snyk test',
    '- run: snyk test --all-projects',
    '- run: npx snyk test',
    '- run: npx --yes snyk test',
    '- run: pnpm dlx snyk test',
    '- run: pnpm exec snyk test',
    '- run: yarn dlx snyk test',
    '- run: bunx snyk test',
    '- run: SNYK_TOKEN=${{ secrets.SNYK_TOKEN }} snyk test',
    '- run: npm ci && snyk test',
    '- run: npm ci; snyk test',
    '- run: cat package.json | snyk test',
    '- run: /usr/local/bin/snyk test',
    '- run: ./node_modules/.bin/snyk test',
  ])('counts %s as an invocation', (step) => {
    expect(invokes('snyk', step)).toBe(true);
  });

  it('counts the scanner on a later line of a block scalar', () => {
    expect(invokes('snyk', '- run: |', '    npm ci', '    npx snyk test')).toBe(true);
  });

  it.each([
    '- run: echo "snyk is not installed"',
    '- run: echo snyk is disabled',
    "- run: printf 'snyk: skipped\\n'",
    '- run: grep -r snyk .',
    '- run: npm test --reporter=snyk',
    '- run: docker run aquasec/snyk',
    '- run: echo "npx snyk test"',
  ])('does not count %s, which names it without running it', (step) => {
    expect(invokes('snyk', step)).toBe(false);
  });

  it.each([
    ['- uses: snyk/actions/node@v1', 'snyk'],
    ['- uses: snyk/actions/node@master', 'snyk'],
    ['- uses: aquasecurity/trivy-action@0.24.0', 'trivy'],
    ['- uses: anchore/scan-action@v3', 'anchore'],
  ])('counts the action %s for %s', (step, scanner) => {
    expect(invokes(scanner, step)).toBe(true);
  });

  it.each([
    ['- uses: acme/snykish-linter@v1', 'snyk'],
    ['- uses: actions/checkout@v4', 'snyk'],
    ['- uses: acme/build@v1', 'trivy'],
    // A local composite action is refused on purpose: the directory name is a
    // label on steps this function is not looking at — "named, not run", one
    // level deeper.
    ['- uses: ./.github/actions/snyk', 'snyk'],
  ])('does not count the action %s for %s', (step, scanner) => {
    expect(invokes(scanner, step)).toBe(false);
  });

  it('counts a reusable workflow the scanner publishes', () => {
    expect(invokesScanner(workflowExecutableSteps(job('uses: snyk/.github/.workflows/scan.yml@v1')), 'snyk')).toBe(
      true,
    );
  });

  it('reads nothing out of an empty surface', () => {
    expect(invokesScanner([], 'snyk')).toBe(false);
  });
});

describe('#466 — the reader can read this repository’s real workflows', () => {
  const files = readdirSync(WORKFLOWS).map((name) => ({
    name,
    text: readFileSync(join(WORKFLOWS, name), 'utf8'),
  }));

  const expectedSteps: Record<string, number> = {
    'approval-policy.yml': 3,
    'approval-policy-selftest.yml': 3,
    'approval-policy-review-relay.yml': 1,
  };

  it.each(Object.keys(expectedSteps))('finds the expected workflow %s', (name) => {
    expect(files.map((f) => f.name)).toContain(name);
  });

  it('finds workflow files to read', () => {
    expect(files.length).toBeGreaterThan(0);
  });

  it.each(files.map((f) => f.name))('extracts real steps from %s', (name) => {
    const file = files.find((f) => f.name === name);
    if (!file) throw new Error(`missing fixture ${name}`);
    const values = executableSurface(parseWorkflow(file.text)).map((step) => step.value);
    if (name === 'goalpost-guard.yml') {
      expectGoalpostGuardContract(file.text);
      return;
    }
    if (/^approval-policy/.test(name)) {
      // The approval-policy workflows (review-protocol P10) never check out or npm-install anything.
      // approval-policy.yml fetches the default branch's check and policy, then runs the check against that policy.
      // The selftest fetches the candidate files via the API, runs the stdlib unit tests and checks the policy
      // with --validate. The review relay only echoes a message.
      // Pin each file's step count so a reader that drops steps cannot pass.
      const expected = expectedSteps[name];
      if (expected === undefined) throw new Error(`new approval-policy workflow ${name}: add its step count`);
      expect(values.length).toBe(expected);
      if (name === 'approval-policy-review-relay.yml') {
        expect(values[0]).toBe('echo "review event relayed; approval-policy re-evaluates from the default branch"');
      } else {
        expect(values.join('\n')).toContain('approval_policy_check.py');
      }
      expect(values.join('\n')).not.toContain('actions/checkout');
      expect(values.join('\n')).not.toContain('npm ci');
      return;
    }
    // Every other real workflow here checks out and installs; if the reader returns
    // nothing for a 3-to-14 KB file, the rule built on it is vacuous.
    expect(values.length).toBeGreaterThan(3);
    expect(values.join('\n')).toContain('actions/checkout@v4');
    expect(values.join('\n')).toContain('npm ci');
  });

  it('extracts the same commands a reader would see, not the prose around them', () => {
    const ci = files.find((f) => f.name === 'ci.yml');
    if (!ci) throw new Error('ci.yml missing');
    const text = workflowExecutableText(ci.text);
    expect(text).toContain('npm run build:ts');
    expect(text).toContain('npm run test:dist');
    // ci.yml's comments are long and full of prose; none of it is executable.
    expect(ci.text).toContain('macOS runners bill at a');
    expect(text).not.toContain('macos runners bill at a');
  });

  it('finds no scanner invocation in them, which is why SKILL.md may claim none', () => {
    const all = files.flatMap((f) => workflowExecutableSteps(f.text));
    for (const scanner of ['snyk', 'trivy', 'grype', 'dependabot']) {
      expect({ scanner, invoked: invokesScanner(all, scanner) }).toEqual({ scanner, invoked: false });
    }
    // The rule is not vacuous on these files: what they DO run, it sees.
    expect(invokesScanner(all, 'npm')).toBe(true);
  });
});

describe('the goalpost-guard.yml contract, on synthetic documents', () => {
  // Parsed only, never run. Keeps the contract exercised whether or not the workflow file exists.
  const valid = [
    'jobs:',
    '  goalpost-guard:',
    '    steps:',
    `      - uses: actions/checkout@${'0'.repeat(40)} # v4`,
    '      - name: inspect',
    '        env:',
    '          BASE_SHA: ${{ github.event.pull_request.base.sha }}',
    '          HEAD_SHA: ${{ github.event.pull_request.head.sha }}',
    '        run: |',
    ...GOALPOST_BASE_COPY.map((line) => `          ${line}`),
  ].join('\n');

  it('accepts the expected shape', () => {
    expectGoalpostGuardContract(valid);
  });

  const [, , copy, inspect] = GOALPOST_BASE_COPY;

  it.each([
    ['a tag-pinned checkout', '0'.repeat(40), 'v4', 'checkout-pin'],
    ['an abbreviated SHA', '0'.repeat(40), '0'.repeat(7), 'checkout-pin'],
    ['a different action', 'actions/checkout@', 'example/checkout@', 'checkout-pin'],
    ['an extra step', '    steps:', '    steps:\n      - run: echo extra', 'two-steps'],
    ['an extra switched-off step', '    steps:', '    steps:\n      - if: false\n        run: echo extra', 'two-steps'],
    ['an extra job', 'jobs:', 'jobs:\n  other:\n    steps: []', 'one-job'],
    ['a switched-off inspection step', '      - name: inspect', '      - if: false\n        name: inspect', 'conditional'],
    ['an install command', inspect, `npm ci\n          ${inspect}`, 'no-install'],
    ['Python without -I', 'python3 -I', 'python3', 'script'],
    ['a checker run from the checkout', 'python3 -I "$trusted_guard"', 'python3 -I "$path"', 'script'],
    ['a second Python command', inspect, `${inspect}\n          python3 other.py`, 'script'],
    ['a copy taken from the head commit', '"$BASE_SHA:$path"', '"$HEAD_SHA:$path"', 'script'],
    ['a base SHA bound to the head', 'pull_request.base.sha', 'pull_request.head.sha', 'base-sha'],
    ['a head SHA bound to the base', 'pull_request.head.sha', 'pull_request.base.sha', 'head-sha'],
    ['a reassigned head SHA', inspect, `HEAD_SHA="$BASE_SHA"\n          ${inspect}`, 'script'],
    ['a conditional job', '    steps:', "    if: github.actor == 'example'\n    steps:", 'conditional'],
    ['a conditional inspection step', '      - name: inspect', "      - if: github.actor == 'example'\n        name: inspect", 'conditional'],
    ['a command between the copy and the run', inspect, `echo between\n          ${inspect}`, 'script'],
    ['a command after the run', inspect, `${inspect}\n          echo after`, 'script'],
    ['a reassigned copy path', inspect, `trusted_guard="$path"\n          ${inspect}`, 'script'],
    ['a run before the copy', `${copy}\n          ${inspect}`, `${inspect}\n          ${copy}`, 'script'],
    ['a PATH exported before the copy', copy, `export PATH="$PWD/x:$PATH"\n          ${copy}`, 'script'],
    ['a function shadowing python3', copy, `python3() { :; }\n          ${copy}`, 'script'],
    ['a PATH in the inspection step env', '        env:', '        env:\n          PATH: ./x', 'step-env'],
    ['a job-level env', '    steps:', '    env:\n      PATH: ./x\n    steps:', 'job-env'],
    ['a workflow-level env', 'jobs:', 'env:\n  PATH: ./x\njobs:', 'workflow-env'],
    ['a custom shell on the inspection step', '        run: |', '        shell: bash --rcfile x {0}\n        run: |', 'step-shell'],
    ['a working directory on the inspection step', '        run: |', '        working-directory: x\n        run: |', 'step-shell'],
    ['a pull_request_target trigger', 'jobs:', 'on: pull_request_target\njobs:', 'trigger'],
    ['a workflow-level default shell', 'jobs:', 'defaults:\n  run:\n    shell: bash --rcfile x {0}\njobs:', 'workflow-defaults'],
    ['a job-level default shell', '    steps:', '    defaults:\n      run:\n        shell: bash --rcfile x {0}\n    steps:', 'job-defaults'],
    ['a workflow-level default working directory', 'jobs:', 'defaults:\n  run:\n    working-directory: x\njobs:', 'workflow-defaults'],
    ['a job-level default working directory', '    steps:', '    defaults:\n      run:\n        working-directory: x\n    steps:', 'job-defaults'],
    ['a tolerated job failure', '    steps:', '    continue-on-error: true\n    steps:', 'continue-on-error'],
    ['a tolerated inspection failure', '        run: |', '        continue-on-error: true\n        run: |', 'continue-on-error'],
    ['a tolerated checkout failure', '# v4', '# v4\n        continue-on-error: true', 'continue-on-error'],
    ['an explicit mapping key hiding a tolerated failure', inspect, `${inspect}\n        ? hidden\n        : x\n        continue-on-error: true`, 'unparsed-input'],
    ['a job container', '    steps:', '    container: example/image\n    steps:', 'job-container'],
    ['a job service container', '    steps:', '    services:\n      x:\n        image: example/image\n    steps:', 'job-container'],
    ['an escaped continue-on-error key', '        run: |', '        "continue-on-erro\\x72": true\n        run: |', 'key-syntax'],
    ['an escaped job container key', '    steps:', '    "\\x63ontainer": example/image\n    steps:', 'key-syntax'],
    ['an escaped workflow defaults key', 'jobs:', '"default\\x73":\n  run:\n    shell: bash\njobs:', 'key-syntax'],
  ])('refuses %s', (_label, from, to, code) => {
    const changed = valid.replace(from, to);
    expect(changed).not.toBe(valid);
    expect(() => expectGoalpostGuardContract(changed)).toThrow(`goalpost-guard contract: ${code}`);
  });
});

describe('#897 — the reader is not a YAML parser, and the gate keeps it that way', () => {
  // YAML ends a plain key at the first `: `; this reader ends it at the first
  // `:` of any kind. So the SKILL.md item that broke the 5.12.0 ClawHub
  // publish (#893) is an opaque string here where every real parser reads a
  // one-key mapping — which is why the #897 contract in release-audit-claims
  // reads that frontmatter with js-yaml and not with this. The reader must
  // not be widened to match: the first #897 draft did, and both documents
  // below, opaque on main and refused, became mappings with a collected
  // `run: snyk test` — a refused scanner claim turned permitted. Neither is a
  // workflow GitHub Actions would run (a job id may not contain `:`; a step
  // may not carry an unknown key), so the only correct answer is the one main
  // gives. Pinned so the key rule the gate parses with cannot silently widen.
  it('reads the item that broke the 5.12.0 publish as an opaque string, not the mapping YAML sees', () => {
    const stray = '- https://registry.npmjs.org (via npm subprocess: the dashboard Overview)';
    expect(parseWorkflow(stray)).toEqual({ kind: 'seq', items: [{ kind: 'scalar', value: stray.slice(2) }] });
  });

  const colonJobId = ['jobs:', '  scan:disabled:', '    steps:', '      - run: snyk test'].join('\n');
  const urlFirstKey = [
    'jobs:',
    '  ci:',
    '    steps:',
    '      - https://example.invalid: label',
    '        run: snyk test',
  ].join('\n');

  it.each([
    ['a job id carrying a `:`', colonJobId],
    ['a step whose first key is a URL', urlFirstKey],
  ])('refuses %s exactly as main does: no surface, no scanner', (_label, doc) => {
    const collected = workflowExecutableSteps(doc);
    expect(collected).toEqual([]);
    expect(invokesScanner(collected, 'snyk')).toBe(false);
    expect(workflowExecutableText(doc)).toBe('');
  });
});
