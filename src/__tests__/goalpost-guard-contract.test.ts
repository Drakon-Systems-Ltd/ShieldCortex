import { readFileSync } from 'node:fs';
import { expectGoalpostGuardContract as check } from './support/goalpost-guard-contract';

// Data only. No workflow is dispatched and no script is executed.
const valid = readFileSync(new URL('./fixtures/goalpost-guard.txt', import.meta.url), 'utf8');

it.each([valid, valid.replace(/\n/g, '\r\n')])('accepts the pinned document', doc => check(doc));

it('accepts an equivalent spelling of the same decoded event', () => {
  const spelled = valid.replace('pull_request:', '"pull_request":');
  expect(spelled).not.toBe(valid);
  check(spelled);
});

const rows: [string, string, string][] = [
  ['full comment line', valid + '          # marker\n', 'script'],
  ['comment suffix', valid.replace('pipefail', 'pipefail # marker'), 'script'],
  ['escaped event', valid.replace('pull_request:', '"ma\\x72ker":'), 'trigger'],
  ['aliased event', valid.replace('name: goalpost-guard', 'name: &event marker').replace('pull_request:', '*event :'), 'trigger'],
  ['event substring', valid.replace('pull_request:', 'pull_request_marker:'), 'trigger'],
  ['duplicate', 'name: marker\nname: marker\n' + valid, 'yaml'],
  ['unapproved expression', valid.replace('name: goalpost-guard', 'name: ${{ 0 }}'), 'expression'],
  ['expression in YAML comment', '# ${{ 0 }}\n' + valid, 'expression'],
  ['incorrect binding', valid.replace('base.sha', 'head.sha'), 'binding'],
  // The opening is spelled with a YAML escape, so only the decoded walk can see it.
  ['escaped expression in value', valid.replace('name: goalpost-guard', 'name: "$\\x7b{ 0 }}"'), 'expression'],
  ['escaped expression in key', '"$\\x7b{ 0 }}": marker\n' + valid, 'expression'],
  ['alias reused as value', 'first: &shared\n  key: marker\nsecond: *shared\n' + valid, 'shape'],
  ['second event', valid.replace('on:', 'on:\n  pull_request_marker: {}'), 'trigger'],
];
for (const anchor of ['on:', 'jobs:', 'steps:', '- name:', 'run: |', '--report-only']) {
  rows.push(['CR after ' + anchor, valid.replace(anchor, anchor + '\r# marker'), 'bytes']);
}
for (const byte of ['\u0085', '\u2028', '\u2029']) {
  rows.push(['line separator ' + byte.charCodeAt(0), valid + byte, 'bytes']);
}
it.each(rows)('rejects %s', (_name, doc, code) => {
  expect(doc).not.toBe(valid);
  expect(() => check(doc)).toThrow(new RegExp('^goalpost-guard contract: ' + code + '$'));
});

// Keep each mutation tied to its intended refusal, not just any earlier failure.
const pin = '11d5960a326750d5838078e36cf38b85af677262';
const copy = valid.match(/git show .+/)![0];
const inspect = valid.match(/python3 -I .+/)![0];
const between = valid.slice(valid.indexOf(copy) + copy.length, valid.indexOf(inspect));
const inspection = '      - name:';
const steps = '    steps:';
const trigger = valid.slice(valid.indexOf('on:'), valid.indexOf('permissions:'));
const mutations: [string, string, string, string][] = [
  // #1203: the original 42 structural and script mutations.
  ['a tag-pinned checkout', pin, 'v4', 'checkout-pin'],
  ['an abbreviated SHA', pin, '0'.repeat(7), 'checkout-pin'],
  ['a different action', 'actions/checkout@', 'example/checkout@', 'checkout-pin'],
  ['an extra step', steps, '    steps:\n      - run: echo extra', 'two-steps'],
  ['an extra switched-off step', steps, '    steps:\n      - if: false\n        run: echo extra', 'two-steps'],
  ['an extra job', 'jobs:', 'jobs:\n  other:\n    steps: []', 'one-job'],
  ['a switched-off inspection step', inspection, '      - if: false\n        name:', 'inspection-if'],
  ['an install command', inspect, `npm ci\n          ${inspect}`, 'script'],
  ['Python without -I', 'python3 -I', 'python3', 'script'],
  ['a checker run from the checkout', 'python3 -I "$trusted_guard"', 'python3 -I "$path"', 'script'],
  ['a second Python command', inspect, `${inspect}\n          python3 other.py`, 'script'],
  ['a copy taken from the head commit', '"$BASE_SHA:$path"', '"$HEAD_SHA:$path"', 'script'],
  ['a base SHA bound to the head', 'pull_request.base.sha', 'pull_request.head.sha', 'binding'],
  ['a head SHA bound to the base', 'pull_request.head.sha', 'pull_request.base.sha', 'binding'],
  ['a reassigned head SHA', inspect, `HEAD_SHA="$BASE_SHA"\n          ${inspect}`, 'script'],
  ['a conditional job', steps, "    if: github.actor == 'example'\n    steps:", 'job-if'],
  ['a conditional inspection step', inspection, "      - if: github.actor == 'example'\n        name:", 'inspection-if'],
  ['a command between the copy and the run', inspect, `echo between\n          ${inspect}`, 'script'],
  ['a command after the run', inspect, `${inspect}\n          echo after`, 'script'],
  ['a reassigned copy path', inspect, `trusted_guard="$path"\n          ${inspect}`, 'script'],
  ['a run before the copy', `${copy}${between}${inspect}`, `${inspect}${between}${copy}`, 'script'],
  ['a PATH exported before the copy', copy, `export PATH="$PWD/x:$PATH"\n          ${copy}`, 'script'],
  ['a function shadowing python3', copy, `python3() { :; }\n          ${copy}`, 'script'],
  ['a PATH in the inspection step env', '        env:', '        env:\n          PATH: ./x', 'env-PATH'],
  ['a job-level env', steps, '    env:\n      PATH: ./x\n    steps:', 'job-env'],
  ['a workflow-level env', 'jobs:', 'env:\n  PATH: ./x\njobs:', 'workflow-env'],
  ['a custom shell on the inspection step', 'shell: bash', 'shell: bash --rcfile x {0}', 'step-shell'],
  ['a working directory on the inspection step', '        run: |', '        working-directory: x\n        run: |', 'inspection-working-directory'],
  ['a pull_request_target trigger', trigger, 'on: pull_request_target\n', 'trigger'],
  ['a workflow-level default shell', 'jobs:', 'defaults:\n  run:\n    shell: bash --rcfile x {0}\njobs:', 'workflow-defaults'],
  ['a job-level default shell', steps, '    defaults:\n      run:\n        shell: bash --rcfile x {0}\n    steps:', 'job-defaults'],
  ['a workflow-level default working directory', 'jobs:', 'defaults:\n  run:\n    working-directory: x\njobs:', 'workflow-defaults'],
  ['a job-level default working directory', steps, '    defaults:\n      run:\n        working-directory: x\n    steps:', 'job-defaults'],
  ['a tolerated job failure', steps, '    continue-on-error: true\n    steps:', 'job-continue-on-error'],
  ['a tolerated inspection failure', '        run: |', '        continue-on-error: true\n        run: |', 'inspection-continue-on-error'],
  ['a tolerated checkout failure', '# v4', '# v4\n        continue-on-error: true', 'checkout-continue-on-error'],
  ['an explicit mapping key hiding a tolerated failure', inspect, `${inspect}\n        ? hidden\n        : x\n        continue-on-error: true`, 'inspection-hidden'],
  ['a job container', steps, '    container: example/image\n    steps:', 'job-container'],
  ['a job service container', steps, '    services:\n      x:\n        image: example/image\n    steps:', 'job-services'],
  ['an escaped continue-on-error key', '        run: |', '        "continue-on-erro\\x72": true\n        run: |', 'inspection-continue-on-error'],
  ['an escaped job container key', steps, '    "\\x63ontainer": example/image\n    steps:', 'job-container'],
  ['an escaped workflow defaults key', 'jobs:', '"default\\x73":\n  run:\n    shell: bash\njobs:', 'workflow-defaults'],
  // Actual blocker shapes, including expressions in literal shell comments.
  ['PR body in run comment', copy, '# ${{ github.event.pull_request.body }}\n          ' + copy, 'expression'],
  ['trailing run expression', 'pipefail', 'pipefail # ${{ 0 }}', 'expression'],
  ['PR body in YAML comment', '# v4', '# ${{ github.event.pull_request.body }}', 'expression'],
  ['encoded expression in run', valid.slice(valid.indexOf('run: |')), 'run: "$\\x7b{ 0 }}"\n', 'expression'],
  ['CR hiding a failure override', 'branch\'s guard', "branch's guard #\r        continue-on-error: true", 'bytes'],
  ['CR hiding shell', 'branch\'s guard', "branch's guard #\r        shell: sh", 'bytes'],
  ['CR hiding if', 'branch\'s guard', "branch's guard #\r        if: false", 'bytes'],
  ['CR hiding env', '  goalpost-guard:', '  goalpost-guard: #\r    env: {PATH: x}', 'bytes'],
  ['CR hiding checkout override', '# v4', '# v4\r        continue-on-error: true', 'bytes'],
  ['CR hiding exit', 'pipefail', 'pipefail #\r          exit 0', 'bytes'],
  ['escaped target key', 'pull_request:', '"pull_request_\\x74arget":', 'trigger'],
  ['escaped target scalar', trigger, 'on: "pull_request_\\x74arget"\n', 'trigger'],
  ['aliased target', trigger, 'event: &target pull_request_target\non: *target\n', 'trigger'],

  ['direct expression in run', 'pipefail', 'pipefail\n          echo ${{ github.event.pull_request.body }}', 'expression'],
  ['alternative PR body spelling', 'PR_BODY: ${{ github.event.pull_request.body }}', 'PR_BODY: "${{ github.event.pull_request.body }}"', 'expression'],
  ['another base branch', '[main]', '[main, other]', 'branches'],
  ['missing event type', 'opened, ', '', 'types'],
  ['extra trigger filter', 'branches:', 'paths: [docs]\n    branches:', 'pull-request-paths'],
  ['write permission', 'contents: read', 'contents: write', 'contents'],
  ['additional permission', 'contents: read', 'contents: read\n  actions: read', 'permissions-actions'],
  ['a different runner', 'ubuntu-latest', 'self-hosted', 'runner'],
  ['different timeout', 'timeout-minutes: 5', 'timeout-minutes: 6', 'timeout'],
  // Each decodes to the text 5 under FAILSAFE_SCHEMA, but is not the number 5.
  ['double-quoted timeout', 'timeout-minutes: 5', 'timeout-minutes: "5"', 'timeout-number'],
  ['single-quoted timeout', 'timeout-minutes: 5', "timeout-minutes: '5'", 'timeout-number'],
  ['string-tagged timeout', 'timeout-minutes: 5', 'timeout-minutes: !!str 5', 'timeout-number'],
  ['untyped-tag timeout', 'timeout-minutes: 5', 'timeout-minutes: ! 5', 'timeout-number'],
  ['block scalar timeout', 'timeout-minutes: 5', 'timeout-minutes: |-\n      5', 'timeout-number'],
  ['unknown workflow key', 'jobs:', 'extra: x\njobs:', 'workflow-extra'],
  ['unknown job key', steps, '    extra: x\n    steps:', 'job-extra'],
  ['checkout condition', '# v4', '# v4\n        if: false', 'checkout-if'],
  ['checkout env', '# v4', '# v4\n        env: {PATH: x}', 'checkout-env'],
  ['checkout ref', 'with:', 'with:\n          ref: main', 'inputs-ref'],
  ['shallow checkout', 'fetch-depth: 0', 'fetch-depth: 1', 'depth'],
  ['credential persistence', 'persist-credentials: false', 'persist-credentials: true', 'credentials'],
  ['missing shell', '        shell: bash\n', '', 'inspection-keys'],
  ['unknown inspection key', 'shell:', 'extra: x\n        shell:', 'inspection-extra'],
  ['branch bootstrap', 'env:', 'env:\n          HEAD_BRANCH: x', 'env-HEAD_BRANCH'],
  ['repository bootstrap', 'env:', 'env:\n          HEAD_REPO: x', 'env-HEAD_REPO'],
  ['wrong body', 'pull_request.body', 'pull_request.title', 'binding'],
  ['missing body', '          PR_BODY: ${{ github.event.pull_request.body }}\n', '', 'binding'],
  ['changed script comment', '# NOTE:', '# DIFFERENT:', 'script'],
  ['stripped final newline', 'run: |', 'run: |-', 'script'],
  ['old four-line script', valid.slice(valid.indexOf('          set -euo')), [
    '          path=.github/goalpost-guard/goalpost_guard.py',
    '          trusted_guard="$RUNNER_TEMP/goalpost_guard.py"',
    '          git show "$BASE_SHA:$path" > "$trusted_guard"',
    '          python3 -I "$trusted_guard" "$BASE_SHA" "$HEAD_SHA" --report-only',
  ].join('\n') + '\n', 'script'],
  ['no strict mode', '          set -euo pipefail\n', '', 'script'],
];
it.each(mutations)('refuses %s', (_label, from, to, code) => {
  const changed = valid.replace(from, () => to);
  expect(changed).not.toBe(valid);
  expect(() => check(changed)).toThrow(new Error('goalpost-guard contract: ' + code));
});
