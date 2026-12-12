import { expectGoalpostGuardContract as check } from './support/goalpost-guard-contract';

// Data only. No workflow is dispatched and no script is executed.
const valid = `on:
  pull_request: {}
jobs:
  goalpost-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
      - env:
          BASE_SHA: \${{ github.event.pull_request.base.sha }}
          HEAD_SHA: \${{ github.event.pull_request.head.sha }}
        run: |
          path=.github/goalpost-guard/goalpost_guard.py
          trusted_guard="$RUNNER_TEMP/goalpost_guard.py"
          git show "$BASE_SHA:$path" > "$trusted_guard"
          python3 -I "$trusted_guard" "$BASE_SHA" "$HEAD_SHA" --report-only
`;

it.each([valid, valid.replace(/\n/g, '\r\n')])('accepts the pinned document', doc => check(doc));

it('accepts an equivalent spelling of the same decoded event', () => {
  const spelled = valid.replace('pull_request:', '"pull_request":');
  expect(spelled).not.toBe(valid);
  check(spelled);
});

const rows: [string, string, string][] = [
  ['full comment line', valid + '          # marker\n', 'script'],
  ['comment suffix', valid.replace('--report-only', '--report-only # marker'), 'script'],
  ['escaped event', valid.replace('pull_request:', '"ma\\x72ker":'), 'trigger'],
  ['aliased event', 'name: &event marker\n' + valid.replace('pull_request:', '*event :'), 'trigger'],
  ['event substring', valid.replace('pull_request:', 'pull_request_marker:'), 'trigger'],
  ['duplicate', 'name: marker\nname: marker\n' + valid, 'yaml'],
  ['unapproved expression', 'name: ${{ 0 }}\n' + valid, 'expression'],
  ['expression in YAML comment', '# ${{ 0 }}\n' + valid, 'expression'],
  ['incorrect binding', valid.replace('base.sha', 'head.sha'), 'binding'],
  // The opening is spelled with a YAML escape, so only the decoded walk can see it.
  ['escaped expression in value', 'name: "$\\x7b{ 0 }}"\n' + valid, 'expression'],
  ['escaped expression in key', '"$\\x7b{ 0 }}": marker\n' + valid, 'expression'],
  ['alias reused as value', 'first: &shared\n  key: marker\nsecond: *shared\n' + valid, 'shape'],
  ['second event', valid.replace('pull_request: {}', 'pull_request: {}\n  pull_request_marker: {}'), 'trigger'],
];
for (const anchor of ['on:', 'jobs:', 'steps:', '- env:', 'run: |', '--report-only']) {
  rows.push(['CR after ' + anchor, valid.replace(anchor, anchor + '\r# marker'), 'bytes']);
}
for (const byte of ['\u0085', '\u2028']) {
  rows.push(['line separator ' + byte.charCodeAt(0), valid + byte, 'bytes']);
}
it.each(rows)('rejects %s', (_name, doc, code) => {
  expect(doc).not.toBe(valid);
  expect(() => check(doc)).toThrow(new RegExp('^goalpost-guard contract: ' + code + '$'));
});
