# Production audit waivers

`npm audit --omit=dev` is the release gate for ShieldCortex (#466). Every
advisory it reports must either be **fixed** or **appear below with a reason**.
There is no third option, and "we'll look at it later" is not a reason.

`npm run audit:release` reads this file, applies the waivers by exact advisory
ID, and exits non-zero if anything else is outstanding — so a waiver has to be
written down here before the gate will go green, and the gate re-checks the
expiry date on every run.

## How a waiver is applied

The machine-readable block at the bottom of this file is the only thing the
script reads. Each waiver names **exact npm advisory IDs**; nothing is waived
by package name, severity, or wildcard.

`npm audit --json` also emits a node for each *dependent* of a vulnerable
package (for example `@huggingface/transformers`, whose `via` is just
`["sharp"]` and which carries no advisory ID of its own). Those nodes are
waived transitively: a node with no advisory IDs of its own is waived only if
every package it derives from is itself fully waived. A brand-new advisory
filed directly against `@huggingface/transformers` would therefore still fail
the gate.

## Active waivers

None. `npm audit --omit=dev` reports nothing to waive.

## Retired waivers

- **SC-WAIVER-466-sharp** (`1124066` GHSA-f88m-g3jw-g9cj, `1193725` GHSA-rgj7-g3m4-5g8c, `1241331` GHSA-wq5f-xc86-pv6w; high ×3, `sharp` libvips/libheif/librsvg image-decoder advisories) was retired on 2026-12-02, ten days before its 2026-12-12 expiry, by its own first trigger: ShieldCortex moved its optional dependency to `@huggingface/transformers@^4.3.2`, which declares `sharp: ^0.35.4` and resolves the patched `sharp@0.35.6`. No vulnerable `0.34.x` copy remains in the lockfile (a release-claims test pins every `sharp` copy at `>= 0.35.5`), and `npm audit --omit=dev` reports 0 advisories. The same bump moves `onnxruntime-node` 1.21.0 → 1.30.0, whose postinstall no longer depends on `tar` (#1201). Embedding parity was measured before retiring: all-MiniLM-L6-v2 fp32 vectors from 4.3.2 match 3.8.1 at cosine 1.000000000 (max abs diff < 3e-7) on an existing 3.8.1 model cache with the network cut, and 4.3.2 wrote nothing new into that cache.
- **SC-WAIVER-639-sprintf-js** (`1241202`, GHSA-hp3w-g68c-fv3c, `sprintf-js` precision denial of service) was retired in #901 on 2026-10-23, after GitHub withdrew the advisory on 2026-10-22 (`withdrawn_at` 2026-10-22T19:21:04Z), so `npm audit --omit=dev` no longer reports it and there is nothing left to waive. At the time, `sprintf-js@1.1.3` was still installed through the optional Transformers chain (under `roarr`). Since the Transformers 4.3.2 move (#1201) that production copy is gone: the only `sprintf-js` left in the lockfile is the dev-only `1.0.3` under `argparse`. The release gate audits production dependencies only (`npm audit --omit=dev`), so a new `sprintf-js` advisory would be assessed afresh only if `sprintf-js` returns to the production dependency tree.

## Waiver records

<!-- Machine-readable. Parsed by scripts/lab/audit-report.mjs. Keep in sync
     with the prose above; the script checks IDs and dates, not English. -->

```json audit-waivers
{
  "waivers": []
}
```
