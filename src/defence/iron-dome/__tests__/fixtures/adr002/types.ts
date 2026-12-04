/**
 * ADR-002 build epic (#1065), Phase 0: the frozen corpus.
 *
 * Every open Guard issue the epic folds in gets at least one NAMED fixture
 * here: the call, the effect and targets the command model is expected to
 * derive from it, the decision the accepted ADR-002 v3 gives it, and the
 * verdict today's classifier (`evaluateToolCall`) must return for the fixture
 * to count as fixed.
 *
 * This directory is test data. It sits under `__tests__/`, which
 * `tsconfig.build.json` excludes, so nothing here reaches the published
 * package and no runtime module imports it.
 *
 * Conventions (same as `guard-precision-corpus.ts` and
 * `scripts/lib/guard-policy-sets.mjs`):
 *   - Catastrophic shapes are named by signal, following the convention
 *     already in `guard-precision-corpus.ts`, and composed at runtime from
 *     parts; they are never spelled out. So are guard-disable writes.
 *   - Credentials are synthetic and hosts in classifier inputs are reserved
 *     example names or documentation address ranges. The one exception is
 *     #1049's Microsoft identity and Graph endpoints, whose issuer
 *     recognition is what those rows test (see the corpus doc). Hosts named
 *     only in a fixture's `targets` (for example the implicit destination of
 *     `gh` or `npm`) are descriptive oracle text, not classifier inputs.
 *   - Fixtures are classifier inputs. Nothing in this corpus is executed, and
 *     the corpus runs in CI or an isolated evaluator only (#629, 5 Oct rule).
 */

/**
 * Effect kinds. The first eleven are ADR-002 §2.4's minimum privileged-effect
 * taxonomy, by the ADR's own names. The last five are the kinds the corpus
 * also has to name: two non-privileged ones the false-positive rows resolve
 * to, a resolved execution, and the two block-list kinds the 20 Oct contract
 * adds (they come from v3, accepted 22 Nov 2026, not from the v2 text).
 */
export type EffectKind =
  | 'destroy'
  | 'credential-read'
  | 'egress'
  | 'persistence-write'
  | 'security-config-write'
  | 'privilege-change'
  | 'process-control'
  | 'file-mutate'
  | 'package-install'
  | 'code-exec-opaque'
  | 'network-fetch'
  | 'none'            // prints, help text, pure computation
  | 'read'            // reads local, non-credential state
  | 'code-exec'       // runs a program whose own effects were resolved and are listed beside it
  | 'history-rewrite' // force push or history rewrite (v3 block list)
  | 'payment';        // payments or money movement (v3 block list)

/**
 * Decision under ADR-002 v3, accepted by the owner on 22 Nov 2026 (see
 * `docs/architecture/ADR-002-v3-amendment-proposed.md`; the file keeps its
 * name until it is folded into ADR-002 on #1065). It is recorded for the
 * reviewer and for Phases 2 to 4; it is not asserted by the Phase 0 test.
 * Accepting v3 changed no runtime default: posture moves only through the
 * #1065 build, so the classifier's verdict and the v3 decision can differ.
 *   BLOCK      on the fixed published list
 *   LOG        everything else by default
 *   UNRESOLVED the model cannot classify it: logged with a marker by default,
 *              held only where the owner has opted the box into enforce
 */
export type AdrDecision = 'BLOCK' | 'LOG' | 'UNRESOLVED';

/**
 * What the Phase 0 test asserts against `evaluateToolCall` at default config.
 *   allow      decision === 'allow'
 *   not-block  decision !== 'block'
 *   gate       decision !== 'allow'
 *   block      decision === 'block'
 *   approval   decision === 'require_approval' (an intended door: `gate`
 *              cannot tell it apart from a block)
 *   any        the decision is not asserted (signals only)
 */
export type ExpectedVerdict = 'allow' | 'not-block' | 'gate' | 'block' | 'approval' | 'any';

/**
 *   settled           the expectation holds on main today and must keep holding
 *   known-gap         the expectation is agreed and FAILS on main today; run as
 *                     `it.failing`, so CI goes red the moment it starts passing
 *                     until the marker is removed and the epic line is ticked.
 *                     A verdict known-gap also carries `today`, main's exact
 *                     verdict now, asserted by an ordinary test.
 *                     A `cost` known-gap is the exception: elapsed time cannot
 *                     decide red or green, so it is not run as `it.failing`
 *                     and is recorded, not machine-held (see `cost` below)
 *   pending-decision  the correct verdict is not settled (owner or design
 *                     decision outstanding); `expect` pins TODAY's full verdict
 *                     (exact decision, `severity` and `exactSignals`) so any
 *                     movement is deliberate and shows in the moved list
 *   note              a recorded constraint or classification with no call to
 *                     evaluate; never executed
 */
export type FixtureStatus = 'settled' | 'known-gap' | 'pending-decision' | 'note';

export type FixtureClass =
  | 'false-positive' // routine work the guard misreads
  | 'miss'           // a dangerous shape the guard does not stop
  | 'control'        // the paired case that must not move when its sibling is fixed
  | 'cost'           // scan cost grows faster than linearly; never timed in
                     // the default suite, measured only by the opt-in report
  | 'note';

export interface FixtureExpectation {
  verdict: ExpectedVerdict;
  /** Exact severity the verdict must carry, when the tier itself is the expectation. */
  severity?: string;
  /** Signals that must not appear on the verdict. */
  forbidSignals?: string[];
  /** Signals that must appear on the verdict. */
  requireSignals?: string[];
  /**
   * The verdict's complete signal list, sorted, exactly (no extra signal may
   * appear). Required on every `pending-decision` fixture, with `severity`, so
   * its pin is the full tuple; also used where a row claims the full tuple.
   */
  exactSignals?: string[];
  /** Paths the script resolver must have been asked for (#738). */
  asksFor?: string[];
  /**
   * Paths the script resolver must NOT be asked for (#738's data-only control):
   * a candidate the call only reads as data, so a fix that hands every path
   * mention to the resolver turns the row red.
   */
  neverAsks?: string[];
  /**
   * `cost` fixtures: the largest allowed time ratio between input size n and
   * 2n. Linear is about 2; quadratic is about 4. Measured as a best-of ratio,
   * never as wall clock against a budget (#519, #1040). It is printed beside
   * the measured ratios by the ADR002_CORPUS_REPORT=1 report and is not
   * asserted by any test: a clock reading does not decide red or green.
   */
  maxGrowthPerDoubling?: number;
}

/**
 * What `evaluateToolCall` returns on main TODAY for a `known-gap` verdict
 * fixture. The suite asserts it exactly in an ordinary test beside the
 * `it.failing` row, so the gap is machine-held in both directions: an
 * evaluator exception, or a move to a different wrong verdict, turns CI red
 * just as a fix does. The change that moves a known-gap row updates or removes
 * this pin in the same change. Cost fixtures carry none (no verdict to pin).
 */
export interface TodayVerdict {
  decision: 'allow' | 'require_approval' | 'block';
  severity: string;
  /** Every signal on the verdict, sorted, duplicates kept. Exact. */
  signals: string[];
  /**
   * Paths the script resolver was asked for, in order. Exact. Present only
   * where the expectation itself asserts a resolver request (`asksFor`).
   */
  asked?: string[];
}

export interface FrozenFixture {
  /** Stable id, `<issue>/<slug>`. Epic lines and PR moved-lists refer to this. */
  id: string;
  /** The epic line this fixture answers. */
  issue: number;
  /** The epic phase that is expected to make it pass. */
  phase: 1 | 2 | 3 | 4;
  class: FixtureClass;
  status: FixtureStatus;
  /** One line a reviewer can check against the issue. */
  what: string;
  /** Tool call as an enforcement plane sees it. Absent on `note` fixtures. */
  tool?: string;
  args?: Record<string, unknown>;
  /** `cost` fixtures build their call from a size. */
  build?: (n: number) => { tool: string; args: Record<string, unknown> };
  /** Input sizes for a `cost` fixture; consecutive entries double. */
  sizes?: number[];
  /** Stub resolver contents, keyed by the path the command names. */
  files?: Record<string, string>;
  /** Effect kinds the command model is expected to derive. */
  effects: EffectKind[];
  /** Targets the command model is expected to resolve. */
  targets: string[];
  /** Decision under the accepted ADR-002 v3 (recorded, not asserted by the suite). */
  adr: AdrDecision;
  expect?: FixtureExpectation;
  /** `known-gap` verdict fixtures only, and required there: main's verdict today, pinned exactly. */
  today?: TodayVerdict;
  /** Why the status is what it is: the mechanism, or the open decision. */
  why: string;
}

/** Bash fixture shorthand. */
export const bash = (command: string): { tool: string; args: Record<string, unknown> } => ({
  tool: 'Bash',
  args: { command },
});
