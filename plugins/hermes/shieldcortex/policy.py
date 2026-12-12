"""
Map a ShieldCortex Verdict to a Hermes hook decision.

Hermes `pre_tool_call` blocks by returning ``{"action": "block", "message": ...}``
(first block wins) and allows by returning ``None``.

Posture (v4.47.2): ENFORCE by default. `resolve_enforce` resolves the gate's
posture from config/env — enforcing unless an operator explicitly opts out
(`SHIELDCORTEX_ENFORCE=0` / false / no / off / advisory). `enforce=False` still
means warn-only, so a deployment that wants to watch what *would* be blocked can
opt back into advisory without touching the fail-open behaviour.
"""
from __future__ import annotations

try:
    from .sc_client import SELF_PROTECTION_SIGNALS, ActionGuardVerdict, Verdict  # as a Hermes package
except ImportError:  # pragma: no cover - standalone (tests add the package dir to sys.path)
    from sc_client import SELF_PROTECTION_SIGNALS, ActionGuardVerdict, Verdict


# v4.47.2: the gate ENFORCES by default. Only an explicit opt-out disables it —
# so an operator can drop back to advisory (warn-only) with SHIELDCORTEX_ENFORCE=0
# (or false/no/off/advisory) without changing the fail-open behaviour.
_ENFORCE_OPTOUT = frozenset({"0", "false", "no", "off", "advisory"})


def resolve_enforce(value: str | None) -> bool:
    """Resolve the enforce posture from a config/env string.

    Default (unset / blank / unknown) → ``True`` (enforce). Returns ``False``
    only for an explicit opt-out word, so garbage never silently downgrades a
    deployment to advisory.
    """
    return (value or "").strip().lower() not in _ENFORCE_OPTOUT


def tool_call_decision(
    verdict: Verdict,
    *,
    enforce: bool = False,
    quarantine_blocks: bool = True,
    fallback_blocked: bool = False,
    fallback_dangerous: bool = False,
    fallback_unscanned: bool = False,
    fallback_oversize: bool = False,
):
    """Return a Hermes block dict, or ``None`` to allow.

    - Scanner down (issue #59/WS2): fails CLOSED via the dependency-free
      fallback, mirroring the OpenClaw interceptor + Claude Code hook:
        * ``fallback_blocked`` (catastrophic) → block, ALWAYS (ignores advisory
          mode — the hard-block tier).
        * ``fallback_unscanned`` (the fallback surface is longer than the
          fallback scan reads) → block, ALWAYS: fail closed when the guard
          cannot read the complete fallback surface, since the catastrophic
          tier cannot be verified.
        * ``fallback_oversize`` (longer than the dangerous scan reads, so
          counted as dangerous unscanned) → block when enforcing, with a
          size-limit reason rather than "matched a dangerous pattern".
        * ``fallback_dangerous`` → block when enforcing; ``enforce=False`` opts
          this tier down to advisory (allow + caller logs gate_degraded).
        * neither → fail open — a down scanner must not wedge an agent doing
          normal work.
    - Advisory: ``enforce=False`` never blocks (warn mode) — except the
      catastrophic fallback above.
    - BLOCK always blocks (when enforcing); QUARANTINE blocks iff ``quarantine_blocks``.
    """
    if not verdict.available:
        if fallback_blocked:
            return {
                "action": "block",
                "message": (
                    "ShieldCortex blocked this action — scanner unreachable and the "
                    "fallback scan matched a catastrophic pattern (failing closed)"
                ),
            }
        if fallback_unscanned:
            return {
                "action": "block",
                "message": (
                    "ShieldCortex blocked this action — scanner unreachable and the "
                    "request is longer than the fallback scan reads (failing closed: "
                    "the guard cannot read the complete fallback surface). Restore the "
                    "scanner or submit a smaller task"
                ),
            }
        if fallback_oversize and enforce:
            return {
                "action": "block",
                "message": (
                    "ShieldCortex blocked this action — scanner unreachable and the "
                    "request is over the size limit for the outage scan (no pattern "
                    "matched; it is longer than that scan reads). Restore the scanner "
                    "or submit a smaller task"
                ),
            }
        if fallback_dangerous and enforce:
            return {
                "action": "block",
                "message": (
                    "ShieldCortex blocked this action — scanner unreachable and the "
                    "fallback scan matched a dangerous pattern (failing closed; "
                    "set SHIELDCORTEX_ENFORCE=0 for advisory)"
                ),
            }
        return None  # scanner down, no fallback match (or advisory) -> never wedge the agent
    if not enforce:
        return None  # warn mode: caller logs, action proceeds
    should_block = verdict.result == "BLOCK" or (quarantine_blocks and verdict.result == "QUARANTINE")
    if not should_block:
        return None
    detail = verdict.reason or (", ".join(verdict.threats) if verdict.threats else "policy violation")
    return {"action": "block", "message": f"ShieldCortex blocked this action — {detail}"}


def action_guard_decision(
    verdict: ActionGuardVerdict,
    *,
    enforce: bool = True,
    fallback_blocked: bool = False,
    fallback_dangerous: bool = False,
    fallback_self_protected: bool = False,
    fallback_unscanned: bool = False,
    fallback_oversize: bool = False,
):
    """Map an Action Guard verdict to a Hermes hook decision.

    Hermes has no approval prompt. ``require_approval`` therefore becomes a
    block when enforcing (same unattended fail-closed the OpenClaw interceptor
    already applies). ``allow`` is None. Scanner-down uses the same fallback
    contract as :func:`tool_call_decision`.

    #509 R4-1: a verdict (or outage-scan match) on the guard self-protection
    floor — ``SELF_PROTECTION_SIGNALS`` — blocks even when ``enforce=False``.
    """
    if not verdict.available:
        if fallback_self_protected:
            return {
                "action": "block",
                "message": (
                    "ShieldCortex blocked this action — scanner unreachable and the "
                    "call touches the guard's own state or config (never advisory)"
                ),
            }
        return tool_call_decision(
            Verdict("ERROR", [], verdict.reason, available=False),
            enforce=enforce,
            fallback_blocked=fallback_blocked,
            fallback_dangerous=fallback_dangerous,
            fallback_unscanned=fallback_unscanned,
            fallback_oversize=fallback_oversize,
        )
    if verdict.decision == "block":
        detail = verdict.reason or "policy violation"
        return {"action": "block", "message": f"ShieldCortex blocked this action — {detail}"}
    self_protected = any(s in SELF_PROTECTION_SIGNALS for s in verdict.signals)
    if verdict.decision == "require_approval" and (enforce or self_protected):
        detail = verdict.reason or "requires approval"
        return {"action": "block", "message": f"ShieldCortex blocked this action — {detail}"}
    return None
