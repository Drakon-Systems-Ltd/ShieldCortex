"""
ShieldCortex — Hermes plugin.

Routes Hermes tool calls through ShieldCortex's Action Guard via the
`pre_tool_call` hook (Hermes' real, block-capable interceptor). The heavy logic
lives in `sc_client` (REST call to `POST /api/v1/action-guard`) and `policy`
(verdict → decision) and is unit-tested standalone; this module is thin glue
around `register(ctx)`, the Hermes plugin entrypoint.

Posture: ENFORCE by default (v4.47.2). The gate blocks Action Guard
`block` / `require_approval` verdicts out of the box; set env
`SHIELDCORTEX_ENFORCE=0` (or false/no/off/advisory) to drop `require_approval`
back to advisory (warn-only). Catastrophic `block` still denies. Fail-open on
an unreachable scanner is unchanged — a down scanner never wedges the agent.

Phase 1 (this): pre_tool_call gate. Phase 2: transform_tool_result/terminal
scrubbing, pre_llm_call recall context, pre_approval_request → Overseer Guard,
and a `memory/shieldcortex` MemoryProvider guarding `on_memory_write`.
"""
import json
import logging
import os

try:
    from .sc_client import (
        evaluate_tool_call,
        fallback_catastrophic_match,
        fallback_dangerous_match,
        fallback_over_dangerous_cap,
        fallback_self_protection_match,
        fallback_surface,
        fallback_surface_complete,
        fallback_write_target_match,
    )
    from .policy import action_guard_decision, resolve_enforce
    from .shadow import detect_shadow, shadow_error_line
except ImportError:  # pragma: no cover - standalone import
    from sc_client import (
        evaluate_tool_call,
        fallback_catastrophic_match,
        fallback_dangerous_match,
        fallback_over_dangerous_cap,
        fallback_self_protection_match,
        fallback_surface,
        fallback_surface_complete,
        fallback_write_target_match,
    )
    from policy import action_guard_decision, resolve_enforce
    from shadow import detect_shadow, shadow_error_line

# #613 process-side posture self-report. Optional by construction: a copy of
# the package without posture.py, or one that fails to import it, still
# registers the gate exactly as before.
try:
    from . import posture as _posture
except Exception:  # pragma: no cover - standalone import or partial copy
    try:
        import posture as _posture  # type: ignore[no-redef]
    except Exception:
        _posture = None

log = logging.getLogger("shieldcortex.hermes")


def _audit_gate_degraded(tool_name: str, reason: str, denied: bool) -> None:
    """Best-effort `gate_degraded` audit breadcrumb (issue #59).

    Appends to the same ~/.shieldcortex/audit/realtime-*.jsonl stream the
    OpenClaw plugin and Claude Code hook write, so "could not scan" is
    distinguishable from "scanned & allowed" in one unified trail. Never
    raises — an unwritable sink must not affect the gate decision (it is
    logged loudly by the caller's warning either way).
    """
    try:
        from datetime import datetime, timezone

        audit_dir = os.path.expanduser("~/.shieldcortex/audit")
        os.makedirs(audit_dir, exist_ok=True)
        now = datetime.now(timezone.utc)
        entry = {
            "type": "intercept",
            "origin": "hermes-plugin",
            "tool": tool_name,
            "severity": "critical" if denied else "medium",
            "firewallResult": "ACTION_GUARD",
            "threats": ["fallback-scan"] if denied else [],
            "anomalyScore": 1 if denied else 0.5,
            "trustScore": 0,
            "sensitivityLevel": "INTERNAL",
            "fragmentationScore": None,
            "pipelineDurationMs": 0,
            "preview": f"gate_degraded: {reason}"[:200],
            "ts": now.isoformat(),
            "action": "gate_degraded",
            "outcome": "failure_denied" if denied else "failure_allowed",
        }
        path = os.path.join(audit_dir, f"realtime-{now.date().isoformat()}.jsonl")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except Exception as exc:  # pragma: no cover - defensive
        log.warning("[shieldcortex] audit sink unwritable, gate_degraded entry DROPPED: %s", exc)


def _enforce_default() -> bool:
    # v4.47.2: ENFORCE by default. Opt out with SHIELDCORTEX_ENFORCE=0
    # (or false/no/off/advisory). Fail-open on an unreachable scanner is
    # unchanged and lives in policy.tool_call_decision.
    return resolve_enforce(os.environ.get("SHIELDCORTEX_ENFORCE"))


def _package_dir():
    """The directory DISCOVERY loaded this package from (#569).

    Deliberately never resolves symlinks. Hermes loads a directory plugin with
    `spec_from_file_location(..., submodule_search_locations=[str(plugin_dir)])`
    where `plugin_dir` is the unresolved child of `plugins/` it discovered, so
    `__spec__.submodule_search_locations[0]` is exactly the path that won
    discovery. `realpath()` would hand back the link's target instead: for
    `plugins/shieldcortex.bak-x -> /srv/sc-old` the shadow check would be handed
    `/srv/sc-old`, whose parent is not a `plugins/` root, and the one case this
    diagnostic exists for would produce no warning at all — the failure the
    review found in the sibling Ekho plugin.

    `abspath` (which only normalises, never resolves) of `dirname(__file__)` is
    the fallback for a loader that records no search locations.
    """
    locations = getattr(__spec__, "submodule_search_locations", None) if __spec__ else None
    if locations:
        try:
            return os.path.abspath(next(iter(locations)))
        except Exception:  # pragma: no cover - defensive
            pass
    return os.path.abspath(os.path.dirname(__file__))


def _log_shadow_warning():
    """#569: one ERROR line when another copy of this plugin is on disk.

    Hermes keys plugins on the manifest `name:` and lets the last directory in
    sorted order win silently, so `plugins/shieldcortex.bak-<ts>/` beside
    `plugins/shieldcortex/` means an upgrade installs new bytes and the gateway
    keeps running the old ones. Whichever copy is executing is by definition
    the winner, so start-up is the one moment this can be said with certainty.

    ERROR is the only level here, because a report is now only ever produced
    from Hermes' own discovery: the gateway is demonstrably not running the
    installed code. Where that discovery is unavailable `detect_shadow` logs
    one DEBUG line and returns nothing at all — no verdict, and nothing that
    looks like one (#569 r4).

    Never raises: a diagnostic must not be able to stop the gate registering.
    """
    try:
        line = shadow_error_line(detect_shadow(_package_dir()))
        if line:
            log.error("%s", line)
    except Exception:  # pragma: no cover - defensive
        pass


def _make_reporter(enforce):
    """#613: the posture reporter, or None. Never raises."""
    try:
        return _posture.Reporter(enforce) if _posture is not None else None
    except Exception:  # pragma: no cover - defensive
        return None


def _report_call(reporter, tool_name, verdict, decision):
    """#613: record scanner state and blocked actions. Never raises, returns
    nothing — the decision has already been taken and is returned unchanged."""
    if reporter is None:
        return
    try:
        available = bool(getattr(verdict, "available", False))
        reporter.write(
            scanner="available" if available else "degraded",
            denial=decision is not None,
            tool_name=tool_name,
            reason=None if available else "scanner-unreachable",
        )
    except Exception:  # pragma: no cover - defensive
        pass


def register(ctx):
    """Hermes plugin entrypoint — registers the pre_tool_call gate."""
    _log_shadow_warning()
    enforce = _enforce_default()
    reporter = _make_reporter(enforce)

    def pre_tool_call(tool_name, args, task_id=None, **_kw):
        tool_args = args if isinstance(args, dict) else {}
        verdict = evaluate_tool_call(tool_name, tool_args)
        # Issue #59/WS2: scanner unreachable no longer means blanket fail-open.
        # The dependency-free fallback scan (raw exec surface, not the JSON blob)
        # denies self-protection and catastrophic shapes always, and dangerous
        # shapes when enforcing; everything else still fails open — loudly, as
        # gate_degraded. A fallback surface longer than the fallback scan reads
        # is denied in every posture: fail closed when the guard cannot read the
        # complete fallback surface.
        fallback_blocked = False
        fallback_dangerous = False
        fallback_self_protected = False
        fallback_unscanned = False
        fallback_oversize = False
        if not verdict.available:
            surface = fallback_surface(tool_args)
            fallback_unscanned = not fallback_surface_complete(tool_args)
            fallback_oversize = fallback_over_dangerous_cap(surface)
            fallback_blocked = fallback_catastrophic_match(surface)
            fallback_dangerous = fallback_dangerous_match(surface) or bool(
                fallback_write_target_match(tool_name, tool_args)  # #505: tool-write target gate
            )
            # #509 R4-1: guard state/config is never advisory.
            fallback_self_protected = fallback_self_protection_match(surface, tool_name)
            denied = fallback_blocked or fallback_self_protected or fallback_unscanned or (fallback_dangerous and enforce)
            _audit_gate_degraded(tool_name, verdict.reason, denied)
        fallback_denies = fallback_blocked or fallback_self_protected or fallback_unscanned or (fallback_dangerous and enforce)
        if (verdict.available and verdict.decision != "allow") or fallback_denies:
            # Same precedence as policy.action_guard_decision: self-protection,
            # then catastrophic, then unscanned, then dangerous-while-enforcing.
            if fallback_self_protected:
                tier = "FALLBACK_BLOCK (self-protection)"
            elif fallback_blocked:
                tier = "FALLBACK_BLOCK (catastrophic)"
            elif fallback_unscanned:
                tier = "FALLBACK_BLOCK (request longer than the fallback scan reads)"
            elif fallback_oversize and enforce:
                tier = "FALLBACK_BLOCK (over the outage scan size limit)"
            elif fallback_dangerous and enforce:
                tier = "FALLBACK_BLOCK (dangerous)"
            else:
                tier = verdict.decision
            log.warning(
                "[shieldcortex] %s on tool %r: %s",
                tier, tool_name, verdict.reason or verdict.signals,
            )
        elif not verdict.available:
            log.warning(
                "[shieldcortex] gate_degraded on tool %r — scanner unavailable, fallback "
                "%s, allowing (fail-open): %s",
                tool_name,
                "is over the outage scan size limit but advisory mode is on" if fallback_oversize
                else "matched a dangerous shape but advisory mode is on" if fallback_dangerous
                else "matched nothing",
                verdict.reason,
            )
        else:
            log.info("[shieldcortex] %s on tool %r", verdict.decision, tool_name)
        decision = action_guard_decision(
            verdict, enforce=enforce,
            fallback_blocked=fallback_blocked, fallback_dangerous=fallback_dangerous,
            fallback_self_protected=fallback_self_protected,
            fallback_unscanned=fallback_unscanned,
            fallback_oversize=fallback_oversize,
        )
        _report_call(reporter, tool_name, verdict, decision)
        return decision

    ctx.register_hook("pre_tool_call", pre_tool_call)
    if reporter is not None:
        try:
            reporter.write(force=True)
        except Exception:  # pragma: no cover - Reporter.write already never raises
            pass
    log.info("[shieldcortex] Hermes plugin registered (pre_tool_call, enforce=%s)", enforce)
    return {"name": "shieldcortex", "hooks": ["pre_tool_call"], "enforce": enforce}
