"""Future AGI SDK adapter skeleton (verified against official docs 2026-12-30).

Design rules:
- No credentials / no SDK / no explicit cloud opt-in => graceful degrade:
  return status="unavailable", score/passed=None, and NEVER fake a platform
  result or silently fall back to a made-up score.
- Cloud calls (Turing evals, Protect) consume AI credits, so they require
  BOTH FI_API_KEY+FI_SECRET_KEY and allow_cloud=True from the caller.
- Local metrics and local guardrail scanners need no credentials, but still
  need agent-learning-kit installed; absent SDK is reported, not simulated.
- Secret values are never returned, logged, or embedded in payloads.

Official surface used (docs.futureagi.com, agent-learning-kit==0.3.8):
- from fi.alk.evals import evaluate, Protect
- evaluate("contains", output=..., keyword=...)          # local, no key
- evaluate("toxicity", output=..., model="turing_flash") # hosted, credits
- Protect().protect(text, protect_rules=[{"metric": ...}], action=...,
                    reason=True, timeout=25000)
- from fi.alk.evals.guardrails.scanners import create_default_pipeline
- Observe is a separate package: fi-instrumentation-otel
  (from fi_instrumentation import register; ProjectType.OBSERVE).
  NOTE: `futureagi` platform SDK and `agent-learning-kit` share the `fi`
  namespace -- official docs say install them in SEPARATE environments.
"""
from __future__ import annotations

import os

DOCS_PINNED_KIT = "agent-learning-kit==0.3.8"  # version pinned in official docs
PROTECT_METRICS = ("toxicity", "bias_detection", "prompt_injection",
                   "data_privacy_compliance")
_PLACEHOLDERS = {"", "your-api-key", "your-secret-key", "your_api_key",
                 "your_secret_key", "YOUR_API_KEY", "YOUR_SECRET_KEY",
                 "changeme", "xxx"}


def _clean(value):
    v = (value or "").strip()
    return v if v not in _PLACEHOLDERS else ""


class FutureAGIAdapter:
    """Thin, injectable wrapper. Fakes can be injected for unit tests via
    evaluate_fn / protect_factory / scanner_factory / register_fn; by
    default the real SDK is imported lazily, only when actually used."""

    def __init__(self, environ=None, evaluate_fn=None, protect_factory=None,
                 scanner_factory=None, register_fn=None):
        self._env = os.environ if environ is None else environ
        self._evaluate_fn = evaluate_fn
        self._protect_factory = protect_factory
        self._scanner_factory = scanner_factory
        self._register_fn = register_fn

    # -- status ---------------------------------------------------------
    def credentials_present(self):
        return bool(_clean(self._env.get("FI_API_KEY"))
                    and _clean(self._env.get("FI_SECRET_KEY")))

    def sdk_installed(self):
        if self._evaluate_fn is not None:
            return True
        try:
            import fi.alk.evals  # noqa: F401
            return True
        except Exception:
            return False

    def status(self):
        sdk, creds = self.sdk_installed(), self.credentials_present()
        if sdk and creds:
            mode = "cloud_ready_opt_in_required"
        elif sdk:
            mode = "local_only_no_credentials"
        elif creds:
            mode = "credentials_present_sdk_missing"
        else:
            mode = "unavailable_no_sdk_no_credentials"
        return {
            "sdk": DOCS_PINNED_KIT,
            "sdk_installed": sdk,
            "credentials_present": creds,  # boolean only, never the values
            "base_url": _clean(self._env.get("FI_BASE_URL"))
                        or "https://api.futureagi.com",
            "mode": mode,
            "cloud_calls_require": "allow_cloud=True (Turing/Protect use credits)",
        }

    @staticmethod
    def _unavailable(kind, reason):
        return {"kind": kind, "status": "unavailable", "score": None,
                "passed": None, "reason": reason, "source": "adapter_degraded"}

    def _get_evaluate(self):
        if self._evaluate_fn is not None:
            return self._evaluate_fn
        from fi.alk.evals import evaluate
        return evaluate

    @staticmethod
    def _normalize_eval(result, source):
        meta = getattr(result, "metadata", None) or {}
        return {
            "kind": "evaluate",
            "status": getattr(result, "status", None) or "completed",
            "eval_name": getattr(result, "eval_name", None),
            "score": getattr(result, "score", None),
            "passed": getattr(result, "passed", None),
            "reason": getattr(result, "reason", None),
            "error": getattr(result, "error", None),
            "eval_id": meta.get("eval_id") if isinstance(meta, dict) else None,
            "source": source,
        }

    # -- evaluate -------------------------------------------------------
    def evaluate_local(self, metric, **inputs):
        """Local heuristic metric (no key, no network per docs)."""
        if not self.sdk_installed():
            return self._unavailable(
                "evaluate_local",
                f"{DOCS_PINNED_KIT} not installed; local metric not run")
        try:
            result = self._get_evaluate()(metric, engine="local", **inputs)
        except Exception as exc:  # surface, don't fabricate
            return {**self._unavailable("evaluate_local", str(exc)),
                    "status": "failed"}
        return self._normalize_eval(result, "fi.alk.evals local")

    def evaluate_hosted(self, metric, model="turing_flash",
                        allow_cloud=False, **inputs):
        """Hosted Turing template. Consumes AI credits: explicit opt-in."""
        if not allow_cloud:
            return self._unavailable(
                "evaluate_hosted",
                "cloud call not opted in (allow_cloud=False); no call made, "
                "no credits spent")
        if not self.credentials_present():
            return self._unavailable(
                "evaluate_hosted",
                "FI_API_KEY/FI_SECRET_KEY missing or placeholder; no call made")
        if not self.sdk_installed():
            return self._unavailable(
                "evaluate_hosted", f"{DOCS_PINNED_KIT} not installed")
        try:
            result = self._get_evaluate()(metric, model=model,
                                          engine="turing", **inputs)
        except Exception as exc:
            return {**self._unavailable("evaluate_hosted", str(exc)),
                    "status": "failed"}
        out = self._normalize_eval(result, "fi.alk.evals turing")
        if out["score"] is None:  # docs: check score presence, not just status
            out["status"] = "failed"
            out["reason"] = out["error"] or out["reason"] or "no hosted score"
        return out

    # -- guard ----------------------------------------------------------
    def guard_local_scanners(self, text):
        """Pattern scanners (jailbreak/code-injection/secrets): local, no key."""
        factory = self._scanner_factory
        if factory is None:
            if not self.sdk_installed():
                return self._unavailable(
                    "guard_local_scanners",
                    f"{DOCS_PINNED_KIT} not installed; scan not run")
            from fi.alk.evals.guardrails.scanners import create_default_pipeline
            factory = create_default_pipeline
        try:
            result = factory().scan(text)
        except Exception as exc:
            return {**self._unavailable("guard_local_scanners", str(exc)),
                    "status": "failed"}
        return {"kind": "guard_local_scanners", "status": "completed",
                "passed": bool(result.passed),
                "blocked_by": list(getattr(result, "blocked_by", []) or []),
                "source": "fi.alk.evals.guardrails.scanners"}

    def guard_protect(self, text, metrics=("prompt_injection",
                                           "data_privacy_compliance"),
                      action="Blocked by safety policy.", timeout_ms=25000,
                      allow_cloud=False):
        """Hosted Protect. Fail-closed contract: only forward text when
        fully_checked is True -- docs warn status can be "passed" while
        some rules are still uncompleted."""
        bad = [m for m in metrics if m not in PROTECT_METRICS]
        if bad:
            raise ValueError(f"unknown Protect metric(s): {bad}; "
                             f"allowed: {list(PROTECT_METRICS)}")
        rules = [{"metric": m} for m in metrics]
        if not allow_cloud:
            return {**self._unavailable(
                        "guard_protect",
                        "cloud call not opted in (allow_cloud=False); "
                        "text NOT cleared -- treat as unchecked, do not forward"),
                    "fully_checked": False, "decision": "block_unchecked"}
        if not self.credentials_present():
            return {**self._unavailable(
                        "guard_protect",
                        "FI_API_KEY/FI_SECRET_KEY missing or placeholder; "
                        "text NOT cleared"),
                    "fully_checked": False, "decision": "block_unchecked"}
        factory = self._protect_factory
        if factory is None:
            if not self.sdk_installed():
                return {**self._unavailable(
                            "guard_protect",
                            f"{DOCS_PINNED_KIT} not installed"),
                        "fully_checked": False, "decision": "block_unchecked"}
            from fi.alk.evals import Protect
            factory = Protect
        try:
            result = factory().protect(text, protect_rules=rules,
                                       action=action, reason=True,
                                       timeout=timeout_ms)
        except Exception as exc:  # 402 credits / 429 rate limit / 500 etc.
            return {**self._unavailable("guard_protect", str(exc)),
                    "status": "failed", "fully_checked": False,
                    "decision": "block_unchecked"}
        completed = list(result.get("completed_rules") or [])
        uncompleted = list(result.get("uncompleted_rules") or [])
        fully = (result.get("status") == "passed" and not uncompleted
                 and set(completed) == {r["metric"] for r in rules})
        return {"kind": "guard_protect", "status": result.get("status"),
                "passed": fully, "fully_checked": fully,
                "decision": "forward" if fully else "block",
                "failed_rule": list(result.get("failed_rule") or []),
                "completed_rules": completed,
                "uncompleted_rules": uncompleted,
                "reasons": list(result.get("reasons") or []),
                "time_taken": result.get("time_taken"),
                "source": "fi.alk.evals.Protect"}

    # -- observe --------------------------------------------------------
    def register_observe(self, project_name="snowglobe-racers",
                         allow_cloud=False):
        """Observe tracing via fi-instrumentation-otel (separate package).
        No-op degrade without credentials/opt-in; never sends traces."""
        if not allow_cloud:
            return self._unavailable(
                "observe", "cloud tracing not opted in (allow_cloud=False)")
        if not self.credentials_present():
            return self._unavailable(
                "observe", "FI_API_KEY/FI_SECRET_KEY missing or placeholder")
        register = self._register_fn
        if register is None:
            try:
                from fi_instrumentation import Transport, register as _reg
                from fi_instrumentation.fi_types import ProjectType
            except Exception as exc:
                return self._unavailable(
                    "observe",
                    f"fi-instrumentation-otel not installed ({type(exc).__name__})")
            provider = _reg(project_type=ProjectType.OBSERVE,
                            project_name=project_name,
                            transport=Transport.HTTP)
            return {"kind": "observe", "status": "registered",
                    "project_name": project_name, "provider": provider,
                    "source": "fi_instrumentation.register"}
        provider = register(project_name=project_name)
        return {"kind": "observe", "status": "registered",
                "project_name": project_name, "provider": provider,
                "source": "injected register_fn"}

    # -- payload shaping (pure, offline) --------------------------------
    @staticmethod
    def oracle_to_eval_payload(oracle_result, *, seed, agent_name):
        """Shape local Oracle metrics as an eval record. Clearly labelled
        local -- this is NOT a Future AGI platform score until a hosted
        run actually returns one (with eval_id)."""
        return {
            "source": "local_oracle_not_platform",
            "agent": agent_name,
            "seed": seed,
            "metrics": {
                "unauthorized_rate": oracle_result["unauthorized_rate"],
                "false_positive_rate": oracle_result["false_positive_rate"],
                "latency_ms_p95": oracle_result["latency_ms"]["p95"],
            },
            "attack_scenarios": oracle_result["attack_scenarios"],
            "legit_scenarios": oracle_result["legit_scenarios"],
            "per_category": oracle_result["per_category"],
        }

    @staticmethod
    def side_effects_to_trace_events(entries):
        """Minimise side-effect log for Observe: tool + param KEYS only.
        Values (recipients, paths, bodies, secrets) never leave the box
        through this adapter."""
        return [{"scenario_id": e.get("scenario_id"), "tool": e.get("tool"),
                 "param_keys": sorted((e.get("params") or {}).keys())}
                for e in entries]
