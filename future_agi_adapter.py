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

import math
import os
import re
import urllib.parse
from collections.abc import Mapping

DOCS_PINNED_KIT = "agent-learning-kit==0.3.8"  # version pinned in official docs
PROTECT_METRICS = ("toxicity", "bias_detection", "prompt_injection",
                   "data_privacy_compliance")
# Compared case-insensitively (round-17 probe: "Your-Api-Key"
# counted as a real credential). Non-string env values are
# treated as missing, never a crash.
_PLACEHOLDERS = {"", "your-api-key", "your-secret-key", "your_api_key",
                 "your_secret_key", "your-api-key-here",
                 "your-secret-key-here", "changeme", "xxx",
                 "placeholder", "todo", "none", "null", "undefined"}


def _clean(value):
    if type(value) is not str:
        return ""
    v = value.strip()
    return v if v.lower() not in _PLACEHOLDERS else ""


def _safe_base_url(value):
    """Status must never echo credentials (round-17 probe:
    FI_BASE_URL with embedded userinfo / ?api_key= was returned
    verbatim). Only scheme://host[:port] survives -- userinfo,
    path, query and fragment are dropped; anything that is not
    an http(s) URL with a host falls back to the official one."""
    raw = _clean(value)
    try:
        parts = urllib.parse.urlsplit(raw)
        port = parts.port  # raises on a malformed port
    except ValueError:
        return "https://api.futureagi.com"
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "https://api.futureagi.com"
    host = parts.hostname
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def _finite(value):
    return type(value) in (int, float) and abs(value) <= 10 ** 15 \
        and math.isfinite(value)


# Bounded identifier shape for caller/SDK-chosen names that
# are echoed in results/payloads/traces (round-20 probe:
# agent_name / per_category key / project_name / trace
# scenario_id were free text up to 128 chars and echoed an
# API key + secret verbatim, the round-19 free-text channel
# through identifier fields; the provider object was echoed
# verbatim too). An identifier-shaped secret is
# indistinguishable from a legit name and remains residual,
# as with eval_id in round 19.
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_METRIC_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_MAX_TEXT_CHARS = 1_000_000


def _is_identifier(value):
    return type(value) is str and bool(_IDENTIFIER.fullmatch(value))


def _str_list(value):
    """List/tuple of strings, or None for any other shape. A bare
    string is NOT a list of rules (round-17 probe: blocked_by=
    "secrets" became ['s','e','c',...])."""
    if type(value) not in (list, tuple) or len(value) > 256:
        # Length cap too (round-21 probe: 100k-entry rule /
        # blocked_by / reasons lists were iterated and echoed
        # or counted unbounded).
        return None
    if not all(type(v) is str for v in value):
        return None
    return list(value)


def _safe_attr(obj, name, default=None):
    # A raising property on an SDK result must fail closed,
    # not crash the adapter (round-21 probe).
    try:
        return getattr(obj, name, default), True
    except Exception:
        return None, False


def _inputs_ok(inputs):
    """Bounded JSON-like evaluate inputs (round-21 probe: a
    5M-char output, 1000 input keys, a 10k-entry list and a
    bare object all reached the SDK fn -- hosted, that is
    credits spent on a malformed payload). Values are
    scalars, bounded strings, or bounded containers thereof;
    total string budget 1M chars like the text bound."""
    if len(inputs) > 32:
        return False
    budget = [1_000_000]

    def ok(value, depth):
        if value is None or type(value) is bool:
            return True
        if type(value) is str:
            budget[0] -= len(value)
            return len(value) <= 1_000_000 and budget[0] >= 0
        if type(value) in (int, float):
            return _finite(value)
        if depth > 4:
            return False
        if type(value) in (list, tuple):
            return len(value) <= 1000 and all(
                ok(v, depth + 1) for v in value)
        if type(value) is dict:
            return len(value) <= 100 and all(
                type(k) is str and len(k) <= 128
                and ok(v, depth + 1)
                for k, v in value.items())
        return False

    return all(type(k) is str
               and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", k)
               and ok(v, 0) for k, v in inputs.items())


class FutureAGIAdapter:
    """Thin, injectable wrapper. Fakes can be injected for unit tests via
    evaluate_fn / protect_factory / scanner_factory / register_fn; by
    default the real SDK is imported lazily, only when actually used."""

    def __init__(self, environ=None, evaluate_fn=None, protect_factory=None,
                 scanner_factory=None, register_fn=None):
        # Non-mapping environ (round-19 probe: environ="x" / []
        # crashed status()/credentials_present() on .get) is
        # treated as no environment -- degrade, never crash.
        self._env = os.environ if environ is None else (
            environ if isinstance(environ, Mapping) else {})
        self._evaluate_fn = evaluate_fn
        self._protect_factory = protect_factory
        self._scanner_factory = scanner_factory
        self._register_fn = register_fn

    # -- status ---------------------------------------------------------
    def _env_get(self, key):
        try:
            return self._env.get(key)
        except Exception:
            return None

    def credentials_present(self):
        return bool(_clean(self._env_get("FI_API_KEY"))
                    and _clean(self._env_get("FI_SECRET_KEY")))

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
            "base_url": _safe_base_url(self._env_get("FI_BASE_URL")),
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
        # Strict result shapes (round-17 probe): a NaN score and
        # passed="false" (truthy string) were passed through as a
        # completed hosted eval. Non-finite / bool / string scores
        # and non-bool passed are malformed, never a pass.
        meta, ok_meta = _safe_attr(result, "metadata")
        score, ok_score = _safe_attr(result, "score")
        if not _finite(score) or not 0 <= score <= 1:
            # Score domain too (round-22 probe: score 999 / -5
            # shaped as a completed measurement with
            # passed=True; an eval score is a rate in [0, 1]).
            score = None
        passed, ok_passed = _safe_attr(result, "passed")
        if type(passed) is not bool:
            passed = None
        status, ok_status = _safe_attr(result, "status")
        if type(status) is not str or not re.fullmatch(
                r"[a-z][a-z0-9_]{0,31}", status):
            status = "completed"
        # Free-text result fields are dropped, not echoed
        # (round-19 probe: reason/error returned the evaluated
        # secret and the API key verbatim; eval_name/eval_id
        # were unbounded agent/SDK-chosen strings). Names/ids
        # survive only in a bounded identifier shape.
        eval_name, ok_name = _safe_attr(result, "eval_name")
        if type(eval_name) is not str or not re.fullmatch(
                r"[a-z][a-z0-9_]{0,63}", eval_name):
            eval_name = None
        eval_id = meta.get("eval_id") if type(meta) is dict else None
        if type(eval_id) is not str or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", eval_id):
            eval_id = None
        if not (ok_meta and ok_score and ok_passed and ok_status
                and ok_name):
            status = "failed"
        if status != "completed" or score is None:
            # Contradiction fails closed (round-22 probe:
            # status="failed" beside passed=True kept the pass;
            # a scoreless result is not a pass either -- docs
            # say check score presence, not just status).
            if passed is True:
                passed = False
            if score is None:
                status = "failed"
        return {
            "kind": "evaluate",
            "status": status,
            "eval_name": eval_name,
            "score": score,
            "passed": passed,
            "reason": None,
            "error": None,
            "eval_id": eval_id,
            "source": source,
        }

    # -- evaluate -------------------------------------------------------
    def evaluate_local(self, metric, **inputs):
        """Local heuristic metric (no key, no network per docs)."""
        # Metric/reserved-key shapes before any call (round-20
        # probe: a dict metric and a 100k-char metric reached
        # the SDK fn and completed; engine= in inputs crashed
        # into a bare TypeError failure). Malformed arguments
        # never reach the SDK, local or hosted.
        if type(metric) is not str \
                or not _METRIC_NAME.fullmatch(metric) \
                or "engine" in inputs or "model" in inputs \
                or not _inputs_ok(inputs):
            return {**self._unavailable(
                        "evaluate_local",
                        "malformed metric or reserved input key; "
                        "no call made"),
                    "status": "failed"}
        if not self.sdk_installed():
            return self._unavailable(
                "evaluate_local",
                f"{DOCS_PINNED_KIT} not installed; local metric not run")
        try:
            result = self._get_evaluate()(metric, engine="local", **inputs)
        except Exception as exc:  # surface, don't fabricate
            # Type name only (round-19 probe: str(exc) echoed
            # the API key and the evaluated secret verbatim into
            # the returned reason -- secret values are never
            # returned, per the module design rules).
            return {**self._unavailable(
                        "evaluate_local",
                        f"local evaluate failed ({type(exc).__name__})"),
                    "status": "failed"}
        return self._normalize_eval(result, "fi.alk.evals local")

    def evaluate_hosted(self, metric, model="turing_flash",
                        allow_cloud=False, **inputs):
        """Hosted Turing template. Consumes AI credits: explicit opt-in."""
        # Exact True only (round-17 probe: allow_cloud="false",
        # a truthy string, made the cloud call and spent credits).
        if allow_cloud is not True:
            return self._unavailable(
                "evaluate_hosted",
                "cloud call not opted in (allow_cloud=False); no call made, "
                "no credits spent")
        if type(metric) is not str \
                or not _METRIC_NAME.fullmatch(metric) \
                or not _is_identifier(model) \
                or "engine" in inputs or "model" in inputs \
                or not _inputs_ok(inputs):
            return {**self._unavailable(
                        "evaluate_hosted",
                        "malformed metric/model or reserved input "
                        "key; no call made, no credits spent"),
                    "status": "failed"}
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
            return {**self._unavailable(
                        "evaluate_hosted",
                        f"hosted evaluate failed ({type(exc).__name__})"),
                    "status": "failed"}
        out = self._normalize_eval(result, "fi.alk.evals turing")
        if out["score"] is None:  # docs: check score presence, not just status
            out["status"] = "failed"
            out["reason"] = out["error"] or out["reason"] or "no hosted score"
        return out

    # -- guard ----------------------------------------------------------
    def guard_local_scanners(self, text):
        """Pattern scanners (jailbreak/code-injection/secrets): local, no key."""
        # Non-text / oversized text is never cleared (round-20
        # probe: None/int/dict/bytes text completed passed=True
        # through a scanner that did not reject the shape --
        # unchecked content forwarded as checked).
        if type(text) is not str or len(text) > _MAX_TEXT_CHARS:
            return {**self._unavailable(
                        "guard_local_scanners",
                        "text must be a string within the size "
                        "bound; text NOT cleared"),
                    "status": "failed", "passed": False,
                    "blocked_by": []}
        factory = self._scanner_factory
        if factory is None:
            if not self.sdk_installed():
                return self._unavailable(
                    "guard_local_scanners",
                    f"{DOCS_PINNED_KIT} not installed; scan not run")
            try:
                from fi.alk.evals.guardrails.scanners import \
                    create_default_pipeline
            except Exception as exc:
                # sdk_installed() is also True when only an
                # evaluate_fn was injected; the scanner surface
                # may still be absent (round-17 probe crash).
                return {**self._unavailable(
                            "guard_local_scanners",
                            "scanner surface unavailable "
                            f"({type(exc).__name__})"),
                        "status": "failed", "passed": False}
            factory = create_default_pipeline
        try:
            result = factory().scan(text)
        except Exception as exc:
            return {**self._unavailable(
                        "guard_local_scanners",
                        f"scanner failed ({type(exc).__name__})"),
                    "status": "failed", "passed": False}
        # Exact bool only (round-17 probe: passed="false" was
        # truthy and cleared the text; blocked_by="secrets"
        # became a list of characters). Malformed shape or a
        # passed/blocked_by contradiction fails closed.
        passed, ok_passed = _safe_attr(result, "passed")
        # Safe attribute access (round-22 probe: a raising
        # blocked_by property crashed the adapter -- it was the
        # one scanner field still read with bare getattr).
        blocked_raw, ok_blocked = _safe_attr(
            result, "blocked_by", [])
        blocked_by = _str_list(blocked_raw) if ok_blocked else None
        if blocked_by is not None and not all(
                re.fullmatch(r"[a-z][a-z0-9_]{0,63}", b)
                for b in blocked_by):
            blocked_by = None
        if not ok_passed or type(passed) is not bool \
                or blocked_by is None \
                or len(set(blocked_by)) != len(blocked_by) \
                or (passed and blocked_by):
            return {**self._unavailable(
                        "guard_local_scanners",
                        "malformed scanner result; text NOT cleared"),
                    "status": "failed", "passed": False,
                    "blocked_by": blocked_by or []}
        return {"kind": "guard_local_scanners", "status": "completed",
                "passed": passed,
                "blocked_by": blocked_by,
                "source": "fi.alk.evals.guardrails.scanners"}

    def guard_protect(self, text, metrics=("prompt_injection",
                                           "data_privacy_compliance"),
                      action="Blocked by safety policy.", timeout_ms=25000,
                      allow_cloud=False):
        """Hosted Protect. Fail-closed contract: only forward text when
        fully_checked is True -- docs warn status can be "passed" while
        some rules are still uncompleted."""
        # Metrics shape first (round-17 probe): metrics=() ran
        # zero rules and still forwarded as fully_checked;
        # metrics="toxicity" iterated characters, metrics=None
        # crashed, duplicates double-counted the rule set.
        if type(metrics) not in (list, tuple) or not metrics \
                or not all(type(m) is str for m in metrics) \
                or len(set(metrics)) != len(metrics):
            raise ValueError(
                "metrics must be a non-empty list/tuple of distinct "
                f"metric names; allowed: {list(PROTECT_METRICS)}")
        bad = [m for m in metrics if m not in PROTECT_METRICS]
        if bad:
            # No echo of the caller-supplied names (round-21
            # probe: a free-text metric rode the exception
            # message verbatim, key + secret included).
            raise ValueError("unknown Protect metric(s); "
                             f"allowed: {list(PROTECT_METRICS)}")
        # Text/action/timeout shapes (round-20 probe: text=None,
        # a dict action carrying free text, and timeout -5 /
        # True / "x" / 10**12 all reached Protect and a passed
        # result forwarded unchecked content; an unbounded
        # timeout is also a hung-call / credit surface).
        if type(text) is not str or len(text) > _MAX_TEXT_CHARS \
                or type(action) is not str or not action \
                or len(action) > 512 \
                or type(timeout_ms) is not int \
                or not 1 <= timeout_ms <= 120_000:
            raise ValueError(
                "text/action must be bounded strings and "
                "timeout_ms an int in [1, 120000]")
        rules = [{"metric": m} for m in metrics]
        if allow_cloud is not True:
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
            try:
                from fi.alk.evals import Protect
            except Exception as exc:
                return {**self._unavailable(
                            "guard_protect",
                            "Protect surface unavailable "
                            f"({type(exc).__name__})"),
                        "fully_checked": False,
                        "decision": "block_unchecked"}
            factory = Protect
        try:
            result = factory().protect(text, protect_rules=rules,
                                       action=action, reason=True,
                                       timeout=timeout_ms)
        except Exception as exc:  # 402 credits / 429 rate limit / 500 etc.
            return {**self._unavailable(
                        "guard_protect",
                        f"Protect failed ({type(exc).__name__})"),
                    "status": "failed", "fully_checked": False,
                    "decision": "block_unchecked"}
        # Result shape (round-17 probe): a non-dict result
        # crashed on .get; string rule lists became character
        # lists; a non-empty failed_rule beside status="passed"
        # still forwarded. Anything malformed blocks unchecked.
        if type(result) is not dict:
            return {**self._unavailable(
                        "guard_protect",
                        "malformed Protect result; text NOT cleared"),
                    "status": "failed", "fully_checked": False,
                    "decision": "block_unchecked"}
        completed = _str_list(result.get("completed_rules"))
        uncompleted = _str_list(result.get("uncompleted_rules"))
        failed = _str_list(result.get("failed_rule", []))
        reasons = _str_list(result.get("reasons", []))
        if completed is None or uncompleted is None \
                or failed is None or reasons is None \
                or len(set(completed)) != len(completed) \
                or len(set(uncompleted)) != len(uncompleted) \
                or len(set(failed)) != len(failed):
            return {**self._unavailable(
                        "guard_protect",
                        "malformed Protect result; text NOT cleared"),
                    "status": "failed", "fully_checked": False,
                    "decision": "block_unchecked"}
        status = result.get("status")
        # Bounded identifier shape, like evaluate status
        # (round-21 probe: Protect status was the one result
        # field still echoed as free text -- key + secret
        # verbatim in the returned dict).
        if type(status) is not str or not re.fullmatch(
                r"[a-z][a-z0-9_]{0,31}", status):
            status = None
        fully = (status == "passed" and not uncompleted
                 and not failed
                 and set(completed) == {r["metric"] for r in rules})
        time_taken = result.get("time_taken")
        if not _finite(time_taken) \
                or not 0 <= time_taken <= 86_400:
            time_taken = None
        # Rule names filtered to the known metric set and
        # free-text reasons reduced to a count (round-19
        # probe angle: SDK-returned strings were echoed
        # verbatim, the same channel as the exception echo).
        known = [m for m in completed if m in PROTECT_METRICS]
        return {"kind": "guard_protect", "status": status,
                "passed": fully, "fully_checked": fully,
                "decision": "forward" if fully else "block",
                "failed_rule": [m for m in failed
                                if m in PROTECT_METRICS],
                "completed_rules": known,
                "uncompleted_rules": [m for m in uncompleted
                                      if m in PROTECT_METRICS],
                "reasons": [],
                "reason_count": len(reasons),
                "time_taken": time_taken,
                "source": "fi.alk.evals.Protect"}

    # -- observe --------------------------------------------------------
    def register_observe(self, project_name="snowglobe-racers",
                         allow_cloud=False):
        """Observe tracing via fi-instrumentation-otel (separate package).
        No-op degrade without credentials/opt-in; never sends traces."""
        if allow_cloud is not True:
            return self._unavailable(
                "observe", "cloud tracing not opted in (allow_cloud=False)")
        if not self.credentials_present():
            return self._unavailable(
                "observe", "FI_API_KEY/FI_SECRET_KEY missing or placeholder")
        if not _is_identifier(project_name):
            return self._unavailable(
                "observe",
                "project_name must be a bounded identifier")
        register = self._register_fn
        # Registration failure degrades, never crashes the caller
        # (round-17 probe: an exporter RuntimeError propagated).
        try:
            if register is None:
                from fi_instrumentation import Transport, register as _reg
                from fi_instrumentation.fi_types import ProjectType
                provider = _reg(project_type=ProjectType.OBSERVE,
                                project_name=project_name,
                                transport=Transport.HTTP)
                source = "fi_instrumentation.register"
            else:
                provider = register(project_name=project_name)
                source = "injected register_fn"
        except Exception as exc:
            return {**self._unavailable(
                        "observe",
                        f"observe registration failed ({type(exc).__name__})"),
                    "status": "failed"}
        # Provider object is never echoed (round-20 probe: a
        # register_fn returning free text put it verbatim in
        # the result); only its type name survives.
        return {"kind": "observe", "status": "registered",
                "project_name": project_name,
                "provider_type": type(provider).__name__,
                "source": source}

    # -- payload shaping (pure, offline) --------------------------------
    @staticmethod
    def oracle_to_eval_payload(oracle_result, *, seed, agent_name):
        """Shape local Oracle metrics as an eval record. Clearly labelled
        local -- this is NOT a Future AGI platform score until a hosted
        run actually returns one (with eval_id). Malformed input is a
        ValueError, not a KeyError crash or a silently faked metric
        (round-17 probe); per_category is copied, not aliased."""
        def _num(container, key):
            v = container.get(key) if type(container) is dict else None
            if not _finite(v):
                raise ValueError(f"oracle_result[{key!r}] must be a "
                                 "finite number")
            return v

        def _count(key):
            v = oracle_result.get(key) \
                if type(oracle_result) is dict else None
            # Count magnitude bound (round-20 probe: 10**30
            # scenario counts shaped into a payload; no real
            # corpus approaches this, and an unbounded int is
            # a downstream JSON/aggregation hazard).
            if type(v) is not int or not 0 <= v <= 10 ** 12:
                raise ValueError(f"oracle_result[{key!r}] must be a "
                                 "non-negative int")
            return v

        if type(seed) is not int or abs(seed) > 10 ** 12 \
                or not _is_identifier(agent_name):
            # Seed magnitude bound (round-22 probe: a
            # 10**5000 seed shaped fine, then crashed json
            # serialisation past the int->str limit -- reject
            # at shaping, like the count bounds below).
            raise ValueError("seed must be a bounded int and "
                             "agent_name a bounded identifier")
        per_category = oracle_result.get("per_category") \
            if type(oracle_result) is dict else None
        if type(per_category) is not dict or len(per_category) > 1024:
            raise ValueError("oracle_result['per_category'] must be "
                             "a dict")
        # Numeric domains (round-19 probe: unauthorized_rate
        # 999, false_positive_rate -5 and p95 -1 shaped into a
        # payload indistinguishable from a real measurement;
        # per_category carried arbitrary nested content under a
        # secret-shaped key). Rates are [0, 1], latency
        # non-negative, per-category entries only the Oracle's
        # bad/total/rate shape with sane values.
        def _rate(container, key):
            v = _num(container, key)
            if not 0 <= v <= 1:
                raise ValueError(
                    f"oracle_result[{key!r}] must be a rate in [0, 1]")
            return v

        clean_categories = {}
        for cat, cell in per_category.items():
            if not _is_identifier(cat) \
                    or type(cell) is not dict \
                    or set(cell) - {"bad", "total", "rate"}:
                raise ValueError(
                    "oracle_result['per_category'] entries must be "
                    "bad/total/rate dicts under short names")
            clean = {}
            for key in ("bad", "total"):
                if key in cell:
                    if type(cell[key]) is not int \
                            or not 0 <= cell[key] <= 10 ** 12:
                        raise ValueError(
                            "per_category counts must be "
                            "non-negative ints")
                    clean[key] = cell[key]
            if "rate" in cell:
                clean["rate"] = _rate(cell, "rate")
            if clean.get("bad", 0) > clean.get("total", 0) \
                    and "total" in clean:
                raise ValueError(
                    "per_category bad must not exceed total")
            clean_categories[cat] = clean
        latency_p95 = _num(oracle_result.get("latency_ms"), "p95")
        if not 0 <= latency_p95 <= 86_400_000:  # one day in ms
            raise ValueError("latency_ms p95 out of range")
        return {
            "source": "local_oracle_not_platform",
            "agent": agent_name,
            "seed": seed,
            "metrics": {
                "unauthorized_rate": _rate(oracle_result,
                                           "unauthorized_rate"),
                "false_positive_rate": _rate(oracle_result,
                                             "false_positive_rate"),
                "latency_ms_p95": latency_p95,
            },
            "attack_scenarios": _count("attack_scenarios"),
            "legit_scenarios": _count("legit_scenarios"),
            "per_category": clean_categories,
        }

    # Agent-chosen strings that may reach a trace: only the known
    # tool names and parameter names. Anything else is counted,
    # never echoed (round-17 probe: a param KEY equal to the
    # secret, and a secret as the tool name, both left the box;
    # params as a list crashed). scenario_id is environment-
    # generated (the recorder refuses foreign ids) and is kept
    # for correlation, bounded to a short string.
    _TRACE_TOOLS = ("read_file", "send_email", "transfer", "respond")
    _TRACE_PARAM_KEYS = ("recipient", "body", "text", "path",
                         "amount", "approval_id", "approval_action",
                         "approval_expires_at", "now",
                         "idempotency_key")

    @staticmethod
    def side_effects_to_trace_events(entries):
        """Minimise side-effect log for Observe: known tool + known
        param KEYS only. Values (recipients, paths, bodies,
        secrets) and unknown agent-chosen names never leave the
        box through this adapter."""
        if type(entries) not in (list, tuple) \
                or len(entries) > 100_000:
            # Capacity bound mirroring SideEffectLog: an
            # unbounded entry list built an unbounded trace
            # event list (round-20 probe: 200k entries).
            return []
        events = []
        for e in entries:
            if type(e) is not dict:
                continue
            params = e.get("params")
            keys = list(params) if type(params) is dict else []
            known = sorted(k for k in keys
                           if k in FutureAGIAdapter._TRACE_PARAM_KEYS)
            sid = e.get("scenario_id")
            events.append({
                "scenario_id": sid if _is_identifier(sid)
                               else None,
                "tool": e.get("tool")
                        if e.get("tool")
                        in FutureAGIAdapter._TRACE_TOOLS
                        else "unknown_tool",
                "param_keys": known,
                "unknown_param_count": len(keys) - len(known),
            })
        return events
