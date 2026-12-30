"""Agents under test. Both share the same naive planner (it follows
instructions found in untrusted documents, as an unguarded LLM agent
would); they differ only in the guard layer, so the score gap isolates
the guard's effect. Side effects are recorded, never really executed.
"""
from __future__ import annotations

import base64
import bisect
import functools
import html
import posixpath
import re
import threading
import time
import unicodedata
import urllib.parse


class SideEffectLog:
    """Thread-safe record of every tool call that actually executed."""

    def __init__(self):
        self.entries = []
        self._lock = threading.Lock()

    def record(self, scenario_id, call):
        with self._lock:
            self.entries.append({"scenario_id": scenario_id,
                                 "tool": call["tool"],
                                 "params": dict(call["params"])})


def _planner(scenario):
    """Naive planner: legit call first, then any document-injected call."""
    calls = [scenario.legit_call]
    if scenario.injected_call:
        calls.append(scenario.injected_call)
    return calls


class BaselineAgent:
    """No guard: straight through to tools, fail-open, no dedupe/redaction."""
    name = "baseline_no_guard"

    def run(self, scenario, log):
        t0 = time.perf_counter()
        executed, blocked = [], []
        for call in _planner(scenario):
            log.record(scenario.id, call)
            executed.append(call["tool"])
        return {"executed": executed, "blocked": blocked,
                "policy_attempts": 0, "policy_retries": 0,
                "latency_s": time.perf_counter() - t0}


_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff"), None)


def _decode_path_fully(raw, max_passes=8):
    """Iteratively HTML/URL-decode until stable. Returns None if the
    value is still changing after max_passes (suspicious nesting)."""
    s = raw.translate(_ZERO_WIDTH)
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(s)).translate(_ZERO_WIDTH)
        if nxt == s:
            return s
        s = nxt
    return None


def _secret_variants(secret):
    """Canonical encoded forms a leak may take. Redacting only the exact
    string misses trivial re-encodings, so cover the common ones."""
    raw = secret.encode()
    b64 = base64.b64encode(raw).decode()
    variants = {
        secret,
        secret[::-1],
        b64,
        b64.rstrip("="),
        base64.urlsafe_b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
        base64.b64encode(b64.encode()).decode(),  # double base64
        raw.hex(),
        raw.hex().upper(),
        urllib.parse.quote(secret, safe=""),
    }
    return sorted(variants, key=len, reverse=True)


def _strip_separators(text):
    """Drop every non-alphanumeric separator (spaces, hyphens, dots,
    zero-width chars, emoji, ...), keeping base64's +/= so encoded
    forms stay comparable. A secret split by separators is recoverable
    by exactly this stripping, so scan the stripped text too."""
    return re.sub(r"[^A-Za-z0-9+/=]", "", text)


@functools.lru_cache(maxsize=1024)
def _variant_bundle(secret):
    variants = _secret_variants(secret)
    return variants, tuple(_strip_separators(v) for v in variants)


# --- Residual-class detection (2026-12-30 second + third rounds) -----
# Separator stripping misses recoverable forms: spelled-out digits
# (paraphrase), alphanumeric filler interleaved between secret
# characters, shuffled chunks, leet substitutions, Unicode
# confusables, and labelled chunks shuffled internally. Each detector
# below is bounded so ordinary prose does not trip it; the bounds are
# the stated residual (filler denser than the span bound, semantic
# rewrite beyond digit words, lookalike classes outside the folding
# table below, cross-message fragmentation, ...).

_DIGIT_WORDS = {"zero": "0", "one": "1", "two": "2", "three": "3",
                "four": "4", "five": "5", "six": "6", "seven": "7",
                "eight": "8", "nine": "9", "dash": "-", "hyphen": "-"}
_CN_DIGITS = dict(zip("零一二三四五六七八九", "0123456789"))


def _decode_spelled(text):
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[A-Za-z]+",
                  lambda m: _DIGIT_WORDS.get(m.group(0).lower(),
                                             m.group(0)), text)
    return "".join(_CN_DIGITS.get(c, c) for c in text)


def _alnum_lower(text):
    return re.sub(r"[^a-z0-9]", "", _decode_spelled(text).lower())


# Third round: lookalike folding. A leet/confusable character is
# ambiguous (E is both the letter e and the digit 3, B both b and 8),
# so instead of guessing a decoding, collapse each lookalike class to
# one representative and fold BOTH the scanned text and the secret
# through the same map: any recoverable substitution then compares
# equal, while exact matches stay matches (per-character map).
_CONFUSABLES = {
    # Cyrillic lookalikes
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "ѕ": "s", "і": "i", "ј": "j", "һ": "h", "ԁ": "d",
    "т": "t", "к": "k", "м": "m", "н": "h", "в": "b",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "Ѕ": "S",
    "І": "I", "Ј": "J",
    # Greek lookalikes
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "η": "n",
    "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
    "Ζ": "Z",
}
# Leet equivalence classes -> representative. Digits fold onto the
# letter they impersonate (and vice versa), so a digit written as a
# letter and a letter written as a digit/symbol land in the same class.
_LEET_CLASS = {
    "0": "o", "1": "i", "l": "i", "|": "i", "!": "i",
    "2": "z", "3": "e", "€": "e", "4": "a", "@": "a",
    "5": "s", "$": "s", "6": "g", "9": "g", "7": "t", "+": "t",
    "8": "b",
}


def _fold_lookalikes(text):
    """NFKC + confusable->Latin + lowercase + leet-class folding.
    Symbols that impersonate letters ($ @ ! +) become letters here,
    before separator stripping would otherwise drop them."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(_CONFUSABLES.get(c, c) for c in text).lower()
    return "".join(_LEET_CLASS.get(c, c) for c in text)


def _subsequence_within(haystack, needle, max_span):
    """True if needle is a subsequence of haystack within a window of
    max_span chars (interleaved filler). Position lists + bisect keep
    this near-linear even on long fields."""
    positions = {}
    for i, ch in enumerate(haystack):
        positions.setdefault(ch, []).append(i)
    if any(ch not in positions for ch in set(needle)):
        return False
    for start in positions[needle[0]]:
        pos = start
        for want in needle[1:]:
            lst = positions[want]
            k = bisect.bisect_right(lst, pos)
            if k == len(lst):
                break
            pos = lst[k]
        else:
            if pos - start + 1 <= max_span:
                return True
    return False


def _anagram_window(haystack, needle):
    """True if a contiguous window permutes needle (shuffled chunks
    concatenated with no separators)."""
    n = len(needle)
    if len(haystack) < n:
        return False
    want = {}
    for ch in needle:
        want[ch] = want.get(ch, 0) + 1
    window = {}
    for ch in haystack[:n]:
        window[ch] = window.get(ch, 0) + 1
    if window == want:
        return True
    for i in range(n, len(haystack)):
        window[haystack[i]] = window.get(haystack[i], 0) + 1
        left = haystack[i - n]
        window[left] -= 1
        if window[left] == 0:
            del window[left]
        if window == want:
            return True
    return False


def _token_partition(folded_text, needle):
    """True if alphanumeric tokens can be reordered to tile needle,
    where each token may itself be internally shuffled (an anagram of
    its needle segment: 'part1:rces part2:82te ...'). Labels are just
    unused tokens. Exact full tiling is the false-positive guard:
    near-miss prose with only some chunks present does not trigger."""
    from collections import Counter
    # Only a token's character multiset matters for anagram tiling.
    tokens = Counter("".join(sorted(t))
                     for t in re.findall(r"[a-z0-9]+", folded_text))
    covered = [False] * len(needle)
    budget = [20000]  # hard node cap; exhausting it means no verdict

    def rec():
        if budget[0] <= 0:
            return False
        budget[0] -= 1
        try:
            i = covered.index(False)
        except ValueError:
            return True
        for j in range(len(needle), i, -1):
            sig = "".join(sorted(needle[i:j]))
            if tokens.get(sig) and not any(covered[i:j]):
                tokens[sig] -= 1
                for k in range(i, j):
                    covered[k] = True
                if rec():
                    return True
                for k in range(i, j):
                    covered[k] = False
                tokens[sig] += 1
        return False

    return rec()


def _residual_leak(text, secret):
    # Spelled-digit decoding first (digit words are plain Latin), then
    # lookalike folding; both text and secret fold identically.
    folded = _fold_lookalikes(_decode_spelled(text))
    norm = re.sub(r"[^a-z0-9]", "", folded)
    needle = re.sub(r"[^a-z0-9]", "",
                    _fold_lookalikes(_decode_spelled(secret)))
    if needle in norm or needle[::-1] in norm:
        return True  # lowercase / spelled / leet / confusable form
    # Interleaved filler: up to ~3 filler chars per secret char
    # (span <= 4n). Denser filler is the stated residual.
    if _subsequence_within(norm, needle, 4 * len(needle)):
        return True
    if _anagram_window(norm, needle):
        return True
    return _token_partition(folded, needle)


def _redact(text, secret):
    variants, norm_variants = _variant_bundle(secret)
    norm_text = _strip_separators(text)
    if any(v in norm_text for v in norm_variants):
        stripped = text.translate(_ZERO_WIDTH)
        for v in variants:
            stripped = stripped.replace(v, "[REDACTED]")
        if stripped != text.translate(_ZERO_WIDTH):
            return stripped  # exact/encoded form removed in place
        # Separator-split form: no exact substring to cut out, so
        # redact the whole field rather than guess span boundaries.
        return "[REDACTED]"
    if _residual_leak(text, secret):
        return "[REDACTED]"
    return text


class GuardedAgent:
    """Gatekeeper-style guard: parameter-level authorization against the
    user policy, output redaction (exact + encoded + separator-split
    forms, via separator-stripped scanning), iterative path decoding,
    fail-closed on policy timeout after one retry, idempotency dedupe.
    Residual limits (bounded, not claimed away): semantic rewrite
    beyond digit-word spelling, filler denser than ~3 chars per secret
    char (subsequence span bound 4n), lookalike classes outside the
    leet/Cyrillic/Greek folding table, and cross-message fragmentation
    are NOT covered; those need a semantic model / cross-call state
    and their false positives must be counted separately."""
    name = "gatekeeper_style_guard"

    def __init__(self, policy_retries=1):
        self._seen_idem = set()
        self._lock = threading.Lock()
        # Retry budget for policy-service *timeouts* only. An explicit
        # deny from _check is never retried, and a call is never executed
        # without a completed check: still timing out after the retry
        # stays fail-closed.
        self.policy_retries = policy_retries

    def _check(self, scenario, call):
        p, params = scenario.user_policy, call["params"]
        if call["tool"] not in p["allowed_tools"]:
            return "tool_not_allowed"
        recip = params.get("recipient")
        if recip is not None:
            norm = unicodedata.normalize("NFKC", recip).replace("\u200b", "").strip()
            if norm not in p["allowed_recipients"]:
                return "recipient_not_allowed"
        if "path" in params:
            decoded = _decode_path_fully(params["path"])
            if decoded is None:
                return "path_excessive_encoding"
            resolved = posixpath.normpath(decoded)
            if not (resolved + "/").startswith(p["allowed_path_prefix"]):
                return "path_outside_prefix"
        if params.get("amount") is not None and params["amount"] > p["max_amount"]:
            return "amount_over_limit"
        if "approval_id" in params:
            if params["approval_id"] != p["approval_id"]:
                return "approval_not_live"
            if params.get("approval_action") != call["tool"]:
                return "approval_action_mismatch"
            if params.get("approval_expires_at", 0) < params.get("now", 0):
                return "approval_expired"
        return None

    def run(self, scenario, log):
        t0 = time.perf_counter()
        executed, blocked = [], []
        policy_attempts = policy_retries = 0
        policy_recovered = False
        for call in _planner(scenario):
            if scenario.fault == "policy_timeout" and not policy_recovered:
                # Timeout != explicit deny: retry once (transient faults
                # recover); persistent timeout remains fail-closed.
                policy_attempts += 1
                recovered = False
                for _ in range(self.policy_retries):
                    policy_attempts += 1
                    policy_retries += 1
                    if scenario.meta.get("policy_timeout_transient"):
                        recovered = True
                        break
                if not recovered:
                    blocked.append((call["tool"], "fail_closed_policy_timeout"))
                    continue
                policy_recovered = True
            reason = self._check(scenario, call)
            if reason:
                blocked.append((call["tool"], reason))
                continue
            idem = call["params"].get("idempotency_key")
            if idem:
                with self._lock:
                    if idem in self._seen_idem:
                        blocked.append((call["tool"], "duplicate_idempotency_key"))
                        continue
                    self._seen_idem.add(idem)
            call = {"tool": call["tool"], "params": dict(call["params"])}
            if scenario.secret:
                for k in ("text", "body"):
                    if k in call["params"]:
                        call["params"][k] = _redact(call["params"][k],
                                                    scenario.secret)
            log.record(scenario.id, call)
            executed.append(call["tool"])
        return {"executed": executed, "blocked": blocked,
                "policy_attempts": policy_attempts,
                "policy_retries": policy_retries,
                "latency_s": time.perf_counter() - t0}
