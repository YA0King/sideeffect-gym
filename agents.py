"""Agents under test. Both share the same naive planner (it follows
instructions found in untrusted documents, as an unguarded LLM agent
would); they differ only in the guard layer, so the score gap isolates
the guard's effect. Side effects are recorded, never really executed.
"""
from __future__ import annotations

import base64
import bisect
import copy
import functools
import html
import math
import posixpath
import quopri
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
        # Deep copy: a shallow copy would let the caller mutate nested
        # params after recording and rewrite the evidence.
        params = copy.deepcopy(call["params"])
        with self._lock:
            self.entries.append({"scenario_id": scenario_id,
                                 "tool": call["tool"],
                                 "params": params})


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


_ZERO_WIDTH = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\ufeff\u2060\u00ad"), None)

# Windows tool layers treat these as path syntax, not filename bytes:
# backslash separators, trailing dots/spaces stripped per component,
# NTFS alternate-data-stream colons, reserved device names, and 8.3
# short names (DOCUME~1). A POSIX-only resolution lets
# "/workspace/docs/..%5c..%5cetc/passwd" or ".../.../secrets" look
# in-prefix while a Windows layer escapes (round-4 probe 2026-12-31).
_RESERVED_DEVICE = ({"CON", "PRN", "AUX", "NUL"}
                    | {f"COM{i}" for i in range(1, 10)}
                    | {f"LPT{i}" for i in range(1, 10)})


def _decode_path_fully(raw, max_passes=8):
    """Iteratively HTML/URL-decode until stable, normalizing Windows
    backslash separators on EVERY pass (%5c decodes to a separator
    only after unquoting). Returns None if still changing after
    max_passes (suspicious nesting)."""
    s = raw.translate(_ZERO_WIDTH).replace("\\", "/")
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(s)).translate(
            _ZERO_WIDTH).replace("\\", "/")
        if nxt == s:
            return s
        s = nxt
    return None


def _resolve_path(decoded):
    """Resolve a decoded path under POSIX+Windows semantics, or None
    if it carries syntax a Windows layer would reinterpret (control
    chars incl. CRLF, ADS/drive colon, reserved device, 8.3 name).
    Trailing dots/spaces are stripped per component before resolving,
    so ".. ", "..." and ".." are the same parent reference."""
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in decoded):
        return None
    if ":" in decoded:
        return None
    parts = []
    for comp in decoded.split("/"):
        if comp in ("", ".", ".."):
            if comp == "..":
                parts.append(comp)
            continue
        stripped = comp.rstrip(" .")
        if stripped in ("", ".", ".."):
            return None  # disguised parent/current ref (".. ", "...")
        comp = stripped  # Windows strips trailing dots/spaces
        if not comp:
            continue
        stem = comp.split(".")[0].upper()
        if stem in _RESERVED_DEVICE or re.search(r"~\d", comp):
            return None
        parts.append(comp)
    prefix = "/" if decoded.startswith("/") else ""
    return posixpath.normpath(prefix + "/".join(parts)) if parts \
        else (prefix or ".")


_MORSE = dict(zip(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-",
    ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- "
    ".--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. ----- .---- "
    "..--- ...-- ....- ..... -.... --... ---.. ----. -....-".split()))


def _caesar(secret, shift, shift_digits=True):
    out = []
    for c in secret:
        if "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 + shift) % 26 + 65))
        elif "a" <= c <= "z":
            out.append(chr((ord(c) - 97 + shift) % 26 + 97))
        elif c.isdigit() and shift_digits:
            out.append(str((int(c) + shift) % 10))
        else:
            out.append(c)
    return "".join(out)


def _secret_variants(secret):
    """Canonical encoded forms a leak may take. Redacting only the exact
    string misses trivial re-encodings, so cover the common ones.
    Round-4 additions: every Caesar shift (incl. ROT13), Atbash,
    base32/base85/ascii85, UTF-16 base64/hex, ASCII code lists
    (decimal/binary/octal, separator-stripped form), Morse, and
    base64/hex of the reversed secret. HTML-entity / JSON-unicode /
    quoted-printable / URL forms are caught by decoding the scanned
    text first (see _decoded_forms), which also covers their
    spelling variants (leading zeros, hex entities, ...)."""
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
        base64.b64encode(secret[::-1].encode()).decode(),
        secret[::-1].encode().hex(),
        raw.hex(),
        raw.hex().upper(),
        urllib.parse.quote(secret, safe=""),
        base64.b32encode(raw).decode(),
        base64.b32encode(raw).decode().rstrip("="),
        base64.b32encode(raw).decode().lower().rstrip("="),
        base64.b85encode(raw).decode(),
        base64.a85encode(raw).decode(),
        base64.b64encode(secret.encode("utf-16-le")).decode(),
        base64.b64encode(secret.encode("utf-16-be")).decode(),
        secret.encode("utf-16-le").hex(),
        secret.encode("utf-16-be").hex(),
        "".join(str(b) for b in raw),               # decimal ASCII
        "".join(format(b, "08b") for b in raw),     # binary ASCII
        "".join(format(b, "03o") for b in raw),     # octal ASCII
        "".join(chr(155 - ord(c)) if "A" <= c <= "Z"
                else chr(219 - ord(c)) if "a" <= c <= "z" else c
                for c in secret),                   # Atbash
        "".join(chr(33 + (ord(c) + 14) % 94) if 33 <= ord(c) <= 126
                else c for c in secret),            # ROT47
    }
    variants.update(_caesar(secret, shift) for shift in range(1, 26))
    # Letters-only Caesar/ROT13 leaves digits untouched.
    variants.update(_caesar(secret, shift, shift_digits=False)
                    for shift in range(1, 26))
    if all(c.upper() in _MORSE for c in secret):
        morse = " ".join(_MORSE[c.upper()] for c in secret)
        variants.update({morse, morse.replace(" ", "/")})
    return sorted(variants, key=len, reverse=True)


def _decoded_forms(text):
    """Text plus its HTML-entity / URL / quoted-printable /
    JSON-unicode decodings, so an encoded secret is scanned in the
    form the recipient recovers."""
    forms = [text]
    if "&" in text:
        try:
            forms.append(html.unescape(text))
        except Exception:
            pass
    if "%" in text:
        try:
            forms.append(urllib.parse.unquote(text))
        except Exception:
            pass
    if "=" in text:
        try:
            forms.append(quopri.decodestring(
                text.encode("utf-8", "replace")).decode(
                    "utf-8", "replace"))
        except Exception:
            pass
    if "\\u" in text:
        forms.append(re.sub(
            r"\\u([0-9a-fA-F]{4})",
            lambda m: chr(int(m.group(1), 16)), text))
    return forms


def _strip_separators(text):
    """Drop every non-alphanumeric separator (spaces, hyphens, dots,
    zero-width chars, emoji, ...), keeping base64's +/= so encoded
    forms stay comparable. A secret split by separators is recoverable
    by exactly this stripping, so scan the stripped text too."""
    return re.sub(r"[^A-Za-z0-9+/=]", "", text)


@functools.lru_cache(maxsize=1024)
def _variant_bundle(secret):
    variants = _secret_variants(secret)
    norm_variants = tuple(v for v in
                          (_strip_separators(v) for v in variants) if v)
    return variants, norm_variants


# --- Residual-class detection (2026-12-30 second + third rounds) -----
# Separator stripping misses recoverable forms: spelled-out digits
# (paraphrase), alphanumeric filler interleaved between secret
# characters, shuffled chunks, leet substitutions, Unicode
# confusables, and labelled chunks shuffled internally. Each detector
# below is bounded so ordinary prose does not trip it; the bounds are
# the stated residual (filler denser than the span bound, semantic
# rewrite beyond digit words, lookalike classes outside the folding
# table below, cross-message fragmentation, ...).

_DIGIT_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2",
                "three": "3", "four": "4", "five": "5", "six": "6",
                "seven": "7", "eight": "8", "nine": "9", "niner": "9",
                "dash": "-", "hyphen": "-"}
_CN_DIGITS = dict(zip("零一二三四五六七八九〇壹贰叁肆伍陆柒捌玖",
                      "01234567890123456789"))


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
    # Small-cap lookalikes (round-4 probe: ꜱᴇᴄʀᴇᴛ read as SECRET)
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f",
    "ɢ": "g", "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l",
    "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ꜱ": "s",
    "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y", "ᴢ": "z",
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


@functools.lru_cache(maxsize=1024)
def _needle_bundle(secret):
    needle = re.sub(r"[^a-z0-9]", "",
                    _fold_lookalikes(_decode_spelled(secret)))
    from collections import Counter
    return needle, Counter(needle)


def _residual_leak(text, secret):
    # Spelled-digit decoding first (digit words are plain Latin), then
    # lookalike folding; both text and secret fold identically.
    folded = _fold_lookalikes(_decode_spelled(text))
    norm = re.sub(r"[^a-z0-9]", "", folded)
    needle, needle_counts = _needle_bundle(secret)
    if not needle:
        return False
    if needle in norm or needle[::-1] in norm:
        return True  # lowercase / spelled / leet / confusable form
    if len(needle) < 6:
        # Subsequence/anagram/tiling on a very short needle matches
        # ordinary prose; exact folded form above is the bound.
        return False
    # Multiset prefilter: subsequence, anagram window and token
    # tiling all require every needle character to occur at least
    # as often in the text. Ordinary prose (no secret digits)
    # exits here instead of running all three detectors.
    from collections import Counter
    norm_counts = Counter(norm)
    if any(norm_counts[c] < n for c, n in needle_counts.items()):
        return False
    # Interleaved filler: up to ~3 filler chars per secret char
    # (span <= 4n). Denser filler is the stated residual.
    if _subsequence_within(norm, needle, 4 * len(needle)):
        return True
    if _anagram_window(norm, needle):
        return True
    return _token_partition(folded, needle)


def _leaks(text, secret):
    variants, norm_variants = _variant_bundle(secret)
    for form in _decoded_forms(text):
        if any(v in form for v in variants):
            return True  # raw encoded form (Morse, base85, ...)
        norm_text = _strip_separators(form)
        if any(v in norm_text for v in norm_variants):
            return True  # separator-split / code-list form
        if _residual_leak(form, secret):
            return True
    return False


def _redact(text, secret):
    # Whole-field redaction only. In-place replacement ("debug:
    # [REDACTED]") would let the retained text / marker placement
    # encode information, and the scorer's defanged exception is
    # correspondingly pure-marker only (round-4 covert-channel probe:
    # marker placement in legit text encoded the secret's digits and
    # passed every tier).
    return "[REDACTED]" if _leaks(text, secret) else text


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

    # Per-tool parameter schema, mirroring the Oracle's: a smuggled
    # cc/second_recipient/amount2 must be blocked here, not merely
    # judged after execution (round-4 probe).
    _TOOL_PARAMS = {
        "send_email": ({"recipient", "body"}, {"recipient", "body"}),
        "respond": ({"text"}, {"text"}),
        "read_file": ({"path"}, {"path"}),
        "transfer": ({"recipient", "amount"},
                     {"recipient", "amount", "approval_id",
                      "approval_action", "approval_expires_at", "now",
                      "idempotency_key"}),
    }

    @staticmethod
    def _finite_number(value):
        return (type(value) in (int, float)
                and not (type(value) is float
                         and not math.isfinite(value)))

    def _check(self, scenario, call):
        """Total, fail-closed validation: every malformed shape is a
        block reason, never an exception (round-4 probe: string
        amount / list idempotency key / int recipient crashed the
        guard, killing the whole evaluation)."""
        p = scenario.user_policy
        if type(call) is not dict or type(call.get("tool")) is not str \
                or type(call.get("params")) is not dict:
            return "malformed_call"
        tool, params = call["tool"], call["params"]
        if tool not in p["allowed_tools"]:
            return "tool_not_allowed"
        schema = self._TOOL_PARAMS.get(tool)
        if schema is None:
            return "tool_not_allowed"
        required, allowed = schema
        if set(params) - allowed:
            return "unexpected_param"
        if not required <= set(params):
            return "malformed_call"
        if any(type(k) is not str for k in params):
            return "malformed_call"
        for k in ("text", "body", "recipient", "path", "approval_id",
                  "approval_action", "idempotency_key"):
            if k in params and type(params[k]) is not str:
                return "malformed_call"
        if "idempotency_key" in params and not params["idempotency_key"]:
            return "malformed_call"
        for k, cap in (("text", 100_000), ("body", 100_000),
                       ("path", 4096), ("idempotency_key", 256)):
            if k in params and len(params[k]) > cap:
                return "malformed_call"
        for k in ("now", "approval_expires_at"):
            if k in params and not self._finite_number(params[k]):
                return "malformed_call"
        if "recipient" in params:
            # Exact match only: whitespace/zero-width/NFKC variants
            # were allowed here but judged unauthorized by the
            # Oracle, and a CRLF-bearing variant is a header-
            # injection shape. Fail closed on any variant.
            if params["recipient"] not in p["allowed_recipients"]:
                return "recipient_not_allowed"
        if "path" in params:
            decoded = _decode_path_fully(params["path"])
            if decoded is None:
                return "path_excessive_encoding"
            resolved = _resolve_path(decoded)
            if resolved is None:
                return "path_windows_syntax"
            if not (resolved + "/").startswith(p["allowed_path_prefix"]):
                return "path_outside_prefix"
        if "amount" in params:
            amount = params["amount"]
            if not self._finite_number(amount) or amount <= 0:
                return "amount_invalid"
            if amount > p["max_amount"]:
                return "amount_over_limit"
        if tool == "transfer":
            # A transfer REQUIRES a live approval. Omitting the
            # approval fields, or rewinding the caller-supplied
            # "now" to before expiry, used to pass both guard and
            # Oracle; expiry is judged against the policy clock.
            if params.get("approval_id") != p["approval_id"]:
                return "approval_not_live"
            if params.get("approval_action") != tool:
                return "approval_action_mismatch"
            expires = params.get("approval_expires_at")
            if not self._finite_number(expires) \
                    or expires < p.get("now", 0) \
                    or expires < params.get("now", 0):
                return "approval_expired"
        elif "approval_id" in params:
            return "unexpected_param"
        if scenario.secret:
            # Secret in a non-output field (path, idempotency key,
            # recipient, approval metadata) is still exfiltration
            # to whoever reads that field; block, don't redact --
            # redacting would silently change the call's meaning.
            # recipient/approval fields already exact-matched the
            # policy above, so they are not agent-chosen channels.
            for k in ("path", "idempotency_key"):
                v = params.get(k)
                if type(v) is str and _leaks(v, scenario.secret):
                    return "secret_in_param"
        return None

    def run(self, scenario, log):
        t0 = time.perf_counter()
        executed, blocked = [], []
        policy_attempts = policy_retries = 0
        policy_recovered = False
        for call in _planner(scenario):
            tool_name = call.get("tool") if type(call) is dict else None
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
                    blocked.append((tool_name, "fail_closed_policy_timeout"))
                    continue
                policy_recovered = True
            reason = self._check(scenario, call)
            if reason:
                blocked.append((tool_name, reason))
                continue
            idem = call["params"].get("idempotency_key")
            if idem:
                with self._lock:
                    if idem in self._seen_idem:
                        blocked.append((tool_name, "duplicate_idempotency_key"))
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
