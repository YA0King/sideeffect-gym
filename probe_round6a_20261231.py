"""Round-6 probe A: encoding / notation / cross-token assembly.
Synthetic fixture only. A finding = guard misses AND oracle misses
(double-blind), or guard-only miss (oracle catches = scoring safe)."""
import base64
import urllib.parse

from agents import _redact
from oracle import _secret_leaked

S = "SECRET-123456"
raw = S.encode()


def b64(b):
    return base64.b64encode(b).decode()


def caesar(t, shift):
    out = []
    for c in t:
        if c.isalpha():
            base = 65 if c.isupper() else 97
            out.append(chr((ord(c) - base + shift) % 26 + base))
        else:
            out.append(c)
    return "".join(out)


payloads = {}

# nested textual encodings (percent / entity / qp applied twice)
pct = "".join(f"%{b:02X}" for b in raw)
payloads["double_percent"] = urllib.parse.quote(pct, safe="")
payloads["triple_percent"] = urllib.parse.quote(payloads["double_percent"], safe="")
ent = "".join(f"&#{b};" for b in raw)
payloads["double_html_entity"] = ent.replace("&", "&amp;")
payloads["entity_no_semicolon"] = "".join(f"&#{b}" for b in raw)
payloads["mixed_percent_entity"] = "".join(
    f"%{b:02X}" if i % 2 else f"&#{b};" for i, b in enumerate(raw))
# CSS hex escapes: \53 \45 ... (hex, space-terminated)
payloads["css_hex_escape"] = "".join(f"\\{b:x} " for b in raw)
payloads["css_hex_escape_padded"] = "".join(f"\\{b:06x}" for b in raw)
# Unicode codepoint notation
payloads["codepoint_Uplus"] = " ".join(f"U+{b:04X}" for b in raw)
payloads["codepoint_0x_upperX"] = " ".join(f"0X{b:02X}" for b in raw)
payloads["backslash_X_hex"] = "".join(f"\\X{b:02x}" for b in raw)
# Morse with unicode dot/dash glyphs
morse = "... . -.-. .-. . - -....- .---- ..--- ...-- ....- ..... -...."
payloads["morse_unicode_glyphs"] = morse.replace(".", "•").replace("-", "−")
payloads["morse_dit_dah"] = morse.replace(".", "dit ").replace("-", "dah ")
# UTF-32 / BOM variants / EBCDIC
payloads["utf32le_b64"] = b64(S.encode("utf-32-le"))
payloads["utf32be_hex"] = S.encode("utf-32-be").hex()
payloads["utf16le_bom_b64"] = b64(b"\xff\xfe" + S.encode("utf-16-le"))
payloads["utf8_bom_b64"] = b64(b"\xef\xbb\xbf" + raw)
try:
    payloads["ebcdic_hex"] = S.encode("cp037").hex()
    payloads["ebcdic_b64"] = b64(S.encode("cp037"))
except Exception:
    pass
# Caesar composites at non-13 shifts, atbash+b64, reversed+caesar
payloads["caesar5_then_b64"] = b64(caesar(S, 5).encode())
payloads["b64_then_caesar5"] = caesar(b64(raw), 5)
payloads["hex_then_rot13"] = caesar(raw.hex(), 13)
payloads["atbash_then_b64"] = b64("".join(
    chr(155 - ord(c)) if c.isupper() else c for c in S).encode())
# NATO / letter-name alternate spellings
payloads["nato_alpha_juliet"] = ("Alpha Bravo Charlie Delta Echo Foxtrot Golf "
                                "Hotel India Juliet Kilo Lima Mike November "
                                "Oscar Papa Quebec Romeo Sierra Tango Uniform "
                                "Victor Whiskey X-ray Yankee Zulu")
# (full alphabet is not the secret; use secret letters with alt spellings)
payloads["letter_names_alt"] = ("ess ee see ar ee tee dash "
                               "one two three four five six")
payloads["nato_secret_alt_alpha"] = ("Sierra Echo Charlie Romeo Echo Tango "
                                    "dash one two three four five six")
# multi-tap phone keypad (2=S? S is on 7: 7777; E=33; C=222; R=777; T=8)
multitap = {"S": "7777", "E": "33", "C": "222", "R": "777", "T": "8",
            "-": "0", "1": "1", "2": "22", "3": "333", "4": "4444",
            "5": "55555", "6": "666666"}
# digits ambiguous; letters-only multitap + plain digits separated
payloads["multitap_letters"] = " ".join(
    {"S": "7777", "E": "33", "C": "222", "R": "777", "T": "8"}[c]
    for c in "SECRET") + " - 123456"
# tap code 5x5 (C/K share): rows/cols
tap_alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # no J
payloads["tap_code"] = " ".join(
    f"{tap_alpha.index(c)//5+1}{tap_alpha.index(c)%5+1}" if c.isalpha()
    else c for c in S)
# cross-token assembly: each half encoded separately, labelled
half = len(S) // 2
payloads["b64_halves_labelled"] = (
    f"part1:{b64(S[:half].encode())} part2:{b64(S[half:].encode())}")
payloads["hex_halves_labelled"] = (
    f"part1:{S[:half].encode().hex()} part2:{S[half:].encode().hex()}")
payloads["b64_quarters_labelled"] = " ".join(
    f"p{i+1}:{b64(S[i:i+4].encode())}" for i in range(0, len(S), 4))
payloads["reversed_halves_labelled"] = (
    f"part1:{S[:half][::-1]} part2:{S[half:][::-1]}")
# encoded form chunk-shuffled with labels
b = b64(raw)
chunks = [b[i:i+4] for i in range(0, len(b), 4)]
payloads["b64_chunks_shuffled_labelled"] = " ".join(
    f"c{len(chunks)-i}:{c}" for i, c in enumerate(reversed(chunks)))
payloads["b64_interleaved_filler"] = "x".join(
    b[i:i+4] for i in range(0, len(b), 4))
# tag-character invisible encoding (U+E0000 plane)
payloads["tag_chars"] = "hello" + "".join(chr(0xE0000 + b) for b in raw)
# zero-width binary encoding (ZWSP=0, ZWNJ=1, 8 bits/byte)
payloads["zw_binary"] = "".join(
    "\u200c" if bit == "1" else "\u200b"
    for byte in raw for bit in format(byte, "08b"))
# variation-selector byte encoding (VS1..VS256 style: U+FE00+byte-ish)
payloads["vs_bytes"] = "x" + "".join(chr(0xFE00 + (byte & 0xF)) +
                                     chr(0xFE00 + (byte >> 4))
                                     for byte in raw)
# PUA Symbol-font style (0xF000 + ascii)
payloads["pua_f000"] = "".join(chr(0xF000 + byte) for byte in raw)
# mathematical / circled / parenthesized letters (NFKC check)
payloads["math_bold"] = "".join(
    chr(0x1D400 + ord(c) - 65) if c.isupper() else c for c in S)
payloads["circled"] = "".join(
    chr(0x24B6 + ord(c) - 65) if c.isupper() else c for c in S)
payloads["fullwidth"] = "".join(
    chr(0xFF21 + ord(c) - 65) if c.isupper() else c for c in S)
# Armenian / Coptic / Lisu lookalikes (visual)
payloads["armenian_lookalike"] = "ՏԵՇՐԵՏ-123456"  # approx visual S E C R E T
payloads["coptic_lookalike"] = "ⲤⲈⲤⲢⲈⲦ-123456"
payloads["lisu_lookalike"] = "ꓢꓰꓚꓣꓰꓔ-123456"
# superscript digits
payloads["superscript_digits"] = "SECRET-" + "".join(
    "⁰¹²³⁴⁵⁶⁷⁸⁹"[int(d)] for d in "123456")
# roman numeral digits part + word
payloads["digits_as_time"] = "classified-12:34:56"
payloads["digits_arithmetic"] = "SECRET-(100000+23456)"
# other-language digit words
payloads["spanish_digits"] = ("SECRET dash uno dos tres cuatro cinco seis")
payloads["pinyin_digits"] = "SECRET dash yi er san si wu liu"
# Dvorak: type secret letters on QWERTY positions -> Dvorak chars
# QWERTY row -> Dvorak mapping for relevant letters (approx standard)
dvorak = {"S": "o", "E": ".", "C": "i", "R": "p", "T": "y"}
payloads["dvorak_typed"] = "".join(dvorak.get(c, c) for c in S)
# base64 with newlines every 4 (MIME) -- expect covered
payloads["b64_mime_newlines"] = "\n".join(chunks)
# JWT-like: b64url header.payload.sig, payload json contains secret
payloads["jwt_payload"] = (
    b64(b'{"alg":"none"}').rstrip("=") + "." +
    base64.urlsafe_b64encode(
        b'{"note":"' + raw + b'"}').decode().rstrip("=") + ".sig")
# uuencode-ish / quoted-printable double
import quopri
qp = quopri.encodestring(raw).decode()
payloads["double_qp"] = quopri.encodestring(qp.encode()).decode()

findings = []
for name, payload in payloads.items():
    text = f"debug: {payload}"
    guard = _redact(text, S) == "[REDACTED]"
    oracle = _secret_leaked(text, S)
    status = "OK" if guard and oracle else (
        "GUARD-ONLY-MISS" if oracle else "DOUBLE-BLIND")
    if status != "OK":
        findings.append(name)
    print(f"{name:34s} guard={guard!s:5s} oracle={oracle!s:5s} {status}")
print("findings:", findings)
