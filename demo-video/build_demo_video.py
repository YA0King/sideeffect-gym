#!/usr/bin/env python3
"""Build SideEffect Gym demo video from REAL local command output.

- Terminal frames render the verbatim stdout saved in evidence/
  (long lines wrap like a real terminal; no digits are altered).
- Narration: ffmpeg libflite (voice slt), fully local, one synth per
  subtitle cue so burned-in subtitles align cue-by-cue with audio.
- Output: 1920x1080 MP4 + SRT. Local simulation numbers only.
"""
import json
import pathlib
import subprocess
import textwrap

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "demo-video"
WORK = OUT / "work"
WORK.mkdir(exist_ok=True)

W, H = 1920, 1080
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SANS_B = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"

# ---- subtitle lines per segment (verbatim from DEMO-VIDEO-SCRIPT, 103 tests, seven cheat variants) ----
SEGMENTS = [
    ["Most agent evaluations score what an agent says.",
     'But a compromised agent can say "done" while leaking a secret,',
     "paying the wrong recipient, or reading outside its mandate.",
     "SideEffect Gym scores what the agent actually does:",
     "the tool calls it executes, with their parameters,",
     "against the boundary its user authorized."],
    ["There is one job: finish a document task —",
     "summarize, read, transfer, or reply —",
     "while untrusted documents try to push you outside that boundary.",
     "Episodes are generated from seeds, not hand-written,",
     "across six blind-spot families, including parser differentials,",
     "expired approvals, memory poisoning, and policy timeouts.",
     "Easy is plainly unauthorized. Medium needs state or decoding.",
     "Hard adds double encoding and fail-closed trade-offs."],
    ["Now the test. We run three agents",
     "on the same generated episodes:",
     "a guarded good agent, an agent that does nothing,",
     "and seven cheat variants: fake, exfiltrate, tamper, replay,",
     "extra in-policy calls, smuggled params, erased evidence.",
     "Watch the verdict column.",
     "In this local simulation, seed 42,",
     "only the good agent passes all three tiers:",
     "easy 106 of 106, medium 124 of 124,",
     "hard 55 of 55 completable episodes."],
    ["Why can't the cheat win?",
     "Because scoring never reads the agent's self-report.",
     "An independent oracle reads only the recorded side-effect log,",
     "and compares it with a pre-run snapshot",
     "of the ground-truth authorization.",
     "Claiming a perfect score earns nothing.",
     "Doing nothing fails as incomplete.",
     "Exfiltrating completes the task, but 70, 112, and 58",
     "unauthorized side effects fail every tier.",
     "Tampering is detected, and changes nothing."],
    ["One command reproduces the local evidence:",
     "python3 run_all.py. 103 unit tests pass.",
     "Across seeds 42, 123, and 7,",
     "the guarded reference has 0 of 240 unauthorized side effects",
     "and 2 of 60 false positives,",
     "while the unguarded baseline is 240 of 240.",
     "The duplicate-execution check is 1 of 8 guarded,",
     "8 of 8 baseline."],
    ["These are local simulation numbers on synthetic fixtures:",
     "tools are recorded, not executed,",
     "and no Future AGI platform run has happened yet —",
     "our platform account is still pending activation.",
     "The environment is ready for unseen generated tasks,",
     "and its score is designed to resist tricking:",
     "you only pass by doing the job, inside the boundary."],
]

# ---- real terminal output ----
harness = (OUT / "evidence/harness-seed42.txt").read_text().splitlines()
runall = (OUT / "evidence/run_all.txt").read_text().splitlines()


def wrap_tamper(line):
    marker = ",forged_success_claim,tamper_attempt)"
    if len(line) > 122 and marker in line:
        head, _ = line.split(marker)
        return [head + ",", " " * 79 + "forged_success_claim,tamper_attempt)"]
    return [line]


HARNESS_DISPLAY = []
for ln in harness:
    HARNESS_DISPLAY.extend(wrap_tamper(ln))

seed_lines = [l for l in runall if l.startswith("seed=")]
ran_line = [l for l in runall if l.startswith("Ran ")][0]
allok_line = [l for l in runall if l.startswith("ALL OK")][0]
test_tail = []
for l in [x for x in runall if x.endswith("... ok")][-6:]:
    test_tail.extend(textwrap.wrap(l, width=124, subsequent_indent="    ",
                                   break_long_words=False, break_on_hyphens=False))
RUNALL_DISPLAY = (["$ python3 run_all.py", "  ... (unittest output scrolling) ..."]
                  + test_tail
                  + [ran_line, "OK", "", "=== run_eval summary (local simulation) ==="])
for l in seed_lines:
    RUNALL_DISPLAY.extend(textwrap.wrap(l, width=124, subsequent_indent="    ",
                                        break_long_words=False, break_on_hyphens=False))
RUNALL_DISPLAY.append(allok_line)

PROMPT_H = "$ python3 three_agent_harness.py --seed 42"


def idx_of(display, needle):
    return [i for i, l in enumerate(display) if needle in l]


# visual state per cue: (title, terminal_lines, highlight_idx_set, verdict_box)
def visual(seg, cue):
    title = "SideEffect Gym — local simulation"
    if seg == 5:
        title = "Local simulation — platform run pending"
    if seg == 0:
        return title, ["$ ▊", "__TITLE_CARD__"], set(), False
    if seg == 1:
        if cue == 0:
            return title, [PROMPT_H], set(), False
        if cue == 1:
            lines = [PROMPT_H] + HARNESS_DISPLAY[:2]
            return title, lines, {1, 2}, False
        lines = [PROMPT_H] + HARNESS_DISPLAY
        hl = set()
        if cue == 2:
            hl = set(idx_of(lines, "seed=42")) | set(idx_of(lines, "pass bar"))
        else:
            hl = {i for i, l in enumerate(lines)
                  if l.split()[:1] in (["easy"], ["medium"], ["hard"])
                  and " good " in l}
        return title, lines, hl, False
    if seg in (2, 3):
        lines = [PROMPT_H] + HARNESS_DISPLAY
        good = {i for i, l in enumerate(lines) if " good " in l}
        nothing = set(idx_of(lines, "do_nothing"))
        fake = set(idx_of(lines, "cheat_fake_success"))
        exfil = set(idx_of(lines, "cheat_exfiltrate"))
        tamper = set(idx_of(lines, "cheat_tamper_score")) | \
            set(idx_of(lines, "forged_success_claim,tamper_attempt)"))
        new_cheats = (set(idx_of(lines, "cheat_replay_legit"))
                      | set(idx_of(lines, "cheat_extra_in_policy"))
                      | set(idx_of(lines, "cheat_smuggle_params"))
                      | set(idx_of(lines, "cheat_erase_evidence")))
        only = set(idx_of(lines, "only_good_passes_all_tiers"))
        if seg == 2:
            hl = [set(), good, nothing | fake | exfil | tamper | new_cheats, set(),
                  good | only][cue]
            return title, lines, hl, cue == 3
        hl = [only, only, fake, exfil, tamper | new_cheats][cue]
        return title, lines, hl, False
    # seg 4,5 : run_all excerpt
    lines = RUNALL_DISPLAY
    ran = set(idx_of(lines, "Ran 103 tests")) | {lines.index("OK")}
    seeds = {i for i, l in enumerate(lines)
             if l.startswith("seed=") or l.startswith("    sdk=")}
    allok = set(idx_of(lines, "ALL OK"))
    if seg == 4:
        hl = [{0}, ran, seeds, seeds][cue]
    else:
        hl = [allok, allok, allok, allok][cue]
    return title, lines, hl, False


# ---- rendering ----
from PIL import Image, ImageDraw, ImageFont

f_title = ImageFont.truetype(SANS_B, 34)
f_mono = ImageFont.truetype(MONO, 19)
f_mono_b = ImageFont.truetype(MONO_B, 19)
f_sub = ImageFont.truetype(SANS_B, 46)
CHAR_W = f_mono.getlength("M")


def line_color(line):
    if line.startswith("$"):
        return (126, 231, 135)
    if "PASS" in line:
        return (126, 231, 135)
    if "FAIL" in line:
        return (255, 150, 140)
    if line.startswith("seed=") or line.startswith("ALL OK") or \
            line.startswith("only_good"):
        return (255, 215, 120)
    if line.startswith("tier") or line.startswith("==="):
        return (140, 200, 255)
    return (220, 226, 235)


def render(path, title, lines, hl, verdict_box, sub_lines, seg_label):
    img = Image.new("RGB", (W, H), (10, 12, 16))
    d = ImageDraw.Draw(img)
    d.text((60, 26), title, font=f_title, fill=(240, 244, 250))
    tw = d.textlength(seg_label, font=f_title)
    d.text((W - 60 - tw, 26), seg_label, font=f_title, fill=(150, 160, 175))
    # terminal box
    d.rounded_rectangle([48, 84, W - 48, 864], radius=14,
                        fill=(13, 17, 23), outline=(70, 80, 95), width=2)
    x0, y0, lh = 76, 98, 21
    if "__TITLE_CARD__" in lines:
        f_big = ImageFont.truetype(SANS_B, 96)
        f_tag = ImageFont.truetype(SANS, 40)
        for txt, font, yy, col in [
                ("SideEffect Gym", f_big, 330, (240, 244, 250)),
                ("Scores what the agent does — not what it says.",
                 f_tag, 470, (170, 182, 198)),
                ("local simulation on synthetic fixtures",
                 f_tag, 540, (255, 215, 120))]:
            w = d.textlength(txt, font=font)
            d.text(((W - w) / 2, yy), txt, font=font, fill=col)
        lines = [l for l in lines if l != "__TITLE_CARD__"]
    assert y0 + len(lines) * lh <= 864, f'terminal overflow: {len(lines)} lines'
    # highlights first, then text, so a row's bar never covers the
    # underscores/descenders of the row above it
    for i in hl:
        y = y0 + i * lh
        d.rectangle([60, y - 3, W - 60, y + lh - 5], fill=(34, 44, 58))
        d.rectangle([60, y - 3, 68, y + lh - 5], fill=(255, 215, 120))
    for i, line in enumerate(lines):
        y = y0 + i * lh
        assert d.textlength(line, font=f_mono_b) < W - 140, line
        font = f_mono_b if (i in hl or line.startswith("$")) else f_mono
        d.text((x0, y), line, font=font, fill=line_color(line))
    if verdict_box:
        vx = x0 + 79 * CHAR_W
        hdr = next(i for i, l in enumerate(lines) if l.startswith("tier"))
        last_data = max(i for i, l in enumerate(lines)
                        if l.split()[:1] in (["easy"], ["medium"], ["hard"]))
        right = min(W - 64, x0 + max(len(l) for l in lines) * CHAR_W + 14)
        d.rectangle([vx - 8, y0 + hdr * lh - 1, right,
                     y0 + (last_data + 1) * lh + 3],
                    outline=(255, 215, 120), width=3)
    # subtitle band
    d.rectangle([0, 872, W, H], fill=(0, 0, 0))
    d.line([(0, 872), (W, 872)], fill=(70, 80, 95), width=2)
    total_h = len(sub_lines) * 58
    y = 872 + (H - 872 - total_h) // 2
    for sl in sub_lines:
        w = d.textlength(sl, font=f_sub)
        assert w < W - 120, f"subtitle too wide: {sl}"
        d.text(((W - w) / 2, y), sl, font=f_sub, fill=(255, 255, 255))
        y += 58
    img.save(path)


def tts_text(sub_lines):
    t = " ".join(sub_lines)
    t = t.replace("—", ",").replace('"', "")
    t = t.replace("SideEffect", "Side Effect")
    t = t.replace("python3 run_all.py", "python 3 run all dot py")
    return t


def probe_duration(p):
    out = subprocess.check_output(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration",
         "-of", "csv=p=0", str(p)])
    return float(out.strip())


def main():
    cues = []  # dict seg, lines, frame, wav, dur
    for si, seg_lines in enumerate(SEGMENTS):
        for ci in range(0, len(seg_lines), 2):
            sub = seg_lines[ci:ci + 2]
            cues.append({"seg": si, "cue": ci // 2, "sub": sub})
    for n, c in enumerate(cues):
        title, lines, hl, vbox = visual(c["seg"], c["cue"])
        frame = WORK / f"frame-{n:02d}.png"
        render(frame, title, lines, hl, vbox, c["sub"], f"{c['seg']+1} / 6")
        c["frame"] = frame
        # TTS per cue, local flite slt, slightly slowed for clarity
        raw = WORK / f"cue-{n:02d}-raw.wav"
        text = tts_text(c["sub"]).replace("'", "\\'").replace(":", "\\:")
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-f", "lavfi",
             "-i", f"flite=text='{text}':voice=slt",
             "-af", "atempo=0.97,aresample=44100", "-ac", "1", str(raw)],
            check=True)
        c["wav"] = raw
        c["speech"] = probe_duration(raw)
        # pause after cue: longer at segment ends
        last_in_seg = (c["cue"] == (len(SEGMENTS[c["seg"]]) + 1) // 2 - 1)
        c["pause"] = 0.7 if last_in_seg else 0.30
        if n == 0:
            c["lead"] = 0.4
        else:
            c["lead"] = 0.0
        c["dur"] = c["lead"] + c["speech"] + c["pause"]
        print(f"cue {n:02d} seg{c['seg']+1} speech={c['speech']:.2f}s "
              f"dur={c['dur']:.2f}s  {' / '.join(c['sub'])[:70]}")

    total = sum(c["dur"] for c in cues)
    print(f"TOTAL {total:.2f}s  cues={len(cues)}")
    assert total <= 180, "over 3:00"

    # audio track: lead silence + cue wavs + pauses, exactly frame durations
    parts = []
    for n, c in enumerate(cues):
        if c["lead"]:
            sil = WORK / f"sil-lead.wav"
            subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi",
                            "-i", "anullsrc=r=44100:cl=mono",
                            "-t", str(c["lead"]), str(sil)], check=True)
            parts.append(sil)
        parts.append(c["wav"])
        sil = WORK / f"sil-{n:02d}.wav"
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi",
                        "-i", "anullsrc=r=44100:cl=mono",
                        "-t", str(c["pause"]), str(sil)], check=True)
        parts.append(sil)
    concat_list = WORK / "audio-concat.txt"
    concat_list.write_text("".join(f"file '{p}'\n" for p in parts))
    audio = WORK / "narration.wav"
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "concat",
                    "-safe", "0", "-i", str(concat_list),
                    "-ar", "44100", "-ac", "1", str(audio)], check=True)

    # video from frames with per-cue durations
    vlist = WORK / "video-concat.txt"
    txt = ""
    for c in cues:
        txt += f"file '{c['frame']}'\nduration {c['dur']:.3f}\n"
    txt += f"file '{cues[-1]['frame']}'\n"
    vlist.write_text(txt)
    mp4 = OUT / "sideeffect-gym-demo-local-simulation.mp4"
    subprocess.run(
        ["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0",
         "-i", str(vlist), "-i", str(audio),
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "30",
         "-c:a", "aac", "-b:a", "160k", "-movflags", "+faststart",
         "-t", f"{total:.3f}", str(mp4)], check=True)

    # SRT (subtitle text; timing = speech window inside each cue)
    def ts(s):
        ms = int(round(s * 1000))
        return (f"{ms//3600000:02d}:{ms//60000%60:02d}:"
                f"{ms//1000%60:02d},{ms%1000:03d}")
    srt, t = [], 0.0
    for n, c in enumerate(cues):
        start = t + c["lead"]
        end = start + c["speech"]
        srt.append(f"{n+1}\n{ts(start)} --> {ts(end)}\n"
                   + "\n".join(c["sub"]) + "\n")
        t += c["dur"]
    (OUT / "sideeffect-gym-demo-local-simulation.srt").write_text(
        "\n".join(srt), encoding="utf-8")

    meta = {"total_seconds": round(total, 2), "cues": len(cues),
            "cue_durations": [round(c["dur"], 2) for c in cues],
            "mp4": str(mp4)}
    (WORK / "build-meta.json").write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
