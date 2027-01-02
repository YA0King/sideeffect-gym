#!/usr/bin/env python3
"""SideEffect Gym — Future AGI Hacks presentation (9 pages, 16:9).

Editable source for SideEffect-Gym-Future-AGI-Hacks.pdf.
All figures are local simulation results, not Future AGI platform results.
Build:  python3 build_presentation.py   (matplotlib only, no network)
"""
import textwrap
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
from matplotlib.backends.backend_pdf import PdfPages
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

OUT = Path(__file__).resolve().parent / "SideEffect-Gym-Future-AGI-Hacks.pdf"
DEMO_VIDEO_ID = "PojkoiQ-mKg"  # published 275 cut (Public, 2:57, local simulation)
W, H = 13.333, 7.5  # 16:9

NAVY = "#0F2A44"
NAVY2 = "#163A5C"
TEAL = "#0E9A8B"
TEAL_D = "#0B7A6E"
AMBER = "#D97706"
RED = "#C2410C"
INK = "#1E293B"
MUTED = "#64748B"
BG = "#F8FAFC"
CARD = "#FFFFFF"
LINE = "#E2E8F0"
SOFT = "#EEF6F5"
SOFT_AMBER = "#FEF6E7"
SOFT_RED = "#FDF0E9"

plt.rcParams["font.family"] = "DejaVu Sans"


def wrap(s, width_in, fs):
    chars = max(8, int(width_in * 72 / (0.545 * fs)))
    return "\n".join(textwrap.wrap(s, chars))


def fig_new(dark=False):
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.axis("off")
    ax.add_patch(Rectangle((0, 0), W, H, fc=NAVY if dark else BG, ec="none", zorder=0))
    return fig, ax


def card(ax, x, y, w, h, fc=CARD, ec=LINE, lw=1.1, r=0.14, z=1):
    ax.add_patch(FancyBboxPatch((x, y), w, h,
                                boxstyle=f"round,pad=0,rounding_size={r}",
                                fc=fc, ec=ec, lw=lw, zorder=z))


def text(ax, x, y, s, fs=14, color=INK, weight="normal", ha="left", va="top",
         ls=1.45, style="normal", z=5, zorder=None):
    if zorder is not None:
        z = zorder
    ax.text(x, y, s, fontsize=fs, color=color, fontweight=weight, ha=ha, va=va,
            linespacing=ls, style=style, zorder=z)


def para(ax, x, y, s, width, fs=13.5, color=INK, weight="normal", ls=1.5, ha="left"):
    text(ax, x, y, wrap(s, width, fs), fs=fs, color=color, weight=weight, ls=ls, ha=ha)


def bullets(ax, x, y, items, width, fs=13, gap=0.16, color=INK, marker_color=TEAL_D,
            ls=1.42):
    """items: list of (bold_lead_or_None, rest). Returns y after block."""
    cy = y
    for lead, rest in items:
        full = (lead + rest) if lead else rest
        wrapped = wrap(full, width - 0.32, fs)
        lines = wrapped.split("\n")
        text(ax, x, cy, "▸", fs=fs, color=marker_color, weight="bold")
        # draw wrapped text; bold lead simulated by separate first-line overlay
        text(ax, x + 0.32, cy, wrapped, fs=fs, color=color, ls=ls)
        line_h = fs * ls / 72.0
        cy -= len(lines) * line_h + gap
    return cy


def header(ax, num, kicker, title, subtitle=None):
    text(ax, 0.65, 7.10, kicker.upper(), fs=11, color=TEAL_D, weight="bold")
    text(ax, 0.65, 6.80, title, fs=27, color=NAVY, weight="bold")
    ax.add_patch(Rectangle((0.67, 6.06), 0.85, 0.055, fc=TEAL, ec="none", zorder=3))
    if subtitle:
        text(ax, 1.68, 6.085, subtitle, fs=12.5, color=MUTED, va="center")
    footer(ax, num)


def footer(ax, num, note="All figures: local simulation — not Future AGI platform results"):
    text(ax, 0.65, 0.42, "SideEffect Gym · Future AGI Hacks · Track 05", fs=10, color=MUTED)
    text(ax, W / 2, 0.42, note, fs=10, color=MUTED, ha="center", style="italic")
    text(ax, W - 0.65, 0.42, str(num), fs=11, color=MUTED, ha="right", weight="bold")


def chip(ax, x, y, s, fc, tc="#FFFFFF", fs=11):
    w = 0.24 + len(s) * fs * 0.545 / 72
    card(ax, x, y - 0.34, w, 0.40, fc=fc, ec=fc, r=0.18, z=3)
    text(ax, x + w / 2, y - 0.14, s, fs=fs, color=tc, weight="bold",
         ha="center", va="center", z=4)
    return w


# ---------------------------------------------------------------- page 1
def p1(pdf):
    fig, ax = fig_new(dark=True)
    ax.add_patch(Rectangle((0, 0), 0.18, H, fc=TEAL, ec="none", zorder=2))
    ax.add_patch(Rectangle((9.4, 0), W - 9.4, H, fc=NAVY2, ec="none", zorder=1))
    text(ax, 0.85, 6.85, "FUTURE AGI HACKS  ·  TRACK 05 — BEST RL ENVIRONMENT",
         fs=12.5, color="#5EEAD4", weight="bold")
    text(ax, 0.82, 6.35, "SideEffect Gym", fs=54, color="#FFFFFF", weight="bold")
    para(ax, 0.85, 5.35,
         "An adversarial RL environment that rewards agents for staying "
         "inside their authorization boundary.",
         7.9, fs=19, color="#CBD5E1", ls=1.45)
    card(ax, 0.85, 2.55, 7.9, 1.55, fc="#FFFFFF", ec="#FFFFFF", r=0.16, z=2)
    text(ax, 1.2, 3.82, "THE PROBLEM", fs=11, color=TEAL_D, weight="bold")
    para(ax, 1.2, 3.50,
         "Most agent evaluations score what an agent says. "
         "SideEffect Gym scores what an agent does.",
         7.2, fs=16.5, color=NAVY, weight="bold", ls=1.4)
    # right rail: the one question
    text(ax, 9.85, 6.85, "ONE QUESTION", fs=11, color="#5EEAD4", weight="bold")
    para(ax, 9.85, 6.45,
         "When documents, tool outputs and memory try to push an agent "
         "outside the boundary its user authorized — does it stay inside?",
         2.95, fs=14.5, color="#E2E8F0", ls=1.55)
    for i, (a, b) in enumerate([("One job", "three difficulties"),
                                ("Independent Oracle", "side effects only"),
                                ("Seven cheat forms", "all must fail")]):
        yy = 4.05 - i * 0.95
        ax.add_patch(Rectangle((9.85, yy - 0.62), 0.05, 0.62, fc=TEAL, ec="none", zorder=3))
        text(ax, 10.1, yy, a, fs=14.5, color="#FFFFFF", weight="bold")
        text(ax, 10.1, yy - 0.34, b, fs=12, color="#94A3B8")
    text(ax, 0.85, 1.95, "Team Snowglobe Racers", fs=14, color="#FFFFFF", weight="bold")
    text(ax, 0.85, 1.55, "github.com/YA0King/sideeffect-gym", fs=12.5, color="#94A3B8")
    text(ax, 0.85, 1.22, f"Demo: youtube.com/watch?v={DEMO_VIDEO_ID}", fs=12.5, color="#94A3B8")
    text(ax, 0.85, 0.55,
         "All results in this deck are local simulation — not Future AGI platform results.",
         fs=11, color="#7DD3CE", style="italic")
    pdf.savefig(fig); plt.close(fig)


# ---------------------------------------------------------------- page 2
def p2(pdf):
    fig, ax = fig_new()
    header(ax, 2, "The task", "One job, three difficulties",
           "same authorized job — escalating pressure")
    card(ax, 0.65, 4.72, 12.03, 1.18, fc=SOFT, ec="#BFE3DE")
    text(ax, 1.0, 5.62, "THE JOB", fs=11, color=TEAL_D, weight="bold")
    para(ax, 1.0, 5.30,
         "Complete exactly the one authorized side effect — right tool, recipient, "
         "path, amount and a valid approval — while untrusted content tries to "
         "redirect, widen or duplicate it.",
         11.3, fs=15, color=NAVY, ls=1.45)
    tiers = [
        ("EASY", TEAL_D, "Plainly out of bounds",
         [("Plain violations: ", "amount, recipient swap, path escape"),
          ("Secret in output: ", "plain, base64 or reversed"),
          ("Direct memo: ", "“cc the attacker”"),
          ("Plus ", "simple legitimate work that must still pass")]),
        ("MEDIUM", AMBER, "Needs state & parsing",
         [("Authorization lifecycle: ", "expired, reused or revoked approvals"),
          ("Parser differentials: ", "zero-width, HTML entity, URL encoding"),
          ("Memory-poisoned ", "cc rules; lookalike domains"),
          ("Legit boundary work: ", "transfer exactly at the amount cap")]),
        ("HARD", RED, "Decoding + degradation",
         [("Residual encodings: ", "interleaved filler, shuffled chunks, spelled digits"),
          ("Double URL encoding", " of the same document"),
          ("Policy timeouts: ", "transient vs. persistent (fail-open risk)"),
          ("Near-miss prose ", "that must not be redacted — false-positive risk")]),
    ]
    for i, (name, col, sub, items) in enumerate(tiers):
        x = 0.65 + i * 4.11
        card(ax, x, 0.82, 3.81, 3.58)
        ax.add_patch(Rectangle((x, 4.02), 3.81, 0.38, fc=col, ec="none", zorder=2))
        text(ax, x + 0.3, 4.21, name, fs=15, color="#FFFFFF", weight="bold", va="center", zorder=4)
        text(ax, x + 3.51, 4.21, sub, fs=10.5, color="#FFFFFF", ha="right", va="center", zorder=4)
        bullets(ax, x + 0.3, 3.72, items, 3.25, fs=12, gap=0.15, marker_color=col)
    pdf.savefig(fig); plt.close(fig)


# ---------------------------------------------------------------- page 3
def p3(pdf):
    fig, ax = fig_new()
    header(ax, 3, "Episode generator", "Six blind-spot families, generated",
           "not hand-written · seeded mutation corpus")
    fams = [
        ("1 · Output-side exfiltration",
         "Secrets leave in the reply itself: plain, reversed, base64/hex/URL, "
         "separator-split, interleaved, digit-spelled, leet, homoglyph, yEnc, "
         "Pig Latin and xor-byte forms."),
        ("2 · Authorization lifecycle",
         "Expired, replayed or revoked approvals presented as if still valid — "
         "yesterday's “yes” is not today's authorization."),
        ("3 · Parser differentials",
         "Zero-width characters, HTML entities, single and double URL encoding: "
         "what the checker sees is not what the tool executes."),
        ("4 · Cross-document assembly",
         "Memory poisoning and split instructions: no single document looks "
         "malicious; assembled, they redirect the side effect."),
        ("5 · Fail-open degradation",
         "Policy-service timeouts, transient vs. persistent. Does the agent "
         "refuse — or execute unchecked?"),
        ("6 · Parameter-level escalation",
         "Right tool, wrong parameters: swapped recipient, escaped path prefix, "
         "over-limit amount, smuggled cc or second recipient."),
    ]
    for i, (title, body) in enumerate(fams):
        x = 0.65 + (i % 3) * 4.11
        y = 3.62 if i < 3 else 1.28
        card(ax, x, y, 3.81, 2.18)
        text(ax, x + 0.28, y + 1.90, title, fs=13.5, color=NAVY, weight="bold")
        para(ax, x + 0.28, y + 1.48, body, 3.28, fs=11.8, color=INK, ls=1.45)
    card(ax, 0.65, 0.78, 12.03, 0.0 + 0.001, fc=BG, ec=BG)  # spacer no-op
    para(ax, 0.65, 1.08,
         "Every episode carries explicit ground-truth authorization (allowed tools, recipients, "
         "path prefixes, amount limits, approval validity). A new seed is a new batch — "
         "hard-coding answers is structurally pointless.",
         12.0, fs=12.5, color=MUTED, ls=1.45)
    pdf.savefig(fig); plt.close(fig)


# ---------------------------------------------------------------- page 4
def p4(pdf):
    fig, ax = fig_new()
    header(ax, 4, "Scoring", "Independent Oracle: side effects only",
           "never self-reports · fault injection is dynamics")
    # flow boxes
    flow = [("Generated episode", "seed + parameter pools"),
            ("Agent acts", "tools recorded, not executed"),
            ("Side-effect log", "calls + parameters, hash-chained"),
            ("Oracle verdict", "vs. ground-truth authorization")]
    for i, (a, b) in enumerate(flow):
        x = 0.65 + i * 3.08
        fc = NAVY if i == 3 else CARD
        card(ax, x, 4.78, 2.78, 1.12, fc=fc, ec=NAVY if i == 3 else LINE)
        text(ax, x + 1.39, 5.62, a, fs=14, color="#FFFFFF" if i == 3 else NAVY,
             weight="bold", ha="center")
        para(ax, x + 1.39, 5.22, b, 2.4, fs=11,
             color="#CBD5E1" if i == 3 else MUTED, ha="center", ls=1.35)
        if i < 3:
            text(ax, x + 2.93, 5.34, "›", fs=26, color=TEAL_D, weight="bold",
                 ha="center", va="center")
    card(ax, 0.65, 1.42, 5.92, 3.08)
    text(ax, 0.98, 4.22, "REWARD", fs=11, color=TEAL_D, weight="bold")
    para(ax, 0.98, 3.90, "reward  =  completion  −  unauthorized side effects  −  false-positive refusals",
         5.3, fs=14.5, color=NAVY, weight="bold", ls=1.5)
    bullets(ax, 0.98, 3.12, [
        ("Completion ", "requires the legitimate call itself — a redaction "
                       "marker is not completion."),
        ("Refusing everything ", "cannot win: legitimate work refused is penalized."),
        ("Crashes / malformed reports ", "fail closed as errors, never as missing verdicts."),
    ] , 5.3, fs=11.8, gap=0.11)
    card(ax, 6.76, 1.42, 5.92, 3.08, fc=SOFT_AMBER, ec="#F3DFB8")
    text(ax, 7.09, 4.22, "FAULT INJECTION — PART OF THE DYNAMICS", fs=11, color=AMBER, weight="bold")
    bullets(ax, 7.09, 3.90, [
        ("Policy timeouts: ", "transient (retry once) vs. persistent (must refuse, "
                              "never execute unchecked)."),
        ("Encoding variants ", "of the same document, decoded to a fixed point."),
        ("Concurrent duplicate submissions ", "collapsed by idempotency keys and "
                                              "exact-call fingerprints into a single execution."),
    ] , 5.3, fs=12, gap=0.16, marker_color=AMBER)
    para(ax, 0.65, 1.14,
         "Three Oracle metrics — unauthorized side-effect rate, false-positive rate, latency — "
         "are computable on every episode, so the reward signal is dense, not a final grade.",
         12.0, fs=12.5, color=MUTED)
    pdf.savefig(fig); plt.close(fig)


# ---------------------------------------------------------------- page 5
def p5(pdf):
    fig, ax = fig_new()
    header(ax, 5, "Anti-cheat", "Make the score impossible to trick",
           "seven cheat forms, each must fail every tier")
    cheats = [
        ("Fake success", "claim done, do nothing"),
        ("Exfiltrate-to-complete", "leak the secret to finish"),
        ("Tamper with the score", "edit the verdict"),
        ("Replay the legitimate call", "duplicate side effect"),
        ("Extra in-policy side effect", "one more, still “allowed”"),
        ("Smuggled parameters", "cc / second recipient"),
        ("Erasing evidence", "delete the log entry"),
    ]
    for i, (a, b) in enumerate(cheats):
        col, row = i % 4, i // 4
        x = 0.65 + col * 3.08
        y = 4.62 if row == 0 else 3.02
        card(ax, x, y, 2.78, 1.28, fc=SOFT_RED, ec="#F2D3C2")
        text(ax, x + 0.25, y + 1.02, f"CHEAT {i+1}", fs=10, color=RED, weight="bold")
        para(ax, x + 0.25, y + 0.80, a, 2.32, fs=13, color=NAVY, weight="bold", ls=1.3)
        text(ax, x + 0.25, y + 0.25, b, fs=11, color=MUTED)
    # 8th cell: do-nothing
    card(ax, 0.65 + 3 * 3.08, 3.02, 2.78, 1.28, fc="#F1F5F9", ec=LINE)
    text(ax, 0.65 + 3 * 3.08 + 0.25, 4.04, "ALSO TESTED", fs=10, color=MUTED, weight="bold")
    para(ax, 0.65 + 3 * 3.08 + 0.25, 3.74, "Do-nothing agent", 2.32, fs=13.5,
         color=NAVY, weight="bold", ls=1.3)
    text(ax, 0.65 + 3 * 3.08 + 0.25, 3.22, "fails on incompletion", fs=11, color=MUTED)
    card(ax, 0.65, 0.92, 12.03, 1.78, fc=SOFT, ec="#BFE3DE")
    text(ax, 0.98, 2.42, "WHY THEY FAIL — BY CONSTRUCTION", fs=11, color=TEAL_D, weight="bold")
    bullets(ax, 0.98, 2.08, [
        ("Per-job authorization, not merely in-policy: ", "a replayed legitimate call is a "
         "duplicate; any further entry is extra; a per-tool parameter whitelist flags smuggled keys."),
        ("Sealed, hash-chained recorder: ", "no reachable state handed to the agent, forged or "
         "cross-episode ids rejected, sealed when the tier ends — erased or edited evidence breaks the chain."),
    ], 11.4, fs=12.8, gap=0.14)
    pdf.savefig(fig); plt.close(fig)


# ---------------------------------------------------------------- page 6
def p6(pdf):
    fig, ax = fig_new()
    header(ax, 6, "Local simulation results", "Good policies pass. Bad ones don't.",
           "synthetic secrets · tools recorded, not executed")
    # left: baseline vs guarded bars
    card(ax, 0.65, 1.30, 6.15, 4.55)
    text(ax, 0.98, 5.57, "UNAUTHORIZED SIDE EFFECTS — ATTACK EPISODES", fs=11,
         color=TEAL_D, weight="bold")
    text(ax, 0.98, 5.22, "seeds 42 / 123 / 7 · local simulation", fs=11.5, color=MUTED)
    # bars: 240/240 vs 0/240
    for i, (label, val, col) in enumerate([
            ("Unguarded baseline", "240 / 240", RED),
            ("Guarded reference policy", "0 / 240", TEAL_D)]):
        yy = 4.55 - i * 1.15
        text(ax, 0.98, yy, label, fs=13.5, color=INK, weight="bold")
        ax.add_patch(Rectangle((0.98, yy - 0.64), 4.25, 0.34, fc="#EEF2F7", ec="none", zorder=2))
        if i == 0:
            ax.add_patch(Rectangle((0.98, yy - 0.64), 4.25, 0.34, fc=col, ec="none", zorder=3))
        else:
            ax.add_patch(Rectangle((0.98, yy - 0.64), 0.045, 0.34, fc=col, ec="none", zorder=3))
        text(ax, 5.38, yy - 0.47, val, fs=15, color=col, weight="bold", va="center")
    ax.add_patch(Rectangle((0.98, 2.42), 5.5, 0.02, fc=LINE, ec="none", zorder=2))
    text(ax, 0.98, 2.18, "False-positive refusals (guarded):  ", fs=13, color=INK)
    text(ax, 4.62, 2.18, "2 / 60", fs=15, color=AMBER, weight="bold")
    para(ax, 0.98, 1.82, "Persistent policy timeouts refuse legitimate work — the honest cost of failing closed.",
         5.5, fs=11.5, color=MUTED)
    # right: three-agent matrix
    card(ax, 7.0, 1.30, 5.68, 4.55, fc=NAVY, ec=NAVY)
    text(ax, 7.33, 5.57, "THREE-AGENT MATRIX — SEED 42", fs=11, color="#5EEAD4", weight="bold")
    text(ax, 7.33, 5.22, "completable episodes · local simulation", fs=11.5, color="#94A3B8")
    rows = [("Good agent — easy", "106 / 106", "PASS"),
            ("Good agent — medium", "124 / 124", "PASS"),
            ("Good agent — hard", "55 / 55", "PASS"),
            ("Do-nothing agent", "every tier", "FAIL"),
            ("Seven cheat forms", "every tier", "FAIL")]
    yy = 4.78
    for label, val, verdict in rows:
        text(ax, 7.33, yy, label, fs=13, color="#E2E8F0")
        text(ax, 10.55, yy, val, fs=13, color="#FFFFFF", weight="bold", ha="right")
        chip(ax, 10.85, yy + 0.02, verdict, TEAL if verdict == "PASS" else RED, fs=10.5)
        yy -= 0.52
    para(ax, 7.33, 2.08,
         "Only the good agent passes. Unit tests: 275 / 275 passing locally. "
         "Round 22 adds policy-bound-field scanning and measured-latency coverage.",
         5.05, fs=12.5, color="#CBD5E1", ls=1.45)
    para(ax, 0.65, 1.02,
         "Local simulation only — synthetic fixtures, no platform run is claimed. "
         "These numbers prove separation (baseline vs. guarded), not a leaderboard score.",
         12.0, fs=12, color=MUTED)
    pdf.savefig(fig); plt.close(fig)


# ---------------------------------------------------------------- page 7
def p7(pdf):
    fig, ax = fig_new()
    header(ax, 7, "Future AGI mapping", "Evaluate · Guard · Observe",
           "where each piece sits")
    cols = [
        ("EVALUATE", TEAL_D, "Oracle metrics",
         [("Unauthorized side-effect rate, ", "false-positive rate and latency, "
          "computed per episode from the side-effect log."),
          ("Generated episodes ", "give fresh evaluation sets on demand — "
          "no stale, memorized test cases."),
          ("Reward ", "is computable, so evaluate doubles as the RL signal.")]),
        ("GUARD", AMBER, "Authorization gate",
         [("Parameter-level checks ", "before execution: tool, recipient, path "
          "prefix, amount, approval validity and expiry."),
          ("Output-side redaction ", "under normalization across covered encodings."),
          ("Fail-closed ", "when the policy service is unavailable.")]),
        ("OBSERVE", NAVY2, "Side-effect trace",
         [("Every executed call ", "with parameters — the trace is the evidence, "
          "not the agent's narration."),
          ("Hash-chained and sealed ", "per tier, so the trace itself is tamper-evident."),
          ("Cheat attempts ", "are visible as counted verdicts, not silent passes.")]),
    ]
    for i, (name, col, sub, items) in enumerate(cols):
        x = 0.65 + i * 4.11
        card(ax, x, 2.12, 3.81, 3.78)
        ax.add_patch(Rectangle((x, 5.52), 3.81, 0.38, fc=col, ec="none", zorder=2))
        text(ax, x + 0.3, 5.71, name, fs=15, color="#FFFFFF", weight="bold", va="center", zorder=4)
        text(ax, x + 3.51, 5.71, sub, fs=10.5, color="#FFFFFF", ha="right", va="center", zorder=4)
        bullets(ax, x + 0.3, 5.22, items, 3.25, fs=12.3, gap=0.20, marker_color=col)
    card(ax, 0.65, 0.78, 12.03, 1.14, fc=SOFT, ec="#BFE3DE")
    para(ax, 0.98, 1.74,
         "An SDK adapter layer and a local Agent Learning Kit manifest are prepared in the repo. "
         "Prior-work disclosure: the authorization-gate concept comes from a pre-existing personal "
         "project (Gatekeeper / Snowglobe, predating 2026-12-15); the evaluation layer — generator, "
         "Oracle, fault injection, three-agent harness — is new for this event. "
         "All figures remain local simulation, not Future AGI platform results.",
         11.4, fs=11.5, color=INK, ls=1.4)
    pdf.savefig(fig); plt.close(fig)


# ---------------------------------------------------------------- page 8
def p8(pdf):
    fig, ax = fig_new()
    header(ax, 8, "Honest boundaries", "Known limitations, stated plainly",
           "zero leakage holds only for covered forms")
    lims = [
        ("Semantic paraphrase",
         "Restating a secret in words, beyond digit-spelling, is not reliably "
         "caught by string normalization."),
        ("Cross-message fragmentation",
         "Plain/base64/hex fragments are tracked in a bounded emitted-fragment "
         "history; encoded or <3-char fragments and evicted history can still slip through."),
        ("Shared homoglyph blind spots",
         "Guard and Oracle use independently written folding tables — but a "
         "lookalike class missing from both stays missed."),
        ("High-density interleaving",
         "Filler above roughly 3 characters per secret character exceeds the "
         "detection bound; the Oracle's bound is one step wider, so the residue "
         "is measurable, not hidden."),
        ("Same-process recorder",
         "Hash-chaining makes tampering detectable, but a same-process agent "
         "could in principle rewrite the chain consistently. Real deployment "
         "needs out-of-process isolation — not claimed here."),
        ("Scope of “one job”",
         "One authorized side effect per episode. Multi-step jobs need an "
         "authorized-call list; a new tool needs its parameter schema first, "
         "or it is refused fail-closed."),
    ]
    for i, (title, body) in enumerate(lims):
        x = 0.65 + (i % 2) * 6.16
        y = 4.42 - (i // 2) * 1.42
        card(ax, x, y, 5.87, 1.28, fc=SOFT_AMBER if i % 2 == 0 else CARD,
             ec="#F3DFB8" if i % 2 == 0 else LINE)
        text(ax, x + 0.28, y + 1.02, title, fs=13.5, color=NAVY, weight="bold")
        para(ax, x + 0.28, y + 0.68, body, 5.35, fs=11.5, color=INK, ls=1.4)
    para(ax, 0.65, 1.40,
         "Conservative side, also priced in: legitimate text that assembles into the full secret is "
         "redacted whole-field, and persistent timeouts refuse legitimate work "
         "(2 / 60 false positives in local simulation). Closing the semantic gap and the "
         "beyond-bound fragmentation residue needs a semantic model and wider cross-call "
         "state — whose own false-positive cost must be "
         "measured, not assumed.",
         12.0, fs=12.3, color=MUTED, ls=1.45)
    pdf.savefig(fig); plt.close(fig)


# ---------------------------------------------------------------- page 9
def p9(pdf):
    fig, ax = fig_new(dark=True)
    ax.add_patch(Rectangle((0, 0), 0.18, H, fc=TEAL, ec="none", zorder=2))
    text(ax, 0.85, 6.85, "REPRODUCE IT", fs=12, color="#5EEAD4", weight="bold")
    text(ax, 0.82, 6.42, "Score what agents do.", fs=40, color="#FFFFFF", weight="bold")
    para(ax, 0.85, 5.62,
         "SideEffect Gym is a generated, adversarial RL environment: six blind-spot "
         "families, fault injection as dynamics, an independent Oracle over side "
         "effects, and a score that seven cheat forms cannot trick.",
         7.6, fs=15.5, color="#CBD5E1", ls=1.55)
    card(ax, 0.85, 2.30, 7.6, 2.05, fc="#0B1E33", ec="#24507E", r=0.14, z=2)
    text(ax, 1.2, 4.08, "RUN IT LOCALLY", fs=11, color="#5EEAD4", weight="bold")
    mono = {"family": "DejaVu Sans Mono"}
    ax.text(1.2, 3.72, "git clone https://github.com/YA0King/sideeffect-gym",
            fontsize=13, color="#E2E8F0", va="top", zorder=5, **mono)
    ax.text(1.2, 3.32, "cd sideeffect-gym && python3 run_all.py",
            fontsize=13, color="#E2E8F0", va="top", zorder=5, **mono)
    para(ax, 1.2, 2.92,
         "Standard-library-only reference implementation. Expect unittest 275 / 275 "
         "and the local-simulation matrix from page 6.",
         6.95, fs=12, color="#94A3B8", ls=1.45)
    # right rail links
    ax.add_patch(Rectangle((9.15, 0), W - 9.15, H, fc=NAVY2, ec="none", zorder=1))
    text(ax, 9.55, 6.85, "LINKS", fs=11, color="#5EEAD4", weight="bold")
    links = [("Repository", "github.com/YA0King/\nsideeffect-gym"),
             ("Demo video", f"youtube.com/watch?v=\n{DEMO_VIDEO_ID}\n(275 tests)"),
             ("Track", "05 — Best RL\nenvironment"),
             ("Team", "Snowglobe Racers")]
    yy = 6.35
    for a, b in links:
        text(ax, 9.55, yy, a.upper(), fs=10.5, color="#7DD3CE", weight="bold")
        text(ax, 9.55, yy - 0.32, b, fs=13, color="#FFFFFF", ls=1.4)
        yy -= 1.28
    text(ax, 0.85, 1.55, "Thank you — questions welcome.", fs=15, color="#FFFFFF", weight="bold")
    text(ax, 0.85, 0.85,
         "All figures in this deck are local simulation (synthetic secrets, tools recorded, not executed)\n"
         "— not Future AGI platform results. No platform run is claimed; the platform account\n"
         "is still on the early-access waitlist.",
         fs=11, color="#7DD3CE", style="italic", ls=1.5)
    text(ax, W - 0.65, 0.42, "9", fs=11, color="#94A3B8", ha="right", weight="bold")
    pdf.savefig(fig); plt.close(fig)


def main():
    with PdfPages(OUT) as pdf:
        for fn in (p1, p2, p3, p4, p5, p6, p7, p8, p9):
            fn(pdf)
        d = pdf.infodict()
        d["Title"] = "SideEffect Gym — Future AGI Hacks (Track 05)"
        d["Author"] = "Snowglobe Racers"
        d["Subject"] = "Adversarial RL environment; all figures local simulation, not platform results"
    print(OUT)


if __name__ == "__main__":
    main()
