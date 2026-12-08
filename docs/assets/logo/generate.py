#!/usr/bin/env python3
# Usage: python3 generate.py <output-dir>
"""Generates the Ferrum Gateway logo set (original geometric design, no fonts involved).

Mark: a rounded hexagon (an iron bolt head) holding an "F" whose two bars are routed traffic
lanes ending in arrow tips. Wordmark: FERRUM / GATEWAY drawn as uniform round-capped strokes.
"""
import math, os, sys

OUT = sys.argv[1] if len(sys.argv) > 1 else "."

IRON_TOP, IRON_BOTTOM = "#3A414C", "#1C2026"
IRON_ON_DARK = ("#59616E", "#30363F")
RUST_TOP, RUST_BOTTOM = "#FB923C", "#C2410C"
INK_LIGHT_BG, INK_DARK_BG = "#1F2328", "#F0F3F6"
ACCENT = "#E8590C"


def hexagon(cx, cy, r):
    pts = [(cx + r * math.cos(math.radians(a)), cy + r * math.sin(math.radians(a))) for a in range(0, 360, 60)]
    return " ".join(f"{x:.2f},{y:.2f}" for x, y in pts)


def mark_body(prefix, mono=None, iron=(IRON_TOP, IRON_BOTTOM)):
    """The mark in a 256x256 box. `mono` = single colour for every part."""
    hex_fill = mono or f"url(#{prefix}iron)"
    f_fill = "#FFFFFF" if mono else f"url(#{prefix}rust)"
    defs = "" if mono else f"""
    <linearGradient id="{prefix}iron" gradientUnits="userSpaceOnUse" x1="0" y1="20" x2="0" y2="236">
      <stop offset="0" stop-color="{iron[0]}"/><stop offset="1" stop-color="{iron[1]}"/>
    </linearGradient>
    <linearGradient id="{prefix}rust" gradientUnits="userSpaceOnUse" x1="72" y1="48" x2="196" y2="196">
      <stop offset="0" stop-color="{RUST_TOP}"/><stop offset="1" stop-color="{RUST_BOTTOM}"/>
    </linearGradient>"""
    hx = hexagon(128, 128, 108)
    # "F": stem plus two lanes with arrow tips (all strokes, round caps)
    w = 24
    stem = f'<path d="M84 70 V186" stroke="{f_fill}" stroke-width="{w}" stroke-linecap="round" fill="none"/>'
    lane1 = f'<path d="M84 70 H180" stroke="{f_fill}" stroke-width="{w}" stroke-linecap="round" fill="none"/>'
    lane2 = f'<path d="M84 128 H158" stroke="{f_fill}" stroke-width="{w}" stroke-linecap="round" fill="none"/>'
    tip1 = f'<path d="M158 48 L190 70 L158 92" stroke="{f_fill}" stroke-width="{w - 6}" stroke-linecap="round" stroke-linejoin="round" fill="none"/>'
    tip2 = f'<path d="M136 106 L168 128 L136 150" stroke="{f_fill}" stroke-width="{w - 6}" stroke-linecap="round" stroke-linejoin="round" fill="none"/>'
    body = f"""
  <polygon points="{hx}" fill="{hex_fill}" stroke="{hex_fill}" stroke-width="28" stroke-linejoin="round"/>
  {stem}
  {lane1}
  {lane2}
  {tip1}
  {tip2}"""
    return defs, body


# ---- geometric stroke letters: (width, path) on a 0..H grid, H = cap height ----
def letters(H):
    s = H / 60.0
    def P(d, w):
        return (w * s, d, s)
    return {
        "F": P("M0 60 V0 H40 M0 30 H32", 40),
        "E": P("M40 0 H0 V60 H40 M0 30 H34", 40),
        "R": P("M0 60 V0 H22 A15 15 0 0 1 22 30 H0 M20 30 L40 60", 40),
        "U": P("M0 0 V38 A21 21 0 0 0 42 38 V0", 42),
        "M": P("M0 60 V0 L25 36 L50 0 V60", 50),
        "G": P("M51.6 13 A30 30 0 1 0 54 34 H33", 56),
        "A": P("M0 60 L25 0 L50 60 M9 40 H41", 50),
        "T": P("M0 0 H44 M22 0 V60", 44),
        "W": P("M0 0 L13 60 L29 14 L45 60 L58 0", 58),
        "Y": P("M0 0 L23 30 L46 0 M23 30 V60", 46),
    }


def word(text, x, y, H, stroke, gap, color):
    """Returns (svg, width). (x, y) = top-left of the cap height box."""
    L = letters(H)
    parts, cx = [], x
    for i, ch in enumerate(text):
        w, d, s = L[ch]
        # scale with a transform (arc flags stay intact) and undo the scale on the stroke width
        parts.append(f'<path transform="translate({cx:.2f} {y:.2f}) scale({s:.4f})" d="{d}" stroke-width="{stroke / s:.2f}"/>')
        cx += w + (gap if i < len(text) - 1 else 0)
    width = cx - x
    svg = f'<g fill="none" stroke="{color}" stroke-linecap="round" stroke-linejoin="round">' + "".join(parts) + "</g>"
    return svg, width


def lockup(ink, accent, name, bg=None, iron=(IRON_TOP, IRON_BOTTOM)):
    # mark at 0..H_MARK, wordmark to the right
    H_MARK = 160
    k = H_MARK / 256
    defs, body = mark_body(name + "-", iron=iron)
    big_h, big_stroke = 64, 13
    fer, fer_w = word("FERRUM", 0, 0, big_h, big_stroke, 26, ink)
    small_h, small_stroke = 25, 5.8
    # GATEWAY tracked to the width of FERRUM
    L = letters(small_h)
    raw = sum(L[c][0] for c in "GATEWAY")
    gap = (fer_w - raw) / 6
    gw, gw_w = word("GATEWAY", 0, 0, small_h, small_stroke, gap, accent)
    tx = H_MARK + 44
    ty_big = 34
    ty_small = ty_big + big_h + 22
    W = tx + fer_w + 16
    Hh = H_MARK
    bg_rect = f'<rect width="{W:.0f}" height="{Hh}" fill="{bg}"/>' if bg else ""
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="-8 -8 {W + 16:.0f} {Hh + 16}" width="{W + 16:.0f}" height="{Hh + 16}" role="img" aria-label="Ferrum Gateway">
  <title>Ferrum Gateway</title>
  <defs>{defs}
  </defs>
  {bg_rect}
  <g transform="scale({k:.4f})">{body}
  </g>
  <g transform="translate({tx} {ty_big})">{fer}</g>
  <g transform="translate({tx} {ty_small})">{gw}</g>
</svg>
"""


def mark_svg(name, mono=None, size=256):
    defs, body = mark_body(name + "-", mono)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="-14 -14 284 284" width="{size}" height="{size}" role="img" aria-label="Ferrum Gateway">
  <title>Ferrum Gateway</title>
  <defs>{defs}
  </defs>{body}
</svg>
"""


def social(name):
    """1280x640 GitHub social preview (dark)."""
    W, H = 1280, 640
    defs, body = mark_body(name + "-", iron=IRON_ON_DARK)
    fer, fer_w = word("FERRUM", 0, 0, 96, 19, 38, INK_DARK_BG)
    L = letters(32)
    raw = sum(L[c][0] for c in "GATEWAY")
    gw, _ = word("GATEWAY", 0, 0, 32, 7.5, (fer_w - raw) / 6, "#FB923C")
    mk = 300 / 256
    block_w = 300 + 70 + fer_w
    x0 = (W - block_w) / 2
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-label="Ferrum Gateway">
  <title>Ferrum Gateway</title>
  <defs>{defs}
    <radialGradient id="{name}-bg" cx="0.3" cy="0.3" r="1">
      <stop offset="0" stop-color="#262B33"/><stop offset="1" stop-color="#0F1216"/>
    </radialGradient>
  </defs>
  <rect width="{W}" height="{H}" fill="url(#{name}-bg)"/>
  <g transform="translate({x0:.1f} 150) scale({mk:.4f})">{body}
  </g>
  <g transform="translate({x0 + 370:.1f} 220)">{fer}</g>
  <g transform="translate({x0 + 370:.1f} 362)">{gw}</g>
  <text x="{W / 2}" y="560" text-anchor="middle" fill="#9AA4AF" font-family="-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif" font-size="25">Rust reverse proxy, API gateway and Kubernetes Gateway API controller on Pingora</text>
</svg>
"""


os.makedirs(OUT, exist_ok=True)
files = {
    "ferrum-mark.svg": mark_svg("m"),
    "ferrum-mark-mono.svg": mark_svg("mm", mono="#1F2328"),
    "ferrum-logo.svg": lockup(INK_LIGHT_BG, ACCENT, "l"),
    "ferrum-logo-dark.svg": lockup(INK_DARK_BG, "#FB923C", "d", iron=IRON_ON_DARK),
    "ferrum-social.svg": social("s"),
}
for n, c in files.items():
    open(os.path.join(OUT, n), "w").write(c)
    print("wrote", n)
