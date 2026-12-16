#!/usr/bin/env python3
"""
Domain Expansion — cursed subdomain enumeration + dorking + httpx probing
(formerly 00x0)

Install:  pip install httpx[http2]      (http2 optional; plain httpx is enough)
Probe:    --probe uses ProjectDiscovery httpx (Go) if installed: tech, WAF/CDN, TLS, favicon, bug-bounty flags
          install pinned tools with: domain-expansion --install-tools   (needs Go; also available: subfinder/assetfinder/amass)
Usage:    python3 domain-expansion.py -d example.com
          python3 domain-expansion.py -d example.com --probe -o alive.txt --force
          python3 domain-expansion.py -d example.com --dork --probe
          python3 domain-expansion.py -l domains.txt --probe --silent
          python3 domain-expansion.py -d example.com --resolve --show-ips
          python3 domain-expansion.py -l - --probe --json < domains.txt
          python3 domain-expansion.py -d example.com --resolve --json
          python3 domain-expansion.py -d example.com --probe -H 'X-Program-Header: token' -rl 5
          (TLS verification is ON by default; pass --insecure to disable it)

Optional env:  SHODAN_API_KEY, OTX_API_KEY, CERTSPOTTER_API_TOKEN (or CERTSPOTTER_TOKEN)
Flags: --no-banner (skip intro)  --intro (replay intro)  --no-color (plain output)  --silent (results only)  --no-prompt (never ask)
Menu:  press i to replay the Domain Expansion animation.
Only use on targets you're authorized to test.
"""
import argparse
import asyncio
import copy
import html
import ipaddress
import json
import math
import os
import random
import re
import shutil
import socket
import string
import subprocess
import sys
import time
import unicodedata
from collections import deque
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from functools import lru_cache
from urllib.parse import urljoin, urlparse, urlsplit

import httpx

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
HEADERS = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"}
HOST_HINTS = ("host", "url", "urls", "subdomains", "domains", "original", "endpoint", "data", "result", "results")


def _reconfigure_stdio():
    # UTF-8 with replacement everywhere: no UnicodeEncodeError on Windows pipes / cp1252 consoles.
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


_reconfigure_stdio()
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def sanitize_text(value, max_len=None):
    """Remove control/bidi characters and normalize whitespace for terminal-safe display."""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    value = _CTRL_RE.sub("", value)
    value = " ".join(value.split())
    if max_len is not None and len(value) > max_len:
        value = value[:max_len - 1].rstrip() + "…" if max_len > 0 else ""
    return value


def parse_headers(raw_list, silent=False):
    h = {}
    for item in raw_list or []:
        if not isinstance(item, str) or ":" not in item:
            kv("!", "header", f"ignored, needs 'Name: value' -> {item!r}", silent)
            continue
        k, v = item.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if not k or any(ch in k for ch in "\r\n\t ") or any(ch in v for ch in "\r\n"):
            kv("!", "header", f"ignored, invalid header -> {item!r}", silent)
            continue
        h[k] = v
    return h


def merge_headers(base, extra):
    merged = {str(k).lower(): str(v) for k, v in (base or {}).items()}
    for k, v in (extra or {}).items():
        merged[str(k).lower()] = str(v)
    return merged


def domain_matches(host, suffix):
    host, suffix = (host or "").rstrip(".").lower(), (suffix or "").rstrip(".").lower()
    return bool(suffix) and (host == suffix or host.endswith("." + suffix))


class SourceError(RuntimeError):
    pass


class EngineError(RuntimeError):
    pass

SOURCES = {}


# ---------------------------------------------------------------- theme
APP_NAME = "Domain Expansion"
PROG = "domain-expansion"
VERSION = "v2.0"

# Sukuna's hand sign — downscaled from the 100x48 original to 44x21 so the
# silhouette, shading and the gap between the two hands stay intact.
BANNER = r"""
                   .=:+.
                   *@#@+
                  .@@+@@-
                  %@@#@%@
                 *@@% @@@%
                +@@@: +@@@*
               +@@@-  .@@@@+
              +@@@%   :#@@@@=
             -@@@@@*:#@@@@@@@#
           .+@@@@@@@%@@+=@@@@@*
          *@@@@@@@%@#@@*-@@@@@@%
        .#%@@@@@@%=+:=#@@@@@@@@@%-
       .%@@@@@@@@@@%%*+@@@@@@@@@@@=
      -%@@@@@@@@+===%@%@%*@%@@@@@@@*
    .*@@@@@@@@@*   =@*=%@:%@@@@@@@@@%-
  .=%@@@@@@@@@*    --  := .#%@@@@@@@@@#-.
 :@@@@@@@@@@@#              -%@@@@@@@@@@%#*-
 .@@@@@@@@@@%.               -@@@@@@@@@@@@@+
. -@@@@@@%#*:                 =#%@@@@@@@@@@.
*  =@@@@+.                      ...=@@@@%%-
.-. .--:                            .+%*-
"""
TITLE = "DOMAIN EXPANSION"
TITLE_SPACED = "D O M A I N   E X P A N S I O N"
TAGLINE = "passive recon  ·  dorking  ·  dns/wildcard  ·  httpx probing"

USE_COLOR = sys.stderr.isatty() and not os.environ.get("NO_COLOR")
if os.name == "nt":
    os.system("")  # enable ANSI escape codes on Windows terminals

RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
# Cursed palette: dried blood -> crimson -> scarlet -> hot red -> pale rose.
# Hand art highlights toward pale rose/white; text stays in deep reds.
BLOOD = (58, 3, 14)
CRIMSON = (138, 8, 30)
SCARLET = (228, 18, 44)
EMBER = (255, 66, 82)
BONE = (255, 214, 222)
ASH = (132, 86, 98)
GHOST = (92, 8, 22)
DEEP_RED = (186, 24, 40)  # darker red for the tagline and the Scan entry
STOPS = [BLOOD, CRIMSON, SCARLET, EMBER, BONE]  # hand art gradient (toward pale rose)
TEXT_STOPS = [BLOOD, CRIMSON, SCARLET, EMBER]  # title/rule gradients stay red, never pale/orange
GLITCH = "01#$%&/\\<>[]{}=+*"
TAG_COL = {"*": EMBER, "+": (214, 30, 52), "!": BONE, "-": (146, 96, 108)}
SPIN_FRAMES = ("─", "╲", "│", "╱")  # a crimson blade slowly rotating
FIRE_CHARS = " ░▒▓█"  # fire density ramp (spaces, then embers, then white-hot cores)
SPARK_CHARS = "·*'+."


def display_width(text):
    """Terminal cell width (CJK glyphs are double-width)."""
    w = 0
    for ch in str(text):
        if unicodedata.combining(ch):
            continue
        w += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return w


def fg(c):
    return f"\033[38;2;{c[0]};{c[1]};{c[2]}m"


def grad(t, stops=None):
    """Cursed gradient lookup; t ping-pongs so any offset stays in range."""
    stops = stops or STOPS
    t = t % 2.0
    t = 2.0 - t if t > 1.0 else t
    seg = t * (len(stops) - 1)
    i = min(int(seg), len(stops) - 2)
    f = seg - i
    a, b = stops[i], stops[i + 1]
    return tuple(int(a[k] + (b[k] - a[k]) * f) for k in range(3))


def paint(text, offset=0.0, spread=1.0, stops=None):
    if not USE_COLOR:
        return text
    stops = stops or TEXT_STOPS
    n = max(len(text), 1)
    return "".join(fg(grad(i / n * spread + offset, stops)) + ch for i, ch in enumerate(text)) + RESET


def _status_color(n):
    # pale rose-white for 2xx, hot pink-red for 3xx, red for 4xx, deep crimson for 5xx
    return ((255, 232, 238) if n < 300 else (255, 156, 170) if n < 400 else
            (255, 92, 110) if n < 500 else (208, 30, 54))


def banner_frame(lines, width, off, reveal, slash_cells=None, slash_char="╱"):
    """Render one Sukuna banner frame: dark blood silhouette, ember core, slash glints."""
    out = []
    slash_cells = slash_cells or set()
    w = max(width - 1, 1)
    for r, line in enumerate(lines):
        buf = []
        for c, ch in enumerate(line):
            if ch == " ":
                buf.append(" ")
                continue
            if (r, c) in slash_cells and c <= reveal:
                buf.append(BOLD + fg(BONE) + slash_char + RESET)
            elif c > reveal:
                # unrevealed domain: dim cursed silhouette with rare embers
                if random.random() < 0.035:
                    buf.append(fg(CRIMSON) + random.choice(GLITCH))
                else:
                    buf.append(fg(BLOOD) + ch)
            else:
                center = 1.0 - abs((c / w) * 2.0 - 1.0)  # 1 at core, 0 at edges
                t = max(0.0, min(1.0, center * 0.80 + 0.12 + 0.08 * math.sin(off * 6.283 + r * 0.21)))
                buf.append(fg(grad(t)) + ch)
        out.append("".join(buf) + RESET)
    return out


def _slash_cells(height, width):
    sign = random.choice((-1, 1))
    start = random.randint(4, max(4, width - 5))
    cells = {(r, start + sign * r) for r in range(height) if 0 <= start + sign * r < width}
    return cells, ("\\" if sign > 0 else "/")


def _title_paint(text):
    return BOLD + paint(text, offset=0.16, spread=0.84) + RESET


# ---------------------------------------------------------------- fire fx
def _hash01(*vals):
    """Deterministic 0..1 hash so animation frames are reproducible."""
    h = 2166136261
    for v in vals:
        h = ((h ^ (int(v) + 0x9E3779B9)) * 16777619) & 0xFFFFFFFF
    return h / 0xFFFFFFFF


def _ember_cells(width, height, tick, count):
    """A few embers drifting upward through the empty cells around the seal."""
    pos = {}
    period = height + 4.0
    for j in range(count):
        speed = 0.7 + (j % 3) * 0.35
        y = int(height) - int((tick * speed + j * 5.3 + 2.0) % period)
        if not (0 <= y < height):
            continue
        x = int((j * 11 + 5 + 1.8 * math.sin(tick * 0.33 + j * 1.7)
                 + 0.35 * tick * (1 if j % 2 else -1)) % width)
        ch = SPARK_CHARS[(j + tick // 2) % len(SPARK_CHARS)]
        temp = min(0.96, 0.48 + 0.42 * _hash01(j, tick // 2))
        pos[(y, x)] = BOLD + fg(grad(temp)) + ch + RESET
    return pos


def art_fire_frame(lines, width, tick, burn_frames=24):
    """Sukuna's hand ignites: a flame front climbs the art, leaving live embers."""
    height = len(lines)
    w = max(width - 1, 1)
    burning = tick < burn_frames
    if burning:
        progress = (tick + 1) / burn_frames
        front = (height + 0.5) - progress * (height + 4.0)
        embers = _ember_cells(width, height, tick, 7)
    else:
        front = -10.0
        fade_tick = tick - burn_frames
        embers = _ember_cells(width, height, tick, 5 if fade_tick < 26 else 3)
    out = []
    for r, line in enumerate(lines):
        buf = []
        for c, ch in enumerate(line):
            if ch == " ":
                buf.append(embers.get((r, c), " "))
                continue
            d = r - front  # > 0: already reached by the flame front
            h = _hash01(r, c, tick // 2)
            ripple = 0.5 + 0.5 * math.sin(tick * 0.85 + c * 0.43 + r * 0.21)
            if burning and r < front - 0.6 - 1.8 * ripple:
                buf.append(fg(BLOOD) + ch)  # dark unlit seal ahead of the fire
            elif burning and r <= front + 1.8 + 0.8 * ripple:
                # ragged, licking flame tongues: block chars, strictly red/rose
                depth = max(0.0, 1.0 - abs(r - front) / 2.4)
                lick = 0.5 + 0.5 * math.sin(tick * 0.9 + c * 0.47 + r * 0.31)
                v = 0.46 + 0.34 * depth + 0.25 * lick + 0.06 * (h - 0.5)
                idx = max(1, min(len(FIRE_CHARS) - 1, int(v * len(FIRE_CHARS))))
                temp = min(0.88, 0.40 + 0.28 * depth + 0.16 * lick + 0.05 * (h - 0.5))
                buf.append(fg(grad(temp)) + FIRE_CHARS[idx])
            else:
                # revealed hand: glowing crimson/rose with a live ember pulse
                if h > 0.994:
                    buf.append(BOLD + fg(BONE) + "*" + RESET)
                    continue
                center = 1.0 - abs((c / w) * 2.0 - 1.0)
                pulse = (0.075 * math.sin(tick * 0.85 + r * 0.5 + c * 0.23)
                         + 0.045 * math.sin(tick * 1.9 + c * 0.39))
                t = max(0.02, min(0.97, 0.10 + center * 0.78 + pulse + 0.07 * (h - 0.5)))
                buf.append(fg(grad(t)) + ch)
        out.append("".join(buf) + RESET)
    return out


def _ghost(text):
    if not text:
        return ""
    return f"{fg(GHOST)}{text}{RESET}" if USE_COLOR else text


def _panel_typed(plain, width, n, styler, cursor=False):
    """One typed-in panel row padded to width cells (cursor included)."""
    if n is None:
        n = len(plain)
    n = max(0, min(len(plain), n))
    shown, rest = plain[:n], plain[n:]
    buf = styler(shown) if shown else ""
    extra = 0
    if cursor and n < len(plain):
        buf += (fg(EMBER) + "▌" + RESET) if USE_COLOR else "▌"
        extra = 1
    if rest:
        buf += _ghost(rest)
    return buf + " " * max(0, width - display_width(plain) - extra)


def _styled(text, rgb, bold=False):
    if not USE_COLOR:
        return text
    return (BOLD if bold else "") + fg(rgb) + text + RESET


# Hero layout: burning hand seal on the LEFT, brand + tagline on the RIGHT.
TOP_PAD = 1  # one blank row above the art/title so the screen isn't glued to the top edge
HERO_GAP = "    "
PANEL_W = len(TAGLINE)  # 60: the single-line tagline fits exactly
HERO_MIN_COLS = 2 + 44 + len(HERO_GAP) + PANEL_W  # art + gap + panel (+ indent)
HERO_TITLE_ROW, HERO_RULE_ROW = 2, 3
HERO_TAG_ROW = 5
HERO_AUTH_ROW = 8
# Interactive console: hand art left, brand + menu box right (fits 112-col terminals).
MENU_TITLE_W = 12
MENU_ROW_PAD = 2  # trailing breathing room inside the menu box
BOX_INNER = 60  # fixed box width: widest row + trailing breathing room
MENU_BOX_W = BOX_INNER + 2  # 62
CONSOLE_MIN_COLS = 2 + 44 + len(HERO_GAP) + MENU_BOX_W  # 112 columns
DASH_HEIGHT = 21
DASH_MENU_TOP = 8  # 13-row interactive menu box ends on row 20, aligned with the art


def _hero_panel_rows(height, title_n=None, tag_n=None, full=False):
    """Right-hand hero column: ghost text that ignites as the title types in."""
    panel = [" " * PANEL_W for _ in range(max(height, 1))]

    def put(row, styled):
        if 0 <= row < len(panel):
            panel[row] = styled

    def typed(plain, n, styler, cursor=False):
        if n is None:
            n = len(plain)
        n = max(0, min(len(plain), n))
        shown, rest = plain[:n], plain[n:]
        buf = styler(shown) if shown else ""
        extra = 0
        if cursor and n < len(plain):
            buf += (fg(EMBER) + "▌" + RESET) if USE_COLOR else "▌"
            extra = 1
        if rest:
            buf += _ghost(rest)
        return buf + " " * max(0, PANEL_W - display_width(plain) - extra)

    def title_style(s):
        return _title_paint(s) if s else ""

    def tag_style(s):
        return (fg(DEEP_RED) + s + RESET) if (s and USE_COLOR) else s

    t_n = len(TITLE_SPACED) if title_n is None else title_n
    put(HERO_TITLE_ROW, typed(TITLE_SPACED, t_n, title_style,
                              cursor=(title_n is not None and t_n < len(TITLE_SPACED))))
    rule = "━" * len(TITLE_SPACED)
    u_n = max(0, min(len(rule), t_n))
    u_shown = paint(rule[:u_n], offset=0.22, spread=0.7) if u_n else ""
    put(HERO_RULE_ROW, u_shown + _ghost(rule[u_n:]) + " " * (PANEL_W - len(rule)))

    g_n = len(TAGLINE) if tag_n is None else max(0, min(len(TAGLINE), tag_n))
    put(HERO_TAG_ROW, typed(TAGLINE, g_n, tag_style,
                            cursor=(tag_n is not None and 0 < g_n < len(TAGLINE))))

    if full and HERO_AUTH_ROW < len(panel):
        auth = "authorized targets only"
        put(HERO_AUTH_ROW, _styled(auth, ASH) + " " * (PANEL_W - len(auth)))
    return panel


def _dashboard_panel(interactive=True, title_n=None, tag_n=None):
    """Right-hand console panel (62 x 21): brand above, menu box beside the hand."""
    width = MENU_BOX_W
    rows = [" " * width for _ in range(DASH_HEIGHT)]

    def title_style(s):
        return _title_paint(s) if (s and USE_COLOR) else s

    def tag_style(s):
        return (fg(DEEP_RED) + s + RESET) if (s and USE_COLOR) else s

    t_n = len(TITLE_SPACED) if title_n is None else title_n
    rows[0] = _panel_typed(TITLE_SPACED, width, t_n, title_style,
                           cursor=(title_n is not None and t_n < len(TITLE_SPACED)))
    rule = "━" * len(TITLE_SPACED)
    u_n = max(0, min(len(rule), t_n))
    u_shown = paint(rule[:u_n], offset=0.22, spread=0.7) if u_n else ""
    rows[1] = u_shown + _ghost(rule[u_n:]) + " " * max(0, width - len(rule))

    g_n = len(TAGLINE) if tag_n is None else max(0, min(len(TAGLINE), tag_n))
    rows[3] = _panel_typed(TAGLINE, width, g_n, tag_style,
                           cursor=(tag_n is not None and 0 < g_n < len(TAGLINE)))

    for i, line in enumerate(_menu_box_lines(interactive)):
        idx = DASH_MENU_TOP + i
        if idx < len(rows):
            rows[idx] = line
    return rows


def _dashboard_lines(art, interactive=True, title_n=None, tag_n=None):
    panel = _dashboard_panel(interactive=interactive, title_n=title_n, tag_n=tag_n)
    return ["  " + a + HERO_GAP + p for a, p in zip(art, panel)]


def show_banner(out=None, full=True):
    raw = BANNER.strip("\n").split("\n")
    width = max(len(l) for l in raw)
    lines = [l.ljust(width) for l in raw]
    height = len(lines)
    err = out or sys.stderr
    is_tty = bool(getattr(err, "isatty", lambda: False)())
    cols, rows = shutil.get_terminal_size((100, 30))
    indent = "  "  # left-aligned, never centered
    burn_frames = 24

    if not USE_COLOR:
        err.write("\n" * TOP_PAD)
        for line in lines:
            print((indent + line).rstrip(), file=err)
        print(f"{indent}{TITLE}  ·  {VERSION}", file=err)
        print(f"{indent}{TAGLINE}", file=err)
        if full:
            print(f"{indent}authorized targets only", file=err)
        print(file=err)
        return

    wide = cols >= HERO_MIN_COLS
    animate = is_tty and rows >= height + 4 and not os.environ.get("NO_COLOR")
    final_art = banner_frame(lines, width, 0, width)

    if wide:
        def hero_lines(art, **kw):
            panel = _hero_panel_rows(height, full=full, **kw)
            return [a + HERO_GAP + p for a, p in zip(art, panel)]

        if not animate:
            err.write("\n" * TOP_PAD + "\n".join(indent + l for l in hero_lines(final_art)) + "\n")
            err.write(indent + paint("━" * (width + len(HERO_GAP) + PANEL_W),
                                     offset=0.14, spread=0.72) + "\n\n")
            err.flush()
            return

        err.write("\n" * TOP_PAD)
        err.write("\033[?25l")  # hide cursor
        first = True

        def emit(art, **kw):
            nonlocal first
            frame = hero_lines(art, **kw)
            if not first:
                err.write(f"\033[{height}A")
            err.write("\n".join(indent + l for l in frame) + "\n")
            err.flush()
            first = False

        try:
            # 1) the hand seal ignites: a flame front climbs the art from below
            for k in range(burn_frames):
                emit(art_fire_frame(lines, width, k, burn_frames), title_n=0, tag_n=0)
                time.sleep(0.05)
            # 2) title ignites letter by letter while the hand keeps smoldering
            base_tick = burn_frames
            for n in range(1, len(TITLE_SPACED) + 1):
                emit(art_fire_frame(lines, width, base_tick + n, burn_frames),
                     title_n=n, tag_n=0)
                time.sleep(0.024)
            # 3) tagline types in, embers still drifting around the seal
            max_tag = len(TAGLINE)
            t0 = base_tick + len(TITLE_SPACED)
            for n in range(1, max_tag + 1):
                emit(art_fire_frame(lines, width, t0 + n, burn_frames),
                     title_n=len(TITLE_SPACED), tag_n=n)
                time.sleep(0.016)
            # 4) settle into the final crimson seal
            emit(final_art, title_n=len(TITLE_SPACED), tag_n=max_tag)
            time.sleep(0.16)
        finally:
            err.write("\033[?25h")  # restore cursor
        err.write(indent + paint("━" * (width + len(HERO_GAP) + PANEL_W),
                                 offset=0.14, spread=0.72) + "\n\n")
        err.flush()
        return

    # ---- narrow terminals: art left-aligned, brand underneath
    if not animate:
        err.write("\n" * TOP_PAD + "\n".join(indent + l for l in final_art) + "\n")
        err.write(indent + _title_paint(TITLE_SPACED) + "\n")
        err.write(indent + _styled(TAGLINE, DEEP_RED) + "\n")
        if full:
            err.write(indent + _styled("authorized targets only", ASH) + "\n")
        err.write(indent + paint("━" * width, offset=0.14, spread=0.72) + "\n\n")
        err.flush()
        return

    err.write("\n" * TOP_PAD)
    err.write("\033[?25l")
    try:
        first = True
        for k in range(burn_frames):
            art = art_fire_frame(lines, width, k, burn_frames)
            if not first:
                err.write(f"\033[{height}A")
            err.write("\n".join(indent + l for l in art) + "\n")
            err.flush()
            first = False
            time.sleep(0.05)
        err.write(f"\033[{height}A" + "\n".join(indent + l for l in final_art) + "\n")
        err.flush()
        time.sleep(0.08)
        for n in range(1, len(TITLE_SPACED) + 1):
            cur = (fg(EMBER) + "▌" + RESET) if n < len(TITLE_SPACED) else ""
            err.write("\r\033[K" + indent + _title_paint(TITLE_SPACED[:n]) + cur)
            err.flush()
            time.sleep(0.022)
        err.write("\r\033[K" + indent + _title_paint(TITLE_SPACED) + "\n")
        for n in range(0, len(TAGLINE) + 1, 2):
            err.write("\r\033[K" + indent + _styled(TAGLINE[:n], DEEP_RED))
            err.flush()
            time.sleep(0.006)
        err.write("\r\033[K" + indent + _styled(TAGLINE, DEEP_RED) + "\n")
        if full:
            err.write(indent + _styled("authorized targets only", ASH) + "\n")
        err.flush()
    finally:
        err.write("\033[?25h")
    err.write("\n")
    err.flush()


def style_log(msg):
    m = re.match(r"^\[([^\]]+)\]\s*(.*)$", msg)
    if not m:
        return msg
    tag, rest = m.groups()
    tc = TAG_COL.get(tag, EMBER)
    if any(w in rest.lower() for w in ("error", "blocked", "captcha")):
        body = BOLD + fg(SCARLET) + rest + RESET
    elif rest.strip() == "0":
        body = DIM + rest + RESET
    else:
        body = re.sub(r"\d+(?:\.\d+)?", lambda x: BOLD + fg(BONE) + x.group(0) + RESET, rest)
    return f"{fg(tc)}[{BOLD}{tag}{RESET}{fg(tc)}]{RESET} {body}"


def style_result(line):
    """Color a final result line (only used when stdout is a terminal)."""
    m = re.match(r"^(\S+)(?: \[(\d{3})\])?(.*)$", line)
    if not m:
        return line
    target, code, rest = m.groups()
    out = BOLD + fg((255, 238, 243)) + target + RESET          # pale rose-white host / URL
    if code:
        out += f" {fg(_status_color(int(code)))}[{code}]{RESET}"
    if rest:
        out += fg((196, 152, 164)) + rest + RESET              # dusty rose title / ips
    return out


def log(msg, silent=False):
    if silent:
        return
    print(style_log(msg) if USE_COLOR else msg, file=sys.stderr)


def dim(t):
    return f"{DIM}{t}{RESET}" if USE_COLOR else t


def ice(t):
    # Kept under the old helper name; now paints with hot ember instead of ice-blue.
    return f"{fg(EMBER)}{t}{RESET}" if USE_COLOR else t


def mark(tag):
    if not USE_COLOR:
        return f"[{tag}]"
    c = TAG_COL.get(tag, EMBER)
    return f"{fg(c)}[{BOLD}{tag}{RESET}{fg(c)}]{RESET}"


def section_str(title, w=60):
    return paint(f"━━ {title} " + "━" * max(2, w - len(title) - 4))


def section(title, silent=False):
    if not silent:
        print("\n" + section_str(title), file=sys.stderr)


SPIN = {"on": False}


def spin_clear():
    if SPIN["on"]:
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()


def kv(tag, key, val, silent=False, width=10):
    if silent:
        return
    spin_clear()
    key, val = sanitize_text(key), sanitize_text(val)
    k = key.ljust(width)
    if USE_COLOR:
        vc = fg(SCARLET) if tag == "!" else fg(BONE)
        print(f"{mark(tag)} {fg((198, 92, 108))}{k}{RESET} {vc}{val}{RESET}", file=sys.stderr)
    else:
        print(f"{mark(tag)} {k} {val}", file=sys.stderr)


def src_line(name, count, silent=False, width=14, took=None):
    if silent:
        return
    spin_clear()
    t = f"  {took:.1f}s" if took is not None else ""
    dots = "." * max(2, width - len(name))
    if USE_COLOR:
        n = f"{BOLD}{fg(BONE)}{count}{RESET}" if count else f"{DIM}0{RESET}"
        print(f"{mark('+' if count else '-')} {fg((204, 92, 112))}{name}{RESET} "
              f"{DIM}{dots}{RESET} {n}{DIM}{t}{RESET}", file=sys.stderr)
    else:
        print(f"{mark('+' if count else '-')} {name} {dots} {count}{t}", file=sys.stderr)


MENU = [
    ("1", "target", "Target", "what to scan"),
    ("2", "sources", "Sources", "passive data sources"),
    ("3", "dorking", "Dorking", "Bing & Google dorks"),
    ("4", "dns", "DNS & Probe", "resolve, wildcard, httpx"),
    ("5", "output", "Output", "files, silent mode, colors"),
    ("6", "tools", "Tools", "external tools & installer"),
    ("7", "examples", "Examples", "ready-to-run commands"),
]
ALIASES = {"probe": "dns", "resolve": "dns", "dns&probe": "dns", "example": "examples",
           "out": "output", "source": "sources", "dork": "dorking"}


def help_section(key):
    k = ALIASES.get(key.lower(), key.lower())

    def opt(tag, flags, desc, w=26):
        return f" {mark(tag)} {ice(flags.ljust(w))} {desc}"

    legend = f" {dim('legend')}  {mark('*')} takes a value   {mark('+')} switch   {mark('!')} needs setup"
    if k == "target":
        return "TARGET", [
            opt("*", "-d, --domain <domain>", "single target domain"),
            opt("*", "-l, --list <file>", "file with one domain per line (- = stdin)"), "", legend]
    if k == "sources":
        free = [n for n in SOURCES if n not in ("shodan", "otx") and n not in TOOL_PKGS]
        rows = [opt("*", "-s, --sources <a,b>", "use only these sources"),
                opt("*", "-x, --exclude <a,b>", "skip these sources"),
                opt("*", "--max-time <sec>", "cut off slow sources (default 90)")]
        rows += [f" {mark('+')} {ice('  '.join(free[i:i + 5]))}" for i in range(0, len(free), 5)]
        rows += [opt("!", "shodan, otx", "need SHODAN_API_KEY / OTX_API_KEY env vars"),
                 opt("!", "  ".join(TOOL_PKGS), "external tools, used if installed", w=0), "", legend]
        return "SOURCES", rows
    if k == "dorking":
        return "DORKING", [
            opt("+", "--dork", "Bing + Google site: dorks (experimental)"),
            opt("+", "--no-google", "dork with Bing only"),
            opt("*", "--dork-pages <n>", "pages per engine (default 3)"),
            opt("*", "--dork-delay <sec>", "delay between requests (default 3)"), "", legend]
    if k == "dns":
        return "DNS & PROBE", [
            opt("+", "--resolve", "DNS resolve + wildcard filtering"),
            opt("+", "--strict-wildcard", "drop hosts sharing wildcard DNS IPs"),
            opt("+", "--show-ips", "print IPs next to hosts (implies --resolve)"),
            opt("+", "--probe", "httpx: tech, WAF/CDN, TLS, favicon, bug-bounty flags"),
            opt("+", "--urls-only", "probe output = plain URLs"),
            opt("+", "--json", "JSON Lines output (works without --probe too)"),
            opt("+", "--insecure", "disable TLS verification (default verifies)"),
            opt("+", "--verbose", "show per-host probe failure reasons"),
            opt("*", "-H, --header <k: v>", "custom header, repeatable (program RoE headers)"),
            opt("*", "-rl, --rate-limit <n>", "max probe req/sec (program RoE rate limits)"),
            opt("*", "--probe-timeout <sec>", "PD httpx stage limit (default 300)"),
            opt("+", "--no-resolve", "skip DNS filtering"),
            opt("*", "-t, --threads <n>", "concurrency (default 50)"),
            opt("*", "--timeout <sec>", "network timeout (default 8)"), "", legend]
    if k == "output":
        return "OUTPUT", [
            opt("*", "-o, --output <file>", "save results (same format as machine stdout)"),
            opt("+", "--force", "overwrite an existing -o file"),
            opt("+", "--silent", "results only, pipe-friendly"),
            opt("+", "--no-banner", "skip the animated intro"),
            opt("+", "--intro", "replay the Domain Expansion animation, then exit"),
            opt("+", "--no-color", "plain output, no animation"), "", legend]
    if k == "tools":
        return "TOOLS", [
            f" {mark('*')} {ice('  '.join(ALL_TOOL_PKGS))}",
            opt("+", "--check", "show installed tools / keys, then exit"),
            opt("+", "--install-tools", "install missing tools (pinned versions), then exit"),
            opt("+", "--no-tool-check", "don't ask about missing tools"),
            opt("+", "--no-prompt", "never ask interactive questions"),
            opt("!", "needs Go", "installed via: go install (pinned)"), "", legend]
    if k == "examples":
        return "EXAMPLES", [f"  {dim('$')} {ice(e)}" for e in (
            "domain-expansion -d target.com",
            "domain-expansion -d target.com --resolve --show-ips",
            "domain-expansion -d target.com --probe -o alive.txt",
            "domain-expansion -d target.com --dork --probe",
            "domain-expansion -l scope.txt --probe --urls-only --silent | nuclei -l -")]
    return None


def _box_row(parts, right=(), inner=BOX_INNER, edge_col=SCARLET):
    """Build one │ ... │ line; parts are (styled, plain) pairs or plain strings."""
    def norm(p):
        return p if isinstance(p, tuple) else (p, p)
    left_p = [norm(p) for p in parts]
    right_p = [norm(p) for p in right]
    used = sum(display_width(p[1]) for p in left_p) + sum(display_width(p[1]) for p in right_p)
    fill = " " * max(0, inner - used)
    body = "".join(p[0] for p in left_p) + fill + "".join(p[0] for p in right_p)
    edge = (fg(edge_col) + "│" + RESET) if USE_COLOR else "│"
    return edge + body + edge


def _prompt_line(label):
    if not USE_COLOR:
        return f"  {label} > "
    return f"  {paint('▸▸', offset=0.08, spread=0.6)} {dim(label)} {BOLD}{fg(SCARLET)}❯{RESET} "


def make_row(out, delay=0.024):
    def row(text):
        out.write(text + "\n")
        if USE_COLOR:
            out.flush()
            time.sleep(delay)
    return row


def render_section(out, key):
    r = help_section(key)
    if not r:
        out.write(f"\n {mark('!')} unknown section '{key}'  (try: "
                  + ", ".join(m[1] for m in MENU) + ")\n")
        return False
    row = make_row(out)
    out.write("\n" + section_str(r[0], 56) + "\n")
    for line in r[1]:
        row(line)
    return True


def _menu_box_lines(interactive):
    """Build the bordered menu box without leading indent (width MENU_BOX_W)."""
    inner = BOX_INNER

    def border(ch_l, fill_ch, ch_r):
        return _styled(ch_l + fill_ch * inner + ch_r, SCARLET)  # one flat red, no gradient

    lines = [border("╭", "─", "╮")]
    # header: just MENU (tool name removed), version stays on the right
    lines.append(_box_row([
        ("  " + _styled("MENU", SCARLET, True), "  MENU"),
    ], right=[(dim(VERSION) + "  ", VERSION + "  ")]))
    lines.append(border("╞", "═", "╡"))

    # ---- menu entries (no icon column, single clean text row per item)
    items = []
    if interactive:
        items.append(("0", "Scan", "enumerate a domain", True))
    for num, key, title, desc in MENU:
        items.append((num, title, desc, False))
    if interactive:
        items.append(("q", "Quit", "", False))

    for num, title, desc, primary in items:
        # active item is dark red; the rest stay ember red / ash
        badge = _styled(f"[{num}]", DEEP_RED, True) if primary else mark(num)
        accent = DEEP_RED if primary else EMBER
        title_s = _styled(title.ljust(MENU_TITLE_W), accent, primary)
        desc_s = dim(desc) if desc else ""
        plain = f"  [{num}]  {title:<{MENU_TITLE_W}}" + (f"  {desc}" if desc else "")
        styled = "  " + badge + "  " + title_s + (("  " + desc_s) if desc else "")
        lines.append(_box_row([(styled, plain)]))
    lines.append(border("╰", "─", "╯"))
    return lines


def render_menu(out, interactive):
    indent = "  "
    row = make_row(out)
    for line in _menu_box_lines(interactive):
        row(indent + line)


def show_console(out=None, interactive=True):
    """Interactive first screen: burning hand seal on the left, brand + menu beside it."""
    raw = BANNER.strip("\n").split("\n")
    width = max(len(l) for l in raw)
    lines = [l.ljust(width) for l in raw]
    height = len(lines)
    out = out or sys.stdout
    is_tty = bool(getattr(out, "isatty", lambda: False)())
    cols, rows_avail = shutil.get_terminal_size((100, 30))
    burn_frames = 24

    if not USE_COLOR:
        out.write("\n" * TOP_PAD + "\n".join(_dashboard_lines(lines, interactive=interactive)) + "\n")
        out.flush()
        return

    final_art = banner_frame(lines, width, 0, width)
    animate = is_tty and rows_avail >= height + 3 and not os.environ.get("NO_COLOR")
    if not animate:
        out.write("\n" * TOP_PAD + "\n".join(_dashboard_lines(final_art, interactive=interactive)) + "\n")
        out.flush()
        return

    out.write("\n" * TOP_PAD)
    out.write("\033[?25l")
    first = True

    def emit(art, **kw):
        nonlocal first
        frame = _dashboard_lines(art, interactive=interactive, **kw)
        if not first:
            out.write(f"\033[{height}A")
        out.write("\n".join(frame) + "\n")
        out.flush()
        first = False

    try:
        for k in range(burn_frames):
            emit(art_fire_frame(lines, width, k, burn_frames), title_n=0, tag_n=0)
            time.sleep(0.05)
        base_tick = burn_frames
        for n in range(1, len(TITLE_SPACED) + 1):
            emit(art_fire_frame(lines, width, base_tick + n, burn_frames),
                 title_n=n, tag_n=0)
            time.sleep(0.024)
        max_tag = len(TAGLINE)
        t0 = base_tick + len(TITLE_SPACED)
        for n in range(1, max_tag + 1):
            emit(art_fire_frame(lines, width, t0 + n, burn_frames),
                 title_n=len(TITLE_SPACED), tag_n=n)
            time.sleep(0.016)
        emit(final_art, title_n=len(TITLE_SPACED), tag_n=max_tag)
        time.sleep(0.16)
    finally:
        out.write("\033[?25h")
    out.flush()


def show_help(section=None):
    """Non-interactive help: one section, or the menu printed once."""
    global USE_COLOR
    saved = USE_COLOR
    USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and "--no-color" not in sys.argv
    out = sys.stdout
    try:
        if section:
            ok = render_section(out, section)
            out.write("\n")
            return ok
        show_banner(out, full=False)
        out.write(f"  usage: {ice('domain-expansion -d <domain> [options]')}\n")
        render_menu(out, False)
        out.write(f"\n {mark('*')} {dim('details:')} {ice('domain-expansion -h <section>')}"
                  f"  {dim('e.g.')} {ice('domain-expansion -h sources')}\n\n")
        return True
    finally:
        USE_COLOR = saved


def source(name):
    def deco(fn):
        SOURCES[name] = fn
        return fn
    return deco


# ---------------------------------------------------------------- helpers
@lru_cache(maxsize=64)
def host_regex(domain):
    return re.compile(
        r"(?<![a-z0-9._-])(?:\*\.)?((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*"
        + re.escape(domain.lower()) + r")(?![a-z0-9_-]|\.[a-z0-9])", re.I)


def extract(text, domain):
    out = set()
    if not text or not domain:
        return out
    for m in host_regex(domain).finditer(text):
        h = m.group(1).lower().strip(".")
        if h and domain_matches(h, domain):
            out.add(h)
    return out


def walk_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):  # domain names are also used as JSON keys
                yield k
            yield from walk_strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from walk_strings(v)


def extract_json(resp, domain):
    out = set()
    try:
        data = resp.json()
    except Exception:
        return extract(resp.text, domain)
    for s in walk_strings(data):
        for line in s.splitlines():
            out |= extract(line, domain)
    return out


RETRY_STATUSES = {429, 502, 503, 504}


def _retry_after_seconds(value, cap=30.0):
    if not value:
        return None
    try:
        return min(cap, max(0.0, float(value)))
    except (TypeError, ValueError):
        try:
            dt = parsedate_to_datetime(value)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return min(cap, max(0.0, (dt - datetime.now(timezone.utc)).total_seconds()))
        except Exception:
            return None


async def fetch(client, url, retries=2, max_bytes=10_000_000, **kw):
    """GET with bounded retries/backoff (honours Retry-After) and a response-size cap.
    Returns an httpx.Response on 2xx/200; raises SourceError with a readable reason after failure."""
    last_err = SourceError("request failed")
    for attempt in range(retries + 1):
        try:
            async with client.stream("GET", url, **kw) as r:
                if r.status_code == 200:
                    buf = bytearray()
                    async for chunk in r.aiter_bytes():
                        if len(buf) + len(chunk) > max_bytes:
                            raise SourceError(f"response too large (> {max_bytes} bytes)")
                        buf.extend(chunk)
                    # aiter_bytes() already decoded Content-Encoding; drop the stale
                    # encoding/length headers so the returned Response isn't decoded twice.
                    headers = [(k, v) for k, v in r.headers.items()
                               if k.lower() not in ("content-encoding", "content-length",
                                                    "transfer-encoding")]
                    return httpx.Response(r.status_code, headers=headers,
                                          content=bytes(buf), request=r.request)
                if r.status_code in RETRY_STATUSES:
                    last_err = SourceError(f"HTTP {r.status_code}")
                    if attempt < retries:
                        delay = _retry_after_seconds(r.headers.get("Retry-After"))
                        await asyncio.sleep(delay if delay is not None else 1.5 * (attempt + 1))
                        continue
                    raise last_err
                raise SourceError(f"HTTP {r.status_code}")
        except SourceError:
            raise
        except httpx.TimeoutException:
            last_err = SourceError("timeout")
        except httpx.HTTPError as exc:
            last_err = SourceError(f"network error: {type(exc).__name__}")
        if attempt < retries:
            await asyncio.sleep(0.5 + attempt)
    raise last_err


# ---------------------------------------------------------------- sources
@source("crtsh")
async def crtsh(c, d):
    r = await fetch(c, f"https://crt.sh/?q=%25.{d}&output=json", timeout=40)
    return extract_json(r, d)


@source("crtname")
async def crtname(c, d):
    r = await fetch(c, f"https://crt.name/v1/search?apex={d}", timeout=40)
    return extract_json(r, d)


@source("certspotter")
async def certspotter(c, d):
    out, after = set(), None
    token = os.environ.get("CERTSPOTTER_API_TOKEN") or os.environ.get("CERTSPOTTER_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else None
    for _ in range(10):  # max 10 pages (100 issuances per page)
        params = {"domain": d, "include_subdomains": "true", "expand": "dns_names"}
        if after is not None:
            params["after"] = after
        r = await fetch(c, "https://api.certspotter.com/v1/issuances",
                        params=params, headers=headers, timeout=40)
        out |= extract_json(r, d)
        try:
            data = r.json()
        except ValueError:
            break
        if not isinstance(data, list) or len(data) < 100:
            break
        last = data[-1]
        next_after = last.get("id") if isinstance(last, dict) else None
        if next_after is None or next_after == after:
            break
        after = next_after
    return out


@source("wayback")
async def wayback(c, d):
    r = await fetch(c, "https://web.archive.org/cdx/search/cdx",
                    params={"url": f"*.{d}/*", "fl": "original", "collapse": "urlkey",
                            "filter": "statuscode:200", "limit": "50000"}, timeout=60)
    return extract(r.text, d)


@source("otx")
async def otx(c, d):
    key = os.environ.get("OTX_API_KEY")
    if not key:
        raise SourceError("OTX_API_KEY is not set")
    r = await fetch(c, f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/passive_dns",
                    headers={"X-OTX-API-KEY": key}, timeout=40)
    return extract_json(r, d)


@source("hackertarget")
async def hackertarget(c, d):
    r = await fetch(c, f"https://api.hackertarget.com/hostsearch/?q={d}", timeout=30)
    return extract(r.text, d)


@source("urlscan")
async def urlscan(c, d):
    r = await fetch(c, "https://urlscan.io/api/v1/search/",
                    params={"q": f"domain:{d}", "size": 1000}, timeout=40)
    return extract_json(r, d)


@source("anubis")
async def anubis(c, d):
    r = await fetch(c, f"https://anubisdb.com/anubis/subdomains/{d}", timeout=30)
    return extract_json(r, d)


@source("rapiddns")
async def rapiddns(c, d):
    r = await fetch(c, f"https://rapiddns.io/subdomain/{d}?full=1", timeout=40)
    return extract(r.text, d)


@source("shodan")
async def shodan(c, d):
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        raise SourceError("SHODAN_API_KEY is not set")
    r = await fetch(c, f"https://api.shodan.io/dns/domain/{d}",
                    params={"key": key}, timeout=40)
    try:
        data = r.json()
    except ValueError:
        data = {}
    out = extract_json(r, d)
    if isinstance(data, dict):
        for s in data.get("subdomains", []) or []:
            if isinstance(s, str) and s.strip():
                out.add(f"{s.strip().lower()}.{d}")
    return out


# ---------------------------------------------------------------- external tools
EXE = ".exe" if os.name == "nt" else ""
_GO_DIRS_CACHE = None


def go_bin_dirs():
    """GOBIN/GOPATH bin dirs from go env plus environment and the default ~/go/bin."""
    global _GO_DIRS_CACHE
    if _GO_DIRS_CACHE is not None:
        return _GO_DIRS_CACHE
    dirs = []
    go = shutil.which("go")
    if go:
        try:
            out = subprocess.run([go, "env", "GOBIN", "GOPATH"], capture_output=True,
                                 text=True, timeout=5).stdout.splitlines()
            gobin = out[0].strip() if len(out) > 0 else ""
            gopath = out[1].strip() if len(out) > 1 else ""
            if gobin:
                dirs.append(gobin)
            for part in gopath.split(os.pathsep):
                if part.strip():
                    dirs.append(os.path.join(part.strip(), "bin"))
        except Exception:
            pass
    if os.environ.get("GOBIN"):
        dirs.append(os.environ["GOBIN"])
    for part in os.environ.get("GOPATH", "").split(os.pathsep):
        if part.strip():
            dirs.append(os.path.join(part.strip(), "bin"))
    dirs.append(os.path.join(os.path.expanduser("~"), "go", "bin"))
    seen, result = set(), []
    for d in dirs:
        key = os.path.normcase(os.path.abspath(os.path.expanduser(d)))
        if key not in seen:
            seen.add(key)
            result.append(d)
    _GO_DIRS_CACHE = result
    return result


def _tool_paths(name):
    out, seen = [], set()
    names = (name + EXE, name) if EXE else (name,)
    raw = [shutil.which(name)] if shutil.which(name) else []
    for d in go_bin_dirs():
        for fn in names:
            p = os.path.join(d, fn)
            if os.path.isfile(p):
                raw.append(p)
    for p in raw:
        key = os.path.normcase(os.path.abspath(p))
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


# Pinned releases (no @latest / @master): deterministic installs and smaller supply-chain drift.
TOOL_PKGS = {
    "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0",
    "assetfinder": "github.com/tomnomnom/assetfinder@v0.1.1",
    "amass": "github.com/owasp-amass/amass/v4/...@v4.2.0",
}
TOOL_ARGS = {
    "subfinder": lambda d: ["-d", d, "-silent", "-max-time", "2"],
    "assetfinder": lambda d: ["--subs-only", d],
    "amass": lambda d: ["enum", "-passive", "-d", d, "-timeout", "2"],
}
ALL_TOOL_PKGS = dict(TOOL_PKGS, httpx="github.com/projectdiscovery/httpx/cmd/httpx@v1.13.1")
HTTPX_PKG = ALL_TOOL_PKGS["httpx"]


APP_DIR = "domain-expansion"
LEGACY_APP_DIR = "00x0"


def config_path(app_dir=APP_DIR):
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Roaming")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, app_dir, "config.json")


CONFIG_PATH = config_path()


def eprint(t=""):
    print(t, file=sys.stderr)


def load_config():
    paths = [CONFIG_PATH, config_path(LEGACY_APP_DIR),
             os.path.join(os.path.expanduser("~"), ".config", LEGACY_APP_DIR, "config.json")]
    seen = set()
    for path in paths:
        if path in seen:
            continue
        seen.add(path)
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            continue
    return {}


def save_config(cfg):
    try:
        os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        os.replace(tmp, CONFIG_PATH)
        return True
    except OSError:
        return False


def find_tool(name):
    if name == "httpx":
        return find_pd_httpx()
    paths = _tool_paths(name)
    return paths[0] if paths else None


def missing_tools():
    return [n for n in ALL_TOOL_PKGS if not find_tool(n)]


def tools_status():
    section("TOOLS")
    for n in ALL_TOOL_PKGS:
        path = find_tool(n)
        kv("+" if path else "-", n, path or "not installed", width=12)
    other = shutil.which("httpx")
    if other and not find_pd_httpx():
        kv("!", "httpx", f"{other} is NOT ProjectDiscovery httpx (python CLI?). install the Go one", width=12)
    go = shutil.which("go")
    kv("+" if go else "-", "go", go or "not installed (needed to install the tools above)", width=12)
    for env, label in (("SHODAN_API_KEY", "shodan key"), ("OTX_API_KEY", "otx key")):
        key = os.environ.get(env)
        kv("+" if key else "-", label, "set" if key else "not set", width=12)
    cst = os.environ.get("CERTSPOTTER_API_TOKEN") or os.environ.get("CERTSPOTTER_TOKEN")
    kv("+" if cst else "-", "certspotter", "api token set" if cst else "no token (rate-limited)", width=12)
    eprint()


def ask(prompt):
    sys.stderr.write(_prompt_line(prompt))
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower()


def show_cmd(cmd):
    eprint(f"    {dim('$')} {ice(' '.join(cmd))}")


def install_tools(missing, silent=False, no_prompt=False):
    global _GO_DIRS_CACHE, _PD_CHECKED
    go = shutil.which("go")
    if not go:
        kv("!", "go", "Go is required to build these tools", silent, width=12)
        if shutil.which("apt-get"):
            sudo = ["sudo"] if hasattr(os, "geteuid") and os.geteuid() != 0 else []
            cmd = sudo + ["apt-get", "install", "-y", "golang-go"]
            if not silent:
                show_cmd(cmd)
            if not no_prompt and sys.stdin.isatty() and ask("install Go with apt? [y/N]") == "y":
                try:
                    rc = subprocess.run(cmd).returncode
                except OSError as exc:
                    rc = 1
                    kv("!", "apt-get", f"failed: {exc}", silent, width=12)
                if rc != 0:
                    kv("!", "apt-get", f"failed (exit code {rc})", silent, width=12)
                go = shutil.which("go")
        if not go:
            kv("!", "go", "not available - install it from https://go.dev/doc/install and re-run", silent, width=12)
            return
    for n in missing:
        cmd = [go, "install", "-v", ALL_TOOL_PKGS[n]]
        kv("*", n, "installing ...", silent, width=12)
        if not silent:
            show_cmd(cmd)
        try:
            rc = subprocess.run(cmd).returncode
        except OSError as exc:
            kv("!", n, f"failed to run go: {exc}", silent, width=12)
            continue
        _GO_DIRS_CACHE = None  # refresh go env dirs after install
        _PD_CHECKED = False
        _PD.clear()
        ok = rc == 0 and find_tool(n)
        kv("+" if ok else "!", n, "installed" if ok else f"failed (exit code {rc})", silent, width=12)
    dirs = [d for d in go_bin_dirs() if os.path.isdir(d)]
    outside = [d for d in dirs if d not in os.environ.get("PATH", "").split(os.pathsep)]
    if outside:
        kv("*", "path", f"add to PATH if needed: {os.pathsep.join(outside)}", silent, width=12)


def tools_gate(args):
    """On startup: offer to install missing external tools (asks first, never silent)."""
    miss = missing_tools()
    if not miss:
        return
    if args.install_tools:
        section("TOOLS", args.silent)
        install_tools(miss, args.silent, getattr(args, "no_prompt", False))
        return
    if args.no_tool_check or args.no_prompt or args.silent or load_config().get("skip_tool_prompt"):
        return
    if args.sources and not (args.sources & set(TOOL_PKGS)):
        return  # user picked specific sources and none need the tools
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        return
    try:
        section("TOOLS")
        for n in ALL_TOOL_PKGS:
            path = find_tool(n)
            kv("+" if path else "-", n, path or "not installed", width=12)
        kv("!", "missing", f"{len(miss)} optional tool(s) - extra sources + httpx tech/WAF probing", width=12)
        go = shutil.which("go") or "go"
        for n in miss:
            show_cmd([go, "install", "-v", ALL_TOOL_PKGS[n]])
        eprint(f" {mark('+')} {ice('y')} install now   {mark('-')} {ice('n')} not now   "
               f"{mark('!')} {ice('s')} don't ask again")
        choice = ask("choice")
        if choice == "y":
            install_tools(miss)
        elif choice == "s":
            cfg = load_config()
            cfg["skip_tool_prompt"] = True
            if save_config(cfg):
                kv("*", "saved", f"won't ask again (edit {CONFIG_PATH} to undo)", width=12)
            else:
                kv("!", "config", f"could not save {CONFIG_PATH}; will ask again", width=12)
        eprint()
    except (KeyboardInterrupt, EOFError):
        eprint()


def make_tool_source(name):
    async def run(c, d):
        path = find_tool(name)
        if not path:
            raise SourceError(f"{name} is not installed")
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                path, *TOOL_ARGS[name](d),
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), 150)
        except asyncio.TimeoutError:
            if proc and proc.returncode is None:
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    await proc.wait()
                except Exception:
                    pass
            raise SourceError(f"{name} timed out after 150s")
        except asyncio.CancelledError:
            if proc and proc.returncode is None:
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    await asyncio.shield(proc.wait())
                except Exception:
                    pass
            raise
        except OSError as exc:
            raise SourceError(f"{name} could not start: {exc}")
        if proc.returncode != 0:
            tail = sanitize_text(err.decode(errors="ignore"), 240)
            raise SourceError(f"{name} exited {proc.returncode}" + (f": {tail}" if tail else ""))
        return extract(out.decode(errors="ignore"), d)
    return run


for _t in TOOL_PKGS:
    SOURCES[_t] = make_tool_source(_t)


def selected_sources(args):
    names = [s for s in SOURCES if not args.sources or s in args.sources]
    if args.exclude:
        names = [s for s in names if s not in args.exclude]
    return names


def source_unavailable_reason(name):
    if name in TOOL_PKGS and not find_tool(name):
        return "not installed"
    if name == "shodan" and not os.environ.get("SHODAN_API_KEY"):
        return "SHODAN_API_KEY not set"
    if name == "otx" and not os.environ.get("OTX_API_KEY"):
        return "OTX_API_KEY not set"
    return None


def active_sources(args):
    return [n for n in selected_sources(args) if source_unavailable_reason(n) is None]


def skipped_sources(args):
    return [(n, r) for n in selected_sources(args) if (r := source_unavailable_reason(n))]


# ---------------------------------------------------------------- dorking
def blocked(resp):
    url = str(resp.url).lower()
    if "/sorry/" in url or "consent.google" in url or "consent.bing" in url:
        return True
    head = (resp.text or "")[:6000].lower()
    markers = (
        'id="captcha-form"', "id='captcha-form'", "g-recaptcha", "recaptcha/api",
        "unusual traffic from your computer", "our systems have detected unusual traffic",
        "verify you are human", "challenge-platform", "captcha-container", "b_captcha",
        "bing.com/captcha", "/challenge?", "cf-chl-",
    )
    return any(m in head for m in markers)


async def dork_engine(c, d, engine, pages, delay, silent):
    found = set()
    for page in range(pages):
        excl = " ".join(f"-site:{h}" for h in sorted(found)[:12] if h != d)
        q = f"site:{d} -site:www.{d} {excl}".strip()
        if engine == "bing":
            url = "https://www.bing.com/search"
            params = {"q": q, "first": page * 50 + 1, "count": 50}
        else:
            url = "https://www.google.com/search"
            params = {"q": q, "num": 100, "start": page * 100, "hl": "en"}
        try:
            r = await c.get(url, params=params, timeout=30)
        except httpx.HTTPError as exc:
            if not found:
                raise SourceError(f"{engine} request failed: {type(exc).__name__}")
            kv("!", f"dork:{engine}", f"request failed ({type(exc).__name__}), stopping", silent, width=14)
            break
        is_blocked = blocked(r)
        if r.status_code != 200 or is_blocked:
            reason = "blocked / captcha" if is_blocked else f"HTTP {r.status_code}"
            if page == 0 and not found:
                raise SourceError(f"{engine}: {reason}")
            kv("!", f"dork:{engine}", f"{reason}, stopping", silent, width=14)
            break
        new = extract(r.text, d) - found
        if not new:
            break
        found |= new
        if page + 1 < pages:
            await asyncio.sleep(delay + random.random() * 2)
    return found


# ---------------------------------------------------------------- DNS + wildcard
async def resolve_host(host, sem, timeout):
    """Return (host, status, ips); status is one of ok / nxdomain / timeout / error."""
    async with sem:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM), timeout)
        except asyncio.TimeoutError:
            return host, "timeout", set()
        except socket.gaierror as exc:
            nx = {getattr(socket, "EAI_NONAME", -2), getattr(socket, "EAI_NODATA", -5)}
            return host, ("nxdomain" if exc.errno in nx else "error"), set()
        except (OSError, UnicodeError):
            return host, "error", set()
        ips = {i[4][0] for i in infos if i and len(i) > 4 and i[4] and i[4][0]}
        return host, ("ok" if ips else "nxdomain"), ips


async def wildcard_probe(domain, sem, timeout, count=5):
    """Probe random non-existent labels; never silently treat DNS failures as 'no wildcard'."""
    labels = ["".join(random.choices(string.ascii_lowercase + string.digits, k=14))
              for _ in range(count)]
    res = await asyncio.gather(*(resolve_host(f"{label}.{domain}", sem, timeout) for label in labels))
    ok = [(h, ips) for h, status, ips in res if status == "ok" and ips]
    nx = sum(1 for _, status, _ in res if status == "nxdomain")
    errs = sum(1 for _, status, _ in res if status in ("timeout", "error"))
    ips = set().union(*(i for _, i in ok)) if ok else set()
    if ok:
        state = "detected"
    elif errs == 0 and nx == count:
        state = "none"
    else:
        state = "unknown"
    return state, ips, {"ok": len(ok), "nxdomain": nx, "errors": errs, "probes": count}


async def resolve_filter(subs, domain, threads, timeout, silent, strict_wildcard=False):
    """Return (live_map, ambiguous_set). Ambiguous hosts share wildcard IPs and are kept by default."""
    if threads < 1:
        raise ValueError("threads must be >= 1")
    subs = sorted(set(subs))
    if not subs:
        return {}, set()
    sem = asyncio.Semaphore(threads)
    wc_state, wc_ips, wc_info = await wildcard_probe(domain, sem, timeout)
    section("DNS", silent)
    if wc_state == "detected":
        extra = f" (partial: {wc_info['errors']} DNS errors)" if wc_info["errors"] else ""
        kv("!", "wildcard", f"detected -> {', '.join(sorted(wc_ips))}{extra}", silent)
    elif wc_state == "none":
        kv("*", "wildcard", "none detected", silent)
    else:
        kv("!", "wildcard", f"status unknown ({wc_info['errors']} DNS timeout/error) - "
                             "wildcard filtering skipped", silent)
    res = await asyncio.gather(*(resolve_host(h, sem, timeout) for h in subs))
    live, ambiguous = {}, set()
    counts = {"nxdomain": 0, "timeout": 0, "error": 0}
    for h, status, ips in res:
        if status == "ok":
            if wc_state == "detected" and wc_ips and ips <= wc_ips:
                ambiguous.add(h)
                if not strict_wildcard:
                    live[h] = ips
            else:
                live[h] = ips
        else:
            counts[status] = counts.get(status, 0) + 1
    kv("+", "resolved", len(live), silent)
    kv("-", "no dns", counts["nxdomain"], silent)
    if counts["timeout"] or counts["error"]:
        kv("!", "dns errors", f"timeout={counts['timeout']} error={counts['error']}", silent)
    if ambiguous:
        if strict_wildcard:
            kv("!", "wildcard?", f"{len(ambiguous)} host(s) removed (--strict-wildcard) - "
                                 "shared wildcard IP", silent)
        else:
            kv("!", "wildcard?", f"{len(ambiguous)} host(s) share wildcard IP (kept; verify manually)", silent)
            if not silent:
                for h in sorted(ambiguous)[:10]:
                    eprint(f"      {dim(h)}")
                if len(ambiguous) > 10:
                    eprint(f"      {dim('... +' + str(len(ambiguous) - 10) + ' more')}")
    return live, ambiguous


# ---------------------------------------------------------------- probing
def _is_private_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified)


def _is_internal_hostname(host):
    h = (host or "").rstrip(".").lower()
    if not h:
        return True
    if h == "localhost" or h.endswith((".localhost", ".local", ".internal")):
        return True
    return _is_private_ip(h)


async def _resolves_internal(hostname, timeout=2.0):
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM), timeout)
    except Exception:
        return False
    for info in infos:
        try:
            if _is_private_ip(info[4][0]):
                return True
        except Exception:
            continue
    return False


async def _unsafe_redirect_target(target_url, original_host, timeout=2.0):
    try:
        parsed = urlsplit(target_url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return True
    if parsed.scheme.lower() not in ("http", "https") or not host:
        return True
    if host == (original_host or "").lower():
        return False
    if _is_internal_hostname(host):
        return True
    return await _resolves_internal(host, timeout)


def _origin(url):
    p = urlsplit(url)
    port = p.port or (443 if p.scheme.lower() == "https" else 80)
    return p.scheme.lower(), (p.hostname or "").lower(), port


async def _read_limited(client, url, headers, max_bytes):
    async with client.stream("GET", url, headers=headers) as r:
        buf = bytearray()
        async for chunk in r.aiter_bytes():
            room = max_bytes - len(buf)
            if room <= 0:
                break
            buf.extend(chunk[:room])
            if len(buf) >= max_bytes:
                break
        enc = r.charset_encoding or "utf-8"
        try:
            text = bytes(buf).decode(enc, errors="replace")
        except LookupError:
            text = bytes(buf).decode("utf-8", errors="replace")
        return r.status_code, str(r.url), r.headers, text


def _extract_title(text):
    m = re.search(r"<title[^>]*>(.*?)</title>", (text or "")[:60000], re.I | re.S)
    return sanitize_text(html.unescape(m.group(1)), 80) if m else ""


async def _request_with_redirects(client, url, headers, original_host, gate,
                                  max_redirects, max_bytes, custom_keys):
    current, cur_headers = url, headers
    for hop in range(max_redirects + 1):
        if gate:
            await gate.wait()
        status, final_url, resp_headers, text = await _read_limited(client, current, cur_headers, max_bytes)
        loc = resp_headers.get("location")
        if status in (301, 302, 303, 307, 308) and loc and hop < max_redirects:
            target = urljoin(final_url, loc)
            if await _unsafe_redirect_target(target, original_host):
                return status, final_url, text  # do not follow internal / invalid redirects
            if _origin(target) != _origin(current) and custom_keys:
                cur_headers = {k: v for k, v in cur_headers.items() if k.lower() not in custom_keys}
            current = target
            continue
        return status, final_url, text
    return status, final_url, text


async def probe(client, host, sem, gate=None, timeout=8.0, max_redirects=3, max_bytes=65536,
                headers=None, custom_keys=frozenset()):
    async with sem:
        best, errors = None, []
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            try:
                status, final_url, text = await asyncio.wait_for(
                    _request_with_redirects(client, url, headers or dict(HEADERS), host, gate,
                                            max_redirects, max_bytes, custom_keys), timeout)
                result = (host, final_url, status, _extract_title(text))
                if best is None:
                    best = result
                else:
                    sa, sb = best[2], result[2]
                    if (sa < 400) != (sb < 400):
                        best = result if sb < 400 else best
                    elif sa < 400 and sb < 400 and (sa < 300) != (sb < 300):
                        best = result if sb < 300 else best
                    elif sa >= 400 and sb >= 400 and sb < sa:
                        best = result
                if status < 400:
                    break
            except Exception as exc:
                errors.append(f"{scheme}: {type(exc).__name__}: {sanitize_text(str(exc), 80)}")
                continue
        if best:
            return best, None
        return None, f"{host}: " + "; ".join(errors)


async def run_probe(hosts, threads, timeout, extra_headers=None, rate_limit=0,
                    verify=True, max_redirects=3, max_bytes=65536):
    if threads < 1:
        raise ValueError("threads must be >= 1")
    sem = asyncio.Semaphore(threads)
    limits = httpx.Limits(max_connections=threads, max_keepalive_connections=min(20, threads))
    extra = parse_headers(extra_headers, silent=True) if isinstance(extra_headers, (list, tuple)) else (extra_headers or {})
    extra = {str(k).lower(): str(v) for k, v in extra.items()}
    headers = merge_headers(HEADERS, extra)
    custom_keys = frozenset(extra)
    gate = RateGate(rate_limit) if rate_limit else None
    async with httpx.AsyncClient(verify=verify, follow_redirects=False, headers=HEADERS,
                                 timeout=timeout, limits=limits) as c:
        results = await asyncio.gather(*(probe(c, h, sem, gate=gate, timeout=timeout,
                                               max_redirects=max_redirects, max_bytes=max_bytes,
                                               headers=headers, custom_keys=custom_keys)
                                         for h in hosts))
    recs = sorted([r for r, _ in results if r])
    failures = [e for r, e in results if not r and e]
    return recs, failures


class RateGate:
    """Global sliding-window limiter: at most `n` acquisitions per rolling second."""
    def __init__(self, n):
        if int(n) < 1:
            raise ValueError("rate limit must be >= 1")
        self.n = int(n)
        self.lock = asyncio.Lock()
        self.times = deque()

    async def wait(self):
        while True:
            async with self.lock:
                now = time.monotonic()
                while self.times and now - self.times[0] >= 1.0:
                    self.times.popleft()
                if len(self.times) < self.n:
                    self.times.append(now)
                    return
                sleep_for = 1.0 - (now - self.times[0])
            await asyncio.sleep(max(sleep_for, 0.001))


# ---------------------------------------------------------------- httpx (ProjectDiscovery) + hunter analysis
_PD = []
_PD_CHECKED = False


def find_pd_httpx():
    """Locate ProjectDiscovery's httpx. NOT the python 'httpx' CLI, which has the same name."""
    global _PD_CHECKED
    if _PD:
        return _PD[0]
    if _PD_CHECKED:
        return None
    _PD_CHECKED = True
    for n in ("httpx", "httpx-toolkit"):  # Kali/Debian package name is httpx-toolkit
        for p in _tool_paths(n):
            try:
                r = subprocess.run([p, "-version"], capture_output=True, text=True, timeout=10)
                if "projectdiscovery" in (r.stdout + r.stderr).lower():
                    _PD.append(p)
                    return p
            except Exception:
                continue
    return None


HOT_TECH = {
    "jenkins": "CI server: anon access / script console",
    "grafana": "dashboards: default creds, old file-read CVEs",
    "kibana": "Elastic UI: often unauthenticated",
    "elasticsearch": "search DB: often open",
    "phpmyadmin": "DB admin panel",
    "adminer": "DB admin panel",
    "gitlab": "code host: public repos / open signup",
    "sonarqube": "default creds / anon read",
    "jira": "public dashboards / old CVEs",
    "confluence": "anon spaces / old RCE CVEs",
    "tomcat": "check /manager, default creds",
    "jboss": "check /jmx-console, old RCEs",
    "wildfly": "check admin console",
    "weblogic": "old RCE CVEs",
    "websphere": "old CVEs",
    "spring": "check /actuator endpoints",
    "airflow": "often unauthenticated",
    "rabbitmq": "management UI, default guest creds",
    "prometheus": "metrics often exposed",
    "consul": "API often open",
    "kubernetes": "check API / dashboard exposure",
    "portainer": "container admin UI",
    "rancher": "cluster admin UI",
    "harbor": "registry: anon pull",
    "nexus": "artifact repo: default creds",
    "artifactory": "artifact repo: anon access",
    "zabbix": "default creds",
    "nagios": "default creds",
    "splunk": "default creds / old CVEs",
    "solr": "admin UI / old RCEs",
    "couchdb": "often open",
    "wordpress": "plugins/themes: wpscan",
    "drupal": "old RCE CVEs",
    "joomla": "old CVEs",
    "magento": "old CVEs",
    "laravel": "check debug mode / .env",
    "django": "check DEBUG=True",
    "struts": "old RCE CVEs",
    "coldfusion": "old CVEs",
    "graphql": "introspection / authz bugs",
    "swagger": "API docs: map every endpoint",
    "webmin": "old RCE CVEs",
    "cpanel": "hosting panel",
    "plesk": "hosting panel",
}
# (regex on page title, label, level)
TITLE_HINTS = [
    (r"index of /", "directory listing", "hot"),
    (r"swagger|openapi|redoc|api (docs|documentation)", "API docs exposed", "hot"),
    (r"phpinfo\(\)|php version", "phpinfo page", "hot"),
    (r"traceback|exception|whoops|stack ?trace|werkzeug|debug", "error / debug page", "hot"),
    (r"\b(log ?in|sign ?in|sso|authenticate)\b", "login page", "warn"),
    (r"\b(admin|administrator|dashboard|control panel|console|manager)\b", "admin / panel", "warn"),
    (r"welcome to nginx|apache2? (ubuntu |debian )?default|it works|test page|default web site|iis windows",
     "default page (unconfigured vhost)", "info"),
]
DEV_WORDS = {"dev", "stage", "staging", "stg", "test", "testing", "uat", "qa", "preprod", "sandbox",
             "demo", "beta", "internal", "intranet", "corp", "old", "bak", "backup", "tmp", "canary", "lab"}
ADMIN_WORDS = {"admin", "administrator", "panel", "manage", "manager", "dashboard", "console", "portal",
               "sso", "vpn", "jenkins", "git", "gitlab", "jira", "grafana", "kibana", "monitor", "ops",
               "cms", "backoffice"}
# Takeover-prone CNAME suffixes (based on can-i-take-over-xyz); matched on label boundaries only.
TAKEOVER = {
    "github.io": "GitHub Pages", "herokuapp.com": "Heroku", "herokudns.com": "Heroku",
    "s3.amazonaws.com": "AWS S3", "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure", "cloudapp.azure.com": "Azure", "trafficmanager.net": "Azure Traffic Mgr",
    "blob.core.windows.net": "Azure Blob", "netlify.app": "Netlify",
    "pantheonsite.io": "Pantheon", "readme.io": "Readme", "ghost.io": "Ghost",
    "surge.sh": "Surge", "bitbucket.io": "Bitbucket", "myshopify.com": "Shopify",
    "unbouncepages.com": "Unbounce", "helpscoutdocs.com": "HelpScout", "statuspage.io": "Statuspage",
    "uservoice.com": "UserVoice", "webflow.io": "Webflow", "wordpress.com": "WordPress.com",
    "elasticbeanstalk.com": "Elastic Beanstalk",
}
# Services reported as not takeover-prone by can-i-take-over-xyz: informational only, never hot.
TAKEOVER_INFO_ONLY = {
    "cloudfront.net": "CloudFront", "fastly.net": "Fastly", "zendesk.com": "Zendesk",
}
S3_WEBSITE_RE = re.compile(r"(?:^|\.)s3-website(?:[.-][a-z0-9-]+)?\.amazonaws\.com$")


def takeover_service(cname):
    """Return (service, takeover_prone) for a CNAME target, or (None, False)."""
    c = (cname or "").rstrip(".").lower()
    if not c:
        return None, False
    if S3_WEBSITE_RE.search(c):
        return "AWS S3", True
    for suffix, svc in TAKEOVER.items():
        if domain_matches(c, suffix):
            return svc, True
    for suffix, svc in TAKEOVER_INFO_ONLY.items():
        if domain_matches(c, suffix):
            return svc, False
    return None, False
HOT_C, WARN_C, INFO_C = (255, 62, 86), (255, 150, 166), (158, 112, 126)
LBL_C, VAL_C = (226, 72, 94), (255, 226, 233)


def sanitize_tls(t):
    if not isinstance(t, dict):
        return {}
    out = {}
    for k, v in t.items():
        if isinstance(v, str):
            out[k] = sanitize_text(v)
        elif isinstance(v, (list, tuple)):
            out[k] = [sanitize_text(x) if isinstance(x, str) else x for x in v]
        else:
            out[k] = v
    return out


def blank_rec(**kw):
    r = {"url": "", "host": "", "status": 0, "title": "", "server": "", "tech": [], "cdn": "",
         "cdn_type": "", "ip": "", "cname": [], "length": None, "time": "", "favicon": "",
         "tls": {}, "final": "", "flags": []}
    r.update(kw)
    return r


def host_of(u):
    try:
        return (urlparse(u if "://" in u else "//" + u).hostname or "").lower()
    except Exception:
        return ""


def norm_rec(d):
    tech = [sanitize_text(t, 80) for t in (d.get("tech") or []) if isinstance(t, str)]
    tech = [t for t in tech if t]
    for cp in d.get("cpe") or []:  # httpx's own product guesses
        p = sanitize_text((cp or {}).get("product") or "", 80)
        if p and not any(p.lower() in t.lower() for t in tech):
            tech.append(p.title())
    gen = sanitize_text(d.get("generator") or "", 120)
    if gen and not any(gen.split()[0].lower() in t.lower() for t in tech):
        tech.append(gen.replace(" ", ":", 1))
    cdn = sanitize_text(d.get("cdn_name") if d.get("cdn") else "", 80)
    ip = sanitize_text(d.get("host_ip") or (d.get("a") or [""])[0] or "", 64)
    raw_url = d.get("url") or d.get("input", "")
    raw_input = d.get("input", "")
    raw_host = host_of(raw_input) or host_of(raw_url)
    cnames = [sanitize_text(c, 255) for c in (d.get("cname") or []) if isinstance(c, str) and c.strip()]
    return blank_rec(
        url=sanitize_text(raw_url, 2048), host=sanitize_text(raw_host, 253),
        status=d.get("status_code") or 0, title=sanitize_text(html.unescape(d.get("title") or ""), 90),
        server=sanitize_text(d.get("webserver") or "", 120),
        tech=sorted(set(tech), key=str.lower), cdn=cdn,
        cdn_type=sanitize_text((d.get("cdn_type") or "") if cdn else "", 60), ip=ip, cname=cnames,
        length=d.get("content_length"), time=sanitize_text(d.get("time") or "", 32),
        favicon=sanitize_text(str(d.get("favicon") or ""), 40),
        tls=sanitize_tls(d.get("tls")),
        final=sanitize_text(d.get("final_url") or "", 2048))


def parse_tls_time(value):
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def cert_days_left(not_after):
    dt = parse_tls_time(not_after)
    if dt is None:
        return None
    return (dt - datetime.now(timezone.utc)).days


def analyze(r):
    fl, seen = [], set()

    def add(kind, text):
        if text not in seen:
            seen.add(text)
            fl.append((kind, text))

    st = r["status"] or 0
    names = [t.split(":")[0] for t in r["tech"]]
    for k, why in HOT_TECH.items():
        hit = next((n for n in names if k in n.lower()), None)
        if hit:
            add("hot", f"{hit}: {why}")
    title = sanitize_text(r["title"]).lower()
    for rx, label, kind in TITLE_HINTS:
        if re.search(rx, title):
            add(kind, label)
    # Only inspect subdomain labels, so a base domain like testing.com does not flag every host as dev.
    host = (r["host"] or "").lower().rstrip(".")
    labels = host.split(".") if host else []
    sub_part = ".".join(labels[:-2]) if len(labels) > 2 else ""
    toks = set(re.split(r"[._-]", sub_part)) - {""}
    if toks & DEV_WORDS:
        add("warn", "dev/staging-like host (" + ",".join(sorted(toks & DEV_WORDS)) + ")")
    if toks & ADMIN_WORDS:
        add("warn", "admin/internal-like hostname")
    if st == 401:
        add("warn", "401 auth required: test default creds / auth bypass")
    elif st == 403:
        add("warn", "403 forbidden: try path tricks, header tricks, other methods")
    elif st >= 500:
        add("warn", f"{st} server error: misconfig / debug leak candidate")
    vers = [t for t in r["tech"] if ":" in t]
    if vers:
        add("info", "versions disclosed, check CVEs: " + ", ".join(v.replace(":", " ") for v in vers[:5]))
    for c in r["cname"]:
        svc, prone = takeover_service(c)
        if not svc:
            continue
        if not prone:
            add("info", f"CNAME -> {svc}: not takeover-prone (can-i-take-over-xyz), informational")
            continue
        unclaimed = re.search(
            r"no such (?:app|host|site|bucket)|not found|does(?:n't| not) exist|unclaimed|"
            r"no longer exists|domain is for sale|there isn't a github pages site here", title)
        dangling = st in (0, 404, 410) or bool(unclaimed and st < 500)
        if dangling:
            add("hot", f"CNAME -> {svc}: unclaimed-looking response, possible TAKEOVER "
                       "(candidate, verify manually)")
        else:
            add("info", f"CNAME -> {svc}: takeover candidate only if dangling (verify manually)")
    t = r["tls"] or {}
    left = cert_days_left(t.get("not_after"))
    if left is not None and left < 0:
        add("warn", f"TLS certificate EXPIRED ({-left} days ago)")
    elif t.get("expired"):
        add("warn", "TLS certificate EXPIRED")
    elif left is not None and left < 14:
        add("warn", f"TLS certificate expires in {left} days")
    if t.get("self_signed"):
        add("info", "self-signed certificate")
    if t.get("mismatched"):
        add("info", "cert name mismatch (vhost / shared backend)")
    if r["cdn"] and r["cdn_type"].lower() == "waf":
        add("info", f"behind WAF ({r['cdn']}): look for origin IP, test bypasses")
    if r["final"] and host_of(r["final"]) != r["host"]:
        add("info", "redirects to " + host_of(r["final"]))
    r["flags"] = fl
    return fl


def score(r):
    return sum(3 if k == "hot" else 1 for k, _ in r["flags"] if k in ("hot", "warn"))


def fmt_line(r, show_ips=False):
    s = f"{sanitize_text(r['url'], 2048)} [{r['status']}]"
    if show_ips and r.get("ip"):
        s += f" [{sanitize_text(r['ip'], 64)}]"
    if r["title"]:
        s += f" [{sanitize_text(r['title'], 90)}]"
    if r["tech"]:
        s += " [" + ",".join(sanitize_text(t, 80).replace(":", " ") for t in r["tech"]) + "]"
    if r["cdn"]:
        s += f" [{sanitize_text(r['cdn'], 80)}]"
    return s


def K(text, rgb, bold=False):
    return f"{BOLD if bold else ''}{fg(rgb)}{text}{RESET}" if USE_COLOR else str(text)


def human_size(n):
    try:
        v = float(n)
    except (TypeError, ValueError):
        return ""
    if v < 0 or v != v:
        return ""
    units = ("B", "KB", "MB", "GB", "TB")
    for i, u in enumerate(units):
        if v < 1024 or i == len(units) - 1:
            txt = f"{v:.0f}{u}" if u == "B" else f"{v:.1f}{u}"
            if i < len(units) - 1 and float(txt[:-len(u)]) >= 1024:
                v /= 1024  # rounding boundary e.g. 1048575 B -> 1024.0KB -> 1.0MB
                continue
            return txt
        v /= 1024
    return f"{v:.1f}TB"


def short_time(t):
    m = re.match(r"\s*([\d.]+)\s*(\D+)", str(t or ""))
    if not m:
        return ""
    try:
        val = float(m.group(1))
    except ValueError:
        return ""
    unit = m.group(2).strip()
    txt = f"{val:.2f}".rstrip("0").rstrip(".")
    return f"{txt or '0'}{unit}"


def tls_summary(t):
    if not isinstance(t, dict) or not t:
        return "", []
    cn = sanitize_text(t.get("subject_cn") or "", 120)
    issuer = t.get("issuer_org") or t.get("issuer_cn") or ""
    if isinstance(issuer, (list, tuple)):
        issuer = "".join(str(x) for x in issuer)
    iss = sanitize_text(issuer, 120)
    exp = ""
    dt = parse_tls_time(t.get("not_after"))
    if dt is not None:
        left = cert_days_left(t.get("not_after"))
        exp = f"exp {dt:%Y-%m-%d} ({left}d)" if left is not None else f"exp {dt:%Y-%m-%d}"
    raw_sans = t.get("subject_an") or []
    if isinstance(raw_sans, str):
        raw_sans = [raw_sans]
    sans = []
    for s in raw_sans:
        if not isinstance(s, str):
            continue
        s2 = sanitize_text(s, 255).lower()
        if s2 and s2 != cn.lower() and s2 not in sans:
            sans.append(s2)
    ver = sanitize_text(t.get("tls_version") or "", 40)
    bits = [f"CN={cn}" if cn else "", f"by {iss}" if iss else "", exp, ver]
    return " · ".join(b for b in bits if b), sans


def card(r):
    n = r["status"] or 0
    sc = _status_color(n)
    head = K(sanitize_text(r["url"], 2048), (255, 238, 243), True) + " " + K(f"[{n}]", sc, True)
    if r["title"]:
        head += " " + K(sanitize_text(r["title"], 70), (196, 150, 162))
    if r["final"] and r["final"] != r["url"]:
        head += "  " + K("-> " + sanitize_text(r["final"], 2048), INFO_C)
    rows = []
    if r["tech"]:
        parts = []
        for tch in r["tech"]:
            tch = sanitize_text(tch, 80)
            nm = tch.split(":")[0].lower()
            txt = tch.replace(":", " ")
            parts.append(K(txt, HOT_C, True) if any(k in nm for k in HOT_TECH) else K(txt, VAL_C))
        rows.append(("tech", K(" · ", INFO_C).join(parts)))
    srv = " · ".join(x for x in (sanitize_text(r["server"], 120), human_size(r["length"]),
                                 short_time(r["time"])) if x)
    if srv:
        rows.append(("srv", K(srv, VAL_C)))
    net = []
    if r["ip"]:
        net.append(K(sanitize_text(r["ip"], 64), VAL_C))
    for c in r["cname"][:2]:
        net.append(K("cname " + sanitize_text(c, 255).rstrip("."), VAL_C))
    if r["cdn"]:
        net.append(K(f"{sanitize_text(r['cdn'], 80)} ({sanitize_text(r['cdn_type'], 60) or 'cdn'})",
                     HOT_C if r["cdn_type"].lower() == "waf" else WARN_C))
    if net:
        rows.append(("net", K("  ", INFO_C).join(net)))
    ts, sans = tls_summary(r["tls"])
    if ts:
        rows.append(("tls", K(ts, VAL_C)))
    if sans:
        rows.append(("san", K(", ".join(sans[:6]) + (f"  +{len(sans) - 6} more" if len(sans) > 6 else ""), INFO_C)))
    if r["favicon"]:
        rows.append(("fav", K(sanitize_text(r["favicon"], 40), VAL_C)
                     + K(f"   shodan: http.favicon.hash:{sanitize_text(r['favicon'], 40)}", INFO_C)))
    for kind, text in r["flags"]:
        lab, col = {"hot": ("HOT", HOT_C), "warn": ("CHK", WARN_C)}.get(kind, ("info", INFO_C))
        rows.append((None, K(lab.ljust(4), col, kind != "info") + " "
                     + K(sanitize_text(str(text), 240), col if kind != "info" else INFO_C)))
    out = [head]
    for i, (lab, val) in enumerate(rows):
        glyph = K("└─" if i == len(rows) - 1 else "├─", INFO_C)
        out.append(f"  {glyph} " + (K(lab.ljust(4), LBL_C) + " " if lab else "") + val)
    return "\n".join(out)


def probe_json_obj(r):
    ts, sans = tls_summary(r["tls"])
    return {"url": sanitize_text(r["url"], 2048), "status": r["status"],
            "title": sanitize_text(r["title"], 90),
            "tech": [sanitize_text(t, 80) for t in r["tech"]],
            "server": sanitize_text(r["server"], 120), "cdn": sanitize_text(r["cdn"], 80),
            "ip": sanitize_text(r["ip"], 64),
            "cname": [sanitize_text(c, 255) for c in r["cname"]],
            "tls": ts, "san": sans, "favicon": sanitize_text(r["favicon"], 40),
            "flags": [{"level": k, "text": sanitize_text(str(t), 240)} for k, t in r["flags"]]}


def host_json_obj(host, ips=None, ambiguous=False):
    obj = {"host": sanitize_text(host, 253)}
    if ips is not None:
        obj["ips"] = sorted(sanitize_text(i, 64) for i in ips)
    if ambiguous:
        obj["wildcard"] = True
    return obj


def print_probe(recs, args):
    recs = sorted(recs, key=lambda r: (-score(r), r["url"]))
    if getattr(args, "json", False):
        for r in recs:
            print(json.dumps(probe_json_obj(r)))
        return
    if recs:
        print("\n\n".join(card(r) for r in recs))


def hunt_summary(recs, known, domains):
    from collections import Counter
    section("HUNT SUMMARY")
    eprint_k = lambda tag, key, val: kv(tag, key, val, width=12)
    techs = Counter(t.split(":")[0] for r in recs for t in r["tech"])
    if techs:
        eprint_k("*", "tech", " · ".join(f"{k} x{v}" for k, v in techs.most_common(12)))
    cdns = Counter(r["cdn"] for r in recs if r["cdn"])
    if cdns:
        eprint_k("*", "cdn / waf", " · ".join(f"{k} x{v}" for k, v in cdns.most_common(6)))
    codes = Counter(r["status"] for r in recs)
    eprint_k("*", "status", " · ".join(f"{k} x{v}" for k, v in sorted(codes.items())))

    def group(tag, title, items, fmt):
        if not items:
            return
        eprint_k(tag, title, f"{len(items)}")
        for it in items[:10]:
            eprint(f"      {dim(fmt(it))}")
        if len(items) > 10:
            eprint(f"      {dim('... +' + str(len(items) - 10) + ' more')}")

    hot = sorted((r for r in recs if any(k == "hot" for k, _ in r["flags"])), key=lambda r: -score(r))
    group("!", "high value", hot, lambda r: f"{r['url']}  " + "; ".join(t for k, t in r["flags"] if k == "hot")[:110])
    take = [r for r in recs if any("TAKEOVER" in t for _, t in r["flags"])]
    group("!", "takeover?", take, lambda r: f"{r['url']}  cname {','.join(r['cname'])[:60]}")
    group("!", "403 / 401", [r for r in recs if r["status"] in (401, 403)], lambda r: f"{r['url']} [{r['status']}]")
    group("!", "5xx errors", [r for r in recs if (r["status"] or 0) >= 500], lambda r: f"{r['url']} [{r['status']}]")
    group("*", "dev / stage", [r for r in recs if any("dev/staging" in t for _, t in r["flags"])], lambda r: r["url"])
    favs = Counter(r["favicon"] for r in recs if r["favicon"] and r["favicon"] != "0")
    clusters = [(h, c) for h, c in favs.items() if c >= 2]
    group("*", "favicon x2+", sorted(clusters, key=lambda x: -x[1]),
          lambda hc: f"hash {hc[0]}  on {hc[1]} hosts   shodan: http.favicon.hash:{hc[0]}")
    new = set()
    for r in recs:
        for s in (r["tls"] or {}).get("subject_an") or []:
            if not isinstance(s, str):
                continue
            s = sanitize_text(s, 255).lower().lstrip(".")
            while s.startswith("*."):
                s = s[2:]
            s = s.lstrip(".")
            if s and any(domain_matches(s, d) for d in domains) and s not in known:
                new.add(s)
    group("+", "new via SAN", sorted(new), lambda s: s + "   (in certificates, not found by sources)")
    eprint()


async def _drain_stream(stream, limit=16384):
    buf = bytearray()
    try:
        while True:
            chunk = await stream.read(4096)
            if not chunk:
                break
            if len(buf) < limit:
                buf.extend(chunk[:limit - len(buf)])
    except asyncio.CancelledError:
        raise
    except Exception:
        pass
    return bytes(buf)


async def run_pd_httpx(path, hosts, args):
    silent = getattr(args, "silent", False)
    cmd = [path, "-json", "-silent", "-nc", "-sc", "-title", "-server", "-td", "-ip", "-cname", "-cdn",
           "-cl", "-location", "-favicon", "-tls-grab", "-rt", "-t", str(args.threads),
           "-timeout", str(max(int(args.timeout), 5)), "-retries", "1"]
    custom = parse_headers(getattr(args, "header", []), silent=silent)
    for k, v in custom.items():
        cmd += ["-H", f"{k}: {v}"]
    if args.rate_limit:
        cmd += ["-rl", str(args.rate_limit)]
    if custom and not getattr(args, "allow_redirect_headers", False):
        # PD httpx -fr forwards custom -H headers to redirected origins; avoid leaking RoE headers.
        pass
    else:
        cmd += ["-fr"]
    if getattr(args, "insecure", False):
        cmd += ["-insecure"]
    proc = writer = err_task = None
    recs, t0, tick = [], time.time(), 0
    limit = float(getattr(args, "probe_timeout", 300))
    live = USE_COLOR and sys.stderr.isatty() and not silent
    frames = SPIN_FRAMES
    SPIN["on"] = live
    deadline_hit = False
    try:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
        except OSError as exc:
            raise EngineError(f"could not start httpx: {exc}")
        data = ("\n".join(hosts) + "\n").encode()

        async def _write_stdin():
            try:
                proc.stdin.write(data)
                await asyncio.wait_for(proc.stdin.drain(), 30)
                proc.stdin.close()
                try:
                    await asyncio.wait_for(proc.stdin.wait_closed(), 10)
                except Exception:
                    pass
            except (BrokenPipeError, ConnectionResetError):
                return None
            except asyncio.TimeoutError:
                return "stdin write timeout"
            except Exception:
                return None
            return None

        writer = asyncio.create_task(_write_stdin())
        err_task = asyncio.create_task(_drain_stream(proc.stderr))
        write_err_early = None
        while True:
            try:
                line = await asyncio.wait_for(proc.stdout.readline(), 0.15)
            except asyncio.TimeoutError:
                line = None
            except ValueError:
                line = b""
            if line == b"":
                break
            if line:
                txt = line.decode(errors="ignore").strip()
                if txt.startswith("{"):
                    try:
                        d = json.loads(txt)
                        if isinstance(d, dict) and not d.get("failed"):
                            recs.append(norm_rec(d))
                    except ValueError:
                        pass
            if writer.done() and not writer.cancelled():
                try:
                    we = writer.result()
                except Exception:
                    we = None
                if we and proc.returncode is None:
                    write_err_early = we  # e.g. stdin blocked: child cannot make progress, kill it now
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
            if write_err_early and not recs and proc.returncode is not None:
                break
            if time.time() - t0 > limit:
                deadline_hit = True
                break
            tick += 1
            if live:
                sys.stderr.write("\r\033[K" + fg(grad(tick / 14)) + "◆ " + frames[tick % len(frames)] + RESET
                                 + f" {BOLD}{len(recs)}{RESET} {DIM}alive / {len(hosts)} hosts  "
                                 + f"{time.time() - t0:4.0f}s{RESET}")
                sys.stderr.flush()
        if deadline_hit and proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        write_err = None
        if writer is not None:
            try:
                write_err = await asyncio.wait_for(writer, 15)
            except asyncio.TimeoutError:
                write_err = "stdin write timeout"
            except asyncio.CancelledError:
                raise
            except Exception:
                write_err = None
        rc = proc.returncode
        if rc is None:
            try:
                rc = await asyncio.wait_for(proc.wait(), 10)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
                rc = proc.returncode
        err_bytes = b""
        if err_task is not None:
            try:
                err_bytes = await asyncio.wait_for(err_task, 5)
            except Exception:
                pass
        stderr_text = sanitize_text(err_bytes.decode(errors="ignore"), 300)
        if deadline_hit:
            kv("!", "httpx", f"cut off after {limit:.0f}s (raise --probe-timeout)", silent)
            return recs
        if rc not in (0, None):
            msg = f"exit code {rc}" + (f": {stderr_text}" if stderr_text else "")
            if recs:
                kv("!", "httpx", f"engine ended with {msg}; returning partial results", silent)
                return recs
            raise EngineError(msg)
        if write_err and not recs:
            raise EngineError(write_err + (f": {stderr_text}" if stderr_text else ""))
        if write_err:
            kv("!", "httpx", f"{write_err}; returning partial results", silent)
        return recs
    finally:
        spin_clear()
        SPIN["on"] = False
        tasks = [t for t in (writer, err_task) if t is not None and not t.done()]
        for t in tasks:
            t.cancel()
        if proc is not None:
            try:
                if proc.stdin is not None and not proc.stdin.is_closing():
                    proc.stdin.close()
            except Exception:
                pass
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            try:
                await proc.wait()
            except asyncio.CancelledError:
                try:
                    proc.kill()
                except Exception:
                    pass
                raise
            except Exception:
                pass
        if tasks:
            try:
                await asyncio.gather(*tasks, return_exceptions=True)
            except asyncio.CancelledError:
                pass


async def probe_hosts(hosts, args, silent):
    path = await asyncio.to_thread(find_pd_httpx)
    recs = None
    if path:
        kv("*", "engine", "ProjectDiscovery httpx (tech, cdn/waf, tls, favicon)", silent)
        custom = parse_headers(getattr(args, "header", []), silent=True)
        if custom and not getattr(args, "allow_redirect_headers", False):
            kv("!", "redirects", "custom -H present: PD httpx redirects disabled to avoid header leak "
                                 "(opt in with --allow-redirect-headers)", silent)
        try:
            recs = await run_pd_httpx(path, hosts, args)
        except (EngineError, OSError) as exc:
            kv("!", "httpx", f"engine failed: {sanitize_text(str(exc), 300)}", silent, width=12)
            kv("!", "engine", "falling back to built-in light probe", silent, width=12)
            recs = None
    if recs is None:
        if not path:
            kv("!", "engine", "built-in light probe: status + title only, NO tech detection", silent)
            kv("!", "install", "go install -v " + HTTPX_PKG + "   (or: domain-expansion --install-tools)", silent)
        extra_headers = parse_headers(getattr(args, "header", []), silent=silent)
        raw, failures = await run_probe(hosts, args.threads, args.timeout, extra_headers=extra_headers,
                                        rate_limit=args.rate_limit,
                                        verify=not getattr(args, "insecure", False))
        recs = [blank_rec(url=u, host=h, status=c, title=t) for h, u, c, t in raw]
        if failures:
            kv("!", "probe", f"{len(failures)} host(s) unreachable / timeout", silent)
            if getattr(args, "verbose", False) and not silent:
                for line in failures[:25]:
                    kv("!", "probe", line, silent, width=8)
                if len(failures) > 25:
                    eprint(f"      {dim('... +' + str(len(failures) - 25) + ' more')}")
    for r in recs:
        analyze(r)
    return recs


# ---------------------------------------------------------------- main
async def run_phase(jobs, silent, max_time):
    """Run {name: coroutine} concurrently. Prints each result the moment it lands, shows a
    live spinner (done/total, elapsed, who is still running) and cancels stragglers at max_time."""
    t0 = time.time()
    tasks = {}
    for name, coro in jobs.items():
        async def wrap(n=name, co=coro):
            st = time.time()
            try:
                return n, await co, time.time() - st, None
            except Exception as e:
                return n, set(), time.time() - st, str(e)
        tasks[asyncio.ensure_future(wrap())] = name
    pending, found, tick = set(tasks), set(), 0
    live = USE_COLOR and sys.stderr.isatty() and not silent
    frames = SPIN_FRAMES
    SPIN["on"] = live

    def draw():
        left = sorted(tasks[t] for t in pending)
        who = ", ".join(left[:4]) + (f" +{len(left) - 4}" if len(left) > 4 else "")
        line = (fg(grad(tick / 14)) + "◆ " + frames[tick % len(frames)] + RESET
                + f" {BOLD}{len(tasks) - len(pending)}/{len(tasks)}{RESET}"
                + f" {DIM}{time.time() - t0:4.0f}s  running: {who}{RESET}")
        sys.stderr.write("\r\033[K" + line)
        sys.stderr.flush()

    try:
        while pending:
            done, pending = await asyncio.wait(pending, timeout=0.1,
                                               return_when=asyncio.FIRST_COMPLETED)
            for t in done:
                name, res, took, err = t.result()
                if err:
                    kv("!", name, f"error: {err}", silent, width=14)
                else:
                    src_line(name, len(res), silent, took=took)
                found |= res
            if pending and time.time() - t0 > max_time:
                for t in pending:
                    t.cancel()
                    kv("!", tasks[t], f"cut off after {max_time:.0f}s  (raise --max-time)", silent, width=14)
                await asyncio.gather(*pending, return_exceptions=True)
                break
            tick += 1
            if live and pending:
                draw()
    finally:
        spin_clear()
        SPIN["on"] = False
    return found


async def enum_domain(domain, args):
    silent = args.silent
    names = active_sources(args)
    all_subs = set()
    async with httpx.AsyncClient(headers=HEADERS, follow_redirects=True, timeout=40) as c:
        section("SOURCES", silent)
        for name, reason in skipped_sources(args):
            kv("-", name, f"skipped ({reason})", silent, width=14)
        if names:
            all_subs |= await run_phase({n: SOURCES[n](c, domain) for n in names}, silent, args.max_time)
        else:
            kv("!", "sources", "no usable passive sources", silent)
        if args.dork:
            section("DORKING", silent)
            engines = [e for e in ("bing", "google") if not (e == "google" and args.no_google)]
            jobs = {f"dork:{e}": dork_engine(c, domain, e, args.dork_pages, args.dork_delay, silent)
                    for e in engines}
            all_subs |= await run_phase(jobs, silent, args.max_time)

    all_subs = {s for s in all_subs if domain_matches(s, domain)}
    return sorted(all_subs)


DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                       r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(raw):
    """Normalise URL/port/trailing-dot/wildcard/IDN input to an ASCII lowercase domain, or None."""
    if not isinstance(raw, str):
        return None
    t = raw.strip().lower().lstrip("\ufeff")
    if not t:
        return None
    t = re.sub(r"^(?:(?:00x0|domain[- ]?expansion)(?:\s+|$))?(?:-d|--domain)\s+", "", t).strip().strip("'\"")
    if not t:
        return None
    if "://" in t:
        try:
            t = urlsplit(t).hostname or ""
        except ValueError:
            return None
    else:
        t = re.split(r"[/?#]", t, maxsplit=1)[0]
        if "@" in t:
            t = t.rsplit("@", 1)[1]
        if t.startswith("["):
            return None
        if ":" in t:
            host, sep, port = t.rpartition(":")
            if not sep or not port.isdigit():
                return None
            t = host
    t = t.strip().strip(".").lower()
    while t.startswith("*."):
        t = t[2:]
    t = t.lstrip(".")
    if not t or any(ch.isspace() for ch in t):
        return None
    try:
        t = t.encode("idna").decode("ascii").lower()
    except (UnicodeError, UnicodeEncodeError):
        return None
    if len(t) > 253 or "." not in t:
        return None
    labels = t.split(".")
    if any(not DOMAIN_LABEL_RE.match(lab) for lab in labels):
        return None
    if len(labels[-1]) < 2 or not re.search(r"[a-z]", labels[-1]):
        return None
    return t


def clean_domain(t):
    return normalize_domain(t) or ""


def _split_source_names(raw, flag, valid):
    names = [x.strip().lower() for x in str(raw).split(",") if x.strip()]
    if not names:
        raise ValueError(f"{flag} needs at least one source name")
    unknown = sorted(set(names) - valid)
    if unknown:
        raise ValueError(f"unknown source(s) for {flag}: {', '.join(unknown)}  "
                         f"(valid: {', '.join(sorted(valid))})")
    return set(names)


def prepare_args(args):
    if isinstance(args.sources, str):
        args.sources = _split_source_names(args.sources, "--sources", set(SOURCES))
    if isinstance(args.exclude, str):
        args.exclude = _split_source_names(args.exclude, "--exclude", set(SOURCES))


def load_domains(args):
    domains = []
    if args.domain is not None:
        d = normalize_domain(args.domain)
        if not d:
            raise ValueError(f"invalid domain: {args.domain!r}")
        domains.append(d)
    if args.list:
        try:
            if args.list == "-":
                lines, src = sys.stdin.read().splitlines(), "stdin"
            else:
                with open(args.list, encoding="utf-8-sig") as f:
                    lines, src = f.read().splitlines(), args.list
        except OSError as exc:
            raise ValueError(f"cannot read list {args.list!r}: {exc.strerror or exc}")
        except UnicodeError as exc:
            raise ValueError(f"cannot decode list {args.list!r} as UTF-8: {exc}")
        parsed = []
        for lineno, raw in enumerate(lines, 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            d = normalize_domain(s)
            if not d:
                raise ValueError(f"invalid domain in {src} line {lineno}: {raw.strip()!r}")
            parsed.append(d)
        if not parsed and not domains:
            raise ValueError(f"no valid domains found in {args.list!r}")
        domains.extend(parsed)
    out, seen = [], set()
    for d in domains:
        if d not in seen:
            seen.add(d)
            out.append(d)
    if not out:
        raise ValueError("need -d or -l")
    return out


def prepare_output(args):
    if not args.output:
        return None
    path = os.path.abspath(os.path.expanduser(args.output))
    if os.path.isdir(path):
        raise ValueError(f"output path is a directory: {args.output!r}")
    parent = os.path.dirname(path) or "."
    if not os.path.isdir(parent):
        raise ValueError(f"output directory does not exist: {parent}")
    if os.path.exists(path) and not getattr(args, "force", False):
        raise ValueError(f"output file already exists: {args.output!r} (use --force to overwrite)")
    return path


class ResultSink:
    """Incremental result writer for -o; stdout uses the same serializer lines."""
    def __init__(self, path=None):
        self.path, self.fh, self.lines = path, None, []
        if path:
            try:
                self.fh = open(path, "w", encoding="utf-8", newline="\n")
            except OSError as exc:
                raise ValueError(f"cannot open output file {path!r}: {exc.strerror or exc}") from exc

    def add(self, line):
        self.lines.append(line)
        if self.fh is not None:
            self.fh.write(line + "\n")
            self.fh.flush()

    def close(self):
        if self.fh is not None:
            try:
                self.fh.close()
            except OSError:
                pass
            self.fh = None


def serialize_host_line(host, ips, ambiguous, args, resolved):
    if args.json:
        return json.dumps(host_json_obj(host, sorted(ips) if (resolved and ips is not None) else None, ambiguous))
    return f"{host} [{','.join(sorted(ips))}]" if (args.show_ips and ips) else host


def print_lines(lines, args=None):
    lines = [line for line in lines if line != ""]
    if not lines:
        return
    colored = (sys.stdout.isatty() and not os.environ.get("NO_COLOR") and args is not None
               and not getattr(args, "no_color", False) and not getattr(args, "silent", False)
               and not getattr(args, "json", False) and not getattr(args, "urls_only", False))
    text = "\n".join(style_result(line) for line in lines) if colored else "\n".join(lines)
    sys.stdout.write(text + "\n")


async def run_scan(args, domains, prompt_httpx, output_path=None):
    """Enumerate -> optional interactive probe offer -> resolve/probe -> one serialized result stream."""
    t0 = time.time()
    silent = args.silent
    stats = {"found": 0, "resolved": 0, "alive": 0}
    if output_path is None:
        output_path = prepare_output(args)
    sink = ResultSink(output_path)
    try:
        found = {}
        for d in domains:
            section("TARGET", silent)
            kv("*", "domain", d, silent)
            n_src = len(active_sources(args))
            kv("*", "sources", f"{n_src} passive" + (" + bing/google dorks" if args.dork else ""), silent)
            mode = ["resolve" if (args.resolve or args.probe or args.show_ips) and not args.no_resolve else None,
                    "httpx probe" if args.probe else None]
            kv("*", "mode", " + ".join(m for m in mode if m) or "enumeration only", silent)
            found[d] = await enum_domain(d, args)
        all_hosts = sorted({h for v in found.values() for h in v})
        stats["found"] = len(all_hosts)

        want_resolve = (args.resolve or args.probe or args.show_ips) and not args.no_resolve
        want_probe = args.probe
        declined = False

        # Ask only when neither --resolve nor --probe was requested (CLI interactive/menu scan).
        if prompt_httpx and not args.probe and not args.resolve and not args.show_ips and not args.no_resolve and all_hosts:
            declined_lines = [serialize_host_line(h, None, False, args, False) for h in all_hosts]
            if not args.json:
                print_lines(declined_lines, args)
                eprint()
            ans = ask(f"run httpx on these {len(all_hosts)} subdomains? [y/N]")  # Ctrl+C propagates: clean exit
            if ans in ("y", "yes"):
                want_probe = True
                want_resolve = not args.no_resolve
            else:
                declined = True
                for line in declined_lines:
                    sink.add(line)
                if args.json and declined_lines:
                    sys.stdout.write("\n".join(declined_lines) + "\n")

        if not declined:
            all_recs, out_lines = [], []
            for d in domains:
                subs = sorted(found[d])
                ips_map, ambiguous = {}, set()
                if want_resolve and subs:
                    ips_map, ambiguous = await resolve_filter(
                        subs, d, args.threads, args.timeout, silent,
                        strict_wildcard=getattr(args, "strict_wildcard", False))
                    subs = sorted(ips_map)
                    stats["resolved"] += len(subs)
                if want_probe and subs:
                    section("PROBE", silent)
                    alive = await probe_hosts(subs, args, silent)
                    stats["alive"] += len(alive)
                    kv("+" if alive else "-", "alive", f"{len(alive)} / {len(subs)}", silent)
                    for r in alive:
                        if r["host"] in ambiguous and not any("wildcard" in t.lower() for _, t in r["flags"]):
                            r["flags"].append(("info", "DNS IP overlaps wildcard DNS; verify manually"))
                    all_recs += alive
                    for r in sorted(alive, key=lambda r: (-score(r), r["url"])):
                        line = (r["url"] if args.urls_only else
                                json.dumps(probe_json_obj(r)) if args.json else
                                fmt_line(r, show_ips=args.show_ips))
                        out_lines.append(line)
                        sink.add(line)
                else:
                    for h in subs:
                        line = serialize_host_line(h, ips_map.get(h) if want_resolve else None,
                                                   h in ambiguous, args, want_resolve)
                        out_lines.append(line)
                        sink.add(line)

            if want_probe and all_recs and not args.json and not args.urls_only and not silent and sys.stdout.isatty():
                print_probe(all_recs, args)  # rich cards on terminal; -o keeps the clean line format
            elif args.json or args.urls_only:
                if out_lines:
                    sys.stdout.write("\n".join(out_lines) + "\n")
            else:
                print_lines(out_lines, args)
            if want_probe and all_recs and not silent and not args.urls_only:
                hunt_summary(all_recs, set(all_hosts), domains)

        section("SUMMARY", silent)
        kv("+", "found", stats["found"], silent)
        if want_resolve:
            kv("+", "resolved", stats["resolved"], silent)
        if want_probe:
            kv("+", "alive", stats["alive"], silent)
        if args.output:
            kv("+", "saved", args.output, silent)
        kv("+", "time", f"{time.time() - t0:.1f}s", silent)
        if not silent:
            eprint()
        return "done"
    finally:
        sink.close()


async def menu_scan(args, domain=None):
    out = sys.stdout
    if not domain:
        out.write("\n" + _prompt_line("domain"))
        out.flush()
        line = sys.stdin.readline()
        if not line:
            return
        domain = line
    domain = normalize_domain(domain)
    if not domain:
        kv("!", "domain", "that doesn't look like a valid domain")
        return
    if not active_sources(args) and not args.dork:
        kv("!", "sources", "no usable sources (selected tools not installed / API key missing)")
        return
    a = copy.copy(args)
    a.domain, a.list = domain, None
    try:
        out_path = prepare_output(a)
    except ValueError as exc:
        kv("!", "output", str(exc))
        return
    if not getattr(args, "_tools_checked", False):
        tools_gate(a)
        args._tools_checked = True
    await run_scan(a, [domain], prompt_httpx=True, output_path=out_path)


def _menu_scan_target(choice):
    """Extract a pasted domain from menu input; accepts 'domain-expansion -d x', '00x0 -d x', ..."""
    parts = choice.split()
    launch_tokens = ("00x0", "00x0.py", "domain-expansion", "domain-expansion.py",
                     "domain_expansion.py", "python", "python3")
    while parts and parts[0] in launch_tokens:
        parts = parts[1:]
    if parts[:2] == ["domain", "expansion"]:
        parts = parts[2:]
    if parts and parts[0] in ("-d", "--domain"):
        parts = parts[1:]
    return clean_domain(parts[0]) if parts else ""


async def menu_loop(args, menu_drawn=False):
    out = sys.stdout
    first = True
    while True:
        if not (first and menu_drawn):
            render_menu(out, True)
        first = False
        out.write("\n" + _prompt_line("select"))
        out.flush()
        line = sys.stdin.readline()
        if not line:
            break
        choice = line.strip().lower()
        if choice in ("", "q", "quit", "exit"):
            out.write("\n")
            break
        if choice in ("0", "scan", "s"):
            await menu_scan(args)
            continue
        if choice in ("i", "intro", "banner"):
            show_banner(out, full=True)
            out.flush()
            continue
        key = next((m[1] for m in MENU if choice in (m[0], m[1])), None)
        if key:
            render_section(out, key)
            continue
        dom = _menu_scan_target(choice)
        if dom:
            await menu_scan(args, dom)
        else:
            render_section(out, choice)


def _int_range(lo, hi=None):
    def conv(value):
        try:
            n = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"must be an integer (got {value!r})")
        if n < lo or (hi is not None and n > hi):
            rng = f"between {lo} and {hi}" if hi is not None else f">= {lo}"
            raise argparse.ArgumentTypeError(f"must be {rng} (got {value!r})")
        return n
    return conv


def _float_range(lo, hi=None, exclusive_lo=False):
    def conv(value):
        try:
            v = float(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"must be a number (got {value!r})")
        if v != v or v in (float("inf"), float("-inf")):
            raise argparse.ArgumentTypeError(f"must be a finite number (got {value!r})")
        if (v <= lo if exclusive_lo else v < lo) or (hi is not None and v > hi):
            op = ">" if exclusive_lo else ">="
            rng = f"{op} {lo}" + (f" and <= {hi}" if hi is not None else "")
            raise argparse.ArgumentTypeError(f"must be {rng} (got {value!r})")
        return v
    return conv


async def main():
    global USE_COLOR
    p = argparse.ArgumentParser(prog=PROG, add_help=False)
    p.add_argument("-h", "--help", nargs="?", const="", default=None)

    def _err(msg):
        kv("!", "error", f"{msg}  (run {PROG} -h)")
        sys.exit(2)
    p.error = _err
    p.add_argument("-d", "--domain")
    p.add_argument("-l", "--list", help="file with domains, or - for stdin")
    p.add_argument("-o", "--output", help="output file (same clean format as machine stdout)")
    p.add_argument("--force", action="store_true", help="overwrite an existing -o output file")
    p.add_argument("--probe", action="store_true", help="check live hosts with httpx (implies --resolve)")
    p.add_argument("--resolve", action="store_true", help="DNS resolve + wildcard filtering")
    p.add_argument("--no-resolve", action="store_true", help="skip DNS filtering even with --probe")
    p.add_argument("--show-ips", action="store_true", help="print IPs next to hosts (implies --resolve)")
    p.add_argument("--strict-wildcard", action="store_true",
                   help="drop hosts whose IPs are covered by detected wildcard DNS")
    p.add_argument("--urls-only", action="store_true", help="probe output = just URLs (requires --probe)")
    p.add_argument("--json", action="store_true", help="JSON Lines output (works with or without --probe)")
    p.add_argument("--insecure", action="store_true", help="disable TLS verification for probing")
    p.add_argument("--verbose", action="store_true", help="show per-host probe failure reasons")
    p.add_argument("-t", "--threads", type=_int_range(1, 1000), default=50)
    p.add_argument("-H", "--header", action="append", default=[],
                   help="custom header, e.g. -H 'X-Intigriti-Username: foo' (repeatable)")
    p.add_argument("-rl", "--rate-limit", type=_int_range(0, 100000), default=0,
                   help="max probe requests/sec (0 = unlimited; set this for RoE rate limits)")
    p.add_argument("--timeout", type=_float_range(0, 3600, exclusive_lo=True), default=8)
    p.add_argument("--max-time", type=_float_range(0, 86400, exclusive_lo=True), default=90,
                   help="per-phase cut-off for slow sources/dorking (default 90)")
    p.add_argument("--probe-timeout", type=_float_range(0, 86400, exclusive_lo=True), default=300,
                   help="max seconds for the PD httpx probe stage (default 300)")
    p.add_argument("-s", "--sources", help="comma list: " + ",".join(SOURCES))
    p.add_argument("-x", "--exclude", help="comma list of sources to skip")
    p.add_argument("--dork", action="store_true", help="Bing + Google dorking (best effort)")
    p.add_argument("--no-google", action="store_true", help="dork with Bing only")
    p.add_argument("--dork-pages", type=_int_range(1, 100), default=3)
    p.add_argument("--dork-delay", type=_float_range(0, 600), default=3)
    p.add_argument("--silent", action="store_true", help="results only, no logs")
    p.add_argument("--no-banner", action="store_true", help="skip the animated banner")
    p.add_argument("--intro", action="store_true",
                   help="play the Domain Expansion intro animation, then exit")
    p.add_argument("--no-color", action="store_true", help="disable colors/animation")
    p.add_argument("--no-prompt", action="store_true", help="never ask interactive questions")
    p.add_argument("--check", action="store_true", help="show installed tools/keys and exit")
    p.add_argument("--install-tools", action="store_true", help="install missing tools and exit")
    p.add_argument("--no-tool-check", action="store_true", help="don't ask about missing tools")
    p.add_argument("--allow-redirect-headers", action="store_true",
                   help="PD httpx: keep -fr when custom -H headers are set (may leak them cross-origin)")
    args = p.parse_args()

    if args.help:  # "-h <section>"
        if not show_help(args.help):
            sys.exit(2)
        return
    if args.help == "":  # "-h" / "--help" with no section: always static help, even on a TTY
        show_help(None)
        return
    if args.no_color:
        USE_COLOR = False

    # standalone actions must work without a target/scan
    if args.intro:
        show_banner(full=True)
        return
    if args.install_tools:
        miss = missing_tools()
        if not miss:
            kv("+", "tools", "all tools already installed", args.silent, width=12)
        else:
            install_tools(miss, args.silent, args.no_prompt)
        return
    if args.check:
        tools_status()
        return

    try:
        prepare_args(args)
    except ValueError as exc:
        _err(str(exc))

    if args.json and args.urls_only:
        _err("--json and --urls-only cannot be used together")
    if args.urls_only and not args.probe:
        _err("--urls-only requires --probe")
    if args.resolve and args.no_resolve:
        _err("--resolve and --no-resolve cannot be used together")
    if args.show_ips and args.no_resolve:
        _err("--show-ips cannot be used with --no-resolve")

    tty = sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()
    interactive = tty and not args.silent and not args.no_prompt

    # ---- no target: interactive menu (or static menu when piped)
    if not (args.domain or args.list):
        if not interactive:
            show_help(None)
            return
        cols, _ = shutil.get_terminal_size((100, 30))
        if not args.no_banner and cols >= CONSOLE_MIN_COLS:
            show_console(sys.stdout, True)  # hand seal + brand + menu side by side
            await menu_loop(args, menu_drawn=True)
            return
        if not args.no_banner:
            show_banner(full=False)
        await menu_loop(args)
        return

    try:
        domains = load_domains(args)
    except ValueError as exc:
        _err(str(exc))

    active = active_sources(args)
    if not active and not args.dork:
        reasons = skipped_sources(args)
        detail = ", ".join(f"{n}: {r}" for n, r in reasons) if reasons else "none selected"
        _err(f"no usable sources ({detail}); install tools, set API keys, or add --dork")

    try:
        out_path = prepare_output(args)
    except ValueError as exc:
        _err(str(exc))

    if not args.silent and not args.no_banner:
        show_banner()
    tools_gate(args)
    args._tools_checked = True

    await run_scan(args, domains, prompt_httpx=interactive, output_path=out_path)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
    except (OSError, ValueError, httpx.HTTPError) as exc:
        print(f"[!] error {sanitize_text(str(exc), 240)}", file=sys.stderr)
        sys.exit(1)
