#!/usr/bin/env python3
"""Draw a GDS entry diagram as SVG from a JSON spec.

Usage: python3 gds_diagram.py GDS01-diagram.json GDS01-diagram.svg

Every diagram has the same fixed layout: four numbered stage panels, a row with
"who can trigger it", "risk points and controls" and "operational exhaust", and an
"at a glance" strip. The spec only chooses which standard elements appear and
supplies the entry's own text. Standard library only.
"""
import json
import sys
import textwrap
from xml.sax.saxutils import escape

# ---------- Design tokens: change here, never in a single diagram ----------
W, H = 1600, 1030
BG = "#0B1220"
PANEL_BG = "#0F1A30"
PANEL_LINE = "#38BDF8"
CARD_BG = "#16233F"
CARD_LINE = "#2B3B5F"
TEXT = "#F1F5F9"
MUTED = "#94A3B8"
RISK = "#EF4444"
CONTROL_BG, CONTROL_LINE, CONTROL_TEXT = "#2E2459", "#A78BFA", "#DDD6FE"
KIND = {  # icon and accent colour by kind of element
    "store": "#34D399",
    "process": "#60A5FA",
    "actor": "#CBD5E1",
    "external": "#FBBF24",
    "threat": "#F87171",
}
FONT = "Inter, 'Segoe UI', Helvetica, Arial, sans-serif"

ZONES = {
    "UP": ("Upstream", "Where data originates"),
    "PREP": ("Preparation", "Make data usable by a model"),
    "CORE": ("AI system", "Store, retrieve, generate"),
    "DOWN": ("Downstream", "Where outputs and actions land"),
    "OPS": ("Operational exhaust", "By-products of running the system"),
}
STAGE_ORDER = ["UP", "PREP", "CORE", "DOWN"]

# Standard elements: id -> (label, sublabel, kind, icon)
ELEMENTS = {
    "SRC": ("Enterprise sources", "Drives, wikis, tickets, CRM", "store", "db"),
    "UPL": ("User uploads", "Files, images, audio", "store", "doc"),
    "PRM": ("User prompt", "Questions and instructions", "store", "chat"),
    "EXT": ("Third-party data", "Public and licensed sources", "external", "cloud"),
    "SUP": ("Supplier artifacts", "Models, datasets, plugins", "external", "box"),
    "ING": ("Ingestion and preparation", "Collect, clean, classify", "process", "funnel"),
    "ANO": ("Anonymization and synthesis", "Mask, tokenize, synthesize", "process", "mask"),
    "LBL": ("Labeling and review", "Human annotation", "process", "tag"),
    "TRN": ("Training and fine-tuning", "Weights and adapters", "process", "sliders"),
    "EMB": ("Embedding", "Text to vectors", "process", "nodes"),
    "DS": ("Training dataset", "Curated training data", "store", "db"),
    "MDL": ("Model and adapters", "Weights, LoRA, checkpoints", "store", "chip"),
    "VDB": ("Vector index", "Embeddings store", "store", "db"),
    "MEM": ("Agent memory", "Persistent state", "store", "stack"),
    "IDN": ("Agent credentials", "Tokens, keys, delegations", "store", "key"),
    "CTX": ("Prompt and context", "Retrieval and assembly", "process", "stack"),
    "INF": ("Inference", "Model generates a response", "process", "spark"),
    "AGT": ("Agent and tools", "Plans and calls tools", "process", "wrench"),
    "OUT": ("Output", "Text, code, media, actions", "process", "out"),
    "USR": ("User", "Employee or customer", "actor", "user"),
    "SYS": ("Downstream systems", "Apps, APIs, workflows", "process", "server"),
    "DBS": ("Enterprise data stores", "Databases and warehouses", "store", "db"),
    "PRV": ("External provider", "Model or SaaS vendor", "external", "cloud"),
    "REG": ("Regulator", "Supervisory authority", "actor", "scale"),
    "LOG": ("Logs and telemetry", "Prompts, traces, metrics", "store", "list"),
    "CCH": ("Caches", "Stored prompts and responses", "store", "bolt"),
    "BKP": ("Backups and snapshots", "Copies and replicas", "store", "archive"),
    "ATK": ("Attacker", "External adversary", "threat", "alert"),
}

# Icons: stroke-only paths on a 24 x 24 grid
ICONS = {
    "db": ["M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z", "M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6", "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
    "doc": ["M6 3h8l4 4v14H6z", "M14 3v4h4", "M9 12h6", "M9 16h6"],
    "chat": ["M4 5h16v11H10l-5 4v-4H4z", "M8 9h8", "M8 12h5"],
    "cloud": ["M7 18a4 4 0 0 1-.5-8A5.5 5.5 0 0 1 17 8.5 4.5 4.5 0 0 1 17.5 18z"],
    "box": ["M12 3l8 4v10l-8 4-8-4V7z", "M4 7l8 4 8-4", "M12 11v10"],
    "funnel": ["M4 4h16l-6 8v7l-4 2v-9z"],
    "mask": ["M2 12s4-6 10-6 10 6 10 6-4 6-10 6S2 12 2 12z", "M4 20L20 4"],
    "tag": ["M3 12V4h8l10 10-8 8z", "M7.5 8.5h.01"],
    "sliders": ["M5 4v16", "M12 4v16", "M19 4v16", "M3 9h4", "M10 15h4", "M17 8h4"],
    "nodes": ["M3.3 5a1.7 1.7 0 1 0 3.4 0a1.7 1.7 0 1 0 -3.4 0z", "M17.3 5a1.7 1.7 0 1 0 3.4 0a1.7 1.7 0 1 0 -3.4 0z", "M10.3 12a1.7 1.7 0 1 0 3.4 0a1.7 1.7 0 1 0 -3.4 0z", "M3.3 19a1.7 1.7 0 1 0 3.4 0a1.7 1.7 0 1 0 -3.4 0z", "M17.3 19a1.7 1.7 0 1 0 3.4 0a1.7 1.7 0 1 0 -3.4 0z", "M6.3 6.3l4.4 4.4", "M17.7 6.3l-4.4 4.4", "M6.3 17.7l4.4-4.4", "M17.7 17.7l-4.4-4.4"],
    "chip": ["M7 7h10v10H7z", "M10 10h4v4h-4z", "M9 3v4", "M15 3v4", "M9 17v4", "M15 17v4", "M3 9h4", "M3 15h4", "M17 9h4", "M17 15h4"],
    "stack": ["M12 3l9 5-9 5-9-5z", "M3 12l9 5 9-5", "M3 16l9 5 9-5"],
    "key": ["M8 15a4 4 0 1 1 0-8 4 4 0 0 1 0 8z", "M12 11h9", "M18 11v3", "M21 11v2"],
    "spark": ["M12 3v5", "M12 16v5", "M3 12h5", "M16 12h5", "M6 6l3 3", "M15 15l3 3", "M18 6l-3 3", "M9 15l-3 3"],
    "wrench": ["M14 6a4 4 0 0 0 5 5l-9 9a2.1 2.1 0 0 1-3-3l9-9a4 4 0 0 0-2-2z"],
    "out": ["M4 5h9", "M4 5v14h9", "M10 12h10", "M16 8l4 4-4 4"],
    "user": ["M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z", "M4 21c0-4 3.6-6 8-6s8 2 8 6"],
    "server": ["M4 4h16v6H4z", "M4 14h16v6H4z", "M7 7h.01", "M7 17h.01"],
    "scale": ["M12 3v18", "M7 21h10", "M5 7h14", "M5 7l-3 7a3 3 0 0 0 6 0z", "M19 7l-3 7a3 3 0 0 0 6 0z"],
    "list": ["M8 6h12", "M8 12h12", "M8 18h12", "M4 6h.01", "M4 12h.01", "M4 18h.01"],
    "bolt": ["M13 2L4 14h7l-1 8 9-12h-7z"],
    "archive": ["M3 4h18v5H3z", "M5 9v11h14V9", "M10 13h4"],
    "alert": ["M12 3l10 18H2z", "M12 10v5", "M12 18h.01"],
}


def t(x, y, s, size=13, fill=TEXT, weight="400", anchor="start", spacing=None):
    sp = f' letter-spacing="{spacing}"' if spacing else ""
    return (f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" '
            f'text-anchor="{anchor}"{sp}>{escape(str(s))}</text>')


def icon(name, x, y, colour, scale=1.15):
    paths = "".join(f'<path d="{d}"/>' for d in ICONS[name])
    return (f'<g transform="translate({x},{y}) scale({scale})" fill="none" stroke="{colour}" '
            f'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">{paths}</g>')


def element(card):
    """Resolve a card spec to (label, sub, kind, icon). Entry-specific ids start with X."""
    cid = card["id"]
    if cid in ELEMENTS:
        return ELEMENTS[cid]
    if not cid.startswith("X"):
        raise SystemExit(f"Unknown element '{cid}'. Entry-specific ids must start with X.")
    return card["label"], card.get("sub", ""), card.get("kind", "process"), card.get("icon", "box")


def draw_card(card, x, y, w, h):
    label, sub, kind, ic = element(card)
    colour = KIND[kind]
    affected = card.get("affected", False)
    line = RISK if affected else (colour if kind in ("external", "threat") else CARD_LINE)
    dash = ' stroke-dasharray="6 4"' if kind == "external" else ""
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{CARD_BG}" stroke="{line}" '
           f'stroke-width="{2.5 if affected else 1.2}"{dash}/>']
    box = min(44, h - 14)
    by = y + (h - box) / 2
    out.append(f'<rect x="{x + 12}" y="{by}" width="{box}" height="{box}" rx="9" fill="{BG}"/>')
    out.append(icon(ic, x + 12 + (box - 27.6) / 2, by + (box - 27.6) / 2, colour))
    tx = x + 12 + box + 12
    lines = textwrap.wrap(label, 24)[:2]
    if h < 70:  # compact card: one label line and the sublabel
        out.append(t(tx, y + h / 2 - 3, label, 13.5, TEXT, "600"))
        out.append(t(tx, y + h / 2 + 14, sub, 11.5, MUTED))
    elif len(lines) == 1:
        out.append(t(tx, y + 32, lines[0], 14.5, TEXT, "600"))
        out.append(t(tx, y + 52, sub, 12, MUTED))
    else:
        out.append(t(tx, y + 25, lines[0], 14.5, TEXT, "600"))
        out.append(t(tx, y + 43, lines[1], 14.5, TEXT, "600"))
        out.append(t(tx, y + 61, sub, 12, MUTED))
    risks = card.get("risks", [])
    for i, r in enumerate(reversed(risks)):
        cx = x + w - 6 - i * 30
        out.append(f'<circle cx="{cx}" cy="{y + 4}" r="14" fill="{RISK}" stroke="{BG}" stroke-width="3"/>')
        out.append(t(cx, y + 8.5, r, 11.5, "#FFFFFF", "700", "middle"))
    return "".join(out)


def number_badge(cx, cy, n):
    return (f'<circle cx="{cx}" cy="{cy}" r="21" fill="{BG}" stroke="{PANEL_LINE}" stroke-width="2"/>'
            + t(cx, cy + 7, n, 20, TEXT, "700", "middle"))


def panel(x, y, w, h, n, zone):
    title, sub = ZONES[zone]
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="{PANEL_BG}" stroke="{PANEL_LINE}" '
            f'stroke-opacity="0.55" stroke-width="1.5"/>' + number_badge(x + w / 2, y, n)
            + t(x + w / 2, y + 48, title.upper(), 15.5, TEXT, "700", "middle", "1.2")
            + t(x + w / 2, y + 68, sub, 12.5, MUTED, "400", "middle"))


def plain_box(x, y, w, h, title, colour=PANEL_LINE):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="{PANEL_BG}" stroke="{colour}" '
            f'stroke-opacity="0.55" stroke-width="1.5"/>'
            + t(x + 22, y + 32, title.upper(), 13.5, TEXT, "700", "start", "1.2"))


def chevrons(gx, y):
    out = []
    for k in range(3):
        x0 = gx - 24 + k * 18
        out.append(f'<path d="M{x0} {y - 15}L{x0 + 13} {y}L{x0} {y + 15}" fill="none" stroke="{PANEL_LINE}" '
                   f'stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round" opacity="{0.35 + 0.3 * k}"/>')
    return "".join(out)


def build(spec):
    for key, limit in (("risks", 5), ("actors", 3), ("exhaust", 3)):
        if len(spec.get(key, [])) > limit:
            raise SystemExit(f"Too many {key}: maximum {limit}.")
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
         f'font-family="{FONT}" role="img" aria-labelledby="ttl dsc">',
         f'<title id="ttl">{escape(spec["code"])} {escape(spec["name"])}: data flow and risk points</title>',
         f'<desc id="dsc">{escape(spec.get("description", ""))}</desc>',
         f'<defs><marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" '
         f'orient="auto"><path d="M0 0L10 5L0 10z" fill="{MUTED}"/></marker></defs>',
         f'<rect width="{W}" height="{H}" fill="{BG}"/>']

    # Title
    o.append(t(W / 2, 52, f'{spec["code"]}  {spec["name"].upper()}', 27, TEXT, "700", "middle", "2"))
    o.append(t(W / 2, 80, "Data flow and risk points", 14.5, MUTED, "400", "middle", "0.5"))
    o.append(f'<path d="M560 96H1040" stroke="{PANEL_LINE}" stroke-opacity="0.5" stroke-width="1.5"/>')

    # Row A: four stage panels
    px, py, pw, ph, gap = 40, 135, 320, 440, 80
    for i, zone in enumerate(STAGE_ORDER):
        x = px + i * (pw + gap)
        o.append(panel(x, py, pw, ph, i + 1, zone))
        cards = spec["stages"].get(zone, [])
        if len(cards) > 4:
            raise SystemExit(f"Too many cards in {zone}: maximum 4.")
        for j, card in enumerate(cards):
            o.append(draw_card(card, x + 12, py + 90 + j * 84, pw - 24, 74))
        if i < 3:
            o.append(chevrons(x + pw + gap / 2, py + ph / 2 + 20))

    # Row B
    by, bh = 615, 250
    # Who can trigger it
    o.append(plain_box(px, by, pw, bh, "Who can trigger it"))
    for j, a in enumerate(spec.get("actors", [])):
        ay = by + 54 + j * 62
        colour = KIND["threat"] if a.get("threat") else KIND["actor"]
        o.append(f'<circle cx="{px + 42}" cy="{ay + 22}" r="20" fill="{BG}" stroke="{colour}" stroke-width="1.3"/>')
        o.append(icon("alert" if a.get("threat") else "user", px + 42 - 13.8, ay + 22 - 13.8, colour))
        o.append(t(px + 74, ay + 18, a["label"], 13.5, TEXT, "600"))
        for k, ln in enumerate(textwrap.wrap(a["text"], 36)[:2]):
            o.append(t(px + 74, ay + 35 + k * 15, ln, 11.5, MUTED))

    # Risk points and controls
    rx, rw = px + pw + gap, 2 * pw + gap
    o.append(plain_box(rx, by, rw, bh, "Risk points and controls", RISK))
    for j, r in enumerate(spec.get("risks", [])):
        ry = by + 68 + j * 37
        o.append(f'<circle cx="{rx + 36}" cy="{ry}" r="14" fill="{RISK}"/>')
        o.append(t(rx + 36, ry + 4.5, r["id"], 11.5, "#FFFFFF", "700", "middle"))
        o.append(t(rx + 62, ry + 5, r["text"], 14, TEXT))
        controls = r.get("controls", [])
        for k, c in enumerate(reversed(controls)):
            cx = rx + rw - 22 - (k + 1) * 64
            o.append(f'<rect x="{cx}" y="{ry - 12}" width="58" height="24" rx="12" fill="{CONTROL_BG}" '
                     f'stroke="{CONTROL_LINE}" stroke-width="1"/>')
            o.append(t(cx + 29, ry + 4.5, c, 11.5, CONTROL_TEXT, "600", "middle"))

    # Operational exhaust
    ex = px + 3 * (pw + gap)
    o.append(panel(ex, by, pw, bh, 5, "OPS"))
    for j, cid in enumerate(spec.get("exhaust", [])):
        card = cid if isinstance(cid, dict) else {"id": cid}
        o.append(draw_card(card, ex + 12, by + 84 + j * 54, pw - 24, 48))
    cxm = px + 2 * (pw + gap) + pw / 2
    o.append(f'<path d="M{cxm} {py + ph}C{cxm} {py + ph + 34} {ex + pw / 2 - 110} {by - 44} {ex + pw / 2 - 70} {by - 8}" '
             f'fill="none" stroke="{MUTED}" stroke-width="1.6" stroke-dasharray="5 5" marker-end="url(#arr)"/>')

    # At a glance strip
    sy, sh = 890, 92
    o.append(f'<rect x="{px}" y="{sy}" width="{W - 2 * px}" height="{sh}" rx="16" fill="{PANEL_BG}" '
             f'stroke="{PANEL_LINE}" stroke-opacity="0.35" stroke-width="1.2"/>')
    glance = list(spec.get("glance", {}).items())[:5]
    cw = (W - 2 * px) / max(len(glance), 1)
    for j, (k, v) in enumerate(glance):
        gx = px + j * cw
        if j:
            o.append(f'<path d="M{gx} {sy + 16}V{sy + sh - 16}" stroke="{CARD_LINE}" stroke-width="1.2"/>')
        o.append(t(gx + 22, sy + 30, k.upper(), 11.5, PANEL_LINE, "700", "start", "1.2"))
        for i2, ln in enumerate(textwrap.wrap(v, 38)[:3]):
            o.append(t(gx + 22, sy + 50 + i2 * 16, ln, 12.5, TEXT))

    # Legend
    lx, ly = px + 6, 1010
    o.append(f'<circle cx="{lx + 7}" cy="{ly - 4}" r="7" fill="{RISK}"/>')
    o.append(t(lx + 20, ly, "Risk point", 11.5, MUTED))
    o.append(f'<rect x="{lx + 96}" y="{ly - 11}" width="18" height="13" rx="3" fill="none" stroke="{RISK}" stroke-width="2.2"/>')
    o.append(t(lx + 120, ly, "Where harm lands or data persists", 11.5, MUTED))
    o.append(f'<rect x="{lx + 344}" y="{ly - 11}" width="18" height="13" rx="3" fill="none" stroke="{KIND["external"]}" '
             f'stroke-width="1.6" stroke-dasharray="4 3"/>')
    o.append(t(lx + 368, ly, "Outside the organization's control", 11.5, MUTED))
    o.append(f'<rect x="{lx + 592}" y="{ly - 12}" width="34" height="15" rx="7.5" fill="{CONTROL_BG}" stroke="{CONTROL_LINE}"/>')
    o.append(t(lx + 632, ly, "Control (T1 foundational, T2 hardening, T3 advanced)", 11.5, MUTED))
    o.append(t(W - px - 6, ly, "OWASP GenAI Data Security Risks and Mitigations v2", 11.5, MUTED, "400", "end"))
    o.append("</svg>")
    return "\n".join(o)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        svg = build(json.load(f))
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.write(svg)
    print("wrote", sys.argv[2])
