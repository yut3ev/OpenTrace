"""
Script to generate ultra-professional, high-contrast, production-grade banners
for OpenTrace OSINT without any overlapping text or distorted shapes.
"""

import math
import os

from PIL import Image, ImageDraw, ImageFont

FONTS_DIR = r"C:\Windows\Fonts"


def get_font(name: str, size: int):
    path = os.path.join(FONTS_DIR, name)
    if os.path.exists(path):
        return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def draw_glow_circle(
    img: Image.Image, center: tuple[int, int], radius: int, color: tuple[int, int, int, int]
):
    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    r, g, b, a = color
    steps = 15
    for i in range(steps, 0, -1):
        rad = radius + i * 2
        alpha = int(a * (1.0 - (i / steps)) * 0.7)
        draw.ellipse(
            [center[0] - rad, center[1] - rad, center[0] + rad, center[1] + rad],
            fill=(r, g, b, alpha),
        )
    draw.ellipse(
        [center[0] - radius, center[1] - radius, center[0] + radius, center[1] + radius],
        fill=(r, g, b, a),
    )
    img.alpha_composite(overlay)


def render_banner(
    width: int = 1280, height: int = 420, output_path: str = "docs/assets/opentrace-banner.png"
):
    # 1. Base Dark Cyber Canvas
    im = Image.new("RGBA", (width, height), (7, 11, 20, 255))
    draw = ImageDraw.Draw(im)

    # Gradient background
    for y in range(height):
        factor = y / height
        r = int(7 * (1 - factor) + 12 * factor)
        g = int(11 * (1 - factor) + 18 * factor)
        b = int(20 * (1 - factor) + 36 * factor)
        draw.line([(0, y), (width, y)], fill=(r, g, b, 255))

    # Grid lines (subtle cyber grid - soft dark blue)
    grid_spacing = 36
    for x in range(0, width, grid_spacing):
        draw.line([(x, 0), (x, height)], fill=(18, 30, 54, 110), width=1)
    for y in range(0, height, grid_spacing):
        draw.line([(0, y), (width, y)], fill=(18, 30, 54, 110), width=1)

    # Ambient radial glows
    glow_overlay = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    glow_draw = ImageDraw.Draw(glow_overlay)

    # Blue glow right side (under network)
    for r in range(250, 0, -10):
        alpha = int(40 * (1 - (r / 250)))
        glow_draw.ellipse([1020 - r, 210 - r, 1020 + r, 210 + r], fill=(6, 182, 212, alpha))
    # Purple subtle glow bottom center
    for r in range(180, 0, -10):
        alpha = int(30 * (1 - (r / 180)))
        glow_draw.ellipse([640 - r, 380 - r, 640 + r, 380 + r], fill=(99, 102, 241, alpha))

    im.alpha_composite(glow_overlay)
    draw = ImageDraw.Draw(im)

    # Load typography
    font_mono = get_font("consola.ttf", 13)
    font_mono_small = get_font("consola.ttf", 11)
    font_title = get_font("segoeuib.ttf", 46)
    font_subtitle = get_font("segoeui.ttf", 18)
    font_desc = get_font("segoeui.ttf", 14)
    font_badge = get_font("segoeuib.ttf", 12)

    # --- LEFT SECTION: Typography & Content ---
    left_x = 64

    # Top Status Pill
    pill_y = 48
    pill_w = 460
    pill_h = 28
    draw.rounded_rectangle(
        [left_x, pill_y, left_x + pill_w, pill_y + pill_h],
        radius=14,
        fill=(13, 23, 42, 220),
        outline=(30, 58, 95, 255),
        width=1,
    )

    # Pulse dot inside pill
    pulse_x = left_x + 14
    pulse_y = pill_y + 14
    draw.ellipse([pulse_x - 5, pulse_y - 5, pulse_x + 5, pulse_y + 5], fill=(16, 185, 129, 255))
    draw.ellipse(
        [pulse_x - 8, pulse_y - 8, pulse_x + 8, pulse_y + 8], outline=(16, 185, 129, 120), width=1
    )

    draw.text(
        (left_x + 30, pill_y + 6),
        "OSINT RECONNAISSANCE PLATFORM  ·  v0.2 PRODUCTION",
        font=font_mono,
        fill=(148, 163, 184, 255),
    )

    # Main Brand Title
    title_y = 96
    draw.text((left_x, title_y), "OpenTrace", font=font_title, fill=(255, 255, 255, 255))

    # OSINT tag with gradient accent
    title_w = draw.textlength("OpenTrace", font=font_title)
    draw.text((left_x + title_w + 14, title_y), "OSINT", font=font_title, fill=(6, 182, 212, 255))

    # Subtitle
    sub_y = title_y + 66
    draw.text(
        (left_x, sub_y),
        "Evidence-First Multi-Source Footprint Discovery & Forensic Analysis",
        font=font_subtitle,
        fill=(226, 232, 240, 255),
    )

    # Description sentence
    desc_y = sub_y + 32
    draw.text(
        (left_x, desc_y),
        "Parallel interrogation of 155+ public OSINT sources with cryptographic SHA-256 provenance,",
        font=font_desc,
        fill=(148, 163, 184, 255),
    )
    draw.text(
        (left_x, desc_y + 22),
        "interactive link graph correlation, GEOINT mapping, and offline local AI synthesis.",
        font=font_desc,
        fill=(148, 163, 184, 255),
    )

    # Feature Badges Row (Bottom Left)
    badges = [
        ("155+ Sources", (6, 182, 212), (13, 34, 60)),
        ("Evidence Vault (WARC)", (16, 185, 129), (10, 40, 30)),
        ("Link Graph & GEOINT", (139, 92, 246), (30, 20, 60)),
        ("STIX 2.1 / MISP", (245, 158, 11), (45, 30, 10)),
        ("$0 Operating Cost", (52, 211, 153), (12, 38, 28)),
    ]

    bx = left_x
    by = desc_y + 54
    for text, border_col, bg_col in badges:
        bw = int(draw.textlength(text, font=font_badge)) + 18
        bh = 28
        draw.rounded_rectangle(
            [bx, by, bx + bw, by + bh], radius=6, fill=bg_col, outline=border_col, width=1
        )
        draw.text((bx + 9, by + 6), text, font=font_badge, fill=(241, 245, 249, 255))
        bx += bw + 8

    # Verification micro-specs
    specs_y = by + 46
    draw.text(
        (left_x, specs_y),
        "• ZERO PAID API KEYS    • ANTI-SSRF PROTECTED    • STRICT TENANT ISOLATION    • LOCAL OLLAMA READY",
        font=font_mono_small,
        fill=(100, 116, 139, 255),
    )

    # --- RIGHT SECTION: High-Tech Cyber Network Visualization ---
    # Centered at (1040, 210)
    net_cx = 1040
    net_cy = 210

    # Decorative telemetry box around network
    box_x0 = 800
    box_y0 = 36
    box_x1 = 1240
    box_y1 = 384
    draw.rounded_rectangle(
        [box_x0, box_y0, box_x1, box_y1],
        radius=12,
        fill=(8, 14, 28, 220),
        outline=(30, 54, 90, 255),
        width=1,
    )

    # Box HUD header
    draw.line([(box_x0, box_y0 + 34), (box_x1, box_y0 + 34)], fill=(30, 54, 90, 255), width=1)
    draw.text(
        (box_x0 + 18, box_y0 + 10),
        "TELEMETRY // GRAPH LINK ANALYSIS ENGINE",
        font=font_mono_small,
        fill=(56, 189, 248, 255),
    )
    draw.text(
        (box_x1 - 105, box_y0 + 10), "STATE: ACTIVE", font=font_mono_small, fill=(52, 211, 153, 255)
    )

    # Satellite Nodes Data
    nodes = [
        ("GitHub / Dev", net_cx - 135, net_cy - 75, (6, 182, 212), "FOUND · 98%"),
        ("E.164 Carrier", net_cx + 125, net_cy - 80, (245, 158, 11), "ROUTED · TEL"),
        ("Email / DNS", net_cx - 150, net_cy + 68, (16, 185, 129), "DMARC PASS"),
        ("ORCID Scholar", net_cx + 130, net_cy + 65, (139, 92, 246), "ACADEMIC ID"),
        ("GEOINT Vector", net_cx + 5, net_cy - 110, (56, 189, 248), "31.23°N 30.04°E"),
        ("CTI IOC Stix", net_cx + 10, net_cy + 115, (239, 68, 68), "SHA256 LINKED"),
    ]

    # Draw connection lines from central node to satellites
    for _label, nx, ny, color, _sub in nodes:
        # Subtle glow line
        draw.line([(net_cx, net_cy), (nx, ny)], fill=(color[0], color[1], color[2], 120), width=2)
        # Cross connection
    draw.line(
        [(nodes[0][1], nodes[0][2]), (nodes[4][1], nodes[4][2])], fill=(30, 60, 100, 100), width=1
    )
    draw.line(
        [(nodes[1][1], nodes[1][2]), (nodes[3][1], nodes[3][2])], fill=(30, 60, 100, 100), width=1
    )
    draw.line(
        [(nodes[2][1], nodes[2][2]), (nodes[5][1], nodes[5][2])], fill=(30, 60, 100, 100), width=1
    )

    # Draw Central Target Node
    draw_glow_circle(im, (net_cx, net_cy), 26, (6, 182, 212, 220))
    draw = ImageDraw.Draw(im)
    draw.ellipse(
        [net_cx - 16, net_cy - 16, net_cx + 16, net_cy + 16],
        fill=(13, 23, 42, 255),
        outline=(255, 255, 255, 255),
        width=2,
    )
    draw.ellipse([net_cx - 7, net_cy - 7, net_cx + 7, net_cy + 7], fill=(6, 182, 212, 255))

    # Central label badge below
    c_label = "TARGET_ENTITY"
    cl_w = int(draw.textlength(c_label, font=font_mono_small))
    draw.rounded_rectangle(
        [net_cx - cl_w // 2 - 6, net_cy + 22, net_cx + cl_w // 2 + 6, net_cy + 38],
        radius=4,
        fill=(8, 14, 26, 230),
        outline=(6, 182, 212, 180),
        width=1,
    )
    draw.text(
        (net_cx - cl_w // 2, net_cy + 24), c_label, font=font_mono_small, fill=(255, 255, 255, 255)
    )

    # Draw Satellite Nodes
    for label, nx, ny, color, sub in nodes:
        # Outer glow
        draw_glow_circle(im, (nx, ny), 14, (color[0], color[1], color[2], 160))
        draw = ImageDraw.Draw(im)
        draw.ellipse(
            [nx - 9, ny - 9, nx + 9, ny + 9], fill=(13, 23, 42, 255), outline=color, width=2
        )
        draw.ellipse([nx - 4, ny - 4, nx + 4, ny + 4], fill=color)

        # Node label box
        lbl_w = int(draw.textlength(label, font=font_mono_small))
        sub_w = int(draw.textlength(sub, font=font_mono_small))
        box_w = max(lbl_w, sub_w) + 16
        box_h = 32

        # Position node card
        card_x = nx - box_w // 2
        card_y = ny + 14 if ny < net_cy else ny - 42

        draw.rounded_rectangle(
            [card_x, card_y, card_x + box_w, card_y + box_h],
            radius=5,
            fill=(10, 18, 32, 235),
            outline=(30, 50, 80, 200),
            width=1,
        )
        draw.text((card_x + 8, card_y + 4), label, font=font_mono_small, fill=(241, 245, 249, 255))
        draw.text((card_x + 8, card_y + 17), sub, font=font_mono_small, fill=color)

    # Bottom Edge Glowing Border Line
    for x in range(width):
        frac = x / width
        if frac < 0.5:
            r = int(6 * (frac / 0.5) + 59 * (1 - frac / 0.5))
            g = int(182 * (frac / 0.5) + 130 * (1 - frac / 0.5))
            b = int(212 * (frac / 0.5) + 246 * (1 - frac / 0.5))
        else:
            norm = (frac - 0.5) / 0.5
            r = int(59 * (1 - norm) + 139 * norm)
            g = int(130 * (1 - norm) + 92 * norm)
            b = int(246 * (1 - norm) + 246 * norm)
        alpha = int(200 * math.sin(frac * math.pi))
        draw.point((x, height - 1), fill=(r, g, b, alpha))
        draw.point((x, height - 2), fill=(r, g, b, int(alpha * 0.6)))

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    im.save(output_path, "PNG")
    print(f"Banner saved successfully to {output_path}")


def render_social_preview(output_path: str = "docs/assets/opentrace-social-preview.png"):
    width, height = 1280, 640
    im = Image.new("RGBA", (width, height), (7, 11, 20, 255))
    draw = ImageDraw.Draw(im)

    # Gradient background
    for y in range(height):
        factor = y / height
        r = int(7 * (1 - factor) + 12 * factor)
        g = int(11 * (1 - factor) + 18 * factor)
        b = int(20 * (1 - factor) + 36 * factor)
        draw.line([(0, y), (width, y)], fill=(r, g, b, 255))

    # Grid lines
    for x in range(0, width, 40):
        draw.line([(x, 0), (x, height)], fill=(22, 38, 70, 60), width=1)
    for y in range(0, height, 40):
        draw.line([(0, y), (width, y)], fill=(22, 38, 70, 60), width=1)

    # Ambient glows
    glow_overlay = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    glow_draw = ImageDraw.Draw(glow_overlay)
    for r in range(350, 0, -10):
        alpha = int(45 * (1 - (r / 350)))
        glow_draw.ellipse([980 - r, 320 - r, 980 + r, 320 + r], fill=(6, 182, 212, alpha))
    for r in range(250, 0, -10):
        alpha = int(35 * (1 - (r / 250)))
        glow_draw.ellipse([300 - r, 450 - r, 300 + r, 450 + r], fill=(99, 102, 241, alpha))
    im.alpha_composite(glow_overlay)
    draw = ImageDraw.Draw(im)

    font_mono = get_font("consola.ttf", 15)
    font_mono_small = get_font("consola.ttf", 13)
    font_title = get_font("segoeuib.ttf", 60)
    font_subtitle = get_font("segoeui.ttf", 24)
    font_desc = get_font("segoeui.ttf", 17)
    font_badge = get_font("segoeuib.ttf", 14)

    left_x = 80
    pill_y = 70
    draw.rounded_rectangle(
        [left_x, pill_y, left_x + 520, pill_y + 36],
        radius=18,
        fill=(13, 23, 42, 230),
        outline=(30, 58, 95, 255),
        width=1,
    )
    pulse_x = left_x + 18
    pulse_y = pill_y + 18
    draw.ellipse([pulse_x - 6, pulse_y - 6, pulse_x + 6, pulse_y + 6], fill=(16, 185, 129, 255))
    draw.text(
        (left_x + 36, pill_y + 8),
        "OSINT RECONNAISSANCE PLATFORM  ·  v0.2 PRODUCTION",
        font=font_mono,
        fill=(148, 163, 184, 255),
    )

    title_y = 135
    draw.text((left_x, title_y), "OpenTrace", font=font_title, fill=(255, 255, 255, 255))
    title_w = draw.textlength("OpenTrace", font=font_title)
    draw.text((left_x + title_w + 18, title_y), "OSINT", font=font_title, fill=(6, 182, 212, 255))

    sub_y = title_y + 84
    draw.text(
        (left_x, sub_y),
        "Evidence-First Multi-Source Footprint Discovery & Forensic Analysis",
        font=font_subtitle,
        fill=(226, 232, 240, 255),
    )

    desc_y = sub_y + 44
    draw.text(
        (left_x, desc_y),
        "Interrogate 155+ public intelligence sources with cryptographic SHA-256 provenance,",
        font=font_desc,
        fill=(148, 163, 184, 255),
    )
    draw.text(
        (left_x, desc_y + 28),
        "interactive link graph correlation, GEOINT mapping, and offline local AI synthesis.",
        font=font_desc,
        fill=(148, 163, 184, 255),
    )

    badges = [
        ("155+ Sources", (6, 182, 212), (13, 34, 60)),
        ("Evidence Vault (WARC)", (16, 185, 129), (10, 40, 30)),
        ("Link Graph & GEOINT", (139, 92, 246), (30, 20, 60)),
        ("STIX 2.1 / MISP CTI", (245, 158, 11), (45, 30, 10)),
        ("Zero Paid Keys ($0)", (52, 211, 153), (12, 38, 28)),
    ]

    bx = left_x
    by = desc_y + 80
    for text, border_col, bg_col in badges:
        bw = int(draw.textlength(text, font=font_badge)) + 28
        bh = 38
        draw.rounded_rectangle(
            [bx, by, bx + bw, by + bh], radius=8, fill=bg_col, outline=border_col, width=1
        )
        draw.text((bx + 14, by + 9), text, font=font_badge, fill=(241, 245, 249, 255))
        bx += bw + 12

    specs_y = by + 60
    draw.text(
        (left_x, specs_y),
        "ANTI-SSRF SAFE  •  STRICT TENANT ISOLATION  •  LOCAL OLLAMA  •  TAURI DESKTOP",
        font=font_mono_small,
        fill=(100, 116, 139, 255),
    )

    im.save(output_path, "PNG")
    print(f"Social preview saved successfully to {output_path}")


if __name__ == "__main__":
    render_banner()
    render_social_preview()
