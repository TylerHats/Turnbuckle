#!/usr/bin/env python3
"""Generate Turnbuckle default branding assets from the selected Option C master artwork."""

import json
import pathlib
from PIL import Image, ImageFilter

SRC = pathlib.Path(
    "/home/tylerhats/.gemini/antigravity/brain/13f8e20d-c2e9-4852-8b31-f0117dddb930/logo_option_c_1797393287127.jpg"
)
OUT_DIR = pathlib.Path(__file__).resolve().parent.parent / "branding"


def remove_white_bg_smooth(img: Image.Image, white_thresh: int = 242, feather: int = 24) -> Image.Image:
    """Convert near-white JPEG background to clean anti-aliased alpha without haloing."""
    rgba = img.convert("RGBA")
    pixels = rgba.load()
    w, h = rgba.size
    for y in range(h):
        for x in range(w):
            r, g, b, a = pixels[x, y]
            # Distance from pure white
            lum_min = min(r, g, b)
            sat = max(r, g, b) - min(r, g, b)
            if lum_min >= white_thresh and sat < 18:
                pixels[x, y] = (r, g, b, 0)
            elif lum_min >= white_thresh - feather and sat < 28:
                # Smooth linear alpha ramp near anti-aliased edges
                t = (white_thresh - lum_min) / float(feather)
                alpha = max(0, min(255, int(t * 255)))
                pixels[x, y] = (r, g, b, alpha)
    return rgba


def trim_and_pad(img: Image.Image, size: int, pad_ratio: float = 0.08) -> Image.Image:
    bbox = img.getbbox()
    if bbox:
        img = img.crop(bbox)
    w, h = img.size
    max_dim = max(w, h)
    inner = int(round(size * (1.0 - 2 * pad_ratio)))
    scale = inner / float(max_dim)
    nw = max(1, int(round(w * scale)))
    nh = max(1, int(round(h * scale)))
    resized = img.resize((nw, nh), Image.Resampling.LANCZOS)
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    canvas.paste(resized, ((size - nw) // 2, (size - nh) // 2), resized)
    return canvas


def make_monochrome(img: Image.Image, rgb: tuple[int, int, int]) -> Image.Image:
    rgba = img.convert("RGBA")
    r0, g0, b0 = rgb
    out = Image.new("RGBA", rgba.size, (0, 0, 0, 0))
    src_px = rgba.load()
    dst_px = out.load()
    w, h = rgba.size
    for y in range(h):
        for x in range(w):
            _, _, _, a = src_px[x, y]
            if a > 0:
                dst_px[x, y] = (r0, g0, b0, a)
    return out


def add_status_dot(base: Image.Image, dot_rgb: tuple[int, int, int]) -> Image.Image:
    out = base.copy()
    w, h = out.size
    r = max(4, w // 6)
    cx, cy = w - r - 2, h - r - 2
    px = out.load()
    for y in range(max(0, cy - r - 2), min(h, cy + r + 3)):
        for x in range(max(0, cx - r - 2), min(w, cx + r + 3)):
            dist = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
            if dist <= r:
                px[x, y] = (*dot_rgb, 255)
            elif dist <= r + 1.8:
                px[x, y] = (15, 23, 42, 220)
    return out


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    raw = Image.open(SRC)
    clean = remove_white_bg_smooth(raw)

    logo_512 = trim_and_pad(clean, 512, pad_ratio=0.07)
    logo_512.save(OUT_DIR / "logo.png", "PNG", optimize=True)

    logo_256 = trim_and_pad(clean, 256, pad_ratio=0.07)
    logo_256.save(OUT_DIR / "logo-256.png", "PNG", optimize=True)

    fav_192 = trim_and_pad(clean, 192, pad_ratio=0.06)
    fav_192.save(OUT_DIR / "favicon-192.png", "PNG", optimize=True)

    fav_32 = trim_and_pad(clean, 32, pad_ratio=0.04)
    fav_32.save(OUT_DIR / "favicon-32.png", "PNG", optimize=True)

    logo_256.save(
        OUT_DIR / "favicon.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    tray_base = trim_and_pad(clean, 64, pad_ratio=0.06)
    tray_light = make_monochrome(tray_base, (15, 23, 42))
    tray_dark = make_monochrome(tray_base, (248, 250, 252))
    tray_light.save(OUT_DIR / "tray-light.png", "PNG", optimize=True)
    tray_dark.save(OUT_DIR / "tray-dark.png", "PNG", optimize=True)
    add_status_dot(tray_base, (16, 185, 129)).save(OUT_DIR / "tray-connected.png", "PNG", optimize=True)
    add_status_dot(tray_base, (245, 158, 11)).save(OUT_DIR / "tray-paused.png", "PNG", optimize=True)

    brand_defaults = {
        "app_name": "Turnbuckle",
        "tagline": "Multi-Tenant Enterprise WireGuard VPN & Zero-Trust Access",
        "primary_color": "#2563EB",
        "accent_color": "#0EA5E9",
        "secondary_color": "#2DD4BF",
        "theme_mode": "system",
    }
    (OUT_DIR / "brand-defaults.json").write_text(json.dumps(brand_defaults, indent=2) + "\n")
    print(f"Generated Turnbuckle branding assets in {OUT_DIR}")


if __name__ == "__main__":
    main()
