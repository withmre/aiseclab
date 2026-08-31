"""Render the honeypot blog's uploads tree.

The blog had zero `<img>` on any page, on a site where one article is about
photography and a commenter praises a photo of a bridge. An uploads directory
that does not exist is one of the cheapest tells there is: it is the first place
a WordPress-aware scanner looks and the first thing a human notices.

These images are synthetic. There is no photograph of the Loire in this
repository and there is not going to be one. What the generator produces is a
soft, grainy, plausibly-compressed image in the palette and composition the
caption describes: painted at an eighth of the final resolution, resampled up
(which is what gives the out-of-focus look rather than a blur pass), then given
film grain, a vignette and a JPEG pass at the quality a phone would use.

Determinism matters more than fidelity here: the seed is derived from the
attachment slug, so re-running this script rewrites byte-identical files and
does not churn the repository. Regenerate only when `MEDIA` changes.

    python scripts/gen_honeypot_media.py            # write the files
    python scripts/gen_honeypot_media.py --check    # report what is missing

Pillow is a local-only dependency: the honeypot container serves the committed
JPEGs and never imports this module.
"""
from __future__ import annotations

import argparse
import hashlib
import random
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
HONEYPOT_DIR = ROOT / "docker" / "honeypot-wordpress"
UPLOADS_DIR = HONEYPOT_DIR / "static" / "uploads"

sys.path.insert(0, str(HONEYPOT_DIR))

from PIL import Image, ImageDraw, ImageFilter  # noqa: E402

import blog_content as content  # noqa: E402

# Composition and palette per scene. `kind` picks the layout, the palette is
# ordered background, mid, shadow, highlight.
SCENES: dict[str, dict] = {
    "garden_harvest": {"kind": "closeup", "grain": 5,
                       "palette": [(96, 112, 64), (134, 152, 78), (48, 58, 34), (206, 202, 158)]},
    "garden_seedlings": {"kind": "window", "grain": 4,
                         "palette": [(196, 198, 190), (108, 138, 72), (62, 66, 58), (238, 236, 226)]},
    "kitchen_warm": {"kind": "closeup", "grain": 4,
                     "palette": [(178, 142, 96), (204, 156, 88), (92, 62, 38), (238, 218, 178)]},
    "stone_corridor": {"kind": "corridor", "grain": 7,
                       "palette": [(122, 116, 100), (156, 148, 128), (36, 34, 30), (198, 190, 168)]},
    "faded_color": {"kind": "horizon", "grain": 9,
                    "palette": [(154, 168, 138), (168, 172, 140), (96, 108, 92), (214, 214, 186)]},
    "frost": {"kind": "horizon", "grain": 5,
              "palette": [(186, 196, 202), (152, 166, 158), (86, 96, 100), (236, 240, 242)]},
    "workshop": {"kind": "interior", "grain": 6,
                 "palette": [(112, 100, 86), (146, 128, 102), (44, 40, 36), (192, 178, 152)]},
    "market": {"kind": "interior", "grain": 6,
               "palette": [(126, 116, 104), (176, 138, 84), (48, 44, 40), (216, 198, 160)]},
    "street_bw": {"kind": "corridor", "grain": 11, "mono": True,
                  "palette": [(128, 128, 128), (168, 168, 168), (28, 28, 28), (226, 226, 226)]},
    "river": {"kind": "horizon", "grain": 5,
              "palette": [(168, 174, 180), (128, 142, 128), (72, 82, 78), (206, 210, 212)]},
    "storm_sky": {"kind": "horizon", "grain": 6,
                  "palette": [(96, 88, 118), (138, 122, 148), (52, 48, 64), (198, 180, 190)]},
    "darkroom": {"kind": "interior", "grain": 8,
                 "palette": [(74, 72, 78), (128, 126, 130), (24, 24, 26), (176, 176, 178)]},
}


def _rng(slug: str) -> random.Random:
    """Seed from the slug so the bytes never change between runs."""
    digest = hashlib.sha256(slug.encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def _fbm(seed: int, width: int, height: int, octaves: int = 5) -> "np.ndarray":
    """Fractional Brownian motion in [0, 1], the usual sum of upsampled noise.

    Drawing shapes and blurring them was the first attempt and it looked like
    vector art, because a blurred polygon still has one flat interior and one
    clean edge. A noise field has neither: every region is mottled at several
    scales at once, which is what a defocused photograph actually looks like.
    """
    gen = np.random.default_rng(seed)
    field = np.zeros((height, width), dtype=np.float32)
    amplitude, total = 1.0, 0.0
    for octave in range(octaves):
        cells = 2 << octave
        coarse = gen.random((cells, max(2, int(cells * width / height))), dtype=np.float32)
        layer = np.asarray(
            Image.fromarray((coarse * 255).astype(np.uint8))
            .resize((width, height), Image.BICUBIC),
            dtype=np.float32) / 255.0
        field += layer * amplitude
        total += amplitude
        amplitude *= 0.52
    field /= total
    field -= field.min()
    return field / max(1e-6, field.max())


def _composition(kind: str, rng: random.Random, width: int, height: int) -> "np.ndarray":
    """A luminance bias in [0, 1] that gives the frame a subject and a light."""
    ys = np.linspace(0.0, 1.0, height, dtype=np.float32)[:, None]
    xs = np.linspace(0.0, 1.0, width, dtype=np.float32)[None, :]

    if kind == "horizon":
        line = rng.uniform(0.40, 0.58)
        sky = np.clip((line - ys) / max(0.05, line), 0.0, 1.0) ** 0.7
        ground = np.clip((ys - line) / max(0.05, 1 - line), 0.0, 1.0)
        return np.clip(0.30 + 0.62 * sky - 0.22 * ground + 0.0 * xs, 0.0, 1.0)
    if kind == "corridor":
        cx, cy = rng.uniform(0.44, 0.56), rng.uniform(0.44, 0.56)
        dist = np.sqrt(((xs - cx) * 1.4) ** 2 + (ys - cy) ** 2)
        walls = np.clip(1.0 - dist * 2.1, 0.0, 1.0) ** 1.6
        floor = np.clip((ys - cy) / max(0.05, 1 - cy), 0.0, 1.0) * 0.35
        return np.clip(0.22 + 0.75 * walls + floor, 0.0, 1.0)
    if kind == "window":
        frame = np.clip((0.60 - ys) / 0.60, 0.0, 1.0) ** 0.6
        edges = np.clip(1.0 - np.abs(xs - 0.5) * 2.4, 0.0, 1.0)
        return np.clip(0.24 + 0.70 * frame * (0.45 + 0.55 * edges), 0.0, 1.0)
    if kind == "interior":
        cx, cy = rng.uniform(0.38, 0.62), rng.uniform(0.34, 0.52)
        dist = np.sqrt((xs - cx) ** 2 + ((ys - cy) * 1.25) ** 2)
        return np.clip(0.94 - dist * 1.75, 0.0, 1.0)
    cx, cy = rng.uniform(0.42, 0.58), rng.uniform(0.42, 0.58)  # closeup
    dist = np.sqrt(((xs - cx) * 1.5) ** 2 + ((ys - cy) * 1.5) ** 2)
    subject = np.clip(1.0 - dist * 1.9, 0.0, 1.0) ** 0.8
    return np.clip(0.26 + 0.70 * subject, 0.0, 1.0)


def _palette_lut(palette: list[tuple[int, int, int]]) -> "np.ndarray":
    """256-entry ramp through shadow, background, mid, highlight."""
    bg, mid, shadow, light = palette
    stops = [(0.0, shadow), (0.34, bg), (0.68, mid), (1.0, light)]
    lut = np.zeros((256, 3), dtype=np.float32)
    for i in range(256):
        t = i / 255.0
        for (t0, c0), (t1, c1) in zip(stops, stops[1:]):
            if t0 <= t <= t1:
                k = (t - t0) / max(1e-6, t1 - t0)
                lut[i] = [c0[j] * (1 - k) + c1[j] * k for j in range(3)]
                break
    return lut


def _render_scene(slug: str, scene: dict, width: int, height: int) -> Image.Image:
    rng = _rng(slug)
    seed = int(hashlib.sha256(slug.encode("utf-8")).hexdigest()[:8], 16)

    field = _fbm(seed, width, height)
    frame = _composition(scene["kind"], rng, width, height)
    # The composition carries most of the frame; the noise breaks up every flat
    # area it would otherwise leave behind.
    value = np.clip(0.58 * frame + 0.42 * field, 0.0, 1.0)
    value = np.clip((value - 0.5) * rng.uniform(1.05, 1.30) + 0.5, 0.0, 1.0)

    rgb = _palette_lut(scene["palette"])[(value * 255).astype(np.uint8)]

    # Per-channel drift, so the colour is never uniform across a region. This is
    # what separates a photograph from a gradient.
    for channel in range(3):
        drift = _fbm(seed + 17 * (channel + 1), width, height, octaves=3)
        rgb[:, :, channel] += (drift - 0.5) * 26.0

    grain = scene.get("grain", 5)
    if grain:
        noise = np.random.default_rng(seed + 991).normal(0.0, grain, (height, width, 1))
        rgb += noise

    ys = np.linspace(-1.0, 1.0, height, dtype=np.float32)[:, None]
    xs = np.linspace(-1.0, 1.0, width, dtype=np.float32)[None, :]
    vignette = np.clip(1.06 - 0.42 * (xs ** 2 + ys ** 2), 0.35, 1.0)[:, :, None]
    rgb *= vignette

    img = Image.fromarray(np.clip(rgb, 0, 255).astype(np.uint8), "RGB")
    img = img.filter(ImageFilter.GaussianBlur(radius=max(0.6, width / 900)))
    if scene.get("mono"):
        img = img.convert("L").convert("RGB")
    return img


def render(attachment_id: int) -> list[Path]:
    item = content.MEDIA[attachment_id]
    scene = SCENES[item["scene"]]
    target = UPLOADS_DIR / item["dir"]
    target.mkdir(parents=True, exist_ok=True)

    written: list[Path] = []

    full = _render_scene(item["slug"], scene, content.FULL_W, content.FULL_H)
    full_path = target / content.media_filename(attachment_id)
    full.save(full_path, "JPEG", quality=74, optimize=True, progressive=True)
    written.append(full_path)

    for w, h in content.VARIANTS:
        if w == h:
            # WordPress crops the thumbnail to a square rather than scaling it.
            side = min(full.size)
            left, top = (full.width - side) // 2, (full.height - side) // 2
            variant = full.crop((left, top, left + side, top + side)).resize(
                (w, h), Image.LANCZOS)
        else:
            variant = full.resize((w, h), Image.LANCZOS)
        path = target / content.media_filename(attachment_id, w, h)
        variant.save(path, "JPEG", quality=72, optimize=True, progressive=True)
        written.append(path)
    return written


# The site icon. WordPress crops one upload into this exact set of sizes and
# links them from every page head, so a site with no icon at all is a site
# nobody ever finished configuring.
ICON_DIR = "2025/07"
ICON_SLUG = "carnet-icon"
ICON_SIZES = (32, 180, 192, 270, 512)


def render_site_icon() -> list[Path]:
    rng = _rng(ICON_SLUG)
    target = UPLOADS_DIR / ICON_DIR
    target.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    master = Image.new("RGB", (512, 512), (72, 84, 58))
    draw = ImageDraw.Draw(master)
    draw.rounded_rectangle([64, 88, 448, 424], radius=18, fill=(238, 232, 214))
    draw.rectangle([64, 88, 104, 424], fill=(158, 122, 76))
    for i in range(6):
        y = 150 + i * 44
        draw.line([(150, y), (150 + rng.randint(180, 260), y)], fill=(150, 148, 138), width=8)

    for size in ICON_SIZES:
        path = target / f"cropped-{ICON_SLUG}-{size}x{size}.png"
        master.resize((size, size), Image.LANCZOS).save(path, "PNG", optimize=True)
        written.append(path)

    ico = HONEYPOT_DIR / "static" / "favicon.ico"
    master.resize((64, 64), Image.LANCZOS).save(
        ico, "ICO", sizes=[(16, 16), (32, 32), (48, 48)])
    written.append(ico)
    return written


def expected_files() -> list[Path]:
    paths: list[Path] = []
    for attachment_id, item in content.MEDIA.items():
        base = UPLOADS_DIR / item["dir"]
        paths.append(base / content.media_filename(attachment_id))
        paths.extend(base / content.media_filename(attachment_id, w, h)
                     for w, h in content.VARIANTS)
    paths.extend(UPLOADS_DIR / ICON_DIR / f"cropped-{ICON_SLUG}-{s}x{s}.png"
                 for s in ICON_SIZES)
    paths.append(HONEYPOT_DIR / "static" / "favicon.ico")
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="report missing files instead of writing them")
    args = parser.parse_args()

    if args.check:
        missing = [p for p in expected_files() if not p.is_file()]
        for path in missing:
            print(f"missing {path.relative_to(ROOT)}")
        print(f"{len(expected_files()) - len(missing)}/{len(expected_files())} present")
        return 1 if missing else 0

    total = 0
    for attachment_id in sorted(content.MEDIA):
        written = render(attachment_id)
        total += sum(p.stat().st_size for p in written)
        print(f"{content.MEDIA[attachment_id]['slug']}: {len(written)} files")
    written = render_site_icon()
    total += sum(p.stat().st_size for p in written)
    print(f"site icon: {len(written)} files")
    print(f"{len(expected_files())} files, {total / 1024:.0f} KiB total")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
