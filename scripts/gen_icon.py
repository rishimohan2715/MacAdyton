#!/usr/bin/env python3
"""Generate icon.icns using macOS qlmanage + sips + iconutil."""

import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SVG = """\
<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">
  <defs>
    <linearGradient id="bg" x1="0" y1="1" x2="1" y2="0">
      <stop offset="0" stop-color="#1a1a2e"/>
      <stop offset="1" stop-color="#16213e"/>
    </linearGradient>
    <linearGradient id="tri" x1="0.04" y1="0.65" x2="0.96" y2="0.35">
      <stop offset="0" stop-color="#84cc16"/>
      <stop offset="0.52" stop-color="#2dd4a8"/>
      <stop offset="1" stop-color="#38bdf8"/>
    </linearGradient>
  </defs>
  <rect width="1024" height="1024" rx="228" fill="url(#bg)"/>
  <path d="M512 220 L820 780 H204 Z" fill="none" stroke="url(#tri)"
        stroke-width="64" stroke-linejoin="round"/>
</svg>
"""

ICONSET_ENTRIES = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        svg = tmp / "icon.svg"
        svg.write_text(SVG)

        # Render SVG to 1024px PNG via macOS Quick Look
        subprocess.run(
            ["qlmanage", "-t", "-s", "1024", "-o", str(tmp), str(svg)],
            capture_output=True, check=True,
        )
        big_png = tmp / "icon.svg.png"
        assert big_png.exists(), "qlmanage failed to render SVG"

        iconset = tmp / "MacAdyton.iconset"
        iconset.mkdir()

        for name, size in ICONSET_ENTRIES:
            subprocess.run(
                ["sips", "-z", str(size), str(size),
                 str(big_png), "--out", str(iconset / name)],
                capture_output=True, check=True,
            )

        icns = ROOT / "icon.icns"
        subprocess.run(
            ["iconutil", "-c", "icns", str(iconset), "-o", str(icns)],
            check=True,
        )
        print(f"Generated {icns}")


if __name__ == "__main__":
    main()
