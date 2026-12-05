#!/usr/bin/env python3
"""Generate Aizu's application icon in Aizome's crisp geometric icon grammar."""

import os
import sys

SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#3B6BE6"/>
      <stop offset="100%" stop-color="#2447B3"/>
    </linearGradient>
  </defs>
  <!-- Crisp Aizome architectural tile with 1pt bevel -->
  <rect x="8" y="8" width="112" height="112" rx="14" fill="url(#bg)" stroke="#172D73" stroke-width="2"/>
  <rect x="10" y="10" width="108" height="108" rx="12" fill="none" stroke="#6E95FF" stroke-opacity="0.45" stroke-width="1.5"/>
  <!-- Outer dashed encryption ring -->
  <circle cx="64" cy="62" r="38" fill="none" stroke="#E8F0FF" stroke-opacity="0.72" stroke-width="3.5" stroke-dasharray="9 6" stroke-linecap="square"/>
  <!-- Crisp speech bubble with geometric tail -->
  <path d="M 36 42 H 92 V 76 H 58 L 42 90 V 76 H 36 Z" fill="#F4F7FF" stroke="#172D73" stroke-width="2" stroke-linejoin="miter"/>
  <!-- Kohaku (amber) signal pulse dot -->
  <rect x="48" y="55" width="8" height="8" fill="#E5A23A"/>
  <rect x="60" y="55" width="8" height="8" fill="#2447B3"/>
  <rect x="72" y="55" width="8" height="8" fill="#2447B3"/>
</svg>
"""


def main() -> None:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "org.aizome.Aizu.svg")
    with open(path, "w", encoding="utf-8") as f:
        f.write(SVG)
    print(f"Wrote {path}")


if __name__ == "__main__":
    main()
