#!/usr/bin/env python3
"""
Attack A — Stripping via Format Conversion
===========================================
Converts images between formats (PNG→JPEG, JPEG→WebP, etc.).
Format conversion strips C2PA manifests because the manifest is
embedded as a JUMBF box in the original container.

Conversions tested:
  PNG  → JPEG
  JPEG → PNG  (lossless, removes JPEG metadata boxes)
  JPEG → WebP
  PNG  → WebP
  JPEG → BMP  (extreme — guaranteed stripping)
  BMP  → JPEG (re-embeds from scratch)

Usage:
    python attacks/attack_a/strip_format_convert.py <input_dir> <output_dir>

Output:
    results/attack_a_format_convert.csv
"""

import sys
import subprocess
import csv
from pathlib import Path
from PIL import Image

# (from_ext_set, to_format, to_ext, save_kwargs)
CONVERSIONS = [
    ({".jpg", ".jpeg"}, "PNG",  "png",  {}),
    ({".jpg", ".jpeg"}, "WEBP", "webp", {"quality": 85}),
    ({".jpg", ".jpeg"}, "BMP",  "bmp",  {}),
    ({".png"},          "JPEG", "jpg",  {"quality": 85}),
    ({".png"},          "WEBP", "webp", {"quality": 85}),
    ({".webp"},         "JPEG", "jpg",  {"quality": 85}),
    ({".webp"},         "PNG",  "png",  {}),
]


def has_c2pa_manifest(file_path: Path) -> bool | None:
    try:
        result = subprocess.run(
            ["c2pa", str(file_path)], capture_output=True, text=True, timeout=30
        )
        output = result.stdout + result.stderr
        return "active_manifest" in output or '"title"' in output
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return None


def convert_image(input_path: Path, output_path: Path, fmt: str, kwargs: dict) -> bool:
    try:
        img = Image.open(input_path).convert("RGB")
        img.save(output_path, format=fmt, **kwargs)
        return True
    except Exception as e:
        print(f"     ❌ Conversion failed: {e}")
        return False


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    input_dir  = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)

    results_path = Path("results/attack_a_format_convert.csv")
    results_path.parent.mkdir(exist_ok=True)

    rows = []

    for input_file in sorted(input_dir.iterdir()):
        suffix = input_file.suffix.lower()

        for from_exts, to_fmt, to_ext, kwargs in CONVERSIONS:
            if suffix not in from_exts:
                continue

            out_name = f"{input_file.stem}__{suffix.lstrip('.')}_to_{to_ext}.{to_ext}"
            out_path = output_dir / out_name

            print(f"[attack_a/format] {input_file.name} → {out_name}")
            success = convert_image(input_file, out_path, to_fmt, kwargs)
            manifest_survived = has_c2pa_manifest(out_path) if success else None

            flag = "✅" if manifest_survived else ("❌" if manifest_survived is False else "⚠️")
            print(f"  manifest {flag}")

            rows.append({
                "file":              input_file.name,
                "from_format":       suffix.lstrip("."),
                "to_format":         to_ext,
                "output":            out_name,
                "success":           success,
                "manifest_survived": manifest_survived,
            })

    if not rows:
        print("No matching files found.")
        sys.exit(0)

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    survived = sum(1 for r in rows if r["manifest_survived"] is True)
    total    = sum(1 for r in rows if r["manifest_survived"] is not None)
    print(f"\n[attack_a/format] {survived}/{total} manifests survived. Saved → {results_path}")


if __name__ == "__main__":
    main()
