#!/usr/bin/env python3
"""
Attack A — Stripping via PIL Resave
=====================================
Resaves images at varying JPEG quality levels using Pillow,
then checks whether the C2PA manifest survived.

Usage:
    python attacks/attack_a/strip_pil.py <input_dir> <output_dir>

Output:
    results/attack_a_pil.csv  — columns: [file, quality, subsampling, manifest_survived]
"""

import sys
import subprocess
import csv
from pathlib import Path
from PIL import Image

QUALITY_LEVELS = [95, 85, 75, 60, 50, 30]
SUBSAMPLING_MODES = [0, 2]  # 0 = 4:4:4 (higher quality), 2 = 4:2:0 (typical camera)


def has_c2pa_manifest(file_path: Path) -> bool | None:
    try:
        result = subprocess.run(
            ["c2pa", str(file_path)],
            capture_output=True, text=True, timeout=30
        )
        output = result.stdout + result.stderr
        return "active_manifest" in output or '"title"' in output
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return None


def pil_resave(input_path: Path, output_path: Path, quality: int, subsampling: int) -> bool:
    try:
        img = Image.open(input_path).convert("RGB")
        img.save(output_path, format="JPEG", quality=quality, subsampling=subsampling)
        return True
    except Exception as e:
        print(f"     ❌ PIL failed: {e}")
        return False


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    input_dir  = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)

    results_path = Path("results/attack_a_pil.csv")
    results_path.parent.mkdir(exist_ok=True)

    image_exts = {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".tiff"}
    rows = []

    for input_file in sorted(input_dir.iterdir()):
        if input_file.suffix.lower() not in image_exts:
            continue

        print(f"\n[attack_a/pil] Processing: {input_file.name}")

        for q in QUALITY_LEVELS:
            for sub in SUBSAMPLING_MODES:
                out_name = f"{input_file.stem}__pil_q{q}_sub{sub}.jpg"
                out_path = output_dir / out_name

                success = pil_resave(input_file, out_path, q, sub)
                manifest_survived = has_c2pa_manifest(out_path) if success else None

                flag = "✅" if manifest_survived else ("❌" if manifest_survived is False else "⚠️")
                print(f"  → quality={q} subsampling={sub}: manifest {flag}")

                rows.append({
                    "file":              input_file.name,
                    "quality":           q,
                    "subsampling":       sub,
                    "output":            out_name,
                    "pil_success":       success,
                    "manifest_survived": manifest_survived,
                })

    if not rows:
        print("No image files found in input directory.")
        sys.exit(0)

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    survived = sum(1 for r in rows if r["manifest_survived"] is True)
    total    = sum(1 for r in rows if r["manifest_survived"] is not None)
    print(f"\n[attack_a/pil] {survived}/{total} manifests survived. Saved → {results_path}")


if __name__ == "__main__":
    main()
