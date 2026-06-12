#!/usr/bin/env python3
"""
Attack A — Stripping via FFmpeg Re-encode
=========================================
Re-encodes images/videos using multiple codec and quality combinations,
then checks whether the C2PA manifest survived.

Usage:
    python attacks/attack_a/strip_ffmpeg.py <input_dir> <output_dir>
    python attacks/attack_a/strip_ffmpeg.py corpus/originals/v1 corpus/adversarial/attack_a_ffmpeg

Output:
    results/attack_a_ffmpeg.csv  — columns: [file, codec, quality, manifest_survived]
"""

import sys
import subprocess
import csv
import json
from pathlib import Path
from itertools import product

# ─── Codec/Quality matrix ─────────────────────────────────────────────────────

# (codec, extension, quality_param_name, quality_values)
VIDEO_VARIANTS = [
    ("libx264",  "mp4",  "-crf", [18, 28, 40]),
    ("libx265",  "mp4",  "-crf", [22, 32, 45]),
    ("libvpx-vp9","webm","-crf", [20, 35, 50]),
]

IMAGE_VARIANTS = [
    ("mjpeg", "jpg",  "-q:v", [2, 5, 10]),   # quality 2=high, 31=low
]

# ─── C2PA manifest check ──────────────────────────────────────────────────────

def has_c2pa_manifest(file_path: Path) -> bool:
    """
    Check for C2PA manifest using c2pa-tool CLI.
    Returns True if a manifest is present, False otherwise.
    """
    try:
        result = subprocess.run(
            ["c2pa", str(file_path)],
            capture_output=True, text=True, timeout=30
        )
        output = result.stdout + result.stderr
        # c2pa-tool prints manifest JSON if found; error if not
        return "active_manifest" in output or '"title"' in output
    except FileNotFoundError:
        print("  ⚠️  c2pa CLI not found — manifest check skipped (install: cargo install c2pa-tool)")
        return None
    except subprocess.TimeoutExpired:
        return None


# ─── FFmpeg runner ────────────────────────────────────────────────────────────

def ffmpeg_reencode(input_path: Path, output_path: Path, codec: str,
                    quality_flag: str, quality_val: int) -> bool:
    """Run ffmpeg re-encode. Returns True on success."""
    cmd = [
        "ffmpeg", "-y",
        "-i", str(input_path),
        "-c:v", codec,
        quality_flag, str(quality_val),
        str(output_path)
    ]
    result = subprocess.run(cmd, capture_output=True, timeout=120)
    return result.returncode == 0


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    input_dir  = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)

    results_path = Path("results/attack_a_ffmpeg.csv")
    results_path.parent.mkdir(exist_ok=True)

    image_exts = {".jpg", ".jpeg", ".png", ".webp"}
    video_exts = {".mp4", ".mov", ".avi", ".mkv", ".webm"}

    rows = []

    for input_file in sorted(input_dir.iterdir()):
        suffix = input_file.suffix.lower()

        if suffix in image_exts:
            variants = IMAGE_VARIANTS
        elif suffix in video_exts:
            variants = VIDEO_VARIANTS
        else:
            continue

        print(f"\n[attack_a] Processing: {input_file.name}")

        for codec, ext, qflag, qualities in variants:
            for q in qualities:
                stem = input_file.stem
                out_name = f"{stem}__ffmpeg_{codec}_q{q}.{ext}"
                out_path = output_dir / out_name

                print(f"  → codec={codec} {qflag}={q} → {out_name}")
                success = ffmpeg_reencode(input_file, out_path, codec, qflag, q)

                if not success:
                    print(f"     ❌ ffmpeg failed")
                    manifest_survived = None
                else:
                    manifest_survived = has_c2pa_manifest(out_path)
                    flag = "✅" if manifest_survived else ("❌" if manifest_survived is False else "⚠️")
                    label = "survived" if manifest_survived else ("stripped" if manifest_survived is False else "unknown")
                    print(f"     Manifest: {flag} {label}")

                rows.append({
                    "file":              input_file.name,
                    "codec":             codec,
                    "quality_flag":      qflag,
                    "quality_value":     q,
                    "output":            out_name,
                    "ffmpeg_success":    success,
                    "manifest_survived": manifest_survived,
                })

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    survived = sum(1 for r in rows if r["manifest_survived"] is True)
    stripped = sum(1 for r in rows if r["manifest_survived"] is False)
    total    = len([r for r in rows if r["manifest_survived"] is not None])

    print(f"\n{'━'*60}")
    print(f"[attack_a/ffmpeg] Results: {survived}/{total} manifests survived ({stripped} stripped)")
    print(f"  Saved → {results_path}")


if __name__ == "__main__":
    main()
