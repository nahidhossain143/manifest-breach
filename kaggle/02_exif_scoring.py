#!/usr/bin/env python3
"""
Phase 2 — Forensic Pipeline: EXIF Consistency Scoring
======================================================
Cross-checks EXIF fields against C2PA manifest claims to detect
inconsistencies that indicate forgery, replay, or chain-breaking.

Produces a per-image flag vector and a scalar consistency score.

Usage:
    python kaggle/02_exif_scoring.py <image_dir> [--manifest-dir <dir>]

Output:
    results/exif_scores.csv
"""

import sys
import json
import csv
import argparse
from pathlib import Path
from datetime import datetime, timezone

try:
    import piexif
    from PIL import Image
    import numpy as np
except ImportError as e:
    print(f"❌ Missing: {e}\n   pip install piexif Pillow numpy")
    sys.exit(1)


# ─── EXIF extraction ──────────────────────────────────────────────────────────

def extract_exif_fields(image_path: Path) -> dict:
    """Extract all forensically relevant EXIF fields."""
    try:
        exif_dict = piexif.load(str(image_path))
    except Exception as e:
        return {"error": str(e)}

    ifd0 = exif_dict.get("0th", {})
    exif = exif_dict.get("Exif", {})
    gps  = exif_dict.get("GPS",  {})

    def tag_str(ifd, tag_id) -> str | None:
        val = ifd.get(tag_id)
        if val is None:
            return None
        if isinstance(val, bytes):
            return val.decode("utf-8", errors="replace").strip("\x00 ")
        if isinstance(val, tuple) and len(val) == 2:
            return f"{val[0]}/{val[1]}"
        return str(val)

    def gps_timestamp_to_dt(gps_dict) -> datetime | None:
        """Convert GPS time fields to a UTC datetime."""
        try:
            date_str = tag_str(gps_dict, piexif.GPSIFD.GPSDateStamp)
            time_val = gps_dict.get(piexif.GPSIFD.GPSTimeStamp)
            if not date_str or not time_val:
                return None
            h = time_val[0][0] // time_val[0][1] if time_val[0][1] else 0
            m = time_val[1][0] // time_val[1][1] if time_val[1][1] else 0
            s = time_val[2][0] // time_val[2][1] if time_val[2][1] else 0
            dt_str = f"{date_str} {h:02d}:{m:02d}:{s:02d}"
            return datetime.strptime(dt_str, "%Y:%m:%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except Exception:
            return None

    def parse_exif_dt(dt_str: str | None) -> datetime | None:
        if not dt_str:
            return None
        for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(dt_str.strip(), fmt)
            except ValueError:
                continue
        return None

    dt_original  = parse_exif_dt(tag_str(exif, piexif.ExifIFD.DateTimeOriginal))
    dt_digitized = parse_exif_dt(tag_str(exif, piexif.ExifIFD.DateTimeDigitized))
    dt_modified  = parse_exif_dt(tag_str(ifd0, piexif.ImageIFD.DateTime))
    gps_dt       = gps_timestamp_to_dt(gps)

    return {
        "make":              tag_str(ifd0, piexif.ImageIFD.Make),
        "model":             tag_str(ifd0, piexif.ImageIFD.Model),
        "software":          tag_str(ifd0, piexif.ImageIFD.Software),
        "dt_original":       dt_original,
        "dt_digitized":      dt_digitized,
        "dt_modified":       dt_modified,
        "gps_dt":            gps_dt,
        "gps_present":       bool(gps),
        "lens_model":        tag_str(exif, piexif.ExifIFD.LensModel),
        "lens_make":         tag_str(exif, piexif.ExifIFD.LensMake),
        "focal_length":      tag_str(exif, piexif.ExifIFD.FocalLength),
    }


# ─── Flag vector computation ──────────────────────────────────────────────────

MAX_GPS_TIME_DELTA_SECONDS = 3600  # 1 hour tolerance

def compute_flag_vector(exif: dict, manifest_claims: dict | None = None) -> dict:
    """
    Compute a binary flag vector for EXIF consistency.

    Flag = True means CONSISTENT (no anomaly).
    Flag = False means INCONSISTENT (anomaly detected).
    Flag = None means NOT ENOUGH DATA to evaluate.
    """
    flags = {}

    # 1. GPS timestamp vs EXIF DateTimeOriginal
    if exif.get("gps_dt") and exif.get("dt_original"):
        delta = abs((exif["gps_dt"] - exif["dt_original"].replace(tzinfo=timezone.utc)).total_seconds())
        flags["gps_vs_capture_time"] = delta < MAX_GPS_TIME_DELTA_SECONDS
    else:
        flags["gps_vs_capture_time"] = None

    # 2. DateTimeOriginal vs DateTimeDigitized (should be within seconds for camera shots)
    if exif.get("dt_original") and exif.get("dt_digitized"):
        delta = abs((exif["dt_original"] - exif["dt_digitized"]).total_seconds())
        flags["capture_vs_digitized"] = delta < 5
    else:
        flags["capture_vs_digitized"] = None

    # 3. DateTimeOriginal should NOT be after DateTime (modification time)
    if exif.get("dt_original") and exif.get("dt_modified"):
        flags["capture_before_modified"] = exif["dt_original"] <= exif["dt_modified"]
    else:
        flags["capture_before_modified"] = None

    # 4. Software field consistency with manifest claimed editor
    if manifest_claims and exif.get("software"):
        claimed_editor = manifest_claims.get("software_agent", "")
        exif_software  = exif["software"].lower()
        claimed_lower  = claimed_editor.lower()
        # Check if key tokens match (e.g., "adobe", "nikon", "lightroom")
        tokens = [t for t in claimed_lower.split() if len(t) > 3]
        flags["software_consistent"] = any(t in exif_software for t in tokens) if tokens else None
    else:
        flags["software_consistent"] = None

    # 5. Camera make/model internal consistency
    if exif.get("make") and exif.get("model"):
        make  = exif["make"].lower()
        model = exif["model"].lower()
        # Model should contain or be consistent with make brand
        brand_tokens = make.split()[0:1]
        flags["make_model_consistent"] = any(t in model for t in brand_tokens) if brand_tokens else True
    else:
        flags["make_model_consistent"] = None

    # 6. Lens model matches camera brand
    if exif.get("make") and exif.get("lens_model"):
        make  = exif["make"].lower()
        lens  = exif["lens_model"].lower()
        brand = make.split()[0] if make.split() else ""
        flags["lens_brand_consistent"] = brand in lens if brand else None
    else:
        flags["lens_brand_consistent"] = None

    return flags


def score_flags(flags: dict) -> float:
    """
    Compute a scalar consistency score from 0.0 (all inconsistent) to 1.0 (all consistent).
    None flags are excluded from scoring.
    """
    evaluable = {k: v for k, v in flags.items() if v is not None}
    if not evaluable:
        return 0.5  # unknown
    consistent = sum(1 for v in evaluable.values() if v)
    return consistent / len(evaluable)


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="EXIF consistency scoring")
    parser.add_argument("image_dir", help="Directory of images to analyze")
    parser.add_argument("--manifest-dir", help="Directory of extracted manifest JSON files", default=None)
    args = parser.parse_args()

    image_dir    = Path(args.image_dir)
    manifest_dir = Path(args.manifest_dir) if args.manifest_dir else None

    results_path = Path("results/exif_scores.csv")
    results_path.parent.mkdir(exist_ok=True)

    rows = []

    for img_path in sorted(image_dir.rglob("*")):
        if img_path.suffix.lower() not in {".jpg", ".jpeg"}:
            continue

        exif = extract_exif_fields(img_path)
        if "error" in exif:
            print(f"⚠️  {img_path.name}: EXIF error — {exif['error']}")
            continue

        # Load manifest claims if available
        manifest_claims = None
        if manifest_dir:
            mf = manifest_dir / f"{img_path.stem}.json"
            if mf.exists():
                manifest_claims = json.loads(mf.read_text())

        flags = compute_flag_vector(exif, manifest_claims)
        score = score_flags(flags)

        # Attack type from filename
        name   = img_path.name
        attack = "genuine"
        for tag in ["ffmpeg", "pil", "screenshot", "format", "forged", "spliced", "chain"]:
            if tag in name.lower():
                attack = tag
                break

        row = {
            "file":                 img_path.name,
            "attack_type":          attack,
            "make":                 exif.get("make") or "",
            "model":                exif.get("model") or "",
            "software":             exif.get("software") or "",
            "gps_vs_capture_time":  flags["gps_vs_capture_time"],
            "capture_vs_digitized": flags["capture_vs_digitized"],
            "capture_before_mod":   flags["capture_before_modified"],
            "software_consistent":  flags["software_consistent"],
            "make_model_consistent":flags["make_model_consistent"],
            "lens_brand_consistent":flags["lens_brand_consistent"],
            "consistency_score":    f"{score:.3f}",
        }
        rows.append(row)

        flag_icon = "✅" if score >= 0.7 else ("⚠️ " if score >= 0.4 else "🚨")
        print(f"{flag_icon} {img_path.name:<50} score={score:.2f} [{attack}]")

    if not rows:
        print("No JPEG files found.")
        return

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    avg_score = np.mean([float(r["consistency_score"]) for r in rows])
    print(f"\n[Phase 2] EXIF scoring complete. Mean consistency: {avg_score:.3f}")
    print(f"Saved → {results_path}")


if __name__ == "__main__":
    main()
