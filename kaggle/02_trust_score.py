#!/usr/bin/env python3
"""
Phase 2 — Forensic Pipeline: Manifest-Forensic Disagreement Trust Score
========================================================================
Core contribution: builds a scalar trust score that combines C2PA manifest
claims with all forensic signals to produce a per-image verdict.

    trust_score = f(manifest_claims, forensic_flags)

A high disagreement score flags the image as potentially tampered.

Usage:
    python kaggle/02_trust_score.py <image_dir> --manifest-dir <dir>

Output:
    results/trust_scores.csv   — per-image trust scores and verdicts
"""

import sys
import json
import csv
import argparse
import subprocess
from pathlib import Path

import numpy as np


# ─── Forensic signal weights ──────────────────────────────────────────────────
# These are heuristic starting weights. Tune on the clean-edit set in Phase 4.

WEIGHTS = {
    # Q-table signals
    "double_compressed":      0.35,   # Strong indicator
    "staircase_pattern":      0.15,   # Supporting indicator
    "baseline_mismatch":      0.20,   # High confidence when available

    # EXIF signals
    "gps_time_inconsistent":  0.10,
    "software_inconsistent":  0.10,
    "capture_after_modified": 0.05,

    # AV signals (video only)
    "av_desync":              0.20,
    "bitrate_spike":          0.20,
    "frame_duplicates":       0.10,

    # Manifest-specific
    "operation_mismatch":     0.40,   # Direct manifest contradiction
}

# If a forensic flag disagrees with a manifest claim, add this weight to the score.
# Score ranges from 0.0 (fully consistent) to 1.0 (maximum disagreement).

# Threshold for flagging
SUSPICIOUS_THRESHOLD = 0.4
HIGH_RISK_THRESHOLD  = 0.65


# ─── Load forensic CSVs ───────────────────────────────────────────────────────

def load_csv_by_file(csv_path: Path, key_col: str = "file") -> dict[str, dict]:
    """Load a CSV into a dict keyed by filename."""
    if not csv_path.exists():
        return {}
    result = {}
    with open(csv_path) as f:
        for row in csv.DictReader(f):
            result[row[key_col]] = row
    return result


# ─── Manifest loading ─────────────────────────────────────────────────────────

def load_manifest(manifest_dir: Path | None, image_name: str) -> dict | None:
    if not manifest_dir:
        return None
    # Try both exact name and stem
    for name in [image_name, Path(image_name).stem + ".json"]:
        p = manifest_dir / name
        if p.exists():
            try:
                return json.loads(p.read_text())
            except json.JSONDecodeError:
                return None
    return None


def get_manifest_claimed_ops(manifest: dict | None) -> set[str]:
    """Extract claimed operation types from a manifest."""
    if not manifest:
        return set()
    ops = set()
    for assertion in manifest.get("assertions", []):
        if assertion.get("label") == "c2pa.actions":
            for action in assertion.get("data", {}).get("actions", []):
                ops.add(action.get("action", "").lower())
    return ops


# ─── Disagreement scoring ─────────────────────────────────────────────────────

def compute_disagreement(
    image_name:   str,
    qtable_row:   dict | None,
    exif_row:     dict | None,
    av_row:       dict | None,
    manifest:     dict | None,
) -> dict:
    """
    Compute the manifest-forensic disagreement score.
    Returns a dict with score, contributing signals, and reasoning.
    """
    score = 0.0
    reasons = []
    signals = {}

    manifest_ops = get_manifest_claimed_ops(manifest)

    # ── Q-table signals ──────────────────────────────────────────────────────
    if qtable_row:
        double_compressed = qtable_row.get("double_compressed", "").lower() == "true"
        staircase        = qtable_row.get("staircase_pattern", "").lower() == "true"

        signals["double_compressed"] = double_compressed
        signals["staircase_pattern"] = staircase

        if double_compressed:
            score += WEIGHTS["double_compressed"]
            reasons.append("Q-tables indicate double compression")

            # Disagrees with manifest?
            untouched_ops = {"c2pa.opened", "c2pa.published"}
            if manifest_ops and manifest_ops.issubset(untouched_ops):
                score += WEIGHTS["operation_mismatch"]
                reasons.append("Manifest claims no re-encoding, but Q-tables differ")

        if staircase and not double_compressed:
            score += WEIGHTS["staircase_pattern"]
            reasons.append("Q-table staircase pattern detected")

        if qtable_row.get("baseline_match") == "False":
            score += WEIGHTS["baseline_mismatch"]
            reasons.append("Q-tables differ from camera baseline")

    # ── EXIF signals ─────────────────────────────────────────────────────────
    if exif_row:
        gps_ok       = exif_row.get("gps_vs_capture_time", "").lower()
        software_ok  = exif_row.get("software_consistent", "").lower()
        capture_ok   = exif_row.get("capture_before_mod", "").lower()

        if gps_ok == "false":
            score += WEIGHTS["gps_time_inconsistent"]
            reasons.append("GPS timestamp inconsistent with capture time")
            signals["gps_inconsistent"] = True

        if software_ok == "false":
            score += WEIGHTS["software_inconsistent"]
            reasons.append("EXIF software field contradicts manifest claimed editor")
            signals["software_mismatch"] = True

        if capture_ok == "false":
            score += WEIGHTS["capture_after_modified"]
            reasons.append("Capture time is after modification time (suspicious)")
            signals["time_anomaly"] = True

    # ── AV signals ────────────────────────────────────────────────────────────
    if av_row:
        av_ok     = av_row.get("av_sync_ok", "").lower()
        bit_disc  = av_row.get("bitrate_discontinuity", "").lower()
        frame_dup = av_row.get("frame_hash_anomaly", "").lower()

        if av_ok == "false":
            score += WEIGHTS["av_desync"]
            reasons.append("A/V stream timestamp misalignment detected")
            signals["av_desync"] = True

        if bit_disc == "true":
            score += WEIGHTS["bitrate_spike"]
            reasons.append("Bitrate discontinuity at splice point")
            signals["bitrate_spike"] = True

        if frame_dup == "true":
            score += WEIGHTS["frame_duplicates"]
            reasons.append("Abnormal frame duplication pattern")
            signals["frame_anomaly"] = True

    # ── Manifest operation cross-check ────────────────────────────────────────
    if manifest_ops and qtable_row:
        crop_claimed    = "c2pa.cropped" in manifest_ops
        grade_claimed   = "c2pa.color_adjustments" in manifest_ops
        reencode_claimed= "c2pa.transcoded" in manifest_ops

        double_compressed = signals.get("double_compressed", False)
        staircase         = signals.get("staircase_pattern", False)

        # Crop only: Q-tables should be UNCHANGED
        if crop_claimed and not reencode_claimed and double_compressed:
            score += WEIGHTS["operation_mismatch"] * 0.5
            reasons.append("Manifest claims crop-only, but Q-tables changed (suggests re-encode)")

        # Color grade: histogram should change, Q-tables should NOT
        if grade_claimed and not reencode_claimed and double_compressed:
            score += WEIGHTS["operation_mismatch"] * 0.5
            reasons.append("Manifest claims color-grade, but Q-tables changed unexpectedly")

    # ── Cap score at 1.0 ──────────────────────────────────────────────────────
    score = min(1.0, score)

    if score >= HIGH_RISK_THRESHOLD:
        verdict = "HIGH_RISK"
    elif score >= SUSPICIOUS_THRESHOLD:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CONSISTENT"

    return {
        "disagreement_score": round(score, 4),
        "verdict":            verdict,
        "reasons":            "; ".join(reasons) if reasons else "No anomalies detected",
        "signals":            signals,
    }


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Manifest-forensic trust scoring")
    parser.add_argument("image_dir",     help="Directory of analyzed images")
    parser.add_argument("--manifest-dir",help="Directory of extracted manifest JSON files", default=None)
    args = parser.parse_args()

    image_dir    = Path(args.image_dir)
    manifest_dir = Path(args.manifest_dir) if args.manifest_dir else None

    # Load forensic CSVs
    qtable_data = load_csv_by_file(Path("results/qtable_analysis.csv"))
    exif_data   = load_csv_by_file(Path("results/exif_scores.csv"))
    av_data     = load_csv_by_file(Path("results/av_sync_analysis.csv"))

    results_path = Path("results/trust_scores.csv")

    image_exts = {".jpg", ".jpeg", ".mp4", ".mov", ".webm"}
    rows = []

    for img_path in sorted(image_dir.rglob("*")):
        if img_path.suffix.lower() not in image_exts:
            continue

        name     = img_path.name
        manifest = load_manifest(manifest_dir, name)

        result = compute_disagreement(
            image_name = name,
            qtable_row = qtable_data.get(name),
            exif_row   = exif_data.get(name),
            av_row     = av_data.get(name),
            manifest   = manifest,
        )

        # Attack type from filename
        attack = "genuine"
        for tag in ["ffmpeg", "pil", "screenshot", "format", "forged", "spliced", "chain", "attack"]:
            if tag in name.lower():
                attack = tag
                break

        row = {
            "file":               name,
            "attack_type":        attack,
            "disagreement_score": result["disagreement_score"],
            "verdict":            result["verdict"],
            "reasons":            result["reasons"],
        }
        rows.append(row)

        icon = {"CONSISTENT": "✅", "SUSPICIOUS": "⚠️ ", "HIGH_RISK": "🚨"}.get(result["verdict"], "?")
        print(f"{icon} {name:<50} score={result['disagreement_score']:.3f} [{result['verdict']}]")
        if result["reasons"] != "No anomalies detected":
            print(f"    → {result['reasons'][:100]}")

    if not rows:
        print("No image/video files found.")
        return

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    scores    = [r["disagreement_score"] for r in rows]
    flagged   = sum(1 for r in rows if r["verdict"] != "CONSISTENT")
    high_risk = sum(1 for r in rows if r["verdict"] == "HIGH_RISK")

    print(f"\n{'━'*60}")
    print(f"[Phase 2] Trust Score Summary")
    print(f"  Total files:    {len(rows)}")
    print(f"  Mean score:     {np.mean(scores):.3f}")
    print(f"  Flagged:        {flagged} ({flagged/len(rows)*100:.1f}%)")
    print(f"  High risk:      {high_risk}")
    print(f"\nSaved → {results_path}")
    print(f"\n[Note] Tune WEIGHTS in this file using the clean-edit set (Phase 4.2)")


if __name__ == "__main__":
    main()
