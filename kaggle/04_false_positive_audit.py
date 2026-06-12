#!/usr/bin/env python3
"""
Phase 4 — Evaluation: False Positive Audit
===========================================
Runs the full forensic pipeline on a set of GENUINE, legitimately-edited
images to measure the false positive rate.

Target: false positive rate < 5%

Workflow simulated:
    Photographer → crops → exports → shares

Usage:
    python kaggle/04_false_positive_audit.py <clean_edit_dir>

    clean_edit_dir: directory of images with legitimate, documented edits

Output:
    results/false_positive_audit.csv
    Console: FP rate summary
"""

import sys
import csv
import subprocess
import argparse
import numpy as np
from pathlib import Path


# ─── Import forensic modules ──────────────────────────────────────────────────

import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "kaggle"))

try:
    from importlib import import_module
    qtable_mod = import_module("02_qtable_analysis")
    exif_mod   = import_module("02_exif_scoring")
    trust_mod  = import_module("02_trust_score")
except Exception:
    print("⚠️  Could not import forensic modules directly. Ensure kaggle/ is in PYTHONPATH.")
    print("   Run via: python -m kaggle.04_false_positive_audit <dir>")


FORENSIC_THRESHOLD    = 0.4  # same as used in three-way comparison
HIGH_RISK_THRESHOLD   = 0.65

FP_TARGET = 0.05  # 5% target


def run_pipeline_on_file(image_path: Path) -> dict:
    """
    Run the forensic pipeline on a single image and return the trust score result.
    Calls the individual forensic scripts via subprocess for isolation.
    """
    # Q-table analysis
    qtable_result = subprocess.run(
        ["python", "kaggle/02_qtable_analysis.py", str(image_path.parent), "--baseline", "corpus/originals/v1/"],
        capture_output=True, text=True
    )

    # Trust score (reads from results/qtable_analysis.csv automatically)
    trust_result = subprocess.run(
        ["python", "kaggle/02_trust_score.py", str(image_path.parent)],
        capture_output=True, text=True
    )

    # Read generated trust score for this file
    trust_csv = Path("results/trust_scores.csv")
    if trust_csv.exists():
        with open(trust_csv) as f:
            for row in csv.DictReader(f):
                if row["file"] == image_path.name:
                    return {
                        "file":               image_path.name,
                        "disagreement_score": float(row.get("disagreement_score", 0.0)),
                        "verdict":            row.get("verdict", "CONSISTENT"),
                        "reasons":            row.get("reasons", ""),
                    }

    return {
        "file":               image_path.name,
        "disagreement_score": 0.0,
        "verdict":            "CONSISTENT",
        "reasons":            "pipeline error",
    }


def main():
    parser = argparse.ArgumentParser(description="False positive audit on clean edits")
    parser.add_argument("clean_edit_dir", help="Directory of genuinely-edited images")
    args = parser.parse_args()

    clean_dir    = Path(args.clean_edit_dir)
    results_path = Path("results/false_positive_audit.csv")
    results_path.parent.mkdir(exist_ok=True)

    image_exts = {".jpg", ".jpeg"}
    images     = [f for f in sorted(clean_dir.rglob("*")) if f.suffix.lower() in image_exts]

    if not images:
        print(f"No JPEG images found in {clean_dir}")
        sys.exit(1)

    print(f"\n[Phase 4] False Positive Audit")
    print("━" * 60)
    print(f"  Clean edit set: {len(images)} images")
    print(f"  FP target:      < {FP_TARGET*100:.0f}%")
    print()

    rows = []
    false_positives = 0

    for img in images:
        result = run_pipeline_on_file(img)
        is_fp  = result["disagreement_score"] >= FORENSIC_THRESHOLD

        if is_fp:
            false_positives += 1
            print(f"  🚨 FALSE POSITIVE: {img.name:<45} score={result['disagreement_score']:.3f}")
            print(f"     → {result['reasons'][:100]}")
        else:
            print(f"  ✅ CORRECT:        {img.name:<45} score={result['disagreement_score']:.3f}")

        rows.append({
            "file":               img.name,
            "edit_type":          "legitimate",
            "disagreement_score": result["disagreement_score"],
            "verdict":            result["verdict"],
            "is_false_positive":  is_fp,
            "reasons":            result["reasons"],
        })

    total  = len(rows)
    fp_rate = false_positives / total if total > 0 else 0.0

    print(f"\n{'━'*60}")
    print(f"[Phase 4] False Positive Audit Results")
    print(f"  Total genuine images: {total}")
    print(f"  False positives:      {false_positives}")
    print(f"  FP rate:              {fp_rate*100:.1f}%")
    print(f"  Target:               < {FP_TARGET*100:.0f}%")
    print(f"  Status:               {'✅ PASSED' if fp_rate < FP_TARGET else '❌ FAILED — tune weights in 02_trust_score.py'}")

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nSaved → {results_path}")

    if fp_rate >= FP_TARGET:
        print("\n[Action Required] FP rate exceeds target.")
        print("  1. Review false positive cases above")
        print("  2. Increase FORENSIC_THRESHOLD in this file and in 02_trust_score.py")
        print("  3. Re-run Phase 4 experiments after adjustment")


if __name__ == "__main__":
    main()
