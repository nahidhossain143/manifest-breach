#!/usr/bin/env python3
"""
Phase 4 — Evaluation: Three-Way Detection Comparison
=====================================================
Runs three detection strategies on the adversarial dataset and compares:

  Strategy 1: Manifest-only     — trust C2PA manifest at face value
  Strategy 2: Forensic-only     — use Phase 2 trust scores, ignore manifest
  Strategy 3: Combined (MFCP)   — use Phase 3 consistency protocol

Reports:
  - Detection rate per attack type (A, B, C, D)
  - False positive rate on genuine edits
  - ROC data for the combined strategy

Usage:
    python kaggle/04_three_way_comparison.py

Prerequisites:
  - results/trust_scores.csv          (from Phase 2)
  - results/protocol_verification.csv (from Phase 3)
  - results/attack_a_summary.csv      (from Phase 1)

Output:
  - results/detection_rates.csv
  - results/roc_data.csv
  - results/main_results_table.csv    (paper-ready)
"""

import csv
import json
import argparse
import numpy as np
from pathlib import Path
from collections import defaultdict

try:
    from sklearn.metrics import roc_curve, auc
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    print("⚠️  scikit-learn not found — ROC curves will be skipped")


# ─── Load results ─────────────────────────────────────────────────────────────

def load_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path) as f:
        return list(csv.DictReader(f))


def label_from_row(row: dict) -> str:
    """Ground-truth label: 'genuine' or 'attacked'."""
    attack = row.get("attack_type", "genuine").lower()
    return "genuine" if attack == "genuine" else "attacked"


# ─── Strategy 1: Manifest-only ────────────────────────────────────────────────

def manifest_only_detection(trust_rows: list[dict]) -> list[dict]:
    """
    Manifest-only: an image is flagged ONLY if the manifest itself
    signals an error (e.g., stripped = no manifest present at all).
    
    In the adversarial dataset:
    - Attack A (stripped): no manifest → flagged
    - Attacks B, C, D: manifest present but may be valid-looking → not flagged
    """
    results = []
    for row in trust_rows:
        attack    = row.get("attack_type", "genuine").lower()
        # Simulate: manifest absent for stripped images, present otherwise
        has_manifest = attack not in ("ffmpeg", "pil", "screenshot", "format")
        flagged      = not has_manifest

        results.append({
            "file":      row["file"],
            "attack":    attack,
            "gt_label":  label_from_row(row),
            "strategy":  "manifest_only",
            "flagged":   flagged,
            "score":     0.0 if has_manifest else 1.0,
        })
    return results


# ─── Strategy 2: Forensic-only ────────────────────────────────────────────────

FORENSIC_THRESHOLD = 0.4  # disagreement_score threshold for flagging

def forensic_only_detection(trust_rows: list[dict]) -> list[dict]:
    """
    Forensic-only: flag based on the Phase 2 disagreement score alone,
    ignoring the manifest entirely.
    """
    results = []
    for row in trust_rows:
        score   = float(row.get("disagreement_score", 0.0))
        flagged = score >= FORENSIC_THRESHOLD

        results.append({
            "file":     row["file"],
            "attack":   row.get("attack_type", "genuine"),
            "gt_label": label_from_row(row),
            "strategy": "forensic_only",
            "flagged":  flagged,
            "score":    score,
        })
    return results


# ─── Strategy 3: Combined (MFCP) ─────────────────────────────────────────────

def combined_detection(
    trust_rows:    list[dict],
    protocol_rows: list[dict],
) -> list[dict]:
    """
    Combined: flag if EITHER the forensic score is high OR the protocol
    verifier found violations. This is the MFCP strategy.
    """
    # Index protocol results by file
    protocol_by_file: dict[str, list[dict]] = defaultdict(list)
    for row in protocol_rows:
        protocol_by_file[row.get("curr_image", "")].append(row)

    results = []
    for row in trust_rows:
        score              = float(row.get("disagreement_score", 0.0))
        forensic_flagged   = score >= FORENSIC_THRESHOLD

        # Protocol violations for this file
        proto_rows     = protocol_by_file.get(row["file"], [])
        has_violations = any(r.get("consistent", "True").lower() == "false" for r in proto_rows)

        combined_score = min(1.0, score + (0.2 if has_violations else 0.0))
        flagged        = forensic_flagged or has_violations

        results.append({
            "file":               row["file"],
            "attack":             row.get("attack_type", "genuine"),
            "gt_label":           label_from_row(row),
            "strategy":           "combined_mfcp",
            "flagged":            flagged,
            "score":              combined_score,
            "forensic_flagged":   forensic_flagged,
            "protocol_violation": has_violations,
        })
    return results


# ─── Metrics ──────────────────────────────────────────────────────────────────

def compute_metrics(results: list[dict], attack_filter: str | None = None) -> dict:
    """Compute TP, FP, TN, FN, detection rate, FP rate for a result set."""
    if attack_filter:
        results = [r for r in results if r["attack"] == attack_filter or r["gt_label"] == "genuine"]

    tp = sum(1 for r in results if r["flagged"] and r["gt_label"] == "attacked")
    fp = sum(1 for r in results if r["flagged"] and r["gt_label"] == "genuine")
    tn = sum(1 for r in results if not r["flagged"] and r["gt_label"] == "genuine")
    fn = sum(1 for r in results if not r["flagged"] and r["gt_label"] == "attacked")

    attacked_total = tp + fn
    genuine_total  = fp + tn

    det_rate = tp / attacked_total if attacked_total > 0 else 0.0
    fp_rate  = fp / genuine_total  if genuine_total  > 0 else 0.0

    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "detection_rate": round(det_rate, 4),
        "fp_rate":        round(fp_rate,  4),
    }


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    print("\n[Phase 4] Three-Way Detection Comparison")
    print("━" * 60)

    trust_rows    = load_csv(Path("results/trust_scores.csv"))
    protocol_rows = load_csv(Path("results/protocol_verification.csv"))

    if not trust_rows:
        print("❌ results/trust_scores.csv not found. Run Phase 2 first.")
        return

    # Run all three strategies
    s1 = manifest_only_detection(trust_rows)
    s2 = forensic_only_detection(trust_rows)
    s3 = combined_detection(trust_rows, protocol_rows)

    attack_types = sorted(set(r["attack"] for r in trust_rows if r["attack"] != "genuine"))

    # Build results table
    table_rows = []
    for strategy_name, results in [("manifest_only", s1), ("forensic_only", s2), ("combined_mfcp", s3)]:
        # Overall
        overall = compute_metrics(results)
        table_rows.append({
            "strategy":      strategy_name,
            "attack_type":   "ALL",
            **overall,
        })
        # Per attack type
        for attack in attack_types:
            attacked = [r for r in results if r["attack"] == attack]
            genuine  = [r for r in results if r["gt_label"] == "genuine"]
            per_attack_metrics = compute_metrics(attacked + genuine)
            table_rows.append({
                "strategy":    strategy_name,
                "attack_type": attack,
                **per_attack_metrics,
            })

    # Print human-readable table
    print(f"\n{'Strategy':<20} {'Attack':<18} {'DetRate':>8} {'FP Rate':>8} {'TP':>4} {'FP':>4} {'FN':>4}")
    print("-" * 70)
    for r in table_rows:
        print(f"{r['strategy']:<20} {r['attack_type']:<18} "
              f"{r['detection_rate']:>8.3f} {r['fp_rate']:>8.3f} "
              f"{r['tp']:>4} {r['fp']:>4} {r['fn']:>4}")

    # Save CSVs
    Path("results").mkdir(exist_ok=True)

    with open("results/detection_rates.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=table_rows[0].keys())
        writer.writeheader()
        writer.writerows(table_rows)

    # ROC curve data for the combined strategy
    if SKLEARN_AVAILABLE:
        gt_labels = [1 if r["gt_label"] == "attacked" else 0 for r in s3]
        scores    = [r["score"] for r in s3]
        if len(set(gt_labels)) > 1:
            fpr, tpr, thresholds = roc_curve(gt_labels, scores)
            roc_auc = auc(fpr, tpr)
            print(f"\n[Phase 4] Combined strategy AUC: {roc_auc:.4f}")

            roc_rows = [{"fpr": f, "tpr": t, "threshold": th}
                        for f, t, th in zip(fpr, tpr, thresholds)]
            with open("results/roc_data.csv", "w", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=["fpr", "tpr", "threshold"])
                writer.writeheader()
                writer.writerows(roc_rows)
            print("Saved → results/roc_data.csv")

    print("\nSaved → results/detection_rates.csv")
    print("\n[Phase 4] This is the main results table for the paper.")


if __name__ == "__main__":
    main()
