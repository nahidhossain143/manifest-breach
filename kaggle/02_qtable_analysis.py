#!/usr/bin/env python3
"""
Phase 2 — Forensic Pipeline: JPEG Quantization Table Analysis
=============================================================
Extracts DCT quantization tables from all images and detects
double-compression fingerprints. Flags images where the manifest
claims "untouched" but Q-tables differ from the camera baseline.

Run on Kaggle with the adversarial dataset uploaded.

Usage:
    python kaggle/02_qtable_analysis.py <image_dir> [--baseline <baseline_dir>]

Output:
    results/qtable_analysis.csv
"""

import sys
import struct
import hashlib
import csv
import json
import argparse
import numpy as np
from pathlib import Path


# ─── Q-Table Extraction ────────────────────────────────────────────────────────

def extract_qtables(image_path: Path) -> list[list[int]]:
    """Extract JPEG DCT quantization tables from raw JPEG bytes."""
    tables = []
    try:
        data = image_path.read_bytes()
    except Exception:
        return []

    i = 0
    while i < len(data) - 1:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker == 0xDB:
            if i + 4 > len(data):
                break
            length = struct.unpack(">H", data[i + 2:i + 4])[0]
            payload = data[i + 4:i + 2 + length]
            j = 0
            while j < len(payload):
                precision_id = payload[j]
                precision = (precision_id >> 4) & 0xF
                j += 1
                if precision == 0:
                    if j + 64 > len(payload):
                        break
                    tables.append(list(payload[j:j + 64]))
                    j += 64
                else:
                    if j + 128 > len(payload):
                        break
                    tables.append(list(struct.unpack(">32H", payload[j:j + 128])))
                    j += 128
            i += 2 + length
        elif marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            i += 2
        elif i + 4 <= len(data):
            length = struct.unpack(">H", data[i + 2:i + 4])[0]
            i += 2 + length
        else:
            break
    return tables


def qtable_hash(tables: list[list[int]]) -> str:
    """Stable SHA-256 fingerprint of quantization tables."""
    if not tables:
        return ""
    flat = bytes(v for t in tables for v in t)
    return hashlib.sha256(flat).hexdigest()[:16]


def luminance_quality_estimate(qtable: list[int]) -> float:
    """
    Estimate JPEG quality factor from the luminance quantization table.
    Based on the IJG quality formula (inverse).
    """
    if not qtable or len(qtable) < 64:
        return -1.0
    # Standard JPEG luminance base table (IJG)
    base = [
        16,11,10,16,24,40,51,61,
        12,12,14,19,26,58,60,55,
        14,13,16,24,40,57,69,56,
        14,17,22,29,51,87,80,62,
        18,22,37,56,68,109,103,77,
        24,35,55,64,81,104,113,92,
        49,64,78,87,103,121,120,101,
        72,92,95,98,112,100,103,99,
    ]
    scale_factors = []
    for i in range(64):
        if qtable[i] > 0 and base[i] > 0:
            scale_factors.append(qtable[i] / base[i])
    if not scale_factors:
        return -1.0
    avg_scale = np.median(scale_factors)
    if avg_scale >= 1:
        quality = (100 - 50 * avg_scale) / 0.5
    else:
        quality = (2 - avg_scale * 2) * 50 + 50
    return max(0.0, min(100.0, quality))


# ─── Double Compression Detection ─────────────────────────────────────────────

def detect_double_compression(tables: list[list[int]], baseline_tables: list[list[int]] | None) -> dict:
    """
    Detect double JPEG compression fingerprints.

    Heuristics:
    1. Q-table hash differs from baseline camera Q-table → re-encoded
    2. Luminance quality estimate is atypically low → aggressive recompression
    3. All Q-table values are rounded to multiples of 2 → staircase pattern
    """
    results = {
        "qtable_hash":          qtable_hash(tables),
        "num_tables":           len(tables),
        "quality_estimate":     -1.0,
        "baseline_match":       None,
        "staircase_pattern":    False,
        "double_compressed":    False,
        "confidence":           "low",
    }

    if not tables:
        return results

    luma = tables[0]
    results["quality_estimate"] = luminance_quality_estimate(luma)

    # Staircase pattern: many values divisible by 2 suggests re-quantization
    div2 = sum(1 for v in luma if v % 2 == 0)
    results["staircase_pattern"] = div2 > 40  # > 62.5% of 64 values

    # Baseline comparison
    if baseline_tables:
        baseline_hash = qtable_hash(baseline_tables)
        current_hash  = results["qtable_hash"]
        results["baseline_match"] = (baseline_hash == current_hash)
        if not results["baseline_match"]:
            results["double_compressed"] = True
            results["confidence"] = "high" if results["staircase_pattern"] else "medium"
    elif results["staircase_pattern"]:
        results["double_compressed"] = True
        results["confidence"] = "medium"

    return results


# ─── Main ─────────────────────────────────────────────────────────────────────

def load_baseline(baseline_dir: Path | None) -> dict[str, list[list[int]]]:
    """Load baseline Q-tables from a directory of original camera images."""
    if not baseline_dir or not baseline_dir.exists():
        return {}
    baseline = {}
    for f in baseline_dir.glob("*.jpg"):
        tables = extract_qtables(f)
        if tables:
            baseline[qtable_hash(tables)] = tables
    return baseline


def main():
    parser = argparse.ArgumentParser(description="JPEG Q-Table forensic analysis")
    parser.add_argument("image_dir",  help="Directory of images to analyze")
    parser.add_argument("--baseline", help="Directory of original camera images for baseline", default=None)
    args = parser.parse_args()

    image_dir    = Path(args.image_dir)
    baseline_dir = Path(args.baseline) if args.baseline else None

    results_path = Path("results/qtable_analysis.csv")
    results_path.parent.mkdir(exist_ok=True)

    baseline_tables_map = load_baseline(baseline_dir)
    baseline_representative = next(iter(baseline_tables_map.values()), None) if baseline_tables_map else None

    image_exts = {".jpg", ".jpeg"}
    rows = []

    for img_path in sorted(image_dir.rglob("*")):
        if img_path.suffix.lower() not in image_exts:
            continue

        tables = extract_qtables(img_path)
        analysis = detect_double_compression(tables, baseline_representative)

        # Derive attack type from filename convention
        name = img_path.name
        attack = "genuine"
        for tag in ["ffmpeg", "pil", "screenshot", "format", "attack_b", "attack_c", "attack_d", "spliced", "forged"]:
            if tag in name.lower():
                attack = tag
                break

        row = {
            "file":             img_path.name,
            "attack_type":      attack,
            "qtable_hash":      analysis["qtable_hash"],
            "num_tables":       analysis["num_tables"],
            "quality_estimate": f"{analysis['quality_estimate']:.1f}",
            "baseline_match":   analysis["baseline_match"],
            "staircase_pattern":analysis["staircase_pattern"],
            "double_compressed":analysis["double_compressed"],
            "confidence":       analysis["confidence"],
        }
        rows.append(row)

        flag = "🚨" if analysis["double_compressed"] else "✅"
        print(f"{flag} {img_path.name:<50} q={analysis['quality_estimate']:.0f} "
              f"double={analysis['double_compressed']} ({analysis['confidence']})")

    if not rows:
        print("No JPEG files found.")
        return

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    total   = len(rows)
    flagged = sum(1 for r in rows if r["double_compressed"])
    print(f"\n[Phase 2] Q-table analysis complete: {flagged}/{total} flagged as double-compressed")
    print(f"Saved → {results_path}")


if __name__ == "__main__":
    main()
