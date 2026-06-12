#!/usr/bin/env python3
"""
Attack A — Orchestrator
========================
Runs all four stripping methods sequentially, then aggregates
results into a single summary table.

Usage:
    python attacks/attack_a/run_all.py <corpus_dir>
    python attacks/attack_a/run_all.py corpus/originals/v1

Output:
    results/attack_a_summary.csv  — aggregated stripping rate per method
    results/attack_a_all.csv      — per-image per-variant full results
"""

import sys
import subprocess
import csv
import json
from pathlib import Path
from datetime import datetime

METHODS = [
    {
        "name":   "ffmpeg",
        "script": "attacks/attack_a/strip_ffmpeg.py",
        "outdir": "corpus/adversarial/attack_a_ffmpeg",
        "csv":    "results/attack_a_ffmpeg.csv",
    },
    {
        "name":   "pil_resave",
        "script": "attacks/attack_a/strip_pil.py",
        "outdir": "corpus/adversarial/attack_a_pil",
        "csv":    "results/attack_a_pil.csv",
    },
    {
        "name":   "screenshot",
        "script": "attacks/attack_a/strip_screenshot.py",
        "outdir": "corpus/adversarial/attack_a_screenshot",
        "csv":    "results/attack_a_screenshot.csv",
    },
    {
        "name":   "format_convert",
        "script": "attacks/attack_a/strip_format_convert.py",
        "outdir": "corpus/adversarial/attack_a_format",
        "csv":    "results/attack_a_format_convert.csv",
    },
]


def run_method(method: dict, corpus_dir: str) -> dict:
    """Run a stripping sub-script and return a summary."""
    print(f"\n{'='*60}")
    print(f"[attack_a] Running: {method['name']}")
    print(f"{'='*60}")

    Path(method["outdir"]).mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        ["python", method["script"], corpus_dir, method["outdir"]],
        text=True
    )

    # Parse the output CSV for summary stats
    csv_path = Path(method["csv"])
    if not csv_path.exists():
        return {"method": method["name"], "total": 0, "survived": 0,
                "stripped": 0, "stripping_rate": "N/A"}

    with open(csv_path) as f:
        rows = list(csv.DictReader(f))

    total    = sum(1 for r in rows if r["manifest_survived"] in ("True", "False"))
    survived = sum(1 for r in rows if r["manifest_survived"] == "True")
    stripped = sum(1 for r in rows if r["manifest_survived"] == "False")
    rate     = f"{(stripped / total * 100):.1f}%" if total > 0 else "N/A"

    return {
        "method":         method["name"],
        "total_variants": total,
        "manifests_survived": survived,
        "manifests_stripped": stripped,
        "stripping_rate": rate,
    }


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    corpus_dir = sys.argv[1]
    Path("results").mkdir(exist_ok=True)

    summaries = []
    for method in METHODS:
        summary = run_method(method, corpus_dir)
        summaries.append(summary)

    # Write summary table
    summary_path = Path("results/attack_a_summary.csv")
    with open(summary_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=summaries[0].keys())
        writer.writeheader()
        writer.writerows(summaries)

    print(f"\n{'='*60}")
    print(f"[attack_a] SUMMARY — {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    print(f"{'='*60}")
    print(f"{'Method':<20} {'Total':<8} {'Survived':<10} {'Stripped':<10} {'Strip Rate'}")
    print("-" * 60)
    for s in summaries:
        print(f"{s['method']:<20} {s['total_variants']:<8} "
              f"{s['manifests_survived']:<10} {s['manifests_stripped']:<10} "
              f"{s['stripping_rate']}")

    print(f"\nSaved → {summary_path}")


if __name__ == "__main__":
    main()
