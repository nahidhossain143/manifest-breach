#!/usr/bin/env python3
"""
Phase 3 — Consistency Protocol: Full Verifier
==============================================
Runs the complete Manifest-Forensic Consistency Protocol against
a sequence of step images corresponding to a C2PA edit chain.

For each declared step:
  1. Compute the forensic fingerprint
  2. Compare against the expectation for the claimed operation
  3. Report any violations

Usage:
    python protocol/verifier.py --steps <step1.jpg> <step2.jpg> <step3.jpg> \
                                 --ops <c2pa.cropped> <c2pa.color_adjustments> <c2pa.transcoded>

    python protocol/verifier.py --manifest <manifest.json> --step-dir corpus/adversarial/attack_d/

Output:
    Prints a per-step verification report (JSON + human-readable)
    Writes to results/protocol_verification.csv
"""

import sys
import json
import csv
import argparse
from pathlib import Path

from fingerprint import compute_fingerprint
from expectation_map import check_step, get_expectation


# ─── Manifest parsing ─────────────────────────────────────────────────────────

def extract_steps_from_manifest(manifest_path: Path) -> list[dict]:
    """
    Extract declared edit steps from a C2PA manifest JSON.
    Returns list of { step_index, operation, label } dicts.
    """
    manifest = json.loads(manifest_path.read_text())
    active   = manifest.get("active_manifest", manifest)

    steps = []
    step_index = 0
    for assertion in active.get("assertions", []):
        if assertion.get("label") == "c2pa.actions":
            for action in assertion.get("data", {}).get("actions", []):
                steps.append({
                    "step_index": step_index,
                    "operation":  action.get("action", "unknown"),
                    "when":       action.get("when", ""),
                    "software":   action.get("softwareAgent", ""),
                })
                step_index += 1
    return steps


# ─── Verifier ─────────────────────────────────────────────────────────────────

def verify_chain(
    step_images: list[Path],
    operations:  list[str],
) -> list[dict]:
    """
    Verify each step of an edit chain against forensic expectations.

    Args:
        step_images: Ordered list of step image Paths (step 0 = original, step N = final)
        operations:  Claimed C2PA operation for each step (length = len(step_images) - 1)

    Returns:
        List of per-step verification results.
    """
    results = []

    for i, op in enumerate(operations):
        current = step_images[i + 1] if i + 1 < len(step_images) else None
        prev    = step_images[i]

        if current is None:
            print(f"⚠️  Step {i}: No image file for step {i+1} — skipping")
            continue

        if not current.exists():
            print(f"⚠️  Step {i}: File not found: {current}")
            continue

        # Compute fingerprints
        curr_fp = compute_fingerprint(current, prev, step_index=i+1, claimed_op=op)
        prev_fp = compute_fingerprint(prev, None, step_index=i, claimed_op="")

        qtable_changed   = curr_fp["qtable_hash"] != prev_fp["qtable_hash"]
        histogram_delta  = curr_fp["histogram_delta"]
        noise_before     = prev_fp["noise_sigma"]
        noise_after      = curr_fp["noise_sigma"]

        # Check against expectation
        check = check_step(op, qtable_changed, histogram_delta, noise_before, noise_after)

        result = {
            "step":              i + 1,
            "operation":         op,
            "prev_image":        prev.name,
            "curr_image":        current.name,
            "qtable_prev":       prev_fp["qtable_hash"][:12],
            "qtable_curr":       curr_fp["qtable_hash"][:12],
            "qtable_changed":    qtable_changed,
            "histogram_delta":   curr_fp["histogram_delta"],
            "noise_before":      noise_before,
            "noise_after":       noise_after,
            "consistent":        check["consistent"],
            "violations":        check["violations"],
            "confidence":        check["confidence"],
        }
        results.append(result)

        icon = "✅" if check["consistent"] else "❌"
        print(f"\nStep {i+1}: {op}")
        print(f"  {icon} Consistent: {check['consistent']} (confidence: {check['confidence']})")
        print(f"  Q-table changed:    {qtable_changed}")
        if histogram_delta and all(v is not None for v in histogram_delta):
            print(f"  Histogram Δ:        R={histogram_delta[0]:.4f} G={histogram_delta[1]:.4f} B={histogram_delta[2]:.4f}")
        print(f"  Noise:              {noise_before:.2f} → {noise_after:.2f}")
        for v in check["violations"]:
            print(f"  ⚠️  Violation: {v}")

    return results


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Manifest-Forensic Consistency Verifier")
    parser.add_argument("--steps",   nargs="+", help="Ordered step image files (original first)")
    parser.add_argument("--ops",     nargs="+", help="C2PA operation label for each step transition")
    parser.add_argument("--manifest",            help="Manifest JSON file (alternative to --ops)")
    parser.add_argument("--step-dir",            help="Directory of step images (used with --manifest)")
    args = parser.parse_args()

    print("\n[Phase 3] Manifest-Forensic Consistency Verifier")
    print("━" * 60)

    if args.steps and args.ops:
        step_images = [Path(p) for p in args.steps]
        operations  = args.ops

    elif args.manifest:
        manifest_path = Path(args.manifest)
        steps_meta    = extract_steps_from_manifest(manifest_path)
        operations    = [s["operation"] for s in steps_meta]

        step_dir = Path(args.step_dir) if args.step_dir else manifest_path.parent
        step_files = sorted(step_dir.glob("chain_step*.jpg"))
        step_images = [step_dir / "original.jpg"] + step_files  # original + each step

        print(f"  Manifest: {manifest_path}")
        print(f"  Steps found: {len(operations)}")
        print(f"  Step images: {[p.name for p in step_images]}")
    else:
        parser.print_help()
        sys.exit(1)

    print()
    results = verify_chain(step_images, operations)

    if not results:
        print("No steps to verify.")
        return

    # Summary
    consistent   = sum(1 for r in results if r["consistent"])
    violations   = sum(len(r["violations"]) for r in results)
    total        = len(results)

    print(f"\n{'━'*60}")
    print(f"[Phase 3] Verification Summary")
    print(f"  Steps checked:    {total}")
    print(f"  Consistent:       {consistent}/{total}")
    print(f"  Violations found: {violations}")

    if violations > 0:
        print(f"\n  🚨 Chain integrity QUESTIONABLE — {violations} violation(s) detected")
    else:
        print(f"\n  ✅ Chain appears forensically consistent")

    # Save CSV
    results_path = Path("results/protocol_verification.csv")
    results_path.parent.mkdir(exist_ok=True)

    flat_rows = []
    for r in results:
        flat_rows.append({
            "step":           r["step"],
            "operation":      r["operation"],
            "prev_image":     r["prev_image"],
            "curr_image":     r["curr_image"],
            "qtable_changed": r["qtable_changed"],
            "hist_delta_r":   r["histogram_delta"][0] if r["histogram_delta"] else "",
            "hist_delta_g":   r["histogram_delta"][1] if r["histogram_delta"] else "",
            "hist_delta_b":   r["histogram_delta"][2] if r["histogram_delta"] else "",
            "noise_before":   r["noise_before"],
            "noise_after":    r["noise_after"],
            "consistent":     r["consistent"],
            "violations":     " | ".join(r["violations"]),
            "confidence":     r["confidence"],
        })

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=flat_rows[0].keys())
        writer.writeheader()
        writer.writerows(flat_rows)

    print(f"\nSaved → {results_path}")


if __name__ == "__main__":
    main()
