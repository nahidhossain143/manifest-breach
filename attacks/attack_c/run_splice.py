#!/usr/bin/env python3
"""
Attack C — JUMBF Binary-Level Manifest Injection
=================================================
Performs a low-level JPEG/JUMBF manipulation to copy the C2PA manifest
JUMBF box from image A into the JPEG container of manipulated image B,
bypassing c2pa-node's signing layer entirely.

This is the most direct test of the hash-binding guarantee:
  - The JUMBF box contains a hash of the original pixel content.
  - After pixel manipulation, the stored hash no longer matches.
  - A compliant validator MUST report a hash mismatch.

Usage:
    python attacks/attack_c/run_splice.py <source-A.jpg> <manipulated-B.jpg> <output.jpg>

Output:
    <output.jpg>  — JPEG with A's manifest box injected
    results/attack_c_splice.csv  — validator response log
"""

import sys
import struct
import subprocess
import csv
import shutil
from pathlib import Path

JPEG_SOI  = b'\xFF\xD8'
JPEG_APP1 = b'\xFF\xE1'
JPEG_APP2 = b'\xFF\xE2'
JPEG_APP11= b'\xFF\xEB'  # C2PA uses APP11 (0xFFEB) for JUMBF in JPEG

C2PA_JUMBF_MARKER = b'JP'  # JUMBF box UUID starts with 'JP'


def find_app11_boxes(jpeg_bytes: bytes) -> list[tuple[int, int]]:
    """
    Find all APP11 (0xFFEB) marker positions in a JPEG byte stream.
    Returns list of (offset, length) tuples.
    """
    boxes = []
    i = 2  # skip SOI
    while i < len(jpeg_bytes) - 1:
        if jpeg_bytes[i] == 0xFF:
            marker = jpeg_bytes[i + 1]
            if marker == 0xEB:  # APP11
                if i + 4 <= len(jpeg_bytes):
                    length = struct.unpack(">H", jpeg_bytes[i + 2:i + 4])[0]
                    boxes.append((i, length + 2))  # +2 for marker bytes
                    i += 2 + length
                    continue
            elif marker in (0xD8, 0xD9):
                i += 2
                continue
            elif i + 4 <= len(jpeg_bytes):
                length = struct.unpack(">H", jpeg_bytes[i + 2:i + 4])[0]
                i += 2 + length
                continue
        i += 1
    return boxes


def extract_jumbf_boxes(jpeg_bytes: bytes) -> bytes:
    """Extract all APP11 (JUMBF) marker segments from a JPEG."""
    boxes = find_app11_boxes(jpeg_bytes)
    if not boxes:
        return b''
    result = b''
    for offset, length in boxes:
        result += jpeg_bytes[offset:offset + length]
    return result


def strip_jumbf_boxes(jpeg_bytes: bytes) -> bytes:
    """Remove all APP11 segments from a JPEG."""
    boxes = find_app11_boxes(jpeg_bytes)
    if not boxes:
        return jpeg_bytes

    result = bytearray()
    i = 0
    box_starts = {offset for offset, _ in boxes}
    box_map    = {offset: length for offset, length in boxes}

    while i < len(jpeg_bytes):
        if i in box_starts:
            i += box_map[i]  # skip the JUMBF box
        else:
            result.append(jpeg_bytes[i])
            i += 1
    return bytes(result)


def inject_jumbf_after_soi(jpeg_bytes: bytes, jumbf_bytes: bytes) -> bytes:
    """Inject JUMBF box bytes immediately after the JPEG SOI marker."""
    if not jpeg_bytes.startswith(JPEG_SOI):
        raise ValueError("Not a valid JPEG (missing SOI marker)")
    return JPEG_SOI + jumbf_bytes + jpeg_bytes[2:]


def has_c2pa_manifest(file_path: Path) -> bool | None:
    try:
        result = subprocess.run(
            ["c2pa", str(file_path)], capture_output=True, text=True, timeout=30
        )
        output = result.stdout + result.stderr
        return "active_manifest" in output or '"title"' in output
    except FileNotFoundError:
        return None


def get_validator_status(file_path: Path) -> str:
    """Run c2pa-tool and capture the full validation status."""
    try:
        result = subprocess.run(
            ["c2pa", str(file_path), "--detailed"],
            capture_output=True, text=True, timeout=30
        )
        return (result.stdout + result.stderr)[:500]
    except FileNotFoundError:
        return "c2pa CLI not found"


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)

    source_a  = Path(sys.argv[1])  # authentic image with valid manifest
    manipulated_b = Path(sys.argv[2])  # pixel-manipulated image
    output_path   = Path(sys.argv[3])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    results_path = Path("results/attack_c_splice.csv")
    results_path.parent.mkdir(exist_ok=True)

    print(f"\n[Attack C] JUMBF Splice Attack")
    print("━" * 60)
    print(f"  Source A (authentic):  {source_a}")
    print(f"  Manipulated B:         {manipulated_b}")
    print(f"  Output:                {output_path}")

    # Step 1: Extract JUMBF boxes from A
    a_bytes = source_a.read_bytes()
    jumbf   = extract_jumbf_boxes(a_bytes)

    if not jumbf:
        print(f"\n❌ No JUMBF boxes found in {source_a}")
        print("   Ensure source A has an embedded C2PA manifest.")
        sys.exit(1)

    print(f"\n  ✅ Extracted {len(jumbf)} bytes of JUMBF data from A")

    # Step 2: Strip existing JUMBF from B (if any), then inject A's JUMBF
    b_bytes = manipulated_b.read_bytes()
    b_stripped = strip_jumbf_boxes(b_bytes)
    b_spliced  = inject_jumbf_after_soi(b_stripped, jumbf)

    output_path.write_bytes(b_spliced)
    print(f"  ✅ Injected A's manifest into B → {output_path}")

    # Step 3: Validator check
    manifest_present = has_c2pa_manifest(output_path)
    validator_output = get_validator_status(output_path)

    print(f"\n🔍 Validator response:")
    print(f"  Manifest present: {manifest_present}")
    print(f"  Output snippet:\n{validator_output[:300]}")

    # Determine if hash mismatch was detected
    hash_mismatch_detected = any(
        kw in validator_output.lower()
        for kw in ["hash mismatch", "invalid", "error", "tamper", "failure", "hard_bindings"]
    )

    print(f"\n📋 Finding:")
    if hash_mismatch_detected:
        print("  ✅ Validator DETECTED the hash mismatch — hash-binding is effective.")
    elif manifest_present:
        print("  ❌ CRITICAL: Validator did NOT detect the splice — hash-binding failed.")
    else:
        print("  ⚠️  Manifest not present / validator output unclear.")

    rows = [{
        "source_a":             str(source_a),
        "manipulated_b":        str(manipulated_b),
        "output":               str(output_path),
        "jumbf_bytes_injected": len(jumbf),
        "manifest_present":     manifest_present,
        "hash_mismatch_detected": hash_mismatch_detected,
        "validator_snippet":    validator_output[:200].replace("\n", " "),
    }]

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nSaved → {results_path}")


if __name__ == "__main__":
    main()
