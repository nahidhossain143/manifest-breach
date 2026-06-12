#!/usr/bin/env python3
"""
Phase 3 — Consistency Protocol: Per-Step Forensic Fingerprinting
=================================================================
For every declared edit step in a C2PA manifest, computes a forensic
fingerprint consisting of:
  - Q-table snapshot (SHA-256 of JPEG quantization tables)
  - Histogram delta (per-channel histogram difference from previous step)
  - Noise level estimate (sigma of high-frequency residual)

These fingerprints are stored alongside the manifest's claimed operation
and compared by the verifier in verifier.py.

Usage:
    python protocol/fingerprint.py <image> [--prev <previous-step-image>]

Output (JSON to stdout):
    {
      "file":        "step2_colorgrade.jpg",
      "step":        2,
      "qtable_hash": "a3f9b2c1...",
      "histogram_delta": [0.012, 0.008, 0.015],
      "noise_sigma": 2.34
    }
"""

import sys
import struct
import hashlib
import json
import argparse
import numpy as np
from pathlib import Path

try:
    from PIL import Image
    import cv2
except ImportError as e:
    print(f"❌ Missing: {e}", file=sys.stderr)
    sys.exit(1)


# ─── Q-table fingerprint ──────────────────────────────────────────────────────

def extract_qtables(image_path: Path) -> list[list[int]]:
    """Extract JPEG quantization tables (see 02_qtable_analysis.py)."""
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
        elif i + 4 <= len(data):
            try:
                length = struct.unpack(">H", data[i + 2:i + 4])[0]
            except struct.error:
                break
            i += 2 + length
        else:
            break
    return tables


def qtable_fingerprint(image_path: Path) -> str:
    """SHA-256 hex fingerprint of quantization tables."""
    tables = extract_qtables(image_path)
    if not tables:
        return ""
    flat = bytes(v for t in tables for v in t)
    return hashlib.sha256(flat).hexdigest()


# ─── Histogram delta ──────────────────────────────────────────────────────────

def compute_histogram(image_path: Path, bins: int = 256) -> np.ndarray | None:
    """Compute a per-channel normalized histogram (R, G, B)."""
    try:
        img = cv2.imread(str(image_path))
        if img is None:
            return None
        hist = np.zeros((3, bins), dtype=np.float32)
        for i, ch in enumerate(cv2.split(img)):
            h = cv2.calcHist([ch], [0], None, [bins], [0, 256]).flatten()
            total = h.sum()
            hist[i] = h / total if total > 0 else h
        return hist
    except Exception:
        return None


def histogram_delta(current: np.ndarray | None, previous: np.ndarray | None) -> list[float]:
    """
    L1 distance between current and previous histogram, per channel.
    Returns [delta_R, delta_G, delta_B], or [0, 0, 0] if no previous.
    """
    if current is None:
        return [None, None, None]
    if previous is None:
        return [0.0, 0.0, 0.0]
    deltas = []
    for ch in range(3):
        delta = float(np.sum(np.abs(current[ch] - previous[ch])))
        deltas.append(round(delta, 5))
    return deltas


# ─── Noise level estimate ─────────────────────────────────────────────────────

def estimate_noise(image_path: Path) -> float:
    """
    Estimate sensor/compression noise using the Laplacian high-frequency residual.
    High noise sigma after operations like AI inpainting signals unexpected changes.
    """
    try:
        img = cv2.imread(str(image_path), cv2.IMREAD_GRAYSCALE)
        if img is None:
            return -1.0
        # High-pass Laplacian filter
        lap = cv2.Laplacian(img.astype(np.float64), cv2.CV_64F)
        sigma = lap.std()
        return round(float(sigma), 4)
    except Exception:
        return -1.0


# ─── Master fingerprint ───────────────────────────────────────────────────────

def compute_fingerprint(
    image_path:    Path,
    prev_path:     Path | None = None,
    step_index:    int = 0,
    claimed_op:    str = "",
) -> dict:
    """
    Compute the full forensic fingerprint for one edit step.
    """
    current_hist = compute_histogram(image_path)
    prev_hist    = compute_histogram(prev_path) if prev_path else None

    return {
        "file":             image_path.name,
        "step":             step_index,
        "claimed_operation":claimed_op,
        "qtable_hash":      qtable_fingerprint(image_path),
        "histogram_delta":  histogram_delta(current_hist, prev_hist),
        "noise_sigma":      estimate_noise(image_path),
        "fingerprint_alg":  "sha256+l1hist+laplacian/v1",
    }


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Forensic fingerprint for one edit step")
    parser.add_argument("image",       help="Current step image")
    parser.add_argument("--prev",      help="Previous step image (for histogram delta)", default=None)
    parser.add_argument("--step",      help="Step index (0-based)", type=int, default=0)
    parser.add_argument("--operation", help="Claimed C2PA operation label", default="")
    args = parser.parse_args()

    image_path = Path(args.image)
    prev_path  = Path(args.prev) if args.prev else None

    fp = compute_fingerprint(image_path, prev_path, args.step, args.operation)
    print(json.dumps(fp, indent=2))


if __name__ == "__main__":
    main()
