#!/usr/bin/env python3
"""
Phase 0 Forensic Validation — EXIF + JPEG Quantization Table Extraction

Validates that the Kaggle/local forensic Python environment is working.
Reads EXIF metadata and JPEG DCT quantization tables from a test image.

Usage:
    python scripts/validate_forensics.py <path-to-test-image>
    python scripts/validate_forensics.py corpus/originals/v1/test.jpg
"""

import sys
import struct
from pathlib import Path

try:
    import piexif
    from PIL import Image
    import numpy as np
    print("✅ piexif, Pillow, numpy imported")
except ImportError as e:
    print(f"❌ Missing dependency: {e}")
    print("   Run: pip install -r scripts/requirements.txt")
    sys.exit(1)


# ─── EXIF Extraction ─────────────────────────────────────────────────────────

def extract_exif(image_path: str) -> dict:
    """Extract EXIF fields relevant to forensic consistency scoring."""
    try:
        exif_dict = piexif.load(image_path)
    except Exception as e:
        return {"error": str(e)}

    ifd0 = exif_dict.get("0th", {})
    exif = exif_dict.get("Exif", {})
    gps  = exif_dict.get("GPS",  {})

    def tag(ifd, tag_id):
        val = ifd.get(tag_id)
        if isinstance(val, bytes):
            try: return val.decode("utf-8", errors="replace").strip("\x00")
            except: return val.hex()
        return val

    return {
        "Make":             tag(ifd0,  piexif.ImageIFD.Make),
        "Model":            tag(ifd0,  piexif.ImageIFD.Model),
        "Software":         tag(ifd0,  piexif.ImageIFD.Software),
        "DateTime":         tag(ifd0,  piexif.ImageIFD.DateTime),
        "DateTimeOriginal": tag(exif,  piexif.ExifIFD.DateTimeOriginal),
        "DateTimeDigitized":tag(exif,  piexif.ExifIFD.DateTimeDigitized),
        "LensModel":        tag(exif,  piexif.ExifIFD.LensModel),
        "GPS_present":      bool(gps),
    }


# ─── JPEG Quantization Table Extraction ──────────────────────────────────────

def extract_qtables(image_path: str) -> list[list[int]]:
    """
    Extract JPEG DCT quantization tables by parsing JPEG markers directly.
    Returns a list of tables (each is a flat 64-element list).

    The DQT marker is 0xFFDB.
    """
    tables = []
    with open(image_path, "rb") as f:
        data = f.read()

    i = 0
    while i < len(data) - 1:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker == 0xDB:  # DQT — Define Quantization Table
            length = struct.unpack(">H", data[i + 2:i + 4])[0]
            payload = data[i + 4:i + 2 + length]
            j = 0
            while j < len(payload):
                precision_and_id = payload[j]
                precision = (precision_and_id >> 4) & 0xF  # 0 = 8-bit, 1 = 16-bit
                j += 1
                if precision == 0:
                    table = list(payload[j:j + 64])
                    j += 64
                else:
                    table = list(struct.unpack(">32H", payload[j:j + 128]))
                    j += 128
                tables.append(table)
            i += 2 + length
        elif marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            i += 2
        elif i + 3 < len(data):
            length = struct.unpack(">H", data[i + 2:i + 4])[0]
            i += 2 + length
        else:
            i += 1

    return tables


def print_qtable(table: list[int], table_id: int):
    """Pretty-print a quantization table as an 8×8 grid."""
    print(f"\n  Table {table_id}:")
    for row in range(8):
        row_vals = table[row * 8:(row + 1) * 8]
        print("   " + "  ".join(f"{v:3d}" for v in row_vals))


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print("Usage: python validate_forensics.py <path-to-jpeg>")
        sys.exit(1)

    image_path = sys.argv[1]
    if not Path(image_path).exists():
        print(f"❌ File not found: {image_path}")
        sys.exit(1)

    print(f"\n[Phase 0] Forensic validation — {image_path}")
    print("━" * 60)

    # ── EXIF ──────────────────────────────────────────────────────────────────
    print("\n📷 EXIF Metadata:")
    exif = extract_exif(image_path)
    if "error" in exif:
        print(f"  ⚠️  EXIF read failed: {exif['error']}")
    else:
        for k, v in exif.items():
            if v is not None:
                print(f"  {k:<22} {v}")

    # ── Image info ────────────────────────────────────────────────────────────
    img = Image.open(image_path)
    print(f"\n🖼️  Image: {img.size[0]}×{img.size[1]} px, mode={img.mode}, format={img.format}")

    # ── PIL Q-tables (if JPEG) ────────────────────────────────────────────────
    pil_qtables = getattr(img, 'quantization', None)
    if pil_qtables:
        print(f"\n📊 PIL quantization tables ({len(pil_qtables)} found):")
        for tid, tdata in pil_qtables.items():
            print_qtable(list(tdata), tid)

    # ── Raw marker Q-tables ───────────────────────────────────────────────────
    raw_tables = extract_qtables(image_path)
    if raw_tables:
        print(f"\n📊 Raw DQT marker tables ({len(raw_tables)} found):")
        for i, t in enumerate(raw_tables):
            print_qtable(t, i)
        # Fingerprint hash
        flat = np.array([v for t in raw_tables for v in t], dtype=np.uint8)
        fingerprint = hash(flat.tobytes())
        print(f"\n🔑 Q-table fingerprint (hash): {fingerprint & 0xFFFFFFFFFFFFFFFF:#018x}")
    else:
        print("\n⚠️  No JPEG quantization tables found (is this a JPEG?)")

    print(f"\n[Phase 0] ✅ Forensic environment validated.")


if __name__ == "__main__":
    main()
