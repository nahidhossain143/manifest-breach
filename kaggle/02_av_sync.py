#!/usr/bin/env python3
"""
Phase 2 — Forensic Pipeline: AV Sync + Temporal Coherence (Video)
==================================================================
Checks video files for:
  1. Audio/video stream timestamp alignment
  2. Frame-hash consistency across claimed unedited segments
  3. Bitrate discontinuity detection at potential splice points

Uses ffprobe for stream metadata and OpenCV for frame analysis.

Usage:
    python kaggle/02_av_sync.py <video_dir>

Output:
    results/av_sync_analysis.csv
"""

import sys
import json
import csv
import subprocess
import hashlib
import argparse
import numpy as np
from pathlib import Path

try:
    import cv2
except ImportError:
    print("❌ opencv-python not installed. Run: pip install opencv-python")
    sys.exit(1)


# ─── FFprobe utilities ────────────────────────────────────────────────────────

def ffprobe_streams(video_path: Path) -> dict:
    """Run ffprobe and return stream metadata as dict."""
    cmd = [
        "ffprobe", "-v", "quiet",
        "-print_format", "json",
        "-show_streams", "-show_format",
        str(video_path)
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return json.loads(result.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return {}


def get_stream(probe: dict, codec_type: str) -> dict | None:
    """Get first stream of given type (audio/video)."""
    for s in probe.get("streams", []):
        if s.get("codec_type") == codec_type:
            return s
    return None


def parse_pts(pts_str: str | None) -> float:
    """Parse pts_time string to float, return -1 on failure."""
    try:
        return float(pts_str) if pts_str else -1.0
    except (ValueError, TypeError):
        return -1.0


# ─── AV timestamp alignment ───────────────────────────────────────────────────

def check_av_sync(probe: dict) -> dict:
    """
    Check audio/video stream start-time alignment.
    Large start-time deltas indicate potential A/V desync from editing.
    """
    video = get_stream(probe, "video")
    audio = get_stream(probe, "audio")

    if not video or not audio:
        return {"av_sync_delta_ms": None, "av_sync_ok": None}

    v_start = parse_pts(video.get("start_time"))
    a_start = parse_pts(audio.get("start_time"))

    if v_start < 0 or a_start < 0:
        return {"av_sync_delta_ms": None, "av_sync_ok": None}

    delta_ms = abs(v_start - a_start) * 1000
    # > 40ms delta is perceptible and suspicious for an "untouched" clip
    return {
        "av_sync_delta_ms": round(delta_ms, 2),
        "av_sync_ok":       delta_ms < 40.0,
    }


# ─── Bitrate discontinuity ────────────────────────────────────────────────────

def detect_bitrate_discontinuity(video_path: Path, window_seconds: float = 2.0) -> dict:
    """
    Detect bitrate discontinuities by analyzing frame sizes over time.
    A sudden spike or drop in local bitrate indicates a splice point.
    """
    cmd = [
        "ffprobe", "-v", "quiet",
        "-select_streams", "v",
        "-show_packets",
        "-print_format", "json",
        str(video_path)
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        data = json.loads(result.stdout)
    except Exception:
        return {"bitrate_discontinuity": None, "max_bitrate_ratio": None}

    packets = data.get("packets", [])
    if len(packets) < 10:
        return {"bitrate_discontinuity": None, "max_bitrate_ratio": None}

    sizes = [int(p.get("size", 0)) for p in packets if p.get("size")]
    if len(sizes) < 10:
        return {"bitrate_discontinuity": None, "max_bitrate_ratio": None}

    # Rolling window analysis: compare adjacent windows
    w = max(5, len(sizes) // 20)
    window_means = [np.mean(sizes[i:i+w]) for i in range(0, len(sizes) - w, w)]

    if len(window_means) < 2:
        return {"bitrate_discontinuity": False, "max_bitrate_ratio": 1.0}

    ratios = [max(a, b) / max(min(a, b), 1) for a, b in zip(window_means[:-1], window_means[1:])]
    max_ratio = max(ratios)

    # Ratio > 3.0 is a strong indicator of a splice point
    return {
        "bitrate_discontinuity": max_ratio > 3.0,
        "max_bitrate_ratio":     round(max_ratio, 2),
    }


# ─── Frame hash consistency ───────────────────────────────────────────────────

def frame_hash_sample(video_path: Path, n_frames: int = 30) -> dict:
    """
    Sample N frames evenly from the video and compute their hash.
    Detects unexpected duplicate frames (loop splice) or hash anomalies.
    """
    cap = cv2.VideoCapture(str(video_path))
    if not cap.isOpened():
        return {"frame_hash_anomaly": None, "duplicate_frames": None}

    total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    if total_frames < n_frames:
        n_frames = total_frames

    step = max(1, total_frames // n_frames)
    hashes = []

    for i in range(0, total_frames, step):
        cap.set(cv2.CAP_PROP_POS_FRAMES, i)
        ret, frame = cap.read()
        if not ret:
            break
        small = cv2.resize(frame, (64, 64))
        h = hashlib.md5(small.tobytes()).hexdigest()
        hashes.append(h)

    cap.release()

    if len(hashes) < 2:
        return {"frame_hash_anomaly": None, "duplicate_frames": None}

    unique_ratio = len(set(hashes)) / len(hashes)
    # Unusually high duplicate rate for a "natural" video segment
    return {
        "frame_hash_anomaly": unique_ratio < 0.85,
        "duplicate_frames":   round(1.0 - unique_ratio, 3),
    }


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Video AV sync and temporal coherence analysis")
    parser.add_argument("video_dir", help="Directory of video files to analyze")
    args = parser.parse_args()

    video_dir    = Path(args.video_dir)
    results_path = Path("results/av_sync_analysis.csv")
    results_path.parent.mkdir(exist_ok=True)

    video_exts = {".mp4", ".mov", ".avi", ".mkv", ".webm"}
    rows = []

    for vid_path in sorted(video_dir.rglob("*")):
        if vid_path.suffix.lower() not in video_exts:
            continue

        print(f"\n[Phase 2/av] Analyzing: {vid_path.name}")

        probe        = ffprobe_streams(vid_path)
        av_sync      = check_av_sync(probe)
        bitrate      = detect_bitrate_discontinuity(vid_path)
        frame_hashes = frame_hash_sample(vid_path)

        # Derive attack type
        name   = vid_path.name
        attack = "genuine"
        for tag in ["ffmpeg", "splice", "attack"]:
            if tag in name.lower():
                attack = tag
                break

        row = {
            "file":                  vid_path.name,
            "attack_type":           attack,
            "av_sync_delta_ms":      av_sync["av_sync_delta_ms"],
            "av_sync_ok":            av_sync["av_sync_ok"],
            "bitrate_discontinuity": bitrate["bitrate_discontinuity"],
            "max_bitrate_ratio":     bitrate["max_bitrate_ratio"],
            "frame_hash_anomaly":    frame_hashes["frame_hash_anomaly"],
            "duplicate_frame_rate":  frame_hashes["duplicate_frames"],
        }
        rows.append(row)

        anomalies = [
            k for k, v in row.items()
            if "ok" in k or "anomaly" in k or "discontinuity" in k
            if v is False or v is True
        ]
        print(f"  AV sync delta: {av_sync['av_sync_delta_ms']} ms | "
              f"Bitrate ratio: {bitrate['max_bitrate_ratio']} | "
              f"Frame dup: {frame_hashes['duplicate_frames']}")

    if not rows:
        print("No video files found.")
        return

    with open(results_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"\n[Phase 2] AV sync analysis complete. Saved → {results_path}")


if __name__ == "__main__":
    main()
