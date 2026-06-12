<div align="center">

# manifest-breach — C2PA Adversarial Security Research

**Adversarial evaluation of the C2PA content provenance standard with a forensic cross-validation protocol**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![GitHub](https://img.shields.io/badge/GitHub-manifest--breach-black?logo=github)](https://github.com/nahidhossain143/manifest-breach)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org/)
[![Node](https://img.shields.io/badge/Node-18%2B-green)](https://nodejs.org/)
[![Rust](https://img.shields.io/badge/Rust-stable-orange)](https://www.rust-lang.org/)
[![Status](https://img.shields.io/badge/Status-Active%20Research-yellow)]()

</div>

---

## Overview

**manifest-breach** is an adversarial security research project targeting the [C2PA (Coalition for Content Provenance and Authenticity)](https://c2pa.org/) standard — specifically the `truststream.chain_hash` assertion.

C2PA provides cryptographic provenance tracking for media (images, video). This project asks:

> **Can C2PA manifests be stripped, forged, replayed, or chain-broken in practice — and can those attacks be detected by forensic cross-validation alone?**

We implement four attack classes, build a forensic detection pipeline, and propose the **Manifest-Forensic Consistency Protocol (MFCP)** — a second verification layer that checks whether the physical forensic properties of an image agree with what its C2PA manifest claims.

**Target venue:** ICCIT 2025 / ACM Multimedia Forensics Workshop

---

## Research Contributions

| # | Contribution |
|---|-------------|
| 1 | **Attack taxonomy** — Four adversarial attack classes (stripping, forgery, replay/splice, chain-breaking) with open-source implementations |
| 2 | **Forensic detection pipeline** — JPEG Q-table analysis, EXIF consistency scoring, AV sync checking, and a scalar manifest-forensic disagreement trust score |
| 3 | **MFCP protocol** — Per-step forensic fingerprinting embedded in C2PA manifests as a `truststream.forensic_fingerprint` assertion |
| 4 | **Adversarial dataset** — ~200 adversarial image variants across all four attack types |
| 5 | **Three-way evaluation** — Manifest-only vs. forensic-only vs. combined detection, with ROC curves and false positive audit |

---

## Attack Taxonomy

```
┌─────────────────────────────────────────────────────────────────┐
│                     C2PA Manifest                               │
│  ┌────────┐   ┌────────┐   ┌────────┐   ┌────────────────────┐ │
│  │  SIGN  │   │ CLAIM  │   │ CHAIN  │   │  truststream       │ │
│  │  CERT  │   │  FAKE  │   │  HASH  │   │  chain_hash        │ │
│  └───┬────┘   └───┬────┘   └───┬────┘   └────────┬───────────┘ │
│      │             │             │                  │            │
│  Attack B      Attack B      Attack C          Attack D         │
│  (Forgery)     (Forgery)     (Replay)         (Chain-break)     │
└─────────────────────────────────────────────────────────────────┘

Attack A — Stripping:     Strip manifest entirely (ffmpeg, PIL, screenshot, format-convert)
Attack B — Forgery:       Sign fake claims with self-generated certificate
Attack C — Replay/Splice: Detach valid manifest from A, attach to manipulated B
Attack D — Chain-breaking: Omit/recompute steps to hide edits (PRIORITY)
```

### Priority Order (time-constrained)
1. **Attack A** — Stripping *(most tractable)*
2. **Attack D** — Chain-breaking *(directly targets `truststream.chain_hash`)*
3. **Attack C** — Replay / Splice
4. ~~Attack B~~ *(drop first if time-constrained)*

---

## Project Structure

```
truststream/
├── corpus/
│   ├── originals/v1/              # Ground-truth media (add your files here)
│   ├── adversarial/               # Attack variant outputs (generated)
│   └── provenance.json            # Per-file provenance metadata template
│
├── attacks/
│   ├── attack_a/                  # Stripping
│   │   ├── strip_ffmpeg.py        # Re-encode with multiple codecs/quality
│   │   ├── strip_pil.py           # PIL resave at various quality levels
│   │   ├── strip_screenshot.py    # Headless Chromium screenshot
│   │   ├── strip_format_convert.py# PNG→JPEG, JPEG→WebP, etc.
│   │   ├── run_all.py             # Orchestrator — runs all 4 methods
│   │   └── SOCIAL_MEDIA_PROTOCOL.md # Upload/download experiment guide
│   │
│   ├── attack_b/                  # Forgery (lower priority)
│   │   ├── forge_manifest.js      # Craft fake manifest with false metadata
│   │   ├── gen_test_cert.js       # Generate self-signed ES256 certificate
│   │   └── README.md              # Validator behavior findings template
│   │
│   ├── attack_c/                  # Replay / Splice
│   │   ├── detach_manifest.js     # Extract manifest from authentic image A
│   │   ├── reattach_manifest.js   # Reattach to manipulated image B
│   │   └── run_splice.py          # Binary JUMBF-level manifest injection
│   │
│   └── attack_d/                  # Chain-Breaking (PRIORITY)
│       ├── build_chain.js         # Build 3-step chain: crop→grade→export
│       ├── omit_step.js           # D-a: omit step 2 from manifest
│       ├── recompute_hash.js      # D-b: attempt chain hash "healing"
│       └── README.md              # Findings log template
│
├── kaggle/                        # Forensic analysis (Kaggle/Python)
│   ├── 02_qtable_analysis.py      # JPEG quantization table forensics
│   ├── 02_exif_scoring.py         # EXIF consistency flag vector + score
│   ├── 02_av_sync.py              # AV timestamp + bitrate discontinuity
│   ├── 02_trust_score.py          # Manifest-forensic disagreement score
│   ├── 04_three_way_comparison.py # Main evaluation (3 detection strategies)
│   ├── 04_false_positive_audit.py # FP rate audit (<5% target)
│   └── DATASET_UPLOAD.md          # Kaggle dataset upload instructions
│
├── protocol/                      # Manifest-Forensic Consistency Protocol
│   ├── fingerprint.py             # Per-step forensic fingerprint computation
│   ├── expectation_map.py         # Operation→forensic expectation rules
│   ├── verifier.py                # Full verification pipeline
│   └── SPEC.md                    # Protocol specification (2-3 pages)
│
├── truststream_extension/
│   └── CHAIN_HASH_EXTENSION.md    # chain_hash v2 extension design doc
│
├── scripts/
│   ├── validate_c2pa.js           # Phase 0: c2pa-node round-trip test
│   ├── validate_forensics.py      # Phase 0: EXIF + Q-table extraction test
│   └── requirements.txt           # Python dependencies
│
├── results/                       # CSV outputs (generated by scripts)
├── paper/                         # IEEE-format paper draft
├── package.json                   # Node dependencies (c2pa-node)
└── README.md
```

---

## Setup

### Prerequisites

| Tool | Version | Purpose |
|------|---------|---------|
| Python | 3.11+ | Forensic pipeline |
| Node.js | 18+ | C2PA manifest scripting |
| Rust + Cargo | stable | `c2pa-tool` CLI |
| ffmpeg | any | Re-encoding attacks |
| OpenSSL | any | Certificate generation |

### 1. Clone and install Node dependencies

```bash
git clone https://github.com/nahidhossain143/manifest-breach.git
cd manifest-breach
npm install
```

### 2. Install Python dependencies

```bash
pip install -r scripts/requirements.txt
# or with uv:
uv pip install -r scripts/requirements.txt
```

### 3. Install Playwright (for screenshot stripping)

```bash
playwright install chromium
```

### 4. Install Rust and c2pa-tool

```bash
# Windows
winget install Rustlang.Rustup
# Then in a new terminal:
cargo install c2pa-tool
c2pa --version
```

### 5. Generate test certificate (for Attack B & D signing)

```bash
node attacks/attack_b/gen_test_cert.js
```

### 6. Validate the environment

```bash
# Test c2pa-node
node scripts/validate_c2pa.js corpus/originals/v1/test.jpg

# Test forensic pipeline
python scripts/validate_forensics.py corpus/originals/v1/test.jpg
```

---

## Usage

### Phase 1 — Run All Stripping Attacks (Attack A)

```bash
python attacks/attack_a/run_all.py corpus/originals/v1
```

Output: `results/attack_a_summary.csv` — manifest survival rate per method.

### Phase 1 — Run Chain-Breaking Attack (Attack D)

```bash
# Build the 3-step chain
node attacks/attack_d/build_chain.js corpus/originals/v1/photo.jpg corpus/adversarial/attack_d/

# D-a: Omit step 2
node attacks/attack_d/omit_step.js corpus/adversarial/attack_d/ corpus/adversarial/attack_d_omit/

# D-b: Attempt hash healing
node attacks/attack_d/recompute_hash.js corpus/adversarial/attack_d/chain_step3_export.jpg
```

### Phase 1 — Run Replay/Splice Attack (Attack C)

```bash
# Extract manifest from authentic image A
node attacks/attack_c/detach_manifest.js corpus/originals/v1/authentic.jpg attacks/attack_c/manifest_a.json

# Inject A's manifest into manipulated image B (binary JUMBF level)
python attacks/attack_c/run_splice.py corpus/originals/v1/authentic.jpg corpus/adversarial/manipulated.jpg corpus/adversarial/attack_c/spliced.jpg
```

### Phase 2 — Run Forensic Pipeline

```bash
# JPEG Q-table analysis
python kaggle/02_qtable_analysis.py corpus/adversarial/ --baseline corpus/originals/v1/

# EXIF consistency scoring
python kaggle/02_exif_scoring.py corpus/adversarial/

# Manifest-forensic trust score (core contribution)
python kaggle/02_trust_score.py corpus/adversarial/
```

Output: `results/trust_scores.csv` — per-image disagreement score + verdict.

### Phase 3 — Run Protocol Verifier

```bash
python protocol/verifier.py \
  --steps corpus/adversarial/attack_d/chain_step1_crop.jpg \
          corpus/adversarial/attack_d/chain_step2_colorgrade.jpg \
          corpus/adversarial/attack_d/chain_step3_export.jpg \
  --ops c2pa.cropped c2pa.color_adjustments c2pa.transcoded
```

### Phase 4 — Run Evaluation

```bash
# Three-way detection comparison (main paper results)
python kaggle/04_three_way_comparison.py

# False positive audit (<5% target)
python kaggle/04_false_positive_audit.py corpus/originals/v1/
```

---

## Forensic Detection Pipeline

### Trust Score Formula

```python
trust_score = f(manifest_claims, forensic_flags)
# Range: 0.0 (consistent) to 1.0 (maximum disagreement)
```

### Flag Weights (tunable)

| Signal | Weight | Description |
|--------|--------|-------------|
| `double_compressed` | 0.35 | Q-tables indicate re-encoding |
| `operation_mismatch` | 0.40 | Manifest claim contradicts forensic evidence |
| `baseline_mismatch` | 0.20 | Q-tables differ from camera baseline |
| `gps_time_inconsistent` | 0.10 | GPS timestamp vs. EXIF capture time |
| `software_inconsistent` | 0.10 | EXIF software vs. claimed editor |
| `bitrate_spike` | 0.20 | Bitrate discontinuity at splice point (video) |

### Manifest-Forensic Consistency Protocol (MFCP)

For each declared edit step in a C2PA manifest, MFCP checks:

| Declared Operation | Q-tables | Histogram | Outcome if violated |
|--------------------|----------|-----------|---------------------|
| `c2pa.opened` | MUST NOT change | MUST NOT change | `FORENSIC_INCONSISTENCY` |
| `c2pa.cropped` | SHOULD NOT change | may change | `FORENSIC_INCONSISTENCY` |
| `c2pa.color_adjustments` | MUST NOT change | MUST change | `FORENSIC_INCONSISTENCY` |
| `c2pa.transcoded` | MUST change | may change | `FORENSIC_INCONSISTENCY` |

See the full spec: [`protocol/SPEC.md`](protocol/SPEC.md)

---

## Results Structure

All experiment outputs are written to `results/`:

| File | Contents |
|------|----------|
| `results/attack_a_summary.csv` | Manifest survival rate per stripping method |
| `results/social_media_table.csv` | Stripping rate across social platforms |
| `results/qtable_analysis.csv` | Per-image Q-table forensic analysis |
| `results/exif_scores.csv` | Per-image EXIF consistency flag vectors |
| `results/trust_scores.csv` | Per-image manifest-forensic disagreement scores |
| `results/detection_rates.csv` | 3-way detection comparison (paper main table) |
| `results/roc_data.csv` | ROC curve data for the combined strategy |
| `results/false_positive_audit.csv` | FP rate on genuine edits |
| `results/protocol_verification.csv` | Per-step MFCP verifier output |

---

## Tool Stack

### Local (Attacks)
- [`c2pa-rs`](https://github.com/contentauth/c2pa-rs) / [`c2pa-tool`](https://github.com/contentauth/c2pa-tool) — Rust CLI for manifest signing/reading
- [`c2pa-node`](https://github.com/contentauth/c2pa-node) — Node.js bindings for scripted manifest manipulation
- `ffmpeg` — Video re-encoding
- `Pillow` / PIL — Image resave + format conversion
- `Playwright` — Headless browser screenshot stripping

### Kaggle (Forensics)
- `opencv-python` — Image processing, frame analysis
- `piexif` — EXIF read/write
- `scipy` / `numpy` — Signal processing, statistical analysis
- `ffprobe-python` — Video stream metadata
- `scikit-learn` — ROC curves, metrics

---

## Research Timeline

| Phase | Description | Timeline |
|-------|-------------|----------|
| 0 | Environment setup, corpus collection | Week 1 |
| 1 | Attack implementation (A–D) | Weeks 2–4 |
| 2 | Forensic cross-validation pipeline | Weeks 4–6 |
| 3 | Consistency protocol design | Weeks 6–8 |
| 4 | Evaluation + paper writeup | Weeks 8–11 |

---

## Target Publication

- **Primary:** ICCIT 2025
- **Alternate:** ACM Multimedia Forensics Workshop
- **Format:** ~8 pages, IEEE double-column

---

## Ethical Considerations

This research is conducted strictly for defensive security purposes. All attack scripts are designed to:

1. Test the **robustness** of C2PA verification, not to enable media manipulation at scale
2. Be run **only on media you own or have permission to use**
3. Contribute to **improving** content provenance standards, not undermining them

The adversarial dataset will be released alongside the paper for reproducibility.

---

## License

MIT — see [LICENSE](LICENSE)

---

## Author

**Nahid Hossain**
Research Project — TrustStream C2PA Adversarial Security
