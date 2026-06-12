# Manifest-Forensic Consistency Protocol (MFCP)
## Protocol Specification v0.1 — TrustStream Research Project

---

## 1. Overview

The **Manifest-Forensic Consistency Protocol (MFCP)** is an extension layer
on top of C2PA that adds a second verification channel: **forensic fingerprints**.

Standard C2PA verification answers:
> "Is the manifest cryptographically intact and is the signer trusted?"

MFCP additionally answers:
> "Do the physical forensic properties of the image **agree with what the manifest claims happened**?"

---

## 2. Motivation

C2PA's cryptographic guarantees are strong but incomplete:

| Guarantee | C2PA Standard | MFCP Extension |
|-----------|:-------------:|:--------------:|
| Manifest not altered after signing | ✅ | ✅ |
| Signer identity verified | ✅ | ✅ |
| Claimed edits forensically plausible | ❌ | ✅ |
| Chain gaps detected by physical evidence | ❌ | ✅ |
| Cross-check independent of manifest trust | ❌ | ✅ |

A valid C2PA manifest can claim "crop only" while the image has actually
been re-encoded through three different codecs. MFCP detects this.

---

## 3. Forensic Fingerprint Schema

For each declared edit step in a C2PA manifest, MFCP stores a
**forensic fingerprint** embedded in a new `truststream.forensic_fingerprint`
assertion.

### 3.1 Assertion Label

```
truststream.forensic_fingerprint
```

### 3.2 Fingerprint Data Fields

```json
{
  "step_index":         1,
  "claimed_operation":  "c2pa.color_adjustments",
  "qtable_hash":        "a3f9b2c1d4e5f6a7",
  "histogram_delta":    [0.023, 0.019, 0.031],
  "noise_sigma":        3.42,
  "fingerprint_alg":    "sha256+l1hist+laplacian/v1",
  "computed_at":        "2024-06-01T10:05:00Z"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `step_index` | int | 0-based index in the edit chain |
| `claimed_operation` | string | The `c2pa.actions` operation label for this step |
| `qtable_hash` | string | SHA-256 (first 16 hex chars) of JPEG quantization tables |
| `histogram_delta` | float[3] | L1 distance of per-channel histogram vs. previous step |
| `noise_sigma` | float | Laplacian residual sigma (noise floor estimate) |
| `fingerprint_alg` | string | Algorithm identifier — must be `sha256+l1hist+laplacian/v1` |
| `computed_at` | ISO 8601 | Timestamp when fingerprint was computed |

### 3.3 Fingerprint Computation (Normative)

```
qtable_hash = SHA-256(concat(JPEG_DQT_table_0, JPEG_DQT_table_1, ...))
              truncated to first 16 hex characters

histogram_delta[ch] = Σ |H_current[ch][k] - H_previous[ch][k]| for k in [0,255]
                      where H is the normalized per-channel histogram

noise_sigma = std(Laplacian(grayscale(image)))
```

### 3.4 Embedding in C2PA Manifest

The fingerprint assertion is added alongside `c2pa.actions` for each step:

```json
{
  "assertions": [
    {
      "label": "c2pa.actions",
      "data": { "actions": [{ "action": "c2pa.color_adjustments", ... }] }
    },
    {
      "label": "truststream.forensic_fingerprint",
      "data": {
        "step_index":        1,
        "claimed_operation": "c2pa.color_adjustments",
        "qtable_hash":       "a3f9b2c1d4e5f6a7",
        "histogram_delta":   [0.023, 0.019, 0.031],
        "noise_sigma":       3.42,
        "fingerprint_alg":   "sha256+l1hist+laplacian/v1",
        "computed_at":       "2024-06-01T10:05:00Z"
      }
    }
  ]
}
```

---

## 4. Operation-to-Expectation Rules (Normative)

The verifier enforces the following rules for each declared operation:

| Operation | Q-tables | Histogram | Noise |
|-----------|----------|-----------|-------|
| `c2pa.opened` | MUST NOT change | MUST NOT change | MUST NOT change |
| `c2pa.cropped` | SHOULD NOT change | MAY change | MAY change |
| `c2pa.color_adjustments` | MUST NOT change | MUST change (Δ > 0.02) | MAY change |
| `c2pa.transcoded` | MUST change | MAY change | SHOULD change |
| `c2pa.resized` | MUST change | MAY change | SHOULD change |
| `c2pa.filtered` | MAY change | MUST change | MAY change |
| `c2pa.published` | MUST change | MAY change | SHOULD change |

Violations trigger a `FORENSIC_INCONSISTENCY` status code in the verifier output.

---

## 5. Verifier Protocol

### 5.1 Inputs
- The final image file with its embedded C2PA manifest
- The sequence of step images (if available, for chain verification)

### 5.2 Procedure

```
FOR each step i in manifest.actions:
  1. Extract declared operation O_i
  2. Extract stored fingerprint F_i from truststream.forensic_fingerprint
  3. Recompute fingerprint F_i' from the step image
  4. Compare F_i == F_i' (exact hash match for qtable_hash)
  5. Check F_i' against expectation_map(O_i)
  6. Report CONSISTENT or FORENSIC_INCONSISTENCY
```

### 5.3 Outputs

```json
{
  "verdict": "CONSISTENT | INCONSISTENT",
  "steps": [
    {
      "step":       1,
      "operation":  "c2pa.color_adjustments",
      "consistent": true,
      "violations": []
    }
  ],
  "overall_trust_score": 0.12
}
```

---

## 6. Security Properties

| Property | Holds? | Notes |
|----------|--------|-------|
| Forensic fingerprints are signed by the manifest signer | ✅ | They are embedded in the signed assertion |
| An attacker can remove the fingerprint assertion | ❌ | Removing it breaks the manifest signature |
| An attacker can precompute a matching fingerprint | Partial | qtable_hash is SHA-256 of public data — but the full fingerprint triplet is harder to forge simultaneously |
| Works without step images (verification at rest) | ✅ | Expectation-map check uses stored fingerprints only |
| Works with step images (re-verification) | ✅ | Recomputes and compares |

---

## 7. Limitations

1. **Lossy forensic signals**: Histogram delta and noise sigma are approximate.
   Minor floating-point differences may cause false positives for borderline operations.
   Thresholds should be calibrated per-camera-model.

2. **Only JPEG**: Current implementation is JPEG-specific (JUMBF containers, DQT markers).
   Extension to PNG, HEIC, and video requires separate fingerprint schemes.

3. **Requires step images for full re-verification**: Without the intermediate step images,
   only the stored fingerprint can be compared, not recomputed.

4. **Not a replacement for C2PA cryptographic verification**: MFCP is additive.
   A forensically consistent image with an invalid certificate is still invalid.

---

## 8. Implementation

- `protocol/fingerprint.py`     — Fingerprint computation
- `protocol/expectation_map.py` — Operation-to-expectation rules
- `protocol/verifier.py`        — Full verification pipeline
- `truststream_extension/`      — c2pa-node extension for embedding fingerprints at signing time
