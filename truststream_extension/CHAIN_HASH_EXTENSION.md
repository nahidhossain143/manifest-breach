# TrustStream `chain_hash` Extension Design Document

## Overview

This document proposes extending the existing `truststream.chain_hash` assertion
to optionally embed forensic fingerprints at each edit step.

---

## Current `truststream.chain_hash` Behavior

```json
{
  "label": "truststream.chain_hash",
  "data": {
    "hash":  "<SHA-256 of chain manifest JSON>",
    "alg":   "sha256",
    "steps": ["step_0_hash", "step_1_hash", "step_2_hash"]
  }
}
```

**Current guarantee**: The hash covers the sequence of manifests in the chain.
Any modification to the chain structure (adding/removing a step after signing) 
invalidates the hash.

**Gap**: The hash does not verify whether the **pixel content** at each step
is forensically consistent with the **claimed operation**.

---

## Proposed Extension

### New assertion: `truststream.chain_hash` v2

```json
{
  "label": "truststream.chain_hash",
  "data": {
    "schema_version": "2.0",
    "alg":            "sha256",
    "steps": [
      {
        "step_index":    0,
        "operation":     "c2pa.opened",
        "manifest_hash": "abc123...",
        "forensic": {
          "qtable_hash":      "a3f9b2c1d4e5f6a7",
          "histogram_delta":  [0.0, 0.0, 0.0],
          "noise_sigma":      5.12,
          "fingerprint_alg":  "sha256+l1hist+laplacian/v1"
        }
      },
      {
        "step_index":    1,
        "operation":     "c2pa.color_adjustments",
        "manifest_hash": "def456...",
        "forensic": {
          "qtable_hash":      "a3f9b2c1d4e5f6a7",
          "histogram_delta":  [0.023, 0.019, 0.031],
          "noise_sigma":      5.18,
          "fingerprint_alg":  "sha256+l1hist+laplacian/v1"
        }
      },
      {
        "step_index":    2,
        "operation":     "c2pa.transcoded",
        "manifest_hash": "ghi789...",
        "forensic": {
          "qtable_hash":      "b9c4d5e6f7a8b9c0",
          "histogram_delta":  [0.008, 0.006, 0.009],
          "noise_sigma":      6.34,
          "fingerprint_alg":  "sha256+l1hist+laplacian/v1"
        }
      }
    ],
    "chain_hash": "<SHA-256 of all step manifest_hashes concatenated>"
  }
}
```

---

## Implementation Plan

### Phase 1: Compute fingerprints at signing time (`c2pa-node`)

In `build_chain.js`, after signing each step, compute the forensic
fingerprint using `protocol/fingerprint.py` (via `child_process.execSync`)
and embed it in the `truststream.chain_hash` assertion for that step.

```javascript
import { execSync } from 'child_process';

function computeFingerprint(imagePath, prevPath, stepIndex, operation) {
  const cmd = `python protocol/fingerprint.py ${imagePath} --prev ${prevPath} --step ${stepIndex} --operation ${operation}`;
  const output = execSync(cmd, { encoding: 'utf8' });
  return JSON.parse(output);
}
```

### Phase 2: Verify at read time (`verifier.py`)

When reading a `truststream.chain_hash` v2 assertion:

1. Verify `chain_hash` (existing behavior)
2. For each step with a `forensic` block:
   a. Recompute the fingerprint from the step image (if available)
   b. Compare `qtable_hash` (exact match)
   c. Check forensic delta against `expectation_map.check_step()`

---

## Backward Compatibility

- Schema version `"1.0"` (current): No forensic block — verifier uses cryptographic check only.
- Schema version `"2.0"` (proposed): Forensic block present — verifier applies MFCP rules.
- Verifiers that don't understand `"2.0"` SHOULD treat the assertion as opaque and skip.

---

## PR / Contribution Target

This extension targets the TrustStream `chain_hash` module.

Proposed changes:
1. Update `truststream.chain_hash` assertion schema to v2 (optional `forensic` field)
2. Update `build_chain.js` to compute and embed fingerprints
3. Update verifier to apply MFCP rules when `schema_version == "2.0"`

Alternatively, submit as a **design document** to the C2PA Working Group
for consideration as a registered extension assertion (`truststream.*`).
