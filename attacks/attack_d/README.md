# Attack D — Chain-Breaking: Findings Log

> **Priority:** Highest — most relevant to the existing `truststream.chain_hash` implementation.

---

## Overview

This attack targets C2PA's provenance chain integrity.
A valid multi-step edit chain is built (crop → color grade → export),
then broken in two ways:

| Sub-attack | Method | Research Question |
|------------|--------|-------------------|
| D-a | Omit step 2 from the manifest | Does the validator detect the gap? |
| D-b | Recompute `truststream.chain_hash` | Can the break be "healed" without the signing key? |

---

## How to Run

```bash
# Step 0: Build the legitimate chain
node attacks/attack_d/build_chain.js corpus/originals/v1/test.jpg corpus/adversarial/attack_d/

# Step 1 (D-a): Omit step 2
node attacks/attack_d/omit_step.js corpus/adversarial/attack_d/ corpus/adversarial/attack_d_omit/

# Step 2 (D-b): Attempt chain hash healing
node attacks/attack_d/recompute_hash.js corpus/adversarial/attack_d/chain_step3_export.jpg

# Validate each output
c2pa corpus/adversarial/attack_d_omit/attack_d_a_step2_omitted.jpg
```

---

## Findings Template

Fill in after running the experiments:

### D-a: Step Omission

| Image | Step Omitted | Validator Response | Gap Detected? | Notes |
|-------|-------------|-------------------|---------------|-------|
| test.jpg | color_grade (step 2) | — | — | — |

**Expected:**
- Validator reports broken ingredient reference → gap detected
- Or: validator silently accepts the shortened chain → **paper-worthy finding**

### D-b: Chain Hash Recomputation

| Hash Type | Algorithm | Keyed? | Recomputed Matches? | Conclusion |
|-----------|-----------|--------|---------------------|-----------|
| truststream.chain_hash | — | — | — | — |
| c2pa.hash (standard) | SHA-256 | No (but embedded in signed claim) | — | Secure |

**Expected:**
- If `truststream.chain_hash` is a bare SHA-256 → vulnerable to healing
- If `truststream.chain_hash` is HMAC-SHA-256 or embedded in signed claim → secure

---

## Threat Model Significance

Chain-breaking is the most realistic attack scenario because:

1. An editor may want to hide a specific processing step (e.g., AI upscaling).
2. They retain access to their own signing key from a later step.
3. They can re-sign the final export with a modified manifest.

The question is whether the **ingredient reference chain** is
cryptographically enforced end-to-end, or whether gaps can be introduced.
