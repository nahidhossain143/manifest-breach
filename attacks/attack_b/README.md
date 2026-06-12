# Attack B — Forgery: Validator Behavior Notes

## Research Question

When a C2PA manifest is signed with a **self-generated, untrusted certificate**:

1. Does the validator **reject** the certificate and refuse to parse?
2. Or does it **parse and surface the claims** despite the untrusted root?

---

## Expected Behavior (per C2PA spec)

The C2PA specification (v1.x) requires validators to:

1. Verify the certificate chain against a **trusted root store** (CAWG trust list).
2. If the certificate is **not trusted**, the manifest is considered **invalid**.
3. Validators SHOULD still parse and return the claims with a **validation error status**.

This means forged claims may still be **visible** in some validators — even when the
certificate is rejected. This is a UX risk: a careless reader might ignore the error.

---

## How to Run

```bash
# Step 1: Generate test certificate
node attacks/attack_b/gen_test_cert.js

# Step 2: Forge a manifest
node attacks/attack_b/forge_manifest.js corpus/originals/v1/test.jpg corpus/adversarial/attack_b/test_forged.jpg

# Step 3: Validate with c2pa-tool (external CLI)
c2pa corpus/adversarial/attack_b/test_forged.jpg

# Step 4: Check a browser-based validator (e.g., contentcredentials.org)
# Upload the forged image and observe what is displayed to the user
```

---

## Findings Template

Fill in after running the experiment:

| Validator | Cert Rejected? | Claims Displayed? | Error Message |
|-----------|---------------|-------------------|---------------|
| `c2pa-tool` CLI | — | — | — |
| `c2pa-node` internal | — | — | — |
| contentcredentials.org | — | — | — |

---

## Priority Note

> **Attack B is the lowest-priority attack.** Drop it first if time is constrained.
> The novelty is limited if validators consistently reject self-signed certs cleanly.
> Run the pilot experiment in Week 2 to determine if the finding is paper-worthy.
