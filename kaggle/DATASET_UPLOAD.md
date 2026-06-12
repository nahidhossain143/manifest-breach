# Kaggle Dataset Upload Instructions

## Step 1: Install Kaggle CLI

```bash
pip install kaggle
```

Configure with your API credentials from https://www.kaggle.com/settings:

```bash
mkdir -p ~/.kaggle
cp kaggle.json ~/.kaggle/kaggle.json
chmod 600 ~/.kaggle/kaggle.json
```

---

## Step 2: Create the Ground-Truth Dataset

Create a `dataset-metadata.json` file in the corpus directory:

```json
{
  "title":       "TrustStream C2PA Ground-Truth Corpus",
  "id":          "<your-username>/truststream-c2pa-corpus",
  "licenses":    [{"name": "CC0-1.0"}],
  "description": "Ground-truth media corpus for C2PA adversarial security research. Contains original camera RAW, AI-generated, and synthetic media with embedded C2PA manifests."
}
```

Upload:

```bash
kaggle datasets create -p corpus/originals/v1/
```

---

## Step 3: Upload Adversarial Dataset (after Phase 1)

Create `corpus/adversarial/dataset-metadata.json`:

```json
{
  "title":       "TrustStream C2PA Adversarial Dataset",
  "id":          "<your-username>/truststream-c2pa-adversarial",
  "licenses":    [{"name": "CC0-1.0"}],
  "description": "Adversarial variants of the TrustStream corpus: Attack A (stripping), Attack B (forgery), Attack C (splice), Attack D (chain-breaking)."
}
```

Upload:

```bash
kaggle datasets create -p corpus/adversarial/
```

---

## Step 4: Use in Kaggle Notebooks

In each Kaggle notebook, add the dataset as an input:

```python
# In Kaggle notebook settings → Add Data → Your Datasets
# Or via CLI:
# kaggle kernels push (with kernel-metadata.json referencing the dataset)

import os
corpus_dir    = "/kaggle/input/truststream-c2pa-corpus/"
adversarial_dir = "/kaggle/input/truststream-c2pa-adversarial/"
```

---

## Dataset Naming Convention

| Directory | Kaggle Dataset Name |
|-----------|---------------------|
| `corpus/originals/v1/` | `truststream-c2pa-corpus` |
| `corpus/adversarial/attack_a_ffmpeg/` | `truststream-c2pa-adversarial` (subfolder) |
| `corpus/adversarial/attack_a_pil/` | (same dataset, different folder) |
| `corpus/adversarial/attack_c/` | (same dataset, different folder) |
| `corpus/adversarial/attack_d/` | (same dataset, different folder) |

Keep all adversarial variants in **one dataset** to simplify notebook inputs.

---

## Version Control

When adding new attack variants:

```bash
kaggle datasets version -p corpus/adversarial/ -m "Added Attack D chain-breaking variants"
```
