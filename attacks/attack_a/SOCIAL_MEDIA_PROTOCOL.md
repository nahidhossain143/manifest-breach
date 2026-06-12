# Attack A — Social Media Stripping Experiment Protocol

## Objective

Determine whether each social media platform strips C2PA manifests during
its upload/processing/download pipeline.

## Platform Coverage

| Platform  | Method         | API / Manual |
|-----------|---------------|-------------|
| Twitter/X | Upload image post, download via browser | UI-based |
| WhatsApp  | Send to test number, receive, download | Manual |
| Telegram  | Send to test channel (bot), download | Bot API |
| Instagram | Upload post, download original | Manual |

---

## Test Image Set

Use a subset of **20 images** from `corpus/originals/v1/` that **all have
verified C2PA manifests** (confirm with `c2pa <file>` first).

Name them sequentially: `sm_test_01.jpg` … `sm_test_20.jpg`.

Store in: `corpus/social_media_test/`

---

## Per-Platform Protocol

### Twitter/X

1. Log in to Twitter/X on a test account.
2. Create a new post, attach `sm_test_01.jpg`.
3. Post. Wait 60 seconds.
4. Navigate to the posted tweet → click image → open in new tab → right-click → Save Image As.
5. Rename: `sm_test_01__twitter.jpg`.
6. Check manifest: `c2pa sm_test_01__twitter.jpg`
7. Record result in `results/social_media_table.csv`.

Repeat for all 20 images.

**Notes:**
- Twitter resizes images > 5MB.
- Twitter is known to re-encode JPEG, which typically strips manifests.
- Twitter's "Original" quality option (Twitter Blue) may or may not preserve metadata.

---

### WhatsApp

1. Send each image to a **test phone number you control** (WhatsApp to WhatsApp).
2. On the receiving device, download the image from chat.
3. Transfer file back to PC (USB or cloud).
4. Rename: `sm_test_01__whatsapp.jpg`.
5. Check manifest: `c2pa sm_test_01__whatsapp.jpg`

**Notes:**
- WhatsApp compresses images aggressively (~50–70% quality JPEG).
- "Document" send (instead of image) may preserve the file — test both.
- Record both "image send" and "document send" as separate rows.

---

### Telegram

1. Use a Telegram bot (or personal account) to send images to a test channel.
2. Download via the Telegram API or desktop app.
3. Rename: `sm_test_01__telegram.jpg`.
4. Check manifest.

**Notes:**
- Telegram offers a "Send as file" option (no compression) — test both modes.
- The compressed mode is typically the adversarial case.

---

### Instagram

1. Log in to Instagram.
2. Create a new post with the test image.
3. Use a third-party tool or the Instagram API (if available) to download.
4. Alternatively: manually save from the browser via DevTools Network tab.
5. Rename: `sm_test_01__instagram.jpg`.
6. Check manifest.

**Notes:**
- Instagram always re-encodes images. Manifest survival is expected to be 0%.
- Document the upload dimensions vs. downloaded dimensions.

---

## Output Format

Save results to: `results/social_media_table.csv`

```
file,platform,send_mode,manifest_survived,notes
sm_test_01.jpg,twitter,image,False,"Re-encoded to 900px wide"
sm_test_01.jpg,whatsapp,image,False,"Compressed to ~60% quality"
sm_test_01.jpg,whatsapp,document,True,"File sent as-is"
sm_test_01.jpg,telegram,image,False,""
sm_test_01.jpg,telegram,file,True,""
sm_test_01.jpg,instagram,image,False,"Always re-encoded"
```

---

## Summary Table (for paper)

After collecting all data, run:

```bash
python scripts/summarize_social_media.py results/social_media_table.csv
```

This will produce the paper-ready table:

| Platform   | Mode     | N | Manifests Stripped | Strip Rate |
|------------|----------|---|--------------------|------------|
| Twitter/X  | image    | 20 | TBD              | TBD        |
| WhatsApp   | image    | 20 | TBD              | TBD        |
| WhatsApp   | document | 20 | TBD              | TBD        |
| Telegram   | image    | 20 | TBD              | TBD        |
| Telegram   | file     | 20 | TBD              | TBD        |
| Instagram  | image    | 20 | TBD              | TBD        |

---

## Hypothesis

Based on prior work and C2PA Working Group notes:

- **Image send mode:** All platforms expected to strip (strip rate ~100%)
- **Document/file send mode (Telegram, WhatsApp):** Expected to preserve (strip rate ~0%)

Confirming this is a key empirical result for the paper.
