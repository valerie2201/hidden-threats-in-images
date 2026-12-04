# Hidden Threats in Images 🕵️🖼️

**Analyst:** Valerie Ingersin · CompTIA Security+ · Google Cybersecurity Certificate
**Date:** December 2026
**Tools:** Python (NumPy, Pillow, SciPy), C2PA Content Credentials

Images can carry threats you can't see. This project covers two of them:

1. **Steganography:** secret data hidden inside a normal-looking photo. Criminals use it to sneak stolen data out of a company or to hide malware instructions.
2. **AI-generated images:** fake photos used for scams, fake IDs and deepfake fraud. Can we tell where an image came from?

I built a tool for each, tested them, and measured where they work and where they fail.

---

## Key findings

| # | Finding |
|---|---|
| 1 | My detector caught **98.6% of photos** where a message used a quarter of the space, even when it was scattered with a secret key, with **5 false alarms in 69 clean photos (7%)** |
| 2 | Very small messages (2–5% of the space) mostly **got through**. Short secrets are hard to catch. |
| 3 | Files hidden **after the end of an image** (ZIP, script) were caught **20 of 20 times**, with 0 false alarms |
| 4 | A signed **"made by AI" label** was found every time, and the tool spotted when the picture was **changed after signing** |
| 5 | But a **screenshot, re-save, crop or resize removed the AI label 10 of 10 times**. A missing label does **not** mean a photo is real. |
| 6 | Unsigned metadata is easy to fake: I added a fake **"Canon EOS R5"** camera tag to an AI image, and a fake AI note to a real photo |

---

## Part 1: Steganography

### How hiding works
Every pixel colour is a number from 0 to 255. Changing the **last bit** (for example 200 → 201) is invisible to the eye, so a message can be written into those last bits (called "LSB"). I tested two ways:
- **In order:** the message fills pixels from the top of the image.
- **With a key:** the message is scattered randomly. Only someone with the key can find it, so it's harder to detect.

![Lowest-bit planes](lsb_planes.png)

*Your eyes can't see the message, even in the lowest bit. The math can: the RS score jumps from 2% to 28–29%.*

### How detecting works
[`stego.py`](stego.py) runs 4 checks:

| Check | What it catches | How |
|---|---|---|
| **Appended data** | Files glued after the end of the image | Looks for bytes after the PNG `IEND` / JPEG end marker, and for ZIP, EXE or script signatures in them |
| **Chi-square test** | A message written in order | Hiding data evens out pairs of colour values (like 200 and 201). The test measures that evening-out. |
| **RS analysis** | A message scattered with a key | A well-known method (Fridrich et al., 2001) that estimates how much of the image's last bits were changed |
| **LSB picture** | Visual check | Saves the lowest-bit layer as an image for a human to inspect |

### Results (69 clean photos, 828 photos with hidden data)

Share of photos with a hidden message that were caught (version 2):

| Message size (share of space used) | In order | With a key |
|---|---|---|
| 2% | 33% | 12% |
| 5% | 83% | 17% |
| 10% | 81% | 78% |
| 25% | **100%** | **99%** |
| 50% | 100% | 100% |
| 100% | 97% | 97% |

**False alarms:** 5 of 69 clean photos (7%).

### Tuning: version 1 → version 2
Version 1 flagged **17 of 69 clean photos (25%)**. I checked which ones: the chi-square test fired on smooth areas like sky and plain backgrounds, where colour pairs are already even. In version 2, chi-square only counts if RS analysis **also** sees changes in the same area, and the RS limit went from 8% to 10%.

| | V1 | V2 |
|---|---|---|
| False alarms on clean photos | 17 / 69 (25%) | **5 / 69 (7%)** |
| Caught: 10% message with a key | 96% | 78% |
| Caught: 25% message with a key | 99% | 99% |

This is a trade-off: V2 misses some small messages, but it raises 3 times fewer false alarms. Too many false alarms makes analysts ignore the tool.

### Other things I tested
- **Re-saving as JPEG destroyed the hidden message.** That's useful for defenders: re-compressing images at the email gateway breaks this kind of hiding.
- JPEG files can't be checked with LSB tests (JPEG changes pixels when it saves), so the tool only checks them for appended data and says so.

---

## Part 2: AI-generated images

### Why not just use an "AI detector"?
AI-image detectors make mistakes in both directions, and new AI models beat old detectors. So I focused on **provenance**: what the file itself says about where it came from, and whether that can be trusted.

[`provenance.py`](provenance.py) checks 3 things, from strongest to weakest:

| Check | What it is | Can it be faked? |
|---|---|---|
| **C2PA Content Credentials** | A cryptographically signed label. AI tools like Adobe Firefly and OpenAI add one that says "made by AI". | Can't be faked without the signer's key, and edits after signing are detected. But it's **easy to remove**. |
| **AI hints in metadata** | Text that AI tools leave in the file (for example Stable Diffusion's `parameters`) | Yes, anyone can type it |
| **Camera info** | Camera make, model and date | Yes, anyone can type it |

### Results: what happens to the AI label after everyday edits

| Edit | Label still there? | Result |
|---|---|---|
| None (original) | ✅ Yes | "AI label found (signed): made by AI" |
| Pixels changed, label kept | ✅ Yes | ⚠️ "File was changed after signing" (tampering caught) |
| Re-saved as JPEG | ❌ No | "No information. Can't tell" |
| Converted to PNG | ❌ No | "No information. Can't tell" |
| Cropped 5% | ❌ No | "No information. Can't tell" |
| Resized 50% | ❌ No | "No information. Can't tell" |
| Screenshot | ❌ No | "No information. Can't tell" |

Same results on a second labelled sample from the official C2PA test files (10 of 10 removals across both images).

**Faking tests:**
- An AI image with its label removed and a fake "Canon EOS R5" camera tag added → the tool can only say "camera info, not signed, could be fake".
- A real photo with a fake Stable Diffusion note added → "AI hints, not signed, could be fake".

### What this means for a bank 🏦
Deepfake photos and videos are used to open fake accounts and to trick staff into payments. My results show a bank **can't rely on image files alone**:
1. Trust a signed C2PA label when it's there, and flag files that were changed after signing.
2. Treat "no label" as **unknown**, not as real.
3. Never trust camera or AI metadata on its own, because it can be typed in.
4. For identity checks, use **live checks** (a live selfie video with liveness detection, a call-back to a known number) instead of uploaded photos.
5. For payment requests by video or voice, confirm on a second channel the bank already knows.

---

## How to run it

```bash
pip install numpy pillow scipy c2pa-python

# Steganography
python3 stego.py scan samples/hidden_random_key.png        # → SUSPICIOUS
python3 stego.py scan samples/appended_zip.png             # → SUSPICIOUS (ZIP after image end)
python3 stego.py hide  photo.png out.png "test message" --random --key 1234
python3 stego.py reveal out.png --random --key 1234

# AI provenance
python3 provenance.py samples/ai_label_test.jpg            # → AI label found (signed)
python3 provenance.py samples/ai_label_test_tampered.jpg   # → changed after signing
python3 provenance.py samples/ai_label_test_screenshot.png # → no information
```

To repeat the tests: `experiment_stego.py` (needs `pip install scikit-image` for the sample photos) and `experiment_provenance.py`.

## About the test data
- **Photos:** public-domain and CC0 sample images from the [scikit-image](https://scikit-image.org) library (NASA photos, coffee, cat and textures), cut into 69 squares of 256×256 pixels. Hidden messages are random bytes, like an encrypted message would be.
- **AI label:** to test fairly, I signed a public-domain NASA photo with a "made by AI" label using the **public test certificate** from the open-source [c2pa-rs](https://github.com/contentauth/c2pa-rs) project ([`make_ai_label_test.py`](make_ai_label_test.py)). The photo itself is real. What matters here is how the label behaves. The signer is a test certificate, so the tool correctly reports it as **not trusted**. No private keys are stored in this repo.
- **Safety:** the tools only read files. They never run, open or extract what they find, and never fetch anything from the internet.

---

*Research, tests and findings by me. Code written with an AI assistant.*
