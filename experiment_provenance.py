"""How easily is an AI label removed or faked? Runs everyday edits on labelled images and re-checks them.

Usage: python3 experiment_provenance.py <labelled.jpg> [more labelled images...]
Writes results_provenance.json and the test images into ./prov_out/
"""
import sys, os, io, json, shutil
from PIL import Image, PngImagePlugin
import provenance

OUT = "prov_out"
os.makedirs(OUT, exist_ok=True)

def edits(src):
    base = os.path.join(OUT, os.path.splitext(os.path.basename(src))[0])
    im = Image.open(src)
    yield "original", src
    p = base + "_resaved.jpg"; im.convert("RGB").save(p, quality=90); yield "re-saved as JPEG", p
    p = base + "_as.png"; im.convert("RGB").save(p); yield "converted to PNG", p
    p = base + "_cropped.jpg"; w, h = im.size; im.convert("RGB").crop((w // 20, h // 20, w - w // 20, h - h // 20)).save(p, quality=95); yield "cropped 5%", p
    p = base + "_resized.jpg"; im.convert("RGB").resize((im.width // 2, im.height // 2)).save(p, quality=95); yield "resized 50%", p
    # "screenshot": copy only the pixels into a brand-new image
    p = base + "_screenshot.png"; Image.frombytes("RGB", im.size, im.convert("RGB").tobytes()).save(p); yield "screenshot (pixels only)", p
    # tamper: change bytes in the picture data but keep the signed label
    raw = bytearray(open(src, "rb").read())
    pos = len(raw) - 4000
    for i in range(pos, pos + 200):
        raw[i] ^= 0x55
    p = base + "_tampered.jpg"; open(p, "wb").write(raw); yield "pixels changed, label kept", p

rows = []
for src in sys.argv[1:]:
    for name, path in edits(src):
        r = provenance.check(path)
        c = r["c2pa"]
        rows.append({"image": os.path.basename(src), "edit": name,
                     "label_survived": bool(c.get("present")),
                     "ai_label": ", ".join(c.get("ai_label", []) or []) if c.get("present") else "",
                     "tamper_detected": bool(c.get("tampered_after_signing")),
                     "verdict": r["verdict"]})

# faking test 1: a real photo with a fake Stable Diffusion 'parameters' note
real = Image.open(sys.argv[1]).convert("RGB")
meta = PngImagePlugin.PngInfo(); meta.add_text("parameters", "a city at night, Steps: 30, Sampler: Euler a, CFG scale: 7")
p = os.path.join(OUT, "fake_ai_note.png"); real.save(p, pnginfo=meta)
r = provenance.check(p); rows.append({"image": "any photo", "edit": "fake AI note added", "label_survived": False, "ai_label": "", "tamper_detected": False, "verdict": r["verdict"]})
# faking test 2: an AI image given fake camera info
ex = Image.Exif(); ex[0x010F] = "Canon"; ex[0x0110] = "Canon EOS R5"; ex[0x0132] = "2026:11:20 14:03:11"
p = os.path.join(OUT, "fake_camera.jpg"); Image.open(sys.argv[1]).convert("RGB").save(p, exif=ex, quality=95)
r = provenance.check(p); rows.append({"image": os.path.basename(sys.argv[1]), "edit": "label removed + fake camera info", "label_survived": False, "ai_label": "", "tamper_detected": False, "verdict": r["verdict"]})

json.dump(rows, open("results_provenance.json", "w"), indent=1)
for x in rows:
    print(f"{x['image'][:22]:22} | {x['edit']:30} | label kept: {str(x['label_survived']):5} | tamper: {str(x['tamper_detected']):5} | {x['verdict']}")
