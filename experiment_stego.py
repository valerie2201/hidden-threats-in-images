"""Test the steganography detectors on clean images and on images with hidden messages."""
import glob, os, io, json, zipfile, sys
import numpy as np
from PIL import Image
import stego

SRC = sys.argv[1] if len(sys.argv) > 1 else "images_src"
if not glob.glob(os.path.join(SRC, "src_*.png")):
    # first run: save the public-domain / CC0 sample photos that ship with scikit-image
    from skimage import data
    os.makedirs(SRC, exist_ok=True)
    for n in ["astronaut", "coffee", "chelsea", "rocket", "camera", "cat", "hubble_deep_field", "immunohistochemistry",
              "retina", "brick", "grass", "gravel", "moon", "page", "text", "coins"]:
        a = getattr(data, n)()
        if a.ndim == 3 and a.shape[2] > 3: a = a[:, :, :3]
        if a.ndim == 2: a = np.stack([a] * 3, -1)
        if a.dtype != np.uint8:
            a = a.astype(float); a = (255 * (a - a.min()) / (a.max() - a.min())).astype(np.uint8)
        Image.fromarray(a).save(os.path.join(SRC, f"src_{n}.png"))
rng = np.random.default_rng(42)

# 1) clean tiles: 256x256 crops of public-domain sample photos (scikit-image)
tiles = []
for p in sorted(glob.glob(os.path.join(SRC, "src_*.png"))):
    a = np.array(Image.open(p).convert("RGB"))
    for y in range(0, a.shape[0] - 255, 256):
        for x in range(0, a.shape[1] - 255, 256):
            tiles.append((os.path.basename(p)[4:-4], a[y:y + 256, x:x + 256].copy()))
print(len(tiles), "clean tiles")

clean_rs = [stego.rs_image(t) for _, t in tiles]
clean_chi = [stego.chi_square_start(t) for _, t in tiles]
clean_rss = [stego.rs_start(t) for _, t in tiles]

def flagged_v1(rs, chi, rss, th=0.08):
    return rs > th or chi > stego.CHI_THRESHOLD
def flagged_v2(rs, chi, rss, th=stego.RS_THRESHOLD):
    return rs > th or (chi > stego.CHI_THRESHOLD and rss > stego.RS_START_THRESHOLD)

# 2) stego versions
rates = [0.02, 0.05, 0.10, 0.25, 0.50, 1.00]
rows = []
for name, t in tiles:
    cap = t.size // 8 - 4
    for rate in rates:
        n = max(1, int(cap * rate))
        payload = rng.integers(0, 256, n, dtype=np.uint8).tobytes()   # random bytes = encrypted message
        for mode in ("in_order", "random_key"):
            s = stego.hide(t, payload, random_order=(mode == "random_key"), key=7)
            rows.append({"img": name, "rate": rate, "mode": mode,
                         "rs": stego.rs_image(s), "chi": stego.chi_square_start(s), "rss": stego.rs_start(s)})

def evaluate(th, f):
    fp = int(sum(bool(f(r, c, x, th)) for r, c, x in zip(clean_rs, clean_chi, clean_rss)))
    out = {"threshold": th, "false_alarms": fp, "clean_total": len(tiles), "by_rate": {}}
    for mode in ("in_order", "random_key"):
        out["by_rate"][mode] = {}
        for rate in rates:
            sel = [r for r in rows if r["mode"] == mode and r["rate"] == rate]
            out["by_rate"][mode][str(rate)] = round(float(sum(bool(f(r["rs"], r["chi"], r["rss"], th)) for r in sel)) / len(sel), 3)
    return out

thresholds = [round(x, 2) for x in np.arange(0.03, 0.16, 0.01)]
sweep = [evaluate(th, flagged_v2) for th in thresholds]
chosen = stego.RS_THRESHOLD
result = {
    "clean_tiles": len(tiles),
    "clean_rs_max": round(max(clean_rs), 4), "clean_rs_p95": round(float(np.percentile(clean_rs, 95)), 4),
    "clean_rs_mean": round(float(np.mean(clean_rs)), 4),
    "chosen_threshold": chosen, "v1": evaluate(0.08, flagged_v1), "chosen": evaluate(chosen, flagged_v2),
    "sweep": [{"threshold": s["threshold"], "false_alarms": s["false_alarms"],
               "detect_random_5pct": s["by_rate"]["random_key"]["0.05"],
               "detect_random_10pct": s["by_rate"]["random_key"]["0.1"]} for s in sweep],
    "rs_accuracy": {str(rate): round(float(np.mean([r["rs"] for r in rows if r["rate"] == rate and r["mode"] == "random_key"])), 3) for rate in rates},
    "chi_only_detect": {mode: {str(rate): round(float(np.mean([r["chi"] > stego.CHI_THRESHOLD for r in rows if r["mode"] == mode and r["rate"] == rate])), 3) for rate in rates} for mode in ("in_order", "random_key")},
}

# 3) appended data: hide a ZIP and a script after the image end
app = {"tested": 0, "caught": 0}
for i, (name, t) in enumerate(tiles[:20]):
    buf = io.BytesIO(); Image.fromarray(t).save(buf, format="PNG"); raw = buf.getvalue()
    if i % 2 == 0:
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w") as zf: zf.writestr("readme.txt", "harmless test file")
        extra = z.getvalue()
    else:
        extra = b"#!/bin/sh\necho harmless-test\n"
    a = stego.appended_data(raw + extra)
    app["tested"] += 1; app["caught"] += int(a["extra_bytes"] > 0 and len(a["looks_like"]) > 0)
def png_bytes(arr):
    b = io.BytesIO(); Image.fromarray(arr).save(b, format="PNG"); return b.getvalue()
clean_app = sum(stego.appended_data(png_bytes(t))["extra_bytes"] > 0 for _, t in tiles[:20])
app["false_alarms_on_clean"] = int(clean_app)
result["appended"] = app

# 4) does a JPEG re-save destroy a hidden LSB message?
name, t = tiles[0]
s = stego.hide(t, b"meet at the usual place", random_order=False)
buf = io.BytesIO(); Image.fromarray(s).save(buf, format="JPEG", quality=95)
j = np.array(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"))
try:
    out = stego.reveal(j).decode(errors="replace")
    survived = out == "meet at the usual place"
except Exception:
    survived = False
result["jpeg_resave_destroys_message"] = not survived

json.dump(result, open("results_stego.json", "w"), indent=1)
print(json.dumps({k: result[k] for k in ["v1", "clean_tiles", "clean_rs_max", "clean_rs_p95", "clean_rs_mean", "chosen", "rs_accuracy", "chi_only_detect", "appended", "jpeg_resave_destroys_message"]}, indent=1))
print(json.dumps(result["sweep"]))
