"""
Steganography toolkit: hide a message in a PNG, and detect hidden data.

Hiding (for testing only):
  python3 stego.py hide  cover.png  out.png  "secret text"  [--random --key 1234]
  python3 stego.py reveal out.png  [--random --key 1234]

Detecting (the security part):
  python3 stego.py scan  suspect.png        # runs every check below and prints a verdict

Checks:
  1. Appended data   - bytes hidden after the end of the image (PNG IEND / JPEG FFD9),
                       including signs of a ZIP, EXE or script inside.
  2. Chi-square test - finds messages written into the least significant bits (LSB) in order.
  3. RS analysis     - estimates how much of the image's LSBs were changed, even when the
                       message is scattered randomly with a key.
  4. LSB plane       - saves a picture of the lowest bit so a human can look for patterns.

Only reads files. Never runs, opens or extracts anything it finds.
"""
import sys, argparse, hashlib, struct, re
import numpy as np
from PIL import Image
from scipy.stats import chi2

# ---------------------------------------------------------------- hiding (LSB)
def _bits(data: bytes):
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))

def _order(n, random_order, key):
    if not random_order:
        return np.arange(n)
    rng = np.random.default_rng(int(hashlib.sha256(str(key).encode()).hexdigest(), 16) % (2**32))
    return rng.permutation(n)

def hide(pixels: np.ndarray, payload: bytes, random_order=False, key=0) -> np.ndarray:
    flat = pixels.reshape(-1).copy()
    msg = struct.pack(">I", len(payload)) + payload
    bits = _bits(msg)
    if len(bits) > flat.size:
        raise ValueError("message too big for this image")
    idx = _order(flat.size, random_order, key)[: len(bits)]
    flat[idx] = (flat[idx] & 0xFE) | bits
    return flat.reshape(pixels.shape)

def reveal(pixels: np.ndarray, random_order=False, key=0) -> bytes:
    flat = pixels.reshape(-1)
    idx = _order(flat.size, random_order, key)
    n = struct.unpack(">I", np.packbits(flat[idx[:32]] & 1).tobytes())[0]
    if n > flat.size // 8:
        raise ValueError("no message found")
    return np.packbits(flat[idx[32: 32 + n * 8]] & 1).tobytes()

# ---------------------------------------------------------------- check 1: appended data
SIGNATURES = {b"PK\x03\x04": "ZIP archive", b"MZ": "Windows program (EXE)", b"\x7fELF": "Linux program",
              b"%PDF": "PDF", b"Rar!": "RAR archive", b"<script": "script", b"#!/": "shell script"}

def appended_data(raw: bytes):
    end = None
    if raw.startswith(b"\x89PNG"):
        i = raw.find(b"IEND")
        end = i + 8 if i >= 0 else None
    elif raw.startswith(b"\xff\xd8"):
        i = raw.rfind(b"\xff\xd9")
        end = i + 2 if i >= 0 else None
    if end is None or end >= len(raw):
        return {"extra_bytes": 0, "looks_like": []}
    tail = raw[end:]
    found = [name for sig, name in SIGNATURES.items() if sig in tail[:4096]]
    return {"extra_bytes": len(tail), "looks_like": found}

# ---------------------------------------------------------------- check 2: chi-square
def chi_square_p(channel_values: np.ndarray) -> float:
    """Westfeld & Pfitzmann: LSB embedding makes each pair of values (2k, 2k+1) equally common.
    Returns a p-value: close to 1.0 means 'pairs are evened out' = likely hidden data."""
    h = np.bincount(channel_values, minlength=256).astype(float)
    even, odd = h[0::2], h[1::2]
    exp = (even + odd) / 2
    mask = exp > 4
    if mask.sum() < 2:
        return 0.0
    stat = (((even[mask] - exp[mask]) ** 2) / exp[mask]).sum()
    return float(1 - chi2.cdf(stat, mask.sum() - 1))

def chi_square_start(pixels: np.ndarray, portion=0.05) -> float:
    flat = pixels.reshape(-1)
    return chi_square_p(flat[: max(2000, int(flat.size * portion))])

# ---------------------------------------------------------------- check 3: RS analysis
def _flip(x, kind):
    if kind == 1:   # F1: 0<->1, 2<->3 ...
        return x ^ 1
    return ((x + 1) ^ 1) - 1   # F-1: -1<->0, 1<->2 ...

def _rs_counts(ch: np.ndarray, mask):
    h, w = ch.shape
    w4 = w - w % 4
    g = ch[:, :w4].astype(np.int32).reshape(h, -1, 4).reshape(-1, 4)
    def smooth(a):
        return np.abs(np.diff(a, axis=1)).sum(axis=1)
    base = smooth(g)
    out = {}
    for sign in (1, -1):
        m = np.array(mask) * sign
        gf = g.copy()
        for j in range(4):
            if m[j] == 1: gf[:, j] = _flip(gf[:, j], 1)
            elif m[j] == -1: gf[:, j] = _flip(gf[:, j], -1)
        f = smooth(gf)
        out[sign] = ((f > base).mean(), (f < base).mean())   # (R, S)
    return out

def rs_estimate(ch: np.ndarray) -> float:
    """Fridrich, Goljan & Du (2001). Estimates the share of pixels carrying a message (0 to 1)."""
    mask = [0, 1, 1, 0]
    a = _rs_counts(ch, mask)
    b = _rs_counts(ch ^ 1, mask)
    d0, dm0 = a[1][0] - a[1][1], a[-1][0] - a[-1][1]
    d1, dm1 = b[1][0] - b[1][1], b[-1][0] - b[-1][1]
    A, B, C = 2 * (d1 + d0), (dm0 - dm1 - d1 - 3 * d0), d0 - dm0
    if abs(A) < 1e-12:
        return 0.0
    disc = B * B - 4 * A * C
    if disc < 0:
        return 0.0
    roots = [(-B + s * np.sqrt(disc)) / (2 * A) for s in (1, -1)]
    z = min(roots, key=abs)
    if abs(z - 0.5) < 1e-12:
        return 1.0
    return float(np.clip(z / (z - 0.5), 0, 1))

def rs_image(pixels: np.ndarray) -> float:
    if pixels.ndim == 2:
        return rs_estimate(pixels)
    return float(np.mean([rs_estimate(pixels[:, :, c]) for c in range(pixels.shape[2])]))

# ---------------------------------------------------------------- check 4: LSB picture
def lsb_plane(pixels: np.ndarray, out_path: str):
    plane = (pixels & 1) * 255
    Image.fromarray(plane.astype(np.uint8)).save(out_path)

# ---------------------------------------------------------------- scan
RS_THRESHOLD = 0.10        # whole image (v2; v1 used 0.08 and raised too many false alarms)
CHI_THRESHOLD = 0.95
RS_START_THRESHOLD = 0.15  # v2: the start of the image must ALSO look changed before chi-square counts

def rs_start(pixels: np.ndarray, portion=0.05) -> float:
    rows = max(16, int(pixels.shape[0] * portion) + 1)
    return rs_image(pixels[:rows])

def is_suspicious(rs: float, chi: float, rs_begin: float) -> bool:
    """v2 decision. Chi-square alone fires on smooth areas (sky, plain backgrounds), so it must be
    confirmed by RS analysis on the same first rows."""
    return rs > RS_THRESHOLD or (chi > CHI_THRESHOLD and rs_begin > RS_START_THRESHOLD)

def scan(path: str, save_plane=None):
    raw = open(path, "rb").read()
    img = Image.open(path)
    fmt = img.format
    pixels = np.array(img.convert("RGB"))
    res = {"file": path, "format": fmt, "size": f"{pixels.shape[1]}x{pixels.shape[0]}",
           "appended": appended_data(raw)}
    lossy = fmt == "JPEG"
    res["chi_square_p"] = None if lossy else round(chi_square_start(pixels), 4)
    res["rs_estimate"] = None if lossy else round(rs_image(pixels), 3)
    res["rs_start"] = None if lossy else round(rs_start(pixels), 3)
    flags = []
    if res["appended"]["extra_bytes"] > 0:
        flags.append(f"{res['appended']['extra_bytes']} hidden bytes after the image end"
                     + (f" ({', '.join(res['appended']['looks_like'])})" if res["appended"]["looks_like"] else ""))
    if res["chi_square_p"] is not None and res["chi_square_p"] > CHI_THRESHOLD and res["rs_start"] > RS_START_THRESHOLD:
        flags.append("chi-square + RS: message written in order at the start of the image")
    if res["rs_estimate"] is not None and res["rs_estimate"] > RS_THRESHOLD:
        flags.append(f"RS analysis: about {res['rs_estimate']:.0%} of pixel bits look changed")
    if lossy:
        flags.append("note: JPEG is lossy, so LSB checks don't apply (only appended data was checked)")
    res["verdict"] = "SUSPICIOUS" if any(not f.startswith("note") for f in flags) else "CLEAN"
    res["reasons"] = flags
    if save_plane:
        lsb_plane(pixels, save_plane)
    return res

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("hide"); h.add_argument("cover"); h.add_argument("out"); h.add_argument("message")
    r = sub.add_parser("reveal"); r.add_argument("image")
    s = sub.add_parser("scan"); s.add_argument("image"); s.add_argument("--plane")
    for p in (h, r):
        p.add_argument("--random", action="store_true"); p.add_argument("--key", default="0")
    a = ap.parse_args()
    if a.cmd == "hide":
        px = np.array(Image.open(a.cover).convert("RGB"))
        Image.fromarray(hide(px, a.message.encode(), a.random, a.key)).save(a.out, format="PNG")
        print("saved", a.out)
    elif a.cmd == "reveal":
        px = np.array(Image.open(a.image).convert("RGB"))
        print(reveal(px, a.random, a.key).decode(errors="replace"))
    else:
        import json
        print(json.dumps(scan(a.image, a.plane), indent=1))

if __name__ == "__main__":
    main()
