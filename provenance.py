"""
AI image provenance checker: what does this file say about where it came from?

  python3 provenance.py photo.jpg

Checks, from strongest to weakest:
  1. C2PA Content Credentials - a signed label some cameras and AI tools (for example Adobe Firefly
     and OpenAI) attach. Says whether the image was AI-generated, and if the file was changed after signing.
  2. AI hints in metadata     - text that AI tools leave in EXIF, XMP or PNG text chunks (unsigned: easy to fake).
  3. Camera info              - camera make, model and date (unsigned: easy to fake).

Important: no label does NOT mean "real". Labels are removed by a screenshot or a re-save.
Only reads the file. Never fetches remote manifests or opens links.
"""
import sys, json, re
from PIL import Image, ExifTags

AI_SOURCE_TYPES = {
    "trainedAlgorithmicMedia": "made by AI",
    "compositeWithTrainedAlgorithmicMedia": "edited with AI",
    "algorithmicMedia": "made by a computer program",
    "compositeSynthetic": "mix of real and synthetic parts",
}
AI_WORDS = re.compile(r"(stable diffusion|midjourney|dall[-·]?e|firefly|chatgpt|openai|imagen|gemini|flux|comfyui|"
                      r"automatic1111|novelai|leonardo\.ai|trainedalgorithmicmedia|negative prompt|sampler:|cfg scale)", re.I)

def check_c2pa(path):
    try:
        import c2pa
    except ImportError:
        return {"present": None, "note": "c2pa-python not installed (pip install c2pa-python)"}
    try:
        # Safety: never download a "remote" label from the internet while checking a file.
        ctx = c2pa.Context.from_dict({"verify": {"remote_manifest_fetch": False}})
        reader = c2pa.Reader(path, context=ctx)
        data = json.loads(reader.json())
    except Exception as e:
        name, msg = type(e).__name__, str(e)
        if "NotFound" in name or "not found" in msg.lower() or "no jumbf" in msg.lower():
            return {"present": False}
        if "remote manifest" in msg.lower():
            url = re.search(r"https?://\S+", msg)
            return {"present": None, "note": "label is stored online and was NOT downloaded (safety)",
                    "remote_url": url.group(0).replace("http", "hxxp").replace(".", "[.]") if url else ""}
        return {"present": None, "note": f"could not read: {name}"}
    m = data["manifests"][data["active_manifest"]]
    actions = [a for x in m.get("assertions", []) if x.get("label", "").startswith("c2pa.actions")
               for a in x.get("data", {}).get("actions", [])]
    sources = [a.get("digitalSourceType", "").rsplit("/", 1)[-1] for a in actions if a.get("digitalSourceType")]
    status = data.get("validation_status") or []
    codes = [s.get("code", "") for s in status]
    tampered = any("mismatch" in c or "invalid" in c for c in codes)
    gen = m.get("claim_generator") or ", ".join(g.get("name", "") for g in m.get("claim_generator_info", []))
    return {"present": True, "generator": gen, "source_types": sources,
            "ai_label": [AI_SOURCE_TYPES[s] for s in sources if s in AI_SOURCE_TYPES],
            "tampered_after_signing": tampered,
            "signer_trusted": not any("untrusted" in c for c in codes),
            "validation_codes": codes}

def check_metadata(path):
    img = Image.open(path)
    hints, camera = [], {}
    # EXIF
    try:
        exif = img.getexif()
        for k, v in exif.items():
            tag = ExifTags.TAGS.get(k, str(k))
            if tag in ("Make", "Model", "DateTime"):
                camera[tag] = str(v).strip("\x00 ")
            if tag in ("Software", "ImageDescription", "Artist", "UserComment") and AI_WORDS.search(str(v)):
                hints.append(f"EXIF {tag}: {str(v)[:80]}")
    except Exception:
        pass
    # PNG text chunks and other info (Stable Diffusion 'parameters', ComfyUI 'prompt'/'workflow')
    for k, v in (img.info or {}).items():
        if not isinstance(v, (str, bytes)):
            continue
        text = v.decode("latin-1", "ignore") if isinstance(v, bytes) else v
        if k.lower() in ("parameters", "prompt", "workflow") or AI_WORDS.search(text[:5000]):
            hints.append(f"{k}: {text[:80].strip()}")
    # XMP (raw search in the first part of the file)
    head = open(path, "rb").read(400_000).decode("latin-1", "ignore")
    for mt in re.finditer(r"DigitalSourceType[^>]{0,40}?(trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia)", head):
        hints.append(f"XMP DigitalSourceType: {mt.group(1)}")
    return {"ai_hints": sorted(set(hints)), "camera": camera}

def check(path):
    c = check_c2pa(path)
    md = check_metadata(path)
    if c.get("present") and c.get("tampered_after_signing"):
        verdict = "WARNING: signed label present but the file was changed after signing"
    elif c.get("present") and c.get("ai_label"):
        verdict = f"AI label found (signed): {', '.join(c['ai_label'])}"
    elif c.get("present"):
        verdict = "Signed history found, no AI label"
    elif c.get("remote_url") is not None and c.get("note", "").startswith("label is stored online"):
        verdict = "Label stored online (not downloaded for safety). Check it manually in a safe environment."
    elif md["ai_hints"]:
        verdict = "AI hints in metadata (not signed, could be fake)"
    elif md["camera"]:
        verdict = "Camera info only (not signed, could be fake). Can't confirm it's real."
    else:
        verdict = "No information. Can't tell if it's real or AI (labels are often stripped)."
    return {"file": path, "verdict": verdict, "c2pa": c, "metadata": md}

if __name__ == "__main__":
    for p in sys.argv[1:]:
        print(json.dumps(check(p), indent=1))
