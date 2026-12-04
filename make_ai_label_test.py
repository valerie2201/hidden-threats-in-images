"""
Make a test image with a signed "made by AI" Content Credentials (C2PA) label.

This copies what AI tools like Adobe Firefly or OpenAI do, so the checker can be tested.
It signs with the PUBLIC TEST certificate from the open-source c2pa-rs project, which is NOT
trusted. That's why the checker reports "signer_trusted": false.
No private keys are stored in this repo.

  git clone --depth 1 https://github.com/contentauth/c2pa-rs.git
  pip install c2pa-python pillow
  python3 make_ai_label_test.py photo.jpg ai_label_test.jpg c2pa-rs/sdk/tests/fixtures/certs
"""
import sys, json
import c2pa

src, dst, certs = sys.argv[1], sys.argv[2], sys.argv[3]
manifest = {
    "claim_generator_info": [{"name": "valerie-provenance-test", "version": "1.0"}],
    "title": dst, "format": "image/jpeg",
    "assertions": [{"label": "c2pa.actions", "data": {"actions": [{
        "action": "c2pa.created",
        "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia",
        "softwareAgent": {"name": "Test AI Image Generator"}}]}}],
}
info = c2pa.C2paSignerInfo(c2pa.C2paSigningAlg.ES256,
                           open(f"{certs}/es256.pub", "rb").read(),
                           open(f"{certs}/es256.pem", "rb").read(), None)
c2pa.Builder(json.dumps(manifest)).sign_file(src, dst, c2pa.Signer.from_info(info))
print("signed test label written to", dst)
