"""
Prüft eine Signatur.

Verwendet:
- Public Key
"""

from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parent.parent

PUBLIC_KEY = ROOT / "keys" / "public" / "public.pem"

INPUT_FILE = ROOT / "testfiles" / "payment_001.xml"

SIGNATURE_FILE = (
    ROOT
    / "smbshare"
    / "output"
    / "payment_001.xml.sig"
)

with open(PUBLIC_KEY, "rb") as f:
    public_key = serialization.load_pem_public_key(
        f.read()
    )

with open(INPUT_FILE, "rb") as f:
    data = f.read()

with open(SIGNATURE_FILE, "rb") as f:
    signature = f.read()

try:

    public_key.verify(
        signature,
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    print("Signature valid")

except Exception as ex:

    print("Signature invalid")
    print(ex)