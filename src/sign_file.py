"""
Signiert eine Testdatei.

Verwendet:
- Private Key

Ergebnis:
- smbshare/output/payment_001.xml.sig
"""

from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parent.parent

PRIVATE_KEY = ROOT / "keys" / "private" / "private.pem"

INPUT_FILE = ROOT / "testfiles" / "payment_001.xml"

SIGNATURE_FILE = (
    ROOT
    / "smbshare"
    / "output"
    / "payment_001.xml.sig"
)

with open(PRIVATE_KEY, "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None
    )

with open(INPUT_FILE, "rb") as f:
    data = f.read()

signature = private_key.sign(
    data,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)

with open(SIGNATURE_FILE, "wb") as f:
    f.write(signature)

print("File signed")