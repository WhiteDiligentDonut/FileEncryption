"""
Verschlüsselt eine Datei mit RSA + AES.

Output:
smbshare/output/payment_001.xml.enc
"""

from pathlib import Path
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric import padding

from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes
)

ROOT = Path(__file__).resolve().parent.parent

PUBLIC_KEY = ROOT / "keys" / "public" / "public.pem"

INPUT_FILE = ROOT / "testfiles" / "payment_001.xml"

OUTPUT_FILE = (
    ROOT
    / "smbshare"
    / "output"
    / "payment_001.xml.enc"
)

with open(PUBLIC_KEY, "rb") as f:
    public_key = serialization.load_pem_public_key(
        f.read()
    )

with open(INPUT_FILE, "rb") as f:
    plaintext = f.read()

aes_key = os.urandom(32)
iv = os.urandom(16)

cipher = Cipher(
    algorithms.AES(aes_key),
    modes.CFB(iv)
)

encryptor = cipher.encryptor()

ciphertext = encryptor.update(
    plaintext
) + encryptor.finalize()

encrypted_key = public_key.encrypt(
    aes_key,
    padding.OAEP(
        mgf=padding.MGF1(
            algorithm=hashes.SHA256()
        ),
        algorithm=hashes.SHA256(),
        label=None
    )
)

with open(OUTPUT_FILE, "wb") as f:

    f.write(len(encrypted_key).to_bytes(4))
    f.write(encrypted_key)

    f.write(iv)

    f.write(ciphertext)

print("File encrypted")