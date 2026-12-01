"""
Entschlüsselt eine verschlüsselte Datei.

Output:
smbshare/output/payment_001_decrypted.xml
"""

from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric import padding

from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes
)

ROOT = Path(__file__).resolve().parent.parent

PRIVATE_KEY = ROOT / "keys" / "private" / "private.pem"

INPUT_FILE = (
    ROOT
    / "smbshare"
    / "output"
    / "payment_001.xml.enc"
)

OUTPUT_FILE = (
    ROOT
    / "smbshare"
    / "output"
    / "payment_001_decrypted.xml"
)

with open(PRIVATE_KEY, "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None
    )

with open(INPUT_FILE, "rb") as f:

    key_length = int.from_bytes(
        f.read(4)
    )

    encrypted_key = f.read(
        key_length
    )

    iv = f.read(16)

    ciphertext = f.read()

aes_key = private_key.decrypt(
    encrypted_key,
    padding.OAEP(
        mgf=padding.MGF1(
            algorithm=hashes.SHA256()
        ),
        algorithm=hashes.SHA256(),
        label=None
    )
)

cipher = Cipher(
    algorithms.AES(aes_key),
    modes.CFB(iv)
)

decryptor = cipher.decryptor()

plaintext = decryptor.update(
    ciphertext
) + decryptor.finalize()

with open(OUTPUT_FILE, "wb") as f:
    f.write(plaintext)

print("File decrypted")