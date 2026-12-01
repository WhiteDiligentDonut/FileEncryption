"""
Generiert ein RSA Key Pair.

Output:

keys/private/private.pem
keys/public/public.pem
"""

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parent.parent

PRIVATE_KEY = ROOT / "keys" / "private" / "private.pem"
PUBLIC_KEY = ROOT / "keys" / "public" / "public.pem"

PRIVATE_KEY.parent.mkdir(parents=True, exist_ok=True)
PUBLIC_KEY.parent.mkdir(parents=True, exist_ok=True)

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=4096
)

public_key = private_key.public_key()

with open(PRIVATE_KEY, "wb") as f:
    f.write(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    )

with open(PUBLIC_KEY, "wb") as f:
    f.write(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

print("Keys generated")