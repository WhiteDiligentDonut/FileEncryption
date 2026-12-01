"""
Generate an RSA key pair for the encryption and signature examples.

The private key is written to keys/private/private.pem. Keep it secret:
anyone who can read it can decrypt files and create signatures as you.

The public key is written to keys/public/public.pem and can be shared with
people who need to encrypt files for you or verify your signatures.

Run this script from the src directory. The keys/private and keys/public
directories must already exist.
"""

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


# Generate a 4096-bit RSA private key. The public exponent 65537 is the
# standard choice used by this library for RSA keys.
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=4096
)

# The public key is mathematically derived from the private key; it does not
# reveal the private key when RSA is used correctly.
public_key = private_key.public_key()


# Serialize the private key in PEM-encoded PKCS#8 format. No password
# encryption is applied here, so protect this file and do not share it.
with open("../keys/private/private.pem", "wb") as f:
    f.write(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    )


# Serialize the shareable public key in PEM-encoded SubjectPublicKeyInfo
# format, which can be loaded by the other scripts.
with open("../keys/public/public.pem", "wb") as f:
    f.write(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

print("Keys generated")