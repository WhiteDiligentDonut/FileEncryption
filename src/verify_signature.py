"""
Verify the signature of the input file using the matching RSA public key.

Verification succeeds only when the signature matches these exact file bytes
and was made with the private key corresponding to this public key.

Run this script from the src directory. A failed verification means the data
or signature may have changed, or the wrong key may have been used.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding


# Load the public key that corresponds to the private key used by
# sign_file.py. Sharing this public key is safe; it cannot create signatures.
with open("../keys/public/public.pem", "rb") as f:
    public_key = serialization.load_pem_public_key(
        f.read()
    )


# Read the file being checked as bytes. The bytes must be identical to those
# originally signed.
with open("../input/payment_001.xml", "rb") as f:
    data = f.read()


# Read the detached signature produced by sign_file.py.
with open("../output/payment_001.sig", "rb") as f:
    signature = f.read()


# verify() returns normally for a valid signature and raises an exception if
# verification fails. The RSA-PSS and SHA-256 settings must match signing.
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