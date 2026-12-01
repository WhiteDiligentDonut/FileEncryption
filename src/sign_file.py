"""
Create a digital signature for the input file using an RSA private key.

Anyone with the matching public key can verify the signature. A successful
verification confirms that the signed bytes have not changed since signing
and that the signer had access to the corresponding private key.

The signature is written to output/payment_001.sig. Run this script from the
src directory.
"""

# hashes supplies SHA-256, the digest algorithm used as part of the signature.
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding


# Load the private signing key from its PEM-encoded file. This key must be
# kept secret because anyone possessing it can create signatures as its owner.
with open("../keys/private/private.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None
    )

# Read the exact bytes that will be authenticated. Verification must use the
# same bytes; even a one-byte change will make the signature invalid.
with open("../input/payment_001.xml", "rb") as f:
    data = f.read()

# Sign the data with RSA-PSS and SHA-256. PSS is the recommended randomized
# padding scheme for new RSA signatures; the verifier must use matching
# parameters.
signature = private_key.sign(
    data,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)

# Store the signature bytes separately from the input file so the receiver
# can provide both the original data and its signature for verification.
with open("../output/payment_001.sig", "wb") as f:
    f.write(signature)

print("File signed")