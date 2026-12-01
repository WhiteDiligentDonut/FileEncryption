"""
Encrypt the input file using hybrid (RSA + AES) encryption.

AES encrypts the file contents efficiently. RSA encrypts only the randomly
generated AES key, so the matching private key is needed to decrypt the file.

The output is a small binary container written to
output/payment_001.encrypted. Run this script from the src directory.
"""

# os.urandom obtains cryptographically secure random bytes for the AES key
# and initialization vector.
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

# Cipher, algorithms, and modes together configure the AES encryption
# operation used for the file contents.
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes
)

# SHA-256 is used by RSA-OAEP to securely wrap the AES key.
from cryptography.hazmat.primitives import hashes


# Load the recipient's public key from PEM format. Only its corresponding
# private key can unwrap the AES key later.
with open("../keys/public/public.pem", "rb") as f:
    public_key = serialization.load_pem_public_key(
        f.read()
    )


# Read the input as bytes so encryption preserves the file contents exactly,
# regardless of whether the file is text or binary.
with open("../input/payment_001.xml", "rb") as f:
    plaintext = f.read()


# Generate a fresh 256-bit AES key for this file. AES is used for the content
# because it is much faster than applying RSA to the entire file.
aes_key = os.urandom(32)

# CFB requires a 16-byte initialization vector (the AES block size). The IV
# is stored with the ciphertext; it is not a secret, but should be unique
# for each encryption performed with the same AES key.
iv = os.urandom(16)


# Create an AES-CFB cipher and encrypt the entire file. CFB provides
# confidentiality but does not authenticate the ciphertext. This project
# demonstrates digital signatures separately in sign_file.py and
# verify_signature.py.
cipher = Cipher(
    algorithms.AES(aes_key),
    modes.CFB(iv)
)

encryptor = cipher.encryptor()

ciphertext = encryptor.update(
    plaintext
) + encryptor.finalize()


# Wrap (encrypt) the AES key with the recipient's public RSA key. OAEP with
# SHA-256 is the padding scheme used to protect this short key.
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


# Write a simple binary container in this order:
#   4-byte big-endian encrypted-key length | encrypted AES key | IV | ciphertext
# The length prefix lets the decryptor find where the encrypted key ends.
with open(
    "../output/payment_001.encrypted",
    "wb"
) as f:

    f.write(len(encrypted_key).to_bytes(4))
    f.write(encrypted_key)
    f.write(iv)
    f.write(ciphertext)

print("File encrypted")