"""
Decrypt a file produced by encrypt_file.py.

The matching RSA private key unwraps the AES key. That AES key is then used
to recover the original bytes from the encrypted file container.

The decrypted result is written to output/payment_001_decrypted.xml. Run this
script from the src directory.
"""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

# AES-CFB is the same cipher and mode used by encrypt_file.py; using the same
# IV and recovered AES key reverses the encryption operation.
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes
)

# RSA-OAEP must use the same hash configuration used when wrapping the AES key.
from cryptography.hazmat.primitives import hashes


# Load the private key that corresponds to the public key used for encryption.
# password=None means the PEM file is expected not to be password-protected.
with open("../keys/private/private.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None
    )


# Read the binary container created by encrypt_file.py. Its layout is:
# 4-byte key length | encrypted AES key | 16-byte IV | remaining ciphertext.
with open(
    "../output/payment_001.encrypted",
    "rb"
) as f:

    # Decode the big-endian length prefix to determine how many bytes to read
    # for the RSA-encrypted AES key.
    key_length = int.from_bytes(
        f.read(4)
    )

    # Read the encrypted AES key, then the fixed-size AES initialization
    # vector. All remaining bytes are the encrypted file contents.
    encrypted_key = f.read(
        key_length
    )

    iv = f.read(16)

    ciphertext = f.read()


# Use the private RSA key to unwrap the AES key. The OAEP parameters must
# exactly match those used by encrypt_file.py.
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


# Recreate the AES-CFB cipher with the recovered key and stored IV, then
# transform the ciphertext back into the original plaintext bytes.
cipher = Cipher(
    algorithms.AES(aes_key),
    modes.CFB(iv)
)

decryptor = cipher.decryptor()

plaintext = decryptor.update(
    ciphertext
) + decryptor.finalize()


# Write the recovered bytes without text decoding so the original file
# contents are preserved.
with open(
    "../output/payment_001_decrypted.xml",
    "wb"
) as f:

    f.write(plaintext)

print("File decrypted")