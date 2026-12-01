"""
Calculate and print the SHA-256 digest of the input file.

The digest is a fixed-length fingerprint of the file's bytes. A changed file
will almost certainly have a different digest, but a hash alone does not
prove who created the file; use a digital signature for that.

Run this script from the src directory.
"""

# hashlib provides the standard SHA-256 implementation included with Python.
import hashlib

# The input path is relative to the src directory, which is the expected
# working directory when running this script.
FILE = "../input/payment_001.xml"


# Open in binary mode so the digest covers the exact bytes on disk; text-mode
# newline or character conversions would otherwise change the data being
# hashed.
with open(FILE, "rb") as f:
    data = f.read()

# hexdigest() returns the digest as a readable string of hexadecimal digits.
hash_value = hashlib.sha256(data).hexdigest()

# Print a label followed by the digest so it is easy to identify in the
# terminal output.
print("SHA256:")
print(hash_value)