import hashlib
import subprocess
from pathlib import Path

INPUT_FILE = Path("../input/payment_001.xml")

print(f"Processing {INPUT_FILE}")

# SHA256
with open(INPUT_FILE, "rb") as f:
    sha256 = hashlib.sha256(f.read()).hexdigest()

print("SHA256:")
print(sha256)

# Sign
subprocess.run([
    "gpg",
    "--detach-sign",
    "--output",
    "../output/payment_001.xml.sig",
    str(INPUT_FILE)
])

print("Signature created")

# Encrypt
subprocess.run([
    "gpg",
    "--encrypt",
    "--recipient",
    "kyriba@test.local",
    "--output",
    "../output/payment_001.xml.gpg",
    str(INPUT_FILE)
])

print("Encrypted file created")