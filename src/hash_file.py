"""
Berechnet den SHA256 Hash einer Testdatei.
"""

from pathlib import Path
import hashlib

ROOT = Path(__file__).resolve().parent.parent

FILE = ROOT / "testfiles" / "payment_001.xml"

with open(FILE, "rb") as f:
    data = f.read()

hash_value = hashlib.sha256(data).hexdigest()

print("SHA256:")
print(hash_value)