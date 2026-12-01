"""
Überwacht smbshare/input.

Neue XML-Dateien werden automatisch:

1. Signiert
2. Verschlüsselt
3. Im Output abgelegt
"""

from pathlib import Path
import os
import time

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric import padding

from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes
)

ROOT = Path(__file__).resolve().parent.parent

INPUT_FOLDER = ROOT / "smbshare" / "input"
OUTPUT_FOLDER = ROOT / "smbshare" / "output"

PRIVATE_KEY = ROOT / "keys" / "private" / "private.pem"
PUBLIC_KEY = ROOT / "keys" / "public" / "public.pem"


def sign_file(file_path):

    with open(PRIVATE_KEY, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None
        )

    with open(file_path, "rb") as f:
        data = f.read()

    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    output_file = (
        OUTPUT_FOLDER / f"{file_path.name}.sig"
    )

    with open(output_file, "wb") as f:
        f.write(signature)

    print(f"[SIGN] {output_file.name}")


def encrypt_file(file_path):

    with open(PUBLIC_KEY, "rb") as f:
        public_key = serialization.load_pem_public_key(
            f.read()
        )

    with open(file_path, "rb") as f:
        plaintext = f.read()

    aes_key = os.urandom(32)
    iv = os.urandom(16)

    cipher = Cipher(
        algorithms.AES(aes_key),
        modes.CFB(iv)
    )

    encryptor = cipher.encryptor()

    ciphertext = encryptor.update(
        plaintext
    ) + encryptor.finalize()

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

    output_file = (
        OUTPUT_FOLDER / f"{file_path.name}.enc"
    )

    with open(output_file, "wb") as f:

        f.write(len(encrypted_key).to_bytes(4))
        f.write(encrypted_key)
        f.write(iv)
        f.write(ciphertext)

    print(f"[ENC]  {output_file.name}")


class FileHandler(FileSystemEventHandler):

    def on_created(self, event):

        if event.is_directory:
            return

        file_path = Path(event.src_path)

        if file_path.suffix.lower() != ".xml":
            return

        print(f"[NEW] {file_path.name}")

        time.sleep(2)

        sign_file(file_path)
        encrypt_file(file_path)

        print(f"[DONE] {file_path.name}")


observer = Observer()

observer.schedule(
    FileHandler(),
    str(INPUT_FOLDER),
    recursive=False
)

observer.start()

print(f"Watching: {INPUT_FOLDER}")

try:
    while True:
        time.sleep(1)

except KeyboardInterrupt:
    observer.stop()

observer.join()
