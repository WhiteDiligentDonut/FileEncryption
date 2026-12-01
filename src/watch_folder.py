"""
watch_folder.py

Überwacht smbshare/input.

Sobald eine neue XML-Datei erkannt wird:

1. SHA256 Hash berechnen
2. Datei signieren
3. Datei verschlüsseln
4. Signatur im Output speichern
5. Verschlüsselte Datei im Output speichern
6. Verschlüsselte Datei auf FTP hochladen

Author: Raymond Lab
"""

from pathlib import Path
import hashlib
import os
import time

from ftplib import FTP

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

# --------------------------------------------------
# Konfiguration
# --------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent

INPUT_FOLDER = ROOT / "smbshare" / "input"
OUTPUT_FOLDER = ROOT / "smbshare" / "output"

PRIVATE_KEY_FILE = (
    ROOT
    / "keys"
    / "private"
    / "private.pem"
)

PUBLIC_KEY_FILE = (
    ROOT
    / "keys"
    / "public"
    / "public.pem"
)

FTP_HOST = "ftp.dlptest.com"
FTP_USER = "dlpuser"
FTP_PASSWORD = "xc8IycnK7MvzRBWRR7272j1lr"

# Bereits verarbeitete Dateien
processed_files = set()

# --------------------------------------------------
# SHA256
# --------------------------------------------------

def calculate_hash(file_path):

    with open(file_path, "rb") as file:

        file_hash = hashlib.sha256(
            file.read()
        ).hexdigest()

    return file_hash

# --------------------------------------------------
# Signieren
# --------------------------------------------------

def sign_file(file_path):

    with open(PRIVATE_KEY_FILE, "rb") as file:

        private_key = (
            serialization.load_pem_private_key(
                file.read(),
                password=None
            )
        )

    with open(file_path, "rb") as file:

        data = file.read()

    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(
                hashes.SHA256()
            ),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    signature_file = (
        OUTPUT_FOLDER
        / f"{file_path.name}.sig"
    )

    with open(signature_file, "wb") as file:

        file.write(signature)

    print(
        f"[SIGN] {signature_file.name}"
    )

    return signature_file

# --------------------------------------------------
# Verschlüsseln
# --------------------------------------------------

def encrypt_file(file_path):

    with open(PUBLIC_KEY_FILE, "rb") as file:

        public_key = (
            serialization.load_pem_public_key(
                file.read()
            )
        )

    with open(file_path, "rb") as file:

        plaintext = file.read()

    aes_key = os.urandom(32)

    iv = os.urandom(16)

    cipher = Cipher(
        algorithms.AES(aes_key),
        modes.CFB(iv)
    )

    encryptor = cipher.encryptor()

    ciphertext = (
        encryptor.update(
            plaintext
        )
        + encryptor.finalize()
    )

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

    encrypted_file = (
        OUTPUT_FOLDER
        / f"{file_path.name}.enc"
    )

    with open(
        encrypted_file,
        "wb"
    ) as file:

        file.write(
            len(encrypted_key).to_bytes(4)
        )

        file.write(encrypted_key)

        file.write(iv)

        file.write(ciphertext)

    print(
        f"[ENC]  {encrypted_file.name}"
    )

    return encrypted_file

# --------------------------------------------------
# FTP Upload
# --------------------------------------------------

def upload_ftp(file_path):

    try:

        print(
            f"[FTP] Connecting {FTP_HOST}"
        )

        ftp = FTP(FTP_HOST)

        ftp.login(
            FTP_USER,
            FTP_PASSWORD
        )

        with open(
            file_path,
            "rb"
        ) as file:

            ftp.storbinary(
                f"STOR {file_path.name}",
                file
            )

        ftp.quit()

        print(
            f"[FTP] Uploaded {file_path.name}"
        )

    except Exception as ex:

        print(
            f"[FTP ERROR] {ex}"
        )

# --------------------------------------------------
# Datei verarbeiten
# --------------------------------------------------

def process_file(file_path):

    print(
        f"[NEW]  {file_path.name}"
    )

    file_hash = calculate_hash(
        file_path
    )

    print(
        f"[HASH] {file_hash}"
    )

    sign_file(file_path)

    encrypted_file = encrypt_file(
        file_path
    )

    upload_ftp(
        encrypted_file
    )

    print(
        f"[DONE] {file_path.name}"
    )
    print()

# --------------------------------------------------
# Folder Watcher
# --------------------------------------------------

class FileHandler(
    FileSystemEventHandler
):

    def on_created(
        self,
        event
    ):

        if event.is_directory:
            return

        file_path = Path(
            event.src_path
        )

        if (
            file_path.suffix.lower()
            != ".xml"
        ):
            return

        if (
            file_path.name
            in processed_files
        ):
            return

        processed_files.add(
            file_path.name
        )

        # Warten bis Datei vollständig geschrieben wurde
        time.sleep(2)

        process_file(
            file_path
        )

# --------------------------------------------------
# Start
# --------------------------------------------------

observer = Observer()

observer.schedule(
    FileHandler(),
    str(INPUT_FOLDER),
    recursive=False
)

observer.start()

print()
print("===================================")
print(" SMB Share Watcher gestartet")
print("===================================")
print(
    f"Input : {INPUT_FOLDER}"
)
print(
    f"Output: {OUTPUT_FOLDER}"
)
print()

try:

    while True:

        time.sleep(1)

except KeyboardInterrupt:

    observer.stop()

observer.join()