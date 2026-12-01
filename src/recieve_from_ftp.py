"""
Simuliert Kyriba.

1. Download der verschlüsselten Datei vom FTP
2. Entschlüsselung mit Private Key
3. Speicherung im Output Verzeichnis

"""

from pathlib import Path
from ftplib import FTP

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

DOWNLOAD_FOLDER = (
    ROOT
    / "smbshare"
    / "output"
)

PRIVATE_KEY_FILE = (
    ROOT
    / "keys"
    / "private"
    / "private.pem"
)

FTP_HOST = "ftp.dlptest.com"
FTP_USER = "dlpuser"
FTP_PASSWORD = "xc8IycnK7MvzRBWRR7272j1lr"

REMOTE_FILE = "payment_001.xml.enc"

# --------------------------------------------------
# FTP Download
# --------------------------------------------------

local_encrypted_file = (
    DOWNLOAD_FOLDER
    / REMOTE_FILE
)

print(
    f"[FTP] Downloading {REMOTE_FILE}"
)

ftp = FTP(FTP_HOST)

ftp.login(
    FTP_USER,
    FTP_PASSWORD
)

with open(
    local_encrypted_file,
    "wb"
) as file:

    ftp.retrbinary(
        f"RETR {REMOTE_FILE}",
        file.write
    )

ftp.quit()

print(
    f"[FTP] Download complete"
)

# --------------------------------------------------
# Private Key laden
# --------------------------------------------------

with open(
    PRIVATE_KEY_FILE,
    "rb"
) as file:

    private_key = (
        serialization.load_pem_private_key(
            file.read(),
            password=None
        )
    )

# --------------------------------------------------
# Verschlüsselte Datei lesen
# --------------------------------------------------

with open(
    local_encrypted_file,
    "rb"
) as file:

    key_length = int.from_bytes(
        file.read(4)
    )

    encrypted_key = file.read(
        key_length
    )

    iv = file.read(16)

    ciphertext = file.read()

# --------------------------------------------------
# AES Key entschlüsseln
# --------------------------------------------------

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

# --------------------------------------------------
# Datei entschlüsseln
# --------------------------------------------------

cipher = Cipher(
    algorithms.AES(aes_key),
    modes.CFB(iv)
)

decryptor = cipher.decryptor()

plaintext = (
    decryptor.update(
        ciphertext
    )
    + decryptor.finalize()
)

# --------------------------------------------------
# Output schreiben
# --------------------------------------------------

output_file = (
    DOWNLOAD_FOLDER
    / "payment_001_from_ftp.xml"
)

with open(
    output_file,
    "wb"
) as file:

    file.write(plaintext)

print(
    f"[OK] Decrypted to {output_file.name}"
)