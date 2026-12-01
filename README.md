# FileEncryption

python -m pip install -r requirements.txt
1. run python3 watch_folder.py (add testfile to input, auto upload to ftp server)
2. run python3 recieve_from_ftp.py (retrieve and decrypt from ftp)

```
(.venv) @WhiteDiligentDonut ➜ /workspaces/FileEncryption/src (main) $ python3 watch_folder.py

===================================
 SMB Share Watcher gestartet
===================================
Input : /workspaces/FileEncryption/smbshare/input
Output: /workspaces/FileEncryption/smbshare/output

[NEW]  payment_001.xml
[HASH] 48e18756fd2b9cf71a7a1746b4dbf8a7837db2d20112ec0ae6f4a7b61379b5e0
[SIGN] payment_001.xml.sig
/workspaces/FileEncryption/src/watch_folder.py:152: CryptographyDeprecationWarning: CFB has been moved to cryptography.hazmat.decrepit.ciphers.modes.CFB and will be removed from cryptography.hazmat.primitives.ciphers.modes in 49.0.0.
  modes.CFB(iv)
[ENC]  payment_001.xml.enc
[FTP] Connecting ftp.dlptest.com
[FTP] Uploaded payment_001.xml.enc
[DONE] payment_001.xml

^C(.venv) @WhiteDiligentDonut ➜ /workspaces/FileEncryption/src (main) $ python3 recieve_from_ftp.py
[FTP] Downloading payment_001.xml.enc
[FTP] Download complete
/workspaces/FileEncryption/src/recieve_from_ftp.py:143: CryptographyDeprecationWarning: CFB has been moved to cryptography.hazmat.decrepit.ciphers.modes.CFB and will be removed from cryptography.hazmat.primitives.ciphers.modes in 49.0.0.
  modes.CFB(iv)
```

```
generate_keys.py
        ↓
hash_file.py
        ↓
sign_file.py
        ↓
verify_signature.py
        ↓
Datei manipulieren
        ↓
verify_signature.py
        ↓
Aha-Effekt 😊
        ↓
encrypt_file.py
        ↓
decrypt_file.py
```