# FileEncryption

python -m pip install -r requirements.txt
1. run python3 watch_folder.py (add testfile to input, auto upload to ftp server)
2. run python3 recieve_from_ftp.py (retrieve and decrypt from ftp)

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