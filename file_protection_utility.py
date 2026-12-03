import hashlib
import os


def generate_keystream(password: str, salt: bytes, length: int) -> bytes:
    """Derives a cryptographic keystream of the required length from a password and salt."""
    # Derive a 32-byte master key using PBKDF2-HMAC-SHA256
    master_key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    
    keystream = bytearray()
    counter = 0
    while len(keystream) < length:
        # Generate deterministic blocks using SHA-256(master_key + counter)
        block = hashlib.sha256(master_key + counter.to_bytes(4, "big")).digest()
        keystream.extend(block)
        counter += 1
        
    return bytes(keystream[:length])


def protect_file(filepath: str, password: str):
    """Encrypts a file and saves it with a .enc extension."""
    if not os.path.isfile(filepath):
        print(f"Error: File '{filepath}' not found.")
        return

    with open(filepath, "rb") as f:
        plaintext = f.read()

    # Generate a random 16-byte salt and a 32-byte integrity hash of the original data
    salt = os.urandom(16)
    original_hash = hashlib.sha256(plaintext).digest()

    # Combine integrity hash + plaintext, then XOR with the generated keystream
    payload = original_hash + plaintext
    keystream = generate_keystream(password, salt, len(payload))
    ciphertext = bytes(a ^ b for a, b in zip(payload, keystream))

    protected_path = filepath + ".enc"
    with open(protected_path, "wb") as f:
        f.write(salt + ciphertext)

    print(f"Success: File protected and saved as '{protected_path}'.")


def restore_file(protected_path: str, password: str):
    """Decrypts a .enc file and restores its original content."""
    if not os.path.isfile(protected_path):
        print(f"Error: File '{protected_path}' not found.")
        return

    with open(protected_path, "rb") as f:
        file_data = f.read()

    if len(file_data) < 48:  # 16 bytes salt + 32 bytes SHA-256 hash
        print("Error: File is corrupted or not a valid protected file.")
        return

    salt = file_data[:16]
    ciphertext = file_data[16:]

    # Regenerate the exact keystream and decrypt
    keystream = generate_keystream(password, salt, len(ciphertext))
    decrypted_payload = bytes(a ^ b for a, b in zip(ciphertext, keystream))

    stored_hash = decrypted_payload[:32]
    plaintext = decrypted_payload[32:]

    # Verify password accuracy and file integrity
    if hashlib.sha256(plaintext).digest() != stored_hash:
        print("Error: Incorrect password or corrupted file. Restoration aborted.")
        return

    # Determine restored filename
    if protected_path.endswith(".enc"):
        restored_path = protected_path[:-4]
    else:
        restored_path = protected_path + ".restored"

    # Prevent accidental overwrite if the original file still exists
    if os.path.exists(restored_path):
        base, ext = os.path.splitext(restored_path)
        restored_path = f"{base}_restored{ext}"

    with open(restored_path, "wb") as f:
        f.write(plaintext)

    print(f"Success: File verified and restored as '{restored_path}'.")


def main():
    print("--- File Protection Utility ---")
    print("1. Protect (Encrypt) a file")
    print("2. Restore (Decrypt) a file")

    choice = input("\nSelect an option (1 or 2): ").strip()

    if choice not in ("1", "2"):
        print("Invalid choice. Please enter 1 or 2.")
        return

    filepath = input("Enter the file path: ").strip().strip('"').strip("'")
    password = input("Enter a secret password: ")

    if not password:
        print("Error: Password cannot be empty.")
        return

    if choice == "1":
        protect_file(filepath, password)
    else:
        restore_file(filepath, password)


if __name__ == "__main__":
    main()
