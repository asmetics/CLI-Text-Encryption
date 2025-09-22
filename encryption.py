from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from os import urandom
import hashlib


def clear_terminal():
    print("\033c", end="")

def derive_key_from_password(password: str) -> bytes:
    encoded = password.encode('utf-8')
    return hashlib.sha256(encoded).digest()

def encrypt(key: bytes, plaintext: str) -> str:
    iv = urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    message = plaintext.encode('utf-8')
    pad_len = 16 - len(message) % 16
    padded_message = message + bytes([pad_len] * pad_len)
    ciphertext = encryptor.update(padded_message) + encryptor.finalize()
    encrypted = iv + ciphertext
    return encrypted.hex()

def decrypt(key: bytes, ciphertext_hex: str) -> str:
    try:
        ciphertext = bytes.fromhex(ciphertext_hex)
        iv = ciphertext[:16]
        actual_ciphertext = ciphertext[16:]
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        decrypted_padded = decryptor.update(actual_ciphertext) + decryptor.finalize()
        pad_len = decrypted_padded[-1]
        decrypted = decrypted_padded[:-pad_len]
        return decrypted.decode('utf-8')
    except Exception as e:
        return f"Decryption failed: {str(e)}"


def main():
    clear_terminal()
    password = input("Enter a word to be turned into a key: ")
    key = derive_key_from_password(password)
    while True:
        mode = input("\nEncrypt (1) or Decrypt (2), or Quit (q): ").lower()
        if mode not in ['1', '2', 'q']:
            print("Invalid mode. Please enter 1, 2, or q.")
            continue
        if mode == 'q':
            print("Exiting program.")
            break
        text = input("Enter text: ")
        if mode == '1':
            encrypted_hex = encrypt(key, text)
            print("Ciphertext (hex):", encrypted_hex)
        elif mode == '2':
            decrypted_text = decrypt(key, text)
            print("Decrypted text:", decrypted_text)

if __name__ == "__main__":
    main()
