import os, oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ML-KEM key exchange: both "devices" in one script for now
with oqs.KeyEncapsulation("ML-KEM-768") as device_a, oqs.KeyEncapsulation("ML-KEM-768") as device_b:
    public_key = device_a.generate_keypair()                 # A makes a key pair
    ciphertext, key_b = device_b.encap_secret(public_key)    # B makes the secret
    key_a = device_a.decap_secret(ciphertext)                # A recovers it
    print("Same key on both sides:", key_a == key_b)
    print("Public key size:", len(public_key), "bytes")

# AES-GCM encrypt and decrypt
nonce = os.urandom(12)
encrypted = AESGCM(key_a).encrypt(nonce, b"Hello from Device A", None)
print("Encrypted bytes:", encrypted.hex()[:40], "...")
print("Decrypted:", AESGCM(key_b).decrypt(nonce, encrypted, None))
