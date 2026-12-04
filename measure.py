import time, os, oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
N = 200
t = time.perf_counter()
for _ in range(N):
    with oqs.KeyEncapsulation("ML-KEM-768") as a, oqs.KeyEncapsulation("ML-KEM-768") as b:
        pk = a.generate_keypair(); ct, kb = b.encap_secret(pk); ka = a.decap_secret(ct)
kex = (time.perf_counter() - t) / N * 1000
aes, clip = AESGCM(ka), os.urandom(1250)          # size of a 5 s Codec2 voice clip
t = time.perf_counter()
for i in range(N): aes.encrypt(i.to_bytes(12, 'big'), clip, None)
enc = (time.perf_counter() - t) / N * 1000
print(f"ML-KEM-768 key exchange (CPU): {kex:.2f} ms")
print(f"AES-GCM encrypt 1,250 B clip: {enc:.3f} ms")
print(f"Overhead per message: 28 B (12 nonce + 16 tag)")
print(f"Key exchange data: {len(pk)} + {len(ct)} = {len(pk) + len(ct)} B")
print(f"Estimated time over HC-12 at 9600 baud: {(len(pk) + len(ct)) * 10 / 9600:.1f} s")