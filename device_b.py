import socket, oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def send_msg(c, data): c.sendall(len(data).to_bytes(4, 'big') + data)
def recv_msg(c):
    n = int.from_bytes(c.recv(4), 'big'); data = b''
    while len(data) < n: data += c.recv(n - len(data))
    return data

s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 5000)); s.listen(1)
print("Device B waiting...")
c, _ = s.accept()
with oqs.KeyEncapsulation("ML-KEM-768") as kem:
    ct, key = kem.encap_secret(recv_msg(c))    # got A's public key
send_msg(c, ct)                                # send ciphertext back
print("Shared key:", key.hex()[:8])
aes = AESGCM(key)
while (pkt := recv_msg(c)):
    try: print("A says:", aes.decrypt(pkt[:12], pkt[12:], None).decode())
    except Exception: print("Rejected: tag check failed (tampered)")