import socket, oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def send_msg(c, data): c.sendall(len(data).to_bytes(4, 'big') + data)
def recv_msg(c):
    n = int.from_bytes(c.recv(4), 'big'); data = b''
    while len(data) < n: data += c.recv(n - len(data))
    return data

c = socket.create_connection(('127.0.0.1', 5000))
with oqs.KeyEncapsulation("ML-KEM-768") as kem:
    send_msg(c, kem.generate_keypair())        # send public key
    key = kem.decap_secret(recv_msg(c))        # get ciphertext, recover key
print("Shared key:", key.hex()[:8])
aes, counter = AESGCM(key), 0
while (text := input("Message (blank to quit, 'tamper' to test): ")):
    counter += 1
    nonce = counter.to_bytes(12, 'big')
    enc = aes.encrypt(nonce, text.encode(), None)
    if text == 'tamper': enc = bytes([enc[0] ^ 1]) + enc[1:]   # flip one bit
    send_msg(c, nonce + enc)
c.close()
