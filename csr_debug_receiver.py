# csr_debug_receiver.py
# CSR Protocol Debug Receiver
# Listens for encrypted CSR packets and decrypts them

import socket
import struct
import time
from Crypto.Cipher import AES


# ================================
# CONFIG
# ================================

LISTEN_IP = "0.0.0.0"
LISTEN_PORT = 55000

AES_KEY_HEX = "9f3a7c1d8e42b6f0a5c9d37e1b84f2ad"

KEY = bytes.fromhex(AES_KEY_HEX)


# ================================
# STATE
# ================================

last_seq = None
packet_count = 0
start_time = time.perf_counter()


# ================================
# UDP SETUP
# ================================

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((LISTEN_IP, LISTEN_PORT))

print("CSR Debug Receiver Listening on port", LISTEN_PORT)
print("Waiting for packets...\n")


# ================================
# RECEIVE LOOP
# ================================

while True:
    data, addr = sock.recvfrom(1024)

    if len(data) != 36:
        print("Invalid packet size:", len(data))
        continue

    nonce = data[:12]
    tag = data[12:28]
    ciphertext = data[28:]

    try:
        cipher = AES.new(KEY, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except Exception:
        print("Auth failed — packet discarded")
        continue

    seq, cmd, flags, dx, dy = struct.unpack("<HBBhh", plaintext)

    packet_count += 1

    # Sequence analysis
    if last_seq is not None:
        diff = (seq - last_seq) & 0xFFFF
        if diff != 1:
            print(f"Sequence jump detected: {last_seq} -> {seq}")

    last_seq = seq

    runtime = time.perf_counter() - start_time
    hz = packet_count / runtime if runtime > 0 else 0

    print(
        f"\rSEQ:{seq:05d} "
        f"CMD:0x{cmd:02X} "
        f"FLAGS:0x{flags:02X} "
        f"DX:{dx:4d} "
        f"DY:{dy:4d} "
        f"Rate:{hz:6.2f} Hz",
        end=""
    )