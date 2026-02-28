# csr.py
# CSR — Controlled Stream Relay
# Windows 10/11 | Python 3.8+
# AES-128-GCM Encrypted UDP @ 250Hz
# Includes live performance telemetry (local only)

import os
import sys
import json
import time
import struct
import socket
import threading
from datetime import datetime
from typing import Dict

import psutil
from pynput import keyboard, mouse
from Crypto.Cipher import AES


# ============================================================
# DEFAULT CONFIG
# ============================================================

DEFAULT_CONFIG = {
    "mode": "LAN",
    "esp32_ip": "192.168.1.100",
    "esp32_port": 5000,
    "send_hz": 250,
    "aes_key_hex": "REPLACE_WITH_RANDOM_32_HEX_CHARS",
    "mouse_enabled": True,
    "debug_log": True,
    "log_every_n_packets": 250,
    "keepalive_interval_sec": 15,
    "handshake_timeout_sec": {
        "LAN": 2,
        "INTERNET": 5
    }
}


# ============================================================
# CSR CLASS
# ============================================================

class CSR:

    def __init__(self):
        self.config = self.load_config()
        self.validate_config()

        self.running = threading.Event()
        self.running.set()

        # Locks
        self.key_lock = threading.Lock()
        self.mouse_lock = threading.Lock()

        # Input state
        self.pressed_keys = set()
        self.mouse_left = False
        self.mouse_right = False
        self.mouse_middle = False

        self.acc_dx = 0
        self.acc_dy = 0
        self.last_mouse_pos = None

        # Protocol state
        self.seq = 0
        self.total_packets = 0

        # Telemetry state
        self.last_cmd = 0
        self.last_flags = 0
        self.last_dx = 0
        self.last_dy = 0

        self.start_time = time.perf_counter()
        self.interval = 1.0 / self.config["send_hz"]

        self.key = bytes.fromhex(self.config["aes_key_hex"])

        # UDP Socket
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setblocking(False)

        try:
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, 0x10)
        except Exception:
            pass

        self.sender_thread = None
        self.keepalive_thread = None
        self.keyboard_listener = None
        self.mouse_listener = None

    # ============================================================
    # CONFIG
    # ============================================================

    def load_config(self):
        if not os.path.exists("csr_config.json"):
            with open("csr_config.json", "w") as f:
                json.dump(DEFAULT_CONFIG, f, indent=2)
            print("Created csr_config.json. Edit AES key before running.")
            sys.exit(0)

        with open("csr_config.json", "r") as f:
            return json.load(f)

    def validate_config(self):
        key_hex = self.config["aes_key_hex"]
        if len(key_hex) != 32:
            print("AES key must be 32 hex chars (16 bytes).")
            sys.exit(1)
        try:
            bytes.fromhex(key_hex)
        except ValueError:
            print("Invalid AES hex string.")
            sys.exit(1)

    # ============================================================
    # STATE BUILDERS
    # ============================================================

    def build_cmd_byte(self) -> int:
        cmd = 0x00
        with self.key_lock:
            if "w" in self.pressed_keys:
                cmd |= 0x01
            if "s" in self.pressed_keys:
                cmd |= 0x02
            if "a" in self.pressed_keys:
                cmd |= 0x04
            if "d" in self.pressed_keys:
                cmd |= 0x08
        return cmd

    def build_flags_byte(self) -> int:
        flags = 0x00

        if self.config["mode"] == "INTERNET":
            flags |= 0x80

        with self.key_lock:
            if "shift" in self.pressed_keys:
                flags |= 0x20

        with self.mouse_lock:
            if self.mouse_left:
                flags |= 0x01
            if self.mouse_right:
                flags |= 0x02
            if self.mouse_middle:
                flags |= 0x04

        return flags

    # ============================================================
    # ENCRYPTION
    # ============================================================

    def encrypt_packet(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(12)
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        packet = nonce + tag + ciphertext

        if len(packet) != 36:
            raise ValueError("Packet size must be 36 bytes.")

        return packet

    # ============================================================
    # SENDER LOOP WITH LIVE TELEMETRY
    # ============================================================

    def sender_loop(self):
        process = psutil.Process()

        next_send = time.perf_counter()
        last_send_time = None

        last_rate_time = time.perf_counter()
        last_packet_snapshot = 0

        actual_hz = 0.0
        cpu_usage = 0.0
        max_jitter_ms = 0.0

        print("\nStarting CSR Sender...\n")

        while self.running.is_set():
            now = time.perf_counter()

            if now >= next_send:

                send_start = time.perf_counter()
                self.send_state_packet()
                send_end = time.perf_counter()

                # Jitter
                if last_send_time is not None:
                    interval = send_start - last_send_time
                    jitter = abs(interval - self.interval)
                    max_jitter_ms = max(max_jitter_ms, jitter * 1000.0)

                last_send_time = send_start

                # Rate every 1 second
                current_time = time.perf_counter()
                if current_time - last_rate_time >= 1.0:
                    elapsed = current_time - last_rate_time
                    packets = self.total_packets - last_packet_snapshot

                    actual_hz = packets / elapsed
                    cpu_usage = process.cpu_percent(interval=None)

                    last_packet_snapshot = self.total_packets
                    last_rate_time = current_time
                    max_jitter_ms = 0.0  # reset per second

                runtime = current_time - self.start_time
                timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]

                print(
                    f"\r"
                    f"PKT:{self.total_packets:07d} | "
                    f"SEQ:{self.seq:05d} | "
                    f"CMD:0x{self.last_cmd:02X} | "
                    f"FLG:0x{self.last_flags:02X} | "
                    f"DX:{self.last_dx:5d} | "
                    f"DY:{self.last_dy:5d} | "
                    f"{timestamp} || "
                    f"Hz:{actual_hz:6.2f} | "
                    f"CPU:{cpu_usage:5.1f}% | "
                    f"Jit:±{max_jitter_ms:6.3f}ms | "
                    f"Run:{runtime:7.1f}s",
                    end="",
                    flush=True
                )

                next_send += self.interval

                if now - next_send > 0.1:
                    next_send = now

            else:
                time.sleep(0.0001)

        print("\nSender stopped.")

    # ============================================================
    # SEND STATE PACKET
    # ============================================================

    def send_state_packet(self):

        cmd = self.build_cmd_byte()
        flags = self.build_flags_byte()

        with self.mouse_lock:
            dx = max(-32768, min(32767, self.acc_dx))
            dy = max(-32768, min(32767, self.acc_dy))
            self.acc_dx = 0
            self.acc_dy = 0

        seq = self.seq
        self.seq = (self.seq + 1) & 0xFFFF

        plaintext = struct.pack("<HBBhh", seq, cmd, flags, dx, dy)
        packet = self.encrypt_packet(plaintext)

        try:
            self.sock.sendto(packet,
                             (self.config["esp32_ip"],
                              self.config["esp32_port"]))
        except Exception:
            pass

        self.total_packets += 1

        # Update telemetry state
        self.last_cmd = cmd
        self.last_flags = flags
        self.last_dx = dx
        self.last_dy = dy

    # ============================================================
    # INPUT CALLBACKS
    # ============================================================

    def on_key_press(self, key):
        try:
            if key == keyboard.Key.esc:
                self.shutdown()
                return False

            if key == keyboard.Key.space:
                self.fire_estop()
                return

            if key == keyboard.Key.shift:
                with self.key_lock:
                    self.pressed_keys.add("shift")

            if hasattr(key, "char") and key.char:
                char = key.char.lower()
                if char in ("w", "a", "s", "d"):
                    with self.key_lock:
                        self.pressed_keys.add(char)

        except Exception:
            pass

    def on_key_release(self, key):
        try:
            if key == keyboard.Key.shift:
                with self.key_lock:
                    self.pressed_keys.discard("shift")

            if hasattr(key, "char") and key.char:
                char = key.char.lower()
                with self.key_lock:
                    self.pressed_keys.discard(char)

        except Exception:
            pass

    def on_move(self, x, y):
        with self.mouse_lock:
            if self.last_mouse_pos is None:
                self.last_mouse_pos = (x, y)
                return

            dx = x - self.last_mouse_pos[0]
            dy = y - self.last_mouse_pos[1]

            self.last_mouse_pos = (x, y)
            self.acc_dx += dx
            self.acc_dy += dy

    def on_click(self, x, y, button, pressed):
        with self.mouse_lock:
            if button == mouse.Button.left:
                self.mouse_left = pressed
            elif button == mouse.Button.right:
                self.mouse_right = pressed
            elif button == mouse.Button.middle:
                self.mouse_middle = pressed

    # ============================================================
    # ESTOP
    # ============================================================

    def fire_estop(self):
        with self.key_lock, self.mouse_lock:
            self.pressed_keys.clear()
            self.acc_dx = 0
            self.acc_dy = 0

        for _ in range(5):
            seq = self.seq
            self.seq = (self.seq + 1) & 0xFFFF

            plaintext = struct.pack("<HBBhh", seq, 0x80, 0x00, 0, 0)
            packet = self.encrypt_packet(plaintext)
            try:
                self.sock.sendto(packet,
                                 (self.config["esp32_ip"],
                                  self.config["esp32_port"]))
            except Exception:
                pass

        print("\n[ESTOP] Emergency stop fired.")

    # ============================================================
    # SHUTDOWN
    # ============================================================

    def shutdown(self):
        self.running.clear()

        for _ in range(3):
            seq = self.seq
            self.seq = (self.seq + 1) & 0xFFFF
            plaintext = struct.pack("<HBBhh", seq, 0x00, 0x00, 0, 0)
            packet = self.encrypt_packet(plaintext)
            try:
                self.sock.sendto(packet,
                                 (self.config["esp32_ip"],
                                  self.config["esp32_port"]))
            except Exception:
                pass

        runtime = time.perf_counter() - self.start_time

        print("\nShutdown complete.")
        print(f"Runtime: {runtime:.2f}s")
        print(f"Packets sent: {self.total_packets}")
        print(f"Achieved Hz: {self.total_packets/runtime:.2f}")

        if self.keyboard_listener:
            self.keyboard_listener.stop()
        if self.mouse_listener:
            self.mouse_listener.stop()

        self.sock.close()
        sys.exit(0)

    # ============================================================
    # START
    # ============================================================

    def start(self):
        print("╔══════════════════════════════════════╗")
        print("║   CSR — Controlled Stream Relay      ║")
        print(f"║   Target: {self.config['esp32_ip']}:{self.config['esp32_port']}         ║")
        print(f"║   Rate:   {self.config['send_hz']}Hz                      ║")
        print("║   Crypto: AES-128-GCM                ║")
        print("╚══════════════════════════════════════╝\n")

        self.sender_thread = threading.Thread(
            target=self.sender_loop,
            daemon=True)
        self.sender_thread.start()

        self.keyboard_listener = keyboard.Listener(
            on_press=self.on_key_press,
            on_release=self.on_key_release)
        self.keyboard_listener.start()

        if self.config["mouse_enabled"]:
            self.mouse_listener = mouse.Listener(
                on_move=self.on_move,
                on_click=self.on_click)
            self.mouse_listener.start()

        self.keyboard_listener.join()


# ============================================================
# ENTRY
# ============================================================

if __name__ == "__main__":
    csr = CSR()
    csr.start()