# ControlledStreamRelay (CSR)

Encrypted UDP input relay for keyboard/mouse control testing.

## Files

- `CSR.py`: main sender, captures input and sends AES-GCM encrypted UDP packets.
- `csr_config.json`: runtime config (target IP/port, rate, key, mode).
- `csr_debug_input.py`: local input debugger (no UDP, no encryption).
- `csr_debug_receiver.py`: UDP receiver/decryptor for packet inspection.
- `requirments.txt`: Python dependencies for this repo.

## Packet Format

- Plaintext payload: `struct "<HBBhh"` (8 bytes)
  - `seq` (uint16)
  - `cmd` (uint8)
  - `flags` (uint8)
  - `dx` (int16)
  - `dy` (int16)
- Encrypted packet: `nonce(12) + tag(16) + ciphertext(8)` = 36 bytes
- Cipher: AES-128-GCM (`pycryptodome`)

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirments.txt
```

## Configuration

Edit `csr_config.json`:

- `esp32_ip`, `esp32_port`: UDP destination for sender
- `send_hz`: transmit rate (default `250`)
- `aes_key_hex`: 32 hex chars (16 bytes)
- `mode`: `LAN` or `INTERNET`
- `mouse_enabled`: enable/disable mouse capture

Use the same AES key in `csr_debug_receiver.py` if you want to decrypt captured packets.

## Run

Main sender:

```bash
python CSR.py
```

Input-only debugger:

```bash
python csr_debug_input.py
```

Receiver/decryptor:

```bash
python csr_debug_receiver.py
```

## Controls

- `W/A/S/D`: movement bits
- `Shift`: flag bit (`0x20`)
- Mouse buttons: flag bits (`left=0x01`, `right=0x02`, `middle=0x04`)
- `Space`: emergency stop packet (`cmd=0x80`)
- `Esc`: shutdown

## Troubleshooting

- `WinError 10048` on receiver bind:
  - Cause: another process already owns the same UDP address/port.
  - Example in this project: starting `csr_debug_receiver.py` twice on the same `LISTEN_IP`/`LISTEN_PORT`.
  - Fix: stop the old process or change `LISTEN_PORT`.
- No input captured:
  - Try running terminal as Administrator.
  - Ensure security software is not blocking keyboard/mouse hooks.
- No packets received:
  - Verify sender `esp32_ip`/`esp32_port` matches receiver bind target.
  - Allow UDP traffic through Windows Firewall for the chosen port.
