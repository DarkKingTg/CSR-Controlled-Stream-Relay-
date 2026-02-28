# csr_input_debug.py
# Real-time CSR input state debugger (no encryption, no UDP)

import threading
import time
import struct
from pynput import keyboard, mouse

SEND_HZ = 250
INTERVAL = 1.0 / SEND_HZ

# ================================
# STATE
# ================================

pressed_keys = set()
key_lock = threading.Lock()

mouse_lock = threading.Lock()
acc_dx = 0
acc_dy = 0

mouse_left = False
mouse_right = False
mouse_middle = False

running = True
seq = 0


# ================================
# BITFLAG BUILDERS
# ================================

def build_cmd():
    cmd = 0
    with key_lock:
        if 'w' in pressed_keys:
            cmd |= 0x01
        if 's' in pressed_keys:
            cmd |= 0x02
        if 'a' in pressed_keys:
            cmd |= 0x04
        if 'd' in pressed_keys:
            cmd |= 0x08
        if 'space' in pressed_keys:
            cmd = 0x80
    return cmd


def build_flags():
    flags = 0
    if mouse_left:
        flags |= 0x01
    if mouse_right:
        flags |= 0x02
    if mouse_middle:
        flags |= 0x04
    if 'shift' in pressed_keys:
        flags |= 0x20
    return flags


# ================================
# KEYBOARD HANDLERS
# ================================

def on_key_press(key):
    global running

    try:
        if key == keyboard.Key.esc:
            running = False
            return False

        if key == keyboard.Key.space:
            with key_lock:
                pressed_keys.clear()
                pressed_keys.add('space')
            return

        if key == keyboard.Key.shift:
            with key_lock:
                pressed_keys.add('shift')
            return

        if hasattr(key, 'char') and key.char:
            with key_lock:
                pressed_keys.add(key.char.lower())

    except Exception:
        pass


def on_key_release(key):
    try:
        if key == keyboard.Key.space:
            with key_lock:
                pressed_keys.discard('space')
            return

        if key == keyboard.Key.shift:
            with key_lock:
                pressed_keys.discard('shift')
            return

        if hasattr(key, 'char') and key.char:
            with key_lock:
                pressed_keys.discard(key.char.lower())

    except Exception:
        pass


# ================================
# MOUSE HANDLERS
# ================================

def on_click(x, y, button, pressed):
    global mouse_left, mouse_right, mouse_middle

    if button == mouse.Button.left:
        mouse_left = pressed
    elif button == mouse.Button.right:
        mouse_right = pressed
    elif button == mouse.Button.middle:
        mouse_middle = pressed


def on_move(x, y):
    global acc_dx, acc_dy

    if not mouse_left:
        return

    # We don’t have delta from pynput directly,
    # so we calculate it using static storage.
    if not hasattr(on_move, "last"):
        on_move.last = (x, y)
        return

    dx = x - on_move.last[0]
    dy = y - on_move.last[1]

    on_move.last = (x, y)

    with mouse_lock:
        acc_dx += dx
        acc_dy += dy


# ================================
# SENDER LOOP (SIMULATION)
# ================================

def sender_loop():
    global seq, acc_dx, acc_dy

    next_send = time.perf_counter()

    while running:
        now = time.perf_counter()

        if now >= next_send:
            next_send += INTERVAL

            cmd = build_cmd()
            flags = build_flags()

            with mouse_lock:
                dx = acc_dx
                dy = acc_dy
                acc_dx = 0
                acc_dy = 0

            # Clamp to int16
            dx = max(-32768, min(32767, dx))
            dy = max(-32768, min(32767, dy))

            payload = struct.pack("<HBBhh", seq, cmd, flags, dx, dy)

            print(
                f"\rSEQ:{seq:05d} "
                f"CMD:0x{cmd:02X} "
                f"FLAGS:0x{flags:02X} "
                f"DX:{dx:4d} "
                f"DY:{dy:4d}",
                end=""
            )

            seq = (seq + 1) & 0xFFFF

        else:
            time.sleep(0.0001)


# ================================
# MAIN
# ================================

print("CSR INPUT DEBUG MODE")
print("Press ESC to exit.\n")

keyboard_listener = keyboard.Listener(
    on_press=on_key_press,
    on_release=on_key_release
)

mouse_listener = mouse.Listener(
    on_move=on_move,
    on_click=on_click
)

keyboard_listener.start()
mouse_listener.start()

sender_loop()

keyboard_listener.stop()
mouse_listener.stop()

print("\nExited cleanly.")