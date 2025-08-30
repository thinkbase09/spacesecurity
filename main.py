"""
Satellite ↔ Earth Secure Link Simulation
Author: [Your Name]
Date: 2025

Educational prototype of a Delay/Disruption Tolerant Network (DTN) 
security model using pre-shared rotating keys. 
⚠️ DO NOT use for real-world security.
"""

import os
import hmac
import hashlib
import random
from dataclasses import dataclass, field
from typing import List, Tuple, Optional
import pandas as pd


# -------------------------------
# 🔑 Key Schedule
# -------------------------------
def hkdf_chain(master: bytes, count: int) -> List[bytes]:
    """Derive 'count' session keys from a master secret (simple HKDF-like)."""
    keys = []
    for i in range(1, count+1):
        msg = b"KEY" + i.to_bytes(4, "big")
        ki = hmac.new(master, msg, hashlib.sha256).digest()
        keys.append(ki)
    return keys


# -------------------------------
# 🔐 Simple Stream Cipher (XOR with HMAC keystream)
# -------------------------------
def keystream_block(key: bytes, nonce: bytes, counter: int, length: int) -> bytes:
    out = b""
    ctr = counter
    while len(out) < length:
        block = hmac.new(key, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
        out += block
        ctr += 1
    return out[:length]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt(key: bytes, plaintext: bytes) -> Tuple[bytes, bytes, bytes]:
    """Encrypt plaintext and attach HMAC tag."""
    nonce = os.urandom(12)
    ks = keystream_block(key, nonce, 0, len(plaintext))
    ciphertext = xor_bytes(plaintext, ks)
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    return nonce, ciphertext, tag


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> Tuple[bool, Optional[bytes]]:
    """Verify integrity then decrypt."""
    calc = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(calc, tag):
        return False, None
    ks = keystream_block(key, nonce, 0, len(ciphertext))
    plaintext = xor_bytes(ciphertext, ks)
    return True, plaintext


# -------------------------------
# 🌍🛰️ Simulation Environment
# -------------------------------
@dataclass
class LinkEnv:
    sessions: int
    drop_prob: float = 0.25
    min_delay_ms: int = 50
    max_delay_ms: int = 300
    rng: random.Random = field(default_factory=lambda: random.Random(42))

    def transmit(self, packet: bytes) -> Tuple[bool, float]:
        if self.rng.random() < self.drop_prob:
            return False, 0.0
        delay_ms = self.rng.randint(self.min_delay_ms, self.max_delay_ms)
        return True, float(delay_ms)


@dataclass
class Node:
    name: str
    key_schedule: List[bytes]
    cursor: int = 0

    def current_key(self) -> bytes:
        return self.key_schedule[self.cursor]

    def advance_key(self):
        if self.cursor < len(self.key_schedule) - 1:
            self.cursor += 1


# -------------------------------
# 🚀 Simulation Runner
# -------------------------------
def simulate(num_sessions: int = 6, drop_prob: float = 0.3) -> pd.DataFrame:
    master = b"MASTER-SECRET-SPACE-LINK-2025"
    schedule = hkdf_chain(master, num_sessions)

    earth = Node("Earth", schedule)
    sat = Node("Satellite", schedule)
    env = LinkEnv(num_sessions, drop_prob=drop_prob)

    log_rows = []

    for t in range(num_sessions):
        msg = f"[T{t+1}] NAV,ATT: point-to({35.0+t*0.1:.2f},{129.0+t*0.1:.2f}); cmd=CAL-STAR".encode()
        key_e = earth.current_key()
        key_s = sat.current_key()

        nonce, ct, tag = encrypt(key_e, msg)
        packet = nonce + ct + tag

        delivered, delay_ms = env.transmit(packet)

        if not delivered:
            status = "DROP"
            ok = None
            plaintext = ""
        else:
            nonce_rx = packet[:12]
            tag_rx = packet[-32:]
            ct_rx = packet[12:-32]
            ok, plaintext_bytes = decrypt(key_s, nonce_rx, ct_rx, tag_rx)
            status = "OK" if ok else "AUTH_FAIL"
            plaintext = plaintext_bytes.decode(errors="ignore") if ok else ""

        # Advance session keys
        earth.advance_key()
        sat.advance_key()

        log_rows.append({
            "Session": f"T{t+1}",
            "Delivered": delivered,
            "Delay(ms)": delay_ms,
            "Status": status,
            "Plaintext": plaintext
        })

    return pd.DataFrame(log_rows)


# -------------------------------
# 🧪 Main
# -------------------------------
if __name__ == "__main__":
    df = simulate(8, drop_prob=0.3)
    print("\n--- Earth ↔ Satellite Secure Link Simulation ---\n")
    print(df.to_string(index=False))
