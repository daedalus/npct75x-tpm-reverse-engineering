#!/usr/bin/env python3
"""Bounded offline probe of the DevCap commit-record 16-byte digests.

The March 2026 NPCT7xx Security Target names ``HMAC2`` as the FUM-exit
authenticator.  The 0x20000203 commit command contains two length-prefixed
16-byte values; this script tests whether either is a MAC over the firmware
or setup structures under any candidate key we hold, and whether either is
the AES-CTR key for a firmware chunk.  All work is offline; no TPM access.

Usage:
    python3 tools/fw_hmac2_probe.py
"""

from __future__ import annotations

import hashlib
import hmac
import math
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from Crypto.Cipher import AES  # noqa: E402
from Crypto.Util import Counter as AESCounter  # noqa: E402

from fw_slide_xor import load_stream  # noqa: E402

FW = ROOT / "out" / "firmware"
DEVCAP = FW / "NuvotonTpmDevCap.BIN"
COMMIT_OFFSET = 0x400AE
NV_AUTH = bytes.fromhex(
    "4a2a5d8442d17e746f46ed1d990ee2213250e04005bbded804565ecfdab0afdf"
)
ACTIVE_NONCE = bytes.fromhex("84084823e0e106999174014e2758d73a")
STALE_NONCE = bytes.fromhex("bb178a6a7cad182081d005d6b7ec72b9")


def _dbl(value: bytes) -> bytes:
    carry = value[0] & 0x80
    out = bytes((x << 1) & 0xFF for x in value)
    if carry:
        out = out[:-1] + bytes([out[-1] ^ 0x87])
    return out


def aes_cmac(key: bytes, message: bytes) -> bytes:
    """NIST SP 800-38B AES-CMAC."""
    aes = AES.new(key, AES.MODE_ECB)
    k1 = _dbl(aes.encrypt(bytes(16)))
    k2 = _dbl(k1)
    if message and len(message) % 16 == 0:
        blocks = [message[i:i + 16] for i in range(0, len(message) - 16, 16)]
        last = bytes(a ^ b for a, b in zip(message[-16:], k1))
    else:
        whole = len(message) // 16 * 16
        blocks = [message[i:i + 16] for i in range(0, whole, 16)]
        tail = message[whole:] + b"\x80"
        last = bytes(a ^ b for a, b in zip(tail + bytes(16 - len(tail)), k2))
    x = bytes(16)
    for block in blocks + [last]:
        x = aes.encrypt(bytes(a ^ b for a, b in zip(x, block)))
    return x


def entropy(data: bytes) -> float:
    counts = Counter(data)
    n = len(data)
    return -sum(v / n * math.log2(v / n) for v in counts.values())


def first_write_command(raw: bytes) -> tuple[int, bytes]:
    offset = 0x5820 + 312  # skip the setup command
    while int.from_bytes(raw[offset + 6:offset + 10], "big") != 0x20000202:
        offset += int.from_bytes(raw[offset + 2:offset + 6], "big")
    size = int.from_bytes(raw[offset + 2:offset + 6], "big")
    return offset, raw[offset + 10:offset + size]


def main() -> int:
    raw = DEVCAP.read_bytes()
    commit = raw[COMMIT_OFFSET + 10:COMMIT_OFFSET + 328]
    d1, d2 = commit[0x16:0x26], commit[0x2A:0x3A]
    print(f"d1={d1.hex()} d2={d2.hex()}")

    setup = raw[0x5820:0x5820 + 312]
    blob = setup[10 + 0x26:10 + 0x26 + 256]
    keys: dict[str, bytes] = {
        "nvauth32": NV_AUTH,
        "utf16_novemberrain": "NovemberRain".encode("utf-16le"),
        "ascii_novemberrain": b"NovemberRain",
        "active_nonce": ACTIVE_NONCE,
        "stale_nonce": STALE_NONCE,
        "setup_iv": blob[:16],
        "setup_last16": blob[-16:],
        "commit_d1": d1,
        "commit_d2": d2,
    }
    for i in range(0, 256, 16):
        keys[f"blob16_{i:02x}"] = blob[i:i + 16]

    ct = load_stream(DEVCAP).tobytes()
    _, params = first_write_command(raw)
    body = params[16:]
    nonce, ct0 = body[:16], body[20:-10]
    messages = {
        "ct": ct,
        "setup_params": setup[10:],
        "setup_blob": blob,
        "setup_header": setup[10:10 + 0x26],
        "erase": bytes.fromhex("0008a000000c1000"),
        "d1": d1,
        "d2": d2,
    }

    hits = []
    for name, message in messages.items():
        for alg in ("md5", "sha1", "sha256"):
            digest = hashlib.new(alg, message).digest()
            for cut, value in (("full", digest[:16]), ("last16", digest[-16:])):
                if value in (d1, d2):
                    hits.append(("unkeyed", name, alg, cut))
    for key_name, key in keys.items():
        if len(key) != 16:
            continue
        for name, message in messages.items():
            if aes_cmac(key, message) in (d1, d2):
                hits.append(("cmac", key_name, name))
        for name, message in messages.items():
            for alg in ("md5", "sha1", "sha256"):
                digest = hmac.new(key, message, getattr(hashlib, alg)).digest()
                for cut, value in (("first16", digest[:16]), ("last16", digest[-16:])):
                    if value in (d1, d2):
                        hits.append(("hmac", key_name, name, alg, cut))
    print(f"mac_hits={len(hits)}")
    for hit in hits:
        print(" ", hit)

    ctr_keys = {k: v for k, v in keys.items() if len(v) == 16}
    for key_name, key in ctr_keys.items():
        for iv_name, iv in (("nonce", nonce), ("zero", bytes(16))):
            cipher = AES.new(
                key,
                AES.MODE_CTR,
                counter=AESCounter.new(128, initial_value=int.from_bytes(iv, "big")),
            )
            plain = cipher.decrypt(ct0[:512])
            print(f"ctr {key_name:<18} {iv_name:<5} H={entropy(plain):.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
