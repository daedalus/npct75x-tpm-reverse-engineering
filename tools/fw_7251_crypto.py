#!/usr/bin/env python3
"""Offline cryptanalysis of the three 7.2.5.1 firmware streams in sp174106.

Uses the new 7.2.5.1 setup blobs, per-section metadata and per-chunk IVs as
key material, then tests each candidate against every stream with AES-CTR
entropy, known-plaintext prefixes and AES-GCM/EAX tag verification.
Nothing here talks to a TPM.

Usage:
    python3 tools/fw_7251_crypto.py [HP_BIN]
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import math
import sys
from pathlib import Path

from fw_hp7251 import parse_sections, stream_for

NV_AUTH = bytes.fromhex(
    "4a2a5d8442d17e746f46ed1d990ee2213250e04005bbded804565ecfdab0afdf")
PLAINTEXTS = {
    "zeros": bytes(16),
    "ARM vector": bytes.fromhex("00020000") + bytes(12),
    "8051 LJMP": bytes.fromhex("020000") + bytes(13),
    "version 7.2.5.1": b"7.2.5.1" + bytes(9),
    "gzip": bytes.fromhex("1f8b0800") + bytes(12),
}


def entropy(data: bytes) -> float:
    counts = collections.Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def candidate_keys(sections: list[dict], streams: list[dict]) -> list[tuple[str, bytes]]:
    keys: list[tuple[str, bytes]] = []

    def add(label: str, key: bytes) -> None:
        if len(key) in (16, 24, 32):
            keys.append((label, key))

    seeds = ["NovemberRain", "NovemberRain\0", "novemberrain", NV_AUTH.hex(),
             "NPCT75x", "7.2.5.1", "7.2.2.0", "Nuvoton", "DevCap",
             "sp174106", "FU_2.0_7.2.5.1_5.bin"]
    for s in seeds:
        b = s.encode()
        for name, digest in (("sha256", hashlib.sha256(b).digest()),
                             ("sha512", hashlib.sha512(b).digest()),
                             ("md5", hashlib.md5(b).digest())):
            add(f"{name}({s})", digest[:16])
            add(f"{name}({s})[16:32]", digest[16:32])
        add(f"utf16le({s})", s.encode("utf-16le")[:16].ljust(16, b"\0"))
        add(f"raw({s})", b[:16].ljust(16, b"\0"))
        add(f"hmac-november({s})",
            hmac.new("NovemberRain".encode("utf-16le") + b"\0\0", b,
                     hashlib.sha256).digest())
        add(f"hmac-auth({s})", hmac.new(NV_AUTH, b, hashlib.sha256).digest())

    for section, st in zip(sections, streams):
        idx = st["index"]
        setup = st["setup"]
        for label, data in ((f"sec{idx} setup", setup),
                            (f"sec{idx} setup sha", hashlib.sha256(setup).digest()),
                            (f"sec{idx} setup sha512", hashlib.sha512(setup).digest())):
            add(label, data[:16])
            add(label + "[16:32]", data[16:32] if len(data) >= 32 else b"")
            for off in range(max(0, len(data) - 15)):
                add(f"{label}+0x{off:x}", data[off:off + 16])
        for pos in range(0, len(setup) - 15):
            add(f"sec{idx} setup+0x{pos:x}", setup[pos:pos + 16])
        for n, iv in enumerate(st["ivs"][:32]):
            add(f"sec{idx} iv{n}", iv)
            add(f"sec{idx} sha256(iv{n})", hashlib.sha256(iv).digest())
            add(f"sec{idx} hmac-auth(iv{n})",
                hmac.new(NV_AUTH, iv, hashlib.sha256).digest())
        for n, tag in enumerate(st["tags"][:8]):
            add(f"sec{idx} tag{n}", tag.ljust(16, b"\0"))

    seen: set[bytes] = set()
    unique = []
    for label, key in keys:
        if key not in seen:
            seen.add(key)
            unique.append((label, key))
    return unique


def test_streams(streams: list[dict], keys: list[tuple[str, bytes]]) -> list[str]:
    out = []
    try:
        from Crypto.Cipher import AES
    except ImportError:
        return ["SKIPPED: pycryptodome unavailable"]

    low = []
    plaintext = []
    tag_hits = []
    for st in streams:
        idx = st["index"]
        probe = st["ciphertexts"][0][:4096]
        iv = st["ivs"][0]
        ct = st["ciphertexts"][0]
        tag = st["tags"][0]
        for label, key in keys:
            dec = AES.new(key, AES.MODE_CTR, nonce=b"",
                          initial_value=0).decrypt(probe)
            e = entropy(dec)
            if e < 7.5:
                low.append((e, f"sec{idx}", label))
            for name, plain in PLAINTEXTS.items():
                if dec[:len(plain)] == plain:
                    plaintext.append((f"sec{idx}", name, label))
            aes_key = key[:16]
            try:
                if AES.new(aes_key, AES.MODE_GCM, nonce=iv).decrypt_and_verify(ct, tag):
                    tag_hits.append((f"sec{idx}", "GCM", label))
            except ValueError:
                pass
            try:
                if AES.new(aes_key, AES.MODE_EAX, nonce=iv).decrypt_and_verify(ct, tag):
                    tag_hits.append((f"sec{idx}", "EAX", label))
            except ValueError:
                pass

    out.append(f"candidate keys: {len(keys)}")
    out.append(f"AES-CTR low-entropy hits (<7.5): {len(low)}")
    for e, sec, label in sorted(low)[:10]:
        out.append(f"  {sec} {label}: entropy={e:.4f}")
    out.append(f"known-plaintext prefix hits: {len(plaintext)}")
    for sec, name, label in plaintext[:10]:
        out.append(f"  {sec} {name} via {label}")
    out.append(f"GCM/EAX tag verification hits: {len(tag_hits)}")
    for sec, mode, label in tag_hits[:10]:
        out.append(f"  {sec} {mode} via {label}")
    return out


def main() -> int:
    hp = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        "/tmp/opencode/hp7251/extracted/FU_2.0_7.2.5.1_5.bin")
    raw = hp.read_bytes()
    sections = parse_sections(raw)
    streams = [stream_for(s) for s in sections]
    keys = candidate_keys(sections, streams)
    print(f"container: {hp}  {len(raw)} bytes")
    print(f"sections: {[s['index'] for s in sections]}")
    for line in test_streams(streams, keys):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
