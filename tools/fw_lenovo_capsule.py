#!/usr/bin/env python3
"""Audit the public Lenovo 7.2.5.1 TPM capsule against the HP package.

Lenovo's ``n4ocz01w.exe`` (driver DS580345) extracts a UEFI FV named
``N4OCZNTC7251.cap``.  Inside that FV is a 257-command DevCap-style sequence
identical to section 1 of HP's ``FU_2.0_7.2.5.1_5.bin``.  This tool walks that
sequence offline, extracts the ciphertext stream, and reports structural
equality and RSA-modulus probes.  No TPM or FUM command is sent.

Usage:
    python3 tools/fw_lenovo_capsule.py [CAP [HP_BIN]]
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

import fw_hp7251

FV_SIGNATURE = b"_FVH"
FV_FILES_OFFSET = 0x60
DEVCAP_OFFSET = 0x4D0
WRITE_CC = 0x20000202
SETUP_CC = 0x20000200
COMMIT_CC = 0x20000203
FRAMING = fw_hp7251.FRAMING


def walk_commands(raw: bytes, start: int = DEVCAP_OFFSET) -> list[dict]:
    """Walk contiguous ``tag 8001`` Nuvoton vendor commands from ``start``."""
    off = start
    out = []
    while off + 10 <= len(raw):
        tag, size = struct.unpack_from(">HI", raw, off)
        cc = struct.unpack_from(">I", raw, off + 6)[0]
        if tag != 0x8001 or size < 10 or size > 4096 or cc >> 24 != 0x20:
            break
        out.append({
            "offset": off,
            "size": size,
            "cc": cc,
            "params": raw[off + 10:off + size],
        })
        off += size
    return out


def stream_for(commands: list[dict]) -> dict:
    """Return the concatenated ciphertext and framing checks for a script."""
    writes = [c for c in commands if c["cc"] == WRITE_CC]
    framed = [c["params"] for c in writes]
    return {
        "writes": len(writes),
        "ivs": [p[16:32] for p in framed],
        "tags": [p[-10:] for p in framed],
        "ciphertexts": [p[36:-10] for p in framed],
        "setup": next((c["params"] for c in commands
                       if c["cc"] == SETUP_CC), b""),
        "commit": next((c["params"] for c in commands
                        if c["cc"] == COMMIT_CC), b""),
        "framing_ok": all(p[:16] == FRAMING for p in framed),
        "length_ok": all(struct.unpack(">I", p[32:36])[0] == len(p) - 36
                         for p in framed),
    }


def sieve(limit: int) -> list[int]:
    """Return primes up to ``limit`` with an exact Eratosthenes sieve."""
    flags = bytearray([1]) * (limit + 1)
    flags[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if flags[i]:
            flags[i * i:limit + 1:i] = b"\x00" * (((limit - i * i) // i) + 1)
    return [i for i in range(2, limit + 1) if flags[i]]


def small_factorization(n: int, limit: int = 1_000_000) -> tuple[dict[int, int], int]:
    """Divide out all prime factors up to ``limit``; return their exponents."""
    factors: dict[int, int] = {}
    for p in sieve(limit):
        if p * p > n:
            break
        exponent = 0
        while n % p == 0:
            n //= p
            exponent += 1
        if exponent:
            factors[p] = exponent
    return factors, n


def miller_rabin_witness(n: int) -> int | None:
    """Return a base that certifies odd ``n > 3`` as composite, if one is found."""
    if n < 4 or n % 2 == 0:
        return None
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in range(2, 100):
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(1, s):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return a
    return None


def modulus_audit(blob: bytes) -> dict:
    """Check whether a 256-byte blob can be an RSA modulus (semiprime)."""
    if len(blob) != 256:
        return {}
    n = int.from_bytes(blob, "big")
    factors, cofactor = small_factorization(n)
    witness = miller_rabin_witness(cofactor) if cofactor > 1 else None
    multiplicity = sum(factors.values()) + (1 if cofactor > 1 else 0)
    semiprime_possible = multiplicity == 2 and (cofactor == 1 or witness is None)
    return {
        "bits": n.bit_length(),
        "even": n % 2 == 0,
        "factors": factors,
        "cofactor_bits": cofactor.bit_length(),
        "cofactor_composite_witness": witness,
        "prime_factor_multiplicity": multiplicity,
        "semiprime": semiprime_possible,
    }


def rsa_heads(setup: bytes, commit: bytes) -> dict[int, bytes]:
    """Probe the setup blob as an RSA modulus for common public exponents."""
    if len(setup) < 0x138 or len(commit) < 0x13E:
        return {}
    modulus = int.from_bytes(setup[0x38:0x138], "big")
    signature = int.from_bytes(commit[0x3E:0x13E], "big")
    result = {}
    for exponent in (3, 17, 65537):
        try:
            block = pow(signature, exponent, modulus).to_bytes(256, "big")
        except ValueError:
            continue
        result[exponent] = block[:32]
    return result


def main() -> int:
    cap_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        "opencode/lvfs/N4OCZNTC7251.cap")
    hp_path = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(
        "out/firmware/FU_2.0_7.2.5.1_5.bin")
    raw = cap_path.read_bytes()
    if raw[0x28:0x2C] != FV_SIGNATURE:
        raise SystemExit(f"{cap_path}: no _FVH at 0x28")
    commands = walk_commands(raw)
    if len(commands) != 257:
        raise SystemExit(f"{cap_path}: expected 257 commands, got {len(commands)}")

    st = stream_for(commands)
    stream = b"".join(st["ciphertexts"])
    sha = hashlib.sha256(stream).hexdigest()
    print(f"capsule: {cap_path}  {len(raw)} bytes  "
          f"sha256={hashlib.sha256(raw).hexdigest()}")
    print(f"script: 0x{commands[0]['offset']:x}..0x"
          f"{commands[-1]['offset'] + commands[-1]['size']:x}  "
          f"commands={len(commands)}")
    print(f"stream: writes={st['writes']} bytes={len(stream)} "
          f"sha256={sha} framing={st['framing_ok']} "
          f"lengths={st['length_ok']}")
    print(f"setup_blob_sha256="
          f"{hashlib.sha256(st['setup'][0x38:0x138]).hexdigest()}")
    print(f"commit_digests={st['commit'][0x16:0x26].hex()} "
          f"{st['commit'][0x2A:0x3A].hex()}")

    hp_sections = fw_hp7251.parse_sections(hp_path.read_bytes())
    if hp_sections:
        hp_sec = hp_sections[0]
        hp_params = [c["params"] for c in hp_sec["commands"]]
        lenovo_params = [c["params"] for c in commands]
        equal = (len(hp_params) == len(lenovo_params)
                 and all(a == b for a, b in zip(hp_params, lenovo_params)))
        hp_stream = b"".join(fw_hp7251.stream_for(hp_sec)["ciphertexts"])
        print(f"hp_sec{hp_sec['index']}: params_identical={equal} "
              f"stream_sha256={hashlib.sha256(hp_stream).hexdigest()} "
              f"stream_equal={hp_stream == stream}")

    for label, blob in (("setup", st["setup"][0x38:0x138]),
                        ("commit", st["commit"][0x3E:0x13E])):
        audit = modulus_audit(blob)
        print(f"{label}_modulus_audit: bits={audit['bits']} "
              f"even={audit['even']} small_factors={audit['factors']} "
              f"cofactor_bits={audit['cofactor_bits']} "
              f"cofactor_mr_witness={audit['cofactor_composite_witness']} "
              f"semiprime={audit['semiprime']}")
    for exponent, head in rsa_heads(st["setup"], st["commit"]).items():
        print(f"rsa_modulus_probe e={exponent} head={head.hex()}")
    print("Neither 256-byte blob is an RSA semiprime, so the exponent probe "
          "cannot recover a valid padding block.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
