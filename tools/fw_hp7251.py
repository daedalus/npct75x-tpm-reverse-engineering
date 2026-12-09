#!/usr/bin/env python3
"""Extract and audit the encrypted NPCT75x streams in HP SoftPaq sp174106.

The 7.2.5.1 SoftPaq ships FU_2.0_7.2.5.1_5.bin, which contains three
independent DevCap-style command sequences (upgrade paths from 7.2.2.0/3.x,
7.2.3.0 and 7.2.5.0).  Each sequence carries 252 0x20000202 writes whose
body is: 16-byte framing, 16-byte IV, big-endian u32 length, ciphertext and
a 10-byte tag.  Everything here is offline; nothing is sent to a TPM.

Usage:
    python3 tools/fw_hp7251.py [HP_BIN [OUTDIR]]
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

WRITE_CC = 0x20000202
FRAMING = bytes.fromhex("0000001c000000100000001000000010")


def parse_sections(raw: bytes) -> list[dict]:
    """Split the HP container into its numbered upgrade-path sections."""
    sections = []
    pos = 0
    while pos + 8 <= len(raw):
        if raw[pos:pos + 3] != b"\xd9\x01\x00":
            break
        idx = raw[pos + 3]
        size = struct.unpack_from(">I", raw, pos + 4)[0]
        end = pos + 8 + size
        off = pos + 8
        cmds = []
        while off + 10 <= end:
            tag, csize = struct.unpack_from(">HI", raw, off)
            if tag not in (0x8001, 0x8002) or csize < 10 or off + csize > end:
                break
            cc = struct.unpack_from(">I", raw, off + 6)[0]
            cmds.append({
                "offset": off,
                "tag": tag,
                "size": csize,
                "cc": cc,
                "params": raw[off + 10:off + csize],
            })
            off += csize
        sections.append({"index": idx, "offset": pos, "end": end,
                         "commands": cmds, "consumed": off == end})
        pos = end
    return sections


def stream_for(section: dict) -> dict:
    writes = [c for c in section["commands"] if c["cc"] == WRITE_CC]
    framed = [w["params"] for w in writes]
    return {
        "index": section["index"],
        "writes": len(writes),
        "ivs": [p[16:32] for p in framed],
        "ciphertexts": [p[36:-10] for p in framed],
        "tags": [p[-10:] for p in framed],
        "setup": next((c["params"] for c in section["commands"]
                       if c["cc"] == 0x20000200), b""),
        "framing_ok": all(p[:16] == FRAMING for p in framed),
        "length_ok": all(struct.unpack(">I", p[32:36])[0] == len(p) - 36
                         for p in framed),
    }


def overlapping(streams: list[dict]) -> list[str]:
    out = []
    for i, a in enumerate(streams):
        for b in streams[i + 1:]:
            label = f"sec{a['index']} vs sec{b['index']}"
            out.append(f"{label}: shared IVs {len(set(a['ivs']) & set(b['ivs']))}, "
                       f"shared tags {len(set(a['tags']) & set(b['tags']))}, "
                       f"shared ciphertext chunks "
                       f"{len(set(a['ciphertexts']) & set(b['ciphertexts']))}")
            same = [i for i, (x, y) in enumerate(
                zip(a["ciphertexts"], b["ciphertexts"])) if x == y]
            out.append(f"{label}: same-index ciphertext matches {len(same)}")
    return out


def main() -> int:
    if len(sys.argv) > 1:
        hp = Path(sys.argv[1])
    else:
        hp = Path("/tmp/opencode/hp7251/extracted/FU_2.0_7.2.5.1_5.bin")
    outdir = Path(sys.argv[2]) if len(sys.argv) > 2 else hp.parent
    raw = hp.read_bytes()
    sections = parse_sections(raw)
    print(f"container: {hp}  {len(raw)} bytes")
    print(f"sections: {[s['index'] for s in sections]}  "
          f"fully consumed: {all(s['consumed'] for s in sections)}")
    streams = []
    for section in sections:
        st = stream_for(section)
        streams.append(st)
        fw = b"".join(st["ciphertexts"])
        name = outdir / f"npct75x_fw_7.2.5.1_sec{st['index']}.bin"
        name.write_bytes(fw)
        digest = hashlib.sha256(fw).hexdigest()
        print(f"sec{st['index']}: writes={st['writes']} bytes={len(fw)} "
              f"sha256={digest}")
        print(f"  framing={st['framing_ok']} lengths={st['length_ok']} "
              f"unique_ivs={len(set(st['ivs']))} unique_tags={len(set(st['tags']))}")
        print(f"  setup_len={len(st['setup'])} "
              f"setup_sha256={hashlib.sha256(st['setup']).hexdigest()}")
        print(f"  wrote {name}")
    print()
    for line in overlapping(streams):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
