#!/usr/bin/env python3
"""A1 (DPA/EM on FUM AES-CTR decrypt) host-side prep, 2026-12-09.

Builds the CPA known-input dataset from a canonical NPCT75x update
image: chunk layout is IV(16) || len_BE32(4) || AES-CTR ciphertext
(906 B full chunks, 394 B last; dossier section 10.64). In AES-CTR
the initial counter block of each chunk is the IV itself, so every
chunk gives a fully known first-block AES input -- the standard CPA
target is Sbox[IV[i] ^ key[i]] (Hamming-weight model), byte i.

Also emits, per chunk, the size of the matching 0x20000202 write
command in the DevCap script (trigger timing: the LPC-carried write
is the sync marker for the chunk's decrypt burst).

Usage: python3 tools/a1_cpa_prep.py <image.bin> <devcap.BIN> <outdir>
Writes <outdir>/chunks.csv and <outdir>/summary.json.
"""
import csv
import hashlib
import json
import struct
import sys
from pathlib import Path


def parse_chunks(data: bytes):
    chunks = []
    off = 0
    idx = 0
    while off < len(data):
        iv = data[off:off + 16]
        ln = struct.unpack(">I", data[off + 16:off + 20])[0]
        if len(iv) < 16 or ln == 0 or off + 20 + ln > len(data) + 0:
            raise ValueError(f"bad chunk {idx} at {off}: len={ln}")
        chunks.append({
            "index": idx,
            "offset": off,
            "iv_hex": iv.hex(),
            "ct_len": ln,
            "blocks": (ln + 15) // 16,
            "sha256_ct": hashlib.sha256(
                data[off + 20:off + 20 + ln]).hexdigest(),
        })
        off += 20 + ln
        idx += 1
    if off != len(data):
        raise ValueError(f"trailing {len(data) - off} bytes")
    return chunks


def devcap_write_sizes(cap: bytes):
    """Wire sizes of 0x20000202 commands in a DevCap script, in order."""
    sizes = []
    pos = 0
    while True:
        i = cap.find(b"\x80\x01", pos)
        if i < 0 or i + 10 > len(cap):
            break
        sz = struct.unpack(">I", cap[i + 2:i + 6])[0]
        cc = struct.unpack(">I", cap[i + 6:i + 10])[0]
        if cc == 0x20000202 and 10 <= sz <= 4096 and i + sz <= len(cap):
            sizes.append(sz)
        pos = i + 2
    return sizes


def main(argv):
    if len(argv) != 4:
        print(__doc__)
        return 2
    img_p, cap_p, out_p = map(Path, argv[1:4])
    data = img_p.read_bytes()
    chunks = parse_chunks(data)
    sizes = devcap_write_sizes(cap_p.read_bytes())
    if len(sizes) != len(chunks):
        print(f"WARN: {len(sizes)} writes vs {len(chunks)} chunks",
              file=sys.stderr)
    for c in chunks:
        c["write_wire_size"] = sizes[c["index"]] if c["index"] < len(sizes) else None
    out_p.mkdir(parents=True, exist_ok=True)
    with open(out_p / "chunks.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(chunks[0].keys()))
        w.writeheader()
        w.writerows(chunks)
    summary = {
        "image": str(img_p),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "chunks": len(chunks),
        "total_blocks": sum(c["blocks"] for c in chunks),
        "first_iv": chunks[0]["iv_hex"],
        "write_wire_sizes": sizes,
    }
    (out_p / "summary.json").write_text(json.dumps(summary, indent=2))
    print(f"{img_p.name}: {len(chunks)} chunks, "
          f"{summary['total_blocks']} AES blocks, "
          f"writes={len(sizes)} "
          f"wire_size_range={min(sizes) if sizes else '-'}.."
          f"{max(sizes) if sizes else '-'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
