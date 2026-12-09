#!/usr/bin/env python3
"""Scan firmware corpora for 0xFED40080 (CRB buffer PA) and 0xFED40000 (TPM MMIO base).

Run from the repo root; ROOTS are relative paths into the local corpora
(opencode/bios FV extracts, out/firmware, DevCap packages). Findings in
knowledge/NPCT75x.md §10.54. For this machine's own FV, carve spi_dump.bin
@0x6F3000 (7,327,744 B), binwalk-extract it, and point the same patterns at
the extracted tree (module F24A8 there).
"""
import os, sys

PATTERNS = {
    "FED40080_LE": bytes.fromhex("8000d4fe"),
    "FED40080_BE": bytes.fromhex("fed40080"),
    "FED40000_LE": bytes.fromhex("0000d4fe"),
    "FED40000_BE": bytes.fromhex("fed40000"),
    "FED40080_ASCII": b"FED40080",
    "fed40080_ascii": b"fed40080",
}

ROOTS = [
    "opencode/bios",
    "opencode/spi_dump.bin",
    "out/firmware",
    "opencode/fwpkg",
    "opencode/hp",
    "opencode/devcap2",
    "opencode/ifxcap",
    "opencode/devcapwin",
]
EXTRA_FILES = [f"opencode/{f}" for f in os.listdir("opencode") if f.startswith("pe_") and f.endswith(".bin")]

def files_under(root):
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirs, names in os.walk(root):
        if ".git" in dirs: dirs.remove(".git")
        for n in names:
            yield os.path.join(dirpath, n)

total_hits = 0
for root in ROOTS + EXTRA_FILES:
    for path in files_under(root):
        try:
            data = open(path, "rb").read()
        except OSError as e:
            print(f"SKIP {path}: {e}")
            continue
        for name, pat in PATTERNS.items():
            start = 0
            hits = []
            while True:
                i = data.find(pat, start)
                if i < 0: break
                hits.append(i)
                start = i + 1
            for i in hits:
                total_hits += 1
                ctx = data[max(0,i-16):i+len(pat)+16]
                print(f"{name} {path} @0x{i:x} ctx={ctx.hex()}")
print(f"TOTAL hits: {total_hits}")
