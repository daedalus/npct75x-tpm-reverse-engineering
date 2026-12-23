#!/usr/bin/env python3
"""Offline audit of the Lenovo 7.2.5.1 LVFS NPCT75x UEFI capsule and drivers.

Artifacts (extracted from ``n4ocz01w.exe``, Lenovo DS580345, see
``opencode/lvfs/README.md``):

* ``N4OCZNTC7251.cap``            UEFI FV (774144 B) holding 4 FFS files
* ``NuvotonFwManagementDxe.efi``  FMP provider, direct TIS + FUM sender
* ``NuvotonFmpDevice.efi``        Lenovo FMP glue + TPM firmware backup

The tool is purely offline: it parses PE/FV/FFS headers, extracts strings,
GUIDs, embedded TPM command templates, the FMP protocol function table and
the TPMD backup header constants.  It never opens /dev/tpm*, never loads a
kernel module and never sends a command.

Usage:
    python3 tools/lvfs_fmp_audit.py [LVFS_DIR [--json]]
"""

from __future__ import annotations

import json
import struct
import sys
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from tpm_re.tables import KNOWN_CC, describe_cc  # noqa: E402

DEFAULT_DIR = REPO / "opencode" / "lvfs"
CAPSULE_NAME = "N4OCZNTC7251.cap"
FWM_NAME = "NuvotonFwManagementDxe.efi"
FMP_NAME = "NuvotonFmpDevice.efi"

# Exact byte pattern of "return EFI_UNSUPPORTED" (movabs $0x8000000000000003,%rax; ret)
STUB_RETURN_UNSUPPORTED = bytes.fromhex("48b80300000000000080c3")

# Code-synthesized TPM command immediates in NuvotonFwManagementDxe.efi.
CODE_IMMEDIATES = {
    "PolicyCommandCode_hdr_18B": bytes.fromhex("48b88001000000120000"),
    "PolicyCommandCode_CC_0x16c": bytes.fromhex("66c7842438030000016c"),
    "PolicyCommandCode_arg_0x20000200": bytes.fromhex(
        "c784243e03000020000200"),
    "SetPrimaryPolicy_CC_0x12e": bytes.fromhex("c74424320000012e"),
    "SetPrimaryPolicy_handle_PLATFORM": bytes.fromhex("c74424364000000c"),
}

# GUIDs the drivers use by name.  Labels are from the UEFI/TPM specs where the
# GUID is standard, otherwise the driver's own role is described.
KNOWN_GUIDS = {
    "5b1b31a1-9562-11d2-8e3f-00a0c969723b": "EFI_LOADED_IMAGE_PROTOCOL",
    "86c77a67-0b97-4633-a187-49104d0685c7": "EFI_FIRMWARE_MANAGEMENT_PROTOCOL",
    "607f766c-7455-42be-930b-e4d76db2720f": "EFI_TCG2_PROTOCOL",
    "f541796d-a62e-4954-a775-9584f61b9cdd": "EFI_TCG_PROTOCOL",
    "7739f24c-93d7-11d4-9a3a-0090273fc14d": "gEfiHobListGuid",
    "220e73b6-6bdb-4413-8405-b974b108619a": "protocol used with LoadedImage->DeviceHandle to look up FV sections",
    "0379be4e-d706-437d-b037-edb82fb772a4": "protocol located at driver entry (0x4218)",
    "19ee75b9-8e6b-41ca-a10c-92205067d03a": "optional protocol located in init (0x41f0)",
    "2a4dc6b7-41f5-45dd-b46f-2dd334c1cf65": "variable GUID: LenovoBiosFeature",
    "da48669f-63cc-4c23-bd99-78a09ff989c4": "variable GUID: TdkFlashProgress",
    "24879601-5ce0-4ca5-9ba1-e4183ff5a830": "variable GUID: TpmFwBackupVerifyStatus/TpmFwEsrtEntry",
    "ceaf299f-3dff-40b1-812a-c0189a53f8d9": "variable GUID: EventLog",
    "efac70de-de3f-55c0-8af5-0684900a7cfe": "TPM firmware ESRT FwClass / PLDFS variable GUID",
    "3266f223-8abf-451c-9b7e-adf3000d171a": "capsule RAW file: 7.2.5.1 DevCap script (3 segments)",
    "7bf0710f-d86e-46ae-b661-59ca625b8b70": "GUID array entry 1 (no matching file in this capsule)",
    "0eb9bda9-3010-493a-a6a8-b5e80eddf870": "FMP ImageTypeId (NPCT75x TPM firmware)",
}


# --------------------------------------------------------------------------- utils
def _guid(data: bytes, offset: int) -> str:
    return str(uuid.UUID(bytes_le=bytes(data[offset:offset + 16])))


def _is_ascii_text(blob: bytes) -> bool:
    """True for printable ASCII or UTF-16LE text (NUL-interleaved)."""
    textish = all(0x20 <= b < 0x7F or b in (9, 10, 13) for b in blob)
    if textish:
        return True
    if all(b == 0 or 0x20 <= b < 0x7F or b in (9, 10, 13) for b in blob):
        # UTF-16LE text: every other byte is NUL (or short trailing run)
        even = blob[0::2]
        odd = blob[1::2]
        if all(b == 0 for b in odd):
            return True
        if all(b == 0 for b in even):
            return True
    return False


# ------------------------------------------------------------------------ PE/COFF
def parse_pe(data: bytes) -> dict:
    """Return machine, entry-point and section table of a PE32+ image."""
    if data[:2] != b"MZ":
        raise ValueError("not a PE image")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    machine, nsec = struct.unpack_from("<HH", data, pe_off + 4)
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt = pe_off + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    entry = struct.unpack_from("<I", data, opt + 0x10)[0]
    sections = []
    sh = opt + opt_size
    for i in range(nsec):
        raw = data[sh + i * 40:sh + i * 40 + 40]
        name = raw[:8].rstrip(b"\0").decode("latin1")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", raw, 8)
        sections.append({
            "name": name, "vaddr": vaddr, "vsize": vsize,
            "rawsize": rsize, "offset": roff,
        })
    return {"machine": machine, "magic": magic, "entry": entry,
            "sections": sections}


def pe_section(pe: dict, name: str) -> dict:
    for sec in pe["sections"]:
        if sec["name"] == name:
            return sec
    raise KeyError(name)


def vma_to_offset(pe: dict, vma: int) -> int | None:
    for sec in pe["sections"]:
        size = max(sec["rawsize"], sec["vsize"])
        if sec["vaddr"] <= vma < sec["vaddr"] + size:
            return sec["offset"] + (vma - sec["vaddr"])
    return None


# ------------------------------------------------------------------------ FV/FFS
FFS_FILE_STATE_VALID = 0xF8


def parse_fv(data: bytes) -> dict:
    """Parse an EFI firmware volume and walk its FFS file headers."""
    if data[0x28:0x2C] != b"_FVH":
        raise ValueError("no _FVH signature at 0x28")
    fs_guid = _guid(data, 0x10)
    fv_length = struct.unpack_from("<Q", data, 0x20)[0]
    header_length = struct.unpack_from("<H", data, 0x30)[0]
    revision = data[0x37]
    files = []
    off = header_length
    while off + 24 <= len(data):
        hdr = data[off:off + 24]
        guid = _guid(hdr, 0)
        ic, ftype, attr = struct.unpack_from("<HBB", hdr, 16)
        size = int.from_bytes(hdr[20:23], "little")
        state = hdr[23]
        if state != FFS_FILE_STATE_VALID or size < 24 or off + size > len(data):
            break
        body_off = off + 24
        files.append({
            "offset": off, "guid": guid, "type": ftype,
            "attributes": attr, "size": size, "state": state,
            "body_offset": body_off,
            "body_size": size - 24,
            "body": data[body_off:off + size],
        })
        off = (off + size + 7) & ~7
    return {
        "filesystem_guid": fs_guid,
        "fv_length": fv_length,
        "header_length": header_length,
        "revision": revision,
        "files": files,
        "free_offset": off,
    }


# ------------------------------------------------------------------------ strings
def utf16_strings(data: bytes, min_len: int = 4) -> list[tuple[int, str]]:
    out = []
    i, n = 0, len(data)
    while i < n - 1:
        if 0x20 <= data[i] < 0x7F and data[i + 1] == 0:
            j = i
            while j < n - 1 and 0x20 <= data[j] < 0x7F and data[j + 1] == 0:
                j += 2
            if (j - i) // 2 >= min_len:
                out.append((i, data[i:j].decode("utf-16le")))
            i = j
        else:
            i += 1
    return out


def ascii_strings(data: bytes, min_len: int = 5) -> list[tuple[int, str]]:
    out = []
    i, n = 0, len(data)
    while i < n:
        if 0x20 <= data[i] < 0x7F:
            j = i
            while j < n and 0x20 <= data[j] < 0x7F:
                j += 1
            if j - i >= min_len:
                out.append((i, data[i:j].decode("latin1")))
            i = j
        else:
            i += 1
    return out


def data_guids(data: bytes, pe: dict) -> list[tuple[int, str, str]]:
    """List 16-byte aligned non-text GUIDs in the .data section."""
    sec = pe_section(pe, ".data")
    out = []
    for off in range(0, sec["rawsize"] - 15, 16):
        chunk = data[sec["offset"] + off:sec["offset"] + off + 16]
        if chunk == b"\x00" * 16 or chunk == b"\xff" * 16:
            continue
        printable_or_zero = sum(b == 0 or 0x20 <= b < 0x7F for b in chunk)
        if (printable_or_zero >= 12 or _is_ascii_text(chunk)
                or len(set(chunk)) < 8):
            continue
        guid = str(uuid.UUID(bytes_le=chunk))
        out.append((sec["offset"] + off, guid, KNOWN_GUIDS.get(guid, "")))
    return out


# --------------------------------------------------------------- TPM templates
def scan_tpm_templates(data: bytes, start: int, end: int) -> list[dict]:
    """Find contiguous TPM command headers (tag 8001/8002, known/vendor CC)."""
    out = []
    i = start
    while i + 10 <= end:
        tag, size = struct.unpack_from(">HI", data, i)
        cc = struct.unpack_from(">I", data, i + 6)[0]
        if (tag in (0x8001, 0x8002) and 10 <= size <= 512
                and i + size <= len(data)
                and (cc in KNOWN_CC or (cc & 0x20000000))):
            out.append({
                "offset": i, "tag": tag, "size": size, "cc": cc,
                "name": describe_cc(cc),
                "params": data[i + 10:i + size].hex(),
            })
            i += size
        else:
            i += 1
    return out


def find_pattern(data: bytes, pattern: bytes) -> list[int]:
    hits, i = [], 0
    while True:
        i = data.find(pattern, i)
        if i < 0:
            return hits
        hits.append(i)
        i += 1


# ------------------------------------------------------------- FMP driver (Dxe)
def _interesting_ascii(data: bytes, strings: list[tuple[int, str]],
                        data_sec: dict) -> list[tuple[int, str]]:
    """Keep meaningful ASCII strings, dropping x86 opcode byte noise."""
    out = []
    d0, d1 = data_sec["offset"], data_sec["offset"] + data_sec["rawsize"]
    for off, s in strings:
        if d0 <= off < d1:
            out.append((off, s))
            continue
        if any(c in "$@^\\[]()~" for c in s):
            continue
        if (" " in s or "%" in s or s.startswith("TIS_")
                or (len(s) >= 7 and s.isalpha() and not s.isupper())):
            out.append((off, s))
    return out


def audit_fw_management(path: Path) -> dict:
    data = path.read_bytes()
    pe = parse_pe(data)
    text = pe_section(pe, ".text")
    dsec = pe_section(pe, ".data")

    # 1. EFI_FIRMWARE_MANAGEMENT_PROTOCOL interface table in .data: six
    #    consecutive function pointers, where GetImage (slot 1),
    #    EraseCapsule (slot 4) and WriteCapsule (slot 5) are
    #    "return EFI_UNSUPPORTED" stubs.
    tables = []
    for off in range(dsec["offset"],
                      dsec["offset"] + dsec["rawsize"] - 6 * 8 + 1, 8):
        ptrs = struct.unpack_from("<6Q", data, off)
        if not all(text["vaddr"] <= p < text["vaddr"] + text["rawsize"]
                   for p in ptrs):
            continue
        stubs = []
        for p in ptrs:
            fo = vma_to_offset(pe, p)
            stubs.append(fo is not None
                         and data[fo:fo + len(STUB_RETURN_UNSUPPORTED)]
                         == STUB_RETURN_UNSUPPORTED)
        if stubs[1] and stubs[4] and stubs[5]:
            tables.append({
                "offset": off,
                "functions": {
                    name: {"vma": p, "unsupported_stub": st}
                    for name, p, st in zip(
                        ("GetImageInfo", "GetImage", "SetImage",
                         "CheckImage", "EraseCapsule", "WriteCapsule"),
                        ptrs, stubs)
                },
            })

    # 2. TPM command templates: .data holds the literal templates; .text also
    #    embeds a few read-only command blobs (0x5630..0x5689).
    templates = scan_tpm_templates(data, text["offset"],
                                    text["offset"] + text["rawsize"])
    templates += scan_tpm_templates(data, dsec["offset"],
                                     dsec["offset"] + dsec["rawsize"])

    # 3. FUM command timeout table: 19 (cc u32, ms u32) pairs ending in
    #    0x20000202, 0x20000203, 0x20000201.
    timeouts = []
    for off in range(text["offset"], len(data) - 19 * 8 + 1, 8):
        entries = [struct.unpack_from("<II", data, off + 8 * i)
                   for i in range(19)]
        if (entries[16][0] == 0x20000202
                and entries[17][0] == 0x20000203
                and entries[18][0] == 0x20000201
                and all(t in (1000, 300000) for _, t in entries)):
            timeouts = [{"offset": off + 8 * i, "cc": c,
                          "name": describe_cc(c), "timeout_ms": t}
                         for i, (c, t) in enumerate(entries)]
            break

    return {
        "path": str(path),
        "size": len(data),
        "sha256": __import__("hashlib").sha256(data).hexdigest(),
        "pe": pe,
        "fmp_tables": tables,
        "tpm_templates": templates,
        "timeout_table": timeouts,
        "guids": data_guids(data, pe),
        "utf16_strings": utf16_strings(data),
        "ascii_strings": _interesting_ascii(
            data, ascii_strings(data), dsec),
        "mmio_bases": [0xFED40000, 0xFED41000, 0xFED42000,
                        0xFED43000, 0xFED44000],
        "mmio_base_bytes_present": [
            find_pattern(data, struct.pack("<I", a))
            for a in (0xFED40000, 0xFED41000, 0xFED42000,
                       0xFED43000, 0xFED44000)
        ],
        "did_vid_check_constant": find_pattern(
            data, struct.pack("<H", 0x1050)),
        "code_immediates": {
            name: find_pattern(data, pattern)
            for name, pattern in CODE_IMMEDIATES.items()
        },
    }


# ---------------------------------------------------------------- FMP device (Lenovo)
def audit_fmp_device(path: Path) -> dict:
    data = path.read_bytes()
    pe = parse_pe(data)
    dsec = pe_section(pe, ".data")

    # TPMD backup header constants live in .data: "NTC\0" followed by
    # two u32 version constants; the magic 'TPMD' and version 1 are
    # immediates in code (checked below).
    ntc_off = data.find(b"NTC\0")
    backup_consts = None
    if ntc_off >= 0 and ntc_off + 12 <= len(data):
        v1, v2 = struct.unpack_from("<II", data, ntc_off + 4)
        backup_consts = {
            "ntc_offset": ntc_off,
            "vendor": "NTC",
            "version_field_1": v1,
            "version_field_2": v2,
        }

    return {
        "path": str(path),
        "size": len(data),
        "sha256": __import__("hashlib").sha256(data).hexdigest(),
        "pe": pe,
        "backup_header": backup_consts,
        "backup_magic_immediates": find_pattern(data, b"TPMD"),
        "spi_ports": {
            "amd_data_port": 0x598,
            "amd_status_port": 0x59C,
            "intel_data_port": 0x1618,
            "intel_status_port": 0x161C,
            "amd_port_immediate_offsets": find_pattern(
                data, bytes.fromhex("b898050000")),
            "cpuid_AuthenticAMD_immediates": [
                find_pattern(data, struct.pack("<I", v))
                for v in (0x68747541, 0x69746E65, 0x444D4163)
            ],
        },
        "flash_tags": {
            "read_tags": {"TDCR": 0x52434454, "TRCB": 0x42435254,
                           "offsets": find_pattern(data, b"TDCR")},
            "write_tags": {"TUCR": 0x52435554, "TWCB": 0x42435754,
                            "offsets": find_pattern(data, b"TUCR")},
        },
        "guids": data_guids(data, pe),
        "utf16_strings": utf16_strings(data),
        "ascii_strings": ascii_strings(data),
    }


# ----------------------------------------------------------------------- capsule
def walk_devcap_segments(body: bytes) -> list[dict]:
    """Walk the d901 segment stream of the capsule RAW file."""
    segments = []
    off = 0
    while off + 8 <= len(body):
        if body[off:off + 2] != b"\xd9\x01":
            break
        index = struct.unpack_from(">H", body, off + 2)[0]
        length = struct.unpack_from(">I", body, off + 4)[0]
        stream = body[off + 8:off + 8 + length]
        if len(stream) != length:
            break
        commands = []
        pos = 0
        while pos + 10 <= len(stream):
            tag, size = struct.unpack_from(">HI", stream, pos)
            cc = struct.unpack_from(">I", stream, pos + 6)[0]
            if tag != 0x8001 or size < 10 or size > 4096 or cc >> 24 != 0x20:
                break
            commands.append(cc)
            pos += size
        segments.append({
            "offset": off, "index": index, "length": length,
            "commands": len(commands),
            "complete": pos == length,
            "counts": {hex(c): commands.count(c) for c in sorted(set(commands))},
        })
        off += 8 + length
    return segments


def audit_capsule(cap_path: Path, fwm_path: Path, fmp_path: Path) -> dict:
    data = cap_path.read_bytes()
    fv = parse_fv(data)
    fwm = fwm_path.read_bytes()
    fmp = fmp_path.read_bytes()
    files = []
    for f in fv["files"]:
        body = f["body"]
        matched = None
        pe_offset = None
        if body[4:] == fwm:
            matched, pe_offset = FWM_NAME, 4
        elif body[4:] == fmp:
            matched, pe_offset = FMP_NAME, 4
        files.append({
            "offset": f["offset"], "guid": f["guid"],
            "type": f["type"], "size": f["size"],
            "body_offset": f["body_offset"],
            "body_size": f["body_size"],
            "matches": matched,
            "pe_offset_in_body": pe_offset,
            "body_sha256": __import__("hashlib").sha256(body).hexdigest(),
        })
    raw_file = next((f for f in fv["files"]
                      if f["guid"] == "3266f223-8abf-451c-9b7e-adf3000d171a"),
                     None)
    segments = walk_devcap_segments(raw_file["body"]) if raw_file else []
    return {
        "path": str(cap_path),
        "size": len(data),
        "sha256": __import__("hashlib").sha256(data).hexdigest(),
        "fv": {
            "filesystem_guid": fv["filesystem_guid"],
            "fv_length": fv["fv_length"],
            "header_length": fv["header_length"],
            "revision": fv["revision"],
        },
        "files": files,
        "segments": segments,
    }


# ------------------------------------------------------------------------- report
def _fmt_guid_line(off: int, guid: str, label: str) -> str:
    return f"  0x{off:04x}  {guid}" + (f"  ({label})" if label else "")


def build_report(lvfs_dir: Path) -> str:
    cap = lvfs_dir / CAPSULE_NAME
    fwm = lvfs_dir / FWM_NAME
    fmp = lvfs_dir / FMP_NAME
    for p in (cap, fwm, fmp):
        if not p.is_file():
            raise FileNotFoundError(p)

    cap_info = audit_capsule(cap, fwm, fmp)
    fwm_info = audit_fw_management(fwm)
    fmp_info = audit_fmp_device(fmp)

    lines = []
    lines.append("=" * 78)
    lines.append("Lenovo 7.2.5.1 LVFS NPCT75x capsule / UEFI FMP drivers - offline audit")
    lines.append("=" * 78)
    lines.append(f"capsule: {cap}  {cap_info['size']} bytes  "
                 f"sha256={cap_info['sha256']}")
    lines.append(f"  {FWM_NAME} sha256={fwm_info['sha256']}")
    lines.append(f"  {FMP_NAME} sha256={fmp_info['sha256']}")
    lines.append(f"  FV filesystem GUID : {cap_info['fv']['filesystem_guid']}")
    lines.append(f"  FV length          : 0x{cap_info['fv']['fv_length']:x}")
    lines.append(f"  FV header length   : 0x{cap_info['fv']['header_length']:x}"
                 f"  revision {cap_info['fv']['revision']}")
    lines.append("  FFS files:")
    for f in cap_info["files"]:
        lines.append(
            f"    0x{f['offset']:06x}  {f['guid']}  type=0x{f['type']:02x} "
            f"size=0x{f['size']:x} body=0x{f['body_size']:x} "
            f"match={f['matches'] or '-'}")
    lines.append("  RAW DevCap script segments (d901 magic):")
    for seg in cap_info["segments"]:
        lines.append(
            f"    +0x{seg['offset']:06x}  index={seg['index']} "
            f"len={seg['length']} commands={seg['commands']} "
            f"complete={seg['complete']} counts={seg['counts']}")

    lines.append("")
    lines.append("=" * 78)
    lines.append(f"{FWM_NAME}: {fwm_info['size']} bytes  "
                 f"machine=0x{fwm_info['pe']['machine']:x} "
                 f"entry=0x{fwm_info['pe']['entry']:x}")
    lines.append("=" * 78)
    lines.append("  sections: " + ", ".join(
        f"{s['name']}(va=0x{s['vaddr']:x},raw=0x{s['rawsize']:x})"
        for s in fwm_info["pe"]["sections"]))
    lines.append("  FMP protocol interface tables:")
    for t in fwm_info["fmp_tables"]:
        lines.append(f"    table @0x{t['offset']:04x}")
        for name, info in t["functions"].items():
            lines.append(
                f"      {name:<13} -> 0x{info['vma']:04x}  "
                f"returns_EFI_UNSUPPORTED={info['unsupported_stub']}")
    lines.append("  embedded TPM command templates (.text + .data):")
    for t in fwm_info["tpm_templates"]:
        lines.append(
            f"    0x{t['offset']:04x}  tag=0x{t['tag']:04x} "
            f"size={t['size']} cc=0x{t['cc']:08x} {t['name']}")
        lines.append(f"        params={t['params']}")
    lines.append("  FUM command timeout table (cc -> ms):")
    for e in fwm_info["timeout_table"]:
        lines.append(f"    0x{e['offset']:04x}  0x{e['cc']:08x} "
                     f"{e['name']:<20} {e['timeout_ms']}")
    lines.append("  MMIO locality base immediates (0xFED40000, +0x1000 steps):")
    for base, offs in zip(
            fwm_info["mmio_bases"], fwm_info["mmio_base_bytes_present"]):
        lines.append(f"    0x{base:08x}: {[hex(o) for o in offs]}")
    lines.append(f"  0x1050 (NPCT75x DID) immediates: "
                 f"{[hex(o) for o in fwm_info['did_vid_check_constant']]}")
    lines.append("  code-synthesized TPM command immediates:")
    for name, offs in fwm_info["code_immediates"].items():
        lines.append(f"    {name:<36} {[hex(o) for o in offs]}")
    lines.append("  GUIDs in .data:")
    for off, guid, label in fwm_info["guids"]:
        lines.append(_fmt_guid_line(off, guid, label))
    lines.append("  strings (UTF-16LE):")
    for off, s in fwm_info["utf16_strings"]:
        lines.append(f"    0x{off:04x}  {s!r}")
    lines.append("  strings (ASCII):")
    for off, s in fwm_info["ascii_strings"]:
        lines.append(f"    0x{off:04x}  {s!r}")

    lines.append("")
    lines.append("=" * 78)
    lines.append(f"{FMP_NAME}: {fmp_info['size']} bytes  "
                 f"machine=0x{fmp_info['pe']['machine']:x} "
                 f"entry=0x{fmp_info['pe']['entry']:x}")
    lines.append("=" * 78)
    lines.append("  sections: " + ", ".join(
        f"{s['name']}(va=0x{s['vaddr']:x},raw=0x{s['rawsize']:x})"
        for s in fmp_info["pe"]["sections"]))
    bh = fmp_info["backup_header"]
    lines.append("  TPMD backup header constants:")
    lines.append(f"    'NTC' @0x{bh['ntc_offset']:04x}  "
                 f"version_field_1=0x{bh['version_field_1']:08x}  "
                 f"version_field_2=0x{bh['version_field_2']:08x}")
    lines.append(f"    'TPMD' magic immediates: "
                 f"{[hex(o) for o in fmp_info['backup_magic_immediates']]}")
    sp = fmp_info["spi_ports"]
    lines.append(f"  SPI ports: AMD data=0x{sp['amd_data_port']:x} "
                 f"status=0x{sp['amd_status_port']:x}; "
                 f"Intel data=0x{sp['intel_data_port']:x} "
                 f"status=0x{sp['intel_status_port']:x}")
    lines.append(f"    AMD mov $0x598,%eax immediate at "
                 f"{[hex(o) for o in sp['amd_port_immediate_offsets']]}")
    lines.append(f"    CPUID 'AuthenticAMD' immediate offsets: "
                 f"{[[hex(x) for x in v] for v in sp['cpuid_AuthenticAMD_immediates']]}")
    ft = fmp_info["flash_tags"]
    lines.append(f"  flash tags: read {ft['read_tags']}  write {ft['write_tags']}")
    lines.append("  GUIDs in .data:")
    for off, guid, label in fmp_info["guids"]:
        lines.append(_fmt_guid_line(off, guid, label))
    lines.append("  strings (UTF-16LE):")
    for off, s in fmp_info["utf16_strings"]:
        lines.append(f"    0x{off:04x}  {s!r}")
    lines.append("  strings (ASCII):")
    for off, s in fmp_info["ascii_strings"]:
        lines.append(f"    0x{off:04x}  {s!r}")
    return "\n".join(lines)


def build_json(lvfs_dir: Path) -> dict:
    cap = lvfs_dir / CAPSULE_NAME
    fwm = lvfs_dir / FWM_NAME
    fmp = lvfs_dir / FMP_NAME
    return {
        "capsule": audit_capsule(cap, fwm, fmp),
        "fw_management": audit_fw_management(fwm),
        "fmp_device": audit_fmp_device(fmp),
    }


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    lvfs_dir = Path(args[0]) if args else DEFAULT_DIR
    try:
        if "--json" in argv[1:]:
            print(json.dumps(build_json(lvfs_dir), indent=2, default=str))
        else:
            print(build_report(lvfs_dir))
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
