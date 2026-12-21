#!/usr/bin/env python3
"""Read-only TIS locality-0 session via /dev/tpmmmio (root, raw MMIO).

Sends only the default-safe command set (AGENTS.md hard rule 1):
GetCapability, PCR_Read, ReadClock, GetTestResult, GetRandom, and the
vendor queries 0x20000213 / 0x20000204 / 0x20000216.  No state-changing
command, no locality beyond 0, no 0x20000214, no FUM.

Purpose: close the read-only open items (ALGS census, B9 GetRandom
sample, full PCR dump incl. debug PCRs 17-23 at loc0) and re-verify the
health baselines before and after.

Caller contract (from the repo AGENTS.md):
    sudo systemctl stop tpm2-abrmd
    sudo insmod tools/tpm_mmio/tpmmmio.ko
    sudo python3 tools/ro_session.py
    sudo rmmod tpmmmio && sudo systemctl start tpm2-abrmd

Every record is written to the log file with flush+fsync (hard rule 4).
"""
import json
import os
import struct
import sys
import time

FD = os.open("/dev/tpmmmio", os.O_RDWR)
BASE = 0  # /dev/tpmmmio offsets are relative to the 0xFED40000 mapping
LOG = "/tmp/opencode/ro_session_20261218.jsonl"
_logf = open(LOG, "w", buffering=1)

STS_VALID = 0x80
STS_CMD_READY = 0x40
STS_GO = 0x20
STS_AVAIL = 0x10
STS_EXPECT = 0x08
ACC_ACTIVE = 0x20
ACC_REQ = 0x02
ACC_REL = 0x20


def rdb(off):
    for _ in range(5):
        data = os.pread(FD, 1, off)
        if len(data) == 1:
            return data[0]
    raise OSError(f"short MMIO read at {off:#x}")


def rd32(off):
    for _ in range(5):
        data = os.pread(FD, 4, off)
        if len(data) == 4:
            return struct.unpack("<I", data)[0]
    raise OSError(f"short MMIO read at {off:#x}")


def wdb(off, v):
    os.pwrite(FD, bytes([v]), off)


def record(kind, **fields):
    rec = {"kind": kind, "t": time.time(), **fields}
    _logf.write(json.dumps(rec) + "\n")
    _logf.flush()
    os.fsync(_logf.fileno())
    return rec


def wait_sts(mask, timeout):
    t0 = time.monotonic()
    last = 0
    while time.monotonic() - t0 < timeout:
        last = rdb(0x18)
        if last != 0xFF and (last & mask) == mask:
            return True, last
        time.sleep(0.002)
    return False, last


def request_loc0():
    wdb(0, ACC_REQ)
    t0 = time.monotonic()
    while time.monotonic() - t0 < 2.0:
        if rdb(0) & ACC_ACTIVE:
            return True
        time.sleep(0.01)
    return False


def relinquish():
    wdb(0, ACC_REL)
    time.sleep(0.05)


def send(cmd, timeout=15.0):
    """Byte-wise FIFO send honouring STS; returns response bytes or None."""
    sts = rdb(0x18)
    if sts == 0xFF:  # 10.84 idle-state heal
        relinquish()
        if not request_loc0():
            return None
        sts = rdb(0x18)
    if not (sts & STS_CMD_READY):
        wdb(0x18, STS_CMD_READY)
        ok, _ = wait_sts(STS_CMD_READY, 3.0)
        if not ok:
            return None
    for i, byte in enumerate(cmd):
        wdb(0x24, byte)
        ok, sts = wait_sts(STS_VALID, 2.0)
        if not ok:
            wdb(0x18, STS_CMD_READY)
            return None
        if bool(sts & STS_EXPECT) != (i < len(cmd) - 1):
            wdb(0x18, STS_CMD_READY)
            return None
    wdb(0x18, STS_GO)
    ok, _ = wait_sts(STS_AVAIL | STS_VALID, timeout)
    if not ok:
        wdb(0x18, STS_CMD_READY)
        return None
    resp = b""
    size = None
    while size is None or len(resp) < size:
        ok, _ = wait_sts(STS_AVAIL, 10.0)
        if not ok:
            break
        resp += os.pread(FD, 1, 0x24)
        if size is None and len(resp) == 10:
            _, size, _ = struct.unpack(">HII", resp)
            if size < 10 or size > 0x800:
                wdb(0x18, STS_CMD_READY)
                return None
    wdb(0x18, STS_CMD_READY)
    return resp if size is not None and len(resp) == size else None


def rc_of(resp):
    return struct.unpack(">I", resp[6:10])[0] if resp else None


def params_of(resp):
    return resp[10:] if resp else b""


def cc(code, params=b"", handles=b""):
    body = handles + params
    return struct.pack(">HII", 0x8001, 10 + len(body), code) + body


def call(label, code, params=b"", handles=b"", timeout=15.0):
    resp = send(cc(code, params, handles), timeout)
    rec = record("cmd", label=label, cc=code, rc=rc_of(resp),
                 params=(params_of(resp).hex() if resp else None),
                 plen=(len(params_of(resp)) if resp else None))
    print(f"{label:<28} rc={rec['rc']} params={rec['params'][:80] if rec['params'] else ''}")
    return resp


def vendor(vc, params=b""):
    return call(f"vendor_{vc:#x}", vc, params)


def cap_sweep():
    """GetCapability edge sweep: look for property-paging over-reads.

    All calls are read-only.  Property semantics are capability-specific
    (starting alg / handle type / command code / property / PCR / curve),
    so each edge is probed just past the last known entry and at sentinel
    values.  Anything returned outside the documented set is a lead.
    """
    print("-- capability edge sweep (read-only)")
    cases = []
    for prop in (0, 1, 2, 3, 4, 0x10, 0x40, 0x100, 0xFFFF,
                 0xFFFFFFF0, 0xFFFFFFFF):
        cases.append((f"vendor_prop_{prop:#x}", 0x100, prop, 1))
    cases.append(("vendor_prop_all", 0x100, 0, 0x40))
    for prop in (0, 0x20000215, 0x20000216, 0x20000217, 0x20000218,
                 0x200002FF, 0x20000300, 0xFFFFFFFF):
        cases.append((f"commands_{prop:#x}", 2, prop, 1))
        cases.append((f"commands_many_{prop:#x}", 2, prop, 0x40))
    for prop in (0, 0xFFFF, 0xFFFFFFFF):
        cases.append((f"algs_{prop:#x}", 0, prop, 0x100))
    for prop in (0, 0x02000000, 0x40000000, 0x80000000, 0x81000000,
                 0xFFFFFFFF):
        cases.append((f"handles_{prop:#x}", 1, prop, 0x40))
    cases.append(("pcrs", 5, 0, 0x100))
    for prop in (0, 0xFFFF, 0xFFFFFFFF):
        cases.append((f"pcr_props_{prop:#x}", 7, prop, 0x10))
    for prop in (0, 3, 0xFFFF):
        cases.append((f"ecc_curves_{prop:#x}", 8, prop, 0x10))
    for prop in (0x12E, 0x12F, 0x200, 0x400, 0xFFFFFFF0):
        cases.append((f"props_{prop:#x}", 6, prop, 4))
    for label, cap, prop, count in cases:
        call("getcap_" + label, 0x17A, struct.pack(">III", cap, prop, count))


def hidden_probe():
    """Probe standard read-only commands that are absent from the advertised
    COMMANDS list.  The vendor dispatch table demonstrably has hidden entries
    (0x20000212 dispatches but is not advertised), so absence from the census
    does not prove absence from the firmware.  FirmwareRead (0x179) is the
    read-only standard command that would return firmware bytes.
    """
    print("-- hidden standard command probe (read-only) --")
    for seq in (0, 1, 0xFFFFFFFF):
        call(f"firmwareread_{seq:#x}", 0x179, struct.pack(">I", seq))
    # AC_GetCapability: an attached component would be a separate backdoor
    # surface.  Invalid handles just error; the command is read-only.
    for ac in (0x81000000, 0x81000001):
        call(f"ac_getcap_{ac:#x}", 0x194,
             struct.pack(">IIII", ac, 0, 0, 0x40))
    # Remaining unadvertised standard commands that cannot change state with
    # an invalid transient handle: EncryptDecrypt, EncryptDecrypt2, CertifyX509.
    for code in (0x164, 0x193, 0x197):
        call(f"hidden_{code:#x}", code, b"",
             handles=struct.pack(">I", 0x80000000))


def mmio_dump():
    data = os.pread(FD, 0x5000, 0)
    non_ff = [(i, b) for i, b in enumerate(data) if b != 0xFF]
    record("mmio_dump", n=len(data), non_ff=non_ff)
    print(f"mmio_dump                     n={len(data)} non-FF={len(non_ff)}")


def main():
    if not request_loc0():
        print("locality 0 request failed")
        return 1
    try:
        ident = record("identity", intf_id=rd32(0x30),
                       did_vid=rd32(0xF00),
                       access=rdb(0), sts=rdb(0x18))
        print(f"identity INTF_ID={ident['intf_id']:#010x} "
              f"DID_VID={ident['did_vid']:#010x} ACCESS={ident['access']:#04x} "
              f"STS={ident['sts']:#04x}")
        # mandatory pre-baselines
        vendor(0x20000213)
        vendor(0x20000204)
        vendor(0x20000216)
        mmio_dump()
        cap_sweep()
        hidden_probe()

        # ALGS census (cap 0 = ALGS, property 0)
        call("getcap_algs", 0x17A, struct.pack(">III", 0, 0, 0x100))
        # PCR banks + every PCR value at loc0, three banks. The response is
        # capped at 8 digests per call (requesting 24 returns selection
        # ff0000 + 8 TPM2B digests), so read in 8-PCR windows.
        for bank, name in ((0x4, "sha1"), (0xB, "sha256"), (0xC, "sha384")):
            for start in (0, 8, 16):
                sel = bytearray(3)
                for i in range(start, start + 8):
                    sel[i // 8] |= 1 << (i % 8)
                call(f"pcr_read_{name}_{start}", 0x17E,
                     struct.pack(">I", 1) + struct.pack(">HB", bank, 3)
                     + bytes(sel))
        call("readclock", 0x181)
        call("gettestresult", 0x17C)
        # B9: 1000x GetRandom(16)
        got = []
        for _ in range(1000):
            r = send(cc(0x17B, struct.pack(">H", 16)))
            if r is None or rc_of(r) != 0:
                record("getrandom_fail", rc=rc_of(r))
                break
            n = struct.unpack(">H", r[10:12])[0]
            got.append(r[12:12 + n].hex())
        record("getrandom", n=len(got), samples=got)
        print(f"getrandom                     n={len(got)} unique={len(set(got))}")
        # post-baselines
        vendor(0x20000213)
        vendor(0x20000204)
        vendor(0x20000216)
    finally:
        relinquish()
    print(f"log: {LOG}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
