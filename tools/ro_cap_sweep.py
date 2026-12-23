#!/usr/bin/env python3
"""Read-only TIS locality-0 census: capability sweep + remaining RO commands.

Sends only read-only TPM 2.0 commands over raw /dev/tpmmmio:
GetCapability (capability sweep 0x00..0x120, including the vendor
capability 0x100), ECC_Parameters, Hash (valid hash algorithms only),
TestParms (valid ECC parameters only), GetRandom, ReadPublic,
NV_ReadPublic, GetTestResult, and the vendor queries 0x20000204 /
0x20000213 / 0x20000216.  No state-changing command, no vendor FUM
command, no locality beyond 0, no session creation.

Caller contract (AGENTS.md hard rules):
    sudo systemctl stop tpm2-abrmd
    sudo insmod tools/tpm_mmio/tpmmmio.ko
    sudo python3 tools/ro_cap_sweep.py
    sudo rmmod tpmmmio && sudo systemctl start tpm2-abrmd

Every record is flushed and fsync'd to the log file (hard rule 4).
"""

import json
import os
import struct
import sys
import time

FD = None
LOG = "/tmp/opencode/ro_cap_sweep.jsonl"
_logf = None

STS_VALID = 0x80
STS_CMD_READY = 0x40
STS_GO = 0x20
STS_AVAIL = 0x10
STS_EXPECT = 0x08
ACC_ACTIVE = 0x20
ACC_REQ = 0x02
ACC_REL = 0x20

DEFAULT_SAFE = {0x20000204, 0x20000213, 0x20000216}
VENDOR_BASELINE = (0x20000213, 0x20000204, 0x20000216)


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
    if _logf is not None:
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


def call(label, code, params=b"", handles=b"", full=False):
    resp = send(cc(code, params, handles))
    pr = params_of(resp)
    rec = record("cmd", label=label, cc=code, rc=rc_of(resp),
                 plen=(len(pr) if resp else None),
                 params=(pr.hex() if (resp and full) else None))
    print(f"{label:<34} rc={rec['rc'] if rec['rc'] is None else hex(rec['rc']):<8} "
          f"plen={rec['plen']} {rec['params'][:64] if rec['params'] else ''}",
          flush=True)
    return resp


def vendor(vc):
    assert vc in DEFAULT_SAFE
    return call(f"vendor_{vc:#x}", vc, full=True)


def cap_get(label, cap, prop, count, full=False):
    return call(label, 0x17A, struct.pack(">III", cap, prop, count), full=full)


def main():
    global FD, _logf
    FD = os.open("/dev/tpmmmio", os.O_RDWR)
    _logf = open(LOG, "w", buffering=1)
    if not request_loc0():
        print("locality 0 request failed")
        return 1
    try:
        ident = record("identity", intf_id=rd32(0x30),
                       did_vid=rd32(0xF00),
                       access=rdb(0), sts=rdb(0x18))
        print(f"identity INTF_ID={ident['intf_id']:#010x} "
              f"DID_VID={ident['did_vid']:#010x} "
              f"ACCESS={ident['access']:#04x} STS={ident['sts']:#04x}")
        for vc in VENDOR_BASELINE:
            vendor(vc)

        # 1. capability sweep 0x00..0x120 at property 0, count 1
        supported = []
        for cap in range(0x00, 0x121):
            resp = cap_get(f"cap_{cap:#04x}", cap, 0, 1, full=True)
            if resp is not None and rc_of(resp) == 0:
                supported.append((cap, params_of(resp).hex()))
        record("cap_sweep_supported", items=supported)
        print(f"cap sweep: {len(supported)} supported: "
              f"{[hex(c) for c, _ in supported]}")

        # 2. vendor properties 0..2 in one query
        cap_get("vendor_props_all", 0x100, 0, 4, full=True)

        # 3. ECC_Parameters (advertised read-only, never sent before)
        for curve in (0x0003, 0x0004, 0x0010, 0xFFFF):
            call(f"ecc_parameters_{curve:#06x}", 0x178,
                 struct.pack(">H", curve), full=True)

        # 4. Hash (advertised read-only; valid hash algorithms only)
        for alg in (0x0004, 0x000B, 0x000C):
            call(f"hash_abc_{alg:#06x}", 0x17D,
                 struct.pack(">H", 3) + b"abc"
                 + struct.pack(">HI", alg, 0x40000007), full=True)
        call("hash_empty_sha256", 0x17D,
             struct.pack(">H", 0) + struct.pack(">HI", 0x000B, 0x40000007),
             full=True)

        # 5. TestParms (advertised read-only; valid ECC parameters)
        ecc_parms = (struct.pack(">HHHHH", 0x0023, 0x0010, 0x0010,
                                  0x0003, 0x0010))
        call("testparms_ecc_p256", 0x18A, ecc_parms)
        call("testparms_ecc_badcurve", 0x18A,
             struct.pack(">HHHHH", 0x0023, 0x0010, 0x0010,
                          0xFFFF, 0x0010))

        # 6. GetRandom(0) and a fresh 16-byte sample
        call("getrandom_0", 0x17B, struct.pack(">H", 0), full=True)
        call("getrandom_16", 0x17B, struct.pack(">H", 16), full=True)

        # 7. ReadPublic / NV_ReadPublic (absent handles -> clean errors)
        call("readpublic_absent", 0x173, struct.pack(">I", 0x80000000))
        for idx in (0x01802006, 0x01C00002, 0x01C0000A, 0x01802099):
            call(f"nv_readpublic_{idx:#010x}", 0x169,
                 struct.pack(">I", idx), full=True)

        # 8. GetTestResult fresh blob
        call("gettestresult", 0x17C, full=True)

        # 9. vendor baselines again
        for vc in VENDOR_BASELINE:
            vendor(vc)
    finally:
        relinquish()
    print(f"log: {LOG}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
