#!/usr/bin/env python3
"""CRB-mode read-only session: switch TIS->CRB, census, switch back.

Uses only the reversible 0x20000214 selectors 0x02 (TIS->CRB) and 0x01
(CRB->TIS).  Locality 4 is never requested and never written - it is only
read as a register block (reading is inert; requesting it is what latches
the owner per §10.56).  No state-changing command other than the two
documented interface switches is sent.

Caller contract (AGENTS.md):
    sudo systemctl stop tpm2-abrmd
    sudo insmod tools/tpm_mmio/tpmmmio.ko
    sudo python3 tools/crb_ro_session.py
    sudo rmmod tpmmmio && sudo systemctl start tpm2-abrmd

Every record is fsync'd to /tmp/opencode/crb_ro_20261221.jsonl.
"""
import json
import os
import struct
import sys
import time

FD = os.open("/dev/tpmmmio", os.O_RDWR)
LOG = "/tmp/opencode/crb_ro_20261221.jsonl"
_logf = open(LOG, "w", buffering=1)

STS_VALID = 0x80
STS_CMD_READY = 0x40
STS_GO = 0x20
STS_AVAIL = 0x10
STS_EXPECT = 0x08
CC_VENDOR_214 = 0x20000214

CRB_NAMES = [(0x00, "loc_state"), (0x08, "loc_ctrl"), (0x0C, "loc_sts"),
             (0x30, "intf_id"), (0x34, "intf_id2"),
             (0x38, "ctrl_ext_lo"), (0x3C, "ctrl_ext_hi"),
             (0x40, "ctrl_req"), (0x44, "ctrl_sts"), (0x48, "ctrl_cancel"),
             (0x4C, "ctrl_start"), (0x50, "ctrl_int_en"),
             (0x54, "ctrl_int_sts"), (0x58, "cmd_size"),
             (0x5C, "cmd_pa_lo"), (0x60, "cmd_pa_hi"),
             (0x64, "rsp_size"), (0x68, "rsp_pa_lo"), (0x6C, "rsp_pa_hi")]


def record(kind, **fields):
    rec = {"kind": kind, "t": time.time(), **fields}
    _logf.write(json.dumps(rec) + "\n")
    _logf.flush()
    os.fsync(_logf.fileno())
    return rec


def r32(off):
    return struct.unpack("<I", os.pread(FD, 4, off))[0]


def w32(off, v):
    os.pwrite(FD, struct.pack("<I", v), off)


def rdb(off):
    return os.pread(FD, 1, off)[0]


def wdb(off, v):
    os.pwrite(FD, bytes([v]), off)


def wait_bit(off, mask, tmo):
    t0 = time.monotonic()
    last = 0
    while time.monotonic() - t0 < tmo:
        last = rdb(off) if off < 0x100 else r32(off)
        if last != 0xFF and (last & mask) == mask:
            return True, last
        time.sleep(0.002)
    return False, last


# ---------------------------------------------------------------- TIS side
def tis_request():
    wdb(0x00, 0x02)
    t0 = time.monotonic()
    while time.monotonic() - t0 < 2.0:
        if rdb(0x00) & 0x20:
            return True
        time.sleep(0.005)
    return False


def tis_relinquish():
    wdb(0x00, 0x20)
    time.sleep(0.05)


def tis_send(cmd, tmo=5.0):
    if not (rdb(0x18) & STS_CMD_READY):
        wdb(0x18, STS_CMD_READY)
        ok, _ = wait_bit(0x18, STS_CMD_READY, tmo)
        if not ok:
            return None
    for i, byte in enumerate(cmd):
        wdb(0x24, byte)
        ok, sts = wait_bit(0x18, STS_VALID, min(tmo, 2.0))
        if not ok or bool(sts & STS_EXPECT) != (i < len(cmd) - 1):
            wdb(0x18, STS_CMD_READY)
            return None
    wdb(0x18, STS_GO)
    ok, _ = wait_bit(0x18, STS_AVAIL | STS_VALID, tmo)
    if not ok:
        wdb(0x18, STS_CMD_READY)
        return None
    resp = b""
    size = None
    while size is None or len(resp) < size:
        ok, _ = wait_bit(0x18, STS_AVAIL, 2.0)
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


def cc(code, params=b""):
    return struct.pack(">HII", 0x8001, 10 + len(params), code) + params


# ---------------------------------------------------------------- CRB side
def crb_regs(loc):
    B = loc << 12
    regs = {name: r32(B + off) for off, name in CRB_NAMES}
    st = r32(B)
    regs["_decoded"] = {"assigned": bool(st & 2), "valid": bool(st & 0x80),
                        "owner": (st >> 2) & 7}
    return regs


def crb_acquire():
    w32(0x08, 1)  # REQUEST_ACCESS on loc0
    t0 = time.monotonic()
    while time.monotonic() - t0 < 2.0:
        v = r32(0x00)
        if (v & 0x82) == 0x82 and ((v >> 2) & 7) == 0:
            return True, v
        time.sleep(0.002)
    return False, r32(0x00)


def crb_release():
    try:
        w32(0x40, 2)  # goIdle
        t0 = time.monotonic()
        while time.monotonic() - t0 < 1.0:
            if (r32(0x44) & 2) == 2:
                break
            time.sleep(0.002)
    except OSError:
        pass
    try:
        w32(0x08, 2)  # relinquish
    except OSError:
        pass


def crb_invoke(cmd, label, tmo=5.0):
    rec = {"label": label, "cmd": cmd.hex()}
    ok, v = crb_acquire()
    rec["acquired"] = ok
    rec["loc_state"] = v
    if not ok:
        record("crb", **rec)
        return None
    try:
        sts = r32(0x44)
        if sts & 1:  # ERROR
            rec["abort"] = f"ctrl_sts ERROR {sts:#x}"
            return None
        # wait ctrl_start clear before staging
        t0 = time.monotonic()
        while time.monotonic() - t0 < 2.0 and (r32(0x4C) & 1):
            time.sleep(0.002)
        w32(0x48, 0)  # cancel = 0
        w32(0x40, 1)  # CMD_READY
        t0 = time.monotonic()
        while time.monotonic() - t0 < 2.0 and (r32(0x40) & 1):
            time.sleep(0.002)
        os.pwrite(FD, cmd, 0x80)
        w32(0x4C, 1)  # INVOKE
        t0 = time.monotonic()
        while time.monotonic() - t0 < tmo and (r32(0x4C) & 1):
            time.sleep(0.002)
        head = os.pread(FD, 10, 0x80)
        rec["head"] = head.hex()
        if len(head) == 10:
            tag, size, rc = struct.unpack(">HII", head)
            rec.update(tag=tag, size=size, rc=rc)
            if tag == 0x8001 and 10 <= size <= 0x800:
                resp = (head + os.pread(FD, size - 10, 0x8A)).hex()
                rec["resp"] = resp
    finally:
        crb_release()
        rec["post_state"] = r32(0x00)
        record("crb", **rec)
    print(f"  CRB {label:<30} rc={rec.get('rc')} resp={rec.get('resp','')[:60]}")
    return rec.get("resp")


def main():
    print("== CRB read-only session")
    if not tis_request():
        print("TIS locality 0 request failed")
        return 1
    try:
        resp = tis_send(cc(CC_VENDOR_214, b"\x02"))
        rc = struct.unpack(">I", resp[6:10])[0] if resp else None
        record("switch", to="CRB", selector=0x02, rc=rc, resp=resp.hex() if resp else None)
        print(f"  TIS->CRB (214/0x02): rc={rc}")
        tis_relinquish()
    except Exception:
        tis_relinquish()
        raise

    # CRB mode: inert register census for every locality (read only).
    for loc in range(5):
        regs = crb_regs(loc)
        record("crb_regs", loc=loc, regs=regs)
        print(f"  CRB loc{loc}: state={regs['loc_state']:#010x} "
              f"owner={regs['_decoded']['owner']} intf_id={regs['intf_id']:#010x}")

    data = os.pread(FD, 0x5000, 0)
    non_ff = [(i, b) for i, b in enumerate(data) if b != 0xFF]
    record("mmio_dump", mode="CRB", n=len(data), non_ff=non_ff)
    print(f"  CRB MMIO dump: {len(non_ff)} non-FF bytes")

    # Prove the CRB command path with default-safe reads.
    crb_invoke(cc(0x20000213), "vendor_213")
    crb_invoke(cc(0x20000204), "vendor_204")
    crb_invoke(cc(0x20000216), "vendor_216")
    crb_invoke(cc(0x17A, struct.pack(">III", 0, 0, 0x100)), "getcap_algs")

    # Switch back from CRB.
    resp = crb_invoke(cc(CC_VENDOR_214, b"\x01"), "switchback_214/0x01")

    # TIS side: verify the interface is back and the baselines are identical.
    time.sleep(0.1)
    if not tis_request():
        print("TIS locality 0 request after switchback failed")
        return 1
    try:
        for label, cmd, expect in (
                ("vendor_213", cc(0x20000213), "ffffa700fbff7ffffbfffffffbf0ffffaaaa"),
                ("vendor_204", cc(0x20000204), "0200001a"),
                ("vendor_216", cc(0x20000216), "")):
            resp = tis_send(cmd)
            params = resp[10:].hex() if resp else None
            ok = resp is not None and params == expect
            record("post_baseline", label=label, params=params, ok=ok)
            print(f"  post TIS {label:<12} {'OK' if ok else 'MISMATCH'} {params}")
    finally:
        tis_relinquish()
    print(f"log: {LOG}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
