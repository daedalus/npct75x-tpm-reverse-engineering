#!/usr/bin/env python3
"""Raw TIS locality/FIFO probe via /dev/tpmmmio (root). Logs to file+stdout."""
import os, struct, sys, time

FD = os.open("/dev/tpmmmio", os.O_RDWR)
BASE = 0xFED40000

ACC_VALID = 0x80
ACC_ACTIVE = 0x20
ACC_RELINQUISH_W = 0x20
ACC_REQUEST_USE_W = 0x02

STS_VALID = 0x80
STS_CMD_READY = 0x40
STS_GO_W = 0x20
STS_DATA_AVAIL = 0x10
STS_DATA_EXPECT = 0x08
STS_RESP_RETRY = 0x02

def rdb(off): return os.pread(FD, 1, off)[0]
def rd(off): return struct.unpack("<I", os.pread(FD, 4, off))[0]
def wdb(off, v): os.pwrite(FD, bytes([v]), off)
def locbase(loc): return loc << 12

def regs(loc):
    b = locbase(loc)
    return (f"loc{loc} ACCESS={rdb(b):#04x} STS={rdb(b+0x18):#04x} "
            f"INTF_CAPS={rd(b+0x14):#010x} INTF_ID={rd(b+0x30):#010x}")

def request_locality(loc, timeout=1.0):
    b = locbase(loc)
    wdb(b, ACC_REQUEST_USE_W)
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        a = rdb(b)
        if a & ACC_ACTIVE:
            return True, a
        time.sleep(0.01)
    return False, rdb(b)

def relinquish(loc):
    wdb(locbase(loc), ACC_RELINQUISH_W)
    time.sleep(0.05)

def wait_sts(loc, mask, timeout=3.0):
    b = locbase(loc) + 0x18
    t0 = time.monotonic()
    last = 0
    while time.monotonic() - t0 < timeout:
        last = rdb(b)
        if last & STS_VALID and (last & mask) == mask:
            return True, last
        time.sleep(0.005)
    return False, last

def _wait_bit(loc, mask, timeout):
    b = locbase(loc) + 0x18
    t0 = time.monotonic()
    last = 0
    while time.monotonic() - t0 < timeout:
        last = rdb(b)
        if (last & mask) == mask:
            return True, last
        time.sleep(0.002)
    return False, last

def fifo_send(loc, cmd: bytes, timeout=4.0):
    """Mirror tpm_tis_send_data/try_recv bytewise. Caller holds locality.

    Returns (status_str, response_bytes_or_None).
    """
    b = locbase(loc)
    sts = rdb(b + 0x18)
    print(f"  initial STS={sts:#04x}")
    if not (sts & STS_CMD_READY):
        # tpm_tis_ready(): write COMMAND_READY, causes abort of any
        # partial command and arms the TPM to accept a new one.
        wdb(b + 0x18, STS_CMD_READY)
        ok, sts = _wait_bit(loc, STS_CMD_READY, timeout)
        print(f"  after ready-write STS={sts:#04x} cmd_ready={ok}")
        if not ok:
            return "no-cmd-ready", None
    # write FIFO bytewise; DATA_EXPECT set after all but last byte
    for i, byte in enumerate(cmd):
        wdb(b + 0x24, byte)
        ok, sts = _wait_bit(loc, STS_VALID, min(timeout, 2.0))
        expect = (i < len(cmd) - 1)
        have = bool(sts & STS_DATA_EXPECT)
        if not ok or have != expect:
            print(f"  byte {i}: STS={sts:#04x} valid={ok} "
                  f"data_expect={have} expected={expect}")
            if not ok:
                wdb(b + 0x18, STS_CMD_READY)
                return "fifo-stall", None
    print(f"  FIFO written ({len(cmd)} B), STS={rdb(b+0x18):#04x}")
    wdb(b + 0x18, STS_GO_W)
    ok, sts = _wait_bit(loc, STS_DATA_AVAIL | STS_VALID, timeout)
    print(f"  post-GO STS={sts:#04x} data_avail={ok}")
    if not ok:
        wdb(b + 0x18, STS_CMD_READY)
        return "no-data-avail", None
    resp = b""
    size = None
    while size is None or len(resp) < size:
        ok, sts = _wait_bit(loc, STS_DATA_AVAIL, 2.0)
        if not ok:
            print(f"  resp stall at {len(resp)}B STS={sts:#04x}")
            break
        resp += os.pread(FD, 1, b + 0x24)
        if size is None and len(resp) == 10:
            tag, size, rc = struct.unpack(">HII", resp)
            print(f"  resp hdr tag={tag:#06x} size={size} rc={rc:#05x}")
            if size < 10 or size > 4096:
                print("  implausible size, aborting read")
                break
    wdb(b + 0x18, STS_CMD_READY)
    if size is not None and len(resp) == size:
        return "ok", resp
    return "short-read", resp or None

def cmd213():
    return struct.pack(">HII", 0x8001, 10, 0x20000213)

def probe_loc(loc, do_request=True):
    print(f"== locality {loc} ==")
    print(" ", regs(loc))
    granted = True
    if do_request:
        granted, acc = request_locality(loc)
        print(f"  request_locality -> granted={granted} ACCESS={acc:#04x}")
        if not granted:
            return
    print(" ", regs(loc))
    status, resp = fifo_send(loc, cmd213())
    print(f"  send213 -> {status} resp={resp.hex() if resp else None}")
    if do_request:
        relinquish(loc)
        print(f"  after relinquish ACCESS={rdb(locbase(loc)):#04x}")

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "regs"
    if mode == "regs":
        print("DID_VID:", hex(rd(0xf00)), "RID:", hex(rd(0xf04)))
        for loc in range(5):
            print(regs(loc))
    elif mode == "fifo":
        loc = int(sys.argv[2]);
        probe_loc(loc)
    elif mode == "all":
        print("DID_VID:", hex(rd(0xf00)), "RID:", hex(rd(0xf04)))
        for loc in range(5):
            print(regs(loc))
        for loc in range(5):
            probe_loc(loc)
