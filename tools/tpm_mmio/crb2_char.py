#!/usr/bin/env python3
"""CRB round2 characterization. Usage: crb2_char.py <loc> <cmdkey>...
cmdkeys: getcap0, getcapven, getcapall, 213, 214sel01
Mirrors BIOS helpers (F24A8): assigned check incl owner bits2-4, sts ERROR check,
wait ctrl_start clear PRE-invoke, GO_IDLE after. Never loc4 (guarded)."""
import os, struct, sys, time
FD = os.open("/dev/tpmmmio", os.O_RDWR)
def r32(o): return struct.unpack("<I", os.pread(FD, 4, o))[0]
def w32(o, v): os.pwrite(FD, struct.pack("<I", v), o)
def wb(o, d): os.pwrite(FD, d, o)
def rb(o, n): return os.pread(FD, n, o)
def log(*a): print(*a, flush=True)
def wait(off, mask, val, tmo=2.0):
    t0 = time.monotonic(); last = 0
    while time.monotonic() - t0 < tmo:
        last = r32(off)
        if (last & mask) == val: return True, last
        time.sleep(0.005)
    return False, last
def state_str(B):
    st = r32(B)
    return f"{st:#010x} assigned={bool(st&2)} valid={bool(st&0x80)} owner={(st>>2)&7}"

def crb_send(loc, cmd, label):
    if loc == 4:
        log("REFUSED loc4"); return None
    B = loc << 12
    log(f"[{label}] loc{loc} state before: {state_str(B)}")
    w32(B + 0x08, 1)  # REQUEST_ACCESS
    ok, v = wait(B, 0x82, 0x82, 2.0)  # valid+assigned, owner bits 2-4 == 0 mask excludes them
    owner_ok = ((v >> 2) & 7) == loc
    log(f"[{label}] request ok={ok} state={v:#x} owner_ok={owner_ok}")
    if not ok or not owner_ok:
        log(f"[{label}] ABORT locality not properly granted")
        w32(B + 8, 2); return None
    try:
        sts = r32(B + 0x44)
        log(f"[{label}] ctrl_sts={sts:#x} (ERROR={bool(sts&1)} IDLE={bool(sts&2)})")
        if sts & 1:
            log(f"[{label}] ABORT ctrl_sts ERROR set"); return None
        ok, v = wait(B + 0x4c, 1, 0, 2.0)  # BIOS wait_start_done PRE-invoke
        log(f"[{label}] pre-invoke start clear: ok={ok} val={v:#x}")
        w32(B + 0x48, 0)  # cancel = 0
        w32(B + 0x40, 1)  # CMD_READY
        ok, v = wait(B + 0x40, 1, 0, 2.0)
        log(f"[{label}] cmd_ready ok={ok} req={v:#x} sts={r32(B+0x44):#x}")
        if not ok:
            log(f"[{label}] ABORT cmd_ready timeout"); return None
        wb(B + 0x80, b"\x00" * 64)
        wb(B + 0x80, cmd)
        if B != 0:
            wb(0x80, cmd)  # descriptors point at global +0x80
        w32(B + 0x4c, 1)  # INVOKE
        ok, v = wait(B + 0x4c, 1, 0, 2.0)
        log(f"[{label}] invoke done ok={ok} start={v:#x}")
        head = rb(B + 0x80, 10)
        tag, size, rc = struct.unpack(">HII", head)
        log(f"[{label}] buf@{B+0x80:#x} tag={tag:#x} size={size} rc={rc:#x}")
        if not (tag == 0x8001 and 10 <= size <= 0x800):
            if B != 0:
                head0 = rb(0x80, 10)
                t0_, s0, r0 = struct.unpack(">HII", head0)
                log(f"[{label}] buf@0x80 tag={t0_:#x} size={s0} rc={r0:#x}")
                if t0_ == 0x8001 and 10 <= s0 <= 0x800:
                    resp = head0 + rb(0x80 + 10, s0 - 10)
                    log(f"[{label}] FULL RESP (global buf): {resp.hex()}")
                    return resp
            log(f"[{label}] bad response head={head.hex()}")
            return None
        resp = head + rb(B + 0x80 + 10, size - 10)
        log(f"[{label}] FULL RESP: {resp.hex()}")
        return resp
    finally:
        try:
            w32(B + 0x40, 2)  # GO_IDLE (BIOS GetResponse does this)
            wait(B + 0x44, 2, 2, 1.0)
        except OSError:
            pass
        w32(B + 0x08, 2)  # RELINQUISH
        ok, v = wait(B, 0x82, 0x80, 2.0)
        log(f"[{label}] relinquished ok={ok} state={v:#x} owner={(v>>2)&7}")

def cmd(cc, params=b""):
    return struct.pack(">HII", 0x8001, 10 + len(params), cc) + params

# TPM2_GetCapability params are (capabilityArea, property, propertyCount) per spec.
# NOTE (round 3, §10.56): the round-2 definitions had property/propertyCount
# swapped -- getcap0 was prop=32,count=0 (empty reply) and getcapven was
# prop=16,count=0x20000200 (whole list). Firmware answered both correctly.
def getcap(prop, count):
    return cmd(0x0000017A, struct.pack(">III", 2, prop, count))

CMDS = {
    "getcap0": getcap(0x00000000, 1),
    "getcapven": getcap(0x20000200, 9),
    "getcapall": getcap(0x00000000, 200),
    "213": cmd(0x20000213),
    "214sel01": cmd(0x20000214, bytes([0x01])),
}

def parse_getcap(resp):
    if not resp or len(resp) < 10: return
    rc = struct.unpack(">I", resp[6:10])[0]
    if rc != 0:
        log(f"  getcap rc={rc:#x}"); return
    more = resp[10]
    if len(resp) >= 22:
        cap, cnt = struct.unpack(">II", resp[11:19])
        body = resp[19:19 + 4 * cnt] if len(resp) >= 19 + 4 * cnt else resp[19:]
        ccs = [f"{struct.unpack('>I', body[i:i+4])[0]:#010x}" for i in range(0, len(body) - 3, 4)]
        log(f"  getcap moreData={more} capArea={cap} count={cnt} CCs({len(ccs)}): {' '.join(ccs)}")

loc = int(sys.argv[1]); keys = sys.argv[2:]
for k in keys:
    resp = crb_send(loc, CMDS[k], k)
    if k.startswith("getcap"):
        parse_getcap(resp)
log("done")
