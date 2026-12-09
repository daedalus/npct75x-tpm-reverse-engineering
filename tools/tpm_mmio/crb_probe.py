#!/usr/bin/env python3
"""CRB-mode probe in the 214/0x02 wedged state. Root. Read-only TPM command
(0x20000213 GetConfig) via CRB buffer. Logs regs at every step."""
import os, struct, sys, time

FD = os.open("/dev/tpmmmio", os.O_RDWR)

def r32(off): return struct.unpack("<I", os.pread(FD, 4, off))[0]
def w32(off, v): os.pwrite(FD, struct.pack("<I", v), off)
def wb(off, data): os.pwrite(FD, data, off)
def rb(off, n): return os.pread(FD, n, off)

NAMES = [(0x00,"loc_state"),(0x08,"loc_ctrl"),(0x0c,"loc_sts"),
         (0x30,"intf_id"),(0x34,"intf_id2"),(0x38,"ctrl_ext_lo"),(0x3c,"ctrl_ext_hi"),
         (0x40,"ctrl_req"),(0x44,"ctrl_sts"),(0x48,"ctrl_cancel"),(0x4c,"ctrl_start"),
         (0x50,"ctrl_int_en"),(0x54,"ctrl_int_sts"),(0x58,"cmd_size"),
         (0x5c,"cmd_pa_lo"),(0x60,"cmd_pa_hi"),(0x64,"rsp_size"),
         (0x68,"rsp_pa_lo"),(0x6c,"rsp_pa_hi")]

def dump(tag, base=0):
    print(f"--- {tag} ---", flush=True)
    for off, name in NAMES:
        print(f"  +0x{base+off:04x} {name:14s} = {r32(base+off):#010x}", flush=True)

def wait_reg(off, mask, value, timeout=2.0):
    t0 = time.monotonic()
    last = 0
    while time.monotonic() - t0 < timeout:
        last = r32(off)
        if (last & mask) == value:
            return True, last
        time.sleep(0.005)
    return False, last

LOC = int(sys.argv[1]) if len(sys.argv) > 1 else 0
B = LOC << 12
BUF = B + 0x80
print(f"CRB probe locality {LOC} base=+0x{B:x} buffer=+0x{BUF:x}", flush=True)
dump("initial")

print("[*] request CRB locality: loc_ctrl(+0x08) = 1 (REQUEST_ACCESS)", flush=True)
w32(B+0x08, 1)
ok, v = wait_reg(B+0x00, 0x82, 0x82, 2.0)
print(f"  loc_state ASSIGNED|VALID: ok={ok} loc_state={v:#010x}", flush=True)
dump("after locality request")
if not ok:
    print("locality not granted; stopping", flush=True)
    sys.exit(0)

print("[*] ctrl_cancel(+0x48) = 0", flush=True)
w32(B+0x48, 0)

print("[*] ctrl_req(+0x40) = 1 (CMD_READY), poll until cleared", flush=True)
w32(B+0x40, 1)
ok, v = wait_reg(B+0x40, 0x01, 0, 2.0)
print(f"  cmd_ready cleared: ok={ok} ctrl_req={v:#010x}", flush=True)

cmd = struct.pack(">HII", 0x8001, 10, 0x20000213)
print(f"[*] staging 213 cmd ({len(cmd)}B) at buffer +0x{BUF:x}: {cmd.hex()}", flush=True)
wb(BUF, cmd)
# also zero the rest of first 64 buffer bytes so stale response is visible
print(f"[*] buffer head after staging: {rb(BUF,32).hex()}", flush=True)

print("[*] ctrl_start(+0x4c) = 1 (INVOKE)", flush=True)
w32(B+0x4c, 1)
ok, v = wait_reg(B+0x4c, 0x01, 0, 2.0)
print(f"  start cleared: ok={ok} ctrl_start={v:#010x}", flush=True)

for delay in (0.0, 0.2, 0.5):
    if delay: time.sleep(delay)
    head = rb(BUF, 16)
    print(f"  buffer head (+{delay}s): {head.hex()}", flush=True)
    if len(head) == 16:
        tag, size, rc = struct.unpack(">HII", head[:10])
        print(f"    tag={tag:#06x} size={size} rc={rc:#05x}", flush=True)
        if tag == 0x8001 and 10 <= size <= 0x800:
            body = rb(BUF+10, size-10)
            print(f"    FULL RESP: {(head[:10]+body).hex()}", flush=True)
            break

dump("after command")
print("[*] relinquish: loc_ctrl(+0x08) = 2 (RELINQUISH)", flush=True)
w32(B+0x08, 2)
ok, v = wait_reg(B+0x00, 0x82, 0x80, 2.0)
print(f"  relinquished: ok={ok} loc_state={v:#010x}", flush=True)
dump("final")
