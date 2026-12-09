#!/usr/bin/env python3
"""CRB locality-4 probe (round 3, §10.56). ROOT. Explicit-flag guarded.

Round 1 (§10.53) found that requesting CRB loc4 left loc_state=0x93
(valid|assigned|owner=4) stuck on all localities and darkened the CRB tail.
This probe characterises that carefully, BIOS-faithfully (F24A8 helpers):
request -> owner-field poll -> ctrl_sts ERROR gate -> pre-invoke
ctrl_start-clear wait -> CMD_READY poll. It INVOKES a command only if
CMD_READY completes; otherwise it tries to relinquish and reports. It never
retries blindly. With --switchback-if-owner4, if (and only if) loc4 is
granted with owner==4 AND CMD_READY completed, it stages vendor command
0x20000214 selector 0x01 in the loc4 buffer instead of 213 -- the hypothesis
being that the owning locality can still execute even when loc0 is locked
out. That is a state-changing vendor send: only with explicit per-action
authorization naming it.

Usage:
  sudo python3 crb2_loc4.py --i-understand-loc4-may-latch [213]
  sudo python3 crb2_loc4.py --i-understand-loc4-may-latch --switchback-if-owner4
  ... plus --invoke-despite-ready-timeout to invoke the switchback payload
  even when CMD_READY never completes (round 3, §10.56; needs its own
  explicit authorization naming 214 selector 0x01 via loc4).
"""
import os, struct, sys, time

if "--i-understand-loc4-may-latch" not in sys.argv:
    print("REFUSED: pass --i-understand-loc4-may-latch (loc4 may latch the CRB tail; recovery = S3)")
    sys.exit(2)
SWITCHBACK = "--switchback-if-owner4" in sys.argv
FORCE_INVOKE = "--invoke-despite-ready-timeout" in sys.argv

FD = os.open("/dev/tpmmmio", os.O_RDWR)
B = 4 << 12

def r32(o): return struct.unpack("<I", os.pread(FD, 4, o))[0]
def w32(o, v): os.pwrite(FD, struct.pack("<I", v), o)
def wb(o, d): os.pwrite(FD, d, o)
def rb(o, n): return os.pread(FD, n, o)
def log(*a): print(*a, flush=True)

def state_str(base):
    st = r32(base)
    return f"{st:#010x} assigned={bool(st&2)} valid={bool(st&0x80)} owner={(st>>2)&7}"

def wait(off, mask, val, tmo=2.0):
    t0 = time.monotonic(); last = 0
    while time.monotonic() - t0 < tmo:
        last = r32(off)
        if (last & mask) == val: return True, last
        time.sleep(0.005)
    return False, last

def cmd(cc, params=b""):
    return struct.pack(">HII", 0x8001, 10 + len(params), cc) + params

log(f"[loc4] state before: {state_str(B)}  loc0: {state_str(0)}")
log("[loc4] REQUEST_ACCESS (loc_ctrl=1)")
w32(B + 0x08, 1)
ok, v = wait(B, 0x82, 0x82, 2.0)
log(f"[loc4] poll assigned+valid: ok={ok} state={v:#x} owner={(v>>2)&7}")
if not ok or ((v >> 2) & 7) != 4:
    log("[loc4] ABORT: not granted as owner 4; attempting relinquish")
    w32(B + 0x08, 2)
    ok2, v2 = wait(B, 0x82, 0x80, 2.0)
    log(f"[loc4] relinquish ok={ok2} state={v2:#x} owner={(v2>>2)&7}")
    log(f"[loc4] loc0 now: {state_str(0)}")
    log("done")
    sys.exit(0)

sts = r32(B + 0x44)
log(f"[loc4] ctrl_sts={sts:#010x} ERROR={bool(sts&1)} IDLE={bool(sts&2)}")
if sts & 1:
    log("[loc4] ABORT: ctrl_sts ERROR set; attempting relinquish")
    w32(B + 0x08, 2)
    ok2, v2 = wait(B, 0x82, 0x80, 2.0)
    log(f"[loc4] relinquish ok={ok2} state={v2:#x}")
    log("done")
    sys.exit(0)

ok, v = wait(B + 0x4c, 1, 0, 2.0)
log(f"[loc4] pre-invoke ctrl_start clear: ok={ok} val={v:#x}")
w32(B + 0x48, 0)
w32(B + 0x40, 1)  # CMD_READY
ok, v = wait(B + 0x40, 1, 0, 2.0)
log(f"[loc4] CMD_READY poll: ok={ok} ctrl_req={v:#x} ctrl_sts={r32(B+0x44):#x}")
if not ok:
    if SWITCHBACK and FORCE_INVOKE:
        log("[loc4] CMD_READY never completed (round-1 symptom) BUT "
            "--invoke-despite-ready-timeout given: invoking 214/0x01 anyway "
            "(its own explicit authorization). ctrl_req may be stuck at 1.")
    else:
        log("[loc4] CMD_READY never completed (round-1 symptom). NOT invoking.")
        log("[loc4] attempting relinquish (loc_ctrl=2)")
        w32(B + 0x08, 2)
        ok2, v2 = wait(B, 0x82, 0x80, 2.0)
        log(f"[loc4] relinquish ok={ok2} state={v2:#x} owner={(v2>>2)&7}")
        log(f"[loc4] loc0 now: {state_str(0)}")
        log("done (owner may be stuck at 4; recovery = S3 or 214/0x01 from owning locality)")
        sys.exit(0)

# CMD_READY completed: safe to invoke exactly one staged command.
if SWITCHBACK:
    payload, label = cmd(0x20000214, bytes([0x01])), "214sel01"
else:
    payload, label = cmd(0x20000213), "213"
log(f"[loc4] CMD_READY ok -> invoking {label} via loc4 buffer @{B+0x80:#x}")
wb(B + 0x80, b"\x00" * 64)
wb(B + 0x80, payload)
wb(0x80, payload)  # descriptors point at global +0x80 on this chip
w32(B + 0x4c, 1)
ok, v = wait(B + 0x4c, 1, 0, 2.0)
log(f"[loc4] invoke done ok={ok} ctrl_start={v:#x}")
for base, name in ((B, "loc4buf"), (0, "globalbuf")):
    head = rb(base + 0x80, 10)
    tag, size, rc = struct.unpack(">HII", head)
    log(f"[loc4] {name}: tag={tag:#x} size={size} rc={rc:#x}")
    if tag == 0x8001 and 10 <= size <= 0x800:
        log(f"[loc4] FULL RESP ({name}): {(head + rb(base + 0x80 + 10, size - 10)).hex()}")
        break
try:
    w32(B + 0x40, 2)
    wait(B + 0x44, 2, 2, 1.0)
except OSError:
    pass
w32(B + 0x08, 2)
ok, v = wait(B, 0x82, 0x80, 2.0)
log(f"[loc4] relinquished ok={ok} state={v:#x} owner={(v>>2)&7}")
log(f"[loc4] loc0 now: {state_str(0)}")
log("done")
