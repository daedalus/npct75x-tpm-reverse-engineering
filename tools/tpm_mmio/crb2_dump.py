#!/usr/bin/env python3
"""Read-only MMIO dump (healthy or CRB state). Usage: crb2_dump.py <tag>"""
import os, struct, sys
FD = os.open("/dev/tpmmmio", os.O_RDONLY)
def r32(o): return struct.unpack("<I", os.pread(FD, 4, o))[0]
def rb(o, n): return os.pread(FD, n, o)
tag = sys.argv[1] if len(sys.argv) > 1 else "dump"
print(f"=== {tag} ===", flush=True)
for loc in range(5):
    B = loc << 12
    st = r32(B); owner = (st >> 2) & 7
    print(f"loc{loc}: state={st:#010x} (assigned={bool(st&2)} valid={bool(st&0x80)} owner={owner}) "
          f"ctrl={r32(B+8):#010x} loc_sts={r32(B+0xc):#010x} caps@14={r32(B+0x14):#010x} "
          f"sts@18={r32(B+0x18):#010x} intf_id={r32(B+0x30):#010x} intf_id2={r32(B+0x34):#010x}", flush=True)
print(f"loc0 tail: " + " ".join(f"+{o:#x}={r32(o):#010x}" for o in range(0x40, 0x70, 4)), flush=True)
print(f"DID_VID@f00={r32(0xf00):#010x} RID@f04={r32(0xf04):#010x}", flush=True)
print("done", flush=True)
