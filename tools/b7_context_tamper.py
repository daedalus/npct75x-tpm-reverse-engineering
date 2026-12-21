#!/usr/bin/env python3
"""B7 offline: ContextSave/ContextLoad tamper differential vs libtpms.

Motivation: SA-006/VRT0010 (10.90) proved this TPM family can use stale or
unverified state across object-slot reuse.  A context blob is the other
place where the TPM must verify integrity before trusting saved state.
This harness builds a valid context blob on the libtpms reference, mutates
it structurally (bit flips, size changes, sequence/handle/hierarchy
edits), and records how the reference validates each mutant.  It is the
offline half of B7; the chip half (and the S3-persistence part) needs an
authorized live session.

No chip code, no hardware, no root.  Output is a table plus a JSON file.
"""
import importlib.util
import json
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from tpm_re.wire import build, u16, u32, tpm2b, decode_rc  # noqa: E402

OUT = "/tmp/opencode/b7_context_tamper.json"
RH_OWNER = 0x40000001
RH_PLATFORM = 0x4000000C
RH_ENDORSEMENT = 0x4000000B
RH_NULL = 0x40000007


def rc_of(resp):
    return int.from_bytes(resp[6:10], "big") if resp else None


class Sim:
    def __init__(self):
        spec = importlib.util.spec_from_file_location(
            "a5", os.path.join(REPO, "tools/a5_diff.py"))
        self.a5 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.a5)
        self.send(build(0x144, b"\x00\x00"))  # Startup(CLEAR)

    def send(self, cmd, retry=True):
        for _ in range(6 if retry else 1):
            resp = self.a5.sim_send(cmd)
            if rc_of(resp) != 0x922:  # transient RETRY
                return resp
        return resp

    @staticmethod
    def pw():
        entry = u32(0x40000009) + tpm2b(b"") + b"\x01" + tpm2b(b"")
        return u32(len(entry)) + entry

    def create_primary(self, hier, public):
        params = tpm2b(tpm2b(b"") + tpm2b(b"")) + tpm2b(public) + tpm2b(b"") + u32(0)
        r = self.send(build(0x131, params, handles=u32(hier),
                           auth_area=self.pw()))
        return int.from_bytes(r[10:14], "big")

    def context_save(self, handle):
        return self.send(build(0x162, handles=u32(handle)))

    def context_load(self, blob_cmd):
        return self.send(build(0x161, blob_cmd))


def rsa_template():
    return (u16(0x0001) + u16(0x000B) + u32(0x30072) + tpm2b(b"")
            + u16(0x0006) + u16(0x0080) + u16(0x0043)
            + u16(0x0010) + u16(2048) + u32(0) + tpm2b(b""))


def parse_context(resp):
    """TPMS_CONTEXT = sequence u64 || savedHandle u32 || hierarchy u32
    || contextBlob TPM2B."""
    p = resp[10:]
    seq, handle, hier = struct.unpack(">QII", p[:16])
    n = struct.unpack(">H", p[16:18])[0]
    blob = p[18:18 + n]
    return {"sequence": seq, "savedHandle": handle, "hierarchy": hier,
            "blob": blob, "trailer": p[18 + n:]}


def marshal_context(seq, handle, hier, blob):
    return struct.pack(">QII", seq, handle, hier) + tpm2b(blob)


def main():
    sim = Sim()
    parent = sim.create_primary(RH_OWNER, rsa_template())
    resp = sim.context_save(parent)
    if rc_of(resp) != 0:
        raise SystemExit(f"ContextSave failed: {rc_of(resp):#x}")
    ctx = parse_context(resp)
    print(f"context: seq={ctx['sequence']} handle={ctx['savedHandle']:#x} "
          f"hier={ctx['hierarchy']:#x} blob={len(ctx['blob'])}B "
          f"trailer={len(ctx['trailer'])}B")

    results = []

    def try_load(label, seq, handle, hier, blob, retry=True):
        cmd = marshal_context(seq, handle, hier, blob)
        r = sim.context_load(cmd)
        rc = rc_of(r)
        loaded = (int.from_bytes(r[10:14], "big")
                  if rc == 0 and len(r) >= 14 else None)
        results.append({"label": label, "rc": rc, "loaded": loaded,
                        "blob_len": len(blob)})
        print(f"  {label:<34} rc={rc:#05x} {decode_rc(rc)}"
              f"{'' if loaded is None else f' loaded={loaded:#x}'}")
        if loaded is not None:
            sim.send(build(0x165, u32(loaded)))  # FlushContext
        return rc

    # Control: an untouched blob round-trips.
    try_load("control", ctx["sequence"], ctx["savedHandle"],
             ctx["hierarchy"], ctx["blob"])

    # Structural edits outside the blob.
    try_load("sequence+1", ctx["sequence"] + 1, ctx["savedHandle"],
             ctx["hierarchy"], ctx["blob"])
    try_load("sequence-1", max(ctx["sequence"] - 1, 0), ctx["savedHandle"],
             ctx["hierarchy"], ctx["blob"])
    try_load("handle->0", ctx["sequence"], 0, ctx["hierarchy"], ctx["blob"])
    try_load("hierarchy->PLATFORM", ctx["sequence"], ctx["savedHandle"],
             RH_PLATFORM, ctx["blob"])
    try_load("hierarchy->NULL", ctx["sequence"], ctx["savedHandle"],
             RH_NULL, ctx["blob"])

    # Size edits.
    try_load("blob truncated by 1", ctx["sequence"], ctx["savedHandle"],
             ctx["hierarchy"], ctx["blob"][:-1])
    try_load("blob + 1 zero byte", ctx["sequence"], ctx["savedHandle"],
             ctx["hierarchy"], ctx["blob"] + b"\x00")

    # Single-bit flips spread across the blob (size preserved).
    step = max(1, len(ctx["blob"]) // 12)
    for off in range(0, len(ctx["blob"]), step):
        mutated = bytearray(ctx["blob"])
        mutated[off] ^= 0x01
        try_load(f"flip bit0 @{off}", ctx["sequence"], ctx["savedHandle"],
                 ctx["hierarchy"], bytes(mutated))
    # Last byte and the byte just before it (likely integrity tag).
    for off in (len(ctx["blob"]) - 1, len(ctx["blob"]) - 2):
        mutated = bytearray(ctx["blob"])
        mutated[off] ^= 0x80
        try_load(f"flip bit7 @{off}", ctx["sequence"], ctx["savedHandle"],
                 ctx["hierarchy"], bytes(mutated))

    accepted = [r for r in results if r["rc"] == 0]
    tampered_accepted = [r for r in accepted if r["label"] != "control"]
    print(f"\naccepted: {len(accepted)} (control must be 1); "
          f"tampered accepted: {len(tampered_accepted)}")
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    json.dump({"context": {"sequence": ctx["sequence"],
                           "savedHandle": ctx["savedHandle"],
                           "hierarchy": ctx["hierarchy"],
                           "blob_len": len(ctx["blob"])},
               "results": results}, open(OUT, "w"), indent=1)
    print(f"wrote {OUT}")
    return 0 if len(accepted) == 1 and not tampered_accepted else 1


if __name__ == "__main__":
    sys.exit(main())
