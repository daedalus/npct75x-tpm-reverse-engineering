#!/usr/bin/env python3
"""B7: ContextSave/ContextLoad tamper differential (libtpms reference + chip).

Motivation: SA-006/VRT0010 (10.90) proved this TPM family can trust stale,
unverified state across object-slot reuse.  A context blob is the other
place where saved state must be integrity-checked before it is trusted.

Modes
  --sim    libtpms 0.9.2 in-process (no hardware, no root).
  --live   raw TIS locality 0 via /dev/tpmmmio.  RISK-BEARING: a tampered
           ContextLoad could hit a parsing bug and wedge the TPM.  The user
           authorized this probe on 2026-12-21; S3 recovery
           (`python3 -m tpm_re recover`) is the fallback.  Same-size bit
           flips run first; size-changing mutants run last; any transport
           stall aborts the remaining mutants.

Choreography for --live (AGENTS.md):
    sudo systemctl stop tpm2-abrmd
    sudo insmod tools/tpm_mmio/tpmmmio.ko
    sudo python3 tools/b7_context_tamper.py --live
    sudo rmmod tpmmmio && sudo systemctl start tpm2-abrmd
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
    """In-process libtpms chassis."""

    def __init__(self):
        spec = importlib.util.spec_from_file_location(
            "a5", os.path.join(REPO, "tools/a5_diff.py"))
        self.a5 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.a5)
        self.send(build(0x144, b"\x00\x00"))  # Startup(CLEAR)

    def send(self, cmd):
        for _ in range(6):
            resp = self.a5.sim_send(cmd)
            if rc_of(resp) != 0x922:  # transient RETRY
                return resp
        return resp

    def context_save(self, handle):
        return self.send(build(0x162, handles=u32(handle)))

    def context_load(self, blob_cmd):
        return self.send(build(0x161, blob_cmd))

    def close(self):
        pass


class Live:
    """Raw TIS loc0 through /dev/tpmmmio (transport reused from b13)."""

    def __init__(self):
        spec = importlib.util.spec_from_file_location(
            "b13", os.path.join(REPO, "tools/b13_stale_state.py"))
        self.b13 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.b13)
        self.t = self.b13.Live()
        if not self.t.request():
            raise SystemExit("locality 0 request failed")
        self.stalled = False

    def send(self, cmd):
        resp = self.t.send(cmd)
        if resp is None:
            self.stalled = True
        return resp

    def context_save(self, handle):
        return self.send(build(0x162, handles=u32(handle)))

    def context_load(self, blob_cmd):
        return self.send(build(0x161, blob_cmd))

    def close(self):
        try:
            self.t.relinquish()
        except OSError:
            pass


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
    return {"sequence": seq, "savedHandle": handle, "hierarchy": hier,
            "blob": p[18:18 + n], "trailer": p[18 + n:]}


def marshal_context(seq, handle, hier, blob):
    return struct.pack(">QII", seq, handle, hier) + tpm2b(blob)


def run(tpm, label):
    print(f"== {label}")
    params = (tpm2b(tpm2b(b"") + tpm2b(b"")) + tpm2b(rsa_template())
              + tpm2b(b"") + u32(0))
    pw = u32(0x40000009) + tpm2b(b"") + b"\x01" + tpm2b(b"")
    r = tpm.send(build(0x131, params, handles=u32(RH_OWNER),
                       auth_area=u32(len(pw)) + pw))
    if rc_of(r) != 0:
        print(f"  CreatePrimary failed: {rc_of(r):#x}")
        return []
    parent = int.from_bytes(r[10:14], "big")
    results = []
    try:
        r = tpm.context_save(parent)
        if rc_of(r) != 0:
            print(f"  ContextSave failed: {rc_of(r):#x}")
            return []
        ctx = parse_context(r)
        print(f"  context: seq={ctx['sequence']} "
              f"handle={ctx['savedHandle']:#x} "
              f"hier={ctx['hierarchy']:#x} blob={len(ctx['blob'])}B "
              f"trailer={len(ctx['trailer'])}B")

        def try_load(tag, seq, handle, hier, blob):
            if getattr(tpm, "stalled", False):
                results.append({"label": tag, "aborted": True})
                return
            r = tpm.context_load(marshal_context(seq, handle, hier, blob))
            rc = rc_of(r)
            loaded = (int.from_bytes(r[10:14], "big")
                      if rc == 0 and len(r) >= 14 else None)
            results.append({"label": tag, "rc": rc, "loaded": loaded,
                            "blob_len": len(blob)})
            print(f"  {tag:<34} rc={rc if rc is None else f'{rc:#05x}'} "
                  f"{decode_rc(rc) if rc else ''}"
                  f"{'' if loaded is None else f' loaded={loaded:#x}'}")
            if loaded is not None:
                tpm.send(build(0x165, u32(loaded)))  # FlushContext

        # Control first.
        try_load("control", ctx["sequence"], ctx["savedHandle"],
                 ctx["hierarchy"], ctx["blob"])
        # Structural edits outside the blob.
        try_load("sequence+1", ctx["sequence"] + 1, ctx["savedHandle"],
                 ctx["hierarchy"], ctx["blob"])
        try_load("sequence-1", max(ctx["sequence"] - 1, 0),
                 ctx["savedHandle"], ctx["hierarchy"], ctx["blob"])
        try_load("handle->0", ctx["sequence"], 0, ctx["hierarchy"],
                 ctx["blob"])
        try_load("hierarchy->PLATFORM", ctx["sequence"],
                 ctx["savedHandle"], RH_PLATFORM, ctx["blob"])
        try_load("hierarchy->NULL", ctx["sequence"], ctx["savedHandle"],
                 RH_NULL, ctx["blob"])
        # Same-size bit flips over the blob.
        step = max(1, len(ctx["blob"]) // 12)
        for off in range(0, len(ctx["blob"]), step):
            mutated = bytearray(ctx["blob"])
            mutated[off] ^= 0x01
            try_load(f"flip bit0 @{off}", ctx["sequence"],
                     ctx["savedHandle"], ctx["hierarchy"], bytes(mutated))
        for off in (len(ctx["blob"]) - 1, len(ctx["blob"]) - 2):
            mutated = bytearray(ctx["blob"])
            mutated[off] ^= 0x80
            try_load(f"flip bit7 @{off}", ctx["sequence"],
                     ctx["savedHandle"], ctx["hierarchy"], bytes(mutated))
        # Size-changing mutants last (riskiest parsing shapes).
        try_load("blob truncated by 1", ctx["sequence"],
                 ctx["savedHandle"], ctx["hierarchy"], ctx["blob"][:-1])
        try_load("blob + 1 zero byte", ctx["sequence"],
                 ctx["savedHandle"], ctx["hierarchy"], ctx["blob"] + b"\x00")
    finally:
        # Flush the parent created above so a live run leaves no transient
        # object behind (the 2026-12-21 run did, leaving 0x80000000 loaded).
        if not getattr(tpm, "stalled", False):
            tpm.send(build(0x165, u32(parent)))  # FlushContext

    accepted = [x for x in results if x.get("rc") == 0]
    tampered = [x for x in accepted if x["label"] != "control"]
    aborted = [x for x in results if x.get("aborted")]
    print(f"  accepted: {len(accepted)} (control must be 1); "
          f"tampered accepted: {len(tampered)}; aborted: {len(aborted)}")
    return results


def main(argv):
    if "--live" in argv:
        tpm = Live()
        try:
            results = run(tpm, "NPCT75x live")
        finally:
            tpm.close()
    else:
        tpm = Sim()
        results = run(tpm, "libtpms 0.9.2 reference")
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    json.dump({"results": results}, open(OUT, "w"), indent=1)
    print(f"wrote {OUT}")
    if not results:
        return 1
    accepted = [x for x in results if x.get("rc") == 0]
    tampered = [x for x in accepted if x["label"] != "control"]
    return 0 if len(accepted) == 1 and not tampered else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
