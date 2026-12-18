#!/usr/bin/env python3
"""B4 preflight: Import-completion marshaling ground truth (offline, libtpms).

Goal of B4: produce a valid Import blob (Duplicate -> Import -> Load), then
run the A6 cancel-sweep on Import in a live session.  This harness is the
offline half against libtpms 0.9.2 and deliberately contains no chip code.

It reproduces, in one command, the ground truth established while probing:

  * response layout: a SESSIONS response with no returned handle carries
    parameterSize u32 at +10 and parameters at +14 (Create); with a handle
    (CreatePrimary, Load) the handle is at +10, parameterSize at +14.
  * TPM_RC_RETRY (0x922) is transient on the first Create after startup;
    retrying the identical command succeeds.
  * a duplicable child key needs fixedTPM=0 and fixedParent=0:
    attrs 0x40060 (userWithAuth|sensitiveDataOrigin|sign) is accepted,
    as is 0x40472 (both fixed bits set); mixed combinations
    (0x40470/0x40462/0x40450/0x40440) give ATTRIBUTES.
  * on libtpms, Load requires a password session (AUTH_MISSING otherwise).
  * TPM2_Duplicate session requirements are not yet satisfied by any
    single-session form tried: PW -> AUTH_TYPE; HMAC attrs=0 ->
    AUTH_TYPE; HMAC attrs=decrypt with symmetric NULL -> SYMMETRIC;
    HMAC attrs=decrypt with AES-CFB -> AUTH_TYPE. The next round must
    find the accepted form (salted/bound session, second session, or
    CFB parameter encryption) before Import can be fed a real blob.

Run: python3 tools/b4_import.py [--preflight]
No hardware, no root, no TPM device is touched.
"""
import hashlib
import hmac as hmac_mod
import importlib.util
import os
import secrets
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from tpm_re.wire import build, u16, u32, tpm2b, decode_rc  # noqa: E402

RH_OWNER = 0x40000001
RH_NULL = 0x40000007
PW = 0x40000009


def rc_of(resp):
    return int.from_bytes(resp[6:10], "big") if resp else None


def rc_str(rc):
    return f"0x{rc:03X} {decode_rc(rc)}" if rc is not None else "none"


class Sim:
    """In-process libtpms chassis (reuses tools/a5_diff.py)."""

    def __init__(self):
        spec = importlib.util.spec_from_file_location(
            "a5", os.path.join(REPO, "tools/a5_diff.py"))
        self.a5 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.a5)
        self.cmd(build(0x144, b"\x00\x00"))  # Startup(CLEAR)

    def raw(self, cmd):
        return self.a5.sim_send(cmd)

    def cmd(self, cmd, label="", retry=True):
        """Send; TPM_RC_RETRY is transient and is retried (see module doc)."""
        rc = None
        for _ in range(6 if retry else 1):
            resp = self.raw(cmd)
            rc = rc_of(resp)
            if rc != 0x922:
                break
        print(f"  {label:<34} {rc_str(rc)}")
        return resp

    @staticmethod
    def pw():
        entry = u32(PW) + tpm2b(b"") + b"\x01" + tpm2b(b"")
        return u32(len(entry)) + entry

    def hmac_cmd(self, cc, handles, params, names, attrs, sym):
        nc = secrets.token_bytes(32)
        sp = (tpm2b(nc) + tpm2b(b"") + b"\x00" + sym + u16(0x000B))
        rs = self.cmd(build(0x176, sp, handles=u32(RH_NULL) + u32(RH_NULL)),
                      f"  StartAuthSession sym={sym.hex()}")
        if rc_of(rs) != 0:
            return None
        sess = int.from_bytes(rs[10:14], "big")
        nl = int.from_bytes(rs[14:16], "big")
        ntpm = rs[16:16 + nl]
        cph = hashlib.sha256(u32(cc) + names + params).digest()
        mac = hmac_mod.new(b"", cph + nc + ntpm + bytes([attrs]),
                           hashlib.sha256).digest()
        entry = u32(sess) + tpm2b(nc) + bytes([attrs]) + tpm2b(mac)
        return build(cc, params, handles=handles,
                     auth_area=u32(len(entry)) + entry)


def rsa_pub(attrs, sym=None, scheme=None, keybits=2048):
    s = u16(0x10) if sym is None else u16(sym[0]) + u16(sym[1]) + u16(sym[2])
    sc = u16(0x10) if scheme is None else u16(scheme[0]) + u16(scheme[1])
    return (u16(0x0001) + u16(0x000B) + u32(attrs) + tpm2b(b"") + s + sc
            + u16(keybits) + u32(0) + tpm2b(b""))


def name_of(pub):
    return u16(int.from_bytes(pub[2:4], "big")) + hashlib.sha256(pub).digest()


def split_create_params(resp):
    """Create response: parameterSize at +10, outPrivate/outPublic at +14."""
    params = resp[14:14 + int.from_bytes(resp[10:14], "big")]
    n = int.from_bytes(params[0:2], "big")
    priv = params[2:2 + n]
    off = 2 + n
    n = int.from_bytes(params[off:off + 2], "big")
    return priv, params[off + 2:off + 2 + n]


def preflight():
    sim = Sim()
    print("== B4 preflight (libtpms 0.9.2, in-process)")

    r = sim.cmd(build(0x131,
                      tpm2b(tpm2b(b"") + tpm2b(b""))
                      + tpm2b(rsa_pub(0x30072, sym=(6, 0x80, 0x43)))
                      + tpm2b(b"") + u32(0),
                      handles=u32(RH_OWNER), auth_area=sim.pw()),
                "CreatePrimary storage parent")
    parent = int.from_bytes(r[10:14], "big")

    r = sim.cmd(build(0x153,
                      tpm2b(tpm2b(b"") + tpm2b(b""))
                      + tpm2b(rsa_pub(0x40060, scheme=(0x14, 0x000B)))
                      + tpm2b(b"") + u32(0),
                      handles=u32(parent), auth_area=sim.pw()),
                "Create duplicable child")
    priv, pub = split_create_params(r)

    r = sim.cmd(build(0x157, tpm2b(priv) + tpm2b(pub), handles=u32(parent)),
                "Load child (no session)")
    r = sim.cmd(build(0x157, tpm2b(priv) + tpm2b(pub), handles=u32(parent),
                      auth_area=sim.pw()),
                "Load child (password session)")
    child = int.from_bytes(r[10:14], "big")

    dup_params = tpm2b(b"") + u16(0x10)  # empty encryptionKeyIn, NULL wrapper
    print("-- Duplicate session-requirement matrix")
    sim.cmd(build(0x14B, dup_params,
                  handles=u32(child) + u32(RH_NULL), auth_area=sim.pw()),
            "Duplicate, password session")
    for attrs, sym, label in (
            (0x00, u16(0x10), "HMAC attrs=0 sym=NULL"),
            (0x20, u16(0x10), "HMAC attrs=decrypt sym=NULL"),
            (0x20, u16(0x06) + u16(0x80) + u16(0x43),
             "HMAC attrs=decrypt sym=AES-CFB")):
        c = sim.hmac_cmd(0x14B, u32(child) + u32(RH_NULL), dup_params,
                         name_of(pub), attrs, sym)
        if c is not None:
            sim.cmd(c, f"Duplicate, {label}")

    print("-- template matrix (Create under the storage parent)")
    for attrs in (0x40472, 0x40470, 0x40462, 0x40450, 0x40440, 0x40060):
        sim.cmd(build(0x153,
                      tpm2b(tpm2b(b"") + tpm2b(b""))
                      + tpm2b(rsa_pub(attrs, scheme=(0x14, 0x000B)))
                      + tpm2b(b"") + u32(0),
                      handles=u32(parent), auth_area=sim.pw()),
                f"Create attrs=0x{attrs:05X}")
    return 0


def main(argv):
    if "--preflight" in argv or len(argv) == 1:
        return preflight()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
