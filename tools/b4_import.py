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
  * TPM2_Duplicate needs the DUP role: no password or plain HMAC session is
    ever accepted (PW/HMAC -> AUTH_TYPE; HMAC+decrypt -> SYMMETRIC/AUTH_TYPE).
    The accepted form (resolved 2026-12-23, verified here) is a *policy*
    session that executed PolicyCommandCode(TPM_CC_Duplicate), with the child
    created carrying that policy's digest as its authPolicy.  The empty
    authPolicy used by every earlier attempt made duplication unauthorizable
    by construction, which is why no session form worked.
  * with that in place the full offline chain Duplicate -> Import -> Load is
    accepted end to end: Duplicate C to new parent P yields a 204 B duplicate
    and a 256 B outSymSeed; Import under P yields a 222 B outPrivate; Load of
    that blob succeeds.  The Import blob is the input the live A6 cancel-sweep
    on TPM2_Import needs.

Run: python3 tools/b4_import.py [--preflight]
No hardware, no root, no TPM device is touched.
"""
import hashlib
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
CC_PolicyCommandCode = 0x0000016C
CC_Duplicate = 0x0000014B
TPM_SE_POLICY = 0x01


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


def rsa_pub(attrs, authpol=b"", sym=None, scheme=None, keybits=2048):
    s = u16(0x10) if sym is None else u16(sym[0]) + u16(sym[1]) + u16(sym[2])
    sc = u16(0x10) if scheme is None else u16(scheme[0]) + u16(scheme[1])
    return (u16(0x0001) + u16(0x000B) + u32(attrs) + tpm2b(authpol) + s + sc
            + u16(keybits) + u32(0) + tpm2b(b""))


def dup_policy():
    """authPolicy digest for a session running PolicyCommandCode(Duplicate)."""
    return hashlib.sha256(
        bytes(32) + u32(CC_PolicyCommandCode) + u32(CC_Duplicate)).digest()


def split_tpm2b_run(body):
    """Yield successive TPM2B fields (size-prefixed) from a parameter body."""
    off = 0
    while off + 2 <= len(body):
        n = int.from_bytes(body[off:off + 2], "big")
        yield body[off + 2:off + 2 + n]
        off += 2 + n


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

    authpol = dup_policy()
    pub = rsa_pub(0x40060, authpol=authpol, scheme=(0x14, 0x000B))
    r = sim.cmd(build(0x153,
                      tpm2b(tpm2b(b"") + tpm2b(b"")) + tpm2b(pub)
                      + tpm2b(b"") + u32(0),
                      handles=u32(parent), auth_area=sim.pw()),
                "Create duplicable child (dup authPolicy)")
    priv, pub = split_create_params(r)

    r = sim.cmd(build(0x157, tpm2b(priv) + tpm2b(pub), handles=u32(parent)),
                "Load child (no session)")
    r = sim.cmd(build(0x157, tpm2b(priv) + tpm2b(pub), handles=u32(parent),
                      auth_area=sim.pw()),
                "Load child (password session)")
    child = int.from_bytes(r[10:14], "big")

    print("-- Duplicate: DUP role rejects password/HMAC (recorded ground truth)")
    sim.cmd(build(0x14B, tpm2b(b"") + u16(0x10),
                  handles=u32(child) + u32(RH_NULL), auth_area=sim.pw()),
            "Duplicate, password session (want AUTH_TYPE)")

    print("-- Duplicate: policy session PolicyCommandCode(Duplicate) (accepted)")
    nc = secrets.token_bytes(32)
    sp = (tpm2b(nc) + tpm2b(b"") + bytes([TPM_SE_POLICY])
          + u16(0x10) + u16(0x000B))
    rs = sim.cmd(build(0x176, sp, handles=u32(RH_NULL) + u32(RH_NULL)),
                 "StartAuthSession(policy)")
    sess = int.from_bytes(rs[10:14], "big")
    sim.cmd(build(CC_PolicyCommandCode, u32(CC_Duplicate), handles=u32(sess)),
            "PolicyCommandCode(Duplicate)")
    pentry = u32(sess) + tpm2b(nc) + b"\x00" + tpm2b(b"")
    pauth = u32(len(pentry)) + pentry

    # Duplicate C -> new parent P: real duplicate blob + outSymSeed
    r = sim.cmd(build(0x14B, tpm2b(b"") + u16(0x10),
                      handles=u32(child) + u32(parent), auth_area=pauth),
                "Duplicate child -> parent")
    body = r[14:14 + int.from_bytes(r[10:14], "big")]
    enc_key, duplicate, sym_seed = list(split_tpm2b_run(body))[:3]
    print(f"     duplicate={len(duplicate)}B outSymSeed={len(sym_seed)}B")

    # Import under P, then Load the imported blob
    imp = (tpm2b(enc_key) + tpm2b(pub) + tpm2b(duplicate)
           + tpm2b(sym_seed) + u16(0x10))
    r = sim.cmd(build(0x156, imp, handles=u32(parent), auth_area=sim.pw()),
                "Import child under parent")
    out_priv = next(split_tpm2b_run(r[14:14 + int.from_bytes(r[10:14], "big")]))
    print(f"     Import blob outPrivate={len(out_priv)}B")
    r = sim.cmd(build(0x157, tpm2b(out_priv) + tpm2b(pub), handles=u32(parent),
                      auth_area=sim.pw()),
                "Load imported key under parent")
    imported = int.from_bytes(r[10:14], "big")

    # free transient slots so the template matrix reproduces ATTRIBUTES, not
    # OBJECT_MEMORY (FlushContext 0x165 takes the handle as a parameter)
    for h in (child, imported):
        sim.cmd(build(0x165, u32(h)), f"FlushContext 0x{h:08X}")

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
