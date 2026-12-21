#!/usr/bin/env python3
"""B14: stale session state across session-slot reuse.

S1 is started (nonceCaller N1, nonceTPM1) and flushed.  S2 is started
(nonceCaller N2, nonceTPM2) and should reuse S1's slot.  A CreatePrimary
HMAC is then attempted on S2 using S1's stale nonces, followed by the
correct S2 HMAC on the same session (proves the session is valid, so a
stale failure is about staleness, not a dead handle).

Expected on a correct TPM: stale -> BAD_AUTH, correct -> SUCCESS, and
nonceTPM1 != nonceTPM2.  A stale SUCCESS would mean session state leaks
across slot reuse (a session-hijack backdoor).

Modes: --sim (libtpms, no root) and --live (raw TIS loc0, root;
abrmd stopped, tpmmmio loaded).  Only StartAuthSession / CreatePrimary
(transient ECC key) / FlushContext are sent; one session at a time.
"""
import hashlib
import hmac as hmac_mod
import importlib.util
import os
import secrets
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from tpm_re.wire import build, u16, u32, tpm2b  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "b13", os.path.join(REPO, "tools/b13_stale_state.py"))
b13 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(b13)

RH_OWNER = 0x40000001
RH_NULL = 0x40000007
CC_STARTAUTH = 0x176
CC_CREATEPRIMARY = 0x131
RES = []


def ecc_template(attrs=0x40472):
    return (u16(0x0023) + u16(0x000B) + u32(attrs) + tpm2b(b"")
            + u16(0x0010) + u16(0x0010) + u16(0x0003) + u16(0x0010) + bytes(4))


def start_session(send, nonce):
    params = (tpm2b(nonce) + tpm2b(b"") + b"\x00" + u16(0x0010) + u16(0x000B))
    r = send(build(CC_STARTAUTH, params, handles=u32(RH_NULL) + u32(RH_NULL)))
    if b13.rc_of(r) != 0:
        return None, None
    sess = int.from_bytes(r[10:14], "big")
    n = int.from_bytes(r[14:16], "big")
    return sess, r[16:16 + n]


def create_primary(send, sess, nonce_cmd, nonce_tpm):
    params = (tpm2b(tpm2b(b"") + tpm2b(b"")) + tpm2b(ecc_template())
              + tpm2b(b"") + u32(0))
    cph = hashlib.sha256(u32(CC_CREATEPRIMARY) + u32(RH_OWNER)
                         + params).digest()
    mac = hmac_mod.new(b"", cph + nonce_cmd + nonce_tpm + b"\x01",
                       hashlib.sha256).digest()
    entry = u32(sess) + tpm2b(nonce_cmd) + b"\x01" + tpm2b(mac)
    return send(build(CC_CREATEPRIMARY, params, handles=u32(RH_OWNER),
                      auth_area=u32(len(entry)) + entry))


def run(send, label):
    print(f"== {label}")
    N1 = secrets.token_bytes(32)
    s1, nt1 = start_session(send, N1)
    if s1 is None:
        print("  S1 start failed")
        return
    b13.flush(send, s1)
    N2 = secrets.token_bytes(32)
    s2, nt2 = start_session(send, N2)
    if s2 is None:
        print("  S2 start failed")
        return
    print(f"  slot reuse: S1={s1:#x} S2={s2:#x} same={s1 == s2}")
    print(f"  nonceTPM fresh: {nt1 != nt2}")

    r = create_primary(send, s1, N1, nt1)  # flushed handle
    rc = b13.rc_of(r)
    RES.append(("flushed_handle", rc))
    print(f"  CreatePrimary on flushed S1 handle  rc={rc:#05x} {b13.decode_rc(rc)}")

    r = create_primary(send, s2, N1, nt1)  # stale nonces, live handle
    rc = b13.rc_of(r)
    RES.append(("stale_nonce", rc))
    print(f"  CreatePrimary on S2, S1 nonces    rc={rc:#05x} {b13.decode_rc(rc)}"
          f"  (SUCCESS would be a stale-state bug)")

    r = create_primary(send, s2, N2, nt2)  # correct
    rc = b13.rc_of(r)
    RES.append(("control", rc))
    print(f"  CreatePrimary on S2, S2 nonces    rc={rc:#05x} {b13.decode_rc(rc)}"
          f"  (control)")
    if rc == 0:
        b13.flush(send, int.from_bytes(r[10:14], "big"))
    b13.flush(send, s2)


def main(argv):
    if "--live" in argv:
        t = b13.Live()
        if not t.request():
            print("locality 0 request failed")
            return 1
        try:
            run(t.send, "NPCT75x live")
        finally:
            t.relinquish()
    else:
        run(b13.Sim().send, "libtpms 0.9.2 reference")
    d = dict(RES)
    ok = d.get("control") == 0 and d.get("stale_nonce") != 0
    print("verdict:", "no stale-session state" if ok else "REVIEW")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
