#!/usr/bin/env python3
"""B13: stale-state across transient object-slot reuse - authValue and
attributes (not just the Name proven stale in B11/SA-006).

Question: after LoadExternal(obj1) -> FlushContext -> LoadExternal(obj2)
reuses the same transient slot, does obj2 answer to obj1's authValue or
inherit obj1's objectAttributes?

Tests (all transient objects, sequential, sessions <= 1 at a time):
  A  stale authValue: key1 auth=A, key2 auth=B in the reused slot.
     HMAC(key2, auth=B) must succeed (control);
     HMAC(key2, auth=A) and a random auth must fail BAD_AUTH.
  B  stale attributes: key1 sign-only, key2 decrypt-only in the reused
     slot.  Sign(key2) must fail ATTRIBUTES.
  C  slot reuse is verified: the two objects must report the same handle.

Modes:
  --sim   libtpms 0.9.2 in-process (no hardware, no root)
  --live  raw TIS locality 0 via /dev/tpmmmio (root; abrmd stopped;
          tpmmmio loaded; see AGENTS.md).  Read-only/transient commands
          only: StartAuthSession is not used (password sessions only),
          objects are flushed, no NV, no policy, no vendor command.

Logs are fsync'd (hard rule 4).
"""
import hashlib
import importlib.util
import json
import os
import struct
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from tpm_re.wire import build, u16, u32, tpm2b, decode_rc  # noqa: E402

RH_NULL = 0x40000007
PW = 0x40000009
CC_LOAD_EXTERNAL = 0x167
CC_FLUSH = 0x165
CC_HMAC = 0x155
CC_SIGN = 0x15D
CC_READPUBLIC = 0x16E

LOG_PATH = "/tmp/opencode/b13_stale_state.jsonl"
_logf = None
RESULTS = []


def log(**rec):
    RESULTS.append(rec)
    if _logf:
        _logf.write(json.dumps(rec) + "\n")
        _logf.flush()
        os.fsync(_logf.fileno())


def rc_of(resp):
    return int.from_bytes(resp[6:10], "big") if resp else None


def pw_auth(auth=b""):
    entry = u32(PW) + tpm2b(b"") + b"\x01" + tpm2b(auth)
    return u32(len(entry)) + entry


# ---------------------------------------------------------------- transports
class Sim:
    def __init__(self):
        spec = importlib.util.spec_from_file_location(
            "a5", os.path.join(REPO, "tools/a5_diff.py"))
        self.a5 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.a5)
        self.send(build(0x144, b"\x00\x00"))

    def send(self, cmd):
        for _ in range(6):
            resp = self.a5.sim_send(cmd)
            if rc_of(resp) != 0x922:
                return resp
        return resp


class Live:
    STS_VALID = 0x80
    STS_CMD_READY = 0x40
    STS_GO = 0x20
    STS_AVAIL = 0x10
    STS_EXPECT = 0x08

    def __init__(self):
        self.fd = os.open("/dev/tpmmmio", os.O_RDWR)

    def rdb(self, off):
        return os.pread(self.fd, 1, off)[0]

    def wdb(self, off, v):
        os.pwrite(self.fd, bytes([v]), off)

    def wait(self, mask, tmo):
        t0 = time.monotonic()
        last = 0
        while time.monotonic() - t0 < tmo:
            last = self.rdb(0x18)
            if last != 0xFF and (last & mask) == mask:
                return True, last
            time.sleep(0.002)
        return False, last

    def request(self):
        self.wdb(0x00, 0x02)
        t0 = time.monotonic()
        while time.monotonic() - t0 < 2.0:
            if self.rdb(0x00) & 0x20:
                return True
            time.sleep(0.005)
        return False

    def relinquish(self):
        self.wdb(0x00, 0x20)
        time.sleep(0.05)

    def send(self, cmd, tmo=10.0):
        if not (self.rdb(0x18) & self.STS_CMD_READY):
            self.wdb(0x18, self.STS_CMD_READY)
            ok, _ = self.wait(self.STS_CMD_READY, 3.0)
            if not ok:
                return None
        for i, byte in enumerate(cmd):
            self.wdb(0x24, byte)
            ok, sts = self.wait(self.STS_VALID, 2.0)
            if not ok or bool(sts & self.STS_EXPECT) != (i < len(cmd) - 1):
                self.wdb(0x18, self.STS_CMD_READY)
                return None
        self.wdb(0x18, self.STS_GO)
        ok, _ = self.wait(self.STS_AVAIL | self.STS_VALID, tmo)
        if not ok:
            self.wdb(0x18, self.STS_CMD_READY)
            return None
        resp = b""
        size = None
        while size is None or len(resp) < size:
            ok, _ = self.wait(self.STS_AVAIL, 10.0)
            if not ok:
                break
            resp += os.pread(self.fd, 1, 0x24)
            if size is None and len(resp) == 10:
                _, size, _ = struct.unpack(">HII", resp)
                if size < 10 or size > 0x800:
                    self.wdb(0x18, self.STS_CMD_READY)
                    return None
        self.wdb(0x18, self.STS_CMD_READY)
        return resp if size is not None and len(resp) == size else None


# ---------------------------------------------------------------- TPM helpers
def keyedhash_public(attrs, scheme_hash=0x000B, unique=b""):
    # TPMT_PUBLIC KEYEDHASH: type nameAlg attrs authPolicy
    #   parameters = TPMT_KEYEDHASH_PARMS (scheme HMAC + hashAlg)
    #   unique    = TPM2B_DIGEST
    return (u16(0x0008) + u16(0x000B) + u32(attrs) + tpm2b(b"")
            + u16(0x0005) + u16(scheme_hash) + tpm2b(unique))


def rsa_template(attrs, scheme=None, sym=(0x0006, 0x0080, 0x0043)):
    s = u16(0x10) if sym is None else u16(sym[0]) + u16(sym[1]) + u16(sym[2])
    sc = u16(0x10) if scheme is None else u16(scheme[0]) + u16(scheme[1])
    return (u16(0x0001) + u16(0x000B) + u32(attrs) + tpm2b(b"")
            + s + sc + u16(2048) + u32(0) + tpm2b(b""))


def create_primary(send, public, hier=0x40000001):
    params = tpm2b(tpm2b(b"") + tpm2b(b"")) + tpm2b(public) + tpm2b(b"") + u32(0)
    return send(build(0x131, params, handles=u32(hier),
                      auth_area=pw_auth()))


def create_key(send, parent, auth, public):
    params = tpm2b(tpm2b(auth) + tpm2b(b"")) + tpm2b(public) + tpm2b(b"") + u32(0)
    return send(build(0x153, params, handles=u32(parent),
                      auth_area=pw_auth()))


def load_key(send, parent, priv, public):
    return send(build(0x157, tpm2b(priv) + tpm2b(public), handles=u32(parent),
                      auth_area=pw_auth()))


def split_create(resp):
    params = resp[14:14 + int.from_bytes(resp[10:14], "big")]
    n = int.from_bytes(params[0:2], "big")
    priv = params[2:2 + n]
    off = 2 + n
    n = int.from_bytes(params[off:off + 2], "big")
    return priv, params[off + 2:off + 2 + n]


def flush(send, handle):
    return send(build(CC_FLUSH, u32(handle)))


def hmac_cmd(send, handle, data, auth):
    return send(build(CC_HMAC, tpm2b(data) + u16(0x000B),
                      handles=u32(handle), auth_area=pw_auth(auth)))


def sign_cmd(send, handle, digest, auth):
    params = (tpm2b(digest) + u16(0x0014) + u16(0x000B)
              + u16(0x8024) + u32(RH_NULL) + tpm2b(b""))
    return send(build(CC_SIGN, params, handles=u32(handle),
                      auth_area=pw_auth(auth)))


def load_two(send, parent, auth1, pub1, auth2, pub2):
    """Create+load key1, flush it, create+load key2; return reused handles."""
    r = create_key(send, parent, auth1, pub1)
    if rc_of(r) != 0:
        return None, None, rc_of(r)
    priv1, pub1_out = split_create(r)
    r = load_key(send, parent, priv1, pub1_out)
    h1 = int.from_bytes(r[10:14], "big") if rc_of(r) == 0 else None
    if h1 is not None:
        flush(send, h1)
    r = create_key(send, parent, auth2, pub2)
    if rc_of(r) != 0:
        return h1, None, rc_of(r)
    priv2, pub2_out = split_create(r)
    r = load_key(send, parent, priv2, pub2_out)
    h2 = int.from_bytes(r[10:14], "big") if rc_of(r) == 0 else None
    return h1, h2, rc_of(r)


def ecc_public(attrs=0x40472):
    return (u16(0x0023) + u16(0x000B) + u32(attrs) + tpm2b(b"")
            + u16(0x0010) + u16(0x0010) + u16(0x0003) + u16(0x0010) + bytes(4))


def primary_pub(resp):
    n = int.from_bytes(resp[18:20], "big")
    return resp[20:20 + n]


def run_tests(send, label):
    print(f"== {label}")
    A = b"\x11" * 8
    B = b"\x22" * 8
    C = b"\x33" * 8
    r = create_primary(send, rsa_template(0x30072, scheme=None))
    parent = int.from_bytes(r[10:14], "big") if rc_of(r) == 0 else None
    if parent is None:
        print(f"  storage parent failed: {rc_of(r):#x}")
        return

    # --- A: stale authValue -------------------------------------------
    h1, h2, rc = load_two(send, parent, A, keyedhash_public(0x40472),
                         B, keyedhash_public(0x40472))
    if h2 is None:
        print(f"  test A could not load key2 (rc={rc:#x})")
    else:
        print(f"  A slot reuse: key1 handle={h1:#x} key2 handle={h2:#x} "
              f"same={h1 == h2}")
        for who, auth in (("B (control)", B), ("A (stale?)", A),
                          ("C (random)", C)):
            rc = rc_of(hmac_cmd(send, h2, b"data", auth))
            log(test="stale_auth", label=label, auth=who, rc=rc)
            print(f"  HMAC(key2) auth {who:<12} rc={rc:#05x} {decode_rc(rc)}")
        flush(send, h2)

    # --- B: stale attributes ------------------------------------------
    h1, h2, rc = load_two(send, parent, B, rsa_template(0x40472, sym=None),
                         B, rsa_template(0x20472, sym=None))
    if h2 is None:
        print(f"  test B could not load decrypt-only key (rc={rc:#x})")
    else:
        print(f"  B slot reuse: key1 handle={h1:#x} key2 handle={h2:#x} "
              f"same={h1 == h2}")
        rc = rc_of(sign_cmd(send, h2, b"\x55" * 32, B))
        log(test="stale_attrs", label=label, rc=rc)
        print(f"  Sign(decrypt-only key) rc={rc:#05x} {decode_rc(rc)} "
              f"(must be ATTRIBUTES if no staleness)")
        flush(send, h2)
    flush(send, parent)

    # --- C: stale hierarchy seed across primary slot reuse ---------------
    # Primaries are deterministic from (hierarchy seed, template).  If a
    # reused slot leaked the previous primary's seed, the owner primary
    # would equal the endorsement primary.  The second endorsement primary
    # is the determinism control.
    def mk(hier):
        r = create_primary(send, ecc_public(), hier=hier)
        if rc_of(r) != 0:
            return None, None
        h = int.from_bytes(r[10:14], "big")
        pub = primary_pub(r)
        flush(send, h)
        return h, pub

    h1, p1 = mk(0x4000000B)   # endorsement
    h2, p2 = mk(0x40000001)   # owner
    h3, p3 = mk(0x4000000B)   # endorsement again (control)
    if None in (h1, h2, h3):
        print("  test C could not create all primaries")
    else:
        log(test="stale_seed", label=label, slot_reuse=(h1 == h2 == h3),
            endorsement_deterministic=(p1 == p3), owner_differs=(p1 != p2))
        print(f"  C slot reuse: {h1:#x}/{h2:#x}/{h3:#x} same={h1 == h2 == h3}")
        print(f"  endorsement deterministic: {p1 == p3} (must be True)")
        print(f"  owner primary differs from endorsement: {p1 != p2} "
              f"(False would mean seed leak)")


def main(argv):
    global _logf
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    _logf = open(LOG_PATH, "w", buffering=1)
    if "--live" in argv:
        t = Live()
        if not t.request():
            print("locality 0 request failed")
            return 1
        try:
            run_tests(t.send, "NPCT75x live")
        finally:
            t.relinquish()
    else:
        run_tests(Sim().send, "libtpms 0.9.2 reference")
    print(f"log: {LOG_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
