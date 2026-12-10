#!/usr/bin/env python3
"""A5 (10.87): differential corpus NPCT75x vs libtpms reference.

Sends an identical malformed/edge-case corpus to (a) libtpms
(reference, in-process via ctypes, ephemeral manufacture) and
(b) the NPCT75x over RAW loc0 FIFO (/dev/tpmmmio). Compares TPM
return codes normalized (param/handle numbers masked). Focus:
parser/validation deviations on commands that must reject.

Prerequisites (NPCT side): root, abrmd stopped, tpmmmio loaded.
Simulator side needs no setup. Logs fsync'd to file (Hard Rule 4).
Abort: any NPCT timeout/stall stops the corpus; health re-checked.
"""
import ctypes
import hashlib
import hmac as hmac_mod
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tpm_re.wire import build, decode_rc, tpm2b, u16, u32

LOG = "/tmp/opencode/a5_diff.log"
logf = None  # opened in main(); import stays usable for sim-only work
OWNER = 0x40000001
RH_NULL = 0x40000007
SESS_ATTRS = 0x01


def log(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    if logf is not None:
        logf.write(s + "\n"); logf.flush(); os.fsync(logf.fileno())


# ---------------------------------------------------------------- libtpms
_lib = ctypes.CDLL("libtpms.so.0")
_libc = ctypes.CDLL("libc.so.6")
_CB = ctypes.c_uint32
_state = {}


def _nv_init():
    return 0


def _nv_load(data, length, num, name):
    key = name.decode() if name else ""
    if key in _state:
        blob = _state[key]
        buf = _libc.malloc(len(blob))
        if not buf:
            return 9  # TPM_FAIL
        ctypes.memmove(buf, blob, len(blob))
        data[0] = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        length[0] = len(blob)
        return 0
    return 0x800  # TPM_RETRY -> no file -> manufacture


def _nv_store(data, length, num, name):
    key = name.decode() if name else ""
    _state[key] = bytes(data[i] for i in range(length))
    return 0


def _nv_delete(num, name, must_exist):
    return 0


def _io_init():
    return 0


def _io_loc(loc, num):
    loc[0] = 0
    return 0


def _io_pp(pp, num):
    pp[0] = 0
    return 0


_FT = [ctypes.CFUNCTYPE(_CB),
       ctypes.CFUNCTYPE(_CB, ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
                        ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32,
                        ctypes.c_char_p),
       ctypes.CFUNCTYPE(_CB, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint32,
                        ctypes.c_uint32, ctypes.c_char_p),
       ctypes.CFUNCTYPE(_CB, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_ubyte),
       ctypes.CFUNCTYPE(_CB),
       ctypes.CFUNCTYPE(_CB, ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32),
       ctypes.CFUNCTYPE(_CB, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint32)]
_fns = [_nv_init, _nv_load, _nv_store, _nv_delete, _io_init, _io_loc, _io_pp]
_cbs = [t(f) for t, f in zip(_FT, _fns)]


class _Callbacks(ctypes.Structure):
    _fields_ = [("sizeOfStruct", ctypes.c_int)] + [
        (f"cb{i}", t) for i, t in enumerate(_FT)]


_cbstruct = _Callbacks(ctypes.sizeof(_Callbacks), *_cbs)
_lib.TPMLIB_RegisterCallbacks.restype = ctypes.c_uint32
_lib.TPMLIB_RegisterCallbacks.argtypes = [ctypes.POINTER(_Callbacks)]
assert _lib.TPMLIB_RegisterCallbacks(ctypes.byref(_cbstruct)) == 0
_lib.TPMLIB_ChooseTPMVersion(ctypes.c_int(1))
_lib.TPMLIB_MainInit.restype = ctypes.c_uint32
assert _lib.TPMLIB_MainInit() == 0
_lib.TPMLIB_Process.restype = ctypes.c_uint32
_lib.TPMLIB_Process.argtypes = [
    ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
    ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint32]


def sim_send(cmd: bytes):
    respbuf = ctypes.POINTER(ctypes.c_ubyte)()
    respsz = ctypes.c_uint32(0)
    respbufsz = ctypes.c_uint32(0)
    inbuf = (ctypes.c_ubyte * len(cmd)).from_buffer_copy(cmd)
    r = _lib.TPMLIB_Process(ctypes.byref(respbuf), ctypes.byref(respsz),
                            ctypes.byref(respbufsz), inbuf, len(cmd))
    if r != 0 or respsz.value == 0:
        return None
    return bytes(respbuf[i] for i in range(respsz.value))


# ---------------------------------------------------------------- NPCT raw
FD = None
STS_VALID, STS_CMD_READY, STS_GO = 0x80, 0x40, 0x20
STS_AVAIL, STS_EXPECT = 0x10, 0x08


def _rdb(off):
    return os.pread(FD, 1, off)[0]


def _wdb(off, v):
    os.pwrite(FD, bytes([v]), off)


def _wait(mask, timeout):
    t0 = time.monotonic()
    last = 0
    while time.monotonic() - t0 < timeout:
        last = _rdb(0x18)
        if last != 0xFF and (last & mask) == mask:
            return True, last
        time.sleep(0.002)
    return False, last


def _relinquish():
    _wdb(0x00, 0x20)
    time.sleep(0.05)


def _request():
    _wdb(0x00, 0x02)
    t0 = time.monotonic()
    while time.monotonic() - t0 < 2:
        if _rdb(0x00) & 0x20:
            return True
        time.sleep(0.01)
    return False


def _heal():
    """Recover from stuck STS=0xFF idle state (§10.84): relinquish, re-request."""
    _relinquish()
    time.sleep(0.05)
    return _request()


def npct_send(cmd: bytes, timeout=20.0):
    # §10.84: long-held idle locality can stick STS at 0xFF; a fresh
    # relinquish+request normalizes it. Do it before every command.
    if not _heal():
        return None
    resp, executed = _npct_attempt(cmd, timeout)
    if resp is not None or executed:
        return resp
    resp, _ = _npct_attempt(cmd, timeout, heal=True)
    return resp


def _npct_attempt(cmd, timeout, heal=False):
    """Returns (response_or_None, executed_flag). executed=True once GO written."""
    if heal:
        if not _heal():
            return None, False
    sts = _rdb(0x18)
    if sts == 0xFF:
        if not _heal():
            return None, False
        sts = _rdb(0x18)
    if not (sts & STS_CMD_READY):
        _wdb(0x18, STS_CMD_READY)
        ok, sts = _wait(STS_CMD_READY, 3.0)
        if not ok:
            return None, False
    for byte in cmd:
        _wdb(0x24, byte)
        ok, sts = _wait(STS_VALID, 2.0)
        if not ok:
            _wdb(0x18, STS_CMD_READY)
            return None, False
    _wdb(0x18, STS_GO)
    ok, _ = _wait(STS_AVAIL | STS_VALID, timeout)
    if not ok:
        _wdb(0x18, STS_CMD_READY)
        return None, True
    resp = b""
    size = None
    while size is None or len(resp) < size:
        ok, _ = _wait(STS_AVAIL, 10.0)
        if not ok:
            break
        resp += os.pread(FD, 1, 0x24)
        if size is None and len(resp) == 10:
            _, size, _ = struct.unpack(">HII", resp)
            if size < 10 or size > 8192:
                _wdb(0x18, STS_CMD_READY)
                return None, True
    _wdb(0x18, STS_CMD_READY)
    return (resp if size is not None and len(resp) == size else None), True


# ---------------------------------------------------------------- helpers
def rc_of(resp):
    return struct.unpack(">I", resp[6:10])[0] if resp and len(resp) >= 10 else None


def norm_rc(rc):
    if rc is None:
        return None
    if rc & 0x80:  # format-one: mask param/handle number bits 8-11
        return ("F1", rc & 0x3F, bool(rc & 0x40), True)
    return ("F0", rc)


def start_session(send, nonce=b"\x5a" * 32):
    params = (tpm2b(nonce) + tpm2b(b"") + bytes([0x00])
              + u16(0x0010) + u16(0x000B))
    r = send(build(0x176, params, handles=u32(RH_NULL) + u32(RH_NULL)))
    if not r or rc_of(r) != 0 or len(r) < 16:
        return None, None
    sess = struct.unpack(">I", r[10:14])[0]
    nsz = struct.unpack(">H", r[14:16])[0]
    return sess, r[16:16 + nsz]


def hmac_cmd(cc, handle, params, sess, last_nonce, nonce_cmd=b"\x33" * 32):
    cphash = hashlib.sha256(u32(cc) + u32(handle) + params).digest()
    mac = hmac_mod.new(b"", cphash + nonce_cmd + last_nonce
                       + bytes([SESS_ATTRS]), hashlib.sha256).digest()
    entry = u32(sess) + tpm2b(nonce_cmd) + bytes([SESS_ATTRS]) + tpm2b(mac)
    return build(cc, params, handles=u32(handle),
                 auth_area=u32(len(entry)) + entry)


def flush(send, handle):
    if handle:
        send(build(0x165, u32(handle)))


def _scheme_hash(scheme, hash_alg=0x000B):
    # TPMT_*_SCHEME is a union: scheme (TPMI_ALG_*) followed by the details
    # ONLY when scheme != TPM_ALG_NULL.  A NULL scheme serialises to its two
    # bytes alone -- ground truth captured from swtpm/tpm2-tools:
    #   RSA 0023000b0003007200000006008000430010 0800 00000000 0000  (26 B)
    #   ECC 0023000b0003007200000006008000430010 0003 0010 0000      (26 B)
    return u16(scheme) + (u16(hash_alg) if scheme != 0x0010 else b"")


def rsa_template(typ=0x0001, namealg=0x000B, attrs=0x00030072, sym_keybits=0x0080,
                 sym_mode=0x0043, scheme=0x0010, keybits=2048, exponent=0):
    return (u16(typ) + u16(namealg) + u32(attrs) + tpm2b(b"")
            + u16(0x0006) + u16(sym_keybits) + u16(sym_mode)
            + _scheme_hash(scheme)
            + u16(keybits) + u32(exponent) + tpm2b(b""))


def ecc_template(curve=0x0003, kdf=0x0010, scheme=0x0010):
    # Byte-exact ground truth (swtpm/tpm2-tools `-G ecc`, 26 B), which libtpms
    # also accepts (the spec-minimal 24 B form is rejected with SIZE(2)):
    #   0023000b000300720000 0006 0080 0043 0010 0003 0010 00000000
    # i.e. an empty unique is serialised as a zero size plus x/y size fields.
    return (u16(0x0023) + u16(0x000B) + u32(0x00030072) + u16(0)
            + u16(0x0006) + u16(0x0080) + u16(0x0043)   # symmetric AES-128-CFB
            + _scheme_hash(scheme)                     # scheme union
            + u16(curve)                               # curveID
            + _scheme_hash(kdf)                        # kdf union
            + bytes(4))                                # empty TPM2B_ECC_POINT


def plain_corpus():
    items = []

    def cap(capv, prop, count):
        return build(0x17A, u32(capv) + u32(prop) + u32(count))

    for capv in (0, 1, 2, 3, 4, 5, 6, 7, 8, 0x100, 0x80000000):
        items.append((f"getcap-cap{capv:#x}", lambda c=capv: cap(c, 0, 1)))
    items.append(("getcap-count0", lambda: cap(6, 0x100, 0)))
    items.append(("getcap-countFFFF", lambda: cap(6, 0x100, 0xFFFF)))
    items.append(("getcap-truncated", lambda: build(0x17A, u32(6))))
    items.append(("readclock-garbage", lambda: build(0x181, b"\xaa")))
    items.append(("gettestresult-garbage", lambda: build(0x17C, b"\xaa\xbb")))
    items.append(("selftest-param02", lambda: build(0x143, bytes([2]))))
    items.append(("startup-again", lambda: build(0x144, struct.pack(">H", 0))))
    items.append(("getrandom-FFFF", lambda: build(0x17B, struct.pack(">H", 0xFFFF))))
    items.append(("getrandom-0", lambda: build(0x17B, struct.pack(">H", 0))))

    def pcr(hashalg, sel):
        return build(0x17E, u32(1) + u16(hashalg) + bytes([len(sel)]) + sel)

    items.append(("pcrread-badalg", lambda: pcr(0xFFFF, b"\x01")))
    items.append(("pcrread-sel3-FF", lambda: pcr(0x000B, b"\xff\xff\xff")))
    items.append(("pcrread-countFFFF",
                  lambda: build(0x17E, u32(0xFFFF))))
    items.append(("nvreadpub-badidx",
                  lambda: build(0x169, u32(0x01FFFFFF))))
    items.append(("flush-badhandle",
                  lambda: build(0x165, u32(0xDEADBEEF))))

    def sas(stype=0, authhash=0x000B, sym=0x0010, bind=RH_NULL,
            tpmkey=RH_NULL, nonce=b"\x5a" * 32):
        params = (tpm2b(nonce) + tpm2b(b"") + bytes([stype])
                  + u16(sym) + u16(authhash))
        return build(0x176, params, handles=u32(tpmkey) + u32(bind))

    items.append(("sas-badtype03", lambda: sas(stype=3)))
    items.append(("sas-badhash", lambda: sas(authhash=0xFFFF)))
    items.append(("sas-badsym", lambda: sas(sym=0xFFFF)))
    items.append(("sas-noncelen33", lambda: sas(nonce=b"\x5a" * 33)))
    items.append(("sas-noncelen0", lambda: sas(nonce=b"")))
    items.append(("sas-badbind", lambda: sas(bind=0x12345678)))
    items.append(("sas-tpmkey-owner", lambda: sas(tpmkey=OWNER)))
    items.append(("sas-valid-control", lambda: sas()))
    return items


def hmac_corpus():
    items = [
        ("rsa-valid-control", rsa_template()),
        ("rsa-typeFFFF", rsa_template(typ=0xFFFF)),
        ("rsa-namealgFFFF", rsa_template(namealg=0xFFFF)),
        ("rsa-namealgSHA1", rsa_template(namealg=0x0004)),
        ("rsa-keybits0", rsa_template(keybits=0)),
        ("rsa-keybits1024", rsa_template(keybits=1024)),
        ("rsa-keybits4096", rsa_template(keybits=4096)),
        ("rsa-keybitsFFFF", rsa_template(keybits=0xFFFF)),
        ("rsa-exponent3", rsa_template(exponent=3)),
        ("rsa-symkbFFFF", rsa_template(sym_keybits=0xFFFF)),
        ("rsa-symmodeFFFF", rsa_template(sym_mode=0xFFFF)),
        ("rsa-schemeFFFF", rsa_template(scheme=0xFFFF)),
        ("rsa-attrsFFFFFFFF", rsa_template(attrs=0xFFFFFFFF)),
        ("rsa-attrs-signbit", rsa_template(attrs=0x80030072)),
        ("ecc-valid-control", ecc_template()),
        ("ecc-curveFFFF", ecc_template(curve=0xFFFF)),
        ("ecc-kdfFFFF", ecc_template(kdf=0xFFFF)),
        ("ecc-kdfNULL", ecc_template(kdf=0x0010)),
        ("ecc-schemeFFFF", ecc_template(scheme=0xFFFF)),
        ("ecc-schemeNULL", ecc_template(scheme=0x0010)),
    ]
    return items


def run_plain(name, mk):
    results = {}
    for side, send in (("sim", sim_send), ("npct", npct_send)):
        r = send(mk())
        results[side] = rc_of(r)
        if side == "sim" and name.startswith("sas-") and results[side] == 0 and r:
            flush(sim_send, struct.unpack(">I", r[10:14])[0])
        if side == "npct" and name.startswith("sas-") and results[side] == 0 and r:
            flush(npct_send, struct.unpack(">I", r[10:14])[0])
    return results


def run_hmac(name, public):
    results = {}
    for side, send in (("sim", sim_send), ("npct", npct_send)):
        sess, nonce_tpm = start_session(send)
        if sess is None:
            results[side] = None
            continue
        cmd = hmac_cmd(0x131, OWNER, create_params(public), sess, nonce_tpm)
        r = send(cmd)
        results[side] = rc_of(r)
        if r and rc_of(r) == 0:
            flush(send, struct.unpack(">I", r[10:14])[0])
        flush(send, sess)
    return results


def create_params(public):
    sens = tpm2b(b"") + tpm2b(b"")
    return tpm2b(sens) + tpm2b(public) + tpm2b(b"") + struct.pack(">I", 0)


def verdict(name, res):
    a, b = norm_rc(res.get("sim")), norm_rc(res.get("npct"))
    same = "MATCH" if a == b else "DIFF"
    log(f"[{name}] sim={res.get('sim')} npct={res.get('npct')} -> {same} "
        f"(sim:{decode_rc(res['sim']) if res.get('sim') is not None else '-'} "
        f"npct:{decode_rc(res['npct']) if res.get('npct') is not None else '-'})")
    return same


def main():
    global FD, logf
    logf = open(LOG, "w", buffering=1)
    FD = os.open("/dev/tpmmmio", os.O_RDWR)
    if not _request():
        log("NPCT locality not granted; abort")
        return 1
    log(f"NPCT locality ACCESS={_rdb(0):#04x}")
    # simulator bring-up (correct framing via build())
    r = sim_send(build(0x144, struct.pack(">H", 0)))
    log(f"sim Startup rc={rc_of(r)}")
    r = sim_send(build(0x143, bytes([1])))
    log(f"sim SelfTest rc={rc_of(r)}")
    r = npct_send(build(0x213, b"") if False else
                  struct.pack(">HII", 0x8001, 10, 0x20000213))
    log(f"npct control213 rc={rc_of(r)}")
    if not r or rc_of(r) != 0:
        log("NPCT control failed; abort")
        _relinquish()
        return 1

    diffs = []
    total = 0
    for name, mk in plain_corpus():
        total += 1
        log(f"--- plain {name} ---")
        res = run_plain(name, mk)
        if res.get("npct") is None:
            log("npct transport miss on plain item; one retry")
            res = run_plain(name, mk)
        if res.get("npct") is None and "sas" not in name:
            log("NPCT no-response on plain item; stopping corpus after this")
            if verdict(name, res) == "DIFF":
                diffs.append(name)
            break
        if verdict(name, res) == "DIFF":
            diffs.append(name)
    else:
        for name, public in hmac_corpus():
            total += 1
            log(f"--- hmac {name} ---")
            res = run_hmac(name, public)
            if res.get("npct") is None:
                log("npct transport miss on hmac item; one retry")
                res = run_hmac(name, public)
            if res.get("npct") is None:
                log("NPCT no-response on hmac item; stopping corpus")
                if verdict(name, res) == "DIFF":
                    diffs.append(name)
                break
            if verdict(name, res) == "DIFF":
                diffs.append(name)

    r = npct_send(struct.pack(">HII", 0x8001, 10, 0x20000213))
    log(f"npct post-control213 rc={rc_of(r)}")
    _relinquish()
    log(f"relinquished ACCESS={_rdb(0):#04x}")
    log(f"SUMMARY total={total} diffs={len(diffs)} {diffs}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
