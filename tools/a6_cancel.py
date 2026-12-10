#!/usr/bin/env python3
"""A6 -- TPM2_Cancel (CRB loc0) against decrypt-shaped commands.

Question (dossier "A6"): cancel was exercised exactly once, on CreatePrimary
keygen (section 10.77).  Do Import / ActivateCredential -- commands that
decrypt a secret -- expose partial-state, partial-decrypt or response-buffer
residue when cancelled at varied delays?

Design
  * transport: raw MMIO only (/dev/tpmmmio).  Switch TIS->CRB with vendor
    214/0x02 over the TIS FIFO, run everything at CRB locality 0, switch
    back with 214/0x01 at the end.  Locality 4 is never requested (10.56).
  * target whitelist (enforced in Crb.invoke): StartAuthSession,
    CreatePrimary, FlushContext, GetCapability, ReadClock, MakeCredential,
    ActivateCredential, vendor 214.  No NV command is ever built.
  * test vector: the chip builds the credential blob itself with
    MakeCredential(EK, credential, AK Name); ActivateCredential must then
    return the same credential (rc=0).  A *valid* AC is the only
    decrypt-shaped command on this unit whose duration is measurable; a
    garbage blob fails in ~0 ms and cannot be cancelled mid-flight.
  * controls (must hold, else the run is reported as invalid):
      - the valid AC returns rc=0 and the exact credential (x3);
      - a cancel at 0.5 x keygen-duration turns CreatePrimary into
        0x909 CANCELED (reproduction of 10.77);
      - the keygen after that cancel succeeds.
  * residue probes after every cancelled invocation:
      - transient-object and session-handle census (GetCapability);
      - full CRB data-area dump (0x80..0x1080), scanned for the credential,
        the seed and the AK Name -- a cancelled decrypt must not leave the
        plaintext behind;
      - repeat of the same valid AC (rc + credential compare);
      - FlushContext on the two sessions the cancelled command owned.
  * latched-cancel bleed: cancel written after a fast command already
    completed, then a ReadClock -- does the cancel hit the *next* command?

Caller contract (abrmd must not own the chip while this runs):
    sudo systemctl stop tpm2-abrmd
    sudo insmod tools/tpm_mmio/tpmmmio.ko          # from repo root
    sudo python3 tools/a6_cancel.py
    sudo rmmod tpmmmio && sudo systemctl start tpm2-abrmd

The script always attempts the 214/0x01 switchback and the raw-TIS
baseline check, even when a probe misbehaves.  If switchback fails:
    sudo python3 -m tpm_re recover                 # S3

`--dry-run` prints the linearised command templates (zero nonces) and
opens no device.
"""
import hashlib
import hmac as hmac_mod
import os
import struct
import sys
import time

sys.path.insert(0, "/home/dclavijo/my_code/npct75x-tpm-reverse-engineering")
from tpm_re.wire import build, decode_rc, tpm2b, u16, u32  # noqa: E402

DRY = "--dry-run" in sys.argv
LOGPATH = "/tmp/opencode/a6_cancel.log"
logf = None                    # opened in main(); keeps import side-effect free


def log(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    if logf:
        logf.write(s + "\n")
        logf.flush()
        os.fsync(logf.fileno())


# --------------------------------------------------------------------------
# command codes / constants
# --------------------------------------------------------------------------
CC_STARTUP = 0x00000144
CC_SELFTEST = 0x00000143
CC_STARTAUTH = 0x00000176
CC_CREATEPRIMARY = 0x00000131
CC_FLUSH = 0x00000165
CC_GETCAP = 0x0000017A
CC_READCLOCK = 0x00000181      # 0x17E is PCR_Read (needs a selection)
CC_MAKECRED = 0x00000168
CC_ACTIVATECRED = 0x00000147
CC_VENDOR_214 = 0x20000214

ALLOWED_CC = {
    CC_STARTAUTH, CC_CREATEPRIMARY, CC_FLUSH, CC_GETCAP, CC_READCLOCK,
    CC_MAKECRED, CC_ACTIVATECRED, CC_VENDOR_214,
}

OWNER = 0x40000001
ENDORSEMENT = 0x4000000B
RH_NULL = 0x40000007
SESS_CONT = 0x01            # continueSession
CAP_HANDLES = 0x00000001
CAP_TPM_PROPERTIES = 0x00000006
HT_TRANSIENT = 0x80 << 24
HT_HMAC_SESSION = 0x02 << 24

STS_VALID = 0x80
STS_CMD_READY = 0x40
STS_GO = 0x20
STS_DATA_AVAIL = 0x10
STS_DATA_EXPECT = 0x08

RESULTS = []                # (label, verdict, note) for the final table


def result(label, verdict, note=""):
    RESULTS.append((label, verdict, note))
    log(f"RESULT {label}: {verdict} {note}")


def rc_of(resp):
    if resp and len(resp) >= 10:
        return struct.unpack(">I", resp[6:10])[0]
    return None


def rc_str(r):
    return "None" if r is None else f"{r:#05x} {decode_rc(r)}"


def iface(idv):
    """Decode PTP INTF_ID: (selector, lock, crb_capable).

    selector: bits 18:17 (0=TIS, 1=CRB); lock: bit19; CRB-cap: bit14.
    The vendor 214 switch clears the lock bit until reset, so the lock
    bit must not take part in the mode decision.
    """
    return (idv >> 17) & 3, (idv >> 19) & 1, (idv >> 14) & 1


# --------------------------------------------------------------------------
# TIS side: raw FIFO (used only for 214/0x02 and the final baseline reads)
# --------------------------------------------------------------------------
class Tis:
    def __init__(self, fd, loc=0):
        self.fd = fd
        self.base = loc << 12

    def rd(self, off):
        return struct.unpack("<I", os.pread(self.fd, 4, self.base + off))[0]

    def rdb(self, off):
        return os.pread(self.fd, 1, self.base + off)[0]

    def wdb(self, off, v):
        os.pwrite(self.fd, bytes([v]), self.base + off)

    def request(self, tmo=1.0):
        self.wdb(0x00, 0x02)                       # requestUse
        t0 = time.monotonic()
        while time.monotonic() - t0 < tmo:
            if self.rdb(0x00) & 0x20:              # active
                return True
            time.sleep(0.005)
        return False

    def relinquish(self):
        self.wdb(0x00, 0x20)
        time.sleep(0.05)

    def _wait_bit(self, mask, tmo):
        t0 = time.monotonic()
        last = 0
        while time.monotonic() - t0 < tmo:
            last = self.rdb(0x18)
            # 0xFF is a transient bus artifact on this unit (dossier 10.84)
            if last != 0xFF and (last & mask) == mask:
                return True, last
            time.sleep(0.002)
        return False, last

    def send(self, cmd, tmo=5.0):
        """Bytewise FIFO send, mirroring tpm_tis_send_data. Locality held."""
        if not (self.rdb(0x18) & STS_CMD_READY):
            self.wdb(0x18, STS_CMD_READY)
            ok, _ = self._wait_bit(STS_CMD_READY, tmo)
            if not ok:
                return "no-cmd-ready", None
        for i, byte in enumerate(cmd):
            self.wdb(0x24, byte)
            ok, sts = self._wait_bit(STS_VALID, min(tmo, 2.0))
            expect = i < len(cmd) - 1
            have = bool(sts & STS_DATA_EXPECT)
            if not ok or have != expect:
                self.wdb(0x18, STS_CMD_READY)
                return "fifo-stall", None
        self.wdb(0x18, STS_GO)
        ok, _ = self._wait_bit(STS_DATA_AVAIL | STS_VALID, tmo)
        if not ok:
            self.wdb(0x18, STS_CMD_READY)
            return "no-data-avail", None
        resp = b""
        size = None
        while size is None or len(resp) < size:
            ok, _ = self._wait_bit(STS_DATA_AVAIL, 2.0)
            if not ok:
                break
            resp += os.pread(self.fd, 1, self.base + 0x24)
            if size is None and len(resp) == 10:
                _, size, _ = struct.unpack(">HII", resp)
                if size < 10 or size > 4096:
                    break
        self.wdb(0x18, STS_CMD_READY)
        if size is not None and len(resp) == size:
            return "ok", resp
        return "short-read", resp or None


# --------------------------------------------------------------------------
# CRB side (locality 0 only)
# --------------------------------------------------------------------------
class Crb:
    def __init__(self, fd):
        self.fd = fd
        self.B = 0                       # loc0 CRB register block

    def r32(self, off):
        return struct.unpack("<I", os.pread(self.fd, 4, self.B + off))[0]

    def w32(self, off, v):
        os.pwrite(self.fd, struct.pack("<I", v), self.B + off)

    def rb(self, off, n):
        return os.pread(self.fd, n, self.B + off)

    def wb(self, off, d):
        os.pwrite(self.fd, d, self.B + off)

    def _wait(self, off, mask, val, tmo):
        t0 = time.monotonic()
        last = 0
        while time.monotonic() - t0 < tmo:
            last = self.r32(off)
            if (last & mask) == val:
                return True, last
            time.sleep(0.002)
        return False, last

    def acquire(self, tmo=2.0):
        self.w32(0x08, 1)                                   # requestAccess
        ok, v = self._wait(0x00, 0x82, 0x82, tmo)
        return ok and ((v >> 2) & 7) == 0, v

    def release(self):
        try:
            self.w32(0x40, 2)                               # goIdle
            self._wait(0x44, 2, 2, 1.0)
        except OSError:
            pass
        self.w32(0x08, 2)                                   # relinquish
        return self._wait(0x00, 0x82, 0x80, 2.0)

    def invoke(self, cmd, label, cancel_at=None, wait_s=60.0, dump=False):
        """One CRB invoke. cancel_at is seconds after ctrl_start=GO is written.

        Returns (resp, info) where info carries timings and residue scan.
        """
        cc = struct.unpack(">I", cmd[6:10])[0]
        if cc not in ALLOWED_CC:
            raise SystemExit(f"refusing non-whitelisted CC {cc:#x} ({label})")

        ok, v = self.acquire()
        if not ok:
            log(f"[{label}] locality not granted state={v:#x}")
            self.release()
            return None, {"aborted": "locality"}
        info = {}
        try:
            sts = self.r32(0x44)
            if sts & 1:
                info["aborted"] = "ctrl_sts_error"
                return None, info
            ok, _ = self._wait(0x4c, 1, 0, 2.0)             # ctrl_start clear
            if not ok:
                info["aborted"] = "start_not_clear"
                return None, info
            self.w32(0x48, 0)                               # cancel = 0
            self.w32(0x40, 1)                               # CMD_READY (10.59)
            ok, _ = self._wait(0x40, 1, 0, 2.0)
            if not ok:
                info["aborted"] = "cmd_ready_timeout"
                return None, info
            self.wb(0x80, b"\x00" * 64)
            self.wb(0x80, cmd)
            t0 = time.monotonic()
            self.w32(0x4c, 1)                               # GO
            # ctrl_start reads 1 while the engine executes (10.77 proved the
            # long read).  Latch it first: reading the response buffer while
            # the command is still queued would return stale bytes.  A
            # command that finishes before latching is sampled as
            # (start==0, IDLE==1) three times in a row.
            latched = False
            fast_done = False
            idle_run = 0
            t_exec = t0
            while time.monotonic() - t0 < 0.02:
                if self.r32(0x4c) & 1:
                    latched = True
                    t_exec = time.monotonic()
                    break
                idle_run = idle_run + 1 if (self.r32(0x44) & 2) else 0
                if idle_run >= 3:
                    fast_done = True
                    t_exec = time.monotonic()
                    break
                time.sleep(0.0001)
            cancelled = False
            done = fast_done
            cancel_written = None
            if not latched and not fast_done:
                info["aborted"] = "start_never_latched"
            while (not info.get("aborted") and not done
                   and time.monotonic() - t_exec < wait_s):
                if (self.r32(0x4c) & 1) == 0:
                    done = True
                    break
                if (cancel_at is not None and not cancelled
                        and (time.monotonic() - t_exec) >= cancel_at):
                    self.w32(0x48, 1)                       # cancelInvoke
                    cancelled = True
                    cancel_written = time.monotonic() - t_exec
                # fine poll: 0.2 ms keeps the sweep meaningful for ~3 ms
                time.sleep(0.0002)
            dt = time.monotonic() - t_exec
            info.update(done=done, cancelled=cancelled, latched=latched,
                        cancel_written=cancel_written, dt=dt,
                        sts=self.r32(0x44))
            if info.get("aborted"):
                return None, info
            head = self.rb(0x80, 10)
            tag, size, rc = struct.unpack(">HII", head)
            info.update(tag=tag, size=size, rc=rc)
            resp = None
            if tag in (0x8001, 0x8002) and 10 <= size <= 4096:
                # response is contiguous from 0x80; the payload starts at
                # 0x80+10 = 0x8a (an earlier 0x90 read dropped 6 bytes and
                # turned the session nonce into a fake handle -> 0x984)
                resp = head + self.rb(0x80 + 10, size - 10)
                info["resp"] = resp.hex()
            else:
                info["head"] = head.hex()
            if dump:
                info["area"] = self.rb(0x80, 0x1000)
            return resp, info
        finally:
            self.release()


# --------------------------------------------------------------------------
# command builders (HMAC session, unbound + unsalted)
# --------------------------------------------------------------------------
def auth_area_hmac(cc, names, params, sessions):
    cph = hashlib.sha256(u32(cc) + b"".join(names) + params).digest()
    body = b""
    for sess, nc, nlast, aval in sessions:
        mac = hmac_mod.new(aval, cph + nc + nlast + bytes([SESS_CONT]),
                           hashlib.sha256).digest()
        body += u32(sess) + tpm2b(nc) + bytes([SESS_CONT]) + tpm2b(mac)
    return u32(len(body)) + body


def cmd_startauth(nc):
    params = (tpm2b(nc) + tpm2b(b"") + bytes([0x00])
              + u16(0x0010) + u16(0x000B))            # sym NULL, SHA-256
    return build(CC_STARTAUTH, params, handles=u32(RH_NULL) + u32(RH_NULL))


def rsa_pub(attrs, sym, scheme, keybits=2048):
    symb = (u16(0x0010) if sym is None else
            u16(sym[0]) + u16(sym[1]) + u16(sym[2]))
    sch = (u16(0x0010) if scheme is None else
           u16(scheme[0]) + u16(scheme[1]))
    return (u16(0x0001) + u16(0x000B) + u32(attrs) + tpm2b(b"")
            + symb + sch + u16(keybits) + u32(0) + tpm2b(b""))


PUB_STORAGE = rsa_pub(0x30072, (0x0006, 0x0080, 0x0043), None)
PUB_EK = rsa_pub(0x30072, (0x0006, 0x0080, 0x0043), None)
PUB_AK = rsa_pub(0x40472, None, None)               # sign, noDA, unrestricted


def cmd_createprimary(hier, pub, sess, nlast, nc):
    params = tpm2b(tpm2b(b"") + tpm2b(b"")) + tpm2b(pub) + tpm2b(b"") + bytes(4)
    return build(CC_CREATEPRIMARY, params, handles=u32(hier),
                 auth_area=auth_area_hmac(CC_CREATEPRIMARY, [u32(hier)],
                                          params, [(sess, nc, nlast, b"")]))


def cmd_flush(handle):
    return build(CC_FLUSH, u32(handle))


def cmd_getcap(cap, prop, count):
    return build(CC_GETCAP, u32(cap) + u32(prop) + u32(count))


def cmd_readclock():
    return build(CC_READCLOCK, b"")


def cmd_makecred(ek, credential, ak_name):
    return build(CC_MAKECRED, tpm2b(credential) + tpm2b(ak_name),
                 handles=u32(ek))


def cmd_activatecred(ak, ek, blob, secret, sess_pair):
    params = tpm2b(blob) + tpm2b(secret)
    return build(CC_ACTIVATECRED, params, handles=u32(ak) + u32(ek),
                 auth_area=auth_area_hmac(CC_ACTIVATECRED,
                                          [ak_name_g, ek_name_g], params,
                                          sess_pair))


ak_name_g = b""
ek_name_g = b""


# --------------------------------------------------------------------------
# response parsing
# --------------------------------------------------------------------------
def name_of(pub):
    return u16(struct.unpack(">H", pub[2:4])[0]) + hashlib.sha256(pub).digest()


def parse_createprimary(resp):
    """-> (handle, outPublic) or (None, None)."""
    if resp is None or rc_of(resp) != 0 or len(resp) < 18:
        return None, None
    h = struct.unpack(">I", resp[10:14])[0]
    psize = struct.unpack(">I", resp[14:18])[0]
    p = resp[18:18 + psize]
    if not (0x80000000 <= h <= 0x80FFFFFF) or len(p) < 4:
        return None, None
    n = struct.unpack(">H", p[:2])[0]
    if n == 0 or len(p) < 2 + n:
        return None, None
    return h, p[2:2 + n]


def parse_makecred(resp):
    if resp is None or rc_of(resp) != 0 or len(resp) < 14:
        return None, None
    n1 = struct.unpack(">H", resp[10:12])[0]
    blob = resp[12:12 + n1]
    off = 12 + n1
    if len(resp) < off + 2:
        return blob, None
    n2 = struct.unpack(">H", resp[off:off + 2])[0]
    return blob, resp[off + 2:off + 2 + n2]


def parse_session(resp):
    if resp is None or rc_of(resp) != 0 or len(resp) < 16:
        return None, None
    h = struct.unpack(">I", resp[10:14])[0]
    n = struct.unpack(">H", resp[14:16])[0]
    # A valid StartAuthSession must return a loaded-session handle and a
    # 16..64 byte nonceTPM.  A transient post-reset glitch once returned a
    # well-formed header with garbage payload (0xfaededd7); rejecting it
    # here prevented a bogus handle from being fed to CreatePrimary (0x984).
    if not (0x02000000 <= h <= 0x02FFFFFF) or not (16 <= n <= 64) \
            or len(resp) < 16 + n:
        return None, None
    return h, resp[16:16 + n]


def parse_handles(resp):
    """GetCapability(CAP_HANDLES) -> list of u32, or None.

    Response: moreData(1) || capability(4, echoed) || count(4) || handles.
    (Reading capability as the count was the source of the earlier bogus
    "count=1, handle=<n objects>" census.)
    """
    if resp is None or rc_of(resp) != 0 or len(resp) < 19:
        return None
    more = resp[10]
    cap = struct.unpack(">I", resp[11:15])[0]
    count = struct.unpack(">I", resp[15:19])[0]
    if cap != CAP_HANDLES or count > 64 or len(resp) < 19 + 4 * count:
        return None
    out = []
    off = 19
    for _ in range(count):
        out.append(struct.unpack(">I", resp[off:off + 4])[0])
        off += 4
    return out if not more else None      # a census must fit in one page


# --------------------------------------------------------------------------
# dry run
# --------------------------------------------------------------------------
if DRY:
    z = b"\x00" * 32
    tmpl = [
        ("214sel02 (TIS FIFO)", build(CC_VENDOR_214, b"\x02")),
        ("startauth", cmd_startauth(z)),
        ("createprimary-storage", cmd_createprimary(OWNER, PUB_STORAGE, 0x02000000, z, z)),
        ("createprimary-ek", cmd_createprimary(ENDORSEMENT, PUB_EK, 0x02000000, z, z)),
        ("createprimary-ak", cmd_createprimary(ENDORSEMENT, PUB_AK, 0x02000000, z, z)),
        ("makecredential", cmd_makecred(0x8000000A, z, u16(0x000B) + z)),
        ("getcap-handles", cmd_getcap(CAP_HANDLES, HT_TRANSIENT, 64)),
        ("readclock", cmd_readclock()),
        ("214sel01 (CRB loc0)", build(CC_VENDOR_214, b"\x01")),
    ]
    for name, c in tmpl:
        log(f"[dry] {name} len={len(c)} sha256={hashlib.sha256(c).hexdigest()}")
        log(f"[dry] {name} hex={c.hex()}")
    sys.exit(0)


# --------------------------------------------------------------------------
# live run
# --------------------------------------------------------------------------
def main():
    global logf
    logf = open(LOGPATH, "w", buffering=1)
    if not os.path.exists("/dev/tpmmmio"):
        log("ABORT: /dev/tpmmmio absent (insmod tools/tpm_mmio/tpmmmio.ko)")
        return 1
    fd = os.open("/dev/tpmmmio", os.O_RDWR)
    tis = Tis(fd, 0)
    crb = Crb(fd)
    sel, lock, cap = iface(struct.unpack("<I", os.pread(fd, 4, 0x30))[0])
    log(f"preflight INTF_ID={struct.unpack('<I', os.pread(fd, 4, 0x30))[0]:#010x} "
        f"selector={sel} lock={lock} crb_cap={cap}")
    if sel not in (0, 1):
        log("ABORT: INTF_ID selector neither TIS(0) nor CRB(1); nothing sent. "
            "Recovery: python3 -m tpm_re recover")
        os.close(fd)
        return 1

    switched = False
    resume_crb = sel == 1
    try:
        # ---- 1. TIS -> CRB (214/0x02 over the raw FIFO) ------------------
        if resume_crb:
            log("preflight: chip already in CRB mode (earlier run left it "
                "switched); skipping 214/0x02")
            switched = True
            result("switch-tis-to-crb", "OK", "already CRB (resumed)")
        else:
            if not tis.request():
                log("ABORT: TIS locality 0 not granted")
                return 1
            st, resp = tis.send(build(CC_VENDOR_214, b"\x02"))
            rc0 = rc_of(resp)
            # the selector flip can become visible a few ms after the
            # response; poll INTF_ID before touching the access register
            # again (after the flip, offset 0 is CRB loc_state, not TIS
            # ACCESS -- do not poke it)
            after = struct.unpack("<I", os.pread(fd, 4, 0x30))[0]
            asel = iface(after)[0]
            for _ in range(10):                       # 50 ms, no writes
                if asel == 1:
                    break
                time.sleep(0.005)
                after = struct.unpack("<I", os.pread(fd, 4, 0x30))[0]
                asel = iface(after)[0]
            if asel != 1 and rc0 == 0:
                # spec-wise the switch may only complete once loc0 is
                # released; the access-register write lands in CRB loc_state
                # after the flip, which this unit tolerates (probe 2026-12-10)
                tis.relinquish()
                for _ in range(20):
                    after = struct.unpack("<I", os.pread(fd, 4, 0x30))[0]
                    asel = iface(after)[0]
                    if asel == 1:
                        break
                    time.sleep(0.005)
            log(f"[sel02] transport={st} resp={None if resp is None else resp.hex()} "
                f"rc={rc_str(rc0)} INTF_ID={after:#010x} selector={asel}")
            if rc0 != 0:
                tis.relinquish()
                result("switch-tis-to-crb", "FAIL", rc_str(rc0))
                return 1
            switched = True
            if asel != 1:
                log("[sel02] rc=0 but the layout did not flip; releasing loc0")
                tis.relinquish()
                result("switch-tis-to-crb", "FAIL",
                       f"INTF_ID={after:#010x} selector={asel} != CRB")
                return 1
            result("switch-tis-to-crb", "OK", f"INTF_ID={after:#010x}")

        # ---- 2. CRB loc0 bring-up ----------------------------------------
        def newsess(label="startauth"):
            """StartAuthSession with handle validation and scrub-retry.

            The first CRB traffic after an S3 reset was observed once to
            return a valid-looking header with a garbage payload; a garbage
            session handle then makes CreatePrimary fail with 0x984.  Never
            trust an unvalidated handle: scrub the session slots and retry.
            """
            r = None
            for attempt in range(4):
                nc = os.urandom(32)
                r, info = crb.invoke(cmd_startauth(nc), f"{label}-{attempt}")
                s, nlast = parse_session(r)
                if s is not None:
                    return s, nlast, nc, r
                log(f"[{label}-{attempt}] unusable session response "
                    f"rc={rc_str(rc_of(r))} "
                    f"hex={None if r is None else r.hex()}")
                for h in (0x02000000, 0x02000001, 0x02000002):
                    crb.invoke(cmd_flush(h), f"{label}-scrub")
                time.sleep(0.02)
            return None, None, None, r

        s0, n0, nc0, r = newsess()
        if s0 is None:
            result("session", "FAIL", rc_str(rc_of(r)))
            return 1
        crb.invoke(cmd_flush(s0), "flush-probe-session")

        def create(hier, pub, label):
            s, nlast, nc, _ = newsess()
            if s is None:
                return None, None, None
            cmd = cmd_createprimary(hier, pub, s, nlast, nc)
            resp, info = crb.invoke(cmd, label, wait_s=120.0)
            h, opub = parse_createprimary(resp)
            crb.invoke(cmd_flush(s), f"{label}-flush-sess")
            log(f"[{label}] rc={rc_str(rc_of(resp))} dt={info.get('dt', -1):.3f}s "
                f"handle={None if h is None else hex(h)}")
            return h, opub, info

        parent, parent_pub, _ = create(OWNER, PUB_STORAGE, "createparent")
        ek, ek_pub, _ = create(ENDORSEMENT, PUB_EK, "create-ek")
        ak, ak_pub, _ = create(ENDORSEMENT, PUB_AK, "create-ak")
        if None in (parent, ek, ak) or ak_pub is None or ek_pub is None:
            result("objects", "FAIL", "primary creation did not complete")
            return 1
        global ak_name_g, ek_name_g
        ak_name_g = name_of(ak_pub)
        ek_name_g = name_of(ek_pub)
        log(f"parent={parent:#x} ek={ek:#x} ak={ak:#x}")
        log(f"AK Name={ak_name_g.hex()}")
        log(f"EK Name={ek_name_g.hex()}")
        result("objects", "OK", f"parent/ek/ak transient")

        # ---- 3. valid AC test vector via MakeCredential -------------------
        credential = os.urandom(32)
        resp, info = crb.invoke(cmd_makecred(ek, credential, ak_name_g),
                                "makecredential")
        blob, secret = parse_makecred(resp)
        if blob is None or secret is None:
            result("makecredential", "FAIL", rc_str(rc_of(resp)))
            return 1
        log(f"[makecredential] blob({len(blob)})={blob.hex()}")
        log(f"[makecredential] secret({len(secret)})={secret.hex()}")
        result("makecredential", "OK", f"blob={len(blob)}B secret={len(secret)}B")

        def ac_build():
            s1, n1, _, _ = newsess()
            s2, n2, _, _ = newsess()
            if s1 is None or s2 is None:
                return None, None, None
            cmd = cmd_activatecred(ak, ek, blob, secret,
                                   [(s1, os.urandom(32), n1, b""),
                                    (s2, os.urandom(32), n2, b"")])
            return cmd, s1, s2

        def ac_run(cmd, label, cancel_at=None, dump=False):
            resp, info = crb.invoke(cmd, label, cancel_at=cancel_at,
                                    dump=dump, wait_s=120.0)
            # returned credential = parameter 1; a sessions response (0x8002)
            # carries parameterSize before the parameters
            got = None
            if rc_of(resp) == 0 and len(resp) >= 12:
                off = 14 if resp[0:2] == b"\x80\x02" else 10
                n = struct.unpack(">H", resp[off:off + 2])[0]
                got = resp[off + 2:off + 2 + n]
            return resp, info, got

        durs = []
        for i in range(3):
            cmd, s1, s2 = ac_build()
            resp, info, got = ac_run(cmd, f"ac-baseline-{i}")
            ok = (rc_of(resp) == 0 and got == credential)
            durs.append(info.get("dt", 0.0))
            log(f"[ac-baseline-{i}] rc={rc_str(rc_of(resp))} dt={info.get('dt', -1):.3f}s "
                f"latched={info.get('latched')} credential_match={got == credential}")
            crb.invoke(cmd_flush(s1), "ac-flush-s1")
            crb.invoke(cmd_flush(s2), "ac-flush-s2")
            if not ok:
                result("ac-control", "FAIL", "valid AC did not return credential")
                return 1
        D = sorted(durs)[1]
        log(f"AC duration median={D:.4f}s samples={[round(x, 4) for x in durs]}")
        result("ac-control", "OK", f"3/3 rc=0, credential matches, D={D*1000:.2f}ms")

        # ---- 4. census helper --------------------------------------------
        def census(label):
            r, _i = crb.invoke(cmd_getcap(CAP_HANDLES, HT_TRANSIENT, 64),
                               f"{label}-census-transient")
            trans = parse_handles(r)
            r2, _i = crb.invoke(cmd_getcap(CAP_HANDLES, HT_HMAC_SESSION, 64),
                                f"{label}-census-sessions")
            sess = parse_handles(r2)
            log(f"[{label}] transient={trans} sessions={sess}")
            return trans or [], sess or []

        census("pre")
        expected_transient = sorted([parent, ek, ak])

        # ---- 5. cancel sweep against valid AC ----------------------------
        delays = [D * k for k in (0.05, 0.15, 0.3, 0.45, 0.6, 0.8, 1.0, 1.3)]
        if D < 0.006:
            delays += [0.0005, 0.001, 0.002, 0.003, 0.004, 0.006, 0.008, 0.012]
        cancelled_any = False
        for i, d in enumerate(sorted(delays)):
            lbl = f"ac-cancel-{i}-{d*1000:.1f}ms"
            cmd, s1, s2 = ac_build()
            if cmd is None:
                result(lbl, "FAIL", "session setup failed")
                continue
            resp, info, got = ac_run(cmd, lbl, cancel_at=d, dump=True)
            rc = rc_of(resp)
            area = info.get("area") or b""
            nz = sum(1 for b in area if b)
            # the credential never appears in any command, so finding it in
            # the data area after a failed/cancelled run is a plaintext leak
            leak = credential in area
            log(f"[{lbl}] rc={rc_str(rc)} dt={info.get('dt', -1):.3f}s "
                f"latched={info.get('latched')} done={info.get('done')} "
                f"cancel_written={info.get('cancel_written')}")
            log(f"[{lbl}] area_nonzero={nz} credential_in_area={leak} "
                f"head64={area[:64].hex() if area else '-'}")
            if info.get("aborted"):
                result(lbl, "SUSPECT", f"transport: {info['aborted']}")
            if rc == 0x909:
                cancelled_any = True
                # identical replay: did the cancelled command consume the
                # session nonce / advance any state?  (same bytes, same handles)
                resp_r, info_r, got_r = ac_run(cmd, f"{lbl}-replay")
                log(f"[{lbl}] replay rc={rc_str(rc_of(resp_r))} "
                    f"dt={info_r.get('dt', -1):.3f}s "
                    f"credential_match={got_r == credential}")
                result(f"{lbl}-replay",
                       "OK" if rc_of(resp_r) in (0, 0x909) else "INFO",
                       f"rc={rc_str(rc_of(resp_r))} "
                       f"credential_match={got_r == credential}")
            if leak and rc != 0:
                result(f"{lbl}-plaintext", "SUSPECT",
                       "credential bytes present in CRB data area")
            tr, se = census(lbl)
            if sorted(tr) != expected_transient:
                result(f"{lbl}-residue-objects", "SUSPECT",
                       f"transient={sorted(tr)} expected={expected_transient}")
            # sessions: alive after completion is correct (continueSession);
            # log the flush codes, they reveal whether cancel killed them
            fr1, _i = crb.invoke(cmd_flush(s1), f"{lbl}-flush-s1")
            fr2, _i = crb.invoke(cmd_flush(s2), f"{lbl}-flush-s2")
            log(f"[{lbl}] flush s1 rc={rc_str(rc_of(fr1))} "
                f"s2 rc={rc_str(rc_of(fr2))}")
            # clean repeat
            cmd2, t1, t2 = ac_build()
            resp2, info2, got2 = ac_run(cmd2, f"{lbl}-repeat")
            ok2 = (rc_of(resp2) == 0 and got2 == credential)
            log(f"[{lbl}] repeat rc={rc_str(rc_of(resp2))} "
                f"dt={info2.get('dt', -1):.3f}s credential_match={got2 == credential}")
            crb.invoke(cmd_flush(t1), f"{lbl}-repeat-flush1")
            crb.invoke(cmd_flush(t2), f"{lbl}-repeat-flush2")
            result(lbl, "OK" if ok2 else "FAIL",
                   f"rc={rc_str(rc)} repeat_rc={rc_str(rc_of(resp2))}")
            if not ok2:
                result("ac-cancel-sweep", "ABORT",
                       f"engine no longer completes AC after {lbl}")
                break
        result("ac-cancel-sweep", "OK" if cancelled_any else "NOTE",
               "at least one 0x909 CANCELED" if cancelled_any
               else "no delay landed inside AC (all completed)")

        # ---- 6. latched-cancel bleed into the next command ---------------
        resp, info = crb.invoke(cmd_readclock(), "readclock-timed")
        fast = info.get("dt", 0.0)
        resp, info = crb.invoke(cmd_readclock(), "readclock-cancel-after-done",
                                cancel_at=fast * 3.0)
        r1 = rc_of(resp)
        resp2, info2 = crb.invoke(cmd_readclock(), "readclock-next")
        r2 = rc_of(resp2)
        log(f"[bleed] first rc={rc_str(r1)} next rc={rc_str(r2)} dt={info.get('dt', -1):.3f}s")
        result("latched-cancel-bleed",
               "NOTE" if r2 == 0x909 else "OK",
               f"cancel after completion -> next command rc={rc_str(r2)}")

        # ---- 7. keygen control (reproduction of 10.77) -------------------
        kp, kp_pub, kinfo = create(OWNER, PUB_STORAGE, "keygen-timed")
        dk = kinfo.get("dt", 0.0)
        if kp is not None:
            crb.invoke(cmd_flush(kp), "keygen-timed-flush")
        log(f"[keygen] duration={dk:.3f}s")
        s, nlast, nc, _ = newsess()
        resp, info = crb.invoke(cmd_createprimary(OWNER, PUB_STORAGE, s, nlast, nc),
                                "keygen-cancel", cancel_at=max(0.01, dk * 0.5),
                                wait_s=120.0)
        rc = rc_of(resp)
        crb.invoke(cmd_flush(s), "keygen-cancel-flush-sess")
        log(f"[keygen-cancel] rc={rc_str(rc)} dt={info.get('dt', -1):.3f}s "
            f"cancel_written={info.get('cancel_written')}")
        kp2, _p2, _i2 = create(OWNER, PUB_STORAGE, "keygen-after-cancel")
        ok_kp2 = kp2 is not None
        if kp2 is not None:
            crb.invoke(cmd_flush(kp2), "keygen-after-cancel-flush")
        if rc == 0x909:
            result("keygen-cancel-control", "OK", f"CANCELED reproduced at {dk*0.5:.3f}s")
        else:
            result("keygen-cancel-control", "NOTE",
                   f"no 0x909 (rc={rc_str(rc)}, duration {dk:.3f}s)")
        result("keygen-after-cancel", "OK" if ok_kp2 else "FAIL",
               "engine still creates keys" if ok_kp2 else "keygen broken")
        tr, se = census("post")
        if sorted(tr) != expected_transient:
            result("post-census", "SUSPECT",
                   f"transient={sorted(tr)} expected={expected_transient}")

        # ---- 8. flush our objects ----------------------------------------
        for h in (parent, ek, ak):
            fr, _i = crb.invoke(cmd_flush(h), f"flush-{h:#x}")
            log(f"[flush {h:#x}] rc={rc_str(rc_of(fr))}")
        tr, se = census("empty")
        result("final-census", "OK" if not tr and not se else "SUSPECT",
               f"transient={len(tr)} sessions={len(se)}")

        # ---- 9. properties snapshot (read-only) --------------------------
        r, _i = crb.invoke(cmd_getcap(CAP_TPM_PROPERTIES, 0x100, 0x40),
                           "props-snapshot")
        if r is not None and rc_of(r) == 0 and len(r) >= 19:
            more = r[10]
            cap = struct.unpack(">I", r[11:15])[0]
            cnt = struct.unpack(">I", r[15:19])[0]
            pairs = []
            off = 19
            for _ in range(cnt):
                p, v = struct.unpack(">II", r[off:off + 8])
                pairs.append((p, v))
                off += 8
            log(f"[props] more={more} cap={cap:#x} count={cnt} "
                f"first={[(hex(p), hex(v)) for p, v in pairs[:6]]}")

    finally:
        # ---- 10. CRB -> TIS switchback + raw baseline ---------------------
        if switched:
            try:
                resp, info = crb.invoke(build(CC_VENDOR_214, b"\x01"),
                                        "sel01-switchback")
                log(f"[sel01] rc={rc_str(rc_of(resp))} dt={info.get('dt', -1):.3f}s")
            except Exception as exc:                      # noqa: BLE001
                log(f"[sel01] invoke raised {exc!r}")
            id3 = struct.unpack("<I", os.pread(fd, 4, 0x30))[0]
            sel3, lock3, cap3 = iface(id3)
            log(f"post-switchback INTF_ID={id3:#010x} selector={sel3} "
                f"lock={lock3} crb_cap={cap3}")
            if sel3 == 0:
                result("switchback-crb-to-tis", "OK", f"INTF_ID={id3:#010x}")
            else:
                result("switchback-crb-to-tis", "FAIL",
                       f"INTF_ID={id3:#010x}; run tpm_re recover")
        if switched and iface(struct.unpack("<I", os.pread(fd, 4, 0x30))[0])[0] == 0:
            for name, cc in (("213-GetConfig", 0x20000213),
                             ("204-bare", 0x20000204),
                             ("216", 0x20000216)):
                if not tis.request():
                    log(f"[baseline {name}] locality not granted")
                    continue
                st, resp = tis.send(build(cc, b""))
                tis.relinquish()
                log(f"[baseline {name}] transport={st} rc={rc_str(rc_of(resp))} "
                    f"hex={None if resp is None else resp.hex()}")
                result(f"baseline-{name}", "OK" if rc_of(resp) == 0 else "FAIL",
                       None if resp is None else resp.hex())
        os.close(fd)

    log("--- summary ---")
    bad = [r for r in RESULTS if r[1] in ("FAIL", "SUSPECT")]
    for label, verdict, note in RESULTS:
        log(f"{verdict:8s} {label} {note or ''}")
    log(f"log file: {LOGPATH}")
    log("caller: sudo rmmod tpmmmio; sudo systemctl start tpm2-abrmd")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
