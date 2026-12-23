#!/usr/bin/env python3
"""ECDSA public-key recovery attempt on the NPCT75x firmware-update signatures.

Offline only.  Parses the Lenovo 7.2.5.1 LVFS capsule
(``opencode/lvfs/N4OCZNTC7251.cap``) and inspects the signature blobs in the
``0x20000200`` (setup / FU_Start) and ``0x20000203`` (commit / FU_Complete)
commands of its three DevCap segments.

Observed structure (verified by this tool):

* segment index 1: 256-byte setup blob, 256-byte commit blob;
* segments index 2 and 4: 96-byte setup blob, 96-byte commit blob.

96 bytes is the size of a raw NIST P-384 ECDSA signature ``r || s`` (the
ANSSI NPCT7xx rev 1.59 ST names ECDSA P-384 + SHA-256 for the field
upgrade).  Given ``(r, s)`` and a candidate message digest ``z``, ECDSA
public-key recovery yields the signing key
``Q = r^-1 (s R - z G)`` for every point ``R`` with ``x(R) = r`` (or
``r + n``).  If two signatures were produced by the same key over guessed
messages, the recovered ``Q`` values must agree.  This tool enumerates a
documented family of candidate message encodings for setup and commit, hashes
each with SHA-1/SHA-256/SHA-384/SHA-512/SHA3-256 (plain, left-shifted to 384
bits, and double-hashed), and reports any collision between signatures.

Result on the 7.2.5.1 capsule: no collision.  The tool is a negative-result
harness: it shows which candidate encodings were tested and that none makes
the two 96-byte signatures agree on a P-384 public key.  It does not prove
the blobs are ECDSA signatures, and it does not recover a key.

Usage:
    python3 tools/fw_sig_recover.py [CAPSULE_PATH] [--selftest]
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_CAPSULE = REPO / "opencode" / "lvfs" / "N4OCZNTC7251.cap"

# NIST P-384 (FIPS 186-4)
P = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
        "FFFFFFFF0000000000000000FFFFFFFF", 16)
A = P - 3
B = int("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
        "C656398D8A2ED19D2A85C8EDD3EC2AEF", 16)
GX = int("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38"
         "5502F25DBF55296C3A545E3872760AB7", 16)
GY = int("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C"
         "00A60B1CE1D7E819D7A431D7C90EA0E5F", 16)
N = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
        "581A0DB248B0A77AECEC196ACCC52973", 16)
G = (GX, GY)


# ------------------------------------------------------------------ EC arithmetic
def _jdouble(p):
    x1, y1, z1 = p
    if y1 == 0:
        return (0, 1, 0)
    y1sq = y1 * y1 % P
    s = 4 * x1 * y1sq % P
    m = (3 * x1 * x1 + A * pow(z1, 4, P)) % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * y1sq * y1sq) % P
    z3 = 2 * y1 * z1 % P
    return (x3, y3, z3)


def _jadd(p, q):
    x1, y1, z1 = p
    x2, y2, z2 = q
    if z1 == 0:
        return q
    if z2 == 0:
        return p
    z1sq, z2sq = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2sq % P, x2 * z1sq % P
    s1, s2 = y1 * z2sq % P * z2 % P, y2 * z1sq % P * z1 % P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jdouble(p)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    hsq = h * h % P
    hcu = hsq * h % P
    x3 = (r * r - hcu - 2 * u1 * hsq) % P
    y3 = (r * (u1 * hsq - x3) - s1 * hcu) % P
    z3 = h * z1 % P * z2 % P
    return (x3, y3, z3)


def _jmul(k, p):
    if k == 0:
        return (0, 1, 0)
    result, base = (0, 1, 0), (p[0], p[1], 1)
    while k:
        if k & 1:
            result = _jadd(result, base)
        base = _jdouble(base)
        k >>= 1
    return result


def to_affine(p):
    if p[2] == 0:
        return None
    zi = pow(p[2], -1, P)
    return (p[0] * zi * zi % P, p[1] * zi * zi % P * zi % P)


def is_on_curve(x, y):
    return (y * y - (x * x * x + A * x + B)) % P == 0


def _sqrt_mod(a):
    r = pow(a, (P + 1) // 4, P)
    return r if r * r % P == a else None


def _r_candidates(r):
    out = []
    for x in (r, r + N):
        if x >= P:
            continue
        y = _sqrt_mod((x * x * x + A * x + B) % P)
        if y is None:
            continue
        out.append((x, y))
        out.append((x, P - y))
    return out


_SIG_CACHE: dict[tuple[int, int], tuple[list, list]] = {}


def _prep_signature(r: int, s: int):
    """Cache R_i = r^-1 s R and B0 = -r^-1 G for one (r, s) pair."""
    key = (r, s)
    if key not in _SIG_CACHE:
        rinv = pow(r, -1, N)
        rs = [_jmul((rinv * s) % N, point)
              for point in _r_candidates(r)]
        b0 = to_affine(_jmul((-rinv) % N, G))
        _SIG_CACHE[key] = (rs, b0)
    return _SIG_CACHE[key]


def recover_public_keys(r: int, s: int, z: int) -> list[tuple[int, int]]:
    """ECDSA public-key recovery for (r, s, z); returns candidate Q points."""
    if not (0 < r < N and 0 < s < N):
        return []
    rs, b0 = _prep_signature(r, s)
    z %= N
    out = []
    for R in rs:
        Q = to_affine(_jadd(R, _jmul(z, b0)))
        if Q is not None and is_on_curve(*Q):
            out.append(Q)
    return out


def verify_ecdsa(q: tuple[int, int], r: int, s: int, z: int) -> bool:
    if not (0 < r < N and 0 < s < N):
        return False
    w = pow(s, -1, N)
    X = to_affine(_jadd(_jmul(z * w % N, G), _jmul(r * w % N, q)))
    return X is not None and X[0] % N == r % N


def _make_signature(priv: int, z: int, k: int) -> tuple[int, int]:
    """Deterministic ECDSA signature for the selftest."""
    R = to_affine(_jmul(k, G))
    r = R[0] % N
    s = pow(k, -1, N) * (z + r * priv) % N
    return r, s


# ----------------------------------------------------------------- capsule parse
def _parse_commands(stream: bytes) -> list[tuple[int, bytes]]:
    out = []
    pos = 0
    while pos + 10 <= len(stream):
        tag, size = struct.unpack_from(">HI", stream, pos)
        cc = struct.unpack_from(">I", stream, pos + 6)[0]
        if tag != 0x8001 or size < 10 or size > 4096 or cc >> 24 != 0x20:
            break
        out.append((cc, stream[pos + 10:pos + size]))
        pos += size
    return out


def parse_segments(capsule: bytes) -> list[dict]:
    """Return the three DevCap segments of the capsule RAW file."""
    if capsule[0x28:0x2C] != b"_FVH":
        raise ValueError("no _FVH signature")
    # FFS file with GUID 3266f223-... is the RAW DevCap script file.
    raw_guid = bytes.fromhex("23f26632bf8a1c459b7eadf3000d171a")
    off = struct.unpack_from("<H", capsule, 0x30)[0]
    raw = None
    while off + 24 <= len(capsule):
        hdr = capsule[off:off + 24]
        size = int.from_bytes(hdr[20:23], "little")
        state = hdr[23]
        if state != 0xF8 or size < 24:
            break
        if hdr[:16] == raw_guid:
            raw = capsule[off + 24:off + size]
            break
        off = (off + size + 7) & ~7
    if raw is None:
        raise ValueError("RAW DevCap script file not found")
    segments = []
    pos = 0
    while pos + 8 <= len(raw) and raw[pos:pos + 2] == b"\xd9\x01":
        index = struct.unpack_from(">H", raw, pos + 2)[0]
        length = struct.unpack_from(">I", raw, pos + 4)[0]
        stream = raw[pos + 8:pos + 8 + length]
        if len(stream) != length:
            break
        cmds = _parse_commands(stream)
        setup = next((p for cc, p in cmds if cc == 0x20000200), b"")
        commit = next((p for cc, p in cmds if cc == 0x20000203), b"")
        nlen = struct.unpack_from(">I", setup, 0)[0]
        sbloblen = struct.unpack_from(">I", setup, 4 + nlen)[0]
        sblob = setup[8 + nlen:8 + nlen + sbloblen]
        cbloblen = struct.unpack_from(">I", commit, 58)[0]
        cblob = commit[62:62 + cbloblen]
        segments.append({
            "offset": pos, "index": index, "length": length,
            "commands": len(cmds), "setup": setup, "commit": commit,
            "manifest": setup[4:4 + nlen], "sblob": sblob, "cblob": cblob,
            "ct": b"".join(p[36:-10] for cc, p in cmds
                            if cc == 0x20000202),
            "writes": [p for cc, p in cmds if cc == 0x20000202],
            "stream": stream,
            "cmds": cmds,
        })
        pos += 8 + length
    return segments


def candidate_messages(seg: dict, capsule: bytes) -> dict[str, bytes]:
    """Documented family of candidate signed messages for one segment."""
    S, C, M = seg["setup"], seg["commit"], seg["manifest"]
    nlen = struct.unpack_from(">I", S, 0)[0]
    out = {}

    def add(name, blob):
        if blob:
            out[name] = blob

    # Setup/commit structural pieces
    add("setup_full", S)
    add("manifest", M)
    add("N_manifest", S[:4 + nlen])
    add("setup_no_blob", S[:8 + nlen] + S[-8:])
    add("manifest_range", M + S[-8:])
    add("N_manifest_range", S[:4 + nlen] + S[-8:])
    add("manifest_blob", M + seg["sblob"])
    add("setup_after_bloblen", S[4 + nlen:])
    add("range", S[-8:])
    add("newver", S[8:12])
    add("newver6", S[6:12])
    add("oldlist", S[16:4 + nlen])
    add("commit_full", C)
    add("commit_no_blob", C[:58])
    add("commit_head6", C[:6])
    add("commit_ver4", C[2:6])
    add("commit_iv", C[22:38])
    add("commit_val16", C[42:58])
    add("commit_iv_val", C[22:58])
    add("commit_blob", seg["cblob"])
    add("ciphertext", seg["ct"])
    add("write_params", b"".join(seg["writes"]))
    add("stream", seg["stream"])
    # Wire-format commands and their prefixes
    wS = struct.pack(">HII", 0x8001, 10 + len(S), 0x20000200) + S
    wC = struct.pack(">HII", 0x8001, 10 + len(C), 0x20000203) + C
    add("wire_setup", wS)
    add("wire_commit", wC)
    s_no_off = S[:8 + nlen] + S[-8:]
    add("wire_setup_no_blob",
        struct.pack(">HII", 0x8001, 10 + len(s_no_off), 0x20000200)
        + s_no_off)
    add("wire_commit_no_blob",
        struct.pack(">HII", 0x8001, 10 + 58, 0x20000203) + C[:58])
    for base_name, buf in (("S", S), ("C", C), ("wS", wS), ("wC", wC)):
        for k in range(4, len(buf) + 1):
            add(f"prefix_{base_name}_{k}", buf[:k])
    for base_name, buf in (("S", S), ("C", C)):
        for k in (4, 6, 8, 10, 12, 16, 20, 22, 24, 32, 36, 40, 48, 64,
                   96, 100, 128):
            if k <= len(buf):
                add(f"suffix_{base_name}_{k}", buf[-k:])
    # Digest-of-artifact candidates (which would be hashed again by z_variants)
    for hname, fn in (("sha1", hashlib.sha1),
                       ("sha256", hashlib.sha256),
                       ("sha384", hashlib.sha384)):
        for name, buf in (("ct", seg["ct"]),
                           ("setup", S), ("commit", C)):
            add(f"{hname}_{name}", fn(buf).digest())
    add("capsule", capsule)
    return out


HASHES = {
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
    "sha3_256": hashlib.sha3_256,
}


def z_variants(msg: bytes) -> dict[str, int]:
    """Candidate integers z for one message: digest, left-shifted, double."""
    out = {}
    for hname, fn in HASHES.items():
        hg = fn(msg).digest()
        out[hname] = int.from_bytes(hg, "big")
        if len(hg) * 8 < 384:
            out[hname + "_lshift"] = int.from_bytes(hg, "big") << (
                384 - 8 * len(hg))
        out[hname + "_doubled"] = int.from_bytes(fn(hg).digest(), "big")
    return out


def audit(capsule_path: Path) -> dict:
    capsule = capsule_path.read_bytes()
    segments = parse_segments(capsule)
    results = {
        "capsule_sha256": hashlib.sha256(capsule).hexdigest(),
        "segments": [],
    }
    setup_keys: set = set()
    commit_keys: set = set()
    for seg in segments:
        sb, cb = seg["sblob"], seg["cblob"]
        entry = {
            "index": seg["index"],
            "commands": seg["commands"],
            "setup_blob_len": len(sb),
            "commit_blob_len": len(cb),
        }
        if len(sb) == 96:
            entry["setup_blob_on_p384"] = _blob_is_point(sb)
        if len(cb) == 96:
            entry["commit_blob_on_p384"] = _blob_is_point(cb)
        if len(sb) == 96 and len(cb) == 96:
            msgs = candidate_messages(seg, capsule)
            r_s, s_s = (int.from_bytes(sb[:48], "big"),
                         int.from_bytes(sb[48:], "big"))
            r_c, s_c = (int.from_bytes(cb[:48], "big"),
                         int.from_bytes(cb[48:], "big"))
            seg_setup, seg_commit = set(), set()
            for msg in msgs.values():
                for z in z_variants(msg).values():
                    for q in recover_public_keys(r_s, s_s, z):
                        seg_setup.add(q)
                    for q in recover_public_keys(r_c, s_c, z):
                        seg_commit.add(q)
            entry["messages"] = len(msgs)
            entry["setup_recovered_keys"] = len(seg_setup)
            entry["commit_recovered_keys"] = len(seg_commit)
            entry["same_segment_collisions"] = len(
                seg_setup & seg_commit)
            setup_keys |= seg_setup
            commit_keys |= seg_commit
        results["segments"].append(entry)
    results["cross_segment_collisions"] = len(setup_keys & commit_keys)
    return results


def _blob_is_point(blob: bytes) -> bool:
    x = int.from_bytes(blob[:48], "big")
    y = int.from_bytes(blob[48:], "big")
    return x < P and y < P and is_on_curve(x, y)


def selftest() -> bool:
    """Recover a synthetic P-384 key from a signature and verify it."""
    priv = int("123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDE", 16)
    z = int.from_bytes(hashlib.sha256(b"npct75x selftest").digest(), "big")
    nonce = int("0FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA987654321", 16)
    r, s = _make_signature(priv, z, nonce)
    expected = to_affine(_jmul(priv, G))
    recovered = recover_public_keys(r, s, z)
    in_recovered = expected in recovered
    verified = verify_ecdsa(expected, r, s, z)
    wrong_z_rejected = expected not in recover_public_keys(r, s, z ^ 1)
    print(f"selftest: expected_in_recovered={in_recovered} "
          f"verify={verified} wrong_z_rejected={wrong_z_rejected}")
    return in_recovered and verified and wrong_z_rejected


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return 0 if selftest() else 1
    args = [a for a in argv[1:] if not a.startswith("--")]
    path = Path(args[0]) if args else DEFAULT_CAPSULE
    if not path.is_file():
        print(f"capsule not found: {path}", file=sys.stderr)
        return 2
    result = audit(path)
    print(f"capsule: {path}")
    print(f"sha256:  {result['capsule_sha256']}")
    for seg in result["segments"]:
        print(f"segment {seg['index']}: commands={seg['commands']} "
              f"setup_blob={seg['setup_blob_len']}B "
              f"commit_blob={seg['commit_blob_len']}B "
              + " ".join(f"{k}={v}" for k, v in seg.items()
                         if k not in ("index", "commands",
                                      "setup_blob_len",
                                      "commit_blob_len")))
    print(f"cross-segment collisions: "
          f"{result['cross_segment_collisions']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
