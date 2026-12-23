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
    python3 tools/fw_sig_recover.py [CAPSULE_PATH] [--all-orders] [--selftest]

``--all-orders`` also tries the 96-byte blob read as ``s || r`` and as
little-endian ``r || s``.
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


def raw_devcap_body(capsule: bytes) -> bytes:
    """Return the FFS body of the RAW DevCap script file (GUID 3266f223-...)."""
    if capsule[0x28:0x2C] != b"_FVH":
        raise ValueError("no _FVH signature")
    raw_guid = bytes.fromhex("23f26632bf8a1c459b7eadf3000d171a")
    off = struct.unpack_from("<H", capsule, 0x30)[0]
    while off + 24 <= len(capsule):
        hdr = capsule[off:off + 24]
        size = int.from_bytes(hdr[20:23], "little")
        state = hdr[23]
        if state != 0xF8 or size < 24:
            break
        if hdr[:16] == raw_guid:
            return capsule[off + 24:off + size]
        off = (off + size + 7) & ~7
    raise ValueError("RAW DevCap script file not found")


def parse_segments(capsule: bytes) -> list[dict]:
    """Return the three DevCap segments of the capsule RAW file."""
    raw = raw_devcap_body(capsule)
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


def parse_setup(setup: bytes) -> dict:
    """Decode the 0x20000200 setup parameter layout (see knowledge 10.116)."""
    if len(setup) < 12:
        raise ValueError("setup params too short")
    nlen = struct.unpack_from(">I", setup, 0)[0]
    if len(setup) < 4 + nlen + 4:
        raise ValueError("setup manifest length out of range")
    manifest = setup[4:4 + nlen]
    old_list_len = struct.unpack_from(">I", manifest, 8)[0]
    if old_list_len % 6 or 12 + old_list_len > len(manifest):
        raise ValueError("bad old-version list length")
    old_versions = []
    tags = set()
    for i in range(old_list_len // 6):
        entry = manifest[12 + 6 * i:18 + 6 * i]
        tags.add(entry[:2].hex())
        old_versions.append(entry[2:].hex())
    pos = 4 + nlen
    blob_len = struct.unpack_from(">I", setup, pos)[0]
    blob = setup[pos + 4:pos + 4 + blob_len]
    trailer = setup[pos + 4 + blob_len:]
    if len(trailer) != 8:
        raise ValueError("setup trailer is not a 8-byte erase range")
    return {
        "manifest_len": nlen,
        "manifest_tag": manifest[:2].hex(),
        "version_tag": manifest[2:4].hex(),
        "new_version": manifest[4:8].hex(),
        "old_list_len": old_list_len,
        "old_version_tags": sorted(tags),
        "old_versions": old_versions,
        "manifest_tail_hex": manifest[12 + old_list_len:].hex(),
        "blob_len": blob_len,
        "blob": blob,
        "erase_start": struct.unpack_from(">I", trailer, 0)[0],
        "erase_size": struct.unpack_from(">I", trailer, 4)[0],
    }


def candidate_messages(seg: dict, capsule: bytes,
                         raw_body: bytes = b"") -> dict[str, bytes]:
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
    if raw_body:
        add("raw_body", raw_body)
    # cpHash-style preimages: CC (BE) || handle (BE) || params
    plat = struct.pack(">I", 0x4000000C)
    cc_s = struct.pack(">I", 0x20000200)
    cc_c = struct.pack(">I", 0x20000203)
    s_no_blob = S[:8 + nlen] + S[-8:]
    for pname, blob in (("setup", S), ("setup_no_blob", s_no_blob)):
        add(f"cc_handle_{pname}", cc_s + plat + blob)
        add(f"cc_{pname}", cc_s + blob)
        add(f"handle_{pname}", plat + blob)
    for pname, blob in (("commit", C), ("commit_no_blob", C[:58])):
        add(f"cc_handle_{pname}", cc_c + plat + blob)
        add(f"cc_{pname}", cc_c + blob)
        add(f"handle_{pname}", plat + blob)
    # tag-0x8002 command image with handle (no auth area)
    for pname, code, blob in (("setup", 0x20000200, S),
                               ("setup_no_blob", 0x20000200, s_no_blob),
                               ("commit", 0x20000203, C),
                               ("commit_no_blob", 0x20000203, C[:58])):
        cmd = struct.pack(">HII", 0x8002, 14 + len(blob), code) \
            + plat + blob
        add(f"tag8002_handle_{pname}", cmd)
    # length-prefixed wrappers (TPM2B u16 and u32) around main candidates
    for pname, blob in (("manifest", M), ("setup", S),
                         ("setup_no_blob", s_no_blob),
                         ("commit", C), ("commit_no_blob", C[:58])):
        add(f"tpm2b_{pname}", struct.pack(">H", len(blob)) + blob)
    for pname, blob in (("manifest", M), ("setup", S),
                         ("setup_no_blob", s_no_blob),
                         ("commit", C), ("commit_no_blob", C[:58]),
                         ("ct", seg["ct"])):
        add(f"u32len_{pname}", struct.pack(">I", len(blob)) + blob)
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


def _signature_halves(blob: bytes, order: str):
    if order == "raw":
        return (int.from_bytes(blob[:48], "big"),
                int.from_bytes(blob[48:], "big"))
    if order == "swap":
        return (int.from_bytes(blob[48:], "big"),
                int.from_bytes(blob[:48], "big"))
    if order == "le":
        return (int.from_bytes(blob[:48], "little"),
                int.from_bytes(blob[48:], "little"))
    raise ValueError(f"unknown signature order {order!r}")


def audit(capsule_path: Path, orders: tuple[str, ...] = ("raw",)) -> dict:
    capsule = capsule_path.read_bytes()
    segments = parse_segments(capsule)
    raw_body = raw_devcap_body(capsule)
    results = {
        "capsule_sha256": hashlib.sha256(capsule).hexdigest(),
        "signature_orders": list(orders),
        "segments": [],
    }
    setup_keys: set = set()
    commit_keys: set = set()
    for seg in segments:
        sb, cb = seg["sblob"], seg["cblob"]
        setup_info = parse_setup(seg["setup"])
        entry = {
            "index": seg["index"],
            "commands": seg["commands"],
            "setup_blob_len": len(sb),
            "commit_blob_len": len(cb),
            "new_version": setup_info["new_version"],
            "old_versions": setup_info["old_versions"],
            "erase_start": f"0x{setup_info['erase_start']:x}",
            "erase_size": f"0x{setup_info['erase_size']:x}",
        }
        if len(sb) == 96:
            entry["setup_blob_on_p384"] = _blob_is_point(sb)
        if len(cb) == 96:
            entry["commit_blob_on_p384"] = _blob_is_point(cb)
        if len(sb) == 96 and len(cb) == 96:
            msgs = candidate_messages(seg, capsule, raw_body)
            seg_setup, seg_commit = set(), set()
            for order in orders:
                r_s, s_s = _signature_halves(sb, order)
                r_c, s_c = _signature_halves(cb, order)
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
    orders = ("raw", "swap", "le") if "--all-orders" in argv else ("raw",)
    result = audit(path, orders=orders)
    print(f"capsule: {path}")
    print(f"sha256:  {result['capsule_sha256']}")
    print(f"signature orders: {', '.join(result['signature_orders'])}")
    for seg in result["segments"]:
        print(f"segment {seg['index']}: commands={seg['commands']} "
              f"setup_blob={seg['setup_blob_len']}B "
              f"commit_blob={seg['commit_blob_len']}B "
              f"new={seg['new_version']} old={seg['old_versions']} "
              f"erase={seg['erase_start']}+{seg['erase_size']}"
              + "".join(f" {k}={v}" for k, v in seg.items()
                         if k not in ("index", "commands",
                                      "setup_blob_len",
                                      "commit_blob_len",
                                      "new_version", "old_versions",
                                      "erase_start", "erase_size")))
    print(f"cross-segment collisions: "
          f"{result['cross_segment_collisions']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
