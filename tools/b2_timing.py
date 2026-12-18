#!/usr/bin/env python3
"""B2/B8 offline prep: private-op timing harness + statistical analysis.

Goal: before any chip session, prove the measurement/analysis pipeline can
tell a real timing leak from noise, and calibrate it on the libtpms 0.9.2
reference.  Live chip collection is deliberately NOT implemented here: it
needs an authorized raw-MMIO session and the "no reboots" constraint rules
out anything that could need recovery.

Modes
  --sim N       drive libtpms 0.9.2 in-process through the a5 chassis:
                create ECC P-256 and P-384 signing primaries and one
                RSA-2048 decrypt primary; time N ECDSA Sign ops per curve
                and N RSA OAEP Decrypt ops per ciphertext class
                (valid / wrong-lhash / bad-leading-byte / random).
                Writes JSON to --out (default /tmp/opencode/b2_timing.json).
  --analyze F   statistical battery over a recorded JSON:
                per-class summary, pairwise label-permutation tests on the
                median difference (Bonferroni), two-sample KS, Cliff's
                delta, and the n needed to detect the observed effect.
  --selftest    synthetic null and planted-leak samples must be classified
                correctly (proves the battery has power and no false
                positives at the chosen threshold).
Default with no arguments: --selftest.

Data schema (JSON): {"meta": {...}, "samples": [
    {"op": "ecdsa_p256", "class": "sign", "ns": 123456}, ...]}
"""
import hashlib
import importlib.util
import json
import math
import os
import random
import secrets
import statistics
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from tpm_re.wire import build, u16, u32, tpm2b  # noqa: E402

DEFAULT_OUT = "/tmp/opencode/b2_timing.json"
ALPHA = 0.01
PERMS = 4000


# ---------------------------------------------------------------- libtpms
class Sim:
    """In-process libtpms chassis (reuses tools/a5_diff.py)."""

    def __init__(self):
        spec = importlib.util.spec_from_file_location(
            "a5", os.path.join(REPO, "tools/a5_diff.py"))
        self.a5 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.a5)
        self.send(build(0x144, b"\x00\x00"))  # Startup(CLEAR)

    def send(self, cmd, allow_rc=False):
        resp = self.a5.sim_send(cmd)
        rc = int.from_bytes(resp[6:10], "big") if resp else None
        if resp is None or (rc != 0 and not allow_rc):
            raise RuntimeError(f"sim rc={rc}")
        return resp

    @staticmethod
    def pw():
        entry = u32(0x40000009) + tpm2b(b"") + b"\x01" + tpm2b(b"")
        return u32(len(entry)) + entry

    def create_primary(self, hier, public):
        params = tpm2b(tpm2b(b"") + tpm2b(b"")) + tpm2b(public) + tpm2b(b"") + u32(0)
        resp = self.send(build(0x131, params, handles=u32(hier),
                               auth_area=self.pw()))
        handle = int.from_bytes(resp[10:14], "big")
        # params = outPublic TPM2B_PUBLIC || creationData || ...
        plen = int.from_bytes(resp[18:20], "big")
        return handle, resp[20:20 + plen]

    def sign(self, handle, digest, scheme):
        params = (tpm2b(digest) + scheme
                  + u16(0x8024) + u32(0x40000007) + tpm2b(b""))
        return self.send(build(0x15D, params, handles=u32(handle),
                               auth_area=self.pw()))

    def rsa_decrypt(self, handle, cipher, scheme, label=b""):
        params = tpm2b(cipher) + scheme + tpm2b(label)
        # padding-invalid ciphertexts may return VALUE/FAILURE: timing and
        # error code are both part of the oracle being calibrated.
        return self.send(build(0x159, params, handles=u32(handle),
                               auth_area=self.pw()), allow_rc=True)


# ---------------------------------------------------------------- templates
def _scheme(scheme, hash_alg=None):
    return u16(scheme) + (u16(hash_alg) if hash_alg is not None else b"")


def ecc_template(curve, sign_scheme=None):
    return (u16(0x0023) + u16(0x000B) + u32(0x40472) + tpm2b(b"")
            + u16(0x0010)                                # symmetric NULL
            + _scheme(0x0010)                            # key scheme NULL
            + u16(curve) + _scheme(0x0010) + bytes(4))   # kdf NULL, empty point


def rsa_template(keybits=2048):
    return (u16(0x0001) + u16(0x000B) + u32(0x20472) + tpm2b(b"")
            + u16(0x0010) + _scheme(0x0010)               # sym NULL, scheme NULL
            + u16(keybits) + u32(0) + tpm2b(b""))


# ---------------------------------------------------------------- OAEP
def mgf1(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def oaep_encode(msg, n_len, label=b"", seed=None):
    h = hashlib.sha256
    k, hlen = n_len, 32
    lhash = h(label).digest()
    ps = bytes(k - len(msg) - 2 * hlen - 2)
    db = lhash + ps + b"\x01" + msg
    seed = seed if seed is not None else secrets.token_bytes(hlen)
    db_mask = mgf1(seed, k - hlen - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
    seed_mask = mgf1(masked_db, hlen)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))
    return b"\x00" + masked_seed + masked_db


def rsa_encrypt(em, n, e=65537):
    return pow(int.from_bytes(em, "big"), e, n).to_bytes(
        (n.bit_length() + 7) // 8, "big")


def parse_rsa_public(pub):
    # TPMT_PUBLIC (RSA): type nameAlg attrs authPolicy TPM2B
    #   params = symmetric TPMT_SYM_DEF_OBJECT, scheme TPMT_RSA_SCHEME,
    #            keyBits u16, exponent u32
    #   unique TPM2B_PUBLIC_KEY_RSA
    off = 2 + 2 + 4
    n = int.from_bytes(pub[off:off + 2], "big")
    off += 2 + n
    sym = int.from_bytes(pub[off:off + 2], "big")
    off += 2 if sym == 0x0010 else 6
    scheme = int.from_bytes(pub[off:off + 2], "big")
    off += 2 if scheme in (0x0010, 0x0015) else 4
    off += 2 + 4  # keyBits + exponent
    n = int.from_bytes(pub[off:off + 2], "big")
    return int.from_bytes(pub[off + 2:off + 2 + n], "big")


# ---------------------------------------------------------------- collect
def collect(n):
    sim = Sim()
    out = {"meta": {"source": "libtpms 0.9.2 in-process", "n": n,
                    "time": time.strftime("%Y-%m-%dT%H:%M:%S")}, "samples": []}

    def record(op, cls, fn):
        t0 = time.perf_counter_ns()
        resp = fn()
        dt = time.perf_counter_ns() - t0
        rc = int.from_bytes(resp[6:10], "big") if resp else None
        out["samples"].append({"op": op, "class": cls, "rc": rc, "ns": dt})

    keys = {}
    for curve, name, digest_size, hscheme in (
            (0x0003, "ecdsa_p256", 32, 0x000B),
            (0x0004, "ecdsa_p384", 48, 0x000C)):
        h, _ = sim.create_primary(0x40000001, ecc_template(curve))
        keys[name] = (h, digest_size, hscheme)
    rsa_h, rsa_pub = sim.create_primary(0x40000001, rsa_template())
    modulus = parse_rsa_public(rsa_pub)
    k = (modulus.bit_length() + 7) // 8
    msg = b"\x42" * 16
    valid = rsa_encrypt(oaep_encode(msg, k), modulus)
    wrong_lhash = rsa_encrypt(oaep_encode(msg, k, label=b"X"), modulus)
    em = oaep_encode(msg, k)
    bad_first = rsa_encrypt(b"\x01" + em[1:], modulus)
    rand_cipher = secrets.token_bytes(k)
    while int.from_bytes(rand_cipher, "big") >= modulus:
        rand_cipher = secrets.token_bytes(k)
    rsa_classes = [("valid", valid), ("wrong_lhash", wrong_lhash),
                   ("bad_first", bad_first), ("random_ct", rand_cipher)]

    # Warm-up (discarded): first ops pay lazy crypto init / first-touch costs.
    for name, (h, dsize, hscheme) in keys.items():
        sim.sign(h, secrets.token_bytes(dsize), u16(0x0018) + u16(hscheme))
    for _cls, cipher in rsa_classes:
        sim.rsa_decrypt(rsa_h, cipher, u16(0x0017) + u16(0x000B))

    for i in range(n):  # round-robin keeps class samples interleaved in time
        for name, (h, dsize, hscheme) in keys.items():
            digest = secrets.token_bytes(dsize)
            scheme = u16(0x0018) + u16(hscheme)
            record(name, "sign", lambda h=h, d=digest, s=scheme: sim.sign(h, d, s))
        for cls, cipher in rsa_classes:
            scheme = u16(0x0017) + u16(0x000B)  # OAEP + SHA256
            record("rsa2048_oaep_decrypt", cls,
                   lambda c=cipher, s=scheme: sim.rsa_decrypt(rsa_h, c, s))
    if os.environ.get("B2_VERBOSE"):
        print(json.dumps(out["meta"]))
    bad = [s for s in out["samples"]
           if s["op"] == "rsa2048_oaep_decrypt"
           and s["class"] == "valid" and s["rc"] != 0]
    if bad:
        raise RuntimeError(f"valid OAEP decrypt did not succeed: {bad[:3]}")
    return out


# ---------------------------------------------------------------- analysis
def _group(samples):
    groups = {}
    for s in samples:
        groups.setdefault((s["op"], s["class"]), []).append(s["ns"])
    return groups


def _mean_perm_test(a, b, rng, perms=PERMS):
    """Two-sided permutation p-value for a difference of means.

    The mean, not the median: at these sample sizes the median permutation
    test has poor power for the small shifts a timing oracle produces.
    """
    obs = abs(statistics.fmean(a) - statistics.fmean(b))
    pool = a + b
    na = len(a)
    hits = 0
    for _ in range(perms):
        rng.shuffle(pool)
        if abs(statistics.fmean(pool[:na]) - statistics.fmean(pool[na:])) >= obs:
            hits += 1
    return obs, (hits + 1) / (perms + 1)


def ks_2samp(a, b):
    a, b = sorted(a), sorted(b)
    ia = ib = 0
    d = 0.0
    while ia < len(a) and ib < len(b):
        if a[ia] <= b[ib]:
            ia += 1
        else:
            ib += 1
        d = max(d, abs(ia / len(a) - ib / len(b)))
    ne = len(a) * len(b) / (len(a) + len(b))
    lam = (math.sqrt(ne) + 0.12 + 0.11 / math.sqrt(ne)) * d
    p = 2 * sum((-1) ** (j - 1) * math.exp(-2 * j * j * lam * lam)
                for j in range(1, 101))
    return d, min(max(p, 0.0), 1.0)


def cliffs_delta(a, b):
    gt = sum(1 for x in a for y in b if x > y)
    lt = sum(1 for x in a for y in b if x < y)
    return (gt - lt) / (len(a) * len(b))


def _mad(x):
    m = statistics.median(x)
    return statistics.median([abs(v - m) for v in x])


def required_n(sigma, delta):
    """n per group for 80% power, alpha=0.05, two-sided MWU (rule of thumb)."""
    if delta == 0:
        return None
    return math.ceil(16 * (sigma / delta) ** 2)


def analyze(data):
    groups = _group(data["samples"])
    rng = random.Random(1234)
    ops = sorted({op for op, _ in groups})
    report = {}
    for op in ops:
        classes = sorted(c for o, c in groups if o == op)
        print(f"== {op}")
        summary = {}
        for c in classes:
            x = groups[(op, c)]
            rcs = {}
            for s in data["samples"]:
                if (s["op"], s["class"]) == (op, c):
                    rcs[s.get("rc")] = rcs.get(s.get("rc"), 0) + 1
            summary[c] = {"n": len(x), "median_ns": statistics.median(x),
                          "mean_ns": statistics.fmean(x),
                          "sd_ns": statistics.pstdev(x),
                          "mad_ns": _mad(x), "min": min(x), "max": max(x),
                          "rc": {f"0x{k:03X}" if k is not None else None: v
                                 for k, v in rcs.items()}}
            s = summary[c]
            print(f"  {c:<12} n={s['n']:<4} median={s['median_ns']/1e3:9.2f}us "
                  f"sd={s['sd_ns']/1e3:8.2f}us mad={s['mad_ns']/1e3:8.2f}us "
                  f"rc={s['rc']}")
        pairs = {}
        npairs = len(classes) * (len(classes) - 1) // 2
        for i, c1 in enumerate(classes):
            for c2 in classes[i + 1:]:
                a, b = groups[(op, c1)], groups[(op, c2)]
                delta, p = _mean_perm_test(a[:], b[:], rng)
                d_ks, p_ks = ks_2samp(a, b)
                cd = cliffs_delta(a, b)
                sigma = math.sqrt((statistics.pstdev(a) ** 2
                                   + statistics.pstdev(b) ** 2) / 2)
                n80 = required_n(sigma, delta)
                key = f"{c1} vs {c2}"
                pairs[key] = {"mean_delta_ns": delta, "p_perm": p,
                              "p_bonf": min(1.0, p * npairs),
                              "ks_D": d_ks, "p_ks": p_ks,
                              "cliffs_delta": cd, "n80": n80}
                flag = "SIGNIFICANT" if p * npairs < ALPHA else "-"
                rc_diff = set(summary[c1]["rc"]) != set(summary[c2]["rc"])
                print(f"  {key:<28} d_mean={delta/1e3:8.2f}us p_bonf="
                      f"{min(1.0, p*npairs):.2e} KS p={p_ks:.2e} "
                      f"cliff={cd:+.2f} n80={n80} {flag}"
                      f"{' rc-diff' if rc_diff else ''}")
        report[op] = {"summary": summary, "pairs": pairs}
    return report


def selftest():
    rng = random.Random(7)
    ok = True

    def run(label, samples, expect_sig):
        rep = analyze({"samples": samples})
        sig = any(v["p_bonf"] < ALPHA for op in rep.values()
                  for v in op["pairs"].values())
        good = sig == expect_sig
        ok_local = good
        print(f"[{'OK' if good else 'BAD'}] {label}: "
              f"expected {'signal' if expect_sig else 'no signal'}, "
              f"got {'signal' if sig else 'no signal'}")
        return ok_local

    for trial in range(3):
        null = [{"op": "x", "class": "a", "ns": int(rng.gauss(1000, 10))}
                for _ in range(200)]
        null += [{"op": "x", "class": "b", "ns": int(rng.gauss(1000, 10))}
                 for _ in range(200)]
        ok &= run(f"null #{trial}", null, False)
    planted_ok = True
    for trial in range(3):
        planted = [{"op": "x", "class": "a", "ns": int(rng.gauss(1000, 10))}
                   for _ in range(200)]
        planted += [{"op": "x", "class": "b", "ns": int(rng.gauss(1005, 10))}
                    for _ in range(200)]
        planted_ok &= run(f"planted 0.5 sigma #{trial}", planted, True)
    ok &= planted_ok
    print("selftest", "PASSED" if ok else "FAILED")
    return ok


# ---------------------------------------------------------------- main
def main(argv):
    args = argv[1:]
    if "--analyze" in args:
        path = args[args.index("--analyze") + 1]
        analyze(json.load(open(path)))
        return 0
    if "--sim" in args:
        i = args.index("--sim")
        n = int(args[i + 1]) if len(args) > i + 1 and args[i + 1].isdigit() else 200
        out = collect(n)
        out_path = (args[args.index("--out") + 1] if "--out" in args
                    else DEFAULT_OUT)
        with open(out_path, "w") as f:
            json.dump(out, f)
        print(f"wrote {out_path} ({len(out['samples'])} samples)")
        analyze(out)
        return 0
    if not args or "--selftest" in args:
        return 0 if selftest() else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
