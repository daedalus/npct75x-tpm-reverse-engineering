#!/usr/bin/env python3
"""B9: GetRandom output structure tests (offline, dependency-free).

The 1000x GetRandom(16) archival sample was lost with /tmp (only the
dossier record survives).  This tool is the offline half that remains:
it implements the structural test suite, proves the tests fire on the
streams they are meant to catch (self-test), and can take a fresh sample
from the libtpms reference or from a file.

Data format (--file): any of
  * JSON list of hex strings            ["0011..", ...]
  * JSON dict with a list under any key ["samples"], ["getrandom"], ...
  * one hex string per line (plain text)
All samples must have equal length; bytes are concatenated in order.

Tests (each reported with a p-value where one exists):
  duplicates      exact block collisions vs birthday expectation
  monobit         NIST frequency test
  runs            NIST runs test
  longest_run     longest 1-run vs random expectation
  byte_chi2       256-bin chi-square over all bytes
  serial_corr     NIST serial correlation coefficient
  lag_xor         per-byte XOR of consecutive samples vs Bin(8, 1/2)
  counter         consecutive samples as integers: small-delta count
  autocorr        byte-stream autocorrelation, lags 1..64
  min_entropy     SP800-90B-style per-byte min-entropy estimate

Exit code 0 when every test passes, 1 when any test flags structure.
--selftest runs the suite on synthetic streams whose verdict is known
(true random, counter, hash-chain, repeated block, low entropy) and
must classify all of them correctly.
--sim N collects N GetRandom(16) samples from libtpms 0.9.2 in-process
(reference control; no TPM hardware involved).
"""
import hashlib
import importlib.util
import json
import math
import os
import secrets
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from tpm_re.wire import build  # noqa: E402


# ---------------------------------------------------------------- statistics
def _gammaincc(a, x):
    """Regularized upper incomplete gamma Q(a, x) (Numerical Recipes)."""
    if x < 0 or a <= 0:
        raise ValueError("bad arguments")
    if x == 0:
        return 1.0
    if x < a + 1.0:  # series for P, then Q = 1 - P
        term = 1.0 / a
        total = term
        n = a
        for _ in range(1000):
            n += 1.0
            term *= x / n
            total += term
            if abs(term) < abs(total) * 1e-15:
                break
        return 1.0 - total * math.exp(-x + a * math.log(x) - math.lgamma(a))
    # continued fraction for Q
    tiny = 1e-300
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / b
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-15:
            break
    return math.exp(-x + a * math.log(x) - math.lgamma(a)) * h


def chi2_sf(x, df):
    return _gammaincc(df / 2.0, x / 2.0)


def _bits(data):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def _normal_sf(z):
    return 0.5 * math.erfc(abs(z) / math.sqrt(2.0))


# ---------------------------------------------------------------- tests
def t_duplicates(samples):
    n = len(samples)
    uniq = len(set(samples))
    k = len(samples[0]) if samples else 0
    expected = n * (n - 1) / 2.0 / float(2 ** (8 * k)) if k else 0.0
    coll = n - uniq
    return {"name": "duplicates", "n": n, "unique": uniq,
            "collisions": coll, "expected": expected,
            "pass": coll <= 2 and expected < 0.01}


def t_monobit(samples):
    bits = list(_bits(b"".join(samples)))
    n = len(bits)
    ones = sum(bits)
    s = 2 * ones - n
    z = abs(s) / math.sqrt(n)
    return {"name": "monobit", "z": z, "p": 2 * _normal_sf(z),
            "pass": 2 * _normal_sf(z) >= 0.01}


def t_runs(samples):
    bits = list(_bits(b"".join(samples)))
    n = len(bits)
    pi = sum(bits) / n
    if not 1e-6 < pi < 1 - 1e-6:
        return {"name": "runs", "pass": False, "note": "degenerate pi"}
    runs = 1 + sum(1 for a, b in zip(bits, bits[1:]) if a != b)
    num = abs(runs - 2 * n * pi * (1 - pi))
    den = 2 * math.sqrt(2 * n) * pi * (1 - pi)
    z = num / den
    return {"name": "runs", "runs": runs, "z": z, "p": 2 * _normal_sf(z),
            "pass": 2 * _normal_sf(z) >= 0.01}


def t_longest_run(samples):
    bits = list(_bits(b"".join(samples)))
    best = 0
    for value in (0, 1):
        cur = 0
        for b in bits:
            cur = cur + 1 if b == value else 0
            best = max(best, cur)
    n = len(bits)
    # expected longest run ~ log2(n); flag > +8 (probability < 1e-3 territory)
    expect = math.log2(n) if n else 0
    return {"name": "longest_run", "len": best, "expected": round(expect, 2),
            "pass": best <= expect + 8}


def t_byte_chi2(samples):
    data = b"".join(samples)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    e = n / 256.0
    stat = sum((c - e) ** 2 / e for c in counts)
    p = chi2_sf(stat, 255)
    return {"name": "byte_chi2", "chi2": stat, "p": p, "pass": p >= 0.01}


def t_serial_corr(samples):
    data = b"".join(samples)
    n = len(data)
    s = sum(data)
    s2 = sum(b * b for b in data)
    cross = sum(a * b for a, b in zip(data, data[1:]))
    num = n * cross - s * s
    den = n * s2 - s * s
    r = num / den if den else 0.0
    # NIST 2.11: p = erfc(|r| * sqrt(n-2) / sqrt(2))
    p = math.erfc(abs(r) * math.sqrt(max(n - 2, 1)) / math.sqrt(2))
    return {"name": "serial_corr", "r": r, "p": p, "pass": p >= 0.01}


def t_lag_xor(samples):
    """XOR of consecutive samples: for a good RNG each bit is fair."""
    if len(samples) < 2:
        return {"name": "lag_xor", "pass": True, "note": "n<2"}
    xor = [bytes(a ^ b for a, b in zip(x, y))
           for x, y in zip(samples, samples[1:])]
    bits = list(_bits(b"".join(xor)))
    ones = sum(bits)
    n = len(bits)
    z = abs(2 * ones - n) / math.sqrt(n)
    return {"name": "lag_xor", "ones_frac": ones / n, "z": z,
            "p": 2 * _normal_sf(z), "pass": 2 * _normal_sf(z) >= 0.01}


def t_counter(samples):
    """Consecutive samples interpreted as big-endian ints: how often is
    the delta tiny (|d| <= 4) or constant?  A counter/CTR stream fires."""
    if len(samples) < 3:
        return {"name": "counter", "pass": True, "note": "n<3"}
    k = len(samples[0])
    mod = 1 << (8 * k)
    ints = [int.from_bytes(s, "big") for s in samples]
    deltas = [(b - a) % mod for a, b in zip(ints, ints[1:])]
    small = sum(1 for d in deltas if d <= 4 or d >= mod - 4)
    # expected small deltas for a uniform stream: 9 * (n-1) / 2^(8k)
    exp = 9.0 * (len(deltas)) / mod
    same = max(set(deltas), key=deltas.count) if deltas else 0
    same_n = deltas.count(same) if deltas else 0
    ok = small <= 1 and same_n <= 1
    return {"name": "counter", "small_deltas": small, "expected": exp,
            "most_common_delta": same, "count": same_n, "pass": ok}


def t_autocorr(samples, max_lag=64):
    data = b"".join(samples)
    n = len(data)
    if n < max_lag + 2:
        return {"name": "autocorr", "pass": True, "note": "short"}
    mean = sum(data) / n
    var = sum((b - mean) ** 2 for b in data)
    worst = (0.0, 0)
    for lag in range(1, max_lag + 1):
        cov = sum((data[i] - mean) * (data[i + lag] - mean)
                  for i in range(n - lag))
        r = cov / var if var else 0.0
        if abs(r) > abs(worst[0]):
            worst = (r, lag)
    # Bonferroni over the max_lag lags: a single-lag 1% threshold would
    # false-positive ~max_lag times too often on a good RNG.
    p = min(1.0, 2 * max_lag * _normal_sf(abs(worst[0]) * math.sqrt(n)))
    return {"name": "autocorr", "worst_r": worst[0], "lag": worst[1],
            "p": p, "pass": p >= 0.01}


def t_min_entropy(samples):
    """SP800-90B simplest estimator: per-byte max-probability."""
    data = b"".join(samples)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    pmax = max(counts) / n if n else 1.0
    h = -math.log2(pmax) if pmax else 8.0
    return {"name": "min_entropy", "bits_per_byte": h,
            "pass": h >= 1.0}


TESTS = [t_duplicates, t_monobit, t_runs, t_longest_run, t_byte_chi2,
         t_serial_corr, t_lag_xor, t_counter, t_autocorr, t_min_entropy]


def analyze(samples):
    if not samples:
        raise SystemExit("no samples")
    if len({len(s) for s in samples}) != 1:
        raise SystemExit("samples have unequal lengths")
    results = [t(samples) for t in TESTS]
    return results


def report(label, samples):
    print(f"== {label}: {len(samples)} samples x {len(samples[0])} B")
    all_ok = True
    for r in analyze(samples):
        ok = r.get("pass", True)
        all_ok &= ok
        detail = ", ".join(f"{k}={v:.4g}" if isinstance(v, float) else f"{k}={v}"
                          for k, v in r.items() if k not in ("name", "pass"))
        print(f"  [{'PASS' if ok else 'FAIL'}] {r['name']:<12} {detail}")
    return all_ok


# ---------------------------------------------------------------- inputs
def load_file(path):
    text = open(path, "r", encoding="utf-8").read()
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return [bytes.fromhex(line.strip()) for line in text.splitlines()
                if line.strip()]
    if isinstance(obj, dict):
        for key in ("samples", "getrandom", "data", "blocks"):
            if key in obj:
                obj = obj[key]
                break
        else:  # first list value
            obj = next(v for v in obj.values() if isinstance(v, list))
    out = []
    for item in obj:
        if isinstance(item, str):
            out.append(bytes.fromhex(item))
        elif isinstance(item, list):
            out.append(bytes(item))
        else:
            raise SystemExit(f"unsupported sample type: {type(item)}")
    return out


def sim_samples(n, size=16):
    """Reference control: libtpms 0.9.2 in-process (no hardware)."""
    spec = importlib.util.spec_from_file_location(
        "a5", os.path.join(REPO, "tools/a5_diff.py"))
    a5 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(a5)
    r = a5.sim_send(build(0x144, b"\x00\x00"))  # TPM2_Startup(CLEAR)
    if not r or r[6:10] != b"\x00\x00\x00\x00":
        raise SystemExit("libtpms Startup failed")
    out = []
    for _ in range(n):
        resp = a5.sim_send(build(0x17B, size.to_bytes(2, "big")))
        if not resp or resp[6:10] != b"\x00\x00\x00\x00":
            raise SystemExit("libtpms GetRandom failed")
        got = int.from_bytes(resp[10:12], "big")
        out.append(resp[12:12 + got])
    return out


# ---------------------------------------------------------------- self-test
def selftest():
    n, k = 500, 16
    streams = {
        "true random": [secrets.token_bytes(k) for _ in range(n)],
        "counter": [i.to_bytes(k, "big") for i in range(n)],
        "hash chain": [hashlib.sha256(i.to_bytes(8, "big")).digest()[:k]
                       for i in range(n)],
        "repeated block": [b"\x00" * k for _ in range(n)],
        "low entropy": [bytes((i + j) % 4 for j in range(k))
                        for i in range(n)],
    }
    expect = {"true random": True, "counter": False, "hash chain": True,
              "repeated block": False, "low entropy": False}
    ok = True
    for label, samples in streams.items():
        res = analyze(samples)
        passed = all(r.get("pass", True) for r in res)
        good = passed == expect[label]
        ok &= good
        fired = [r["name"] for r in res if not r.get("pass", True)]
        print(f"[{'OK' if good else 'BAD'}] {label:<15} "
              f"expected={'pass' if expect[label] else 'flag'} "
              f"got={'pass' if passed else 'flag ' + ','.join(fired)}")
    print("selftest", "PASSED" if ok else "FAILED")
    return ok


def main(argv):
    args = argv[1:]
    if not args or "--selftest" in args:
        ok = selftest()
        return 0 if ok else 1
    if "--sim" in args:
        i = args.index("--sim")
        n = int(args[i + 1]) if len(args) > i + 1 else 1000
        ok = report("libtpms 0.9.2 GetRandom (reference)", sim_samples(n))
        return 0 if ok else 1
    if "--file" in args:
        i = args.index("--file")
        samples = load_file(args[i + 1])
        ok = report(args[i + 1], samples)
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
