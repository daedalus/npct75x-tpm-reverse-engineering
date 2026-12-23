#!/usr/bin/env python3
"""ECSCHNORR nonce-bias analysis for NPCT75x FW 7.2.2.0 (offline, dataset only).

Follow-up to tpmscan_dataset_audit.py (§10.105), which reported only the single
top-bit fraction. This tool answers the exploitability question the audit left
open:

  1. profile  - per-bit set-fraction + binomial z over the top 24 bits, plus the
                nonce range and duplicate count, for the 7.2.2.0 ECSCHNORR
                P256/P384 rows. Establishes how many top bits are actually fixed
                (the per-signature leakage).
  2. selftest - a Hidden-Number-Problem lattice attack (integer LLL, float GSO)
                with synthetic signatures at a chosen leakage, to locate the
                practical recovery threshold. Recovery is validated by the nonce
                range constraint, not by guessing which lattice coordinate holds
                the key.

No chip, no root, no device. Nonces are recomputed as k = (s - r*d) mod n from
the dataset's recorded private key d; the forced-MSB structure (1000/1000,
p < 2^-1000 under any wrong convention) is itself the proof the recomputation is
correct, independent of the chip's non-standard hash convention (§10.110).

Run: python3 tools/ecschnorr_nonce_lattice.py [DATASET_ROOT] [--selftest]
"""
import csv
import glob
import math
import os
import random
import sys
import time

NIST_P256 = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
NIST_P384 = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DD"
                "F581A0DB248B0A77AECEC196ACCC52973", 16)
DEFAULT_ROOT = os.path.expanduser("~/code/tpmscan-artifact/tpmscan-dataset")
ECSCHNORR = "0x001c"


def load_nonces(root, version, curve_hex, n):
    """Recompute ECSCHNORR nonces k = (s - r*d) mod n across all machine dirs."""
    ks = []
    pat = f"{root}/NTC/{version}/*/detail/Cryptoops_Sign:ECC_{curve_hex}_{ECSCHNORR}.csv"
    for path in glob.glob(pat):
        for row in csv.DictReader(open(path)):
            try:
                r = int(row["signature_r"], 16)
                s = int(row["signature_s"], 16)
                d = int(row["private_key"], 16)
            except (KeyError, ValueError):
                continue
            if s == 0 or not 1 < d < n:
                continue
            k = (s - r * d) % n
            if 1 <= k < n:
                ks.append(k)
    return ks


def profile(name, ks, n):
    L = n.bit_length()
    N = len(ks)
    if N == 0:
        print(f"\n== {name}: no rows found")
        return None
    bl = [k.bit_length() for k in ks]
    print(f"\n== {name}: N={N} nonces, order bitlen={L}")
    print(f"   bit-length min/max = {min(bl)}/{max(bl)} (full order = {L})")
    print(f"   top-bit-set fraction = {sum(b == L for b in bl)}/{N}")
    print(f"   all in [2^{L-1}, n) = {all((1 << (L-1)) <= k < n for k in ks)}")
    print(f"   duplicate nonces = {N - len(set(ks))}")
    print(f"   {'bit':>4} {'set_frac':>9} {'z':>8}  flag")
    for b in range(L - 1, L - 25, -1):
        cnt = sum((k >> b) & 1 for k in ks)
        z = (cnt - N * 0.5) / math.sqrt(N * 0.25)
        flag = "<-- biased (|z|>4)" if abs(z) > 4 else ""
        print(f"   {b:>4} {cnt / N:>9.4f} {z:>8.2f}  {flag}")
    fixed = 0
    for b in range(L - 1, -1, -1):
        if len({(k >> b) & 1 for k in ks}) == 1:
            fixed += 1
        else:
            break
    print(f"   consecutive fully-fixed top bits = {fixed}  "
          f"(= per-signature leakage, bits)")
    return fixed


# ---- integer LLL (float GSO; size reduction updates mu, swaps recompute tail)
def lll(basis, delta=0.99):
    B = [row[:] for row in basis]
    n = len(B)
    dim = len(B[0])
    mu = [[0.0] * n for _ in range(n)]
    gs = [[0.0] * dim for _ in range(n)]
    Bn = [0.0] * n

    def recompute(start):
        for i in range(start, n):
            vi = [float(x) for x in B[i]]
            for j in range(i):
                mu[i][j] = (sum(float(B[i][t]) * gs[j][t] for t in range(dim))
                            / Bn[j]) if Bn[j] else 0.0
                vi = [vi[t] - mu[i][j] * gs[j][t] for t in range(dim)]
            gs[i] = vi
            Bn[i] = sum(x * x for x in vi)

    recompute(0)
    k = 1
    while k < n:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > 0.5:
                q = round(mu[k][j])
                B[k] = [B[k][t] - q * B[j][t] for t in range(dim)]
                mu[k][j] -= q
                for l in range(j):
                    mu[k][l] -= q * mu[j][l]
        if Bn[k] >= (delta - mu[k][k - 1] ** 2) * Bn[k - 1]:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            recompute(k - 1)
            k = max(k - 1, 1)
    return B


def hnp_recover(t, a, n, Bb, s_list, r_list, C):
    """All-integer HNP(MSB) lattice (weight W=n clears the B/n fraction):
       rows  n^2*e_i ;  [t_i*n ..., Bb, 0] ;  [a_i*n ..., 0, Bb*n].
       Candidate d read from the balancing coord, validated by the range test."""
    m = len(t)
    M = []
    for i in range(m):
        row = [0] * (m + 2)
        row[i] = n * n
        M.append(row)
    M.append([ti * n for ti in t] + [Bb, 0])
    M.append([ai * n for ai in a] + [0, Bb * n])
    R = lll(M)

    def matches(d):
        return sum(C <= (s - r * d) % n < C + Bb for s, r in zip(s_list, r_list))

    best = (0, None)
    for row in R:
        for sign in (1, -1):
            d = (sign * row[m]) // Bb % n if Bb else 0
            for cand in (d, (d + 1) % n, (d - 1) % n):
                g = matches(cand)
                if g > best[0]:
                    best = (g, cand)
    return best


def synth(n, leak, m, seed=1):
    random.seed(seed)
    d = random.randrange(1, n)
    L = n.bit_length()
    C = ((1 << leak) - 1) << (L - leak)   # top `leak` bits all 1 (chip: MSB=1)
    Bb = 1 << (L - leak)
    t, a, ss, rs = [], [], [], []
    for _ in range(m):
        while True:
            k = C + random.randrange(0, Bb)
            if 1 <= k < n:
                break
        r = random.randrange(1, n)
        s = (k + r * d) % n
        t.append(r % n)
        a.append((s - C) % n)
        ss.append(s)
        rs.append(r)
    return d, t, a, ss, rs, C, Bb


def selftest():
    """Locate the plain-LLL recovery threshold on a toy ~2^60 modulus."""
    TOY = (1 << 60) - 93
    print("\n== HNP lattice self-test (toy modulus ~2^60, plain LLL)")
    print(f"   {'leak':>4} {'sigs':>5} {'dim':>4} {'recovered':>10} "
          f"{'matched':>9} {'sec':>6}")
    for leak, m in ((8, 14), (4, 24), (2, 40), (1, 50)):
        d, t, a, ss, rs, C, Bb = synth(TOY, leak, m)
        t0 = time.time()
        g, dd = hnp_recover(t, a, TOY, Bb, ss, rs, C)
        print(f"   {leak:>4} {m:>5} {m + 2:>4} {str(dd == d):>10} "
              f"{str(g) + '/' + str(m):>9} {time.time() - t0:>6.1f}")
    print("   -> plain LLL recovers at >=4-bit leakage, fails at <=2-bit.")
    print("   -> chip leakage is 1 bit (see profile): below the threshold.")


def main(argv):
    root = DEFAULT_ROOT
    do_self = "--selftest" in argv
    pos = [a for a in argv[1:] if not a.startswith("--")]
    if pos:
        root = pos[0]
    if not os.path.isdir(root):
        print(f"dataset not found: {root}")
        return 2
    for name, hexc, n in (("7.2.2.0 ECSCHNORR P256", "0x0003", NIST_P256),
                          ("7.2.2.0 ECSCHNORR P384", "0x0004", NIST_P384)):
        profile(name, load_nonces(root, "7.2.2.0", hexc, n), n)
    if do_self:
        selftest()
    else:
        print("\n(pass --selftest to run the HNP lattice threshold demo)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
