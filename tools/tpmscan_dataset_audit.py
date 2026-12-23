#!/usr/bin/env python3
"""Offline audit of the TPMScan dataset (crocs-muni/tpmscan-dataset).

Recomputes ECC nonces from the recorded signatures and private keys and
checks two things per (firmware version, algorithm, curve):

  * static nonce bias - fraction of nonces with the top bit set, and the
    minimum observed bit length.  A correct implementation is uniform
    (~50% top bit, bit length spread over the top few bits);
  * timing dependence - Pearson correlation between the signing duration
    and the nonce's most significant 32 bits, plus median duration for
    top-bit 1 vs 0.

See tools/ecschnorr_nonce_lattice.py (§10.112) for the deeper per-bit profile
and the HNP lattice exploitability test that follow up on the top-bit finding
this tool reports for 7.2.2.0 ECSCHNORR.

Formulas (TPMScan paper, from the TPM 2.0 spec):
  ECDSA      k = s^-1 (e + r x) mod n
  ECSCHNORR  k = s - r x mod n

Usage:
  python3 tools/tpmscan_dataset_audit.py [DATASET_ROOT]
Default root: ~/code/tpmscan-artifact/tpmscan-dataset
Only CSV files whose signature/private-key columns are present are used.
"""
import csv
import glob
import math
import os
import statistics
import sys

NIST_P256 = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
NIST_P384 = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973", 16)
CURVES = {0x0003: ("P256", NIST_P256), 0x0004: ("P384", NIST_P384)}
ALGS = {0x0018: "ECDSA", 0x001C: "ECSCHNORR"}
DEFAULT_ROOT = os.path.expanduser("~/code/tpmscan-artifact/tpmscan-dataset")


def corr(a, b):
    if len(a) < 3:
        return 0.0
    ma, mb = statistics.fmean(a), statistics.fmean(b)
    num = sum((x - ma) * (y - mb) for x, y in zip(a, b))
    den = math.sqrt(sum((x - ma) ** 2 for x in a) * sum((y - mb) ** 2 for y in b))
    return num / den if den else 0.0


def analyze_file(path, n):
    ks, durs = [], []
    for row in csv.DictReader(open(path)):
        try:
            e = int(row["digest"], 16)
            r = int(row["signature_r"], 16)
            s = int(row["signature_s"], 16)
            x = int(row["private_key"], 16)
            dur = float(row["duration"])
        except (KeyError, ValueError):
            continue
        if s == 0 or not 1 < x < n:
            continue
        alg = int(path.rsplit("_", 1)[1][:-4], 16)
        k = ((e + r * x) % n) * pow(s, -1, n) % n if alg == 0x18 else (s - r * x) % n
        if 1 <= k < n:
            ks.append(k)
            durs.append(dur)
    return ks, durs


def main(argv):
    root = argv[1] if len(argv) > 1 else DEFAULT_ROOT
    if not os.path.isdir(root):
        print(f"dataset not found: {root}")
        return 2
    print(f"{'vendor/version':<18}{'alg':<11}{'curve':<6}{'n':>5} {'MSB1':>9} "
          f"{'min bits':>9} {'dup k':>6} {'dur med ms':>10} {'corr':>7} "
          f"{'dur m1/m0 ms':>18}")
    for vendor in sorted(os.listdir(root)):
        vroot = os.path.join(root, vendor)
        if not os.path.isdir(vroot):
            continue
        for ver in sorted(os.listdir(vroot)):
            vdir = os.path.join(vroot, ver)
            if not os.path.isdir(vdir):
                continue
            machines = sorted(os.listdir(vdir))
            if not machines:
                continue
            det = os.path.join(vdir, machines[0], "detail")
            if not os.path.isdir(det):
                continue
            for path in sorted(glob.glob(os.path.join(det, "Cryptoops_Sign:ECC_*.csv"))):
                parts = os.path.basename(path)[:-4].split("_")
                curve, alg = int(parts[-2], 16), int(parts[-1], 16)
                if curve not in CURVES or alg not in ALGS:
                    continue
                cname, n = CURVES[curve]
                ks, durs = analyze_file(path, n)
                if len(ks) < 50:
                    continue
                bits = n.bit_length()
                msb1 = sum(1 for k in ks if k >> (bits - 1))
                hi = [d for k, d in zip(ks, durs) if k >> (bits - 1)]
                lo = [d for k, d in zip(ks, durs) if not k >> (bits - 1)]
                c = corr([k >> (bits - 32) for k in ks], durs)
                m1 = statistics.median(hi) * 1e3 if hi else float("nan")
                m0 = statistics.median(lo) * 1e3 if lo else float("nan")
                print(f"{vendor + '/' + ver:<18}{ALGS[alg]:<11}{cname:<6}{len(ks):>5} "
                      f"{msb1:>5}/{len(ks):<3} "
                      f"{min(k.bit_length() for k in ks):>9} "
                      f"{len(ks) - len(set(ks)):>6} "
                      f"{statistics.median(durs) * 1e3:>10.3f} {c:>+7.3f} "
                      f"{m1:>8.3f}/{m0:<8.3f}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
