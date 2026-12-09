#!/usr/bin/env python3
"""Sliding-window XOR differential across every available firmware stream.

Wraps the checks in ``fw_slide_xor.py`` and applies them to all five extracted
NPCT75x ciphertext streams: 7.2.0.2, 7.2.2.0 and the three 7.2.5.1 upgrade
paths.  For each unordered pair it slides two equal-length windows at every
candidate lag and reports byte-equality statistics, plus the longest exact
shared byte run.  The HP 7.2.5.1 streams are a new key-bearing artifact, so
this extends (rather than merely repeats) the previously exhausted two-stream
sweep.  Entirely offline; no TPM access.

Usage:
    python3 tools/fw_slide_all.py [--window 512] [--top-lags 200] [--outdir DIR]
"""

from __future__ import annotations

import argparse
import itertools
import math
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fw_slide_xor import (  # noqa: E402
    equality_counts,
    load_stream,
    longest_common_substring,
    scan_lag,
    window_stats,
)

ROOT = Path(__file__).resolve().parent.parent
FW = ROOT / "out" / "firmware"
# The Lenovo ``npct75x_fw_*.bin`` files are raw DevCap firmware (nonce, BE
# length, ciphertext, tag).  Feeding them directly recreates the known fake
# equality spike from identical BE length fields (HYPOTHESES row 116), so load
# the original containers through fw_slide_xor.load_stream to strip framing.
LENOVO_STREAMS = {
    "7.2.0.2": FW / "NuvotonTpmDevCap_7.2.0.2.BIN",
    "7.2.2.0": FW / "NuvotonTpmDevCap.BIN",
}
# HP streams are already pure ciphertext extracted by tools/fw_hp7251.py.
HP_STREAMS = {
    "7.2.5.1_s1": FW / "npct75x_fw_7.2.5.1_sec1.bin",
    "7.2.5.1_s2": FW / "npct75x_fw_7.2.5.1_sec2.bin",
    "7.2.5.1_s4": FW / "npct75x_fw_7.2.5.1_sec4.bin",
}
# Guard against accidentally reintroducing the framing artifact: these are the
# pure-ciphertext lengths produced by fw_slide_xor.load_stream(raw=False).
EXPECTED_LENOVO_LEN = {"7.2.0.2": 233472, "7.2.2.0": 225280}


def load_streams() -> dict[str, np.ndarray]:
    out = {}
    for name, path in LENOVO_STREAMS.items():
        if not path.is_file():
            raise SystemExit(f"missing DevCap container: {path}")
        out[name] = load_stream(path)  # raw=False strips nonce/length/tag
        expected = EXPECTED_LENOVO_LEN[name]
        if len(out[name]) != expected:
            raise SystemExit(
                f"{path}: stripped stream {len(out[name])} bytes, "
                f"expected {expected}; framing artifact would invalidate results"
            )
    for name, path in HP_STREAMS.items():
        if not path.is_file():
            raise SystemExit(f"missing HP stream: {path}")
        out[name] = np.frombuffer(path.read_bytes(), dtype=np.uint8)
    return out


def analyze(a: np.ndarray, b: np.ndarray, *, window: int,
            top_lags: int) -> tuple[dict, str]:
    p = 1.0 / 256.0
    matches = equality_counts(a, b)
    min_overlap = max(window * 8, 4096)
    lo, hi = -(len(b) - min_overlap), len(a) - min_overlap
    lags = np.arange(lo, hi + 1)
    overlap = np.where(lags >= 0,
                       np.minimum(len(a) - lags, len(b)),
                       np.minimum(len(a), len(b) + lags))
    counts = matches[lags % len(matches)]
    zero_frac = counts / overlap
    zscore = (counts - overlap * p) / np.sqrt(overlap * p * (1 - p))

    cand = {int(d) for d in lags[np.argsort(-zscore)[:top_lags]]}
    cand.add(0)
    results = []
    for d in sorted(cand):
        for i, j, zeros, s in scan_lag(a, b, d, window, top_k=3):
            results.append((i, j, d, zeros, s))
    results.sort(key=lambda r: -r[3])
    best = results[:40]

    lcs_len, lcs_i, lcs_j = longest_common_substring(a, b)
    best_i, best_j, best_d, best_zeros, best_stats = best[0]
    metrics = {
        "z_mean": float(zscore.mean()),
        "z_std": float(zscore.std()),
        "z_max": float(zscore.max()),
        "zero_frac_min": min(r[4]["zero_frac"] for r in results),
        "zero_frac_max": max(r[4]["zero_frac"] for r in results),
        "best_zeros": best_zeros,
        "best_d": best_d,
        "best_i": best_i,
        "best_j": best_j,
        "lcs": lcs_len,
    }
    lines = [
        "=" * 82,
        f"A={len(a)} bytes  B={len(b)} bytes  window W={window}",
        f"lags available: {len(lags):,} ({lo}..{hi}), min overlap {min_overlap}",
        f"candidate lags scanned: {len(cand)} (top |z| of total equality + lag 0)",
        f"total-equality z: mean={metrics['z_mean']:.3f} "
        f"std={metrics['z_std']:.3f} max={metrics['z_max']:.3f}",
        f"window XOR-zero fraction: min={metrics['zero_frac_min']:.6f} "
        f"max={metrics['zero_frac_max']:.6f} (random {p:.6f})",
        f"longest exact shared byte run: {lcs_len} "
        f"(A+{lcs_i}, B+{lcs_j}); random expectation "
        f"~{math.log(len(a) * len(b), 256):.2f} bytes",
        "",
        "Top (i, j) window pairs by XOR-zero count:",
        "  i=A start  j=B start  d=j-i  zeros/W  entropy  IC  run  distinct",
    ]
    for i, j, d, zeros, s in best:
        lines.append(
            f"  i={i:7d} j={j:7d} d={d:+8d} zeros={zeros:4d}/{window} "
            f"entropy={s['entropy']:.4f} zero_frac={s['zero_frac']:.4f} "
            f"ic={s['ic']:.4f} run={s['longest_run']:3d} "
            f"distinct={s['distinct']:3d}"
        )
    return metrics, "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--window", type=int, default=512)
    ap.add_argument("--top-lags", type=int, default=200)
    ap.add_argument("--outdir", type=Path,
                    default=FW / "analysis" / "slide_all")
    args = ap.parse_args()
    args.outdir.mkdir(parents=True, exist_ok=True)

    streams = load_streams()
    rows = []
    for (name_a, a), (name_b, b) in itertools.combinations(streams.items(), 2):
        metrics, text = analyze(a, b, window=args.window,
                                top_lags=args.top_lags)
        pair = f"{name_a}_vs_{name_b}"
        (args.outdir / f"slide_{pair}.txt").write_text(text)
        rows.append((pair, metrics))
        print(f"{pair}: best {metrics['best_zeros']}/{args.window} zeros "
              f"at d={metrics['best_d']:+d}, zmax={metrics['z_max']:.2f}, "
              f"LCS={metrics['lcs']}")

    summary = [
        "=" * 82,
        f"streams={len(streams)} pairs={len(rows)} window={args.window} "
        f"top_lags={args.top_lags}",
        "pair  best_zeros/W  best_lag  z_mean  z_std  z_max  "
        "zero_frac_max  longest_shared_run",
    ]
    for pair, m in sorted(rows,
                          key=lambda r: -r[1]["zero_frac_max"]):
        summary.append(
            f"{pair:26s} {m['best_zeros']:4d}/{args.window} "
            f"d={m['best_d']:+8d} zmean={m['z_mean']:7.3f} "
            f"zstd={m['z_std']:6.3f} zmax={m['z_max']:6.3f} "
            f"fracmax={m['zero_frac_max']:.6f} lcs={m['lcs']:3d}"
        )
    (args.outdir / "summary.txt").write_text("\n".join(summary) + "\n")
    print("\n".join(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
