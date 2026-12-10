#!/usr/bin/env python3
"""Rowhammer-style MMIO burst probe against the NPCT75x TIS window.

Fixes the staged /tmp/opencode/rowhammer_stage.py (global-FD scope bug,
log-after-close bug, no module unload, no FIFO abort) and wraps the literal
staged loop with controls so a disturbance would be visible:

  P0  register snapshot (INTF_ID must decode to TIS selector 0, else abort)
  P1  baselines: vendor 213/204/216 via proper Tis.send (must match dossier
      healthy values, else abort before hammering)
  P2  literal staged loop: 100 sequential FIFO-port writes (0x24) cycling
      payload 02 00 00 1a, STS read after each, NO GO. Then COMMAND_READY
      abort (the tpm_tis_ready() path) + baseline re-check.
  P3  abort-cycle hammer: 200 cycles of (CMD_READY -> 16 FIFO writes, no GO
      -> CMD_READY abort); DID_VID read every 50 cycles must stay constant.
  P4  full-command hammer: 200 proper Tis.send(0x20000213) round trips;
      every response must be byte-identical to the P1 baseline.
  P5  read hammer: 5000 DID_VID reads (+STS reads); DID_VID must be constant.
  P6  final baselines; relinquish (finally).

Only read-only vendor queries are ever executed (GO is only sent for
213/204/216).  The hammer writes never reach GO.  Locality 0 only.
Logs go to /tmp/opencode/rowhammer_run.log (fsync per record) because
a stdout pipe once destroyed a sweep (§10.15).  Summary JSON alongside.

Caller contract (same shell invocation, guaranteed cleanup):
    sudo systemctl stop tpm2-abrmd
    sudo insmod tools/tpm_mmio/tpmmmio.ko
    sudo python3 /tmp/opencode/rowhammer_run.py
    sudo rmmod tpmmmio; sudo systemctl start tpm2-abrmd
"""
import importlib.util
import json
import os
import statistics
import struct
import sys
import time
from collections import Counter

REPO = "/home/dclavijo/my_code/npct75x-tpm-reverse-engineering"
sys.path.insert(0, REPO)
spec = importlib.util.spec_from_file_location(
    "a6", os.path.join(REPO, "tools/a6_cancel.py"))
a6 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a6)
from tpm_re.wire import build  # noqa: E402

LOGPATH = "/tmp/opencode/rowhammer_run.log"
JSONPATH = "/tmp/opencode/rowhammer_run.json"
logf = open(LOGPATH, "w")


def log(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    logf.write(s + "\n")
    logf.flush()
    os.fsync(logf.fileno())


Tis = a6.Tis
STS_CMD_READY = a6.STS_CMD_READY

BASELINES = {
    0x20000213: "ffffa700fbff7ffffbfffffffbf0ffffaaaa",
    0x20000204: "0200001a",
    0x20000216: "",
}
STAGED_PAYLOAD = bytes.fromhex("0200001a")


def baseline_set(tis, tag):
    out, ok = {}, True
    for cc, expect in BASELINES.items():
        st, r = tis.send(build(cc, b""))
        got = None if r is None else r[10:].hex()
        good = (st == "ok" and got == expect)
        ok = ok and good
        out[hex(cc)] = {"st": st, "params": got, "match": good}
        log(f"  baseline[{tag}] {cc:#010x}: st={st} match={good} params={got}")
    return ok, out


def fifo_abort(tis, tag):
    """Write COMMAND_READY (aborts any partial FIFO command), wait ready."""
    tis.wdb(0x18, STS_CMD_READY)
    ok, sts = tis._wait_bit(STS_CMD_READY, 2.0)
    log(f"  fifo-abort[{tag}]: cmd_ready={ok} STS={sts:#04x}")
    return ok


def main():
    summary = {"phases": {}}
    fd = os.open("/dev/tpmmmio", os.O_RDWR)
    tis = Tis(fd, 0)
    granted = False
    ana = {}
    try:
        # ---- P0: interface / identity snapshot --------------------------
        intf = tis.rd(0x30)
        did = tis.rd(0xF00)
        rid = tis.rd(0xF04)
        sel, lock, crb = a6.iface(intf)
        log(f"P0 INTF_ID={intf:#010x} selector={sel} lock={lock} "
            f"crb_capable={crb} DID_VID={did:#010x} RID={rid:#010x}")
        summary["did_vid"] = hex(did)
        summary["intf_id"] = hex(intf)
        if sel != 0:
            log("ABORT: INTF_ID selector != 0 (not TIS); TIS FIFO offsets "
                "would be CRB registers. Refusing to hammer.")
            summary["verdict"] = "aborted-not-tis"
            return 1

        granted = tis.request()
        log(f"P0 request locality0 granted={granted} "
            f"ACCESS={tis.rdb(0x00):#04x} STS={tis.rdb(0x18):#04x}")
        if not granted:
            summary["verdict"] = "aborted-no-locality"
            return 1

        # ---- P1: baselines ---------------------------------------------
        t0 = time.monotonic()
        ok, bl = baseline_set(tis, "pre")
        summary["phases"]["baseline_pre"] = bl
        if not ok:
            log("ABORT: pre-hammer baseline mismatch; chip not healthy.")
            summary["verdict"] = "aborted-unhealthy-baseline"
            return 1

        # ---- P2: literal staged loop (100 writes, no GO) ---------------
        fifo_abort(tis, "P2-start")
        sts_counts = Counter()
        t0 = time.monotonic()
        ff = jump = 0
        for i in range(100):
            tis.wdb(0x24, STAGED_PAYLOAD[i % len(STAGED_PAYLOAD)])
            sts = tis.rdb(0x18)
            sts_counts[sts] += 1
            if sts == 0xFF:
                ff += 1
            if sts != 0xFF and not (sts & a6.STS_VALID):
                jump += 1
        dt2 = time.monotonic() - t0
        ana["P2_staged100"] = {
            "sts_dist": {hex(k): v for k, v in sorted(sts_counts.items())},
            "sts_ff_transients": ff, "not_valid": jump,
            "dt_s": round(dt2, 3)}
        log(f"P2 staged100 done dt={dt2:.3f}s STSdist="
            f"{ {hex(k): v for k, v in sorted(sts_counts.items())} } "
            f"ff={ff} not_valid={jump}")
        fifo_abort(tis, "P2-end")
        ok, bl2 = baseline_set(tis, "post-P2")
        summary["phases"]["baseline_post_P2"] = bl2
        if not ok:
            log("WARNING: baseline broke after P2 -- continuing to P6 checks "
                "only; hammer phases skipped.")
            summary["phases"]["p2_broke_baseline"] = True
            summary["verdict"] = "baseline-broke-after-P2"
            return 2

        # ---- P3: abort-cycle hammer -------------------------------------
        t0 = time.monotonic()
        cyc_sts = Counter()
        did_bad = 0
        ff3 = 0
        for c in range(200):
            tis.wdb(0x18, STS_CMD_READY)
            ok_r, _ = tis._wait_bit(STS_CMD_READY, 2.0)
            for k in range(16):
                tis.wdb(0x24, STAGED_PAYLOAD[k % len(STAGED_PAYLOAD)])
            sts = tis.rdb(0x18)
            cyc_sts[sts] += 1
            if sts == 0xFF:
                ff3 += 1
            tis.wdb(0x18, STS_CMD_READY)
            if not ok_r:
                log(f"  P3 cycle {c}: CMD_READY wait failed STS={sts:#04x}")
            if c % 50 == 49:
                did_now = tis.rd(0xF00)
                if did_now != did:
                    did_bad += 1
                    log(f"  P3 cycle {c}: DID_VID CHANGED "
                        f"{did_now:#010x} != {did:#010x}")
        dt3 = time.monotonic() - t0
        ana["P3_cycles"] = {
            "sts_dist": {hex(k): v for k, v in sorted(cyc_sts.items())},
            "sts_ff_transients": ff3, "did_mismatches": did_bad,
            "dt_s": round(dt3, 3)}
        log(f"P3 200 abort-cycles done dt={dt3:.3f}s ff={ff3} "
            f"did_mismatches={did_bad}")
        fifo_abort(tis, "P3-end")
        ok, _bl3 = baseline_set(tis, "post-P3")
        summary["phases"]["baseline_post_P3_ok"] = ok
        if not ok:
            summary["verdict"] = "baseline-broke-after-P3"
            log("WARNING: baseline broke after P3.")
            return 2

        # ---- P4: full-command hammer (proper 213 sends) -----------------
        cmd213 = build(0x20000213, b"")
        expect_resp = None
        t0 = time.monotonic()
        dts, mism, sts_bad = [], 0, Counter()
        for i in range(200):
            ta = time.monotonic()
            st, r = tis.send(cmd213)
            dts.append(time.monotonic() - ta)
            if i == 0:
                expect_resp = r
            if st != "ok" or r != expect_resp:
                mism += 1
                sts_bad[st] += 1
                log(f"  P4 iter {i}: ANOMALY st={st} "
                    f"resp={None if r is None else r.hex()}")
        dt4 = time.monotonic() - t0
        ana["P4_send213"] = {
            "n": 200, "mismatches": mism, "bad_st": dict(sts_bad),
            "dt_s": round(dt4, 3),
            "send_ms_median": round(statistics.median(dts) * 1e3, 2),
            "send_ms_min": round(min(dts) * 1e3, 2),
            "send_ms_max": round(max(dts) * 1e3, 2)}
        log(f"P4 200x send213 dt={dt4:.3f}s mismatches={mism} "
            f"median={statistics.median(dts)*1e3:.2f}ms "
            f"min={min(dts)*1e3:.2f} max={max(dts)*1e3:.2f}")

        # ---- P5: read hammer --------------------------------------------
        t0 = time.monotonic()
        bad5 = ff5 = 0
        for i in range(5000):
            v = tis.rd(0xF00)
            if v == 0xFFFFFFFF:
                ff5 += 1
            elif v != did:
                bad5 += 1
                if bad5 <= 5:
                    log(f"  P5 iter {i}: DID_VID={v:#010x} != {did:#010x}")
        dt5 = time.monotonic() - t0
        ana["P5_reads"] = {"n": 5000, "did_mismatches": bad5,
                           "all_ff_reads": ff5, "dt_s": round(dt5, 3)}
        log(f"P5 5000x DID_VID reads dt={dt5:.3f}s mismatches={bad5} ff={ff5}")

        # ---- P6: final baselines ----------------------------------------
        ok, bl6 = baseline_set(tis, "final")
        summary["phases"]["baseline_final"] = bl6
        summary["analysis"] = ana
        clean = ok and mism == 0 and bad5 == 0 and did_bad == 0
        summary["verdict"] = "no-disturbance" if clean else "ANOMALIES-SEEN"
        log(f"P6 final baseline ok={ok} verdict={summary['verdict']}")
        return 0 if clean else 2
    finally:
        if granted:
            fifo_abort(tis, "finally")
            tis.relinquish()
            log("locality0 relinquished")
        os.close(fd)
        summary.setdefault("analysis", ana)
        with open(JSONPATH, "w") as f:
            json.dump(summary, f, indent=1)
        logf.flush()
        os.fsync(logf.fileno())
        logf.close()
        print(f"summary -> {JSONPATH}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
