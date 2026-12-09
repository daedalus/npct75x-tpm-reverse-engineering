"""Command-line interface for the TPM reverse-engineering toolkit."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import (
    acpi,
    caps,
    carve,
    device,
    firmware,
    frames,
    hostmem,
    probe,
    sigrok,
    tables,
    vendor_probe,
)
from .transport import DeviceTransport, TransportError
from .wire import (
    WireError,
    build,
    decode_rc,
    hexdump,
    parse_hex,
    parse_response,
    password_auth,
    u16,
    u32,
)

# Commands that cannot change TPM state.  Everything else needs --allow-write.
READ_ONLY_CC = {
    0x0000014C,  # GetTime
    0x0000014E,  # NV_Read
    0x00000169,  # NV_ReadPublic
    0x00000173,  # ReadPublic
    0x00000178,  # ECC_Parameters
    0x0000017A,  # GetCapability
    0x0000017B,  # GetRandom
    0x0000017C,  # GetTestResult
    0x0000017D,  # Hash
    0x0000017E,  # PCR_Read
    0x00000181,  # ReadClock
    0x00000189,  # PolicyGetDigest
    0x0000018A,  # TestParms
}

WRITE_FAMILIES = (
    (0x00000141, "FieldUpgradeData"),
    (0x0000012F, "FieldUpgradeStart"),
    (0x00000126, "Clear"),
    (0x00000127, "ClearControl"),
    (0x0000012A, "NV_DefineSpace"),
    (0x00000122, "NV_UndefineSpace"),
    (0x00000137, "NV_Write"),
    (0x0000014F, "NV_ReadLock"),
    (0x00000138, "NV_WriteLock"),
    (0x00000120, "EvictControl"),
    (0x00000129, "HierarchyChangeAuth"),
)


def _json_print(payload) -> None:
    print(json.dumps(payload, indent=2))


def _parse_indices(spec: str) -> list[int]:
    out: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            low, high = part.split("-", 1)
            out.extend(range(int(low, 0), int(high, 0) + 1))
        else:
            out.append(int(part, 0))
    return out


def _bank_alg(name: str) -> int:
    for alg, alg_name in tables.ALG_NAMES.items():
        if alg_name.lower() == name.lower():
            return alg
    raise SystemExit(f"unknown bank {name!r}; try sha1, sha256, sha384, sha512")


# --------------------------------------------------------------------------
# subcommands
# --------------------------------------------------------------------------

def cmd_probe(args) -> int:
    with DeviceTransport(args.tcti) as transport:
        dossier = probe.collect(transport, include_vendor=args.vendor)
    if args.json or not args.out:
        _json_print(dossier)
    if args.out:
        json_path, md_path = probe.write(dossier, Path(args.out))
        print(f"wrote {json_path}", file=sys.stderr)
        print(f"wrote {md_path}", file=sys.stderr)
        print(probe.render_markdown(dossier))
    return 0


def cmd_props(args) -> int:
    with DeviceTransport(args.tcti) as transport:
        props = caps.properties(transport)
    selected = {}
    if args.fixed or not args.variable:
        selected.update({f"fixed.0x{k:03X}": (k, v) for k, v in sorted(props.fixed.items())})
    if args.variable:
        selected.update({f"variable.0x{k:03X}": (k, v) for k, v in sorted(props.variable.items())})
    for label, (prop, value) in selected.items():
        print(f"{label} {caps.property_name(prop):<24} "
              f"0x{value:08X}  {caps.format_property(prop, value)}")
    return 0


def cmd_caps(args) -> int:
    with DeviceTransport(args.tcti) as transport:
        props = caps.properties(transport)
        algs = caps.algs(transport)
        banks = caps.pcr_banks(transport)
        commands = caps.commands(transport)
        curves = caps.ecc_curves(transport)
    if args.json:
        _json_print({
            "algorithms": algs,
            "pcr_banks": banks,
            "commands": commands,
            "ecc_curves": curves,
            "properties": {
                "fixed": {f"0x{k:03X}": v for k, v in props.fixed.items()},
                "variable": {f"0x{k:03X}": v for k, v in props.variable.items()},
            },
        })
        return 0
    print(f"algorithms: {len(algs)}")
    for alg in algs:
        kinds = [k for k in ("asymmetric", "symmetric", "hash", "object",
                             "signing", "encrypting", "method") if alg[k]]
        print(f"  0x{alg['alg']:04X} {alg['name']:<12} {','.join(kinds)}")
    print(f"pcr banks: {len(banks)}")
    for bank in banks:
        print(f"  {bank['name']:<8} indices={bank['indices']}")
    vendor_count = sum(1 for entry in commands if entry["vendor"])
    print(f"commands advertised: {len(commands)} ({vendor_count} vendor)")
    for entry in commands[: args.limit]:
        mark = " vendor" if entry["vendor"] else ""
        print(f"  0x{entry['cc']:08X} {entry['name']:<28} "
              f"attrs=0x{entry['attributes']:08X}{mark}")
    if len(commands) > args.limit:
        print(f"  ... {len(commands) - args.limit} more (use --limit)")
    if vendor_count:
        names = ", ".join(f"0x{c['cc']:08X}" for c in commands if c["vendor"])
        print(f"vendor command codes: {names}")
    print(f"ecc curves: {len(curves)}")
    for curve in curves:
        print(f"  0x{curve:04X}")
    return 0


def cmd_vendor(args) -> int:
    if args.sample is not None:
        with DeviceTransport(args.tcti) as transport:
            samples = vendor_probe.sample_property(
                transport, prop=args.sample, count=args.count,
                interval_s=args.interval)
        if args.json:
            _json_print(samples)
            return 0
        for row in samples:
            print(f"  sample {row['sample']:2d}: prop={row['property']} "
                  f"value={row['value_hex']} ({row['value']}) "
                  f"time={row['time_ms']} clock={row['clock_ms']}")
        return 0
    with DeviceTransport(args.tcti) as transport:
        props = caps.vendor_properties(transport, start=args.start)
    if args.json:
        _json_print(props)
        return 0
    if not props:
        print("no vendor properties in the probed range")
        return 0
    print(f"vendor properties: {len(props)}")
    for entry in props:
        print(f"  0x{entry['property']:08X}  raw=0x{entry['value']:08X}  "
              f"({entry['value']})")
    return 0


def cmd_raw(args) -> int:
    if args.command:
        command = parse_hex(args.command)
    elif args.password:
        if not args.handles:
            print("--password needs --handles (the handle area is not "
                  "inferable from a single body blob)", file=sys.stderr)
            return 2
        command = build(
            int(args.cc, 0),
            parse_hex(args.body) if args.body else b"",
            handles=parse_hex(args.handles),
            auth_area=password_auth(),
        )
    else:
        command = build(
            int(args.cc, 0),
            parse_hex(args.body) if args.body else b"",
            handles=parse_hex(args.handles) if args.handles else b"",
        )
    cc = int.from_bytes(command[6:10], "big")
    if not args.allow_write and cc not in READ_ONLY_CC:
        warnings = [name for code, name in WRITE_FAMILIES if code == cc]
        print(
            f"refusing to send 0x{cc:08X} ({tables.describe_cc(cc)}): not in the "
            f"read-only allowlist. State-changing command families include "
            f"{', '.join(name for _, name in WRITE_FAMILIES)}. "
            f"Pass --allow-write to override.",
            file=sys.stderr,
        )
        if warnings:
            print(f"this exact code is {warnings[0]}", file=sys.stderr)
        return 2
    with DeviceTransport(args.tcti) as transport:
        response = transport.transceive(command)
    print(f">>> {command.hex()}")
    print(hexdump(command))
    print(f"<<< {response.describe()}")
    print(hexdump(response.raw))
    if response.params:
        print("--- params ---")
        print(hexdump(response.params))
    if args.json:
        _json_print({
            "command": command.hex(),
            "response": response.raw.hex(),
            "rc": f"0x{response.rc:03X}",
            "rc_name": decode_rc(response.rc),
            "params": response.params.hex(),
        })
    return 0 if response.ok else 1


def cmd_pcrs(args) -> int:
    algs = [_bank_alg(args.bank)]
    indices = _parse_indices(args.indices)
    with DeviceTransport(args.tcti) as transport:
        result = device.pcr_read(transport, algs, indices)
    print(f"update counter: {result['counter']}")
    if result["counter_changed"]:
        print("warning: PCRs changed between PCR_Read calls; values span "
              "more than one update counter", file=sys.stderr)
    for entry in result["pcrs"]:
        name = tables.ALG_NAMES.get(entry["alg"], f"0x{entry['alg']:04X}")
        print(f"  {name.lower()}[{entry['pcr']:2d}] {entry['digest'].hex()}")
    for alg, missing in result["missing"].items():
        name = tables.ALG_NAMES.get(alg, f"0x{alg:04X}")
        print(f"  {name.lower()}: not returned by the TPM: {missing}")
    if args.eventlog:
        path = Path(args.eventlog)
        events = device.parse_event_log(path.read_bytes())
        for event in events:
            print(
                f"  [{event.get('pcr')}] {event.get('type_name')} "
                f"agile={event.get('agile')} size={event.get('event_size')}"
            )
            if event.get("event_text"):
                print(f"      {event['event_text'][:120]!r}")
    return 0


def cmd_nv(args) -> int:
    with DeviceTransport(args.tcti) as transport:
        if args.index is None:
            for index in device.nv_indices(transport):
                public = device.nv_read_public(transport, index)
                print(f"0x{index:08X} size={public.data_size} "
                      f"attrs={','.join(public.to_dict()['attribute_flags'])}")
            return 0
        index = int(args.index, 0)
        public = device.nv_read_public(transport, index)
        print(json.dumps(public.to_dict(), indent=2))

        if args.bruteforce:
            if not args.allow_da:
                print(
                    f"refusing to brute-force NV auth on 0x{index:08X}: each "
                    "wrong guess increments the dictionary-attack lockout "
                    "counter and can lock the TPM. Pass --allow-da to proceed.",
                    file=sys.stderr,
                )
                return 2
            wordlist = (vendor_probe.load_wordlist(args.bruteforce)
                        if args.bruteforce != "-"
                        else vendor_probe.DEFAULT_NV_WORDLIST)
            result = vendor_probe.brute_force_nv_auth(
                transport, index, size=args.head, wordlist=wordlist)
            print(f"brute force: tried {result.tried} password(s)")
            if result.locked_out:
                print("  TPM entered LOCKOUT; stop and let the DA counter cool",
                      file=sys.stderr)
                return 1
            if result.found is None:
                print("  no password in the wordlist matched")
                return 1
            print(f"  match: {result.found!r}")
            print(hexdump(result.data[: args.head] if result.data else b""))
            return 0

        if args.password is not None:
            pw = parse_hex(args.password) if args.password else b""
            size = public.data_size if args.head <= 0 else min(args.head, public.data_size)
            if pw:
                # A non-empty password is one wordlist entry; still a DA
                # hazard on a non-NO_DA index, so honour --allow-da.
                if device.nv_read_hazard(public) and not args.allow_da:
                    print(f"refusing: {device.nv_read_hazard(public)} "
                          "(pass --allow-da to try this password)", file=sys.stderr)
                    return 2
                result = vendor_probe.brute_force_nv_auth(
                    transport, index, size=size, wordlist=(pw,))
                if result.found is None:
                    print("password rejected", file=sys.stderr)
                    return 1
                data = result.data or b""
            else:
                data = device.nv_read(transport, index, size, 0)
            print(f"read {len(data)} bytes")
            print(hexdump(data))
            return 0

        data = device.nv_dump(transport, index, allow_da=args.allow_da)
        print(f"read {len(data)} bytes")
        if args.dump_dir:
            out = Path(args.dump_dir)
            out.mkdir(parents=True, exist_ok=True)
            path = out / f"nv-{index:08x}.bin"
            path.write_bytes(data)
            print(f"wrote {path}")
        else:
            print(hexdump(data[: args.head]))
    return 0


def cmd_vendor_probe(args) -> int:
    """Send vendor commands of unknown semantics (explicitly gated)."""
    if not args.allow_vendor:
        print(
            "refusing to send vendor commands: their semantics are "
            "undocumented and a reply may change TPM state. Pass "
            "--allow-vendor to send them anyway.",
            file=sys.stderr,
        )
        return 2
    handles = parse_hex(args.handles) if args.handles else b""
    params = parse_hex(args.params) if args.params else b""
    with DeviceTransport(args.tcti) as transport:
        if args.cc is not None:
            results = [vendor_probe.send_vendor(
                transport, int(args.cc, 0), params=params, handles=handles,
                password=args.password)]
        else:
            results = vendor_probe.sweep_vendor(transport)
    if args.json:
        _json_print([r.to_dict() for r in results])
        return 0
    for r in results:
        mark = "OK" if r.ok else f"rc=0x{r.rc:03X} {decode_rc(r.rc)}"
        print(f"0x{r.cc:08X}: {mark}")
        if r.params:
            print(f"  params: {r.params.hex()}")
    return 0


def cmd_recover(args) -> int:
    """Recover a wedged TPM via S3 suspend/resume (see tpm_re/recover.py)."""
    from . import recover as recover_mod

    def _log(*a):
        if not args.json:
            print(*a)

    try:
        report = recover_mod.recover(
            tcti=args.tcti, alarm_delay=args.delay,
            probe_timeout_s=args.timeout,
            resume_timeout_s=args.resume_timeout,
            force=args.force, dry_run=args.dry_run,
            check_only=args.check_only,
            require_deep=not args.allow_shallow, log=_log)
    except recover_mod.RecoveryError as exc:
        if args.json:
            _json_print({"error": str(exc)})
        else:
            print(f"[!] {exc}", file=sys.stderr)
        return 1
    if args.json:
        _json_print(report)
    return int(report["exit_code"])


def cmd_fetch(args) -> int:
    result = firmware.fetch(
        args.url, Path(args.out), name=args.name,
        expected_sha256=args.sha256)
    print(f"url:    {result.url}")
    print(f"dest:   {result.path}")
    print(f"size:   {result.size} bytes")
    print(f"sha256: {result.sha256}")
    print(f"meta:   {result.meta_path}")
    print(f"next:   python3 -m tpm_re carve {result.path} --extract OUT/")
    if args.json:
        _json_print(result.to_dict())
    return 0


def cmd_fmp(args) -> int:
    report = firmware.scan_fmp(Path(args.input))
    if args.json:
        _json_print(report.to_dict())
        return 0
    print(f"{report.source} ({report.size} bytes)")
    if report.marker_offsets:
        hits = ", ".join(f"0x{o:08X}" for o in report.marker_offsets)
        print(f"  {firmware.FMP_MARKER.decode()!r} marker at: {hits}")
    print(f"  FMP capsules: {len(report.capsules)}")
    for cap in report.capsules:
        flags = []
        if cap.contains_nuvoton:
            flags.append("NUVOTON")
        if cap.contains_tpm2:
            flags.append("TPM2")
        tag = f" [{','.join(flags)}]" if flags else ""
        print(f"  +0x{cap.offset:08X} type=0x{cap.capsule_type:08X} "
              f"image_size={cap.image_size}{tag}")
        for text in cap.nuvoton_strings[:6]:
            print(f"      {text!r}")
    return 0


def cmd_ami(args) -> int:
    data = Path(args.input).read_bytes()
    caps = firmware.scan_ami_capsules(data)
    if args.json:
        _json_print([c.to_dict() for c in caps])
        return 0
    print(f"{args.input} ({len(data)} bytes): {len(caps)} AMI capsule(s)")
    for cap in caps:
        print(f"  +0x{cap.offset:08X} version=0x{cap.version:08X} "
              f"lowest=0x{cap.lowest_supported_version:08X}")
        for sec in cap.sections:
            print(f"      type={sec.section_type} size={sec.size} "
                  f"@0x{sec.data_offset:08X}")
    if args.extract:
        out = Path(args.extract)
        for i, cap in enumerate(caps):
            sec = cap.firmware_section
            if sec is None:
                continue
            dest = out if len(caps) == 1 else out.with_name(f"{out.name}.{i}")
            dest.write_bytes(data[sec.data_offset:sec.data_offset + sec.size])
            print(f"  wrote firmware section to {dest}")
    return 0


def cmd_devcap(args) -> int:
    data = Path(args.input).read_bytes()
    script = firmware.scan_devcap_script(data)
    if script is None:
        print(f"{args.input}: no valid Nuvoton DevCap script", file=sys.stderr)
        return 1
    if args.json:
        _json_print(script.to_dict())
        return 0
    print(f"{args.input} ({len(data)} bytes): DevCap script at "
          f"0x{script.script_offset:08X}, {len(script.commands)} commands")
    for cmd in script.commands:
        if args.commands or cmd.cc in (0x20000200, 0x20000201, 0x20000203):
            print(f"  +0x{cmd.offset:08X} {cmd.name:22s} "
                  f"cc=0x{cmd.cc:08X} size={cmd.size} params={len(cmd.params)}")
    print(f"  firmware: {len(script.firmware)} bytes "
          f"sha256={hashlib.sha256(script.firmware).hexdigest()}")
    if args.extract:
        out = Path(args.extract)
        out.write_bytes(script.firmware)
        print(f"  wrote firmware stream to {out}")
    return 0


def cmd_sigrok(args) -> int:
    out, written, used = sigrok.convert(
        Path(args.input), out_path=Path(args.out) if args.out else None,
        direction=args.direction, fmt=args.format)
    print(f"annotations: {used} line(s) -> {written} byte(s) ({args.direction})",
          file=sys.stderr)
    if not written:
        print("no byte tokens matched; check --direction", file=sys.stderr)
        return 1
    print(f"wrote {out}", file=sys.stderr)
    print(f"next: python3 -m tpm_re frames {out}", file=sys.stderr)
    return 0


def cmd_memmap(args) -> int:
    result = hostmem.map_physical(int(args.address, 0), length=args.length)
    if args.json:
        _json_print(result)
        return 0
    if not result["found"]:
        print(f"{result['target']}: no /proc/kcore mapping covers this address")
        return 1
    print(f"target: {result['target']}")
    print(f"mapped: {result['paddr_start']}..{result['paddr_end']} "
          f"vaddr={result['vaddr']}")
    print(f"data:   {result['data_hex']}")
    print(f"ascii:  {result['ascii']}")
    return 0


def cmd_kcore(args) -> int:
    markers = (tuple(m.encode() for m in args.marker)
               if args.marker else hostmem.DEFAULT_MARKERS)
    hits = hostmem.scan_kcore(markers=markers, total_bytes=args.limit)
    if args.json:
        _json_print(hits)
        return 0
    if not hits:
        print("no markers found")
        return 1
    for hit in hits:
        print(f"  {hit['marker']!r} at {hit['offset']}: {hit['context_hex'][:80]}")
    return 0


def cmd_certs(args) -> int:
    with DeviceTransport(args.tcti) as transport:
        certs = device.read_all_ek_certificates(transport)
    if args.out:
        written = device.write_certificates(certs, Path(args.out))
        for path in written:
            print(f"wrote {path}")
    for cert in certs:
        if args.json:
            print(json.dumps(cert.to_dict(), indent=2))
        else:
            print(f"0x{cert.index:08X} sha256={cert.sha256} size={len(cert.der)}")
            if cert.parsed:
                print(f"  issuer: {cert.issuer}")
                print(f"  subject: {cert.subject}")
                print(f"  validity: {cert.not_before} .. {cert.not_after}")
            elif cert.note:
                print(f"  note: {cert.note}")
    return 0


def cmd_acpi(args) -> int:
    if args.json:
        _json_print(acpi.collect())
        return 0
    table, note = acpi.read_tpm2_table()
    if table:
        for key, value in table.to_dict().items():
            print(f"{key}: {value}")
    elif note:
        print(note)
    print()
    system = acpi.collect()
    for key, value in system.items():
        if key in ("acpi_tpm2", "acpi_tpm2_note"):
            continue
        print(f"{key}: {value}")
    return 0


def cmd_frames(args) -> int:
    if args.strace:
        text = Path(args.input).read_text(errors="replace")
        segments, problems = frames.parse_strace_segments(text, fd=args.fd)
        if args.role == "auto":
            # write = command, read = response: no guessing needed
            parsed, split_problems, total = frames.split_strace_frames(segments)
        else:
            data = b"".join(chunk for _, chunk in segments)
            parsed, split_problems = frames.split_frames(data, role=args.role)
            total = len(data)
    else:
        data = frames.load_bytes(Path(args.input))
        problems = []
        parsed, split_problems = frames.split_frames(data, role=args.role)
        total = len(data)
    problems.extend(split_problems)
    if args.json:
        _json_print({
            "input": str(args.input),
            "bytes": total,
            "frames": [frame.to_dict() for frame in parsed],
            "problems": problems,
        })
        return 0
    print(f"{total} bytes -> {len(parsed)} frames")
    for frame in parsed:
        info = frame.to_dict()
        if frame.role == "command":
            print(f"  +0x{frame.offset:04X} size={frame.size:<5} "
                  f"CMD 0x{frame.code:08X} {info['cc_name']}")
        elif frame.role == "response":
            print(f"  +0x{frame.offset:04X} size={frame.size:<5} "
                  f"RSP 0x{frame.code:03X} {info['rc_name']}")
        else:
            print(f"  +0x{frame.offset:04X} size={frame.size:<5} ? 0x{frame.code:08X}")
        if args.dump:
            print(hexdump(frame.raw, base=frame.offset))
    for problem in problems:
        print(f"  ! {problem}", file=sys.stderr)
    return 0


def cmd_carve(args) -> int:
    reports = carve.scan_path(
        Path(args.input),
        extract_dir=Path(args.extract) if args.extract else None,
    )
    if args.json:
        _json_print(reports)
        return 0
    for report in reports:
        if "error" in report:
            print(f"{report['source']}: {report['error']}")
            continue
        print(f"{report['source']} ({report['size']} bytes, sha256 {report['sha256'][:16]}…)")
        for container in report["containers"]:
            print(f"  container 0x{container['offset']:08X} {container['kind']}")
        for candidate in report["candidates"]:
            print(f"  marker {candidate['marker']!r} at 0x{candidate['offset']:08X} "
                  f"({candidate['marker_meaning']}) entropy={candidate['entropy']}")
            for text in candidate["strings"][:6]:
                print(f"      {text!r}")
        if not report["candidates"]:
            print("  no TPM markers found")
    return 0


def cmd_selftest(args) -> int:
    """Round-trip checks that need no hardware.

    Explicit checks rather than ``assert``, which ``python -O`` removes.
    """
    command = build(0x0000017A, u32(0x06) + u32(0x100) + u32(0x10))
    response = parse_response(bytes.fromhex("80010000000a00000000"))
    checks = [
        ("command tag", command[:2] == b"\x80\x01"),
        ("command size", int.from_bytes(command[2:6], "big") == len(command) == 22),
        ("response parse", response.ok and response.tag == 0x8001),
        ("rc SUCCESS", decode_rc(0) == "SUCCESS"),
        ("rc session", decode_rc(0x98E) == "AUTH_FAIL (session 1)"),
        ("rc parameter", decode_rc(0x1D5) == "SIZE (parameter 1)"),
        ("frame role", frames.split_frames(command)[0][0].role == "command"),
    ]
    failed = [name for name, ok in checks if not ok]
    if failed:
        print(f"selftest: FAILED {', '.join(failed)}", file=sys.stderr)
        return 1
    print("selftest: ok")
    return 0


# --------------------------------------------------------------------------
# argument parsing
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tpm-re",
        description="Read-only reverse-engineering helpers for a local TPM 2.0",
    )
    parser.add_argument("--tcti", metavar="DEVICE",
                        help="TPM character device (default: /dev/tpmrm0, then /dev/tpm0)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("probe", help="full read-only dossier")
    p.add_argument("--vendor", action="store_true", help="also probe vendor properties")
    p.add_argument("--out", metavar="DIR", help="write tpm-dossier.{json,md} here")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("props", help="TPM properties")
    p.add_argument("--fixed", action="store_true")
    p.add_argument("--variable", action="store_true")
    p.set_defaults(func=cmd_props)

    p = sub.add_parser("caps", help="algorithms, PCR banks, command inventory")
    p.add_argument("--limit", type=int, default=32)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_caps)

    p = sub.add_parser("vendor", help="read the vendor property space (read-only)")
    p.add_argument("--start", type=lambda v: int(v, 0), default=0,
                   help="first vendor property to ask for (default 0)")
    p.add_argument("--sample", type=lambda v: int(v, 0), default=None,
                   metavar="PROP",
                   help="instead of listing, sample this property over time "
                        "and correlate with ReadClock")
    p.add_argument("--count", type=int, default=10,
                   help="number of samples for --sample (default 10)")
    p.add_argument("--interval", type=float, default=1.0,
                   help="seconds between samples for --sample (default 1.0)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_vendor)

    p = sub.add_parser("raw", help="send one raw command (read-only by default)")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--command", help="complete command as hex, header included")
    group.add_argument("--cc", help="command code, e.g. 0x17a")
    p.add_argument("--body", help="parameters as hex (no handles)")
    p.add_argument("--handles", help="handle area as hex, sent before the "
                        "parameters (required with --password)")
    p.add_argument("--password", action="store_true",
                   help="insert an empty password session between handles and "
                        "parameters")
    p.add_argument("--allow-write", action="store_true",
                   help="permit commands outside the read-only allowlist")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_raw)

    p = sub.add_parser("pcrs", help="read PCR values")
    p.add_argument("--bank", default="sha256")
    p.add_argument("--indices", default="0-7")
    p.add_argument("--eventlog", metavar="PATH",
                   help="also parse a TCG event log file")
    p.set_defaults(func=cmd_pcrs)

    p = sub.add_parser("nv", help="enumerate or dump NV indices")
    p.add_argument("--index", help="NV index to read, e.g. 0x01c00002")
    p.add_argument("--dump-dir", metavar="DIR")
    p.add_argument("--head", type=int, default=128)
    p.add_argument("--allow-da", action="store_true",
                   help="read an index without NO_DA even though a failed "
                        "empty-password auth increments the DA lockout counter")
    p.add_argument("--password", metavar="HEX", default=None,
                   help="read the index with this hex password (empty string "
                        "for an explicit empty password)")
    p.add_argument("--bruteforce", metavar="WORDLIST", default=None,
                   help="dictionary-attack the index auth with a wordlist file "
                        "('-' uses the built-in list); requires --allow-da "
                        "because every miss increments the DA lockout counter")
    p.set_defaults(func=cmd_nv)

    p = sub.add_parser("certs", help="dump endorsement key certificates")
    p.add_argument("--out", metavar="DIR")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_certs)

    p = sub.add_parser("acpi", help="ACPI TPM2 table and host inventory")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_acpi)

    p = sub.add_parser("frames", help="decode captured TPM byte streams")
    p.add_argument("input")
    p.add_argument("--role", choices=("auto", "command", "response"), default="auto")
    p.add_argument("--strace", action="store_true",
                   help="input is strace -xx read/write output")
    p.add_argument("--fd", type=int, default=None,
                   help="only use this file descriptor (default: all)")
    p.add_argument("--dump", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_frames)

    p = sub.add_parser("carve", help="scan vendor images for TPM firmware candidates")
    p.add_argument("input")
    p.add_argument("--extract", metavar="DIR")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_carve)

    p = sub.add_parser("vendor-probe",
                       help="send vendor commands of unknown semantics (gated)")
    p.add_argument("--cc", help="vendor command code, e.g. 0x20000204; "
                                "omit to sweep the known NPCT vendor codes")
    p.add_argument("--handles", help="handle area as hex")
    p.add_argument("--params", help="parameter area as hex")
    p.add_argument("--password", action="store_true",
                   help="include an empty password session")
    p.add_argument("--allow-vendor", action="store_true",
                   help="required: confirm you accept sending undocumented "
                        "vendor commands that may change TPM state")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_vendor_probe)

    p = sub.add_parser("recover",
                       help="recover a wedged TPM via one S3 suspend/resume "
                            "(probes first; suspends only if wedged, or --force)")
    p.add_argument("--check-only", action="store_true",
                   help="probe TPM health and exit; never suspend")
    p.add_argument("--force", action="store_true",
                   help="suspend even if the TPM currently looks healthy")
    p.add_argument("--dry-run", action="store_true",
                   help="print the steps but do not suspend")
    p.add_argument("--delay", type=int, default=30,
                   help="RTC wakealarm delay in seconds (default: 30)")
    p.add_argument("--allow-shallow", action="store_true",
                   help="do not require deep sleep in mem_sleep (unproven)")
    p.add_argument("--timeout", type=float, default=5.0,
                   help="per-command probe timeout in seconds (default: 5)")
    p.add_argument("--resume-timeout", type=float, default=60.0,
                   help="seconds to poll for health after resume (default: 60)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_recover)

    p = sub.add_parser("fetch", help="download a firmware/BIOS package with a meta record")
    p.add_argument("url")
    p.add_argument("--out", metavar="DIR", default=".")
    p.add_argument("--name", metavar="FILE", help="local file name")
    p.add_argument("--sha256", metavar="HEX", help="expected SHA-256; rejected on mismatch")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_fetch)

    p = sub.add_parser("fmp", help="scan a BIOS image for UEFI FMP capsules")
    p.add_argument("input")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_fmp)

    p = sub.add_parser("ami", help="scan for AMI TPM FMP capsule images")
    p.add_argument("input")
    p.add_argument("--extract", metavar="FILE",
                   help="write the type-2 firmware section(s) to FILE")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_ami)

    p = sub.add_parser("devcap",
                       help="parse a Nuvoton DevCap vendor-command update script")
    p.add_argument("input")
    p.add_argument("--extract", metavar="FILE",
                   help="write the 0x20000202 firmware data stream to FILE")
    p.add_argument("--commands", action="store_true",
                   help="list every command, not just setup/erase/commit")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_devcap)

    p = sub.add_parser("sigrok", help="convert sigrok SPI annotations to a byte stream")
    p.add_argument("input")
    p.add_argument("-o", "--out", help="output file (default: <input>.bin)")
    p.add_argument("--direction", default="mosi", help="mosi (commands) or miso (responses)")
    p.add_argument("--format", choices=("bin", "hex"), default="bin")
    p.set_defaults(func=cmd_sigrok)

    p = sub.add_parser("memmap", help="map a physical address via /proc/kcore")
    p.add_argument("--address", default=hex(hostmem.TPM_MMIO_BASE),
                   help=f"physical address (default {hex(hostmem.TPM_MMIO_BASE)}, the TPM MMIO base)")
    p.add_argument("--length", type=int, default=256)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_memmap)

    p = sub.add_parser("kcore", help="scan /proc/kcore for firmware markers")
    p.add_argument("--marker", action="append",
                   help="marker string to search for (repeatable; default: "
                        "NPCT/Nuvoton/TPM markers)")
    p.add_argument("--limit", type=lambda v: int(v, 0),
                   default=2 * 1024 * 1024 * 1024,
                   help="bytes of /proc/kcore to scan (default 2 GiB)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_kcore)

    p = sub.add_parser("selftest", help="offline sanity checks")
    p.set_defaults(func=cmd_selftest)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (TransportError, WireError, caps.CapabilityError,
            device.DeviceError, firmware.FirmwareError, hostmem.HostMemError,
            ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
