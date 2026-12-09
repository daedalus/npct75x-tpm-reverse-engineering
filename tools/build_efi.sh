#!/bin/sh
# Build every UEFI agent, smoke-test each in QEMU/OVMF, deploy to the ESP and
# arm one boot entry. This script NEVER reboots the physical machine.
#
# Stages can be skipped with --no-qemu, --no-deploy, --no-arm.
# The armed boot entry defaults to 0018 (TPM trigger hook) and can be changed
# with --arm-boot ID.
# OVMF exposes no TPM protocol, so a hook image legitimately logs ARMED hooks=0
# or NO_HOOK_ABORT and cannot be validated here.  The QEMU stage now fails
# explicitly on that condition; use --allow-no-hook to continue with a
# PE-runs smoke test only.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

RUN_QEMU=1
RUN_DEPLOY=1
RUN_ARM=1
ALLOW_NO_HOOK=0
ARM_BOOT=0018

while [ $# -gt 0 ]; do
    case "$1" in
        --no-qemu)   RUN_QEMU=0 ;;
        --no-deploy) RUN_DEPLOY=0 ;;
        --no-arm)    RUN_ARM=0 ;;
        --allow-no-hook) ALLOW_NO_HOOK=1 ;;
        --arm-boot)
            [ $# -ge 2 ] || { echo "build_efi: --arm-boot needs an id" >&2; exit 2; }
            ARM_BOOT=$2; shift ;;
        -h|--help)
            sed -n '2,11p' "$0"; exit 0 ;;
        *) echo "build_efi: unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

fail() {
    echo "build_efi: $*" >&2
    exit 1
}

for tool in gcc ld objcopy nm file sha256sum mformat mmd mcopy mdir mtype timeout date; do
    command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
done

for prereq in \
    /usr/include/efi/efi.h \
    /usr/lib/elf_x86_64_efi.lds \
    /usr/lib/crt0-efi-x86_64.o \
    /usr/lib/libgnuefi.a \
    /usr/lib/libefi.a \
    /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/OVMF/OVMF_VARS_4M.fd
do
    [ -f "$prereq" ] || fail "missing prerequisite: $prereq"
done

BUILDS="
tools/uefi_tpmdump/build.sh
tools/uefi_tpmhook/build.sh
tools/uefi_tpmhook/build2.sh
"

# efi-image:expected-log-file
TARGETS="
tools/uefi_tpmdump/tpmdump.efi:TPMDUMP.TXT
tools/uefi_tpmhook/tpmhook.efi:TPMHOOK.TXT
tools/uefi_tpmhook/tpmhook2.efi:TPMHOOK2.TXT
"

echo "==> BUILD"
for script in $BUILDS; do
    [ -f "$script" ] || fail "missing build script: $script"
    (cd "$(dirname "$script")" && "./$(basename "$script")")
done

for entry in $TARGETS; do
    efi=${entry%%:*}
    [ -f "$efi" ] || fail "missing artifact: $efi"
    file "$efi" | grep -q 'PE32+ executable for EFI' || fail "not an EFI application: $efi"
done

if [ "$RUN_QEMU" -eq 1 ]; then
    echo
    echo "==> QEMU SMOKE TEST"
    command -v qemu-system-x86_64 >/dev/null 2>&1 || fail "missing qemu-system-x86_64"
    WORK=$(mktemp -d /tmp/opencode/build_efi.XXXXXX) || fail "mktemp failed"
    trap 'rm -rf "$WORK"' EXIT HUP INT TERM
    for entry in $TARGETS; do
        efi=${entry%%:*}
        logname=${entry#*:}
        name=$(basename "$efi" .efi)
        d="$WORK/$name"
        mkdir -p "$d"
        dd if=/dev/zero of="$d/esp.img" bs=1M count=16 status=none
        mformat -i "$d/esp.img" :: >/dev/null
        mmd -i "$d/esp.img" ::/EFI >/dev/null
        mmd -i "$d/esp.img" ::/EFI/BOOT >/dev/null
        mcopy -i "$d/esp.img" "$efi" ::/EFI/BOOT/BOOTX64.EFI
        cp /usr/share/OVMF/OVMF_VARS_4M.fd "$d/vars.fd"
        timeout --foreground 25s qemu-system-x86_64 -m 512 -display none -no-reboot \
            -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
            -drive if=pflash,format=raw,file="$d/vars.fd" \
            -drive format=raw,file="$d/esp.img" >"$d/qemu.log" 2>&1 || true
        mtype -i "$d/esp.img" "::$logname" >"$d/log.txt" 2>/dev/null || {
            echo "--- qemu.log ---" >&2
            cat "$d/qemu.log" >&2
            fail "QEMU smoke test failed for $efi (cannot read /$logname)"
        }
        case "$name" in
            tpmdump)  marker='DONE'; want_hooks=0 ;;
            tpmhook)  marker='DONE'; want_hooks=1 ;;
            tpmhook2) marker='DONE captured='; want_hooks=1 ;;
            *) fail "no QEMU log expectation for $efi" ;;
        esac
        if grep -q 'NO_HOOK_ABORT' "$d/log.txt"; then
            if [ "$ALLOW_NO_HOOK" -eq 1 ]; then
                echo "QEMU NO-HOOK: $efi (OVMF has no TPM protocol; hook path not validated)"
                continue
            fi
            echo "--- /$logname ---" >&2
            cat "$d/log.txt" >&2
            fail "QEMU smoke test hit NO_HOOK_ABORT for $efi (use --allow-no-hook for PE-runs only)"
        fi
        grep -q "$marker" "$d/log.txt" || {
            echo "--- /$logname ---" >&2
            cat "$d/log.txt" >&2
            fail "QEMU smoke test failed for $efi (missing completion marker: $marker)"
        }
        if [ "$want_hooks" -eq 1 ]; then
            hooks=$(sed -n 's/.*ARMED hooks=\([0-9][0-9]*\).*/\1/p' "$d/log.txt" | tail -n 1)
            [ -n "$hooks" ] || hooks=0
            [ "$hooks" -gt 0 ] || fail "QEMU smoke test failed for $efi (ARMED hooks=$hooks)"
        fi
        echo "QEMU OK: $efi -> /$logname"
    done
else
    echo
    echo "==> QEMU SMOKE TEST (skipped)"
fi

if [ "$RUN_DEPLOY" -eq 1 ]; then
    echo
    echo "==> DEPLOY TO ESP"
    ESP=/boot/efi
    [ -d "$ESP" ] || fail "ESP not mounted at $ESP"
    TS=$(date -u +%Y%m%dT%H%M%SZ)
    for entry in $TARGETS; do
        logname=${entry#*:}
        log="$ESP/$logname"
        if [ -f "$log" ]; then
            sudo -n mv -f "$log" "$log.prev.$TS" || fail "cannot rotate $log"
            echo "rotated $log -> $log.prev.$TS"
        fi
    done
    sudo -n mkdir -p "$ESP/EFI/TPMDUMP" "$ESP/EFI/TPMHOOK" || fail "cannot create ESP directories"
    sudo -n install -m 0644 tools/uefi_tpmdump/tpmdump.efi  "$ESP/EFI/TPMDUMP/TPMDUMP.EFI"
    sudo -n install -m 0644 tools/uefi_tpmhook/tpmhook.efi  "$ESP/EFI/TPMHOOK/TPMHOOK.EFI"
    sudo -n install -m 0644 tools/uefi_tpmhook/tpmhook2.efi "$ESP/EFI/TPMHOOK/TPMHOOK2.EFI"
    for entry in $TARGETS; do
        efi=${entry%%:*}
        base=$(basename "$efi" .efi)
        case "$base" in
            tpmdump)  dest="$ESP/EFI/TPMDUMP/TPMDUMP.EFI" ;;
            tpmhook)  dest="$ESP/EFI/TPMHOOK/TPMHOOK.EFI" ;;
            tpmhook2) dest="$ESP/EFI/TPMHOOK/TPMHOOK2.EFI" ;;
            *) fail "no ESP destination for $efi" ;;
        esac
        src=$(sha256sum "$efi" | awk '{print $1}')
        dst=$(sudo -n sha256sum "$dest" | awk '{print $1}')
        [ "$src" = "$dst" ] || fail "hash mismatch after deploy: $dest"
        echo "deployed $dest $dst"
    done
else
    echo
    echo "==> DEPLOY (skipped)"
fi

if [ "$RUN_ARM" -eq 1 ]; then
    echo
    echo "==> ARM"
    command -v efibootmgr >/dev/null 2>&1 || fail "missing efibootmgr"
    sudo -n efibootmgr -n "$ARM_BOOT" >/dev/null || fail "cannot arm BootNext=$ARM_BOOT"
    next=$(sudo -n efibootmgr 2>/dev/null | awk '/^BootNext:/{print $2}')
    [ "$next" = "$ARM_BOOT" ] || fail "BootNext verification failed ($next != $ARM_BOOT)"
    echo "BootNext=$ARM_BOOT armed. This script does NOT reboot."
else
    echo
    echo "==> ARM (skipped)"
fi
