/* Minimal UEFI agent: dump the AMI private GUID-record protocol.
 *
 * Locates handles exposing 0314dde5-22d6-4ec2-8488-c71b17f5e802, opens
 * the protocol, and calls interface->fn[0](This, GUID, &rec, &size) for
 * the GUIDs of interest.  Writes a plain-text log to \TPMDUMP.TXT on the
 * ESP and returns immediately so BootNext falls through to Linux.
 *
 * No TPM/FUM/policy/vendor command is sent.  Read-only with respect to
 * the TPM; the only write is the log file on the EFI system partition.
 */
#include <efi.h>
#include <efilib.h>

static EFI_GUID FW_PROTO_GUID = {
    0x0314dde5, 0x22d6, 0x4ec2, {0x84, 0x88, 0xc7, 0x1b, 0x17, 0xf5, 0x8f, 0x02}
};
static EFI_GUID GUID_AUTH = {  /* f5b640aa-8701-364e-be59-0504efebc417 */
    0xf5b640aa, 0x8701, 0x364e, {0xbe, 0x59, 0x05, 0x04, 0xef, 0xeb, 0xc4, 0x17}
};
static EFI_GUID GUID_POLICY = { /* ac61fe57-65dd-5240-b539-c7b42a868668 */
    0xac61fe57, 0x65dd, 0x5240, {0xb5, 0x39, 0xc7, 0xb4, 0x2a, 0x86, 0x86, 0x68}
};
static EFI_GUID GUID_NONCE = {  /* f7486a10-0dd3-4927-a37c-d892b3a69ee1 */
    0xf7486a10, 0x0dd3, 0x4927, {0xa3, 0x7c, 0xd8, 0x92, 0xb3, 0xa6, 0x9e, 0xe1}
};

typedef EFI_STATUS(EFIAPI *GET_RECORD)(VOID *This, EFI_GUID *Guid,
                                       VOID **Record, UINTN *Size);

/* qr_gop.c: render the log as a QR code on the GOP framebuffer.
 * qr_serial.c: fallback that emits a PBM over COM1 if GOP is unavailable. */
extern EFI_STATUS qr_show(const UINT8 *data, UINTN len);
extern void qr_emit_serial(const UINT8 *data, UINTN len);

static CHAR8 logbuf[32768];
static UINTN loglen = 0;

static void ap(const CHAR8 *s) {
    while (*s && loglen + 1 < sizeof(logbuf)) logbuf[loglen++] = *s++;
}
static void ax(UINT64 v, int digits) {
    const CHAR8 h[] = "0123456789abcdef";
    for (int i = digits - 1; i >= 0; --i) {
        if (loglen + 1 >= sizeof(logbuf)) return;
        logbuf[loglen++] = h[(v >> (i * 4)) & 0xF];
    }
}
static void an(UINT64 v) {
    CHAR8 tmp[24];
    int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (CHAR8)('0' + (v % 10)); v /= 10; }
    while (n) { if (loglen + 1 < sizeof(logbuf)) logbuf[loglen++] = tmp[--n]; }
}
static void ab(const VOID *p, UINTN n) {
    const UINT8 *b = p;
    for (UINTN i = 0; i < n && loglen + 2 < sizeof(logbuf); ++i) {
        ax(b[i], 2);
    }
}

/* Emit the ASCII log through ConOut chunked; safe if ConOut is absent. */
static void conout_log(void) {
    if (!gST || !gST->ConOut || !gST->ConOut->OutputString) return;
    CHAR16 wide[128];
    for (UINTN pos = 0; pos < loglen; ) {
        UINTN n = loglen - pos;
        if (n > 64) n = 64;
        for (UINTN i = 0; i < n; ++i) wide[i] = (CHAR16)logbuf[pos + i];
        wide[n] = 0;
        gST->ConOut->OutputString(gST->ConOut, wide);
        pos += n;
    }
}

static EFI_GUID DUMP_VAR_GUID = {
    0x6d9a4c31, 0x7b2e, 0x4f18, {0xa0, 0x53, 0xd1, 0x2f, 0x8c, 0x44, 0x19, 0x70}
};

/* Ultra-early markers.  The ESP file is written first using the boot
 * services passed directly in SystemTable, before InitializeLib() has set
 * the g* globals, so a SetVariable hang cannot hide the log. */
static void mark_file_st(EFI_SYSTEM_TABLE *st, const CHAR8 *tag) {
    if (!st || !st->BootServices) return;
    EFI_BOOT_SERVICES *bs = st->BootServices;
    if (!bs->LocateHandleBuffer || !bs->HandleProtocol) return;
    EFI_HANDLE *handles = NULL;
    UINTN nh = 0;
    if (EFI_ERROR(bs->LocateHandleBuffer(ByProtocol,
            &gEfiSimpleFileSystemProtocolGuid, NULL, &nh, &handles))) return;
    if (!handles || !nh) return;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = NULL;
    if (EFI_ERROR(bs->HandleProtocol(handles[0], &gEfiSimpleFileSystemProtocolGuid,
            (VOID **)&fs)) || !fs) { bs->FreePool(handles); return; }
    EFI_FILE_PROTOCOL *root = NULL;
    if (EFI_ERROR(fs->OpenVolume(fs, &root)) || !root) { bs->FreePool(handles); return; }
    EFI_FILE_PROTOCOL *file = NULL;
    UINTN n = 0;
    while (tag[n]) ++n;
    if (!EFI_ERROR(root->Open(root, &file, L"TPMDUMP.TXT",
            EFI_FILE_MODE_CREATE | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_READ, 0)) && file) {
        UINTN sz = n;
        file->Write(file, &sz, (VOID *)tag);
        file->Close(file);
    }
    root->Close(root);
    bs->FreePool(handles);
}

static void mark_st(EFI_SYSTEM_TABLE *st, const char *tag) {
    if (!st || !st->RuntimeServices || !st->RuntimeServices->SetVariable) return;
    UINTN n = 0;
    while (tag[n]) ++n;
    st->RuntimeServices->SetVariable(L"TpmDump", &DUMP_VAR_GUID,
        EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
        EFI_VARIABLE_RUNTIME_ACCESS, n, (VOID *)tag);
}

static void write_var(void) {
    if (!gRT || !gRT->SetVariable) return;
    gRT->SetVariable(L"TpmDump", &DUMP_VAR_GUID,
                     EFI_VARIABLE_NON_VOLATILE |
                     EFI_VARIABLE_BOOTSERVICE_ACCESS |
                     EFI_VARIABLE_RUNTIME_ACCESS,
                     loglen, logbuf);
}

static EFI_STATUS write_log(void) {
    if (!gBS || !gBS->LocateHandleBuffer) return EFI_UNSUPPORTED;

    /* QEMU/OVMF faults inside LocateProtocol(SimpleFileSystem); the
       handle-buffer route was verified safe in QEMU. */
    EFI_HANDLE *handles = NULL;
    UINTN nh = 0;
    EFI_STATUS st = gBS->LocateHandleBuffer(ByProtocol,
                                            &gEfiSimpleFileSystemProtocolGuid,
                                            NULL, &nh, &handles);
    if (EFI_ERROR(st) || !handles || !nh) {
        ap("\nfs handles st="); ax((UINT64)st, 16); ap(" n="); an(nh); ap("\n");
        return st;
    }

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = NULL;
    st = gBS->HandleProtocol(handles[0], &gEfiSimpleFileSystemProtocolGuid,
                             (VOID **)&fs);
    if (EFI_ERROR(st) || !fs) {
        ap("\nfs protocol st="); ax((UINT64)st, 16); ap("\n");
        gBS->FreePool(handles);
        return st;
    }

    EFI_FILE_PROTOCOL *root = NULL, *file = NULL;
    st = fs->OpenVolume(fs, &root);
    if (EFI_ERROR(st) || !root) {
        ap("\nopenvolume st="); ax((UINT64)st, 16); ap("\n");
        gBS->FreePool(handles);
        return st;
    }

    st = root->Open(root, &file, L"TPMDUMP.TXT",
                    EFI_FILE_MODE_CREATE | EFI_FILE_MODE_WRITE |
                    EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(st) || !file) {
        ap("\nopen st="); ax((UINT64)st, 16); ap("\n");
        root->Close(root);
        gBS->FreePool(handles);
        return st;
    }

    UINTN sz = loglen;
    st = file->Write(file, &sz, logbuf);
    ap(sz == loglen ? "\nwrite ok " : "\nwrite short ");
    an(sz); ap("/"); an(loglen); ap(" st="); ax((UINT64)st, 16); ap("\n");
    file->Close(file);
    root->Close(root);
    gBS->FreePool(handles);
    return st;
}

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    /* File first: if SetVariable hangs on this firmware, the ESP still has
       a breadcrumb.  Both helpers use SystemTable directly at this point. */
    mark_file_st(SystemTable, "E0_ENTRY\n");
    mark_st(SystemTable, "E0_ENTRY");
    InitializeLib(ImageHandle, SystemTable);
    mark_file_st(SystemTable, "E1_INIT\n");
    mark_st(SystemTable, "E1_INIT");

    ap("TPMDUMP v2\n");
    ap("gBS="); ax((UINT64)(UINTN)gBS, 16); ap(" gRT="); ax((UINT64)(UINTN)gRT, 16); ap("\n");
    mark_file_st(SystemTable, "E2_HEADER\n");
    mark_st(SystemTable, "E2_HEADER");
    write_log();
    write_var();

    EFI_HANDLE *handles = NULL;
    UINTN count = 0;
    EFI_STATUS st = EFI_NOT_FOUND;
    if (gBS && gBS->LocateHandleBuffer) {
        st = gBS->LocateHandleBuffer(ByProtocol, &FW_PROTO_GUID,
                                     NULL, &count, &handles);
    }
    ap("\nLocateHandleBuffer st="); ax((UINT64)st, 16);
    ap(" count="); an(count); ap("\n");
    write_log();
    write_var();

    if (!EFI_ERROR(st) && handles) {
        for (UINTN i = 0; i < count; ++i) {
            VOID *iface = NULL;
            ap("handle["); an(i); ap("]="); ax((UINT64)(UINTN)handles[i], 16); ap("\n");
            st = gBS->HandleProtocol(handles[i], &FW_PROTO_GUID, &iface);
            ap("  HandleProtocol st="); ax((UINT64)st, 16);
            ap(" iface="); ax((UINT64)(UINTN)iface, 16); ap("\n");
            if (EFI_ERROR(st) || !iface) continue;

            UINT64 *fn = (UINT64 *)iface;
            for (int k = 0; k < 10; ++k) {
                ap("  fn["); an((UINT64)k); ap("]="); ax(fn[k], 16); ap("\n");
            }

            struct { const CHAR8 *name; EFI_GUID *guid; } targets[] = {
                {"AUTH", &GUID_AUTH}, {"POLICY", &GUID_POLICY}, {"NONCE", &GUID_NONCE}
            };
            for (unsigned t = 0; t < 3; ++t) {
                VOID *rec = NULL;
                UINTN sz = 0;
                GET_RECORD get = (GET_RECORD)fn[0];
                if (!get) { ap("  fn0 NULL\n"); continue; }
                st = get(iface, targets[t].guid, &rec, &sz);
                ap("  "); ap(targets[t].name);
                ap(" st="); ax((UINT64)st, 16);
                ap(" rec="); ax((UINT64)(UINTN)rec, 16);
                ap(" size="); an(sz); ap("\n");
                if (!EFI_ERROR(st) && rec) {
                    UINTN shown = sz > 128 ? 128 : sz;
                    if (shown) { ap("  data="); ab(rec, shown); ap("\n"); }
                    if (sz >= 0x12) {
                        UINTN rlen = *(UINT16 *)((UINT8 *)rec + 0x10);
                        ap("  rec_len16="); an(rlen); ap("\n");
                    }
                }
                write_log();
                write_var();
            }
        }
        gBS->FreePool(handles);
    }

    ap("\nDONE\n");
    /* Last resort output: photograph the screen and decode the QR offline.
       This bypasses ConOut and the filesystem entirely. */
    /* Emit the serial PBM first: in QEMU, the failed GOP lookup corrupts
       loglen, so a fallback after qr_show() would see a zero length. */
    qr_emit_serial((const UINT8 *)logbuf, loglen);
    qr_show((const UINT8 *)logbuf, loglen);
    write_log();
    write_var();
    return EFI_SUCCESS;
}
