/* Consolidated read-only UEFI TPM/FUM investigation agent.
 * 
 * Supersedes tools/uefi_tpmdump, uefi_tpmflash, uefi_tpmflash_probe and
 * tools/uefi_tpmhook. One PE32+ image provides:
 * 
 *   AIP    enumerate EFI Adapter Information Protocol records
 *          (replaces the byte-swapped uefi_tpmdump GUID)
 *   PROBE  probe all three legacy TDCR/TRCB I/O-port pairs
 *   FLASH  read the CPU-selected ReadFlashPages header/payload
 *   HOOK   install a log-and-block TPM Submit wrapper (never forwards)
 *   TRIGGER  HOOK + scan/call AMI Tpm20ResetEmptyPlatformAuth (log-and-block)
 *   F5B640AA read the AMI-private f5b640aa record (plaintext authValue)
 *   VENDOR  parse vendor command TLV streams from /EFI/TPMAGENT/VENDOR.BIN
 *           (read-only file parse; no TIS/MMIO traffic is sent)
 * 
 * Default with no load options is AIP + PROBE + FLASH. HOOK and TRIGGER are
 * opt-in because they patch in-memory protocol slots; TRIGGER also calls
 * firmware code. No mode sends a TPM/FUM/policy/vendor command through
 * TIS/MMIO: flash modes use only raw I/O-port tags, and the hook wrapper
 * deliberately returns EFI_UNSUPPORTED without forwarding.
 * 
 * Every path returns EFI_SUCCESS so a one-shot BootNext falls through to the
 * OS. One short PC-speaker beep marks start and completion.
 */
#include <efi.h>
#include <efilib.h>

#define LOG_CAP       131072U
#define PAGE          0x1000U
#define MAX_PAYLOAD   (64U * 1024U * 1024U)
#define TAG_SETUP     0x52434454U /* TDCR */
#define TAG_READ      0x42435254U /* TRCB */
#define MAX_ITER      0x29AU
#define STATUS_MAX    25000U
#define SAMPLE_BYTES  16U
#define SUBMIT_OFF    0x18U
#define MAX_HOOKS     8U

#define FLASH_BASE_AMD    0x0598U
#define FLASH_BASE_INTEL  0x1618U
#define FLASH_BASE_ALT    0x0E00U

static UINT16 g_data_port;
static UINT16 g_status_port;
static BOOLEAN g_byte_mode = TRUE;

static CHAR8 logbuf[LOG_CAP];
static UINTN loglen = 0;

/* ------------------------- GUIDs ------------------------- */

static EFI_GUID DUMP_VAR_GUID = {
    0x6d9a4c31, 0x7b2e, 0x4f18, {0xa0, 0x53, 0xd1, 0x2f, 0x8c, 0x44, 0x19, 0x70}
};
static EFI_GUID LENOVO_FEATURE_GUID = {
    0x2a4dc6b7, 0x41f5, 0x45dd, {0xb4, 0x6f, 0x2d, 0xd3, 0x34, 0xc1, 0xcf, 0x65}
};
/* EDK2 EFI_ADAPTER_INFORMATION_PROTOCOL_GUID, canonical numeric fields. */
static EFI_GUID AIP_PROTO_GUID = {
    0xE5DD1403, 0xD622, 0xC24E, {0x84, 0x88, 0xC7, 0x1B, 0x17, 0xF5, 0xE8, 0x02}
};
static EFI_GUID GUID_AUTH = {
    0xF5B640AA, 0x8701, 0x364E, {0xBE, 0x59, 0x05, 0x04, 0xEF, 0xEB, 0xC4, 0x17}
};
static EFI_GUID GUID_POLICY = {
    0xAC61FE57, 0x65DD, 0x5240, {0xB5, 0x39, 0xC7, 0xB4, 0x2A, 0x86, 0x86, 0x68}
};
static EFI_GUID GUID_NONCE = {
    0xF7486A10, 0x0DD3, 0x4927, {0xA3, 0x7C, 0xD8, 0x92, 0xB3, 0xA6, 0x9E, 0xE1}
};
static EFI_GUID GUID_TPM2 = {
    0xf541796d, 0xa62e, 0x4954, {0xa7, 0x75, 0x95, 0x84, 0xf6, 0x1b, 0x9c, 0xdd}
};
static EFI_GUID GUID_TPM12 = {
    0x607f766c, 0x7455, 0x42be, {0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f}
};
/* AMI-private f5b640aa record: u16 length @0x10, raw authValue string @0x12 (max 0x40). */
static EFI_GUID GUID_F5B640AA = {
    0xF5B640AA, 0x8701, 0x364E, {0xBE, 0x59, 0x05, 0x04, 0xEF, 0xEB, 0xC4, 0x17}
};

/* ------------------------- logging ------------------------- */

static void ap(const CHAR8 *s)
{
    while (*s && loglen + 1 < sizeof(logbuf)) logbuf[loglen++] = *s++;
}

static void ax(UINT64 v, int digits)
{
    const CHAR8 h[] = "0123456789abcdef";
    for (int i = digits - 1; i >= 0; --i) {
        if (loglen + 1 >= sizeof(logbuf)) return;
        logbuf[loglen++] = h[(v >> (i * 4)) & 0xF];
    }
}

static void an(UINT64 v)
{
    CHAR8 tmp[24];
    int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (CHAR8)('0' + (v % 10)); v /= 10; }
    while (n) { if (loglen + 1 < sizeof(logbuf)) logbuf[loglen++] = tmp[--n]; }
}

static void ai(INTN v)
{
    if (v < 0) { ap("-"); an((UINT64)(-v)); } else an((UINT64)v);
}

static void an2(UINTN v)
{
    if (v < 10 && loglen + 1 < sizeof(logbuf)) logbuf[loglen++] = '0';
    an(v);
}

static void ab(const VOID *p, UINTN n)
{
    const UINT8 *b = p;
    for (UINTN i = 0; i < n && loglen + 2 < sizeof(logbuf); ++i)
        ax(b[i], 2);
}

static void aguid(EFI_GUID *g)
{
    if (!g) { ap("(null)"); return; }
    ax(g->Data1, 8); ap("-"); ax(g->Data2, 4); ap("-"); ax(g->Data3, 4); ap("-");
    for (UINTN i = 0; i < 8; ++i) {
        ax(g->Data4[i], 2);
        if (i == 1 || i == 3 || i == 5) ap("-");
    }
}

static void log_time(void)
{
    EFI_TIME tm;
    ap("timestamp=");
    if (!gRT || !gRT->GetTime || EFI_ERROR(gRT->GetTime(&tm, NULL))) {
        ap("unavailable\n");
        return;
    }
    an(tm.Year); ap("-"); an2(tm.Month); ap("-"); an2(tm.Day);
    ap(" "); an2(tm.Hour); ap(":"); an2(tm.Minute); ap(":"); an2(tm.Second); ap("\n");
}

static void say(CHAR16 *s)
{
    if (gST && gST->ConOut && gST->ConOut->OutputString)
        (void)gST->ConOut->OutputString(gST->ConOut, s);
}

/* ------------------------- port I/O and beep ------------------------- */

static inline UINT8 inb8(UINT16 port)
{
    UINT8 v;
    __asm__ volatile("inb %%dx,%0" : "=a"(v) : "d"(port));
    return v;
}

static inline void outb8(UINT16 port, UINT8 val)
{
    __asm__ volatile("outb %0,%%dx" :: "a"(val), "d"(port));
}

static void cpuid(UINT32 leaf, UINT32 *a, UINT32 *b, UINT32 *c, UINT32 *d)
{
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf));
}

/* One short PC-speaker beep (~120 ms, ~1 kHz) via PIT channel 2.
 *
 * The speaker gate (port 0x61 bits 0-1) MUST be cleared before returning,
 * otherwise a continuous 1 kHz tone is left on the speaker.  gBS->Stall() is
 * unreliable on real firmware (it can block indefinitely when the platform
 * timer is wedged, which is exactly the state a TPM/FUM agent can produce),
 * so the on-time is a TSC busy-loop and the speaker-off write happens
 * unconditionally on every path. */
static UINT64 rdtsc(void)
{
    UINT32 lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((UINT64)hi << 32) | lo;
}

static void beep(void)
{
    UINT8 s;
    UINT64 start;

    /* Defensive: clear any gate left enabled by a previous aborted run. */
    s = inb8(0x61);
    outb8(0x61, (UINT8)(s & ~0x03));

    outb8(0x43, 0xB6);
    outb8(0x42, 0xA9);
    outb8(0x42, 0x04);
    s = inb8(0x61);
    outb8(0x61, (UINT8)(s | 0x03));

    /* ~120 ms at a conservative 2 GHz TSC; never blocks on a wedged timer. */
    start = rdtsc();
    while (rdtsc() - start < 240000000ULL) __builtin_ia32_pause();

    /* Always disable, regardless of how the delay above finished. */
    s = inb8(0x61);
    outb8(0x61, (UINT8)(s & ~0x03));
}

/* ------------------------- output ------------------------- */

static EFI_STATUS write_file(CHAR16 *name, VOID *data, UINTN len)
{
    EFI_HANDLE *handles = NULL;
    UINTN nh = 0;
    EFI_STATUS st;

    if (!gBS || !gBS->LocateHandleBuffer) return EFI_UNSUPPORTED;
    st = gBS->LocateHandleBuffer(ByProtocol, &gEfiSimpleFileSystemProtocolGuid,
                                 NULL, &nh, &handles);
    if (EFI_ERROR(st) || !handles || !nh) return st;

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = NULL;
    st = gBS->HandleProtocol(handles[0], &gEfiSimpleFileSystemProtocolGuid,
                             (VOID **)&fs);
    if (EFI_ERROR(st) || !fs) { gBS->FreePool(handles); return st; }

    EFI_FILE_PROTOCOL *root = NULL, *file = NULL;
    st = fs->OpenVolume(fs, &root);
    if (EFI_ERROR(st) || !root) { gBS->FreePool(handles); return st; }

    /* Delete any pre-existing file so a shorter new log never leaves
       stale tail bytes from a previous run. */
    st = root->Open(root, &file, name, EFI_FILE_MODE_READ, 0);
    if (!EFI_ERROR(st) && file) {
        file->Delete(file);
        file = NULL;
    }
    root->Close(root);

    st = fs->OpenVolume(fs, &root);
    if (EFI_ERROR(st) || !root) { gBS->FreePool(handles); return st; }

    st = root->Open(root, &file, name,
                    EFI_FILE_MODE_CREATE | EFI_FILE_MODE_WRITE |
                    EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(st) || !file) {
        root->Close(root);
        gBS->FreePool(handles);
        return st;
    }

    UINTN sz = len;
    st = file->Write(file, &sz, data);
    file->Close(file);
    root->Close(root);
    gBS->FreePool(handles);
    return st;
}

static void write_var(void)
{
    if (!gRT || !gRT->SetVariable) return;
    gRT->SetVariable(L"TpmAgent", &DUMP_VAR_GUID,
                     EFI_VARIABLE_NON_VOLATILE |
                     EFI_VARIABLE_BOOTSERVICE_ACCESS |
                     EFI_VARIABLE_RUNTIME_ACCESS,
                     loglen, logbuf);
}

static BOOLEAN g_flushing = FALSE;

static void emit(void)
{
    if (g_flushing) return;
    g_flushing = TRUE;
    write_file(L"TPMAGENT.TXT", logbuf, loglen);
    write_var();
    g_flushing = FALSE;
}

/* ------------------------- mode selection ------------------------- */

typedef struct {
    BOOLEAN aip;
    BOOLEAN probe;
    BOOLEAN flash;
    BOOLEAN hook;
    BOOLEAN trigger;
    BOOLEAN f5b640aa;
    BOOLEAN vendor;  /* Parse vendor command streams from files */
} MODES;

static void parse_modes(EFI_HANDLE ImageHandle, MODES *m)
{
    m->aip = m->probe = m->flash = TRUE;
    m->hook = m->trigger = FALSE;
    m->f5b640aa = FALSE;
    m->vendor = FALSE;

#ifdef TPM_AGENT_FORCE_MODE
    /* Test-only override: lets QEMU exercise the hook path without a shell. */
    m->aip = m->probe = m->flash = FALSE;
    m->hook = TRUE;
#ifdef TPM_AGENT_FORCE_TRIGGER
    m->trigger = TRUE;
    ap("mode=FORCED(HOOK,TRIGGER)\n");
#else
    ap("mode=FORCED(HOOK)\n");
#endif
    return;
#endif

    EFI_LOADED_IMAGE_PROTOCOL *li = NULL;
    if (EFI_ERROR(gBS->HandleProtocol(ImageHandle, &gEfiLoadedImageProtocolGuid,
                                      (VOID **)&li)) || !li ||
        !li->LoadOptions || !li->LoadOptionsSize) {
        ap("mode=DEFAULT(AIP,PROBE,FLASH)\n");
        return;
    }

    CHAR8 opts[128];
    UINTN n = li->LoadOptionsSize < sizeof(opts) - 1
                  ? li->LoadOptionsSize : sizeof(opts) - 1;
    for (UINTN i = 0; i < n; ++i) {
        CHAR8 c = ((CHAR8 *)li->LoadOptions)[i];
        if (c >= 'a' && c <= 'z') c = (CHAR8)(c - 32);
        opts[i] = c;
    }
    opts[n] = 0;
    ap("load_options=\""); ap(opts); ap("\"\n");

    /* Explicit option string overrides the safe defaults. */
    m->aip = m->probe = m->flash = FALSE;
    CHAR8 *tok = opts;
    while (*tok) {
        while (*tok == ',' || *tok == ' ' || *tok == ';' || *tok == '|') ++tok;
        if (!*tok) break;
        CHAR8 *end = tok;
        while (*end && *end != ',' && *end != ' ' && *end != ';' && *end != '|') ++end;
        CHAR8 save = *end;
        *end = 0;
        if (CompareMem(tok, "ALL", 3) == 0) {
            m->aip = m->probe = m->flash = TRUE;
        } else if (CompareMem(tok, "AIP", 3) == 0) {
            m->aip = TRUE;
        } else if (CompareMem(tok, "PROBE", 5) == 0) {
            m->probe = TRUE;
        } else if (CompareMem(tok, "FLASH", 5) == 0) {
            m->flash = TRUE;
        } else if (CompareMem(tok, "HOOK", 4) == 0) {
            m->hook = TRUE;
        } else if (CompareMem(tok, "TRIGGER", 7) == 0) {
            m->hook = m->trigger = TRUE;
        } else if (CompareMem(tok, "NONE", 4) == 0) {
            m->aip = m->probe = m->flash = m->hook = m->trigger = FALSE;
            m->f5b640aa = FALSE;
        } else if (CompareMem(tok, "F5B640AA", 8) == 0) {
            m->f5b640aa = TRUE;
        } else if (CompareMem(tok, "AMI", 3) == 0) {
            m->f5b640aa = TRUE;
        } else if (CompareMem(tok, "VENDOR", 6) == 0) {
            m->vendor = TRUE;
        } else {
            ap("unknown mode token: "); ap(tok); ap("\n");
        }
        *end = save;
        tok = save ? end + 1 : end;
    }
    ap("mode=AIP="); an(m->aip ? 1 : 0);
    ap(" PROBE="); an(m->probe ? 1 : 0);
    ap(" FLASH="); an(m->flash ? 1 : 0);
    ap(" HOOK="); an(m->hook ? 1 : 0);
    ap(" TRIGGER="); an(m->trigger ? 1 : 0);
    ap(" F5B640AA="); an(m->f5b640aa ? 1 : 0);
    ap(" VENDOR="); an(m->vendor ? 1 : 0); ap("\n");
}

/* ------------------------- AIP dump ------------------------- */

typedef EFI_STATUS (EFIAPI *AIP_GET_INFO)(VOID *This, EFI_GUID *InformationType,
                                          VOID **InformationBlock,
                                          UINTN *InformationBlockSize);
typedef EFI_STATUS (EFIAPI *AIP_GET_SUPPORTED)(VOID *This,
                                               EFI_GUID **InfoTypesBuffer,
                                               UINTN *InfoTypesBufferCount);
typedef struct {
    AIP_GET_INFO      GetInformation;
    VOID              *SetInformation;   /* deliberately never called */
    AIP_GET_SUPPORTED GetSupportedTypes;
} AIP_PROTOCOL;

static void dump_block(const CHAR8 *label, EFI_GUID *type, VOID *rec, UINTN sz)
{
    ap("  "); ap(label); ap(" type="); aguid(type);
    ap(" size="); an(sz); ap("\n");
    if (!sz || !rec) return;

    UINTN shown = sz > 128 ? 128 : sz;
    ap("  "); ap(label); ap(" data="); ab(rec, shown); ap("\n");

    if (sz >= 0x12) {
        UINT16 rlen = *(UINT16 *)((UINT8 *)rec + 0x10);
        ap("  "); ap(label); ap(" rec_len16="); an(rlen); ap("\n");
        if (rlen && rlen <= 0x40 && sz >= 0x12 + rlen) {
            const UINT8 *s = (const UINT8 *)rec + 0x12;
            int printable = 1;
            for (UINTN i = 0; i < rlen; ++i)
                if (s[i] < 0x20 || s[i] > 0x7e) { printable = 0; break; }
            ap("  "); ap(label); ap(" rec_bytes="); ab(s, rlen); ap("\n");
            if (printable) {
                ap("  "); ap(label); ap(" rec_ascii=\"");
                for (UINTN i = 0; i < rlen && loglen + 1 < sizeof(logbuf); ++i)
                    logbuf[loglen++] = (CHAR8)s[i];
                ap("\"\n");
            }
        }
    }
}

static void query_type(AIP_PROTOCOL *aip, const CHAR8 *label, EFI_GUID *type)
{
    VOID *rec = NULL;
    UINTN sz = 0;
    EFI_STATUS st = aip->GetInformation(aip, type, &rec, &sz);
    ap("  "); ap(label); ap(" GetInfo st="); ax((UINT64)st, 16); ap("\n");
    if (!EFI_ERROR(st)) dump_block(label, type, rec, sz);
}

static void run_aip(void)
{
    ap("\n=== MODE AIP ===\n");
    emit();
    EFI_HANDLE *handles = NULL;
    UINTN count = 0;
    EFI_STATUS st = EFI_NOT_FOUND;
    if (gBS && gBS->LocateHandleBuffer)
        st = gBS->LocateHandleBuffer(ByProtocol, &AIP_PROTO_GUID, NULL, &count, &handles);
    ap("LocateHandleBuffer st="); ax((UINT64)st, 16); ap(" count="); an(count); ap("\n");
    emit();

    if (EFI_ERROR(st) || !handles) return;
    UINTN max_handles = count < 32 ? count : 32;
    for (UINTN h = 0; h < max_handles; ++h) {
        AIP_PROTOCOL *aip = NULL;
        ap("handle["); an(h); ap("]="); ax((UINT64)(UINTN)handles[h], 16); ap("\n");
        st = gBS->HandleProtocol(handles[h], &AIP_PROTO_GUID, (VOID **)&aip);
        ap("  HandleProtocol st="); ax((UINT64)st, 16);
        ap(" iface="); ax((UINT64)(UINTN)aip, 16); ap("\n");
        emit();
        if (EFI_ERROR(st) || !aip || !aip->GetInformation) continue;

        ap("  fn0="); ax((UINT64)(UINTN)aip->GetInformation, 16);
        ap(" fn1="); ax((UINT64)(UINTN)aip->SetInformation, 16);
        ap(" fn2="); ax((UINT64)(UINTN)aip->GetSupportedTypes, 16); ap("\n");

        if (aip->GetSupportedTypes) {
            EFI_GUID *types = NULL;
            UINTN ntypes = 0;
            st = aip->GetSupportedTypes(aip, &types, &ntypes);
            ap("  GetSupportedTypes st="); ax((UINT64)st, 16);
            ap(" n="); an(ntypes); ap("\n");
            emit();
            if (!EFI_ERROR(st) && types) {
                UINTN max_types = ntypes < 64 ? ntypes : 64;
                for (UINTN i = 0; i < max_types; ++i) {
                    ap("  type["); an(i); ap("]="); aguid(&types[i]); ap("\n");
                    VOID *rec = NULL;
                    UINTN sz = 0;
                    EFI_STATUS qs = aip->GetInformation(aip, &types[i], &rec, &sz);
                    ap("    GetInfo st="); ax((UINT64)qs, 16); ap("\n");
                    if (!EFI_ERROR(qs)) dump_block("supported", &types[i], rec, sz);
                    emit();
                }
            }
        }
        query_type(aip, "AUTH", &GUID_AUTH);
        query_type(aip, "POLICY", &GUID_POLICY);
        query_type(aip, "NONCE", &GUID_NONCE);
        emit();
    }
    gBS->FreePool(handles);
}

/* ------------------------- f5b640aa plaintext record dump ------------------------- */

static void run_f5b640aa(void)
{
    ap("\n=== MODE F5B640AA ===\n");
    emit();
    EFI_HANDLE *handles = NULL;
    UINTN count = 0;
    EFI_STATUS st = EFI_NOT_FOUND;
    if (gBS && gBS->LocateHandleBuffer)
        st = gBS->LocateHandleBuffer(ByProtocol, &GUID_F5B640AA, NULL, &count, &handles);
    ap("LocateHandleBuffer(F5B640AA) st=0x"); ax((UINT64)st, 16);
    ap(" count="); an(count); ap("\n");
    emit();
    if (EFI_ERROR(st) || !handles) return;
    UINTN max_handles = count < 32 ? count : 32;
    for (UINTN h = 0; h < max_handles; ++h) {
        AIP_PROTOCOL *iface = NULL;
        ap("handle["); an(h); ap("]="); ax((UINT64)(UINTN)handles[h], 16); ap("\n");
        st = gBS->HandleProtocol(handles[h], &GUID_F5B640AA, (VOID **)&iface);
        ap("  HandleProtocol st=0x"); ax((UINT64)st, 16);
        ap(" iface="); ax((UINT64)(UINTN)iface, 16); ap("\n");
        emit();
        if (EFI_ERROR(st) || !iface || !iface->GetInformation) continue;
        VOID *rec = NULL;
        UINTN sz = 0;
        EFI_STATUS qs = iface->GetInformation(iface, &GUID_F5B640AA, &rec, &sz);
        ap("  GetInfo(AUTH) st=0x"); ax((UINT64)qs, 16);
        ap(" size="); an(sz); ap("\n");
        emit();
        if (!EFI_ERROR(qs) && rec) {
            dump_block("AUTH_F5B640AA", &GUID_F5B640AA, rec, sz);
        }
    }
    gBS->FreePool(handles);
}

static void run_vendor(void)
{
    ap("\n=== MODE VENDOR ===\n");
    emit();

    /* Locate the ESP filesystem (read-only). */
    EFI_HANDLE *handles = NULL;
    UINTN nh = 0;
    EFI_STATUS st = EFI_NOT_FOUND;
    if (!gBS || !gBS->LocateHandleBuffer) return;
    st = gBS->LocateHandleBuffer(ByProtocol, &gEfiSimpleFileSystemProtocolGuid,
                                 NULL, &nh, &handles);
    if (EFI_ERROR(st) || !handles || !nh) {
        ap("no ESP filesystem found\n");
        return;
    }

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = NULL;
    st = gBS->HandleProtocol(handles[0], &gEfiSimpleFileSystemProtocolGuid,
                             (VOID **)&fs);
    gBS->FreePool(handles);
    if (EFI_ERROR(st) || !fs) return;

    EFI_FILE_PROTOCOL *root = NULL, *file = NULL;
    st = fs->OpenVolume(fs, &root);
    if (EFI_ERROR(st) || !root) return;

    st = root->Open(root, &file, L"VENDOR.BIN", EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(st) || !file) {
        ap("VENDOR.BIN not found on ESP\n");
        root->Close(root);
        return;
    }

    /* Determine file size. */
    EFI_FILE_INFO info;
    UINTN info_size = sizeof(info);
    st = file->GetInfo(file, &gEfiFileInfoGuid, &info_size, &info);
    if (EFI_ERROR(st)) {
        file->Close(file);
        root->Close(root);
        return;
    }
    UINTN sz = (UINTN)info.FileSize;
    if (sz == 0 || sz > MAX_PAYLOAD) {
        ap("VENDOR.BIN size invalid\n");
        file->Close(file);
        root->Close(root);
        return;
    }

    UINT8 *buf = AllocatePool(sz);
    if (!buf) {
        file->Close(file);
        root->Close(root);
        return;
    }

    st = file->Read(file, &sz, buf);
    file->Close(file);
    root->Close(root);
    if (EFI_ERROR(st)) {
        gBS->FreePool(buf);
        return;
    }

    ap("VENDOR.BIN size="); an(sz); ap("\n");

    /* Parse as a sequence of 6-byte TLV entries:
       u16 tag (LE) + u32 value (LE), starting at offset 0. */
    UINTN pos = 0;
    UINTN entries = 0;
    while (pos + 6 <= sz) {
        UINT16 tag = (UINT16)(buf[pos] | (buf[pos + 1] << 8));
        UINT32 val = (UINT32)buf[pos + 2] | ((UINT32)buf[pos + 3] << 8) |
                     ((UINT32)buf[pos + 4] << 16) | ((UINT32)buf[pos + 5] << 24);
        ap("  tlv["); an(entries); ap("] tag=0x"); ax(tag, 4);
        ap(" val=0x"); ax(val, 8); ap("\n");
        pos += 6;
        ++entries;
        if (entries >= 64) break;
    }
    ap("total tlv entries="); an(entries); ap("\n");

    gBS->FreePool(buf);
    emit();
}

/* ------------------------- flash transport ------------------------- */

static void delay30(void)
{
    if (gBS && gBS->Stall) gBS->Stall(30);
}

static INTN wait_ready(void)
{
    for (UINTN i = 0; i < MAX_ITER; ++i) {
        if ((inb8(g_status_port) & 0x02) == 0) return 0;
        delay30();
    }
    return -1;
}

static INTN wait_write_ready(void)
{
    for (UINTN i = 0; i < MAX_ITER; ++i) {
        UINT8 b = inb8(g_status_port);
        if ((b & 0x02) == 0) return 0;
        if ((b & 0x04) == 0) return -2;
        delay30();
    }
    return -1;
}

static INTN wait_read_ready(void)
{
    for (UINTN i = 0; i < MAX_ITER; ++i) {
        UINT8 b = inb8(g_status_port);
        if ((b & 0x04) == 0) return -2;
        if ((b & 0x01) != 0) return 0;
        delay30();
    }
    return -1;
}

static void put32_le(UINT8 *p, UINT32 v)
{
    p[0] = (UINT8)(v & 0xFF);
    p[1] = (UINT8)((v >> 8) & 0xFF);
    p[2] = (UINT8)((v >> 16) & 0xFF);
    p[3] = (UINT8)((v >> 24) & 0xFF);
}

static UINT32 get32_le(const UINT8 *p)
{
    return (UINT32)p[0] | ((UINT32)p[1] << 8) |
           ((UINT32)p[2] << 16) | ((UINT32)p[3] << 24);
}

static INTN write_io_buf(const UINT8 *src, UINT32 len)
{
    if (g_byte_mode) {
        for (UINT32 i = 0; i < len; ++i) {
            INTN r = wait_write_ready();
            if (r) return r;
            outb8(g_data_port, src[i]);
        }
    } else {
        UINT32 words = (len + 3) / 4;
        for (UINT32 i = 0; i < words; ++i) {
            INTN r = wait_write_ready();
            if (r) return r;
            UINT32 v = 0;
            for (UINT32 j = 0; j < 4; ++j) {
                UINTN idx = i * 4 + j;
                v |= (idx < len ? (UINT32)src[idx] : 0U) << (j * 8);
            }
            for (UINT32 j = 0; j < 4; ++j) {
                r = wait_write_ready();
                if (r) return r;
                outb8(g_data_port, (UINT8)(v >> (j * 8)));
            }
        }
    }
    return wait_ready();
}

static INTN read_status_byte(UINT8 *raw)
{
    for (UINTN i = 0; i < MAX_ITER; ++i) {
        if ((inb8(g_status_port) & 0x01) != 0) break;
        delay30();
        if (i == MAX_ITER - 1) return -1;
    }
    *raw = inb8(g_data_port);
    switch (*raw) {
    case 0xA0: return 0;
    case 0xA1: return -0x0E;
    case 0xA2: return -0x03;
    case 0xA3: return -0x02;
    case 0xA4: return -0x15;
    case 0xA5: return -0x08;
    case 0xA6: return -0x07;
    case 0xA7: return -0x12;
    case 0xA8: return -0x10;
    default:   return 0;
    }
}

static INTN read_io_status(UINT8 *raw)
{
    for (UINTN i = 0; i < STATUS_MAX; ++i) {
        UINT8 b = inb8(g_status_port);
        if ((b & 0x04) == 0) return read_status_byte(raw);
        if ((b & 0x01) != 0) (void)inb8(g_data_port);
        delay30();
    }
    *raw = 0xFF;
    return -1;
}

static INTN read_io_buf(UINT32 *count, UINT8 *dst, UINT32 max)
{
    *count = 0;
    if (g_byte_mode) {
        for (UINT32 i = 1; i <= max; ++i) {
            INTN r = wait_read_ready();
            if (r) return r;
            dst[i - 1] = inb8(g_data_port);
            *count = i;
        }
    } else {
        UINT32 words = (max + 3) / 4;
        for (UINT32 i = 0; i < words; ++i) {
            INTN r = wait_read_ready();
            if (r) return r;
            UINT32 v = 0;
            for (UINT32 j = 0; j < 4; ++j)
                v |= (UINT32)inb8(g_data_port) << (j * 8);
            for (UINT32 j = 0; j < 4; ++j) {
                UINTN idx = i * 4 + j;
                if (idx < max) dst[idx] = (UINT8)(v >> (j * 8));
                *count = (UINT32)idx + 1;
            }
        }
    }
    return 0;
}

static INTN send_io_command(UINT32 tag)
{
    INTN r;
    UINT8 t[4];

    for (UINTN i = 0; i < MAX_ITER; ++i) {
        if ((inb8(g_status_port) & 0x04) == 0) break;
        delay30();
        if (i == MAX_ITER - 1) return -1;
    }
    r = wait_ready();
    if (r) return r;
    for (UINTN i = 0; i < MAX_ITER && (inb8(g_status_port) & 0x01) != 0; ++i)
        (void)inb8(g_data_port);
    outb8(g_status_port, 0xD7);
    r = wait_ready();
    if (r) return r;
    for (UINTN i = 0; i < MAX_ITER; ++i) {
        if ((inb8(g_status_port) & 0x04) != 0) {
            put32_le(t, tag);
            return write_io_buf(t, 4);
        }
        delay30();
    }
    return -1;
}

static void probe_pair(UINT16 base, BOOLEAN byte_mode, const CHAR8 *label)
{
    g_data_port = base;
    g_status_port = (UINT16)(base + 4);
    g_byte_mode = byte_mode;

    ap("\n["); ap(label); ap("] base=0x"); ax(base, 4);
    ap(" status=0x"); ax(g_status_port, 4);
    ap(" mode="); ap(byte_mode ? "byte" : "dword"); ap("\n");

    UINT8 s0 = inb8(g_status_port);
    UINT8 d0 = inb8(g_data_port);
    ap("raw status=0x"); ax(s0, 2); ap(" data=0x"); ax(d0, 2); ap("\n");
    for (UINTN i = 0; i < 3; ++i) {
        delay30();
        ap("s"); an(i); ap("=0x"); ax(inb8(g_status_port), 2); ap(" ");
    }
    ap("\n");
    emit();

    INTN r = send_io_command(TAG_SETUP);
    ap("setup_tag r="); ai(r); ap("\n");
    if (!r) {
        UINT8 t[4];
        put32_le(t, SAMPLE_BYTES);
        r = write_io_buf(t, 4);
        ap("setup_len r="); ai(r); ap("\n");
        if (!r) {
            UINT8 st = 0;
            r = read_io_status(&st);
            ap("setup_status r="); ai(r); ap(" raw=0x"); ax(st, 2); ap("\n");
        }
    }

    if (!r) {
        r = send_io_command(TAG_READ);
        ap("read_tag r="); ai(r); ap("\n");
        if (!r) {
            UINT8 t[4];
            UINT8 buf[SAMPLE_BYTES];
            UINT32 got = 0;
            put32_le(t, 0);
            r = write_io_buf(t, 4);
            ap("read_offset r="); ai(r); ap("\n");
            if (!r) {
                put32_le(t, SAMPLE_BYTES);
                r = write_io_buf(t, 4);
                ap("read_size r="); ai(r); ap("\n");
            }
            if (!r) {
                r = read_io_buf(&got, buf, SAMPLE_BYTES);
                ap("read_data r="); ai(r); ap(" got="); an(got); ap(" hex=");
                ab(buf, got); ap("\n");
            }
        }
    } else {
        ap("skipped read handshake\n");
    }
    emit();
}

static void run_probe(void)
{
    ap("\n=== MODE PROBE ===\n");
    UINT32 a, b, c, d;
    cpuid(0, &a, &b, &c, &d);
    BOOLEAN amd = (b == 0x68747541U && d == 0x69746e65U && c == 0x444d4163U);
    ap("cpuid vendor b=0x"); ax(b, 8); ap(" c=0x"); ax(c, 8);
    ap(" d=0x"); ax(d, 8); ap(" amd="); an(amd ? 1 : 0); ap("\n");
    emit();

    probe_pair(FLASH_BASE_AMD, TRUE, "AMD");
    probe_pair(FLASH_BASE_INTEL, FALSE, "INTEL");
    probe_pair(FLASH_BASE_ALT, TRUE, "ALT");
}

static void detect_interface(void)
{
    UINT32 a, b, c, d;
    BOOLEAN amd = FALSE;

    cpuid(0, &a, &b, &c, &d);
    if (b == 0x68747541U && d == 0x69746e65U && c == 0x444d4163U)
        amd = TRUE;

    g_byte_mode = amd;
    UINT16 base = amd ? FLASH_BASE_AMD : FLASH_BASE_INTEL;
    g_data_port = base;
    g_status_port = (UINT16)(base + 4);

    ap("cpu="); ap(amd ? "AMD" : "other");
    ap(" base=0x"); ax(base, 4); ap(" status=0x"); ax(g_status_port, 4);
    ap(" byte_mode="); an(g_byte_mode ? 1 : 0); ap("\n");

    UINTN sz = 16;
    UINT8 feat[16];
    EFI_STATUS st = gRT->GetVariable(L"LenovoBiosFeature", &LENOVO_FEATURE_GUID,
                                     NULL, &sz, feat);
    if (!EFI_ERROR(st) && sz >= 1 && (feat[0] & 0x08) != 0) {
        BOOLEAN dword_mode = (feat[0] >> 4) & 1;
        g_byte_mode = !dword_mode;
        ap("LenovoBiosFeature=0x"); ax(feat[0], 2);
        ap(" override byte_mode="); an(g_byte_mode ? 1 : 0); ap("\n");
    } else {
        ap("LenovoBiosFeature st="); ax((UINT64)st, 16); ap("\n");
    }
    emit();
}

static INTN read_flash_pages(UINT32 offset, UINT8 *dst, UINTN len,
                             const CHAR8 *label)
{
    UINTN pages = (len + PAGE - 1) / PAGE;
    UINT32 total = (UINT32)(pages * PAGE);
    UINT8 tag[4];
    UINT8 status = 0;
    UINT8 *buf = NULL;
    UINTN done = 0;
    UINT32 cur = offset;
    INTN r;

    ap("["); ap(label); ap("] offset="); ax(offset, 8);
    ap(" len=0x"); ax((UINT64)len, 8); ap(" pages="); an(pages); ap("\n");
    emit();

    buf = AllocatePool(PAGE);
    if (!buf) return -9;

    r = send_io_command(TAG_SETUP);
    if (r) { ap("["); ap(label); ap("] setup tag failed\n"); goto out; }
    put32_le(tag, total);
    r = write_io_buf(tag, 4);
    if (r) { ap("["); ap(label); ap("] setup len failed\n"); goto out; }
    r = read_io_status(&status);
    if (r) {
        ap("["); ap(label); ap("] setup status failed raw="); ax(status, 2); ap("\n");
        goto out;
    }
    ap("["); ap(label); ap("] setup status="); ax(status, 2); ap("\n");
    emit();

    for (UINTN page = 0; page < pages; ++page) {
        UINT32 actual = 0;
        r = send_io_command(TAG_READ);
        if (r) { ap("page tag failed\n"); break; }
        put32_le(tag, cur);
        r = write_io_buf(tag, 4);
        if (r) { ap("page offset failed\n"); break; }
        put32_le(tag, PAGE);
        r = write_io_buf(tag, 4);
        if (r) { ap("page size failed\n"); break; }
        r = read_io_buf(&actual, buf, PAGE);
        if (r) { ap("page data failed actual="); an(actual); ap("\n"); break; }
        r = read_io_status(&status);
        if (r) { ap("page status failed raw="); ax(status, 2); ap("\n"); break; }

        UINTN want = len - done;
        if (want > PAGE) want = PAGE;
        if (want > actual) want = actual;
        gBS->CopyMem(dst + done, buf, want);
        done += want;
        cur += PAGE;

        ap("["); ap(label); ap("] page "); an(page + 1); ap("/"); an(pages);
        ap(" actual="); an(actual); ap(" done=0x"); ax((UINT64)done, 8); ap("\n");
        emit();
    }

out:
    if (buf) gBS->FreePool(buf);
    if (done == len) return 0;
    ap("["); ap(label); ap("] short read 0x"); ax((UINT64)done, 8);
    ap("/0x"); ax((UINT64)len, 8); ap("\n");
    emit();
    return -1;
}

static void run_flash(void)
{
    ap("\n=== MODE FLASH ===\n");
    detect_interface();

    UINT8 *header = AllocatePool(PAGE);
    if (!header) { ap("header alloc failed\n"); emit(); return; }
    gBS->SetMem(header, PAGE, 0);

    INTN r = read_flash_pages(0, header, PAGE, "header");
    EFI_STATUS wf = write_file(L"TPMAGENT_HDR.BIN", header, PAGE);
    ap("header file st="); ax((UINT64)wf, 16); ap("\n");
    emit();
    if (r) { ap("header read failed\n"); emit(); gBS->FreePool(header); return; }

    UINT32 magic = get32_le(header + 0x00);
    UINT32 version = get32_le(header + 0x04);
    UINT32 size = get32_le(header + 0x08);
    ap("magic="); ax(magic, 8); ap(" version="); an(version);
    ap(" size=0x"); ax(size, 8); ap("\n");
    emit();

    if (magic != 0x444D5054U || version != 1 || size == 0 || size > MAX_PAYLOAD) {
        ap("header mismatch; payload skipped\n");
        emit();
        gBS->FreePool(header);
        return;
    }

    UINT8 *payload = AllocatePool(size);
    if (!payload) { ap("payload alloc failed\n"); emit(); gBS->FreePool(header); return; }
    r = read_flash_pages(PAGE, payload, size, "payload");
    wf = write_file(L"TPMAGENT_PAY.BIN", payload, size);
    ap("payload file st="); ax((UINT64)wf, 16); ap("\n");
    ap("payload read "); ap(r == 0 ? "OK" : "FAILED"); ap("\n");
    gBS->FreePool(payload);
    gBS->FreePool(header);
    emit();
}

/* ------------------------- log-and-block submit hook ------------------------- */

typedef EFI_STATUS(EFIAPI *SUBMIT_FN)(VOID *This, UINTN CommandSize,
                                       VOID *CommandBuffer, UINTN ResponseSize,
                                       VOID *ResponseBuffer);
typedef EFI_STATUS (*RESET_AUTH_FN)(VOID);

/* section1.pe @0x2d18, through the relative call to Tpm2HierarchyChangeAuth. */
static const UINT8 SIG_RESET_AUTH[30] = {
    0x40,0x55,0x53,0x56,0x57,0x41,0x56,0x41,0x57,0x48,
    0x8d,0x6c,0x24,0xa8,0x48,0x81,0xec,0x58,0x01,0x00,
    0x00,0x33,0xc9,0x33,0xd2,0xe8,0x5e,0x41,0x00,0x00
};

static SUBMIT_FN g_orig[MAX_HOOKS];
static VOID *g_iface_of[MAX_HOOKS];
static UINTN g_nhooks = 0;
static UINTN g_ncaptured = 0;

static EFI_STATUS EFIAPI hook_submit(VOID *This, UINTN CommandSize,
                                     VOID *CommandBuffer, UINTN ResponseSize,
                                     VOID *ResponseBuffer)
{
    (void)ResponseSize; (void)ResponseBuffer;
    const UINT8 *cmd = (const UINT8 *)CommandBuffer;
    UINT32 cc = 0;
    if (cmd && CommandSize >= 10) {
        cc = ((UINT32)cmd[6] << 24) | ((UINT32)cmd[7] << 16) |
             ((UINT32)cmd[8] << 8) | (UINT32)cmd[9];
    }
    ++g_ncaptured;
    ap("\nBLOCKED cc=0x"); ax(cc, 8);
    ap(" n="); an(g_ncaptured); ap(" size="); an(CommandSize);
    ap(" this="); ax((UINT64)(UINTN)This, 16);
    if (cc == 0x129 || cc == 0x20000129) ap(" *** HIERARCHY_CHANGE_AUTH ***");
    ap("\n cmd="); ab(cmd, CommandSize > 768 ? 768 : CommandSize); ap("\n");
    emit();
    /* Deliberately do NOT forward: no TPM command is sent. */
    return EFI_UNSUPPORTED;
}

static void install_on_guid(EFI_GUID *guid, const CHAR8 *name)
{
    EFI_HANDLE *handles = NULL;
    UINTN count = 0;
    EFI_STATUS st = EFI_NOT_FOUND;
    if (gBS && gBS->LocateHandleBuffer)
        st = gBS->LocateHandleBuffer(ByProtocol, guid, NULL, &count, &handles);
    ap("\nPROTO "); ap(name); ap(" st=0x"); ax((UINT64)st, 16);
    ap(" count="); an(count); ap("\n");
    emit();
    if (EFI_ERROR(st) || !handles) return;

    for (UINTN i = 0; i < count && g_nhooks < MAX_HOOKS; ++i) {
        VOID *iface = NULL;
        st = gBS->HandleProtocol(handles[i], guid, &iface);
        if (EFI_ERROR(st) || !iface) continue;
        SUBMIT_FN *slot = (SUBMIT_FN *)((UINT8 *)iface + SUBMIT_OFF);
        SUBMIT_FN prev = *slot;
        ap("  iface="); ax((UINT64)(UINTN)iface, 16);
        ap(" slot="); ax((UINT64)(UINTN)prev, 16); ap("\n");
        if (!prev || prev == hook_submit) continue;
        g_orig[g_nhooks] = prev;
        g_iface_of[g_nhooks] = iface;
        ++g_nhooks;
        *slot = hook_submit;
        ap("  INSTALLED #"); an(g_nhooks); ap("\n");
        emit();
    }
    gBS->FreePool(handles);
}

static void uninstall_all(void)
{
    for (UINTN i = 0; i < g_nhooks; ++i) {
        SUBMIT_FN *slot = (SUBMIT_FN *)((UINT8 *)g_iface_of[i] + SUBMIT_OFF);
        *slot = g_orig[i];
    }
    ap("\nRESTORED hooks="); an(g_nhooks); ap("\n");
    g_nhooks = 0;
    emit();
}

static RESET_AUTH_FN find_reset_auth(EFI_HANDLE ImageHandle)
{
    EFI_MEMORY_DESCRIPTOR *map = NULL;
    UINT64 self_lo = 0, self_hi = 0;
    EFI_LOADED_IMAGE_PROTOCOL *li = NULL;
    if (!EFI_ERROR(gBS->HandleProtocol(ImageHandle,
                         &gEfiLoadedImageProtocolGuid, (VOID **)&li)) && li) {
        self_lo = (UINT64)(UINTN)li->ImageBase;
        self_hi = self_lo + li->ImageSize;
        ap("SELF "); ax(self_lo, 16); ap("-"); ax(self_hi, 16); ap("\n");
    }
    UINTN mapSize = 0, mapKey = 0, descSize = 0;
    UINT32 descVer = 0;
    EFI_STATUS st = gBS->GetMemoryMap(&mapSize, NULL, &mapKey, &descSize, &descVer);
    ap("GETMAP1 st=0x"); ax((UINT64)st, 16);
    ap(" size="); an(mapSize); ap(" dsz="); an(descSize); ap("\n");
    if (!descSize) return NULL;
    st = gBS->AllocatePool(EfiBootServicesData, mapSize + 8 * descSize, (VOID **)&map);
    if (EFI_ERROR(st) || !map) return NULL;
    st = gBS->GetMemoryMap(&mapSize, map, &mapKey, &descSize, &descVer);
    ap("GETMAP2 st=0x"); ax((UINT64)st, 16); ap("\n");
    if (EFI_ERROR(st)) return NULL;

    UINTN ndesc = mapSize / descSize;
    for (UINTN i = 0; i < ndesc; ++i) {
        EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)map + i * descSize);
        if (d->Type != EfiBootServicesCode &&
            d->Type != EfiRuntimeServicesCode) continue;
        UINT8 *base = (UINT8 *)(UINTN)d->PhysicalStart;
        UINT64 bytes = d->NumberOfPages * 4096;
        if (!base || bytes < sizeof(SIG_RESET_AUTH)) continue;
        ap("SCAN type="); an(d->Type); ap(" @"); ax(d->PhysicalStart, 16);
        ap(" bytes="); an(bytes); ap("\n");
        for (UINT64 off = 0; off + sizeof(SIG_RESET_AUTH) <= bytes; ++off) {
            UINT64 addr = (UINT64)(UINTN)&base[off];
            if (self_hi && addr >= self_lo && addr < self_hi) continue;
            if (base[off] != SIG_RESET_AUTH[0]) continue;
            if (CompareMem(&base[off], SIG_RESET_AUTH, sizeof(SIG_RESET_AUTH)) == 0) {
                ap("FOUND @"); ax(addr, 16); ap("\n");
                emit();
                gBS->FreePool(map);
                return (RESET_AUTH_FN)(UINTN)addr;
            }
        }
    }
    ap("NOT_FOUND\n");
    gBS->FreePool(map);
    return NULL;
}

static void run_hook(EFI_HANDLE ImageHandle, BOOLEAN trigger)
{
    ap("\n=== MODE HOOK"); ap(trigger ? " + TRIGGER" : ""); ap(" ===\n");
    emit();
    install_on_guid(&GUID_TPM2, "TPM2");
    install_on_guid(&GUID_TPM12, "TPM12");
    ap("\nARMED hooks="); an(g_nhooks); ap("\n");
    emit();
    if (!g_nhooks) { ap("NO_HOOK_ABORT\n"); emit(); return; }

    if (trigger) {
        RESET_AUTH_FN fn = find_reset_auth(ImageHandle);
        if (fn) {
            gBS->SetWatchdogTimer(30, 0, 0, NULL);
            ap("CALLING reset_auth\n");
            emit();
            EFI_STATUS st = fn();
            ap("reset_auth st=0x"); ax((UINT64)st, 16); ap("\n");
            gBS->SetWatchdogTimer(0, 0, 0, NULL);
        } else {
            ap("NO_TRIGGER\n");
        }
        emit();
    }
    uninstall_all();
    ap("DONE captured="); an(g_ncaptured); ap("\n");
    emit();
}

/* ------------------------- entry point ------------------------- */

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    InitializeLib(ImageHandle, SystemTable);
    /* Fail-safe watchdog: arm once at entry, disarm before a normal return so
       a wedged phase cannot leave the agent (or the speaker) latched forever. */
    if (gBS && gBS->SetWatchdogTimer) gBS->SetWatchdogTimer(300, 0, 0, NULL);
    beep();
    say(L"TPMAGENT - starting\r\n");

    ap("TPMAGENT v2\n");
    log_time();
    MODES modes;
    parse_modes(ImageHandle, &modes);
    emit();

    if (modes.aip) run_aip();
    if (modes.probe) run_probe();
    if (modes.flash) run_flash();
    if (modes.f5b640aa) run_f5b640aa();
    if (modes.hook) run_hook(ImageHandle, modes.trigger);
    if (modes.vendor) run_vendor();

    ap("\nDONE\n");
    say(L"TPMAGENT DONE\r\n");
    emit();
    beep();
    if (gBS && gBS->SetWatchdogTimer) gBS->SetWatchdogTimer(0, 0, 0, NULL);
    return EFI_SUCCESS;
}
