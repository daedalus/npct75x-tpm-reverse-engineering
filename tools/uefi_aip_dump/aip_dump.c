/* Read-only UEFI dump of EFI_ADAPTER_INFORMATION_PROTOCOL records.
 *
 * The Nuvoton FMP DXE reads its PLATFORM authValue and cached policy record
 * through the standard EFI Adapter Information Protocol
 * (e5dd1403-d622-c24e-8488-c71b17f5e802), using InformationType GUIDs
 * f5b640aa-8701-364e-be59-0504efebc417 (plaintext auth string) and
 * ac61fe57-65dd-5240-b539-c7b42a868668 (cached policy).  Those records are
 * not UEFI variables and do not survive into Linux.
 *
 * This agent only calls GetInformation()/GetSupportedTypes().  It never calls
 * SetInformation(), sends no TPM/FUM/policy/vendor command, touches no TIS
 * MMIO, and returns EFI_SUCCESS so BootNext falls through to the OS.  The only
 * write is \AIPDUMP.TXT on the ESP.  One short beep marks start and finish.
 */
#include <efi.h>
#include <efilib.h>

#define AIP_PROTO_GUID_DATA1 0xE5DD1403U
#define AIP_PROTO_GUID_DATA2 0xD622U
#define AIP_PROTO_GUID_DATA3 0xC24EU

static EFI_GUID g_aip_guid = {
    AIP_PROTO_GUID_DATA1, AIP_PROTO_GUID_DATA2, AIP_PROTO_GUID_DATA3,
    {0x84, 0x88, 0xC7, 0x1B, 0x17, 0xF5, 0xE8, 0x02}
};

/* InformationType GUIDs used by the Nuvoton DXE. */
static EFI_GUID GUID_AUTH = {
    0xF5B640AA, 0x8701, 0x364E, {0xBE, 0x59, 0x05, 0x04, 0xEF, 0xEB, 0xC4, 0x17}
};
static EFI_GUID GUID_POLICY = {
    0xAC61FE57, 0x65DD, 0x5240, {0xB5, 0x39, 0xC7, 0xB4, 0x2A, 0x86, 0x86, 0x68}
};
static EFI_GUID GUID_NONCE = {
    0xF7486A10, 0x0DD3, 0x4927, {0xA3, 0x7C, 0xD8, 0x92, 0xB3, 0xA6, 0x9E, 0xE1}
};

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

static CHAR8 logbuf[32768];
static UINTN loglen = 0;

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

/* One short PC-speaker beep (~120 ms, ~1 kHz) via PIT channel 2. */
static void beep(void)
{
    UINT8 s;
    outb8(0x43, 0xB6);
    outb8(0x42, 0xA9);
    outb8(0x42, 0x04);
    s = inb8(0x61);
    outb8(0x61, (UINT8)(s | 0x03));
    if (gBS && gBS->Stall) gBS->Stall(120000);
    s = inb8(0x61);
    outb8(0x61, (UINT8)(s & ~0x03));
}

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

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    (void)ImageHandle;
    InitializeLib(ImageHandle, SystemTable);

    beep();
    say(L"AIPDUMP start\n");
    ap("AIPDUMP v1\n");
    log_time();

    EFI_HANDLE *handles = NULL;
    UINTN count = 0;
    EFI_STATUS st = EFI_NOT_FOUND;
    if (gBS && gBS->LocateHandleBuffer)
        st = gBS->LocateHandleBuffer(ByProtocol, &g_aip_guid, NULL, &count, &handles);
    ap("LocateHandleBuffer st="); ax((UINT64)st, 16); ap(" count="); an(count); ap("\n");

    if (!EFI_ERROR(st) && handles) {
        UINTN max_handles = count < 32 ? count : 32;
        for (UINTN h = 0; h < max_handles; ++h) {
            AIP_PROTOCOL *aip = NULL;
            ap("handle["); an(h); ap("]="); ax((UINT64)(UINTN)handles[h], 16); ap("\n");
            st = gBS->HandleProtocol(handles[h], &g_aip_guid, (VOID **)&aip);
            ap("  HandleProtocol st="); ax((UINT64)st, 16);
            ap(" iface="); ax((UINT64)(UINTN)aip, 16); ap("\n");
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
                if (!EFI_ERROR(st) && types) {
                    UINTN max_types = ntypes < 64 ? ntypes : 64;
                    for (UINTN i = 0; i < max_types; ++i) {
                        ap("  type["); an(i); ap("]="); aguid(&types[i]); ap("\n");
                        dump_block("supported", &types[i], NULL, 0);
                        VOID *rec = NULL;
                        UINTN sz = 0;
                        EFI_STATUS qs = aip->GetInformation(aip, &types[i], &rec, &sz);
                        ap("    GetInfo st="); ax((UINT64)qs, 16); ap("\n");
                        if (!EFI_ERROR(qs)) dump_block("supported", &types[i], rec, sz);
                    }
                }
            }

            query_type(aip, "AUTH", &GUID_AUTH);
            query_type(aip, "POLICY", &GUID_POLICY);
            query_type(aip, "NONCE", &GUID_NONCE);
        }
        gBS->FreePool(handles);
    }

    ap("\nDONE\n");
    EFI_STATUS wst = write_file(L"AIPDUMP.TXT", logbuf, loglen);
    ap("write_file st="); ax((UINT64)wst, 16); ap("\n");
    say(L"AIPDUMP done\n");
    beep();
    return EFI_SUCCESS;
}
