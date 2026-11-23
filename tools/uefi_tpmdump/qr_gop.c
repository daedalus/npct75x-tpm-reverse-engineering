/* Render arbitrary bytes as a QR code on the visible screen.
 *
 * Primary path: GOP framebuffer via the console-out handle (LocateProtocol
 * faults under OVMF).  Fallback: write the VGA linear framebuffer directly,
 * located through PCI config space.  ConOut is never used -- it faults here.
 */
#include <efi.h>
#include <efilib.h>
#include "qrcodegen.h"

extern void qr_caption_top(volatile unsigned int *fb, unsigned int w,
                           unsigned int pitch, const char *s);
extern void qr_caption_time(volatile unsigned int *fb, unsigned int w,
                            unsigned int pitch);
extern void qr_caption_hex(volatile unsigned int *fb, unsigned int w,
                           unsigned int h, unsigned int pitch,
                           const unsigned char *data, unsigned long len);

static UINT8 qr_temp[qrcodegen_BUFFER_LEN_MAX];
static UINT8 qr_code[qrcodegen_BUFFER_LEN_MAX];

static UINT32 pci_read(UINT8 bus, UINT8 dev, UINT8 fn, UINT8 reg) {
    UINT32 addr = 0x80000000u | ((UINT32)bus << 16) | ((UINT32)dev << 11) |
                  ((UINT32)fn << 8) | (reg & 0xFCu);
    UINT32 val;
    __asm__ __volatile__ ("outl %%eax,%%dx" : : "a"(addr), "d"((UINT16)0xCF8));
    __asm__ __volatile__ ("inl %%dx,%%eax" : "=a"(val) : "d"((UINT16)0xCFC));
    return val;
}

/* Return BAR0 of the first VGA-compatible controller on bus 0. */
static EFI_PHYSICAL_ADDRESS vga_framebuffer(void) {
    for (UINT8 dev = 0; dev < 32; ++dev) {
        UINT32 id = pci_read(0, dev, 0, 0x00);
        if (id == 0xFFFFFFFFu) continue;
        UINT32 cls = pci_read(0, dev, 0, 0x08) >> 16;
        if ((cls & 0xFF00u) != 0x0300u) continue;   /* display controller */
        UINT32 bar = pci_read(0, dev, 0, 0x10);
        if (bar & 1u) continue;                     /* I/O, not memory */
        return (EFI_PHYSICAL_ADDRESS)(bar & 0xFFFFFFF0u);
    }
    return 0;
}

static void qr_paint(volatile UINT32 *fb, UINT32 w, UINT32 h, UINT32 pitch,
                     const UINT8 *data, UINTN len) {
    /* Reserve bands at the top and bottom for the captions. */
    UINT32 qr_area = (h > 200) ? h - 200 : h;
    int qs = qrcodegen_getSize(qr_code);
    int total = qs + 8;                     /* 4-module quiet zone each side */
    UINTN scale = qr_area / (UINTN)total;
    if (scale > w / (UINTN)total) scale = w / (UINTN)total;
    if (scale < 2) scale = 2;
    UINTN side = (UINTN)total * scale;
    UINTN ox = (w > side) ? (w - side) / 2 : 0;
    UINTN oy = 64 + ((qr_area > side) ? (qr_area - side) / 2 : 0);

    for (UINTN y = 0; y < h; ++y)
        for (UINTN x = 0; x < w; ++x)
            fb[y * pitch + x] = 0x00FFFFFF; /* white (BGRX or RGBX alike) */

    for (int my = 0; my < qs; ++my) {
        for (int mx = 0; mx < qs; ++mx) {
            if (!qrcodegen_getModule(qr_code, mx, my)) continue;
            UINTN x0 = ox + (UINTN)(mx + 4) * scale;
            UINTN y0 = oy + (UINTN)(my + 4) * scale;
            for (UINTN dy = 0; dy < scale; ++dy)
                for (UINTN dx = 0; dx < scale; ++dx)
                    fb[(y0 + dy) * pitch + (x0 + dx)] = 0x00000000; /* black */
        }
    }

    qr_caption_top(fb, w, pitch, "WELCOME TO TPMDUMP");
    qr_caption_time(fb, w, pitch);
    qr_caption_hex(fb, w, h, pitch, data, len);
}

/* Hold long enough to photograph.  gBS->Stall() is unreliable here; use the
   real-time clock through Runtime Services instead. */
static UINT64 rdtsc(void) {
    UINT32 lo, hi;
    __asm__ __volatile__ ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((UINT64)hi << 32) | lo;
}

static void qr_hold(void) {
    /* QEMU/OVMF's Stall() returns immediately and GetTime() faults.  A TSC
       busy-loop is the only hold that reliably keeps the image on screen. */
    UINT64 start = rdtsc();
    while (rdtsc() - start < 40000000000ULL) { __builtin_ia32_pause(); }
}

EFI_STATUS qr_show(const UINT8 *data, UINTN len) {
    if (!data || !len || len > 2000) return EFI_INVALID_PARAMETER;
    for (UINTN i = 0; i < len; ++i) qr_temp[i] = data[i];
    if (!qrcodegen_encodeBinary(qr_temp, (size_t)len, qr_code,
                                qrcodegen_Ecc_MEDIUM, 1, 40,
                                qrcodegen_Mask_AUTO, false)) return EFI_OUT_OF_RESOURCES;

    if (gBS && gBS->HandleProtocol && gST && gST->ConsoleOutHandle) {
        EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = NULL;
        EFI_STATUS st = gBS->HandleProtocol(gST->ConsoleOutHandle,
                                            &gEfiGraphicsOutputProtocolGuid,
                                            (VOID **)&gop);
        if (!EFI_ERROR(st) && gop && gop->Mode && gop->Mode->Info &&
            gop->Mode->FrameBufferBase &&
            gop->Mode->Info->PixelFormat != PixelBltOnly) {
            volatile UINT32 *fb = (volatile UINT32 *)(UINTN)gop->Mode->FrameBufferBase;
            qr_paint(fb, gop->Mode->Info->HorizontalResolution,
                     gop->Mode->Info->VerticalResolution,
                     gop->Mode->Info->PixelsPerScanLine, data, len);
            qr_hold();
            return EFI_SUCCESS;
        }
    }

    /* OVMF/QEMU: GOP is not locatable, but the VGA linear framebuffer is.
       The std VGA mode used here is 1280x800x32 with pitch 1280. */
    EFI_PHYSICAL_ADDRESS base = vga_framebuffer();
    if (!base) return EFI_NOT_FOUND;
    qr_paint((volatile UINT32 *)(UINTN)base, 1280, 800, 1280, data, len);
    qr_hold();
    return EFI_SUCCESS;
}
