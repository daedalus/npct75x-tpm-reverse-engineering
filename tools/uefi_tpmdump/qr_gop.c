/* Render arbitrary bytes as a QR code directly into the GOP framebuffer.
 *
 * This deliberately avoids ConOut (which faults in OVMF) and the filesystem
 * (which faulted in earlier builds).  The payload is encoded as byte-mode QR,
 * so the operator can photograph the screen and decode it offline.
 */
#include <efi.h>
#include <efilib.h>
#include "qrcodegen.h"

static UINT8 qr_temp[qrcodegen_BUFFER_LEN_MAX];
static UINT8 qr_code[qrcodegen_BUFFER_LEN_MAX];

/* Return EFI_SUCCESS if a QR was drawn, otherwise an error status. */
EFI_STATUS qr_show(const UINT8 *data, UINTN len) {
    if (!data || !len || len > 2000) return EFI_INVALID_PARAMETER;
    if (!gBS || !gBS->LocateHandleBuffer) return EFI_UNSUPPORTED;

    /* LocateProtocol() faults in this OVMF build; the handle-buffer route
       was verified safe in QEMU. */
    EFI_HANDLE *handles = NULL;
    UINTN nh = 0;
    EFI_STATUS st = gBS->LocateHandleBuffer(ByProtocol,
                                            &gEfiGraphicsOutputProtocolGuid,
                                            NULL, &nh, &handles);
    if (EFI_ERROR(st) || !handles || !nh) return st;

    EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = NULL;
    st = gBS->HandleProtocol(handles[0], &gEfiGraphicsOutputProtocolGuid,
                             (VOID **)&gop);
    gBS->FreePool(handles);
    if (EFI_ERROR(st) || !gop || !gop->Mode || !gop->Mode->Info) return st;

    UINT32 w = gop->Mode->Info->HorizontalResolution;
    UINT32 h = gop->Mode->Info->VerticalResolution;
    UINT32 ppi = gop->Mode->Info->PixelsPerScanLine;
    EFI_PHYSICAL_ADDRESS base = gop->Mode->FrameBufferBase;
    if (!w || !h || ppi < w || !base) return EFI_UNSUPPORTED;

    /* Bitmask/blt-only modes have no linear RGBA framebuffer. */
    if (gop->Mode->Info->PixelFormat == PixelBltOnly) return EFI_UNSUPPORTED;

    for (UINTN i = 0; i < len; ++i) qr_temp[i] = data[i];
    if (!qrcodegen_encodeBinary(qr_temp, (size_t)len, qr_code,
                                qrcodegen_Ecc_MEDIUM, 1, 40,
                                qrcodegen_Mask_AUTO, false)) return EFI_OUT_OF_RESOURCES;

    int qs = qrcodegen_getSize(qr_code);
    int total = qs + 8;                     /* 4-module quiet zone each side */
    UINTN scale = h / (UINTN)total;
    if (scale > w / (UINTN)total) scale = w / (UINTN)total;
    if (scale < 3) scale = 3;
    UINTN side = (UINTN)total * scale;
    UINTN ox = (w > side) ? (w - side) / 2 : 0;
    UINTN oy = (h > side) ? (h - side) / 2 : 0;

    volatile UINT32 *fb = (volatile UINT32 *)(UINTN)base;
    for (UINTN y = 0; y < h; ++y)
        for (UINTN x = 0; x < w; ++x)
            fb[y * ppi + x] = 0x00FFFFFF;   /* white */

    for (int my = 0; my < qs; ++my) {
        for (int mx = 0; mx < qs; ++mx) {
            if (!qrcodegen_getModule(qr_code, mx, my)) continue;
            UINTN x0 = ox + (UINTN)(mx + 4) * scale;
            UINTN y0 = oy + (UINTN)(my + 4) * scale;
            for (UINTN dy = 0; dy < scale; ++dy)
                for (UINTN dx = 0; dx < scale; ++dx)
                    fb[(y0 + dy) * ppi + (x0 + dx)] = 0x00000000; /* black */
        }
    }

    /* Hold the image long enough to photograph it. */
    if (gBS->Stall) gBS->Stall(20000000);
    return EFI_SUCCESS;
}
