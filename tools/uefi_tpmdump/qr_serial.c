/* Serial-port QR fallback: emits a 1-bit PBM of the payload over COM1.
 *
 * QEMU/OVMF does not expose GOP to a UEFI app here, but port 0x3F8 works.
 * Capture the serial log, extract the PBM between the markers, and decode it
 * with zbarimg.  This is a last-resort exfiltration path, not a TPM command.
 */
#include "qrcodegen.h"

typedef unsigned long qr_size_t;

static void qser_ch(unsigned char c) {
    __asm__ __volatile__ ("movw $0x3f8,%%dx; outb %%al,%%dx"
                          : : "a"(c) : "rdx");
}
static void qser_str(const char *s) { while (*s) qser_ch((unsigned char)*s++); }
static void qser_num(unsigned long v) {
    char t[24]; int n = 0;
    if (!v) t[n++] = '0';
    while (v) { t[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) qser_ch((unsigned char)t[--n]);
}

void qr_emit_serial(const unsigned char *data, qr_size_t len) {
    static unsigned char tmp[qrcodegen_BUFFER_LEN_MAX];
    static unsigned char qr[qrcodegen_BUFFER_LEN_MAX];
    if (!data || !len || len > 2000) return;
    for (qr_size_t i = 0; i < len; ++i) tmp[i] = data[i];
    if (!qrcodegen_encodeBinary(tmp, (size_t)len, qr, qrcodegen_Ecc_MEDIUM,
                                1, 40, qrcodegen_Mask_AUTO, false)) return;

    int n = qrcodegen_getSize(qr), quiet = 4, total = n + 2 * quiet;
    qser_str("PBM_BEGIN\nP1\n");
    qser_num((unsigned long)total); qser_ch(' '); qser_num((unsigned long)total); qser_ch('\n');
    for (int y = 0; y < total; ++y) {
        for (int x = 0; x < total; ++x) {
            int mx = x - quiet, my = y - quiet;
            int dark = (mx >= 0 && my >= 0 && mx < n && my < n)
                       && qrcodegen_getModule(qr, mx, my);
            qser_ch(dark ? '1' : '0'); qser_ch(' ');
        }
        qser_ch('\n');
    }
    qser_str("PBM_END\n");
}
