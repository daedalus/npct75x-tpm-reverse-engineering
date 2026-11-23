/* Minimal libc shims required by the vendored QR encoder under gnu-efi.
 * Without these the linker leaves the calls unresolved and the PE jumps to a
 * fixed address (0xB0000), which faults with #UD in OVMF.
 */
typedef unsigned long size_t;

int abs(int v) { return v < 0 ? -v : v; }
long labs(long v) { return v < 0 ? -v : v; }

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

char *strchr(const char *s, int c) {
    while (*s) {
        if (*s == (char)c) return (char *)s;
        ++s;
    }
    return (c == 0) ? (char *)s : (char *)0;
}

void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else {
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}

void __assert_fail(const char *a, const char *b, unsigned int c, const char *d) {
    (void)a; (void)b; (void)c; (void)d;
    for (;;) { __builtin_ia32_pause(); }
}
