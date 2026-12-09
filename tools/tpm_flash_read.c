/*
 * Read-only userspace reconstruction of the DXE ReadFlashPages path from
 * NuvotonFmpDevice.efi (0x16B4).  Uses the AMD byte-I/O port pair chosen by
 * the driver: data 0x598, status 0x59C.  No TPM submit commands, no flash
 * writes, no reboot.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/io.h>
#include <time.h>
#include <unistd.h>

#define DATA_PORT   0x598
#define STATUS_PORT 0x59C
#define MAX_ITER    0x29A
#define STATUS_MAX  25000
#define PAGE        0x1000U
#define MAX_PAYLOAD (64U * 1024U * 1024U)

#define TAG_SETUP 0x52434454U /* bytes TDCR */
#define TAG_READ  0x42435254U /* bytes TRCB */

static void delay30(void)
{
    struct timespec ts = {0, 30000};
    nanosleep(&ts, NULL);
}

static int wait_ready(void)
{
    for (int i = 0; i < MAX_ITER; i++) {
        if ((inb(STATUS_PORT) & 0x02) == 0)
            return 0;
        delay30();
    }
    return -1;
}

static int wait_write_ready(void)
{
    for (int i = 0; i < MAX_ITER; i++) {
        uint8_t b = inb(STATUS_PORT);
        if ((b & 0x02) == 0)
            return 0;
        if ((b & 0x04) == 0)
            return -2;
        delay30();
    }
    return -1;
}

static int wait_read_ready(void)
{
    for (int i = 0; i < MAX_ITER; i++) {
        uint8_t b = inb(STATUS_PORT);
        if ((b & 0x04) == 0)
            return -2;
        if ((b & 0x01) != 0)
            return 0;
        delay30();
    }
    return -1;
}

static int write_io_buf(const uint8_t *src, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) {
        int r = wait_write_ready();
        if (r)
            return r;
        outb(src[i], DATA_PORT);
    }
    return wait_ready();
}

static void put32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static uint32_t get32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Status byte -> driver-style error code (negative for convenience). */
static int read_status_byte(uint8_t *raw)
{
    for (int i = 0; i < MAX_ITER; i++) {
        if ((inb(STATUS_PORT) & 0x01) != 0)
            break;
        delay30();
        if (i == MAX_ITER - 1)
            return -1;
    }
    *raw = inb(DATA_PORT);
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

static int read_io_status(uint8_t *raw)
{
    for (int i = 0; i < STATUS_MAX; i++) {
        uint8_t b = inb(STATUS_PORT);
        if ((b & 0x04) == 0)
            return read_status_byte(raw);
        if ((b & 0x01) != 0)
            (void)inb(DATA_PORT);
        delay30();
    }
    *raw = 0xFF;
    return -1;
}

static int read_io_buf(uint32_t *count, uint8_t *dst, uint32_t max)
{
    *count = 0;
    for (uint32_t i = 1; i <= max; i++) {
        int r = wait_read_ready();
        if (r)
            return r;
        dst[i - 1] = inb(DATA_PORT);
        *count = i;
    }
    return 0;
}

static int send_io_command(uint32_t tag)
{
    int r;

    for (int i = 0; i < MAX_ITER; i++) {
        if ((inb(STATUS_PORT) & 0x04) == 0)
            break;
        delay30();
        if (i == MAX_ITER - 1)
            return -1;
    }
    r = wait_ready();
    if (r)
        return r;
    while ((inb(STATUS_PORT) & 0x01) != 0)
        (void)inb(DATA_PORT);
    outb(0xD7, STATUS_PORT);
    r = wait_ready();
    if (r)
        return r;
    for (int i = 0; i < MAX_ITER; i++) {
        if ((inb(STATUS_PORT) & 0x04) != 0) {
            uint8_t t[4];
            put32_le(t, tag);
            return write_io_buf(t, 4);
        }
        delay30();
    }
    return -1;
}

static int read_flash_pages(uint32_t offset, uint8_t *dst, size_t len,
                            int progress_scale, const char *label)
{
    size_t pages = (len + PAGE - 1) / PAGE;
    uint32_t total = (uint32_t)(pages * PAGE);
    uint8_t tag[4];
    uint8_t status = 0;
    uint8_t buf[PAGE];
    size_t done = 0;
    uint32_t cur = offset;
    int r;

    fprintf(stderr, "[%s] offset=0x%08X len=0x%zX pages=%zu total=0x%08X\n",
            label, offset, len, pages, total);

    r = send_io_command(TAG_SETUP);
    if (r) { fprintf(stderr, "[%s] setup tag failed: %d\n", label, r); return r; }
    put32_le(tag, total);
    r = write_io_buf(tag, 4);
    if (r) { fprintf(stderr, "[%s] setup length failed: %d\n", label, r); return r; }
    r = read_io_status(&status);
    if (r) { fprintf(stderr, "[%s] setup status failed: %d raw=0x%02X\n",
                     label, r, status); return r; }
    fprintf(stderr, "[%s] setup status raw=0x%02X\n", label, status);

    for (size_t page = 0; page < pages; page++) {
        uint32_t actual = 0;

        r = send_io_command(TAG_READ);
        if (r) { fprintf(stderr, "[%s] page %zu tag failed: %d\n", label, page, r); break; }
        put32_le(tag, cur);
        r = write_io_buf(tag, 4);
        if (r) { fprintf(stderr, "[%s] page %zu offset failed: %d\n", label, page, r); break; }
        put32_le(tag, PAGE);
        r = write_io_buf(tag, 4);
        if (r) { fprintf(stderr, "[%s] page %zu size failed: %d\n", label, page, r); break; }

        r = read_io_buf(&actual, buf, PAGE);
        if (r) { fprintf(stderr, "[%s] page %zu data failed: %d actual=%u\n",
                          label, page, r, actual); break; }

        r = read_io_status(&status);
        if (r) { fprintf(stderr, "[%s] page %zu status failed: %d raw=0x%02X\n",
                          label, page, r, status); break; }

        size_t want = len - done;
        if (want > PAGE)
            want = PAGE;
        if (want > actual)
            want = actual;
        memcpy(dst + done, buf, want);
        done += want;
        cur += PAGE;

        if (progress_scale)
            fprintf(stderr, "[%s] page %zu/%zu actual=%u done=0x%zX pct=%d\n",
                    label, page + 1, pages, actual, done,
                    (int)((page + 1) * progress_scale / pages));
        else
            fprintf(stderr, "[%s] page %zu/%zu actual=%u done=0x%zX\n",
                    label, page + 1, pages, actual, done);
    }

    if (done == len)
        return 0;
    fprintf(stderr, "[%s] short read: 0x%zX/0x%zX\n", label, done, len);
    return -1;
}

static int save_file(const char *path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); return -1; }
    if (fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
    fclose(f);
    return 0;
}

int main(void)
{
    uint8_t header[PAGE];
    int r;

    if (ioperm(DATA_PORT, 8, 1) != 0) {
        perror("ioperm(0x598,8)");
        return 1;
    }

    r = read_flash_pages(0, header, sizeof(header), 0, "header");
    if (r) {
        fprintf(stderr, "header read failed: %d\n", r);
        return 2;
    }
    if (save_file("out/firmware/analysis/tpm_flash_header.bin", header, sizeof(header))) {
        fprintf(stderr, "failed to save header\n");
        return 3;
    }

    uint32_t magic  = get32_le(header + 0x00);
    uint32_t version = get32_le(header + 0x04);
    uint32_t size   = get32_le(header + 0x08);
    uint32_t w1     = get32_le(header + 0x0C);
    uint32_t w2     = get32_le(header + 0x10);
    uint32_t w3     = get32_le(header + 0x14);

    printf("magic=0x%08X version=%u size=0x%X words=%08X %08X %08X\n",
           magic, version, size, w1, w2, w3);

    if (magic != 0x444D5054U || version != 1 || size == 0 || size > MAX_PAYLOAD) {
        printf("header does not match driver expectations; payload read skipped\n");
        return 0;
    }

    uint8_t *payload = malloc(size);
    if (!payload) { perror("malloc"); return 4; }

    r = read_flash_pages(0x1000, payload, size, 100, "payload");
    if (r) {
        fprintf(stderr, "payload read failed: %d\n", r);
        free(payload);
        return 5;
    }
    if (save_file("out/firmware/analysis/tpm_flash_payload.bin", payload, size)) {
        fprintf(stderr, "failed to save payload\n");
        free(payload);
        return 6;
    }
    printf("payload saved: out/firmware/analysis/tpm_flash_payload.bin (%u bytes)\n", size);
    free(payload);
    return 0;
}
