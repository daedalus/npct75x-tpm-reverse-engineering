/* Tiny 3x5 bitmap font for drawing captions straight into the linear
 * framebuffer. ConOut is unusable in the target OVMF, so text is rasterised
 * here. Glyph rows are 3 bits wide, MSB = leftmost pixel.
 */
typedef unsigned int u32;
typedef unsigned long usize;

static const unsigned char glyph[128][5] = {
    [' '] = {0,0,0,0,0},
    ['A'] = {2,5,7,5,5}, ['B'] = {6,5,6,5,6}, ['C'] = {3,4,4,4,3},
    ['D'] = {6,5,5,5,6}, ['E'] = {7,4,6,4,7}, ['F'] = {7,4,6,4,4},
    ['G'] = {3,4,5,5,3}, ['H'] = {5,5,7,5,5}, ['I'] = {7,2,2,2,7},
    ['J'] = {1,1,1,5,2}, ['K'] = {5,5,6,5,5}, ['L'] = {4,4,4,4,7},
    ['M'] = {5,7,7,5,5}, ['N'] = {5,7,7,7,5}, ['O'] = {2,5,5,5,2},
    ['P'] = {6,5,6,4,4}, ['Q'] = {2,5,5,7,3}, ['R'] = {6,5,6,5,5},
    ['S'] = {3,4,2,1,6}, ['T'] = {7,2,2,2,2}, ['U'] = {5,5,5,5,7},
    ['V'] = {5,5,5,5,2}, ['W'] = {5,5,7,7,5}, ['X'] = {5,5,2,5,5},
    ['Y'] = {5,5,2,2,2}, ['Z'] = {7,1,2,4,7},
    ['0'] = {7,5,5,5,7}, ['1'] = {2,6,2,2,7}, ['2'] = {6,1,2,4,7},
    ['3'] = {6,1,2,1,6}, ['4'] = {5,5,7,1,1}, ['5'] = {7,4,6,1,6},
    ['6'] = {3,4,6,5,2}, ['7'] = {7,1,2,2,2}, ['8'] = {2,5,2,5,2},
    ['9'] = {2,5,3,1,6},
    ['='] = {0,7,0,7,0}, ['-'] = {0,0,7,0,0}, [':'] = {0,2,0,2,0},
    ['.'] = {0,0,0,0,2}, ['_'] = {0,0,0,0,7}, ['/'] = {1,1,2,4,4},
    ['\\'] = {4,4,2,1,1}, ['('] = {1,2,2,2,1}, [')'] = {4,2,2,2,4},
    ['['] = {3,2,2,2,3}, [']'] = {6,2,2,2,6}, ['<'] = {1,2,4,2,1},
    ['>'] = {4,2,1,2,4}, [','] = {0,0,0,2,4}, ['+'] = {0,2,7,2,0},
};

/* Draw one string. Returns the width consumed in pixels. */
static u32 draw_text(volatile u32 *fb, u32 w, u32 pitch, const char *s,
                     u32 x, u32 y, u32 scale, u32 color) {
    u32 cx = x;
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        const unsigned char *g = glyph[c & 127];
        for (u32 row = 0; row < 5; ++row)
            for (u32 col = 0; col < 3; ++col)
                if (g[row] & (1u << (2 - col)))
                    for (u32 dy = 0; dy < scale; ++dy)
                        for (u32 dx = 0; dx < scale; ++dx)
                            fb[(y + row * scale + dy) * pitch + cx + col * scale + dx] = color;
        cx += 4 * scale;                 /* 3px glyph + 1px spacing */
    }
    return cx - x;
}

/* Read the MC146818 CMOS RTC directly. gRT->GetTime() faults under this
   OVMF build, but port I/O works the same as for the PCI config scan. */
static unsigned char cmos_read(unsigned char reg) {
    __asm__ __volatile__ ("outb %%al,%%dx" : : "a"((unsigned char)(0x80 | reg)),
                          "d"((unsigned short)0x70));
    unsigned char v;
    __asm__ __volatile__ ("inb %%dx,%%al" : "=a"(v) : "d"((unsigned short)0x71));
    return v;
}

static unsigned char bcd(unsigned char v, int binary) {
    return binary ? v : (unsigned char)(((v >> 4) * 10) + (v & 15));
}

/* Draw "YYYY-MM-DD HH:MM:SS" centred below the welcome line. */
void qr_caption_time(volatile u32 *fb, u32 w, u32 pitch) {
    int binary = (cmos_read(0x0B) & 0x04) != 0;
    unsigned char sec = bcd(cmos_read(0x00), binary);
    unsigned char min = bcd(cmos_read(0x02), binary);
    unsigned char hr  = bcd(cmos_read(0x04), binary);
    unsigned char day = bcd(cmos_read(0x07), binary);
    unsigned char mon = bcd(cmos_read(0x08), binary);
    unsigned char yr  = bcd(cmos_read(0x09), binary);

    char s[32];
    /* Manual formatting: no snprintf in the UEFI environment. */
    s[0]  = '2'; s[1]  = '0'; s[2]  = (char)('0' + (yr / 10) % 10);
    s[3]  = (char)('0' + yr % 10); s[4] = '-';
    s[5]  = (char)('0' + mon / 10); s[6] = (char)('0' + mon % 10); s[7] = '-';
    s[8]  = (char)('0' + day / 10); s[9] = (char)('0' + day % 10); s[10] = ' ';
    s[11] = (char)('0' + hr / 10); s[12] = (char)('0' + hr % 10); s[13] = ':';
    s[14] = (char)('0' + min / 10); s[15] = (char)('0' + min % 10); s[16] = ':';
    s[17] = (char)('0' + sec / 10); s[18] = (char)('0' + sec % 10); s[19] = 0;

    const u32 scale = 4;
    u32 tw = 19 * 4 * scale;
    draw_text(fb, w, pitch, s, (tw < w) ? (w - tw) / 2 : 0, 38, scale, 0x00000000u);
}

/* Header centred at the top. */
void qr_caption_top(volatile u32 *fb, u32 w, u32 pitch, const char *s) {
    u32 scale = 4;
    u32 len = 0;
    while (s[len]) ++len;
    u32 tw = len * 4 * scale;
    u32 x = (tw < w) ? (w - tw) / 2 : 0;
    draw_text(fb, w, pitch, s, x, 8, scale, 0x00000000u);
}

/* Hex-encode data and draw it wrapped across the bottom of the screen. */
void qr_caption_hex(volatile u32 *fb, u32 w, u32 h, u32 pitch,
                    const unsigned char *data, usize len) {
    static const char hx[] = "0123456789ABCDEF";
    static char line[256];
    const u32 scale = 4;
    const u32 cpl = w / (4 * scale);     /* chars per line */
    if (cpl < 1 || cpl >= sizeof(line)) return;

    u32 line_no = 0;
    u32 pos = 0;
    while (pos < len) {
        u32 n = 0;
        while (n + 2 <= cpl - 1 && pos < len) {
            line[n++] = hx[data[pos] >> 4];
            line[n++] = hx[data[pos] & 15];
            ++pos;
        }
        line[n] = 0;
        u32 y = h - 16 - (u32)(((len * 2 + cpl - 1) / cpl) - line_no) * (5 * scale + 4);
        draw_text(fb, w, pitch, line, 8, y, scale, 0x00000000u);
        ++line_no;
    }
}
