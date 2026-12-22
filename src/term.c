/* The terminal: a grid of cells that sends only what changed, keys, mouse,
   colors and themes. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <errno.h>
#include <fcntl.h>
#include <langinfo.h>
#include <locale.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

/*         bg        panel     fg        dim       border    focus     title     selbg     selfg     bar       barfg     good      warn      bad       accent
           web, names, remote, files, data, local, other */
const Theme themes[] = {
    { "midnight", "dark blue with clear colors (default)",
      0x0b1020, 0x10172a, 0xd6deeb, 0x6b7a99, 0x2a3757, 0x5ccfe6, 0x9fb4d8, 0x24375f, 0xffffff, 0x18223c, 0xb8c7e6, 0x7fd88f, 0xffc66d, 0xff6b81, 0x5ccfe6,
      { 0x4f9dff, 0xb48cff, 0x3ddbb4, 0xffa657, 0xff7ab8, 0xd9d166, 0x7787a8 } },
    { "aurora", "northern lights on black",
      0x05080c, 0x0a1016, 0xd3e6e0, 0x5d7a76, 0x1c3a38, 0x3df5b0, 0x8fd6c4, 0x0f4a45, 0xffffff, 0x0c1f22, 0xa5d8cc, 0x57f287, 0xf4d35e, 0xff5d73, 0x3df5b0,
      { 0x2ee6a6, 0xa06bff, 0x35c9ff, 0xf4a259, 0xff6fd8, 0xc6e84f, 0x5f8584 } },
    { "ember", "glowing coals",
      0x140a08, 0x1c0f0c, 0xf3dfd0, 0x94705f, 0x4a261c, 0xff8a3d, 0xe0ab8b, 0x5c2a18, 0xfff4e8, 0x2a1510, 0xe7bfa2, 0xb8d16a, 0xffc145, 0xff4d4d, 0xff8a3d,
      { 0xff7b39, 0xffc857, 0xe85d75, 0xc98bdb, 0xf4a3a3, 0xb8c46a, 0x8f7364 } },
    { "forest", "moss and bark",
      0x0d140e, 0x131c14, 0xdbe5d0, 0x73866c, 0x2f4430, 0x9bd65c, 0xafc79c, 0x2f5130, 0xffffff, 0x1a281b, 0xc2d6b2, 0x8fe388, 0xe9c46a, 0xf4735e, 0x9bd65c,
      { 0x79c267, 0xd4b45f, 0x5bc0a8, 0xe08e45, 0xc98fc0, 0x6fa8dc, 0x7d8b74 } },
    { "ocean", "deep water",
      0x04141f, 0x07202e, 0xd2ecf4, 0x5e8a9b, 0x17465c, 0x2ec4f0, 0x92cadd, 0x0e4f6e, 0xffffff, 0x0a2c3e, 0xaed8e6, 0x5fe0a5, 0xffd166, 0xff7470, 0x2ec4f0,
      { 0x3a9be8, 0x9a8cff, 0x2fd6c3, 0xf7a072, 0xf284c0, 0xcfe06b, 0x6690a1 } },
    { "candy", "pink and cyan on violet",
      0x1a0f2e, 0x23163d, 0xf6e9ff, 0x9480b8, 0x4a3376, 0xff6ec7, 0xd9b8ff, 0x56327f, 0xffffff, 0x2f1e52, 0xe3cdfb, 0x72f1b8, 0xfede5d, 0xff5c7a, 0x36f9f6,
      { 0x36c5f9, 0xff7edb, 0x72f1b8, 0xffa15c, 0xc792ff, 0xfede5d, 0x8f7db3 } },
    { "slate", "calm grays",
      0x1c1f24, 0x23272e, 0xd5d9e0, 0x7f8794, 0x3c434f, 0x8fb4e3, 0xb3bac6, 0x3a4657, 0xffffff, 0x2b3039, 0xc3cad5, 0x9cc78b, 0xe0c078, 0xe2777a, 0x8fb4e3,
      { 0x7ba7d9, 0xb49ad6, 0x76bfae, 0xd9a16c, 0xd18fb0, 0xc2be78, 0x858d9a } },
    { "amber", "an old monochrome screen",
      0x0f0900, 0x150d00, 0xffb52e, 0x95661a, 0x4f3508, 0xffd070, 0xe09a20, 0x5a3b00, 0xffe3a6, 0x241700, 0xffc04d, 0xffd98a, 0xffe9bd, 0xfff6e0, 0xffd070,
      { 0xffb52e, 0xb37a14, 0xffd98a, 0xd98f1c, 0x8a5c0c, 0xf2c469, 0x6d4a12 } },
    { "phosphor", "a green one",
      0x000d04, 0x011406, 0x4dff88, 0x23854a, 0x0f4a26, 0x9dffbf, 0x38c96b, 0x0b4d25, 0xd9ffe6, 0x03200d, 0x5cf08f, 0x9dffbf, 0xd2ff9d, 0xf2ffd9, 0x9dffbf,
      { 0x4dff88, 0x1f9e4d, 0xa6ffc6, 0x35c96c, 0x17733a, 0x7de8a2, 0x1c5e35 } },
    { "paper", "light and warm",
      0xf2ece0, 0xfaf6ed, 0x3b352c, 0x8c8272, 0xcfc4b0, 0xb4552d, 0x6d6252, 0xe9d8b8, 0x2a241b, 0xe6ddcb, 0x51483b, 0x3f7d3a, 0xa8690a, 0xbe2f2f, 0xb4552d,
      { 0x2f6fae, 0x7a4fa3, 0x1c8274, 0xb8651b, 0xb04378, 0x7c7a1e, 0x8f8777 } },
    { "snow", "light and cool",
      0xe9eef4, 0xffffff, 0x25303d, 0x77869a, 0xc3cfdc, 0x1769c2, 0x4b5b6e, 0xcfe2f8, 0x10202f, 0xdbe4ee, 0x33455a, 0x1d7f45, 0xa86400, 0xc62839, 0x1769c2,
      { 0x1f6fd0, 0x7c4dcc, 0x0f8a7d, 0xc26612, 0xbf3f86, 0x827a12, 0x7d8a9b } },
    { "contrast", "the strongest contrast",
      0x000000, 0x000000, 0xffffff, 0xc0c0c0, 0x909090, 0xffff00, 0xffffff, 0xffff00, 0x000000, 0x303030, 0xffffff, 0x00ff60, 0xffd000, 0xff6060, 0x00ffff,
      { 0x40a0ff, 0xd080ff, 0x00ffc0, 0xff9a20, 0xff70c0, 0xffff40, 0xb0b0b0 } },
    { "terminal", "the colors of your own terminal",
      CDEF, CDEF, CDEF, CI(8), CI(8), CI(14), CDEF, CI(4), CI(15), CI(0), CI(7), CI(2), CI(3), CI(1), CI(6),
      { CI(12), CI(13), CI(14), CI(11), CI(9), CI(10), CI(8) } },
};
const int nthemes = LEN(themes);
const Theme *T = &themes[0];

int theme_find(const char *name)
{
    for (int i = 0; i < nthemes; i++) if (!strcmp(themes[i].name, name)) return i;
    return -1;
}

typedef struct { u32 ch, fg, bg; int attr; } Cell;
static Cell *back, *front;
int scr_w, scr_h, term_colors = 256;
bool term_ascii, term_mouse = true;
static int tty = -1;
static struct termios saved;
static bool active, all_dirty;
static volatile sig_atomic_t winch;
static char *obuf;
static size_t on, ocap;

bool locale_utf8(void)
{
    setlocale(LC_CTYPE, "");
    if (!strcasecmp(nl_langinfo(CODESET), "UTF-8")) return true;
    const char *k[] = { "LC_ALL", "LC_CTYPE", "LANG" };         /* a static binary may not find its locale */
    for (int i = 0; i < 3; i++) {
        const char *v = getenv(k[i]);
        if (v && *v) return stristr(v, "utf-8") || stristr(v, "utf8");
    }
    return false;
}

int color_detect(void)
{
    const char *c = getenv("COLORTERM"), *t = getenv("TERM"), *no = getenv("NO_COLOR");
    if ((no && *no) || !t || !strcmp(t, "dumb")) return 0;
    if (c && (strstr(c, "truecolor") || strstr(c, "24bit"))) return 1 << 24;
    if (getenv("WT_SESSION") || strstr(t, "direct") || strstr(t, "kitty") || strstr(t, "ghostty") || strstr(t, "alacritty") || strstr(t, "foot")) return 1 << 24;
    if (!strcmp(t, "linux") || !strncmp(t, "vt", 2)) return 16;
    return 256;
}

/* ---- output ------------------------------------------------------------ */

static void out(const char *s, size_t n)
{
    if (on + n > ocap) obuf = xrealloc(obuf, ocap = (on + n) * 2 + 4096);
    memcpy(obuf + on, s, n);
    on += n;
}
static void PRINTF(1, 2) outf(const char *fmt, ...)
{
    char b[128];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) out(b, (size_t)MIN(n, (int)sizeof b - 1));
}

static int dist(u32 a, u32 b)
{
    int r = (int)(a >> 16 & 255) - (int)(b >> 16 & 255), g = (int)(a >> 8 & 255) - (int)(b >> 8 & 255), l = (int)(a & 255) - (int)(b & 255);
    return 3 * r * r + 5 * g * g + 2 * l * l;
}

static int to256(u32 c)
{
    static const int lv[6] = { 0, 95, 135, 175, 215, 255 };
    int v[3], idx = 16;
    u32 cube = 0;
    for (int i = 0; i < 3; i++) {
        int x = (int)(c >> (16 - 8 * i) & 255), b = 0;
        for (int k = 1; k < 6; k++) if (abs(lv[k] - x) < abs(lv[b] - x)) b = k;
        v[i] = b;
        cube = cube << 8 | (u32)lv[b];
    }
    idx += v[0] * 36 + v[1] * 6 + v[2];
    int g = ((int)(c >> 16 & 255) + (int)(c >> 8 & 255) + (int)(c & 255)) / 3, gi = MIN(23, MAX(0, (g - 3) / 10));
    u32 gray = (u32)(8 + gi * 10) * 0x010101u;
    return dist(c, gray) < dist(c, cube) ? 232 + gi : idx;
}

static int to16(u32 c, bool bg)
{
    static const u32 p[16] = { 0x000000, 0xaa0000, 0x00aa00, 0xaa5500, 0x0000aa, 0xaa00aa, 0x00aaaa, 0xaaaaaa,
                               0x555555, 0xff5555, 0x55ff55, 0xffff55, 0x5555ff, 0xff55ff, 0x55ffff, 0xffffff };
    int b = 0;
    for (int i = 1; i < (bg ? 8 : 16); i++) if (dist(c, p[i]) < dist(c, p[b])) b = i;
    return b;
}

static int sgr_color(char *b, size_t n, u32 c, bool bg)
{
    int base = bg ? 10 : 0;
    if (c == CDEF) return snprintf(b, n, ";%d", 39 + base);
    int i = c & 0x01000000u ? (int)(c & 255) : term_colors == 16 ? to16(c, bg) : term_colors == 256 ? to256(c) : -1;
    if (i < 0) return snprintf(b, n, ";%d;2;%u;%u;%u", 38 + base, c >> 16 & 255, c >> 8 & 255, c & 255);
    if (i < 16) return snprintf(b, n, ";%d", (i < 8 ? 30 + i : 82 + i) + base);
    return snprintf(b, n, ";%d;5;%d", 38 + base, i);
}

void color_seq(FILE *f, u32 fg)
{
    char b[40];
    if (!term_colors) return;
    if (fg == CDEF) { fputs("\033[0m", f); return; }
    sgr_color(b, sizeof b, fg, false);
    fprintf(f, "\033[%sm", b + 1);
}

/* What to draw when the terminal has no Unicode. */
static u32 plain(u32 c)
{
    if (c < 128) return c;
    if (c >= 0x2581 && c <= 0x2588) return c < 0x2584 ? '.' : c < 0x2587 ? ':' : '#';
    switch (c) {
    case 0x2500: case 0x2501: case 0x2504: case 0x2212: return '-';
    case 0x2550: return '=';
    case 0x2502: case 0x2503: case 0x2506: return '|';
    case 0x2192: case 0x25b6: case 0x25b8: case 0x203a: return '>';
    case 0x2190: case 0x25c0: case 0x25c2: return '<';
    case 0x2191: case 0x25b2: return '^';
    case 0x2193: case 0x25bc: return 'v';
    case 0x25cf: case 0x25cb: return 'o';
    case 0x25a0: case 0x2592: case 0x2591: return '#';
    case 0x2026: return '.';
    case 0x00b7: return '.';
    case 0x2715: case 0x00d7: return 'x';
    case 0x2713: return '+';
    }
    return '+';
}

static void out_ch(u32 c)
{
    char b[4];
    if (term_ascii) c = plain(c);
    if (c < 0x80) { b[0] = (char)c; out(b, 1); }
    else if (c < 0x800) { b[0] = (char)(0xc0 | c >> 6); b[1] = (char)(0x80 | (c & 63)); out(b, 2); }
    else { b[0] = (char)(0xe0 | c >> 12); b[1] = (char)(0x80 | (c >> 6 & 63)); b[2] = (char)(0x80 | (c & 63)); out(b, 3); }
}

static void flush_out(void)
{
    size_t p = 0;
    while (p < on) {
        ssize_t k = write(tty, obuf + p, on - p);
        if (k < 0 && errno == EINTR) continue;
        if (k < 0 && errno == EAGAIN) { struct pollfd f = { tty, POLLOUT, 0 }; poll(&f, 1, 100); continue; }
        if (k <= 0) break;
        p += (size_t)k;
    }
    on = 0;
}

void scr_begin(void)
{
    struct winsize ws;
    int w = 80, h = 24;
    if (!ioctl(tty, TIOCGWINSZ, &ws) && ws.ws_col && ws.ws_row) { w = ws.ws_col; h = ws.ws_row; }
    w = MIN(w, 1000);
    h = MIN(h, 500);
    if (w != scr_w || h != scr_h || !back) {
        scr_w = w;
        scr_h = h;
        free(back);
        free(front);
        back = xmalloc((size_t)w * (size_t)h * sizeof *back);
        front = xmalloc((size_t)w * (size_t)h * sizeof *front);
        all_dirty = true;
    }
    fill(0, 0, w, h, T->bg);
}

void scr_invalidate(void) { all_dirty = true; }

void scr_flush(void)
{
    u32 fg = 0xffffffff, bg = 0xffffffff;
    int attr = -1, cx = -1, cy = -1;
    out("\033[?2026h", 8);
    if (all_dirty) out("\033[0m\033[2J", 8);
    for (int y = 0; y < scr_h; y++)
        for (int x = 0; x < scr_w; x++) {
            Cell *b = &back[y * scr_w + x], *f = &front[y * scr_w + x];
            if (!all_dirty && !memcmp(b, f, sizeof *b)) continue;
            if (x == scr_w - 1 && y == scr_h - 1) continue;         /* some terminals would scroll */
            if (cy != y || cx != x) outf("\033[%d;%dH", y + 1, x + 1);
            if (b->fg != fg || b->bg != bg || b->attr != attr) {
                char s[96];
                int n = snprintf(s, sizeof s, "\033[0%s%s%s%s%s", b->attr & A_BOLD ? ";1" : "", b->attr & A_DIM ? ";2" : "", b->attr & A_ITALIC ? ";3" : "",
                                 b->attr & A_UNDER ? ";4" : "", b->attr & A_REV && !term_colors ? ";7" : "");
                if (term_colors) {
                    n += sgr_color(s + n, sizeof s - (size_t)n, b->fg, false);
                    n += sgr_color(s + n, sizeof s - (size_t)n, b->bg, true);
                }
                s[n++] = 'm';
                out(s, (size_t)n);
                fg = b->fg; bg = b->bg; attr = b->attr;
            }
            out_ch(b->ch);
            cx = x + 1;
            cy = y;
            *f = *b;
        }
    all_dirty = false;
    out("\033[0m\033[?2026l", 12);
    flush_out();
}

/* ---- drawing ----------------------------------------------------------- */

void put(int x, int y, u32 ch, u32 fg, u32 bg, int attr)
{
    if (x < 0 || y < 0 || x >= scr_w || y >= scr_h) return;
    if (ch < 32 || (ch >= 127 && ch < 160)) ch = '.';
    back[y * scr_w + x] = (Cell){ ch, fg, bg, attr };
}

void fill(int x, int y, int w, int h, u32 bg)
{
    for (int j = y; j < y + h; j++) for (int i = x; i < x + w; i++) put(i, j, ' ', T->fg, bg, 0);
}

static u32 next_ch(const char **s)
{
    const u8 *p = (const u8 *)*s;
    if (p[0] >= 0xe0 && p[0] < 0xf0 && p[1] && p[2]) { *s += 3; return (u32)(p[0] & 15) << 12 | (u32)(p[1] & 63) << 6 | (p[2] & 63); }
    if (p[0] >= 0xc0 && p[0] < 0xe0 && p[1]) { *s += 2; return (u32)(p[0] & 31) << 6 | (p[1] & 63); }
    *s += 1;
    return p[0] < 0x80 ? p[0] : '?';
}

int text_len(const char *s) { int n = 0; while (*s) { next_ch(&s); n++; } return n; }

/* Writes at most w cells and shortens with an ellipsis; returns the width used. */
int text(int x, int y, int w, const char *s, u32 fg, u32 bg, int attr)
{
    int n = 0;
    while (*s && n < w) {
        u32 c = next_ch(&s);
        if (n == w - 1 && *s) c = 0x2026;
        put(x + n++, y, c, fg, bg, attr);
    }
    return n;
}

void textr(int x, int y, int w, const char *s, u32 fg, u32 bg, int attr)
{
    int l = text_len(s);
    if (l >= w) text(x, y, w, s, fg, bg, attr);
    else text(x + w - l, y, l, s, fg, bg, attr);
}

/* ---- terminal state ---------------------------------------------------- */

static void on_winch(int s) { (void)s; winch = 1; }

/* A crash must not leave the terminal unusable. */
static void on_crash(int s)
{
    static const char r[] = "\033[?1002l\033[?1006l\033[?2004l\033[?25h\033[0m\033[?1049l";
    if (active) {
        if (write(tty, r, sizeof r - 1) < 0) {}
        tcsetattr(tty, TCSANOW, &saved);
    }
    signal(s, SIG_DFL);
    raise(s);
}

static void enter(void)
{
    struct termios t = saved;
    t.c_iflag &= ~(tcflag_t)(IXON | ICRNL | INLCR | BRKINT | ISTRIP);
    t.c_lflag &= ~(tcflag_t)(ICANON | ECHO | IEXTEN | ISIG);
    t.c_cc[VMIN] = 0;
    t.c_cc[VTIME] = 0;
    tcsetattr(tty, TCSAFLUSH, &t);
    out("\033[?1049h\033[?25l\033[?2004h", 22);
    if (term_mouse) out("\033[?1002h\033[?1006h", 16);
    flush_out();
    active = true;
    all_dirty = true;
}

bool term_open(void)
{
    tty = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    if (tty < 0 && isatty(0)) tty = dup(0);
    if (tty < 0 || tcgetattr(tty, &saved)) return false;
    struct sigaction sa = { .sa_handler = on_winch };
    sigaction(SIGWINCH, &sa, NULL);
    int c[] = { SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL };
    for (int i = 0; i < LEN(c); i++) signal(c[i], on_crash);
    enter();
    return true;
}

void term_close(void)
{
    if (!active) return;
    active = false;
    on = 0;
    out("\033[?1002l\033[?1006l\033[?2004l\033[?25h\033[0m\033[?1049l", 42);
    flush_out();
    tcsetattr(tty, TCSAFLUSH, &saved);
}

int term_fd(void) { return tty; }
bool term_resized(void) { bool r = winch; winch = 0; return r; }

/* ---- keys -------------------------------------------------------------- */

static u8 ib[512];
static int in_n;

static void eat(int n) { in_n -= n; memmove(ib, ib + n, (size_t)in_n); }

static bool fill_in(int wait)
{
    struct pollfd f = { tty, POLLIN, 0 };
    if (in_n == sizeof ib || poll(&f, 1, wait) <= 0) return false;
    ssize_t k = read(tty, ib + in_n, sizeof ib - (size_t)in_n);
    if (k <= 0) return false;
    in_n += (int)k;
    return true;
}

bool term_key(Key *k)
{
    memset(k, 0, sizeof *k);
    if (!in_n && !fill_in(0)) return false;
    if (ib[0] != 27) {
        if (ib[0] < 0x80) { k->key = ib[0] == 127 ? 8 : ib[0]; eat(1); return true; }
        int l = ib[0] >= 0xf0 ? 4 : ib[0] >= 0xe0 ? 3 : 2;
        eat(MIN(l, in_n));                                  /* names on the wire are ASCII */
        return true;
    }
    if (in_n == 1) fill_in(30);
    if (in_n == 1) { eat(1); k->key = K_ESC; return true; }
    if (ib[1] != '[' && ib[1] != 'O') { eat(1); k->key = K_ESC; return true; }
    int e = 2;
    for (;;) {
        if (e >= in_n && !fill_in(30)) { eat(in_n); return true; }
        if (ib[e] >= 0x40 && ib[e] <= 0x7e) break;
        if (++e > 40) { eat(in_n); return true; }
    }
    char s[48];
    memcpy(s, ib + 2, (size_t)(e - 2));
    s[e - 2] = 0;
    char f = (char)ib[e];
    eat(e + 1);
    if (s[0] == '<') {
        int b, x, y;
        if (sscanf(s + 1, "%d;%d;%d", &b, &x, &y) != 3) return true;
        k->mx = x - 1;
        k->my = y - 1;
        if (b & 64) k->mact = b & 1 ? M_WHEELDOWN : M_WHEELUP;
        else if (b & 3) return true;
        else k->mact = f == 'm' ? M_UP : b & 32 ? M_DRAG : M_DOWN;
        k->key = K_MOUSE;
        return true;
    }
    int n = atoi(s);
    switch (f) {
    case 'A': k->key = K_UP; break;
    case 'B': k->key = K_DOWN; break;
    case 'C': k->key = K_RIGHT; break;
    case 'D': k->key = K_LEFT; break;
    case 'H': k->key = K_HOME; break;
    case 'F': k->key = K_END; break;
    case 'Z': k->key = K_BTAB; break;
    case 'P': k->key = K_F1; break;
    case '~': k->key = n == 1 || n == 7 ? K_HOME : n == 4 || n == 8 ? K_END : n == 5 ? K_PGUP : n == 6 ? K_PGDN : n == 3 ? K_DEL : n == 11 ? K_F1 : K_NONE; break;
    }
    return true;
}
