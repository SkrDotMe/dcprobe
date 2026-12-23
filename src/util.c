/* Small helpers: memory, addresses, numbers and text. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

void die(const char *fmt, ...)
{
    va_list ap;
    term_close();
    fputs("dcprobe: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

void *xrealloc(void *p, size_t n)
{
    p = realloc(p, n ? n : 1);
    if (!p) die("out of memory");
    return p;
}

void *xmalloc(size_t n)
{
    void *p = calloc(1, n ? n : 1);
    if (!p) die("out of memory");
    return p;
}

char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    return memcpy(xmalloc(n), s, n);
}

static i64 clock_ns(clockid_t c)
{
    struct timespec ts;
    clock_gettime(c, &ts);
    return (i64)ts.tv_sec * SEC + ts.tv_nsec;
}

i64 now_real(void) { return clock_ns(CLOCK_REALTIME); }
i64 now_mono(void) { return clock_ns(CLOCK_MONOTONIC); }

void clean(char *out, size_t size, const u8 *in, size_t n)
{
    size_t i;
    if (!size) return;
    for (i = 0; i < n && i + 1 < size; i++) out[i] = in[i] >= 32 && in[i] < 127 ? (char)in[i] : '.';
    out[i] = 0;
}

Addr addr_make(int v, const u8 *b)
{
    Addr a;
    memset(&a, 0, sizeof a);
    a.v = (u8)v;
    memcpy(a.b, b, v == 4 ? 4 : v == 6 ? 16 : v == 2 ? 6 : 0);
    return a;
}

bool addr_eq(const Addr *a, const Addr *b) { return !memcmp(a, b, sizeof *a); }

u32 addr_hash(const Addr *a)
{
    const u8 *p = (const u8 *)a;
    u32 h = 2166136261u;
    for (size_t i = 0; i < sizeof *a; i++) h = (h ^ p[i]) * 16777619u;
    return h ^ h >> 15;
}

char *addr_str(const Addr *a, char *out, size_t size)
{
    if (a->v == 4) snprintf(out, size, "%d.%d.%d.%d", a->b[0], a->b[1], a->b[2], a->b[3]);
    else if (a->v == 6) { if (!inet_ntop(AF_INET6, a->b, out, (socklen_t)size)) snprintf(out, size, "?"); }
    else if (a->v == 2)
        snprintf(out, size, "%02x:%02x:%02x:%02x:%02x:%02x", a->b[0], a->b[1], a->b[2], a->b[3], a->b[4], a->b[5]);
    else snprintf(out, size, "-");
    return out;
}

/* An address or a network such as 10.0.0.0/8. */
bool addr_parse(const char *s, Addr *a, int *bits)
{
    char tmp[64];
    u8 b[16];
    const char *slash = strchr(s, '/');
    size_t n = slash ? (size_t)(slash - s) : strlen(s);
    if (!n || n >= sizeof tmp) return false;
    memcpy(tmp, s, n);
    tmp[n] = 0;
    if (inet_pton(AF_INET, tmp, b) == 1) *a = addr_make(4, b);
    else if (inet_pton(AF_INET6, tmp, b) == 1) *a = addr_make(6, b);
    else return false;
    int max = a->v == 4 ? 32 : 128;
    *bits = max;
    if (slash) {
        char *end;
        long v = strtol(slash + 1, &end, 10);
        if (end == slash + 1 || *end || v < 0 || v > max) return false;
        *bits = (int)v;
    }
    return true;
}

bool addr_in(const Addr *a, const Addr *net, int bits)
{
    if (a->v != net->v) return false;
    int full = bits / 8, rest = bits % 8;
    if (memcmp(a->b, net->b, (size_t)full)) return false;
    return !rest || (a->b[full] ^ net->b[full]) >> (8 - rest) == 0;
}

bool addr_private(const Addr *a)
{
    const u8 *b = a->b;
    if (a->v == 4)
        return b[0] == 10 || b[0] == 127 || (b[0] == 192 && b[1] == 168) || (b[0] == 172 && (b[1] & 0xf0) == 16) ||
               (b[0] == 169 && b[1] == 254) || (b[0] == 100 && (b[1] & 0xc0) == 64) || !be32(b);
    if (a->v == 6) {
        static const u8 lo[16] = { [15] = 1 }, zero[16];
        return (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || !memcmp(b, lo, 16) || !memcmp(b, zero, 16);
    }
    return a->v == 2;
}

bool addr_multi(const Addr *a)
{
    if (a->v == 4) return (a->b[0] & 0xf0) == 0xe0 || a->b[0] == 255 || (a->b[3] == 255 && addr_private(a));
    if (a->v == 6) return a->b[0] == 0xff;
    return a->v == 2 && (a->b[0] & 1);
}

char *fmt_bytes(u64 n, char *out, size_t size)
{
    static const char *u[] = { "B", "kB", "MB", "GB", "TB", "PB" };
    double v = (double)n;
    int i = 0;
    while (v >= 999.5 && i < 5) { v /= 1000; i++; }
    snprintf(out, size, i && v < 9.95 ? "%.1f %s" : "%.0f %s", v, u[i]);
    return out;
}

char *fmt_count(u64 n, char *out, size_t size)
{
    char tmp[32];
    int len = snprintf(tmp, sizeof tmp, "%llu", (unsigned long long)n);
    size_t o = 0;
    for (int i = 0; i < len && o + 2 < size; i++) {
        if (i && (len - i) % 3 == 0) out[o++] = ' ';
        out[o++] = tmp[i];
    }
    out[o] = 0;
    return out;
}

char *fmt_dur(i64 ns, char *out, size_t size)
{
    double s = (double)ns / 1e9;
    if (s < 0) s = 0;
    if (s < 0.001) snprintf(out, size, "%.0f us", s * 1e6);
    else if (s < 0.00995) snprintf(out, size, "%.1f ms", s * 1e3);
    else if (s < 0.9995) snprintf(out, size, "%.0f ms", s * 1e3);
    else if (s < 9.95) snprintf(out, size, "%.1f s", s);
    else if (s < 59.5) snprintf(out, size, "%.0f s", s);
    else if (s < 3600) snprintf(out, size, "%dm%02ds", (int)(s / 60), (int)s % 60);
    else if (s < 86400) snprintf(out, size, "%dh%02dm", (int)(s / 3600), (int)(s / 60) % 60);
    else snprintf(out, size, "%dd%02dh", (int)(s / 86400), (int)(s / 3600) % 24);
    return out;
}

char *fmt_clock(i64 t, int digits, char *out, size_t size)
{
    time_t s = (time_t)(t / SEC);
    struct tm tm;
    char tmp[16] = "--:--:--";
    if (localtime_r(&s, &tm)) strftime(tmp, sizeof tmp, "%H:%M:%S", &tm);
    int frac = (int)(t % SEC / 1000);
    if (frac < 0) frac = 0;
    if (digits == 0) snprintf(out, size, "%s", tmp);
    else if (digits == 3) snprintf(out, size, "%s.%03d", tmp, frac / 1000);
    else snprintf(out, size, "%s.%06d", tmp, frac);
    return out;
}

const char *stristr(const char *hay, const char *needle)
{
    size_t n = strlen(needle);
    if (!n) return hay;
    for (; *hay; hay++)
        if (tolower((u8)*hay) == tolower((u8)*needle) && !strncasecmp(hay, needle, n)) return hay;
    return NULL;
}

bool read_line_file(const char *path, char *out, size_t size)
{
    FILE *f = fopen(path, "re");
    if (!f) return false;
    bool ok = fgets(out, (int)size, f) != NULL;
    fclose(f);
    if (ok) out[strcspn(out, "\r\n")] = 0;
    return ok;
}

/* Under sudo $HOME may be root's, so look the user up in /etc/passwd. */
/* With sudo, the settings are those of the user who runs it. */
void user_home(void)
{
    char line[512];
    if (!getenv("SUDO_UID")) return;
    FILE *f = fopen("/etc/passwd", "re");
    while (f && fgets(line, sizeof line, f)) {
        char *p = line, *fld[7];
        int n = 0;
        while (n < 7 && p) fld[n++] = strsep(&p, ":\n");
        if (n >= 6 && (uid_t)strtoul(fld[2], NULL, 10) == getuid()) {
            setenv("HOME", fld[5], 1);
            unsetenv("XDG_CONFIG_HOME");
            unsetenv("XDG_STATE_HOME");
            break;
        }
    }
    if (f) fclose(f);
}

bool home_config(char *out, size_t size)
{
    const char *home = getenv("HOME");
    if (!home || home[0] != '/') return false;
    return (size_t)snprintf(out, size, "%s/.config/dcprobe/config", home) < size;
}

/* A file that the program keeps for itself; makes the directories. */
bool home_state(const char *name, char *out, size_t size)
{
    const char *state = getenv("XDG_STATE_HOME"), *home = getenv("HOME");
    int n = state && state[0] == '/' ? snprintf(out, size, "%s/dcprobe/%s", state, name)
          : home && home[0] == '/' ? snprintf(out, size, "%s/.local/state/dcprobe/%s", home, name) : -1;
    if (n < 0 || (size_t)n >= size) { out[0] = 0; return false; }
    for (char *s = out + 1; (s = strchr(s, '/')); s++) { *s = 0; mkdir(out, 0700); *s = '/'; }
    return true;
}

void json_str(FILE *f, const char *s)
{
    fputc('"', f);
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') fprintf(f, "\\%c", *s);
        else if ((u8)*s < 32) fprintf(f, "\\u%04x", *s);
        else fputc(*s, f);
    }
    fputc('"', f);
}
