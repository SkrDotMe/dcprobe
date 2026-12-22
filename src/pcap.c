/* Capture files: reads pcap and pcapng, writes pcapng. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAXCAP 262144u
#define MAXREC (16u << 20)

bool reader_open(Reader *r, const char *path)
{
    struct stat st;
    memset(r, 0, sizeof *r);
    r->fd = strcmp(path, "-") ? open(path, O_RDONLY | O_CLOEXEC) : dup(0);
    if (r->fd < 0 || fstat(r->fd, &st)) { snprintf(r->err, sizeof r->err, "%.100s: %s", path, strerror(errno)); return false; }
    if (S_ISDIR(st.st_mode)) { snprintf(r->err, sizeof r->err, "%.100s is a directory", path); close(r->fd); return false; }
    if (S_ISREG(st.st_mode)) r->size = (u64)st.st_size;
    else fcntl(r->fd, F_SETFL, fcntl(r->fd, F_GETFL) | O_NONBLOCK);
    r->cap = 1 << 20;
    r->buf = xmalloc(r->cap);
    return true;
}

void reader_close(Reader *r)
{
    if (r->fd >= 0) close(r->fd);
    free(r->buf);
    r->buf = NULL;
    r->fd = -1;
}

static u32 g32(const Reader *r, const u8 *p) { u32 v; memcpy(&v, p, 4); return r->swap ? __builtin_bswap32(v) : v; }
static u16 g16(const Reader *r, const u8 *p) { u16 v; memcpy(&v, p, 2); return r->swap ? (u16)(v << 8 | v >> 8) : v; }

static u16 link_norm(u32 l)
{
    l &= 0xffff;
    return l == 12 || l == 14 || l == 228 || l == 229 ? L_RAW : (u16)l;
}

static int bad(Reader *r, const char *why)
{
    snprintf(r->err, sizeof r->err, "%s", why);
    return -1;
}

static void give(Reader *r, i64 t, const u8 *d, u32 cap, u32 len, u16 link)
{
    (void)r;
    ingest(t, d, MIN(cap, MAXCAP), len, link);
}

/* One record from the buffer. 1 = done, 0 = needs more bytes, -1 = error. */
static int record(Reader *r)
{
    const u8 *p = r->buf + r->pos;
    size_t n = r->n - r->pos;
    if (!r->kind) {
        if (n < 24) return 0;
        u32 m;
        memcpy(&m, p, 4);
        if (m == 0x0a0d0d0a) { r->kind = 2; return 1; }
        r->swap = m == 0xd4c3b2a1 || m == 0x4d3cb2a1;
        u32 v = g32(r, p);
        if (v != 0xa1b2c3d4 && v != 0xa1b23c4d) {
            if (p[0] == 0x1f && p[1] == 0x8b) return bad(r, "The file is compressed. Try: zcat FILE | dcprobe -r -");
            return bad(r, "This is not a pcap or pcapng file");
        }
        r->nano = v == 0xa1b23c4d;
        r->kind = 1;
        r->link = link_norm(g32(r, p + 20));
        r->pos += 24;
        return 1;
    }
    if (r->kind == 1) {
        if (n < 16) return 0;
        u32 cap = g32(r, p + 8), len = g32(r, p + 12);
        if (cap > MAXREC) return bad(r, "The file is damaged");
        if (n < 16 + (size_t)cap) return 0;
        give(r, (i64)g32(r, p) * SEC + (i64)g32(r, p + 4) * (r->nano ? 1 : 1000), p + 16, cap, len, r->link);
        r->pos += 16 + cap;
        return 1;
    }
    if (n < 12) return 0;
    u32 type;
    memcpy(&type, p, 4);
    if (type == 0x0a0d0d0a) {                               /* a new section sets the byte order */
        u32 m;
        memcpy(&m, p + 8, 4);
        if (m == 0x1a2b3c4d) r->swap = false;
        else if (m == 0x4d3c2b1a) r->swap = true;
        else return bad(r, "The file is damaged");
        r->nif = 0;
    } else type = g32(r, p);
    u32 l = g32(r, p + 4);
    if (l < 12 || l % 4 || l > MAXREC) return bad(r, "The file is damaged");
    if (n < l) return 0;
    const u8 *b = p + 8, *end = p + l - 4;
    if (type == 1 && l >= 20 && r->nif < LEN(r->iflink)) {  /* interface */
        r->iflink[r->nif] = link_norm(g16(r, b));
        r->iftick[r->nif] = 1000000;
        for (const u8 *o = b + 8; o + 4 <= end;) {
            u16 k = g16(r, o), ol = g16(r, o + 2);
            if (!k || o + 4 + ol > end) break;
            if (k == 9 && ol == 1) {
                u64 v = 1;
                int e = o[4] & 0x7f;
                if (o[4] & 0x80) v = e < 63 ? 1ull << e : 1ull << 62;
                else for (int i = 0; i < MIN(e, 18); i++) v *= 10;
                r->iftick[r->nif] = v;
            }
            o += 4 + ((ol + 3) & ~3);
        }
        r->nif++;
    } else if (type == 6 && l >= 32) {                      /* packet */
        u32 i = g32(r, b), cap = g32(r, b + 12), len = g32(r, b + 16);
        if (cap > (size_t)(end - b - 20)) return bad(r, "The file is damaged");
        if (i < (u32)r->nif) {
            u64 ts = (u64)g32(r, b + 4) << 32 | g32(r, b + 8), tick = r->iftick[i];
            i64 t = (i64)(ts / tick) * SEC + (i64)((double)(ts % tick) * 1e9 / (double)tick + 0.5);
            give(r, t, b + 20, cap, len, r->iflink[i]);
            for (const u8 *o = b + 20 + ((cap + 3) & ~3u); o + 4 <= end;) {
                u16 k = g16(r, o), ol = g16(r, o + 2);
                if (!k || o + 4 + ol > end) break;
                if (k == 1 && ol > 12 && ol < 40 && !memcmp(o + 4, "dcprobe:app=", 12)) {
                    char app[32] = "";
                    memcpy(app, o + 16, (size_t)MIN(ol - 12, 19));
                    Pkt *q = pkt_get(S.base + S.n - 1);
                    if (q) flow_set_app(q->flow, app, 0);
                }
                o += 4 + ((ol + 3) & ~3);
            }
        }
    } else if (type == 3 && l >= 16 && r->nif) {            /* simple packet, has no time */
        u32 len = g32(r, b), cap = MIN(len, (u32)(end - b - 4));
        give(r, S.t1, b + 4, cap, len, r->iflink[0]);
    }
    r->pos += l;
    return 1;
}

int reader_step(Reader *r, i64 budget)
{
    i64 until = now_mono() + budget;
    for (int k = 0;; k++) {
        int c = record(r);
        if (c < 0) return -1;
        if (c) {
            if ((k & 63) == 0 && now_mono() > until) return 1;
            continue;
        }
        if (r->eof) {
            if (r->pos < r->n || !r->kind) return bad(r, r->kind ? "The file ends in the middle of a packet" : "The file is empty or too short");
            return 0;
        }
        if (r->pos) {
            memmove(r->buf, r->buf + r->pos, r->n - r->pos);
            r->n -= r->pos;
            r->pos = 0;
        }
        if (r->n == r->cap) r->buf = xrealloc(r->buf, r->cap *= 2);
        ssize_t got = read(r->fd, r->buf + r->n, r->cap - r->n);
        if (got < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN) return 2;
            return bad(r, strerror(errno));
        }
        if (!got) r->eof = true;
        r->n += (size_t)got;
        r->done += (u64)got;
    }
}

/* ---- writing ----------------------------------------------------------- */

static void w32(FILE *f, u32 v) { fwrite(&v, 4, 1, f); }
static void w16(FILE *f, u16 v) { fwrite(&v, 2, 1, f); }

bool writer_open(Writer *w, const char *path, bool replace)
{
    static u32 ids;
    memset(w, 0, sizeof *w);
    int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC | (replace ? O_TRUNC : O_EXCL), 0600);
    struct stat st;
    if (fd < 0 && errno == EEXIST) {                        /* a pipe or a device may exist, a file may not */
        if (!stat(path, &st) && !S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) fd = open(path, O_WRONLY | O_CLOEXEC);
        else errno = EEXIST;
    }
    if (fd < 0) return false;
    w->f = fdopen(fd, "w");
    if (!w->f) { close(fd); return false; }
    w->id = ++ids;
    w32(w->f, 0x0a0d0d0a); w32(w->f, 28); w32(w->f, 0x1a2b3c4d);
    w16(w->f, 1); w16(w->f, 0); w32(w->f, 0xffffffff); w32(w->f, 0xffffffff); w32(w->f, 28);
    return true;
}

void writer_put(Writer *w, const Pkt *p)
{
    static const u8 zero[4];
    FILE *f = w->f;
    int i = 0;
    while (i < w->nif && w->iflink[i] != p->link) i++;
    if (i == w->nif) {
        if (i == LEN(w->iflink)) return;
        w->iflink[w->nif++] = p->link;
        w32(f, 1); w32(f, 32); w16(f, p->link); w16(f, 0); w32(f, 0);
        w16(f, 9); w16(f, 1); fwrite("\x09\0\0\0", 4, 1, f); w32(f, 0);     /* time in nanoseconds */
        w32(f, 32);
    }
    char note[48] = "";
    if (p->flow->app[0] && p->flow->app_saved != w->id) {   /* keeps the name of the program */
        p->flow->app_saved = w->id;
        snprintf(note, sizeof note, "dcprobe:app=%s", p->flow->app);
    }
    u32 pad = -p->cap & 3, nl = (u32)strlen(note), npad = -nl & 3;
    u32 l = 32 + p->cap + pad + (nl ? 8 + nl + npad : 0);
    w32(f, 6); w32(f, l); w32(f, (u32)i);
    w32(f, (u32)((u64)p->t >> 32)); w32(f, (u32)p->t);
    w32(f, p->cap); w32(f, p->len);
    fwrite(p->data, 1, p->cap, f);
    fwrite(zero, 1, pad, f);
    if (nl) { w16(f, 1); w16(f, (u16)nl); fwrite(note, 1, nl, f); fwrite(zero, 1, npad, f); w32(f, 0); }
    w32(f, l);
    w->count++;
    if (ferror(f)) w->failed = true;
}

bool writer_close(Writer *w)
{
    if (!w->f) return true;
    bool ok = !w->failed && !ferror(w->f);
    if (fclose(w->f)) ok = false;
    w->f = NULL;
    return ok;
}
