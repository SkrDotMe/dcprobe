/* The windows. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include "dckit.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

enum { V_OVER, V_PKTS, V_WHO, V_LOG, NVIEW };
enum { W_TRAFFIC, W_FIND, W_FLOWS, W_STORY, W_FACTS, W_PKTS, W_TREE, W_HEX, W_APPS, W_HOSTS, W_SVCS, W_DEVS, W_LOG, W_WHY, NWIN };
enum { POP_NONE, POP_HELP, POP_THEME, POP_IFACE, POP_STREAM, POP_DOC };
enum { IN_NONE, IN_FILTER, IN_FIND, IN_SAVE, IN_REPORT };
enum { SORT_NEW, SORT_NAME, SORT_SVC, SORT_UP, SORT_DOWN, SORT_RTT, SORT_APP, NSORT };

typedef struct { int x, y, w, h, sel, top, rows, first, count; bool on; } Win;
typedef struct { char name[96]; u64 up, down; int n, bad; u8 cat; } Grp;
typedef struct { Grp *g; int n, cap; int hash[2048]; } Groups;
typedef struct { int off, len; u8 dir; bool gap; } Line;

static const char *view_name[NVIEW] = { "Overview", "Packets", "Who", "Journal" };
static const char *sort_name[NSORT] = { "newest", "name", "service", "sent", "received", "delay", "program" };
static const i64 spans[] = { 30, 60, 120, 300, 900, 3600, 0 };

static Win win[NWIN];
static int view, focus[NVIEW] = { W_FLOWS, W_PKTS, W_APPS, W_LOG };
static bool zoomed;
static const UiOpts *O;

static Filter filter;
static char fstr[256], msg[256];
static i64 msg_until;
static bool msg_bad;

static Flow **list;
static int nlist, caplist, sort_by;
static bool sort_rev;
static u32 selflow, lock;
static u32 *pl, pl_next = 1, pl_flow;                       /* packets that pass the filter */
static int npl, cappl;
static u32 selpkt;
static bool follow = true, pl_dirty = true;
static int *evl, nevl, capevl;
static u32 selev;                                           /* number since the start, 0 = newest */
static bool only_findings;
static Groups grp[4];
static Story story;
static Tree tree;
static u32 tree_pkt;

static i64 range0, range1, view0, view1, colw;
static int span_i = 2, cursor = -1, anchor = -1, mark = -1;
static bool paused, loading, dirty = true;
static i64 paused_at;
static char iface[40];
static double rate;

static int pop, pop_sel, pop_top;
static int theme_before;
static Iface ifs[64];
static int nifs;
static u64 if_prev[64];
static double if_rate[64];
static i64 if_t;
static Stream stream;
static Line *lines;
static int nlines, caplines;
static bool stream_hex;
static char stream_title[200];
static Doc page, why;

static int input;
static char ibuf[256], find_str[64];
static int icur;
static bool quit;
static int tab_x[NVIEW + 1], hint_y;

static void say(bool bad, const char *fmt, ...) PRINTF(2, 3);
static void say(bool bad, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    msg_bad = bad;
    msg_until = now_mono() + 6 * SEC;
    dirty = true;
}

static Flow *flow_by_id(u32 id)
{
    int lo = 0, hi = S.nflows - 1;
    while (lo <= hi) {
        int m = (lo + hi) / 2;
        if (S.flows[m]->id == id) return S.flows[m];
        if (S.flows[m]->id < id) lo = m + 1; else hi = m - 1;
    }
    return NULL;
}

/* ---- data for the windows ---------------------------------------------- */

static void peer(const Flow *f, char *out, size_t size)
{
    char a[96], b[96];
    int d = flow_dir(f);
    if (S.live && f->la && f->lb) { snprintf(out, size, "itself"); return; }
    if (d >= 0) flow_label(f, 1, b, sizeof b);
    if (d <= 0) flow_label(f, 0, a, sizeof a);
    if (d) snprintf(out, size, "%s", d > 0 ? b : a);
    else snprintf(out, size, "%s \xe2\x96\xb8 %s", a, b);
}

static int flow_cmp(const void *x, const void *y)
{
    const Flow *a = *(Flow *const *)x, *b = *(Flow *const *)y;
    char p[200], q[200];
    int r = 0;
    switch (sort_by) {
    case SORT_NAME: peer(a, p, sizeof p); peer(b, q, sizeof q); r = strcasecmp(p, q); break;
    case SORT_SVC: r = strcmp(a->svc, b->svc); break;
    case SORT_APP: r = a->app[0] && b->app[0] ? strcasecmp(a->app, b->app) : !!b->app[0] - !!a->app[0]; break;
    case SORT_UP: r = a->bytes[0] < b->bytes[0] ? 1 : a->bytes[0] > b->bytes[0] ? -1 : 0; break;
    case SORT_DOWN: r = a->bytes[1] < b->bytes[1] ? 1 : a->bytes[1] > b->bytes[1] ? -1 : 0; break;
    case SORT_RTT: r = a->rtt < b->rtt ? 1 : a->rtt > b->rtt ? -1 : 0; break;
    }
    if (!r) r = a->t0 < b->t0 ? 1 : a->t0 > b->t0 ? -1 : a->id < b->id ? 1 : -1;
    return sort_rev ? -r : r;
}

static void grp_add(Groups *g, const char *name, const Flow *f, bool flip)
{
    u32 h = 5381;
    for (const char *c = name; *c; c++) h = h * 33 ^ (u8)*c;
    int i = (int)(h % LEN(g->hash)), steps = 0;
    while (g->hash[i] && strcmp(g->g[g->hash[i] - 1].name, name)) {
        i = (i + 1) % LEN(g->hash);
        if (++steps > 1500) return;
    }
    if (!g->hash[i]) {
        if (g->n >= 1500) return;
        if (g->n == g->cap) g->g = xrealloc(g->g, (size_t)(g->cap = g->cap ? g->cap * 2 : 64) * sizeof *g->g);
        memset(&g->g[g->n], 0, sizeof *g->g);
        snprintf(g->g[g->n].name, sizeof g->g->name, "%s", name);
        g->g[g->n].cat = f->cat;
        g->hash[i] = ++g->n;
    }
    Grp *x = &g->g[g->hash[i] - 1];
    x->up += f->bytes[flip];
    x->down += f->bytes[!flip];
    x->n++;
    x->bad += flow_failed(f);
}

static int grp_cmp(const void *a, const void *b)
{
    const Grp *x = a, *y = b;
    u64 p = x->up + x->down, q = y->up + y->down;
    return p < q ? 1 : p > q ? -1 : strcmp(x->name, y->name);
}

static void build_groups(void)
{
    char x[200];
    for (int i = 0; i < 4; i++) { grp[i].n = 0; memset(grp[i].hash, 0, sizeof grp[i].hash); }
    for (int i = 0; i < nlist; i++) {
        const Flow *f = list[i];
        int d = flow_dir(f);
        if (f->proto != P_L2) grp_add(&grp[0], f->app[0] ? f->app : "?", f, d < 0);
        if (d >= 0) flow_label(f, 1, x, sizeof x); else flow_label(f, 0, x, sizeof x);
        grp_add(&grp[1], x, f, d < 0);
        grp_add(&grp[2], f->svc, f, d < 0);
        if ((f->la || !d) && !addr_multi(&f->a)) { addr_str(&f->a, x, sizeof x); grp_add(&grp[3], x, f, false); }
        if ((f->lb || !d) && !addr_multi(&f->b)) { addr_str(&f->b, x, sizeof x); grp_add(&grp[3], x, f, true); }
    }
    for (int i = 0; i < 4; i++) if (grp[i].n) qsort(grp[i].g, (size_t)grp[i].n, sizeof(Grp), grp_cmp);
}

static bool in_range(i64 t) { return !range1 || (t >= range0 && t <= range1); }

static int pl_find(u32 id)
{
    int lo = 0, hi = npl;
    while (lo < hi) { int m = (lo + hi) / 2; if (pl[m] < id) lo = m + 1; else hi = m; }
    return lo;
}

static void refresh(void)
{
    static u32 purges;
    if (purges != S.purges) { purges = S.purges; story.flow = NULL; pl_dirty = true; }
    nlist = 0;
    for (int i = 0; i < S.nflows; i++) {
        Flow *f = S.flows[i];
        bool v = filter_match(&filter, f) && (!range1 || (f->t1 >= range0 && f->t0 <= range1));
        if (v != f->vis && f->id <= pl_flow) pl_dirty = true;
        f->vis = v;
        if (!v) continue;
        if (nlist == caplist) list = xrealloc(list, (size_t)(caplist = caplist ? caplist * 2 : 256) * sizeof *list);
        list[nlist++] = f;
    }
    if (S.nflows) pl_flow = S.flows[S.nflows - 1]->id;
    if (nlist) qsort(list, (size_t)nlist, sizeof *list, flow_cmp);
    int at = -1;
    for (int i = 0; i < nlist && at < 0; i++) if (list[i]->id == selflow) at = i;
    if (at < 0) { at = MAX(0, MIN(win[W_FLOWS].sel, nlist - 1)); selflow = nlist ? list[at]->id : 0; }
    win[W_FLOWS].sel = at;

    if (pl_dirty) { npl = 0; pl_next = S.base; pl_dirty = false; }
    if (npl && pl[0] < S.base) {
        int k = pl_find(S.base);
        memmove(pl, pl + k, (size_t)(npl - k) * sizeof *pl);
        npl -= k;
    }
    if (pl_next < S.base) pl_next = S.base;
    for (; pl_next < S.base + S.n; pl_next++) {
        Pkt *p = pkt_get(pl_next);
        if (!p->flow->vis || (lock && p->flow->id != lock) || !in_range(p->t)) continue;
        if (npl == cappl) pl = xrealloc(pl, (size_t)(cappl = cappl ? cappl * 2 : 4096) * sizeof *pl);
        pl[npl++] = pl_next;
    }
    if (follow && npl) selpkt = pl[npl - 1];
    if (npl) { int k = MIN(pl_find(selpkt), npl - 1); selpkt = pl[k]; win[W_PKTS].sel = k; }
    else { selpkt = 0; win[W_PKTS].sel = 0; }

    nevl = 0;
    for (int i = S.nev - 1; i >= 0; i--) {
        const Event *e = &S.ev[i];
        if ((only_findings && e->sev < SV_NOTE) || !in_range(e->t) || (e->flow ? !filter_match(&filter, e->flow) : filter.n > 0)) continue;
        if (nevl == capevl) evl = xrealloc(evl, (size_t)(capevl = capevl ? capevl * 2 : 256) * sizeof *evl);
        evl[nevl++] = i;
    }
    if (selev) {
        win[W_LOG].sel = 0;
        for (int i = 0; i < nevl; i++) if (S.evdropped + (u32)evl[i] + 1 == selev) { win[W_LOG].sel = i; break; }
    }
    if (view == V_WHO) build_groups();
    story_update(&story, flow_by_id(selflow));
    dirty = true;
}

static void set_filter(const char *s)
{
    Filter f;
    if (!filter_parse(s, &f)) { say(true, "%s", f.err); return; }
    filter = f;
    if (s != fstr) snprintf(fstr, sizeof fstr, "%s", s);
    msg_until = 0;
    pl_dirty = true;
    refresh();
}

/* ---- drawing ------------------------------------------------------------ */

static u32 sev_color(int s) { return s == SV_BAD ? T->bad : s == SV_WARN ? T->warn : s == SV_NOTE ? T->accent : T->dim; }
static u32 sev_glyph(int s) { return s == SV_BAD ? 0x25a0 : s == SV_WARN ? 0x25b2 : s == SV_NOTE ? 0x25cf : 0xb7; }

static void box(int x, int y, int w, int h, bool hot, const char *title, const char *right)
{
    u32 b = hot ? T->focus : T->border, p = T->panel;
    fill(x, y, w, h, p);
    for (int i = 1; i < w - 1; i++) { put(x + i, y, 0x2500, b, p, 0); put(x + i, y + h - 1, 0x2500, b, p, 0); }
    for (int i = 1; i < h - 1; i++) { put(x, y + i, 0x2502, b, p, 0); put(x + w - 1, y + i, 0x2502, b, p, 0); }
    put(x, y, 0x256d, b, p, 0); put(x + w - 1, y, 0x256e, b, p, 0);
    put(x, y + h - 1, 0x2570, b, p, 0); put(x + w - 1, y + h - 1, 0x256f, b, p, 0);
    int used = 0;
    if (title && w > 8) {
        put(x + 2, y, ' ', b, p, 0);
        used = text(x + 3, y, w - 7, title, hot ? T->focus : T->title, p, A_BOLD);
        put(x + 3 + used, y, ' ', b, p, 0);
    }
    if (right && *right) {
        int l = text_len(right);
        if (used + l + 10 < w) { put(x + w - l - 4, y, ' ', b, p, 0); text(x + w - l - 3, y, l, right, T->dim, p, 0); put(x + w - 3, y, ' ', b, p, 0); }
    }
}

static bool frame(int id, const char *title, const char *right)
{
    Win *w = &win[id];
    if (!w->on) return false;
    box(w->x, w->y, w->w, w->h, focus[view] == id && !pop, title, right);
    return true;
}

/* Keeps the selection on the screen and draws the scroll bar. */
static void lay(Win *w, int first, int count)
{
    w->first = first;
    w->rows = MAX(0, w->h - 1 - first);
    w->count = count;
    w->sel = MAX(0, MIN(w->sel, count - 1));
    if (w->sel < w->top) w->top = w->sel;
    if (w->sel >= w->top + w->rows) w->top = w->sel - w->rows + 1;
    w->top = MAX(0, MIN(w->top, count - w->rows));
    if (count > w->rows && w->rows > 1) {
        int len = MAX(1, (int)((i64)w->rows * w->rows / count)), at = (int)((i64)w->top * (w->rows - len) / MAX(1, count - w->rows));
        for (int i = 0; i < len; i++) put(w->x + w->w - 1, w->y + first + at + i, 0x2503, w == &win[focus[view]] ? T->focus : T->dim, T->panel, 0);
    }
}

static u32 row_bg(const Win *w, int id, int i, int y, int *attr)
{
    *attr = 0;
    if (i != w->sel) return T->panel;
    bool hot = focus[view] == id;
    u32 bg = hot ? T->selbg : T->bar;
    if (hot) *attr = A_REV;
    fill(w->x + 1, y, w->w - 2, 1, bg);
    if (hot && !term_colors) for (int x = w->x + 1; x < w->x + w->w - 1; x++) put(x, y, ' ', 0, 0, A_REV);
    return bg;
}

static void empty(const Win *w, const char *a, const char *b)
{
    int y = w->y + w->h / 2;
    if (w->h < 4) return;
    int l = text_len(a), m = text_len(b);
    text(w->x + MAX(2, (w->w - l) / 2), y - (*b ? 1 : 0), w->w - 4, a, T->dim, T->panel, 0);
    if (*b && w->h > 4) text(w->x + MAX(2, (w->w - m) / 2), y, w->w - 4, b, T->dim, T->panel, 0);
}

static void draw_traffic(void)
{
    Win *w = &win[W_TRAFFIC];
    if (!w->on) return;
    int cols = w->w - 2, rows = w->h - 3;
    char t[120], a[32], b[32];
    static u64 v[1000][NCAT];
    u64 peak = 1;
    i64 end = paused ? paused_at : S.live && !O->file ? now_real() : S.t1, span = spans[span_i] * SEC;
    if (!span) span = S.total ? MAX(end - S.t0, MSEC) : SEC;
    cols = MIN(cols, 1000);
    if (cols < 4 || rows < 1) return;
    colw = MAX(1, span / cols + 1);
    if (spans[span_i]) end = (end / colw + 1) * colw;
    else end = (S.total ? S.t0 : 0) + colw * cols;
    view1 = end;
    view0 = end - colw * cols;
    memset(v, 0, sizeof v);
    for (int c = 0; c < cols && S.tlw; c++) {
        i64 p = view0 + c * colw - S.tl0, q = p + colw;
        if (q <= 0) continue;
        if (p < 0) p = 0;
        if (colw >= S.tlw)
            for (i64 i = (p + S.tlw - 1) / S.tlw; i * S.tlw < q && i < S.tln; i++) for (int k = 0; k < NCAT; k++) v[c][k] += S.tl[i][k];
        else if (p / S.tlw < S.tln)
            for (int k = 0; k < NCAT; k++) v[c][k] = (u64)((double)S.tl[p / S.tlw][k] * (double)colw / (double)S.tlw);
        u64 s = 0;
        for (int k = 0; k < NCAT; k++) s += v[c][k];
        peak = MAX(peak, s);
    }
    snprintf(t, sizeof t, "top %s/s", fmt_bytes((u64)((double)peak * 1e9 / (double)colw), a, sizeof a));
    frame(W_TRAFFIC, "Traffic", peak > 1 ? t : "");
    int r0 = -1, r1 = -1;
    if (range1) { r0 = (int)((range0 - view0) / colw); r1 = (int)((range1 - view0) / colw); if (range0 < view0) r0 = 0; }
    if (mark >= 0 && cursor >= 0) { r0 = MIN(mark, cursor); r1 = MAX(mark, cursor); }
    if (anchor >= 0 && cursor >= 0) { r0 = MIN(anchor, cursor); r1 = MAX(anchor, cursor); }
    for (int c = 0; c < cols; c++) {
        bool in = (r0 >= 0 || range1) && c >= r0 && c <= r1;
        u32 bg = in ? T->selbg : T->panel;
        double edge[NCAT], sum = 0;
        for (int k = 0; k < NCAT; k++) { sum += (double)v[c][k]; edge[k] = sum / (double)peak * rows * 8; }
        if (sum > 0 && edge[NCAT - 1] < 1) for (int k = 0; k < NCAT; k++) if (edge[k] > 0) edge[k] = 1;
        for (int r = 0; r < rows; r++) {
            double lo = r * 8, hi = lo + 8;
            int k = 0, y = w->y + w->h - 3 - r, x = w->x + 1 + c;
            while (k < NCAT && edge[k] <= lo + 0.01) k++;
            if (k == NCAT) { put(x, y, focus[view] == W_TRAFFIC && c == cursor ? 0x2502 : ' ', T->focus, bg, 0); continue; }
            if (edge[k] >= hi) { put(x, y, 0x2588, T->cat[k], bg, 0); continue; }
            int n = k + 1, e = MAX(1, MIN(7, (int)(edge[k] - lo + 0.5)));
            while (n < NCAT && edge[n] <= edge[k] + 0.01) n++;
            put(x, y, 0x2580 + (u32)e, T->cat[k], n < NCAT && term_colors ? T->cat[n] : bg, 0);
        }
        if (focus[view] == W_TRAFFIC && c == cursor) put(w->x + 1 + c, w->y + w->h - 2, 0x25b2, T->focus, T->panel, 0);
    }
    int y = w->y + w->h - 2, x = w->x + 2;
    if (S.total && cursor < 0) {
        x += text(x, y, 10, fmt_clock(view0, 0, a, sizeof a), T->dim, T->panel, 0) + 2;
        textr(w->x + w->w - 12, y, 10, fmt_clock(view1, 0, b, sizeof b), T->dim, T->panel, 0);
    }
    if (cursor < 0) {
        int need = 0;
        for (int k = 0; k < NCAT; k++) need += (int)strlen(cat_name[k]) + 3;
        x = MAX(x, w->x + (w->w - need) / 2);
        for (int k = 0; k < NCAT; k++) {
            if (x + (int)strlen(cat_name[k]) + 2 > w->x + w->w - 12) break;
            put(x, y, 0x25a0, T->cat[k], T->panel, 0);
            x += 2 + text(x + 2, y, 10, cat_name[k], T->dim, T->panel, 0) + 1;
        }
    } else if (cursor < cols) {
        u64 s = 0;
        for (int k = 0; k < NCAT; k++) s += v[cursor][k];
        snprintf(t, sizeof t, " %s  %s/s ", fmt_clock(view0 + cursor * colw, 0, a, sizeof a), fmt_bytes((u64)((double)s * 1e9 / (double)colw), b, sizeof b));
        int l = text_len(t);
        text(cursor + l + 3 < cols ? w->x + 2 + cursor : w->x + cursor - l, y, l, t, T->focus, T->panel, 0);
    }
    if (!S.total && !loading) {
        Win z = *w;
        empty(&z, S.live ? "Listening. Nothing has been heard yet." : "The file has no packets.", "");
    }
}

static void draw_find(void)
{
    char t[64];
    Win *w = &win[W_FIND];
    int idx[200], n = 0;
    for (int i = S.nev - 1; i >= 0 && n < LEN(idx); i--)
        if (S.ev[i].sev >= SV_NOTE && in_range(S.ev[i].t) && (S.ev[i].flow ? S.ev[i].flow->vis : !filter.n)) idx[n++] = i;
    snprintf(t, sizeof t, "%u", S.findings);
    if (!frame(W_FIND, "Findings", S.findings ? t : "")) return;
    lay(w, 1, n);
    if (!n) {
        if (known_left()) snprintf(t, sizeof t, "Learning what is usual, %d min to go", (known_left() + 59) / 60);
        else snprintf(t, sizeof t, "Problems and new things show up here");
        empty(w, "Nothing unusual", t);
        return;
    }
    for (int r = 0; r < w->rows && w->top + r < n; r++) {
        int i = w->top + r, y = w->y + 1 + r, at;
        const Event *e = &S.ev[idx[i]];
        u32 bg = row_bg(w, W_FIND, i, y, &at);
        put(w->x + 2, y, sev_glyph(e->sev), sev_color(e->sev), bg, at);
        text(w->x + 4, y, w->w - 6, e->text, i == w->sel && focus[view] == W_FIND ? T->selfg : T->fg, bg, at);
    }
}

static void state_look(const Flow *f, u32 *ch, u32 *col)
{
    bool idle = f->proto != P_TCP && S.t1 - f->t1 > 30 * SEC;
    switch (f->state) {
    case ST_OPENING: *ch = 0x25cb; *col = T->warn; return;
    case ST_OPEN: *ch = 0x25cf; *col = T->good; return;
    case ST_DONE: *ch = 0x2713; *col = T->dim; return;
    case ST_RESET: *ch = 0xd7; *col = T->warn; return;
    case ST_REFUSED: case ST_NOANSWER: *ch = 0xd7; *col = T->bad; return;
    }
    *ch = idle ? 0x25cb : 0x25cf;
    *col = idle ? T->dim : T->good;
}

static int fc_x[NSORT];

static void draw_flows(void)
{
    char t[120], b[32];
    Win *w = &win[W_FLOWS];
    snprintf(t, sizeof t, "%s first%s", sort_name[sort_by], sort_rev ? ", reversed" : "");
    char title[60];
    if (nlist == S.nflows) snprintf(title, sizeof title, "Conversations %d", nlist);
    else snprintf(title, sizeof title, "Conversations %d of %d", nlist, S.nflows);
    if (!frame(W_FLOWS, title, t)) return;
    lay(w, 2, nlist);
    bool apps = S.live;
    for (int i = 0; !apps && i < MIN(nlist, 500); i++) apps = list[i]->app[0] != 0;
    int W = w->w - 4, x0 = w->x + 2, y = w->y + 1;
    int capp = apps ? (W > 100 ? 15 : 11) : 0, csvc = 10, cnum = 9, crtt = W > 96 ? 8 : 0, cwhen = W > 124 ? 22 : W > 108 ? 14 : 0;
    int flex = W - 2 - capp - 2 - csvc - 2 * cnum - crtt - cwhen - 1;
    int cwho = flex > 50 ? flex * 48 / 100 : flex > 34 ? 28 : MAX(8, flex), cnote = MAX(0, flex - cwho);
    int xapp = x0 + 2, xwho = xapp + capp, xsvc = xwho + 2 + cwho, xnote = xsvc + csvc, xup = xnote + cnote, xdn = xup + cnum, xrtt = xdn + cnum, xwhen = xrtt + crtt + 2;
    fill(w->x + 1, y, w->w - 2, 1, T->bar);
    if (capp) text(xapp, y, capp, "PROGRAM", T->barfg, T->bar, 0);
    text(xwho + 2, y, cwho, "WITH", T->barfg, T->bar, 0);
    text(xsvc, y, csvc, "SERVICE", T->barfg, T->bar, 0);
    if (cnote > 5) text(xnote, y, cnote, "WHAT", T->barfg, T->bar, 0);
    textr(xup, y, cnum, "SENT", T->barfg, T->bar, 0);
    textr(xdn, y, cnum, "RECEIVED", T->barfg, T->bar, 0);
    if (crtt) textr(xrtt, y, crtt, "DELAY", T->barfg, T->bar, 0);
    if (cwhen) text(xwhen, y, cwhen - 1, "WHEN", T->barfg, T->bar, 0);
    fc_x[SORT_NEW] = cwhen ? xwhen : 9999; fc_x[SORT_NAME] = xwho; fc_x[SORT_SVC] = xsvc; fc_x[SORT_UP] = xup; fc_x[SORT_DOWN] = xdn; fc_x[SORT_RTT] = crtt ? xrtt : 9999; fc_x[SORT_APP] = capp ? xapp : 9999;
    if (!nlist) {
        if (filter.n || range1) empty(w, "Nothing matches the filter", "Esc clears it");
        else empty(w, loading ? "Reading the file..." : "No conversations yet", "");
        return;
    }
    for (int r = 0; r < w->rows && w->top + r < nlist; r++) {
        int i = w->top + r, at;
        const Flow *f = list[i];
        y = w->y + 2 + r;
        u32 bg = row_bg(w, W_FLOWS, i, y, &at), ch, col;
        bool sel = i == w->sel && focus[view] == W_FLOWS, faded = !sel && f->state == ST_DONE;
        u32 fg = sel ? T->selfg : faded ? T->dim : T->fg, dim = sel ? T->selfg : T->dim;
        char s[220];
        state_look(f, &ch, &col);
        put(x0, y, ch, col, bg, at);
        if (capp) text(xapp, y, capp - 1, f->app[0] ? f->app : "-", f->app[0] ? fg : dim, bg, at);
        int d = flow_dir(f);
        put(xwho, y, d > 0 ? 0x2192 : d < 0 ? 0x2190 : 0xb7, d < 0 ? T->warn : dim, bg, at);
        peer(f, s, sizeof s);
        text(xwho + 2, y, cwho - 1, s, fg, bg, at | (sel ? A_BOLD : 0));
        text(xsvc, y, csvc - 1, f->svc, T->cat[f->cat], bg, at);
        if (cnote > 5) {
            bool bad = flow_failed(f);
            text(xnote, y, cnote - 1, bad ? state_name[f->state] : f->note, bad ? T->bad : dim, bg, at);
        }
        textr(xup, y, cnum, fmt_bytes(f->bytes[0], b, sizeof b), fg, bg, at);
        textr(xdn, y, cnum, fmt_bytes(f->bytes[1], b, sizeof b), fg, bg, at);
        if (crtt && f->rtt) textr(xrtt, y, crtt, fmt_dur(f->rtt, b, sizeof b), f->rtt > 150 * MSEC ? T->warn : dim, bg, at);
        if (cwhen && view1 > view0) {
            int n = cwhen - 3;
            i64 sp = view1 - view0;
            int p = (int)((double)(f->t0 - view0) / (double)sp * n), q = (int)((double)(f->t1 - view0) / (double)sp * n);
            for (int k = 0; k < n; k++) {
                bool on = k >= p && k <= MIN(q, n - 1);
                put(xwhen + k, y, on ? 0x25a0 : 0xb7, on ? T->cat[f->cat] : sel ? T->selfg : T->border, bg, on ? at : 0);
            }
            if (q < 0) put(xwhen, y, 0x25c2, dim, bg, at);
        }
    }
}

static void draw_story(void)
{
    Win *w = &win[W_STORY];
    if (!frame(W_STORY, "Story of the conversation", story.flow && story.n ? "Enter shows the packets" : "")) return;
    Flow *f = story.flow;
    if (!f) { lay(w, 3, 0); empty(w, "Choose a conversation above", ""); return; }
    char a[96], b[96], t[400], d[32], u[32], v[32];
    flow_label(f, 0, a, sizeof a);
    flow_label(f, 1, b, sizeof b);
    int L = w->x + 13, R = MIN(w->x + w->w - 4, L + 110), y = w->y + 1;
    if (win[W_FACTS].on || w->h < 8) lay(w, 2, story.n);
    else {
        snprintf(t, sizeof t, "%s talked %s with %s for %s, sent %s and received %s", f->app[0] ? f->app : a, f->svc, b, fmt_dur(f->t1 - f->t0, d, sizeof d),
                 fmt_bytes(f->bytes[0], u, sizeof u), fmt_bytes(f->bytes[1], v, sizeof v));
        text(w->x + 2, y++, w->w - 4, t, T->dim, T->panel, 0);
        lay(w, 3, story.n);
    }
    int half = (R - L) / 2 - 1;
    if (half < 8) return;
    text(L - 3, y, half, f->app[0] && f->la ? f->app : a, T->accent, T->panel, A_BOLD);
    textr(R - half + 3, y, half, b, T->accent, T->panel, A_BOLD);
    if (!story.n) { empty(w, "The packets are no longer in memory", "A larger --memory keeps them longer"); return; }
    for (int r = 0; r < w->rows && w->top + r < story.n; r++) {
        int i = w->top + r, at;
        const Step *s = &story.s[i];
        y = w->y + w->first + r;
        u32 bg = row_bg(w, W_STORY, i, y, &at);
        bool sel = i == w->sel && focus[view] == W_STORY, bad = strstr(s->text, "(RST)") || !strcmp(s->text, "sent again") || strstr(s->text, "zero window");
        if (!i) fmt_clock(s->t, 0, d, sizeof d);
        else { d[0] = '+'; fmt_dur(s->gap, d + 1, sizeof d - 1); }
        textr(w->x + 1, y, 10, d, s->gap > SEC && i ? T->warn : sel ? T->selfg : T->dim, bg, at);
        put(L, y, 0x2502, T->dim, bg, at);
        put(R, y, 0x2502, T->dim, bg, at);
        u32 col = bad ? T->bad : s->kind == SK_DATA ? T->cat[f->cat] : sel ? T->selfg : T->fg;
        for (int x = L + 1; x < R; x++) put(x, y, s->kind == SK_DATA ? 0x2550 : 0x2500, s->kind == SK_DATA ? T->cat[f->cat] : T->border, bg, at);
        if (s->dir) put(L + 1, y, 0x25c0, col, bg, at); else put(R - 1, y, 0x25b6, col, bg, at);
        if (s->kind == SK_DATA) snprintf(t, sizeof t, " %s %s, %u packet%s ", fmt_bytes(s->bytes, u, sizeof u), s->text, s->n, s->n == 1 ? "" : "s");
        else if (s->n > 1) snprintf(t, sizeof t, " %s, %u times ", s->text, s->n);
        else snprintf(t, sizeof t, " %s ", s->text);
        int l = MIN(text_len(t), R - L - 7);
        text(L + (R - L - l) / 2 + 1, y, l, t, col, bg, at);
    }
}

static void draw_facts(void)
{
    Win *w = &win[W_FACTS];
    if (!frame(W_FACTS, "Facts", "")) return;
    const Flow *f = story.flow;
    if (!f) return;
    char a[64], b[64], t[200], c[32];
    int y = w->y + 1, end = w->y + w->h - 1;
#define FACT(k, col, ...) do { if (y < end) { snprintf(t, sizeof t, __VA_ARGS__); text(w->x + 2, y, 11, k, T->dim, T->panel, 0); text(w->x + 13, y, w->w - 15, t, col, T->panel, 0); y++; } } while (0)
    if (f->app[0]) { if (f->pid) FACT("Program", T->fg, "%s (%d)", f->app, f->pid); else FACT("Program", T->fg, "%s", f->app); }
    FACT("Service", T->cat[f->cat], "%s over %s", f->svc, proto_name(f->proto));
    if (f->name[0] || (f->hb && f->hb->name[0])) FACT("Name", T->fg, "%s", f->name[0] ? f->name : f->hb->name);
    FACT("From", T->fg, f->ap ? "%s port %d" : "%s", addr_str(&f->a, a, sizeof a), f->ap);
    FACT("To", T->fg, f->bp ? "%s port %d" : "%s", addr_str(&f->b, b, sizeof b), f->bp);
    FACT("State", flow_failed(f) ? T->bad : f->state == ST_OPEN ? T->good : T->fg, "%s", state_name[f->state]);
    FACT("Content", f->encrypted ? T->good : T->warn, "%s", f->tlsver ? tls_ver(f->tlsver) : f->encrypted ? "encrypted" : f->pay[0] + f->pay[1] ? "readable by others" : "none");
    FACT("Started", T->fg, "%s", fmt_clock(f->t0, 0, c, sizeof c));
    FACT("Lasted", T->fg, "%s", fmt_dur(f->t1 - f->t0, c, sizeof c));
    FACT("Sent", T->fg, "%s, %llu packets", fmt_bytes(f->bytes[0], c, sizeof c), (unsigned long long)f->pkts[0]);
    FACT("Received", T->fg, "%s, %llu packets", fmt_bytes(f->bytes[1], c, sizeof c), (unsigned long long)f->pkts[1]);
    if (f->rtt) FACT(f->bp == 53 ? "Last answer" : "Round trip", f->rtt > 150 * MSEC ? T->warn : T->fg, "%s", fmt_dur(f->rtt, c, sizeof c));
    if (f->isnew) FACT("Usual", T->warn, "no, seen for the first time");
    if (f->retr) FACT("Sent again", T->warn, "%u packets", f->retr);
#undef FACT
}

static void draw_pkts(void)
{
    char t[200], b[40];
    Win *w = &win[W_PKTS];
    const Flow *lf = lock ? flow_by_id(lock) : NULL;
    if (lock) {
        char p[200] = "a conversation";
        if (lf) peer(lf, p, sizeof p);
        snprintf(t, sizeof t, "Packets %s with %.80s", fmt_count((u64)npl, b, sizeof b), p);
    } else snprintf(t, sizeof t, "Packets %s", fmt_count((u64)npl, b, sizeof b));
    if (!frame(W_PKTS, t, lock ? "Esc shows all" : follow && S.live ? "following" : "")) return;
    lay(w, 2, npl);
    int W = w->w - 4, x0 = w->x + 2, y = w->y + 1, cwho = MAX(12, MIN(28, W / 5)), xa = x0 + 14, xb = xa + cwho + 3, xs = xb + cwho + 1, xi = xs + 10;
    fill(w->x + 1, y, w->w - 2, 1, T->bar);
    text(x0, y, 12, "TIME", T->barfg, T->bar, 0);
    text(xa, y, cwho, "FROM", T->barfg, T->bar, 0);
    text(xb, y, cwho, "TO", T->barfg, T->bar, 0);
    text(xs, y, 9, "SERVICE", T->barfg, T->bar, 0);
    text(xi, y, 30, "WHAT", T->barfg, T->bar, 0);
    textr(w->x + w->w - 9, y, 7, "SIZE", T->barfg, T->bar, 0);
    if (!npl) { empty(w, filter.n || range1 ? "Nothing matches the filter" : "No packets", filter.n || range1 ? "Esc clears it" : ""); return; }
    for (int r = 0; r < w->rows && w->top + r < npl; r++) {
        int i = w->top + r, at;
        const Pkt *p = pkt_get(pl[i]);
        if (!p) continue;
        Info in;
        char s[320], f1[96], f2[96];
        const Flow *f = p->flow;
        bool rev = p->flags & PF_DIR;
        y = w->y + 2 + r;
        u32 bg = row_bg(w, W_PKTS, i, y, &at);
        bool sel = i == w->sel && focus[view] == W_PKTS;
        u32 fg = sel ? T->selfg : T->fg, dim = sel ? T->selfg : T->dim;
        pkt_info(p, &in);
        summary(p->data, &in, f->svc, s, sizeof s);
        flow_label(f, rev, f1, sizeof f1);
        flow_label(f, !rev, f2, sizeof f2);
        text(x0, y, 13, fmt_clock(p->t, 3, b, sizeof b), dim, bg, at);
        text(xa, y, cwho, f1, fg, bg, at);
        put(xa + cwho + 1, y, 0x25b8, T->cat[f->cat], bg, at);
        text(xb, y, cwho, f2, fg, bg, at);
        text(xs, y, 9, f->svc, T->cat[f->cat], bg, at);
        bool bad = p->flags & PF_RETR || in.tcpfl & TF_RST;
        if (p->flags & PF_RETR) { size_t l = strlen(s); snprintf(s + l, sizeof s - l, " (sent again)"); }
        text(xi, y, w->x + w->w - 10 - xi, s, bad ? T->bad : p->flags & PF_EVENT ? T->good : fg, bg, at);
        textr(w->x + w->w - 9, y, 7, fmt_bytes(p->len, b, sizeof b), dim, bg, at);
    }
}

static void draw_tree_hex(void)
{
    const Pkt *p = pkt_get(selpkt);
    char t[80];
    if (p && tree_pkt != selpkt) {
        tree_build(p->data, p->cap, p->len, p->link, &tree);
        tree_pkt = selpkt;
        win[W_TREE].sel = win[W_TREE].top = win[W_HEX].sel = win[W_HEX].top = 0;
    }
    if (!p) { tree.n = 0; tree_pkt = 0; }
    Win *w = &win[W_TREE], *h = &win[W_HEX];
    if (frame(W_TREE, "Fields", "")) {
        lay(w, 1, tree.n);
        for (int r = 0; r < w->rows && w->top + r < tree.n; r++) {
            int i = w->top + r, y = w->y + 1 + r, at;
            const Field *f = &tree.f[i];
            u32 bg = row_bg(w, W_TREE, i, y, &at);
            bool sel = i == w->sel && focus[view] == W_TREE;
            const char *c = strchr(f->text, ':');
            if (!f->depth) { put(w->x + 2, y, 0x25bc, T->accent, bg, at); text(w->x + 4, y, w->w - 6, f->text, sel ? T->selfg : T->accent, bg, at | A_BOLD); }
            else if (c) {
                char k[140];
                snprintf(k, sizeof k, "%.*s", (int)(c - f->text + 1), f->text);
                int l = text(w->x + 6, y, w->w - 8, k, sel ? T->selfg : T->dim, bg, at);
                text(w->x + 6 + l, y, w->w - 8 - l, c + 1, sel ? T->selfg : T->fg, bg, at);
            } else text(w->x + 6, y, w->w - 8, f->text, sel ? T->selfg : T->fg, bg, at);
        }
    }
    snprintf(t, sizeof t, p ? "%u bytes" : " ", p ? p->len : 0);
    if (!frame(W_HEX, "Bytes", t) || !p) return;
    int per = h->w >= 76 ? 16 : h->w >= 44 ? 8 : 4, n = (int)((p->cap + (u32)per - 1) / (u32)per);
    int a = -1, b = -1, keep = h->sel;
    if (w->sel < tree.n && tree.n) { a = tree.f[w->sel].off; b = a + tree.f[w->sel].len; }
    if (focus[view] == W_TREE && a >= 0) keep = MIN(n - 1, a / per);
    h->sel = keep;
    lay(h, 1, n);
    for (int r = 0; r < h->rows && h->top + r < n; r++) {
        int o = (h->top + r) * per, y = h->y + 1 + r;
        snprintf(t, sizeof t, "%04x", o);
        text(h->x + 2, y, 5, t, T->dim, T->panel, 0);
        for (int k = 0; k < per && o + k < (int)p->cap; k++) {
            u8 c = p->data[o + k];
            bool hi = o + k >= a && o + k < b;
            u32 bg = hi ? T->selbg : T->panel, fg = hi ? T->selfg : !c ? T->dim : c >= 32 && c < 127 ? T->accent : T->fg;
            int x = h->x + 8 + k * 3 + (k >= 8), at = hi ? A_REV : 0;
            snprintf(t, sizeof t, "%02x", c);
            text(x, y, 2, t, fg, bg, at);
            if (hi && o + k + 1 < b && k + 1 < per) { put(x + 2, y, ' ', fg, bg, at); if (k == 7) put(x + 3, y, ' ', fg, bg, at); }
            put(h->x + 8 + per * 3 + (per > 8) + 1 + k, y, c >= 32 && c < 127 ? c : 0xb7, fg, bg, at);
        }
    }
}

static void draw_who(int id, int g, const char *title, const char *none)
{
    Win *w = &win[id];
    Groups *G = &grp[g];
    char t[40], b[32], s[120];
    snprintf(t, sizeof t, "%d", G->n);
    if (!frame(id, title, t)) return;
    lay(w, 1, G->n);
    if (!G->n || (g == 0 && G->n == 1 && G->g[0].name[0] == '?' && !S.live)) { w->count = 0; empty(w, none, ""); return; }
    u64 top = MAX(1, G->g[0].up + G->g[0].down);
    int W = w->w - 4, cn = MAX(10, W * 40 / 100), cb = MAX(0, W - cn - 26);
    for (int r = 0; r < w->rows && w->top + r < G->n; r++) {
        int i = w->top + r, y = w->y + 1 + r, at, x = w->x + 2;
        const Grp *q = &G->g[i];
        u32 bg = row_bg(w, id, i, y, &at);
        bool sel = i == w->sel && focus[view] == id;
        const char *nm = q->name;
        if (g == 0 && nm[0] == '?') nm = "(not known)";
        if (g == 3) {
            Addr a;
            int bits;
            Host *h = addr_parse(q->name, &a, &bits) ? host_get(&a, false) : NULL;
            bool me = false;
            for (int k = 0; S.live && h && k < S.nmine; k++) me |= addr_eq(&S.mine[k], &a);
            if (me || (h && h->name[0])) { snprintf(s, sizeof s, "%.45s  %.60s", q->name, me ? "this computer" : h->name); nm = s; }
        }
        text(x, y, cn - 1, nm, sel ? T->selfg : T->fg, bg, at);
        double v = (double)(q->up + q->down) / (double)top * cb, uv = (double)q->up / (double)top * cb;
        for (int k = 0; k < cb; k++) {
            u32 c = g == 2 || g == 1 ? T->cat[q->cat] : T->accent;
            if (k < v) put(x + cn + k, y, k + 0.5 < uv ? 0x2592 : 0x2588, c, bg, 0);
        }
        textr(x + cn + cb, y, 9, fmt_bytes(q->up + q->down, b, sizeof b), sel ? T->selfg : T->fg, bg, at);
        snprintf(t, sizeof t, "%d conv.", q->n);
        textr(x + cn + cb + 9, y, 11, t, sel ? T->selfg : T->dim, bg, at);
        if (q->bad) { snprintf(t, sizeof t, "%c%d", '!', q->bad); textr(x + cn + cb + 20, y, 5, t, T->bad, bg, at); }
    }
}

static int wrap(int x, int y, int w, int maxy, const char *s, u32 fg)
{
    while (*s && y < maxy) {
        int n = (int)strlen(s);
        if (n > w) { n = w; while (n > 0 && s[n] != ' ') n--; if (!n) n = w; }
        char b[400];
        snprintf(b, sizeof b, "%.*s", MIN(n, 399), s);
        text(x, y++, w, b, fg, T->panel, 0);
        s += n;
        while (*s == ' ') s++;
    }
    return y;
}

/* Draws a page from line top on, and returns the number of all its lines. */
static int doc_lines(const Doc *d, int x, int y, int w, int h, int top)
{
    int row = 0;
    for (int i = 0; i < d->n; i++) {
        const char *s = d->l[i].s;
        DocKind k = d->l[i].kind;
        int in = h > 12 && k != D_HEAD ? 2 : 0, lead = k == D_CMD ? 2 : 0;
        u32 fg = k == D_HEAD ? T->title : k == D_NOTE ? T->warn : k == D_GOOD || k == D_TODO ? T->good : k == D_CMD ? T->accent : T->fg;
        if (k == D_HEAD && i) row++;
        for (bool first = true; *s; first = false) {
            char b[400];
            int room = MAX(1, w - in - lead), n = (int)strlen(s);
            if (n > room) { n = room; while (n > 0 && s[n] != ' ') n--; if (!n) n = room; }
            snprintf(b, sizeof b, "%.*s", MIN(n, 399), s);
            if (row >= top && row < top + h) {
                if (lead && first) put(x + in, y + row - top, '$', T->dim, T->panel, 0);
                text(x + in + lead, y + row - top, room, b, fg, T->panel, k == D_HEAD ? A_BOLD : 0);
            }
            row++;
            s += n;
            while (*s == ' ') s++;
        }
    }
    return row;
}

static void draw_log(void)
{
    char t[64], b[32];
    Win *w = &win[W_LOG];
    if (frame(W_LOG, only_findings ? "Journal, findings only" : "Journal", "newest first, e switches findings")) {
        lay(w, 1, nevl);
        if (!nevl) empty(w, filter.n || range1 ? "Nothing matches the filter" : "Nothing to tell yet", "");
        for (int r = 0; r < w->rows && w->top + r < nevl; r++) {
            int i = w->top + r, y = w->y + 1 + r, at, x = w->x + 2;
            const Event *e = &S.ev[evl[i]];
            u32 bg = row_bg(w, W_LOG, i, y, &at);
            bool sel = i == w->sel && focus[view] == W_LOG;
            text(x, y, 9, fmt_clock(e->t, 0, b, sizeof b), sel ? T->selfg : T->dim, bg, at);
            put(x + 10, y, sev_glyph(e->sev), sev_color(e->sev), bg, at);
            text(x + 12, y, 10, e->kind, sev_color(e->sev), bg, at);
            int o = x + 23;
            if (S.live && w->w > 90) { text(o, y, 14, e->flow && e->flow->app[0] ? e->flow->app : "", T->accent, bg, at); o += 16; }
            text(o, y, w->x + w->w - 2 - o, e->text, sel ? T->selfg : e->sev >= SV_NOTE ? T->fg : T->dim, bg, at);
        }
    }
    if (!frame(W_WHY, "What does it mean?", "")) return;
    w = &win[W_WHY];
    if (w->h < 3 || !nevl) return;
    const Event *e = &S.ev[evl[MIN(win[W_LOG].sel, nevl - 1)]];
    int y = wrap(w->x + 2, w->y + 1, w->w - 4, w->y + w->h - 1, e->text, sev_color(e->sev == SV_INFO ? SV_NOTE : e->sev));
    doc_clear(&why);
    if (e->accepted) doc_add(&why, D_NOTE, "Marked as fine by you, so it is not told. The a key takes the mark away.");
    guide_event(&why, e, false);
    y += doc_lines(&why, w->x + 2, y, w->w - 4, w->y + w->h - 1 - y, 0);
    if (e->flow && y < w->y + w->h - 1) {
        char x[64], z[64];
        snprintf(t, sizeof t, "%s", state_name[e->flow->state]);
        char l[260];
        snprintf(l, sizeof l, "%s to %s, port %d, %s. Enter shows the conversation.", addr_str(&e->flow->a, x, sizeof x), addr_str(&e->flow->b, z, sizeof z), e->flow->bp, t);
        wrap(w->x + 2, y, w->w - 4, w->y + w->h - 1, l, T->dim);
    }
}

/* ---- layout -------------------------------------------------------------- */

static void place(int id, int x, int y, int w, int h)
{
    if (h < 3 || w < 12) return;
    win[id].x = x; win[id].y = y; win[id].w = w; win[id].h = h; win[id].on = true;
}

static const int order[NVIEW][6] = { { W_FLOWS, W_STORY, W_TRAFFIC, W_FIND, -1 }, { W_PKTS, W_TREE, W_HEX, -1 }, { W_APPS, W_HOSTS, W_SVCS, W_DEVS, -1 }, { W_LOG, -1 } };

static void layout(void)
{
    int W = scr_w, y = 2, H = scr_h - 3;
    for (int i = 0; i < NWIN; i++) win[i].on = false;
    if (zoomed) { place(focus[view], 0, y, W, H); return; }
    if (view == V_OVER) {
        int th = H >= 38 ? 11 : H >= 30 ? 9 : H >= 26 ? 7 : H >= 20 ? 6 : 0;
        if (th) {
            int fw = W >= 100 ? W * 38 / 100 : 0;
            place(W_TRAFFIC, 0, y, W - fw, th);
            if (fw) place(W_FIND, W - fw, y, fw, th);
        }
        int rest = H - th, fh = rest >= 14 ? MAX(7, rest * 50 / 100) : rest;
        place(W_FLOWS, 0, y + th, W, fh);
        int facts = W >= 120 ? 44 : 0;
        place(W_STORY, 0, y + th + fh, W - facts, rest - fh);
        if (facts) place(W_FACTS, W - facts, y + th + fh, facts, rest - fh);
    } else if (view == V_PKTS) {
        int ph = H >= 16 ? H * 50 / 100 : H;
        place(W_PKTS, 0, y, W, ph);
        int hw = W >= 130 ? 78 : W >= 90 ? 45 : W / 2;
        place(W_TREE, 0, y + ph, W - hw, H - ph);
        place(W_HEX, W - hw, y + ph, hw, H - ph);
    } else if (view == V_WHO) {
        int a = W / 2, b = H / 2;
        if (W < 90) {
            int h = H / 3;
            place(W_APPS, 0, y, W, h); place(W_HOSTS, 0, y + h, W, h); place(W_SVCS, 0, y + 2 * h, W, H - 2 * h);
        } else {
            place(W_APPS, 0, y, a, b); place(W_HOSTS, a, y, W - a, b);
            place(W_SVCS, 0, y + b, a, H - b); place(W_DEVS, a, y + b, W - a, H - b);
        }
    } else {
        int h = H >= 30 ? 13 : H >= 20 ? 9 : H >= 14 ? 7 : 0;
        place(W_LOG, 0, y, W, H - h);
        if (h) place(W_WHY, 0, y + H - h, W, h);
    }
    if (!win[focus[view]].on) focus[view] = order[view][0];
}

static void draw_top(void)
{
    char t[200], a[32], b[32];
    fill(0, 0, scr_w, 1, T->bar);
    int x = text(1, 0, 10, "dcprobe", T->accent, T->bar, A_BOLD) + 3;
    for (int i = 0; i < NVIEW; i++) {
        bool on = i == view;
        tab_x[i] = x;
        snprintf(t, sizeof t, " %d %s ", i + 1, view_name[i]);
        x += text(x, 0, 20, t, on ? T->selfg : T->barfg, on ? T->selbg : T->bar, on ? A_BOLD | A_REV : 0) + 1;
    }
    tab_x[NVIEW] = x;
    snprintf(t, sizeof t, "%s  t theme  ? help", T->name);
    if (x + text_len(t) + 2 < scr_w) textr(x, 0, scr_w - x - 1, t, T->dim, T->bar, 0);

    x = 1;
    const char *st = loading ? "READING" : paused ? "PAUSED" : O->demo ? "DEMO" : S.live ? "LIVE" : "FILE";
    put(x, 1, 0x25cf, loading || paused ? T->warn : S.live ? T->good : T->accent, T->bg, 0);
    x += 2 + text(x + 2, 1, 10, st, loading || paused ? T->warn : T->fg, T->bg, A_BOLD) + 1;
    const char *src = O->file ? (strrchr(O->file, '/') ? strrchr(O->file, '/') + 1 : O->file) : O->demo ? "made-up traffic" : iface;
    char name[80];
    clean(name, sizeof name, (const u8 *)src, strlen(src));
    x += text(x, 1, 30, name, T->fg, T->bg, 0) + 2;
    if (loading && O->reader && O->reader->size) snprintf(t, sizeof t, "%d %%", (int)(O->reader->done * 100 / O->reader->size));
    else if (S.live && !O->file) snprintf(t, sizeof t, "%s/s", fmt_bytes((u64)rate, a, sizeof a));
    else snprintf(t, sizeof t, "%s", fmt_dur(S.t1 - S.t0, a, sizeof a));
    x += text(x, 1, 16, t, T->accent, T->bg, 0) + 2;
    snprintf(t, sizeof t, "%s packets, %s", fmt_count(S.total, a, sizeof a), fmt_bytes(S.bytes, b, sizeof b));
    if (scr_w > 70) x += text(x, 1, 50, t, T->dim, T->bg, 0) + 2;
    if (S.total > S.n && scr_w > 100) { snprintf(t, sizeof t, "last %s in memory", fmt_count(S.n, a, sizeof a)); x += text(x, 1, 34, t, T->warn, T->bg, 0) + 2; }
    if (S.drops) { snprintf(t, sizeof t, "%s lost", fmt_count(S.drops, a, sizeof a)); x += text(x, 1, 20, t, T->bad, T->bg, 0) + 2; }
    if (O->writer) { snprintf(t, sizeof t, O->writer->failed ? "writing failed" : "writing %s", fmt_count(O->writer->count, a, sizeof a)); x += text(x, 1, 24, t, O->writer->failed ? T->bad : T->good, T->bg, 0) + 2; }
    char r[400] = "";
    if (range1) snprintf(r, sizeof r, "%s-%s  ", fmt_clock(range0, 0, a, sizeof a), fmt_clock(range1, 0, b, sizeof b));
    size_t l = strlen(r);
    if (fstr[0]) snprintf(r + l, sizeof r - l, "filter: %s", fstr);
    else if (!range1) snprintf(r + l, sizeof r - l, "/ filter");
    if (scr_w - x > 12) textr(x, 1, scr_w - x - 1, r, fstr[0] || range1 ? T->warn : T->dim, T->bg, 0);
}

static void draw_hints(void)
{
    static const char *h[NWIN] = {
        [W_TRAFFIC] = "\x01<- ->\x02 move  \x01" "Enter\x02 mark start and end  \x01+ -\x02 zoom time  \x01" "Esc\x02 clear",
        [W_FIND] = "\x01" "Enter\x02 journal  \x01" "a\x02 this is fine",
        [W_FLOWS] = "\x01" "Enter\x02 packets  \x01s\x02 content  \x01o\x02 order  \x01/\x02 filter",
        [W_STORY] = "\x01" "Enter\x02 packets  \x01s\x02 content",
        [W_PKTS] = "\x01" "Enter\x02 fields  \x01s\x02 content  \x01" "f\x02 find  \x01w\x02 save  \x01" "End\x02 follow",
        [W_TREE] = "\x01up down\x02 show the bytes of a field  \x01" "Esc\x02 back",
        [W_HEX] = "\x01" "f\x02 find  \x01" "Esc\x02 back",
        [W_APPS] = "\x01" "Enter\x02 show only this", [W_HOSTS] = "\x01" "Enter\x02 show only this",
        [W_SVCS] = "\x01" "Enter\x02 show only this", [W_DEVS] = "\x01" "Enter\x02 show only this",
        [W_LOG] = "\x01" "Enter\x02 conversation  \x01" "e\x02 findings only  \x01" "a\x02 this is fine",
    };
    int y = hint_y = scr_h - 1, x = 1;
    char s[400];
    fill(0, y, scr_w, 1, T->bar);
    if (input) {
        const char *p = input == IN_FILTER ? "Filter: " : input == IN_FIND ? "Find in bytes: " : input == IN_REPORT ? "Report to: " : "Save to: ";
        x += text(x, y, 20, p, T->accent, T->bar, A_BOLD);
        int w = MAX(4, scr_w - x - 2), off = MAX(0, icur - w + 1);
        text(x, y, w, ibuf + off, T->fg, T->bar, 0);
        char c = ibuf[icur];
        put(x + icur - off, y, c ? (u8)c : ' ', T->bg == CDEF ? CI(0) : T->bg, T->bg == CDEF ? CI(7) : T->focus, A_REV);
        int l = (int)strlen(ibuf);
        const char *ex = msg_until > now_mono() && msg_bad ? msg : input == IN_FILTER ? "github   dns|quic   !https   app:firefox   port:443   bytes>1M   is:failed" : "";
        if (scr_w - x - l > 20) textr(x + l + 2, y, scr_w - x - l - 3, ex, ex == msg ? T->bad : T->dim, T->bar, 0);
        return;
    }
    if (msg_until > now_mono()) { text(1, y, scr_w - 2, msg, msg_bad ? T->bad : T->good, T->bar, A_BOLD); return; }
    snprintf(s, sizeof s, "%s%s", h[focus[view]] ? h[focus[view]] : "", "  \x01h\x02 explain  \x01Tab\x02 next window  \x01z\x02 zoom  \x01Space\x02 pause  \x01q\x02 quit");
    bool key = false;
    for (const char *p = s; *p && x < scr_w - 1; p++) {
        if (*p == 1) key = true;
        else if (*p == 2) key = false;
        else put(x++, y, (u8)*p, key ? T->accent : T->barfg, T->bar, key ? A_BOLD : 0);
    }
}

/* ---- popups -------------------------------------------------------------- */

static const char *help[] = {
    "#Learning",
    "h|explain what is selected: what it is, whether it",
    "|matters, and what to do",
    "a|this finding is fine, do not tell it again",
    "#Moving around",
    "1 2 3 4|Overview, Packets, Who, Journal",
    "Tab|next window (Shift-Tab: previous)",
    "z|the window on the whole screen and back",
    "Enter|closer look at the selected row",
    "Esc|one step back, clears the filter in the end",
    "#Finding things",
    "/|filter: all words must match, ! means not",
    "|github  dns|quic  !https  app:firefox  port:443",
    "|host:10.0.0.0/8  bytes>1M  time>10  is:failed",
    "f, n|find text in the bytes of packets, next hit",
    "o, r|another order for conversations, reversed",
    "+ -|longer or shorter time in the traffic window",
    "e|journal: only findings or everything",
    "#Doing things",
    "s|content of the conversation as text",
    "w|save the shown packets to a pcapng file",
    "R|write a JSON report about the shown conversations",
    "Space|pause; packets during the pause are not kept",
    "i|choose the network interface",
    "t|choose the theme",
    "x|forget everything and begin again",
    "q|quit",
    "#Signs",
    "\xe2\x97\x8f \xe2\x97\x8b|open, or opening and quiet",
    "\xe2\x9c\x93|finished as it should",
    "\xc3\x97|failed: refused, no answer or cut",
    "\xe2\x86\x92 \xe2\x86\x90|this computer began, or the other side did",
    "\xe2\x96\xa0 \xe2\x96\xb2 \xe2\x97\x8f|finding: serious, a problem, worth knowing",
    "#Mouse",
    "|Click, double-click, wheel. Drag over the traffic",
    "|to see only that time. Shift selects text.",
};

static void draw_help(void)
{
    int w = MIN(66, scr_w - 2), h = MIN(LEN(help) + 2, scr_h - 2), x = (scr_w - w) / 2, y = (scr_h - h) / 2;
    int rows = h - 2;
    pop_top = MAX(0, MIN(pop_sel, LEN(help) - rows));
    pop_sel = pop_top;
    box(x, y, w, h, true, "Help", rows < LEN(help) ? "arrows scroll, Esc closes" : "Esc closes");
    for (int r = 0; r < rows && pop_top + r < LEN(help); r++) {
        const char *s = help[pop_top + r], *bar = strchr(s, '|');
        if (*s == '#') { text(x + 2, y + 1 + r, w - 4, s + 1, T->accent, T->panel, A_BOLD); continue; }
        char k[20];
        snprintf(k, sizeof k, "%.*s", (int)(bar - s), s);
        text(x + 4, y + 1 + r, 9, k, T->warn, T->panel, A_BOLD);
        text(x + 14, y + 1 + r, w - 16, bar + 1, T->fg, T->panel, 0);
    }
}

static void pop_list(int n, int rows)
{
    pop_sel = MAX(0, MIN(pop_sel, n - 1));
    if (pop_sel < pop_top) pop_top = pop_sel;
    if (pop_sel >= pop_top + rows) pop_top = pop_sel - rows + 1;
    pop_top = MAX(0, pop_top);
}

static int pop_x, pop_y, pop_w, pop_rows;

static void draw_theme(void)
{
    int w = MIN(34, scr_w - 2), h = MIN(nthemes + 3, scr_h - 4), x = scr_w - w - 2, y = 2;
    char name[80];
    pop_list(nthemes + 1, h - 2);                           /* the first is the shared one */
    theme_use(pop_sel - 1);
    pop_x = x; pop_y = y + 1; pop_w = w; pop_rows = h - 2;
    box(x, y, w, h, true, "Theme", pop_sel ? "Enter only here, s for all" : "Enter keeps, Esc cancels");
    for (int r = 0; r < h - 2; r++) {
        const Theme *t = theme_get(dk_choice_theme(pop_top + r - 1));
        dk_choice_name(pop_top + r - 1, name, sizeof name);
        bool on = pop_top + r == pop_sel;
        u32 bg = on ? T->selbg : T->panel;
        fill(x + 1, y + 1 + r, w - 2, 1, bg);
        put(x + 2, y + 1 + r, on ? 0x25b8 : ' ', T->focus, bg, 0);
        text(x + 4, y + 1 + r, w - 6, name, on ? T->selfg : T->fg, bg, on ? A_BOLD : 0);
        for (int k = 0; k < NCAT; k++) if (w == 34 && strlen(name) < 21) put(x + 25 + k, y + 1 + r, 0x25a0, t->cat[k], t->panel, 0);
    }
}

static void iface_scan(void)
{
    i64 now = now_mono();
    if (nifs && now - if_t < SEC) return;
    int n = iface_list(ifs, LEN(ifs) - 1);
    for (int i = 0; i < n; i++) {
        if_rate[i] = i < nifs && if_t && ifs[i].bytes >= if_prev[i] ? (double)(ifs[i].bytes - if_prev[i]) * 1e9 / (double)(now - if_t) : 0;
        if_prev[i] = ifs[i].bytes;
    }
    snprintf(ifs[n].name, sizeof ifs[n].name, "any");
    snprintf(ifs[n].addr, sizeof ifs[n].addr, "all interfaces");
    ifs[n].up = true;
    ifs[n].bytes = 0;
    if_rate[n] = 0;
    nifs = n + 1;
    if_t = now;
}

static void draw_iface(void)
{
    char b[32], t[48];
    iface_scan();
    int w = MIN(80, scr_w - 2), h = MIN(nifs + 2, scr_h - 4), x = (scr_w - w) / 2, y = 3;
    pop_list(nifs, h - 2);
    pop_x = x; pop_y = y + 1; pop_w = w; pop_rows = h - 2;
    box(x, y, w, h, true, "Listen to which interface?", "Enter chooses");
    for (int r = 0; r < h - 2; r++) {
        const Iface *f = &ifs[pop_top + r];
        bool on = pop_top + r == pop_sel;
        u32 bg = on ? T->selbg : T->panel;
        fill(x + 1, y + 1 + r, w - 2, 1, bg);
        put(x + 2, y + 1 + r, 0x25cf, f->up ? T->good : T->dim, bg, 0);
        text(x + 4, y + 1 + r, 18, f->name, on ? T->selfg : T->fg, bg, on ? A_BOLD : 0);
        text(x + 23, y + 1 + r, w - 38, f->addr, on ? T->selfg : T->dim, bg, 0);
        snprintf(t, sizeof t, "%s/s", fmt_bytes((u64)if_rate[pop_top + r], b, sizeof b));
        if (strcmp(f->name, "any")) textr(x + w - 14, y + 1 + r, 12, t, if_rate[pop_top + r] > 0 ? T->accent : T->dim, bg, 0);
    }
}

static void add_line(int off, int len, u8 dir, bool gap)
{
    if (nlines == caplines) lines = xrealloc(lines, (size_t)(caplines = caplines ? caplines * 2 : 256) * sizeof *lines);
    lines[nlines++] = (Line){ off, len, dir, gap };
}

static void stream_lines(int w)
{
    nlines = 0;
    w = MAX(8, w);
    for (int i = 0; i < stream.np; i++) {
        const Piece *p = &stream.p[i];
        if (p->gap) add_line(p->off, 0, p->dir, true);
        int o = p->off, end = p->off + p->len;
        while (o < end) {
            int l = 0;
            if (stream_hex) l = MIN(16, end - o);
            else {
                while (o + l < end && l < w && stream.data[o + l] != '\n') l++;
                int skip = o + l < end && stream.data[o + l] == '\n';
                int show = l && stream.data[o + l - 1] == '\r' ? l - 1 : l;
                add_line(o, show, p->dir, false);
                o += l + skip;
                continue;
            }
            add_line(o, l, p->dir, false);
            o += l;
        }
    }
}

static void draw_stream(void)
{
    int x = 2, y = 1, w = scr_w - 4, h = scr_h - 3;
    if (w < 20 || h < 5) { x = 0; y = 0; w = scr_w; h = scr_h - 1; }
    stream_lines(w - 6);
    box(x, y, w, h, true, stream_title, stream_hex ? "x text, Esc closes" : "x hex, Esc closes");
    int rows = h - 2;
    pop_rows = rows;
    pop_top = pop_sel = MAX(0, MIN(pop_sel, nlines - rows));
    if (!nlines) { Win z = { .x = x, .y = y, .w = w, .h = h }; empty(&z, "No content in memory", ""); }
    for (int r = 0; r < rows && pop_top + r < nlines; r++) {
        const Line *l = &lines[pop_top + r];
        int yy = y + 1 + r;
        u32 fg = l->dir ? T->cat[C_WEB] : T->cat[C_FILES];
        put(x + 2, yy, l->dir ? 0x25c0 : 0x25b6, fg, T->panel, A_DIM);
        if (l->gap) { text(x + 4, yy, w - 6, "(something is missing here)", T->warn, T->panel, 0); continue; }
        if (!stream_hex) {
            for (int k = 0; k < l->len; k++) { u8 c = stream.data[l->off + k]; put(x + 4 + k, yy, c == '\t' ? ' ' : c >= 32 && c < 127 ? c : 0xb7, fg, T->panel, 0); }
            continue;
        }
        for (int k = 0; k < l->len; k++) {
            char b[4];
            u8 c = stream.data[l->off + k];
            snprintf(b, sizeof b, "%02x", c);
            if (4 + k * 3 + 3 < w) text(x + 4 + k * 3, yy, 2, b, fg, T->panel, 0);
            if (54 + k < w - 1) put(x + 54 + k, yy, c >= 32 && c < 127 ? c : 0xb7, T->fg, T->panel, 0);
        }
    }
}

static void draw_doc(void)
{
    int w = MIN(92, scr_w - 2), room = scr_h - 4, all = doc_lines(&page, 0, 0, w - 4, 1 << 20, 1 << 24);
    int h = MIN(all, room) + 2, x = (scr_w - w) / 2, y = MAX(1, (scr_h - h) / 2);
    pop_rows = h - 2;
    pop_top = pop_sel = MAX(0, MIN(pop_sel, all - pop_rows));
    box(x, y, w, h, true, "What does it mean?", all > pop_rows ? "arrows scroll, Esc closes" : "Esc closes");
    doc_lines(&page, x + 2, y + 1, w - 4, pop_rows, pop_top);
    if (all > pop_rows && pop_rows > 1) {
        int len = MAX(1, pop_rows * pop_rows / all), at = pop_top * (pop_rows - len) / (all - pop_rows);
        for (int i = 0; i < len; i++) put(x + w - 1, y + 1 + at + i, 0x2503, T->focus, T->panel, 0);
    }
}

static void draw(void)
{
    scr_begin();
    if (scr_w < 40 || scr_h < 10) {
        text(0, 0, scr_w, "The window is too small", T->warn, T->bg, 0);
        scr_flush();
        return;
    }
    layout();
    draw_top();
    if (view == V_OVER) { draw_traffic(); draw_find(); draw_flows(); draw_story(); draw_facts(); }
    else if (view == V_PKTS) { draw_pkts(); draw_tree_hex(); }
    else if (view == V_WHO) {
        draw_who(W_APPS, 0, "Programs", "Capture files do not tell the program");
        draw_who(W_HOSTS, 1, "Talked with", "Nobody yet");
        draw_who(W_SVCS, 2, "Services", "Nothing yet");
        draw_who(W_DEVS, 3, "Local addresses", "Nothing yet");
    } else draw_log();
    draw_hints();
    if (pop == POP_HELP) draw_help();
    else if (pop == POP_THEME) draw_theme();
    else if (pop == POP_IFACE) draw_iface();
    else if (pop == POP_STREAM) draw_stream();
    else if (pop == POP_DOC) draw_doc();
    scr_flush();
    dirty = false;
}

/* ---- actions ------------------------------------------------------------- */

static void go(int v)
{
    if (v != view) zoomed = false;
    view = v;
    refresh();
}

static void set_lock(u32 id)
{
    if (lock == id) return;
    lock = id;
    pl_dirty = true;
}

static void save_theme(bool for_all)
{
    char path[400], how[100], name[80];
    if (!home_config(path, sizeof path)) return;
    int now = dk_choice_save(path, theme_picked(), for_all, how, sizeof how);
    if (now != DK_NO_THEME) theme_use(now);
    say(now == DK_NO_THEME, "Theme %s, %s", dk_choice_name(theme_picked(), name, sizeof name), how);
}

static void open_stream(void)
{
    const Pkt *p = view == V_PKTS ? pkt_get(selpkt) : NULL;
    Flow *f = p ? p->flow : flow_by_id(selflow);
    char b[96];
    if (!f) return;
    stream_free(&stream);
    stream_build(f, &stream, 4 << 20);
    flow_label(f, 1, b, sizeof b);
    snprintf(stream_title, sizeof stream_title, "%s with %s%s%s", f->svc, b, f->encrypted ? ", encrypted" : "", stream.cut ? ", first 4 MB" : "");
    pop = POP_STREAM;
    pop_sel = pop_top = 0;
}

static void find_next(void)
{
    int l = (int)strlen(find_str);
    if (!l || !npl) return;
    int from = MIN(pl_find(selpkt), npl - 1);
    for (int k = 1; k <= npl; k++) {
        const Pkt *p = pkt_get(pl[(from + k) % npl]);
        for (int o = 0; p && o + l <= (int)p->cap; o++) {
            int i = 0;
            while (i < l && tolower(p->data[o + i]) == tolower((u8)find_str[i])) i++;
            if (i < l) continue;
            selpkt = pl[(from + k) % npl];
            follow = false;
            refresh();
            draw();                                         /* builds the fields of the packet */
            for (int q = tree.n - 1; q >= 0; q--)
                if (o >= tree.f[q].off && o < tree.f[q].off + tree.f[q].len) { win[W_TREE].sel = q; break; }
            say(false, "Found%s. n finds the next one.", from + k >= npl ? " after starting over from the top" : "");
            return;
        }
    }
    say(true, "\"%s\" is not in the shown packets", find_str);
}

static void save_to(const char *path)
{
    Writer w;
    if (!writer_open(&w, path, false)) {
        if (errno == EEXIST) say(true, "%s exists already. Choose another name.", path);
        else say(true, "Cannot write %s: %s", path, strerror(errno));
        return;
    }
    refresh();
    for (int i = 0; i < npl; i++) { const Pkt *p = pkt_get(pl[i]); if (p) writer_put(&w, p); }
    unsigned long long n = w.count;
    if (writer_close(&w)) say(false, "Saved %llu packets to %s", n, path);
    else say(true, "Writing %s failed: %s", path, strerror(errno));
}

static void report_to(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
    if (!f) {
        if (errno == EEXIST) say(true, "%s exists already. Choose another name.", path);
        else say(true, "Cannot write %s: %s", path, strerror(errno));
        if (fd >= 0) close(fd);
        return;
    }
    refresh();
    report_begin(NULL);
    for (int i = 0; i < nlist; i++) report_flow(list[i]);
    for (int i = 0; i < S.nev; i++) {
        const Event *e = &S.ev[i];
        if (in_range(e->t) && (e->flow ? e->flow->vis : !filter.n)) report_event(e);
    }
    char src[300];
    snprintf(src, sizeof src, "%s%.250s", O->demo ? "demo" : O->file ? "" : "interface ", O->demo ? "" : O->file ? O->file : iface);
    bool ok = report_write(f, src, fstr);
    if (fclose(f)) ok = false;
    if (ok) say(false, "Report about %d conversations is in %s", nlist, path);
    else say(true, "Writing %s failed: %s", path, strerror(errno));
}

static void begin_input(int what, const char *s)
{
    input = what;
    snprintf(ibuf, sizeof ibuf, "%s", s);
    icur = (int)strlen(ibuf);
}

static void add_filter(const char *key, const char *name)
{
    char s[256], v[100];
    snprintf(v, sizeof v, "%s", name);
    v[strcspn(v, " |,")] = 0;                               /* words end at a space */
    snprintf(s, sizeof s, "%.120s%s%s:%s", fstr, fstr[0] ? " " : "", key, v);
    set_filter(s);
    go(V_OVER);
}

static void choose_iface(const char *name)
{
    char err[200];
    if (!cap_open(name, err, sizeof err)) { say(true, "%s", err); return; }
    snprintf(iface, sizeof iface, "%s", name);
    paused = false;
    say(false, "Listening to %s", name);
}

/* The finding that is selected in the window of findings or in the journal. */
static int sel_event(void)
{
    const Win *w = &win[focus[view]];
    if (focus[view] == W_LOG) return nevl ? evl[MIN(w->sel, nevl - 1)] : -1;
    if (focus[view] != W_FIND || !w->count) return -1;
    for (int i = S.nev - 1, k = 0; i >= 0; i--)
        if (S.ev[i].sev >= SV_NOTE && in_range(S.ev[i].t) && (S.ev[i].flow ? S.ev[i].flow->vis : !filter.n) && k++ == w->sel) return i;
    return -1;
}

static void accept_key(void)
{
    int i = sel_event();
    if (i < 0) { say(true, "Choose a finding first, in Findings or in the Journal"); return; }
    if (S.ev[i].orig < SV_NOTE) { say(true, "This is not a finding, only a note in the journal"); return; }
    bool fine = !S.ev[i].accepted;
    if (!accept_set(&S.ev[i], fine)) say(true, "Marked, but it could not be saved");
    else if (!fine) say(false, "This is told again");
    else say(false, accept_kept() ? "Marked as fine, not told again. It stays in the journal, where a takes the mark away." : "Marked as fine until you quit. It stays in the journal, where a takes the mark away.");
    refresh();
}

/* Explains what is selected. */
static void explain_key(void)
{
    int f = focus[view], i = sel_event();
    const Win *w = &win[f];
    const Flow *fl = flow_by_id(selflow);
    const Pkt *p = pkt_get(selpkt);
    doc_clear(&page);
    if (f == W_TRAFFIC) guide_topic(&page, "The traffic over time", "categories");
    else if (i >= 0) { guide_event(&page, &S.ev[i], true); if (S.ev[i].flow) guide_flow(&page, S.ev[i].flow, &S.ev[i]); }
    else if (f == W_FIND || f == W_LOG) guide_topic(&page, "Findings", "finding");
    else if (f == W_FLOWS && fl) guide_flow(&page, fl, NULL);
    else if (f == W_STORY && story.n) { guide_packet(&page, story.s[MIN(w->sel, story.n - 1)].text, story.flow); guide_topic(&page, "How to read the story", "story"); }
    else if (f == W_PKTS && p) {
        Info in;
        char s[320];
        pkt_info(p, &in);
        summary(p->data, &in, p->flow->svc, s, sizeof s);
        guide_packet(&page, s, p->flow);
        if (p->flags & PF_RETR) guide_topic(&page, "This packet was sent again", "sent again");
        guide_service(&page, p->flow->svc);
    } else if (f == W_TREE && tree.n) {
        int k = MIN(w->sel, tree.n - 1), t = k;
        while (t > 0 && tree.f[t].depth) t--;
        guide_field(&page, tree.f[k].text, tree.f[t].text);
    } else if (f == W_HEX) guide_topic(&page, "Bytes", "bytes");
    else if (f == W_APPS) guide_topic(&page, "Programs", "program");
    else if (f == W_HOSTS || f == W_DEVS) guide_topic(&page, f == W_HOSTS ? "Who this computer talked with" : "Addresses in the local network", "address");
    else if (f == W_SVCS && w->count) guide_service(&page, grp[2].g[w->sel].name);
    if (!page.n) { say(true, "Choose something first, then h explains it"); return; }
    pop = POP_DOC;
    pop_sel = pop_top = 0;
}

static void enter_key(void)
{
    int f = focus[view];
    Win *w = &win[f];
    const Flow *fl = flow_by_id(selflow);
    if (f == W_TRAFFIC) {
        if (cursor < 0) cursor = (w->w - 2) / 2;
        else if (mark < 0) { mark = cursor; say(false, "Move to the other end and press Enter"); }
        else {
            range0 = view0 + MIN(mark, cursor) * colw;
            range1 = view0 + (MAX(mark, cursor) + 1) * colw;
            mark = -1;
            pl_dirty = true;
            refresh();
        }
    } else if (f == W_FIND && w->count) {
        int i = sel_event();
        if (i >= 0) selev = S.evdropped + (u32)i + 1;
        go(V_LOG);
    } else if (f == W_FLOWS && fl) { set_lock(selflow); follow = false; selpkt = fl->first; focus[V_PKTS] = W_PKTS; go(V_PKTS); }
    else if (f == W_STORY && story.n) { set_lock(selflow); follow = false; selpkt = story.s[w->sel].pkt; focus[V_PKTS] = W_PKTS; go(V_PKTS); }
    else if (f == W_PKTS) { zoomed = false; focus[view] = W_TREE; }
    else if (f == W_LOG && nevl) {
        const Event *e = &S.ev[evl[w->sel]];
        if (!e->flow) { say(true, "The conversation is no longer in memory"); return; }
        selflow = e->flow->id;
        win[W_STORY].sel = 0;
        focus[V_OVER] = W_STORY;
        go(V_OVER);
    } else if (f >= W_APPS && f <= W_DEVS && w->count) {
        const Grp *g = &grp[f - W_APPS].g[w->sel];
        static const char *key[] = { "app", "host", "proto", "host" };
        add_filter(key[f - W_APPS], !strncmp(g->name, "this computer", 13) ? "this" : !strncmp(g->name, "group ", 6) ? g->name + 6 : g->name);
    }
}

static void moved(int f)
{
    Win *w = &win[f];
    if (f == W_FLOWS && w->sel < nlist) {
        if (selflow != list[w->sel]->id) { selflow = list[w->sel]->id; win[W_STORY].sel = win[W_STORY].top = 0; }
        story_update(&story, list[w->sel]);
    } else if (f == W_PKTS && npl) { selpkt = pl[w->sel]; follow = w->sel == npl - 1; }
    else if (f == W_LOG && nevl) selev = w->sel ? S.evdropped + (u32)evl[w->sel] + 1 : 0;
}

static void move(int d, bool abs)
{
    int f = focus[view];
    Win *w = &win[f];
    if (f == W_TRAFFIC) return;
    w->sel = abs ? d : w->sel + d;
    w->sel = MAX(0, MIN(w->sel, w->count - 1));
    moved(f);
}

static void next_window(int d)
{
    const int *o = order[view];
    int n = 0, at = 0;
    while (o[n] >= 0) { if (o[n] == focus[view]) at = n; n++; }
    bool z = zoomed;
    zoomed = false;
    layout();
    for (int k = 0; k < n; k++) {
        at = (at + d + n) % n;
        if (win[o[at]].on) break;
    }
    focus[view] = o[at];
    zoomed = z;
    cursor = focus[view] == W_TRAFFIC ? MAX(0, win[W_TRAFFIC].w - 3) : -1;
    mark = -1;
}

static void escape(void)
{
    if (zoomed) zoomed = false;
    else if (mark >= 0) mark = -1;
    else if (view == V_PKTS && focus[view] != W_PKTS) focus[view] = W_PKTS;
    else if (view == V_PKTS && lock) { u32 id = lock; set_lock(0); selflow = id; go(V_OVER); }
    else if (range1) { range0 = range1 = 0; pl_dirty = true; refresh(); }
    else if (fstr[0]) set_filter("");
    else if (view != V_OVER) go(V_OVER);
    else { focus[view] = W_FLOWS; cursor = -1; }
}

static void pause_key(void)
{
    if (O->file) { say(true, "A file cannot be paused"); return; }
    paused = !paused;
    paused_at = now_real();
}

static void input_key(int k)
{
    int l = (int)strlen(ibuf);
    if (k == K_ESC) { if (input == IN_FILTER) set_filter(""); input = IN_NONE; return; }
    if (k == '\r' || k == '\n') {
        int was = input;
        input = IN_NONE;
        if (was == IN_FILTER) set_filter(ibuf);
        else if (was == IN_FIND) { snprintf(find_str, sizeof find_str, "%.63s", ibuf); if (view != V_PKTS) go(V_PKTS); find_next(); }
        else if (ibuf[0] && was == IN_REPORT) report_to(ibuf);
        else if (ibuf[0]) save_to(ibuf);
        return;
    }
    if (k == K_LEFT) icur = MAX(0, icur - 1);
    else if (k == K_RIGHT) icur = MIN(l, icur + 1);
    else if (k == K_HOME || k == 1) icur = 0;
    else if (k == K_END || k == 5) icur = l;
    else if (k == 21) { ibuf[0] = 0; icur = 0; }
    else if (k == 8 && icur) { memmove(ibuf + icur - 1, ibuf + icur, (size_t)(l - icur + 1)); icur--; }
    else if (k == K_DEL && icur < l) memmove(ibuf + icur, ibuf + icur + 1, (size_t)(l - icur));
    else if (k >= 32 && k < 127 && l + 1 < (int)sizeof ibuf) { memmove(ibuf + icur + 1, ibuf + icur, (size_t)(l - icur + 1)); ibuf[icur++] = (char)k; }
    else return;
    if (input == IN_FILTER) { Filter f; if (filter_parse(ibuf, &f)) set_filter(ibuf); }
}

static void pop_key(int k)
{
    int page = pop == POP_STREAM ? MAX(1, pop_rows - 1) : 8;
    switch (k) {
    case K_UP: case 'k': pop_sel--; break;
    case K_DOWN: case 'j': pop_sel++; break;
    case K_PGUP: pop_sel -= page; break;
    case K_PGDN: case ' ': pop_sel += page; break;
    case K_HOME: pop_sel = 0; break;
    case K_END: pop_sel = 1 << 24; break;
    case 'x': if (pop == POP_STREAM) { stream_hex = !stream_hex; pop_sel = 0; } break;
    case 't': if (pop == POP_THEME) pop_sel = (pop_sel + 1) % (nthemes + 1); break;
    case 'T': if (pop == POP_THEME) pop_sel = (pop_sel + nthemes) % (nthemes + 1); break;
    case '\r': case '\n':
        if (pop == POP_THEME) save_theme(false);
        else if (pop == POP_IFACE) choose_iface(ifs[pop_sel].name);
        pop = POP_NONE;
        break;
    case K_ESC: case 'q': case '?': case 's': case 'i': case 'h':
        if (pop == POP_THEME && k == 's') save_theme(true);
        else if (pop == POP_THEME) theme_use(theme_before);
        pop = POP_NONE;
        break;
    }
    if (pop_sel < 0) pop_sel = 0;
}

static void normal_key(int k)
{
    Win *w = &win[focus[view]];
    int page = MAX(1, w->rows - 1);
    if (focus[view] == W_TRAFFIC && (k == K_LEFT || k == K_RIGHT || k == K_HOME || k == K_END)) {
        int n = w->w - 2;
        if (cursor < 0) cursor = n - 1;
        cursor = k == K_HOME ? 0 : k == K_END ? n - 1 : MAX(0, MIN(n - 1, cursor + (k == K_LEFT ? -1 : 1)));
        return;
    }
    switch (k) {
    case 'q': case 3: quit = true; break;
    case 26: term_close(); raise(SIGTSTP); term_open(); break;
    case 12: scr_invalidate(); break;
    case '1': case '2': case '3': case '4': if (k == '2' && lock) set_lock(0); go(k - '1'); break;
    case '\t': next_window(1); break;
    case K_BTAB: next_window(-1); break;
    case K_UP: case 'k': move(-1, false); break;
    case K_DOWN: case 'j': move(1, false); break;
    case K_PGUP: move(-page, false); break;
    case K_PGDN: move(page, false); break;
    case K_HOME: case 'g': move(0, true); break;
    case K_END: case 'G': move(1 << 30, true); break;
    case '\r': case '\n': case K_RIGHT: enter_key(); break;
    case K_ESC: case K_LEFT: case 8: if (k == K_ESC || view != V_OVER) escape(); break;
    case ' ': pause_key(); break;
    case 'z': zoomed = !zoomed; break;
    case '/': begin_input(IN_FILTER, fstr); break;
    case 'f': begin_input(IN_FIND, find_str); break;
    case 'n': if (view != V_PKTS) go(V_PKTS); if (find_str[0]) find_next(); else begin_input(IN_FIND, ""); break;
    case 'o': sort_by = (sort_by + 1) % NSORT; refresh(); break;
    case 'r': sort_rev = !sort_rev; refresh(); break;
    case '+': case '=': span_i = MIN(LEN(spans) - 1, span_i + 1); break;
    case '-': span_i = MAX(0, span_i - 1); break;
    case 'e': only_findings = !only_findings; selev = 0; win[W_LOG].sel = 0; go(V_LOG); break;
    case 's': open_stream(); break;
    case 't': pop = POP_THEME; theme_before = theme_picked(); pop_sel = theme_before + 1; pop_top = 0; break;
    case 'h': explain_key(); break;
    case 'a': accept_key(); break;
    case '?': case K_F1: pop = POP_HELP; pop_sel = pop_top = 0; break;
    case 'i':
        if (O->file || O->demo) { say(true, "There is no interface to choose when reading %s", O->file ? "a file" : "the demo"); break; }
        nifs = 0; if_t = 0;
        iface_scan();
        pop = POP_IFACE;
        pop_sel = pop_top = 0;
        for (int i = 0; i < nifs; i++) if (!strcmp(ifs[i].name, iface)) pop_sel = i;
        break;
    case 'x':
        if (O->file) { say(true, "Open the file again to begin again"); break; }
        story.flow = NULL; story.flowid = 0; story.n = 0;
        store_clear();
        lock = selflow = selpkt = selev = 0;
        range0 = range1 = 0;
        follow = pl_dirty = true;
        refresh();
        break;
    case 'w': case 'R': {
        char s[64];
        time_t t = time(NULL);
        struct tm tm;
        if (!localtime_r(&t, &tm) || !strftime(s, sizeof s, k == 'w' ? "dcprobe-%Y%m%d-%H%M%S.pcapng" : "dcprobe-%Y%m%d-%H%M%S.json", &tm)) s[0] = 0;
        begin_input(k == 'w' ? IN_SAVE : IN_REPORT, s);
        break;
    }
    }
}

static void mouse(const Key *k)
{
    static i64 last;
    static int lx, ly;
    if (pop) {
        if (k->mact == M_WHEELUP) pop_key(K_UP);
        else if (k->mact == M_WHEELDOWN) pop_key(K_DOWN);
        else if (k->mact == M_DOWN && (pop == POP_THEME || pop == POP_IFACE)) {
            bool in = k->mx >= pop_x && k->mx < pop_x + pop_w && k->my >= pop_y && k->my < pop_y + pop_rows;
            if (!in) { pop_key(K_ESC); return; }
            bool again = pop_sel == pop_top + k->my - pop_y;
            pop_sel = pop_top + k->my - pop_y;
            if (again) pop_key('\r');
        } else if (k->mact == M_DOWN && pop == POP_HELP) pop = POP_NONE;
        return;
    }
    Win *tw = &win[W_TRAFFIC];
    if (anchor >= 0) {
        cursor = MAX(0, MIN(tw->w - 3, k->mx - tw->x - 1));
        if (k->mact == M_UP) {
            if (cursor != anchor) {
                range0 = view0 + MIN(anchor, cursor) * colw;
                range1 = view0 + (MAX(anchor, cursor) + 1) * colw;
            } else range0 = range1 = 0;
            pl_dirty = true;
            anchor = -1;
            cursor = -1;
            focus[view] = W_FLOWS;
            refresh();
        }
        return;
    }
    if (k->my == 0 && k->mact == M_DOWN) {
        for (int i = 0; i < NVIEW; i++) if (k->mx >= tab_x[i] && k->mx < tab_x[i + 1]) { if (i == V_PKTS) set_lock(0); go(i); }
        return;
    }
    if (k->my == 1 && k->mact == M_DOWN) { begin_input(IN_FILTER, fstr); return; }
    int hit = -1;
    for (int i = 0; i < NWIN; i++)
        if (win[i].on && k->mx >= win[i].x && k->mx < win[i].x + win[i].w && k->my >= win[i].y && k->my < win[i].y + win[i].h) hit = i;
    if (hit < 0 || hit == W_FACTS || hit == W_WHY) return;
    Win *w = &win[hit];
    if (k->mact == M_WHEELUP || k->mact == M_WHEELDOWN) {
        if (hit == W_TRAFFIC) { normal_key(k->mact == M_WHEELUP ? '-' : '+'); return; }
        focus[view] = hit;
        cursor = -1;
        move(k->mact == M_WHEELUP ? -3 : 3, false);
        return;
    }
    if (k->mact != M_DOWN) return;
    focus[view] = hit;
    mark = -1;
    if (hit == W_TRAFFIC) { anchor = cursor = MAX(0, MIN(w->w - 3, k->mx - w->x - 1)); return; }
    cursor = -1;
    int r = k->my - w->y - w->first;
    if (hit == W_FLOWS && k->my == w->y + 1) {
        int best = -1;
        for (int i = 0; i < NSORT; i++) if (fc_x[i] <= k->mx && (best < 0 || fc_x[i] > fc_x[best])) best = i;
        if (best >= 0) { sort_rev = best == sort_by ? !sort_rev : false; sort_by = best; refresh(); }
        return;
    }
    if (r < 0 || r >= w->rows || w->top + r >= w->count) return;
    w->sel = w->top + r;
    moved(hit);
    i64 now = now_mono();
    if (now - last < 400 * MSEC && lx == k->mx && ly == k->my) { last = 0; enter_key(); return; }
    last = now;
    lx = k->mx;
    ly = k->my;
}

int ui_run(const UiOpts *o)
{
    O = o;
    if (o->filter) { snprintf(fstr, sizeof fstr, "%s", o->filter); filter_parse(fstr, &filter); }
    if (o->iface) snprintf(iface, sizeof iface, "%s", o->iface);
    if (!term_open()) { fputs("dcprobe: there is no terminal for the windows. Try --print.\n", stderr); return 1; }
    atexit(term_close);
    loading = o->reader != NULL;
    if (loading) { span_i = LEN(spans) - 1; follow = false; }
    if (o->demo) { demo_start(now_real() - 45 * SEC); demo_run(now_real()); }
    i64 last_ref = 0, last_draw = 0, last_sec = now_mono();
    u64 seen = 0, last_bytes = S.bytes;
    u32 wnext = S.base;
    bool blocked = false, first = true;
    int fail = 0;

    while (!quit && !quit_signal) {
        i64 now = now_mono();
        bool live = !o->file;
        if (theme_picked() == DK_SHARED && pop != POP_THEME && dk_changed()) { theme_use(DK_SHARED); dirty = true; }   /* another dc program has saved it */
        int wait = loading && !blocked ? 0 : live ? 100 : 500;
        if (dirty) wait = MIN(wait, 20);
        struct pollfd pf[4] = { { term_fd(), POLLIN, 0 }, { live && !o->demo ? cap_fd() : -1, POLLIN, 0 }, { live && !o->demo ? owners_fd() : -1, POLLIN, 0 },
                                { loading && blocked ? o->reader->fd : -1, POLLIN, 0 } };
        if (poll(pf, 4, wait) < 0 && errno != EINTR) break;
        if (pf[0].revents & (POLLHUP | POLLERR)) break;
        if (live && !o->demo) {
            if (pf[2].revents) { owners_read(); dirty = true; }
            cap_read(paused);
            if (now - last_ref > 200 * MSEC) owners_tick();
        } else if (o->demo && !paused) demo_run(now_real());
        if (loading) {
            int s = reader_step(o->reader, 30 * MSEC);
            blocked = s == 2;
            if (s <= 0) {
                loading = false;
                store_end();
                if (s < 0) { say(true, "%s", o->reader->err); if (!S.total) { fail = 1; break; } }
                refresh();
            }
        }
        if (o->writer) {
            if (wnext < S.base) wnext = S.base;
            for (; wnext < S.base + S.n; wnext++) writer_put(o->writer, pkt_get(wnext));
        }
        static u32 purges;
        if (purges != S.purges) { purges = S.purges; refresh(); }       /* no pointers to freed conversations */
        Key k;
        bool any = false;
        while (term_key(&k)) {
            if (!k.key) continue;
            any = dirty = true;
            if (k.key == K_MOUSE) mouse(&k);
            else if (input) input_key(k.key);
            else if (pop) pop_key(k.key);
            else normal_key(k.key);
        }
        if (term_resized()) { dirty = true; any = true; }
        now = now_mono();
        if (now - last_sec >= SEC) {
            rate = S.bytes >= last_bytes ? (double)(S.bytes - last_bytes) * 1e9 / (double)(now - last_sec) : 0;
            last_bytes = S.bytes;
            last_sec = now;
            if (live && !paused) store_tick(now_real());
            if (live && !o->demo) cap_stats();
            if (o->writer) fflush(o->writer->f);
            if (msg_until && msg_until < now) { msg_until = 0; dirty = true; }
        }
        if ((S.total != seen && now - last_ref > (loading ? 500 : 250) * MSEC) || first) {
            seen = S.total;
            last_ref = now;
            first = false;
            refresh();
        }
        if (dirty ? any || now - last_draw > 80 * MSEC : (live && !paused && now - last_draw > 250 * MSEC) || (pop == POP_IFACE && now - last_draw > SEC)) {
            draw();
            last_draw = now;
        }
    }
    term_close();
    if (fail) fprintf(stderr, "dcprobe: %s\n", o->reader->err);
    return fail;
}
