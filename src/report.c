/* JSON: single conversations, and the report about all of them. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <time.h>

#define TOP_HOSTS 1000
#define TOP_FLOWS 50
#define APP_HOSTS 10

static const char *sev_name[] = { "info", "note", "warning", "alert" };

typedef struct {
    char *key, *sub;                  /* sub: the address of a host, the host of a program */
    u32 conversations, failed;
    u64 packets, sent, received;      /* as this computer sees it */
    i64 t0, t1;
} Sum;
typedef struct { Sum *s; int n, cap; int *tab; u32 ntab; } Sums;

typedef struct { char *text; const char *kind; const Advice *why; char app[20], to[96]; u8 sev; u32 count; i64 t0, t1; } Find;

static Sums apps, hosts, svcs, pairs;
static Find *finds;
static int nfinds, capfinds;
static Flow top[TOP_FLOWS];           /* copies; only plain fields and hosts are used */
static int ntop;
static Sum all;

void json_time(FILE *o, i64 t) { fprintf(o, "%lld.%06lld", (long long)(t / SEC), (long long)(t % SEC / 1000)); }

static const char *host_of(const Flow *f) { return f->name[0] ? f->name : f->hb ? f->hb->name : ""; }

/* The fields that an event and a conversation share. */
void json_flow_who(FILE *o, const Flow *f)
{
    char x[96];
    fprintf(o, "\"id\":%u,\"proto\":", f->id);
    json_str(o, proto_name(f->proto));
    fprintf(o, ",\"service\":");
    json_str(o, f->svc);
    fprintf(o, ",\"from\":");
    json_str(o, addr_str(&f->a, x, sizeof x));
    if (f->ap) fprintf(o, ",\"from_port\":%d", f->ap);
    fprintf(o, ",\"to\":");
    json_str(o, addr_str(&f->b, x, sizeof x));
    if (f->bp) fprintf(o, ",\"to_port\":%d", f->bp);
    if (host_of(f)[0]) { fprintf(o, ",\"to_name\":"); json_str(o, host_of(f)); }
    if (f->app[0]) { fprintf(o, ",\"program\":"); json_str(o, f->app); if (f->pid) fprintf(o, ",\"pid\":%d", f->pid); }
}

void json_flow_all(FILE *o, const Flow *f)
{
    json_flow_who(o, f);
    fprintf(o, ",\"state\":");
    json_str(o, state_name[f->state]);
    fprintf(o, ",\"seconds\":%.6f,\"packets_out\":%llu,\"packets_in\":%llu,\"bytes_out\":%llu,\"bytes_in\":%llu,\"resent\":%u", (double)(f->t1 - f->t0) / 1e9,
            (unsigned long long)f->pkts[0], (unsigned long long)f->pkts[1], (unsigned long long)f->bytes[0], (unsigned long long)f->bytes[1], f->retr);
    if (f->rtt) fprintf(o, ",\"rtt_ms\":%.3f", (double)f->rtt / 1e6);
    if (f->tlsver) { fprintf(o, ",\"tls\":"); json_str(o, tls_ver(f->tlsver)); }
}

/* ---- sums ---------------------------------------------------------------- */

static u32 hash2(const char *a, const char *b)
{
    u32 h = 2166136261u;
    for (; *a; a++) h = (h ^ (u8)*a) * 16777619u;
    h = (h ^ 256) * 16777619u;
    for (; *b; b++) h = (h ^ (u8)*b) * 16777619u;
    return h;
}

static Sum *sum_get(Sums *x, const char *key, const char *sub)
{
    if ((u32)x->n * 2 >= x->ntab) {
        x->ntab = x->ntab ? x->ntab * 2 : 256;
        free(x->tab);
        x->tab = xmalloc(x->ntab * sizeof *x->tab);
        for (int i = 0; i < x->n; i++) {
            u32 h = hash2(x->s[i].key, x->s[i].sub);
            while (x->tab[h & (x->ntab - 1)]) h++;
            x->tab[h & (x->ntab - 1)] = i + 1;
        }
    }
    u32 h = hash2(key, sub);
    for (int i; (i = x->tab[h & (x->ntab - 1)]); h++)
        if (!strcmp(x->s[i - 1].key, key) && !strcmp(x->s[i - 1].sub, sub)) return &x->s[i - 1];
    if (x->n == x->cap) x->s = xrealloc(x->s, (size_t)(x->cap = x->cap ? x->cap * 2 : 64) * sizeof *x->s);
    x->tab[h & (x->ntab - 1)] = x->n + 1;
    Sum *s = &x->s[x->n++];
    memset(s, 0, sizeof *s);
    s->key = xstrdup(key);
    s->sub = xstrdup(sub);
    return s;
}

static void sum_add(Sum *s, const Flow *f, int me)
{
    if (!s->conversations || f->t0 < s->t0) s->t0 = f->t0;
    s->t1 = MAX(s->t1, f->t1);
    s->conversations++;
    s->failed += flow_failed(f);
    s->packets += f->pkts[0] + f->pkts[1];
    s->sent += f->bytes[me];
    s->received += f->bytes[!me];
}

static void sums_free(Sums *x)
{
    for (int i = 0; i < x->n; i++) { free(x->s[i].key); free(x->s[i].sub); }
    free(x->s);
    free(x->tab);
    memset(x, 0, sizeof *x);
}

static int sum_cmp(const void *a, const void *b)
{
    const Sum *x = a, *y = b;
    u64 n = x->sent + x->received, m = y->sent + y->received;
    if (n != m) return n < m ? 1 : -1;
    int c = strcmp(x->key, y->key);
    return c ? c : strcmp(x->sub, y->sub);
}

static int pair_cmp(const void *a, const void *b)           /* by program, then by size */
{
    int c = strcmp(((const Sum *)a)->key, ((const Sum *)b)->key);
    return c ? c : sum_cmp(a, b);
}

/* ---- collecting ---------------------------------------------------------- */

static const Filter *want;
static u32 next_ev;                   /* counts also the dropped ones */

static void on_end(Flow *f) { if (filter_match(want, f)) report_flow(f); }

void report_begin(const Filter *f)
{
    want = f;
    next_ev = 0;
    S.on_flow_end = f ? on_end : NULL;
    sums_free(&apps);
    sums_free(&hosts);
    sums_free(&svcs);
    sums_free(&pairs);
    for (int i = 0; i < nfinds; i++) free(finds[i].text);
    nfinds = ntop = 0;
    memset(&all, 0, sizeof all);
}

/* Events wait a while, because the program is often found a little later. */
void report_poll(bool every)
{
    if (next_ev < S.evdropped) next_ev = S.evdropped;
    for (; next_ev - S.evdropped < (u32)S.nev; next_ev++) {
        const Event *e = &S.ev[next_ev - S.evdropped];
        if (!every && S.t1 - e->t < 5 * SEC) break;
        if (e->flow ? filter_match(want, e->flow) : !want->n) report_event(e);
    }
}

void report_finish(void)
{
    report_poll(true);
    for (int i = 0; i < S.nflows; i++) on_end(S.flows[i]);
}

void report_flow(const Flow *f)
{
    char addr[64];
    int me = flow_dir(f) < 0;                               /* which side is this computer */
    const char *name = me ? (f->ha ? f->ha->name : "") : host_of(f);
    addr_str(me ? &f->a : &f->b, addr, sizeof addr);
    sum_add(&all, f, me);
    sum_add(sum_get(&apps, f->app, ""), f, me);
    sum_add(sum_get(&hosts, name, addr), f, me);
    sum_add(sum_get(&svcs, f->svc, ""), f, me);
    sum_add(sum_get(&pairs, f->app, name[0] ? name : addr), f, me);

    u64 n = f->bytes[0] + f->bytes[1];
    int at = ntop;
    while (at && top[at - 1].bytes[0] + top[at - 1].bytes[1] < n) at--;
    if (at == TOP_FLOWS) return;
    if (ntop < TOP_FLOWS) ntop++;
    memmove(top + at + 1, top + at, (size_t)(ntop - at - 1) * sizeof *top);
    top[at] = *f;
}

void report_event(const Event *e)
{
    if (e->sev < SV_NOTE) return;
    for (int i = nfinds - 1; i >= 0 && i >= nfinds - 2000; i--) {
        Find *x = &finds[i];
        if (x->kind != e->kind || x->sev != e->sev || strcmp(x->text, e->text) || strcmp(x->app, e->flow ? e->flow->app : "")) continue;
        x->count++;
        x->t0 = MIN(x->t0, e->t);
        x->t1 = MAX(x->t1, e->t);
        return;
    }
    if (nfinds == capfinds) finds = xrealloc(finds, (size_t)(capfinds = capfinds ? capfinds * 2 : 64) * sizeof *finds);
    Find *x = &finds[nfinds++];
    memset(x, 0, sizeof *x);
    x->text = xstrdup(e->text);
    x->kind = e->kind;
    x->why = e->why;
    x->sev = e->sev;
    x->count = 1;
    x->t0 = x->t1 = e->t;
    if (e->flow) { snprintf(x->app, sizeof x->app, "%s", e->flow->app); flow_label(e->flow, 1, x->to, sizeof x->to); }
}

/* ---- writing ------------------------------------------------------------- */

static void put_time(FILE *o, const char *key, i64 t)
{
    char s[40];
    time_t c = (time_t)(t / SEC);
    struct tm tm;
    fprintf(o, "\"%s\":", key);
    if (!t || !gmtime_r(&c, &tm) || !strftime(s, sizeof s, "%Y-%m-%dT%H:%M:%S", &tm)) { fputs("null", o); return; }
    fprintf(o, "\"%s.%03dZ\"", s, (int)(t % SEC / MSEC));
}

static void put_name(FILE *o, const char *key, const char *s)
{
    fprintf(o, "\"%s\":", key);
    if (s && s[0]) json_str(o, s); else fputs("null", o);
}

static void put_sum(FILE *o, const Sum *s)
{
    fprintf(o, "\"conversations\":%u,\"failed\":%u,\"packets\":%llu,\"bytes_sent\":%llu,\"bytes_received\":%llu", s->conversations, s->failed,
            (unsigned long long)s->packets, (unsigned long long)s->sent, (unsigned long long)s->received);
}

static void put_times(FILE *o, const Sum *s)
{
    fputc(',', o);
    put_time(o, "first", s->t0);
    fputc(',', o);
    put_time(o, "last", s->t1);
}

static int find_cmp(const void *a, const void *b)
{
    const Find *x = a, *y = b;
    if (x->sev != y->sev) return y->sev - x->sev;
    return x->t0 < y->t0 ? -1 : x->t0 > y->t0;
}

/* One object, a line for each thing in it, so that it can be read and compared. */
bool report_write(FILE *o, const char *source, const char *filter)
{
    int napps = 0;
    for (int i = 0; i < apps.n; i++) napps += apps.s[i].key[0] != 0;
    if (apps.n) qsort(apps.s, (size_t)apps.n, sizeof(Sum), sum_cmp);
    if (hosts.n) qsort(hosts.s, (size_t)hosts.n, sizeof(Sum), sum_cmp);
    if (svcs.n) qsort(svcs.s, (size_t)svcs.n, sizeof(Sum), sum_cmp);
    if (pairs.n) qsort(pairs.s, (size_t)pairs.n, sizeof(Sum), pair_cmp);
    if (nfinds) qsort(finds, (size_t)nfinds, sizeof *finds, find_cmp);

    fputs("{\n\"report\":\"dcprobe\",\n\"format\":1,\n\"version\":\"" VERSION "\",\n", o);
    put_name(o, "source", source);
    fputs(",\n", o);
    put_name(o, "filter", filter);
    fputs(",\n", o);
    put_time(o, "first", all.t0);
    fputs(",\n", o);
    put_time(o, "last", all.t1);
    fprintf(o, ",\n\"seconds\":%.3f,\n\"totals\":{", (double)(all.t1 - all.t0) / 1e9);
    put_sum(o, &all);
    fprintf(o, ",\"programs\":%d,\"hosts\":%d,\"findings\":%d,\"packets_lost\":%llu},\n\"findings\":[", napps, hosts.n, nfinds, (unsigned long long)S.drops);
    for (int i = 0; i < nfinds; i++) {
        const Find *x = &finds[i];
        fprintf(o, "%s\n{\"level\":\"%s\",\"kind\":\"%s\",\"text\":", i ? "," : "", sev_name[x->sev], x->kind);
        json_str(o, x->text);
        fprintf(o, ",\"count\":%u,", x->count);
        put_time(o, "first", x->t0);
        fputc(',', o);
        put_time(o, "last", x->t1);
        fputc(',', o);
        put_name(o, "program", x->app);
        fputc(',', o);
        put_name(o, "to", x->to);
        fputc(',', o);
        put_name(o, "meaning", x->why->why);
        fputc(',', o);
        put_name(o, "matters", x->why->care);
        fputc(',', o);
        put_name(o, "advice", x->why->todo);
        fputc('}', o);
    }
    fputs("\n],\n\"programs\":[", o);
    for (int i = 0; i < apps.n; i++) {
        const Sum *s = &apps.s[i];
        fprintf(o, "%s\n{", i ? "," : "");
        put_name(o, "name", s->key);
        fputc(',', o);
        put_sum(o, s);
        put_times(o, s);
        int lo = 0, hi = pairs.n, n = 0;
        while (lo < hi) { int m = (lo + hi) / 2; if (strcmp(pairs.s[m].key, s->key) < 0) lo = m + 1; else hi = m; }
        fputs(",\"hosts\":[", o);
        for (; lo < pairs.n && n < APP_HOSTS && !strcmp(pairs.s[lo].key, s->key); lo++) {
            if (n++) fputc(',', o);
            json_str(o, pairs.s[lo].sub);
        }
        fputs("]}", o);
    }
    fputs("\n],\n\"hosts\":[", o);
    for (int i = 0; i < hosts.n && i < TOP_HOSTS; i++) {
        fprintf(o, "%s\n{", i ? "," : "");
        put_name(o, "name", hosts.s[i].key);
        fputc(',', o);
        put_name(o, "address", hosts.s[i].sub);
        fputc(',', o);
        put_sum(o, &hosts.s[i]);
        put_times(o, &hosts.s[i]);
        fputc('}', o);
    }
    fputs("\n],\n\"services\":[", o);
    for (int i = 0; i < svcs.n; i++) {
        fprintf(o, "%s\n{", i ? "," : "");
        put_name(o, "name", svcs.s[i].key);
        fputc(',', o);
        put_sum(o, &svcs.s[i]);
        fputc('}', o);
    }
    fputs("\n],\n\"largest_conversations\":[", o);
    for (int i = 0; i < ntop; i++) {
        fprintf(o, "%s\n{", i ? "," : "");
        put_time(o, "first", top[i].t0);
        fputc(',', o);
        json_flow_all(o, &top[i]);
        fputc('}', o);
    }
    fputs("\n]\n}\n", o);
    return !ferror(o);
}
