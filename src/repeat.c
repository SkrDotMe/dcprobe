/* Connections that repeat at even intervals: a program that nobody is using. */
#define _GNU_SOURCE
#include "dcprobe.h"

#define TIMES 6                       /* even intervals before it is told */
#define SHORTEST (4500 * MSEC)     /* five seconds, and the clock may be a little early */
#define TOGETHER (2 * SEC)            /* connections that belong to one visit */

typedef struct {
    char app[20], host[80];
    u16 port;
    u8 proto, n, missed;
    bool said;
    i64 last, mean;
} Beat;
static Beat beats[1024];
static int nbeats;

static const Advice W_REPEAT = {
    "The program connects to the same server at even intervals, so a clock starts it and not you.",
    "Usually it checks for updates, mail or messages, or reports how it is used. Malware does the same when it asks for orders. The name of the program and the server tell which one this is.",
    "If you know the program and this is fine, mark the finding with the a key. If you do not, find out what the program is.",
    { "ps -fp %d", "systemctl list-timers", "pgrep -a %a" } };

static void beat(Flow *f)
{
    char host[96];
    if (f->hb && !f->name[0] && f->hb->name[0]) snprintf(host, sizeof host, "%s", f->hb->name);
    else flow_label(f, 1, host, sizeof host);
    host[sizeof beats->host - 1] = 0;
    Beat *b = NULL, *old = &beats[0];
    for (int i = 0; i < nbeats; i++) {
        Beat *x = &beats[i];
        if (x->port == f->bp && x->proto == f->proto && !strcmp(x->host, host) && (!x->app[0] || !f->app[0] || !strcmp(x->app, f->app))) {
            b = x;                                          /* the program of a short visit is not always found */
            if (f->app[0]) snprintf(b->app, sizeof b->app, "%s", f->app);
            break;
        }
        if (x->last < old->last) old = x;
    }
    if (!b) {
        b = nbeats < LEN(beats) ? &beats[nbeats++] : old;
        memset(b, 0, sizeof *b);
        memcpy(b->host, host, sizeof b->host);
        snprintf(b->app, sizeof b->app, "%s", f->app);
        b->port = f->bp;
        b->proto = f->proto;
        b->last = f->t0;
        return;
    }
    i64 d = f->t0 - b->last;
    if (d < TOGETHER) return;
    b->last = f->t0;
    if (d >= SHORTEST && b->n && llabs(d - b->mean) <= MAX(b->mean / 10, SEC / 2)) {
        b->mean += (d - b->mean) / (b->n + 1);
        if (b->n < 200) b->n++;
        b->missed = 0;
    } else if (b->n >= 3 && b->missed < 2) b->missed++;     /* the clock was set, or one visit was late */
    else {
        b->missed = 0;
        b->n = d >= SHORTEST;
        b->mean = d;
        b->said = false;
    }
    if (b->n < TIMES || b->said) return;
    char every[32];
    b->said = true;
    event_add(f->t0, SV_NOTE, "repeat", f, &W_REPEAT, "%s connects to %s again and again (every %s)", b->app[0] ? b->app : "A program", host, fmt_dur(b->mean, every, sizeof every));
}

void repeat_clear(void) { nbeats = 0; }

void repeat_tick(i64 t)
{
    for (int i = MAX(0, S.nflows - 5000); i < S.nflows; i++) {
        Flow *f = S.flows[i];
        if (f->beaten) continue;
        bool may = (f->proto == P_TCP ? f->syns > 0 : f->proto == P_UDP && f->ap) && flow_dir(f) > 0 && !addr_multi(&f->b) &&
                   f->bp != 53 && f->bp != 123 && f->bp != 67 && f->bp != 547;
        if (may && t - f->t0 < 3 * SEC) continue;           /* the names come a little later */
        f->beaten = true;
        if (may) beat(f);
    }
}
