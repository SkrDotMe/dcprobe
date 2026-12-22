/* The filter: plain words, all of which must match. See filter_parse. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <ctype.h>
#include <strings.h>

enum { F_ANY, F_APP, F_HOST, F_PORT, F_PROTO, F_IS, F_BYTES, F_TIME };
static const struct { const char *name; u8 key; } keys[] = {
    { "app", F_APP }, { "program", F_APP }, { "host", F_HOST }, { "ip", F_HOST }, { "net", F_HOST }, { "name", F_HOST },
    { "port", F_PORT }, { "proto", F_PROTO }, { "service", F_PROTO }, { "is", F_IS }, { "bytes", F_BYTES }, { "size", F_BYTES }, { "time", F_TIME },
};
static const char *is_words[] = { "open", "opening", "done", "finished", "failed", "refused", "cut", "unanswered",
                                  "in", "out", "slow", "encrypted", "plain", "lossy", "new" };

/* "github", "!dns", "app:firefox", "dns|quic", "port:443", "host:10.0.0.0/8",
   "bytes>1M", "time>10", "is:failed". */
bool filter_parse(const char *s, Filter *f)
{
    memset(f, 0, sizeof *f);
    while (*s) {
        while (isspace((u8)*s)) s++;
        if (!*s) break;
        char w[128];
        size_t n = 0;
        while (*s && !isspace((u8)*s)) { if (n + 1 < sizeof w) w[n++] = *s; s++; }
        w[n] = 0;
        if (f->n == LEN(f->t)) { snprintf(f->err, sizeof f->err, "Too many words"); return false; }
        Term *t = &f->t[f->n];
        char *p = w;
        if ((*p == '!' || *p == '-') && p[1]) { t->neg = true; p++; }
        u8 key = F_ANY;
        char op = ':';
        size_t k = 0;
        while (isalpha((u8)p[k])) k++;
        if (k && p[k] && strchr(":=<>", p[k]))
            for (int i = 0; i < LEN(keys); i++)
                if (strlen(keys[i].name) == k && !strncasecmp(p, keys[i].name, k)) { key = keys[i].key; op = p[k]; p += k + 1; break; }
        if (!*p) continue;                                  /* still being typed */
        char *save = NULL;
        for (char *v = strtok_r(p, "|,", &save); v && t->n < LEN(t->a); v = strtok_r(NULL, "|,", &save)) {
            Alt *a = &t->a[t->n++];
            a->key = key;
            a->op = op;
            snprintf(a->val, sizeof a->val, "%.63s", v);
            char *end;
            a->num = strtod(v, &end);
            a->isnum = end != v;
            if (a->isnum && *end) {
                char u = (char)tolower((u8)*end);
                if (u == 'k') a->num *= 1e3;
                else if (u == 'm' && key != F_TIME) a->num *= 1e6;
                else if (u == 'm') a->num *= 60;
                else if (u == 'g') a->num *= 1e9;
                else if (u == 'h') a->num *= 3600;
                else if (u != 's' && u != 'b') a->isnum = false;
                if (a->isnum && end[1] && strcasecmp(end + 1, "b")) a->isnum = false;
            }
            if ((key == F_PORT || key == F_BYTES || key == F_TIME) && !a->isnum) {
                snprintf(f->err, sizeof f->err, "\"%s\" is not a number", a->val);
                return false;
            }
            if (key == F_IS) {
                bool ok = false;
                for (int i = 0; i < LEN(is_words); i++) ok |= !strncasecmp(is_words[i], a->val, strlen(a->val));
                if (!ok) { snprintf(f->err, sizeof f->err, "is: open, failed, refused, in, out, slow, encrypted, plain, lossy, new"); return false; }
            }
            if ((key == F_ANY || key == F_HOST) && !addr_parse(v, &a->net, &a->bits)) a->net.v = 0;
        }
        if (t->n) f->n++;
    }
    return true;
}

static bool cmp(double x, char op, double y) { return op == '>' ? x > y : op == '<' ? x < y : x == y; }

static bool is_word(const Flow *f, const char *v)
{
    switch (tolower((u8)v[0])) {
    case 'o':
        if (!strcasecmp(v, "out")) return flow_dir(f) == 1;
        if (!strcasecmp(v, "opening")) return f->state == ST_OPENING;
        return f->state == ST_OPEN || f->state == ST_OPENING;
    case 'd': return f->state == ST_DONE;
    case 'f': return tolower((u8)v[1]) == 'i' ? f->state == ST_DONE : flow_failed(f);
    case 'r': return f->state == ST_REFUSED;
    case 'c': return f->state == ST_RESET;
    case 'u': return f->state == ST_NOANSWER;
    case 'i': return flow_dir(f) == -1;
    case 's': return f->rtt > 150 * MSEC;
    case 'e': return f->encrypted;
    case 'p': return !f->encrypted && f->pay[0] + f->pay[1] > 0;
    case 'l': return f->retr > 0;
    case 'n': return f->isnew;
    }
    return false;
}

static bool host_match(const Alt *a, const Flow *f)
{
    char x[96];
    if (a->net.v) return addr_in(&f->a, &a->net, a->bits) || addr_in(&f->b, &a->net, a->bits);
    if (stristr(f->name, a->val)) return true;
    if (f->ha && stristr(f->ha->name, a->val)) return true;
    if (f->hb && stristr(f->hb->name, a->val)) return true;
    if (stristr(addr_str(&f->a, x, sizeof x), a->val) || stristr(addr_str(&f->b, x, sizeof x), a->val)) return true;
    for (int i = 0; i < 2; i++) {
        flow_label(f, i, x, sizeof x);
        if (stristr(x, a->val)) return true;
    }
    return false;
}

static bool alt_match(const Alt *a, const Flow *f)
{
    switch (a->key) {
    case F_APP: return !strcmp(a->val, "?") ? !f->app[0] : stristr(f->app, a->val) != NULL;
    case F_HOST: return host_match(a, f);
    case F_PORT: return cmp(f->ap, a->op, a->num) || cmp(f->bp, a->op, a->num);
    case F_PROTO: return !strcasecmp(f->svc, a->val) || !strcasecmp(proto_name(f->proto), a->val) || !strcasecmp(cat_name[f->cat], a->val);
    case F_IS: return is_word(f, a->val);
    case F_BYTES: return cmp((double)(f->bytes[0] + f->bytes[1]), a->op == ':' || a->op == '=' ? '>' : a->op, a->num);
    case F_TIME: return cmp((double)(f->t1 - f->t0) / 1e9, a->op == ':' || a->op == '=' ? '>' : a->op, a->num);
    }
    if (a->net.v) return host_match(a, f);
    if (a->isnum && (f->ap == (int)a->num || f->bp == (int)a->num)) return true;
    return stristr(f->app, a->val) || stristr(f->svc, a->val) || !strcasecmp(proto_name(f->proto), a->val) ||
           !strcasecmp(cat_name[f->cat], a->val) || stristr(state_name[f->state], a->val) || stristr(f->note, a->val) || host_match(a, f);
}

bool filter_match(const Filter *f, const Flow *fl)
{
    for (int i = 0; i < f->n; i++) {
        bool ok = false;
        for (int k = 0; k < f->t[i].n && !ok; k++) ok = alt_match(&f->t[i].a[k], fl);
        if (ok == f->t[i].neg) return false;
    }
    return true;
}
