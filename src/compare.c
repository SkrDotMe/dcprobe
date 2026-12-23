/* What changed between two reports, or two capture files. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <ctype.h>
#include <errno.h>
#include <sys/stat.h>

#define MAX_FILE (256 << 20)

/* ---- a small JSON reader --------------------------------------------------- */

typedef struct Json { char type; char *key, *str; double num; struct Json *kid, *next; } Json;     /* type: { [ " 0 t f n */
typedef struct { const char *p; bool bad; } In;

static void json_free(Json *j)
{
    while (j) {
        Json *n = j->next;
        json_free(j->kid);
        free(j->key);
        free(j->str);
        free(j);
        j = n;
    }
}

static void space(In *in) { while (*in->p && strchr(" \t\r\n", *in->p)) in->p++; }

static char *string(In *in)
{
    if (*in->p != '"') { in->bad = true; return NULL; }
    const char *s = ++in->p;
    while (*in->p && *in->p != '"') in->p += in->p[0] == '\\' && in->p[1] ? 2 : 1;
    if (!*in->p) { in->bad = true; return NULL; }
    char *out = xmalloc((size_t)(in->p - s) + 1), *o = out;
    for (; s < in->p; s++) {
        if (*s != '\\') { *o++ = (u8)*s < 32 ? ' ' : *s; continue; }
        s++;
        if (*s == 'u') { for (int i = 0; i < 4 && s + 1 < in->p && isxdigit((u8)s[1]); i++) s++; *o++ = '?'; }
        else *o++ = strchr("nrtbf", *s) ? ' ' : *s;
    }
    *o = 0;
    in->p++;
    return out;
}

static Json *value(In *in, int depth)
{
    space(in);
    Json *j = xmalloc(sizeof *j);
    memset(j, 0, sizeof *j);
    char c = *in->p;
    j->type = c;
    if (depth > 16) in->bad = true;
    else if (c == '"') j->str = string(in);
    else if (c == '{' || c == '[') {
        Json **tail = &j->kid;
        char end = c == '{' ? '}' : ']';
        in->p++;
        space(in);
        if (*in->p == end) { in->p++; return j; }
        while (!in->bad) {
            char *key = NULL;
            space(in);
            if (c == '{') {
                key = string(in);
                space(in);
                if (in->bad || *in->p != ':') { in->bad = true; free(key); break; }
                in->p++;
            }
            Json *v = value(in, depth + 1);
            v->key = key;
            *tail = v;
            tail = &v->next;
            space(in);
            if (*in->p == ',') { in->p++; continue; }
            if (*in->p == end) { in->p++; break; }
            in->bad = true;
        }
    } else if (!strncmp(in->p, "true", 4) || !strncmp(in->p, "null", 4)) in->p += 4;
    else if (!strncmp(in->p, "false", 5)) in->p += 5;
    else if (c == '-' || isdigit((u8)c)) { char *e; j->type = '0'; j->num = strtod(in->p, &e); in->p = e; }
    else in->bad = true;
    return j;
}

static const Json *get(const Json *j, const char *key)
{
    for (const Json *k = j ? j->kid : NULL; k; k = k->next) if (k->key && !strcmp(k->key, key)) return k;
    return NULL;
}
static const char *str(const Json *j, const char *key) { const Json *k = get(j, key); return k && k->str ? k->str : ""; }
static double num(const Json *j, const char *key) { const Json *k = get(j, key); return k && k->type == '0' && k->num > 0 && k->num < 1e18 ? k->num : 0; }

/* ---- reading one side ------------------------------------------------------ */

static Json *side(const char *path, const Filter *filter)
{
    char *text = NULL;
    size_t n = 0;
    struct stat st;
    FILE *f = fopen(path, "re");
    if (!f) die("%s: %s", path, strerror(errno));
    int c = fgetc(f);
    if (c != '{') {                                         /* a capture file: make the report here */
        Reader r;
        int s;
        fclose(f);
        if (!reader_open(&r, path)) die("%s: %s", path, r.err);
        store_clear();
        report_begin(filter);
        while ((s = reader_step(&r, 0)) == 1) report_poll(false);
        if (s < 0) die("%s: %s", path, r.err);
        store_end();
        reader_close(&r);
        f = open_memstream(&text, &n);
        if (!f) die("out of memory");
        report_finish();
        report_write(f, path, "");
        if (fclose(f)) die("out of memory");
    } else {
        if (filter->n) die("%s is a report. Give the filter words when you make the reports.", path);
        if (fstat(fileno(f), &st) || st.st_size > MAX_FILE) die("%s is too large", path);
        rewind(f);
        text = xmalloc((size_t)st.st_size + 1);
        n = fread(text, 1, (size_t)st.st_size, f);
        text[n] = 0;
        fclose(f);
    }
    In in = { text, false };
    Json *j = value(&in, 0);
    if (in.bad || strcmp(str(j, "report"), "dcprobe")) die("%s is not a report from dcprobe --report", path);
    if (num(j, "format") != 1) die("%s was made by a newer dcprobe", path);
    free(text);
    return j;
}

/* ---- comparing ------------------------------------------------------------- */

typedef void (*KeyFn)(const Json *, char *, size_t);

static void key_program(const Json *j, char *out, size_t n) { snprintf(out, n, "%s", str(j, "name")); }
static void key_host(const Json *j, char *out, size_t n)
{
    if (str(j, "name")[0]) known_site(str(j, "name"), out, n); else snprintf(out, n, "%s", str(j, "address"));
}
static void key_finding(const Json *j, char *out, size_t n) { event_ident(str(j, "kind"), str(j, "text"), out, n); }

static const Json *match(const Json *list, const char *key, KeyFn fn, const Json *stop)
{
    char k[400];
    for (const Json *x = list ? list->kid : NULL; x && x != stop; x = x->next) {
        fn(x, k, sizeof k);
        if (!strcmp(k, key)) return x;
    }
    return NULL;
}

static int total;

static void heading(const char *s) { color_seq(stdout, T->title); printf("\n%s\n", s); color_seq(stdout, CDEF); }

/* Things in b that are not in a. */
static void only_in(const Json *a, const Json *b, const char *list, KeyFn fn, char sign, const char *title)
{
    const Json *la = get(a, list), *lb = get(b, list);
    char k[400], u[32], v[32];
    int n = 0;
    for (const Json *x = lb ? lb->kid : NULL; x; x = x->next) {
        fn(x, k, sizeof k);
        if (!k[0] || match(la, k, fn, NULL) || match(lb, k, fn, x)) continue;
        if (!n++) heading(title);
        color_seq(stdout, sign == '+' ? T->warn : T->good);
        printf("  %c ", sign);
        color_seq(stdout, CDEF);
        if (fn == key_finding) {
            printf("%s", str(x, "text"));
            if (str(x, "program")[0] && !strstr(str(x, "text"), str(x, "program"))) printf("  [%s]", str(x, "program"));
            if (num(x, "count") > 1) printf("  (%.0f times)", num(x, "count"));
            putchar('\n');
            if (sign == '+') { color_seq(stdout, T->dim); printf("      %s\n", str(x, "meaning")); color_seq(stdout, CDEF); }
            continue;
        }
        printf("%-32s sent %s, received %s\n", str(x, "name")[0] ? str(x, "name") : k, fmt_bytes((u64)num(x, "bytes_sent"), u, sizeof u), fmt_bytes((u64)num(x, "bytes_received"), v, sizeof v));
    }
    total += n;
}

static void amounts(const Json *a, const Json *b)
{
    double ta = num(a, "seconds"), tb = num(b, "seconds");
    const Json *la = get(a, "programs"), *lb = get(b, "programs");
    int n = 0;
    if (ta > 2 * tb || tb > 2 * ta) {
        printf("\nThe times are of different length, so the amounts of traffic are not compared.\n");
        return;
    }
    for (const Json *x = lb ? lb->kid : NULL; x; x = x->next) {
        const char *name = str(x, "name");
        const Json *y = name[0] ? match(la, name, key_program, NULL) : NULL;
        if (!y) continue;
        double p = num(y, "bytes_sent") + num(y, "bytes_received"), q = num(x, "bytes_sent") + num(x, "bytes_received");
        char u[32], v[32];
        if (MAX(p, q) < 1e6 || MAX(p, q) < 3 * MIN(p, q)) continue;
        if (!n++) heading("Much more or less traffic");
        printf("    %-32s %s -> %s\n", name, fmt_bytes((u64)p, u, sizeof u), fmt_bytes((u64)q, v, sizeof v));
    }
    total += n;
}

static void about(const char *title, const Json *j)
{
    char d[32], c[32];
    const Json *t = get(j, "totals");
    printf("%s %s: %s, %s packets, %.0f conversations of which %.0f failed\n", title, str(j, "source")[0] ? str(j, "source") : "?", fmt_dur((i64)(MIN(num(j, "seconds"), 1e9) * 1e9), d, sizeof d),
           fmt_count((u64)num(t, "packets"), c, sizeof c), num(t, "conversations"), num(t, "failed"));
}

static bool cut(const Json *j)
{
    int n = 0;
    const Json *l = get(j, "hosts");
    for (const Json *x = l ? l->kid : NULL; x; x = x->next) n++;
    return num(get(j, "totals"), "hosts") > n;
}

int compare(const char *before, const char *after, const Filter *filter)
{
    Json *a = side(before, filter), *b = side(after, filter);
    about("Before", a);
    about("After ", b);
    only_in(a, b, "findings", key_finding, '+', "New findings");
    only_in(b, a, "findings", key_finding, '-', "Findings that are gone");
    only_in(a, b, "programs", key_program, '+', "New programs");
    only_in(b, a, "programs", key_program, '-', "Programs that are gone");
    only_in(a, b, "hosts", key_host, '+', "New hosts");
    only_in(b, a, "hosts", key_host, '-', "Hosts that are gone");
    amounts(a, b);
    if (cut(a) || cut(b)) printf("\nA report has only the largest hosts, so small ones can be listed as new or gone by mistake.\n");
    if (!total) printf("\nNothing has changed.\n");
    json_free(a);
    json_free(b);
    return fflush(stdout) ? 1 : 0;
}
