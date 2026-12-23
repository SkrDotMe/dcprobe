/* What is usual on this computer: which programs talk with whom. After an hour
   of learning, everything that is seen for the first time is told. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#define HEADER "# dcprobe: who the programs of this computer usually talk with."
#define LEARN 3600                    /* seconds of watching before anything is told */
#define SETTLE (600 * SEC)            /* a new program may get to know its servers */
#define FORGET 180                    /* days */
#define MANY 30                       /* a program with more than this talks with anybody */
#define MAX_KNOWN 4000

typedef struct { char who[64]; int day; } Peer;
typedef struct {
    char app[20];
    bool in, many;                    /* in: others connect to it */
    int day, n;
    i64 born;
    Peer *peer;                       /* not kept for those with many */
} Known;

static Known *known;
static int nknown, capknown;
static bool on, dirty_known, ready, told, save_said;
static char path[400];
static double watched, unsaved;       /* seconds in all, and since the last save */
static i64 last_t, last_save;

static const Advice
    W_NEWAPP = { "This program has not used the network before while dcprobe was watching, or not in half a year.",
        "Fine if you just installed, updated or started it. If you do not know the program, find out what it is.",
        "See what the program is and what started it.", { "ps -fp %d", "systemctl status %d", "pgrep -a %a" } },
    W_NEWPEER = { "This program usually talks with the same few servers, and this one is not among them.",
        "An update or a new setting explains most of these. dcprobe does not tell about programs that talk with everybody, such as browsers.",
        "If the name of the server does not tell you anything, look at what the program is doing.", { "ps -fp %d", "whois %h" } },
    W_NEWIN = { "Another computer used a service of this computer for the first time.",
        "Fine if you know the other computer. If you do not, check who may reach this service.",
        "See who is connected now, and which services are open.", { "ss -tnp 'sport = :%p'", "ss -ltnp" } },
    W_LEARN = { "dcprobe first watches for an hour, in one or many runs, to know which programs talk with whom. After that it tells when something happens for the first time.",
        NULL,
        NULL, { NULL } };

static int today(void) { return (int)(time(NULL) / 86400); }

static int day_parse(const char *s)
{
    struct tm tm = { 0 };
    if (sscanf(s, "%4d-%2d-%2d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday) != 3) return 0;
    tm.tm_year -= 1900;
    tm.tm_mon--;
    return (int)(timegm(&tm) / 86400);
}

static const char *day_str(int day, char *out, size_t size)
{
    time_t t = (time_t)day * 86400;
    struct tm tm;
    if (!gmtime_r(&t, &tm) || !strftime(out, size, "%Y-%m-%d", &tm)) snprintf(out, size, "1970-01-01");
    return out;
}

static Known *app_get(const char *app, bool in, bool create)
{
    for (int i = 0; i < nknown; i++) if (known[i].in == in && !strcmp(known[i].app, app)) return &known[i];
    if (!create || nknown == MAX_KNOWN) return NULL;
    if (nknown == capknown) known = xrealloc(known, (size_t)(capknown = capknown ? capknown * 2 : 64) * sizeof *known);
    Known *k = &known[nknown++];
    memset(k, 0, sizeof *k);
    snprintf(k->app, sizeof k->app, "%s", app);
    k->in = in;
    return k;
}

static Peer *peer_get(Known *k, const char *who)
{
    for (int i = 0; i < k->n; i++) if (!strcmp(k->peer[i].who, who)) return &k->peer[i];
    return NULL;
}

/* The list of servers of a browser would be its history, so it is not kept. */
static void too_many(Known *k)
{
    k->many = true;
    k->n = 0;
    free(k->peer);
    k->peer = NULL;
}

static void peer_add(Known *k, const char *who, int day)
{
    Peer *p = peer_get(k, who);
    if (k->many) return;
    if (!p) {
        if (k->n == MANY) { too_many(k); return; }
        if (!k->peer) k->peer = xmalloc(MANY * sizeof *k->peer);
        p = &k->peer[k->n++];
        snprintf(p->who, sizeof p->who, "%s", who);
        p->day = day;
    }
    p->day = MAX(p->day, day);
}

/* Servers change their names and addresses all the time, their owners do not:
   www.example.com is example.com, and 203.0.113.7 is 203.0.113.0/24. */
void known_site(const char *name, char *out, size_t size)
{
    static const char *second[] = { "co", "com", "org", "net", "ac", "gov", "edu", "ne", "or", "go", "gob" };
    static const char *shared[] = { "github.io", "gitlab.io", "pages.dev", "workers.dev", "web.app", "herokuapp.com",
                                    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "duckdns.org" };
    char s[256];
    snprintf(s, sizeof s, "%s", name);
    for (char *c = s; *c; c++) *c = isspace((u8)*c) ? '_' : (char)tolower((u8)*c);
    size_t l = strlen(s);
    while (l && s[l - 1] == '.') s[--l] = 0;
    char *dot[3] = { NULL, NULL, NULL };                    /* from the end */
    int n = 0;
    for (char *c = s + l; c > s && n < 3; c--) if (c[-1] == '.') dot[n++] = c - 1;
    char *from = n >= 2 ? dot[1] + 1 : s;
    bool three = false;
    if (n >= 2) {
        size_t sl = (size_t)(dot[0] - from);
        if (strlen(dot[0] + 1) == 2)
            for (int i = 0; i < LEN(second); i++) three |= strlen(second[i]) == sl && !strncmp(second[i], from, sl);
        for (int i = 0; i < LEN(shared); i++) three |= !strcmp(shared[i], from);
        if (three) from = n >= 3 ? dot[2] + 1 : s;
    }
    snprintf(out, size, "%s", from);
}

static void net_of(const Addr *a, char *out, size_t size)
{
    char x[64];
    Addr n = *a;
    if (addr_private(a)) { addr_str(a, out, size); return; }
    int keep = a->v == 4 ? 3 : 6;
    memset(n.b + keep, 0, sizeof n.b - (size_t)keep);
    snprintf(out, size, "%s/%d", addr_str(&n, x, sizeof x), keep * 8);
}

/* Adds the file to what is known. False if it is something else. */
static bool load(double *seconds)
{
    char line[400];
    *seconds = 0;
    FILE *f = fopen(path, "re");
    if (!f) return errno == ENOENT;
    bool ok = true, first = true;
    int now = today();
    while (ok && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (first) { ok = !strcmp(line, HEADER); first = false; continue; }
        char *p = line, *w[4] = { NULL, NULL, NULL, NULL };
        int n = 0;
        while (n < 4 && p) w[n++] = strsep(&p, "\t");
        if (n == 2 && !strcmp(w[0], "watched")) { double v = strtod(w[1], NULL); if (v > 0 && v < 1e12) *seconds = v; continue; }
        if (n < 4 || (strcmp(w[0], "out") && strcmp(w[0], "in")) || !w[1][0] || !w[2][0]) continue;
        int day = MIN(day_parse(w[3]), now);
        if (day < now - FORGET) continue;
        char app[20], who[64];
        clean(app, sizeof app, (const u8 *)w[1], strlen(w[1]));
        clean(who, sizeof who, (const u8 *)w[2], strlen(w[2]));
        Known *k = app_get(app, w[0][0] == 'i', true);
        if (!k) continue;
        k->day = MAX(k->day, day);
        if (!strcmp(who, "*")) too_many(k); else peer_add(k, who, day);
    }
    ok = ok && !ferror(f);
    fclose(f);
    return ok;
}

/* Another dcprobe may have saved in the meantime, so its news are read first. */
static bool save(void)
{
    char tmp[440], d[32];
    double theirs;
    if (!load(&theirs)) return false;
    snprintf(tmp, sizeof tmp, "%s.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
    if (!f) { if (fd >= 0) close(fd); return false; }
    fprintf(f, HEADER "\n# Delete this file to begin again.\nwatched\t%.0f\n", theirs + unsaved);
    for (int i = 0; i < nknown; i++) {
        const Known *k = &known[i];
        const char *dir = k->in ? "in" : "out";
        if (k->many) fprintf(f, "%s\t%s\t*\t%s\n", dir, k->app, day_str(k->day, d, sizeof d));
        for (int j = 0; j < k->n; j++) fprintf(f, "%s\t%s\t%s\t%s\n", dir, k->app, k->peer[j].who, day_str(k->peer[j].day, d, sizeof d));
    }
    bool ok = !ferror(f);
    if (fclose(f)) ok = false;
    if (!ok || rename(tmp, path)) { unlink(tmp); return false; }
    unsaved = 0;
    return true;
}

static void save_or_say(i64 t)
{
    last_save = now_mono();
    if (!path[0] || (!dirty_known && unsaved < 1)) return;
    if (save()) { dirty_known = false; return; }
    if (!save_said) event_add(t, SV_NOTE, "new", NULL, &W_LEARN, "Cannot save what is usual here to %.200s", path);
    save_said = true;
}

int known_left(void) { return on && watched < LEARN ? (int)(LEARN - watched) : 0; }

static void demo_seed(void)
{
    static const char *seed[][2] = {
        { "firefox", "*" }, { "weather-applet", "weather.example" }, { "apt", "distro.example" }, { "chat-client", "example.org" }, { "git", "example.org" },
        { "player", "example.fm" }, { "curl", "example.net" }, { "sync-agent", "example.net" }, { "backup.sh", "192.168.1.5" }, { "ssh", "192.0.2.0/24" },
    };
    for (int i = 0; i < LEN(seed); i++) {
        Known *k = app_get(seed[i][0], false, true);
        k->day = today();
        if (seed[i][1][0] == '*') too_many(k); else peer_add(k, seed[i][1], k->day);
    }
    watched = LEARN;
}

/* file NULL: the usual place, or only in memory for the demo. */
bool known_open(const char *file, bool demo)
{
    if (file) { if ((size_t)snprintf(path, sizeof path, "%s", file) >= sizeof path) return false; }
    else if (demo) { demo_seed(); on = ready = told = true; return true; }
    else {
        if (!home_state("known", path, sizeof path)) return true;
    }
    if (!load(&watched)) return false;
    ready = watched >= LEARN;
    last_save = now_mono();
    on = true;
    return true;
}

/* False: wait until more is known about the conversation. */
static bool look(Flow *f, i64 t, bool end)
{
    char who[64], label[96];
    if (f->proto != P_TCP && f->proto != P_UDP) return true;
    int dir = flow_dir(f);
    if (!dir || f->state == ST_REFUSED || f->state == ST_NOANSWER || addr_multi(&f->b)) return true;
    if (f->state == ST_OPENING || !f->pkts[0] || !f->pkts[1]) return false;
    if (f->proto == P_TCP && !f->synack && !port_service(f->proto, f->bp, NULL)) return true;   /* who began is a guess */
    if (!f->app[0]) return false;
    bool in = dir < 0;
    const char *name = f->name[0] ? f->name : f->hb ? f->hb->name : "";
    if (!in && !name[0] && !end && t - f->t0 < 3 * SEC) return false;
    if (in) net_of(&f->a, who, sizeof who);
    else if (name[0]) known_site(name, who, sizeof who);
    else net_of(&f->b, who, sizeof who);
    flow_label(f, in ? 0 : 1, label, sizeof label);

    Known *k = app_get(f->app, in, false);
    bool newapp = !k, newpeer = k && !k->many && !peer_get(k, who);
    int day = today();
    if (!k && !(k = app_get(f->app, in, true))) return true;
    if (newapp && ready) k->born = t;
    if (newapp || newpeer || k->day != day) dirty_known = true;
    k->day = day;
    peer_add(k, who, day);
    if (!ready || (!newapp && !newpeer)) return true;
    f->isnew = true;
    Sev sev = newapp || !k->born || t - k->born > SETTLE ? SV_NOTE : SV_INFO;
    if (in) event_add(t, sev, "new", f, &W_NEWIN, "New visitor for %s: %s", f->app, label);
    else if (newapp) event_add(t, sev, "new", f, &W_NEWAPP, "%s uses the network for the first time, to reach %s", f->app, label);
    else event_add(t, sev, "new", f, &W_NEWPEER, "%s connected to %s for the first time", f->app, label);
    return true;
}

static void look_all(i64 t, bool end)
{
    for (int i = MAX(0, S.nflows - 5000); i < S.nflows; i++) {
        Flow *f = S.flows[i];
        if (!f->judged) f->judged = look(f, t, end);
    }
}

void known_tick(i64 t)
{
    if (!on) return;
    if (!told) {
        told = true;
        if (!ready) event_add(t, SV_INFO, "new", NULL, &W_LEARN, "Learning what is usual here, %d minutes to go", (known_left() + 59) / 60);
    }
    if (last_t && t > last_t) {                             /* a pause is not watching */
        double s = (double)MIN(t - last_t, 60 * SEC) / 1e9;
        watched += s;
        unsaved += s;
    }
    last_t = MAX(last_t, t);
    look_all(t, false);
    if (!ready && watched >= LEARN) {
        ready = true;
        event_add(t, SV_INFO, "new", NULL, &W_LEARN, "Learned what is usual here, from now on new things are told");
    }
    if (now_mono() - last_save > 60 * SEC) save_or_say(t);
}

/* all: also conversations that are still waiting for a name. */
void known_close(bool all)
{
    if (!on) return;
    if (all) look_all(S.t1, true);
    save_or_say(S.t1);
    if (save_said) fprintf(stderr, "dcprobe: could not save what is usual here to %s\n", path);
    on = false;
}
