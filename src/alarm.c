/* Runs a command of the user when something is found. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#define SAME (600 * SEC)              /* the same finding does not ring again before this */

static const char *command;
static int least;
static bool silent;
static const Filter *only;
static u32 next_ev;
static pid_t kids[8];
static struct { char id[400]; i64 t; } rung[64];
static int nrung;

void alarm_open(const char *cmd, int level, const Filter *f, bool quiet)
{
    command = cmd;
    least = level;
    only = f;
    silent = quiet;
}

static int reap(void)
{
    int n = 0;
    for (int i = 0; i < LEN(kids); i++) {
        if (kids[i] > 0 && waitpid(kids[i], NULL, WNOHANG) != 0) kids[i] = 0;
        n += kids[i] > 0;
    }
    return n;
}

static void put_env(const char *name, const char *v) { if (v && *v) setenv(name, v, 1); else unsetenv(name); }

/* The texts come from the network, so they go to the environment and never into the command. */
static void run(const Event *e)
{
    static const char *lv[] = { "info", "note", "warning", "alert" };
    fflush(stdout);
    pid_t p = fork();
    if (p < 0) return;
    if (p) { for (int i = 0; i < LEN(kids); i++) if (!kids[i]) { kids[i] = p; break; } return; }
    char host[96] = "", port[12] = "", bus[80];
    const Flow *f = e->flow;
    if (f) { flow_label(f, 1, host, sizeof host); if (f->bp) snprintf(port, sizeof port, "%d", f->bp); }
    put_env("DCPROBE_LEVEL", lv[e->sev]);
    put_env("DCPROBE_KIND", e->kind);
    put_env("DCPROBE_TEXT", e->text);
    put_env("DCPROBE_MEANING", e->why->why);
    put_env("DCPROBE_PROGRAM", f ? f->app : "");
    put_env("DCPROBE_HOST", host);
    put_env("DCPROBE_PORT", port);
    if (getenv("SUDO_UID") && !getenv("DBUS_SESSION_BUS_ADDRESS")) {        /* sudo removes it, and notify-send needs it */
        snprintf(bus, sizeof bus, "/run/user/%d/bus", (int)getuid());
        if (!access(bus, W_OK)) { snprintf(bus, sizeof bus, "unix:path=/run/user/%d/bus", (int)getuid()); setenv("DBUS_SESSION_BUS_ADDRESS", bus, 1); }
    }
    setsid();
    signal(SIGPIPE, SIG_DFL);
    int nul = open("/dev/null", O_RDWR);
    if (nul >= 0) { dup2(nul, 0); if (silent) { dup2(nul, 1); dup2(nul, 2); } else dup2(2, 1); if (nul > 2) close(nul); }
    execl("/bin/sh", "sh", "-c", command, (char *)NULL);
    _exit(127);
}

static bool rings(const Event *e)
{
    char id[400];
    if (e->sev < least || (e->flow ? !filter_match(only, e->flow) : only->n > 0)) return false;
    event_ident(e->kind, e->text, id, sizeof id);
    int at = 0;
    for (int i = 0; i < nrung; i++) {
        if (!strcmp(rung[i].id, id)) { if (e->t - rung[i].t < SAME) return false; at = i; goto found; }
        if (rung[i].t < rung[at].t) at = i;
    }
    if (nrung < LEN(rung)) at = nrung++;
found:
    memcpy(rung[at].id, id, sizeof id);
    rung[at].t = e->t;
    return true;
}

/* Waits two seconds, because the program is often known a little later. */
void alarm_tick(i64 t, bool all)
{
    if (!command) return;
    int busy = reap();
    if (next_ev < S.evdropped) next_ev = S.evdropped;
    for (; next_ev - S.evdropped < (u32)S.nev && busy < LEN(kids); next_ev++) {
        const Event *e = &S.ev[next_ev - S.evdropped];
        if (!all && t - e->t < 2 * SEC) break;
        if (rings(e)) { run(e); busy++; }
    }
}

void alarm_clear(void) { next_ev = 0; }

/* The last ones may take a few seconds, but not more. */
void alarm_close(void)
{
    if (!command) return;
    for (int i = 0; i < 50; i++) {
        alarm_tick(S.t1, true);
        if (!reap() && next_ev - S.evdropped >= (u32)S.nev) return;
        usleep(100000);
    }
}
