/* dcprobe - command line, plain output and JSON. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include "dckit.h"
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <unistd.h>

volatile int quit_signal;
static void on_quit(int s) { (void)s; quit_signal = 1; }

static const char HELP[] =
    "dcprobe " VERSION " - see what your computer talks about on the network\n\n"
    "Usage: dcprobe [options] [FILE] [filter words]\n\n"
    "  sudo dcprobe                  watch the network\n"
    "  dcprobe capture.pcap          open a capture file (pcap or pcapng)\n"
    "  dcprobe --demo                try it with made-up traffic, no root needed\n"
    "  sudo dcprobe -p dns           print name lookups line by line\n"
    "  ssh host tcpdump -Uw - | dcprobe -r -\n\n"
    "  -i, --interface NAME   listen to this interface; \"any\" is all of them\n"
    "  -r, --read FILE        read a capture file, \"-\" is standard input\n"
    "  -w, --write FILE       also write the packets to a pcapng file\n"
    "  -p, --print            one line per packet instead of windows\n"
    "  -j, --json             one JSON object per event and conversation\n"
    "  -c, --count N          stop after N packets (with -p, -j or -w)\n"
    "  -q, --quiet            no windows and no output, only write (with -w)\n"
    "  -m, --memory MB        memory for packets, oldest are dropped (default 256)\n"
    "  -t, --theme NAME       color theme, see --themes\n"
    "      --themes           list the themes\n"
    "  -l, --list             list the interfaces\n"
    "      --demo             made-up traffic\n"
    "      --colors N         0, 16, 256 or 24bit; normally detected\n"
    "      --ascii            draw with plain ASCII\n"
    "      --no-mouse         leave the mouse to the terminal\n"
    "  -h, --help             this text\n"
    "  -V, --version          version\n\n"
    "Filter words must all match: github  dns|quic  !https  app:firefox  port:443\n"
    "host:10.0.0.0/8  bytes>1M  time>10  is:failed\n";

enum { M_UI, M_PRINT, M_JSON, M_QUIET };
static Filter filter;

static void print_packet(const Pkt *p)
{
    char tm[32], a[96], b[96], s[320], sz[24];
    Info in;
    Flow *f = p->flow;
    bool rev = p->flags & PF_DIR;
    pkt_info(p, &in);
    summary(p->data, &in, f->svc, s, sizeof s);
    flow_label(f, 0, a, sizeof a);
    flow_label(f, 1, b, sizeof b);
    bool bad = p->flags & PF_RETR || in.tcpfl & TF_RST;
    color_seq(stdout, T->dim);
    printf("%s ", fmt_clock(p->t, 6, tm, sizeof tm));
    color_seq(stdout, T->accent);
    if (S.live) printf("%-14.14s ", f->app);
    color_seq(stdout, T->cat[f->cat]);
    printf("%-8.8s ", f->svc);
    color_seq(stdout, CDEF);
    if (f->proto == P_TCP || f->proto == P_UDP) {
        char pa[8] = "", pb[8] = "";
        if (f->ap) snprintf(pa, sizeof pa, ":%d", f->ap);
        if (f->bp) snprintf(pb, sizeof pb, ":%d", f->bp);
        printf("%s%s %s %s%s  ", a, pa, rev ? "<-" : "->", b, pb);
    }
    else printf("%s %s %s  ", a, rev ? "<-" : "->", b);
    color_seq(stdout, bad ? T->bad : p->flags & PF_EVENT ? T->good : T->dim);
    printf("%s%s", s, p->flags & PF_RETR ? " (sent again)" : "");
    color_seq(stdout, T->dim);
    printf("  %s", fmt_bytes(p->len, sz, sizeof sz));
    color_seq(stdout, CDEF);
    putchar('\n');
}

static void json_time(i64 t) { printf("%lld.%06lld", (long long)(t / SEC), (long long)(t % SEC / 1000)); }

static void json_flow_part(const Flow *f)
{
    char x[96];
    printf(",\"id\":%u,\"proto\":", f->id);
    json_str(stdout, proto_name(f->proto));
    printf(",\"service\":");
    json_str(stdout, f->svc);
    printf(",\"from\":");
    json_str(stdout, addr_str(&f->a, x, sizeof x));
    if (f->ap) printf(",\"from_port\":%d", f->ap);
    printf(",\"to\":");
    json_str(stdout, addr_str(&f->b, x, sizeof x));
    if (f->bp) printf(",\"to_port\":%d", f->bp);
    if (f->name[0] || (f->hb && f->hb->name[0])) { printf(",\"to_name\":"); json_str(stdout, f->name[0] ? f->name : f->hb->name); }
    if (f->app[0]) { printf(",\"program\":"); json_str(stdout, f->app); if (f->pid) printf(",\"pid\":%d", f->pid); }
}

static void json_event(const Event *e)
{
    static const char *sv[] = { "info", "note", "warning", "alert" };
    if (e->flow && !filter_match(&filter, e->flow)) return;
    printf("{\"ts\":");
    json_time(e->t);
    printf(",\"type\":\"event\",\"level\":\"%s\",\"kind\":", sv[e->sev]);
    json_str(stdout, e->kind);
    printf(",\"text\":");
    json_str(stdout, e->text);
    if (e->flow) json_flow_part(e->flow);
    puts("}");
}

static void json_flow(Flow *f)
{
    f->json_done = true;
    if (!filter_match(&filter, f)) return;
    printf("{\"ts\":");
    json_time(f->t0);
    printf(",\"type\":\"conversation\"");
    json_flow_part(f);
    printf(",\"state\":");
    json_str(stdout, state_name[f->state]);
    printf(",\"seconds\":%.6f,\"packets_out\":%llu,\"packets_in\":%llu,\"bytes_out\":%llu,\"bytes_in\":%llu,\"resent\":%u", (double)(f->t1 - f->t0) / 1e9,
           (unsigned long long)f->pkts[0], (unsigned long long)f->pkts[1], (unsigned long long)f->bytes[0], (unsigned long long)f->bytes[1], f->retr);
    if (f->rtt) printf(",\"rtt_ms\":%.3f", (double)f->rtt / 1e6);
    if (f->tlsver) { printf(",\"tls\":"); json_str(stdout, tls_ver(f->tlsver)); }
    puts("}");
}

static void json_sweep(bool all)
{
    static i64 last;
    if (!all && S.t1 - last < 10 * SEC && S.t1 >= last) return;
    last = S.t1;
    for (int i = 0; i < S.nflows; i++) {
        Flow *f = S.flows[i];
        bool over = f->state >= ST_DONE ? S.t1 - f->t1 > 2 * SEC : f->proto != P_TCP && S.t1 - f->t1 > 60 * SEC;
        if (!f->json_done && (all || over)) json_flow(f);
    }
}

static void list_interfaces(void)
{
    Iface f[64];
    char d[40], b[24];
    int n = iface_list(f, LEN(f));
    iface_default(d, sizeof d);
    for (int i = 0; i < n; i++)
        printf("%c %-16s %-5s %-40s %s\n", strcmp(f[i].name, d) ? ' ' : '*', f[i].name, f[i].up ? "up" : "down", f[i].addr, fmt_bytes(f[i].bytes, b, sizeof b));
    puts("  any              all interfaces");
}

/* What all dc programs share, then the program's own file. */
static void load_config(const struct dk_config *shared)
{
    char path[400], name[64];
    if (shared->theme >= 0) theme_use(shared->theme);
    if (shared->ascii > 0) term_ascii = true;
    if (home_config(path, sizeof path) && dk_get(path, "theme", name, sizeof name) && theme_find(name) >= 0) theme_use(theme_find(name));
}

int main(int argc, char **argv)
{
    enum { O_THEMES = 1000, O_DEMO, O_COLORS, O_ASCII, O_NOMOUSE };
    static const struct option lo[] = {
        { "interface", 1, 0, 'i' }, { "read", 1, 0, 'r' }, { "write", 1, 0, 'w' }, { "print", 0, 0, 'p' }, { "json", 0, 0, 'j' },
        { "count", 1, 0, 'c' }, { "quiet", 0, 0, 'q' }, { "memory", 1, 0, 'm' }, { "theme", 1, 0, 't' }, { "themes", 0, 0, O_THEMES },
        { "list", 0, 0, 'l' }, { "demo", 0, 0, O_DEMO }, { "colors", 1, 0, O_COLORS }, { "ascii", 0, 0, O_ASCII },
        { "no-mouse", 0, 0, O_NOMOUSE }, { "help", 0, 0, 'h' }, { "version", 0, 0, 'V' }, { 0, 0, 0, 0 } };
    const char *iface = NULL, *file = NULL, *out = NULL, *theme = NULL;
    char words[512] = "", ifbuf[40], err[200];
    int mode = M_UI, c, colors = -1;
    bool no_mouse = false;
    struct dk_config shared;
    u64 count = 0, memory = 256;
    bool demo = false;

    while ((c = getopt_long(argc, argv, "i:r:w:pjc:qm:t:lhV", lo, NULL)) != -1) switch (c) {
        case 'i': iface = optarg; break;
        case 'r': file = optarg; break;
        case 'w': out = optarg; break;
        case 'p': mode = M_PRINT; break;
        case 'j': mode = M_JSON; break;
        case 'q': mode = M_QUIET; break;
        case 'c': case 'm': {
            char *end;
            unsigned long long v = strtoull(optarg, &end, 10);
            if (*end || !v || (c == 'm' && (v < 4 || v > 1000000))) die("not a usable number: %s", optarg);
            if (c == 'c') count = v; else memory = v;
            break;
        }
        case 't': theme = optarg; break;
        case O_THEMES:
            user_home();
            themes_load(&shared);
            for (int i = 0; i < nthemes; i++) puts(theme_get(i)->name);
            return 0;
        case 'l': list_interfaces(); return 0;
        case O_DEMO: demo = true; break;
        case O_COLORS: colors = !strncmp(optarg, "24", 2) ? 1 << 24 : atoi(optarg); break;
        case O_ASCII: term_ascii = true; break;
        case O_NOMOUSE: no_mouse = true; break;
        case 'h': fputs(HELP, stdout); return 0;
        case 'V': puts("dcprobe " VERSION); return 0;
        default: fputs("Try: dcprobe --help\n", stderr); return 2;
    }
    if (colors != -1 && colors != 0 && colors != 16 && colors != 256 && colors != 1 << 24) die("--colors is 0, 16, 256 or 24bit");
    for (; optind < argc; optind++) {
        if (!file && !iface && !demo && !access(argv[optind], R_OK)) { file = argv[optind]; continue; }
        if (!file && !words[0] && strstr(argv[optind], ".pcap")) die("%s: %s", argv[optind], strerror(errno));
        size_t l = strlen(words);
        snprintf(words + l, sizeof words - l, "%s%s", l ? " " : "", argv[optind]);
    }
    if (!filter_parse(words, &filter)) die("filter: %s", filter.err);
    if (file && (iface || demo)) die("choose one of a file, an interface and the demo");
    if (mode == M_QUIET && !out) die("--quiet needs --write FILE");
    if (mode == M_UI && (!isatty(1) || (!file && !isatty(0)))) mode = M_PRINT;

    signal(SIGPIPE, mode == M_UI ? SIG_IGN : SIG_DFL);
    struct sigaction sa = { .sa_handler = on_quit };
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    if (!locale_utf8()) term_ascii = true;
    term_colors = colors >= 0 ? colors : mode == M_UI || isatty(1) ? color_detect() : 0;
    Reader rd;
    Writer wr = { 0 };
    bool live = !file && !demo;
    if (live && !cap_start()) die("could not start the helper process");
    user_home();
    themes_load(&shared);                                   /* after the rights of root are gone */
    if (theme && theme_find(theme) < 0) die("there is no theme called %s, see --themes", theme);
    load_config(&shared);
    if (theme) theme_use(theme_find(theme));
    if (colors < 0 && term_colors && shared.color >= 0) term_colors = shared.color == 24 ? 1 << 24 : shared.color == 8 ? 256 : shared.color ? 16 : 0;
    term_mouse = !no_mouse && shared.mouse != 0;

    store_init((mode == M_UI ? memory : MIN(memory, 64)) << 20);
    if (live) {
        if (!iface) { iface_default(ifbuf, sizeof ifbuf); iface = ifbuf; }
        if (!cap_open(iface, err, sizeof err)) {
            fprintf(stderr, "dcprobe: %s.\n", err);
            if (strstr(err, "root")) fputs("\n  sudo dcprobe          watch the network\n  dcprobe --demo        try it with made-up traffic\n  dcprobe FILE.pcap     open a capture file\n", stderr);
            return 1;
        }
    }
    if (file && !reader_open(&rd, file)) die("%s", rd.err);
    if (out && !writer_open(&wr, out, false)) die(errno == EEXIST ? "%s exists already, choose another name" : "cannot write %s", out);

    if (mode == M_UI) {
        UiOpts o = { iface, file, words, demo, file ? &rd : NULL, out ? &wr : NULL };
        int rc = ui_run(&o);
        if (out && !writer_close(&wr)) { fprintf(stderr, "dcprobe: writing %s failed\n", out); rc = 1; }
        return rc;
    }

    /* Plain modes: no windows, packets are forgotten soon after they are shown. */
    bool tty = isatty(1);
    if (mode == M_JSON) { S.on_event = json_event; S.on_flow_end = json_flow; }
    if (mode == M_QUIET) fprintf(stderr, "Writing to %s, stop with Ctrl-C\n", out);
    i64 fast = demo && count ? now_real() : 0;              /* a wanted number of packets needs no waiting */
    if (demo) demo_start(now_real());
    u32 next = S.base;
    u64 seen = 0;
    int rc = 0;
    i64 flushed = 0;
    for (bool run = true; run;) {
        if (quit_signal) run = false;
        struct pollfd pf[2] = { { live ? cap_fd() : file ? rd.fd : -1, POLLIN, 0 }, { live ? owners_fd() : -1, POLLIN, 0 } };
        if (run && poll(pf, 2, fast ? 0 : demo ? 50 : 200) < 0 && errno != EINTR) break;
        if (live) {
            if (pf[1].revents) owners_read();
            cap_read(false);
            if (mode != M_QUIET) owners_tick();
        } else if (demo) demo_run(fast ? (fast += SEC) : now_real());
        else {
            int s = reader_step(&rd, 0);
            if (s < 0) { fflush(stdout); fprintf(stderr, "dcprobe: %s\n", rd.err); rc = 1; run = false; }
            if (s == 0) { store_end(); run = false; }
        }
        if (next < S.base) next = S.base;
        for (; next < S.base + S.n; next++) {
            Pkt *p = pkt_get(next);
            if (!filter_match(&filter, p->flow)) continue;
            if (count && seen >= count) { run = false; break; }
            seen++;
            if (out) writer_put(&wr, p);
            if (mode == M_PRINT) print_packet(p);
        }
        if (count && seen >= count) run = false;
        if (!file && now_mono() - flushed > SEC) {
            flushed = now_mono();
            if (!fast) store_tick(now_real());
            if (out) fflush(wr.f);
        }
        if (mode == M_JSON) json_sweep(false);
        if (tty || !file) fflush(stdout);
    }
    if (mode == M_JSON) json_sweep(true);
    if (live) cap_stats();
    if (S.drops) fprintf(stderr, "dcprobe: %llu packets were lost because the computer was too busy\n", (unsigned long long)S.drops);
    if (mode == M_QUIET) fprintf(stderr, "%llu packets written\n", (unsigned long long)wr.count);
    if (out && !writer_close(&wr)) { fprintf(stderr, "dcprobe: writing %s failed\n", out); rc = 1; }
    if (fflush(stdout)) rc = 1;
    return rc;
}
