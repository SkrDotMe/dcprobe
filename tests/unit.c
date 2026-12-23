/* Known answers for the crypto and the parsers, and a small fuzzer. */
#include "dcprobe.h"

volatile int quit_signal;
static int bad, checks;
#define OK(c) do { checks++; if (!(c)) { bad++; printf("FAILED line %d: %s\n", __LINE__, #c); } } while (0)

static void unhex(const char *s, u8 *o) { unsigned v; while (*s && sscanf(s, "%2x", &v) == 1) { *o++ = (u8)v; s += 2; } }

static void crypto(void)
{
    u8 a[64], b[64], out[64];
    sha256((const u8 *)"abc", 3, out);
    unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", a);
    OK(!memcmp(out, a, 32));
    sha256((const u8 *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);
    unhex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", a);
    OK(!memcmp(out, a, 32));
    unhex("000102030405060708090a0b0c0d0e0f", a);           /* FIPS 197 */
    unhex("00112233445566778899aabbccddeeff", b);
    aes128(a, b, out);
    unhex("69c4e0d86a7b0430d8cdb78070b4c55a", a);
    OK(!memcmp(out, a, 16));
    QuicKeys k;                                             /* RFC 9001, appendix A */
    unhex("8394c8f03e515708", a);
    OK(quic_keys(1, a, 8, &k));
    unhex("1f369613dd76d5467730efcbe3b1a22d", a); OK(!memcmp(k.key, a, 16));
    unhex("fa044b2f42a3fd3b46fb255c", a); OK(!memcmp(k.iv, a, 12));
    unhex("9f50449e04a0e810283a1e9933adedd2", a); OK(!memcmp(k.hp, a, 16));
    unhex("d1b1c98dd7689fb8ec11d242b123dc9b", b);
    aes128(k.hp, b, out);
    unhex("437b9aec36", a); OK(!memcmp(out, a, 5));
}

static void filters(void)
{
    Filter f;
    Flow x = { .proto = P_TCP, .svc = "HTTPS", .bp = 443, .ap = 50000, .la = true, .encrypted = true, .state = ST_OPEN };
    u8 a[4] = { 10, 1, 2, 3 }, b[4] = { 93, 184, 216, 34 };
    x.a = addr_make(4, a); x.b = addr_make(4, b);
    strcpy(x.name, "www.github.com"); strcpy(x.app, "firefox");
    x.bytes[1] = 2000000;
#define M(s) (filter_parse(s, &f) && filter_match(&f, &x))
    OK(M("")); OK(M("github")); OK(M("GITHUB firefox")); OK(!M("github curl")); OK(M("dns|https")); OK(!M("!https")); OK(M("!dns"));
    OK(M("port:443")); OK(!M("port:80")); OK(M("port>1000")); OK(M("host:10.0.0.0/8")); OK(!M("host:11.0.0.0/8")); OK(M("93.184.216.34"));
    OK(M("bytes>1M")); OK(!M("bytes>3M")); OK(M("is:open is:out is:encrypted")); OK(!M("is:failed")); OK(M("app:fire")); OK(M("443")); OK(M("web"));
    OK(!filter_parse("port:abc", &f)); OK(!filter_parse("is:banana", &f));
}

static void format(void)
{
    char s[64];
    OK(!strcmp(fmt_bytes(999, s, sizeof s), "999 B")); OK(!strcmp(fmt_bytes(1000, s, sizeof s), "1.0 kB")); OK(!strcmp(fmt_bytes(999600, s, sizeof s), "1.0 MB"));
    OK(!strcmp(fmt_dur(23 * MSEC, s, sizeof s), "23 ms")); OK(!strcmp(fmt_dur(75 * SEC, s, sizeof s), "1m15s")); OK(!strcmp(fmt_count(1234567, s, sizeof s), "1 234 567"));
}

static u32 seed = 12345;
static void sites(void)
{
    static const char *t[][2] = {
        { "www.Example.com", "example.com" }, { "example.com.", "example.com" }, { "a.b.example.co.uk", "example.co.uk" }, { "example.co.uk", "example.co.uk" },
        { "me.github.io", "me.github.io" }, { "x.me.github.io", "me.github.io" }, { "nas", "nas" }, { "", "" }, { "...", "" }, { "a\tb.c", "a_b.c" }, { ".com", ".com" },
    };
    char s[64];
    for (int i = 0; i < LEN(t); i++) {
        known_site(t[i][0], s, sizeof s);
        if (strcmp(s, t[i][1])) printf("site %s: %s\n", t[i][0], s);
        OK(!strcmp(s, t[i][1]));
    }
}

static void guides(void)
{
    Doc d = { 0 };
    Flow f;
    char c[300];
    for (int port = 1; port < 65536; port++)                /* every service has an explanation */
        for (int proto = P_TCP; proto <= P_UDP; proto += P_UDP - P_TCP) {
            const char *s = port_service(proto, port, NULL);
            if (s && !guide_word(&d, s)) { printf("no explanation for %s\n", s); OK(!"service"); }
        }
    for (int i = ST_NONE; i < NSTATE; i++) OK(guide_word(&d, state_name[i]));
    OK(!guide_word(&d, "nosuchword") && !guide_word(&d, ""));
    doc_clear(&d);

    /* Names in commands come from the network. */
    memset(&f, 0, sizeof f);
    f.b = addr_make(4, (const u8 *)"\300\000\002\001");
    f.bp = 443;
    snprintf(f.name, sizeof f.name, "www.example.com");
    OK(command_for("nc -vz %h %p", &f, NULL, c, sizeof c) && !strcmp(c, "nc -vz www.example.com 443"));
    static const char *evil[] = { "a;reboot", "$(reboot)", "`id`", "-oProxyCommand=x", "a b", "a'b", "a|b", "a/../b" };
    for (int i = 0; i < LEN(evil); i++) {
        snprintf(f.name, sizeof f.name, "%s", evil[i]);
        OK(command_for("curl https://%u/", &f, NULL, c, sizeof c) && !strcmp(c, "curl https://192.0.2.1/"));
        snprintf(f.app, sizeof f.app, "%s", evil[i]);
        OK(!command_for("pgrep -a %a", &f, NULL, c, sizeof c));
        char t[80];
        snprintf(t, sizeof t, "No such name: %s", evil[i]);
        if (strcmp(evil[i], "a b")) OK(!command_for("getent hosts %n", &f, t, c, sizeof c));
    }
    OK(command_for("getent hosts %n", &f, "Slow name lookup: a.test (640 ms)", c, sizeof c) && !strcmp(c, "getent hosts a.test"));
    OK(!command_for("ps -fp %d", &f, NULL, c, sizeof c) && !command_for("ping %h", NULL, NULL, c, sizeof c));

    event_ident("dns", "Slow name lookup: a.test (640 ms)", c, sizeof c); OK(!strcmp(c, "dns\tSlow name lookup: a.test"));
    event_ident("repeat", "x connects to y again and again (every 8.0 s)", c, sizeof c); OK(!strcmp(c, "repeat\tx connects to y again and again"));
    event_ident("password", "Password sent to a (FTP)", c, sizeof c); OK(!strcmp(c, "password\tPassword sent to a (FTP)"));
    event_ident("x", "(5)", c, sizeof c); OK(!strcmp(c, "x\t(5)"));
    free(d.l);
}

static u32 rnd(u32 n) { seed = seed * 1664525 + 1013904223; return (seed >> 8) % n; }

/* Damages real packets in every way and lets the sanitizers watch. */
static void fuzz(void)
{
    static Tree t;
    static u8 d[2000];
    Story st = { 0 };
    store_init(8 << 20);
    demo_start(1700000000 * SEC);
    demo_run(1700000060 * SEC);
    int n = (int)S.n, m = 0;
    OK(S.total > 500);
    OK(S.nflows > 10);
    u8 *copy[600];
    u32 len[600];
    for (int i = 0; i < n && m < 600; i++) {
        const Pkt *p = pkt_get(S.base + (u32)i);
        Info in;
        pkt_info(p, &in);
        if (in.paylen > 0 && !strncmp(p->flow->svc, "HTTPS", 5) && rnd(50)) continue;
        copy[m] = xmalloc(p->cap);
        memcpy(copy[m], p->data, p->cap);
        len[m++] = p->cap;
    }
    i64 when = S.t1;
    static const u16 links[] = { L_ETH, L_ETH, L_ETH, L_ETH, L_RAW, L_SLL, L_SLL2, L_NULL, 999 };
    for (int r = 0; r < 100000; r++) {
        int k = (int)rnd((u32)m);
        u32 l = len[k], cut = rnd(4) ? l : rnd(l + 1);
        memcpy(d, copy[k], l);
        for (u32 c = rnd(6); c; c--) d[rnd(3) ? rnd(MIN(l, 120)) : rnd(l)] = rnd(3) ? (u8)rnd(256) : 255;
        u8 *exact = malloc(cut ? cut : 1);                  /* so that one byte too far is noticed */
        memcpy(exact, d, cut);
        u16 link = links[rnd(LEN(links))];
        tree_build(exact, cut, l, link, &t);
        for (int i = 0; i < t.n; i++) if (t.f[i].off < 0 || t.f[i].off + t.f[i].len > (int)cut) { OK(!"a field outside the packet"); r = 1 << 30; break; }
        when += rnd(100) * MSEC;
        Pkt *p = ingest(when, exact, cut, l, link);
        Info in;
        char s[128];
        pkt_info(p, &in);
        summary(p->data, &in, p->flow->svc, s, sizeof s);
        if (r % 500 == 0) {
            Stream x;
            story_update(&st, p->flow);
            Doc doc = { 0 };
            guide_flow(&doc, p->flow, NULL);
            for (int i = 0; i < t.n; i++) guide_field(&doc, t.f[i].text, t.f[0].text);
            for (int i = 0; i < st.n && i < 50; i++) guide_packet(&doc, st.s[i].text, p->flow);
            for (int i = MAX(0, S.nev - 20); i < S.nev; i++) guide_event(&doc, &S.ev[i], true);
            doc_clear(&doc);
            free(doc.l);
            stream_build(p->flow, &x, 1 << 20);
            stream_free(&x);
        }
        free(exact);
    }
    OK(S.mem <= (9 << 20));
    store_clear();
    for (int i = 0; i < m; i++) free(copy[i]);
    free(st.s);
}

int main(int argc, char **argv)
{
    if (argc > 2) { seed = (u32)atoi(argv[2]) * 7919; fuzz(); }
    else { crypto(); filters(); format(); sites(); guides(); }
    printf("%d checks, %d failed\n", checks, bad);
    return bad != 0;
}
