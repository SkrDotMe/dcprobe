/* Made-up traffic, so that everything can be tried without root rights and
   without a network. The packets are real bytes and go through the same code
   as captured ones. Names and addresses are reserved for documentation. */
#define _GNU_SOURCE
#include "dcprobe.h"

typedef struct { i64 t; u8 *d; u16 len; const char *app; } Ev;
static Ev *q;
static int nq, capq;
static i64 next_session, next_agent;
static u64 rs = 0x9e3779b97f4a7c15ull;
static u16 port_no = 40000;

static const u8 ME[4] = { 192, 168, 1, 20 }, ROUTER[4] = { 192, 168, 1, 1 }, NAS[4] = { 192, 168, 1, 5 };
static const u8 MAC_ME[6] = { 0x02, 0, 0, 0, 0x10, 0x20 }, MAC_R[6] = { 0x02, 0, 0, 0, 0x10, 0x01 };

static u32 rnd(u32 n)
{
    rs ^= rs << 13;
    rs ^= rs >> 7;
    rs ^= rs << 17;
    return n ? (u32)(rs >> 20) % n : 0;
}

static void push(i64 t, const u8 *d, int len, const char *app)
{
    if (nq == capq) q = xrealloc(q, (size_t)(capq = capq ? capq * 2 : 256) * sizeof *q);
    int i = nq++;
    while (i && q[i - 1].t > t) { q[i] = q[i - 1]; i--; }
    q[i] = (Ev){ t, memcpy(xmalloc((size_t)len), d, (size_t)len), (u16)len, app };
}

static void p16(u8 *p, int v) { p[0] = (u8)(v >> 8); p[1] = (u8)v; }
static void p32(u8 *p, u32 v) { p16(p, (int)(v >> 16)); p16(p + 2, (int)(v & 0xffff)); }

static u32 sum(const u8 *p, int n, u32 s)
{
    for (int i = 0; i + 1 < n; i += 2) s += be16(p + i);
    if (n & 1) s += (u32)p[n - 1] << 8;
    return s;
}
static int fold(u32 s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return (int)(~s & 0xffff); }

/* Ethernet and IPv4 around a transport packet that starts at b + 34. */
static void ip_push(i64 t, u8 *b, int l4len, int proto, const u8 *src, const u8 *dst, int ttl, const char *app)
{
    static u16 ident;
    memcpy(b, dst == ME ? MAC_ME : MAC_R, 6);
    memcpy(b + 6, src == ME ? MAC_ME : MAC_R, 6);
    if ((dst[0] & 0xf0) == 0xe0) { static const u8 m[3] = { 1, 0, 0x5e }; memcpy(b, m, 3); memcpy(b + 3, dst + 1, 3); }
    p16(b + 12, 0x0800);
    u8 *ip = b + 14;
    memset(ip, 0, 20);
    ip[0] = 0x45;
    p16(ip + 2, 20 + l4len);
    p16(ip + 4, ++ident);
    ip[6] = 0x40;
    ip[8] = (u8)ttl;
    ip[9] = (u8)proto;
    memcpy(ip + 12, src, 4);
    memcpy(ip + 16, dst, 4);
    p16(ip + 10, fold(sum(ip, 20, 0)));
    int at = proto == P_TCP ? 16 : proto == P_UDP ? 6 : 2;
    p16(b + 34 + at, 0);
    p16(b + 34 + at, fold(sum(b + 34, l4len, proto == P_ICMP ? 0 : sum(ip + 12, 8, (u32)(proto + l4len)))));
    push(t, b, 34 + l4len, app);
}

typedef struct { u8 ip[4]; u16 cp, sp; u32 seq[2]; i64 t, rtt; const char *app; } Conn;

static void udp(i64 t, const u8 *src, int sp, const u8 *dst, int dp, const u8 *d, int n, const char *app)
{
    u8 b[1600];
    p16(b + 34, sp);
    p16(b + 36, dp);
    p16(b + 38, 8 + n);
    memcpy(b + 42, d, (size_t)n);
    ip_push(t, b, 8 + n, P_UDP, src, dst, src == ME ? 64 : 57, app);
}

static void tcp(Conn *c, int dir, int fl, const void *d, int n)
{
    u8 b[1600];
    u8 *h = b + 34;
    int hl = fl & TF_SYN ? 28 : 20;
    memset(h, 0, 28);
    p16(h, dir ? c->sp : c->cp);
    p16(h + 2, dir ? c->cp : c->sp);
    p32(h + 4, c->seq[dir]);
    if (fl & TF_ACK) p32(h + 8, c->seq[!dir]);
    h[12] = (u8)(hl / 4 << 4);
    h[13] = (u8)fl;
    p16(h + 14, 64240);
    if (fl & TF_SYN) { static const u8 o[8] = { 2, 4, 5, 0xb4, 1, 3, 3, 7 }; memcpy(h + 20, o, 8); }
    if (n) memcpy(h + hl, d, (size_t)n);
    ip_push(c->t, b, hl + n, P_TCP, dir ? c->ip : ME, dir ? ME : c->ip, dir ? 57 : 64, c->app);
    c->seq[dir] += (u32)n + !!(fl & (TF_SYN | TF_FIN));
}

static Conn conn(i64 t, const u8 *ip, int port, i64 rtt, const char *app)
{
    Conn c = { .cp = ++port_no < 40000 ? (port_no = 40000) : port_no, .sp = (u16)port, .seq = { rnd(0), rnd(1u << 30) }, .t = t, .rtt = rtt, .app = app };
    c.seq[0] = rnd(1u << 30);
    memcpy(c.ip, ip, 4);
    return c;
}

static void hand(Conn *c)
{
    tcp(c, 0, TF_SYN, NULL, 0);
    c->t += c->rtt;
    tcp(c, 1, TF_SYN | TF_ACK, NULL, 0);
    c->t += 60000;
    tcp(c, 0, TF_ACK, NULL, 0);
}

static void bye(Conn *c)
{
    tcp(c, 0, TF_FIN | TF_ACK, NULL, 0);
    c->t += c->rtt;
    tcp(c, 1, TF_FIN | TF_ACK, NULL, 0);
    c->t += 50000;
    tcp(c, 0, TF_ACK, NULL, 0);
}

/* Sends n encrypted bytes, with a lost packet now and then. */
static void bulk(Conn *c, int dir, int n, int loss, i64 pace)
{
    u8 d[1400];
    bool first = true;
    for (int k = 0; n > 0; k++) {
        int l = MIN(n, (int)sizeof d);
        for (int i = 0; i < l; i++) d[i] = (u8)rnd(256);
        d[0] = 23; d[1] = 3; d[2] = 3;
        p16(d + 3, l - 5);
        if (l < 6) break;
        tcp(c, dir, TF_ACK | (first ? TF_PSH : 0), d, l);
        if (loss && (int)rnd(100) < loss) {
            c->t += c->rtt;
            c->seq[dir] -= (u32)l;
            tcp(c, dir, TF_ACK, d, l);
        }
        c->t += pace / 2 + rnd((u32)pace);
        if (k % 3 == 2) tcp(c, !dir, TF_ACK, NULL, 0);
        n -= l;
        first = false;
    }
}

static int hello(u8 *o, const char *sni, int ver, const char *alpn)
{
    int l = (int)strlen(sni), a = (int)strlen(alpn), n = 4;
    p16(o + n, 0x0303); n += 2;
    for (int i = 0; i < 32; i++) o[n++] = (u8)rnd(256);
    o[n++] = 0;
    p16(o + n, 4); p16(o + n + 2, 0x1301); p16(o + n + 4, 0xc02f); n += 6;
    o[n++] = 1; o[n++] = 0;
    int ext = n;
    n += 2;
    p16(o + n, 0); p16(o + n + 2, l + 5); p16(o + n + 4, l + 3); o[n + 6] = 0; p16(o + n + 7, l); memcpy(o + n + 9, sni, (size_t)l); n += 9 + l;
    p16(o + n, 16); p16(o + n + 2, a + 3); p16(o + n + 4, a + 1); o[n + 6] = (u8)a; memcpy(o + n + 7, alpn, (size_t)a); n += 7 + a;
    p16(o + n, 43); p16(o + n + 2, 3); o[n + 4] = 2; p16(o + n + 5, ver); n += 7;
    p16(o + ext, n - ext - 2);
    o[0] = 1; o[1] = 0; p16(o + 2, n - 4);
    return n;
}

static void tls_open(Conn *c, const char *sni, int ver)
{
    u8 b[600];
    hand(c);
    int n = hello(b + 5, sni, ver, "h2");
    b[0] = 22; p16(b + 1, 0x0301); p16(b + 3, n);
    c->t += 300000;
    tcp(c, 0, TF_ACK | TF_PSH, b, n + 5);
    c->t += c->rtt;
    u8 *o = b + 5;
    memset(o, 7, 38);
    o[0] = 2; o[1] = 0;
    p16(o + 4, MIN(ver, 0x0303));
    n = 38;
    o[n++] = 0;
    p16(o + n, ver == 0x0304 ? 0x1301 : 0xc02f); n += 2;
    o[n++] = 0;
    if (ver == 0x0304) { p16(o + n, 6); p16(o + n + 2, 43); p16(o + n + 4, 2); p16(o + n + 6, ver); n += 8; }
    p16(o + 2, n - 4);
    p16(b + 3, n);
    tcp(c, 1, TF_ACK | TF_PSH, b, n + 5);
    c->t += 200000;
}

static int dns_q(u8 *o, const char *name, int type, int id, int flags)
{
    int n = 12;
    memset(o, 0, 12);
    p16(o, id); p16(o + 2, flags); p16(o + 4, 1);
    while (*name) {
        int l = (int)strcspn(name, ".");
        o[n++] = (u8)l;
        memcpy(o + n, name, (size_t)l);
        n += l;
        name += l + (name[l] == '.');
    }
    o[n++] = 0;
    p16(o + n, type); p16(o + n + 2, 1);
    return n + 4;
}

/* A name lookup; returns the time of the reply. */
static i64 lookup(i64 t, const char *name, const u8 *ip, int rcode, i64 took, const char *app)
{
    u8 b[400];
    int id = (int)rnd(65536), cp = 30000 + (int)rnd(9000), n = dns_q(b, name, 1, id, 0x0100);
    udp(t, ME, cp, ROUTER, 53, b, n, app);
    if (took < 0) return t;
    p16(b + 2, 0x8180 | rcode);
    if (ip) {
        p16(b + 6, 1);
        p16(b + n, 0xc00c); p16(b + n + 2, 1); p16(b + n + 4, 1); p32(b + n + 6, 300); p16(b + n + 10, 4);
        memcpy(b + n + 12, ip, 4);
        n += 16;
    }
    udp(t + took, ROUTER, 53, ME, cp, b, n, app);
    return t + took;
}

static const struct { const char *name; u8 ip[4]; const char *app; int rtt; } sites[] = {
    { "www.example.com", { 203, 0, 113, 10 }, "firefox", 18 }, { "news.example.org", { 203, 0, 113, 24 }, "firefox", 31 },
    { "cdn.example.net", { 198, 51, 100, 7 }, "firefox", 9 }, { "api.weather.example", { 198, 51, 100, 40 }, "weather-applet", 44 },
    { "updates.distro.example", { 192, 0, 2, 80 }, "apt", 26 }, { "chat.example.org", { 203, 0, 113, 99 }, "chat-client", 52 },
    { "git.example.dev", { 192, 0, 2, 18 }, "git", 22 }, { "music.example.fm", { 198, 51, 100, 150 }, "player", 35 },
};

static void web(i64 t, int i)
{
    u8 b[600];
    (void)b;
    t = lookup(t, sites[i].name, sites[i].ip, 0, (6 + rnd(30)) * MSEC, NULL) + 400000;
    Conn c = conn(t, sites[i].ip, 443, sites[i].rtt * MSEC + rnd(2000000), sites[i].app);
    tls_open(&c, sites[i].name, rnd(4) ? 0x0304 : 0x0303);
    for (int k = 1 + (int)rnd(4); k; k--) {
        bulk(&c, 0, 200 + (int)rnd(700), 0, 100000);
        c.t += c.rtt;
        bulk(&c, 1, 3000 + (int)rnd(i == 4 ? 900000 : 90000), 0, i == 4 ? 900000 : 400000);
        c.t += rnd(900) * MSEC;
    }
    bye(&c);
}

static void quic(i64 t)
{
    static const u8 ip[4] = { 203, 0, 113, 200 };
    u8 b[1300], m[1200], mask[16];
    QuicKeys k;
    t = lookup(t, "video.example.com", ip, 0, 12 * MSEC, NULL) + 300000;
    int cp = 50000 + (int)rnd(9000);
    memset(m, 0, sizeof m);
    int n = hello(m + 4, "video.example.com", 0x0304, "h3");
    m[0] = 6; m[1] = 0; p16(m + 2, 0x4000 | n);
    b[0] = 0xc3;
    p32(b + 1, 1);
    b[5] = 8;
    for (int i = 0; i < 8; i++) b[6 + i] = (u8)rnd(256);
    b[14] = 0; b[15] = 0;
    int body = 1162;
    p16(b + 16, 0x4000 | (4 + body + 16));
    p32(b + 18, 0);
    quic_keys(1, b + 6, 8, &k);
    quic_crypt(&k, 0, m, body);
    memcpy(b + 22, m, (size_t)body);
    memset(b + 22 + body, 0x5a, 16);
    aes128(k.hp, b + 22, mask);
    b[0] ^= mask[0] & 15;
    for (int i = 0; i < 4; i++) b[18 + i] ^= mask[1 + i];
    udp(t, ME, cp, ip, 443, b, 22 + body + 16, "firefox");
    t += 14 * MSEC;
    for (int i = 60 + (int)rnd(400); i; i--) {
        u8 d[1250];
        for (int x = 0; x < LEN(d); x++) d[x] = (u8)rnd(256);
        d[0] = 0x43;
        bool up = i % 9 == 0;
        udp(t, up ? ME : ip, up ? cp : 443, up ? ip : ME, up ? 443 : cp, d, up ? 60 : LEN(d), "firefox");
        t += 2 * MSEC + rnd(9000000);
    }
}

static void http(i64 t, int code)
{
    static const u8 ip[4] = { 192, 0, 2, 33 };
    char s[600];
    t = lookup(t, "old.example.net", ip, 0, 20 * MSEC, NULL) + 300000;
    Conn c = conn(t, ip, 80, 40 * MSEC, "curl");
    hand(&c);
    int n = snprintf(s, sizeof s, "GET %s HTTP/1.1\r\nHost: old.example.net\r\nUser-Agent: curl/8\r\nAccept: */*\r\n%s\r\n", code == 200 ? "/index.html" : "/missing",
                     code == 401 ? "Authorization: Basic ZGVtbzpkZW1v\r\n" : "");
    tcp(&c, 0, TF_ACK | TF_PSH, s, n);
    c.t += c.rtt + 5 * MSEC;
    n = snprintf(s, sizeof s, "HTTP/1.1 %d %s\r\nServer: demo\r\nContent-Type: text/html\r\nContent-Length: 58\r\n\r\n<html><body><h1>Hello from the demo!</h1></body></html>\r\n \n", code,
                 code == 200 ? "OK" : code == 404 ? "Not Found" : "Unauthorized");
    tcp(&c, 1, TF_ACK | TF_PSH, s, n);
    c.t += 100000;
    tcp(&c, 0, TF_ACK, NULL, 0);
    c.t += MSEC;
    bye(&c);
}

static void ftp(i64 t)
{
    static const char *talk[] = { "220 nas FTP ready\r\n", "USER demo\r\n", "331 Password required\r\n", "PASS not-a-real-one\r\n", "230 Logged in\r\n", "QUIT\r\n", "221 Bye\r\n" };
    Conn c = conn(t, NAS, 21, 800000, "backup.sh");
    hand(&c);
    for (int i = 0; i < LEN(talk); i++) { c.t += (3 + rnd(40)) * MSEC; tcp(&c, i % 2 == 0, TF_ACK | TF_PSH, talk[i], (int)strlen(talk[i])); }
    bye(&c);
}

static void ssh(i64 t)
{
    static const u8 ip[4] = { 192, 0, 2, 22 };
    Conn c = conn(t, ip, 22, 28 * MSEC, "ssh");
    hand(&c);
    c.t += c.rtt;
    tcp(&c, 1, TF_ACK | TF_PSH, "SSH-2.0-OpenSSH_9.9\r\n", 21);
    tcp(&c, 0, TF_ACK | TF_PSH, "SSH-2.0-OpenSSH_9.9\r\n", 21);
    for (int i = 0; i < 60; i++) {
        c.t += (50 + rnd(700)) * MSEC;
        bulk(&c, 0, 36 + (int)rnd(40), 0, 1000);
        c.t += c.rtt;
        bulk(&c, 1, 60 + (int)rnd(900), 0, 1000);
    }
}

static void lossy(i64 t)
{
    static const u8 ip[4] = { 198, 51, 100, 77 };
    t = lookup(t, "mirror.example.net", ip, 0, 640 * MSEC, NULL) + 300000;
    Conn c = conn(t, ip, 443, 180 * MSEC, "wget");
    tls_open(&c, "mirror.example.net", 0x0303);
    bulk(&c, 1, 600000, 9, 6000000);
    bye(&c);
}

static void dead(i64 t, bool refused)
{
    static const u8 gone[4] = { 192, 168, 1, 66 };
    Conn c = conn(t, refused ? NAS : gone, refused ? 8080 : 445, 700000, refused ? "firefox" : "file-manager");
    for (int i = 0; i < (refused ? 1 : 3); i++) {
        tcp(&c, 0, TF_SYN, NULL, 0);
        c.seq[0]--;
        if (refused) { c.t += c.rtt; c.seq[0]++; c.seq[1] = 0; tcp(&c, 1, TF_RST | TF_ACK, NULL, 0); }
        else c.t += (i + 1) * SEC;
    }
}

static void ping(i64 t)
{
    static const u8 ip[4] = { 203, 0, 113, 1 };
    for (int i = 1; i <= 4; i++) {
        u8 b[120];
        for (int k = 0; k < 64; k++) b[34 + k] = (u8)k;
        b[34] = 8; b[35] = 0; p16(b + 38, 77); p16(b + 40, i);
        ip_push(t, b, 64, P_ICMP, ME, ip, 64, NULL);
        b[34] = 0;
        ip_push(t + 21 * MSEC + rnd(3000000), b, 64, P_ICMP, ip, ME, 55, NULL);
        t += SEC;
    }
}

static void arp(i64 t)
{
    u8 b[42] = { 0 };
    memset(b, 255, 6);
    memcpy(b + 6, MAC_ME, 6);
    p16(b + 12, 0x0806); p16(b + 14, 1); p16(b + 16, 0x0800); b[18] = 6; b[19] = 4; p16(b + 20, 1);
    memcpy(b + 22, MAC_ME, 6); memcpy(b + 28, ME, 4); memcpy(b + 38, ROUTER, 4);
    push(t, b, 42, NULL);
    memcpy(b, MAC_ME, 6); memcpy(b + 6, MAC_R, 6);
    p16(b + 20, 2);
    memcpy(b + 22, MAC_R, 6); memcpy(b + 28, ROUTER, 4); memcpy(b + 32, MAC_ME, 6); memcpy(b + 38, ME, 4);
    push(t + 400000, b, 42, NULL);
}

static void scan(i64 t)
{
    static const u8 who[4] = { 192, 168, 1, 77 };
    for (int p = 20; p < 60; p++) {
        u8 b[80];
        for (int rst = 0; rst < 2; rst++) {
            memset(b + 34, 0, 20);
            p16(b + 34, rst ? p : 55555); p16(b + 36, rst ? 55555 : p);
            p32(b + 38, rst ? 0 : 1000); p32(b + 42, rst ? 1001 : 0);
            b[46] = 0x50; b[47] = rst ? TF_RST | TF_ACK : TF_SYN; p16(b + 48, 1024);
            ip_push(t + rst * 90000, b, 20, P_TCP, rst ? ME : who, rst ? who : ME, 64, NULL);
        }
        t += 30 * MSEC;
    }
}

static void mdns(i64 t)
{
    static const u8 g[4] = { 224, 0, 0, 251 };
    u8 b[200];
    int n = dns_q(b, "_ipp._tcp.local", 12, 0, 0);
    udp(t, ME, 5353, g, 5353, b, n, NULL);
}

/* A program that reports to its maker, every eight seconds to save your time. */
static void agent(i64 t)
{
    static const u8 ip[4] = { 192, 0, 2, 61 };
    Conn c = conn(t, ip, 443, 24 * MSEC, "sync-agent");
    tls_open(&c, "status.example.net", 0x0304);
    bulk(&c, 0, 400, 0, 100000);
    c.t += c.rtt;
    bulk(&c, 1, 150, 0, 100000);
    bye(&c);
}

static void session(i64 t)
{
    static int k;
    static const u8 script[] = { 0, 1, 2, 3, 0, 4, 0, 5, 6, 0, 7, 8, 0, 9, 2, 0, 10, 0, 11, 12, 0, 13, 0, 14 };
    switch (script[k++ % LEN(script)]) {
    case 0: web(t, (int)rnd(LEN(sites))); break;
    case 1: arp(t); break;
    case 2: quic(t); break;
    case 3: ssh(t); break;
    case 4: http(t, 200); break;
    case 5: dead(t, true); break;
    case 6: ping(t); break;
    case 7: lookup(t, "printer.ofice.example", NULL, 3, 15 * MSEC, NULL); break;
    case 8: lossy(t); break;
    case 9: ftp(t); break;
    case 10: dead(t, false); break;
    case 11: http(t, 404); break;
    case 12: mdns(t); break;
    case 13: http(t, 401); break;
    case 14: scan(t); break;
    }
}

void demo_start(i64 from)
{
    S.live = true;
    S.mine[0] = addr_make(4, ME);
    S.nmine = 1;
    next_session = from;
    next_agent = from + SEC;
}

void demo_run(i64 until)
{
    for (; next_agent <= until; next_agent += 8 * SEC) agent(next_agent);
    while (next_session <= until) {
        session(next_session);
        next_session += (400 + rnd(1700)) * MSEC;
    }
    int i = 0;
    for (; i < nq && q[i].t <= until; i++) {
        Pkt *p = ingest(q[i].t, q[i].d, q[i].len, q[i].len, L_ETH);
        if (q[i].app && !p->flow->app[0] && p->flow->ap) flow_set_app(p->flow, q[i].app, 0);
        free(q[i].d);
    }
    memmove(q, q + i, (size_t)(nq - i) * sizeof *q);
    nq -= i;
}
