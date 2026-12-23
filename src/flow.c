/* Packets become conversations here, and conversations tell what happened. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <strings.h>

Store S;
const char *state_name[NSTATE] = { "active", "opening", "open", "finished", "cut", "refused", "no answer" };

#define CHUNK (1 << 20)
#define MAX_FLOWS 50000
#define MAX_EVENTS 20000
#define PRE_MAX 16384
#define QUIC_MAX 8192
#define NBUCKET 16384

typedef struct Chunk { struct Chunk *next; u32 used, last; u8 d[]; } Chunk;
static Chunk *chead, *ctail;
static Flow *ftab[NBUCKET];
static Host *htab[4096];
static int nhosts;
static u32 next_flow_id;
static Flow **opening;
static int nopening, capopening;

typedef struct { Flow *f; i64 t; u32 pkt; u16 id, port, type; char q[128]; } Ask;
static Ask asks[256];

/* What a finding means, whether it matters, and what to try. See command_for. */
static const Advice
    W_REFUSED = { "The other computer answered at once, but nothing is listening on that port.",
        "The network works. The service is stopped, or the port is wrong. What needed the service does not work until it is back.",
        "Check that the service is running on the computer that refused.", { "R:nc -vz %h %p", "L:ss -ltnp 'sport = :%p'", "L:systemctl --failed" } },
    W_NOANSWER = { "The opening packet got no reply at all, not even a no.",
        "The computer may be off, the address may be wrong, or a firewall drops the traffic silently. The program probably hung for a while because of this.",
        "See whether the computer answers to anything else. If it does, suspect a firewall.", { "R:ping -c 3 %h", "R:nc -vz -w 3 %h %p", "L:sudo nft list ruleset" } },
    W_CUT = { "One side ended the connection abruptly instead of saying goodbye.",
        "Common when a program is closed or a service restarts, and then harmless. If it repeats, look at the server or a firewall between.",
        "If a program complained at the same time, look at the log of the server.", { "R:nc -vz %h %p", "L:journalctl --since -15min -p warning" } },
    W_PASS = { "A password was sent so that anyone on the way can read it. dcprobe does not show the password here.",
        "In your own home network the risk is small. In a cafe, at work or on the internet, consider the password stolen.",
        "Change the password, and use the encrypted version of the service: HTTPS, SFTP or IMAPS.", { NULL } },
    W_PLAIN = { "This web traffic is not encrypted. Everybody on the way can read and change it.",
        "Fine for something public that you only read. Never log in or download programs like this.",
        "Try whether the server has an encrypted version.", { "curl -sI https://%u/" } },
    W_OLDTLS = { "The connection uses a version of TLS from before 1.2. Those have known weaknesses, and most programs refuse them.",
        "Usually an old device or a server that nobody has updated. The content is still hidden from casual eyes, but not from a skilled attacker.",
        "Update the older side. This tells whether the server knows a newer version:", { "openssl s_client -connect %u:%p -tls1_2 </dev/null" } },
    W_NXDOMAIN = { "The name server says that this name does not exist.",
        "Usually a typing error, an old setting, or a name that an ad blocker blocks. The network itself works.",
        "If the name looks right, ask for it yourself. If it looks strange, find out which program wants it.", { "getent hosts %n", "resolvectl query %n" } },
    W_DNSFAIL = { "The name server could not find out the answer.",
        "The problem is in the name server or in the domain, not in the program that asked. If only one name fails, the owner of the name has the problem.",
        "Try another name. If that fails too, change the name server for a while.", { "resolvectl query %n", "resolvectl status" } },
    W_DNSLOST = { "The question got no reply in five seconds.",
        "Programs seem to hang when this happens, because they cannot begin before they know the address. One lost question now and then is normal.",
        "If it repeats, check that the name server can be reached.", { "ping -c 3 %h", "resolvectl status" } },
    W_DNSSLOW = { "A name lookup took more than half a second.",
        "Every new connection waits for the name server first, so a slow one makes everything feel slow. A single slow answer is normal, because the name server had to ask others.",
        "If most lookups are slow, try another name server.", { "resolvectl statistics", "ping -c 5 %h" } },
    W_LOSSY = { "Many packets had to be sent again, because they did not arrive.",
        "Weak Wi-Fi, a full link or a bad cable loses packets. Downloads are slow and calls stutter.",
        "First compare with your own router. If that loses packets too, the problem is in your home network; if not, further away.", { "ping -c 50 -i 0.2 %h", "ip route show default", "ip -s link" } },
    W_STALL = { "The receiver asked the sender to wait, because the program does not read fast enough.",
        "The network is not the bottleneck. A busy program, a slow disk or a paused video does this, and it is often harmless.",
        "If something feels slow, look at what the receiving computer is doing.", { "top" } },
    W_SCAN = { "One computer tries many ports of another in a short time. That is how somebody looks for open services.",
        "Fine if you or your security software started it. From the internet it happens to everybody all the time. From inside your own network, find out which device it is.",
        "Look at what is open on this computer, and close what you do not need.", { "ss -ltnp", "ip neigh" } },
    W_ARP = { "This address has moved to another network card.",
        "Normal after changing a device or a router. If it goes back and forth, two devices have the same address, or somebody is redirecting the traffic.",
        "See which device has the address now. The address of the card is on a sticker on most devices.", { "ip neigh" } },
    W_HTTPERR = { "The web server answered with an error.",
        "4xx means that the request was wrong: 401 needs a login, 403 is forbidden, 404 does not exist. 5xx means that the server failed. The network works in both cases.",
        "See what the server answers to you.", { "curl -sI http://%u/" } },
    W_ICMP = { "A computer or a router on the way reports that a packet could not be delivered.",
        "Now and then it is normal. If a program does not work at the same time, this is probably the reason.",
        "See which way the packets go.", { "ip route", "ping -c 3 %h" } },
    W_TLSALERT = { "The encryption could not be agreed on, so the connection failed.",
        "Typical reasons are a certificate that has expired or is not trusted, a wrong clock, or no common version.",
        "Check the date of this computer first, then the certificate of the server.", { "date", "openssl s_client -connect %u:%p -servername %h </dev/null" } },
    W_DNS = { "Before a program can connect, it asks a name server for the address behind the name.",
        NULL,
        NULL, { NULL } },
    W_TLS = { "The connection is encrypted. The name of the server is still visible, the content is not.",
        NULL,
        NULL, { NULL } },
    W_HTTP = { "A web request without encryption. The path and the content are readable in the packets.",
        NULL,
        NULL, { NULL } },
    W_TCP = { "A new connection was accepted by the other side.",
        NULL,
        NULL, { NULL } };

void store_init(u64 memlimit)
{
    memset(&S, 0, sizeof S);
    S.memlimit = memlimit;
    S.ringcap = 1 << 12;
    S.ring = xmalloc(S.ringcap * sizeof *S.ring);
    S.base = 1;
    S.tl = xmalloc(TL_N * sizeof *S.tl);
}

static void flow_free(Flow *f)
{
    free(f->pre[0]);
    free(f->pre[1]);
    free(f->qbuf);
    free(f->qhave);
    free(f);
}

/* Forgets all traffic but keeps the settings. */
void store_clear(void)
{
    for (int i = 0; i < S.nflows; i++) flow_free(S.flows[i]);
    for (int i = 0; i < S.nev; i++) free(S.ev[i].text);
    while (chead) { Chunk *n = chead->next; free(chead); chead = n; }
    ctail = NULL;
    for (int i = 0; i < LEN(htab); i++)
        while (htab[i]) { Host *n = htab[i]->next; free(htab[i]); htab[i] = n; }
    memset(ftab, 0, sizeof ftab);
    memset(asks, 0, sizeof asks);
    nopening = nhosts = 0;
    S.nflows = S.nev = 0;
    S.base += S.n;
    S.n = 0;
    S.findings = S.evdropped = 0;
    S.mem = S.bytes = S.total = S.drops = 0;
    S.t0 = S.t1 = S.tl0 = S.tlw = 0;
    S.tln = 0;
    memset(S.tl, 0, TL_N * sizeof *S.tl);
    S.purges++;
    repeat_clear();
    alarm_clear();
}

Pkt *pkt_get(u32 id)
{
    return id >= S.base && id - S.base < S.n ? &S.ring[id & (S.ringcap - 1)] : NULL;
}

void pkt_info(const Pkt *p, Info *in) { parse(p->data, p->cap, p->len, p->link, in); }

static void evict_chunk(void)
{
    Chunk *c = chead;
    while (S.n && S.base <= c->last) {
        Pkt *p = pkt_get(S.base);
        p->flow->first = p->next;
        p->flow->kept--;
        S.base++;
        S.n--;
        S.mem -= sizeof(Pkt);
    }
    chead = c->next;
    if (!chead) ctail = NULL;
    free(c);
    S.mem -= CHUNK;
}

static Pkt *pkt_add(const u8 *d, u32 cap)
{
    u32 id = S.base + S.n;
    if (S.n == S.ringcap) {
        u32 nc = S.ringcap * 2;
        Pkt *r = xmalloc((size_t)nc * sizeof *r);
        for (u32 i = S.base; i != id; i++) r[i & (nc - 1)] = S.ring[i & (S.ringcap - 1)];
        free(S.ring);
        S.ring = r;
        S.ringcap = nc;
    }
    if (!ctail || ctail->used + cap > CHUNK - sizeof(Chunk)) {
        Chunk *c = malloc(CHUNK);
        if (!c) die("out of memory, try a smaller --memory");
        c->next = NULL;
        c->used = 0;
        c->last = id;
        if (ctail) ctail->next = c; else chead = c;
        ctail = c;
        S.mem += CHUNK;
        while (S.mem > S.memlimit && chead != ctail) evict_chunk();
    }
    Pkt *p = &S.ring[id & (S.ringcap - 1)];
    memset(p, 0, sizeof *p);
    p->data = ctail->d + ctail->used;
    memcpy(p->data, d, cap);
    ctail->used += (cap + 7) & ~7u;
    ctail->last = id;
    S.n++;
    S.mem += sizeof(Pkt);
    return p;
}

/* ---- hosts and names --------------------------------------------------- */

Host *host_get(const Addr *a, bool create)
{
    Host **h = &htab[addr_hash(a) % LEN(htab)];
    for (Host *p = *h; p; p = p->next)
        if (addr_eq(&p->addr, a)) return p;
    if (!create) return NULL;
    Host *p = xmalloc(sizeof *p);
    p->addr = *a;
    p->next = *h;
    *h = p;
    nhosts++;
    return p;
}

static void host_name(const Addr *a, const char *name, bool sure)
{
    Host *h = host_get(a, nhosts < 200000);
    if (!h || !name[0] || (h->name[0] && h->sure && !sure)) return;
    snprintf(h->name, sizeof h->name, "%s", name);
    h->sure = sure;
}

static bool is_mine(const Addr *a)
{
    if (a->v == 4 && a->b[0] == 127) return true;
    for (int i = 0; i < S.nmine; i++)
        if (addr_eq(a, &S.mine[i])) return true;
    return false;
}

void flow_label(const Flow *f, int side, char *out, size_t size)
{
    const Addr *a = side ? &f->b : &f->a;
    const Host *h = side ? f->hb : f->ha;
    char x[64];
    if (side && f->name[0]) { snprintf(out, size, "%s", f->name); return; }
    if (S.live && (side ? f->lb : f->la)) { snprintf(out, size, "this computer"); return; }
    if (h && h->name[0]) { snprintf(out, size, "%s", h->name); return; }
    if (a->v == 4 && be32(a->b) == 0xffffffffu) snprintf(out, size, "everyone");
    else if (a->v == 4 && !be32(a->b)) snprintf(out, size, "a new device");
    else if (addr_multi(a)) snprintf(out, size, "group %s", addr_str(a, x, sizeof x));
    else addr_str(a, out, size);
}

int flow_dir(const Flow *f) { return f->la == f->lb ? 0 : f->la ? 1 : -1; }
bool flow_failed(const Flow *f) { return f->state == ST_REFUSED || f->state == ST_NOANSWER || f->state == ST_RESET; }

void flow_set_app(Flow *f, const char *app, int pid)
{
    clean(f->app, sizeof f->app, (const u8 *)app, strlen(app));
    f->pid = pid;
}

/* ---- events ------------------------------------------------------------ */

void event_add(i64 t, Sev sev, const char *kind, Flow *f, const Advice *why, const char *fmt, ...)
{
    char buf[320];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (sev >= SV_NOTE)                                     /* the same problem again is not news */
        for (int i = S.nev - 1, k = 0; i >= 0 && k < 400; i--, k++)
            if (S.ev[i].kind == kind && t - S.ev[i].t < 60 * SEC && !strcmp(S.ev[i].text, buf)) return;
    bool fine = sev >= SV_NOTE && accepted(kind, buf);
    if (S.nev == MAX_EVENTS) {
        int cut = MAX_EVENTS / 4;
        for (int i = 0; i < cut; i++) {
            if (S.ev[i].sev >= SV_NOTE) S.findings--;
            free(S.ev[i].text);
        }
        memmove(S.ev, S.ev + cut, (size_t)(S.nev - cut) * sizeof *S.ev);
        S.nev -= cut;
        S.evdropped += (u32)cut;
    }
    if (S.nev == S.capev) {
        S.capev = S.capev ? S.capev * 2 : 256;
        S.ev = xrealloc(S.ev, (size_t)S.capev * sizeof *S.ev);
    }
    Event *e = &S.ev[S.nev++];
    e->t = t;
    e->sev = fine ? SV_INFO : (u8)sev;
    e->orig = (u8)sev;
    e->accepted = fine;
    e->kind = kind;
    e->why = why;
    e->flow = f;
    e->pkt = f ? f->last : 0;
    e->text = xstrdup(buf);
    if (e->sev >= SV_NOTE) S.findings++;
    if (S.on_event) S.on_event(e);
}

/* ---- flows ------------------------------------------------------------- */

static u32 flow_hash(const Info *in)
{
    return (addr_hash(&in->src) + in->sport * 2654435761u) + (addr_hash(&in->dst) + in->dport * 2654435761u) + in->proto * 97u;
}

static void unhash(Flow *f)
{
    if (!f->hashed) return;
    for (Flow **p = &ftab[f->hash % NBUCKET]; *p; p = &(*p)->hnext)
        if (*p == f) { *p = f->hnext; break; }
    f->hashed = false;
}

static Flow *flow_find(const Info *in, u32 h, int *dir)
{
    for (Flow *f = ftab[h % NBUCKET]; f; f = f->hnext) {
        if (f->hash != h || f->proto != in->proto) continue;
        if (f->ap == in->sport && f->bp == in->dport && addr_eq(&f->a, &in->src) && addr_eq(&f->b, &in->dst)) { *dir = 0; return f; }
        if (f->bp == in->sport && f->ap == in->dport && addr_eq(&f->b, &in->src) && addr_eq(&f->a, &in->dst)) { *dir = 1; return f; }
    }
    return NULL;
}

/* Frees conversations whose packets are all gone from memory. */
static void purge(i64 t)
{
    int o = 0, n = S.nflows;
    bool any = false;
    for (int i = 0; i < n; i++) {
        Flow *f = S.flows[i];
        f->dead = !f->kept && (t - f->t1 >= 60 * SEC || n >= MAX_FLOWS * 2);
        any |= f->dead;
    }
    if (!any) return;
    for (int k = 0; k < S.nev; k++) if (S.ev[k].flow && S.ev[k].flow->dead) S.ev[k].flow = NULL;
    for (int k = 0; k < LEN(asks); k++) if (asks[k].f && asks[k].f->dead) asks[k].f = NULL;
    for (int k = 0; k < nopening; k++) if (opening[k]->dead) opening[k--] = opening[--nopening];
    for (int i = 0; i < n; i++) {
        Flow *f = S.flows[i];
        if (!f->dead) { S.flows[o++] = f; continue; }
        if (S.on_flow_end && !f->json_done) S.on_flow_end(f);
        unhash(f);
        flow_free(f);
    }
    S.nflows = o;
    S.purges++;
}

static int scan_ports(const Host *h)
{
    int n = 0;
    for (int i = 0; i < 4; i++) n += __builtin_popcountll(h->scan_bits[i]);
    return n;
}

static void scan_check(Flow *f, i64 t)
{
    Host *h = f->ha;
    char who[96], to[96];
    if (!h) return;
    if (t - h->scan_t > 10 * SEC || !addr_eq(&h->scan_to, &f->b)) {
        h->scan_t = t;
        h->scan_to = f->b;
        h->scan_said = false;
        memset(h->scan_bits, 0, sizeof h->scan_bits);
    }
    u32 k = f->bp * 2654435761u >> 24;
    h->scan_bits[k / 64] |= 1ull << k % 64;
    if (scan_ports(h) < 25 || h->scan_said) return;
    h->scan_said = true;
    flow_label(f, 0, who, sizeof who);
    flow_label(f, 1, to, sizeof to);
    event_add(t, SV_BAD, "scan", f, &W_SCAN, "Port scan: %s is trying many ports of %s", who, to);
}

static Flow *flow_new(const Info *in, u32 h, i64 t, int *dir)
{
    Flow *f = xmalloc(sizeof *f);
    Cat c = C_OTHER;
    bool swap = false;
    const char *sd = port_service(in->proto, in->dport, NULL), *ss = port_service(in->proto, in->sport, NULL);
    if (in->ports && !(in->proto == P_TCP && in->tcpfl & TF_SYN)) {
        if (sd && !ss) swap = false;
        else if (ss && !sd) swap = true;
        else swap = in->sport < in->dport && !addr_multi(&in->dst);
        if (!in->dport) swap = true;                        /* merged name lookups */
        if (!in->sport) swap = false;
    } else if (in->proto == P_TCP && in->tcpfl & TF_ACK) swap = true;
    else if ((in->proto == P_ICMP && in->itype == 0) || (in->proto == P_ICMP6 && in->itype == 129)) swap = true;
    *dir = swap;
    f->id = ++next_flow_id;
    f->hash = h;
    f->proto = in->proto;
    f->a = swap ? in->dst : in->src;
    f->b = swap ? in->src : in->dst;
    f->ap = swap ? in->dport : in->sport;
    f->bp = swap ? in->sport : in->dport;
    f->t0 = f->t1 = t;
    f->ha = host_get(&f->a, true);
    f->hb = host_get(&f->b, true);
    if (S.live) { f->la = is_mine(&f->a); f->lb = is_mine(&f->b); }
    else {
        f->la = addr_private(&f->a);
        f->lb = addr_private(&f->b) || addr_multi(&f->b);
        if (addr_multi(&f->b)) f->lb = false;
    }
    if (in->ports) f->svc = port_service(f->proto, f->bp, &c);
    if (!f->svc) f->svc = proto_name(f->proto);
    if (!in->ports && f->proto != 47 && f->proto != 50) c = C_LAN;
    if (f->proto == 47 || f->proto == 50) c = C_SHELL;
    static const char *numbered[256];                       /* proto_name uses a shared buffer for rare ones */
    if (!strncmp(f->svc, "IP/", 3)) {
        if (!numbered[f->proto]) numbered[f->proto] = xstrdup(f->svc);
        f->svc = numbered[f->proto];
    }
    if (f->svc && (!strcmp(f->svc, "HTTPS") || !strcmp(f->svc, "QUIC"))) f->encrypted = true;
    f->cat = (u8)c;
    f->hnext = ftab[h % NBUCKET];
    ftab[h % NBUCKET] = f;
    f->hashed = true;
    if (S.nflows == S.capflows) {
        S.capflows = S.capflows ? S.capflows * 2 : 256;
        S.flows = xrealloc(S.flows, (size_t)S.capflows * sizeof *S.flows);
    }
    S.flows[S.nflows++] = f;
    if (f->proto == P_TCP) {
        if ((in->tcpfl & (TF_SYN | TF_ACK)) == TF_SYN) {
            f->state = ST_OPENING;
            f->tsyn = t;
            if (nopening == capopening) {
                capopening = capopening ? capopening * 2 : 64;
                opening = xrealloc(opening, (size_t)capopening * sizeof *opening);
            }
            opening[nopening++] = f;
            scan_check(f, t);
        } else f->state = ST_OPEN;
    }
    return f;
}

/* ---- what the payload tells -------------------------------------------- */

static void on_dns(Flow *f, const Info *in, const u8 *p, i64 t, u32 id)
{
    Dns q;
    char d[32];
    bool local = f->bp == 5353 || f->bp == 5355;
    if (!dns_parse(p, in->paylen, &q)) return;
    if (!(q.flags & 0x8000)) {
        if (local) { snprintf(f->note, sizeof f->note, "looking for %.70s", q.q); return; }
        Ask *slot = &asks[0];
        for (int i = 0; i < LEN(asks); i++) {
            Ask *a = &asks[i];
            if (a->f == f && a->id == q.id && a->port == in->sport) return;
            if (!a->f) { slot = a; break; }
            if (a->t < slot->t) slot = a;
        }
        slot->f = f;
        slot->t = t;
        slot->pkt = id;
        slot->id = q.id;
        slot->port = in->sport;
        slot->type = q.qtype;
        snprintf(slot->q, sizeof slot->q, "%.127s", q.q);
        f->lookups++;
        snprintf(f->note, sizeof f->note, "%u lookups, last %.60s", f->lookups, q.q);
        return;
    }
    for (int i = 0; i < q.nrr; i++) {
        if (q.rr[i].addr.v) host_name(&q.rr[i].addr, q.q, true);
        else if (q.rr[i].type == 12 && stristr(q.q, ".in-addr.arpa")) {
            unsigned a, b, c, e;
            if (sscanf(q.q, "%u.%u.%u.%u.", &a, &b, &c, &e) == 4 && (a | b | c | e) < 256) {
                u8 ip[4] = { (u8)e, (u8)c, (u8)b, (u8)a };
                Addr x = addr_make(4, ip);
                host_name(&x, q.rr[i].text, false);
            }
        }
    }
    if (local) { snprintf(f->note, sizeof f->note, "%.80s is here", q.q); return; }
    i64 took = -1;
    for (int i = 0; i < LEN(asks); i++)
        if (asks[i].f == f && asks[i].id == q.id && asks[i].port == in->dport) {
            took = t - asks[i].t;
            asks[i].f = NULL;
            break;
        }
    if (took >= 0) f->rtt = took;
    fmt_dur(took, d, sizeof d);
    int rc = q.flags & 15;
    char s[320];
    summary(p, &(Info){ .proto = P_UDP, .ports = true, .sport = 53, .paylen = in->paylen, .paywire = in->paywire }, NULL, s, sizeof s);
    if (rc == 3) event_add(t, SV_NOTE, "dns", f, &W_NXDOMAIN, "No such name: %.200s", q.q);
    else if (rc) event_add(t, SV_WARN, "dns", f, &W_DNSFAIL, "Name lookup failed, %s: %.200s", dns_rcode(rc), q.q);
    else event_add(t, SV_INFO, "dns", f, &W_DNS, "%s%s%s%s", s, took >= 0 ? "  (" : "", took >= 0 ? d : "", took >= 0 ? ")" : "");
    if (took > 500 * MSEC) event_add(t, SV_NOTE, "dns", f, &W_DNSSLOW, "Slow name lookup: %.200s (%s)", q.q, d);
}

static void set_name(Flow *f, const char *name)
{
    if (!name[0]) return;
    snprintf(f->name, sizeof f->name, "%.79s", name);
    host_name(&f->b, f->name, false);
}

static void on_tls(Flow *f, const Tls *x, bool client, i64 t)
{
    char who[96];
    if (client) {
        set_name(f, x->sni);
        f->encrypted = true;
        if (!strcmp(f->svc, "TCP")) { f->svc = "TLS"; f->cat = C_WEB; }
        return;
    }
    f->tlsver = x->ver;
    if (f->tls_said) return;
    f->tls_said = true;
    flow_label(f, 1, who, sizeof who);
    snprintf(f->note, sizeof f->note, "encrypted, %s", tls_ver(x->ver));
    if (x->ver < 0x0303) event_add(t, SV_WARN, "tls", f, &W_OLDTLS, "Old encryption, %s: %s", tls_ver(x->ver), who);
    else event_add(t, SV_INFO, "tls", f, &W_TLS, "Secure connection to %s (%s)", who, tls_ver(x->ver));
}

/* Collects the start of a TCP stream until the TLS hello is complete. */
static void stream_head(Flow *f, int dir, const Info *in, const u8 *p, i64 t)
{
    int n = in->paylen;
    if (f->predone[dir]) return;
    if (!f->pre[dir]) {
        if (n < 6 || p[0] != 22 || p[1] != 3) { f->predone[dir] = true; return; }
        f->pre[dir] = xmalloc(PRE_MAX);
        f->preseq[dir] = in->seq;
    }
    u32 at = in->seq - f->preseq[dir];
    if (at > f->prelen[dir] || at + (u32)n <= f->prelen[dir]) return;   /* a gap, or seen already */
    u32 c = MIN((u32)n, PRE_MAX - at);
    memcpy(f->pre[dir] + at, p, c);
    f->prelen[dir] = at + c;
    int need = 5 + be16(f->pre[dir] + 3);
    bool full = f->prelen[dir] >= PRE_MAX;
    if ((int)f->prelen[dir] < need && !full) return;
    Tls x;
    if (tls_hello(f->pre[dir] + 5, (int)MIN(f->prelen[dir], (u32)need) - 5, &x)) on_tls(f, &x, f->pre[dir][5] == 1, t);
    f->predone[dir] = true;
    free(f->pre[dir]);
    f->pre[dir] = NULL;
}

static void on_quic(Flow *f, const u8 *p, int n, i64 t)
{
    Tls x;
    u32 v;
    if (f->tls_said || f->qtries > 8 || !quic_long(p, n, &v)) return;
    if (!f->qbuf) { f->qbuf = xmalloc(QUIC_MAX); f->qhave = xmalloc(QUIC_MAX); }
    f->qtries++;
    if (quic_initial(p, n, f->qbuf, f->qhave, QUIC_MAX)) {
        int have = 0;
        while (have < QUIC_MAX && f->qhave[have]) have++;
        if (have > 4 && have >= 4 + (int)be24(f->qbuf + 1) && tls_hello(f->qbuf, have, &x) && f->qbuf[0] == 1) {
            char who[96];
            on_tls(f, &x, true, t);
            f->tls_said = true;
            f->tlsver = 0x0304;
            f->svc = "QUIC";
            f->cat = C_WEB;
            flow_label(f, 1, who, sizeof who);
            snprintf(f->note, sizeof f->note, "encrypted, QUIC");
            event_add(t, SV_INFO, "tls", f, &W_TLS, "Secure connection to %s (QUIC)", who);
        }
    }
    if (f->tls_said || f->qtries > 8) {
        free(f->qbuf);
        free(f->qhave);
        f->qbuf = f->qhave = NULL;
    }
}

static void on_http(Flow *f, int dir, const u8 *p, int n, i64 t)
{
    char line[200], host[96] = "", tmp[96], who[96];
    int e = 0;
    while (e < n && p[e] != '\r' && p[e] != '\n') e++;
    clean(line, sizeof line, p, (size_t)e);
    if (!strcmp(f->svc, "TCP")) { f->svc = "HTTP"; f->cat = C_WEB; }
    if (!strncmp(line, "HTTP/1.", 7)) {
        int code = atoi(line + 8 + strspn(line + 8, " "));
        if (dir == 0 || code < 100) return;
        size_t l = strlen(f->note);
        char *old = strstr(f->note, " -> ");
        if (old) l = (size_t)(old - f->note);
        l = MIN(l, sizeof f->note - 10);
        snprintf(f->note + l, sizeof f->note - l, " -> %d", code);
        flow_label(f, 1, who, sizeof who);
        if (code >= 400) event_add(t, code >= 500 ? SV_WARN : SV_NOTE, "http", f, &W_HTTPERR, "Web error %s from %s", f->note[0] == ' ' ? f->note + 4 : f->note, who);
        return;
    }
    char *h = strstr(line, " HTTP/1.");
    if (h) *h = 0;
    if (http_header(p, n, "Host", host, sizeof host)) {
        char *c = strrchr(host, ':');
        if (c && host[0] != '[') *c = 0;
        Addr a;
        int bits;
        if (!addr_parse(host, &a, &bits)) set_name(f, host);
    }
    char *q = strchr(line, '?');                             /* queries often hold secrets */
    if (q) snprintf(q, sizeof line - (size_t)(q - line), "?...");
    snprintf(f->note, sizeof f->note, "%.80s", line);
    flow_label(f, 1, who, sizeof who);
    event_add(t, SV_INFO, "http", f, &W_HTTP, "%.160s  on %s", line, who);
    if (!addr_private(&f->b)) event_add(t, SV_NOTE, "plain", f, &W_PLAIN, "Unencrypted web traffic to %s", who);
    if (http_header(p, n, "Authorization", tmp, sizeof tmp) && !strncasecmp(tmp, "Basic ", 6))
        event_add(t, SV_BAD, "password", f, &W_PASS, "Password sent without encryption to %s (HTTP)", who);
}

static void on_text(Flow *f, const u8 *p, int n, i64 t)
{
    char line[96], who[96];
    bool pass = false;
    int e = 0;
    while (e < n && p[e] != '\r' && p[e] != '\n') e++;
    if (n >= 8 && !memcmp(p, "SSH-", 4)) {
        clean(line, sizeof line, p, (size_t)e);
        snprintf(f->note, sizeof f->note, "%.90s", line);
        f->svc = "SSH";
        f->cat = C_SHELL;
        f->encrypted = true;
        return;
    }
    if (f->bp == 21 || f->bp == 110) pass = n > 5 && !strncasecmp((const char *)p, "PASS ", 5);
    else if (f->bp == 143 || f->bp == 25 || f->bp == 587) {
        clean(line, sizeof line, p, (size_t)MIN(e, 60));
        pass = stristr(line, f->bp == 143 ? " LOGIN " : "AUTH PLAIN ") || stristr(line, "AUTH LOGIN");
    }
    if (!pass) return;
    flow_label(f, 1, who, sizeof who);
    event_add(t, SV_BAD, "password", f, &W_PASS, "Password sent without encryption to %s (%s)", who, f->svc);
}

static void on_tcp(Flow *f, Pkt *pk, const Info *in, int dir, const u8 *p, i64 t)
{
    char who[96], from[96];
    u8 fl = in->tcpfl;
    if (fl & TF_SYN) {
        if (!(fl & TF_ACK)) f->syns++;
        else if (f->state == ST_OPENING) {
            f->state = ST_OPEN;
            f->synack = true;
            if (f->syns == 1) f->rtt = t - f->tsyn;
            if (!f->encrypted && strcmp(f->svc, "HTTP")) {
                flow_label(f, 1, who, sizeof who);
                event_add(t, SV_INFO, "tcp", f, &W_TCP, "Connected to %s (%s, port %d)", who, f->svc, f->bp);
            }
        }
    }
    if (fl & TF_FIN) {
        f->fin[dir] = true;
        if (f->fin[0] && f->fin[1] && !flow_failed(f)) f->state = ST_DONE;
    }
    if (fl & TF_RST) {
        flow_label(f, 1, who, sizeof who);
        if (f->state == ST_OPENING || f->state == ST_NOANSWER) {
            if (dir == 1) {
                f->state = ST_REFUSED;
                if (!f->ha || scan_ports(f->ha) <= 4)       /* a port scan is told once, not port by port */
                    event_add(t, SV_WARN, "refused", f, &W_REFUSED, "Connection refused by %s, port %d", who, f->bp);
            } else f->state = ST_DONE;
        } else if (f->state == ST_OPEN) {
            f->state = f->fin[0] || f->fin[1] ? ST_DONE : ST_RESET;
            if (f->state == ST_RESET && dir == 1) {
                flow_label(f, 0, from, sizeof from);
                event_add(t, SV_NOTE, "cut", f, &W_CUT, "%s cut the connection from %s, port %d", who, from, f->bp);
            }
        }
    }
    u32 end = in->seq + (u32)in->paywire + !!(fl & TF_SYN) + !!(fl & TF_FIN);
    if (!f->seen[dir]) { f->seen[dir] = true; f->next[dir] = end; }
    else if (!(fl & TF_RST)) {
        int32_t d = (int32_t)(end - f->next[dir]);
        if (d > 0) f->next[dir] = end;
        else if (in->paywire > 0 && !(in->paywire == 1 && d == 0)) {
            pk->flags |= PF_RETR;
            f->retr++;
            u64 all = f->pkts[0] + f->pkts[1];
            if (!f->lossy_said && f->retr >= 15 && f->retr * 33 > all) {
                f->lossy_said = true;
                flow_label(f, 1, who, sizeof who);
                event_add(t, SV_WARN, "loss", f, &W_LOSSY, "Packets get lost on the way to %s", who);
            }
        }
    }
    if (!in->win && !(fl & (TF_RST | TF_SYN | TF_FIN)) && !f->stall_said) {
        f->stall_said = true;
        flow_label(f, dir, who, sizeof who);
        event_add(t, SV_NOTE, "stall", f, &W_STALL, "%s cannot keep up and asks to wait", who);
    }
    int n = in->paylen;
    if (n <= 0 || pk->flags & PF_RETR) return;
    if (n == 7 && p[0] == 21 && p[1] == 3 && be16(p + 3) == 2 && p[5] == 2 && !(f->tls_said && f->tlsver >= 0x0304)) {
        flow_label(f, 1, who, sizeof who);
        event_add(t, SV_WARN, "tls", f, &W_TLSALERT, "Encryption failed with %s (alert %d%s)", who, p[6],
                  p[6] == 48 || p[6] == 42 || p[6] == 46 ? ", certificate not trusted" : p[6] == 45 ? ", certificate expired" : p[6] == 70 ? ", version not supported" : "");
    }
    stream_head(f, dir, in, p, t);
    if (http_first(p, n)) on_http(f, dir, p, n, t);
    else on_text(f, p, n, t);
}

static void on_arp(Flow *f, const Info *in, const u8 *d, i64 t)
{
    char x[64], y[64];
    if (!be32(in->src.b)) return;
    Host *h = host_get(&in->src, true);
    const u8 *mac = d + in->l3 + 8;
    if (h->hasmac && memcmp(h->mac, mac, 6)) {
        Addr m = addr_make(2, mac);
        event_add(t, SV_WARN, "arp", f, &W_ARP, "%s moved to another device, %s", addr_str(&in->src, x, sizeof x), addr_str(&m, y, sizeof y));
    }
    memcpy(h->mac, mac, 6);
    h->hasmac = true;
}

static void on_icmp(Flow *f, const Info *in, i64 t)
{
    bool v6 = in->proto == P_ICMP6;
    char who[96];
    const char *s = icmp_text(v6, in->itype, in->icode);
    if (in->itype == (v6 ? 128 : 8)) f->tsyn = t;
    else if (in->itype == (v6 ? 129 : 0) && f->tsyn) { f->rtt = t - f->tsyn; f->tsyn = 0; }
    snprintf(f->note, sizeof f->note, "%s", s);
    if (v6 ? in->itype == 1 || in->itype == 3 : in->itype == 3 || in->itype == 11) {
        flow_label(f, addr_eq(&in->src, &f->b), who, sizeof who);
        event_add(t, SV_NOTE, "icmp", f, &W_ICMP, "%s, says %s", s, who);
    }
}

/* ---- one packet in ----------------------------------------------------- */

static void timeline(i64 t, u32 len, int cat)
{
    if (!S.tlw) { S.tlw = 50 * MSEC; S.tl0 = t; }
    i64 i = (t - S.tl0) / S.tlw;
    if (i < 0) i = 0;
    while (i >= TL_N) {
        for (int k = 0; k < TL_N / 2; k++)
            for (int c = 0; c < NCAT; c++) S.tl[k][c] = S.tl[2 * k][c] + S.tl[2 * k + 1][c];
        memset(S.tl + TL_N / 2, 0, TL_N / 2 * sizeof *S.tl);
        S.tlw *= 2;
        S.tln = (S.tln + 1) / 2;
        i = (t - S.tl0) / S.tlw;
    }
    S.tl[i][cat] += len;
    if (i >= S.tln) S.tln = (int)i + 1;
}

Pkt *ingest(i64 t, const u8 *d, u32 cap, u32 len, u16 link)
{
    Info in, key;
    int dir;
    static i64 ticked;
    if (len < cap) len = cap;
    parse(d, cap, len, link, &in);
    key = in;
    if (!in.ports) key.sport = key.dport = 0;
    if (in.proto == P_UDP && in.dport == 53) key.sport = 0;
    else if (in.proto == P_UDP && in.sport == 53) key.dport = 0;
    if (in.proto == P_ARP) key.dst = addr_make(4, (const u8 *)"\377\377\377\377");

    u32 id = S.base + S.n;
    Pkt *p = pkt_add(d, cap);
    u32 h = flow_hash(&key);
    Flow *f = flow_find(&key, h, &dir);
    if (f && f->proto == P_TCP && (in.tcpfl & (TF_SYN | TF_ACK)) == TF_SYN && f->state != ST_OPENING) {
        unhash(f);                                          /* the port is used again */
        f = NULL;
    }
    if (!f) f = flow_new(&key, h, t, &dir);
    p->t = t;
    p->len = len;
    p->cap = cap;
    p->link = link;
    p->flow = f;
    p->flags = dir ? PF_DIR : 0;
    if (f->kept) {
        Pkt *l = pkt_get(f->last);
        if (l) l->next = id;
    } else f->first = id;
    f->last = id;
    f->kept++;
    f->t1 = MAX(f->t1, t);
    f->pkts[dir]++;
    f->bytes[dir] += len;
    f->pay[dir] += (u64)in.paywire;
    f->json_done = false;
    if (!S.t0 || t < S.t0) S.t0 = t;
    if (t > S.t1) S.t1 = t;
    S.total++;
    S.bytes += len;

    u32 before = S.findings + (u32)S.nev;
    const u8 *pay = in.pay >= 0 ? p->data + in.pay : p->data;
    if (in.proto == P_TCP && in.ports) on_tcp(f, p, &in, dir, pay, t);
    else if (in.proto == P_ARP) on_arp(f, &in, p->data, t);
    else if (in.proto == P_ICMP || in.proto == P_ICMP6) { if (in.l4 >= 0) on_icmp(f, &in, t); }
    else if (in.proto == P_UDP && in.paylen > 0) {
        if (dns_port(&in)) on_dns(f, &in, pay, t, id);
        else if (http_first(pay, in.paylen)) {
            char s[96];
            summary(p->data, &in, f->svc, s, sizeof s);
            snprintf(f->note, sizeof f->note, "%s", s);
        } else if (dir == 0) on_quic(f, pay, in.paylen, t);
        if (f->cat == C_LAN && in.paylen >= 48) summary(p->data, &in, f->svc, f->note, sizeof f->note);
    } else if ((in.proto == P_ARP || in.proto == P_L2) && !f->note[0]) summary(p->data, &in, f->svc, f->note, sizeof f->note);
    if (S.findings + (u32)S.nev != before) p->flags |= PF_EVENT;
    if (in.proto == P_ARP) summary(p->data, &in, f->svc, f->note, sizeof f->note);
    timeline(t, len, f->cat);
    if (S.t1 - ticked >= SEC || S.t1 < ticked) { ticked = S.t1; store_tick(S.t1); }
    return p;
}

/* Things that show themselves by not happening. */
void store_tick(i64 t)
{
    char who[96];
    for (int i = 0; i < nopening; i++) {
        Flow *f = opening[i];
        if (f->state == ST_OPENING && t - f->tsyn > 3 * SEC) {
            f->state = ST_NOANSWER;
            flow_label(f, 1, who, sizeof who);
            if (!f->ha || scan_ports(f->ha) <= 4) event_add(t, SV_WARN, "no answer", f, &W_NOANSWER, "No answer from %s, port %d", who, f->bp);
        }
        if (f->state != ST_OPENING) opening[i--] = opening[--nopening];
    }
    for (int i = 0; i < LEN(asks); i++)
        if (asks[i].f && t - asks[i].t > 5 * SEC) {
            event_add(t, SV_WARN, "dns", asks[i].f, &W_DNSLOST, "Name server did not answer: %s", asks[i].q);
            asks[i].f = NULL;
        }
    known_tick(t);
    repeat_tick(t);
    alarm_tick(t, false);
    if (S.nflows > MAX_FLOWS) {
        if (S.nflows > MAX_FLOWS * 2) while (chead != ctail) evict_chunk();
        purge(t);
    }
}

/* The end of a capture file. */
void store_end(void) { if (S.total) store_tick(S.t1); }

/* ---- the story of a conversation --------------------------------------- */

void story_update(Story *st, Flow *f)
{
    if (!f || st->flowid != f->id) { st->n = 0; st->last = 0; st->flowid = f ? f->id : 0; }
    st->flow = f;
    if (!f) return;
    Pkt *lp = st->last ? pkt_get(st->last) : NULL;
    u32 id = lp ? lp->next : st->last ? (f->first > st->last ? f->first : 0) : f->first;
    for (Pkt *p; id && (p = pkt_get(id)); id = p->next) {
        Info in;
        char s[320];
        bool gen;
        st->last = id;
        pkt_info(p, &in);
        int fl = in.tcpfl;
        if (in.proto == P_TCP && !in.paywire && !(fl & (TF_SYN | TF_FIN | TF_RST)) && in.win) continue;
        summary(p->data, &in, f->svc, s, sizeof s);
        gen = !strncmp(s, "Encrypted data", 14) || !strncmp(s, "Data, ", 6) || !strcmp(s, "TLS handshake");
        if (!gen && s[0] == '"' && f->cat == C_WEB) gen = true;
        if (p->flags & PF_RETR) { snprintf(s, sizeof s, "sent again"); gen = true; }
        else if (gen) snprintf(s, sizeof s, f->encrypted ? "encrypted" : "data");
        Step *l = st->n ? &st->s[st->n - 1] : NULL;
        u8 dir = p->flags & PF_DIR;
        if (l && l->dir == dir && l->kind == (gen ? SK_DATA : SK_TALK) && !strncmp(l->text, s, sizeof l->text - 1)) {
            l->n++;
            l->bytes += (u64)MAX(0, in.paywire);
            continue;
        }
        if (st->n >= 6000) {
            memmove(st->s, st->s + 3000, 3000 * sizeof *st->s);
            st->n = 3000;
        }
        if (st->n == st->cap) {
            st->cap = st->cap ? st->cap * 2 : 64;
            st->s = xrealloc(st->s, (size_t)st->cap * sizeof *st->s);
        }
        i64 prev = st->n ? st->s[st->n - 1].t : f->t0;
        Step *x = &st->s[st->n++];
        x->t = p->t;
        x->gap = p->t - prev;
        x->dir = dir;
        x->kind = gen ? SK_DATA : SK_TALK;
        x->n = 1;
        x->pkt = id;
        x->bytes = (u64)MAX(0, in.paywire);
        snprintf(x->text, sizeof x->text, "%.95s", s);
    }
}

/* ---- the content of a conversation ------------------------------------- */

static void piece(Stream *s, const u8 *d, int n, u8 dir, bool gap, int limit)
{
    if (s->n + n > limit) { s->cut = true; n = limit - s->n; }
    if (n <= 0 && !gap) return;
    if (n < 0) n = 0;
    if (s->n + n > s->cap) {
        s->cap = MAX(s->cap * 2, s->n + n + 4096);
        s->data = xrealloc(s->data, (size_t)s->cap);
    }
    if (n) memcpy(s->data + s->n, d, (size_t)n);
    Piece *l = s->np ? &s->p[s->np - 1] : NULL;
    if (l && l->dir == dir && !gap && !l->gap) l->len += n;
    else {
        if (s->np == s->capp) {
            s->capp = s->capp ? s->capp * 2 : 32;
            s->p = xrealloc(s->p, (size_t)s->capp * sizeof *s->p);
        }
        s->p[s->np++] = (Piece){ s->n, n, dir, gap };
    }
    s->n += n;
}

void stream_build(Flow *f, Stream *s, int limit)
{
    enum { HOLD = 64 };
    u32 held[2][HOLD], want[2] = { 0, 0 };
    int nh[2] = { 0, 0 };
    bool known[2] = { false, false };
    memset(s, 0, sizeof *s);
    for (u32 id = f->first; id && !s->cut;) {
        Pkt *p = pkt_get(id);
        Info in;
        if (!p) break;
        id = p->next;
        pkt_info(p, &in);
        int dir = p->flags & PF_DIR;
        if (in.proto != P_TCP) {
            if (in.pay >= 0 && in.paylen > 0) piece(s, p->data + in.pay, in.paylen, (u8)dir, false, limit);
            continue;
        }
        if (in.tcpfl & TF_SYN) { known[dir] = true; want[dir] = in.seq + 1; continue; }
        if (in.paylen <= 0) continue;
        if (!known[dir]) { known[dir] = true; want[dir] = in.seq; }
        if ((int32_t)(in.seq - want[dir]) > 0) {
            if (nh[dir] < HOLD) held[dir][nh[dir]++] = (u32)(p - S.ring);
            if (nh[dir] < HOLD) continue;
        } else {
            u32 skip = want[dir] - in.seq;
            if (skip < (u32)in.paylen) piece(s, p->data + in.pay + skip, in.paylen - (int)skip, (u8)dir, false, limit);
            if ((int32_t)(in.seq + (u32)in.paywire - want[dir]) > 0) want[dir] = in.seq + (u32)in.paywire;
        }
        bool flush = nh[dir] == HOLD;
        while (nh[dir]) {                                   /* use what was waiting for the gap */
            int best = -1;
            u32 bs = 0;
            for (int i = 0; i < nh[dir]; i++) {
                Info x;
                pkt_info(&S.ring[held[dir][i]], &x);
                if (best < 0 || (int32_t)(x.seq - bs) < 0) { best = i; bs = x.seq; }
            }
            if ((int32_t)(bs - want[dir]) > 0) {
                if (!flush) break;
                piece(s, NULL, 0, (u8)dir, true, limit);
                want[dir] = bs;
            }
            Pkt *q = &S.ring[held[dir][best]];
            Info x;
            pkt_info(q, &x);
            held[dir][best] = held[dir][--nh[dir]];
            u32 skip = want[dir] - x.seq;
            if (skip < (u32)x.paylen) piece(s, q->data + x.pay + skip, x.paylen - (int)skip, (u8)dir, false, limit);
            if ((int32_t)(x.seq + (u32)x.paywire - want[dir]) > 0) want[dir] = x.seq + (u32)x.paywire;
        }
    }
    for (int dir = 0; dir < 2; dir++)
        if (nh[dir]) {
            piece(s, NULL, 0, (u8)dir, true, limit);
            for (int i = 0; i < nh[dir]; i++) {
                Info x;
                Pkt *q = &S.ring[held[dir][i]];
                pkt_info(q, &x);
                piece(s, q->data + x.pay, x.paylen, (u8)dir, false, limit);
            }
        }
}

void stream_free(Stream *s)
{
    free(s->data);
    free(s->p);
    memset(s, 0, sizeof *s);
}
