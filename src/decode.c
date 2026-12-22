/* Packet decoding. Everything here reads untrusted bytes: no length field is
   believed before it has been compared with what was captured. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <ctype.h>
#include <strings.h>

const char *cat_name[NCAT] = { "web", "names", "remote", "files", "data", "local", "other" };

static const struct { u16 port; u8 proto; u8 cat; const char *name; } ports[] = {
    { 443, 0, C_WEB, "HTTPS" }, { 80, 0, C_WEB, "HTTP" }, { 8080, 0, C_WEB, "HTTP" }, { 8443, 0, C_WEB, "HTTPS" },
    { 8000, 0, C_WEB, "HTTP" }, { 3128, 0, C_WEB, "Proxy" }, { 53, 0, C_DNS, "DNS" }, { 853, 0, C_DNS, "DNS-TLS" },
    { 5353, 0, C_DNS, "mDNS" }, { 5355, 0, C_DNS, "LLMNR" }, { 137, 0, C_DNS, "NetBIOS" },
    { 22, 0, C_SHELL, "SSH" }, { 23, 0, C_SHELL, "Telnet" }, { 3389, 0, C_SHELL, "RDP" }, { 5900, 0, C_SHELL, "VNC" },
    { 51820, P_UDP, C_SHELL, "WireGuard" }, { 1194, 0, C_SHELL, "OpenVPN" }, { 500, P_UDP, C_SHELL, "IPsec" },
    { 4500, P_UDP, C_SHELL, "IPsec" }, { 20, P_TCP, C_FILES, "FTP" }, { 21, P_TCP, C_FILES, "FTP" }, { 69, P_UDP, C_FILES, "TFTP" },
    { 139, 0, C_FILES, "SMB" }, { 445, 0, C_FILES, "SMB" }, { 138, 0, C_FILES, "NetBIOS" }, { 873, 0, C_FILES, "rsync" },
    { 2049, 0, C_FILES, "NFS" }, { 9418, 0, C_FILES, "Git" }, { 6881, 0, C_FILES, "BitTorrent" }, { 631, 0, C_FILES, "Printing" },
    { 25, P_TCP, C_DATA, "SMTP" }, { 465, P_TCP, C_DATA, "SMTPS" }, { 587, P_TCP, C_DATA, "SMTP" },
    { 110, P_TCP, C_DATA, "POP3" }, { 995, P_TCP, C_DATA, "POP3S" }, { 143, P_TCP, C_DATA, "IMAP" }, { 993, P_TCP, C_DATA, "IMAPS" },
    { 3306, P_TCP, C_DATA, "MySQL" }, { 5432, P_TCP, C_DATA, "Postgres" }, { 6379, P_TCP, C_DATA, "Redis" },
    { 27017, P_TCP, C_DATA, "MongoDB" }, { 11211, 0, C_DATA, "Memcached" }, { 1883, P_TCP, C_DATA, "MQTT" },
    { 8883, P_TCP, C_DATA, "MQTTS" }, { 5672, P_TCP, C_DATA, "AMQP" }, { 9092, P_TCP, C_DATA, "Kafka" },
    { 6667, P_TCP, C_DATA, "IRC" }, { 5222, P_TCP, C_DATA, "XMPP" }, { 389, 0, C_DATA, "LDAP" }, { 636, 0, C_DATA, "LDAPS" },
    { 67, P_UDP, C_LAN, "DHCP" }, { 68, P_UDP, C_LAN, "DHCP" }, { 546, P_UDP, C_LAN, "DHCPv6" }, { 547, P_UDP, C_LAN, "DHCPv6" },
    { 123, P_UDP, C_LAN, "NTP" }, { 161, P_UDP, C_LAN, "SNMP" }, { 162, P_UDP, C_LAN, "SNMP" }, { 514, P_UDP, C_LAN, "Syslog" },
    { 1900, P_UDP, C_LAN, "SSDP" }, { 3702, P_UDP, C_LAN, "WSD" }, { 3478, P_UDP, C_DATA, "STUN" }, { 88, 0, C_LAN, "Kerberos" },
};

const char *port_service(int proto, int port, Cat *cat)
{
    for (int i = 0; i < LEN(ports); i++)
        if (ports[i].port == port && (!ports[i].proto || ports[i].proto == proto)) {
            if (cat) *cat = (Cat)ports[i].cat;
            return port == 443 && proto == P_UDP ? "QUIC" : ports[i].name;
        }
    return NULL;
}

const char *proto_name(int p)
{
    static char buf[4][16];
    static int k;
    switch (p) {
    case P_TCP: return "TCP";
    case P_UDP: return "UDP";
    case P_ICMP: return "ICMP";
    case P_ICMP6: return "ICMPv6";
    case P_IGMP: return "IGMP";
    case P_ARP: return "ARP";
    case P_L2: return "Link";
    case 41: return "IPv6-in-IPv4";
    case 47: return "GRE";
    case 50: return "ESP";
    case 51: return "AH";
    case 89: return "OSPF";
    case 112: return "VRRP";
    case 132: return "SCTP";
    }
    k = (k + 1) & 3;
    snprintf(buf[k], sizeof buf[k], "IP/%d", p);
    return buf[k];
}

/* ---- the quick pass: addresses, ports and where the payload is --------- */

static int link_header(const u8 *d, int n, u16 link, Info *in)
{
    switch (link) {
    case L_ETH:
        if (n < 14) return -1;
        memcpy(in->dmac, d, 6);
        memcpy(in->smac, d + 6, 6);
        in->hasmac = true;
        in->eth = be16(d + 12);
        return 14;
    case L_SLL:
        if (n < 16) return -1;
        if (be16(d + 4) == 6) { memcpy(in->smac, d + 6, 6); in->hasmac = true; }
        in->eth = be16(d + 14);
        return 16;
    case L_SLL2:
        if (n < 20) return -1;
        in->eth = be16(d);
        if (d[11] == 6) { memcpy(in->smac, d + 12, 6); in->hasmac = true; }
        return 20;
    case L_NULL:
    case L_LOOP: {
        if (n < 5) return -1;
        in->eth = d[4] >> 4 == 6 ? 0x86dd : 0x0800;
        return 4;
    }
    case L_RAW:
        if (n < 1) return -1;
        in->eth = d[0] >> 4 == 6 ? 0x86dd : 0x0800;
        return 0;
    }
    return -1;
}

void parse(const u8 *d, u32 capu, u32 lenu, u16 link, Info *in)
{
    int cap = (int)capu, len = (int)MAX(lenu, capu), off, end = cap, wire = len;
    memset(in, 0, sizeof *in);
    in->l3 = in->l4 = in->pay = -1;
    in->proto = P_L2;
    off = link_header(d, cap, link, in);
    if (off < 0) return;
    for (int i = 0; i < 2 && (in->eth == 0x8100 || in->eth == 0x88a8); i++) {
        if (off + 4 > cap) return;
        in->vlan = be16(d + off) & 0xfff;
        in->eth = be16(d + off + 2);
        off += 4;
    }
    if (in->eth == 0x8864 && off + 8 <= cap) {              /* PPPoE session */
        u16 ppp = be16(d + off + 6);
        in->eth = ppp == 0x21 ? 0x0800 : ppp == 0x57 ? 0x86dd : 0x8864;
        if (in->eth != 0x8864) off += 8;
    }
    if (in->hasmac) {
        in->src = addr_make(2, in->smac);
        in->dst = addr_make(2, in->dmac);
    }
    in->l3 = off;
    if (in->eth == 0x0806) {
        if (off + 28 > cap || be16(d + off + 2) != 0x0800) return;
        in->proto = P_ARP;
        in->arpop = be16(d + off + 6);
        in->src = addr_make(4, d + off + 14);
        in->dst = addr_make(4, d + off + 24);
        return;
    }
    if (in->eth == 0x0800) {
        if (off + 20 > cap || d[off] >> 4 != 4) return;
        int hl = (d[off] & 15) * 4, tot = be16(d + off + 2);
        if (hl < 20 || off + hl > cap) return;
        if (tot >= hl) { wire = MIN(wire, off + tot); end = MIN(end, off + tot); }
        in->proto = d[off + 9];
        in->ttl = d[off + 8];
        in->src = addr_make(4, d + off + 12);
        in->dst = addr_make(4, d + off + 16);
        in->morefrag = (be16(d + off + 6) & 0x1fff) != 0;
        off += hl;
    } else if (in->eth == 0x86dd) {
        if (off + 40 > cap || d[off] >> 4 != 6) return;
        int plen = be16(d + off + 4), nh = d[off + 6];
        if (plen) { wire = MIN(wire, off + 40 + plen); end = MIN(end, off + 40 + plen); }
        in->ttl = d[off + 7];
        in->src = addr_make(6, d + off + 8);
        in->dst = addr_make(6, d + off + 24);
        off += 40;
        for (int i = 0; i < 8; i++) {
            if (nh != 0 && nh != 43 && nh != 44 && nh != 60) break;
            if (off + 8 > end) break;
            if (nh == 44 && be16(d + off + 2) & 0xfff8) in->morefrag = true;
            int l = nh == 44 ? 8 : (d[off + 1] + 1) * 8;
            nh = d[off];
            off += l;
            if (in->morefrag) break;
        }
        in->proto = (u8)nh;
        if (off > end) return;
    } else {
        in->pay = off;
        in->paylen = MAX(0, end - off);
        in->paywire = MAX(0, wire - off);
        return;
    }
    in->l4 = off;
    in->pay = off;
    if (!in->morefrag) {
        if (in->proto == P_TCP && off + 20 <= end) {
            int hl = (d[off + 12] >> 4) * 4;
            in->ports = true;
            in->sport = be16(d + off);
            in->dport = be16(d + off + 2);
            in->seq = be32(d + off + 4);
            in->ack = be32(d + off + 8);
            in->tcpfl = d[off + 13];
            in->win = be16(d + off + 14);
            in->pay = off + MAX(20, hl);
        } else if (in->proto == P_UDP && off + 8 <= end) {
            in->ports = true;
            in->sport = be16(d + off);
            in->dport = be16(d + off + 2);
            in->pay = off + 8;
        } else if ((in->proto == P_ICMP || in->proto == P_ICMP6) && off + 4 <= end) {
            in->itype = d[off];
            in->icode = d[off + 1];
            in->pay = MIN(off + 8, end);
        }
    }
    in->paylen = MAX(0, end - in->pay);
    in->paywire = MAX(in->paylen, wire - in->pay);
    if (in->pay > end) in->pay = end;
}

/* ---- DNS --------------------------------------------------------------- */

static int dns_name(const u8 *p, int n, int off, char *out, size_t size)
{
    int ret = -1, jumps = 0;
    size_t o = 0;
    while (off < n) {
        int l = p[off];
        if (l >= 0xc0) {
            if (off + 2 > n || ++jumps > 16) return -1;
            if (ret < 0) ret = off + 2;
            off = (l & 0x3f) << 8 | p[off + 1];
            continue;
        }
        if (l > 63) return -1;
        off++;
        if (!l) {
            if (!o && size > 1) out[o++] = '.';
            out[o] = 0;
            return ret < 0 ? off : ret;
        }
        if (off + l > n) return -1;
        if (o && o + 1 < size) out[o++] = '.';
        for (int i = 0; i < l && o + 1 < size; i++) out[o++] = p[off + i] > 32 && p[off + i] < 127 ? (char)p[off + i] : '?';
        off += l;
    }
    return -1;
}

const char *dns_type(int t)
{
    static char buf[4][12];
    static int k;
    switch (t) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 41: return "OPT";
    case 47: return "NSEC";
    case 65: return "HTTPS";
    case 255: return "ANY";
    }
    k = (k + 1) & 3;
    snprintf(buf[k], sizeof buf[k], "TYPE%d", t);
    return buf[k];
}

const char *dns_rcode(int r)
{
    static const char *t[] = { "ok", "format error", "server failure", "no such name", "not implemented", "refused" };
    return r < LEN(t) ? t[r] : "error";
}

bool dns_port(const Info *in)
{
    if (!in->ports || in->proto != P_UDP) return false;
    u16 a = in->sport, b = in->dport;
    return a == 53 || b == 53 || a == 5353 || b == 5353 || a == 5355 || b == 5355;
}

bool dns_parse(const u8 *p, int n, Dns *d)
{
    int off = 12;
    memset(d, 0, sizeof *d);
    if (n < 12) return false;
    d->id = be16(p);
    d->flags = be16(p + 2);
    d->qd = be16(p + 4);
    d->an = be16(p + 6);
    if (d->qd > 32 || d->an > 512) return false;
    for (int i = 0; i < d->qd; i++) {
        char tmp[256];
        off = dns_name(p, n, off, i ? tmp : d->q, i ? sizeof tmp : sizeof d->q);
        if (off < 0 || off + 4 > n) return false;
        if (!i) d->qtype = be16(p + off);
        off += 4;
    }
    for (int i = 0; i < d->an && d->nrr < LEN(d->rr); i++) {
        char owner[256], tmp[256];
        off = dns_name(p, n, off, owner, sizeof owner);
        if (off < 0 || off + 10 > n) break;
        int type = be16(p + off), l = be16(p + off + 8), rd = off + 10;
        if (rd + l > n) break;
        DnsRR *r = &d->rr[d->nrr++];
        r->type = (u16)type;
        if (type == 1 && l == 4) { r->addr = addr_make(4, p + rd); addr_str(&r->addr, r->text, sizeof r->text); }
        else if (type == 28 && l == 16) { r->addr = addr_make(6, p + rd); addr_str(&r->addr, r->text, sizeof r->text); }
        else if ((type == 5 || type == 12 || type == 2) && dns_name(p, n, rd, tmp, sizeof tmp) > 0)
            snprintf(r->text, sizeof r->text, "%.95s", tmp);
        else if (type == 16 && l > 1) clean(r->text, sizeof r->text, p + rd + 1, (size_t)MIN(l - 1, p[rd]));
        else snprintf(r->text, sizeof r->text, "%d bytes", l);
        if (!d->q[0]) snprintf(d->q, sizeof d->q, "%s", owner);
        off = rd + l;
    }
    return true;
}

/* ---- TLS --------------------------------------------------------------- */

const char *tls_ver(int v)
{
    switch (v) {
    case 0x0304: return "TLS 1.3";
    case 0x0303: return "TLS 1.2";
    case 0x0302: return "TLS 1.1";
    case 0x0301: return "TLS 1.0";
    case 0x0300: return "SSL 3.0";
    }
    return "TLS";
}

bool tls_hello(const u8 *p, int n, Tls *t)
{
    memset(t, 0, sizeof *t);
    if (n < 4 + 35 || (p[0] != 1 && p[0] != 2)) return false;
    bool client = p[0] == 1;
    int end = 4 + (int)be24(p + 1);
    if (end > n) return false;
    t->ver = be16(p + 4);
    int off = 38;
    off += 1 + p[off];                                       /* session id */
    if (client) {
        if (off + 2 > end) return false;
        off += 2 + be16(p + off);
        if (off + 1 > end) return false;
        off += 1 + p[off];
    } else {
        if (off + 3 > end) return false;
        t->cipher = be16(p + off);
        off += 3;
    }
    if (off + 2 > end) return true;
    off += 2;
    while (off + 4 <= end) {
        int type = be16(p + off), l = be16(p + off + 2);
        const u8 *x = p + off + 4;
        if (off + 4 + l > end) break;
        if (type == 0 && client && l >= 5) clean(t->sni, sizeof t->sni, x + 5, (size_t)MIN(l - 5, be16(x + 3)));
        else if (type == 16 && l >= 3) clean(t->alpn, sizeof t->alpn, x + 3, (size_t)MIN(l - 3, x[2]));
        else if (type == 43 && !client && l == 2) t->ver = be16(x);
        else if (type == 43 && client)
            for (int i = 1; i + 2 <= l; i += 2) {
                int v = be16(x + i);
                if ((v & 0xff00) == 0x0300 && v > t->ver) t->ver = (u16)v;
            }
        off += 4 + l;
    }
    return true;
}

static bool tls_record(const u8 *p, int n)
{
    return n >= 5 && p[0] >= 20 && p[0] <= 23 && p[1] == 3 && p[2] <= 4 && be16(p + 3) <= 16640;
}

/* ---- HTTP -------------------------------------------------------------- */

bool http_first(const u8 *p, int n)
{
    static const char *m[] = { "GET ", "POST ", "HTTP/1.", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "M-SEARCH ", "NOTIFY " };
    for (int i = 0; i < LEN(m); i++) {
        int l = (int)strlen(m[i]);
        if (n >= l && !memcmp(p, m[i], (size_t)l)) return true;
    }
    return false;
}

static int line_end(const u8 *p, int n, int off)
{
    while (off < n && p[off] != '\r' && p[off] != '\n') off++;
    return off;
}

bool http_header(const u8 *p, int n, const char *name, char *out, size_t size)
{
    int off = line_end(p, n, 0), l = (int)strlen(name);
    while (off < n) {
        if (p[off] == '\r') off++;
        if (off < n && p[off] == '\n') off++;
        int e = line_end(p, n, off);
        if (e == off) return false;
        if (e - off > l && p[off + l] == ':' && !strncasecmp((const char *)p + off, name, (size_t)l)) {
            int v = off + l + 1;
            while (v < e && p[v] == ' ') v++;
            clean(out, size, p + v, (size_t)(e - v));
            return true;
        }
        off = e;
    }
    return false;
}

/* ---- one sentence ------------------------------------------------------ */

const char *icmp_text(bool v6, int type, int code)
{
    if (!v6) {
        static const char *un[] = { "Network unreachable", "Host unreachable", "Protocol unreachable", "Port unreachable",
                                    "Packet too big, fragmentation needed" };
        switch (type) {
        case 0: return "Ping reply";
        case 3: return code < LEN(un) ? un[code] : code == 13 || code == 9 || code == 10 ? "Blocked by a firewall" : "Destination unreachable";
        case 5: return "Redirect to a better router";
        case 8: return "Ping request";
        case 11: return "Time to live ran out on the way";
        }
        return "ICMP message";
    }
    switch (type) {
    case 1: return code == 4 ? "Port unreachable" : code == 1 ? "Blocked by a firewall" : "Destination unreachable";
    case 2: return "Packet too big";
    case 3: return "Hop limit ran out on the way";
    case 128: return "Ping request";
    case 129: return "Ping reply";
    case 130: case 131: case 132: case 143: return "Multicast membership";
    case 133: return "Looking for a router";
    case 134: return "Router advertisement";
    case 135: return "Who has this address?";
    case 136: return "I have this address";
    }
    return "ICMPv6 message";
}

static const char *dhcp_type(const u8 *p, int n)
{
    static const char *t[] = { "message", "Discover: looking for an address", "Offer: here is an address", "Request: I will take it",
                               "Decline", "Ack: the address is yours", "Nak: refused", "Release", "Inform" };
    for (int o = 240; o + 2 < n && p[o] != 255;) {
        if (!p[o]) { o++; continue; }
        if (p[o] == 53) return p[o + 2] < LEN(t) ? t[p[o + 2]] : t[0];
        o += 2 + p[o + 1];
    }
    return t[0];
}

static bool texty(const u8 *p, int n)
{
    n = MIN(n, 48);
    if (n < 3) return false;
    for (int i = 0; i < n; i++)
        if ((p[i] < 32 || p[i] > 126) && p[i] != '\r' && p[i] != '\n' && p[i] != '\t') return false;
    return true;
}

static void dns_summary(const Dns *q, char *out, size_t size)
{
    if (!(q->flags & 0x8000)) {
        snprintf(out, size, "Where is %.200s? (%s)", q->q, dns_type(q->qtype));
        return;
    }
    int rc = q->flags & 15;
    if (rc) { snprintf(out, size, "%.200s: %s", q->q, dns_rcode(rc)); return; }
    const DnsRR *best = NULL;
    for (int i = 0; i < q->nrr; i++)
        if (!best || (q->rr[i].addr.v && !best->addr.v)) best = &q->rr[i];
    if (!best) snprintf(out, size, "%.200s: nothing of type %s", q->q, dns_type(q->qtype));
    else snprintf(out, size, "%.160s is at %s%s", q->q, best->text, q->nrr > 1 ? " and more" : "");
}

void summary(const u8 *d, const Info *in, const char *svc, char *out, size_t size)
{
    const u8 *p = in->pay >= 0 ? d + in->pay : d;
    int n = in->pay >= 0 ? in->paylen : 0;
    char b[32], x[64], y[64];

    if (in->proto == P_ARP) {
        addr_str(&in->src, x, sizeof x);
        addr_str(&in->dst, y, sizeof y);
        if (in->arpop == 1) snprintf(out, size, addr_eq(&in->src, &in->dst) ? "I am %s" : "Who has %s? Tell %s", y, x);
        else {
            Addr m = addr_make(2, d + in->l3 + 8);
            snprintf(out, size, "%s is at %s", x, addr_str(&m, y, sizeof y));
        }
        return;
    }
    if (in->proto == P_L2) {
        snprintf(out, size, in->eth == 0x88cc ? "Switch announcement (LLDP)" : in->eth < 0x600 ? "Network equipment control frame" : "Ethernet type 0x%04x", in->eth);
        return;
    }
    if (in->morefrag) { snprintf(out, size, "Fragment, %s", fmt_bytes((u64)in->paywire, b, sizeof b)); return; }
    if (in->proto == P_ICMP || in->proto == P_ICMP6) {
        const char *t = icmp_text(in->proto == P_ICMP6, in->itype, in->icode);
        if (in->proto == P_ICMP6 && (in->itype == 135 || in->itype == 136) && in->l4 + 24 <= in->pay + n) {
            Addr a = addr_make(6, d + in->l4 + 8);
            snprintf(out, size, in->itype == 135 ? "Who has %s?" : "I have %s", addr_str(&a, x, sizeof x));
        } else snprintf(out, size, "%s", t);
        return;
    }
    if (in->proto == P_TCP) {
        if (in->tcpfl & TF_RST) { snprintf(out, size, in->tcpfl & TF_ACK && !in->seq ? "Refused, nobody listens here (RST)" : "Connection cut (RST)"); return; }
        if (in->tcpfl & TF_SYN) { snprintf(out, size, in->tcpfl & TF_ACK ? "Accepted (SYN, ACK)" : "Open connection (SYN)"); return; }
        if (!in->paywire) {
            if (in->tcpfl & TF_FIN) snprintf(out, size, "Finished (FIN)");
            else snprintf(out, size, in->win ? "Received (ACK)" : "Wait, buffer is full (zero window)");
            return;
        }
    }
    if (dns_port(in)) {
        Dns q;
        if (dns_parse(p, n, &q)) { dns_summary(&q, out, size); return; }
    }
    if (tls_record(p, n) && in->proto == P_TCP) {
        Tls t;
        if (p[0] == 22 && n > 5 && p[5] == 1) {
            if (tls_hello(p + 5, n - 5, &t) && t.sni[0]) snprintf(out, size, "TLS hello, asks for %s", t.sni);
            else snprintf(out, size, "TLS hello from the client");
        } else if (p[0] == 22 && n > 5 && p[5] == 2) {
            snprintf(out, size, "TLS hello from the server%s%s", tls_hello(p + 5, n - 5, &t) ? ", " : "", t.ver ? tls_ver(t.ver) : "");
        } else if (p[0] == 22) snprintf(out, size, "TLS handshake");
        else if (p[0] == 21) snprintf(out, size, "TLS alert");
        else if (p[0] == 20) snprintf(out, size, "TLS switches to encryption");
        else snprintf(out, size, "Encrypted data, %s", fmt_bytes((u64)in->paywire, b, sizeof b));
        return;
    }
    if (http_first(p, n)) {
        char line[160], host[96] = "";
        clean(line, sizeof line, p, (size_t)line_end(p, n, 0));
        char *h = strstr(line, " HTTP/1.");
        if (h) *h = 0;
        if (line[0] != 'H' || line[1] != 'T') http_header(p, n, "Host", host, sizeof host);
        snprintf(out, size, "%s%s%s", line, host[0] ? "  on " : "", host);
        return;
    }
    if (in->proto == P_UDP && in->ports) {
        if ((in->sport == 67 || in->sport == 68) && n > 240) { snprintf(out, size, "DHCP %s", dhcp_type(p, n)); return; }
        if ((in->sport == 123 || in->dport == 123) && n >= 48) {
            snprintf(out, size, (p[0] & 7) == 3 ? "What time is it?" : (p[0] & 7) == 4 ? "The time is ..." : "Time synchronization");
            return;
        }
        u32 v;
        if (quic_long(p, n, &v)) {
            int t = p[0] >> 4 & 3;
            snprintf(out, size, !v ? "QUIC version negotiation" : t == 0 ? "QUIC hello" : t == 1 ? "QUIC early data" : t == 2 ? "QUIC handshake" : "QUIC retry");
            return;
        }
        if (svc && !strcmp(svc, "QUIC")) { snprintf(out, size, "Encrypted data, %s", fmt_bytes((u64)in->paywire, b, sizeof b)); return; }
        if (n >= 20 && be32(p + 4) == 0x2112a442) { snprintf(out, size, "STUN: finding a way through the router"); return; }
    }
    if (texty(p, n)) {
        char line[160];
        const char *secret = NULL;
        clean(line, sizeof line, p, (size_t)line_end(p, n, 0));
        if (!strncasecmp(line, "PASS ", 5)) secret = "PASS ********";
        snprintf(out, size, "\"%s\"", secret ? secret : line);
        return;
    }
    if (in->paywire) snprintf(out, size, "Data, %s", fmt_bytes((u64)in->paywire, b, sizeof b));
    else snprintf(out, size, "%s packet", proto_name(in->proto));
}

/* ---- the full tree for the packet view --------------------------------- */

static void PRINTF(5, 6) F(Tree *t, int depth, int off, int len, const char *fmt, ...)
{
    va_list ap;
    if (t->n >= LEN(t->f)) return;
    Field *f = &t->f[t->n++];
    f->depth = (u8)depth;
    f->off = off;
    f->len = MAX(0, len);
    va_start(ap, fmt);
    vsnprintf(f->text, sizeof f->text, fmt, ap);
    va_end(ap);
}

static const char *eth_name(int e)
{
    switch (e) {
    case 0x0800: return "IPv4";
    case 0x0806: return "ARP";
    case 0x86dd: return "IPv6";
    case 0x8100: return "VLAN";
    case 0x88cc: return "LLDP";
    case 0x8863: case 0x8864: return "PPPoE";
    case 0x888e: return "802.1X";
    }
    return e < 0x600 ? "length" : "unknown";
}

static void tree_tcp_options(Tree *t, const u8 *d, int o, int end)
{
    while (o < end && t->n < LEN(t->f)) {
        int k = d[o], l;
        if (k == 0) return;
        if (k == 1) { o++; continue; }
        if (o + 2 > end || (l = d[o + 1]) < 2 || o + l > end) { F(t, 1, o, end - o, "Damaged options"); return; }
        if (k == 2 && l == 4) F(t, 1, o, l, "Option: largest segment %d bytes", be16(d + o + 2));
        else if (k == 3 && l == 3) F(t, 1, o, l, "Option: window scale x%d", 1 << MIN(14, d[o + 2]));
        else if (k == 4) F(t, 1, o, l, "Option: selective ACK allowed");
        else if (k == 5) F(t, 1, o, l, "Option: selective ACK, %d blocks", (l - 2) / 8);
        else if (k == 8 && l == 10) F(t, 1, o, l, "Option: timestamps %u, echo %u", be32(d + o + 2), be32(d + o + 6));
        else F(t, 1, o, l, "Option %d, %d bytes", k, l);
        o += l;
    }
}

static void tree_dns(Tree *t, const u8 *d, int base, int n)
{
    static const char *sect[] = { "Answer", "Authority", "Additional" };
    const u8 *p = d + base;
    Dns q;
    char nm[256];
    F(t, 0, base, n, "DNS, name lookup");
    if (!dns_parse(p, n, &q)) { F(t, 1, base, n, "Not readable as DNS"); return; }
    F(t, 1, base, 2, "Id: 0x%04x", q.id);
    F(t, 1, base + 2, 2, "%s, %s%s%s", q.flags & 0x8000 ? "Reply" : "Question", dns_rcode(q.flags & 15),
      q.flags & 0x0200 ? ", cut short" : "", q.flags & 0x0400 ? ", authoritative" : "");
    int off = 12;
    for (int i = 0; i < q.qd; i++) {
        int s = off;
        off = dns_name(p, n, off, nm, sizeof nm);
        if (off < 0 || off + 4 > n) return;
        off += 4;
        F(t, 1, base + s, off - s, "Question: %.100s  %s", nm, dns_type(be16(p + off - 4)));
    }
    for (int sec = 0; sec < 3; sec++) {
        int cnt = be16(p + 6 + sec * 2);
        for (int i = 0; i < cnt; i++) {
            int s = off;
            char val[128] = "", ttl[32];
            off = dns_name(p, n, off, nm, sizeof nm);
            if (off < 0 || off + 10 > n) return;
            int type = be16(p + off), l = be16(p + off + 8), rd = off + 10;
            u32 life = be32(p + off + 4);
            if (rd + l > n) return;
            if ((type == 1 && l == 4) || (type == 28 && l == 16)) {
                Addr a = addr_make(l == 4 ? 4 : 6, p + rd);
                addr_str(&a, val, sizeof val);
            } else if (type == 5 || type == 12 || type == 2) {
                char tmp[256];
                if (dns_name(p, n, rd, tmp, sizeof tmp) > 0) snprintf(val, sizeof val, "%.120s", tmp);
            } else if (type == 16 && l > 1) clean(val, sizeof val, p + rd + 1, (size_t)MIN(l - 1, p[rd]));
            else snprintf(val, sizeof val, "%d bytes", l);
            off = rd + l;
            if (type == 41) F(t, 1, base + s, off - s, "%s: extended DNS options", sect[sec]);
            else F(t, 1, base + s, off - s, "%s: %.60s  %s  %.60s  (valid %s)", sect[sec], nm, dns_type(type), val,
                   fmt_dur((i64)(life & 0x7fffffff) * SEC, ttl, sizeof ttl));
            if (t->n >= LEN(t->f)) return;
        }
    }
}

static void tree_tls(Tree *t, const u8 *d, int base, int n)
{
    static const char *rt[] = { "Change cipher", "Alert", "Handshake", "Encrypted data" };
    static const char *hs[] = { "Hello request", "Client hello", "Server hello", NULL, "Session ticket", NULL, NULL, NULL, "Encrypted extensions",
                                NULL, NULL, "Certificate", "Server key exchange", "Certificate request", "Server hello done",
                                "Certificate verify", "Client key exchange", NULL, NULL, NULL, "Finished" };
    int off = 0;
    while (tls_record(d + base + off, n - off) && t->n < LEN(t->f)) {
        const u8 *p = d + base + off;
        int l = be16(p + 3), have = MIN(l, n - off - 5);
        F(t, 0, base + off, 5 + have, "TLS, %s%s", rt[p[0] - 20], have < l ? " (continues in the next packet)" : "");
        F(t, 1, base + off + 1, 2, "Record version: %s", tls_ver(be16(p + 1)));
        F(t, 1, base + off + 3, 2, "Length: %d", l);
        if (p[0] == 22 && have >= 4) {
            int ht = p[5], hl = (int)be24(p + 6);
            const char *nm = ht < LEN(hs) ? hs[ht] : NULL;
            if (nm && hl <= 65536) F(t, 1, base + off + 5, MIN(have, hl + 4), "Message: %s", nm);
            else F(t, 1, base + off + 5, have, "Encrypted message");
            Tls x;
            if (nm && tls_hello(p + 5, have, &x)) {
                if (x.sni[0]) F(t, 1, base + off + 5, MIN(have, hl + 4), "Asks for: %s", x.sni);
                if (x.alpn[0]) F(t, 1, base + off + 5, MIN(have, hl + 4), "Application protocol: %s", x.alpn);
                F(t, 1, base + off + 5, MIN(have, hl + 4), "%s: %s", ht == 1 ? "Newest version offered" : "Version chosen", tls_ver(x.ver));
                if (ht == 2) F(t, 1, base + off + 5, MIN(have, hl + 4), "Cipher suite: 0x%04x", x.cipher);
            }
        } else if (p[0] == 21 && have == 2)
            F(t, 1, base + off + 5, 2, "%s, code %d", p[5] == 2 ? "Fatal" : "Warning", p[6]);
        off += 5 + l;
        if (off >= n) return;
    }
    if (off < n) F(t, 0, base + off, n - off, "Rest of an earlier message, %d bytes", n - off);
}

static void tree_text(Tree *t, const u8 *d, int base, int n, const char *name)
{
    int off = 0;
    F(t, 0, base, n, "%s", name);
    while (off < n && t->n < LEN(t->f)) {
        char line[128];
        int e = line_end(d + base, n, off);
        if (e == off) break;
        bool secret = (e - off > 14 && !strncasecmp((const char *)d + base + off, "authorization:", 14)) ||
                      (e - off > 5 && !strncasecmp((const char *)d + base + off, "PASS ", 5));
        clean(line, sizeof line, d + base + off, (size_t)(secret ? MIN(e - off, 14) : e - off));
        if (secret && line[4] == ' ') line[5] = 0;
        F(t, 1, base + off, e - off, "%s%s", line, secret ? " (hidden here, readable in the bytes)" : "");
        off = e;
        if (off < n && d[base + off] == '\r') off++;
        if (off < n && d[base + off] == '\n') off++;
    }
    if (off < n) F(t, 1, base + off, n - off, "Body, %d bytes", n - off);
}

static void tree_dhcp(Tree *t, const u8 *d, int base, int n)
{
    const u8 *p = d + base;
    char x[64];
    F(t, 0, base, n, "DHCP, address assignment");
    if (n < 240) return;
    F(t, 1, base, 1, "%s", p[0] == 1 ? "From client" : "From server");
    Addr a = addr_make(4, p + 16);
    if (be32(p + 16)) F(t, 1, base + 16, 4, "Offered address: %s", addr_str(&a, x, sizeof x));
    a = addr_make(2, p + 28);
    F(t, 1, base + 28, 6, "Client device: %s", addr_str(&a, x, sizeof x));
    for (int o = 240; o + 2 <= n && p[o] != 255 && t->n < LEN(t->f);) {
        if (!p[o]) { o++; continue; }
        int k = p[o], l = p[o + 1];
        const u8 *v = p + o + 2;
        if (o + 2 + l > n) return;
        if (k == 53) F(t, 1, base + o, l + 2, "Message: %s", dhcp_type(p, n));
        else if ((k == 1 || k == 3 || k == 6 || k == 50 || k == 54 || k == 28) && l >= 4) {
            a = addr_make(4, v);
            F(t, 1, base + o, l + 2, "%s: %s", k == 1 ? "Netmask" : k == 3 ? "Router" : k == 6 ? "Name server" : k == 50 ? "Wanted address" : k == 54 ? "DHCP server" : "Broadcast",
              addr_str(&a, x, sizeof x));
        } else if (k == 12 || k == 15 || k == 60) {
            char s[80];
            clean(s, sizeof s, v, (size_t)l);
            F(t, 1, base + o, l + 2, "%s: %s", k == 12 ? "Host name" : k == 15 ? "Domain" : "Vendor", s);
        } else if (k == 51 && l == 4) F(t, 1, base + o, l + 2, "Lease time: %s", fmt_dur((i64)be32(v) * SEC, x, sizeof x));
        else F(t, 1, base + o, l + 2, "Option %d, %d bytes", k, l);
        o += 2 + l;
    }
}

void tree_build(const u8 *d, u32 cap, u32 len, u16 link, Tree *t)
{
    Info in;
    char x[64], y[64];
    t->n = 0;
    parse(d, cap, len, link, &in);
    if (cap < len) F(t, 0, 0, (int)cap, "Packet cut: %u of %u bytes were captured", cap, len);
    int lh = in.l3 >= 0 ? in.l3 : (int)cap;
    if (link == L_ETH) {
        F(t, 0, 0, lh, "Ethernet, %s", eth_name(in.eth));
        if (cap >= 14) {
            Addr a = addr_make(2, d), b = addr_make(2, d + 6);
            F(t, 1, 0, 6, "To: %s%s", addr_str(&a, x, sizeof x), !memcmp(d, "\377\377\377\377\377\377", 6) ? " (everyone)" : d[0] & 1 ? " (group)" : "");
            F(t, 1, 6, 6, "From: %s%s", addr_str(&b, y, sizeof y), d[6] & 2 ? " (locally assigned)" : "");
            F(t, 1, 12, 2, "Type: 0x%04x", be16(d + 12));
            if (in.vlan) F(t, 1, 14, 2, "VLAN: %d", in.vlan);
        }
    } else if (lh > 0) F(t, 0, 0, lh, "Link header, type %d", link);
    if (in.l3 < 0) return;
    int o = in.l3;

    if (in.proto == P_ARP) {
        Addr m = addr_make(2, d + o + 8), w = addr_make(2, d + o + 18);
        F(t, 0, o, 28, "ARP, finding devices");
        F(t, 1, o + 6, 2, "%s", in.arpop == 1 ? "Question" : in.arpop == 2 ? "Reply" : "Other operation");
        F(t, 1, o + 8, 6, "Sender device: %s", addr_str(&m, x, sizeof x));
        F(t, 1, o + 14, 4, "Sender address: %s", addr_str(&in.src, x, sizeof x));
        F(t, 1, o + 18, 6, "Target device: %s", addr_str(&w, x, sizeof x));
        F(t, 1, o + 24, 4, "Target address: %s", addr_str(&in.dst, x, sizeof x));
        return;
    }
    if (in.eth == 0x0800 && in.l4 >= 0) {
        int fr = be16(d + o + 6);
        F(t, 0, o, in.l4 - o, "IPv4, %s", proto_name(in.proto));
        F(t, 1, o + 12, 4, "From: %s", addr_str(&in.src, x, sizeof x));
        F(t, 1, o + 16, 4, "To: %s", addr_str(&in.dst, x, sizeof x));
        F(t, 1, o + 8, 1, "Hops left (TTL): %d", in.ttl);
        F(t, 1, o + 9, 1, "Protocol: %d, %s", in.proto, proto_name(in.proto));
        F(t, 1, o + 2, 2, "Total length: %d", be16(d + o + 2));
        F(t, 1, o + 4, 2, "Identification: 0x%04x", be16(d + o + 4));
        F(t, 1, o + 6, 2, "Fragments: %s%s, offset %d", fr & 0x4000 ? "not allowed" : "allowed", fr & 0x2000 ? ", more follow" : "", (fr & 0x1fff) * 8);
        F(t, 1, o + 1, 1, "Priority (DSCP): %d%s", d[o + 1] >> 2, (d[o + 1] & 3) == 3 ? ", congestion on the way" : "");
        F(t, 1, o, 1, "Header length: %d", (d[o] & 15) * 4);
        F(t, 1, o + 10, 2, "Header checksum: 0x%04x", be16(d + o + 10));
    } else if (in.eth == 0x86dd && in.l4 >= 0) {
        F(t, 0, o, in.l4 - o, "IPv6, %s", proto_name(in.proto));
        F(t, 1, o + 8, 16, "From: %s", addr_str(&in.src, x, sizeof x));
        F(t, 1, o + 24, 16, "To: %s", addr_str(&in.dst, x, sizeof x));
        F(t, 1, o + 7, 1, "Hops left: %d", in.ttl);
        F(t, 1, o + 4, 2, "Payload length: %d", be16(d + o + 4));
        F(t, 1, o + 1, 3, "Flow label: 0x%05x", be24(d + o + 1) & 0xfffff);
        if (in.l4 > o + 40) F(t, 1, o + 40, in.l4 - o - 40, "Extension headers");
    } else {
        if ((int)cap > o) F(t, 0, o, (int)cap - o, "Data, %d bytes", (int)cap - o);
        return;
    }
    if (in.morefrag) { F(t, 0, in.pay, in.paylen, "Fragment of a larger packet, %d bytes", in.paylen); return; }
    o = in.l4;
    if (in.proto == P_TCP && in.ports) {
        u8 fl = in.tcpfl;
        F(t, 0, o, in.pay - o, "TCP, port %d to %d", in.sport, in.dport);
        F(t, 1, o, 2, "From port: %d", in.sport);
        F(t, 1, o + 2, 2, "To port: %d", in.dport);
        F(t, 1, o + 4, 4, "Sequence: %u", in.seq);
        F(t, 1, o + 8, 4, "Acknowledges: %u", in.ack);
        F(t, 1, o + 13, 1, "Flags:%s%s%s%s%s%s%s%s", fl & TF_SYN ? " SYN" : "", fl & TF_ACK ? " ACK" : "", fl & TF_PSH ? " PSH" : "", fl & TF_FIN ? " FIN" : "",
          fl & TF_RST ? " RST" : "", fl & TF_URG ? " URG" : "", fl & 64 ? " ECE" : "", fl & 128 ? " CWR" : "");
        F(t, 1, o + 14, 2, "Window: %d", in.win);
        F(t, 1, o + 16, 2, "Checksum: 0x%04x", be16(d + o + 16));
        tree_tcp_options(t, d, o + 20, in.pay);
    } else if (in.proto == P_UDP && in.ports) {
        F(t, 0, o, 8, "UDP, port %d to %d", in.sport, in.dport);
        F(t, 1, o, 2, "From port: %d", in.sport);
        F(t, 1, o + 2, 2, "To port: %d", in.dport);
        F(t, 1, o + 4, 2, "Length: %d", be16(d + o + 4));
        F(t, 1, o + 6, 2, "Checksum: 0x%04x", be16(d + o + 6));
    } else if ((in.proto == P_ICMP || in.proto == P_ICMP6) && in.pay >= o + 4) {
        F(t, 0, o, in.pay - o, "%s, %s", proto_name(in.proto), icmp_text(in.proto == P_ICMP6, in.itype, in.icode));
        F(t, 1, o, 1, "Type: %d", in.itype);
        F(t, 1, o + 1, 1, "Code: %d", in.icode);
        F(t, 1, o + 2, 2, "Checksum: 0x%04x", be16(d + o + 2));
        if (in.pay >= o + 8 && (in.itype == 8 || in.itype == 0 || in.itype == 128 || in.itype == 129)) F(t, 1, o + 6, 2, "Sequence: %d", be16(d + o + 6));
    }
    const u8 *p = d + in.pay;
    int n = in.paylen;
    if (n <= 0) return;
    u32 v;
    if (dns_port(&in)) tree_dns(t, d, in.pay, n);
    else if (in.proto == P_TCP && tls_record(p, n)) tree_tls(t, d, in.pay, n);
    else if (http_first(p, n)) tree_text(t, d, in.pay, n, in.proto == P_UDP ? "SSDP, finding devices" : "HTTP");
    else if (in.proto == P_UDP && (in.sport == 67 || in.sport == 68)) tree_dhcp(t, d, in.pay, n);
    else if (in.proto == P_UDP && (in.sport == 123 || in.dport == 123) && n >= 48) {
        F(t, 0, in.pay, n, "NTP, time synchronization");
        F(t, 1, in.pay, 1, "Version %d, mode %d", p[0] >> 3 & 7, p[0] & 7);
        F(t, 1, in.pay + 1, 1, "Distance from a reference clock: %d", p[1]);
    } else if (in.proto == P_UDP && quic_long(p, n, &v) && n >= 7) {
        F(t, 0, in.pay, n, "QUIC, encrypted web transport");
        F(t, 1, in.pay + 1, 4, "Version: 0x%08x", v);
        F(t, 1, in.pay + 5, MIN(1 + p[5], n - 5), "Connection id: %d bytes", p[5]);
    } else if (texty(p, n)) tree_text(t, d, in.pay, n, "Text");
    else F(t, 0, in.pay, n, "Data, %d bytes", n);
}
