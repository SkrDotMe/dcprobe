/* Live capture with an AF_PACKET ring. The kernel structures are written out
   here, so no kernel header package is needed for building.

   Opening a capture socket and finding out which program owns a connection
   need rights that decoding does not. A small helper process keeps the rights
   and never looks at packets; the main process gives them up at the start. */
#define _GNU_SOURCE
#include "dcprobe.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AF_PACKET
#define AF_PACKET 17
#endif
#ifndef SOL_PACKET
#define SOL_PACKET 263
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

struct ll_addr { u16 family, protocol; int ifindex; u16 hatype; u8 pkttype, halen, addr[8]; };
struct ll_mreq { int ifindex; u16 type, alen; u8 address[8]; };
struct ring_req { u32 block_size, block_nr, frame_size, frame_nr, retire_ms, priv, feature; };
struct ring_block { u32 version, priv, status, num, first, len; u64 seq; u32 ts[4]; };
struct ring_pkt { u32 next, sec, nsec, snaplen, len, status; u16 mac, net; u32 hash, vlan_tci; u16 vlan_tpid, pad; u8 pad2[8]; };
enum { PKT_MEMBERSHIP = 1, PKT_RING = 5, PKT_STATS = 6, PKT_VERSION = 10 };
enum { BLOCK = 1 << 20, NBLOCK = 16 };

static int helper = -1, sock = -1;
static u8 *ring;
static u32 cur;
static bool asked;

/* ---- interfaces -------------------------------------------------------- */

static u64 if_bytes(const char *name)
{
    char path[128], b[64];
    u64 sum = 0;
    static const char *k[] = { "rx_bytes", "tx_bytes" };
    for (int i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "/sys/class/net/%s/statistics/%s", name, k[i]);
        if (read_line_file(path, b, sizeof b)) sum += strtoull(b, NULL, 10);
    }
    return sum;
}

int iface_list(Iface *out, int max)
{
    struct ifaddrs *all, *a;
    int n = 0;
    if (getifaddrs(&all)) return 0;
    for (a = all; a; a = a->ifa_next) {
        int i = 0;
        if (!a->ifa_name) continue;
        while (i < n && strcmp(out[i].name, a->ifa_name)) i++;
        if (i == n) {
            if (n == max) continue;
            memset(&out[n], 0, sizeof out[n]);
            snprintf(out[n].name, sizeof out[n].name, "%.31s", a->ifa_name);
            out[n].up = (a->ifa_flags & IFF_UP) && (a->ifa_flags & IFF_RUNNING);
            out[n].bytes = if_bytes(a->ifa_name);
            n++;
        }
        if (!a->ifa_addr) continue;
        if (a->ifa_addr->sa_family == AF_INET) {
            Addr x = addr_make(4, (const u8 *)&((struct sockaddr_in *)(void *)a->ifa_addr)->sin_addr);
            addr_str(&x, out[i].addr, sizeof out[i].addr);
        } else if (a->ifa_addr->sa_family == AF_INET6 && !out[i].addr[0]) {
            Addr x = addr_make(6, (const u8 *)&((struct sockaddr_in6 *)(void *)a->ifa_addr)->sin6_addr);
            addr_str(&x, out[i].addr, sizeof out[i].addr);
        }
    }
    freeifaddrs(all);
    return n;
}

static void my_addresses(void)
{
    struct ifaddrs *all, *a;
    S.live = true;
    S.nmine = 0;
    if (getifaddrs(&all)) return;
    for (a = all; a && S.nmine < LEN(S.mine); a = a->ifa_next) {
        if (!a->ifa_addr) continue;
        if (a->ifa_addr->sa_family == AF_INET) S.mine[S.nmine++] = addr_make(4, (const u8 *)&((struct sockaddr_in *)(void *)a->ifa_addr)->sin_addr);
        else if (a->ifa_addr->sa_family == AF_INET6) S.mine[S.nmine++] = addr_make(6, (const u8 *)&((struct sockaddr_in6 *)(void *)a->ifa_addr)->sin6_addr);
    }
    freeifaddrs(all);
}

/* The interface that leads to the internet. */
void iface_default(char *out, size_t size)
{
    char line[256], name[32];
    unsigned long dst, best = ~0ul;
    unsigned metric, flags;
    snprintf(out, size, "any");
    FILE *f = fopen("/proc/net/route", "re");
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "%31s %lx %*x %x %*d %*d %u", name, &dst, &flags, &metric) == 4 && !dst && flags & 1 && metric < best) {
            best = metric;
            snprintf(out, size, "%s", name);
        }
    if (f) fclose(f);
    if (best != ~0ul) return;
    f = fopen("/proc/net/ipv6_route", "re");
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, "00000000000000000000000000000000 00 ", 36)) {
            char *p = strrchr(line, ' ');
            if (p && strncmp(p + 1, "lo", 2)) { snprintf(out, size, "%s", p + 1); out[strcspn(out, " \n")] = 0; break; }
        }
    if (f) fclose(f);
}

/* ---- the helper process ------------------------------------------------ */

typedef struct { u8 proto; Addr l, r; u16 lp, rp; u32 pid; char app[20]; } Owner;
typedef struct { u64 inode; Owner o; } Sock;

static bool all_write(int fd, const void *p, size_t n)
{
    for (const u8 *b = p; n;) {
        ssize_t k = send(fd, b, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        b += k;
        n -= (size_t)k;
    }
    return true;
}

static bool all_read(int fd, void *p, size_t n)
{
    for (u8 *b = p; n;) {
        ssize_t k = read(fd, b, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        b += k;
        n -= (size_t)k;
    }
    return true;
}

/* /proc/net/tcp shows addresses as 32-bit words in the byte order of the machine. */
static bool proc_addr(const char *s, Addr *a, u16 *port)
{
    u32 w[4];
    const char *c = strchr(s, ':');
    int n = c ? (int)(c - s) / 8 : 0;
    if (n != 1 && n != 4) return false;
    for (int i = 0; i < n; i++) {
        char t[9];
        memcpy(t, s + i * 8, 8);
        t[8] = 0;
        w[i] = (u32)strtoul(t, NULL, 16);
    }
    *port = (u16)strtoul(c + 1, NULL, 16);
    *a = addr_make(n == 1 ? 4 : 6, (const u8 *)w);
    static const u8 mapped[12] = { [10] = 0xff, [11] = 0xff };
    if (n == 4 && !memcmp(a->b, mapped, 12)) { u8 v4[4]; memcpy(v4, a->b + 12, 4); *a = addr_make(4, v4); }
    return true;
}

static int by_inode(const void *a, const void *b)
{
    u64 x = ((const Sock *)a)->inode, y = ((const Sock *)b)->inode;
    return x < y ? -1 : x > y;
}

static void send_owners(int fd)
{
    static const struct { const char *path; u8 proto; } tab[] = {
        { "/proc/net/tcp", P_TCP }, { "/proc/net/tcp6", P_TCP }, { "/proc/net/udp", P_UDP }, { "/proc/net/udp6", P_UDP } };
    Sock *s = NULL;
    u32 n = 0, cap = 0, m = 0;
    char line[512];
    for (int i = 0; i < 4; i++) {
        FILE *f = fopen(tab[i].path, "re");
        while (f && fgets(line, sizeof line, f)) {
            char l[80], r[80];
            unsigned long long ino;
            unsigned st;
            if (sscanf(line, " %*d: %79s %79s %x %*s %*s %*s %*u %*u %llu", l, r, &st, &ino) != 4 || !ino) continue;
            if (tab[i].proto == P_TCP && st == 10) continue;           /* listening */
            if (n == cap) s = xrealloc(s, (cap = cap ? cap * 2 : 256) * sizeof *s);
            memset(&s[n], 0, sizeof s[n]);
            s[n].inode = ino;
            s[n].o.proto = tab[i].proto;
            if (proc_addr(l, &s[n].o.l, &s[n].o.lp) && proc_addr(r, &s[n].o.r, &s[n].o.rp)) n++;
        }
        if (f) fclose(f);
    }
    if (n) qsort(s, n, sizeof *s, by_inode);
    DIR *proc = n ? opendir("/proc") : NULL;
    for (struct dirent *e; proc && (e = readdir(proc));) {
        char path[320], comm[32] = "";
        if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
        snprintf(path, sizeof path, "/proc/%s/fd", e->d_name);
        DIR *d = opendir(path);
        if (!d) continue;
        for (struct dirent *x; (x = readdir(d));) {
            char to[64];
            Sock key = { 0 };
            ssize_t l = readlinkat(dirfd(d), x->d_name, to, sizeof to - 1);
            if (l < 9) continue;
            to[l] = 0;
            if (strncmp(to, "socket:[", 8)) continue;
            key.inode = strtoull(to + 8, NULL, 10);
            Sock *hit = bsearch(&key, s, n, sizeof *s, by_inode);
            if (!hit || hit->o.pid) continue;
            if (!comm[0]) {
                snprintf(path, sizeof path, "/proc/%s/comm", e->d_name);
                if (!read_line_file(path, comm, sizeof comm)) break;
            }
            hit->o.pid = (u32)strtoul(e->d_name, NULL, 10);
            snprintf(hit->o.app, sizeof hit->o.app, "%.19s", comm);
        }
        closedir(d);
    }
    if (proc) closedir(proc);
    for (u32 i = 0; i < n; i++) if (s[i].o.pid) s[m++] = s[i];
    bool ok = all_write(fd, &m, sizeof m);
    for (u32 i = 0; ok && i < m; i++) ok = all_write(fd, &s[i].o, sizeof s[i].o);
    free(s);
}

static int open_socket(const char *name, int *err)
{
    struct ll_addr a = { .family = AF_PACKET, .protocol = htons(3) };
    int v = 2, s = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);          /* no packets before bind */
    if (s < 0) { *err = errno; return -1; }
    if (strcmp(name, "any")) {
        a.ifindex = (int)if_nametoindex(name);
        if (!a.ifindex) { *err = ENODEV; close(s); return -1; }
    }
    struct ring_req rq = { BLOCK, NBLOCK, 2048, BLOCK / 2048 * NBLOCK, 60, 0, 0 };
    if (setsockopt(s, SOL_PACKET, PKT_VERSION, &v, sizeof v) || setsockopt(s, SOL_PACKET, PKT_RING, &rq, sizeof rq)) {
        /* Some sandboxes have no ring. Plain reading works everywhere. */
        close(s);
        s = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
        if (s < 0) { *err = errno; return -1; }
        v = 8 << 20;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
        v = 1;
        setsockopt(s, SOL_SOCKET, SO_TIMESTAMP, &v, sizeof v);
    }
    if (a.ifindex) {
        struct ll_mreq m = { .ifindex = a.ifindex, .type = 1 };
        setsockopt(s, SOL_PACKET, PKT_MEMBERSHIP, &m, sizeof m);           /* promiscuous, if it works */
    }
    if (bind(s, (struct sockaddr *)(void *)&a, sizeof a)) { *err = errno; close(s); return -1; }
    return s;
}

static void send_fd(int to, int fd, int err)
{
    union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr h; } u;
    struct iovec io = { &err, sizeof err };
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1 };
    if (fd >= 0) {
        memset(&u, 0, sizeof u);
        m.msg_control = u.b;
        m.msg_controllen = sizeof u.b;
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof fd);
        memcpy(CMSG_DATA(c), &fd, sizeof fd);
    }
    while (sendmsg(to, &m, MSG_NOSIGNAL) < 0 && errno == EINTR);
}

static int recv_fd(int from, int *err)
{
    union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr h; } u;
    struct iovec io = { err, sizeof *err };
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = u.b, .msg_controllen = sizeof u.b };
    int fd = -1;
    ssize_t k;
    while ((k = recvmsg(from, &m, MSG_CMSG_CLOEXEC)) < 0 && errno == EINTR);
    if (k != sizeof *err) { *err = EPIPE; return -1; }
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (c && c->cmsg_type == SCM_RIGHTS) memcpy(&fd, CMSG_DATA(c), sizeof fd);
    return fd;
}

static void helper_main(int fd)
{
    char msg[40];
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGTSTP, SIG_IGN);
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    while (all_read(fd, msg, sizeof msg)) {
        msg[sizeof msg - 1] = 0;
        if (msg[0] == 'O') {
            int err = 0, s = open_socket(msg + 1, &err);
            send_fd(fd, s, err);
            if (s >= 0) close(s);
        } else send_owners(fd);
    }
    _exit(0);
}

static bool give_up_rights(void)
{
    const char *u = getenv("SUDO_UID"), *g = getenv("SUDO_GID");
    if (!geteuid() && u && g) {
        gid_t gid = (gid_t)strtoul(g, NULL, 10);
        uid_t uid = (uid_t)strtoul(u, NULL, 10);
        if (uid && (setgroups(0, NULL) || setresgid(gid, gid, gid) || setresuid(uid, uid, uid) || !setuid(0))) return false;
    }
    struct { u32 version; int pid; } h = { 0x20080522, 0 };
    struct { u32 eff, perm, inh; } none[2];
    memset(none, 0, sizeof none);
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    return syscall(SYS_capset, &h, none) == 0;
}

bool cap_start(void)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv)) return false;
    fflush(NULL);
    pid_t p = fork();
    if (p < 0) return false;
    if (!p) { close(sv[0]); helper_main(sv[1]); }
    close(sv[1]);
    helper = sv[0];
    if (!give_up_rights()) die("could not give up root rights");
    return true;
}

static bool ask(char what, const char *arg)
{
    char msg[40];
    memset(msg, 0, sizeof msg);
    msg[0] = what;
    snprintf(msg + 1, sizeof msg - 1, "%s", arg);
    return helper >= 0 && all_write(helper, msg, sizeof msg);
}

void cap_close(void)
{
    if (ring) munmap(ring, (size_t)BLOCK * NBLOCK);
    if (sock >= 0) close(sock);
    ring = NULL;
    sock = -1;
    cur = 0;
}

bool cap_open(const char *name, char *err, size_t size)
{
    int e = 0;
    if (asked) owners_read();
    if (!ask('O', name)) e = EPIPE;
    int s = e ? -1 : recv_fd(helper, &e);
    if (s < 0) {
        if (e == EPERM || e == EACCES) snprintf(err, size, "Listening to the network needs root rights");
        else if (e == ENODEV) snprintf(err, size, "There is no interface called %s", name);
        else snprintf(err, size, "Cannot listen to %s: %s", name, strerror(e));
        return false;
    }
    cap_close();
    sock = s;
    fcntl(sock, F_SETFL, O_NONBLOCK);
    void *m = mmap(NULL, (size_t)BLOCK * NBLOCK, PROT_READ | PROT_WRITE, MAP_SHARED, sock, 0);
    ring = m == MAP_FAILED ? NULL : m;
    my_addresses();
    return true;
}

int cap_fd(void) { return sock; }

static void take(i64 t, const struct ll_addr *a, const u8 *d, u32 cap, u32 len, const struct ring_pkt *h)
{
    u8 tmp[2048];
    u16 link = a->hatype == 1 || a->hatype == 772 ? L_ETH : L_RAW;
    if (a->hatype == 772 && a->pkttype == 4) return;        /* loopback shows every packet twice */
    if (link == L_RAW && a->hatype != 65534 && a->hatype != 512 && a->hatype != 768 && a->hatype != 776 && a->hatype != 778) return;
    if (h && h->status & 0x10 && link == L_ETH && cap >= 14 && cap + 4 <= sizeof tmp) {
        memcpy(tmp, d, 12);                                 /* the kernel took the VLAN tag out */
        u16 tpid = h->status & 0x40 ? h->vlan_tpid : 0x8100;
        tmp[12] = (u8)(tpid >> 8); tmp[13] = (u8)tpid;
        tmp[14] = (u8)(h->vlan_tci >> 8); tmp[15] = (u8)h->vlan_tci;
        memcpy(tmp + 16, d + 12, cap - 12);
        ingest(t, tmp, cap + 4, len + 4, link);
        return;
    }
    ingest(t, d, MIN(cap, 262144u), len, link);
}

/* Takes what has arrived; returns the number of packets. */
int cap_read(bool discard)
{
    int n = 0;
    if (sock < 0) return 0;
    if (!ring) {
        static u8 buf[262144];
        for (; n < 2000; n++) {
            struct ll_addr a;
            socklen_t al = sizeof a;
            memset(&a, 0, sizeof a);
            ssize_t k = recvfrom(sock, buf, sizeof buf, MSG_TRUNC, (struct sockaddr *)(void *)&a, &al);
            if (k <= 0) break;
            if (!discard) take(now_real(), &a, buf, (u32)MIN((size_t)k, sizeof buf), (u32)k, NULL);
        }
        return n;
    }
    for (int b = 0; b < NBLOCK; b++) {
        struct ring_block *bl = (struct ring_block *)(void *)(ring + (size_t)cur * BLOCK);
        if (!(__atomic_load_n(&bl->status, __ATOMIC_ACQUIRE) & 1)) break;
        u32 off = bl->first;
        for (u32 i = 0; i < bl->num && !discard; i++) {
            if (off > BLOCK - sizeof(struct ring_pkt) - sizeof(struct ll_addr)) break;
            struct ring_pkt *h = (struct ring_pkt *)(void *)((u8 *)bl + off);
            struct ll_addr *a = (struct ll_addr *)(void *)((u8 *)h + 48);
            if (off + h->mac + (u64)h->snaplen <= BLOCK)
                take((i64)h->sec * SEC + h->nsec, a, (u8 *)h + h->mac, h->snaplen, h->len, h);
            off += h->next;
        }
        n += (int)bl->num;
        __atomic_store_n(&bl->status, 0, __ATOMIC_RELEASE);
        cur = (cur + 1) % NBLOCK;
    }
    return n;
}

/* Packets that the kernel had to throw away because we were too slow. */
void cap_stats(void)
{
    struct { u32 packets, drops, freeze; } st = { 0, 0, 0 };
    socklen_t l = sizeof st;
    if (sock >= 0 && !getsockopt(sock, SOL_PACKET, PKT_STATS, &st, &l)) S.drops += st.drops;
}

/* ---- which program is it? ---------------------------------------------- */

static bool owns(const Owner *o, const Flow *f, int side)
{
    const Addr *l = side ? &f->b : &f->a, *r = side ? &f->a : &f->b;
    u16 lp = side ? f->bp : f->ap, rp = side ? f->ap : f->bp;
    if (o->proto != f->proto || o->lp != lp) return false;
    if (o->proto == P_TCP) return o->rp == rp && addr_eq(&o->r, r) && addr_eq(&o->l, l);
    static const u8 zero[16];
    return (!o->rp || o->rp == rp) && (addr_eq(&o->l, l) || !memcmp(o->l.b, zero, 16));
}

void owners_tick(void)
{
    if (asked || helper < 0 || !S.live) return;
    for (int i = S.nflows - 1, k = 0; i >= 0 && k < 5000; i--, k++) {
        Flow *f = S.flows[i];
        if (!f->app[0] && f->app_tries < 6 && (f->la || f->lb) && (f->proto == P_TCP || (f->proto == P_UDP && f->ap)) && f->state != ST_DONE) {
            asked = ask('P', "");
            return;
        }
    }
}

int owners_fd(void) { return asked ? helper : -1; }

void owners_read(void)
{
    u32 n = 0;
    asked = false;
    if (!all_read(helper, &n, sizeof n) || n > 1000000) { close(helper); helper = -1; return; }
    Owner *o = xmalloc((n + 1) * sizeof *o);
    if (n && !all_read(helper, o, n * sizeof *o)) { free(o); close(helper); helper = -1; return; }
    for (int i = S.nflows - 1, c = 0; i >= 0 && c < 5000; i--, c++) {
        Flow *f = S.flows[i];
        if (f->app[0] || f->app_tries >= 6 || (f->proto != P_TCP && f->proto != P_UDP)) continue;
        f->app_tries++;
        for (int side = 0; side < 2 && !f->app[0]; side++) {
            if (side ? !f->lb : !f->la) continue;
            for (u32 k = 0; k < n; k++)
                if (owns(&o[k], f, side)) { flow_set_app(f, o[k].app, (int)o[k].pid); break; }
        }
    }
    free(o);
}
