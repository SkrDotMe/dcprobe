/* dcprobe - shared types and functions. Plain C and libc only. */
#ifndef DCPROBE_H
#define DCPROBE_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VERSION "1.0.0"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t i64;

#define SEC 1000000000LL
#define MSEC 1000000LL
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define LEN(a) ((int)(sizeof(a) / sizeof((a)[0])))
#define PRINTF(a, b) __attribute__((format(printf, a, b)))

static inline u16 be16(const u8 *p) { return (u16)(p[0] << 8 | p[1]); }
static inline u32 be24(const u8 *p) { return (u32)p[0] << 16 | (u32)p[1] << 8 | p[2]; }
static inline u32 be32(const u8 *p) { return (u32)p[0] << 24 | be24(p + 1); }

/* ---- util.c ------------------------------------------------------------ */

/* v: 4 = IPv4, 6 = IPv6, 2 = MAC, 0 = none. Unused bytes are zero. */
typedef struct { u8 v, b[16]; } Addr;

void *xmalloc(size_t n);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
void die(const char *fmt, ...) PRINTF(1, 2);
i64 now_real(void);
i64 now_mono(void);
void clean(char *out, size_t size, const u8 *in, size_t n);   /* printable ASCII only */
Addr addr_make(int v, const u8 *b);
bool addr_eq(const Addr *a, const Addr *b);
u32 addr_hash(const Addr *a);
char *addr_str(const Addr *a, char *out, size_t size);
bool addr_parse(const char *s, Addr *a, int *bits);
bool addr_in(const Addr *a, const Addr *net, int bits);
bool addr_private(const Addr *a);
bool addr_multi(const Addr *a);                               /* multicast or broadcast */
char *fmt_bytes(u64 n, char *out, size_t size);
char *fmt_count(u64 n, char *out, size_t size);
char *fmt_dur(i64 ns, char *out, size_t size);
char *fmt_clock(i64 t, int digits, char *out, size_t size);
const char *stristr(const char *hay, const char *needle);
bool read_line_file(const char *path, char *out, size_t size);
void user_home(void);
bool home_config(char *out, size_t size);
bool home_state(const char *name, char *out, size_t size);
void json_str(FILE *f, const char *s);

/* ---- decode.c ---------------------------------------------------------- */

enum { L_NULL = 0, L_ETH = 1, L_RAW = 101, L_LOOP = 108, L_SLL = 113, L_SLL2 = 276 };
enum { P_ICMP = 1, P_IGMP = 2, P_TCP = 6, P_UDP = 17, P_ICMP6 = 58, P_ARP = 254, P_L2 = 255 };
enum { TF_FIN = 1, TF_SYN = 2, TF_RST = 4, TF_PSH = 8, TF_ACK = 16, TF_URG = 32 };

typedef enum { C_WEB, C_DNS, C_SHELL, C_FILES, C_DATA, C_LAN, C_OTHER, NCAT } Cat;
extern const char *cat_name[NCAT];

typedef struct {
    u16 eth, vlan, sport, dport, win, arpop;
    u8 proto, ttl, tcpfl, itype, icode;
    bool ports, morefrag;             /* morefrag: a later fragment, has no ports */
    bool hasmac;
    u8 smac[6], dmac[6];
    Addr src, dst;
    u32 seq, ack;
    int l3, l4, pay;                  /* offsets; -1 when absent */
    int paylen, paywire;              /* captured and real payload length */
} Info;

typedef struct { u16 type; Addr addr; char text[96]; } DnsRR;
typedef struct {
    u16 id, flags, qtype;
    int qd, an, nrr;
    char q[256];
    DnsRR rr[12];
} Dns;

typedef struct { u16 ver, cipher; char sni[128], alpn[16]; } Tls;

void parse(const u8 *d, u32 cap, u32 len, u16 link, Info *in);
bool dns_parse(const u8 *p, int n, Dns *out);
const char *dns_type(int t);
const char *dns_rcode(int r);
bool dns_port(const Info *in);
bool tls_hello(const u8 *p, int n, Tls *out);          /* handshake message, 1 or 2 */
const char *tls_ver(int v);
bool http_first(const u8 *p, int n);
bool http_header(const u8 *p, int n, const char *name, char *out, size_t size);
const char *port_service(int proto, int port, Cat *cat);
const char *proto_name(int proto);
const char *icmp_text(bool v6, int type, int code);
/* One plain sentence about a packet. */
void summary(const u8 *d, const Info *in, const char *svc, char *out, size_t size);

typedef struct { int off, len; u8 depth; char text[140]; } Field;
typedef struct { int n; Field f[700]; } Tree;
void tree_build(const u8 *d, u32 cap, u32 len, u16 link, Tree *t);

/* ---- quic.c ------------------------------------------------------------ */

typedef struct { u8 key[16], iv[12], hp[16]; } QuicKeys;
void sha256(const u8 *p, size_t n, u8 out[32]);
void aes128(const u8 key[16], const u8 in[16], u8 out[16]);
bool quic_keys(u32 version, const u8 *dcid, int n, QuicKeys *k);
void quic_crypt(const QuicKeys *k, u64 pn, u8 *p, int n);
bool quic_long(const u8 *p, int n, u32 *version);
/* Decrypts a client Initial; copies CRYPTO data into buf and marks it in have. */
bool quic_initial(const u8 *p, int n, u8 *buf, u8 *have, int size);

/* ---- flow.c ------------------------------------------------------------ */

typedef enum { ST_NONE, ST_OPENING, ST_OPEN, ST_DONE, ST_RESET, ST_REFUSED, ST_NOANSWER, NSTATE } State;
extern const char *state_name[NSTATE];

typedef struct Host {
    struct Host *next;
    Addr addr;
    char name[80];
    bool sure;                        /* the name came from DNS, not from TLS */
    bool hasmac;
    u8 mac[6];
    i64 scan_t;                       /* port scan detection window */
    Addr scan_to;
    u64 scan_bits[4];
    bool scan_said;
} Host;

typedef struct Flow {
    struct Flow *hnext;
    u32 hash, id;
    bool hashed, dead;
    Addr a, b;                        /* a opened the conversation */
    Host *ha, *hb;
    u16 ap, bp;
    u8 proto, state, cat;
    bool la, lb;                      /* is a / b this computer (or local network) */
    const char *svc;
    char app[20];
    int pid;
    char name[80];                    /* name the client asked for */
    char note[96];                    /* last thing worth telling */
    i64 t0, t1;
    u64 bytes[2], pkts[2], pay[2];
    u32 first, last, kept;            /* packets still in memory */
    u32 next[2];
    bool seen[2], fin[2], synack, estab, lossy_said, stall_said, tls_said, json_done;
    u32 retr, syns, lookups;
    i64 tsyn, rtt;
    u16 tlsver;
    bool encrypted;
    u8 *pre[2];                       /* start of the byte stream, for TLS */
    u32 preseq[2], prelen[2];
    bool predone[2];
    u8 *qbuf, *qhave;                 /* QUIC handshake */
    u8 qtries;
    u8 app_tries;
    u32 app_saved;
    bool judged, isnew, beaten;       /* compared with what is usual; not seen before; see repeat.c */
    bool vis;                         /* passes the filter of the interface */
} Flow;

enum { PF_DIR = 1, PF_RETR = 2, PF_EVENT = 4 };
typedef struct {
    i64 t;
    Flow *flow;
    u8 *data;
    u32 len, cap, next;               /* next packet of the flow, 0 = none */
    u16 link;
    u8 flags;
} Pkt;

/* why: what happened. care: does it matter. todo: what to do. cmd: see command_for. */
typedef struct { const char *why, *care, *todo, *cmd[3]; } Advice;
typedef enum { SV_INFO, SV_NOTE, SV_WARN, SV_BAD } Sev;
typedef struct {
    i64 t;
    u8 sev, orig;                     /* orig: before the user marked it as fine */
    bool accepted;
    const char *kind;
    const Advice *why;
    Flow *flow;
    u32 pkt;
    char *text;
} Event;

#define TL_N 4096
typedef struct {
    Pkt *ring;                        /* packet ids run from base to base+n-1 */
    u32 ringcap, base, n;
    u64 mem, memlimit;
    Flow **flows;
    int nflows, capflows;
    Event *ev;
    int nev, capev;
    u32 evdropped, findings, purges;  /* purges: changes when flows were freed */
    i64 t0, t1;                       /* first and last packet */
    u64 bytes, total;
    u64 drops;
    u64 (*tl)[NCAT];                  /* traffic over time */
    i64 tl0, tlw;
    int tln;
    bool live;                        /* the addresses of this computer are known */
    Addr mine[64];
    int nmine;
    void (*on_event)(const Event *);
    void (*on_flow_end)(Flow *);
} Store;
extern Store S;

void store_init(u64 memlimit);
void store_clear(void);
Pkt *pkt_get(u32 id);
void pkt_info(const Pkt *p, Info *in);
Pkt *ingest(i64 t, const u8 *d, u32 cap, u32 len, u16 link);
void store_tick(i64 t);
void store_end(void);
Host *host_get(const Addr *a, bool create);
void flow_label(const Flow *f, int side, char *out, size_t size);   /* name or address */
int flow_dir(const Flow *f);          /* 1 outgoing, -1 incoming, 0 neither */
void flow_set_app(Flow *f, const char *app, int pid);
void event_add(i64 t, Sev sev, const char *kind, Flow *f, const Advice *why, const char *fmt, ...) PRINTF(6, 7);
bool flow_failed(const Flow *f);

typedef struct { i64 t, gap; u8 dir, kind; u32 n, pkt; u64 bytes; char text[96]; } Step;
enum { SK_TALK, SK_DATA };
typedef struct { Flow *flow; u32 flowid, last; Step *s; int n, cap; } Story;
void story_update(Story *st, Flow *f);

typedef struct { int off, len; u8 dir; bool gap; } Piece;
typedef struct { u8 *data; int n, cap; Piece *p; int np, capp; bool cut; } Stream;
void stream_build(Flow *f, Stream *s, int limit);
void stream_free(Stream *s);

/* ---- known.c ----------------------------------------------------------- */

bool known_open(const char *file, bool demo);  /* false: the file is something else */
void known_tick(i64 t);
void known_close(bool all);
int known_left(void);                          /* seconds of learning to go */
void known_site(const char *name, char *out, size_t size);

/* ---- accept.c, repeat.c, alarm.c, compare.c ---------------------------- */

bool accept_open(const char *file);
bool accept_kept(void);
bool accepted(const char *kind, const char *text);
bool accept_set(const Event *e, bool fine);
void event_ident(const char *kind, const char *text, char *out, size_t size);
void repeat_tick(i64 t);
void repeat_clear(void);
typedef struct Filter Filter;
void alarm_open(const char *cmd, int level, const Filter *f, bool quiet);
void alarm_tick(i64 t, bool all);
void alarm_clear(void);
void alarm_close(void);
int compare(const char *before, const char *after, const Filter *filter);

/* ---- report.c ---------------------------------------------------------- */

void json_time(FILE *o, i64 t);
void json_flow_who(FILE *o, const Flow *f);
void json_flow_all(FILE *o, const Flow *f);
void report_begin(const Filter *f);            /* also begins to follow the store */
void report_poll(bool all);
void report_finish(void);
void report_flow(const Flow *f);
void report_event(const Event *e);
bool report_write(FILE *o, const char *source, const char *filter);

/* ---- guide.c ----------------------------------------------------------- */

typedef enum { D_HEAD, D_TEXT, D_NOTE, D_GOOD, D_TODO, D_CMD } DocKind;
typedef struct { DocKind kind; char *s; } DocLine;
typedef struct { DocLine *l; int n, cap; } Doc;
void doc_clear(Doc *d);
void doc_add(Doc *d, DocKind kind, const char *fmt, ...) PRINTF(3, 4);
bool guide_word(Doc *d, const char *word);     /* for --explain */
void guide_list(Doc *d);
void guide_event(Doc *d, const Event *e, bool title);
void guide_flow(Doc *d, const Flow *f, const Event *shown);
void guide_packet(Doc *d, const char *text, const Flow *f);
void guide_field(Doc *d, const char *text, const char *layer);
void guide_service(Doc *d, const char *svc);
void guide_topic(Doc *d, const char *title, const char *word);
bool command_for(const char *tmpl, const Flow *f, const char *text, char *out, size_t size);

/* ---- filter.c ---------------------------------------------------------- */

typedef struct { u8 key; char op; char val[64]; Addr net; int bits; double num; bool isnum; } Alt;
typedef struct { bool neg; int n; Alt a[6]; } Term;
struct Filter { int n; Term t[24]; char err[96]; };
bool filter_parse(const char *s, Filter *f);
bool filter_match(const Filter *f, const Flow *fl);

/* ---- pcap.c ------------------------------------------------------------ */

typedef struct {
    int fd;
    u8 *buf;
    size_t n, cap, pos;
    u64 done, size;
    int kind;                         /* 0 unknown, 1 pcap, 2 pcapng */
    bool swap, nano, eof;
    u16 link;
    int nif;
    u16 iflink[64];
    u64 iftick[64];                   /* ticks per second */
    char err[160];
} Reader;
bool reader_open(Reader *r, const char *path);
int reader_step(Reader *r, i64 budget_ns);     /* 1 more, 0 end, -1 error, 2 would block */
void reader_close(Reader *r);

typedef struct { FILE *f; u32 id; int nif; u16 iflink[32]; u64 count; bool failed; } Writer;
bool writer_open(Writer *w, const char *path, bool replace);
void writer_put(Writer *w, const Pkt *p);
bool writer_close(Writer *w);

/* ---- capture.c --------------------------------------------------------- */

typedef struct { char name[32], addr[64]; bool up; u64 bytes; } Iface;
int iface_list(Iface *out, int max);
void iface_default(char *out, size_t size);
bool cap_start(void);                          /* forks the helper and drops rights */
bool cap_open(const char *ifname, char *err, size_t errsize);
void cap_close(void);
int cap_fd(void);
int cap_read(bool discard);
void cap_stats(void);
void owners_tick(void);
int owners_fd(void);
void owners_read(void);

/* ---- demo.c ------------------------------------------------------------ */

void demo_start(i64 from);
void demo_run(i64 until);

/* ---- term.c ------------------------------------------------------------ */

#define CI(n) (0x01000000u | (n))     /* color of the terminal's own palette */
#define CDEF 0x02000000u              /* default color of the terminal */
enum { A_BOLD = 1, A_DIM = 2, A_UNDER = 4, A_REV = 8, A_ITALIC = 16 };

typedef struct {
    const char *name;
    u32 bg, panel, fg, dim, border, focus, title, selbg, selfg, bar, barfg, good, warn, bad, accent;
    u32 cat[NCAT];
} Theme;
extern int nthemes;
extern const Theme *T;                /* the one in use */
struct dk_config;                     /* dckit.h */
void themes_load(struct dk_config *shared); /* must be called before the others */
const Theme *theme_get(int i);
int theme_current(void);
void theme_use(int i);
int theme_find(const char *name);     /* or -1 */

enum { K_NONE = 0, K_ESC = 27, K_UP = 0x110000, K_DOWN, K_LEFT, K_RIGHT, K_HOME, K_END, K_PGUP, K_PGDN,
       K_DEL, K_BTAB, K_F1, K_MOUSE, K_EOF };
enum { M_DOWN, M_DRAG, M_UP, M_WHEELUP, M_WHEELDOWN };
typedef struct { int key, mx, my, mact; } Key;

extern int scr_w, scr_h;
extern int term_colors;               /* 0, 16, 256 or 1 << 24 */
extern bool term_ascii, term_mouse;
int color_detect(void);
bool locale_utf8(void);
void color_seq(FILE *f, u32 fg);      /* for plain output */
bool term_open(void);
void term_close(void);
int term_fd(void);
bool term_resized(void);
bool term_key(Key *k);
void scr_begin(void);
void scr_flush(void);
void scr_invalidate(void);
void put(int x, int y, u32 ch, u32 fg, u32 bg, int attr);
void fill(int x, int y, int w, int h, u32 bg);
int text(int x, int y, int w, const char *s, u32 fg, u32 bg, int attr);
void textr(int x, int y, int w, const char *s, u32 fg, u32 bg, int attr);
int text_len(const char *s);

/* ---- ui.c -------------------------------------------------------------- */

typedef struct {
    const char *iface, *file, *filter;
    bool demo;
    Reader *reader;
    Writer *writer;
} UiOpts;
int ui_run(const UiOpts *o);
extern volatile int quit_signal;

#endif
