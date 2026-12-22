/* QUIC hides even the first message, but with keys anyone can compute
   (RFC 9001, section 5.2). That is enough to learn the name of the server. */
#define _GNU_SOURCE
#include "dcprobe.h"

static u32 ror(u32 x, int n) { return x >> n | x << (32 - n); }

static void sha_block(u32 h[8], const u8 *p)
{
    static const u32 k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
        0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
        0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
        0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
        0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
    u32 w[64], s[8];
    for (int i = 0; i < 16; i++) w[i] = be32(p + i * 4);
    for (int i = 16; i < 64; i++)
        w[i] = w[i - 16] + w[i - 7] + (ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ w[i - 15] >> 3) + (ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ w[i - 2] >> 10);
    memcpy(s, h, sizeof s);
    for (int i = 0; i < 64; i++) {
        u32 a = s[7] + (ror(s[4], 6) ^ ror(s[4], 11) ^ ror(s[4], 25)) + ((s[4] & s[5]) ^ (~s[4] & s[6])) + k[i] + w[i];
        u32 b = (ror(s[0], 2) ^ ror(s[0], 13) ^ ror(s[0], 22)) + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
        memmove(s + 1, s, 7 * sizeof *s);
        s[4] += a;
        s[0] = a + b;
    }
    for (int i = 0; i < 8; i++) h[i] += s[i];
}

void sha256(const u8 *p, size_t n, u8 out[32])
{
    u32 h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    u8 t[128] = { 0 };
    size_t i = 0;
    for (; i + 64 <= n; i += 64) sha_block(h, p + i);
    size_t r = n - i, tot = r < 56 ? 64 : 128;
    if (r) memcpy(t, p + i, r);
    t[r] = 0x80;
    for (int k = 0; k < 8; k++) t[tot - 1 - (size_t)k] = (u8)((u64)n * 8 >> (8 * k));
    sha_block(h, t);
    if (tot == 128) sha_block(h, t + 64);
    for (int k = 0; k < 32; k++) out[k] = (u8)(h[k / 4] >> (24 - 8 * (k % 4)));
}

static void hmac(const u8 *key, int kn, const u8 *msg, int mn, u8 out[32])
{
    u8 in[64 + 128], ou[96];
    memset(in, 0x36, 64);
    memset(ou, 0x5c, 64);
    for (int i = 0; i < kn; i++) { in[i] ^= key[i]; ou[i] ^= key[i]; }
    memcpy(in + 64, msg, (size_t)mn);
    sha256(in, (size_t)(64 + mn), ou + 64);
    sha256(ou, 96, out);
}

static void expand(const u8 secret[32], const char *label, u8 *out, int n)
{
    u8 m[64], h[32];
    int l = (int)strlen(label), o = 0;
    m[o++] = 0;
    m[o++] = (u8)n;
    m[o++] = (u8)(6 + l);
    memcpy(m + o, "tls13 ", 6);
    memcpy(m + o + 6, label, (size_t)l);
    o += 6 + l;
    m[o++] = 0;
    m[o++] = 1;
    hmac(secret, 32, m, o, h);
    memcpy(out, h, (size_t)n);
}

static u8 sbox[256];

static u8 xt(u8 x) { return (u8)(x << 1 ^ (x >> 7) * 0x1b); }

static void sbox_init(void)
{
    u8 p = 1, q = 1;
    do {
        p = (u8)(p ^ xt(p));
        q ^= (u8)(q << 1);
        q ^= (u8)(q << 2);
        q ^= (u8)(q << 4);
        if (q & 0x80) q ^= 0x09;
        sbox[p] = (u8)(0x63 ^ q ^ (u8)(q << 1 | q >> 7) ^ (u8)(q << 2 | q >> 6) ^ (u8)(q << 3 | q >> 5) ^ (u8)(q << 4 | q >> 4));
    } while (p != 1);
    sbox[0] = 0x63;
}

void aes128(const u8 key[16], const u8 in[16], u8 out[16])
{
    u8 k[16], s[16], rc = 1;
    if (!sbox[0]) sbox_init();
    memcpy(k, key, 16);
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ k[i];
    for (int r = 1; r <= 10; r++) {
        u8 t[16];
        for (int i = 0; i < 16; i++) t[i] = sbox[s[(i + 4 * (i % 4)) % 16]];
        if (r < 10)
            for (int c = 0; c < 16; c += 4) {
                u8 a = t[c], b = t[c + 1], e = t[c + 2], f = t[c + 3], x = a ^ b ^ e ^ f;
                t[c] = (u8)(a ^ x ^ xt(a ^ b));
                t[c + 1] = (u8)(b ^ x ^ xt(b ^ e));
                t[c + 2] = (u8)(e ^ x ^ xt(e ^ f));
                t[c + 3] = (u8)(f ^ x ^ xt(f ^ a));
            }
        k[0] ^= (u8)(sbox[k[13]] ^ rc);
        k[1] ^= sbox[k[14]];
        k[2] ^= sbox[k[15]];
        k[3] ^= sbox[k[12]];
        for (int i = 4; i < 16; i++) k[i] ^= k[i - 4];
        rc = xt(rc);
        for (int i = 0; i < 16; i++) s[i] = t[i] ^ k[i];
    }
    memcpy(out, s, 16);
}

bool quic_keys(u32 version, const u8 *dcid, int n, QuicKeys *k)
{
    static const u8 s1[20] = { 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a };
    static const u8 s2[20] = { 0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9 };
    bool v2 = version == 0x6b3343cf;
    u8 a[32], b[32];
    if ((version != 1 && !v2) || n > 20) return false;
    hmac(v2 ? s2 : s1, 20, dcid, n, a);
    expand(a, "client in", b, 32);
    expand(b, v2 ? "quicv2 key" : "quic key", k->key, 16);
    expand(b, v2 ? "quicv2 iv" : "quic iv", k->iv, 12);
    expand(b, v2 ? "quicv2 hp" : "quic hp", k->hp, 16);
    return true;
}

void quic_crypt(const QuicKeys *k, u64 pn, u8 *p, int n)
{
    u8 ctr[16], ks[16];
    memcpy(ctr, k->iv, 12);
    for (int i = 0; i < 8; i++) ctr[11 - i] ^= (u8)(pn >> (8 * i));
    for (int i = 0; i < n; i++) {
        if (i % 16 == 0) {
            u32 c = (u32)i / 16 + 2;
            ctr[12] = (u8)(c >> 24); ctr[13] = (u8)(c >> 16); ctr[14] = (u8)(c >> 8); ctr[15] = (u8)c;
            aes128(k->key, ctr, ks);
        }
        p[i] ^= ks[i % 16];
    }
}

bool quic_long(const u8 *p, int n, u32 *version)
{
    if (n < 7 || !(p[0] & 0x80)) return false;
    *version = be32(p + 1);
    if (*version == 0x6b3343cf || *version == 1 || (*version & 0xffffff00) == 0xff000000 || !*version) return p[5] <= 20;
    return false;
}

static bool varint(const u8 *p, int n, int *o, u64 *v)
{
    if (*o >= n) return false;
    int l = 1 << (p[*o] >> 6);
    if (*o + l > n) return false;
    *v = p[*o] & 0x3f;
    for (int i = 1; i < l; i++) *v = *v << 8 | p[*o + i];
    *o += l;
    return true;
}

bool quic_initial(const u8 *p, int n, u8 *buf, u8 *have, int size)
{
    u32 ver;
    u64 tok, len, v, off, l;
    QuicKeys k;
    u8 mask[16], m[1600];
    if (n > (int)sizeof m || !quic_long(p, n, &ver)) return false;
    if ((p[0] >> 4 & 3) != (ver == 0x6b3343cf ? 1 : 0)) return false;
    int o = 6 + p[5];
    if (o >= n || !quic_keys(ver, p + 6, p[5], &k)) return false;
    o += 1 + p[o];
    if (!varint(p, n, &o, &tok) || tok > (u64)(n - o)) return false;
    o += (int)tok;
    if (!varint(p, n, &o, &len) || len > (u64)(n - o) || len < 20) return false;
    aes128(k.hp, p + o + 4, mask);
    int pl = ((p[0] ^ mask[0]) & 3) + 1;
    u64 pn = 0;
    for (int i = 0; i < pl; i++) pn = pn << 8 | (u8)(p[o + i] ^ mask[1 + i]);
    int body = (int)len - pl - 16;
    if (body <= 0) return false;
    memcpy(m, p + o + pl, (size_t)body);
    quic_crypt(&k, pn, m, body);
    bool any = false;
    for (int i = 0; i < body;) {
        int t = m[i++];
        if (t == 0 || t == 1) continue;                      /* padding, ping */
        if (t == 2 || t == 3) {                              /* ack */
            u64 cnt;
            if (!varint(m, body, &i, &v) || !varint(m, body, &i, &v) || !varint(m, body, &i, &cnt) || !varint(m, body, &i, &v)) break;
            bool ok = true;
            for (cnt = cnt * 2 + (t == 3 ? 3 : 0); cnt && ok; cnt--) ok = varint(m, body, &i, &v);
            if (!ok) break;
            continue;
        }
        if (t != 6 || !varint(m, body, &i, &off) || !varint(m, body, &i, &l) || l > (u64)(body - i)) break;
        if (off < (u64)size) {
            int c = (int)MIN(l, (u64)size - off);
            memcpy(buf + off, m + i, (size_t)c);
            memset(have + off, 1, (size_t)c);
            any = true;
        }
        i += (int)l;
    }
    return any;
}
