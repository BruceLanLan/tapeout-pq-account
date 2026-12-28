/* EXPERIMENT, UNREVIEWED, TEST KEYS ONLY. See wotsc.h.
 * Timing: Keccak has no branch and no table index that depends on data. The places where time does depend on a value are
 * marked TIMING, with the reason why that value is public or about to be. Nothing here is protected against power
 * analysis or faults. */
#include "wotsc.h"

#define RATE 136u
#if defined(NOINLINE)                   /* given by the build, for other compilers */
#elif defined(__GNUC__)
#define NOINLINE __attribute__((noinline))
#else
#error "define NOINLINE for this compiler: burn_stack must be a call of its own, or it wipes the wrong place"
#endif

#ifdef WC_COUNT
unsigned long wc_permutations;
#endif

void wc_wipe(void *p, size_t n) {
#ifdef WC_NO_WIPE                       /* only so that the self-test can show that its stack scan finds something */
    (void)p; (void)n;
#else
    volatile uint8_t *q = (volatile uint8_t *)p;
    while (n--) *q++ = 0;
#endif
}

/* The compiler spills Keccak lanes to the stack where C cannot name them. Overwrite the area the callees used: walk +
 * wc_final + permute, the deepest path, take 528 bytes on a Cortex-M33 at -Os and 560 at -O2 (clang -fstack-usage). Look
 * again for every compiler. The spilled words are mixed, so the self-test cannot recognise them on the stack; it checks
 * instead that the deepest 512 bytes a call wrote are zero afterwards. */
static NOINLINE void burn_stack(void) {
    uint8_t b[640];
    wc_wipe(b, sizeof b);
}

static void zero(uint8_t *p, size_t n) { while (n--) *p++ = 0; }

static void copy32(uint8_t *d, const uint8_t *s) { for (unsigned i = 0; i < 32; i++) d[i] = s[i]; }

static void u32be(uint8_t b[4], uint32_t x) {
    b[0] = (uint8_t)(x >> 24); b[1] = (uint8_t)(x >> 16); b[2] = (uint8_t)(x >> 8); b[3] = (uint8_t)x;
}

/* ---- Keccak-256 ---- */
static const uint64_t RC[24] = {
    0x0000000000000001u, 0x0000000000008082u, 0x800000000000808au, 0x8000000080008000u, 0x000000000000808bu,
    0x0000000080000001u, 0x8000000080008081u, 0x8000000000008009u, 0x000000000000008au, 0x0000000000000088u,
    0x0000000080008009u, 0x000000008000000au, 0x000000008000808bu, 0x800000000000008bu, 0x8000000000008089u,
    0x8000000000008003u, 0x8000000000008002u, 0x8000000000000080u, 0x000000000000800au, 0x800000008000000au,
    0x8000000080008081u, 0x8000000000008080u, 0x0000000080000001u, 0x8000000080008008u};
static uint64_t rotl(uint64_t x, unsigned n) { return (x << n) | (x >> (64u - n)); }

static NOINLINE void permute(uint64_t a[25]) {
    uint64_t c[5], t, u;
#ifdef WC_COUNT
    wc_permutations++;
#endif
    for (unsigned r = 0; r < 24; r++) {
        for (unsigned x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
#define THETA(x, l, g) \
        t = c[l] ^ rotl(c[g], 1); a[x] ^= t; a[x + 5] ^= t; a[x + 10] ^= t; a[x + 15] ^= t; a[x + 20] ^= t;
        THETA(0, 4, 1) THETA(1, 0, 2) THETA(2, 1, 3) THETA(3, 2, 4) THETA(4, 3, 0)
        /* rho and pi written out: a rotation by a variable is several times slower on a 32-bit core */
        t = a[1];
#define MOVE(i, n) u = a[i]; a[i] = rotl(t, n); t = u;
        MOVE(10, 1)  MOVE(7, 3)   MOVE(11, 6)  MOVE(17, 10) MOVE(18, 15) MOVE(3, 21)  MOVE(5, 28)  MOVE(16, 36)
        MOVE(8, 45)  MOVE(21, 55) MOVE(24, 2)  MOVE(4, 14)  MOVE(15, 27) MOVE(23, 41) MOVE(19, 56) MOVE(13, 8)
        MOVE(12, 25) MOVE(2, 43)  MOVE(20, 62) MOVE(14, 18) MOVE(22, 39) MOVE(9, 61)  MOVE(6, 20)  MOVE(1, 44)
        for (unsigned y = 0; y < 25; y += 5) {
            t = a[y]; u = a[y + 1];
            a[y] ^= ~u & a[y + 2];
            a[y + 1] ^= ~a[y + 2] & a[y + 3];
            a[y + 2] ^= ~a[y + 3] & a[y + 4];
            a[y + 3] ^= ~a[y + 4] & t;
            a[y + 4] ^= ~t & u;
        }
        a[0] ^= RC[r];
    }
}

static void absorb(wc_sponge *s, uint8_t b) {
    s->a[s->pos >> 3] ^= (uint64_t)b << (8 * (s->pos & 7));
    if (++s->pos == RATE) { permute(s->a); s->pos = 0; }
}

void wc_init(wc_sponge *s) {
    for (unsigned i = 0; i < 25; i++) s->a[i] = 0;
    s->pos = 0;
}

void wc_update(wc_sponge *s, const uint8_t *p, size_t n) { while (n--) absorb(s, *p++); }

void wc_final(wc_sponge *s, uint8_t out[32]) {
    s->a[s->pos >> 3] ^= (uint64_t)1 << (8 * (s->pos & 7));
    s->a[16] ^= (uint64_t)0x80 << 56;
    permute(s->a);
    for (unsigned i = 0; i < 32; i++) out[i] = (uint8_t)(s->a[i >> 3] >> (8 * (i & 7)));
    wc_wipe(s, sizeof *s);
}

static void tagged(wc_sponge *s, const char *tag) {
    wc_init(s);
    while (*tag) absorb(s, (uint8_t)*tag++);
}

/* ---- chains ---- */
static int equal32(const uint8_t *a, const uint8_t *b) {     /* 1 if equal, without stopping at the first difference */
    uint8_t d = 0;
    for (unsigned i = 0; i < 32; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

int wc_key_check(const wc_key *k) {
    if (k->h < 1 || k->h > WC_MAX_H || k->joint > 1 || k->salt_prf > 1) return WC_EKEY;
    if (k->target < 1 || k->target >= WC_LEN * WC_STEPS) return WC_EKEY;
    if (k->fmt != 6 && (k->fmt != 7 || k->joint || k->target != 560)) return WC_EKEY;
    return equal32(k->sk_seed, k->pub_seed) ? WC_EKEY : WC_OK;
}

static int leaf_check(const wc_key *k, uint32_t leaf) {
    int e = wc_key_check(k);
    return e ? e : leaf >> k->h ? WC_ELEAF : WC_OK;
}

/* what the chain secrets are derived from: once per leaf, so a joint or format 7 key costs one hash more per leaf, not 64 */
static void secret_base(const wc_key *k, uint8_t base[32]) {
    wc_sponge s;
    if (!k->joint && k->fmt == 6) { copy32(base, k->sk_seed); return; }
    tagged(&s, k->joint ? "TAPEOUT-PQ-JOINT-SK-v1" : "TAPEOUT-PQ-FMT7-SK-v1");
    wc_update(&s, k->sk_seed, 32);
    wc_final(&s, base);
}

/* x = H(seed | u32 leaf | u8 chain [| u8 step | x]) */
static void prf(const uint8_t base[32], uint32_t leaf, unsigned chain, uint8_t x[32]) {
    wc_sponge s;
    uint8_t b[5];
    u32be(b, leaf); b[4] = (uint8_t)chain;
    wc_init(&s);
    wc_update(&s, base, 32);
    wc_update(&s, b, 5);
    wc_final(&s, x);
}

/* TIMING: the number of steps shows. It is a digit of the salted digest, printed in the signature that follows. */
static void walk(const uint8_t pub_seed[32], uint32_t leaf, unsigned chain, unsigned from, unsigned to, uint8_t x[32]) {
    wc_sponge s;
    uint8_t b[6];
    u32be(b, leaf); b[4] = (uint8_t)chain;
    for (unsigned i = from; i < to; i++) {
        b[5] = (uint8_t)i;
        wc_init(&s);
        wc_update(&s, pub_seed, 32);
        wc_update(&s, b, 6);
        wc_update(&s, x, 32);
        wc_final(&s, x);
    }
}

static void leaf_begin(wc_sponge *s, const uint8_t pub_seed[32], uint32_t leaf) {
    uint8_t b[4];
    u32be(b, leaf);
    wc_init(s);
    wc_update(s, pub_seed, 32);
    wc_update(s, b, 4);
}

int wc_leaf_pk(const wc_key *k, uint32_t leaf, uint8_t pk[32]) {
    wc_sponge s;
    uint8_t base[32], x[32];
    int e = leaf_check(k, leaf);
    if (e) { zero(pk, 32); return e; }
    secret_base(k, base);
    leaf_begin(&s, k->pub_seed, leaf);
    for (unsigned i = 0; i < WC_LEN; i++) {
        prf(base, leaf, i, x);
        walk(k->pub_seed, leaf, i, 0, WC_STEPS, x);
        wc_update(&s, x, 32);
    }
    wc_final(&s, pk);
    wc_wipe(base, sizeof base);
    wc_wipe(x, sizeof x);
    burn_stack();
    return WC_OK;
}

/* ---- salt ---- */
static unsigned digit(const uint8_t mm[32], unsigned i) { return i & 1 ? mm[i >> 1] & 15u : mm[i >> 1] >> 4; }

static unsigned salted(uint8_t fmt, const uint8_t pub_seed[32], uint32_t leaf, const uint8_t m[32],
                       const uint8_t salt[32], uint8_t mm[32]) {                         /* returns the digit sum */
    wc_sponge s;
    uint8_t b[4];
    unsigned sum = 0;
    wc_init(&s);
    wc_update(&s, m, 32);
    wc_update(&s, salt, 32);
    if (fmt == 7) {
        u32be(b, leaf);
        wc_update(&s, pub_seed, 32);
        wc_update(&s, b, 4);
    }
    wc_final(&s, mm);
    for (unsigned i = 0; i < WC_LEN; i++) sum += digit(mm, i);
    return sum;
}

int wc_salt_start(const wc_key *k, const uint8_t m[32], uint8_t start[32]) {
    wc_sponge s;
    int e = wc_key_check(k);
    if (!e && k->joint) e = WC_EMODE;
    zero(start, 32);
    if (e || !k->salt_prf) return e;
    tagged(&s, "TAPEOUT-PQ-SALT-v1");
    wc_update(&s, k->sk_seed, 32);
    wc_update(&s, m, 32);
    wc_final(&s, start);
    burn_stack();
    return WC_OK;
}

int wc_flip_share(const wc_key *k, uint32_t leaf, const uint8_t m[32], uint8_t share[32]) {
    wc_sponge s;
    uint8_t b[4];
    int e = leaf_check(k, leaf);
    if (!e && !k->joint) e = WC_EMODE;
    if (e) { zero(share, 32); return e; }
    u32be(b, leaf);
    tagged(&s, "TAPEOUT-PQ-FLIP-SHARE-v1");
    wc_update(&s, k->sk_seed, 32);
    wc_update(&s, b, 4);
    wc_update(&s, m, 32);
    wc_final(&s, share);
    burn_stack();
    return WC_OK;
}

void wc_flip_commit(const uint8_t share[32], uint8_t commitment[32]) {
    wc_sponge s;
    tagged(&s, "TAPEOUT-PQ-FLIP-COMMIT-v1");
    wc_update(&s, share, 32);
    wc_final(&s, commitment);
    burn_stack();
}

void wc_flip_start(const uint8_t share[32], const uint8_t host_share[32], const uint8_t pub_seed[32], uint32_t leaf,
                   const uint8_t m[32], uint8_t start[32]) {
    wc_sponge s;
    uint8_t b[4];
    u32be(b, leaf);
    tagged(&s, "TAPEOUT-PQ-FLIP-SALT-v1");
    wc_update(&s, share, 32);
    wc_update(&s, host_share, 32);
    wc_update(&s, pub_seed, 32);
    wc_update(&s, b, 4);
    wc_update(&s, m, 32);
    wc_final(&s, start);
    burn_stack();
}

/* TIMING: the number of tries shows, so with the published salt also the start of the search. The start is a hash of the
 * seed (or of both shares, which the host learns anyway) and is used for nothing else. A fixed number of tries would
 * cost about ten times the average and could still fail. */
int wc_grind(uint8_t fmt, const uint8_t pub_seed[32], uint32_t leaf, const uint8_t m[32], const uint8_t start[32],
             uint16_t target, uint32_t max_tries, uint8_t salt[32], uint32_t *tries) {
    uint8_t mm[32];
    uint32_t n = 0;
    int e = (fmt != 6 && fmt != 7) || target < 1 || target >= WC_LEN * WC_STEPS ? WC_EARG : WC_ETRIES;
    copy32(salt, start);
    while (e == WC_ETRIES && n < max_tries) {
        n++;
        if (salted(fmt, pub_seed, leaf, m, salt, mm) == target) { e = WC_OK; break; }
        for (unsigned i = 32, c = 1; i-- > 0;) { c += salt[i]; salt[i] = (uint8_t)c; c >>= 8; }
    }
    if (e == WC_EARG) zero(salt, 32);                       /* WC_ETRIES: the next candidate stays */
    if (tries) *tries = n;
    wc_wipe(mm, sizeof mm);
    burn_stack();
    return e;
}

/* ---- signature ---- */
int wc_sign_salted(const wc_key *k, uint32_t leaf, const uint8_t m[32], const uint8_t salt[32],
                   uint8_t sig[WC_SIG_BYTES]) {
    uint8_t base[32], mm[32], x[32];
    int e = leaf_check(k, leaf);
    if (!e && salted(k->fmt, k->pub_seed, leaf, m, salt, mm) != k->target) e = WC_ESALT;
    if (e) { zero(sig, WC_SIG_BYTES); return e; }
    secret_base(k, base);
    for (unsigned i = 0; i < WC_LEN; i++) {
        prf(base, leaf, i, x);                              /* in x, not in sig: sig never holds an unfinished chain */
        walk(k->pub_seed, leaf, i, 0, digit(mm, i), x);
        copy32(sig + 32 * i, x);
    }
    wc_wipe(base, sizeof base);
    wc_wipe(x, sizeof x);
    burn_stack();
    return WC_OK;
}

/* ---- tree and verifier: public data only ---- */
static void node(const uint8_t pub_seed[32], unsigned level, uint32_t pos, const uint8_t *a, const uint8_t *b,
                 uint8_t out[32]) {
    wc_sponge s;
    uint8_t p[6];
    p[0] = 0x4e; p[1] = (uint8_t)level; u32be(p + 2, pos);
    wc_init(&s);
    wc_update(&s, pub_seed, 32);
    wc_update(&s, p, 6);
    wc_update(&s, a, 32);
    wc_update(&s, b, 32);
    wc_final(&s, out);
}

int wc_tree_init(wc_tree *t, const uint8_t pub_seed[32], uint8_t h, uint32_t leaf) {
    zero((uint8_t *)t, sizeof *t);                          /* h = 0: push and final refuse */
    if (h < 1 || h > WC_MAX_H) return WC_EARG;
    if (leaf != WC_NO_LEAF && leaf >> h) return WC_ELEAF;
    copy32(t->pub_seed, pub_seed);
    t->leaf = leaf;
    t->h = h;
    return WC_OK;
}

/* the state may come back from storage, so its numbers are checked before they are used as sizes */
static int tree_ok(const wc_tree *t) {
    return t->h >= 1 && t->h <= WC_MAX_H && t->count <= (uint32_t)1 << t->h
           && (t->leaf == WC_NO_LEAF || !(t->leaf >> t->h));
}

int wc_tree_push(wc_tree *t, const uint8_t pk[32]) {
    uint8_t n[32];
    uint32_t pos = t->count;
    if (!tree_ok(t) || pos >> t->h) return WC_ETREE;
    copy32(n, pk);
    for (unsigned l = 0; l < t->h; l++, pos >>= 1) {
        if (t->leaf != WC_NO_LEAF && pos == ((t->leaf >> l) ^ 1u)) copy32(t->auth[l], n);
        if (!(pos & 1)) { copy32(t->stack[l], n); break; }  /* a left child waits for its sibling */
        node(t->pub_seed, l + 1, pos >> 1, t->stack[l], n, n);
    }
    if (++t->count >> t->h) copy32(t->root, n);
    return WC_OK;
}

int wc_tree_final(const wc_tree *t, uint8_t root[32], uint8_t *auth) {
    int e = WC_ETREE;
    zero(root, 32);
    if (!tree_ok(t)) return e;                              /* auth: how long it is cannot be known */
    if (t->count >> t->h) { e = WC_OK; copy32(root, t->root); }
    if (t->leaf != WC_NO_LEAF)
        for (unsigned l = 0; l < t->h; l++)
            for (unsigned i = 0; i < 32; i++) auth[32 * l + i] = e ? 0 : t->auth[l][i];
    return e;
}

int wc_verify(uint8_t fmt, const uint8_t pub_seed[32], const uint8_t root[32], uint8_t h, uint32_t leaf,
              const uint8_t m[32], uint16_t target, const uint8_t *proof, size_t proof_len) {
    wc_sponge s;
    uint8_t mm[32], x[32];
    if ((fmt != 6 && fmt != 7) || h < 1 || h > WC_MAX_H || leaf >> h || proof_len != 32u * (1 + WC_LEN + h)) return 0;
    if (salted(fmt, pub_seed, leaf, m, proof, mm) != target) return 0;
    leaf_begin(&s, pub_seed, leaf);
    for (unsigned i = 0; i < WC_LEN; i++) {
        copy32(x, proof + 32 * (1 + i));
        walk(pub_seed, leaf, i, digit(mm, i), WC_STEPS, x);
        wc_update(&s, x, 32);
    }
    wc_final(&s, x);
    for (unsigned l = 0; l < h; l++) {
        const uint8_t *a = proof + 32 * (1 + WC_LEN + l);
        if (leaf >> l & 1) node(pub_seed, l + 1, leaf >> (l + 1), a, x, x);
        else node(pub_seed, l + 1, leaf >> (l + 1), x, a, x);
    }
    return equal32(x, root);
}
