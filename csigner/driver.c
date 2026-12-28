/* EXPERIMENT, UNREVIEWED, TEST KEYS ONLY. Host-side test driver for wotsc.c, used by scripts/csigner_selftest.py. Never
 * part of a device. One command per input line, hex arguments ("-" = empty), one answer line: numbers and hex.
 * "T <command>" runs the library call on a painted stack and answers: <bytes touched> <those bytes, hex>. */
#define _POSIX_C_SOURCE 200809L
#include "wotsc.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STACK (256u * 1024u)
#define PAINT 0xA5
static uint8_t *painted, after[STACK];
static char line[1 << 20];
static uint8_t buf[8][1 << 15], sink[32];
static uint8_t *in[8], *out = sink;                         /* of the exact size, so that the sanitizer sees one byte too far */
static size_t len[8];
static unsigned long num[8];
static char *arg[1100];
static int nargs, rc;
static uint32_t tries;
static wc_key K;
static wc_tree tree;
static const char *op;

static size_t unhex(const char *s, uint8_t *d) {
    size_t n = 0;
    unsigned v;
    if (*s == '-') return 0;
    for (; s[0] && s[1]; s += 2) { if (sscanf(s, "%2x", &v) != 1) exit(3); d[n++] = (uint8_t)v; }
    return n;
}
static uint8_t *exact(size_t n, int fill) {
    uint8_t *p = malloc(n ? n : 1);
    if (!p) exit(5);
    memset(p, fill, n);
    return p;
}
static void hex(const uint8_t *p, size_t n) { putchar(' '); while (n--) printf("%02x", *p++); }

#define IS(s) (!strcmp(op, s))
/* only library calls here: this is what runs on the painted stack */
static void *run(void *unused) {
    (void)unused;
    if (IS("nop")) return NULL;
    else if (IS("leaf")) rc = wc_leaf_pk(&K, (uint32_t)num[0], out);
    else if (IS("sign")) rc = wc_sign_salted(&K, (uint32_t)num[0], in[1], in[2], out);
    else if (IS("start")) rc = wc_salt_start(&K, in[0], out);
    else if (IS("share")) rc = wc_flip_share(&K, (uint32_t)num[0], in[1], out);
    else if (IS("commit")) wc_flip_commit(in[0], out);
    else if (IS("flip")) wc_flip_start(in[0], in[1], in[2], (uint32_t)num[3], in[4], out);
    else if (IS("grind")) rc = wc_grind((uint8_t)num[4], in[5], (uint32_t)num[6], in[0], in[1], (uint16_t)num[2], (uint32_t)num[3], out, &tries);
    else if (IS("push")) rc = wc_tree_push(&tree, in[0]);
    else if (IS("verify")) rc = wc_verify((uint8_t)num[7], in[0], in[1], (uint8_t)num[2], (uint32_t)num[3], in[4], (uint16_t)num[5], in[6], len[6]);
    return NULL;
}

/* the copy is taken here: ending the thread uses the same stack and would hide what the library left on it */
static void *run_and_copy(void *unused) {
    run(unused);
    for (size_t i = 0; i < STACK; i++) after[i] = painted[i];
    return NULL;
}

static void on_painted_stack(void) {
    pthread_t t;
    pthread_attr_t a;
    size_t i = 0;
    memset(painted, PAINT, STACK);
    if (pthread_attr_init(&a) || pthread_attr_setstack(&a, painted, STACK) || pthread_create(&t, &a, run_and_copy, NULL)
        || pthread_join(t, NULL)) exit(4);
    while (i < STACK && after[i] == PAINT) i++;
    printf("%lu", (unsigned long)(STACK - i));
    hex(after + i, STACK - i);
}

int main(void) {
    void *p;
    if (posix_memalign(&p, 16384, STACK)) return 4;
    painted = p;
    while (fgets(line, sizeof line, stdin)) {
        int painted_run = 0, first = 1;
        nargs = 0;
        for (char *p = strtok(line, " \n"); p && nargs < 1100; p = strtok(NULL, " \n")) arg[nargs++] = p;
        if (!nargs) continue;
        if (!strcmp(arg[0], "T")) { painted_run = 1; first = 2; }
        op = arg[first - 1];
        memset(sink, 0xEE, 32);
        out = sink;
        rc = 0;
        if (IS("key")) {                                    /* key sk pub h joint salt_prf target fmt */
            unhex(arg[1], K.sk_seed); unhex(arg[2], K.pub_seed);
            K.h = (uint8_t)atoi(arg[3]); K.joint = (uint8_t)atoi(arg[4]); K.salt_prf = (uint8_t)atoi(arg[5]);
            K.target = (uint16_t)atoi(arg[6]); K.fmt = (uint8_t)atoi(arg[7]);
            printf("%d\n", wc_key_check(&K));
        } else if (IS("keccak")) {                          /* any number of pieces */
            wc_sponge s;
            wc_init(&s);
            for (int i = 1; i < nargs; i++) wc_update(&s, buf[0], unhex(arg[i], buf[0]));
            wc_final(&s, out);
            printf("0"); hex(out, 32); puts("");
        } else if (IS("tree")) {                            /* tree pub h leaf(or -1) npush seed: made-up leaves */
            wc_sponge s;
            uint8_t h = (uint8_t)atoi(arg[2]), b[4], pk[32], *auth = exact(32u * (h > 20 ? 0 : h), 0xEE);
            uint32_t leaf = (uint32_t)strtol(arg[3], NULL, 10);
            int r1, r2 = 0;
            unhex(arg[1], buf[0]); unhex(arg[5], buf[1]);
            r1 = wc_tree_init(&tree, buf[0], h, leaf);
            for (unsigned long i = 0; i < strtoul(arg[4], NULL, 10); i++) {
                b[0] = (uint8_t)(i >> 24); b[1] = (uint8_t)(i >> 16); b[2] = (uint8_t)(i >> 8); b[3] = (uint8_t)i;
                wc_init(&s); wc_update(&s, buf[1], 32); wc_update(&s, b, 4); wc_final(&s, pk);
                r2 = wc_tree_push(&tree, pk);
            }
            printf("%d %d %d", r1, r2, wc_tree_final(&tree, out, auth));
            hex(out, 32); hex(auth, 32u * (h > 20 ? 0 : h)); puts(""); free(auth);
        } else if (IS("state")) {                           /* state h count leaf: a damaged stored state of a tree with h = 4 */
            uint8_t *auth = exact(32 * 4, 0xEE);
            int r1;
            memset(buf[0], 0, 32);
            wc_tree_init(&tree, buf[0], 4, 3);
            tree.h = (uint8_t)atoi(arg[1]);
            tree.count = (uint32_t)strtoul(arg[2], NULL, 10);
            tree.leaf = (uint32_t)strtoul(arg[3], NULL, 10);
            r1 = wc_tree_final(&tree, out, auth);           /* before push, which could change the state */
            printf("%d %d", r1, wc_tree_push(&tree, buf[0]));
            hex(out, 32); hex(auth, 32 * 4); puts(""); free(auth);
        } else if (IS("build")) {                           /* the current key's real tree and the path of a leaf */
            uint8_t pk[32], *auth = exact(32u * K.h, 0xEE);
            rc = wc_tree_init(&tree, K.pub_seed, K.h, (uint32_t)atoi(arg[1]));
            for (uint32_t i = 0; !rc && i < 1u << K.h; i++)
                if (!(rc = wc_leaf_pk(&K, i, pk))) rc = wc_tree_push(&tree, pk);
            if (!rc) rc = wc_tree_final(&tree, out, auth);
            printf("%d", rc); hex(out, 32); hex(auth, 32u * K.h); puts(""); free(auth);
        } else if (IS("count")) {
#ifdef WC_COUNT
            printf("%lu\n", wc_permutations); wc_permutations = 0;
#else
            puts("0");
#endif
        } else {
            for (int i = first; i < nargs && i - first < 8; i++) {
                num[i - first] = strtoul(arg[i], NULL, 10);
                /* a decimal number is not always hex of even length: only 64+ digits or "-" are bytes */
                len[i - first] = strlen(arg[i]) >= 64 || arg[i][0] == '-' ? unhex(arg[i], buf[i - first]) : 0;
                in[i - first] = exact(len[i - first], 0);
                memcpy(in[i - first], buf[i - first], len[i - first]);
            }
            out = exact(IS("sign") ? WC_SIG_BYTES : 32, 0xEE);  /* an output left alone after an error shows */
            if (painted_run) on_painted_stack();
            else {
                run(NULL);
                printf("%d", rc);
                if (IS("grind")) printf(" %lu", (unsigned long)tries);
                if (!IS("verify")) hex(out, IS("sign") ? WC_SIG_BYTES : 32);
            }
            puts("");
            free(out);
            for (int i = first; i < nargs && i - first < 8; i++) free(in[i - first]);
        }
        fflush(stdout);
    }
    return 0;
}
