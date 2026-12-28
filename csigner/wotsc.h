/* EXPERIMENT, UNREVIEWED, TEST KEYS ONLY.
 * WOTS+C signer core for docs/WOTSC-FORMAT-zh.md, byte for byte the same as pq/pqsig.py (WotsKey). C99, no heap, no
 * operating system, no static data that changes. A pure function library: it keeps NO state and remembers NO leaf.
 *
 * !! ONE LEAF SIGNS ONE MESSAGE, ONCE. Calling wc_sign_salted twice on one leaf with different messages, or with one
 * !! message and different salts, DESTROYS THE KEY: anybody holding both signatures can start to forge. For a joint key
 * !! another host share gives another salt, so it counts as another message.
 * !! This library cannot notice. The caller must record leaf, digest and salt (and the host share) durably, behind a
 * !! counter that cannot go back, BEFORE it calls wc_sign_salted: SIGNER-SPEC-zh.md section 3 and 5.4.
 *
 * Order for one operation, plain key:  wc_salt_start -> wc_grind -> RECORD -> wc_sign_salted -> wc_verify -> release
 * joint key:  wc_flip_share -> wc_flip_commit -> (host share arrives) -> wc_flip_start -> wc_grind -> RECORD -> the same
 * There is on purpose no function that does it in one call: the record belongs in the middle.
 *
 * Pointers must not be NULL, outputs must not overlap inputs. Every function that can fail returns WC_OK (0) or an
 * error, and on an error its outputs are all zero. Two exceptions: wc_grind after WC_ETRIES, and the path of
 * wc_tree_final when the state itself is bad. Secrets: sk_seed, and the flip share until it is opened. */
#ifndef WOTSC_H
#define WOTSC_H
#include <stddef.h>
#include <stdint.h>

#define WC_LEN 64u                      /* chains */
#define WC_STEPS 15u                    /* steps of a whole chain */
#define WC_MAX_H 20u
#define WC_SIG_BYTES (32u * WC_LEN)
#define WC_NO_LEAF UINT32_MAX           /* wc_tree_init: root only, no path */

enum { WC_OK = 0, WC_EKEY = 1, WC_ELEAF = 2, WC_EMODE = 3, WC_ESALT = 4, WC_ETRIES = 5, WC_ETREE = 6, WC_EARG = 7 };

typedef struct {
    uint8_t sk_seed[32], pub_seed[32];
    uint8_t h;                          /* 1..20 */
    uint8_t joint;                      /* 1: salt agreed with a host; other chain secrets, so ANOTHER root */
    uint8_t salt_prf;                   /* 1: the salt search starts at a keyed PRF; 0: at zero (test keys) */
    uint16_t target;                    /* digit sum, 1..959; PqAccount: 560 */
    uint8_t fmt;                        /* 6: accounts up to v6. 7: the draft account v7, the salted digest also covers
                                         * pub_seed and leaf; plain keys with target 560 only. Other chain secrets, so
                                         * ANOTHER root: no leaf can sign under both. 0 (forgotten) is refused */
} wc_key;

/* Keccak-256 (padding byte 0x01, not SHA3-256). wc_final wipes the state. */
typedef struct { uint64_t a[25]; uint32_t pos; } wc_sponge;
void wc_init(wc_sponge *s);
void wc_update(wc_sponge *s, const uint8_t *p, size_t n);
void wc_final(wc_sponge *s, uint8_t out[32]);

void wc_wipe(void *p, size_t n);        /* not removed by the optimiser */
int wc_key_check(const wc_key *k);

/* the salt */
int wc_salt_start(const wc_key *k, const uint8_t m[32], uint8_t start[32]);                  /* WC_EMODE: joint key */
int wc_flip_share(const wc_key *k, uint32_t leaf, const uint8_t m[32], uint8_t share[32]);   /* WC_EMODE: plain key */
void wc_flip_commit(const uint8_t share[32], uint8_t commitment[32]);
void wc_flip_start(const uint8_t share[32], const uint8_t host_share[32], const uint8_t pub_seed[32], uint32_t leaf,
                   const uint8_t m[32], uint8_t start[32]);
/* first salt in start, start+1, ... (mod 2^256) that fits; about 1 in 970 for target 560. WC_ETRIES after max_tries:
 * salt is then the next candidate; go on from there, never from a new start. start and salt may be the same buffer.
 * tries may be NULL */
int wc_grind(uint8_t fmt, const uint8_t pub_seed[32], uint32_t leaf, const uint8_t m[32], const uint8_t start[32],
             uint16_t target, uint32_t max_tries, uint8_t salt[32], uint32_t *tries);          /* format 6 ignores seed, leaf */

/* sig = 64 chain values. WC_ESALT: the salted digits do not sum to the key's target. READ THE WARNING ABOVE. */
int wc_sign_salted(const wc_key *k, uint32_t leaf, const uint8_t m[32], const uint8_t salt[32],
                   uint8_t sig[WC_SIG_BYTES]);

/* the tree: call wc_leaf_pk and wc_tree_push for leaf 0, 1, ... 2^h - 1, in as many sittings as you like.
 * push and final refuse a stored state with an impossible h, count or leaf (WC_ETREE). They cannot see other damage, for
 * example another possible h, which also changes how much wc_tree_final writes: protect a stored state yourself. */
int wc_leaf_pk(const wc_key *k, uint32_t leaf, uint8_t pk[32]);
typedef struct {                        /* public data only; one waiting node per level */
    uint8_t pub_seed[32], stack[WC_MAX_H][32], auth[WC_MAX_H][32], root[32];
    uint32_t count, leaf;
    uint8_t h;
} wc_tree;
int wc_tree_init(wc_tree *t, const uint8_t pub_seed[32], uint8_t h, uint32_t leaf);
int wc_tree_push(wc_tree *t, const uint8_t pk[32]);                     /* WC_ETREE: full, or a bad state */
/* auth: 32 * h bytes, not touched with WC_NO_LEAF. WC_ETREE: leaves are missing (auth is zeroed), or a bad state */
int wc_tree_final(const wc_tree *t, uint8_t root[32], uint8_t *auth);

/* public inputs only. proof = salt | sig | auth, 32 * (65 + h) bytes. 1 = accept, 0 = refuse */
int wc_verify(uint8_t fmt, const uint8_t pub_seed[32], const uint8_t root[32], uint8_t h, uint32_t leaf,
              const uint8_t m[32], uint16_t target, const uint8_t *proof, size_t proof_len);

#ifdef WC_COUNT
extern unsigned long wc_permutations;   /* measuring builds only */
#endif
#endif
