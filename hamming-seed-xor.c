/*  hamming_seed_xor.c
 *
 *  Features:
 *    - Split a BIP39 mnemonic (12 or 24 words) into three shares (A,B,C)
 *      such that any two reconstruct the original X.
 *    - Combine any two shares to recover X.
 *    - Accept full BIP39 words or unique prefixes ("abandon" or "aban").
 *    - Optional Hamming-biasing of the random A share.
 *
 *  Notes / differences vs the Python version:
 *    - QR code printing/decoding is NOT implemented to avoid extra libs.
 *      (You can wire in libqrencode if you really want — see bottom.)
 *    - The BIP39 English wordlist is loaded at runtime from a text file
 *      (default ./bip39_english.txt; override with $BIP39_WORDLIST).
 *      One word per line, exactly 2048 lines, UTF-8, sorted as in BIP39.
 *
 *  Security caveat:
 *    This is NOT Shamir secret sharing. It’s a custom XOR scheme with a
 *    nibble rotation to decorrelate halves and a hamming-distance option
 *    for A. Treat it as convenience redundancy, not a formal threshold
 *    cryptosystem with information-theoretic guarantees.
 *
 *  Build
 *      cc -O3 -std=c11 -static -s hamming-seed-xor.c -o hamming-seed-xor
 *
 *  Run:
 *      ./hamming-seed-xor split    # make A,B,C from X
 *      ./hamming-seed-xor combine  # recover X from any two shares
 *
 *  Wordlist:
 *      Put the BIP39 English wordlist next to the binary:
 *          ./bip39_english.txt
 *      or set env BIP39_WORDLIST to its path.
 *
 *  Tested with: musl-gcc on Linux x86_64
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <ctype.h>
#include <sys/stat.h>

#define MAX_WORDS 24
#define MIN_WORDS 12
#define BIP39_WORDS 2048
#define MAX_LINE 4096

/*=========================== Utilities ===========================*/

static void die(const char *msg) {
    fprintf(stderr, "Error: %s\n", msg);
    exit(1);
}

static void dief(const char *fmt, const char *arg) {
    fprintf(stderr, "Error: ");
    fprintf(stderr, fmt, arg);
    fputc('\n', stderr);
    exit(1);
}

static void* xmalloc(size_t n) {
    void *p = malloc(n);
    if (!p) die("out of memory");
    return p;
}

static void* xcalloc(size_t n, size_t sz) {
    void *p = calloc(n, sz);
    if (!p) die("out of memory");
    return p;
}

static int read_all(int fd, void *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, (char*)buf + off, n - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    return (int)off;
}

/* /dev/urandom for entropy */
static void random_bytes(void *buf, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) die("open /dev/urandom failed");
    if (read_all(fd, buf, n) != (int)n) die("short read from /dev/urandom");
    close(fd);
}

/* MSB-first bit helpers */
static inline int get_bit_be(const uint8_t *buf, int bit_index) {
    return (buf[bit_index >> 3] >> (7 - (bit_index & 7))) & 1;
}

static inline void set_bit_be(uint8_t *buf, int bit_index, int bit) {
    uint8_t mask = (uint8_t)(1u << (7 - (bit_index & 7)));
    if (bit) buf[bit_index >> 3] |= mask;
    else     buf[bit_index >> 3] &= (uint8_t)~mask;
}

/*=========================== SHA-256 =============================*/
/* Small, self-contained SHA-256 (public domain-ish reference implementation) */

typedef struct {
    uint32_t h[8];
    uint64_t nbits;
    uint8_t  buf[64];
    size_t   off;
} sha256_ctx;

static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32-n)); }

static void sha256_init(sha256_ctx *c) {
    static const uint32_t H0[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    memcpy(c->h, H0, sizeof(H0));
    c->nbits = 0;
    c->off = 0;
}

static void sha256_compress(sha256_ctx *c, const uint8_t *p) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i=0;i<16;i++) {
        w[i]  = ((uint32_t)p[4*i+0]<<24) | ((uint32_t)p[4*i+1]<<16)
              | ((uint32_t)p[4*i+2]<<8)  | ((uint32_t)p[4*i+3]);
    }
    for (int i=16;i<64;i++) {
        uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15]>>3);
        uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->h[0],b=c->h[1],c0=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i=0;i<64;i++) {
        uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t tmp1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        uint32_t maj = (a & b) ^ (a & c0) ^ (b & c0);
        uint32_t tmp2 = S0 + maj;
        h = g; g = f; f = e; e = d + tmp1;
        d = c0; c0 = b; b = a; a = tmp1 + tmp2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=c0; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}

static void sha256_update(sha256_ctx *c, const uint8_t *p, size_t n) {
    c->nbits += (uint64_t)n * 8;
    while (n > 0) {
        size_t space = 64 - c->off;
        size_t take = n < space ? n : space;
        memcpy(c->buf + c->off, p, take);
        c->off += take; p += take; n -= take;
        if (c->off == 64) {
            sha256_compress(c, c->buf);
            c->off = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    size_t off = c->off;
    c->buf[off++] = 0x80;
    if (off > 56) {
        memset(c->buf + off, 0, 64 - off);
        sha256_compress(c, c->buf);
        off = 0;
    }
    memset(c->buf + off, 0, 56 - off);
    uint64_t bits = c->nbits;
    for (int i=0;i<8;i++) c->buf[63-i] = (uint8_t)(bits >> (8*i));
    sha256_compress(c, c->buf);
    for (int i=0;i<8;i++) {
        out[4*i+0] = (uint8_t)(c->h[i] >> 24);
        out[4*i+1] = (uint8_t)(c->h[i] >> 16);
        out[4*i+2] = (uint8_t)(c->h[i] >> 8);
        out[4*i+3] = (uint8_t)(c->h[i]);
    }
}

/*===================== BIP39 wordlist handling ===================*/

static char **wordlist = NULL;   /* 2048 pointers */
static int    wordlist_loaded = 0;

static char *trim(char *s) {
    while (*s && (*s==' '||*s=='\t'||*s=='\r'||*s=='\n')) s++;
    char *e = s + strlen(s);
    while (e>s && (e[-1]==' '||e[-1]=='\t'||e[-1]=='\r'||e[-1]=='\n')) e--;
    *e = 0;
    return s;
}

static void load_wordlist_or_die(void) {
    if (wordlist_loaded) return;

    const char *path = getenv("BIP39_WORDLIST");
    if (!path) path = "./bip39_english.txt";

    FILE *f = fopen(path, "r");
    if (!f) dief("cannot open wordlist: %s", path);

    wordlist = (char**)xcalloc(BIP39_WORDS, sizeof(char*));

    char line[MAX_LINE];
    int count = 0;
    while (fgets(line, sizeof(line), f)) {
        char *w = trim(line);
        if (!*w) continue;
        size_t L = strlen(w);
        char *dup = (char*)xmalloc(L+1);
        memcpy(dup, w, L+1);
        wordlist[count++] = dup;
        if (count > BIP39_WORDS) die("wordlist has more than 2048 entries");
    }
    fclose(f);
    if (count != BIP39_WORDS) die("wordlist does not have exactly 2048 words");
    wordlist_loaded = 1;
}

static int index_of_word_exact(const char *w) {
    /* BIP39 list is sorted; simple binary search */
    int lo=0, hi=BIP39_WORDS-1;
    while (lo<=hi) {
        int mid = (lo+hi)>>1;
        int cmp = strcmp(w, wordlist[mid]);
        if (cmp==0) return mid;
        if (cmp<0) hi=mid-1; else lo=mid+1;
    }
    return -1;
}

static int index_of_unique_prefix(const char *prefix) {
    /* Return the unique match index if exactly one wordlist entry starts with prefix. */
    size_t L = strlen(prefix);
    int found = -1;
    for (int i=0;i<BIP39_WORDS;i++) {
        if (strncmp(prefix, wordlist[i], L)==0) {
            if (found != -1) return -2; /* ambiguous */
            found = i;
        }
    }
    return found; /* -1 = none, >=0 = index, -2 = ambiguous */
}

/*======================= BIP39 encode/decode =====================*/

static int popcount8[256];

static void init_popcount_table(void) {
    for (int i=0;i<256;i++) {
        int c=0, v=i;
        while (v){ c += v&1; v >>= 1; }
        popcount8[i] = c;
    }
}

/* Pack/unpack 11-bit indices */
static void pack_11bit(const uint16_t *idx, int n, uint8_t *out, int out_bits) {
    int bitpos = 0;
    memset(out, 0, (out_bits+7)/8);
    for (int i=0;i<n;i++) {
        uint32_t v = idx[i] & 0x7FFu;
        int bytepos = bitpos >> 3;
        int shift   = bitpos & 7;
        uint32_t cur = (uint32_t)out[bytepos] | ((bytepos+1<(out_bits+7)/8 ? ((uint32_t)out[bytepos+1]<<8):0))
                                        | ((bytepos+2<(out_bits+7)/8 ? ((uint32_t)out[bytepos+2]<<16):0));
        cur |= v << shift;
        out[bytepos] = (uint8_t)(cur & 0xFF);
        if (bytepos+1 < (out_bits+7)/8) out[bytepos+1] = (uint8_t)((cur>>8)&0xFF);
        if (bytepos+2 < (out_bits+7)/8) out[bytepos+2] = (uint8_t)((cur>>16)&0xFF);
        bitpos += 11;
    }
}

static void unpack_11bit(const uint8_t *in, int in_bits, uint16_t *idx, int n) {
    int bitpos = 0;
    for (int i=0;i<n;i++) {
        int bytepos = bitpos >> 3;
        int shift   = bitpos & 7;
        uint32_t cur = (uint32_t)in[bytepos]
                     | ((bytepos+1<(in_bits+7)/8 ? ((uint32_t)in[bytepos+1]<<8):0))
                     | ((bytepos+2<(in_bits+7)/8 ? ((uint32_t)in[bytepos+2]<<16):0));
        idx[i] = (uint16_t)((cur >> shift) & 0x7FFu);
        bitpos += 11;
    }
}

/* Convert entropy->mnemonic (12 or 24 words only) */
static char* entropy_to_mnemonic(const uint8_t *entropy, size_t ent_len) {
    if (!(ent_len==16 || ent_len==32)) die("entropy_to_mnemonic: only 16 or 32 bytes supported");
    int ENT = (int)(ent_len*8);
    int CS  = ENT/32;              /* 4 or 8 */
    int MS  = (ENT + CS) / 11;     /* 12 or 24 */

    /* checksum */
    uint8_t digest[32];
    sha256_ctx ctx; sha256_init(&ctx); sha256_update(&ctx, entropy, ent_len); sha256_final(&ctx, digest);

    uint16_t *idx = (uint16_t*)xcalloc(MS, sizeof(uint16_t));
    for (int w=0; w<MS; w++) {
        uint32_t v = 0;
        for (int k=0; k<11; k++) {
            int bitpos = w*11 + k;
            int bit;
            if (bitpos < ENT) {
                bit = get_bit_be(entropy, bitpos);
            } else {
                /* take first CS bits from digest[0], MSB-first */
                int cspos = bitpos - ENT;          /* 0..CS-1 */
                bit = (digest[0] >> (7 - cspos)) & 1;
            }
            v = (v << 1) | (uint32_t)bit;
        }
        idx[w] = (uint16_t)(v & 0x7FFu);
    }

    size_t out_sz = MS * 12 + 1;
    char *out = (char*)xmalloc(out_sz);
    out[0] = 0;
    for (int i=0;i<MS;i++) {
        const char *w = wordlist[idx[i]];
        if (i) strcat(out, " ");
        strcat(out, w);
    }
    free(idx);
    return out;
}

/* Convert mnemonic->entropy, validating checksum */
static int mnemonic_to_entropy(const char *mnemo, uint8_t *out, size_t *out_len, char *errbuf, size_t errsz) {
    char *tmp = strdup(mnemo);
    if (!tmp) die("oom");
    const char *wlist[MAX_WORDS];
    int n=0;
    for (char *tok = strtok(tmp, " \t\r\n"); tok && n<MAX_WORDS; tok = strtok(NULL, " \t\r\n")) {
        wlist[n++] = tok;
    }
    if (!(n==12 || n==24)) {
        snprintf(errbuf, errsz, "expected 12 or 24 words, got %d", n);
        free(tmp); return 0;
    }

    uint16_t *idx = (uint16_t*)xcalloc(n, sizeof(uint16_t));
    for (int i=0;i<n;i++) {
        int j = index_of_word_exact(wlist[i]);
        if (j<0) {
            j = index_of_unique_prefix(wlist[i]);
            if (j==-1) { snprintf(errbuf, errsz, "no BIP39 word starts with '%s'", wlist[i]); free(idx); free(tmp); return 0; }
            if (j==-2) { snprintf(errbuf, errsz, "abbreviation '%s' is ambiguous", wlist[i]); free(idx); free(tmp); return 0; }
        }
        idx[i] = (uint16_t)j;
    }

    int MS = n;
    int ENT = (n==12)?128:256;
    int CS  = ENT/32;                 /* 4 or 8 */
    int TOTAL = MS*11;                /* 132 or 264 */

    memset(out, 0, ENT/8);
    uint8_t csbits = 0;               /* we only need up to 8 bits */
    for (int i=0; i<TOTAL; i++) {
        uint16_t v = idx[i/11];
        int bit = (v >> (10 - (i%11))) & 1;    /* MSB-first inside 11 bits */

        if (i < ENT) {
            set_bit_be(out, i, bit);
        } else {
            int k = i - ENT;                   /* 0..CS-1 */
            if (bit) csbits |= (uint8_t)(1u << (7 - k));  /* store also MSB-first in the top bits */
        }
    }

    /* compute and compare checksum */
    uint8_t digest[32];
    sha256_ctx ctx; sha256_init(&ctx); sha256_update(&ctx, out, ENT/8); sha256_final(&ctx, digest);

    uint8_t want = (uint8_t)(digest[0] & (CS==8 ? 0xFF : 0xF0));  /* top CS bits */
    uint8_t got  = (uint8_t)(csbits   & (CS==8 ? 0xFF : 0xF0));
    int ok = (want == got);

    free(idx);
    free(tmp);

    if (!ok) {
        snprintf(errbuf, errsz, "checksum mismatch");
        return 0;
    }
    *out_len = ENT/8;
    return 1;
}

/*=================== Hamming/XOR helper functions ================*/

static uint8_t left_rotate4(uint8_t b)  { return (uint8_t)((b<<4) | (b>>4)); }
static uint8_t right_rotate4(uint8_t b) { return left_rotate4(b); } /* same op */

static int hamming_distance(const uint8_t *a, const uint8_t *b, size_t n) {
    int sum = 0;
    for (size_t i=0;i<n;i++) sum += popcount8[a[i]^b[i]];
    return sum;
}

static void split_entropy(const uint8_t *ent, size_t n, uint8_t **h1, uint8_t **h2, size_t *half) {
    *half = (n + 1)/2;
    *h1 = (uint8_t*)xmalloc(*half);
    *h2 = (uint8_t*)xmalloc(*half);
    memcpy(*h1, ent, *half);
    memcpy(*h2, ent + (n - *half), *half);
    for (size_t i=0;i<*half;i++) (*h2)[i] = left_rotate4((*h2)[i]);
}

static void combine_halves_to_entropy(const uint8_t *h1, const uint8_t *h2, size_t half, uint8_t **out, size_t *outn) {
    uint8_t *r2 = (uint8_t*)xmalloc(half);
    for (size_t i=0;i<half;i++) r2[i] = right_rotate4(h2[i]);
    *outn = (half==8)?16:32;
    *out = (uint8_t*)xmalloc(*outn);
    memcpy(*out, h1, half);
    memcpy(*out + half, r2, *outn - half);
    free(r2);
}

static void xor3_into(uint8_t *dst, const uint8_t *a, const uint8_t *b, const uint8_t *c, size_t n) {
    for (size_t i=0;i<n;i++) dst[i] = (uint8_t)(a[i]^b[i]^c[i]);
}

/*========================= Core algorithm ========================*/
/* Given X and A (both mnemonics), compute (B,C) as in Python. */

static void hamming_backup(const char *X_m, const char *A_m, char **B_m, char **C_m) {
    uint8_t X[32], A[32]; size_t xlen=0, alen=0;
    char err[128];

    if (!mnemonic_to_entropy(X_m, X, &xlen, err, sizeof(err))) dief("X: %s", err);
    if (!mnemonic_to_entropy(A_m, A, &alen, err, sizeof(err))) dief("A: %s", err);
    if (!(xlen==16 || xlen==32) || xlen!=alen) die("X and A must be 12 or 24 words of same size");

    uint8_t *x1,*x2,*a1,*a2; size_t half;
    split_entropy(X, xlen, &x1, &x2, &half);
    split_entropy(A, alen, &a1, &a2, &half);

    uint8_t *b1 = (uint8_t*)xmalloc(half);
    uint8_t *b2 = (uint8_t*)xmalloc(half);
    uint8_t *c1 = (uint8_t*)xmalloc(half);
    uint8_t *c2 = (uint8_t*)xmalloc(half);

    xor3_into(b1, a1, a2, x2, half);
    xor3_into(b2, a2, b1, x1, half);
    xor3_into(c1, b1, b2, x2, half);
    xor3_into(c2, b2, c1, x1, half);

    uint8_t *B_ent, *C_ent; size_t Bn, Cn;
    combine_halves_to_entropy(b1,b2,half,&B_ent,&Bn);
    combine_halves_to_entropy(c1,c2,half,&C_ent,&Cn);

    *B_m = entropy_to_mnemonic(B_ent, Bn);
    *C_m = entropy_to_mnemonic(C_ent, Cn);

    free(x1); free(x2); free(a1); free(a2);
    free(b1); free(b2); free(c1); free(c2);
    free(B_ent); free(C_ent);
}

/* Create A randomly; if use_max_hd==1, search best-of-N for max Hamming */
static char* create_random_share_like(const char *X_m, int use_max_hd, int trials) {
    uint8_t X[32]; size_t xlen=0; char err[128];
    if (!mnemonic_to_entropy(X_m, X, &xlen, err, sizeof(err))) dief("X: %s", err);

    uint8_t best[32]; int best_hd = -1;
    uint8_t cand[32];

    if (!use_max_hd) {
        random_bytes(cand, xlen);
        return entropy_to_mnemonic(cand, xlen);
    }

    for (int t=0;t<trials;t++) {
        random_bytes(cand, xlen);
        int hd = hamming_distance(cand, X, xlen);
        if (hd > best_hd) {
            best_hd = hd;
            memcpy(best, cand, xlen);
            if (best_hd == (int)(8*xlen)) break; /* perfect */
        }
    }
    fprintf(stderr, "Hamming distance(A,X) = %d (max possible %zu)\n", best_hd, 8*xlen);
    return entropy_to_mnemonic(best, xlen);
}

/* Recover X from any two shares:
   - if we have (B,C) => hamming_backup(B,C) returns (X,A) -> take first
   - if we have (A,C) => returns (B,X) -> take second
   - if we have (A,B) => returns (X,C) -> take first
*/
static char* combine_two(const char *s1, int id1, const char *s2, int id2) {
    if (id1==id2 || id1<1 || id1>3 || id2<1 || id2>3) die("share ids must be distinct in {1,2,3}");

    char err[128];
    uint8_t E1[32], E2[32]; size_t L1=0, L2=0;
    if (!mnemonic_to_entropy(s1, E1, &L1, err, sizeof(err))) dief("first share: %s", err);
    if (!mnemonic_to_entropy(s2, E2, &L2, err, sizeof(err))) dief("second share: %s", err);
    if (L1 != L2 || !(L1==16 || L1==32)) die("shares must be 12 or 24 words of the same length");

    /* split both (note: split_entropy rotates the 2nd half by 4 bits) */
    uint8_t *p1a, *p1b, *p2a, *p2b; size_t half;
    split_entropy(E1, L1, &p1a, &p1b, &half);
    split_entropy(E2, L2, &p2a, &p2b, &half);

    uint8_t *x1 = (uint8_t*)xmalloc(half);
    uint8_t *x2 = (uint8_t*)xmalloc(half);

    if ((id1==1 && id2==2) || (id1==2 && id2==1)) {
        /* A & B: x2 = b1 ^ a1 ^ a2 ; x1 = b2 ^ a2 ^ b1 */
        const uint8_t *a1 = (id1==1)? p1a : p2a;
        const uint8_t *a2 = (id1==1)? p1b : p2b;
        const uint8_t *b1 = (id1==2)? p1a : p2a;
        const uint8_t *b2 = (id1==2)? p1b : p2b;
        for (size_t i=0;i<half;i++) {
            x2[i] = (uint8_t)(b1[i] ^ a1[i] ^ a2[i]);
            x1[i] = (uint8_t)(b2[i] ^ a2[i] ^ b1[i]);
        }
    } else if ((id1==1 && id2==3) || (id1==3 && id2==1)) {
        /* A & C: x2 = c2 ^ c1 ^ a1 ; x1 = c2 ^ a1 ^ a2 */
        const uint8_t *a1 = (id1==1)? p1a : p2a;
        const uint8_t *a2 = (id1==1)? p1b : p2b;
        const uint8_t *c1 = (id1==3)? p1a : p2a;
        const uint8_t *c2 = (id1==3)? p1b : p2b;
        for (size_t i=0;i<half;i++) {
            x2[i] = (uint8_t)(c2[i] ^ c1[i] ^ a1[i]);
            x1[i] = (uint8_t)(c2[i] ^ a1[i] ^ a2[i]);
        }
    } else { /* B & C */
        /* x2 = c1 ^ b1 ^ b2 ; x1 = c2 ^ b2 ^ c1 */
        const uint8_t *b1 = (id1==2)? p1a : p2a;
        const uint8_t *b2 = (id1==2)? p1b : p2b;
        const uint8_t *c1 = (id1==3)? p1a : p2a;
        const uint8_t *c2 = (id1==3)? p1b : p2b;
        for (size_t i=0;i<half;i++) {
            x2[i] = (uint8_t)(c1[i] ^ b1[i] ^ b2[i]);
            x1[i] = (uint8_t)(c2[i] ^ b2[i] ^ c1[i]);
        }
    }

    uint8_t *Xent; size_t Xlen;
    combine_halves_to_entropy(x1, x2, half, &Xent, &Xlen);
    char *X = entropy_to_mnemonic(Xent, Xlen);

    free(p1a); free(p1b); free(p2a); free(p2b);
    free(x1); free(x2);
    free(Xent);
    return X;
}

/*========================== CLI helpers ==========================*/

static void prompt(const char *pfx) {
    fputs(pfx, stdout);
    fflush(stdout);
}

/* trims in-place but returns the original malloc'd pointer */
static char* read_line(void) {
    char *line = NULL; size_t cap = 0;
    ssize_t n = getline(&line, &cap, stdin);
    if (n < 0) die("input aborted");

    /* left trim */
    size_t i = 0;
    while (i < (size_t)n && (line[i]==' '||line[i]=='\t'||line[i]=='\r'||line[i]=='\n')) i++;

    /* right trim */
    size_t j = (size_t)(n>0 ? n-1 : 0);
    while (j > i && (line[j]==' '||line[j]=='\t'||line[j]=='\r'||line[j]=='\n')) j--;

    /* move to front and NUL-terminate */
    size_t len = (i<=j) ? (j - i + 1) : 0;
    if (i && len) memmove(line, line + i, len);
    line[len] = 0;
    return line; /* caller must free(line) */
}

static void print_numbered(const char *mnemo) {
    /* prints 01: word lines */
    char *tmp = strdup(mnemo);
    char *tok=NULL,*save=NULL;
    int i=1;
    for (tok=strtok_r(tmp, " \t\r\n", &save); tok; tok=strtok_r(NULL, " \t\r\n", &save),i++) {
        printf("%02d: %s\n", i, tok);
    }
    free(tmp);
}

/* parse a seed phrase interactively (supports “all words in one line” or per-line with prefixes) */
static char* read_seed_interactive(int nwords) {
    printf("\nEnter your %d-word BIP39 seed phrase.\n"
           "- Either paste all words on one line,\n"
           "- or enter one word (or unique prefix) per prompt.\n", nwords);

    prompt("\n01: ");
    char *line = read_line();
    /* count tokens */
    int count=0;
    {
        char *dup = strdup(line), *tok=NULL, *save=NULL;
        for (tok=strtok_r(dup, " \t\r\n", &save); tok; tok=strtok_r(NULL, " \t\r\n", &save)) count++;
        free(dup);
    }

    char **words = (char**)xcalloc(nwords, sizeof(char*));

    if (count==nwords) {
        /* use tokens from that line (prefixes allowed) */
        int i=0; char *tok=NULL,*save=NULL;
        char *dup = strdup(line);
        for (tok=strtok_r(dup, " \t\r\n", &save); tok; tok=strtok_r(NULL, " \t\r\n", &save)) {
            words[i++] = strdup(tok);
        }
        free(dup);
    } else {
        /* read one-by-one (line may already contain 1 token) */
        int i=0;
        if (count==1) {
            words[0] = strdup(line);
            i=1;
        }
        for (; i<nwords; i++) {
            char pfx[32];
            snprintf(pfx, sizeof(pfx), "%02d: ", i+1);
            prompt(pfx);
            char *w = read_line();
            words[i] = strdup(w);
            free(w);
        }
    }

    free(line);

    /* Expand to full words by unique prefix */
    char *out = (char*)xmalloc(nwords*12 + 1);
    out[0]=0;
    for (int i=0;i<nwords;i++) {
        int idx = index_of_word_exact(words[i]);
        if (idx<0) {
            idx = index_of_unique_prefix(words[i]);
            if (idx==-1) { dief("No BIP39 word starts with '%s'", words[i]); }
            if (idx==-2) { dief("Abbreviation '%s' is ambiguous", words[i]); }
        }
        if (i) strcat(out, " ");
        strcat(out, wordlist[idx]);
        free(words[i]);
    }
    free(words);
    return out;
}

/*=============================== Tests ============================*/

static int token_count(const char *s) {
    int c=0; char *dup=strdup(s), *tok=NULL, *save=NULL;
    for (tok=strtok_r(dup, " \t\r\n", &save); tok; tok=strtok_r(NULL, " \t\r\n", &save)) c++;
    free(dup);
    return c;
}

static const char* token_at(const char *s, int i) {
    int k=0; char *dup=strdup(s), *tok=NULL, *save=NULL;
    for (tok=strtok_r(dup, " \t\r\n", &save); tok; tok=strtok_r(NULL, " \t\r\n", &save),k++) {
        if (k==i) { char *out=strdup(tok); free(dup); return out; }
    }
    free(dup);
    return NULL;
}

static int memiszero(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t*)p;
    uint8_t acc = 0;
    for (size_t i=0;i<n;i++) acc |= b[i];
    return acc==0;
}

static int runInitTests(void) {
    load_wordlist_or_die();
    init_popcount_table();

    int fails = 0;
    char err[128];

    /* --- Test 1: 128-bit zero → 12 words, last = "about", first 11 = "abandon" --- */
    uint8_t z16[16] = {0};
    char *m12 = entropy_to_mnemonic(z16, sizeof(z16));
    if (token_count(m12) != 12) { fprintf(stderr, "[T1] expected 12 words\n"); fails++; }
    for (int i=0;i<11;i++) {
        const char *w = token_at(m12, i);
        if (strcmp(w, "abandon") != 0) { fprintf(stderr, "[T1] word %d != abandon (got '%s')\n", i+1, w); fails++; }
        free((void*)w);
    }
    {
        const char *w = token_at(m12, 11);
        if (strcmp(w, "about") != 0) { fprintf(stderr, "[T1] word 12 != about (got '%s')\n", w); fails++; }
        free((void*)w);
    }
    /* decode back */
    uint8_t back16[16]; size_t L16=0;
    if (!mnemonic_to_entropy(m12, back16, &L16, err, sizeof(err)) || L16!=16 || !memiszero(back16,16)) {
        fprintf(stderr, "[T1] decode mismatch or checksum fail: %s\n", err);
        fails++;
    }
    free(m12);

    /* --- Test 2: prefix expansion (11x 'aban' + 'abou') decodes to 128-bit zero --- */
    const char *pref = "aban aban aban aban aban aban aban aban aban aban aban abou";
    uint8_t pref16[16]; size_t P16=0;
    if (!mnemonic_to_entropy(pref, pref16, &P16, err, sizeof(err)) || P16!=16 || !memiszero(pref16,16)) {
        fprintf(stderr, "[T2] prefix decode != zero or failed: %s\n", err);
        fails++;
    }

    /* --- Test 3: random 128-bit seed → split → combine AB/AC/BC == original --- */
    uint8_t rnd16[16]; random_bytes(rnd16, 16);
    char *X12 = entropy_to_mnemonic(rnd16, 16);
    char *A12 = create_random_share_like(X12, 0, 0);
    char *B12=NULL,*C12=NULL; hamming_backup(X12, A12, &B12, &C12);

    char *AB = combine_two(A12,1,B12,2);
    char *AC = combine_two(A12,1,C12,3);
    char *BC = combine_two(B12,2,C12,3);
    uint8_t ex[16], eab[16], eac[16], ebc[16]; size_t lx, lab,lac,lbc;
    int ok_rt =
        mnemonic_to_entropy(X12, ex,&lx,err,sizeof(err)) &&
        mnemonic_to_entropy(AB,  eab,&lab,err,sizeof(err)) &&
        mnemonic_to_entropy(AC,  eac,&lac,err,sizeof(err)) &&
        mnemonic_to_entropy(BC,  ebc,&lbc,err,sizeof(err)) &&
        lx==16 && lab==16 && lac==16 && lbc==16 &&
        memcmp(ex,eab,16)==0 && memcmp(ex,eac,16)==0 && memcmp(ex,ebc,16)==0;
    if (!ok_rt) { fprintf(stderr, "[T3] AB/AC/BC round-trip failed: %s\n", err); fails++; }
    free(X12); free(A12); free(B12); free(C12); free(AB); free(AC); free(BC);

    /* --- Test 4: random 256-bit seed round-trip via shares --- */
    uint8_t rnd32[32]; random_bytes(rnd32, 32);
    char *X24 = entropy_to_mnemonic(rnd32, 32);
    char *A24 = create_random_share_like(X24, 0, 0);
    char *B24=NULL,*C24=NULL; hamming_backup(X24, A24, &B24, &C24);

    char *AB2 = combine_two(A24,1,B24,2);
    char *AC2 = combine_two(A24,1,C24,3);
    char *BC2 = combine_two(B24,2,C24,3);
    uint8_t ex2[32], eab2[32], eac2[32], ebc2[32]; size_t lx2,lab2,lac2,lbc2;
    ok_rt =
        mnemonic_to_entropy(X24, ex2,&lx2,err,sizeof(err)) &&
        mnemonic_to_entropy(AB2, eab2,&lab2,err,sizeof(err)) &&
        mnemonic_to_entropy(AC2, eac2,&lac2,err,sizeof(err)) &&
        mnemonic_to_entropy(BC2, ebc2,&lbc2,err,sizeof(err)) &&
        lx2==32 && lab2==32 && lac2==32 && lbc2==32 &&
        memcmp(ex2,eab2,32)==0 && memcmp(ex2,eac2,32)==0 && memcmp(ex2,ebc2,32)==0;
    if (!ok_rt) { fprintf(stderr, "[T4] 24-word AB/AC/BC round-trip failed: %s\n", err); fails++; }
    free(X24); free(A24); free(B24); free(C24); free(AB2); free(AC2); free(BC2);

    if (fails==0) {
        fprintf(stderr, "Self-test: OK\n");
        return 0;
    } else {
        fprintf(stderr, "Self-test: %d failure(s)\n", fails);
        return 1;
    }
}

/*=============================== Main ============================*/

static void cmd_split(int use_max_hd) {
    load_wordlist_or_die();
    init_popcount_table();

    int nwords=0;
    for (;;) {
        prompt("Number of words (12 or 24): ");
        char *ln = read_line();
        nwords = atoi(ln);
        free(ln);
        if (nwords==12 || nwords==24) break;
        fprintf(stderr, "Please enter 12 or 24.\n");
    }

    char *seed = read_seed_interactive(nwords);

    /* confirm */
    puts("\nPlease double-check the seed:\n");
    print_numbered(seed);

    /* build A (share1) */
    char *A = create_random_share_like(seed, use_max_hd, /*trials*/ 50000);

    /* compute B,C */
    char *B=NULL, *C=NULL;
    hamming_backup(seed, A, &B, &C);

    puts("\nGenerated 3 shares:\n");
    printf("Share 1 (A): %s\n", A);
    printf("Share 2 (B): %s\n", B);
    printf("Share 3 (C): %s\n", C);

    /* quick sanity: any two reconstruct X */
    char *X12 = combine_two(A,1,B,2);
    char *X13 = combine_two(A,1,C,3);
    char *X23 = combine_two(B,2,C,3);

    uint8_t e_seed[32], e_x12[32], e_x13[32], e_x23[32]; size_t ls, l12,l13,l23;
    char err[64];
    int ok =
        mnemonic_to_entropy(seed, e_seed, &ls, err, sizeof(err)) &&
        mnemonic_to_entropy(X12,  e_x12,  &l12, err, sizeof(err)) &&
        mnemonic_to_entropy(X13,  e_x13,  &l13, err, sizeof(err)) &&
        mnemonic_to_entropy(X23,  e_x23,  &l23, err, sizeof(err)) &&
        ls==l12 && ls==l13 && ls==l23 &&
        memcmp(e_seed,e_x12,ls)==0 &&
        memcmp(e_seed,e_x13,ls)==0 &&
        memcmp(e_seed,e_x23,ls)==0;

    printf("\nSelf-check: %s\n", ok? "OK (any two shares reconstruct X)" : "FAILED");

    free(seed); free(A); free(B); free(C); free(X12); free(X13); free(X23);
}

static void cmd_combine(void) {
    load_wordlist_or_die();
    init_popcount_table();

    int nwords=0;
    for (;;) {
        prompt("Number of words per share (12 or 24): ");
        char *ln = read_line();
        nwords = atoi(ln);
        free(ln);
        if (nwords==12 || nwords==24) break;
        fprintf(stderr, "Please enter 12 or 24.\n");
    }

    int id1=0,id2=0;
    for (;;) {
        prompt("First share id (1,2,3): ");
        char *ln = read_line(); id1 = atoi(ln); free(ln);
        if (id1>=1 && id1<=3) break;
        fprintf(stderr, "Please enter 1, 2 or 3.\n");
    }
    puts("Enter first share:");
    char *s1 = read_seed_interactive(nwords);
    /* confirm */
    puts("\nPlease double-check the seed:\n");
    print_numbered(s1);

    for (;;) {
        prompt("Second share id (1,2,3), distinct from first: ");
        char *ln = read_line(); id2 = atoi(ln); free(ln);
        if (id2>=1 && id2<=3 && id2!=id1) break;
        fprintf(stderr, "Please enter 1, 2 or 3 and not equal to the first.\n");
    }
    puts("Enter second share:");
    char *s2 = read_seed_interactive(nwords);
    /* confirm */
    puts("\nPlease double-check the seed:\n");
    print_numbered(s2);

    char *X = combine_two(s1,id1,s2,id2);

    puts("\nRecovered seed:\n");
    print_numbered(X);

    free(s1); free(s2); free(X);
}

int main(int argc, char **argv) {
    if (argc<2) {
        fprintf(stderr,
            "Usage:\n"
            "  %s split   [--max-hamming]\n"
            "  %s combine\n", argv[0], argv[0]);
        return 2;
    }

    int use_max_hd = 0;
    if (argc>=3 && strcmp(argv[1],"split")==0 && strcmp(argv[2],"--max-hamming")==0)
        use_max_hd = 1;

    runInitTests();

    if (strcmp(argv[1], "split")==0)   { cmd_split(use_max_hd); return 0; }
    if (strcmp(argv[1], "combine")==0) { cmd_combine();         return 0; }

    fprintf(stderr, "Unknown command: %s\n", argv[1]);
    return 2;
}

/* ===================== Optional QR (notes) ======================
 * If you later want ASCII QR output similar to the Python code,
 * you can link libqrencode statically and add a tiny helper that
 * prints the QR matrix to terminal. Example snippet:
 *
 *   #include <qrencode.h>
 *   static void print_qr(const char *text) {
 *       QRcode *q = QRcode_encodeString(text, 0, QR_ECLEVEL_M, QR_MODE_8, 1);
 *       if (!q) return;
 *       for (int y=0;y<q->width;y++) {
 *           for (int x=0;x<q->width;x++) putchar(q->data[y*q->width+x] & 1 ? '#' : ' ');
 *           putchar('\n');
 *       }
 *       QRcode_free(q);
 *   }
 *
 * Build (if you have static libqrencode):  -lqrencode -static
 * ================================================================= */

