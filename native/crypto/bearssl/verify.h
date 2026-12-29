/* BearSSL i31 excerpts from src/inner.h and inc/bearssl_{ec,rsa}.h. See LICENSE. */
#ifndef BEARSSL_VERIFY_H
#define BEARSSL_VERIFY_H

/* i31_muladd shifts an overlapping array one word to the right. */
static inline void *
br_move(void *dst, const void *src, size_t len)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    while (len) {
        --len;
        d[len] = s[len];
    }
    return dst;
}
#define memmove br_move

static inline uint32_t
NEQ(uint32_t x, uint32_t y)
{
	uint32_t q;

	q = x ^ y;
	return (q | -q) >> 31;
}

/*
 * Other comparisons (greater-or-equal, lower-than, lower-or-equal).
 */
#define GE(x, y)   NOT(GT(y, x))
#define LT(x, y)   GT(y, x)
#define LE(x, y)   NOT(GT(x, y))

/*
 * General comparison: returned value is -1, 0 or 1, depending on
 * whether x is lower than, equal to, or greater than y.
 */
static inline int32_t
CMP(uint32_t x, uint32_t y)
{
	return (int32_t)GT(x, y) | -(int32_t)GT(y, x);
}

void br_ccopy(uint32_t ctl, void *dst, const void *src, size_t len);

#define CCOPY   br_ccopy

static inline uint32_t
BIT_LENGTH(uint32_t x)
{
	uint32_t k, c;

	k = NEQ(x, 0);
	c = GT(x, 0xFFFF); x = MUX(c, x >> 16, x); k += c << 4;
	c = GT(x, 0x00FF); x = MUX(c, x >>  8, x); k += c << 3;
	c = GT(x, 0x000F); x = MUX(c, x >>  4, x); k += c << 2;
	c = GT(x, 0x0003); x = MUX(c, x >>  2, x); k += c << 1;
	k += GT(x, 0x0001);
	return k;
}

#define MUL31(x, y)     ((uint64_t)(x) * (uint64_t)(y))
#define MUL31_lo(x, y)  (((uint32_t)(x) * (uint32_t)(y)) & (uint32_t)0x7FFFFFFF)

uint32_t br_divrem(uint32_t hi, uint32_t lo, uint32_t d, uint32_t *r);

/*
 * Wrapper for br_divrem(); the remainder is returned, and the quotient
 * is discarded.
 */
static inline uint32_t
br_rem(uint32_t hi, uint32_t lo, uint32_t d)
{
	uint32_t r;

	br_divrem(hi, lo, d, &r);
	return r;
}

/*
 * Wrapper for br_divrem(); the quotient is returned, and the remainder
 * is discarded.
 */
static inline uint32_t
br_div(uint32_t hi, uint32_t lo, uint32_t d)
{
	uint32_t r;

	return br_divrem(hi, lo, d, &r);
}

uint32_t br_i31_iszero(const uint32_t *x);

uint32_t br_i31_add(uint32_t *a, const uint32_t *b, uint32_t ctl);

uint32_t br_i31_sub(uint32_t *a, const uint32_t *b, uint32_t ctl);

uint32_t br_i31_bit_length(uint32_t *x, size_t xlen);

void br_i31_decode(uint32_t *x, const void *src, size_t len);

uint32_t br_i31_decode_mod(uint32_t *x,
	const void *src, size_t len, const uint32_t *m);

static inline void
br_i31_zero(uint32_t *x, uint32_t bit_len)
{
	*x ++ = bit_len;
	memset(x, 0, ((bit_len + 31) >> 5) * sizeof *x);
}

void br_i31_rshift(uint32_t *x, int count);

void br_i31_muladd_small(uint32_t *x, uint32_t z, const uint32_t *m);

void br_i31_encode(void *dst, size_t len, const uint32_t *x);

uint32_t br_i31_ninv31(uint32_t x);

void br_i31_montymul(uint32_t *d, const uint32_t *x, const uint32_t *y,
	const uint32_t *m, uint32_t m0i);

void br_i31_to_monty(uint32_t *x, const uint32_t *m);

void br_i31_from_monty(uint32_t *x, const uint32_t *m, uint32_t m0i);

void br_i31_modpow(uint32_t *x, const unsigned char *e, size_t elen,
	const uint32_t *m, uint32_t m0i, uint32_t *t1, uint32_t *t2);

typedef struct {
	int curve;
	const unsigned char *order;
	size_t order_len;
	const unsigned char *generator;
	size_t generator_len;
} br_ec_curve_def;

extern const br_ec_curve_def br_secp256r1;
extern const br_ec_curve_def br_secp384r1;
extern const br_ec_curve_def br_secp521r1;

void br_ecdsa_i31_bits2int(uint32_t *x,
	const void *src, size_t len, uint32_t ebitlen);

#define BR_MAX_EC_SIZE 528
#define BR_EC_secp256r1 23
#define BR_EC_secp384r1 24
#define BR_EC_secp521r1 25

typedef struct {
    int curve;
    unsigned char *q;
    size_t qlen;
} br_ec_public_key;

extern const br_ec_impl br_ec_prime_i31;
uint32_t br_ecdsa_i31_vrfy_raw(const br_ec_impl *impl,
    const void *hash, size_t hash_len, const br_ec_public_key *pk,
    const void *sig, size_t sig_len);

#define BR_MAX_RSA_SIZE 4096

typedef struct {
    unsigned char *n;
    size_t nlen;
    unsigned char *e;
    size_t elen;
} br_rsa_public_key;

uint32_t br_i31_modpow_opt(uint32_t *x, const unsigned char *e, size_t elen,
    const uint32_t *m, uint32_t m0i, uint32_t *tmp, size_t twlen);
uint32_t br_rsa_i31_public(unsigned char *x, size_t xlen, const br_rsa_public_key *pk);

#endif
