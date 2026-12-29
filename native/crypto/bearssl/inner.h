/* BearSSL excerpts. See LICENSE, ../README.md and ../X25519.md. */
#ifndef BEARSSL_INNER_H
#define BEARSSL_INNER_H

#include <stddef.h>
#include <stdint.h>

/* Private replacements for the two libc functions used in this subset. */
static inline void *
br_copy(void *dst, const void *src, size_t n)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
    return dst;
}

static inline void *
br_fill(void *dst, int value, size_t n)
{
    unsigned char *d = dst;
    for (size_t i = 0; i < n; ++i)
        d[i] = (unsigned char)value;
    return dst;
}

static inline void
br_enc32le(void *dst, uint32_t x)
{
	unsigned char *buf;

	buf = dst;
	buf[0] = (unsigned char)x;
	buf[1] = (unsigned char)(x >> 8);
	buf[2] = (unsigned char)(x >> 16);
	buf[3] = (unsigned char)(x >> 24);
}

static inline void
br_enc32be(void *dst, uint32_t x)
{
	unsigned char *buf;

	buf = dst;
	buf[0] = (unsigned char)(x >> 24);
	buf[1] = (unsigned char)(x >> 16);
	buf[2] = (unsigned char)(x >> 8);
	buf[3] = (unsigned char)x;
}

static inline uint32_t
br_dec32le(const void *src)
{
	const unsigned char *buf;

	buf = src;
	return (uint32_t)buf[0]
		| ((uint32_t)buf[1] << 8)
		| ((uint32_t)buf[2] << 16)
		| ((uint32_t)buf[3] << 24);
}

static inline uint32_t
br_dec32be(const void *src)
{
	const unsigned char *buf;

	buf = src;
	return ((uint32_t)buf[0] << 24)
		| ((uint32_t)buf[1] << 16)
		| ((uint32_t)buf[2] << 8)
		| (uint32_t)buf[3];
}

static inline void
br_enc64be(void *dst, uint64_t x)
{
	unsigned char *buf;

	buf = dst;
	br_enc32be(buf, (uint32_t)(x >> 32));
	br_enc32be(buf + 4, (uint32_t)x);
}

static inline uint64_t
br_dec64be(const void *src)
{
	const unsigned char *buf;

	buf = src;
	return ((uint64_t)br_dec32be(buf) << 32)
		| (uint64_t)br_dec32be(buf + 4);
}

void br_range_dec32le(uint32_t *v, size_t num, const void *src);
void br_range_enc32le(void *dst, const uint32_t *v, size_t num);

static inline uint32_t
br_swap32(uint32_t x)
{
	x = ((x & (uint32_t)0x00FF00FF) << 8)
		| ((x >> 8) & (uint32_t)0x00FF00FF);
	return (x << 16) | (x >> 16);
}

static inline uint32_t
EQ0(int32_t x)
{
	uint32_t q;

	q = (uint32_t)x;
	return ~(q | -q) >> 31;
}

void br_aes_ct64_ortho(uint64_t *q);
void br_aes_ct64_interleave_in(uint64_t *q0, uint64_t *q1, const uint32_t *w);
void br_aes_ct64_interleave_out(uint32_t *w, uint64_t q0, uint64_t q1);
void br_aes_ct64_bitslice_Sbox(uint64_t *q);
void br_aes_ct64_bitslice_encrypt(unsigned num_rounds,
	const uint64_t *skey, uint64_t *q);
unsigned br_aes_ct64_keysched(uint64_t *comp_skey,
	const void *key, size_t key_len);
void br_aes_ct64_skey_expand(uint64_t *skey,
	unsigned num_rounds, const uint64_t *comp_skey);

typedef void (*br_ghash)(void *y, const void *h, const void *data, size_t len);
void br_ghash_ctmul64(void *y, const void *h, const void *data, size_t len);

typedef struct br_block_ctr_class_ br_block_ctr_class;
struct br_block_ctr_class_ {
	size_t context_size;
	unsigned block_size;
	unsigned log_block_size;
	void (*init)(const br_block_ctr_class **ctx,
		const void *key, size_t key_len);
	uint32_t (*run)(const br_block_ctr_class *const *ctx,
		const void *iv, uint32_t cc, void *data, size_t len);
};
typedef struct {
	const br_block_ctr_class *vtable;
	uint64_t skey[30];
	unsigned num_rounds;
} br_aes_ct64_ctr_keys;
extern const br_block_ctr_class br_aes_ct64_ctr_vtable;
void br_aes_ct64_ctr_init(br_aes_ct64_ctr_keys *ctx,
	const void *key, size_t len);
uint32_t br_aes_ct64_ctr_run(const br_aes_ct64_ctr_keys *ctx,
	const void *iv, uint32_t cc, void *data, size_t len);

typedef struct br_aead_class_ br_aead_class;
struct br_aead_class_ {
	size_t tag_size;
	void (*reset)(const br_aead_class **cc, const void *iv, size_t len);
	void (*aad_inject)(const br_aead_class **cc,
		const void *data, size_t len);
	void (*flip)(const br_aead_class **cc);
	void (*run)(const br_aead_class **cc, int encrypt,
		void *data, size_t len);
	void (*get_tag)(const br_aead_class **cc, void *tag);
	uint32_t (*check_tag)(const br_aead_class **cc, const void *tag);
	void (*get_tag_trunc)(const br_aead_class **cc, void *tag, size_t len);
	uint32_t (*check_tag_trunc)(const br_aead_class **cc,
		const void *tag, size_t len);
};
typedef struct {
	const br_aead_class *vtable;

	const br_block_ctr_class **bctx;
	br_ghash gh;
	unsigned char h[16];
	unsigned char j0_1[12];
	unsigned char buf[16];
	unsigned char y[16];
	uint32_t j0_2, jc;
	uint64_t count_aad, count_ctr;
} br_gcm_context;
void br_gcm_init(br_gcm_context *ctx,
	const br_block_ctr_class **bctx, br_ghash gh);
void br_gcm_reset(br_gcm_context *ctx, const void *iv, size_t len);
void br_gcm_aad_inject(br_gcm_context *ctx, const void *data, size_t len);
void br_gcm_flip(br_gcm_context *ctx);
void br_gcm_run(br_gcm_context *ctx, int encrypt, void *data, size_t len);
void br_gcm_get_tag(br_gcm_context *ctx, void *tag);
uint32_t br_gcm_check_tag(br_gcm_context *ctx, const void *tag);
void br_gcm_get_tag_trunc(br_gcm_context *ctx, void *tag, size_t len);
uint32_t br_gcm_check_tag_trunc(br_gcm_context *ctx,
	const void *tag, size_t len);
extern const br_aead_class br_gcm_vtable;

/* Curve25519 m62 uses the native unsigned 128-bit type in GCC and Clang. */
#if defined(__SIZEOF_INT128__) && __SIZEOF_INT128__ == 16
#define BR_INT128 1
#else
#error "Need 128-bit integer support for BearSSL m62"
#endif
#define BR_UMUL128 0
#define BR_EC_curve25519 29

static inline void
br_enc64le(void *dst, uint64_t x)
{
	unsigned char *buf;

	buf = dst;
	br_enc32le(buf, (uint32_t)x);
	br_enc32le(buf + 4, (uint32_t)(x >> 32));
}

static inline uint64_t
br_dec64le(const void *src)
{
	const unsigned char *buf;

	buf = src;
	return (uint64_t)br_dec32le(buf)
		| ((uint64_t)br_dec32le(buf + 4) << 32);
}

typedef struct {
	uint32_t supported_curves;
	const unsigned char *(*generator)(int curve, size_t *len);
	const unsigned char *(*order)(int curve, size_t *len);
	size_t (*xoff)(int curve, size_t *len);
	uint32_t (*mul)(unsigned char *G, size_t Glen,
		const unsigned char *x, size_t xlen, int curve);
	size_t (*mulgen)(unsigned char *R,
		const unsigned char *x, size_t xlen, int curve);
	uint32_t (*muladd)(unsigned char *A, const unsigned char *B, size_t len,
		const unsigned char *x, size_t xlen,
		const unsigned char *y, size_t ylen, int curve);
} br_ec_impl;
extern const br_ec_impl br_ec_c25519_m62;

/* Helpers and function types for ChaCha20-Poly1305. */
static inline uint32_t
NOT(uint32_t ctl)
{
	return ctl ^ 1;
}

static inline uint32_t
MUX(uint32_t ctl, uint32_t x, uint32_t y)
{
	return y ^ (-ctl & (x ^ y));
}

static inline uint32_t
EQ(uint32_t x, uint32_t y)
{
	uint32_t q;

	q = x ^ y;
	return NOT((q | -q) >> 31);
}

static inline uint32_t
GT(uint32_t x, uint32_t y)
{
	uint32_t z;

	z = y - x;
	return (z ^ ((x ^ y) & (x ^ z))) >> 31;
}

typedef uint32_t (*br_chacha20_run)(const void *key,
	const void *iv, uint32_t cc, void *data, size_t len);
uint32_t br_chacha20_ct_run(const void *key,
	const void *iv, uint32_t cc, void *data, size_t len);
typedef void (*br_poly1305_run)(const void *key, const void *iv,
	void *data, size_t len, const void *aad, size_t aad_len,
	void *tag, br_chacha20_run ichacha, int encrypt);
void br_poly1305_ctmulq_run(const void *key, const void *iv,
	void *data, size_t len, const void *aad, size_t aad_len,
	void *tag, br_chacha20_run ichacha, int encrypt);

#ifdef BR_ENABLE_INTRINSICS
#include "hardware.h"
#endif

#define memcpy br_copy
#define memset br_fill
#include "verify.h"

#endif
