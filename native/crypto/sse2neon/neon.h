/* Subset adapted from sse2neon, see LICENSE. Only the immediate
 * values and little-endian lane order used by BearSSL are supported. */
#include <arm_neon.h>

typedef uint8x16_t __m128i;

#define _mm_loadu_si128(p) vld1q_u8((const uint8_t *)(p))
#define _mm_storeu_si128(p, x) vst1q_u8((uint8_t *)(p), x)
#define _mm_xor_si128 veorq_u8
#define _mm_or_si128 vorrq_u8
#define _mm_slli_si128(x, n) vextq_u8(vdupq_n_u8(0), x, 16 - (n))
#define _mm_slli_epi64(x, n) vreinterpretq_u8_u64( \
    vshlq_n_u64(vreinterpretq_u64_u8(x), n))
#define _mm_srli_epi64(x, n) vreinterpretq_u8_u64( \
    vshrq_n_u64(vreinterpretq_u64_u8(x), n))
#define _mm_insert_epi32(x, n, lane) vreinterpretq_u8_u32( \
    vsetq_lane_u32(n, vreinterpretq_u32_u8(x), lane))
#define _mm_shuffle_epi32(x, imm) vreinterpretq_u8_u32( \
    __builtin_shufflevector(vreinterpretq_u32_u8(x), vreinterpretq_u32_u8(x), \
                            (imm)&3, ((imm)>>2)&3, ((imm)>>4)&3, ((imm)>>6)&3))
#define _mm_castpd_si128 vreinterpretq_u8_u64
#define _mm_castsi128_pd vreinterpretq_u64_u8
#define _mm_shuffle_pd(a, b, imm) \
    __builtin_shufflevector(a, b, (imm)&1, 2+(((imm)>>1)&1))
#define _mm_unpacklo_epi64(a, b) vreinterpretq_u8_u64( \
    vzip1q_u64(vreinterpretq_u64_u8(a), vreinterpretq_u64_u8(b)))
#define _mm_set_epi8(p,o,n,m,l,k,j,i,h,g,f,e,d,c,b,a) \
    ((uint8x16_t){a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p})
#define _mm_shuffle_epi8(a, b) vqtbl1q_u8(a, vandq_u8(b, vdupq_n_u8(0x8f)))

BR_TARGET("aes") static inline __m128i
_mm_aesenc_si128(__m128i a, __m128i b)
{
    return veorq_u8(vaesmcq_u8(vaeseq_u8(a, vdupq_n_u8(0))), b);
}

BR_TARGET("aes") static inline __m128i
_mm_aesenclast_si128(__m128i a, __m128i b)
{
    return veorq_u8(vaeseq_u8(a, vdupq_n_u8(0)), b);
}

#define _mm_aesimc_si128 vaesimcq_u8

BR_TARGET("aes") static inline __m128i
_mm_aeskeygenassist_si128(__m128i a, unsigned rcon)
{
    uint8x16_t s = vaeseq_u8(a, vdupq_n_u8(0));
    uint8x16_t dest = {
        s[4], s[1], s[14], s[11],
        s[1], s[14], s[11], s[4],
        s[12], s[9], s[6], s[3],
        s[9], s[6], s[3], s[12]
    };
    uint32x4_t r = {0, rcon, 0, rcon};
    return veorq_u8(dest, vreinterpretq_u8_u32(r));
}

#define _mm_clmulepi64_si128(a, b, imm) vreinterpretq_u8_p128(vmull_p64( \
    vgetq_lane_p64(vreinterpretq_p64_u8(a), (imm) & 1), \
    vgetq_lane_p64(vreinterpretq_p64_u8(b), ((imm)>>4) & 1)))
