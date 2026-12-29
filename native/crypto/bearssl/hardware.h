/* The same BearSSL AES-NI and PCLMUL sources run through NEON on arm64.
 * Restrict optional opcodes to the functions which actually need them. */
#if defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>
#define BR_AES_X86NI 1
#define BR_TARGET(x) __attribute__((target(x)))
static inline int
br_cpuid(unsigned a, unsigned b, unsigned c, unsigned d)
{
    unsigned eax, ebx, ecx, edx;
    return __get_cpuid(1, &eax, &ebx, &ecx, &edx)
        && (eax & a) == a && (ebx & b) == b
        && (ecx & c) == c && (edx & d) == d;
}
#elif defined(__AARCH64EL__)
#define BR_AES_X86NI 1
#ifdef __clang__
#define BR_TARGET(x) __attribute__((target("aes")))
#else
#define BR_TARGET(x) __attribute__((target("+aes")))
#endif
#include "../sse2neon/neon.h"
/* The caller checks CPU support before selecting native_open_hardware. */
#define br_cpuid(a,b,c,d) 1
#else
#define BR_AES_X86NI 0
#endif

#if BR_AES_X86NI
#define BR_TARGETS_X86_UP
#define BR_TARGETS_X86_DOWN
/* Use current compiler intrinsics rather than old Clang's inline x86 asm. */
#define BR_CLANG 0
#define br_bswap32 __builtin_bswap32

typedef struct {
    const br_block_ctr_class *vtable;
    union {
        unsigned char skni[16 * 15];
    } skey;
    unsigned num_rounds;
} br_aes_x86ni_ctr_keys;
int br_aes_x86ni_supported(void);
unsigned br_aes_x86ni_keysched_enc(unsigned char *skni, const void *key, size_t len);
extern const br_block_ctr_class br_aes_x86ni_ctr_vtable;
void br_aes_x86ni_ctr_init(br_aes_x86ni_ctr_keys *ctx,
    const void *key, size_t len);
uint32_t br_aes_x86ni_ctr_run(const br_aes_x86ni_ctr_keys *ctx,
    const void *iv, uint32_t cc, void *data, size_t len);
void br_ghash_pclmul(void *y, const void *h, const void *data, size_t len);
#endif
