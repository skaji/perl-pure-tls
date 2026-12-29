#include "aead.h"
#include "../wipe.h"
#define BR_ENABLE_INTRINSICS 1
#include "bearssl/inner.h"

enum {
    KEY = 16, NONCE = 12, HEADER = 5, TAG = 16,
    OVERHEAD = KEY + NONCE + HEADER + TAG,
    MAX_INNER = 16384 + 1
};

/* Match the virtual call's function type exactly. The vtable pointer is
 * the first member of both BearSSL CTR contexts. */
static uint32_t
ctr_run(const br_block_ctr_class *const *ctx, const void *iv, uint32_t cc,
        void *data, size_t len)
{
    return br_aes_ct64_ctr_run((const br_aes_ct64_ctr_keys *)ctx,
                               iv, cc, data, len);
}

#if BR_AES_X86NI
static uint32_t
aesni_run(const br_block_ctr_class *const *ctx, const void *iv, uint32_t cc,
          void *data, size_t len)
{
    return br_aes_x86ni_ctr_run((const br_aes_x86ni_ctr_keys *)ctx,
                                iv, cc, data, len);
}
#endif

static int
open_record(const unsigned char *in, size_t len, unsigned char *out, int hardware)
{
    if (!in || !out || len < OVERHEAD || len > OVERHEAD + MAX_INNER)
        return 0;

    static const br_block_ctr_class ctr = {
        sizeof(br_aes_ct64_ctr_keys), 16, 4, NULL, ctr_run
    };
    union {
        br_aes_ct64_ctr_keys soft;
#if BR_AES_X86NI
        br_aes_x86ni_ctr_keys hard;
#endif
    } aes;
    br_gcm_context gcm;
    unsigned char plaintext[MAX_INNER];
    size_t n = len - OVERHEAD;

#if BR_AES_X86NI
    /* AES-NI, SSE4.1, SSSE3 and PCLMULQDQ. */
    if (hardware && br_cpuid(0, 0, 0x02080202, 0)) {
        static const br_block_ctr_class fast = {
            sizeof(br_aes_x86ni_ctr_keys), 16, 4, NULL, aesni_run
        };
        br_aes_x86ni_ctr_init(&aes.hard, in, KEY);
        aes.hard.vtable = &fast;
        br_gcm_init(&gcm, &aes.hard.vtable, br_ghash_pclmul);
    } else
#endif
    {
        br_aes_ct64_ctr_init(&aes.soft, in, KEY);
        aes.soft.vtable = &ctr;
        br_gcm_init(&gcm, &aes.soft.vtable, br_ghash_ctmul64);
    }
    br_gcm_reset(&gcm, in + KEY, NONCE);
    br_gcm_aad_inject(&gcm, in + KEY + NONCE, HEADER);
    br_gcm_flip(&gcm);
    br_copy(plaintext, in + KEY + NONCE + HEADER, n);
    br_gcm_run(&gcm, 0, plaintext, n);
    int ok = br_gcm_check_tag(&gcm, in + len - TAG);
    if (ok)
        br_copy(out, plaintext, n);
    native_wipe(plaintext, n);
    native_wipe(&gcm, sizeof gcm);
    native_wipe(&aes, sizeof aes);
    return ok;
}

int
native_open(const unsigned char *in, size_t len, unsigned char *out)
{
    return open_record(in, len, out, 0);
}

int
native_open_hardware(const unsigned char *in, size_t len, unsigned char *out)
{
    return open_record(in, len, out, 1);
}
