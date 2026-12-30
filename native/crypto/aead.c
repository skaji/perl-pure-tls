#include "aead.h"
#include "../wipe.h"
#define BR_ENABLE_INTRINSICS 1
#include "bearssl/inner.h"

enum {
    NONCE = 12, HEADER = 5, TAG = 16,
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

size_t
native_aesgcm(const unsigned char *in, size_t len,
              const unsigned char *payload, size_t payload_len,
              unsigned char *out, size_t capacity,
              size_t key_len, int seal, int hardware)
{
    if (!in || !payload || !out || (key_len != 16 && key_len != 32)
            || (seal != 0 && seal != 1) || (hardware != 0 && hardware != 1))
        return SIZE_MAX;

    size_t overhead = seal ? 0 : TAG;
    if (len != key_len + NONCE + HEADER || payload_len < overhead || payload_len - overhead > MAX_INNER)
        return SIZE_MAX;
    size_t n = payload_len - overhead;
    size_t result_len = n + (seal ? TAG : 0);
    if (capacity < result_len)
        return SIZE_MAX;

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
    unsigned char data[MAX_INNER + TAG];

#if BR_AES_X86NI
    /* AES-NI, SSE4.1, SSSE3 and PCLMULQDQ. */
    if (hardware && br_cpuid(0, 0, 0x02080202, 0)) {
        static const br_block_ctr_class fast = {
            sizeof(br_aes_x86ni_ctr_keys), 16, 4, NULL, aesni_run
        };
        br_aes_x86ni_ctr_init(&aes.hard, in, key_len);
        aes.hard.vtable = &fast;
        br_gcm_init(&gcm, &aes.hard.vtable, br_ghash_pclmul);
    } else
#endif
    {
        br_aes_ct64_ctr_init(&aes.soft, in, key_len);
        aes.soft.vtable = &ctr;
        br_gcm_init(&gcm, &aes.soft.vtable, br_ghash_ctmul64);
    }
    br_gcm_reset(&gcm, in + key_len, NONCE);
    br_gcm_aad_inject(&gcm, in + key_len + NONCE, HEADER);
    br_gcm_flip(&gcm);

    /* BearSSL operates in place. Keep decrypted data private until the
     * full tag has been verified, including for empty messages. */
    br_copy(data, payload, n);
    br_gcm_run(&gcm, seal, data, n);
    int ok = 1;
    if (seal)
        br_gcm_get_tag(&gcm, data + n);
    else
        ok = br_gcm_check_tag(&gcm, payload + n) != 0;
    if (ok)
        br_copy(out, data, result_len);
    native_wipe(data, result_len);
    native_wipe(&gcm, sizeof gcm);
    native_wipe(&aes, sizeof aes);
    return ok ? result_len : SIZE_MAX;
}
