#include <stdint.h>
#include <stddef.h>
#include "crypto/aead.h"
#include "crypto/chacha.h"
#include "crypto/x25519.h"
#include "crypto/verify.h"
#include "crypto/p256.h"

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

EXPORT size_t pptls_record(const unsigned char *in, size_t len,
                           const unsigned char *payload, size_t payload_len,
                           unsigned char *out, size_t capacity)
{
    /* Reject undersized bridges during the startup self-test, before
     * a full-size outgoing record can exceed the available buffer. */
    if (!len || capacity < 16384 + 1 + 16) return SIZE_MAX;
    unsigned op = *in++;
    len--;
    if (op == 9 || op == 10)
        return native_chacha(in, len, payload, payload_len, out, capacity, op == 10);
    /* AES-GCM flags: hardware allowed, 256-bit key, seal. */
    if (op > 7) return SIZE_MAX;
    return native_aesgcm(in, len, payload, payload_len, out, capacity,
                         (op & 2) ? 32 : 16, (op & 4) != 0, op & 1);
}

EXPORT size_t pptls_transform(const unsigned char *in, size_t len,
                              unsigned char *out, size_t capacity)
{
    if (!len || !capacity) return SIZE_MAX;
    unsigned op = *in++;
    len--;
    if (op == 8) {
        if (len != 64 || capacity < 32) return SIZE_MAX;
        return native_x25519(in, out) ? 32 : SIZE_MAX;
    }
    if (op == 11 || op == 12) {
        if (!native_ecdsa(in, len, op == 12)) return SIZE_MAX;
        out[0] = 1;
        return 1;
    }
    if (op == 13)
        return native_rsa(in, len, out, capacity);
    if (op == 14 || op == 15)
        return native_p256(in, len, out, capacity, op == 15);
    return SIZE_MAX;
}
