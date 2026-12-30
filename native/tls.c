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

/* Reject undersized bridges even when the startup self-test uses short records. */
#define RECORD_CAPACITY (16384 + 1 + 16)
#define RECORD(name, call) \
    EXPORT size_t pptls_##name(const unsigned char *params, size_t len, \
                               const unsigned char *data, size_t n, \
                               unsigned char *out, size_t capacity) \
    { \
        if (capacity < RECORD_CAPACITY) return SIZE_MAX; \
        return call; \
    }

#define AES(name, key_len, seal, hardware) \
    RECORD(name, native_aesgcm(params, len, data, n, out, capacity, key_len, seal, hardware))

AES(aes128_open, 16, 0, 1)
AES(aes128_seal, 16, 1, 1)
AES(aes256_open, 32, 0, 1)
AES(aes256_seal, 32, 1, 1)
AES(aes128_open_portable, 16, 0, 0)
AES(aes128_seal_portable, 16, 1, 0)
AES(aes256_open_portable, 32, 0, 0)
AES(aes256_seal_portable, 32, 1, 0)
RECORD(chacha_open, native_chacha(params, len, data, n, out, capacity, 0))
RECORD(chacha_seal, native_chacha(params, len, data, n, out, capacity, 1))

EXPORT size_t pptls_x25519(const unsigned char *key, size_t len,
                           const unsigned char *peer, size_t peer_len,
                           unsigned char *out, size_t capacity)
{
    if (len != 32 || peer_len != 32 || capacity < 32) return SIZE_MAX;
    return native_x25519(key, peer, out) ? 32 : SIZE_MAX;
}

EXPORT size_t pptls_p256_public(const unsigned char *key, size_t len,
                                unsigned char *out, size_t capacity)
{
    if (len != 32 || capacity < 65) return SIZE_MAX;
    return native_p256_public(key, out);
}

EXPORT size_t pptls_p256(const unsigned char *key, size_t len,
                         const unsigned char *peer, size_t peer_len,
                         unsigned char *out, size_t capacity)
{
    if (len != 32 || peer_len != 65 || capacity < 32) return SIZE_MAX;
    return native_p256(key, peer, out);
}

EXPORT size_t pptls_ecdsa_verify(const unsigned char *fields, size_t len,
                                 const unsigned char *digest, size_t digest_len,
                                 unsigned char *out, size_t capacity)
{
    if (!capacity || !native_ecdsa(fields, len, digest, digest_len)) return SIZE_MAX;
    out[0] = 1;
    return 1;
}

EXPORT size_t pptls_rsa_public(const unsigned char *key, size_t len,
                               const unsigned char *signature, size_t width,
                               unsigned char *out, size_t capacity)
{
    return native_rsa(key, len, signature, width, out, capacity);
}
