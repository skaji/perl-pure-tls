#include <stdint.h>
#include "bridge.h"
#include "crypto/aead.h"
#include "crypto/chacha.h"
#include "crypto/x25519.h"

size_t transform(const unsigned char *in, size_t len, unsigned char *out, size_t capacity)
{
    if (!len) return SIZE_MAX;
    unsigned op = *in++;
    len--;
    if (op == 8) {
        if (len != 64 || capacity < 32) return SIZE_MAX;
        return native_x25519(in, out) ? 32 : SIZE_MAX;
    }
    if (op == 9 || op == 10)
        return native_chacha(in, len, out, capacity, op == 10);
    /* AES-GCM flags: hardware allowed, 256-bit key, seal. */
    if (op > 7) return SIZE_MAX;
    return native_aesgcm(in, len, out, capacity,
                         (op & 2) ? 32 : 16, (op & 4) != 0, op & 1);
}
