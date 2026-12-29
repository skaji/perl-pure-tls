#include <stdint.h>
#include "bridge.h"
#include "crypto/aead.h"

size_t transform(const unsigned char *in, size_t len, unsigned char *out, size_t capacity)
{
    /* Dispatch flag, AES-128 key, nonce, header, ciphertext and tag. */
    const size_t overhead = 1 + 16 + 12 + 5 + 16;
    if (len < overhead || len - overhead > capacity || in[0] > 1) return SIZE_MAX;
    int ok = in[0] ? native_open_hardware(in + 1, len - 1, out)
                   : native_open(in + 1, len - 1, out);
    return ok ? len - overhead : SIZE_MAX;
}
