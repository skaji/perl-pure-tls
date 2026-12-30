#include "chacha.h"
#include "../wipe.h"
#include "bearssl/inner.h"

size_t
native_chacha(const unsigned char *in, size_t len,
              const unsigned char *payload, size_t payload_len,
              unsigned char *out, size_t capacity, int seal)
{
    enum { KEY = 32, NONCE = 12, HEADER = 5, TAG = 16,
           PREFIX = KEY + NONCE + HEADER, MAX_INNER = 16385 };
    if (!in || !payload || !out || (seal != 0 && seal != 1))
        return SIZE_MAX;
    size_t overhead = seal ? 0 : TAG;
    if (len != PREFIX || payload_len < overhead || payload_len - overhead > MAX_INNER)
        return SIZE_MAX;
    size_t n = payload_len - overhead;
    size_t result = n + (seal ? TAG : 0);
    if (capacity < result)
        return SIZE_MAX;

    /* BearSSL transforms the data in place and always computes a tag.
     * Check the full tag before releasing any decrypted bytes. */
    unsigned char data[MAX_INNER + TAG];
    br_copy(data, payload, n);
    br_poly1305_ctmulq_run(in, in + KEY, data, n, in + KEY + NONCE, HEADER,
                           data + n, br_chacha20_ct_run, seal);
    unsigned diff = 0;
    if (!seal) {
        for (size_t i = 0; i < TAG; ++i)
            diff |= data[n + i] ^ payload[n + i];
    }
    if (!diff)
        br_copy(out, data, result);
    native_wipe(data, n + TAG);
    return diff ? SIZE_MAX : result;
}
