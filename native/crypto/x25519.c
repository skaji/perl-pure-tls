#include "x25519.h"
#include "../wipe.h"
#include "bearssl/inner.h"

int
native_x25519(const unsigned char *in, const unsigned char *peer, unsigned char *out)
{
    /* BearSSL uses a big-endian scalar and a little-endian point.
     * Its mul method clamps the scalar and overwrites the point. */
    unsigned char scalar[32], point[32];
    for (size_t i = 0; i < 32; ++i)
        scalar[i] = in[31 - i];
    br_copy(point, peer, 32);
    int ok = br_ec_c25519_m62.mul(point, 32, scalar, 32, BR_EC_curve25519);

    /* TLS requires rejection of an all-zero X25519 result. */
    unsigned nonzero = 0;
    for (size_t i = 0; i < 32; ++i)
        nonzero |= point[i];
    ok &= nonzero != 0;
    if (ok)
        br_copy(out, point, 32);
    native_wipe(scalar, 32);
    native_wipe(point, 32);
    return ok;
}
