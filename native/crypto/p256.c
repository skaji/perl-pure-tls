#include "p256.h"
#include "../wipe.h"
#include "bearssl/inner.h"

/* Both BearSSL multipliers require a nonzero scalar below the order.
 * Nine 31-bit limbs hold a P-256 scalar, plus one word for the length. */
static int
valid_scalar(const unsigned char *in)
{
    uint32_t order[10], scalar[10];
    br_i31_decode(order, br_secp256r1.order, br_secp256r1.order_len);
    uint32_t ok = br_i31_decode_mod(scalar, in, 32, order);
    ok &= 1 ^ br_i31_iszero(scalar);
    native_wipe(scalar, sizeof scalar);
    return ok;
}

size_t
native_p256_public(const unsigned char *in, unsigned char *out)
{
    if (!valid_scalar(in)) return SIZE_MAX;
    return br_ec_prime_i31.mulgen(out, in, 32, BR_EC_secp256r1) == 65
        ? 65 : SIZE_MAX;
}

size_t
native_p256(const unsigned char *in, const unsigned char *peer, unsigned char *out)
{
    if (!valid_scalar(in)) return SIZE_MAX;

    /* mul validates the uncompressed point and overwrites it. Return
     * only the fixed-width X coordinate, including any leading zeros. */
    unsigned char point[65];
    br_copy(point, peer, sizeof point);
    int ok = br_ec_prime_i31.mul(point, sizeof point, in, 32, BR_EC_secp256r1);
    if (ok)
        br_copy(out, point + 1, 32);
    native_wipe(point, sizeof point);
    return ok ? 32 : SIZE_MAX;
}
