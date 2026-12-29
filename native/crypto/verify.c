#include "verify.h"
#include "bearssl/inner.h"

/* Uncompressed point, fixed-width r and s, then SHA-256 or SHA-384.
 * The certificate signature hash can differ from the curve size. */
int
native_ecdsa(const unsigned char *in, size_t len, int p384)
{
    size_t width = p384 ? 48 : 32;
    size_t prefix = 1 + 4 * width;
    if ((len != prefix + 32 && len != prefix + 48) || in[0] != 4)
        return 0;

    unsigned char point[97];
    br_ec_public_key pk = {
        p384 ? BR_EC_secp384r1 : BR_EC_secp256r1, point, 1 + 2 * width
    };
    br_copy(point, in, pk.qlen);
    return br_ecdsa_i31_vrfy_raw(&br_ec_prime_i31,
        in + prefix, len - prefix, &pk, in + pk.qlen, 2 * width);
}
