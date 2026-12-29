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

/* Four-byte big-endian exponent, then equal-width modulus and signature.
 * BearSSL replaces the signature with the full-width encoded message. */
size_t
native_rsa(const unsigned char *in, size_t len, unsigned char *out, size_t capacity)
{
    if (len < 4 + 2 * 256 || len > 4 + 2 * 512 || (len & 1))
        return SIZE_MAX;
    size_t width = (len - 4) / 2;
    uint32_t e = br_dec32be(in);
    if (capacity < width || e < 3 || e > 0x7fffffff || !(e & 1)
        || !in[4] || (width == 256 && in[4] < 128) || !(in[3 + width] & 1))
        return SIZE_MAX;

    unsigned char exponent[4], modulus[512];
    br_copy(exponent, in, 4);
    br_copy(modulus, in + 4, width);
    br_copy(out, in + 4 + width, width);
    br_rsa_public_key pk = { modulus, width, exponent, 4 };
    return br_rsa_i31_public(out, width, &pk) ? width : SIZE_MAX;
}
