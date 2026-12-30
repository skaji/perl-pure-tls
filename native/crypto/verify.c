#include "verify.h"
#include "bearssl/inner.h"

/* Uncompressed point, fixed-width r and s, then SHA-256 or SHA-384.
 * The certificate signature hash can differ from the curve size. */
int
native_ecdsa(const unsigned char *in, size_t len, const unsigned char *digest, size_t digest_len)
{
    if ((len != 129 && len != 193) || in[0] != 4 || (digest_len != 32 && digest_len != 48))
        return 0;
    int p384 = len == 193;
    size_t width = p384 ? 48 : 32;

    unsigned char point[97];
    br_ec_public_key pk = {
        p384 ? BR_EC_secp384r1 : BR_EC_secp256r1, point, 1 + 2 * width
    };
    br_copy(point, in, pk.qlen);
    return br_ecdsa_i31_vrfy_raw(&br_ec_prime_i31,
        digest, digest_len, &pk, in + pk.qlen, 2 * width);
}

/* Four-byte big-endian exponent, then equal-width modulus and signature.
 * BearSSL replaces the signature with the full-width encoded message. */
size_t
native_rsa(const unsigned char *in, size_t len, const unsigned char *signature,
           size_t width, unsigned char *out, size_t capacity)
{
    if (width < 256 || width > 512 || len != 4 + width)
        return SIZE_MAX;
    uint32_t e = br_dec32be(in);
    if (capacity < width || e < 3 || e > 0x7fffffff || !(e & 1)
        || !in[4] || (width == 256 && in[4] < 128) || !(in[3 + width] & 1))
        return SIZE_MAX;

    unsigned char exponent[4], modulus[512];
    br_copy(exponent, in, 4);
    br_copy(modulus, in + 4, width);
    br_copy(out, signature, width);
    br_rsa_public_key pk = { modulus, width, exponent, 4 };
    return br_rsa_i31_public(out, width, &pk) ? width : SIZE_MAX;
}
