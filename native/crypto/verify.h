#ifndef NATIVE_VERIFY_H
#define NATIVE_VERIFY_H

#include <stddef.h>

int native_ecdsa(const unsigned char *in, size_t len, const unsigned char *digest, size_t digest_len);

size_t native_rsa(const unsigned char *in, size_t len, const unsigned char *signature,
           size_t width, unsigned char *out, size_t capacity);

#endif
