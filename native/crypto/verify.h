#ifndef NATIVE_VERIFY_H
#define NATIVE_VERIFY_H

#include <stddef.h>

int native_ecdsa(const unsigned char *in, size_t len, int p384);

size_t native_rsa(const unsigned char *in, size_t len, unsigned char *out, size_t capacity);

#endif
