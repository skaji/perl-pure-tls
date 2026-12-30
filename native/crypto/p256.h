#ifndef NATIVE_P256_H
#define NATIVE_P256_H

#include <stddef.h>

size_t native_p256_public(const unsigned char *in, unsigned char *out);
size_t native_p256(const unsigned char *in, const unsigned char *peer, unsigned char *out);

#endif
