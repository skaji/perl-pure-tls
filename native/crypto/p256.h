#ifndef NATIVE_P256_H
#define NATIVE_P256_H

#include <stddef.h>

size_t native_p256(const unsigned char *in, size_t len, unsigned char *out,
                   size_t capacity, int shared);

#endif
