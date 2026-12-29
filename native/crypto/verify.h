#ifndef NATIVE_VERIFY_H
#define NATIVE_VERIFY_H

#include <stddef.h>

int native_ecdsa(const unsigned char *in, size_t len, int p384);

#endif
