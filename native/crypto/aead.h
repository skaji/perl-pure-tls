#ifndef NATIVE_AEAD_H
#define NATIVE_AEAD_H

#include <stddef.h>

/* AES-128 key, nonce, TLS header, ciphertext, tag. The caller provides
 * len - 49 bytes of output space. Failure leaves the output unchanged. */
int native_open(const unsigned char *in, size_t len, unsigned char *out);

/* Same interface. On arm64 the caller MUST check AES and PMULL support
 * first. On amd64 the implementation checks CPUID and can use software. */
int native_open_hardware(const unsigned char *in, size_t len, unsigned char *out);

#endif
