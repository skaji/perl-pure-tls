#ifndef NATIVE_AEAD_H
#define NATIVE_AEAD_H

#include <stddef.h>
#include <stdint.h>

/* Input: key (16 or 32 bytes), nonce (12), header (5), then plaintext
 * (seal = 1) or ciphertext with a 16-byte tag (seal = 0). Return the
 * output length, including the tag when sealing, or SIZE_MAX on failure.
 * The plaintext limit is 16,385 bytes. Failure leaves out unchanged.
 *
 * Use hardware = 0 for portable C. Before passing hardware = 1 on arm64,
 * check AES and PMULL support. On amd64 the adapter checks CPUID. */
size_t native_aesgcm(const unsigned char *in, size_t len,
                     unsigned char *out, size_t capacity,
                     size_t key_len, int seal, int hardware);

#endif
