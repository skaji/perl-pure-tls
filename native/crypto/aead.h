#ifndef NATIVE_AEAD_H
#define NATIVE_AEAD_H

#include <stddef.h>
#include <stdint.h>

/* The first input holds the key (16 or 32 bytes), nonce (12) and header (5).
 * The payload is plaintext or ciphertext with a 16-byte tag. Return the
 * output length, including the tag when sealing, or SIZE_MAX on failure.
 * The plaintext limit is 16,385 bytes. Failure leaves out unchanged.
 *
 * Use hardware = 0 for portable C. Before passing hardware = 1 on arm64,
 * check AES and PMULL support. On amd64 the adapter checks CPUID. */
size_t native_aesgcm(const unsigned char *in, size_t len,
                     const unsigned char *payload, size_t payload_len,
                     unsigned char *out, size_t capacity,
                     size_t key_len, int seal, int hardware);

#endif
