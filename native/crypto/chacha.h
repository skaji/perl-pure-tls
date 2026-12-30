#ifndef NATIVE_CHACHA_H
#define NATIVE_CHACHA_H

#include <stddef.h>
#include <stdint.h>

/* The first input holds the 32-byte key, 12-byte nonce and 5-byte header.
 * Pass up to 16,385 bytes separately. Opening requires a 16-byte tag after
 * the ciphertext. Sealing (seal = 1) appends the tag to the output.
 * Return the output length or SIZE_MAX on failure, leaving out unchanged. */
size_t native_chacha(const unsigned char *in, size_t len,
                     const unsigned char *payload, size_t payload_len,
                     unsigned char *out, size_t capacity, int seal);

#endif
