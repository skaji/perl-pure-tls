#ifndef NATIVE_CHACHA_H
#define NATIVE_CHACHA_H

#include <stddef.h>
#include <stdint.h>

/* Concatenate the 32-byte key, 12-byte nonce, 5-byte header and up to
 * 16,385 bytes of data. Opening (seal = 0) requires a 16-byte tag after
 * the ciphertext. Sealing (seal = 1) appends the tag to the output.
 * Return the output length or SIZE_MAX on failure, leaving out unchanged. */
size_t native_chacha(const unsigned char *in, size_t len,
                     unsigned char *out, size_t capacity, int seal);

#endif
