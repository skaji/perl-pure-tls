#ifndef NATIVE_X25519_H
#define NATIVE_X25519_H

/* The caller supplies exactly 64 bytes (private key, peer u-coordinate)
 * and a 32-byte output buffer. Failure leaves the output unchanged. */
int native_x25519(const unsigned char *in, unsigned char *out);

#endif
