#ifndef NATIVE_X25519_H
#define NATIVE_X25519_H

/* The caller supplies a 32-byte private key, a 32-byte peer u-coordinate
 * and a 32-byte output buffer. Failure leaves the output unchanged. */
int native_x25519(const unsigned char *in, const unsigned char *peer, unsigned char *out);

#endif
