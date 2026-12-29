#ifndef PPTLS_BRIDGE_H
#define PPTLS_BRIDGE_H

#include <stddef.h>

/* Return the number of result bytes or SIZE_MAX on failure.
 * The operation must respect the output capacity. */
size_t transform(const unsigned char *in, size_t len, unsigned char *out, size_t capacity);

#endif
