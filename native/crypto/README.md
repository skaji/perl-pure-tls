# Native cryptographic operations

[BearSSL](https://bearssl.org/) provides a small GCM implementation with
separate CTR and GHASH backends. The same GCM code can use portable C or
CPU instructions. BearSSL also provides ChaCha20-Poly1305, X25519, P-256
and the public-key operations used in signature verification.
The [source list](sources.txt) identifies the files used by the build.
The client needs neither a system copy of BearSSL nor OpenSSL. See the
[X25519 notes](X25519.md) for key agreement.

## AES-128-GCM and AES-256-GCM

The [adapter](aead.h) accepts a 16- or 32-byte key, a 12-byte nonce,
and a 5-byte record header in one buffer. A second buffer holds the data.
The caller checks the individual field lengths. Sealing appends a
16-byte tag to the ciphertext. Opening requires the same format.
Plaintext can contain up to 16,385 bytes including the inner type.
Each call starts with fresh key and GCM contexts.
Decryption uses a private scratch buffer. The adapter copies bytes out
only if BearSSL accepts the entire tag. Authentication failure is final.

* The portable path uses bitsliced AES (`ct64`) and `ctmul64` GHASH.
* The hardware path uses AES-NI and PCLMULQDQ on amd64 if CPUID
  reports those instructions, SSSE3 and SSE4.1. Otherwise it uses the
  portable code.
* On little-endian arm64 the hardware entry point **requires** Advanced
  SIMD, AES and PMULL. The caller must establish support before calling
  it. Linux reports these features in
  [AT_HWCAP](https://www.kernel.org/doc/html/latest/arch/arm64/elf_hwcaps.html).
  Require ASIMD even for portable code because the compiler may vectorize
  loops. Without ASIMD or readable capabilities use Perl. Keep architecture-specific
  compiler options local to the accelerated functions.

## ChaCha20-Poly1305

The [adapter](chacha.h) takes a 32-byte key and the same nonce, header,
data and tag layout as AES-256-GCM. It uses the portable ChaCha20
implementation (`ct`) and Poly1305 with 64-bit multiplications producing
128-bit results (`ctmulq`). Both run on the same targets as X25519
without optional CPU instructions.

BearSSL computes the tag and transforms the data in place. The adapter
keeps these bytes private, compares the entire 16-byte tag when opening
and returns no plaintext on failure. It clears the scratch buffer on
both success and failure.

## P-256 key exchange

On a P-256 retry, Perl samples a private scalar and validates the peer
point before key agreement. The [adapter](p256.c) checks the scalar
range and uses the same BearSSL i31 implementation as ECDSA. `pptls_p256_public`
takes a 32-byte big-endian scalar and returns a 65-byte uncompressed
public key. `pptls_p256` also takes a 65-byte uncompressed peer point.
It checks the multiplier's success flag before returning the 32-byte
X coordinate, preserving leading zeros. The adapter clears its temporary
scalar limbs and point. Copies may remain in Perl or on the native stack.

## Signature verification

Perl parses DER and hashes the signed data. For ECDSA, the
[adapter](verify.c) passes an uncompressed P-256 or P-384 point,
fixed-width signature integers and a SHA-256 or SHA-384 digest to
`br_ecdsa_i31_vrfy_raw`.

For RSA, `br_rsa_i31_public` applies the public key to the signature.
Perl checks the resulting encoded message against the expected RSA-PSS
or PKCS#1 v1.5 encoding.

## Sources and licenses

* [BearSSL 0.6 archive](https://www.bearssl.org/bearssl-0.6.tar.gz),
  SHA-256 `6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14`,
  tag `v0.6` at `8ef7680081c61b486622f2d983c0d3d21e83caad`.
  The AES-GCM and ChaCha20-Poly1305 sources under `bearssl/` come from
  `src/aead`, `src/codec`, `src/hash` and `src/symcipher`, with trailing
  whitespace removed.
  These files still matched the upstream Git tree at
  `7bea48e5e850ab4cafbe68d3765cdaba13a86d6f`.
  The local headers extract declarations, byte codecs and integer helpers
  from `src/inner.h` and `inc/bearssl_{aead,block,hash}.h`. They supply
  private byte copy and fill loops, compiler settings and CPU checks.
  See the [MIT notice](bearssl/LICENSE).
* The signature verification sources come from `src/codec`, `src/int`,
  `src/ec` and `src/rsa` at the same [BearSSL revision](https://www.bearssl.org/gitweb/?p=BearSSL;a=tree;hb=7bea48e5e850ab4cafbe68d3765cdaba13a86d6f)
  as X25519, with trailing whitespace removed. These include
  `ecdsa_i31_vrfy_raw.c`, `rsa_i31_pub.c` and `i31_modpow2.c`.
  [verify.h](bearssl/verify.h) collects the required declarations and
  helpers from the upstream headers.
* [sse2neon at 2272251c](https://github.com/DLTcollab/sse2neon/blob/2272251cc3ad9cba8b8c47c4065811cfb396b802/sse2neon.h)
  supplies the basis for [neon.h](sse2neon/neon.h). This local adaptation
  maps only the intrinsics used by BearSSL to little-endian arm64,
  using unsigned byte vectors and hardware AES and PMULL. See the
  [MIT notice](sse2neon/LICENSE).

Keep both license notices with the embedded code.

## Limits

BearSSL describes the release as beta and documents its
[constant-time techniques](https://bearssl.org/constanttime.html).
Portable GHASH and Poly1305 assume
[fixed-time integer multiplication](https://bearssl.org/ctmul.html).
The adapters wipe scratch plaintext and the top-level AES contexts. Additional
copies can remain in Perl scalars, registers and the stack. The bridge and
adapter together use more than 32 KiB of stack per active call.
We have no independent audit of this combination. Recheck generated code,
CPU dispatch, dependencies and test vectors when updating either source
or compiler. These checks do not establish timing safety.
