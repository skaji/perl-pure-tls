# TLS client roadmap

The client uses rustls with AWS-LC. The public surface remains a
synchronous socket wrapper and the optional HTTP::Tiny backend. For the
last Perl implementation of the protocol see commit `9ae40d3`. Its
experiments remain in the [development log](history.md).

## Current scope

- TLS 1.3 and HTTP/1.1 with mandatory server authentication.
- Five prebuilt images with per-target selection. The Linux build needs
  glibc. No musl image is planned for this migration.
- The Perl runtime owns sockets and deadlines. The adapter passes opaque
  handles, ciphertext and application data across the byte bridge.
- Go loopback tests and offline startup checks. Optional public requests
  run separately.
- Source and locked dependencies in Git. Platform-specific build and
  packaging instructions are in the [native guide](native.md).

## Remaining work

1. Review the Perl bridge, Rust FFI and handle lifetime independently,
   including interpreter shutdown on Windows. Keep the connection unusable
   after a fatal error and verify that no request is sent on authentication
   failure. Investigate sending a queued fatal alert when safe to do so.
2. Track rustls, webpki, AWS-LC and Rust security updates. Review certificate
   policy on each update. Declare any revocation policy before adding
   stapled OCSP or caller-supplied CRLs. Decide who provides fresh inputs
   and what happens when evidence is missing or stale.
3. Compare builds from independent toolchains with the checked-in images.
   Retain the symbol-version check on Linux. Measure size, startup and
   peak RSS before changing the packaging format. Treat one MiB per
   embedded target as a goal. Preserve authentication and platform support.
4. Measure cold startup and configuration costs with larger trust bundles.
   Any future root-store cache needs explicit invalidation when the file
   or trust settings change.

Keep client authentication, session resumption, 0-RTT, server mode and
HTTP/2 outside this profile until there is a use case and a test plan.
