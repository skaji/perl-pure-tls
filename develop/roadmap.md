# TLS 1.3 client milestones

The [HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny/commit/69445370b8271a617b367d2aec79ccc167d3f8c0)
can use the client for verified HTTP/1.1 requests. The client implements
the mandatory and recommended algorithms in
[RFC 9846 §9.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1)
and the client extensions in [§9.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.2).
Full protocol compliance, timing safety and production readiness remain
unverified. See the [development log](history.md) for the test matrix and
the [working agreement](README.md) for development conventions.

## Implemented and tested

| Milestone | Implementation | Evidence |
| --- | --- | --- |
| SHA-256 and SHA-384 key schedules | HKDF and KeySchedule | RFC 5869, RFC 8448, OpenSSL and Python expectations in `t/hkdf.t` and `t/key-schedule.t` |
| Key exchange | X25519 and P-256 | RFC 7748 and RFC 5903 vectors in `t/x25519.t` and `t/ec.t`, P-256-only Go server |
| Record protection | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | NIST and RFC 8439 vectors, Node.js records before and after key updates, 64-bit sequence boundaries in `t/record.t`, mixed sizes and key changes in `t/aesgcm-context.t` |
| Handshake | Client, CipherSuite and Wire | Retry with cookie, requested group, transcript replacement, optional CertificateRequest, fragmentation and order in `t/retry.t` and `t/client.t` |
| Server authentication | DER, X509, PKIX, RSA and EC | RFC 6979 signatures, mixed Go certificate chains, invalid signatures, DER and identity tests |
| Distrust | Distrust and X509 | Eight original eMudhra SPKIs in `t/distrust.t`, checks on all certificate roles in `t/x509.t` |
| Socket I/O and HTTP | Perl::Pure::TLS and the HTTP::Tiny fork | `t/loopback.t`, `xt/http-tiny.t`, `xt/default.t` and opt-in `xt/live.t` |

## How the client works

The caller owns DNS, TCP setup and the socket lifetime. The socket wrapper
owns deadlines and transport errors. The client engine consumes arbitrary
chunks through `feed` and queues outgoing records for `drain`. It keeps
incomplete record bytes separate from incomplete handshake messages and
authenticated plaintext. A failed engine cannot be resumed.

The first ClientHello offers X25519 and P-256 and sends one X25519 share.
It offers distinct lists for handshake and certificate signatures. Only
certificates may use PKCS#1 v1.5. The cipher suite selects the transcript
hash and record protection independently of signature and group selection.

The engine stores ClientHello1 until the server selects the hash. For a
HelloRetryRequest, the transcript starts with a synthetic message_hash of
ClientHello1. The second ClientHello echoes any cookie and retains the
original share unless the server requests P-256. Another retry, a change of
suite or a different group in the final ServerHello is fatal.

The transcript covers encoded handshake messages including their headers.
Record headers and compatibility ChangeCipherSpec are excluded. CertificateVerify
and Finished use the transcript up to the preceding message. Application
secrets use the transcript through the server Finished. For optional client
authentication the client sends an empty Certificate before its own Finished.

Each direction starts a new sequence number space on every key change.
The client rotates its sending key before 2^24 records and replies to
requested updates under the old key. The receiver tracks a full 64-bit
sequence number and never allows wraparound. Tickets are discarded.

The HTTP adapter preserves the TCP socket for readiness and peer information.
It uses TLS for all request and response bytes, accounts for buffered plaintext
and avoids pooling half-read records or CONNECT tunnels. Changing the backend
invalidates a cached handle. The class-level `can_ssl` retains its original
meaning. Use the instance method to check the selected backend.

## Remaining work

### Next review and tests

1. **Local failures and alerts.** `Client::feed` currently discards queued
   output and invalidates the engine on error. The socket wrapper reports
   the error to the caller. Review which failures should also send an
   [error alert](https://www.rfc-editor.org/rfc/rfc9846.html#section-6.2).
   Start with a malformed ServerHello and a failed CertificateVerify.
   Check the alert type and record protection at each handshake stage.
   Never flush queued HTTP data, answer a fatal alert, reuse the connection
   or mask the original failure if the alert write fails.
2. **Certificate validation.** Get an independent review of DER parsing,
   path selection and name constraints. The implementation matches issuer
   and subject names by exact DER and supports only a subset of X.509.
   For a new compatibility case, keep the certificate chain and a fixed
   verification time. Add a failing case alongside the successful one.
   Check that a failed handshake sends no HTTP request in `xt/http-tiny.t`.
3. **Resource limits and portability.** Check the bounds on fragmented
   messages, candidate paths and name comparisons. The socket deadline
   covers I/O and cannot interrupt CPU work. Exercise a slow peer and
   expensive certificate processing separately. The i686 QEMU run covered
   ChaCha20-Poly1305 and record tests with 32-bit integers. Extend that
   coverage to the rest of the client. Check `perl -V:ivsize -V:ptrsize`
   since the previous armhf run had 32-bit pointers and 64-bit integers.
4. **Cryptographic review.** Independent review of secret-dependent control
   flow, memory access and Perl numeric conversions is still needed. Test
   vectors and successful handshakes establish interoperability. They
   cannot establish constant-time execution.

### Record performance

The [native backend](native.md) includes five prebuilt images for record
protection in all three suites and X25519. Perl::Pure::Native provides
the bridge and the packaging CLI. The first connection uses Perl if the
module is missing or native initialization fails. Applications can require
native support or disable it before connecting. When updating the bridge,
check the full-size record tests on threaded and non-threaded builds and
repeat the standalone HTTPS benchmarks.

Use the [ChaCha20 benchmarks](README.md#benchmark-chacha20) to track
block generation, Poly1305, authenticated decryption and loopback
downloads separately. The [bitsliced implementation](history.md#2026-12-28--bitsliced-chacha20)
brought ChaCha20 and Poly1305 to about 55% and 40% of a local 10 MiB
download respectively. Check both costs and peak memory before adding
further complexity. Include short records, sizes just above batch
boundaries and both Perl integer widths in future comparisons.

The [AES-GCM implementation](history.md#2026-12-29--reusable-aes-gcm-contexts)
uses packed AES counters and a bounded [tiled GHASH table](history.md#2026-12-29--faster-aes-rounds-and-tiled-ghash)
per traffic direction. Run the [AES-GCM benchmarks](README.md#benchmark-aes-gcm)
before changing the cipher order. AES-128-GCM comes first for its throughput
on large responses. The server can choose any offered suite.

1. Measure the break-even transfer size across new and reused connections.
   Include the fourth and ninth records to capture deferred table setup,
   and changes in record size after the first table has been built.
2. Investigate reducing GHASH setup latency and peak memory while retaining
   arbitrary lengths, fixed cache bounds and independent KeyUpdate state.
3. Keep the [Linux kTLS experiment](README.md#linux-ktls-experiment)
   opt-in until fragmented KeyUpdate and visibility of buffered ciphertext
   have a reliable solution across supported kernels.
4. Measure the [Unix worker experiment](README.md#unix-worker-experiment)
   separately from the single-process library. Include startup, CPU cost,
   retained memory and key lifetime before considering any integration.
   Check both file downloads and in-memory responses. The latter can
   retain freed allocator pages across samples on macOS.
5. Keep comparing against independent vectors on both integer widths.
   Review timing behavior separately. Passing functional tests does not
   establish constant-time execution in Perl.

### Trust and revocation

Keep the [distrust list](README.md#maintaining-the-distrust-list) current.
It blocks eight eMudhra public keys even if the issuer changes the serial
number. Updating a CA bundle and updating this list are separate tasks.
A certificate revoked for an unrelated reason can still pass validation.
The client does not inherit browser or operating system distrust policies.

If broader coverage becomes a priority, consider these options in order.

* **OCSP stapling.** The server can supply a signed response during the
  handshake. [IO::Socket::SSL](https://metacpan.org/dist/IO-Socket-SSL/view/lib/IO/Socket/SSL.pod#SSL_ocsp_mode)
  requests one by default. Distinguish absent, stale, invalid, unknown
  and revoked responses. Check the [certificate ID, responder authorization,
  signature and freshness](https://www.rfc-editor.org/rfc/rfc6960.html#section-3.2).
  Keep rejecting Must-Staple certificates until enforcement is available.
* **Caller-supplied CRLs.** Identify who refreshes the files, how to match
  the issuer and scope, and what happens with missing or stale data. Test
  a revoked leaf and a revoked intermediate separately.

Defer automatic fetching. It introduces privacy concerns, untrusted URLs,
latency and a policy decision when the responder is unavailable.
[Let's Encrypt ended OCSP service](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life)
and publishes CRLs. [Chrome's CRLSets](https://www.chromium.org/Home/chromium-security/crlsets/)
and [Firefox's CRLite](https://hacks.mozilla.org/2025/08/crlite-fast-private-and-comprehensive-certificate-revocation-checking-in-firefox/)
depend on authenticated updates and a freshness policy. This project does
not operate an update service.

### Deferred features and decisions

* **Session resumption.** HTTP keep-alive already reuses an open connection.
  Measure the cost of reconnecting to the same origin before caching
  [session tickets](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.7.1).
  Scope any cache to the server identity, application protocol and trust
  settings. Test expiry, changes to the CA bundle or distrust list and
  fallback to a full handshake. Keep 0-RTT separate because early requests
  can be replayed.
* **Ed25519.** Revisit when a real server or certificate chain needs it.
  Account for both certificate signatures and TLS CertificateVerify,
  including rejection tests and the Perl 5.24 dependency policy.

TLS 1.2 is excluded by design. Client credentials, server mode and HTTP/2
are outside the current HTTP/1.1 client scope.

## References

- [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) for TLS 1.3 and
  [RFC 8448](https://www.rfc-editor.org/rfc/rfc8448) for reproducible records
- [FIPS 197](https://doi.org/10.6028/NIST.FIPS.197-upd1) and
  [SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D) for AES-GCM,
  [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) for ChaCha20-Poly1305
- [SP 800-186](https://doi.org/10.6028/NIST.SP.800-186) and
  [FIPS 186-5](https://doi.org/10.6028/NIST.FIPS.186-5) for NIST curves and ECDSA,
  [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) for X25519
- [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) for RSA,
  [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280#section-6) for paths
  and [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) for service identity
