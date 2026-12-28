# TLS 1.3 client milestones

The [HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny/commit/0fec9bb33c16118c427fbcfa09380ae2cdf5ad0f)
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
| Record protection | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | NIST and RFC 8439 vectors, Node.js records before and after key updates, 64-bit sequence boundaries in `t/record.t` |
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

1. Review the protocol engine, certificate profile and cryptographic code
   independently before considering production use. Review timing behavior,
   resource bounds and timeouts. Send appropriate fatal alerts on local errors.
2. Evaluate revocation data distribution, platform trust policies and
   additional X.509 profiles. Keep the built-in list of distrusted keys
   current and document the evidence for any changes.
3. Consider additional signature schemes and session resumption separately.
   TLS 1.2 is out of scope. There are no client credentials, 0-RTT, server
   mode or HTTP/2 support.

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
