# Roadmap to a verified HTTP::Tiny GET

## 1. Reproduce the first TLS 1.3 key derivation

Use Perl 5.24 core `Digest::SHA` for SHA-256 and HMAC-SHA-256. Implement HKDF
on top of it. Check argument order and raw byte output with
[FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4),
[RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) and
[RFC 5869 Appendix A](https://www.rfc-editor.org/rfc/rfc5869#appendix-A).
Include empty input, binary strings, padding boundaries and incremental updates.

The first integration test should take ClientHello, ServerHello and the
published shared secret from [RFC 8448 §3](https://www.rfc-editor.org/rfc/rfc8448#section-3).
Check the transcript hash, early secret, handshake secret and both handshake
traffic secrets byte for byte. Hash the encoded handshake messages including
their headers, excluding the record headers. This tests HKDF-Expand-Label and
[the key schedule](https://www.rfc-editor.org/rfc/rfc8446#section-7.1)
before a socket or public-key implementation is needed.

## 2. Exchange encrypted records offline

* Implement X25519 with [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)
  vectors. Recompute the shared secret in the previous test and reject an
  all-zero result.
* Start with AES-128-GCM to replay the same RFC 8448 trace through Finished
  and application data. Test AES and GCM independently against NIST vectors.
  ChaCha20-Poly1305 ([RFC 8439](https://www.rfc-editor.org/rfc/rfc8439))
  is a viable alternative for a first live connection. It needs a different
  record fixture. Choose based on interoperability needs.
* Keep separate read and write keys and sequence numbers. Reset counters on
  key changes. Reject bad tags before releasing any plaintext. Test corrupted
  records, truncated input, length limits and out-of-order messages.

## 3. Drive the handshake without sockets

Model a connection as a state machine. The caller feeds arbitrary chunks of
wire bytes, drains outgoing records and reads authenticated application bytes.
Distinguish waiting for more data, clean shutdown and fatal errors. Method names
are open. Test one-byte input, multiple records per read and handshake messages
split across records.

Send SNI, TLS 1.3 supported_versions, X25519 key_share and only implemented
signature schemes. Offer HTTP/1.1 if using ALPN. Process ServerHello,
EncryptedExtensions, Certificate, CertificateVerify and Finished in order.
Handle permitted compatibility ChangeCipherSpec records outside the transcript.
Verify the server identity, transcript signature and Finished before exposing
the connection to HTTP. Send client Finished under handshake keys.

Cover alerts, close_notify, unexpected EOF, post-handshake NewSessionTicket
without resumption and KeyUpdate. Fail explicitly on unsupported negotiation.
Track HelloRetryRequest and P-256 key exchange before claiming general
[RFC 8446 compliance](https://www.rfc-editor.org/rfc/rfc8446#section-9).

## 4. Authenticate the server

The [first measurements](history.md) suggest an RSA-first path for both
target hosts. Keep three separate checks in the design.

| Check | First implementation |
| --- | --- |
| Certificate chain | Bounded DER parsing, PEM roots, RSA PKCS#1 v1.5 with SHA-256 and SHA-384 for the observed issuer signatures |
| CertificateVerify | RSA-PSS with SHA-256 and the TLS 1.3 server context string |
| Finished | HMAC over the handshake transcript using the derived finished key |

PKCS#1 v1.5 signature schemes apply only to certificates in TLS 1.3.
Use [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) for RSA,
[RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280#section-6) for path
validation and [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) for service
identity. Validate validity periods, CA constraints, path lengths, key usage,
server authentication, name constraints and DNS subjectAltName matching.
Reject unsupported critical extensions. Test wrong hosts, expired certificates,
untrusted roots, invalid signatures and missing intermediates. Do not bypass a
failed check to reach a live milestone.

## 5. Integrate with HTTP::Tiny

First run a loopback HTTPS fixture with a test CA and a Go `net/http` server.
Then work on a separate branch in the HTTP-Tiny checkout.

* Make backend selection explicit and preserve the existing default. Update
  `can_ssl` so the selected backend can run without IO::Socket::SSL or
  Net::SSLeay. Preserve verification by default and reject unsupported options
  clearly. Decide on the public API in that repository.
* `HTTP::Tiny::Handle::start_ssl` handles direct HTTPS and upgrades after
  CONNECT. Start with direct connections. Keep the underlying socket for
  readiness checks. Route `read`, `readline` and `write` through a shared
  adapter, accounting for partial I/O and deadlines.
* `can_read` must notice buffered plaintext even when the socket is idle.
  Test `can_reuse`, timeouts, EOF and `close`. Add proxy coverage separately.
* Run both test suites. In an opt-in network test, confirm the chosen backend
  completed TLS 1.3, validated the intended host and returned a parsed HTTP
  response for each target. Guard against silent fallback to another backend.
  Optional benchmarks should separate handshake time from transfer rate.

## Later work

Add ECDSA P-256 and P-384 verification for broader certificate coverage.
Recheck MetaCPAN before deciding on TLS 1.2. Keep resumption, 0-RTT, client
certificates, server mode and HTTP/2 outside the first milestone.
