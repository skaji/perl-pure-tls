# TLS 1.3 client milestones

The first verified HTTP::Tiny GET is complete. See the [development
log](history.md) for the test matrix and [working agreement](README.md)
for development conventions.

## Implemented and tested

| Milestone | Implementation | Evidence |
| --- | --- | --- |
| SHA-256 key schedule | HKDF and KeySchedule | [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869#appendix-A) and [RFC 8448 §3](https://www.rfc-editor.org/rfc/rfc8448#section-3) in `t/hkdf.t` and `t/key-schedule.t` |
| Key exchange and record protection | X25519, AESGCM and Record | [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748), NIST AES and GCM vectors, encrypted records through close_notify in `t/record.t` |
| Handshake | Client and Wire | Fragmented messages, order, transcript, key changes and fatal failures in `t/client.t` |
| Server authentication | DER, X509, PKIX and RSA | Independently signed Go fixtures in `t/x509.t`, malformed inputs in `t/x509-der.t` and live loopback rejection before HTTP |
| Socket I/O and HTTP | Perl::Pure::TLS and the [fork](https://github.com/skaji/HTTP-Tiny/commit/711cb591348ab458fc7eaba95d767787bfbb562a) | `t/loopback.t`, `xt/http-tiny.t`, `xt/default.t` and opt-in `xt/live.t` |

## How the client works

The socket wrapper owns deadlines and transport errors. The caller owns DNS,
TCP setup and the socket lifetime. The client engine consumes arbitrary chunks
through `feed` and queues outgoing records for `drain`. It keeps incomplete
record bytes separate from incomplete handshake messages and authenticated
plaintext. A failed engine cannot be resumed.

The transcript covers encoded handshake messages including their headers.
Record headers and compatibility ChangeCipherSpec are excluded. CertificateVerify
and Finished use the transcript up to the preceding message. The client sends
its Finished under handshake keys. Application traffic secrets use the
transcript through the server Finished. Each direction gets a new sequence
number space on every key change. The record limit is 2^24 records per key.

The HTTP adapter preserves the TCP socket for readiness and peer information.
It uses TLS for all request and response bytes, accounts for buffered plaintext
and avoids pooling half-read records or CONNECT tunnels. Changing the backend
invalidates a cached handle. The class-level `can_ssl` retains its original
meaning. Use the instance method to check the selected backend.

## Remaining work

1. Review the protocol engine, certificate profile and cryptographic code
   independently before considering production use. Add more interoperability
   traces and tests for certificate restrictions. Send appropriate fatal
   alerts on local errors. Review denial-of-service bounds and timeouts.
2. Expand the certificate and key exchange profile with P-256, P-384 and
   ECDSA verification, then HelloRetryRequest. Check the requirements of
   [RFC 8446 §9](https://www.rfc-editor.org/rfc/rfc8446#section-9) before
   claiming broad TLS 1.3 compliance.
3. Decide how to support revocation, non-Unix entropy, platform trust stores
   and additional signature schemes. Recheck MetaCPAN before considering
   TLS 1.2. Keep session resumption, client certificates, server mode and
   HTTP/2 separate from the initial client.

## References

- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) for TLS 1.3 and
  [RFC 8448](https://www.rfc-editor.org/rfc/rfc8448) for reproducible records
- [FIPS 197](https://doi.org/10.6028/NIST.FIPS.197-upd1) and
  [SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D) for AES-GCM
- [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) for RSA,
  [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280#section-6) for paths
  and [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) for service identity
