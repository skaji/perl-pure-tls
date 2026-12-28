# Development log

## 2026-12-28 — Initial design and interoperability checks

### Why start with TLS 1.3?

For a new HTTPS client, TLS 1.3 removes legacy RSA key transport, CBC record
protection, compression and renegotiation. It separates key exchange and
signatures from the AEAD and hash choice. The tradeoffs are a more involved
key schedule and encrypted handshake messages immediately after ServerHello.
A narrowly scoped TLS 1.2 implementation could be simpler in some respects.
See [RFC 8446 §1.2](https://www.rfc-editor.org/rfc/rfc8446#section-1.2).

[F5 Labs' 2026 survey](https://www.f5.com/labs/articles/2026-state-of-pqc-on-the-web)
found that 10.51% of 845,871 responding sites among the top million lacked
TLS 1.3. This is a site count. Traffic share and the success rate of a client
with limited algorithms are different measurements.

We discussed Go and Zig as examples of standard libraries with their own TLS
and crypto implementations. Java separates JSSE from crypto providers.
Erlang and rustls also illustrate how a TLS implementation can delegate
cryptography. Browser stacks include BoringSSL in Chromium and NSS in Firefox.
Safari uses Apple's networking stack. Windows exposes Schannel through SSPI.
For this project, separating transport from TLS lets us replay entire exchanges
without a network while keeping the cryptographic implementation in Perl.

### Results from macOS

These were OpenSSL probes with SNI and certificate and hostname verification.
They establish feasibility for a particular client offer, time and network
location. No Perl TLS code ran. CDN configuration and certificate selection
can change.

| Hosts | Negotiated protocol | Handshake signature with normal signature preferences |
| --- | --- | --- |
| github.com, api.github.com, google.com, www.google.com | TLS 1.3 | ECDSA P-256 with SHA-256 |
| www.cpan.org, raw.githubusercontent.com, www.amazon.co.jp | TLS 1.3 | RSA-PSS with SHA-256 |
| cpan.metacpan.org, fastapi.metacpan.org | TLS 1.2 | RSA-PSS with SHA-256 |

Both MetaCPAN names returned a protocol version alert for TLS 1.3. They
resolved via `dualstack.osff.map.fastly.net`. The working `www.cpan.org`
used `dualstack.m.sni.global.fastly.net`. Fastly documents a
[TLS 1.3 migration path](https://www.fastly.com/documentation/guides/getting-started/domains/securing-domains/enabling-tls-1-3-through-fastly/).
We have not confirmed the configuration with MetaCPAN. Retest before adding a
second protocol version.

### A smaller first client

With the usual signature preferences, GitHub presented a P-256 leaf with
P-384 issuers. Restricting the signature offer to RSA made GitHub and Google
serve alternative chains. All three hosts below passed verification with
OpenSSL 4.1.1 for each cipher suite, using X25519 and RSA-PSS/SHA-256 for
CertificateVerify.

| Host | Observed RSA leaf | PKCS#1 v1.5 certificate signature hashes on the path |
| --- | --- | --- |
| github.com | 4096 bits | SHA-256 and SHA-384 |
| google.com | 2048 bits | SHA-256 |
| www.google.com | 2048 bits | SHA-256 |

The SHA-256 in the cipher suite does not determine the hash used by the
issuer. SHA-384 is therefore in the first plan even with a SHA-256-only
key schedule. ECDSA can probably wait until after the first live GET.

To repeat the comparison, adjust the CA path for the local system. Remove the
`-sigalgs` line to compare the server's default certificate choice.

```sh
for host in github.com google.com www.google.com; do
    for suite in TLS_AES_128_GCM_SHA256 TLS_CHACHA20_POLY1305_SHA256; do
        echo "$host $suite"
        openssl s_client -connect "$host:443" -servername "$host" \
            -verify_hostname "$host" -verify_return_error -CAfile /etc/ssl/cert.pem \
            -tls1_3 -groups X25519 -ciphersuites "$suite" -alpn http/1.1 \
            -sigalgs 'rsa_pss_rsae_sha256:rsa_pkcs1_sha256:rsa_pkcs1_sha384' \
            </dev/null
    done
done
```

## 2026-12-28 — Dependency policy and next step

We agreed that pure Perl means a Perl 5.24 core-only runtime, including core
XS modules. This supersedes the initial proposal to implement SHA-256 from
scratch. Tests may use CPAN dependencies and a Go HTTPS server. Performance
is secondary. The [working agreement](README.md#development-workflow-and-permissions)
covers installation boundaries, repository permissions and handoffs.

Next, implement HKDF using Digest::SHA and check the RFC 5869 vectors on
Perl 5.24 and 5.44 before adding TLS-specific labels.

## 2026-12-28 — Parallel implementation and independent tests

The lead will coordinate subagents using the [agent workflow](agents.md).
The first split pairs HKDF implementation with independent RFC 5869 tests.
The lead owns TLS-specific integration and the RFC 8448 checks. The first
implementation task remains open.
