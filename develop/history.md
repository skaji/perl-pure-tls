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

## 2026-12-28 — First verified HTTP::Tiny requests

Implemented the SHA-256 schedule (40d4507), X25519 and AES-128-GCM
(8f49ffa), RSA server authentication (a80b97c), the client and socket
wrapper (fe8065f) and HTTP integration checks (1e226d3). The
[HTTP::Tiny fork](https://github.com/skaji/HTTP-Tiny/commit/711cb591348ab458fc7eaba95d767787bfbb562a)
selects the new implementation with `SSL_backend => 'Perl::Pure::TLS'`.
IO::Socket::SSL remains the default. Neither upstream nor CPAN is a
publication target for this milestone.

The first end-to-end check used direct connections and system CA bundles.
GitHub returned HTTP/1.1 200. Google returned 301, followed by 200 from
www.google.com after a fresh handshake. The test observed successful
Perl::Pure::TLS connections with the URL host and TLSv1.3, prohibited loading
IO::Socket::SSL or Net::SSLeay and checked the parsed HTTP responses.
See [reproduction commands](README.md#reproduce-the-integration-tests).

| Host | Perl | Offline TLS and adapter tests | Live checks | HTTP::Tiny tests |
| --- | --- | ---: | ---: | ---: |
| macOS, tinyenv | 5.24.4 | 450 | 11 | 542 |
| macOS, tinyenv | 5.44.0 | 454 | 11 | 544 |
| Ubuntu 26.10 arm64, fresh build | 5.24.4 | 450 | 11 | 542 |
| Ubuntu 26.10 arm64, fresh build | 5.44.0 | 450 | 11 | 542 |

Both Linux builds ran with just the modules supplied with Perl. The higher
macOS 5.44 counts include tests of the preinstalled default SSL stack.
The macOS system Perl 5.34.1 also passed the 414 tests under `t/`. A source
archive build passed 366 tests without the development-only Go server.
No system Perl modules were installed on the host.

### Independent checks

- Compared both target Perls with Go for 333 AES-GCM, 100 X25519 and 100
  HKDF cases. Both passed the 1,000-iteration RFC 7748 vector. The exact
  RFC 8448 traffic keys, encrypted records and Finished messages matched.
  That trace has a 1024-bit certificate, so the certificate verifier uses
  independent 2048-bit or larger fixtures.
- The loopback suite exercises incorrect SAN despite a matching Common
  Name, expiration, a same-name untrusted root, missing intermediate,
  corrupt issuer signature and a mismatched CertificateVerify key. The
  server request count remained unchanged on authentication failures.
- Checked binary POST and GET, keep-alive, HTTP CONNECT, timeouts, a
  redirected request to a wrong-host certificate, clean close and
  unexpected TCP EOF. A separate local OpenSSL 4.1.1 test exercised
  fragmented, padded records and requested and unrequested KeyUpdates.
- The Go helpers passed gofumpt, goimports, build, test compilation and
  the local Go lint script in a temporary module. The Perl runtime needs
  neither Go nor the OpenSSL executable.

### Limits and next steps

This is an experimental subset. It has no constant-time guarantee,
revocation checks or independent security audit. The certificate profile
uses exact DER issuer/subject matching, a maximum of ten peer certificates,
64 KiB per certificate and a 16 MiB PEM bundle limit. It intentionally
rejects unsupported critical extensions, policy constraints and TLS
Must-Staple. It does not implement the full X.509 policy algorithm.
The client requires Unix entropy. The tested interpreters are 64-bit.

The next priority is an independent review of server authentication and
protocol failure handling. See the [remaining work](roadmap.md#remaining-work)
before widening the negotiated algorithms.

## 2026-12-28 — Strawberry Perl on Windows

The owner approved modules bundled with Strawberry Perl for native Windows
only. Unix keeps the Perl 5.24 core-only dependency policy. The distribution
metadata lists the Windows modules as an optional feature so Unix installers
do not pull in platform-specific dependencies.

The client reads 64 bytes from the system RNG for each new connection.
On Windows, Win32::API loads bcrypt.dll from the Windows system directory.
[BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom)
uses a null algorithm handle and BCRYPT_USE_SYSTEM_PREFERRED_RNG. Its
success status is zero. Missing symbols and failed calls abort the handshake
without falling back to another generator. The socket wrapper uses the
Mozilla::CA PEM file only on Windows and only if neither a caller-supplied
file nor SSL_CERT_FILE is set. Windows certificate store policy is outside
this profile.

The original Windows job skipped the loopback tests. Enabling them exposed
a stall in the test fixture. Building the Go executable first, connecting
directly through binary pipes and explicitly telling the server to quit
allowed the same tests to complete on Windows, Linux and macOS.
The [Windows integration check](https://github.com/skaji/perl-pure-tls/actions/runs/52279355215)
on Strawberry Perl 5.42.0.1 x64 passed 469 offline checks, including
certificate rejection, connection reuse, binary transfers, CONNECT, timeout,
truncation and clean shutdown. The separate live step passed all 11 checks
with SSL_CERT_FILE unset. GitHub returned 200 and Google returned 301
followed by 200 at www.google.com. Neither IO::Socket::SSL nor Net::SSLeay
was loaded by the opt-in client.

Strawberry Perl 5.24.4.1 defines CLOCK_MONOTONIC even though calling
clock_gettime raises an exception. The socket wrapper now probes a real
clock read before selecting that source and uses Time::HiRes::time when
the monotonic clock is unavailable. On those systems, changes to the
system clock can affect I/O deadlines.

The [5.24.4.1 x64 run](https://github.com/skaji/perl-pure-tls/actions/runs/52279906098)
passed 465 offline checks and all 544 HTTP::Tiny tests. Its default SSL
backend lacked TLS 1.3, so the four comparison checks in xt/default.t
were skipped. All 11 live checks passed with SSL_CERT_FILE pointing to
the hosted runner's newer Strawberry Perl CA bundle. The
[5.42.0.1 x64 job](https://github.com/skaji/perl-pure-tls/actions/runs/52279594030/job/161676293193)
also passed the 544 HTTP::Tiny tests. Windows CI covers both distributions
and only makes public requests on explicit dispatch.

Unix regression checks passed on macOS 5.24.4 and 5.44.0 and Linux 5.42.3.
The Go helper also passed the local Go lint script in a temporary module.
Windows support does not change the experimental TLS profile or add system
certificate store integration.

A follow-up check showed that actions-setup-perl prepends a separate copy of
Mozilla::CA to PERL5LIB. Windows CI now clears PERL5LIB after setup. With
both PERL5LIB and SSL_CERT_FILE cleared, the [isolated 5.24.4.1 run](https://github.com/skaji/perl-pure-tls/actions/runs/52280495731)
selected the distribution's own `perl/vendor/lib/Mozilla/CA/cacert.pem`
and passed all 465 offline, 544 HTTP::Tiny and 11 live checks. These
observations do not guarantee that old trust bundles will remain usable.
Keep trust anchors current. The manual live option covers both versions.
