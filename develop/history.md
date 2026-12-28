# Development log

These entries are chronological. For the current status and next steps,
see the [roadmap](roadmap.md#remaining-work).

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

## 2026-12-28 — TLS 1.3 algorithm and interoperability coverage

The client now covers the algorithms in
[RFC 9846 §9.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1).
The server picks the transcript hash with the cipher suite. The signature
scheme and key exchange group are independent. Offering X25519 first
keeps P-256 scalar multiplication off the usual path. A retry for P-256
creates a new key pair. A cookie-only retry preserves the first share.

Three agents implemented and tested the EC, certificate and AEAD changes.
They cross-checked the other components against Go, OpenSSL and Node.js.
The integration work covered the handshake, SHA-384 key schedule, record
layer, blocklist, tests, documentation and packaging. These checks do not
constitute an independent security audit.

### Interoperability and test coverage

* Go accepted all three record suites, both ECDSA leaf curves, an RSA-PSS
  signed EC intermediate, RSA-PSS/SHA-512 CertificateVerify, a P-256-only
  server and an empty response to an optional CertificateRequest. A
  mismatched EC signing key stopped the HTTP request.
* Local OpenSSL 4.1.1 `s_server -stateless` tests passed on both target
  Perls with all three suites and both `-groups X25519` and `-groups P-256`.
  Each server received two ClientHellos and exchanged application data and
  KeyUpdates with the client. The server used `-max_send_frag 512`,
  `-record_padding 64` and `-alpn http/1.1`.
* Go and OpenSSL provided independent comparisons for P-256 ECDHE, ECDSA
  verification, AES-GCM and ChaCha20-Poly1305. Node.js produced separate
  record vectors across sequence rollover and key updates.
* On macOS arm64, the median time to decrypt 16,385 bytes including the
  inner content type, with five bytes of associated data, was about
  19 ms for ChaCha20-Poly1305, 34 ms for AES-128-GCM and 38 ms for
  AES-256-GCM on Perl 5.44.0. This small seven-record comparison with fresh
  nonces motivated the offer order. Servers can still select either AES
  suite. These timings are specific to the local machine and Perl build.

The table records the first integrated run at 05b7fe1. Follow-up review
added two regression checks for a requested KeyUpdate at the last sending
epoch. At that limit the receiver still updates its read key and ignores
the request to rotate the sending key, as specified in
[RFC 9846 §4.7.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.7.3).

| Environment | TLS checks | HTTP::Tiny checks | Live checks |
| --- | ---: | ---: | ---: |
| macOS, Perl 5.24.4 | 794 | 542 | 11 |
| macOS, Perl 5.44.0 | 798 | 544 | 11 |
| Ubuntu 26.10, Perl 5.42.3 | 797 | 544 | 11 |
| Windows x64, Strawberry Perl 5.24.4.1 | 796 | 544 | 11 |
| Windows x64, Strawberry Perl 5.42.0.1 | 800 | 544 | 11 |

Both macOS runs used `EXTENDED_TESTING=1` for the X25519 iteration test.
The 5.24.4 installation has no IO::Socket::SSL and skips the default
backend comparison. Both Perls loaded the TLS client with site modules
excluded. The macOS system Perl 5.34.1 passed 754 checks in `t/`.
The distribution built from `git archive` passed 683 tests without the Go
server. A separate QEMU armhf run on Linux verified the AEAD, EC, record,
key schedule, certificate, distrust and retry tests with Perl 5.38.2.
That build has 32-bit pointers and 64-bit integers.

The [Windows integration run](https://github.com/skaji/perl-pure-tls/actions/runs/52286840527)
used the Strawberry distributions' own CA bundles. The older default
IO::Socket::SSL backend lacks TLS 1.3, so the four comparison tests were
skipped there. Both versions negotiated ChaCha20-Poly1305 through the
pure Perl backend on GitHub and Google. The [HTTP::Tiny documentation
update](https://github.com/skaji/HTTP-Tiny/commit/0fec9bb33c16118c427fbcfa09380ae2cdf5ad0f)
only changes POD. CI now pins that fork revision.

GitHub, its API, Google and www.google.com used ECDSA P-256. www.cpan.org
and go.dev used RSA-PSS/SHA-256. These observations came from individual
verified requests on macOS. www.perl.org initially failed because the
local Starfield G2 trust anchor had serial zero. Handling it as local trust
input fixed the request on both Perls. A peer still cannot supply a
certificate with serial zero or establish trust by sending its own root.

### Emergency distrust

The client checks the eight eMudhra intermediate keys covered by
[Go's October response](https://go.dev/blog/emudhra-incident). Public
certificates from the [issuer repository](https://repository.emsign.com/)
were checked against the published certificate fingerprints. The SPKI
digests also matched [Go's list](https://github.com/golang/go/blob/7f86f957633ee31a1c17a1eb8452ca7a3d9bc141/src/crypto/x509/verify.go#L1417-L1426).
The tests contain only the public SPKIs. See the
[maintenance procedure](README.md#maintaining-the-distrust-list).
The list requires software updates. General revocation, platform trust
policies and client credentials remain out of scope for this milestone.
TLS 1.2 is excluded by design.

## 2026-12-28 — Public checkout and Perl 5.24 compatibility

The repository is public. The [quick start](../README.md#try-it-with-httptiny)
uses two Git checkouts and `eg/get.pl` on Unix and Windows. The example
checks for the fork's `SSL_backend` accessor before starting a request.
The [HTTP::Tiny metadata change](https://github.com/skaji/HTTP-Tiny/commit/69445370b8271a617b367d2aec79ccc167d3f8c0)
adds Perl::Pure::TLS to the prerequisites. The default backend remains
IO::Socket::SSL. Both integration jobs now use the revision with metadata.

The switch to postfix dereferencing covered eight modules and eleven test
files, including array and hash slices, scalar references and array bounds.
The API, wire format and runtime prerequisites are unchanged.

| macOS | TLS and adapter with `EXTENDED_TESTING=1` | HTTP::Tiny | Public HTTPS |
| --- | ---: | ---: | ---: |
| Perl 5.24.4 | 796 | 542 | 11 |
| Perl 5.44.0 | 800 | 544 | 11 |

The 5.24.4 installation skipped comparisons requiring IO::Socket::SSL.
On both versions the example received 200 from GitHub and 301 from Google.
It stopped with the stock HTTP::Tiny or an unreadable configured CA file.
With Perl 5.44.0, builds from the two Git archives passed 685 TLS checks
without the Go fixture and 544 HTTP::Tiny checks. Both Perls ran the
example against the built modules without a system installation.

### Decisions to carry forward

* A local ClientHello comparison confirmed the offer order in
  `CipherSuite.pm`. It matches the client order used by
  [Go](https://go.dev/src/crypto/tls/defaults.go#L121) and
  [BoringSSL](https://github.com/google/boringssl/blob/main/ssl/ssl_cipher.cc#L1195-L1229)
  without AES hardware acceleration. IO::Socket::SSL 2.099 with OpenSSL
  4.1.1 offered AES-256-GCM, ChaCha20-Poly1305 and AES-128-GCM.
* The same IO::Socket::SSL client requested OCSP stapling. Our client
  omits `status_request`. The built-in distrust list matched all eight
  SPKI digests from Go 1.27.5. It needs review when new incidents occur.
  The [revocation notes](roadmap.md#trust-and-revocation) describe the
  limits of this approach.
* The next practical step is to check what a peer observes on local
  handshake failures. See [next review and tests](roadmap.md#next-review-and-tests).
